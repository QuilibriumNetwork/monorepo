//! Per-rank message collector with deduplication and truncation.
//! Port of `node/consensus/global/message_collector.go`.
//!
//! Messages are buffered per consensus rank. The leader provider
//! drains the buffer for the current rank when producing a frame.
//! Messages older than the retention window are automatically pruned.

use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use sha3::{Digest, Sha3_256};

use crate::left_out_headers::{HeaderKey, LeftOut, Reason};
use crate::proposal_pool::Intake;
use quil_execution::manager::ShieldClaim;
use quil_hypergraph::trial_limit::TrialMessage;
use quil_types::execution::{SeatPartChange, SeatPartKind};

#[cfg(test)]
mod capacity_share_tests;
mod cert_union;
#[cfg(test)]
mod counts_left_tests;
#[cfg(test)]
mod global_block_items_tests;
mod held_carry;
#[cfg(test)]
mod held_carry_tests;
#[cfg(test)]
mod held_seal_rank_fill_tests;
#[cfg(test)]
mod held_seal_tests;
#[cfg(test)]
mod left_out_tests;
mod precommit_copy;
#[cfg(test)]
mod precommit_copy_tests;
#[cfg(test)]
mod proposal_share_tests;
#[cfg(test)]
mod seal_claim_tests;
#[cfg(test)]
mod seal_deadline_tests;
mod seal_room;
#[cfg(test)]
mod seal_room_tests;
#[cfg(test)]
mod seal_share_tests;
#[cfg(test)]
mod seal_starvation_tests;
#[cfg(test)]
mod seal_wait_end_tests;
#[cfg(test)]
mod seal_wait_sender_tests;
mod seal_waiting;
#[cfg(test)]
mod seat_density_tests;
#[cfg(test)]
mod share_meaning_tests;
#[cfg(test)]
mod unverified_share_tests;
pub(crate) use cert_union::{order_copies_by_signers, split_companions};
pub use cert_union::{session_committees, Committee, CommitteeSource};
pub use seal_room::SEAL_ROOM_HINT_MOST;
pub use seal_waiting::SEAL_WAIT_STALE;
use window_seats::SeatEvent;

// NOTE: global consensus has NO per-frame request cap. The original
// 100-message cap existed because a global proposal was gossiped and
// BlossomSub has a ~1 MiB message-size ceiling; global consensus now
// uses the direct point-to-point :8340 transport (see
// `direct_global_consensus_publisher`), which has no such ceiling. A
// proposal is bounded by bytes instead: what does not fit its budget waits
// for a later frame ([`MessageCollector::snapshot_for_proposal`]). App-shard consensus keeps its own
// cap (`MAX_APP_MESSAGES_PER_RANK` in `app_engine`); this collector is
// global-only.

/// Number of ranks to retain before pruning (matches Go's retention window).
/// The public GLOBAL collector counts it in finalized frames
/// ([`MessageCollector::prune_after_finalization`]), and keeps a held
/// storage epoch proof whose window ends within [`carry_lead_frames`] past
/// it, until it rides, is evicted or its window ends.
pub(crate) const RETENTION_WINDOW: u64 = 10;

/// Most messages a leader leaves out of its GLOBAL proposals at once
/// ([`MessageCollector::set_aside`]), 32 bytes each. Past it the oldest is
/// tried again.
const SET_ASIDE_HELD: usize = 1024;

/// Keys of messages and the least each is known to cost, oldest first.
type LeastCosts = VecDeque<([u8; 32], TrialMessage)>;

/// The one shard frame a message carries.
#[derive(Clone)]
struct ShardFrame {
    address: Vec<u8>,
    frame: u64,
    /// The GLOBAL frame it anchors to (`global_frame_number`).
    anchor: u64,
    /// How many members its certificate's bitmap names, unverified
    /// ([`certificate_signers`]).
    signers: usize,
}

/// The highest verified frame of a shard, and the most signers a verified
/// copy of it carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Tip {
    frame: u64,
    signers: usize,
}

/// Why a shard frame carrier is held unverified.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum HeldUnverified {
    /// Every verification slot was taken, or another copy's verdict was not
    /// in yet.
    VerifierBusy,
    /// The verifier could not judge it yet.
    Unjudged,
    /// The collector has no verifier.
    #[default]
    NoVerifier,
}

/// The carriers a rank holds unverified, by reason, and their shards.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct UnverifiedWhy {
    busy: usize,
    unjudged: usize,
    no_verifier: usize,
    /// Distinct ones; a bundle of several shard frames adds none.
    shards: usize,
}

impl UnverifiedWhy {
    fn count(&mut self, why: HeldUnverified) -> &mut usize {
        match why {
            HeldUnverified::VerifierBusy => &mut self.busy,
            HeldUnverified::Unjudged => &mut self.unjudged,
            HeldUnverified::NoVerifier => &mut self.no_verifier,
        }
    }
}

/// A collected message with its identity ([`message_key`]) for deduplication.
#[derive(Clone)]
struct CollectedMessage {
    data: Vec<u8>,
    hash: [u8; 32],
    /// The one shard frame it carries; `None` for anything else, including a
    /// bundle of several.
    shard: Option<ShardFrame>,
    /// It carries shard frames (reward proofs), one or several.
    proof: bool,
    /// Its shard frames passed the collector's verifier (or that of the public
    /// collector a private proposal copied it from).
    verified: bool,
    /// Why not, for a shard frame carrier that is not.
    unverified_why: HeldUnverified,
    /// It carries a storage epoch proof, which a proposal takes within
    /// [`SEAL_BYTES_PER_PROPOSAL`] and the room every other message leaves.
    seal: bool,
    /// Its share of a rank and of a proposal.
    class: Class,
    /// What it carries, for its rank's fill by kind.
    kind: Kind,
    /// A committee handoff or prover lifecycle operation held in its rank's
    /// reserve ([`HANDOFF_BYTES_PER_RANK`], [`LIFECYCLE_BYTES_PER_RANK`]),
    /// not the room outside it: set as its rank buffer takes it
    /// ([`RankBuffer::add`]).
    reserve: bool,
    /// For a persistent-sector capacity message: its member, and which
    /// precommit it is.
    capacity: Option<CapacityParts>,
    /// This node or an active prover delivered it ([`Provenance::Prover`]),
    /// for the share of held storage epoch proofs it counts toward.
    prover: bool,
    /// For a storage epoch proof: the GLOBAL frame from which execution
    /// refuses it ([`storage_window_end`]). `None` for anything else.
    window_end: Option<u64>,
    /// The seals and settlements its storage epoch proofs carry, a seat
    /// that seals and settles counting twice ([`denser`]).
    seat_halves: usize,
    /// The member each of its storage epoch proofs names, if they name one.
    member: Option<[u8; 32]>,
    /// For a held storage epoch proof: its window end and seats were
    /// checked, not only claimed. It is this node's own, or its sender's
    /// authenticated identity names the member it names
    /// ([`MessageCollector::set_sender_member`]) and committed state shows
    /// that member's seats owing each part it claims
    /// ([`MessageCollector::set_seat_claims`]), checked before the buffers'
    /// lock. Only such a proof drops another before that one's window ends
    /// ([`evict_later_seals`]), keeps its room from one vouched for due
    /// later ([`SealEnds`]), is carried past retention ([`age_ranks`]),
    /// waits for room or passes a wait ([`seal_waiting::SealWaiting`]), and
    /// rides by its window end and, an active prover's, its seats per byte
    /// ([`MessageCollector::snapshot_for_proposal`]): any active prover
    /// could claim a window ending soonest.
    vouched: bool,
    /// For a storage epoch proof the GLOBAL collector files: its seats, for
    /// the window line ([`window_seats::seat_ids`]), read as it is filed.
    seats: window_seats::Seats,
    /// For a held storage epoch proof: the proposals that left it for a
    /// later frame.
    passed: Option<Passed>,
    /// For a held storage epoch proof or a shard frame carrier held
    /// unverified, the share of one sender it counts toward
    /// ([`seal_sender`]); `None` for this node's own.
    sender: Option<[u8; 32]>,
    /// The seats the storage epoch proofs it carries prove ([`seat_identity`]).
    seat_keys: Vec<[u8; 32]>,
    /// Each request's seals and settlements ([`StorageKinds::seat_parts`]).
    seat_parts: Vec<Vec<([u8; 32], u64)>>,
    /// Its storage epoch proofs prove more seats than one proof covers
    /// ([`StorageKinds::too_many_seats`]).
    too_many_seats: bool,
    /// A finalized frame refused it only at that frame's GLOBAL anchor
    /// ([`MessageCollector::mark_deferred`]): it is collected behind every
    /// message not so marked. The mark lives and leaves with the message,
    /// so the buffers bound it.
    deferred: bool,
    /// When it was collected here while this node's shards were halted
    /// ([`MessageCollector::mark_halted`]); `None` for any other. The mark
    /// lives and leaves with the message, as `deferred` does.
    halted_at: Option<Instant>,
    /// For a held storage epoch proof: a GLOBAL proposal refused it for good
    /// ([`MessageCollector::remove_refused`]), and it was sent again since.
    /// It takes only room no other proof needs, and gives it up to any that
    /// does ([`yield_refused`]).
    refused: bool,
    /// The share of a shard mempool's rank it is charged to: the connected
    /// peer that relayed it ([`sender_share`]). `None` for this node's own
    /// messages and in a collector keeping class shares.
    rank_sender: Option<[u8; 32]>,
    /// For a prover lifecycle operation in a collector keeping class shares:
    /// the peer that delivered it ([`sender_share`]). The sender holding the
    /// least of the room kept for such operations goes first in it
    /// ([`take_lifecycle`], [`RankBuffer::displaced_by`]). `None` for this
    /// node's own, one sender like any other.
    lifecycle_sender: Option<[u8; 32]>,
    /// It was carried to a later rank ([`MessageCollector::carry_forward`]):
    /// it counts toward its relay's carried share
    /// ([`CARRIED_MESSAGES_PER_RELAY`]), not the share that relay's
    /// arrivals take.
    carried: bool,
    /// When the collector first took it, from [`ADMISSIONS`]; 0 until
    /// then. A carry or rebase files a record anew in its rank, so its
    /// place there is no age: of the carried records alike in verdict the
    /// oldest leave first by this ([`RankBuffer::evict_carried_over`]).
    admitted: u64,
    /// The digest of each of its operations once a worker accepted every
    /// one's proof here ([`MessageCollector::carry_forward_proven`]); empty
    /// until then.
    proofs: Vec<[u8; 32]>,
    /// The GLOBAL proof lane's digest of `data`, taken once
    /// ([`Self::lane_digest`]).
    lane_digest: std::sync::OnceLock<[u8; 32]>,
}

#[cfg(test)]
thread_local! {
    /// How many messages this thread hashed for the GLOBAL proof lane.
    static LANE_DIGESTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The earlier of two times, or the one there is.
fn earliest(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    a.into_iter().chain(b).min()
}

/// The sequence [`CollectedMessage::admitted`] takes its numbers from.
static ADMISSIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Why a proposal left a held storage epoch proof for a later frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Skip {
    /// Past the proofs' share ([`SEAL_BYTES_PER_PROPOSAL`]), the room every
    /// other message left had none for it.
    SealBudget,
    /// Within the proofs' share, the proposal's byte or item budget had no
    /// room for it.
    ProposalFull,
}

impl Skip {
    fn as_str(self) -> &'static str {
        match self {
            Skip::SealBudget => "seal_budget",
            Skip::ProposalFull => "proposal_full",
        }
    }
}

/// The proposals of this node that left a held storage epoch proof for a
/// later frame ([`MessageCollector::snapshot_for_proposal`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Passed {
    /// The frame of the first.
    first: u64,
    /// The frame of the latest.
    last: u64,
    /// How many frames' proposals did, each counted once.
    proposals: u32,
    /// Why the latest did.
    skip: Skip,
}

impl CollectedMessage {
    fn new(data: Vec<u8>) -> Self {
        Self::keyed(message_key(&data), data)
    }

    /// `data`, whose [`message_key`] is `hash`.
    fn keyed(hash: [u8; 32], data: Vec<u8>) -> Self {
        let mut checks = extract_shard_frame_checks(&data);
        let proof = !checks.is_empty();
        let shard = if checks.len() == 1 {
            checks.pop().map(|c| ShardFrame {
                address: c.address,
                frame: c.frame_number,
                anchor: c.global_frame_number,
                signers: c.signers,
            })
        } else {
            None
        };
        let kinds = storage_kinds(&data);
        let class = if kinds.capacity.is_some() {
            Class::Capacity
        } else if proof || kinds.epoch_proof {
            Class::Reserved
        } else if kinds.kind
            == Kind::Global(quil_execution::global_engine::MessageKindGlobal::CommitteeHandoff)
        {
            Class::Handoff
        } else {
            Class::Other
        };
        Self {
            hash,
            data,
            shard,
            proof,
            verified: false,
            unverified_why: HeldUnverified::default(),
            seal: kinds.seal,
            class,
            kind: kinds.kind,
            reserve: false,
            capacity: kinds.capacity,
            prover: true,
            window_end: kinds.window_end,
            seat_halves: kinds.seat_halves,
            member: kinds.member,
            vouched: false,
            seats: Default::default(),
            passed: None,
            sender: None,
            seat_keys: kinds.seat_keys,
            seat_parts: kinds.seat_parts,
            too_many_seats: kinds.too_many_seats,
            deferred: false,
            halted_at: None,
            refused: false,
            rank_sender: None,
            lifecycle_sender: None,
            carried: false,
            admitted: 0,
            proofs: Vec::new(),
            lane_digest: std::sync::OnceLock::new(),
        }
    }

    /// The GLOBAL proof lane's digest of this message; `None` for one whose
    /// requests are all GLOBAL operations, which the lane never holds: only
    /// an application's operation carries a confidential proof.
    fn lane_digest(&self) -> Option<&[u8; 32]> {
        if matches!(self.kind, Kind::Global(_)) {
            return None;
        }
        Some(self.lane_digest.get_or_init(|| {
            #[cfg(test)]
            LANE_DIGESTS.with(|taken| taken.set(taken.get() + 1));
            crate::admission_verify::digest(&self.data)
        }))
    }

    /// `data`, this message with signers added, charged to the same share.
    fn with_signers(&self, data: Vec<u8>) -> Self {
        let mut copy = Self::new(data);
        if let (Some(parts), Some(held)) = (copy.capacity.as_mut(), &self.capacity) {
            parts.share = held.share;
        }
        // The same message from the same sender: its record carries over.
        copy.rank_sender = self.rank_sender;
        copy.lifecycle_sender = self.lifecycle_sender;
        copy.sender = self.sender;
        copy.unverified_why = self.unverified_why;
        copy.prover = self.prover;
        copy.vouched = self.vouched;
        copy.deferred = self.deferred;
        copy.halted_at = self.halted_at;
        copy.refused = self.refused;
        copy.passed = self.passed;
        copy.carried = self.carried;
        copy.admitted = self.admitted;
        copy.proofs = self.proofs.clone();
        copy
    }

    /// A storage epoch proof that is neither a capacity message (those have
    /// shares of their own) nor a shard proof: a proposal takes it within
    /// [`SEAL_BYTES_PER_PROPOSAL`] and the room left, and the GLOBAL
    /// collector holds such proofs within [`SEAL_BYTES_HELD`] or
    /// [`OTHER_SEAL_BYTES_HELD`].
    fn held_seal(&self) -> bool {
        self.seal && !self.proof && self.capacity.is_none()
    }

    /// A prover lifecycle operation ([`Kind::lifecycle`]) that may take the
    /// room kept for them, in a proposal and in a rank: one over
    /// [`LIFECYCLE_BYTES_PER_OPERATION`] waits with every other message.
    fn lifecycle(&self) -> bool {
        self.kind.lifecycle() && self.data.len() <= LIFECYCLE_BYTES_PER_OPERATION
    }

    /// A held storage epoch proof whose window ended by `frame`, the next
    /// GLOBAL frame to finalize ([`window_ended`]).
    fn window_ended(&self, frame: u64) -> bool {
        self.held_seal() && self.window_end.is_some_and(|end| window_ended(end, frame))
    }

    /// A reserved message counted in a rank's share of unverified ones
    /// ([`UNVERIFIED_PER_RANK`]): a shard frame carrier held unverified.
    /// Held storage epoch proofs are never verified and have shares of
    /// their own.
    fn unverified_reserved(&self) -> bool {
        self.class == Class::Reserved && !self.verified && !self.held_seal()
    }

    /// GLOBAL refuses every request it carries: each is a storage epoch
    /// proof carrying a seat part a frame applied (`applied`), refused
    /// whole. GLOBAL runs a bundle's requests one by one, so a bundle with
    /// any other request, a capacity message included, or a proof of no
    /// applied part, stays. Submits, the drop of applied parts and a
    /// proposal's copy all judge by this ([`AppliedParts::refuses`]).
    fn applied_by(&self, applied: impl Fn(&[u8; 32]) -> bool) -> bool {
        !self.seat_parts.is_empty()
            && self
                .seat_parts
                .iter()
                .all(|parts| parts.iter().any(|(part, _)| applied(part)))
    }

    /// The member whose proofs due at one frame this one may ride ahead of
    /// by its seats per byte ([`denser`]): a proof an active prover
    /// delivered, vouched for ([`Self::vouched`]), of at least
    /// [`SEAT_DENSITY_MIN_BYTES`].
    fn density_member(&self) -> Option<[u8; 32]> {
        self.member.filter(|_| {
            self.vouched
                && self.prover
                && self.sender.is_some()
                && self.data.len() >= SEAT_DENSITY_MIN_BYTES
        })
    }

    /// The window end a proposal takes it by: its own if vouched for
    /// ([`Self::vouched`]), else none, so it rides after every proof
    /// vouched for in its share.
    fn vouched_end(&self) -> u64 {
        self.window_end.filter(|_| self.vouched).unwrap_or(u64::MAX)
    }

    /// A held storage epoch proof in the active provers' share
    /// ([`Self::prover`]) vouched for ([`Self::vouched`]): this node's own,
    /// or one its member delivered with seats that owe it. Only such a
    /// proof waits for room ([`seal_waiting::SealWaiting::refused`]) or
    /// makes passed-over proofs due with it yield ([`evict_later_seals`]).
    fn may_wait(&self) -> bool {
        self.held_seal() && self.prover && self.vouched
    }

    /// A held storage epoch proof no member sends: larger than a proposal's
    /// seal share ([`SEAL_BYTES_PER_PROPOSAL`]; a member's prover keeps each
    /// part under a frame's seal budget, `storage_epoch_batch`), or proving
    /// more seats than one proof covers (a member sends one proof a bundle).
    fn unsendable_seal(&self) -> bool {
        self.held_seal() && (self.data.len() > SEAL_BYTES_PER_PROPOSAL || self.too_many_seats)
    }

    /// A held storage epoch proof larger than a frame's seal budget
    /// (`STORAGE_SEAL_BYTES_PER_FRAME`), up to a proposal's seal share.
    fn oversize_seal(&self) -> bool {
        self.held_seal() && self.data.len() > quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME
    }

    /// An active prover's proof over a frame's seal budget
    /// ([`Self::oversize_seal`]): the collector holds one at a time
    /// ([`SenderSeals::over`]). Other senders' share holds one by its bytes
    /// alone, and one due sooner takes its room ([`evict_later_seals`]).
    fn takes_seal_place(&self) -> bool {
        self.prover && self.oversize_seal()
    }
}

/// A message's class, for its share of a rank ([`RankBuffer::over_share`])
/// and of a proposal ([`MessageCollector::snapshot_for_proposal`]). Shares
/// are local admission and leader policy: they change when a valid message
/// rides a frame, never what GLOBAL accepts. Only the GLOBAL collector keeps
/// shares of a rank ([`MessageCollector::set_class_shares`]): a shard's
/// mempool never receives shard headers or storage epoch proofs, so a reserve
/// there would only take a quarter of its room from transfers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// Shard frame headers and storage epoch (seat) proofs, which rewards and
    /// settlement wait on: each rank keeps room only they may use.
    Reserved,
    /// Persistent-sector capacity messages (precommits and certificates),
    /// capped per rank and per sender. On 2026-11-08 they filled every
    /// archive's rank buffer, and shard headers were refused.
    Capacity,
    /// Committee handoffs (bundles of `committee_handoff` requests only),
    /// which successor committees wait on: once the room outside the
    /// reserve is full, they take their own part of it
    /// ([`HANDOFF_BYTES_PER_RANK`]).
    Handoff,
    /// Anything else.
    Other,
}

/// What a message carries, for a rank's fill by kind in the collector's
/// line refusing submits over class shares: the GLOBAL kind its requests
/// share, several kinds, or none it names (unreadable, empty or unknown).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Kind {
    Global(quil_execution::global_engine::MessageKindGlobal),
    Mixed,
    #[default]
    Other,
}

/// The kinds a rank's fill counts: every GLOBAL kind, mixed and other.
const KINDS: usize = quil_execution::global_engine::MessageKindGlobal::all().len() + 2;

impl Kind {
    /// The kind `bundle`'s requests carry.
    fn of(bundle: &quil_execution::message_envelope::CanonicalMessageBundle) -> Self {
        use quil_execution::global_engine::peek_global_message_kind;
        let mut kinds = bundle.requests.iter().map(|request| {
            request.as_ref().and_then(|request| {
                peek_global_message_kind(&request.inner_type_prefix.to_be_bytes()).ok()
            })
        });
        let Some(Some(first)) = kinds.next() else {
            return Self::Other;
        };
        let mut kind = Self::Global(first);
        for next in kinds {
            match next {
                Some(next) if next == first => {}
                Some(_) => kind = Self::Mixed,
                None => return Self::Other,
            }
        }
        kind
    }

    /// An operation of a prover's lifecycle: it joins, confirms or rejects a
    /// seat, pauses, resumes, leaves, is kicked, or changes its own record.
    /// A bundle of several kinds is none; no sender in this tree makes one of
    /// two lifecycle operations.
    fn lifecycle(self) -> bool {
        use quil_execution::global_engine::MessageKindGlobal as Of;
        matches!(
            self,
            Self::Global(
                Of::ProverJoin
                    | Of::ProverConfirm
                    | Of::ProverReject
                    | Of::ProverPause
                    | Of::ProverResume
                    | Of::ProverLeave
                    | Of::ProverKick
                    | Of::ProverUpdate
                    | Of::SeniorityMerge
            )
        )
    }

    /// Its place in a rank's fill ([`Fill`]).
    fn index(self) -> usize {
        use quil_execution::global_engine::MessageKindGlobal;
        match self {
            Self::Global(kind) => MessageKindGlobal::all()
                .iter()
                .position(|k| *k == kind)
                .unwrap_or(KINDS - 1),
            Self::Mixed => KINDS - 2,
            Self::Other => KINDS - 1,
        }
    }

    /// Its name in a log line.
    fn label(index: usize) -> &'static str {
        use quil_execution::global_engine::MessageKindGlobal;
        match MessageKindGlobal::all().get(index) {
            Some(kind) => kind.label(),
            None if index == KINDS - 2 => "mixed",
            None => "other",
        }
    }
}

/// The kind of the request bundle `data`, as log lines name it
/// (`committee_handoff`, `shard`, ...): `mixed` for several kinds, `other`
/// for an unreadable bundle or one naming no GLOBAL kind.
pub fn message_kind(data: &[u8]) -> &'static str {
    let kind = quil_execution::message_envelope::CanonicalMessageBundle::from_canonical_bytes(data)
        .map_or(Kind::Other, |bundle| Kind::of(&bundle));
    Kind::label(kind.index())
}

/// What a rank holds of each kind ([`Kind`]), as (messages, bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fill([(usize, usize); KINDS]);

impl Default for Fill {
    fn default() -> Self {
        Self([(0, 0); KINDS])
    }
}

impl std::ops::AddAssign for Fill {
    fn add_assign(&mut self, other: Self) {
        for (sum, (count, bytes)) in self.0.iter_mut().zip(other.0) {
            sum.0 += count;
            sum.1 += bytes;
        }
    }
}

impl std::fmt::Display for Fill {
    /// `kind=messages/bytes` for each kind held, most bytes first, or `none`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut held: Vec<(usize, (usize, usize))> = self
            .0
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, (count, _))| *count > 0)
            .collect();
        if held.is_empty() {
            return f.write_str("none");
        }
        held.sort_by_key(|(index, (_, bytes))| (std::cmp::Reverse(*bytes), *index));
        let parts: Vec<String> = held
            .iter()
            .map(|(index, (count, bytes))| format!("{}={count}/{bytes}", Kind::label(*index)))
            .collect();
        f.write_str(&parts.join(","))
    }
}

/// What a GLOBAL proposal left for a later frame of each kind ([`Kind`]), as
/// (messages, bytes, the oldest's age in ranks).
struct Left([(usize, usize, u64); KINDS]);

impl Left {
    /// Count `candidate`, left by a proposal of `rank`.
    fn note(&mut self, rank: u64, candidate: &Candidate) {
        let left = &mut self.0[candidate.2.kind.index()];
        left.0 += 1;
        left.1 += candidate.2.data.len();
        left.2 = left.2.max(rank.saturating_sub(candidate.0));
    }
}

impl std::fmt::Display for Left {
    /// `kind=messages/bytes/ranks` for each kind left, or `none`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let left = self.0.iter().enumerate().filter(|(_, left)| left.0 > 0);
        let parts: Vec<String> = left
            .map(|(index, (count, bytes, age))| {
                format!("{}={count}/{bytes}/{age}", Kind::label(index))
            })
            .collect();
        if parts.is_empty() {
            return f.write_str("none");
        }
        f.write_str(&parts.join(","))
    }
}

/// What a persistent-sector capacity message names.
#[derive(Clone)]
struct CapacityParts {
    /// The member it names.
    member: [u8; 32],
    /// The share of a rank it is charged to: its sender's
    /// ([`capacity_share`]).
    share: [u8; 32],
    /// The precommit of a bundle of one.
    precommit: Option<precommit_copy::Precommit>,
}

/// The storage epoch proofs a bundle carries.
struct StorageKinds {
    /// A request is a storage epoch proof (capacity messages included).
    seal: bool,
    /// A request is a well-formed storage epoch proof that is not a capacity
    /// message.
    epoch_proof: bool,
    /// A request is a capacity message.
    capacity: Option<CapacityParts>,
    /// The earliest end of a well-formed proof's window
    /// ([`storage_window_end`]).
    window_end: Option<u64>,
    /// The seals and settlements its well-formed proofs carry.
    seat_halves: usize,
    /// The member each well-formed proof that is not a capacity message
    /// names, if they all name one.
    member: Option<[u8; 32]>,
    /// If asked for, the seats of its well-formed proofs that are no
    /// capacity messages ([`window_seats::seat_ids`]).
    seats: window_seats::Seats,
    /// The seats its well-formed storage epoch proofs that are not capacity
    /// messages prove ([`seat_identity`]), up to one proof's
    /// (`storage_epoch_proof::MAX_SEATS`).
    seat_keys: Vec<[u8; 32]>,
    /// Each request's seals and settlements ([`seat_part`]), with the end
    /// of each one's window; empty unless every request is a well-formed
    /// storage epoch proof that is no capacity message, all within the
    /// bound of `seat_keys` ([`CollectedMessage::applied_by`]).
    seat_parts: Vec<Vec<([u8; 32], u64)>>,
    /// They prove more seats than that; the rest are not in `seat_keys`.
    too_many_seats: bool,
    /// What the bundle carries ([`Kind::of`]).
    kind: Kind,
}

/// A window ending at `end` has ended by `frame`, the next GLOBAL frame to
/// finalize: no frame from it on can carry a proof due then, as GLOBAL
/// refuses a proof whole from the frame its earliest seat's window ends at
/// ([`storage_window_end`]). False while `frame` is unknown (0). Every check
/// of a held proof's or a seat's window against the next frame goes
/// through it. The memory of applied seat parts forgets a part by the last
/// frame finalized instead ([`AppliedParts::prune`]), so a frame later.
fn window_ended(end: u64, frame: u64) -> bool {
    frame > 0 && end <= frame
}

/// The GLOBAL frame from which execution refuses `proof`: the end of its
/// earliest seat's window. A settlement's window ends as the epoch after the
/// next begins, and a seal's as the epoch it seals begins, the same frame
/// (`storage_epoch_proof::check`).
fn storage_window_end(
    proof: &quil_execution::global_intrinsic::storage_epoch_proof::StorageEpochProof,
) -> Option<u64> {
    use quil_execution::global_intrinsic::storage_seat::settlement_window;
    proof
        .seats
        .iter()
        .flat_map(|seat| {
            let settles = seat.settles.then(|| settlement_window(seat.epoch).1);
            let seals = seat
                .seals
                .then(|| quil_types::consensus::epoch_start_frame(seat.seal_epoch()));
            settles.into_iter().chain(seals)
        })
        .min()
}

/// Read the storage epoch proofs a collected message carries.
fn storage_kinds(data: &[u8]) -> StorageKinds {
    storage_kinds_with(data, false)
}

/// [`storage_kinds`], with their seats if `seats`, up to the message's cap
/// ([`window_seats::seat_ids_cap`]).
fn storage_kinds_with(data: &[u8], seats: bool) -> StorageKinds {
    use quil_execution::global_intrinsic::persistent_storage::capacity_message;
    use quil_execution::global_intrinsic::storage_epoch_proof::{
        StorageEpochProof, MAX_SEATS, TYPE_STORAGE_EPOCH_PROOF,
    };
    let mut kinds = StorageKinds {
        seal: false,
        epoch_proof: false,
        capacity: None,
        window_end: None,
        seat_halves: 0,
        member: None,
        seats: Default::default(),
        seat_keys: Vec::new(),
        seat_parts: Vec::new(),
        too_many_seats: false,
        kind: Kind::Other,
    };
    let Ok(bundle) =
        quil_execution::message_envelope::CanonicalMessageBundle::from_canonical_bytes(data)
    else {
        return kinds;
    };
    kinds.kind = Kind::of(&bundle);
    let only = bundle.requests.len() == 1;
    // Every request so far is a proof whose seat parts were read.
    let mut every_proof = !bundle.requests.is_empty();
    for request in bundle.requests.iter() {
        let Some(request) = request
            .as_ref()
            .filter(|request| request.inner_type_prefix == TYPE_STORAGE_EPOCH_PROOF)
        else {
            every_proof = false;
            continue;
        };
        kinds.seal = true;
        let Ok(proof) = StorageEpochProof::from_canonical_bytes(&request.inner_bytes) else {
            every_proof = false;
            continue;
        };
        if let Some(end) = storage_window_end(&proof) {
            kinds.window_end = Some(kinds.window_end.map_or(end, |held| held.min(end)));
        }
        kinds.seat_halves += proof
            .seats
            .iter()
            .map(|seat| usize::from(seat.seals) + usize::from(seat.settles))
            .sum::<usize>();
        let capacity = capacity_message(&proof);
        every_proof &= !capacity;
        if !capacity {
            kinds.member = match kinds.member {
                _ if !kinds.epoch_proof => Some(proof.member),
                Some(member) if member == proof.member => Some(member),
                _ => None,
            };
            kinds.epoch_proof = true;
            if seats {
                let cap = window_seats::seat_ids_cap(data.len());
                window_seats::seat_ids(&proof, cap, &mut kinds.seats);
            }
            // A bundle of many proofs within a frame's seal budget proves
            // about 190k seats; each held proof's seats are looked up under
            // the buffers' lock ([`SenderSeals::of`]).
            kinds.too_many_seats |= kinds.seat_keys.len() + proof.seats.len() > MAX_SEATS as usize;
            if kinds.too_many_seats {
                every_proof = false;
                continue;
            }
            kinds.seat_keys.extend(
                proof
                    .seats
                    .iter()
                    .map(|seat| seat_identity(&proof.member, seat)),
            );
            kinds.seat_parts.push(
                proof
                    .seats
                    .iter()
                    .flat_map(|seat| seat_parts(&proof.member, seat))
                    .collect(),
            );
        } else if kinds.capacity.is_none() {
            kinds.capacity = Some(CapacityParts {
                member: proof.member,
                share: capacity_share(&proof.member, Sender::Local),
                precommit: if only { single_precommit(&proof) } else { None },
            });
        }
    }
    if !every_proof {
        kinds.seat_parts.clear();
    }
    kinds
}

/// Which precommit a capacity message is: its member, epoch and sector
/// certificate, without when it was signed or its signature. A member signs a
/// new precommit (`signed_at` = its frame) each time it polls, so its copies
/// differ in bytes; GLOBAL records one per certificate, and every other copy
/// executes as a no-op or meets an occupied slot (2026-11-08: about 10
/// precommits per GLOBAL frame from one member with 21 sectors).
fn precommit_identity(
    message: &quil_execution::global_intrinsic::persistent_storage::CapacityMessage,
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"quil/collector/precommit/v1");
    h.update(message.member);
    h.update(message.epoch.to_be_bytes());
    h.update(message.certificate.to_bytes());
    h.finalize().into()
}

/// The precommit `proof` is, if a capacity message and no certificate.
fn single_precommit(
    proof: &quil_execution::global_intrinsic::storage_epoch_proof::StorageEpochProof,
) -> Option<precommit_copy::Precommit> {
    use quil_execution::global_intrinsic::persistent_storage::CapacityMessage;
    let message = CapacityMessage::decode(proof).ok()?;
    message.proof.is_empty().then(|| {
        precommit_copy::Precommit::new(
            precommit_identity(&message),
            message.signed_at,
            message.refused_from(),
        )
    })
}

/// The precommit a bundle of one carries, with the member it names.
fn lone_precommit(data: &[u8]) -> Option<([u8; 32], precommit_copy::Precommit)> {
    use quil_execution::global_intrinsic::persistent_storage::capacity_message;
    use quil_execution::global_intrinsic::storage_epoch_proof::StorageEpochProof;
    use quil_execution::message_envelope::CanonicalMessageBundle;
    if !carries_storage_epoch_proof(data) {
        return None;
    }
    let bundle = CanonicalMessageBundle::from_canonical_bytes(data).ok()?;
    let [Some(request)] = bundle.requests.as_slice() else {
        return None;
    };
    let proof = StorageEpochProof::from_canonical_bytes(&request.inner_bytes).ok()?;
    let precommit = capacity_message(&proof).then(|| single_precommit(&proof))??;
    Some((proof.member, precommit))
}

/// Which seat part a storage epoch proof proves: its member, shard, epoch
/// and parts (sealing, settling). A seat's seal and its settlement may go
/// in proofs of their own, so each is a seat part of its own.
fn seat_identity(
    member: &[u8; 32],
    seat: &quil_execution::global_intrinsic::storage_epoch_proof::SeatProof,
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"quil/collector/seat/v1");
    h.update(member);
    h.update((seat.shard_filter.len() as u64).to_be_bytes());
    h.update(&seat.shard_filter);
    h.update(seat.epoch.to_be_bytes());
    h.update([u8::from(seat.seals), u8::from(seat.settles)]);
    h.finalize().into()
}

/// One seal or one settlement of a seat: its member, shard, which and the
/// epoch it seals or settles. GLOBAL applies each once, and refuses every
/// later proof carrying it ([`MessageCollector::mark_applied`]).
fn seat_part(member: &[u8; 32], shard: &[u8], seals: bool, epoch: u64) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"quil/collector/seat-part/v1");
    h.update(member);
    h.update((shard.len() as u64).to_be_bytes());
    h.update(shard);
    h.update([u8::from(seals)]);
    h.update(epoch.to_be_bytes());
    h.finalize().into()
}

/// The seal of `member`'s seat on `shard` for `epoch` ([`seat_part`]), with
/// the GLOBAL frame its window ends at: the epoch's first.
fn sealed_part(member: &[u8; 32], shard: &[u8], epoch: u64) -> ([u8; 32], u64) {
    (
        seat_part(member, shard, true, epoch),
        quil_types::consensus::epoch_start_frame(epoch),
    )
}

/// The settlement of `member`'s seat on `shard` for `epoch` ([`seat_part`]),
/// with the GLOBAL frame its window ends at ([`storage_window_end`]).
fn settled_part(member: &[u8; 32], shard: &[u8], epoch: u64) -> ([u8; 32], u64) {
    use quil_execution::global_intrinsic::storage_seat::settlement_window;
    (
        seat_part(member, shard, false, epoch),
        settlement_window(epoch).1,
    )
}

/// The seat parts `seat` proves ([`seat_part`]), each with the GLOBAL frame
/// its window ends at.
fn seat_parts(
    member: &[u8; 32],
    seat: &quil_execution::global_intrinsic::storage_epoch_proof::SeatProof,
) -> Vec<([u8; 32], u64)> {
    let seals = seat
        .seals
        .then(|| sealed_part(member, &seat.shard_filter, seat.seal_epoch()));
    let settles = seat
        .settles
        .then(|| settled_part(member, &seat.shard_filter, seat.epoch));
    seals.into_iter().chain(settles).collect()
}

/// The seat parts an applied `change` speaks for, each with the end of its
/// window: the seal or settlement it applied, or both of the epoch a
/// registration restarted.
fn changed_parts(change: &SeatPartChange) -> Vec<([u8; 32], u64)> {
    let (member, shard, epoch) = (&change.member, change.shard.as_slice(), change.epoch);
    match change.kind {
        SeatPartKind::Sealed => vec![sealed_part(member, shard, epoch)],
        SeatPartKind::Settled => vec![settled_part(member, shard, epoch)],
        SeatPartKind::Registered => vec![
            sealed_part(member, shard, epoch),
            settled_part(member, shard, epoch),
        ],
    }
}

/// Seat parts ([`seat_part`]) at most [`APPLIED_PARTS_MAX`] remembered:
/// a part a frame applied is refused until its window ends.
const APPLIED_PARTS_MAX: usize = 1 << 20;

/// A GLOBAL frame this node published ([`MessageCollector::learn_published`]).
pub struct Published<'a> {
    /// The bundles it consumed.
    pub consumed: &'a [Vec<u8>],
    /// The bundles execution skipped.
    pub skipped: &'a [Vec<u8>],
    /// The seat parts execution applied, in order.
    pub seat_parts: &'a [SeatPartChange],
    /// Its frame number and rank, once it is the last frame materialized.
    pub frame: Option<(u64, u64)>,
}

/// What finalized frames did to one seat part ([`AppliedParts`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AppliedPart {
    /// The GLOBAL frame its window ends at: remembered until then.
    end: u64,
    /// The frame that applied it, or that registered its epoch again.
    at: u64,
    /// Applied, so GLOBAL refuses every proof carrying it; `false` once a
    /// later registration restarted its epoch (a tombstone).
    applied: bool,
}

/// The seat parts finalized frames applied or restarted, each until its
/// window ends, at most `max`.
struct AppliedParts {
    parts: HashMap<[u8; 32], AppliedPart>,
    max: usize,
    /// Parts not remembered for the bound: their held proofs still left.
    unremembered: u64,
    /// The GLOBAL epoch whose first part not remembered was warned of
    /// ([`Self::end_overrun`]).
    overrun_warned: Option<u64>,
    /// Parts not remembered since that warning, for its summary.
    overrun_quiet: u64,
    /// Passes over the parts for those whose window ended ([`Self::prune`]).
    #[cfg(test)]
    prunes: u64,
}

impl AppliedParts {
    fn new(max: usize) -> Self {
        Self {
            parts: HashMap::new(),
            max,
            unremembered: 0,
            overrun_warned: None,
            overrun_quiet: 0,
            #[cfg(test)]
            prunes: 0,
        }
    }

    /// Learn `changes`, in the order execution applied them; of two for a
    /// part, the later frame's stands. Returns the parts of `changes` that
    /// stand applied after them. `finalized` is the last frame seen
    /// finalized: parts whose window ended by it make room, looked for at
    /// most once a call. Once a part past the bound pruned each (until
    /// 2026-11-19), a frame's parts at the bound scanned every part each,
    /// holding the submits' lock.
    fn learn(&mut self, changes: &[SeatPartChange], finalized: u64) -> HashSet<[u8; 32]> {
        let mut standing = HashSet::new();
        let mut pruned = false;
        for change in changes {
            let applied = change.kind != SeatPartKind::Registered;
            for (key, end) in changed_parts(change) {
                if self
                    .parts
                    .get(&key)
                    .is_some_and(|known| known.at > change.frame)
                {
                    continue;
                }
                if applied {
                    standing.insert(key);
                } else {
                    standing.remove(&key);
                }
                if !self.parts.contains_key(&key) && self.parts.len() >= self.max {
                    if !pruned {
                        self.prune(finalized);
                        pruned = true;
                    }
                    if self.parts.len() >= self.max {
                        self.unremembered += 1;
                        if self.overrun_warned.is_some() {
                            self.overrun_quiet += 1;
                        } else {
                            let epoch =
                                finalized / quil_types::consensus::epoch_length_frames().max(1);
                            self.overrun_warned = Some(epoch);
                            tracing::warn!(
                                remembered = self.parts.len(),
                                max = self.max,
                                finalized,
                                frame = change.frame,
                                scope = "this node",
                                "applied seat part past the bound this collector remembers: later copies of such parts are held, not refused, until their window ends; more are summarized at the next epoch",
                            );
                        }
                        continue;
                    }
                }
                self.parts.insert(
                    key,
                    AppliedPart {
                        end,
                        at: change.frame,
                        applied,
                    },
                );
            }
        }
        standing
    }

    /// A frame applied `part`, and no later registration restarted it.
    fn is_applied(&self, part: &[u8; 32]) -> bool {
        self.parts.get(part).is_some_and(|known| known.applied)
    }

    /// A finalized frame after `frame` applied `part`, or registered its
    /// epoch again: a proof of it judged by then is to be judged anew.
    fn changed_after(&self, part: &[u8; 32], frame: u64) -> bool {
        self.parts.get(part).is_some_and(|known| known.at > frame)
    }

    /// GLOBAL refuses `message` whole for the parts remembered
    /// ([`CollectedMessage::applied_by`]).
    fn refuses(&self, message: &CollectedMessage) -> bool {
        message.applied_by(|part| self.is_applied(part))
    }

    /// With `frame` finalized in a later epoch than the last warning of a
    /// part not remembered, summarize the parts not remembered since it in
    /// one line; the next one warns again.
    fn end_overrun(&mut self, frame: u64) {
        let epoch = frame / quil_types::consensus::epoch_length_frames().max(1);
        let Some(warned) = self.overrun_warned.filter(|warned| *warned < epoch) else {
            return;
        };
        if self.overrun_quiet > 0 {
            tracing::warn!(
                parts = self.overrun_quiet,
                unremembered = self.unremembered,
                max = self.max,
                epoch = warned,
                scope = "this node",
                "more applied seat parts past the bound this collector remembers since its warning",
            );
        }
        self.overrun_warned = None;
        self.overrun_quiet = 0;
    }

    /// Forget the parts whose window ended by `frame`: a proof of one leaves
    /// anyway ([`MessageCollector::prune_after_finalization`]).
    fn prune(&mut self, frame: u64) {
        #[cfg(test)]
        {
            self.prunes += 1;
        }
        self.parts.retain(|_, known| known.end > frame);
    }
}

/// The share of held storage epoch proofs a proof from `sender` counts
/// toward ([`SEAL_BYTES_PER_SENDER`]): none for this node's own; one for
/// every sender it cannot name, together.
fn seal_sender(sender: Sender<'_>) -> Option<[u8; 32]> {
    let mut h = Sha3_256::new();
    h.update(b"quil/collector/seal-sender/v1");
    match sender {
        Sender::Local => return None,
        Sender::Unidentified => h.update([1]),
        Sender::Peer(peer) => {
            h.update([2]);
            h.update(peer);
        }
    }
    Some(h.finalize().into())
}

/// Where the storage epoch proof with `hash` stands for the waiting proof
/// ([`seal_waiting::Found`]): carried by a finalized frame, `refused` for
/// good, or held at any rank, in the provers' share if any copy is. Read
/// under the buffers' lock, the finalized set's taken after it as a
/// collection takes it, then that of `refused`.
fn seal_found(
    buffers: &HashMap<u64, RankBuffer>,
    finalized: &ConsumedSet,
    refused: &RefusedKeys,
    hash: &[u8; 32],
) -> seal_waiting::Found {
    if finalized.contains(hash) {
        return seal_waiting::Found::Included;
    }
    if refused.keys.contains_key(hash) {
        return seal_waiting::Found::Refused;
    }
    let mut found = seal_waiting::Found::Absent;
    for prover in buffers.values().filter_map(|b| b.held_prover(hash)) {
        found = seal_waiting::Found::Held { prover };
        if prover {
            break;
        }
    }
    found
}

/// How a share-full line names `sender`.
fn sender_label(sender: Sender<'_>) -> String {
    match sender {
        Sender::Local => "local".into(),
        Sender::Unidentified => "unidentified".into(),
        Sender::Peer(peer) => hex::encode(peer),
    }
}

/// Least time between two lines about storage epoch proofs refused past
/// their window ([`LateSeals`]).
const LATE_SEAL_LINE_EVERY: Duration = Duration::from_secs(60);

/// A storage epoch proof refused past its window, for the line.
struct LateSeal {
    /// The member its proofs name, if they all name one and the proof may
    /// wait ([`CollectedMessage::may_wait`]): this node's own proof or
    /// that member's.
    member: Option<[u8; 32]>,
    /// Who delivered it ([`sender_label`]).
    sender: String,
    /// The end of its window ([`CollectedMessage::window_end`]).
    window_end: u64,
    /// The next GLOBAL frame to finalize as it arrived.
    frame: u64,
}

/// Storage epoch proofs refused past their window ([`Refusal::WindowEnded`])
/// since the last line, and when that line was logged.
#[derive(Default)]
struct LateSeals {
    refused: u64,
    /// Of `refused`, those from this node or active provers.
    provers: u64,
    latest: Option<LateSeal>,
    logged: Option<Instant>,
}

impl LateSeals {
    /// Count one refusal at `now`, `prover` if from this node or an active
    /// prover.
    fn note(&mut self, now: Instant, prover: bool, late: LateSeal) {
        self.refused += 1;
        self.provers += u64::from(prover);
        self.latest = Some(late);
        self.report(now);
    }

    /// The line for the proofs refused since the last one, if one is due:
    /// the first at once, then at most one per [`LATE_SEAL_LINE_EVERY`]. The
    /// node's timers call this ([`MessageCollector::report_counts_left`]),
    /// so the last count is logged after they stop, finalizations or not.
    /// Returns the counts logged, as (refused, provers).
    fn report(&mut self, now: Instant) -> Option<(u64, u64)> {
        if self.refused == 0
            || self
                .logged
                .is_some_and(|at| now.saturating_duration_since(at) < LATE_SEAL_LINE_EVERY)
        {
            return None;
        }
        let since_secs = self
            .logged
            .replace(now)
            .map(|at| now.saturating_duration_since(at).as_secs());
        let latest = self.latest.take();
        let (refused, provers) = (
            std::mem::take(&mut self.refused),
            std::mem::take(&mut self.provers),
        );
        let latest = latest.as_ref();
        tracing::info!(
            refused,
            provers,
            since_secs,
            latest_member = latest
                .and_then(|l| l.member)
                .map(hex::encode)
                .unwrap_or_default(),
            latest_sender = latest.map(|l| l.sender.as_str()).unwrap_or_default(),
            latest_window_end = latest.map_or(0, |l| l.window_end),
            latest_frame = latest.map_or(0, |l| l.frame),
            scope = "the sender",
            action = "none on this node: GLOBAL refuses these proofs, so their senders are told \
                      so and not to send them again; a member named here sent its own proofs \
                      too late; with no member named, latest_sender delivered them late",
            "message collector: refused storage epoch proofs that arrived after their window \
             ended; refused counts those since the previous line (since_secs, empty at the \
             first), provers those of them from active provers, at most one line a minute; the \
             latest came from latest_sender, latest_member when that member or this node \
             sent its own proof (empty otherwise), and its window ended at frame \
             latest_window_end, by latest_frame, the next frame to finalize"
        );
        Some((refused, provers))
    }
}

/// Who delivered a message, for the share of a rank its capacity message is
/// charged to ([`capacity_share`]).
#[derive(Clone, Copy)]
enum Sender<'a> {
    /// This node itself.
    Local,
    /// A sender the receiving node cannot name.
    Unidentified,
    /// A peer by its authenticated identity: a TLS client key or a gossip
    /// signer, which no other sender can claim.
    Peer(&'a [u8]),
}

/// The share of a rank a capacity message naming `member` is charged to
/// ([`CAPACITY_MESSAGES_PER_MEMBER`]): `sender`'s, whatever members its
/// messages name. Nothing verified the name yet, so with a share for each
/// one a sender had as many as it made up. Senders the node cannot name
/// have one share together, as nothing tells them apart; no member's node
/// sends its capacity messages that way. This node's own messages, which a
/// proposal's copy files too, have a share per member.
fn capacity_share(member: &[u8; 32], sender: Sender<'_>) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"quil/collector/capacity-share/v1");
    match sender {
        Sender::Local => {
            h.update([0]);
            h.update(member);
        }
        Sender::Unidentified => h.update([1]),
        Sender::Peer(peer) => {
            h.update([2]);
            h.update(peer);
        }
    }
    h.finalize().into()
}

/// The share of a shard mempool's rank a message from `sender` is charged
/// to ([`SENDER_MESSAGES_PER_RANK`]): one per connected peer, and one for
/// every sender the node cannot name. This node's own messages are not
/// charged.
fn sender_share(sender: Sender<'_>) -> Option<[u8; 32]> {
    let mut h = Sha3_256::new();
    h.update(b"quil/collector/sender-share/v1");
    match sender {
        Sender::Local => return None,
        Sender::Unidentified => h.update([1]),
        Sender::Peer(peer) => {
            h.update([2]);
            h.update(peer);
        }
    }
    Some(h.finalize().into())
}

/// Whether `data` is a bundle carrying a persistent-sector capacity message.
pub(crate) fn carries_capacity_message(data: &[u8]) -> bool {
    storage_kinds(data).capacity.is_some()
}

/// The identity of a message for deduplication and consumption: a bundle's
/// requests without its timestamp, so a copy of the same requests sent again
/// (a seal republished every minute, a header resent) is the same message and
/// leaves with it. Nothing executes the timestamp. Anything else is its bytes.
/// A bundle not in its canonical encoding has the key of the one it decodes
/// to, so only [`admission_key`] decides what is held.
pub(crate) fn message_key(data: &[u8]) -> [u8; 32] {
    use quil_execution::message_envelope::CanonicalMessageBundle;
    match CanonicalMessageBundle::from_canonical_bytes(data) {
        Ok(mut bundle) => {
            bundle.timestamp = 0;
            bundle
                .to_canonical_bytes()
                .map_or_else(|_| sha256(data), |bytes| sha256(&bytes))
        }
        Err(_) => sha256(data),
    }
}

/// [`message_key`] of a message to admit, or `None` for a bundle that does not
/// re-encode to its own bytes: bytes after its timestamp, or after a request's
/// payload within the request's length. No GLOBAL leader carries one
/// (`GlobalLeaderProvider::prove_next_state`), and every node encodes bundles
/// canonically. The encoding the key is taken over is the one compared, so the
/// check costs one comparison more than the key.
fn admission_key(data: &[u8]) -> Option<[u8; 32]> {
    use quil_execution::message_envelope::CanonicalMessageBundle;
    let Ok(mut bundle) = CanonicalMessageBundle::from_canonical_bytes(data) else {
        return Some(sha256(data));
    };
    // The key's encoding differs from the bundle's own only in the timestamp,
    // its last eight bytes.
    bundle.timestamp = 0;
    let bytes = bundle.to_canonical_bytes().ok()?;
    let body = bytes.len() - std::mem::size_of::<i64>();
    (bytes.len() == data.len() && bytes[..body] == data[..body]).then(|| sha256(&bytes))
}

/// Maximum number of finalized message hashes retained for the
/// "already-included-in-a-finalized-frame" reject set. Bounded FIFO so
/// the set can't grow without limit; sized well above the per-frame cap
/// times the consensus depth so a message can't be re-collected before
/// it ages out.
const MAX_FINALIZED_HASHES: usize = 8192;

/// Maximum number of skipped message hashes retained
/// ([`MessageCollector::mark_skipped`]), in a FIFO of their own: a skipped
/// bundle costs its sender nothing, so a flood of them evicts only other
/// skipped hashes, never one a finalized frame took.
const MAX_SKIPPED_HASHES: usize = 8192;

/// Shard frames of one shard a finalized frame carried that the collector
/// remembers ([`MessageCollector::mark_finalized`]): the newest this many. A
/// header rides GLOBAL at most `STORAGE_ANCHOR_LOCKSTEP_WINDOW` frames after
/// its anchor, and a leader carries one frame per shard.
const INCLUDED_FRAMES_KEPT: usize = 64;

/// Bounded FIFO set of message hashes already included in a finalized
/// frame. New `add_message` / `collect_for_rank` skip these so a message
/// consumed by a finalized frame is never re-proposed.
struct FinalizedSet {
    set: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
    cap: usize,
    /// Its name and what a drop from it means, for its line. `None`: old
    /// entries leave in normal running.
    full: Option<(&'static str, &'static str)>,
}

impl FinalizedSet {
    fn new(cap: usize, full: Option<(&'static str, &'static str)>) -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            cap,
            full,
        }
    }

    fn contains(&self, h: &[u8; 32]) -> bool {
        self.set.contains(h)
    }

    fn insert(&mut self, h: [u8; 32]) {
        if self.set.insert(h) {
            self.order.push_back(h);
            if self.order.len() > self.cap {
                if let Some(old) = self.order.pop_front() {
                    self.set.remove(&old);
                }
                if let Some((table, check)) = self.full {
                    crate::bounded_warn::note_full(table, self.cap, check);
                }
            }
        }
    }

    fn remove(&mut self, h: &[u8; 32]) {
        if self.set.remove(h) {
            self.order.retain(|held| held != h);
        }
    }
}

/// The messages the collector consumed: those a finalized frame took
/// ([`MessageCollector::mark_finalized`]) and those it skipped
/// ([`MessageCollector::mark_skipped`]), each in its own bounded FIFO. A
/// message in either is never re-collected or re-accepted.
struct ConsumedSet {
    taken: FinalizedSet,
    skipped: FinalizedSet,
}

impl ConsumedSet {
    fn new() -> Self {
        Self {
            taken: FinalizedSet::new(MAX_FINALIZED_HASHES, None),
            skipped: FinalizedSet::new(
                MAX_SKIPPED_HASHES,
                Some((
                    "skipped message hashes",
                    "many messages frames skip: a forgotten one sent again is pooled again",
                )),
            ),
        }
    }

    fn contains(&self, h: &[u8; 32]) -> bool {
        self.taken.contains(h) || self.skipped.contains(h)
    }

    fn insert(&mut self, h: [u8; 32]) {
        self.taken.insert(h);
    }

    fn insert_skipped(&mut self, h: [u8; 32]) {
        self.skipped.insert(h);
    }
}

/// Outcome of adding a message to a [`RankBuffer`].
#[derive(Debug)]
enum AddOutcome {
    Added,
    Duplicate,
    /// The per-rank count/byte cap is full — message rejected (not retained).
    Full,
}

/// Per-rank caps. Without these an attacker floods DISTINCT payloads (vary one
/// byte to defeat the SHA-256 dedup) at the current rank — each retained until
/// the rank ages out — a memory-amplification DoS (submit paths accept up to
/// 64 MiB/msg on :8340). A leader can only pack ~15 MiB into one proposal anyway,
/// so retaining far more than that is pointless; these bound the buffer while
/// staying well above any legitimate per-rank volume.
const MAX_MESSAGES_PER_RANK: usize = 65_536;
const MAX_BYTES_PER_RANK: usize = 64 * 1024 * 1024;

/// The share of a shard mempool's rank the messages one connected peer
/// relayed may hold ([`sender_share`]). Without it one peer could fill a
/// rank alone, and the rank refused every other peer's bundles. An eighth:
/// a node's gossip mesh for a topic holds 6 to 12 peers, and one peer may
/// still relay about half of what a proposal takes. The share bounds what a
/// flooder's own neighbours take from it; a flood honest peers relay is
/// bounded by its publisher's budget at the mesh, before they relay it. That
/// budget has two limits: a flood signed by a fresh key per message passes
/// it, and one peer relaying one publisher's flood fills its share here in
/// the eighth window of a rank that does not advance, such as a stalled
/// shard's, or by bytes in the sixth if the flood also replays the
/// publisher's old submissions in each. A peer's first bundle in a rank goes in whatever its size up to
/// what gossip carries ([`allowance_takes`]), so no bundle gossip carries is
/// refused at every rank. The GLOBAL collector keeps class shares instead.
const SENDER_MESSAGES_PER_RANK: usize = MAX_MESSAGES_PER_RANK / 8;
const SENDER_BYTES_PER_RANK: usize = MAX_BYTES_PER_RANK / 8;

/// The records carried to a rank ([`MessageCollector::carry_forward`]) one
/// connected peer relayed may hold, apart from its share of arrivals: a
/// confidential bundle routed to another shard is carried, unverified, until
/// its fallback, and charged to the share of its relay's arrivals it held
/// that relay's next bundles out for hours. Past either bound the relay's
/// carried records leave in [`RankBuffer::evict_carried_over`]'s order,
/// unverified ones first. The bytes hold one bundle as large as gossip
/// carries ([`MAX_SUBMISSION_BYTES`]); a regular node held at most 36
/// bundles back at once (2026-11-15/16).
const CARRIED_MESSAGES_PER_RELAY: usize = 512;
const CARRIED_BYTES_PER_RELAY: usize = MAX_SUBMISSION_BYTES;

/// What the carried records of all relays may hold of a rank together
/// ([`CARRIED_MESSAGES_PER_RELAY`]). Past either bound the rank's carried
/// records leave in the same order, whichever relay they came through: relays each
/// within their carried share otherwise filled the rank for a whole hold,
/// and every bundle arriving there was refused. Half the rank's bytes is two
/// relays' full carried shares, so no one relay's is all of it, and leaves
/// arrivals the other half, four relays' full shares
/// ([`SENDER_BYTES_PER_RANK`]). A quarter of its count is 32 relays' full
/// carried shares.
const CARRIED_MESSAGES_PER_RANK: usize = MAX_MESSAGES_PER_RANK / 4;
const CARRIED_BYTES_PER_RANK: usize = MAX_BYTES_PER_RANK / 2;
const _: () = assert!(
    2 * CARRIED_BYTES_PER_RELAY <= CARRIED_BYTES_PER_RANK
        && CARRIED_BYTES_PER_RANK + 4 * SENDER_BYTES_PER_RANK <= MAX_BYTES_PER_RANK
        && CARRIED_MESSAGES_PER_RELAY < CARRIED_MESSAGES_PER_RANK
);

/// The largest submission a shard's topics carry: gossip's bound on a
/// message. Legal bundles reach megabytes (a vertex add holds up to 5 MiB),
/// so a share bounded below this would refuse some at every rank.
pub const MAX_SUBMISSION_BYTES: usize = quil_p2p::protocol::MAX_MESSAGE_SIZE;

/// Whether an allowance holding `count` submissions of `bytes` takes one more
/// of `len` bytes under `max_count` and `max_bytes`: the one rule for a peer's
/// share of a rank, a publisher's window at the mesh and this node's pace of
/// its own submissions. None over [`MAX_SUBMISSION_BYTES`] is taken. An empty
/// allowance that may hold one over its bytes (`oversized`) takes one of any
/// size up to that, so no legal bundle is refused at every rank or window,
/// and it then holds no other.
pub fn allowance_takes(
    count: usize,
    bytes: usize,
    len: usize,
    max_count: usize,
    max_bytes: usize,
    oversized: bool,
) -> bool {
    len <= MAX_SUBMISSION_BYTES
        && count < max_count
        && (bytes.saturating_add(len) <= max_bytes || (oversized && count == 0))
}

/// Room in each rank of the GLOBAL collector only [`Class::Reserved`]
/// messages (shard frame headers and storage epoch proofs) may use, so a
/// flood of any other class cannot refuse them. A rank holds about one header
/// per shard and storage epoch proofs of about 0.5-0.75 MB each. The proofs
/// are held across all ranks within their shares ([`SEAL_BYTES_HELD`],
/// [`OTHER_SEAL_BYTES_HELD`]) and one rank may hold all of them, so the room
/// covers both shares and the headers' room beside them. A quarter
/// of the rank (16 MiB) no longer did once the shares grew to 22 MiB
/// (2026-11-15): with both full beside a flood, every header was refused.
/// It also holds the committee handoffs' part ([`HANDOFF_BYTES_PER_RANK`])
/// and the prover lifecycle operations' ([`LIFECYCLE_BYTES_PER_RANK`])
/// beside them. The other classes keep 33 MiB, nearly three proposals'
/// worth.
const RESERVED_MESSAGES_PER_RANK: usize =
    MAX_MESSAGES_PER_RANK / 4 + HANDOFF_MESSAGES_PER_RANK + LIFECYCLE_MESSAGES_PER_RANK;
const RESERVED_BYTES_PER_RANK: usize =
    (28 << 20) + HANDOFF_BYTES_PER_RANK + LIFECYCLE_BYTES_PER_RANK;

/// The part of a rank's reserved room committee handoffs ([`Class::Handoff`])
/// may hold once the room outside the reserve is full. Successor committees
/// wait on each closing committee's handoff; at each epoch boundary every
/// closing member sends one. On 2026-11-29, 656 of 665 refusals of an
/// archive's boundary burst were the room outside the reserve full while
/// the reserve had room, and each refused handoff waited about 30 s for a
/// resend. The reserve grows by this part, so the room shard frame headers
/// and storage epoch proofs keep is unchanged. While prover lifecycle
/// operations leave theirs idle ([`LIFECYCLE_BYTES_PER_RANK`]), handoffs may
/// hold it too, until one arrives that needs it
/// ([`RankBuffer::displaced_by`]): with both and the room outside the
/// reserve, a rank holds the largest burst measured, 646 handoffs of 37.7 MB
/// together.
const HANDOFF_MESSAGES_PER_RANK: usize = 1024;
const HANDOFF_BYTES_PER_RANK: usize = 2 << 20;

/// The part of a rank's reserved room prover lifecycle operations
/// ([`CollectedMessage::lifecycle`]) may hold once the room outside the
/// reserve is full: what a proposal keeps for them
/// ([`LIFECYCLE_BYTES_PER_PROPOSAL`]), so other messages filling a rank
/// refuse none a proposal has room for. The reserve grows by it, as by the
/// handoffs' part. Once it is full, an operation takes the place of the
/// newest of the sender holding the most of what ran out, messages or bytes,
/// if its own sender then holds less of that ([`RankBuffer::displaced_by`]).
const LIFECYCLE_MESSAGES_PER_RANK: usize = 1024;
const LIFECYCLE_BYTES_PER_RANK: usize = LIFECYCLE_BYTES_PER_PROPOSAL;

/// What of a rank's reserved room only verified shard frame headers may
/// use, with both shares of held storage epoch proofs, the share of
/// unverified carriers, the committee handoffs' part and the prover
/// lifecycle operations' full. Headers keep 6 MiB beside the proofs, what they
/// kept before the shares grew (16 MiB less 6 and 4 MiB), the unverified
/// share ([`UNVERIFIED_BYTES_PER_RANK`]) and this floor; their count, the
/// reserved count less the held proofs' places, the unverified share and
/// those two parts.
/// The floor's bytes hold about 99 headers of median size; its count, 48
/// a shard at the most shards seen producing at once (164).
const VERIFIED_HEADERS_PER_RANK: usize = 8000;
const VERIFIED_HEADER_BYTES_PER_RANK: usize = 2 << 20;
const _: () = assert!(
    SEAL_BYTES_HELD
        + OTHER_SEAL_BYTES_HELD
        + UNVERIFIED_BYTES_PER_RANK
        + VERIFIED_HEADER_BYTES_PER_RANK
        + HANDOFF_BYTES_PER_RANK
        + LIFECYCLE_BYTES_PER_RANK
        <= RESERVED_BYTES_PER_RANK
);
const _: () = assert!(
    SEALS_HELD
        + OTHER_SEALS_HELD
        + UNVERIFIED_PER_RANK
        + VERIFIED_HEADERS_PER_RANK
        + HANDOFF_MESSAGES_PER_RANK
        + LIFECYCLE_MESSAGES_PER_RANK
        <= RESERVED_MESSAGES_PER_RANK
);

/// Shard frame carriers a rank holds unverified
/// ([`CollectedMessage::unverified_reserved`]), and their bytes. A busy
/// verifier, or one that cannot judge a frame yet, holds an active
/// prover's unverified, and a collector with no verifier holds every one.
/// Each is held until a verified copy supersedes it, a finalized frame
/// carries it, a proposal refuses it or its rank ages out; a header
/// forged ahead of its shard's tip is never superseded. Held without a
/// bound, one active prover's forged headers filled a rank's count and
/// refused every shard header at it (until 2026-11-23). Past either bound
/// a carrier is refused retryably as a full rank, and the next rank starts
/// a fresh count. Mainnet, 2026-11-09 to 2026-11-23: at most 164 shards
/// produced; GLOBAL frames carried at most 142.7 headers (averaged over
/// 30 frames); 4,403 headers in 56 frames weighed 21.1 KB at the median
/// and 31 KB at p99, at most 34.8 KB. The count holds about 50 copies a
/// shard; the bytes one copy a shard at the median size, 1.2 times over,
/// and 0.8 at p99.
///
/// A collector with no verifier (one that feeds no GLOBAL proposal it
/// verifies) labels every sender an active prover and holds every header
/// unverified, so these bounds are all its header room. They bound what
/// senders hold there, but do not keep its room from them: peer keys
/// anyone can mint each fill one sender's share ([`UNVERIFIED_PER_SENDER`]).
/// That ends once the collector has a verifier.
const UNVERIFIED_PER_RANK: usize = 8192;
const UNVERIFIED_BYTES_PER_RANK: usize = 4 << 20;

/// The shard frame carriers one sender ([`seal_sender`]: none for this
/// node's own, one share for every sender it cannot name) has held
/// unverified at a rank, and their bytes: an eighth of the rank's, so
/// eight colluding active provers are the fewest that fill it. The count
/// is four times the most workers one peer was seen to run (255); the
/// bytes hold 24 headers of median size.
const UNVERIFIED_PER_SENDER: usize = UNVERIFIED_PER_RANK / 8;
const UNVERIFIED_BYTES_PER_SENDER: usize = UNVERIFIED_BYTES_PER_RANK / 8;

/// The share of a rank persistent-sector capacity messages may hold. A
/// certificate is about 800 KB, so this holds about 20, four times what a
/// proposal takes ([`CAPACITY_BYTES_PER_PROPOSAL`]); the rest are refused
/// retryably and their senders resend them.
const CAPACITY_MESSAGES_PER_RANK: usize = 4096;
const CAPACITY_BYTES_PER_RANK: usize = MAX_BYTES_PER_RANK / 4;

/// What the capacity messages from senders that are no known active prover
/// may hold of that share: half, so identities anyone can make leave active
/// provers the rest. A member still joining, or whose registration this
/// node has not seen, sends within this half.
const OTHER_CAPACITY_MESSAGES_PER_RANK: usize = CAPACITY_MESSAGES_PER_RANK / 2;
const OTHER_CAPACITY_BYTES_PER_RANK: usize = CAPACITY_BYTES_PER_RANK / 2;

/// The share of a rank one sender's capacity messages may hold, whatever
/// members they name ([`capacity_share`]): 64 precommits or about five
/// certificates. A member's node sends its own messages only: about 10
/// precommits a GLOBAL frame with 21 sectors (2026-11-08), and 36
/// certificates in an hour, one in about five frames (2026-11-22).
const CAPACITY_MESSAGES_PER_MEMBER: usize = 64;
const CAPACITY_BYTES_PER_MEMBER: usize = 4 << 20;

/// What one proposal copies of capacity messages, after every other message
/// and storage epoch proof: about two certificates and their precommits. A
/// certificate costs a leader a STARK verification and a precommit a BLS one,
/// within the validation budget every other message shares (2026-11-08: a
/// leader validated 220 and deferred 843).
const CAPACITY_MESSAGES_PER_PROPOSAL: usize = 256;
const CAPACITY_BYTES_PER_PROPOSAL: usize = 2 << 20;

/// One in this many proposals takes capacity messages from other senders
/// ahead of active provers', up to half of what it takes
/// ([`capacity_order`]): a message is held for 10 finalized frames, so each
/// meets at least two such proposals.
const OTHER_CAPACITY_EVERY: u64 = 4;

/// Bytes of storage epoch proofs a GLOBAL proposal takes ahead of shard
/// proofs beyond their floor, other messages left waiting and capacity
/// messages ([`MessageCollector::snapshot_for_proposal`]); past it a proof
/// rides only in the room every other message leaves. Twice
/// `STORAGE_SEAL_BYTES_PER_FRAME`, which stays the bound on one proof: at
/// 4 MiB a frame, one epoch boundary's settlements took 10-25 minutes to
/// ride while archives refused most sends for room (2026-11-15). No voter
/// or executor bounds a frame's proof bytes, only its encoded size
/// (`MAX_GLOBAL_FRAME_BYTES`), so this is leader policy: a leader of an
/// older build carries 4 MiB, and frames of either build pass every vote.
pub(crate) const SEAL_BYTES_PER_PROPOSAL: usize = 8 << 20;

/// What a GLOBAL proposal keeps of its bytes for active provers' held
/// storage epoch proofs, as far as they need it, whatever other messages
/// wait: the largest proof a member sends (`STORAGE_SEAL_BYTES_PER_FRAME`),
/// so the one due soonest always fits. At most a third of the proposal's.
const SEAL_FLOOR_PER_PROPOSAL: usize = quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME;

/// That floor while active provers' committee handoffs wait for the same
/// proposal: four proofs of about 0.65 MB, or the one due soonest if it is
/// larger. Beside it and the shard proofs' floor, an epoch boundary's 646
/// handoffs (37.7 MB) ride in seven frames, three before the first of them
/// ages out; beside 4 MiB they took ten.
const SEAL_FLOOR_BESIDE_HANDOFFS: usize = 11 << 18;

/// What a GLOBAL proposal keeps of its bytes for prover lifecycle operations
/// ([`CollectedMessage::lifecycle`]), as far as they need it, whatever other
/// messages wait: thousands of them, as each weighs a few hundred bytes. At
/// most a twelfth of the proposal's.
const LIFECYCLE_BYTES_PER_PROPOSAL: usize = 1 << 20;

/// The largest prover lifecycle operation that may take that room, or a
/// rank's ([`LIFECYCLE_BYTES_PER_RANK`]).
const LIFECYCLE_BYTES_PER_OPERATION: usize = LIFECYCLE_BYTES_PER_PROPOSAL / 4;

/// A message over this many bytes, a proof aside, goes behind every smaller
/// one in a GLOBAL proposal: ahead of them, one took the room of all.
const LARGE_MESSAGE_BYTES: usize = 1 << 20;

/// Bytes of storage epoch proofs ([`CollectedMessage::held_seal`]) from this
/// node and active provers the GLOBAL collector holds across all its ranks:
/// what two of this archive's own frames carry. A sender stops resending a
/// proof once one archive accepts it, so a proof only this archive took
/// rides only a frame this archive leads. A held proof whose window ends
/// within [`carry_lead_frames`] stays until a frame carries it, one vouched due
/// sooner takes its room or its window ends
/// ([`MessageCollector::prune_after_finalization`]); GLOBAL leaders take
/// turns, so in a committee of up to five archives this one leads at least
/// two of every ten frames, and two frames carry at least
/// 2 × ([`SEAL_BYTES_PER_PROPOSAL`] − 1 MiB) of proofs under 1 MiB each
/// (`STORAGE_SEAL_BYTES_PER_FRAME`). A proposal takes the held proof whose
/// window ends soonest first, and of those first the ones an earlier
/// proposal passed over, oldest first, so each one accepted rides in turn;
/// when the share is full, a proof vouched due sooner takes the room
/// of those whose windows end latest ([`evict_later_seals`]), and the rest
/// are refused retryably and their senders resend them. Held without
/// a limit, during each epoch's proof wave they filled every rank buffer to
/// its byte cap and held up to about 500 MB, while ten frames carry 40 MiB:
/// most aged out after their senders had been told they were accepted, and
/// submits of every kind were refused (2026-11-09). Held up to what ten
/// frames of one leader carry, a third of the proofs accepted aged out when
/// four archives led in turn.
const SEAL_BYTES_HELD: usize = 2 * (SEAL_BYTES_PER_PROPOSAL - (1 << 20));

/// Bytes of storage epoch proofs from any other sender (a peer this node does
/// not know as an active prover) the GLOBAL collector holds across all its
/// ranks, apart from [`SEAL_BYTES_HELD`]: one proposal's seal share. A proposal
/// takes them after the provers' proofs, so they neither refuse nor delay
/// one, and they ride the first frame the provers' proofs leave room in. A
/// prover's own copy of one moves it to the provers' share.
const OTHER_SEAL_BYTES_HELD: usize = SEAL_BYTES_PER_PROPOSAL;
// It holds two proofs over a frame's seal budget at no time, so it keeps
// no place for one: one due sooner takes the room of one due later.
const _: () =
    assert!(2 * (quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME + 1) > OTHER_SEAL_BYTES_HELD);

/// What the held storage epoch proofs one sender delivered may take of
/// [`SEAL_BYTES_HELD`] and [`OTHER_SEAL_BYTES_HELD`] together, across all
/// ranks: half of what a frame carries (`STORAGE_SEAL_BYTES_PER_FRAME`) and
/// a seventh of the provers' share. Proofs carry no signature and are not
/// verified on arrival, so without it one sender's distinct proofs filled
/// the share and every member's proof was refused until this archive's
/// frames dropped them. It stays a fixed size as the shares grow
/// ([`SEAL_BYTES_PER_PROPOSAL`]): they grew to hold more members' proofs at
/// an epoch boundary, not more of one sender's. A sender holding none is
/// held one proof up to what a frame carries, above this share, so a
/// member's largest proof is never refused for good. One proof larger than
/// that, up to a proposal's seal share, is held from a sender holding
/// none, one at a time from active provers
/// ([`CollectedMessage::takes_seal_place`]) and one in other senders'
/// share by its bytes: a proposal still carries it
/// (`MAX_GLOBAL_FRAME_BYTES` bounds a frame, not its proofs), so refusing
/// it for good would halt it. Another active prover's waits, refused
/// retryably, until it leaves, and another sender's proof never keeps a
/// member's out; with it, three colluding active provers are the fewest
/// that fill the provers' share (four without). A
/// proof over a proposal's seal share is refused for good
/// ([`CollectedMessage::unsendable_seal`]). The rest are refused retryably
/// and their senders resend them every 5 to 60 seconds until their windows
/// end; each is held once the sender's earlier ones ride a frame, fail the
/// leader's validation or age out. This share binds by design: one
/// member's live peak was 7.65 MB in six proofs within 60 seconds and
/// 20.9 MB in fifteen within 80 frames (2026-11-16), held in parts as
/// each finalized frame carries the earlier ones.
const SEAL_BYTES_PER_SENDER: usize = quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME / 2;
const _: () = assert!(SEAL_BYTES_PER_SENDER <= SEAL_BYTES_HELD / 3);
// One proof over a frame's seal budget and one sender's largest leave the
// provers' share room for a member's settlement proof (about 0.82 MB).
const _: () = assert!(
    SEAL_BYTES_PER_PROPOSAL + quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME + (1 << 20)
        <= SEAL_BYTES_HELD
);
/// Bytes of a share of held storage epoch proofs per proof it holds: each
/// share holds one proof per this many of its bytes. The smallest proof a
/// member sends, a native proof of one leaf, is about 190 KB, so a
/// member's proofs fill a share's bytes before its count.
const SEAL_PLACE_BYTES: usize = 128 << 10;

/// The held storage epoch proofs one sender delivered, in all: one per
/// [`SEAL_PLACE_BYTES`] of its share. Its bytes bind first, at ten of a
/// member's smallest proofs, and this never binds; a fixed eight bound
/// first at 1.5 MB of native proofs (2026-11-16).
const SEALS_PER_SENDER: usize = SEAL_BYTES_PER_SENDER / SEAL_PLACE_BYTES;

/// The held storage epoch proofs [`SEAL_BYTES_HELD`] and
/// [`OTHER_SEAL_BYTES_HELD`] hold, in all: one per [`SEAL_PLACE_BYTES`] of
/// each, as a sender's ([`SEALS_PER_SENDER`]), so a member's proofs fill
/// their bytes first. Held proofs are reserved messages, which no class
/// share of a rank counts, and one decodes at about a hundred bytes: bound
/// by bytes alone, a rank's count of them from signer keys anyone can mint
/// refused every shard header at that rank.
const SEALS_HELD: usize = SEAL_BYTES_HELD / SEAL_PLACE_BYTES;
const OTHER_SEALS_HELD: usize = OTHER_SEAL_BYTES_HELD / SEAL_PLACE_BYTES;

/// How often held storage epoch proofs dropped without riding a frame are
/// summarized ([`MessageCollector::note_seal_drops`]).
const SEALS_AGED_OUT_LOG_EVERY: Duration = Duration::from_secs(60);

// The seats of storage epoch proofs by window end, logged once each ends.
mod window_seats;

/// Most held storage epoch proofs one submit drops to make room
/// ([`evict_later_seals`]). A proof of 0.5-0.75 MB needs one or two; a share
/// holding only smaller ones due later keeps them and refuses the proof for
/// now, as a share with nothing due later does, rather than cost the submit
/// more under the buffers' lock.
const SEALS_EVICTED_PER_SUBMIT: usize = 16;

/// Messages whose seat-claim verdict a collector remembers until the next
/// frame finalizes ([`MessageCollector::seat_verdicts`]), 33 bytes each;
/// past it they are read again on each copy.
const SEAT_VERDICTS_REMEMBERED: usize = 1 << 14;

/// The proposals of this node, each of its own frame, that must have passed
/// over a held storage epoch proof ([`Passed`]) for it to yield its room to
/// a proof due with it ([`evict_later_seals`]). A proposal takes the proofs
/// passed over first, and the share holds what two of this archive's
/// proposals carry ([`SEAL_BYTES_HELD`]), so a proof that can ride is
/// passed over a few times at most. Twelve of this archive's proposals took
/// about 29 minutes (one every 2.4 minutes: 77 over 517 frames,
/// 2026-11-25), past the slowest epoch boundary's settlements (10-25
/// minutes at half today's frame budget, 2026-11-15) and about a ninth of
/// a 720-frame window, so a proof that yields has most of its window to be
/// sent again. Until 2026-11-25 nothing yielded: twelve proofs of 13.29 MB,
/// passed over by 77 proposals, held the share until their window closed,
/// and proofs due with them were refused throughout.
const SEAL_PASSES_TO_YIELD: u32 = 12;

/// Make room in the share of held storage epoch proofs (`held`) that
/// `message` counts toward, past those refused for good, which yield by
/// themselves ([`yield_refused`]), with `keep` bytes left free
/// ([`seal_waiting::SealWaiting::keep`]), by dropping proofs of that share
/// whose window has ended by `frame` (those first), then, for a proof
/// vouched for ([`CollectedMessage::vouched`]), those a proposal takes
/// after it ([`CollectedMessage::vouched_end`]), latest first: every one
/// not vouched for, whatever window it claims, then those vouched for due
/// later, then, for one that may wait
/// ([`CollectedMessage::may_wait`]), those due with it that at least
/// [`SEAL_PASSES_TO_YIELD`] proposals passed over, newest first; `frame` is
/// the next GLOBAL frame to finalize
/// ([`MessageCollector::next_seal_frame`]). A proof due sooner rides first
/// ([`MessageCollector::snapshot_for_proposal`]), and the sender of one with
/// frames to spare has time to send it again: a member's worker sends its
/// part again until its seat shows it settled or sealed. A window end its
/// sender only claims drops nothing before its window ends: any active
/// prover could claim one due soonest, and nor does it keep its room from
/// one vouched for. Drops nothing while `frame` is unknown (0, as after a
/// restart), nor unless at most [`SEALS_EVICTED_PER_SUBMIT`] proofs make
/// room, nothing vouched for with a window ending no later than
/// `message`'s, and nothing for a proof whose own window has ended or is
/// unknown. A held proof is never an included one: a
/// finalized frame's messages leave the buffers
/// ([`MessageCollector::mark_finalized`]). It reads each rank's index of
/// held proofs by window end ([`SealEnds`]), only the parts `message` may
/// drop from, so a submit with nothing to drop costs two lookups per rank
/// held, and one that drops costs a lookup per proof dropped, per proof not
/// vouched for past its window offered twice and, for one that may wait,
/// per proof due with it passed over fewer times. Returns
/// what it dropped, and adds the dropped proofs' seats to `dropped`
/// ([`window_seats::Dropped`]).
fn evict_later_seals(
    buffers: &mut HashMap<u64, RankBuffer>,
    message: &CollectedMessage,
    held: Seals,
    frame: u64,
    keep: usize,
    dropped: &mut Vec<window_seats::Dropped>,
) -> SealDrops {
    let mut evicted = SealDrops::default();
    if frame == 0 {
        return evicted;
    }
    let Some(end) = message.window_end.filter(|&end| !window_ended(end, frame)) else {
        return evicted;
    };
    let (share, cap, cap_count) = if message.prover {
        (held.against(message), SEAL_BYTES_HELD, SEALS_HELD)
    } else {
        (
            held.against(message),
            OTHER_SEAL_BYTES_HELD,
            OTHER_SEALS_HELD,
        )
    };
    let need = share
        .1
        .saturating_add(message.data.len())
        .saturating_add(keep)
        .saturating_sub(cap);
    let need_count = (share.0 + 1).saturating_sub(cap_count);
    if need == 0 && need_count == 0 {
        return evicted;
    }
    let (later, yields) = (message.vouched, message.may_wait());
    let mut victims = Vec::new();
    let mut freed = 0usize;
    {
        let mut ranks: Vec<_> = buffers
            .iter()
            .map(|(&rank, buffer)| {
                let victims = buffer
                    .shares
                    .seal_ends
                    .victims(message.prover, frame, end, later, yields)
                    .filter(move |&(closed, victim_end, _, arrival)| {
                        // One past its window was offered as such first.
                        closed
                            || buffer.messages.get(&arrival).is_some_and(|m| {
                                !m.window_ended(frame)
                                    && (victim_end != end
                                        || m.passed
                                            .is_some_and(|p| p.proposals >= SEAL_PASSES_TO_YIELD))
                            })
                    });
                // One refused for good yields by itself.
                let victims = victims.filter(move |(_, _, _, arrival)| {
                    buffer.messages.get(arrival).is_some_and(|m| !m.refused)
                });
                (rank, buffer, victims.peekable())
            })
            .collect();
        while (freed < need || victims.len() < need_count)
            && victims.len() < SEALS_EVICTED_PER_SUBMIT
        {
            // Past its window first, then the latest window end, then the
            // one the collector took last: a carry or rebase moves a proof
            // to another rank and arrival, neither its age.
            let Some((_, index)) = ranks
                .iter_mut()
                .enumerate()
                .filter_map(|(index, (rank, _, next))| {
                    let &(closed, victim_end, admitted, arrival) = next.peek()?;
                    Some(((closed, victim_end, admitted, *rank, arrival), index))
                })
                .max()
            else {
                break;
            };
            let (rank, buffer, next) = &mut ranks[index];
            let (rank, buffer) = (*rank, *buffer);
            let Some((victim, due_with)) =
                next.next()
                    .and_then(move |(closed, victim_end, _, arrival)| {
                        let due_with = !closed && victim_end == end;
                        buffer.messages.get(&arrival).map(|m| (m, due_with))
                    })
            else {
                break;
            };
            freed += victim.data.len();
            victims.push((rank, victim.hash, due_with));
        }
    }
    if freed < need || victims.len() < need_count {
        return evicted;
    }
    for (rank, key, due_with) in victims {
        if let Some(message) = buffers.get_mut(&rank).and_then(|b| b.take(&key)) {
            let why = if due_with {
                DropReason::Yielded
            } else {
                DropReason::Evicted
            };
            evicted.record(why, rank, &message);
            let event = if message.window_ended(frame) {
                window_seats::SeatEvent::Closed
            } else {
                window_seats::SeatEvent::Evicted
            };
            dropped.push(window_seats::Dropped {
                event,
                prover: message.prover,
                seats: message.seats,
            });
        }
    }
    evicted
}

/// Count each held copy of `message` as vouched for, if it is
/// ([`CollectedMessage::vouched`]): a copy another sender delivered first
/// claims the same windows and seats.
fn vouch_held(buffers: &mut HashMap<u64, RankBuffer>, message: &CollectedMessage) {
    if message.vouched {
        for buffer in buffers.values_mut() {
            buffer.vouch(&message.hash);
        }
    }
}

/// How far past `frame`, the next GLOBAL frame to finalize, a held storage
/// epoch proof's window may end for the collector to keep it past
/// `RETENTION_WINDOW` ([`age_ranks`]): one epoch. Each frame that can carry
/// a proof lies within one epoch of its window's end: a seal of epoch S
/// rides only after the frame its registration was recorded at, by a
/// confirm in epoch S - 1, and before S begins; a settlement of epoch E
/// only from the lockstep window after E + 1 begins until E + 1 ends
/// (`storage_epoch_proof::check`, `storage_seat::settlement_window`). A
/// proof whose window is beyond that lead ages out as before.
fn carry_lead_frames() -> u64 {
    quil_types::consensus::epoch_length_frames()
}

/// Drop the proofs refused for good ([`CollectedMessage::refused`]) whose
/// room `message`, not one of them, needs at `rank`, and no other. Every
/// limit on held proofs was checked against the others alone, so this makes
/// `message` fit; with it the refused ones count toward each limit too,
/// which so bounds all the collector holds. One pass a limit over the
/// refused proofs held, at most what the two shares hold ([`SEALS_HELD`],
/// [`OTHER_SEALS_HELD`]), due latest first: those of its seats, the one
/// over a frame's seal budget, its sender's, its share's, its rank's. `own`
/// is a proof promoted within its sender's share
/// ([`MessageCollector::promote_seal`]). Run only once nothing else can
/// refuse `message`.
fn yield_refused(
    buffers: &mut HashMap<u64, RankBuffer>,
    message: &CollectedMessage,
    rank: Option<u64>,
    own: bool,
) {
    struct Refused {
        due: (u64, u64),
        rank: u64,
        key: [u8; 32],
        seat: bool,
        oversize: bool,
        sender: bool,
        share: bool,
    }
    let seats: HashSet<&[u8; 32]> = message.seat_keys.iter().collect();
    let mut held: Vec<Refused> = buffers
        .iter()
        .flat_map(|(&rank, buffer)| {
            let refused = buffer.shares.refused.keys.iter();
            refused.filter_map(move |key| Some((rank, buffer.held(key)?)))
        })
        .map(|(rank, m)| {
            let sender = message.held_seal() && m.sender.is_some() && m.sender == message.sender;
            Refused {
                due: (m.window_end.unwrap_or(u64::MAX), m.admitted),
                rank,
                key: m.hash,
                seat: sender && m.seat_keys.iter().any(|seat| seats.contains(seat)),
                oversize: m.takes_seal_place(),
                sender,
                share: m.prover == message.prover,
            }
        })
        .collect();
    if held.is_empty() {
        return;
    }
    held.sort_unstable_by_key(|m| std::cmp::Reverse(m.due));
    type Buffers = HashMap<u64, RankBuffer>;
    type Limit<'a> = (&'a dyn Fn(&Buffers) -> bool, &'a dyn Fn(&Refused) -> bool);
    let sender = |buffers: &Buffers| SenderSeals::counted(buffers, message, true);
    let limits: [Limit<'_>; 5] = [
        (&|b| !own && sender(b).seat, &|m| m.seat),
        (&|b| sender(b).seat_taken(message), &|m| m.oversize),
        (&|b| !own && sender(b).over(message).is_some(), &|m| {
            m.sender
        }),
        (&|b| Seals::held(b).full(message), &|m| m.share),
        (
            &|b| {
                rank.and_then(|rank| b.get(&rank))
                    .is_some_and(|b| !b.has_room(message.data.len()))
            },
            &|m| Some(m.rank) == rank,
        ),
    ];
    for (full, frees) in limits {
        for m in held.iter().filter(|m| frees(m)) {
            if !full(buffers) {
                break;
            }
            if let Some(buffer) = buffers.get_mut(&m.rank) {
                buffer.take(&m.key);
            }
        }
    }
    buffers.retain(|_, b| !b.is_empty());
}

/// The copy of `key` held in `buffers` was refused for good
/// ([`CollectedMessage::refused`]).
fn held_refused(buffers: &HashMap<u64, RankBuffer>, key: &[u8; 32]) -> bool {
    let mut held = buffers.values().filter_map(|b| b.held(key));
    held.any(|message| message.refused)
}

/// Drop the ranks of `buffers` below `cutoff`, `RETENTION_WINDOW` finalized
/// frames old, but for their held storage epoch proofs vouched for
/// ([`CollectedMessage::vouched`]) whose window ends within
/// [`carry_lead_frames`] of `frame`, while a frame is known (`frame` above
/// 0): any active prover could claim a window ending then. Those move, in
/// rank and arrival order, to the lowest of those ranks holding one, up to
/// a rank's caps ([`MessageCollector::prune_after_finalization`]). Counts
/// the held proofs dropped in `drops`, and adds their seats to `dropped`.
/// Returns the other messages dropped, by kind.
#[cfg(test)]
fn age_ranks(
    buffers: &mut HashMap<u64, RankBuffer>,
    cutoff: u64,
    frame: u64,
    drops: &mut SealDrops,
    dropped: &mut Vec<window_seats::Dropped>,
) -> Fill {
    age_ranks_retaining(buffers, cutoff, frame, drops, dropped, &|_| false)
}

/// [`age_ranks`], keeping every message `retains` names too (the GLOBAL
/// proof lane's pending, accepted and waiting ones), in the same carried rank.
fn age_ranks_retaining(
    buffers: &mut HashMap<u64, RankBuffer>,
    cutoff: u64,
    frame: u64,
    drops: &mut SealDrops,
    dropped: &mut Vec<window_seats::Dropped>,
    retains: &dyn Fn(&CollectedMessage) -> bool,
) -> Fill {
    fn drop_aged(
        drops: &mut SealDrops,
        dropped: &mut Vec<window_seats::Dropped>,
        rank: u64,
        message: CollectedMessage,
    ) {
        drops.record(DropReason::Aged, rank, &message);
        dropped.push(window_seats::Dropped {
            event: SeatEvent::AgedOut,
            prover: message.prover,
            seats: message.seats,
        });
    }
    let mut aged: Vec<u64> = buffers.keys().copied().filter(|r| *r < cutoff).collect();
    aged.sort_unstable();
    let mut carried: Option<(u64, RankBuffer)> = None;
    let mut others = Fill::default();
    for rank in aged {
        let Some(buffer) = buffers.remove(&rank) else {
            continue;
        };
        for message in buffer.into_messages() {
            if retains(&message) {
                let (_, kept) = carried.get_or_insert_with(|| (rank, RankBuffer::new()));
                kept.add(message);
                continue;
            }
            if !message.held_seal() {
                let aged = &mut others.0[message.kind.index()];
                aged.0 += 1;
                aged.1 += message.data.len();
                continue;
            }
            let within_lead = message
                .window_end
                .filter(|_| message.vouched)
                .is_some_and(|end| end <= frame.saturating_add(carry_lead_frames()));
            if frame == 0 || !within_lead {
                drop_aged(drops, dropped, rank, message);
                continue;
            }
            let (_, kept) = carried.get_or_insert_with(|| (rank, RankBuffer::new()));
            if kept.len() >= MAX_MESSAGES_PER_RANK
                || kept.bytes.saturating_add(message.data.len()) > MAX_BYTES_PER_RANK
            {
                drop_aged(drops, dropped, rank, message);
            } else {
                kept.add(message);
            }
        }
    }
    if let Some((rank, kept)) = carried {
        buffers.insert(rank, kept);
    }
    others
}

/// How much more densely `a` carries seats than `b`: the seals and
/// settlements of each held storage epoch proof per byte, `a`'s over `b`'s
/// (cross-multiplied, so exact). A proof of one seat is about the size of
/// one of several (one STARK carries them), so at an equal window end a
/// proposal takes first, of the proofs that may ride ahead by their seats
/// per byte ([`CollectedMessage::density_member`]), those carrying more
/// ([`MessageCollector::snapshot_for_proposal`]).
fn denser(a: &CollectedMessage, b: &CollectedMessage) -> std::cmp::Ordering {
    let a_density = (a.seat_halves as u128) * (b.data.len() as u128);
    let b_density = (b.seat_halves as u128) * (a.data.len() as u128);
    a_density.cmp(&b_density)
}

/// The least a held storage epoch proof weighs, as a bundle, for its seats
/// per byte to count ([`CollectedMessage::density_member`]); a lighter one
/// rides in arrival order. Members' proofs weigh about 0.5–1.6 MB, one seat
/// or many (a settlement about 0.65 MB): half the lightest of those keeps
/// each counted, and a proof that rides ahead by its seats per byte takes
/// at least this much of its frame's storage proof budget.
const SEAT_DENSITY_MIN_BYTES: usize = 256 << 10;

/// A share of a rank a refused message was over ([`RankBuffer::over_share`]),
/// named in its refusal ([`Refusal::ShareFull`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Share {
    /// The room outside the reserve.
    Unreserved,
    /// The capacity messages' share.
    Capacity,
    /// The part of it for senders that are no known active prover
    /// ([`OTHER_CAPACITY_BYTES_PER_RANK`]).
    OtherCapacity,
    /// One sender's share of capacity messages, whatever members they name
    /// ([`capacity_share`]).
    Member,
    /// The storage epoch proofs from active provers held across all ranks
    /// ([`SEAL_BYTES_HELD`]).
    Seals,
    /// The active provers' share has room for the proof, but that room is
    /// kept for a refused proof due no later
    /// ([`seal_waiting::SealWaiting::keep`]). Until 2026-12-05 this was
    /// [`Self::Seals`], and senders and lines could not tell a full share
    /// from room kept for another proof.
    SealsKept,
    /// The storage epoch proofs from other senders held across all ranks
    /// ([`OTHER_SEAL_BYTES_HELD`]).
    OtherSeals,
    /// One sender's storage epoch proofs held across all ranks
    /// ([`SEAL_BYTES_PER_SENDER`]), or its copy of a seat it holds a proof of.
    Sender,
    /// The committee handoffs' part of the reserve
    /// ([`HANDOFF_BYTES_PER_RANK`]) and what prover lifecycle operations
    /// leave of theirs, with the room outside it full.
    Handoff,
    /// The rank's shard frame carriers held unverified
    /// ([`UNVERIFIED_PER_RANK`]).
    Unverified,
    /// One sender's of those ([`UNVERIFIED_PER_SENDER`]).
    UnverifiedSender,
}

impl Share {
    /// Refusals over this share are expected: storage epoch proofs fill
    /// their shares as each epoch boundary's proofs arrive, senders resend,
    /// and frames free the room. Refusals over any other share are a duty
    /// failing ([`Self::capacity`] names whose).
    pub fn expected(self) -> bool {
        match self {
            Share::Seals | Share::SealsKept | Share::OtherSeals | Share::Sender => true,
            Share::Unreserved
            | Share::Capacity
            | Share::OtherCapacity
            | Share::Member
            | Share::Handoff
            | Share::Unverified
            | Share::UnverifiedSender => false,
        }
    }

    /// A share of capacity messages: refused for long, members send them
    /// faster than GLOBAL carries them, not because this node's execution
    /// trails its head.
    pub fn capacity(self) -> bool {
        match self {
            Share::Capacity | Share::OtherCapacity | Share::Member => true,
            Share::Unreserved
            | Share::Seals
            | Share::SealsKept
            | Share::OtherSeals
            | Share::Sender
            | Share::Handoff
            | Share::Unverified
            | Share::UnverifiedSender => false,
        }
    }

    /// A storage epoch proof refused over this share may wait for the room
    /// frames free in it ([`seal_waiting::SealWaiting::refused`]): only the
    /// active provers' share, the one share that holds proofs that may wait
    /// ([`CollectedMessage::may_wait`]). Other senders' share holds
    /// none of them, a sender's share frees room only as that sender's own
    /// proofs go, and the other shares hold no storage epoch proofs. A proof
    /// refused for room kept for another may wait in its place
    /// ([`seal_waiting::SealWaiting::refused`]), as it did when its refusal
    /// read as a full share.
    pub(crate) fn waits(self) -> bool {
        match self {
            Share::Seals | Share::SealsKept => true,
            Share::OtherSeals
            | Share::Unreserved
            | Share::Capacity
            | Share::OtherCapacity
            | Share::Member
            | Share::Sender
            | Share::Handoff
            | Share::Unverified
            | Share::UnverifiedSender => false,
        }
    }
}

/// A storage epoch proof's sender and a seat it proves.
type SealSeat = ([u8; 32], [u8; 32]);

/// What a rank buffer holds of each class with a share, as (messages, bytes).
#[derive(Default)]
struct Shares {
    /// Outside [`Class::Reserved`], but for committee handoffs and prover
    /// lifecycle operations held in the reserve.
    unreserved: (usize, usize),
    /// Committee handoffs held in the reserve ([`CollectedMessage::reserve`]).
    handoff: (usize, usize),
    /// Prover lifecycle operations held in the reserve.
    lifecycle: (usize, usize),
    /// Both, by arrival.
    reserve: ReserveHeld,
    /// Every held message, by kind.
    kinds: Fill,
    /// Capacity messages, in all, from senders that are no known active
    /// prover, and by sender ([`CapacityParts::share`]).
    capacity: (usize, usize),
    other_capacity: (usize, usize),
    members: HashMap<[u8; 32], (usize, usize)>,
    /// The precommits held ([`precommit_identity`]), with the keys of their
    /// copies.
    precommits: HashMap<[u8; 32], Vec<[u8; 32]>>,
    /// Storage epoch proofs ([`CollectedMessage::held_seal`]).
    seals: SealShares,
    /// Those a GLOBAL proposal refused for good, apart
    /// ([`CollectedMessage::refused`]): a limit on held proofs counts them
    /// only against one another.
    refused: SealShares,
    /// Both by window end ([`SealEnds`]).
    seal_ends: SealEnds,
    /// Shard frame carriers held unverified
    /// ([`CollectedMessage::unverified_reserved`]), in all and by sender
    /// ([`CollectedMessage::sender`]).
    unverified: (usize, usize),
    unverified_senders: HashMap<[u8; 32], (usize, usize)>,
    /// The same carriers by reason and, those of one shard, by its address.
    unverified_why: UnverifiedWhy,
    unverified_shards: HashMap<Vec<u8>, usize>,
    /// Messages by the sender they are charged to ([`sender_share`]).
    senders: HashMap<[u8; 32], (usize, usize)>,
    /// Carried records by their relay ([`CARRIED_MESSAGES_PER_RELAY`]).
    carried: HashMap<[u8; 32], (usize, usize)>,
    /// All carried records ([`CARRIED_MESSAGES_PER_RANK`]).
    carried_total: (usize, usize),
}

/// The sender a prover lifecycle operation is charged to
/// ([`CollectedMessage::lifecycle_sender`]).
type LifecycleSender = Option<[u8; 32]>;

/// Senders of prover lifecycle operations by what they hold, as (messages,
/// bytes).
#[derive(Default)]
struct Holders {
    by_count: BTreeSet<(usize, usize, LifecycleSender)>,
    by_bytes: BTreeSet<(usize, usize, LifecycleSender)>,
}

impl Holders {
    fn add(&mut self, sender: LifecycleSender, (count, bytes): (usize, usize)) {
        self.by_count.insert((count, bytes, sender));
        self.by_bytes.insert((bytes, count, sender));
    }

    fn remove(&mut self, sender: LifecycleSender, (count, bytes): (usize, usize)) {
        self.by_count.remove(&(count, bytes, sender));
        self.by_bytes.remove(&(bytes, count, sender));
    }

    /// By messages, or by bytes.
    fn by(&self, count: bool) -> &BTreeSet<(usize, usize, LifecycleSender)> {
        if count {
            &self.by_count
        } else {
            &self.by_bytes
        }
    }
}

/// The committee handoffs and prover lifecycle operations a rank holds in its
/// reserve ([`CollectedMessage::reserve`]), so that what leaves for an
/// arriving operation is found without reading every held message
/// ([`RankBuffer::displaced_by`]).
#[derive(Default)]
struct ReserveHeld {
    /// Each sender's operations, as arrival and bytes, and their total.
    senders: HashMap<LifecycleSender, (usize, BTreeMap<u64, usize>)>,
    /// Those senders by what they hold.
    holders: Holders,
    /// The handoffs, as arrival and bytes.
    handoffs: BTreeMap<u64, usize>,
}

impl ReserveHeld {
    /// Index `message`, held at `arrival`, if it is held in the reserve.
    fn add(&mut self, arrival: u64, message: &CollectedMessage) {
        let len = message.data.len();
        if !message.reserve {
            return;
        }
        if message.class == Class::Handoff {
            self.handoffs.insert(arrival, len);
            return;
        }
        let sender = message.lifecycle_sender;
        let (bytes, held) = self.senders.entry(sender).or_default();
        self.holders.remove(sender, (held.len(), *bytes));
        *bytes += len;
        held.insert(arrival, len);
        self.holders.add(sender, (held.len(), *bytes));
    }

    /// Unindex `message`, held at `arrival`, as [`Self::add`] indexed it.
    fn remove(&mut self, arrival: u64, message: &CollectedMessage) {
        if !message.reserve {
            return;
        }
        if message.class == Class::Handoff {
            self.handoffs.remove(&arrival);
            return;
        }
        let sender = message.lifecycle_sender;
        let Some((bytes, held)) = self.senders.get_mut(&sender) else {
            return;
        };
        self.holders.remove(sender, (held.len(), *bytes));
        if let Some(len) = held.remove(&arrival) {
            *bytes -= len;
        }
        if held.is_empty() {
            self.senders.remove(&sender);
        } else {
            self.holders.add(sender, (held.len(), *bytes));
        }
    }
}

/// A rank's held storage epoch proofs ([`CollectedMessage::held_seal`]), for
/// the limits on them.
#[derive(Default)]
struct SealShares {
    /// By who delivered them.
    seals: Seals,
    /// Their keys.
    keys: HashSet<[u8; 32]>,
    /// By sender ([`CollectedMessage::sender`]).
    senders: HashMap<[u8; 32], (usize, usize)>,
    /// Their seats by sender, each with the keys of the proofs holding it,
    /// once each.
    seats: HashMap<SealSeat, Vec<[u8; 32]>>,
    /// Active provers' over a frame's seal budget
    /// ([`CollectedMessage::takes_seal_place`]).
    oversize: usize,
}

impl SealShares {
    /// Count `message`, if it is a held storage epoch proof.
    fn add(&mut self, message: &CollectedMessage) {
        let len = message.data.len();
        let Some(seals) = self.seals.share_of(message) else {
            return;
        };
        seals.0 += 1;
        seals.1 += len;
        self.keys.insert(message.hash);
        if message.takes_seal_place() {
            self.oversize += 1;
        }
        if let Some(sender) = message.sender {
            let held = self.senders.entry(sender).or_default();
            held.0 += 1;
            held.1 += len;
            for seat in &message.seat_keys {
                let holders = self.seats.entry((sender, *seat)).or_default();
                if !holders.contains(&message.hash) {
                    holders.push(message.hash);
                }
            }
        }
    }

    fn remove(&mut self, message: &CollectedMessage) {
        let len = message.data.len();
        let Some(seals) = self.seals.share_of(message) else {
            return;
        };
        seals.0 -= 1;
        seals.1 -= len;
        self.keys.remove(&message.hash);
        if message.takes_seal_place() {
            self.oversize -= 1;
        }
        if let Some(sender) = message.sender {
            if let Some(held) = self.senders.get_mut(&sender) {
                held.0 -= 1;
                held.1 -= len;
                if held.0 == 0 {
                    self.senders.remove(&sender);
                }
            }
            for seat in &message.seat_keys {
                if let Some(holders) = self.seats.get_mut(&(sender, *seat)) {
                    holders.retain(|key| *key != message.hash);
                    if holders.is_empty() {
                        self.seats.remove(&(sender, *seat));
                    }
                }
            }
        }
    }
}

/// A rank's held storage epoch proofs ([`CollectedMessage::held_seal`]) by
/// (window end, when the collector first took them, arrival), active
/// provers' and others' apart: the proofs due latest and those past their
/// window are found without reading every held message
/// ([`evict_later_seals`], [`RankBuffer::take_closed_seals`]). Each is
/// found by the window end a proposal takes it by
/// ([`CollectedMessage::vouched_end`]), which alone decides what it drops
/// and is dropped for, and by the window end its seats claim, which only
/// finds it past that end: no frame from then on carries it, whoever
/// claimed it. A proof whose window is unknown, or not vouched for, counts
/// as due last. A carry or rebase files a proof anew, so its arrival is no
/// age ([`CollectedMessage::admitted`]).
#[derive(Default)]
struct SealEnds {
    prover: ShareEnds,
    other: ShareEnds,
}

/// One share's held storage epoch proofs, as (window end, when the
/// collector first took them, arrival) ([`SealEnds`]).
#[derive(Default)]
struct ShareEnds {
    /// By [`CollectedMessage::vouched_end`].
    vouched: BTreeSet<(u64, u64, u64)>,
    /// By the window end its seats claim ([`CollectedMessage::window_end`]).
    claimed: BTreeSet<(u64, u64, u64)>,
}

impl SealEnds {
    fn of(&self, prover: bool) -> &ShareEnds {
        if prover {
            &self.prover
        } else {
            &self.other
        }
    }

    /// The keys of `prover`'s share whose claimed window ended by `frame`
    /// ([`window_ended`]), due soonest first.
    fn ended(
        &self,
        prover: bool,
        frame: u64,
    ) -> impl DoubleEndedIterator<Item = &(u64, u64, u64)> + '_ {
        self.of(prover)
            .claimed
            .range(..=(frame, u64::MAX, u64::MAX))
            .filter(move |&&(end, _, _)| window_ended(end, frame))
    }

    /// `message`'s keys, held at `arrival`: in [`ShareEnds::vouched`], then
    /// in [`ShareEnds::claimed`].
    fn keys(arrival: u64, message: &CollectedMessage) -> [(u64, u64, u64); 2] {
        [
            message.vouched_end(),
            message.window_end.unwrap_or(u64::MAX),
        ]
        .map(|end| (end, message.admitted, arrival))
    }

    /// Index `message`, held at `arrival`, if it is a held storage epoch
    /// proof: by the window ends it has as now vouched for or not.
    fn add(&mut self, arrival: u64, message: &CollectedMessage) {
        if message.held_seal() {
            let ends = if message.prover {
                &mut self.prover
            } else {
                &mut self.other
            };
            let [vouched, claimed] = Self::keys(arrival, message);
            ends.vouched.insert(vouched);
            ends.claimed.insert(claimed);
        }
    }

    /// Unindex `message`, held at `arrival`, as [`Self::add`] indexed it:
    /// before its share or whether it is vouched for changes.
    fn remove(&mut self, arrival: u64, message: &CollectedMessage) {
        if message.held_seal() {
            let ends = if message.prover {
                &mut self.prover
            } else {
                &mut self.other
            };
            let [vouched, claimed] = Self::keys(arrival, message);
            ends.vouched.remove(&vouched);
            ends.claimed.remove(&claimed);
        }
    }

    /// The proofs of the `prover` share whose claimed window has ended at
    /// `frame`, then, if `later`, those a proposal takes after `end`
    /// ([`CollectedMessage::vouched_end`]: every one not vouched for), each
    /// latest first, then, if `due_with`, those vouched for whose window
    /// ends at `end`, newest first, as (past its window, window end, when
    /// first taken, arrival). `end` is after `frame`. A proof not vouched
    /// for and past its claimed window comes again among the later ones.
    /// Reads no part it was not asked for.
    fn victims(
        &self,
        prover: bool,
        frame: u64,
        end: u64,
        later: bool,
        due_with: bool,
    ) -> impl Iterator<Item = (bool, u64, u64, u64)> + '_ {
        let ends = &self.of(prover).vouched;
        let closed = self.ended(prover, frame).rev();
        let later = later
            .then(|| {
                ends.range((
                    std::ops::Bound::Excluded((end, u64::MAX, u64::MAX)),
                    std::ops::Bound::Unbounded,
                ))
                .rev()
            })
            .into_iter()
            .flatten();
        let due_with = due_with
            .then(|| ends.range((end, 0, 0)..=(end, u64::MAX, u64::MAX)).rev())
            .into_iter()
            .flatten();
        let open = |&(end, admitted, arrival): &(u64, u64, u64)| (false, end, admitted, arrival);
        closed
            .map(|&(end, admitted, arrival)| (true, end, admitted, arrival))
            .chain(later.map(open))
            .chain(due_with.map(open))
    }
}

/// What the sender of a storage epoch proof holds across all ranks, for its
/// share ([`SEAL_BYTES_PER_SENDER`]).
#[derive(Clone, Copy, Default)]
struct SenderSeals {
    /// Its held proofs, as (messages, bytes).
    held: (usize, usize),
    /// It holds a proof of a seat the proof proves.
    seat: bool,
    /// Active provers' held proofs over a frame's seal budget, if the
    /// message is one ([`CollectedMessage::takes_seal_place`]).
    oversize: usize,
}

impl SenderSeals {
    /// [`Self::counted`] against `message`: its sender's proofs refused for
    /// good count only against another such.
    fn of(buffers: &HashMap<u64, RankBuffer>, message: &CollectedMessage) -> Self {
        Self::counted(buffers, message, message.refused)
    }

    /// What `message`'s sender holds in `buffers`, its proofs refused for
    /// good ([`CollectedMessage::refused`]) too if `refused`. Run under the
    /// buffers' lock for every held proof submitted: it looks up the seats
    /// of `message` (at most one proof's) only in the buffers holding the sender's
    /// proofs (at most [`SEALS_PER_SENDER`]), so a sender holding none costs
    /// a lookup a rank.
    fn counted(
        buffers: &HashMap<u64, RankBuffer>,
        message: &CollectedMessage,
        refused: bool,
    ) -> Self {
        let mut held = Self::default();
        let Some(sender) = message.sender.filter(|_| message.held_seal()) else {
            return held;
        };
        let place = message.takes_seal_place();
        let shares = buffers.values().flat_map(|b| b.shares.seal_shares(refused));
        for shares in shares {
            if place {
                held.oversize += shares.oversize;
            }
            // A buffer holds a sender's seats only with its proofs.
            let Some((count, bytes)) = shares.senders.get(&sender) else {
                continue;
            };
            held.held.0 += count;
            held.held.1 += bytes;
            held.seat = held.seat
                || message.seat_keys.iter().any(|seat| {
                    #[cfg(test)]
                    note_seat_lookup();
                    shares.seats.contains_key(&(sender, *seat))
                });
        }
        held
    }

    /// `message` would go over its sender's share, held with these.
    fn over(&self, message: &CollectedMessage) -> Option<Share> {
        if !message.held_seal() || message.sender.is_none() {
            return None;
        }
        let len = message.data.len();
        let (count, bytes) = self.held;
        // An active prover's proof over a frame's seal budget waits for
        // another one held; the sender's share refuses it if the sender
        // holds any proof.
        let over = self.seat
            || self.seat_taken(message)
            || (count > 0
                && (count >= SEALS_PER_SENDER
                    || bytes.saturating_add(len) > SEAL_BYTES_PER_SENDER));
        over.then_some(Share::Sender)
    }

    /// `message` is an active prover's proof over a frame's seal budget
    /// and another one is held.
    fn seat_taken(&self, message: &CollectedMessage) -> bool {
        message.takes_seal_place() && self.oversize > 0
    }

    /// Why `message`, a proof over a frame's seal budget, was refused for
    /// `share`, for its line ([`MessageCollector::note_oversize_seal`]).
    fn oversize_refusal(&self, message: &CollectedMessage, share: Share) -> &'static str {
        match share {
            Share::Sender if self.seat_taken(message) => {
                "another active prover's proof over a frame's seal budget is held"
            }
            Share::Sender => "its sender holds other proofs",
            Share::Seals => "the active provers' share is full",
            Share::SealsKept => "the active provers' share keeps its room for a proof due no later",
            Share::OtherSeals => "other senders' share is full",
            Share::Unreserved
            | Share::Capacity
            | Share::OtherCapacity
            | Share::Member
            | Share::Handoff
            | Share::Unverified
            | Share::UnverifiedSender => "its rank's share is full",
        }
    }
}

#[cfg(test)]
thread_local! {
    /// The seat lookups [`SenderSeals::of`] made on this thread.
    static SEAT_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_seat_lookup() {
    SEAT_LOOKUPS.with(|n| n.set(n.get() + 1));
}

/// Storage epoch proofs held ([`CollectedMessage::held_seal`]), as
/// (messages, bytes), by who delivered them.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct Seals {
    /// From this node and active provers ([`SEAL_BYTES_HELD`]).
    prover: (usize, usize),
    /// From other senders ([`OTHER_SEAL_BYTES_HELD`]).
    other: (usize, usize),
    /// Those of `prover`, then of `other`, refused for good
    /// ([`CollectedMessage::refused`]).
    refused: [(usize, usize); 2],
}

impl Seals {
    fn add(&mut self, more: Seals) {
        self.prover.0 += more.prover.0;
        self.prover.1 += more.prover.1;
        self.other.0 += more.other.0;
        self.other.1 += more.other.1;
    }

    /// Count `message`, a held storage epoch proof, in its share.
    fn count(&mut self, message: &CollectedMessage) {
        let share = if message.prover {
            &mut self.prover
        } else {
            &mut self.other
        };
        share.0 += 1;
        share.1 += message.data.len();
    }

    /// Held storage epoch proofs, active provers' and others'.
    fn total(&self) -> usize {
        self.prover.0 + self.other.0
    }

    /// The held storage epoch proofs of every rank in `buffers`.
    fn held(buffers: &HashMap<u64, RankBuffer>) -> Self {
        let mut seals = Seals::default();
        for buffer in buffers.values() {
            let refused = buffer.shares.refused.seals;
            seals.add(buffer.shares.seals.seals);
            seals.add(refused);
            for (sum, held) in seals
                .refused
                .iter_mut()
                .zip([refused.prover, refused.other])
            {
                sum.0 += held.0;
                sum.1 += held.1;
            }
        }
        seals
    }

    /// Those of `message`'s share that count against it: all against one
    /// refused for good, the rest against any other.
    fn against(&self, message: &CollectedMessage) -> (usize, usize) {
        let (held, yields) = if message.prover {
            (self.prover, self.refused[0])
        } else {
            (self.other, self.refused[1])
        };
        if message.refused {
            held
        } else {
            (held.0 - yields.0, held.1 - yields.1)
        }
    }

    /// `message` goes over its share though every proof refused for good
    /// counts ([`yield_refused`]).
    fn full(&self, message: &CollectedMessage) -> bool {
        let refused = [(0, 0); 2];
        Self { refused, ..*self }.over(message, 0).is_some()
    }

    /// The share `message` would go over, held with these and `keep` bytes
    /// left free ([`seal_waiting::SealWaiting::keep`]).
    fn over(&self, message: &CollectedMessage, keep: usize) -> Option<Share> {
        if !message.held_seal() {
            return None;
        }
        let len = message.data.len().saturating_add(keep);
        let (count, bytes) = self.against(message);
        if message.prover {
            (count >= SEALS_HELD || bytes.saturating_add(len) > SEAL_BYTES_HELD)
                .then_some(Share::Seals)
        } else {
            (count >= OTHER_SEALS_HELD || bytes.saturating_add(len) > OTHER_SEAL_BYTES_HELD)
                .then_some(Share::OtherSeals)
        }
    }

    /// The count of `message`'s share, if it is a held storage epoch proof.
    fn share_of(&mut self, message: &CollectedMessage) -> Option<&mut (usize, usize)> {
        if !message.held_seal() {
            None
        } else if message.prover {
            Some(&mut self.prover)
        } else {
            Some(&mut self.other)
        }
    }
}

impl Shares {
    /// Where `message`, a held storage epoch proof, counts.
    fn seals_of(&mut self, message: &CollectedMessage) -> &mut SealShares {
        if message.refused {
            &mut self.refused
        } else {
            &mut self.seals
        }
    }

    /// The held storage epoch proofs, those refused for good too if
    /// `refused`.
    fn seal_shares(&self, refused: bool) -> impl Iterator<Item = &SealShares> {
        std::iter::once(&self.seals).chain(refused.then_some(&self.refused))
    }

    fn add(&mut self, message: &CollectedMessage) {
        let len = message.data.len();
        let held = &mut self.kinds.0[message.kind.index()];
        held.0 += 1;
        held.1 += len;
        if message.reserve && message.class == Class::Handoff {
            self.handoff.0 += 1;
            self.handoff.1 += len;
        } else if message.reserve {
            self.lifecycle.0 += 1;
            self.lifecycle.1 += len;
        } else if message.class != Class::Reserved {
            self.unreserved.0 += 1;
            self.unreserved.1 += len;
        }
        self.seals_of(message).add(message);
        if message.unverified_reserved() {
            self.unverified.0 += 1;
            self.unverified.1 += len;
            *self.unverified_why.count(message.unverified_why) += 1;
            if let Some(shard) = &message.shard {
                *self
                    .unverified_shards
                    .entry(shard.address.clone())
                    .or_default() += 1;
                self.unverified_why.shards = self.unverified_shards.len();
            }
            if let Some(sender) = message.sender {
                let held = self.unverified_senders.entry(sender).or_default();
                held.0 += 1;
                held.1 += len;
            }
        }
        if let Some(parts) = &message.capacity {
            self.capacity.0 += 1;
            self.capacity.1 += len;
            if !message.prover {
                self.other_capacity.0 += 1;
                self.other_capacity.1 += len;
            }
            let member = self.members.entry(parts.share).or_default();
            member.0 += 1;
            member.1 += len;
            if let Some(precommit) = &parts.precommit {
                self.precommits
                    .entry(precommit.identity)
                    .or_default()
                    .push(message.hash);
            }
        }
        if let Some(sender) = message.rank_sender {
            let shares = if message.carried {
                self.carried_total.0 += 1;
                self.carried_total.1 += len;
                &mut self.carried
            } else {
                &mut self.senders
            };
            let held = shares.entry(sender).or_default();
            held.0 += 1;
            held.1 += len;
        }
    }

    fn remove(&mut self, message: &CollectedMessage) {
        let len = message.data.len();
        let held = &mut self.kinds.0[message.kind.index()];
        held.0 -= 1;
        held.1 -= len;
        if message.reserve && message.class == Class::Handoff {
            self.handoff.0 -= 1;
            self.handoff.1 -= len;
        } else if message.reserve {
            self.lifecycle.0 -= 1;
            self.lifecycle.1 -= len;
        } else if message.class != Class::Reserved {
            self.unreserved.0 -= 1;
            self.unreserved.1 -= len;
        }
        self.seals_of(message).remove(message);
        if message.unverified_reserved() {
            self.unverified.0 -= 1;
            self.unverified.1 -= len;
            *self.unverified_why.count(message.unverified_why) -= 1;
            if let Some(shard) = &message.shard {
                if let Some(held) = self.unverified_shards.get_mut(&shard.address) {
                    *held -= 1;
                    if *held == 0 {
                        self.unverified_shards.remove(&shard.address);
                    }
                }
                self.unverified_why.shards = self.unverified_shards.len();
            }
            if let Some(sender) = message.sender {
                if let Some(held) = self.unverified_senders.get_mut(&sender) {
                    held.0 -= 1;
                    held.1 -= len;
                    if held.0 == 0 {
                        self.unverified_senders.remove(&sender);
                    }
                }
            }
        }
        if let Some(parts) = &message.capacity {
            self.capacity.0 -= 1;
            self.capacity.1 -= len;
            if !message.prover {
                self.other_capacity.0 -= 1;
                self.other_capacity.1 -= len;
            }
            if let Some(member) = self.members.get_mut(&parts.share) {
                member.0 -= 1;
                member.1 -= len;
                if member.0 == 0 {
                    self.members.remove(&parts.share);
                }
            }
            if let Some(precommit) = &parts.precommit {
                if let Some(copies) = self.precommits.get_mut(&precommit.identity) {
                    copies.retain(|key| *key != message.hash);
                    if copies.is_empty() {
                        self.precommits.remove(&precommit.identity);
                    }
                }
            }
        }
        if let Some(sender) = message.rank_sender {
            let shares = if message.carried {
                self.carried_total.0 -= 1;
                self.carried_total.1 -= len;
                &mut self.carried
            } else {
                &mut self.senders
            };
            if let Some(held) = shares.get_mut(&sender) {
                held.0 -= 1;
                held.1 -= len;
                if held.0 == 0 {
                    shares.remove(&sender);
                }
            }
        }
    }
}

/// What a rank would hold as messages leave it for an arriving prover
/// lifecycle operation ([`RankBuffer::displaced_by`]), as (messages, bytes).
struct Displacing<'a> {
    len: usize,
    /// What the operation's sender would hold of the operations' part.
    would_hold: (usize, usize),
    lifecycle: (usize, usize),
    handoff: (usize, usize),
    rank: (usize, usize),
    /// The arrivals of those that leave.
    leaving: Vec<u64>,
    held: &'a ReserveHeld,
    /// Each sender one of whose operations leaves, with those it keeps, the
    /// newest first, and what they hold.
    newest:
        HashMap<LifecycleSender, std::iter::Rev<std::collections::btree_map::Iter<'a, u64, usize>>>,
    reduced: Holders,
}

impl<'a> Displacing<'a> {
    fn new(buffer: &'a RankBuffer, message: &CollectedMessage) -> Self {
        let held = &buffer.shares.reserve;
        let len = message.data.len();
        let own = held.senders.get(&message.lifecycle_sender);
        let (count, bytes) = own.map_or((0, 0), |(bytes, held)| (held.len(), *bytes));
        Self {
            len,
            would_hold: (count + 1, bytes + len),
            lifecycle: buffer.shares.lifecycle,
            handoff: buffer.shares.handoff,
            rank: (buffer.messages.len(), buffer.bytes),
            leaving: Vec::new(),
            held,
            newest: HashMap::new(),
            reduced: Holders::default(),
        }
    }

    /// The operations' part has no room for the operation.
    fn lifecycle_full(&self) -> bool {
        self.lifecycle.0 >= LIFECYCLE_MESSAGES_PER_RANK
            || self.lifecycle.1 + self.len > LIFECYCLE_BYTES_PER_RANK
    }

    fn rank_full(&self) -> bool {
        self.rank.0 >= MAX_MESSAGES_PER_RANK || self.rank.1 + self.len > MAX_BYTES_PER_RANK
    }

    /// The handoffs' and the operations' parts together have none.
    fn reserve_full(&self) -> bool {
        self.handoff.0 + self.lifecycle.0 >= HANDOFF_MESSAGES_PER_RANK + LIFECYCLE_MESSAGES_PER_RANK
            || self.handoff.1 + self.lifecycle.1 + self.len
                > HANDOFF_BYTES_PER_RANK + LIFECYCLE_BYTES_PER_RANK
    }

    /// The handoffs hold more than their own part.
    fn lent(&self) -> bool {
        self.handoff.0 > HANDOFF_MESSAGES_PER_RANK || self.handoff.1 > HANDOFF_BYTES_PER_RANK
    }

    /// The newest operation of the sender holding the most, by messages
    /// (`count`) or by bytes, leaves; `None` if the arriving one's sender
    /// would not then hold less.
    fn displace(&mut self, count: bool) -> Option<()> {
        let whole = self.held.holders.by(count).iter().rev();
        let whole = whole
            .copied()
            .find(|(_, _, s)| !self.newest.contains_key(s));
        let (most, other, sender) = whole.max(self.reduced.by(count).last().copied())?;
        let would_hold = if count {
            self.would_hold.0
        } else {
            self.would_hold.1
        };
        if most <= would_hold {
            return None;
        }
        let holds = if count { (most, other) } else { (other, most) };
        let (_, operations) = self.held.senders.get(&sender)?;
        let newest = self.newest.entry(sender);
        let (arrival, freed) = newest.or_insert_with(|| operations.iter().rev()).next()?;
        self.leaving.push(*arrival);
        self.lifecycle = (self.lifecycle.0 - 1, self.lifecycle.1 - freed);
        self.rank = (self.rank.0 - 1, self.rank.1 - freed);
        self.reduced.remove(sender, holds);
        self.reduced.add(sender, (holds.0 - 1, holds.1 - freed));
        Some(())
    }
}

/// Per-rank message buffer.
struct RankBuffer {
    /// Held messages by arrival number, so in arrival order.
    messages: BTreeMap<u64, CollectedMessage>,
    /// Each held message's key, with its arrival number.
    seen: HashMap<[u8; 32], u64>,
    /// The verified subset of `seen`.
    verified: HashSet<[u8; 32]>,
    /// Keys of the single-shard proofs held, by shard address: a verified
    /// frame finds what it supersedes without reading every held message.
    by_shard: HashMap<Vec<u8>, HashSet<[u8; 32]>>,
    bytes: usize,
    /// What it holds of each class with a share.
    shares: Shares,
    arrivals: u64,
}

/// Drop `message`'s entries from a buffer's indexes.
fn unindex(
    seen: &mut HashMap<[u8; 32], u64>,
    verified: &mut HashSet<[u8; 32]>,
    by_shard: &mut HashMap<Vec<u8>, HashSet<[u8; 32]>>,
    bytes: &mut usize,
    shares: &mut Shares,
    message: &CollectedMessage,
) {
    shares.remove(message);
    if let Some(arrival) = seen.remove(&message.hash) {
        shares.seal_ends.remove(arrival, message);
        shares.reserve.remove(arrival, message);
    }
    verified.remove(&message.hash);
    if let Some(shard) = &message.shard {
        if let Some(keys) = by_shard.get_mut(&shard.address) {
            keys.remove(&message.hash);
            if keys.is_empty() {
                by_shard.remove(&shard.address);
            }
        }
    }
    *bytes -= message.data.len();
}

impl RankBuffer {
    fn new() -> Self {
        Self {
            messages: BTreeMap::new(),
            seen: HashMap::new(),
            verified: HashSet::new(),
            by_shard: HashMap::new(),
            bytes: 0,
            shares: Shares::default(),
            arrivals: 0,
        }
    }

    /// The share of this rank `message` would go over, if any: messages
    /// outside [`Class::Reserved`] stay out of the reserved room but for
    /// committee handoffs within their part of it and what prover lifecycle
    /// operations leave of theirs, those operations within theirs, after what
    /// leaves it for them ([`Self::displaced_by`]), shard frame carriers
    /// held unverified within their share and their sender's, and capacity
    /// messages within their share, its part for senders that are no known
    /// active prover, and their sender's share.
    fn over_share(&self, message: &CollectedMessage) -> Option<Share> {
        let len = message.data.len();
        let over = |(count, bytes): (usize, usize), max_count: usize, max_bytes: usize| {
            count >= max_count || bytes.saturating_add(len) > max_bytes
        };
        if message.class == Class::Reserved {
            if !message.unverified_reserved() {
                return None;
            }
            if over(
                self.shares.unverified,
                UNVERIFIED_PER_RANK,
                UNVERIFIED_BYTES_PER_RANK,
            ) {
                return Some(Share::Unverified);
            }
            let sender = message.sender.map(|sender| {
                self.shares
                    .unverified_senders
                    .get(&sender)
                    .copied()
                    .unwrap_or_default()
            });
            return sender
                .filter(|held| over(*held, UNVERIFIED_PER_SENDER, UNVERIFIED_BYTES_PER_SENDER))
                .map(|_| Share::UnverifiedSender);
        }
        if self.unreserved_full(len) {
            if message.lifecycle() {
                let none = self.displaced_by(message).is_none();
                return none.then_some(Share::Unreserved);
            }
            if message.class != Class::Handoff {
                return Some(Share::Unreserved);
            }
            let (handoff, lifecycle) = (self.shares.handoff, self.shares.lifecycle);
            return over(
                (handoff.0 + lifecycle.0, handoff.1 + lifecycle.1),
                HANDOFF_MESSAGES_PER_RANK + LIFECYCLE_MESSAGES_PER_RANK,
                HANDOFF_BYTES_PER_RANK + LIFECYCLE_BYTES_PER_RANK,
            )
            .then_some(Share::Handoff);
        }
        let parts = message.capacity.as_ref()?;
        if over(
            self.shares.capacity,
            CAPACITY_MESSAGES_PER_RANK,
            CAPACITY_BYTES_PER_RANK,
        ) {
            return Some(Share::Capacity);
        }
        if self.sender_capacity_full(&parts.share, len) {
            return Some(Share::Member);
        }
        (!message.prover
            && over(
                self.shares.other_capacity,
                OTHER_CAPACITY_MESSAGES_PER_RANK,
                OTHER_CAPACITY_BYTES_PER_RANK,
            ))
        .then_some(Share::OtherCapacity)
    }

    /// The arrivals of the messages that leave the reserve for `message`, a
    /// prover lifecycle operation the room outside it has none for; `None`
    /// if it is refused instead.
    ///
    /// Handoffs over their own part of the reserve hold room lent to them:
    /// the newest leave first, as far as the rank, or the operations' part
    /// ([`LIFECYCLE_BYTES_PER_RANK`]), needs what they hold of it. An
    /// operation leaves only for what that part or the rank then still lacks:
    /// each time the newest of the sender holding the most of what ran out,
    /// messages or bytes (messages if both did), as long as that is more than
    /// `message`'s sender would then hold. So a sender's room is not kept by
    /// who came first, and two senders never take turns displacing each
    /// other.
    ///
    /// Reads only the senders and messages that leave, and a few more:
    /// ordinarily one, and never more than the reserve's count.
    fn displaced_by(&self, message: &CollectedMessage) -> Option<Vec<u64>> {
        let len = message.data.len();
        let mut room = Displacing::new(self, message);
        // First what no handoff can give: the operations' own part.
        while room.lifecycle_full() {
            room.displace(room.lifecycle.0 >= LIFECYCLE_MESSAGES_PER_RANK)?;
        }
        let mut handoffs = self.shares.reserve.handoffs.iter().rev();
        while room.lent() && (room.rank_full() || room.reserve_full()) {
            let (arrival, freed) = handoffs.next()?;
            room.leaving.push(*arrival);
            room.handoff = (room.handoff.0 - 1, room.handoff.1 - freed);
            room.rank = (room.rank.0 - 1, room.rank.1 - freed);
        }
        while room.rank_full() {
            room.displace(room.rank.0 >= MAX_MESSAGES_PER_RANK)?;
        }
        debug_assert!(room.lifecycle.1 + len <= LIFECYCLE_BYTES_PER_RANK && !room.reserve_full());
        Some(room.leaving)
    }

    /// [`Self::add`] in a collector keeping class shares: what leaves the
    /// reserve for `message` leaves as it is held, or not at all. Returns
    /// what left too, for [`MessageCollector::note_displaced`].
    fn add_displacing(&mut self, message: CollectedMessage) -> (AddOutcome, Fill) {
        let mut displaced = Fill::default();
        let takes_reserve = message.lifecycle() && self.unreserved_full(message.data.len());
        if takes_reserve && !self.contains(&message.hash) {
            let Some(leaving) = self.displaced_by(&message) else {
                return (AddOutcome::Full, displaced);
            };
            for arrival in leaving {
                let key = self.messages.get(&arrival).map(|m| m.hash);
                if let Some(left) = key.and_then(|key| self.take(&key)) {
                    let displaced = &mut displaced.0[left.kind.index()];
                    displaced.0 += 1;
                    displaced.1 += left.data.len();
                }
            }
        }
        (self.add(message), displaced)
    }

    /// What the capacity messages charged to `share` hold
    /// ([`CapacityParts::share`]).
    fn sender_capacity(&self, share: &[u8; 32]) -> (usize, usize) {
        self.shares.members.get(share).copied().unwrap_or_default()
    }

    /// That share has no room for a capacity message of `len` bytes more.
    fn sender_capacity_full(&self, share: &[u8; 32], len: usize) -> bool {
        let (count, bytes) = self.sender_capacity(share);
        count >= CAPACITY_MESSAGES_PER_MEMBER
            || bytes.saturating_add(len) > CAPACITY_BYTES_PER_MEMBER
    }

    /// Whether the held message with `key` is a capacity message only
    /// senders that are no known active prover delivered.
    fn holds_other_capacity(&self, key: &[u8; 32]) -> bool {
        self.held(key)
            .is_some_and(|held| held.capacity.is_some() && !held.prover)
    }

    /// Charge the held capacity message with `key` to the active prover's
    /// share `share`, if only other senders delivered it and that share has
    /// room. Without room it stays held as it was.
    fn promote_capacity(&mut self, key: &[u8; 32], share: [u8; 32]) {
        let full = |held| self.sender_capacity_full(&share, held);
        if !self.holds_other_capacity(key) || self.held_len(key).is_none_or(full) {
            return;
        }
        let held = self.seen.get(key);
        let Some(held) = held.and_then(|arrival| self.messages.get_mut(arrival)) else {
            return;
        };
        self.shares.remove(held);
        held.prover = true;
        if let Some(parts) = held.capacity.as_mut() {
            parts.share = share;
        }
        self.shares.add(held);
    }

    /// The room outside the reserve has none for a message of `len` bytes.
    fn unreserved_full(&self, len: usize) -> bool {
        let (count, bytes) = self.shares.unreserved;
        count >= MAX_MESSAGES_PER_RANK - RESERVED_MESSAGES_PER_RANK
            || bytes.saturating_add(len) > MAX_BYTES_PER_RANK - RESERVED_BYTES_PER_RANK
    }

    /// Whether `message` would take its sender over its share of this rank
    /// ([`SENDER_MESSAGES_PER_RANK`]); a copy already held is not, nor the
    /// sender's first message here up to what gossip carries
    /// ([`allowance_takes`]).
    fn over_sender_share(&self, message: &CollectedMessage) -> bool {
        let Some(sender) = message.rank_sender else {
            return false;
        };
        if self.seen.contains_key(&message.hash) {
            return false;
        }
        let (count, bytes) = self
            .shares
            .senders
            .get(&sender)
            .copied()
            .unwrap_or_default();
        !allowance_takes(
            count,
            bytes,
            message.data.len(),
            SENDER_MESSAGES_PER_RANK,
            SENDER_BYTES_PER_RANK,
            true,
        )
    }

    /// The carried records that rank as verified, each with whether every
    /// proof it holds is its own. A record ranks by holding only accepted
    /// proofs ([`CollectedMessage::proofs`]), at least one of them in no
    /// record ranked before it: those of the fewest operations come first,
    /// the oldest of those. Proofs are public once sent, so one proven
    /// operation makes any number of distinct bundles for free; with a new
    /// proof in each ranked record, they rank no more records than there are
    /// statements proven, however often each is signed or proved.
    ///
    /// A case remains for a bundle of several operations. Anyone can bundle
    /// one of them, x, with an operation z whose proof is accepted but which
    /// is refused at execution: ranked first, [x, z] makes x a replay in the
    /// honest bundle, which then leaves before those whose every proof is
    /// their own. One z serves any number of victims, as x is new in each.
    /// Against a bundle of two, [x, z] must be the older; against three or
    /// more it has fewer operations and ranks first at any age. A bundle of
    /// one operation, which our client builds unless the operation needs a
    /// settlement, ranks before any [x, z] and is not affected.
    ///
    /// The bundle our client builds for an operation a settlement pays for,
    /// [settlement claim, operation], never ranks, with or without a copy: a
    /// claim holds no proof a worker judges, so the bundle has no accepted
    /// proofs. Past a carried share or the total it leaves with the
    /// unverified, the oldest first, so newer junk its relay carried can take
    /// it out. It must then be submitted again as it was: its settlement pays
    /// for no other bundle.
    fn carried_verified(&self) -> HashMap<[u8; 32], bool> {
        let mut proven: Vec<&CollectedMessage> = self
            .messages
            .values()
            .filter(|m| m.carried && !m.proofs.is_empty())
            .collect();
        proven.sort_unstable_by_key(|m| (m.proofs.len(), m.admitted));
        let mut used: HashSet<[u8; 32]> = HashSet::new();
        proven
            .into_iter()
            .filter_map(|m| {
                let own = m.proofs.iter().filter(|p| !used.contains(*p)).count();
                used.extend(&m.proofs);
                (own > 0).then_some((m.hash, own == m.proofs.len()))
            })
            .collect()
    }

    /// Remove the carried records past their relay's carried share
    /// ([`CARRIED_MESSAGES_PER_RELAY`]), each relay's own, then those of any
    /// relay past the rank's carried total ([`CARRIED_MESSAGES_PER_RANK`]):
    /// the unverified before the verified ([`Self::carried_verified`]), or
    /// junk anyone writes took out a shield only this shard can propose, and
    /// of the verified, those that replay a proof before those whose every
    /// proof is their own, or a chain of replays that adds one proof a
    /// bundle, its bytes growing with each, took it out. Among each the
    /// oldest leave first, by when the collector first took them
    /// ([`CollectedMessage::admitted`]).
    fn evict_carried_over(&mut self) -> CarriedEvicted {
        let over_share = |held: &(usize, usize)| {
            held.0 > CARRIED_MESSAGES_PER_RELAY || held.1 > CARRIED_BYTES_PER_RELAY
        };
        let over_total = |held: &(usize, usize)| {
            held.0 > CARRIED_MESSAGES_PER_RANK || held.1 > CARRIED_BYTES_PER_RANK
        };
        let mut over: HashMap<[u8; 32], (usize, usize)> = self
            .shares
            .carried
            .iter()
            .filter(|(_, held)| over_share(held))
            .map(|(relay, held)| (*relay, *held))
            .collect();
        let mut total = self.shares.carried_total;
        if over.is_empty() && !over_total(&total) {
            return CarriedEvicted::default();
        }
        let relays = over.len();
        let verified = self.carried_verified();
        let mut evict = Vec::new();
        let mut rest = Vec::new();
        let mut carried: Vec<&CollectedMessage> =
            self.messages.values().filter(|m| m.carried).collect();
        // `None`, the unverified, sorts first.
        carried.sort_unstable_by_key(|m| (verified.get(&m.hash).copied(), m.admitted));
        for message in carried {
            let Some(relay) = message.rank_sender else {
                continue;
            };
            let len = message.data.len();
            match over.get_mut(&relay) {
                Some(held) if over_share(held) => {
                    held.0 -= 1;
                    held.1 -= len;
                    total.0 -= 1;
                    total.1 -= len;
                    evict.push(message.hash);
                }
                _ => rest.push((message.hash, len)),
            }
        }
        let shared = evict.len();
        for (hash, len) in rest {
            if !over_total(&total) {
                break;
            }
            total.0 -= 1;
            total.1 -= len;
            evict.push(hash);
        }
        let over_total = evict.len() > shared;
        let mut evicted = CarriedEvicted {
            messages: evict.len(),
            relays,
            over_total,
            ..CarriedEvicted::default()
        };
        for message in evict.iter().filter_map(|hash| self.take(hash)) {
            evicted.bytes += message.data.len();
            if verified.contains_key(&message.hash) {
                evicted.verified += 1;
                if evicted.bundles.len() < CARRIED_EVICT_NAMED {
                    use sha3::{Digest, Sha3_256};
                    let hash: [u8; 32] = Sha3_256::digest(&message.data).into();
                    evicted.bundles.push(hex::encode(&hash[..4]));
                }
            }
        }
        evicted
    }

    /// Add a message if not already seen and the rank isn't over its cap. A
    /// committee handoff or prover lifecycle operation the room outside the
    /// reserve has none for is held in the reserve
    /// ([`CollectedMessage::reserve`]).
    fn add(&mut self, mut message: CollectedMessage) -> AddOutcome {
        if self.seen.contains_key(&message.hash) {
            return AddOutcome::Duplicate;
        }
        if !self.has_room(message.data.len()) {
            return AddOutcome::Full;
        }
        message.reserve = (message.class == Class::Handoff || message.lifecycle())
            && self.unreserved_full(message.data.len());
        if message.admitted == 0 {
            message.admitted = ADMISSIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let arrival = self.arrivals;
        self.arrivals += 1;
        self.file(arrival, message);
        AddOutcome::Added
    }

    /// The rank is not over its cap with a message of `len` bytes more.
    fn has_room(&self, len: usize) -> bool {
        self.messages.len() < MAX_MESSAGES_PER_RANK
            && self.bytes.saturating_add(len) <= MAX_BYTES_PER_RANK
    }

    /// There is room for `message` without another leaving: in the rank and,
    /// for a carried record, in its relay's carried share
    /// ([`CARRIED_MESSAGES_PER_RELAY`]) and the rank's carried total
    /// ([`CARRIED_MESSAGES_PER_RANK`]).
    fn has_free_room(&self, message: &CollectedMessage) -> bool {
        let len = message.data.len();
        let within = |(count, bytes): (usize, usize), max_count: usize, max_bytes: usize| {
            count < max_count && bytes.saturating_add(len) <= max_bytes
        };
        let relay = message.rank_sender.filter(|_| message.carried);
        self.has_room(len)
            && relay.is_none_or(|relay| {
                let share = self.shares.carried.get(&relay).copied();
                within(
                    share.unwrap_or_default(),
                    CARRIED_MESSAGES_PER_RELAY,
                    CARRIED_BYTES_PER_RELAY,
                ) && within(
                    self.shares.carried_total,
                    CARRIED_MESSAGES_PER_RANK,
                    CARRIED_BYTES_PER_RANK,
                )
            })
    }

    /// Count each proof refused for good that `standing` finds refused no
    /// more as any other.
    fn unrefuse(&mut self, standing: impl Fn(&CollectedMessage) -> bool) {
        let held: Vec<[u8; 32]> = self.shares.refused.keys.iter().copied().collect();
        for key in held {
            let message = self.seen.get(&key).and_then(|a| self.messages.get_mut(a));
            let Some(message) = message.filter(|m| !standing(m)) else {
                continue;
            };
            self.shares.remove(message);
            message.refused = false;
            self.shares.add(message);
        }
    }

    /// The held message with `key`.
    fn held(&self, key: &[u8; 32]) -> Option<&CollectedMessage> {
        self.messages.get(self.seen.get(key)?)
    }

    /// The rank is not over its cap with a message of `len` bytes more, its
    /// proofs refused for good aside ([`yield_refused`]).
    fn has_room_past_refused(&self, len: usize) -> bool {
        let refused = self.shares.refused.seals;
        let refused_bytes = refused.prover.1.saturating_add(refused.other.1);
        self.messages.len().saturating_sub(refused.total()) < MAX_MESSAGES_PER_RANK
            && self.bytes.saturating_sub(refused_bytes).saturating_add(len) <= MAX_BYTES_PER_RANK
    }

    /// Hold `message`, not held yet, at `arrival`, and index it.
    fn file(&mut self, arrival: u64, message: CollectedMessage) {
        self.seen.insert(message.hash, arrival);
        if message.verified {
            self.verified.insert(message.hash);
        }
        if let Some(shard) = &message.shard {
            self.by_shard
                .entry(shard.address.clone())
                .or_default()
                .insert(message.hash);
        }
        self.bytes += message.data.len();
        self.shares.add(&message);
        self.shares.seal_ends.add(arrival, &message);
        self.shares.reserve.add(arrival, &message);
        self.messages.insert(arrival, message);
    }

    /// Keep only the messages `keep` accepts.
    fn retain(&mut self, keep: impl Fn(&CollectedMessage) -> bool) {
        let (seen, verified, by_shard, bytes, shares) = (
            &mut self.seen,
            &mut self.verified,
            &mut self.by_shard,
            &mut self.bytes,
            &mut self.shares,
        );
        self.messages.retain(|_, m| {
            let kept = keep(m);
            if !kept {
                unindex(seen, verified, by_shard, bytes, shares, m);
            }
            kept
        });
    }

    /// The length of the held message with `key`.
    fn held_len(&self, key: &[u8; 32]) -> Option<usize> {
        let arrival = self.seen.get(key)?;
        self.messages.get(arrival).map(|m| m.data.len())
    }

    /// Remove the message with `key`.
    fn take(&mut self, key: &[u8; 32]) -> Option<CollectedMessage> {
        let message = self.messages.remove(self.seen.get(key)?)?;
        unindex(
            &mut self.seen,
            &mut self.verified,
            &mut self.by_shard,
            &mut self.bytes,
            &mut self.shares,
            &message,
        );
        Some(message)
    }

    /// Mark the held messages with `keys` as refused only for now
    /// ([`CollectedMessage::deferred`]).
    fn mark_deferred(&mut self, keys: &HashSet<[u8; 32]>) {
        for key in keys {
            let Some(arrival) = self.seen.get(key) else {
                continue;
            };
            if let Some(message) = self.messages.get_mut(arrival) {
                message.deferred = true;
            }
        }
    }

    /// The held message with `key` is marked refused only for now.
    fn deferred(&self, key: &[u8; 32]) -> bool {
        self.seen
            .get(key)
            .and_then(|arrival| self.messages.get(arrival))
            .is_some_and(|message| message.deferred)
    }

    /// Mark the held message with `key` as collected at `at` while halted
    /// ([`CollectedMessage::halted_at`]); an earlier mark stays.
    fn mark_halted(&mut self, key: &[u8; 32], at: Instant) {
        let arrival = self.seen.get(key);
        if let Some(message) = arrival.and_then(|arrival| self.messages.get_mut(arrival)) {
            message.halted_at = earliest(message.halted_at, Some(at));
        }
    }

    /// When the held message with `key` was collected, if while halted.
    fn halted_at(&self, key: &[u8; 32]) -> Option<Instant> {
        self.messages.get(self.seen.get(key)?)?.halted_at
    }

    /// The single-shard proof with `key`'s shard frame.
    fn shard_frame(&self, key: &[u8; 32]) -> Option<&ShardFrame> {
        self.messages.get(self.seen.get(key)?)?.shard.as_ref()
    }

    fn contains(&self, key: &[u8; 32]) -> bool {
        self.seen.contains_key(key)
    }

    /// The held message with `key` is a storage epoch proof another sender
    /// delivered ([`Seals::other`]).
    fn holds_other_seal(&self, key: &[u8; 32]) -> bool {
        self.seen
            .get(key)
            .and_then(|arrival| self.messages.get(arrival))
            .is_some_and(|message| message.held_seal() && !message.prover)
    }

    /// The held message with `key` counts toward the active provers' share
    /// ([`CollectedMessage::prover`]), if held.
    fn held_prover(&self, key: &[u8; 32]) -> Option<bool> {
        self.seen
            .get(key)
            .and_then(|arrival| self.messages.get(arrival))
            .map(|message| message.prover)
    }

    /// Drop the held storage epoch proofs whose window ends at or before
    /// `frame`: no frame from it on can carry them. Counts them, held at
    /// `rank`, in `drops`, and adds their seats to `dropped`.
    fn take_closed_seals(
        &mut self,
        frame: u64,
        rank: u64,
        drops: &mut SealDrops,
        dropped: &mut Vec<window_seats::Dropped>,
    ) {
        let keys: Vec<[u8; 32]> = [true, false]
            .into_iter()
            .flat_map(|prover| self.shares.seal_ends.ended(prover, frame))
            .filter_map(|(_, _, arrival)| self.messages.get(arrival).map(|m| m.hash))
            .collect();
        for key in keys {
            if let Some(message) = self.take(&key) {
                drops.record(DropReason::Closed, rank, &message);
                dropped.push(window_seats::Dropped {
                    event: window_seats::SeatEvent::Closed,
                    prover: message.prover,
                    seats: message.seats,
                });
            }
        }
    }

    /// Note that a proposal of `frame` left the held message with `key` for
    /// a later frame, for `skip`; a frame's proposals count once.
    fn mark_passed(&mut self, key: &[u8; 32], frame: u64, skip: Skip) {
        let Some(message) = self
            .seen
            .get(key)
            .and_then(|arrival| self.messages.get_mut(arrival))
        else {
            return;
        };
        let passed = message.passed.get_or_insert(Passed {
            first: frame,
            last: frame,
            proposals: 0,
            skip,
        });
        if passed.proposals == 0 || passed.last != frame {
            passed.proposals = passed.proposals.saturating_add(1);
        }
        passed.first = passed.first.min(frame);
        passed.last = frame;
        passed.skip = skip;
    }

    /// Whose share the held storage epoch proof with `key` counts toward.
    fn held_seal_sender(&self, key: &[u8; 32]) -> Option<Option<[u8; 32]>> {
        self.seen
            .get(key)
            .and_then(|arrival| self.messages.get(arrival))
            .map(|message| message.sender)
    }

    /// Count the held storage epoch proof with `key` as an active prover's,
    /// delivered by `sender` ([`CollectedMessage::sender`]), and as vouched
    /// for if `vouched` ([`CollectedMessage::vouched`]).
    fn promote_seal(&mut self, key: &[u8; 32], sender: Option<[u8; 32]>, vouched: bool) {
        let Some(&arrival) = self.seen.get(key) else {
            return;
        };
        let Some(message) = self.messages.get_mut(&arrival) else {
            return;
        };
        self.shares.remove(message);
        self.shares.seal_ends.remove(arrival, message);
        message.prover = true;
        message.sender = sender;
        message.vouched |= vouched;
        self.shares.add(message);
        self.shares.seal_ends.add(arrival, message);
    }

    /// Count the held message with `key` as vouched for
    /// ([`CollectedMessage::vouched`]): a copy of it was. Its index by
    /// window end takes it by its own from then on ([`SealEnds`]).
    fn vouch(&mut self, key: &[u8; 32]) {
        let Some(&arrival) = self.seen.get(key) else {
            return;
        };
        let Some(message) = self.messages.get_mut(&arrival) else {
            return;
        };
        if !message.vouched {
            self.shares.seal_ends.remove(arrival, message);
            message.vouched = true;
            self.shares.seal_ends.add(arrival, message);
        }
    }

    /// The held message with `key` is vouched for
    /// ([`CollectedMessage::vouched`]).
    fn holds_vouched(&self, key: &[u8; 32]) -> bool {
        self.seen
            .get(key)
            .and_then(|arrival| self.messages.get(arrival))
            .is_some_and(|message| message.vouched)
    }

    /// The seats read of the held message with `key` ([`window_seats`]).
    fn held_seats(&self, key: &[u8; 32]) -> Option<&window_seats::Seats> {
        self.messages
            .get(self.seen.get(key)?)
            .map(|message| &message.seats)
    }

    /// The bytes of the held message with `key`.
    fn data(&self, key: &[u8; 32]) -> Option<&[u8]> {
        self.messages
            .get(self.seen.get(key)?)
            .map(|message| message.data.as_slice())
    }

    /// Held messages in arrival order, with their arrival numbers.
    fn iter(&self) -> impl Iterator<Item = (u64, &CollectedMessage)> {
        self.messages.iter().map(|(arrival, m)| (*arrival, m))
    }

    fn into_messages(self) -> impl Iterator<Item = CollectedMessage> {
        self.messages.into_values()
    }

    fn len(&self) -> usize {
        self.messages.len()
    }

    fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }
}

/// Outcome of an [`MessageCollector::add_message_outcome`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// Newly added to the mempool.
    Accepted,
    /// The collector already holds this message (already finalized, a byte
    /// duplicate, or superseded by a newer shard frame for the same shard).
    /// The submitter's work is NOT lost — a network submit handler should
    /// report this to the caller as success, not a dropped message.
    Duplicate,
    /// Rejected by a real filter; the message was NOT retained.
    Filtered(Refusal),
}

/// Why a submission was not retained. A submitter cannot read the
/// receiver's log, so a submit handler returns [`Refusal::reason`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Prover-only mode (degraded coverage) and not a prover message.
    ProverOnly,
    /// A shard frame's address is not in this node's committed shard set,
    /// which a node still executing older frames has not reached yet.
    UnknownShard,
    /// The rank's count or byte cap is reached.
    RankFull,
    /// A class share is full ([`Share`]): its reason names the share and
    /// keeps the text of [`Self::RankFull`], which senders of every release
    /// match to resend it. Until 2026-11-25 these were reported as
    /// [`Self::RankFull`], and archives' refusals of storage epoch proofs
    /// for their share read as a full rank buffer.
    ShareFull(Share),
    /// A shard frame failed verification against committed state.
    InvalidShardFrame,
    /// A shard frame waits for GLOBAL execution to reach its anchor, and this
    /// node holds no more of it: its shard's waiting frames are at their cap,
    /// or it came from neither this node nor a known active prover.
    AwaitingExecution,
    /// Nothing on this node takes messages from its collector: it proposes no
    /// GLOBAL frames ([`MessageCollector::set_no_proposer`]).
    NoProposer,
    /// An alt shard update failed its verifier.
    InvalidAltShardUpdate,
    /// Another shield of the same coin signed by the same key is pending
    /// here or awaits its GLOBAL decision (the collector's shield claims).
    ShieldClaimed,
    /// A storage epoch proof no member sends, larger than a proposal's seal
    /// share or proving more seats than one proof covers
    /// ([`CollectedMessage::unsendable_seal`]).
    UnsendableSeal,
    /// A storage epoch proof carrying a seal or settlement a finalized GLOBAL
    /// frame applied: GLOBAL refuses it whole ([`MessageCollector::mark_applied`]).
    AppliedSeatPart,
    /// A storage epoch proof whose window ended by the next GLOBAL frame to
    /// finalize: GLOBAL refuses it whole ([`CollectedMessage::window_ended`]).
    WindowEnded,
    /// A shard frame from neither this node nor a known active prover
    /// arrived while every verification slot was taken, or while another
    /// copy's verdict was slow: only theirs are held unverified.
    VerifierBusy,
    /// A message bundle not in its canonical encoding ([`admission_key`]).
    NotCanonical,
    /// A copy of a held precommit whose signature would decide between the
    /// two, from a sender with no check left until the next frame finalizes
    /// ([`precommit_copy`]).
    PrecommitUnchecked,
    /// A GLOBAL message bundle no GLOBAL frame carries: one with an empty
    /// request or more requests than a frame holds
    /// ([`crate::frame_bound::unproposable_global_message`]).
    UnproposableBundle,
}

impl Refusal {
    pub fn reason(self) -> &'static str {
        match self {
            Self::ProverOnly => "prover-only mode admits prover messages only",
            Self::UnknownShard => "shard frame address not in this node's committed shard set",
            Self::RankFull => "rank buffer full",
            Self::ShareFull(Share::Unreserved) => {
                "rank buffer full: the share of messages outside the reserve"
            }
            Self::ShareFull(Share::Capacity) => "rank buffer full: the capacity messages' share",
            Self::ShareFull(Share::OtherCapacity) => {
                "rank buffer full: the capacity message share of senders that are no known active prover"
            }
            Self::ShareFull(Share::Member) => {
                "rank buffer full: this sender's capacity message share"
            }
            Self::ShareFull(Share::Seals) => {
                "rank buffer full: active provers' storage epoch proof share"
            }
            Self::ShareFull(Share::SealsKept) => {
                "rank buffer full: room kept for another active prover's storage epoch proof due no later"
            }
            Self::ShareFull(Share::OtherSeals) => {
                "rank buffer full: other senders' storage epoch proof share"
            }
            Self::ShareFull(Share::Sender) => {
                "rank buffer full: this sender's storage epoch proof share"
            }
            Self::ShareFull(Share::Handoff) => {
                "rank buffer full: the committee handoffs' part of the reserve"
            }
            Self::ShareFull(Share::Unverified) => {
                "rank buffer full: the share of shard frames held unverified"
            }
            Self::ShareFull(Share::UnverifiedSender) => {
                "rank buffer full: this sender's share of shard frames held unverified"
            }
            Self::InvalidShardFrame => "shard frame failed verification",
            Self::AwaitingExecution => "shard frame waits for this node's GLOBAL execution, which holds such frames only from active provers and up to a cap per shard",
            Self::NoProposer => "this node is not an archive: it proposes no GLOBAL frames, so a message submitted to it would never be included",
            Self::InvalidAltShardUpdate => "alt shard update failed verification",
            Self::ShieldClaimed => "another shield of this coin signed by the same key is pending here or awaits its GLOBAL decision",
            Self::UnsendableSeal => "storage epoch proof larger than a GLOBAL proposal's seal share, or proving more seats than one proof covers",
            Self::AppliedSeatPart => "storage epoch proof seals or settles a seat part a finalized GLOBAL frame already applied, so GLOBAL refuses it whole",
            Self::WindowEnded => "storage epoch proof whose window ended by the next GLOBAL frame to finalize, so GLOBAL refuses it whole",
            Self::VerifierBusy => "shard frame not verifiable now: every verification slot is busy, and this node holds frames unverified only from active provers",
            Self::NotCanonical => "message bundle not in its canonical encoding: bytes after its timestamp or inside a request",
            Self::PrecommitUnchecked => "another copy of this precommit is held, and this sender has no signature check left until the next GLOBAL frame finalizes",
            Self::UnproposableBundle => "message bundle no GLOBAL frame carries: an empty request, or more requests than a frame holds",
        }
    }

    /// The same message may be accepted later: the submitter should retry.
    pub fn retryable(self) -> bool {
        matches!(
            self,
            Self::RankFull
                | Self::ShareFull(_)
                | Self::AwaitingExecution
                | Self::ShieldClaimed
                | Self::VerifierBusy
                | Self::PrecommitUnchecked
        )
    }
}

/// A verifier's judgement of the shard frames a bundle carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShardFrameVerdict {
    /// Every shard frame is certified and valid in committed state.
    Valid,
    /// A shard frame is invalid (for example, a forged certificate).
    Invalid(String),
    /// Committed state cannot judge it now; it may be valid later.
    Unavailable(String),
    /// As [`Self::Unavailable`], but not held: the frames held for its shard
    /// are at their cap. The submitter may retry.
    Full(String),
}

/// Who delivered a message to the collector, as far as the receiving node
/// can tell. Only a [`Provenance::Prover`] delivery may hold a shard frame
/// unverified, while it waits for GLOBAL execution or for a verification
/// slot: its certificate is not checked then, so any other sender could
/// fill its shard's places, or a rank's count, with forged headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// This node itself, or a peer whose identity resolves to an active
    /// prover.
    Prover,
    /// Any other sender.
    Other,
}

impl Provenance {
    /// Whether a shard frame this sender delivered may be held before it is
    /// verified: the one test every unverified hold passes, whether every
    /// verification slot is busy, another copy's verdict is slow, or
    /// committed state cannot judge it yet. Anyone can write a header, and
    /// held unverified ones are reserved messages: from any sender, they
    /// filled a rank's count and refused every shard header at it.
    pub fn holds_unverified(self) -> bool {
        self == Self::Prover
    }
}

/// Who delivered `data`, for a submit path that admits it without verifying
/// shard frames first. `active_prover` tells whether the sender is an active
/// prover and runs only for a message carrying a storage epoch proof, the one
/// kind held by sender (`SEAL_BYTES_HELD`): it hashes the sender's key and
/// reads the prover registry, on the submit runtime or the receive loop. Any
/// other message is admitted as these paths admitted every message before.
pub fn sender_provenance(data: &[u8], active_prover: impl FnOnce() -> bool) -> Provenance {
    if carries_storage_epoch_proof(data) && !active_prover() {
        Provenance::Other
    } else {
        Provenance::Prover
    }
}

/// `data` is a message bundle with a storage epoch proof among its requests.
/// Read in place: a proof is hundreds of kilobytes, and decoding the bundle
/// ([`storage_kinds`]) copies it.
fn carries_storage_epoch_proof(data: &[u8]) -> bool {
    use quil_execution::global_intrinsic::storage_epoch_proof::TYPE_STORAGE_EPOCH_PROOF;
    use quil_execution::message_envelope::{TYPE_MESSAGE_BUNDLE, TYPE_MESSAGE_REQUEST};
    let word = |at: usize| {
        data.get(at..at.checked_add(4)?)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    };
    if word(0) != Some(TYPE_MESSAGE_BUNDLE) {
        return false;
    }
    let Some(requests) = word(4) else {
        return false;
    };
    let mut at = 8usize;
    // Each request takes at least its length word, so this ends at the end of
    // `data` whatever count it claims.
    for _ in 0..requests {
        let Some(len) = word(at) else {
            return false;
        };
        at += 4;
        // A request is its type, its payload's length, then the payload,
        // which starts with the operation's type.
        if len >= 12
            && word(at) == Some(TYPE_MESSAGE_REQUEST)
            && word(at + 8) == Some(TYPE_STORAGE_EPOCH_PROOF)
        {
            return true;
        }
        let Some(next) = at.checked_add(len as usize) else {
            return false;
        };
        at = next;
    }
    false
}

/// Verifies the shard frames of a bundle ([`MessageCollector::set_shard_frame_verifier`]).
pub type ShardFrameVerifier = std::sync::Arc<dyn Fn(&[u8]) -> ShardFrameVerdict + Send + Sync>;

/// A [`ShardFrameVerifier`] that is also told who delivered the bundle
/// ([`MessageCollector::set_shard_frame_verifier_with_provenance`]).
pub type ProvenanceShardFrameVerifier =
    std::sync::Arc<dyn Fn(&[u8], Provenance) -> ShardFrameVerdict + Send + Sync>;

/// Shard-frame verifications run at once; past it, frames are held
/// unverified.
const MAX_CONCURRENT_VERIFICATIONS: usize = 4;

/// How long a copy of a shard frame under verification waits for that
/// verdict before it is held unverified.
const VERIFICATION_WAIT: Duration = Duration::from_secs(2);

/// Why a copy of a shard frame was not claimed for verification
/// ([`MessageCollector::claim_verification`]).
enum Unclaimed {
    /// The verdict on another copy superseded it.
    Superseded,
    /// Another copy was still under verification after [`VERIFICATION_WAIT`].
    Busy,
}

/// A claim on verifying one shard frame ([`MessageCollector::claim_verification`]),
/// released however the admission ends.
struct VerificationClaim<'a> {
    collector: &'a MessageCollector,
    frame: (Vec<u8>, u64),
}

impl Drop for VerificationClaim<'_> {
    fn drop(&mut self) {
        self.collector.verifying.lock().unwrap().remove(&self.frame);
        self.collector.verification_ended.notify_all();
    }
}

/// A message a proposal may copy: its rank, arrival number and contents.
type Candidate<'a> = (u64, u64, &'a CollectedMessage);

/// The order a proposal takes capacity messages in: active provers' first,
/// each part oldest first (by [`CollectedMessage::admitted`], which a rebase
/// keeps): a collector drops one 10 finalized frames after its rank, and its
/// sender waits up to 120 frames to send it again. Taken newest first, those
/// that later arrivals passed over aged out untaken, and sectors waited days
/// for their certificates (2026-11-30). Taken by age alone, older messages
/// from identities anyone can make took whole proposals; behind provers in
/// every one, a member still joining could wait for good. So one `turn` in
/// [`OTHER_CAPACITY_EVERY`] takes other senders' first, up to half of what
/// a proposal takes.
fn capacity_order(mut capacity: Vec<Candidate<'_>>, turn: u64) -> Vec<Candidate<'_>> {
    capacity.sort_unstable_by_key(|c| (!c.2.prover, c.2.admitted, c.0, c.1));
    if !turn.is_multiple_of(OTHER_CAPACITY_EVERY) {
        return capacity;
    }
    let (mut count, mut bytes) = (0usize, 0usize);
    let (mut first, rest): (Vec<_>, Vec<_>) = capacity.into_iter().partition(|c| {
        let len = c.2.data.len();
        let ahead = !c.2.prover
            && count < CAPACITY_MESSAGES_PER_PROPOSAL / 2
            && bytes + len <= CAPACITY_BYTES_PER_PROPOSAL / 2;
        if ahead {
            count += 1;
            bytes += len;
        }
        ahead
    });
    first.extend(rest);
    first
}

/// What a proposal copy has taken so far.
struct Copied<'a> {
    taken: Vec<Candidate<'a>>,
    bytes: usize,
    max_items: usize,
    /// For a GLOBAL proposal, the bundles and requests its block carries
    /// so far: neither `max_items` messages nor the bytes bound them.
    block: Option<crate::frame_bound::GlobalBlockBudget>,
}

/// The most requests a bundle carries and still rides a GLOBAL proposal in
/// its turn. One with more goes after every other message, in the room they
/// leave: one bundle may carry every request a block has room for. No sender
/// in this tree bundles more than two (`quil-client`'s `send_claimed_bundle`:
/// a fee claim and its operation); eight times that leaves room for others'.
const LARGE_BUNDLE_REQUESTS: usize = 16;

/// Whether a bundle of `requests` rides a GLOBAL proposal after every other
/// message ([`LARGE_BUNDLE_REQUESTS`]).
pub(crate) fn rides_last(requests: usize) -> bool {
    requests > LARGE_BUNDLE_REQUESTS
}

/// Whether `m` is a bundle that [`rides_last`].
fn large_bundle(m: &CollectedMessage) -> bool {
    rides_last(crate::frame_bound::global_message_requests(&m.data))
}

/// The bundles and requests `candidates` add to a GLOBAL block.
fn block_items<'a>(
    candidates: impl Iterator<Item = &'a Candidate<'a>>,
) -> crate::frame_bound::FrameItems {
    candidates.fold(Default::default(), |items, c| {
        items.plus(crate::frame_bound::FrameItems {
            bundles: 1,
            requests: crate::frame_bound::global_message_requests(&c.2.data),
            openings: 0,
        })
    })
}

impl<'a> Copied<'a> {
    /// Take all of `candidates` if together they fit under `cap` bytes,
    /// and a GLOBAL proposal's block carries them.
    fn take(&mut self, candidates: Vec<Candidate<'a>>, cap: usize) -> bool {
        self.take_leaving(candidates, cap, Default::default())
    }

    /// [`Self::take`], if a GLOBAL proposal's block then still has room for
    /// `reserve`.
    fn take_leaving(
        &mut self,
        candidates: Vec<Candidate<'a>>,
        cap: usize,
        reserve: crate::frame_bound::FrameItems,
    ) -> bool {
        let bytes: usize = candidates.iter().map(|c| c.2.data.len()).sum();
        let mut block = self.block.clone();
        let carried = block.as_mut().is_none_or(|block| {
            candidates.iter().all(|c| {
                let requests = crate::frame_bound::global_message_requests(&c.2.data);
                block.take_leaving(requests, reserve)
            })
        });
        let fits = carried
            && self.taken.len() + candidates.len() <= self.max_items
            && self.bytes.saturating_add(bytes) <= cap;
        if fits {
            self.block = block;
            self.bytes += bytes;
            self.taken.extend(candidates);
        }
        fits
    }
}

/// Take the prover lifecycle operations ([`CollectedMessage::lifecycle`]) of
/// `others` into `copied`, up to `room` bytes, within `cap` and leaving
/// `reserve` as [`Copied::take_leaving`] does: each time the one whose sender
/// would then have the fewest bytes among them, the first in their order of
/// those equal. So a sender's large operations, or many small ones, wait
/// behind what every sender with less has waiting, and one alone may take all
/// of it. By what they are, not by who relayed them: a member still joining
/// is no active prover yet, and nothing tells its relay's operations from
/// other bundles it relays. Returns what was not taken, in its order.
fn take_lifecycle<'a>(
    copied: &mut Copied<'a>,
    others: Vec<Candidate<'a>>,
    room: usize,
    cap: usize,
    reserve: crate::frame_bound::FrameItems,
) -> Vec<Candidate<'a>> {
    let mut taken = vec![false; others.len()];
    // Each sender's, as (bytes, place in the order), to be taken from the
    // end: its smallest is always the one that leaves it with the least.
    let mut senders: HashMap<LifecycleSender, Vec<(usize, usize)>> = HashMap::new();
    for (place, candidate) in others.iter().enumerate() {
        if candidate.2.lifecycle() {
            let waiting = senders.entry(candidate.2.lifecycle_sender).or_default();
            waiting.push((candidate.2.data.len(), place));
        }
    }
    for waiting in senders.values_mut() {
        waiting.sort_unstable_by(|a, b| b.cmp(a));
    }
    // Each sender's next, as (what it would then have, place, sender).
    let mut next: BinaryHeap<_> = senders
        .iter()
        .filter_map(|(sender, waiting)| waiting.last().map(|(len, place)| (*len, *place, *sender)))
        .map(std::cmp::Reverse)
        .collect();
    let mut bytes = 0usize;
    while let Some(std::cmp::Reverse((would_have, place, sender))) = next.pop() {
        let len = others[place].2.data.len();
        // The rest of this sender's are no smaller.
        if bytes + len > room {
            continue;
        }
        let mut has = would_have - len;
        if copied.take_leaving(vec![others[place]], cap, reserve) {
            taken[place] = true;
            bytes += len;
            has = would_have;
        }
        let waiting = senders.entry(sender).or_default();
        waiting.pop();
        if let Some((len, place)) = waiting.last() {
            next.push(std::cmp::Reverse((has + len, *place, sender)));
        }
    }
    let rest = others.into_iter().zip(taken).filter(|(_, taken)| !taken);
    rest.map(|(candidate, _)| candidate).collect()
}

/// How long a shield's claims stay held once a finalized frame carried it:
/// past the window in which GLOBAL commits its relay (a header rides GLOBAL
/// at most 12 GLOBAL frames after its anchor). By then a committed shield's
/// sources are consumed, and the application engine refuses any other shield
/// of them on arrival; a coin whose shield the commit rejected is free again.
const CARRIED_SHIELD_HOLD: Duration = Duration::from_secs(600);

/// How often refused shields are logged while they continue.
const SHIELD_REFUSAL_LOG_EVERY: Duration = Duration::from_secs(600);

/// How often the message holding a coin's claim is asked again whether its
/// proofs failed to verify here, while other shields of the coin arrive.
const SHIELD_REFUTATION_RECHECK: Duration = Duration::from_secs(1);

/// Statements whose held shield failed its proof verification here, kept at
/// most this many (the oldest goes first), each for [`CARRIED_SHIELD_HOLD`].
const REFUTED_STATEMENTS_KEPT: usize = 4096;

/// Judges whether a held message's confidential proofs failed to verify on
/// this node: `Some` with the statements of its shields whose own proof
/// failed. It reads only the verdict cache, so it runs under the buffers'
/// lock.
pub type ProofJudge = Box<dyn Fn(&[u8]) -> Option<Vec<[u8; 32]>>>;

/// Makes a [`ProofJudge`] before the collector takes its locks (the token
/// policy is read then, under the execution engines' lock)
/// ([`MessageCollector::set_rejected_proofs`]).
pub type RejectedProofs = std::sync::Arc<dyn Fn() -> Option<ProofJudge> + Send + Sync>;

/// The held messages holding a coin's claim: every one carrying the shield
/// statement that claims it. The first is asked whether its proofs failed
/// here; the others hold the coin with it, and one of them takes its place
/// when it leaves.
struct ClaimHolders {
    statement: [u8; 32],
    first: [u8; 32],
    /// One key per other held message carrying `statement`. A key whose
    /// message left goes when that is found: when the message is removed
    /// or dropped, when it would take the first's place, or at the latest
    /// when the next finalized frame prunes the claims. So the set never
    /// holds more than the messages held since that frame.
    others: HashSet<[u8; 32]>,
    /// When the first was last asked whether its proofs failed here.
    checked: Option<Instant>,
}

impl ClaimHolders {
    fn new(first: [u8; 32], statement: [u8; 32]) -> Self {
        Self {
            statement,
            first,
            others: HashSet::new(),
            checked: None,
        }
    }

    fn includes(&self, key: &[u8; 32]) -> bool {
        self.first == *key || self.others.contains(key)
    }

    /// The first left: another holder still held (`holds`) takes its place.
    /// `false` when none is left.
    fn succeed(&mut self, holds: impl Fn(&[u8; 32]) -> bool) -> bool {
        while let Some(next) = self.others.iter().next().copied() {
            self.others.remove(&next);
            if holds(&next) {
                self.first = next;
                self.checked = None;
                return true;
            }
        }
        false
    }
}

/// The coins pending shields claim
/// ([`quil_execution::ExecutionEngineManager::shield_claims`]): a coin's
/// owner has one shield statement of it pending here at a time. Every
/// shield of a coin after the first could only be rejected by the global
/// commit, which credits no fee for it, after this shard and every archive
/// verified its proof. Every held message carrying the statement holds the
/// coin, so it is free only once none is left: one leaving (superseded,
/// dropped, removed, pruned, replaced by a union) frees nothing while
/// another still carries the shield.
///
/// The owner's signature covers the statement, not the proof, so anyone who
/// saw a shield can send copies of it with other proof bytes, and a
/// statement the owner signed earlier stays valid: neither may keep the
/// owner's shield out. Copies of the holders' statement are never refused.
/// A first holder whose proofs failed to verify here can never execute
/// anywhere (a verdict depends on the bytes and the network's policy alone):
/// when its own shield's proof failed, the coin is free, and copies of its
/// statement take no coin for [`CARRIED_SHIELD_HOLD`]; when another of its
/// operations failed, it leaves and the next holder takes its place. A
/// later holder's failure marks nothing, so a copy sent after an honest
/// shield cannot free its coin. A shield a finalized frame carried executed
/// with a valid proof, and holds its coin against any other message.
#[derive(Default)]
struct ShieldClaims {
    /// The holders of each coin a held message claims.
    held: HashMap<[u8; 32], ClaimHolders>,
    /// Each coin a shield a finalized frame carried claims, with that
    /// message's key and when the frame was finalized here.
    carried: HashMap<[u8; 32], ([u8; 32], Instant)>,
    /// Statements whose held shield failed its proof verification here, and
    /// when that was found.
    refuted: HashMap<[u8; 32], Instant>,
    /// Shields refused since the last line, and when that was logged.
    refused: u64,
    logged: Option<Instant>,
}

impl ShieldClaims {
    /// Whether message `key`, making `claims`, claims a coin another message
    /// holds: one a finalized frame carried within [`CARRIED_SHIELD_HOLD`]
    /// of `now`, or one held messages this collector still holds (`holds`)
    /// claim under another statement. A holder that left gives up its place
    /// here. The first holder is asked whether its proofs failed here
    /// (`rejected`, at most once per [`SHIELD_REFUTATION_RECHECK`] per
    /// holder: `Some` with the statements of its shields whose own proof
    /// failed): if its own shield's did, the coin is free and the statement
    /// is remembered; if another of its operations did, it gives up its
    /// place (a bundle that pairs another's honest shield with a garbage
    /// operation marks nothing).
    fn taken(
        &mut self,
        key: &[u8; 32],
        claims: &[ShieldClaim],
        now: Instant,
        holds: impl Fn(&[u8; 32]) -> bool,
        rejected: impl Fn(&[u8; 32]) -> Option<Vec<[u8; 32]>>,
    ) -> bool {
        for claim in claims {
            if self.carried.get(&claim.coin).is_some_and(|(carrier, at)| {
                carrier != key && now.saturating_duration_since(*at) < CARRIED_SHIELD_HOLD
            }) {
                return true;
            }
            // Each pass either ends or takes one holder out, so a coin's
            // holders are each looked at once however many left.
            while let Some(holders) = self.held.get_mut(&claim.coin) {
                if holders.includes(key) {
                    break;
                }
                if !holds(&holders.first) {
                    if !holders.succeed(&holds) {
                        self.held.remove(&claim.coin);
                    }
                    continue;
                }
                let due = holders.checked.is_none_or(|at| {
                    now.saturating_duration_since(at) >= SHIELD_REFUTATION_RECHECK
                });
                if due {
                    holders.checked = Some(now);
                    if let Some(failed) = rejected(&holders.first) {
                        let statement = holders.statement;
                        if failed.contains(&statement) {
                            self.held.remove(&claim.coin);
                            self.refute(statement, now);
                        } else if !holders.succeed(&holds) {
                            self.held.remove(&claim.coin);
                        }
                        continue;
                    }
                }
                if holders.statement != claim.statement {
                    return true;
                }
                break;
            }
        }
        false
    }

    /// Remember that a held shield of `statement` failed its proof here.
    fn refute(&mut self, statement: [u8; 32], now: Instant) {
        if self.refuted.len() >= REFUTED_STATEMENTS_KEPT && !self.refuted.contains_key(&statement) {
            if let Some(oldest) = self
                .refuted
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(statement, _)| *statement)
            {
                self.refuted.remove(&oldest);
            }
            crate::bounded_warn::note_full(
                "refuted shield statements",
                REFUTED_STATEMENTS_KEPT,
                "a flood of shields with false proofs: a forgotten one sent again holds its coin until its proof fails again",
            );
        }
        self.refuted.insert(statement, now);
    }

    /// Message `key`, now held, makes `claims`: it holds each coin nothing
    /// else holds, and each its statement already holds, unless its
    /// statement failed its proof here lately.
    fn hold(&mut self, key: [u8; 32], claims: &[ShieldClaim], now: Instant) {
        for claim in claims {
            let refuted = self
                .refuted
                .get(&claim.statement)
                .is_some_and(|at| now.saturating_duration_since(*at) < CARRIED_SHIELD_HOLD);
            if refuted {
                continue;
            }
            match self.held.get_mut(&claim.coin) {
                Some(holders) => {
                    if holders.statement == claim.statement && holders.first != key {
                        holders.others.insert(key);
                    }
                }
                None => {
                    self.held
                        .insert(claim.coin, ClaimHolders::new(key, claim.statement));
                }
            }
        }
    }

    /// Held message `from` gave its place to `to`, which carries the same
    /// shields (a union of a shard frame's copies differs from the copy it
    /// extends only in the frame's certificate): the coins `from` held stay
    /// held, by `to`.
    fn rekey(&mut self, from: &[u8; 32], to: [u8; 32]) {
        for holders in self.held.values_mut() {
            if holders.first == *from {
                holders.first = to;
                holders.others.remove(&to);
            } else if holders.others.remove(from) && holders.first != to {
                holders.others.insert(to);
            }
        }
    }

    /// Held messages `keys` left: each gives up its place, and a coin is
    /// free once none of its holders is left. Whether the next first holder
    /// is still held is found when the coin is next claimed.
    fn forget(&mut self, keys: &HashSet<[u8; 32]>) {
        self.held.retain(|_, holders| {
            holders.others.retain(|key| !keys.contains(key));
            !keys.contains(&holders.first) || holders.succeed(|_| true)
        });
    }

    /// A finalized frame carried message `key`, making `claims`, at `now`.
    fn carry(&mut self, key: [u8; 32], claims: &[ShieldClaim], now: Instant) {
        for claim in claims {
            self.held.remove(&claim.coin);
            self.carried.insert(claim.coin, (key, now));
        }
    }

    /// Forget the holders no longer held, and holds and refuted statements
    /// that ran out.
    fn prune(&mut self, now: Instant, holds: impl Fn(&[u8; 32]) -> bool) {
        self.held.retain(|_, holders| {
            holders.others.retain(|key| holds(key));
            holds(&holders.first) || holders.succeed(&holds)
        });
        self.carried
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < CARRIED_SHIELD_HOLD);
        self.refuted
            .retain(|_, at| now.saturating_duration_since(*at) < CARRIED_SHIELD_HOLD);
    }

    fn note_refused(&mut self, now: Instant) {
        self.refused += 1;
        self.report(now);
    }

    /// The line for the shields refused since the last one, if one is due:
    /// the first at once, then at most one per [`SHIELD_REFUSAL_LOG_EVERY`].
    fn report(&mut self, now: Instant) {
        if self.refused == 0
            || self
                .logged
                .is_some_and(|at| now.saturating_duration_since(at) < SHIELD_REFUSAL_LOG_EVERY)
        {
            return;
        }
        self.logged = Some(now);
        tracing::info!(
            refused = self.refused,
            pending_claims = self.held.len(),
            carried_claims = self.carried.len(),
            refuted_statements = self.refuted.len(),
            scope = "a wallet or peer",
            action = "none here: a wallet seeing this for its own shield sent another shield of \
                      a coin before its earlier one was decided; it is taken once that one is \
                      rejected or fails its proof here, and refused for good once it commits",
            "message collector: shields of a coin whose owner's earlier shield is pending or \
             awaits its GLOBAL decision refused since the last line"
        );
        self.refused = 0;
    }
}
#[cfg(test)]
thread_local! {
    /// Run once, with no collector lock held, between the two steps of
    /// [`MessageCollector::mark_proofs_rejected`]: a submission arriving
    /// while a proposal drops bundles whose proofs failed.
    static DROP_GAP_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

/// Run `hook` at the next gap of [`MessageCollector::mark_proofs_rejected`]
/// on this thread.
#[cfg(test)]
pub(crate) fn set_drop_gap_hook(hook: Box<dyn FnOnce()>) {
    DROP_GAP_HOOK.with(|cell| *cell.borrow_mut() = Some(hook));
}

#[cfg(test)]
fn run_drop_gap_hook() {
    if let Some(hook) = DROP_GAP_HOOK.with(|cell| cell.borrow_mut().take()) {
        hook();
    }
}

#[cfg(test)]
thread_local! {
    /// Run once, with no collector lock held, just before an admitted
    /// message takes the buffers' lock to be filed: another copy arriving
    /// after this one found none held.
    static FILE_GAP_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

/// Run `hook` at the next filing gap of [`MessageCollector::admit`] on this
/// thread.
#[cfg(test)]
fn set_file_gap_hook(hook: Box<dyn FnOnce()>) {
    FILE_GAP_HOOK.with(|cell| *cell.borrow_mut() = Some(hook));
}

#[cfg(test)]
fn run_file_gap_hook() {
    if let Some(hook) = FILE_GAP_HOOK.with(|cell| cell.borrow_mut().take()) {
        hook();
    }
}

/// Thread-safe message collector. The message receive loop (writer)
/// adds messages via `add_message`. The leader provider (reader)
/// drains messages via `collect_for_rank`.
pub struct MessageCollector {
    buffers: RwLock<HashMap<u64, RankBuffer>>,
    /// When true, only prover-protocol messages are accepted.
    prover_only_mode: std::sync::atomic::AtomicBool,
    /// Nothing takes messages from this collector.
    no_proposer: std::sync::atomic::AtomicBool,
    /// Per-shard last-seen-frame deduplication. Mirrors Go's
    /// `shardFrameDedup` at `message_collector.go:255-269`. Different
    /// delivery paths (pubsub vs gRPC) can produce different
    /// serializations of the same shard frame; hash dedup misses
    /// those, but `(shard_address, frame_number)` catches them.
    shard_frame_dedup: RwLock<HashMap<Vec<u8>, u64>>,
    /// Hashes of messages already included in a finalized frame. A
    /// message here is never re-collected or re-accepted — this is the
    /// "consume on finalize" half of the lifecycle. Mirrors the effect
    /// of Go's per-frame `lockCollectorMessage`, which prevents an
    /// already-included message from being proposed again.
    /// Skipped messages ([`Self::mark_skipped`]) are held apart, so
    /// skipped junk cannot evict a taken message.
    finalized: RwLock<ConsumedSet>,
    /// The messages the last [`Self::collect_for_rank`] aged out, whole, so
    /// that a proposal carrying one forward right after
    /// ([`Self::carry_forward`]) keeps its record: its sender's share, its
    /// mark ([`Self::mark_deferred`]) and its checks. Each collection past
    /// the first retention window replaces it, so it holds no more than one
    /// collection took out of `buffers`. Taken after `buffers`.
    aged: std::sync::Mutex<HashMap<[u8; 32], CollectedMessage>>,
    /// The set of CURRENT valid shard addresses (a shard `FrameHeader`'s
    /// `address` — the L2‖prefix filter). Refreshed from the shards store. Used
    /// to preemptively reject shard frames whose address is not a real current
    /// shard (e.g. an old 4096-grid division that no longer exists). Empty =
    /// "not yet loaded" → the address check is skipped (fail-open) so a fresh
    /// node doesn't drop everything before its first refresh.
    valid_shard_addresses: RwLock<HashSet<Vec<u8>>>,
    /// The last successful refresh of that set, for the rejection summary.
    admission_refresh: std::sync::Mutex<AdmissionRefresh>,
    /// The newest rank this collector has been collected, copied or carried
    /// at. [`Self::add_message_newest`] files arrivals here.
    newest_rank: std::sync::atomic::AtomicU64,
    /// Ranks of the latest finalized frames, oldest first, at most
    /// `RETENTION_WINDOW + 1` ([`Self::prune_after_finalization`]).
    finalized_ranks: std::sync::Mutex<VecDeque<u64>>,
    /// Keys of held messages this node leaves out of its GLOBAL proposals,
    /// oldest first, at most [`SET_ASIDE_HELD`] ([`Self::set_aside`]).
    set_aside: std::sync::Mutex<VecDeque<[u8; 32]>>,
    /// The GLOBAL proof lane ([`Self::set_proof_lane`]): messages pending
    /// there or held accepted stay past the retention window.
    proof_lane: std::sync::OnceLock<std::sync::Arc<crate::global_proof_lane::GlobalProofLane>>,
    /// What this node's trials learned of held messages that ride last, at
    /// most [`SET_ASIDE_HELD`] ([`Self::note_least_cost`]).
    least_costs: std::sync::Mutex<LeastCosts>,
    /// Admission check of shard frames. With one installed, a shard frame is
    /// held only once verified, and a verified frame supersedes its shard's
    /// lower frames: a stall then holds one proof per shard instead of every
    /// member's copy of every frame, and no forged header can stand in for a
    /// real one.
    shard_frame_verifier: RwLock<Option<ProvenanceShardFrameVerifier>>,
    verifications: std::sync::atomic::AtomicUsize,
    /// Highest VERIFIED frame admitted per shard address, with the most
    /// signers a verified copy of it carries. Only verified frames move it:
    /// an unverified height would let an invalid candidate suppress valid
    /// frames.
    verified_tips: std::sync::Mutex<HashMap<Vec<u8>, Tip>>,
    /// Single-shard frames under verification now, `(address, frame)`.
    /// Members' copies of a frame differ (each certificate can carry other
    /// signers) and arrive together; a copy waits for the verdict on the
    /// first instead of taking a verification of its own.
    verifying: std::sync::Mutex<HashSet<(Vec<u8>, u64)>>,
    verification_ended: std::sync::Condvar,
    /// When each shard's proof last rode a finalized frame, numbered by the
    /// finalizations this collector has seen. A proposal over its budget
    /// takes the shards that have waited longest.
    included: std::sync::Mutex<HashMap<Vec<u8>, u64>>,
    finalizations: std::sync::atomic::AtomicU64,
    /// The shard frames finalized frames carried, by shard address (the
    /// newest [`INCLUDED_FRAMES_KEPT`] of each). Another copy of one, in any
    /// bundle, is a duplicate: GLOBAL credits a shard frame per frame that
    /// carries it, so carrying it again would credit it again.
    included_frames: std::sync::Mutex<HashMap<Vec<u8>, BTreeSet<u64>>>,
    /// Set while submits are refused for a full rank buffer, so an accepted
    /// submit takes `rank_full` only to end the stretch.
    rank_full_active: std::sync::atomic::AtomicBool,
    /// The log of submits refused for a full rank buffer.
    rank_full: std::sync::Mutex<RankFullLog>,
    /// Carried records evicted past their relay's carried share.
    carried_evicted: std::sync::Mutex<CarriedEvictLog>,
    displaced: std::sync::Mutex<DisplacedLog>,
    /// Ranks keep class shares ([`Self::set_class_shares`]).
    class_shares: std::sync::atomic::AtomicBool,
    /// Set while submits are refused over a class share of a rank.
    share_full_active: std::sync::atomic::AtomicBool,
    /// The log of submits refused over a class share of a rank.
    share_full: std::sync::Mutex<ShareFullLog>,
    /// Messages a GLOBAL proposal refused for good
    /// ([`Self::remove_refused`]), whose copies held again take only room no
    /// other proof needs ([`CollectedMessage::refused`]).
    refused: std::sync::Mutex<RefusedKeys>,
    /// The log of held and deferred storage epoch proofs over a frame's
    /// seal budget ([`MessageCollector::note_oversize_seal`]).
    oversize_seals: std::sync::Mutex<OversizeSealLog>,
    /// Set while a shard mempool refuses submits over their sender's share
    /// of a rank.
    sender_full_active: std::sync::atomic::AtomicBool,
    /// The log of submits refused over their sender's share of a rank.
    sender_full: std::sync::Mutex<SenderFullLog>,
    /// The seats of storage epoch proofs by window end, logged once each
    /// ends ([`window_seats`]). Locked after `buffers` when both are.
    window_seats: std::sync::Mutex<window_seats::WindowSeats>,
    /// The window lines logged, for tests.
    #[cfg(test)]
    windows_ended: std::sync::Mutex<Vec<window_seats::WindowCounts>>,
    /// Held storage epoch proofs dropped without riding a frame, since the
    /// last summary.
    seal_drops: std::sync::Mutex<SealDropLog>,
    /// The refused storage epoch proof each share keeps the next room freed
    /// for ([`seal_waiting::SealWaiting`]). Taken under the buffers' lock.
    seal_waiting: std::sync::Mutex<seal_waiting::SealWaiting>,
    /// When finalized frames freed room in the active provers' share
    /// ([`seal_room::SealDrains`]), for [`Self::seal_room_in`]. Never locked
    /// with another lock held.
    seal_drains: std::sync::Mutex<seal_room::SealDrains>,
    /// The newest GLOBAL frame this node saw finalized
    /// ([`Self::note_finalized_frame`]), 0 until one
    /// ([`Self::next_seal_frame`]). A proposal's frame does not count: one
    /// built on ancestors not yet finalized may be abandoned.
    finalized_frame: std::sync::atomic::AtomicU64,
    /// Seat parts ([`seat_part`]) finalized frames applied, as execution
    /// reported them ([`Self::mark_applied`]) or committed state shows them
    /// ([`Self::learn_committed`]). Taken after the buffers' lock.
    applied: std::sync::Mutex<AppliedParts>,
    /// Set while shard-frame submits are being rejected, so an admitted
    /// shard frame takes `rejects` only to end the stretch.
    rejects_active: std::sync::atomic::AtomicBool,
    /// The log of rejected shard-frame submits.
    rejects: std::sync::Mutex<RejectLog>,
    /// Submits since the last GLOBAL proposal copy, for its proposal line.
    intake: crate::proposal_pool::PoolIntake,
    /// The node's gate on shard-frame verification tasks
    /// ([`Self::set_verify_gate`]).
    verify_gate: std::sync::OnceLock<&'static crate::spawn_gate::SpawnGate>,
    /// What the last GLOBAL proposal copy found ([`Self::take_proposal_pool`]).
    last_pool: std::sync::Mutex<Option<crate::proposal_pool::ProposalPool>>,
    /// The shard headers dropped for a newer one, for a GLOBAL leader's line.
    /// Locked last.
    replaced: std::sync::Mutex<crate::left_out_headers::Replaced>,
    /// The unions of a shard frame's copies ([`cert_union`]).
    union: cert_union::UnionState,
    /// The coins pending and recently carried shields claim.
    shield_claims: std::sync::Mutex<ShieldClaims>,
    /// Storage epoch proofs refused past their window, for their line.
    late_seals: std::sync::Mutex<LateSeals>,
    /// Whether a held message's proofs failed to verify here, for the
    /// shield claims ([`Self::set_rejected_proofs`]).
    rejected_proofs: RwLock<Option<RejectedProofs>>,
    /// The member an authenticated sender is ([`Self::set_sender_member`]).
    sender_member: std::sync::OnceLock<SenderMember>,
    /// Whether committed state shows a message's claimed seat parts owed
    /// ([`Self::set_seat_claims`]).
    seat_claims: std::sync::OnceLock<SeatClaims>,
    /// Whether committed state showed each message's seat claims owed
    /// ([`Self::vouches`]), by hash, with the frame finalized when read
    /// ([`Self::finalized_frame`]): no copy reads them again until another
    /// frame is, the only change to what committed state shows. The frame
    /// only moves forward. At most [`SEAT_VERDICTS_REMEMBERED`].
    seat_verdicts: std::sync::Mutex<(u64, HashMap<[u8; 32], bool>)>,
    /// Whether a message's precommit is signed
    /// ([`Self::set_precommit_signed`]).
    precommit_signed: std::sync::OnceLock<precommit_copy::PrecommitSigned>,
    /// The signature checks each sender's precommit copies caused, whatever
    /// they found.
    copy_checks: std::sync::Mutex<precommit_copy::CopyChecks>,
}

/// The member (prover address) an authenticated sender's identity names, if
/// any ([`MessageCollector::set_sender_member`]).
type SenderMember = Box<dyn Fn(&[u8]) -> Option<[u8; 32]> + Send + Sync>;

/// Whether committed state shows every seat part a message's storage epoch
/// proofs claim still owed by its member, with the frame last finalized
/// ([`MessageCollector::set_seat_claims`]).
type SeatClaims = Box<dyn Fn(&[u8], u64) -> bool + Send + Sync>;

/// How often submits refused for a full rank buffer are logged while they
/// continue: every submit path (peer messages, gRPC, the node's own ops)
/// reaches the collector, and a stalled rank refuses thousands per minute
/// (2026-10-27: ~40,000 lines per archive in 2.75 h).
const RANK_FULL_LOG_EVERY: Duration = Duration::from_secs(60);

/// Least time between lines on held or deferred storage epoch proofs over
/// a frame's seal budget ([`MessageCollector::note_oversize_seal`]).
const OVERSIZE_SEAL_LOG_EVERY: Duration = Duration::from_secs(10);

/// Held and deferred storage epoch proofs over a frame's seal budget since
/// the last line, and when that line was logged.
#[derive(Default)]
struct OversizeSealLog {
    logged: Option<Instant>,
    held: usize,
    deferred: usize,
    latest: Option<OversizeSeal>,
}

/// A held or deferred storage epoch proof over a frame's seal budget, for
/// the line.
struct OversizeSeal {
    held: bool,
    /// Who delivered it ([`sender_label`]).
    sender: String,
    bytes: usize,
    rank: u64,
    /// The next GLOBAL frame to finalize as it arrived.
    frame: u64,
    reason: &'static str,
}

impl OversizeSealLog {
    /// The line for the proofs since the last one, if one is due: the first
    /// at once, then at most one per [`OVERSIZE_SEAL_LOG_EVERY`].
    fn report(&mut self, now: Instant) {
        if self
            .logged
            .is_some_and(|at| now.duration_since(at) < OVERSIZE_SEAL_LOG_EVERY)
        {
            return;
        }
        let Some(latest) = self.latest.take() else {
            return;
        };
        self.logged = Some(now);
        let held_since = std::mem::take(&mut self.held);
        let deferred_since = std::mem::take(&mut self.deferred);
        tracing::warn!(
            scope = "network",
            action = if latest.held { "hold" } else { "wait" },
            sender = %latest.sender,
            bytes = latest.bytes,
            rank = latest.rank,
            frame = latest.frame,
            reason = latest.reason,
            held_since,
            deferred_since,
            frame_seal_bytes = quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME,
            max_bytes = SEAL_BYTES_PER_PROPOSAL,
            "message collector: a storage epoch proof over a frame's seal budget (frame_seal_bytes) arrived; one such proof, up to max_bytes, is held at a time from active provers and one from other senders, each from a sender holding no other, and rides a frame whose other proofs leave room. A deferred one is refused retryably and its sender resends it until its window ends. held_since and deferred_since count such proofs since the previous line. A member's prover keeps each part under frame_seal_bytes: check the sender's release if these recur"
        );
    }
}

/// How often rejected shard-frame submits are logged while they continue.
/// A node whose committed shard set is behind the network's rejects every live
/// frame of the shards it lacks: about 6,800 lines an hour on each of four
/// nodes were logged one per message (2026-11-02).
const REJECT_LOG_EVERY: Duration = Duration::from_secs(60);

/// Distinct rejected addresses counted per line; more are counted as this many.
const REJECT_ADDRESSES_COUNTED: usize = 256;

/// Longest verification reason a line carries.
const REJECT_REASON_CHARS: usize = 200;

/// Why a shard-frame submit was rejected.
#[derive(Clone, Copy)]
enum RejectKind {
    /// The address is not in the committed valid-shard set.
    UnknownShard,
    /// The frame failed verification.
    Verification,
}

/// What the last successful refresh of the valid-shard set read.
#[derive(Clone, Copy, Default)]
struct AdmissionRefresh {
    /// GLOBAL frame the refresh ran at; 0 when it ran at start-up or never.
    frame: u64,
    /// Rows the shards store held then.
    store_rows: usize,
}

/// One rejected shard-frame submit, for [`MessageCollector::note_reject`].
struct Reject {
    kind: RejectKind,
    address: Vec<u8>,
    frame_number: u64,
    valid_shard_count: usize,
    refresh: AdmissionRefresh,
    /// The verifier's reason, for [`RejectKind::Verification`].
    reason: String,
}

/// A stretch of rejected shard-frame submits.
struct RejectLog {
    /// When the stretch began and when its last line was written.
    since: Option<(Instant, Instant)>,
    /// When the stretch last saw a rejection.
    last: Instant,
    total: u64,
    unknown_shard: u64,
    verification: u64,
    addresses: HashSet<Vec<u8>>,
    latest: Option<Reject>,
}

impl RejectLog {
    fn new() -> Self {
        Self {
            since: None,
            last: Instant::now(),
            total: 0,
            unknown_shard: 0,
            verification: 0,
            addresses: HashSet::new(),
            latest: None,
        }
    }

    /// The counts since the last line, cleared.
    fn take_window(&mut self) -> (u64, u64, usize, Option<Reject>) {
        let window = (
            std::mem::take(&mut self.unknown_shard),
            std::mem::take(&mut self.verification),
            self.addresses.len(),
            self.latest.take(),
        );
        self.addresses.clear();
        window
    }
}

impl MessageCollector {
    /// Count a rejected shard-frame submit; log the first of a stretch, then
    /// one line per [`REJECT_LOG_EVERY`] with the counts.
    fn note_reject(&self, now: Instant, reject: Reject) {
        let mut log = self.rejects.lock().unwrap();
        self.rejects_active
            .store(true, std::sync::atomic::Ordering::Release);
        log.total += 1;
        log.last = now;
        match reject.kind {
            RejectKind::UnknownShard => log.unknown_shard += 1,
            RejectKind::Verification => log.verification += 1,
        }
        if log.addresses.len() < REJECT_ADDRESSES_COUNTED {
            log.addresses.insert(reject.address.clone());
        }
        log.latest = Some(reject);
        let prior = log.since;
        let (began, logged) = match prior {
            None => {
                log.since = Some((now, now));
                (now, None)
            }
            Some((began, logged)) => (began, Some(logged)),
        };
        if logged.is_some_and(|logged| now.duration_since(logged) < REJECT_LOG_EVERY) {
            return;
        }
        Self::log_rejects(&mut log, now, began);
    }

    /// Once a line is due, log the rejections since the last, or the end of
    /// a stretch none joined for a whole [`REJECT_LOG_EVERY`]
    /// ([`Self::report_counts_left_at`]).
    fn report_rejects_left(&self, now: Instant) {
        let mut log = self.rejects.lock().unwrap();
        let Some((began, logged)) = log.since else {
            return;
        };
        if now.duration_since(logged) < REJECT_LOG_EVERY {
            return;
        }
        if now.duration_since(log.last) < REJECT_LOG_EVERY {
            Self::log_rejects(&mut log, now, began);
            return;
        }
        let ended = std::mem::replace(&mut *log, RejectLog::new());
        self.rejects_active
            .store(false, std::sync::atomic::Ordering::Release);
        drop(log);
        tracing::info!(
            rejected_total = ended.total,
            rejected_since_last_line = ended.unknown_shard + ended.verification,
            lasted_secs = ended.last.duration_since(began).as_secs(),
            "message collector: no shard-frame submit was rejected for a whole interval; none may have arrived"
        );
    }

    /// Log the rejections since the last line of the stretch that `began`.
    fn log_rejects(log: &mut RejectLog, now: Instant, began: Instant) {
        log.since = Some((began, now));
        let total = log.total;
        let (unknown_shard, verification, distinct, latest) = log.take_window();
        let Some(latest) = latest else { return };
        tracing::warn!(
            scope = "local",
            action = "check",
            unknown_shard,
            verification_failed = verification,
            distinct_addresses = distinct,
            latest_address = %hex::encode(&latest.address),
            latest_frame = latest.frame_number,
            valid_shard_count = latest.valid_shard_count,
            shards_store_rows = latest.refresh.store_rows,
            last_refresh_frame = latest.refresh.frame,
            latest_reason = %latest.reason.chars().take(REJECT_REASON_CHARS).collect::<String>(),
            for_secs = now.duration_since(began).as_secs(),
            total,
            "message collector: shard-frame submits REJECTED; the counts are since the previous line (the first line of a stretch counts one). unknown_shard: the frame names an address outside this node's committed shard set (valid_shard_count addresses, read from shards_store_rows store rows at GLOBAL frame last_refresh_frame; 0 is start-up). On an archive the set is stale while its GLOBAL execution trails (compare the gRPC refusal line's executed with its head); if last_refresh_frame is far behind the head, this node's refresh stopped: report it; otherwise the sender's address is wrong. verification_failed: the frame failed verification. Senders are told and do not retry; ends when the frames stop or the shard set catches up"
        );
    }

    /// An admitted shard frame passed the address check: end the stretch of
    /// rejections if none came for a whole interval.
    fn note_shard_frame_admitted(&self, now: Instant) {
        if !self
            .rejects_active
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return;
        }
        let mut log = self.rejects.lock().unwrap();
        let Some((began, _)) = log.since else { return };
        if now.duration_since(log.last) < REJECT_LOG_EVERY {
            return;
        }
        let total = log.total;
        let lasted_secs = log.last.duration_since(began).as_secs();
        let (unknown_shard, verification, _, _) = log.take_window();
        *log = RejectLog::new();
        self.rejects_active
            .store(false, std::sync::atomic::Ordering::Release);
        tracing::info!(
            rejected_total = total,
            rejected_since_last_line = unknown_shard + verification,
            lasted_secs,
            "message collector: shard-frame submits are no longer rejected"
        );
    }
}

/// Carried records evicted past their relays' carried shares or their
/// rank's carried total ([`RankBuffer::evict_carried_over`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct CarriedEvicted {
    messages: usize,
    bytes: usize,
    /// Relays over their carried share.
    relays: usize,
    /// The rank was over its carried total.
    over_total: bool,
    /// Of `messages`, the verified ([`RankBuffer::carried_verified`]).
    verified: usize,
    /// The first [`CARRIED_EVICT_NAMED`] of those, by the first bytes of
    /// their SHA3, as the proposal's lines name bundles.
    bundles: Vec<String>,
}

/// Verified bundles a carried eviction line names.
const CARRIED_EVICT_NAMED: usize = 8;

/// Carried records evicted since the last line
/// ([`MessageCollector::note_carried_evicted`]).
#[derive(Default)]
struct CarriedEvictLog {
    messages: usize,
    bytes: usize,
    relays: usize,
    /// Carries that left a rank over its carried total.
    totals: usize,
    verified: usize,
    bundles: Vec<String>,
    /// The rank that last evicted any.
    rank: u64,
    logged: Option<Instant>,
}

impl CarriedEvictLog {
    /// The line for the records evicted since the last one, if one is due:
    /// the first at once, then at most one per [`RANK_FULL_LOG_EVERY`].
    fn report(&mut self, now: Instant) {
        if self.messages == 0
            || self
                .logged
                .is_some_and(|at| now.duration_since(at) < RANK_FULL_LOG_EVERY)
        {
            return;
        }
        tracing::warn!(
            scope = "local",
            action = "evict",
            rank = self.rank,
            evicted = self.messages,
            evicted_bytes = self.bytes,
            relays = self.relays,
            over_total = self.totals,
            verified = self.verified,
            bundles = %self.bundles.join(","),
            relay_max_messages = CARRIED_MESSAGES_PER_RELAY,
            relay_max_bytes = CARRIED_BYTES_PER_RELAY,
            rank_max_messages = CARRIED_MESSAGES_PER_RANK,
            rank_max_bytes = CARRIED_BYTES_PER_RANK,
            "message collector: carried bundles past their relay's carried share or their rank's carried \
             total left the mempool, unverified ones first; peers relayed more routed or held bundles than \
             this node carries: if it repeats, check which peers relay confidential bundles; a verified \
             bundle, named here, may still execute from another member's pool: its sender sends it \
             again only after its wallet shows the coins unspent and no pending operation, as a second \
             submission that picks other coins can pay twice"
        );
        *self = CarriedEvictLog {
            logged: Some(now),
            ..CarriedEvictLog::default()
        };
    }
}

/// Messages that left a rank for prover lifecycle operations
/// ([`RankBuffer::displaced_by`]) since the last line
/// ([`MessageCollector::note_displaced`]).
#[derive(Default)]
struct DisplacedLog {
    displaced: Fill,
    /// The rank the last of them left.
    rank: u64,
    logged: Option<Instant>,
}

impl DisplacedLog {
    /// The line for the messages displaced since the last one, if one is
    /// due: the first at once, then at most one per [`RANK_FULL_LOG_EVERY`].
    fn report(&mut self, now: Instant) {
        if self.displaced == Fill::default()
            || self
                .logged
                .is_some_and(|at| now.duration_since(at) < RANK_FULL_LOG_EVERY)
        {
            return;
        }
        tracing::info!(
            rank = self.rank,
            displaced = %self.displaced,
            "held messages gave their place to prover operations of senders holding less, their rank full, since the last such line (kind=messages/bytes): their senders may send them again. Nothing to do; if it repeats for many minutes, check which peers send most of the prover operations",
        );
        *self = DisplacedLog {
            logged: Some(now),
            ..DisplacedLog::default()
        };
    }
}

/// A stretch of refusals for a full rank buffer
/// ([`MessageCollector::note_rank_full`]).
struct RankFullLog {
    outage: crate::outage::Outage,
    /// Refusals since the last line.
    unreported: u64,
    /// When the last refusal was, and the buffer it found full.
    latest: Option<(Instant, RankFullState)>,
}

impl RankFullLog {
    fn new() -> Self {
        Self {
            outage: crate::outage::Outage::begin_after_repeating(1, RANK_FULL_LOG_EVERY),
            unreported: 0,
            latest: None,
        }
    }

    /// Log the refusals since the last line, `secs` into the stretch.
    fn log(&mut self, secs: u64) {
        let Some((_, state)) = &self.latest else {
            return;
        };
        let refused = std::mem::take(&mut self.unreported);
        tracing::warn!(
            scope = "local",
            action = "wait",
            rank = state.rank,
            refused,
            for_secs = secs,
            pending = state.pending,
            pending_bytes = state.pending_bytes,
            max_messages = MAX_MESSAGES_PER_RANK,
            max_bytes = MAX_BYTES_PER_RANK,
            ranks_held = state.ranks_held,
            "message collector: refusing submits, rank buffer full (per-rank count/byte cap reached); `refused` counts refusals since the previous line; ends when the rank advances or the buffer is pruned"
        );
    }
}

/// Most keys of refused messages [`RefusedKeys`] remembers, the oldest
/// forgotten first: a few ranks of held storage epoch proofs, with room.
const REFUSED_KEYS_KEPT: usize = 4096;

/// The keys of messages a GLOBAL proposal refused for good, each with the
/// last GLOBAL frame its refusal was judged over, newest last, at most
/// [`REFUSED_KEYS_KEPT`].
#[derive(Default)]
struct RefusedKeys {
    keys: HashMap<[u8; 32], u64>,
    order: VecDeque<[u8; 32]>,
}

impl RefusedKeys {
    fn note(&mut self, key: [u8; 32], judged: u64) {
        if let Some(known) = self.keys.get_mut(&key) {
            *known = judged.max(*known);
            return;
        }
        self.keys.insert(key, judged);
        self.order.push_back(key);
        while self.order.len() > REFUSED_KEYS_KEPT {
            if let Some(old) = self.order.pop_front() {
                self.keys.remove(&old);
            }
            crate::bounded_warn::note_full(
                "GLOBAL messages refused for good",
                REFUSED_KEYS_KEPT,
                "a flood of refused GLOBAL messages: a forgotten one sent again is pooled and judged again",
            );
        }
    }

    fn forget(&mut self, key: &[u8; 32]) {
        if self.keys.remove(key).is_some() {
            self.order.retain(|known| known != key);
        }
    }
}

/// What a share-full line names of the refusal that logs it, read only
/// when the line is due.
struct ShareFullDetail {
    /// The refused storage epoch proof's first seat ([`seat_label`]).
    seat: String,
    /// The held storage epoch proofs a GLOBAL proposal refused for good, as
    /// (messages, bytes).
    refused_held: (usize, usize),
}

/// A storage epoch proof's first seat, for a log line:
/// `member/shard/epoch/part`, each key's first four bytes in hex, with
/// `+N` for the other seats it proves. Empty for anything else.
fn seat_label(data: &[u8]) -> String {
    use quil_execution::global_intrinsic::storage_epoch_proof::{
        StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
    };
    let Ok(bundle) =
        quil_execution::message_envelope::CanonicalMessageBundle::from_canonical_bytes(data)
    else {
        return String::new();
    };
    let mut proofs = bundle
        .requests
        .iter()
        .flatten()
        .filter(|request| request.inner_type_prefix == TYPE_STORAGE_EPOCH_PROOF)
        .filter_map(|request| StorageEpochProof::from_canonical_bytes(&request.inner_bytes).ok());
    let Some(proof) = proofs.next() else {
        return String::new();
    };
    let Some(seat) = proof.seats.first() else {
        return String::new();
    };
    let part = match (seat.seals, seat.settles) {
        (true, true) => "seal+settle",
        (true, false) => "seal",
        (false, true) => "settle",
        (false, false) => "none",
    };
    let short = |key: &[u8]| hex::encode(&key[..key.len().min(4)]);
    let others = proof.seats.len() - 1 + proofs.map(|p| p.seats.len()).sum::<usize>();
    let mut label = format!(
        "{}/{}/{}/{part}",
        short(&proof.member),
        short(&seat.shard_filter),
        seat.epoch
    );
    if others > 0 {
        label.push_str(&format!("+{others}"));
    }
    label
}

/// A share's name in a share-full line.
fn share_label(share: Share) -> &'static str {
    match share {
        Share::Unreserved => "unreserved",
        Share::Capacity => "capacity",
        Share::OtherCapacity => "other_capacity",
        Share::Member => "member",
        Share::Seals => "seals",
        Share::SealsKept => "seals_kept",
        Share::OtherSeals => "other_seals",
        Share::Sender => "sender",
        Share::Handoff => "handoff",
        Share::Unverified => "unverified",
        Share::UnverifiedSender => "unverified_sender",
    }
}

/// Refusals over a class share of a rank, for
/// [`MessageCollector::note_share_full`]. A share full of held storage epoch
/// proofs refuses and accepts in turn, as each frame frees room that the
/// next submits fill: one episode spans those turns until a whole
/// [`RANK_FULL_LOG_EVERY`] passes without a refusal, and its lines count
/// every refusal once. Ended and begun at each turn, each line counted one
/// refusal by share and the rest went unlabelled: on one archive the lines
/// of a day counted under 2% of its refusals (2026-11-14).
#[derive(Default)]
struct ShareFullLog {
    /// Refusals since the last line, by share.
    unreserved: u64,
    capacity: u64,
    other_capacity: u64,
    member: u64,
    seals: u64,
    /// Refused for room in the active provers' share kept for another
    /// proof ([`Share::SealsKept`]), apart from `seals`.
    seals_kept: u64,
    other_seals: u64,
    sender: u64,
    handoff: u64,
    /// The first refusal since the last line: its rank, the share it was
    /// over and what that rank held by kind. A line names its own
    /// refusal's rank, often a later one.
    first: Option<(u64, Share, Fill)>,
    unverified: u64,
    unverified_sender: u64,
    /// The shares accepted again this many times since the last line.
    reopened: u64,
    /// The last event was a refusal.
    refusing: bool,
    /// Since the last line, a message other than a storage epoch proof was
    /// refused.
    not_only_seals: bool,
    /// The episode's first refusal, and its refusals.
    since: Option<Instant>,
    total: u64,
    last_refusal: Option<Instant>,
    /// Its rank.
    last_rank: u64,
    /// What it found, if no line has counted it.
    latest: Option<ShareFullState>,
    /// When the last line was logged.
    logged: Option<Instant>,
}

impl ShareFullLog {
    /// The refusals since the last line, cleared.
    fn take_counts(&mut self) -> ShareCounts {
        self.first = None;
        self.latest = None;
        ShareCounts {
            unreserved: std::mem::take(&mut self.unreserved),
            capacity: std::mem::take(&mut self.capacity),
            other_capacity: std::mem::take(&mut self.other_capacity),
            member: std::mem::take(&mut self.member),
            seals: std::mem::take(&mut self.seals),
            seals_kept: std::mem::take(&mut self.seals_kept),
            other_seals: std::mem::take(&mut self.other_seals),
            sender: std::mem::take(&mut self.sender),
            handoff: std::mem::take(&mut self.handoff),
            unverified: std::mem::take(&mut self.unverified),
            unverified_sender: std::mem::take(&mut self.unverified_sender),
        }
    }

    /// No line was logged within the last [`RANK_FULL_LOG_EVERY`].
    fn line_due(&self, now: Instant) -> bool {
        self.logged
            .is_none_or(|at| now.saturating_duration_since(at) >= RANK_FULL_LOG_EVERY)
    }

    /// The episode's last refusal is a whole [`RANK_FULL_LOG_EVERY`] old.
    fn quiet(&self, now: Instant) -> bool {
        self.last_refusal
            .is_some_and(|at| now.saturating_duration_since(at) >= RANK_FULL_LOG_EVERY)
    }

    /// End the episode; what its last line reports.
    fn end(&mut self) -> ShareFullEnd {
        let lasted_secs = self
            .since
            .take()
            .zip(self.last_refusal.take())
            .map_or(0, |(since, last)| {
                last.saturating_duration_since(since).as_secs()
            });
        let counts = self.take_counts();
        self.not_only_seals = false;
        self.refusing = false;
        ShareFullEnd {
            counts,
            reopened: std::mem::take(&mut self.reopened),
            total: std::mem::take(&mut self.total),
            lasted_secs,
        }
    }
}

/// Refusals over each class share since a share-full line
/// ([`ShareFullLog::take_counts`]).
struct ShareCounts {
    unreserved: u64,
    capacity: u64,
    other_capacity: u64,
    member: u64,
    seals: u64,
    seals_kept: u64,
    other_seals: u64,
    sender: u64,
    handoff: u64,
    unverified: u64,
    unverified_sender: u64,
}

impl ShareCounts {
    fn total(&self) -> u64 {
        self.unreserved
            + self.capacity
            + self.other_capacity
            + self.member
            + self.seals
            + self.seals_kept
            + self.other_seals
            + self.sender
            + self.handoff
            + self.unverified
            + self.unverified_sender
    }
}

/// An ended episode of refusals over class shares ([`ShareFullLog::end`]):
/// the refusals since the previous line by share, and the episode's.
struct ShareFullEnd {
    counts: ShareCounts,
    reopened: u64,
    total: u64,
    lasted_secs: u64,
}

/// What dropped a held storage epoch proof no frame carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DropReason {
    /// Its window unknown, or ending beyond [`carry_lead_frames`], it left
    /// with its rank after `RETENTION_WINDOW` finalized frames.
    Aged,
    /// It made room for a proof whose window ends sooner
    /// ([`evict_later_seals`]).
    Evicted,
    /// Passed over by [`SEAL_PASSES_TO_YIELD`] proposals, it made room for a
    /// proof due with it ([`evict_later_seals`]).
    Yielded,
    /// Its window ended ([`RankBuffer::take_closed_seals`]).
    Closed,
}

impl DropReason {
    fn as_str(self) -> &'static str {
        match self {
            DropReason::Aged => "aged_out",
            DropReason::Evicted => "evicted",
            DropReason::Yielded => "yielded",
            DropReason::Closed => "closed",
        }
    }
}

/// A stretch of refusals over senders' shares of a shard mempool's rank,
/// for [`MessageCollector::note_sender_full`].
struct SenderFullLog {
    outage: crate::outage::Outage,
    /// Refusals since the last line.
    unreported: u64,
    /// The last refused sender, as the line names it.
    latest: String,
    /// The rank it was refused at.
    rank: u64,
    /// When the last refusal was.
    refused: Option<Instant>,
}

impl SenderFullLog {
    fn new() -> Self {
        Self {
            outage: crate::outage::Outage::begin_after_repeating(1, RANK_FULL_LOG_EVERY),
            unreported: 0,
            latest: String::new(),
            rank: 0,
            refused: None,
        }
    }

    /// Log the refusals since the last line, `secs` into the stretch.
    fn log(&mut self, secs: u64) {
        tracing::warn!(
            scope = "network",
            action = "wait",
            rank = self.rank,
            refused = std::mem::take(&mut self.unreported),
            for_secs = secs,
            latest_sender = %self.latest,
            sender_max_messages = SENDER_MESSAGES_PER_RANK,
            sender_max_bytes = SENDER_BYTES_PER_RANK,
            "message collector: refusing a connected peer's bundles over its share of the rank, so one peer cannot fill the shard's mempool; refused counts them since the previous line and latest_sender names the last peer refused. A peer relaying this much floods the shard or relays a node that does. Nothing to do: every other peer's bundles are still taken; gossip delivers a bundle once, so one refused here is lost to this node's mempool, while other nodes may still hold and propose it. Ends a minute after the last refusal"
        );
    }

    /// End the stretch at `now` and log it, as seen at `rank`.
    fn end(&mut self, now: Instant, rank: u64) {
        use crate::outage::OutageEvent;
        let unreported = std::mem::take(&mut self.unreported);
        if let Some(OutageEvent::Ended { secs, failures }) = self.outage.observe(now, true) {
            tracing::info!(
                rank,
                refused_total = failures,
                refused_since_last_line = unreported,
                lasted_secs = secs,
                latest_sender = %self.latest,
                "message collector: accepting every peer's bundles within its share of the rank again"
            );
        }
    }
}

/// One held storage epoch proof dropped, for the drop summary.
#[derive(Clone, Copy, Debug)]
struct SealDrop {
    why: DropReason,
    /// The rank it was held at.
    rank: u64,
    window_end: Option<u64>,
    passed: Option<Passed>,
}

/// Held storage epoch proofs dropped without riding a frame
/// ([`MessageCollector::note_seal_drops`]).
#[derive(Clone, Copy, Default, Debug)]
struct SealDrops {
    aged: Seals,
    evicted: Seals,
    yielded: Seals,
    closed: Seals,
    /// Active provers' proofs among them that a proposal of this node had
    /// left for a later frame ([`Passed`]).
    passed_over: usize,
    /// Of those, the ones whose window ended.
    passed_closed: usize,
    /// The last dropped, one passed over before any other.
    latest: Option<SealDrop>,
}

impl SealDrops {
    /// Count `message`, a held storage epoch proof held at `rank`, dropped
    /// for `why`.
    fn record(&mut self, why: DropReason, rank: u64, message: &CollectedMessage) {
        match why {
            DropReason::Aged => self.aged.count(message),
            DropReason::Evicted => self.evicted.count(message),
            DropReason::Yielded => self.yielded.count(message),
            DropReason::Closed => self.closed.count(message),
        }
        if message.prover && message.passed.is_some() {
            self.passed_over += 1;
            if why == DropReason::Closed {
                self.passed_closed += 1;
            }
        }
        self.note_latest(SealDrop {
            why,
            rank,
            window_end: message.window_end,
            passed: message.passed,
        });
    }

    fn note_latest(&mut self, drop: SealDrop) {
        if drop.passed.is_some() || self.latest.is_none_or(|latest| latest.passed.is_none()) {
            self.latest = Some(drop);
        }
    }

    fn add(&mut self, more: SealDrops) {
        self.aged.add(more.aged);
        self.evicted.add(more.evicted);
        self.yielded.add(more.yielded);
        self.closed.add(more.closed);
        self.passed_over += more.passed_over;
        self.passed_closed += more.passed_closed;
        if let Some(latest) = more.latest {
            self.note_latest(latest);
        }
    }

    fn total(&self) -> usize {
        self.aged.total() + self.evicted.total() + self.yielded.total() + self.closed.total()
    }
}

/// Held storage epoch proofs dropped without riding a frame since the last
/// summary ([`MessageCollector::note_seal_drops`]).
#[derive(Default)]
struct SealDropLog {
    pending: SealDrops,
    /// When the last summary was logged.
    logged: Option<Instant>,
    /// Since this collector started, from active provers.
    #[cfg(test)]
    prover_aged_total: usize,
}

/// What a refusal over a class share found, for its log line.
struct ShareFullState {
    rank: u64,
    share: Share,
    unreserved: (usize, usize),
    /// Committee handoffs the rank holds in its reserve.
    handoff: (usize, usize),
    /// What the rank holds by kind.
    fill: Fill,
    capacity: (usize, usize),
    /// Those from senders that are no known active prover.
    other_capacity: (usize, usize),
    /// The storage epoch proofs held across all ranks.
    seals: Seals,
    /// The member a refused capacity message names, which nothing verified.
    member: Option<[u8; 32]>,
    /// Who delivered it, with its held ones at the rank.
    capacity_sender: Option<(String, (usize, usize))>,
    /// Who delivered a refused storage epoch proof, with its held proofs
    /// across all ranks as (messages, bytes).
    sender: Option<(String, (usize, usize))>,
    /// The rank's shard frame carriers held unverified.
    unverified: (usize, usize),
    unverified_why: UnverifiedWhy,
    /// Who delivered a refused unverified carrier, with its held ones at
    /// the rank.
    unverified_sender: Option<(String, (usize, usize))>,
}

/// The buffer a refusal found full, for its log line.
struct RankFullState {
    rank: u64,
    pending: usize,
    pending_bytes: usize,
    ranks_held: usize,
}

impl MessageCollector {
    /// Count messages that left `rank` for prover lifecycle operations
    /// ([`RankBuffer::add_displacing`]); one line per
    /// [`RANK_FULL_LOG_EVERY`] with the counts since the last.
    fn note_displaced(&self, now: Instant, rank: u64, displaced: Fill) {
        if displaced == Fill::default() {
            return;
        }
        let mut log = self.displaced.lock().unwrap();
        log.displaced += displaced;
        log.rank = rank;
        log.report(now);
    }

    /// Count carried records evicted past their relays' carried shares or
    /// their rank's carried total ([`CARRIED_MESSAGES_PER_RELAY`],
    /// [`CARRIED_MESSAGES_PER_RANK`]); one line per [`RANK_FULL_LOG_EVERY`]
    /// with the counts since the last.
    fn note_carried_evicted(&self, now: Instant, rank: u64, evicted: CarriedEvicted) {
        if evicted.messages == 0 {
            return;
        }
        let mut log = self.carried_evicted.lock().unwrap();
        log.messages += evicted.messages;
        log.bytes += evicted.bytes;
        log.relays = log.relays.max(evicted.relays);
        log.totals += usize::from(evicted.over_total);
        log.verified += evicted.verified;
        log.bundles.extend(evicted.bundles);
        log.bundles.truncate(CARRIED_EVICT_NAMED);
        log.rank = rank;
        log.report(now);
    }

    /// Count a submit refused for a full rank buffer; log the first of a
    /// stretch and then one line per [`RANK_FULL_LOG_EVERY`] with the count.
    fn note_rank_full(&self, now: Instant, state: RankFullState) {
        use crate::outage::OutageEvent;
        self.rank_full_active
            .store(true, std::sync::atomic::Ordering::Release);
        let mut log = self.rank_full.lock().unwrap();
        log.unreported += 1;
        log.latest = Some((now, state));
        match log.outage.observe(now, false) {
            Some(OutageEvent::Began) => log.log(0),
            Some(OutageEvent::Continues { secs, .. }) => log.log(secs),
            _ => {}
        }
    }

    /// Once a line is due, log the full rank refusals since the last, or
    /// the end of a stretch none joined for a whole [`RANK_FULL_LOG_EVERY`]
    /// ([`Self::report_counts_left_at`]). `rank_full_active` stays set: the
    /// next accepted submit clears it and finds no stretch open.
    fn report_rank_full_left(&self, now: Instant) {
        use crate::outage::OutageEvent;
        let mut log = self.rank_full.lock().unwrap();
        let Some(OutageEvent::Continues { secs, .. }) = log.outage.repeat(now) else {
            return;
        };
        let Some((at, rank)) = log.latest.as_ref().map(|(at, state)| (*at, state.rank)) else {
            return;
        };
        if now.duration_since(at) < RANK_FULL_LOG_EVERY {
            log.log(secs);
            return;
        }
        let unreported = std::mem::take(&mut log.unreported);
        if let Some(OutageEvent::Ended { secs, failures }) = log.outage.observe(at, true) {
            tracing::info!(
                rank,
                refused_total = failures,
                refused_since_last_line = unreported,
                lasted_secs = secs,
                "message collector: refusals for a full rank buffer ended, none for a whole interval; none may have been submitted"
            );
        }
    }

    /// Log a storage epoch proof over a frame's seal budget held (`held`) or
    /// refused retryably for `reason`: at most one line per
    /// [`OVERSIZE_SEAL_LOG_EVERY`], counting those since the last.
    fn note_oversize_seal(
        &self,
        now: Instant,
        held: bool,
        sender: Sender<'_>,
        bytes: usize,
        rank: u64,
        reason: &'static str,
    ) {
        let latest = OversizeSeal {
            held,
            sender: sender_label(sender),
            bytes,
            rank,
            frame: self.next_seal_frame(),
            reason,
        };
        let mut log = self.oversize_seals.lock().unwrap();
        if held {
            log.held += 1;
        } else {
            log.deferred += 1;
        }
        log.latest = Some(latest);
        log.report(now);
    }

    /// Count a submit refused over a class share of a rank; log the first of
    /// an episode and then at most one line per [`RANK_FULL_LOG_EVERY`] with
    /// the counts since the previous line ([`ShareFullLog`]). A refusal a
    /// whole interval after the last ends that episode and begins another.
    fn note_share_full(
        &self,
        now: Instant,
        state: ShareFullState,
        detail: impl FnOnce() -> ShareFullDetail,
    ) {
        let mut log = self.share_full.lock().unwrap();
        if log.quiet(now) {
            // A whole interval passed without a refusal, though no submit
            // was accepted to end the episode: this refusal begins another,
            // and its first line is due.
            Self::log_share_full_end(state.rank, log.end());
            log.logged = None;
        }
        self.share_full_active
            .store(true, std::sync::atomic::Ordering::Release);
        match state.share {
            Share::Unreserved => log.unreserved += 1,
            Share::Capacity => log.capacity += 1,
            Share::OtherCapacity => log.other_capacity += 1,
            Share::Member => log.member += 1,
            Share::Seals => log.seals += 1,
            Share::SealsKept => log.seals_kept += 1,
            Share::OtherSeals => log.other_seals += 1,
            Share::Sender => log.sender += 1,
            Share::Handoff => log.handoff += 1,
            Share::Unverified => log.unverified += 1,
            Share::UnverifiedSender => log.unverified_sender += 1,
        }
        if log.first.is_none() {
            log.first = Some((state.rank, state.share, state.fill));
        }
        if !state.share.expected() {
            log.not_only_seals = true;
        }
        log.refusing = true;
        log.total += 1;
        log.last_refusal = Some(now);
        log.last_rank = state.rank;
        log.since.get_or_insert(now);
        if !log.line_due(now) {
            log.latest = Some(state);
            return;
        }
        Self::log_share_full(&mut log, now, state, detail());
    }

    /// Once a line is due, log the refusals over class shares since the
    /// last, or the end of an episode none joined for a whole
    /// [`RANK_FULL_LOG_EVERY`] ([`Self::report_counts_left_at`]). The
    /// buffers' lock comes before the log's, as on submit.
    fn report_share_full_left(&self, now: Instant) {
        let buffers = self.buffers.read().unwrap();
        let mut log = self.share_full.lock().unwrap();
        if !log.line_due(now) {
            return;
        }
        if log.quiet(now) {
            self.share_full_active
                .store(false, std::sync::atomic::Ordering::Release);
            let (rank, end) = (log.last_rank, log.end());
            log.logged = Some(now);
            Self::log_share_full_end(rank, end);
        } else if let Some(state) = log.latest.take() {
            let detail = ShareFullDetail {
                seat: String::new(),
                refused_held: Self::refused_held(&buffers),
            };
            Self::log_share_full(&mut log, now, state, detail);
        }
    }

    /// Log the refusals over class shares since the last line, the latest
    /// as `state` and `detail` describe it.
    fn log_share_full(
        log: &mut ShareFullLog,
        now: Instant,
        state: ShareFullState,
        detail: ShareFullDetail,
    ) {
        log.logged = Some(now);
        let secs = log
            .since
            .map_or(0, |since| now.saturating_duration_since(since).as_secs());
        let (first_rank, first_share, first_fill) =
            log.first.unwrap_or((state.rank, state.share, state.fill));
        let ShareCounts {
            unreserved,
            capacity,
            other_capacity,
            member,
            seals,
            seals_kept,
            other_seals,
            sender,
            handoff,
            unverified,
            unverified_sender,
        } = log.take_counts();
        let reopened = std::mem::take(&mut log.reopened);
        let total = log.total;
        let not_only_seals = std::mem::take(&mut log.not_only_seals);
        let (latest_sender, (sender_pending, sender_bytes)) = state.sender.unwrap_or_default();
        let (latest_capacity_sender, (member_pending, member_bytes)) =
            state.capacity_sender.unwrap_or_default();
        let (latest_unverified_sender, (unverified_sender_pending, unverified_sender_bytes)) =
            state.unverified_sender.unwrap_or_default();
        let ShareFullDetail {
            seat: latest_seat,
            refused_held: (refused_held_pending, refused_held_bytes),
        } = detail;
        let latest_share = share_label(state.share);
        macro_rules! share_full_line {
            ($level:ident) => {
                tracing::$level!(
                    scope = "network",
                    action = "wait",
                    rank = state.rank,
                    capacity_refused = capacity,
                    other_capacity_refused = other_capacity,
                    member_refused = member,
                    unreserved_refused = unreserved,
                    seal_refused = seals,
                    seal_kept_refused = seals_kept,
                    seal_pending = state.seals.prover.0,
                    seal_bytes = state.seals.prover.1,
                    seal_max_bytes = SEAL_BYTES_HELD,
                    other_seal_refused = other_seals,
                    other_seal_pending = state.seals.other.0,
                    other_seal_bytes = state.seals.other.1,
                    other_seal_max_bytes = OTHER_SEAL_BYTES_HELD,
                    sender_seal_refused = sender,
                    latest_sender = %latest_sender,
                    sender_seal_pending = sender_pending,
                    sender_seal_bytes = sender_bytes,
                    sender_seal_max_bytes = SEAL_BYTES_PER_SENDER,
                    unverified_refused = unverified,
                    unverified_pending = state.unverified.0,
                    unverified_bytes = state.unverified.1,
                    unverified_max = UNVERIFIED_PER_RANK,
                    unverified_max_bytes = UNVERIFIED_BYTES_PER_RANK,
                    unverified_busy = state.unverified_why.busy,
                    unverified_unjudged = state.unverified_why.unjudged,
                    unverified_no_verifier = state.unverified_why.no_verifier,
                    unverified_shards = state.unverified_why.shards,
                    unverified_sender_refused = unverified_sender,
                    latest_unverified_sender = %latest_unverified_sender,
                    unverified_sender_pending,
                    unverified_sender_bytes,
                    unverified_sender_max = UNVERIFIED_PER_SENDER,
                    unverified_sender_max_bytes = UNVERIFIED_BYTES_PER_SENDER,
                    latest_share,
                    latest_seat = %latest_seat,
                    refused_held_pending,
                    refused_held_bytes,
                    reopened,
                    refused_total = total,
                    for_secs = secs,
                    capacity_pending = state.capacity.0,
                    capacity_bytes = state.capacity.1,
                    capacity_max_bytes = CAPACITY_BYTES_PER_RANK,
                    other_capacity_pending = state.other_capacity.0,
                    other_capacity_bytes = state.other_capacity.1,
                    other_capacity_max_bytes = OTHER_CAPACITY_BYTES_PER_RANK,
                    latest_capacity_sender = %latest_capacity_sender,
                    member_pending,
                    member_bytes,
                    member_max_bytes = CAPACITY_BYTES_PER_MEMBER,
                    unreserved_pending = state.unreserved.0,
                    unreserved_bytes = state.unreserved.1,
                    reserved_bytes = RESERVED_BYTES_PER_RANK,
                    handoff_refused = handoff,
                    handoff_pending = state.handoff.0,
                    handoff_bytes = state.handoff.1,
                    handoff_max_bytes = HANDOFF_BYTES_PER_RANK + LIFECYCLE_BYTES_PER_RANK,
                    rank_fill = %state.fill,
                    first_rank,
                    first_share = share_label(first_share),
                    first_rank_fill = %first_fill,
                    latest_member = %state.member.map(hex::encode).unwrap_or_default(),
                    "message collector: refusing submits over their class share of the rank, so shard frame headers and storage epoch proofs keep their reserved room; counts are since the previous line: capacity_refused, other_capacity_refused and member_refused are persistent-sector capacity messages over the rank's share, over its half for senders that are no known active prover (other_capacity_bytes, at most other_capacity_max_bytes) or over one sender's share (latest_capacity_sender names the last refused, holding member_pending of member_bytes, at most member_max_bytes; latest_member is the member its message names, which nothing verified), unreserved_refused any other message over the room outside the reserve, handoff_refused committee handoffs over that room and their part of the reserve (handoff_pending of handoff_bytes held there, at most handoff_max_bytes less what prover operations hold there), seal_refused storage epoch proofs from active provers over what this archive holds for its frames (seal_bytes held across all ranks, at most seal_max_bytes), seal_kept_refused those that would fit but the room is kept for a refused proof due no later, other_seal_refused those from other senders over their own share (other_seal_bytes, at most other_seal_max_bytes), sender_seal_refused those over one sender's share across both (latest_sender names the last, holding sender_seal_pending proofs of sender_seal_bytes, at most sender_seal_max_bytes, or one proof up to a frame's seal budget, and one per seat; one proof over a frame's seal budget is held at a time from active provers and one from others), unverified_refused shard frame headers over the rank's share of those held unverified (unverified_pending of unverified_bytes, at most unverified_max or unverified_max_bytes, from unverified_shards shards: unverified_busy held because this node's verifier was busy, unverified_unjudged because it cannot judge them before this node executes further, unverified_no_verifier because none is installed), unverified_sender_refused those over one sender's share of it (latest_unverified_sender names the last, holding unverified_sender_pending of unverified_sender_bytes, at most unverified_sender_max or unverified_sender_max_bytes; check that sender if one name repeats; otherwise nothing while unverified_unjudged is most of them and this node's GLOBAL execution advances, and this node's load (CPU, drive) if unverified_busy stays most of them); latest_share names the share the last refusal was over and latest_seat its proof's first seat (member/shard/epoch/part; empty on a line the node's timer logs after the last refusal); rank_fill is what that refusal's rank holds by kind (kind=messages/bytes, most bytes first), and first_rank, first_share and first_rank_fill the same for the first refusal since the previous line; refused_held_pending proofs of refused_held_bytes are held storage epoch proofs a GLOBAL proposal refused for good, sent again since: they give way to any other; reopened counts the times the shares accepted again in between, as each frame frees room the next submits fill, and refused_total the refusals since for_secs ago. seal_refused during an epoch's proof wave is expected and senders resend: an interval refusing only storage epoch proofs logs at info. Senders retry until their window ends. A long stretch of capacity refusals means members send capacity messages faster than GLOBAL carries them: check latest_capacity_sender's release; many senders in turn under other_capacity_refused are identities that are no prover, and provers keep the other half. Ends once a whole interval passes without a refusal"
                )
            };
        }
        if not_only_seals {
            share_full_line!(warn);
        } else {
            share_full_line!(info);
        }
    }

    /// Log a stretch of submits refused over their sender's share of a
    /// shard mempool's rank: its start and one line a minute while it lasts.
    fn note_sender_full(&self, now: Instant, rank: u64, sender: Sender<'_>) {
        use crate::outage::OutageEvent;
        self.sender_full_active
            .store(true, std::sync::atomic::Ordering::Release);
        let mut log = self.sender_full.lock().unwrap();
        log.unreported += 1;
        log.refused = Some(now);
        log.latest = sender_label(sender);
        log.rank = rank;
        match log.outage.observe(now, false) {
            Some(OutageEvent::Began) => log.log(0),
            Some(OutageEvent::Continues { secs, .. }) => log.log(secs),
            _ => {}
        }
    }

    /// Once a line is due, log the refusals over senders' shares since the
    /// last, or the end of a stretch none joined for a whole
    /// [`RANK_FULL_LOG_EVERY`] ([`Self::report_counts_left_at`]).
    /// `sender_full_active` stays set: the next bundle accepted clears it
    /// and finds no stretch open.
    fn report_sender_full_left(&self, now: Instant) {
        use crate::outage::OutageEvent;
        let mut log = self.sender_full.lock().unwrap();
        let Some(OutageEvent::Continues { secs, .. }) = log.outage.repeat(now) else {
            return;
        };
        let rank = log.rank;
        match log.refused {
            Some(at) if now.duration_since(at) >= RANK_FULL_LOG_EVERY => log.end(now, rank),
            _ => log.log(secs),
        }
    }

    /// Log the end of a stretch of refusals over senders' shares, once a
    /// minute passed without one.
    fn note_sender_accepting(&self, now: Instant, rank: u64) {
        if !self
            .sender_full_active
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return;
        }
        let mut log = self.sender_full.lock().unwrap();
        if log
            .refused
            .is_some_and(|at| now.duration_since(at) < RANK_FULL_LOG_EVERY)
        {
            return;
        }
        self.sender_full_active
            .store(false, std::sync::atomic::Ordering::Release);
        log.end(now, rank);
    }

    /// Note a submit accepted within class shares; log the end of an episode
    /// of refusals over them once a whole [`RANK_FULL_LOG_EVERY`] passed
    /// without one, with the refusals since the previous line.
    fn note_share_accepting(&self, now: Instant, rank: u64) {
        if !self
            .share_full_active
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return;
        }
        let mut log = self.share_full.lock().unwrap();
        if std::mem::take(&mut log.refusing) {
            log.reopened += 1;
        }
        if log
            .last_refusal
            .is_some_and(|at| now.saturating_duration_since(at) < RANK_FULL_LOG_EVERY)
        {
            return;
        }
        self.share_full_active
            .store(false, std::sync::atomic::Ordering::Release);
        let end = log.end();
        log.logged = Some(now);
        drop(log);
        Self::log_share_full_end(rank, end);
    }

    /// Log the end of an episode of refusals over class shares.
    fn log_share_full_end(rank: u64, end: ShareFullEnd) {
        let counts = &end.counts;
        tracing::info!(
            rank,
            refused_total = end.total,
            refused_since_last_line = counts.total(),
            capacity_refused = counts.capacity,
            other_capacity_refused = counts.other_capacity,
            member_refused = counts.member,
            unreserved_refused = counts.unreserved,
            seal_refused = counts.seals,
            seal_kept_refused = counts.seals_kept,
            other_seal_refused = counts.other_seals,
            sender_seal_refused = counts.sender,
            handoff_refused = counts.handoff,
            unverified_refused = counts.unverified,
            unverified_sender_refused = counts.unverified_sender,
            reopened = end.reopened,
            lasted_secs = end.lasted_secs,
            "message collector: refusals over class shares ended, none for a whole interval; counts are since the previous line, refused_total over the whole episode of lasted_secs"
        );
    }

    /// Log the end of a stretch of refusals, if one is open.
    fn note_rank_accepting(&self, now: Instant, rank: u64) {
        use crate::outage::OutageEvent;
        if !self
            .rank_full_active
            .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            return;
        }
        let mut log = self.rank_full.lock().unwrap();
        let unreported = std::mem::take(&mut log.unreported);
        if let Some(OutageEvent::Ended { secs, failures }) = log.outage.observe(now, true) {
            tracing::info!(
                rank,
                refused_total = failures,
                refused_since_last_line = unreported,
                lasted_secs = secs,
                "message collector: accepting submits again after a full rank buffer"
            );
        }
    }

    /// Keep the messages `lane` holds pending, accepted or waiting for their
    /// margin past the retention window, until a frame carries them or
    /// `lane` lets them go
    /// ([`crate::global_proof_lane::GlobalProofLane::retains_digest`]). Set
    /// once.
    pub fn set_proof_lane(&self, lane: std::sync::Arc<crate::global_proof_lane::GlobalProofLane>) {
        let _ = self.proof_lane.set(lane);
    }

    /// Whether the proof lane keeps `message` past the retention window.
    fn lane_retains(&self, message: &CollectedMessage) -> bool {
        self.proof_lane.get().is_some_and(|lane| {
            message
                .lane_digest()
                .is_some_and(|digest| lane.retains_digest(digest))
        })
    }

    pub fn new() -> Self {
        Self {
            buffers: RwLock::new(HashMap::new()),
            prover_only_mode: std::sync::atomic::AtomicBool::new(false),
            no_proposer: std::sync::atomic::AtomicBool::new(false),
            shard_frame_dedup: RwLock::new(HashMap::new()),
            finalized: RwLock::new(ConsumedSet::new()),
            aged: std::sync::Mutex::new(HashMap::new()),
            valid_shard_addresses: RwLock::new(HashSet::new()),
            admission_refresh: std::sync::Mutex::new(AdmissionRefresh::default()),
            newest_rank: std::sync::atomic::AtomicU64::new(0),
            finalized_ranks: std::sync::Mutex::new(VecDeque::new()),
            set_aside: Default::default(),
            proof_lane: std::sync::OnceLock::new(),
            least_costs: Default::default(),
            shard_frame_verifier: RwLock::new(None),
            verifications: std::sync::atomic::AtomicUsize::new(0),
            verified_tips: std::sync::Mutex::new(HashMap::new()),
            verifying: std::sync::Mutex::new(HashSet::new()),
            verification_ended: std::sync::Condvar::new(),
            included: std::sync::Mutex::new(HashMap::new()),
            finalizations: std::sync::atomic::AtomicU64::new(0),
            included_frames: std::sync::Mutex::new(HashMap::new()),
            rank_full_active: std::sync::atomic::AtomicBool::new(false),
            rank_full: std::sync::Mutex::new(RankFullLog::new()),
            carried_evicted: std::sync::Mutex::new(CarriedEvictLog::default()),
            displaced: std::sync::Mutex::new(DisplacedLog::default()),
            class_shares: std::sync::atomic::AtomicBool::new(false),
            share_full_active: std::sync::atomic::AtomicBool::new(false),
            share_full: Default::default(),
            refused: Default::default(),
            oversize_seals: Default::default(),
            sender_full_active: std::sync::atomic::AtomicBool::new(false),
            sender_full: std::sync::Mutex::new(SenderFullLog::new()),
            window_seats: Default::default(),
            #[cfg(test)]
            windows_ended: Default::default(),
            seal_drops: Default::default(),
            seal_waiting: Default::default(),
            seal_drains: Default::default(),
            finalized_frame: std::sync::atomic::AtomicU64::new(0),
            applied: std::sync::Mutex::new(AppliedParts::new(APPLIED_PARTS_MAX)),
            rejects_active: std::sync::atomic::AtomicBool::new(false),
            rejects: std::sync::Mutex::new(RejectLog::new()),
            intake: Default::default(),
            verify_gate: std::sync::OnceLock::new(),
            last_pool: std::sync::Mutex::new(None),
            replaced: Default::default(),
            union: Default::default(),
            shield_claims: std::sync::Mutex::new(ShieldClaims::default()),
            late_seals: Default::default(),
            rejected_proofs: RwLock::new(None),
            sender_member: std::sync::OnceLock::new(),
            seat_claims: std::sync::OnceLock::new(),
            seat_verdicts: Default::default(),
            precommit_signed: std::sync::OnceLock::new(),
            copy_checks: Default::default(),
        }
    }

    /// How the node names the member (prover address) a sender is, by the
    /// sender's authenticated identity (a TLS client key or a gossip signer):
    /// a held storage epoch proof that sender delivered naming that member
    /// may be vouched for ([`Self::vouches`]). Without it, or for a sender it
    /// names no member, no peer's proof is.
    pub fn set_sender_member(
        &self,
        member: impl Fn(&[u8]) -> Option<[u8; 32]> + Send + Sync + 'static,
    ) {
        let _ = self.sender_member.set(Box::new(member));
    }

    /// How the node reads, in committed state, whether every seat part a
    /// message's storage epoch proofs claim is still owed by its member
    /// (`ExecutionEngineManager::seat_claims_owed`): a peer's proof is
    /// vouched for only if so ([`Self::vouches`]). Without it, no peer's
    /// proof is. It is given the frame last finalized, 0 before one, and may
    /// answer from what it read since then.
    pub fn set_seat_claims(&self, owed: impl Fn(&[u8], u64) -> bool + Send + Sync + 'static) {
        let _ = self.seat_claims.set(Box::new(owed));
    }

    /// How the node checks, by the member's key in committed state, that a
    /// message's precommit is signed
    /// (`ExecutionEngineManager::precommit_signed`): a signed copy takes the
    /// place of a held one that is not, or is too old. Without it the first
    /// copy of a precommit held keeps every other out.
    pub fn set_precommit_signed(&self, signed: impl Fn(&[u8]) -> bool + Send + Sync + 'static) {
        let _ = self.precommit_signed.set(Box::new(signed));
    }

    /// Whether the member `message`'s precommit names signed it, as the node
    /// checks it ([`Self::set_precommit_signed`]); `None` while it checks
    /// none.
    pub fn precommit_signed(&self, message: &[u8]) -> Option<bool> {
        self.precommit_signed.get().map(|signed| signed(message))
    }

    /// Whether `message`, from `sender`, is a held storage epoch proof
    /// vouched for ([`CollectedMessage::vouched`]): this node's own, or one
    /// naming the member `sender`'s authenticated identity names
    /// ([`Self::set_sender_member`]) whose seats committed state shows
    /// owing each part it claims ([`Self::set_seat_claims`]). Its window
    /// end and seats follow from those parts alone. Reads committed state
    /// only for a peer naming itself, not for a copy of a message held
    /// vouched for, and once a finalized frame for each message
    /// ([`Self::owed_now`]): a copy adds nothing to it, and each read costs
    /// a seat read per seat its parts name.
    fn vouches(&self, message: &CollectedMessage, sender: Sender<'_>) -> bool {
        message.held_seal()
            && self.sent_by_member(message, sender)
            && (matches!(sender, Sender::Local)
                || self.holds_vouched(&message.hash)
                || self.owed_now(&message.hash, &message.data))
    }

    /// Whether committed state shows the seat claims of `message`, with
    /// `hash`, owed ([`Self::seat_claims_owed`]), as it last showed them
    /// since the last frame finalized ([`Self::seat_verdicts`]): a sender
    /// resending a message refused or held unvouched costs a seat read per
    /// seat it names once a frame, not on each resend, owed or not. A read
    /// at a frame older than the one remembered is not kept.
    fn owed_now(&self, hash: &[u8; 32], message: &[u8]) -> bool {
        let frame = self
            .finalized_frame
            .load(std::sync::atomic::Ordering::Acquire);
        if frame > 0 {
            let verdicts = self.seat_verdicts.lock().unwrap();
            if verdicts.0 == frame {
                if let Some(&owed) = verdicts.1.get(hash) {
                    return owed;
                }
            }
        }
        let owed = self.seat_claims_owed_at(message, frame);
        if let Some(owed) = owed.filter(|_| frame > 0) {
            let mut verdicts = self.seat_verdicts.lock().unwrap();
            if verdicts.0 < frame {
                *verdicts = (frame, HashMap::new());
            }
            if verdicts.0 == frame && verdicts.1.len() < SEAT_VERDICTS_REMEMBERED {
                verdicts.1.insert(*hash, owed);
            }
        }
        owed == Some(true)
    }

    /// Whether committed state shows every seat part `message`'s storage
    /// epoch proofs claim still owed by its member, as the node reads it
    /// ([`Self::set_seat_claims`]); `None` while it reads none.
    pub fn seat_claims_owed(&self, message: &[u8]) -> Option<bool> {
        self.seat_claims_owed_at(
            message,
            self.finalized_frame
                .load(std::sync::atomic::Ordering::Acquire),
        )
    }

    /// [`Self::seat_claims_owed`], `frame` the frame last finalized.
    fn seat_claims_owed_at(&self, message: &[u8], frame: u64) -> Option<bool> {
        self.seat_claims.get().map(|owed| owed(message, frame))
    }

    /// Whether a buffer holds the message with `key` vouched for.
    fn holds_vouched(&self, key: &[u8; 32]) -> bool {
        self.buffers
            .read()
            .unwrap()
            .values()
            .any(|b| b.holds_vouched(key))
    }

    /// Whether `sender` is this node or, by its authenticated identity
    /// ([`Self::set_sender_member`]), the member `message` names.
    fn sent_by_member(&self, message: &CollectedMessage, sender: Sender<'_>) -> bool {
        match sender {
            Sender::Local => true,
            Sender::Unidentified => false,
            Sender::Peer(peer) => {
                message.member.is_some()
                    && self.sender_member.get().and_then(|of| of(peer)) == message.member
            }
        }
    }

    /// The gate the node admits shard-frame verification tasks through, so a
    /// proposal line counts its tasks and drops.
    pub fn set_verify_gate(&self, gate: &'static crate::spawn_gate::SpawnGate) {
        let _ = self.verify_gate.set(gate);
    }

    /// What the last GLOBAL proposal copy ([`Self::snapshot_for_proposal`]
    /// with a frame) found, taken once.
    pub(crate) fn take_proposal_pool(&self) -> Option<crate::proposal_pool::ProposalPool> {
        let mut pool = self.last_pool.lock().ok()?.take()?;
        // Read here, not under the buffers' lock the copy holds.
        if let Ok(known) = self.valid_shard_addresses.read() {
            pool.known = known.clone();
        }
        Some(pool)
    }

    /// Judge, with a judge `make` gives for each arrival, whether a held
    /// shield's proofs failed to verify on this node: one whose did gives up
    /// the coin it claims ([`ShieldClaims`]). Without one, no holder gives up
    /// its coin before it leaves.
    pub fn set_rejected_proofs(&self, make: RejectedProofs) {
        *self.rejected_proofs.write().unwrap() = Some(make);
    }

    /// Install the admission check of shard frames. Archives, whose collector
    /// feeds GLOBAL proposals, verify against committed state.
    pub fn set_shard_frame_verifier(&self, verifier: ShardFrameVerifier) {
        self.set_shard_frame_verifier_with_provenance(std::sync::Arc::new(
            move |data: &[u8], _: Provenance| verifier(data),
        ));
    }

    /// [`Self::set_shard_frame_verifier`] with a verifier that also judges by
    /// who delivered the bundle.
    pub fn set_shard_frame_verifier_with_provenance(&self, verifier: ProvenanceShardFrameVerifier) {
        *self.shard_frame_verifier.write().unwrap() = Some(verifier);
    }

    /// Admitting `data` from `peer` would verify what it carries: shard frames
    /// ([`Self::requires_verification`]) or a precommit's signature
    /// ([`precommit_copy`]). A caller on an async runtime admits it off the
    /// runtime. A bundle no GLOBAL block carries is refused before either, so
    /// it is not decoded to look.
    pub fn requires_verification_by(&self, data: &[u8], peer: &[u8]) -> bool {
        !self.unproposable(data)
            && (self.requires_verification(data) || self.requires_copy_check(data, peer))
    }

    /// This is a GLOBAL collector and `data` a bundle no GLOBAL block
    /// carries, which it refuses for good. Read in place, not decoded.
    fn unproposable(&self, data: &[u8]) -> bool {
        self.class_shares() && crate::frame_bound::unproposable_global_message(data)
    }

    /// `data` carries shard frames this collector would verify before holding
    /// them: a caller on an async runtime admits it off the runtime.
    pub fn requires_verification(&self, data: &[u8]) -> bool {
        if self.shard_frame_verifier.read().unwrap().is_none() {
            return false;
        }
        let (evidence, checks): (Vec<_>, Vec<_>) = carried_headers(data)
            .into_iter()
            .partition(|(_, fence)| *fence);
        // Fee vote fence evidence is verified like a shard frame
        // ([`Self::admit`]), and nothing supersedes it, whatever a frame
        // beside it is: a copy of a held one is split from it.
        if !evidence.is_empty() {
            return true;
        }
        if let Some(verifies) = self.union_requires_verification(data) {
            return verifies;
        }
        let checks: Vec<ShardFrameCheck> = checks.into_iter().map(|(check, _)| check).collect();
        let signers = match checks.as_slice() {
            [check] => Some(check.signers),
            _ => None,
        };
        let keys: Vec<(Vec<u8>, u64)> = checks
            .into_iter()
            .map(|c| (c.address, c.frame_number))
            .collect();
        !keys.is_empty() && !self.superseded(&keys, signers) && !self.carries_included(&keys)
    }

    /// Every frame in `keys` is at or below a verified frame of its shard.
    /// A single shard's copy of its verified frame (`signers` is `Some`)
    /// adds something only with more signers than the verified copy: GLOBAL
    /// pays each signer of the certificate it carries. No frame (fee vote
    /// fence evidence alone, which no frame supersedes) is never superseded:
    /// answered so (until 2026-11-22), verified evidence was refused as a
    /// duplicate at every admission, split and proposal copy, and no leader
    /// fenced the session.
    fn superseded(&self, keys: &[(Vec<u8>, u64)], signers: Option<usize>) -> bool {
        if keys.is_empty() {
            return false;
        }
        let tips = self.verified_tips.lock().unwrap();
        keys.iter().all(|(address, frame)| {
            tips.get(address).is_some_and(|tip| match signers {
                Some(signers) => {
                    *frame < tip.frame || (*frame == tip.frame && signers <= tip.signers)
                }
                None => *frame <= tip.frame,
            })
        })
    }

    /// Note those of `checks`, the shard headers of an arrival this drops,
    /// that lie below a verified one of their shard. An arrival is dropped
    /// before it is verified: only this node's and active provers' count.
    fn note_late(&self, checks: &[ShardFrameCheck], provenance: Provenance) {
        if !provenance.holds_unverified() {
            return;
        }
        let next = self.next_seal_frame();
        let tips = self.verified_tips.lock().unwrap();
        let mut replaced = self.replaced.lock().unwrap();
        for c in checks {
            if tips
                .get(&c.address)
                .is_some_and(|tip| c.frame_number < tip.frame)
            {
                replaced.note(
                    next,
                    c.global_frame_number,
                    (c.address.clone(), c.frame_number),
                    Reason::ArrivedLate,
                );
            }
        }
    }

    /// The shard headers this mempool dropped for a newer one that GLOBAL
    /// frame `frame` could have carried, save those a finalized frame or its
    /// executed ancestors (`consumed`) carried.
    pub(crate) fn replaced_headers(&self, frame: u64, consumed: &HashSet<HeaderKey>) -> LeftOut {
        let included = self.included_frames.lock().unwrap();
        let mut left_out = self.replaced.lock().unwrap().of_frame(frame);
        left_out.forget(|key| consumed.contains(key) || frame_included(&included, &key.0, key.1));
        left_out
    }

    /// A frame in `keys` is one a finalized frame carried.
    fn carries_included(&self, keys: &[(Vec<u8>, u64)]) -> bool {
        keys_included(&self.included_frames.lock().unwrap(), keys)
    }

    /// Whether the collector holds `data` as verified.
    pub fn is_verified(&self, data: &[u8]) -> bool {
        let key = message_key(data);
        self.buffers
            .read()
            .unwrap()
            .values()
            .any(|b| b.verified.contains(&key))
    }

    /// Claim the verification of `shard`'s frame, waiting while another copy
    /// of it is verified, for that verdict or at most [`VERIFICATION_WAIT`].
    fn claim_verification(
        &self,
        shard: &ShardFrame,
        keys: &[(Vec<u8>, u64)],
    ) -> Result<VerificationClaim<'_>, Unclaimed> {
        let frame = (shard.address.clone(), shard.frame);
        let deadline = Instant::now() + VERIFICATION_WAIT;
        loop {
            let mut verifying = self.verifying.lock().unwrap();
            if verifying.insert(frame.clone()) {
                return Ok(VerificationClaim {
                    collector: self,
                    frame,
                });
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Unclaimed::Busy);
            }
            drop(
                self.verification_ended
                    .wait_timeout(verifying, left)
                    .unwrap(),
            );
            if self.superseded(keys, Some(shard.signers)) {
                return Err(Unclaimed::Superseded);
            }
        }
    }

    fn note_rank(&self, rank: u64) {
        self.newest_rank
            .fetch_max(rank, std::sync::atomic::Ordering::AcqRel);
    }

    /// Re-file every held message at rank 0 and restart the newest rank: a new
    /// consensus instance numbers its views from the start again, and a
    /// collection only takes ranks at or below its own, so messages held at
    /// the previous instance's ranks would stay out of reach. Carried records
    /// past their shares there leave, in the same order as on a carry, and
    /// prover lifecycle operations past theirs in the order an arriving one
    /// takes another's place ([`RankBuffer::displaced_by`]).
    pub fn rebase_ranks(&self) {
        let shared = self.class_shares();
        let mut buffers = self.buffers.write().unwrap();
        let mut merged = RankBuffer::new();
        let mut displaced = Fill::default();
        let mut ranks: Vec<u64> = buffers.keys().copied().collect();
        ranks.sort_unstable();
        for rank in ranks {
            if let Some(buffer) = buffers.remove(&rank) {
                for message in buffer.into_messages() {
                    if shared {
                        displaced += merged.add_displacing(message).1;
                    } else {
                        merged.add(message);
                    }
                }
            }
        }
        // One rank's carried records may not fill rank 0 with another's.
        let evicted = merged.evict_carried_over();
        if merged.len() > 0 {
            buffers.insert(0, merged);
        }
        self.newest_rank
            .store(0, std::sync::atomic::Ordering::Release);
        drop(buffers);
        let now = Instant::now();
        self.note_carried_evicted(now, 0, evicted);
        self.note_displaced(now, 0, displaced);
    }

    /// Add an arriving message at the newest rank the collector has seen, so
    /// it counts as the newest message: an application shard's engine has no
    /// rank of its own (its views are the consensus host's). Filed at rank 0,
    /// arrivals read as the oldest messages: the first collection pruned them
    /// and a private-parent copy, which takes the newest first, cut them
    /// first.
    pub fn add_message_newest(&self, data: Vec<u8>) -> bool {
        let rank = self.newest_rank.load(std::sync::atomic::Ordering::Acquire);
        self.add_message(rank, data)
    }

    /// [`Self::add_message_newest`] for a message the connected peer `via`
    /// relayed (gossip's propagation source), charged to that peer's share
    /// of the rank ([`SENDER_MESSAGES_PER_RANK`]). An empty `via` is this
    /// node's own message.
    pub fn add_message_newest_by(&self, data: Vec<u8>, via: &[u8]) -> bool {
        if via.is_empty() {
            return self.add_message_newest(data);
        }
        let rank = self.newest_rank.load(std::sync::atomic::Ordering::Acquire);
        matches!(
            self.add_message_outcome_by(rank, data, Provenance::Prover, via),
            SubmitOutcome::Accepted
        )
    }

    /// Replace the set of valid current shard addresses (called from the
    /// shard-info refresh with the L2‖prefix filter of every current shard).
    /// Once populated, shard frames whose address isn't in the set are rejected
    /// at ingestion.
    pub fn set_valid_shard_addresses(&self, addresses: HashSet<Vec<u8>>) {
        if !addresses.is_empty() {
            self.verified_tips
                .lock()
                .unwrap()
                .retain(|address, _| addresses.contains(address));
            self.included
                .lock()
                .unwrap()
                .retain(|address, _| addresses.contains(address));
            self.included_frames
                .lock()
                .unwrap()
                .retain(|address, _| addresses.contains(address));
        }
        *self.valid_shard_addresses.write().unwrap() = addresses;
    }

    fn refresh_state(&self) -> AdmissionRefresh {
        *self.admission_refresh.lock().unwrap()
    }

    /// Refresh admission from committed local topology at GLOBAL `frame`
    /// (0 at start-up). Archives call this after materialization, before
    /// advertising the new global frame, so the first child header does not
    /// wait for the periodic remote size refresh. A failed read leaves the
    /// last successful set intact. A row that cannot name a shard is skipped
    /// with a warning, so one bad row cannot freeze the set for good.
    pub fn refresh_valid_shard_addresses(
        &self,
        store: &dyn quil_types::store::ShardsStore,
        frame: u64,
    ) -> quil_types::error::Result<()> {
        let rows = store.range_app_shards()?;
        let store_rows = rows.len();
        let mut valid = HashSet::with_capacity(store_rows);
        let mut skipped = 0usize;
        for row in rows {
            if row.shard_key.len() != 35 {
                skipped += 1;
                continue;
            }
            valid.insert(quil_forest::shard_prefix_to_filter(
                &row.shard_key[3..35],
                &row.prefix,
            ));
        }
        if skipped > 0 {
            tracing::warn!(
                scope = "local",
                action = "report",
                frame,
                skipped,
                store_rows,
                "message collector: shards store rows with an invalid shard key were left out of the valid-shard set; this node's store is damaged or a defect wrote them: report it"
            );
        }
        self.set_valid_shard_addresses(valid);
        *self.admission_refresh.lock().unwrap() = AdmissionRefresh { frame, store_rows };
        Ok(())
    }

    /// Reject a bundle if any of its embedded shard frames is at or
    /// below the last-seen frame for that shard's address. Mirrors
    /// Go's per-shard dedup loop at `message_collector.go:250-271`.
    /// Returns `true` when the bundle is acceptable; `false` when at
    /// least one shard frame is stale → caller drops the whole bundle.
    ///
    /// `shard_frames` is the list of `(shard_address, frame_number)`
    /// pairs extracted from the bundle's requests by the caller (the
    /// extraction needs proto knowledge that lives one layer up).
    pub fn dedup_shard_frames(&self, shard_frames: &[(Vec<u8>, u64)]) -> bool {
        let mut map = self.shard_frame_dedup.write().unwrap();
        // First pass: check none are stale. Match Go's "drop whole
        // bundle on first stale frame" semantic.
        for (addr, frame) in shard_frames {
            if let Some(&last_seen) = map.get(addr) {
                if *frame <= last_seen {
                    return false;
                }
            }
        }
        // Second pass: commit the new high-water marks.
        for (addr, frame) in shard_frames {
            map.insert(addr.clone(), *frame);
        }
        true
    }

    /// Drop the per-shard high-water cache. Used in tests and on
    /// chain reorganization.
    pub fn clear_shard_frame_dedup(&self) {
        self.shard_frame_dedup.write().unwrap().clear();
    }

    /// Add a message for the given rank. Returns true iff it was NEWLY
    /// added (see [`SubmitOutcome`] via [`add_message_outcome`] for the
    /// duplicate-vs-filtered distinction). Global consensus has no
    /// per-frame count cap, so a well-formed, non-duplicate message is
    /// always retained.
    pub fn add_message(&self, rank: u64, data: Vec<u8>) -> bool {
        matches!(
            self.add_message_outcome(rank, data),
            SubmitOutcome::Accepted
        )
    }

    /// [`Self::add_message`] for a message `provenance` delivered.
    pub fn add_message_from(&self, rank: u64, data: Vec<u8>, provenance: Provenance) -> bool {
        matches!(
            self.add_message_outcome_from(rank, data, provenance),
            SubmitOutcome::Accepted
        )
    }

    /// Add a message the collector it was copied from held as verified (a
    /// private proposal copy, which has no verifier of its own).
    pub fn add_verified_message(&self, rank: u64, data: Vec<u8>) -> bool {
        matches!(
            self.admit(rank, data, true, Provenance::Prover, Sender::Local),
            SubmitOutcome::Accepted
        )
    }

    /// Add a message, distinguishing "newly accepted" from "we already
    /// hold it" from "filtered out". A network
    /// submit handler should treat both `Accepted` and `Duplicate` as
    /// SUCCESS — re-delivering something the collector already has (or has
    /// superseded) is not a dropped message; only `Filtered` is a real
    /// rejection. This is what stops a prover's idempotent re-submission
    /// of an already-delivered bundle from being reported to it as a
    /// transport failure.
    ///
    /// With a shard-frame verifier installed this verifies shard frames,
    /// which can take milliseconds: see [`Self::requires_verification`].
    ///
    /// For this node's own messages: a peer's go through
    /// [`Self::add_message_outcome_from`].
    pub fn add_message_outcome(&self, rank: u64, data: Vec<u8>) -> SubmitOutcome {
        self.admit(rank, data, false, Provenance::Prover, Sender::Local)
    }

    /// [`Self::add_message_outcome`] for a message `provenance` delivered.
    pub fn add_message_outcome_from(
        &self,
        rank: u64,
        data: Vec<u8>,
        provenance: Provenance,
    ) -> SubmitOutcome {
        let sender = match provenance {
            Provenance::Prover => Sender::Local,
            Provenance::Other => Sender::Unidentified,
        };
        self.admit(rank, data, false, provenance, sender)
    }

    /// [`Self::add_message_outcome_from`] for a message the peer `peer`
    /// delivered: its authenticated identity (a TLS client key or a gossip
    /// signer). A capacity message is charged to that peer's share
    /// ([`capacity_share`]).
    pub fn add_message_outcome_by(
        &self,
        rank: u64,
        data: Vec<u8>,
        provenance: Provenance,
        peer: &[u8],
    ) -> SubmitOutcome {
        self.admit(rank, data, false, provenance, Sender::Peer(peer))
    }

    fn admit(
        &self,
        rank: u64,
        data: Vec<u8>,
        verified: bool,
        provenance: Provenance,
        sender: Sender<'_>,
    ) -> SubmitOutcome {
        if self.no_proposer.load(std::sync::atomic::Ordering::Acquire) {
            return SubmitOutcome::Filtered(Refusal::NoProposer);
        }
        // Prover-only mode filtering: check if the message is a
        // prover-protocol op (type prefix 0x0301-0x031A). If not,
        // reject it during degraded coverage.
        if self
            .prover_only_mode
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            if !is_prover_message(&data) {
                tracing::debug!(
                    "message collector: submit rejected — prover-only (degraded coverage) mode, non-prover message"
                );
                return SubmitOutcome::Filtered(Refusal::ProverOnly);
            }
        }

        // Held, a bundle no GLOBAL block carries took room until it aged
        // out, and one past a block's items, copied whole, made a block
        // every member refused. Its sender gains nothing by sending it again.
        // Before the key: every check from there on decodes the bundle, a
        // request slot for as little as four of its bytes.
        if self.unproposable(&data) {
            return SubmitOutcome::Filtered(Refusal::UnproposableBundle);
        }

        // Before any lookup or verification: what is held has the bytes its
        // key stands for.
        let Some(key) = admission_key(&data) else {
            tracing::debug!(
                bytes = data.len(),
                "message collector: submit refused — message bundle not in its canonical encoding"
            );
            return SubmitOutcome::Filtered(Refusal::NotCanonical);
        };

        // Execution does not verify this op: only a message nothing else may
        // carry stops here. No duty, frame or reader waits on one, so refusing
        // it for good stalls nothing; a verifier that accepts one lifts this.
        if let Some(reason) = alt_shard_update_refusal(&data) {
            note_alt_shard_refused(&reason);
            return SubmitOutcome::Filtered(Refusal::InvalidAltShardUpdate);
        }

        let mut message = CollectedMessage::keyed(key, data);
        if let Some(parts) = message.capacity.as_mut() {
            parts.share = capacity_share(&parts.member, sender);
        }
        if !self.class_shares() {
            message.rank_sender = sender_share(sender);
        } else if message.lifecycle() {
            message.lifecycle_sender = sender_share(sender);
        }
        message.prover = provenance == Provenance::Prover;
        if message.held_seal() {
            message.sender = seal_sender(sender);
        }
        // Reserved messages held unverified count toward their sender's
        // share too, as held storage epoch proofs (of any class) do.
        if message.class == Class::Reserved {
            message.sender = seal_sender(sender);
        }
        // A sender's proof no member sends is refused for good, before any
        // work under the buffers' lock: retried, it would never be held.
        if message.sender.is_some() && self.class_shares() && message.unsendable_seal() {
            return SubmitOutcome::Filtered(Refusal::UnsendableSeal);
        }
        // Already included in a finalized frame → never re-accept. This
        // is what stops a message from re-entering the mempool after it
        // has been consumed by a committed frame. The archive already has
        // this work, so this is a duplicate, not a rejection.
        if self.finalized.read().unwrap().contains(&message.hash) {
            return SubmitOutcome::Duplicate;
        }
        // A proof past its window is refused for good: held, it took room
        // until the next finalization dropped it as closed, after its
        // sender was told it was accepted (2026-11-25). No fault of the
        // sender's: a relay may deliver an honest proof late. Judged again
        // under the buffers' lock.
        let frame = self.next_seal_frame();
        if message.window_ended(frame) {
            return self.refuse_late_seal(&message, sender, frame);
        }
        // Reads committed state: before the buffers' lock, and only for a
        // proof that may still be held.
        message.vouched = self.vouches(&message, sender);

        let carried = carried_headers(&message.data);
        // A shard frame header decodes with bytes appended or a field in a
        // second encoding, which would make a copy of a header a distinct
        // message. Every node encodes headers canonically, fee vote fence
        // headers too, which are held as no shard frame.
        if let Some((c, _)) = carried.iter().find(|(c, _)| !c.canonical) {
            tracing::debug!(
                address = %hex::encode(&c.address),
                frame_number = c.frame_number,
                "message collector: shard-frame submit refused — header is not in its canonical encoding"
            );
            self.intake.note(Intake::RefusedInvalid, Instant::now());
            return SubmitOutcome::Filtered(Refusal::InvalidShardFrame);
        }
        // Every carried header passes one admission, fee vote fence evidence
        // too: the address check here and the verifier below, which bounds
        // its anchor as a leader does (`execution_deferral::held_unverified`).
        // Whether a header is evidence rests on its own vote, which anyone
        // sets, so only past admission is it kept out of the shard frames
        // below. Filed unverified (until 2026-11-21), a header voting out of
        // bounds skipped every check, at any anchor up to `u64::MAX`.
        let carries_header = !carried.is_empty();
        let mut checks: Vec<ShardFrameCheck> = Vec::with_capacity(carried.len());
        let mut evidence: Vec<ShardFrameCheck> = Vec::new();
        for (check, fence) in carried {
            if fence {
                evidence.push(check);
            } else {
                checks.push(check);
            }
        }

        // Reject addresses outside the known current shard set before spending
        // certificate-verification work. Missing attestations affect rewards,
        // not admission, and are left to intrinsic validation below.
        // The address check only engages once the valid-shard set has been
        // populated from the shards store (fail-open before the first refresh
        // so a just-started node doesn't drop everything).
        if carries_header {
            let valid = self.valid_shard_addresses.read().unwrap();
            for c in checks.iter().chain(&evidence) {
                // A storage frame with NO attestation is NOT invalid: the app-shard
                // validator binds an empty `storage_attestation_root` into its
                // deterministic output like any other value (frame_validator.rs),
                // and the GLOBAL proof-of-storage gate withholds only the REWARD for
                // a data-bearing shard WITHOUT halting (intrinsic.rs). Rejecting it
                // here wedged the shard: its frames never entered the mempool → never
                // got included → the shard could not advance (e.g. frame_number=1
                // with no replicas yet to attest). So do NOT filter on a missing
                // attestation — let it through; the intrinsic zeros the reward if the
                // shard carries committed data, and the shard still progresses.
                if c.global_frame_number > 0 && !c.has_attestation {
                    tracing::debug!(
                        address = %hex::encode(&c.address),
                        frame_number = c.frame_number,
                        global_frame_number = c.global_frame_number,
                        "message collector: storage frame carries no attestation — ACCEPTING (reward withheld by the intrinsic if data-bearing; frame not wedged)"
                    );
                }
                if !valid.is_empty() && !valid.contains(&c.address) {
                    // The whole address: every shard of an application shares
                    // its first 32 bytes, so a prefix names none of them.
                    self.note_reject(
                        Instant::now(),
                        Reject {
                            kind: RejectKind::UnknownShard,
                            address: c.address.clone(),
                            frame_number: c.frame_number,
                            valid_shard_count: valid.len(),
                            refresh: self.refresh_state(),
                            reason: String::new(),
                        },
                    );
                    self.intake
                        .note(Intake::RefusedUnknownShard, Instant::now());
                    return SubmitOutcome::Filtered(Refusal::UnknownShard);
                }
            }
            self.note_shard_frame_admitted(Instant::now());
        }

        if !verified {
            // A header, a shard frame's or fee vote fence evidence, is admitted
            // apart from every other request of its bundle. Several frames
            // could not be compared with the copies of each. Evidence judged
            // whole by a frame's keys and verdict (until 2026-11-22) was
            // dropped with a frame superseded, waiting or refused. Any other
            // request judged by the header alone (until 2026-12-22) skipped
            // the leader's gate on confidential proofs, and the header lost
            // its place in the proposal with it.
            let split = carries_header && cert_union::several_requests(&message.data);
            if split && self.shard_frame_verifier.read().unwrap().is_some() {
                return self.admit_parts(rank, &message.data, provenance, sender);
            }
            // A copy of a verified frame adds the signers the held copy lacks.
            if let Some(outcome) = self.union_copy(&message, provenance) {
                return outcome;
            }
        }

        // A frame at or below a verified frame of its shard adds nothing: the
        // leader carries one proof per shard, the highest. Another member's
        // copy of the same frame lands here too, and adds something only
        // when its certificate names more signers than the verified copy's.
        let keys: Vec<(Vec<u8>, u64)> = checks
            .iter()
            .map(|c| (c.address.clone(), c.frame_number))
            .collect();
        let signers = message.shard.as_ref().map(|shard| shard.signers);
        if !keys.is_empty() && self.superseded(&keys, signers) {
            self.note_late(&checks, provenance);
            return SubmitOutcome::Duplicate;
        }
        // A shard frame a finalized frame already carried, in another bundle.
        if !keys.is_empty() && self.carries_included(&keys) {
            return SubmitOutcome::Duplicate;
        }
        // Whether a copy is held, and one not vouched for.
        let (held, unvouched, other_capacity) = {
            let buffers = self.buffers.read().unwrap();
            let mut copies = buffers
                .values()
                .filter(|b| b.contains(&message.hash))
                .peekable();
            (
                copies.peek().is_some(),
                copies.any(|b| !b.holds_vouched(&message.hash)),
                message.prover
                    && buffers
                        .values()
                        .any(|b| b.holds_other_capacity(&message.hash)),
            )
        };
        if held {
            if message.prover && message.held_seal() && self.class_shares() {
                let mut buffers = self.buffers.write().unwrap();
                message.refused = held_refused(&buffers, &message.hash);
                return self.promote_seal(&mut buffers, &message, sender);
            }
            if other_capacity {
                let mut buffers = self.buffers.write().unwrap();
                self.promote_capacity(&mut buffers, &message.hash, &message);
            }
            // A copy every held copy of which is vouched for changes nothing.
            if message.vouched && unvouched {
                vouch_held(&mut self.buffers.write().unwrap(), &message);
            }
            return SubmitOutcome::Duplicate;
        }

        // Hashed here: asked for first by a finalized frame, every kept bundle
        // was hashed under the buffers' lock.
        if self.proof_lane.get().is_some() {
            let _ = message.lane_digest();
        }

        // What the shields it carries claim ([`ShieldClaims`]).
        let claims = quil_execution::ExecutionEngineManager::shield_claims(&message.data);
        // Verify before holding when it can be now: an unverified header
        // cannot stand in for a real one, and only a verified one supersedes.
        // One from this node or an active prover that cannot be verified now
        // (state unavailable, the verifier busy, another copy's verdict slow)
        // is held unverified, and the leader verifies the one it picks, as
        // without a verifier (a node whose collector feeds no GLOBAL
        // proposal). Refused instead, frames outlived their GLOBAL window:
        // every archive refused them at once while an epoch's first frame
        // published (2026-10-15). Any other sender's is refused retryably
        // instead ([`Provenance::holds_unverified`]): held unverified, forged
        // headers filled a rank's count and refused every shard header at it
        // (until 2026-11-23). What is held unverified stays within its
        // rank's share and its sender's ([`UNVERIFIED_PER_RANK`]), so with
        // this gate filling the rank's share takes colluding active provers.
        message.verified = verified;
        // Held until the message is filed (declared before the buffers'
        // lock, so released after it): a waiting copy then finds it superseded.
        let mut _claim = None;
        // Why a filed shard frame stays unverified, for the proposal line.
        let mut held = None;
        if carries_header && !verified {
            let verifier = self.shard_frame_verifier.read().unwrap().clone();
            if let Some(verify) = verifier {
                use std::sync::atomic::{AtomicUsize, Ordering};
                let claimed = match &message.shard {
                    Some(shard) => match self.claim_verification(shard, &keys) {
                        Ok(claim) => {
                            _claim = Some(claim);
                            true
                        }
                        Err(Unclaimed::Superseded) => {
                            self.note_late(&checks, provenance);
                            return SubmitOutcome::Duplicate;
                        }
                        Err(Unclaimed::Busy) => false,
                    },
                    None => true,
                };
                // Released however the verification ends.
                struct Slot<'a>(&'a AtomicUsize);
                impl Drop for Slot<'_> {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let slot = claimed.then(|| Slot(&self.verifications)).filter(|slot| {
                    slot.0.fetch_add(1, Ordering::AcqRel) < MAX_CONCURRENT_VERIFICATIONS
                });
                if slot.is_none() {
                    held = Some(Intake::HeldVerifierBusy);
                    message.unverified_why = HeldUnverified::VerifierBusy;
                }
                if let Some(slot) = slot {
                    let verdict = verify(&message.data, provenance);
                    drop(slot);
                    // Fee vote fence evidence (a bundle carrying it beside any
                    // request is split above) waits for no shard's held frames:
                    // only an invalid verdict refuses it, and any other files
                    // it unverified for the leader to verify, as before it was
                    // verified here, if this node or an active prover
                    // delivered it. Refused as awaiting execution (until
                    // 2026-11-22), it was never offered again.
                    let verdict = match verdict {
                        ShardFrameVerdict::Full(reason) if checks.is_empty() => {
                            ShardFrameVerdict::Unavailable(reason)
                        }
                        verdict => verdict,
                    };
                    match verdict {
                        ShardFrameVerdict::Valid => message.verified = true,
                        ShardFrameVerdict::Invalid(reason) => {
                            if let Some(c) = checks.iter().chain(&evidence).next() {
                                self.note_reject(
                                    Instant::now(),
                                    Reject {
                                        kind: RejectKind::Verification,
                                        address: c.address.clone(),
                                        frame_number: c.frame_number,
                                        valid_shard_count: self
                                            .valid_shard_addresses
                                            .read()
                                            .unwrap()
                                            .len(),
                                        refresh: self.refresh_state(),
                                        reason: reason.to_string(),
                                    },
                                );
                            }
                            self.intake.note(Intake::RefusedInvalid, Instant::now());
                            return SubmitOutcome::Filtered(Refusal::InvalidShardFrame);
                        }
                        ShardFrameVerdict::Unavailable(reason) => {
                            held = Some(Intake::HeldUnverifiable);
                            message.unverified_why = HeldUnverified::Unjudged;
                            tracing::debug!(%reason, ?provenance, "message collector: shard frame not verifiable now; held unverified only from this node or an active prover");
                        }
                        ShardFrameVerdict::Full(reason) => {
                            tracing::debug!(%reason, "message collector: shard frame not verifiable now and its shard's held frames are at their cap");
                            self.intake
                                .note(Intake::RefusedAwaitingExecution, Instant::now());
                            return SubmitOutcome::Filtered(Refusal::AwaitingExecution);
                        }
                    }
                }
                // The one gate of every unverified hold above: any other
                // sender's frame is refused retryably, as busy or as waiting
                // for this node's execution.
                if let Some(why) = held {
                    if !provenance.holds_unverified() {
                        let (intake, refusal) = match why {
                            Intake::HeldVerifierBusy => {
                                (Intake::RefusedVerifierBusy, Refusal::VerifierBusy)
                            }
                            _ => (Intake::RefusedAwaitingExecution, Refusal::AwaitingExecution),
                        };
                        self.intake.note(intake, Instant::now());
                        return SubmitOutcome::Filtered(refusal);
                    }
                }
            }
        }

        // This copy will supersede the unverified ones of its frame.
        if message.verified && !verified {
            self.absorb_unverified(&mut message, provenance);
        }
        // What it names now: the copies it absorbed may have added signers.
        let signers = message.shard.as_ref().map(|shard| shard.signers);

        // File nothing below the newest finalized frame: retention counts
        // finalized frames from the rank a message is filed at, and a submit
        // handler's rank lags them on an archive that has not finalized since
        // it started (rank 0) or is still catching up.
        let rank = self
            .finalized_ranks
            .lock()
            .unwrap()
            .back()
            .map_or(rank, |last| rank.max(*last));
        // Made before the buffers' lock: making it reads the token policy
        // under the execution engines' lock, which GLOBAL execution takes for
        // writing.
        let judge = (!claims.is_empty())
            .then(|| self.rejected_proofs.read().unwrap().clone())
            .flatten()
            .and_then(|make| make());
        if let Err(refusal) = self.check_copies(&message, sender) {
            return SubmitOutcome::Filtered(refusal);
        }
        #[cfg(test)]
        run_file_gap_hook();
        // The seats it carries, for the window line ([`window_seats`]): read
        // here, past the checks for a copy held or finalized, and kept with
        // the message for when it leaves; it moves into a buffer.
        let seats = if message.held_seal() && self.class_shares() {
            message.seats = storage_kinds_with(&message.data, true).seats;
            message.seats.clone()
        } else {
            Default::default()
        };
        let seats_prover = message.prover;
        let mut buffers = self.buffers.write().unwrap();
        message.refused =
            message.held_seal() && self.class_shares() && self.refused_for_good(&message);
        // Another copy may have been verified while this one was, or a
        // finalized frame carried it meanwhile.
        if (message.verified && self.superseded(&keys, signers)) || self.carries_included(&keys) {
            self.note_late(&checks, provenance);
            return SubmitOutcome::Duplicate;
        }
        // A proof of a seat part a finalized frame applied is refused for
        // good: no branch accepts it. Checked under the buffers' lock, which
        // learning a part takes first ([`Self::mark_applied`]), so a proof
        // either is refused here or is held when its part is learned.
        if !message.seat_parts.is_empty() && self.applied.lock().unwrap().refuses(&message) {
            return SubmitOutcome::Filtered(Refusal::AppliedSeatPart);
        }
        // The next GLOBAL frame to finalize, for held storage epoch proofs'
        // windows and the room their share keeps for a refused one. Read
        // under the buffers' lock, which a finalization takes to drop the
        // proofs past their window after moving it
        // ([`Self::prune_after_finalization`]): a proof whose window a frame
        // finalized since the check above ended is refused here, never held
        // for that finalization to drop as closed.
        let seal_frame = if message.held_seal() {
            self.next_seal_frame()
        } else {
            0
        };
        if message.window_ended(seal_frame) {
            return self.refuse_late_seal(&message, sender, seal_frame);
        }
        // Another copy of a storage epoch proof held since the check above,
        // at any rank: a prover's copy promotes another sender's, as there.
        if message.held_seal()
            && self.class_shares()
            && buffers.values().any(|b| b.contains(&message.hash))
        {
            if message.prover {
                message.refused = held_refused(&buffers, &message.hash);
                return self.promote_seal(&mut buffers, &message, sender);
            }
            vouch_held(&mut buffers, &message);
            return SubmitOutcome::Duplicate;
        }
        // The same for a capacity message.
        if message.capacity.is_some() && buffers.values().any(|b| b.contains(&message.hash)) {
            self.promote_capacity(&mut buffers, &message.hash, &message);
            return SubmitOutcome::Duplicate;
        }
        // Another copy of a precommit held: GLOBAL records one, so this adds
        // nothing unless it is signed and the held one is not known to be, or
        // is too old ([`precommit_copy`]). Then it takes the held one's place,
        // which that one gets back if this is refused below.
        let displaced = match self.displace_copy(&mut buffers, &message) {
            Ok(displaced) => displaced,
            Err(outcome) => return outcome,
        };
        // A coin's owner has one shield of it pending here at a time
        // ([`ShieldClaims`]); checked and recorded under the buffers' lock, so
        // two shields of a coin arriving together cannot both be held.
        let mut shields = (!claims.is_empty()).then(|| self.shield_claims.lock().unwrap());
        if let Some(shields) = shields.as_mut() {
            let now = Instant::now();
            let held = |key: &[u8; 32]| buffers.values().find_map(|b| b.data(key));
            if shields.taken(
                &message.hash,
                &claims,
                now,
                |key| held(key).is_some(),
                |key| judge.as_ref().and_then(|judge| held(key).and_then(judge)),
            ) {
                shields.note_refused(now);
                return SubmitOutcome::Filtered(Refusal::ShieldClaimed);
            }
        }
        let (hash, verified, class) = (message.hash, message.verified, message.class);
        let shared = self.class_shares();
        let held_seal = message.held_seal();
        let unverified = message.unverified_reserved();
        // A proof over a frame's seal budget, for its line.
        let oversize = (shared && message.sender.is_some() && message.oversize_seal())
            .then_some(message.data.len());
        // The storage epoch proofs held across all ranks, for their shares
        // and the refusal line. Those refused for good count only against
        // another such: they give way to any other below.
        let refused = message.refused;
        let (mut seals, from_sender) = if shared {
            (Seals::held(&buffers), SenderSeals::of(&buffers, &message))
        } else {
            Default::default()
        };
        let ranks_held = buffers.len();
        // Every other share first, its sender's included: a message one of
        // them refuses takes no held proof's room.
        let mut over = if shared {
            buffers
                .entry(rank)
                .or_insert_with(RankBuffer::new)
                .over_share(&message)
                .or_else(|| from_sender.over(&message))
        } else {
            None
        };
        let keep = if shared && held_seal {
            let finalized = self.finalized.read().unwrap();
            let refused = self.refused.lock().unwrap();
            let found = |hash: &[u8; 32]| seal_found(&buffers, &finalized, &refused, hash);
            self.seal_waiting
                .lock()
                .unwrap()
                .keep(&message, seal_frame, Instant::now(), found)
        } else {
            0
        };
        if shared && over.is_none() {
            over = seals.over(&message, keep);
            // A full share of held storage epoch proofs makes room for one
            // vouched due sooner than some it holds, or with some passed over,
            // if the rank can take it.
            let rank_room = buffers
                .get(&rank)
                .is_none_or(|b| b.has_room_past_refused(message.data.len()));
            if over.is_some() && held_seal && !refused && rank_room {
                let mut dropped = Vec::new();
                let frame = seal_frame;
                let evicted =
                    evict_later_seals(&mut buffers, &message, seals, frame, keep, &mut dropped);
                if evicted.total() > 0 {
                    seals = Seals::held(&buffers);
                    self.note_seal_drops(Instant::now(), evicted);
                    self.note_dropped_seats(&dropped, frame);
                    over = seals.over(&message, keep);
                }
            }
            // The share has room for it, kept for a refused proof due no
            // later: its own refusal, so senders and the lines tell it from
            // a full share.
            if over == Some(Share::Seals) && keep > 0 && seals.over(&message, 0).is_none() {
                over = Some(Share::SealsKept);
            }
        }
        let mut buffer = buffers.entry(rank).or_insert_with(RankBuffer::new);
        if let Some(share) = over {
            // Retryable as a full rank: senders of every release resend it.
            let state = ShareFullState {
                rank,
                share,
                unreserved: buffer.shares.unreserved,
                handoff: buffer.shares.handoff,
                fill: buffer.shares.kinds,
                capacity: buffer.shares.capacity,
                other_capacity: buffer.shares.other_capacity,
                seals,
                member: message.capacity.as_ref().map(|c| c.member),
                capacity_sender: message
                    .capacity
                    .as_ref()
                    .map(|c| (sender_label(sender), buffer.sender_capacity(&c.share))),
                sender: held_seal.then(|| (sender_label(sender), from_sender.held)),
                unverified: buffer.shares.unverified,
                unverified_why: buffer.shares.unverified_why,
                unverified_sender: unverified.then(|| {
                    let held = message
                        .sender
                        .and_then(|s| buffer.shares.unverified_senders.get(&s).copied());
                    (sender_label(sender), held.unwrap_or_default())
                }),
            };
            self.note_share_full(Instant::now(), state, || ShareFullDetail {
                seat: seat_label(&message.data),
                refused_held: Self::refused_held(&buffers),
            });
            if let Some(bytes) = oversize {
                let reason = from_sender.oversize_refusal(&message, share);
                self.note_oversize_seal(Instant::now(), false, sender, bytes, rank, reason);
            }
            self.note_window_seats(SeatEvent::Refused, seats_prover, &seats);
            if share.waits() && !refused {
                self.seal_refused(&buffers, &message, seal_frame);
            }
            if let Some(displaced) = displaced {
                displaced.put_back(&mut buffers);
            }
            return SubmitOutcome::Filtered(Refusal::ShareFull(share));
        }
        if buffer.over_sender_share(&message) {
            // Refused as a full rank. Gossip delivers a bundle once, so one
            // relayed here is lost to this mempool; other nodes may hold it.
            self.note_sender_full(Instant::now(), rank, sender);
            if let Some(displaced) = displaced {
                displaced.put_back(&mut buffers);
            }
            return SubmitOutcome::Filtered(Refusal::RankFull);
        }
        // Nothing refuses it now: the proofs refused for good leave the room
        // it needs.
        if shared
            && !refused
            && buffer.has_room_past_refused(message.data.len())
            && !buffer.contains(&message.hash)
        {
            yield_refused(&mut buffers, &message, Some(rank), false);
            buffer = buffers.entry(rank).or_insert_with(RankBuffer::new);
        }
        let added = if shared {
            let (added, left) = buffer.add_displacing(message);
            self.note_displaced(Instant::now(), rank, left);
            added
        } else {
            buffer.add(message)
        };
        match added {
            AddOutcome::Added => {
                if shared && held_seal {
                    self.settle_seal_waits(&buffers, seal_frame);
                }
                if let Some(bytes) = oversize {
                    let reason = "held alone: no other proof over a frame's seal budget is held in its share";
                    self.note_oversize_seal(Instant::now(), true, sender, bytes, rank, reason);
                }
                self.note_window_seats(SeatEvent::Admitted, seats_prover, &seats);
                let now = Instant::now();
                self.note_rank_accepting(now, rank);
                self.note_sender_accepting(now, rank);
                if class != Class::Reserved || held_seal || unverified {
                    self.note_share_accepting(now, rank);
                }
                if let Some(shields) = shields.as_mut() {
                    shields.hold(hash, &claims, now);
                }
                if !keys.is_empty() {
                    self.intake.note(Intake::Accepted, now);
                    if let Some(held) = held.filter(|_| !verified) {
                        self.intake.note(held, now);
                    }
                }
                if verified && !keys.is_empty() {
                    self.supersede(&mut buffers, &keys, hash, signers);
                }
                SubmitOutcome::Accepted
            }
            AddOutcome::Duplicate => SubmitOutcome::Duplicate,
            AddOutcome::Full => {
                if let Some(bytes) = oversize {
                    let reason = "its rank buffer is full";
                    self.note_oversize_seal(Instant::now(), false, sender, bytes, rank, reason);
                }
                self.note_window_seats(SeatEvent::Refused, seats_prover, &seats);
                self.intake.note(Intake::RefusedRankFull, Instant::now());
                self.note_rank_full(
                    Instant::now(),
                    RankFullState {
                        rank,
                        pending: buffer.len(),
                        pending_bytes: buffer.bytes,
                        ranks_held,
                    },
                );
                if let Some(displaced) = displaced {
                    displaced.put_back(&mut buffers);
                }
                SubmitOutcome::Filtered(Refusal::RankFull)
            }
        }
    }

    /// `message` came while the capacity message with `key` is held: the same
    /// bytes, or a copy of its precommit known to be signed. From an active
    /// prover it takes the held one into that prover's share
    /// ([`RankBuffer::promote_capacity`]). Left as it was, whoever sent a
    /// prover's message first would keep it in other senders' half of the
    /// share and of a proposal.
    fn promote_capacity(
        &self,
        buffers: &mut HashMap<u64, RankBuffer>,
        key: &[u8; 32],
        message: &CollectedMessage,
    ) {
        let Some(parts) = message.capacity.as_ref() else {
            return;
        };
        if message.prover && self.class_shares() {
            for buffer in buffers.values_mut() {
                buffer.promote_capacity(key, parts.share);
            }
        }
    }

    /// Raise the verified frame of each shard in `keys` and drop what it
    /// supersedes: the single-shard messages of those shards below it, or
    /// at it with no more signers than the verified copies (`signers` of a
    /// single-shard `keep`; a bundle of several covers its frames whatever
    /// signs them), except `keep`, the message that raised it. Found
    /// through each buffer's shard index: reading every held message instead
    /// cost each verified arrival time in proportion to the shard count,
    /// under the buffers' lock.
    fn supersede(
        &self,
        buffers: &mut HashMap<u64, RankBuffer>,
        keys: &[(Vec<u8>, u64)],
        keep: [u8; 32],
        signers: Option<usize>,
    ) {
        let signers = signers.unwrap_or(usize::MAX);
        let mut tips = self.verified_tips.lock().unwrap();
        for (address, frame) in keys {
            let raised = Tip {
                frame: *frame,
                signers,
            };
            let tip = tips.entry(address.clone()).or_insert(raised);
            match frame.cmp(&tip.frame) {
                std::cmp::Ordering::Greater => *tip = raised,
                std::cmp::Ordering::Equal => tip.signers = tip.signers.max(signers),
                std::cmp::Ordering::Less => {}
            }
        }
        for (address, _) in keys {
            let tip = tips[address];
            for buffer in buffers.values_mut() {
                let Some(held) = buffer.by_shard.get(address) else {
                    continue;
                };
                let below: Vec<[u8; 32]> = held
                    .iter()
                    .filter(|key| {
                        **key != keep
                            && buffer.shard_frame(key).is_some_and(|s| {
                                s.frame < tip.frame
                                    || (s.frame == tip.frame && s.signers <= tip.signers)
                            })
                    })
                    .copied()
                    .collect();
                for key in below {
                    let Some(shard) = buffer.take(&key).and_then(|m| m.shard) else {
                        continue;
                    };
                    if shard.frame < tip.frame {
                        self.replaced.lock().unwrap().note(
                            self.next_seal_frame(),
                            shard.anchor,
                            (shard.address, shard.frame),
                            Reason::ReplacedHeld,
                        );
                    }
                }
            }
        }
        buffers.retain(|_, b| !b.is_empty());
    }

    /// Collect (NON-destructively) ALL pending messages for ranks
    /// `<= rank`. There is no per-frame count cap on global consensus —
    /// the frame carries every pending request (e.g. a coverage proof
    /// from every shard). Messages are NOT removed — they stay available
    /// so a proposal that times out (very common under churn) doesn't
    /// vaporize them; the next proposal sees the same set. They leave the
    /// collector only via [`mark_finalized`] (consumed by a committed
    /// frame) or retention pruning (aged out).
    ///
    /// Buffers at ranks `< rank` are also included: receivers tag inbound
    /// messages with their local "current rank", but on archives that
    /// never receive their own broadcasts the local rank lags the
    /// consensus rank the leader collects at. Including `<= rank` matches
    /// Go's behavior where producer and consumer share a single rank view.
    ///
    /// Mirrors Go's `consensus_liveness_provider.go`, which reads
    /// `collector.Records()` non-destructively into a persistent
    /// `collectedMessages` rather than draining. The previous Rust
    /// implementation drained here, so under the field's heavy timeout
    /// rate every finalized frame came out empty (messages were consumed
    /// by earlier proposals that never finalized).
    pub fn collect_for_rank(&self, rank: u64) -> Vec<Vec<u8>> {
        self.collect_and_age(rank).0
    }

    /// [`Self::collect_for_rank`], and what this collection pruned: the first
    /// list holds those too, for one last proposal.
    pub(crate) fn collect_and_age(&self, rank: u64) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        self.note_rank(rank);
        let mut seen: HashSet<[u8; 32]> = HashSet::new();
        let mut messages: Vec<Vec<u8>> = Vec::new();

        // PEEK first (before any pruning) so a message at a rank that is
        // about to age out is still returned by this call — matching the
        // old drain-then-prune ordering. Test harnesses tag with rank 0
        // and rely on `collect_for_rank(N)` finding them.
        {
            let buffers = self.buffers.read().unwrap();
            let finalized = self.finalized.read().unwrap();
            let mut ranks: Vec<u64> = buffers.keys().copied().filter(|r| *r <= rank).collect();
            ranks.sort();
            // Messages a frame refused only for now ([`Self::mark_deferred`])
            // come after all others, so none rides ahead of one that may take
            // effect.
            for later in [false, true] {
                for r in &ranks {
                    if let Some(buf) = buffers.get(r) {
                        for (_, m) in buf.iter() {
                            if m.deferred != later
                                || finalized.contains(&m.hash)
                                || !seen.insert(m.hash)
                            {
                                continue;
                            }
                            messages.push(m.data.clone());
                        }
                    }
                }
            }
        }

        // Retention prune AFTER peeking: ranks strictly older than the
        // window are dropped (they aged out). This is the only removal
        // path besides `mark_finalized`. No per-frame count cap — global
        // frames carry every pending request (direct transport, no gossip
        // size ceiling).
        let mut aged = Vec::new();
        if rank > RETENTION_WINDOW {
            let cutoff = rank - RETENTION_WINDOW;
            let mut buffers = self.buffers.write().unwrap();
            let mut gone: Vec<u64> = buffers.keys().copied().filter(|r| *r < cutoff).collect();
            gone.sort_unstable();
            let mut pruned: HashMap<[u8; 32], CollectedMessage> = HashMap::new();
            let gone: Vec<RankBuffer> = gone.iter().filter_map(|r| buffers.remove(r)).collect();
            for m in gone.into_iter().flat_map(RankBuffer::into_messages) {
                // Pending in the GLOBAL proof lane, accepted there or waiting
                // for its margin: it keeps its turn, in the oldest rank
                // kept, unless a rank left holds it already. It takes free
                // room only; without any it is pruned like the rest.
                if self.lane_retains(&m) {
                    if buffers.values().any(|buffer| buffer.contains(&m.hash)) {
                        continue;
                    }
                    let into = buffers.entry(cutoff).or_insert_with(RankBuffer::new);
                    if into.has_free_room(&m) {
                        into.add(m);
                        continue;
                    }
                }
                match pruned.entry(m.hash) {
                    std::collections::hash_map::Entry::Occupied(mut held) => {
                        let held = held.get_mut();
                        held.deferred |= m.deferred;
                        held.halted_at = earliest(held.halted_at, m.halted_at);
                    }
                    std::collections::hash_map::Entry::Vacant(slot) => {
                        slot.insert(m);
                    }
                }
            }
            aged.extend(pruned.values().map(|m| m.data.clone()));
            *self.aged.lock().unwrap() = pruned;
        }

        (messages, aged)
    }

    /// Whether any rank holds this message.
    pub(crate) fn holds(&self, data: &[u8]) -> bool {
        let key = message_key(data);
        self.buffers
            .read()
            .unwrap()
            .values()
            .any(|buffer| buffer.contains(&key))
    }

    /// Whether any rank holds the message of this [`message_key`], or the
    /// last collection pruned it and its turn may file it again
    /// ([`Self::carry_forward`]).
    pub(crate) fn holds_key(&self, key: &[u8; 32]) -> bool {
        let buffers = self.buffers.read().unwrap();
        buffers.values().any(|buffer| buffer.contains(key))
            || self.aged.lock().unwrap().contains_key(key)
    }

    /// Leave `raw` out of this node's GLOBAL proposals while it is held
    /// here: alone, it cost a proposal more than one may. It stays pending
    /// and ages out like any other, and other nodes' proposals may carry it.
    pub(crate) fn set_aside(&self, raw: &[u8]) {
        let key = message_key(raw);
        let mut kept = self.set_aside.lock().unwrap();
        if !kept.contains(&key) {
            if kept.len() >= SET_ASIDE_HELD {
                kept.pop_front();
            }
            kept.push_back(key);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_aside_held(&self) -> usize {
        self.set_aside.lock().unwrap().len()
    }

    /// Remember that `raw`, which found no room in a trial of this node's
    /// proposal, costs at least `cost`, for its later trials
    /// ([`quil_hypergraph::trial_limit::TrialLimit::riding_last`]).
    pub(crate) fn note_least_cost(&self, raw: &[u8], cost: TrialMessage) {
        let key = message_key(raw);
        let mut known = self.least_costs.lock().unwrap();
        if let Some((_, least)) = known.iter_mut().find(|(held, _)| *held == key) {
            least.time = least.time.max(cost.time);
            least.writes = least.writes.max(cost.writes);
            least.bytes = least.bytes.max(cost.bytes);
            return;
        }
        if known.len() >= SET_ASIDE_HELD {
            known.pop_front();
        }
        known.push_back((key, cost));
    }

    /// The least `raw` is known to cost ([`Self::note_least_cost`]).
    pub(crate) fn least_cost(&self, raw: &[u8]) -> TrialMessage {
        let known = self.least_costs.lock().unwrap();
        if known.is_empty() {
            return TrialMessage::default();
        }
        let key = message_key(raw);
        known
            .iter()
            .find(|(held, _)| *held == key)
            .map_or_else(TrialMessage::default, |(_, least)| *least)
    }

    /// The messages set aside ([`Self::set_aside`]) that `buffers` still
    /// hold; the others are forgotten, as is what they cost.
    fn still_set_aside(&self, buffers: &HashMap<u64, RankBuffer>) -> HashSet<[u8; 32]> {
        let held = |key: &[u8; 32]| buffers.values().any(|held| held.contains(key));
        self.least_costs
            .lock()
            .unwrap()
            .retain(|(key, _)| held(key));
        let mut kept = self.set_aside.lock().unwrap();
        kept.retain(held);
        kept.iter().copied().collect()
    }

    /// Copy proposal inputs without pruning, consuming or changing admission
    /// state in the public collector: at most `max_items` messages and
    /// `max_bytes` bytes. What does not fit waits for a later proposal. The
    /// copy is returned in collection order (oldest rank first). A backlog
    /// over the budget must not fail the copy: the public buffers are pruned
    /// only after a finalized frame, so a restart's backlog would otherwise
    /// leave GLOBAL unable to make any private proposal, and therefore any
    /// frame, again.
    pub(crate) fn snapshot_for_execution(
        &self,
        rank: u64,
        max_bytes: usize,
        max_items: usize,
    ) -> quil_types::error::Result<Vec<Vec<u8>>> {
        Ok(self
            .snapshot_for_proposal(rank, max_bytes, max_items, None, &[])?
            .into_iter()
            .map(|(data, _)| data)
            .collect())
    }

    /// A proposal's private copy of this mempool ([`Self::snapshot_for_proposal`]),
    /// for a proposal built on executed ancestors that consumed `consumed`
    /// and applied `seat_parts`: what they consumed is finalized in the
    /// copy, and messages GLOBAL refuses for what they applied are left out
    /// before the budget is spent ([`AppliedParts::refuses`]). Packed and
    /// then dropped from the copy (until 2026-11-19), they took the budget
    /// of proofs that could ride.
    pub(crate) fn proposal_copy(
        &self,
        rank: u64,
        max_bytes: usize,
        max_items: usize,
        frame: u64,
        consumed: &[Vec<u8>],
        seat_parts: &[SeatPartChange],
    ) -> quil_types::error::Result<MessageCollector> {
        let collector = MessageCollector::new();
        let mut applied = AppliedParts::new(usize::MAX);
        applied.learn(seat_parts, 0);
        let messages =
            self.snapshot_within(rank, max_bytes, max_items, Some(frame), consumed, &applied)?;
        for (bytes, verified) in messages {
            if verified {
                collector.add_verified_message(rank, bytes);
            } else {
                collector.add_message(rank, bytes);
            }
        }
        collector.mark_finalized(consumed);
        Ok(collector)
    }

    /// [`Self::snapshot_for_execution`] for a GLOBAL proposal of `frame`
    /// (`None` for any other proposal), with whether each message is held
    /// verified, so a private copy keeps that ([`Self::add_verified_message`]).
    ///
    /// The budget is shared, not first come first served. Shard proofs are
    /// guaranteed half of it (a third of a GLOBAL proposal's) and other
    /// messages (joins, leaves, kicks, settlements) the rest; either takes
    /// what the other leaves. A GLOBAL proposal also keeps, of the others'
    /// room, what active provers' storage epoch proofs need up to
    /// [`SEAL_FLOOR_PER_PROPOSAL`] and prover lifecycle operations up to
    /// [`LIFECYCLE_BYTES_PER_PROPOSAL`], the sender with the least of them
    /// first ([`take_lifecycle`]), and takes a message over
    /// [`LARGE_MESSAGE_BYTES`] behind the smaller ones. These are leader
    /// policy: they choose what rides, and no voter checks them. Other
    /// messages go newest rank first, storage
    /// epoch proofs after them by the end of their window, soonest first,
    /// and none past its window ([`SEAL_BYTES_HELD`]), up to their share
    /// ([`SEAL_BYTES_PER_PROPOSAL`]) and then in the room every other
    /// message leaves; of those due together, each member's first
    /// that may ride ahead first, by its seats per byte
    /// ([`CollectedMessage::density_member`]), then the rest oldest first.
    /// Shard proofs go a shard at a time, the
    /// shards whose proofs rode a finalized frame longest ago first and those
    /// `consumed` by an executed ancestor last, each with the candidates its
    /// leader would examine ([`select_shard_tips`]). Taken in arrival order
    /// (until 2026-10-15), one view's proofs from about 700 shards filled the
    /// budget: the shards whose proofs arrived late were left out of every
    /// frame, and no message from an older view was reached.
    ///
    /// Of a GLOBAL block's bundles and requests, shard proofs and storage
    /// epoch proofs each keep what they need up to a quarter
    /// ([`GlobalBlockBudget::reserve`]), and a bundle of many requests,
    /// whatever it carries, goes last ([`LARGE_BUNDLE_REQUESTS`]): one such
    /// bundle, copied first, left every one of them out of the block.
    ///
    /// Nothing `consumed` by an executed ancestor is copied, nor a shard proof
    /// `frame` cannot carry ([`anchor_in_lockstep`]).
    ///
    /// [`select_shard_tips`]: crate::leader_provider::select_shard_tips
    /// [`GlobalBlockBudget::reserve`]: crate::frame_bound::GlobalBlockBudget::reserve
    pub(crate) fn snapshot_for_proposal(
        &self,
        rank: u64,
        max_bytes: usize,
        max_items: usize,
        frame: Option<u64>,
        consumed: &[Vec<u8>],
    ) -> quil_types::error::Result<Vec<(Vec<u8>, bool)>> {
        let none = AppliedParts::new(0);
        self.snapshot_within(rank, max_bytes, max_items, frame, consumed, &none)
    }

    /// Whether a GLOBAL proposal of `frame` in view `rank` could carry a
    /// shard proof, or another message `reads` accepts, that its ancestors
    /// have not `carried`. Changes no state and counts nothing, unlike
    /// [`Self::snapshot_for_proposal`]. Storage epoch proofs and capacity
    /// messages are not asked about: GLOBAL executes those itself.
    pub(crate) fn any_pending_for(
        &self,
        rank: u64,
        frame: u64,
        carried: &[Vec<u8>],
        mut reads: impl FnMut(&[u8]) -> bool,
    ) -> bool {
        let keys: HashSet<[u8; 32]> = carried.iter().map(|m| message_key(m)).collect();
        // Another copy of a shard frame an ancestor carries lands no more
        // than that one does.
        let mut landed: HashMap<Vec<u8>, u64> = HashMap::new();
        for (address, number) in carried.iter().flat_map(|m| extract_shard_frame_keys(m)) {
            let highest = landed.entry(address).or_default();
            *highest = number.max(*highest);
        }
        let lands = |address: &[u8], number: u64| {
            landed.get(address).is_none_or(|highest| number > *highest)
        };
        let mut others = Vec::new();
        {
            let (Ok(buffers), Ok(finalized)) = (self.buffers.read(), self.finalized.read()) else {
                return false;
            };
            let set_aside = self.still_set_aside(&buffers);
            for (_, m) in buffers
                .iter()
                .filter(|(held, _)| **held <= rank)
                .flat_map(|(_, buffer)| buffer.iter())
            {
                if finalized.contains(&m.hash)
                    || keys.contains(&m.hash)
                    || set_aside.contains(&m.hash)
                {
                    continue;
                }
                match &m.shard {
                    Some(shard) => {
                        if anchor_in_lockstep(shard.anchor, frame)
                            && lands(&shard.address, shard.frame)
                        {
                            return true;
                        }
                    }
                    None if m.proof => {
                        if bundle_shard_frames_in_lockstep(&m.data, frame)
                            && extract_shard_frame_keys(&m.data)
                                .iter()
                                .any(|(address, number)| lands(address, *number))
                        {
                            return true;
                        }
                    }
                    None if m.held_seal() || m.class == Class::Capacity => {}
                    None => others.push(m.data.clone()),
                }
            }
        }
        // Asked without the buffers' locks: `reads` takes the registry's.
        others.iter().any(|raw| reads(raw))
    }

    /// [`Self::snapshot_for_proposal`], leaving out every message GLOBAL
    /// refuses for the seat parts `applied` holds ([`AppliedParts::refuses`]),
    /// counted on the proposal line (`pool_applied_skipped`).
    fn snapshot_within(
        &self,
        rank: u64,
        max_bytes: usize,
        max_items: usize,
        frame: Option<u64>,
        consumed: &[Vec<u8>],
        applied: &AppliedParts,
    ) -> quil_types::error::Result<Vec<(Vec<u8>, bool)>> {
        use crate::leader_provider::MAX_TIP_VERIFICATIONS;
        use quil_types::error::QuilError;
        let unavailable =
            || QuilError::ExecutionUnavailable("proposal message snapshot lock failure".into());
        self.note_rank(rank);
        let consumed_keys: HashSet<[u8; 32]> = consumed.iter().map(|m| message_key(m)).collect();
        let just_included: HashSet<Vec<u8>> = consumed
            .iter()
            .flat_map(|m| extract_shard_frame_keys(m))
            .map(|(address, _)| address)
            .collect();
        let buffers = self.buffers.read().map_err(|_| unavailable())?;
        let finalized = self.finalized.read().map_err(|_| unavailable())?;
        let mut ranks: Vec<_> = buffers.keys().copied().filter(|r| *r <= rank).collect();
        ranks.sort_unstable_by(|a, b| b.cmp(a));
        let carried = |m: &CollectedMessage| match (frame, &m.shard) {
            (None, _) => true,
            (Some(frame), Some(shard)) => anchor_in_lockstep(shard.anchor, frame),
            (Some(frame), None) => bundle_shard_frames_in_lockstep(&m.data, frame),
        };
        let mut seen = HashSet::new();
        let (mut others, mut bundles, mut capacity, mut seals) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut shards: HashMap<&[u8], Vec<Candidate>> = HashMap::new();
        // A GLOBAL proposal's bundles of many requests, of any kind but
        // capacity messages ([`LARGE_BUNDLE_REQUESTS`]).
        let mut large: Vec<Candidate> = Vec::new();
        let mut applied_skipped = 0usize;
        // The shard headers this leaves out of a GLOBAL proposal, for its
        // leader's line.
        let mut left_out = LeftOut::default();
        let mut leave = |m: &CollectedMessage, reason: Reason| {
            if frame.is_none() || !m.proof {
                return;
            }
            match &m.shard {
                Some(shard) => left_out.note((shard.address.clone(), shard.frame), reason),
                None => left_out.note_bundle(&m.data, reason),
            }
        };
        // A GLOBAL proposal's held storage epoch proofs, for its line.
        let mut held = held_carry::HeldCarry::default();
        let mut tally = |m: &CollectedMessage, why: Option<held_carry::Left>| {
            let first = frame.is_some() && held.hold(m);
            if let Some(why) = why.filter(|_| first) {
                held.left(why);
            }
        };
        let gone = |m: &CollectedMessage| {
            if finalized.contains(&m.hash) {
                Some(held_carry::Left::Finalized)
            } else if consumed_keys.contains(&m.hash) {
                Some(held_carry::Left::Ancestor)
            } else {
                None
            }
        };
        let set_aside = match frame {
            Some(_) => self.still_set_aside(&buffers),
            None => HashSet::new(),
        };
        for rank in ranks {
            for (arrival, m) in buffers[&rank].iter() {
                if set_aside.contains(&m.hash) {
                    leave(m, Reason::SetAside);
                    continue;
                }
                if let Some(why) = gone(m) {
                    tally(m, Some(why));
                    continue;
                }
                if !seen.insert(m.hash) {
                    continue;
                }
                if applied.refuses(m) {
                    applied_skipped += 1;
                    tally(m, Some(held_carry::Left::Applied));
                    continue;
                }
                let many = frame.is_some() && large_bundle(m);
                if m.class == Class::Capacity && !m.proof {
                    capacity.push((rank, arrival, m));
                } else if m.held_seal() {
                    // Past its window, execution refuses it.
                    let closed = frame.is_some_and(|frame| m.window_ended(frame));
                    if closed {
                        tally(m, Some(held_carry::Left::Closed));
                    } else {
                        tally(m, None);
                        let to = if many { &mut large } else { &mut seals };
                        to.push((rank, arrival, m));
                    }
                } else if !m.proof {
                    let to = if many { &mut large } else { &mut others };
                    to.push((rank, arrival, m));
                } else if carried(m) {
                    match &m.shard {
                        _ if many => large.push((rank, arrival, m)),
                        Some(shard) => shards
                            .entry(shard.address.as_slice())
                            .or_default()
                            .push((rank, arrival, m)),
                        None => bundles.push((rank, arrival, m)),
                    }
                } else if frame.is_some_and(|frame| bundle_shard_frames_ahead(&m.data, frame)) {
                    leave(m, Reason::AnchorAhead);
                } else {
                    leave(m, Reason::AnchorOut);
                }
            }
        }
        if frame.is_some() {
            for m in buffers
                .iter()
                .filter(|(r, _)| **r > rank)
                .flat_map(|(_, buffer)| buffer.iter().map(|(_, m)| m))
                .filter(|m| m.proof && carried(m) && gone(m).is_none())
            {
                leave(m, Reason::AboveRank);
            }
            for m in buffers
                .iter()
                .filter(|(r, _)| **r > rank)
                .flat_map(|(_, buffer)| buffer.iter().map(|(_, m)| m))
                .filter(|m| m.held_seal())
            {
                tally(m, Some(gone(m).unwrap_or(held_carry::Left::AboveRank)));
            }
        }
        // Messages a frame refused only for now ([`Self::mark_deferred`])
        // wait behind the other messages for the budget, and a GLOBAL
        // proposal's over [`LARGE_MESSAGE_BYTES`] behind both.
        others.sort_by_key(|c| {
            let large = frame.is_some() && c.2.data.len() > LARGE_MESSAGE_BYTES;
            (large, c.2.deferred)
        });
        // Storage epoch proofs go after the other messages, active provers'
        // first, each by its window's end, soonest first: a proof due sooner
        // rides ahead of those with frames to spare, and the collector holds
        // no more of them than its frames carry ([`SEAL_BYTES_HELD`]), so
        // each one accepted rides in turn. Taken newest first, those that
        // later arrivals passed aged out. Only a proof vouched for rides by
        // its window end ([`CollectedMessage::vouched_end`]); the rest of
        // its share follow, as if due last: any active prover could claim a
        // window ending soonest. At an equal window end, those an
        // earlier frame's proposal of this node passed over ([`Passed`]) go
        // first, oldest first; then the oldest proof vouched for of each
        // member, of at least [`SEAT_DENSITY_MIN_BYTES`]
        // ([`CollectedMessage::density_member`]), those carrying more seats
        // per byte first ([`denser`]); then the rest, oldest first: at most
        // one proof per member and window end moves ahead of the others: one
        // pass over them before the sort. A member's second proof passed
        // over so rides ahead even of another member's only proof due with
        // it, by design: seats per byte order the proofs a proposal first
        // meets, and one left for a later frame waits no longer for proofs
        // that arrived after it. Without the first rule, each frame's room
        // went to members' first proofs that arrived since, and a relayed
        // proof or a member's second, passed over by every proposal, aged
        // out (2026-11-14). Oldest is first taken
        // ([`CollectedMessage::admitted`]): a carry or rebase files a proof
        // anew, at another rank and arrival.
        let passed_before = |m: &CollectedMessage| {
            frame.is_some_and(|frame| m.passed.is_some_and(|p| p.first < frame))
        };
        let mut firsts: HashMap<(bool, u64, [u8; 32]), u64> = HashMap::new();
        for &(_, _, m) in &seals {
            if m.refused || passed_before(m) {
                continue;
            }
            if let Some(member) = m.density_member() {
                let end = m.vouched_end();
                let first = firsts.entry((m.prover, end, member)).or_insert(m.admitted);
                *first = (*first).min(m.admitted);
            }
        }
        let first_own = |c: &Candidate| {
            c.2.density_member().is_some_and(|member| {
                let end = c.2.vouched_end();
                firsts.get(&(c.2.prover, end, member)) == Some(&c.2.admitted)
            })
        };
        let mut seals: Vec<(Candidate, bool)> = seals
            .into_iter()
            .map(|c| {
                let first = first_own(&c);
                (c, first)
            })
            .collect();
        seals.sort_unstable_by(|(a, a_first), (b, b_first)| {
            let key = |c: &Candidate, first: bool| {
                (!c.2.prover, c.2.vouched_end(), !passed_before(c.2), !first)
            };
            (a.2.refused, key(a, *a_first))
                .cmp(&(b.2.refused, key(b, *b_first)))
                .then_with(|| {
                    if *a_first {
                        denser(b.2, a.2)
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .then_with(|| (a.2.admitted, a.0, a.1).cmp(&(b.2.admitted, b.0, b.1)))
        });
        let seals = seals.into_iter().map(|(c, _)| c);
        others.extend(seals);
        for candidates in shards.values_mut() {
            cert_union::most_signers_first(candidates);
        }
        if let Some(frame) = frame {
            let skipped = applied_skipped;
            self.note_proposal_pool(
                frame,
                &buffers,
                &finalized,
                &consumed_keys,
                &shards,
                skipped,
            );
        }
        let mut groups: Vec<((u64, [u8; 32]), Vec<Candidate>)> = {
            let included = self.included.lock().map_err(|_| unavailable())?;
            shards
                .into_iter()
                .map(|(address, mut candidates)| {
                    // Highest frame first, and within one the copy whose
                    // certificate names the most signers (GLOBAL pays each);
                    // the stable sort keeps newer ranks first within those.
                    candidates.sort_by_key(|c| {
                        std::cmp::Reverse(
                            c.2.shard.as_ref().map_or((0, 0), |s| (s.frame, s.signers)),
                        )
                    });
                    let (mut picks, mut unverified) = (Vec::new(), 0);
                    let mut candidates = candidates.into_iter();
                    for candidate in candidates.by_ref() {
                        if candidate.2.verified {
                            picks.push(candidate);
                            break;
                        }
                        if unverified < MAX_TIP_VERIFICATIONS {
                            unverified += 1;
                            picks.push(candidate);
                        } else {
                            leave(candidate.2, Reason::Unchecked);
                        }
                    }
                    for candidate in candidates {
                        leave(candidate.2, Reason::NewerSelected);
                    }
                    let last = if just_included.contains(address) {
                        u64::MAX
                    } else {
                        included.get(address).copied().unwrap_or(0)
                    };
                    // Shards that waited as long take turns, view by view.
                    let turn = sha256(&[address, &rank.to_be_bytes()[..]].concat());
                    ((last, turn), picks)
                })
                .collect()
        };
        groups.sort_unstable_by(|a, b| a.0.cmp(&b.0));

        let size =
            |candidates: &[Candidate]| candidates.iter().map(|c| c.2.data.len()).sum::<usize>();
        let proof_bytes =
            size(&bundles) + groups.iter().map(|(_, picks)| size(picks)).sum::<usize>();
        // Shard proofs keep a floor of the budget: half of it, and a third
        // of a GLOBAL proposal's (4 MiB of 12), so the other messages keep
        // room for the storage epoch proofs' share beside their own.
        let proof_floor = if frame.is_some() {
            max_bytes / 3
        } else {
            max_bytes / 2
        };
        let others_cap = max_bytes - proof_bytes.min(proof_floor);
        // They and the storage epoch proofs keep a share of a GLOBAL block's
        // bundles and requests too; those left over go to whatever waits.
        let reserve = crate::frame_bound::GlobalBlockBudget::reserve;
        let proof_items = reserve(block_items(
            bundles
                .iter()
                .chain(groups.iter().flat_map(|(_, picks)| picks)),
        ));
        let seal_items = reserve(block_items(others.iter().filter(|c| c.2.held_seal())));
        let mut copied = Copied {
            taken: Vec::new(),
            bytes: 0,
            max_items,
            block: frame.map(|_| crate::frame_bound::GlobalBlockBudget::default()),
        };
        // Of the others' room, a GLOBAL proposal keeps what active provers'
        // storage epoch proofs need up to their floor, and takes prover
        // lifecycle operations first, up to theirs. What the proofs leave of
        // their floor goes to the messages waiting below. The proofs are in
        // the order they ride, so the first is the one due soonest.
        let mut seal_floor = 0usize;
        if frame.is_some() {
            let due = |c: &&Candidate| c.2.held_seal() && c.2.prover && !c.2.refused;
            let mut due = others.iter().filter(due).map(|c| c.2.data.len());
            let soonest = due.next().unwrap_or(0);
            let due = soonest + due.sum::<usize>();
            let handoffs = others
                .iter()
                .any(|c| c.2.class == Class::Handoff && c.2.prover);
            let floor = if handoffs {
                SEAL_FLOOR_BESIDE_HANDOFFS.max(soonest)
            } else {
                SEAL_FLOOR_PER_PROPOSAL
            };
            seal_floor = due.min(floor).min(max_bytes / 3);
            let room = LIFECYCLE_BYTES_PER_PROPOSAL.min(max_bytes / 12);
            let kept = proof_items.plus(seal_items);
            others = take_lifecycle(&mut copied, others, room, others_cap, kept);
        }
        let mut left = Left([(0, 0, 0); KINDS]);
        let mut waiting = Vec::new();
        // Storage epoch proofs are large (about 0.5–0.75 MB each) and cluster
        // after each epoch's snapshot. Past their share they wait for the
        // room every other message leaves (`beyond`), in their order: until
        // 2026-11-15 they waited for a later frame although this one had
        // room, and an epoch boundary's settlements took 10-25 minutes.
        let seal_budget = SEAL_BYTES_PER_PROPOSAL;
        let seal_len = |candidate: &Candidate| {
            if candidate.2.seal {
                candidate.2.data.len()
            } else {
                0
            }
        };
        let mut seal_bytes = 0usize;
        let mut beyond = Vec::new();
        // The held storage epoch proofs a proposal of a frame leaves, the
        // rank of the copy it read, and why ([`Passed`]).
        let mut passed: Vec<(u64, [u8; 32], Skip)> = Vec::new();
        let mut pass = |candidate: &Candidate, skip: Skip| {
            if frame.is_some() && candidate.2.held_seal() {
                passed.push((candidate.0, candidate.2.hash, skip));
            }
        };
        for (order, candidate) in others.into_iter().enumerate() {
            let len = seal_len(&candidate);
            let (kept, cap) = if candidate.2.held_seal() {
                (proof_items, others_cap)
            } else {
                (
                    proof_items.plus(seal_items),
                    others_cap.saturating_sub(seal_floor),
                )
            };
            if seal_bytes + len > seal_budget {
                beyond.push((order, candidate));
            } else if copied.take_leaving(vec![candidate], cap, kept) {
                seal_bytes += len;
            } else {
                waiting.push((order, candidate));
            }
        }
        let proofs = bundles.len() + groups.len();
        let mut proofs_left = 0usize;
        for picks in bundles
            .into_iter()
            .map(|c| vec![c])
            .chain(groups.into_iter().map(|(_, picks)| picks))
        {
            let best = picks.first().copied();
            let headers: Vec<&CollectedMessage> = picks.iter().map(|c| c.2).collect();
            if !copied.take(picks, max_bytes) {
                proofs_left += 1;
                for m in headers {
                    leave(m, Reason::ProposalBudget);
                }
                if let Some(best) = best {
                    left.note(rank, &best);
                }
            }
        }
        let mut others_left = 0usize;
        for (order, candidate) in waiting {
            let len = seal_len(&candidate);
            if seal_bytes + len > seal_budget {
                beyond.push((order, candidate));
            } else if copied.take(vec![candidate], max_bytes) {
                seal_bytes += len;
            } else {
                others_left += 1;
                left.note(rank, &candidate);
                pass(&candidate, Skip::ProposalFull);
            }
        }
        // Capacity messages go last, behind every storage epoch proof in the
        // seal budget, and only up to their share: until 2026-11-08 five
        // capacity certificates filled the seal budget ahead of members'
        // storage epoch proofs. Within their share: [`capacity_order`].
        let capacity = capacity_order(capacity, frame.unwrap_or(rank));
        let place: HashMap<(u64, u64), usize> = capacity
            .iter()
            .enumerate()
            .map(|(place, c)| ((c.0, c.1), place))
            .collect();
        let (mut capacity_taken, mut capacity_bytes, mut capacity_left) = (0usize, 0usize, 0usize);
        let (in_turn, many): (Vec<_>, Vec<_>) = capacity
            .into_iter()
            .partition(|c| frame.is_none() || !large_bundle(c.2));
        for candidate in in_turn {
            let len = candidate.2.data.len();
            if capacity_taken >= CAPACITY_MESSAGES_PER_PROPOSAL
                || capacity_bytes + len > CAPACITY_BYTES_PER_PROPOSAL
                || seal_bytes + len > seal_budget
                || !copied.take(vec![candidate], max_bytes)
            {
                capacity_left += 1;
                left.note(rank, &candidate);
            } else {
                capacity_taken += 1;
                capacity_bytes += len;
                seal_bytes += len;
            }
        }
        beyond.sort_unstable_by_key(|(order, _)| *order);
        let mut seals_beyond = 0usize;
        for (_, candidate) in beyond {
            let len = candidate.2.data.len();
            if copied.take(vec![candidate], max_bytes) {
                seal_bytes += len;
                seals_beyond += 1;
            } else {
                others_left += 1;
                left.note(rank, &candidate);
                pass(&candidate, Skip::SealBudget);
            }
        }
        large.sort_by_key(|c| c.2.deferred);
        for candidate in large.into_iter().chain(many) {
            let len = candidate.2.data.len();
            let in_capacity = place.contains_key(&(candidate.0, candidate.1));
            let fits = !in_capacity
                || (capacity_taken < CAPACITY_MESSAGES_PER_PROPOSAL
                    && capacity_bytes + len <= CAPACITY_BYTES_PER_PROPOSAL
                    && seal_bytes + len <= seal_budget);
            if fits && copied.take(vec![candidate], max_bytes) {
                if in_capacity {
                    capacity_taken += 1;
                    capacity_bytes += len;
                }
                if in_capacity || candidate.2.seal {
                    seal_bytes += len;
                }
            } else if in_capacity {
                capacity_left += 1;
                left.note(rank, &candidate);
            } else {
                others_left += 1;
                left.note(rank, &candidate);
                pass(&candidate, Skip::ProposalFull);
                leave(candidate.2, Reason::ProposalBudget);
            }
        }
        if proofs_left + others_left + capacity_left > 0 {
            match frame {
                Some(frame) => tracing::info!(
                    rank,
                    frame,
                    shards = proofs,
                    shards_left = proofs_left,
                    others_left,
                    capacity_taken,
                    capacity_left,
                    // By kind: messages, bytes and the oldest's age in ranks.
                    left = %left,
                    seal_bytes,
                    seal_share = seal_budget,
                    seals_beyond,
                    bytes = copied.bytes,
                    max_bytes,
                    max_items,
                    "GLOBAL proposal budget full: messages left for a later frame",
                ),
                None => tracing::debug!(
                    rank,
                    others_left,
                    capacity_left,
                    bytes = copied.bytes,
                    max_bytes,
                    max_items,
                    "proposal budget full: messages left for a later frame",
                ),
            }
        }
        let mut taken = copied.taken;
        if let Some(frame) = frame {
            for (_, _, m) in taken.iter().filter(|(_, _, m)| m.held_seal()) {
                held.carry(m);
            }
            for &(_, _, skip) in &passed {
                held.left(held_carry::Left::Room(skip));
            }
            held.log(frame, rank);
            let ancestors = crate::left_out_headers::headers_of(consumed);
            {
                let included = self.included_frames.lock().map_err(|_| unavailable())?;
                left_out.forget(|key| {
                    ancestors.contains(key) || frame_included(&included, &key.0, key.1)
                });
            }
            left_out.merge(self.replaced_headers(frame, &ancestors));
            let carried = taken.iter().filter(|(_, _, m)| m.seal);
            let (seals, bytes) =
                carried.fold((0, 0), |(n, b), (_, _, m)| (n + 1, b + m.data.len()));
            if let Some(pool) = self
                .last_pool
                .lock()
                .ok()
                .as_mut()
                .and_then(|last| last.as_mut())
            {
                pool.seals = seals;
                pool.seal_bytes = bytes;
                pool.left_out = left_out;
            }
        }
        // Capacity messages last, as a leader validates them, and in the
        // order taken: its validation may stop before the last. A GLOBAL
        // proposal's bundles of many requests go behind them.
        taken.sort_unstable_by_key(|c| {
            let many = frame.is_some() && large_bundle(c.2);
            (many, place.get(&(c.0, c.1)).copied(), c.0, c.1)
        });
        let taken: Vec<(Vec<u8>, bool)> = taken
            .into_iter()
            .map(|(_, _, m)| (m.data.clone(), m.verified))
            .collect();
        drop(finalized);
        drop(buffers);
        if let Some(frame) = frame {
            // A poisoned lock leaves the order as it was; the copy stands. A
            // proof that rode, aged or moved since is not marked.
            if let Ok(mut buffers) = self.buffers.write() {
                for (rank, key, skip) in passed {
                    if let Some(buffer) = buffers.get_mut(&rank) {
                        buffer.mark_passed(&key, frame, skip);
                    }
                }
                // This proposal passed over each waiting proof not held.
                let seal_frame = self.next_seal_frame();
                let finalized = self.finalized.read().unwrap();
                let refused = self.refused.lock().unwrap();
                let found = |hash: &[u8; 32]| seal_found(&buffers, &finalized, &refused, hash);
                self.seal_waiting
                    .lock()
                    .unwrap()
                    .passed(frame, seal_frame, Instant::now(), found);
            }
        }
        Ok(taken)
    }

    /// Record what a GLOBAL proposal of `frame` copies from: the carriable
    /// candidates `shards` by anchor and verification, the proofs it cannot
    /// carry, and the intake since the previous copy
    /// ([`Self::take_proposal_pool`]).
    fn note_proposal_pool(
        &self,
        frame: u64,
        buffers: &HashMap<u64, RankBuffer>,
        finalized: &ConsumedSet,
        consumed: &HashSet<[u8; 32]>,
        shards: &HashMap<&[u8], Vec<Candidate>>,
        applied_skipped: usize,
    ) {
        let parent = frame.saturating_sub(1);
        let mut pool = crate::proposal_pool::ProposalPool {
            shards: shards.len(),
            tips: shards.keys().map(|address| address.to_vec()).collect(),
            applied_skipped,
            ..Default::default()
        };
        for (_, _, m) in shards.values().flatten() {
            let anchor = m.shard.as_ref().map_or(0, |s| s.anchor);
            if anchor == parent {
                pool.anchored_parent += 1;
            } else {
                pool.anchored_earlier += 1;
            }
            if m.verified {
                pool.verified += 1;
            } else {
                pool.unverified += 1;
            }
        }
        let mut seen = HashSet::new();
        for m in buffers.values().flat_map(|b| b.iter().map(|(_, m)| m)) {
            let carried = match &m.shard {
                Some(shard) => anchor_in_lockstep(shard.anchor, frame),
                None => bundle_shard_frames_in_lockstep(&m.data, frame),
            };
            if m.proof
                && !carried
                && !finalized.contains(&m.hash)
                && !consumed.contains(&m.hash)
                && seen.insert(m.hash)
            {
                pool.out_of_window += 1;
                if let Some(shard) = m
                    .shard
                    .as_ref()
                    .filter(|shard| !shards.contains_key(shard.address.as_slice()))
                {
                    pool.late.insert(shard.address.clone());
                }
            }
        }
        pool.verifying = self
            .verifications
            .load(std::sync::atomic::Ordering::Relaxed);
        let gate = self.verify_gate.get();
        pool.gate_in_flight = gate.map_or(0, |gate| gate.in_flight());
        pool.intake = self
            .intake
            .take(Instant::now(), gate.map_or(0, |gate| gate.dropped_total()));
        if let Ok(mut last) = self.last_pool.lock() {
            *last = Some(pool);
        }
    }

    /// Note `frame`, a GLOBAL frame this node saw finalized: no later frame
    /// can carry a held storage epoch proof whose window ends by the next
    /// one ([`evict_later_seals`], [`Self::prune_after_finalization`]).
    pub fn note_finalized_frame(&self, frame: u64) {
        self.finalized_frame
            .fetch_max(frame, std::sync::atomic::Ordering::AcqRel);
        // A proof past its window leaves anyway ([`Self::prune_after_finalization`]).
        let mut applied = self.applied.lock().unwrap();
        applied.prune(frame);
        applied.end_overrun(frame);
        drop(applied);
        // The window line's tally begins at the first frame seen finalized
        // ([`window_seats::WindowSeats::begin`]).
        let next = self.next_seal_frame();
        if next > 0 && self.class_shares() {
            self.window_seats.lock().unwrap().begin(next);
        }
    }

    /// Refuse `message`, a storage epoch proof whose window ended by
    /// `frame`, for good, counting it for its line ([`LateSeals`]). The
    /// line names the member a proof names only for an active prover's
    /// proof that member or this node sent ([`Self::sent_by_member`]), else
    /// its sender alone.
    fn refuse_late_seal(
        &self,
        message: &CollectedMessage,
        sender: Sender<'_>,
        frame: u64,
    ) -> SubmitOutcome {
        let late = LateSeal {
            member: message.member.filter(|_| {
                message.held_seal() && message.prover && self.sent_by_member(message, sender)
            }),
            sender: sender_label(sender),
            window_end: message.window_end.unwrap_or_default(),
            frame,
        };
        self.late_seals
            .lock()
            .unwrap()
            .note(Instant::now(), message.prover, late);
        SubmitOutcome::Filtered(Refusal::WindowEnded)
    }

    /// The next GLOBAL frame to finalize, the first that can still carry a
    /// held storage epoch proof: one whose window ends by it is past its
    /// window. 0 while no frame was seen finalized, as after a restart.
    fn next_seal_frame(&self) -> u64 {
        match self
            .finalized_frame
            .load(std::sync::atomic::Ordering::Acquire)
        {
            0 => 0,
            frame => frame.saturating_add(1),
        }
    }

    /// Age public GLOBAL inputs only after a finalized frame has materialized.
    /// Tentative proposals use private snapshots and cannot advance this window.
    ///
    /// The window counts finalized frames, not views: a message is dropped
    /// once `RETENTION_WINDOW` frames have finalized after the rank it was
    /// filed at. Views that end without a frame age nothing, so what arrived
    /// during a stall, or before an archive's first finalization since it
    /// started, is still offered to the frames after it. Counted in views,
    /// the first frame after the 880,560 halt (2026-10-14) would have dropped
    /// every message it did not carry, each one already reported to its
    /// submitter as accepted.
    ///
    /// A held storage epoch proof whose window ends within
    /// [`carry_lead_frames`] stays past the window while a frame is known
    /// (the shares bound what is held): it leaves when a frame carries it, a
    /// proof vouched due sooner takes its room ([`evict_later_seals`]) or its
    /// window ends. Each pruned rank's such
    /// proofs move, in order, to the oldest pruned rank holding one, so their
    /// turn is kept and at most one rank older than the window remains.
    /// Dropped with their rank after ten frames, proofs a frame of this
    /// archive's had passed over were lost though their senders had been
    /// told they were accepted (2026-11-14).
    pub fn prune_after_finalization(&self, rank: u64) {
        self.intake.note_published(Instant::now());
        let cutoff = {
            let mut ranks = self.finalized_ranks.lock().unwrap();
            if ranks.back().is_some_and(|last| *last >= rank) {
                return;
            }
            ranks.push_back(rank);
            while ranks.len() > RETENTION_WINDOW as usize + 1 {
                ranks.pop_front();
            }
            if ranks.len() <= RETENTION_WINDOW as usize {
                return;
            }
            ranks[0]
        };
        let mut drops = SealDrops::default();
        let frame = self.next_seal_frame();
        // The seats of the held proofs that age out and close, for the
        // window line.
        let shared = self.class_shares();
        let mut dropped = Vec::new();
        let others = {
            let mut buffers = self.buffers.write().unwrap();
            let retains = |message: &CollectedMessage| self.lane_retains(message);
            let others = age_ranks_retaining(
                &mut buffers,
                cutoff,
                frame,
                &mut drops,
                &mut dropped,
                &retains,
            );
            if frame > 0 {
                for (&rank, buffer) in buffers.iter_mut() {
                    buffer.take_closed_seals(frame, rank, &mut drops, &mut dropped);
                }
            }
            others
        };
        if others != Fill::default() {
            tracing::info!(
                rank,
                cutoff,
                aged = %others,
                "messages no frame carried aged out: their senders may send them again",
            );
        }
        self.note_seal_drops(Instant::now(), drops);
        if shared {
            self.note_dropped_seats(&dropped, frame);
            if frame > 0 {
                let ended = self.window_seats.lock().unwrap().ended(frame);
                window_seats::log_ended(&ended, self.applied_counts());
                #[cfg(test)]
                self.windows_ended.lock().unwrap().extend(ended);
            }
        }
    }

    /// Note `event` for `seats` in the window line ([`window_seats`]),
    /// `prover` if their proof came from this node or an active prover.
    fn note_window_seats(&self, event: SeatEvent, prover: bool, seats: &window_seats::Seats) {
        if !seats.is_empty() {
            let frame = self.next_seal_frame();
            self.window_seats
                .lock()
                .unwrap()
                .note(event, prover, seats, frame);
        }
    }

    /// Note the seats of held proofs that left the buffers
    /// ([`window_seats::Dropped`]) as the next frame to finalize was `frame`.
    fn note_dropped_seats(&self, dropped: &[window_seats::Dropped], frame: u64) {
        if dropped.iter().all(|d| d.seats.is_empty()) {
            return;
        }
        let mut tally = self.window_seats.lock().unwrap();
        for d in dropped {
            tally.note(d.event, d.prover, &d.seats, frame);
        }
    }

    /// The seats of the storage epoch proofs among `raw_msgs` (with their
    /// `keys`), a finalized frame's: a held copy's as read when it was
    /// collected, any other's read now.
    fn carried_seats(&self, raw_msgs: &[Vec<u8>], keys: &[[u8; 32]]) -> window_seats::Seats {
        let mut seats = window_seats::Seats::default();
        let mut unheld = Vec::new();
        {
            let buffers = self.buffers.read().unwrap();
            for (data, key) in raw_msgs.iter().zip(keys) {
                if !carries_storage_epoch_proof(data) {
                    continue;
                }
                match buffers.values().find_map(|b| b.held_seats(key)) {
                    Some(held) => seats.extend(held),
                    None => unheld.push(data),
                }
            }
        }
        for data in unheld {
            seats.extend(&storage_kinds_with(data, true).seats);
        }
        seats
    }

    /// Count held storage epoch proofs dropped without riding a frame
    /// ([`SealDrops`]); log them at most once per
    /// [`SEALS_AGED_OUT_LOG_EVERY`], in one line.
    fn note_seal_drops(&self, now: Instant, drops: SealDrops) {
        let mut log = self.seal_drops.lock().unwrap();
        #[cfg(test)]
        {
            log.prover_aged_total += drops.aged.prover.0;
        }
        log.pending.add(drops);
        if log.pending.total() == 0
            || log
                .logged
                .is_some_and(|at| now.saturating_duration_since(at) < SEALS_AGED_OUT_LOG_EVERY)
        {
            return;
        }
        let drops = std::mem::take(&mut log.pending);
        log.logged = Some(now);
        let latest = drops.latest;
        let passed = latest.and_then(|drop| drop.passed);
        macro_rules! seal_drops_line {
            ($level:ident) => {
                tracing::$level!(
                    scope = "network",
                    aged_out = drops.aged.prover.0,
                    aged_out_bytes = drops.aged.prover.1,
                    other_aged_out = drops.aged.other.0,
                    other_aged_out_bytes = drops.aged.other.1,
                    evicted = drops.evicted.prover.0,
                    evicted_bytes = drops.evicted.prover.1,
                    other_evicted = drops.evicted.other.0,
                    other_evicted_bytes = drops.evicted.other.1,
                    yielded = drops.yielded.prover.0,
                    yielded_bytes = drops.yielded.prover.1,
                    other_yielded = drops.yielded.other.0,
                    other_yielded_bytes = drops.yielded.other.1,
                    yield_passes = SEAL_PASSES_TO_YIELD,
                    closed = drops.closed.prover.0,
                    closed_bytes = drops.closed.prover.1,
                    other_closed = drops.closed.other.0,
                    other_closed_bytes = drops.closed.other.1,
                    passed_over = drops.passed_over,
                    passed_closed = drops.passed_closed,
                    latest_drop = latest.map_or("", |drop| drop.why.as_str()),
                    latest_rank = latest.map_or(0, |drop| drop.rank),
                    latest_window_end = latest.and_then(|drop| drop.window_end).unwrap_or(0),
                    latest_passed_by = passed.map_or(0, |passed| passed.proposals),
                    latest_first_passed = passed.map_or(0, |passed| passed.first),
                    latest_last_passed = passed.map_or(0, |passed| passed.last),
                    latest_skip = passed.map_or("", |passed| passed.skip.as_str()),
                    seal_max_bytes = SEAL_BYTES_HELD,
                    retention_frames = RETENTION_WINDOW,
                    "message collector: held storage epoch proofs dropped without riding a frame; counts are since the previous line, active provers' and (other_*) other senders': aged_out had no known window, one ending over an epoch ahead, or one unchecked (relayed by another sender, or its seats owe nothing it claims), and left with their rank after retention_frames finalized frames; evicted made room in a full share for checked proofs whose window ends sooner, and yielded, passed over by the proposals of yield_passes frames of this node, for a proof due with them; their senders send them again while their seats stay unsettled or unsealed; closed reached the end of their window, after which GLOBAL refuses them. passed_over counts active provers' proofs among them that a proposal of this node left for a later frame, passed_closed those of them closed. latest_* describe the last dropped, one passed over first: held at latest_rank, its window ending at latest_window_end (0 unknown), left by the proposals of latest_passed_by frames from latest_first_passed to latest_last_passed, the last for latest_skip (seal_budget: proofs due sooner or passed over before filled the frame's storage proof budget; proposal_full: the proposal's own budget). A warning means an active prover's proof was lost after its sender was told it was accepted: check that this archive leads its turns and that its proposals carry storage epoch proofs"
                )
            };
        }
        // An active prover's proof lost after it was told it was accepted,
        // aged out or closed, whether or not a proposal of this node passed
        // it over, is a warning: its window ended unless another archive's
        // frame carried a copy. Other senders' proofs ride only the room
        // provers leave, and a proof due sooner takes a later one's room by
        // design.
        if drops.aged.prover.0 > 0 || drops.closed.prover.0 > 0 {
            seal_drops_line!(warn);
        } else {
            seal_drops_line!(info);
        }
    }

    /// Held storage epoch proofs from active provers that aged out without
    /// riding a frame, since this collector started.
    #[cfg(test)]
    fn seals_aged_out(&self) -> usize {
        self.seal_drops.lock().unwrap().prover_aged_total
    }

    /// A prover's copy of a held storage epoch proof: one another sender
    /// delivered moves to the provers' share and to the prover's own share
    /// ([`SEAL_BYTES_PER_SENDER`]), when both have room, the provers' share
    /// making room as for a submit ([`evict_later_seals`]) once the
    /// prover's own has it. Else it is refused retryably, as a full rank,
    /// so the prover resends it. Charged to the sender that delivered it
    /// first, a prover could move any number of other senders' proofs
    /// into the provers' share.
    fn promote_seal(
        &self,
        buffers: &mut HashMap<u64, RankBuffer>,
        message: &CollectedMessage,
        sender: Sender<'_>,
    ) -> SubmitOutcome {
        vouch_held(buffers, message);
        let mut seals = Seals::held(buffers);
        let from_sender = SenderSeals::of(buffers, message);
        let Some(rank) = buffers
            .iter()
            .find_map(|(&rank, b)| b.holds_other_seal(&message.hash).then_some(rank))
        else {
            return SubmitOutcome::Duplicate;
        };
        // Its own copy moves within the sender's share, but takes the
        // provers' place for a proof over a frame's seal budget only if free.
        let own_copy = buffers[&rank].held_seal_sender(&message.hash) == Some(message.sender);
        let over_sender = if own_copy {
            from_sender.seat_taken(message).then_some(Share::Sender)
        } else {
            from_sender.over(message)
        };
        // A copy over its sender's share takes no held proof's room.
        let frame = self.next_seal_frame();
        let keep = {
            let finalized = self.finalized.read().unwrap();
            let refused = self.refused.lock().unwrap();
            let found = |hash: &[u8; 32]| seal_found(buffers, &finalized, &refused, hash);
            self.seal_waiting
                .lock()
                .unwrap()
                .keep(message, frame, Instant::now(), found)
        };
        if over_sender.is_none() && !message.refused && seals.over(message, keep).is_some() {
            let mut dropped = Vec::new();
            let evicted = evict_later_seals(buffers, message, seals, frame, keep, &mut dropped);
            if evicted.total() > 0 {
                seals = Seals::held(buffers);
                self.note_seal_drops(Instant::now(), evicted);
                self.note_dropped_seats(&dropped, frame);
            }
        }
        let over = over_sender.or_else(|| seals.over(message, keep));
        if over.is_none() && !message.refused {
            // It stays at its rank, which needs no more room for it.
            yield_refused(buffers, message, None, own_copy);
        }
        let Some(buffer) = buffers.get_mut(&rank) else {
            return SubmitOutcome::Duplicate;
        };
        if let Some(share) = over {
            let state = ShareFullState {
                rank,
                share,
                unreserved: buffer.shares.unreserved,
                handoff: buffer.shares.handoff,
                fill: buffer.shares.kinds,
                capacity: buffer.shares.capacity,
                other_capacity: buffer.shares.other_capacity,
                seals,
                member: None,
                capacity_sender: None,
                sender: Some((sender_label(sender), from_sender.held)),
                unverified: buffer.shares.unverified,
                unverified_why: buffer.shares.unverified_why,
                unverified_sender: None,
            };
            self.note_share_full(Instant::now(), state, || ShareFullDetail {
                seat: seat_label(&message.data),
                refused_held: Self::refused_held(buffers),
            });
            let Some(buffer) = buffers.get_mut(&rank) else {
                return SubmitOutcome::Duplicate;
            };
            if message.sender.is_some() && message.oversize_seal() {
                let reason = from_sender.oversize_refusal(message, share);
                let bytes = message.data.len();
                self.note_oversize_seal(Instant::now(), false, sender, bytes, rank, reason);
            }
            if let Some(seats) = buffer.held_seats(&message.hash) {
                self.note_window_seats(SeatEvent::Refused, true, seats);
            }
            // A prover's copy refused waits as a plain submit's does: its
            // sender resends it, and another sender's copy held here does
            // not end its wait ([`seal_waiting::Found::ends`]).
            if share.waits() && !message.refused {
                self.seal_refused(buffers, message, frame);
            }
            return SubmitOutcome::Filtered(Refusal::ShareFull(share));
        }
        buffer.promote_seal(&message.hash, message.sender, message.vouched);
        // The held copy's seats, read when it was filed.
        if let Some(seats) = buffer.held_seats(&message.hash) {
            self.note_window_seats(SeatEvent::Admitted, true, seats);
        }
        self.settle_seal_waits(buffers, frame);
        SubmitOutcome::Duplicate
    }

    /// A GLOBAL proposal refused `message`, a storage epoch proof, for good
    /// ([`Self::remove_refused`]), and no finalized frame since registered
    /// one of its seats again: a proof of the new registration may reach an
    /// archive behind the frame that recorded it, and is judged anew. Under
    /// the buffers' lock, which a frame's registrations are learned under.
    fn refused_for_good(&self, message: &CollectedMessage) -> bool {
        let judged = self
            .refused
            .lock()
            .unwrap()
            .keys
            .get(&message.hash)
            .copied();
        let Some(judged) = judged else {
            return false;
        };
        let changed = {
            let applied = self.applied.lock().unwrap();
            let mut parts = message.seat_parts.iter().flatten();
            parts.any(|(part, _)| applied.changed_after(part, judged))
        };
        if changed {
            self.refused.lock().unwrap().forget(&message.hash);
        }
        !changed
    }

    /// `message`, a storage epoch proof, was refused for its full share:
    /// it may wait for room ([`seal_waiting::SealWaiting::refused`]). Under
    /// the buffers' lock.
    fn seal_refused(
        &self,
        buffers: &HashMap<u64, RankBuffer>,
        message: &CollectedMessage,
        frame: u64,
    ) {
        let finalized = self.finalized.read().unwrap();
        let refused = self.refused.lock().unwrap();
        let found = |hash: &[u8; 32]| seal_found(buffers, &finalized, &refused, hash);
        self.seal_waiting
            .lock()
            .unwrap()
            .refused(message, frame, Instant::now(), found);
    }

    /// End the waits a hold just ended, so their lines time them; any other
    /// hold or carry ends them on the share's next consult. Under the
    /// buffers' lock.
    fn settle_seal_waits(&self, buffers: &HashMap<u64, RankBuffer>, frame: u64) {
        let finalized = self.finalized.read().unwrap();
        let refused = self.refused.lock().unwrap();
        let found = |hash: &[u8; 32]| seal_found(buffers, &finalized, &refused, hash);
        self.seal_waiting
            .lock()
            .unwrap()
            .settle(frame, Instant::now(), found);
    }

    /// Mark `raw_msgs` as included in a finalized frame: remove them from
    /// the live buffers and record their hashes so they are never
    /// re-collected or re-accepted. Called by the materializer
    /// after a frame commits, with the canonical bytes of every bundle in
    /// the finalized frame. This is the "consume" half of the lifecycle
    /// that [`collect_for_rank`] (now non-destructive) no longer performs.
    pub fn mark_finalized(&self, raw_msgs: &[Vec<u8>]) {
        self.mark_finalized_at(raw_msgs, Instant::now());
    }

    /// How long from `now` until the share that refused a storage epoch
    /// proof for `refusal` can next take it: for the active provers' share,
    /// full or keeping its room for another proof ([`Share::Seals`],
    /// [`Share::SealsKept`]), when a finalized frame next frees room in it
    /// ([`seal_room::SealDrains::room_in`]); room kept for a waiting proof
    /// goes to that proof when it is sent again, so a proof refused for it
    /// fits no sooner either. `None` for any other refusal, or before frames
    /// freed room twice. A submit handler tells the sender, which rests
    /// until then rather than sending again into a share that has not
    /// drained.
    pub fn seal_room_in(&self, refusal: Refusal, now: Instant) -> Option<Duration> {
        match refusal {
            Refusal::ShareFull(Share::Seals | Share::SealsKept) => {
                self.seal_drains.lock().unwrap().room_in(now)
            }
            _ => None,
        }
    }

    /// [`Self::mark_finalized`] at `now`, the time any room it frees in the
    /// active provers' share counts at ([`Self::seal_room_in`]).
    fn mark_finalized_at(&self, raw_msgs: &[Vec<u8>], now: Instant) {
        if raw_msgs.is_empty() {
            return;
        }
        if let Some(lane) = self.proof_lane.get() {
            for raw in raw_msgs {
                lane.note_ended(raw, true);
            }
        }
        self.note_included(raw_msgs);
        let keys: Vec<[u8; 32]> = raw_msgs.iter().map(|m| message_key(m)).collect();
        if self.class_shares() {
            let carried = self.carried_seats(raw_msgs, &keys);
            self.note_window_seats(SeatEvent::Carried, false, &carried);
        }
        let hashes: HashSet<[u8; 32]> = keys.into_iter().collect();
        let frames: Vec<(Vec<u8>, u64)> = raw_msgs
            .iter()
            .flat_map(|m| extract_shard_frame_keys(m))
            .collect();
        let carried_shields: Vec<([u8; 32], Vec<ShieldClaim>)> = raw_msgs
            .iter()
            .map(|m| {
                (
                    message_key(m),
                    quil_execution::ExecutionEngineManager::shield_claims(m),
                )
            })
            .filter(|(_, claims)| !claims.is_empty())
            .collect();

        let seal_freed = {
            let mut buffers = self.buffers.write().unwrap();
            let provers = |buffers: &HashMap<u64, RankBuffer>| {
                let held = Seals::held(buffers);
                held.prover.1 - held.refused[0].1
            };
            let seals_before = provers(&buffers);
            let mut included = self.included_frames.lock().unwrap();
            for (address, frame) in frames {
                let kept = included.entry(address).or_default();
                kept.insert(frame);
                while kept.len() > INCLUDED_FRAMES_KEPT {
                    kept.pop_first();
                }
            }
            // Held copies of the carried shard frames leave too, however
            // they are encoded or bundled.
            for buf in buffers.values_mut() {
                buf.retain(|m| !hashes.contains(&m.hash) && !carries_included_frame(&included, m));
            }
            buffers.retain(|_, b| !b.is_empty());
            // The shields it carried keep their coins until the global commit
            // decides them ([`ShieldClaims`]).
            let mut shields = self.shield_claims.lock().unwrap();
            for (key, claims) in &carried_shields {
                shields.carry(*key, claims, now);
            }
            shields.prune(now, |key| buffers.values().any(|b| b.contains(key)));
            seals_before.saturating_sub(provers(&buffers))
        };
        if self.class_shares() {
            self.seal_drains.lock().unwrap().note(now, seal_freed);
        }
        {
            let mut fin = self.finalized.write().unwrap();
            for h in hashes {
                fin.insert(h);
            }
        }
        let shards: HashSet<Vec<u8>> = raw_msgs
            .iter()
            .flat_map(|m| extract_shard_frame_keys(m))
            .map(|(address, _)| address)
            .collect();
        if !shards.is_empty() {
            let finalization = self
                .finalizations
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
                + 1;
            let mut included = self.included.lock().unwrap();
            for address in shards {
                included.insert(address, finalization);
            }
        }
    }

    /// Log what the bounded refusal and drop lines still count, each at most
    /// once per its own interval, and end each stretch of refusals none
    /// joined for a whole interval: shields refused ([`ShieldClaims`]),
    /// storage epoch proofs refused past their window ([`LateSeals`]),
    /// dropped ([`SealDropLog`]) or over a frame's seal budget
    /// ([`OversizeSealLog`]), submits refused for a full rank
    /// ([`RankFullLog`]), a class share ([`ShareFullLog`]) or a sender's
    /// share ([`SenderFullLog`]), carried records evicted
    /// ([`CarriedEvictLog`]), messages displaced ([`DisplacedLog`]), shard
    /// frames rejected ([`RejectLog`]) and the unions' counts
    /// ([`cert_union`]). Nothing else would once refusals
    /// stop: a shard engine's cleanup timer calls this for its collector,
    /// and the master's counts-left timer, at its own clock
    /// ([`Self::report_counts_left_at`]), for the GLOBAL one, so a GLOBAL
    /// stall, with no finalization, still logs the last count.
    pub fn report_counts_left(&self) {
        self.report_counts_left_at(Instant::now());
    }

    /// [`Self::report_counts_left`] at `now`. Returns the late proofs'
    /// counts logged, as [`LateSeals::report`] does. Each log's lock is taken
    /// alone, but for the share-full one, taken after the buffers' as on
    /// submit: call it with no lock of the collector held.
    pub fn report_counts_left_at(&self, now: Instant) -> Option<(u64, u64)> {
        self.shield_claims.lock().unwrap().report(now);
        self.note_seal_drops(now, SealDrops::default());
        self.oversize_seals.lock().unwrap().report(now);
        self.carried_evicted.lock().unwrap().report(now);
        self.displaced.lock().unwrap().report(now);
        self.report_rank_full_left(now);
        self.report_sender_full_left(now);
        self.report_share_full_left(now);
        self.report_rejects_left(now);
        self.union.report(now);
        self.late_seals.lock().unwrap().report(now)
    }

    /// Consume `raw_msgs`, bundles a finalized frame carried that its
    /// execution skipped: like [`mark_finalized`]'s they leave the live
    /// buffers and are never held again, but the shard frames they claim do
    /// not count as carried. A skipped header credited nothing, and anyone
    /// leading GLOBAL can pack one claiming any number.
    pub fn mark_skipped(&self, raw_msgs: &[Vec<u8>]) {
        if raw_msgs.is_empty() {
            return;
        }
        self.remove(raw_msgs);
        let mut finalized = self.finalized.write().unwrap();
        for raw in raw_msgs {
            finalized.insert_skipped(message_key(raw));
        }
    }

    /// Collect `raw_msgs`, bundles a finalized frame carried that its
    /// execution refused only at that frame's GLOBAL anchor, behind every
    /// message not so refused ([`Self::collect_for_rank`]). They stay, as a
    /// later anchor may take them, but anyone can make such a bundle: kept in
    /// arrival order, each one rode every later frame ahead of the bundles
    /// that arrived after it, until it aged out. The mark is held on the
    /// message ([`CollectedMessage::deferred`]), carried forward with it and
    /// gone with it, so no number of marked messages evicts one: a set of
    /// 8192 marks, fewer than the retention window keeps, put the oldest kept
    /// bundles ahead again once it overflowed.
    pub fn mark_deferred(&self, raw_msgs: &[Vec<u8>]) {
        if raw_msgs.is_empty() {
            return;
        }
        let keys: HashSet<[u8; 32]> = raw_msgs.iter().map(|raw| message_key(raw)).collect();
        let mut buffers = self.buffers.write().unwrap();
        for buf in buffers.values_mut() {
            buf.mark_deferred(&keys);
        }
    }

    /// Mark the held message `raw` as collected at `at` while this node's
    /// shards were halted, for [`Self::drop_halted`]. `at` is this node's own
    /// monotonic clock, never a time the message names. Nothing stores the
    /// mempool, so a restart loses the message and its mark, as it loses any
    /// other pending message.
    pub(crate) fn mark_halted(&self, raw: &[u8], at: Instant) {
        let key = message_key(raw);
        for buf in self.buffers.write().unwrap().values_mut() {
            buf.mark_halted(&key, at);
        }
    }

    /// Remove the messages collected while halted ([`Self::mark_halted`])
    /// that are `max_age` old at `now` or older, and return each with its
    /// age, the oldest first. Like [`Self::remove`]'s they are not
    /// blacklisted.
    pub(crate) fn drop_halted(&self, now: Instant, max_age: Duration) -> Vec<(Vec<u8>, Duration)> {
        let mut dropped: Vec<(Vec<u8>, Duration)> = Vec::new();
        {
            let buffers = self.buffers.read().unwrap();
            let mut seen = HashSet::new();
            for (_, message) in buffers.values().flat_map(RankBuffer::iter) {
                let Some(at) = message.halted_at else {
                    continue;
                };
                let age = now.saturating_duration_since(at);
                if age >= max_age && seen.insert(message.hash) {
                    dropped.push((message.data.clone(), age));
                }
            }
        }
        dropped.sort_by_key(|(_, age)| std::cmp::Reverse(*age));
        let raw: Vec<Vec<u8>> = dropped.iter().map(|(raw, _)| raw.clone()).collect();
        self.remove(&raw);
        dropped
    }

    /// Move every mark of [`Self::mark_halted`] `by` into the past.
    #[cfg(test)]
    pub(crate) fn backdate_halted(&self, by: Duration) {
        for buf in self.buffers.write().unwrap().values_mut() {
            for message in buf.messages.values_mut() {
                message.halted_at = message.halted_at.and_then(|at| at.checked_sub(by));
            }
        }
    }

    /// Those of `raw_msgs` [`Self::mark_deferred`] marked, for a private copy
    /// of this collector to mark alike.
    fn deferred_among(&self, raw_msgs: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let buffers = self.buffers.read().unwrap();
        raw_msgs
            .iter()
            .filter(|raw| {
                let key = message_key(raw);
                buffers.values().any(|buf| buf.deferred(&key))
            })
            .cloned()
            .collect()
    }

    /// A private collector holding what a proposal at `rank` copies from this
    /// one ([`Self::snapshot_for_execution`]), all at `rank` in collection
    /// order, with the marks of [`Self::mark_deferred`]: copied in
    /// collection order alone, a kept bundle of an older rank would be
    /// collected ahead of the fresh ones again.
    pub(crate) fn copy_for_proposal(
        &self,
        rank: u64,
        max_bytes: usize,
        max_items: usize,
    ) -> quil_types::error::Result<Self> {
        let copy = Self::new();
        let copied = self.snapshot_for_execution(rank, max_bytes, max_items)?;
        for bytes in copied.iter().cloned() {
            copy.add_message(rank, bytes);
        }
        copy.mark_deferred(&self.deferred_among(&copied));
        Ok(copy)
    }

    /// Consume the bundles of `dropped`, whose proofs failed to verify on
    /// this node, as [`Self::mark_skipped`] does; each comes with the
    /// statements of its own shields whose proof failed. A bundle that was
    /// the first holder of a coin ([`ShieldClaims`]) under such a statement
    /// marks it: it takes no coin for [`CARRIED_SHIELD_HOLD`], so a fresh
    /// copy of a replayed statement cannot take the coin again, and the coin
    /// is free. A later holder, or a statement another bundle's shield
    /// failed, marks nothing. Any other coin a dropped bundle held stays held
    /// by the other held messages carrying its statement, and is free once
    /// none is left. Marked before they leave the buffers, so a copy arriving
    /// meanwhile finds its statement marked.
    pub fn mark_proofs_rejected(&self, dropped: &[(Vec<u8>, Vec<[u8; 32]>)]) {
        if dropped.is_empty() {
            return;
        }
        let failed: HashMap<[u8; 32], &[[u8; 32]]> = dropped
            .iter()
            .map(|(raw, failed)| (message_key(raw), failed.as_slice()))
            .collect();
        let keys: HashSet<[u8; 32]> = failed.keys().copied().collect();
        {
            let now = Instant::now();
            let own = |holders: &ClaimHolders| {
                failed
                    .get(&holders.first)
                    .is_some_and(|failed| failed.contains(&holders.statement))
            };
            let mut shields = self.shield_claims.lock().unwrap();
            let refuted: HashSet<[u8; 32]> = shields
                .held
                .values()
                .filter(|&holders| own(holders))
                .map(|holders| holders.statement)
                .collect();
            for statement in refuted {
                shields.refute(statement, now);
            }
            shields.held.retain(|_, holders| !own(holders));
            shields.forget(&keys);
        }
        #[cfg(test)]
        run_drop_gap_hook();
        let raw_msgs: Vec<Vec<u8>> = dropped.iter().map(|(raw, _)| raw.clone()).collect();
        self.mark_skipped(&raw_msgs);
    }

    /// Remove `raw_msgs` from the live buffers WITHOUT recording them as
    /// finalized. Used by the leader's collect path to drop messages that
    /// fail protocol validation, mirroring Go's `collector.Remove(record)`
    /// after a failed `lockCollectorMessage`/`ValidateMessage`
    /// (`consensus_liveness_provider.go:86-97`). Unlike [`mark_finalized`],
    /// a removed message is NOT blacklisted: validity is frame- and
    /// state-dependent (a join may reference a not-yet-seen frame), so a
    /// message invalid now can be valid later and is re-accepted if
    /// re-received. This stops invalid messages from being re-collected
    /// and re-proposed every rank until they age out of the retention
    /// window — they leave the mempool the moment we know they're invalid.
    pub fn remove(&self, raw_msgs: &[Vec<u8>]) {
        self.remove_counted(raw_msgs);
    }

    /// [`Self::remove`], returning how many messages left.
    pub(crate) fn remove_counted(&self, raw_msgs: &[Vec<u8>]) -> usize {
        if raw_msgs.is_empty() {
            return 0;
        }
        if let Some(lane) = self.proof_lane.get() {
            for raw in raw_msgs {
                lane.note_ended(raw, false);
            }
        }
        let hashes: HashSet<[u8; 32]> = raw_msgs.iter().map(|m| message_key(m)).collect();
        let mut buffers = self.buffers.write().unwrap();
        let count = |buffers: &HashMap<u64, RankBuffer>| {
            buffers.values().map(RankBuffer::len).sum::<usize>()
        };
        let before = count(&buffers);
        for buf in buffers.values_mut() {
            buf.retain(|m| !hashes.contains(&m.hash));
        }
        buffers.retain(|_, b| !b.is_empty());
        let left = before - count(&buffers);
        // The coins they held stay held by the other messages carrying the
        // same shields ([`ShieldClaims`]).
        self.shield_claims.lock().unwrap().forget(&hashes);
        left
    }

    /// Learn the storage seat parts a finalized frame's execution applied
    /// (`MaterializeResult::seat_parts`), in order, and drop every held
    /// storage epoch proof carrying one: GLOBAL refuses it whole on every
    /// branch, and held it would take a proposal's seal share and its
    /// sender's held share again (2026-11-19: about 7 such proofs a
    /// proposal). Each part is remembered until its window ends, so
    /// submits of one are refused ([`Refusal::AppliedSeatPart`]); a
    /// registration that restarts a seat's epoch forgets its seal and
    /// settlement. Returns how many messages left.
    pub fn mark_applied(&self, parts: &[SeatPartChange]) -> usize {
        self.learn_applied(parts)
    }

    /// Learn what a GLOBAL frame this node published did: its consumed
    /// bundles leave ([`Self::mark_finalized`]), its skipped ones are
    /// noted ([`Self::mark_skipped`]), its applied seat parts are learned
    /// ([`Self::mark_applied`]) and, once it is the last frame
    /// materialized, it is the finalized frame
    /// ([`Self::note_finalized_frame`]) and, in the consensus epoch of
    /// `rank_epoch`, ages the mempool ([`Self::prune_after_finalization`]).
    /// The archive's three ways to publish a frame all call this.
    pub fn learn_published(&self, published: Published<'_>, rank_epoch: u64) {
        if !published.consumed.is_empty() {
            self.mark_finalized(published.consumed);
        }
        self.mark_skipped(published.skipped);
        self.mark_applied(published.seat_parts);
        if let Some((number, rank)) = published.frame {
            self.note_finalized_frame(number);
            if quil_types::consensus::global_committee_epoch(number) == rank_epoch {
                self.prune_after_finalization(rank);
            }
        }
    }

    /// Learn the seat parts committed state shows applied
    /// (`ExecutionEngineManager::applied_seat_parts` of proofs a leader's
    /// validation refused), as [`Self::mark_applied`] does: how a collector
    /// that restarted, and never saw those frames, learns them. Only parts
    /// a frame at or below both `base` and the finalized frame applied:
    /// the state a branch leader reads holds the frames it executed above
    /// `base`, its executed base, and one of those may be abandoned though
    /// a frame of its number finalized while it validated (`u64::MAX` for
    /// a leader over the mempool, whose state holds none). A part a later
    /// registration restarted stays forgotten. Returns how many messages
    /// left.
    pub fn learn_committed(&self, parts: &[SeatPartChange], base: u64) -> usize {
        let parts: Vec<SeatPartChange> = parts
            .iter()
            .filter(|part| self.is_committed(part, base))
            .cloned()
            .collect();
        self.learn_applied(&parts)
    }

    /// Whether [`Self::learn_committed`] over `base` learns `part`: a frame
    /// at or below both `base` and the finalized frame applied it.
    pub fn is_committed(&self, part: &SeatPartChange, base: u64) -> bool {
        let finalized = self
            .finalized_frame
            .load(std::sync::atomic::Ordering::Acquire);
        finalized > 0 && part.frame <= finalized.min(base)
    }

    /// [`Self::mark_applied`]: the buffers' lock, then `applied`, as the
    /// submit check takes them.
    fn learn_applied(&self, parts: &[SeatPartChange]) -> usize {
        if parts.is_empty() {
            return 0;
        }
        let finalized = self
            .finalized_frame
            .load(std::sync::atomic::Ordering::Acquire);
        let dropped: HashSet<[u8; 32]> = {
            let mut buffers = self.buffers.write().unwrap();
            let mut applied = self.applied.lock().unwrap();
            let standing = applied.learn(parts, finalized);
            drop(applied);
            // A proof refused for good before one of these registered its
            // seat again counts as any other from now on.
            if parts.iter().any(|p| p.kind == SeatPartKind::Registered) {
                for buffer in buffers.values_mut() {
                    buffer.unrefuse(|message| self.refused_for_good(message));
                }
            }
            let applied = self.applied.lock().unwrap();
            if standing.is_empty() {
                return 0;
            }
            // A part not remembered for the bound is still applied.
            let dropped: HashSet<[u8; 32]> = buffers
                .values()
                .flat_map(|buffer| buffer.messages.values())
                .filter(|m| {
                    m.applied_by(|part| standing.contains(part) || applied.is_applied(part))
                })
                .map(|m| m.hash)
                .collect();
            drop(applied);
            for buffer in buffers.values_mut() {
                buffer.retain(|m| !dropped.contains(&m.hash));
            }
            buffers.retain(|_, b| !b.is_empty());
            dropped
        };
        self.shield_claims.lock().unwrap().forget(&dropped);
        dropped.len()
    }

    /// The seat parts remembered applied or restarted, and those not
    /// remembered for the bound, for the window line.
    fn applied_counts(&self) -> (usize, u64) {
        let applied = self.applied.lock().unwrap();
        (applied.parts.len(), applied.unremembered)
    }

    /// Remember at most `max` seat parts ([`APPLIED_PARTS_MAX`]).
    #[cfg(test)]
    fn set_applied_max(&self, max: usize) {
        self.applied.lock().unwrap().max = max;
    }

    /// Passes over the applied parts for those whose window ended.
    #[cfg(test)]
    fn applied_prunes(&self) -> u64 {
        self.applied.lock().unwrap().prunes
    }

    /// [`Self::remove_counted`] for messages a GLOBAL proposal refused for
    /// good, judging them over the frames up to `judged`, all final: no
    /// later frame accepts one (`storage_epoch_proof::refusal_lasts_from`).
    /// Remembers their keys first, so a copy held again (a resend or a
    /// replay) takes only room no other proof needs
    /// ([`CollectedMessage::refused`]). A message refused for a reason a
    /// later frame may mend is only removed: held again, it counts as any
    /// other. Returns how many messages left.
    pub fn remove_refused(&self, raw_msgs: &[Vec<u8>], judged: u64) -> usize {
        {
            let mut refused = self.refused.lock().unwrap();
            for raw in raw_msgs {
                refused.note(message_key(raw), judged);
            }
        }
        self.remove_counted(raw_msgs)
    }

    /// The held storage epoch proofs in `buffers` a GLOBAL proposal refused
    /// for good ([`CollectedMessage::refused`]), as (messages, bytes).
    fn refused_held(buffers: &HashMap<u64, RankBuffer>) -> (usize, usize) {
        buffers.values().fold((0, 0), |(n, bytes), buffer| {
            let held = buffer.shares.refused.seals;
            (n + held.total(), bytes + held.prover.1 + held.other.1)
        })
    }

    /// Take back `data`, a message a finalized frame consumed that has to run
    /// again (`crate::relay_reoffer`), as the newest message. A refusal, such
    /// as a full rank, leaves it consumed for the caller to try again.
    pub(crate) fn readmit(&self, data: Vec<u8>) -> SubmitOutcome {
        let hash = message_key(&data);
        let (taken, skipped) = {
            let mut finalized = self.finalized.write().unwrap();
            let consumed = (
                finalized.taken.contains(&hash),
                finalized.skipped.contains(&hash),
            );
            finalized.taken.remove(&hash);
            finalized.skipped.remove(&hash);
            consumed
        };
        let rank = self.newest_rank.load(std::sync::atomic::Ordering::Acquire);
        let outcome = self.add_message_outcome(rank, data);
        if matches!(outcome, SubmitOutcome::Filtered(_)) {
            let mut finalized = self.finalized.write().unwrap();
            if taken {
                finalized.insert(hash);
            }
            if skipped {
                finalized.insert_skipped(hash);
            }
        }
        outcome
    }

    /// Hold `raw_msgs` at `rank`, for a retention window starting there, in
    /// the order given and ahead of what arrived at `rank` itself. A proposal
    /// that holds collected messages back (an application shard's
    /// proof-verification budget) carries them forward, so waiting behind
    /// other work never ages them out, including one its own collection has
    /// just aged out; a message nobody holds back ages out as before.
    /// Messages already consumed by a finalized frame are not held again, and
    /// none displaces what arrived at `rank`. A carried message keeps its
    /// record; one a connected peer relayed counts toward that relay's
    /// carried share at `rank` ([`CARRIED_MESSAGES_PER_RELAY`]) and the
    /// rank's carried total ([`CARRIED_MESSAGES_PER_RANK`]), not the share
    /// its relay's arrivals there take, and those past either leave, the
    /// unverified first ([`RankBuffer::evict_carried_over`]).
    pub fn carry_forward(&self, rank: u64, raw_msgs: &[Vec<u8>]) {
        self.carry_forward_proven(rank, raw_msgs, &[]);
    }

    /// Keep `raw_msgs`, which the proposal at `rank` had no room for, for a
    /// later one: each held at an older rank, or just aged out by this rank's
    /// collection, moves with its record to the rank before `rank`, ahead of
    /// what is there. Unlike [`Self::carry_forward`] it holds no relay to a
    /// carried share, only the rank to its caps, so a full rank's messages
    /// all wait their turn, and `rank` keeps its room for arrivals. Whether
    /// each is still held: one the rank before has no room for stays where it
    /// is, if it did not age out.
    pub(crate) fn keep_deferred(&self, rank: u64, raw_msgs: &[Vec<u8>]) -> Vec<bool> {
        self.note_rank(rank);
        let keys: Vec<[u8; 32]> = raw_msgs.iter().map(|raw| message_key(raw)).collect();
        let consumed: Vec<bool> = {
            let finalized = self.finalized.read().unwrap();
            keys.iter().map(|key| finalized.contains(key)).collect()
        };
        let into = rank.saturating_sub(1);
        let mut buffers = self.buffers.write().unwrap();
        let mut aged = self.aged.lock().unwrap();
        let there = buffers.remove(&into).unwrap_or_else(RankBuffer::new);
        let mut target = RankBuffer::new();
        for (key, consumed) in keys.iter().zip(consumed) {
            let stays = consumed
                || there.contains(key)
                || target.contains(key)
                || buffers
                    .iter()
                    .any(|(r, buf)| *r > into && buf.contains(key));
            let len = buffers
                .values()
                .find_map(|buf| buf.held_len(key))
                .or_else(|| aged.get(key).map(|m| m.data.len()));
            let Some(len) = len.filter(|_| !stays) else {
                continue;
            };
            if target.len() + there.len() >= MAX_MESSAGES_PER_RANK
                || target.bytes + there.bytes + len > MAX_BYTES_PER_RANK
            {
                continue;
            }
            let copies = buffers.values_mut().filter_map(|buf| buf.take(key));
            let moved = copies.chain(aged.remove(key)).reduce(|mut held, copy| {
                held.deferred |= copy.deferred;
                held.halted_at = earliest(held.halted_at, copy.halted_at);
                held
            });
            if let Some(message) = moved {
                target.add(message);
            }
        }
        for message in there.into_messages() {
            target.add(message);
        }
        buffers.insert(into, target);
        buffers.retain(|_, buf| !buf.is_empty());
        keys.iter()
            .map(|key| buffers.values().any(|buf| buf.contains(key)))
            .collect()
    }

    /// [`Self::carry_forward`] of messages whose proofs `proofs` gives in the
    /// same order: the digest of each operation when a worker accepted every
    /// one's proof here, else none. A message keeps what an earlier carry
    /// gave it.
    pub(crate) fn carry_forward_proven(
        &self,
        rank: u64,
        raw_msgs: &[Vec<u8>],
        proofs: &[Vec<[u8; 32]>],
    ) {
        self.note_rank(rank);
        if raw_msgs.is_empty() {
            return;
        }
        let carried: Vec<_> = {
            let finalized = self.finalized.read().unwrap();
            let mut seen = HashSet::new();
            let proofs = proofs.iter().map(Vec::as_slice);
            raw_msgs
                .iter()
                .zip(proofs.chain(std::iter::repeat(&[][..])))
                .map(|(data, proofs)| (message_key(data), data, proofs))
                .filter(|(hash, _, _)| !finalized.contains(hash) && seen.insert(*hash))
                .collect()
        };
        let mut buffers = self.buffers.write().unwrap();
        let mut aged = self.aged.lock().unwrap();
        let mut arrived = buffers.remove(&rank).unwrap_or_else(RankBuffer::new);
        let mut target = RankBuffer::new();
        for (hash, data, proofs) in carried {
            let already = arrived.contains(&hash);
            // The held copy is what moves, so its length is what is checked.
            let held_len = buffers
                .values()
                .find_map(|buf| buf.held_len(&hash))
                .or_else(|| aged.get(&hash).map(|m| m.data.len()));
            let (count, bytes) = if already {
                (0, 0)
            } else {
                (1, held_len.unwrap_or(data.len()))
            };
            if target.len() + arrived.len() + count > MAX_MESSAGES_PER_RANK
                || target.bytes + arrived.bytes + bytes > MAX_BYTES_PER_RANK
            {
                continue;
            }
            // The held record itself moves, so the message keeps its sender's
            // share, its marks ([`Self::mark_deferred`],
            // [`Self::mark_halted`], also those of one the last collection
            // aged out) and its checks. Only a message this
            // collector never held, or no longer holds, is made from its
            // bytes, and charged to nobody.
            let aged_copy = aged.remove(&hash);
            let deferred = arrived.deferred(&hash)
                || buffers.values().any(|buf| buf.deferred(&hash))
                || aged_copy.as_ref().is_some_and(|m| m.deferred);
            let halted_at = buffers
                .values()
                .filter_map(|buf| buf.halted_at(&hash))
                .chain(arrived.halted_at(&hash))
                .chain(aged_copy.as_ref().and_then(|m| m.halted_at))
                .min();
            let mut held = arrived.take(&hash);
            for buf in buffers.values_mut() {
                if let Some(copy) = buf.take(&hash) {
                    held.get_or_insert(copy);
                }
            }
            let mut m = held
                .or(aged_copy)
                .unwrap_or_else(|| CollectedMessage::new(data.clone()));
            m.deferred = deferred;
            m.halted_at = halted_at;
            m.carried = m.rank_sender.is_some();
            if !proofs.is_empty() {
                m.proofs = proofs.to_vec();
            }
            target.add(m);
        }
        for m in arrived.into_messages() {
            target.add(m);
        }
        let evicted = target.evict_carried_over();
        buffers.insert(rank, target);
        buffers.retain(|_, b| !b.is_empty());
        drop(aged);
        drop(buffers);
        self.note_carried_evicted(Instant::now(), rank, evicted);
    }

    /// Number of pending messages for a given rank.
    pub fn pending_count(&self, rank: u64) -> usize {
        self.buffers
            .read()
            .unwrap()
            .get(&rank)
            .map(|b| b.len())
            .unwrap_or(0)
    }

    /// Total messages across all ranks.
    pub fn total_pending(&self) -> usize {
        self.buffers.read().unwrap().values().map(|b| b.len()).sum()
    }

    /// Messages held across all ranks and their bytes, for the memory
    /// snapshot.
    pub fn pending_totals(&self) -> (usize, usize) {
        self.buffers
            .read()
            .unwrap()
            .values()
            .fold((0, 0), |(messages, bytes), b| {
                (messages + b.len(), bytes + b.bytes)
            })
    }

    /// Refuse every message from now on: this node proposes no GLOBAL frames,
    /// so nothing would ever collect, finalize or prune what it held. Held
    /// instead, a regular node's collector told each submitter "accepted" for
    /// a message no frame would carry, stayed on the one rank its process
    /// started at, and at its cap refused everything until a restart
    /// (2026-11-02: 64 MiB on two regular nodes, one of them 22 h in that
    /// state).
    pub fn set_no_proposer(&self) {
        self.no_proposer
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Keep class shares in every rank: room only shard frame headers and
    /// storage epoch proofs may use, and caps on persistent-sector capacity
    /// messages ([`RankBuffer::over_share`]). For the GLOBAL collector, the
    /// only one those messages reach; a shard's mempool keeps its whole rank
    /// for what it collects, within each sender's share
    /// ([`SENDER_MESSAGES_PER_RANK`]).
    pub fn set_class_shares(&self) {
        self.class_shares
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Whether ranks keep class shares ([`Self::set_class_shares`]).
    pub fn class_shares(&self) -> bool {
        self.class_shares.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Set prover-only mode. When enabled, non-prover messages are
    /// rejected. Used during degraded coverage.
    pub fn set_prover_only_mode(&self, enabled: bool) {
        self.prover_only_mode
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn is_prover_only_mode(&self) -> bool {
        self.prover_only_mode
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Extract `(shard_address, frame_number)` keys from every shard
/// `FrameHeader` request carried by a canonical `MessageBundle`. Used by
/// [`MessageCollector::add_message`] to dedup shard-frame proofs at
/// ingest. Returns empty if `data` isn't a decodable bundle or carries
/// no shard frames (the common case for prover-admin ops) — those skip
/// the dedup entirely. Mirrors Go's `req.GetShard()` extraction in
/// `addGlobalMessage`.
/// True if `data` (a canonical `MessageBundle`) carries at least one
/// shard `FrameHeader` request. The leader uses this to skip protocol
/// re-validation of shard-frame bundles at collect time: they are
/// deduplicated at ingest and fully validated by the materializer, and
/// re-verifying their (unbatchable, per-challenge class-group) VDF
/// multiproofs here — now that the per-frame cap is gone and a frame can
/// carry thousands — would load the latency-sensitive prove path. Only
/// non-shard-frame messages (joins, leaves, confirms, kicks) are
/// validated + dropped on the leader.
pub fn bundle_has_shard_frame(data: &[u8]) -> bool {
    !extract_shard_frame_keys(data).is_empty()
}

/// True iff every shard `FrameHeader` carried by `data` may ride global frame
/// `frame_number` ([`anchor_in_lockstep`]). Returns `true` for bundles that
/// aren't decodable / carry no shard frames (this gate only governs shard
/// proofs).
///
/// The global leader calls this to include ONLY in-lockstep shard proofs.
/// GLOBAL validation and execution refuse an out-of-lockstep shard op by the
/// same predicate and skip it, so a packed one earns nothing and takes a place
/// in the frame. Dropping it here keeps producer and verifier symmetric: the
/// shard must re-attest fresh (anchored to the new tip) to be included.
pub fn bundle_shard_frames_in_lockstep(data: &[u8], frame_number: u64) -> bool {
    use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
    use quil_execution::message_envelope::CanonicalMessageBundle;

    let bundle = match CanonicalMessageBundle::from_canonical_bytes(data) {
        Ok(b) => b,
        Err(_) => return true,
    };
    for req in bundle.requests.into_iter().flatten() {
        if req.inner_type_prefix == TYPE_FRAME_HEADER {
            if let Ok(fh) = FrameHeader::from_canonical_bytes(&req.inner_bytes) {
                if !anchor_in_lockstep(fh.global_frame_number, frame_number) {
                    return false;
                }
            }
        }
    }
    true
}

/// Whether every shard frame header in `data` that GLOBAL frame
/// `frame_number` cannot carry ([`bundle_shard_frames_in_lockstep`]) is
/// anchored ahead of its window, at least one: a later frame may carry
/// them. One behind the window, or naming no anchor, rides no later frame.
/// Nor is one anchored past the window's newest anchor plus
/// `RETENTION_WINDOW` held: that bound approximates how long its rank stays
/// (`age_ranks`, `RETENTION_WINDOW` finalizations), and a message can
/// outlive it by a frame or more (filed at the consensus rank, longer under
/// rank timeouts), so a header just past it may be refused that a later
/// frame could have carried. An honest anchor names a GLOBAL frame that
/// exists (`latest - K`), never this far ahead, so none is lost. Held (until
/// 2026-11-20), any anchor up to `u64::MAX` stayed in the mempool, never
/// carried and never refused. An archive's collector holds by this bound
/// too (`execution_deferral::held_unverified`).
pub fn bundle_shard_frames_ahead(data: &[u8], frame_number: u64) -> bool {
    use quil_execution::global_intrinsic::frame_header::{
        anchor_window, FrameHeader, TYPE_FRAME_HEADER,
    };
    use quil_execution::message_envelope::CanonicalMessageBundle;

    let Ok(bundle) = CanonicalMessageBundle::from_canonical_bytes(data) else {
        return false;
    };
    let (_, newest) = anchor_window(frame_number);
    let last = newest.saturating_add(RETENTION_WINDOW);
    let mut ahead = false;
    for req in bundle.requests.into_iter().flatten() {
        if req.inner_type_prefix != TYPE_FRAME_HEADER {
            continue;
        }
        let Ok(fh) = FrameHeader::from_canonical_bytes(&req.inner_bytes) else {
            continue;
        };
        if anchor_in_lockstep(fh.global_frame_number, frame_number) {
            continue;
        }
        if fh.global_frame_number <= newest || fh.global_frame_number > last {
            return false;
        }
        ahead = true;
    }
    ahead
}

/// A shard frame anchored to GLOBAL frame `anchor` may ride GLOBAL frame
/// `frame_number`. WINDOWED LOCKSTEP (the predicate GLOBAL validation and
/// execution use, `anchor_in_window`, so a packed header is never refused): a
/// storage shard proof is includable iff its anchor is 0 (genesis/legacy) OR
/// within `[expected - W, expected]`. Multi-member shards
/// anchor to `latest − K`, so a strict `== expected` is unsatisfiable; the
/// window absorbs K + transit.
///
/// From the required-anchor epoch
/// ([`quil_types::consensus::MAINNET_REQUIRED_ANCHOR_EPOCH`]) GLOBAL refuses
/// a shard frame without an anchor, so none rides a frame from then on.
pub fn anchor_in_lockstep(anchor: u64, frame_number: u64) -> bool {
    if anchor == 0 {
        return !quil_types::consensus::required_anchor_active(frame_number);
    }
    quil_execution::global_intrinsic::frame_header::anchor_in_window(anchor, frame_number)
}

/// Shard `address`'s `frame` is one a finalized frame carried.
fn frame_included(included: &HashMap<Vec<u8>, BTreeSet<u64>>, address: &[u8], frame: u64) -> bool {
    included
        .get(address)
        .is_some_and(|frames| frames.contains(&frame))
}

/// A frame in `keys` is one a finalized frame carried.
fn keys_included(included: &HashMap<Vec<u8>, BTreeSet<u64>>, keys: &[(Vec<u8>, u64)]) -> bool {
    keys.iter()
        .any(|(address, frame)| frame_included(included, address, *frame))
}

/// `message` carries a shard frame a finalized frame carried.
fn carries_included_frame(
    included: &HashMap<Vec<u8>, BTreeSet<u64>>,
    message: &CollectedMessage,
) -> bool {
    if let Some(shard) = &message.shard {
        return frame_included(included, &shard.address, shard.frame);
    }
    message.proof && keys_included(included, &extract_shard_frame_keys(&message.data))
}

/// A shard `FrameHeader` carried by a bundle, with the fields needed for both
/// dedup and preemptive ingestion validation.
struct ShardFrameCheck {
    address: Vec<u8>,
    frame_number: u64,
    /// The global frame this shard frame anchors to. `> 0` ⇒ a storage frame
    /// (must carry storage attestation); `== 0` ⇒ genesis/legacy VDF frame.
    global_frame_number: u64,
    /// True iff the header commits to a storage attestation
    /// (`storage_attestation_root` non-empty).
    has_attestation: bool,
    /// The request carries the header's canonical encoding, which every
    /// node produces: nothing appended, no field in a second encoding.
    canonical: bool,
    /// How many members its certificate's bitmap names, unverified.
    signers: usize,
}

/// How many members the commonware finalization certificate in a shard
/// header's signature field names, read from its bitmap and not verified; 0
/// for any other field. It orders copies of one frame, which differ only in
/// their certificates; only a verified copy is relied on.
fn certificate_signers(signature: &[u8]) -> usize {
    quil_cw_consensus::app_cert::unwrap_cert_from_header(signature)
        .and_then(quil_cw_consensus::app_cert::unverified_signers)
        .map_or(0, |(_, signers)| signers)
}

/// The shard frames `data` carries. A header voting out of bounds at its
/// anchor is not one: GLOBAL never executes its frame and takes it only as
/// the fence of its session
/// (`quil_execution::global_intrinsic::handoff::fee_fence`). Held as a shard
/// frame, the session's next frame, which extends it, would supersede it, and
/// the session would stall unfenced; it is validated like any other GLOBAL
/// message instead, once it passed a shard frame's admission
/// ([`MessageCollector::admit`]).
fn extract_shard_frame_checks(data: &[u8]) -> Vec<ShardFrameCheck> {
    carried_headers(data)
        .into_iter()
        .filter(|(_, evidence)| !evidence)
        .map(|(check, _)| check)
        .collect()
}

/// The shard and frame of each header voting out of bounds at its anchor
/// that `data` carries: fee vote fence evidence
/// (`quil_execution::global_intrinsic::handoff::fee_fence`), which
/// [`extract_shard_frame_checks`] leaves out. A GLOBAL proposal carries one
/// copy of each: every copy fences the same session, and each further copy
/// costs every archive a certificate verification before it is refused.
pub(crate) fn fee_fence_keys(data: &[u8]) -> Vec<(Vec<u8>, u64)> {
    carried_headers(data)
        .into_iter()
        .filter(|(_, evidence)| *evidence)
        .map(|(c, _)| (c.address, c.frame_number))
        .collect()
}

/// Each shard `FrameHeader` with an address that `data` carries, and whether
/// it votes out of bounds at its anchor (fee vote fence evidence).
fn carried_headers(data: &[u8]) -> Vec<(ShardFrameCheck, bool)> {
    use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
    use quil_execution::message_envelope::CanonicalMessageBundle;

    let bundle = match CanonicalMessageBundle::from_canonical_bytes(data) {
        Ok(b) => b,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for req in bundle.requests.into_iter().flatten() {
        if req.inner_type_prefix == TYPE_FRAME_HEADER {
            if let Ok(fh) = FrameHeader::from_canonical_bytes(&req.inner_bytes) {
                if !fh.address.is_empty() {
                    let evidence = quil_execution::fee_vote::fee_vote_out_of_bounds_at(
                        fh.global_frame_number,
                        fh.fee_multiplier_vote as u64,
                    );
                    let canonical = fh
                        .to_canonical_bytes()
                        .is_ok_and(|bytes| bytes == req.inner_bytes);
                    out.push((
                        ShardFrameCheck {
                            signers: certificate_signers(&fh.public_key_signature_bls48581),
                            address: fh.address,
                            frame_number: fh.frame_number,
                            global_frame_number: fh.global_frame_number,
                            has_attestation: !fh.storage_attestation_root.is_empty(),
                            canonical,
                        },
                        evidence,
                    ));
                }
            }
        }
    }
    out
}

/// Each shard frame a bundle carries: its address, frame number and how many
/// members its certificate names (unverified, [`certificate_signers`]).
pub(crate) fn extract_shard_frame_copies(data: &[u8]) -> Vec<(Vec<u8>, u64, usize)> {
    extract_shard_frame_checks(data)
        .into_iter()
        .map(|c| (c.address, c.frame_number, c.signers))
        .collect()
}

/// A bundle carrying one header of shard `[addr; 32]` at `frame`, whose
/// certificate is signed by `signers` members of a seven-member committee
/// (quorum five), from member `first` on. The signatures are real; nothing
/// binds them to the header.
#[cfg(test)]
pub(crate) fn certified_shard_bundle(
    addr: u8,
    frame: u64,
    signers: usize,
    first: usize,
) -> Vec<u8> {
    use quil_cw_consensus::{
        _consensus::{
            simplex::{
                scheme::Namespace,
                types::{Finalization, Proposal, Subject},
            },
            types::{Epoch, Round, View},
        },
        _crypto::{sha256::Digest, Signer as _},
        _utils::{ordered::Set, N3f1},
        app_cert::{encode_finalization, wrap_cert_for_header},
        falcon_base::FalconPrivateKey,
        falcon_scheme::Generic,
        falcon_simplex::SimplexFalconScheme,
    };
    use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
    use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
    use quil_types::crypto::Signer as _;
    static COMMITTEE: std::sync::OnceLock<Vec<Generic<Namespace>>> = std::sync::OnceLock::new();
    let committee = COMMITTEE.get_or_init(|| {
        let keys: Vec<_> = (0..7)
            .map(|_| {
                let key = quil_crypto::FalconSigner::generate();
                FalconPrivateKey::from_bytes(key.private_key(), key.public_key()).unwrap()
            })
            .collect();
        let set: Set<_> = keys
            .iter()
            .map(|key| key.public_key())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        keys.into_iter()
            .map(|key| {
                Generic::<Namespace>::signer(b"appshard-collector", set.clone(), key).unwrap()
            })
            .collect()
    });
    let view = frame.max(1);
    let proposal = Proposal::new(
        Round::new(Epoch::new(0), View::new(view)),
        View::new(view - 1),
        Digest([addr; 32]),
    );
    let votes = committee[first..first + signers].iter().map(|member| {
        member
            .sign::<SimplexFalconScheme, Digest>(Subject::Finalize {
                proposal: &proposal,
            })
            .unwrap()
    });
    let certificate = committee[0]
        .assemble::<SimplexFalconScheme, _, N3f1>(votes)
        .unwrap();
    let header = FrameHeader {
        address: vec![addr; 32],
        frame_number: frame,
        rank: view,
        global_frame_number: 99,
        public_key_signature_bls48581: wrap_cert_for_header(&encode_finalization(&Finalization {
            proposal,
            certificate,
        })),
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

pub fn extract_shard_frame_keys(data: &[u8]) -> Vec<(Vec<u8>, u64)> {
    extract_shard_frame_checks(data)
        .into_iter()
        .map(|c| (c.address, c.frame_number))
        .collect()
}

/// SHA3-256 digest of `data`. Mirrors Go's
/// `node/consensus/global/message_collector.go:37` (`sha3.Sum256`).
fn sha256(data: &[u8]) -> [u8; 32] {
    let hash = Sha3_256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash);
    out
}

/// Why a bundle must not be held, if it carries an alt shard update its
/// verifier refuses.
fn alt_shard_update_refusal(data: &[u8]) -> Option<String> {
    use quil_execution::global_intrinsic::alt_shard_update_materialize::alt_shard_update_refusal;
    use quil_execution::global_intrinsic::consensus_types::TYPE_ALT_SHARD_UPDATE;
    use quil_execution::message_envelope::CanonicalMessageBundle;
    let bundle = CanonicalMessageBundle::from_canonical_bytes(data).ok()?;
    let refusal = bundle
        .requests
        .iter()
        .flatten()
        .filter(|request| request.inner_type_prefix == TYPE_ALT_SHARD_UPDATE)
        .find_map(|request| {
            alt_shard_update_refusal(&request.inner_bytes, &quil_crypto::DefaultKeyManager::new())
        });
    refusal
}

/// Least time between two lines about refused alt shard updates.
const ALT_SHARD_REFUSAL_LINE_EVERY: Duration = Duration::from_secs(60);

/// Refusals since the last line, and when that line was logged.
#[derive(Default)]
struct AltShardRefusals {
    unreported: u64,
    last_line: Option<Instant>,
}

impl AltShardRefusals {
    /// Count one refusal at `now`; the count to log, when a line is due.
    fn note(&mut self, now: Instant) -> Option<u64> {
        self.unreported += 1;
        if self
            .last_line
            .is_some_and(|last| now.duration_since(last) < ALT_SHARD_REFUSAL_LINE_EVERY)
        {
            return None;
        }
        self.last_line = Some(now);
        Some(std::mem::take(&mut self.unreported))
    }
}

/// One bounded line for a sender's per-message noise.
fn note_alt_shard_refused(reason: &str) {
    static REFUSALS: std::sync::Mutex<Option<AltShardRefusals>> = std::sync::Mutex::new(None);
    let mut refusals = REFUSALS.lock().unwrap();
    if let Some(refused) = refusals
        .get_or_insert_with(AltShardRefusals::default)
        .note(Instant::now())
    {
        tracing::warn!(
            refused,
            reason,
            scope = "the sender",
            action = "none on this node",
            "message collector: refused alt shard updates; `refused` counts those since the \
             previous line, at most one a minute; `reason` is the latest's"
        );
    }
}

/// Check if a message is a prover-protocol message. Messages added
/// to the collector are raw bundle bytes — the outer type prefix
/// determines if it's a prover message. MessageBundle (0x0312) and
/// MessageRequest (0x0311) always pass since they wrap inner ops.
/// Direct prover ops (0x0301–0x031A) also pass.
fn is_prover_message(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let tp = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    // MessageBundle / MessageRequest wrappers — always allowed
    // (they contain prover ops inside; filtering happens at the
    // individual op level during processing, not collection).
    if tp == 0x0312 || tp == 0x0311 {
        return true;
    }
    // Direct prover ops: 0x0301–0x031A
    (0x0301..=0x031A).contains(&tp)
}

#[cfg(test)]
mod tests {
    use super::seat_density_tests::encoded;
    use super::*;

    /// One line a minute, each counting every refusal since the one before.
    #[test]
    fn refused_alt_shard_updates_log_a_bounded_count() {
        let start = Instant::now();
        let mut refusals = AltShardRefusals::default();
        assert_eq!(refusals.note(start), Some(1));
        assert_eq!(refusals.note(start + Duration::from_secs(1)), None);
        assert_eq!(refusals.note(start + Duration::from_secs(59)), None);
        assert_eq!(refusals.note(start + Duration::from_secs(60)), Some(3));
        assert_eq!(refusals.note(start + Duration::from_secs(61)), None);
    }

    #[test]
    fn add_and_collect() {
        let mc = MessageCollector::new();
        assert!(mc.add_message(1, b"msg-a".to_vec()));
        assert!(mc.add_message(1, b"msg-b".to_vec()));
        assert_eq!(mc.pending_count(1), 2);

        // Collect is now NON-destructive: the messages stay pending so a
        // timed-out proposal doesn't lose them.
        let msgs = mc.collect_for_rank(1);
        assert_eq!(msgs.len(), 2);
        assert_eq!(mc.pending_count(1), 2);

        // A second collect returns the same set.
        assert_eq!(mc.collect_for_rank(1).len(), 2);

        // Only mark_finalized consumes them.
        mc.mark_finalized(&[b"msg-a".to_vec(), b"msg-b".to_vec()]);
        assert_eq!(mc.pending_count(1), 0);
        assert!(mc.collect_for_rank(1).is_empty());
    }

    #[test]
    fn finalized_messages_not_recollected_or_readded() {
        let mc = MessageCollector::new();
        assert!(mc.add_message(3, b"tx-1".to_vec()));
        assert_eq!(mc.collect_for_rank(3).len(), 1);

        // Finalize it → gone from the buffer and from future collects.
        mc.mark_finalized(&[b"tx-1".to_vec()]);
        assert!(mc.collect_for_rank(3).is_empty());

        // A late re-submission of the same bytes is rejected (already
        // included in a finalized frame).
        assert!(!mc.add_message(3, b"tx-1".to_vec()));
        assert!(mc.collect_for_rank(3).is_empty());
    }

    /// A consumed message taken back is collected again, stays one message
    /// however often it arrives, and a later finalized frame consumes it again.
    #[test]
    fn a_readmitted_message_is_collected_and_consumed_again() {
        let mc = MessageCollector::new();
        let data = b"bundle".to_vec();
        assert!(mc.add_message(1, data.clone()));
        mc.mark_finalized(std::slice::from_ref(&data));
        assert!(!mc.add_message(1, data.clone()), "consumed");
        assert!(mc.collect_for_rank(1).is_empty());

        assert_eq!(mc.readmit(data.clone()), SubmitOutcome::Accepted);
        assert_eq!(mc.readmit(data.clone()), SubmitOutcome::Duplicate);
        assert_eq!(mc.collect_for_rank(1), vec![data.clone()]);

        mc.mark_finalized(std::slice::from_ref(&data));
        assert!(mc.collect_for_rank(1).is_empty());
        assert!(!mc.add_message(1, data), "consumed again");
    }

    /// Skipped bundles cost their sender nothing: a frame's worth of them
    /// must not evict the hash of a bundle a finalized frame took, or a
    /// replay of that bundle is admitted, verified and carried again. Fails
    /// with "FINALIZED BUNDLE READMITTED" while both share one FIFO.
    #[test]
    fn skipped_junk_does_not_evict_a_taken_bundle() {
        let mc = MessageCollector::new();
        let taken = b"taken bundle".to_vec();
        assert!(
            mc.add_message(1, taken.clone()),
            "SKIPPED JUNK SETUP: the bundle is admitted"
        );
        mc.mark_finalized(std::slice::from_ref(&taken));
        let junk: Vec<Vec<u8>> = (0..=MAX_FINALIZED_HASHES as u64)
            .map(|n| n.to_le_bytes().to_vec())
            .collect();
        mc.mark_skipped(&junk);
        assert!(
            !mc.add_message(1, junk[junk.len() - 1].clone()),
            "SKIPPED JUNK SETUP: the newest skipped bundle stays consumed"
        );
        assert!(
            !mc.add_message(1, taken),
            "FINALIZED BUNDLE READMITTED: skipped junk evicted the hash of a bundle a \
             finalized frame took"
        );
    }

    /// Anyone can make a bundle a frame refuses only for now, and each one
    /// stays for the retention window. However many are kept, none may ride
    /// ahead of a later arrival again: a bounded set of marks forgot the
    /// oldest once it overflowed. Fails with "DEFERRED MARK EVICTED" while
    /// the marks sit in such a set.
    #[test]
    fn a_kept_bundle_stays_behind_however_many_are_kept() {
        let mc = MessageCollector::new();
        let first = b"first kept bundle".to_vec();
        assert!(
            mc.add_message(1, first.clone()),
            "DEFERRED CAP SETUP: the first kept bundle is admitted"
        );
        mc.mark_deferred(std::slice::from_ref(&first));
        let others: Vec<Vec<u8>> = (0..=MAX_SKIPPED_HASHES as u64)
            .map(|n| n.to_le_bytes().to_vec())
            .collect();
        for other in &others {
            assert!(
                mc.add_message(1, other.clone()),
                "DEFERRED CAP SETUP: every other kept bundle is admitted"
            );
        }
        mc.mark_deferred(&others);
        let fresh = b"fresh bundle".to_vec();
        assert!(
            mc.add_message(2, fresh.clone()),
            "DEFERRED CAP SETUP: the fresh bundle is admitted"
        );
        let collected = mc.collect_for_rank(2);
        assert_eq!(
            collected.len(),
            others.len() + 2,
            "DEFERRED CAP SETUP: every bundle is collected"
        );
        let at = |data: &Vec<u8>| collected.iter().position(|m| m == data);
        assert!(
            at(&fresh) < at(&first),
            "DEFERRED MARK EVICTED: {} later kept bundles put the first one \
             ahead of a fresh arrival",
            others.len()
        );
    }

    /// A kept bundle carried forward ([`MessageCollector::carry_forward`])
    /// lands at the newest rank, ahead of what arrived there. It keeps its
    /// mark, so it is collected behind the fresh arrival and waits behind it
    /// for a proposal's budget. Fails with "DEFERRED MARK LOST ON CARRY"
    /// when a carried message drops its mark and with "DEFERRED SNAPSHOT
    /// AHEAD" when the snapshot does not put marked messages last.
    #[test]
    fn a_carried_kept_bundle_stays_behind_a_fresh_one() {
        let mc = MessageCollector::new();
        let kept = b"kept bundle".to_vec();
        let fresh = b"fresh bundle".to_vec();
        assert!(
            mc.add_message(1, kept.clone()),
            "DEFERRED SETUP: kept admitted"
        );
        mc.mark_deferred(std::slice::from_ref(&kept));
        assert!(
            mc.add_message(2, fresh.clone()),
            "DEFERRED SETUP: fresh admitted"
        );
        mc.carry_forward(2, std::slice::from_ref(&kept));
        assert_eq!(
            mc.pending_count(2),
            2,
            "DEFERRED SETUP: the kept bundle is carried to rank 2"
        );
        assert_eq!(
            mc.collect_for_rank(2),
            vec![fresh.clone(), kept.clone()],
            "DEFERRED MARK LOST ON CARRY: the carried kept bundle is collected \
             ahead of a fresh arrival"
        );
        assert_eq!(
            mc.snapshot_for_execution(2, MAX_BYTES_PER_RANK, 1).unwrap(),
            vec![fresh],
            "DEFERRED SNAPSHOT AHEAD: a one-message budget took the kept bundle"
        );
    }

    /// A proposal on a private parent copies the collector
    /// ([`MessageCollector::copy_for_proposal`]), every message at one rank
    /// in collection order. The copy keeps the marks, so a kept bundle of an
    /// older rank is not collected ahead of a fresh one there. Fails with
    /// "DEFERRED COPY AHEAD" when the copy drops the marks.
    #[test]
    fn a_proposal_copy_keeps_a_kept_bundle_behind() {
        let mc = MessageCollector::new();
        let kept = b"kept bundle".to_vec();
        let fresh = b"fresh bundle".to_vec();
        assert!(
            mc.add_message(1, kept.clone()),
            "DEFERRED SETUP: kept admitted"
        );
        mc.mark_deferred(std::slice::from_ref(&kept));
        assert!(
            mc.add_message(2, fresh.clone()),
            "DEFERRED SETUP: fresh admitted"
        );
        let copy = mc.copy_for_proposal(2, MAX_BYTES_PER_RANK, 2).unwrap();
        assert_eq!(
            copy.pending_count(2),
            2,
            "DEFERRED SETUP: both bundles are copied to rank 2"
        );
        assert_eq!(
            copy.collect_for_rank(2),
            vec![fresh, kept],
            "DEFERRED COPY AHEAD: the copy collects the kept bundle ahead of a \
             fresh arrival"
        );
    }

    /// The engine carries what it holds back right after its own collection,
    /// which may have aged that out. A kept bundle so carried keeps its mark.
    /// Fails with "DEFERRED MARK LOST WHEN AGED OUT" otherwise.
    #[test]
    fn a_kept_bundle_carried_after_aging_out_stays_behind() {
        let mc = MessageCollector::new();
        let kept = b"kept bundle".to_vec();
        let fresh = b"fresh bundle".to_vec();
        let rank = RETENTION_WINDOW + 2;
        assert!(
            mc.add_message(1, kept.clone()),
            "DEFERRED SETUP: kept admitted"
        );
        mc.mark_deferred(std::slice::from_ref(&kept));
        assert!(
            mc.add_message(rank, fresh.clone()),
            "DEFERRED SETUP: fresh admitted"
        );
        assert_eq!(
            mc.collect_for_rank(rank),
            vec![fresh.clone(), kept.clone()],
            "DEFERRED SETUP: the kept bundle is collected behind before it ages out"
        );
        assert_eq!(
            mc.pending_count(1),
            0,
            "DEFERRED SETUP: the collection aged the kept bundle out"
        );
        mc.carry_forward(rank, std::slice::from_ref(&kept));
        assert_eq!(
            mc.pending_count(rank),
            2,
            "DEFERRED SETUP: the kept bundle is carried to the newest rank"
        );
        assert_eq!(
            mc.collect_for_rank(rank),
            vec![fresh, kept],
            "DEFERRED MARK LOST WHEN AGED OUT: the kept bundle, carried after \
             its rank aged out, is collected ahead of a fresh arrival"
        );
    }

    /// Readmission meets the rank's cap like any arrival: refused, the message
    /// stays consumed, and it goes in once there is room.
    #[test]
    fn a_readmission_a_full_rank_refuses_stays_consumed_until_there_is_room() {
        let mc = MessageCollector::new();
        let data = b"bundle".to_vec();
        mc.mark_finalized(std::slice::from_ref(&data));
        let fillers: Vec<Vec<u8>> = (0..MAX_MESSAGES_PER_RANK as u64)
            .map(|i| i.to_be_bytes().to_vec())
            .collect();
        for filler in &fillers {
            assert!(mc.add_message_newest(filler.clone()));
        }
        assert_eq!(
            mc.readmit(data.clone()),
            SubmitOutcome::Filtered(Refusal::RankFull)
        );
        assert_eq!(
            mc.add_message_outcome(0, data.clone()),
            SubmitOutcome::Duplicate,
            "still consumed: another copy arriving does not bring it back"
        );
        mc.remove(&fillers);
        assert_eq!(mc.readmit(data.clone()), SubmitOutcome::Accepted);
        assert_eq!(mc.collect_for_rank(0), vec![data]);
    }

    #[test]
    fn a_collection_reports_exactly_what_it_pruned() {
        let mc = MessageCollector::new();
        mc.add_message(5, b"old".to_vec());
        mc.add_message(40, b"kept".to_vec());
        let (collected, aged) = mc.collect_and_age(45);
        assert_eq!(collected.len(), 2, "one last proposal reads the old one");
        assert_eq!(aged, vec![b"old".to_vec()]);
        assert!(!mc.holds(b"old") && mc.holds(b"kept"));
        assert!(mc.collect_and_age(46).1.is_empty(), "reported once");
    }

    /// A collector whose proof lane holds `kept` as accepted.
    fn with_lane_keeping(kept: &[&[u8]]) -> MessageCollector {
        use crate::admission_verify::digest;
        use crate::global_proof_lane::{Class, GlobalProofLane};
        let lane = GlobalProofLane::new(1, false);
        for raw in kept {
            lane.hold_at(digest(raw), Class::O, raw.len(), Instant::now());
        }
        let mc = MessageCollector::new();
        mc.set_proof_lane(lane);
        mc
    }

    /// A message the proof lane keeps past its rank is held once, and none of
    /// its copies is reported as pruned, also when two deliveries at once
    /// filed it at two ranks: each found no copy held.
    #[test]
    fn a_message_the_lane_keeps_is_held_once() {
        const LAST: u64 = 10;
        let (both_gone, one_gone) = (b"both ranks go".to_vec(), b"one rank goes".to_vec());
        let mc = std::sync::Arc::new(with_lane_keeping(&[&both_gone, &one_gone]));
        for (raw, other_rank) in [(&both_gone, 2), (&one_gone, LAST + 5)] {
            let (racing, copy) = (mc.clone(), raw.clone());
            set_file_gap_hook(Box::new(move || {
                assert!(racing.add_message(other_rank, copy), "LANE SETUP: racing");
            }));
            assert!(mc.add_message(1, raw.clone()), "LANE SETUP: raced");
        }
        assert_eq!(mc.total_pending(), 4, "LANE SETUP: each is at two ranks");
        let (_, aged) = mc.collect_and_age(LAST + RETENTION_WINDOW);
        assert!(
            mc.holds(&both_gone) && mc.holds(&one_gone) && aged.is_empty(),
            "LANE KEPT NOTHING: a message the lane holds left with its rank"
        );
        assert_eq!(
            mc.total_pending(),
            2,
            "LANE COPY COUNTED TWICE: two messages the lane keeps, counted over all ranks"
        );
    }

    /// A finalized frame looks a kept message up by the digest taken when it
    /// was admitted: hashed in the prune, 64 MiB of kept bundles held the
    /// buffers' lock at every frame.
    #[test]
    fn a_finalized_frame_hashes_no_kept_message() {
        let raws: Vec<Vec<u8>> = (0..4u8).map(|n| vec![b'x', n]).collect();
        let kept: Vec<&[u8]> = raws.iter().map(Vec::as_slice).collect();
        let mc = with_lane_keeping(&kept);
        for raw in &raws {
            assert!(mc.add_message(1, raw.clone()), "HASH SETUP: admitted");
        }
        let before = LANE_DIGESTS.with(std::cell::Cell::get);
        for rank in 2..=RETENTION_WINDOW + 4 {
            mc.prune_after_finalization(rank);
        }
        let (_, aged) = mc.collect_and_age(RETENTION_WINDOW + 20);
        assert!(
            aged.is_empty() && raws.iter().all(|raw| mc.holds(raw)),
            "HASH SETUP: the lane keeps them"
        );
        let taken = LANE_DIGESTS.with(std::cell::Cell::get);
        assert_eq!(
            taken, before,
            "HASHED UNDER THE LOCK: kept messages hashed as frames finalized"
        );
        assert!(taken >= raws.len(), "HASH SETUP: taken at admission");
    }

    /// What the proof lane keeps past its rank takes only free room of the
    /// carried share its relay has in the rank it moves to: past that it is
    /// pruned and reported like any message, and no older verified bundle
    /// leaves for it. Another relay's, whose share has room, is kept.
    #[test]
    fn what_the_lane_keeps_puts_out_no_older_verified_bundle() {
        const LAST: u64 = 10;
        let (late, other) = (b"late, full share".to_vec(), b"late, free share".to_vec());
        let mc = with_lane_keeping(&[&late, &other]);
        let held = hold_from_relays(&mc, 1, 1, CARRIED_MESSAGES_PER_RELAY);
        for (raw, relay) in [(&late, &[b'r', 0]), (&other, &[b'r', 1])] {
            assert_eq!(
                mc.add_message_outcome_by(2, raw.clone(), Provenance::Prover, relay),
                SubmitOutcome::Accepted,
                "LANE SETUP: a newer bundle at rank 2"
            );
        }
        mc.carry_forward_proven(3, &[late.clone(), other.clone()], &[vec![[0xfe; 32]]]);
        let proofs: Vec<Vec<[u8; 32]>> = (0..held.len() as u32)
            .map(|i| vec![sha256(&i.to_be_bytes())])
            .collect();
        mc.carry_forward_proven(LAST, &held, &proofs);
        assert_eq!(
            mc.pending_count(LAST),
            CARRIED_MESSAGES_PER_RELAY,
            "LANE SETUP: verified bundles fill the relay's carried share"
        );
        let (_, aged) = mc.collect_and_age(LAST + RETENTION_WINDOW);
        assert!(
            mc.holds(&other),
            "LANE KEPT NOTHING: a bundle whose relay has carried room left with its rank"
        );
        // A rebase holds every rank to the carried caps.
        mc.rebase_ranks();
        assert!(
            mc.holds(&held[0]),
            "OLDER SHIELD PUT OUT by a bundle the lane kept past its relay's carried share"
        );
        assert!(
            aged == vec![late.clone()] && !mc.holds(&late),
            "LANE PRUNE UNREPORTED: {} messages reported pruned",
            aged.len()
        );
    }

    #[test]
    fn collect_is_idempotent_across_timeouts() {
        // Simulates a proposal collecting at rank R, timing out, then a
        // re-proposal at R+1 still seeing the messages (the bug this
        // fixes: the old drain lost them on the first collect).
        let mc = MessageCollector::new();
        mc.add_message(5, b"a".to_vec());
        mc.add_message(5, b"b".to_vec());
        assert_eq!(mc.collect_for_rank(5).len(), 2); // proposal @ rank 5 (times out)
        assert_eq!(mc.collect_for_rank(6).len(), 2); // re-proposal @ rank 6 still sees them
    }

    #[test]
    fn deduplication() {
        let mc = MessageCollector::new();
        assert!(mc.add_message(1, b"same".to_vec()));
        assert!(!mc.add_message(1, b"same".to_vec()));
        assert_eq!(mc.pending_count(1), 1);
    }

    #[test]
    fn no_per_frame_cap() {
        // Global consensus has NO per-frame request cap: every message is
        // retained (only exact-duplicate is rejected). 500 distinct
        // messages all stay pending.
        let mc = MessageCollector::new();
        for i in 0..500 {
            assert!(mc.add_message(1, format!("msg-{}", i).into_bytes()));
        }
        assert_eq!(mc.pending_count(1), 500);
        // Duplicate still rejected.
        assert!(!mc.add_message(1, b"msg-0".to_vec()));
        assert_eq!(mc.pending_count(1), 500);
    }

    /// A message a proposal holds back is carried to the proposal's rank, in
    /// the proposal's order and ahead of later arrivals, and outlives the
    /// window it arrived in; one nobody holds back still ages out. One the
    /// proposal's own collection just aged out is held again; a consumed one
    /// is not.
    /// A new consensus instance restarts its views: rebased, everything held
    /// is within its reach, and arrivals are filed at its ranks.
    #[test]
    fn a_rebase_brings_held_messages_within_a_restarted_instances_reach() {
        let collector = MessageCollector::new();
        let (held, arrival) = (vec![7u8; 32], vec![8u8; 32]);
        collector.carry_forward(500, &[held.clone()]);
        assert!(
            collector.collect_for_rank(3).is_empty(),
            "held above a restarted instance's ranks"
        );
        collector.rebase_ranks();
        assert!(collector.add_message_newest(arrival.clone()));
        let collected = collector.collect_for_rank(3);
        assert!(collected.contains(&held) && collected.contains(&arrival));
    }

    /// An arrival is the newest message: filed at the newest rank the collector
    /// has seen, a collection keeps it for the next one, and a copy limited to
    /// one message takes it before older held messages. Filed at rank 0, the
    /// first collection pruned it and the copy took an older message.
    #[test]
    fn arrivals_are_filed_as_the_newest_messages() {
        let collector = MessageCollector::new();
        let (held_a, held_b, arrival) = (vec![1u8; 64], vec![2u8; 64], vec![3u8; 64]);
        collector.carry_forward(50, &[held_a.clone(), held_b.clone()]);
        assert_eq!(collector.collect_for_rank(60).len(), 2);
        assert!(collector.add_message_newest(arrival.clone()));
        assert_eq!(
            collector.snapshot_for_execution(60, 1 << 20, 1).unwrap(),
            vec![arrival.clone()],
            "a copy limited to one message takes the newest"
        );
        assert!(collector.collect_for_rank(65).contains(&arrival));
        assert!(
            collector.collect_for_rank(65).contains(&arrival),
            "one collection does not prune a new arrival"
        );
    }

    #[test]
    fn held_back_messages_outlive_the_retention_window() {
        let mc = MessageCollector::new();
        mc.add_message(1, b"held".to_vec());
        mc.add_message(1, b"idle".to_vec());
        mc.add_message(4, b"second".to_vec());
        mc.add_message(8, b"arrived at 8".to_vec());
        mc.carry_forward(8, &[b"held".to_vec(), b"second".to_vec()]);
        assert_eq!(mc.pending_count(1), 1, "moved out of its arrival rank");
        assert_eq!(mc.pending_count(4), 0);
        assert_eq!(mc.pending_count(8), 3, "into the proposal's rank");
        assert_eq!(
            mc.collect_for_rank(8),
            vec![
                b"idle".to_vec(),
                b"held".to_vec(),
                b"second".to_vec(),
                b"arrived at 8".to_vec()
            ],
            "carried messages keep their order, ahead of later arrivals"
        );
        mc.remove(&[b"second".to_vec(), b"arrived at 8".to_vec()]);
        let collected = mc.collect_for_rank(12);
        assert!(collected.contains(&b"held".to_vec()) && collected.contains(&b"idle".to_vec()));
        assert_eq!(
            mc.collect_for_rank(15),
            vec![b"held".to_vec()],
            "rank 1 aged out"
        );
        // Collection at 19 returns "held" and ages it out; the proposal holds
        // it back again from its own copy.
        assert_eq!(mc.collect_for_rank(19), vec![b"held".to_vec()]);
        assert_eq!(mc.total_pending(), 0);
        mc.carry_forward(19, &[b"held".to_vec()]);
        assert_eq!(mc.collect_for_rank(30), vec![b"held".to_vec()]);
        assert!(
            mc.collect_for_rank(31).is_empty(),
            "not held back again: it ages out"
        );
        // A consumed message is not held again.
        mc.add_message(40, b"done".to_vec());
        mc.mark_finalized(&[b"done".to_vec()]);
        mc.carry_forward(41, &[b"done".to_vec()]);
        assert_eq!(mc.total_pending(), 0);
    }

    #[test]
    fn remove_drops_without_blacklisting() {
        // `remove` evicts messages from the live buffers but, unlike
        // `mark_finalized`, does NOT blacklist them — a removed message can
        // be re-accepted if re-received (validity is state-dependent).
        let mc = MessageCollector::new();
        mc.add_message(1, b"keep".to_vec());
        mc.add_message(1, b"drop".to_vec());
        assert_eq!(mc.pending_count(1), 2);

        mc.remove(&[b"drop".to_vec()]);
        assert_eq!(mc.pending_count(1), 1);
        // The surviving message is still collectable.
        assert_eq!(mc.collect_for_rank(1), vec![b"keep".to_vec()]);

        // Not blacklisted: the same bytes can be re-added later.
        assert!(mc.add_message(1, b"drop".to_vec()));
        assert_eq!(mc.pending_count(1), 2);
    }

    #[test]
    fn collect_returns_all_uncapped() {
        // collect_for_rank returns EVERY pending message `<= rank`, no
        // truncation, and is non-destructive.
        let mc = MessageCollector::new();
        for i in 0..250 {
            mc.add_message(0, format!("r0-{}", i).into_bytes());
        }
        for i in 0..250 {
            mc.add_message(1, format!("r1-{}", i).into_bytes());
        }
        let msgs = mc.collect_for_rank(1);
        assert_eq!(msgs.len(), 500);
        // Non-destructive: still pending after collect.
        assert_eq!(mc.pending_count(0), 250);
        assert_eq!(mc.pending_count(1), 250);
    }

    #[test]
    fn per_rank_isolation() {
        let mc = MessageCollector::new();
        mc.add_message(1, b"rank-1".to_vec());
        mc.add_message(2, b"rank-2".to_vec());
        assert_eq!(mc.pending_count(1), 1);
        assert_eq!(mc.pending_count(2), 1);
        assert_eq!(mc.total_pending(), 2);
    }

    /// A bundle carrying shard `addr`'s frame `frame`; `copy` varies the
    /// certificate-bearing bytes (another member's copy) and `timestamp` the
    /// bundle around them.
    fn shard_bundle(addr: u8, frame: u64, copy: u64, timestamp: i64) -> Vec<u8> {
        use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let fh = FrameHeader {
            address: vec![addr; 32],
            frame_number: frame,
            rank: copy,
            global_frame_number: 99,
            ..Default::default()
        };
        let req = CanonicalMessageRequest {
            inner_type_prefix: TYPE_FRAME_HEADER,
            inner_bytes: fh.to_canonical_bytes().unwrap(),
        };
        CanonicalMessageBundle {
            requests: vec![Some(req)],
            timestamp,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// A bundle carrying `header` bytes as they are, canonical or not.
    fn header_bytes_bundle(header: Vec<u8>) -> Vec<u8> {
        use quil_execution::global_intrinsic::frame_header::TYPE_FRAME_HEADER;
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest {
                inner_type_prefix: TYPE_FRAME_HEADER,
                inner_bytes: header,
            })],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// A shard frame a finalized frame carried leaves the collector in every
    /// copy and is not held again, whatever bundle or member's copy carries
    /// it; the shard's next frame is.
    #[test]
    fn a_shard_frame_a_finalized_frame_carried_is_not_held_again() {
        let mc = MessageCollector::new();
        assert_eq!(
            mc.add_message_outcome(1, shard_bundle(0x11, 5, 1, 0)),
            SubmitOutcome::Accepted
        );
        mc.mark_finalized(&[shard_bundle(0x11, 5, 0, 0)]);
        assert_eq!(mc.total_pending(), 0, "another member's copy leaves too");
        assert_eq!(
            mc.add_message_outcome(2, shard_bundle(0x11, 5, 2, 0)),
            SubmitOutcome::Duplicate
        );
        assert_eq!(
            mc.add_message_outcome(2, shard_bundle(0x11, 6, 0, 0)),
            SubmitOutcome::Accepted
        );
        assert_eq!(
            mc.add_message_outcome(2, shard_bundle(0x22, 5, 0, 0)),
            SubmitOutcome::Accepted,
            "another shard's frame"
        );
    }

    /// A header with bytes appended, or a field in another encoding, would
    /// be a distinct message carrying the same shard frame: it is refused.
    #[test]
    fn a_shard_frame_header_not_in_its_canonical_encoding_is_refused() {
        use quil_execution::global_intrinsic::frame_header::FrameHeader;
        let header = FrameHeader {
            address: vec![0x11; 32],
            frame_number: 5,
            global_frame_number: 99,
            storage_attestation: vec![0xAB; 8],
            ..Default::default()
        };
        let canonical = header.to_canonical_bytes().unwrap();
        let mut appended = canonical.clone();
        appended.extend_from_slice(&[0xEE; 3]);
        assert_eq!(
            FrameHeader::from_canonical_bytes(&appended).unwrap(),
            header
        );
        let mc = MessageCollector::new();
        assert_eq!(
            mc.add_message_outcome(1, header_bytes_bundle(appended)),
            SubmitOutcome::Filtered(Refusal::InvalidShardFrame)
        );
        assert_eq!(
            mc.add_message_outcome(1, header_bytes_bundle(canonical)),
            SubmitOutcome::Accepted
        );
    }

    /// From the required-anchor epoch a proof without a GLOBAL anchor rides
    /// no frame: GLOBAL refuses it then.
    #[test]
    fn an_unanchored_proof_rides_no_frame_from_the_required_anchor_epoch() {
        quil_types::consensus::set_required_anchor_epoch_for_thread(Some(10));
        let first = 10 * quil_types::consensus::epoch_length_frames();
        assert!(anchor_in_lockstep(0, first - 1));
        assert!(!anchor_in_lockstep(0, first));
        assert!(anchor_in_lockstep(first - 1, first));
        quil_types::consensus::set_required_anchor_epoch_for_thread(None);
    }

    /// Storage epoch proofs take at most their share
    /// ([`SEAL_BYTES_PER_PROPOSAL`]) of a proposal with no room left past it;
    /// the rest wait for a later one, behind nothing else.
    #[test]
    fn a_proposal_takes_seal_proofs_only_up_to_their_budget() {
        use quil_execution::global_intrinsic::storage_epoch_proof::{
            StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
        };
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let budget = SEAL_BYTES_PER_PROPOSAL;
        let seal = |member: u8| {
            let seal = StorageEpochProof {
                member: [member; 32],
                seats: vec![
                    quil_execution::global_intrinsic::storage_epoch_proof::SeatProof {
                        seals: true,
                        ..Default::default()
                    },
                ],
                proof: vec![member; budget / 2],
            };
            let req = CanonicalMessageRequest {
                inner_type_prefix: TYPE_STORAGE_EPOCH_PROOF,
                inner_bytes: encoded(&seal),
            };
            CanonicalMessageBundle {
                requests: vec![Some(req)],
                timestamp: 0,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let mc = MessageCollector::new();
        assert!(mc.add_message(1, seal(1)));
        assert!(mc.add_message(1, seal(2)));
        assert!(mc.add_message(1, b"other".to_vec()));
        let taken = mc.snapshot_for_proposal(1, budget, 100, None, &[]).unwrap();
        assert_eq!(taken.len(), 2, "one seal and the other message");
        assert!(taken.iter().any(|(data, _)| data == b"other"));
        let first: Vec<Vec<u8>> = taken
            .into_iter()
            .map(|(data, _)| data)
            .filter(|d| d != b"other")
            .collect();
        let next = mc
            .snapshot_for_proposal(1, budget, 100, None, &first)
            .unwrap();
        assert_eq!(
            next.len(),
            2,
            "the second seal once the first is consumed: {}",
            next.len()
        );
    }

    /// A bundle of one request.
    fn one_request(inner_type_prefix: u32, inner_bytes: Vec<u8>) -> Vec<u8> {
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest {
                inner_type_prefix,
                inner_bytes,
            })],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// `seat` and the proof bytes that make `len` with it: what is over
    /// `MAX_PROOF_LEN` is carried as committed frames of a settlement.
    fn framed(
        mut seat: quil_execution::global_intrinsic::storage_epoch_proof::SeatProof,
        len: usize,
    ) -> (
        quil_execution::global_intrinsic::storage_epoch_proof::SeatProof,
        usize,
    ) {
        use quil_execution::global_intrinsic::storage_epoch_proof::{
            CommittedFrame, MAX_PROOF_LEN,
        };
        // A frame encodes as its number, beacon and root.
        const FRAME: usize = 8 + 32 + 32;
        let frames = len.saturating_sub(MAX_PROOF_LEN as usize).div_ceil(FRAME);
        if frames == 0 {
            return (seat, len);
        }
        let frame = CommittedFrame {
            frame_number: 0,
            rho_n: [0; 32],
            root: [0; 32],
        };
        seat.settles = true;
        seat.frames = vec![frame; frames];
        (seat, len - frames * FRAME)
    }

    /// A persistent-sector capacity message for `member`'s sector `sector`: a
    /// certificate carrying a `proof_len`-byte proof, or with 0 a precommit
    /// signed at `signed_at`.
    fn capacity_bundle(member: u8, sector: u8, signed_at: u64, proof_len: usize) -> Vec<u8> {
        use quil_crypto::persistent_storage::{Certificate, Profile};
        use quil_execution::global_intrinsic::persistent_storage::CapacityMessage;
        use quil_execution::global_intrinsic::storage_epoch_proof::TYPE_STORAGE_EPOCH_PROOF;
        let message = CapacityMessage {
            member: [member; 32],
            epoch: 1500,
            certificate: Certificate {
                profile: Profile::Eleven,
                sector: [sector; 32],
                n: 32,
                columns: [0; 32],
                labels: [0; 32],
            },
            signed_at,
            signature: if proof_len == 0 {
                [signed_at.to_be_bytes(); 9].concat()
            } else {
                Vec::new()
            },
            proof: vec![sector; proof_len],
        };
        one_request(TYPE_STORAGE_EPOCH_PROOF, encoded(&message.envelope()))
    }

    /// A member's storage epoch proof for one seat (not a capacity message),
    /// carrying a `proof_len`-byte proof.
    fn epoch_proof_bundle(member: u8, proof_len: usize) -> Vec<u8> {
        use quil_execution::global_intrinsic::storage_epoch_proof::{
            SeatProof, StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
        };
        let proof = StorageEpochProof {
            member: [member; 32],
            seats: vec![SeatProof {
                shard_filter: vec![member; 32],
                seals: true,
                ..Default::default()
            }],
            proof: vec![member; proof_len],
        };
        one_request(TYPE_STORAGE_EPOCH_PROOF, encoded(&proof))
    }

    /// A collector keeping class shares, as the GLOBAL one does.
    fn global_collector() -> MessageCollector {
        let mc = MessageCollector::new();
        mc.set_class_shares();
        mc
    }

    /// A collector without class shares (a shard's mempool) holds other
    /// messages up to the rank's whole count and byte caps: no room is kept
    /// for shard headers and storage epoch proofs it never receives.
    #[test]
    fn a_collector_without_class_shares_fills_the_whole_rank() {
        let mc = MessageCollector::new();
        let count = (0..MAX_MESSAGES_PER_RANK as u64)
            .take_while(|i| {
                mc.add_message_outcome(1, i.to_be_bytes().to_vec()) == SubmitOutcome::Accepted
            })
            .count();
        assert_eq!(
            count, MAX_MESSAGES_PER_RANK,
            "class-share whole-rank: a shard's mempool refused message {count} of the rank's {MAX_MESSAGES_PER_RANK}"
        );
        let mib = (0..(MAX_BYTES_PER_RANK >> 20) as u32)
            .take_while(|i| {
                let mut data = vec![0u8; 1 << 20];
                data[..4].copy_from_slice(&i.to_be_bytes());
                mc.add_message_outcome(2, data) == SubmitOutcome::Accepted
            })
            .count();
        assert_eq!(
            mib,
            MAX_BYTES_PER_RANK >> 20,
            "class-share whole-rank: a shard's mempool refused 1 MiB message {mib} of the rank's {}",
            MAX_BYTES_PER_RANK >> 20
        );
    }

    /// A committee handoff of `len` request bytes, distinct for each `id`.
    fn handoff_bundle(id: u32, len: usize) -> Vec<u8> {
        use quil_execution::global_intrinsic::handoff::TYPE_COMMITTEE_HANDOFF;
        let mut request = TYPE_COMMITTEE_HANDOFF.to_be_bytes().to_vec();
        request.extend_from_slice(&id.to_be_bytes());
        request.resize(len.max(8), 0);
        one_request(TYPE_COMMITTEE_HANDOFF, request)
    }

    /// Fill the room outside rank `rank`'s reserve to the byte with other
    /// messages, numbered from `first`; returns the next number.
    fn fill_unreserved(mc: &MessageCollector, rank: u64, first: u32) -> u32 {
        let mut n = first;
        let refused = std::iter::successors(Some(1usize << 20), |len| Some(len / 2))
            .take_while(|len| *len >= 16)
            .filter(|len| {
                (0..80).any(|_| {
                    n += 1;
                    let mut filler = vec![0u8; *len];
                    filler[..4].copy_from_slice(&n.to_be_bytes());
                    mc.add_message_outcome(rank, filler)
                        == SubmitOutcome::Filtered(Refusal::ShareFull(Share::Unreserved))
                })
            })
            .count();
        assert_eq!(
            refused, 17,
            "premise: other messages of every size fill the room"
        );
        n + 1
    }

    /// A committee handoff is held once the room outside the reserve is
    /// full while the reserve has room: successor committees wait on it.
    /// On 2026-11-29 an archive's boundary burst refused 656 of 665
    /// submits for that room alone, and each refused handoff waited about
    /// 30 s for its resend.
    #[test]
    fn a_committee_handoff_takes_the_reserve_once_the_room_outside_it_is_full() {
        let mc = global_collector();
        let next = fill_unreserved(&mc, 1, 0);
        let mut other = vec![0u8; 4096];
        other[..4].copy_from_slice(&next.to_be_bytes());
        assert_eq!(
            mc.add_message_outcome(1, other),
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Unreserved)),
            "premise: the room outside the reserve refuses another message"
        );
        let outcome = mc.add_message_outcome(1, handoff_bundle(1, 4096));
        eprintln!("REACH handoff-reserve outcome={outcome:?}");
        assert_eq!(
            outcome,
            SubmitOutcome::Accepted,
            "HANDOFF-RESERVE: a committee handoff was refused with the reserve's room free"
        );
    }

    /// Committee handoffs hold at most their part of the reserve and the
    /// prover operations' idle one, by bytes and by count, and the reserve
    /// grows by both: with them full, shard
    /// frame headers and both shares of held storage epoch proofs keep
    /// all the room they had.
    #[test]
    fn committee_handoffs_hold_at_most_their_part_of_the_reserve() {
        const MAX_BYTES: usize = HANDOFF_BYTES_PER_RANK + LIFECYCLE_BYTES_PER_RANK;
        const MAX_MESSAGES: usize = HANDOFF_MESSAGES_PER_RANK + LIFECYCLE_MESSAGES_PER_RANK;
        let mc = global_collector();
        fill_unreserved(&mc, 1, 0);
        let len = handoff_bundle(0, 64 << 10).len();
        let mut held = 0usize;
        let mut refused = None;
        for id in 0..2 * (MAX_BYTES / len) as u32 + 2 {
            match mc.add_message_outcome(1, handoff_bundle(id, 64 << 10)) {
                SubmitOutcome::Accepted => held += len,
                outcome => {
                    refused = Some(outcome);
                    break;
                }
            }
        }
        let free = {
            let buffers = mc.buffers.read().unwrap();
            MAX_BYTES_PER_RANK - buffers[&1].bytes
        };
        eprintln!("REACH handoff-bound held={held} refused={refused:?} free={free}");
        assert!(
            refused == Some(SubmitOutcome::Filtered(Refusal::ShareFull(Share::Handoff)))
                && held <= MAX_BYTES
                && held + len > MAX_BYTES,
            "HANDOFF-BOUND: handoffs held {held} bytes of the reserve, refused {refused:?}"
        );
        assert!(
            free >= SEAL_BYTES_HELD
                + OTHER_SEAL_BYTES_HELD
                + UNVERIFIED_BYTES_PER_RANK
                + VERIFIED_HEADER_BYTES_PER_RANK,
            "HANDOFF-BOUND: {free} bytes left for headers and storage epoch proofs"
        );
        assert_eq!(
            mc.add_message_outcome(1, shard_bundle(0x11, 5, 0, 1)),
            SubmitOutcome::Accepted,
            "HANDOFF-BOUND: a shard header refused beside full handoffs"
        );
        // By count: small handoffs stop at their part's count.
        fill_unreserved(&mc, 2, 1 << 20);
        let taken = (0..MAX_MESSAGES as u32 + 8)
            .take_while(|id| {
                mc.add_message_outcome(2, handoff_bundle(*id, 64)) == SubmitOutcome::Accepted
            })
            .count();
        assert_eq!(
            taken, MAX_MESSAGES,
            "HANDOFF-BOUND: {taken} small handoffs held in the reserve"
        );
    }

    /// A committee handoff leaving the reserve frees its part: with the
    /// room outside the reserve still full, removing the held handoffs
    /// lets a new one in. A part that kept them would refuse handoffs for
    /// the rank's life, and ranks have stalled for 10 to 25 minutes.
    #[test]
    fn a_handoff_leaving_the_reserve_frees_its_part() {
        let mc = global_collector();
        let next = fill_unreserved(&mc, 1, 0);
        let mut held = Vec::new();
        let refused = (0..HANDOFF_MESSAGES_PER_RANK as u32 + 8).find_map(|id| {
            let data = handoff_bundle(id, 64 << 10);
            match mc.add_message_outcome(1, data.clone()) {
                SubmitOutcome::Accepted => {
                    held.push(data);
                    None
                }
                outcome => Some(outcome),
            }
        });
        assert_eq!(
            refused,
            Some(SubmitOutcome::Filtered(Refusal::ShareFull(Share::Handoff))),
            "premise: handoffs fill their part of the reserve"
        );
        mc.remove(&held);
        let mut other = vec![0u8; 4096];
        other[..4].copy_from_slice(&next.to_be_bytes());
        assert_eq!(
            mc.add_message_outcome(1, other),
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Unreserved)),
            "premise: the room outside the reserve stays full"
        );
        let handoff = mc.buffers.read().unwrap()[&1].shares.handoff;
        let outcome = mc.add_message_outcome(1, handoff_bundle(u32::MAX, 64 << 10));
        eprintln!(
            "REACH handoff-freed removed={} handoff={handoff:?} outcome={outcome:?}",
            held.len()
        );
        assert!(
            handoff == (0, 0) && outcome == SubmitOutcome::Accepted,
            "HANDOFF-FREED: {} handoffs removed left {handoff:?} held, a new one {outcome:?}",
            held.len()
        );
    }

    /// Only bundles of committee handoffs alone take the reserve: one
    /// bundled with another kind is refused like any other message once
    /// the room outside the reserve is full, so other requests cannot
    /// ride into the reserve beside a handoff.
    #[test]
    fn a_handoff_bundled_with_another_kind_takes_no_reserve() {
        use quil_execution::global_intrinsic::handoff::{
            TYPE_COMMITTEE_HANDOFF, TYPE_PRESENCE_REPORT,
        };
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let mc = global_collector();
        fill_unreserved(&mc, 1, 0);
        assert_eq!(
            mc.add_message_outcome(1, handoff_bundle(1, 4096)),
            SubmitOutcome::Accepted,
            "premise: a handoff alone takes the reserve"
        );
        let request = |inner_type_prefix: u32| {
            let mut inner_bytes = inner_type_prefix.to_be_bytes().to_vec();
            inner_bytes.resize(4096, 0);
            Some(CanonicalMessageRequest {
                inner_type_prefix,
                inner_bytes,
            })
        };
        let mixed = CanonicalMessageBundle {
            requests: vec![
                request(TYPE_COMMITTEE_HANDOFF),
                request(TYPE_PRESENCE_REPORT),
            ],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap();
        let outcome = mc.add_message_outcome(1, mixed);
        eprintln!("REACH handoff-mixed outcome={outcome:?}");
        assert_eq!(
            outcome,
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Unreserved)),
            "HANDOFF-MIXED: a handoff bundled with another kind took the reserve"
        );
    }

    /// The collector's line refusing submits over class shares names the
    /// first refusal since its previous line, with what that rank held by
    /// kind, beside its own refusal's rank. On 2026-11-29 a line named a
    /// rank seven past the one that refused committee handoffs, holding
    /// 7.1 MB, so what had filled the refused rank was not logged.
    #[test]
    fn the_share_full_line_names_the_first_refused_ranks_fill_by_kind() {
        #[derive(Clone, Default)]
        struct Lines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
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
            .without_time()
            .with_target(false)
            .with_writer(move || writer.clone())
            .finish();
        let fill_of = |messages: &[Vec<u8>]| {
            let mut shares = Shares::default();
            for data in messages {
                shares.add(&CollectedMessage::new(data.clone()));
            }
            shares.kinds
        };
        let state = |rank: u64, fill: Fill| ShareFullState {
            rank,
            share: Share::Unreserved,
            unreserved: (0, 0),
            handoff: (0, 0),
            fill,
            capacity: (0, 0),
            other_capacity: (0, 0),
            seals: Seals::default(),
            member: None,
            capacity_sender: None,
            sender: None,
            unverified: (0, 0),
            unverified_why: UnverifiedWhy::default(),
            unverified_sender: None,
        };
        let detail = || ShareFullDetail {
            seat: String::new(),
            refused_held: (0, 0),
        };
        let handoffs = fill_of(&[handoff_bundle(1, 100), handoff_bundle(2, 100)]);
        let header = fill_of(&[shard_bundle(0x11, 5, 0, 1)]);
        let mc = global_collector();
        let t0 = Instant::now();
        tracing::subscriber::with_default(subscriber, || {
            mc.note_share_full(t0, state(7, Fill::default()), detail);
            mc.note_share_full(t0 + Duration::from_secs(1), state(8, handoffs), detail);
            mc.note_share_full(
                t0 + Duration::from_secs(2),
                state(9, Fill::default()),
                detail,
            );
            let due = t0 + RANK_FULL_LOG_EVERY + Duration::from_secs(1);
            mc.note_share_full(due, state(15, header), detail);
        });
        let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
        let found: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("refusing submits over their class share"))
            .collect();
        eprintln!("REACH share-fill lines={}", found.len());
        assert_eq!(found.len(), 2, "premise: two lines: {text:?}");
        let handoff_len = handoff_bundle(1, 100).len();
        let header_len = shard_bundle(0x11, 5, 0, 1).len();
        assert!(
            found[1].contains(" first_rank=8 ")
                && (found[1].contains(" first_share=\"unreserved\" ")
                    || found[1].contains(" first_share=unreserved "))
                && found[1].contains(&format!(
                    " first_rank_fill=committee_handoff=2/{} ",
                    2 * handoff_len
                ))
                && found[1].contains(" rank=15 ")
                && found[1].contains(&format!(" rank_fill=shard=1/{header_len} ")),
            "SHARE-FILL: the line did not name the first refused rank's fill by kind: {}",
            found[1]
        );
    }

    /// One connected peer fills no more than its share of a shard mempool's
    /// rank, by count or by bytes: another peer's bundle and this node's own
    /// still go in, and a copy the peer already has held stays a duplicate.
    #[test]
    fn one_peer_cannot_fill_a_shard_mempools_rank() {
        let mc = MessageCollector::new();
        let by = |rank: u64, data: Vec<u8>, peer: &[u8]| {
            mc.add_message_outcome_by(rank, data, Provenance::Prover, peer)
        };
        let flooded = (0..MAX_MESSAGES_PER_RANK as u64)
            .filter(|i| by(1, i.to_be_bytes().to_vec(), b"flooder") == SubmitOutcome::Accepted)
            .count();
        let other = by(1, b"another peer's bundle".to_vec(), b"honest");
        let own = mc.add_message_outcome(1, b"this node's bundle".to_vec());
        assert!(
            flooded < MAX_MESSAGES_PER_RANK
                && other == SubmitOutcome::Accepted
                && own == SubmitOutcome::Accepted,
            "ONE PEER FILLED THE RANK by count: it held {flooded} of {MAX_MESSAGES_PER_RANK}, another peer's bundle got {other:?}, this node's {own:?}"
        );
        assert_eq!(
            by(1, 0u64.to_be_bytes().to_vec(), b"flooder"),
            SubmitOutcome::Duplicate,
            "a held copy resent by its peer over its share reads as a duplicate"
        );
        let mib = |i: u32| {
            let mut data = vec![0u8; 1 << 20];
            data[..4].copy_from_slice(&i.to_be_bytes());
            data
        };
        let ranks_mib = (MAX_BYTES_PER_RANK >> 20) as u32;
        let flooded = (0..ranks_mib)
            .filter(|i| by(2, mib(*i), b"flooder") == SubmitOutcome::Accepted)
            .count();
        let other = by(2, mib(ranks_mib), b"honest");
        assert!(
            flooded < ranks_mib as usize && other == SubmitOutcome::Accepted,
            "ONE PEER FILLED THE RANK by bytes: it held {flooded} MiB of {ranks_mib}, another peer's MiB got {other:?}"
        );
    }

    /// What a proposal had no room for is kept past its relay's carried share
    /// and its own collection's ageing, ahead of later arrivals, but not once
    /// finalized, nor past a rank's cap.
    #[test]
    fn deferred_bundles_are_kept_whole_up_to_a_ranks_cap() {
        const HELD: u32 = CARRIED_MESSAGES_PER_RELAY as u32 + 100;
        let mc = MessageCollector::new();
        let held: Vec<Vec<u8>> = (0..HELD)
            .map(|n| (0x8000_0000 | n).to_be_bytes().to_vec())
            .collect();
        for data in &held {
            let outcome =
                mc.add_message_outcome_by(1, data.clone(), Provenance::Prover, b"one relay");
            assert_eq!(outcome, SubmitOutcome::Accepted, "KEEP SETUP");
        }
        let (_, aged) = mc.collect_and_age(45);
        assert_eq!(aged.len(), held.len(), "KEEP SETUP: aged out");
        mc.mark_finalized(&held[..1]);
        assert!(mc.add_message(45, b"arrival".to_vec()));
        let kept = mc.keep_deferred(45, &held);
        assert!(
            !kept[0] && kept[1..].iter().all(|kept| *kept),
            "DEFERRED LOST: {} of {HELD} kept",
            kept.iter().filter(|kept| **kept).count()
        );
        let mut order = held[1..].to_vec();
        order.push(b"arrival".to_vec());
        assert!(mc.collect_for_rank(46) == order, "DEFERRED OUT OF ORDER");

        let mc = MessageCollector::new();
        let large = |n: u8| vec![n; MAX_BYTES_PER_RANK / 2];
        for (rank, n) in [(1, 0x81), (1, 0x82), (2, 0x83)] {
            assert!(mc.add_message(rank, large(n)), "KEEP SETUP");
        }
        mc.collect_and_age(45);
        let kept = mc.keep_deferred(45, &[large(0x81), large(0x82), large(0x83)]);
        assert_eq!(kept, [true, true, false], "CAP PASSED");
    }

    /// Bundles a proposal holds back stay charged to the peer that sent
    /// them where they are carried, whether the collection left them in
    /// their rank or just aged them out: to that peer's carried share,
    /// which keeps its newest, and not to the share its own arrivals there
    /// take, so its next bundle and another peer's still go in.
    #[test]
    fn carried_bundles_take_their_relays_carried_share() {
        let mc = MessageCollector::new();
        let by = |rank: u64, data: Vec<u8>, peer: &[u8]| {
            mc.add_message_outcome_by(rank, data, Provenance::Prover, peer)
        };
        let fill = |rank: u64, tag: u8| -> Vec<Vec<u8>> {
            let mut held = Vec::new();
            for i in 0..=SENDER_MESSAGES_PER_RANK as u32 {
                let mut data = vec![tag];
                data.extend_from_slice(&i.to_be_bytes());
                if by(rank, data.clone(), b"held") == SubmitOutcome::Accepted {
                    held.push(data);
                }
            }
            held
        };
        let next = |rank: u64, tag: u8| by(rank, vec![tag, 0xff], b"held");
        let held = fill(1, 1);
        assert!(
            held.len() == SENDER_MESSAGES_PER_RANK && next(1, 1) != SubmitOutcome::Accepted,
            "CARRY SETUP: the peer holds {} of its share {SENDER_MESSAGES_PER_RANK} at rank 1",
            held.len()
        );
        mc.carry_forward(2, &held);
        let kept = mc.pending_count(2);
        let carried = next(2, 1);
        let other = by(2, b"another peer's bundle".to_vec(), b"honest");
        assert!(
            kept == CARRIED_MESSAGES_PER_RELAY
                && carried == SubmitOutcome::Accepted
                && other == SubmitOutcome::Accepted,
            "CARRIED SHARE LOST: {kept} of the peer's {} carried bundles kept (its carried share \
             {CARRIED_MESSAGES_PER_RELAY}), its next bundle got {carried:?}, another peer's {other:?}",
            held.len()
        );
        assert_eq!(
            oldest_held(&mc, 2, &held),
            Some(held.len() - CARRIED_MESSAGES_PER_RELAY),
            "OLDEST CARRIED KEPT: the oldest of the peer's {} carried bundles kept",
            held.len()
        );
        let held = fill(20, 2);
        let aged_at = 20 + RETENTION_WINDOW + 1;
        assert_eq!(
            mc.collect_for_rank(aged_at).len(),
            held.len() + CARRIED_MESSAGES_PER_RELAY + 2
        );
        assert_eq!(
            mc.total_pending(),
            0,
            "CARRY SETUP: the collection aged nothing out"
        );
        mc.carry_forward(aged_at, &held);
        let kept = mc.pending_count(aged_at);
        let carried = next(aged_at, 2);
        assert!(
            kept == CARRIED_MESSAGES_PER_RELAY && carried == SubmitOutcome::Accepted,
            "AGED CARRIED SHARE LOST: {kept} of the peer's {} carried aged bundles kept (its carried \
             share {CARRIED_MESSAGES_PER_RELAY}), its next bundle got {carried:?}",
            held.len()
        );
    }

    /// Hold `per` small bundles from each of `relays` relays at `rank`, each
    /// relay's in turn, and return them oldest first.
    fn hold_from_relays(mc: &MessageCollector, rank: u64, relays: u8, per: usize) -> Vec<Vec<u8>> {
        let mut held = Vec::new();
        for relay in 0..relays {
            for i in 0..per as u32 {
                let mut data = vec![0xca, relay];
                data.extend_from_slice(&i.to_be_bytes());
                assert_eq!(
                    mc.add_message_outcome_by(
                        rank,
                        data.clone(),
                        Provenance::Prover,
                        &[b'r', relay]
                    ),
                    SubmitOutcome::Accepted,
                    "CARRY SETUP: relay {relay}'s bundle {i} at rank {rank}"
                );
                held.push(data);
            }
        }
        held
    }

    /// The index in `held` of the oldest bundle `rank` holds.
    fn oldest_held(mc: &MessageCollector, rank: u64, held: &[Vec<u8>]) -> Option<usize> {
        let keys: HashMap<[u8; 32], usize> = held
            .iter()
            .enumerate()
            .map(|(i, data)| (message_key(data), i))
            .collect();
        mc.buffers.read().unwrap()[&rank]
            .seen
            .keys()
            .filter_map(|key| keys.get(key).copied())
            .min()
    }

    /// Relays each within their carried share together keep no more of a
    /// rank than its carried total, its newest.
    #[test]
    fn carried_bundles_of_all_relays_keep_the_rank_total() {
        let mc = MessageCollector::new();
        let relays = (CARRIED_MESSAGES_PER_RANK / CARRIED_MESSAGES_PER_RELAY + 8) as u8;
        let held = hold_from_relays(&mc, 1, relays, CARRIED_MESSAGES_PER_RELAY);
        mc.carry_forward(2, &held);
        let kept = mc.pending_count(2);
        assert_eq!(
            kept,
            CARRIED_MESSAGES_PER_RANK,
            "CARRIED TOTAL UNBOUND: {kept} of {} bundles {relays} relays carried kept (the rank's carried \
             total {CARRIED_MESSAGES_PER_RANK})",
            held.len()
        );
        assert_eq!(
            oldest_held(&mc, 2, &held),
            Some(held.len() - CARRIED_MESSAGES_PER_RANK),
            "OLDEST CARRIED KEPT: the oldest of {} bundles {relays} relays carried kept",
            held.len()
        );
    }

    /// A proposal carries the bundles it leaves to other shards, then, at
    /// the same rank, those its proof-verification budget holds back. A
    /// relay past its carried share loses its oldest, the first the
    /// collector took, wherever a carry files them: here its routed-away
    /// junk fills its carried share before its proof-held bundles arrive,
    /// and the junk leaves first.
    #[test]
    fn a_carry_keeps_its_carried_bundles_age() {
        let mc = MessageCollector::new();
        let bundles = |tag: u8, n: usize| -> Vec<Vec<u8>> {
            (0..n as u32)
                .map(|i| [vec![tag], i.to_be_bytes().to_vec()].concat())
                .collect()
        };
        let junk = bundles(0xa0, CARRIED_MESSAGES_PER_RELAY);
        let held = bundles(0xa1, 8);
        for data in junk.iter().chain(&held) {
            assert_eq!(
                mc.add_message_outcome_by(1, data.clone(), Provenance::Prover, b"relay"),
                SubmitOutcome::Accepted,
                "CARRY SETUP: a bundle at rank 1"
            );
        }
        mc.carry_forward(2, &junk);
        assert_eq!(
            mc.pending_count(2),
            CARRIED_MESSAGES_PER_RELAY,
            "CARRY SETUP: the junk fills the relay's carried share at rank 2"
        );
        mc.carry_forward(2, &held);
        let kept = |set: &[Vec<u8>]| {
            let buffers = mc.buffers.read().unwrap();
            set.iter()
                .filter(|data| buffers[&2].seen.contains_key(&message_key(data)))
                .count()
        };
        let (held_kept, junk_kept) = (kept(&held), kept(&junk));
        assert!(
            held_kept == held.len() && junk_kept == junk.len() - held.len(),
            "CARRY RENUMBERED AGE: {held_kept} of the relay's {} proof-held bundles and {junk_kept} \
             of its {} older routed-away ones kept at rank 2 (its carried share \
             {CARRIED_MESSAGES_PER_RELAY})",
            held.len(),
            junk.len()
        );
        assert_eq!(
            oldest_held(&mc, 2, &junk),
            Some(held.len()),
            "OLDEST CARRIED KEPT: the relay's oldest routed-away bundles stayed"
        );
    }

    /// Past a relay's carried share its verified bundles leave after every
    /// unverified one, the oldest first among themselves. A bundle keeps its
    /// mark through a later carry that does not give it and through a
    /// rebase; one that only replays proofs shorter bundles hold has none.
    #[test]
    fn verified_carried_bundles_leave_last_and_oldest_first() {
        let mc = MessageCollector::new();
        let held = hold_from_relays(&mc, 1, 1, CARRIED_MESSAGES_PER_RELAY);
        // The four oldest: a replay of two of the next ones' proofs, then
        // three bundles of a proof each.
        let proofs = [
            vec![[1; 32], [3; 32]],
            vec![[1; 32]],
            vec![[3; 32]],
            vec![[4; 32]],
        ];
        mc.carry_forward_proven(2, &held, &proofs);
        mc.carry_forward(3, &held);
        let mut sent = 0u32;
        let mut junk = |rank: u64, n: usize| -> Vec<Vec<u8>> {
            (0..n)
                .map(|_| {
                    sent += 1;
                    let data = [vec![0xcd], sent.to_be_bytes().to_vec()].concat();
                    assert_eq!(
                        mc.add_message_outcome_by(rank, data.clone(), Provenance::Prover, b"r\x00"),
                        SubmitOutcome::Accepted,
                        "CARRY SETUP: junk {sent} at rank {rank}"
                    );
                    data
                })
                .collect()
        };
        let kept = || [0, 1, 2, 3].map(|i| mc.holds(&held[i]));
        let more = junk(4, 1);
        mc.carry_forward(4, &more);
        mc.rebase_ranks();
        assert_eq!(
            kept(),
            [false, true, true, true],
            "VERIFIED LEFT FIRST: the replay, then the three verified, on a rebase"
        );
        let more = junk(5, CARRIED_MESSAGES_PER_RELAY);
        let mut all = held[1..].to_vec();
        all.extend(more);
        mc.carry_forward(5, &all);
        assert_eq!(
            kept(),
            [false, true, true, true],
            "VERIFIED LEFT FIRST: a full share of newer junk"
        );
        // As many verified bundles as the share holds: the oldest goes.
        let newer: Vec<Vec<u8>> = junk(6, CARRIED_MESSAGES_PER_RELAY - 2);
        let mut all = held[1..4].to_vec();
        all.extend(newer);
        let proofs: Vec<Vec<[u8; 32]>> = (1..=all.len() as u32)
            .map(|i| vec![sha256(&i.to_be_bytes())])
            .collect();
        mc.carry_forward_proven(6, &all, &proofs);
        assert_eq!(
            kept(),
            [false, false, true, true],
            "VERIFIED OUT OF ORDER: one verified bundle past the share"
        );
    }

    /// Proofs are public once sent, so nine of them make 511 distinct
    /// bundles for free. Those rank no more records than there are proofs,
    /// with the lone copies among them or not.
    #[test]
    fn bundles_of_the_same_proofs_rank_no_more_records_than_proofs() {
        const PROOFS: u8 = 9;
        for shortest in [1, 2] {
            let sets: Vec<Vec<[u8; 32]>> = (1u32..1 << PROOFS)
                .filter(|set| set.count_ones() >= shortest)
                .map(|set| {
                    (0..PROOFS)
                        .filter(|i| set >> i & 1 == 1)
                        .map(|i| [i + 1; 32])
                        .collect()
                })
                .collect();
            let mc = MessageCollector::new();
            let held = hold_from_relays(&mc, 1, 1, sets.len());
            mc.carry_forward_proven(2, &held, &sets);
            assert_eq!(mc.pending_count(2), held.len(), "CARRY SETUP: all carried");
            let ranked = mc.buffers.read().unwrap()[&2].carried_verified().len();
            assert!(
                (1..=PROOFS as usize).contains(&ranked),
                "REPLAYS RANKED: {ranked} of {} bundles of {PROOFS} proofs, the shortest of \
                 {shortest}, rank as verified",
                held.len()
            );
        }
    }

    /// A bundle whose every proof is its own leaves after those that add one
    /// proof to others already ranked: such a chain costs its maker one
    /// proof a bundle, while each bundle holds the bytes of all before it.
    #[test]
    fn a_chain_of_replayed_proofs_does_not_evict_a_lone_proof() {
        let mib = 1usize << 20;
        let per = SENDER_BYTES_PER_RANK / mib;
        let mc = MessageCollector::new();
        let mut held = Vec::new();
        for rank in 1..=3u64 {
            for i in 0..per as u32 {
                let mut data = vec![0xce, rank as u8];
                data.extend_from_slice(&i.to_be_bytes());
                data.resize(mib, 0xce);
                assert_eq!(
                    mc.add_message_outcome_by(rank, data.clone(), Provenance::Prover, b"relay"),
                    SubmitOutcome::Accepted,
                    "CARRY SETUP: bundle {i} at rank {rank}"
                );
                held.push(data);
            }
        }
        // The oldest holds a proof of its own, the next ones a chain.
        let proofs: Vec<Vec<[u8; 32]>> = (0..held.len() as u8)
            .map(|last| match last {
                0 => vec![[0xff; 32]],
                _ => (1..=last).map(|i| [i; 32]).collect(),
            })
            .collect();
        mc.carry_forward_proven(4, &held, &proofs);
        assert!(
            mc.pending_count(4) < held.len(),
            "CARRY SETUP: the relay's carried bytes evicted"
        );
        assert!(
            mc.holds(&held[0]),
            "LONE PROOF EVICTED by a chain of bundles that replay each other's proofs"
        );
    }

    /// One relay's carried records keep no more than its carried bytes,
    /// though each rank they came from held them within its share.
    #[test]
    fn a_relays_carried_bytes_keep_its_newest() {
        let mib = 1usize << 20;
        let per = SENDER_BYTES_PER_RANK / mib;
        let mc = MessageCollector::new();
        let mut held = Vec::new();
        for rank in 1..=3u64 {
            for i in 0..per as u32 {
                let mut data = vec![0xcb, rank as u8];
                data.extend_from_slice(&i.to_be_bytes());
                data.resize(mib, 0xcb);
                assert_eq!(
                    mc.add_message_outcome_by(rank, data.clone(), Provenance::Prover, b"relay"),
                    SubmitOutcome::Accepted,
                    "CARRY SETUP: bundle {i} at rank {rank}"
                );
                held.push(data);
            }
        }
        mc.carry_forward(4, &held);
        let kept = mc.pending_count(4);
        assert_eq!(
            kept,
            CARRIED_BYTES_PER_RELAY / mib,
            "CARRIED BYTES UNBOUND: {kept} of the relay's {} carried 1 MiB bundles kept (its carried \
             bytes {} MiB)",
            held.len(),
            CARRIED_BYTES_PER_RELAY / mib
        );
        assert_eq!(
            oldest_held(&mc, 4, &held),
            Some(held.len() - CARRIED_BYTES_PER_RELAY / mib),
            "OLDEST CARRIED KEPT: the oldest of the relay's {} carried bundles kept",
            held.len()
        );
    }

    /// Ranks merged on a rebase keep no more carried records than one rank
    /// may: each within its relay's carried share apart, together they are
    /// over it.
    #[test]
    fn a_rebase_keeps_the_carried_shares() {
        let mc = MessageCollector::new();
        let first = hold_from_relays(&mc, 1, 1, CARRIED_MESSAGES_PER_RELAY);
        mc.carry_forward(5, &first);
        let mut second = Vec::new();
        for i in 0..CARRIED_MESSAGES_PER_RELAY as u32 {
            let mut data = vec![0xcc];
            data.extend_from_slice(&i.to_be_bytes());
            assert_eq!(
                mc.add_message_outcome_by(2, data.clone(), Provenance::Prover, b"r\x00"),
                SubmitOutcome::Accepted,
                "CARRY SETUP: bundle {i} at rank 2"
            );
            second.push(data);
        }
        mc.carry_forward(6, &second);
        assert_eq!(
            (mc.pending_count(5), mc.pending_count(6)),
            (CARRIED_MESSAGES_PER_RELAY, CARRIED_MESSAGES_PER_RELAY),
            "CARRY SETUP: carried apart"
        );
        mc.rebase_ranks();
        let kept = mc.pending_count(0);
        assert_eq!(
            kept,
            CARRIED_MESSAGES_PER_RELAY,
            "REBASE UNEVICTED: {kept} of the relay's {} carried bundles kept at rank 0 (its carried share \
             {CARRIED_MESSAGES_PER_RELAY})",
            2 * CARRIED_MESSAGES_PER_RELAY
        );
        assert_eq!(
            oldest_held(&mc, 0, &second),
            Some(0),
            "OLDEST CARRIED KEPT: the relay's later carried bundles left on a rebase"
        );
    }

    /// The carried share bundles keep ends with them: once they are
    /// finalized, or left uncarried until they age out, as many of the same
    /// peer's bundles carried to their rank all stay.
    #[test]
    fn a_carried_share_ends_with_its_bundles() {
        let mc = MessageCollector::new();
        let by = |rank: u64, data: Vec<u8>| {
            mc.add_message_outcome_by(rank, data, Provenance::Prover, b"held")
        };
        let fill = |rank: u64, tag: u8, n: usize| -> Vec<Vec<u8>> {
            (0..n as u32)
                .map(|i| [vec![tag], i.to_be_bytes().to_vec()].concat())
                .filter(|data| by(rank, data.clone()) == SubmitOutcome::Accepted)
                .collect()
        };
        let held = fill(1, 1, CARRIED_MESSAGES_PER_RELAY);
        mc.carry_forward(2, &held);
        assert_eq!(
            mc.pending_count(2),
            CARRIED_MESSAGES_PER_RELAY,
            "CARRY SETUP: the peer's carried share at rank 2"
        );
        mc.mark_finalized(&held);
        let fresh = fill(3, 3, CARRIED_MESSAGES_PER_RELAY);
        let before = mc.pending_count(2);
        mc.carry_forward(2, &fresh);
        let after = mc.pending_count(2);
        assert_eq!(
            after,
            before + fresh.len(),
            "FINALIZED SHARE KEPT: {} of the peer's next {} bundles carried after its carried ones were finalized stayed",
            after.saturating_sub(before),
            fresh.len()
        );
        let held = fill(20, 2, CARRIED_MESSAGES_PER_RELAY);
        mc.carry_forward(21, &held);
        let aged_at = 21 + RETENTION_WINDOW + 1;
        mc.collect_for_rank(aged_at);
        let fresh = fill(aged_at, 4, CARRIED_MESSAGES_PER_RELAY);
        let before = mc.pending_count(21);
        mc.carry_forward(21, &fresh);
        let after = mc.pending_count(21);
        assert_eq!(
            after,
            before + fresh.len(),
            "AGED SHARE KEPT: {} of the peer's next {} bundles carried after its carried ones aged out uncarried stayed",
            after.saturating_sub(before),
            fresh.len()
        );
    }

    /// Confidential bundles one publisher sends through an honest peer,
    /// routed to another shard and carried here until their fallback, are
    /// not checked for proofs on the way. They must not hold that peer's
    /// share of the rank they are carried to: its next bundle, the first it
    /// delivers there, still goes in.
    #[test]
    fn carried_bundles_leave_their_relays_first_delivery() {
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let junk = |i: u32| {
            let tp = quil_execution::token_engine::TYPE_LATTICE_TRANSACTION;
            let mut inner = tp.to_be_bytes().to_vec();
            inner.extend_from_slice(b"QCT3TX\0\x02");
            inner.extend_from_slice(&[1; 32]);
            inner.extend_from_slice(&quil_execution::domains::QUIL_TOKEN);
            inner.extend_from_slice(&i.to_be_bytes());
            CanonicalMessageBundle {
                requests: vec![Some(CanonicalMessageRequest {
                    inner_type_prefix: tp,
                    inner_bytes: inner,
                })],
                timestamp: 1,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let mc = MessageCollector::new();
        let by = |rank: u64, data: Vec<u8>| {
            mc.add_message_outcome_by(rank, data, Provenance::Prover, b"relay")
        };
        let held: Vec<Vec<u8>> = (0..=SENDER_MESSAGES_PER_RANK as u32)
            .map(junk)
            .filter(|data| by(1, data.clone()) == SubmitOutcome::Accepted)
            .collect();
        assert_eq!(
            held.len(),
            SENDER_MESSAGES_PER_RANK,
            "CARRY SETUP: the relay's junk filled its share"
        );
        mc.carry_forward(2, &held);
        assert!(mc.pending_count(2) > 0, "CARRY SETUP: nothing was carried");
        let first = by(2, b"the relay's first delivery at rank 2".to_vec());
        assert_eq!(
            first,
            SubmitOutcome::Accepted,
            "RELAY SHARE HELD BY CARRIED: {} carried junk bundles refused the relay's first delivery",
            mc.pending_count(2)
        );
    }

    /// Bundles several relays delivered, each within its share of a rank,
    /// carried on together must leave the rank they are carried to room for
    /// what arrives there: carried until their fallback, they would refuse
    /// every other peer's bundle for the whole hold. Here eight relays fill
    /// rank 1 with 1 MiB bundles and all of them are carried to rank 2,
    /// which keeps the newest of them up to its carried total and still
    /// takes four other peers' full shares.
    #[test]
    fn carried_bundles_of_many_relays_leave_their_rank_room() {
        let mc = MessageCollector::new();
        let mib = 1usize << 20;
        // A relay's share of a rank's arrivals: an eighth of its bytes.
        let share = MAX_BYTES_PER_RANK / 8;
        let relays = (MAX_BYTES_PER_RANK / share) as u8;
        let mut held = Vec::new();
        for relay in 0..relays {
            for i in 0..(share / mib) as u8 {
                let mut data = vec![0xc0, relay, i];
                data.resize(mib, 0xc0);
                let outcome =
                    mc.add_message_outcome_by(1, data.clone(), Provenance::Prover, &[b'r', relay]);
                assert_eq!(
                    outcome,
                    SubmitOutcome::Accepted,
                    "CARRY SETUP: relay {relay}'s bundle {i} at rank 1"
                );
                held.push(data);
            }
        }
        mc.carry_forward(2, &held);
        let carried = mc.pending_count(2);
        let carried_bytes = mc.buffers.read().unwrap()[&2].bytes;
        assert!(carried > 0, "CARRY SETUP: nothing was carried");
        let arrival = |peer: u8, i: u8| {
            let mut data = vec![0xc1, peer, i];
            data.resize(mib, 0xc1);
            mc.add_message_outcome_by(2, data, Provenance::Prover, &[b'a', peer])
        };
        let other = arrival(0, 0);
        assert_eq!(
            other,
            SubmitOutcome::Accepted,
            "RANK FILLED BY CARRIED: {carried} bundles of {relays} relays carried to rank 2 refused \
             another peer's bundle"
        );
        assert_eq!(
            carried_bytes,
            CARRIED_BYTES_PER_RANK,
            "RANK CARRIED BYTES OFF: {} MiB of the {} MiB carried kept at rank 2 (its carried total \
             {} MiB)",
            carried_bytes / mib,
            held.len(),
            CARRIED_BYTES_PER_RANK / mib
        );
        assert_eq!(
            oldest_held(&mc, 2, &held),
            Some(held.len() - CARRIED_BYTES_PER_RANK / mib),
            "OLDEST CARRIED KEPT: the oldest of {} bundles {relays} relays carried kept",
            held.len()
        );
        let refused: Vec<(u8, u8)> = (0..4u8)
            .flat_map(|peer| (0..(share / mib) as u8).map(move |i| (peer, i)))
            .skip(1)
            .filter(|&(peer, i)| arrival(peer, i) != SubmitOutcome::Accepted)
            .collect();
        assert!(
            refused.is_empty(),
            "RANK FILLED BY CARRIED: of four peers' full shares ({} MiB each) at rank 2 beside \
             its carried total, (peer, bundle) {refused:?} refused",
            share / mib
        );
    }

    /// The room a carry checks is for the held copy's bytes, which are what
    /// moves: a copy that does not fit stays where it is held, and nothing
    /// that arrived at the rank it is carried to is lost to it.
    #[test]
    fn a_carry_checks_the_held_copys_length() {
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let mib = 1usize << 20;
        let tp = quil_execution::token_engine::TYPE_LATTICE_TRANSACTION;
        let bundle = |timestamp: i64| {
            CanonicalMessageBundle {
                requests: vec![Some(CanonicalMessageRequest {
                    inner_type_prefix: tp,
                    inner_bytes: [tp.to_be_bytes().to_vec(), vec![7; 2 * mib]].concat(),
                })],
                timestamp,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        // A proposal carries the same requests, stamped later.
        let (held, carried) = (bundle(1), bundle(2));
        assert!(
            message_key(&held) == message_key(&carried),
            "CARRY SETUP: the two copies have different keys"
        );
        let mc = MessageCollector::new();
        assert_eq!(mc.add_message_outcome(1, held), SubmitOutcome::Accepted);
        let fillers = MAX_BYTES_PER_RANK / mib - 1;
        for i in 0..fillers {
            let mut data = vec![0xc2];
            data.extend_from_slice(&(i as u32).to_be_bytes());
            data.resize(mib, 0xc2);
            assert_eq!(
                mc.add_message_outcome(2, data),
                SubmitOutcome::Accepted,
                "CARRY SETUP: filler {i} at rank 2"
            );
        }
        let before = mc.pending_totals();
        mc.carry_forward(2, &[carried]);
        assert!(
            mc.pending_totals() == before && mc.pending_count(1) == 1,
            "HELD LENGTH UNCHECKED: a held copy over 2 MiB carried into a rank {} MiB short of \
             full: held (messages, bytes) {before:?} before, {:?} after, {} left at rank 1",
            MAX_BYTES_PER_RANK / mib - fillers,
            mc.pending_totals(),
            mc.pending_count(1)
        );
        // Into an empty rank the same copy moves.
        mc.carry_forward(3, &[bundle(3)]);
        assert_eq!((mc.pending_count(1), mc.pending_count(3)), (0, 1));
    }

    /// A held copy with signers added from another copy is the same sender's
    /// message: the union keeps its sender's share, its mark and how it came
    /// in, as it takes the held copy's place or is filed itself.
    #[test]
    fn a_signers_union_keeps_its_senders_record() {
        let mut held = CollectedMessage::new(b"held copy".to_vec());
        held.rank_sender = sender_share(Sender::Peer(b"peer"));
        held.prover = false;
        held.vouched = true;
        held.deferred = true;
        held.halted_at = Some(Instant::now());
        let union = held.with_signers(b"held copy with more signers".to_vec());
        assert!(
            union.rank_sender == held.rank_sender
                && !union.prover
                && union.vouched
                && union.deferred
                && union.halted_at == held.halted_at,
            "UNION RECORD LOST: sender kept {}, prover {}, vouched {}, deferred {}, halted {:?}",
            union.rank_sender == held.rank_sender,
            union.prover,
            union.vouched,
            union.deferred,
            union.halted_at
        );
    }

    /// The time a message was collected while halted stays with it through a
    /// carry, a second mark and the collection that prunes it, and only a
    /// message so marked is ever dropped by it.
    #[test]
    fn the_time_of_a_message_collected_while_halted_stays_with_it() {
        let mc = MessageCollector::new();
        let (marked, plain) = (b"collected while halted".to_vec(), b"any other".to_vec());
        assert!(mc.add_message(1, marked.clone()) && mc.add_message(1, plain.clone()));
        let at = Instant::now();
        let bound = Duration::from_secs(60);
        mc.mark_halted(&marked, at);
        mc.mark_halted(&marked, at + bound);
        mc.carry_forward(2, &[marked.clone(), plain.clone()]);
        // Pruned by this collection, then filed again by its turn.
        let (_, aged) = mc.collect_and_age(100);
        assert_eq!(aged.len(), 2, "setup: both aged out");
        mc.carry_forward(100, &[marked.clone(), plain.clone()]);
        let early = mc.drop_halted(at + bound - Duration::from_secs(1), bound);
        assert!(early.is_empty(), "DROPPED EARLY: {early:?}");
        assert_eq!(
            mc.drop_halted(at + bound, bound),
            vec![(marked, bound)],
            "HALT TIME LOST"
        );
        assert_eq!(mc.collect_for_rank(100), vec![plain]);
    }

    /// A peer's bundle bigger than its byte share of a rank (gossip carries
    /// up to 16 MiB) goes in while the peer holds nothing there, and the
    /// share still bounds what follows it: no bundle is refused at every
    /// rank.
    #[test]
    fn a_bundle_over_a_peers_byte_share_goes_in_alone() {
        let mc = MessageCollector::new();
        let big = |i: u8| vec![i; 12 << 20];
        let by = |data: Vec<u8>| mc.add_message_outcome_by(1, data, Provenance::Prover, b"peer");
        let first = by(big(1));
        let second = by(big(2));
        assert!(
            first == SubmitOutcome::Accepted
                && second == SubmitOutcome::Filtered(Refusal::RankFull),
            "BIG RELAYED BUNDLE REFUSED: a 12 MiB bundle from a peer holding nothing got {first:?}, a second one {second:?}"
        );
    }

    /// A peer's bundle over what gossip carries, 16 MiB, never goes in, even
    /// while the peer holds nothing in the rank: a share's room for one
    /// bundle over its bytes is for a bundle a submission topic can carry.
    #[test]
    fn a_peers_share_takes_no_bundle_over_what_gossip_carries() {
        let mc = MessageCollector::new();
        let over = vec![1u8; quil_p2p::protocol::MAX_MESSAGE_SIZE + 1];
        let outcome = mc.add_message_outcome_by(1, over, Provenance::Prover, b"peer");
        assert!(
            outcome == SubmitOutcome::Filtered(Refusal::RankFull),
            "BUNDLE OVER WHAT GOSSIP CARRIES TAKEN: a 16 MiB and one byte bundle from a peer holding nothing got {outcome:?}"
        );
    }

    /// A peer refused over its share of a rank has its bundles taken by the
    /// next rank: a share is per rank, not a ban.
    #[test]
    fn the_next_rank_takes_a_refused_peers_bundles() {
        let mc = MessageCollector::new();
        let by = |rank: u64, i: u64| {
            mc.add_message_outcome_by(rank, i.to_be_bytes().to_vec(), Provenance::Prover, b"peer")
        };
        let share = SENDER_MESSAGES_PER_RANK as u64;
        let held = (0..share)
            .filter(|i| by(1, *i) == SubmitOutcome::Accepted)
            .count();
        let refused = by(1, share);
        let next = by(2, share);
        assert!(
            held == SENDER_MESSAGES_PER_RANK
                && refused == SubmitOutcome::Filtered(Refusal::RankFull)
                && next == SubmitOutcome::Accepted,
            "REFUSED PEER STAYS REFUSED: it held {held} of {share}, its next bundle got {refused:?} at the full rank and {next:?} at the next"
        );
    }

    /// A message leaving a rank frees its place in its peer's share there.
    #[test]
    fn a_removed_message_frees_its_peers_share() {
        let mc = MessageCollector::new();
        let by = |i: u64| {
            mc.add_message_outcome_by(1, i.to_be_bytes().to_vec(), Provenance::Prover, b"peer")
        };
        let share = SENDER_MESSAGES_PER_RANK as u64;
        let held = (0..share)
            .filter(|i| by(*i) == SubmitOutcome::Accepted)
            .count();
        let refused = by(share);
        mc.remove(&[0u64.to_be_bytes().to_vec()]);
        let after = by(share);
        assert!(
            held == SENDER_MESSAGES_PER_RANK
                && refused == SubmitOutcome::Filtered(Refusal::RankFull)
                && after == SubmitOutcome::Accepted,
            "REMOVED MESSAGE KEPT ITS SHARE: it held {held} of {share}, its next bundle got {refused:?}, then {after:?} once one of its messages left"
        );
    }

    /// Capacity messages hold at most their share of a rank, about 20
    /// certificates of 800 KB, and a storage epoch proof and a shard header
    /// still go in beside them. On 2026-11-08 they filled every archive's
    /// rank buffer and shard headers were refused.
    #[test]
    fn capacity_messages_hold_at_most_their_share_of_a_rank() {
        let mc = global_collector();
        let accepted = (0..90u8)
            .filter(|member| {
                mc.add_message_outcome(1, capacity_bundle(*member, 1, 0, 800_000))
                    == SubmitOutcome::Accepted
            })
            .count();
        assert!(
            accepted <= 21,
            "class-share capacity-share: {accepted} capacity certificates of 800 KB held in one rank"
        );
        assert_eq!(
            mc.add_message_outcome(1, epoch_proof_bundle(200, 700_000)),
            SubmitOutcome::Accepted,
            "class-share reserved-room: a storage epoch proof refused beside capacity messages"
        );
        assert_eq!(
            mc.add_message_outcome(1, shard_bundle(0x11, 5, 0, 1)),
            SubmitOutcome::Accepted,
            "class-share reserved-room: a shard header refused beside capacity messages"
        );
    }

    /// Other messages filling a rank leave its reserved room to storage epoch
    /// proofs and shard headers.
    #[test]
    fn other_messages_leave_reserved_room_for_headers_and_storage_proofs() {
        let mc = global_collector();
        let refused = (0..70u32)
            .filter(|i| {
                let mut filler = vec![0u8; 1 << 20];
                filler[..4].copy_from_slice(&i.to_be_bytes());
                mc.add_message_outcome(1, filler)
                    == SubmitOutcome::Filtered(Refusal::ShareFull(Share::Unreserved))
            })
            .count();
        assert!(refused > 0, "70 MiB of other messages fill a rank");
        assert_eq!(
            mc.add_message_outcome(1, epoch_proof_bundle(200, 700_000)),
            SubmitOutcome::Accepted,
            "class-share reserved-room: a storage epoch proof refused once other messages filled the rank"
        );
        assert_eq!(
            mc.add_message_outcome(1, shard_bundle(0x11, 5, 0, 1)),
            SubmitOutcome::Accepted,
            "class-share reserved-room: a shard header refused once other messages filled the rank"
        );
        // One rank may hold both shares of storage epoch proofs in full, and
        // a flood beside them still leaves a shard header room.
        let mc = global_collector();
        // Each other sender is a peer of its own, each within its share
        // ([`SEAL_BYTES_PER_SENDER`]); the provers' proofs are this node's.
        let held = |ids: std::ops::RangeInclusive<u32>, provenance: Provenance| {
            ids.map(|id| (id, numbered_epoch_proof(id, 650_000)))
                .take_while(|(id, proof)| {
                    let outcome = match provenance {
                        Provenance::Other => mc.add_message_outcome_by(
                            1,
                            proof.clone(),
                            provenance,
                            &id.to_be_bytes(),
                        ),
                        Provenance::Prover => {
                            mc.add_message_outcome_from(1, proof.clone(), provenance)
                        }
                    };
                    outcome == SubmitOutcome::Accepted
                })
                .map(|(_, proof)| proof.len())
                .sum::<usize>()
        };
        let size = numbered_epoch_proof(0, 650_000).len();
        let provers = held(1..=40, Provenance::Prover);
        let others = held(101..=140, Provenance::Other);
        assert!(
            provers <= SEAL_BYTES_HELD
                && provers + size > SEAL_BYTES_HELD
                && others <= OTHER_SEAL_BYTES_HELD
                && others + size > OTHER_SEAL_BYTES_HELD,
            "class-share reserved-room: one rank held {provers} and {others} bytes of storage epoch proofs, not both shares"
        );
        // Other messages from 1 MiB down to 16 bytes, each size until one is
        // refused: all the room they may take, to the byte.
        let mut n = 0u32;
        let refused = std::iter::successors(Some(1usize << 20), |len| Some(len / 2))
            .take_while(|len| *len >= 16)
            .filter(|len| {
                (0..80).any(|_| {
                    n += 1;
                    let mut filler = vec![0u8; *len];
                    filler[..4].copy_from_slice(&n.to_be_bytes());
                    mc.add_message_outcome(1, filler)
                        == SubmitOutcome::Filtered(Refusal::ShareFull(Share::Unreserved))
                })
            })
            .count();
        assert_eq!(refused, 17, "other messages of every size fill the rank");
        assert_eq!(
            mc.add_message_outcome(1, shard_bundle(0x11, 5, 0, 1)),
            SubmitOutcome::Accepted,
            "class-share reserved-room: a shard header refused beside both shares of storage epoch proofs and a flood"
        );
    }

    /// One member's capacity messages hold at most its share of a rank; other
    /// members' still go in.
    #[test]
    fn one_member_holds_at_most_its_share_of_capacity_messages() {
        let mc = global_collector();
        let accepted = (0..10u8)
            .filter(|sector| {
                mc.add_message_outcome(1, capacity_bundle(7, *sector, 0, 800_000))
                    == SubmitOutcome::Accepted
            })
            .count();
        assert!(
            accepted <= 5,
            "class-share member-share: one member holds {accepted} certificates of 800 KB in one rank"
        );
        assert_eq!(
            mc.add_message_outcome(1, capacity_bundle(8, 0, 0, 800_000)),
            SubmitOutcome::Accepted,
            "another member's certificate is not refused for it"
        );
    }

    /// The capacity messages one sender delivers are charged to that
    /// sender's share: once they fill it, the member's own precommit still
    /// goes in.
    #[test]
    fn member_share_is_kept_per_sender() {
        let mc = global_collector();
        let held = (0..=CAPACITY_MESSAGES_PER_MEMBER as u8)
            .filter(|sector| {
                mc.add_message_outcome_from(
                    1,
                    capacity_bundle(7, *sector, 100, 0),
                    Provenance::Other,
                ) == SubmitOutcome::Accepted
            })
            .count();
        eprintln!("capacity messages held from one sender: {held}");
        assert_eq!(
            held, CAPACITY_MESSAGES_PER_MEMBER,
            "one sender is held to one share"
        );
        assert_eq!(
            mc.add_message_outcome(1, capacity_bundle(7, 200, 100, 0)),
            SubmitOutcome::Accepted,
            "class-share sender-share: another sender's share refused the member's own precommit"
        );
    }

    /// Each peer's capacity messages hold at most one share, precommits and
    /// certificates alike, and another peer's messages naming the same
    /// member still go in.
    #[test]
    fn each_sender_holds_at_most_one_share_per_member() {
        let mc = global_collector();
        let by = |peer: &[u8], data: Vec<u8>| {
            mc.add_message_outcome_by(1, data, Provenance::Other, peer)
        };
        let held = (0..=CAPACITY_MESSAGES_PER_MEMBER as u8)
            .filter(|sector| {
                let data = if sector % 2 == 0 {
                    capacity_bundle(7, *sector, 100, 0)
                } else {
                    capacity_bundle(7, *sector, 0, 64)
                };
                by(b"peer-a", data) == SubmitOutcome::Accepted
            })
            .count();
        eprintln!("capacity messages held from one sender: {held}");
        assert_eq!(
            held, CAPACITY_MESSAGES_PER_MEMBER,
            "one peer is held to one share"
        );
        // Nothing verified the member a message names: naming another gives
        // a sender no second share.
        assert_eq!(
            by(b"peer-a", capacity_bundle(8, 1, 100, 0)),
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Member)),
            "CAPACITY-SENDER-TOTAL: the same peer naming another member"
        );
        assert_eq!(
            by(b"peer-b", capacity_bundle(7, 200, 100, 0)),
            SubmitOutcome::Accepted,
            "class-share sender-share: one peer's share refused another peer's precommit naming the member"
        );
        assert_eq!(
            by(b"peer-b", capacity_bundle(7, 201, 0, 64)),
            SubmitOutcome::Accepted,
            "class-share sender-share: one peer's share refused another peer's certificate naming the member"
        );
    }

    /// A precommit signed again at a later frame is a copy of the one held; a
    /// precommit of another sector or member is not, and once the held copy
    /// leaves, the next goes in.
    #[test]
    fn a_precommit_signed_again_is_a_duplicate_of_the_one_held() {
        let mc = global_collector();
        let first = capacity_bundle(7, 1, 100, 0);
        let again = capacity_bundle(7, 1, 101, 0);
        assert_ne!(first, again);
        assert_eq!(
            mc.add_message_outcome(1, first.clone()),
            SubmitOutcome::Accepted
        );
        assert_eq!(
            mc.add_message_outcome(2, again.clone()),
            SubmitOutcome::Duplicate,
            "class-share precommit-copy: a precommit signed again is held beside the first"
        );
        assert_eq!(
            mc.add_message_outcome(2, capacity_bundle(7, 2, 101, 0)),
            SubmitOutcome::Accepted,
            "another sector's precommit"
        );
        assert_eq!(
            mc.add_message_outcome(2, capacity_bundle(8, 1, 101, 0)),
            SubmitOutcome::Accepted,
            "another member's precommit"
        );
        mc.remove(std::slice::from_ref(&first));
        assert_eq!(
            mc.add_message_outcome(2, again),
            SubmitOutcome::Accepted,
            "once the held copy leaves, the next goes in"
        );
    }

    /// A proposal takes storage epoch proofs ahead of capacity messages that
    /// arrived first, and capacity messages only up to their share.
    #[test]
    fn a_proposal_takes_storage_epoch_proofs_before_capacity_messages() {
        let mc = global_collector();
        let certificates: Vec<Vec<u8>> = (0..6u8)
            .map(|member| capacity_bundle(member, 1, 0, 800_000))
            .collect();
        let proofs = [
            epoch_proof_bundle(100, 700_000),
            epoch_proof_bundle(101, 700_000),
        ];
        for message in certificates.iter().chain(&proofs) {
            assert_eq!(
                mc.add_message_outcome(1, message.clone()),
                SubmitOutcome::Accepted
            );
        }
        let taken: Vec<Vec<u8>> = mc
            .snapshot_for_proposal(1, 8 << 20, 1000, None, &[])
            .unwrap()
            .into_iter()
            .map(|(data, _)| data)
            .collect();
        for proof in &proofs {
            assert!(
                taken.contains(proof),
                "class-share proofs-first: a storage epoch proof waits behind capacity messages"
            );
        }
        let capacity_bytes: usize = taken
            .iter()
            .filter(|data| certificates.contains(data))
            .map(Vec::len)
            .sum();
        assert!(
            capacity_bytes <= 2 << 20,
            "class-share proposal-share: a proposal takes {capacity_bytes} bytes of capacity messages"
        );
        assert!(capacity_bytes > 0, "capacity messages still ride");
    }

    /// What a proposal at `rank` takes of `certificates`, with `max_bytes`
    /// of room.
    fn certificates_taken(
        mc: &MessageCollector,
        rank: u64,
        max_bytes: usize,
        certificates: &[Vec<u8>],
    ) -> Vec<usize> {
        let taken: Vec<Vec<u8>> = mc
            .snapshot_for_proposal(rank, max_bytes, 1000, None, &[])
            .unwrap()
            .into_iter()
            .map(|(data, _)| data)
            .collect();
        let picked: Vec<usize> = (0..certificates.len())
            .filter(|&i| taken.contains(&certificates[i]))
            .collect();
        eprintln!("REACH capacity-order rank={rank} max_bytes={max_bytes} taken={picked:?}");
        picked
    }

    /// Capacity certificates at three ranks with room for two: a proposal
    /// takes the two oldest. Taken newest first, the oldest aged out of the
    /// collector untaken.
    #[test]
    fn a_proposal_takes_the_oldest_capacity_certificates_first() {
        let mc = global_collector();
        let certificates: Vec<Vec<u8>> = (1..=3u8)
            .map(|member| capacity_bundle(member, 1, 0, 800_000))
            .collect();
        for (rank, certificate) in (1..).zip(&certificates) {
            assert_eq!(
                mc.add_message_outcome(rank, certificate.clone()),
                SubmitOutcome::Accepted
            );
        }
        assert_eq!(
            certificates_taken(&mc, 3, 12 << 20, &certificates),
            [0, 1],
            "CAPACITY-NEWEST-FIRST: a proposal took later certificates over the oldest"
        );
    }

    /// A capacity certificate that full proposals passed over rides with
    /// the next one that has room, ahead of certificates that arrived after
    /// it.
    #[test]
    fn a_capacity_certificate_passed_over_rides_before_later_ones() {
        let mc = global_collector();
        let certificates: Vec<Vec<u8>> = (1..=4u8)
            .map(|member| capacity_bundle(member, 1, 0, 800_000))
            .collect();
        for (rank, certificate) in (1..).zip(&certificates) {
            assert_eq!(
                mc.add_message_outcome(rank, certificate.clone()),
                SubmitOutcome::Accepted
            );
            assert!(
                certificates_taken(&mc, rank, 500_000, &certificates).is_empty(),
                "a full proposal has no room for a certificate"
            );
        }
        assert_eq!(
            certificates_taken(&mc, 4, 12 << 20, &certificates),
            [0, 1],
            "CAPACITY-NEWEST-FIRST: a certificate passed over 4 times waited behind later ones"
        );
    }

    /// A rebase files every held message anew at rank 0, in rank order: a
    /// certificate held at a later rank than those that arrived after it
    /// stays the oldest, and rides first.
    #[test]
    fn a_rebase_keeps_the_oldest_capacity_certificate_first() {
        let mc = global_collector();
        let certificates: Vec<Vec<u8>> = (1..=3u8)
            .map(|member| capacity_bundle(member, 1, 0, 800_000))
            .collect();
        for (rank, certificate) in [5, 2, 2].into_iter().zip(&certificates) {
            assert_eq!(
                mc.add_message_outcome(rank, certificate.clone()),
                SubmitOutcome::Accepted
            );
        }
        mc.rebase_ranks();
        assert_eq!(
            certificates_taken(&mc, 0, 12 << 20, &certificates),
            [0, 1],
            "CAPACITY REBASED BEHIND LATER: the rebase made the oldest certificate the newest"
        );
    }

    /// A storage epoch proof of `len` proof bytes, distinct for each `id`.
    fn numbered_epoch_proof(id: u32, len: usize) -> Vec<u8> {
        use quil_execution::global_intrinsic::storage_epoch_proof::{
            SeatProof, StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
        };
        let mut member = [0u8; 32];
        member[..4].copy_from_slice(&id.to_be_bytes());
        let seat = SeatProof {
            shard_filter: member.to_vec(),
            seals: true,
            ..Default::default()
        };
        let (seat, len) = framed(seat, len);
        let mut proof = vec![0u8; len];
        proof[..4].copy_from_slice(&id.to_be_bytes());
        let proof = StorageEpochProof {
            member,
            seats: vec![seat],
            proof,
        };
        one_request(TYPE_STORAGE_EPOCH_PROOF, encoded(&proof))
    }

    /// Every storage epoch proof the GLOBAL collector accepts rides a frame
    /// before it ages out, however many arrive, and each frame still carries
    /// its full share of them. Twenty proofs of 650 KB arrive at each of
    /// twenty ranks, three times what frames carry; every frame finalizes
    /// what its proposal took. Held without a limit and taken newest first,
    /// proofs filled every archive's rank buffer and most aged out after
    /// their senders had been told they were accepted (2026-11-09).
    #[test]
    fn every_storage_epoch_proof_accepted_rides_a_frame_before_it_ages_out() {
        let mc = global_collector();
        let len = 650_000;
        let per_frame = SEAL_BYTES_PER_PROPOSAL / (len + 1024);
        let (mut accepted, mut refused, mut id) = (Vec::new(), 0usize, 0u32);
        let mut carried: HashSet<[u8; 32]> = HashSet::new();
        for rank in 1..=40u64 {
            if rank <= 20 {
                for _ in 0..20 {
                    id += 1;
                    let proof = numbered_epoch_proof(id, len);
                    let digest = sha256(&proof);
                    match mc.add_message_outcome(rank, proof) {
                        SubmitOutcome::Accepted => accepted.push(digest),
                        SubmitOutcome::Filtered(Refusal::RankFull | Refusal::ShareFull(_)) => {
                            refused += 1
                        }
                        other => panic!("proof {id}: {other:?}"),
                    }
                }
            }
            let taken: Vec<Vec<u8>> = mc
                .snapshot_for_proposal(rank, 8 << 20, 100_000, None, &[])
                .unwrap()
                .into_iter()
                .map(|(data, _)| data)
                .collect();
            if rank <= 20 {
                assert!(
                    taken.len() >= per_frame,
                    "seal-hold frame-full: the frame at rank {rank} carried {} proofs of {per_frame} while proofs waited",
                    taken.len()
                );
            }
            mc.mark_finalized(&taken);
            carried.extend(taken.iter().map(|data| sha256(data)));
            mc.prune_after_finalization(rank);
        }
        let lost = accepted.iter().filter(|p| !carried.contains(*p)).count();
        eprintln!(
            "REACH seal-hold accepted={} refused={refused} carried={} lost={lost}",
            accepted.len(),
            carried.len()
        );
        assert_eq!(
            lost,
            0,
            "seal-hold accepted-rides: {lost} of {} accepted storage epoch proofs aged out without riding a frame ({refused} refused)",
            accepted.len()
        );
        assert!(refused > 0, "more proofs arrived than frames carry");
    }

    /// With four archives leading GLOBAL frames in turn, every storage epoch
    /// proof one of them accepts rides a frame before it ages out. Each of
    /// 400 provers sends a proof of 650 KB to every archive at once within
    /// the first minute. While every archive refuses it, the prover resends
    /// it after 5, 10, 20, 40 and then every 60 seconds, to one archive after
    /// another a second apart, and stops once one accepts. A frame finalizes
    /// every ten seconds. A proof only one archive took rides only a frame
    /// that archive leads: held up to what ten frames of one leader carry,
    /// about a third of the proofs accepted aged out.
    #[test]
    fn with_four_archives_leading_in_turn_every_accepted_storage_epoch_proof_rides_a_frame() {
        const ARCHIVES: usize = 4;
        const PROVERS: usize = 400;
        const FRAME_SECS: u64 = 10;
        let archives: Vec<MessageCollector> = (0..ARCHIVES).map(|_| global_collector()).collect();
        let proofs: Vec<Vec<u8>> = (1..=PROVERS as u32)
            .map(|id| numbered_epoch_proof(id, 650_000))
            .collect();
        let digests: Vec<[u8; 32]> = proofs.iter().map(|proof| sha256(proof)).collect();
        // A fixed pseudo-random sequence (xorshift64).
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        // Each prover's archive order, and its sends by second as
        // (prover, attempt).
        let mut orders = Vec::with_capacity(PROVERS);
        let mut sends: BTreeMap<u64, Vec<(usize, u32)>> = BTreeMap::new();
        for prover in 0..PROVERS {
            let mut order: Vec<usize> = (0..ARCHIVES).collect();
            for i in (1..ARCHIVES).rev() {
                order.swap(i, (next() % (i as u64 + 1)) as usize);
            }
            orders.push(order);
            sends.entry(next() % 60).or_default().push((prover, 0));
        }
        // Arrivals by second as (prover, attempt, archive), and for each
        // send its (arrivals, acceptances).
        let mut arrivals: BTreeMap<u64, Vec<(usize, u32, usize)>> = BTreeMap::new();
        let mut tally: HashMap<(usize, u32), (usize, usize)> = HashMap::new();
        let mut delivered = vec![false; PROVERS];
        let mut carried: HashSet<[u8; 32]> = HashSet::new();
        let (mut frames, mut after) = (0u64, 0u64);
        for second in 0..4 * 3600u64 {
            let rank = second / FRAME_SECS + 1;
            // Each rank's leader proposes as its view begins.
            if second % FRAME_SECS == 0 {
                let taken: Vec<Vec<u8>> = archives[rank as usize % ARCHIVES]
                    .snapshot_for_proposal(rank, 16 << 20, 100_000, None, &[])
                    .unwrap()
                    .into_iter()
                    .map(|(data, _)| data)
                    .collect();
                for archive in &archives {
                    archive.mark_finalized(&taken);
                    archive.prune_after_finalization(rank);
                }
                carried.extend(taken.iter().map(|data| sha256(data)));
                frames += 1;
                if delivered.iter().all(|done| *done) {
                    after += 1;
                    if after > RETENTION_WINDOW + 1 {
                        break;
                    }
                }
            }
            for (prover, attempt, archive) in arrivals.remove(&second).unwrap_or_default() {
                let took = match archives[archive].add_message_outcome(rank, proofs[prover].clone())
                {
                    SubmitOutcome::Accepted | SubmitOutcome::Duplicate => 1,
                    SubmitOutcome::Filtered(Refusal::RankFull | Refusal::ShareFull(_)) => 0,
                    other => panic!("proof {prover}: {other:?}"),
                };
                let send = tally.entry((prover, attempt)).or_default();
                send.0 += 1;
                send.1 += took;
                if send.0 == ARCHIVES {
                    if send.1 > 0 {
                        delivered[prover] = true;
                    } else {
                        let wait = (5u64 << attempt.min(4)).min(60);
                        sends
                            .entry(second + wait)
                            .or_default()
                            .push((prover, attempt + 1));
                    }
                }
            }
            for (prover, attempt) in sends.remove(&second).unwrap_or_default() {
                // The first send goes to every archive at once, a resend to
                // one after another.
                for (k, &archive) in orders[prover].iter().enumerate() {
                    let at = second + 1 + if attempt == 0 { 0 } else { k as u64 };
                    arrivals
                        .entry(at)
                        .or_default()
                        .push((prover, attempt, archive));
                }
            }
        }
        let accepted = delivered.iter().filter(|done| **done).count();
        let lost = (0..PROVERS)
            .filter(|&prover| delivered[prover] && !carried.contains(&digests[prover]))
            .count();
        eprintln!(
            "REACH seal-hold rotating accepted={accepted} carried={} lost={lost} frames={frames}",
            carried.len()
        );
        assert_eq!(
            lost, 0,
            "seal-hold rotating-rides: {lost} of {accepted} accepted storage epoch proofs aged out without riding a frame"
        );
        assert_eq!(
            accepted, PROVERS,
            "seal-hold rotating-delivered: {accepted} of {PROVERS} proofs delivered"
        );
    }

    /// Storage epoch proofs from a sender this node does not know as an
    /// active prover are held within their own share and taken after the
    /// provers' ones: with that share full, active provers' proofs are still
    /// held up to theirs and ride first. A prover's copy of one moves it to
    /// the provers' share once that has room.
    #[test]
    fn storage_epoch_proofs_from_other_senders_are_held_within_their_own_share() {
        let mc = global_collector();
        let len = 650_000;
        let size = numbered_epoch_proof(0, len).len();
        // Enough provers' proofs to fill their share and be refused past it.
        let last = 20 + (SEAL_BYTES_HELD / size) as u32 + 2;
        let ids: HashMap<[u8; 32], u32> = (1..=last)
            .map(|id| (sha256(&numbered_epoch_proof(id, len)), id))
            .collect();
        // Each other sender is a peer of its own, each within its share
        // ([`SEAL_BYTES_PER_SENDER`]); the provers' proofs are this node's.
        let submit = |id: u32, provenance: Provenance| match provenance {
            Provenance::Other => mc.add_message_outcome_by(
                1,
                numbered_epoch_proof(id, len),
                provenance,
                &id.to_be_bytes(),
            ),
            Provenance::Prover => {
                mc.add_message_outcome_from(1, numbered_epoch_proof(id, len), provenance)
            }
        };
        let frame = |rank: u64| -> Vec<u32> {
            let taken: Vec<Vec<u8>> = mc
                .snapshot_for_proposal(rank, 8 << 20, 100_000, None, &[])
                .unwrap()
                .into_iter()
                .map(|(data, _)| data)
                .collect();
            mc.mark_finalized(&taken);
            mc.prune_after_finalization(rank);
            taken.iter().map(|data| ids[&sha256(data)]).collect()
        };
        let others: Vec<u32> = (1..=20)
            .filter(|&id| submit(id, Provenance::Other) == SubmitOutcome::Accepted)
            .collect();
        assert_eq!(
            others.len(),
            OTHER_SEAL_BYTES_HELD / size,
            "other senders' share"
        );
        let provers: Vec<u32> = (21..=last)
            .filter(|&id| match submit(id, Provenance::Prover) {
                SubmitOutcome::Accepted => true,
                SubmitOutcome::Filtered(Refusal::RankFull | Refusal::ShareFull(_)) => false,
                other => panic!("proof {id}: {other:?}"),
            })
            .collect();
        assert_eq!(
            provers.len(),
            SEAL_BYTES_HELD / size,
            "seal-share prover-refused: {} active provers' proofs held of {} while other senders' share was full",
            provers.len(),
            SEAL_BYTES_HELD / size
        );
        let promoted = *others.last().unwrap();
        assert_eq!(
            submit(promoted, Provenance::Prover),
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Seals)),
            "a prover's copy waits for room in the provers' share"
        );
        let first = frame(1);
        assert!(
            first.iter().all(|id| provers.contains(id)),
            "seal-share provers-first: the first frame took {first:?}, active provers' proofs are {provers:?}"
        );
        assert_eq!(
            submit(promoted, Provenance::Prover),
            SubmitOutcome::Duplicate,
            "a held proof is held once"
        );
        let second = frame(2);
        assert!(
            second.contains(&promoted),
            "seal-share promoted: the second frame took {second:?}, not proof {promoted} a prover sent again"
        );
    }

    /// One active prover's storage epoch proofs leave room in the provers'
    /// share for another member's. Proofs are not verified on arrival, so
    /// one prover can send any number of distinct ones: forty of 600 KB
    /// arrive from one peer, then a member's genuine proof from its own.
    #[test]
    fn one_active_provers_proofs_leave_room_for_another_members_proof() {
        let mc = global_collector();
        let flood: Vec<SubmitOutcome> = (1..=40u32)
            .map(|id| {
                mc.add_message_outcome_by(
                    1,
                    numbered_epoch_proof(id, 600_000),
                    Provenance::Prover,
                    b"one-prover",
                )
            })
            .collect();
        let held = flood
            .iter()
            .filter(|outcome| **outcome == SubmitOutcome::Accepted)
            .count();
        let genuine = mc.add_message_outcome_by(
            1,
            numbered_epoch_proof(1_000, 650_000),
            Provenance::Prover,
            b"member",
        );
        eprintln!("REACH seal-sender flood_held={held} of 40, genuine={genuine:?}");
        assert_eq!(
            genuine,
            SubmitOutcome::Accepted,
            "SEAL-SENDER-FLOOD: one prover's {held} proofs filled the provers' share ({SEAL_BYTES_HELD} bytes) and a member's genuine proof was refused"
        );
    }

    /// A member's burst of storage epoch proofs from one sender rides frames
    /// well within its window: each proof a finalized frame carries leaves the
    /// sender's share, and the sender's refused proofs are held at its next
    /// resend. The burst is the largest live one within 60 seconds (one
    /// member, 2026-11-16): six proofs, 7,650,428 bytes, five at once and one
    /// 24 seconds later. The member sends each proof to every archive, so the
    /// archive leading a GLOBAL frame (one every 10 seconds) holds what this
    /// one holds, and every archive releases what a finalized frame carried,
    /// whoever led it. The sender resends refused proofs in rounds a back-off
    /// apart, from 5 seconds doubling to 60 and back to 5 after a delivery,
    /// here without the jitter that shortens it. The frame bound follows from
    /// the caps: a frame carries all a lone sender holds (its share, or one
    /// proof up to a frame's seal budget), so the round after it holds at
    /// least one proof, or as many of the largest as the share fits; rounds
    /// after a delivery are a frame apart; and a proof sent between a frame
    /// and a round refuses that round, whose doubled back-off costs a frame.
    #[test]
    fn a_members_burst_rides_within_its_window() {
        const FRAME_SECS: u64 = 10;
        let (first, longest) = (5, 60);
        // Each proof's live size in bytes and the second it was sent.
        let burst: [(usize, u64); 6] = [
            (821_894, 0),
            (846_518, 0),
            (1_480_784, 0),
            (1_513_836, 0),
            (1_502_236, 0),
            (1_485_160, 24),
        ];
        let proofs: Vec<Vec<u8>> = (1..)
            .zip(burst)
            .map(|(id, (size, _))| {
                let envelope = seat_proof(9, id, 1500, true, id, size).len() - size;
                let proof = seat_proof(9, id, 1500, true, id, size - envelope);
                assert_eq!(proof.len(), size, "proof {id} is not its live size");
                proof
            })
            .collect();
        let largest = burst.iter().map(|&(size, _)| size).max().unwrap();
        assert!(largest <= quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME);
        assert_eq!(
            2 * first,
            FRAME_SECS,
            "a round after a delivery is a frame later"
        );
        let per_round = (SEAL_BYTES_PER_SENDER / largest).max(1);
        let late = burst.iter().filter(|&&(_, at)| at > 0).count();
        let within = (burst.len().div_ceil(per_round) + late) as u64;
        assert!(within < crate::storage_epoch_batch::settle_closing_frames());
        let mc = global_collector();
        let keys: Vec<[u8; 32]> = proofs.iter().map(|p| message_key(p)).collect();
        let send = |i: usize, rank: u64| match mc.add_message_outcome_by(
            rank,
            proofs[i].clone(),
            Provenance::Prover,
            b"member",
        ) {
            SubmitOutcome::Accepted => true,
            SubmitOutcome::Filtered(Refusal::RankFull | Refusal::ShareFull(_)) => false,
            other => panic!("proof {i}: {other:?}"),
        };
        let mut queued: Vec<usize> = Vec::new();
        let mut carried: Vec<Option<u64>> = vec![None; proofs.len()];
        let (mut delay, mut next_send, mut refusals) = (first, first, 0);
        for second in 0..=within * FRAME_SECS {
            if second > 0 && second.is_multiple_of(FRAME_SECS) {
                let frame = second / FRAME_SECS;
                // The leader, whichever archive it is, holds what this one does.
                let taken: Vec<Vec<u8>> = mc
                    .snapshot_for_proposal(frame, SEAL_BYTES_PER_PROPOSAL, 100_000, None, &[])
                    .unwrap()
                    .into_iter()
                    .map(|(data, _)| data)
                    .collect();
                mc.note_finalized_frame(frame);
                mc.mark_finalized(&taken);
                mc.prune_after_finalization(frame);
                for data in &taken {
                    let key = message_key(data);
                    let Some(i) = keys.iter().position(|k| *k == key) else {
                        continue;
                    };
                    carried[i].get_or_insert(frame);
                    let held = mc
                        .buffers
                        .read()
                        .unwrap()
                        .values()
                        .any(|b| b.contains(&key));
                    assert!(
                        !held,
                        "SEAL-SENDER-CARRIED: frame {frame} carried proof {i} and it stayed held"
                    );
                }
            }
            let rank = second / FRAME_SECS + 1;
            for (i, &(_, at)) in burst.iter().enumerate() {
                if at == second && !send(i, rank) {
                    refusals += 1;
                    queued.push(i);
                }
            }
            if second != next_send || queued.is_empty() {
                continue;
            }
            let before = queued.len();
            queued.retain(|&i| {
                let held = send(i, rank);
                refusals += usize::from(!held);
                !held
            });
            if queued.len() < before {
                delay = first;
            }
            delay = (delay * 2).min(longest);
            next_send = second + delay;
        }
        eprintln!(
            "REACH seal-sender burst carried={carried:?} within={within} refusals={refusals}"
        );
        assert!(
            refusals > 0,
            "SEAL-SENDER-BURST-SPLIT: the sender's share held the burst whole"
        );
        assert!(
            carried.iter().all(Option::is_some),
            "SEAL-SENDER-BURST: one sender's burst of {burst:?} rode frames {carried:?} of the first {within}"
        );
    }

    /// A sender's native proofs of one leaf (190,971 bytes) are held up to
    /// its byte share: no count bound refuses them first.
    #[test]
    fn a_senders_native_proofs_fill_its_byte_share() {
        let mc = global_collector();
        let len = 190_971;
        let size = seat_proof(1, 1, 1500, true, 1, len).len();
        let share = SEAL_BYTES_PER_SENDER / size;
        let held = (1..=u8::MAX)
            .take_while(|&id| {
                let proof = seat_proof(id, id, 1500, true, id, len);
                mc.add_message_outcome_by(1, proof, Provenance::Prover, b"member")
                    == SubmitOutcome::Accepted
            })
            .count();
        eprintln!("REACH seal-sender native held={held} share={share}");
        assert_eq!(
            held,
            share,
            "SEAL-SENDER-NATIVE: one sender held {held} native proofs of {size} bytes, its byte share holds {share}"
        );
    }

    /// Three colluding active provers, each holding all a sender can (one
    /// proof of a frame's seal budget, above its share), leave a member's
    /// settlement proof (about 0.82 MB) room in the provers' share: four are
    /// the fewest that fill it.
    #[test]
    fn three_colluding_provers_leave_room_for_a_settlement_proof() {
        let budget = quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME;
        let mc = global_collector();
        // A frame's seal budget, then 1 MiB down to 256 bytes by quarters.
        let sizes = std::iter::once(budget - 1_000).chain((0..7).map(|i| (1 << 20) >> (2 * i)));
        let mut id = 0u8;
        let mut colluders = Vec::new();
        for peer in [&b"colluder-1"[..], b"colluder-2", b"colluder-3"] {
            let mut held = 0;
            for len in sizes.clone() {
                loop {
                    id += 1;
                    let proof = seat_proof(id, id, 1500, true, id, len);
                    let size = proof.len();
                    if mc.add_message_outcome_by(1, proof, Provenance::Prover, peer)
                        != SubmitOutcome::Accepted
                    {
                        break;
                    }
                    held += size;
                }
            }
            colluders.push(held);
        }
        let held = Seals::held(&mc.buffers.read().unwrap()).prover.1;
        let settlement = seat_proof(250, 250, 1500, false, 250, 850_000);
        let outcome = mc.add_message_outcome_by(1, settlement, Provenance::Prover, b"member");
        eprintln!(
            "REACH seal-sender collude colluders={colluders:?} held={held} outcome={outcome:?}"
        );
        assert_eq!(
            outcome,
            SubmitOutcome::Accepted,
            "SEAL-SENDER-COLLUDE: three colluding provers held {held} of {SEAL_BYTES_HELD} bytes and a member's settlement proof was refused"
        );
        assert!(
            colluders
                .iter()
                .all(|&held| held + 1_100 > budget && held <= budget),
            "each colluder holds a frame's seal budget: {colluders:?} of {budget}"
        );
    }

    /// Two colluding active provers contending for the one place for a
    /// proof over a frame's seal budget, one holding proofs first and then
    /// trying it, the other trying it first, hold at most one proposal's
    /// seal share and a frame's seal budget, and leave a member's
    /// settlement proof (about 0.82 MB) room in the provers' share: the
    /// place takes one such proof, from a sender holding no other.
    #[test]
    fn two_colluding_provers_contending_for_a_proof_over_a_frame_leave_room_for_a_settlement_proof()
    {
        let budget = quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME;
        let mc = global_collector();
        let seat = SEAL_BYTES_PER_PROPOSAL - 1_000;
        // A frame's seal budget, then 1 MiB down to 256 bytes by quarters.
        let ladder: Vec<usize> = std::iter::once(budget - 1_000)
            .chain((0..7).map(|i| (1 << 20) >> (2 * i)))
            .collect();
        let mut id = 0u8;
        let mut colluders = Vec::new();
        for (peer, seat_first) in [(&b"colluder-1"[..], false), (b"colluder-2", true)] {
            let mut sizes = ladder.clone();
            if seat_first {
                sizes.insert(0, seat);
            } else {
                sizes.push(seat);
            }
            let mut held = 0;
            for len in sizes {
                loop {
                    id += 1;
                    let proof = seat_proof(id, id, 1500, true, id, len);
                    let size = proof.len();
                    if mc.add_message_outcome_by(1, proof, Provenance::Prover, peer)
                        != SubmitOutcome::Accepted
                    {
                        break;
                    }
                    held += size;
                }
            }
            colluders.push(held);
        }
        let held = Seals::held(&mc.buffers.read().unwrap()).prover.1;
        let settlement = seat_proof(250, 250, 1500, false, 250, 850_000);
        let outcome = mc.add_message_outcome_by(1, settlement, Provenance::Prover, b"member");
        eprintln!(
            "REACH seal-sender collude-seat colluders={colluders:?} held={held} outcome={outcome:?}"
        );
        assert_eq!(
            outcome,
            SubmitOutcome::Accepted,
            "SEAL-SENDER-COLLUDE-SEAT: two colluding provers held {held} of {SEAL_BYTES_HELD} bytes and a member's settlement proof was refused"
        );
        assert!(
            held <= SEAL_BYTES_PER_PROPOSAL + budget,
            "SEAL-SEAT-BOUND: two colluding provers held {held} bytes, over a proposal's seal share and a frame's seal budget"
        );
        assert_eq!(
            colluders.iter().filter(|&&held| held > budget).count(),
            1,
            "one colluder holds a proof over a frame's seal budget: {colluders:?}"
        );
    }

    /// A storage epoch proof of one seat part: `member`'s seat on shard
    /// `shard` for `epoch`, sealing or settling, with a `len`-byte proof
    /// filled with `tag`.
    fn seat_proof(member: u8, shard: u8, epoch: u64, seals: bool, tag: u8, len: usize) -> Vec<u8> {
        use quil_execution::global_intrinsic::storage_epoch_proof::{
            SeatProof, StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
        };
        let seat = SeatProof {
            shard_filter: vec![shard; 32],
            epoch,
            seals,
            settles: !seals,
            ..Default::default()
        };
        let (seat, len) = framed(seat, len);
        let proof = StorageEpochProof {
            member: [member; 32],
            seats: vec![seat],
            proof: vec![tag; len],
        };
        one_request(TYPE_STORAGE_EPOCH_PROOF, encoded(&proof))
    }

    /// A sender holds one proof of each seat part at a time: another proof
    /// of a seat part it holds waits until its held one leaves. Another
    /// part of the seat, or another sender's proof of the same part, is
    /// held.
    #[test]
    fn a_sender_holds_one_proof_of_each_seat_part() {
        let mc = global_collector();
        let by = |data: Vec<u8>, peer: &[u8]| {
            mc.add_message_outcome_by(1, data, Provenance::Prover, peer)
        };
        let first = seat_proof(7, 9, 1500, true, 1, 1_000);
        assert_eq!(by(first.clone(), b"a"), SubmitOutcome::Accepted);
        assert_eq!(
            by(seat_proof(7, 9, 1500, true, 2, 1_000), b"a"),
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender)),
            "SEAL-SEAT: a second proof of a seat part one sender holds was held"
        );
        assert_eq!(
            by(seat_proof(7, 9, 1500, false, 3, 1_000), b"a"),
            SubmitOutcome::Accepted,
            "the seat's settlement is a part of its own"
        );
        assert_eq!(
            by(seat_proof(7, 9, 1500, true, 2, 1_000), b"b"),
            SubmitOutcome::Accepted,
            "another sender's proof of the part"
        );
        mc.remove(&[first]);
        assert_eq!(
            by(seat_proof(7, 9, 1500, true, 4, 1_000), b"a"),
            SubmitOutcome::Accepted,
            "the sender's held proof of the part left"
        );
    }

    /// A seat part execution applied at `frame`: `member`'s seat on
    /// `shard`, of `epoch`.
    fn applied(
        member: u8,
        shard: u8,
        kind: SeatPartKind,
        epoch: u64,
        frame: u64,
    ) -> SeatPartChange {
        SeatPartChange {
            member: [member; 32],
            shard: vec![shard; 32],
            kind,
            epoch,
            frame,
        }
    }

    /// A storage epoch proof of `member` sealing its seats on `shards`
    /// (epoch 1500's seats, so the seals of 1502).
    fn seals_proof(member: u8, shards: &[u8], tag: u8) -> Vec<u8> {
        use quil_execution::global_intrinsic::storage_epoch_proof::{
            SeatProof, StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
        };
        let proof = StorageEpochProof {
            member: [member; 32],
            seats: shards
                .iter()
                .map(|shard| SeatProof {
                    shard_filter: vec![*shard; 32],
                    epoch: 1500,
                    seals: true,
                    ..Default::default()
                })
                .collect(),
            proof: vec![tag; 1_000],
        };
        one_request(TYPE_STORAGE_EPOCH_PROOF, proof.to_canonical_bytes())
    }

    /// A held proof of a seal a frame applied leaves the mempool and its
    /// sender's share: the sender's next proof is held. Another copy of the
    /// seal, in other bytes, is refused for good; the seat's settlement
    /// stays.
    #[test]
    fn a_held_proof_of_an_applied_seal_leaves_the_mempool() {
        let mc = global_collector();
        mc.note_finalized_frame(9_000);
        let by = |data: Vec<u8>, peer: &[u8]| {
            mc.add_message_outcome_by(1, data, Provenance::Prover, peer)
        };
        let dead = seat_proof(7, 9, 1500, true, 1, 3 << 20);
        assert!(dead.len() > SEAL_BYTES_PER_SENDER);
        assert_eq!(by(dead, b"a"), SubmitOutcome::Accepted);
        let settles = seat_proof(7, 9, 1500, false, 2, 1_000);
        assert_eq!(by(settles.clone(), b"b"), SubmitOutcome::Accepted);
        let next = seat_proof(8, 8, 1500, true, 3, 1_000);
        assert_eq!(
            by(next.clone(), b"a"),
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender)),
            "premise: the held proof takes its sender's share"
        );
        assert_eq!(
            mc.mark_applied(&[applied(7, 9, SeatPartKind::Sealed, 1502, 8_999)]),
            1,
            "APPLIED-LEFT: a proof of an applied seal stayed in the mempool"
        );
        assert_eq!(mc.pending_count(1), 1);
        assert_eq!(
            by(next, b"a"),
            SubmitOutcome::Accepted,
            "APPLIED-SHARE: the dropped proof still held its sender's share"
        );
        assert_eq!(
            by(seat_proof(7, 9, 1500, true, 4, 1_000), b"c"),
            SubmitOutcome::Filtered(Refusal::AppliedSeatPart),
            "APPLIED-INGEST: another copy of an applied seal was not refused"
        );
        assert_eq!(
            by(settles, b"b"),
            SubmitOutcome::Duplicate,
            "the seat's settlement stays held"
        );
    }

    /// A finalized frame carrying {A: seal X; B: seals X and Y} applies A
    /// and refuses B whole: execution reports X alone, and Y stays open.
    /// The collector learns what execution reported, never what a frame
    /// carried.
    #[test]
    fn a_carried_proof_execution_refused_applies_none_of_its_parts() {
        let mc = global_collector();
        mc.note_finalized_frame(9_000);
        let by = |data: Vec<u8>, peer: &[u8]| {
            mc.add_message_outcome_by(1, data, Provenance::Prover, peer)
        };
        let a = seals_proof(7, &[9], 1);
        let b = seals_proof(7, &[9, 10], 2);
        let y = seals_proof(7, &[10], 3);
        assert_eq!(by(a.clone(), b"a"), SubmitOutcome::Accepted);
        assert_eq!(by(b.clone(), b"b"), SubmitOutcome::Accepted);
        assert_eq!(by(y.clone(), b"c"), SubmitOutcome::Accepted);
        mc.mark_finalized(&[a, b]);
        mc.mark_applied(&[applied(7, 9, SeatPartKind::Sealed, 1502, 9_000)]);
        assert_eq!(
            by(y, b"c"),
            SubmitOutcome::Duplicate,
            "APPLIED-FROM-BUNDLES: a proof of a seal no frame applied left"
        );
        assert_eq!(
            by(seals_proof(7, &[10], 4), b"d"),
            SubmitOutcome::Accepted,
            "APPLIED-FROM-BUNDLES-INGEST: a proof of a seal no frame applied was refused"
        );
        assert_eq!(
            by(seals_proof(7, &[9], 5), b"d"),
            SubmitOutcome::Filtered(Refusal::AppliedSeatPart),
            "the applied seal is refused"
        );
    }

    /// An applied part is remembered until its window ends: through the
    /// frame before the seal's epoch begins, not at it.
    #[test]
    fn an_applied_part_is_forgotten_when_its_window_ends() {
        let mc = global_collector();
        mc.note_finalized_frame(9_000);
        mc.mark_applied(&[applied(7, 9, SeatPartKind::Sealed, 1502, 9_000)]);
        let end = quil_types::consensus::epoch_start_frame(1502);
        mc.note_finalized_frame(end - 1);
        assert_eq!(mc.applied_counts(), (1, 0), "remembered inside its window");
        mc.note_finalized_frame(end);
        assert_eq!(
            mc.applied_counts(),
            (0, 0),
            "APPLIED-PRUNE: a part was remembered past its window"
        );
    }

    /// One applied part of a proof of many seats takes the whole proof:
    /// GLOBAL refuses it whole. A copy of it is refused.
    #[test]
    fn one_applied_part_drops_a_proof_of_many_seats() {
        let mc = global_collector();
        mc.note_finalized_frame(9_000);
        let by = |data: Vec<u8>, peer: &[u8]| {
            mc.add_message_outcome_by(1, data, Provenance::Prover, peer)
        };
        let both = seals_proof(7, &[9, 10], 1);
        assert_eq!(by(both, b"a"), SubmitOutcome::Accepted);
        assert_eq!(
            mc.mark_applied(&[applied(7, 10, SeatPartKind::Sealed, 1502, 9_000)]),
            1,
            "APPLIED-ALL-PARTS: a proof whose second part was applied stayed"
        );
        assert_eq!(
            by(seals_proof(7, &[9, 10], 2), b"b"),
            SubmitOutcome::Filtered(Refusal::AppliedSeatPart),
            "APPLIED-ALL-PARTS-INGEST: a proof whose second part was applied was held"
        );
    }

    /// A registration that restarts a seat's epoch forgets its applied
    /// seal: a proof sealing the new registration is held. A later seal
    /// is refused again.
    #[test]
    fn a_registration_readmits_proofs_of_the_parts_it_restarted() {
        let mc = global_collector();
        mc.note_finalized_frame(9_000);
        let by = |data: Vec<u8>, peer: &[u8]| {
            mc.add_message_outcome_by(1, data, Provenance::Prover, peer)
        };
        mc.mark_applied(&[applied(7, 9, SeatPartKind::Sealed, 1502, 9_000)]);
        assert_eq!(
            by(seals_proof(7, &[9], 1), b"a"),
            SubmitOutcome::Filtered(Refusal::AppliedSeatPart)
        );
        mc.mark_applied(&[applied(7, 9, SeatPartKind::Registered, 1502, 9_010)]);
        let fresh = seals_proof(7, &[9], 2);
        assert_eq!(
            by(fresh.clone(), b"a"),
            SubmitOutcome::Accepted,
            "APPLIED-REGISTER: a proof sealing a new registration was refused"
        );
        assert_eq!(
            mc.mark_applied(&[applied(7, 9, SeatPartKind::Sealed, 1502, 9_020)]),
            1,
            "the next seal applied takes it"
        );
    }

    /// Parts read from committed state ([`MessageCollector::learn_committed`])
    /// count only at or below the finalized frame: a frame above it may be
    /// abandoned. A part a later registration restarted stays forgotten.
    #[test]
    fn committed_parts_count_only_up_to_the_finalized_frame() {
        let mc = global_collector();
        mc.note_finalized_frame(9_000);
        let by = |data: Vec<u8>, peer: &[u8]| {
            mc.add_message_outcome_by(1, data, Provenance::Prover, peer)
        };
        assert_eq!(by(seals_proof(7, &[9], 1), b"a"), SubmitOutcome::Accepted);
        assert_eq!(by(seals_proof(7, &[11], 2), b"b"), SubmitOutcome::Accepted);
        assert_eq!(by(seals_proof(7, &[12], 3), b"c"), SubmitOutcome::Accepted);
        mc.mark_applied(&[applied(7, 12, SeatPartKind::Registered, 1502, 8_995)]);
        assert_eq!(
            mc.learn_committed(&[
                applied(7, 9, SeatPartKind::Sealed, 1502, 8_990),
                applied(7, 11, SeatPartKind::Sealed, 1502, 9_001),
                applied(7, 12, SeatPartKind::Sealed, 1502, 8_990),
            ], u64::MAX),
            1,
            "APPLIED-UNFINAL: a part applied above the finalized frame, or one a registration restarted, took its proof"
        );
        assert_eq!(
            by(seals_proof(7, &[11], 4), b"d"),
            SubmitOutcome::Accepted,
            "APPLIED-UNFINAL-INGEST: a part applied above the finalized frame was refused"
        );
        assert_eq!(
            by(seals_proof(7, &[9], 5), b"d"),
            SubmitOutcome::Filtered(Refusal::AppliedSeatPart)
        );
    }

    /// A proposal's copy built on ancestors that applied a seal leaves out
    /// the proofs of it; the mempool keeps them until a frame finalizes it.
    #[test]
    fn a_proposal_copy_leaves_out_proofs_its_ancestors_applied() {
        let mc = global_collector();
        mc.note_finalized_frame(9_000);
        assert_eq!(
            mc.add_message_outcome_by(1, seals_proof(7, &[9], 1), Provenance::Prover, b"a"),
            SubmitOutcome::Accepted
        );
        let copy = |parts: &[SeatPartChange]| {
            mc.proposal_copy(1, 64 << 20, 10_000, 9_002, &[], parts)
                .unwrap()
                .pending_count(1)
        };
        assert_eq!(copy(&[]), 1, "premise: the copy holds the proof");
        assert_eq!(
            copy(&[applied(7, 9, SeatPartKind::Sealed, 1502, 9_001)]),
            0,
            "APPLIED-COPY: a proposal's copy held a proof its ancestors applied"
        );
        assert_eq!(mc.pending_count(1), 1, "the mempool keeps it");
    }

    /// At most the bound of parts is remembered: one more is counted, and
    /// its held proofs still leave. A part whose window ended makes room.
    #[test]
    fn applied_parts_are_bounded() {
        let mc = global_collector();
        mc.set_applied_max(2);
        mc.note_finalized_frame(9_000);
        assert_eq!(
            mc.add_message_outcome_by(1, seals_proof(7, &[3], 1), Provenance::Prover, b"a"),
            SubmitOutcome::Accepted
        );
        let parts: Vec<SeatPartChange> = (1..=3)
            .map(|shard| applied(7, shard, SeatPartKind::Sealed, 1502, 9_000))
            .collect();
        assert_eq!(
            mc.mark_applied(&parts),
            1,
            "the unremembered part's proof left"
        );
        assert_eq!(
            mc.applied_counts(),
            (2, 1),
            "APPLIED-BOUND: more parts remembered than the bound"
        );
        mc.note_finalized_frame(quil_types::consensus::epoch_start_frame(1502));
        mc.mark_applied(&[applied(7, 4, SeatPartKind::Sealed, 1503, 9_000)]);
        assert_eq!(mc.applied_counts(), (1, 1), "an ended window made room");
    }

    /// A seal learned applied while a proof of it is being filed: learned
    /// before the proof is held, the proof is refused, never held.
    #[test]
    fn a_proof_of_a_seal_learned_applied_while_it_is_filed_is_refused() {
        let mc = std::sync::Arc::new(global_collector());
        mc.note_finalized_frame(9_000);
        let racer = mc.clone();
        set_file_gap_hook(Box::new(move || {
            assert_eq!(
                racer.mark_applied(&[applied(7, 9, SeatPartKind::Sealed, 1502, 9_000)]),
                0
            );
        }));
        assert_eq!(
            mc.add_message_outcome_by(1, seals_proof(7, &[9], 1), Provenance::Prover, b"a"),
            SubmitOutcome::Filtered(Refusal::AppliedSeatPart),
            "APPLIED-RACE: a proof of a seal learned applied while it was filed was held"
        );
        assert_eq!(mc.pending_count(1), 0);
    }

    /// One bundle of the requests of `bundles`, each a bundle of one.
    fn joined(bundles: &[Vec<u8>]) -> Vec<u8> {
        use quil_execution::message_envelope::CanonicalMessageBundle;
        CanonicalMessageBundle {
            requests: bundles
                .iter()
                .flat_map(|b| {
                    CanonicalMessageBundle::from_canonical_bytes(b)
                        .unwrap()
                        .requests
                })
                .collect(),
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// A proposal's copy leaves out a proof its ancestors applied before
    /// spending its budget: with room for one proof, the live proof due
    /// later rides, not the dead one due first. The proposal line counts
    /// the one left out.
    #[test]
    fn a_proposal_copy_spends_its_budget_on_live_proofs() {
        let mc = global_collector();
        mc.note_finalized_frame(9_000);
        let by = |data: Vec<u8>, peer: &[u8]| {
            mc.add_message_outcome_by(1, data, Provenance::Prover, peer)
        };
        let dead = seat_proof(7, 9, 1500, true, 1, 3 << 20);
        let live = seat_proof(8, 8, 1501, true, 2, 3 << 20);
        assert_eq!(by(dead.clone(), b"a"), SubmitOutcome::Accepted);
        assert_eq!(by(live.clone(), b"b"), SubmitOutcome::Accepted);
        let copy = |parts: &[SeatPartChange]| {
            mc.proposal_copy(1, 4 << 20, 10_000, 9_002, &[], parts)
                .unwrap()
                .snapshot_for_execution(1, 64 << 20, 10_000)
                .unwrap()
        };
        assert_eq!(
            copy(&[]),
            vec![dead],
            "premise: the budget fits one proof, and the dead one is due first"
        );
        assert_eq!(
            copy(&[applied(7, 9, SeatPartKind::Sealed, 1502, 9_001)]),
            vec![live],
            "APPLIED-COPY-BUDGET: a proof its ancestors applied took the budget of a live one"
        );
        assert_eq!(
            mc.take_proposal_pool().map(|pool| pool.applied_skipped),
            Some(1),
            "the proposal line counts the proof left out"
        );
    }

    /// GLOBAL runs a bundle's requests one by one: a bundle {X, Y} whose X
    /// a frame applied stays for Y, and another copy of it is held. Once Y
    /// is applied too, every copy leaves and a further one is refused.
    #[test]
    fn an_applied_proof_takes_no_other_request_of_its_bundle() {
        let mc = global_collector();
        mc.note_finalized_frame(9_000);
        let by = |data: Vec<u8>, peer: &[u8]| {
            mc.add_message_outcome_by(1, data, Provenance::Prover, peer)
        };
        let both = |tag: u8| joined(&[seals_proof(7, &[9], tag), seals_proof(8, &[10], tag)]);
        assert_eq!(by(both(1), b"a"), SubmitOutcome::Accepted);
        assert_eq!(
            mc.mark_applied(&[applied(7, 9, SeatPartKind::Sealed, 1502, 9_000)]),
            0,
            "APPLIED-ANY-REQUEST: a bundle whose other request no frame applied left"
        );
        assert_eq!(
            by(both(2), b"b"),
            SubmitOutcome::Accepted,
            "APPLIED-ANY-REQUEST-INGEST: a bundle whose other request no frame applied was refused"
        );
        assert_eq!(
            mc.mark_applied(&[applied(8, 10, SeatPartKind::Sealed, 1502, 9_001)]),
            2,
            "each request applied: every copy leaves"
        );
        assert_eq!(
            by(both(3), b"c"),
            SubmitOutcome::Filtered(Refusal::AppliedSeatPart)
        );
    }

    /// A bundle carrying a capacity certificate beside a proof of an
    /// applied seal stays: the certificate is not lost with the proof.
    #[test]
    fn an_applied_proof_takes_no_capacity_certificate_with_it() {
        let mc = global_collector();
        mc.note_finalized_frame(9_000);
        let mixed = joined(&[capacity_bundle(7, 1, 0, 1_000), seals_proof(7, &[9], 1)]);
        assert_eq!(
            mc.add_message_outcome_by(1, mixed.clone(), Provenance::Prover, b"a"),
            SubmitOutcome::Accepted,
            "premise: the bundle is held"
        );
        assert_eq!(
            mc.mark_applied(&[applied(7, 9, SeatPartKind::Sealed, 1502, 9_000)]),
            0,
            "APPLIED-CERT: a capacity certificate left with a proof of an applied seal"
        );
        assert_eq!(mc.pending_count(1), 1);
        assert_eq!(
            mc.add_message_outcome_by(1, mixed, Provenance::Prover, b"b"),
            SubmitOutcome::Duplicate,
            "a copy is not refused for the applied seal"
        );
    }

    /// The archive's three ways to publish a frame teach the mempool all
    /// it did ([`MessageCollector::learn_published`]): its consumed bundles
    /// and proofs of the seals it applied leave, a copy of one is refused,
    /// and it is the finalized frame once it is the last materialized.
    #[test]
    fn a_published_frame_teaches_the_mempool_what_it_did() {
        let mc = global_collector();
        let by = |data: Vec<u8>, peer: &[u8]| {
            mc.add_message_outcome_by(1, data, Provenance::Prover, peer)
        };
        let consumed = seals_proof(8, &[10], 1);
        let dead = seals_proof(7, &[9], 2);
        let live = seals_proof(7, &[11], 3);
        for (data, peer) in [(&consumed, b"a"), (&dead, b"b"), (&live, b"c")] {
            assert_eq!(by(data.clone(), peer), SubmitOutcome::Accepted);
        }
        let parts = [applied(7, 9, SeatPartKind::Sealed, 1502, 9_001)];
        let published = |frame| Published {
            consumed: std::slice::from_ref(&consumed),
            skipped: &[],
            seat_parts: &parts,
            frame,
        };
        mc.learn_published(published(None), 0);
        assert_eq!(
            mc.pending_count(1),
            1,
            "APPLIED-PUBLISHED: a published frame's consumed bundle or applied seal stayed"
        );
        assert_eq!(
            by(live, b"c"),
            SubmitOutcome::Duplicate,
            "the live proof stays"
        );
        assert_eq!(
            by(seals_proof(7, &[9], 4), b"d"),
            SubmitOutcome::Filtered(Refusal::AppliedSeatPart)
        );
        assert_eq!(
            mc.next_seal_frame(),
            0,
            "not yet the last frame materialized"
        );
        mc.learn_published(published(Some((9_001, 40))), 0);
        assert_eq!(mc.next_seal_frame(), 9_002, "the finalized frame is noted");
    }

    /// A leader's validation refusals leave its collector and the mempool,
    /// and the count returned is what left the mempool. A branch leader
    /// keeps public a proof refused only for a seal applied above its
    /// executed base, and learns one applied at or below it and the
    /// finalized frame; a leader over the mempool drops them all from it.
    /// Either way a copy of the learned seal is refused after.
    #[test]
    fn a_leaders_drops_leave_the_mempool_save_abandonable_refusals() {
        use crate::leader_provider::release_applied;
        let dead = seals_proof(7, &[9], 1);
        let other = seals_proof(8, &[10], 2);
        let ahead = seals_proof(6, &[11], 3);
        let invalid = [dead.clone(), other.clone(), ahead.clone()];
        let applied_of = |raw: &[u8]| {
            if raw == dead.as_slice() {
                vec![applied(7, 9, SeatPartKind::Sealed, 1502, 8_999)]
            } else if raw == ahead.as_slice() {
                vec![applied(6, 11, SeatPartKind::Sealed, 1502, 9_001)]
            } else {
                Vec::new()
            }
        };
        let mempool = || {
            let mc = global_collector();
            mc.note_finalized_frame(9_000);
            for (data, peer) in [(&dead, b"a"), (&other, b"b"), (&ahead, b"c")] {
                let outcome = mc.add_message_outcome_by(1, data.clone(), Provenance::Prover, peer);
                assert_eq!(outcome, SubmitOutcome::Accepted);
            }
            mc
        };
        let refused = |mc: &MessageCollector| {
            mc.add_message_outcome_by(1, seals_proof(7, &[9], 4), Provenance::Prover, b"d")
                == SubmitOutcome::Filtered(Refusal::AppliedSeatPart)
        };
        let public = mempool();
        let copy = public
            .proposal_copy(1, 64 << 20, 10_000, 9_002, &[], &[])
            .unwrap();
        assert_eq!(
            copy.pending_count(1),
            3,
            "premise: the copy holds all three"
        );
        assert_eq!(
            release_applied(&copy, Some((&public, 9_000)), &invalid, applied_of),
            2,
            "LEFT-MEMPOOL: the count returned is not what left the mempool"
        );
        assert_eq!(copy.pending_count(1), 0, "all leave the copy");
        assert_eq!(
            public.pending_count(1),
            1,
            "RELEASE-BRANCH: a branch leader's refusals did not leave the mempool"
        );
        assert_eq!(
            public.add_message_outcome_by(1, ahead.clone(), Provenance::Prover, b"c"),
            SubmitOutcome::Duplicate,
            "the proof refused only above the executed base stays"
        );
        assert!(refused(&public));
        let public = mempool();
        assert_eq!(release_applied(&public, None, &invalid, applied_of), 3);
        assert_eq!(public.pending_count(1), 0);
        assert!(refused(&public));
    }

    /// A proof a branch leader's validation refused for a reason other
    /// than an applied seat part leaves the mempool, and nothing is
    /// learned: its sender's next proof of the seat is taken.
    #[test]
    fn a_proof_refused_for_another_reason_leaves_the_mempool_unlearned() {
        use crate::leader_provider::release_applied;
        let public = global_collector();
        public.note_finalized_frame(9_000);
        let proof = seals_proof(7, &[9], 1);
        assert_eq!(
            public.add_message_outcome_by(1, proof.clone(), Provenance::Prover, b"a"),
            SubmitOutcome::Accepted
        );
        let copy = public
            .proposal_copy(1, 64 << 20, 10_000, 9_002, &[], &[])
            .unwrap();
        assert_eq!(
            release_applied(&copy, Some((&public, 9_000)), &[proof], |_| Vec::new()),
            1,
            "REFUSED-LEFT: a proof refused for another reason stayed in the mempool"
        );
        assert_eq!(public.pending_count(1), 0);
        assert_eq!(
            public.add_message_outcome_by(1, seals_proof(7, &[9], 2), Provenance::Prover, b"a"),
            SubmitOutcome::Accepted,
            "a seal nothing applied was learned"
        );
    }

    /// A branch executed over frame 9,000 whose ancestor 9,001 applied a
    /// seal: while its leader validates, another frame 9,001 finalizes.
    /// The seal its state shows is the abandoned ancestor's, so the proof
    /// its validation refused for it stays in the mempool, nothing leaves
    /// and a copy of it is still taken; one its executed base applied
    /// leaves with that copy.
    #[test]
    fn a_part_only_an_abandoned_ancestor_applied_is_not_learned() {
        use crate::leader_provider::release_applied;
        let public = global_collector();
        public.note_finalized_frame(9_000);
        let proof = seals_proof(7, &[9], 1);
        assert_eq!(
            public.add_message_outcome_by(1, proof.clone(), Provenance::Prover, b"a"),
            SubmitOutcome::Accepted
        );
        let copy = public
            .proposal_copy(1, 64 << 20, 10_000, 9_002, &[], &[])
            .unwrap();
        public.note_finalized_frame(9_001);
        let ancestors = |_: &[u8]| vec![applied(7, 9, SeatPartKind::Sealed, 1502, 9_001)];
        assert_eq!(
            release_applied(&copy, Some((&public, 9_000)), std::slice::from_ref(&proof), ancestors),
            0,
            "ABANDONED-PART: a part only an abandoned ancestor applied took the proof from the mempool"
        );
        assert_eq!(public.pending_count(1), 1);
        assert_eq!(
            public.add_message_outcome_by(1, seals_proof(7, &[9], 2), Provenance::Prover, b"b"),
            SubmitOutcome::Accepted,
            "ABANDONED-PART-INGEST: a copy of a part only an abandoned ancestor applied was refused"
        );
        let base = |_: &[u8]| vec![applied(7, 9, SeatPartKind::Sealed, 1502, 9_000)];
        assert_eq!(
            release_applied(&copy, Some((&public, 9_000)), &[proof], base),
            2,
            "a part the executed base applied takes both"
        );
    }

    /// At the bound, the parts a frame applied look for room once: a part
    /// that finds none is not remembered, and the next looks no more.
    #[test]
    fn parts_at_the_bound_look_for_room_once_a_frame() {
        let mc = global_collector();
        mc.set_applied_max(2);
        mc.note_finalized_frame(9_000);
        mc.mark_applied(&[
            applied(7, 1, SeatPartKind::Sealed, 1502, 9_000),
            applied(7, 2, SeatPartKind::Sealed, 1502, 9_000),
        ]);
        let before = mc.applied_prunes();
        let parts: Vec<SeatPartChange> = (3..=8)
            .map(|shard| applied(7, shard, SeatPartKind::Sealed, 1502, 9_000))
            .collect();
        mc.mark_applied(&parts);
        assert_eq!(
            mc.applied_counts(),
            (2, 6),
            "premise: each found the bound full"
        );
        assert_eq!(
            mc.applied_prunes() - before,
            1,
            "PRUNE-ONCE: parts past the bound scanned the parts each"
        );
    }

    /// Parts past the bound warn once; the rest are summarized in one line
    /// once a later epoch's frame finalizes, and the next one warns again.
    #[test]
    fn parts_past_the_bound_warn_once_an_epoch() {
        let mc = global_collector();
        mc.set_applied_max(1);
        mc.note_finalized_frame(9_000);
        let part = |shard: u8| applied(7, shard, SeatPartKind::Sealed, 1502, 9_000);
        let warned = |run: &dyn Fn()| -> Vec<String> {
            #[derive(Clone, Default)]
            struct Lines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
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
                .with_max_level(tracing::Level::WARN)
                .with_writer(move || writer.clone())
                .finish();
            tracing::subscriber::with_default(subscriber, run);
            let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
            text.lines()
                .filter(|line| line.contains("past the bound"))
                .map(str::to_owned)
                .collect()
        };
        let first = warned(&|| {
            mc.mark_applied(&[part(1), part(2), part(3)]);
            mc.mark_applied(&[part(4)]);
            mc.note_finalized_frame(9_001);
        });
        assert_eq!(
            first.len(),
            1,
            "APPLIED-OVERRUN-WARN: parts past the bound warned more than once an epoch: {first:?}"
        );
        let next = quil_types::consensus::epoch_length_frames()
            * (9_000 / quil_types::consensus::epoch_length_frames() + 1);
        let summary = warned(&|| mc.note_finalized_frame(next));
        assert_eq!(summary.len(), 1, "one summary: {summary:?}");
        assert!(summary[0].contains("parts=2"), "{summary:?}");
        let again = warned(&|| {
            mc.mark_applied(&[part(5)]);
        });
        assert_eq!(again.len(), 1, "the next epoch warns again: {again:?}");
    }
    /// A sender holding no storage epoch proof is held one above its share
    /// up to what a frame carries; one over a proposal's seal share is
    /// refused for good, and any further proof over the sender's share
    /// retryably.
    #[test]
    fn a_sender_holding_none_is_held_one_proof_up_to_a_frames_seal_budget() {
        let budget = quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME;
        let mc = global_collector();
        let large = seat_proof(1, 1, 1500, true, 1, 3 << 20);
        assert!(large.len() > SEAL_BYTES_PER_SENDER && large.len() <= budget);
        assert_eq!(
            mc.add_message_outcome_by(1, large, Provenance::Prover, b"a"),
            SubmitOutcome::Accepted,
            "a sender's first proof above its share"
        );
        assert_eq!(
            mc.add_message_outcome_by(
                1,
                seat_proof(2, 2, 1500, true, 2, 1_000),
                Provenance::Prover,
                b"a",
            ),
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender)),
            "a further proof over the sender's share"
        );
        let mc = global_collector();
        let oversized = seat_proof(3, 3, 1500, true, 3, SEAL_BYTES_PER_PROPOSAL);
        assert!(oversized.len() > SEAL_BYTES_PER_PROPOSAL && oversized.len() <= SEAL_BYTES_HELD);
        let outcome = mc.add_message_outcome_by(1, oversized, Provenance::Prover, b"b");
        assert_ne!(
            outcome,
            SubmitOutcome::Accepted,
            "SEAL-OVERSIZE: a proof over a proposal's seal share was held"
        );
        assert_eq!(
            outcome,
            SubmitOutcome::Filtered(Refusal::UnsendableSeal),
            "SEAL-OVERSIZE-FINAL: a proof over a proposal's seal share was refused retryably, so its sender resends it until its window ends"
        );
        assert!(!Refusal::UnsendableSeal.retryable());
    }

    /// A storage epoch proof of exactly `len` bytes, distinct for each `id`.
    fn epoch_proof_of_len(id: u32, len: usize) -> Vec<u8> {
        let envelope = numbered_epoch_proof(0, 4).len() - 4;
        let proof = numbered_epoch_proof(id, len - envelope);
        assert_eq!(proof.len(), len);
        proof
    }

    /// A proof of exactly a frame's seal budget is an ordinary one: it is
    /// held while another sender holds the one proof over that budget.
    #[test]
    fn a_proof_of_a_frames_seal_budget_is_held_beside_a_larger_one() {
        let budget = quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME;
        let mc = global_collector();
        let by = |data: Vec<u8>, peer: &[u8]| {
            mc.add_message_outcome_by(1, data, Provenance::Prover, peer)
        };
        assert_eq!(
            by(epoch_proof_of_len(1, budget + 1), b"a"),
            SubmitOutcome::Accepted,
            "a proof a byte over a frame's seal budget, held first"
        );
        assert_eq!(
            by(epoch_proof_of_len(2, budget), b"b"),
            SubmitOutcome::Accepted,
            "SEAL-FRAME-EDGE: a proof of a frame's seal budget waited for one over it"
        );
    }

    /// A proof a byte over a frame's seal budget is held from a sender
    /// holding none and rides a proposal at a leader's message cap (12
    /// MiB); from a sender holding another proof it waits, refused
    /// retryably.
    #[test]
    fn a_proof_a_byte_over_a_frames_seal_budget_is_held_from_a_sender_holding_none() {
        let budget = quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME;
        let mc = global_collector();
        let over = epoch_proof_of_len(1, budget + 1);
        assert_eq!(
            mc.add_message_outcome_by(1, over.clone(), Provenance::Prover, b"a"),
            SubmitOutcome::Accepted,
            "SEAL-FRAME-OVER: a proof a byte over a frame's seal budget from a sender holding none was refused"
        );
        let taken = mc
            .snapshot_for_proposal(1, 12 << 20, 100_000, None, &[])
            .unwrap();
        assert!(
            taken.iter().any(|(data, _)| *data == over),
            "SEAL-FRAME-OVER-CARRIED: a proposal left the held proof out"
        );
        let mc = global_collector();
        assert_eq!(
            mc.add_message_outcome_by(1, numbered_epoch_proof(2, 1_000), Provenance::Prover, b"b"),
            SubmitOutcome::Accepted
        );
        assert_eq!(
            mc.add_message_outcome_by(1, epoch_proof_of_len(3, budget + 1), Provenance::Prover, b"b"),
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender)),
            "SEAL-SEAT-ALONE: a proof over a frame's seal budget was held from a sender holding another"
        );
    }

    /// While one proof over a frame's seal budget is held, another sender's
    /// waits, refused retryably, and is held once the first leaves. A third
    /// sender's proof stays held throughout, so the rank's buffer, and what
    /// it counts, outlives the first.
    #[test]
    fn a_second_proof_over_a_frames_seal_budget_waits_for_the_first() {
        let budget = quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME;
        let mc = global_collector();
        let by = |data: Vec<u8>, peer: &[u8]| {
            mc.add_message_outcome_by(1, data, Provenance::Prover, peer)
        };
        assert_eq!(
            by(numbered_epoch_proof(3, 650_000), b"c"),
            SubmitOutcome::Accepted
        );
        let first = epoch_proof_of_len(1, budget + 1);
        assert_eq!(by(first.clone(), b"a"), SubmitOutcome::Accepted);
        let second = epoch_proof_of_len(2, budget + 1);
        assert_eq!(
            by(second.clone(), b"b"),
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender)),
            "SEAL-SEAT-TAKEN: a second proof over a frame's seal budget was held, or refused for good"
        );
        assert!(Refusal::ShareFull(Share::Sender).retryable());
        mc.remove(&[first]);
        assert_eq!(
            by(second, b"b"),
            SubmitOutcome::Accepted,
            "SEAL-SEAT-FREED: a proof over a frame's seal budget was refused after the held one left"
        );
    }

    /// Another sender's held proof over a frame's seal budget leaves the
    /// provers' place to an active prover's proof: each share holds one
    /// such proof, so a peer that is no active prover, or a client, cannot
    /// keep a member's out for as long as it resends one.
    #[test]
    fn another_senders_proof_over_a_frame_leaves_the_place_to_a_provers() {
        let budget = quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME;
        let mc = global_collector();
        let junk = epoch_proof_of_len(1, budget + 1);
        assert_eq!(
            mc.add_message_outcome_by(1, junk, Provenance::Other, b"o"),
            SubmitOutcome::Accepted,
            "another sender's proof over a frame's seal budget, held first"
        );
        let held = Seals::held(&mc.buffers.read().unwrap());
        assert_eq!(
            (held.prover.0, held.other.0),
            (0, 1),
            "the premise: one other sender's proof held, no prover's"
        );
        let member = epoch_proof_of_len(2, budget + 1);
        assert_eq!(
            mc.add_message_outcome_by(1, member, Provenance::Prover, b"a"),
            SubmitOutcome::Accepted,
            "SEAL-SEAT-CLASS: an active prover's proof over a frame's seal budget waited for another sender's"
        );
    }

    /// A prover's copy of another sender's held proof over a frame's seal
    /// budget, from that sender or another, moves it to the provers' share
    /// only while that share holds no other such proof: the provers' place
    /// stays one.
    #[test]
    fn a_promoted_proof_over_a_frame_waits_for_the_provers_place() {
        let budget = quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME;
        let mc = global_collector();
        let first = epoch_proof_of_len(1, budget + 1);
        assert_eq!(
            mc.add_message_outcome_by(1, first.clone(), Provenance::Prover, b"a"),
            SubmitOutcome::Accepted
        );
        let other = epoch_proof_of_len(2, budget + 1);
        assert_eq!(
            mc.add_message_outcome_by(1, other.clone(), Provenance::Other, b"o"),
            SubmitOutcome::Accepted,
            "another sender's proof over a frame's seal budget, held beside a prover's"
        );
        for peer in [&b"o"[..], b"b"] {
            assert_eq!(
                mc.add_message_outcome_by(1, other.clone(), Provenance::Prover, peer),
                SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender)),
                "SEAL-SEAT-PROMOTED: a prover's copy from {peer:?} moved a second proof over a frame's seal budget into the provers' share"
            );
        }
        let held = Seals::held(&mc.buffers.read().unwrap());
        assert_eq!((held.prover.0, held.other.0), (1, 1));
        mc.remove(&[first]);
        assert_eq!(
            mc.add_message_outcome_by(1, other, Provenance::Prover, b"o"),
            SubmitOutcome::Duplicate,
            "SEAL-SEAT-PROMOTED-FREED: the sender's own prover copy was refused after the provers' place freed"
        );
        let held = Seals::held(&mc.buffers.read().unwrap());
        assert_eq!((held.prover.0, held.other.0), (1, 0));
    }

    /// A proof of a proposal's seal share is held and rides a proposal at a
    /// leader's message cap (12 MiB); one a byte larger is refused for good.
    #[test]
    fn a_proof_of_a_proposals_seal_share_is_held_and_one_byte_more_is_not() {
        let mc = global_collector();
        let at = epoch_proof_of_len(1, SEAL_BYTES_PER_PROPOSAL);
        assert_eq!(
            mc.add_message_outcome_by(1, at.clone(), Provenance::Prover, b"a"),
            SubmitOutcome::Accepted,
            "SEAL-SHARE-EDGE: a proof of a proposal's seal share was refused"
        );
        let taken = mc
            .snapshot_for_proposal(1, 12 << 20, 100_000, None, &[])
            .unwrap();
        assert!(
            taken.iter().any(|(data, _)| *data == at),
            "SEAL-SHARE-EDGE-CARRIED: a proposal left the held proof out"
        );
        let mc = global_collector();
        let over = epoch_proof_of_len(2, SEAL_BYTES_PER_PROPOSAL + 1);
        assert_eq!(
            mc.add_message_outcome_by(1, over, Provenance::Prover, b"b"),
            SubmitOutcome::Filtered(Refusal::UnsendableSeal),
            "SEAL-SHARE-OVER: a proof a byte over a proposal's seal share was not refused for good"
        );
    }

    /// A prover's copy of another sender's held storage epoch proof moves it
    /// into the prover's own share: six other senders deliver a proof each,
    /// and one prover's copies promote only as many as its share holds.
    #[test]
    fn a_promoted_proof_counts_toward_the_promoting_senders_share() {
        let mc = global_collector();
        let len = 650_000;
        for id in 1..=6u32 {
            assert_eq!(
                mc.add_message_outcome_by(
                    1,
                    numbered_epoch_proof(id, len),
                    Provenance::Other,
                    &id.to_be_bytes()
                ),
                SubmitOutcome::Accepted,
                "other sender {id}"
            );
        }
        let promoted = (1..=6u32)
            .filter(|&id| {
                mc.add_message_outcome_by(
                    1,
                    numbered_epoch_proof(id, len),
                    Provenance::Prover,
                    b"p",
                ) == SubmitOutcome::Duplicate
            })
            .count();
        let share = SEAL_BYTES_PER_SENDER / numbered_epoch_proof(0, len).len();
        let held = Seals::held(&mc.buffers.read().unwrap());
        assert_eq!(
            (promoted, held.prover.0),
            (share, share),
            "SEAL-PROMOTE: one prover promoted {promoted} other senders' proofs, its share holds {share}"
        );
    }

    /// A sender's prover copy of a proof it delivered as another sender's
    /// moves it into the provers' share within its own share: the proof is
    /// its own, so its seat is not another proof's.
    #[test]
    fn a_senders_own_prover_copy_promotes_its_held_proof() {
        let mc = global_collector();
        let proof = numbered_epoch_proof(1, 650_000);
        assert_eq!(
            mc.add_message_outcome_by(1, proof.clone(), Provenance::Other, b"p"),
            SubmitOutcome::Accepted
        );
        assert_eq!(
            mc.add_message_outcome_by(1, proof, Provenance::Prover, b"p"),
            SubmitOutcome::Duplicate,
            "SEAL-OWN-COPY: a sender's prover copy of its own held proof was refused"
        );
        let held = Seals::held(&mc.buffers.read().unwrap());
        assert_eq!(
            (held.prover.0, held.other.0),
            (1, 0),
            "SEAL-OWN-COPY: the sender's own copy did not move to the provers' share"
        );
    }

    /// A sender holds at most [`SEALS_PER_SENDER`] proofs, however small:
    /// its next 100 KB proof is refused, and another sender's is held. Once
    /// one of its proofs leaves, removed or carried by a finalized frame, it
    /// is held one more.
    #[test]
    fn a_sender_holds_at_most_its_count_of_proofs() {
        let mc = global_collector();
        let by = |data: Vec<u8>, peer: &[u8]| {
            mc.add_message_outcome_by(1, data, Provenance::Prover, peer)
        };
        let proof = |id: u8| seat_proof(id, id, 1500, true, id, 100_000);
        let n = SEALS_PER_SENDER as u8;
        assert!((SEALS_PER_SENDER + 1) * proof(1).len() <= SEAL_BYTES_PER_SENDER);
        for id in 1..=n {
            assert_eq!(by(proof(id), b"a"), SubmitOutcome::Accepted, "proof {id}");
        }
        assert_eq!(
            by(proof(n + 1), b"a"),
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender)),
            "SEAL-COUNT: a sender's proof past its count was held"
        );
        assert_eq!(
            by(proof(n + 2), b"b"),
            SubmitOutcome::Accepted,
            "another sender's"
        );
        mc.remove(&[proof(1)]);
        assert_eq!(
            by(proof(n + 1), b"a"),
            SubmitOutcome::Accepted,
            "SEAL-SENDER-RELEASE: a sender's proof left and its share stayed full"
        );
        mc.mark_finalized(&[proof(2)]);
        assert_eq!(
            by(proof(n + 3), b"a"),
            SubmitOutcome::Accepted,
            "SEAL-SENDER-RELEASE: a finalized frame carried a sender's proof and its share stayed full"
        );
        assert_eq!(
            by(proof(n + 4), b"a"),
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender)),
            "a sender's share full again"
        );
    }

    /// A sender's share sums its proofs at every rank: its third 720 KB
    /// proof, at a third rank, goes over it; another sender's is held.
    #[test]
    fn a_senders_share_sums_its_proofs_across_ranks() {
        let mc = global_collector();
        let by = |rank: u64, data: Vec<u8>, peer: &[u8]| {
            mc.add_message_outcome_by(rank, data, Provenance::Prover, peer)
        };
        let len = 720_000;
        for rank in 1..=2u64 {
            assert_eq!(
                by(rank, seat_proof(rank as u8, 1, 1500, true, 1, len), b"a"),
                SubmitOutcome::Accepted,
                "rank {rank}"
            );
        }
        let third = seat_proof(3, 1, 1500, true, 1, len);
        assert!(3 * len > SEAL_BYTES_PER_SENDER && 2 * third.len() < SEAL_BYTES_PER_SENDER);
        assert_eq!(
            by(3, third.clone(), b"a"),
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender)),
            "SEAL-SENDER-RANKS: a sender's proofs at other ranks were not counted toward its share"
        );
        assert_eq!(
            by(3, third, b"b"),
            SubmitOutcome::Accepted,
            "another sender's"
        );
    }

    /// One bundle of storage epoch proofs, each of another member from
    /// `first` on with `seats` seats of no frames, bindings or STARK (about
    /// 22 bytes a seat), as many as fit in `budget` bytes, with its seats.
    fn many_seat_bundle(first: u32, seats: usize, budget: usize) -> (Vec<u8>, usize) {
        use quil_execution::global_intrinsic::storage_epoch_proof::{
            SeatProof, StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
        };
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let (mut requests, mut len) = (Vec::new(), 16);
        for member in first.. {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&member.to_be_bytes());
            let proof = StorageEpochProof {
                member: id,
                seats: (0..seats)
                    .map(|shard| SeatProof {
                        shard_filter: vec![shard as u8],
                        epoch: 1500,
                        seals: true,
                        ..Default::default()
                    })
                    .collect(),
                proof: Vec::new(),
            };
            let request = CanonicalMessageRequest {
                inner_type_prefix: TYPE_STORAGE_EPOCH_PROOF,
                inner_bytes: proof.to_canonical_bytes(),
            };
            let request_len = 4 + request.to_canonical_bytes().unwrap().len();
            if len + request_len > budget {
                break;
            }
            len += request_len;
            requests.push(Some(request));
        }
        let count = requests.len() * seats;
        let bundle = CanonicalMessageBundle {
            requests,
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap();
        (bundle, count)
    }

    /// The seat lookups [`SenderSeals::of`] makes on this thread in `f`.
    fn seat_lookups<T>(f: impl FnOnce() -> T) -> (T, usize) {
        let before = SEAT_LOOKUPS.with(|n| n.get());
        let out = f();
        (out, SEAT_LOOKUPS.with(|n| n.get()) - before)
    }

    /// The work a held storage epoch proof's submit does under the buffers'
    /// lock is bounded: a bundle of about 190k seats within a frame's seal
    /// budget is refused for good before any seat lookup; a sender holding
    /// nothing costs none, however many ranks hold proofs; one holding a
    /// proof costs at most one proof's seats a rank it holds proofs at.
    #[test]
    fn a_held_proofs_seat_lookups_are_bounded() {
        use quil_execution::global_intrinsic::storage_epoch_proof::MAX_SEATS;
        let budget = quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME;
        let max_seats = MAX_SEATS as usize;
        let mc = global_collector();
        let by = |rank: u64, data: Vec<u8>, peer: &[u8]| {
            mc.add_message_outcome_by(rank, data, Provenance::Prover, peer)
        };
        let ranks = 40u64;
        for rank in 1..=ranks {
            assert_eq!(
                by(
                    rank,
                    seat_proof(rank as u8, 1, 1500, true, 1, 1_000),
                    &rank.to_be_bytes()
                ),
                SubmitOutcome::Accepted,
                "rank {rank}"
            );
        }
        assert_eq!(
            by(1, seat_proof(200, 1, 1500, true, 2, 1_000), b"a"),
            SubmitOutcome::Accepted
        );
        let (bundle, seats) = many_seat_bundle(0, max_seats, budget);
        assert!(bundle.len() <= budget && seats > 180_000, "{seats} seats");
        let (outcome, lookups) = seat_lookups(|| by(2, bundle, b"a"));
        assert!(
            lookups <= max_seats,
            "SEAL-SEAT-WORK: a {seats}-seat bundle made {lookups} seat lookups under the buffers' lock"
        );
        assert_eq!(
            outcome,
            SubmitOutcome::Filtered(Refusal::UnsendableSeal),
            "a bundle proving more seats than one proof covers"
        );
        let (one, seats) = many_seat_bundle(1 << 20, max_seats, 7_000);
        assert_eq!(seats, max_seats);
        let (outcome, lookups) = seat_lookups(|| by(2, one, b"z"));
        assert_eq!(outcome, SubmitOutcome::Accepted);
        assert_eq!(
            lookups,
            0,
            "SEAL-SEAT-WORK: a sender holding nothing made {lookups} seat lookups across {ranks} ranks"
        );
        let (other, _) = many_seat_bundle(2 << 20, max_seats, 7_000);
        let (outcome, lookups) = seat_lookups(|| by(3, other, b"a"));
        assert_eq!(outcome, SubmitOutcome::Accepted);
        assert!(
            lookups <= max_seats,
            "SEAL-SEAT-WORK: a sender holding a proof at one rank made {lookups} seat lookups"
        );
    }

    /// Held storage epoch proofs that age out without riding a frame are
    /// counted for the summary line.
    #[test]
    fn held_storage_epoch_proofs_that_age_out_are_counted() {
        let mc = global_collector();
        for id in 1..=3 {
            assert_eq!(
                mc.add_message_outcome(1, numbered_epoch_proof(id, 100_000)),
                SubmitOutcome::Accepted
            );
        }
        for rank in 1..=RETENTION_WINDOW + 1 {
            mc.prune_after_finalization(rank);
        }
        assert_eq!(mc.seals_aged_out(), 0, "held within the retention window");
        mc.prune_after_finalization(RETENTION_WINDOW + 2);
        assert_eq!(
            mc.seals_aged_out(),
            3,
            "seal-hold aged-out-count: {} of 3 aged-out proofs counted",
            mc.seals_aged_out()
        );
    }

    /// An active prover's held storage epoch proof that ages out is a
    /// warning: its sender was told it was accepted and does not resend it.
    /// Other senders' proofs aging out alone log at info.
    #[test]
    fn an_active_provers_aged_out_epoch_proof_logs_a_warning() {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _logs = logs.install();
        let text = "held storage epoch proofs dropped without riding a frame";
        let age_out = |provenance: Provenance| {
            let mc = global_collector();
            assert_eq!(
                mc.add_message_outcome_from(1, numbered_epoch_proof(1, 100_000), provenance),
                SubmitOutcome::Accepted
            );
            for rank in 1..=RETENTION_WINDOW + 2 {
                mc.prune_after_finalization(rank);
            }
        };
        age_out(Provenance::Other);
        let lines = logs.lines_with(text);
        assert!(
            lines.len() == 1 && lines[0].contains("INFO"),
            "an other sender's aged-out proof logged {lines:?}"
        );
        age_out(Provenance::Prover);
        let lines = logs.lines_with(text);
        assert!(
            lines.len() == 2 && lines[1].contains("WARN"),
            "seal-aged warn: an active prover's aged-out proof logged {lines:?}"
        );
    }

    /// The submit paths look up whether a sender is an active prover only
    /// for a message carrying a storage epoch proof, the one kind held by
    /// sender: the lookup ran for every submit and gossip message.
    #[test]
    fn the_prover_lookup_runs_only_for_storage_epoch_proofs() {
        use quil_execution::global_intrinsic::storage_epoch_proof::TYPE_STORAGE_EPOCH_PROOF;
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let lookups = &std::cell::Cell::new(0usize);
        let lookup = |prover: bool| {
            move || {
                lookups.set(lookups.get() + 1);
                prover
            }
        };
        let proof = numbered_epoch_proof(1, 1_000);
        // A proof after another operation in one bundle.
        let mixed = CanonicalMessageBundle {
            requests: vec![
                Some(CanonicalMessageRequest {
                    inner_type_prefix: 0x0301,
                    inner_bytes: vec![0, 0, 3, 1, 9, 9],
                }),
                None,
                Some(CanonicalMessageRequest {
                    inner_type_prefix: TYPE_STORAGE_EPOCH_PROOF,
                    inner_bytes: proof[20..proof.len() - 8].to_vec(),
                }),
            ],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap();
        assert!(
            storage_kinds(&mixed).seal,
            "the mixed bundle carries a proof"
        );
        let others = [
            b"msg-a".to_vec(),
            one_request(0x0301, vec![0, 0, 3, 1, 9, 9]),
            // A bundle claiming 2^32 - 1 requests and holding none.
            vec![0, 0, 3, 0x12, 0xff, 0xff, 0xff, 0xff],
            proof[..proof.len() / 2].iter().map(|b| b ^ 0x55).collect(),
        ];
        for (i, data) in others.iter().enumerate() {
            let provenance = sender_provenance(data, lookup(false));
            assert_eq!(
                lookups.get(),
                0,
                "provenance seal-only: message {i} without a storage epoch proof ran the lookup"
            );
            assert_eq!(provenance, Provenance::Prover, "message {i}");
        }
        assert_eq!(sender_provenance(&proof, lookup(false)), Provenance::Other);
        assert_eq!(sender_provenance(&proof, lookup(true)), Provenance::Prover);
        assert_eq!(sender_provenance(&mixed, lookup(false)), Provenance::Other);
        assert_eq!(
            lookups.get(),
            3,
            "each storage epoch proof ran the lookup once"
        );
    }

    /// A prover's copy of a storage epoch proof that races another sender's
    /// copy promotes it: the other copy is held after the prover's copy
    /// found none held and before it is filed. The prover's copy was a
    /// duplicate and the proof stayed in the other senders' share.
    #[test]
    fn a_provers_copy_racing_another_senders_copy_promotes_it() {
        let mc = std::sync::Arc::new(global_collector());
        let proof = numbered_epoch_proof(1, 100_000);
        let (racer, copy) = (mc.clone(), proof.clone());
        set_file_gap_hook(Box::new(move || {
            assert_eq!(
                racer.add_message_outcome_from(1, copy, Provenance::Other),
                SubmitOutcome::Accepted
            );
        }));
        assert_eq!(
            mc.add_message_outcome_from(1, proof, Provenance::Prover),
            SubmitOutcome::Duplicate
        );
        let held = Seals::held(&mc.buffers.read().unwrap());
        assert_eq!(
            (held.prover.0, held.other.0),
            (1, 0),
            "seal-race promoted: (provers', others') proofs held {held:?}"
        );
    }

    fn counting_verifier(
        verdict: impl Fn(u64) -> ShardFrameVerdict + Send + Sync + 'static,
    ) -> (
        ShardFrameVerifier,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = calls.clone();
        let verifier: ShardFrameVerifier = std::sync::Arc::new(move |data: &[u8]| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            verdict(extract_shard_frame_keys(data)[0].1)
        });
        (verifier, calls)
    }

    #[test]
    fn a_verified_frame_supersedes_its_shards_lower_frames_and_copies() {
        let mc = MessageCollector::new();
        let (verifier, calls) = counting_verifier(|_| ShardFrameVerdict::Valid);
        mc.set_shard_frame_verifier(verifier);
        let first = shard_bundle(0x11, 5, 0, 1);
        assert!(mc.requires_verification(&first));
        assert_eq!(
            mc.add_message_outcome(3, first.clone()),
            SubmitOutcome::Accepted
        );
        assert!(mc.is_verified(&first));
        // Another member's copy of frame 5, and an older frame: nothing new.
        assert!(!mc.requires_verification(&shard_bundle(0x11, 5, 1, 2)));
        assert_eq!(
            mc.add_message_outcome(3, shard_bundle(0x11, 5, 1, 2)),
            SubmitOutcome::Duplicate
        );
        assert_eq!(
            mc.add_message_outcome(3, shard_bundle(0x11, 4, 0, 3)),
            SubmitOutcome::Duplicate
        );
        assert_eq!(
            mc.add_message_outcome(3, shard_bundle(0x22, 9, 0, 4)),
            SubmitOutcome::Accepted
        );
        // A higher frame replaces the shard's held proof, at any rank.
        assert_eq!(
            mc.add_message_outcome(4, shard_bundle(0x11, 7, 0, 5)),
            SubmitOutcome::Accepted
        );
        assert_eq!(mc.total_pending(), 2);
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            3,
            "copies and older frames skip verification"
        );
        let mut held: Vec<_> = mc
            .collect_for_rank(4)
            .iter()
            .map(|m| extract_shard_frame_keys(m)[0].clone())
            .collect();
        held.sort();
        assert_eq!(held, vec![(vec![0x11; 32], 7), (vec![0x22; 32], 9)]);
    }

    /// Another member's copy of a verified frame adds the signers the held one
    /// lacks, whatever its count, and no copy does once a finalized frame
    /// carried the frame; each addition costs one verification, a copy naming
    /// nobody new none.
    #[test]
    fn a_copy_with_more_signers_replaces_the_held_copy_until_inclusion() {
        let mc = MessageCollector::new();
        let (verifier, calls) = counting_verifier(|_| ShardFrameVerdict::Valid);
        mc.set_shard_frame_verifier(verifier);
        let verified = || calls.load(std::sync::atomic::Ordering::SeqCst);
        let quorum = certified_shard_bundle(0x11, 5, 5, 0);
        assert_eq!(mc.add_message_outcome(3, quorum), SubmitOutcome::Accepted);
        // As many signers, one of them new.
        let same = certified_shard_bundle(0x11, 5, 5, 1);
        assert!(mc.requires_verification(&same));
        assert_eq!(mc.add_message_outcome(3, same), SubmitOutcome::Accepted);
        assert_eq!(verified(), 2);
        assert_eq!(
            extract_shard_frame_copies(&mc.collect_for_rank(3)[0])[0].2,
            6
        );
        // Nobody new.
        let fewer = certified_shard_bundle(0x11, 5, 6, 0);
        assert!(!mc.requires_verification(&fewer));
        assert_eq!(mc.add_message_outcome(3, fewer), SubmitOutcome::Duplicate);
        assert_eq!(verified(), 2, "nobody new: not verified");
        let held = mc.collect_for_rank(3);
        // The frame rides a finalized GLOBAL frame: the window ends.
        mc.mark_finalized(&held);
        let all = certified_shard_bundle(0x11, 5, 7, 0);
        assert!(!mc.requires_verification(&all));
        assert_eq!(mc.add_message_outcome(3, all), SubmitOutcome::Duplicate);
        assert_eq!(verified(), 2, "never verified after inclusion");
        assert_eq!(mc.total_pending(), 0);
        // The next frame is held as before.
        assert_eq!(
            mc.add_message_outcome(3, certified_shard_bundle(0x11, 6, 5, 0)),
            SubmitOutcome::Accepted
        );
    }

    /// A proposal copies a held copy naming more signers than the verified
    /// one too, for its leader to try first (`select_shard_tips`); copies
    /// keep arrival order.
    #[test]
    fn a_proposal_copies_a_held_copy_with_more_signers() {
        let mc = MessageCollector::new();
        let verifier: ShardFrameVerifier = std::sync::Arc::new(|data: &[u8]| {
            if extract_shard_frame_copies(data)[0].2 == 7 {
                ShardFrameVerdict::Unavailable("state".into())
            } else {
                ShardFrameVerdict::Valid
            }
        });
        mc.set_shard_frame_verifier(verifier);
        let quorum = certified_shard_bundle(0x11, 5, 5, 0);
        let all = certified_shard_bundle(0x11, 5, 7, 0);
        assert_eq!(
            mc.add_message_outcome(3, quorum.clone()),
            SubmitOutcome::Accepted
        );
        assert_eq!(
            mc.add_message_outcome(3, all.clone()),
            SubmitOutcome::Accepted,
            "held unverified: it names more signers than the verified copy"
        );
        let taken = mc
            .snapshot_for_proposal(3, 1 << 20, 100, None, &[])
            .unwrap();
        assert_eq!(taken, vec![(quorum, true), (all, false)]);
    }

    #[test]
    fn a_forged_shard_frame_is_refused_and_moves_nothing() {
        let mc = MessageCollector::new();
        let (verifier, _) = counting_verifier(|frame| {
            if frame >= 100 {
                ShardFrameVerdict::Invalid("certificate".into())
            } else {
                ShardFrameVerdict::Valid
            }
        });
        mc.set_shard_frame_verifier(verifier);
        assert_eq!(
            mc.add_message_outcome(1, shard_bundle(0x11, 5, 0, 0)),
            SubmitOutcome::Accepted
        );
        let refused = mc.add_message_outcome(1, shard_bundle(0x11, 1_000, 0, 0));
        assert_eq!(refused, SubmitOutcome::Filtered(Refusal::InvalidShardFrame));
        assert!(!Refusal::InvalidShardFrame.retryable());
        assert_eq!(mc.total_pending(), 1, "the real proof is still held");
        assert_eq!(
            mc.add_message_outcome(1, shard_bundle(0x11, 6, 0, 0)),
            SubmitOutcome::Accepted
        );
        assert_eq!(mc.total_pending(), 1);
    }

    #[test]
    fn unverifiable_shard_frames_are_held_unverified() {
        let mc = MessageCollector::new();
        let (verifier, _) = counting_verifier(|_| ShardFrameVerdict::Unavailable("state".into()));
        mc.set_shard_frame_verifier(verifier);
        assert_eq!(
            mc.add_message_outcome(1, shard_bundle(0x11, 5, 0, 0)),
            SubmitOutcome::Accepted
        );
        assert_eq!(
            mc.add_message_outcome(1, shard_bundle(0x11, 4, 0, 0)),
            SubmitOutcome::Accepted
        );
        assert_eq!(
            mc.total_pending(),
            2,
            "an unverified frame supersedes nothing"
        );
        assert!(!mc.is_verified(&shard_bundle(0x11, 5, 0, 0)));
        assert!(Refusal::RankFull.retryable() && !Refusal::InvalidShardFrame.retryable());
        // Without a verifier, frames are held unverified and supersede nothing.
        let plain = MessageCollector::new();
        assert!(!plain.requires_verification(&shard_bundle(0x11, 5, 0, 0)));
        assert!(plain.add_message(1, shard_bundle(0x11, 5, 0, 0)));
        assert!(plain.add_message(1, shard_bundle(0x11, 4, 0, 0)));
        assert!(!plain.is_verified(&shard_bundle(0x11, 5, 0, 0)));
    }

    #[test]
    fn copies_of_the_same_requests_are_one_message() {
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let bundle = |timestamp: i64| {
            let req = CanonicalMessageRequest {
                inner_type_prefix: 0x0301,
                inner_bytes: b"join".to_vec(),
            };
            CanonicalMessageBundle {
                requests: vec![Some(req)],
                timestamp,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let mc = MessageCollector::new();
        assert_eq!(
            mc.add_message_outcome(1, bundle(1)),
            SubmitOutcome::Accepted
        );
        assert_eq!(
            mc.add_message_outcome(2, bundle(2)),
            SubmitOutcome::Duplicate,
            "resent a minute later"
        );
        mc.mark_finalized(&[bundle(3)]);
        assert_eq!(mc.total_pending(), 0, "consumed by any copy");
        assert_eq!(
            mc.add_message_outcome(3, bundle(4)),
            SubmitOutcome::Duplicate
        );
    }

    #[test]
    fn a_private_copy_keeps_what_was_verified() {
        let public = MessageCollector::new();
        let (verifier, _) = counting_verifier(|_| ShardFrameVerdict::Valid);
        public.set_shard_frame_verifier(verifier);
        assert!(public.add_message(1, shard_bundle(0x11, 5, 0, 0)));
        assert!(public.add_message(1, b"plain".to_vec()));
        let copy = MessageCollector::new();
        for (data, verified) in public
            .snapshot_for_proposal(2, 4096, 100, None, &[])
            .unwrap()
        {
            if verified {
                copy.add_verified_message(2, data);
            } else {
                copy.add_message(2, data);
            }
        }
        assert!(copy.is_verified(&shard_bundle(0x11, 5, 0, 0)));
        assert!(!copy.is_verified(b"plain"));
        assert_eq!(
            copy.add_message_outcome(2, shard_bundle(0x11, 4, 0, 0)),
            SubmitOutcome::Duplicate
        );
    }

    #[test]
    fn a_stall_backlog_outlives_the_first_frame_after_it() {
        let mc = MessageCollector::new();
        for rank in 1..=11 {
            mc.prune_after_finalization(rank);
        }
        // Filed at the last finalized rank while views end without a frame.
        assert!(mc.add_message(11, b"backlog".to_vec()));
        assert_eq!(
            mc.snapshot_for_execution(400, 4096, 100).unwrap(),
            vec![b"backlog".to_vec()]
        );
        // Counted in views, the first frame after the stall dropped it.
        mc.prune_after_finalization(500);
        assert_eq!(mc.pending_count(11), 1);
        for rank in 501..=509 {
            mc.prune_after_finalization(rank);
        }
        assert_eq!(mc.pending_count(11), 1, "kept for ten finalized frames");
        mc.prune_after_finalization(510);
        assert_eq!(mc.pending_count(11), 0);
        // A replayed or older finalization ages nothing.
        assert!(mc.add_message(510, b"fresh".to_vec()));
        mc.prune_after_finalization(509);
        mc.prune_after_finalization(510);
        assert_eq!(mc.pending_count(510), 1);
    }

    #[test]
    fn arrivals_are_filed_no_older_than_the_newest_finalized_frame() {
        let mc = MessageCollector::new();
        // A restarted archive's submit handler files at rank 0 until it
        // finalizes a frame; it is kept for ten finalized frames.
        assert!(mc.add_message(0, b"early".to_vec()));
        for rank in 1000..1010 {
            mc.prune_after_finalization(rank);
        }
        assert_eq!(mc.pending_count(0), 1);
        // Later arrivals with the lagging rank are filed at the newest frame.
        assert!(mc.add_message(0, b"late".to_vec()));
        assert_eq!(mc.pending_count(1009), 1);
        assert!(
            !mc.add_message(3, b"late".to_vec()),
            "deduplicated at the filed rank"
        );
        assert_eq!(mc.snapshot_for_execution(1010, 4096, 100).unwrap().len(), 2);
        mc.prune_after_finalization(1010);
        assert_eq!(mc.pending_count(0), 0);
        assert_eq!(mc.pending_count(1009), 1);
    }

    /// What a GLOBAL proposal of frame 9 copies from `mc`.
    fn proposable(mc: &MessageCollector) -> Vec<Vec<u8>> {
        mc.snapshot_for_proposal(u64::MAX, 4096, 100, Some(9), &[])
            .unwrap()
            .into_iter()
            .map(|(raw, _)| raw)
            .collect()
    }

    #[test]
    fn a_message_set_aside_is_left_out_of_proposals_until_it_ages_out() {
        let mc = MessageCollector::new();
        let (heavy, light) = (b"heavy".to_vec(), b"light".to_vec());
        assert!(mc.add_message(1, heavy.clone()));
        mc.set_aside(&heavy);
        mc.set_aside(&heavy);
        for rank in 1000..1010 {
            mc.prune_after_finalization(rank);
            assert!(
                proposable(&mc).is_empty(),
                "SET-ASIDE: a message set aside was copied for a proposal"
            );
            assert_eq!(mc.set_aside_held(), 1);
        }
        assert_eq!(mc.pending_count(1), 1, "it stays pending");
        mc.prune_after_finalization(1010);
        assert!(mc.add_message(1010, light.clone()));
        assert_eq!(proposable(&mc), vec![light.clone()]);
        assert_eq!(
            mc.set_aside_held(),
            0,
            "SET-ASIDE-AGED: a message that aged out is still set aside"
        );
        assert!(mc.add_message(1010, heavy.clone()));
        assert_eq!(proposable(&mc).len(), 2, "sent again, it is tried again");
    }

    #[test]
    fn a_messages_least_cost_is_kept_while_it_is_held() {
        let mc = MessageCollector::new();
        let heavy = b"heavy".to_vec();
        assert!(mc.add_message(1, heavy.clone()));
        let cost = |time, writes, bytes| TrialMessage {
            time: Duration::from_secs(time),
            writes,
            bytes,
            stop: None,
        };
        mc.note_least_cost(&heavy, cost(3, 10, 200));
        mc.note_least_cost(&heavy, cost(2, 20, 100));
        assert_eq!(proposable(&mc).len(), 1, "it is still proposed");
        assert_eq!(
            mc.least_cost(&heavy),
            cost(3, 20, 200),
            "LEAST-COST: not the most known of each"
        );
        assert_eq!(mc.least_cost(b"light"), TrialMessage::default());
        for rank in 1000..1011 {
            mc.prune_after_finalization(rank);
        }
        proposable(&mc);
        assert_eq!(
            mc.least_cost(&heavy),
            TrialMessage::default(),
            "LEAST-COST-AGED: kept for a message no longer held"
        );
        for at in 0..SET_ASIDE_HELD + 5 {
            mc.note_least_cost(format!("message {at}").as_bytes(), cost(1, 1, 1));
        }
        assert_eq!(mc.least_costs.lock().unwrap().len(), SET_ASIDE_HELD);
    }

    #[test]
    fn messages_set_aside_are_bounded_and_the_oldest_is_tried_again() {
        let mc = MessageCollector::new();
        let raw = |at: usize| format!("message {at}").into_bytes();
        for at in 0..SET_ASIDE_HELD + 5 {
            mc.set_aside(&raw(at));
        }
        assert_eq!(
            mc.set_aside_held(),
            SET_ASIDE_HELD,
            "SET-ASIDE-BOUND: the set grew past its bound"
        );
        let kept = mc.set_aside.lock().unwrap().clone();
        assert!(!kept.contains(&message_key(&raw(4))));
        assert!(kept.contains(&message_key(&raw(5))));
    }

    #[test]
    fn collect_prunes_old_ranks() {
        let mc = MessageCollector::new();
        mc.add_message(1, b"old".to_vec());
        mc.add_message(15, b"recent".to_vec());
        mc.add_message(20, b"new".to_vec());

        let msgs = mc.collect_for_rank(20);
        // collect_for_rank PEEKS every live rank `<= rank` (including the
        // about-to-age-out rank 1) before pruning, so all 3 are returned.
        assert_eq!(msgs.len(), 3);
        // Retention prune runs AFTER the peek: rank 1 < 20 - WINDOW(10) is
        // dropped; ranks 15 and 20 survive and are NOT consumed (collect is
        // non-destructive).
        assert_eq!(mc.pending_count(1), 0);
        assert_eq!(mc.pending_count(15), 1);
        assert_eq!(mc.pending_count(20), 1);
        assert_eq!(mc.total_pending(), 2);
    }

    #[test]
    fn prover_only_mode() {
        let mc = MessageCollector::new();
        mc.set_prover_only_mode(true);

        // Non-prover message rejected
        assert!(!mc.add_message(1, b"random-data-here".to_vec()));

        // Prover message accepted (0x00000312 = MessageBundle type prefix)
        let mut bundle = 0x0312u32.to_be_bytes().to_vec();
        bundle.extend_from_slice(b"payload");
        assert!(mc.add_message(1, bundle));

        // Direct prover op (0x00000301 = ProverJoin type prefix)
        let mut join = 0x0301u32.to_be_bytes().to_vec();
        join.extend_from_slice(b"join-data");
        assert!(mc.add_message(1, join));

        assert_eq!(mc.pending_count(1), 2);
    }

    #[test]
    fn add_message_outcome_distinguishes_accepted_duplicate_filtered() {
        let mc = MessageCollector::new();
        // A prover op (0x0301 = ProverJoin): new → Accepted, re-submit →
        // Duplicate (the collector already holds it — NOT a drop, so a submit
        // handler reports success and the prover doesn't see a transport error).
        let mut bundle = 0x0301u32.to_be_bytes().to_vec();
        bundle.extend_from_slice(b"prover-op");
        assert_eq!(
            mc.add_message_outcome(1, bundle.clone()),
            SubmitOutcome::Accepted
        );
        assert_eq!(mc.add_message_outcome(1, bundle), SubmitOutcome::Duplicate);
        // In prover-only mode a non-prover message is a REAL reject (Filtered).
        mc.set_prover_only_mode(true);
        assert_eq!(
            mc.add_message_outcome(2, b"not-a-prover-message".to_vec()),
            SubmitOutcome::Filtered(Refusal::ProverOnly)
        );
        mc.set_prover_only_mode(false);
        // A rank over its byte cap refuses, and says so.
        assert_eq!(
            mc.add_message_outcome(4, vec![0; MAX_BYTES_PER_RANK + 1]),
            SubmitOutcome::Filtered(Refusal::RankFull)
        );
        assert_eq!(Refusal::RankFull.reason(), "rank buffer full");
        mc.set_prover_only_mode(true);
        // The bool `add_message` wrapper is unchanged: true only for Accepted.
        let mut b2 = 0x0301u32.to_be_bytes().to_vec();
        b2.extend_from_slice(b"another");
        assert!(mc.add_message(3, b2.clone()));
        assert!(!mc.add_message(3, b2));
    }

    /// A collector nothing consumes holds nothing, whatever arrives: a submit
    /// is refused for good (no retry), names why, and neither fills the rank
    /// nor counts as delivered.
    #[test]
    fn a_collector_with_no_proposer_refuses_everything_and_holds_nothing() {
        let mc = MessageCollector::new();
        mc.set_no_proposer();
        let refused = SubmitOutcome::Filtered(Refusal::NoProposer);
        let chunk = vec![0x03; 1 << 20];
        for n in 0..(MAX_BYTES_PER_RANK >> 20) + 2 {
            let mut data = 0x0301u32.to_be_bytes().to_vec();
            data.extend_from_slice(&(n as u64).to_be_bytes());
            data.extend_from_slice(&chunk);
            assert_eq!(mc.add_message_outcome(7, data), refused);
        }
        assert_eq!(
            mc.add_message_outcome_from(7, shard_bundle(1, 1, 0, 1), Provenance::Other),
            refused
        );
        assert!(!mc.add_message(7, b"prover-op".to_vec()));
        assert_eq!(mc.pending_totals(), (0, 0), "nothing is held");
        assert!(!Refusal::NoProposer.retryable());
        assert!(Refusal::NoProposer.reason().contains("not an archive"));
    }

    /// The default collector, an archive's, still holds what it is sent.
    #[test]
    fn a_collector_with_a_proposer_holds_what_it_accepts() {
        let mc = MessageCollector::new();
        assert_eq!(
            mc.add_message_outcome(7, b"prover-op".to_vec()),
            SubmitOutcome::Accepted
        );
        assert_eq!(mc.pending_count(7), 1);
    }

    #[test]
    fn collect_empty_rank() {
        let mc = MessageCollector::new();
        assert!(mc.collect_for_rank(999).is_empty());
    }

    #[test]
    fn dedup_shard_frames_first_seen_accepted() {
        let mc = MessageCollector::new();
        let shards = vec![(vec![0xAAu8; 32], 100u64)];
        assert!(mc.dedup_shard_frames(&shards));
    }

    #[test]
    fn dedup_shard_frames_higher_frame_accepted() {
        let mc = MessageCollector::new();
        assert!(mc.dedup_shard_frames(&vec![(vec![0xAAu8; 32], 100)]));
        assert!(mc.dedup_shard_frames(&vec![(vec![0xAAu8; 32], 101)]));
    }

    #[test]
    fn dedup_shard_frames_same_or_lower_frame_rejected() {
        let mc = MessageCollector::new();
        assert!(mc.dedup_shard_frames(&vec![(vec![0xAAu8; 32], 100)]));
        // Same frame → reject.
        assert!(!mc.dedup_shard_frames(&vec![(vec![0xAAu8; 32], 100)]));
        // Lower frame → reject.
        assert!(!mc.dedup_shard_frames(&vec![(vec![0xAAu8; 32], 99)]));
    }

    #[test]
    fn dedup_shard_frames_per_shard_independent() {
        let mc = MessageCollector::new();
        assert!(mc.dedup_shard_frames(&vec![(vec![0xAAu8; 32], 100)]));
        // Different shard, same frame number — accepted.
        assert!(mc.dedup_shard_frames(&vec![(vec![0xBBu8; 32], 100)]));
    }

    #[test]
    fn dedup_shard_frames_bundle_atomic() {
        // Bundle with two shards: one fresh, one stale → entire
        // bundle rejected and the fresh frame's high-water mark is
        // NOT advanced.
        let mc = MessageCollector::new();
        assert!(mc.dedup_shard_frames(&vec![(vec![0xAAu8; 32], 100)]));
        let bundle = vec![
            (vec![0xBBu8; 32], 50),  // fresh
            (vec![0xAAu8; 32], 100), // stale
        ];
        assert!(!mc.dedup_shard_frames(&bundle));
        // 0xBB should still be acceptable on its own.
        assert!(mc.dedup_shard_frames(&vec![(vec![0xBBu8; 32], 50)]));
    }

    #[test]
    fn clear_shard_frame_dedup_resets() {
        let mc = MessageCollector::new();
        assert!(mc.dedup_shard_frames(&vec![(vec![0xAAu8; 32], 100)]));
        mc.clear_shard_frame_dedup();
        // Same frame number now accepted because cache is empty.
        assert!(mc.dedup_shard_frames(&vec![(vec![0xAAu8; 32], 100)]));
    }

    #[test]
    fn committed_split_and_merge_refresh_admission_without_remote_size_poll() {
        use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        use quil_types::store::{ClockStore, ShardInfo, ShardsStore};

        let rocks = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(rocks.inner());
        let shards = quil_store::RocksShardsStore::new(rocks.inner());
        let collector = MessageCollector::new();
        let app = [0x51; 32];
        let mut key = vec![1, 2, 3];
        key.extend_from_slice(&app);
        let row = |prefix| ShardInfo {
            shard_key: key.clone(),
            prefix,
            size: vec![],
            data_shards: 0,
            commitment: vec![],
        };
        let parent = row(vec![]);
        let children = [
            row(quil_forest::bit_path_to_prefix(&[false])),
            row(quil_forest::bit_path_to_prefix(&[true])),
        ];
        let bundle = |prefix: &[u32], frame_number| {
            let header = FrameHeader {
                address: quil_forest::shard_prefix_to_filter(&app, prefix),
                frame_number,
                global_frame_number: 10,
                ..Default::default()
            };
            CanonicalMessageBundle {
                timestamp: 0,
                requests: vec![Some(CanonicalMessageRequest {
                    inner_type_prefix: TYPE_FRAME_HEADER,
                    inner_bytes: header.to_canonical_bytes().unwrap(),
                })],
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let txn = clock.new_transaction(false).unwrap();
        shards.put_app_shard(txn.as_ref(), &parent).unwrap();
        txn.commit().unwrap();
        collector.refresh_valid_shard_addresses(&shards, 0).unwrap();
        assert_eq!(
            collector.add_message_outcome(1, bundle(&parent.prefix, 1)),
            SubmitOutcome::Accepted
        );

        let txn = clock.new_transaction(false).unwrap();
        shards
            .delete_app_shard(txn.as_ref(), &key, &parent.prefix)
            .unwrap();
        for child in &children {
            shards.put_app_shard(txn.as_ref(), child).unwrap();
        }
        // A staged topology must not leak through a committed-store refresh.
        collector.refresh_valid_shard_addresses(&shards, 0).unwrap();
        assert_eq!(
            collector.add_message_outcome(1, bundle(&children[0].prefix, 1)),
            SubmitOutcome::Filtered(Refusal::UnknownShard)
        );
        txn.commit().unwrap();
        collector.refresh_valid_shard_addresses(&shards, 0).unwrap();
        for child in &children {
            assert_eq!(
                collector.add_message_outcome(1, bundle(&child.prefix, 1)),
                SubmitOutcome::Accepted
            );
        }
        assert_eq!(
            collector.add_message_outcome(1, bundle(&parent.prefix, 2)),
            SubmitOutcome::Filtered(Refusal::UnknownShard)
        );

        let txn = clock.new_transaction(false).unwrap();
        for child in &children {
            shards
                .delete_app_shard(txn.as_ref(), &key, &child.prefix)
                .unwrap();
        }
        shards.put_app_shard(txn.as_ref(), &parent).unwrap();
        txn.commit().unwrap();
        collector.refresh_valid_shard_addresses(&shards, 0).unwrap();
        assert_eq!(
            collector.add_message_outcome(1, bundle(&parent.prefix, 2)),
            SubmitOutcome::Accepted
        );
        assert_eq!(
            collector.add_message_outcome(1, bundle(&children[0].prefix, 2)),
            SubmitOutcome::Filtered(Refusal::UnknownShard)
        );
    }

    #[test]
    fn lockstep_gate_accepts_only_preceding_anchor() {
        use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};

        // A bundle carrying one shard FrameHeader anchored to `anchor`.
        let make = |anchor: u64| -> Vec<u8> {
            let fh = FrameHeader {
                address: vec![0x11u8; 32],
                frame_number: 7,
                global_frame_number: anchor,
                ..Default::default()
            };
            let req = CanonicalMessageRequest {
                inner_type_prefix: TYPE_FRAME_HEADER,
                inner_bytes: fh.to_canonical_bytes().unwrap(),
            };
            CanonicalMessageBundle {
                requests: vec![Some(req)],
                timestamp: 0,
            }
            .to_canonical_bytes()
            .unwrap()
        };

        // Building global frame 100: in lockstep iff anchor ∈ [99-W, 99] or 0.
        // With W = STORAGE_ANCHOR_LOCKSTEP_WINDOW, the window is [87, 99].
        assert!(
            bundle_shard_frames_in_lockstep(&make(99), 100),
            "anchor==frame-1 in lockstep"
        );
        assert!(
            bundle_shard_frames_in_lockstep(&make(0), 100),
            "genesis anchor exempt"
        );
        assert!(
            bundle_shard_frames_in_lockstep(&make(98), 100),
            "anchor just inside window accepted"
        );
        assert!(
            bundle_shard_frames_in_lockstep(&make(87), 100),
            "oldest in-window anchor accepted"
        );
        assert!(
            !bundle_shard_frames_in_lockstep(&make(86), 100),
            "anchor older than window dropped"
        );
        assert!(
            !bundle_shard_frames_in_lockstep(&make(100), 100),
            "future anchor dropped"
        );
        // Non-bundle / non-shard-frame data passes (this gate only governs shard frames).
        assert!(bundle_shard_frames_in_lockstep(b"not a bundle", 100));
    }

    /// The shard address byte of each copied shard proof.
    fn shards_of(copy: &[Vec<u8>]) -> HashSet<u8> {
        copy.iter()
            .filter_map(|m| {
                extract_shard_frame_keys(m)
                    .first()
                    .map(|(address, _)| address[0])
            })
            .collect()
    }

    /// Shard proofs and other messages each keep half a proposal's budget.
    /// Taken newest view first in arrival order, a view's proofs crowded out a
    /// join from the view before, and a flood of other messages every proof.
    #[test]
    fn shard_proofs_and_other_messages_each_keep_half_the_budget() {
        let mc = MessageCollector::new();
        let join = vec![0x03; 10];
        mc.add_message(1, join.clone());
        let proofs: Vec<_> = (1..=20u8)
            .map(|shard| shard_bundle(shard, 5, 0, 0))
            .collect();
        for proof in &proofs {
            assert!(mc.add_message(2, proof.clone()));
        }
        let budget = 10 * proofs[0].len();
        let copy = mc.snapshot_for_execution(2, budget, 100).unwrap();
        assert!(copy.contains(&join), "the older join rides");
        assert_eq!(
            shards_of(&copy).len(),
            (budget - join.len()) / proofs[0].len(),
            "proofs take the rest"
        );

        let mc = MessageCollector::new();
        let proof = shard_bundle(0x11, 5, 0, 0);
        mc.add_message(1, proof.clone());
        for n in 0..30u8 {
            mc.add_message(2, vec![n; proof.len()]);
        }
        let copy = mc.snapshot_for_execution(2, budget, 100).unwrap();
        assert!(copy.contains(&proof), "the older proof rides");
        assert_eq!(copy.len(), 10, "other messages take the rest");
    }

    /// Over the budget, the shards whose proofs rode longest ago go first and
    /// those an executed ancestor carries go last, so every shard takes its
    /// turn instead of the same ones riding every frame.
    #[test]
    fn shard_proofs_over_the_budget_take_turns() {
        let mc = MessageCollector::new();
        let (verifier, _) = counting_verifier(|_| ShardFrameVerdict::Valid);
        mc.set_shard_frame_verifier(verifier);
        let all: HashSet<u8> = [0x11, 0x22, 0x33, 0x44].into();
        let size = shard_bundle(0x11, 5, 0, 0).len();
        let budget = 2 * size + size / 2;
        for &shard in &all {
            assert_eq!(
                mc.add_message_outcome(1, shard_bundle(shard, 5, 0, 0)),
                SubmitOutcome::Accepted
            );
        }
        let first = mc.snapshot_for_execution(1, budget, 100).unwrap();
        assert_eq!(shards_of(&first).len(), 2);
        mc.mark_finalized(&first);
        for &shard in &all {
            assert_eq!(
                mc.add_message_outcome(2, shard_bundle(shard, 6, 0, 0)),
                SubmitOutcome::Accepted
            );
        }
        let second = mc.snapshot_for_execution(2, budget, 100).unwrap();
        assert_eq!(
            shards_of(&second),
            &all - &shards_of(&first),
            "the shards left out go next"
        );

        // `second` executed but not finalized: one of its shards has a newer
        // frame, which still waits behind the shards `first` carried.
        let carried = *shards_of(&second).iter().next().unwrap();
        assert_eq!(
            mc.add_message_outcome(3, shard_bundle(carried, 7, 0, 0)),
            SubmitOutcome::Accepted
        );
        let third: Vec<_> = mc
            .snapshot_for_proposal(3, budget, 100, None, &second)
            .unwrap()
            .into_iter()
            .map(|(data, _)| data)
            .collect();
        assert_eq!(shards_of(&third), shards_of(&first));
    }

    /// A proof the proposed frame cannot carry is not copied: its leader would
    /// drop it after it took budget.
    #[test]
    fn a_proposal_copies_no_proof_its_frame_cannot_carry() {
        let mc = MessageCollector::new();
        mc.add_message(1, shard_bundle(0x11, 5, 0, 0)); // anchored to GLOBAL frame 99
        assert_eq!(
            mc.snapshot_for_proposal(1, 4096, 100, Some(112), &[])
                .unwrap()
                .len(),
            1
        );
        assert!(mc
            .snapshot_for_proposal(1, 4096, 100, Some(113), &[])
            .unwrap()
            .is_empty());
    }

    /// A shard bundle of shard `addr`'s `frame` anchored to GLOBAL `anchor`.
    fn anchored_bundle(addr: u8, frame: u64, anchor: u64) -> Vec<u8> {
        use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let header = FrameHeader {
            address: vec![addr; 32],
            frame_number: frame,
            global_frame_number: anchor,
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

    /// A pool over shards 0x11-0x55, with a proof in the window of 0x11, one
    /// outside it of 0x22, and one of each of 0x33.
    fn held_shards_pool() -> crate::proposal_pool::ProposalPool {
        let mc = MessageCollector::new();
        // Held unverified, so that a higher frame leaves the lower one in place.
        let (verifier, _) = counting_verifier(|frame| match frame {
            7 | 8 => ShardFrameVerdict::Unavailable("anchor not executed".into()),
            _ => ShardFrameVerdict::Valid,
        });
        mc.set_shard_frame_verifier(verifier);
        mc.prune_after_finalization(1);
        mc.set_valid_shard_addresses(shard_set(&[0x11, 0x22, 0x33, 0x44, 0x55]));
        // Proposing frame 101: its window reaches 88.
        for bundle in [
            anchored_bundle(0x11, 5, 100),
            anchored_bundle(0x22, 6, 50),
            anchored_bundle(0x33, 7, 50),
            anchored_bundle(0x33, 8, 95),
        ] {
            assert_eq!(mc.add_message_outcome(1, bundle), SubmitOutcome::Accepted);
        }
        mc.snapshot_for_proposal(1, 1 << 20, 100, Some(101), &[])
            .unwrap();
        mc.take_proposal_pool().expect("the copy's pool")
    }

    fn shard_set(bytes: &[u8]) -> HashSet<Vec<u8>> {
        bytes.iter().map(|byte| vec![*byte; 32]).collect()
    }

    #[test]
    fn a_proposal_copy_names_the_shards_it_can_carry() {
        assert_eq!(held_shards_pool().tips, shard_set(&[0x11, 0x33]));
    }

    /// A shard with a proof in the window as well is not too old.
    #[test]
    fn a_proposal_copy_names_the_shards_with_only_old_proofs() {
        assert_eq!(held_shards_pool().late, shard_set(&[0x22]));
    }

    #[test]
    fn a_proposal_copy_names_the_shards_this_node_knows() {
        assert_eq!(
            held_shards_pool().known,
            shard_set(&[0x11, 0x22, 0x33, 0x44, 0x55])
        );
    }

    /// A GLOBAL proposal's copy records what the mempool held, by anchor and
    /// verification, and the submits since the previous copy, once.
    #[test]
    fn a_proposal_copy_records_the_pool_and_the_intake_since_the_last_copy() {
        let mc = MessageCollector::new();
        let (verifier, _) = counting_verifier(|frame| match frame {
            5 => ShardFrameVerdict::Unavailable("anchor not executed".into()),
            1_000 => ShardFrameVerdict::Invalid("certificate".into()),
            _ => ShardFrameVerdict::Valid,
        });
        mc.set_shard_frame_verifier(verifier);
        mc.prune_after_finalization(1);
        // Proposing frame 101: its parent is 100, its window reaches 88.
        let accepted = [
            anchored_bundle(0x11, 5, 100),
            anchored_bundle(0x22, 6, 95),
            anchored_bundle(0x33, 7, 50),
        ];
        for bundle in accepted {
            assert_eq!(mc.add_message_outcome(1, bundle), SubmitOutcome::Accepted);
        }
        assert_eq!(
            mc.add_message_outcome(1, anchored_bundle(0x44, 1_000, 100)),
            SubmitOutcome::Filtered(Refusal::InvalidShardFrame)
        );
        assert!(mc.take_proposal_pool().is_none(), "no proposal copied yet");
        assert!(mc.snapshot_for_proposal(1, 1 << 20, 100, None, &[]).is_ok());
        assert!(
            mc.take_proposal_pool().is_none(),
            "a copy for no GLOBAL frame records nothing"
        );
        let copied = mc
            .snapshot_for_proposal(1, 1 << 20, 100, Some(101), &[])
            .unwrap();
        assert_eq!(copied.len(), 2);
        let pool = mc.take_proposal_pool().expect("the copy's pool");
        let intake = &pool.intake;
        assert_eq!(
            (pool.shards, pool.anchored_parent, pool.anchored_earlier),
            (2, 1, 1)
        );
        assert_eq!(pool.out_of_window, 1, "anchored to 50, outside 88..=100");
        assert_eq!((pool.verified, pool.unverified), (1, 1));
        assert_eq!((pool.verifying, pool.gate_in_flight), (0, 0));
        assert_eq!(
            (
                intake.accepted,
                intake.held_unverifiable,
                intake.refused_invalid
            ),
            (3, 1, 1)
        );
        assert_eq!(intake.held_verifier_busy + intake.refused_rank_full, 0);
        assert!(intake.since_accepted_ms.is_some() && intake.since_published_ms.is_some());
        assert!(mc.take_proposal_pool().is_none(), "taken once");
        mc.snapshot_for_proposal(1, 1 << 20, 100, Some(101), &[])
            .unwrap();
        let next = mc.take_proposal_pool().unwrap();
        assert_eq!(
            (
                next.intake.accepted,
                next.intake.refused_invalid,
                next.shards
            ),
            (0, 0, 2),
            "the intake counts since the previous copy; the pool is what is held"
        );
    }

    /// A shard's copied candidates are those its leader would examine: its
    /// highest verified frame and at most `MAX_TIP_VERIFICATIONS` unverified
    /// frames above it.
    #[test]
    fn a_proposal_copies_the_candidates_its_leader_would_examine() {
        let mc = MessageCollector::new();
        assert!(mc.add_verified_message(1, shard_bundle(0x11, 3, 0, 0)));
        for frame in 4..=8 {
            assert!(mc.add_message(1, shard_bundle(0x11, frame, 0, 0)));
        }
        let frames: HashSet<u64> = mc
            .snapshot_for_proposal(1, 1 << 20, 100, None, &[])
            .unwrap()
            .iter()
            .map(|(data, _)| extract_shard_frame_keys(data)[0].1)
            .collect();
        assert_eq!(frames, [8, 7, 6, 3].into());
    }

    /// Members' copies of one frame arrive together. A copy waits for the
    /// verdict on the first instead of taking a verification of its own: a
    /// valid first makes it a duplicate; an invalid first leaves it to be
    /// verified itself.
    #[test]
    fn copies_of_a_frame_under_verification_wait_for_its_verdict() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        use std::sync::{mpsc, Arc, Mutex};
        for first_valid in [true, false] {
            let mc = Arc::new(MessageCollector::new());
            let (first, second) = (shard_bundle(0x11, 5, 0, 0), shard_bundle(0x11, 5, 1, 0));
            let calls = Arc::new(AtomicUsize::new(0));
            let (entered_tx, entered) = mpsc::channel::<()>();
            let (release, released) = mpsc::channel::<()>();
            let (entered_tx, released) = (Mutex::new(entered_tx), Mutex::new(released));
            let (counted, judged) = (calls.clone(), first.clone());
            mc.set_shard_frame_verifier(Arc::new(move |data: &[u8]| {
                counted.fetch_add(1, SeqCst);
                let _ = entered_tx.lock().unwrap().send(());
                let _ = released.lock().unwrap().recv();
                if data == judged.as_slice() && !first_valid {
                    ShardFrameVerdict::Invalid("forged".into())
                } else {
                    ShardFrameVerdict::Valid
                }
            }));
            let admit = |data: Vec<u8>| {
                let mc = mc.clone();
                std::thread::spawn(move || mc.add_message_outcome(3, data))
            };
            let a = admit(first.clone());
            entered.recv().unwrap();
            let b = admit(second.clone());
            std::thread::sleep(Duration::from_millis(200));
            assert_eq!(
                calls.load(SeqCst),
                1,
                "the second copy waits instead of verifying"
            );
            drop(release);
            if first_valid {
                assert_eq!(a.join().unwrap(), SubmitOutcome::Accepted);
                assert_eq!(b.join().unwrap(), SubmitOutcome::Duplicate);
                assert_eq!(calls.load(SeqCst), 1);
            } else {
                assert_eq!(
                    a.join().unwrap(),
                    SubmitOutcome::Filtered(Refusal::InvalidShardFrame)
                );
                assert_eq!(b.join().unwrap(), SubmitOutcome::Accepted);
                assert_eq!(calls.load(SeqCst), 2);
            }
            assert!(mc.verifying.lock().unwrap().is_empty());
        }
    }

    /// With every verification slot taken (an epoch's first frame
    /// publishing slows each one), a frame is held unverified at once
    /// instead of refused: refused, it could outlive its GLOBAL window.
    #[test]
    fn a_frame_arriving_with_every_verification_busy_is_held_unverified() {
        use std::sync::{mpsc, Arc, Mutex};
        let mc = Arc::new(MessageCollector::new());
        let (entered_tx, entered) = mpsc::channel::<()>();
        let (release, released) = mpsc::channel::<()>();
        let (entered_tx, released) = (Mutex::new(entered_tx), Mutex::new(released));
        mc.set_shard_frame_verifier(Arc::new(move |_: &[u8]| {
            let _ = entered_tx.lock().unwrap().send(());
            let _ = released.lock().unwrap().recv();
            ShardFrameVerdict::Valid
        }));
        let busy: Vec<_> = (0..MAX_CONCURRENT_VERIFICATIONS as u8)
            .map(|shard| {
                let mc = mc.clone();
                let handle = std::thread::spawn(move || {
                    mc.add_message_outcome(1, shard_bundle(0x20 + shard, 5, 0, 0))
                });
                entered.recv().unwrap();
                handle
            })
            .collect();
        let late = shard_bundle(0x11, 5, 0, 0);
        assert_eq!(
            mc.add_message_outcome(1, late.clone()),
            SubmitOutcome::Accepted
        );
        assert!(!mc.is_verified(&late));
        drop(release);
        for handle in busy {
            assert_eq!(handle.join().unwrap(), SubmitOutcome::Accepted);
        }
        assert_eq!(
            mc.verifications.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    /// The shard index follows proofs that move between ranks.
    #[test]
    fn supersession_finds_proofs_moved_between_ranks() {
        let mc = MessageCollector::new();
        let (verifier, _) = counting_verifier(|_| ShardFrameVerdict::Valid);
        mc.set_shard_frame_verifier(verifier);
        assert_eq!(
            mc.add_message_outcome(3, shard_bundle(0x11, 5, 0, 0)),
            SubmitOutcome::Accepted
        );
        assert_eq!(
            mc.add_message_outcome(3, b"join".to_vec()),
            SubmitOutcome::Accepted
        );
        mc.rebase_ranks();
        assert!(mc.is_verified(&shard_bundle(0x11, 5, 0, 0)));
        assert_eq!(
            mc.add_message_outcome(1, shard_bundle(0x11, 6, 0, 0)),
            SubmitOutcome::Accepted
        );
        assert_eq!(
            mc.collect_for_rank(1),
            vec![b"join".to_vec(), shard_bundle(0x11, 6, 0, 0)]
        );
    }

    /// A rank that stays full refuses thousands of submits: the log shows the
    /// first, one line per interval with the count, and the end.
    #[test]
    fn full_rank_refusals_log_a_bounded_summary() {
        use crate::outage::test_logs::CapturedLogs;
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        let mc = MessageCollector::new();
        for i in 0..MAX_MESSAGES_PER_RANK as u64 {
            assert_eq!(
                mc.add_message_outcome(1, i.to_be_bytes().to_vec()),
                SubmitOutcome::Accepted
            );
        }
        assert!(logs.lines_with("rank buffer full").is_empty());
        for i in 0..1_000u64 {
            let data = (MAX_MESSAGES_PER_RANK as u64 + i).to_be_bytes().to_vec();
            assert_eq!(
                mc.add_message_outcome(1, data),
                SubmitOutcome::Filtered(Refusal::RankFull)
            );
        }
        let first = logs.lines_with("refusing submits");
        assert_eq!(first.len(), 1, "{first:?}");
        for field in [
            "WARN",
            "rank=1",
            "refused=1 ",
            "pending=65536",
            "ranks_held=1",
        ] {
            assert!(first[0].contains(field), "{field}: {}", first[0]);
        }
        // Within the interval nothing more; after it, one line with the count.
        let state = || RankFullState {
            rank: 1,
            pending: MAX_MESSAGES_PER_RANK,
            pending_bytes: 0,
            ranks_held: 1,
        };
        let now = Instant::now();
        mc.note_rank_full(now + RANK_FULL_LOG_EVERY / 2, state());
        assert_eq!(logs.lines_with("refusing submits").len(), 1);
        mc.note_rank_full(now + RANK_FULL_LOG_EVERY + Duration::from_secs(1), state());
        let lines = logs.lines_with("refusing submits");
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[1].contains("refused=1001 "), "{}", lines[1]);
        // The rank advances: submits are accepted and the end is logged once.
        assert_eq!(
            mc.add_message_outcome(2, b"next".to_vec()),
            SubmitOutcome::Accepted
        );
        assert_eq!(
            mc.add_message_outcome(2, b"after".to_vec()),
            SubmitOutcome::Accepted
        );
        let ended = logs.lines_with("accepting submits again");
        assert_eq!(ended.len(), 1, "{ended:?}");
        for field in ["INFO", "rank=2", "refused_total=1002"] {
            assert!(ended[0].contains(field), "{field}: {}", ended[0]);
        }
        assert_eq!(logs.lines_with("rank buffer full").len(), 2);
    }

    /// Frames of shards outside this node's committed set are rejected thousands of times: the
    /// log shows the first, one line per interval with the counts, and the end.
    #[test]
    fn rejected_shard_frames_log_a_bounded_summary() {
        use crate::outage::test_logs::CapturedLogs;
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        let mc = MessageCollector::new();
        mc.set_valid_shard_addresses(HashSet::from([vec![0x11u8; 32]]));
        for frame in 0..1_000u64 {
            assert_eq!(
                mc.add_message_outcome(1, shard_bundle(0x22, frame, 0, 0)),
                SubmitOutcome::Filtered(Refusal::UnknownShard)
            );
        }
        let first = logs.lines_with("shard-frame submits REJECTED");
        assert_eq!(first.len(), 1, "{first:?}");
        for field in [
            "WARN",
            "unknown_shard=1 ",
            "distinct_addresses=1",
            "valid_shard_count=1",
            "scope=\"local\"",
        ] {
            assert!(first[0].contains(field), "{field}: {}", first[0]);
        }
        // After the interval, the next rejection writes one line with the counts.
        let reject = |frame| Reject {
            kind: RejectKind::UnknownShard,
            address: vec![0x33; 32],
            frame_number: frame,
            valid_shard_count: 1,
            refresh: AdmissionRefresh::default(),
            reason: String::new(),
        };
        let now = Instant::now();
        mc.note_reject(now + REJECT_LOG_EVERY / 2, reject(1));
        assert_eq!(logs.lines_with("shard-frame submits REJECTED").len(), 1);
        mc.note_reject(now + REJECT_LOG_EVERY + Duration::from_secs(1), reject(2));
        let lines = logs.lines_with("shard-frame submits REJECTED");
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[1].contains("unknown_shard=1001 "), "{}", lines[1]);
        assert!(lines[1].contains("distinct_addresses=2"), "{}", lines[1]);
        // A valid shard frame right after a rejection does not end the stretch.
        mc.note_shard_frame_admitted(now + REJECT_LOG_EVERY + Duration::from_secs(2));
        assert!(logs.lines_with("no longer rejected").is_empty());
        // A real one after a quiet interval does, once.
        let quiet = now + REJECT_LOG_EVERY * 3;
        mc.note_shard_frame_admitted(quiet);
        mc.note_shard_frame_admitted(quiet + Duration::from_secs(1));
        let ended = logs.lines_with("no longer rejected");
        assert_eq!(ended.len(), 1, "{ended:?}");
        for field in ["INFO", "rejected_total=1002", "rejected_since_last_line=0"] {
            assert!(ended[0].contains(field), "{field}: {}", ended[0]);
        }
    }

    /// A shards store whose `range_app_shards` can be made to fail.
    struct FlakyShards {
        inner: quil_store::RocksShardsStore,
        fail: std::sync::atomic::AtomicBool,
        /// Rows returned beside the stored ones, as a damaged store would.
        extra: std::sync::Mutex<Vec<quil_types::store::ShardInfo>>,
    }

    impl quil_types::store::ShardsStore for FlakyShards {
        fn range_app_shards(&self) -> quil_types::error::Result<Vec<quil_types::store::ShardInfo>> {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(quil_types::error::QuilError::InvalidArgument(
                    "injected read failure".into(),
                ));
            }
            let mut rows = self.inner.range_app_shards()?;
            rows.extend(self.extra.lock().unwrap().iter().cloned());
            Ok(rows)
        }
        fn get_app_shards(
            &self,
            shard_key: &[u8],
            prefix: &[u32],
        ) -> quil_types::error::Result<Vec<quil_types::store::ShardInfo>> {
            self.inner.get_app_shards(shard_key, prefix)
        }
        fn put_app_shard(
            &self,
            txn: &dyn quil_types::store::Transaction,
            shard: &quil_types::store::ShardInfo,
        ) -> quil_types::error::Result<()> {
            self.inner.put_app_shard(txn, shard)
        }
        fn delete_app_shard(
            &self,
            txn: &dyn quil_types::store::Transaction,
            shard_key: &[u8],
            prefix: &[u32],
        ) -> quil_types::error::Result<()> {
            self.inner.delete_app_shard(txn, shard_key, prefix)
        }
    }

    fn shard_row(app: u8, prefix: Vec<u32>) -> quil_types::store::ShardInfo {
        let mut key = vec![1, 2, 3];
        key.extend_from_slice(&[app; 32]);
        quil_types::store::ShardInfo {
            shard_key: key,
            prefix,
            size: vec![],
            data_shards: 0,
            commitment: vec![],
        }
    }

    fn header_bundle_for(app: u8, prefix: &[u32]) -> Vec<u8> {
        use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let header = FrameHeader {
            address: quil_forest::shard_prefix_to_filter(&[app; 32], prefix),
            frame_number: 1,
            global_frame_number: 10,
            ..Default::default()
        };
        CanonicalMessageBundle {
            timestamp: 0,
            requests: vec![Some(CanonicalMessageRequest {
                inner_type_prefix: TYPE_FRAME_HEADER,
                inner_bytes: header.to_canonical_bytes().unwrap(),
            })],
        }
        .to_canonical_bytes()
        .unwrap()
    }

    #[test]
    fn a_bad_store_row_does_not_freeze_the_valid_shard_set() {
        use quil_types::store::{ClockStore, ShardsStore};
        let rocks = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(rocks.inner());
        let shards = FlakyShards {
            inner: quil_store::RocksShardsStore::new(rocks.inner()),
            fail: std::sync::atomic::AtomicBool::new(false),
            extra: Default::default(),
        };
        let collector = MessageCollector::new();
        let txn = clock.new_transaction(false).unwrap();
        shards
            .put_app_shard(txn.as_ref(), &shard_row(0x61, vec![]))
            .unwrap();
        txn.commit().unwrap();
        collector.refresh_valid_shard_addresses(&shards, 5).unwrap();
        assert_eq!(
            collector.add_message_outcome(1, header_bundle_for(0x61, &[])),
            SubmitOutcome::Accepted
        );

        // A split lands, beside a row whose key cannot name a shard.
        // The store's own scan drops short keys, so the row is injected.
        let mut bad = shard_row(0x62, vec![]);
        bad.shard_key.truncate(10);
        shards.extra.lock().unwrap().push(bad);
        let child = shard_row(0x63, vec![]);
        let txn = clock.new_transaction(false).unwrap();
        shards.put_app_shard(txn.as_ref(), &child).unwrap();
        txn.commit().unwrap();
        // The refresh must not fail for good on the bad row.
        collector.refresh_valid_shard_addresses(&shards, 9).unwrap();
        assert_eq!(
            collector.add_message_outcome(1, header_bundle_for(0x63, &[])),
            SubmitOutcome::Accepted,
            "a shard added after start-up is refused because one bad row froze the set"
        );
    }

    #[test]
    fn the_set_recovers_after_a_failed_refresh_and_the_summary_names_the_last_one() {
        use crate::outage::test_logs::CapturedLogs;
        use quil_types::store::{ClockStore, ShardsStore};
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        let rocks = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(rocks.inner());
        let shards = FlakyShards {
            inner: quil_store::RocksShardsStore::new(rocks.inner()),
            fail: std::sync::atomic::AtomicBool::new(false),
            extra: Default::default(),
        };
        let collector = MessageCollector::new();
        let txn = clock.new_transaction(false).unwrap();
        shards
            .put_app_shard(txn.as_ref(), &shard_row(0x71, vec![]))
            .unwrap();
        txn.commit().unwrap();
        collector
            .refresh_valid_shard_addresses(&shards, 100)
            .unwrap();

        let txn = clock.new_transaction(false).unwrap();
        shards
            .put_app_shard(txn.as_ref(), &shard_row(0x72, vec![]))
            .unwrap();
        txn.commit().unwrap();
        shards.fail.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(collector
            .refresh_valid_shard_addresses(&shards, 101)
            .is_err());
        assert_eq!(
            collector.add_message_outcome(1, header_bundle_for(0x72, &[])),
            SubmitOutcome::Filtered(Refusal::UnknownShard)
        );
        // The line says which refresh the set comes from.
        let lines = logs.lines_with("shard-frame submits REJECTED");
        assert_eq!(lines.len(), 1, "{lines:?}");
        for field in [
            "last_refresh_frame=100",
            "shards_store_rows=1",
            "valid_shard_count=1",
        ] {
            assert!(lines[0].contains(field), "{field}: {}", lines[0]);
        }

        shards
            .fail
            .store(false, std::sync::atomic::Ordering::SeqCst);
        collector
            .refresh_valid_shard_addresses(&shards, 102)
            .unwrap();
        assert_eq!(
            collector.add_message_outcome(1, header_bundle_for(0x72, &[])),
            SubmitOutcome::Accepted
        );
    }

    /// A shield's claim on a coin holds it while the collector holds the
    /// shield, and once a finalized frame carried it, for
    /// `CARRIED_SHIELD_HOLD`; never against the shield's own copies, never
    /// on another coin, and while held, never against a copy of its
    /// statement with other proof bytes.
    #[test]
    fn a_shield_claim_holds_its_coin_until_it_leaves_or_its_hold_runs_out() {
        let mut claims = ShieldClaims::default();
        let (first, second, copy) = ([1; 32], [2; 32], [3; 32]);
        let claim = |statement: u8| {
            [ShieldClaim {
                coin: [9; 32],
                statement: [statement; 32],
            }]
        };
        let now = Instant::now();
        let held = |key: &[u8; 32]| *key == first;
        let fine = |_: &[u8; 32]| None;
        claims.hold(first, &claim(1), now);
        assert!(claims.taken(&second, &claim(2), now, held, fine));
        assert!(
            !claims.taken(&first, &claim(1), now, held, fine),
            "its own copy"
        );
        assert!(
            !claims.taken(&copy, &claim(1), now, held, fine),
            "a copy of its statement"
        );
        let other = [ShieldClaim {
            coin: [8; 32],
            statement: [2; 32],
        }];
        assert!(
            !claims.taken(&second, &other, now, held, fine),
            "another coin"
        );
        assert!(
            !claims.taken(&second, &claim(2), now, |_| false, fine),
            "the shield holding it left the collector"
        );
        let gone = |_: &[u8; 32]| false;
        claims.carry(first, &claim(1), now);
        let late = now + CARRIED_SHIELD_HOLD;
        assert!(claims.taken(
            &second,
            &claim(2),
            late - Duration::from_secs(1),
            gone,
            fine
        ));
        assert!(
            claims.taken(&copy, &claim(1), now, gone, fine),
            "a carried shield executed: a copy can only be rejected"
        );
        assert!(
            !claims.taken(&first, &claim(1), now, gone, fine),
            "a re-offered copy"
        );
        assert!(
            !claims.taken(&second, &claim(2), late, gone, fine),
            "the hold ran out"
        );
        claims.prune(late - Duration::from_secs(1), gone);
        assert!(claims.held.is_empty() && claims.carried.len() == 1);
        claims.prune(late, gone);
        assert!(claims.carried.is_empty());
    }

    /// A bundle dropped for failed proofs marks a statement only when its own
    /// shield of it failed and it was the coin's first holder under it: a
    /// copy that held nothing, a later holder, or a bundle whose failure was
    /// another bundle's statement marks nothing. A dropped bundle's coins
    /// stay held by the other messages carrying the same shield.
    #[test]
    fn a_dropped_bundle_marks_only_the_statements_it_held_a_coin_under() {
        let mc = MessageCollector::new();
        let now = Instant::now();
        let claim = |coin: u8, statement: u8| {
            [ShieldClaim {
                coin: [coin; 32],
                statement: [statement; 32],
            }]
        };
        let hold = |key: [u8; 32], coin: u8, statement: u8| {
            mc.shield_claims
                .lock()
                .unwrap()
                .hold(key, &claim(coin, statement), now)
        };
        let (copy, holder) = (b"dropped copy".to_vec(), b"dropped holder".to_vec());
        hold([7; 32], 9, 1);
        mc.mark_proofs_rejected(&[(copy, vec![[1; 32]])]);
        {
            let shields = mc.shield_claims.lock().unwrap();
            assert!(
                shields.refuted.is_empty(),
                "a copy that held nothing marked its statement"
            );
            assert_eq!(
                shields.held[&[9; 32]].first, [7; 32],
                "the holder keeps its coin"
            );
        }
        hold(message_key(&holder), 8, 2);
        mc.mark_proofs_rejected(&[(holder, vec![[2; 32], [3; 32]])]);
        {
            let shields = mc.shield_claims.lock().unwrap();
            assert!(
                shields.refuted.contains_key(&[2; 32]),
                "the holder's statement"
            );
            assert!(
                !shields.refuted.contains_key(&[3; 32]),
                "a statement it held nothing under"
            );
            assert!(!shields.held.contains_key(&[8; 32]), "its coin is free");
        }
        // A later holder whose own shield failed (a copy sent after an
        // honest shield) leaves; the first keeps the coin, unmarked.
        let later = b"later holder".to_vec();
        hold([6; 32], 6, 4);
        hold(message_key(&later), 6, 4);
        mc.mark_proofs_rejected(&[(later, vec![[4; 32]])]);
        {
            let shields = mc.shield_claims.lock().unwrap();
            assert!(
                !shields.refuted.contains_key(&[4; 32]),
                "a later holder's failure marked the statement"
            );
            assert_eq!(shields.held[&[6; 32]].first, [6; 32]);
        }
        // Dropped together: the first holder failed for another operation,
        // a copy for its own shield. Each bundle answers for its own.
        let (pairing, garbage) = (b"pairing".to_vec(), b"garbage copy".to_vec());
        hold(message_key(&pairing), 5, 5);
        hold(message_key(&garbage), 5, 5);
        mc.mark_proofs_rejected(&[(pairing, vec![[6; 32]]), (garbage, vec![[5; 32]])]);
        {
            let shields = mc.shield_claims.lock().unwrap();
            assert!(
                !shields.refuted.contains_key(&[5; 32]),
                "marked: a statement another bundle dropped with it failed"
            );
            assert!(!shields.held.contains_key(&[5; 32]), "both left");
        }
        // The first holder dropped for another operation: the next holds.
        let (first, next) = (b"first holder".to_vec(), [4; 32]);
        hold(message_key(&first), 4, 7);
        hold(next, 4, 7);
        mc.mark_proofs_rejected(&[(first, vec![[8; 32]])]);
        let shields = mc.shield_claims.lock().unwrap();
        assert_eq!(
            shields.held.get(&[4; 32]).map(|holders| holders.first),
            Some(next),
            "VULNERABLE: the coin was freed while another message carries its shield"
        );
    }

    /// Every held message carrying a coin's shield statement holds the coin,
    /// and it is free only once none is left: a later holder takes the
    /// first one's place, keeps it under a union's key, and is asked about
    /// its proofs in turn. The first holder's own failed shield frees the
    /// coin and marks the statement; its failed other operation only takes
    /// it out.
    #[test]
    fn a_coin_is_free_only_once_no_held_message_carries_its_shield() {
        let mut claims = ShieldClaims::default();
        let (first, second, third, union, contender) =
            ([1; 32], [2; 32], [3; 32], [4; 32], [9; 32]);
        let claim = |statement: u8| {
            [ShieldClaim {
                coin: [7; 32],
                statement: [statement; 32],
            }]
        };
        let now = Instant::now();
        let fine = |_: &[u8; 32]| None;
        for key in [first, second, third] {
            claims.hold(key, &claim(1), now);
        }
        claims.rekey(&second, union);
        let held = |key: &[u8; 32]| *key == union || *key == third;
        assert!(
            claims.taken(&contender, &claim(2), now, held, fine),
            "VULNERABLE: the first holder left and the coin was free while others carry its \
             shield"
        );
        assert!(
            !claims.taken(&third, &claim(1), now, held, fine),
            "a holder's own copy"
        );
        claims.forget(&[union].into());
        let held = |key: &[u8; 32]| *key == third;
        assert!(
            claims.taken(&contender, &claim(2), now, held, fine),
            "VULNERABLE: a holder was removed and the coin was free while another carries its \
             shield"
        );
        // The first holder's bundle failed for another operation: it leaves,
        // the next one holds and is asked at once.
        let copy = [5; 32];
        claims.hold(copy, &claim(1), now);
        let held = |key: &[u8; 32]| *key == third || *key == copy;
        let later = now + SHIELD_REFUTATION_RECHECK;
        let other_failed = |key: &[u8; 32]| (*key == third).then(|| vec![[8; 32]]);
        assert!(
            claims.taken(&contender, &claim(2), later, held, other_failed),
            "VULNERABLE: a holder failed for another operation and the coin was free while \
             another carries its shield"
        );
        assert_eq!(claims.held[&[7; 32]].first, copy);
        assert!(claims.refuted.is_empty());
        // The first holder's own shield failed: the coin is free and its
        // statement takes none.
        let own_failed = |key: &[u8; 32]| (*key == copy).then(|| vec![[1; 32]]);
        let latest = later + SHIELD_REFUTATION_RECHECK;
        assert!(!claims.taken(&contender, &claim(2), latest, held, own_failed));
        assert!(claims.held.is_empty() && claims.refuted.contains_key(&[1; 32]));
        claims.hold(third, &claim(1), latest);
        assert!(claims.held.is_empty(), "a refuted statement held a coin");
        // Pruned: holders no longer held give up their places.
        claims.hold(first, &claim(3), latest);
        claims.hold(second, &claim(3), latest);
        claims.prune(latest, |key| *key == second);
        assert_eq!(claims.held[&[7; 32]].first, second);
        claims.prune(latest, |_| false);
        assert!(claims.held.is_empty());
    }

    /// A holder whose proofs failed to verify here gives up its coin, and a
    /// copy of its statement takes it for no one until the memory runs out;
    /// the holder is asked at most once per `SHIELD_REFUTATION_RECHECK`, so
    /// a flood of contending shields costs one lookup a second, and the
    /// memory is bounded.
    #[test]
    fn a_holder_whose_proofs_failed_here_gives_up_its_coin_and_its_statement() {
        let mut claims = ShieldClaims::default();
        let (replayed, again, new) = ([1; 32], [2; 32], [3; 32]);
        let claim = |statement: u8| {
            [ShieldClaim {
                coin: [9; 32],
                statement: [statement; 32],
            }]
        };
        let now = Instant::now();
        let asked = std::cell::Cell::new(0);
        let refuted = |key: &[u8; 32]| {
            asked.set(asked.get() + 1);
            (*key == replayed).then(|| vec![[1; 32]])
        };
        let held = |_: &[u8; 32]| true;
        claims.hold(replayed, &claim(1), now);
        // A contending shield before the verdict: asked once, then not again
        // within the recheck interval.
        assert!(claims.taken(&new, &claim(2), now, held, |_| None));
        assert!(claims.taken(&new, &claim(2), now, held, refuted));
        assert_eq!(asked.get(), 0, "asked again within the recheck interval");
        let later = now + SHIELD_REFUTATION_RECHECK;
        // A fresh copy of the refuted statement takes nothing.
        assert!(!claims.taken(&again, &claim(1), later, held, refuted));
        assert_eq!(asked.get(), 1);
        claims.hold(again, &claim(1), later);
        assert!(claims.held.is_empty(), "a refuted statement held a coin");
        assert!(!claims.taken(&new, &claim(2), later, held, refuted));
        claims.hold(new, &claim(2), later);
        assert_eq!(claims.held[&[9; 32]].first, new);
        assert!(claims.taken(&again, &claim(1), later, held, refuted));
        // The memory runs out, and is bounded.
        claims.prune(later + CARRIED_SHIELD_HOLD, held);
        assert!(claims.refuted.is_empty());
        for n in 0..=REFUTED_STATEMENTS_KEPT {
            let mut statement = [0; 32];
            statement[..8].copy_from_slice(&(n as u64).to_le_bytes());
            claims.refute(statement, later + Duration::from_millis(n as u64));
        }
        assert_eq!(claims.refuted.len(), REFUTED_STATEMENTS_KEPT);
        assert!(
            !claims.refuted.contains_key(&[0; 32]),
            "the oldest goes first"
        );
        // A holder whose bundle failed for another operation releases the
        // coin, but its own statement is not marked.
        let mut claims = ShieldClaims::default();
        claims.hold(replayed, &claim(5), now);
        assert!(!claims.taken(&new, &claim(6), now, held, |_| Some(vec![[7; 32]])));
        assert!(claims.held.is_empty() && claims.refuted.is_empty());
        claims.hold(again, &claim(5), now);
        assert_eq!(
            claims.held[&[9; 32]].first, again,
            "an unmarked statement holds"
        );
    }

    /// `raw` with one byte appended: it decodes as `raw` does.
    fn with_a_byte_appended(raw: &[u8]) -> Vec<u8> {
        let mut tail = raw.to_vec();
        tail.push(0);
        tail
    }

    /// A GLOBAL bundle of one request, in its canonical encoding.
    fn canonical_bundle() -> Vec<u8> {
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest {
                inner_type_prefix: 0x0301,
                inner_bytes: vec![0, 0, 3, 1, 7, 7, 7, 7],
            })],
            timestamp: 1,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// The public GLOBAL leader's collection at `rank`: what does not
    /// re-encode to its own bytes leaves the mempool, as in
    /// `GlobalLeaderProvider::prove_next_state` (whose round trip through
    /// the proto bundle refuses at least as much); the rest may ride.
    fn leader_collects(mc: &MessageCollector, rank: u64) -> Vec<Vec<u8>> {
        use quil_execution::message_envelope::CanonicalMessageBundle;
        let (kept, dropped): (Vec<_>, Vec<_>) =
            mc.collect_for_rank(rank).into_iter().partition(|raw| {
                CanonicalMessageBundle::from_canonical_bytes(raw)
                    .and_then(|bundle| bundle.to_canonical_bytes())
                    .is_ok_and(|bytes| &bytes == raw)
            });
        mc.remove(&dropped);
        kept
    }

    #[test]
    fn a_bundle_rides_though_a_noncanonical_copy_came_first() {
        let genuine = canonical_bundle();
        let mc = MessageCollector::new();
        let first = mc.add_message_outcome(1, with_a_byte_appended(&genuine));
        let second = mc.add_message_outcome(1, genuine.clone());
        let carried = leader_collects(&mc, 1);
        assert!(
            carried.contains(&genuine),
            "GENUINE BUNDLE LEFT OUT: a copy with a byte appended came first ({first:?}), the \
             genuine bundle second ({second:?}); the leader may carry {} message(s), not the \
             genuine one, and {} remain held",
            carried.len(),
            mc.total_pending()
        );
    }

    /// A bundle with bytes its decoder passes over is refused, after its
    /// timestamp or inside a request; a copy differing only by timestamp is
    /// still the same message.
    #[test]
    fn a_bundle_not_in_its_canonical_encoding_is_refused() {
        let genuine = canonical_bundle();
        let mc = MessageCollector::new();
        let refused = SubmitOutcome::Filtered(Refusal::NotCanonical);
        assert_eq!(
            mc.add_message_outcome(1, with_a_byte_appended(&genuine)),
            refused,
            "NONCANONICAL HELD: a byte after the timestamp"
        );
        // The request's length counts one byte past its payload.
        let request = &genuine[12..genuine.len() - 8];
        let mut slack = genuine[..8].to_vec();
        slack.extend_from_slice(&(request.len() as u32 + 1).to_be_bytes());
        slack.extend_from_slice(request);
        slack.push(0);
        slack.extend_from_slice(&genuine[genuine.len() - 8..]);
        assert_eq!(message_key(&slack), message_key(&genuine));
        assert_eq!(
            mc.add_message_outcome(1, slack),
            refused,
            "NONCANONICAL HELD: a byte inside a request"
        );
        assert_eq!(mc.total_pending(), 0);
        assert!(!Refusal::NotCanonical.retryable());
        assert_eq!(admission_key(&genuine), Some(message_key(&genuine)));
        assert_eq!(
            mc.add_message_outcome(1, genuine.clone()),
            SubmitOutcome::Accepted
        );
        let mut later = genuine.clone();
        let at = later.len() - 8;
        later[at..].copy_from_slice(&2i64.to_be_bytes());
        assert_eq!(mc.add_message_outcome(1, later), SubmitOutcome::Duplicate);
        // Not a bundle at all: held by its bytes.
        assert_eq!(
            mc.add_message_outcome(1, b"other".to_vec()),
            SubmitOutcome::Accepted
        );
    }

    /// The public leader's drop forgets the copy it dropped: the genuine
    /// bundle sent after it is held and carried.
    #[test]
    fn a_bundle_a_leader_dropped_leaves_no_mark() {
        let genuine = canonical_bundle();
        let mc = MessageCollector::new();
        mc.add_message_outcome(1, with_a_byte_appended(&genuine));
        leader_collects(&mc, 1);
        let resent = mc.add_message_outcome(1, genuine.clone());
        assert_eq!(
            resent,
            SubmitOutcome::Accepted,
            "the genuine bundle once the copy left"
        );
        assert_eq!(leader_collects(&mc, 1), vec![genuine]);
    }
}
