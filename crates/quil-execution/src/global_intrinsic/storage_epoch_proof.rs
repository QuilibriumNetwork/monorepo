//! `StorageEpochProof` canonical-bytes envelope (hash storage proofs).
//!
//! One member's STARK for one or more of its storage seats
//! (`super::storage_seat`), submitted during the epoch after each seat's
//! `epoch` (decided 2026-10-21). It proves, in one proof GLOBAL checks in
//! milliseconds, for each seat:
//!
//! - **seals:** every leaf the member registered on the shard for
//!   `epoch + 2` is its own SDR encoding of the registered data, at the
//!   challenges of the beacon of the GLOBAL frame after the registration's;
//! - **openings:** every root the member committed in a frame anchored in
//!   `epoch` hashes the replica nodes its frame's beacon chose, each under its
//!   registered `comm_R`.
//!
//! One proof covers all the seats a member's node holds (decided 2026-10-22:
//! one proof per member, not per seat), so GLOBAL carries one per member per
//! epoch, of about one seat's size, however many shards the member serves.
//! Its workers prepare each seat's witness ([`prepare`]) where the replicas
//! are; the node proves them together ([`prove`]).
//!
//! GLOBAL reads every statement from committed state: the seats' leaves, the
//! leaf registrations and the chains of committed roots. The message lists the
//! committed frames only so GLOBAL need not store them; they must chain to each
//! seat's record exactly. Accepted, it seals the registrations and settles the
//! epochs' held rewards; refused, none of its seats changes. It carries no
//! signature: it proves facts about committed state, so whoever holds it may
//! submit it.
//!
//! Wire format (type 0x0324):
//!
//! ```text
//! [u32 BE type_prefix = 0x0324]
//! [u32 BE member_len = 32] [member]
//! [u32 BE seat_count]                  1..=MAX_SEATS, distinct shards
//!   per seat:
//!   [u32 BE shard_filter_len] [shard_filter]
//!   [u64 BE epoch]                     the epoch it settles; it seals epoch + 2
//!   [u8 parts]                         bit 0: seals, bit 1: settles
//!   [u32 BE frame_count]
//!     per frame: [u64 BE frame_number] [32 rho_n] [32 root]
//!   [u32 BE binding_count]             sealing: one per registered leaf
//!     per binding: [u32 BE len] [binding]
//! [u32 BE proof_len] [proof]           (`quil_storage_stark::seal::prove_epoch`)
//! ```

use quil_types::error::{QuilError, Result};

use std::collections::HashSet;

use crate::canonical_cursor::{put_u32, put_u64, read_u32, read_u64, slice_bytes};

/// One opened replica node and its path, as a seat's witness carries it.
pub use quil_storage_stark::seal::Opened;

pub const TYPE_STORAGE_EPOCH_PROOF: u32 = 0x0324;

/// How a refusal names a seal or settlement GLOBAL already applied. Its
/// deadline is checked first, so a late copy names both.
pub const REFUSED_DUPLICATE: &str = "a duplicate";
/// How a refusal names a seal or settlement past its deadline that GLOBAL
/// has not applied.
pub const REFUSED_LATE: &str = "a deadline miss";
/// How a refusal names a part sent before it may land: a settlement before
/// its window, a seal before its beacon frame.
pub const REFUSED_EARLY: &str = "too early";
/// How a refusal names a proof that does not verify.
pub const REFUSED_INVALID: &str = "the proof does not verify";

/// Why GLOBAL refused a storage epoch proof, by the `REFUSED_*` name its
/// refusal carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalKind {
    /// [`REFUSED_DUPLICATE`]
    Duplicate,
    /// [`REFUSED_LATE`]
    Late,
    /// [`REFUSED_EARLY`]
    Early,
    /// [`REFUSED_INVALID`]
    Invalid,
    /// None of them.
    Other,
}

/// The kind of refusal `reason` names. A late copy of an applied part reads
/// as a duplicate.
pub fn refusal_kind(reason: &str) -> RefusalKind {
    [
        (REFUSED_DUPLICATE, RefusalKind::Duplicate),
        (REFUSED_LATE, RefusalKind::Late),
        (REFUSED_EARLY, RefusalKind::Early),
        (REFUSED_INVALID, RefusalKind::Invalid),
    ]
    .into_iter()
    .find(|(name, _)| reason.contains(name))
    .map_or(RefusalKind::Other, |(_, kind)| kind)
}

/// Before the frame a refusal for good names ([`refusal_lasts_from`]).
const FOR_GOOD: &str = "; for good once frame ";

/// The GLOBAL frame from which the refusal `reason` is for good: once it is
/// final, no later frame accepts the proof while its seats keep their
/// registrations. Only a proof that does not verify ([`REFUSED_INVALID`])
/// for what it proves names one, the last its claim reads a beacon of: a
/// branch without that frame may register other leaves or give another
/// beacon. `None` for a refusal a later frame may mend: a part too early,
/// a registration, snapshot or certificate GLOBAL has not recorded. One
/// late or applied already names none either: the window's end and the
/// applied part refuse those.
pub fn refusal_lasts_from(reason: &str) -> Option<u64> {
    let (_, invalid) = reason.split_once(REFUSED_INVALID)?;
    let (_, frame) = invalid.rsplit_once(FOR_GOOD)?;
    let digits = frame.bytes().take_while(u8::is_ascii_digit).count();
    frame[..digits].parse().ok()
}

const MAX_SHARD_FILTER_LEN: u32 = 64;
/// More than a seat commits in an epoch: one per app frame it proposed.
pub const MAX_FRAMES: u32 = 1 << 16;
/// A chunk of 24 leaves proves in about 0.75 MB.
pub const MAX_PROOF_LEN: u32 = 4 << 20;
/// Seats one proof may cover.
pub const MAX_SEATS: u32 = 256;
/// As many leaves as a seat registers.
pub const MAX_BINDINGS: u32 = 4096;
const MAX_BINDING_LEN: u32 = 32 << 20;
/// From the local value epoch a binding carries no values.
const MAX_LOCAL_BINDING_LEN: u32 = super::storage_binding::MAX_LOCAL_BINDING_LEN as u32;

const SEALS: u8 = 1;
const SETTLES: u8 = 2;

/// One frame's commitment: the app frame, its storage beacon and the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedFrame {
    pub frame_number: u64,
    pub rho_n: [u8; 32],
    pub root: [u8; 32],
}

/// One seat's part of a member's epoch proof.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SeatProof {
    /// The seat's shard filter.
    pub shard_filter: Vec<u8>,
    /// The epoch it settles; the registration it seals is for `epoch + 2`.
    pub epoch: u64,
    pub seals: bool,
    pub settles: bool,
    /// The seat's committed frames in `epoch`, in order (settling only).
    pub frames: Vec<CommittedFrame>,
    /// Sealing: each registered leaf's binding to the recorded snapshot, in
    /// the seat's leaf order (`storage_binding`).
    pub bindings: Vec<super::storage_binding::LeafBinding>,
}

impl SeatProof {
    pub fn seal_epoch(&self) -> u64 {
        self.epoch.saturating_add(2)
    }
}

/// What [`StorageEpochProof::parse`] hands over, in the message's order: a
/// seat without its frames and bindings, then each of those.
enum Part {
    Seat(SeatProof),
    Frame(CommittedFrame),
    Binding(super::storage_binding::LeafBinding),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StorageEpochProof {
    /// The member's 32-byte prover address.
    pub member: [u8; 32],
    /// The seats it covers, each shard once.
    pub seats: Vec<SeatProof>,
    pub proof: Vec<u8>,
}

impl StorageEpochProof {
    /// The first GLOBAL frame that refuses the latest-due seal this proof
    /// makes from the local value epoch, the one an archive's own copies
    /// judge; 0 when it makes none.
    pub fn local_seal_due(&self) -> u64 {
        self.seats
            .iter()
            .filter(|seat| seat.seals)
            .map(SeatProof::seal_epoch)
            .filter(|&epoch| quil_types::consensus::local_value_at(epoch))
            .map(|epoch| epoch.saturating_mul(quil_types::consensus::epoch_length_frames()))
            .max()
            .unwrap_or(0)
    }

    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48 + self.proof.len());
        put_u32(&mut out, TYPE_STORAGE_EPOCH_PROOF);
        put_u32(&mut out, 32);
        out.extend_from_slice(&self.member);
        put_u32(&mut out, self.seats.len() as u32);
        for seat in &self.seats {
            put_u32(&mut out, seat.shard_filter.len() as u32);
            out.extend_from_slice(&seat.shard_filter);
            put_u64(&mut out, seat.epoch);
            out.push(if seat.seals { SEALS } else { 0 } | if seat.settles { SETTLES } else { 0 });
            put_u32(&mut out, seat.frames.len() as u32);
            for frame in &seat.frames {
                put_u64(&mut out, frame.frame_number);
                out.extend_from_slice(&frame.rho_n);
                out.extend_from_slice(&frame.root);
            }
            put_u32(&mut out, seat.bindings.len() as u32);
            for binding in &seat.bindings {
                let bytes = binding.to_bytes();
                put_u32(&mut out, bytes.len() as u32);
                out.extend_from_slice(&bytes);
            }
        }
        put_u32(&mut out, self.proof.len() as u32);
        out.extend_from_slice(&self.proof);
        out
    }

    pub fn from_canonical_bytes(data: &[u8]) -> Result<Self> {
        let mut seats: Vec<SeatProof> = Vec::new();
        let (member, proof) = Self::parse(data, |part| match part {
            Part::Seat(seat) => seats.push(seat),
            Part::Frame(frame) => seats.last_mut().expect("its seat").frames.push(frame),
            Part::Binding(binding) => seats.last_mut().expect("its seat").bindings.push(binding),
        })?;
        Ok(Self {
            member,
            seats,
            proof: proof.to_vec(),
        })
    }

    /// Refuses exactly what [`Self::from_canonical_bytes`] refuses, dropping
    /// each frame and binding once parsed. It runs on bytes no signature
    /// covers yet: an empty binding takes 12 of them and about 15 times that
    /// decoded. Its time is linear in `data`.
    pub fn check_canonical_bytes(data: &[u8]) -> Result<()> {
        Self::parse(data, drop).map(|_| ())
    }

    /// The one parser of the encoding: hands `each` every part and returns
    /// the member and the proof. It holds one part at a time and the seats'
    /// filters, borrowed.
    fn parse(data: &[u8], mut each: impl FnMut(Part)) -> Result<([u8; 32], &[u8])> {
        let invalid =
            |what: String| QuilError::InvalidArgument(format!("StorageEpochProof: {what}"));
        let array = |c: &mut usize| -> Result<[u8; 32]> {
            Ok(slice_bytes(data, c, 32)?.try_into().expect("32 bytes"))
        };
        let mut c = 0usize;
        let tp = read_u32(data, &mut c)?;
        if tp != TYPE_STORAGE_EPOCH_PROOF {
            return Err(invalid(format!("invalid type prefix 0x{tp:08x}")));
        }
        if read_u32(data, &mut c)? != 32 {
            return Err(invalid("member must be 32 bytes".into()));
        }
        let member = array(&mut c)?;
        let seat_count = read_u32(data, &mut c)?;
        if seat_count == 0 || seat_count > MAX_SEATS {
            return Err(invalid(format!("{seat_count} seats")));
        }
        let mut shards = HashSet::new();
        for _ in 0..seat_count {
            let filter_len = read_u32(data, &mut c)?;
            if filter_len > MAX_SHARD_FILTER_LEN {
                return Err(invalid(format!("shard filter of {filter_len} bytes")));
            }
            let shard_filter = slice_bytes(data, &mut c, filter_len as usize)?;
            if !shards.insert(shard_filter) {
                return Err(invalid(format!(
                    "shard {} listed twice",
                    hex::encode(shard_filter)
                )));
            }
            let epoch = read_u64(data, &mut c)?;
            let parts = slice_bytes(data, &mut c, 1)?[0];
            if parts == 0 || parts & !(SEALS | SETTLES) != 0 {
                return Err(invalid(format!("parts 0x{parts:02x}")));
            }
            each(Part::Seat(SeatProof {
                shard_filter: shard_filter.to_vec(),
                epoch,
                seals: parts & SEALS != 0,
                settles: parts & SETTLES != 0,
                frames: Vec::new(),
                bindings: Vec::new(),
            }));
            let frame_count = read_u32(data, &mut c)?;
            if frame_count > MAX_FRAMES || (parts & SETTLES == 0 && frame_count != 0) {
                return Err(invalid(format!("{frame_count} frames")));
            }
            for _ in 0..frame_count {
                each(Part::Frame(CommittedFrame {
                    frame_number: read_u64(data, &mut c)?,
                    rho_n: array(&mut c)?,
                    root: array(&mut c)?,
                }));
            }
            let binding_count = read_u32(data, &mut c)?;
            if binding_count > MAX_BINDINGS || (parts & SEALS == 0 && binding_count != 0) {
                return Err(invalid(format!("{binding_count} bindings")));
            }
            for _ in 0..binding_count {
                let len = read_u32(data, &mut c)?;
                let cap = if quil_types::consensus::local_value_at(epoch.saturating_add(2)) {
                    MAX_LOCAL_BINDING_LEN
                } else {
                    MAX_BINDING_LEN
                };
                if len > cap {
                    return Err(invalid(format!("a binding of {len} bytes")));
                }
                let binding = super::storage_binding::LeafBinding::from_bytes(
                    slice_bytes(data, &mut c, len as usize)?,
                    epoch.saturating_add(2),
                )
                .ok_or_else(|| invalid("a malformed binding".into()))?;
                each(Part::Binding(binding));
            }
        }
        let proof_len = read_u32(data, &mut c)?;
        if proof_len > MAX_PROOF_LEN {
            return Err(invalid(format!("proof of {proof_len} bytes")));
        }
        let proof = slice_bytes(data, &mut c, proof_len as usize)?;
        if c != data.len() {
            return Err(invalid(format!("{} trailing bytes", data.len() - c)));
        }
        Ok((member, proof))
    }
}

/// A registered leaf the proof seals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedLeaf {
    pub persistent: Option<quil_crypto::persistent_storage::Registration>,
    pub leaf_id: Vec<u8>,
    pub n: u64,
    pub registered: quil_crypto::storage_proof::Registered,
    /// The storage beacon of the GLOBAL frame after the registration's.
    pub beacon: Vec<u8>,
}

/// A registered leaf whose openings the proof covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldLeaf {
    pub leaf_id: Vec<u8>,
    pub n: u64,
    pub comm_r: [u8; 32],
}

/// Everything one seat's part of an epoch proof claims, owned: the prover and
/// GLOBAL build it from the same committed records, so they prove and check
/// the same statement.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SeatClaim {
    pub seal_epoch: u64,
    /// Every leaf of the seat's registration for `seal_epoch`, in the seat's
    /// order; empty when the proof seals nothing here.
    pub seals: Vec<SealedLeaf>,
    pub settle_epoch: u64,
    /// Every leaf of the seat's registration for `settle_epoch`, in the
    /// seat's order; empty when the proof settles nothing here.
    pub held: Vec<HeldLeaf>,
    /// Each opens every held leaf of the seat.
    pub frames: Vec<CommittedFrame>,
}

/// Everything a member's epoch proof claims: its seats' claims, in the
/// message's order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EpochClaim {
    pub member: [u8; 32],
    pub seats: Vec<SeatClaim>,
}

impl EpochClaim {
    /// One statement over every seat: their sealed leaves, held leaves and
    /// frames in seat order, each frame opening its own seat's held leaves.
    pub fn statement(&self) -> quil_storage_stark::seal::EpochStatement<'_> {
        use quil_storage_stark::seal::{EpochStatement, FrameOpenings, Held};
        let mut statement = EpochStatement {
            seals: Vec::new(),
            count: quil_types::consensus::STORAGE_SEAL_CHALLENGES,
            held: Vec::new(),
            frames: Vec::new(),
            queries: quil_types::consensus::STORAGE_QUERIES_PER_LEAF,
        };
        for seat in &self.seats {
            statement.seals.extend(seat.seals.iter().map(|leaf| {
                quil_crypto::storage_proof::SealStatement {
                    member: &self.member,
                    leaf_id: &leaf.leaf_id,
                    epoch: seat.seal_epoch,
                    n: leaf.n,
                    registered: leaf.registered,
                    beacon: &leaf.beacon,
                }
            }));
            let first = statement.held.len();
            statement.held.extend(seat.held.iter().map(|leaf| Held {
                member: &self.member,
                leaf_id: &leaf.leaf_id,
                epoch: seat.settle_epoch,
                n: leaf.n,
                comm_r: leaf.comm_r,
            }));
            let held: Vec<usize> = (first..statement.held.len()).collect();
            statement
                .frames
                .extend(seat.frames.iter().map(|frame| FrameOpenings {
                    frame_number: frame.frame_number,
                    rho_n: &frame.rho_n,
                    root: frame.root,
                    held: held.clone(),
                }));
        }
        statement
    }

    /// Sealed leaves across the seats: what proving costs in memory.
    pub fn sealed_leaves(&self) -> usize {
        self.seats.iter().map(|seat| seat.seals.len()).sum()
    }

    pub fn verify(&self, proof: &[u8]) -> std::result::Result<(), String> {
        if self
            .seats
            .iter()
            .any(|seat| seat.seals.iter().any(|leaf| leaf.persistent.is_some()))
        {
            return super::persistent_storage::verify(self, proof, &|_| Ok(None))
                .map(|_| ())
                .map_err(|refused| refused.what);
        }
        quil_storage_stark::seal::verify_epoch(
            &self.statement(),
            &quil_crypto::sdr::SdrParams::default(),
            proof,
        )
    }
}

/// A held leaf's replica as its member stored it: its nodes and Merkle cap.
pub struct HeldReplica<'a> {
    pub replica: &'a [u8],
    pub cap: &'a quil_crypto::storage_proof::MerkleCap,
}

/// What a member opens in a frame whose beacon is `rho_n`: every held leaf's
/// replica node at each query's index, leaf by leaf, query by query — the
/// order its openings root hashes them and the epoch proof proves them in.
/// `None` when a replica cannot open (it is not the registered one).
pub fn frame_openings(
    member: &[u8],
    epoch: u64,
    held: &[HeldLeaf],
    replicas: &[HeldReplica],
    rho_n: &[u8],
) -> Option<Vec<quil_storage_stark::seal::Opened>> {
    if held.len() != replicas.len() {
        return None;
    }
    let mut opened =
        Vec::with_capacity(held.len() * quil_types::consensus::STORAGE_QUERIES_PER_LEAF as usize);
    for (leaf, stored) in held.iter().zip(replicas) {
        if stored.cap.n != leaf.n
            || stored
                .cap
                .commitment(quil_crypto::storage_proof::Tree::Replica)
                != leaf.comm_r
        {
            return None;
        }
        for query in 0..quil_types::consensus::STORAGE_QUERIES_PER_LEAF {
            let opening = quil_crypto::storage_proof::build_opening(
                stored.replica,
                stored.cap,
                &[],
                &leaf.leaf_id,
                epoch,
                member,
                query,
                rho_n,
            )?;
            opened.push(quil_storage_stark::seal::Opened {
                value: opening.value.as_slice().try_into().ok()?,
                path: opening
                    .path_commits
                    .iter()
                    .map(|node| node.as_slice().try_into().ok())
                    .collect::<Option<_>>()?,
            });
        }
    }
    Some(opened)
}

/// [`frame_openings`] reading each held leaf's replica only where a query
/// opens it: `read(i, nodes)` gives the serialized nodes `nodes` of
/// `held[i]`'s replica (the subtree below its cap that the opened node's path
/// is recomputed from, `MerkleCap::subtree`), or `None` when they cannot be
/// read. The same openings, in the same order, as from the whole replicas.
pub fn frame_openings_from(
    member: &[u8],
    epoch: u64,
    held: &[HeldLeaf],
    caps: &[&quil_crypto::storage_proof::MerkleCap],
    rho_n: &[u8],
    read: &mut dyn FnMut(usize, std::ops::Range<u64>) -> Option<Vec<u8>>,
) -> Option<Vec<quil_storage_stark::seal::Opened>> {
    use quil_crypto::storage_proof::{opening_index, Tree, NODE_BYTES};
    if held.len() != caps.len() {
        return None;
    }
    let mut opened =
        Vec::with_capacity(held.len() * quil_types::consensus::STORAGE_QUERIES_PER_LEAF as usize);
    for (i, (leaf, cap)) in held.iter().zip(caps).enumerate() {
        if cap.n != leaf.n || cap.commitment(Tree::Replica) != leaf.comm_r {
            return None;
        }
        for query in 0..quil_types::consensus::STORAGE_QUERIES_PER_LEAF {
            let index = opening_index(rho_n, &leaf.leaf_id, epoch, member, query, cap.n);
            let below = cap.subtree(index)?;
            let at = (index - below.start) as usize * NODE_BYTES;
            let subtree = read(i, below)?;
            let path = cap.subtree_path(&subtree, index)?;
            opened.push(quil_storage_stark::seal::Opened {
                value: subtree.get(at..at + NODE_BYTES)?.try_into().ok()?,
                path,
            });
        }
    }
    Some(opened)
}

/// The root a frame commits for `opened` ([`frame_openings`]).
pub fn openings_root(
    frame_number: u64,
    opened: &[quil_storage_stark::seal::Opened],
) -> Option<[u8; 32]> {
    quil_crypto::storage_proof::openings_root(
        frame_number,
        &opened.iter().map(|o| o.value).collect::<Vec<_>>(),
    )
}

/// What a seat's replicas give its part of an epoch proof: a plain seal per
/// sealed leaf and every frame's openings, in the claim's order. Prepared
/// where the replicas are; the proof itself may be made elsewhere, with other
/// seats' ([`prove`]).
#[derive(Debug, Clone)]
pub struct SeatWitness {
    /// One optional initial label-certificate STARK per sealed leaf.
    pub certificates: Vec<Vec<u8>>,
    pub seals: Vec<quil_crypto::storage_proof::SealProof>,
    pub opened: Vec<quil_storage_stark::seal::Opened>,
}

/// Prepare `seat`'s witness from the member's stored replicas: `sealed[i]` is
/// the replica of `seat.seals[i]`, `held[i]` that of `seat.held[i]`. Relabels
/// each sealed leaf at its challenges, so this runs off any latency-sensitive
/// thread.
pub fn prepare(
    member: &[u8; 32],
    seat: &SeatClaim,
    sealed: &[&[u8]],
    held: &[HeldReplica],
) -> std::result::Result<SeatWitness, String> {
    prepare_with_labels(member, seat, sealed, held, &[])
}

/// [`prepare`], opening each sealed leaf whose labels the member kept
/// (`labels[i]` for `seat.seals[i]`) from them instead of relabelling it; a
/// leaf whose kept labels are not its registration's is relabelled.
pub fn prepare_with_labels(
    member: &[u8; 32],
    seat: &SeatClaim,
    sealed: &[&[u8]],
    held: &[HeldReplica],
    labels: &[Option<&dyn quil_crypto::storage_proof::LabelSource>],
) -> std::result::Result<SeatWitness, String> {
    if sealed.len() != seat.seals.len() || held.len() != seat.held.len() {
        return Err("a replica for every leaf of the claim".into());
    }
    let opened = seat
        .frames
        .iter()
        .map(|frame| {
            frame_openings(member, seat.settle_epoch, &seat.held, held, &frame.rho_n)
                .ok_or_else(|| "a held replica is not the registered one".to_string())
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    prepare_with_opened(member, seat, sealed, labels, opened)
}

/// [`prepare_with_labels`] from each settled frame's openings made already
/// (`opened[f]` for `seat.frames[f]`, as [`frame_openings`] or
/// [`frame_openings_from`] give them): a settlement opens its held leaves
/// where its queries fall, never holding their replicas whole.
pub fn prepare_with_opened(
    member: &[u8; 32],
    seat: &SeatClaim,
    sealed: &[&[u8]],
    labels: &[Option<&dyn quil_crypto::storage_proof::LabelSource>],
    opened: Vec<Vec<quil_storage_stark::seal::Opened>>,
) -> std::result::Result<SeatWitness, String> {
    let per_frame = seat.held.len() * quil_types::consensus::STORAGE_QUERIES_PER_LEAF as usize;
    if sealed.len() != seat.seals.len()
        || opened.len() != seat.frames.len()
        || opened.iter().any(|values| values.len() != per_frame)
    {
        return Err("a replica for every leaf of the claim".into());
    }
    let params = quil_crypto::sdr::SdrParams::default();
    let seals = seat
        .seals
        .iter()
        .zip(sealed)
        .enumerate()
        .map(|(i, (leaf, replica))| {
            let statement = quil_crypto::storage_proof::SealStatement {
                member,
                leaf_id: &leaf.leaf_id,
                epoch: seat.seal_epoch,
                n: leaf.n,
                registered: leaf.registered,
                beacon: &leaf.beacon,
            };
            let count = quil_types::consensus::STORAGE_SEAL_CHALLENGES;
            labels
                .get(i)
                .copied()
                .flatten()
                .and_then(|labels| {
                    quil_crypto::storage_proof::prove_seal_with_labels(
                        replica, &statement, &params, count, labels,
                    )
                    .ok()
                })
                .map_or_else(
                    || quil_crypto::storage_proof::prove_seal(replica, &statement, &params, count),
                    Ok,
                )
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut all = Vec::with_capacity(per_frame * seat.frames.len());
    for (frame, values) in seat.frames.iter().zip(opened) {
        if openings_root(frame.frame_number, &values) != Some(frame.root) {
            return Err(format!(
                "frame {} committed another root than these replicas open",
                frame.frame_number
            ));
        }
        all.extend(values);
    }
    Ok(SeatWitness {
        certificates: Vec::new(),
        seals,
        opened: all,
    })
}

/// Prove `claim` from its seats' witnesses ([`prepare`]), one per seat in
/// order.
pub fn prove(
    claim: &EpochClaim,
    witnesses: &[SeatWitness],
) -> std::result::Result<Vec<u8>, String> {
    if witnesses.len() != claim.seats.len() {
        return Err("a witness for every seat of the claim".into());
    }
    if claim
        .seats
        .iter()
        .any(|seat| seat.seals.iter().any(|leaf| leaf.persistent.is_some()))
    {
        return super::persistent_storage::prove(claim, witnesses);
    }
    let params = quil_crypto::sdr::SdrParams::default();
    let seals: Vec<&quil_crypto::storage_proof::SealProof> =
        witnesses.iter().flat_map(|w| &w.seals).collect();
    let opened: Vec<quil_storage_stark::seal::Opened> = witnesses
        .iter()
        .flat_map(|w| w.opened.iter().cloned())
        .collect();
    quil_storage_stark::seal::prove_epoch(&claim.statement(), &params, &seals, &opened)
}

/// What an accepted epoch proof changes in one seat.
pub struct Settlement {
    /// The seat, sealed and/or settled.
    pub seat: super::storage_seat::Seat,
    /// Each sealed leaf's registration address and its tree with the seal
    /// recorded.
    pub sealed: Vec<([u8; 32], quil_tries::VectorCommitmentTree)>,
    /// The held rewards the settlement pays (`None` when it settles nothing).
    pub released: Option<num_bigint::BigInt>,
    /// The settled roots GLOBAL executed within the response window of their
    /// beacons: what counts as published
    /// (`storage_seat::SeatSlot::response_times`).
    pub timely: u64,
    /// The slowest settled root's response time, in milliseconds.
    pub slowest_ms: i64,
    pub persistent_records: Vec<super::persistent_storage::StateRecord>,
}

/// What GLOBAL reads a sealed registration's binding with besides its state:
/// the shard changes recorded but not applied (a split or merge child's
/// sources), and each shard's bits in its app tree.
pub struct SealContext<'a> {
    pub changes: &'a [quil_types::store::PendingShardChange],
    pub bits: &'a dyn Fn(&[u8]) -> Option<Vec<bool>>,
    /// Set only where this node chooses what it proposes or votes for, never
    /// in execution: its own copies of the sampled values, compared with the
    /// sealed bytes from the local value epoch.
    pub local: Option<&'a LocalCheck<'a>>,
}

/// An archive's own reading of the values a seal's bindings sample, and
/// what it found over every binding checked.
pub struct LocalCheck<'a> {
    pub copies: super::storage_binding::LocalCopies<'a>,
    pub verdict: std::cell::Cell<super::storage_binding::LocalVerdict>,
}

impl<'a> LocalCheck<'a> {
    pub fn new(
        read: &'a super::storage_binding::LocalRead<'a>,
        deadline: Option<std::time::Instant>,
    ) -> Self {
        Self {
            copies: super::storage_binding::LocalCopies::new(read, deadline),
            verdict: std::cell::Cell::new(super::storage_binding::LocalVerdict::Match),
        }
    }

    /// This check, resuming from and adding to `judged`
    /// ([`super::storage_binding::LocalCopies::resuming`]).
    pub fn resuming(self, judged: &'a super::storage_binding::Judgements) -> Self {
        Self {
            copies: self.copies.resuming(judged),
            ..self
        }
    }

    /// Fold in the verdict of one binding of a seal GLOBAL refuses from
    /// frame `due` ([`super::storage_binding::LocalVerdict::fold`]).
    fn fold(&self, next: super::storage_binding::LocalVerdict, due: u64) {
        self.verdict.set(self.verdict.get().fold(next.due_at(due)));
    }
}

/// Check `proof` in GLOBAL frame `frame_number` against committed `state`:
/// read each seat's claim from the seat and the leaf registrations, check the
/// frames it lists chain to the seat's record and each sealed leaf's binding
/// to the snapshot recorded for it, and verify the STARK over them all.
/// `beacon_output` gives a GLOBAL frame's output (the seal beacons),
/// `timestamp` its timestamp (the settled roots' response times). Returns
/// each seat's settlement, in the message's order; `Ok(None)` when this frame
/// already applied it (the archive's second materialization). A seat that
/// fails refuses the whole proof.
pub fn check(
    frame_number: u64,
    proof: &StorageEpochProof,
    state: &crate::hypergraph_state::HypergraphState,
    beacon_output: impl Fn(u64) -> Result<Vec<u8>>,
    timestamp: impl Fn(u64) -> Result<i64>,
    context: &SealContext,
) -> Result<Option<Vec<Settlement>>> {
    use super::storage_seat::{self, Outcome};
    let invalid = |what: String| QuilError::InvalidArgument(format!("storage epoch proof: {what}"));
    let mut seats = Vec::with_capacity(proof.seats.len());
    for part in &proof.seats {
        let seat =
            storage_seat::read(state, &proof.member, &part.shard_filter)?.ok_or_else(|| {
                invalid(format!(
                    "no storage seat for this member on shard {}",
                    hex::encode(&part.shard_filter)
                ))
            })?;
        seats.push(seat);
    }
    let applied_here = proof.seats.iter().zip(&seats).all(|(part, seat)| {
        (!part.seals
            || seat
                .slot(part.seal_epoch())
                .is_some_and(|slot| slot.sealed_at == Some(frame_number)))
            && (!part.settles
                || seat
                    .slot(part.epoch)
                    .is_some_and(|slot| slot.outcome == Outcome::Settled(frame_number)))
    });
    if applied_here {
        return Ok(None);
    }
    let mut claim = EpochClaim {
        member: proof.member,
        seats: Vec::with_capacity(proof.seats.len()),
    };
    let mut checked = Vec::with_capacity(proof.seats.len());
    for (part, seat) in proof.seats.iter().zip(&seats) {
        let (seat_claim, seat_checked) = check_seat(
            frame_number,
            &proof.member,
            part,
            seat,
            state,
            &beacon_output,
            &timestamp,
            context,
        )
        .map_err(|error| match error {
            QuilError::InvalidArgument(what) => QuilError::InvalidArgument(format!(
                "{what} (shard {})",
                hex::encode(&part.shard_filter)
            )),
            other => other,
        })?;
        claim.seats.push(seat_claim);
        checked.push(seat_checked);
    }
    let persistent = claim
        .seats
        .iter()
        .any(|seat| seat.seals.iter().any(|leaf| leaf.persistent.is_some()));
    // The last frame the claim reads a beacon of.
    let beacons = checked.iter().map(|seat| seat.beacon_frame).max();
    let unverified = |error: super::persistent_storage::Refused| {
        let lasts = beacons
            .filter(|_| error.lasting)
            .map(|frame| format!("{FOR_GOOD}{frame} is final"))
            .unwrap_or_default();
        invalid(format!("{REFUSED_INVALID}: {}{lasts}", error.what))
    };
    let records = if persistent {
        super::persistent_storage::check(state, &claim, &proof.proof).map_err(unverified)?
    } else {
        claim
            .verify(&proof.proof)
            .map_err(|error| unverified(super::persistent_storage::Refused::lasting(error)))?;
        Vec::new()
    };
    Ok(Some(
        proof
            .seats
            .iter()
            .zip(seats)
            .zip(checked)
            .enumerate()
            .map(|(i, ((part, mut seat), checked))| {
                if part.seals {
                    seat.seal(part.seal_epoch(), frame_number);
                }
                let released = if part.settles {
                    seat.settle(part.epoch, frame_number, checked.timely)
                } else {
                    None
                };
                Settlement {
                    seat,
                    sealed: checked.sealed,
                    released,
                    timely: checked.timely,
                    slowest_ms: checked.slowest_ms,
                    persistent_records: if i == 0 { records.clone() } else { Vec::new() },
                }
            })
            .collect(),
    ))
}

/// The seals and settlements among `message`'s storage epoch proofs that
/// `state` holds applied, each with the frame that applied it: what every
/// later proof carrying one is refused for ([`REFUSED_DUPLICATE`]). Read
/// from the seats, so a mempool that restarted and never saw those frames
/// learns them from the proofs it still holds. A message it cannot read
/// names none.
pub fn applied_seat_parts(
    state: &crate::hypergraph_state::HypergraphState,
    message: &[u8],
) -> Vec<quil_types::execution::SeatPartChange> {
    use crate::message_envelope::{
        CanonicalMessageBundle, CanonicalMessageRequest, TYPE_MESSAGE_BUNDLE, TYPE_MESSAGE_REQUEST,
    };
    use quil_types::execution::{SeatPartChange, SeatPartKind};
    let requests = match message
        .get(..4)
        .map(|tp| u32::from_be_bytes(tp.try_into().unwrap()))
    {
        Some(TYPE_MESSAGE_BUNDLE) => CanonicalMessageBundle::from_canonical_bytes(message)
            .map(|bundle| bundle.requests.into_iter().flatten().collect())
            .unwrap_or_default(),
        Some(TYPE_MESSAGE_REQUEST) => CanonicalMessageRequest::from_canonical_bytes(message)
            .map(|request| vec![request])
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let mut parts = Vec::new();
    for request in requests {
        if request.inner_type_prefix != TYPE_STORAGE_EPOCH_PROOF {
            continue;
        }
        let Ok(proof) = StorageEpochProof::from_canonical_bytes(&request.inner_bytes) else {
            continue;
        };
        if super::persistent_storage::capacity_message(&proof) {
            continue;
        }
        for part in &proof.seats {
            let Ok(Some(seat)) =
                super::storage_seat::read(state, &proof.member, &part.shard_filter)
            else {
                continue;
            };
            let sealed = part
                .seals
                .then(|| seat.slot(part.seal_epoch()))
                .flatten()
                .and_then(|slot| slot.sealed_at)
                .map(|at| (SeatPartKind::Sealed, part.seal_epoch(), at));
            let settled = part
                .settles
                .then(|| seat.slot(part.epoch))
                .flatten()
                .and_then(|slot| match slot.outcome {
                    super::storage_seat::Outcome::Settled(at) => Some(at),
                    _ => None,
                })
                .map(|at| (SeatPartKind::Settled, part.epoch, at));
            parts.extend(
                sealed
                    .into_iter()
                    .chain(settled)
                    .map(|(kind, epoch, frame)| SeatPartChange {
                        member: proof.member,
                        shard: part.shard_filter.clone(),
                        kind,
                        epoch,
                        frame,
                    }),
            );
        }
    }
    parts
}

/// Whether `state` shows every seat part `message`'s storage epoch proofs
/// claim still owed by the member each names: its seat exists, a seal's
/// epoch uses hash storage proofs and its registration for that epoch is
/// recorded, not empty and not sealed, and a settlement's epoch is sealed,
/// still open and has frames committed to settle. Each part's
/// window end follows from its epoch and kind alone, so a proof passing
/// this claims windows its member's seats hold, though nothing here checks
/// the proof bytes ([`check`] does). False for a message carrying any other
/// request, a proof of no seat, or one it cannot read.
///
/// A part `state` showed owed since GLOBAL frame `frame` finalized is taken
/// from `owed` ([`OwedParts`]), its seat not read again.
pub fn seat_claims_owed(
    state: &crate::hypergraph_state::HypergraphState,
    message: &[u8],
    frame: u64,
    owed: &OwedParts,
) -> bool {
    claims_owed(message, frame, owed, |member, filter| {
        super::storage_seat::read(state, member, filter)
            .ok()
            .flatten()
    })
}

/// A seat part a proof claims: its member, its shard filter, its epoch, and
/// whether it seals and settles.
type ClaimedPart = ([u8; 32], Vec<u8>, u64, bool, bool);

/// The seat parts committed state showed owed, with the GLOBAL frame
/// finalized when they were read. Nothing checks a proof's bytes before its
/// seats are read, so one member may send any number of messages claiming the
/// same parts: each costs a lookup a part, not a seat read. Only owed parts
/// are kept, so no sender fills it past its own seats, and an unowed one ends
/// a message's reads. At most [`OWED_PARTS_REMEMBERED`]. A read at an older
/// frame than the one kept is not.
#[derive(Default)]
pub struct OwedParts(std::sync::Mutex<(u64, std::collections::HashSet<ClaimedPart>)>);

/// The parts [`OwedParts`] keeps: several times the seats of a network's
/// members, about 150 bytes each.
const OWED_PARTS_REMEMBERED: usize = 1 << 14;

impl OwedParts {
    fn holds(&self, frame: u64, part: &ClaimedPart) -> bool {
        let kept = self.0.lock().unwrap_or_else(|e| e.into_inner());
        kept.0 == frame && kept.1.contains(part)
    }

    /// Keep `part`, owed at `frame`; nothing before a frame finalized (0).
    fn keep(&self, frame: u64, part: ClaimedPart) {
        let mut kept = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if kept.0 < frame {
            *kept = (frame, Default::default());
        }
        if frame > 0 && kept.0 == frame && kept.1.len() < OWED_PARTS_REMEMBERED {
            kept.1.insert(part);
        }
    }
}

/// [`seat_claims_owed`], each seat read through `read` (`None`: no seat, or
/// unreadable) once, however many parts claim it: a proof names a seat once,
/// but each of a message's proofs, up to the most parts a sender may send,
/// may name the same one.
fn claims_owed(
    message: &[u8],
    frame: u64,
    owed: &OwedParts,
    mut read: impl FnMut(&[u8; 32], &[u8]) -> Option<super::storage_seat::Seat>,
) -> bool {
    use super::storage_seat::Outcome;
    let mut seats = std::collections::HashMap::new();
    let Ok(bundle) = crate::message_envelope::CanonicalMessageBundle::from_canonical_bytes(message)
    else {
        return false;
    };
    if bundle.requests.is_empty() {
        return false;
    }
    for request in &bundle.requests {
        let Some(request) = request
            .as_ref()
            .filter(|request| request.inner_type_prefix == TYPE_STORAGE_EPOCH_PROOF)
        else {
            return false;
        };
        let Ok(proof) = StorageEpochProof::from_canonical_bytes(&request.inner_bytes) else {
            return false;
        };
        if proof.seats.is_empty() || super::persistent_storage::capacity_message(&proof) {
            return false;
        }
        for part in &proof.seats {
            let claimed = (
                proof.member,
                part.shard_filter.clone(),
                part.epoch,
                part.seals,
                part.settles,
            );
            if owed.holds(frame, &claimed) {
                continue;
            }
            let seat = match seats.entry((proof.member, part.shard_filter.clone())) {
                std::collections::hash_map::Entry::Occupied(read) => read.into_mut(),
                std::collections::hash_map::Entry::Vacant(unread) => {
                    let Some(seat) = read(&proof.member, &part.shard_filter) else {
                        return false;
                    };
                    unread.insert(seat)
                }
            };
            let seal_owed = !part.seals
                || quil_types::consensus::hash_storage_proofs_at(part.seal_epoch())
                    && seat
                        .slot(part.seal_epoch())
                        .is_some_and(|slot| !slot.leaves.is_empty() && slot.sealed_at.is_none());
            let settlement_owed = !part.settles
                || seat.slot(part.epoch).is_some_and(|slot| {
                    slot.is_sealed() && slot.outcome == Outcome::Open && slot.frames > 0
                });
            if !(part.seals || part.settles) || !seal_owed || !settlement_owed {
                return false;
            }
            // Kept at once: the parts before an unowed one are owed too.
            owed.keep(frame, claimed);
        }
    }
    true
}

/// What one seat's checks found besides its claim.
struct SeatChecked {
    sealed: Vec<([u8; 32], quil_tries::VectorCommitmentTree)>,
    timely: u64,
    slowest_ms: i64,
    /// The last frame its claim reads a beacon of: the one after the latest
    /// registration it proves.
    beacon_frame: u64,
}

/// One seat's part of [`check`]: its claim, read from committed state, once
/// the part's frames, bindings and windows check.
#[allow(clippy::too_many_arguments)]
fn check_seat(
    frame_number: u64,
    member: &[u8; 32],
    part: &SeatProof,
    seat: &super::storage_seat::Seat,
    state: &crate::hypergraph_state::HypergraphState,
    beacon_output: &impl Fn(u64) -> Result<Vec<u8>>,
    timestamp: &impl Fn(u64) -> Result<i64>,
    context: &SealContext,
) -> Result<(SeatClaim, SeatChecked)> {
    use super::materialize;
    use super::storage_seat::{self, Outcome};
    let invalid = |what: String| QuilError::InvalidArgument(format!("storage epoch proof: {what}"));
    let registration = |leaf_id: &[u8],
                        epoch: u64|
     -> Result<(
        materialize::RegistrationSlot,
        quil_tries::VectorCommitmentTree,
    )> {
        let address = materialize::leaf_root_address(member, leaf_id)?;
        let va_disc = crate::hypergraph_state::vertex_adds_discriminator()?;
        let tree = state
            .get(
                &crate::global_schema::GLOBAL_INTRINSIC_ADDRESS[..],
                &address,
                &va_disc,
            )?
            .filter(|blob| !blob.is_empty())
            .map(|blob| crate::prover_registry::rebuild_vertex_tree_from_blob(&blob))
            .ok_or_else(|| invalid(format!("no registration of leaf {}", hex::encode(leaf_id))))?;
        let slot = materialize::registration_slots(&tree)
            .into_iter()
            .find(|slot| slot.epoch == epoch)
            .ok_or_else(|| {
                invalid(format!(
                    "leaf {} has no registration for epoch {epoch}",
                    hex::encode(leaf_id)
                ))
            })?;
        Ok((slot, tree))
    };
    let registered = |slot: &materialize::RegistrationSlot| {
        slot.leaf_root
            .as_deref()
            .and_then(quil_crypto::storage_proof::parse_registration_root)
            .ok_or_else(|| invalid("a registration is not a hash registration".into()))
    };

    let seal_epoch = part.seal_epoch();
    let mut claim = SeatClaim {
        seal_epoch,
        settle_epoch: part.epoch,
        ..Default::default()
    };
    let mut checked = SeatChecked {
        sealed: Vec::new(),
        timely: 0,
        slowest_ms: 0,
        beacon_frame: 0,
    };
    if part.seals {
        if !quil_types::consensus::hash_storage_proofs_at(seal_epoch) {
            return Err(invalid(format!(
                "epoch {seal_epoch} does not use hash storage proofs"
            )));
        }
        let begins = seal_epoch.saturating_mul(quil_types::consensus::epoch_length_frames());
        if frame_number >= begins {
            let past = frame_number + 1 - begins;
            let sealed = seat.slot(seal_epoch).and_then(|slot| slot.sealed_at);
            return Err(invalid(match sealed {
                Some(at) => format!(
                    "epoch {seal_epoch} began at frame {begins}, before this seal: \
                     {REFUSED_DUPLICATE}, sealed at frame {at}; frames past the deadline: {past}"
                ),
                None => format!(
                    "epoch {seal_epoch} began at frame {begins}, before this seal: \
                     {REFUSED_LATE}, frames past the deadline: {past}"
                ),
            }));
        }
        let slot = seat.slot(seal_epoch).ok_or_else(|| {
            invalid(format!(
                "the seat has no registration for epoch {seal_epoch}"
            ))
        })?;
        if let Some(at) = slot.sealed_at {
            return Err(invalid(format!(
                "the seat's registration for epoch {seal_epoch} is sealed: \
                 {REFUSED_DUPLICATE}, sealed at frame {at}"
            )));
        }
        if slot.leaves.is_empty() {
            return Err(invalid(format!(
                "the seat's registration for epoch {seal_epoch} is empty"
            )));
        }
        let beacon_frame = slot.registered_at + 1;
        checked.beacon_frame = beacon_frame;
        if frame_number <= beacon_frame {
            return Err(invalid(format!(
                "its beacon, frame {beacon_frame}, is not yet before this frame: {REFUSED_EARLY}"
            )));
        }
        let beacon =
            quil_crypto::porep::derive_storage_beacon(beacon_frame, &beacon_output(beacon_frame)?);
        // The data the leaves register must be the shard's snapshot.
        let snapshot = super::storage_snapshot::sources(
            &part.shard_filter,
            seal_epoch,
            context.changes,
            |shard| {
                super::storage_snapshot::read(state, seal_epoch, shard)
                    .ok()
                    .flatten()
            },
        )
        .ok_or_else(|| {
            invalid(format!(
                "no snapshot of the shard for epoch {seal_epoch} is recorded"
            ))
        })?;
        let bits_of = |filter: &[u8]| {
            (context.bits)(filter)
                .ok_or_else(|| invalid(format!("shard {} has no bits", hex::encode(filter))))
        };
        let shard_bits = bits_of(&part.shard_filter)?;
        let sources = snapshot
            .iter()
            .map(|source| Ok((bits_of(&source.filter)?, source.snapshot.roots)))
            .collect::<Result<Vec<_>>>()?;
        let relative = slot
            .leaves
            .iter()
            .map(|prefix| quil_forest::shard_bit_path_from_prefix(prefix))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| invalid("a leaf prefix is not a bit path".into()))?;
        if !super::storage_binding::tiles(&relative) {
            return Err(invalid(
                "the registered leaves do not tile the shard".into(),
            ));
        }
        if part.bindings.len() != slot.leaves.len() {
            return Err(invalid(format!(
                "{} bindings for {} leaves",
                part.bindings.len(),
                slot.leaves.len()
            )));
        }
        for ((prefix, relative), binding) in slot.leaves.iter().zip(&relative).zip(&part.bindings) {
            let leaf_id = super::leaf_id_bytes(&part.shard_filter, prefix);
            let (registration, tree) = registration(&leaf_id, seal_epoch)?;
            if registration.registered_at != Some(slot.registered_at)
                || registration.sealed_at.is_some()
            {
                return Err(invalid(format!(
                    "leaf {} is not the seat's registration",
                    hex::encode(&leaf_id)
                )));
            }
            let leaf = super::storage_binding::LeafClaim {
                filter: &part.shard_filter,
                prefix,
                leaf_id: &leaf_id,
                member,
                epoch: seal_epoch,
                beacon: &beacon,
                bits: [shard_bits.as_slice(), relative].concat(),
                sources: sources.clone(),
                comm_d: registered(&registration)?.comm_d,
                n: registration.num_blocks,
            };
            match context.local {
                Some(local) if quil_types::consensus::local_value_at(seal_epoch) => local.fold(
                    super::storage_binding::check_local(&leaf, binding, &local.copies)
                        .map_err(invalid)?,
                    begins,
                ),
                _ => super::storage_binding::verify(&leaf, binding).map_err(invalid)?,
            }
            let leaf_sealed =
                materialize::mark_registration_sealed(&tree, seal_epoch, frame_number)?
                    .ok_or_else(|| invalid("no registration slot to seal".into()))?;
            checked.sealed.push((
                materialize::leaf_root_address(member, &leaf_id)?,
                leaf_sealed,
            ));
            let persistent = registration
                .leaf_root
                .as_deref()
                .and_then(quil_crypto::persistent_storage::Registration::parse);
            if persistent.is_some() != quil_types::consensus::persistent_storage_at(seal_epoch) {
                return Err(invalid(
                    "registration proof version differs from activation epoch".into(),
                ));
            }
            claim.seals.push(SealedLeaf {
                persistent,
                n: registration.num_blocks,
                registered: registered(&registration)?,
                beacon: beacon.clone(),
                leaf_id,
            });
        }
    }
    if part.settles {
        let (from, until) = storage_seat::settlement_window(part.epoch);
        if !(from..until).contains(&frame_number) {
            let settled = seat.slot(part.epoch).and_then(|slot| match slot.outcome {
                Outcome::Settled(at) => Some(at),
                _ => None,
            });
            let window = format!("epoch {} settles in frames [{from}, {until})", part.epoch);
            return Err(invalid(if frame_number < from {
                format!("{window}: {REFUSED_EARLY}")
            } else {
                let past = frame_number + 1 - until;
                match settled {
                    Some(at) => format!(
                        "{window}: {REFUSED_DUPLICATE}, settled at frame {at}; frames past \
                         the deadline: {past}"
                    ),
                    None => format!("{window}: {REFUSED_LATE}, frames past the deadline: {past}"),
                }
            }));
        }
        let slot = seat.slot(part.epoch).ok_or_else(|| {
            invalid(format!(
                "the seat has no registration for epoch {}",
                part.epoch
            ))
        })?;
        if let Outcome::Settled(at) = slot.outcome {
            return Err(invalid(format!(
                "epoch {} is settled: {REFUSED_DUPLICATE}, settled at frame {at}",
                part.epoch
            )));
        }
        if !slot.is_sealed() || slot.outcome != Outcome::Open || slot.frames == 0 {
            return Err(invalid(format!(
                "epoch {} has nothing to settle",
                part.epoch
            )));
        }
        let listed = storage_seat::chain(
            part.frames
                .iter()
                .map(|f| (f.frame_number, &f.rho_n[..], &f.root)),
        );
        if part.frames.len() as u64 != slot.frames || listed != slot.accumulator {
            return Err(invalid(format!(
                "the {} frames listed are not the {} the seat committed",
                part.frames.len(),
                slot.frames
            )));
        }
        checked.beacon_frame = checked.beacon_frame.max(slot.registered_at + 1);
        for prefix in &slot.leaves {
            let leaf_id = super::leaf_id_bytes(&part.shard_filter, prefix);
            let (registration, _) = registration(&leaf_id, part.epoch)?;
            claim.held.push(HeldLeaf {
                n: registration.num_blocks,
                comm_r: registered(&registration)?.comm_r,
                leaf_id,
            });
        }
        claim.frames = part.frames.clone();
        let times = slot.response_times(timestamp)?;
        checked.timely = times
            .iter()
            .filter(|&&time| time <= storage_seat::RESPONSE_WINDOW_MS)
            .count() as u64;
        checked.slowest_ms = times.into_iter().max().unwrap_or(0);
    }
    Ok((claim, checked))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Opening from the subtrees read gives what opening from the whole
    /// replicas gives, for leaves of one and several cap subtrees.
    #[test]
    fn frame_openings_from_subtrees_match_the_whole_replicas() {
        use quil_crypto::storage_proof::{MerkleTree, Tree, CAP_HEIGHT, NODE_BYTES};
        let replica = |n: usize, seed: u32| -> Vec<u8> {
            (0..n * 8)
                .map(|i| {
                    ((i as u32).wrapping_mul(0x9E37_79B9) ^ seed.wrapping_mul(0x85EB_CA6B))
                        .rotate_left(seed % 31)
                        & 0x3FFF_FFFF
                })
                .flat_map(u32::to_le_bytes)
                .collect()
        };
        let replicas = [replica(3000, 1), replica(5, 2)];
        let trees: Vec<MerkleTree> = replicas
            .iter()
            .map(|nodes| MerkleTree::from_nodes(nodes).unwrap())
            .collect();
        let caps: Vec<_> = trees.iter().map(|tree| tree.cap(CAP_HEIGHT)).collect();
        let held: Vec<HeldLeaf> = trees
            .iter()
            .enumerate()
            .map(|(i, tree)| HeldLeaf {
                leaf_id: vec![i as u8; 37],
                n: tree.n(),
                comm_r: tree.commitment(Tree::Replica),
            })
            .collect();
        let whole: Vec<HeldReplica> = replicas
            .iter()
            .zip(&caps)
            .map(|(replica, cap)| HeldReplica { replica, cap })
            .collect();
        let cap_refs: Vec<_> = caps.iter().collect();
        let member = [0x44u8; 32];
        for rho in [[1u8; 32], [2; 32], [3; 32]] {
            let expected = frame_openings(&member, 7, &held, &whole, &rho).unwrap();
            let mut read_nodes = 0u64;
            let mut read = |i: usize, nodes: std::ops::Range<u64>| {
                read_nodes += nodes.end - nodes.start;
                Some(
                    replicas[i][nodes.start as usize * NODE_BYTES..nodes.end as usize * NODE_BYTES]
                        .to_vec(),
                )
            };
            let opened = frame_openings_from(&member, 7, &held, &cap_refs, &rho, &mut read);
            assert_eq!(opened.as_ref().map(|o| o.len()), Some(expected.len()));
            for (a, b) in opened.unwrap().iter().zip(&expected) {
                assert_eq!((a.value, &a.path), (b.value, &b.path));
            }
            assert!(
                read_nodes <= 2 * (1 << CAP_HEIGHT) + 2 * 5,
                "read {read_nodes} nodes"
            );
            // A subtree that is not the replica's does not open.
            let mut wrong = |i: usize, nodes: std::ops::Range<u64>| {
                let mut bytes = replicas[i]
                    [nodes.start as usize * NODE_BYTES..nodes.end as usize * NODE_BYTES]
                    .to_vec();
                bytes[0] ^= 1;
                Some(bytes)
            };
            assert!(frame_openings_from(&member, 7, &held, &cap_refs, &rho, &mut wrong).is_none());
        }
    }

    /// The check, which keeps nothing, and the decode, which collects, judge
    /// every encoding alike, for the same reason.
    #[test]
    fn the_check_and_the_decode_refuse_the_same_proofs() {
        let seat = |shard: u8| SeatProof {
            shard_filter: vec![shard; 35],
            epoch: 1262,
            seals: true,
            settles: true,
            frames: vec![
                CommittedFrame {
                    frame_number: 9,
                    rho_n: [2; 32],
                    root: [3; 32],
                };
                2
            ],
            bindings: vec![
                super::super::storage_binding::LeafBinding {
                    header: vec![super::super::storage_binding::Opening {
                        node: [4; 32],
                        path: vec![[5; 32]; 2],
                    }],
                    ..Default::default()
                },
                Default::default(),
            ],
        };
        let encode = |seats: Vec<SeatProof>| {
            StorageEpochProof {
                member: [7; 32],
                seats,
                proof: vec![9; 10],
            }
            .to_canonical_bytes()
        };
        // Whether both accept `bytes`.
        let judge = |bytes: &[u8]| {
            let checked =
                StorageEpochProof::check_canonical_bytes(bytes).map_err(|e| e.to_string());
            let decoded = StorageEpochProof::from_canonical_bytes(bytes)
                .map(|_| ())
                .map_err(|e| e.to_string());
            assert_eq!(
                checked, decoded,
                "CHECK-DECODE-DIFFER: the check and the decode judge a proof differently"
            );
            checked
        };
        let refused = |bytes: &[u8], why: &str| {
            let reason = judge(bytes).expect_err(why);
            assert!(reason.contains(why), "{reason}, not {why}");
        };
        let valid = encode(vec![seat(1), seat(2)]);
        judge(&valid).expect("a valid proof");
        for n in 0..valid.len() {
            assert!(judge(&valid[..n]).is_err(), "truncated at {n}");
        }
        refused(&[valid.as_slice(), &[0]].concat(), "trailing bytes");
        refused(&encode(vec![seat(1), seat(2), seat(1)]), "listed twice");
        // Each count and length one past its cap, at its place in the bytes.
        let seat_count = 4 + 4 + 32;
        let filter_len = seat_count + 4;
        let frame_count = filter_len + 4 + 35 + 8 + 1;
        let binding_count = frame_count + 4 + 2 * 72;
        let binding_len = binding_count + 4;
        let proof_len = valid.len() - 10 - 4;
        for (at, over, why) in [
            (seat_count, MAX_SEATS + 1, "257 seats"),
            (filter_len, MAX_SHARD_FILTER_LEN + 1, "filter of 65 bytes"),
            (frame_count, MAX_FRAMES + 1, "65537 frames"),
            (binding_count, MAX_BINDINGS + 1, "4097 bindings"),
            (binding_len, MAX_BINDING_LEN + 1, "a binding of"),
            (proof_len, MAX_PROOF_LEN + 1, "proof of"),
        ] {
            let mut bytes = valid.clone();
            bytes[at..at + 4].copy_from_slice(&over.to_be_bytes());
            refused(&bytes, why);
        }
        for at in 0..valid.len() {
            for flip in [0x01, 0x02, 0x80] {
                let mut bytes = valid.clone();
                bytes[at] ^= flip;
                let _ = judge(&bytes);
            }
        }
    }

    #[test]
    fn a_proof_round_trips_and_nothing_else_decodes() {
        let seat = SeatProof {
            shard_filter: vec![1; 35],
            epoch: 1262,
            seals: true,
            settles: true,
            frames: vec![CommittedFrame {
                frame_number: 9,
                rho_n: [2; 32],
                root: [3; 32],
            }],
            bindings: vec![super::super::storage_binding::LeafBinding {
                header: vec![super::super::storage_binding::Opening {
                    node: [4; 32],
                    path: vec![[5; 32]; 3],
                }],
                ..Default::default()
            }],
        };
        let other = SeatProof {
            shard_filter: vec![2; 35],
            settles: false,
            frames: Vec::new(),
            ..seat.clone()
        };
        let proof = StorageEpochProof {
            member: [7; 32],
            seats: vec![seat.clone(), other],
            proof: vec![9; 100],
        };
        let bytes = proof.to_canonical_bytes();
        assert_eq!(
            StorageEpochProof::from_canonical_bytes(&bytes).unwrap(),
            proof
        );
        assert!(StorageEpochProof::from_canonical_bytes(&bytes[..bytes.len() - 1]).is_err());
        assert!(
            StorageEpochProof::from_canonical_bytes(&[bytes.as_slice(), &[0]].concat()).is_err()
        );
        let mut other_type = bytes.clone();
        other_type[3] = 0x22;
        assert!(StorageEpochProof::from_canonical_bytes(&other_type).is_err());
        let with = |seat: SeatProof| {
            StorageEpochProof {
                seats: vec![seat],
                ..proof.clone()
            }
            .to_canonical_bytes()
        };
        let seals_only = SeatProof {
            settles: false,
            frames: Vec::new(),
            ..seat.clone()
        };
        assert!(StorageEpochProof::from_canonical_bytes(&with(seals_only)).is_ok());
        assert!(
            StorageEpochProof::from_canonical_bytes(&with(SeatProof {
                settles: false,
                ..seat.clone()
            }))
            .is_err(),
            "frames without settling"
        );
        assert!(
            StorageEpochProof::from_canonical_bytes(&with(SeatProof {
                seals: false,
                ..seat.clone()
            }))
            .is_err(),
            "bindings without sealing"
        );
        let nothing = SeatProof {
            seals: false,
            settles: false,
            frames: Vec::new(),
            bindings: Vec::new(),
            ..seat.clone()
        };
        assert!(StorageEpochProof::from_canonical_bytes(&with(nothing)).is_err());
        let twice = StorageEpochProof {
            seats: vec![seat.clone(), seat],
            ..proof.clone()
        };
        assert!(
            StorageEpochProof::from_canonical_bytes(&twice.to_canonical_bytes()).is_err(),
            "a shard twice"
        );
        let none = StorageEpochProof {
            seats: Vec::new(),
            ..proof
        };
        assert!(
            StorageEpochProof::from_canonical_bytes(&none.to_canonical_bytes()).is_err(),
            "no seat"
        );
    }

    /// The settlements of several seats, of one epoch or two, go in one
    /// proof, settling only, that GLOBAL's check verifies: a member's due
    /// settlements need not take a STARK each. This verifier and the
    /// message format are those of the releases archives run.
    #[test]
    fn settlements_of_several_seats_prove_and_verify_in_one_proof() {
        use quil_crypto::storage_proof::{MerkleTree, Tree, CAP_HEIGHT};
        let replica = |n: usize, seed: u32| -> Vec<u8> {
            (0..n * 8)
                .map(|i| {
                    ((i as u32).wrapping_mul(0x9E37_79B9) ^ seed.wrapping_mul(0x85EB_CA6B))
                        .rotate_left(seed % 31)
                        & 0x3FFF_FFFF
                })
                .flat_map(u32::to_le_bytes)
                .collect()
        };
        let member = [0x45u8; 32];
        // Each seat: the epoch it settles and its held leaves' node counts.
        let layout: [(u64, &[usize]); 3] = [(7, &[300]), (7, &[40, 90]), (8, &[120])];
        let replicas: Vec<Vec<Vec<u8>>> = layout
            .iter()
            .enumerate()
            .map(|(s, (_, leaves))| {
                leaves
                    .iter()
                    .enumerate()
                    .map(|(i, &n)| replica(n, (s * 4 + i + 1) as u32))
                    .collect()
            })
            .collect();
        let caps: Vec<Vec<quil_crypto::storage_proof::MerkleCap>> = replicas
            .iter()
            .map(|seat| {
                seat.iter()
                    .map(|nodes| MerkleTree::from_nodes(nodes).unwrap().cap(CAP_HEIGHT))
                    .collect()
            })
            .collect();
        let mut claim = EpochClaim {
            member,
            seats: Vec::new(),
        };
        let mut witnesses = Vec::new();
        let mut parts = Vec::new();
        for (s, (epoch, _)) in layout.iter().enumerate() {
            let held: Vec<HeldLeaf> = caps[s]
                .iter()
                .enumerate()
                .map(|(i, cap)| HeldLeaf {
                    leaf_id: vec![s as u8, i as u8, 0x45],
                    n: cap.n,
                    comm_r: cap.commitment(Tree::Replica),
                })
                .collect();
            let stored: Vec<HeldReplica> = replicas[s]
                .iter()
                .zip(&caps[s])
                .map(|(replica, cap)| HeldReplica { replica, cap })
                .collect();
            let frames: Vec<CommittedFrame> = (0..3u64)
                .map(|j| {
                    let rho_n = [(s as u8) * 16 + j as u8 + 1; 32];
                    let frame_number = 100 * s as u64 + j;
                    let opened = frame_openings(&member, *epoch, &held, &stored, &rho_n).unwrap();
                    CommittedFrame {
                        frame_number,
                        rho_n,
                        root: openings_root(frame_number, &opened).unwrap(),
                    }
                })
                .collect();
            let seat = SeatClaim {
                settle_epoch: *epoch,
                held,
                frames: frames.clone(),
                ..Default::default()
            };
            witnesses.push(prepare(&member, &seat, &[], &stored).unwrap());
            claim.seats.push(seat);
            parts.push(SeatProof {
                shard_filter: vec![s as u8 + 1; 35],
                epoch: *epoch,
                settles: true,
                frames,
                ..Default::default()
            });
        }
        let proof = prove(&claim, &witnesses).unwrap();
        assert_eq!(
            claim.verify(&proof),
            Ok(()),
            "settlements_together_refused: one proof of several seats' settlements did not verify"
        );
        let message = StorageEpochProof {
            member,
            seats: parts,
            proof: proof.clone(),
        };
        let read = StorageEpochProof::from_canonical_bytes(&message.to_canonical_bytes()).unwrap();
        assert_eq!(read.seats, message.seats, "settlements_together_misread");
        let mut swapped = claim.clone();
        swapped.seats[0].frames[0].root = swapped.seats[1].frames[0].root;
        assert!(
            swapped.verify(&proof).is_err(),
            "settlements_together_unbound: a root of another seat verified"
        );
    }

    /// GLOBAL's check against committed state accepts one proof of a
    /// member's settlements of several seats and settles each of them; a
    /// tampered proof is refused, and so is one carrying a seat already
    /// settled, whole. A node proves a member's due settlements together on
    /// this, and halves its groups because of the last.
    #[test]
    fn a_proof_of_several_seats_settlements_checks_against_state() {
        use crate::global_intrinsic::{leaf_id_bytes, materialize, storage_seat};
        use quil_crypto::storage_proof::{registration_root, MerkleTree, Tree, CAP_HEIGHT};
        let replica = |n: usize, seed: u32| -> Vec<u8> {
            (0..n * 8)
                .map(|i| {
                    ((i as u32).wrapping_mul(0x9E37_79B9) ^ seed.wrapping_mul(0x85EB_CA6B))
                        .rotate_left(seed % 31)
                        & 0x3FFF_FFFF
                })
                .flat_map(u32::to_le_bytes)
                .collect()
        };
        let state = crate::hypergraph_state::HypergraphState::new(std::sync::Arc::new(
            quil_hypergraph::HypergraphCrdt::new(
                std::sync::Arc::new(crate::hypergraph_state::InMemoryHypergraphStore::new()),
                std::sync::Arc::new(quil_types::crypto::NoopInclusionProver),
            ),
        ));
        let va_disc = crate::hypergraph_state::vertex_adds_discriminator().unwrap();
        let length = quil_types::consensus::epoch_length_frames();
        let member = [0x46u8; 32];
        let epoch = 7;
        let registered_at = (epoch - 1) * length + 5;
        // Each seat's held leaves' node counts.
        let layout: [&[usize]; 3] = [&[300], &[40, 90], &[120]];
        let replicas: Vec<Vec<Vec<u8>>> = layout
            .iter()
            .enumerate()
            .map(|(s, leaves)| {
                leaves
                    .iter()
                    .enumerate()
                    .map(|(i, &n)| replica(n, (s * 4 + i + 1) as u32))
                    .collect()
            })
            .collect();
        let caps: Vec<Vec<quil_crypto::storage_proof::MerkleCap>> = replicas
            .iter()
            .map(|seat| {
                seat.iter()
                    .map(|nodes| MerkleTree::from_nodes(nodes).unwrap().cap(CAP_HEIGHT))
                    .collect()
            })
            .collect();
        let mut claim = EpochClaim {
            member,
            seats: Vec::new(),
        };
        let mut witnesses = Vec::new();
        let mut parts = Vec::new();
        for s in 0..layout.len() {
            let filter = vec![s as u8 + 1; 35];
            let prefixes: Vec<Vec<u32>> = (0..caps[s].len() as u32).map(|i| vec![i]).collect();
            let held: Vec<HeldLeaf> = prefixes
                .iter()
                .zip(&caps[s])
                .map(|(prefix, cap)| HeldLeaf {
                    leaf_id: leaf_id_bytes(&filter, prefix),
                    n: cap.n,
                    comm_r: cap.commitment(Tree::Replica),
                })
                .collect();
            for (prefix, leaf) in prefixes.iter().zip(&held) {
                let registration = materialize::create_leaf_root_vertex_tree(
                    &member,
                    &filter,
                    prefix,
                    epoch,
                    &registration_root(&[1; 32], &[2; 32], &leaf.comm_r),
                    leaf.n,
                    registered_at,
                )
                .unwrap();
                state
                    .set(
                        &crate::global_schema::GLOBAL_INTRINSIC_ADDRESS[..],
                        &materialize::leaf_root_address(&member, &leaf.leaf_id).unwrap(),
                        &va_disc,
                        registered_at,
                        crate::prover_registry::vertex_tree_to_blob(&registration),
                    )
                    .unwrap();
            }
            let stored: Vec<HeldReplica> = replicas[s]
                .iter()
                .zip(&caps[s])
                .map(|(replica, cap)| HeldReplica { replica, cap })
                .collect();
            let mut seat = storage_seat::Seat::new(member, filter.clone());
            seat.register(epoch, &prefixes, registered_at);
            assert!(seat.seal(epoch, registered_at + 2));
            let mut frames = Vec::new();
            for j in 0..3u64 {
                let rho_n = [(s as u8) * 16 + j as u8 + 1; 32];
                let frame_number = 100 * s as u64 + j + 1;
                let beacon = epoch * length + 10 + 5 * j;
                let opened = frame_openings(&member, epoch, &held, &stored, &rho_n).unwrap();
                let root = openings_root(frame_number, &opened).unwrap();
                assert!(seat.commit(epoch, frame_number, beacon, beacon + 2, &rho_n, &root));
                frames.push(CommittedFrame {
                    frame_number,
                    rho_n,
                    root,
                });
            }
            storage_seat::write(&state, epoch * length + 30, &seat).unwrap();
            let seat_claim = SeatClaim {
                seal_epoch: epoch + 2,
                settle_epoch: epoch,
                held,
                frames: frames.clone(),
                ..Default::default()
            };
            witnesses.push(prepare(&member, &seat_claim, &[], &stored).unwrap());
            claim.seats.push(seat_claim);
            parts.push(SeatProof {
                shard_filter: filter,
                epoch,
                settles: true,
                frames,
                ..Default::default()
            });
        }
        let proof = StorageEpochProof {
            member,
            seats: parts,
            proof: prove(&claim, &witnesses).unwrap(),
        };
        let (from, _) = storage_seat::settlement_window(epoch);
        let bits = |_: &[u8]| -> Option<Vec<bool>> { None };
        let context = SealContext {
            changes: &[],
            bits: &bits,
            local: None,
        };
        let check_at = |proof: &StorageEpochProof| {
            check(
                from,
                proof,
                &state,
                |_| Ok(Vec::new()),
                |frame| Ok(frame as i64 * 1_000),
                &context,
            )
        };
        let mut tampered = proof.clone();
        tampered.proof[100] ^= 1;
        let refused = match check_at(&tampered) {
            Ok(_) => {
                panic!("tampered_group_accepted: GLOBAL accepted a tampered proof of several seats")
            }
            Err(error) => error.to_string(),
        };
        assert_eq!(
            refusal_kind(&refused),
            RefusalKind::Invalid,
            "tampered_not_invalid: {refused}"
        );
        let settled = check_at(&proof)
            .unwrap_or_else(|error| {
                panic!("group_settlement_refused: GLOBAL refused the seats' proof: {error}")
            })
            .expect("not applied in this frame before");
        assert_eq!(settled.len(), layout.len());
        for (settlement, part) in settled.iter().zip(&proof.seats) {
            assert_eq!(settlement.seat.filter, part.shard_filter);
            assert_eq!(
                settlement.seat.slot(epoch).unwrap().outcome,
                storage_seat::Outcome::Settled(from)
            );
        }
        storage_seat::write(&state, from, &settled[1].seat).unwrap();
        let refused = match check_at(&proof) {
            Ok(_) => panic!("a proof carrying a settled seat was accepted"),
            Err(error) => error.to_string(),
        };
        assert!(
            refused.contains(REFUSED_DUPLICATE),
            "refused for its settled seat: {refused}"
        );
    }

    /// Each refusal of a part names its kind, which the engine's proof logs
    /// count by: early (both windows), late, duplicate, other. The tampered
    /// proof in the test above is the invalid one.
    #[test]
    fn each_refusal_of_a_part_names_its_kind() {
        use crate::global_intrinsic::storage_seat;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(1));
        let state = crate::hypergraph_state::HypergraphState::new(std::sync::Arc::new(
            quil_hypergraph::HypergraphCrdt::new(
                std::sync::Arc::new(crate::hypergraph_state::InMemoryHypergraphStore::new()),
                std::sync::Arc::new(quil_types::crypto::NoopInclusionProver),
            ),
        ));
        let length = quil_types::consensus::epoch_length_frames();
        let member = [0x47u8; 32];
        let epoch = 7;
        let registered_at = (epoch - 1) * length + 5;
        let (sealed, unsealed, unseated) = (vec![1u8; 35], vec![2u8; 35], vec![3u8; 35]);
        for (filter, seal) in [(&sealed, true), (&unsealed, false)] {
            let mut seat = storage_seat::Seat::new(member, filter.clone());
            seat.register(epoch, &[vec![0]], registered_at);
            assert!(!seal || seat.seal(epoch, registered_at + 2));
            storage_seat::write(&state, registered_at + 2, &seat).unwrap();
        }
        let bits = |_: &[u8]| -> Option<Vec<bool>> { None };
        let context = SealContext {
            changes: &[],
            bits: &bits,
            local: None,
        };
        // A part sealing `epoch` or settling it.
        let refusal = |frame: u64, filter: &[u8], seals: bool| {
            let proof = StorageEpochProof {
                member,
                seats: vec![SeatProof {
                    shard_filter: filter.to_vec(),
                    epoch: if seals { epoch - 2 } else { epoch },
                    seals,
                    settles: !seals,
                    ..Default::default()
                }],
                proof: Vec::new(),
            };
            let checked = check(
                frame,
                &proof,
                &state,
                |_| Ok(Vec::new()),
                |frame| Ok(frame as i64 * 1_000),
                &context,
            );
            match checked {
                Ok(_) => panic!("a part was accepted at frame {frame}"),
                Err(error) => error.to_string(),
            }
        };
        let (from, until) = storage_seat::settlement_window(epoch);
        let cases = [
            (
                refusal(from - 1, &sealed, false),
                "settles in frames",
                RefusalKind::Early,
            ),
            (
                refusal(registered_at + 1, &unsealed, true),
                "is not yet before",
                RefusalKind::Early,
            ),
            (
                refusal(until, &sealed, false),
                "frames past the deadline",
                RefusalKind::Late,
            ),
            (
                refusal(registered_at + 3, &sealed, true),
                "is sealed",
                RefusalKind::Duplicate,
            ),
            (
                refusal(registered_at + 3, &unseated, true),
                "no storage seat",
                RefusalKind::Other,
            ),
        ];
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        for (refused, premise, kind) in cases {
            assert!(refused.contains(premise), "premise: {refused}");
            assert_eq!(refusal_kind(&refused), kind, "refusal kind: {refused}");
        }
    }

    /// A proof's seat parts count as owed only as its member's seats show
    /// them: a seal of a recorded, unsealed registration in a hash-proof
    /// epoch, a settlement of a sealed, open epoch with a frame committed.
    /// A seat or epoch the member does not hold, a part already done, or
    /// another member's seat makes the message's claims unowed, as does any
    /// part of a bundle.
    #[test]
    fn seat_claims_owed_reads_the_members_seats() {
        use crate::global_intrinsic::storage_seat;
        use crate::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let state = crate::hypergraph_state::HypergraphState::new(std::sync::Arc::new(
            quil_hypergraph::HypergraphCrdt::new(
                std::sync::Arc::new(crate::hypergraph_state::InMemoryHypergraphStore::new()),
                std::sync::Arc::new(quil_types::crypto::NoopInclusionProver),
            ),
        ));
        // Hash storage proofs from epoch 1, as seals require.
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(1));
        let length = quil_types::consensus::epoch_length_frames();
        let member = [0x47u8; 32];
        let epoch = 7;
        let registered_at = (epoch - 1) * length + 5;
        let (sealed, unsealed, unseated) = (vec![1u8; 35], vec![2u8; 35], vec![3u8; 35]);
        let uncommitted = vec![4u8; 35];
        let mut seat = storage_seat::Seat::new(member, uncommitted.clone());
        seat.register(epoch, &[vec![0]], registered_at);
        assert!(seat.seal(epoch, registered_at + 2));
        storage_seat::write(&state, registered_at + 2, &seat).unwrap();
        for (filter, seal) in [(&sealed, true), (&unsealed, false)] {
            let mut seat = storage_seat::Seat::new(member, filter.clone());
            seat.register(epoch, &[vec![0]], registered_at);
            assert!(!seal || seat.seal(epoch, registered_at + 2));
            // A sealed epoch with no frame committed has nothing to settle.
            let at = registered_at + 3;
            assert!(!seal || seat.commit(epoch, at, at, at + 1, &[0], &[0; 32]));
            storage_seat::write(&state, registered_at + 2, &seat).unwrap();
        }
        // A part settling `epoch` on `filter`, or sealing it.
        let part = |filter: &[u8], epoch: u64, seals: bool| SeatProof {
            shard_filter: filter.to_vec(),
            epoch: if seals { epoch - 2 } else { epoch },
            seals,
            settles: !seals,
            ..Default::default()
        };
        let message = |proofs: Vec<StorageEpochProof>| {
            CanonicalMessageBundle {
                requests: proofs
                    .iter()
                    .map(|proof| {
                        Some(CanonicalMessageRequest {
                            inner_type_prefix: TYPE_STORAGE_EPOCH_PROOF,
                            inner_bytes: proof.to_canonical_bytes(),
                        })
                    })
                    .collect(),
                timestamp: 0,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let of = |member: [u8; 32], seats: Vec<SeatProof>| StorageEpochProof {
            member,
            seats,
            proof: Vec::new(),
        };
        let owed = |proofs: Vec<StorageEpochProof>| {
            seat_claims_owed(&state, &message(proofs), 0, &OwedParts::default())
        };
        let settles = part(&sealed, epoch, false);
        let seals = part(&unsealed, epoch, true);
        assert!(
            owed(vec![of(member, vec![settles.clone()])]),
            "an open settlement"
        );
        assert!(
            owed(vec![of(member, vec![seals.clone()])]),
            "an unsealed seal"
        );
        assert!(
            owed(vec![
                of(member, vec![settles.clone(), seals.clone()]),
                of(member, vec![seals.clone()]),
            ]),
            "owed parts in two proofs"
        );
        let unowed = [
            (
                "an epoch the seat holds no slot of",
                of(member, vec![part(&sealed, epoch + 1, false)]),
            ),
            (
                "a seal already sealed",
                of(member, vec![part(&sealed, epoch, true)]),
            ),
            (
                "a settlement of an unsealed epoch",
                of(member, vec![part(&unsealed, epoch, false)]),
            ),
            (
                "a settlement of an epoch no frame committed to",
                of(member, vec![part(&uncommitted, epoch, false)]),
            ),
            ("no seat", of(member, vec![part(&unseated, epoch, false)])),
            (
                "another member's seat",
                of([0x48; 32], vec![settles.clone()]),
            ),
            ("no seats", of(member, Vec::new())),
            (
                "a part neither sealing nor settling",
                of(
                    member,
                    vec![SeatProof {
                        seals: false,
                        ..seals.clone()
                    }],
                ),
            ),
            (
                "one unowed part",
                of(member, vec![settles.clone(), part(&unseated, epoch, true)]),
            ),
        ];
        for (what, proof) in unowed {
            assert!(!owed(vec![proof.clone()]), "SEAT-CLAIMS-OWED: {what}");
            assert!(
                !owed(vec![of(member, vec![settles.clone()]), proof]),
                "SEAT-CLAIMS-OWED: {what}, bundled with an owed proof"
            );
        }
        assert!(
            !seat_claims_owed(&state, b"not a bundle", 0, &OwedParts::default()),
            "an unreadable message"
        );
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch + 1));
        let before_hash_proofs = owed(vec![of(member, vec![seals.clone()])]);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        assert!(
            !before_hash_proofs,
            "SEAT-CLAIMS-OWED: a seal of an epoch before hash storage proofs"
        );
    }

    /// Parts naming a seat already read, in another proof of the message,
    /// read it no more: a sender's message of the most parts it may send,
    /// its proofs all naming one seat, costs one read.
    #[test]
    fn seat_claims_owed_reads_each_seat_once() {
        use crate::global_intrinsic::storage_seat;
        use crate::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let state = crate::hypergraph_state::HypergraphState::new(std::sync::Arc::new(
            quil_hypergraph::HypergraphCrdt::new(
                std::sync::Arc::new(crate::hypergraph_state::InMemoryHypergraphStore::new()),
                std::sync::Arc::new(quil_types::crypto::NoopInclusionProver),
            ),
        ));
        // Hash storage proofs from epoch 1, as seals require.
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(1));
        let length = quil_types::consensus::epoch_length_frames();
        let member = [0x47u8; 32];
        let epoch = 7;
        let registered_at = (epoch - 1) * length + 5;
        let (sealed, unsealed) = (vec![1u8; 35], vec![2u8; 35]);
        for (filter, seal) in [(&sealed, true), (&unsealed, false)] {
            let mut seat = storage_seat::Seat::new(member, filter.clone());
            seat.register(epoch, &[vec![0]], registered_at);
            assert!(!seal || seat.seal(epoch, registered_at + 2));
            // A sealed epoch with no frame committed has nothing to settle.
            let at = registered_at + 3;
            assert!(!seal || seat.commit(epoch, at, at, at + 1, &[0], &[0; 32]));
            storage_seat::write(&state, registered_at + 2, &seat).unwrap();
        }
        let settles = SeatProof {
            shard_filter: sealed.clone(),
            epoch,
            settles: true,
            ..Default::default()
        };
        let seals = SeatProof {
            shard_filter: unsealed.clone(),
            epoch: epoch - 2,
            seals: true,
            ..Default::default()
        };
        let message = CanonicalMessageBundle {
            requests: (0..4u8)
                .map(|i| {
                    let proof = StorageEpochProof {
                        member,
                        seats: vec![settles.clone(), seals.clone()],
                        proof: vec![i],
                    };
                    Some(CanonicalMessageRequest {
                        inner_type_prefix: TYPE_STORAGE_EPOCH_PROOF,
                        inner_bytes: proof.to_canonical_bytes(),
                    })
                })
                .collect(),
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap();
        let mut reads = 0;
        let owed = claims_owed(&message, 0, &OwedParts::default(), |member, filter| {
            reads += 1;
            storage_seat::read(&state, member, filter).ok().flatten()
        });
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        assert!(owed, "premise: every part is owed");
        assert_eq!(
            reads, 2,
            "SEAT-READ-ONCE: four proofs naming two seats read {reads} times"
        );
    }

    /// One member's proofs of 256 owed seats, differing only in their proof
    /// bytes, which nothing has checked, read each seat once while one GLOBAL
    /// frame stands, a last unowed seat or not, and again once another
    /// finalized.
    #[test]
    fn proofs_differing_only_in_their_bytes_read_each_seat_once_a_frame() {
        use crate::global_intrinsic::storage_seat;
        use crate::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        const PROOFS: u32 = 20;
        let store = quil_store::RocksDb::open_in_memory().unwrap();
        let crdt = std::sync::Arc::new(quil_hypergraph::HypergraphCrdt::new(
            std::sync::Arc::new(quil_store::RocksHypergraphStore::new(store.inner())),
            std::sync::Arc::new(quil_types::crypto::NoopInclusionProver),
        ));
        let state = crate::hypergraph_state::HypergraphState::new(crdt.clone());
        let member = [0x48u8; 32];
        let epoch = 7;
        let registered_at = (epoch - 1) * quil_types::consensus::epoch_length_frames() + 5;
        let filter = |i: u32| {
            let mut filter = vec![1u8; 35];
            filter[33..].copy_from_slice(&(i as u16).to_be_bytes());
            filter
        };
        for i in 0..MAX_SEATS {
            let mut seat = storage_seat::Seat::new(member, filter(i));
            seat.register(epoch, &[vec![0]], registered_at);
            assert!(seat.seal(epoch, registered_at + 2));
            let at = registered_at + 3;
            assert!(seat.commit(epoch, at, at, at + 1, &[0], &[0; 32]));
            storage_seat::write(&state, registered_at + 2, &seat).unwrap();
        }
        state.commit().unwrap();
        crdt.commit(registered_at + 2).unwrap();
        // The proof of the member's seats, the last one it has not when not
        // `all`, with `n` in its proof bytes.
        let message = |n: u32, all: bool| {
            let seats = (0..MAX_SEATS).map(|i| SeatProof {
                shard_filter: filter(if all || i + 1 < MAX_SEATS {
                    i
                } else {
                    MAX_SEATS
                }),
                epoch,
                settles: true,
                ..Default::default()
            });
            let proof = StorageEpochProof {
                member,
                seats: seats.collect(),
                proof: n.to_be_bytes().to_vec(),
            };
            CanonicalMessageBundle {
                requests: vec![Some(CanonicalMessageRequest {
                    inner_type_prefix: TYPE_STORAGE_EPOCH_PROOF,
                    inner_bytes: proof.to_canonical_bytes(),
                })],
                timestamp: 0,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let known = OwedParts::default();
        // Seat reads and time of `PROOFS` proofs at `frame`.
        let sent = |frame: u64, all: bool| {
            let mut reads = 0u32;
            let messages: Vec<_> = (0..PROOFS).map(|n| message(n, all)).collect();
            let started = std::time::Instant::now();
            for message in &messages {
                let owed = claims_owed(message, frame, &known, |member, filter| {
                    reads += 1;
                    storage_seat::read(&state, member, filter).ok().flatten()
                });
                assert_eq!(owed, all, "premise: owed only without the unowed seat");
            }
            (reads, started.elapsed())
        };
        let unremembered = sent(0, true);
        let unowed = sent(1, false);
        let owed = sent(1, true);
        let next = sent(2, true);
        eprintln!(
            "REACH seat-reads proofs={PROOFS} seats={MAX_SEATS} message_bytes={} \
             each_read={unremembered:?} unowed={unowed:?} owed={owed:?} next_frame={next:?}",
            message(0, true).len()
        );
        assert_eq!(unremembered.0, MAX_SEATS * PROOFS, "premise");
        // Every owed seat once, and the missing one by each proof.
        assert_eq!(
            unowed.0,
            MAX_SEATS - 1 + PROOFS,
            "SEAT-READS-REPEATED: proofs ending at an unowed seat"
        );
        assert_eq!(
            owed.0, 1,
            "SEAT-READS-REPEATED: only the seat not read yet at this frame"
        );
        assert_eq!(
            next.0, MAX_SEATS,
            "SEAT-READS-REPEATED: the next frame reads each seat once"
        );
    }
}
