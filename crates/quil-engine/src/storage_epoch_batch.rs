//! One storage epoch proof per member (decided 2026-10-22).
//!
//! A node's workers each hold their own shards' replicas, so each prepares its
//! seat's part of the epoch proof where the replicas are
//! (`storage_epoch_proof::prepare`: the plain seals and the openings) and
//! hands the [`PreparedSeat`] to its node: a thread worker in process, a
//! standalone worker through its master's `SubmitWorkerProverMessage`.
//! Preparing a seal relabels its leaves (about an hour per GiB), so parts
//! reach the node far apart; a worker therefore announces its part when the
//! seat comes due, and withdraws it if preparing fails. The node proves a
//! member's collection once every announced part is in (at least
//! [`collect_secs`] after it began, so the others' announcements land: one
//! renewal registers all the member's seats, so they come due together), or
//! after [`max_wait_secs`] with what it has, in one STARK per chunk of at most
//! [`chunk_leaves`] sealed leaves (proving holds about 0.4 GB per sealed
//! leaf). GLOBAL then carries one proof per member per epoch, of about one
//! seat's size, instead of one per seat.
//!
//! GLOBAL refuses a proof whole when any seat in it fails, so a seat whose
//! earlier proof GLOBAL did not apply is proved alone, at once (`solo`): one
//! refused seat cannot hold the others back. A seal whose last proof every
//! archive refused for room goes with the member's other seals sent again
//! then ([`note_archive_answer`]): GLOBAL never saw it; once such a proof
//! of several may have reached GLOBAL, its seals go alone for the rest of
//! their epoch ([`proved_alone`]). A worker retries
//! on a timer, not on a refusal, so a retried part is dropped while a part
//! it overlaps is still waiting in a collection, or within
//! [`RECENTLY_PROVED`] of one's proof: that proof covers it, or may still
//! be on its way to GLOBAL. The worker
//! sends the part it prepared before ([`prepare_reusing`]): a retry repeats
//! no relabeling.
//!
//! GLOBAL withholds a member's storage share (before epoch 1342: kicks it)
//! for roots it committed and never proved by the settlement window's end,
//! so a settlement waits for no seal and no collection longer than its first
//! attempt, and for the next registration's seal at most a retry interval
//! into its window ([`settlement_due`]). A worker prepares a seat's
//! settlement and its seal in jobs of their own on every attempt
//! ([`part_jobs`]): a seal relabelling, or failing after it, never holds the
//! settlement's job. The node joins the halves it collected together into
//! one part ([`join_halves`]). A retry sends the settlement alone, and near
//! the window's end ([`settle_closing_frames`]), or past that wait, the
//! first attempt does too. A settlement sent alone goes again every
//! [`SETTLEMENT_RESEND_FRAMES`] GLOBAL frames until its slot shows it
//! settled: an archive short of room may drop one before a frame carries it.
//! One an archive took is held until this node's view of GLOBAL could show
//! it recorded, a retry interval at most ([`settlement_held`]).
//! The node proves a settlement sent alone within [`SETTLEMENT_GATHER`],
//! beside any collection waiting for its seat, in one proof with the
//! member's other settlements of its epoch sent alone then (in proofs of
//! half as many seats after each [`BATCHED_SETTLEMENT_SENDS`] sends not
//! refused for room, and never in a message over
//! [`SETTLEMENT_MESSAGE_BYTES`]),
//! and sends the same settlements again as the proof it made of them before
//! ([`reuse_settlement_proof`]), so archives hold one copy. A proof
//! carrying seals carries no settlement that already went out
//! ([`claim_settlements`]): GLOBAL refuses a proof whole when one of its
//! seats settles an epoch already settled. Queued or sent again, a proof
//! leaves out each settlement whose window closed, that committed GLOBAL
//! state shows settled, or that went out in a proof of its own
//! ([`batch_to_send`]).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use quil_execution::global_intrinsic::storage_epoch_proof::{
    self as epoch_proof, EpochClaim, HeldLeaf, SealedLeaf, SeatClaim, SeatProof, SeatWitness,
    StorageEpochProof,
};
use quil_types::error::{QuilError, Result};
use tracing::{info, warn};

/// A seat's part of an epoch proof, or its announcement or withdrawal, sent
/// from a worker to its node; never a GLOBAL request.
pub const TYPE_SEAT_WITNESS: u32 = 0x0325;

const PART: u8 = 0;
const PERSISTENT_PART: u8 = 3;
const ANNOUNCE: u8 = 1;
const WITHDRAW: u8 = 2;

const MAX_LEAF_ID: usize = 128;
const MAX_BEACON: usize = 64;
const MAX_SEAL_BYTES: usize = 64 << 20;
const MAX_PATH: usize = 64;

/// Where a finished proof goes: the node's GLOBAL submission path.
pub type Publish = Arc<dyn Fn(Vec<u8>) + Send + Sync>;

/// Seconds a node collects a member's seats before proving them.
pub fn collect_secs() -> u64 {
    std::env::var("QUIL_EPOCH_PROOF_COLLECT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20)
}

/// Seconds a node waits for a member's announced parts before proving what it
/// has.
pub fn max_wait_secs() -> u64 {
    std::env::var("QUIL_EPOCH_PROOF_MAX_WAIT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1800)
}

/// GLOBAL frames before a settlement window's end from which a seat's
/// settlement waits for nothing: not for a seal that may still come, nor in
/// the seat's lane. A sixth of an epoch (120 frames, about 20 minutes, on
/// mainnet): room for two attempts
/// [`crate::storage_snapshot::seal_retry_frames`] apart.
pub fn settle_closing_frames() -> u64 {
    std::env::var("QUIL_SETTLE_CLOSING_FRAMES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| quil_types::consensus::epoch_length_frames() / 6)
}

/// Sealed leaves one proof holds at most.
pub fn chunk_leaves() -> usize {
    std::env::var("QUIL_EPOCH_PROOF_LEAVES")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(24)
}

fn memory_leaf_limit(configured: usize, all_native: bool, constrained: bool) -> usize {
    // Legacy AIR work scales with sealed leaves. Persistent native seals do
    // not allocate that AIR, so keep their efficient message-sized batches.
    if constrained && !all_native {
        configured.min(2)
    } else {
        configured
    }
}

/// What a proof's STARK takes of its message, at most (about 0.75–1 MB).
const STARK_ALLOWANCE: usize = 5 << 18;

/// Proving memory ([`proving_bytes`]) one proof of a member's settlements
/// takes at most on persistent storage's schedule: settlements go in one
/// proof up to it, and one larger than it goes alone.
const SETTLEMENT_PROOF_BYTES: u64 = 2 << 30;

/// Sends of a settlement in proofs of one size beside others, after which
/// its proofs hold half as many seats ([`settlement_proofs_to_make`]):
/// GLOBAL refuses a proof whole when one of its seats fails and tells the
/// node nothing, and a slot still owed looks the same whether a proof that
/// may have reached GLOBAL was refused or not yet carried.
/// So a seat that keeps its proofs from landing holds each half of its
/// peers back this many resends ([`SETTLEMENT_RESEND_FRAMES`] each, about
/// ten minutes on mainnet), and while GLOBAL is merely behind, each step
/// only doubles the member's proofs. A send every archive refused for room
/// does not count ([`note_archive_answer`]): GLOBAL never saw it, and
/// counted, a member whose proofs met full archives sent its seats alone
/// and took several times the room (mainnet, 2026-11-13: members sending
/// 1.7 seats a proof lost seats, those sending 4.7 did not). Every other
/// send counts once, sent again by the transport or not: one that timed
/// out may have landed. A proof that fails to prove sends its seats alone
/// at once ([`stop_batching`]).
const BATCHED_SETTLEMENT_SENDS: u32 = 6;

/// Bytes of a message carrying settlements proved together, at most: the
/// 1 MiB archives assume of a storage epoch proof. A larger one is not
/// sent: its seats are proved again as halves. One seat's proof is sent
/// whatever its size, as before.
const SETTLEMENT_MESSAGE_BYTES: usize = 1 << 20;

/// [`SETTLEMENT_MESSAGE_BYTES`], or a test's own bound.
fn settlement_message_bytes() -> usize {
    #[cfg(test)]
    {
        let bytes = tests::MESSAGE_BYTES.load(std::sync::atomic::Ordering::Relaxed);
        if bytes > 0 {
            return bytes;
        }
    }
    SETTLEMENT_MESSAGE_BYTES
}

/// How long the node gathers a member's settlements sent alone before
/// proving them together: its workers send them at the same GLOBAL frame
/// ([`settlement_due`]).
const SETTLEMENT_GATHER: Duration = Duration::from_secs(3);

/// Bytes of a proof's message its seats' parts (frames and bindings) may
/// take: a GLOBAL proposal carries epoch proofs only up to
/// `STORAGE_SEAL_BYTES_PER_FRAME`, and never a larger one.
fn chunk_bytes() -> usize {
    quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME - STARK_ALLOWANCE
}

/// Which part of an epoch proof a seat sends: its shard, and whether it seals
/// and settles.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SeatKey {
    pub filter: Vec<u8>,
    pub seals: bool,
    pub settles: bool,
}

impl SeatKey {
    /// Whether the two parts cover the same shard's seal or settlement: one
    /// proved or pending covers a retry of the other.
    pub fn overlaps(&self, other: &SeatKey) -> bool {
        self.filter == other.filter
            && ((self.seals && other.seals) || (self.settles && other.settles))
    }
}

/// What a worker sends its node about a seat's part.
#[derive(Debug, Clone)]
pub enum SeatMessage {
    /// The part, prepared.
    Part(PreparedSeat),
    /// The part is being prepared: the member's proof waits for it.
    Announce([u8; 32], SeatKey),
    /// Preparing it failed: the member's proof does not wait for it.
    Withdraw([u8; 32], SeatKey),
}

impl SeatMessage {
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Part(seat) => seat.to_bytes(),
            Self::Announce(member, key) | Self::Withdraw(member, key) => {
                let mut out = Vec::new();
                out.extend_from_slice(&TYPE_SEAT_WITNESS.to_be_bytes());
                out.extend_from_slice(member);
                out.push(if matches!(self, Self::Announce(..)) {
                    ANNOUNCE
                } else {
                    WITHDRAW
                });
                put_lp(&mut out, &key.filter);
                out.push(key.seals as u8 | (key.settles as u8) << 1);
                out
            }
        }
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let invalid =
            |what: &str| QuilError::InvalidArgument(format!("storage seat message: {what}"));
        let kind = *data.get(36).ok_or_else(|| invalid("truncated"))?;
        if kind == PART || kind == PERSISTENT_PART {
            return PreparedSeat::from_bytes(data).map(Self::Part);
        }
        let mut c = Cursor { data, at: 0 };
        if c.u32()? != TYPE_SEAT_WITNESS {
            return Err(invalid("not a storage seat message"));
        }
        let member: [u8; 32] = c.take(32)?.try_into().expect("32 bytes");
        c.take(1)?;
        let filter = c.lp(MAX_LEAF_ID)?.to_vec();
        let parts = c.take(1)?[0];
        if parts == 0 || parts > 3 || c.at != data.len() {
            return Err(invalid("bad parts"));
        }
        let key = SeatKey {
            filter,
            seals: parts & 1 != 0,
            settles: parts & 2 != 0,
        };
        match kind {
            ANNOUNCE => Ok(Self::Announce(member, key)),
            WITHDRAW => Ok(Self::Withdraw(member, key)),
            _ => Err(invalid("unknown kind")),
        }
    }
}

/// One seat's part of a member's epoch proof, ready to be proved with others.
#[derive(Debug, Clone)]
pub struct PreparedSeat {
    pub member: [u8; 32],
    /// What the message says of the seat.
    pub part: SeatProof,
    pub claim: SeatClaim,
    pub witness: SeatWitness,
    /// Prove it alone: an earlier proof with it was not applied.
    pub solo: bool,
}

impl PreparedSeat {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&TYPE_SEAT_WITNESS.to_be_bytes());
        out.extend_from_slice(&self.member);
        let persistent = self
            .claim
            .seals
            .iter()
            .any(|leaf| leaf.persistent.is_some());
        out.push(if persistent { PERSISTENT_PART } else { PART });
        out.push(self.solo as u8);
        let part = StorageEpochProof {
            member: self.member,
            seats: vec![self.part.clone()],
            proof: Vec::new(),
        };
        put_lp(&mut out, &part.to_canonical_bytes());
        out.extend_from_slice(&(self.claim.seals.len() as u32).to_be_bytes());
        for leaf in &self.claim.seals {
            put_lp(&mut out, &leaf.leaf_id);
            out.extend_from_slice(&leaf.n.to_be_bytes());
            let root = leaf
                .persistent
                .map(|root| root.to_bytes())
                .unwrap_or_else(|| {
                    quil_crypto::storage_proof::registration_root(
                        &leaf.registered.comm_d,
                        &leaf.registered.comm_c,
                        &leaf.registered.comm_r,
                    )
                });
            if persistent {
                put_lp(&mut out, &root);
            } else {
                out.extend_from_slice(&root);
            }
            put_lp(&mut out, &leaf.beacon);
        }
        out.extend_from_slice(&(self.claim.held.len() as u32).to_be_bytes());
        for leaf in &self.claim.held {
            put_lp(&mut out, &leaf.leaf_id);
            out.extend_from_slice(&leaf.n.to_be_bytes());
            out.extend_from_slice(&leaf.comm_r);
        }
        for seal in &self.witness.seals {
            put_lp(&mut out, &seal.to_bytes());
        }
        if persistent {
            for i in 0..self.claim.seals.len() {
                put_lp(
                    &mut out,
                    self.witness.certificates.get(i).map_or(&[], Vec::as_slice),
                );
            }
        }
        out.extend_from_slice(&(self.witness.opened.len() as u32).to_be_bytes());
        for opened in &self.witness.opened {
            out.extend_from_slice(&opened.value);
            out.extend_from_slice(&(opened.path.len() as u16).to_be_bytes());
            for node in &opened.path {
                out.extend_from_slice(node);
            }
        }
        out
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let invalid =
            |what: &str| QuilError::InvalidArgument(format!("prepared storage seat: {what}"));
        let mut c = Cursor { data, at: 0 };
        if c.u32()? != TYPE_SEAT_WITNESS {
            return Err(invalid("not a prepared seat"));
        }
        let member: [u8; 32] = c.take(32)?.try_into().expect("32 bytes");
        let kind = c.take(1)?[0];
        if kind != PART && kind != PERSISTENT_PART {
            return Err(invalid("not a part"));
        }
        let persistent = kind == PERSISTENT_PART;
        let solo = match c.take(1)?[0] {
            0 => false,
            1 => true,
            _ => return Err(invalid("bad solo flag")),
        };
        let part = StorageEpochProof::from_canonical_bytes(c.lp(usize::MAX)?)?;
        let [part]: [SeatProof; 1] = part.seats.try_into().map_err(|_| invalid("not one seat"))?;
        let mut claim = SeatClaim {
            seal_epoch: part.seal_epoch(),
            settle_epoch: part.epoch,
            frames: part.frames.clone(),
            ..Default::default()
        };
        let seals = c.u32()? as usize;
        if seals != part.bindings.len() {
            return Err(invalid("a sealed leaf for each binding"));
        }
        for _ in 0..seals {
            let leaf_id = c.lp(MAX_LEAF_ID)?.to_vec();
            let n = c.u64()?;
            let root = if persistent {
                c.lp(quil_crypto::persistent_storage::ROOT_BYTES)?
            } else {
                c.take(quil_crypto::storage_proof::REGISTRATION_ROOT_BYTES)?
            };
            let sector = quil_crypto::persistent_storage::Registration::parse(root);
            if sector.is_some() != quil_types::consensus::persistent_storage_at(part.seal_epoch()) {
                return Err(invalid("persistent storage is not active"));
            }
            let registered = quil_crypto::storage_proof::parse_registration_root(root)
                .ok_or_else(|| invalid("bad registration"))?;
            let beacon = c.lp(MAX_BEACON)?.to_vec();
            claim.seals.push(SealedLeaf {
                persistent: sector,
                leaf_id,
                n,
                registered,
                beacon,
            });
        }
        let held = c.u32()? as usize;
        if (held == 0) == part.settles {
            return Err(invalid("held leaves exactly when settling"));
        }
        for _ in 0..held.min(1 << 12) {
            let leaf_id = c.lp(MAX_LEAF_ID)?.to_vec();
            let n = c.u64()?;
            let comm_r: [u8; 32] = c.take(32)?.try_into().expect("32 bytes");
            claim.held.push(HeldLeaf { leaf_id, n, comm_r });
        }
        if claim.held.len() != held {
            return Err(invalid("too many held leaves"));
        }
        let params = quil_crypto::sdr::SdrParams::default();
        let mut witness = SeatWitness {
            certificates: Vec::new(),
            seals: Vec::with_capacity(seals),
            opened: Vec::new(),
        };
        for leaf in &claim.seals {
            let bytes = c.lp(MAX_SEAL_BYTES)?;
            witness.seals.push(
                quil_crypto::storage_proof::SealProof::from_bytes(
                    bytes,
                    leaf.n,
                    if leaf.persistent.is_some() {
                        1
                    } else {
                        params.layers
                    },
                    quil_types::consensus::STORAGE_SEAL_CHALLENGES,
                )
                .ok_or_else(|| invalid("bad plain seal"))?,
            );
        }
        if persistent {
            for _ in &claim.seals {
                witness
                    .certificates
                    .push(c.lp(epoch_proof::MAX_PROOF_LEN as usize)?.to_vec());
            }
        }
        let opened = c.u32()? as usize;
        let expected =
            part.frames.len() * held * quil_types::consensus::STORAGE_QUERIES_PER_LEAF as usize;
        if opened != expected {
            return Err(invalid("an opening per frame, held leaf and query"));
        }
        for _ in 0..opened {
            let value: [u8; 32] = c.take(32)?.try_into().expect("32 bytes");
            let depth = u16::from_be_bytes(c.take(2)?.try_into().expect("2 bytes")) as usize;
            if depth > MAX_PATH {
                return Err(invalid("path too long"));
            }
            let path = (0..depth)
                .map(|_| c.take(32).map(|node| node.try_into().expect("32 bytes")))
                .collect::<Result<_>>()?;
            witness.opened.push(epoch_proof::Opened { value, path });
        }
        if c.at != data.len() {
            return Err(invalid("trailing bytes"));
        }
        Ok(Self {
            member,
            part,
            claim,
            witness,
            solo,
        })
    }

    pub fn key(&self) -> SeatKey {
        SeatKey {
            filter: self.part.shard_filter.clone(),
            seals: self.part.seals,
            settles: self.part.settles,
        }
    }

    /// Sealed leaves, at least one: its weight in a chunk.
    fn weight(&self) -> usize {
        self.claim.seals.len().max(1)
    }

    /// What its part adds to a proof's message.
    fn part_bytes(&self) -> usize {
        16 + self.part.shard_filter.len()
            + 72 * self.part.frames.len()
            + self
                .claim
                .seals
                .iter()
                .zip(&self.witness.seals)
                .filter(|(leaf, _)| leaf.persistent.is_some())
                .map(|(leaf, proof)| {
                    8 + quil_crypto::persistent_storage::encode_proof(proof, leaf.n)
                        .map_or_else(|_| proof.to_bytes().len(), |p| p.len())
                })
                .sum::<usize>()
            + self
                .witness
                .certificates
                .iter()
                .map(|proof| 4 + proof.len())
                .sum::<usize>()
            + self
                .part
                .bindings
                .iter()
                .map(|binding| 4 + binding.to_bytes().len())
                .sum::<usize>()
    }

    /// Its seal and its settlement, each a part of its own: the two are
    /// prepared independently, so a part is its halves side by side
    /// ([`PreparedSeat::join`]).
    pub fn halves(self) -> (Option<PreparedSeat>, Option<PreparedSeat>) {
        let Self {
            member,
            part,
            claim,
            witness,
            solo,
        } = self;
        let SeatProof {
            shard_filter,
            epoch,
            seals,
            settles,
            frames,
            bindings,
        } = part;
        let SeatClaim {
            seal_epoch,
            seals: sealed,
            settle_epoch,
            held,
            frames: committed,
        } = claim;
        let SeatWitness {
            certificates,
            seals: seal_proofs,
            opened,
        } = witness;
        let seal = seals.then(|| PreparedSeat {
            member,
            part: SeatProof {
                shard_filter: shard_filter.clone(),
                epoch,
                seals: true,
                settles: false,
                frames: Vec::new(),
                bindings,
            },
            claim: SeatClaim {
                seal_epoch,
                seals: sealed,
                settle_epoch,
                ..Default::default()
            },
            witness: SeatWitness {
                certificates,
                seals: seal_proofs,
                opened: Vec::new(),
            },
            solo,
        });
        let settle = settles.then(|| PreparedSeat {
            member,
            part: SeatProof {
                shard_filter,
                epoch,
                seals: false,
                settles: true,
                frames,
                bindings: Vec::new(),
            },
            claim: SeatClaim {
                seal_epoch,
                settle_epoch,
                held,
                frames: committed,
                ..Default::default()
            },
            witness: SeatWitness {
                certificates: Vec::new(),
                seals: Vec::new(),
                opened,
            },
            solo,
        });
        (seal, settle)
    }

    /// One part of a seat's seal and its settlement ([`PreparedSeat::halves`]).
    pub fn join(seal: Option<PreparedSeat>, settle: Option<PreparedSeat>) -> Option<PreparedSeat> {
        match (seal, settle) {
            (Some(seal), Some(settle)) => Some(PreparedSeat {
                member: seal.member,
                part: SeatProof {
                    settles: true,
                    frames: settle.part.frames,
                    ..seal.part
                },
                claim: SeatClaim {
                    held: settle.claim.held,
                    frames: settle.claim.frames,
                    ..seal.claim
                },
                witness: SeatWitness {
                    certificates: seal.witness.certificates,
                    seals: seal.witness.seals,
                    opened: settle.witness.opened,
                },
                solo: seal.solo || settle.solo,
            }),
            (half, None) | (None, half) => half,
        }
    }
}

/// What half of a seat's part was prepared from ([`prepare_reusing`]): the
/// same inputs prepare the same half.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PartInputs {
    /// The registration sealed, and its beacon frame's output.
    Seal {
        registered_at: u64,
        leaves: Vec<Vec<u32>>,
        beacon_output: Vec<u8>,
    },
    /// The roots GLOBAL chained.
    Settle { frames: u64, accumulator: [u8; 32] },
}

#[derive(Default)]
struct PreparedHalves {
    seal: Option<(PartInputs, PreparedSeat)>,
    settle: Option<(PartInputs, PreparedSeat)>,
}

type PreparedParts = HashMap<([u8; 32], Vec<u8>, u64), PreparedHalves>;

fn prepared_parts() -> &'static Mutex<PreparedParts> {
    static PARTS: OnceLock<Mutex<PreparedParts>> = OnceLock::new();
    PARTS.get_or_init(Default::default)
}

/// `member`'s part for the seat on `filter` settling `epoch`, of the halves
/// `seal` and `settle` name by their inputs. A half this process prepared
/// before from the same inputs is reused, and `prepare(seals, settles)`
/// prepares only the others: a worker sends its part again when GLOBAL has
/// not recorded it in time (`claim_epoch_proof`), and preparing a seal
/// relabels each leaf at its challenges (about an hour per GiB). The
/// settlement is prepared first and kept at once, so that sending it alone
/// later prepares nothing, whether the seal is still relabelling or failed.
/// Returns the part, not solo, and whether a half was reused.
pub fn prepare_reusing(
    member: &[u8; 32],
    filter: &[u8],
    epoch: u64,
    seal: Option<PartInputs>,
    settle: Option<PartInputs>,
    mut prepare: impl FnMut(bool, bool) -> Result<PreparedSeat>,
) -> Result<(PreparedSeat, bool)> {
    let key = (*member, filter.to_vec(), epoch);
    let kept = |inputs: &Option<PartInputs>,
                half: fn(&PreparedHalves) -> &Option<(PartInputs, PreparedSeat)>| {
        let inputs = inputs.as_ref()?;
        let parts = prepared_parts().lock().ok()?;
        half(parts.get(&key)?)
            .as_ref()
            .filter(|(kept, _)| kept == inputs)
            .map(|(_, part)| part.clone())
    };
    let mut seal_half = kept(&seal, |halves| &halves.seal);
    let mut settle_half = kept(&settle, |halves| &halves.settle);
    let reused = seal_half.is_some() || settle_half.is_some();
    let (seals, settles) = (
        seal.is_some() && seal_half.is_none(),
        settle.is_some() && settle_half.is_none(),
    );
    for (seals, settles) in [(false, settles), (seals, false)] {
        if !seals && !settles {
            continue;
        }
        let (fresh_seal, fresh_settle) = prepare(seals, settles)?.halves();
        if let Ok(mut parts) = prepared_parts().lock() {
            parts.retain(|(_, _, e), _| *e >= epoch.saturating_sub(1));
            let halves = parts.entry(key.clone()).or_default();
            if let (true, Some(inputs), Some(half)) = (seals, seal.clone(), fresh_seal.as_ref()) {
                halves.seal = Some((inputs, half.clone()));
            }
            if let (true, Some(inputs), Some(half)) =
                (settles, settle.clone(), fresh_settle.as_ref())
            {
                halves.settle = Some((inputs, half.clone()));
            }
        }
        seal_half = seal_half.or(fresh_seal);
        settle_half = settle_half.or(fresh_settle);
    }
    let mut part = PreparedSeat::join(seal_half, settle_half)
        .ok_or_else(|| QuilError::InvalidArgument("a part neither seals nor settles".into()))?;
    part.solo = false;
    Ok((part, reused))
}

/// Drop the halves kept for `member`'s seat on `filter` settling `epoch`:
/// GLOBAL recorded everything it owed.
pub fn forget_prepared(member: &[u8; 32], filter: &[u8], epoch: u64) {
    if let Ok(mut parts) = prepared_parts().lock() {
        parts.remove(&(*member, filter.to_vec(), epoch));
    }
}

/// Whether the settlement half of `member`'s seat on `filter` settling
/// `epoch` is kept for its next send ([`prepare_reusing`]).
#[cfg(test)]
pub(crate) fn settlement_prepared(member: &[u8; 32], filter: &[u8], epoch: u64) -> bool {
    prepared_parts()
        .lock()
        .unwrap()
        .get(&(*member, filter.to_vec(), epoch))
        .is_some_and(|halves| halves.settle.is_some())
}

/// One job preparing half of a seat's part ([`part_jobs`]): the half it
/// prepares, and whether the node's collection waits for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartJob {
    pub seals: bool,
    pub settles: bool,
    /// Announced to the node on the first attempt, so the member's
    /// collection waits for it (at most [`max_wait_secs`]); a settlement sent
    /// alone is proved at once instead.
    pub announced: bool,
}

/// The jobs preparing a seat's part, settlement first: each half in a job of
/// its own, on every attempt. A seal relabels its leaves (about an hour per
/// GiB) and can fail only after that: a leaf labelled under another replica
/// key fails at its column commitment after a full relabelling (mainnet,
/// 2026-11-08). A settlement prepared in the seal's job waited for it, past
/// its window's end, and GLOBAL withheld the member's held storage share.
/// `settle_alone`: a retry, or near the window's end, sends the settlement
/// alone, proved at once.
pub fn part_jobs(seals: bool, settles: bool, settle_alone: bool) -> Vec<PartJob> {
    let settle = settles.then_some(PartJob {
        seals: false,
        settles: true,
        announced: !settle_alone,
    });
    let seal = seals.then_some(PartJob {
        seals: true,
        settles: false,
        announced: true,
    });
    settle.into_iter().chain(seal).collect()
}

/// GLOBAL frames between sends of a settlement sent alone while its slot
/// shows it owed ([`settlement_due`]). An archive keeps one it took until a
/// frame carries it or its window ends, unless the shares and caps that
/// bound what it holds drop it first
/// (`message_collector::MessageCollector::prune_after_finalization`). When
/// archives dropped each after ten finalized frames, one sent once a retry
/// interval (48 frames), every other send dropped by this node, was in
/// their mempools for about 50 of its window's last 400 frames, and its
/// seat expired (mainnet, 2026-11-08).
pub const SETTLEMENT_RESEND_FRAMES: u64 = 10;

/// A seat's settlement as its worker sees it at a GLOBAL frame
/// ([`settlement_due`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SettlementView {
    /// Its slot shows it owed: no epoch proof settled the epoch yet.
    pub owed: bool,
    /// The next registration's seal may still come and is not ready to
    /// prove: a registration whose beacon frame is not here yet, or one that
    /// may still land.
    pub seal_pending: bool,
    /// The GLOBAL frame this worker last sent it alone at
    /// ([`settlement_sent_alone_at`]).
    pub sent_alone_at: Option<u64>,
}

/// How a seat's settlement goes ([`settlement_due`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettleSend {
    /// Alone: the node proves it at once, not in the member's collection.
    pub alone: bool,
    /// Sent again now, apart from the seat's attempts
    /// (`crate::storage_snapshot::claim_epoch_proof`), without its seal.
    pub resend: bool,
}

/// Whether the settlement of `epoch` goes at GLOBAL frame `frame`, and how:
/// `None` outside its window, once its slot shows it settled, and while it
/// waits for the next registration's seal. It waits so the two share one
/// proof, from its window's opening for at most
/// [`crate::storage_snapshot::seal_retry_frames`], then goes alone: held for
/// a registration that landed 67 minutes into its window, a settlement first
/// went out among the window's capacity traffic, and its seat expired
/// (mainnet, 2026-11-08). Near the window's end ([`settle_closing_frames`])
/// it waits for nothing. Once sent alone, it goes again every
/// [`SETTLEMENT_RESEND_FRAMES`] while its slot shows it owed.
pub fn settlement_due(epoch: u64, frame: u64, view: SettlementView) -> Option<SettleSend> {
    let (from, until) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
    if !view.owed || !(from..until).contains(&frame) {
        return None;
    }
    let closing = frame >= until.saturating_sub(settle_closing_frames());
    let waited = frame >= from.saturating_add(crate::storage_snapshot::seal_retry_frames());
    if view.seal_pending && !closing && !waited && view.sent_alone_at.is_none() {
        return None;
    }
    Some(SettleSend {
        alone: closing || view.seal_pending || view.sent_alone_at.is_some(),
        resend: view
            .sent_alone_at
            .is_some_and(|at| frame >= at.saturating_add(SETTLEMENT_RESEND_FRAMES)),
    })
}

/// Whether a seat's settlement waits for this node's registry view
/// ([`settlement_view_wait`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewWait {
    /// It goes: the view reaches its window's start, the frame is past its
    /// window, or this process's registry is not pulled.
    Synced,
    /// The frame is before its window, where nothing is sent: a wait
    /// begun is left as it is. The frame a seat's check runs at can fall
    /// back where its engine is started again (the stored GLOBAL head,
    /// behind a GLOBAL frame received), so only the view or an unpulled
    /// registry ends a wait.
    Before,
    /// It waits for a pull whose view reaches its window's start.
    Held,
    /// Its window's closing frames came with the view still short: it goes
    /// with the frames the view lists.
    Overrun,
}

/// A settlement of `epoch` proves the frames its seat committed in it, as
/// this node's registry lists them. GLOBAL has recorded the last of them by
/// the settlement window's start (no frame anchored in the epoch executes
/// later), but a registry pulled from an archive every few minutes can show
/// the state of a frame before it and list too few: GLOBAL refuses such a
/// proof. At GLOBAL frame `frame`, the settlement waits for a view (`view`,
/// the GLOBAL frame whose state the registry reflects; `None` before its
/// first pull) at the window's start where this process's registry is
/// `pulled` ([`crate::global_view_refresh::ViewRefresh::registry_pulled`]),
/// until the window's closing frames ([`settle_closing_frames`]): then it
/// goes with what the view lists, so the wait never outlasts the window. A
/// frame before the window leaves a wait as it is ([`ViewWait::Before`]). A
/// cluster worker's own process is not `pulled`: its registry, synced from
/// its master, records no GLOBAL frame for its view.
pub fn settlement_view_wait(epoch: u64, frame: u64, pulled: bool, view: Option<u64>) -> ViewWait {
    let (from, until) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
    if !pulled || view.is_some_and(|view| view >= from) || frame >= until {
        return ViewWait::Synced;
    }
    if frame < from {
        return ViewWait::Before;
    }
    if frame >= until.saturating_sub(settle_closing_frames()) {
        ViewWait::Overrun
    } else {
        ViewWait::Held
    }
}

/// The settlements waiting for this node's registry view: the GLOBAL frame
/// each began waiting at, and whether its overrun was reported.
fn view_waits() -> &'static Mutex<HashMap<SettlementKey, (u64, bool)>> {
    static WAITS: OnceLock<Mutex<HashMap<SettlementKey, (u64, bool)>>> = OnceLock::new();
    WAITS.get_or_init(Default::default)
}

/// Whether `member`'s settlement of `epoch` on `filter` goes at GLOBAL frame
/// `frame` as far as this process's registry view `view` goes
/// ([`settlement_view_wait`]; `refresh`: this process's early pulls). `view`
/// is read before the slot: it is noted after the registry's refresh. While
/// it waits with the committed view short of the window's start, it asks for
/// an early pull whose view reaches it: the sync task starts one once GLOBAL
/// is past that frame, at least [`crate::global_view_refresh::MIN_GAP`] after
/// the last pull, while the epoch's storage budget lasts
/// ([`crate::global_view_refresh::STORAGE_PER_EPOCH`]); the periodic pull
/// reaches it otherwise. Once the committed view reaches it, a pull already
/// did, and the registry's refresh from that pull is what it waits for (run
/// after the pull, or by the next one where it failed). A frame before its
/// window, to which the check's frame can fall back, neither ends nor
/// restarts a wait ([`ViewWait::Before`]). A wait's start, with
/// what it waits for, and its end are logged once each, and a window nearing
/// its end with the view still short once as a warning.
pub fn settlement_view_ready(
    member: &[u8; 32],
    filter: &[u8],
    epoch: u64,
    frame: u64,
    view: Option<u64>,
    refresh: &crate::global_view_refresh::ViewRefresh,
) -> bool {
    let wait = settlement_view_wait(epoch, frame, refresh.registry_pulled(), view);
    let Ok(mut waits) = view_waits().lock() else {
        return wait != ViewWait::Held;
    };
    waits.retain(|(_, _, e), _| {
        quil_execution::global_intrinsic::storage_seat::settlement_window(*e).1 > frame
    });
    let key = (*member, filter.to_vec(), epoch);
    let (from, until) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
    if wait == ViewWait::Synced {
        if let Some((since, _)) = waits.remove(&key) {
            info!(epoch, filter = %hex::encode(filter), registry_view = ?view, window_start = from,
                global_frame = frame, waited_frames = frame.saturating_sub(since),
                "storage settlement goes: this node's registry view reached its window's start");
        }
        return true;
    }
    if wait == ViewWait::Before {
        return true;
    }
    let committed = refresh.committed_view();
    let pulled = committed.is_some_and(|committed| committed >= from);
    if !pulled {
        refresh.request(
            crate::global_view_refresh::Reason::StorageRecordAwaited,
            from,
            Instant::now(),
        );
    }
    let (since, warned) = waits.entry(key).or_insert_with(|| {
        let awaits = if pulled {
            "the last registry pull reached it and the registry's refresh from that pull is awaited"
        } else if refresh.enabled() {
            "an early registry pull is asked"
        } else {
            "the next periodic registry pull reaches it"
        };
        info!(epoch, filter = %hex::encode(filter), registry_view = ?view, committed_view = ?committed,
            window_start = from, global_frame = frame,
            "storage settlement waits for this node's registry view to reach its window's start, so it \
             lists every frame its seat committed; {awaits}");
        (frame, false)
    });
    if wait == ViewWait::Overrun && !*warned {
        *warned = true;
        warn!(epoch, filter = %hex::encode(filter), registry_view = ?view, window_start = from,
            global_frame = frame, window_end = until, waited_frames = frame.saturating_sub(*since),
            "storage settlement near its window's end while this node's registry view is still short of the \
             window's start: sending it with the frames the view lists, which GLOBAL refuses if the view misses \
             any. This node's registry pulls have not caught up; check its `prover tree sync` lines and its \
             connections to the archives");
    }
    wait == ViewWait::Overrun
}

/// What a worker asked and handed of a seat's settlement: the GLOBAL
/// frame of its first ask, those of the first and last parts it handed to
/// the node's proof batch ([`note_settlement_handed`]), how many, the last
/// ask alone, and whether a part failed on a missing replica
/// ([`note_settlement_missing_replica`]).
#[derive(Debug, Clone, Copy)]
struct SettlementSends {
    asked: u64,
    first: Option<u64>,
    last: Option<u64>,
    handed: u32,
    alone_at: Option<u64>,
    missing_replica: bool,
}

fn settlement_sends() -> &'static Mutex<HashMap<SettlementKey, SettlementSends>> {
    static SENDS: OnceLock<Mutex<HashMap<SettlementKey, SettlementSends>>> = OnceLock::new();
    SENDS.get_or_init(Default::default)
}

/// Note that this worker asked for `member`'s settlement of `epoch` on
/// `filter` at GLOBAL frame `frame`, `alone` or in the member's
/// collection; it counts as handed once its part is prepared and handed
/// to the node's proof batch ([`note_settlement_handed`]): a part that
/// waits, fails or gives up before is none.
pub fn note_settlement_asked(
    member: &[u8; 32],
    filter: &[u8],
    epoch: u64,
    frame: u64,
    alone: bool,
) {
    let Ok(mut sends) = settlement_sends().lock() else {
        return;
    };
    sends.retain(|(_, _, e), _| e.saturating_add(2) >= epoch);
    let sent = sends
        .entry((*member, filter.to_vec(), epoch))
        .or_insert(SettlementSends {
            asked: frame,
            first: None,
            last: None,
            handed: 0,
            alone_at: None,
            missing_replica: false,
        });
    if alone {
        sent.alone_at = Some(sent.alone_at.map_or(frame, |at| at.max(frame)));
    }
}

/// Count a part of `member`'s settlement of `epoch` on `filter` handed to
/// the node's proof batch at GLOBAL frame `frame`
/// ([`note_settlement_asked`]). Not a send to GLOBAL: the batch publishes
/// it, possibly in another process, and may still give it up waiting for
/// memory (`crate::storage_snapshot::settlement_memory`) or drop it while
/// the settlement is held ([`handed_settlement_held`]).
pub fn note_settlement_handed(member: &[u8; 32], filter: &[u8], epoch: u64, frame: u64) {
    let Ok(mut sends) = settlement_sends().lock() else {
        return;
    };
    let sent = sends
        .entry((*member, filter.to_vec(), epoch))
        .or_insert(SettlementSends {
            asked: frame,
            first: None,
            last: None,
            handed: 0,
            alone_at: None,
            missing_replica: false,
        });
    sent.first.get_or_insert(frame);
    sent.last = Some(sent.last.map_or(frame, |last| last.max(frame)));
    sent.handed = sent.handed.saturating_add(1);
}

/// Note that a part of `member`'s settlement of `epoch` on `filter` asked
/// for ([`note_settlement_asked`]) failed on a replica missing from this
/// worker's store, which `crate::storage_snapshot::note_settlement_outcome`
/// warned: its window's end names that cause ([`settlement_outcomes`]).
pub fn note_settlement_missing_replica(member: &[u8; 32], filter: &[u8], epoch: u64) {
    let Ok(mut sends) = settlement_sends().lock() else {
        return;
    };
    if let Some(sent) = sends.get_mut(&(*member, filter.to_vec(), epoch)) {
        sent.missing_replica = true;
    }
}

/// The GLOBAL frame this worker last sent `member`'s settlement of `epoch`
/// on `filter` alone at ([`note_settlement_asked`]).
pub fn settlement_sent_alone_at(member: &[u8; 32], filter: &[u8], epoch: u64) -> Option<u64> {
    settlement_sends()
        .lock()
        .ok()?
        .get(&(*member, filter.to_vec(), epoch))
        .and_then(|sent| sent.alone_at)
}

/// The longest a settlement an archive took is held by the clock
/// ([`settlement_held`]): [`crate::storage_snapshot::seal_retry_frames`] at
/// mainnet's pace, for a node whose own GLOBAL head stands still. At a
/// slower pace it ends the hold early, which costs one more copy.
const TAKEN_HOLD: Duration = Duration::from_secs(600);

/// This node's latest GLOBAL frame, and the frame whose state its committed
/// view shows, `None` each while not known ([`set_global_progress`]).
pub type GlobalProgress = Arc<dyn Fn() -> (Option<u64>, Option<u64>) + Send + Sync>;

fn global_progress() -> &'static std::sync::RwLock<Option<GlobalProgress>> {
    static PROGRESS: OnceLock<std::sync::RwLock<Option<GlobalProgress>>> = OnceLock::new();
    PROGRESS.get_or_init(Default::default)
}

/// Read from `progress` how far this node's GLOBAL head and committed view
/// are, to end the hold of a settlement an archive took
/// ([`settlement_held`]). The node whose workers run apart notes only an
/// epoch's start in [`crate::storage_snapshot::global_frame`].
pub fn set_global_progress(progress: GlobalProgress) {
    if let Ok(mut held) = global_progress().write() {
        *held = Some(progress);
    }
}

/// This node's latest GLOBAL frame and committed view
/// ([`set_global_progress`]).
fn head_and_view() -> (Option<u64>, Option<u64>) {
    let progress = global_progress().read().ok().and_then(|held| held.clone());
    let (head, view) = progress.map_or((None, None), |progress| progress());
    (head.max(crate::storage_snapshot::global_frame()), view)
}

/// A settlement an archive took: this node's GLOBAL frame then, when, the
/// frame the first send held since was due at ([`settlement_held`]), and the
/// parts handed to this node and dropped since ([`handed_settlement_held`]).
struct TakenSettlement {
    at: u64,
    since: Instant,
    held_from: Option<u64>,
    dropped: u32,
}

fn taken_settlements() -> &'static Mutex<HashMap<SettlementKey, TakenSettlement>> {
    static TAKEN: OnceLock<Mutex<HashMap<SettlementKey, TakenSettlement>>> = OnceLock::new();
    TAKEN.get_or_init(Default::default)
}

/// Note that an archive took a proof carrying the settlements among
/// `member`'s `seats` ([`note_archive_answer`]), as of now: taken again, a
/// settlement is held from the later time, its sends held and parts dropped
/// already kept.
fn note_settlements_taken(member: &[u8; 32], seats: &[(Vec<u8>, u64, bool, bool)]) {
    let (Some(at), _) = head_and_view() else {
        return;
    };
    let newest = seats.iter().map(|seat| seat.1).max().unwrap_or(0);
    let Ok(mut taken) = taken_settlements().lock() else {
        return;
    };
    taken.retain(|(_, _, e), _| e.saturating_add(1) >= newest);
    for (filter, epoch, _, _) in seats.iter().filter(|seat| seat.3) {
        let key = (*member, filter.clone(), *epoch);
        let (held_from, dropped) = taken
            .get(&key)
            .map_or((None, 0), |entry| (entry.held_from, entry.dropped));
        taken.insert(
            key,
            TakenSettlement {
                at,
                since: Instant::now(),
                held_from,
                dropped,
            },
        );
    }
}

/// Why a settlement an archive took is no longer held
/// ([`settlement_held`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldEnd {
    /// Its window's closing frames came: it waits for nothing.
    Closing,
    /// The committed view reaches [`SETTLEMENT_RESEND_FRAMES`] past the
    /// taking: a frame with room for it would have carried it by then.
    ViewRefreshed,
    /// The view did not get there within a retry interval.
    TimedOut,
}

/// Whether the hold of a settlement of `epoch`, taken by an archive at
/// GLOBAL frame `at` and `waited` ago, is over with this node's GLOBAL head
/// at `head` and its committed view at `view`, and why.
fn hold_end(
    epoch: u64,
    at: u64,
    head: u64,
    view: Option<u64>,
    waited: Duration,
) -> Option<HoldEnd> {
    let (_, until) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
    if head >= until.saturating_sub(settle_closing_frames()) {
        Some(HoldEnd::Closing)
    } else if view.is_some_and(|view| view >= at.saturating_add(SETTLEMENT_RESEND_FRAMES)) {
        Some(HoldEnd::ViewRefreshed)
    } else if head >= at.saturating_add(crate::storage_snapshot::seal_retry_frames())
        || waited >= TAKEN_HOLD
    {
        Some(HoldEnd::TimedOut)
    } else {
        None
    }
}

/// Whether `member`'s settlement of `epoch` on `filter`, due to go again
/// ([`settlement_due`]), is held: an archive took it, and this node's
/// committed view of GLOBAL, which may trail it by minutes, cannot show yet
/// whether a frame recorded it. Sent again every
/// [`SETTLEMENT_RESEND_FRAMES`] meanwhile, one settlement went out four
/// times, each copy taken by every archive, and GLOBAL refuses each copy
/// after the one it records (devnet, 2026-11-21). The hold asks for an early
/// pull of that view, and ends by itself ([`hold_end`]): once the view
/// reaches [`SETTLEMENT_RESEND_FRAMES`] past the taking (one it still shows
/// owed was lost or refused, or waits for room in archives and may land
/// yet, as beside any copy sent again), after
/// [`crate::storage_snapshot::seal_retry_frames`] or [`TAKEN_HOLD`] without,
/// and at the window's closing frames ([`settle_closing_frames`]). Each
/// answer `false` after a hold means the settlement goes now; only another
/// archive taking it holds it again. The sends held count toward halving
/// its proofs as if made ([`count_held_sends`]), so a seat whose proofs
/// GLOBAL refuses holds its peers back no longer than without holds.
/// Known only in the process that talks to the archives: a cluster worker
/// sends, and its master holds ([`deliver`]).
pub fn settlement_held(member: &[u8; 32], filter: &[u8], epoch: u64) -> bool {
    held_or_released(member, filter, epoch, false)
}

/// [`settlement_held`] for the settlement part `seat` handed to this node,
/// which drops it while held: its worker counted it as handed
/// ([`note_settlement_handed`]), so the hold's end logs how many were
/// dropped.
fn handed_settlement_held(seat: &PreparedSeat) -> bool {
    held_or_released(&seat.member, &seat.part.shard_filter, seat.part.epoch, true)
}

/// [`settlement_held`], counting a part dropped if held and `handed` over.
fn held_or_released(member: &[u8; 32], filter: &[u8], epoch: u64, handed: bool) -> bool {
    let (Some(head), view) = head_and_view() else {
        return false;
    };
    let key = (*member, filter.to_vec(), epoch);
    let Ok(mut taken) = taken_settlements().lock() else {
        return false;
    };
    let Some(entry) = taken.get_mut(&key) else {
        return false;
    };
    let (at, held_from, dropped) = (entry.at, entry.held_from, entry.dropped);
    let Some(end) = hold_end(epoch, at, head, view, entry.since.elapsed()) else {
        entry.held_from = Some(held_from.unwrap_or(head));
        if handed {
            entry.dropped = dropped.saturating_add(1);
        }
        drop(taken);
        let through = at.saturating_add(SETTLEMENT_RESEND_FRAMES);
        crate::global_view_refresh::shared().request(
            crate::global_view_refresh::Reason::StorageRecordAwaited,
            through,
            Instant::now(),
        );
        if held_from.is_none() {
            info!(member = %hex::encode(member), filter = %hex::encode(filter), epoch, taken_frame = at,
                global_frame = head, committed_view = ?view, view_awaited = through,
                held_until = at.saturating_add(crate::storage_snapshot::seal_retry_frames()),
                "storage settlement not sent again yet: an archive took it and this node's view of GLOBAL cannot show \
                 yet whether a frame recorded it; it goes again if the view reaches view_awaited with it still owed, \
                 at held_until, or near its window's end");
        }
        return true;
    };
    taken.remove(&key);
    drop(taken);
    if let Some(from) = held_from {
        count_held_sends(&key, head.saturating_sub(from));
        info!(member = %hex::encode(member), filter = %hex::encode(filter), epoch, taken_frame = at,
            global_frame = head, committed_view = ?view, ended = ?end, dropped,
            "storage settlement goes again: an archive took it and this node's view of GLOBAL still shows it owed. \
             `dropped` counts the parts workers handed this node meanwhile, which it did not send");
    }
    false
}

/// Count toward halving `key`'s proofs ([`BATCHED_SETTLEMENT_SENDS`]) the
/// sends a hold skipped, `frames` GLOBAL frames from the first one held to
/// its release: one at once and one every [`SETTLEMENT_RESEND_FRAMES`]
/// after, but for the one the release makes, which counts as it is made.
/// That one goes up to nine frames later than the last of those would have
/// ([`Batching::lag`]): carried to the next hold, so that however holds
/// begin and end they count as many sends as were due without them.
fn count_held_sends(key: &SettlementKey, frames: u64) {
    let Ok(mut batching) = batching().lock() else {
        return;
    };
    if let Some(entry) = batching.get_mut(key) {
        let due = frames.saturating_add(entry.lag);
        let skipped = u32::try_from(due / SETTLEMENT_RESEND_FRAMES).unwrap_or(u32::MAX);
        entry.sends = entry.sends.saturating_add(skipped);
        entry.lag = due % SETTLEMENT_RESEND_FRAMES;
    }
}

/// How a settlement a worker sent ended ([`settlement_outcomes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettlementOutcome {
    /// Its slot showed it settled within its window.
    Settled,
    /// Its window ended while its slot showed it owed in this worker's view.
    Unsettled,
}

/// Log once how each settlement this worker sent of `member`'s seat on
/// `filter` ended, as seen at GLOBAL frame `frame`: one line each, with its
/// sends; `open(epoch)` is what its slot shows (`None`: no slot in view).
/// Returns them by epoch, with the times each was handed again.
pub fn settlement_outcomes(
    member: &[u8; 32],
    filter: &[u8],
    frame: u64,
    open: impl Fn(u64) -> Option<bool>,
) -> Vec<(u64, SettlementOutcome, u32)> {
    let Ok(mut sends) = settlement_sends().lock() else {
        return Vec::new();
    };
    let mut ended = Vec::new();
    sends.retain(|(sent_member, sent_filter, epoch), sent| {
        if sent_member != member || sent_filter.as_slice() != filter {
            return true;
        }
        let epoch = *epoch;
        let (_, until) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
        let outcome = if frame >= until {
            SettlementOutcome::Unsettled
        } else if open(epoch) == Some(false) {
            SettlementOutcome::Settled
        } else {
            return true;
        };
        let resent = sent.handed.saturating_sub(1);
        match outcome {
            SettlementOutcome::Settled => {
                info!(epoch, filter = %hex::encode(filter), asked_frame = sent.asked, first_handed_frame = sent.first,
                    last_handed_frame = sent.last, handed = sent.handed, resent, global_frame = frame, window_end = until,
                    "storage settlement recorded: its slot shows GLOBAL settled it. `handed` and `resent` count parts handed to \
                     the node, which drops those that come while it holds the settlement (its `storage settlement not sent \
                     again yet` line)");
            }
            SettlementOutcome::Unsettled if sent.handed == 0 && sent.missing_replica => {
                warn!(epoch, filter = %hex::encode(filter), asked_frame = sent.asked, handed = sent.handed,
                    global_frame = frame, window_end = until,
                    "storage settlement not seen recorded by its window's end: none of its parts was prepared, and one failed \
                     on a replica missing from this worker's replica store; GLOBAL withholds the member's storage share for \
                     the unproven roots. Its `storage settlement cannot be prepared` line gives the reason to report");
            }
            SettlementOutcome::Unsettled => {
                warn!(epoch, filter = %hex::encode(filter), asked_frame = sent.asked, first_handed_frame = sent.first,
                    last_handed_frame = sent.last, handed = sent.handed, resent, global_frame = frame, window_end = until,
                    "storage settlement not seen recorded by its window's end: no GLOBAL frame carried any of its parts in this \
                     node's view (which may trail GLOBAL by a registry pull); GLOBAL withholds the member's storage share for the \
                     unproven roots. `handed` counts the parts this worker prepared for the node's proof batch, which sends them \
                     to GLOBAL but for those it drops while it holds the settlement (`dropped` in its `storage settlement goes \
                     again` lines): at 0 none was prepared, see this lane's memory wait lines; above 0, check the node's `storage \
                     settlement gave up waiting for memory` and `storage epoch proof not delivered` lines and the GLOBAL frame rate");
            }
        }
        ended.push((epoch, outcome, resent));
        false
    });
    ended
}

/// A registration whose seal this process cannot prove: the member, the
/// shard, the epoch settled beside it (it seals `epoch + 2`), the frame it
/// was registered at and its leaves.
type UnprovableSeal = ([u8; 32], Vec<u8>, u64, u64, Vec<Vec<u32>>);

fn unprovable_seals() -> &'static Mutex<HashSet<UnprovableSeal>> {
    static UNPROVABLE: OnceLock<Mutex<HashSet<UnprovableSeal>>> = OnceLock::new();
    UNPROVABLE.get_or_init(Default::default)
}

/// Whether a seal failed for good: the registered column commitment is not
/// this build's labelling of the leaf
/// ([`quil_crypto::storage_proof::COLUMNS_NOT_REGISTERED`]). The columns
/// depend on the replica key, the leaf's size and the SDR parameters alone,
/// so every later attempt relabels the leaf to fail the same way.
pub fn seal_failed_for_good(error: &str) -> bool {
    error.contains(quil_crypto::storage_proof::COLUMNS_NOT_REGISTERED)
}

/// Note that `member`'s registration on `filter` for `epoch + 2`, made at
/// frame `registered_at` with `leaves`, cannot be sealed by this process
/// ([`seal_failed_for_good`]); true the first time.
pub fn note_unprovable_seal(
    member: &[u8; 32],
    filter: &[u8],
    epoch: u64,
    registered_at: u64,
    leaves: &[Vec<u32>],
) -> bool {
    let Ok(mut unprovable) = unprovable_seals().lock() else {
        return false;
    };
    unprovable.retain(|(_, _, e, _, _)| e.saturating_add(2) >= epoch);
    unprovable.insert((
        *member,
        filter.to_vec(),
        epoch,
        registered_at,
        leaves.to_vec(),
    ))
}

/// Whether the registration was noted unprovable
/// ([`note_unprovable_seal`]): its seal is not tried again.
pub fn seal_unprovable(
    member: &[u8; 32],
    filter: &[u8],
    epoch: u64,
    registered_at: u64,
    leaves: &[Vec<u32>],
) -> bool {
    unprovable_seals().lock().is_ok_and(|unprovable| {
        unprovable.contains(&(
            *member,
            filter.to_vec(),
            epoch,
            registered_at,
            leaves.to_vec(),
        ))
    })
}

/// What GLOBAL does with a seat's issuance in `seal_epoch` when its
/// registration for that epoch is not sealed, for the warn naming a failed
/// seal. From the unsealed issuance epoch (mainnet 1321) and before the
/// sealed storage epoch (mainnet 1467) an unsealed participant is paid its
/// share at once, so nothing is withheld; from the sealed storage epoch an
/// unsealed seat is not eligible for its committees, and from the seal gate
/// recovery epoch (mainnet 1484) it serves them and earns no issuance share.
pub fn unsealed_seat_outcome(seal_epoch: u64) -> &'static str {
    use quil_types::consensus::{
        seal_gate_rewards_only, sealed_storage_required, unsealed_issuance_epoch,
    };
    if seal_gate_rewards_only(seal_epoch) {
        "from the seal gate recovery epoch a seat without a registration sealed before the \
         epoch serves its committees in that epoch and earns no issuance share there; its \
         fees are paid"
    } else if sealed_storage_required(seal_epoch) {
        "from the sealed storage epoch a seat without a sealed registration sits out its \
         committees in that epoch and earns nothing there"
    } else if seal_epoch >= unsealed_issuance_epoch() {
        "before the sealed storage epoch GLOBAL pays an unsealed participant its issuance \
         share at once: nothing is withheld for the missing seal"
    } else {
        "before the unsealed issuance epoch GLOBAL issues no share to a participant without \
         a sealed registration"
    }
}

/// A seat's settlement: its member, shard and the epoch it settles.
type SettlementKey = ([u8; 32], Vec<u8>, u64);

/// When this node sent each seat's settlement to GLOBAL ([`claim_settlements`]).
fn settlements_sent() -> &'static Mutex<HashMap<SettlementKey, Instant>> {
    static SENT: OnceLock<Mutex<HashMap<SettlementKey, Instant>>> = OnceLock::new();
    SENT.get_or_init(Default::default)
}

/// `seats` without the settlements this node already sent in parts that
/// seal, and the settlements they now send, claimed until their proof goes
/// out or fails ([`release_settlements`]): GLOBAL refuses a proof whole when
/// one of its seats settles an epoch already settled, losing the seals in
/// it. A part proved with the member's others gives up its settlement once
/// one went out, and proves its seal alone. A settlement sent alone goes
/// each time: its worker spaces the sends by GLOBAL frames until its slot
/// shows it settled ([`settlement_due`]), and a refused copy loses nothing
/// else. A node's own view of GLOBAL frames may stand still (one whose
/// workers run apart notes an epoch's start only), and a guard of 720 s of
/// wall time dropped every other one of its worker's sends at mainnet's
/// incident pace (2026-11-08). No part is sent once its window has closed
/// ([`window_closed`]): GLOBAL refuses its settlement and its seal.
fn claim_settlements(seats: Vec<PreparedSeat>) -> (Vec<PreparedSeat>, Vec<SettlementKey>) {
    let Ok(mut sent) = settlements_sent().lock() else {
        return (seats, Vec::new());
    };
    let newest = seats.iter().map(|seat| seat.part.epoch).max().unwrap_or(0);
    sent.retain(|(_, _, e), _| e.saturating_add(1) >= newest);
    let (mut out, mut claimed) = (Vec::with_capacity(seats.len()), Vec::new());
    for seat in seats {
        if window_closed(&seat) {
            info!(member = %hex::encode(seat.member), shard = %hex::encode(&seat.part.shard_filter),
                epoch = seat.part.epoch, seals = seat.part.seals, settles = seat.part.settles,
                "storage epoch proof: this seat's window has closed, for its seal as for its settlement \
                 (both end as the epoch it seals begins); GLOBAL refuses either, so the part is not sent");
            continue;
        }
        if !seat.part.settles {
            out.push(seat);
            continue;
        }
        let key = (seat.member, seat.part.shard_filter.clone(), seat.part.epoch);
        let alone = seat.solo && !seat.part.seals;
        match sent.get(&key) {
            Some(at) if !alone => {
                info!(member = %hex::encode(seat.member), shard = %hex::encode(&seat.part.shard_filter),
                    epoch = seat.part.epoch, sent_secs_ago = at.elapsed().as_secs(), seals = seat.part.seals,
                    "storage epoch proof: this seat's settlement already went out; the part is not sent again with it");
                if let (Some(seal), _) = seat.halves() {
                    out.push(seal);
                }
            }
            _ => {
                sent.insert(key.clone(), Instant::now());
                claimed.push(key);
                out.push(seat);
            }
        }
    }
    (out, claimed)
}

/// The proof this node made of settlements sent alone: the digest of the
/// parts it proves, in order, the proof, and the times it went again.
struct SettlementProof {
    parts: [u8; 32],
    bytes: Arc<Vec<u8>>,
    resends: u32,
}

fn settlement_proofs() -> &'static Mutex<HashMap<SettlementKey, SettlementProof>> {
    static PROOFS: OnceLock<Mutex<HashMap<SettlementKey, SettlementProof>>> = OnceLock::new();
    PROOFS.get_or_init(Default::default)
}

fn parts_digest(seats: &[PreparedSeat]) -> [u8; 32] {
    use sha3::Digest;
    let mut h = sha3::Sha3_256::new();
    for seat in seats {
        let bytes = seat.to_bytes();
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(bytes);
    }
    h.finalize().into()
}

/// Keep `bytes`, the proof of settlements sent alone whose parts digest to
/// `parts` ([`parts_digest`]), under each of their `keys`, to send again
/// unchanged ([`reuse_settlement_proof`]).
fn keep_settlement_proof(parts: [u8; 32], keys: &[SettlementKey], bytes: &[u8]) {
    let Some(epoch) = keys.iter().map(|(_, _, epoch)| *epoch).max() else {
        return;
    };
    let Ok(mut proofs) = settlement_proofs().lock() else {
        return;
    };
    proofs.retain(|(_, _, e), _| e.saturating_add(1) >= epoch);
    let bytes = Arc::new(bytes.to_vec());
    for key in keys {
        proofs.insert(
            key.clone(),
            SettlementProof {
                parts,
                bytes: bytes.clone(),
                resends: 0,
            },
        );
    }
}

/// The proof this node made of `seats`, settlements sent alone again from
/// the same parts together, and the times it has now gone again: the same
/// bytes, so archives and GLOBAL's leader hold one copy, and nothing is
/// proved again. `None` when none was made of exactly these parts.
fn reuse_settlement_proof(seats: &[PreparedSeat]) -> Option<(Arc<Vec<u8>>, u32)> {
    let parts = parts_digest(seats);
    let mut proofs = settlement_proofs().lock().ok()?;
    let key = |seat: &PreparedSeat| (seat.member, seat.part.shard_filter.clone(), seat.part.epoch);
    if !seats.iter().all(|seat| {
        proofs
            .get(&key(seat))
            .is_some_and(|proof| proof.parts == parts)
    }) {
        return None;
    }
    let mut reused = None;
    for seat in seats {
        if let Some(proof) = proofs.get_mut(&key(seat)) {
            proof.resends = proof.resends.saturating_add(1);
            reused = Some((proof.bytes.clone(), proof.resends));
        }
    }
    reused
}

/// The proof to send `seats`, settlements sent alone again from the same
/// parts, as: the one made of them before ([`reuse_settlement_proof`]),
/// published through [`publish_stamped`]. `None` when there is none, or a
/// window has closed (the proving path drops it and logs why).
fn resend_settlement(seats: &[PreparedSeat]) -> Option<Arc<Vec<u8>>> {
    if seats.iter().any(window_closed) {
        return None;
    }
    let (bytes, resends) = reuse_settlement_proof(seats)?;
    if let Ok(mut sent) = settlements_sent().lock() {
        for seat in seats {
            sent.insert(
                (seat.member, seat.part.shard_filter.clone(), seat.part.epoch),
                Instant::now(),
            );
        }
    }
    let shards: Vec<String> = seats
        .iter()
        .map(|seat| hex::encode(&seat.part.shard_filter))
        .collect();
    tracing::debug!(member = %seats.first().map(|seat| hex::encode(seat.member)).unwrap_or_default(),
        ?shards, resends, bytes = bytes.len(),
        "storage settlements sent again alone, as the proof made before");
    Some(bytes)
}

/// Give back the settlements a proof that failed claimed.
fn release_settlements(claimed: &[SettlementKey]) {
    if let Ok(mut sent) = settlements_sent().lock() {
        for key in claimed {
            sent.remove(key);
        }
    }
}

/// The GLOBAL frame a member's settlement of an epoch on a shard settled at,
/// as the node's committed GLOBAL state shows it; `None` while it shows the
/// settlement owed, or cannot be read ([`set_settled_view`]).
pub type SettledView = Arc<dyn Fn(&[u8; 32], &[u8], u64) -> Option<u64> + Send + Sync>;

fn settled_view() -> &'static std::sync::RwLock<Option<SettledView>> {
    static VIEW: OnceLock<std::sync::RwLock<Option<SettledView>>> = OnceLock::new();
    VIEW.get_or_init(Default::default)
}

/// Read from `view` which settlements GLOBAL already settled, before a proof
/// of them is made or sent again ([`batch_to_send`]).
pub fn set_settled_view(view: SettledView) {
    if let Ok(mut held) = settled_view().write() {
        *held = Some(view);
    }
}

/// The settlements this node published in a proof of their own
/// ([`note_published_alone`]).
fn published_alone() -> &'static Mutex<HashSet<SettlementKey>> {
    static ALONE: OnceLock<Mutex<HashSet<SettlementKey>>> = OnceLock::new();
    ALONE.get_or_init(Default::default)
}

/// The settlement a proof of `seats` carries alone, if it carries one seat.
fn alone_in(seats: &[PreparedSeat]) -> Option<SettlementKey> {
    match seats {
        [seat] if seat.part.settles => Some(settlement_key(seat)),
        _ => None,
    }
}

/// Note that a proof carrying only the settlement `key` went out: should
/// that proof land after a proof of several carrying it, GLOBAL refuses the
/// later one whole, so for the rest of its window the settlement goes in
/// proofs of its own ([`batch_to_send`]).
fn note_published_alone(key: SettlementKey) {
    if let Ok(mut alone) = published_alone().lock() {
        alone.retain(|(_, _, e)| e.saturating_add(1) >= key.2);
        alone.insert(key);
    }
}

/// Whether the window of a seat's part for `epoch` has closed at `frame`
/// or this node's later view of GLOBAL: its settlement's
/// (`storage_seat::settlement_window`) and its seal's, which ends as the
/// epoch it seals begins, at the same frame (`storage_epoch_proof::check`).
/// GLOBAL refuses either half from then. The one rule for every part:
/// queued, batched or sent again.
pub(crate) fn epoch_window_closed(epoch: u64, frame: u64) -> bool {
    crate::storage_snapshot::settlement_closed(epoch, frame)
}

/// The refusal of a storage job for `epoch` started once its window had
/// closed ([`epoch_window_closed`]).
pub(crate) fn window_closed_error(epoch: u64) -> String {
    format!("{WINDOW_OF_EPOCH}{epoch}{HAS_CLOSED}")
}

/// Whether `error` is a [`window_closed_error`]; the seal report classifies
/// by it (`crate::seal_report::Reason::classify`).
pub(crate) fn names_window_closed(error: &str) -> bool {
    error.contains(WINDOW_OF_EPOCH) && error.ends_with(HAS_CLOSED)
}

const WINDOW_OF_EPOCH: &str = "the window of epoch ";
const HAS_CLOSED: &str = " has closed";

/// The refusal of a settlement or a seal of the part of `epoch` that gave up
/// waiting for memory once its window closed
/// (`crate::storage_snapshot::{settlement_memory, seal_memory}`), a
/// [`window_closed_error`]: its line was warned where it gave up.
pub(crate) fn memory_gave_up_error(epoch: u64) -> String {
    format!("{GAVE_UP_MEMORY}{}", window_closed_error(epoch))
}

/// Whether `error` is a [`memory_gave_up_error`].
pub(crate) fn memory_gave_up(error: &quil_types::error::QuilError) -> bool {
    error.to_string().contains(GAVE_UP_MEMORY)
}

const GAVE_UP_MEMORY: &str = "gave up waiting for memory: ";

/// Log that a settlement part of `epoch` on `filter`, at `attempt`
/// (`resend` if sent again apart from the attempts), failed with `error`
/// once its window had closed: GLOBAL refuses it. One line per event: a
/// part that gave up waiting for memory ([`memory_gave_up_error`]) was
/// warned where it gave up, and logs nothing more here.
pub(crate) fn note_settlement_window_closed(
    epoch: u64,
    attempt: u32,
    resend: bool,
    frames: u64,
    filter: &[u8],
    error: &quil_types::error::QuilError,
) {
    if memory_gave_up(error) {
        return;
    }
    let global_frame = crate::storage_snapshot::global_frame().unwrap_or(0);
    if attempt == 1 && !resend {
        warn!(epoch, frames, global_frame, %error, filter = %hex::encode(filter),
            "storage settlement window closed before this node sent its part; unless an earlier run's part landed, GLOBAL withholds the member's storage share for the unproven roots (before epoch 1342: kicks it): check this shard's storage job backlog");
    } else {
        info!(epoch, attempt, frames, global_frame, %error, filter = %hex::encode(filter),
            "storage settlement retry dropped: its window closed and its replicas are evicted; the slot shows whether an earlier part landed");
    }
}

/// Whether `seat`'s window has closed ([`epoch_window_closed`]).
fn window_closed(seat: &PreparedSeat) -> bool {
    epoch_window_closed(seat.part.epoch, 0)
}

/// Why a seat left a proof before it went out ([`batch_to_send`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeftOut {
    /// Its window has closed ([`window_closed`]): GLOBAL refuses its
    /// settlement and its seal.
    Closed,
    /// Committed GLOBAL state shows it settled at this frame: GLOBAL refuses
    /// it as a duplicate.
    Settled(u64),
    /// A proof of its own went out: it goes alone.
    SentAlone,
}

impl std::fmt::Display for LeftOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LeftOut::Closed => write!(f, "window closed"),
            LeftOut::Settled(at) => write!(f, "settled at frame {at}"),
            LeftOut::SentAlone => write!(f, "sent alone"),
        }
    }
}

/// `seats`, a proof about to be made or sent again, rebuilt without each
/// part that would make GLOBAL refuse it, and with it every other seat in
/// it: one whose window has closed, seal and settlement alike
/// ([`window_closed`]), a settlement committed GLOBAL state shows settled
/// ([`set_settled_view`]), and, in a proof of several, a settlement that
/// went out in a proof of its own ([`note_published_alone`]). A part that
/// also seals keeps its seal while its window is open. A settlement left
/// out for going alone is returned apart, to prove alone, when its seat
/// proves alone (`solo`); else it is dropped: a proof of several would
/// skip it as already sent ([`claim_settlements`]). Proofs wait in their lane, and a
/// worker's view of its slot may trail GLOBAL: re-sent batches carried
/// seats settled 3 to 498 frames before, and GLOBAL refused each whole, so
/// the open seats in them missed their window (mainnet, 2026-11-13). `None`
/// when nothing is left to send. Logs one line when it leaves any out.
fn batch_to_send(seats: Vec<PreparedSeat>) -> Option<(Vec<PreparedSeat>, Vec<PreparedSeat>)> {
    let settling = seats.iter().filter(|seat| seat.part.settles).count();
    let (member, total) = (seats.first().map(|seat| seat.member), seats.len());
    let view = settled_view().read().ok().and_then(|view| view.clone());
    let alone = published_alone().lock().ok().map(|alone| alone.clone());
    let (mut kept, mut apart, mut left) = (Vec::with_capacity(total), Vec::new(), Vec::new());
    for seat in seats {
        let key = settlement_key(&seat);
        if window_closed(&seat) {
            left.push(format!(
                "{}@{}: {}",
                hex::encode(&key.1),
                key.2,
                LeftOut::Closed
            ));
            continue;
        }
        if !seat.part.settles {
            kept.push(seat);
            continue;
        }
        let why = if let Some(at) = view.as_ref().and_then(|view| view(&key.0, &key.1, key.2)) {
            Some(LeftOut::Settled(at))
        } else if settling > 1 && alone.as_ref().is_some_and(|alone| alone.contains(&key)) {
            Some(LeftOut::SentAlone)
        } else {
            None
        };
        let Some(why) = why else {
            kept.push(seat);
            continue;
        };
        left.push(format!("{}@{}: {why}", hex::encode(&key.1), key.2));
        match why {
            LeftOut::SentAlone if seat.solo && !seat.part.seals => apart.push(seat),
            _ => kept.extend(seat.halves().0),
        }
    }
    if !left.is_empty() {
        let mut epochs: Vec<u64> = kept
            .iter()
            .chain(&apart)
            .map(|seat| seat.part.epoch)
            .collect();
        epochs.sort_unstable();
        epochs.dedup();
        info!(member = %member.map(hex::encode).unwrap_or_default(), seats = total, kept = kept.len(),
            alone = apart.len(), ?epochs, left_out = ?left,
            "storage epoch proof rebuilt before sending: left out parts GLOBAL would refuse, which would make it refuse \
             the proof whole (a closed window takes the seal too); settlements sent alone before go alone");
    }
    (!kept.is_empty() || !apart.is_empty()).then_some((kept, apart))
}

/// [`batch_to_send`] of `seats`, each settlement it leaves out to go alone
/// proved alone; `None` when no proof of the rest is left to make.
fn rebuilt(seats: Vec<PreparedSeat>, publish: &Publish) -> Option<Vec<PreparedSeat>> {
    let (kept, apart) = batch_to_send(seats)?;
    for seat in apart {
        prove_and_publish(vec![seat], publish.clone());
    }
    (!kept.is_empty()).then_some(kept)
}

/// The settlements `bytes` carries, a worker's seat part or a member's epoch
/// proof: member, shard and epoch each.
fn settlements_in(bytes: &[u8]) -> Vec<SettlementKey> {
    if is_seat_message(bytes) {
        return match SeatMessage::from_bytes(bytes) {
            Ok(SeatMessage::Part(seat)) if seat.part.settles => {
                vec![(seat.member, seat.part.shard_filter, seat.part.epoch)]
            }
            _ => Vec::new(),
        };
    }
    if bytes.get(..4) != Some(&epoch_proof::TYPE_STORAGE_EPOCH_PROOF.to_be_bytes()[..]) {
        return Vec::new();
    }
    let Ok(proof) = StorageEpochProof::from_canonical_bytes(bytes) else {
        return Vec::new();
    };
    let member = proof.member;
    proof
        .seats
        .into_iter()
        .filter(|seat| seat.settles)
        .map(|seat| (member, seat.shard_filter, seat.epoch))
        .collect()
}

/// Warn that a coverage halt on this node holds `bytes` back when they
/// settle a storage epoch: GLOBAL withholds the member's storage share
/// (before epoch 1342: kicks it) if no settlement lands by the window's end.
/// At most once a minute a seat.
pub fn note_withheld(bytes: &[u8]) {
    static WARNED: OnceLock<Mutex<HashMap<SettlementKey, Instant>>> = OnceLock::new();
    for key in settlements_in(bytes) {
        let Ok(mut warned) = WARNED.get_or_init(Default::default).lock() else {
            return;
        };
        warned.retain(|_, at| at.elapsed() < Duration::from_secs(60));
        if warned.contains_key(&key) {
            continue;
        }
        warned.insert(key.clone(), Instant::now());
        let (member, shard, epoch) = key;
        let (_, window_end) =
            quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
        let global_frame = crate::storage_snapshot::global_frame();
        warn!(member = %hex::encode(member), shard = %hex::encode(&shard), epoch, window_end, global_frame = ?global_frame,
            frames_left = ?global_frame.map(|frame| window_end.saturating_sub(frame)),
            "storage settlement held back: a coverage halt on this node withholds its GLOBAL submissions; the worker sends it again \
             at its next retry, and GLOBAL withholds the member's storage share (before epoch 1342: kicks it) if none lands by the window's end");
    }
}

/// Whether `bytes` is a [`SeatMessage`].
pub fn is_seat_message(bytes: &[u8]) -> bool {
    bytes.get(..4) == Some(&TYPE_SEAT_WITNESS.to_be_bytes()[..])
}

fn put_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(len)
            .filter(|&end| end <= self.data.len())
            .ok_or_else(|| QuilError::InvalidArgument("prepared storage seat: truncated".into()))?;
        let bytes = &self.data[self.at..end];
        self.at = end;
        Ok(bytes)
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }

    fn lp(&mut self, max: usize) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(QuilError::InvalidArgument(
                "prepared storage seat: field too long".into(),
            ));
        }
        self.take(len)
    }
}

/// Whether `seat` settles only, on persistent storage's schedule: such parts
/// prove beside each other only, up to [`SETTLEMENT_PROOF_BYTES`].
fn settles_only_persistent(seat: &PreparedSeat) -> bool {
    seat.part.settles
        && !seat.part.seals
        && quil_types::consensus::persistent_storage_at(seat.claim.settle_epoch)
}

/// [`chunks_why`]'s proofs.
#[cfg(test)]
fn chunks(seats: Vec<PreparedSeat>, leaves: usize, bytes: usize) -> Vec<Vec<PreparedSeat>> {
    chunks_why(seats, leaves, bytes).0
}

/// Split `seats` into the proofs to make: each solo part alone but a
/// settlement on persistent storage's schedule, the others in chunks of at
/// most `leaves` sealed leaves and `bytes` of parts, each shard once and one
/// epoch each, by epoch and otherwise in order. A proof is
/// refused whole once its earliest seat's window ends, so a seat of a later
/// epoch never rides in it (mainnet, 2026-11-09: a 15-seat proof sent with
/// no frames left). On persistent storage's schedule a part that seals and
/// settles proves alone, and settlements prove beside each other only, up
/// to [`SETTLEMENT_PROOF_BYTES`] of proving memory and as many seats as
/// each may share a proof with ([`proof_seats`]): one STARK carries them,
/// where alone each took about 0.66 MB of GLOBAL's 4 MiB a frame (mainnet,
/// 2026-11-09). Also returns why each proof of one seat went alone.
fn chunks_why(
    seats: Vec<PreparedSeat>,
    leaves: usize,
    bytes: usize,
) -> (Vec<Vec<PreparedSeat>>, Alone) {
    let mut alone = Alone::default();
    // Why the last proof closed before a seat that could not join it.
    let mut closed_for = None;
    let constrained = crate::storage_jobs::constrained_memory();
    let native = |seat: &PreparedSeat| {
        !seat.part.settles
            && !seat.claim.seals.is_empty()
            && seat
                .claim
                .seals
                .iter()
                .all(|leaf| leaf.persistent.is_some())
            && seat.witness.certificates.iter().all(Vec::is_empty)
    };
    let limit = |all_native: bool| {
        if all_native && bytes == chunk_bytes() {
            quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME.saturating_sub(4096)
        } else {
            bytes
        }
    };
    let mut out: Vec<Vec<PreparedSeat>> = Vec::new();
    let mut open: Vec<PreparedSeat> = Vec::new();
    let (mut weight, mut size) = (0, 0);
    // A large native seal can be sent independently of its small settlement.
    let mut seats: Vec<PreparedSeat> = seats
        .into_iter()
        .flat_map(|seat| {
            if seat.part.seals && seat.part.settles && seat.part_bytes() > bytes {
                let (seal, settle) = seat.halves();
                [seal, settle].into_iter().flatten().collect::<Vec<_>>()
            } else {
                vec![seat]
            }
        })
        .collect();
    // The parts that may share a proof side by side, in order otherwise.
    seats.sort_by_key(|seat| (seat.part.epoch, settles_only_persistent(seat)));
    for seat in seats {
        let part = seat.part_bytes();
        if part > limit(native(&seat)) {
            tracing::warn!(filter=%hex::encode(&seat.part.shard_filter),part_bytes=part,budget=limit(native(&seat)),
                "storage proof part exceeds message budget");
            continue;
        }
        let settling = settles_only_persistent(&seat);
        if (seat.solo && !settling)
            || (seat.part.seals
                && seat.part.settles
                && quil_types::consensus::persistent_storage_at(seat.claim.settle_epoch))
        {
            // A part that seals and settles keeps its persistent settlement
            // AIR seat-sized, a memory-admitted proof of its own.
            if seat.solo && !settling {
                alone.solo += 1;
            } else {
                alone.seal_settle += 1;
            }
            out.push(vec![seat]);
            continue;
        }
        let apart = open.iter().any(|held| {
            held.part.shard_filter == seat.part.shard_filter
                || held.part.epoch != seat.part.epoch
                || settles_only_persistent(held) != settling
        });
        let all_native = native(&seat) && open.iter().all(&native);
        let budget = limit(all_native);
        let leaf_limit = memory_leaf_limit(leaves, all_native, constrained);
        let over_memory = settling
            && !open.is_empty()
            && !proving_bytes(open.iter().chain([&seat]))
                .is_ok_and(|bytes| bytes <= SETTLEMENT_PROOF_BYTES);
        let over_count = settling
            && open.len()
                >= open
                    .iter()
                    .chain([&seat])
                    .map(proof_seats)
                    .min()
                    .unwrap_or(usize::MAX);
        let why = if apart {
            Some(Cause::Apart)
        } else if over_count {
            Some(Cause::Bound)
        } else if over_memory || weight + seat.weight() > leaf_limit || size + part > budget {
            Some(Cause::Limits)
        } else {
            None
        };
        if let (false, Some(why)) = (open.is_empty(), why) {
            if open.len() == 1 {
                alone.count(why);
            }
            closed_for = Some(why);
            out.push(std::mem::take(&mut open));
            (weight, size) = (0, 0);
        }
        weight += seat.weight();
        size += part;
        open.push(seat);
    }
    if !open.is_empty() {
        if open.len() == 1 {
            alone.count(closed_for.unwrap_or(Cause::Only));
        }
        out.push(open);
    }
    (out, alone)
}

/// The seats in each of `proofs`, for [`log_batching`].
fn seats_in(proofs: &[Vec<PreparedSeat>]) -> Vec<usize> {
    proofs.iter().map(Vec::len).collect()
}

/// Why each proof of one seat a batching decision made went alone
/// ([`log_batching`]), by cause.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Alone {
    /// No other seat due could share its proof.
    only: usize,
    /// A part sent alone (`solo`) that is no settlement on persistent
    /// storage's schedule: it proves alone by design.
    solo: usize,
    /// A part that seals and settles on persistent storage's schedule: it
    /// proves alone by design ([`chunks_why`]).
    seal_settle: usize,
    /// A settlement before persistent storage's schedule: one a proof.
    unscheduled: usize,
    /// A settlement whose proofs may hold fewer seats ([`proof_seats`]):
    /// halved after a proof too large, or alone after one that failed.
    bound: usize,
    /// The seat beside it was of another epoch, the same shard, or another
    /// kind of part.
    apart: usize,
    /// The seat beside it would have gone over a proof's proving memory,
    /// sealed leaves or message bytes.
    limits: usize,
}

/// Why a proof closed before a seat that could not join it ([`Alone`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cause {
    Only,
    Bound,
    Apart,
    Limits,
}

impl Alone {
    fn count(&mut self, cause: Cause) {
        let count = match cause {
            Cause::Only => &mut self.only,
            Cause::Bound => &mut self.bound,
            Cause::Apart => &mut self.apart,
            Cause::Limits => &mut self.limits,
        };
        *count += 1;
    }
}

impl std::fmt::Display for Alone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let causes = [
            ("only", self.only),
            ("solo", self.solo),
            ("seal_settle", self.seal_settle),
            ("unscheduled", self.unscheduled),
            ("bound", self.bound),
            ("apart", self.apart),
            ("limits", self.limits),
        ];
        let mut any = false;
        for (cause, count) in causes.into_iter().filter(|(_, count)| *count > 0) {
            write!(f, "{}{cause}={count}", if any { " " } else { "" })?;
            any = true;
        }
        if !any {
            write!(f, "none")?;
        }
        Ok(())
    }
}

/// Log one batching decision of `member`'s seats (`route`: how they were
/// gathered): the seats due, the proofs made of them (`seats` in each),
/// the seats in each proof of several and why each proof of one went alone
/// (`alone`).
fn log_batching(route: &'static str, member: &[u8; 32], due: usize, seats: &[usize], alone: Alone) {
    let together: Vec<usize> = seats.iter().copied().filter(|&n| n > 1).collect();
    let single = seats.iter().filter(|&&n| n == 1).count();
    info!(member = %hex::encode(member), route, due, proofs = seats.len(), together = ?together,
        alone = single, why_alone = %alone,
        "storage epoch proof batching: the member's seats due together, the proofs made of them, the seats in each proof \
         of several, and why each proof of one went alone. A proof of one takes more of GLOBAL's seal bytes a seat; \
         only: no other seat due could share it; solo, seal_settle, unscheduled: such parts prove alone; bound: halved \
         or stopped after a proof too large or failed; apart, limits: another epoch, the same shard or a memory, leaf or \
         byte bound");
}

/// Proving memory a proof of several settlements takes per seat beyond
/// [`SETTLEMENT_PROOF_BASE_BYTES`] ([`proving_bytes`]). Proofs of 1, 4, 12
/// and 24 mainnet seats (26 frames, 4 held leaves of 2^24 nodes each) peaked
/// at 133, 408, 1,089 and 2,098 MB of RSS, about 86 MB a seat plus 46 MB,
/// where their AIR estimate was 145, 378, 802 and 1,536 MB (median of 3
/// runs each, 2026-11-12). This and the base hold 5 to 6% above them.
const SETTLEMENT_SEAT_PROVING_BYTES: u64 = 86 << 20;

/// What a proof of several settlements takes besides its seats
/// ([`SETTLEMENT_SEAT_PROVING_BYTES`]).
const SETTLEMENT_PROOF_BASE_BYTES: u64 = 64 << 20;

/// Peak admission for the actual proof dimensions. Native persistent seals
/// do not enter the legacy AIR; settlement frames still do. A proof of
/// settlements alone takes more than its estimate, so it reserves one and a
/// half times it. One seat's proof, on 4 CPUs, one run each:
///
/// | leaves x frames | peak RSS, GB | estimate, GB | ratio |
/// |---|---|---|---|
/// | 16 x 720 | 11.48 | 9.97 | 1.15 |
/// | 16 x 480 | 5.89 | 5.02 | 1.17 |
/// | 16 x 240 | 2.99 | 2.54 | 1.18 |
/// | 7 x 720 | 4.26 | 3.00 | 1.42 |
/// | 4 x 26 | 0.133 | 0.145 | 0.92 |
///
/// Several seats took up to 1.37 times theirs, at 12 and 24 seats: they
/// reserve the measured model ([`SETTLEMENT_SEAT_PROVING_BYTES`] a seat)
/// where that is larger. A proof with a part that seals was not measured,
/// and reserves its estimate.
pub(crate) fn proving_bytes<'a>(seats: impl IntoIterator<Item = &'a PreparedSeat>) -> Result<u64> {
    let seats: Vec<&PreparedSeat> = seats.into_iter().collect();
    let member = seats
        .first()
        .map(|s| s.member)
        .ok_or_else(|| QuilError::InvalidArgument("no seat to prove".into()))?;
    let native = seats
        .iter()
        .map(|seat| seat.part_bytes() as u64)
        .sum::<u64>()
        .saturating_mul(4);
    let mut claim = EpochClaim {
        member,
        seats: seats.iter().map(|s| s.claim.clone()).collect(),
    };
    for seat in &mut claim.seats {
        seat.seals.retain(|leaf| leaf.persistent.is_none());
    }
    let old = claim
        .seats
        .iter()
        .any(|s| !s.seals.is_empty() || !s.frames.is_empty());
    let traces = if old {
        quil_execution::global_intrinsic::persistent_storage::estimate_epoch_proving_memory_bytes(
            &claim.statement(),
            &quil_crypto::sdr::SdrParams::default(),
        )
        .map_err(QuilError::InvalidArgument)?
    } else {
        16 << 20
    };
    let estimate = native.saturating_add(traces);
    if !seats
        .iter()
        .all(|seat| seat.part.settles && !seat.part.seals)
    {
        return Ok(estimate);
    }
    let margin = estimate.saturating_mul(3) / 2;
    if seats.len() < 2 {
        return Ok(margin);
    }
    let measured = SETTLEMENT_SEAT_PROVING_BYTES
        .saturating_mul(seats.len() as u64)
        .saturating_add(SETTLEMENT_PROOF_BASE_BYTES);
    Ok(measured.max(margin))
}

/// One proof over `seats` (one member's, distinct shards), as GLOBAL takes it.
pub fn prove(seats: Vec<PreparedSeat>) -> Result<Vec<u8>> {
    let member = seats
        .first()
        .map(|seat| seat.member)
        .ok_or_else(|| QuilError::InvalidArgument("no seat to prove".into()))?;
    let mut claim = EpochClaim {
        member,
        seats: Vec::with_capacity(seats.len()),
    };
    let mut witnesses = Vec::with_capacity(seats.len());
    let mut parts = Vec::with_capacity(seats.len());
    for seat in seats {
        if seat.member != member {
            return Err(QuilError::InvalidArgument(
                "seats of more than one member".into(),
            ));
        }
        claim.seats.push(seat.claim);
        witnesses.push(seat.witness);
        parts.push(seat.part);
    }
    let proof = epoch_proof::prove(&claim, &witnesses).map_err(QuilError::InvalidArgument)?;
    Ok(StorageEpochProof {
        member,
        seats: parts,
        proof,
    }
    .to_canonical_bytes())
}

/// How long after a seat's proof went out a retried part for it is dropped,
/// unless that proof failed or GLOBAL refuses it ([`Stamped`]).
const RECENTLY_PROVED: Duration = Duration::from_secs(60);

/// A proof's seats as its message names them, sorted: each part's shard,
/// the epoch it settles, and whether it seals and settles.
type ProofSeats = Vec<(Vec<u8>, u64, bool, bool)>;

/// A published proof's id: the SHA3-256 of its bytes, the request a
/// transport bundle carries. Its stamps are keyed by it
/// ([`publish_stamped`]), and a transport giving the proof up names it
/// alike ([`note_proof_abandoned`]). Two copies of the same bytes are one
/// proof: a settlement sent again goes as the bytes made before.
pub type ProofId = [u8; 32];

/// The id of the proof published as `bytes` ([`ProofId`]).
pub fn proof_id(bytes: &[u8]) -> ProofId {
    use sha3::Digest;
    sha3::Sha3_256::digest(bytes).into()
}

/// The proof a seat's stamp is of: one being made, by its number, or one
/// published, by its id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StampedBy {
    Making(u64),
    Sent(ProofId),
}

/// When each member's seat parts were proved, by member and part: one
/// stamp per proof covering the part, so each proof sets, re-keys and
/// takes back only its own. One stamp per part, its proof named by its
/// seat list, let a proof given up take back a later proof's stamps of the
/// same seats, and kept a proof's stamps it no longer carried (read,
/// 2026-11-23).
type ProvedSeats = HashMap<([u8; 32], SeatKey), Vec<(Instant, StampedBy)>>;

fn proved() -> &'static Mutex<ProvedSeats> {
    static PROVED: OnceLock<Mutex<ProvedSeats>> = OnceLock::new();
    PROVED.get_or_init(Default::default)
}

/// Take back the stamps of `member`'s proof `by`, and every stamp lapsed.
fn take_back(proved: &mut ProvedSeats, member: &[u8; 32], by: StampedBy) {
    proved.retain(|(of, _), stamps| {
        stamps.retain(|(at, of_proof)| {
            at.elapsed() < RECENTLY_PROVED && !(of == member && *of_proof == by)
        });
        !stamps.is_empty()
    });
}

#[cfg(test)]
fn named_seats(seats: &[PreparedSeat]) -> ProofSeats {
    named_proof_seats(seats.iter().map(|seat| &seat.part))
}

/// The seats a proof's message names (`StorageEpochProof::seats`), sorted:
/// each part's shard, the epoch it settles, and whether it seals and
/// settles. A transport reads a proof's seats alike.
pub fn named_proof_seats<'a>(
    parts: impl IntoIterator<Item = &'a SeatProof>,
) -> Vec<(Vec<u8>, u64, bool, bool)> {
    let mut named: ProofSeats = parts
        .into_iter()
        .map(|part| {
            let filter = part.shard_filter.clone();
            (filter, part.epoch, part.seals, part.settles)
        })
        .collect();
    named.sort_unstable();
    named
}

/// A proof made: its member and seats.
#[cfg(test)]
type MadeProof = ([u8; 32], Arc<ProofSeats>);

/// Each proof made ([`note_proved`]), by member: tests see a proof made of
/// seats whose fake leaves fail to prove, the stamps going with it.
#[cfg(test)]
fn proofs_made() -> &'static Mutex<Vec<MadeProof>> {
    static MADE: OnceLock<Mutex<Vec<MadeProof>>> = OnceLock::new();
    MADE.get_or_init(Default::default)
}

/// Stamp `seats` proved now by one proof, whose stamps it returns.
fn note_proved(seats: &[PreparedSeat]) -> Stamped {
    static MAKING: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let by = StampedBy::Making(MAKING.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    let at = Instant::now();
    #[cfg(test)]
    if let (Some(seat), Ok(mut made)) = (seats.first(), proofs_made().lock()) {
        made.push((seat.member, Arc::new(named_seats(seats))));
    }
    if let Ok(mut proved) = proved().lock() {
        proved.retain(|_, stamps| {
            stamps.retain(|(at, _)| at.elapsed() < RECENTLY_PROVED);
            !stamps.is_empty()
        });
        for seat in seats {
            proved
                .entry((seat.member, seat.key()))
                .or_default()
                .push((at, by));
        }
    }
    Stamped {
        member: seats.first().map(|seat| seat.member).unwrap_or_default(),
        by,
        at,
        kept: false,
    }
}

/// Note that this node's transport gave up `member`'s proof `proof`
/// ([`proof_id`] of the bytes it was published as) unsettled: GLOBAL
/// refuses it whole, a seat beside the others settled or sealed already;
/// every archive refused it for good; a full retry queue dropped it; or a
/// later proof superseded it. The one call for each such path: the stamps
/// that proof set are taken back, and its seats' retries go at once, while
/// another proof's stamps of the same seats stay; stamped proved, each was
/// dropped for a minute, and one sent near its window's end missed it.
pub fn note_proof_abandoned(member: &[u8; 32], proof: &ProofId) {
    if let Ok(mut proved) = proved().lock() {
        take_back(&mut proved, member, StampedBy::Sent(*proof));
    }
}

/// A proof's stamps on its seats ([`note_proved`]), taken back unless it
/// was published ([`publish_stamped`]): one that failed, was dropped, left
/// every seat out or found them all claimed settles none, and its workers
/// send each again alone at once.
#[must_use = "dropped unpublished, it takes its stamps back"]
struct Stamped {
    member: [u8; 32],
    by: StampedBy,
    /// When its proof stamped its seats.
    at: Instant,
    kept: bool,
}

/// Publish `bytes`, the proof of the seats `carried` (the parts its
/// message names), whose job `stamped` its seats as it began: its stamps
/// are first keyed to the message ([`proof_id`]) and to those seats,
/// keeping their time, so a transport giving the message up takes back
/// exactly them ([`note_proof_abandoned`]). The one way a proof job
/// publishes: after stamping, the job may leave seats out or cut one to
/// its seal half ([`rebuilt`], [`claim_settlements`]), and a settlement
/// sent again goes as the bytes made before ([`resend_settlement`]);
/// keyed as queued, such stamps outlived the message given up (read,
/// 2026-11-23).
fn publish_stamped(mut stamped: Stamped, carried: &[SeatKey], bytes: Vec<u8>, publish: &Publish) {
    let sent = StampedBy::Sent(proof_id(&bytes));
    if let Ok(mut proved) = proved().lock() {
        take_back(&mut proved, &stamped.member, stamped.by);
        if stamped.at.elapsed() < RECENTLY_PROVED {
            for key in carried {
                let stamps = proved.entry((stamped.member, key.clone())).or_default();
                match stamps.iter_mut().find(|(_, by)| *by == sent) {
                    // The same bytes went out before: stamped from now.
                    Some((at, _)) => *at = (*at).max(stamped.at),
                    None => stamps.push((stamped.at, sent)),
                }
            }
        }
    }
    stamped.by = sent;
    stamped.kept = true;
    publish(bytes);
}

impl Drop for Stamped {
    fn drop(&mut self) {
        if self.kept {
            return;
        }
        if let Ok(mut proved) = proved().lock() {
            take_back(&mut proved, &self.member, self.by);
        }
    }
}

/// Whether a proof covering `seat` went out within [`RECENTLY_PROVED`] or
/// is on its way ([`Proving`]).
fn recently_proved(seat: &PreparedSeat) -> bool {
    let key = seat.key();
    let held = proving().lock().is_ok_and(|proving| {
        proving
            .keys()
            .any(|(member, held)| *member == seat.member && held.overlaps(&key))
    });
    held || proved().lock().is_ok_and(|proved| {
        proved.iter().any(|((member, proved_key), stamps)| {
            *member == seat.member
                && proved_key.overlaps(&key)
                && stamps.iter().any(|(at, _)| at.elapsed() < RECENTLY_PROVED)
        })
    })
}

/// Seats by member and part, each with the [`Proving`] holds on it.
type HeldSeats = HashMap<([u8; 32], SeatKey), usize>;

/// The seats proofs are being made of.
fn proving() -> &'static Mutex<HeldSeats> {
    static PROVING: OnceLock<Mutex<HeldSeats>> = OnceLock::new();
    PROVING.get_or_init(Default::default)
}

/// A proof's hold on its seats ([`recently_proved`]), taken under the lock
/// that removes its parts from their collection or gather and released when
/// the last proof job sharing it ends: published, failed or dropped. A part
/// sent again meanwhile is dropped, as the proof covers it. Taken only as
/// the proof was queued, a retry let in between proved its seat twice: four
/// archives refused the proof of two seats as one seat's duplicate, and the
/// other seat's resend came a frame after its window (devnet, 2026-11-22).
struct Proving {
    seats: Vec<([u8; 32], SeatKey)>,
    held: bool,
}

impl Proving {
    fn hold(seats: &[PreparedSeat]) -> Arc<Proving> {
        let seats: Vec<([u8; 32], SeatKey)> =
            seats.iter().map(|seat| (seat.member, seat.key())).collect();
        let held = proving().lock().is_ok_and(|mut proving| {
            for key in &seats {
                *proving.entry(key.clone()).or_default() += 1;
            }
            true
        });
        Arc::new(Proving { seats, held })
    }
}

impl Drop for Proving {
    fn drop(&mut self) {
        if !self.held {
            return;
        }
        if let Ok(mut proving) = proving().lock() {
            for key in &self.seats {
                if let Some(count) = proving.get_mut(key) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        proving.remove(key);
                    }
                }
            }
        }
    }
}

/// A member's parts being collected for one proof.
struct Collection {
    started: Instant,
    /// Parts its workers said are coming.
    announced: HashSet<SeatKey>,
    parts: Vec<PreparedSeat>,
    publish: Publish,
}

impl Collection {
    /// Prove it now: every announced part is in, once the others had time to
    /// announce theirs, or it waited long enough.
    fn due(&self, collect: Duration, max_wait: Duration) -> bool {
        let waited = self.started.elapsed();
        let complete = self
            .announced
            .iter()
            .all(|key| self.parts.iter().any(|part| &part.key() == key));
        (waited >= collect && complete) || waited >= max_wait
    }
}

fn collections() -> &'static Mutex<HashMap<[u8; 32], Collection>> {
    static COLLECTIONS: OnceLock<Mutex<HashMap<[u8; 32], Collection>>> = OnceLock::new();
    COLLECTIONS.get_or_init(Default::default)
}

/// A member's settlements sent alone, gathered for [`SETTLEMENT_GATHER`] to
/// prove together.
struct SettlementGather {
    parts: Vec<PreparedSeat>,
    publish: Publish,
}

fn settlement_gathers() -> &'static Mutex<HashMap<[u8; 32], SettlementGather>> {
    static GATHERS: OnceLock<Mutex<HashMap<[u8; 32], SettlementGather>>> = OnceLock::new();
    GATHERS.get_or_init(Default::default)
}
/// How a settlement goes in proofs beside the member's others: the most
/// seats such a proof may hold, its sends in proofs of that size, the
/// seats of the last such proof made of it, what the archives answered that
/// proof, and the GLOBAL frames its sends run behind where they would be had
/// none been held ([`count_held_sends`]).
#[derive(Debug, Clone, Copy)]
struct Batching {
    seats: usize,
    sends: u32,
    group: usize,
    heard: Heard,
    lag: u64,
}

impl Batching {
    /// A settlement with no bound yet, none of its proofs sent.
    const UNBOUND: Batching = Batching {
        seats: usize::MAX,
        sends: 0,
        group: usize::MAX,
        heard: Heard::MayHaveLanded,
        lag: 0,
    };
}

fn batching() -> &'static Mutex<HashMap<SettlementKey, Batching>> {
    static BATCHING: OnceLock<Mutex<HashMap<SettlementKey, Batching>>> = OnceLock::new();
    BATCHING.get_or_init(Default::default)
}

fn settlement_key(seat: &PreparedSeat) -> SettlementKey {
    (seat.member, seat.part.shard_filter.clone(), seat.part.epoch)
}

/// The most seats a proof carrying `seat`'s settlement may hold
/// ([`halve_settlement_proofs`]); no bound until one is set.
fn proof_seats(seat: &PreparedSeat) -> usize {
    batching()
        .lock()
        .ok()
        .and_then(|batching| batching.get(&settlement_key(seat)).map(|b| b.seats))
        .unwrap_or(usize::MAX)
}

/// Prove each of `keys`' settlements, `seats` of them proved together, in
/// proofs of at most half as many seats from now on: a proof of them was
/// larger than a message may be ([`SETTLEMENT_MESSAGE_BYTES`]).
fn halve_settlement_proofs(keys: &[SettlementKey], seats: usize) {
    let half = seats.div_ceil(2).max(1);
    if let Ok(mut batching) = batching().lock() {
        for key in keys {
            let entry = batching.entry(key.clone()).or_insert(Batching::UNBOUND);
            entry.seats = entry.seats.min(half);
            entry.sends = 0;
            // The halves are not counted: nothing to take back.
            entry.heard = Heard::MayHaveLanded;
        }
    }
}

/// Prove each of `keys`' settlements in a proof of its own from now on: a
/// proof of them together failed, so one of them may fail every proof it
/// is in.
fn stop_batching(keys: &[SettlementKey]) {
    if let Ok(mut batching) = batching().lock() {
        for key in keys {
            batching.insert(
                key.clone(),
                Batching {
                    seats: 1,
                    ..Batching::UNBOUND
                },
            );
        }
    }
}

/// What the archives answered a proof carrying a member's seats, as this
/// node's transport saw it ([`note_archive_answer`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveAnswer {
    /// An archive took it.
    Taken,
    /// Every archive that answered refused it for room (a full rank or a
    /// full share of held proofs), and no send failed in a way that may
    /// have landed it: GLOBAL never saw it.
    RefusedForRoom,
    /// No archive took it, but GLOBAL may have seen it: a send timed out
    /// or failed in a way that may have landed, an archive refused it for
    /// good, or no archive answered at all.
    Unknown,
}

/// What the archives answered the last proof made of a seat, so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Heard {
    /// Nothing yet.
    Nothing,
    /// Only refusals for room: GLOBAL never saw it.
    RoomOnly,
    /// An answer other than a refusal for room: GLOBAL may have seen it.
    MayHaveLanded,
}

impl Heard {
    /// Heard so far, then `answer`: one answer that may have landed the
    /// proof settles it; a refusal for room after it changes nothing.
    fn then(self, answer: ArchiveAnswer) -> Heard {
        match (self, answer) {
            (Heard::Nothing, ArchiveAnswer::RefusedForRoom) => Heard::RoomOnly,
            (heard, ArchiveAnswer::RefusedForRoom) => heard,
            (_, ArchiveAnswer::Taken | ArchiveAnswer::Unknown) => Heard::MayHaveLanded,
        }
    }
}

/// A seal sent again: what the archives answered its last proof, whether
/// that proof carried the member's other seals sent again
/// ([`seal_retry_proofs`]), and whether such a proof may have reached
/// GLOBAL, or failed to prove, this epoch ([`proved_alone`]).
#[derive(Debug, Clone, Copy)]
struct SealRetry {
    heard: Heard,
    gathered: bool,
    spent: bool,
}

/// The seals sent again, by member, shard and the epoch settled beside
/// them ([`note_archive_answer`]).
fn seal_retries() -> &'static Mutex<HashMap<SettlementKey, SealRetry>> {
    static RETRIES: OnceLock<Mutex<HashMap<SettlementKey, SealRetry>>> = OnceLock::new();
    RETRIES.get_or_init(Default::default)
}

/// The seal retries of the epochs up to two before `newest`.
fn seal_retries_since(
    newest: u64,
) -> Option<MutexGuard<'static, HashMap<SettlementKey, SealRetry>>> {
    let mut retries = seal_retries().lock().ok()?;
    retries.retain(|(_, _, e), _| e.saturating_add(2) >= newest);
    Some(retries)
}

/// A seal's part, not a settlement's: a seal sent again.
fn seal_only(seat: &PreparedSeat) -> bool {
    seat.part.seals && !seat.part.settles
}

/// Note a proof made of `seats`, seals sent again among them: nothing is
/// heard of it yet, and `gathered`, it carries several.
fn seal_proof_made(seats: &[PreparedSeat], gathered: bool) {
    let newest = seats.iter().map(|seat| seat.part.epoch).max().unwrap_or(0);
    if let Some(mut retries) = seal_retries_since(newest) {
        for seat in seats.iter().filter(|seat| seal_only(seat)) {
            let retry = retries.entry(settlement_key(seat)).or_insert(SealRetry {
                heard: Heard::Nothing,
                gathered: false,
                spent: false,
            });
            retry.heard = Heard::Nothing;
            retry.gathered = gathered;
        }
    }
}

/// A proof of `keys` beside others failed to prove, so one of them may
/// fail every proof it is in: each seal goes alone when sent again, and
/// one sent again with others ([`seal_retry_proofs`]) stays alone this
/// epoch.
fn seal_proof_failed(keys: &[SettlementKey]) {
    if let Ok(mut retries) = seal_retries().lock() {
        for key in keys {
            if let Some(retry) = retries.get_mut(key) {
                retry.spent |= retry.gathered;
                retry.heard = Heard::Nothing;
            }
        }
    }
}

/// Note what the archives answered a proof of `member`'s `seats` (shard,
/// epoch settled, seals, settles each). Each make of settlements proved
/// together counts one send toward halving them
/// ([`settlement_proofs_to_make`]); only a proof the archives refused for
/// room every time it was sent is taken back: GLOBAL never saw it. Any
/// other answer, or none, leaves it counted. A seal whose last proof was
/// refused for room every time goes with the member's other seals sent
/// again then ([`proved_alone`]); once such a proof of several may have
/// reached GLOBAL, each of its seals goes alone for the rest of its epoch.
/// A settlement an archive took is held from going again
/// ([`settlement_held`]).
pub fn note_archive_answer(
    member: &[u8; 32],
    seats: &[(Vec<u8>, u64, bool, bool)],
    answer: ArchiveAnswer,
) {
    if answer == ArchiveAnswer::Taken {
        note_settlements_taken(member, seats);
    }
    let newest = seats.iter().map(|seat| seat.1).max().unwrap_or(0);
    let several = seats.len() > 1;
    if let Some(mut retries) = seal_retries_since(newest) {
        for (filter, epoch, _, _) in seats.iter().filter(|seat| seat.2 && !seat.3) {
            let retry = retries
                .entry((*member, filter.clone(), *epoch))
                .or_insert(SealRetry {
                    heard: Heard::Nothing,
                    gathered: false,
                    spent: false,
                });
            retry.heard = retry.heard.then(answer);
            if retry.gathered && several && answer != ArchiveAnswer::RefusedForRoom {
                retry.spent = true;
            }
        }
    }
    if !several || !seats.iter().all(|seat| seat.3 && !seat.2) {
        return;
    }
    if let Ok(mut batching) = batching().lock() {
        for (filter, epoch, _, _) in seats {
            let Some(entry) = batching.get_mut(&(*member, filter.clone(), *epoch)) else {
                continue;
            };
            let heard = entry.heard.then(answer);
            match (entry.heard, heard) {
                (Heard::Nothing, Heard::RoomOnly) => entry.sends = entry.sends.saturating_sub(1),
                (Heard::RoomOnly, Heard::MayHaveLanded) => {
                    entry.sends = entry.sends.saturating_add(1)
                }
                _ => {}
            }
            entry.heard = heard;
        }
    }
}

/// Whether `seat`, a part sent again, is proved alone: one whose earlier
/// proof GLOBAL may have refused. A seal whose last proof every archive
/// refused for room every time was never seen by GLOBAL, so it is proved
/// with the member's other seals sent again then ([`gather_seals`]);
/// alone, each took a proof's room in archives already full. Not after a
/// proof of it with others may have reached GLOBAL or failed to prove this
/// epoch: should one of them fail every proof, it would hold the others
/// back at each retry (mainnet seals retry every 48 frames).
fn proved_alone(seat: &PreparedSeat) -> bool {
    seat.solo
        && !(seal_only(seat)
            && seal_retries().lock().is_ok_and(|retries| {
                retries
                    .get(&settlement_key(seat))
                    .is_some_and(|retry| retry.heard == Heard::RoomOnly && !retry.spent)
            }))
}

/// The proofs to make of a member's seals sent again together
/// ([`gather_seals`]): in [`chunks_why`], as a collection's.
fn seal_retry_proofs(mut parts: Vec<PreparedSeat>) -> Vec<Vec<PreparedSeat>> {
    for part in &mut parts {
        part.solo = false;
    }
    let (member, due) = (parts.first().map(|seat| seat.member), parts.len());
    let (proofs, alone) = chunks_why(parts, chunk_leaves(), chunk_bytes());
    if let Some(member) = member {
        log_batching("seals sent again", &member, due, &seats_in(&proofs), alone);
    }
    for proof in &proofs {
        seal_proof_made(proof, proof.len() > 1);
    }
    proofs
}

/// The proofs to make of a member's settlements sent alone together: those
/// on persistent storage's schedule that may still share a proof
/// ([`proof_seats`]) in [`chunks_why`], one epoch each, ordered by epoch and
/// shard so that sent again unchanged they make the same proof
/// ([`reuse_settlement_proof`]); the others one each, as before persistent
/// storage. Each proof of several counts a send of each of its
/// settlements, taken back if every archive refused it for room each time
/// ([`note_archive_answer`]); a group sent [`BATCHED_SETTLEMENT_SENDS`]
/// times goes in proofs of half as many seats. Logs the decision
/// ([`log_batching`]).
fn settlement_proofs_to_make(parts: Vec<PreparedSeat>) -> Vec<Vec<PreparedSeat>> {
    let (member, due) = (parts.first().map(|seat| seat.member), parts.len());
    let (proofs, alone) = plan_settlements(parts);
    if let Some(member) = member {
        log_batching(
            "settlements sent alone",
            &member,
            due,
            &seats_in(&proofs),
            alone,
        );
    }
    proofs
}

/// [`settlement_proofs_to_make`], and why each proof of one seat went alone.
fn plan_settlements(mut parts: Vec<PreparedSeat>) -> (Vec<Vec<PreparedSeat>>, Alone) {
    parts.sort_by(|a, b| {
        (a.part.epoch, &a.part.shard_filter).cmp(&(b.part.epoch, &b.part.shard_filter))
    });
    let newest = parts.iter().map(|seat| seat.part.epoch).max().unwrap_or(0);
    if let Ok(mut batching) = batching().lock() {
        batching.retain(|(_, _, e), _| e.saturating_add(1) >= newest);
        for seat in &parts {
            let Some(entry) = batching.get_mut(&settlement_key(seat)) else {
                continue;
            };
            if entry.sends >= BATCHED_SETTLEMENT_SENDS {
                entry.seats = entry.seats.min(entry.group.div_ceil(2).max(1));
                // Sends a hold skipped past the count are of the halves.
                entry.sends -= BATCHED_SETTLEMENT_SENDS;
            }
        }
    }
    let (together, apart): (Vec<PreparedSeat>, Vec<PreparedSeat>) = parts
        .into_iter()
        .partition(|seat| settles_only_persistent(seat) && proof_seats(seat) > 1);
    let only = together.len() + apart.len() == 1;
    let (mut proofs, mut alone) = chunks_why(together, chunk_leaves(), chunk_bytes());
    for seat in &apart {
        if only {
            alone.only += 1;
        } else if !settles_only_persistent(seat) {
            alone.unscheduled += 1;
        } else {
            alone.bound += 1;
        }
    }
    if let Ok(mut batching) = batching().lock() {
        for proof in proofs.iter().filter(|proof| proof.len() > 1) {
            for seat in proof {
                let entry = batching
                    .entry(settlement_key(seat))
                    .or_insert(Batching::UNBOUND);
                entry.sends = entry.sends.saturating_add(1);
                entry.group = proof.len();
                entry.heard = Heard::Nothing;
            }
        }
    }
    proofs.extend(apart.into_iter().map(|seat| vec![seat]));
    (proofs, alone)
}

/// Gather `seat`, a settlement sent alone, with the member's others sent
/// within [`SETTLEMENT_GATHER`], then prove them
/// ([`settlement_proofs_to_make`]): at a settlement window's opening every
/// seat of every member falls owed, and each settlement proved alone took
/// about 0.66 MB of GLOBAL's 4 MiB a frame, so archives refused them for 10
/// to 25 minutes (mainnet, 2026-11-09). A part sent again replaces the one
/// gathered for its seat.
fn gather_settlement(seat: PreparedSeat, publish: Publish) {
    gather(
        settlement_gathers(),
        seat,
        publish,
        settlement_proofs_to_make,
    );
}

/// Each member's seals sent again, gathered ([`gather_seals`]).
fn seal_gathers() -> &'static Mutex<HashMap<[u8; 32], SettlementGather>> {
    static GATHERS: OnceLock<Mutex<HashMap<[u8; 32], SettlementGather>>> = OnceLock::new();
    GATHERS.get_or_init(Default::default)
}

/// Gather `seat`, a seal sent again whose last proof every archive refused
/// for room, with the member's others sent within [`SETTLEMENT_GATHER`]
/// (its workers' retry clocks run from one proof's publication), then
/// prove them ([`seal_retry_proofs`]).
fn gather_seals(seat: PreparedSeat, publish: Publish) {
    gather(seal_gathers(), seat, publish, seal_retry_proofs);
}

/// Gather `seat` in `gathers` with the member's others sent within
/// [`SETTLEMENT_GATHER`], then prove them in the proofs `plan` makes of
/// them. A part sent again replaces the one gathered for its seat.
fn gather(
    gathers: &'static Mutex<HashMap<[u8; 32], SettlementGather>>,
    seat: PreparedSeat,
    publish: Publish,
    plan: fn(Vec<PreparedSeat>) -> Vec<Vec<PreparedSeat>>,
) {
    let member = seat.member;
    let start = {
        let Ok(mut gathers) = gathers.lock() else {
            prove_and_publish(vec![seat], publish);
            return;
        };
        // A seal sent again while the gather that took it is being proved:
        // read under the lock the gather's proof takes its hold in.
        if seat.part.seals && recently_proved(&seat) {
            tracing::debug!(member = %hex::encode(seat.member), shard = %hex::encode(&seat.part.shard_filter),
                "storage epoch proof part retried while its proof may still be on its way; dropped");
            return;
        }
        let start = !gathers.contains_key(&member);
        let gather = gathers.entry(member).or_insert_with(|| SettlementGather {
            parts: Vec::new(),
            publish: publish.clone(),
        });
        gather.publish = publish;
        gather.parts.retain(|part| {
            part.part.shard_filter != seat.part.shard_filter || part.part.epoch != seat.part.epoch
        });
        gather.parts.push(seat);
        start
    };
    if start {
        std::thread::Builder::new()
            .name("settle-gather".into())
            .spawn(move || {
                std::thread::sleep(SETTLEMENT_GATHER);
                let Some((gather, held)) = gathers.lock().ok().and_then(|mut gathers| {
                    let gather = gathers.remove(&member)?;
                    let held = Proving::hold(&gather.parts);
                    Some((gather, held))
                }) else {
                    return;
                };
                for proof in plan(gather.parts) {
                    prove_held(proof, gather.publish.clone(), held.clone());
                }
            })
            .expect("spawn a storage settlement gather thread");
    }
}

/// Take a worker's `message` about a seat's part, proving the member's
/// collection with `publish` as its destination once it is due. A part sent
/// again replaces the one collected for its shard; a solo part is proved
/// alone at once, replacing any collected copy. A settlement sent alone is
/// proved within [`SETTLEMENT_GATHER`], with the member's other settlements
/// sent alone then ([`gather_settlement`]), even while a collection waits
/// for its seat's part, which then goes without it ([`claim_settlements`]);
/// one an archive took is dropped while held ([`settlement_held`]).
pub fn deliver(message: SeatMessage, publish: Publish) {
    let (member, start) = {
        let Ok(mut collections) = collections().lock() else {
            return;
        };
        match message {
            SeatMessage::Part(seat) if seat.solo => {
                if seat.part.settles && !seat.part.seals {
                    drop(collections);
                    if handed_settlement_held(&seat) {
                        return;
                    }
                    gather_settlement(seat, publish);
                    return;
                }
                let key = seat.key();
                if collections
                    .get(&seat.member)
                    .is_some_and(|c| c.announced.iter().any(|k| k.overlaps(&key)))
                {
                    // Its first part has not been proved yet: that proof
                    // covers it.
                    return;
                }
                // Read, and the part held ([`Proving`]), under the lock a
                // collection's proof takes its hold in ([`watch`]): held
                // only as its proof was queued, a copy sent again meanwhile
                // was proved beside it.
                let held =
                    (!recently_proved(&seat)).then(|| Proving::hold(std::slice::from_ref(&seat)));
                drop(collections);
                let Some(held) = held else {
                    tracing::debug!(member = %hex::encode(seat.member), shard = %hex::encode(&seat.part.shard_filter),
                        "storage epoch proof part retried while its proof may still be on its way; dropped");
                    return;
                };
                if proved_alone(&seat) {
                    seal_proof_made(std::slice::from_ref(&seat), false);
                    let alone = Alone {
                        solo: 1,
                        ..Alone::default()
                    };
                    log_batching("part sent alone", &seat.member, 1, &[1], alone);
                    prove_held(vec![seat], publish, held);
                } else {
                    // A gather takes its own hold, under its lock.
                    drop(held);
                    gather_seals(seat, publish);
                }
                return;
            }
            SeatMessage::Withdraw(member, key) => {
                if let Some(collection) = collections.get_mut(&member) {
                    collection.announced.remove(&key);
                }
                return;
            }
            SeatMessage::Announce(member, key) => {
                let start = !collections.contains_key(&member);
                let collection = collections.entry(member).or_insert_with(|| Collection {
                    started: Instant::now(),
                    announced: HashSet::new(),
                    parts: Vec::new(),
                    publish: publish.clone(),
                });
                collection.publish = publish;
                collection.announced.insert(key);
                (member, start)
            }
            SeatMessage::Part(seat) => {
                let member = seat.member;
                let start = !collections.contains_key(&member);
                let collection = collections.entry(member).or_insert_with(|| Collection {
                    started: Instant::now(),
                    announced: HashSet::new(),
                    parts: Vec::new(),
                    publish: publish.clone(),
                });
                collection.publish = publish;
                collection.parts.retain(|part| part.key() != seat.key());
                collection.announced.insert(seat.key());
                collection.parts.push(seat);
                (member, start)
            }
        }
    };
    if start {
        std::thread::Builder::new()
            .name("epoch-batch".into())
            .spawn(move || watch(member))
            .expect("spawn a storage epoch batch thread");
    }
}

/// `parts` with each seat's seal and settlement, prepared in jobs of their
/// own ([`part_jobs`]) and collected together, joined into one part
/// ([`PreparedSeat::join`]) where the first of them was: a proof lists each
/// shard once, so apart they would take a proof each. A part sent alone
/// (`solo`) is never joined.
fn join_halves(parts: Vec<PreparedSeat>) -> Vec<PreparedSeat> {
    let mut out: Vec<PreparedSeat> = Vec::with_capacity(parts.len());
    for part in parts {
        let partner = (!part.solo && part.part.seals != part.part.settles)
            .then(|| {
                out.iter().position(|held| {
                    !held.solo
                        && held.member == part.member
                        && held.part.shard_filter == part.part.shard_filter
                        && held.part.epoch == part.part.epoch
                        && held.part.seals == part.part.settles
                        && held.part.settles == part.part.seals
                })
            })
            .flatten();
        let Some(at) = partner else {
            out.push(part);
            continue;
        };
        let held = out.remove(at);
        let (seal, settle) = if held.part.seals {
            (held, part)
        } else {
            (part, held)
        };
        if let Some(joined) = PreparedSeat::join(Some(seal), Some(settle)) {
            out.insert(at, joined);
        }
    }
    out
}

/// Wait for `member`'s collection to come due, then prove it.
fn watch(member: [u8; 32]) {
    let (collect, max_wait) = (
        Duration::from_secs(collect_secs()),
        Duration::from_secs(max_wait_secs()),
    );
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let Ok(mut collections) = collections().lock() else {
            return;
        };
        let Some(collection) = collections.get(&member) else {
            return;
        };
        if collection.parts.is_empty()
            && collection.announced.is_empty()
            && collection.started.elapsed() >= collect
        {
            collections.remove(&member);
            return;
        }
        if !collection.due(collect, max_wait) {
            continue;
        }
        let collection = collections.remove(&member).expect("present");
        let held = Proving::hold(&collection.parts);
        drop(collections);
        let missing: Vec<String> = collection
            .announced
            .iter()
            .filter(|key| !collection.parts.iter().any(|part| &part.key() == *key))
            .map(|key| hex::encode(&key.filter))
            .collect();
        if !missing.is_empty() {
            warn!(member = %hex::encode(member), waited_secs = collection.started.elapsed().as_secs(), missing = ?missing,
                "storage epoch proof: proving without parts announced but not prepared in time");
        }
        if collection.parts.is_empty() {
            return;
        }
        let parts = join_halves(collection.parts);
        let due = parts.len();
        let (proofs, alone) = chunks_why(parts, chunk_leaves(), chunk_bytes());
        log_batching("collection", &member, due, &seats_in(&proofs), alone);
        for chunk in proofs {
            prove_held(chunk, collection.publish.clone(), held.clone());
        }
        return;
    }
}

/// Bytes proving holds per sealed leaf, and at least, for proofs before
/// persistent storage holds ([`proof_reservation`]).
const PROVING_BYTES_PER_SEALED_LEAF: u64 = 400 << 20;

/// Which halves a part carries, for its log line: `frames` counts only the
/// settling half, so a part that seals alone logs `frames=0`.
pub fn part_name(seals: bool, settles: bool) -> &'static str {
    match (seals, settles) {
        (true, true) => "seal+settle",
        (true, false) => "seal",
        (false, true) => "settle",
        (false, false) => "none",
    }
}

/// Proofs that began and did not finish (the job unwound), since the
/// process started.
static ABANDONED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Warns, when dropped before [`ProofWatch::finish`], that a member's epoch
/// proof began and did not end: the log otherwise shows the proof's start
/// and nothing after it, whatever interrupted it.
struct ProofWatch {
    member: String,
    seats: usize,
    shards: Vec<String>,
    started: Instant,
    finished: bool,
}

impl ProofWatch {
    fn finish(&mut self) {
        self.finished = true;
    }
}

impl Drop for ProofWatch {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        ABANDONED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        warn!(member = %self.member, seats = self.seats, shards = ?self.shards,
            seconds = self.started.elapsed().as_secs_f64(),
            "storage epoch proof started but did not finish: the node was stopping or the proving job \
             unwound; its seats' workers send each part again, alone");
    }
}

/// The lane of settlements proved alone.
const SETTLEMENT_LANE: &[u8] = b"epoch proofs: settlements alone";

/// Whether `seats` prove on persistent storage's schedule: each settles an
/// epoch where it holds (`quil_types::consensus::persistent_storage_at`).
/// Before it, a node's epoch proofs run in turn in one lane and reserve
/// [`PROVING_BYTES_PER_SEALED_LEAF`], as they were measured.
fn persistent_schedule(seats: &[PreparedSeat]) -> bool {
    !seats.is_empty()
        && seats
            .iter()
            .all(|seat| quil_types::consensus::persistent_storage_at(seat.claim.settle_epoch))
}

/// The lane `seats` prove in ([`prove_and_publish`]): settlements alone in
/// [`SETTLEMENT_LANE`], others in `crate::storage_jobs::EPOCH_PROOF_LANE`,
/// one proof at a time each. On persistent storage's schedule each
/// member, shard and epoch gets a lane of its own, so independent chunks
/// run side by side while overlapping parts keep one lane; settlements
/// alone take one lane per member and epoch, since proofs of different sets
/// of them share seats ([`settlement_proofs_to_make`]), and two proofs
/// carrying one seat's settlement at once make GLOBAL refuse one of them
/// whole, with every other seat in it.
fn proof_lane(seats: &[PreparedSeat], alone: bool, persistent: bool) -> Vec<u8> {
    let mut lane = if alone {
        SETTLEMENT_LANE.to_vec()
    } else {
        crate::storage_jobs::EPOCH_PROOF_LANE.to_vec()
    };
    if !persistent {
        return lane;
    }
    if alone {
        let mut epochs: Vec<([u8; 32], u64)> = seats
            .iter()
            .map(|seat| (seat.member, seat.part.epoch))
            .collect();
        epochs.sort_unstable();
        epochs.dedup();
        for (member, epoch) in epochs {
            lane.extend_from_slice(&member);
            lane.extend_from_slice(&epoch.to_be_bytes());
        }
        return lane;
    }
    for seat in seats {
        lane.extend_from_slice(&seat.member);
        lane.extend_from_slice(&(seat.part.shard_filter.len() as u64).to_be_bytes());
        lane.extend_from_slice(&seat.part.shard_filter);
        lane.extend_from_slice(&seat.part.epoch.to_be_bytes());
        lane.extend_from_slice(&seat.claim.seal_epoch.to_be_bytes());
        lane.extend_from_slice(&[u8::from(seat.part.seals), u8::from(seat.part.settles)]);
    }
    lane
}

/// The memory proving `seats` reserves: on persistent storage's schedule
/// what its AIR takes ([`proving_bytes`]); before it, four times the native
/// parts' bytes plus [`PROVING_BYTES_PER_SEALED_LEAF`] per leaf sealed
/// without a sector, at least one when the proof seals or settles any.
fn proof_reservation(seats: &[PreparedSeat], persistent: bool) -> Result<u64> {
    if persistent {
        return proving_bytes(seats);
    }
    let old_leaves = seats
        .iter()
        .flat_map(|seat| &seat.claim.seals)
        .filter(|leaf| leaf.persistent.is_none())
        .count() as u64;
    let old_work = old_leaves > 0 || seats.iter().any(|seat| seat.part.settles);
    let native_bytes = seats
        .iter()
        .map(|seat| seat.part_bytes() as u64)
        .sum::<u64>()
        .saturating_mul(4);
    let old_bytes = if old_work {
        PROVING_BYTES_PER_SEALED_LEAF.saturating_mul(old_leaves.max(1))
    } else {
        16 << 20
    };
    Ok(native_bytes.saturating_add(old_bytes))
}

/// Prove `seats` as a storage job (`crate::storage_jobs`), once the memory
/// proving takes is free, and publish the proof, each seat's settlement once
/// ([`claim_settlements`]). A settlement sent alone seals nothing: it goes
/// in a lane of its own, never behind the member's sealing proofs. Its
/// memory waits until its window closes at most, and near that end it may
/// start alone on the host (`crate::storage_snapshot::settlement_memory_in`);
/// so does that of any proof of settlements only on persistent storage's
/// schedule, and that of a proof with a part that seals, until its latest
/// part's window closes (`crate::storage_snapshot::seal_memory_in`).
fn prove_and_publish(seats: Vec<PreparedSeat>, publish: Publish) {
    let held = Proving::hold(&seats);
    prove_held(seats, publish, held);
}

/// [`prove_and_publish`], `held` ([`Proving`]) until its job ends.
fn prove_held(seats: Vec<PreparedSeat>, publish: Publish, held: Arc<Proving>) {
    prove_held_in(crate::storage_jobs::admission(), seats, publish, held);
}

/// [`prove_held`], its memory reserved from `admission`.
fn prove_held_in(
    admission: &'static crate::storage_jobs::Admission,
    seats: Vec<PreparedSeat>,
    publish: Publish,
    held: Arc<Proving>,
) {
    let stamped = note_proved(&seats);
    let alone = seats
        .iter()
        .all(|seat| seat.solo && seat.part.settles && !seat.part.seals);
    let persistent = persistent_schedule(&seats);
    let lane = proof_lane(&seats, alone, persistent);
    // Its latest epoch names its waits.
    let epoch = seats.iter().map(|seat| seat.part.epoch).max();
    crate::storage_jobs::spawn_in_epoch(&lane, "member epoch proof", epoch, move || {
        let _held = held;
        // Dropped before the hold, unpublished, it takes its stamps back.
        let stamped = stamped;
        // Queued in its lane, or sent again, a proof leaves out what would
        // make GLOBAL refuse it whole.
        let Some(seats) = rebuilt(seats, &publish) else {
            return Ok(());
        };
        // Sent again from the same part, a settlement alone goes as the
        // proof made of it before: nothing is proved again.
        if let Some(bytes) = alone.then(|| resend_settlement(&seats)).flatten() {
            let carried: Vec<SeatKey> = seats.iter().map(PreparedSeat::key).collect();
            publish_stamped(stamped, &carried, bytes.to_vec(), &publish);
            return Ok(());
        }
        let bytes = proof_reservation(&seats, persistent)?;
        let settles_only = seats
            .iter()
            .all(|seat| seat.part.settles && !seat.part.seals);
        // Its latest epoch's window closes last: GLOBAL refuses every
        // settlement and seal it carries from then.
        let epoch = seats.iter().map(|seat| seat.part.epoch).max().unwrap_or(0);
        let memory = if alone || (persistent && settles_only) {
            crate::storage_snapshot::settlement_memory_in(admission, bytes, epoch)
        } else {
            crate::storage_snapshot::seal_memory_in(admission, bytes, epoch)
        };
        let Some(_memory) = memory else {
            // Unpublished, its stamps go back as it drops.
            return Ok(());
        };
        // Memory may have taken a while: GLOBAL may have settled more.
        let Some(seats) = rebuilt(seats, &publish) else {
            return Ok(());
        };
        let (seats, claimed) = claim_settlements(seats);
        if seats.is_empty() {
            // Claimed by a proof on its way, which covers them with stamps
            // of its own: kept, these outlived that proof given up (read,
            // 2026-11-23).
            return Ok(());
        }
        let kept = alone.then(|| parts_digest(&seats));
        let started = Instant::now();
        let member = seats
            .first()
            .map(|seat| hex::encode(seat.member))
            .unwrap_or_default();
        let (count, sealed) = (
            seats.len(),
            seats
                .iter()
                .map(|seat| seat.claim.seals.len())
                .sum::<usize>(),
        );
        let shards: Vec<String> = seats
            .iter()
            .map(|seat| hex::encode(&seat.part.shard_filter))
            .collect();
        let proved: Vec<SettlementKey> = seats
            .iter()
            .map(|seat| (seat.member, seat.part.shard_filter.clone(), seat.part.epoch))
            .collect();
        info!(member, seats = count, sealed_leaves = sealed, shards = ?shards,
            "proving storage epoch proof over the collected seats");
        let mut watch = ProofWatch {
            member: member.clone(),
            seats: count,
            shards: shards.clone(),
            started,
            finished: false,
        };
        // Settlements proved together, kept to prove again as halves should
        // their message be too large to send.
        let together =
            (count > 1 && seats.iter().all(settles_only_persistent)).then(|| seats.clone());
        let alone_key = alone_in(&seats);
        let carried: Vec<SeatKey> = seats.iter().map(PreparedSeat::key).collect();
        let proof = prove(seats);
        watch.finish();
        match proof {
            Ok(bytes) if together.is_some() && bytes.len() > settlement_message_bytes() => {
                release_settlements(&claimed);
                halve_settlement_proofs(&proved, count);
                let mut first = together.unwrap_or_default();
                let second = first.split_off(count.div_ceil(2));
                info!(member, seats = count, bytes = bytes.len(), most = settlement_message_bytes(),
                    seconds = started.elapsed().as_secs_f64(), shards = ?shards,
                    "storage settlements proved together exceed the size archives assume of a proof's message; \
                     not sent, proved again as two halves");
                prove_and_publish(first, publish.clone());
                prove_and_publish(second, publish);
                Ok(())
            }
            Ok(bytes) => {
                info!(member, seats = count, sealed_leaves = sealed, bytes = bytes.len(),
                    seconds = started.elapsed().as_secs_f64(), shards = ?shards, "submitting storage epoch proof");
                if let Some(parts) = kept {
                    keep_settlement_proof(parts, &proved, &bytes);
                }
                publish_stamped(stamped, &carried, bytes, &publish);
                if let Some(key) = alone_key {
                    note_published_alone(key);
                }
                // Its workers' retry clocks run from now (in this process:
                // thread workers), not from their parts' claims.
                for (member, shard, epoch) in &proved {
                    crate::storage_snapshot::note_epoch_proof_published(member, shard, *epoch);
                }
                Ok(())
            }
            Err(error) => {
                release_settlements(&claimed);
                if alone && count > 1 {
                    stop_batching(&proved);
                }
                if count > 1 {
                    seal_proof_failed(&proved);
                }
                warn!(member, seats = count, %error, shards = ?shards,
                    "storage epoch proof over the collected seats failed; their workers send each again alone");
                Err(error)
            }
        }
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_small_hosts_legacy_batches_shrink_without_fragmenting_native_seals() {
        assert_eq!(super::memory_leaf_limit(24, false, true), 2);
        assert_eq!(super::memory_leaf_limit(1, false, true), 1);
        assert_eq!(super::memory_leaf_limit(24, true, true), 24);
        assert_eq!(super::memory_leaf_limit(24, false, false), 24);
    }
    use super::*;
    use quil_execution::global_intrinsic::storage_epoch_proof::SealedLeaf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn seat(shard: u8, sealed: usize, solo: bool) -> PreparedSeat {
        let leaf = SealedLeaf {
            persistent: None,
            leaf_id: vec![shard],
            n: 4,
            registered: quil_crypto::storage_proof::Registered {
                comm_d: [0; 32],
                comm_c: [0; 32],
                comm_r: [0; 32],
            },
            beacon: Vec::new(),
        };
        PreparedSeat {
            member: [1; 32],
            part: SeatProof {
                shard_filter: vec![shard],
                seals: sealed > 0,
                settles: sealed == 0,
                ..Default::default()
            },
            claim: SeatClaim {
                seals: vec![leaf; sealed],
                ..Default::default()
            },
            witness: SeatWitness {
                certificates: Vec::new(),
                seals: Vec::new(),
                opened: Vec::new(),
            },
            solo,
        }
    }

    /// A part sealing and settling, with a frame and a held leaf.
    fn sealing_and_settling(shard: u8) -> PreparedSeat {
        let mut part = seat(shard, 2, false);
        part.part.settles = true;
        part.part.epoch = 5;
        part.claim.seal_epoch = 7;
        part.claim.settle_epoch = 5;
        let frame = epoch_proof::CommittedFrame {
            frame_number: 40,
            rho_n: [2; 32],
            root: [3; 32],
        };
        part.part.frames = vec![frame.clone()];
        part.claim.frames = vec![frame];
        part.claim.held = vec![HeldLeaf {
            leaf_id: vec![shard, 1],
            n: 4,
            comm_r: [4; 32],
        }];
        part
    }

    #[test]
    fn a_part_is_named_by_the_halves_it_carries() {
        assert_eq!(part_name(true, true), "seal+settle");
        assert_eq!(part_name(true, false), "seal");
        assert_eq!(part_name(false, true), "settle");
        assert_eq!(part_name(false, false), "none");
    }

    #[test]
    fn a_proof_that_began_and_did_not_finish_is_counted_as_abandoned() {
        let watch = || ProofWatch {
            member: String::new(),
            seats: 1,
            shards: Vec::new(),
            started: Instant::now(),
            finished: false,
        };
        let before = ABANDONED.load(std::sync::atomic::Ordering::Relaxed);
        let mut done = watch();
        done.finish();
        drop(done);
        assert_eq!(
            ABANDONED.load(std::sync::atomic::Ordering::Relaxed),
            before,
            "a finished proof is not counted"
        );
        drop(watch());
        assert_eq!(
            ABANDONED.load(std::sync::atomic::Ordering::Relaxed),
            before + 1,
            "an unfinished proof is counted"
        );
    }

    /// The settling half of a part sealing and settling `shard`, settling
    /// `epoch`.
    fn settling(shard: u8, epoch: u64, solo: bool) -> PreparedSeat {
        let (_, part) = sealing_and_settling(shard).halves();
        let mut part = part.unwrap();
        part.solo = solo;
        part.part.epoch = epoch;
        part.claim.settle_epoch = epoch;
        part
    }

    /// The registry-view wait's edges: the last view and the last frame it
    /// holds at, the first it ends at, a view not yet pulled, a registry not
    /// pulled, and frames outside the window.
    #[test]
    fn a_settlement_view_wait_ends_at_its_window_start_and_closing_frames() {
        use ViewWait::{Before, Held, Overrun, Synced};
        let epoch = 5;
        let (from, until) =
            quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
        let closing = until - settle_closing_frames();
        let at = from + 1;
        // The last view short of the start, the first at it; no view yet;
        // no pull; the last frame before closing, the first closing frame;
        // the frames on either side of the window.
        for (frame, pulled, view, want) in [
            (at, true, Some(from - 1), Held),
            (at, true, Some(from), Synced),
            (at, true, None, Held),
            (at, false, None, Synced),
            (closing - 1, true, Some(from - 1), Held),
            (closing, true, Some(from - 1), Overrun),
            (closing, true, None, Overrun),
            (from - 1, true, None, Before),
            (from - 1, true, Some(from), Synced),
            (until, true, None, Synced),
        ] {
            assert_eq!(
                settlement_view_wait(epoch, frame, pulled, view),
                want,
                "VIEW-WAIT at frame {frame} (window {from}..{until}, closing from {closing}), \
                 pulled {pulled}, view {view:?}"
            );
        }
    }

    /// A waiting settlement asks for an early pull only while the committed
    /// view is short of its window's start. Once the committed view reaches
    /// it, a pull already did and the registry's refresh from that pull is
    /// awaited: no pull is asked, and the wait's line says so. Where this
    /// process takes no early pulls, the line names the periodic pull.
    #[test]
    fn a_settlement_wait_asks_a_pull_only_while_the_committed_view_is_short() {
        use crate::global_view_refresh::{Reason, ViewRefresh};
        let epoch = 5;
        let (from, _) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
        for (key, committed, enabled, asked, awaits) in [
            (1u8, from - 1, true, true, "an early registry pull is asked"),
            (2, from, true, false, "refresh from that pull is awaited"),
            (3, from - 1, false, false, "next periodic registry pull"),
        ] {
            let refresh = ViewRefresh::default();
            if enabled {
                refresh.enable(quil_types::consensus::epoch_length_frames());
            }
            refresh.note_registry_pulled();
            refresh.note_registry_view(from - 1);
            refresh.settle(committed);
            let lines = Arc::new(Mutex::new(Vec::new()));
            let subscriber = {
                let lines = lines.clone();
                tracing_subscriber::fmt()
                    .with_max_level(tracing::Level::INFO)
                    .with_ansi(false)
                    .with_writer(move || LineSink(lines.clone()))
                    .finish()
            };
            let ready = tracing::subscriber::with_default(subscriber, || {
                settlement_view_ready(
                    &[key; 32],
                    &[0x5A; 35],
                    epoch,
                    from + 1,
                    refresh.registry_view(),
                    &refresh,
                )
            });
            let logged = String::from_utf8_lossy(&lines.lock().unwrap()).into_owned();
            assert!(
                !ready,
                "premise: the settlement waits (view {}, window start {from})",
                from - 1
            );
            assert_eq!(
                refresh.requested(Reason::StorageRecordAwaited).is_some(),
                asked,
                "WAIT-ASK: committed view {committed}, window start {from}, early pulls {enabled}"
            );
            assert!(
                logged.contains("storage settlement waits for this node's registry view")
                    && logged.contains(awaits),
                "WAIT-LINE: committed view {committed}, early pulls {enabled}, want {awaits:?}: {logged}"
            );
        }
    }

    /// The frame a seat's check runs at can fall back below the window's
    /// start after a wait began (a devnet saw it in every seat-epoch):
    /// that frame leaves the wait alone. With the view short throughout,
    /// one wait line and no end; the view reaching the start ends it,
    /// counting from the frame it began at.
    #[test]
    fn a_frame_falling_back_before_its_window_leaves_a_settlement_wait_alone() {
        use crate::global_view_refresh::ViewRefresh;
        let epoch = 5;
        let (from, _) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
        let (member, filter) = ([0xB4; 32], [0x5B; 35]);
        let refresh = ViewRefresh::default();
        refresh.note_registry_pulled();
        refresh.note_registry_view(from - 1);
        let lines = Arc::new(Mutex::new(Vec::new()));
        let subscriber = {
            let lines = lines.clone();
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::INFO)
                .with_ansi(false)
                .with_writer(move || LineSink(lines.clone()))
                .finish()
        };
        let logged = || String::from_utf8_lossy(&lines.lock().unwrap()).into_owned();
        let waits = "storage settlement waits for this node's registry view";
        let goes = "storage settlement goes";
        tracing::subscriber::with_default(subscriber, || {
            let ready = |frame: u64| {
                settlement_view_ready(
                    &member,
                    &filter,
                    epoch,
                    frame,
                    refresh.registry_view(),
                    &refresh,
                )
            };
            assert!(
                !ready(from + 3),
                "premise: the settlement waits at {}",
                from + 3
            );
            ready(from - 1);
            assert!(
                !ready(from + 4),
                "FELL-BACK-SENT: the view {} is short of the window start {from}",
                from - 1
            );
            let seen = logged();
            assert!(
                seen.matches(waits).count() == 1 && !seen.contains(goes),
                "FELL-BACK-ENDED: frames {}, {}, {} with the view {} short of {from}: \
                 want one wait line and no end: {seen}",
                from + 3,
                from - 1,
                from + 4,
                from - 1
            );
            refresh.note_registry_view(from);
            assert!(
                ready(from + 6),
                "premise: the view reached the window start"
            );
        });
        let seen = logged();
        assert!(
            seen.matches(goes).count() == 1 && seen.contains("waited_frames=3"),
            "FELL-BACK-RESTARTED: the wait began at {}, ended at {}: {seen}",
            from + 3,
            from + 6
        );
    }

    /// Collects a test's log lines.
    struct LineSink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LineSink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Once persistent storage holds, a member's settlements of one epoch go
    /// in one proof, collected or sent alone: each alone took about 0.66 MB
    /// of GLOBAL's 4 MiB a frame, and at a settlement window's opening
    /// archives refused them for 10 to 25 minutes (mainnet, 2026-11-09). A
    /// part that seals and settles still proves alone, and a settlement of
    /// another epoch apart. Each proof has a reservation.
    #[test]
    fn due_settlements_of_one_epoch_share_a_proof_once_persistent_storage_holds() {
        let mut joint = sealing_and_settling(15);
        joint.part.epoch = 1500;
        joint.claim.settle_epoch = 1500;
        joint.claim.seal_epoch = 1502;
        let parts = vec![
            settling(11, 1500, false),
            settling(12, 1500, true),
            settling(13, 1501, true),
            settling(14, 1500, true),
            joint,
        ];
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
        let grouped = chunks(parts, 24, chunk_bytes());
        let estimate = grouped
            .iter()
            .map(|proof| proving_bytes(&proof[..]))
            .collect::<Vec<_>>();
        quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
        let shards: Vec<Vec<u8>> = grouped
            .iter()
            .map(|proof| proof.iter().map(|seat| seat.part.shard_filter[0]).collect())
            .collect();
        assert_eq!(
            shards,
            vec![vec![15], vec![11, 12, 14], vec![13]],
            "settlements_seat_sized: a member's due settlements of one epoch took a proof each"
        );
        assert!(estimate
            .iter()
            .all(|bytes| bytes.as_ref().is_ok_and(|&b| b > 0)));
    }

    /// Each batching decision names why each proof of one seat went alone:
    /// 91% of the proofs an archive took proved one seat (2026-11-21), and
    /// no line told why ([`log_batching`]).
    #[test]
    fn a_batching_decision_names_why_each_proof_of_one_went_alone() {
        let mut joint = sealing_and_settling(15);
        joint.part.epoch = 1500;
        joint.claim.settle_epoch = 1500;
        joint.claim.seal_epoch = 1502;
        let parts = vec![
            settling(11, 1500, false),
            settling(12, 1500, true),
            settling(13, 1501, true),
            joint,
        ];
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
        let (proofs, alone) = chunks_why(parts, 24, chunk_bytes());
        let (_, only) = chunks_why(vec![settling(16, 1500, true)], 24, chunk_bytes());
        let member = settlements_of(0x57, &[(1, 1500), (2, 1500), (3, 1500)]);
        stop_batching(&[settlement_key(&member[2])]);
        let (planned, planned_alone) = plan_settlements(member);
        quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
        eprintln!("REACH why-alone {alone} | {only} | {planned_alone}");
        assert_eq!(seats_in(&proofs), vec![1, 2, 1], "premise: the proofs made");
        assert_eq!(
            alone,
            Alone {
                seal_settle: 1,
                apart: 1,
                ..Alone::default()
            },
            "WHY-ALONE: a proof of one went alone for a cause the line does not name"
        );
        assert_eq!(
            only,
            Alone {
                only: 1,
                ..Alone::default()
            },
            "WHY-ALONE: the only seat due was named another cause"
        );
        assert_eq!(
            (seats_in(&planned), planned_alone),
            (
                vec![2, 1],
                Alone {
                    bound: 1,
                    ..Alone::default()
                }
            ),
            "WHY-ALONE: a settlement bound to proofs of one was named another cause"
        );
        assert_eq!(planned_alone.to_string(), "bound=1");
    }

    /// A proof carries one epoch's parts: GLOBAL refuses it whole once its
    /// earliest seat's window ends, and a 15-seat proof mixing two epochs
    /// went out with no frames left (mainnet, 2026-11-09).
    #[test]
    fn a_collection_proves_each_epochs_parts_apart() {
        let mut parts = Vec::new();
        for (shard, epoch) in [(21, 5), (22, 6), (23, 5)] {
            let mut part = sealing_and_settling(shard);
            part.part.epoch = epoch;
            part.claim.settle_epoch = epoch;
            part.claim.seal_epoch = epoch + 2;
            parts.push(part);
        }
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(u64::MAX));
        let grouped = chunks(parts, 24, chunk_bytes());
        quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
        let epochs: Vec<Vec<(u8, u64)>> = grouped
            .iter()
            .map(|proof| {
                proof
                    .iter()
                    .map(|seat| (seat.part.shard_filter[0], seat.part.epoch))
                    .collect()
            })
            .collect();
        assert_eq!(
            epochs,
            vec![vec![(21, 5), (23, 5)], vec![(22, 6)]],
            "epochs_mixed: one proof carried parts of two epochs"
        );
    }

    /// A settlement proof stays within [`SETTLEMENT_PROOF_BYTES`] of proving
    /// memory: one that alone needs more proves alone, and the others share
    /// a proof beside it. One seat's proof reserves what it was measured to
    /// take at 7 leaves and 720 frames, 4.26 GB, where its estimate is 3.00
    /// GB; the same seat with a part that seals reserves its estimate.
    #[test]
    fn a_settlement_proof_stays_within_its_proving_memory() {
        let mut heavy = settling(31, 1500, true);
        let frame = heavy.claim.frames[0].clone();
        heavy.claim.frames = vec![frame; 4000];
        heavy.claim.held = (0..16u8)
            .map(|i| HeldLeaf {
                leaf_id: vec![31, i],
                n: 1 << 29,
                comm_r: [4; 32],
            })
            .collect();
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
        let alone = proving_bytes([&heavy]);
        let grouped = chunks(
            vec![settling(32, 1500, true), heavy, settling(33, 1500, true)],
            24,
            chunk_bytes(),
        );
        quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
        assert!(
            alone.unwrap() > SETTLEMENT_PROOF_BYTES,
            "the heavy seat's settlement fits the cap: the test proves nothing"
        );
        let shards: Vec<Vec<u8>> = grouped
            .iter()
            .map(|proof| proof.iter().map(|seat| seat.part.shard_filter[0]).collect())
            .collect();
        assert_eq!(
            shards,
            vec![vec![32], vec![31], vec![33]],
            "settlement_over_memory: a settlement proof took more than its proving memory"
        );
        let mut one = settlement_of_size([0x3d; 32], 0, 720, 7);
        let reserved = proving_bytes([&one]).expect("a reservation");
        one.part.seals = true;
        let estimate = proving_bytes([&one]).expect("an estimate");
        eprintln!("ONE-SEAT reserved={reserved} estimate={estimate}");
        assert!(
            reserved >= 4_260_000_000,
            "one_settlement_under_reserved: 7 leaves at 720 frames reserve {reserved} bytes, \
             measured to take 4.26 GB"
        );
        assert_eq!(
            reserved,
            estimate.saturating_mul(3) / 2,
            "one_settlement_margin: not one and a half times the estimate {estimate}"
        );
    }

    /// A member's settlements, `(shard, epoch)` each, sent alone.
    fn settlements_of(member: u8, seats: &[(u8, u64)]) -> Vec<PreparedSeat> {
        seats
            .iter()
            .map(|&(shard, epoch)| {
                let mut part = settling(shard, epoch, true);
                part.member = [member; 32];
                part
            })
            .collect()
    }

    /// The proofs made of `parts`, settlements sent alone together, by
    /// shard, each sent and `answer`ed by the archives.
    fn made_and_answered(parts: Vec<PreparedSeat>, answer: ArchiveAnswer) -> Vec<Vec<u8>> {
        made_and_answered_each(parts, &[answer])
    }

    /// The proofs made of `parts`, settlements sent alone together, by
    /// shard, each sent once per answer in `answers` (the transport's
    /// resends) and answered so by the archives.
    fn made_and_answered_each(parts: Vec<PreparedSeat>, answers: &[ArchiveAnswer]) -> Vec<Vec<u8>> {
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
        let proofs = settlement_proofs_to_make(parts);
        quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
        for proof in &proofs {
            let seats: Vec<(Vec<u8>, u64, bool, bool)> = proof
                .iter()
                .map(|seat| {
                    let part = &seat.part;
                    (
                        part.shard_filter.clone(),
                        part.epoch,
                        part.seals,
                        part.settles,
                    )
                })
                .collect();
            for &answer in answers {
                note_archive_answer(&proof[0].member, &seats, answer);
            }
        }
        println!("REACH i854 settlements made and answered {answers:?}");
        proofs
            .iter()
            .map(|proof| proof.iter().map(|seat| seat.part.shard_filter[0]).collect())
            .collect()
    }

    const SIX_SEATS: [(u8, u64); 6] = [
        (41, 1500),
        (42, 1501),
        (43, 1500),
        (44, 1500),
        (45, 1500),
        (46, 1500),
    ];

    /// Settlements sent alone together prove together, one epoch each, in
    /// the same order whatever order they came in (so that sent again they
    /// make the same proof). Once archives took a group
    /// [`BATCHED_SETTLEMENT_SENDS`] times its proofs hold half as many
    /// seats, down to one each: GLOBAL tells the node nothing of a refused
    /// proof, so a seat that fails every proof holds each half of its peers
    /// back for a bounded count, and while GLOBAL is only behind the
    /// member's proofs double, rather than all going alone in one send. One
    /// whose proof with others failed goes alone at once.
    #[test]
    fn settlements_sent_alone_together_halve_after_a_bounded_count() {
        let parts = |member: u8| settlements_of(member, &SIX_SEATS);
        let made = |parts| made_and_answered(parts, ArchiveAnswer::Taken);
        let whole = vec![vec![41, 43, 44, 45, 46], vec![42]];
        let mut reversed = parts(0xa1);
        reversed.reverse();
        assert_eq!(made(reversed), whole);
        for _ in 1..BATCHED_SETTLEMENT_SENDS {
            assert_eq!(made(parts(0xa1)), whole);
        }
        let halved = made(parts(0xa1));
        assert!(
            halved.len() > whole.len(),
            "batched_without_end: a group kept going whole past its count: {halved:?}"
        );
        assert_eq!(
            halved,
            vec![vec![41, 43, 44], vec![45, 46], vec![42]],
            "went_alone_at_count: a group past its count was not halved"
        );
        for _ in 1..BATCHED_SETTLEMENT_SENDS {
            assert_eq!(made(parts(0xa1)), halved);
        }
        assert_eq!(
            made(parts(0xa1)),
            vec![vec![41, 43], vec![44], vec![42], vec![45], vec![46]],
            "each half halves again after its own count, down to one seat"
        );

        assert_eq!(made(parts(0xa2)), whole);
        let failed = parts(0xa2)
            .iter()
            .filter(|seat| seat.part.epoch == 1500)
            .map(settlement_key)
            .collect::<Vec<_>>();
        stop_batching(&failed);
        assert_eq!(
            made(parts(0xa2)),
            vec![vec![42], vec![41], vec![43], vec![44], vec![45], vec![46]],
            "a group whose proof failed goes alone at once"
        );
    }

    /// A seat GLOBAL refuses holds its clean peers back only while their
    /// proofs halve ([`BATCHED_SETTLEMENT_SENDS`] sends each, one every
    /// [`SETTLEMENT_RESEND_FRAMES`]): GLOBAL refuses a proof whole and tells
    /// the node nothing, so a clean peer lands only once it goes without
    /// the bad seat, at worst alone. For the largest mainnet member's 109
    /// seats every settlement goes alone within its window, sent from its
    /// latest start ([`crate::storage_snapshot::seal_retry_frames`] into the
    /// window), before the closing frames ([`settle_closing_frames`]).
    #[test]
    fn a_refused_seat_holds_its_peers_back_less_than_their_window() {
        let parts = || {
            (0..109u8)
                .map(|shard| {
                    let mut part = settling(shard, 1500, true);
                    part.member = [0xb7; 32];
                    part
                })
                .collect::<Vec<_>>()
        };
        let (from, until) = quil_execution::global_intrinsic::storage_seat::settlement_window(1500);
        let room = (until - from)
            .saturating_sub(settle_closing_frames())
            .saturating_sub(crate::storage_snapshot::seal_retry_frames());
        let mut sends = 0u64;
        let mut largest = 0;
        loop {
            let proofs = made_and_answered(parts(), ArchiveAnswer::Taken);
            largest = largest.max(proofs.iter().map(Vec::len).max().unwrap_or(0));
            if proofs.iter().all(|proof| proof.len() == 1)
                || sends * SETTLEMENT_RESEND_FRAMES > room
            {
                break;
            }
            sends += 1;
        }
        assert!(
            largest > 16,
            "the settlements went in groups of {largest} at most: the test proves nothing"
        );
        assert!(
            sends * SETTLEMENT_RESEND_FRAMES <= room,
            "seat_held_too_long: settlements still went beside others after {sends} sends \
             ({} frames), past the {room} frames their window leaves",
            sends * SETTLEMENT_RESEND_FRAMES
        );
    }

    /// A send every archive refused for room does not count toward halving
    /// a group: GLOBAL never saw it. Counted, a member whose proofs met
    /// full archives sent its seats alone and took several times the room
    /// (mainnet, 2026-11-13: members sending 1.7 seats a proof lost seats,
    /// those sending 4.7 did not). Taken again, the group still halves.
    #[test]
    fn settlements_refused_for_room_keep_going_together() {
        let whole = vec![vec![41, 43, 44, 45, 46], vec![42]];
        let send = |answer| made_and_answered(settlements_of(0xa3, &SIX_SEATS), answer);
        for _ in 0..3 * BATCHED_SETTLEMENT_SENDS {
            assert_eq!(
                send(ArchiveAnswer::RefusedForRoom),
                whole,
                "halved_for_room: a group every archive refused for room was halved"
            );
        }
        for _ in 0..BATCHED_SETTLEMENT_SENDS {
            send(ArchiveAnswer::Taken);
        }
        assert_ne!(
            send(ArchiveAnswer::Taken),
            whole,
            "never_halved: a group archives took kept going whole past its count"
        );
    }

    /// A seal sent again whose last proof every archive refused for room
    /// goes with the member's other seals sent again then: GLOBAL never saw
    /// it, and alone each took a proof's room in archives already full. One
    /// an archive took, or of unknown fate, goes alone as before: GLOBAL may
    /// have refused its proof for it.
    #[test]
    fn a_seal_refused_for_room_is_sent_again_with_the_members_others() {
        let member = [0xa4; 32];
        let retry = |shard: u8| {
            let mut part = seat(shard, 1, true);
            part.member = member;
            part.part.epoch = 1500;
            part
        };
        let answer = |shard: u8, answer| {
            note_archive_answer(&member, &[(vec![shard], 1500, true, false)], answer);
        };
        assert!(
            proved_alone(&retry(61)),
            "a seal of unknown fate went with others"
        );
        println!("REACH i854 seal sent again");
        answer(61, ArchiveAnswer::RefusedForRoom);
        answer(62, ArchiveAnswer::RefusedForRoom);
        assert!(
            !proved_alone(&retry(61)) && !proved_alone(&retry(62)),
            "seal_alone_for_room: a seal every archive refused for room went alone again"
        );
        answer(62, ArchiveAnswer::Taken);
        assert!(
            proved_alone(&retry(62)),
            "taken_kept_room: a seal an archive took went with others"
        );
        let proofs = seal_retry_proofs(vec![retry(61), retry(63)]);
        let shards: Vec<Vec<u8>> = proofs
            .iter()
            .map(|proof| proof.iter().map(|seat| seat.part.shard_filter[0]).collect())
            .collect();
        assert_eq!(
            shards,
            vec![vec![61, 63]],
            "seal_retries_apart: seals sent again together took a proof each"
        );
    }

    /// A send no archive took and not refused for room everywhere (a
    /// timeout, a failed connection, a refusal for good, no archive at all)
    /// may have reached GLOBAL: it counts toward halving its group, once
    /// however many times the transport sent it again, as before the
    /// archives' answers were heard. Uncounted, a group whose sends timed
    /// out everywhere, or beside refusals for room, never halved: should
    /// GLOBAL refuse it for one seat, its peers were held back all window.
    #[test]
    fn a_send_that_may_have_landed_counts_toward_halving_once() {
        use ArchiveAnswer::{RefusedForRoom, Unknown};
        let whole = vec![vec![41, 43, 44, 45, 46], vec![42]];
        let send = |answers: &[ArchiveAnswer]| {
            made_and_answered_each(settlements_of(0xa5, &SIX_SEATS), answers)
        };
        for _ in 0..BATCHED_SETTLEMENT_SENDS {
            assert_eq!(
                send(&[RefusedForRoom, Unknown, RefusedForRoom, Unknown]),
                whole,
                "counted_per_answer: a group was halved before its count of sends"
            );
        }
        assert_ne!(
            send(&[Unknown]),
            whole,
            "unknown_uncounted: a group whose sends may have landed kept going whole past its count"
        );
    }

    /// A seal of `member`'s sent again, of shard `shard`, settling `epoch`.
    fn resent_seal(member: u8, shard: u8, epoch: u64) -> PreparedSeat {
        let mut part = seat(shard, 1, true);
        part.member = [member; 32];
        part.part.epoch = epoch;
        part
    }

    /// The archives `answer`ed a proof of `seals`, a member's seals.
    fn seals_answered(seals: &[PreparedSeat], answer: ArchiveAnswer) {
        let seats: Vec<(Vec<u8>, u64, bool, bool)> = seals
            .iter()
            .map(|seal| (seal.part.shard_filter.clone(), seal.part.epoch, true, false))
            .collect();
        note_archive_answer(&seals[0].member, &seats, answer);
    }

    /// `seal`, sent again alone, met full archives everywhere.
    fn sent_alone_refused_for_room(seal: PreparedSeat) {
        seal_proof_made(std::slice::from_ref(&seal), false);
        seals_answered(&[seal], ArchiveAnswer::RefusedForRoom);
    }

    /// A seal sent again whose last proof may have reached GLOBAL goes
    /// alone, as one an archive took: no archive took it, but a send timed
    /// out, failed in a way that may have landed it, or met a refusal for
    /// good, and GLOBAL may have refused that proof for it. A refusal for
    /// room of the same proof later changes nothing; one of its next proof
    /// does.
    #[test]
    fn a_seal_whose_proof_may_have_landed_is_sent_again_alone() {
        let seal = || resent_seal(0xa6, 81, 1500);
        sent_alone_refused_for_room(seal());
        println!("REACH i854 seal answered");
        assert!(
            !proved_alone(&seal()),
            "seal_alone_for_room: a seal every archive refused for room went alone again"
        );
        seals_answered(&[seal()], ArchiveAnswer::Unknown);
        assert!(
            proved_alone(&seal()),
            "unknown_kept_room: a seal whose proof may have landed went with others"
        );
        seals_answered(&[seal()], ArchiveAnswer::RefusedForRoom);
        assert!(
            proved_alone(&seal()),
            "room_after_unknown: a refusal for room after a send that may have landed sent the seal with others"
        );
        sent_alone_refused_for_room(seal());
        assert!(
            !proved_alone(&seal()),
            "new_proof_room: a seal whose next proof every archive refused for room went alone again"
        );
    }

    /// A seal that went with the member's other seals sent again, in a
    /// proof that may have reached GLOBAL, goes alone for the rest of its
    /// epoch, though its own proofs then meet full archives: should GLOBAL
    /// refuse that proof for it, gathered again it would pull the others
    /// into a refused proof at every other retry. A proof of them every
    /// archive refused for room changes nothing: GLOBAL never saw it. The
    /// seal settling the next epoch is gathered again.
    #[test]
    fn a_seal_gathered_in_a_proof_that_may_have_landed_goes_alone_that_epoch() {
        let seal = |shard, epoch| resent_seal(0xa7, shard, epoch);
        for shard in [91, 92, 93, 94] {
            sent_alone_refused_for_room(seal(shard, 1500));
        }
        println!("REACH i854 seals gathered");
        assert!(
            !proved_alone(&seal(91, 1500)),
            "seal_alone_for_room: a seal every archive refused for room went alone again"
        );
        let gathered = |shards: &[u8]| {
            let mut proofs =
                seal_retry_proofs(shards.iter().map(|&shard| seal(shard, 1500)).collect());
            assert_eq!(
                proofs.len(),
                1,
                "seal_retries_apart: seals sent again together took a proof each"
            );
            proofs.pop().unwrap_or_default()
        };
        seals_answered(&gathered(&[91, 92]), ArchiveAnswer::RefusedForRoom);
        assert!(
            !proved_alone(&seal(91, 1500)) && !proved_alone(&seal(92, 1500)),
            "room_spent: seals whose proof together every archive refused for room went alone"
        );
        seals_answered(&gathered(&[91, 92]), ArchiveAnswer::Taken);
        seals_answered(&gathered(&[93, 94]), ArchiveAnswer::Unknown);
        for shard in [91, 92, 93, 94] {
            assert!(
                proved_alone(&seal(shard, 1500)),
                "gathered_again: a seal whose proof with others may have landed went with others again"
            );
            sent_alone_refused_for_room(seal(shard, 1500));
            assert!(
                proved_alone(&seal(shard, 1500)),
                "gathered_again: a seal that went in a proof with others that may have landed was gathered again that epoch"
            );
        }
        sent_alone_refused_for_room(seal(91, 1501));
        assert!(
            !proved_alone(&seal(91, 1501)),
            "spent_other_epoch: the seal settling the next epoch went alone"
        );
    }

    /// A seal that went with the member's other seals sent again in a
    /// proof that failed to prove goes alone for the rest of its epoch: one
    /// of them may fail every proof it is in.
    #[test]
    fn a_seal_gathered_in_a_proof_that_failed_goes_alone_that_epoch() {
        let seal = |shard| resent_seal(0xa8, shard, 1500);
        for shard in [95, 96] {
            sent_alone_refused_for_room(seal(shard));
        }
        println!("REACH i854 gathered proof failed");
        assert!(
            !proved_alone(&seal(95)),
            "seal_alone_for_room: a seal every archive refused for room went alone again"
        );
        let keys: Vec<SettlementKey> = seal_retry_proofs(vec![seal(95), seal(96)])
            .iter()
            .flatten()
            .map(settlement_key)
            .collect();
        seal_proof_failed(&keys);
        for shard in [95, 96] {
            assert!(
                proved_alone(&seal(shard)),
                "failed_kept_room: a seal whose proof with others failed went with others again"
            );
            sent_alone_refused_for_room(seal(shard));
            assert!(
                proved_alone(&seal(shard)),
                "failed_gathered_again: a seal whose proof with others failed was gathered again that epoch"
            );
        }
    }

    /// Stamp `seats` proved by a proof published ([`note_proved`]).
    fn stamp_published(seats: &[PreparedSeat]) {
        publish_as(seats, b"a proof");
    }

    /// Stamp `seats` proved by a proof published as `bytes`, as a proof job
    /// does ([`publish_stamped`]).
    fn publish_as(seats: &[PreparedSeat], bytes: &[u8]) {
        let carried: Vec<SeatKey> = seats.iter().map(PreparedSeat::key).collect();
        let publish: Publish = Arc::new(|_| {});
        publish_stamped(note_proved(seats), &carried, bytes.to_vec(), &publish);
    }

    /// Give up the proof of `seats` published as `bytes`, as this node's
    /// transport does ([`note_proof_abandoned`]).
    fn give_up(seats: &[PreparedSeat], bytes: &[u8]) {
        let member = seats.first().map(|seat| seat.member).unwrap_or_default();
        note_proof_abandoned(&member, &proof_id(bytes));
    }

    /// Whether a proof was made of `part` ([`proofs_made`]).
    fn proof_made(part: &PreparedSeat) -> bool {
        let named = named_seats(std::slice::from_ref(part)).remove(0);
        proofs_made()
            .lock()
            .unwrap()
            .iter()
            .any(|(member, seats)| *member == part.member && seats.contains(&named))
    }

    /// Settlements a member's workers send alone at once are gathered and
    /// proved in one proof.
    #[test]
    fn settlements_sent_alone_at_once_are_gathered_into_one_proof() {
        let member = [0x6a; 32];
        let publish: Publish = Arc::new(|_| {});
        let parts: Vec<PreparedSeat> = [51, 52]
            .into_iter()
            .map(|shard| {
                let mut part = settling(shard, 1500, true);
                part.member = member;
                part
            })
            .collect();
        for part in &parts {
            deliver(SeatMessage::Part(part.clone()), publish.clone());
        }
        let deadline = Instant::now() + SETTLEMENT_GATHER + Duration::from_secs(30);
        while !parts.iter().all(proof_made) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            parts.iter().all(proof_made),
            "the gathered settlements were not proved"
        );
        let batching = batching().lock().unwrap();
        for part in &parts {
            // Counted as sent together, then alone after a failed proof of
            // them both (these parts are not real; [`stop_batching`]).
            assert!(
                batching.contains_key(&(member, part.part.shard_filter.clone(), 1500)),
                "settlements_apart: settlements sent alone at once took a proof each"
            );
        }
    }

    /// Two settling parts of different shards at epoch 1500, each in a
    /// chunk of its own.
    fn settling_chunks() -> Vec<Vec<PreparedSeat>> {
        [11, 12]
            .into_iter()
            .map(|shard| {
                let (_, part) = sealing_and_settling(shard).halves();
                let mut part = part.unwrap();
                part.solo = false;
                part.part.epoch = 1500;
                part.claim.settle_epoch = 1500;
                vec![part]
            })
            .collect()
    }

    /// Before persistent storage holds, a node's epoch proofs of different
    /// shards share one lane and run in turn; once it holds, each member,
    /// shard and epoch has a lane of its own.
    #[test]
    fn epoch_proofs_share_one_lane_until_persistent_storage_holds() {
        let proofs = settling_chunks();
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(u64::MAX));
        for chunk in &proofs {
            assert_eq!(
                proof_lane(chunk, false, persistent_schedule(chunk)),
                crate::storage_jobs::EPOCH_PROOF_LANE,
                "one shared lane before persistent storage"
            );
        }
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
        let lanes: Vec<Vec<u8>> = proofs
            .iter()
            .map(|chunk| proof_lane(chunk, false, persistent_schedule(chunk)))
            .collect();
        quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
        assert_ne!(lanes[0], lanes[1], "a lane per member, shard and epoch");
        for lane in &lanes {
            assert!(lane.starts_with(crate::storage_jobs::EPOCH_PROOF_LANE));
        }
    }

    /// Before persistent storage holds, an epoch proof reserves
    /// [`PROVING_BYTES_PER_SEALED_LEAF`] per sealed leaf; once it holds, its
    /// AIR estimate ([`proving_bytes`]).
    #[test]
    fn epoch_proofs_reserve_per_sealed_leaf_until_persistent_storage_holds() {
        let sealed = [seat(13, 3, false)];
        let proofs = settling_chunks();
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(u64::MAX));
        let before = proof_reservation(&sealed, persistent_schedule(&sealed));
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
        let after = proof_reservation(&proofs[0], persistent_schedule(&proofs[0]));
        let estimate = proving_bytes(&proofs[0]);
        quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
        let native = sealed[0].part_bytes() as u64 * 4;
        assert_eq!(
            before.unwrap(),
            native + 3 * PROVING_BYTES_PER_SEALED_LEAF,
            "400 MiB per sealed leaf before persistent storage"
        );
        assert_eq!(after.unwrap(), estimate.unwrap());
    }

    #[test]
    fn native_chunks_count_proof_bytes_without_reserving_an_unused_stark() {
        let mut native = seat(197, 1, false);
        let root = quil_crypto::persistent_storage::Registration {
            profile: Default::default(),
            data: [0; 32],
            labels: [0; 32],
            replica: [0; 32],
            sector: [3; 32],
            columns: [0; 32],
        };
        native.claim.seals[0].persistent = Some(root);
        native.witness.certificates = vec![Vec::new()];
        // A large binding payload stands in for native proof bytes here;
        // part_bytes must include both, while an initial certificate reserves
        // the STARK allowance and cannot be sent over the native-only budget.
        let mut binding = quil_execution::global_intrinsic::storage_binding::LeafBinding::default();
        binding.header = vec![
            quil_execution::global_intrinsic::storage_binding::Opening {
                node: [0; 32],
                path: vec![[0; 32]; 64]
            };
            1500
        ];
        native.part.bindings = vec![binding];
        assert!(native.part_bytes() > chunk_bytes());
        assert!(native.part_bytes() < quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME - 4096);
        assert_eq!(chunks(vec![native.clone()], 24, chunk_bytes()).len(), 1);
        native.witness.certificates[0] = vec![1; 1024];
        assert!(chunks(vec![native], 24, chunk_bytes()).is_empty());
    }

    #[test]
    fn a_part_is_its_seal_and_its_settlement_side_by_side() {
        let part = sealing_and_settling(1);
        let (seal, settle) = part.clone().halves();
        let (seal, settle) = (seal.unwrap(), settle.unwrap());
        assert_eq!((seal.key().seals, seal.key().settles), (true, false));
        assert_eq!(
            (
                seal.claim.seals.len(),
                seal.claim.held.len(),
                seal.part.frames.len()
            ),
            (2, 0, 0)
        );
        assert_eq!((settle.key().seals, settle.key().settles), (false, true));
        assert_eq!(
            (
                settle.claim.seals.len(),
                settle.claim.held.len(),
                settle.part.frames.len()
            ),
            (0, 1, 1)
        );
        for half in [&seal, &settle] {
            assert_eq!(
                (
                    half.claim.seal_epoch,
                    half.claim.settle_epoch,
                    half.part.epoch
                ),
                (7, 5, 5)
            );
        }
        let joined = PreparedSeat::join(Some(seal.clone()), Some(settle)).unwrap();
        assert_eq!(joined.to_bytes(), part.to_bytes());
        assert_eq!(
            PreparedSeat::join(Some(seal.clone()), None)
                .unwrap()
                .to_bytes(),
            seal.to_bytes()
        );
        let (alone, none) = seal.clone().halves();
        assert!(none.is_none());
        assert_eq!(alone.unwrap().to_bytes(), seal.to_bytes());
    }

    /// A part sent again reuses each half prepared from the same inputs, even
    /// when the retry sends the halves apart; changed inputs prepare that
    /// half again.
    #[test]
    fn a_part_sent_again_is_not_prepared_again() {
        let member = [0x44; 32];
        let (filter, epoch) = (vec![0x45; 32], 9);
        let seal = || {
            Some(PartInputs::Seal {
                registered_at: 100,
                leaves: vec![vec![0]],
                beacon_output: vec![1],
            })
        };
        let settle = |accumulator| {
            Some(PartInputs::Settle {
                frames: 1,
                accumulator,
            })
        };
        let prepared = std::cell::RefCell::new(Vec::new());
        let prepare = |seals: bool, settles: bool| {
            prepared.borrow_mut().push((seals, settles));
            let (seal, settle) = sealing_and_settling(0x45).halves();
            Ok(PreparedSeat::join(seal.filter(|_| seals), settle.filter(|_| settles)).unwrap())
        };
        let (first, reused) =
            prepare_reusing(&member, &filter, epoch, seal(), settle([1; 32]), prepare).unwrap();
        assert!(!reused);
        // The retry sends the halves apart: both were prepared.
        let (settled, reused) =
            prepare_reusing(&member, &filter, epoch, None, settle([1; 32]), prepare).unwrap();
        assert!(reused && settled.part.settles && !settled.part.seals);
        let (sealed, reused) =
            prepare_reusing(&member, &filter, epoch, seal(), None, prepare).unwrap();
        assert!(reused && sealed.part.seals && !sealed.part.settles);
        assert_eq!(
            PreparedSeat::join(Some(sealed), Some(settled))
                .unwrap()
                .to_bytes(),
            first.to_bytes()
        );
        assert_eq!(*prepared.borrow(), vec![(false, true), (true, false)]);
        // Other chained roots: the settlement is prepared again, the seal not.
        let (_, reused) =
            prepare_reusing(&member, &filter, epoch, seal(), settle([2; 32]), prepare).unwrap();
        assert!(reused);
        assert_eq!(
            *prepared.borrow(),
            vec![(false, true), (true, false), (false, true)]
        );
        // Another seat, or the halves forgotten once GLOBAL recorded them.
        prepare_reusing(&member, &[0x46; 32], epoch, seal(), None, prepare).unwrap();
        forget_prepared(&member, &filter, epoch);
        prepare_reusing(&member, &filter, epoch, seal(), None, prepare).unwrap();
        assert_eq!(
            *prepared.borrow(),
            vec![
                (false, true),
                (true, false),
                (false, true),
                (true, false),
                (true, false)
            ]
        );
        forget_prepared(&member, &filter, epoch);
        forget_prepared(&member, &[0x46; 32], epoch);
    }

    #[test]
    fn announcements_and_withdrawals_round_trip_and_a_part_is_not_one() {
        let key = SeatKey {
            filter: vec![7; 32],
            seals: true,
            settles: false,
        };
        for message in [
            SeatMessage::Announce([3; 32], key.clone()),
            SeatMessage::Withdraw([3; 32], key.clone()),
        ] {
            let bytes = message.to_bytes();
            assert!(is_seat_message(&bytes));
            match (SeatMessage::from_bytes(&bytes).unwrap(), &message) {
                (SeatMessage::Announce(member, back), SeatMessage::Announce(..))
                | (SeatMessage::Withdraw(member, back), SeatMessage::Withdraw(..)) => {
                    assert_eq!((member, back), ([3; 32], key.clone()));
                }
                other => panic!("decoded as another kind: {other:?}"),
            }
            assert!(SeatMessage::from_bytes(&bytes[..bytes.len() - 1]).is_err());
            assert!(SeatMessage::from_bytes(&[bytes.as_slice(), &[0]].concat()).is_err());
        }
        let none = SeatMessage::Announce(
            [3; 32],
            SeatKey {
                seals: false,
                ..key
            },
        );
        assert!(
            SeatMessage::from_bytes(&none.to_bytes()).is_err(),
            "neither sealing nor settling"
        );
    }

    /// A collection is proved once every announced part is in, but not before
    /// the others had time to announce theirs; or after the longest wait.
    #[test]
    fn a_collection_is_due_when_its_announced_parts_are_in_or_it_waited_too_long() {
        let (collect, max_wait) = (Duration::from_secs(20), Duration::from_secs(1800));
        let mut collection = Collection {
            started: Instant::now(),
            announced: [seat(1, 1, false).key(), seat(2, 0, false).key()]
                .into_iter()
                .collect(),
            parts: vec![seat(1, 1, false)],
            publish: Arc::new(|_| {}),
        };
        assert!(!collection.due(collect, max_wait), "too early");
        collection.started -= Duration::from_secs(30);
        assert!(
            !collection.due(collect, max_wait),
            "shard 2 announced, not in"
        );
        collection.parts.push(seat(2, 0, false));
        assert!(collection.due(collect, max_wait));
        collection.parts.pop();
        collection.started -= max_wait;
        assert!(
            collection.due(collect, max_wait),
            "waited too long: proved without it"
        );
    }

    /// A part retried right after its seat's proof went out is not proved
    /// again; another part of the same member's is.
    #[test]
    fn a_part_proved_a_moment_ago_is_recently_proved_and_only_that_part() {
        let mut first = seat(201, 1, false);
        first.member = [201; 32];
        assert!(!recently_proved(&first));
        stamp_published(std::slice::from_ref(&first));
        assert!(recently_proved(&first));
        let mut settling = first.clone();
        settling.part.seals = false;
        settling.part.settles = true;
        assert!(!recently_proved(&settling), "the seat's other part");
        assert!(!recently_proved(&seat(202, 1, false)), "another shard");
        // A combined part proved covers a retry of either part alone.
        let mut combined = seat(203, 1, false);
        combined.member = [203; 32];
        combined.part.settles = true;
        stamp_published(std::slice::from_ref(&combined));
        let mut sealing = combined.clone();
        sealing.part.settles = false;
        let mut settling = combined.clone();
        settling.part.seals = false;
        assert!(recently_proved(&sealing) && recently_proved(&settling));
    }

    fn shards(chunks: &[Vec<PreparedSeat>]) -> Vec<Vec<u8>> {
        chunks
            .iter()
            .map(|chunk| chunk.iter().map(|seat| seat.part.shard_filter[0]).collect())
            .collect()
    }

    /// A member's seats go into as few proofs as the leaf cap allows, each
    /// shard once per proof, and a seat retried after a refusal alone.
    #[test]
    fn seats_are_chunked_by_sealed_leaves_with_retried_seats_alone() {
        let all = usize::MAX;
        let seats = vec![
            seat(1, 10, false),
            seat(2, 0, false),
            seat(3, 12, false),
            seat(4, 5, true),
            seat(5, 3, false),
        ];
        assert_eq!(
            shards(&chunks(seats, 24, all)),
            vec![vec![4], vec![1, 2, 3], vec![5]]
        );
        let repeated = vec![seat(1, 1, false), seat(1, 0, false), seat(2, 1, false)];
        assert_eq!(
            shards(&chunks(repeated, 24, all)),
            vec![vec![1], vec![1, 2]],
            "a shard's two parts apart"
        );
        assert_eq!(
            shards(&chunks(
                vec![seat(1, 30, false), seat(2, 1, false)],
                24,
                all
            )),
            vec![vec![1], vec![2]],
            "a seat over the cap is proved alone"
        );
        let small = vec![seat(1, 1, false), seat(2, 1, false), seat(3, 1, false)];
        let part = small[0].part_bytes();
        assert_eq!(
            shards(&chunks(small, 24, 2 * part)),
            vec![vec![1, 2], vec![3]],
            "by message bytes too"
        );
        assert!(STARK_ALLOWANCE < quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME / 2);
    }

    /// A seat's settlement is prepared before its seal and kept at once: a
    /// seal still relabelling (about an hour per GiB), or one that fails,
    /// must not hold the settlement up; GLOBAL withholds the storage share of
    /// a member whose committed roots go unproven by the window's end.
    #[test]
    fn a_settlement_is_prepared_before_its_seal_and_kept_when_the_seal_fails() {
        let member = [0x47; 32];
        let (filter, epoch) = (vec![0x48; 32], 11);
        let seal = Some(PartInputs::Seal {
            registered_at: 100,
            leaves: vec![vec![0]],
            beacon_output: vec![1],
        });
        let settle = Some(PartInputs::Settle {
            frames: 1,
            accumulator: [1; 32],
        });
        let prepared = std::cell::RefCell::new(Vec::new());
        let failing_seal = |seals: bool, settles: bool| {
            prepared.borrow_mut().push((seals, settles));
            if seals {
                return Err(QuilError::ExecutionUnavailable(
                    "relabelling stopped".into(),
                ));
            }
            let (_, settling) = sealing_and_settling(0x48).halves();
            Ok(settling.unwrap())
        };
        assert!(
            prepare_reusing(&member, &filter, epoch, seal, settle.clone(), failing_seal).is_err()
        );
        let (alone, reused) =
            prepare_reusing(&member, &filter, epoch, None, settle, failing_seal).unwrap();
        forget_prepared(&member, &filter, epoch);
        assert!(
            reused && alone.part.settles && !alone.part.seals,
            "the settlement beside a seal that failed was lost: sending it alone prepares it again"
        );
        assert_eq!(
            *prepared.borrow(),
            vec![(false, true), (true, false)],
            "the settlement first, then the seal"
        );
    }

    /// A settlement sent alone (a retry, or near its window's end) is proved
    /// within [`SETTLEMENT_GATHER`], while a collection still waits for its
    /// seat's slow part (a seal relabelling): the collection waits up to
    /// 1800 s, and GLOBAL withholds the storage share of the member whose
    /// roots go unproven by the window's end.
    #[test]
    fn a_settlement_sent_alone_is_proved_at_once_beside_a_waiting_collection() {
        let member = [0x61; 32];
        let publish: Publish = Arc::new(|_| {});
        deliver(
            SeatMessage::Announce(
                member,
                SeatKey {
                    filter: vec![1],
                    seals: true,
                    settles: true,
                },
            ),
            publish.clone(),
        );
        let mut held = seat(2, 1, false);
        held.member = member;
        held.part.settles = true;
        deliver(SeatMessage::Part(held), publish.clone());
        let mut alone = seat(1, 0, true);
        alone.member = member;
        deliver(SeatMessage::Part(alone.clone()), publish.clone());
        let deadline = Instant::now() + SETTLEMENT_GATHER + Duration::from_secs(30);
        while !proof_made(&alone) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            proof_made(&alone),
            "the settlement sent alone waited for its seat's slow part in the member's collection"
        );
        // A seal sent again still waits for the collection's proof.
        let mut sealing = seat(1, 1, true);
        sealing.member = member;
        let mut other = sealing.clone();
        other.member = [0x62; 32];
        deliver(
            SeatMessage::Announce(
                other.member,
                SeatKey {
                    filter: vec![1],
                    seals: true,
                    settles: true,
                },
            ),
            publish.clone(),
        );
        deliver(SeatMessage::Part(other.clone()), publish);
        assert!(!recently_proved(&other), "a seal retry waits, as before");
    }

    /// No proof that seals carries a settlement that already went out, in
    /// any order: GLOBAL refuses a proof whole when it settles an epoch
    /// already settled, losing the seals in it. A settlement alone goes each
    /// time its worker sends it.
    #[test]
    fn each_settlement_goes_to_global_once_whatever_the_order() {
        let mut joint = sealing_and_settling(0x81);
        joint.member = [0x81; 32];
        let (_, alone) = joint.clone().halves();
        let mut alone = alone.unwrap();
        alone.solo = true;
        let settles = |seats: &[PreparedSeat]| seats.iter().filter(|s| s.part.settles).count();

        // Alone first: the joint part later proves its seal only.
        let (out, claimed) = claim_settlements(vec![alone.clone()]);
        assert_eq!((settles(&out), claimed.len()), (1, 1));
        let (out, claimed) = claim_settlements(vec![joint.clone(), seat(0x82, 1, false)]);
        assert_eq!(out.len(), 2, "the joint part's seal and the other seat");
        assert_eq!(settles(&out), 0, "no second settlement");
        assert!(out[0].part.seals && out[0].part.frames.is_empty() && claimed.is_empty());
        // Sent alone again, it goes: its worker spaces the sends by GLOBAL
        // frames (`settlement_due`).
        let (out, claimed) = claim_settlements(vec![alone.clone()]);
        assert_eq!((settles(&out), claimed.len()), (1, 1));
        // A proof that failed gives its settlement back.
        release_settlements(&claimed);
        let (out, _) = claim_settlements(vec![joint.clone()]);
        assert_eq!(settles(&out), 1, "released by the failed proof");

        // Joint first: the settlement alone after it goes when its worker
        // sends it (GLOBAL lost the joint proof, or refuses the copy whole,
        // losing nothing else); a joint part after that seals only.
        let mut later = sealing_and_settling(0x83);
        later.member = [0x83; 32];
        let (out, _) = claim_settlements(vec![later.clone()]);
        assert_eq!(settles(&out), 1);
        let (_, settling) = later.clone().halves();
        let mut settling = settling.unwrap();
        settling.solo = true;
        let (out, claimed) = claim_settlements(vec![settling]);
        assert_eq!((settles(&out), claimed.len()), (1, 1));
        let (out, claimed) = claim_settlements(vec![later]);
        assert_eq!((settles(&out), claimed.len()), (0, 0));
    }

    /// Keep `bytes` as the proof of `seats`, as proving them does.
    fn keep(seats: &[PreparedSeat], bytes: &[u8]) {
        let keys: Vec<SettlementKey> = seats
            .iter()
            .map(|seat| (seat.member, seat.part.shard_filter.clone(), seat.part.epoch))
            .collect();
        keep_settlement_proof(parts_digest(seats), &keys, bytes);
    }

    /// A settlement sent alone again from the same part goes as the proof
    /// made of it before: archives and GLOBAL's leader hold one copy while
    /// one waits (on mainnet each send was proved anew, 2026-11-08), and
    /// nothing is proved again. A part from other inputs is proved anew.
    /// Settlements proved together go again as their proof only together.
    #[test]
    fn a_settlement_sent_alone_again_carries_the_proof_made_before() {
        let mut joint = sealing_and_settling(0x92);
        joint.member = [0x92; 32];
        let (_, alone) = joint.halves();
        let mut alone = alone.unwrap();
        alone.solo = true;
        let alone = [alone];
        assert!(
            reuse_settlement_proof(&alone).is_none(),
            "nothing proved yet"
        );
        keep(&alone, b"the first proof");
        let (bytes, resends) = reuse_settlement_proof(&alone).expect(
            "the settlement sent alone again was reproved: new bytes archives cannot deduplicate",
        );
        assert_eq!((bytes.as_slice(), resends), (&b"the first proof"[..], 1));
        assert_eq!(reuse_settlement_proof(&alone).map(|(_, n)| n), Some(2));
        let mut other = alone.clone();
        other[0].part.frames.clear();
        other[0].claim.frames.clear();
        assert!(
            reuse_settlement_proof(&other).is_none(),
            "a part from other inputs went as another part's proof"
        );

        let mut together = vec![alone[0].clone()];
        let mut second = alone[0].clone();
        second.part.shard_filter = vec![0x93];
        together.push(second);
        keep(&together, b"the proof of both");
        assert_eq!(
            reuse_settlement_proof(&together).map(|(bytes, _)| bytes.to_vec()),
            Some(b"the proof of both".to_vec())
        );
        assert!(
            reuse_settlement_proof(&together[..1]).is_none(),
            "one of two settlements proved together went as the proof of both"
        );
        together.reverse();
        assert!(
            reuse_settlement_proof(&together).is_none(),
            "another proof's order went as its bytes"
        );
    }

    /// How each settlement a worker sent ended is logged once: settled when
    /// its slot shows it within its window, unsettled when the window ended
    /// first, each with the times it went again.
    #[test]
    fn a_settlements_outcome_is_logged_once() {
        let (member, filter, epoch) = ([0x93; 32], vec![0x93], 5);
        let (from, until) =
            quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
        note_settlement_asked(&member, &filter, epoch, from + 48, true);
        note_settlement_handed(&member, &filter, epoch, from + 48);
        note_settlement_asked(&member, &filter, epoch, from + 58, true);
        note_settlement_handed(&member, &filter, epoch, from + 58);
        assert_eq!(
            settlement_sent_alone_at(&member, &filter, epoch),
            Some(from + 58)
        );
        assert!(settlement_outcomes(&member, &filter, from + 60, |_| Some(true)).is_empty());
        assert_eq!(
            settlement_outcomes(&member, &filter, from + 61, |_| Some(false)),
            vec![(epoch, SettlementOutcome::Settled, 1)]
        );
        assert!(
            settlement_outcomes(&member, &filter, from + 62, |_| Some(false)).is_empty(),
            "a settlement's outcome was logged again: repeated"
        );
        assert_eq!(settlement_sent_alone_at(&member, &filter, epoch), None);
        let other = vec![0x94];
        note_settlement_asked(&member, &other, epoch, until - 30, true);
        note_settlement_handed(&member, &other, epoch, until - 30);
        assert!(settlement_outcomes(&member, &other, until - 1, |_| Some(true)).is_empty());
        assert_eq!(
            settlement_outcomes(&member, &other, until, |_| Some(true)),
            vec![(epoch, SettlementOutcome::Unsettled, 0)]
        );
    }

    /// A settlement counts a part once this worker handed it to the node's
    /// proof batch, never when asked for: asked three times while its part
    /// waited for memory and handed once, it was not handed again; never
    /// handed, its line says none was prepared, and no line calls a part
    /// handed a send to GLOBAL, which the batch may still give up (a macOS
    /// node's part waited hours, and its line would have counted each ask a
    /// send).
    #[test]
    fn a_settlement_counts_its_parts_once_handed_to_the_node() {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _logging = logs.install();
        let (member, filter, epoch) = ([0x95; 32], vec![0x95], 7);
        let (from, until) =
            quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
        for frame in [from + 10, from + 20, from + 30] {
            note_settlement_asked(&member, &filter, epoch, frame, true);
        }
        note_settlement_handed(&member, &filter, epoch, from + 31);
        assert_eq!(
            settlement_outcomes(&member, &filter, from + 40, |_| Some(false)),
            vec![(epoch, SettlementOutcome::Settled, 0)],
            "SENDS-ASKED: each ask counted as a part handed"
        );
        let settled = logs.lines_with("storage settlement recorded");
        assert_eq!(settled.len(), 1, "{settled:?}");
        assert!(
            settled[0].contains(&format!("asked_frame={}", from + 10))
                && settled[0].contains(&format!("first_handed_frame={}", from + 31))
                && settled[0].contains("handed=1")
                && settled[0].contains("resent=0"),
            "SENDS-LINE: {settled:?}"
        );

        let other = vec![0x96];
        note_settlement_asked(&member, &other, epoch, until - 30, true);
        note_settlement_asked(&member, &other, epoch, until - 20, true);
        assert_eq!(
            settlement_outcomes(&member, &other, until, |_| Some(true)),
            vec![(epoch, SettlementOutcome::Unsettled, 0)]
        );
        let unsettled = logs.lines_with("storage settlement not seen recorded");
        assert_eq!(unsettled.len(), 1, "{unsettled:?}");
        assert!(
            unsettled[0].contains("handed=0") && !unsettled[0].contains("first_handed_frame"),
            "SENDS-UNSENT: {unsettled:?}"
        );
        let lines = logs.lines_with("storage settlement");
        assert!(
            lines.iter().all(|line| !line.contains("sends=")
                && !line.contains("_sent_frame")
                && !line.contains("never published")),
            "SENDS-NAMED: a part handed to the node is called a send: {lines:?}"
        );
    }

    /// A settlement part that gave up waiting for memory once its window
    /// closed was warned where it gave up
    /// (`crate::storage_jobs::Admission::reserve_settlement_until`): its
    /// caller logs nothing more of it, while any other failure past the
    /// window still warns on its first attempt (a give-up was followed by a
    /// second warning of the same event).
    #[test]
    fn a_settlement_that_gave_up_on_memory_warns_once() {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _logging = logs.install();
        let epoch = 9;
        let filter = vec![0x97];
        let gave_up = QuilError::ExecutionUnavailable(memory_gave_up_error(epoch));
        assert!(
            names_window_closed(&gave_up.to_string()),
            "a give-up is no longer a window closed"
        );
        note_settlement_window_closed(epoch, 1, false, 3, &filter, &gave_up);
        let closed = "storage settlement window closed before this node sent its part";
        let lines = logs.lines_with(closed);
        assert!(lines.is_empty(), "GAVEUP-TWICE: {lines:?}");
        assert!(
            logs.lines_with("storage settlement retry dropped")
                .is_empty(),
            "GAVEUP-TWICE: a give-up logged as a retry dropped"
        );

        let refused = QuilError::ExecutionUnavailable(window_closed_error(epoch));
        note_settlement_window_closed(epoch, 1, false, 3, &filter, &refused);
        let lines = logs.lines_with(closed);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("WARN"), "{lines:?}");
        note_settlement_window_closed(epoch, 2, false, 3, &filter, &refused);
        assert_eq!(logs.lines_with("storage settlement retry dropped").len(), 1);
        assert_eq!(logs.lines_with(closed).len(), 1);
    }

    /// No proof carries a part once this node saw GLOBAL past its window's
    /// end, its seal no more than its settlement: the seal's window ends as
    /// the epoch it seals begins, the same frame, so GLOBAL refuses either
    /// (2026-11-21: 55% of one node's refused sends went with no frames
    /// left).
    #[test]
    fn a_part_past_its_window_is_not_sent() {
        let mut joint = sealing_and_settling(0xA1);
        joint.member = [0xA1; 32];
        let (_, until) =
            quil_execution::global_intrinsic::storage_seat::settlement_window(joint.part.epoch);
        crate::storage_snapshot::note_global_frame(until);
        assert!(
            window_closed(&joint),
            "premise: this node's view of GLOBAL is at the window's end"
        );
        let (out, claimed) = claim_settlements(vec![joint.clone()]);
        eprintln!("REACH stale-seal claim out={}", out.len());
        assert!(
            claimed.is_empty(),
            "a settlement past its window was claimed"
        );
        let halves: Vec<(bool, bool)> = out
            .iter()
            .map(|seat| (seat.part.seals, seat.part.settles))
            .collect();
        assert_eq!(
            halves,
            Vec::<(bool, bool)>::new(),
            "STALE-SEAL: a part past its window still sent its seal"
        );
        let (seal, alone) = joint.halves();
        let mut alone = alone.unwrap();
        alone.solo = true;
        assert!(claim_settlements(vec![alone]).0.is_empty());
        assert!(
            claim_settlements(vec![seal.unwrap()]).0.is_empty(),
            "STALE-SEAL: a seal past its window was sent"
        );
    }

    /// A seal's window ends where its seat's settlement window does: GLOBAL
    /// refuses a seal from the frame the epoch it seals begins
    /// (`storage_epoch_proof::check`), two epochs after the one settled, as
    /// the settlement window ends ([`window_closed`] reads one for both).
    #[test]
    fn a_seals_window_ends_with_its_settlements() {
        let length = quil_types::consensus::epoch_length_frames();
        for epoch in [3, 1500, 1541] {
            let part = epoch_proof::SeatProof {
                epoch,
                ..Default::default()
            };
            let (_, until) =
                quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
            eprintln!("REACH seal-window epoch={epoch} until={until}");
            assert_eq!(
                part.seal_epoch() * length,
                until,
                "the seal's window ends apart from the settlement's at epoch {epoch}"
            );
        }
    }

    /// A settlement sent alone goes out each time its worker sends it again,
    /// ten GLOBAL frames later: archives then dropped a submission no frame
    /// carried after ten frames, and a node that dropped a copy sent within
    /// 720 s of the last (46 to 57 frames at mainnet's pace on 2026-11-08)
    /// left every other one of its worker's sends unsent; the seat expired.
    #[test]
    fn a_settlement_sent_alone_again_goes_out_each_time_its_worker_sends_it() {
        let mut joint = sealing_and_settling(0x91);
        joint.member = [0x91; 32];
        let (_, alone) = joint.halves();
        let mut alone = alone.unwrap();
        alone.solo = true;
        let (_, until) =
            quil_execution::global_intrinsic::storage_seat::settlement_window(alone.part.epoch);
        crate::storage_snapshot::note_global_frame(until - 100);
        let (out, claimed) = claim_settlements(vec![alone.clone()]);
        assert_eq!((out.len(), claimed.len()), (1, 1), "the first send goes");
        crate::storage_snapshot::note_global_frame(until - 90);
        let (out, claimed) = claim_settlements(vec![alone]);
        assert_eq!(
            (out.len(), claimed.len()),
            (1, 1),
            "a settlement its worker sent alone again ten GLOBAL frames later was dropped: unsent"
        );
    }

    /// The settlements a withheld submission carries are found, in a
    /// worker's part and in a member's proof, so a coverage halt that holds
    /// one back is warned of.
    #[test]
    fn a_withheld_settlement_is_found_in_a_part_or_a_proof() {
        let mut settle = sealing_and_settling(0x91);
        settle.member = [0x91; 32];
        let (seal, settle) = settle.halves();
        let (seal, mut settle) = (seal.unwrap(), settle.unwrap());
        // As a worker sends it: an opening per frame, held leaf and query.
        let openings = settle.part.frames.len()
            * settle.claim.held.len()
            * quil_types::consensus::STORAGE_QUERIES_PER_LEAF as usize;
        settle.witness.opened = (0..openings)
            .map(|_| epoch_proof::Opened {
                value: [5; 32],
                path: vec![[6; 32]],
            })
            .collect();
        let key = (
            settle.member,
            settle.part.shard_filter.clone(),
            settle.part.epoch,
        );
        assert_eq!(settlements_in(&settle.to_bytes()), vec![key.clone()]);
        assert!(settlements_in(&seal.to_bytes()).is_empty());
        // Another shard's seal beside it: a proof lists each shard once.
        let mut sealing = seal.part.clone();
        sealing.shard_filter = vec![0x92];
        let proof = StorageEpochProof {
            member: settle.member,
            seats: vec![sealing, settle.part.clone()],
            proof: Vec::new(),
        };
        assert_eq!(settlements_in(&proof.to_canonical_bytes()), vec![key]);
        assert!(settlements_in(&[0, 0, 3, 0x24, 1]).is_empty());
        assert!(settlements_in(b"a frame header").is_empty());
    }

    /// A seat's settlement is prepared in a job of its own on every attempt,
    /// first, never in its seal's: a seal that relabels its leaves for an hour,
    /// or fails after relabelling (a leaf labelled under another replica key;
    /// mainnet, 2026-11-08), held the settlement past its window's end, and
    /// GLOBAL withheld the member's held storage share.
    #[test]
    fn a_settlement_is_never_prepared_in_its_seals_job() {
        let job = |seals, settles, announced| PartJob {
            seals,
            settles,
            announced,
        };
        assert_eq!(
            part_jobs(true, true, false),
            vec![job(false, true, true), job(true, false, true)],
            "settlement_in_seal_job on a first attempt"
        );
        assert_eq!(
            part_jobs(true, true, true),
            vec![job(false, true, false), job(true, false, true)],
            "settlement_in_seal_job sent alone"
        );
        for settle_alone in [false, true] {
            assert_eq!(
                part_jobs(false, true, settle_alone),
                vec![job(false, true, !settle_alone)]
            );
            assert_eq!(
                part_jobs(true, false, settle_alone),
                vec![job(true, false, true)]
            );
            assert!(part_jobs(false, false, settle_alone).is_empty());
        }
    }

    /// The halves of a seat prepared apart and collected together are proved
    /// as one part, as when they were prepared together: a proof lists each
    /// shard once, so apart they would take a proof each. A half sent alone
    /// is not joined, and nor are halves of different shards.
    #[test]
    fn a_seats_halves_collected_together_are_proved_as_one_part() {
        let halves = |shard| {
            let (seal, settle) = sealing_and_settling(shard).halves();
            (seal.unwrap(), settle.unwrap())
        };
        let (seal_a, settle_a) = halves(0x71);
        let (seal_b, _) = halves(0x72);
        let (seal_c, mut settle_c) = halves(0x73);
        settle_c.solo = true;
        let joined = join_halves(vec![
            settle_a,
            seal_b.clone(),
            settle_c.clone(),
            seal_a,
            seal_c.clone(),
        ]);
        let keys: Vec<(u8, bool, bool)> = joined
            .iter()
            .map(|part| {
                (
                    part.part.shard_filter[0],
                    part.part.seals,
                    part.part.settles,
                )
            })
            .collect();
        assert_eq!(
            keys,
            vec![
                (0x71, true, true),
                (0x72, true, false),
                (0x73, false, true),
                (0x73, true, false)
            ],
            "halves_not_joined"
        );
        assert_eq!(joined[0].to_bytes(), sealing_and_settling(0x71).to_bytes());
        assert_eq!(joined[1].to_bytes(), seal_b.to_bytes());
        assert_eq!(joined[2].to_bytes(), settle_c.to_bytes());
        assert_eq!(joined[3].to_bytes(), seal_c.to_bytes());
    }

    /// A seal that fails at its column commitment is final for its
    /// registration: noted once, it is not tried again, while another
    /// registration, member, shard or epoch is. Any other failure (a missing
    /// replica, a stopped relabelling) is tried again.
    #[test]
    fn a_registration_whose_columns_are_another_labelling_is_not_sealed_again() {
        let final_error =
            QuilError::InvalidArgument(quil_crypto::storage_proof::COLUMNS_NOT_REGISTERED.into());
        assert!(
            seal_failed_for_good(&final_error.to_string()),
            "columns_failure_not_final"
        );
        for passing in [
            QuilError::ExecutionUnavailable("no stored replica of leaf 00 for epoch 7".into()),
            QuilError::InvalidArgument(
                "the kept column digests are not the registered column commitment".into(),
            ),
        ] {
            assert!(!seal_failed_for_good(&passing.to_string()), "{passing}");
        }
        let (member, filter, epoch, at) = ([0x81; 32], vec![0x82; 32], 1431, 1_031_100);
        let leaves = vec![vec![0, 1], vec![2]];
        assert!(!seal_unprovable(&member, &filter, epoch, at, &leaves));
        assert!(note_unprovable_seal(&member, &filter, epoch, at, &leaves));
        assert!(
            !note_unprovable_seal(&member, &filter, epoch, at, &leaves),
            "noted twice"
        );
        assert!(
            seal_unprovable(&member, &filter, epoch, at, &leaves),
            "unprovable_seal_tried_again"
        );
        assert!(!seal_unprovable(&[0x83; 32], &filter, epoch, at, &leaves));
        assert!(!seal_unprovable(&member, &[0x84; 32], epoch, at, &leaves));
        assert!(!seal_unprovable(&member, &filter, epoch + 1, at, &leaves));
        assert!(!seal_unprovable(&member, &filter, epoch, at + 1, &leaves));
        assert!(!seal_unprovable(&member, &filter, epoch, at, &[vec![2]]));
    }

    /// The warn for a failed seal says what GLOBAL does with an unsealed
    /// seat: from the unsealed issuance epoch (mainnet 1321) to the sealed
    /// storage epoch (mainnet 1467) it pays the share at once, so nothing is
    /// withheld; from the sealed storage epoch the seat sits out, and from
    /// the seal gate recovery epoch (mainnet 1484) it serves unpaid.
    #[test]
    fn a_failed_seal_names_what_global_does_with_an_unsealed_seat() {
        use quil_types::consensus::{
            set_persistent_storage_epoch_for_thread, set_seal_gate_recovery_epoch_for_thread,
            set_sealed_storage_epoch_for_thread, set_unsealed_issuance_epoch_for_thread,
        };
        set_unsealed_issuance_epoch_for_thread(Some(1321));
        set_sealed_storage_epoch_for_thread(Some(1467));
        set_persistent_storage_epoch_for_thread(Some(1467));
        set_seal_gate_recovery_epoch_for_thread(Some(1476));
        let outcomes: Vec<&str> = [1320, 1321, 1433, 1466, 1467, 1475, 1476, 1500]
            .into_iter()
            .map(unsealed_seat_outcome)
            .collect();
        set_unsealed_issuance_epoch_for_thread(None);
        set_sealed_storage_epoch_for_thread(None);
        set_persistent_storage_epoch_for_thread(None);
        set_seal_gate_recovery_epoch_for_thread(None);
        let paid = |outcome: &str| outcome.contains("pays an unsealed participant");
        let sits_out = |outcome: &str| outcome.contains("sits out");
        let serves = |outcome: &str| outcome.contains("serves its committees");
        assert!(
            !paid(outcomes[0]) && !sits_out(outcomes[0]),
            "{}",
            outcomes[0]
        );
        for outcome in &outcomes[1..4] {
            assert!(
                paid(outcome) && !sits_out(outcome),
                "unsealed_outcome_wrong: {outcome}"
            );
        }
        for outcome in &outcomes[4..6] {
            assert!(
                sits_out(outcome) && !paid(outcome) && !serves(outcome),
                "unsealed_outcome_wrong: {outcome}"
            );
        }
        for outcome in &outcomes[6..] {
            assert!(
                serves(outcome) && !sits_out(outcome) && !paid(outcome),
                "unsealed_outcome_wrong: {outcome}"
            );
        }
    }

    /// A test's bound on a message of settlements proved together
    /// ([`settlement_message_bytes`]); 0 keeps [`SETTLEMENT_MESSAGE_BYTES`].
    pub(super) static MESSAGE_BYTES: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    /// A settlement alone on `filter`, settling `epoch`, that proves:
    /// `held` leaves of `n` nodes each (a power of two), opened at `frames`
    /// frames. Every replica node is zero, so each opening's path is the
    /// zero tree's levels, computed in `log2(n)` steps; proving costs what
    /// it costs for any replica of that size.
    fn provable_settlement(
        member: [u8; 32],
        filter: Vec<u8>,
        epoch: u64,
        frames: usize,
        held: usize,
        n: u64,
    ) -> PreparedSeat {
        use quil_crypto::storage_hash::{self as hash, Domain};
        use quil_crypto::storage_proof::{tree_depth, zero_commitment, Tree};
        let mut level = hash::ZERO;
        let mut path = Vec::with_capacity(tree_depth(n));
        for _ in 0..tree_depth(n) {
            path.push(hash::to_bytes(&level));
            level = hash::compress(&level, &level, Domain::Node);
        }
        let comm_r = zero_commitment(Tree::Replica, n).expect("a zero tree of n nodes");
        let opening = epoch_proof::Opened {
            value: hash::to_bytes(&hash::ZERO),
            path,
        };
        let per_frame =
            vec![opening; held * quil_types::consensus::STORAGE_QUERIES_PER_LEAF as usize];
        let held: Vec<HeldLeaf> = (0..held)
            .map(|i| HeldLeaf {
                leaf_id: [&filter[..], &(i as u32).to_be_bytes()].concat(),
                n,
                comm_r,
            })
            .collect();
        let frames: Vec<epoch_proof::CommittedFrame> = (0..frames as u64)
            .map(|j| epoch_proof::CommittedFrame {
                frame_number: epoch * 720 + 3 * j,
                rho_n: [j as u8 ^ 0x5a; 32],
                root: epoch_proof::openings_root(epoch * 720 + 3 * j, &per_frame)
                    .expect("a root of zero openings"),
            })
            .collect();
        let opened = per_frame
            .iter()
            .cycle()
            .take(per_frame.len() * frames.len())
            .cloned()
            .collect();
        PreparedSeat {
            member,
            part: SeatProof {
                shard_filter: filter,
                epoch,
                settles: true,
                frames: frames.clone(),
                ..Default::default()
            },
            claim: SeatClaim {
                seal_epoch: epoch + 2,
                settle_epoch: epoch,
                held,
                frames,
                ..Default::default()
            },
            witness: SeatWitness {
                certificates: Vec::new(),
                seals: Vec::new(),
                opened,
            },
            solo: true,
        }
    }

    /// Persistent settlements to prove in one job under a strict (macOS)
    /// admission whose share is below what they reserve.
    struct AboveShare {
        admission: &'static crate::storage_jobs::Admission,
        seats: Vec<PreparedSeat>,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        /// The job's hold on its seats, gone once it ended.
        job: std::sync::Weak<Proving>,
    }

    impl AboveShare {
        fn prove(seats: Vec<PreparedSeat>) -> Self {
            Self::prove_under(
                seats,
                crate::storage_jobs::Admission::strict_with_available_for_tests,
            )
        }

        /// [`Self::prove`] under the admission `admission` makes of the bytes
        /// available.
        fn prove_under(
            seats: Vec<PreparedSeat>,
            admission: fn(u64) -> &'static crate::storage_jobs::Admission,
        ) -> Self {
            quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
            let bytes = proof_reservation(&seats, true).expect("a reservation");
            // Three quarters of what is available is the jobs' share.
            let admission = admission(bytes);
            let sent = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
            let publish: Publish = {
                let sent = sent.clone();
                Arc::new(move |bytes| sent.lock().unwrap().push(bytes))
            };
            let held = Proving::hold(&seats);
            let job = Arc::downgrade(&held);
            prove_held_in(admission, seats.clone(), publish, held);
            quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
            Self {
                admission,
                seats,
                sent,
                job,
            }
        }

        /// Whether the job ended; false once it waits for its memory
        /// through passes that began after this call.
        fn ends(&self) -> bool {
            let hang = Instant::now() + Duration::from_secs(300);
            while self.job.strong_count() > 0 {
                if self.admission.waits_through_for_tests(3) {
                    return false;
                }
                assert!(
                    Instant::now() < hang,
                    "setup: the proof job neither waits nor ends"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            true
        }

        /// The settlements that went out, sorted.
        fn settled(&self) -> Vec<SettlementKey> {
            let sent = self.sent.lock().unwrap();
            let mut keys: Vec<_> = sent
                .iter()
                .flat_map(|bytes| settlements_in(bytes))
                .collect();
            keys.sort();
            keys
        }
    }

    /// A small settlement of `member` at epoch 1500 that proves.
    fn small_settlement(member: u8, shard: u8, solo: bool) -> PreparedSeat {
        let mut seat = provable_settlement([member; 32], vec![shard; 35], 1500, 4, 2, 1 << 10);
        seat.solo = solo;
        seat
    }

    /// The first GLOBAL frame of epoch 1500's settlement window, the first
    /// near its end, and its end.
    fn window_1500() -> (u64, u64, u64) {
        let (from, until) = quil_execution::global_intrinsic::storage_seat::settlement_window(1500);
        let near = crate::storage_snapshot::settlement_near_from(1500);
        assert!(from < near && near < until, "setup: {from} {near} {until}");
        (from, near, until)
    }

    /// On persistent storage's schedule a proof of settlements only, above
    /// the jobs' share under strict (macOS) admission, starts alone near the
    /// end of its window: sent alone, sent first through its member's
    /// collection, or of several. It waited until the window had closed.
    #[test]
    fn persistent_settlements_above_the_share_start_alone_near_their_windows_end() {
        let (_, near, _) = window_1500();
        crate::storage_snapshot::note_global_frame(near);
        for (kind, seats) in [
            ("sent alone", vec![small_settlement(0xb1, 0x70, true)]),
            ("sent first", vec![small_settlement(0xb2, 0x70, false)]),
            (
                "several",
                vec![
                    small_settlement(0xb3, 0x70, true),
                    small_settlement(0xb3, 0x71, true),
                ],
            ),
        ] {
            let proof = AboveShare::prove(seats);
            assert!(
                proof.ends(),
                "PERSISTENT-NEAR-WAITS: a settlement proof ({kind}) still waits for memory near \
                 its window's end"
            );
            let mut want: Vec<_> = proof.seats.iter().map(settlement_key).collect();
            want.sort();
            assert_eq!(
                proof.settled(),
                want,
                "{kind}: each settlement goes out once"
            );
        }
    }

    /// Such a settlement does not start alone before its window's end is
    /// near: it would push other applications' memory out for nothing.
    #[test]
    fn a_persistent_settlement_above_the_share_waits_until_its_windows_end_is_near() {
        let (_, near, _) = window_1500();
        crate::storage_snapshot::note_global_frame(near - 1);
        let proof = AboveShare::prove(vec![small_settlement(0xb4, 0x70, true)]);
        assert!(
            !proof.ends(),
            "PERSISTENT-EARLY: a settlement above the share started before its window's end was \
             near"
        );
        assert_eq!(proof.admission.held_bytes(), 0);
        assert!(proof.settled().is_empty());
        crate::storage_snapshot::note_global_frame(near);
        assert!(proof.ends(), "it still waits near its window's end");
        assert_eq!(proof.settled().len(), 1);
    }

    /// Such a settlement stops waiting as its window closes, unsent, and its
    /// stamps go back: they would drop its worker's next part as one a proof
    /// on its way covers.
    #[test]
    fn a_persistent_settlement_gives_up_as_its_window_closes_and_returns_its_stamps() {
        let (from, _, until) = window_1500();
        crate::storage_snapshot::note_global_frame(from);
        let proof = AboveShare::prove(vec![small_settlement(0xb5, 0x70, true)]);
        assert!(!proof.ends(), "setup: the settlement did not wait");
        let stamped = || {
            let proved = proved().lock().unwrap();
            proved
                .iter()
                .any(|((member, _), stamps)| *member == [0xb5; 32] && !stamps.is_empty())
        };
        assert!(
            stamped(),
            "setup: the settlement has no stamp while it waits"
        );
        crate::storage_snapshot::note_global_frame(until);
        assert!(
            proof.ends(),
            "PERSISTENT-KEPT: a settlement still waits for memory after its window closed"
        );
        assert!(proof.settled().is_empty(), "sent after its window closed");
        assert_eq!(proof.admission.held_bytes(), 0);
        assert!(
            !stamped() && !recently_proved(&proof.seats[0]),
            "PERSISTENT-STAMPS: a settlement given up kept its stamps"
        );
    }

    /// A part of `member` that seals epoch 1502 and settles epoch 1500.
    fn mixed_part(member: u8, shard: u8) -> PreparedSeat {
        let mut seat = sealing_and_settling(shard);
        seat.member = [member; 32];
        seat.part.epoch = 1500;
        seat.claim.seal_epoch = 1502;
        seat.claim.settle_epoch = 1500;
        seat
    }

    /// Whether `member` has a stamp of a proof on its way.
    fn stamped(member: u8) -> bool {
        let proved = proved().lock().unwrap();
        proved
            .iter()
            .any(|((of, _), stamps)| *of == [member; 32] && !stamps.is_empty())
    }

    /// A proof with a part that seals stops waiting for memory at the first
    /// frame GLOBAL refuses it, not one before, unsent, with one warning,
    /// and its stamps go back: it held its member's lane until memory was
    /// free, and its stamps dropped the worker's next part.
    #[test]
    fn a_proof_with_a_seal_gives_up_memory_as_its_window_closes_and_returns_its_stamps() {
        let (from, _, until) = window_1500();
        crate::storage_snapshot::note_global_frame(from);
        let logs = crate::outage::test_logs::CapturedLogs::default();
        logs.install_for_process();
        let proof = AboveShare::prove(vec![mixed_part(0xb7, 0x70)]);
        assert!(!proof.ends(), "setup: the proof did not wait");
        assert!(stamped(0xb7), "setup: no stamp while it waits");
        // Memory in use, so that it does not start alone near the end.
        let hold = proof.admission.reserve(1);
        crate::storage_snapshot::note_global_frame(until - 1);
        assert!(
            !proof.ends(),
            "MIXED-EARLY: a proof with a seal does not wait for memory at its window's last frame"
        );
        crate::storage_snapshot::note_global_frame(until);
        assert!(
            proof.ends(),
            "MIXED-KEPT: a proof with a seal still waits for memory after its window closed"
        );
        assert!(
            proof.sent.lock().unwrap().is_empty(),
            "sent after its window closed"
        );
        assert_eq!(proof.admission.held_bytes(), 1);
        assert!(
            !stamped(0xb7) && !recently_proved(&proof.seats[0]),
            "a proof with a seal given up kept its stamps"
        );
        let lines = logs.lines_with(crate::storage_snapshot::tests::WAIT_ENDED);
        assert!(
            lines.len() == 1
                && lines[0].contains("WARN")
                && lines[0].contains(&format!(" epoch=1500 window_end={until} bytes="))
                && lines[0].contains(" waited_seconds=")
                && lines[0].contains(" lane=")
                && lines[0].contains(" label=\"member epoch proof\""),
            "{lines:?}"
        );
        drop(hold);
    }

    /// Under strict (macOS) admission a proof with a part that seals, above
    /// the jobs' share, starts alone once its window's end is near, and not
    /// before.
    #[test]
    fn a_proof_with_a_seal_above_the_share_starts_alone_near_its_windows_end() {
        let (_, near, _) = window_1500();
        crate::storage_snapshot::note_global_frame(near - 1);
        let proof = AboveShare::prove(vec![mixed_part(0xb8, 0x70)]);
        assert!(
            !proof.ends(),
            "MIXED-ALONE-EARLY: a proof with a seal started alone before its window's end was near"
        );
        crate::storage_snapshot::note_global_frame(near);
        assert!(
            proof.ends(),
            "MIXED-NEAR-WAITS: a proof with a seal still waits for memory near its window's end"
        );
    }

    /// A stopping node ends such a wait inside its window, with no warning.
    #[test]
    fn a_stopping_node_ends_a_seals_wait_for_memory_unwarned() {
        use crate::storage_jobs::Admission;
        let (from, ..) = window_1500();
        crate::storage_snapshot::note_global_frame(from);
        let logs = crate::outage::test_logs::CapturedLogs::default();
        logs.install_for_process();
        let proof = AboveShare::prove_under(
            vec![mixed_part(0xb9, 0x70)],
            Admission::strict_stopping_for_tests,
        );
        assert!(!proof.ends(), "setup: the proof did not wait");
        Admission::stop_for_tests();
        assert!(
            proof.ends(),
            "MIXED-STOPPING: a proof with a seal still waits for memory on a stopping node"
        );
        assert!(proof.sent.lock().unwrap().is_empty());
        let lines = logs.lines_with(crate::storage_snapshot::tests::WAIT_ENDED);
        assert!(
            lines.is_empty(),
            "MIXED-STOP-WARNED: a stopping node warned of a closed window: {lines:?}"
        );
    }

    /// The proofs of a member's 109 collected settlements, a lane each,
    /// together reserve no more than the jobs' share of what is available,
    /// however many ask at once; the others start as those end. Each judged
    /// by itself, all five started, on more than the host had available.
    #[test]
    fn a_members_collected_settlements_together_stay_within_the_jobs_share() {
        const GIB: u64 = 1 << 30;
        let (from, ..) = window_1500();
        crate::storage_snapshot::note_global_frame(from);
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
        let seats = (0..109).map(|shard| small_settlement(0xb6, shard, false));
        let proofs = chunks(seats.collect(), chunk_leaves(), chunk_bytes());
        quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
        let sizes: Vec<_> = proofs.iter().map(Vec::len).collect();
        assert_eq!(sizes, [23, 23, 23, 23, 17], "setup: the proofs' seats");
        let admission = crate::storage_jobs::Admission::with_available_for_tests(8 * GIB);
        let (memory, granted) = std::sync::mpsc::channel();
        for proof in &proofs {
            let bytes = proof_reservation(proof, true).expect("a reservation");
            let memory = memory.clone();
            std::thread::spawn(move || {
                let _ = memory.send(crate::storage_snapshot::settlement_memory_in(
                    admission, bytes, 1500,
                ));
            });
        }
        admission.waits_of_for_tests(proofs.len());
        let held = admission.held_bytes();
        assert!(
            held <= 6 * GIB,
            "SETTLEMENTS-OVER-SHARE: {held} bytes reserved at once of a 6 GiB share"
        );
        for _ in &proofs {
            let memory = granted.recv_timeout(Duration::from_secs(120));
            assert!(
                memory.is_ok_and(|memory| memory.is_some()),
                "a settlement never had its turn"
            );
        }
    }

    /// Settlements proved together never go out in a message larger than
    /// archives assume of a proof ([`SETTLEMENT_MESSAGE_BYTES`]): a group
    /// whose message would be is proved again as halves, each settlement
    /// still goes out once, and the halves are kept for the next send.
    #[test]
    fn settlements_proved_together_never_make_a_message_over_its_bound() {
        let member = [0x7c; 32];
        let seats: Vec<PreparedSeat> = (0..4u8)
            .map(|i| provable_settlement(member, vec![0x70 + i; 35], 1500, 4, 2, 1 << 10))
            .collect();
        let one = prove(vec![seats[0].clone()])
            .expect("one settlement proves")
            .len();
        let all = prove(seats.clone()).expect("four settlements prove").len();
        assert!(
            all > one + 1,
            "four settlements proved together make no larger a message than one: the test proves nothing"
        );
        let bound = (one + all) / 2;
        MESSAGE_BYTES.store(bound, std::sync::atomic::Ordering::Relaxed);
        let sent = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let publish: Publish = {
            let sent = sent.clone();
            Arc::new(move |bytes| sent.lock().unwrap().push(bytes))
        };
        prove_and_publish(seats.clone(), publish);
        let settled = || {
            sent.lock()
                .unwrap()
                .iter()
                .flat_map(|bytes| settlements_in(bytes.as_slice()))
                .count()
        };
        let deadline = Instant::now() + Duration::from_secs(120);
        while settled() < seats.len() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        MESSAGE_BYTES.store(0, std::sync::atomic::Ordering::Relaxed);
        let sent = sent.lock().unwrap().clone();
        for bytes in &sent {
            let carried = settlements_in(bytes).len();
            assert!(
                carried < 2 || bytes.len() <= bound,
                "settlement_message_over_cap: {carried} settlements went out in {} bytes, over {bound}",
                bytes.len()
            );
        }
        let mut keys: Vec<SettlementKey> = sent
            .iter()
            .flat_map(|bytes| settlements_in(bytes.as_slice()))
            .collect();
        keys.sort();
        let mut want: Vec<SettlementKey> = seats.iter().map(settlement_key).collect();
        want.sort();
        assert_eq!(keys, want, "each settlement goes out once");
        assert!(
            seats.iter().all(|seat| proof_seats(seat) <= 2),
            "a group too large to send is proved as halves next time too"
        );
    }

    /// Through the proof job ([`prove_and_publish`]), a proof of several
    /// leaves out a settlement committed GLOBAL state shows settled and
    /// still sends the others, and a settlement published alone never
    /// shares a message after: GLOBAL refuses such a message whole, and
    /// re-sent batches carrying settled seats left their open seats
    /// unsettled (mainnet, 2026-11-13).
    #[test]
    fn proof_jobs_send_no_settled_seat_and_no_settlement_sent_alone_with_others() {
        let sent = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let publish: Publish = {
            let sent = sent.clone();
            Arc::new(move |bytes| sent.lock().unwrap().push(bytes))
        };
        let messages = || -> Vec<Vec<SettlementKey>> {
            sent.lock()
                .unwrap()
                .iter()
                .map(|bytes| settlements_in(bytes.as_slice()))
                .collect()
        };
        let carried = || -> Vec<SettlementKey> { messages().into_iter().flatten().collect() };
        let wait_for = |keys: &[SettlementKey]| {
            let deadline = Instant::now() + Duration::from_secs(120);
            while !keys.iter().all(|key| carried().contains(key)) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        let seat = |member: u8, shard: u8| {
            provable_settlement([member; 32], vec![shard; 35], 1500, 4, 2, 1 << 10)
        };

        // One of three settlements shows settled in committed state.
        let (a, settled, b) = (seat(0x61, 0x70), seat(0x61, 0x71), seat(0x61, 0x72));
        let settled_key = settlement_key(&settled);
        let view_key = settled_key.clone();
        set_settled_view(Arc::new(
            move |member: &[u8; 32], filter: &[u8], epoch: u64| {
                (*member == view_key.0 && filter == view_key.1.as_slice() && epoch == view_key.2)
                    .then_some(1_070_300)
            },
        ));
        let open = [settlement_key(&a), settlement_key(&b)];
        let view = settled_view().read().unwrap().clone().expect("a view");
        assert!(
            view(&settled_key.0, &settled_key.1, 1500).is_some()
                && open.iter().all(|key| view(&key.0, &key.1, key.2).is_none()),
            "the view shows one seat settled, the others owed: the test proves nothing"
        );
        prove_and_publish(vec![a, settled, b], publish.clone());
        wait_for(&open);
        assert!(
            !carried().contains(&settled_key),
            "settled_seat_published: a proof carried a seat committed state shows settled"
        );
        assert!(
            open.iter().all(|key| carried().contains(key)),
            "open_seats_unsent: the open seats of a proof with a settled one did not go out"
        );

        // One settlement goes alone, then in a proof of several.
        let (a, k, b) = (seat(0x62, 0x73), seat(0x62, 0x74), seat(0x62, 0x75));
        let k_key = settlement_key(&k);
        prove_and_publish(vec![k.clone()], publish.clone());
        wait_for(std::slice::from_ref(&k_key));
        assert!(
            messages().contains(&vec![k_key.clone()]),
            "the settlement did not go out alone first: the test proves nothing"
        );
        let others = [settlement_key(&a), settlement_key(&b)];
        prove_and_publish(vec![a, k, b], publish);
        wait_for(&others);
        let shared = messages()
            .iter()
            .filter(|message| message.len() > 1 && message.contains(&k_key))
            .count();
        assert_eq!(
            shared, 0,
            "sent_alone_shared: a settlement published alone went out in a proof of several"
        );
        assert!(
            others.iter().all(|key| carried().contains(key)),
            "others_unsent: the rest of a proof with a settlement sent alone did not go out"
        );
    }

    /// A member's settlements alone of one epoch prove in one lane, one
    /// proof at a time, whichever of them each proof carries: a group and a
    /// later proof of one of its seats never prove side by side, and GLOBAL
    /// refuses a proof whole when a seat in it already settled.
    #[test]
    fn a_members_settlements_alone_of_one_epoch_prove_in_one_lane() {
        let member = [0x5d; 32];
        let alone = |shard: u8, epoch: u64| {
            let mut part = settling(shard, epoch, true);
            part.member = member;
            part
        };
        let group = proof_lane(&[alone(1, 1500), alone(2, 1500)], true, true);
        let one = proof_lane(&[alone(2, 1500)], true, true);
        assert_eq!(
            group, one,
            "lanes_by_set: a group and a later proof of one of its seats proved side by side"
        );
        assert_eq!(one, proof_lane(&[alone(3, 1500)], true, true));
        assert_ne!(
            one,
            proof_lane(&[alone(2, 1501)], true, true),
            "another epoch's settlements wait for none of these"
        );
        let mut other = alone(2, 1500);
        other.member = [0x5e; 32];
        assert_ne!(
            one,
            proof_lane(&[other], true, true),
            "nor another member's"
        );
        assert!(one.starts_with(SETTLEMENT_LANE));
    }

    /// Frames, held leaves and nodes a leaf of the seat a mainnet node
    /// prepared (2026-11-12): a 169,219-byte part, proved alone into a
    /// 692,872-byte message.
    const MAINNET_FRAMES: usize = 26;
    const MAINNET_HELD: usize = 4;
    const MAINNET_NODES: u64 = 1 << 24;

    /// The `i`th of `member`'s settlements of mainnet's size, at epoch 1500.
    fn mainnet_settlement(member: [u8; 32], i: usize) -> PreparedSeat {
        settlement_of_size(member, i, MAINNET_FRAMES, MAINNET_HELD)
    }

    /// The `i`th of `member`'s settlements at epoch 1500, of `held` leaves
    /// of mainnet's size opened at `frames` frames.
    fn settlement_of_size(member: [u8; 32], i: usize, frames: usize, held: usize) -> PreparedSeat {
        let mut filter = vec![0x11; 33];
        filter.extend_from_slice(&(i as u16).to_be_bytes());
        provable_settlement(member, filter, 1500, frames, held, MAINNET_NODES)
    }

    /// A proof of a member's settlements reserves at least the memory it
    /// was measured to take at mainnet's size
    /// ([`measure_settlements_proved_together_at_mainnet_size`], median
    /// peak RSS of 3 runs, 2026-11-12): proved together, 24 seats took
    /// 2,098 MB where their AIR estimate was 1,536 MB, so the cap on a
    /// group's memory bound 37% late and the node admitted proofs beside
    /// it that its memory did not hold.
    #[test]
    fn a_settlement_proof_reserves_what_it_was_measured_to_take() {
        let member = [0x3f; 32];
        let seats: Vec<PreparedSeat> = (0..24).map(|i| mainnet_settlement(member, i)).collect();
        for (k, peak) in [
            (1, 132_600_000u64),
            (4, 407_900_000),
            (12, 1_089_000_000),
            (24, 2_100_000_000),
        ] {
            let reserved = proving_bytes(&seats[..k]).expect("an estimate");
            assert!(
                reserved >= peak,
                "settlement_under_reserved: {k} settlements reserve {reserved} bytes, \
                 measured to take {peak}"
            );
        }
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
        let grouped = chunks(seats, chunk_leaves(), chunk_bytes());
        quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
        let sizes: Vec<usize> = grouped.iter().map(Vec::len).collect();
        assert!(
            sizes.len() > 1,
            "settlement_under_reserved: 24 settlements went in one proof, over its memory"
        );
        assert!(
            // The 1.5x estimate margin caps a group at 19 mainnet-size seats under 2 GiB.
            sizes[0] >= 18,
            "settlements_split_small: the reservation's margin cut a group to {sizes:?}"
        );
    }

    /// Reads `field` (in kB) of this process's `/proc/self/status`, in bytes.
    fn status_bytes(field: &str) -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| {
                status.lines().find_map(|line| {
                    let rest = line.strip_prefix(field)?.strip_prefix(':')?;
                    rest.trim()
                        .trim_end_matches("kB")
                        .trim()
                        .parse::<u64>()
                        .ok()
                })
            })
            .map_or(0, |kb| kb * 1024)
    }

    /// What a member's settlements proved together cost at mainnet's size,
    /// against one alone: the message's bytes, seconds proving and
    /// verifying, the process's peak RSS while proving (VmHWM, reset just
    /// before) and the memory admission reserves ([`proving_bytes`]). A seat
    /// is the one a mainnet node prepared (2026-11-12): 26 frames, 4 held
    /// leaves of 2^24 nodes, a 169,219-byte part, proved alone into a
    /// 692,872-byte message. Runs only with `QUIL_SETTLE_MEASURE` set to the
    /// seats to prove, or `max` for the first proof [`chunks`] makes of the
    /// largest mainnet member's 109 seats; prints one `SETTLE-MEASURE` line.
    /// `QUIL_SETTLE_HELD` and `QUIL_SETTLE_FRAMES` give each seat other
    /// leaves and frames. Fails when the peak passes the reservation.
    #[test]
    fn measure_settlements_proved_together_at_mainnet_size() {
        let Ok(want) = std::env::var("QUIL_SETTLE_MEASURE") else {
            println!("SETTLE-MEASURE skipped: QUIL_SETTLE_MEASURE is not set");
            return;
        };
        let member = [0x3e; 32];
        let size = |name: &str, mainnet: usize| {
            std::env::var(name).map_or(mainnet, |n| n.parse().expect("a count"))
        };
        let frames = size("QUIL_SETTLE_FRAMES", MAINNET_FRAMES);
        let held = size("QUIL_SETTLE_HELD", MAINNET_HELD);
        let seat = |i: usize| settlement_of_size(member, i, frames, held);
        let seats: Vec<PreparedSeat> = if want == "max" {
            quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
            let first = chunks((0..109).map(seat).collect(), chunk_leaves(), chunk_bytes())
                .into_iter()
                .next()
                .expect("a proof");
            quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
            first
        } else {
            let k: usize = want
                .parse()
                .expect("QUIL_SETTLE_MEASURE: a seat count or max");
            (0..k).map(seat).collect()
        };
        let k = seats.len();
        let part_bytes: usize = seats.iter().map(PreparedSeat::part_bytes).sum();
        let worker_bytes: usize = seats.iter().map(|seat| seat.to_bytes().len()).sum();
        let estimate = proving_bytes(&seats).expect("an estimate");
        let claim = EpochClaim {
            member,
            seats: seats.iter().map(|seat| seat.claim.clone()).collect(),
        };
        let base_rss = status_bytes("VmRSS");
        let reset = std::fs::write("/proc/self/clear_refs", "5").is_ok();
        let started = Instant::now();
        let message = prove(seats).expect("the settlements prove");
        let prove_ms = started.elapsed().as_millis();
        let peak_rss = status_bytes("VmHWM");
        let proof = StorageEpochProof::from_canonical_bytes(&message).expect("a message");
        let started = Instant::now();
        claim.verify(&proof.proof).expect("the proof verifies");
        let verify_ms = started.elapsed().as_millis();
        println!(
            "SETTLE-MEASURE k={k} frames={frames} held={held} nodes={MAINNET_NODES} message_bytes={} \
             stark_bytes={} part_bytes={part_bytes} worker_part_bytes={worker_bytes} \
             message_per_seat={} prove_ms={prove_ms} verify_ms={verify_ms} peak_rss_bytes={peak_rss} \
             base_rss_bytes={base_rss} rss_reset={reset} estimate_bytes={estimate} \
             over_message_bound={} due_encoding_bytes={} due_cap_bytes={} cpus={}",
            message.len(),
            proof.proof.len(),
            message.len() / k,
            message.len() > SETTLEMENT_MESSAGE_BYTES,
            // What work due now on one such leaf reserves, ordered beside
            // this proof's reservation (`crate::storage_snapshot::persistent`).
            quil_crypto::storage_proof::encoding_owned_with_labels_bytes(MAINNET_NODES),
            MAINNET_NODES * 32,
            std::thread::available_parallelism().map_or(0, usize::from),
        );
        assert!(
            peak_rss > 0 && peak_rss <= estimate,
            "settle_measure_over: {held} leaves at {frames} frames peaked at {peak_rss} bytes, \
             {estimate} reserved"
        );
    }

    /// The shards of `seats`, in order.
    fn shards_of(seats: &[PreparedSeat]) -> Vec<u8> {
        seats.iter().map(|seat| seat.part.shard_filter[0]).collect()
    }

    /// What [`batch_to_send`] makes of `seats`: the shards of the proof
    /// still to make and of the settlements to prove alone.
    fn sent(seats: Vec<PreparedSeat>) -> Option<(Vec<u8>, Vec<u8>)> {
        batch_to_send(seats).map(|(kept, apart)| (shards_of(&kept), shards_of(&apart)))
    }

    /// A hold of a settlement an archive took ends at whichever comes first:
    /// the view reaching [`SETTLEMENT_RESEND_FRAMES`] past the taking, a retry
    /// interval, [`TAKEN_HOLD`] of wall time, and its window's closing
    /// frames. Its last frame held and first frame free, for each.
    #[test]
    fn a_taken_settlements_hold_ends_at_the_view_a_retry_interval_and_the_closing_frames() {
        let epoch = 1500;
        let (from, until) =
            quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
        let (at, retry) = (from + 5, crate::storage_snapshot::seal_retry_frames());
        let closing = until - settle_closing_frames();
        let end = |at, head, view, secs| hold_end(epoch, at, head, view, Duration::from_secs(secs));
        assert_eq!(
            (
                end(at, at + 20, Some(at + 9), 1),
                end(at, at + 20, Some(at + 10), 1)
            ),
            (None, Some(HoldEnd::ViewRefreshed)),
            "HOLD-VIEW: the hold does not end exactly once the view could show the settlement recorded"
        );
        assert_eq!(
            (
                end(at, at + retry - 1, None, 1),
                end(at, at + retry, Some(at), 1)
            ),
            (None, Some(HoldEnd::TimedOut)),
            "HOLD-FRAMES: the hold does not end exactly a retry interval after the taking"
        );
        assert_eq!(
            (end(at, at, None, 599), end(at, at, None, 600)),
            (None, Some(HoldEnd::TimedOut)),
            "HOLD-CLOCK: the hold does not end by the clock while GLOBAL's head stands still"
        );
        assert_eq!(
            (
                end(closing - 5, closing - 1, None, 1),
                end(closing - 5, closing, None, 1)
            ),
            (None, Some(HoldEnd::Closing)),
            "HOLD-CLOSING: the hold does not end at the window's closing frames"
        );
    }

    /// This node's GLOBAL head, and the frame its committed view shows, as
    /// the returned cells say.
    fn progress_at(head: u64, view: u64) -> Arc<(AtomicU64, AtomicU64)> {
        let cells = Arc::new((AtomicU64::new(head), AtomicU64::new(view)));
        let read = cells.clone();
        set_global_progress(Arc::new(move || {
            (
                Some(read.0.load(Ordering::SeqCst)),
                Some(read.1.load(Ordering::SeqCst)),
            )
        }));
        cells
    }

    /// Only a settlement an archive took is held: one refused for now, or
    /// unanswered, goes again at its resend. Released, it goes once, and is
    /// held again only once an archive takes it again.
    #[test]
    fn only_a_settlement_an_archive_took_is_held_and_a_release_lasts_until_it_is_taken_again() {
        let epoch = 1500;
        let (from, _) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
        let progress = progress_at(from + 1, from);
        let seats = settlements_of(61, &[(1, epoch), (2, epoch)]);
        let member = seats[0].member;
        let held = |shard: u8| settlement_held(&member, &[shard], epoch);
        made_and_answered_each(
            seats[1..].to_vec(),
            &[ArchiveAnswer::RefusedForRoom, ArchiveAnswer::Unknown],
        );
        assert!(
            !held(1) && !held(2),
            "HOLD-REFUSED: a settlement no archive took is held"
        );
        made_and_answered(seats[..1].to_vec(), ArchiveAnswer::Taken);
        progress.0.store(from + 11, Ordering::SeqCst);
        assert!(
            held(1) && held(1),
            "HOLD-TAKEN: a settlement an archive took goes again before the view could show it"
        );
        assert!(!held(2), "HOLD-REFUSED: another seat's settlement is held");
        progress.1.store(from + 11, Ordering::SeqCst);
        assert!(
            !held(1) && !held(1),
            "HOLD-RELEASED: still owed in a view that could show it, the settlement does not go"
        );
        made_and_answered(seats[..1].to_vec(), ArchiveAnswer::Taken);
        assert!(
            held(1),
            "HOLD-AGAIN: taken again, the settlement is not held again"
        );
    }

    /// The sends a hold skipped count toward halving the settlement's
    /// proofs: with its view still, a seat whose proofs GLOBAL refuses
    /// leaves its peers as soon as it did when sent every ten frames.
    #[test]
    fn the_sends_a_hold_skipped_count_toward_halving_its_proofs() {
        let epoch = 1500;
        let (from, _) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
        let progress = progress_at(from, from);
        let seats = settlements_of(62, &[(1, epoch), (2, epoch)]);
        let key = settlement_key(&seats[0]);
        let member = seats[0].member;
        assert_eq!(
            made_and_answered(seats, ArchiveAnswer::Taken),
            vec![vec![1, 2]],
            "premise: one proof of both"
        );
        let sends = || batching().lock().unwrap()[&key].sends;
        let before = sends();
        progress.0.store(from + 10, Ordering::SeqCst);
        assert!(settlement_held(&member, &[1], epoch), "premise: held");
        progress.0.store(
            from + crate::storage_snapshot::seal_retry_frames(),
            Ordering::SeqCst,
        );
        assert!(!settlement_held(&member, &[1], epoch), "premise: released");
        assert_eq!(
            sends() - before,
            3,
            "HOLD-HALVING: the sends at 10, 20 and 30 frames the hold skipped do not count"
        );
    }

    /// `seats`, sent at `sent` and taken there after `answered` frames, held
    /// once due again and released at `release`, where they are sent again.
    fn held_and_sent_again(
        progress: &(AtomicU64, AtomicU64),
        seats: &[PreparedSeat],
        (sent, answered, release): (u64, u64, u64),
    ) -> Vec<Vec<u8>> {
        let held = || {
            seats
                .iter()
                .filter(|seat| {
                    settlement_held(&seat.member, &seat.part.shard_filter, seat.part.epoch)
                })
                .count()
        };
        progress.0.store(sent + answered, Ordering::SeqCst);
        let proofs = made_and_answered(seats.to_vec(), ArchiveAnswer::Taken);
        progress
            .0
            .store(sent + SETTLEMENT_RESEND_FRAMES, Ordering::SeqCst);
        assert_eq!(held(), seats.len(), "premise: held once due again");
        progress.0.store(release, Ordering::SeqCst);
        progress.1.store(release, Ordering::SeqCst);
        assert_eq!(held(), 0, "premise: released at {release}");
        proofs
    }

    /// The sends counted of a settlement sent at 0, held and sent again at
    /// each frame of `releases` after the last, the last included.
    fn counted_through_holds(member: u8, releases: &[u64]) -> u32 {
        let epoch = 1500;
        let (from, _) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
        let progress = progress_at(from, 0);
        let seats = settlements_of(member, &[(1, epoch), (2, epoch)]);
        let mut sent = from;
        for &frames in releases {
            progress.1.store(0, Ordering::SeqCst);
            held_and_sent_again(&progress, &seats, (sent, 1, sent + frames));
            sent += frames;
        }
        made_and_answered(seats.clone(), ArchiveAnswer::Taken);
        let counted = batching().lock().unwrap()[&settlement_key(&seats[0])].sends;
        counted - 1
    }

    /// A settlement taken a frame after it went and held counts, once sent
    /// again, the sends due every ten frames from its first: counted from
    /// the taking and rounded down, the one due at ten frames was lost.
    #[test]
    fn a_held_settlement_counts_the_sends_due_since_it_went() {
        for (member, release) in [(71, 19), (72, 20), (73, 29), (74, 39), (75, 40)] {
            assert_eq!(
                u64::from(counted_through_holds(member, &[release])),
                release / SETTLEMENT_RESEND_FRAMES,
                "HOLD-COUNT: released {release} frames after its send, a settlement counts other sends than were due"
            );
        }
    }

    /// The frames a release comes after the last send due count in the next
    /// hold: 19 frames each, three holds count five sends, not three.
    #[test]
    fn holds_carry_the_frames_their_releases_come_late() {
        assert_eq!(
            (
                counted_through_holds(76, &[19, 19]),
                counted_through_holds(77, &[19, 19, 19]),
                counted_through_holds(78, &[11, 19, 11]),
            ),
            (3, 5, 4),
            "HOLD-CARRY: holds in a row count other sends than were due in their frames"
        );
    }

    /// Sends a hold skipped past the count that halves a settlement's proofs
    /// count toward halving them again.
    #[test]
    fn sends_held_past_the_halving_count_toward_the_next() {
        let progress = progress_at(0, 0);
        let (from, _) = quil_execution::global_intrinsic::storage_seat::settlement_window(1500);
        let seats = settlements_of(79, &[(1, 1500), (2, 1500), (3, 1500), (4, 1500)]);
        for _ in 1..BATCHED_SETTLEMENT_SENDS - 1 {
            made_and_answered(seats.clone(), ArchiveAnswer::Taken);
        }
        // The fifth send; those due at 10, 20 and 30 frames were held.
        let whole = held_and_sent_again(&progress, &seats, (from, 1, from + 40));
        let halves = made_and_answered(seats.clone(), ArchiveAnswer::Taken);
        assert_eq!(
            (whole, halves),
            (vec![vec![1, 2, 3, 4]], vec![vec![1, 2], vec![3, 4]]),
            "premise: halved at its sixth send"
        );
        assert_eq!(
            batching().lock().unwrap()[&settlement_key(&seats[0])].sends,
            3,
            "HOLD-SURPLUS: the sends held past the halving do not count toward the next"
        );
    }

    /// Taken again while held, as by a copy still on its way, a settlement
    /// keeps the sends held until then.
    #[test]
    fn a_settlement_taken_again_while_held_keeps_its_held_sends() {
        let (from, _) = quil_execution::global_intrinsic::storage_seat::settlement_window(1500);
        let progress = progress_at(from + 1, 0);
        let seats = settlements_of(80, &[(1, 1500), (2, 1500)]);
        let (key, member) = (settlement_key(&seats[0]), seats[0].member);
        made_and_answered(seats, ArchiveAnswer::Taken);
        progress.0.store(from + 10, Ordering::SeqCst);
        assert!(settlement_held(&member, &[1], 1500), "premise: held");
        progress.0.store(from + 15, Ordering::SeqCst);
        note_archive_answer(
            &member,
            &[(vec![1], 1500, false, true)],
            ArchiveAnswer::Taken,
        );
        assert!(settlement_held(&member, &[1], 1500), "premise: held still");
        progress.0.store(from + 30, Ordering::SeqCst);
        progress.1.store(from + 30, Ordering::SeqCst);
        assert!(!settlement_held(&member, &[1], 1500), "premise: released");
        assert_eq!(
            batching().lock().unwrap()[&key].sends,
            3,
            "HOLD-RETAKEN: the sends held before the settlement was taken again do not count"
        );
    }

    /// [`a_refused_seat_holds_its_peers_back_less_than_their_window`] with
    /// every send taken a frame later, held, and released 19 frames after
    /// it: every settlement still goes alone before the closing frames.
    #[test]
    fn a_refused_seat_held_after_each_send_holds_its_peers_back_less_than_their_window() {
        let (from, until) = quil_execution::global_intrinsic::storage_seat::settlement_window(1500);
        let parts: Vec<(u8, u64)> = (0..109).map(|shard| (shard, 1500)).collect();
        let seats = settlements_of(0xb8, &parts);
        let closing = until - settle_closing_frames();
        let mut sent = from + crate::storage_snapshot::seal_retry_frames();
        let progress = progress_at(sent, 0);
        let mut largest = 0;
        while sent + 19 < closing {
            progress.1.store(0, Ordering::SeqCst);
            let proofs = held_and_sent_again(&progress, &seats, (sent, 1, sent + 19));
            let most = proofs.iter().map(Vec::len).max().unwrap_or(0);
            largest = largest.max(most);
            if most == 1 {
                break;
            }
            sent += 19;
        }
        assert!(
            largest > 16,
            "the settlements went in groups of {largest} at most: the test proves nothing"
        );
        let last = made_and_answered(seats, ArchiveAnswer::Taken);
        assert!(
            last.iter().all(|proof| proof.len() == 1),
            "HOLD-WINDOW: settlements still went beside others at frame {sent}, {} frames before the closing ones",
            closing - sent
        );
    }

    /// The node drops a held settlement a worker sends it alone: a cluster
    /// worker does not hear the archives' answers, its node does.
    #[test]
    fn the_node_drops_a_held_settlement_sent_alone() {
        let epoch = 1500;
        let (from, _) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
        let progress = progress_at(from, from);
        let seats = settlements_of(63, &[(1, epoch)]);
        let member = seats[0].member;
        made_and_answered(seats.clone(), ArchiveAnswer::Taken);
        progress.0.store(from + 10, Ordering::SeqCst);
        let gathering = || settlement_gathers().lock().unwrap().contains_key(&member);
        deliver(SeatMessage::Part(seats[0].clone()), Arc::new(|_| {}));
        assert!(
            !gathering(),
            "HOLD-NODE: the node proves and sends a settlement again while it is held"
        );
        progress.1.store(from + 10, Ordering::SeqCst);
        deliver(SeatMessage::Part(seats[0].clone()), Arc::new(|_| {}));
        assert!(
            gathering(),
            "HOLD-RELEASED: the node drops a settlement no longer held"
        );
    }

    /// The node's line at a hold's end counts the parts handed to it that it
    /// dropped, each of which a cluster worker counts as handed. The count
    /// outlives the settlement being taken again while held, takes in no
    /// check made before a part is prepared, and starts anew with the next
    /// hold.
    #[test]
    fn a_holds_end_counts_the_parts_handed_to_the_node_and_dropped() {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _logging = logs.install();
        let epoch = 1500;
        let (from, _) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
        let progress = progress_at(from, from);
        let seats = settlements_of(64, &[(1, epoch)]);
        let member = seats[0].member;
        let hand = || deliver(SeatMessage::Part(seats[0].clone()), Arc::new(|_| {}));
        let gathering = || settlement_gathers().lock().unwrap().contains_key(&member);
        let released = || logs.lines_with("storage settlement goes again");
        made_and_answered(seats.clone(), ArchiveAnswer::Taken);
        for frames in [10, 20, 30] {
            progress.0.store(from + frames, Ordering::SeqCst);
            hand();
        }
        assert!(!gathering(), "premise: all three parts dropped");
        progress.1.store(from + 30, Ordering::SeqCst);
        hand();
        assert!(gathering(), "premise: the part goes once released");
        let first = released();
        eprintln!("REACH held-handoffs-dropped {first:?}");
        assert_eq!(first.len(), 1, "premise: one line at the hold's end");
        assert!(
            first[0].contains("dropped=3"),
            "DROPPED-COUNT: the hold's end does not count the 3 parts dropped: {first:?}"
        );

        let taken = || {
            note_archive_answer(
                &member,
                &[(vec![1], epoch, false, true)],
                ArchiveAnswer::Taken,
            )
        };
        taken();
        progress.0.store(from + 40, Ordering::SeqCst);
        hand();
        taken();
        assert!(settlement_held(&member, &[1], epoch), "premise: held still");
        progress.1.store(from + 50, Ordering::SeqCst);
        assert!(!settlement_held(&member, &[1], epoch), "premise: released");
        let both = released();
        assert_eq!(both.len(), 2, "premise: a line at the second hold's end");
        assert!(
            both[1].contains("dropped=1"),
            "DROPPED-RETAKEN: the second hold's end does not count its one part dropped: {both:?}"
        );
    }

    /// Committed GLOBAL state showing `member`'s settlements of `epoch` on
    /// `shards` settled at `at`.
    fn settled_in_view(member: [u8; 32], shards: &'static [u8], epoch: u64, at: u64) {
        set_settled_view(Arc::new(move |m: &[u8; 32], filter: &[u8], e: u64| {
            (m == &member && e == epoch && filter.len() == 1 && shards.contains(&filter[0]))
                .then_some(at)
        }));
    }

    /// A proof queued or sent again leaves out a settlement committed GLOBAL
    /// state shows settled, and the open seats still go in one proof: GLOBAL
    /// refuses a proof whole when one of its seats is settled
    /// (`storage_epoch_proof::check`), and re-sent batches carrying seats
    /// settled 3 to 498 frames before left their open seats unsettled
    /// (mainnet, 2026-11-13).
    #[test]
    fn a_queued_batch_leaves_out_a_seat_committed_state_shows_settled() {
        let parts = settlements_of(41, &[(1, 1500), (2, 1500), (3, 1500)]);
        settled_in_view(parts[0].member, &[2], 1500, 1_070_111);
        assert_eq!(
            sent(parts),
            Some((vec![1, 3], vec![])),
            "settled_seat_sent: a proof went out carrying a seat committed state shows settled"
        );
    }

    /// A settlement that went out in a proof of its own stays out of proofs
    /// of several and goes alone: should its own proof land first, GLOBAL
    /// refuses the proof of several whole.
    #[test]
    fn a_settlement_sent_alone_stays_out_of_proofs_of_several() {
        let parts = settlements_of(42, &[(1, 1500), (2, 1500), (3, 1500)]);
        note_published_alone(alone_in(&parts[1..2]).expect("one settlement"));
        assert_eq!(
            sent(parts),
            Some((vec![1, 3], vec![2])),
            "sent_alone_batched: a settlement sent alone went in a proof of several"
        );
        assert_eq!(
            sent(settlements_of(42, &[(2, 1500)])),
            Some((vec![2], vec![])),
            "sent_alone_dropped: a settlement sent alone was not sent alone again"
        );
    }

    /// A settlement sent alone whose seat does not prove alone leaves a
    /// proof of several and is dropped, not proved alone: queued with
    /// proofs of several, it would wait for their memory only for
    /// [`claim_settlements`] to skip it as already sent.
    #[test]
    fn a_settlement_sent_alone_from_a_seat_not_proving_alone_is_dropped() {
        let mut parts = settlements_of(44, &[(1, 1500), (2, 1500), (3, 1500)]);
        parts[1].solo = false;
        note_published_alone(alone_in(&parts[1..2]).expect("one settlement"));
        assert_eq!(
            sent(parts),
            Some((vec![1, 3], vec![])),
            "not_solo_apart: a settlement sent alone from a seat not proving alone was proved alone"
        );
    }

    /// A proof left with nothing to send is dropped.
    #[test]
    fn a_batch_left_with_nothing_to_send_is_dropped() {
        let parts = settlements_of(43, &[(1, 1500), (2, 1500)]);
        settled_in_view(parts[0].member, &[1, 2], 1500, 1_070_200);
        assert_eq!(
            sent(parts),
            None,
            "empty_batch_kept: a proof with every seat settled was still made"
        );
    }

    /// A part whose window has closed leaves the proof, its seal with its
    /// settlement: GLOBAL refuses both from the same frame.
    #[test]
    fn a_batch_leaves_out_a_part_whose_window_closed() {
        let epoch = 3;
        let (_, until) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
        crate::storage_snapshot::note_global_frame(until);
        let mut joint = sealing_and_settling(5);
        joint.part.epoch = epoch;
        joint.claim.settle_epoch = epoch;
        let mut parts = settlements_of(1, &[(6, epoch)]);
        let (seal, _) = joint.clone().halves();
        let mut seal = seal.expect("a seal half");
        seal.part.shard_filter = vec![7];
        parts.push(joint);
        parts.push(seal);
        let halves = batch_to_send(parts).map(|(kept, apart)| {
            let kept: Vec<(u8, bool, bool)> = kept
                .iter()
                .map(|seat| {
                    (
                        seat.part.shard_filter[0],
                        seat.part.seals,
                        seat.part.settles,
                    )
                })
                .collect();
            (kept, apart.len())
        });
        eprintln!("REACH stale-seal batch kept={halves:?}");
        assert_eq!(
            halves, None,
            "STALE-SEAL: a part past its window went out, its seal or its settlement"
        );
    }

    /// The member whose epoch batch thread [`GateWriter`] stops.
    const GATED_MEMBER: [u8; 32] = [0x71; 32];

    /// The member whose first part sent alone [`GateWriter`] stops.
    const GATED_ALONE: [u8; 32] = [0x79; 32];

    /// Every thread's log lines, and the gate [`GateWriter`] holds.
    struct Gate {
        lines: Mutex<String>,
        /// Whether the epoch batch thread reached the gate, and whether the
        /// test let it go.
        state: Mutex<(bool, bool)>,
        turn: std::sync::Condvar,
    }

    fn gate() -> &'static Gate {
        static GATE: OnceLock<Gate> = OnceLock::new();
        GATE.get_or_init(|| Gate {
            lines: Mutex::new(String::new()),
            state: Mutex::new((false, false)),
            turn: std::sync::Condvar::new(),
        })
    }

    /// Writes log lines to [`gate`], stopping the first thread that writes
    /// [`GATED_MEMBER`]'s "collection" batching line, or [`GATED_ALONE`]'s
    /// "part sent alone" one, until the test lets it go: there [`watch`]
    /// has taken the collection, or [`deliver`] has let the part through,
    /// and not yet queued its proof.
    struct GateWriter;

    impl std::io::Write for GateWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let line = String::from_utf8_lossy(bytes).into_owned();
            let gate = gate();
            gate.lines.lock().unwrap().push_str(&line);
            let collection =
                line.contains("route=\"collection\"") || line.contains("route=collection");
            let alone = line.contains("route=\"part sent alone\"");
            let gated = (collection && line.contains(&hex::encode(GATED_MEMBER)))
                || (alone && line.contains(&hex::encode(GATED_ALONE)));
            let mut state = gate.state.lock().unwrap();
            if gated && !state.0 {
                state.0 = true;
                gate.turn.notify_all();
                let cap = Instant::now() + Duration::from_secs(120);
                while !state.1 && Instant::now() < cap {
                    state = gate
                        .turn
                        .wait_timeout(state, Duration::from_millis(200))
                        .unwrap()
                        .0;
                }
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A seat's part sent again alone (a worker's retry) just as the epoch
    /// batch thread takes the member's collection holding that seat is not
    /// proved beside the collection's proof: proved twice, the seat made
    /// four archives refuse the collection's proof of two seats as a
    /// duplicate, and the other seat missed its window (devnet, 2026-11-22).
    #[test]
    fn a_seat_sent_again_as_its_collection_is_taken_is_not_proved_twice() {
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .with_writer(|| GateWriter)
                .finish(),
        );
        let publish: Publish = Arc::new(|_| {});
        let mut first = seat(0x30, 1, false);
        first.member = GATED_MEMBER;
        let mut second = seat(0x32, 1, false);
        second.member = GATED_MEMBER;
        deliver(SeatMessage::Part(first), publish.clone());
        deliver(SeatMessage::Part(second), publish.clone());
        let gate = gate();
        let reached = {
            let cap = Instant::now() + Duration::from_secs(collect_secs() + 60);
            let mut state = gate.state.lock().unwrap();
            while !state.0 && Instant::now() < cap {
                state = gate
                    .turn
                    .wait_timeout(state, Duration::from_millis(200))
                    .unwrap()
                    .0;
            }
            state.0
        };
        assert!(
            reached,
            "premise: the epoch batch thread took the member's collection and logged it"
        );
        let mut retry = seat(0x30, 1, true);
        retry.member = GATED_MEMBER;
        deliver(SeatMessage::Part(retry), publish);
        let member = hex::encode(GATED_MEMBER);
        let alone: Vec<String> = gate
            .lines
            .lock()
            .unwrap()
            .lines()
            .filter(|line| line.contains(&member) && line.contains("part sent alone"))
            .map(str::to_owned)
            .collect();
        {
            let mut state = gate.state.lock().unwrap();
            state.1 = true;
            gate.turn.notify_all();
        }
        eprintln!("REACH seat-hold-collection-taken alone={}", alone.len());
        assert!(
            alone.is_empty(),
            "SEAT-PROVED-TWICE: a part sent again as its collection was taken was proved alone beside it: {alone:?}"
        );
    }

    /// A proof that failed to prove leaves its seats unstamped: its line
    /// says their workers send each again alone, and stamped proved, each
    /// retry was dropped for a minute, one near its window's end past it.
    #[test]
    fn a_failed_proofs_seats_are_taken_again_at_once() {
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .with_writer(|| GateWriter)
                .finish(),
        );
        let mut part = seat(0x38, 1, false);
        part.member = [0x75; 32];
        prove_and_publish(vec![part.clone()], Arc::new(|_| {}));
        let ended = || {
            gate().lines.lock().unwrap().lines().any(|line| {
                line.contains("member epoch proof") && line.contains("storage snapshot job failed")
            })
        };
        let cap = Instant::now() + Duration::from_secs(60);
        while !ended() && Instant::now() < cap {
            std::thread::sleep(Duration::from_millis(20));
        }
        let (ended, taken) = (ended(), !recently_proved(&part));
        eprintln!("REACH seat-hold-stamp-failed ended={ended} taken={taken}");
        assert!(ended, "premise: the proof failed");
        assert!(
            taken,
            "STAMP-KEPT: a seat of a proof that failed stayed stamped proved, its retries dropped"
        );
    }

    /// GLOBAL refusing a proof whole takes back the stamps it set on its
    /// seats, so their retries go at once, and none a later proof set.
    #[test]
    fn a_proof_refused_whole_lets_its_seats_be_sent_again_at_once() {
        let member = [0x76; 32];
        let mut sealing = seat(0x3a, 1, false);
        sealing.member = member;
        let mut settling = seat(0x3b, 0, false);
        settling.member = member;
        let both = [sealing.clone(), settling.clone()];
        publish_as(&both, b"a proof GLOBAL refuses whole");
        // The settlement sent again and proved alone since.
        publish_as(std::slice::from_ref(&settling), b"a later proof");
        give_up(&both, b"a proof GLOBAL refuses whole");
        let (freed, kept) = (!recently_proved(&sealing), recently_proved(&settling));
        eprintln!("REACH seat-hold-stamp-refused freed={freed} kept={kept}");
        assert!(
            freed,
            "REFUSED-KEPT: a seat of a proof GLOBAL refuses whole stayed stamped proved"
        );
        assert!(
            kept,
            "a later proof's stamp on a seat was taken back with a refused proof's"
        );
    }

    /// A proof's hold on its seats ends with its job, whether it proves,
    /// fails or leaves every seat out: a hold kept would drop each later
    /// retry of those seats for good.
    #[test]
    fn a_proofs_hold_on_its_seats_ends_with_its_job() {
        let mut part = seat(0x34, 1, true);
        part.member = [0x73; 32];
        let holding = || {
            proving()
                .lock()
                .unwrap()
                .keys()
                .any(|(member, _)| *member == [0x73; 32])
        };
        let held = Proving::hold(std::slice::from_ref(&part));
        assert!(holding(), "premise: the proof holds its seat");
        prove_held(vec![part], Arc::new(|_| {}), held);
        let cap = Instant::now() + Duration::from_secs(60);
        while holding() && Instant::now() < cap {
            std::thread::sleep(Duration::from_millis(20));
        }
        eprintln!("REACH seat-hold-hold-released holding={}", holding());
        assert!(
            !holding(),
            "HOLD-KEPT: the seat stayed held after its proof job ended"
        );
    }

    /// A seal sent again while the proof of the gather that took it is on
    /// its way is dropped, not gathered for a second proof of its seat.
    #[test]
    fn a_seal_sent_again_while_its_gathers_proof_is_on_its_way_is_dropped() {
        let mut part = seat(0x36, 1, true);
        part.member = [0x74; 32];
        let held = Proving::hold(std::slice::from_ref(&part));
        gather_seals(part, Arc::new(|_| {}));
        let gathered = seal_gathers().lock().unwrap().contains_key(&[0x74; 32]);
        drop(held);
        eprintln!("REACH seat-hold-gather-held gathered={gathered}");
        assert!(
            !gathered,
            "GATHERED-TWICE: a seal sent again while its proof was on its way was gathered for another"
        );
    }

    /// A proof job that leaves a seat out after stamping its seats
    /// ([`rebuilt`]) keys its stamps to the seats it publishes: a transport
    /// giving the message up frees them. Keyed as queued, they stayed
    /// stamped proved for a minute, each retry dropped (read, 2026-11-23).
    #[test]
    fn a_proof_given_up_as_published_frees_the_seats_it_carried() {
        let member = [0x78; 32];
        let sent = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let publish: Publish = {
            let sent = sent.clone();
            Arc::new(move |bytes| sent.lock().unwrap().push(bytes))
        };
        let seat = |shard: u8| provable_settlement(member, vec![shard; 35], 1500, 4, 2, 1 << 10);
        let (a, left, b) = (seat(0x81), seat(0x82), seat(0x83));
        let left_key = settlement_key(&left);
        let view_key = left_key.clone();
        set_settled_view(Arc::new(move |of: &[u8; 32], filter: &[u8], epoch: u64| {
            (*of == view_key.0 && filter == view_key.1.as_slice() && epoch == view_key.2)
                .then_some(1_070_300)
        }));
        prove_and_publish(vec![a.clone(), left, b.clone()], publish);
        let holding = || {
            proving()
                .lock()
                .unwrap()
                .keys()
                .any(|(of, _)| *of == member)
        };
        let deadline = Instant::now() + Duration::from_secs(120);
        while (sent.lock().unwrap().is_empty() || holding()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let sent = sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 1, "premise: one proof went out");
        let message =
            StorageEpochProof::from_canonical_bytes(&sent[0]).expect("premise: an epoch proof");
        let published = named_proof_seats(&message.seats);
        assert!(
            published.len() == 2 && published.iter().all(|seat| seat.0 != left_key.1),
            "premise: the proof left the settled seat out: {published:?}"
        );
        assert!(
            !holding() && recently_proved(&a) && recently_proved(&b),
            "premise: its job ended and the seats it carried stay stamped"
        );
        note_proof_abandoned(&member, &proof_id(&sent[0]));
        let freed = !recently_proved(&a) && !recently_proved(&b);
        eprintln!("REACH seat-hold-stamp-published freed={freed}");
        assert!(
            freed,
            "STAMP-UNKEYED: the seats of a proof given up as published stayed stamped proved"
        );
    }

    /// A settlement sent again as the proof made before
    /// ([`resend_settlement`]) keys its stamps to the seats that proof
    /// carries: a transport giving it up frees them. Its job stamped the
    /// seats it was queued with, one GLOBAL settled since among them, and
    /// published the kept bytes unkeyed: given up, its seats stayed stamped
    /// proved for a minute, each retry dropped (read, 2026-11-23).
    #[test]
    fn a_settlement_sent_again_and_given_up_frees_the_seats_it_carried() {
        let member = [0x7d; 32];
        let sent = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let publish: Publish = {
            let sent = sent.clone();
            Arc::new(move |bytes| sent.lock().unwrap().push(bytes))
        };
        let seat = |shard: u8| provable_settlement(member, vec![shard; 35], 1500, 4, 2, 1 << 10);
        let (a, b, left) = (seat(0x84), seat(0x85), seat(0x86));
        let holding = || {
            proving()
                .lock()
                .unwrap()
                .keys()
                .any(|(of, _)| *of == member)
        };
        let wait = |sends: usize| {
            let deadline = Instant::now() + Duration::from_secs(120);
            while (sent.lock().unwrap().len() < sends || holding()) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        prove_and_publish(vec![a.clone(), b.clone()], publish.clone());
        wait(1);
        // GLOBAL settles `left` since: the retry of the three leaves it out
        // and goes as the proof made of the other two.
        let view_key = settlement_key(&left);
        set_settled_view(Arc::new(move |of: &[u8; 32], filter: &[u8], epoch: u64| {
            (*of == view_key.0 && filter == view_key.1.as_slice() && epoch == view_key.2)
                .then_some(1_070_300)
        }));
        prove_and_publish(vec![a.clone(), left, b.clone()], publish);
        wait(2);
        let sent = sent.lock().unwrap().clone();
        assert!(
            sent.len() == 2 && sent[0] == sent[1],
            "premise: sent again as the proof made before ({} sends)",
            sent.len()
        );
        assert!(
            !holding() && recently_proved(&a) && recently_proved(&b),
            "premise: its job ended and the seats it carried stay stamped"
        );
        give_up(&[a.clone(), b.clone()], &sent[1]);
        let freed = !recently_proved(&a) && !recently_proved(&b);
        eprintln!("REACH seat-hold-resent-given-up freed={freed}");
        assert!(
            freed,
            "RESENT-KEPT: the seats of a settlement sent again and given up stayed stamped proved"
        );
    }

    /// A proof given up takes back only its own stamps: a later proof of
    /// the same seats keeps them stamped. With one stamp per seat, its
    /// proof named by its seat list, an earlier proof given up (a full
    /// queue dropped it, or every archive refused it sent again) took back
    /// the later proof's stamps, and their retries were proved again beside
    /// it (read, 2026-11-23).
    #[test]
    fn a_proof_given_up_leaves_a_later_proofs_stamps_of_the_same_seats() {
        let member = [0x7e; 32];
        let mut sealing = seat(0x3d, 1, false);
        sealing.member = member;
        let mut settling = seat(0x3e, 0, false);
        settling.member = member;
        let both = [sealing.clone(), settling.clone()];
        publish_as(&both, b"an earlier proof");
        publish_as(&both, b"a later proof");
        give_up(&both, b"an earlier proof");
        let kept = recently_proved(&sealing) && recently_proved(&settling);
        eprintln!("REACH seat-hold-later-kept kept={kept}");
        assert!(
            kept,
            "LATER-TAKEN: a proof given up took back a later proof's stamps of the same seats"
        );
    }

    /// A proof whose seats a proof on its way all claimed
    /// ([`claim_settlements`]) keeps no stamps of its own: the claiming
    /// proof's cover them, and given up, it frees them. Kept, its stamps
    /// outlived the claiming proof given up, each retry dropped for a
    /// minute (read, 2026-11-23).
    #[test]
    fn a_proof_whose_seats_another_claimed_keeps_no_stamps_of_its_own() {
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .with_writer(|| GateWriter)
                .finish(),
        );
        let member = [0x7f; 32];
        let settling = |shard: u8| {
            let mut part = seat(shard, 0, false);
            part.member = member;
            part.part.epoch = 1500;
            part
        };
        let (s, t, u) = (settling(0x3f), settling(0x40), settling(0x41));
        let claiming = [s.clone(), t.clone(), u];
        let (_, claimed) = claim_settlements(claiming.to_vec());
        assert_eq!(
            claimed.len(),
            3,
            "premise: the first proof claimed the settlements"
        );
        publish_as(&claiming, b"the claiming proof");
        prove_and_publish(vec![s.clone(), t.clone()], Arc::new(|_| {}));
        let holding = || {
            proving()
                .lock()
                .unwrap()
                .keys()
                .any(|(of, _)| *of == member)
        };
        let cap = Instant::now() + Duration::from_secs(60);
        while holding() && Instant::now() < cap {
            std::thread::sleep(Duration::from_millis(20));
        }
        let cut = gate()
            .lines
            .lock()
            .unwrap()
            .lines()
            .filter(|line| {
                line.contains(&hex::encode(member)) && line.contains("not sent again with it")
            })
            .count();
        assert!(
            !holding() && cut == 2,
            "premise: the job ended, both its settlements claimed ({cut} cut)"
        );
        give_up(&claiming, b"the claiming proof");
        let freed = !recently_proved(&s) && !recently_proved(&t);
        eprintln!("REACH seat-hold-claimed-stamps freed={freed}");
        assert!(
            freed,
            "CLAIMED-KEPT: a proof whose seats another claimed kept them stamped after that one was given up"
        );
    }

    /// A part sent alone again (a worker's retry) after its first copy
    /// passed [`deliver`]'s check, and before that copy's proof held its
    /// seat, is dropped: the check and the hold share the collections
    /// lock, so the seat is not proved twice (read, 2026-11-23).
    #[test]
    fn a_part_sent_alone_again_as_its_first_copy_goes_is_not_proved_twice() {
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .with_writer(|| GateWriter)
                .finish(),
        );
        let publish: Publish = Arc::new(|_| {});
        let mut part = seat(0x3c, 1, true);
        part.member = GATED_ALONE;
        let (first, sent) = (part.clone(), publish.clone());
        let sender = std::thread::spawn(move || deliver(SeatMessage::Part(first), sent));
        let gate = gate();
        let reached = {
            let cap = Instant::now() + Duration::from_secs(60);
            let mut state = gate.state.lock().unwrap();
            while !state.0 && Instant::now() < cap {
                state = gate
                    .turn
                    .wait_timeout(state, Duration::from_millis(200))
                    .unwrap()
                    .0;
            }
            state.0
        };
        assert!(
            reached,
            "premise: the first copy was let through and logged"
        );
        deliver(SeatMessage::Part(part), publish);
        let member = hex::encode(GATED_ALONE);
        let alone: Vec<String> = gate
            .lines
            .lock()
            .unwrap()
            .lines()
            .filter(|line| line.contains(&member) && line.contains("part sent alone"))
            .map(str::to_owned)
            .collect();
        {
            let mut state = gate.state.lock().unwrap();
            state.1 = true;
            gate.turn.notify_all();
        }
        sender.join().expect("the first copy's deliver");
        eprintln!("REACH seat-hold-alone-held alone={}", alone.len());
        assert_eq!(
            alone.len(),
            1,
            "ALONE-PROVED-TWICE: a part sent again as its first copy went was proved alone again: {alone:?}"
        );
    }
}
