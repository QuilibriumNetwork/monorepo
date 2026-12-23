//! Binding a registered leaf's data to the certified state it is read from
//! (hash storage proofs, decided 2026-10-22).
//!
//! A registration commits `comm_D` to a leaf's data, and a seal proves the
//! replica encodes whatever data `comm_D` commits to. What makes that data the
//! shard's is this binding, checked by GLOBAL when it seals the registration
//! from the snapshot roots it recorded (`storage_snapshot`) and nothing else.
//!
//! A leaf's data ([`leaf_data`]) is its header, an index of its entries — one
//! record per vertex or hyperedge added under the leaf's bits, sorted by phase
//! then address, each naming where its value lies — then the values. The
//! state roots authenticate each address's `vertex_commitment(value) ‖ len`
//! but no sums, so an entry's place cannot be proven from them; the index
//! carries the places and the binding samples it, from the seal's beacon:
//!
//! - a record check opens a random record and the next, proves its address
//!   holds that value under the source's root, and opens a random node of the
//!   value against the data: records sorted, places contiguous, values real;
//! - a coverage check proves what a random address under the leaf's bits
//!   finds in the tree, and a key it finds must be indexed: nothing left out.
//!
//! Each check catches a leaf whose records or coverage are wrong in a share ε
//! of its entries with probability ε, by entry rather than by byte (sizes are
//! not authenticated), every epoch it is sealed.
//!
//! A registration may pad the data with zero nodes (decided 2026-10-26). From
//! the storage padding bound epoch
//! ([`quil_types::consensus::storage_padding_bound_at`]) the binding opens the
//! first padding node and shows every node from it on zero
//! ([`verify_zero_padding`]): the seal checks only that the replica is data
//! plus labels, so padding left unchecked could be the negated last labels,
//! a replica of zeros there that answers the frames' openings unkept. From
//! the same epoch it opens record 0 and requires its value to start at
//! offset 0: shifting every offset would leave a gap before the first value,
//! inside the data, that no check opens. From that epoch or the local value
//! epoch ([`quil_types::consensus::local_value_at`]), whichever is first,
//! offsets are added checked, and a sum past 2^64 refuses the binding.

use quil_crypto::storage_hash::{self, DATA_BYTES_PER_NODE};
use quil_crypto::storage_proof::{
    padded_nodes_allowed, verify_path, verify_zero_padding, Node, Tree, MIN_NODES,
};
use quil_forest::subtree_proof::{same_root, subtree_root, CompactProof};
use sha3::{Digest as _, Sha3_256};

use super::storage_epoch_proof::MAX_BINDINGS;

mod sparse;
pub use sparse::{prove_sparse, BindingSource, SparseData};

/// The leaf-data encoding of hash-proof epochs.
pub const LEAF_DATA_VERSION: u8 = 0x03;

/// The phases a leaf holds: vertex and hyperedge adds. A removal carries no
/// data; the removed value stays in its adds tree.
pub const BOUND_PHASES: [u8; 2] = [0, 2];

/// Record checks and coverage checks per sealed leaf.
pub const BINDING_SAMPLES: usize = 16;

const RECORD_BYTES: usize = 1 + 32 + 8 + 4;
const RECORD_NODES: u64 = 2;
const DST_BINDING: &[u8] = b"quil/storage-binding/v1";

/// One entry of a leaf: an added vertex or hyperedge and its value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub phase: u8,
    pub address: [u8; 32],
    pub value: Vec<u8>,
}

/// An index record: an entry's phase, address, and its value's place among
/// the values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub phase: u8,
    pub address: [u8; 32],
    pub offset: u64,
    pub len: u32,
}

impl Record {
    fn encode(&self) -> [u8; RECORD_NODES as usize * DATA_BYTES_PER_NODE] {
        let mut out = [0u8; RECORD_NODES as usize * DATA_BYTES_PER_NODE];
        out[0] = self.phase;
        out[1..33].copy_from_slice(&self.address);
        out[33..41].copy_from_slice(&self.offset.to_be_bytes());
        out[41..45].copy_from_slice(&self.len.to_be_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != RECORD_NODES as usize * DATA_BYTES_PER_NODE
            || bytes[RECORD_BYTES..].iter().any(|&b| b != 0)
        {
            return None;
        }
        Some(Self {
            phase: bytes[0],
            address: bytes[1..33].try_into().ok()?,
            offset: u64::from_be_bytes(bytes[33..41].try_into().ok()?),
            len: u32::from_be_bytes(bytes[41..45].try_into().ok()?),
        })
    }

    fn key(&self) -> (u8, [u8; 32]) {
        (self.phase, self.address)
    }
}

fn header_bytes(filter: &[u8], prefix: &[u32], entries: u32) -> Vec<u8> {
    let mut out = vec![LEAF_DATA_VERSION];
    out.extend_from_slice(&entries.to_be_bytes());
    out.extend_from_slice(&(filter.len() as u16).to_be_bytes());
    out.extend_from_slice(filter);
    out.extend_from_slice(&(prefix.len() as u16).to_be_bytes());
    for part in prefix {
        out.extend_from_slice(&part.to_be_bytes());
    }
    let padded = out.len().div_ceil(DATA_BYTES_PER_NODE) * DATA_BYTES_PER_NODE;
    out.resize(padded, 0);
    out
}

/// Data nodes a leaf's header takes.
pub fn header_nodes(filter: &[u8], prefix: &[u32]) -> u64 {
    (header_bytes(filter, prefix, 0).len() / DATA_BYTES_PER_NODE) as u64
}

/// A leaf's data: header, index, values. `entries` sorted by phase, address.
pub fn leaf_data(filter: &[u8], prefix: &[u32], entries: &[Entry]) -> Vec<u8> {
    let mut out = header_bytes(filter, prefix, entries.len() as u32);
    let mut offset = 0u64;
    for entry in entries {
        let record = Record {
            phase: entry.phase,
            address: entry.address,
            offset,
            len: entry.value.len() as u32,
        };
        out.extend_from_slice(&record.encode());
        offset += entry.value.len() as u64;
    }
    for entry in entries {
        out.extend_from_slice(&entry.value);
    }
    out
}

/// The data nodes of a leaf of `header` nodes and `entries` whose values
/// total `values` bytes.
pub fn node_count(header: u64, entries: u64, values: u64) -> u64 {
    (header + RECORD_NODES * entries + values.div_ceil(DATA_BYTES_PER_NODE as u64))
        .max(MIN_NODES as u64)
}

/// The leaf a binding is for, and where its data is read from.
pub struct LeafClaim<'a> {
    pub filter: &'a [u8],
    pub prefix: &'a [u32],
    pub leaf_id: &'a [u8],
    pub member: &'a [u8],
    pub epoch: u64,
    /// The seal's beacon.
    pub beacon: &'a [u8],
    /// The leaf's bits in its app tree: the shard's, then the prefix's.
    pub bits: Vec<bool>,
    /// Each snapshot source: its bits and its four phase roots.
    pub sources: Vec<(Vec<bool>, [[u8; 32]; 4])>,
    /// The registration: data commitment and node count.
    pub comm_d: Node,
    pub n: u64,
}

impl LeafClaim<'_> {
    fn allows_nodes(&self, exact: u64) -> bool {
        if quil_types::consensus::persistent_storage_at(self.epoch) {
            quil_crypto::persistent_storage::padded_nodes_allowed(exact, self.n)
        } else {
            padded_nodes_allowed(exact, self.n)
        }
    }
    fn challenge(&self, kind: u8, index: u64) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(DST_BINDING);
        h.update([kind]);
        h.update(index.to_be_bytes());
        h.update((self.beacon.len() as u32).to_be_bytes());
        h.update(self.beacon);
        h.update((self.leaf_id.len() as u32).to_be_bytes());
        h.update(self.leaf_id);
        h.update((self.member.len() as u32).to_be_bytes());
        h.update(self.member);
        h.update(self.epoch.to_be_bytes());
        h.finalize().into()
    }

    /// The record a record check opens, of `entries`.
    pub fn record_index(&self, sample: usize, entries: u64) -> u64 {
        u64::from_be_bytes(
            self.challenge(0, sample as u64)[..8]
                .try_into()
                .expect("8 bytes"),
        ) % entries.max(1)
    }

    /// The byte of the record's value a record check opens, of `len`.
    pub fn value_byte(&self, sample: usize, len: u32) -> u64 {
        u64::from_be_bytes(
            self.challenge(1, sample as u64)[..8]
                .try_into()
                .expect("8 bytes"),
        ) % (len.max(1) as u64)
    }

    /// The address and phase a coverage check proves: random, under the
    /// leaf's bits.
    pub fn coverage_point(&self, sample: usize) -> (u8, [u8; 32]) {
        let mut point = self.challenge(2, sample as u64);
        for (i, &bit) in self.bits.iter().enumerate().take(256) {
            let mask = 0x80u8 >> (i % 8);
            if bit {
                point[i / 8] |= mask;
            } else {
                point[i / 8] &= !mask;
            }
        }
        let phase =
            BOUND_PHASES[(self.challenge(3, sample as u64)[0] % BOUND_PHASES.len() as u8) as usize];
        (phase, point)
    }

    /// The source whose subtree holds `address`.
    fn source_of(&self, address: &[u8; 32]) -> Option<&(Vec<bool>, [[u8; 32]; 4])> {
        self.sources.iter().find(|(bits, _)| under(address, bits))
    }

    fn open(&self, opening: &Opening, index: u64) -> Option<[u8; DATA_BYTES_PER_NODE]> {
        if !verify_path(
            Tree::Data,
            self.n,
            &self.comm_d,
            index,
            &opening.node,
            &opening.path,
        ) {
            return None;
        }
        storage_hash::unpack_node(&storage_hash::from_bytes(&opening.node)?)
    }
}

/// Whether `address` starts with `bits`.
pub fn under(address: &[u8; 32], bits: &[bool]) -> bool {
    bits.len() <= 256
        && bits
            .iter()
            .enumerate()
            .all(|(i, &bit)| (address[i / 8] & (0x80 >> (i % 8)) != 0) == bit)
}

/// Whether leaves at these bits below a shard's tile it: none is under
/// another, and together they cover it.
pub fn tiles(leaves: &[Vec<bool>]) -> bool {
    use num_bigint::BigUint;
    let mut sorted = leaves.to_vec();
    sorted.sort();
    if sorted.is_empty()
        || sorted.iter().any(|leaf| leaf.len() > 256)
        || sorted.windows(2).any(|pair| pair[1].starts_with(&pair[0]))
    {
        return false;
    }
    let total: BigUint = sorted
        .iter()
        .map(|leaf| BigUint::from(1u8) << (256 - leaf.len()))
        .sum();
    total == BigUint::from(1u8) << 256usize
}

/// A data node and its path in the leaf's data tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub node: Node,
    pub path: Vec<Node>,
}

/// A record check: records `j` and `j + 1` (one when `j` is the last), the
/// proof of record `j`'s address in its phase, its value, and the opened
/// node of the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordCheck {
    pub records: Vec<Opening>,
    pub proof: CompactProof,
    pub value: Vec<u8>,
    pub value_node: Option<Opening>,
}

/// A coverage check: the proof of the point in its phase, and, when it finds
/// a key under the leaf's bits, that key's record and its index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoverageCheck {
    pub proof: CompactProof,
    pub record: Option<(u64, Vec<Opening>)>,
}

/// A sealed leaf's binding.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeafBinding {
    /// The header's nodes.
    pub header: Vec<Opening>,
    /// The last record's nodes, which fix where the values end.
    pub last: Vec<Opening>,
    /// From the storage padding bound epoch, when the leaf has more than one
    /// entry: record 0's nodes, which fix where the values start (with one
    /// entry, record 0 is `last`).
    pub first: Vec<Opening>,
    pub records: Vec<RecordCheck>,
    pub coverage: Vec<CoverageCheck>,
    /// From the storage padding bound epoch, when the registration pads the
    /// data: the first node past it, which shows every padding node zero.
    pub padding: Option<Opening>,
}

/// Why a binding does not hold.
fn fail<T>(what: &str) -> Result<T, String> {
    Err(format!("storage binding: {what}"))
}

/// Check `binding` of the leaf `claim` describes. From the local value
/// epoch the sampled value bytes are not compared here: [`check_local`]
/// compares them with an archive's own copy.
pub fn verify(claim: &LeafClaim, binding: &LeafBinding) -> Result<(), String> {
    verify_sampled(claim, binding).map(|_| ())
}

/// A sampled value node a verified binding opened: the record it lies in,
/// the record's state value hash, and the node's bytes inside the value.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sampled {
    phase: u8,
    address: [u8; 32],
    leaf_hash: [u8; 32],
    len: u32,
    /// The value bytes the node holds, and the first one's place in it.
    at: u64,
    bytes: Vec<u8>,
}

/// What an archive's own copy says of a verified binding's sampled values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalVerdict {
    /// Every sampled node matches a copy the archive holds.
    Match,
    /// A sampled node differs from a copy whose state value is the recorded
    /// one: the data is not the state's.
    Mismatch,
    /// No mismatch, but a sampled record the archive cannot read at the
    /// snapshot, holds with another state value, or did not compare by
    /// its deadline or read budget, or a difference in ciphertext the
    /// state does not bind, or in a form its state value does not fix.
    Missing(Misses),
}

/// GLOBAL frames before a seal's deadline in which a leader proposes it
/// unjudged when its only misses are ones no archive can close
/// ([`Misses::proposable_at`]): as many as a renewal keeps for inclusion
/// before its epoch ends, the boundary a seal's deadline also is.
pub const UNJUDGED_SEAL_FRAMES: u64 = quil_types::consensus::RENEWAL_INCLUSION_FRAMES;

/// The sampled values a judgement left uncompared, by why, and when the
/// latest-due seal among them is refused.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Misses {
    /// Differences past the bytes the state fixes, in ciphertext it does
    /// not bind.
    pub cipher: u32,
    /// Records not read past [`MAX_LOCAL_READ_BYTES`].
    pub budget: u32,
    /// Records the archive lacks at the snapshot.
    pub unheld: u32,
    /// Records the archive holds with another state value.
    pub other_value: u32,
    /// Differences from a copy whose state value another form shares, one
    /// of a root commitment's length ([`quil_tries::BoundForm::unique`]):
    /// the sealed form may be the other, or the archive's copy may.
    pub differs: u32,
    /// Values not compared by the deadline, and seals not judged at all.
    pub unjudged: u32,
    /// The first GLOBAL frame that refuses the latest-due seal missed; 0
    /// when not known.
    pub due: u64,
}

impl Misses {
    /// A seal or message this node could not judge at all.
    pub const UNJUDGED: Self = Self {
        cipher: 0,
        budget: 0,
        unheld: 0,
        other_value: 0,
        differs: 0,
        unjudged: 1,
        due: 0,
    };

    fn add(self, other: Self) -> Self {
        Self {
            cipher: self.cipher.saturating_add(other.cipher),
            budget: self.budget.saturating_add(other.budget),
            unheld: self.unheld.saturating_add(other.unheld),
            other_value: self.other_value.saturating_add(other.other_value),
            differs: self.differs.saturating_add(other.differs),
            unjudged: self.unjudged.saturating_add(other.unjudged),
            due: self.due.max(other.due),
        }
    }

    /// Whether a leader proposes the seals missed, unjudged, in GLOBAL
    /// frame `frame`: only within their last [`UNJUDGED_SEAL_FRAMES`], and
    /// only when every sampled record was read, held with the state's value
    /// and matched, each miss being ciphertext the state does not bind.
    /// Refusing those forever would halt honest seals; any other miss
    /// waits, and is refused at the deadline. The read budget and the
    /// deadline only pace a judgement, which resumes in a later frame
    /// ([`Judgements`]): a record they left unread may be the forged one.
    /// A seal in another form of the state value ([`Misses::differs`]) is
    /// left to archives holding that form, as one holding bytes the state
    /// does not bind would be.
    pub fn proposable_at(&self, frame: u64) -> bool {
        self.budget == 0
            && self.unheld == 0
            && self.other_value == 0
            && self.differs == 0
            && self.unjudged == 0
            && self.cipher > 0
            && frame < self.due
            && frame.saturating_add(UNJUDGED_SEAL_FRAMES) >= self.due
    }
}

impl LocalVerdict {
    /// Fold another verdict in: a mismatch stands over a miss, a miss over
    /// a match; misses add up.
    pub fn fold(self, next: Self) -> Self {
        match (self, next) {
            (Self::Mismatch, _) | (_, Self::Mismatch) => Self::Mismatch,
            (Self::Missing(a), Self::Missing(b)) => Self::Missing(a.add(b)),
            (Self::Missing(a), Self::Match) | (Self::Match, Self::Missing(a)) => Self::Missing(a),
            (Self::Match, Self::Match) => Self::Match,
        }
    }

    /// This verdict of a seal GLOBAL refuses from frame `due`.
    pub fn due_at(self, due: u64) -> Self {
        match self {
            Self::Missing(misses) => Self::Missing(Misses { due, ..misses }),
            other => other,
        }
    }

    /// Whether reading the copies again cannot change this verdict: each
    /// sampled value was read and compared.
    fn settled(&self) -> bool {
        match self {
            Self::Missing(misses) => {
                Misses {
                    cipher: 0,
                    differs: 0,
                    due: 0,
                    ..*misses
                } == Misses::default()
            }
            Self::Match | Self::Mismatch => true,
        }
    }
}

/// Judgements of sampled values, by the snapshot roots, phase and address
/// of the record each lies in and the bytes sealed, and of whole bindings,
/// kept across frames: what an archive's copy at a pinned snapshot says is
/// a fact of its store, so a judgement its read budget or deadline cut short
/// resumes where it stopped, in a later frame or a vote. Only what a read
/// settled is kept: a record not read, lacked, or held with another state
/// value is read again, as its copy may arrive. Kept in two generations of
/// [`JUDGEMENTS_HELD`]: when the recent one fills it becomes the older,
/// and the older is dropped; a judgement recalled from the older is kept
/// as recent. So the judgements of proofs being judged in turn survive
/// each other's, and only those no judgement recalled for a generation go.
#[derive(Debug, Default)]
pub struct Judgements(std::sync::Mutex<Generations>);

#[derive(Debug, Default)]
struct Generations {
    recent: std::collections::HashMap<[u8; 32], LocalVerdict>,
    older: std::collections::HashMap<[u8; 32], LocalVerdict>,
}

/// Judgements a generation holds, about 100 bytes each: those of three of
/// the largest proofs, each binding [`MAX_BINDINGS`] leaves and sampling
/// [`BINDING_SAMPLES`] values of each.
pub const JUDGEMENTS_HELD: usize = 3 * MAX_BINDINGS as usize * (BINDING_SAMPLES + 1);

impl Generations {
    fn insert(&mut self, key: [u8; 32], verdict: LocalVerdict) {
        if self.recent.len() >= JUDGEMENTS_HELD && !self.recent.contains_key(&key) {
            self.older = std::mem::take(&mut self.recent);
        }
        self.recent.insert(key, verdict);
    }
}

impl Judgements {
    fn recall(&self, key: &[u8; 32]) -> Option<LocalVerdict> {
        let mut held = self.0.lock().ok()?;
        if let Some(verdict) = held.recent.get(key) {
            return Some(*verdict);
        }
        let verdict = held.older.remove(key)?;
        held.insert(*key, verdict);
        Some(verdict)
    }

    fn keep(&self, key: [u8; 32], verdict: LocalVerdict) {
        if let Ok(mut held) = self.0.lock() {
            held.insert(key, verdict);
        }
    }
}

/// The key of a sampled value's judgement: the record's snapshot roots,
/// phase and address, the state value it is sealed under, and the bytes
/// sealed and where they lie.
fn sampled_key(roots: &[[u8; 32]; 4], node: &Sampled) -> [u8; 32] {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    h.update(b"quil/local-judgement/sampled");
    for root in roots {
        h.update(root);
    }
    h.update([node.phase]);
    h.update(node.address);
    h.update(node.leaf_hash);
    h.update(node.len.to_be_bytes());
    h.update(node.at.to_be_bytes());
    h.update((node.bytes.len() as u32).to_be_bytes());
    h.update(&node.bytes);
    h.finalize().into()
}

/// The key of a binding's judgement: every field of the leaf it binds and
/// its bytes.
fn binding_key(claim: &LeafClaim, binding: &LeafBinding) -> [u8; 32] {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    let mut put = |bytes: &[u8]| {
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(bytes);
    };
    put(b"quil/local-judgement/binding");
    put(claim.filter);
    put(&claim
        .prefix
        .iter()
        .flat_map(|p| p.to_be_bytes())
        .collect::<Vec<_>>());
    put(claim.leaf_id);
    put(claim.member);
    put(&claim.epoch.to_be_bytes());
    put(claim.beacon);
    let bits = |bits: &[bool]| bits.iter().map(|&b| b as u8).collect::<Vec<_>>();
    put(&bits(&claim.bits));
    for (source, roots) in &claim.sources {
        put(&bits(source));
        put(&roots.concat());
    }
    put(&claim.comm_d);
    put(&claim.n.to_be_bytes());
    put(&binding.to_bytes());
    h.finalize().into()
}

/// The snapshot a sampled record is read at: its app, and the bits and
/// four phase roots of the source the record lies under.
pub struct SnapshotAt<'a> {
    pub app: &'a [u8],
    pub bits: &'a [bool],
    pub roots: &'a [[u8; 32]; 4],
}

/// Reads an archive's copy of a record's value at a seal's snapshot, by
/// snapshot, phase and address; `None` when it has none.
pub type LocalRead<'a> = dyn Fn(&SnapshotAt<'_>, u8, &[u8; 32]) -> Option<Vec<u8>> + 'a;

/// The state value hash an archive's copy of a record must have.
fn leaf_hash(value: &[u8]) -> Option<[u8; 32]> {
    use sha2::Digest as _;
    let leaf_value = quil_tries::vertex_leaf_value(value).ok()?;
    Some(sha2::Sha256::digest(&leaf_value).into())
}

/// Value bytes one judgement reads from an archive's copies, past which a
/// record not yet read misses ([`Misses::budget`]); the last read may pass
/// it by one record.
pub const MAX_LOCAL_READ_BYTES: u64 = 64 << 20;

/// An archive's copy of a sampled record as one judgement holds it.
struct HeldCopy {
    len: usize,
    leaf_hash: Option<[u8; 32]>,
    /// The copy's bound form and what its state value fixes of it.
    form: quil_tries::BoundForm,
}

/// What one judgement read of a record.
#[derive(Clone)]
enum Copied {
    Held(std::rc::Rc<HeldCopy>),
    /// The archive has no copy at the snapshot.
    Lacks,
    /// Not read: the read budget was spent.
    OverBudget,
}

/// Copies read so far, by snapshot roots, phase and address.
type HeldCopies = std::collections::HashMap<([[u8; 32]; 4], u8, [u8; 32]), Copied>;

/// The copies one judgement reads, each record once, within a deadline and
/// [`MAX_LOCAL_READ_BYTES`], and the judgements it resumes from.
pub struct LocalCopies<'a> {
    read: &'a LocalRead<'a>,
    deadline: Option<std::time::Instant>,
    held: std::cell::RefCell<HeldCopies>,
    bytes: std::cell::Cell<u64>,
    budget: u64,
    judged: Option<&'a Judgements>,
}

impl<'a> LocalCopies<'a> {
    pub fn new(read: &'a LocalRead<'a>, deadline: Option<std::time::Instant>) -> Self {
        Self {
            read,
            deadline,
            held: Default::default(),
            bytes: Default::default(),
            budget: MAX_LOCAL_READ_BYTES,
            judged: None,
        }
    }

    /// These copies, resuming from and adding to `judged`.
    pub fn resuming(self, judged: &'a Judgements) -> Self {
        Self {
            judged: Some(judged),
            ..self
        }
    }

    fn recall(&self, key: Option<&[u8; 32]>) -> Option<LocalVerdict> {
        self.judged?.recall(key?)
    }

    fn keep(&self, key: Option<[u8; 32]>, verdict: LocalVerdict) {
        if let (Some(judged), Some(key)) = (self.judged, key) {
            if verdict.settled() {
                judged.keep(key, verdict);
            }
        }
    }

    /// These copies with a read budget of `bytes`.
    #[cfg(test)]
    fn with_budget(self, bytes: u64) -> Self {
        Self {
            budget: bytes,
            ..self
        }
    }

    fn past_deadline(&self) -> bool {
        self.deadline
            .is_some_and(|at| std::time::Instant::now() >= at)
    }

    fn copy(&self, at: &SnapshotAt<'_>, phase: u8, address: &[u8; 32]) -> Copied {
        let key = (*at.roots, phase, *address);
        if let Some(held) = self.held.borrow().get(&key) {
            return held.clone();
        }
        let copy = if self.bytes.get() >= self.budget {
            Copied::OverBudget
        } else {
            match (self.read)(at, phase, address) {
                Some(value) => {
                    self.bytes
                        .set(self.bytes.get().saturating_add(value.len() as u64));
                    Copied::Held(std::rc::Rc::new(HeldCopy {
                        len: value.len(),
                        leaf_hash: leaf_hash(&value),
                        form: quil_tries::bound_vertex_form(&value),
                    }))
                }
                None => Copied::Lacks,
            }
        };
        self.held.borrow_mut().insert(key, copy.clone());
        copy
    }
}

/// Verify `binding` and compare its sampled value nodes with this
/// archive's copies, `local` reading a record's value at the snapshot.
/// A copy is used only when its state value is the recorded one, so an
/// archive refuses a seal only for data the state does not hold, and a
/// copy it lacks never refuses one. A copy is compared by its bound bytes,
/// the form provers hold from the local value epoch, so archives whose
/// copies differ only in bytes the state does not bind agree. Bytes past
/// the state-fixed prefix of a copy holding ciphertext are not the state's
/// to judge, nor is a copy whose state value other forms share: a
/// difference there misses, never refuses. Nodes left once the deadline
/// passes, and records past the read budget, miss; no binding's checks
/// start past the deadline. Each miss is counted by its class
/// ([`Misses`]), and what was settled is kept for the next judgement
/// ([`LocalCopies::resuming`]).
pub fn check_local(
    claim: &LeafClaim,
    binding: &LeafBinding,
    local: &LocalCopies<'_>,
) -> Result<LocalVerdict, String> {
    let key = local.judged.map(|_| binding_key(claim, binding));
    if let Some(verdict) = local.recall(key.as_ref()) {
        return Ok(verdict);
    }
    if local.past_deadline() {
        return Ok(LocalVerdict::Missing(Misses::UNJUDGED));
    }
    let verdict = compare_sampled(claim, verify_sampled(claim, binding)?, local);
    local.keep(key, verdict);
    Ok(verdict)
}

fn compare_sampled(
    claim: &LeafClaim,
    nodes: Vec<Sampled>,
    local: &LocalCopies<'_>,
) -> LocalVerdict {
    let mut misses = Misses::default();
    for node in nodes {
        let Some((bits, roots)) = claim
            .sources
            .iter()
            .find(|(bits, _)| under(&node.address, bits))
        else {
            misses.unheld += 1;
            continue;
        };
        let key = local.judged.map(|_| sampled_key(roots, &node));
        let judged = match local.recall(key.as_ref()) {
            Some(judged) => judged,
            None if local.past_deadline() => LocalVerdict::Missing(Misses::UNJUDGED),
            None => {
                let at = SnapshotAt {
                    app: claim.filter.get(..32).unwrap_or_default(),
                    bits,
                    roots,
                };
                let judged = match local.copy(&at, node.phase, &node.address) {
                    Copied::Held(copy)
                        if copy.len == node.len as usize
                            && copy.leaf_hash == Some(node.leaf_hash) =>
                    {
                        compare(&copy, &node)
                    }
                    Copied::Held(_) => LocalVerdict::Missing(Misses {
                        other_value: 1,
                        ..Misses::default()
                    }),
                    Copied::OverBudget => LocalVerdict::Missing(Misses {
                        budget: 1,
                        ..Misses::default()
                    }),
                    Copied::Lacks => LocalVerdict::Missing(Misses {
                        unheld: 1,
                        ..Misses::default()
                    }),
                };
                local.keep(key, judged);
                judged
            }
        };
        match judged {
            LocalVerdict::Mismatch => return LocalVerdict::Mismatch,
            LocalVerdict::Missing(missed) => misses = misses.add(missed),
            LocalVerdict::Match => {}
        }
    }
    if misses == Misses::default() {
        LocalVerdict::Match
    } else {
        LocalVerdict::Missing(misses)
    }
}

/// A sampled node against an archive's copy holding the state value it is
/// sealed under.
fn compare(copy: &HeldCopy, node: &Sampled) -> LocalVerdict {
    let start = node.at as usize;
    let ours = &copy.form.bytes[start..start + node.bytes.len()];
    if ours == &node.bytes[..] {
        return LocalVerdict::Match;
    }
    let fixed = copy.form.fixed.saturating_sub(start).min(ours.len());
    let missed = if ours[..fixed] != node.bytes[..fixed] {
        if copy.form.unique {
            return LocalVerdict::Mismatch;
        }
        Misses {
            differs: 1,
            ..Misses::default()
        }
    } else {
        Misses {
            cipher: 1,
            ..Misses::default()
        }
    };
    LocalVerdict::Missing(missed)
}

fn verify_sampled(claim: &LeafClaim, binding: &LeafBinding) -> Result<Vec<Sampled>, String> {
    let local = quil_types::consensus::local_value_at(claim.epoch);
    let mut sampled = Vec::new();
    let header_count = header_nodes(claim.filter, claim.prefix);
    if binding.header.len() as u64 != header_count {
        return fail("header nodes");
    }
    let mut header = Vec::with_capacity(header_count as usize * DATA_BYTES_PER_NODE);
    for (index, opening) in binding.header.iter().enumerate() {
        header.extend_from_slice(
            &claim
                .open(opening, index as u64)
                .ok_or("storage binding: a header node does not open")?,
        );
    }
    let entries = u32::from_be_bytes(
        header
            .get(1..5)
            .ok_or("storage binding: short header")?
            .try_into()
            .expect("4 bytes"),
    );
    if header != header_bytes(claim.filter, claim.prefix, entries) {
        return fail("the header names another leaf");
    }
    let entries = entries as u64;
    let open_record = |openings: &[Opening], index: u64| -> Result<Record, String> {
        let first = header_count + RECORD_NODES * index;
        let mut bytes = Vec::with_capacity(RECORD_NODES as usize * DATA_BYTES_PER_NODE);
        for (k, opening) in openings.iter().enumerate() {
            bytes.extend_from_slice(
                &claim
                    .open(opening, first + k as u64)
                    .ok_or("storage binding: a record node does not open")?,
            );
        }
        let record = Record::decode(&bytes).ok_or("storage binding: a malformed record")?;
        if !BOUND_PHASES.contains(&record.phase) || !under(&record.address, &claim.bits) {
            return fail("a record outside the leaf");
        }
        Ok(record)
    };
    let values_start = header_count + RECORD_NODES * entries;
    let bound = quil_types::consensus::storage_padding_bound_at(claim.epoch);
    // From either epoch an offset sum that does not fit refuses the binding;
    // before both, it wraps, as in every earlier release build.
    let add = |offset: u64, bytes: u64| -> Result<u64, String> {
        if bound || local {
            offset
                .checked_add(bytes)
                .ok_or_else(|| "storage binding: an offset past the values' end".to_string())
        } else {
            Ok(offset.wrapping_add(bytes))
        }
    };
    let exact;
    if entries == 0 {
        exact = node_count(header_count, 0, 0);
        if !binding.last.is_empty() || !binding.records.is_empty() || !claim.allows_nodes(exact) {
            return fail("an empty leaf's size");
        }
    } else {
        if binding.last.len() as u64 != RECORD_NODES {
            return fail("the last record");
        }
        let last = open_record(&binding.last, entries - 1)?;
        exact = node_count(header_count, entries, add(last.offset, last.len as u64)?);
        if !claim.allows_nodes(exact) {
            return fail("the node count is not the index's");
        }
        if bound {
            // The values start at record 0's offset 0, so no node between
            // the index and the first value goes unopened.
            let first = if entries == 1 {
                Some(last)
            } else if binding.first.is_empty() {
                None
            } else {
                Some(open_record(&binding.first, 0)?)
            };
            match first {
                None => return fail("the first record"),
                Some(first) if first.offset != 0 => {
                    return fail("values that do not start at the first record")
                }
                Some(_) => {}
            }
        }
        if binding.records.len() != BINDING_SAMPLES {
            return fail("record checks");
        }
        for (sample, check) in binding.records.iter().enumerate() {
            let j = claim.record_index(sample, entries);
            let pair = if j + 1 < entries {
                2 * RECORD_NODES
            } else {
                RECORD_NODES
            } as usize;
            if check.records.len() != pair {
                return fail("record check nodes");
            }
            let record = open_record(&check.records[..RECORD_NODES as usize], j)?;
            if j + 1 < entries {
                let next = open_record(&check.records[RECORD_NODES as usize..], j + 1)?;
                if next.key() <= record.key()
                    || next.offset != add(record.offset, record.len as u64)?
                {
                    return fail("records out of order or not contiguous");
                }
            }
            let (source_bits, roots) = claim
                .source_of(&record.address)
                .ok_or("storage binding: a record no source holds")?;
            let root = subtree_root(&check.proof, &record.address, source_bits.len())
                .ok_or("storage binding: a malformed proof")?;
            // From the local value epoch a check carries the record's state
            // value, `commitment ‖ size`, which the state proof binds whole.
            let (value_hash, value_len): ([u8; 32], u64) = if local {
                use sha2::Digest as _;
                if check.value.len() != quil_tries::VERTEX_LEAF_LEN {
                    return fail("a state value");
                }
                let size = u64::from_be_bytes(check.value[32..].try_into().unwrap());
                (sha2::Sha256::digest(&check.value).into(), size)
            } else {
                (
                    leaf_hash(&check.value).ok_or("storage binding: a value")?,
                    check.value.len() as u64,
                )
            };
            if !same_root(&root, &roots[record.phase as usize])
                || check.proof.leaf != Some((record.address, value_hash))
                || value_len != record.len as u64
            {
                return fail("a record the state does not hold");
            }
            match (&check.value_node, record.len) {
                (None, 0) => {}
                (Some(opening), len) if len > 0 => {
                    let byte = add(record.offset, claim.value_byte(sample, len))?;
                    let node = values_start + byte / DATA_BYTES_PER_NODE as u64;
                    let bytes = claim
                        .open(opening, node)
                        .ok_or("storage binding: a value node does not open")?;
                    let node_start = (node - values_start) * DATA_BYTES_PER_NODE as u64;
                    let end = add(record.offset, len as u64)?;
                    if local {
                        let first = node_start.max(record.offset);
                        let last = (node_start + bytes.len() as u64).min(end);
                        let from = (first - node_start) as usize;
                        let to = (last - node_start) as usize;
                        sampled.push(Sampled {
                            phase: record.phase,
                            address: record.address,
                            leaf_hash: value_hash,
                            len,
                            at: first - record.offset,
                            bytes: bytes[from..to].to_vec(),
                        });
                        continue;
                    }
                    for (k, &b) in bytes.iter().enumerate() {
                        let at = node_start + k as u64;
                        if at >= record.offset
                            && at < end
                            && b != check.value[(at - record.offset) as usize]
                        {
                            return fail("a value the data does not hold");
                        }
                    }
                }
                _ => return fail("a value node"),
            }
        }
    }
    match &binding.padding {
        None if !bound || exact == claim.n => {}
        Some(opening) if bound && exact < claim.n => {
            if !verify_zero_padding(claim.n, &claim.comm_d, exact, &opening.node, &opening.path) {
                return fail("padding that is not zero nodes");
            }
        }
        _ => return fail("the padding opening"),
    }
    if !binding.first.is_empty() && (!bound || entries < 2) {
        return fail("the first record");
    }
    if binding.coverage.len() != BINDING_SAMPLES {
        return fail("coverage checks");
    }
    for (sample, check) in binding.coverage.iter().enumerate() {
        let (phase, point) = claim.coverage_point(sample);
        let (source_bits, roots) = claim
            .source_of(&point)
            .ok_or("storage binding: a point no source holds")?;
        let root = subtree_root(&check.proof, &point, source_bits.len())
            .ok_or("storage binding: a malformed proof")?;
        if !same_root(&root, &roots[phase as usize]) {
            return fail("a coverage proof the state does not hold");
        }
        let found = check
            .proof
            .leaf
            .map(|(key, _)| key)
            .filter(|key| under(key, &claim.bits));
        match (found, &check.record) {
            (None, None) => {}
            (Some(key), Some((index, openings))) => {
                if *index >= entries || openings.len() as u64 != RECORD_NODES {
                    return fail("a coverage record");
                }
                let record = open_record(openings, *index)?;
                if record.key() != (phase, key) {
                    return fail("a key the index leaves out");
                }
            }
            _ => return fail("a coverage check"),
        }
    }
    Ok(sampled)
}

/// What a record check of a seal for `epoch` carries of `value`: the value
/// before the local value epoch, its state value from it.
pub fn carried(epoch: u64, value: &[u8]) -> Result<Vec<u8>, String> {
    if quil_types::consensus::local_value_at(epoch) {
        quil_tries::vertex_leaf_value(value).map_err(|e| format!("storage binding: {e}"))
    } else {
        Ok(value.to_vec())
    }
}

/// Prove the binding of the leaf `claim` describes, whose data is
/// `entries` ([`leaf_data`]); `proof_of` proves an address in a phase from
/// the source holding it. Fails when `claim` registers other data.
pub fn prove(
    claim: &LeafClaim,
    entries: &[Entry],
    proof_of: &dyn Fn(u8, &[u8; 32]) -> Result<CompactProof, String>,
) -> Result<LeafBinding, String> {
    prove_with_cap(claim, entries, proof_of, None)
}

/// Reuse the snapshot's data-tree cap when preparing its binding. Every
/// opened subtree must still match the cap and the registered commitment.
pub fn prove_with_cap(
    claim: &LeafClaim,
    entries: &[Entry],
    proof_of: &dyn Fn(u8, &[u8; 32]) -> Result<CompactProof, String>,
    cap: Option<&quil_crypto::storage_proof::MerkleCap>,
) -> Result<LeafBinding, String> {
    use quil_crypto::storage_proof::{data_nodes, MerkleTree, NODE_BYTES};
    let data = leaf_data(claim.filter, claim.prefix, entries);
    let mut nodes = data_nodes(&data);
    // A registration may pad the data with zero nodes (decided 2026-10-26).
    let exact = (nodes.len() / NODE_BYTES) as u64;
    if !claim.allows_nodes(exact) {
        return fail("the registration is not this snapshot's data");
    }
    nodes.resize(claim.n as usize * NODE_BYTES, 0);
    let tree = if cap.is_none() {
        Some(MerkleTree::from_nodes(&nodes).ok_or("storage binding: no data tree")?)
    } else {
        None
    };
    let (commitment, n) = match (cap, tree.as_ref()) {
        (Some(cap), _) => (cap.commitment(Tree::Data), cap.n),
        (_, Some(tree)) => (tree.commitment(Tree::Data), tree.n()),
        _ => return fail("no data commitment"),
    };
    if commitment != claim.comm_d || n != claim.n {
        return fail("the registration is not this snapshot's data");
    }
    let invalid = std::cell::Cell::new(false);
    let open = |index: u64| Opening {
        node: nodes[index as usize * NODE_BYTES..][..NODE_BYTES]
            .try_into()
            .expect("a node"),
        path: if let Some(cap) = cap {
            cap.path(&nodes, index).unwrap_or_else(|| {
                invalid.set(true);
                Vec::new()
            })
        } else {
            tree.as_ref().unwrap().path(index)
        },
    };
    let header = header_nodes(claim.filter, claim.prefix);
    let count = entries.len() as u64;
    let record_nodes = |j: u64| {
        (0..RECORD_NODES)
            .map(|k| open(header + RECORD_NODES * j + k))
            .collect::<Vec<_>>()
    };
    let mut offsets = Vec::with_capacity(entries.len());
    let mut offset = 0u64;
    for entry in entries {
        offsets.push(offset);
        offset += entry.value.len() as u64;
    }
    let values_start = header + RECORD_NODES * count;
    let mut proved = LeafBinding {
        header: (0..header).map(open).collect(),
        last: if count > 0 {
            record_nodes(count - 1)
        } else {
            Vec::new()
        },
        first: if quil_types::consensus::storage_padding_bound_at(claim.epoch) && count > 1 {
            record_nodes(0)
        } else {
            Vec::new()
        },
        padding: (quil_types::consensus::storage_padding_bound_at(claim.epoch) && exact < claim.n)
            .then(|| open(exact)),
        ..Default::default()
    };
    if count > 0 {
        for sample in 0..BINDING_SAMPLES {
            let j = claim.record_index(sample, count);
            let entry = &entries[j as usize];
            let mut records = record_nodes(j);
            if j + 1 < count {
                records.extend(record_nodes(j + 1));
            }
            let len = entry.value.len() as u32;
            let value_node = (len > 0).then(|| {
                let byte = offsets[j as usize] + claim.value_byte(sample, len);
                open(values_start + byte / DATA_BYTES_PER_NODE as u64)
            });
            proved.records.push(RecordCheck {
                records,
                proof: proof_of(entry.phase, &entry.address)?,
                value: carried(claim.epoch, &entry.value)?,
                value_node,
            });
        }
    }
    for sample in 0..BINDING_SAMPLES {
        let (phase, point) = claim.coverage_point(sample);
        let proof = proof_of(phase, &point)?;
        let record = match proof
            .leaf
            .map(|(key, _)| key)
            .filter(|key| under(key, &claim.bits))
        {
            Some(key) => {
                let j = entries
                    .binary_search_by(|entry| (entry.phase, entry.address).cmp(&(phase, key)))
                    .map_err(|_| {
                        "storage binding: a key the snapshot does not index".to_string()
                    })?;
                Some((j as u64, record_nodes(j as u64)))
            }
            None => None,
        };
        proved.coverage.push(CoverageCheck { proof, record });
    }
    if invalid.get() {
        return fail("a binding subtree differs from the cached data cap");
    }
    Ok(proved)
}

// ---- encoding ---------------------------------------------------------------

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn put_openings(out: &mut Vec<u8>, openings: &[Opening]) {
    out.extend_from_slice(&(openings.len() as u16).to_be_bytes());
    for opening in openings {
        out.extend_from_slice(&opening.node);
        out.push(opening.path.len() as u8);
        for node in &opening.path {
            out.extend_from_slice(node);
        }
    }
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
    /// The deepest opening path read.
    depth: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let bytes = self.data.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(bytes)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<usize> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?) as usize)
    }
    fn u32(&mut self) -> Option<usize> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?) as usize)
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn node(&mut self) -> Option<Node> {
        self.take(32)?.try_into().ok()
    }
    fn bytes(&mut self, max: usize) -> Option<Vec<u8>> {
        let len = self.u32()?;
        (len <= max).then_some(())?;
        Some(self.take(len)?.to_vec())
    }
    fn openings(&mut self) -> Option<Vec<Opening>> {
        let count = self.u16()?;
        if count > 64 {
            return None;
        }
        (0..count)
            .map(|_| {
                let node = self.node()?;
                let depth = self.u8()? as usize;
                (depth <= self.depth).then_some(())?;
                Some(Opening {
                    node,
                    path: (0..depth).map(|_| self.node()).collect::<Option<_>>()?,
                })
            })
            .collect()
    }
    fn proof(&mut self) -> Option<CompactProof> {
        CompactProof::from_bytes(&self.bytes(67 + 32 * 256)?)
    }
}

/// The largest value a record check carries.
const MAX_VALUE: usize = 16 << 20;

/// The deepest opening that can verify: a storage tree holds fewer than
/// 2^30 nodes. Bindings are read with it from the local value epoch.
const MAX_LOCAL_DEPTH: usize = 30;

/// The longest binding [`LeafBinding::from_bytes`] reads from the local
/// value epoch, when a record check carries a state value, not a value.
pub const MAX_LOCAL_BINDING_LEN: usize = {
    const OPENING: usize = 32 + 1 + 32 * MAX_LOCAL_DEPTH;
    const OPENINGS: usize = 2 + 64 * OPENING;
    const PROOF: usize = 4 + 67 + 32 * 256;
    const RECORD: usize = OPENINGS + PROOF + 4 + quil_tries::VERTEX_LEAF_LEN + 2 + OPENING;
    const COVER: usize = PROOF + 1 + 8 + OPENINGS;
    2 * OPENINGS
        + 2
        + BINDING_SAMPLES * RECORD
        + 2
        + BINDING_SAMPLES * COVER
        + OPENINGS
        + 2
        + OPENING
};

impl LeafBinding {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_openings(&mut out, &self.header);
        put_openings(&mut out, &self.last);
        out.extend_from_slice(&(self.records.len() as u16).to_be_bytes());
        for check in &self.records {
            put_openings(&mut out, &check.records);
            put_bytes(&mut out, &check.proof.to_bytes());
            put_bytes(&mut out, &check.value);
            put_openings(&mut out, check.value_node.as_slice());
        }
        out.extend_from_slice(&(self.coverage.len() as u16).to_be_bytes());
        for check in &self.coverage {
            put_bytes(&mut out, &check.proof.to_bytes());
            match &check.record {
                Some((index, openings)) => {
                    out.push(1);
                    out.extend_from_slice(&index.to_be_bytes());
                    put_openings(&mut out, openings);
                }
                None => out.push(0),
            }
        }
        if !self.first.is_empty() || self.padding.is_some() {
            put_openings(&mut out, &self.first);
            put_openings(&mut out, self.padding.as_slice());
        }
        out
    }

    /// Strict inverse of [`Self::to_bytes`] for a seal of `epoch`, which
    /// carries record 0 and a padding opening only from the storage padding
    /// bound epoch, after the coverage checks and only when either is there:
    /// a seal of an earlier epoch parses as it does in a build without it.
    pub fn from_bytes(data: &[u8], epoch: u64) -> Option<Self> {
        let local = quil_types::consensus::local_value_at(epoch);
        let mut r = Reader {
            data,
            at: 0,
            depth: if local {
                MAX_LOCAL_DEPTH
            } else {
                u8::MAX as usize
            },
        };
        let header = r.openings()?;
        let last = r.openings()?;
        let record_count = r.u16()?;
        if record_count > BINDING_SAMPLES {
            return None;
        }
        let mut records = Vec::with_capacity(record_count);
        for _ in 0..record_count {
            let nodes = r.openings()?;
            let proof = r.proof()?;
            let value = r.bytes(if local {
                quil_tries::VERTEX_LEAF_LEN
            } else {
                MAX_VALUE
            })?;
            let value_node = r.openings()?;
            if value_node.len() > 1 {
                return None;
            }
            records.push(RecordCheck {
                records: nodes,
                proof,
                value,
                value_node: value_node.into_iter().next(),
            });
        }
        let coverage_count = r.u16()?;
        if coverage_count > BINDING_SAMPLES {
            return None;
        }
        let mut coverage = Vec::with_capacity(coverage_count);
        for _ in 0..coverage_count {
            let proof = r.proof()?;
            let record = match r.u8()? {
                0 => None,
                1 => Some((r.u64()?, r.openings()?)),
                _ => return None,
            };
            coverage.push(CoverageCheck { proof, record });
        }
        let (first, padding) =
            if r.at < data.len() && quil_types::consensus::storage_padding_bound_at(epoch) {
                let first = r.openings()?;
                let mut padding = r.openings()?;
                if padding.len() > 1 || (first.is_empty() && padding.is_empty()) {
                    return None;
                }
                (first, padding.pop())
            } else {
                (Vec::new(), None)
            };
        (r.at == data.len()).then_some(Self {
            header,
            last,
            first,
            records,
            coverage,
            padding,
        })
    }
}

#[cfg(test)]
mod unbound_value_tests {
    use super::*;
    use quil_crypto::storage_proof::{data_nodes, MerkleTree, NODE_BYTES};

    const ADDRESS: [u8; 32] = [0x42; 32];

    /// A one-leaf go-tree whose stored commitment field and trailing bytes
    /// are `fill`: the leaf's state value does not depend on them.
    fn blob(fill: u8) -> Vec<u8> {
        let mut out = vec![quil_tries::TYPE_LEAF];
        for field in [&[0x11u8; 32][..], &[0x22; 40], &[], &[fill; 2048], &[]] {
            out.extend_from_slice(&(field.len() as u64).to_be_bytes());
            out.extend_from_slice(field);
        }
        out.extend_from_slice(&[fill; 2048]);
        out
    }

    fn state_proof(value: &[u8]) -> CompactProof {
        use sha2::Digest as _;
        let leaf = quil_tries::vertex_leaf_value(value).unwrap();
        CompactProof {
            leaf: Some((ADDRESS, sha2::Sha256::digest(&leaf).into())),
            siblings: Vec::new(),
        }
    }

    /// The leaf the state holds `held` under, registered as data whose one
    /// entry is `stored`: its binding, carrying `held`'s state value, sent
    /// and received, then checked against an archive's copy `local`.
    fn seal(held: &[u8], stored: &[u8], local: Option<&[u8]>) -> Result<LocalVerdict, String> {
        seal_by(held, stored, local, None, MAX_LOCAL_READ_BYTES).0
    }

    /// [`seal`] judged by `deadline` within a read budget of `budget`
    /// bytes, with the reads of the archive's copy.
    fn seal_by(
        held: &[u8],
        stored: &[u8],
        local: Option<&[u8]>,
        deadline: Option<std::time::Instant>,
        budget: u64,
    ) -> (Result<LocalVerdict, String>, usize) {
        let reads = std::cell::Cell::new(0);
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
        quil_types::consensus::set_local_value_epoch_for_thread(Some(1500));
        let filter = [9u8; 32];
        let entry = Entry {
            phase: 0,
            address: ADDRESS,
            value: stored.to_vec(),
        };
        let mut nodes = data_nodes(&leaf_data(&filter, &[], std::slice::from_ref(&entry)));
        let n =
            quil_crypto::persistent_storage::capacity((nodes.len() / NODE_BYTES) as u64).unwrap();
        nodes.resize(n as usize * NODE_BYTES, 0);
        let proof = state_proof(held);
        let root = subtree_root(&proof, &ADDRESS, 0).unwrap();
        let tree = MerkleTree::from_nodes(&nodes).unwrap();
        let comm_d = tree.commitment(Tree::Data);
        let claim = LeafClaim {
            filter: &filter,
            prefix: &[],
            leaf_id: b"unbound",
            member: &[3; 32],
            epoch: 1500,
            beacon: b"beacon",
            bits: Vec::new(),
            sources: vec![(Vec::new(), [root, [0; 32], [0; 32], [0; 32]])],
            comm_d,
            n,
        };
        let proof_of = |phase: u8, _: &[u8; 32]| {
            Ok(if phase == 0 {
                proof.clone()
            } else {
                CompactProof {
                    leaf: None,
                    siblings: Vec::new(),
                }
            })
        };
        let proved = prove(&claim, &[entry], &proof_of);
        let result = proved.and_then(|binding| {
            let binding = carrying(binding, claim.epoch, held);
            let sent = binding.to_bytes();
            let binding = LeafBinding::from_bytes(&sent, claim.epoch).ok_or("parse")?;
            verify(&claim, &binding)?;
            let read = |_: &SnapshotAt<'_>, phase: u8, address: &[u8; 32]| {
                reads.set(reads.get() + 1);
                if phase == 0 && *address == ADDRESS {
                    local.map(<[u8]>::to_vec)
                } else {
                    None
                }
            };
            check_local(
                &claim,
                &binding,
                &LocalCopies::new(&read, deadline).with_budget(budget),
            )
        });
        quil_types::consensus::set_local_value_epoch_for_thread(None);
        quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
        (result, reads.get())
    }

    /// A one-leaf go-tree holding `cipher` under a hash target: its state
    /// value binds the target, not the ciphertext.
    fn ciphertext(cipher: u8) -> Vec<u8> {
        let mut out = vec![quil_tries::TYPE_LEAF];
        for field in [&[0x11u8; 32][..], &[cipher; 4096], &[0x33; 32], &[], &[]] {
            out.extend_from_slice(&(field.len() as u64).to_be_bytes());
            out.extend_from_slice(field);
        }
        out
    }

    // The classes of a miss: cipher, budget, unheld, other value, differs,
    // unjudged.
    const CIPHER: [bool; 6] = [true, false, false, false, false, false];
    const BUDGET: [bool; 6] = [false, true, false, false, false, false];
    const UNHELD: [bool; 6] = [false, false, true, false, false, false];
    const OTHER_VALUE: [bool; 6] = [false, false, false, true, false, false];
    const DIFFERS: [bool; 6] = [false, false, false, false, true, false];
    const UNJUDGED: [bool; 6] = [false, false, false, false, false, true];

    /// The classes a missing verdict counted; `None` for any other.
    fn missed(verdict: Result<LocalVerdict, String>) -> Option<[bool; 6]> {
        match verdict {
            Ok(LocalVerdict::Missing(m)) => Some(
                [
                    m.cipher,
                    m.budget,
                    m.unheld,
                    m.other_value,
                    m.differs,
                    m.unjudged,
                ]
                .map(|n| n > 0),
            ),
            _ => None,
        }
    }

    /// A raw record of `fill`: no tree parses from it, and no root
    /// commitment is as long, so its state value has no other form.
    fn raw(fill: u8) -> Vec<u8> {
        vec![fill; 4096]
    }

    /// The frame from which GLOBAL refuses the seals these tests judge.
    const DUE: u64 = 1500 * 720;

    /// Whether `verdict`, of a seal due at [`DUE`], is proposed unjudged in
    /// each of `frames`.
    fn proposed_in(verdict: Result<LocalVerdict, String>, frames: &[u64]) -> Vec<bool> {
        match verdict.map(|v| v.due_at(DUE)) {
            Ok(LocalVerdict::Missing(m)) => frames.iter().map(|&f| m.proposable_at(f)).collect(),
            _ => vec![false; frames.len()],
        }
    }

    /// The first and the last of a seal's last frames.
    const LAST_FRAMES: [u64; 2] = [DUE - UNJUDGED_SEAL_FRAMES, DUE - 1];

    #[test]
    fn in_its_last_frames_a_seal_missing_only_ciphertext_is_proposed() {
        let (held, other) = (ciphertext(0x44), ciphertext(0x45));
        let bound = quil_tries::bound_vertex_blob(&held);
        let verdict = seal(&held, &bound, Some(&other));
        assert_eq!(missed(verdict.clone()), Some(CIPHER), "the premise");
        assert_eq!(
            proposed_in(verdict, &LAST_FRAMES),
            [true, true],
            "an honest seal left to its deadline over ciphertext"
        );
    }

    #[test]
    fn a_seal_missing_records_past_the_read_budget_is_never_proposed() {
        let held = blob(0);
        let bound = quil_tries::bound_vertex_blob(&held);
        let (verdict, reads) = seal_by(&held, &bound, Some(&held), None, 0);
        assert_eq!(reads, 0, "a record read past the budget");
        assert_eq!(missed(verdict.clone()), Some(BUDGET), "the premise");
        assert_eq!(
            proposed_in(verdict, &LAST_FRAMES),
            [false, false],
            "a seal proposed with records it never read"
        );
    }

    #[test]
    fn a_seal_with_another_state_value_is_not_proposed_unjudged() {
        let (held, other) = (ciphertext(0x44), ciphertext(0x45));
        let bound = quil_tries::bound_vertex_blob(&held);
        let stale = vec![0x5A; held.len()];
        let verdict = seal(&held, &bound, Some(&stale));
        assert_eq!(missed(verdict.clone()), Some(OTHER_VALUE), "the premise");
        assert_eq!(proposed_in(verdict.clone(), &LAST_FRAMES), [false, false]);
        // Nor with ciphertext misses of another seal in the message.
        let cipher = seal(&held, &bound, Some(&other)).unwrap();
        let both = verdict.map(|v| cipher.fold(v));
        assert_eq!(
            proposed_in(both, &LAST_FRAMES),
            [false, false],
            "a seal with another state value proposed unjudged"
        );
        let (plain, substituted) = (raw(0x31), raw(0x32));
        let mismatch = seal(&plain, &substituted, Some(&plain)).unwrap();
        assert_eq!(cipher.fold(mismatch), LocalVerdict::Mismatch);
    }

    #[test]
    fn a_seal_missing_a_record_is_not_proposed_unjudged() {
        let (held, other) = (ciphertext(0x44), ciphertext(0x45));
        let bound = quil_tries::bound_vertex_blob(&held);
        let verdict = seal(&held, &bound, None);
        assert_eq!(missed(verdict.clone()), Some(UNHELD), "the premise");
        let cipher = seal(&held, &bound, Some(&other)).unwrap();
        for verdict in [verdict.clone(), verdict.map(|v| cipher.fold(v))] {
            assert_eq!(
                proposed_in(verdict, &LAST_FRAMES),
                [false, false],
                "a seal missing a record proposed unjudged"
            );
        }
    }

    #[test]
    fn before_its_last_frames_a_missing_seal_is_not_proposed() {
        let (held, other) = (ciphertext(0x44), ciphertext(0x45));
        let bound = quil_tries::bound_vertex_blob(&held);
        let early = [0, DUE - UNJUDGED_SEAL_FRAMES - 1, DUE, DUE + 1];
        for verdict in [
            seal(&held, &bound, Some(&other)),
            seal_by(
                &blob(0),
                &quil_tries::bound_vertex_blob(&blob(0)),
                Some(&blob(0)),
                None,
                0,
            )
            .0,
        ] {
            assert_eq!(
                proposed_in(verdict, &early),
                [false; 4],
                "a seal proposed unjudged outside its last frames"
            );
        }
        // A seal whose deadline is not known is never proposed unjudged.
        let unknown = seal(&held, &bound, Some(&other)).unwrap();
        let LocalVerdict::Missing(misses) = unknown else {
            panic!("the premise: {unknown:?}");
        };
        assert!(LAST_FRAMES.iter().all(|&f| !misses.proposable_at(f)));
    }

    #[test]
    fn ciphertext_another_archive_holds_never_refuses() {
        let (held, other) = (ciphertext(0x44), ciphertext(0x45));
        // The premise: one state value, other ciphertext in the bound form.
        assert_eq!(
            quil_tries::vertex_leaf_value(&held).unwrap(),
            quil_tries::vertex_leaf_value(&other).unwrap()
        );
        let bound = quil_tries::bound_vertex_blob(&held);
        assert_ne!(bound, quil_tries::bound_vertex_blob(&other));
        assert_eq!(seal(&held, &bound, Some(&held)), Ok(LocalVerdict::Match));
        assert_eq!(
            missed(seal(&held, &bound, Some(&other))),
            Some(CIPHER),
            "an honest seal refused over ciphertext the state does not bind"
        );
        // Plain values are still judged: a substituted node refuses.
        let (plain, substituted) = (raw(0x31), raw(0x32));
        assert_eq!(
            seal(&plain, &substituted, Some(&plain)),
            Ok(LocalVerdict::Mismatch)
        );
    }

    #[test]
    fn a_judgement_reads_each_record_once_and_stops_at_its_deadline() {
        let (held, stored) = (blob(0), blob(0xAA));
        let bound = quil_tries::bound_vertex_blob(&held);
        let (verdict, reads) = seal_by(&held, &bound, Some(&held), None, MAX_LOCAL_READ_BYTES);
        assert_eq!(verdict, Ok(LocalVerdict::Match));
        assert_eq!(reads, 1, "a record read once per sampled node");
        let past = Some(std::time::Instant::now());
        for stored in [&bound, &stored] {
            let (verdict, reads) = seal_by(&held, stored, Some(&held), past, MAX_LOCAL_READ_BYTES);
            assert_eq!(missed(verdict), Some(UNJUDGED), "judged past its deadline");
            assert_eq!(reads, 0, "a copy read past the deadline");
        }
    }

    #[test]
    fn value_bytes_the_state_does_not_bind_are_never_proposed() {
        let (held, stored) = (blob(0), blob(0xAA));
        // The premise: equal state values, other bytes.
        assert_ne!(held, stored);
        assert_eq!(
            quil_tries::vertex_leaf_value(&held).unwrap(),
            quil_tries::vertex_leaf_value(&stored).unwrap()
        );
        let bound = quil_tries::bound_vertex_blob(&held);
        assert_eq!(seal(&held, &bound, Some(&held)), Ok(LocalVerdict::Match));
        let verdict = seal(&held, &stored, Some(&held));
        assert_eq!(verdict, Ok(LocalVerdict::Mismatch), "the premise");
        assert_eq!(
            proposed_in(verdict, &LAST_FRAMES),
            [false, false],
            "data the state does not hold sealed"
        );
    }

    #[test]
    fn only_a_value_with_no_other_form_refuses_other_bytes() {
        let held = raw(0x31);
        assert_eq!(seal(&held, &held, Some(&held)), Ok(LocalVerdict::Match));
        assert_eq!(
            seal(&held, &raw(0x32), Some(&held)),
            Ok(LocalVerdict::Mismatch),
            "a raw value substituted"
        );
        // Nor does a copy as long as a root commitment.
        let short = vec![0x31; 64];
        let verdict = seal(&short, &[0x32; 64], Some(&short));
        assert_eq!(
            missed(verdict.clone()),
            Some(DIFFERS),
            "a commitment-long copy"
        );
        assert_eq!(
            proposed_in(verdict, &LAST_FRAMES),
            [false, false],
            "another form of a state value sealed"
        );
    }

    /// A vertex of two fields: a ciphertext under a hash target, then a
    /// plain value of `fill`.
    fn fields(fill: u8) -> Vec<u8> {
        let leaf = |key: u8, value: Vec<u8>, hash_target: Vec<u8>| {
            Box::new(quil_tries::VectorCommitmentNode::Leaf(
                quil_tries::LeafNode {
                    key: vec![key; 8],
                    value,
                    hash_target,
                    commitment: Vec::new(),
                    size: Default::default(),
                },
            ))
        };
        let mut root = quil_tries::BranchNode::new(Vec::new());
        root.children[0] = Some(leaf(1, vec![0x44; 64], vec![0x33; 32]));
        root.children[5] = Some(leaf(2, vec![fill; 2048], Vec::new()));
        quil_tries::serialize_go_tree(Some(&quil_tries::VectorCommitmentNode::Branch(root)))
            .unwrap()
    }

    /// A voter declines a seal of a tree whose bytes differ from its copy
    /// holding the recorded state value: whatever the commitment leaves
    /// out, the data sealed is not the state's.
    #[test]
    fn a_tree_sealed_unlike_its_copy_is_declined() {
        let (held, stored) = (blob(0), blob(0xAA));
        assert!(
            quil_tries::deserialize_go_tree(&held).is_ok_and(|root| root.is_some()),
            "the premise: a tree"
        );
        assert_eq!(
            seal(&held, &stored, Some(&held)),
            Ok(LocalVerdict::Mismatch),
            "a forged tree sealed undeclined"
        );
        // A field the state binds, forged past a ciphertext.
        let (held, forged) = (fields(0x22), fields(0x23));
        assert_eq!(held.len(), forged.len(), "the premise");
        assert_eq!(
            seal(&held, &quil_tries::bound_vertex_blob(&forged), Some(&held)),
            Ok(LocalVerdict::Mismatch),
            "a field forged past a ciphertext sealed undeclined"
        );
    }

    /// Judgements of the largest proofs, judged in turn, each resume where
    /// they stopped: none is dropped for another's.
    #[test]
    fn judgements_of_proofs_judged_in_turn_are_kept() {
        // A proof of the most bindings (4096): each binding and its
        // sampled values.
        const LARGEST: usize = 4096 * (BINDING_SAMPLES + 1);
        let judged = Judgements::default();
        let key = |proof: usize, i: usize| {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&(proof as u64).to_be_bytes());
            key[8..16].copy_from_slice(&(i as u64).to_be_bytes());
            key
        };
        let mut lost = 0;
        for round in 0..3 {
            for proof in 0..3 {
                for i in 0..LARGEST {
                    if judged.recall(&key(proof, i)).is_none() {
                        lost += usize::from(round > 0);
                        judged.keep(key(proof, i), LocalVerdict::Match);
                    }
                }
            }
        }
        assert_eq!(lost, 0, "a judgement's progress lost to another proof's");
    }

    /// A judgement recalled once its generation is the older is kept as
    /// recent, so it outlives that generation.
    #[test]
    fn a_judgement_recalled_from_the_older_generation_is_kept_anew() {
        let judged = Judgements::default();
        let key = |round: u64, i: usize| {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&round.to_be_bytes());
            key[8..16].copy_from_slice(&(i as u64).to_be_bytes());
            key
        };
        let recalled = key(0, 0);
        for round in 0..3 {
            for i in 0..JUDGEMENTS_HELD {
                judged.keep(key(round, i), LocalVerdict::Match);
            }
            assert_eq!(
                judged.recall(&recalled),
                Some(LocalVerdict::Match),
                "a judgement recalled dropped in round {round}"
            );
        }
    }

    #[test]
    fn a_copy_the_archive_lacks_or_holds_stale_never_refuses() {
        let (held, stored) = (blob(0), blob(0xAA));
        let stale = vec![0x5A; held.len()];
        assert_ne!(
            quil_tries::vertex_leaf_value(&stale).unwrap(),
            quil_tries::vertex_leaf_value(&held).unwrap()
        );
        for stored in [&held, &stored] {
            assert_eq!(missed(seal(&held, stored, None)), Some(UNHELD));
            assert_eq!(
                missed(seal(&held, stored, Some(&stale))),
                Some(OTHER_VALUE),
                "a stale copy refused a seal"
            );
        }
    }

    #[test]
    fn archives_whose_copies_differ_only_in_unbound_bytes_agree() {
        let (held, other) = (blob(0), blob(0xAA));
        let bound = quil_tries::bound_vertex_blob(&held);
        assert_eq!(bound, quil_tries::bound_vertex_blob(&other));
        for local in [&held, &other] {
            assert_eq!(
                seal(&held, &bound, Some(local)),
                Ok(LocalVerdict::Match),
                "two copies of one state value judged apart"
            );
            assert_eq!(
                seal(&held, &other, Some(local)),
                Ok(LocalVerdict::Mismatch),
                "a node in another form judged as the state's"
            );
        }
    }

    /// The state proof of `value` at `address` in a one-leaf phase tree.
    fn state_proof_at(address: [u8; 32], value: &[u8]) -> CompactProof {
        use sha2::Digest as _;
        let leaf = quil_tries::vertex_leaf_value(value).unwrap();
        CompactProof {
            leaf: Some((address, sha2::Sha256::digest(&leaf).into())),
            siblings: Vec::new(),
        }
    }

    /// `binding` as its prover may send it: each record check carrying
    /// the state value of `held`, whatever data the leaf seals.
    fn carrying(mut binding: LeafBinding, epoch: u64, held: &[u8]) -> LeafBinding {
        for check in &mut binding.records {
            check.value = carried(epoch, held).unwrap();
        }
        binding
    }

    /// A leaf whose one record lies at `address` with the state value of
    /// `held`, registered as data whose entry is `stored` and carrying
    /// `held`'s state value: its claim and its binding, sent and received.
    /// The caller sets the epochs.
    fn bound_leaf(
        address: [u8; 32],
        held: &[u8],
        stored: &[u8],
    ) -> (LeafClaim<'static>, LeafBinding) {
        let filter: &'static [u8; 32] = &[9; 32];
        let entry = Entry {
            phase: 0,
            address,
            value: stored.to_vec(),
        };
        let mut nodes = data_nodes(&leaf_data(filter, &[], std::slice::from_ref(&entry)));
        let n =
            quil_crypto::persistent_storage::capacity((nodes.len() / NODE_BYTES) as u64).unwrap();
        nodes.resize(n as usize * NODE_BYTES, 0);
        let proof = state_proof_at(address, held);
        let root = subtree_root(&proof, &address, 0).unwrap();
        let comm_d = MerkleTree::from_nodes(&nodes)
            .unwrap()
            .commitment(Tree::Data);
        let claim = LeafClaim {
            filter,
            prefix: &[],
            leaf_id: b"unbound",
            member: &[3; 32],
            epoch: 1500,
            beacon: b"beacon",
            bits: Vec::new(),
            sources: vec![(Vec::new(), [root, [0; 32], [0; 32], [0; 32]])],
            comm_d,
            n,
        };
        let proof_of = |phase: u8, _: &[u8; 32]| {
            Ok(if phase == 0 {
                proof.clone()
            } else {
                CompactProof {
                    leaf: None,
                    siblings: Vec::new(),
                }
            })
        };
        let binding = carrying(
            prove(&claim, &[entry], &proof_of).unwrap(),
            claim.epoch,
            held,
        );
        let binding = LeafBinding::from_bytes(&binding.to_bytes(), claim.epoch).unwrap();
        verify(&claim, &binding).unwrap();
        (claim, binding)
    }

    /// Four leaves each sealing a 16 MiB record an archive holds, so that
    /// their sampled values spend its whole read budget, then a fifth
    /// sealing data that is not the state's; and the archive's copies.
    fn forged_past_the_read_budget() -> (Vec<(LeafClaim<'static>, LeafBinding)>, Vec<Vec<u8>>) {
        forged_after((MAX_LOCAL_READ_BYTES / 4) as usize, true)
    }

    /// Four leaves each sealing a `record`-byte record an archive holds,
    /// then a fifth sealing a 4 KiB one, `forged` or as held; and the
    /// archive's copies.
    fn forged_after(
        record: usize,
        forged: bool,
    ) -> (Vec<(LeafClaim<'static>, LeafBinding)>, Vec<Vec<u8>>) {
        let mut held: Vec<Vec<u8>> = (0..4u8).map(|i| vec![0x61 + i; record]).collect();
        held.push(vec![0x65; 4096]);
        let substituted = vec![0x66; 4096];
        let leaves = held
            .iter()
            .enumerate()
            .map(|(i, value)| {
                let stored = if i == 4 && forged {
                    &substituted
                } else {
                    value
                };
                bound_leaf([0x50 + i as u8; 32], value, stored)
            })
            .collect();
        (leaves, held)
    }

    /// Reads an archive's copies of [`forged_past_the_read_budget`]'s
    /// records, counting the reads.
    fn copies_of<'a>(
        held: &'a [Vec<u8>],
        reads: &'a std::cell::Cell<usize>,
    ) -> impl Fn(&SnapshotAt<'_>, u8, &[u8; 32]) -> Option<Vec<u8>> + 'a {
        move |_: &SnapshotAt<'_>, phase: u8, address: &[u8; 32]| {
            reads.set(reads.get() + 1);
            let i = address[0].checked_sub(0x50)? as usize;
            (phase == 0 && *address == [address[0]; 32])
                .then(|| held.get(i).cloned())
                .flatten()
        }
    }

    #[test]
    fn a_seal_forged_past_the_read_budget_is_never_proposed() {
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
        quil_types::consensus::set_local_value_epoch_for_thread(Some(1500));
        let (leaves, held) = forged_past_the_read_budget();
        let reads = std::cell::Cell::new(0);
        let read = copies_of(&held, &reads);
        let judge = |leaves: &[(LeafClaim<'static>, LeafBinding)]| {
            let copies = LocalCopies::new(&read, None);
            leaves
                .iter()
                .fold(LocalVerdict::Match, |verdict, (claim, binding)| {
                    verdict.fold(check_local(claim, binding, &copies).unwrap())
                })
        };
        let (forged, seal) = (judge(&leaves[4..]), judge(&leaves));
        quil_types::consensus::set_local_value_epoch_for_thread(None);
        quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
        assert_eq!(forged, LocalVerdict::Mismatch, "the premise: a forged leaf");
        // Every frame up to the seal's deadline: a leader proposing it would
        // have GLOBAL execute it, which no longer compares the bytes.
        for frame in DUE - 2 * UNJUDGED_SEAL_FRAMES..=DUE {
            let proposed = match seal.due_at(DUE) {
                LocalVerdict::Missing(misses) => misses.proposable_at(frame),
                _ => false,
            };
            assert!(
                !proposed,
                "a forged seal proposed past the read budget in frame {frame}: {seal:?}"
            );
        }
        assert_ne!(seal, LocalVerdict::Match, "a forged seal matched");
    }

    /// [`forged_after`] judged frame by frame, each frame's copies reading
    /// within a read budget and by a deadline, and resuming from one store
    /// of judgements: each frame's verdict and reads.
    fn judged_by_frame(
        forged: bool,
        frames: &[(u64, Option<std::time::Instant>)],
    ) -> Vec<(LocalVerdict, usize)> {
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
        quil_types::consensus::set_local_value_epoch_for_thread(Some(1500));
        let (leaves, held) = forged_after(4096, forged);
        let judged = Judgements::default();
        let verdicts = frames
            .iter()
            .map(|&(budget, deadline)| {
                let reads = std::cell::Cell::new(0);
                let read = copies_of(&held, &reads);
                let copies = LocalCopies::new(&read, deadline)
                    .with_budget(budget)
                    .resuming(&judged);
                let verdict =
                    leaves
                        .iter()
                        .fold(LocalVerdict::Match, |verdict, (claim, binding)| {
                            verdict.fold(check_local(claim, binding, &copies).unwrap())
                        });
                (verdict.due_at(DUE), reads.get())
            })
            .collect();
        quil_types::consensus::set_local_value_epoch_for_thread(None);
        quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
        verdicts
    }

    /// Whether `verdict` is proposed unjudged in any frame of the 64 to
    /// its deadline.
    fn ever_proposed(verdict: LocalVerdict) -> bool {
        match verdict {
            LocalVerdict::Missing(misses) => (DUE - 64..=DUE).any(|f| misses.proposable_at(f)),
            _ => false,
        }
    }

    #[test]
    fn a_judgement_resumes_past_its_read_budget_to_the_forged_record() {
        let frames = judged_by_frame(true, &[(4 * 4096, None), (4 * 4096, None)]);
        let [(first, first_reads), (second, second_reads)] = frames[..] else {
            unreachable!()
        };
        assert_eq!(first_reads, 4, "the premise: four records read in a frame");
        assert_eq!(
            missed(Ok(first)),
            Some(BUDGET),
            "the premise: the forged record left unread"
        );
        assert!(
            !ever_proposed(first),
            "a seal proposed past its read budget"
        );
        assert_eq!(
            (second, second_reads),
            (LocalVerdict::Mismatch, 1),
            "a judgement not resumed where its read budget stopped"
        );
    }

    #[test]
    fn an_honest_seal_judged_across_frames_matches_past_its_deadline() {
        let past = Some(std::time::Instant::now());
        let frames = judged_by_frame(
            false,
            &[(0, past), (4 * 4096, None), (4 * 4096, None), (0, past)],
        );
        let verdicts: Vec<_> = frames
            .iter()
            .map(|&(verdict, _)| missed(Ok(verdict)))
            .collect();
        assert_eq!(
            verdicts[..2],
            [Some(UNJUDGED), Some(BUDGET)],
            "the premise: a judgement cut short"
        );
        assert!(frames[..2]
            .iter()
            .all(|&(verdict, _)| !ever_proposed(verdict)));
        assert_eq!(
            frames[2..],
            [(LocalVerdict::Match, 1), (LocalVerdict::Match, 0)],
            "an honest seal not judged across frames"
        );
    }

    /// No binding's cryptographic checks start past the deadline: a
    /// binding that fails them is refused before it, and misses past it.
    #[test]
    fn no_binding_is_verified_past_its_deadline() {
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
        quil_types::consensus::set_local_value_epoch_for_thread(Some(1500));
        let (claim, binding) = bound_leaf([0x50; 32], &raw(0x31), &raw(0x31));
        let claim = LeafClaim {
            comm_d: [0; NODE_BYTES],
            ..claim
        };
        let read = |_: &SnapshotAt<'_>, _: u8, _: &[u8; 32]| Some(raw(0x31));
        let at = |deadline| check_local(&claim, &binding, &LocalCopies::new(&read, deadline));
        let (before, past) = (at(None), at(Some(std::time::Instant::now())));
        quil_types::consensus::set_local_value_epoch_for_thread(None);
        quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
        assert!(
            before.is_err(),
            "the premise: a binding that fails: {before:?}"
        );
        assert_eq!(
            missed(past),
            Some(UNJUDGED),
            "a binding verified past its deadline"
        );
    }

    /// A vertex blob that is one field at `key`: `value`, or, when
    /// `target`, a hash target `value` with no value behind it.
    fn field(key: &[u8], value: &[u8], target: bool) -> Vec<u8> {
        let (value, hash_target) = if target {
            (Vec::new(), value.to_vec())
        } else {
            (value.to_vec(), Vec::new())
        };
        let leaf = quil_tries::LeafNode {
            key: key.to_vec(),
            value,
            hash_target,
            commitment: Vec::new(),
            size: Default::default(),
        };
        quil_tries::serialize_go_tree(Some(&quil_tries::VectorCommitmentNode::Leaf(leaf))).unwrap()
    }

    #[test]
    fn copies_of_one_state_value_in_other_forms_never_refuse() {
        let key = [1u8; 8];
        let value: Vec<u8> = (0..4096u32).map(|i| (i * 7 % 251) as u8).collect();
        // A field's key and value split elsewhere: SHA-512(0 ‖ key ‖ value)
        // hashes them as one string.
        let split = (
            field(&key, &value, false),
            field(&[&key[..], &value[..2048]].concat(), &value[2048..], false),
        );
        // A value moved into the hash target the commitment hashes in its
        // place.
        let target = (field(&key, &value, false), field(&key, &value, true));
        // A one-field tree and a raw blob that is its root commitment: the
        // vertex commitment hashes the one as it does the other.
        let mut tree = field(&key, &[0x22; 15], false);
        assert!(tree.len() <= 64, "the premise: a short tree");
        tree.resize(64, 0);
        let mut root = quil_tries::LeafNode {
            key: key.to_vec(),
            value: vec![0x22; 15],
            hash_target: Vec::new(),
            commitment: Vec::new(),
            size: Default::default(),
        };
        root.compute_commitment();
        let collapsed = (tree, root.commitment);
        assert!(
            quil_tries::deserialize_go_tree(&collapsed.1).map_or(true, |root| root.is_none()),
            "the premise: a raw blob"
        );
        // A hash target's ciphertext dropped, the target in the value's
        // place.
        let ciphered = {
            let leaf = quil_tries::LeafNode {
                key: key.to_vec(),
                value: vec![0x44; 256],
                hash_target: value[..64].to_vec(),
                commitment: Vec::new(),
                size: Default::default(),
            };
            quil_tries::serialize_go_tree(Some(&quil_tries::VectorCommitmentNode::Leaf(leaf)))
                .unwrap()
        };
        let mut plain = field(&key, &value[..64], false);
        plain.resize(ciphered.len(), 0);
        let dropped = (ciphered, plain);
        for (name, (a, b), one_form) in [
            ("split", split, true),
            ("target", target, true),
            ("dropped", dropped, false),
            ("collapsed", collapsed, false),
        ] {
            for (sealed, copy) in [(&a, &b), (&b, &a)] {
                assert_eq!(sealed.len(), copy.len(), "the premise: {name}");
                assert_eq!(
                    quil_tries::vertex_leaf_value(sealed).unwrap(),
                    quil_tries::vertex_leaf_value(copy).unwrap(),
                    "the premise: {name}, one state value"
                );
                let bound = quil_tries::bound_vertex_blob(sealed);
                let verdict = seal(sealed, &bound, Some(copy));
                assert!(
                    matches!(verdict, Ok(LocalVerdict::Missing(_) | LocalVerdict::Match)),
                    "an honest seal refused over another form of its state value ({name}): {verdict:?}"
                );
                assert_eq!(
                    bound == quil_tries::bound_vertex_blob(copy),
                    one_form,
                    "one state value in two bound forms ({name})"
                );
            }
        }
    }

    /// [`verify`] of a leaf whose one record places its 100-byte value 10
    /// bytes before 2^64, everything else as an honest member sends it. The
    /// offset sums wrap, and every sample draws a byte past the wrap, whose
    /// node the leaf has. The caller sets the epochs.
    fn verify_wrapped_leaf() -> Result<(), String> {
        const OFFSET: u64 = u64::MAX - 9;
        const LEN: u32 = 100;
        let filter = [9u8; 32];
        let value = vec![0x31; LEN as usize];
        let entry = Entry {
            phase: 0,
            address: ADDRESS,
            value: value.clone(),
        };
        let header = header_nodes(&filter, &[]);
        let mut data = leaf_data(&filter, &[], &[entry]);
        data[header as usize * DATA_BYTES_PER_NODE..][33..41]
            .copy_from_slice(&OFFSET.to_be_bytes());
        let mut nodes = data_nodes(&data);
        let n =
            quil_crypto::persistent_storage::capacity((nodes.len() / NODE_BYTES) as u64).unwrap();
        nodes.resize(n as usize * NODE_BYTES, 0);
        let tree = MerkleTree::from_nodes(&nodes).unwrap();
        let proof = state_proof(&value);
        let root = subtree_root(&proof, &ADDRESS, 0).unwrap();
        let beacons: [[u8; 1]; 256] = std::array::from_fn(|b| [b as u8]);
        let claim = beacons
            .iter()
            .map(|beacon| LeafClaim {
                filter: &filter,
                prefix: &[],
                leaf_id: b"wrapped",
                member: &[3; 32],
                epoch: 1500,
                beacon,
                bits: Vec::new(),
                sources: vec![(Vec::new(), [root, [0; 32], [0; 32], [0; 32]])],
                comm_d: tree.commitment(Tree::Data),
                n,
            })
            .find(|claim| (0..BINDING_SAMPLES).all(|sample| claim.value_byte(sample, LEN) >= 10))
            .expect("a beacon whose samples all wrap");
        let open = |index: u64| Opening {
            node: nodes[index as usize * NODE_BYTES..][..NODE_BYTES]
                .try_into()
                .unwrap(),
            path: tree.path(index),
        };
        let record = || -> Vec<Opening> { (header..header + RECORD_NODES).map(open).collect() };
        let binding = LeafBinding {
            header: (0..header).map(open).collect(),
            last: record(),
            records: (0..BINDING_SAMPLES)
                .map(|sample| {
                    let byte = OFFSET.wrapping_add(claim.value_byte(sample, LEN));
                    RecordCheck {
                        records: record(),
                        proof: proof.clone(),
                        value: carried(claim.epoch, &value).unwrap(),
                        value_node: Some(open(
                            header + RECORD_NODES + byte / DATA_BYTES_PER_NODE as u64,
                        )),
                    }
                })
                .collect(),
            coverage: (0..BINDING_SAMPLES)
                .map(|sample| {
                    let found = claim.coverage_point(sample).0 == 0;
                    CoverageCheck {
                        proof: if found {
                            proof.clone()
                        } else {
                            CompactProof {
                                leaf: None,
                                siblings: Vec::new(),
                            }
                        },
                        record: found.then(|| (0, record())),
                    }
                })
                .collect(),
            ..Default::default()
        };
        verify(&claim, &binding)
    }

    /// [`verify_wrapped_leaf`] with the local value epoch and the storage
    /// padding bound epoch each reached or never.
    fn wrapped_leaf_at(local: bool, bound: bool) -> Result<(), String> {
        let epoch = |reached| Some(if reached { 1500 } else { u64::MAX });
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
        quil_types::consensus::set_local_value_epoch_for_thread(epoch(local));
        quil_types::consensus::set_storage_padding_bound_epoch_for_thread(epoch(bound));
        let verdict = verify_wrapped_leaf();
        quil_types::consensus::set_storage_padding_bound_epoch_for_thread(None);
        quil_types::consensus::set_local_value_epoch_for_thread(None);
        quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
        verdict
    }

    /// From either epoch alone, or both, a record whose value would end past
    /// 2^64 refuses its binding, and never panics.
    #[test]
    fn from_either_epoch_an_offset_that_wraps_refuses_the_binding() {
        for (local, bound) in [(true, false), (false, true), (true, true)] {
            assert_eq!(
                wrapped_leaf_at(local, bound),
                Err("storage binding: an offset past the values' end".to_string()),
                "a wrapped offset taken (local value {local}, padding bound {bound})"
            );
        }
    }

    /// Before both epochs offsets wrap, as in every earlier release build,
    /// which takes this leaf: refusing it would judge an old seal anew.
    #[test]
    fn before_both_epochs_an_offset_that_wraps_is_taken_as_before() {
        assert_eq!(
            wrapped_leaf_at(false, false),
            Ok(()),
            "an earlier epoch's seal judged anew"
        );
    }

    /// A binding whose one header opening has a path `depth` long.
    fn deep(depth: usize) -> Vec<u8> {
        let mut binding = LeafBinding::default();
        binding.header.push(Opening {
            node: [1; 32],
            path: vec![[2; 32]; depth],
        });
        binding.to_bytes()
    }

    #[test]
    fn from_the_local_value_epoch_a_binding_is_bounded() {
        quil_types::consensus::set_local_value_epoch_for_thread(Some(10));
        let parsed = |depth, epoch| LeafBinding::from_bytes(&deep(depth), epoch).is_some();
        let (before, at, within) = (parsed(31, 9), parsed(31, 10), parsed(30, 10));
        quil_types::consensus::set_local_value_epoch_for_thread(None);
        assert!(before && within);
        assert!(!at, "an opening no storage tree has parsed");
    }

    // A binding at the cap fits a GLOBAL frame, about 1.67 times over.
    const _: () = assert!(MAX_LOCAL_BINDING_LEN < 4 << 20);

    #[test]
    fn from_the_local_value_epoch_a_carried_value_does_not_parse() {
        let mut full = LeafBinding::default();
        full.records.push(RecordCheck {
            records: Vec::new(),
            proof: CompactProof {
                leaf: None,
                siblings: Vec::new(),
            },
            value: vec![7; quil_tries::VERTEX_LEAF_LEN + 1],
            value_node: None,
        });
        let bytes = full.to_bytes();
        quil_types::consensus::set_local_value_epoch_for_thread(Some(10));
        let (before, after) = (
            LeafBinding::from_bytes(&bytes, 9),
            LeafBinding::from_bytes(&bytes, 10),
        );
        quil_types::consensus::set_local_value_epoch_for_thread(None);
        assert_eq!(before, Some(full));
        assert_eq!(after, None, "a carried value parsed");
    }
}
