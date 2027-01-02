//! Bounds on what a received application shard frame carries (request
//! bundles, their requests and storage openings) and takes to decode, on
//! the requests of a message bundle submitted to a shard, on the bundles,
//! requests and header roots of a GLOBAL frame received over gossip and on
//! the bundles and requests of a GLOBAL block a committee member sends,
//! counted from the encoding before it is decoded.
//!
//! [`check_frame`] walks a frame's protobuf encoding without allocating
//! and refuses one carrying more than [`MAX_APP_FRAME_ITEMS`] bundles and
//! requests or [`MAX_APP_FRAME_OPENINGS`] storage openings, or whose
//! decode would take more than [`MAX_APP_FRAME_DECODED`] bytes;
//! [`check_bundle`] refuses a submitted bundle that no leader proposes.
//!
//! A leader proposes at most [`MAX_COLLECTED_ITEMS`] collected bundles and
//! requests, keeping room for its coin deliveries, and defers the rest
//! ([`FrameItemBudget`]); members refuse a proposal past either bound, as
//! followers and archives refuse the frame.
//!
//! A leader also proposes at most [`MAX_PROOF_UNITS`] of operations with a
//! proof ([`ProofUnitBudget`]), and from the proof cap frame members refuse
//! a proposal past it. That bounds proposals only: a frame that finalized
//! executes whatever it carries.
//!
//! The coin deliveries of a proposal are bounded the same way, to
//! [`MAX_DELIVERIES_PER_FRAME`]: a leader keeps to it
//! ([`DeliveryBudget`]), and from the delivery cap frame members refuse a
//! proposal past it, however its deliveries are bundled.
//!
//! None of these bounds a proposal's bytes, and the gossip refuses a message
//! past 16 MiB. A leader keeps its frame's encoding, with the certificate of
//! its whole committee, within that ([`ProposalByteBudget`]) and defers the
//! rest; members judge no proposal by it.

use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use quil_cw_consensus::handoff::MAX_MEMBERS;
use quil_execution::token_intrinsic::constants::MAX_DELIVERIES_PER_FRAME;
use quil_p2p::protocol::MAX_MESSAGE_SIZE;
use quil_types::consensus::STORAGE_QUERIES_PER_LEAF;
use quil_types::decode_cost::{CostRefusal, DecodeCost};
use quil_types::proto::global::{AppShardFrame, MessageBundle};
use tracing::warn;

mod fetched_global;
pub use fetched_global::{
    admit_fetched_global_frame, check_fetched_global_frame, decoded_global_frame,
    FetchedGlobalRefusal, MAX_FETCHED_GLOBAL_BYTES, MAX_GLOBAL_CERTIFICATE_BYTES,
    MAX_GLOBAL_SIGNER_BYTES,
};

/// Request bundles and requests one application shard frame may carry,
/// counted together. A frame's size does not bound them: a request of a
/// type no converter reads is carried as an empty request, two bytes of a
/// frame's encoding (`consensus_wire`). A leader defers what does not fit
/// ([`FrameItemBudget`]). The engine's other bounds on them:
/// the mirror checks frames of at most 1,024 bundles
/// (`MIRROR_MAX_REQUESTS`, quil-node), a GLOBAL frame followed over gossip
/// carries at most 65,536 bundles and 65,536 requests
/// ([`MAX_GOSSIP_GLOBAL_BUNDLES`], [`MAX_GOSSIP_GLOBAL_REQUESTS`]), and a shard's
/// collector holds at most 65,536 messages a rank (`message_collector`).
/// This is 16 times the mirror's and a quarter of GLOBAL's.
pub const MAX_APP_FRAME_ITEMS: usize = 16_384;

/// Collected bundles and requests a leader proposes in one frame: 16,256,
/// the frame's [`MAX_APP_FRAME_ITEMS`] less the room its coin deliveries
/// take, each a bundle of one request (`MAX_DELIVERIES_PER_FRAME`,
/// quil-execution `token_intrinsic::constants`). A submitted bundle past
/// it is refused ([`check_bundle`]): no leader proposes it.
pub const MAX_COLLECTED_ITEMS: usize = MAX_APP_FRAME_ITEMS - 2 * MAX_DELIVERIES_PER_FRAME;

/// Storage openings one application shard frame may carry: 8,192, the
/// [`STORAGE_QUERIES_PER_LEAF`] (2) a member opens a leaf with for each of
/// a committee session's [`MAX_MEMBERS`] (4,096). A leader attaches its
/// own openings (`app_engine`'s proposal), one for each leaf it registered
/// on the shard and each query, and a storage seat's epoch lists at most
/// 4,096 leaves (`MAX_LEAVES`, quil-execution `storage_seat`), so that
/// count too is at most 8,192.
pub const MAX_APP_FRAME_OPENINGS: usize = MAX_MEMBERS * STORAGE_QUERIES_PER_LEAF as usize;

/// The heap one application shard frame's decode may take: 64 MiB, four
/// times the 16 MiB a message carries over the transport. Every repeated
/// field counts, nested ones included: an element of one takes a slot of
/// its struct's size however few bytes encode it (two for an empty one),
/// and a `Vec` holds at least four slots. A frame at
/// [`MAX_APP_FRAME_ITEMS`] and [`MAX_APP_FRAME_OPENINGS`] of the requests
/// and openings nodes write, filling the transport's 16 MiB, is within it.
pub const MAX_APP_FRAME_DECODED: u64 = 64 << 20;

/// What one application shard proposal may carry of operations with a
/// proof, counted by `proof_units` (quil-execution `cost`): 64
/// operations, or 8 batch shields. Every member verifies each proof, so
/// this bounds the work a proposal asks of the committee. Counted from
/// type and version tags, the same on every member, never from a node's own
/// measured cost. Coin deliveries and claims carry no proof and count
/// nothing, so what a leader adds past its collected bundles keeps within it.
pub const MAX_PROOF_UNITS: usize = 64;

/// Why a voter refuses a proposal past [`MAX_PROOF_UNITS`].
pub(crate) const PAST_PROOF_CAP: &str = "more proofs than a proposal may carry";

/// The GLOBAL frame from which a voter refuses a proposal past
/// [`MAX_PROOF_UNITS`], judged by the proposal's own GLOBAL anchor and, when
/// it votes, by its latest GLOBAL frame too
/// ([`crate::frame_validator::BlsAppFrameValidator::content_rule_escaped_now`]).
/// A leader of an earlier build proposes past it, so on mainnet it waits for
/// the shard committees to run a release whose leaders keep to it;
/// [`PROOF_CAP_FRAME_SETTING`] elsewhere, zero (always) by default.
pub const MAINNET_PROOF_CAP_FRAME: Option<u64> = None;

// A proposal naming no GLOBAL anchor is not held to the cap, so the frame
// must follow the epoch from which voters refuse such a proposal.
const _: () = assert!(match MAINNET_PROOF_CAP_FRAME {
    Some(frame) => match quil_types::consensus::MAINNET_REQUIRED_ANCHOR_EPOCH {
        Some(epoch) => frame / quil_types::consensus::EPOCH_LENGTH_FRAMES >= epoch,
        None => false,
    },
    None => true,
});

/// The setting naming the proof cap frame on a test network.
pub const PROOF_CAP_FRAME_SETTING: &str = "QUIL_PROOF_CAP_FRAME";

static PROOF_CAP_FRAME: OnceLock<u64> = OnceLock::new();

fn proof_cap_frame_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_PROOF_CAP_FRAME.unwrap_or(u64::MAX);
    }
    setting.and_then(|value| value.parse().ok()).unwrap_or(0)
}

fn proof_cap_setting() -> Option<String> {
    std::env::var(PROOF_CAP_FRAME_SETTING).ok()
}

/// Fix this process's proof cap frame from its network, and return it
/// (`u64::MAX`: never). Called at startup before any frame is processed;
/// the first call decides.
pub fn init_proof_cap_frame(network: u8) -> u64 {
    *PROOF_CAP_FRAME.get_or_init(|| proof_cap_frame_for(network, proof_cap_setting().as_deref()))
}

fn proof_cap_frame() -> u64 {
    // Not initialized: a test, judged as a test network is.
    *PROOF_CAP_FRAME.get_or_init(|| proof_cap_frame_for(1, proof_cap_setting().as_deref()))
}

/// Whether members refuse a proposal anchored at GLOBAL frame `anchor` past
/// [`MAX_PROOF_UNITS`]; never one that names no anchor (zero).
pub fn proof_cap_binds_at(anchor: u64) -> bool {
    anchor != 0 && anchor >= proof_cap_frame()
}

/// What the operations of `bundle`, a canonical message bundle, count toward
/// [`MAX_PROOF_UNITS`]. One that does not decode counts nothing: voters and
/// admission refuse it by that.
pub fn bundle_proof_units(bundle: &[u8]) -> usize {
    quil_execution::message_envelope::CanonicalMessageBundle::from_canonical_bytes(bundle)
        .map(|bundle| {
            bundle
                .requests
                .iter()
                .flatten()
                .map(|request| {
                    quil_execution::token_intrinsic::cost::proof_units(
                        request.inner_type_prefix,
                        &request.inner_bytes,
                    )
                })
                .sum()
        })
        .unwrap_or(0)
}

/// The proof units of `bundles`, canonical message bundles, together when they
/// are past [`MAX_PROOF_UNITS`]: the proof cap's judgement of a proposal's
/// body, and of one bundle by itself.
pub fn proof_units_past_cap<B: AsRef<[u8]>>(bundles: &[B]) -> Option<usize> {
    let units = bundles
        .iter()
        .map(|bundle| bundle_proof_units(bundle.as_ref()))
        .sum();
    (units > MAX_PROOF_UNITS).then_some(units)
}

/// The proof units of `bundle`, a canonical message bundle, when it is past
/// [`MAX_PROOF_UNITS`] by itself and this network has a proof cap frame,
/// reached or not. Leaders and admission leave such a bundle out from then
/// on: voters at that frame refuse a proposal carrying it whatever its
/// anchor.
pub fn unproposable_proof_units(bundle: &[u8]) -> Option<usize> {
    if proof_cap_frame() == u64::MAX {
        return None;
    }
    proof_units_past_cap(&[bundle])
}

/// Why a voter refuses a proposal past [`MAX_DELIVERIES_PER_FRAME`].
pub(crate) const PAST_DELIVERY_CAP: &str = "more coin deliveries than a proposal may carry";

/// The GLOBAL frame from which a voter refuses a proposal past
/// [`MAX_DELIVERIES_PER_FRAME`], judged as [`MAINNET_PROOF_CAP_FRAME`] is.
/// A leader of an earlier build may propose past it, so on mainnet it waits
/// for the shard committees to run a release whose leaders keep to it;
/// [`DELIVERY_CAP_FRAME_SETTING`] elsewhere, zero (always) by default.
pub const MAINNET_DELIVERY_CAP_FRAME: Option<u64> = None;

// As for the proof cap: a proposal naming no GLOBAL anchor is not held to it.
const _: () = assert!(match MAINNET_DELIVERY_CAP_FRAME {
    Some(frame) => match quil_types::consensus::MAINNET_REQUIRED_ANCHOR_EPOCH {
        Some(epoch) => frame / quil_types::consensus::EPOCH_LENGTH_FRAMES >= epoch,
        None => false,
    },
    None => true,
});

/// The setting naming the delivery cap frame on a test network.
pub const DELIVERY_CAP_FRAME_SETTING: &str = "QUIL_DELIVERY_CAP_FRAME";

static DELIVERY_CAP_FRAME: OnceLock<u64> = OnceLock::new();

fn delivery_cap_frame_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_DELIVERY_CAP_FRAME.unwrap_or(u64::MAX);
    }
    setting.and_then(|value| value.parse().ok()).unwrap_or(0)
}

fn delivery_cap_setting() -> Option<String> {
    std::env::var(DELIVERY_CAP_FRAME_SETTING).ok()
}

/// Fix this process's delivery cap frame from its network, and return it
/// (`u64::MAX`: never). Called at startup before any frame is processed;
/// the first call decides.
pub fn init_delivery_cap_frame(network: u8) -> u64 {
    *DELIVERY_CAP_FRAME
        .get_or_init(|| delivery_cap_frame_for(network, delivery_cap_setting().as_deref()))
}

fn delivery_cap_frame() -> u64 {
    // Not initialized: a test, judged as a test network is.
    *DELIVERY_CAP_FRAME.get_or_init(|| delivery_cap_frame_for(1, delivery_cap_setting().as_deref()))
}

/// Whether members refuse a proposal anchored at GLOBAL frame `anchor` past
/// [`MAX_DELIVERIES_PER_FRAME`]; never one that names no anchor (zero).
pub fn delivery_cap_binds_at(anchor: u64) -> bool {
    anchor != 0 && anchor >= delivery_cap_frame()
}

/// The coin deliveries of `bundle`, a canonical message bundle, which voters,
/// leaders and admission all count toward [`MAX_DELIVERIES_PER_FRAME`]. One
/// that does not decode counts nothing: voters and admission refuse it by
/// that.
pub fn bundle_deliveries(bundle: &[u8]) -> usize {
    use quil_execution::token_intrinsic::constants::TYPE_COIN_DELIVERY;
    quil_execution::message_envelope::CanonicalMessageBundle::from_canonical_bytes(bundle)
        .map(|bundle| {
            bundle
                .requests
                .iter()
                .flatten()
                .filter(|request| request.inner_type_prefix == TYPE_COIN_DELIVERY)
                .count()
        })
        .unwrap_or(0)
}

/// The coin deliveries of `bundles`, canonical message bundles, together when
/// they are past [`MAX_DELIVERIES_PER_FRAME`]: the delivery cap's judgement of
/// a proposal's body, and of one bundle by itself.
pub fn deliveries_past_cap<B: AsRef<[u8]>>(bundles: &[B]) -> Option<usize> {
    let deliveries = bundles
        .iter()
        .map(|bundle| bundle_deliveries(bundle.as_ref()))
        .sum();
    (deliveries > MAX_DELIVERIES_PER_FRAME).then_some(deliveries)
}

/// The coin deliveries of `bundle`, a canonical message bundle, when it is
/// past [`MAX_DELIVERIES_PER_FRAME`] by itself and this network has a delivery
/// cap frame, reached or not, as [`unproposable_proof_units`] judges proofs.
/// Submission refuses such a bundle from then on. A leader never takes one,
/// with or without that frame ([`DeliveryBudget`]), and a shard collects no
/// arriving bundle that carries a delivery.
pub fn unproposable_deliveries(bundle: &[u8]) -> Option<usize> {
    if delivery_cap_frame() == u64::MAX {
        return None;
    }
    deliveries_past_cap(&[bundle])
}

/// What decoding an application shard frame takes ([`check_frame`]).
static APP_FRAME_COST: LazyLock<DecodeCost> = LazyLock::new(|| {
    DecodeCost::of("quilibrium.node.global.pb.AppShardFrame")
        .expect("the embedded descriptors hold the application shard frame")
});

/// The heap decoding `frame` took, when that is at most `limit`. Its encoding
/// can be a twelfth of it: an empty element of a repeated field is two bytes
/// encoded and a `Vec` decoded. Encodes the frame to count it, but not one
/// whose encoding alone is past `limit`.
pub(crate) fn decoded_within(frame: &AppShardFrame, limit: u64) -> Option<u64> {
    use prost::Message as _;
    if frame.encoded_len() as u64 > limit {
        return None;
    }
    APP_FRAME_COST.bytes(&frame.encode_to_vec(), limit).ok()
}

/// What a frame or bundle carries, counted from its encoding.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FrameItems {
    pub bundles: usize,
    pub requests: usize,
    /// Storage openings: a frame's only.
    pub openings: usize,
}

impl FrameItems {
    /// Bundles and requests: what [`MAX_APP_FRAME_ITEMS`] bounds.
    pub fn total(&self) -> usize {
        self.bundles.saturating_add(self.requests)
    }

    /// These and `other` together.
    pub fn plus(self, other: Self) -> Self {
        Self {
            bundles: self.bundles.saturating_add(other.bundles),
            requests: self.requests.saturating_add(other.requests),
            openings: self.openings.saturating_add(other.openings),
        }
    }
}

/// Why a frame or bundle is refused before it is decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameRefusal {
    /// Not well-formed, as far as the walk reads it.
    Malformed,
    /// More bundles and requests than [`MAX_APP_FRAME_ITEMS`], or more
    /// storage openings than [`MAX_APP_FRAME_OPENINGS`].
    TooMany(FrameItems),
    /// A decode taking more than [`MAX_APP_FRAME_DECODED`]: at least
    /// `decoded` bytes.
    TooLarge { items: FrameItems, decoded: u64 },
    /// A submitted bundle within a frame's bound but past what a leader
    /// proposes ([`MAX_COLLECTED_ITEMS`]), well-formed as far as
    /// [`check_bundle`] reads it.
    Unproposable { requests: usize },
    /// A gossiped GLOBAL frame whose header declares more bucket
    /// commitments than [`MAX_GOSSIP_GLOBAL_COMMITMENTS`], its auxiliary
    /// roots then uncounted (zero), or more of those than
    /// [`MAX_GOSSIP_GLOBAL_AUX_ROOTS`].
    HeaderRoots {
        commitments: usize,
        aux_roots: usize,
    },
}

impl FrameRefusal {
    /// What the walk counted before it refused.
    fn counted(&self) -> FrameItems {
        match self {
            Self::Malformed | Self::HeaderRoots { .. } => FrameItems::default(),
            Self::TooMany(items) | Self::TooLarge { items, .. } => *items,
            Self::Unproposable { requests } => FrameItems {
                bundles: 1,
                requests: *requests,
                openings: 0,
            },
        }
    }
}

impl std::fmt::Display for FrameRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed => write!(f, "malformed encoding"),
            Self::TooMany(items) => write!(
                f,
                "{} bundles and requests and {} storage openings, past the \
                 {MAX_APP_FRAME_ITEMS} and {MAX_APP_FRAME_OPENINGS} a frame carries",
                items.total(),
                items.openings
            ),
            Self::TooLarge { decoded, .. } => write!(
                f,
                "a decode of at least {decoded} bytes, past the \
                 {MAX_APP_FRAME_DECODED} a frame may take"
            ),
            Self::Unproposable { requests } => write!(
                f,
                "a bundle of {requests} requests, past the {} a leader proposes",
                MAX_COLLECTED_ITEMS - 1
            ),
            Self::HeaderRoots {
                commitments,
                aux_roots,
            } => write!(
                f,
                "a header of {commitments} commitments and {aux_roots} auxiliary roots, past \
                 the {MAX_GOSSIP_GLOBAL_COMMITMENTS} and {MAX_GOSSIP_GLOBAL_AUX_ROOTS} a \
                 gossiped GLOBAL frame carries"
            ),
        }
    }
}

/// Counts the bundles, requests and storage openings the application
/// shard frame `data` carries and the heap its decode takes, without
/// allocating, and refuses it past [`MAX_APP_FRAME_ITEMS`],
/// [`MAX_APP_FRAME_OPENINGS`] or [`MAX_APP_FRAME_DECODED`], or malformed.
/// Every occurrence of a field is counted, as the decoder merges them.
pub fn check_frame(data: &[u8]) -> Result<FrameItems, FrameRefusal> {
    let mut items = FrameItems::default();
    let mut frame = WireReader::new(data);
    while !frame.is_empty() {
        match frame.varint32()? {
            // `requests` (2): a bundle, whose `requests` (1) are counted.
            18 => {
                items.bundles += 1;
                let mut bundle = WireReader::new(frame.len_delimited()?);
                while !bundle.is_empty() {
                    match bundle.varint32()? {
                        10 => {
                            items.requests += 1;
                            bundle.len_delimited()?;
                        }
                        tag => bundle.skip(tag)?,
                    }
                }
            }
            // `storage_attestation` (3): its `openings` (1) are counted.
            26 => {
                let mut attestation = WireReader::new(frame.len_delimited()?);
                while !attestation.is_empty() {
                    match attestation.varint32()? {
                        10 => {
                            items.openings += 1;
                            attestation.len_delimited()?;
                        }
                        tag => attestation.skip(tag)?,
                    }
                }
            }
            tag => frame.skip(tag)?,
        }
    }
    if items.total() > MAX_APP_FRAME_ITEMS || items.openings > MAX_APP_FRAME_OPENINGS {
        return Err(FrameRefusal::TooMany(items));
    }
    match APP_FRAME_COST.bytes(data, MAX_APP_FRAME_DECODED) {
        Ok(_) => Ok(items),
        Err(CostRefusal::Malformed) => Err(FrameRefusal::Malformed),
        Err(CostRefusal::Over(decoded)) => Err(FrameRefusal::TooLarge { items, decoded }),
    }
}

/// Whether the application shard frame `data` from `source` is within the
/// bound ([`check_frame`]); a refusal is logged with `peer`, the connected
/// peer it came from where the caller knows it.
pub fn admit_frame(source: &'static str, peer: Option<&[u8]>, data: &[u8]) -> bool {
    match check_frame(data) {
        Ok(_) => true,
        Err(refusal) => {
            note_refused(&FRAMES_REFUSED, source, peer, data.len(), &refusal);
            false
        }
    }
}

/// Decodes the application shard frame `data` from `source` once
/// [`admit_frame`] admits it.
pub fn decode_frame(source: &'static str, data: &[u8]) -> Option<AppShardFrame> {
    if !admit_frame(source, None, data) {
        return None;
    }
    <AppShardFrame as prost::Message>::decode(data).ok()
}

/// Counts the requests of the canonical message bundle `data`, without
/// allocating, and refuses one that ends before its requests do, one that
/// could not fit a frame (with its own item, over [`MAX_APP_FRAME_ITEMS`],
/// refused unread) and one no leader proposes (over
/// [`MAX_COLLECTED_ITEMS`], [`FrameRefusal::Unproposable`]: releases before
/// that bound take it). The type and timestamp are left to its decoder. A zero-length
/// request counts as any other: it is how a request of a type no
/// converter reads is re-encoded (`consensus_wire`), and nodes decode
/// that form again.
pub fn check_bundle(data: &[u8]) -> Result<usize, FrameRefusal> {
    let mut at = 4;
    let declared = read_u32(data, &mut at).ok_or(FrameRefusal::Malformed)? as usize;
    if declared.saturating_add(1) > MAX_APP_FRAME_ITEMS {
        return Err(FrameRefusal::TooMany(FrameItems {
            bundles: 1,
            requests: declared,
            openings: 0,
        }));
    }
    for _ in 0..declared {
        let len = read_u32(data, &mut at).ok_or(FrameRefusal::Malformed)? as usize;
        at = at
            .checked_add(len)
            .filter(|&next| next <= data.len())
            .ok_or(FrameRefusal::Malformed)?;
    }
    if declared.saturating_add(1) > MAX_COLLECTED_ITEMS {
        return Err(FrameRefusal::Unproposable { requests: declared });
    }
    Ok(declared)
}

/// [`check_bundle`] for a bundle submitted to a shard; a refusal is
/// logged.
pub fn admit_bundle(data: &[u8]) -> Result<usize, FrameRefusal> {
    check_bundle(data).inspect_err(|refusal| {
        note_refused(
            &BUNDLES_REFUSED,
            "shard submission",
            None,
            data.len(),
            refusal,
        );
    })
}

/// Request bundles a GLOBAL frame followed over gossip may carry. A frame
/// that carries more is not followed over gossip; the archive poller
/// fetches it from a trusted source, which has no such bound.
pub const MAX_GOSSIP_GLOBAL_BUNDLES: usize = 65_536;

/// Requests, over all its bundles, a GLOBAL frame followed over gossip may
/// carry. A frame's size does not bound them: a zero-length request is
/// four bytes of the frame's encoding and decodes into a whole
/// `MessageRequest` (`consensus_wire`).
pub const MAX_GOSSIP_GLOBAL_REQUESTS: usize = 65_536;

/// Bucket commitments the header of a GLOBAL frame followed over gossip may
/// carry, 16 times the 256 every release writes: one for each first address
/// byte (`HypergraphCrdt::global_commitments`, and the genesis header). The
/// frame's size does not bound them: an empty one is four bytes of the
/// encoding and a 24-byte `Vec` decoded, and the header is decoded before
/// its certificate can be checked.
pub const MAX_GOSSIP_GLOBAL_COMMITMENTS: usize = 4_096;

/// Auxiliary prover-tree roots that header may carry. A release writes 3,
/// one for each phase past the first
/// (`GlobalLeaderProvider::compute_prover_aux_roots`), and members refuse a
/// block with another count; releases before the field wrote none.
pub const MAX_GOSSIP_GLOBAL_AUX_ROOTS: usize = 64;

/// Counts the header roots, bundles and requests of the canonical GLOBAL
/// frame `data`, without allocating, and refuses one past
/// [`MAX_GOSSIP_GLOBAL_COMMITMENTS`], [`MAX_GOSSIP_GLOBAL_AUX_ROOTS`],
/// [`MAX_GOSSIP_GLOBAL_BUNDLES`] or [`MAX_GOSSIP_GLOBAL_REQUESTS`], or one
/// whose header, its roots or bundles end past their data. Each bundle's
/// declared request count is what its decoder builds at most; the requests
/// themselves, the types, the header's other fields and the timestamps are
/// left to the decoder (`consensus_wire::decode_global_frame`).
pub fn check_global_frame(data: &[u8]) -> Result<FrameItems, FrameRefusal> {
    check_global_header(data)?;
    count_global_frame(data, |items| {
        items.bundles > MAX_GOSSIP_GLOBAL_BUNDLES || items.requests > MAX_GOSSIP_GLOBAL_REQUESTS
    })
}

/// Bundles and requests, counted together, a GLOBAL frame may carry: the
/// selected-parent executor refuses a frame past them
/// (`frame_materializer`'s `max_frame_items`), so no such frame finalizes.
/// A frame's size does not bound them, as [`MAX_GOSSIP_GLOBAL_REQUESTS`]
/// notes.
pub const MAX_GLOBAL_FRAME_ITEMS: usize = 100_000;

/// [`check_global_frame`] for a GLOBAL block a committee member sends: it
/// refuses one carrying more than [`MAX_GLOBAL_FRAME_ITEMS`] bundles and
/// requests together, which no committee can finalize.
pub fn check_global_block(data: &[u8]) -> Result<FrameItems, FrameRefusal> {
    count_global_frame(data, |items| items.total() > MAX_GLOBAL_FRAME_ITEMS)
}

/// A GLOBAL block's running count of bundles and requests, which keeps it
/// within what reaches every node: what its members admit
/// ([`check_global_block`]), what its followers take over gossip
/// ([`check_global_frame`]), and the 65,536 bundles every node stores
/// (quil-store). A leader proposes only such a block; its message and byte
/// limits bound neither: an empty request is four bytes of a bundle.
#[derive(Debug, Default, Clone)]
pub struct GlobalBlockBudget {
    items: FrameItems,
}

impl GlobalBlockBudget {
    /// Takes room for a bundle of `requests`, if the block has it.
    pub fn take(&mut self, requests: usize) -> bool {
        self.take_leaving(requests, FrameItems::default())
    }

    /// [`Self::take`], if the block then still has room for `reserve`.
    pub fn take_leaving(&mut self, requests: usize, reserve: FrameItems) -> bool {
        let next = FrameItems {
            bundles: self.items.bundles.saturating_add(1),
            requests: self.items.requests.saturating_add(requests),
            openings: 0,
        };
        let held = next.plus(reserve);
        let fits = held.total() <= MAX_GLOBAL_FRAME_ITEMS
            && held.bundles <= MAX_GOSSIP_GLOBAL_BUNDLES
            && held.requests <= MAX_GOSSIP_GLOBAL_REQUESTS;
        if fits {
            self.items = next;
        }
        fits
    }

    /// Whether a block carries a bundle of `requests` at all, alone.
    pub fn carries(requests: usize) -> bool {
        Self::default().take(requests)
    }

    /// The room a block keeps for one kind of duty message (shard proofs,
    /// storage epoch proofs) needing `need`: up to a quarter of its bundles
    /// and of its requests, so the other messages keep half of each.
    pub fn reserve(need: FrameItems) -> FrameItems {
        FrameItems {
            bundles: need.bundles.min(MAX_GOSSIP_GLOBAL_BUNDLES / 4),
            requests: need.requests.min(MAX_GOSSIP_GLOBAL_REQUESTS / 4),
            openings: 0,
        }
    }
}

/// The requests the canonical GLOBAL message `data` adds to a block: a
/// message bundle's declared count, each empty one too (the frame carries
/// it as a default request); none for anything else, which no block
/// carries as a bundle.
pub fn global_message_requests(data: &[u8]) -> usize {
    let mut at = 0;
    match read_u32(data, &mut at) {
        Some(quil_execution::message_envelope::TYPE_MESSAGE_BUNDLE) => {
            read_u32(data, &mut at).map_or(0, |requests| requests as usize)
        }
        _ => 0,
    }
}

/// Whether the GLOBAL collector refuses the canonical message `data` for
/// good: a message bundle carrying an empty request, which GLOBAL executes
/// as nothing (no sender builds one: it is how a request of a type no
/// converter reads is re-encoded, `consensus_wire`), or one carrying more
/// requests than any block carries ([`GlobalBlockBudget::carries`]).
pub fn unproposable_global_message(data: &[u8]) -> bool {
    let mut at = 0;
    if read_u32(data, &mut at) != Some(quil_execution::message_envelope::TYPE_MESSAGE_BUNDLE) {
        return false;
    }
    let Some(declared) = read_u32(data, &mut at) else {
        return false;
    };
    if !GlobalBlockBudget::carries(declared as usize) {
        return true;
    }
    for _ in 0..declared {
        let Some(len) = read_u32(data, &mut at) else {
            return false;
        };
        if len == 0 {
            return true;
        }
        let Ok(next) = skip(data, at, len as usize) else {
            return false;
        };
        at = next;
    }
    false
}

/// [`check_global_block`] for a block received from the committee member
/// `member` names; a block past the bound is logged. A malformed one is
/// refused unlogged, as its decoder would refuse it.
pub fn admit_global_block(
    source: &'static str,
    data: &[u8],
    member: impl FnOnce() -> String,
) -> Result<FrameItems, FrameRefusal> {
    let checked = check_global_block(data);
    if let Err(FrameRefusal::TooMany(counted)) = checked {
        #[cfg(test)]
        REFUSED_HERE.with(|count| count.set(count.get() + 1));
        if let Some(refused) = GLOBAL_BLOCKS_REFUSED.due(Instant::now()) {
            warn!(
                source,
                member = member(),
                bytes = data.len(),
                bundles = counted.bundles,
                requests = counted.requests,
                limit = MAX_GLOBAL_FRAME_ITEMS,
                refused_since_last_line = refused,
                check = "the member's build; no block a committee can finalize is refused",
                "GLOBAL block past the frame's bundles and requests refused before decoding"
            );
        }
    }
    checked
}

/// Refuses the canonical GLOBAL frame `data` when its header declares more
/// roots than a gossiped frame may, or ends before they do. It walks at
/// most [`MAX_GOSSIP_GLOBAL_COMMITMENTS`] entries.
fn check_global_header(data: &[u8]) -> Result<(), FrameRefusal> {
    let mut at = 4;
    let len = read_u32(data, &mut at).ok_or(FrameRefusal::Malformed)? as usize;
    let header = &data[at..skip(data, at, len)?];
    // Type, frame number, rank, timestamp and difficulty.
    let mut at = 4 + 8 + 8 + 8 + 4;
    let count = |at: &mut usize| {
        read_u32(header, at)
            .map(|count| count as usize)
            .ok_or(FrameRefusal::Malformed)
    };
    let skip_fields = |at: &mut usize, fields: usize| -> Result<(), FrameRefusal> {
        for _ in 0..fields {
            let len = count(at)?;
            *at = skip(header, *at, len)?;
        }
        Ok(())
    };
    // The output and the parent selector.
    skip_fields(&mut at, 2)?;
    let commitments = count(&mut at)?;
    if commitments > MAX_GOSSIP_GLOBAL_COMMITMENTS {
        return Err(FrameRefusal::HeaderRoots {
            commitments,
            aux_roots: 0,
        });
    }
    // The commitments, the prover tree commitment and the requests root.
    skip_fields(&mut at, commitments + 2)?;
    let aux_roots = count(&mut at)?;
    if aux_roots > MAX_GOSSIP_GLOBAL_AUX_ROOTS {
        return Err(FrameRefusal::HeaderRoots {
            commitments,
            aux_roots,
        });
    }
    Ok(())
}

/// Walks the canonical GLOBAL frame `data` as [`check_global_frame`]
/// describes, counting its bundles and then each bundle's requests, and
/// refuses it as soon as `past` holds for the count so far.
fn count_global_frame(
    data: &[u8],
    past: impl Fn(&FrameItems) -> bool,
) -> Result<FrameItems, FrameRefusal> {
    let mut at = 4;
    let header = read_u32(data, &mut at).ok_or(FrameRefusal::Malformed)? as usize;
    at = skip(data, at, header)?;
    let mut items = FrameItems {
        bundles: read_u32(data, &mut at).ok_or(FrameRefusal::Malformed)? as usize,
        ..FrameItems::default()
    };
    if past(&items) {
        return Err(FrameRefusal::TooMany(items));
    }
    for _ in 0..items.bundles {
        let len = read_u32(data, &mut at).ok_or(FrameRefusal::Malformed)? as usize;
        let end = skip(data, at, len)?;
        let bundle = &data[at..end];
        at = end;
        let mut within = 4;
        let requests = read_u32(bundle, &mut within).ok_or(FrameRefusal::Malformed)? as usize;
        items.requests = items.requests.saturating_add(requests);
        if past(&items) {
            return Err(FrameRefusal::TooMany(items));
        }
    }
    Ok(items)
}

/// [`check_global_frame`] for a GLOBAL frame received over gossip from
/// `source`; a frame past the bound is logged. A malformed one is left to
/// its decoder's refusal.
pub fn admit_global_frame(source: &'static str, data: &[u8]) -> Result<FrameItems, FrameRefusal> {
    let checked = check_global_frame(data);
    if let Err(refusal @ (FrameRefusal::TooMany(_) | FrameRefusal::HeaderRoots { .. })) = checked {
        let counted = refusal.counted();
        let (commitments, aux_roots) = match refusal {
            FrameRefusal::HeaderRoots {
                commitments,
                aux_roots,
            } => (commitments, aux_roots),
            _ => (0, 0),
        };
        #[cfg(test)]
        REFUSED_HERE.with(|count| count.set(count.get() + 1));
        if let Some(refused) = GLOBAL_FRAMES_REFUSED.due(Instant::now()) {
            warn!(
                source,
                bytes = data.len(),
                bundles = counted.bundles,
                requests = counted.requests,
                commitments,
                aux_roots,
                bundles_limit = MAX_GOSSIP_GLOBAL_BUNDLES,
                requests_limit = MAX_GOSSIP_GLOBAL_REQUESTS,
                commitments_limit = MAX_GOSSIP_GLOBAL_COMMITMENTS,
                aux_roots_limit = MAX_GOSSIP_GLOBAL_AUX_ROOTS,
                refused_since_last_line = refused,
                check = "none for a genuine frame: the archive poller fetches it; \
                         else the frame's publisher",
                "GLOBAL frame past the gossip bound refused before decoding"
            );
        }
    }
    checked
}

/// The offset `len` bytes past `at` in `data`, if they are there.
fn skip(data: &[u8], at: usize, len: usize) -> Result<usize, FrameRefusal> {
    at.checked_add(len)
        .filter(|&next| next <= data.len())
        .ok_or(FrameRefusal::Malformed)
}

/// A proposal's running count of bundles and requests, which keeps it
/// within its limit, at most [`MAX_APP_FRAME_ITEMS`].
#[derive(Debug)]
pub struct FrameItemBudget {
    items: usize,
    limit: usize,
}

impl Default for FrameItemBudget {
    fn default() -> Self {
        Self::within(MAX_APP_FRAME_ITEMS)
    }
}

impl FrameItemBudget {
    /// A budget of `limit` bundles and requests, at most
    /// [`MAX_APP_FRAME_ITEMS`].
    pub fn within(limit: usize) -> Self {
        Self {
            items: 0,
            limit: limit.min(MAX_APP_FRAME_ITEMS),
        }
    }

    /// Takes room for a bundle of `requests`, if the frame has it.
    pub fn take(&mut self, requests: usize) -> bool {
        let next = self.items.saturating_add(1).saturating_add(requests);
        if next > self.limit {
            #[cfg(test)]
            DEFERRED_HERE.with(|count| count.set(count.get() + 1));
            return false;
        }
        self.items = next;
        true
    }

    /// Which of bundles of `requests` requests each, in order, the frame
    /// takes: each while it has room for it.
    pub fn fit(&mut self, requests: impl IntoIterator<Item = usize>) -> Vec<bool> {
        requests
            .into_iter()
            .map(|requests| self.take(requests))
            .collect()
    }
}

/// A proposal's running count of proof units, which keeps it within
/// [`MAX_PROOF_UNITS`]. A bundle past that by itself is taken when no unit
/// is, and then no other unit: without a proof cap frame members take such a
/// proposal, and the bundle would else age out unproposed.
#[derive(Debug, Default)]
pub struct ProofUnitBudget {
    units: usize,
}

impl ProofUnitBudget {
    /// Takes room for a bundle of `units`, if the proposal has it.
    pub fn take(&mut self, units: usize) -> bool {
        let next = self.units.saturating_add(units);
        if units > 0 && self.units > 0 && next > MAX_PROOF_UNITS {
            return false;
        }
        self.units = next;
        true
    }

    /// Which of bundles of `units` each, in order, the proposal takes: each
    /// while it has room for it.
    pub fn fit(&mut self, units: impl IntoIterator<Item = usize>) -> Vec<bool> {
        units.into_iter().map(|units| self.take(units)).collect()
    }
}

/// A proposal's running count of coin deliveries, which keeps it within
/// [`MAX_DELIVERIES_PER_FRAME`]. A bundle past that by itself is never taken,
/// unlike one past the proof cap ([`ProofUnitBudget`]): only a proposer
/// builds deliveries, so no user's operation waits in such a bundle.
#[derive(Debug, Default)]
pub struct DeliveryBudget {
    deliveries: usize,
}

impl DeliveryBudget {
    /// Takes room for a bundle of `deliveries`, if the proposal has it.
    pub fn take(&mut self, deliveries: usize) -> bool {
        let next = self.deliveries.saturating_add(deliveries);
        if deliveries > 0 && next > MAX_DELIVERIES_PER_FRAME {
            return false;
        }
        self.deliveries = next;
        true
    }

    /// Which of bundles of `deliveries` each, in order, the proposal takes:
    /// each while it has room for it.
    pub fn fit(&mut self, deliveries: impl IntoIterator<Item = usize>) -> Vec<bool> {
        deliveries
            .into_iter()
            .map(|deliveries| self.take(deliveries))
            .collect()
    }

    /// The coin deliveries the proposal still has room for.
    pub fn room(&self) -> usize {
        MAX_DELIVERIES_PER_FRAME.saturating_sub(self.deliveries)
    }
}

/// Bytes of an encoded frame a leader proposes at most, whatever its
/// committee: the gossip's [`MAX_MESSAGE_SIZE`], which bounds a message and
/// the frame of the protocol that carries it, less 64 KiB. That holds the
/// certificate of up to 85 members beside [`FIXED_PARTS`]; a larger
/// committee's takes more ([`proposal_bytes`]).
pub const MAX_PROPOSAL_BYTES: usize = MAX_MESSAGE_SIZE - (64 << 10);
/// Bytes left for what a full frame holds beside its bundles, its relays and
/// its certificate: the protocol's framing, the header's fields of a fixed
/// size and the storage attestation, one root since the hash storage proof.
const FIXED_PARTS: usize = 8 << 10;
/// Bytes left for the coin deliveries added after the collected bundles, so a
/// backlog of submissions does not keep the shard from delivering: about
/// [`MAX_DELIVERIES_PER_FRAME`] of 16 KiB.
const DELIVERY_RESERVE: usize = 1 << 20;

/// Bytes of an encoded frame the leader of a committee of `members` proposes
/// at most. The header gains the committee's certificate once the frame is
/// finalized, before the full frame is published, so its room is kept here.
fn proposal_bytes(members: usize) -> usize {
    let certificate = quil_cw_consensus::app_cert::header_certificate_bytes(members);
    MAX_PROPOSAL_BYTES.min(MAX_MESSAGE_SIZE.saturating_sub(FIXED_PARTS + certificate))
}

/// A proposal's running count of the bytes its bundles take in the frame's
/// encoding, which keeps the frame, with its committee's certificate, within
/// a message the gossip carries. Collected bundles leave room for the coin
/// deliveries; one that fits only without that room is taken when no other
/// is, so it is not held for good.
#[derive(Debug)]
pub struct ProposalByteBudget {
    bytes: usize,
    room: usize,
    members: usize,
}

impl ProposalByteBudget {
    /// The budget of a frame whose header relays `relayed` bytes and gains
    /// the certificate of a committee of `members`.
    pub fn beside(relayed: usize, members: usize) -> Self {
        Self {
            bytes: 0,
            room: proposal_bytes(members).saturating_sub(relayed),
            members,
        }
    }

    /// Whether a collected bundle of `bytes` fits this frame by itself.
    pub fn fits_alone(&self, bytes: usize) -> bool {
        bytes <= self.room
    }

    /// Bytes the collected bundles take at most, but for one taken alone.
    pub fn collected_limit(&self) -> usize {
        self.room.saturating_sub(DELIVERY_RESERVE)
    }

    /// Takes room for a collected bundle of `bytes`, if the proposal has it.
    pub fn take(&mut self, bytes: usize) -> bool {
        let next = self.bytes.saturating_add(bytes);
        let alone = self.bytes == 0 && self.fits_alone(bytes);
        if next > self.collected_limit() && !alone {
            return false;
        }
        self.bytes = next;
        true
    }

    /// Which of collected bundles of `bytes` each, in order, the proposal
    /// takes: each while it has room for it.
    pub fn fit(&mut self, bytes: impl IntoIterator<Item = usize>) -> Vec<bool> {
        bytes.into_iter().map(|bytes| self.take(bytes)).collect()
    }

    /// Takes room for a coin delivery's bundle of `bytes`, if the frame has
    /// it.
    pub fn take_delivery(&mut self, bytes: usize) -> bool {
        let next = self.bytes.saturating_add(bytes);
        if next > self.room {
            return false;
        }
        self.bytes = next;
        true
    }
}

/// The bytes `bundle` takes in an [`AppShardFrame`]'s encoding: its own, their
/// length and the field's key.
pub fn bundle_frame_bytes(bundle: &MessageBundle) -> usize {
    use prost::Message as _;
    let len = bundle.encoded_len();
    1 + prost::length_delimiter_len(len) + len
}

/// Logs that no leader of this build and committee proposes `bundle` of the
/// shard `filter`, whose `bytes` do not fit a frame by themselves under
/// `budget`: once, then at most once per ten minutes while it is pooled
/// ([`crate::bounded_warn::due`]).
pub(crate) fn note_unproposable_bytes(
    filter: &[u8],
    bundle: &[u8],
    bytes: usize,
    budget: &ProposalByteBudget,
) {
    let hash: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(bundle).into();
    let Some(attempts) = crate::bounded_warn::due("bundle bytes past a frame's", filter, &hash)
    else {
        return;
    };
    warn!(
        filter = %hex::encode(filter),
        bundle = %hex::encode(hash),
        bytes,
        limit = budget.room,
        members = budget.members,
        proposals_since_last_line = attempts,
        "bundle takes more bytes than a frame the network carries with its committee's \
         certificate; no leader of this build proposes it; it ages out"
    );
}

/// Logs that no leader of this build proposes `bundle` of the shard
/// `filter`, which carries `deliveries`, past [`MAX_DELIVERIES_PER_FRAME`] by
/// itself: once, then at most once per ten minutes while it is pooled
/// ([`crate::bounded_warn::due`]).
pub(crate) fn note_unproposable_deliveries(filter: &[u8], bundle: &[u8], deliveries: usize) {
    let hash: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(bundle).into();
    let Some(attempts) = crate::bounded_warn::due("coin deliveries past a frame's", filter, &hash)
    else {
        return;
    };
    warn!(
        filter = %hex::encode(filter),
        bundle = %hex::encode(hash),
        deliveries,
        limit = MAX_DELIVERIES_PER_FRAME,
        proposals_since_last_line = attempts,
        "bundle carries more coin deliveries than a frame takes; no leader of this build proposes \
         it; it ages out"
    );
}

/// How often refusals of one kind are logged again.
const REFUSAL_REPEAT: Duration = Duration::from_secs(600);

/// When refusals of one kind were last logged, and how many since.
struct RefusalLine(Mutex<(Option<Instant>, u64)>);

impl RefusalLine {
    const fn new() -> Self {
        Self(Mutex::new((None, 0)))
    }

    /// Counts a refusal at `now`: the refusals to report when a line is
    /// due (this one included), else `None`.
    fn due(&self, now: Instant) -> Option<u64> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.1 += 1;
        if state
            .0
            .is_some_and(|last| now.duration_since(last) < REFUSAL_REPEAT)
        {
            return None;
        }
        state.0 = Some(now);
        Some(std::mem::take(&mut state.1))
    }
}

static FRAMES_REFUSED: RefusalLine = RefusalLine::new();
static BUNDLES_REFUSED: RefusalLine = RefusalLine::new();
static GLOBAL_FRAMES_REFUSED: RefusalLine = RefusalLine::new();
static GLOBAL_BLOCKS_REFUSED: RefusalLine = RefusalLine::new();

#[cfg(test)]
thread_local! {
    /// Refusals on this thread, which the call sites' tests read.
    static REFUSED_HERE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Bundles a [`FrameItemBudget`] had no room for on this thread.
    static DEFERRED_HERE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Refusals [`admit_frame`] and [`admit_bundle`] made on this thread.
#[cfg(test)]
pub(crate) fn refused_here() -> usize {
    REFUSED_HERE.with(std::cell::Cell::get)
}

/// Bundles a [`FrameItemBudget`] had no room for on this thread.
#[cfg(test)]
pub(crate) fn deferred_here() -> usize {
    DEFERRED_HERE.with(std::cell::Cell::get)
}

/// Bundles of `items` bundles and requests in all, for frames at and past
/// the limit.
#[cfg(test)]
pub(crate) fn bundles_of(items: usize) -> Vec<quil_types::proto::global::MessageBundle> {
    use quil_types::proto::global::{MessageBundle, MessageRequest};
    vec![
        MessageBundle {
            requests: vec![MessageRequest::default(); items.saturating_sub(2)],
            timestamp: 5,
        },
        MessageBundle::default(),
    ]
}

/// Logs a refusal: the first, then at most one line per
/// [`REFUSAL_REPEAT`] with the count since.
fn note_refused(
    line: &RefusalLine,
    source: &'static str,
    peer: Option<&[u8]>,
    bytes: usize,
    refusal: &FrameRefusal,
) {
    #[cfg(test)]
    REFUSED_HERE.with(|count| count.set(count.get() + 1));
    let Some(refused) = line.due(Instant::now()) else {
        return;
    };
    let counted = refusal.counted();
    let limit = match refusal {
        FrameRefusal::Unproposable { .. } => MAX_COLLECTED_ITEMS,
        _ => MAX_APP_FRAME_ITEMS,
    };
    let peer = peer.map_or_else(
        || "not known here".to_owned(),
        |peer| bs58::encode(peer).into_string(),
    );
    warn!(
        source,
        peer,
        bytes,
        bundles = counted.bundles,
        requests = counted.requests,
        openings = counted.openings,
        limit,
        openings_limit = MAX_APP_FRAME_OPENINGS,
        decoded_limit = MAX_APP_FRAME_DECODED,
        refused_since_last_line = refused,
        reason = %refusal,
        check = "the peer's build and what it publishes on the shard's topics; \
                 no genuine frame or bundle is refused",
        "application shard message refused before decoding"
    );
}

/// The big-endian `u32` at `*at`, advancing past it.
fn read_u32(data: &[u8], at: &mut usize) -> Option<u32> {
    let bytes = data.get(*at..at.checked_add(4)?)?;
    *at += 4;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// The longest varint protobuf encodes.
const MAX_VARINT_LEN: usize = 10;

/// A strict reader of protobuf wire format, which never allocates.
struct WireReader<'a> {
    bytes: &'a [u8],
}

impl<'a> WireReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn varint(&mut self) -> Result<u64, FrameRefusal> {
        let bytes = self.bytes;
        let mut value: u64 = 0;
        for (i, byte) in bytes.iter().take(MAX_VARINT_LEN).enumerate() {
            value |= u64::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                self.bytes = &bytes[i + 1..];
                return Ok(value);
            }
        }
        Err(FrameRefusal::Malformed)
    }

    /// A tag or a length; one past 32 bits is refused, as the decoder
    /// refuses such a tag and no length that large fits a message.
    fn varint32(&mut self) -> Result<u32, FrameRefusal> {
        u32::try_from(self.varint()?).map_err(|_| FrameRefusal::Malformed)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], FrameRefusal> {
        let bytes = self.bytes;
        if len > bytes.len() {
            return Err(FrameRefusal::Malformed);
        }
        let (taken, rest) = bytes.split_at(len);
        self.bytes = rest;
        Ok(taken)
    }

    /// The contents of a length-delimited field.
    fn len_delimited(&mut self) -> Result<&'a [u8], FrameRefusal> {
        let len = self.varint32()? as usize;
        self.take(len)
    }

    /// Skips the value of a field with `tag`, by its wire type. Groups,
    /// which no encoder of these messages writes, are refused.
    fn skip(&mut self, tag: u32) -> Result<(), FrameRefusal> {
        match tag & 0x7 {
            0 => {
                self.varint()?;
            }
            1 => {
                self.take(8)?;
            }
            2 => {
                self.len_delimited()?;
            }
            5 => {
                self.take(4)?;
            }
            _ => return Err(FrameRefusal::Malformed),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Committees from the smallest to the largest a session holds.
    const COMMITTEES: [usize; 6] = [1, 4, 32, 86, 96, MAX_MEMBERS];

    /// A bundle that takes `bytes` of a frame's encoding.
    fn bundle_taking(bytes: usize) -> MessageBundle {
        let of = |len| MessageBundle {
            requests: vec![MessageRequest {
                request: Some(Request::CommitteeHandoff(vec![3; len])),
                timestamp: 0,
            }],
            timestamp: 0,
        };
        let bundle = of(bytes - (bundle_frame_bytes(&of(bytes)) - bytes));
        assert_eq!(bundle_frame_bytes(&bundle), bytes, "setup");
        bundle
    }

    /// The bytes of the full frame a committee of `members`, all signing,
    /// publishes: a real certificate beside `relayed` bytes and `bundles`.
    fn published_bytes(members: usize, relayed: usize, bundles: Vec<MessageBundle>) -> usize {
        use quil_cw_consensus::{
            _consensus::{
                simplex::types::{Finalization, Proposal, Subject},
                types::{Epoch, Round, View},
            },
            _crypto::{
                certificate::{Scheme as _, Signers},
                sha256::Digest,
                Signer as _,
            },
            _utils::{ordered::Set, Participant},
            app_cert::{encode_finalization, wrap_cert_for_header},
            falcon_base::{FalconPrivateKey, FalconPublicKey},
            falcon_scheme::Certificate,
            falcon_simplex::SimplexFalconScheme,
        };
        use quil_types::crypto::Signer as _;
        let key = quil_crypto::FalconSigner::generate();
        let key = FalconPrivateKey::from_bytes(key.private_key(), key.public_key()).unwrap();
        let set: Set<FalconPublicKey> = vec![key.public_key()].try_into().unwrap();
        let scheme = SimplexFalconScheme::signer(b"appshard", set, key).unwrap();
        let proposal = Proposal::new(
            Round::new(Epoch::new(u64::MAX), View::new(u64::MAX)),
            View::new(u64::MAX),
            Digest([9; 32]),
        );
        let signature = scheme
            .sign(Subject::Finalize {
                proposal: &proposal,
            })
            .unwrap()
            .signature;
        let certificate = Certificate {
            signers: Signers::from(members, (0..members as u32).map(Participant::new)),
            signatures: vec![signature; members].into(),
        };
        let certificate = encode_finalization(&Finalization {
            proposal,
            certificate,
        });
        let frame = AppShardFrame {
            header: Some(FrameHeader {
                address: vec![7; 64],
                frame_number: u64::MAX,
                rank: u64::MAX,
                timestamp: i64::MAX,
                difficulty: u32::MAX,
                output: vec![1; 516],
                parent_selector: vec![1; 32],
                requests_root: vec![1; 64],
                state_roots: vec![vec![1; 64]; 4],
                prover: vec![1; 32],
                fee_multiplier_vote: u64::MAX,
                storage_attestation_root: vec![1; 74],
                global_frame_number: u64::MAX,
                fee_total: vec![1; 32],
                settlements: vec![1; relayed],
                public_key_signature_bls48581: Some(
                    quil_types::proto::keys::Bls48581AggregateSignature {
                        signature: wrap_cert_for_header(&certificate),
                        ..Default::default()
                    },
                ),
                ..Default::default()
            }),
            requests: bundles,
            storage_attestation: None,
        };
        prost::Message::encoded_len(&frame)
    }

    /// The gossip's limit, less 64 bytes for its framing of a message.
    const CARRIED: usize = MAX_MESSAGE_SIZE - 64;

    /// The bytes of the largest bundle `budget` takes alone.
    fn largest_alone(budget: &ProposalByteBudget) -> usize {
        let (mut fits, mut over) = (0, 2 * MAX_MESSAGE_SIZE);
        while over - fits > 1 {
            let middle = (fits + over) / 2;
            if budget.fits_alone(middle) {
                fits = middle;
            } else {
                over = middle;
            }
        }
        fits
    }

    /// The largest bundle a frame takes alone leaves room for the certificate
    /// its whole committee signs.
    #[test]
    fn a_lone_bundles_full_frame_is_one_the_gossip_carries() {
        const RELAYED: usize = 1000;
        for members in COMMITTEES {
            let mut budget = ProposalByteBudget::beside(RELAYED, members);
            let largest = largest_alone(&budget);
            assert!(budget.take(largest), "{members} members");
            let bytes = published_bytes(members, RELAYED, vec![bundle_taking(largest)]);
            assert!(
                bytes <= CARRIED,
                "LONE BUNDLE PAST THE GOSSIP: {bytes} bytes with {members} members"
            );
        }
    }

    /// So do collected bundles with every delivery there is room for after
    /// them.
    #[test]
    fn a_full_frame_of_deliveries_is_one_the_gossip_carries() {
        const RELAYED: usize = 1000;
        const DELIVERY: usize = 16_000;
        for members in COMMITTEES {
            let mut budget = ProposalByteBudget::beside(RELAYED, members);
            let collected = budget.collected_limit();
            assert!(budget.take(collected), "{members} members");
            let mut bundles = vec![bundle_taking(collected)];
            while budget.take_delivery(DELIVERY) {
                bundles.push(bundle_taking(DELIVERY));
            }
            assert!(bundles.len() > 60, "deliveries have no room");
            let bytes = published_bytes(members, RELAYED, bundles);
            assert!(
                bytes <= CARRIED,
                "DELIVERIES PAST THE GOSSIP: {bytes} bytes with {members} members"
            );
        }
    }

    /// The certificate's room takes nothing from a committee whose
    /// certificate the fixed 64 KiB held, and no committee's collected
    /// bundles have less than beside the fixed 4 MiB kept before.
    #[test]
    fn a_small_committee_keeps_the_room_it_had() {
        const RELAYED: usize = 1000;
        let before = MAX_PROPOSAL_BYTES - RELAYED;
        for members in COMMITTEES {
            let budget = ProposalByteBudget::beside(RELAYED, members);
            if members <= 85 {
                assert!(
                    budget.fits_alone(before) && !budget.fits_alone(before + 1),
                    "SMALL COMMITTEE'S ROOM CHANGED: {members} members"
                );
            }
            assert!(
                budget.collected_limit() >= before - (4 << 20) - DELIVERY_RESERVE,
                "COLLECTED ROOM REDUCED: {members} members"
            );
        }
    }

    /// Collected bundles leave room for the deliveries, one alone may take
    /// that room too, and nothing passes the frame's.
    #[test]
    fn a_proposals_bytes_stay_within_a_message_the_gossip_carries() {
        const RELAYED: usize = 1000;
        let budget = || ProposalByteBudget::beside(RELAYED, 4);
        let room = MAX_PROPOSAL_BYTES - RELAYED;
        let limit = room - DELIVERY_RESERVE;
        assert_eq!(
            budget().fit([limit - 10, 11, 10, 1]),
            [true, false, true, false],
            "BYTES UNBOUNDED"
        );
        assert_eq!(budget().fit([room + 1, room, 1]), [false, true, false]);
        assert!(budget().fits_alone(room) && !budget().fits_alone(room + 1));
        let mut taken = budget();
        assert!(taken.take(limit) && taken.take_delivery(room - limit));
        assert!(!taken.take_delivery(1), "DELIVERIES UNBOUNDED");
    }

    /// The bytes counted for each bundle are those it adds to the frame.
    #[test]
    fn a_bundles_counted_bytes_are_those_of_the_frames_encoding() {
        use prost::Message as _;
        for items in [2, 20, 200, 20_000] {
            let frame = AppShardFrame {
                requests: bundles_of(items),
                ..Default::default()
            };
            let counted: usize = frame.requests.iter().map(bundle_frame_bytes).sum();
            assert_eq!(counted, frame.encoded_len());
        }
    }
    use crate::test_alloc::peak_by;
    use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
    use quil_types::proto::application::{Path, TraversalProof, TraversalSubProof};
    use quil_types::proto::compute::{
        CodeDeployment, CodeExecute, CodeFinalize, ExecuteOperation, ExecutionResult,
        StateTransition,
    };
    use quil_types::proto::global::message_request::Request;
    use quil_types::proto::global::{
        ConfirmLeafRoots, FrameHeader, LeafRootEntry, MessageBundle, MessageRequest, ProverConfirm,
        ProverJoin, ProverKick, ProverSeniorityMerge, SeniorityMerge, ShardSplit,
        StorageAttestation, StorageOpening,
    };

    /// An encoded frame with a header, a storage attestation and `bundles`.
    fn frame_of(bundles: Vec<MessageBundle>) -> Vec<u8> {
        prost::Message::encode_to_vec(&AppShardFrame {
            header: Some(FrameHeader {
                address: vec![7; 32],
                frame_number: 9,
                state_roots: vec![vec![1; 32]; 4],
                ..Default::default()
            }),
            requests: bundles,
            storage_attestation: Some(StorageAttestation {
                openings: vec![StorageOpening {
                    path_commits: vec![vec![2; 74]; 3],
                    ..Default::default()
                }],
            }),
        })
    }

    /// A bundle of `requests` requests, the first carrying bytes.
    fn bundle(requests: usize) -> MessageBundle {
        let mut bundle = MessageBundle {
            requests: vec![MessageRequest::default(); requests],
            timestamp: 5,
        };
        if let Some(first) = bundle.requests.first_mut() {
            first.request = Some(
                quil_types::proto::global::message_request::Request::CommitteeHandoff(vec![3; 40]),
            );
        }
        bundle
    }

    /// An encoded frame carrying `openings` empty storage openings.
    fn frame_with_openings(openings: usize) -> Vec<u8> {
        prost::Message::encode_to_vec(&AppShardFrame {
            header: Some(FrameHeader {
                frame_number: 9,
                ..Default::default()
            }),
            requests: Vec::new(),
            storage_attestation: Some(StorageAttestation {
                openings: vec![StorageOpening::default(); openings],
            }),
        })
    }

    fn canonical(requests: Vec<Option<CanonicalMessageRequest>>) -> Vec<u8> {
        CanonicalMessageBundle {
            requests,
            timestamp: 1,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    fn operation(n: u32) -> Option<CanonicalMessageRequest> {
        let mut inner = 0x0512u32.to_be_bytes().to_vec();
        inner.extend_from_slice(&n.to_be_bytes());
        Some(CanonicalMessageRequest::wrap(inner).unwrap())
    }

    /// The walk counts every bundle and request the decoder builds, other
    /// fields skipped.
    #[test]
    fn counts_the_bundles_and_requests_of_a_frame() {
        let data = frame_of(vec![bundle(3), bundle(0), bundle(2)]);
        assert_eq!(
            check_frame(&data),
            Ok(FrameItems {
                bundles: 3,
                requests: 5,
                openings: 1,
            })
        );
        let decoded = <AppShardFrame as prost::Message>::decode(data.as_slice()).unwrap();
        let requests: usize = decoded.requests.iter().map(|b| b.requests.len()).sum();
        assert_eq!((decoded.requests.len(), requests), (3, 5));
        let openings = decoded.storage_attestation.map(|a| a.openings.len());
        assert_eq!(openings, Some(1));
        assert_eq!(
            check_frame(&frame_of(Vec::new())),
            Ok(FrameItems {
                openings: 1,
                ..Default::default()
            })
        );
        assert_eq!(check_frame(&[]), Ok(FrameItems::default()));
    }

    /// A frame of exactly [`MAX_APP_FRAME_ITEMS`] is admitted and decodes.
    #[test]
    fn admits_a_frame_at_the_limit() {
        let at = frame_of(bundles_of(MAX_APP_FRAME_ITEMS));
        assert_eq!(
            check_frame(&at).map(|items| items.total()),
            Ok(MAX_APP_FRAME_ITEMS)
        );
        let before = refused_here();
        assert!(decode_frame("test", &at).is_some());
        assert_eq!(refused_here(), before);
    }

    /// One item past the limit, across bundles, is refused, and so is one
    /// bundle past it.
    #[test]
    fn refuses_a_frame_one_item_over_the_limit() {
        let over = frame_of(vec![bundle(MAX_APP_FRAME_ITEMS - 2), bundle(1)]);
        assert_eq!(
            check_frame(&over),
            Err(FrameRefusal::TooMany(FrameItems {
                bundles: 2,
                requests: MAX_APP_FRAME_ITEMS - 1,
                openings: 1,
            })),
            "FRAME-BOUND: a frame one item past the bound was admitted"
        );
        let before = refused_here();
        assert!(decode_frame("test", &over).is_none());
        assert_eq!(refused_here(), before + 1);
        let bundles = frame_of(vec![bundle(0); MAX_APP_FRAME_ITEMS + 1]);
        assert!(matches!(
            check_frame(&bundles),
            Err(FrameRefusal::TooMany(_))
        ));
    }

    /// Storage openings are counted in every occurrence of the attestation,
    /// as the decoder merges them; a frame at [`MAX_APP_FRAME_OPENINGS`]
    /// is admitted and decodes.
    #[test]
    fn counts_the_storage_openings_of_a_frame() {
        let at = frame_with_openings(MAX_APP_FRAME_OPENINGS);
        assert_eq!(
            check_frame(&at).map(|items| items.openings),
            Ok(MAX_APP_FRAME_OPENINGS)
        );
        let before = refused_here();
        let decoded = decode_frame("test", &at).and_then(|f| f.storage_attestation);
        assert_eq!(
            decoded.map(|a| a.openings.len()),
            Some(MAX_APP_FRAME_OPENINGS)
        );
        assert_eq!(refused_here(), before);
        // Two occurrences of the attestation, one opening each.
        let mut twice = frame_with_openings(1);
        let attestation = prost::Message::encode_to_vec(&StorageAttestation {
            openings: vec![StorageOpening::default()],
        });
        twice.push(0x1a);
        twice.push(u8::try_from(attestation.len()).unwrap());
        twice.extend_from_slice(&attestation);
        assert_eq!(check_frame(&twice).map(|items| items.openings), Ok(2));
        let decoded = <AppShardFrame as prost::Message>::decode(twice.as_slice()).unwrap();
        assert_eq!(decoded.storage_attestation.unwrap().openings.len(), 2);
    }

    /// One storage opening past the bound is refused unread.
    #[test]
    fn refuses_a_frame_one_opening_over_the_limit() {
        let over = frame_with_openings(MAX_APP_FRAME_OPENINGS + 1);
        assert_eq!(
            check_frame(&over),
            Err(FrameRefusal::TooMany(FrameItems {
                openings: MAX_APP_FRAME_OPENINGS + 1,
                ..Default::default()
            })),
            "OPENINGS-BOUND: a frame one opening past the bound was admitted"
        );
        let before = refused_here();
        assert!(decode_frame("test", &over).is_none());
        assert_eq!(refused_here(), before + 1);
    }

    /// An encoding the walk cannot read is refused, never a panic: every
    /// truncation of a frame inside a field, a group, a tag past 32 bits,
    /// a length past the end, an endless varint.
    #[test]
    fn refuses_malformed_frames_without_panic() {
        let data = frame_of(vec![bundle(2), bundle(1)]);
        for end in 0..data.len() {
            let cut = &data[..end];
            // A cut between fields is a shorter frame; the rest are refused.
            if let Ok(items) = check_frame(cut) {
                assert!(items.total() <= 5);
                assert!(<AppShardFrame as prost::Message>::decode(cut).is_ok());
            }
        }
        assert_eq!(
            check_frame(&data[..data.len() - 1]),
            Err(FrameRefusal::Malformed)
        );
        for bad in [
            &[0x0b][..],
            &[0x80, 0x80, 0x80, 0x80, 0x80, 0x01, 0x00],
            &[0x12, 0x05, 0x0a],
            &[0x12, 0xff, 0xff, 0xff, 0xff, 0x0f],
            &[0xff; 11],
            &[0x1a, 0x02, 0x0a, 0x05],
            &[0x1a, 0x01, 0x0b],
        ] {
            assert_eq!(check_frame(bad), Err(FrameRefusal::Malformed), "{bad:?}");
        }
    }

    /// A submitted bundle is counted, zero-length requests included; one
    /// that no leader proposes, could not fit a frame or ends early is
    /// refused, without panic.
    #[test]
    fn checks_submitted_bundles_and_counts_empty_requests() {
        assert_eq!(
            check_bundle(&canonical(vec![operation(1), operation(2)])),
            Ok(2)
        );
        assert_eq!(check_bundle(&canonical(Vec::new())), Ok(0));
        let zero = "ZERO-LENGTH: a bundle with a zero-length request was refused";
        assert_eq!(check_bundle(&canonical(vec![None])), Ok(1), "{zero}");
        assert_eq!(
            check_bundle(&canonical(vec![operation(1), None])),
            Ok(2),
            "{zero}"
        );
        let at: Vec<_> = (0..MAX_COLLECTED_ITEMS as u32 - 1).map(operation).collect();
        assert_eq!(check_bundle(&canonical(at)), Ok(MAX_COLLECTED_ITEMS - 1));
        // Past what a leader proposes, to the last count a frame could hold.
        for requests in [MAX_COLLECTED_ITEMS, MAX_APP_FRAME_ITEMS - 1] {
            let past: Vec<_> = (0..requests as u32).map(operation).collect();
            assert_eq!(
                check_bundle(&canonical(past)),
                Err(FrameRefusal::Unproposable { requests }),
                "BUNDLE-BOUND: a bundle of {requests} requests no leader proposes was admitted"
            );
        }
        let over: Vec<_> = (0..MAX_APP_FRAME_ITEMS as u32).map(operation).collect();
        assert!(matches!(
            check_bundle(&canonical(over)),
            Err(FrameRefusal::TooMany(_))
        ));
        // Past a leader's bound but cut short: malformed.
        let cut = canonical((0..MAX_COLLECTED_ITEMS as u32).map(operation).collect());
        assert_eq!(
            check_bundle(&cut[..cut.len() - 9]),
            Err(FrameRefusal::Malformed)
        );
        // A count past the bound is refused unread.
        let mut declared = canonical(Vec::new());
        declared[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            check_bundle(&declared),
            Err(FrameRefusal::TooMany(_))
        ));
        // Every cut before the timestamp.
        let data = canonical(vec![operation(1), operation(2)]);
        for end in 0..data.len() - 8 {
            assert_eq!(
                check_bundle(&data[..end]),
                Err(FrameRefusal::Malformed),
                "{end}"
            );
        }
    }

    /// A proposal's budget takes bundles while the frame has room, and a
    /// later bundle that fits after one that does not.
    #[test]
    fn budget_keeps_a_proposal_within_the_limit() {
        let mut budget = FrameItemBudget::default();
        assert!(budget.take(MAX_APP_FRAME_ITEMS - 3));
        assert!(!budget.take(2));
        assert!(budget.take(1));
        assert!(!budget.take(0));
        let before = deferred_here();
        let half = MAX_APP_FRAME_ITEMS / 2;
        assert_eq!(
            FrameItemBudget::default().fit([half, half, 0]),
            [true, false, true]
        );
        assert_eq!(deferred_here(), before + 1);
        assert_eq!(
            FrameItemBudget::within(10).fit([4, 4, 3]),
            [true, true, false]
        );
        let past = FrameItemBudget::within(MAX_APP_FRAME_ITEMS + 1).fit([MAX_APP_FRAME_ITEMS]);
        assert_eq!(past, [false], "a limit is at most the frame's");
    }

    /// The proof budget takes bundles in order while they fit, one past the
    /// cap only by itself, and bundles without a proof always.
    #[test]
    fn proof_budget_keeps_a_proposal_within_the_cap() {
        let fit = |units: &[usize]| ProofUnitBudget::default().fit(units.iter().copied());
        assert_eq!(fit(&[60, 8, 4, 1, 0]), [true, false, true, false, true]);
        assert_eq!(fit(&[MAX_PROOF_UNITS, 1]), [true, false]);
        assert_eq!(
            fit(&[0, MAX_PROOF_UNITS + 1, 1, 0]),
            [true, true, false, true]
        );
        assert_eq!(fit(&[1, MAX_PROOF_UNITS + 1, 1]), [true, false, true]);
    }

    /// The proof cap frame is not scheduled on mainnet, whatever the
    /// environment says, and a test network reads its setting.
    #[test]
    fn only_a_test_network_reads_the_proof_cap_setting() {
        assert_eq!(MAINNET_PROOF_CAP_FRAME, None);
        assert_eq!(PROOF_CAP_FRAME_SETTING, "QUIL_PROOF_CAP_FRAME");
        for setting in [None, Some("0"), Some("7")] {
            assert_eq!(proof_cap_frame_for(0, setting), u64::MAX);
        }
        assert_eq!(proof_cap_frame_for(1, Some("7")), 7);
        assert_eq!(proof_cap_frame_for(1, None), 0);
        assert_eq!(proof_cap_frame_for(1, Some("x")), 0);
    }

    /// Once the proof cap frame is set a bundle past the cap is
    /// unproposable; a proposal is held to it from that frame, and never
    /// when it names no anchor.
    #[test]
    fn a_bundle_past_the_cap_is_unproposable_once_the_frame_is_set() {
        std::env::set_var(PROOF_CAP_FRAME_SETTING, "100");
        let transfers = |count: usize| {
            let tp = quil_execution::token_engine::TYPE_LATTICE_TRANSACTION;
            canonical(vec![
                Some(CanonicalMessageRequest {
                    inner_type_prefix: tp,
                    inner_bytes: tp.to_be_bytes().to_vec(),
                });
                count
            ])
        };
        let over = transfers(MAX_PROOF_UNITS + 1);
        let at = transfers(MAX_PROOF_UNITS);
        assert_eq!(unproposable_proof_units(&over), Some(65));
        assert_eq!(unproposable_proof_units(&at), None);
        assert_eq!(bundle_proof_units(&[1, 2, 3]), 0);
        assert_eq!(proof_units_past_cap(&[&at]), None);
        assert_eq!(proof_units_past_cap(&[&at, &transfers(1)]), Some(65));
        assert_eq!(
            [0, 99, 100].map(proof_cap_binds_at),
            [false, false, true],
            "a proposal's own anchor"
        );
    }

    /// The delivery budget takes bundles in order while they fit, one past
    /// the cap never, and bundles without a delivery always.
    #[test]
    fn delivery_budget_keeps_a_proposal_within_the_cap() {
        let fit = |counts: &[usize]| DeliveryBudget::default().fit(counts.iter().copied());
        assert_eq!(fit(&[60, 8, 4, 1, 0]), [true, false, true, false, true]);
        assert_eq!(
            fit(&[MAX_DELIVERIES_PER_FRAME + 1, 0, 1]),
            [false, true, true]
        );
        let mut budget = DeliveryBudget::default();
        assert_eq!(budget.room(), MAX_DELIVERIES_PER_FRAME);
        assert!(budget.take(60));
        assert_eq!(budget.room(), 4);
        assert!(budget.take(4));
        assert_eq!(budget.room(), 0);
    }

    /// The delivery cap frame is not scheduled on mainnet, whatever the
    /// environment says, and a test network reads its setting.
    #[test]
    fn only_a_test_network_reads_the_delivery_cap_setting() {
        assert_eq!(MAINNET_DELIVERY_CAP_FRAME, None);
        assert_eq!(DELIVERY_CAP_FRAME_SETTING, "QUIL_DELIVERY_CAP_FRAME");
        for setting in [None, Some("0"), Some("7")] {
            assert_eq!(delivery_cap_frame_for(0, setting), u64::MAX);
        }
        assert_eq!(delivery_cap_frame_for(1, Some("7")), 7);
        assert_eq!(delivery_cap_frame_for(1, None), 0);
        assert_eq!(delivery_cap_frame_for(1, Some("x")), 0);
    }

    /// Once the delivery cap frame is set a bundle past the cap is
    /// unproposable, whatever else it carries; a proposal is held to it from
    /// that frame, and never when it names no anchor.
    #[test]
    fn a_bundle_past_the_delivery_cap_is_unproposable_once_the_frame_is_set() {
        std::env::set_var(DELIVERY_CAP_FRAME_SETTING, "100");
        let of = |tp: u32, count: usize| {
            vec![
                Some(CanonicalMessageRequest {
                    inner_type_prefix: tp,
                    inner_bytes: tp.to_be_bytes().to_vec(),
                });
                count
            ]
        };
        let delivery = quil_execution::token_intrinsic::constants::TYPE_COIN_DELIVERY;
        let transfer = quil_execution::token_engine::TYPE_LATTICE_TRANSACTION;
        let mut mixed = of(delivery, MAX_DELIVERIES_PER_FRAME + 1);
        mixed.extend(of(transfer, 2));
        let over = canonical(mixed);
        assert_eq!(bundle_deliveries(&over), 65);
        assert_eq!(bundle_deliveries(&canonical(of(transfer, 65))), 0);
        assert_eq!(bundle_deliveries(&[1, 2, 3]), 0);

        let at = canonical(of(delivery, MAX_DELIVERIES_PER_FRAME));
        assert_eq!(unproposable_deliveries(&over), Some(65));
        assert_eq!(unproposable_deliveries(&at), None);
        assert_eq!(deliveries_past_cap(&[&at]), None);
        let one = canonical(of(delivery, 1));
        assert_eq!(deliveries_past_cap(&[&at, &one]), Some(65));
        assert_eq!(
            [0, 99, 100].map(delivery_cap_binds_at),
            [false, false, true],
            "a proposal's own anchor"
        );
    }

    /// Without a proof cap frame no bundle is unproposable.
    #[test]
    fn without_a_proof_cap_frame_every_bundle_is_proposable() {
        std::env::set_var(PROOF_CAP_FRAME_SETTING, u64::MAX.to_string());
        let tp = quil_execution::token_engine::TYPE_LATTICE_TRANSACTION;
        let over = canonical(vec![
            Some(CanonicalMessageRequest {
                inner_type_prefix: tp,
                inner_bytes: tp.to_be_bytes().to_vec(),
            });
            MAX_PROOF_UNITS + 1
        ]);
        assert_eq!(proof_units_past_cap(&[&over]), Some(65));
        assert_eq!(unproposable_proof_units(&over), None);
    }

    /// Without a delivery cap frame no bundle is refused for its deliveries.
    #[test]
    fn without_a_delivery_cap_frame_no_bundle_is_unproposable() {
        std::env::set_var(DELIVERY_CAP_FRAME_SETTING, u64::MAX.to_string());
        let tp = quil_execution::token_intrinsic::constants::TYPE_COIN_DELIVERY;
        let over = canonical(vec![
            Some(CanonicalMessageRequest {
                inner_type_prefix: tp,
                inner_bytes: tp.to_be_bytes().to_vec(),
            });
            MAX_DELIVERIES_PER_FRAME + 1
        ]);
        assert_eq!(deliveries_past_cap(&[&over]), Some(65));
        assert_eq!(unproposable_deliveries(&over), None);
    }

    /// Refusals are logged at the first, then once per interval with the
    /// count since.
    #[test]
    fn refusal_lines_are_bounded() {
        let line = RefusalLine::new();
        let start = Instant::now();
        assert_eq!(line.due(start), Some(1));
        assert_eq!(line.due(start + Duration::from_secs(1)), None);
        assert_eq!(line.due(start + Duration::from_secs(599)), None);
        assert_eq!(line.due(start + REFUSAL_REPEAT), Some(3));
        assert_eq!(line.due(start + REFUSAL_REPEAT), None);
    }

    /// A canonical GLOBAL frame carrying `bundles`, with a default header.
    fn global_frame(bundles: &[Vec<u8>]) -> Vec<u8> {
        global_frame_under(Default::default(), bundles)
    }

    /// A canonical GLOBAL frame of `header` carrying `bundles`.
    fn global_frame_under(
        header: quil_execution::global_intrinsic::frame_header::GlobalFrameHeader,
        bundles: &[Vec<u8>],
    ) -> Vec<u8> {
        let header = header.to_canonical_bytes().unwrap();
        let mut frame = crate::consensus_wire::GLOBAL_FRAME_TYPE
            .to_be_bytes()
            .to_vec();
        frame.extend_from_slice(&(header.len() as u32).to_be_bytes());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&(bundles.len() as u32).to_be_bytes());
        for bundle in bundles {
            frame.extend_from_slice(&(bundle.len() as u32).to_be_bytes());
            frame.extend_from_slice(bundle);
        }
        frame
    }

    /// The walk counts every bundle and request the GLOBAL frame decoder
    /// builds, zero-length requests included, and refuses a frame cut
    /// short.
    #[test]
    fn counts_the_bundles_and_requests_of_a_global_frame() {
        let data = global_frame(&[
            canonical(vec![operation(1), None, operation(2)]),
            canonical(Vec::new()),
            canonical(vec![None]),
        ]);
        let counted = FrameItems {
            bundles: 3,
            requests: 4,
            openings: 0,
        };
        assert_eq!(
            check_global_frame(&data),
            Ok(counted),
            "GLOBAL-COUNT: the walk miscounted a GLOBAL frame"
        );
        let decoded = crate::consensus_wire::decode_global_frame(&data).unwrap();
        let requests: usize = decoded.requests.iter().map(|b| b.requests.len()).sum();
        assert_eq!((decoded.requests.len(), requests), (3, 4));
        for end in 0..data.len() {
            assert_eq!(
                check_global_frame(&data[..end]),
                Err(FrameRefusal::Malformed),
                "{end}"
            );
        }
    }

    /// A GLOBAL frame past the gossip bound, in requests over its bundles
    /// or in bundles, is refused unread and logged; one at either bound
    /// is admitted and decodes.
    #[test]
    fn global_frames_past_the_gossip_bound_are_refused_unread() {
        let requests = |n: usize| canonical(vec![None; n]);
        let before = refused_here();
        let at = global_frame(&[requests(MAX_GOSSIP_GLOBAL_REQUESTS)]);
        assert_eq!(
            admit_global_frame("test", &at).map(|items| items.requests),
            Ok(MAX_GOSSIP_GLOBAL_REQUESTS),
            "GLOBAL-AT-BOUND: a frame at the request bound was refused"
        );
        let decoded = crate::consensus_wire::decode_global_frame(&at).unwrap();
        assert_eq!(
            decoded.requests[0].requests.len(),
            MAX_GOSSIP_GLOBAL_REQUESTS
        );
        let over = global_frame(&[requests(MAX_GOSSIP_GLOBAL_REQUESTS), requests(1)]);
        assert_eq!(
            admit_global_frame("test", &over),
            Err(FrameRefusal::TooMany(FrameItems {
                bundles: 2,
                requests: MAX_GOSSIP_GLOBAL_REQUESTS + 1,
                openings: 0,
            })),
            "GLOBAL-REQUESTS: a frame past the request bound was admitted"
        );
        let empty = requests(0);
        let empties = vec![empty; MAX_GOSSIP_GLOBAL_BUNDLES + 1];
        let past = global_frame(&empties);
        assert!(
            matches!(
                admit_global_frame("test", &past),
                Err(FrameRefusal::TooMany(FrameItems { bundles, .. }))
                    if bundles == MAX_GOSSIP_GLOBAL_BUNDLES + 1
            ),
            "GLOBAL-BUNDLES: a frame past the bundle bound was admitted"
        );
        let at_bundles = global_frame(&empties[1..]);
        assert_eq!(
            admit_global_frame("test", &at_bundles).map(|items| items.bundles),
            Ok(MAX_GOSSIP_GLOBAL_BUNDLES),
            "GLOBAL-AT-BOUND: a frame at the bundle bound was refused"
        );
        assert_eq!(
            admit_global_frame("test", &at[..at.len() - 1]),
            Err(FrameRefusal::Malformed)
        );
        assert_eq!(
            refused_here(),
            before + 2,
            "a malformed frame is not logged"
        );
    }

    /// A gossiped GLOBAL frame whose header declares more roots of either
    /// kind than its limit is refused and logged; one at both limits is
    /// admitted and decodes, and one cut inside the header is malformed. A
    /// committee member's block is not held to either limit.
    #[test]
    fn global_frames_past_the_header_roots_are_refused_unread() {
        use quil_execution::global_intrinsic::frame_header::GlobalFrameHeader;
        let frame = |commitments: usize, aux_roots: usize| {
            global_frame_under(
                GlobalFrameHeader {
                    output: vec![1; 516],
                    parent_selector: vec![2; 32],
                    global_commitments: vec![vec![3; 8]; commitments],
                    prover_tree_commitment: vec![4; 32],
                    requests_root: vec![5; 32],
                    prover_tree_aux_roots: vec![vec![6; 8]; aux_roots],
                    ..Default::default()
                },
                &[],
            )
        };
        let (most, most_aux) = (MAX_GOSSIP_GLOBAL_COMMITMENTS, MAX_GOSSIP_GLOBAL_AUX_ROOTS);
        let before = refused_here();
        let at = frame(most, most_aux);
        assert!(
            admit_global_frame("test", &at).is_ok(),
            "HEADER-AT-BOUND: a header at both limits was refused"
        );
        let header = crate::consensus_wire::decode_global_frame(&at)
            .unwrap()
            .header
            .unwrap();
        assert_eq!(
            (
                header.global_commitments.len(),
                header.prover_tree_aux_roots.len()
            ),
            (most, most_aux)
        );
        for (commitments, aux_roots, counted_aux) in
            [(most + 1, most_aux, 0), (most, most_aux + 1, most_aux + 1)]
        {
            let over = frame(commitments, aux_roots);
            assert_eq!(
                admit_global_frame("test", &over),
                Err(FrameRefusal::HeaderRoots {
                    commitments,
                    aux_roots: counted_aux,
                }),
                "HEADER-ROOTS: {commitments} commitments and {aux_roots} auxiliary roots"
            );
            assert!(
                admit_global_block("test", &over, String::new).is_ok(),
                "HEADER-ROOTS-BLOCK: a committee member's block was refused"
            );
        }
        assert_eq!(refused_here(), before + 2);

        // A header ending anywhere up to its auxiliary root count, its
        // length prefix agreeing.
        let small = frame(2, 0);
        let header_len = u32::from_be_bytes(small[4..8].try_into().unwrap()) as usize;
        // The prover and the signature, both empty, follow the count.
        for len in 0..header_len - 8 {
            let mut cut = small[..4].to_vec();
            cut.extend_from_slice(&(len as u32).to_be_bytes());
            cut.extend_from_slice(&small[8..8 + len]);
            cut.extend_from_slice(&0u32.to_be_bytes());
            assert_eq!(
                check_global_frame(&cut),
                Err(FrameRefusal::Malformed),
                "{len}"
            );
            assert!(
                crate::consensus_wire::decode_global_frame(&cut).is_err(),
                "{len}"
            );
        }
    }

    /// A block keeps room for a kind of duty message as it needs, up to a
    /// quarter: with both kinds' room kept, the other messages still get
    /// half the requests.
    #[test]
    fn a_block_keeps_at_most_a_quarter_for_each_duty() {
        let items = |n: usize| FrameItems {
            bundles: n,
            requests: n,
            openings: 0,
        };
        assert_eq!(GlobalBlockBudget::reserve(items(3)), items(3));
        let most = GlobalBlockBudget::reserve(items(MAX_GLOBAL_FRAME_ITEMS));
        assert_eq!(
            most,
            items(16_384),
            "RESERVE-PAST-QUARTER: one duty kept more than a quarter of the block"
        );
        let mut block = GlobalBlockBudget::default();
        let both = most.plus(most);
        assert!(block.take_leaving(MAX_GOSSIP_GLOBAL_REQUESTS / 2, both));
        assert!(
            !block.take_leaving(1, both),
            "RESERVE-TAKEN: room kept for a duty was taken"
        );
        assert!(block.take(1), "what is kept is free once nothing needs it");
    }

    /// A committee member's GLOBAL block is bounded by its bundles and
    /// requests counted together, as the selected-parent executor counts
    /// them: one at [`MAX_GLOBAL_FRAME_ITEMS`] is admitted and decodes,
    /// one past it is refused unread and logged, whether in many bundles
    /// or in one.
    #[test]
    fn global_blocks_past_the_frame_items_are_refused_unread() {
        let requests = |n: usize| canonical(vec![None; n]);
        let before = refused_here();
        let half = MAX_GLOBAL_FRAME_ITEMS / 2;
        let mut bundles = vec![requests(1); half];
        assert_eq!(
            admit_global_block("test", &global_frame(&bundles), String::new),
            Ok(FrameItems {
                bundles: half,
                requests: half,
                openings: 0,
            }),
            "GLOBAL-BLOCK-AT-ITEMS: a block of {half} bundles of one request was refused"
        );
        bundles.push(requests(0));
        assert_eq!(
            admit_global_block("test", &global_frame(&bundles), String::new),
            Err(FrameRefusal::TooMany(FrameItems {
                bundles: half + 1,
                requests: half,
                openings: 0,
            })),
            "GLOBAL-BLOCK-ITEMS-TOGETHER: a block of {} bundles and {half} requests was \
             admitted",
            half + 1
        );
        let within = global_frame(&[requests(MAX_GLOBAL_FRAME_ITEMS - 1)]);
        assert_eq!(
            admit_global_block("test", &within, String::new).map(|items| items.total()),
            Ok(MAX_GLOBAL_FRAME_ITEMS),
            "GLOBAL-BLOCK-AT-ITEMS: a block of one bundle at the limit was refused"
        );
        let decoded = crate::consensus_wire::decode_global_frame(&within).unwrap();
        assert_eq!(
            decoded.requests[0].requests.len(),
            MAX_GLOBAL_FRAME_ITEMS - 1
        );
        let past = global_frame(&[requests(MAX_GLOBAL_FRAME_ITEMS)]);
        assert_eq!(
            admit_global_block("test", &past, String::new),
            Err(FrameRefusal::TooMany(FrameItems {
                bundles: 1,
                requests: MAX_GLOBAL_FRAME_ITEMS,
                openings: 0,
            })),
            "GLOBAL-BLOCK-PAST-ITEMS: a block of one bundle past the limit was admitted"
        );
        let empties = vec![requests(0); MAX_GLOBAL_FRAME_ITEMS + 1];
        assert_eq!(
            admit_global_block("test", &global_frame(&empties), String::new),
            Err(FrameRefusal::TooMany(FrameItems {
                bundles: MAX_GLOBAL_FRAME_ITEMS + 1,
                requests: 0,
                openings: 0,
            })),
            "GLOBAL-BLOCK-PAST-ITEMS: a block of bundles past the limit was admitted"
        );
        assert_eq!(
            admit_global_block("test", &within[..within.len() - 1], String::new),
            Err(FrameRefusal::Malformed)
        );
        assert_eq!(
            refused_here(),
            before + 3,
            "a malformed block is not logged"
        );
    }

    /// A frame carrying `request` as its only request.
    fn frame_with(request: Request) -> AppShardFrame {
        AppShardFrame {
            requests: vec![MessageBundle {
                requests: vec![MessageRequest {
                    request: Some(request),
                    timestamp: 0,
                }],
                timestamp: 5,
            }],
            ..Default::default()
        }
    }

    /// A confirmation carrying `leaf_roots`.
    fn confirm(leaf_roots: Vec<ConfirmLeafRoots>) -> Request {
        Request::Confirm(ProverConfirm {
            leaf_roots,
            ..Default::default()
        })
    }

    /// A kick whose traversal proof carries `sub_proofs`.
    fn kick(sub_proofs: Vec<TraversalSubProof>) -> Request {
        Request::Kick(ProverKick {
            traversal_proof: Some(TraversalProof {
                sub_proofs,
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    /// Frames each filling one repeated field, nested ones above all, with
    /// `n` of its cheapest elements (empty ones), within the item and
    /// opening bounds; by field.
    fn nested_shapes(n: usize) -> Vec<(&'static str, AppShardFrame)> {
        let entry = |prefix: Vec<u32>| LeafRootEntry {
            prefix,
            ..Default::default()
        };
        let roots = |entries: Vec<LeafRootEntry>| ConfirmLeafRoots {
            entries,
            ..Default::default()
        };
        let paths = |paths: Vec<Path>| TraversalSubProof {
            paths,
            ..Default::default()
        };
        vec![
            (
                "header.state_roots",
                AppShardFrame {
                    header: Some(FrameHeader {
                        state_roots: vec![Vec::new(); n],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
            (
                "openings.path_commits",
                AppShardFrame {
                    storage_attestation: Some(StorageAttestation {
                        openings: vec![StorageOpening {
                            path_commits: vec![Vec::new(); n],
                            ..Default::default()
                        }],
                    }),
                    ..Default::default()
                },
            ),
            (
                "bundle.requests",
                AppShardFrame {
                    requests: vec![MessageBundle {
                        requests: vec![MessageRequest::default(); n.min(MAX_APP_FRAME_ITEMS - 1)],
                        timestamp: 5,
                    }],
                    ..Default::default()
                },
            ),
            (
                "join.filters",
                frame_with(Request::Join(ProverJoin {
                    filters: vec![Vec::new(); n],
                    ..Default::default()
                })),
            ),
            (
                "join.merge_targets",
                frame_with(Request::Join(ProverJoin {
                    merge_targets: vec![SeniorityMerge::default(); n],
                    ..Default::default()
                })),
            ),
            (
                "seniority.merge_targets",
                frame_with(Request::SeniorityMerge(ProverSeniorityMerge {
                    merge_targets: vec![SeniorityMerge::default(); n],
                    ..Default::default()
                })),
            ),
            (
                "confirm.leaf_roots",
                frame_with(confirm(vec![ConfirmLeafRoots::default(); n])),
            ),
            (
                "leaf_roots.entries",
                frame_with(confirm(vec![roots(vec![LeafRootEntry::default(); n])])),
            ),
            (
                "leaf_roots(1_entry)",
                frame_with(confirm(vec![roots(vec![LeafRootEntry::default()]); n])),
            ),
            (
                "entries.prefix",
                frame_with(confirm(vec![roots(vec![entry(vec![0; n])])])),
            ),
            (
                "entries(1_prefix)",
                frame_with(confirm(vec![roots(vec![entry(vec![0]); n])])),
            ),
            (
                "kick.sub_proofs",
                frame_with(kick(vec![TraversalSubProof::default(); n])),
            ),
            (
                "sub_proofs.paths",
                frame_with(kick(vec![paths(vec![Path::default(); n])])),
            ),
            (
                "paths.indices",
                frame_with(kick(vec![paths(vec![Path {
                    indices: vec![0; n],
                }])])),
            ),
            (
                "execute.operations",
                frame_with(Request::CodeExecute(CodeExecute {
                    execute_operations: vec![ExecuteOperation::default(); n],
                    ..Default::default()
                })),
            ),
            (
                "finalize.results",
                frame_with(Request::CodeFinalize(CodeFinalize {
                    results: vec![ExecutionResult::default(); n],
                    ..Default::default()
                })),
            ),
            (
                "finalize.state_changes",
                frame_with(Request::CodeFinalize(CodeFinalize {
                    state_changes: vec![StateTransition::default(); n],
                    ..Default::default()
                })),
            ),
            (
                "deploy.input_types",
                frame_with(Request::CodeDeploy(CodeDeployment {
                    input_types: vec![String::new(); n],
                    ..Default::default()
                })),
            ),
            (
                "split.proposed_shards",
                frame_with(Request::ShardSplit(ShardSplit {
                    proposed_shards: vec![Vec::new(); n],
                    ..Default::default()
                })),
            ),
        ]
    }

    /// The heap decoding `data` takes at its most, on this thread.
    fn decode_heap(data: &[u8]) -> u64 {
        let (decoded, heap) = peak_by(|| <AppShardFrame as prost::Message>::decode(data).map(drop));
        assert!(decoded.is_ok());
        u64::try_from(heap).unwrap()
    }

    /// What each nested repeated field decodes to per byte of the frame,
    /// filled with 65,536 empty elements and with one more (where its
    /// `Vec` doubles). A figure for the record; it bounds nothing.
    #[test]
    fn measures_what_nested_fields_decode_to() {
        let mut ratios: Vec<(&str, Vec<f64>)> = Vec::new();
        for (round, n) in [1 << 16, (1 << 16) + 1].into_iter().enumerate() {
            for (at, (field, frame)) in nested_shapes(n).into_iter().enumerate() {
                let data = prost::Message::encode_to_vec(&frame);
                drop(frame);
                let heap = decode_heap(&data);
                println!(
                    "DECODE-DETAIL field={field} elements={n} wire={} heap={heap}",
                    data.len()
                );
                if round == 0 {
                    ratios.push((field, Vec::new()));
                }
                ratios[at].1.push(heap as f64 / data.len() as f64);
            }
        }
        // At most eight lines of 300 characters reach the record.
        println!("DECODE-AMPLIFICATION heap per frame byte, 65,536 / 65,537 elements:");
        let mut line = String::new();
        for (field, ratio) in &ratios {
            line.push_str(&format!(" {field}={:.1}/{:.1}", ratio[0], ratio[1]));
            if line.len() > 220 {
                println!("DECODE-AMPLIFICATION{line}");
                line.clear();
            }
        }
        if !line.is_empty() {
            println!("DECODE-AMPLIFICATION{line}");
        }
        let (field, worst) = ratios
            .iter()
            .map(|(field, ratio)| (*field, ratio[0].max(ratio[1])))
            .fold(
                ("", 0.0),
                |worst, next| if next.1 > worst.1 { next } else { worst },
            );
        println!(
            "DECODE-AMPLIFICATION worst {field}: {worst:.1} bytes a frame byte, \
             a 16 MiB frame decoding to {:.0} MiB",
            worst * 16.0
        );
    }

    /// A frame within the item and opening bounds whose one request
    /// carries 524,288 leaf roots of one empty entry each: four bytes of
    /// the frame an element, which decode to a 48-byte slot and a `Vec` of
    /// four 56-byte entries. Refused before it is decoded.
    #[test]
    fn a_frame_decoding_far_past_its_bytes_is_refused_unread() {
        let frame = frame_with(confirm(vec![
            ConfirmLeafRoots {
                entries: vec![LeafRootEntry::default()],
                ..Default::default()
            };
            1 << 19
        ]));
        let data = prost::Message::encode_to_vec(&frame);
        drop(frame);
        let heap = decode_heap(&data);
        assert!(heap > 64 << 20, "{} bytes decoded to {heap}", data.len());
        // The walk's own state is set up before the measurement.
        let _ = check_frame(&[]);
        let before = refused_here();
        let (admitted, held) = peak_by(|| decode_frame("test", &data).is_some());
        assert!(
            !admitted,
            "NESTED-BOUND: a frame of {} bytes decoding to {heap} was admitted",
            data.len()
        );
        assert_eq!(refused_here(), before + 1);
        assert!(
            held < 1 << 20,
            "NESTED-BOUND: refusing it held {held} bytes"
        );
    }

    /// The heap the walk counts for each nested field's frame is at least
    /// what its decode takes, and not far past it: at a `Vec`'s first
    /// element, its fourth and fifth, and past a doubling.
    #[test]
    fn the_counted_heap_bounds_what_each_nested_field_decodes_to() {
        for n in [1, 4, 5, 1_000, 4_097] {
            for (field, frame) in nested_shapes(n) {
                let data = prost::Message::encode_to_vec(&frame);
                let counted = APP_FRAME_COST.bytes(&data, u64::MAX).unwrap();
                let heap = decode_heap(&data);
                assert!(
                    heap <= counted,
                    "COST-BOUND: {field}, {n} elements, decoded to {heap} bytes, counted {counted}"
                );
                assert!(
                    counted <= 3 * heap + (64 << 10),
                    "COST-TIGHT: {field}, {n} elements, counted {counted} bytes for {heap}"
                );
            }
        }
    }

    /// A frame of the requests and openings nodes write, at
    /// [`MAX_APP_FRAME_ITEMS`] and [`MAX_APP_FRAME_OPENINGS`], filled to
    /// the transport's 16 MiB with a storage proof: admitted, and decoded.
    #[test]
    fn admits_an_honest_frame_at_every_bound() {
        let signature = || {
            Some(quil_types::proto::keys::Bls48581AddressedSignature {
                signature: vec![1; 74],
                address: vec![2; 32],
            })
        };
        let confirmation = MessageRequest {
            request: Some(Request::Confirm(ProverConfirm {
                frame_number: 9,
                public_key_signature_bls48581: signature(),
                filters: vec![vec![3; 35]],
                leaf_roots: vec![ConfirmLeafRoots {
                    filter: vec![3; 35],
                    entries: vec![
                        LeafRootEntry {
                            prefix: vec![1, 2, 3],
                            leaf_root: vec![4; 74],
                            num_blocks: 64,
                        };
                        2
                    ],
                }],
                ..Default::default()
            })),
            timestamp: 1,
        };
        let opening = StorageOpening {
            shard_id: vec![5; 35],
            epoch: 3,
            member_id: vec![6; 32],
            query: 1,
            leaf_root: vec![4; 74],
            num_blocks: 64,
            path_commits: vec![vec![7; 74]; 3],
            path_proofs: vec![vec![8; 74]; 3],
            commitment: vec![9; 74],
            value: vec![10; 32],
            proof: vec![11; 74],
        };
        let mut requests = vec![confirmation; MAX_APP_FRAME_ITEMS - 2];
        requests.push(MessageRequest {
            request: Some(Request::StorageEpochProof(Vec::new())),
            timestamp: 1,
        });
        let mut frame = AppShardFrame {
            header: Some(FrameHeader {
                address: vec![7; 32],
                frame_number: 9,
                output: vec![12; 516],
                state_roots: vec![vec![1; 74]; 4],
                prover: vec![13; 32],
                ..Default::default()
            }),
            requests: vec![MessageBundle {
                requests,
                timestamp: 5,
            }],
            storage_attestation: Some(StorageAttestation {
                openings: vec![opening; MAX_APP_FRAME_OPENINGS],
            }),
        };
        // The proof fills the frame to 64 KiB under the transport's 16 MiB.
        let room = (16 << 20) - (64 << 10) - prost::Message::encoded_len(&frame) - 8;
        if let Some(Request::StorageEpochProof(proof)) =
            &mut frame.requests[0].requests[MAX_APP_FRAME_ITEMS - 2].request
        {
            *proof = vec![14; room];
        }
        let data = prost::Message::encode_to_vec(&frame);
        drop(frame);
        assert!(data.len() <= 16 << 20, "{}", data.len());
        assert!(data.len() > (16 << 20) - (128 << 10), "{}", data.len());
        let _ = check_frame(&[]);
        let walked = Instant::now();
        let items = check_frame(&data);
        let walked = walked.elapsed();
        assert_eq!(
            items.map(|items| (items.total(), items.openings)),
            Ok((MAX_APP_FRAME_ITEMS, MAX_APP_FRAME_OPENINGS)),
            "HONEST-REFUSED: a frame of {} bytes at every bound",
            data.len()
        );
        let counted = APP_FRAME_COST.bytes(&data, u64::MAX).unwrap();
        let decoded = Instant::now();
        let heap = decode_heap(&data);
        let decoded = decoded.elapsed();
        // Times of a test build beside other tests: their ratio, roughly.
        println!(
            "HONEST-FRAME wire={} counted={counted} heap={heap} limit={MAX_APP_FRAME_DECODED} \
             walk_ms={} decode_ms={}",
            data.len(),
            walked.as_millis(),
            decoded.as_millis()
        );
        assert!(
            heap <= counted,
            "COST-BOUND: decoded to {heap}, counted {counted}"
        );
        let before = refused_here();
        assert!(decode_frame("test", &data).is_some());
        assert_eq!(refused_here(), before);
    }

    /// A frame of the most leaf roots of one empty entry each the bound
    /// admits is admitted and decodes; one root more is refused unread,
    /// with what was counted.
    #[test]
    fn refuses_a_frame_one_root_past_the_decoded_bound() {
        let frame = |roots: usize| {
            prost::Message::encode_to_vec(&frame_with(confirm(vec![
                ConfirmLeafRoots {
                    entries: vec![LeafRootEntry::default()],
                    ..Default::default()
                };
                roots
            ])))
        };
        let mut low = 1;
        let mut high = 1 << 19;
        // The most roots a frame admitted carries.
        while high - low > 1 {
            let mid = (low + high) / 2;
            if check_frame(&frame(mid)).is_ok() {
                low = mid;
            } else {
                high = mid;
            }
        }
        let at = APP_FRAME_COST.bytes(&frame(low), u64::MAX).unwrap();
        assert!(at <= MAX_APP_FRAME_DECODED);
        let past = frame(high);
        let counted = APP_FRAME_COST.bytes(&past, u64::MAX).unwrap();
        assert!(counted > MAX_APP_FRAME_DECODED);
        match check_frame(&past) {
            Err(FrameRefusal::TooLarge { items, decoded }) => {
                assert_eq!((items.bundles, items.requests), (1, 1));
                assert!(decoded > MAX_APP_FRAME_DECODED && decoded <= counted);
            }
            other => panic!("DECODED-BOUND: {other:?}"),
        }
        let before = refused_here();
        assert!(decode_frame("test", &past).is_none());
        assert_eq!(refused_here(), before + 1);
        assert!(decode_frame("test", &frame(low)).is_some());
        assert_eq!(refused_here(), before + 1);
    }
}
