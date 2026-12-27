//! Global authorization for committee changes, splits and merges.
//!
//! Records live in the authenticated GLOBAL hypergraph, not a local journal or
//! shard-store side table. Scheduling is an internal global-execution operation:
//! network messages may supply closing certificates, but cannot choose successor
//! members, checkpoints or generations. Runtime scheduling and source sealing
//! must be installed before this protocol can replace legacy committee rebuilds.

use crate::global_schema::GLOBAL_INTRINSIC_ADDRESS;
use crate::hypergraph_state::{vertex_adds_discriminator, HypergraphState};
use num_bigint::BigInt;
use quil_cw_consensus::handoff::{
    put_bytes, verify_seal_with, Checkpoint, Cursor, Seal, Session, MAX_FILTER_BYTES, MAX_MEMBERS,
    MAX_RECORD_BYTES,
};
use quil_types::error::{QuilError, Result};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use std::sync::Arc;

pub const TYPE_COMMITTEE_HANDOFF: u32 = 0x0321;
/// A session's notarize votes as evidence of its members' presence
/// ([`presence::PresenceReport`]).
pub const TYPE_PRESENCE_REPORT: u32 = 0x0322;
pub const MAX_TRANSITION_SHARDS: usize = 512;

/// Second leaf of every authorization vertex. The records share the global
/// prover shard with prover and allocation vertices (which carry a type-hash
/// leaf instead), so whole-shard maintenance can tell them apart.
const RECORD_MARKER: &[u8] = b"quil/global/app-handoff/record/v1";

/// Whether a raw vertex blob from the global prover shard is one of this
/// module's authorization records. A whole-shard wipe/rebuild (the flag-day
/// prover-tree reset) must carry these across: losing them would strand every
/// managed application between an unverifiable history and no successor.
pub fn is_record_blob(blob: &[u8]) -> bool {
    let mut tree = quil_tries::VectorCommitmentTree::new();
    let Ok(root) = quil_tries::deserialize_go_tree(blob) else {
        return false;
    };
    tree.root = root;
    tree.get(&[1]).is_some_and(|marker| marker == RECORD_MARKER)
}

fn invalid(message: &str) -> QuilError {
    QuilError::InvalidArgument(format!("global committee handoff: {message}"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredCommittee {
    pub filter: Vec<u8>,
    pub members: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub committee: DesiredCommittee,
    pub generation: u64,
    /// The last session of this exact filter, even if the filter was retired.
    pub previous: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub frame: u64,
    pub sources: Vec<Session>,
    /// Source-side shard ranges on which no committee ever formed. They have no
    /// consensus history to seal; they only complete the covered range. A deep
    /// split registers such shards (the co-path "spine") beside its two leaves.
    pub vacant: Vec<Vec<u8>>,
    /// A target with no members is likewise authorized as a range only: no
    /// session is created for it, and it receives an ordinary first session
    /// once provers become eligible there.
    pub targets: Vec<Target>,
}

impl Request {
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        if self.sources.is_empty()
            || self.targets.is_empty()
            || self.sources.len() > MAX_TRANSITION_SHARDS
            || self.targets.len() > MAX_TRANSITION_SHARDS
        {
            return Err(invalid("invalid source/target count"));
        }
        let mut out = b"QHRQ\x01".to_vec();
        out.extend_from_slice(&self.frame.to_be_bytes());
        out.extend_from_slice(&(self.sources.len() as u32).to_be_bytes());
        for source in &self.sources {
            put_bytes(&mut out, &source.encode()?)?;
            if out.len() > MAX_RECORD_BYTES {
                return Err(invalid("request exceeds size limit"));
            }
        }
        out.extend_from_slice(&(self.targets.len() as u32).to_be_bytes());
        for target in &self.targets {
            put_bytes(&mut out, &target.committee.filter)?;
            out.extend_from_slice(&target.generation.to_be_bytes());
            out.push(u8::from(target.previous.is_some()));
            if let Some(id) = target.previous {
                out.extend_from_slice(&id);
            }
            out.extend_from_slice(&(target.committee.members.len() as u32).to_be_bytes());
            for key in &target.committee.members {
                put_bytes(&mut out, key)?;
            }
            if out.len() > MAX_RECORD_BYTES {
                return Err(invalid("request exceeds size limit"));
            }
        }
        out.extend_from_slice(&(self.vacant.len() as u32).to_be_bytes());
        for filter in &self.vacant {
            put_bytes(&mut out, filter)?;
        }
        if out.len() > MAX_RECORD_BYTES {
            return Err(invalid("request exceeds size limit"));
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut c = Cursor::new(bytes)?;
        c.magic(b"QHRQ\x01")?;
        let frame = c.u64()?;
        let n = c.count(MAX_TRANSITION_SHARDS, 4)?;
        let mut sources = Vec::with_capacity(n);
        for _ in 0..n {
            sources.push(Session::decode(&c.bytes(MAX_RECORD_BYTES)?)?);
        }
        let n = c.count(MAX_TRANSITION_SHARDS, 17)?;
        let mut targets = Vec::with_capacity(n);
        for _ in 0..n {
            let filter = c.bytes(MAX_FILTER_BYTES)?;
            let generation = c.u64()?;
            let previous = match c.array::<1>()?[0] {
                0 => None,
                1 => Some(c.array()?),
                _ => return Err(invalid("invalid previous-session flag")),
            };
            let n = c.count(MAX_MEMBERS, 4 + quil_crypto::FALCON_PUBLIC_KEY_LEN)?;
            let mut members = Vec::with_capacity(n);
            for _ in 0..n {
                members.push(c.bytes(quil_crypto::FALCON_PUBLIC_KEY_LEN)?);
            }
            targets.push(Target {
                committee: DesiredCommittee { filter, members },
                generation,
                previous,
            });
        }
        let n = c.count(MAX_TRANSITION_SHARDS, 4 + 32)?;
        let mut vacant = Vec::with_capacity(n);
        for _ in 0..n {
            vacant.push(c.bytes(MAX_FILTER_BYTES)?);
        }
        c.finish()?;
        let request = Self {
            frame,
            sources,
            vacant,
            targets,
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<()> {
        if self.frame == 0
            || self.sources.is_empty()
            || self.targets.is_empty()
            || self.sources.len() > MAX_TRANSITION_SHARDS
            || self.targets.len() > MAX_TRANSITION_SHARDS
            || self.vacant.len() > MAX_TRANSITION_SHARDS
            || self.vacant.windows(2).any(|p| p[0] >= p[1])
            || self.targets.iter().all(|t| t.committee.members.is_empty())
            || self.sources.windows(2).any(|p| p[0].filter >= p[1].filter)
            || self
                .targets
                .windows(2)
                .any(|p| p[0].committee.filter >= p[1].committee.filter)
        {
            return Err(invalid("noncanonical transition"));
        }
        let chain = self.sources[0].chain_id;
        for source in &self.sources {
            source.validate()?;
            if source.chain_id != chain {
                return Err(invalid("sources belong to different chains"));
            }
        }
        for target in &self.targets {
            if target.generation == 0 {
                return Err(invalid("successor generation cannot be zero"));
            }
            if target.committee.members.is_empty() {
                if !(32..=MAX_FILTER_BYTES).contains(&target.committee.filter.len()) {
                    return Err(invalid("invalid vacant target filter"));
                }
                continue;
            }
            Session {
                chain_id: chain,
                filter: target.committee.filter.clone(),
                generation: target.generation,
                genesis: [0; 32],
                base_frame: 0,
                authorization: [0; 32],
                members: target.committee.members.clone(),
            }
            .validate()?;
        }
        let old: Vec<_> = self
            .sources
            .iter()
            .map(|s| s.filter.clone())
            .chain(self.vacant.iter().cloned())
            .collect();
        let new: Vec<_> = self
            .targets
            .iter()
            .map(|s| s.committee.filter.clone())
            .collect();
        if partition(&old)? != partition(&new)? {
            return Err(invalid("transition changes its covered address range"));
        }
        Ok(())
    }

    pub fn id(&self) -> Result<[u8; 32]> {
        self.validate()?;
        Ok(Sha256::digest(self.encode()?).into())
    }
}

/// Reduce adjacent siblings to their parent to compare prefix-free partitions
/// by the ranges they cover, rather than their number of shards or encoding.
fn partition(filters: &[Vec<u8>]) -> Result<([u8; 32], BTreeSet<Vec<bool>>)> {
    let app: [u8; 32] = filters
        .first()
        .and_then(|f| f.get(..32))
        .ok_or_else(|| invalid("empty partition"))?
        .try_into()
        .unwrap();
    let mut paths = BTreeSet::new();
    for filter in filters {
        if filter.get(..32) != Some(app.as_slice()) {
            return Err(invalid("transition spans applications"));
        }
        if filter.len() == 33 && filter[32] >= 64 {
            return Err(invalid("legacy shard index exceeds the 64-way grid"));
        }
        let (_, path) = quil_forest::decode_shard_filter_or_root(filter, 32)
            .ok_or_else(|| invalid("invalid shard filter"))?;
        if path.len() > 256 || !paths.insert(path) {
            return Err(invalid("duplicate shard range"));
        }
    }
    let ordered: Vec<_> = paths.iter().collect();
    if ordered.windows(2).any(|pair| pair[1].starts_with(pair[0])) {
        return Err(invalid("overlapping shard ranges"));
    }
    loop {
        let pair = paths.iter().find_map(|path| {
            if path.last() != Some(&false) {
                return None;
            }
            let mut sibling = path.clone();
            *sibling.last_mut().unwrap() = true;
            paths.contains(&sibling).then(|| (path.clone(), sibling))
        });
        let Some((mut left, right)) = pair else {
            break;
        };
        paths.remove(&left);
        paths.remove(&right);
        left.pop();
        paths.insert(left);
    }
    Ok((app, paths))
}

/// The only network operation: supply an old-session Simplex finalization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateSubmission {
    pub seal: Seal,
    pub certificate: Vec<u8>,
}
impl CertificateSubmission {
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>> {
        let mut out = TYPE_COMMITTEE_HANDOFF.to_be_bytes().to_vec();
        put_bytes(&mut out, &self.seal.encode())?;
        put_bytes(&mut out, &self.certificate)?;
        if out.len() > MAX_RECORD_BYTES {
            return Err(invalid("certificate submission exceeds size limit"));
        }
        Ok(out)
    }
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let mut c = Cursor::new(bytes)?;
        c.magic(&TYPE_COMMITTEE_HANDOFF.to_be_bytes())?;
        let seal = Seal::decode(&c.bytes(MAX_RECORD_BYTES)?)?;
        let certificate = c.bytes(MAX_RECORD_BYTES)?;
        c.finish()?;
        Ok(Self { seal, certificate })
    }
}

/// Headers a seal submission may carry: its source's app frames from the one
/// after GLOBAL's executed tip through the sealed checkpoint.
pub const MAX_DRAIN_HEADERS: usize = 8;

/// A closing certificate and the drain headers GLOBAL needs to accept it.
///
/// A seal is accepted only once GLOBAL has executed its source through the
/// sealed checkpoint. A running session's frames are carried by later ones
/// when a header misses its lockstep window, but a sealed session produces no
/// later frame: if its last headers miss their window GLOBAL never executes
/// them, the seal is refused until the fence (#699). The seal therefore brings
/// them: canonical app frame headers (`frame_header::FrameHeader` bytes) of the
/// source, consecutive, from GLOBAL's executed tip + 1 through the checkpoint.
/// GLOBAL executes them outside the window, without storage audit or rewards,
/// from [`seal_drain_frame`].
///
/// Encoding: a [`CertificateSubmission`], then, when there are drain headers,
/// `count(u8) ‖ count × bytes`. Without them the bytes are exactly a
/// [`CertificateSubmission`]'s, which is what GLOBAL records.
///
/// More missing frames than one submission carries: from
/// [`seal_recovery_frame`] a submission may carry exactly
/// [`MAX_DRAIN_HEADERS`] headers ending below the checkpoint (a partial
/// drain). GLOBAL executes them, advancing the source's tip, and leaves the
/// seal for a later submission whose headers reach the checkpoint. Before it,
/// a source more than eight frames behind could only be fenced at its tip,
/// discarding certified frames (a live shard: checkpoint 575, executed 566).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealSubmission {
    pub submission: CertificateSubmission,
    pub drain: Vec<Vec<u8>>,
}

/// A [`SealSubmission`]'s seal, certificate and drain headers, borrowed.
type SealParts<'a> = (Seal, &'a [u8], Vec<&'a [u8]>);

impl SealSubmission {
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>> {
        let mut out = self.submission.to_canonical_bytes()?;
        if !self.drain.is_empty() {
            if self.drain.len() > MAX_DRAIN_HEADERS {
                return Err(invalid("too many drain headers"));
            }
            out.push(self.drain.len() as u8);
            for header in &self.drain {
                put_bytes(&mut out, header)?;
            }
        }
        if out.len() > MAX_RECORD_BYTES {
            return Err(invalid("certificate submission exceeds size limit"));
        }
        Ok(out)
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let (seal, certificate, drain) = Self::parse(bytes)?;
        Ok(Self {
            submission: CertificateSubmission {
                seal,
                certificate: certificate.to_vec(),
            },
            drain: drain.into_iter().map(<[u8]>::to_vec).collect(),
        })
    }

    /// Refuses exactly what [`Self::from_canonical_bytes`] refuses, copying
    /// neither the certificate nor a drain header.
    pub fn check_canonical_bytes(bytes: &[u8]) -> Result<()> {
        Self::parse(bytes).map(|_| ())
    }

    fn parse(bytes: &[u8]) -> Result<SealParts<'_>> {
        let mut c = Cursor::new(bytes)?;
        c.magic(&TYPE_COMMITTEE_HANDOFF.to_be_bytes())?;
        let seal = Seal::decode(c.slice(MAX_RECORD_BYTES)?)?;
        let certificate = c.slice(MAX_RECORD_BYTES)?;
        let mut drain = Vec::new();
        if !c.is_finished() {
            let count = usize::from(c.u8()?);
            if count == 0 || count > MAX_DRAIN_HEADERS {
                return Err(invalid("drain header count out of range"));
            }
            for _ in 0..count {
                drain.push(c.slice(MAX_RECORD_BYTES)?);
            }
        }
        c.finish()?;
        Ok((seal, certificate, drain))
    }
}

/// Log a seal submission GLOBAL refused, once per seal until its reason
/// changes or five minutes pass: every closing member resubmits about once a
/// minute, and the refusal was otherwise invisible (#699). `executed` is the
/// source frame GLOBAL has executed through. A stale copy of a partial drain
/// is no failure: it is counted in a summary instead ([`superseded`]).
pub fn note_refused_seal(
    frame: u64,
    sealed: &SealSubmission,
    executed: Option<u64>,
    error: &QuilError,
) {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};
    use std::time::{Duration, Instant};
    type Logged = HashMap<([u8; 32], [u8; 32]), (Instant, String)>;
    static LOGGED: LazyLock<Mutex<Logged>> = LazyLock::new(|| Mutex::new(HashMap::new()));
    const QUIET: Duration = Duration::from_secs(300);
    let seal = &sealed.submission.seal;
    // A stale copy of a partial drain is counted, not logged per seal.
    if superseded::is_superseded_copy(error) {
        let last = sealed
            .drain
            .last()
            .and_then(|bytes| super::frame_header::FrameHeader::from_canonical_bytes(bytes).ok());
        if let (Some(last), Some(executed)) = (last, executed) {
            superseded::note(
                frame,
                &last.address,
                seal.session,
                executed,
                last.frame_number,
            );
            return;
        }
    }
    let reason = error.to_string();
    let now = Instant::now();
    {
        let Ok(mut logged) = LOGGED.lock() else {
            return;
        };
        logged.retain(|_, (at, _)| now.duration_since(*at) < QUIET);
        let key = (seal.session, seal.request);
        if logged
            .get(&key)
            .is_some_and(|(_, previous)| *previous == reason)
        {
            return;
        }
        logged.insert(key, (now, reason.clone()));
    }
    tracing::info!(
        frame,
        session = %hex::encode(seal.session),
        request = %hex::encode(seal.request),
        checkpoint = seal.checkpoint.frame,
        global_executed = ?executed,
        drain_headers = sealed.drain.len(),
        drain_active = frame >= seal_drain_frame(),
        error = %reason,
        "committee handoff: seal submission refused",
    );
}

/// From this GLOBAL frame a seal submission may carry drain headers
/// ([`SealSubmission`]); before it one that does is refused, as an older
/// build would. Consensus-affecting for GLOBAL. Fixed on mainnet;
/// `QUIL_SEAL_DRAIN_FRAME` elsewhere, never by default.
pub const MAINNET_SEAL_DRAIN_FRAME: u64 = 865_440;

static SEAL_DRAIN_FRAME: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static SEAL_DRAIN_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn seal_drain_frame_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_SEAL_DRAIN_FRAME;
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's seal drain frame from its network, and return it.
/// Called at startup before any frame is processed; the first call decides.
pub fn init_seal_drain_frame(network: u8) -> u64 {
    init_drain_anchor_floor(network);
    init_drain_anchor_raise(network);
    *SEAL_DRAIN_FRAME.get_or_init(|| {
        seal_drain_frame_for(
            network,
            std::env::var("QUIL_SEAL_DRAIN_FRAME").ok().as_deref(),
        )
    })
}

pub fn seal_drain_frame() -> u64 {
    if let Some(frame) = SEAL_DRAIN_OVERRIDE.with(|cell| cell.get()) {
        return frame;
    }
    *SEAL_DRAIN_FRAME.get_or_init(|| {
        std::env::var("QUIL_SEAL_DRAIN_FRAME")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(u64::MAX)
    })
}

/// Set the seal drain frame for the calling thread only (tests).
pub fn set_seal_drain_frame_for_thread(frame: Option<u64>) {
    SEAL_DRAIN_OVERRIDE.with(|cell| cell.set(frame));
}

/// The oldest GLOBAL frame a mainnet seal's drain header may name as its
/// anchor (`seal_drain`): the 2.1 genesis
/// (`token_intrinsic::constants::FRAME_2_1_CUTOVER`), below which no node
/// holds a GLOBAL frame. A drain header missed its window, so no window
/// bounds its anchor, and its output check reads that frame: one below
/// every node's history is unavailable everywhere, for ever.
pub const MAINNET_DRAIN_ANCHOR_FLOOR: u64 = 244_200;

static DRAIN_ANCHOR_FLOOR: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

/// Other networks hold their GLOBAL history from frame 1, or from
/// `QUIL_SEAL_DRAIN_ANCHOR_FLOOR`, the same on every node of the network.
fn drain_anchor_floor_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_DRAIN_ANCHOR_FLOOR;
    }
    setting
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(1)
        .max(1)
}

fn init_drain_anchor_floor(network: u8) {
    DRAIN_ANCHOR_FLOOR.get_or_init(|| {
        drain_anchor_floor_for(
            network,
            std::env::var("QUIL_SEAL_DRAIN_ANCHOR_FLOOR")
                .ok()
                .as_deref(),
        )
    });
}

/// The oldest GLOBAL frame a seal's drain header may name as its anchor,
/// fixed with the seal drain frame at startup ([`init_seal_drain_frame`]).
pub fn drain_anchor_floor() -> u64 {
    *DRAIN_ANCHOR_FLOOR.get_or_init(|| {
        drain_anchor_floor_for(
            1,
            std::env::var("QUIL_SEAL_DRAIN_ANCHOR_FLOOR")
                .ok()
                .as_deref(),
        )
    })
}

/// From this GLOBAL frame a seal's drain header may name no anchor older than
/// [`MAINNET_DRAIN_ANCHOR_RAISED_FLOOR`]. The history above the 2.1 genesis
/// has holes, the same on every archive, which no peer can serve, so a drain
/// header anchored into one is unavailable everywhere, for ever, as one below
/// the genesis is. A floor above them needs this frame, unlike the one below
/// the genesis: an older build holding a frame under the raised floor accepts
/// a header its committee anchored there, and a raised build refuses it.
/// Consensus-affecting for GLOBAL, where only archives execute these headers:
/// every archive must run a build with it before the frame; regular nodes
/// follow GLOBAL state and need not. An older archive says nothing at the
/// frame, and differs only once a header it accepts and a raised one refuses
/// is packed, so all four must be on it first. Mainnet epoch 1489, about 4.5
/// days after it was proposed, decided by the longest merge, release and
/// archive restart times seen; a devnet crossed it first.
/// `QUIL_SEAL_DRAIN_ANCHOR_RAISE_FRAME` elsewhere, never by default.
pub const MAINNET_DRAIN_ANCHOR_RAISE_FRAME: Option<u64> = Some(1_072_080);

/// The oldest anchor from [`MAINNET_DRAIN_ANCHOR_RAISE_FRAME`] on: the frame
/// committee sessions begin. Drain headers are certified by a session, and a
/// committee anchors a frame 4 GLOBAL frames behind its head, so an honest
/// drain header names an older one only if its frame was made within 4 frames
/// of this one and has stayed undrained since. No first session made a frame
/// before [`quil_types::consensus::MAINNET_MEMBERSHIP_BOUNDARY_FRAME`], and
/// refusing such a header would cost its shard a fence, not a halt.
pub const MAINNET_DRAIN_ANCHOR_RAISED_FLOOR: u64 =
    quil_types::consensus::MAINNET_COMMITTEE_HANDOFF_FRAME;

static DRAIN_ANCHOR_RAISE: std::sync::OnceLock<(u64, u64)> = std::sync::OnceLock::new();

thread_local! {
    static DRAIN_ANCHOR_RAISE_OVERRIDE: std::cell::Cell<Option<(u64, u64)>> = const { std::cell::Cell::new(None) };
}

/// From which GLOBAL frame, and to which anchor, drain anchors are raised.
fn drain_anchor_raise_for(network: u8, frame: Option<&str>, floor: Option<&str>) -> (u64, u64) {
    if network == 0 {
        return (
            MAINNET_DRAIN_ANCHOR_RAISE_FRAME.unwrap_or(u64::MAX),
            MAINNET_DRAIN_ANCHOR_RAISED_FLOOR,
        );
    }
    let parse = |setting: Option<&str>| setting.and_then(|value| value.parse::<u64>().ok());
    (parse(frame).unwrap_or(u64::MAX), parse(floor).unwrap_or(0))
}

fn drain_anchor_raise_from_env(network: u8) -> (u64, u64) {
    drain_anchor_raise_for(
        network,
        std::env::var("QUIL_SEAL_DRAIN_ANCHOR_RAISE_FRAME")
            .ok()
            .as_deref(),
        std::env::var("QUIL_SEAL_DRAIN_ANCHOR_RAISED_FLOOR_FRAME")
            .ok()
            .as_deref(),
    )
}

fn init_drain_anchor_raise(network: u8) {
    DRAIN_ANCHOR_RAISE.get_or_init(|| drain_anchor_raise_from_env(network));
}

/// `history`, or the raised floor from the raise's frame on.
fn drain_anchor_floor_at_for(frame_number: u64, raise: (u64, u64), history: u64) -> u64 {
    if frame_number >= raise.0 {
        history.max(raise.1)
    } else {
        history
    }
}

/// From which GLOBAL frame, and to which anchor, drain anchors are raised:
/// fixed with the seal drain frame at startup; `u64::MAX` when never.
pub fn drain_anchor_raise() -> (u64, u64) {
    DRAIN_ANCHOR_RAISE_OVERRIDE
        .with(|cell| cell.get())
        .unwrap_or_else(|| *DRAIN_ANCHOR_RAISE.get_or_init(|| drain_anchor_raise_from_env(1)))
}

/// The oldest GLOBAL frame a drain header checked at GLOBAL frame
/// `frame_number` may name as its anchor.
pub fn drain_anchor_floor_at(frame_number: u64) -> u64 {
    drain_anchor_floor_at_for(frame_number, drain_anchor_raise(), drain_anchor_floor())
}

/// Whether a drain header checked at GLOBAL frame `frame_number` must name an
/// anchor: from the raise's frame. Voters have refused frames naming none
/// since the required-anchor epoch, so this refuses no honest header, and an
/// older build executes one, so it takes the raise's frame.
pub fn drain_anchor_required_at(frame_number: u64) -> bool {
    frame_number >= drain_anchor_raise().0
}

/// Whether a drain header checked at GLOBAL frame `frame_number` may name
/// `anchor`: a frame before it, no older than [`drain_anchor_floor_at`], or
/// none (0) before [`drain_anchor_required_at`].
pub fn drain_anchor_admitted(frame_number: u64, anchor: u64) -> bool {
    (anchor == 0 && !drain_anchor_required_at(frame_number))
        || (drain_anchor_floor_at(frame_number)..frame_number).contains(&anchor)
}

/// What is wrong with another network's drain anchor settings: a mistyped one
/// would otherwise read as unset, and a run would report a false pass. Mainnet
/// ignores them.
fn drain_anchor_settings_problem(
    network: u8,
    floor: Option<&str>,
    raise: Option<&str>,
    raised: Option<&str>,
) -> Option<String> {
    if network == 0 {
        return None;
    }
    for (name, setting) in [
        ("QUIL_SEAL_DRAIN_ANCHOR_FLOOR", floor),
        ("QUIL_SEAL_DRAIN_ANCHOR_RAISE_FRAME", raise),
        ("QUIL_SEAL_DRAIN_ANCHOR_RAISED_FLOOR_FRAME", raised),
    ] {
        if setting.is_some_and(|value| value.parse::<u64>().is_err()) {
            return Some(format!("{name} is not a frame number"));
        }
    }
    (raise.is_some() != raised.is_some()).then(|| {
        "QUIL_SEAL_DRAIN_ANCHOR_RAISE_FRAME and QUIL_SEAL_DRAIN_ANCHOR_RAISED_FLOOR_FRAME are \
         set together"
            .to_string()
    })
}

/// Refuse this process's drain anchor settings when they are not usable.
pub fn check_drain_anchor_settings(network: u8) -> Result<()> {
    let setting = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
    match drain_anchor_settings_problem(
        network,
        setting("QUIL_SEAL_DRAIN_ANCHOR_FLOOR").as_deref(),
        setting("QUIL_SEAL_DRAIN_ANCHOR_RAISE_FRAME").as_deref(),
        setting("QUIL_SEAL_DRAIN_ANCHOR_RAISED_FLOOR_FRAME").as_deref(),
    ) {
        Some(problem) => Err(QuilError::InvalidArgument(problem)),
        None => Ok(()),
    }
}

/// Set the drain anchor raise, its frame and floor, for the calling thread
/// only (tests).
pub fn set_drain_anchor_raise_for_thread(raise: Option<(u64, u64)>) {
    DRAIN_ANCHOR_RAISE_OVERRIDE.with(|cell| cell.set(raise));
}

/// From this GLOBAL frame GLOBAL accepts two ways out of a stalled close,
/// both refused before it, as an older build would refuse them: a seal
/// submission carrying a partial drain ([`SealSubmission`]), and a re-seal of
/// a seal at the session base, whose checkpoint names the genesis at the
/// notarized seal's view instead of view zero
/// ([`quil_cw_consensus::handoff::verify_seal_with`]). Consensus-affecting
/// for GLOBAL: every archive and GLOBAL prover must run a build with it
/// before the frame. Mainnet: 875,520, an epoch boundary
/// (decided 2026-10-11); `QUIL_SEAL_RECOVERY_FRAME` elsewhere, never by
/// default.
pub const MAINNET_SEAL_RECOVERY_FRAME: Option<u64> = Some(875_520);

static SEAL_RECOVERY_FRAME: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static SEAL_RECOVERY_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn seal_recovery_frame_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_SEAL_RECOVERY_FRAME.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's seal recovery frame from its network, and return it.
/// Called at startup before any frame is processed; the first call decides.
pub fn init_seal_recovery_frame(network: u8) -> u64 {
    *SEAL_RECOVERY_FRAME.get_or_init(|| {
        seal_recovery_frame_for(
            network,
            std::env::var("QUIL_SEAL_RECOVERY_FRAME").ok().as_deref(),
        )
    })
}

pub fn seal_recovery_frame() -> u64 {
    if let Some(frame) = SEAL_RECOVERY_OVERRIDE.with(|cell| cell.get()) {
        return frame;
    }
    *SEAL_RECOVERY_FRAME.get_or_init(|| {
        std::env::var("QUIL_SEAL_RECOVERY_FRAME")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(u64::MAX)
    })
}

/// Set the seal recovery frame for the calling thread only (tests).
pub fn set_seal_recovery_frame_for_thread(frame: Option<u64>) {
    SEAL_RECOVERY_OVERRIDE.with(|cell| cell.set(frame));
}

/// From this GLOBAL frame a seal's drain may carry frames that have no
/// certificate of their own, authenticated by the seal's: its checkpoint
/// frame, and each frame below it that its child names as parent
/// (`seal_drain`). A seal built on a notarized checkpoint finalizes that
/// frame with no certificate of its own, so neither its proof nor a drain
/// could bring it to GLOBAL, and the seal was refused until the fence
/// (eight sessions, 2026-10-15). Consensus-affecting for GLOBAL: every
/// archive and GLOBAL prover must run a build with it before the frame.
/// Mainnet: 887,040, an epoch boundary (decided 2026-10-16);
/// `QUIL_SEAL_CHECKPOINT_DRAIN_FRAME` elsewhere, never by default.
pub const MAINNET_SEAL_CHECKPOINT_DRAIN_FRAME: Option<u64> = Some(887_040);

static SEAL_CHECKPOINT_DRAIN_FRAME: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static SEAL_CHECKPOINT_DRAIN_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn seal_checkpoint_drain_frame_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_SEAL_CHECKPOINT_DRAIN_FRAME.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's seal checkpoint drain frame from its network, and
/// return it. Called at startup before any frame is processed; the first
/// call decides.
pub fn init_seal_checkpoint_drain_frame(network: u8) -> u64 {
    *SEAL_CHECKPOINT_DRAIN_FRAME.get_or_init(|| {
        seal_checkpoint_drain_frame_for(
            network,
            std::env::var("QUIL_SEAL_CHECKPOINT_DRAIN_FRAME")
                .ok()
                .as_deref(),
        )
    })
}

pub fn seal_checkpoint_drain_frame() -> u64 {
    if let Some(frame) = SEAL_CHECKPOINT_DRAIN_OVERRIDE.with(|cell| cell.get()) {
        return frame;
    }
    *SEAL_CHECKPOINT_DRAIN_FRAME.get_or_init(|| {
        std::env::var("QUIL_SEAL_CHECKPOINT_DRAIN_FRAME")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(u64::MAX)
    })
}

/// Set the seal checkpoint drain frame for the calling thread only (tests).
pub fn set_seal_checkpoint_drain_frame_for_thread(frame: Option<u64>) {
    SEAL_CHECKPOINT_DRAIN_OVERRIDE.with(|cell| cell.set(frame));
}

/// From this GLOBAL frame a fence's membership successor takes the shard's
/// eligible provers at the fence instead of the committee its request fixed
/// four epochs earlier (`schedule::fence_stalled_sources`). That committee
/// had mostly moved on, so the successor could not reach quorum; and the
/// same pass found it unlike current eligibility and asked it to close at
/// once. It never sealed, was fenced again, and so on (2026-10-16, sixteen
/// sessions of one regular node). Consensus-affecting for GLOBAL: every
/// archive and GLOBAL prover must run a build with it before the frame.
/// Mainnet: 891,360, an epoch boundary (decided 2026-10-16);
/// `QUIL_FENCED_SUCCESSOR_ELIGIBILITY_FRAME` elsewhere, never by default.
pub const MAINNET_FENCED_SUCCESSOR_ELIGIBILITY_FRAME: Option<u64> = Some(891_360);

static FENCED_SUCCESSOR_ELIGIBILITY_FRAME: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static FENCED_SUCCESSOR_ELIGIBILITY_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn fenced_successor_eligibility_frame_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_FENCED_SUCCESSOR_ELIGIBILITY_FRAME.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's fenced successor eligibility frame from its network,
/// and return it. Called at startup before any frame is processed; the first
/// call decides.
pub fn init_fenced_successor_eligibility_frame(network: u8) -> u64 {
    *FENCED_SUCCESSOR_ELIGIBILITY_FRAME.get_or_init(|| {
        fenced_successor_eligibility_frame_for(
            network,
            std::env::var("QUIL_FENCED_SUCCESSOR_ELIGIBILITY_FRAME")
                .ok()
                .as_deref(),
        )
    })
}

pub fn fenced_successor_eligibility_frame() -> u64 {
    if let Some(frame) = FENCED_SUCCESSOR_ELIGIBILITY_OVERRIDE.with(|cell| cell.get()) {
        return frame;
    }
    *FENCED_SUCCESSOR_ELIGIBILITY_FRAME.get_or_init(|| {
        std::env::var("QUIL_FENCED_SUCCESSOR_ELIGIBILITY_FRAME")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(u64::MAX)
    })
}

/// Set the fenced successor eligibility frame for the calling thread only (tests).
pub fn set_fenced_successor_eligibility_frame_for_thread(frame: Option<u64>) {
    FENCED_SUCCESSOR_ELIGIBILITY_OVERRIDE.with(|cell| cell.set(frame));
}

/// From this GLOBAL frame GLOBAL validates presence reports
/// ([`presence::PresenceReport`]); before it every report is refused, as an
/// older build refuses it. An accepted report changes no state before the
/// [`presence_credit_frame`], but the operation is consensus-affecting all
/// the same: an older build decodes it as an empty request, so it computes
/// another requests root for any GLOBAL frame that carries one, and every
/// archive and GLOBAL prover must run a build with it before the frame.
/// From the same frame GLOBAL records the frame of each session's tip
/// advance ([`session_tip_frame`]; also from the signed-frame activation
/// frame, if earlier: [`tip_frame_recording_frame`]), which an older build
/// does not write either. Mainnet: 1,024,560, the first frame of epoch 1423,
/// which GLOBAL cannot reach before 2026-11-07 00:00 UTC even at ten seconds
/// a frame, with the [`presence_credit_frame`]; `QUIL_PRESENCE_REPORT_FRAME`
/// elsewhere, never by default.
pub const MAINNET_PRESENCE_REPORT_FRAME: Option<u64> = Some(1_024_560);

static PRESENCE_REPORT_FRAME: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static PRESENCE_REPORT_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn presence_report_frame_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_PRESENCE_REPORT_FRAME.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's presence report frame from its network, and return
/// it. Called at startup before any frame is processed; the first call
/// decides.
pub fn init_presence_report_frame(network: u8) -> u64 {
    *PRESENCE_REPORT_FRAME.get_or_init(|| {
        presence_report_frame_for(
            network,
            std::env::var("QUIL_PRESENCE_REPORT_FRAME").ok().as_deref(),
        )
    })
}

pub fn presence_report_frame() -> u64 {
    if let Some(frame) = PRESENCE_REPORT_OVERRIDE.with(|cell| cell.get()) {
        return frame;
    }
    *PRESENCE_REPORT_FRAME.get_or_init(|| {
        std::env::var("QUIL_PRESENCE_REPORT_FRAME")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(u64::MAX)
    })
}

/// Set the presence report frame for the calling thread only (tests).
pub fn set_presence_report_frame_for_thread(frame: Option<u64>) {
    PRESENCE_REPORT_OVERRIDE.with(|cell| cell.set(frame));
}

/// From this GLOBAL frame an accepted presence report is recorded
/// ([`presence::apply`]): the members whose notarize votes it carries are
/// marked present for its session and the inclusion frame's epoch, in a
/// record that reports only add to ([`presence::present`]), and each such
/// member's allocation on the session's filter is credited activity at the
/// vote's anchor frame. From it a report that marks no member not already
/// marked is refused. Reports themselves are accepted only from the
/// [`presence_report_frame`], which an older build may already have set:
/// it accepts a report and writes nothing, so this frame is a flag day of
/// its own. Consensus-affecting for GLOBAL: every archive and GLOBAL prover
/// must run a build with it before the frame. Mainnet: the report frame,
/// so no report is accepted without being recorded;
/// `QUIL_PRESENCE_CREDIT_FRAME` elsewhere, never by default.
pub const MAINNET_PRESENCE_CREDIT_FRAME: Option<u64> = MAINNET_PRESENCE_REPORT_FRAME;

static PRESENCE_CREDIT_FRAME: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static PRESENCE_CREDIT_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn presence_credit_frame_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_PRESENCE_CREDIT_FRAME.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's presence credit frame from its network, and return
/// it. Called at startup before any frame is processed; the first call
/// decides.
pub fn init_presence_credit_frame(network: u8) -> u64 {
    *PRESENCE_CREDIT_FRAME.get_or_init(|| {
        presence_credit_frame_for(
            network,
            std::env::var("QUIL_PRESENCE_CREDIT_FRAME").ok().as_deref(),
        )
    })
}

/// The presence credit frame. A process that has not called
/// [`init_presence_credit_frame`] gets the mainnet value: unlike the older
/// getters above, this one never reads `QUIL_PRESENCE_CREDIT_FRAME` without
/// knowing the network, so the setting cannot take effect on mainnet.
pub fn presence_credit_frame() -> u64 {
    if let Some(frame) = PRESENCE_CREDIT_OVERRIDE.with(|cell| cell.get()) {
        return frame;
    }
    PRESENCE_CREDIT_FRAME
        .get()
        .copied()
        .unwrap_or_else(|| presence_credit_frame_for(0, None))
}

/// Set the presence credit frame for the calling thread only (tests).
pub fn set_presence_credit_frame_for_thread(frame: Option<u64>) {
    PRESENCE_CREDIT_OVERRIDE.with(|cell| cell.set(frame));
}

/// From this GLOBAL frame the first maintenance pass of each epoch
/// excludes, from the successor of a session that stalled through the
/// previous epoch below its quorum, the members GLOBAL recorded no vote of
/// ([`presence::present`]), when its present members then reach quorum, and
/// fences that session early ([`exclusion`]); GLOBAL accepts presence
/// reports carrying nullify votes ([`presence::VERSION_NULLIFY`]), which
/// mark their signers protected from exclusion and earn no credit; and it
/// accepts presence claims, an excluded member's way back
/// ([`exclusion::PresenceClaim`]). It reads the records kept from the
/// [`presence_credit_frame`], so it judges no epoch that began before that
/// frame or the [`presence_report_frame`] ([`exclusion::evaluates`]).
/// Consensus-affecting for GLOBAL: every archive and GLOBAL prover must run
/// a build with it before the frame, and app provers date an early fence by the frame GLOBAL records for it
/// (`schedule::fence_frame`). The wire codec accepts a claim and a nullify
/// report at any frame, so a build without it rejects a GLOBAL frame that
/// carries one. Not
/// scheduled on mainnet; `QUIL_PRESENCE_EXCLUSION_FRAME` elsewhere, never
/// by default.
pub const MAINNET_PRESENCE_EXCLUSION_FRAME: Option<u64> = None;

static PRESENCE_EXCLUSION_FRAME: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static PRESENCE_EXCLUSION_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn presence_exclusion_frame_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_PRESENCE_EXCLUSION_FRAME.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's presence exclusion frame from its network, and
/// return it. Called at startup before any frame is processed; the first
/// call decides.
pub fn init_presence_exclusion_frame(network: u8) -> u64 {
    *PRESENCE_EXCLUSION_FRAME.get_or_init(|| {
        presence_exclusion_frame_for(
            network,
            std::env::var("QUIL_PRESENCE_EXCLUSION_FRAME")
                .ok()
                .as_deref(),
        )
    })
}

/// The presence exclusion frame: the mainnet value until
/// [`init_presence_exclusion_frame`] fixes the network, as
/// [`presence_credit_frame`].
pub fn presence_exclusion_frame() -> u64 {
    if let Some(frame) = PRESENCE_EXCLUSION_OVERRIDE.with(|cell| cell.get()) {
        return frame;
    }
    PRESENCE_EXCLUSION_FRAME
        .get()
        .copied()
        .unwrap_or_else(|| presence_exclusion_frame_for(0, None))
}

/// Set the presence exclusion frame for the calling thread only (tests).
pub fn set_presence_exclusion_frame_for_thread(frame: Option<u64>) {
    PRESENCE_EXCLUSION_OVERRIDE.with(|cell| cell.set(frame));
}

/// From this GLOBAL frame an archive's app shards follow the shard headers
/// GLOBAL executed: each session header the frame carries moves its shard
/// when the frame after it is applied, and only if the session tip that
/// execution committed covers it. Below it a certified header whose anchor
/// and output check moves its shard before the frame executes, whatever
/// execution makes of it. Consensus-affecting for GLOBAL: the rule decides
/// the world size a GLOBAL frame records and rewards by, so every archive
/// must run a build with it before the frame. From the first session header
/// on, a build without it records another size, and the two refuse each
/// other's GLOBAL proposals. Never before [`tip_frame_recording_frame`]: the
/// rule reads the tip frames recorded from there on. Not scheduled on
/// mainnet; `QUIL_FOLLOW_EXECUTED_TIP_FRAME` elsewhere, never by default.
pub const MAINNET_FOLLOW_EXECUTED_TIP_FRAME: Option<u64> = None;

static FOLLOW_EXECUTED_TIP_FRAME: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static FOLLOW_EXECUTED_TIP_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// The configured frame, or `recording` ([`tip_frame_recording_frame`]) if
/// that is later.
fn follow_executed_tip_frame_for(network: u8, setting: Option<&str>, recording: u64) -> u64 {
    let configured = if network == 0 {
        MAINNET_FOLLOW_EXECUTED_TIP_FRAME
    } else {
        setting.and_then(|value| value.parse().ok())
    };
    configured.map_or(u64::MAX, |frame| frame.max(recording))
}

/// Fix this process's follow executed tip frame from its network, and return
/// it. Called at startup before any frame is processed, after the frames
/// [`tip_frame_recording_frame`] reads are fixed; the first call decides.
pub fn init_follow_executed_tip_frame(network: u8) -> u64 {
    *FOLLOW_EXECUTED_TIP_FRAME.get_or_init(|| {
        follow_executed_tip_frame_for(
            network,
            std::env::var("QUIL_FOLLOW_EXECUTED_TIP_FRAME")
                .ok()
                .as_deref(),
            tip_frame_recording_frame(),
        )
    })
}

/// The follow executed tip frame: the mainnet value until
/// [`init_follow_executed_tip_frame`] fixes the network, as
/// [`presence_credit_frame`].
pub fn follow_executed_tip_frame() -> u64 {
    if let Some(frame) = FOLLOW_EXECUTED_TIP_OVERRIDE.with(|cell| cell.get()) {
        return frame;
    }
    FOLLOW_EXECUTED_TIP_FRAME
        .get()
        .copied()
        .unwrap_or_else(|| follow_executed_tip_frame_for(0, None, tip_frame_recording_frame()))
}

/// Set the follow executed tip frame for the calling thread only (tests).
pub fn set_follow_executed_tip_frame_for_thread(frame: Option<u64>) {
    FOLLOW_EXECUTED_TIP_OVERRIDE.with(|cell| cell.set(frame));
}

/// From this GLOBAL frame GLOBAL fences a closing session that has not
/// sealed two epochs after its closing request, instead of
/// [`schedule::FENCE_AFTER_EPOCHS`] epochs ([`schedule::fence_due_frame`]).
/// The request's frame selects the rule, so a request's fence is due at the
/// same frame whenever and wherever it is evaluated, and a request made
/// before this frame keeps the longer timeout. At GLOBAL frame 907,920
/// members on an older build refused every closing seal, and six app
/// committees sat closing one to three votes short for the full four epochs
/// before their fences. Not shorter than an epoch: stale seats stay eligible
/// until the next epoch boundary, so a successor seated sooner would take
/// them again and be fenced again. Two, not one: in the seven days to
/// 2026-10-29, 30 of 572 closing sessions sealed one to two epochs after
/// their request (at most 1.84) while GLOBAL ran slow; one epoch would have
/// fenced them and discarded their undrained frames. Consensus-affecting for
/// GLOBAL: every archive and GLOBAL prover must run a build with it before
/// the frame. App provers date fences by the same rule when they rewind past
/// one (`fence_rewind` in the engine), so they should too. Mainnet: 984,240,
/// the first frame of epoch 1367, which GLOBAL cannot reach before
/// 2026-11-02 00:00 UTC even at ten seconds a frame;
/// `QUIL_EARLY_FENCE_FRAME` elsewhere, never by default.
pub const MAINNET_EARLY_FENCE_FRAME: Option<u64> = Some(984_240);

static EARLY_FENCE_FRAME: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static EARLY_FENCE_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn early_fence_frame_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_EARLY_FENCE_FRAME.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's early fence frame from its network, and return it.
/// Called at startup before any frame is processed; the first call decides.
pub fn init_early_fence_frame(network: u8) -> u64 {
    *EARLY_FENCE_FRAME.get_or_init(|| {
        early_fence_frame_for(
            network,
            std::env::var("QUIL_EARLY_FENCE_FRAME").ok().as_deref(),
        )
    })
}

pub fn early_fence_frame() -> u64 {
    if let Some(frame) = EARLY_FENCE_OVERRIDE.with(|cell| cell.get()) {
        return frame;
    }
    *EARLY_FENCE_FRAME.get_or_init(|| {
        std::env::var("QUIL_EARLY_FENCE_FRAME")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(u64::MAX)
    })
}

/// Set the early fence frame for the calling thread only (tests).
pub fn set_early_fence_frame_for_thread(frame: Option<u64>) {
    EARLY_FENCE_OVERRIDE.with(|cell| cell.set(frame));
}

/// From this GLOBAL frame a seal that closes a membership request's source
/// leaves its successor to the next session pass, which seats the shard's
/// eligible provers then when they form a valid committee unlike the one
/// the request fixed (`schedule::activate_sealed_successors`), as a fence
/// does from [`fenced_successor_eligibility_frame`]. The request fixes its
/// committee when it is scheduled, and its source may take most of an
/// epoch to seal: a successor seated at a seal eight hours after its
/// request had four of its twelve members expired or rejected, one short
/// of its quorum of nine, and its shard halted until the fence
/// (2026-10-29). The pass adds at most [`schedule::SESSION_PASS_FRAMES`]
/// frames before the successor, and a committed prover scan at a pass with
/// one to seat. Consensus-affecting for GLOBAL: every archive and GLOBAL
/// prover must run a build with it before the frame; an older build
/// authorizes the successor at the seal and commits another GLOBAL state.
/// Mainnet: 1,024,560, the first frame of epoch 1423, which GLOBAL cannot reach
/// before 2026-11-07 00:00 UTC even at ten seconds a frame;
/// `QUIL_SEAL_SUCCESSOR_ELIGIBILITY_FRAME` elsewhere, never by default.
pub const MAINNET_SEAL_SUCCESSOR_ELIGIBILITY_FRAME: Option<u64> = Some(1_024_560);

static SEAL_SUCCESSOR_ELIGIBILITY_FRAME: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static SEAL_SUCCESSOR_ELIGIBILITY_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn seal_successor_eligibility_frame_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_SEAL_SUCCESSOR_ELIGIBILITY_FRAME.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's seal successor eligibility frame from its network,
/// and return it. Called at startup before any frame is processed; the
/// first call decides.
pub fn init_seal_successor_eligibility_frame(network: u8) -> u64 {
    *SEAL_SUCCESSOR_ELIGIBILITY_FRAME.get_or_init(|| {
        seal_successor_eligibility_frame_for(
            network,
            std::env::var("QUIL_SEAL_SUCCESSOR_ELIGIBILITY_FRAME")
                .ok()
                .as_deref(),
        )
    })
}

/// The seal successor eligibility frame: the mainnet value until
/// [`init_seal_successor_eligibility_frame`] fixes the network, as
/// [`presence_credit_frame`].
pub fn seal_successor_eligibility_frame() -> u64 {
    if let Some(frame) = SEAL_SUCCESSOR_ELIGIBILITY_OVERRIDE.with(|cell| cell.get()) {
        return frame;
    }
    SEAL_SUCCESSOR_ELIGIBILITY_FRAME
        .get()
        .copied()
        .unwrap_or_else(|| seal_successor_eligibility_frame_for(0, None))
}

/// Set the seal successor eligibility frame for the calling thread only
/// (tests).
pub fn set_seal_successor_eligibility_frame_for_thread(frame: Option<u64>) {
    SEAL_SUCCESSOR_ELIGIBILITY_OVERRIDE.with(|cell| cell.set(frame));
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Active,
    Sealing([u8; 32]),
    Closed([u8; 32]),
}

mod record_sealed {
    pub trait Sealed {}
}

/// Read-only record access, implemented only by serialized execution state and
/// a committed snapshot. App consensus must use `CommittedView`, since an
/// execution view also contains changes from unfinished global frames.
pub trait Records: record_sealed::Sealed {
    #[doc(hidden)]
    fn handoff_vertex(&self, address: &[u8; 32]) -> Result<Option<Vec<u8>>>;
}

impl record_sealed::Sealed for HypergraphState {}
impl Records for HypergraphState {
    fn handoff_vertex(&self, address: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        self.get(
            &GLOBAL_INTRINSIC_ADDRESS,
            address,
            &vertex_adds_discriminator()?,
        )
    }
}

/// Why [`CommittedView::capture`] refuses while an archive state sync of the
/// GLOBAL shard has installed some of its chunks but not the last, or is
/// held until its cursor is recorded, and no view from before it was kept
/// (`HypergraphCrdt::capture_whole_snapshot`).
pub const GLOBAL_SYNC_IN_PROGRESS: &str = "global state sync in progress";

/// Whether `error` is [`CommittedView::capture`]'s wait for a GLOBAL state
/// sync to install its last chunk: an expected wait, not a read failure.
pub fn global_sync_in_progress(error: &QuilError) -> bool {
    matches!(error, QuilError::ExecutionUnavailable(m) if m.contains(GLOBAL_SYNC_IN_PROGRESS))
}

/// Why [`CommittedView::capture`] refuses before this node materialized or
/// synchronized its first GLOBAL frame.
const GLOBAL_CURSOR_MISSING: &str = "global handoff snapshot has no materialized cursor";

/// Whether `error` is [`CommittedView::capture`]'s wait for GLOBAL state this
/// node does not hold yet: its first frame, or the last chunk of a state sync
/// ([`global_sync_in_progress`]). Neither is a read failure.
pub fn global_state_not_ready(error: &QuilError) -> bool {
    global_sync_in_progress(error)
        || matches!(error, QuilError::ExecutionUnavailable(m) if m.contains(GLOBAL_CURSOR_MISSING))
}

/// A short-lived view of one durably materialized/synchronized global state.
/// The cursor and all authorization records come from the SAME DB snapshot.
/// Capturing this view does not validate an external sync's certificate or
/// make an application's source data/history ready; those are separate gates.
pub struct CommittedView {
    snapshot: Arc<dyn quil_types::store::SnapshotReadable>,
    frame: u64,
}

impl CommittedView {
    pub fn capture(crdt: &Arc<quil_hypergraph::HypergraphCrdt>) -> Result<Self> {
        let _probe =
            quil_types::thread_probe::section(quil_types::thread_probe::Section::GlobalViewCapture);
        HypergraphState::new(crdt.clone())
            .require_full_domain_coverage(&GLOBAL_INTRINSIC_ADDRESS)?;
        // Archive state sync installs the GLOBAL tree in bounded chunks, each
        // its own commit, and a regular node's verified sync holds it until
        // its cursor is recorded. Until then the records mix the old state
        // with part of the new (a head whose session is not in yet, or an old
        // head whose status already closed) or pair the new with the cursor
        // from before them. The view from before the sync is served instead,
        // cursor and records together.
        let quil_hypergraph::crdt::WholeSnapshot { snapshot, served } =
            crdt.capture_whole_snapshot(&GLOBAL_INTRINSIC_ADDRESS)?;
        let bytes = snapshot
            .read_record(&quil_store::encoding::global_materialized_cursor_key())?
            .ok_or_else(|| QuilError::ExecutionUnavailable(GLOBAL_CURSOR_MISSING.into()))?;
        let frame = u64::from_be_bytes(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| QuilError::Store("corrupt global handoff snapshot cursor".into()))?,
        );
        // No view from before the sync was kept, as after a restart in one.
        if served == quil_hypergraph::crdt::WholeServed::Incomplete {
            return Err(QuilError::ExecutionUnavailable(
                GLOBAL_SYNC_IN_PROGRESS.into(),
            ));
        }
        Ok(Self { snapshot, frame })
    }

    pub fn frame(&self) -> u64 {
        self.frame
    }
}

impl record_sealed::Sealed for CommittedView {}
impl Records for CommittedView {
    fn handoff_vertex(&self, address: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        let location = quil_hypergraph::Location {
            app_address: GLOBAL_INTRINSIC_ADDRESS,
            data_address: *address,
        };
        let shard = quil_hypergraph::addressing::shard_key_for_location(&location);
        let id = location.to_id();
        if self
            .snapshot
            .load_vertex_underlying_raw("vertex", "removes", &shard, &id)?
            .is_some()
        {
            return Ok(None);
        }
        Ok(self
            .snapshot
            .load_vertex_underlying_raw("vertex", "adds", &shard, &id)?
            .filter(|b| !b.is_empty()))
    }
}

fn address(kind: &[u8], key: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"quil/global/app-handoff/v1/");
    h.update((kind.len() as u32).to_be_bytes());
    h.update(kind);
    h.update((key.len() as u32).to_be_bytes());
    h.update(key);
    h.finalize().into()
}

fn read(state: &impl Records, kind: &[u8], key: &[u8]) -> Result<Option<Vec<u8>>> {
    let Some(blob) = state.handoff_vertex(&address(kind, key))? else {
        return Ok(None);
    };
    let mut tree = quil_tries::VectorCommitmentTree::new();
    tree.root = quil_tries::deserialize_go_tree(&blob)
        .map_err(|e| QuilError::Store(format!("corrupt handoff vertex: {e}")))?;
    tree.get(&[0])
        .map(|v| Some(v.to_vec()))
        .ok_or_else(|| QuilError::Store("handoff vertex missing record".into()))
}

fn write(state: &HypergraphState, frame: u64, kind: &[u8], key: &[u8], value: &[u8]) -> Result<()> {
    if value.len() > MAX_RECORD_BYTES {
        return Err(invalid("stored record exceeds size limit"));
    }
    let mut tree = quil_tries::VectorCommitmentTree::new();
    tree.insert(&[0], value, &[], &BigInt::from(value.len()))
        .map_err(|e| QuilError::Store(format!("handoff vertex: {e}")))?;
    tree.insert(&[1], RECORD_MARKER, &[], &BigInt::from(RECORD_MARKER.len()))
        .map_err(|e| QuilError::Store(format!("handoff vertex: {e}")))?;
    let blob = quil_tries::serialize_go_tree(tree.root.as_ref())
        .map_err(|e| QuilError::Store(format!("handoff vertex: {e}")))?;
    state.set(
        &GLOBAL_INTRINSIC_ADDRESS,
        &address(kind, key),
        &vertex_adds_discriminator()?,
        frame,
        blob,
    )
}

pub fn session(state: &impl Records, id: &[u8; 32]) -> Result<Option<Session>> {
    read(state, b"session", id)?
        .map(|bytes| {
            let value = Session::decode(&bytes)?;
            if &value.id()? != id {
                return Err(QuilError::Store("handoff session ID mismatch".into()));
            }
            Ok(value)
        })
        .transpose()
}

pub fn head(state: &impl Records, filter: &[u8]) -> Result<Option<Session>> {
    let Some(bytes) = read(state, b"head", filter)? else {
        return Ok(None);
    };
    let id = bytes
        .try_into()
        .map_err(|_| QuilError::Store("corrupt handoff head".into()))?;
    let value = session(state, &id)?
        .ok_or_else(|| QuilError::Store("handoff head has no session".into()))?;
    if value.filter != filter {
        return Err(QuilError::Store("handoff head filter mismatch".into()));
    }
    Ok(Some(value))
}

fn generation_key(filter: &[u8], generation: u64) -> Result<Vec<u8>> {
    let mut key = Vec::new();
    put_bytes(&mut key, filter)?;
    key.extend_from_slice(&generation.to_be_bytes());
    Ok(key)
}

/// Historical certificate lookup. The complete filter is part of the key;
/// advancing the head never overwrites an earlier generation's authorization.
pub fn session_at_generation(
    state: &impl Records,
    filter: &[u8],
    generation: u64,
) -> Result<Option<Session>> {
    let Some(bytes) = read(state, b"generation", &generation_key(filter, generation)?)? else {
        return Ok(None);
    };
    let id = bytes
        .try_into()
        .map_err(|_| QuilError::Store("corrupt handoff generation index".into()))?;
    let value = session(state, &id)?
        .ok_or_else(|| QuilError::Store("handoff generation has no session".into()))?;
    if value.filter != filter || value.generation != generation {
        return Err(QuilError::Store("handoff generation index mismatch".into()));
    }
    Ok(Some(value))
}

fn create_session(state: &HypergraphState, frame: u64, value: &Session) -> Result<[u8; 32]> {
    let id = value.id()?;
    let key = generation_key(&value.filter, value.generation)?;
    if read(state, b"generation", &key)?.is_some() || session(state, &id)?.is_some() {
        return Err(invalid("session generation already authorized"));
    }
    write(state, frame, b"session", &id, &value.encode()?)?;
    write(state, frame, b"generation", &key, &id)?;
    write(state, frame, b"head", &value.filter, &id)?;
    // Once an application enters the protocol, an unregistered child/alias
    // cannot regain legacy authorization by choosing a different full filter.
    write(state, frame, b"managed-app", &value.filter[..32], &[1])?;
    // A session that never advances its tip is timed from its creation.
    record_tip_frame(state, frame, &id)?;
    Ok(id)
}

pub fn manages_application(state: &impl Records, filter: &[u8]) -> Result<bool> {
    let app = filter
        .get(..32)
        .ok_or_else(|| invalid("filter lacks application address"))?;
    match read(state, b"managed-app", app)?.as_deref() {
        None => Ok(false),
        Some([1]) => Ok(true),
        Some(_) => Err(QuilError::Store(
            "corrupt handoff application marker".into(),
        )),
    }
}

pub fn status(state: &impl Records, id: &[u8; 32]) -> Result<Status> {
    let bytes = read(state, b"status", id)?
        .ok_or_else(|| QuilError::Store("session status absent".into()))?;
    match bytes.as_slice() {
        [0] => Ok(Status::Active),
        [kind @ (1 | 2), rest @ ..] if rest.len() == 32 => {
            let request = rest.try_into().unwrap();
            Ok(if *kind == 1 {
                Status::Sealing(request)
            } else {
                Status::Closed(request)
            })
        }
        _ => Err(QuilError::Store("corrupt session status".into())),
    }
}

fn set_status(
    state: &HypergraphState,
    frame: u64,
    id: &[u8; 32],
    kind: u8,
    request: Option<&[u8; 32]>,
) -> Result<()> {
    let mut bytes = vec![kind];
    if let Some(id) = request {
        bytes.extend_from_slice(id);
    }
    write(state, frame, b"status", id, &bytes)
}

fn atomic<T>(state: &HypergraphState, f: impl FnOnce() -> Result<T>) -> Result<T> {
    state.require_full_domain_coverage(&GLOBAL_INTRINSIC_ADDRESS)?;
    let checkpoint = state.changeset_len();
    let result = f();
    if result.is_err() {
        state.rollback_to(checkpoint);
    }
    result
}

/// Trusted network initialization or audited legacy migration only. This is
/// deliberately not exposed as a network operation. Generation zero denotes
/// an existing legacy source; every successor receives a positive generation.
pub fn initialize(state: &HypergraphState, frame: u64, initial: &Session) -> Result<()> {
    atomic(state, || {
        initial.validate()?;
        legacy::refuse_unaudited_generation_zero(initial)?;
        partition(&[initial.filter.clone()])?;
        if initial.generation > 1 || head(state, &initial.filter)?.is_some() {
            return Err(invalid(
                "session already initialized or initial generation invalid",
            ));
        }
        let id = create_session(state, frame, initial)?;
        // An explicit empty origin identifies trusted initialization. Missing
        // origin records must not silently downgrade a successor to genesis.
        write(state, frame, b"origin", &id, &[])?;
        set_status(state, frame, &id, 0, None)?;
        record_member_rings(state, frame, &id, initial, &[], false)
    })
}

/// Called by deterministic global membership/topology scheduling, never with
/// an untrusted wire member list. It reserves sources while they close in their
/// existing consensus sessions. Committing this request does NOT activate targets.
pub fn schedule(
    state: &HypergraphState,
    frame: u64,
    sources: Vec<Vec<u8>>,
    targets: Vec<DesiredCommittee>,
) -> Result<Request> {
    schedule_with_vacant(state, frame, sources, Vec::new(), targets)
}

/// [`schedule`] for a topology change whose source side includes shard ranges
/// on which no committee ever formed (`vacant`). The caller vouches that each
/// has no session; a range with one must be a source.
pub fn schedule_with_vacant(
    state: &HypergraphState,
    frame: u64,
    mut sources: Vec<Vec<u8>>,
    mut vacant: Vec<Vec<u8>>,
    mut targets: Vec<DesiredCommittee>,
) -> Result<Request> {
    atomic(state, || {
        vacant.sort();
        for filter in &vacant {
            if head(state, filter)?.is_some() {
                return Err(invalid("a range with a session cannot be declared vacant"));
            }
        }
        if sources.is_empty()
            || sources.len() > MAX_TRANSITION_SHARDS
            || targets.len() > MAX_TRANSITION_SHARDS
        {
            return Err(invalid("invalid transition size"));
        }
        sources.sort();
        targets.sort_by(|a, b| a.filter.cmp(&b.filter));
        let mut source_sessions = Vec::new();
        let mut budget = 0usize;
        for filter in &sources {
            let source = head(state, filter)?.ok_or_else(|| invalid("source session absent"))?;
            if status(state, &source.id()?)? != Status::Active {
                return Err(invalid("source session is already closing or closed"));
            }
            budget += source.encode()?.len();
            if budget > MAX_RECORD_BYTES {
                return Err(invalid("request exceeds size limit"));
            }
            source_sessions.push(source);
        }
        let mut next = Vec::new();
        for committee in targets {
            let previous = head(state, &committee.filter)?;
            if let Some(previous) = &previous {
                if previous.chain_id != source_sessions[0].chain_id {
                    return Err(invalid("target belongs to another chain"));
                }
                if !sources.contains(&committee.filter)
                    && !matches!(status(state, &previous.id()?)?, Status::Closed(_))
                {
                    return Err(invalid("target already has a live session"));
                }
            }
            let generation = previous
                .as_ref()
                .map_or(Some(1), |p| p.generation.checked_add(1))
                .ok_or_else(|| invalid("generation exhausted"))?;
            next.push(Target {
                committee,
                generation,
                previous: previous.as_ref().map(Session::id).transpose()?,
            });
        }
        let request = Request {
            frame,
            sources: source_sessions,
            vacant,
            targets: next,
        };
        let id = request.id()?;
        if read(state, b"request", &id)?.is_some() {
            return Err(invalid("request already exists"));
        }
        write(state, frame, b"request", &id, &request.encode()?)?;
        for source in &request.sources {
            set_status(state, frame, &source.id()?, 1, Some(&id))?;
        }
        Ok(request)
    })
}

pub fn request(state: &impl Records, id: &[u8; 32]) -> Result<Option<Request>> {
    read(state, b"request", id)?
        .map(|bytes| {
            let request = Request::decode(&bytes)?;
            if &request.id()? != id {
                return Err(QuilError::Store("handoff request ID mismatch".into()));
            }
            Ok(request)
        })
        .transpose()
}

fn seal_key(request: &[u8; 32], session: &[u8; 32]) -> Vec<u8> {
    [request.as_slice(), session.as_slice()].concat()
}

pub fn closed_checkpoint(state: &impl Records, id: &[u8; 32]) -> Result<Option<Checkpoint>> {
    let Status::Closed(request) = status(state, id)? else {
        return Ok(None);
    };
    Ok(Some(
        terminal(state, &request, id)?
            .ok_or_else(|| QuilError::Store("closed session has no seal or fence".into()))?
            .checkpoint,
    ))
}

/// A submitted source seal (or a GLOBAL fence) is terminal even while other
/// sources are still closing. Historical data validation must respect that
/// partial transition.
fn submitted_checkpoint(state: &impl Records, id: &[u8; 32]) -> Result<Option<Checkpoint>> {
    let (request, closed) = match status(state, id)? {
        Status::Active => return Ok(None),
        Status::Sealing(request) => (request, false),
        Status::Closed(request) => (request, true),
    };
    match terminal(state, &request, id)? {
        Some(end) => Ok(Some(end.checkpoint)),
        None if closed => Err(QuilError::Store(
            "closed session has no seal or fence".into(),
        )),
        None => Ok(None),
    }
}

/// How a closing source ended: its committee's quorum-certified seal, or the
/// checkpoint GLOBAL fenced it at when it never sealed ([`schedule::fence_stalled_sources`]).
struct Terminal {
    checkpoint: Checkpoint,
    /// The value the successor authorization commits to.
    digest: [u8; 32],
    fenced: bool,
}

/// Domain-separated identity of a fence, distinct from any seal digest.
fn fence_digest(request: &[u8; 32], session: &[u8; 32], checkpoint: &Checkpoint) -> [u8; 32] {
    let mut bytes = Vec::new();
    checkpoint.write(&mut bytes);
    let mut h = Sha256::new();
    h.update(b"quil/app/handoff/fence/v1");
    h.update(request);
    h.update(session);
    h.update(&bytes);
    h.finalize().into()
}

fn terminal(state: &impl Records, request: &[u8; 32], id: &[u8; 32]) -> Result<Option<Terminal>> {
    let key = seal_key(request, id);
    if let Some(bytes) = read(state, b"seal", &key)? {
        let seal = CertificateSubmission::from_canonical_bytes(&bytes)?.seal;
        if seal.session != *id || seal.request != *request {
            return Err(QuilError::Store("submitted-session seal mismatch".into()));
        }
        return Ok(Some(Terminal {
            digest: seal.digest(),
            checkpoint: seal.checkpoint,
            fenced: false,
        }));
    }
    let Some(bytes) = read(state, b"fence", &key)? else {
        return Ok(None);
    };
    let mut cursor = Cursor::new(&bytes)?;
    let checkpoint = Checkpoint::read(&mut cursor)?;
    cursor.finish()?;
    Ok(Some(Terminal {
        digest: fence_digest(request, id, &checkpoint),
        checkpoint,
        fenced: true,
    }))
}

/// Whether GLOBAL fenced this closing session instead of receiving its seal.
/// A fenced checkpoint carries no certified outgoing-history root.
pub fn is_fenced(state: &impl Records, id: &[u8; 32]) -> Result<bool> {
    let request = match status(state, id)? {
        Status::Active => return Ok(false),
        Status::Sealing(request) | Status::Closed(request) => request,
    };
    Ok(terminal(state, &request, id)?.is_some_and(|end| end.fenced))
}

pub fn verify_submission(
    state: &impl Records,
    frame: u64,
    submission: &CertificateSubmission,
) -> Result<Request> {
    verify_submission_at(
        state,
        frame,
        submission,
        session_tip(state, &submission.seal.session)?,
    )
}

/// [`verify_submission`] against `executed`, the source's executed tip once
/// the submission's drain headers would be executed (the recorded tip when it
/// carries none): validation checks a drain without writing it.
pub fn verify_submission_at(
    state: &impl Records,
    frame: u64,
    submission: &CertificateSubmission,
    executed: Option<Checkpoint>,
) -> Result<Request> {
    let (request, source) = verify_closing_certificate(state, frame, submission)?;
    // A source's last outflows ride only its drain headers, and nothing relays
    // them once it is retired. Accept its seal only after GLOBAL has executed
    // its data frames through the sealed checkpoint; the committee resubmits.
    // A source asked to close before it produced a frame seals at its base,
    // the authorized genesis (`verify_seal` checks it): it has no frames and
    // nothing to drain. On a live width run a membership change right after
    // authorization closed such sessions, their seals were refused for want of
    // a tip, and the shard stalled four epochs until the fence, twice.
    // The checkpoint must also BE the executed tip: GLOBAL never executes past
    // a session's terminal frame, so a seal below the tip, or at it with
    // another digest, would authorize a successor that drops or forks frames
    // GLOBAL already executed. Such a seal is refused for good; the fence
    // closes the session at its tip.
    let checkpoint = &submission.seal.checkpoint;
    let drained = match executed {
        Some(tip) if tip.frame > checkpoint.frame => {
            return Err(invalid(
                "sealed checkpoint is below the source's executed frames",
            ));
        }
        Some(tip) if tip.frame == checkpoint.frame && tip.digest != checkpoint.digest => {
            return Err(invalid(
                "sealed checkpoint differs from the source's executed frame",
            ));
        }
        Some(tip) => tip.frame == checkpoint.frame,
        None => checkpoint.frame == source.base_frame,
    };
    if !drained {
        return Err(invalid(
            "source frames through the sealed checkpoint are not yet executed",
        ));
    }
    if let Some(previous) = read(
        state,
        b"seal",
        &seal_key(&submission.seal.request, &submission.seal.session),
    )? {
        if CertificateSubmission::from_canonical_bytes(&previous)?.seal != submission.seal {
            return Err(invalid(
                "source already supplied a different closing checkpoint",
            ));
        }
    }
    Ok(request)
}

/// The closing certificate alone: its request, the requested source it seals
/// (closing for that request and not fenced) and its finalization under that
/// source's session. Not whether GLOBAL has executed the source through the
/// checkpoint ([`verify_submission_at`]); a partial drain carries the frames
/// toward it ([`SealSubmission`]).
pub fn verify_closing_certificate(
    state: &impl Records,
    frame: u64,
    submission: &CertificateSubmission,
) -> Result<(Request, Session)> {
    let request = request(state, &submission.seal.request)?
        .ok_or_else(|| invalid("closing certificate has no authorized request"))?;
    if frame <= request.frame {
        return Err(invalid(
            "closing request must precede certificate inclusion",
        ));
    }
    let source = request
        .sources
        .iter()
        .find(|s| s.id().ok() == Some(submission.seal.session))
        .ok_or_else(|| invalid("certificate is not from a requested source"))?
        .clone();
    if !matches!(status(state, &submission.seal.session)?, Status::Sealing(r) | Status::Closed(r) if r == submission.seal.request)
    {
        return Err(invalid("source is not closing for this request"));
    }
    // A fence is terminal: the successor was, or will be, authorized from it.
    if read(
        state,
        b"fence",
        &seal_key(&submission.seal.request, &submission.seal.session),
    )?
    .is_some()
    {
        return Err(invalid("source was fenced after its closing timeout"));
    }
    // A re-seal of a seal at the base names the genesis at a nonzero view:
    // accepted from the seal recovery frame.
    verify_seal_with(
        &source,
        &submission.seal.request,
        &submission.seal,
        &submission.certificate,
        frame >= seal_recovery_frame(),
    )
    .ok_or_else(|| invalid("invalid source finalization certificate"))?;
    Ok((request, source))
}

/// The source session `submission` sealed, once GLOBAL records that seal:
/// `None` when it was refused, or when only its partial drain applied.
pub fn recorded_seal_source(
    state: &impl Records,
    submission: &CertificateSubmission,
) -> Result<Option<Session>> {
    let seal = &submission.seal;
    let Some(bytes) = read(state, b"seal", &seal_key(&seal.request, &seal.session))? else {
        return Ok(None);
    };
    if CertificateSubmission::from_canonical_bytes(&bytes)?.seal != *seal {
        return Ok(None);
    }
    session(state, &seal.session)
}

/// Returns true only when all requested old committees have closed and the
/// successor authorization has been staged. It becomes usable after global
/// frame commit/sync, and is never a certificate under the NEW committee.
/// From [`seal_successor_eligibility_frame`] a membership request's seal is
/// recorded and its successor left to the next session pass
/// (`schedule::activate_sealed_successors`): false.
pub fn apply_submission(
    state: &HypergraphState,
    frame: u64,
    submission: &CertificateSubmission,
) -> Result<bool> {
    atomic(state, || {
        let request = verify_submission(state, frame, submission)?;
        let request_id = request.id()?;
        if read(state, b"activated", &request_id)?.is_some() {
            return Ok(false);
        }
        let key = seal_key(&request_id, &submission.seal.session);
        if read(state, b"seal", &key)?.is_none() {
            write(
                state,
                frame,
                b"seal",
                &key,
                &submission.to_canonical_bytes()?,
            )?;
        }
        // From the seal successor eligibility frame the next session pass
        // seats a membership successor (`schedule::activate_sealed_successors`).
        if frame >= seal_successor_eligibility_frame()
            && request
                .sources
                .first()
                .is_some_and(|source| schedule::membership_request(&request, &source.filter))
        {
            return Ok(false);
        }
        activate(state, frame, &request)
    })
}

/// Authorize the successors once every source has ended, by its seal or by a
/// GLOBAL fence. False while a source is still closing, or once activated.
fn activate(state: &HypergraphState, frame: u64, request: &Request) -> Result<bool> {
    activate_with(state, frame, request, None)
}

/// [`activate`], with `members` (when given) replacing the committee of the
/// request's one target: a fence's membership successor
/// (`schedule::fence_stalled_sources`).
pub(crate) fn activate_with(
    state: &HypergraphState,
    frame: u64,
    request: &Request,
    members: Option<Vec<Vec<u8>>>,
) -> Result<bool> {
    if members.is_some() && request.targets.len() != 1 {
        return Err(invalid(
            "replacement members need a request with one target",
        ));
    }
    {
        let request_id = request.id()?;
        if read(state, b"activated", &request_id)?.is_some() {
            return Ok(false);
        }
        let mut ends = Vec::new();
        for source in &request.sources {
            let Some(end) = terminal(state, &request_id, &source.id()?)? else {
                return Ok(false);
            };
            ends.push(end);
        }
        for target in &request.targets {
            let current = head(state, &target.committee.filter)?;
            if current.as_ref().map(Session::id).transpose()? != target.previous
                || current
                    .as_ref()
                    .map_or(Some(1), |s| s.generation.checked_add(1))
                    != Some(target.generation)
            {
                return Err(invalid("target changed after the request was authorized"));
            }
        }
        let mut h = Sha256::new();
        h.update(b"quil/app/handoff/authorization/v1");
        h.update(request_id);
        for end in &ends {
            h.update(end.digest);
        }
        let authorization: [u8; 32] = h.finalize().into();
        for source in &request.sources {
            set_status(state, frame, &source.id()?, 2, Some(&request_id))?;
        }
        for target in request
            .targets
            .iter()
            .filter(|t| !t.committee.members.is_empty())
        {
            let base_frame = match target.previous {
                Some(previous) => {
                    closed_checkpoint(state, &previous)?
                        .ok_or_else(|| invalid("previous target session has not closed"))?
                        .frame
                }
                None => 0,
            };
            let mut h = Sha256::new();
            h.update(b"quil/app/handoff/genesis/v1");
            h.update(authorization);
            h.update(target.generation.to_be_bytes());
            h.update(&target.committee.filter);
            let output: [u8; 32] = h.finalize().into();
            let next = Session {
                chain_id: request.sources[0].chain_id,
                filter: target.committee.filter.clone(),
                generation: target.generation,
                genesis: quil_crypto::poseidon::hash_bytes_to_32(&output)?,
                base_frame,
                authorization,
                members: members
                    .clone()
                    .unwrap_or_else(|| target.committee.members.clone()),
            };
            let id = create_session(state, frame, &next)?;
            // The authorization names the complete source partition; the new
            // worker must authenticate state/history from those sealed sources.
            write(state, frame, b"origin", &id, &request_id)?;
            write(state, frame, b"genesis-output", &id, &output)?;
            set_status(state, frame, &id, 0, None)?;
            // A membership successor keeps its cohorts; a shard a split or
            // merge creates ranks its members by seniority alone.
            let sources: Vec<Vec<u8>> = request.sources.iter().map(|s| s.filter.clone()).collect();
            let one_cohort = !sources.iter().all(|filter| *filter == next.filter);
            record_member_rings(state, frame, &id, &next, &sources, one_cohort)?;
        }
        write(state, frame, b"activated", &request_id, &authorization)?;
        Ok(true)
    }
}

/// The id of the request that authorized session `id`; `None` for a session
/// no request authorized (a first session) or without an origin record.
pub fn origin_request(state: &impl Records, id: &[u8; 32]) -> Result<Option<[u8; 32]>> {
    Ok(read(state, b"origin", id)?.and_then(|bytes| bytes.try_into().ok()))
}

/// The GLOBAL frame the request that authorized session `id`
/// ([`origin_request`]) was scheduled at, where its committee was chosen.
pub fn scheduled_frame(state: &impl Records, id: &[u8; 32]) -> Result<Option<u64>> {
    let Some(request_id) = origin_request(state, id)? else {
        return Ok(None);
    };
    Ok(request(state, &request_id)?.map(|request| request.frame))
}

/// The split or merge that `source` is closing or closed for; `None` for an
/// active session and for one closing for a membership change, whose shard
/// goes on under a successor of the same filter.
pub fn split_or_merge_of(state: &impl Records, source: &Session) -> Result<Option<Request>> {
    let (Status::Sealing(id) | Status::Closed(id)) = status(state, &source.id()?)? else {
        return Ok(None);
    };
    let request = request(state, &id)?
        .ok_or_else(|| QuilError::Store("closing session has no request".into()))?;
    Ok((!schedule::membership_request(&request, &source.filter)).then_some(request))
}

/// Authenticated source checkpoints for a successor's bootstrap. Returning
/// records is not a local materialization/readiness verdict.
pub fn origins(state: &impl Records, id: &[u8; 32]) -> Result<Vec<(Session, Checkpoint)>> {
    session(state, id)?.ok_or_else(|| invalid("bootstrap session absent"))?;
    let bytes = read(state, b"origin", id)?
        .ok_or_else(|| QuilError::Store("session origin absent".into()))?;
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let request_id = bytes
        .try_into()
        .map_err(|_| QuilError::Store("corrupt session origin".into()))?;
    let request = request(state, &request_id)?
        .ok_or_else(|| QuilError::Store("session origin request absent".into()))?;
    request
        .sources
        .into_iter()
        .map(|source| {
            let checkpoint = closed_checkpoint(state, &source.id()?)?
                .ok_or_else(|| QuilError::Store("session origin is not closed".into()))?;
            Ok((source, checkpoint))
        })
        .collect()
}

/// The highest data frame of `id` that GLOBAL has executed: its coordinates
/// and state roots from the certified header. The history root is not in a
/// header and is left zero.
pub fn session_tip(state: &impl Records, id: &[u8; 32]) -> Result<Option<Checkpoint>> {
    read(state, b"tip", id)?
        .map(|bytes| {
            let mut cursor = Cursor::new(&bytes)?;
            let tip = Checkpoint::read(&mut cursor)?;
            cursor.finish()?;
            Ok(tip)
        })
        .transpose()
}

/// Write `bytes` as the [`session_tip`] record of `id`, whether or not they
/// decode: a store's corrupt record (tests).
#[cfg(any(test, feature = "testing-stubs"))]
pub fn write_session_tip_bytes(
    state: &HypergraphState,
    frame: u64,
    id: &[u8; 32],
    bytes: &[u8],
) -> Result<()> {
    write(state, frame, b"tip", id, bytes)
}

/// Advance [`session_tip`] to `tip` if it is higher. `frame` is the GLOBAL
/// frame executing it, which an advance records as [`session_tip_frame`].
pub fn record_session_tip(
    state: &HypergraphState,
    frame: u64,
    id: &[u8; 32],
    tip: &Checkpoint,
) -> Result<()> {
    let current = session_tip(state, id)?;
    if current
        .as_ref()
        .is_some_and(|current| current.frame >= tip.frame)
    {
        return Ok(());
    }
    let mut bytes = Vec::new();
    tip.write(&mut bytes);
    write(state, frame, b"tip", id, &bytes)?;
    if current.is_none() {
        silence::note_first_frame(state, frame, id, tip.frame)?;
    }
    record_tip_frame(state, frame, id)
}

/// The first GLOBAL frame that records [`session_tip_frame`]: the earlier
/// of the [`presence_report_frame`] and the signed-frame activation frame
/// ([`quil_types::consensus::signed_frame_activation_frame`]), whose
/// silent-prover fence dates stalls by it.
pub fn tip_frame_recording_frame() -> u64 {
    presence_report_frame().min(quil_types::consensus::signed_frame_activation_frame())
}

/// Record GLOBAL frame `frame` as [`session_tip_frame`] of `id`. Before
/// [`tip_frame_recording_frame`] this writes nothing, so GLOBAL's records
/// and roots stay those of a build without it.
fn record_tip_frame(state: &HypergraphState, frame: u64, id: &[u8; 32]) -> Result<()> {
    if frame < tip_frame_recording_frame() {
        return Ok(());
    }
    write(state, frame, b"tip-frame", id, &frame.to_be_bytes())
}

/// The GLOBAL frame that last advanced [`session_tip`] of `id`, or that
/// created the session if its tip has not advanced since. Recorded only from
/// [`tip_frame_recording_frame`] on: `None` for a session neither created
/// nor advanced since then.
pub fn session_tip_frame(state: &impl Records, id: &[u8; 32]) -> Result<Option<u64>> {
    read(state, b"tip-frame", id)?
        .map(|bytes| {
            <[u8; 8]>::try_from(bytes)
                .map(u64::from_be_bytes)
                .map_err(|_| QuilError::Store("corrupt session tip frame".into()))
        })
        .transpose()
}

/// How many GLOBAL frames before `frame` [`session_tip`] of `id` last
/// advanced ([`session_tip_frame`]); zero for a `frame` not after it. Without
/// a record, the frames since [`tip_frame_recording_frame`]: a lower bound,
/// since the session has not advanced from it on. `None` before that frame.
pub fn frames_since_tip_advance(
    state: &impl Records,
    id: &[u8; 32],
    frame: u64,
) -> Result<Option<u64>> {
    if let Some(recorded) = session_tip_frame(state, id)? {
        return Ok(Some(frame.saturating_sub(recorded)));
    }
    Ok(frame.checked_sub(tip_frame_recording_frame()))
}

/// How far below a session's executed tip GLOBAL still credits a header it
/// executes for the first time ([`credit_header`]).
pub const LATE_CREDIT_FRAMES: u64 = 64;

/// Which of the [`LATE_CREDIT_FRAMES`] frames below a session's executed tip
/// GLOBAL has executed: bit `i` of `below` is frame `tip - 1 - i`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreditWindow {
    pub tip: u64,
    pub below: u64,
}

impl CreditWindow {
    /// `recorded` brought to the executed tip `tip`. Every frame it does not
    /// describe counts as executed: below a tip recorded without a window
    /// (before the late header credit epoch), and up to a tip that another
    /// path advanced (a seal drain executes consecutive frames). `None` for a
    /// session GLOBAL never executed.
    pub fn at(recorded: Option<Self>, tip: Option<u64>) -> Option<Self> {
        let tip = tip?;
        Some(match recorded {
            Some(window) if window.tip == tip => window,
            Some(window) if window.tip < tip => {
                let shift = tip - window.tip;
                let below = if shift >= LATE_CREDIT_FRAMES {
                    u64::MAX
                } else {
                    (window.below << shift) | ((1u64 << shift) - 1)
                };
                Self { tip, below }
            }
            _ => Self {
                tip,
                below: u64::MAX,
            },
        })
    }

    /// Execute the session's frame `frame` on `window`: whether it earns
    /// credit, and the window after. A frame above the tip does and becomes
    /// the tip, the old tip executed and the frames between not; one below
    /// it does once, within the window; the tip itself never again.
    pub fn execute(window: Option<Self>, frame: u64) -> (bool, Self) {
        let Some(window) = window else {
            return (
                true,
                Self {
                    tip: frame,
                    below: 0,
                },
            );
        };
        if frame > window.tip {
            let shift = frame - window.tip;
            let below = if shift > LATE_CREDIT_FRAMES {
                0
            } else {
                window.below.checked_shl(shift as u32).unwrap_or(0) | (1u64 << (shift - 1))
            };
            return (true, Self { tip: frame, below });
        }
        let depth = window.tip - frame;
        if depth == 0 || depth > LATE_CREDIT_FRAMES {
            return (false, window);
        }
        let bit = 1u64 << (depth - 1);
        if window.below & bit != 0 {
            return (false, window);
        }
        (
            true,
            Self {
                below: window.below | bit,
                ..window
            },
        )
    }
}

/// The [`CreditWindow`] GLOBAL last recorded for session `id`.
pub fn credit_window(state: &impl Records, id: &[u8; 32]) -> Result<Option<CreditWindow>> {
    read(state, b"credit-window", id)?
        .map(|bytes| {
            let corrupt = || QuilError::Store("corrupt session credit window".into());
            let bytes = <[u8; 16]>::try_from(bytes).map_err(|_| corrupt())?;
            let (tip, below) = bytes.split_at(8);
            Ok(CreditWindow {
                tip: u64::from_be_bytes(tip.try_into().map_err(|_| corrupt())?),
                below: u64::from_be_bytes(below.try_into().map_err(|_| corrupt())?),
            })
        })
        .transpose()
}

/// Whether GLOBAL frame `frame` credits session `id`'s header of frame
/// `header_frame`, whose executed tip read `tip` before the header: each
/// frame of a session once, also one executed after its successor
/// ([`CreditWindow`]). A credited frame is recorded.
pub fn credit_header(
    state: &HypergraphState,
    frame: u64,
    id: &[u8; 32],
    tip: Option<u64>,
    header_frame: u64,
) -> Result<bool> {
    let window = CreditWindow::at(credit_window(state, id)?, tip);
    let (credit, window) = CreditWindow::execute(window, header_frame);
    if credit {
        let mut bytes = Vec::with_capacity(16);
        bytes.extend_from_slice(&window.tip.to_be_bytes());
        bytes.extend_from_slice(&window.below.to_be_bytes());
        write(state, frame, b"credit-window", id, &bytes)?;
    }
    Ok(credit)
}

/// What GLOBAL's record of a session says of the parent of a header it
/// executes ([`execute_anchor`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParentAnchor {
    /// The parent is the highest header executed before it, anchored at this
    /// GLOBAL frame.
    Recorded(u64),
    /// No anchor is recorded for the parent: the session's first recorded
    /// header, one executed before its parent or after its successor, or a
    /// parent without an anchor.
    Unrecorded {
        /// The lowest GLOBAL frame the parent can be anchored at. A frame
        /// anchors above its parent (the anchor floor its voters check), so
        /// `g` frames above the highest executed header, the parent of the
        /// next one is anchored at least `g` above that header. 0: not known.
        parent_from: u64,
    },
    /// GLOBAL executed this header before, or its frame is more than
    /// [`LATE_CREDIT_FRAMES`] below the highest one: its root was decided.
    Decided,
}

/// The executed headers of session `id` as [`execute_anchor`] recorded them,
/// and the anchor of the highest.
pub fn executed_anchor(state: &impl Records, id: &[u8; 32]) -> Result<Option<(CreditWindow, u64)>> {
    read(state, b"storage-anchor", id)?
        .map(|bytes| {
            let corrupt = || QuilError::Store("corrupt session storage anchor".into());
            let bytes = <[u8; 24]>::try_from(bytes).map_err(|_| corrupt())?;
            let word = |at: usize| {
                bytes[at..at + 8]
                    .try_into()
                    .map(u64::from_be_bytes)
                    .map_err(|_| corrupt())
            };
            Ok((
                CreditWindow {
                    tip: word(0)?,
                    below: word(8)?,
                },
                word(16)?,
            ))
        })
        .transpose()
}

/// GLOBAL frame `frame` executes session `id`'s header of frame
/// `header_frame`, anchored at GLOBAL frame `anchor`: record it, and return
/// what the record said of its parent. One fixed-size record per session, in
/// GLOBAL's committed state like [`credit_window`], so it follows a restart,
/// a rollback and a state jump. It is kept when the session closes: a closed
/// session's headers up to its checkpoint still execute.
pub fn execute_anchor(
    state: &HypergraphState,
    frame: u64,
    id: &[u8; 32],
    header_frame: u64,
    anchor: u64,
) -> Result<ParentAnchor> {
    let recorded = executed_anchor(state, id)?;
    let (first, window) = CreditWindow::execute(recorded.map(|(window, _)| window), header_frame);
    if !first {
        return Ok(ParentAnchor::Decided);
    }
    let unknown = ParentAnchor::Unrecorded { parent_from: 0 };
    let (parent, tip_anchor) = match recorded {
        Some((before, tip_anchor)) if header_frame < before.tip => (unknown, tip_anchor),
        None | Some((_, 0)) => (unknown, anchor),
        Some((before, tip_anchor)) => {
            // The frames GLOBAL skipped between the two; the window decided
            // a header at the tip already.
            let skipped = header_frame.saturating_sub(before.tip).saturating_sub(1);
            let parent = match skipped {
                0 => ParentAnchor::Recorded(tip_anchor),
                _ => ParentAnchor::Unrecorded {
                    parent_from: tip_anchor.saturating_add(skipped),
                },
            };
            (parent, anchor)
        }
    };
    let mut bytes = Vec::with_capacity(24);
    bytes.extend_from_slice(&window.tip.to_be_bytes());
    bytes.extend_from_slice(&window.below.to_be_bytes());
    bytes.extend_from_slice(&tip_anchor.to_be_bytes());
    write(state, frame, b"storage-anchor", id, &bytes)?;
    Ok(parent)
}

/// The reward ring of each of a session's members, in member order, fixed at
/// the session's first rewarded frame. Every frame the session certified is
/// rewarded with these rings, whatever the members' allocations became after
/// a succession, split or merge.
pub fn session_rings(state: &impl Records, id: &[u8; 32]) -> Result<Option<Vec<u8>>> {
    read(state, b"rings", id)
}

/// Record [`session_rings`] once. A recorded snapshot is never replaced.
pub fn record_session_rings(
    state: &HypergraphState,
    frame: u64,
    id: &[u8; 32],
    rings: &[u8],
) -> Result<()> {
    let members = session(state, id)?
        .ok_or_else(|| invalid("ring snapshot for an absent session"))?
        .members
        .len();
    if rings.len() != members {
        return Err(invalid(
            "ring snapshot does not cover the session's members",
        ));
    }
    if read(state, b"rings", id)?.is_some() {
        return Err(invalid("session rings already recorded"));
    }
    write(state, frame, b"rings", id, rings)
}

/// Whether `submission` can no longer change anything: its request already
/// activated, its source's seal is recorded, or the source was fenced.
/// Proposers leave such copies out (every member of a closing committee
/// submits, and resubmits until its own view shows the seal recorded).
pub fn submission_settled(
    state: &impl Records,
    submission: &CertificateSubmission,
) -> Result<bool> {
    let key = seal_key(&submission.seal.request, &submission.seal.session);
    Ok(
        read(state, b"activated", &submission.seal.request)?.is_some()
            || read(state, b"seal", &key)?.is_some()
            || read(state, b"fence", &key)?.is_some(),
    )
}

/// Whether the committee-handoff flag day ([`LegacyHistory::Discard`]) has
/// run: ring keys recorded, gridless applications given a root shard and
/// off-grid allocations moved onto the grid.
///
/// [`LegacyHistory::Discard`]: quil_types::consensus::LegacyHistory::Discard
pub fn flag_day_applied(state: &impl Records) -> Result<bool> {
    Ok(read(state, b"flag-day", b"legacy-discarded")?.is_some())
}

/// Record that the flag day ran at `frame`.
pub fn record_flag_day(state: &HypergraphState, frame: u64) -> Result<()> {
    write(
        state,
        frame,
        b"flag-day",
        b"legacy-discarded",
        &frame.to_be_bytes(),
    )
}

/// A member's prover address and ring key, read from its allocation on the
/// session's filter or, before a split or merge moves it, on one of the
/// sources'. A member without an allocation ranks last.
fn member_ring_key(
    state: &HypergraphState,
    member: &[u8],
    filters: &[&[u8]],
) -> Result<(Vec<u8>, super::prover_rings::RingKey)> {
    use crate::global_schema::read_field;
    let va_disc = vertex_adds_discriminator()?;
    for filter in filters {
        let address = super::materialize::allocation_address(member, filter)?;
        let Some(blob) = state.get(&GLOBAL_INTRINSIC_ADDRESS[..], &address, &va_disc)? else {
            continue;
        };
        if blob.is_empty() {
            continue;
        }
        let allocation = crate::prover_registry::rebuild_vertex_tree_from_blob(&blob);
        let Some(prover) = read_field(&allocation, "allocation:ProverAllocation", "Prover") else {
            continue;
        };
        if let Some(key) = super::prover_rings::read_key(&allocation) {
            return Ok((prover, key));
        }
        let u64_of = |tree: &quil_tries::VectorCommitmentTree, class: &str, field: &str| {
            read_field(tree, class, field)
                .and_then(|bytes| <[u8; 8]>::try_from(bytes.as_slice()).ok())
                .map_or(0, u64::from_be_bytes)
        };
        let seniority = state
            .get(&GLOBAL_INTRINSIC_ADDRESS[..], &prover, &va_disc)?
            .map(|blob| crate::prover_registry::rebuild_vertex_tree_from_blob(&blob))
            .map_or(0, |tree| u64_of(&tree, "prover:Prover", "Seniority"));
        let confirmed = u64_of(
            &allocation,
            "allocation:ProverAllocation",
            "JoinConfirmFrameNumber",
        );
        return Ok((
            prover,
            super::prover_rings::preexisting(confirmed, seniority),
        ));
    }
    Ok((
        member.to_vec(),
        super::prover_rings::RingKey {
            cohort: u64::MAX,
            seniority: 0,
        },
    ))
}

/// Under the seniority ring rule, a new session's rings are fixed when it is
/// created (`prover_rings`), from its members' allocations on its filter or on
/// `sources`' filters. A session a split or merge creates (`one_cohort`)
/// ranks its members by seniority alone. Each member's allocation also records
/// its ring, so a split's reassignment carries it to the child.
fn record_member_rings(
    state: &HypergraphState,
    frame: u64,
    id: &[u8; 32],
    created: &Session,
    sources: &[Vec<u8>],
    one_cohort: bool,
) -> Result<()> {
    if !super::prover_rings::governs(frame) {
        return Ok(());
    }
    let mut filters: Vec<&[u8]> = vec![created.filter.as_slice()];
    filters.extend(
        sources
            .iter()
            .map(Vec::as_slice)
            .filter(|f| *f != created.filter.as_slice()),
    );
    let keyed = created
        .members
        .iter()
        .map(|member| member_ring_key(state, member, &filters))
        .collect::<Result<Vec<_>>>()?;
    let ranked: Vec<(&[u8], super::prover_rings::RingKey)> = keyed
        .iter()
        .map(|(address, key)| (address.as_slice(), *key))
        .collect();
    let rings = super::prover_rings::assign(&ranked, one_cohort);
    record_session_rings(state, frame, id, &rings)?;
    let va_disc = vertex_adds_discriminator()?;
    for (member, ring) in created.members.iter().zip(&rings) {
        for filter in &filters {
            let address = super::materialize::allocation_address(member, filter)?;
            let Some(blob) = state.get(&GLOBAL_INTRINSIC_ADDRESS[..], &address, &va_disc)? else {
                continue;
            };
            if blob.is_empty() {
                continue;
            }
            let mut allocation = crate::prover_registry::rebuild_vertex_tree_from_blob(&blob);
            if crate::global_schema::read_field(&allocation, "allocation:ProverAllocation", "Ring")
                .as_deref()
                != Some(&[*ring][..])
            {
                crate::global_schema::write_field(
                    &mut allocation,
                    "allocation:ProverAllocation",
                    "Ring",
                    &[*ring],
                )?;
                state.set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &address,
                    &va_disc,
                    frame,
                    crate::prover_registry::vertex_tree_to_blob(&allocation),
                )?;
            }
            break;
        }
    }
    Ok(())
}

#[path = "handoff_history.rs"]
pub mod history;

#[path = "handoff_frames.rs"]
pub mod frames;

#[path = "handoff_schedule.rs"]
pub mod schedule;

#[path = "handoff_legacy.rs"]
pub mod legacy;

#[path = "handoff_presence.rs"]
pub mod presence;

#[path = "handoff_exclusion.rs"]
pub mod exclusion;

#[path = "handoff_silence.rs"]
pub mod silence;

#[path = "handoff_superseded.rs"]
pub mod superseded;

#[path = "handoff_fee_fence.rs"]
pub mod fee_fence;

#[cfg(test)]
#[path = "handoff_tests.rs"]
mod tests;
