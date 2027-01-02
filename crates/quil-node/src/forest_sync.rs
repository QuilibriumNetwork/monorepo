//! Reusable forest Merkle-diff sync helpers (shared by the worker
//! [`ProverTreeSyncer`](crate::prover_tree_syncer_prod) and the archive
//! state-jump).
//!
//! Each pull authenticates an efficient Merkle diff of the COMMITMENT
//! (forest JMT) via [`quil_forest::diff_leaves`] through a gRPC-backed
//! [`RemoteTreeReader`](quil_rpc::RemoteTreeReader), then downloads the readable DATA:
//! each changed leaf names a vertex whose blob is verified and committed in
//! the same bounded transaction as that leaf, in the blob keyspace — where `get_vertex_data` / the prover registry read
//! (they do NOT read the forest). A failed or interrupted download cannot
//! leave a new tree head whose data is missing.

use std::sync::Arc;

use quil_engine::prover_tree_syncer::ShardHeight;
use quil_hypergraph::addressing::get_bloom_filter_indices;
use quil_rpc::sync_pace::{PeerPace, Wait, PACE_GIVEN_UP};
use quil_rpc::{ArchiveClient, RemoteTreeReader};
use quil_types::error::{QuilError, Result};
use quil_types::store::ShardKey;
use tracing::{info, warn};

use crate::archive_failures::Failure;
use crate::sync_spent::{root_read, Spent};

pub(crate) const EMPTY_PHASE_ROOT: [u8; 32] = *b"SPARSE_MERKLE_PLACEHOLDER_HASH__";

/// The GLOBAL prover tree. The prover-tree resets wiped all four of its
/// phases on the archives and reseeded phase 0 only.
const PROVER_SHARD: [u8; 32] = [0xff; 32];

/// One whole-tree sync per tree at a time. The initial, periodic and
/// gossip-bootstrap prover-tree syncs (and a state-jump) each walked the same
/// tree from the same archives at once; a sync that waits here finds the
/// tree already current and transfers little.
pub(crate) async fn tree_sync_turn(
    crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
    shard_id: &[u8],
) -> tokio::sync::OwnedMutexGuard<()> {
    type Turns = std::collections::HashMap<(usize, Vec<u8>), Arc<tokio::sync::Mutex<()>>>;
    static TURNS: std::sync::LazyLock<std::sync::Mutex<Turns>> =
        std::sync::LazyLock::new(Default::default);
    // Keyed by store as well: a scratch tree (historical committees) never
    // waits on the node's own.
    let key = (Arc::as_ptr(crdt) as usize, shard_id.to_vec());
    let turn = TURNS.lock().unwrap().entry(key).or_default().clone();
    match turn.clone().try_lock_owned() {
        Ok(guard) => guard,
        Err(_) => {
            info!(shard = %hex::encode(shard_id),
                "tree sync: another sync of this tree is running; waiting for it");
            turn.lock_owned().await
        }
    }
}

pub(crate) fn is_empty_phase_root(root: &[u8]) -> bool {
    root == [0u8; 32] || root == EMPTY_PHASE_ROOT
}

pub(crate) fn phase_anchor(root: &[u8]) -> Result<Option<[u8; 32]>> {
    if root.is_empty() {
        return Ok(None);
    }
    root.try_into().map(Some).map_err(|_| {
        QuilError::InvalidArgument("phase anchor must contain exactly 32 bytes".into())
    })
}

/// The root each phase of the GLOBAL prover tree is pinned to by a header
/// committing `root` and `aux`, its `prover_tree_aux_roots`: phases 1 and 3
/// where it commits one. Phase 2, the denormalized allocation index, is
/// committed by no header. Empty: unpinned.
pub(crate) fn prover_tree_pins<'a>(root: &'a [u8], aux: &'a [Vec<u8>]) -> [&'a [u8]; 4] {
    let pin = |index: usize| -> &'a [u8] {
        aux.get(index)
            .filter(|_| !root.is_empty())
            .filter(|committed| committed.len() == 32)
            .map_or(&[], Vec::as_slice)
    };
    [root, pin(0), &[], pin(2)]
}

#[async_trait::async_trait]
trait PhaseSourceLookup {
    async fn head(&mut self, shard: &[u8], phase: u32) -> Result<Option<(u64, Vec<u8>)>>;
    async fn resolve(
        &mut self,
        shard: &[u8],
        phase: u32,
        root: &[u8; 32],
    ) -> Result<Option<(u64, u64)>>;
    /// The root of `phase` at `version`, `None` where the archive lacks it.
    async fn root_at(&mut self, shard: &[u8], phase: u32, version: u64)
        -> Result<Option<[u8; 32]>>;
}

#[async_trait::async_trait]
impl PhaseSourceLookup for ArchiveClient {
    async fn head(&mut self, shard: &[u8], phase: u32) -> Result<Option<(u64, Vec<u8>)>> {
        root_read(quil_rpc::forest_sync_reader::forest_head(
            self,
            shard.to_vec(),
            phase,
        ))
        .await
        .map_err(|e| QuilError::Internal(format!("get_forest_head: {e}")))
    }

    async fn resolve(
        &mut self,
        shard: &[u8],
        phase: u32,
        root: &[u8; 32],
    ) -> Result<Option<(u64, u64)>> {
        root_read(quil_rpc::forest_sync_reader::resolve_forest_root(
            self,
            shard.to_vec(),
            phase,
            root.to_vec(),
        ))
        .await
        .map_err(|e| QuilError::Internal(format!("resolve_root: {e}")))
    }

    async fn root_at(
        &mut self,
        shard: &[u8],
        phase: u32,
        version: u64,
    ) -> Result<Option<[u8; 32]>> {
        root_read(quil_rpc::forest_sync_reader::forest_root_at(
            self,
            shard.to_vec(),
            phase,
            version,
        ))
        .await
        .map_err(|e| QuilError::Internal(format!("get_forest_node: {e}")))
    }
}

#[derive(Debug, PartialEq)]
enum PhaseSource {
    Empty,
    /// This node already holds the committed phase, whole.
    Held,
    Tree {
        version: u64,
        root: [u8; 32],
        global_frame: u64,
    },
}

/// Resolve a committed root independently of the peer's advancing live head.
/// Empty source state is successful only when the local physical tree is empty
/// too (see [`empty_source`]); sync cannot delete stale state just by skipping
/// a missing peer phase.
async fn resolve_phase_source(
    source: &mut impl PhaseSourceLookup,
    crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
    shard: &[u8],
    phase: u32,
    expected: &[u8],
) -> Result<Option<PhaseSource>> {
    if let Some(anchor) = phase_anchor(expected)? {
        if is_empty_phase_root(&anchor) {
            return empty_source(
                crdt,
                shard,
                phase,
                "the committed root of this phase is empty",
            )
            .await;
        }
        if let Some((version, global_frame)) = source.resolve(shard, phase, &anchor).await? {
            return Ok(Some(PhaseSource::Tree {
                version,
                root: anchor,
                global_frame,
            }));
        }
        // Phase 0 also supplies the frame cursor, so a root match without a
        // retained root-to-frame mapping is insufficient for that phase.
        if phase != 0 {
            if let Some((version, root)) = source.head(shard, phase).await? {
                if root.as_slice() == anchor {
                    return Ok(Some(PhaseSource::Tree {
                        version,
                        root: anchor,
                        global_frame: 0,
                    }));
                }
            }
            if shard == PROVER_SHARD.as_slice() && holds_whole_phase(crdt, shard, phase, anchor)? {
                return Ok(Some(PhaseSource::Held));
            }
        }
        return Ok(None);
    }
    match source.head(shard, phase).await? {
        None => empty_source(crdt, shard, phase, "the archive holds no such phase").await,
        Some((version, root)) => {
            let root = phase_anchor(&root)?
                .ok_or_else(|| QuilError::InvalidArgument("peer forest head has no root".into()))?;
            Ok(Some(PhaseSource::Tree {
                version,
                root,
                global_frame: 0,
            }))
        }
    }
}

/// Whether this node's `phase` has `root` and no interrupted sync left part of
/// it uninstalled.
fn holds_whole_phase(
    crdt: &quil_hypergraph::HypergraphCrdt,
    shard: &[u8],
    phase: u32,
    root: [u8; 32],
) -> Result<bool> {
    Ok(
        crdt.current_forest_phase_root(shard, phase as usize)? == root
            && !crdt
                .incomplete_scopes(shard, &[])?
                .iter()
                .any(|(scope, _)| u32::from(*scope) == phase),
    )
}

/// The first auxiliary phase of the GLOBAL prover tree pinned to a root that
/// `source` cannot serve and this node does not hold. Asked before phase 0
/// installs, so that a refusal leaves the tree as it was. An empty root needs
/// no source.
async fn unserved_pinned_phase(
    source: &mut impl PhaseSourceLookup,
    crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
    shard: &[u8],
    expected: [&[u8]; 4],
) -> Result<Option<u32>> {
    if shard != PROVER_SHARD.as_slice() {
        return Ok(None);
    }
    for phase in 1u32..4 {
        let root = expected[phase as usize];
        if root.is_empty() || is_empty_phase_root(root) {
            continue;
        }
        if resolve_phase_source(source, crdt, shard, phase, root)
            .await?
            .is_none()
        {
            return Ok(Some(phase));
        }
    }
    Ok(None)
}

/// Times the heads of an unpinned pull are read again because the archive
/// executed a frame between two of the reads.
const HEAD_READS: usize = 3;

/// What an unpinned phase of the GLOBAL prover tree is pulled from.
#[derive(Debug, PartialEq)]
enum Settled {
    /// As [`resolve_phase_source`] finds it.
    Unsettled,
    Empty,
    Tree {
        version: u64,
        root: [u8; 32],
        global_frame: u64,
    },
}

/// The tree a phase's head names, `None` for a phase the source lacks.
async fn head_tree(
    source: &mut impl PhaseSourceLookup,
    shard: &[u8],
    phase: u32,
) -> Result<Option<(u64, [u8; 32])>> {
    let Some((version, root)) = source.head(shard, phase).await? else {
        return Ok(None);
    };
    let root = phase_anchor(&root)?
        .ok_or_else(|| QuilError::InvalidArgument("peer forest head has no root".into()))?;
    Ok(Some((version, root)))
}

/// Settle, before phase 0 installs, what each phase of the GLOBAL prover tree
/// that `expected` does not pin is pulled from, so that all belong to the
/// frame of phase 0. A source executes frames while it is pulled from: a head
/// read after phase 0 installed can be a later frame's, and no header commits
/// phase 2 to tell. `None` when this source cannot give such a set.
async fn settle_unpinned_phases(
    source: &mut impl PhaseSourceLookup,
    shard: &[u8],
    expected: [&[u8]; 4],
) -> Result<Option<[Settled; 4]>> {
    for _ in 0..HEAD_READS {
        let mut settled = [const { Settled::Unsettled }; 4];
        let first = match phase_anchor(expected[0])? {
            Some(root) if is_empty_phase_root(&root) => return Ok(Some(settled)),
            Some(root) => source
                .resolve(shard, 0, &root)
                .await?
                .map(|(version, frame)| (version, root, Some(frame))),
            None => head_tree(source, shard, 0)
                .await?
                .map(|(version, root)| (version, root, None)),
        };
        // `resolve_phase_source` refuses a phase 0 the source lacks.
        let Some((version, root, frame)) = first else {
            return Ok(Some(settled));
        };
        settled[0] = Settled::Tree {
            version,
            root,
            global_frame: frame.unwrap_or(0),
        };
        for phase in 1u32..4 {
            if expected[phase as usize].is_empty() {
                settled[phase as usize] = match head_tree(source, shard, phase).await? {
                    None => Settled::Empty,
                    Some((version, root)) => Settled::Tree {
                        version,
                        root,
                        global_frame: 0,
                    },
                };
            }
        }
        // Still at phase 0's root after the heads were read: no frame came
        // between.
        if head_tree(source, shard, 0)
            .await?
            .is_some_and(|(_, head)| head == root)
        {
            return Ok(Some(settled));
        }
        let Some(frame) = frame else { continue };
        for phase in 1u32..4 {
            let settled = &mut settled[phase as usize];
            if let Settled::Tree { version, root, .. } = *settled {
                let Some(older) = phase_as_of(source, shard, phase, (version, root), frame).await?
                else {
                    return Ok(None);
                };
                *settled = older;
            }
        }
        return Ok(Some(settled));
    }
    Ok(None)
}

/// The version of `phase` that `frame` left, of a source whose head is `head`
/// and may be later. Each version is one frame's, so the last one no later
/// than `frame` is found by halving, from the head back. `None` when the
/// source no longer holds it or cannot tell.
///
/// Each executed frame records its versions. One with no frame on record was
/// synced, or its record is pruned: as the head it is taken, for no frame
/// changed it since. Below a later version it is refused, for a sync leaves
/// one per chunk, and the tree between two chunks is no frame's. So is a phase
/// whose first version is later: a sync can have written that version, and
/// then it does not tell that the phase was empty before.
async fn phase_as_of(
    source: &mut impl PhaseSourceLookup,
    shard: &[u8],
    phase: u32,
    head: (u64, [u8; 32]),
    frame: u64,
) -> Result<Option<Settled>> {
    let tree = |(version, root)| Settled::Tree {
        version,
        root,
        global_frame: 0,
    };
    match source.resolve(shard, phase, &head.1).await? {
        Some((_, changed)) if changed > frame => {}
        _ => return Ok(Some(tree(head))),
    }
    // `later` is later than `frame`; no version on record below `first` is.
    // `below` is the tree before `first`, if it is on record.
    let (mut first, mut later, mut step) = (0, head.0, 1u64);
    let mut below = None;
    while first < later {
        let mid = (first + (later - first) / 2).max(later.saturating_sub(step));
        step = step.saturating_mul(2);
        let root = source.root_at(shard, phase, mid).await?;
        let changed = match &root {
            None => None,
            Some(root) => source.resolve(shard, phase, root).await?,
        };
        match changed {
            Some((version, changed)) if changed > frame && version <= mid => later = mid,
            Some((version, changed)) if changed <= frame && version >= mid => {
                below = root.map(|root| tree((mid, root)));
                first = mid + 1;
            }
            None => {
                below = None;
                first = mid + 1;
            }
            // The record is of another version with this root.
            Some(_) => return Ok(None),
        }
    }
    Ok(below)
}

/// The source holds nothing in `phase`: in step when the local tree is empty
/// too, otherwise refused, except for an auxiliary phase (removes or
/// hyperedges) of the GLOBAL prover tree. A store that synced that tree before
/// the prover-tree resets keeps the phases they emptied, which no sync would
/// ever remove, and its tombstones hide re-created allocations; such a phase
/// is emptied here. Phase 0 and application shards stay refused.
async fn empty_source(
    crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
    shard: &[u8],
    phase: u32,
    reason: &'static str,
) -> Result<Option<PhaseSource>> {
    let local = crdt.current_forest_phase_root(shard, phase as usize)?;
    if is_empty_phase_root(&local) {
        if shard == PROVER_SHARD.as_slice() && phase != 0 {
            let (c, sid) = (crdt.clone(), shard.to_vec());
            tokio::task::spawn_blocking(move || {
                c.resume_empty_shard_phase_wipe(&sid, phase as usize, local)
            })
            .await
            .map_err(|e| QuilError::Internal(format!("phase wipe resume task: {e}")))??;
        }
        return Ok(Some(PhaseSource::Empty));
    }
    if shard != PROVER_SHARD.as_slice() || phase == 0 {
        return Ok(None);
    }
    let c = crdt.clone();
    let leaves =
        tokio::task::spawn_blocking(move || c.wipe_pulled_prover_phase(phase as usize, local))
            .await
            .map_err(|e| QuilError::Internal(format!("phase wipe task: {e}")))??;
    info!(shard = %hex::encode(shard), phase, leaves, reason,
        "prover tree sync: emptied a local phase that predates the prover-tree reset");
    Ok(Some(PhaseSource::Empty))
}

/// A shard's local root per phase; `None` where it could not be read.
type PhaseRoots = [Option<[u8; 32]>; 4];

/// A sync of an application shard's four phases, which only together are a
/// frame's state: listed as partly installed from its first chunk until all
/// four are whole ([`Self::finish`]), and refused once a frame of the shard
/// materialized since [`Self::prepare`], whose writes it would undo. While it
/// lives a worker of the shard holds the frames that do not start from its
/// state ([`quil_hypergraph::HypergraphCrdt::install_running`]), so a shard
/// that makes a frame every few seconds does not refuse each sync in turn.
pub struct ShardInstall {
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    app: Vec<u8>,
    filter: Vec<u8>,
    roots: Vec<Vec<u8>>,
    /// Remove the local leaves the pinned state lacks; a sync keeps them
    /// otherwise.
    removes: bool,
    /// The shard's bit path, and its height when the pinned state was
    /// checked. `None` where no unified application tree holds the shard:
    /// such a sync is not guarded.
    guards: Option<(Vec<bool>, ShardHeight)>,
    /// The local phase roots at [`Self::begin`], `None` for a root that could
    /// not be read.
    began: std::sync::OnceLock<PhaseRoots>,
    removed: std::sync::atomic::AtomicUsize,
    /// Called with each phase pinned empty between the two reads of its root,
    /// where a test's frame lands.
    #[cfg(test)]
    pub(crate) between_reads: std::sync::OnceLock<Box<dyn Fn(u32) + Send + Sync>>,
    /// A pull of the GLOBAL prover tree ([`Self::prover_tree`]).
    prover: Option<ProverPull>,
}

/// How far a pull of the GLOBAL prover tree got.
#[derive(Default)]
struct ProverPull {
    phases_done: std::sync::atomic::AtomicU32,
    whole: std::sync::atomic::AtomicBool,
}

/// The phases whole when a pull of the GLOBAL prover tree last stopped with
/// the tree partly pulled; `None` when none did in this process since one
/// ended whole.
static PROVER_PHASES_DONE: std::sync::Mutex<Option<u32>> = std::sync::Mutex::new(None);

/// See [`PROVER_PHASES_DONE`]; for the lines of the execution hold.
pub(crate) fn prover_phases_done() -> Option<u32> {
    *PROVER_PHASES_DONE.lock().unwrap_or_else(|p| p.into_inner())
}

impl Drop for ShardInstall {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        // Failed, refused by its archive, or cancelled: all end here.
        if let Some(pull) = &self.prover {
            let phases_done = pull.phases_done.load(Ordering::Relaxed);
            if !pull.whole.load(Ordering::Relaxed)
                && self.crdt.prover_tree_unfinished().unwrap_or(true)
            {
                *PROVER_PHASES_DONE.lock().unwrap_or_else(|p| p.into_inner()) = Some(phases_done);
                if let Some(attempts) =
                    quil_engine::bounded_warn::due("prover tree pull stopped partway", &[], &[])
                {
                    warn!(
                        attempts,
                        phases_done,
                        phases = 4,
                        source = "an archive peer",
                        scope = "this node",
                        action = "none while a later pull completes it; if this repeats, check \
                                  the connection to the archives",
                        "prover tree pull stopped partway: the tree stays listed as partly \
                         pulled until a pull ends whole"
                    );
                }
            }
        }
        if let Some((bits, _)) = &self.guards {
            self.crdt.install_ended(&self.app, bits);
        }
    }
}

impl ShardInstall {
    /// Prepare a sync of `filter` to the pinned phase `roots`, from which on
    /// the shard's frames are held. Ask before the first wait of the sync: a
    /// frame materialized before this is seen only from `since`, the height
    /// read before `roots` were checked.
    pub fn prepare(
        crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
        filter: &[u8],
        roots: &[Vec<u8>],
        removes: bool,
        since: Option<&ShardHeight>,
    ) -> Result<Self> {
        let bits = (crdt.unified_tree() && filter.len() >= 32 && filter[..32] != PROVER_SHARD)
            .then(|| crdt.canonical_bits_for_filter(filter))
            .flatten();
        let app = filter[..filter.len().min(32)].to_vec();
        let guards = match bits {
            Some(bits) => {
                let height = match since {
                    Some(since) => since.clone(),
                    None => ShardHeight::read(crdt, filter)?,
                };
                crdt.install_started(&app, &bits);
                Some((bits, height))
            }
            None => None,
        };
        Ok(Self {
            crdt: crdt.clone(),
            app,
            filter: filter.to_vec(),
            roots: roots.to_vec(),
            removes,
            guards,
            began: Default::default(),
            removed: Default::default(),
            #[cfg(test)]
            between_reads: Default::default(),
            prover: None,
        })
    }

    /// A pull of the GLOBAL prover tree's four phases: listed as partly
    /// pulled from its first write until all four are whole, and GLOBAL
    /// execution waits meanwhile
    /// ([`quil_hypergraph::HypergraphCrdt::prover_tree_unfinished`]).
    fn prover_tree(crdt: &Arc<quil_hypergraph::HypergraphCrdt>) -> Self {
        Self {
            crdt: crdt.clone(),
            app: PROVER_SHARD.to_vec(),
            filter: PROVER_SHARD.to_vec(),
            roots: Vec::new(),
            removes: false,
            guards: None,
            began: Default::default(),
            removed: Default::default(),
            #[cfg(test)]
            between_reads: Default::default(),
            prover: Some(ProverPull::default()),
        }
    }

    /// A phase is whole.
    fn phase_done(&self) {
        if let Some(pull) = &self.prover {
            pull.phases_done
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Read the state the sync starts from, once it is the only sync of this
    /// tree ([`tree_sync_turn`]): what another one installed before is not a
    /// frame's. Refused if a frame materialized since the pinned state was
    /// checked, or if the sync removes leaves of a range wider than the shard
    /// and another shard has frames in it by now: they are past that state.
    pub(crate) async fn begin(&self) -> Result<()> {
        let Some((_, since)) = &self.guards else {
            return Ok(());
        };
        // The roots before the height: a frame between the two moved it, and
        // one after them changes a root.
        self.began.get_or_init(|| {
            std::array::from_fn(|phase| {
                let (set, phase) = phase_strs(phase as u32);
                self.crdt
                    .sub_shard_commitment_for_filter(set, phase, &self.filter)
                    .try_into()
                    .ok()
            })
        });
        let now = ShardHeight::read(&self.crdt, &since.filter)?;
        if now != *since {
            return Err(QuilError::ExecutionUnavailable(format!(
                "{} from frame {} to frame {} of the shard itself before the install began; retry \
                 from a current checkpoint",
                quil_hypergraph::crdt::SYNC_PHASE_ADVANCED,
                since.frame,
                now.frame
            )));
        }
        if !self.removes || self.filter == since.filter {
            return Ok(());
        }
        let (crdt, shard, range) = (self.crdt.clone(), since.filter.clone(), self.filter.clone());
        let alone = tokio::task::spawn_blocking(move || {
            quil_engine::worker_payload_eviction::only_shard_within(&crdt, &shard, &range)
        })
        .await
        .map_err(|e| QuilError::Internal(format!("shards held: {e}")))??;
        if alone {
            return Ok(());
        }
        Err(QuilError::ExecutionUnavailable(format!(
            "{} by frames of another shard in the range to install before the install began; the \
             next attempt keeps their leaves",
            quil_hypergraph::crdt::SYNC_PHASE_ADVANCED
        )))
    }

    /// The pinned roots, for a sync that removes.
    fn removing(&self) -> Option<&[Vec<u8>]> {
        self.removes.then_some(self.roots.as_slice())
    }

    /// Whether the sync removes the local leaves its pinned state lacks.
    pub(crate) fn removes(&self) -> bool {
        self.removes
    }

    /// How many local leaves were removed so far.
    pub fn removed(&self) -> usize {
        self.removed.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Take the plan of `phase`, unless the phase changed since the start:
    /// the sync has not written it yet, so a frame did, and a plan made after
    /// it would take that frame's leaves for foreign ones.
    fn admit(&self, phase: u32, plan: &mut quil_hypergraph::crdt::ForestSyncPlan) -> Result<()> {
        if self.prover.is_some() {
            plan.part_of_install();
            return Ok(());
        }
        if self.guards.is_none() {
            return Ok(());
        }
        let began = self
            .began
            .get()
            .ok_or_else(|| QuilError::Internal("shard install planned before it began".into()))?;
        let holds =
            |root: [u8; 32]| quil_forest::subtree_proof::same_root(&root, &plan.planned_from());
        // Another sync may have brought the phase to its pinned root already.
        let pinned = self
            .roots
            .get(phase as usize)
            .map(|root| phase_anchor(root));
        let pinned = pinned.transpose()?.flatten();
        if began[phase as usize].is_some_and(|began| !holds(began)) && !pinned.is_some_and(holds) {
            return Err(QuilError::ExecutionUnavailable(format!(
                "{} by a frame of the shard itself before phase {phase} was planned; retry from a \
                 current checkpoint",
                quil_hypergraph::crdt::SYNC_PHASE_ADVANCED
            )));
        }
        plan.part_of_install();
        Ok(())
    }

    /// End the sync once every phase is done at its root in `reached`: the
    /// shard is no longer listed as partly installed if it holds all four,
    /// and stays listed, with an error, if a frame changed one meanwhile.
    pub(crate) async fn finish(&self, reached: [[u8; 32]; 4]) -> Result<()> {
        if let Some(pull) = &self.prover {
            let c = self.crdt.clone();
            let settled = tokio::task::spawn_blocking(move || c.settle_prover_tree(&reached))
                .await
                .map_err(|e| QuilError::Internal(format!("prover tree check: {e}")))??;
            if !settled {
                return Err(QuilError::ExecutionUnavailable(format!(
                    "{} before all four phases were whole: the prover tree stays listed as \
                     partly pulled",
                    quil_hypergraph::crdt::SYNC_PHASE_ADVANCED
                )));
            }
            pull.whole.store(true, std::sync::atomic::Ordering::Relaxed);
            *PROVER_PHASES_DONE.lock().unwrap_or_else(|p| p.into_inner()) = None;
            return Ok(());
        }
        let Some((bits, _)) = &self.guards else {
            return Ok(());
        };
        let mut tries = 0;
        loop {
            if !self.crdt.sync_incomplete(&self.app, bits)? {
                return Ok(());
            }
            let (c, app, bits) = (self.crdt.clone(), self.app.clone(), bits.clone());
            let settled =
                tokio::task::spawn_blocking(move || c.settle_synced_subtree(&app, &bits, &reached))
                    .await
                    .map_err(|e| QuilError::Internal(format!("shard install check: {e}")))?;
            match settled {
                Ok(true) => return Ok(()),
                Ok(false) => {
                    return Err(QuilError::ExecutionUnavailable(format!(
                        "{} before all four phases were whole: the shard stays listed as partly \
                         installed; retry from a current checkpoint",
                        quil_hypergraph::crdt::SYNC_PHASE_ADVANCED
                    )))
                }
                // A sibling shard's commit moved the tree under the check.
                Err(e)
                    if quil_hypergraph::crdt::sync_phase_advanced(&e)
                        && tries < MAX_SYNC_REBASES =>
                {
                    tries += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Remove every local leaf of `phase` under shard `filter` (`bit_path` in its
/// application `app`), whose root `install` pins as empty. No archive is
/// read, and leaves outside the filter stay. A leaf there once the removal is
/// done is a frame's: it stays, and the install ends.
pub(crate) async fn empty_subtree_phase(
    crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
    app: &[u8],
    filter: &[u8],
    phase: u32,
    bit_path: Vec<bool>,
    install: &ShardInstall,
) -> Result<()> {
    let root = phase_anchor(install.roots.get(phase as usize).map_or(&[], Vec::as_slice))?
        .filter(|root| is_empty_phase_root(root))
        .ok_or_else(|| QuilError::InvalidArgument("the pinned phase is not empty".into()))?;
    let (set, phase_name) = phase_strs(phase);
    let whole = bit_path.is_empty();
    let phase_root = || -> Result<Vec<u8>> {
        Ok(if whole {
            crdt.current_forest_phase_root(app, phase as usize)?
                .to_vec()
        } else {
            crdt.sub_shard_commitment_for_filter(set, phase_name, filter)
        })
    };
    if !is_empty_phase_root(&phase_root()?) {
        let nothing = quil_forest::Forest::in_memory()
            .shard_phase_reader(app, quil_forest::PHASES[phase as usize]);
        let anchor = Some(quil_forest::SubtreeSyncAnchor::SubtreeRoot(root));
        // Only removals: there is no blob to fetch.
        let fetch = |leaves: Vec<_>| async move { Ok(vec![Vec::new(); leaves.len()]) };
        install_phase(
            crdt,
            app,
            filter,
            phase,
            0,
            bit_path,
            anchor,
            nothing,
            fetch,
            false,
            None,
            &Spent::for_install(),
            Some(install),
        )
        .await?;
    }
    #[cfg(test)]
    if let Some(frame) = install.between_reads.get() {
        frame(phase);
    }
    let left = phase_root()?;
    if !is_empty_phase_root(&left) {
        return Err(QuilError::ExecutionUnavailable(format!(
            "{} by a frame of the shard itself while phase {phase} was emptied; retry from a \
             current checkpoint",
            quil_hypergraph::crdt::SYNC_PHASE_ADVANCED
        )));
    }
    // A tree emptied leaf by leaf does not read as one never committed. The
    // wipe refuses a tree a frame wrote to since. One that already reads so
    // may be left of a wipe that stopped before its cleanup, which ends here.
    if whole && root == [0; 32] {
        let wiped = left == root;
        let (c, sid) = (crdt.clone(), app.to_vec());
        tokio::task::spawn_blocking(move || {
            if wiped {
                c.resume_empty_shard_phase_wipe(&sid, phase as usize, root)
            } else {
                c.wipe_shard_phase(&sid, phase as usize, EMPTY_PHASE_ROOT)
            }
        })
        .await
        .map_err(|e| QuilError::Internal(format!("phase wipe task: {e}")))??;
    }
    Ok(())
}

/// `(set, phase)` string pair — the blob keyspace keying, matching the CRDT.
pub(crate) fn phase_strs(phase: u32) -> (&'static str, &'static str) {
    match phase {
        0 => ("vertex", "adds"),
        1 => ("vertex", "removes"),
        2 => ("hyperedge", "adds"),
        _ => ("hyperedge", "removes"),
    }
}

/// The app ShardKey (blob-keyspace key) for a forest `shard_id` — its first 32
/// bytes are the app address `l2` (whether it is the app itself for a
/// single-shard app, or `app‖prefix` for a QUIL sub-shard).
pub(crate) fn app_shard_key(shard_id: &[u8]) -> Option<ShardKey> {
    if shard_id.len() < 32 {
        return None;
    }
    let mut l2 = [0u8; 32];
    l2.copy_from_slice(&shard_id[..32]);
    Some(ShardKey {
        l1: get_bloom_filter_indices(&l2, 256, 3),
        l2,
    })
}

/// Fetch the readable blobs for `leaves` (`None`: a removal, which needs
/// none). Tombstones are rebuilt from their leaves and local copies are
/// reused; the rest come from the archive in batched requests (one key per
/// request from an archive without them). Each blob is checked against its
/// authenticated leaf. The wait for the archive and the bytes it serves count
/// in `spent`.
async fn fetch_sync_blobs(
    client: &mut ArchiveClient,
    crdt: &quil_hypergraph::HypergraphCrdt,
    shard_id: &[u8],
    phase: u32,
    source_version: u64,
    leaves: &[([u8; 32], Option<Vec<u8>>)],
    spent: &Arc<Spent>,
) -> Result<Vec<Vec<u8>>> {
    use quil_hypergraph::crdt::sync_blob_matches;
    let shard = app_shard_key(shard_id)
        .ok_or_else(|| QuilError::InvalidArgument("invalid sync shard".into()))?;
    let (mut blobs, wanted) = held_sync_blobs(crdt, &shard, phase, leaves)?;
    if !wanted.is_empty() {
        let shard_bytes: Vec<u8> = shard.l1.iter().copied().chain(shard.l2).collect();
        let fetched =
            fetch_remote_blobs(client, &shard_bytes, phase, source_version, &wanted, spent).await?;
        for ((i, vertex_id), blob) in wanted.into_iter().zip(fetched) {
            let blob = blob.ok_or_else(|| {
                QuilError::ExecutionUnavailable(format!(
                    "peer did not serve blob {} at phase {phase}, version {source_version}",
                    hex::encode(&vertex_id),
                ))
            })?;
            let leaf = leaves[i]
                .1
                .as_deref()
                .expect("only leaves with values are fetched");
            if !sync_blob_matches(phase as usize, leaf, &blob)? {
                return Err(QuilError::InvalidArgument(
                    "peer served a blob not bound to its authenticated leaf".into(),
                ));
            }
            blobs[i] = Some(blob);
        }
    }
    Ok(blobs
        .into_iter()
        .map(|blob| blob.expect("every blob resolved"))
        .collect())
}

/// The blob of each leaf, `None` where it must be fetched, and the index and
/// vertex id of each blob to fetch.
type HeldBlobs = (Vec<Option<Vec<u8>>>, Vec<(usize, Vec<u8>)>);

/// The blobs of `leaves` a sync needs no fetch for ([`fetch_sync_blobs`]),
/// and the index and vertex id of each it must fetch. A held blob is reused
/// only when it matches its leaf and a sync would install it: one installed
/// from a source before the sync checked its fields is fetched again.
fn held_sync_blobs(
    crdt: &quil_hypergraph::HypergraphCrdt,
    shard: &ShardKey,
    phase: u32,
    leaves: &[([u8; 32], Option<Vec<u8>>)],
) -> Result<HeldBlobs> {
    use quil_hypergraph::crdt::{sync_blob_matches, sync_blob_refused_field};
    let mut blobs: Vec<Option<Vec<u8>>> = Vec::with_capacity(leaves.len());
    let mut wanted: Vec<(usize, Vec<u8>)> = Vec::new();
    for (i, (key, leaf)) in leaves.iter().enumerate() {
        let Some(leaf) = leaf else {
            // The prepared, root-checked GLOBAL diff proves absence. No
            // readable blob is fetched for a removed local-only record.
            blobs.push(Some(Vec::new()));
            continue;
        };
        if sync_blob_matches(phase as usize, leaf, &[])? {
            blobs.push(Some(Vec::new()));
            continue;
        }
        let mut vertex_id = shard.l2.to_vec();
        vertex_id.extend_from_slice(key);
        match crdt.peek_synced_blob(shard, phase as usize, &vertex_id) {
            Some(blob)
                if sync_blob_matches(phase as usize, leaf, &blob)?
                    && sync_blob_refused_field(phase as usize, &blob).is_none() =>
            {
                blobs.push(Some(blob))
            }
            _ => {
                blobs.push(None);
                wanted.push((i, vertex_id));
            }
        }
    }
    Ok((blobs, wanted))
}

async fn fetch_remote_blobs(
    client: &mut ArchiveClient,
    shard_bytes: &[u8],
    phase: u32,
    source_version: u64,
    wanted: &[(usize, Vec<u8>)],
    spent: &Arc<Spent>,
) -> Result<Vec<Option<Vec<u8>>>> {
    use quil_rpc::forest_sync_reader::{fetch_in_batches, retry_forest_read};
    let _fetching = spent.fetching();
    let keys: Vec<(Vec<u8>, u64)> = wanted
        .iter()
        .map(|(_, id)| (id.clone(), source_version))
        .collect();
    let batched = fetch_in_batches(keys.clone(), |chunk: Vec<(Vec<u8>, u64)>| {
        let (mut client, shard_bytes) = (client.clone(), shard_bytes.to_vec());
        let spent = spent.clone();
        async move {
            let _asking = spent.asking();
            let served = client.get_vertex_blobs(shard_bytes, phase, chunk).await;
            if let Ok(blobs) = &served {
                spent.fetched(blobs.iter().flatten().map(Vec::len).sum());
            }
            served
        }
    })
    .await;
    match batched {
        Ok(blobs) => Ok(blobs),
        Err(e) if e.is_unimplemented() => {
            let mut blobs = Vec::with_capacity(keys.len());
            for (id, version) in keys {
                let blob = retry_forest_read(|| {
                    let (mut client, shard_bytes, id) =
                        (client.clone(), shard_bytes.to_vec(), id.clone());
                    let spent = spent.clone();
                    async move {
                        let _asking = spent.asking();
                        let served = client
                            .get_vertex_blob_at(shard_bytes, phase, id, version)
                            .await;
                        if let Ok(blob) = &served {
                            spent.fetched(blob.as_ref().map_or(0, Vec::len));
                        }
                        served
                    }
                })
                .await
                .map_err(|e| QuilError::Internal(format!("get_vertex_blob: {e}")))?;
                blobs.push(blob);
            }
            Ok(blobs)
        }
        Err(e) => Err(QuilError::Internal(format!("get_vertex_blobs: {e}"))),
    }
}

/// How many times a sync rebases onto local commits before giving up.
const MAX_SYNC_REBASES: usize = 16;
/// How long a chunk waits out local writes staged but not yet committed.
const STAGED_WRITES_WAIT: std::time::Duration = std::time::Duration::from_secs(30);
/// How often a long install logs its progress between doublings.
const SYNC_PROGRESS_REPEAT: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// The tree head never advances without the data needed to read its new
/// leaves. Each bounded transaction is a resumable intermediate tree; only
/// the complete, current target root is reported as a successful sync.
/// A local commit landing mid-download rebases the plan (see
/// [`quil_hypergraph::HypergraphCrdt::rebase_phase_sync`]) rather than
/// discarding the download. `filter` names the shard in logs.
#[allow(clippy::too_many_arguments)]
async fn sync_phase_data(
    client: &mut ArchiveClient,
    handle: &tokio::runtime::Handle,
    crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
    shard_id: &[u8],
    filter: &[u8],
    phase: u32,
    source_version: u64,
    bit_path: Vec<bool>,
    anchor: Option<quil_forest::SubtreeSyncAnchor>,
    hold: bool,
    pace: Option<&Arc<PeerPace>>,
    install: Option<&ShardInstall>,
) -> Result<[u8; 32]> {
    let spent = Spent::for_archive(pace.cloned());
    let mut remote =
        RemoteTreeReader::new(client.clone(), handle.clone(), shard_id.to_vec(), phase)
            .labelled(filter.to_vec())
            .metered(spent.clone());
    if let Some(pace) = pace {
        remote = remote.paced(pace.clone());
    }
    let (client, store, shard) = (client.clone(), crdt.clone(), shard_id.to_vec());
    let fetching = spent.clone();
    let fetch = move |leaves: Vec<([u8; 32], Option<Vec<u8>>)>| {
        let (mut client, store, shard) = (client.clone(), store.clone(), shard.clone());
        let spent = fetching.clone();
        async move {
            fetch_sync_blobs(
                &mut client,
                &store,
                &shard,
                phase,
                source_version,
                &leaves,
                &spent,
            )
            .await
        }
    };
    install_phase(
        crdt,
        shard_id,
        filter,
        phase,
        source_version,
        bit_path,
        anchor,
        remote,
        fetch,
        hold,
        pace.map(Arc::as_ref),
        &spent,
        install,
    )
    .await
}

/// What the lines of a running install report.
struct InstallLog {
    started: std::time::Instant,
    planned: usize,
    rebases: usize,
    /// Chunks and leaves installed; they stay when the install fails.
    chunks: usize,
    installed: usize,
    /// When a progress line was last logged; an install that logged one, or
    /// failed after a chunk, also logs its end.
    reported: Option<std::time::Instant>,
}

/// [`sync_phase_data`] from `source`, whose blobs `fetch` supplies for the
/// leaves of each chunk. `source` and `fetch` count their waits for the
/// archive in `spent`; the rest of the install counts there as applying.
///
/// A worker's recovery past its turn's hold limit hands the turn back after
/// a chunk with more of the phase to come
/// ([`quil_engine::worker_execution::recovery_turn_spent`]), never at a phase
/// boundary: the chunk leaves its scope marked incomplete
/// (`HypergraphCrdt::sync_incomplete`), so the shard's partial data never
/// counts as staged between turns. With `install`, the shard also stays listed
/// from the first chunk until all four phases are whole
/// ([`quil_hypergraph::crdt::SYNC_INSTALL_SCOPE`]). Its installed chunks stay,
/// and its next sync diffs against them. With `hold`, its chunks also
/// withhold the committed view until the caller records its cursor
/// ([`quil_hypergraph::crdt::ForestSyncPlan::hold_view`]).
#[allow(clippy::too_many_arguments)]
async fn install_phase<R, F, Fut>(
    crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
    shard_id: &[u8],
    filter: &[u8],
    phase: u32,
    source_version: u64,
    bit_path: Vec<bool>,
    anchor: Option<quil_forest::SubtreeSyncAnchor>,
    source: R,
    fetch: F,
    hold: bool,
    pace: Option<&PeerPace>,
    spent: &Arc<Spent>,
    install: Option<&ShardInstall>,
) -> Result<[u8; 32]>
where
    R: quil_forest::BatchTreeReader + Send + 'static,
    F: FnMut(Vec<([u8; 32], Option<Vec<u8>>)>) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<Vec<u8>>>>,
{
    let c = crdt.clone();
    let sid = shard_id.to_vec();
    let pinned = install.and_then(|install| install.removing().map(<[_]>::to_vec));
    let started = std::time::Instant::now();
    let applying = spent.applying();
    let mut plan = tokio::task::spawn_blocking(move || {
        c.prepare_phase_sync(
            &source,
            source_version,
            &sid,
            phase as usize,
            &bit_path,
            anchor,
            pinned.as_deref(),
        )
    })
    .await
    .map_err(|e| QuilError::Internal(format!("sync preparation task: {e}")))??;
    drop(applying);
    if let Some(install) = install {
        install.admit(phase, &mut plan)?;
    }
    if hold {
        plan.hold_view();
    }
    let filter = hex::encode(filter);
    let mut log = InstallLog {
        started,
        planned: plan.remaining().len(),
        rebases: 0,
        chunks: 0,
        installed: 0,
        reported: None,
    };
    let finished = install_chunks(
        crdt, &filter, phase, plan, fetch, pace, spent, install, &mut log,
    )
    .await;
    if log.reported.is_some() || (finished.is_err() && log.chunks > 0) {
        let outcome = match &finished {
            Ok(_) => "installed",
            Err(e) if quil_engine::worker_execution::turn_spent(e) => "turn handed back",
            Err(_) => "failed",
        };
        info!(%filter, phase, leaves = log.planned, installed = log.installed,
            chunks = log.chunks, rebases = log.rebases,
            elapsed_secs = started.elapsed().as_secs(), walk_ms = spent.walk_ms(),
            walk_bytes = spent.walk_bytes(), fetch_ms = spent.fetch_ms(),
            fetch_wait_ms = spent.fetch_wait_ms(), staged_wait_ms = spent.staged_wait_ms(),
            apply_ms = spent.apply_ms(), fetched_bytes = spent.fetched_bytes(), outcome,
            "sync phase: installing changed leaves finished");
    }
    finished
}

/// The chunks of [`install_phase`], and its completion.
#[allow(clippy::too_many_arguments)]
async fn install_chunks<F, Fut>(
    crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
    filter: &str,
    phase: u32,
    mut plan: quil_hypergraph::crdt::ForestSyncPlan,
    mut fetch: F,
    pace: Option<&PeerPace>,
    spent: &Arc<Spent>,
    install: Option<&ShardInstall>,
    log: &mut InstallLog,
) -> Result<[u8; 32]>
where
    F: FnMut(Vec<([u8; 32], Option<Vec<u8>>)>) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<Vec<u8>>>>,
{
    use quil_engine::worker_execution::{recovery_turn_spent, turn_spent_error};
    use quil_hypergraph::crdt::{
        sync_blob_matches, sync_phase_advanced, sync_staged_writes, MAX_SYNC_CHUNK_BYTES,
        MAX_SYNC_CHUNK_LEAVES,
    };
    let started = log.started;
    // A worker's recovery reports its progress; other syncs report nothing.
    let progress = |installed: usize, planned: usize| {
        quil_engine::worker_execution::recovery_leaves(phase, installed as u64, planned as u64);
    };
    progress(0, log.planned);
    if log.planned > 0 {
        info!(%filter, phase, leaves = log.planned, walk_secs = started.elapsed().as_secs(),
            walk_ms = spent.walk_ms(), walk_bytes = spent.walk_bytes(),
            "sync phase: installing changed leaves");
    }
    let mut next_report = 1024usize;
    let mut staged_since: Option<tokio::time::Instant> = None;
    // The blobs of a chunk refused for staged local writes. The refusal leaves
    // the plan as it was, so they are its next chunk's.
    let mut kept: Option<Vec<Vec<u8>>> = None;
    loop {
        while !plan.remaining().is_empty() {
            let installed = log.planned.saturating_sub(plan.remaining().len());
            progress(installed, log.planned);
            if installed >= next_report
                || (installed > 0
                    && log.reported.unwrap_or(started).elapsed() >= SYNC_PROGRESS_REPEAT)
            {
                info!(%filter, phase, installed, planned = log.planned, rebases = log.rebases,
                    elapsed_secs = started.elapsed().as_secs(), walk_ms = spent.walk_ms(),
                    walk_bytes = spent.walk_bytes(), fetch_ms = spent.fetch_ms(),
                    fetch_wait_ms = spent.fetch_wait_ms(), staged_wait_ms = spent.staged_wait_ms(),
                    apply_ms = spent.apply_ms(), fetched_bytes = spent.fetched_bytes(),
                    "sync phase: installing");
                while next_report <= installed {
                    next_report *= 2;
                }
                log.reported = Some(std::time::Instant::now());
            }
            let _applying = spent.applying();
            // Take leaves up to the chunk's leaf and byte limits; sizes are
            // authenticated in the leaves, so no blob is held beyond a chunk.
            let mut take = 0usize;
            let mut bytes = 0usize;
            for (_, leaf) in plan.remaining().iter().take(MAX_SYNC_CHUNK_LEAVES) {
                let size = match leaf {
                    None => 0,
                    Some(leaf) if sync_blob_matches(phase as usize, leaf, &[])? => 0,
                    Some(leaf) => {
                        let (_, size) = quil_tries::split_vertex_leaf(leaf).ok_or_else(|| {
                            QuilError::InvalidArgument("malformed synced vertex leaf".into())
                        })?;
                        usize::try_from(size).map_err(|_| {
                            QuilError::InvalidArgument("synced blob too large".into())
                        })?
                    }
                };
                if size > MAX_SYNC_CHUNK_BYTES {
                    return Err(QuilError::ExecutionUnavailable(
                        "synced blob exceeds the transfer limit".into(),
                    ));
                }
                if take > 0 && bytes + size > MAX_SYNC_CHUNK_BYTES {
                    break;
                }
                bytes += size;
                take += 1;
            }
            let leaves = plan.remaining()[..take].to_vec();
            let gone = leaves.iter().filter(|(_, leaf)| leaf.is_none()).count();
            let blobs = match (kept.take(), pace) {
                (Some(blobs), _) => blobs,
                (None, None) => fetch(leaves).await?,
                // A chunk's wait counts toward its archive's pace; one
                // given up on ends the install, its installed chunks kept.
                (None, Some(pace)) => {
                    let blobs = pace
                        .remote(Wait::Fetch, fetch(leaves))
                        .await
                        .ok_or_else(|| QuilError::ExecutionUnavailable(PACE_GIVEN_UP.into()))??;
                    pace.add_leaves(take as u64, bytes as u64);
                    blobs
                }
            };
            let c = crdt.clone();
            let (returned, blobs, applied) = tokio::task::spawn_blocking(move || {
                let applied = c.apply_sync_chunk(&mut plan, &blobs);
                (plan, blobs, applied)
            })
            .await
            .map_err(|e| QuilError::Internal(format!("sync installation task: {e}")))?;
            plan = returned;
            match applied {
                Ok(()) => {
                    staged_since = None;
                    spent.installed(take);
                    log.chunks += 1;
                    log.installed += take;
                    if let Some(install) = install {
                        install
                            .removed
                            .fetch_add(gone, std::sync::atomic::Ordering::Relaxed);
                    }
                    quil_engine::worker_execution::recovery_installed(take as u64);
                    // Only with more of the phase to come, so the scope
                    // stays marked incomplete. A repair of legacy state
                    // restarts its audit when prepared again, so it keeps
                    // its turn until done.
                    if !plan.remaining().is_empty() && plan.resumable() && recovery_turn_spent() {
                        return Err(turn_spent_error());
                    }
                }
                Err(e) if sync_staged_writes(&e) => {
                    let since = *staged_since.get_or_insert_with(tokio::time::Instant::now);
                    if since.elapsed() >= STAGED_WRITES_WAIT {
                        return Err(e);
                    }
                    kept = Some(blobs);
                    let _waiting = spent.awaiting_staged();
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                }
                Err(e) if sync_phase_advanced(&e) && log.rebases < MAX_SYNC_REBASES => {
                    log.rebases += 1;
                    plan = rebase(crdt, plan).await?;
                    log.planned = plan.remaining().len();
                    info!(%filter, phase, rebases = log.rebases, leaves = log.planned,
                        "sync phase: local tree advanced; rebased onto it");
                }
                Err(e) => return Err(e),
            }
        }
        progress(log.planned, log.planned);
        let _applying = spent.applying();
        let c = crdt.clone();
        let (returned, finished) = tokio::task::spawn_blocking(move || {
            let finished = c.finish_phase_sync(&plan);
            (plan, finished)
        })
        .await
        .map_err(|e| QuilError::Internal(format!("sync completion task: {e}")))?;
        plan = returned;
        match finished {
            Err(e) if sync_phase_advanced(&e) && log.rebases < MAX_SYNC_REBASES => {
                log.rebases += 1;
                plan = rebase(crdt, plan).await?;
                log.planned = plan.remaining().len();
            }
            other => return other,
        }
    }
}

async fn rebase(
    crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
    mut plan: quil_hypergraph::crdt::ForestSyncPlan,
) -> Result<quil_hypergraph::crdt::ForestSyncPlan> {
    let c = crdt.clone();
    tokio::task::spawn_blocking(move || {
        c.rebase_phase_sync(&mut plan)?;
        Ok::<_, QuilError>(plan)
    })
    .await
    .map_err(|e| QuilError::Internal(format!("sync rebase task: {e}")))?
}

/// Sync one complete phase, authenticating the remote root and installing
/// changed leaves with their readable blobs in bounded atomic transactions.
pub async fn sync_one_phase(
    client: &mut ArchiveClient,
    handle: &tokio::runtime::Handle,
    crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
    shard_id: &[u8],
    phase: u32,
    source_version: u64,
    remote_root: Option<[u8; 32]>,
) -> Result<[u8; 32]> {
    sync_phase_data(
        client,
        handle,
        crdt,
        shard_id,
        shard_id,
        phase,
        source_version,
        Vec::new(),
        remote_root.map(quil_forest::SubtreeSyncAnchor::AppRoot),
        false,
        None,
        None,
    )
    .await
}

/// Pull only the covered subtree of shard `filter` from a unified
/// application, pinned to the subtree commitment carried in the trusted
/// shard header. Its archive reads count in `pace` and fail once that gives
/// up. With `install`, see [`ShardInstall`].
#[allow(clippy::too_many_arguments)]
pub async fn sync_subtree_one_phase(
    client: &mut ArchiveClient,
    handle: &tokio::runtime::Handle,
    crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
    app: &[u8],
    filter: &[u8],
    phase: u32,
    source_version: u64,
    bit_path: Vec<bool>,
    pinned_subtree_root: Option<[u8; 32]>,
    pace: Option<&Arc<PeerPace>>,
    install: Option<&ShardInstall>,
) -> Result<[u8; 32]> {
    sync_phase_data(
        client,
        handle,
        crdt,
        app,
        filter,
        phase,
        source_version,
        bit_path,
        pinned_subtree_root.map(quil_forest::SubtreeSyncAnchor::SubtreeRoot),
        false,
        pace,
        install,
    )
    .await
}

/// Sync a SINGLE-shard forest tree (all four phases + blobs) from `addr`,
/// anchoring ONLY phase 0 to `expected_va_root` (empty ⇒ trust the peer's latest
/// snapshot). A thin wrapper over [`sync_shard_phases_verified`]: phases 1-3 are
/// the peer's word, those of the prover tree as of phase 0's frame. A header of
/// the global prover tree (`[0xff; 32]`) commits phases 1 and 3 too: a pull
/// pinned to one uses [`prover_tree_pins`]. Returns `Some(global_frame)`
/// (the frame the verified state is at, for cursor pinning) or `None` (retry).
pub async fn sync_single_shard_verified(
    addr: &str,
    falcon_signing_key: &[u8],
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    shard_id: &[u8],
    expected_va_root: &[u8],
) -> Result<Option<u64>> {
    sync_shard_phases_verified(
        addr,
        falcon_signing_key,
        crdt,
        shard_id,
        [expected_va_root, &[], &[], &[]],
    )
    .await
}

/// [`sync_shard_phases_verified`] of the GLOBAL prover tree, pinned to
/// `expected` ([`prover_tree_pins`]), its archive reads and blob fetches counted in `pace`
/// and failing once `pace` gives up on the archive
/// ([`crate::archive_pace`]); chunks installed before that stay.
///
/// With `hold_view`, the synced GLOBAL records are held from the committed
/// view from the first installed chunk until the caller records the frame
/// the root belongs to with `HypergraphCrdt::checkpoint_synced_view`.
/// Committee session reads (`CommittedView::capture`) are served the view
/// from before the sync until then, never the synced records with the
/// cursor from before them. A hold left by a failed sync or checkpoint ends
/// at the next successful checkpoint.
pub async fn sync_prover_tree_paced(
    addr: &str,
    falcon_signing_key: &[u8],
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    expected: [&[u8]; 4],
    hold_view: bool,
    pace: Arc<PeerPace>,
) -> Result<Option<u64>> {
    sync_shard_phases(
        addr,
        falcon_signing_key,
        crdt,
        &PROVER_SHARD,
        expected,
        hold_view,
        Some(&pace),
        None,
    )
    .await
}

/// Sync a single-shard forest tree (all four phases + blobs), ROOT-ADDRESSING
/// each phase whose `expected[i]` is non-empty. Returns `Some(global_frame)` from
/// phase 0's `resolve_root` (the frame the verified state corresponds to, for
/// cursor pinning; `0` when phase 0 is unanchored) or `None` (caller retries
/// another peer). `shard_id` is a single tree id — `[0xff; 32]` for the prover
/// tree, or a bare app L2 for a unified app tree.
///
/// ROOT-ADDRESSED anchoring (fixes a state-jump off-by-one): a frame commitment —
/// the global `prover_tree_commitment`, and equally an app-shard frame's
/// `state_roots[i]` — binds the PRE-application root (`root_at(N-1)`), while a
/// peer's live forest head is POST-application. Comparing the head directly
/// against the anchor is an off-by-one that stops matching the moment the tree
/// mutates every frame, so a fresh node can never anchor. Instead `resolve_root`
/// maps each anchor to the peer's `(version, global_frame)` and we sync that EXACT
/// version (retained — `resolve_root` found it within the prune window), so the
/// pulled tree hashes to the anchor by construction.
///
/// Phase 0 is crucial and frame-anchored: a `resolve_root` miss ⇒ the peer
/// pruned/never-had it ⇒ retry another peer. An auxiliary phase (1-3) whose anchor
/// is not in the version index but EQUALS the peer's current head is an
/// empty/unchanged tree (its root was never separately committed) — sync the head;
/// any other miss fails, except that a phase of the prover tree this node already
/// holds at its anchor needs no peer. The prover tree's anchored auxiliary phases
/// are looked up before phase 0 installs, and its unanchored ones are pulled as
/// the peer held them at phase 0's frame, whatever it executes meanwhile.
pub async fn sync_shard_phases_verified(
    addr: &str,
    falcon_signing_key: &[u8],
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    shard_id: &[u8],
    expected: [&[u8]; 4],
) -> Result<Option<u64>> {
    sync_shard_phases(
        addr,
        falcon_signing_key,
        crdt,
        shard_id,
        expected,
        false,
        None,
        None,
    )
    .await
}

/// [`sync_shard_phases_verified`], with the options of
/// [`sync_shard_phases_on`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn sync_shard_phases(
    addr: &str,
    falcon_signing_key: &[u8],
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    shard_id: &[u8],
    expected: [&[u8]; 4],
    hold: bool,
    pace: Option<&Arc<PeerPace>>,
    install: Option<&ShardInstall>,
) -> Result<Option<u64>> {
    for root in expected {
        phase_anchor(root)?;
    }
    let mut client = ArchiveClient::connect_mtls(addr, falcon_signing_key)
        .await
        .map_err(|e| QuilError::Internal(format!("archive connect: {e}")))?;
    let synced = sync_shard_phases_on(
        &mut client,
        crdt,
        shard_id,
        expected,
        false,
        hold,
        pace,
        install,
    )
    .await?;
    Ok(synced.ok())
}

/// A phase the pinned state has empty holds leaves here, which a sync that
/// only adds never removes.
pub(crate) fn phase_not_empty(phase: u32) -> QuilError {
    QuilError::SyncRootsDiffer(format!(
        "phase {phase} is empty in the pinned state and not here"
    ))
}

/// [`sync_shard_phases_verified`] over an already connected archive client;
/// with `pinned_only`, only the phases `expected` pins are synced, and an
/// unpinned phase is left as it is rather than taken from the peer's head.
/// With `hold` and `pace`, see [`sync_prover_tree_paced`]; with `install`,
/// [`ShardInstall`], where a phase only this node's tree keeps from the pinned
/// state is an error ([`phase_not_empty`]). The inner error is why this
/// archive did not give the tree, where [`sync_shard_phases_verified`] returns
/// `None`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn sync_shard_phases_on(
    client: &mut ArchiveClient,
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    shard_id: &[u8],
    expected: [&[u8]; 4],
    pinned_only: bool,
    hold: bool,
    pace: Option<&Arc<PeerPace>>,
    install: Option<&ShardInstall>,
) -> Result<std::result::Result<u64, Failure>> {
    for root in expected {
        phase_anchor(root)?;
    }
    let _turn = tree_sync_turn(&crdt, shard_id).await;
    if let Some(install) = install {
        install.begin().await?;
    }
    let mut client = client.clone();
    let handle = tokio::runtime::Handle::current();
    let prover = (shard_id == PROVER_SHARD.as_slice() && !pinned_only)
        .then(|| ShardInstall::prover_tree(&crdt));
    let install = prover.as_ref().or(install);
    // The global frame the verified phase-0 tree corresponds to (from
    // `resolve_root`); 0 when phase 0 is unanchored (bootstrap/trust sync).
    let mut pinned_frame: u64 = 0;
    let mut reached = [[0u8; 32]; 4];
    if let Some(phase) = unserved_pinned_phase(&mut client, &crdt, shard_id, expected).await? {
        info!(phase, shard = %hex::encode(shard_id), anchor = %hex::encode(expected[phase as usize]),
            reason = "the archive does not hold the committed version of this phase",
            "this archive cannot serve the shard tree this node needs; trying another archive");
        return Ok(Err(Failure::NotHeld));
    }
    let mut settled = [const { Settled::Unsettled }; 4];
    if prover.is_some() {
        let Some(found) = settle_unpinned_phases(&mut client, shard_id, expected).await? else {
            info!(shard = %hex::encode(shard_id), anchor = %hex::encode(expected[0]),
                reason = "the archive executed frames meanwhile and cannot give every phase as of one frame",
                "this archive cannot serve the shard tree this node needs; trying another archive");
            return Ok(Err(Failure::NotHeld));
        };
        settled = found;
    }
    for phase in 0u32..4 {
        let exp = expected[phase as usize];
        if pinned_only && exp.is_empty() {
            continue;
        }
        let emptying = install.filter(|install| install.removes() && is_empty_phase_root(exp));
        if let Some(install) = emptying {
            empty_subtree_phase(&crdt, shard_id, shard_id, phase, Vec::new(), install).await?;
            continue;
        }
        let source = match std::mem::replace(&mut settled[phase as usize], Settled::Unsettled) {
            Settled::Tree {
                version,
                root,
                global_frame,
            } => Some(PhaseSource::Tree {
                version,
                root,
                global_frame,
            }),
            Settled::Empty => {
                let reason = "the archive holds no such phase";
                empty_source(&crdt, shard_id, phase, reason).await?
            }
            Settled::Unsettled => {
                resolve_phase_source(&mut client, &crdt, shard_id, phase, exp).await?
            }
        };
        let Some(source) = source else {
            // The caller tries another archive, or retries at its next pass,
            // and logs its own outcome.
            let (failure, reason) = match phase_anchor(exp) {
                Ok(Some(anchor))
                    if is_empty_phase_root(&anchor)
                        && install.is_some_and(|install| install.prover.is_none()) =>
                {
                    return Err(phase_not_empty(phase));
                }
                Ok(Some(anchor)) if is_empty_phase_root(&anchor) => (
                    Failure::OwnTree,
                    "the committed phase is empty but this node's is not",
                ),
                Ok(Some(_)) => (
                    Failure::NotHeld,
                    "the archive does not hold the committed version of this phase",
                ),
                _ => (
                    Failure::NotHeld,
                    "the archive holds no data for this phase but this node does",
                ),
            };
            info!(phase, shard = %hex::encode(shard_id), anchor = %hex::encode(exp), reason,
                "this archive cannot serve the shard tree this node needs; trying another archive");
            return Ok(Err(failure));
        };
        let PhaseSource::Tree {
            version: source_version,
            root: remote_root,
            global_frame,
        } = source
        else {
            // `finish` checks a phase held already at the root it has.
            if source == PhaseSource::Held {
                reached[phase as usize] = phase_anchor(exp)?.unwrap_or_default();
            }
            if let Some(install) = install {
                install.phase_done();
            }
            continue;
        };
        if phase == 0 {
            pinned_frame = global_frame;
        }
        let got = sync_phase_data(
            &mut client,
            &handle,
            &crdt,
            shard_id,
            shard_id,
            phase,
            source_version,
            Vec::new(),
            Some(quil_forest::SubtreeSyncAnchor::AppRoot(remote_root)),
            hold,
            pace,
            install,
        )
        .await?;
        reached[phase as usize] = got;
        if !exp.is_empty() && got.as_slice() != exp {
            warn!(
                phase,
                shard = %hex::encode(shard_id),
                got = %hex::encode(got),
                expected = %hex::encode(exp),
                "phase root != anchor after root-addressed pull — not committing",
            );
            return Ok(Err(Failure::Invalid));
        }
        if !exp.is_empty() || prover.is_some() {
            // Index the just-synced anchor into this node's root→version map so it
            // can later SERVE `resolve_root` for it. The sync install path does not
            // touch the index `commit_inner` maintains, so without this a node that
            // obtained its tree via sync/reconcile (e.g. an archive that reconciled
            // its prover tree rather than materializing it) misses on `resolve_root`
            // for its CURRENT roots and cannot bootstrap peers. `pinned_frame` is
            // phase 0's resolved global frame (the same header frame for phases 1-3);
            // 0 ⇒ unanchored/bootstrap ⇒ nothing to index against a frame.
            if pinned_frame != 0 {
                crdt.index_synced_root(shard_id, phase as usize, &got, pinned_frame)?;
            }
        }
        if let Some(install) = install {
            install.phase_done();
        }
    }
    if let Some(install) = install {
        install.finish(reached).await?;
    }
    Ok(Ok(pinned_frame))
}

/// Pull ONE forest tree (all four phases + blobs) from `addr` into the CRDT,
/// TRUSTING the peer's head — used by the state-jump, which pins to a peer's
/// generation rather than a header root. Returns the number of phases that
/// carried data. `shard_id` is `addr_path_shard_id(app, prefix)`.
// Retained unpinned sync adapter; current callers use pinned or cancellable variants.
#[allow(dead_code)]
pub async fn pull_shard_from_peer(
    addr: &str,
    falcon_signing_key: &[u8],
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    shard_id: &[u8],
) -> Result<usize> {
    let _turn = tree_sync_turn(&crdt, shard_id).await;
    let mut client = ArchiveClient::connect_mtls(addr, falcon_signing_key)
        .await
        .map_err(|e| QuilError::Internal(format!("archive connect: {e}")))?;
    let handle = tokio::runtime::Handle::current();
    let mut synced = 0usize;
    for phase in 0u32..4 {
        let head = quil_rpc::forest_sync_reader::forest_head(&client, shard_id.to_vec(), phase)
            .await
            .map_err(|e| QuilError::Internal(format!("get_forest_head: {e}")))?;
        let Some((v_s, root_s)) = head else { continue };
        let rr = <[u8; 32]>::try_from(root_s.as_slice()).ok();
        match sync_one_phase(&mut client, &handle, &crdt, shard_id, phase, v_s, rr).await {
            Ok(_) => synced += 1,
            Err(e) => {
                if phase == 0 {
                    return Err(e);
                }
                warn!(phase, error = %e, "forest sync: non-anchor phase failed (best-effort)");
            }
        }
    }
    Ok(synced)
}

#[cfg(test)]
#[path = "forest_sync_pinned_phase_tests.rs"]
mod pinned_phase_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// A crash after the physical reset can leave the old sync-by-root index
    /// behind. Empty-source recovery must finish that cleanup before releasing
    /// the exact wipe scope, including when the CRDT was reopened.
    #[tokio::test]
    async fn empty_source_retry_cleans_interrupted_wipe_root_index() {
        use quil_types::store::HypergraphStore;
        let db = quil_store::RocksDb::open_in_memory_with_coin_changes(true).unwrap();
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let stale = [0x7b; 32];
        let txn = store.new_transaction(false).unwrap();
        store
            .put_root_version(
                txn.as_ref(),
                "vertex",
                "removes",
                &PROVER_SHARD,
                &stale,
                1,
                1,
            )
            .unwrap();
        txn.commit().unwrap();
        let scope = [b"wipe/".as_slice(), PROVER_SHARD.as_slice(), &[1]].concat();
        quil_store::coin_changes::begin_install(&db.inner(), &scope).unwrap();
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            Arc::new(quil_tries::ShaInclusionProver),
        ));
        crdt.set_unified_tree(true);
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        assert_eq!(
            crdt.current_forest_phase_root(&PROVER_SHARD, 1).unwrap(),
            [0; 32]
        );
        assert_eq!(
            empty_source(&crdt, &PROVER_SHARD, 1, "interrupted wipe retry")
                .await
                .unwrap(),
            Some(PhaseSource::Empty)
        );
        assert_eq!(
            store
                .get_root_version("vertex", "removes", &PROVER_SHARD, &stale)
                .unwrap(),
            None
        );
        let snapshot = quil_store::RocksHypergraphSnapshot::capture(db.inner()).unwrap();
        assert!(quil_store::coin_changes::snapshot_cursor(&snapshot, &[3; 32]).is_ok());
    }

    /// The same crash under an application shard's phase: the next install
    /// that pins it empty finishes the cleanup, for the phase reads empty and
    /// no wipe runs again.
    #[tokio::test]
    async fn an_install_of_an_empty_phase_ends_the_wipe_that_stopped_in_it() {
        use quil_types::store::HypergraphStore;
        let app = [6u8; 32];
        let db = quil_store::RocksDb::open_in_memory_with_coin_changes(true).unwrap();
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let stale = [0x7b; 32];
        let txn = store.new_transaction(false).unwrap();
        store
            .put_root_version(txn.as_ref(), "vertex", "removes", &app, &stale, 1, 1)
            .unwrap();
        txn.commit().unwrap();
        let scope = [b"wipe/".as_slice(), &app, &[1]].concat();
        quil_store::coin_changes::begin_install(&db.inner(), &scope).unwrap();
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            Arc::new(quil_tries::ShaInclusionProver),
        ));
        crdt.set_unified_tree(true);
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        assert_eq!(crdt.current_forest_phase_root(&app, 1).unwrap(), [0; 32]);
        let roots = vec![vec![0; 32]; 4];
        let install = ShardInstall::prepare(&crdt, &app, &roots, true, None).unwrap();
        install.begin().await.unwrap();
        empty_subtree_phase(&crdt, &app, &app, 1, Vec::new(), &install)
            .await
            .unwrap();
        assert!(
            !store.is_coin_changes_installing(&scope).unwrap(),
            "STOPPED-WIPE-LEFT: its scope still holds coin changes back"
        );
        assert_eq!(
            store
                .get_root_version("vertex", "removes", &app, &stale)
                .unwrap(),
            None,
            "STOPPED-WIPE-LEFT: a wiped root still resolves"
        );
    }

    #[tokio::test]
    async fn empty_source_without_its_wipe_scope_does_not_write_or_release_other_scopes() {
        let db = quil_store::RocksDb::open_in_memory_with_coin_changes(true).unwrap();
        let scope = [b"wipe/".as_slice(), PROVER_SHARD.as_slice(), &[2]].concat();
        quil_store::coin_changes::begin_install(&db.inner(), &scope).unwrap();
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_tries::ShaInclusionProver),
        ));
        crdt.set_unified_tree(true);
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        let sequence = db.inner().latest_sequence_number();
        assert_eq!(
            empty_source(&crdt, &PROVER_SHARD, 1, "already empty")
                .await
                .unwrap(),
            Some(PhaseSource::Empty)
        );
        assert_eq!(db.inner().latest_sequence_number(), sequence);
        let snapshot = quil_store::RocksHypergraphSnapshot::capture(db.inner()).unwrap();
        assert!(
            quil_store::coin_changes::snapshot_cursor(&snapshot, &[3; 32])
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn empty_source_with_unknown_coin_recovery_keeps_canonical_sync_read_only() {
        use quil_types::store::HypergraphStore;
        for invalid in [false, true] {
            let db = quil_store::RocksDb::open_in_memory_with_coin_changes(true).unwrap();
            if invalid {
                db.inner()
                    .put(b"quil/local/coin-changes/v1/installing", b"bad-count")
                    .unwrap();
                quil_store::coin_changes::begin_install(&db.inner(), b"unrelated").unwrap();
            } else {
                db.inner()
                    .put(b"quil/local/coin-changes/v1/install-overflow", b"1")
                    .unwrap();
            }
            let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
            let scope = [b"wipe/".as_slice(), PROVER_SHARD.as_slice(), &[1]].concat();
            assert!(store.is_coin_changes_installing(&scope).is_err());
            let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
                store,
                Arc::new(quil_tries::ShaInclusionProver),
            ));
            crdt.set_unified_tree(true);
            crdt.set_forest(quil_forest::Forest::with_namespace(
                db.inner(),
                quil_store::FOREST_NAMESPACE,
            ));
            let sequence = db.inner().latest_sequence_number();
            assert_eq!(
                empty_source(&crdt, &PROVER_SHARD, 1, "unknown optional Coin recovery")
                    .await
                    .unwrap(),
                Some(PhaseSource::Empty)
            );
            assert_eq!(crdt.wipe_shard_phase(&PROVER_SHARD, 1, [0; 32]).unwrap(), 0);
            crdt.rewind_app_shard(&PROVER_SHARD, &[[0; 32]; 4]).unwrap();
            assert_eq!(db.inner().latest_sequence_number(), sequence);
            let snapshot = quil_store::RocksHypergraphSnapshot::capture(db.inner()).unwrap();
            assert!(
                quil_store::coin_changes::snapshot_cursor(&snapshot, &[3; 32])
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[tokio::test]
    async fn empty_source_resumes_a_placeholder_wipe_only_when_its_scope_is_active() {
        use quil_types::store::HypergraphStore;
        let db = quil_store::RocksDb::open_in_memory_with_coin_changes(true).unwrap();
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let forest = quil_forest::Forest::with_namespace(db.inner(), quil_store::FOREST_NAMESPACE);
        let phase = quil_forest::Phase::VertexRemoves;
        let leaf = quil_forest::KeyHash([1; 32]);
        let initial = forest
            .stage_synced_phase(&PROVER_SHARD, phase, 0, [(leaf, Some(vec![9]))], &[], None)
            .unwrap();
        let txn = store.new_transaction(false).unwrap();
        for (key, value) in initial.puts() {
            txn.set(key, value).unwrap();
        }
        txn.commit().unwrap();
        let staged = forest
            .stage_synced_phase(&PROVER_SHARD, phase, 1, [(leaf, None)], &[], None)
            .unwrap();
        assert_eq!(staged.root(), *b"SPARSE_MERKLE_PLACEHOLDER_HASH__");
        let txn = store.new_transaction(false).unwrap();
        for (key, value) in staged.puts() {
            txn.set(key, value).unwrap();
        }
        let (key, value) = forest.head_version_put(&PROVER_SHARD, phase, 1).unwrap();
        txn.set(&key, &value).unwrap();
        txn.commit().unwrap();
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            store,
            Arc::new(quil_tries::ShaInclusionProver),
        ));
        crdt.set_unified_tree(true);
        crdt.set_forest(forest);
        let sequence = db.inner().latest_sequence_number();
        assert_eq!(
            empty_source(&crdt, &PROVER_SHARD, 1, "committed empty tree")
                .await
                .unwrap(),
            Some(PhaseSource::Empty)
        );
        assert_eq!(db.inner().latest_sequence_number(), sequence);
        assert_eq!(
            crdt.current_forest_phase_root(&PROVER_SHARD, 1).unwrap(),
            *b"SPARSE_MERKLE_PLACEHOLDER_HASH__"
        );
        let scope = [b"wipe/".as_slice(), PROVER_SHARD.as_slice(), &[1]].concat();
        quil_store::coin_changes::begin_install(&db.inner(), &scope).unwrap();
        assert_eq!(
            empty_source(&crdt, &PROVER_SHARD, 1, "wipe stopped before reset")
                .await
                .unwrap(),
            Some(PhaseSource::Empty)
        );
        assert_eq!(
            crdt.current_forest_phase_root(&PROVER_SHARD, 1).unwrap(),
            [0; 32]
        );
        let snapshot = quil_store::RocksHypergraphSnapshot::capture(db.inner()).unwrap();
        assert!(quil_store::coin_changes::snapshot_cursor(&snapshot, &[3; 32]).is_ok());
    }

    #[test]
    fn unchanged_rewind_retry_cleans_interrupted_phase_root_index() {
        use quil_types::store::HypergraphStore;
        let db = quil_store::RocksDb::open_in_memory_with_coin_changes(true).unwrap();
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let stale = [0x7b; 32];
        let txn = store.new_transaction(false).unwrap();
        store
            .put_root_version(txn.as_ref(), "vertex", "adds", &PROVER_SHARD, &stale, 1, 1)
            .unwrap();
        txn.commit().unwrap();
        let scope = [b"rewind/".as_slice(), PROVER_SHARD.as_slice()].concat();
        quil_store::coin_changes::begin_install(&db.inner(), &scope).unwrap();
        let crdt = quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            Arc::new(quil_tries::ShaInclusionProver),
        );
        crdt.set_unified_tree(true);
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        crdt.rewind_app_shard(&PROVER_SHARD, &[[0; 32]; 4]).unwrap();
        assert_eq!(
            store
                .get_root_version("vertex", "adds", &PROVER_SHARD, &stale)
                .unwrap(),
            None
        );
        let snapshot = quil_store::RocksHypergraphSnapshot::capture(db.inner()).unwrap();
        assert!(quil_store::coin_changes::snapshot_cursor(&snapshot, &[3; 32]).is_ok());
        let sequence = db.inner().latest_sequence_number();
        crdt.rewind_app_shard(&PROVER_SHARD, &[[0; 32]; 4]).unwrap();
        assert_eq!(db.inner().latest_sequence_number(), sequence);
    }

    #[test]
    fn partial_rewind_retry_cleans_an_already_reset_phases_root_index() {
        use quil_types::store::HypergraphStore;
        let db = quil_store::RocksDb::open_in_memory_with_coin_changes(true).unwrap();
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let forest = quil_forest::Forest::with_namespace(db.inner(), quil_store::FOREST_NAMESPACE);
        let stale = [0x7b; 32];
        let remaining = forest
            .stage_synced_phase(
                &PROVER_SHARD,
                quil_forest::Phase::VertexRemoves,
                1,
                [(quil_forest::KeyHash([1; 32]), Some(vec![9]))],
                &[],
                None,
            )
            .unwrap();
        let txn = store.new_transaction(false).unwrap();
        store
            .put_root_version(txn.as_ref(), "vertex", "adds", &PROVER_SHARD, &stale, 1, 1)
            .unwrap();
        for (key, value) in remaining.puts() {
            txn.set(key, value).unwrap();
        }
        let (key, value) = forest
            .head_version_put(&PROVER_SHARD, quil_forest::Phase::VertexRemoves, 1)
            .unwrap();
        txn.set(&key, &value).unwrap();
        txn.commit().unwrap();
        let scope = [b"rewind/".as_slice(), PROVER_SHARD.as_slice()].concat();
        quil_store::coin_changes::begin_install(&db.inner(), &scope).unwrap();
        let crdt = quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            Arc::new(quil_tries::ShaInclusionProver),
        );
        crdt.set_unified_tree(true);
        crdt.set_forest(forest);
        crdt.rewind_app_shard(&PROVER_SHARD, &[[0; 32]; 4]).unwrap();
        assert_eq!(
            crdt.current_forest_phase_root(&PROVER_SHARD, 1).unwrap(),
            [0; 32]
        );
        assert_eq!(
            store
                .get_root_version("vertex", "adds", &PROVER_SHARD, &stale)
                .unwrap(),
            None
        );
        let snapshot = quil_store::RocksHypergraphSnapshot::capture(db.inner()).unwrap();
        assert!(quil_store::coin_changes::snapshot_cursor(&snapshot, &[3; 32]).is_ok());
    }

    struct Peer {
        head: Option<(u64, Vec<u8>)>,
        resolved: Option<(u64, u64)>,
        head_calls: usize,
        resolve_calls: usize,
    }

    #[async_trait::async_trait]
    impl PhaseSourceLookup for Peer {
        async fn head(&mut self, _: &[u8], _: u32) -> Result<Option<(u64, Vec<u8>)>> {
            self.head_calls += 1;
            Ok(self.head.clone())
        }
        async fn resolve(&mut self, _: &[u8], _: u32, _: &[u8; 32]) -> Result<Option<(u64, u64)>> {
            self.resolve_calls += 1;
            Ok(self.resolved)
        }
        async fn root_at(&mut self, _: &[u8], _: u32, _: u64) -> Result<Option<[u8; 32]>> {
            unreachable!("a single phase's source is no older version")
        }
    }

    /// A phase of a source by version: each version's root, `None` where it is
    /// pruned, and the version and frame on record for a root.
    struct History {
        roots: Vec<Option<u8>>,
        recorded: Vec<(u8, (u64, u64))>,
        reads: usize,
    }

    #[async_trait::async_trait]
    impl PhaseSourceLookup for History {
        async fn head(&mut self, _: &[u8], _: u32) -> Result<Option<(u64, Vec<u8>)>> {
            unreachable!("the head is given")
        }
        async fn resolve(
            &mut self,
            _: &[u8],
            _: u32,
            root: &[u8; 32],
        ) -> Result<Option<(u64, u64)>> {
            let of_root = |(recorded, _): &&(u8, _)| [*recorded; 32] == *root;
            Ok(self.recorded.iter().find(of_root).map(|(_, at)| *at))
        }
        async fn root_at(&mut self, _: &[u8], _: u32, version: u64) -> Result<Option<[u8; 32]>> {
            self.reads += 1;
            Ok(self.roots[version as usize].map(|root| [root; 32]))
        }
    }

    /// The version a source that moved on gives for a phase as of frame 10.
    #[tokio::test]
    async fn a_phase_is_taken_as_of_the_frame() {
        // Version `v` holds root `v + 1`, recorded at the frame given.
        let history = |frames: &[u64]| History {
            roots: (1..=frames.len() as u8).map(Some).collect(),
            recorded: (1u8..).zip((0u64..).zip(frames.iter().copied())).collect(),
            reads: 0,
        };
        let as_of = |mut source: History| async move {
            let version = source.roots.len() as u64 - 1;
            let root = [source.roots[version as usize].unwrap(); 32];
            let found = phase_as_of(&mut source, &PROVER_SHARD, 2, (version, root), 10).await;
            (found.unwrap(), source.reads)
        };
        let tree = |version: u64| {
            Some(Settled::Tree {
                version,
                root: [version as u8 + 1; 32],
                global_frame: 0,
            })
        };
        assert_eq!(
            as_of(history(&[3, 10])).await,
            (tree(1), 0),
            "AT_FRAME: the frame's own version"
        );
        assert_eq!(as_of(history(&[3, 10, 11])).await.0, tree(1));
        assert_eq!(as_of(history(&[3, 7, 11, 12, 13, 14])).await.0, tree(1));
        assert_eq!(
            as_of(history(&[11, 12, 13])).await.0,
            None,
            "BEGAN_LATER: a sync can have written the first version"
        );

        let mut synced = history(&[3, 10]);
        synced.recorded.pop();
        assert_eq!(
            as_of(synced).await.0,
            tree(1),
            "UNRECORDED_HEAD: no frame since changed it"
        );
        let mut synced = history(&[3, 10, 11, 12]);
        synced.recorded.remove(1);
        assert_eq!(
            as_of(synced).await.0,
            None,
            "UNRECORDED: a chunk of a sync can have left it"
        );
        let mut synced = history(&[3, 9, 10, 11]);
        synced.recorded.remove(1);
        assert_eq!(
            as_of(synced).await.0,
            tree(2),
            "RECORDED_SINCE: a frame changed it after the sync"
        );

        let mut pruned = history(&[3, 10, 11, 12]);
        pruned.roots[0] = None;
        pruned.roots[1] = None;
        assert_eq!(as_of(pruned).await.0, None, "PRUNED: the version is gone");

        let mut again = history(&[3, 10, 11, 12, 13]);
        again.roots[1] = Some(4);
        assert_eq!(
            as_of(again).await.0,
            None,
            "SAME_ROOT: the record is of a later version with this root"
        );

        let long: Vec<u64> = (0..200).collect();
        let (found, reads) = as_of(history(&long)).await;
        assert_eq!(found, tree(10));
        assert!(reads <= 2 * 8 + 1, "LINEAR: {reads} reads of 200 versions");
    }

    /// An in-memory tree.
    fn memory_crdt() -> Arc<quil_hypergraph::HypergraphCrdt> {
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_hypergraph::testing::MemStore::new()),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        crdt.set_unified_tree(true);
        crdt
    }

    /// The blob of the vertex at `address` in [`source_of`]'s trees.
    fn blob_of(address: &[u8; 32]) -> Vec<u8> {
        address[..8].repeat(5)
    }

    /// A tree of `app` holding `count` vertices, committed: its phase-0
    /// version and root.
    fn source_of(
        app: [u8; 32],
        count: u16,
    ) -> (Arc<quil_hypergraph::HypergraphCrdt>, u64, [u8; 32]) {
        let source = memory_crdt();
        for i in 0..count {
            let mut address = [0x5a; 32];
            address[..2].copy_from_slice(&i.to_be_bytes());
            source
                .add_vertex(
                    &quil_hypergraph::Location {
                        app_address: app,
                        data_address: address,
                    },
                    &blob_of(&address),
                )
                .unwrap();
        }
        source.commit(1).unwrap();
        let (version, root) = source.serve_forest_head(&app, 0).unwrap();
        (source, version, root)
    }

    /// Install phase 0 of `app` from `source` into `target`, counting the
    /// leaves whose blobs it fetched.
    async fn install_from(
        source: &Arc<quil_hypergraph::HypergraphCrdt>,
        target: &Arc<quil_hypergraph::HypergraphCrdt>,
        app: [u8; 32],
        version: u64,
        root: [u8; 32],
        fetched: &Arc<std::sync::atomic::AtomicUsize>,
    ) -> Result<[u8; 32]> {
        let reader = quil_hypergraph::testing::CrdtTreeReader {
            source: source.clone(),
            shard_id: app.to_vec(),
            phase: 0,
        };
        let fetched = fetched.clone();
        let fetch = move |leaves: Vec<([u8; 32], Option<Vec<u8>>)>| {
            fetched.fetch_add(leaves.len(), std::sync::atomic::Ordering::SeqCst);
            async move { Ok::<_, QuilError>(leaves.iter().map(|(key, _)| blob_of(key)).collect()) }
        };
        install_phase(
            target,
            &app,
            &app,
            0,
            version,
            Vec::new(),
            Some(quil_forest::SubtreeSyncAnchor::AppRoot(root)),
            reader,
            fetch,
            false,
            None,
            &Spent::for_install(),
            None,
        )
        .await
    }

    /// Install phase 0 of `app` from `source` into `target`, held or not.
    async fn install_held(
        source: &Arc<quil_hypergraph::HypergraphCrdt>,
        target: &Arc<quil_hypergraph::HypergraphCrdt>,
        app: [u8; 32],
        version: u64,
        root: [u8; 32],
        hold: bool,
    ) -> Result<[u8; 32]> {
        let reader = quil_hypergraph::testing::CrdtTreeReader {
            source: source.clone(),
            shard_id: app.to_vec(),
            phase: 0,
        };
        let fetch = |leaves: Vec<([u8; 32], Option<Vec<u8>>)>| async move {
            Ok::<_, QuilError>(leaves.iter().map(|(key, _)| blob_of(key)).collect())
        };
        install_phase(
            target,
            &app,
            &app,
            0,
            version,
            Vec::new(),
            Some(quil_forest::SubtreeSyncAnchor::AppRoot(root)),
            reader,
            fetch,
            hold,
            None,
            &Spent::for_install(),
            None,
        )
        .await
    }

    /// How long each step of [`install_timed`]'s fetches takes, in seconds:
    /// a request out, the wait to ask again, then the check of its answer.
    const ASKED: u64 = 3;
    const HELD_BACK: u64 = 5;
    const CHECKED: u64 = 7;

    /// Installs phase 0 of `app` from `source` into `target` by fetches of
    /// [`ASKED`], [`HELD_BACK`] and [`CHECKED`] seconds, the one of index
    /// `fails` failing once it waited.
    async fn install_timed(
        source: &Arc<quil_hypergraph::HypergraphCrdt>,
        target: &Arc<quil_hypergraph::HypergraphCrdt>,
        app: [u8; 32],
        (version, root): (u64, [u8; 32]),
        fails: Option<usize>,
    ) -> Result<[u8; 32]> {
        let secs = |secs| tokio::time::sleep(std::time::Duration::from_secs(secs));
        let reader = quil_hypergraph::testing::CrdtTreeReader {
            source: source.clone(),
            shard_id: app.to_vec(),
            phase: 0,
        };
        let spent = Spent::for_install();
        let fetching = spent.clone();
        let mut fetches = 0usize;
        let fetch = move |leaves: Vec<([u8; 32], Option<Vec<u8>>)>| {
            let failed = fails == Some(fetches);
            fetches += 1;
            let spent = fetching.clone();
            async move {
                {
                    let _fetching = spent.fetching();
                    {
                        let _asking = spent.asking();
                        secs(ASKED).await;
                    }
                    secs(HELD_BACK).await;
                }
                if failed {
                    return Err(QuilError::ExecutionUnavailable("archive gone".into()));
                }
                secs(CHECKED).await;
                Ok(leaves.iter().map(|(key, _)| blob_of(key)).collect())
            }
        };
        install_phase(
            target,
            &app,
            &app,
            0,
            version,
            Vec::new(),
            Some(quil_forest::SubtreeSyncAnchor::AppRoot(root)),
            reader,
            fetch,
            false,
            None,
            &spent,
            None,
        )
        .await
    }

    /// The milliseconds of `line`'s fetch, wait and apply fields.
    fn times(line: &str) -> [u64; 3] {
        ["fetch_ms", "fetch_wait_ms", "apply_ms"]
            .map(|name| crate::sync_spent::tests::field(line, name))
    }

    /// The lines of an install tell the wait for the archive from this node's
    /// own work, and within it the time this node held back before asking
    /// again. Compared on a paused clock, which only the fetches advance.
    #[tokio::test(start_paused = true)]
    async fn an_installs_lines_tell_fetching_from_applying() {
        let lines = crate::sync_spent::tests::Lines::default();
        let _logging = tracing::subscriber::set_default(lines.subscriber());
        let app = [0x77; 32];
        // Two chunks.
        let (source, version, root) = source_of(app, 1_100);
        let target = memory_crdt();
        install_timed(&source, &target, app, (version, root), None)
            .await
            .unwrap();
        let chunk = [ASKED + HELD_BACK, HELD_BACK, CHECKED].map(|secs| secs * 1_000);
        let progress = lines.with("sync phase: installing fil");
        assert_eq!(progress.len(), 1, "{progress:?}");
        assert_eq!(times(&progress[0]), chunk, "fetching and applying mixed up");
        let end = lines.with("installing changed leaves finished");
        assert_eq!(end.len(), 1, "{end:?}");
        assert_eq!(
            times(&end[0]),
            chunk.map(|ms| 2 * ms),
            "fetching and applying mixed up"
        );
        assert!(end[0].contains("outcome=\"installed\""), "{end:?}");
    }

    /// The wait for local writes staged in the tree counts apart from this
    /// node's own work, in the install's line and in the shard's.
    #[tokio::test(start_paused = true)]
    async fn a_wait_for_staged_writes_is_not_this_nodes_work() {
        use crate::sync_spent::tests::field;
        const CHUNK: u64 = ASKED + HELD_BACK + CHECKED;
        let lines = crate::sync_spent::tests::Lines::default();
        let _logging = tracing::subscriber::set_default(lines.subscriber());
        let app = [0x79; 32];
        // Two chunks.
        let (source, version, root) = source_of(app, 1_100);
        let target = memory_crdt();
        let install = crate::sync_spent::shard_sync(&app, async {
            install_timed(&source, &target, app, (version, root), None)
                .await
                .map(|installed| installed == root)
        });
        // One of the source's leaves, staged while the second chunk is
        // fetched, so that chunk is refused, and committed before its third
        // retry, so it is then rebased and its rest fetched.
        let writes = async {
            let secs = |secs| tokio::time::sleep(std::time::Duration::from_secs(secs));
            secs(CHUNK + 1).await;
            let mut address = [0x5a; 32];
            address[..2].copy_from_slice(&1_099u16.to_be_bytes());
            let at = quil_hypergraph::Location {
                app_address: app,
                data_address: address,
            };
            target.add_vertex(&at, &blob_of(&address)).unwrap();
            secs(CHUNK - 1).await;
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            target.commit(1).unwrap();
        };
        let (installed, ()) = tokio::join!(install, writes);
        assert!(installed.unwrap());
        for text in ["installing changed leaves finished", "app shard synced"] {
            let line = lines.with(text);
            assert_eq!(line.len(), 1, "{line:?}");
            assert_eq!(
                times(&line[0]),
                [ASKED + HELD_BACK, HELD_BACK, CHECKED].map(|secs| 3 * secs * 1_000),
                "the wait for staged writes counted as this node's work"
            );
            assert_eq!(field(&line[0], "staged_wait_ms"), 750);
        }
    }

    /// Installs two chunks while a local write, staged as the second is
    /// fetched, is committed after `commits_after` (`None`: never): how the
    /// install ended, the leaves of each request and the seconds it took.
    async fn install_under_a_staged_write(
        commits_after: Option<std::time::Duration>,
    ) -> (Result<bool>, Vec<usize>, u64) {
        let app = [0x7a; 32];
        let (source, version, root) = source_of(app, 1_100);
        let target = memory_crdt();
        let reader = quil_hypergraph::testing::CrdtTreeReader {
            source,
            shard_id: app.to_vec(),
            phase: 0,
        };
        let requests = std::cell::RefCell::new(Vec::new());
        let fetch = |leaves: Vec<([u8; 32], Option<Vec<u8>>)>| {
            requests.borrow_mut().push(leaves.len());
            if requests.borrow().len() == 2 {
                // One of the chunk's own leaves.
                let address = leaves[0].0;
                let at = quil_hypergraph::Location {
                    app_address: app,
                    data_address: address,
                };
                target.add_vertex(&at, &blob_of(&address)).unwrap();
            }
            async move { Ok::<_, QuilError>(leaves.iter().map(|(key, _)| blob_of(key)).collect()) }
        };
        let started = tokio::time::Instant::now();
        let spent = Spent::for_install();
        let install = install_phase(
            &target,
            &app,
            &app,
            0,
            version,
            Vec::new(),
            Some(quil_forest::SubtreeSyncAnchor::AppRoot(root)),
            reader,
            fetch,
            false,
            None,
            &spent,
            None,
        );
        let commit = async {
            if let Some(after) = commits_after {
                tokio::time::sleep(after).await;
                target.commit(1).unwrap();
            }
        };
        let bounded = tokio::time::timeout(std::time::Duration::from_secs(120), install);
        let (installed, ()) = tokio::join!(bounded, commit);
        let installed = installed.expect("the wait for staged writes has no end");
        let took = started.elapsed().as_secs();
        (
            installed.map(|installed| installed == root),
            requests.take(),
            took,
        )
    }

    /// A chunk refused while local writes are staged is kept over the wait:
    /// the archive is asked for it once, then only for what the commit left.
    #[tokio::test(start_paused = true)]
    async fn a_chunk_is_asked_for_once_while_local_writes_are_staged() {
        let after = std::time::Duration::from_millis(10_100);
        let (installed, requests, took) = install_under_a_staged_write(Some(after)).await;
        assert!(installed.unwrap());
        assert_eq!(took, 10, "the install waited for the commit");
        assert_eq!(
            requests,
            [1_024, 76, 75],
            "a chunk was fetched again while local writes were staged"
        );
    }

    /// Writes that stay staged end the install after the wait's bound.
    #[tokio::test(start_paused = true)]
    async fn writes_that_stay_staged_end_the_install() {
        let (installed, requests, took) = install_under_a_staged_write(None).await;
        assert!(
            installed
                .as_ref()
                .is_err_and(quil_hypergraph::crdt::sync_staged_writes),
            "{installed:?}"
        );
        assert_eq!(took, STAGED_WRITES_WAIT.as_secs());
        assert_eq!(requests, [1_024, 76]);
    }

    /// A shard is reported synced once per start, with what every pull took:
    /// one that failed keeps its time, and logs its end.
    #[tokio::test(start_paused = true)]
    async fn a_shard_is_reported_synced_once_with_the_time_of_its_failed_pull() {
        use crate::sync_spent::{shard_sync, tests::field};
        let lines = crate::sync_spent::tests::Lines::default();
        let _logging = tracing::subscriber::set_default(lines.subscriber());
        let app = [0x78; 32];
        let (source, version, root) = source_of(app, 1_100);
        let target = memory_crdt();
        let sync = |fails: Option<usize>| {
            let (source, target) = (&source, &target);
            async move {
                install_timed(source, target, app, (version, root), fails)
                    .await
                    .map(|installed| installed == root)
            }
        };
        // Fails in its second chunk; the first stays.
        assert!(shard_sync(&app, sync(Some(1))).await.is_err());
        let end = lines.with("installing changed leaves finished");
        assert_eq!(end.len(), 1, "{end:?}");
        assert!(end[0].contains("outcome=\"failed\""), "{end:?}");
        assert!(lines.with("app shard synced").is_empty());
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;

        for _ in 0..2 {
            assert!(shard_sync(&app, sync(None)).await.unwrap());
        }
        let synced = lines.with("app shard synced");
        assert_eq!(synced.len(), 1, "a shard reported synced again");
        // Three fetches, the failed one never checked.
        let waited = [3 * (ASKED + HELD_BACK), 3 * HELD_BACK, 2 * CHECKED];
        assert_eq!(
            times(&synced[0]),
            waited.map(|secs| secs * 1_000),
            "a failed pull's time was lost"
        );
        assert_eq!(field(&synced[0], "leaves"), 1_100);
        assert_eq!(field(&synced[0], "attempts"), 2);
        assert_eq!(
            field(&synced[0], "secs"),
            60 + waited[0] + waited[2],
            "counted from the first pull"
        );
    }

    /// A held install keeps its scope's view withheld after its last chunk,
    /// until the cursor is recorded; an unheld one leaves nothing listed,
    /// and a sync that installs nothing places no hold.
    #[tokio::test]
    async fn a_held_install_withholds_the_view_until_its_cursor_is_recorded() {
        let app = [0x75; 32];
        let (source, version, root) = source_of(app, 10);
        let cursor = b"test/cursor".to_vec();

        let target = memory_crdt();
        let installed = install_held(&source, &target, app, version, root, true).await;
        assert_eq!(installed.unwrap(), root);
        assert!(
            target.sync_incomplete(&app, &[]).unwrap(),
            "a held install stays listed after its last chunk"
        );
        // Nothing left to install: no chunk, so no further hold.
        let again = install_held(&source, &target, app, version, root, true).await;
        assert_eq!(again.unwrap(), root);
        let checkpoint = target.checkpoint_synced_view(&app, 7, &cursor).unwrap();
        assert!(checkpoint.held, "{checkpoint:?}");
        assert_eq!(checkpoint.previous, None);
        assert!(!target.sync_incomplete(&app, &[]).unwrap());
        assert_eq!(target.read_frame_cursor(&cursor).unwrap(), 7);
        let again = install_held(&source, &target, app, version, root, true).await;
        assert_eq!(again.unwrap(), root);
        assert!(!target.sync_incomplete(&app, &[]).unwrap());

        let unheld = memory_crdt();
        let installed = install_held(&source, &unheld, app, version, root, false).await;
        assert_eq!(installed.unwrap(), root);
        assert!(!unheld.sync_incomplete(&app, &[]).unwrap());
    }

    /// A recovery whose turn is spent hands it back only inside a phase,
    /// after a chunk, with the scope marked incomplete, so the shard's data
    /// does not count as staged between turns; at the start of a phase it
    /// goes on, and a phase of one chunk completes. The next sync resumes
    /// from the installed chunks.
    #[tokio::test]
    async fn a_spent_turn_is_handed_back_inside_a_phase_with_its_scope_incomplete() {
        use quil_engine::worker_execution::{
            recovery_installed, turn_spent, with_recovery_turn, SharedWorkerExecution,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        let spent = std::time::Duration::from_secs(3600);
        let execution = SharedWorkerExecution::default();

        // A phase of one chunk, started with the turn spent by an earlier
        // phase's leaves, completes.
        let small = [0x74; 32];
        let (source, version, root) = source_of(small, 10);
        let target = memory_crdt();
        let fetched = Arc::new(AtomicUsize::new(0));
        let installed = with_recovery_turn(&execution, spent, async {
            recovery_installed(1);
            install_from(&source, &target, small, version, root, &fetched).await
        })
        .await;
        assert_eq!(installed.unwrap(), root, "a phase boundary is no hand-back");
        assert!(!target.sync_incomplete(&small, &[]).unwrap());

        // A phase of two chunks hands the turn back after its first.
        let large = [0x73; 32];
        let (source, version, root) = source_of(large, 1_100);
        let target = memory_crdt();
        let fetched = Arc::new(AtomicUsize::new(0));
        let handed_back = with_recovery_turn(&execution, spent, async {
            recovery_installed(1);
            install_from(&source, &target, large, version, root, &fetched).await
        })
        .await;
        assert!(
            handed_back.as_ref().is_err_and(turn_spent),
            "{handed_back:?}"
        );
        assert_eq!(
            fetched.load(Ordering::SeqCst),
            1_024,
            "a chunk of the phase is installed first"
        );
        assert!(
            target.sync_incomplete(&large, &[]).unwrap(),
            "the partial scope stays marked incomplete"
        );

        // The next sync plans only the rest and completes the scope.
        assert_eq!(
            install_from(&source, &target, large, version, root, &fetched)
                .await
                .unwrap(),
            root
        );
        assert_eq!(
            fetched.load(Ordering::SeqCst),
            1_100,
            "no leaf fetched twice"
        );
        assert!(!target.sync_incomplete(&large, &[]).unwrap());
    }

    /// An archive that slows down mid-install is given up on within a pace
    /// window, and the next archive installs only the rest: the chunks the
    /// slow one installed stay. A slow archive held a regular node's GLOBAL
    /// prover tree pull, and its committed view, for 28 minutes.
    #[tokio::test(start_paused = true)]
    async fn a_slow_archive_is_given_up_mid_install_and_the_next_installs_only_the_rest() {
        use crate::archive_pace::{PacedArchives, MAX_SLOW_FAILOVERS};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let app = [0x76; 32];
        let (source, version, root) = source_of(app, 3_000);
        let target = memory_crdt();
        let fetched = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
        // Archive 0 serves its first chunk at once, then 10 leaves a second.
        let install = |archive: usize, pace: Arc<PeerPace>| {
            let (source, target, fetched) = (source.clone(), target.clone(), fetched.clone());
            async move {
                let reader = quil_hypergraph::testing::CrdtTreeReader {
                    source,
                    shard_id: app.to_vec(),
                    phase: 0,
                };
                let chunks = Arc::new(AtomicUsize::new(0));
                let fetch = move |leaves: Vec<([u8; 32], Option<Vec<u8>>)>| {
                    let slow = archive == 0 && chunks.fetch_add(1, Ordering::SeqCst) > 0;
                    let fetched = fetched.clone();
                    async move {
                        if slow {
                            let secs = leaves.len() as u64 / 10;
                            tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
                        }
                        fetched[archive].fetch_add(leaves.len(), Ordering::SeqCst);
                        Ok::<_, QuilError>(leaves.iter().map(|(key, _)| blob_of(key)).collect())
                    }
                };
                install_phase(
                    &target,
                    &app,
                    &app,
                    0,
                    version,
                    Vec::new(),
                    Some(quil_forest::SubtreeSyncAnchor::AppRoot(root)),
                    reader,
                    fetch,
                    true,
                    Some(&pace),
                    &Spent::for_install(),
                    None,
                )
                .await
                .map(|_| Some(1))
            }
        };
        let mut archives =
            PacedArchives::new(vec!["slow".into(), "fast".into()], MAX_SLOW_FAILOVERS);
        let mut pulled_from = None;
        while let Some(attempt) = archives.next_archive() {
            let archive = usize::from(attempt.addr == "fast");
            let Some(synced) = archives.pull(&attempt, |pace| install(archive, pace)).await else {
                continue;
            };
            synced.unwrap();
            pulled_from = Some(attempt.addr);
            break;
        }
        let [slow, fast] = [0, 1].map(|i| fetched[i].load(Ordering::SeqCst));
        assert_eq!(
            pulled_from.as_deref(),
            Some("fast"),
            "the pull waited on the slow archive ({slow} leaves from it, {fast} from the next)"
        );
        assert_eq!(slow, 1_024, "the slow archive's first chunk was installed");
        assert_eq!(
            fast,
            3_000 - 1_024,
            "the next archive fetched only the rest"
        );
        assert_eq!(target.serve_forest_head(&app, 0).unwrap().1, root);
        // The view stays withheld across the failover until the cursor of
        // the completed pull is recorded.
        assert!(target.sync_incomplete(&app, &[]).unwrap());
        target
            .checkpoint_synced_view(&app, 7, b"test/cursor")
            .unwrap();
        assert!(!target.sync_incomplete(&app, &[]).unwrap());
    }

    fn fixture() -> (tempfile::TempDir, Arc<quil_hypergraph::HypergraphCrdt>) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(quil_store::RocksDb::open(dir.path()).unwrap());
        let crdt = crate::master_node::worker_manager::build_thread_worker_hypergraph(
            &db,
            Arc::new(quil_tries::ShaInclusionProver),
            false,
        );
        (dir, crdt)
    }

    /// A root-index entry naming a version whose tree does not have that root
    /// (left by a reset that cleared the tree but not the index) resolves as
    /// unavailable, so a syncing peer is told so instead of being sent to a
    /// version it cannot read (issue #672). Entries that hold still resolve.
    #[test]
    fn a_root_indexed_to_a_version_without_it_resolves_as_unavailable() {
        use quil_types::store::HypergraphStore as _;
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(quil_store::RocksDb::open(dir.path()).unwrap());
        let crdt = crate::master_node::worker_manager::build_thread_worker_hypergraph(
            &db,
            Arc::new(quil_tries::ShaInclusionProver),
            false,
        );
        let app = [0xffu8; 32];
        for byte in [1u8, 2, 3] {
            crdt.add_vertex(
                &quil_hypergraph::Location {
                    app_address: app,
                    data_address: [byte; 32],
                },
                &[byte; 48],
            )
            .unwrap();
        }
        crdt.commit(9).unwrap();
        let (version, root) = crdt.serve_forest_head(&app, 0).unwrap();
        let store = quil_store::RocksHypergraphStore::new(db.inner());
        let index = |root: &[u8; 32]| {
            let txn = store.new_transaction(false).unwrap();
            store
                .put_root_version(txn.as_ref(), "vertex", "adds", &app, root, version, 77)
                .unwrap();
            txn.commit().unwrap();
        };
        let stale = [0x5a; 32];
        index(&stale);
        assert_eq!(crdt.resolve_root(&app, 0, stale), None);
        assert!(!crdt.global_root_available(&stale).unwrap());
        index(&root);
        assert_eq!(crdt.resolve_root(&app, 0, root), Some((version, 77)));
        assert!(crdt.global_root_available(&root).unwrap());
    }

    #[tokio::test]
    async fn committed_phase_resolves_history_even_when_peer_head_has_advanced() {
        let (_dir, crdt) = fixture();
        let mut peer = Peer {
            head: Some((40, vec![9; 32])),
            resolved: Some((12, 81)),
            head_calls: 0,
            resolve_calls: 0,
        };
        assert_eq!(
            resolve_phase_source(&mut peer, &crdt, &[4; 32], 0, &[7; 32])
                .await
                .unwrap(),
            Some(PhaseSource::Tree {
                version: 12,
                root: [7; 32],
                global_frame: 81
            })
        );
        assert_eq!((peer.resolve_calls, peer.head_calls), (1, 0));

        // A matching live root alone cannot fabricate the phase-0 frame cursor.
        peer.resolved = None;
        peer.head = Some((40, vec![7; 32]));
        assert_eq!(
            resolve_phase_source(&mut peer, &crdt, &[4; 32], 0, &[7; 32])
                .await
                .unwrap(),
            None
        );
        // An unchanged auxiliary root needs no separate frame cursor.
        assert_eq!(
            resolve_phase_source(&mut peer, &crdt, &[4; 32], 2, &[7; 32])
                .await
                .unwrap(),
            Some(PhaseSource::Tree {
                version: 40,
                root: [7; 32],
                global_frame: 0
            })
        );
        peer.head = Some((40, vec![9; 32]));
        assert_eq!(
            resolve_phase_source(&mut peer, &crdt, &[4; 32], 2, &[7; 32])
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn empty_or_absent_source_cannot_hide_stale_local_phase_data() {
        let (_dir, crdt) = fixture();
        let app = [5; 32];
        let mut peer = Peer {
            head: None,
            resolved: None,
            head_calls: 0,
            resolve_calls: 0,
        };
        for root in [[0; 32], EMPTY_PHASE_ROOT] {
            assert_eq!(
                resolve_phase_source(&mut peer, &crdt, &app, 0, &root)
                    .await
                    .unwrap(),
                Some(PhaseSource::Empty)
            );
        }
        assert_eq!((peer.head_calls, peer.resolve_calls), (0, 0));
        assert_eq!(
            resolve_phase_source(&mut peer, &crdt, &app, 0, &[])
                .await
                .unwrap(),
            Some(PhaseSource::Empty)
        );

        crdt.add_vertex(
            &quil_hypergraph::Location {
                app_address: app,
                data_address: [1; 32],
            },
            b"stale",
        )
        .unwrap();
        crdt.commit(1).unwrap();
        let before = crdt.current_forest_phase_root(&app, 0).unwrap();
        for root in [Vec::new(), vec![0; 32], EMPTY_PHASE_ROOT.to_vec()] {
            assert_eq!(
                resolve_phase_source(&mut peer, &crdt, &app, 0, &root)
                    .await
                    .unwrap(),
                None
            );
            assert_eq!(crdt.current_forest_phase_root(&app, 0).unwrap(), before);
        }
    }

    /// The GLOBAL prover tree's auxiliary phases hold nothing on an archive
    /// since the prover-tree resets. A store that synced removes before them
    /// empties such a phase, unanchored or against an empty committed root,
    /// so its sync converges and the vertices it removed read again. Phase 0
    /// and application shards keep refusing stale local data.
    #[tokio::test]
    async fn absent_prover_aux_phase_empties_stale_local_data() {
        let (_dir, crdt) = fixture();
        let at = |app: [u8; 32], byte: u8| quil_hypergraph::Location {
            app_address: app,
            data_address: [byte; 32],
        };
        for app in [PROVER_SHARD, [5; 32]] {
            crdt.add_vertex(&at(app, 1), b"allocation").unwrap();
            crdt.remove_vertex(&at(app, 1)).unwrap();
        }
        crdt.commit(1).unwrap();
        let mut peer = Peer {
            head: None,
            resolved: None,
            head_calls: 0,
            resolve_calls: 0,
        };
        for (app, phase) in [([5; 32], 1), (PROVER_SHARD, 0)] {
            let before = crdt
                .current_forest_phase_root(&app, phase as usize)
                .unwrap();
            assert!(!is_empty_phase_root(&before));
            assert_eq!(
                resolve_phase_source(&mut peer, &crdt, &app, phase, &[])
                    .await
                    .unwrap(),
                None
            );
            assert_eq!(
                crdt.current_forest_phase_root(&app, phase as usize)
                    .unwrap(),
                before
            );
        }
        assert_eq!(crdt.get_vertex_data(&at(PROVER_SHARD, 1)), None);

        assert_eq!(
            resolve_phase_source(&mut peer, &crdt, &PROVER_SHARD, 1, &[])
                .await
                .unwrap(),
            Some(PhaseSource::Empty)
        );
        assert!(is_empty_phase_root(
            &crdt.current_forest_phase_root(&PROVER_SHARD, 1).unwrap()
        ));
        assert_eq!(
            crdt.get_vertex_data(&at(PROVER_SHARD, 1)).as_deref(),
            Some(&b"allocation"[..])
        );
        assert_eq!(crdt.get_vertex_data(&at([5; 32], 1)), None);

        crdt.add_vertex(&at(PROVER_SHARD, 2), b"allocation")
            .unwrap();
        crdt.remove_vertex(&at(PROVER_SHARD, 2)).unwrap();
        crdt.commit(2).unwrap();
        assert!(!is_empty_phase_root(
            &crdt.current_forest_phase_root(&PROVER_SHARD, 1).unwrap()
        ));
        assert_eq!(
            resolve_phase_source(&mut peer, &crdt, &PROVER_SHARD, 1, &[0; 32])
                .await
                .unwrap(),
            Some(PhaseSource::Empty)
        );
        assert!(is_empty_phase_root(
            &crdt.current_forest_phase_root(&PROVER_SHARD, 1).unwrap()
        ));
        assert_eq!(
            crdt.get_vertex_data(&at(PROVER_SHARD, 2)).as_deref(),
            Some(&b"allocation"[..])
        );
    }

    #[tokio::test]
    async fn bootstrap_is_distinct_from_empty_or_malformed_commitments() {
        let (_dir, crdt) = fixture();
        let mut peer = Peer {
            head: Some((0, vec![8; 32])),
            resolved: None,
            head_calls: 0,
            resolve_calls: 0,
        };
        assert_eq!(phase_anchor(&[]).unwrap(), None);
        assert!(!is_empty_phase_root(&[]));
        assert_eq!(
            resolve_phase_source(&mut peer, &crdt, &[3; 32], 0, &[])
                .await
                .unwrap(),
            Some(PhaseSource::Tree {
                version: 0,
                root: [8; 32],
                global_frame: 0
            })
        );
        for size in [1, 16, 31, 33, 64] {
            assert!(
                resolve_phase_source(&mut peer, &crdt, &[3; 32], 0, &vec![0; size])
                    .await
                    .is_err()
            );
        }
        assert_eq!(peer.resolve_calls, 0);
        assert_eq!(peer.head_calls, 1);
        for root in [vec![], vec![0; 31]] {
            peer.head = Some((0, root));
            assert!(resolve_phase_source(&mut peer, &crdt, &[3; 32], 0, &[])
                .await
                .is_err());
        }
        let mut forged = EMPTY_PHASE_ROOT;
        forged[31] ^= 1;
        assert!(!is_empty_phase_root(&forged));
    }

    /// A vertex field tree holding `value` at `key`, behind `hash_target`.
    fn field_blob(key: &[u8], value: &[u8], hash_target: &[u8]) -> Vec<u8> {
        let mut tree = quil_tries::VectorCommitmentTree::new();
        let size = num_bigint::BigInt::from(value.len());
        tree.insert(key, value, hash_target, &size).unwrap();
        quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap()
    }

    /// A node may hold a blob a source installed before the sync checked
    /// fields: one whose position its leaf does not bind. A later sync that
    /// plans its leaf fetches it again rather than reuse it, while a held
    /// blob a sync would install is reused.
    #[test]
    fn a_held_blob_a_sync_would_refuse_is_fetched_again() {
        let app = [0x2a; 32];
        let forged = field_blob(&[4 << 2], &900_001u64.to_be_bytes(), &3u64.to_be_bytes());
        let honest = field_blob(&[4 << 2], &3u64.to_be_bytes(), &[]);
        let node = memory_crdt();
        let mut leaves = Vec::new();
        for (address, blob) in [([1; 32], &forged), ([2; 32], &honest)] {
            let location = quil_hypergraph::Location {
                app_address: app,
                data_address: address,
            };
            node.add_vertex(&location, blob).unwrap();
            leaves.push((address, Some(quil_tries::vertex_leaf_value(blob).unwrap())));
        }
        node.commit(1).unwrap();
        let shard = app_shard_key(&app).unwrap();
        quil_types::consensus::set_vertex_value_binding_epoch_for_thread(Some(0));
        let held = held_sync_blobs(&node, &shard, 0, &leaves);
        quil_types::consensus::set_vertex_value_binding_epoch_for_thread(None);
        let (blobs, wanted) = held.unwrap();
        assert_eq!(
            blobs[1].as_deref(),
            Some(honest.as_slice()),
            "a held blob a sync installs is reused"
        );
        let fetched: Vec<usize> = wanted.iter().map(|(i, _)| *i).collect();
        assert_eq!(
            fetched,
            vec![0],
            "a held blob a sync would refuse must be fetched again"
        );
    }
}
