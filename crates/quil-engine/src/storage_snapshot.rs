//! Storage-proof snapshots (hash storage proofs, decided 2026-10-20; read at
//! certified roots from any copy of them, decided 2026-10-22).
//!
//! A hash registration binds `comm_D`, a commitment to each leaf's data. The
//! data is the shard's state at the roots GLOBAL recorded for the epoch
//! (`quil_execution::global_intrinsic::storage_snapshot`), read from each of
//! its snapshot sources at the version that had those roots: from this node's
//! own retained trees when it executed the shard through them, or else from the
//! source's subtree synced, pinned to them, from a node that retains it
//! ([`install_remote`]) — a joiner, a member of a shard a split or merge
//! creates, one that state-jumped. GLOBAL checks the registered data is that
//! state when it seals the registration (`storage_binding`), from the roots
//! alone: archives keep no snapshots.
//!
//! Leaves tile the shard by address bits: a subtree whose added vertices and
//! hyperedges sum to at most `LEAF_MAX_BYTES` is one leaf, a larger one splits
//! in two, and an empty shard has none. A leaf's data is every vertex and
//! hyperedge added under its bits, indexed
//! (`quil_execution::global_intrinsic::storage_binding::leaf_data`); GLOBAL
//! binds it to the roots it recorded when it seals the registration. The KZG leaf data instead selects by
//! six-bit nibbles of the vertex id, whose last app nibble pads the address's
//! first two bits with zeros, so a whole-shard leaf held only the addresses
//! starting `00` (found 2026-10-22; KZG epochs keep it).
//!
//! Capturing reads, encodes and hashes the leaves in the background
//! ([`request`]), so neither frame execution nor a confirm waits on it: in
//! the seat's lane of `crate::storage_jobs`, beside the other seats' as the
//! node's memory allows.

use std::sync::Arc;

use quil_crypto::storage_hash::Kernel;
use quil_crypto::storage_proof::Labeller;
use quil_execution::global_intrinsic::storage_snapshot::Source;
use quil_hypergraph::HypergraphCrdt;
use quil_store::replica_store::{ReplicaStore, StoredFrom};
use quil_types::error::{QuilError, Result};
use quil_types::store::ClockStore;
use tracing::{info, warn};

use quil_execution::global_intrinsic::storage_binding::{
    self as binding, Entry, LeafBinding, LeafClaim,
};

mod downloads;
mod leaves;
mod persistent;
mod seat_leaves;
pub use downloads::SourceDownload;
pub use leaves::merge_leaf_counter;
pub use persistent::readiness::{
    measure_allocation, measure_snapshot, BenchmarkInput, BenchmarkOptions, RoundMeasurement,
    SnapshotMeasurement,
};
/// 512 MiB of replica nodes per locally built sector: cold certification and
/// changed-data encoding fit ordinary 8 GiB nodes. The protocol accepts larger
/// certified capacities, but never requires a worker to allocate one.
const WORKER_SECTOR_NODES: u64 = 1 << 24;
pub(crate) use persistent::{
    poll_sector_certificates, prewarm_sectors, INITIALIZING, SLOTS_OCCUPIED, UNCERTIFIED,
};

/// A snapshot source's subtree synced into a store of its own, kept for as
/// long as the capture reading it.
pub struct Synced {
    pub crdt: Arc<HypergraphCrdt>,
    pub keep: Box<dyn std::any::Any + Send + Sync>,
}

/// Sync the subtree of shard `filter` (`app`, `bits`) pinned to `roots` from
/// a node that retains it, on a thread of its own, until it is no longer
/// wanted ([`SourceDownload::unwanted`]). It reports what it receives
/// ([`SourceDownload::received`]): one that stalls is replaced.
pub type RemoteSnapshot = dyn Fn(&[u8], &[u8; 32], &[bool], &[[u8; 32]; 4], &Arc<SourceDownload>) -> Result<Synced>
    + Send
    + Sync;

static REMOTE: std::sync::OnceLock<Arc<RemoteSnapshot>> = std::sync::OnceLock::new();

/// Install this process's way to sync a snapshot source it does not hold.
/// The first call decides.
pub fn install_remote(remote: Arc<RemoteSnapshot>) {
    let _ = REMOTE.set(remote);
}

fn unavailable(what: String) -> QuilError {
    QuilError::ExecutionUnavailable(what)
}

/// A snapshot source as read: the store holding it, its shard's bits, and
/// each phase's version at its roots.
struct SourceAt {
    crdt: Arc<HypergraphCrdt>,
    bits: Vec<bool>,
    roots: [[u8; 32]; 4],
    versions: [Option<u64>; 4],
    /// Keeps a synced source's store; `None` where this node's own is read.
    synced: Option<Box<dyn std::any::Any + Send + Sync>>,
}

/// Whether retention removed a part of the added data under `bits` from this
/// node's own store, which has its roots at `versions`: it then holds the
/// source no more, and a node that retains it is asked. Damage of the store's
/// current state is not that. Where it stops this check, the source is read
/// as held, and fails where it is missing.
fn pruned_here(
    crdt: &HypergraphCrdt,
    app: &[u8; 32],
    bits: &[bool],
    versions: &[Option<u64>; 4],
) -> bool {
    crdt.snapshot_pruned(app, bits, versions)
        .unwrap_or_else(|error| {
            warn!(app = %hex::encode(app), %error,
                "could not check that this node still holds a storage snapshot source in full: \
                 its current state may be damaged; the source is read here as far as it is held");
            false
        })
}

/// One shard's data as of an epoch's snapshot.
pub struct Captured {
    pub epoch: u64,
    pub filter: Vec<u8>,
    /// The leaves, as [`leaf_prefix`]es: relative to the shard's bits.
    pub prefixes: Vec<Vec<u32>>,
    app: [u8; 32],
    bits: Vec<bool>,
    sources: Vec<SourceAt>,
    /// The sources as GLOBAL recorded them.
    plan: Vec<Source>,
}

/// `filter`'s snapshot as of `crdt`'s committed state: its current roots, as
/// GLOBAL would record them from a header proposed now. What a member labels
/// its leaves ahead from (`crate::storage_labels::precompute`).
pub fn current_source(crdt: &HypergraphCrdt, filter: &[u8], epoch: u64) -> Source {
    const PHASES: [(&str, &str); 4] = [
        ("vertex", "adds"),
        ("vertex", "removes"),
        ("hyperedge", "adds"),
        ("hyperedge", "removes"),
    ];
    let mut roots = [[0u8; 32]; 4];
    for (root, (set, phase)) in roots.iter_mut().zip(PHASES) {
        if let Ok(found) = <[u8; 32]>::try_from(
            crdt.sub_shard_commitment_for_filter(set, phase, filter)
                .as_slice(),
        ) {
            *root = found;
        }
    }
    Source {
        filter: filter.to_vec(),
        snapshot: quil_types::consensus::StorageSnapshotRoots {
            epoch,
            frame: 1,
            anchor: 1,
            roots,
        },
    }
}

/// A leaf's prefix: the bit-path tag, then its bits below the shard's.
pub fn leaf_prefix(relative: &[bool]) -> Vec<u32> {
    std::iter::once(quil_forest::BIT_PATH_PREFIX_SENTINEL)
        .chain(relative.iter().map(|&bit| bit as u32))
        .collect()
}

/// Read `filter`'s snapshot for `epoch` from its `sources`
/// (`storage_snapshot::sources`): from `crdt`, this node's own store, where
/// it retains all of a source at its roots, else synced ([`install_remote`]). The
/// shards' bits are decoded by `crdt`, which knows the app's grid.
pub fn capture_at(
    crdt: &Arc<HypergraphCrdt>,
    filter: &[u8],
    epoch: u64,
    sources: &[Source],
) -> Result<Captured> {
    capture_until(crdt, filter, epoch, sources, &|| None)
}

/// [`capture_at`], where a source another node is asked for is waited for
/// until `gave_up` answers an error, which is then this one's
/// ([`downloads::sync_until`]).
fn capture_until(
    crdt: &Arc<HypergraphCrdt>,
    filter: &[u8],
    epoch: u64,
    sources: &[Source],
    gave_up: &dyn Fn() -> Option<QuilError>,
) -> Result<Captured> {
    let invalid = |what: &str| {
        QuilError::InvalidArgument(format!(
            "storage snapshot of {}: {what}",
            hex::encode(filter)
        ))
    };
    let app: [u8; 32] = filter
        .get(..32)
        .and_then(|app| app.try_into().ok())
        .ok_or_else(|| invalid("no app"))?;
    let bits = crdt
        .canonical_bits_for_filter(filter)
        .ok_or_else(|| invalid("undecodable filter"))?;
    if sources.is_empty() {
        return Err(invalid("no sources"));
    }
    let mut read = Vec::with_capacity(sources.len());
    for source in sources {
        if source.filter.get(..32) != Some(&app[..]) {
            return Err(invalid("a source in another app"));
        }
        let source_bits = crdt
            .canonical_bits_for_filter(&source.filter)
            .ok_or_else(|| invalid("undecodable source"))?;
        if !source_bits.starts_with(&bits) && !bits.starts_with(&source_bits) {
            return Err(invalid("a source outside the shard"));
        }
        let roots = &source.snapshot.roots;
        // Its data under the shard alone is read.
        let scope = if source_bits.len() > bits.len() {
            &source_bits
        } else {
            &bits
        };
        let held = crdt
            .snapshot_versions(&app, &source_bits, roots)
            .filter(|versions| !pruned_here(crdt, &app, scope, versions));
        read.push(match held {
            Some(versions) => SourceAt { crdt: crdt.clone(), bits: source_bits, roots: *roots, versions, synced: None },
            None => {
                let remote = REMOTE.get().ok_or_else(|| unavailable(format!(
                    "the epoch {epoch} snapshot of {} is not retained here", hex::encode(&source.filter)
                )))?;
                let synced = downloads::sync_until(remote, epoch, source, &app, &source_bits, gave_up)?;
                let versions = synced.crdt.snapshot_versions(&app, &source_bits, roots).ok_or_else(|| unavailable(format!(
                    "the synced subtree of {} does not have its epoch {epoch} snapshot roots", hex::encode(&source.filter)
                )))?;
                info!(epoch, filter = %hex::encode(filter), source = %hex::encode(&source.filter),
                    "storage snapshot source synced from a node that retains it");
                SourceAt { crdt: synced.crdt, bits: source_bits, roots: *roots, versions, synced: Some(synced.keep) }
            }
        });
    }
    let mut captured = Captured {
        epoch,
        filter: filter.to_vec(),
        prefixes: Vec::new(),
        app,
        bits,
        sources: read,
        plan: sources.to_vec(),
    };
    captured.prefixes = captured
        .partition(leaves::leaf_caps())?
        .iter()
        .map(|relative| leaf_prefix(relative))
        .collect();
    // Last: a source read here was found before a later one was waited for.
    if captured.replaced() {
        return Err(unavailable(format!(
            "this node's store of {} took another state while its epoch {epoch} snapshot was taken",
            hex::encode(filter)
        )));
    }
    Ok(captured)
}

impl Captured {
    /// The sources under `bits`, each with the deeper of its own bits and
    /// `bits` as the scope to read.
    fn scoped<'a>(&'a self, bits: &'a [bool]) -> impl Iterator<Item = (&'a SourceAt, &'a [bool])> {
        self.sources.iter().filter_map(move |source| {
            if source.bits.starts_with(bits) {
                Some((source, source.bits.as_slice()))
            } else if bits.starts_with(&source.bits) {
                Some((source, bits))
            } else {
                None
            }
        })
    }

    /// Whether retention removed a part of a source since this was taken from
    /// this node's own store ([`pruned_here`]).
    fn pruned(&self) -> bool {
        self.scoped(&self.bits)
            .filter(|(source, _)| source.synced.is_none())
            .any(|(source, scope)| pruned_here(&source.crdt, &self.app, scope, &source.versions))
    }

    /// Whether a source taken from this node's own store is another state there
    /// by now ([`HypergraphCrdt::snapshot_replaced`]).
    fn replaced(&self) -> bool {
        self.sources.iter().any(|source| {
            source.synced.is_none()
                && source.crdt.snapshot_replaced(
                    &self.app,
                    &source.bits,
                    &source.roots,
                    &source.versions,
                )
        })
    }

    /// The summed size of the added vertices and hyperedges under `bits`.
    fn size(&self, bits: &[bool]) -> Result<u128> {
        let mut total = 0u128;
        for (source, scope) in self.scoped(bits) {
            for phase in binding::BOUND_PHASES {
                if let Some(version) = source.versions[phase as usize] {
                    let (_, bytes) = source.crdt.unified_phase_layout_checked(
                        &self.app,
                        phase as usize,
                        version,
                        scope,
                    )?;
                    total = total.saturating_add(bytes);
                }
            }
        }
        Ok(total)
    }

    /// The leaves, as bits below the shard's: a subtree within `caps`
    /// is one (an empty one too), a larger one splits in two, so they
    /// tile the shard; an empty shard has none.
    fn partition(&self, caps: leaves::LeafCaps) -> Result<Vec<Vec<bool>>> {
        if self.size(&self.bits)? == 0 {
            // Empty ranges still need an identity-bound, verifiable seal once
            // storage is mandatory. Bind their canonical empty snapshot too.
            return Ok(
                if quil_types::consensus::sealed_storage_required(self.epoch) {
                    vec![vec![]]
                } else {
                    Vec::new()
                },
            );
        }
        let leaves = leaves::tile(self.bits.len(), usize::MAX, |relative| {
            caps.hold(
                self.epoch,
                self.size(&[self.bits.as_slice(), relative].concat())?,
                || self.node_count(&leaf_prefix(relative)),
            )
        })?;
        Ok(leaves.unwrap_or_default())
    }

    /// A leaf's absolute bits.
    fn leaf_bits(&self, prefix: &[u32]) -> Result<Vec<bool>> {
        let relative = quil_forest::shard_bit_path_from_prefix(prefix)
            .ok_or_else(|| QuilError::InvalidArgument("not a storage leaf prefix".into()))?;
        Ok([self.bits.as_slice(), &relative].concat())
    }

    /// The vertices and hyperedges added under a leaf's bits, each read from
    /// its source at its version, sorted by phase then address. From the
    /// local value epoch a value is its bound bytes
    /// ([`quil_tries::bound_vertex_blob`]), the form archives compare.
    pub fn entries(&self, prefix: &[u32]) -> Result<Vec<Entry>> {
        let bits = self.leaf_bits(prefix)?;
        let bound = quil_types::consensus::local_value_at(self.epoch);
        let mut entries = Vec::new();
        for phase in binding::BOUND_PHASES {
            let start = entries.len();
            for (source, scope) in self.scoped(&bits) {
                if let Some(version) = source.versions[phase as usize] {
                    for (key, value) in source.crdt.unified_phase_entries_at(
                        &self.app,
                        phase as usize,
                        version,
                        scope,
                    )? {
                        let address: [u8; 32] = key
                            .get(32..)
                            .and_then(|a| a.try_into().ok())
                            .ok_or_else(|| {
                                QuilError::Internal("a vertex id without its address".into())
                            })?;
                        let value = if bound {
                            quil_tries::bound_vertex_blob(&value)
                        } else {
                            value
                        };
                        entries.push(Entry {
                            phase,
                            address,
                            value,
                        });
                    }
                }
            }
            entries[start..].sort_by(|a, b| a.address.cmp(&b.address));
        }
        Ok(entries)
    }

    /// A leaf's data ([`binding::leaf_data`]).
    pub fn leaf_data(&self, prefix: &[u32]) -> Result<Vec<u8>> {
        Ok(binding::leaf_data(
            &self.filter,
            prefix,
            &self.entries(prefix)?,
        ))
    }

    /// The canonical node count without enumerating entries or loading blobs.
    pub(crate) fn node_count(&self, prefix: &[u32]) -> Result<u64> {
        let bits = self.leaf_bits(prefix)?;
        let (mut count, mut bytes) = (0u64, 0u128);
        for phase in binding::BOUND_PHASES {
            for (source, scope) in self.scoped(&bits) {
                if let Some(version) = source.versions[phase as usize] {
                    let (entries, values) = source.crdt.unified_phase_layout_checked(
                        &self.app,
                        phase as usize,
                        version,
                        scope,
                    )?;
                    count = count
                        .checked_add(entries)
                        .ok_or_else(|| unavailable("snapshot record count overflow".into()))?;
                    bytes = bytes
                        .checked_add(values)
                        .ok_or_else(|| unavailable("snapshot byte count overflow".into()))?;
                }
            }
        }
        leaves::layout_nodes(&self.filter, prefix, count, bytes)
    }

    fn fingerprint(&self, member: &[u8], prefix: &[u32]) -> [u8; 32] {
        use sha3::Digest as _;
        let mut h = sha3::Sha3_256::new();
        h.update(b"quil/canonical-snapshot-cache/v1");
        for bytes in [member, self.filter.as_slice()] {
            h.update((bytes.len() as u64).to_be_bytes());
            h.update(bytes);
        }
        h.update((prefix.len() as u64).to_be_bytes());
        for p in prefix {
            h.update(p.to_be_bytes());
        }
        h.update((self.sources.len() as u64).to_be_bytes());
        for source in &self.sources {
            h.update((source.bits.len() as u64).to_be_bytes());
            for bit in &source.bits {
                h.update([u8::from(*bit)]);
            }
            for phase in binding::BOUND_PHASES {
                h.update(source.roots[phase as usize]);
            }
        }
        h.finalize().into()
    }

    /// The claim GLOBAL checks a leaf's binding against, for `member` with
    /// the seal's `beacon` and the registration's data commitment and size.
    pub fn claim<'a>(
        &'a self,
        prefix: &'a [u32],
        leaf_id: &'a [u8],
        member: &'a [u8],
        beacon: &'a [u8],
        comm_d: [u8; 32],
        n: u64,
    ) -> Result<LeafClaim<'a>> {
        Ok(LeafClaim {
            filter: &self.filter,
            prefix,
            leaf_id,
            member,
            epoch: self.epoch,
            beacon,
            bits: self.leaf_bits(prefix)?,
            sources: self
                .sources
                .iter()
                .map(|source| (source.bits.clone(), source.roots))
                .collect(),
            comm_d,
            n,
        })
    }

    /// A raw-key proof of `address` in `phase` from the source holding it.
    fn proof(
        &self,
        phase: u8,
        address: &[u8; 32],
    ) -> Result<quil_forest::subtree_proof::CompactProof> {
        let source = self
            .sources
            .iter()
            .find(|source| binding::under(address, &source.bits))
            .ok_or_else(|| QuilError::InvalidArgument("an address no source holds".into()))?;
        match source.versions[phase as usize] {
            Some(version) => {
                source
                    .crdt
                    .unified_phase_proof_at(&self.app, phase as usize, version, address)
            }
            None => Ok(quil_forest::subtree_proof::CompactProof {
                leaf: None,
                siblings: Vec::new(),
            }),
        }
    }

    /// Prove the binding of the leaf `claim` describes (its prefix one of
    /// [`Self::prefixes`]): the data registered is this snapshot's.
    pub fn prove_binding(&self, claim: &LeafClaim) -> Result<LeafBinding> {
        self.prove_binding_with_cap(claim, None)
    }

    fn prove_binding_with_cap(
        &self,
        claim: &LeafClaim,
        cap: Option<&quil_crypto::storage_proof::MerkleCap>,
    ) -> Result<LeafBinding> {
        let entries = self.entries(claim.prefix)?;
        let proof_of =
            |phase: u8, address: &[u8; 32]| self.proof(phase, address).map_err(|e| e.to_string());
        binding::prove_with_cap(claim, &entries, &proof_of, cap).map_err(QuilError::InvalidArgument)
    }

    fn prove_binding_sparse(
        &self,
        claim: &LeafClaim,
        labels: &dyn quil_crypto::storage_proof::LabelSource,
    ) -> Result<LeafBinding> {
        use quil_crypto::storage_proof::Tree;
        let cap = labels
            .cap(Tree::Data)
            .ok_or_else(|| QuilError::Internal("no sparse data cap".into()))?;
        let read = |range| {
            labels
                .nodes(Tree::Data, range)
                .ok_or("snapshot data subtree is unavailable".to_string())
        };
        let source = binding::SparseData::new(&cap, &read);
        let proof_of =
            |phase, address: &[u8; 32]| self.proof(phase, address).map_err(|e| e.to_string());
        let value_of = |phase: u8, address: &[u8; 32]| -> std::result::Result<Vec<u8>, String> {
            let source = self
                .sources
                .iter()
                .find(|source| binding::under(address, &source.bits))
                .ok_or("snapshot value has no source")?;
            let version = *source
                .versions
                .get(phase as usize)
                .ok_or("snapshot value phase")?;
            source
                .crdt
                .unified_phase_value_at(
                    &self.app,
                    phase as usize,
                    version.ok_or("snapshot phase is absent")?,
                    address,
                )
                .map_err(|e| e.to_string())
        };
        binding::prove_sparse(claim, &source, &proof_of, &value_of)
            .map_err(QuilError::InvalidArgument)
    }

    /// Values' bytes under one leaf, before its canonical index is added.
    pub fn leaf_size(&self, prefix: &[u32]) -> Result<u128> {
        self.size(&self.leaf_bits(prefix)?)
    }
}

/// Peak bytes encoding a leaf of `nodes` nodes holds.
pub(crate) fn encoding_bytes(nodes: u64) -> u64 {
    let params = quil_crypto::sdr::SdrParams::default();
    if crate::storage_jobs::constrained_memory() {
        // A cold encode reads the canonical payload while retaining its last
        // label layer. Persistent/cached paths can read the payload first.
        quil_crypto::storage_proof::encoding_owned_with_labels_bytes(nodes)
            .saturating_add(nodes.saturating_mul(quil_crypto::storage_proof::NODE_BYTES as u64))
            .max(
                quil_crypto::storage_proof::label_leaf_peak_bytes_with_budget(
                    nodes,
                    &params,
                    crate::storage_jobs::label_scratch_bytes(nodes, &params),
                ),
            )
    } else {
        quil_crypto::storage_proof::labelling_peak_bytes(nodes, &params)
    }
}

/// The data bytes of a leaf whose entries' values come to `size` bytes,
/// before it is read: a quarter more for the index, whose size the values'
/// does not tell.
#[cfg(test)]
fn estimated_leaf_bytes(size: u128) -> u64 {
    let size = u64::try_from(size).unwrap_or(u64::MAX);
    size.saturating_add(size / 4)
}

/// How long a leaf's labelling or encode runs before it is reported as
/// running long, and how often again while it runs, at most once a seat.
const LEAF_PROGRESS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(300);

/// How often the running leaves are looked at for [`LEAF_PROGRESS_INTERVAL`].
const LEAF_PROGRESS_CHECK: std::time::Duration = std::time::Duration::from_secs(30);

/// A leaf whose labelling is estimated at least this long logs its start and
/// its end: shorter ones only the seat's summary.
const LEAF_LOGGED_FROM: std::time::Duration = std::time::Duration::from_secs(60);

/// Seconds labelling a GiB of a leaf's nodes takes on one core: measured on
/// a mainnet node on 2026-10-28, 16,182,813 nodes in 2,406 s (149
/// microseconds a node, 4,990 s a GiB). 3,600 left large leaves running past
/// their estimate and their renewal's grace.
const LABEL_SECONDS_PER_GIB: u64 = 5000;

/// What a running leaf does ([`leaf_started`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LeafWork {
    /// Its snapshot encodes it from the labels kept ahead for it.
    FromLabelsAhead,
    /// Its snapshot labels it now: none were kept ahead that fit it.
    LabellingNow,
    /// It is labelled ahead of a later epoch's snapshot
    /// (`crate::storage_labels::precompute`); nothing waits for it yet.
    LabellingAhead,
}

/// How a leaf's work ended ([`LeafProgress::end`]), named on its
/// `storage leaf work ended` line: only `completed` labelled or encoded it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafOutcome {
    /// Labelled or encoded to its end.
    Completed,
    /// Labelling ahead gave its memory back to more urgent work, keeping
    /// the whole layers it labelled, to go on from them once its memory fits
    /// again.
    Yielded,
    /// Labelling ahead gave up: GLOBAL reached its epoch's snapshot frame.
    Expired,
    /// Its snapshot was stopped: the renewal's grace frame passed, or a leaf
    /// of the seat could not be labelled by it.
    Grace,
    /// The node is stopping.
    Stopping,
    /// An error ended it.
    Failed,
    /// Labelling ahead ran out of room: its labels would not be kept, and
    /// its snapshot labels the leaf.
    Refused,
}

impl LeafOutcome {
    fn name(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Yielded => "yielded",
            Self::Expired => "expired",
            Self::Grace => "grace",
            Self::Stopping => "stopping",
            Self::Failed => "failed",
            Self::Refused => "refused",
        }
    }
}

/// The outcome of a snapshot's leaf whose labelling was stopped: the node is
/// stopping, or else the seat's renewal's grace stopped it.
fn stop_outcome() -> LeafOutcome {
    if crate::storage_jobs::stopping() {
        LeafOutcome::Stopping
    } else {
        LeafOutcome::Grace
    }
}

impl LeafWork {
    fn name(self) -> &'static str {
        match self {
            Self::FromLabelsAhead => "encoding from labels kept ahead",
            Self::LabellingNow => "labelling now",
            Self::LabellingAhead => "labelling ahead",
        }
    }
}

/// About how long labelling a leaf of `nodes` nodes takes on one core.
pub fn label_estimate(nodes: u64) -> std::time::Duration {
    let bytes = u128::from(nodes) * quil_crypto::storage_proof::NODE_BYTES as u128;
    let seconds = bytes * u128::from(LABEL_SECONDS_PER_GIB) / (1u128 << 30);
    std::time::Duration::from_secs(u64::try_from(seconds).unwrap_or(u64::MAX))
}

/// [`label_estimate`] for the layers left of a leaf of `nodes` nodes, `kept`
/// of them kept on disk (`crate::storage_labels::LabelStore::resumable`).
fn label_estimate_from(nodes: u64, kept: usize) -> std::time::Duration {
    let layers = quil_crypto::sdr::SdrParams::default().layers;
    let left = u32::try_from(layers.saturating_sub(kept)).unwrap_or(u32::MAX);
    label_estimate(nodes) * left / u32::try_from(layers).unwrap_or(u32::MAX).max(1)
}

/// A seat's encode is near its renewal's grace frame within this share of
/// the grace, one in this many: 40 of mainnet's 320 frames. Encoding from
/// labels kept ahead took 8 to 10 s once it had its memory (3 of 3 seats on
/// a macOS node, 2026-11-29, at about 23 s a frame: under one frame), so
/// these frames leave room for the node's seats to start one at a time
/// alone and their renewals to land, while the first seven eighths of the
/// grace wait for the memory to return ([`near_grace`]).
const NEAR_GRACE_SHARE: u64 = 8;

/// Whether `epoch`'s renewal's grace frame is near
/// ([`NEAR_GRACE_SHARE`]), so its seat's encode may start alone on the
/// host within its room (`crate::storage_jobs::reserve_until_near`).
fn near_grace(epoch: u64) -> bool {
    global_frame().is_some_and(|frame| near_grace_at(epoch, frame))
}

/// [`near_grace`] at GLOBAL frame `frame`.
fn near_grace_at(epoch: u64, frame: u64) -> bool {
    frame >= near_grace_from(epoch)
}

/// The GLOBAL frame from which `epoch`'s renewal's grace frame is near
/// ([`near_grace`]).
fn near_grace_from(epoch: u64) -> u64 {
    let grace = crate::app_shard_metadata::storage_snapshot_grace();
    let end = quil_types::consensus::storage_snapshot_frame(epoch).saturating_add(grace);
    end.saturating_sub((grace / NEAR_GRACE_SHARE).max(1))
}

/// The frames left at GLOBAL frame `frame` to the renewal's grace frame for
/// `epoch` (`crate::app_shard_metadata::storage_snapshot_grace`) when
/// labelling a leaf of `nodes` nodes now, `kept` of its layers kept on disk,
/// would end past it by its estimate ([`label_estimate_from`]), a frame
/// taking the interval at `frame`
/// ([`quil_types::consensus::ideal_frame_time_ms_at`]) up to the grace frame;
/// `None` when it would end in time.
fn misses_grace(epoch: u64, nodes: u64, kept: usize, frame: u64) -> Option<u64> {
    let grace = quil_types::consensus::storage_snapshot_frame(epoch)
        .saturating_add(crate::app_shard_metadata::storage_snapshot_grace());
    let left = grace.saturating_sub(frame);
    let frame_millis = u128::from(quil_types::consensus::ideal_frame_time_ms_at(frame));
    let estimate = label_estimate_from(nodes, kept);
    (estimate.as_millis() > u128::from(left) * frame_millis).then_some(left)
}

/// The share of the renewal's grace, one in this many, a leaf's labelling
/// estimate may take for its snapshot to be left to label it
/// ([`labels_within_grace`]): a snapshot labels beside the node's other
/// work, and a leaf of 15 million nodes estimated at 37 minutes of the
/// 53-minute grace was still labelled at its grace (2026-11-01).
const GRACE_SHARE_LEFT_TO_SNAPSHOT: u128 = 2;

/// Whether a leaf of `nodes` nodes labelled from `epoch`'s snapshot frame
/// would end within half the renewal's grace by its estimate
/// ([`GRACE_SHARE_LEFT_TO_SNAPSHOT`]): one that would not is labelled ahead
/// with the leaves that register only from labels computed ahead
/// (`crate::storage_labels::ahead_orders`), as its snapshot may not end it
/// by the grace frame ([`misses_grace`]).
pub(crate) fn labels_within_grace(epoch: u64, nodes: u64) -> bool {
    let snapshot = quil_types::consensus::storage_snapshot_frame(epoch);
    let grace = u128::from(crate::app_shard_metadata::storage_snapshot_grace());
    let frame_millis = u128::from(quil_types::consensus::ideal_frame_time_ms_at(snapshot));
    label_estimate(nodes).as_millis() * GRACE_SHARE_LEFT_TO_SNAPSHOT <= grace * frame_millis
}

/// A leaf being labelled or encoded.
struct RunningLeaf {
    epoch: u64,
    filter: Vec<u8>,
    nodes: u64,
    work: LeafWork,
    started: std::time::Instant,
    /// Its labelling's estimate; none when its labels were kept ahead.
    estimate: Option<std::time::Duration>,
    /// Its layers labelled when it started, now, and of how many
    /// ([`LeafProgress::layers`]); none when not reported.
    layers: Option<(usize, usize, usize)>,
    /// Whether its labelled layers are kept on disk, so a restart goes on
    /// from them ([`LeafProgress::labels_kept`]); none until known.
    kept: Option<bool>,
    /// How long it paused ([`LeafProgress::paused`]).
    paused: std::time::Duration,
    /// Whether its start was logged, or it was reported running long: its
    /// end is logged then.
    logged: bool,
}

#[derive(Default)]
struct RunningLeaves {
    next: u64,
    leaves: std::collections::HashMap<u64, RunningLeaf>,
    /// When each seat's (epoch, shard, work) long leaves were last reported.
    reported: std::collections::HashMap<(u64, Vec<u8>, LeafWork), std::time::Instant>,
    /// Each leaf's epoch, shard, work and outcome as it ended, for tests.
    #[cfg(test)]
    ended: Vec<(u64, Vec<u8>, LeafWork, LeafOutcome)>,
    /// Each ended leaf's shard and whether it had noted its labels kept.
    #[cfg(test)]
    ended_kept: Vec<(Vec<u8>, Option<bool>)>,
}

fn running_leaves() -> std::sync::MutexGuard<'static, RunningLeaves> {
    static RUNNING: std::sync::OnceLock<std::sync::Mutex<RunningLeaves>> =
        std::sync::OnceLock::new();
    RUNNING
        .get_or_init(|| {
            if let Err(error) = std::thread::Builder::new()
                .name("storage-progress".into())
                .spawn(report_long_leaves)
            {
                warn!(%error, "storage leaf progress thread not started; long leaves are not reported while they run");
            }
            Default::default()
        })
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A leaf's work in progress ([`leaf_started`]); its end is logged when it
/// drops, if its start was or it ran long, with its outcome ([`Self::end`]).
#[must_use = "the leaf's work ends when this drops"]
pub struct LeafProgress {
    id: u64,
    outcome: Option<LeafOutcome>,
}

impl LeafProgress {
    /// End the leaf's work with `outcome`. Dropped without, it ended as the
    /// node stopped or at an error.
    pub fn end(mut self, outcome: LeafOutcome) {
        self.outcome = Some(outcome);
    }

    /// Note that `done` of the leaf's `of` layers are labelled. The first
    /// note says where its work starts (an attempt that gave up kept the
    /// layers before), and its estimate counts only the layers left, whatever
    /// its start counted ([`leaf_started_from`]).
    pub fn layers(&self, done: usize, of: usize) {
        if let Some(leaf) = running_leaves().leaves.get_mut(&self.id) {
            let from = match leaf.layers {
                Some((from, _, _)) => from,
                None => {
                    let nodes = leaf.nodes;
                    leaf.estimate = leaf.estimate.map(|_| {
                        label_estimate(nodes)
                            .mul_f64((of.saturating_sub(done)) as f64 / of.max(1) as f64)
                    });
                    done
                }
            };
            leaf.layers = Some((from, done, of));
        }
    }

    /// Note whether the leaf's labelled layers are kept on disk (room was
    /// admitted for them): a restart goes on from them, else redoes the leaf.
    pub fn labels_kept(&self, kept: bool) {
        if let Some(leaf) = running_leaves().leaves.get_mut(&self.id) {
            leaf.kept = Some(kept);
        }
    }

    /// Note that the leaf's work paused for `paused` (labelling ahead beside
    /// a leaf labelled now,
    /// `crate::storage_jobs::Reservation::wait_while_paused`): its pace
    /// counts only the time it ran.
    pub fn paused(&self, paused: std::time::Duration) {
        if let Some(leaf) = running_leaves().leaves.get_mut(&self.id) {
            leaf.paused += paused;
        }
    }
}

/// How long a leaf labelled ahead has still to run: at the pace of its
/// layers labelled since it started, or by its estimate before its first,
/// not counting the time it paused.
fn remaining_ahead(leaf: &RunningLeaf) -> std::time::Duration {
    let elapsed = leaf.started.elapsed().saturating_sub(leaf.paused);
    match leaf.layers {
        Some((from, done, of)) if done > from => {
            elapsed.mul_f64(of.saturating_sub(done) as f64 / (done - from) as f64)
        }
        _ => leaf.estimate.unwrap_or_default().saturating_sub(elapsed),
    }
}

/// How long until GLOBAL reaches `epoch`'s snapshot frame, from which
/// labelling ahead for it is of no use (`crate::storage_labels`); `None`
/// while this process has seen no GLOBAL frame.
fn until_snapshot_frame(epoch: u64) -> Option<std::time::Duration> {
    let frame = global_frame()?;
    let frames = quil_types::consensus::storage_snapshot_frame(epoch).saturating_sub(frame);
    Some(std::time::Duration::from_millis(frames.saturating_mul(
        quil_types::consensus::ideal_frame_time_ms_at(frame),
    )))
}

/// Track `member`'s leaf `leaf_id` of shard `filter` for `epoch`, of `nodes`
/// nodes, while its `work` runs: its start and end are logged when its
/// labelling is estimated at [`LEAF_LOGGED_FROM`] or more, and every
/// [`LEAF_PROGRESS_INTERVAL`] it runs a line reports its seat's long leaves.
pub fn leaf_started(
    epoch: u64,
    filter: &[u8],
    leaf_id: &[u8],
    nodes: u64,
    work: LeafWork,
) -> LeafProgress {
    leaf_started_from(epoch, filter, leaf_id, nodes, 0, work)
}

/// [`leaf_started`] for a leaf whose `kept` whole layers are kept on disk
/// (`crate::storage_labels::LabelStore::resumable`): its estimate counts only
/// the layers left from its start, before its first note of its layers
/// ([`LeafProgress::layers`]), which waits until the kept layers are checked
/// against their digests (2026-11-05: a seat whose leaf had 8 of 11 layers
/// kept was warned projected 481 frames on, past its grace, in the 11 s its
/// layers were checked, and its leaf ended 25 minutes later).
pub fn leaf_started_from(
    epoch: u64,
    filter: &[u8],
    leaf_id: &[u8],
    nodes: u64,
    kept: usize,
    work: LeafWork,
) -> LeafProgress {
    let estimate = (work != LeafWork::FromLabelsAhead).then(|| label_estimate_from(nodes, kept));
    // Logged by the leaf's size, as without layers kept.
    let logged = work != LeafWork::FromLabelsAhead && label_estimate(nodes) >= LEAF_LOGGED_FROM;
    if logged {
        info!(epoch, filter = %hex::encode(filter), leaf = %hex::encode(leaf_id), nodes,
            work = work.name(), estimated_minutes = estimate.map_or(0, |e| e.as_secs() / 60),
            layers_kept = kept, scope = "local", "storage leaf work started");
    }
    let mut running = running_leaves();
    let id = running.next;
    running.next += 1;
    running.leaves.insert(
        id,
        RunningLeaf {
            epoch,
            filter: filter.to_vec(),
            nodes,
            work,
            started: std::time::Instant::now(),
            estimate,
            layers: None,
            // Encoded from layers kept ahead: nothing is lost to labelling.
            kept: (work == LeafWork::FromLabelsAhead).then_some(true),
            paused: std::time::Duration::ZERO,
            logged,
        },
    );
    LeafProgress { id, outcome: None }
}

impl Drop for LeafProgress {
    fn drop(&mut self) {
        let Some(leaf) = running_leaves().leaves.remove(&self.id) else {
            return;
        };
        let outcome = self.outcome.unwrap_or_else(|| {
            if crate::storage_jobs::stopping() {
                LeafOutcome::Stopping
            } else {
                LeafOutcome::Failed
            }
        });
        #[cfg(test)]
        {
            let mut running = running_leaves();
            running
                .ended
                .push((leaf.epoch, leaf.filter.clone(), leaf.work, outcome));
            running.ended_kept.push((leaf.filter.clone(), leaf.kept));
        }
        if leaf.logged {
            info!(epoch = leaf.epoch, filter = %hex::encode(&leaf.filter), nodes = leaf.nodes,
                work = leaf.work.name(), seconds = leaf.started.elapsed().as_secs(),
                outcome = outcome.name(), scope = "local", "storage leaf work ended");
        }
    }
}

/// The leaves of a seat's snapshot still running: how many, and at least how
/// long the longest has left by its estimate, and whether any labels now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SnapshotProgress {
    pub leaves: usize,
    pub remaining: std::time::Duration,
    pub labelling_now: bool,
}

/// [`SnapshotProgress`] of the snapshot leaves of `filters` for `epoch`
/// running now; `None` when none is (queued, waiting for memory, or done).
pub fn snapshot_progress(filters: &[Vec<u8>], epoch: u64) -> Option<SnapshotProgress> {
    let running = running_leaves();
    let mut progress = SnapshotProgress::default();
    for leaf in running.leaves.values().filter(|leaf| {
        leaf.epoch == epoch
            && leaf.work != LeafWork::LabellingAhead
            && filters.contains(&leaf.filter)
    }) {
        progress.leaves += 1;
        progress.labelling_now |= leaf.work == LeafWork::LabellingNow;
        if let Some(estimate) = leaf.estimate {
            progress.remaining = progress
                .remaining
                .max(estimate.saturating_sub(leaf.started.elapsed()));
        }
    }
    (progress.leaves > 0).then_some(progress)
}

/// The snapshot encode of the leaves of `filters` running now, for a restart
/// verdict (`crate::restart_readiness`); `None` when none is.
pub(crate) fn seat_encode(filters: &[Vec<u8>]) -> Option<crate::restart_readiness::EncodeState> {
    use crate::restart_readiness::EncodeState;
    let frame = global_frame();
    let default_layers = quil_crypto::sdr::SdrParams::default().layers;
    let running = running_leaves();
    let mut state: Option<EncodeState> = None;
    for leaf in running
        .leaves
        .values()
        .filter(|leaf| leaf.work != LeafWork::LabellingAhead && filters.contains(&leaf.filter))
    {
        let elapsed = leaf.started.elapsed();
        let worked = elapsed.saturating_sub(leaf.paused);
        let (done, of) = match (leaf.layers, leaf.work) {
            (Some((_, done, of)), _) => (done, of),
            (None, LeafWork::FromLabelsAhead) => (default_layers, default_layers),
            (None, _) => (0, default_layers),
        };
        let kept = leaf.kept == Some(true);
        let one_layer = label_estimate(leaf.nodes) / u32::try_from(of).unwrap_or(1).max(1);
        // Encoding from kept labels redoes its encode; labelling from kept
        // layers loses at most the layer in progress.
        let lost = if kept && leaf.work != LeafWork::FromLabelsAhead {
            worked.min(one_layer)
        } else {
            worked
        };
        let remaining = leaf
            .estimate
            .map_or(std::time::Duration::ZERO, |e| e.saturating_sub(elapsed));
        let to_grace = frame.map(|frame| {
            let grace = quil_types::consensus::storage_snapshot_frame(leaf.epoch)
                .saturating_add(crate::app_shard_metadata::storage_snapshot_grace());
            std::time::Duration::from_millis(
                grace
                    .saturating_sub(frame)
                    .saturating_mul(quil_types::consensus::ideal_frame_time_ms_at(frame)),
            )
        });
        state = Some(match state {
            None => EncodeState {
                labels_kept: kept,
                layers_done: done,
                layers: of,
                remaining,
                lost,
                to_grace,
            },
            Some(s) => EncodeState {
                labels_kept: s.labels_kept && kept,
                layers_done: s.layers_done.min(done),
                layers: s.layers.max(of),
                remaining: s.remaining.max(remaining),
                lost: s.lost.max(lost),
                to_grace: match (s.to_grace, to_grace) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                },
            },
        });
    }
    state
}

/// Report, every [`LEAF_PROGRESS_INTERVAL`] at most once a seat, the leaves
/// running longer than it: a renewal waits for a snapshot's.
fn report_long_leaves() {
    loop {
        std::thread::sleep(LEAF_PROGRESS_CHECK);
        #[derive(Default)]
        struct Seat {
            leaves: usize,
            nodes: u64,
            longest: std::time::Duration,
            estimate: Option<std::time::Duration>,
            /// Of leaves labelled ahead, the most any has still to run.
            remaining: std::time::Duration,
        }
        let mut seats: std::collections::BTreeMap<(u64, Vec<u8>, LeafWork), Seat> =
            Default::default();
        {
            let mut running = running_leaves();
            let RunningLeaves {
                leaves, reported, ..
            } = &mut *running;
            for leaf in leaves.values_mut() {
                let elapsed = leaf.started.elapsed();
                if elapsed < LEAF_PROGRESS_INTERVAL {
                    continue;
                }
                let key = (leaf.epoch, leaf.filter.clone(), leaf.work);
                if reported
                    .get(&key)
                    .is_some_and(|at| at.elapsed() < LEAF_PROGRESS_INTERVAL)
                {
                    continue;
                }
                leaf.logged = true;
                let seat = seats.entry(key).or_default();
                seat.leaves += 1;
                seat.nodes += leaf.nodes;
                if elapsed >= seat.longest {
                    seat.longest = elapsed;
                    seat.estimate = leaf.estimate;
                }
                if leaf.work == LeafWork::LabellingAhead {
                    seat.remaining = seat.remaining.max(remaining_ahead(leaf));
                }
            }
            let now = std::time::Instant::now();
            reported.retain(|_, at| at.elapsed() < LEAF_PROGRESS_INTERVAL * 2);
            for key in seats.keys() {
                reported.insert(key.clone(), now);
            }
        }
        for ((epoch, filter, work), seat) in seats {
            let (ready, verdict) = crate::restart_readiness::shards_readiness(
                std::slice::from_ref(&filter),
                crate::restart_readiness::noted_margin(&filter),
            );
            let estimated = seat
                .estimate
                .map_or_else(|| "unknown".to_string(), |e| (e.as_secs() / 60).to_string());
            let (longest, filter) = (seat.longest.as_secs() / 60, hex::encode(&filter));
            let overrun = seat.estimate.is_some_and(|e| seat.longest > e);
            let grace_frame = quil_types::consensus::storage_snapshot_frame(epoch)
                .saturating_add(crate::app_shard_metadata::storage_snapshot_grace());
            // Labelling ahead runs past its estimate on a busy node without
            // harm; it matters only once it would end past the snapshot
            // frame, where it is given up.
            let left = until_snapshot_frame(epoch);
            let late = left.is_some_and(|left| seat.remaining > left);
            let (remaining, left) = (
                seat.remaining.as_secs() / 60,
                left.map_or_else(
                    || "unknown".to_string(),
                    |left| (left.as_secs() / 60).to_string(),
                ),
            );
            match work {
                LeafWork::LabellingAhead if !late => info!(epoch, filter = %filter,
                    leaves = seat.leaves, nodes = seat.nodes, longest_minutes = longest,
                    estimated_minutes = %estimated, remaining_minutes = remaining,
                    minutes_to_snapshot_frame = %left, work = work.name(), scope = "local",
                    "storage labels for a later epoch's snapshot still being computed ahead; \
                     nothing waits for them yet"),
                LeafWork::LabellingAhead => warn!(epoch, filter = %filter,
                    leaves = seat.leaves, nodes = seat.nodes, longest_minutes = longest,
                    estimated_minutes = %estimated, remaining_minutes = remaining,
                    minutes_to_snapshot_frame = %left, work = work.name(), scope = "local",
                    action = "check this node's CPU load and how many large leaves it labels \
                              at once: at its pace the labelling ends after the epoch's snapshot \
                              frame, where it is given up, and a leaf its snapshot cannot label \
                              within the renewal's grace then renews without a registration",
                    "storage labels for a later epoch's snapshot would end past its snapshot frame"),
                // Within its estimate (or with none, from labels kept
                // ahead) this is the expected wait of a renewal.
                _ if !overrun => info!(epoch, filter = %filter, leaves = seat.leaves,
                    nodes = seat.nodes, longest_minutes = longest, estimated_minutes = %estimated,
                    grace_frame, work = work.name(), labels_kept = ready.labels_kept,
                    layers_done = ready.layers_done, layers = ready.layers,
                    restart_cost_minutes = ready.restart_cost_minutes,
                    minutes_to_grace = ready.minutes_to_grace, restart = verdict.text(),
                    scope = "local",
                    action = "no action needed: the seat's renewal registers its storage once \
                              they end; this warns if they pass their estimate",
                    "this node is still preparing a seat's storage proof data; its renewal waits for it"),
                _ => warn!(epoch, filter = %filter, leaves = seat.leaves, nodes = seat.nodes,
                    longest_minutes = longest, estimated_minutes = %estimated, grace_frame,
                    work = work.name(), labels_kept = ready.labels_kept,
                    layers_done = ready.layers_done, layers = ready.layers,
                    restart_cost_minutes = ready.restart_cost_minutes,
                    minutes_to_grace = ready.minutes_to_grace, restart = verdict.text(),
                    scope = "local",
                    action = "check this node's CPU and disk load: storage labelling is CPU-bound; \
                              if the leaves have not ended by the grace frame, the seat renews \
                              without a storage registration that epoch",
                    "this node's storage proof data for a seat runs past its estimate; its renewal waits for it"),
            }
        }
    }
}

/// A member's sink: encode each leaf into its replica for `member` and store it
/// with its cap and registration root, then the partition, which marks the
/// epoch's leaves ready for the renewal to register. The leaves encode side by
/// side, each once the memory it takes is free (`crate::storage_jobs`), from
/// the labels kept ahead for it when they fit its data (`crate::storage_labels`):
/// otherwise it is labelled now, going on from the whole layers kept on disk
/// at a count its data may register (labelled ahead, or by this snapshot
/// before a restart), its labels kept for its seal when their filesystem has
/// room for them. Labels kept that do not match their column commitment are
/// labelled again rather than encoded from
/// (`crate::storage_labels::Kept::verified_last_layer`), and a leaf whose
/// labels cannot be written is encoded as by a process that keeps none, its
/// seal labelling it again. A leaf this snapshot stored whole before a
/// restart is kept (`leaf_source`).
pub fn encode_member(captured: &Captured, member: &[u8], replicas: &ReplicaStore) -> Result<()> {
    encode_member_with(
        captured,
        member,
        replicas,
        crate::storage_labels::installed(),
    )
}

/// [`encode_member`] with the labels of `store`.
fn encode_member_with(
    captured: &Captured,
    member: &[u8],
    replicas: &ReplicaStore,
    store: Option<&crate::storage_labels::LabelStore>,
) -> Result<()> {
    encode_member_until(captured, member, replicas, store, &|| false)
}

/// [`encode_member_with`], given up once `stop` says so: looked at before
/// each leaf, while it waits for its memory and once it has it, and while it
/// is labelled. A leaf given up keeps the whole layers it labelled for the
/// next attempt, after a restart say, unless the renewal's grace passed or
/// the seat was given up. Removes the labels of earlier epochs first.
fn encode_member_until(
    captured: &Captured,
    member: &[u8],
    replicas: &ReplicaStore,
    store: Option<&crate::storage_labels::LabelStore>,
    stop: &(dyn Fn() -> bool + Sync),
) -> Result<()> {
    use crate::storage_labels::{Labelling, Stage};
    use quil_crypto::storage_proof::{data_node_count, padded_nodes_allowed};
    let params = quil_crypto::sdr::SdrParams::default();
    let started = std::time::Instant::now();
    let stopped = || unavailable("the storage snapshot's encode was stopped".into());
    if let Some(store) =
        store.filter(|_| !quil_types::consensus::persistent_storage_at(captured.epoch))
    {
        store.sweep(captured.epoch);
    }
    // No leaf asks for memory while another has no certified sector.
    if quil_types::consensus::persistent_storage_at(captured.epoch) {
        let leaves = seat_leaves::SeatLeaves::of(captured)?;
        persistent::sectors_certified(&leaves, member, store)?;
    }
    let plan = quil_execution::global_intrinsic::storage_snapshot::encode_plan(&[(
        captured.filter.clone(),
        captured.plan.clone(),
    )]);
    let tally = persistent::Tally::default();
    let encoded = crate::storage_jobs::for_each_parallel(&captured.prefixes, |prefix| {
        if quil_types::consensus::persistent_storage_at(captured.epoch) {
            // A persistent sector fails rather than goes on unkept.
            return persistent::encode_leaf(captured, member, prefix, replicas, store, stop).map(
                |(n, stored)| {
                    tally.count(n, stored);
                    (n, true, 0, None, stored == persistent::LeafStored::Kept)
                },
            );
        }
        let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&captured.filter, prefix);
        if stop() {
            return Err(stopped());
        }
        let fingerprint = captured.fingerprint(member, prefix);
        // Labelling a leaf this snapshot stored whole before a restart again
        // would give the same replica: it is kept, unless a node of it no
        // longer hashes up to its registration. Aliased or encoded, its
        // source is recorded last, once all stored beside it is whole.
        let source = leaf_source(member, &leaf_id, captured.epoch, &plan, &params);
        // What is left to label of the leaf, at the fewest nodes its values
        // allow.
        let least_work = || -> Result<LeastWork> {
            let size = captured.leaf_size(prefix)?;
            let nodes = data_node_count(u64::try_from(size).unwrap_or(u64::MAX));
            let may_be_kept = store.is_some_and(|store| {
                store
                    .find(captured.epoch, member, &leaf_id, |n| n >= nodes)
                    .is_some()
            });
            // Whole layers kept on disk shorten what is left to label.
            let layers_kept = store
                .and_then(|store| store.resumable(captured.epoch, member, &leaf_id, |n| n >= nodes))
                .map_or(0, |(_, layers)| layers);
            Ok(LeastWork {
                nodes,
                may_be_kept,
                layers_kept,
            })
        };
        let gives_up = |least: &LeastWork, counted: LeafCount| {
            !least.may_be_kept
                && gives_up_late_leaf(
                    captured,
                    member,
                    &leaf_id,
                    least.nodes,
                    least.layers_kept,
                    counted,
                )
        };
        // Whether what was `left` to label misses the grace frame, and what
        // is left now does too: while the leaf waits for memory, labelling
        // ahead for a later epoch may finish it or keep more of its layers,
        // where the epochs share its labels.
        let misses = |left: &std::cell::Cell<LeastWork>| {
            left.get().misses_grace(captured.epoch) && {
                if let Ok(now) = least_work() {
                    left.set(now);
                }
                left.get().misses_grace(captured.epoch)
            }
        };
        // Beside a replica stored whole, looking the leaf up waits for memory
        // first. Too late to label, the leaf waits on, for it may be stored
        // already, but no longer before other seats' leaves.
        let least_beside_whole = replicas
            .records_beside_whole()?
            .then(least_work)
            .transpose()?
            .map(std::cell::Cell::new);
        let lookups = encode_lookup_memory(replicas, captured.epoch, stop, &|| {
            least_beside_whole.as_ref().is_some_and(misses)
        })?;
        let damaged = match replicas.stored_from(captured.epoch, &leaf_id, &source, stop) {
            Ok(StoredFrom::Whole(n)) => {
                replicas.note_snapshot(captured.epoch, &leaf_id, &fingerprint)?;
                return Ok((n, false, 0, None, true));
            }
            Ok(StoredFrom::Stopped) => return Err(stopped()),
            Ok(StoredFrom::Damaged(why)) => Some(why),
            Err(error) => Some(error.to_string()),
            Ok(StoredFrom::Unrecorded | StoredFrom::Other) => None,
        };
        if let Some(why) = damaged {
            warn!(epoch = captured.epoch, filter = %hex::encode(&captured.filter),
                leaf = %hex::encode(&leaf_id), reason = %why, scope = "local",
                action = "check this node's disk and store for errors; the leaf is labelled again",
                "storage snapshot found a leaf it stored before a restart damaged");
        }
        if let Some(from) = replicas.snapshot_match(&leaf_id, &fingerprint)? {
            let same_key = quil_crypto::sdr::replica_key(member, &leaf_id, from)
                == quil_crypto::sdr::replica_key(member, &leaf_id, captured.epoch);
            if same_key && replicas.alias_hash(captured.epoch, &leaf_id, from)? {
                let leaf = replicas
                    .get_hash_leaf(captured.epoch, &leaf_id)?
                    .ok_or_else(|| unavailable("snapshot alias disappeared".into()))?;
                replicas.put_hash_source(captured.epoch, &leaf_id, &source)?;
                replicas.note_snapshot(captured.epoch, &leaf_id, &fingerprint)?;
                return Ok((leaf.n, true, 0, None, false));
            }
        }
        // Not held while the encode waits for its own.
        drop(lookups);
        // A leaf's data is at least its values (`Captured::leaf_size`), so a
        // leaf with no labels kept at that many nodes or more is labelled now
        // at no fewer. When even that many cannot be labelled by the
        // renewal's grace frame, its seat is given up before the leaf asks
        // for memory: waiting for it, the leaf would hold its place before
        // other seats' leaves and make labelling ahead give its memory back,
        // for nothing (2026-11-01: ten seats' large leaves waited for memory
        // through the grace each epoch, and none was labelled ahead).
        let least = std::cell::Cell::new(least_work()?);
        if gives_up(&least.get(), LeafCount::Least) {
            return Err(stopped());
        }
        // A leaf whose seat's renewal is past its grace leaves the queue for
        // memory, where it would hold its place before other seats' leaves;
        // so does one that, waiting while other work holds the memory, can no
        // longer be labelled by that frame even at its fewest nodes. Its seat
        // is given up then, warned with its estimate and the frames left,
        // and renews without it at once, rather than wait for memory until
        // the grace frame (2026-11-03: each shard a split creates encodes in
        // a lane of its own, beside its siblings, and waits for memory there).
        let late = || misses(&least) && gives_up(&least.get(), LeafCount::Waiting);
        // Count canonical records and index bytes before allocating them.
        // Values alone can underestimate an index-heavy snapshot, and growing
        // a reservation after reading it cannot undo the memory peak.
        let layout_nodes = captured.node_count(prefix)?;
        // Labels can finish at a padded count while this job waits. Reserve
        // the largest allowed count, so finding them never enlarges a held
        // reservation after the payload has already been allocated.
        let planned_nodes = quil_crypto::storage_proof::max_padded_nodes(layout_nodes);
        // Storing the replica looks up the records beside it.
        let beside = replicas.records_beside_whole()?;
        let memory = crate::storage_jobs::reserve_until_near(
            encoding_bytes(planned_nodes).max(storing_bytes(planned_nodes, beside)),
            &|| stop() || late(),
            &|| near_grace(captured.epoch),
            near_grace_from(captured.epoch),
        );
        let Some(mut memory) = memory.filter(|_| !stop()) else {
            return Err(stopped());
        };
        let data = captured.leaf_data(prefix)?;
        let exact = data_node_count(data.len() as u64);
        if exact != layout_nodes {
            return Err(unavailable(
                "snapshot layout changed before encoding".into(),
            ));
        }
        // Labels kept that are not whole are labelled again rather than
        // encoded from: a registration from them could never be sealed.
        let ahead = store.and_then(|store| {
            let kept = store.find(captured.epoch, member, &leaf_id, |n| {
                padded_nodes_allowed(exact, n)
            })?;
            let checking = std::time::Instant::now();
            let last = kept.verified_last_layer();
            let took = checking.elapsed();
            match last {
                Some(last) => {
                    if took >= LEAF_LOGGED_FROM {
                        info!(epoch = captured.epoch, filter = %hex::encode(&captured.filter),
                            leaf = %hex::encode(&leaf_id), nodes = kept.n,
                            verify_seconds = took.as_secs_f64(), scope = "local",
                            "storage labels kept for a leaf took long to check against their \
                             column commitment before its snapshot encodes from them: check this \
                             node's disk and CPU load if this recurs");
                    }
                    Some((kept, last))
                }
                None => {
                    warn!(epoch = captured.epoch, filter = %hex::encode(&captured.filter),
                        leaf = %hex::encode(&leaf_id), nodes = kept.n,
                        verify_seconds = took.as_secs_f64(), scope = "local",
                        action = "check this node's disk and its kernel log for I/O errors if \
                                  this recurs",
                        "storage labels kept for a leaf do not match their column commitment, as \
                         a torn or damaged file on this node's disk leaves them; they are removed \
                         and the leaf is labelled again for its snapshot (about an hour per GiB \
                         on a core)");
                    let n = kept.n;
                    drop(kept);
                    store.discard_damaged(captured.epoch, member, &leaf_id, n);
                    None
                }
            }
        });
        // Else the leaf is labelled at the count its data may register
        // with the most whole layers kept on disk, or at its own.
        let (count, kept) = match (&ahead, store) {
            (None, Some(store)) => store
                .resumable(captured.epoch, member, &leaf_id, |n| {
                    padded_nodes_allowed(exact, n)
                })
                .unwrap_or((exact, 0)),
            _ => (exact, 0),
        };
        let nodes = ahead.as_ref().map_or(count, |(labels, _)| labels.n);
        let encoding = ahead.as_ref().map_or_else(
            || encoding_bytes(nodes),
            |(labels, _)| quil_crypto::storage_proof::encoding_owned_with_labels_bytes(labels.n),
        );
        memory.resize(encoding.max(storing_bytes(nodes, beside)));
        // A leaf to label now that cannot end by the renewal's grace frame
        // would hold its memory for nothing: its seat renews without it.
        if ahead.is_none()
            && gives_up_late_leaf(captured, member, &leaf_id, count, kept, LeafCount::Exact)
        {
            return Err(stopped());
        }
        let progress = leaf_started_from(
            captured.epoch,
            &captured.filter,
            &leaf_id,
            nodes,
            kept,
            if ahead.is_some() {
                LeafWork::FromLabelsAhead
            } else {
                LeafWork::LabellingNow
            },
        );
        let mut data = Some(data);
        let from_kept = ahead.and_then(|(kept, last)| {
            quil_crypto::storage_proof::encode_owned_with_labels_with(
                Kernel::detect(),
                data.take().expect("snapshot payload"),
                kept.n,
                &last,
                kept.comm_c,
            )
            .ok()
        });
        let ahead = from_kept.is_some();
        if !ahead {
            // Labelled now: labelling ahead beside it pauses but for
            // `crate::storage_jobs::ahead_beside_due` of it.
            memory.labelling_now();
        }
        // Labelled now and kept when there is room; otherwise, or when its
        // labels cannot be written, encoded as by a process that keeps no
        // labels, and its seal labels it again: a failed write does not fail
        // the snapshot, whose retry would label every leaf again.
        if from_kept.is_none() {
            data.take();
        }
        let (mut resumed, mut unkept) = (0, None);
        let labelled = match (&from_kept, store) {
            (None, Some(store)) => {
                match store.admit(captured.epoch, member, &leaf_id, count, Stage::Snapshot) {
                    Some(admitted) => {
                        progress.labels_kept(true);
                        let layers = params.layers;
                        if let Some(kept) = admitted.resumed() {
                            resumed = kept.layers;
                            info!(epoch = captured.epoch,
                                filter = %hex::encode(&captured.filter),
                                leaf = %hex::encode(&leaf_id), nodes = count,
                                layers_reused = kept.layers, layers,
                                verified_bytes = kept.bytes,
                                verify_seconds = kept.took.as_secs_f64(),
                                kept_by = kept.kept_by.name(), scope = "local",
                                "storage snapshot goes on labelling a leaf from the whole layers \
                                 kept on disk, each checked against its digest: labelled ahead, \
                                 or by this snapshot before a restart");
                        }
                        progress.layers(admitted.resumes_from(), layers);
                        let labelling = admitted
                            .label_kept(&params, stop, &|done| progress.layers(done, layers));
                        match labelling {
                            Ok(Labelling::Labelled(labelled)) => Some((count, labelled)),
                            Ok(Labelling::Refused) => {
                                return Err(QuilError::Internal(
                                    "storage labels: a snapshot's labelling refused room".into(),
                                ))
                            }
                            Ok(Labelling::Stopped { .. }) => {
                                // Kept for the next attempt unless the seat
                                // renews without them.
                                if grace_passed(member, captured.epoch)
                                    || snapshot_given_up(member, &captured.filter, captured.epoch)
                                {
                                    store.discard(captured.epoch, member, &leaf_id, count);
                                }
                                progress.end(stop_outcome());
                                return Err(stopped());
                            }
                            Err(error) => {
                                unkept = Some(error);
                                None
                            }
                        }
                    }
                    None => {
                        progress.labels_kept(false);
                        None
                    }
                }
            }
            (None, None) => {
                progress.labels_kept(false);
                None
            }
            _ => None,
        };
        let encoded = match from_kept {
            Some(encoded) => encoded,
            None => {
                let (n, last, comm_c) = match labelled {
                    Some((n, labelled)) => (n, labelled.last, labelled.comm_c),
                    None => {
                        // As by a process that keeps no labels
                        // (`quil_crypto::storage_proof::encode_leaf`).
                        let Some((last, columns)) =
                            quil_crypto::storage_proof::label_leaf_until_with(
                                &Labeller::alone(Kernel::detect()),
                                exact,
                                &quil_crypto::sdr::replica_key(member, &leaf_id, captured.epoch),
                                &params,
                                &mut |_| {},
                                stop,
                            )
                        else {
                            progress.end(stop_outcome());
                            return Err(stopped());
                        };
                        let comm_c = quil_crypto::storage_proof::MerkleTree::from_digests_with(
                            Kernel::detect(),
                            columns,
                        )
                        .commitment(quil_crypto::storage_proof::Tree::Column);
                        (exact, last, comm_c)
                    }
                };
                let fresh = captured.leaf_data(prefix)?;
                quil_crypto::storage_proof::encode_owned_with_labels_with(
                    Kernel::detect(),
                    fresh,
                    n,
                    &last,
                    comm_c,
                )
                .map_err(QuilError::Internal)?
            }
        };
        drop(data);
        // Layers kept at other counts are of no use any more.
        if let Some(store) = store {
            store.discard_others(captured.epoch, member, &leaf_id, encoded.n);
        }
        replicas.put_hash(
            captured.epoch,
            &leaf_id,
            &encoded.replica,
            &encoded.replica_cap.to_bytes(),
            &encoded.registration_root(),
        )?;
        replicas.put_data_cap(captured.epoch, &leaf_id, &encoded.data_cap)?;
        replicas.put_hash_source(captured.epoch, &leaf_id, &source)?;
        replicas.note_snapshot(captured.epoch, &leaf_id, &fingerprint)?;
        progress.end(LeafOutcome::Completed);
        Ok((encoded.n, ahead, resumed, unkept, false))
    });
    if quil_types::consensus::persistent_storage_at(captured.epoch) {
        tally.log(captured, encoded.is_ok(), started.elapsed().as_secs());
    }
    let encoded = encoded?;
    info!(epoch = captured.epoch, filter = %hex::encode(&captured.filter), leaves = encoded.len(),
        labelled_ahead = encoded.iter().filter(|(_, ahead, ..)| *ahead).count(),
        layers_resumed = encoded.iter().map(|(_, _, resumed, ..)| resumed).sum::<usize>(),
        leaves_already_stored = encoded.iter().filter(|(.., kept)| *kept).count(),
        nodes = encoded.iter().map(|(n, ..)| n).sum::<u64>(), seconds = started.elapsed().as_secs(),
        "storage snapshot leaves encoded");
    let mut unkept = encoded
        .iter()
        .filter_map(|(_, _, _, unkept, _)| unkept.as_ref());
    if let Some(error) = unkept.next() {
        warn!(epoch = captured.epoch, filter = %hex::encode(&captured.filter),
            leaves = encoded.len(), unkept = 1 + unkept.count(), %error, scope = "local",
            "storage labels not kept at the snapshot: writing them failed on this node's \
             disk; the leaves are registered without them, and their seal labels them again \
             (about an hour per GiB on a core): check free space and health of the \
             storage-labels disk");
    }
    let nodes: Vec<u64> = encoded.iter().map(|(n, ..)| *n).collect();
    replicas.put_snapshot_sources(captured.epoch, &captured.filter, &plan)?;
    replicas.put_leaf_nodes(captured.epoch, &captured.filter, &nodes)?;
    replicas.put_partition(captured.epoch, &captured.filter, &captured.prefixes)
}

/// What `member`'s replica of leaf `leaf_id` for `epoch` is encoded from,
/// as its snapshot records it beside the leaf
/// ([`ReplicaStore::put_hash_source`]): the replica key, the labelling's
/// parameters and the snapshot's sources (`plan`), which fix the leaf's data.
fn leaf_source(
    member: &[u8],
    leaf_id: &[u8],
    epoch: u64,
    plan: &[u8],
    params: &quil_crypto::sdr::SdrParams,
) -> [u8; 32] {
    use sha2::Digest as _;
    let mut hash = sha2::Sha256::new();
    hash.update(b"quil/storage-snapshot/leaf-source/v1");
    hash.update(quil_crypto::sdr::replica_key(member, leaf_id, epoch));
    for value in [
        params.layers,
        params.drg_degree,
        params.expander_degree,
        params.node_bytes,
    ] {
        hash.update((value as u64).to_be_bytes());
    }
    hash.update(plan);
    hash.finalize().into()
}

/// How a leaf's nodes were counted for [`gives_up_late_leaf`].
#[derive(Debug, Clone, Copy)]
enum LeafCount {
    /// From its values, before its data is read: the fewest it can take.
    Least,
    /// As [`Self::Least`], while it waits for memory other work holds.
    Waiting,
    /// From its data.
    Exact,
}

/// Give up `member`'s snapshot of `captured` when labelling its leaf
/// `leaf_id` of `nodes` nodes now would end past the renewal's grace frame by
/// its estimate ([`misses_grace`]): true when it is given up, warned once a
/// seat ([`give_up_snapshot`]). False while this process has seen no GLOBAL
/// frame.
fn gives_up_late_leaf(
    captured: &Captured,
    member: &[u8],
    leaf_id: &[u8],
    nodes: u64,
    kept: usize,
    counted: LeafCount,
) -> bool {
    let Some(frame) = global_frame() else {
        return false;
    };
    let Some(frames_left) = misses_grace(captured.epoch, nodes, kept, frame) else {
        return false;
    };
    if give_up_snapshot(member, &captured.filter, captured.epoch) {
        let counted = match counted {
            LeafCount::Least => "at least, from its values before its data is read",
            LeafCount::Waiting => {
                "at least, from its values, while it waited for memory other storage work holds"
            }
            LeafCount::Exact => "from its data",
        };
        warn!(epoch = captured.epoch, filter = %hex::encode(&captured.filter),
            leaf = %hex::encode(leaf_id), nodes, counted, layers_kept = kept,
            estimated_minutes = label_estimate_from(nodes, kept).as_secs() / 60, frames_left,
            global_frame = frame, scope = "local",
            action = "check this node's CPU headroom and how many seats it labels at \
                      once; the next epoch's snapshot starts again",
            "storage snapshot given up: this node would finish a seat's storage proof data \
             after the renewal's grace frame, so the seat renews without a storage \
             registration this epoch");
    }
    true
}

/// What labelling a leaf takes at least, told before its data is read.
#[derive(Clone, Copy)]
struct LeastWork {
    /// The fewest nodes its values ([`Captured::leaf_size`]) allow.
    nodes: u64,
    /// Whether labels kept for it may fit its data: nothing is labelled then.
    may_be_kept: bool,
    /// Whole layers kept on disk, to go on from.
    layers_kept: usize,
}

impl LeastWork {
    /// Whether labelling it now would end past `epoch`'s renewal's grace
    /// frame ([`misses_grace`]). False while this process has seen no GLOBAL
    /// frame.
    fn misses_grace(&self, epoch: u64) -> bool {
        !self.may_be_kept
            && global_frame().is_some_and(|frame| {
                misses_grace(epoch, self.nodes, self.layers_kept, frame).is_some()
            })
    }
}

/// Snapshots this process's members encoded, kept for their seals' bindings
/// (a synced source's scratch store with them).
fn kept() -> &'static std::sync::Mutex<std::collections::HashMap<(Vec<u8>, u64), Arc<Captured>>> {
    static KEPT: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<(Vec<u8>, u64), Arc<Captured>>>,
    > = std::sync::OnceLock::new();
    KEPT.get_or_init(Default::default)
}

/// Whether this process encoded `filter`'s snapshot for `epoch` (kept for
/// its seal): labels computed ahead for that epoch would come too late.
pub(crate) fn snapshot_encoded(filter: &[u8], epoch: u64) -> bool {
    kept()
        .lock()
        .is_ok_and(|kept| kept.contains_key(&(filter.to_vec(), epoch)))
}

/// Members and epochs whose renewal's grace frame passed
/// ([`note_grace_passed`]).
fn graces_passed() -> std::sync::MutexGuard<'static, std::collections::HashSet<(Vec<u8>, u64)>> {
    static PASSED: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<(Vec<u8>, u64)>>,
    > = std::sync::OnceLock::new();
    PASSED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Record that `member`'s confirm for `epoch` reached its renewal's grace
/// frame (`crate::app_shard_metadata::storage_snapshot_grace`): a seat whose
/// snapshot is not encoded by then renews without a storage registration,
/// so its encode is not started, and one running stops ([`request_member`]).
pub fn note_grace_passed(member: &[u8], epoch: u64) {
    let mut passed = graces_passed();
    if passed.contains(&(member.to_vec(), epoch)) {
        return;
    }
    passed.retain(|(_, e)| e.saturating_add(2) >= epoch);
    passed.insert((member.to_vec(), epoch));
    drop(passed);
    seat_leaves::forget_member(member, epoch);
}

/// Whether `member`'s renewal's grace frame for `epoch` passed
/// ([`note_grace_passed`]).
pub fn grace_passed(member: &[u8], epoch: u64) -> bool {
    graces_passed().contains(&(member.to_vec(), epoch))
}

/// Seats whose snapshot was not encoded as GLOBAL reached its renewal's grace
/// frame, which their member has not noted ([`note_grace_passed`]): one no
/// longer bound renews no more, so its member may never note it.
fn seats_past_grace() -> std::sync::MutexGuard<'static, GivenUp> {
    static PASSED: std::sync::OnceLock<std::sync::Mutex<GivenUp>> = std::sync::OnceLock::new();
    PASSED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Record that GLOBAL reached the grace frame of `member`'s renewal on
/// `filter` for `epoch` before its snapshot was encoded: it is asked for no
/// more.
fn note_seat_past_grace(member: &[u8], filter: &[u8], epoch: u64) {
    let mut passed = seats_past_grace();
    passed.retain(|(_, _, e)| e.saturating_add(2) >= epoch);
    passed.insert((member.to_vec(), filter.to_vec(), epoch));
    drop(passed);
    seat_leaves::forget(member, filter, epoch);
}

/// Whether the snapshot of `member`'s seat on `filter` for `epoch` is past
/// its renewal's grace frame, as its member noted ([`grace_passed`]) or as
/// its own last try found.
pub fn seat_past_grace(member: &[u8], filter: &[u8], epoch: u64) -> bool {
    grace_passed(member, epoch)
        || seats_past_grace().contains(&(member.to_vec(), filter.to_vec(), epoch))
}

/// Seats' snapshots given up before their renewal's grace frame
/// ([`give_up_snapshot`]): member, shard and epoch.
type GivenUp = std::collections::HashSet<(Vec<u8>, Vec<u8>, u64)>;

fn snapshots_given_up() -> std::sync::MutexGuard<'static, GivenUp> {
    static GIVEN_UP: std::sync::OnceLock<std::sync::Mutex<GivenUp>> = std::sync::OnceLock::new();
    GIVEN_UP
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Give up `member`'s snapshot of `filter` for `epoch`: a leaf of it could
/// not be labelled by the renewal's grace frame ([`misses_grace`]). Its
/// encode stops ([`request_member`]) and its seat renews without a storage
/// registration at once (`crate::app_shard_metadata`), its memory going to
/// other seats. False when it already was given up.
fn give_up_snapshot(member: &[u8], filter: &[u8], epoch: u64) -> bool {
    let mut given_up = snapshots_given_up();
    given_up.retain(|(_, _, e)| e.saturating_add(2) >= epoch);
    let first = given_up.insert((member.to_vec(), filter.to_vec(), epoch));
    drop(given_up);
    seat_leaves::forget(member, filter, epoch);
    first
}

/// Whether `member`'s snapshot of `filter` for `epoch` was given up
/// ([`give_up_snapshot`]).
pub fn snapshot_given_up(member: &[u8], filter: &[u8], epoch: u64) -> bool {
    snapshots_given_up().contains(&(member.to_vec(), filter.to_vec(), epoch))
}

/// The latest GLOBAL frame this process saw ([`note_global_frame`]); 0 until
/// it saw one.
static GLOBAL_FRAME: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Note that GLOBAL reached `frame` (an app shard's engine notes each GLOBAL
/// frame, as does a process whose workers run none, and a renewal its own):
/// labelling ahead for an epoch whose snapshot
/// frame it reached gives up (`crate::storage_labels::precompute`), and a
/// snapshot's leaf that cannot be labelled by the renewal's grace frame is
/// not started ([`misses_grace`]).
pub fn note_global_frame(frame: u64) {
    let before = GLOBAL_FRAME.fetch_max(frame, std::sync::atomic::Ordering::Relaxed);
    let epoch = quil_types::consensus::epoch_for_frame(frame);
    let ended = quil_types::consensus::epoch_for_frame(before);
    if epoch > ended {
        seat_leaves::epoch_began(epoch);
        downloads::end_over();
        drop_kept_before(epoch);
        // The first frame this process sees ends no epoch it saw.
        if before > 0 {
            crate::storage_jobs::epoch_ended(ended);
        }
    }
    quil_types::consensus::note_frame_time_head(frame);
}

/// The latest GLOBAL frame this process saw ([`note_global_frame`]), if any.
pub fn global_frame() -> Option<u64> {
    let frame = GLOBAL_FRAME.load(std::sync::atomic::Ordering::Relaxed);
    (frame > 0).then_some(frame)
}

/// Note, before evicting the replicas below
/// `replica_keep_from(current_epoch)`, that GLOBAL reached `current_epoch`:
/// an epoch's replicas go only once its settlement window has ended, and a
/// settlement that finds them gone must see that ([`settlement_closed`]).
pub fn note_replica_eviction(current_epoch: u64) {
    note_global_frame(quil_types::consensus::epoch_start_frame(current_epoch));
}

/// Whether GLOBAL can no longer record a settlement of `epoch`: `frame` or
/// the latest GLOBAL frame this process saw ([`global_frame`]) is past its
/// settlement window, which GLOBAL enforces. A seat's slot and the frame a
/// proof runs from may trail that frame (a GLOBAL stall, a registry view a
/// pull behind), while the replicas of `epoch` are already evicted
/// ([`note_replica_eviction`]): a settlement they still show owed can be
/// neither prepared nor recorded.
pub fn settlement_closed(epoch: u64, frame: u64) -> bool {
    let (_, until) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
    global_frame().unwrap_or(0).max(frame) >= until
}

/// Whether the settlement window of `epoch` ends within its last
/// [`NEAR_GRACE_SHARE`]th at the latest GLOBAL frame this process saw: a
/// settlement then may start alone on the host within its room
/// ([`settlement_memory`]).
fn settlement_near_end(epoch: u64) -> bool {
    global_frame().is_some_and(|frame| frame >= settlement_near_from(epoch))
}

/// The GLOBAL frame from which the settlement window of `epoch` is near its
/// end ([`settlement_near_end`]).
pub(crate) fn settlement_near_from(epoch: u64) -> u64 {
    let (from, until) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
    near_end_from(from, until)
}

/// The GLOBAL frame from which a window of the frames `from` until `until`
/// is near its end: its last [`NEAR_GRACE_SHARE`]th begins.
pub(crate) fn near_end_from(from: u64, until: u64) -> u64 {
    until.saturating_sub((until.saturating_sub(from) / NEAR_GRACE_SHARE).max(1))
}

/// Reserve `bytes` for a seal, or a proof with one, of the part of `epoch`
/// under `admission`; `None` once the part's window, which the seal shares
/// with its settlement, closed first (`epoch_window_closed`), or the node is
/// stopping (`crate::storage_jobs::Admission::reserve_in_window`).
pub(crate) fn seal_memory_in(
    admission: &'static crate::storage_jobs::Admission,
    bytes: u64,
    epoch: u64,
) -> Option<crate::storage_jobs::Reservation> {
    let (from, until) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
    admission.reserve_in_window(bytes, epoch, from..until)
}

/// [`seal_memory_in`] the node's admission, or why there is none.
fn seal_memory(bytes: u64, epoch: u64) -> Result<crate::storage_jobs::Reservation> {
    seal_memory_in(crate::storage_jobs::admission(), bytes, epoch).ok_or_else(|| {
        if crate::storage_jobs::stopping() {
            unavailable("the node is stopping".into())
        } else {
            unavailable(crate::storage_epoch_batch::memory_gave_up_error(epoch))
        }
    })
}

/// Reserve `bytes` for the settlement of `epoch`
/// (`crate::storage_jobs::Admission::reserve_settlement_until`) until its
/// window closes ([`settlement_closed`]); an error, warned, once it closed
/// first.
fn settlement_memory(bytes: u64, epoch: u64) -> Result<crate::storage_jobs::Reservation> {
    settlement_memory_in(crate::storage_jobs::admission(), bytes, epoch)
        .ok_or_else(|| unavailable(crate::storage_epoch_batch::memory_gave_up_error(epoch)))
}

/// [`settlement_memory`] under `admission`, `None` once the window closed.
pub(crate) fn settlement_memory_in(
    admission: &'static crate::storage_jobs::Admission,
    bytes: u64,
    epoch: u64,
) -> Option<crate::storage_jobs::Reservation> {
    let (_, until) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
    admission.reserve_settlement_until(
        bytes,
        epoch,
        until,
        &|| settlement_closed(epoch, 0),
        &|| settlement_near_end(epoch),
    )
}

/// Keep `captured` for its seal. The snapshots it replaces are dropped once the
/// lock is released: an epoch's turn waits for it ([`drop_kept_before`]), and
/// must not wait for the files of their scratch stores.
fn keep(captured: Arc<Captured>) {
    let Ok(mut kept) = kept().lock() else { return };
    let newest = kept
        .keys()
        .map(|(_, epoch)| *epoch)
        .max()
        .unwrap_or(0)
        .max(captured.epoch);
    let mut past = take_kept_before(&mut kept, newest);
    past.extend(kept.insert((captured.filter.clone(), captured.epoch), captured));
    drop(kept);
    downloads::drop_apart(past);
}

/// Drop the snapshots kept of epochs [`keep`] would drop beside one of
/// `epoch`, which has begun: without a new one they kept their scratch stores.
fn drop_kept_before(epoch: u64) {
    let Ok(mut kept) = kept().lock() else { return };
    let past = take_kept_before(&mut kept, epoch);
    drop(kept);
    downloads::drop_apart(past);
}

/// Take out of `kept` the snapshots no seal reads once one of `epoch` is kept:
/// a registration is sealed before its epoch begins.
fn take_kept_before(
    kept: &mut std::collections::HashMap<(Vec<u8>, u64), Arc<Captured>>,
    epoch: u64,
) -> Vec<Arc<Captured>> {
    let past: Vec<_> = kept
        .keys()
        .filter(|(_, of)| of + 2 < epoch)
        .cloned()
        .collect();
    past.iter().filter_map(|key| kept.remove(key)).collect()
}

/// The snapshot `filter`'s registration for `epoch` was encoded from: kept
/// since, or taken again from the sources recorded with it
/// (`ReplicaStore::put_snapshot_sources`), as after a restart or once
/// retention removed a part of the kept one. That one is returned where it
/// cannot be taken again before the seal's window is near its end
/// ([`settlement_near_from`]), as most of it can still be read and the seal
/// then still has the time to be proved. Without one, or where this store has
/// another state at its versions by now, a download is waited for until that
/// window closes; where that state came during the wait, the wait's error is
/// returned.
pub fn captured_for(
    crdt: &Arc<HypergraphCrdt>,
    replicas: &ReplicaStore,
    filter: &[u8],
    epoch: u64,
) -> Result<Arc<Captured>> {
    let kept = kept()
        .lock()
        .ok()
        .and_then(|kept| kept.get(&(filter.to_vec(), epoch)).cloned())
        .filter(|kept| !kept.replaced());
    match kept {
        None => capture_recorded(crdt, replicas, filter, epoch, false),
        Some(kept) if !kept.pruned() => Ok(kept),
        Some(kept) => capture_recorded(crdt, replicas, filter, epoch, true).or_else(|error| {
            // Checked again: the download was waited for.
            if kept.replaced() {
                return Err(error);
            }
            warn!(filter = %hex::encode(filter), epoch, %error,
                "a storage snapshot was pruned in part here and is not taken from another node: \
                 a seal that reads the missing part fails; the next one asks again, or takes up \
                 a download still under way");
            Ok(kept)
        }),
    }
}

/// `filter`'s snapshot for `epoch`, taken from the sources recorded with its
/// registration, and kept. Looking those up beside a replica stored whole
/// waits for memory until the seal's window closes at most (`seal_memory`). So
/// does a download of one, or until that window is near its end where the seal
/// has a snapshot to `fall_back` on.
fn capture_recorded(
    crdt: &Arc<HypergraphCrdt>,
    replicas: &ReplicaStore,
    filter: &[u8],
    epoch: u64,
    fall_back: bool,
) -> Result<Arc<Captured>> {
    // The seal of `epoch` is of the part two epochs before it.
    let seal_of = epoch.saturating_sub(2);
    let gave_up = || {
        if crate::storage_jobs::stopping() {
            Some(unavailable("the node is stopping".into()))
        } else if settlement_closed(seal_of, 0) {
            let closed = crate::storage_epoch_batch::window_closed_error(seal_of);
            Some(unavailable(format!(
                "gave up waiting for its download: {closed}"
            )))
        } else if fall_back && settlement_near_end(seal_of) {
            Some(unavailable(
                "its download has not ended and its seal's window is near its end".into(),
            ))
        } else {
            None
        }
    };
    let lookup = beside_whole_memory(replicas, &|bytes| seal_memory(bytes, seal_of))?;
    let plan = replicas.get_snapshot_sources(epoch, filter)?;
    drop(lookup);
    let plan = plan.ok_or_else(|| {
        unavailable(format!(
            "no recorded snapshot sources of {} for epoch {epoch}",
            hex::encode(filter)
        ))
    })?;
    let sources = quil_execution::global_intrinsic::storage_snapshot::decode_plan(&plan)
        .and_then(|plan| plan.into_iter().find(|(shard, _)| shard == filter))
        .map(|(_, sources)| sources)
        .ok_or_else(|| QuilError::InvalidArgument("undecodable snapshot sources".into()))?;
    let captured = Arc::new(capture_until(crdt, filter, epoch, &sources, &gave_up)?);
    keep(captured.clone());
    Ok(captured)
}

/// Capture `filter`'s snapshot for `epoch` from `sources` and encode
/// `member`'s replicas of it into `replicas`, in the background ([`request`]),
/// in `lane`: that of `member`'s seat on `filter`, a shard a change creates
/// included (`crate::app_shard_metadata::request_storage_snapshots`). A source
/// another node is asked for is waited for until the renewal's grace frame at
/// most.
pub fn request_member(
    crdt: Arc<HypergraphCrdt>,
    replicas: ReplicaStore,
    member: Vec<u8>,
    lane: &[u8],
    filter: Vec<u8>,
    epoch: u64,
    sources: Vec<Source>,
) {
    let key = [b"member".as_slice(), &member, &filter, &epoch.to_be_bytes()].concat();
    let shown_lane = hex::encode(lane);
    let lane_key = lane.to_vec();
    request(lane, key, "member", epoch, move || {
        use quil_crypto::storage_proof::data_node_count;
        let past_grace = || {
            info!(epoch, filter = %hex::encode(&filter), scope = "local",
                "storage snapshot not encoded: the renewal's grace frame passed, so this seat renews \
                 without a storage registration that epoch; \
                 its memory goes to other storage work");
            // A wait the seat still had is its renewal's reason to read.
            crate::storage_jobs::leave_wait(&lane_key, "member", epoch);
            note_seat_past_grace(&member, &filter, epoch);
            Ok(())
        };
        if seat_past_grace(&member, &filter, epoch) {
            return past_grace();
        }
        // A seat no longer bound notes no grace: GLOBAL's frame ends its
        // waits too.
        let at_grace = || {
            let grace_frame = crate::app_shard_metadata::renewal_grace_frame(epoch);
            grace_passed(&member, epoch) || global_frame().is_some_and(|frame| frame >= grace_frame)
        };
        if snapshot_given_up(&member, &filter, epoch) {
            return Ok(());
        }
        let gated = quil_types::consensus::persistent_storage_at(epoch);
        // A retry asks the gate from the leaves its first capture kept: that
        // capture may sync a source, which its waits would repeat.
        if gated {
            if let Some(leaves) = seat_leaves::kept(&crdt, &member, &filter, epoch, &sources) {
                match persistent::sectors_certified(
                    &leaves,
                    &member,
                    crate::storage_labels::installed(),
                ) {
                    Err(_) if at_grace() => return past_grace(),
                    certified => certified?,
                }
            }
            seat_leaves::forget(&member, &filter, epoch);
        }
        let gave_up = || {
            let why = if crate::storage_jobs::stopping() {
                "the node is stopping"
            } else if at_grace() {
                "its download has not ended and its renewal's grace frame passed"
            } else if snapshot_given_up(&member, &filter, epoch) {
                "its download has not ended and its snapshot was given up"
            } else {
                return None;
            };
            Some(unavailable(why.into()))
        };
        let captured = match capture_until(&crdt, &filter, epoch, &sources, &gave_up) {
            Err(_) if grace_passed(&member, epoch) => return past_grace(),
            Err(_) if snapshot_given_up(&member, &filter, epoch) => return Ok(()),
            Err(_) if at_grace() => return past_grace(),
            captured => captured?,
        };
        leaves::note_seal_size(&member, &captured);
        // A seat waiting on its sectors logs only its wait, through its
        // job: each retry, once a minute, logged an encode start and end
        // besides (2026-11-19: up to 1,080 lines an hour on 9 seats).
        if gated {
            let gate = seat_leaves::SeatLeaves::of(&captured).and_then(|leaves| {
                let certified = persistent::sectors_certified(
                    &leaves,
                    &member,
                    crate::storage_labels::installed(),
                );
                if certified.is_err() {
                    seat_leaves::keep(&crdt, &member, &sources, leaves);
                }
                certified
            });
            if let Err(wait @ QuilError::StorageWaiting(_)) = gate {
                if at_grace() {
                    return past_grace();
                }
                return Err(wait);
            }
        }
        // What a wait was for is there: it ends now, not with the encode.
        crate::storage_jobs::wait_over(&lane_key, "member", epoch);
        let started = std::time::Instant::now();
        // Its leaves' fewest nodes, from their values: labelled side by side,
        // the largest bounds the encode.
        let least: Vec<u64> = captured
            .prefixes
            .iter()
            .filter_map(|prefix| captured.leaf_size(prefix).ok())
            .map(|size| data_node_count(u64::try_from(size).unwrap_or(u64::MAX)))
            .collect();
        let largest = least.iter().copied().max().unwrap_or(0);
        let grace_frame = crate::app_shard_metadata::renewal_grace_frame(epoch);
        info!(epoch, leaves = captured.prefixes.len(), filter = %hex::encode(&filter),
            lane = %shown_lane, nodes_at_least = least.iter().sum::<u64>(),
            largest_leaf_nodes = largest,
            estimated_seconds = label_estimate(largest).as_secs(),
            frames_left = global_frame().map(|frame| grace_frame.saturating_sub(frame)),
            "storage snapshot taken for the epoch's registration; its encode starts (estimated \
             seconds: labelling its largest leaf on one core, before any labels kept ahead or on \
             disk; frames left to the renewal's grace frame)");
        let stop = || {
            grace_passed(&member, epoch)
                || snapshot_given_up(&member, &filter, epoch)
                || crate::storage_jobs::stopping()
        };
        let result = encode_member_until(
            &captured,
            &member,
            &replicas,
            crate::storage_labels::installed(),
            &stop,
        );
        let outcome = match &result {
            Ok(()) => "encoded",
            Err(_) if grace_passed(&member, epoch) => "grace passed",
            Err(_) if snapshot_given_up(&member, &filter, epoch) => "given up",
            Err(_) if crate::storage_jobs::stopping() => "stopping",
            Err(QuilError::StorageWaiting(_)) => "waiting",
            Err(_) => "failed",
        };
        info!(epoch, filter = %hex::encode(&filter), lane = %shown_lane,
            seconds = started.elapsed().as_secs_f64(), outcome,
            "storage snapshot encode ended: only `encoded` registers the seat's leaves; `given up` \
             and `grace passed` renew it without them (warned or logged as they happened), \
             `waiting` and `failed` are tried again when next needed");
        match result {
            Err(_) if grace_passed(&member, epoch) => return past_grace(),
            // Logged as it was given up (`encode_member_until`).
            Err(_) if snapshot_given_up(&member, &filter, epoch) => return Ok(()),
            Err(_) if at_grace() => return past_grace(),
            result => result?,
        }
        keep(Arc::new(captured));
        Ok(())
    });
}

/// GLOBAL frames a member waits before proving a seat's epoch proof again
/// while GLOBAL has not recorded it: 48 on mainnet (about ten minutes), and
/// at least 4 on a test network's short epochs.
pub fn seal_retry_frames() -> u64 {
    (quil_types::consensus::epoch_length_frames() / 15).max(4)
}

type Attempts = std::collections::HashMap<(Vec<u8>, Vec<u8>, u64), (u64, u32)>;

fn epoch_proof_attempts() -> &'static std::sync::Mutex<Attempts> {
    static ATTEMPTS: std::sync::OnceLock<std::sync::Mutex<Attempts>> = std::sync::OnceLock::new();
    ATTEMPTS.get_or_init(Default::default)
}

/// The GLOBAL frame `(member, filter)`'s last epoch proof part settling
/// `epoch` was sent at ([`claim_epoch_proof`]), if one was.
pub fn epoch_proof_sent_at(member: &[u8], filter: &[u8], epoch: u64) -> Option<u64> {
    let attempts = epoch_proof_attempts().lock().ok()?;
    attempts
        .get(&(member.to_vec(), filter.to_vec(), epoch))
        .map(|(at, _)| *at)
}

/// Claim proving `(member, filter)`'s epoch proof settling `epoch` at GLOBAL
/// frame `global_frame`: the attempt's number from 1, or `None` while an
/// attempt made within [`seal_retry_frames`] may still land.
pub fn claim_epoch_proof(
    member: &[u8],
    filter: &[u8],
    epoch: u64,
    global_frame: u64,
) -> Option<u32> {
    let mut attempts = epoch_proof_attempts().lock().ok()?;
    attempts.retain(|(_, _, e), _| *e >= epoch.saturating_sub(1));
    let key = (member.to_vec(), filter.to_vec(), epoch);
    let previous = attempts.get(&key).copied();
    if previous.is_some_and(|(at, _)| global_frame < at.saturating_add(seal_retry_frames())) {
        return None;
    }
    let attempt = previous.map_or(1, |(_, n)| n + 1);
    attempts.insert(key, (global_frame, attempt));
    Some(attempt)
}

/// Whether [`claim_epoch_proof`] would claim an attempt at `global_frame`,
/// without claiming it, and the attempts claimed so far.
pub fn epoch_proof_attempt_due(
    member: &[u8],
    filter: &[u8],
    epoch: u64,
    global_frame: u64,
) -> (bool, u32) {
    let Ok(attempts) = epoch_proof_attempts().lock() else {
        return (false, 0);
    };
    match attempts.get(&(member.to_vec(), filter.to_vec(), epoch)) {
        Some(&(at, attempt)) => (
            global_frame >= at.saturating_add(seal_retry_frames()),
            attempt,
        ),
        None => (true, 0),
    }
}

/// Restart the retry clock of `(member, filter)`'s epoch proof settling
/// `epoch` at the latest GLOBAL frame this process saw ([`global_frame`]):
/// its part, or the node's proof carrying it, just went out, and GLOBAL needs
/// [`seal_retry_frames`] from then to record it. Claimed long before (a seal
/// relabelling, the node's batch waiting for other seats), a part was sent
/// again a minute after its proof landed, and GLOBAL refused it as settling
/// an epoch already settled.
pub fn note_epoch_proof_published(member: &[u8], filter: &[u8], epoch: u64) {
    let Some(frame) = global_frame() else {
        return;
    };
    if let Ok(mut attempts) = epoch_proof_attempts().lock() {
        if let Some((at, _)) = attempts.get_mut(&(member.to_vec(), filter.to_vec(), epoch)) {
            *at = (*at).max(frame);
        }
    }
}

/// Starts the error of work that opens a leaf this worker's replica store
/// does not hold ([`missing_replica`]).
pub const MISSING_REPLICA: &str = "no stored replica of leaf";

/// The epochs a worker's replica store is shown holding, at most.
const HELD_EPOCHS_SHOWN: usize = 8;

/// Why a worker's replica store holds no replica of a leaf at an epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicaGap {
    /// This process evicted the store below `below`, past the epoch.
    Evicted { below: u64 },
    /// No partition of the shard is stored for the epoch: never encoded in
    /// this store, or evicted by an earlier run (the epochs it holds show
    /// which).
    NotEncoded,
    /// The shard's partition for the epoch is stored, the leaf is not: no
    /// record of it, or (`runs`) a record reading an earlier epoch's chunks
    /// no longer stored.
    LeafMissing { runs: bool },
    /// Not looked up: with a replica stored whole beside the records, that
    /// may read it ([`ReplicaStore::records_beside_whole`]).
    Unread,
}

impl ReplicaGap {
    /// Why `replicas` holds no replica of `leaf_id`, of shard `filter`, at
    /// `epoch`, read from its partitions, records and evictions, never from
    /// a whole replica.
    pub fn of(replicas: &ReplicaStore, filter: &[u8], epoch: u64, leaf_id: &[u8]) -> Result<Self> {
        if let Some(below) = replicas.evicted_floor().filter(|&below| below > epoch) {
            return Ok(Self::Evicted { below });
        }
        if replicas.records_beside_whole()? {
            return Ok(Self::Unread);
        }
        if replicas.get_partition(epoch, filter)?.is_none() {
            return Ok(Self::NotEncoded);
        }
        let records = replicas.leaf_records(epoch, leaf_id)?;
        Ok(Self::LeafMissing {
            runs: records.runs && !records.whole,
        })
    }
}

impl std::fmt::Display for ReplicaGap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Evicted { below } => write!(
                f,
                "evicted: this process evicted the worker's replica store below epoch {below}"
            ),
            Self::NotEncoded => f.write_str(
                "never encoded: the store holds no partition of the shard for the epoch",
            ),
            Self::LeafMissing { runs: false } => f.write_str(
                "leaf missing: the shard's partition for the epoch is stored, the leaf's record is not",
            ),
            Self::LeafMissing { runs: true } => f.write_str(
                "leaf missing: its record reads an earlier epoch's chunks the store no longer holds",
            ),
            Self::Unread => f.write_str(
                "reason not looked up: a replica an earlier build stored whole lies beside the \
                 store's records",
            ),
        }
    }
}

/// The epochs each worker store holds, as lines show them, read once per
/// store and generation ([`held_epochs_shown`]).
type HeldListings =
    std::collections::HashMap<usize, (quil_store::replica_store::StoreIdentity, u64, String)>;

#[cfg(test)]
static HELD_LISTINGS_READ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The epochs `replicas` holds, as lines show them: read from the store
/// once per [`ReplicaStore::generation`], then from memory (every line
/// naming a missing replica shows it, a frame's proposal among them).
pub fn held_epochs_shown(replicas: &ReplicaStore) -> String {
    static LISTINGS: std::sync::OnceLock<std::sync::Mutex<HeldListings>> =
        std::sync::OnceLock::new();
    let generation = replicas.generation();
    let store = replicas.store_identity();
    let listings = || {
        LISTINGS
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    if let Some((_, _, shown)) = listings()
        .get(&store.key())
        .filter(|(held, at, _)| held.is(replicas) && *at == generation)
    {
        return shown.clone();
    }
    match replicas.records_beside_whole() {
        Ok(false) => {}
        Ok(true) => {
            return "unread (a replica an earlier build stored whole lies beside their records)"
                .into()
        }
        Err(error) => return format!("unread ({error})"),
    }
    #[cfg(test)]
    HELD_LISTINGS_READ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let shown = match replicas.held_epochs(HELD_EPOCHS_SHOWN) {
        Ok(held) => held.to_string(),
        Err(error) => return format!("unread ({error})"),
    };
    let mut listings = listings();
    listings.retain(|_, (held, _, _)| held.is_open());
    listings.insert(store.key(), (store, generation, shown.clone()));
    shown
}

/// The error of work opening `leaf_id`, of shard `filter`, at `epoch`,
/// which `replicas` does not hold: [`MISSING_REPLICA`], why
/// ([`ReplicaGap`]) and the epochs the store holds.
pub fn missing_replica(
    replicas: &ReplicaStore,
    filter: &[u8],
    epoch: u64,
    leaf_id: &[u8],
) -> QuilError {
    let gap = match ReplicaGap::of(replicas, filter, epoch, leaf_id) {
        Ok(gap) => gap.to_string(),
        Err(error) => format!("reason unread ({error})"),
    };
    QuilError::ExecutionUnavailable(format!(
        "{MISSING_REPLICA} {} for epoch {epoch} ({gap}); the store holds epochs {}",
        hex::encode(leaf_id),
        held_epochs_shown(replicas)
    ))
}

/// Whether `error` is [`missing_replica`]'s.
pub fn is_missing_replica(error: &QuilError) -> bool {
    matches!(error, QuilError::ExecutionUnavailable(text)
        if text.starts_with(MISSING_REPLICA))
}

/// A seat's settlement that failed on a replica its worker's store does not
/// hold ([`note_settlement_outcome`]).
struct SettlementGap {
    /// The worker store it failed on.
    store: quil_store::replica_store::StoreIdentity,
    /// The store's [`ReplicaStore::generation`] when the failed attempt
    /// began: no later attempt finds the replica until it moves.
    generation: u64,
    since: std::time::Instant,
    /// Checks since the first: each failed attempt, and each frame a
    /// resend is held.
    repeats: u64,
}

type SettlementGaps = std::collections::HashMap<(usize, Vec<u8>, Vec<u8>, u64), SettlementGap>;

/// The settlements that failed on a missing replica
/// ([`note_settlement_outcome`]), by worker store
/// ([`quil_store::replica_store::StoreIdentity::key`]), member, shard and
/// epoch: [`settlement_held_for_replica`] holds them.
fn settlement_gaps() -> std::sync::MutexGuard<'static, SettlementGaps> {
    static GAPS: std::sync::OnceLock<std::sync::Mutex<SettlementGaps>> = std::sync::OnceLock::new();
    GAPS.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Note how a settlement part of `member`'s seat on `filter` for `epoch`,
/// begun when its store `replicas` was at `generation`, ended. One failing on a
/// missing replica ([`is_missing_replica`]) warns once, saying what follows
/// ([`crate::storage_jobs::missing_replica_next`]: `held`, sent alone, or
/// announced); no attempt is prepared from then until the store changes
/// ([`settlement_held_for_replica`]). One prepared after such a failure
/// ends it, as does its window closing ([`prune_settlement_gaps`], of any
/// seat, here too: an announced part's caller never asks whether it is
/// held). Whether it failed on a missing replica.
pub fn note_settlement_outcome(
    replicas: &ReplicaStore,
    generation: u64,
    member: &[u8],
    filter: &[u8],
    epoch: u64,
    held: bool,
    result: &Result<()>,
) -> bool {
    let store = replicas.store_identity();
    let key = (store.key(), member.to_vec(), filter.to_vec(), epoch);
    let mut gaps = settlement_gaps();
    let missing = match result {
        Ok(()) => {
            if let Some(gap) = gaps.remove(&key) {
                info!(epoch, filter = %hex::encode(filter), repeats = gap.repeats,
                    seconds = gap.since.elapsed().as_secs_f64(),
                    "storage settlement replica found again: the settlement that failed on a missing replica was prepared");
            }
            false
        }
        Err(error) if is_missing_replica(error) => {
            if let Ok(member) = <[u8; 32]>::try_from(member) {
                crate::storage_epoch_batch::note_settlement_missing_replica(&member, filter, epoch);
            }
            match gaps.get_mut(&key).filter(|gap| gap.store.is(replicas)) {
                Some(gap) => {
                    gap.generation = generation;
                    gap.repeats += 1;
                }
                None => {
                    let next = crate::storage_jobs::missing_replica_next(held);
                    warn!(epoch, filter = %hex::encode(filter), %error, held, scope = "this node",
                        global_frame = global_frame().unwrap_or(0),
                        "storage settlement cannot be prepared: a replica it opens is not in this worker's replica store, \
                         for the reason in `error`; {next}, and a line logs when it is found or its window closes. Until \
                         then GLOBAL withholds the member's storage share for the epoch: report the reason and the epochs \
                         the store holds");
                    gaps.insert(
                        key,
                        SettlementGap {
                            store,
                            generation,
                            since: std::time::Instant::now(),
                            repeats: 0,
                        },
                    );
                }
            }
            true
        }
        Err(_) => false,
    };
    prune_settlement_gaps(&mut gaps);
    missing
}

/// Drop the settlement gaps ([`note_settlement_outcome`]) of any seat whose
/// window closed, logging each one's end, and those whose store closed.
fn prune_settlement_gaps(gaps: &mut SettlementGaps) {
    gaps.retain(|(_, _, gap_filter, gap_epoch), gap| {
        if !gap.store.is_open() {
            return false;
        }
        if !crate::storage_epoch_batch::epoch_window_closed(*gap_epoch, 0) {
            return true;
        }
        info!(epoch = *gap_epoch, filter = %hex::encode(gap_filter), repeats = gap.repeats,
            seconds = gap.since.elapsed().as_secs_f64(),
            "storage settlement missing a replica ended: its window closed with the replica still missing");
        false
    });
}

/// Whether a settlement part of `member`'s seat on `filter` for `epoch`
/// is held: it failed on a missing replica and `replicas` has not changed
/// since ([`note_settlement_outcome`]), so it would fail again. Counted.
/// Gaps whose window or store closed end first ([`prune_settlement_gaps`]).
pub fn settlement_held_for_replica(
    replicas: &ReplicaStore,
    member: &[u8],
    filter: &[u8],
    epoch: u64,
) -> bool {
    let mut gaps = settlement_gaps();
    prune_settlement_gaps(&mut gaps);
    let key = (
        replicas.store_identity().key(),
        member.to_vec(),
        filter.to_vec(),
        epoch,
    );
    match gaps.get_mut(&key) {
        Some(gap) if gap.store.is(replicas) && gap.generation == replicas.generation() => {
            gap.repeats += 1;
            true
        }
        _ => false,
    }
}

/// A frame's storage openings commitment that failed on a replica its
/// worker's store does not hold ([`commitment_gap_warns`]).
struct CommitmentGap {
    store: quil_store::replica_store::StoreIdentity,
    /// The store's [`ReplicaStore::generation`] when it last warned.
    generation: u64,
    /// Frames it failed on since it last warned.
    repeats: u64,
}

type CommitmentGaps = std::collections::HashMap<(usize, Vec<u8>, u64), CommitmentGap>;

/// The commitments failing on a missing replica, by worker store, shard
/// and epoch.
fn commitment_gaps() -> std::sync::MutexGuard<'static, CommitmentGaps> {
    static GAPS: std::sync::OnceLock<std::sync::Mutex<CommitmentGaps>> = std::sync::OnceLock::new();
    GAPS.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether a frame's storage openings commitment for `epoch` on `filter`,
/// begun when its store `replicas` was at `generation` and failed with
/// `error`, warns, and with how many failures counted since it last did.
/// One failing on a missing replica ([`is_missing_replica`]) warns once
/// per store, epoch and generation: every frame of the epoch fails alike
/// until the store changes. Any other failure warns each time.
pub fn commitment_gap_warns(
    replicas: &ReplicaStore,
    generation: u64,
    filter: &[u8],
    epoch: u64,
    error: &QuilError,
) -> Option<u64> {
    if !is_missing_replica(error) {
        return Some(0);
    }
    let store = replicas.store_identity();
    let mut gaps = commitment_gaps();
    gaps.retain(|(_, _, gap_epoch), gap| gap.store.is_open() && *gap_epoch >= epoch);
    let key = (store.key(), filter.to_vec(), epoch);
    match gaps.get_mut(&key).filter(|gap| gap.store.is(replicas)) {
        Some(gap) if gap.generation == generation => {
            gap.repeats += 1;
            None
        }
        known => {
            let repeats = known.map_or(0, |gap| gap.repeats);
            gaps.insert(
                key,
                CommitmentGap {
                    store,
                    generation,
                    repeats: 0,
                },
            );
            Some(repeats)
        }
    }
}

/// A frame's storage openings commitment for `epoch` on `filter` was
/// computed from `replicas`: one that failed on a missing replica since
/// ([`commitment_gap_warns`]) ends with a line.
pub fn note_commitment_computed(replicas: &ReplicaStore, filter: &[u8], epoch: u64, frame: u64) {
    let key = (replicas.store_identity().key(), filter.to_vec(), epoch);
    if let Some(gap) = commitment_gaps().remove(&key) {
        info!(frame, epoch, filter = %hex::encode(filter), repeats = gap.repeats,
            "app-shard proof: storage openings root computed again; the replica it missed is found");
    }
}

/// One line per worker replica store at its opening: the epochs it holds
/// (at most [`HELD_EPOCHS_SHOWN`]), for a settlement that later finds a
/// replica missing.
pub fn log_held_replicas(core_id: u32, db: &Arc<dyn quil_types::store::KvDb>) {
    let replicas = ReplicaStore::new(db.clone());
    info!(
        core_id,
        held = %held_epochs_shown(&replicas),
        "worker replica store opened: the epochs it holds, with the shards and leaves partitioned and whether leaf \
         records are stored"
    );
}

/// This member's replicas of a seat's registered leaves for `epoch`, as its
/// commitments open them and its epoch proof proves them: each leaf's cap,
/// its nodes read where a query opens them ([`Self::openings`]), never
/// whole (a macOS node's settlement of 3.5 GiB of replicas waited for that
/// memory with no end).
pub struct HeldReplicas {
    pub leaves: Vec<quil_execution::global_intrinsic::storage_epoch_proof::HeldLeaf>,
    epoch: u64,
    stored: Vec<Arc<quil_store::replica_store::HashLeaf>>,
}

impl HeldReplicas {
    pub fn load(
        replicas: &ReplicaStore,
        filter: &[u8],
        epoch: u64,
        leaves: &[Vec<u32>],
    ) -> Result<Self> {
        use quil_types::error::QuilError;
        let mut held = Self {
            leaves: Vec::new(),
            epoch,
            stored: Vec::new(),
        };
        for prefix in leaves {
            let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(filter, prefix);
            let stored = replicas
                .get_hash_leaf(epoch, &leaf_id)?
                .ok_or_else(|| missing_replica(replicas, filter, epoch, &leaf_id))?;
            let registered =
                quil_crypto::storage_proof::parse_registration_root(&stored.registration_root)
                    .ok_or_else(|| {
                        QuilError::InvalidArgument(
                            "a stored replica without a hash registration".into(),
                        )
                    })?;
            held.leaves.push(
                quil_execution::global_intrinsic::storage_epoch_proof::HeldLeaf {
                    leaf_id,
                    n: stored.cap.n,
                    comm_r: registered.comm_r,
                },
            );
            held.stored.push(stored);
        }
        Ok(held)
    }

    /// What `member` opens of these leaves in a frame whose beacon is
    /// `rho_n` (`storage_epoch_proof::frame_openings_from`): only the
    /// subtrees below each cap its queries fall in are read.
    pub fn openings(
        &self,
        replicas: &ReplicaStore,
        member: &[u8],
        rho_n: &[u8],
    ) -> Result<Vec<quil_execution::global_intrinsic::storage_epoch_proof::Opened>> {
        use quil_types::error::QuilError;
        let caps: Vec<&quil_crypto::storage_proof::MerkleCap> =
            self.stored.iter().map(|leaf| &leaf.cap).collect();
        let mut failed = None;
        let opened = quil_execution::global_intrinsic::storage_epoch_proof::frame_openings_from(
            member,
            self.epoch,
            &self.leaves,
            &caps,
            rho_n,
            &mut |i, nodes| match replicas.read_nodes(
                self.epoch,
                &self.leaves[i].leaf_id,
                &self.stored[i],
                nodes,
            ) {
                Ok(nodes) => Some(nodes),
                Err(error) => {
                    failed.get_or_insert(error);
                    None
                }
            },
        );
        if let Some(error) = failed {
            return Err(error);
        }
        opened.ok_or_else(|| {
            QuilError::InvalidArgument("a stored replica is not the registered one".into())
        })
    }
}

/// The root a member commits in app frame `frame_number` of `filter`, whose
/// anchored GLOBAL frame's beacon is `rho_n`, for its sealed registration
/// `slot` (hash storage proofs): its replica nodes the beacon chose, hashed in
/// order. Its epoch proof later proves them.
///
/// Every frame the seat proposes runs this, on the proposal path, for every
/// seat at once: it reads only each opened node's subtree below the cap
/// (`quil_store::replica_store::CHUNK_NODES` nodes, 32 KiB) and the leaf's
/// cached cap, never a whole replica, and never waits on another seat's
/// replica conversion, nor on memory: a leaf still to be looked up or
/// converted is, in the background, once its memory is free
/// ([`lookup_memory`]), and until then the frame commits no root. Every such
/// leaf's lookup is started by the first frame that needs it, not one a frame.
pub fn commitment(
    replicas: &ReplicaStore,
    member: &[u8],
    filter: &[u8],
    slot: &quil_types::consensus::StorageSeatSlot,
    frame_number: u64,
    rho_n: &[u8],
) -> Result<[u8; 32]> {
    use quil_execution::global_intrinsic::storage_epoch_proof as epoch_proof;
    use quil_types::error::QuilError;
    let mut stored = Vec::with_capacity(slot.leaves.len());
    let mut held = Vec::with_capacity(slot.leaves.len());
    let mut waits = None;
    for prefix in &slot.leaves {
        let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(filter, prefix);
        let memory = lookup_memory(replicas, filter, slot.epoch, prefix);
        let leaf = match replicas.try_get_hash_leaf(slot.epoch, &leaf_id, memory) {
            Err(why @ QuilError::ExecutionUnavailable(_)) => {
                waits.get_or_insert(why);
                continue;
            }
            found => {
                found?.ok_or_else(|| missing_replica(replicas, filter, slot.epoch, &leaf_id))?
            }
        };
        let registered =
            quil_crypto::storage_proof::parse_registration_root(&leaf.registration_root)
                .ok_or_else(|| {
                    QuilError::InvalidArgument(
                        "a stored replica without a hash registration".into(),
                    )
                })?;
        held.push(epoch_proof::HeldLeaf {
            leaf_id,
            n: leaf.cap.n,
            comm_r: registered.comm_r,
        });
        stored.push(leaf);
    }
    if let Some(why) = waits {
        return Err(why);
    }
    let caps: Vec<&quil_crypto::storage_proof::MerkleCap> =
        stored.iter().map(|leaf| &leaf.cap).collect();
    let mut failed = None;
    let opened = epoch_proof::frame_openings_from(
        member,
        slot.epoch,
        &held,
        &caps,
        rho_n,
        &mut |i, nodes| match replicas.read_nodes(slot.epoch, &held[i].leaf_id, &stored[i], nodes) {
            Ok(nodes) => Some(nodes),
            Err(error) => {
                failed.get_or_insert(error);
                None
            }
        },
    );
    if let Some(error) = failed {
        return Err(error);
    }
    let opened = opened.ok_or_else(|| {
        QuilError::InvalidArgument("a stored replica is not the registered one".into())
    })?;
    epoch_proof::openings_root(frame_number, &opened)
        .ok_or_else(|| QuilError::InvalidArgument("a replica node is not canonical".into()))
}

/// The beacons of the frames GLOBAL chained into a seat's `slot`, in order:
/// each from the output of the GLOBAL frame it anchors to, read from its
/// header alone: the request bundles are most of a frame's bytes, and every
/// seat chained to a GLOBAL frame reads it. `None` when one of those GLOBAL
/// frames is not stored here.
pub fn chained_beacons(
    anchors: &dyn ClockStore,
    slot: &quil_types::consensus::StorageSeatSlot,
) -> Option<Vec<[u8; 32]>> {
    slot.chained
        .iter()
        .map(|&(_, anchor)| {
            let output = anchors.get_global_clock_frame_header(anchor).ok()?.output;
            quil_crypto::porep::derive_storage_beacon(anchor, &output)
                .try_into()
                .ok()
        })
        .collect()
}

/// Bytes settling a held leaf of `n` nodes holds ([`HeldReplicas`]): its
/// cap, a frame's worth of the subtrees below it read at a time, and the
/// openings of an epoch's frames at most, each with a path of a 64-level
/// tree at most. A full 1 GiB leaf holds about 5 MiB, not its replica.
fn settled_leaf_bytes(n: u64) -> u64 {
    use quil_crypto::storage_proof::{CAP_HEIGHT, NODE_BYTES};
    let node_bytes = NODE_BYTES as u64;
    let subtree = 1u64 << CAP_HEIGHT;
    let cap = n.div_ceil(subtree).saturating_mul(2 * node_bytes);
    let openings = quil_types::consensus::EPOCH_LENGTH_FRAMES
        * u64::from(quil_types::consensus::STORAGE_QUERIES_PER_LEAF)
        * (1 + 64)
        * node_bytes;
    cap.saturating_add(subtree * node_bytes)
        .saturating_add(openings)
}

/// The nodes of a full leaf.
fn full_leaf_nodes() -> u64 {
    quil_crypto::storage_proof::data_node_count(crate::app_shard_metadata::LEAF_MAX_BYTES)
}

/// Bytes looking up or converting a leaf of `n` nodes stored whole holds:
/// the replica, read in one piece, and what opening it holds.
fn conversion_bytes(n: u64) -> u64 {
    n.saturating_mul(quil_crypto::storage_proof::NODE_BYTES as u64)
        .saturating_add(settled_leaf_bytes(n))
}

/// The reservation a background lookup of leaf `prefix` of `filter` at
/// `epoch` holds (`ReplicaStore::try_get_hash_leaf`): waited for until the
/// node stops or `epoch`'s settlement window closed, when nothing opens the
/// leaf any more. A full leaf's where its node count was not recorded, or
/// where looking that up may itself read a whole replica. The wait does not
/// keep the store open; one closed before it needs no memory.
pub(crate) fn lookup_memory(
    replicas: &ReplicaStore,
    filter: &[u8],
    epoch: u64,
    prefix: &[u32],
) -> impl FnOnce() -> Option<crate::storage_jobs::Reservation> + Send + 'static {
    let open = replicas.store_identity();
    let (filter, prefix) = (filter.to_vec(), prefix.to_vec());
    move || {
        let replicas = open.store()?;
        let recorded = matches!(replicas.records_beside_whole(), Ok(false))
            .then(|| leaf_node_counts(&replicas, &filter, epoch, &[prefix]).ok())
            .flatten()
            .and_then(|counts| counts.first().copied());
        drop(replicas);
        reserve_lookup(epoch, recorded.unwrap_or_else(full_leaf_nodes))
    }
}

/// The memory a background lookup for `epoch` holds that may read a replica
/// of `n` nodes ([`lookup_memory`] says how long it is waited for).
fn reserve_lookup(epoch: u64, n: u64) -> Option<crate::storage_jobs::Reservation> {
    crate::storage_jobs::reserve_until_near(
        conversion_bytes(n),
        &|| crate::storage_jobs::stopping() || settlement_closed(epoch, 0),
        &|| near_grace(epoch),
        near_grace_from(epoch),
    )
}

/// A full leaf's memory from `reserve`, where looking up a record `replicas`
/// may not hold can read a whole replica
/// ([`ReplicaStore::records_beside_whole`]): held meanwhile.
fn beside_whole_memory(
    replicas: &ReplicaStore,
    reserve: &dyn Fn(u64) -> Result<crate::storage_jobs::Reservation>,
) -> Result<Option<crate::storage_jobs::Reservation>> {
    replicas
        .records_beside_whole()?
        .then(|| reserve(conversion_bytes(full_leaf_nodes())))
        .transpose()
}

/// [`beside_whole_memory`] for what an encode for `epoch` looks up before it
/// has its own memory: the leaf as stored before, and the epoch it may
/// reuse. Waited for as that is, until `stop` says so. Once `late`, asked
/// only while it waits, says the leaf is too late to label, the wait goes on
/// behind other work due now ([`crate::storage_jobs::reserve_behind_due`]):
/// a leaf stored before, or the same as an earlier epoch's, needs no
/// labelling and is found however late.
fn encode_lookup_memory(
    replicas: &ReplicaStore,
    epoch: u64,
    stop: &dyn Fn() -> bool,
    late: &dyn Fn() -> bool,
) -> Result<Option<crate::storage_jobs::Reservation>> {
    let (near, near_from) = (|| near_grace(epoch), near_grace_from(epoch));
    beside_whole_memory(replicas, &|bytes| {
        let ends = || stop() || late();
        let mut memory = crate::storage_jobs::reserve_until_near(bytes, &ends, &near, near_from);
        if memory.is_none() && !stop() {
            info!(
                epoch,
                bytes,
                global_frame = global_frame(),
                scope = "local",
                "storage snapshot's lookup gives up its place for memory: its leaf can no longer \
                 be labelled by the renewal's grace frame, but may be stored already, so it waits \
                 behind other work due now until that frame: an expected wait"
            );
            memory = crate::storage_jobs::reserve_behind_due(bytes, stop, &near, near_from);
        }
        memory
            .filter(|_| !stop())
            .ok_or_else(|| unavailable("the storage snapshot's encode was stopped".into()))
    })
}

/// Bytes storing an encoded replica of `n` nodes holds where a lookup of the
/// records beside it may read a whole one (`beside`): the replica, the last
/// layer it was encoded from, and that whole replica. None elsewhere, where
/// it holds less than the encode did.
fn storing_bytes(n: u64, beside: bool) -> u64 {
    if !beside {
        return 0;
    }
    n.saturating_mul(2 * quil_crypto::storage_proof::NODE_BYTES as u64)
        .saturating_add(conversion_bytes(full_leaf_nodes()))
}

/// The snapshot sources recorded for `epoch`, by shard, for a frame, which
/// waits for no memory: [`QuilError::ExecutionUnavailable`] while they are
/// looked up in the background beside a whole replica
/// ([`ReplicaStore::try_get_snapshot_sources`]).
pub(crate) fn frame_snapshot_sources(
    replicas: &ReplicaStore,
    epoch: u64,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    replicas.try_get_snapshot_sources(epoch, move || reserve_lookup(epoch, full_leaf_nodes()))
}

/// Evict `replicas` below `keep_from`, once
/// ([`ReplicaStore::try_evict_below_epoch_once`]): whether this call did.
/// Where that may read a whole replica it runs in the background, waiting
/// for a full leaf's memory until the node stops, and this call did not.
pub(crate) fn evict_replicas(replicas: &ReplicaStore, keep_from: u64, store: &str) -> Result<bool> {
    let memory = || {
        crate::storage_jobs::reserve_until(
            conversion_bytes(full_leaf_nodes()),
            &crate::storage_jobs::stopping,
        )
    };
    replicas.try_evict_below_epoch_once(keep_from, store, memory)
}

/// Shard `filter`'s partition for `epoch`, for a renewal or the labelling
/// before it, never waited for: where looking it up may read a whole
/// replica, that is done once, in the background within a full leaf's memory
/// ([`ReplicaStore::try_get_partition`]), and until then it is
/// [`QuilError::StorageSnapshotPending`].
pub(crate) fn renewal_partition(
    replicas: &ReplicaStore,
    filter: &[u8],
    epoch: u64,
) -> Result<Option<Vec<Vec<u32>>>> {
    let memory = move || reserve_lookup(epoch, full_leaf_nodes());
    replicas
        .try_get_partition(epoch, filter, memory)
        .map_err(|error| match error {
            QuilError::ExecutionUnavailable(why) => QuilError::StorageSnapshotPending(why),
            error => error,
        })
}

/// Each of `leaves`' node count at `epoch` as the store recorded it; a full
/// leaf's where it was not.
fn leaf_node_counts(
    replicas: &ReplicaStore,
    filter: &[u8],
    epoch: u64,
    leaves: &[Vec<u32>],
) -> Result<Vec<u64>> {
    let full = full_leaf_nodes();
    let recorded: std::collections::HashMap<Vec<u32>, u64> = match (
        replicas.get_partition(epoch, filter)?,
        replicas.get_leaf_nodes(epoch, filter)?,
    ) {
        (Some(prefixes), Some(nodes)) if prefixes.len() == nodes.len() => {
            prefixes.into_iter().zip(nodes).collect()
        }
        _ => Default::default(),
    };
    Ok(leaves
        .iter()
        .map(|leaf| recorded.get(leaf).copied().unwrap_or(full))
        .collect())
}

/// Convert the leaves of `epoch` a seat's part opens that an earlier build
/// stored whole to the chunked layout, holding the memory of the largest
/// that may be (`ReplicaStore::may_be_stored_whole`), from `reserve`, from
/// before any is looked up: looking one up or converting it reads it whole,
/// one at a time, which opening the leaves never does
/// ([`settled_leaf_bytes`]). Where telling which may be can read a whole
/// replica already, a full leaf's is held from before that. A part can be
/// the first to read them: a settlement after an upgrade from such a build
/// once the frames challenging `epoch` are over, or a seal before they begin.
fn convert_whole(
    replicas: &ReplicaStore,
    filter: &[u8],
    epoch: u64,
    leaves: &[Vec<u32>],
    reserve: &dyn Fn(u64) -> Result<crate::storage_jobs::Reservation>,
) -> Result<()> {
    let beside = beside_whole_memory(replicas, reserve)?;
    let mut whole = Vec::new();
    for (prefix, n) in leaves
        .iter()
        .zip(leaf_node_counts(replicas, filter, epoch, leaves)?)
    {
        let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(filter, prefix);
        if replicas.may_be_stored_whole(epoch, &leaf_id)? {
            whole.push((leaf_id, n));
        }
    }
    let Some(bytes) = whole.iter().map(|(_, n)| conversion_bytes(*n)).max() else {
        return Ok(());
    };
    let _memory = match beside {
        Some(memory) => memory,
        None => reserve(bytes)?,
    };
    for (leaf_id, _) in whole {
        replicas.get_hash_leaf(epoch, &leaf_id)?;
    }
    Ok(())
}

/// Peak bytes preparing a seat's part holds ([`prepare_member_seat`]): the
/// replicas it seals (`sealed`: their epoch and leaves), all loaded at once,
/// relabelling its largest sealed leaf, and what opening the leaves it
/// settles holds ([`settled_leaf_bytes`]). A leaf whose node count was not
/// recorded counts as a full one.
fn seat_part_bytes(
    replicas: &ReplicaStore,
    member: &[u8],
    filter: &[u8],
    sealed: Option<(u64, &[Vec<u32>])>,
    settled: Option<(u64, &[Vec<u32>])>,
) -> Result<u64> {
    let nodes = |epoch: u64, leaves: &[Vec<u32>]| leaf_node_counts(replicas, filter, epoch, leaves);
    let node_bytes = quil_crypto::storage_proof::NODE_BYTES as u64;
    let (mut loaded, mut relabel) = (0u64, 0u64);
    if let Some((epoch, leaves)) = sealed {
        for (prefix, n) in leaves.iter().zip(nodes(epoch, leaves)?) {
            let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(filter, prefix);
            let sparse = crate::storage_labels::installed()
                .and_then(|store| store.find(epoch, member, &leaf_id, |count| count == n))
                .and_then(|kept| kept.with_replica(replicas, epoch, &leaf_id))
                .is_some();
            if sparse {
                loaded = loaded.saturating_add(40 << 20);
                // Binding a snapshot still reads that leaf's data. It does not
                // keep all replicas or full trees while opening sparse paths.
                relabel = relabel.max(n.saturating_mul(4 * node_bytes));
            } else {
                loaded = loaded.saturating_add(n.saturating_mul(node_bytes));
                relabel = relabel.max(encoding_bytes(n));
            }
        }
    }
    if let Some((epoch, leaves)) = settled {
        for n in nodes(epoch, leaves)? {
            loaded = loaded.saturating_add(settled_leaf_bytes(n));
        }
    }
    Ok(loaded.saturating_add(relabel))
}

/// A seat's part of its member's epoch proof, from this member's replicas
/// (`storage_epoch_batch`): sealing its registration `seal` for `epoch + 2`
/// (with the output of the GLOBAL frame after it, the beacon, and the
/// snapshot it was read from, for each leaf's binding), settling `settle` for
/// `epoch` with the frames GLOBAL chained there (`slot.chained`, with their
/// beacons from [`chained_beacons`]). Each frame's root is recomputed from the
/// replicas, as the member committed it, and the chain must match GLOBAL's.
/// Preparing relabels each sealed leaf at its challenges, so it runs in the
/// background, once the memory it takes is free (`crate::storage_jobs`).
pub fn prepare_member_seat(
    replicas: &ReplicaStore,
    member: &[u8; 32],
    filter: &[u8],
    epoch: u64,
    seal: Option<(&quil_types::consensus::StorageSeatSlot, &[u8], &Captured)>,
    settle: Option<(&quil_types::consensus::StorageSeatSlot, &[[u8; 32]])>,
) -> Result<crate::storage_epoch_batch::PreparedSeat> {
    if let Some((slot, _)) = settle {
        convert_whole(replicas, filter, epoch, &slot.leaves, &|bytes| {
            settlement_memory(bytes, epoch)
        })?;
    }
    if let Some((slot, _, _)) = seal {
        convert_whole(replicas, filter, epoch + 2, &slot.leaves, &|bytes| {
            seal_memory(bytes, epoch)
        })?;
    }
    if let Some((slot, _)) = settle.filter(|(slot, _)| slot.sealed_at.is_some()) {
        let _lookups = beside_whole_memory(replicas, &|bytes| settlement_memory(bytes, epoch))?;
        persistent::observe_sealed(replicas, member, filter, slot)?;
    }
    if let Some((slot, output, captured)) =
        seal.filter(|_| quil_types::consensus::persistent_storage_at(epoch + 2))
    {
        let sealed = persistent::prepare(replicas, member, filter, epoch, slot, output, captured)?;
        let settled = settle
            .map(|settle| prepare_member_seat(replicas, member, filter, epoch, None, Some(settle)))
            .transpose()?;
        return crate::storage_epoch_batch::PreparedSeat::join(Some(sealed), settled)
            .ok_or_else(|| unavailable("no persistent seat part".into()));
    }
    use quil_execution::global_intrinsic::storage_epoch_proof::{
        self as epoch_proof, SeatClaim, SeatProof,
    };
    use quil_types::error::QuilError;
    // A settlement alone loads its held replicas for seconds, and never
    // waits behind seals relabelling: GLOBAL withholds the member's storage
    // share (before epoch 1342: kicks it) when its roots go unproven by the
    // window's end. GLOBAL refuses a seal from that end too.
    let memory = |bytes| {
        if seal.is_none() {
            settlement_memory(bytes, epoch)
        } else {
            seal_memory(bytes, epoch)
        }
    };
    let lookups = beside_whole_memory(replicas, &memory)?;
    let bytes = seat_part_bytes(
        replicas,
        member,
        filter,
        seal.map(|(slot, _, _)| (epoch + 2, slot.leaves.as_slice())),
        settle.map(|(slot, _)| (epoch, slot.leaves.as_slice())),
    )?;
    // A leaf not stored is looked up with this memory.
    let bytes = match &lookups {
        Some(_) => bytes.max(conversion_bytes(full_leaf_nodes())),
        None => bytes,
    };
    drop(lookups);
    let _memory = memory(bytes)?;
    let mut claim = SeatClaim {
        seal_epoch: epoch + 2,
        settle_epoch: epoch,
        ..Default::default()
    };
    let mut sealed = Vec::new();
    let mut kept = Vec::new();
    let mut bindings = Vec::new();
    if let Some((slot, beacon_output, captured)) = seal {
        let beacon =
            quil_crypto::porep::derive_storage_beacon(slot.registered_at + 1, beacon_output);
        if captured.epoch != epoch + 2 || captured.filter != filter {
            return Err(QuilError::InvalidArgument(
                "the snapshot is not the sealed registration's".into(),
            ));
        }
        for prefix in &slot.leaves {
            let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(filter, prefix);
            let stored = replicas
                .get_hash_leaf(epoch + 2, &leaf_id)?
                .ok_or_else(|| missing_replica(replicas, filter, epoch + 2, &leaf_id))?;
            let find = || {
                crate::storage_labels::installed()?
                    .find(epoch + 2, member, &leaf_id, |n| n == stored.n)
            };
            let sparse = find().and_then(|kept| kept.with_replica(replicas, epoch + 2, &leaf_id));
            let source = sparse.is_some();
            kept.push(sparse.or_else(find));
            let registered =
                quil_crypto::storage_proof::parse_registration_root(&stored.registration_root)
                    .ok_or_else(|| {
                        QuilError::InvalidArgument(
                            "a stored replica without a hash registration".into(),
                        )
                    })?;
            let n = stored.n;
            let leaf_claim =
                captured.claim(prefix, &leaf_id, member, &beacon, registered.comm_d, n)?;
            let data_cap = replicas.get_data_cap(epoch + 2, &leaf_claim.leaf_id)?;
            bindings.push(
                match kept.last().and_then(Option::as_ref).filter(|_| source) {
                    Some(labels) => captured.prove_binding_sparse(&leaf_claim, labels)?,
                    None => captured.prove_binding_with_cap(&leaf_claim, data_cap.as_ref())?,
                },
            );
            claim.seals.push(epoch_proof::SealedLeaf {
                persistent: None,
                n,
                registered,
                beacon: beacon.clone(),
                leaf_id,
            });
            sealed.push(if source {
                quil_store::replica_store::LoadedReplica::new(Vec::new())
            } else {
                replicas
                    .get_hash(epoch + 2, &claim.seals.last().unwrap().leaf_id)?
                    .ok_or_else(|| {
                        QuilError::ExecutionUnavailable(
                            "replica disappeared during seal preparation".into(),
                        )
                    })?
                    .replica
            });
        }
    }
    // Each settled frame's openings, its held leaves read only where its
    // queries fall.
    let mut opened = Vec::new();
    if let Some((slot, beacons)) = settle {
        if slot.chained.len() as u64 != slot.frames || beacons.len() != slot.chained.len() {
            return Err(QuilError::InvalidArgument(format!(
                "GLOBAL chained {} roots, {} listed, {} beacons",
                slot.frames,
                slot.chained.len(),
                beacons.len()
            )));
        }
        let held = HeldReplicas::load(replicas, filter, epoch, &slot.leaves)?;
        for (&(frame_number, _), rho_n) in slot.chained.iter().zip(beacons) {
            let values = held.openings(replicas, member, rho_n)?;
            let root = epoch_proof::openings_root(frame_number, &values).ok_or_else(|| {
                QuilError::InvalidArgument("a replica node is not canonical".into())
            })?;
            claim.frames.push(epoch_proof::CommittedFrame {
                frame_number,
                rho_n: *rho_n,
                root,
            });
            opened.push(values);
        }
        let chained = quil_execution::global_intrinsic::storage_seat::chain(
            claim
                .frames
                .iter()
                .map(|f| (f.frame_number, &f.rho_n[..], &f.root)),
        );
        if chained != slot.accumulator {
            return Err(QuilError::InvalidArgument(
                "GLOBAL chained other roots than this member's replicas give".into(),
            ));
        }
        claim.held = held.leaves;
    }
    let sealed_refs: Vec<&[u8]> = sealed.iter().map(|replica| &replica[..]).collect();
    // The labels kept when each sealed leaf was labelled, opened instead of
    // labelling it again.
    if !kept.is_empty() {
        info!(epoch = claim.seal_epoch, filter = %hex::encode(filter), sealed = kept.len(),
            from_kept_labels = kept.iter().filter(|kept| kept.is_some()).count(),
            "storage seal opens the labels kept for its leaves");
    }
    let labels: Vec<Option<&dyn quil_crypto::storage_proof::LabelSource>> = kept
        .iter()
        .map(|kept| {
            kept.as_ref()
                .map(|kept| kept as &dyn quil_crypto::storage_proof::LabelSource)
        })
        .collect();
    let witness = epoch_proof::prepare_with_opened(member, &claim, &sealed_refs, &labels, opened)
        .map_err(QuilError::InvalidArgument)?;
    Ok(crate::storage_epoch_batch::PreparedSeat {
        member: *member,
        part: SeatProof {
            shard_filter: filter.to_vec(),
            epoch,
            seals: seal.is_some(),
            settles: settle.is_some(),
            frames: claim.frames.clone(),
            bindings,
        },
        claim,
        witness,
        solo: false,
    })
}

/// Seconds a failed snapshot waits before it is tried again.
const SNAPSHOT_RETRY_SECS: u64 = 60;

/// Times a job failing on a local disk error (`QuilError::Io`, as a label
/// write to a full disk) doubles its wait before it is tried again: from
/// [`SNAPSHOT_RETRY_SECS`] to 32 minutes, about a fifth of an epoch.
const IO_RETRY_DOUBLINGS: u32 = 5;

/// A snapshot job's record ([`request`]).
#[derive(Default)]
struct JobState {
    /// When it last failed, and how long it waits since; `None` while it is
    /// queued or running.
    failed: Option<(std::time::Instant, std::time::Duration)>,
    /// Its failures in a row on a local disk error.
    io_failures: u32,
}

impl JobState {
    /// Record a failure with `error`: how long the job waits before it is
    /// tried again. A local disk error waits twice as long as the one before
    /// it, up to [`IO_RETRY_DOUBLINGS`] times; any other waits
    /// [`SNAPSHOT_RETRY_SECS`].
    fn failed_with(&mut self, error: &QuilError) -> std::time::Duration {
        self.io_failures = match error {
            QuilError::Io(_) => self.io_failures.saturating_add(1),
            _ => 0,
        };
        let doublings = self.io_failures.saturating_sub(1).min(IO_RETRY_DOUBLINGS);
        let wait = std::time::Duration::from_secs(SNAPSHOT_RETRY_SECS << doublings);
        self.failed = Some((std::time::Instant::now(), wait));
        wait
    }
}

/// The snapshot jobs queued, running or failed, by key ([`request`]).
fn job_states() -> &'static std::sync::Mutex<std::collections::HashMap<Vec<u8>, JobState>> {
    static STATE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<Vec<u8>, JobState>>,
    > = std::sync::OnceLock::new();
    STATE.get_or_init(Default::default)
}

/// Run the snapshot job for `key` in `lane`, for `epoch`
/// (`crate::storage_jobs::spawn_in_epoch`), unless one is queued or
/// running, or the last failed less than its wait ago
/// ([`JobState::failed_with`]): [`SNAPSHOT_RETRY_SECS`], or longer while
/// it fails on a local disk error. A job that succeeds leaves its record
/// behind, so its caller stops asking.
pub fn request(
    lane: &[u8],
    key: Vec<u8>,
    label: &'static str,
    epoch: u64,
    job: impl FnOnce() -> Result<()> + Send + 'static,
) {
    use std::time::Duration;
    // A failed job no caller asked for again within twice the longest wait
    // is forgotten.
    let forget = Duration::from_secs(2 * (SNAPSHOT_RETRY_SECS << IO_RETRY_DOUBLINGS));
    let state = job_states();
    {
        let Ok(mut jobs) = state.lock() else { return };
        jobs.retain(|_, job| job.failed.is_none_or(|(at, _)| at.elapsed() < forget));
        match jobs.get(&key).map(|job| job.failed) {
            // Queued or running, or waiting after a failure.
            Some(None) => return,
            Some(Some((at, wait))) if at.elapsed() < wait => return,
            Some(Some(_)) => {
                if let Some(job) = jobs.get_mut(&key) {
                    job.failed = None;
                }
            }
            None => {
                jobs.insert(key.clone(), JobState::default());
            }
        }
    }
    crate::storage_jobs::spawn_in_epoch(lane, label, Some(epoch), move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job))
            .unwrap_or_else(|_| Err(QuilError::Internal("the job panicked".into())));
        if let Ok(mut jobs) = state.lock() {
            match &result {
                Ok(()) => {
                    jobs.remove(&key);
                }
                Err(error) => {
                    let job = jobs.entry(key).or_default();
                    let wait = job.failed_with(error);
                    if job.io_failures == 1 {
                        warn!(label, %error, retry_seconds = wait.as_secs(),
                            max_retry_seconds = SNAPSHOT_RETRY_SECS << IO_RETRY_DOUBLINGS,
                            "storage snapshot job failed on this node's disk; while it keeps \
                             failing it is tried again at doubling intervals rather than every \
                             minute: check free space and health of the node's disk");
                    }
                }
            }
        }
        result
    });
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use quil_hypergraph::Location;

    /// A chained frame's beacon is read from its GLOBAL frame's header alone:
    /// a frame whose request bundles cannot be read still gives it, and its
    /// bundles are not read.
    #[test]
    fn chained_beacons_read_global_frame_headers_alone() {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(db.inner());
        let anchor = 40;
        clock
            .put_global_frame(
                &quil_types::proto::global::GlobalFrame {
                    header: Some(quil_types::proto::global::GlobalFrameHeader {
                        frame_number: anchor,
                        output: vec![9; 32],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        // A request bundle that does not decode: a full frame read fails.
        quil_types::store::KvDb::set(
            &db,
            &quil_store::encoding::clock_global_frame_request_key(anchor, 0),
            &[0xff],
        )
        .unwrap();
        assert!(
            ClockStore::get_global_clock_frame(&clock, anchor).is_err(),
            "the frame's bundles do not decode"
        );
        let slot = quil_types::consensus::StorageSeatSlot {
            epoch: 5,
            leaves: vec![vec![0]],
            registered_at: 1,
            sealed_at: Some(2),
            frames: 1,
            accumulator: [0; 32],
            chained: vec![(anchor + 5, anchor)],
            open: true,
        };
        let beacon: [u8; 32] = quil_crypto::porep::derive_storage_beacon(anchor, &[9; 32])
            .try_into()
            .unwrap();
        assert_eq!(
            chained_beacons(&clock, &slot),
            Some(vec![beacon]),
            "FULL-FRAME-READ: a chained frame's beacon read its GLOBAL frame's request bundles"
        );
    }

    /// A seat of `member` on `app` owing GLOBAL the settlement of `epoch`:
    /// its replicas encoded into `replicas`, and one root committed in GLOBAL
    /// frame `frame_number`, chained as GLOBAL chains it, with the beacon of
    /// GLOBAL frame `anchor` whose output is `output`.
    pub(crate) fn settlement_owed(
        replicas: &ReplicaStore,
        member: &[u8; 32],
        app: &[u8; 32],
        epoch: u64,
        frame_number: u64,
        anchor: u64,
        output: &[u8],
    ) -> quil_types::consensus::StorageSeatSlot {
        let crdt = test_crdt();
        for d in 0u8..3 {
            crdt.add_vertex(
                &Location {
                    app_address: *app,
                    data_address: [d; 32],
                },
                &vec![d + 3; 500],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let captured = capture_at(&crdt, app, epoch, &[current_source(&crdt, app, epoch)]).unwrap();
        encode_member(&captured, member, replicas).unwrap();
        let mut leaves = captured.prefixes.clone();
        leaves.sort();
        let mut slot = quil_types::consensus::StorageSeatSlot {
            epoch,
            leaves,
            registered_at: 1,
            sealed_at: Some(2),
            frames: 1,
            accumulator: [0; 32],
            chained: vec![(frame_number, anchor)],
            open: true,
        };
        let rho_n: [u8; 32] = quil_crypto::porep::derive_storage_beacon(anchor, output)
            .try_into()
            .unwrap();
        let root = commitment(replicas, member, app, &slot, frame_number, &rho_n).unwrap();
        slot.accumulator = quil_execution::global_intrinsic::storage_seat::chain(
            [(frame_number, &rho_n[..], &root)].into_iter(),
        );
        slot
    }

    pub(crate) fn test_crdt() -> Arc<HypergraphCrdt> {
        crdt_over(&quil_store::RocksDb::open_in_memory().unwrap())
    }

    fn crdt_over(db: &quil_store::RocksDb) -> Arc<HypergraphCrdt> {
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let crdt = Arc::new(HypergraphCrdt::new(
            store,
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE.to_vec(),
        ));
        crdt.set_unified_tree(true);
        crdt
    }

    fn address(lead: u8, tail: u8) -> [u8; 32] {
        let mut address = [tail; 32];
        address[0] = lead;
        address
    }

    /// A store that says its records lie beside a replica stored whole, as
    /// one table file of it would show, and keeps every key looked up that
    /// would read that replica while the storage jobs hold less than a full
    /// leaf's memory: each iterator's first key, and each key not found.
    pub(crate) struct BesideWhole {
        inner: quil_store::RocksDb,
        unreserved: std::sync::Mutex<Vec<String>>,
    }

    impl BesideWhole {
        pub(crate) fn open() -> (Arc<Self>, ReplicaStore) {
            let db = Arc::new(Self {
                inner: quil_store::RocksDb::open_in_memory().unwrap(),
                unreserved: Default::default(),
            });
            (db.clone(), ReplicaStore::new(db))
        }

        fn looked_up(&self, key: &[u8]) {
            let record = key.first() == Some(&quil_store::encoding::STORAGE_REPLICA);
            let held = crate::storage_jobs::held_bytes();
            if record && held < conversion_bytes(full_leaf_nodes()) {
                let line = format!("{} with {held} bytes held", hex::encode(key));
                self.unreserved.lock().unwrap().push(line);
            }
        }

        /// The lookups made without a full leaf's memory.
        pub(crate) fn unreserved(&self) -> Vec<String> {
            self.unreserved.lock().unwrap().clone()
        }
    }

    impl quil_types::store::KvDb for BesideWhole {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
            let found = quil_types::store::KvDb::get(&self.inner, key)?;
            if found.is_none() {
                self.looked_up(key);
            }
            Ok(found)
        }
        fn set(&self, key: &[u8], value: &[u8]) -> Result<()> {
            quil_types::store::KvDb::set(&self.inner, key, value)
        }
        fn delete(&self, key: &[u8]) -> Result<()> {
            quil_types::store::KvDb::delete(&self.inner, key)
        }
        fn new_batch(&self, indexed: bool) -> Result<Box<dyn quil_types::store::Transaction>> {
            quil_types::store::KvDb::new_batch(&self.inner, indexed)
        }
        fn new_iter(
            &self,
            lower: &[u8],
            upper: &[u8],
        ) -> Result<Box<dyn quil_types::store::Iterator>> {
            self.looked_up(lower);
            quil_types::store::KvDb::new_iter(&self.inner, lower, upper)
        }
        fn holds_file_spanning(&self, _: &[u8], _: &[u8], _: u64) -> Result<bool> {
            Ok(true)
        }
        fn may_hold_key(&self, key: &[u8]) -> Result<bool> {
            quil_types::store::KvDb::may_hold_key(&self.inner, key)
        }
        fn compact(&self, start: &[u8], end: &[u8], parallelize: bool) -> Result<()> {
            quil_types::store::KvDb::compact(&self.inner, start, end, parallelize)
        }
        fn compact_all(&self) -> Result<()> {
            quil_types::store::KvDb::compact_all(&self.inner)
        }
        fn close(&self) -> Result<()> {
            quil_types::store::KvDb::close(&self.inner)
        }
        fn delete_range(&self, start: &[u8], end: &[u8]) -> Result<()> {
            quil_types::store::KvDb::delete_range(&self.inner, start, end)
        }
    }

    /// `app`'s snapshot for `epoch`, of a little data.
    pub(crate) fn small_snapshot(app: &[u8; 32], epoch: u64) -> Captured {
        let crdt = test_crdt();
        crdt.add_vertex(
            &Location {
                app_address: *app,
                data_address: [1; 32],
            },
            &vec![7; 500],
        )
        .unwrap();
        crdt.commit(1).unwrap();
        capture_at(&crdt, app, epoch, &[current_source(&crdt, app, epoch)]).unwrap()
    }

    /// An encode beside a replica stored whole looks its leaf up as stored
    /// before, the epoch it may reuse and the chunks it may share only
    /// within a full leaf's memory: such a lookup may read that replica.
    #[test]
    fn an_encode_looks_nothing_up_beside_a_whole_replica_without_memory() {
        let (app, epoch) = ([0x71u8; 32], 3);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 1));
        let (db, replicas) = BesideWhole::open();
        let captured = small_snapshot(&app, epoch);
        encode_member(&captured, &[0x5E; 32], &replicas).unwrap();
        let unreserved = db.unreserved();
        assert!(
            unreserved.is_empty(),
            "ENCODE-UNRESERVED: an encode looked up {unreserved:?}"
        );
        let leaf = quil_execution::global_intrinsic::leaf_id_bytes(&app, &captured.prefixes[0]);
        assert!(replicas.get_hash_leaf(epoch, &leaf).unwrap().is_some());
    }

    /// Nor does taking a snapshot again whose sources were not recorded.
    #[test]
    fn a_snapshot_taken_again_looks_nothing_up_beside_a_whole_replica_without_memory() {
        let (db, replicas) = BesideWhole::open();
        assert!(captured_for(&test_crdt(), &replicas, &[0x72; 32], 3).is_err());
        let unreserved = db.unreserved();
        assert!(
            unreserved.is_empty(),
            "SOURCES-UNRESERVED: taking a snapshot again looked up {unreserved:?}"
        );
    }

    /// The fewest nodes the one leaf of `captured` can be labelled at.
    fn least_nodes(captured: &Captured) -> u64 {
        assert_eq!(captured.prefixes.len(), 1, "setup: one leaf");
        let size = captured.leaf_size(&captured.prefixes[0]).unwrap();
        quil_crypto::storage_proof::data_node_count(u64::try_from(size).unwrap())
    }

    /// A seat whose one leaf can be labelled by its renewal's grace frame
    /// until GLOBAL reaches frame `late`, a while after the snapshot's.
    struct LateLeaf {
        app: [u8; 32],
        member: [u8; 32],
        epoch: u64,
        crdt: Arc<HypergraphCrdt>,
        source: Source,
        leaf_id: Vec<u8>,
        late: u64,
        grace_frame: u64,
    }

    impl LateLeaf {
        const LANE: &'static [u8] = b"test lane: late leaf";

        /// Replica keys are stable from the epoch before its own on. This
        /// process has seen no GLOBAL frame yet.
        fn new(app: [u8; 32]) -> Self {
            let (member, epoch) = ([0x6F; 32], 6);
            quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
            quil_types::consensus::set_stable_replica_key_epoch_for_thread(Some(epoch - 1));
            // Data enough for an estimate of a second, the least it tells.
            let crdt = test_crdt();
            for d in 0..4u8 {
                crdt.add_vertex(
                    &Location {
                        app_address: app,
                        data_address: address(d, d),
                    },
                    &vec![d; 56 << 10],
                )
                .unwrap();
            }
            crdt.commit(1).unwrap();
            let source = current_source(&crdt, &app, epoch);
            let captured = capture_at(&crdt, &app, epoch, std::slice::from_ref(&source)).unwrap();
            let least = least_nodes(&captured);
            // Frames short enough that the leaf's estimate spans 100 of them.
            let estimate_ms = label_estimate_from(least, 0).as_millis() as u64;
            assert!(estimate_ms > 0, "setup: the leaf's estimate is no time");
            quil_types::consensus::set_frame_time_schedule(vec![(0, estimate_ms / 100 + 1)]);
            let snapshot_frame = quil_types::consensus::storage_snapshot_frame(epoch);
            let grace_frame = snapshot_frame + crate::app_shard_metadata::storage_snapshot_grace();
            let late = (snapshot_frame..grace_frame)
                .find(|&frame| misses_grace(epoch, least, 0, frame).is_some())
                .expect("setup: the leaf misses the grace before it ends");
            assert!(late > snapshot_frame, "setup: late from the start");
            let leaf_id =
                quil_execution::global_intrinsic::leaf_id_bytes(&app, &captured.prefixes[0]);
            Self {
                app,
                member,
                epoch,
                crdt,
                source,
                leaf_id,
                late,
                grace_frame,
            }
        }

        /// Request its snapshot into `replicas` at the frame before `late`,
        /// where it waits for the memory the returned reservation holds.
        fn waits_for_memory(&self, replicas: &ReplicaStore) -> crate::storage_jobs::Reservation {
            note_global_frame(self.late - 1);
            crate::storage_jobs::set_available_for_test(Some(1 << 20));
            let held = crate::storage_jobs::reserve(u64::MAX / 4);
            request_member(
                self.crdt.clone(),
                replicas.clone(),
                self.member.to_vec(),
                Self::LANE,
                self.app.to_vec(),
                self.epoch,
                vec![self.source.clone()],
            );
            assert!(
                crate::storage_jobs::admission().waits_of_for_tests(2) && Self::waits(),
                "setup: the encode waits for memory"
            );
            held
        }

        /// Whether the encode still waits for memory, looked at again since
        /// this call; false once it ended.
        fn waits() -> bool {
            crate::storage_jobs::admission()
                .still_waits_for_tests(&|| crate::storage_jobs::lane_state(Self::LANE).is_none())
        }

        fn given_up(&self) -> bool {
            snapshot_given_up(&self.member, &self.app, self.epoch)
        }

        fn registered(&self, replicas: &ReplicaStore) -> bool {
            let leaf = replicas.get_hash_leaf(self.epoch, &self.leaf_id);
            leaf.unwrap().is_some() && !self.given_up()
        }
    }

    impl Drop for LateLeaf {
        fn drop(&mut self) {
            crate::storage_jobs::set_available_for_test(None);
            quil_types::consensus::set_frame_time_schedule(Vec::new());
            quil_types::consensus::set_stable_replica_key_epoch_for_thread(None);
            quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        }
    }

    /// An encode whose lookup waits for memory beside a replica stored whole
    /// keeps its place until the first frame its leaf can no longer be
    /// labelled by the renewal's grace frame, not one before. From then work
    /// due now asked for later goes first, though larger. Its memory there
    /// and nothing stored found, its seat is given up, warned once.
    #[test]
    fn a_late_encodes_lookup_waits_behind_other_work_due_now() {
        let logs = capture_logs();
        let seat = LateLeaf::new([0x7A; 32]);
        let (_db, replicas) = BesideWhole::open();
        let admission = crate::storage_jobs::admission();
        let held = seat.waits_for_memory(&replicas);
        assert!(
            !admission.waits_behind_due_for_tests(),
            "LOOKUP-EARLY: an encode's lookup gave up its place for memory while its leaf can \
             still be labelled by the grace frame"
        );
        note_global_frame(seat.late);
        // The lookup looks at the frame between passes.
        for _ in 0..20 {
            if !LateLeaf::waits() || admission.waits_behind_due_for_tests() {
                break;
            }
        }
        assert!(
            admission.waits_behind_due_for_tests(),
            "LOOKUP-KEPT-PLACE: an encode's lookup does not wait behind other work due now \
             though its leaf would miss the grace frame"
        );
        let (granted, due) = std::sync::mpsc::channel();
        let asked_later = std::thread::spawn(move || {
            let _ = granted.send(crate::storage_jobs::reserve(u64::MAX / 4 + 1));
        });
        assert!(
            admission.waits_of_for_tests(3),
            "setup: the lookup and the work due now wait"
        );
        drop(held);
        let due = due
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("setup: the work due now never started");
        asked_later.join().unwrap();
        assert!(
            LateLeaf::waits() && !seat.given_up(),
            "LOOKUP-FIRST: a late encode's lookup had its memory before work due now"
        );
        drop(due);
        lanes_end(&[LateLeaf::LANE]);
        assert!(seat.given_up() && !grace_passed(&seat.member, seat.epoch));
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let warned: Vec<_> = logs
            .lines()
            .filter(|line| line.contains("WARN") && line.contains("storage snapshot given up"))
            .collect();
        assert!(
            warned.len() == 1
                && warned[0].contains(&hex::encode(seat.app))
                && warned[0].contains(&format!("frames_left={}", seat.grace_frame - seat.late)),
            "LOOKUP-WARNED: not one warning naming the shard and the frames left: {warned:?}"
        );
        let moved = logs
            .lines()
            .filter(|line| line.contains("lookup gives up its place for memory"));
        assert_eq!(moved.count(), 1, "LOOKUP-MOVED: not logged once");
    }

    /// A leaf unchanged since the last epoch needs no labelling: its seat
    /// registers it again though the lookup's memory came only once the leaf
    /// could no longer be labelled by the grace frame.
    #[test]
    fn an_unchanged_leaf_is_registered_again_however_late_its_lookup_has_memory() {
        let seat = LateLeaf::new([0x7C; 32]);
        let (_db, replicas) = BesideWhole::open();
        let sources = std::slice::from_ref(&seat.source);
        let earlier = capture_at(&seat.crdt, &seat.app, seat.epoch - 1, sources).unwrap();
        encode_member_with(&earlier, &seat.member, &replicas, None).unwrap();
        let held = seat.waits_for_memory(&replicas);
        note_global_frame(seat.late);
        LateLeaf::waits();
        drop(held);
        lanes_end(&[LateLeaf::LANE]);
        assert!(
            seat.registered(&replicas),
            "UNCHANGED-GIVEN-UP: a leaf unchanged since the last epoch was given up as too late \
             to label"
        );
        assert!(outcomes(seat.epoch, &seat.app, LeafWork::LabellingNow).is_empty());
    }

    /// Whether a seat of `app` registers its leaf in `replicas` from labels
    /// finished for the next epoch while its encode waited for memory, the
    /// memory there only once the leaf was too late to label; `waited` looks
    /// at the wait meanwhile.
    fn registers_from_labels_finished_meanwhile(
        app: [u8; 32],
        replicas: &ReplicaStore,
        waited: &dyn Fn(),
    ) -> bool {
        let name = format!("quil-labels-late-{:x}-{}", app[0], std::process::id());
        let dir = std::env::temp_dir().join(name);
        let aside = dir.with_extension("aside");
        for dir in [&dir, &aside] {
            let _ = std::fs::remove_dir_all(dir);
        }
        crate::storage_labels::install_with_space(
            dir.clone(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let seat = LateLeaf::new(app);
        let next = seat.epoch + 1;
        crate::storage_labels::precompute(store, &seat.crdt, &seat.member, &app, next).unwrap();
        let kept = || store.holds(seat.epoch, &seat.member, &seat.leaf_id);
        assert!(kept(), "setup: the epochs do not share their labels");
        std::fs::rename(&dir, &aside).unwrap();
        let held = seat.waits_for_memory(replicas);
        assert!(!kept(), "setup: labels kept before the wait");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::rename(&aside, &dir).unwrap();
        note_global_frame(seat.late);
        LateLeaf::waits();
        waited();
        drop(held);
        lanes_end(&[LateLeaf::LANE]);
        let registered = seat.registered(replicas);
        if registered {
            assert_eq!(
                outcomes(seat.epoch, &app, LeafWork::FromLabelsAhead),
                vec![LeafOutcome::Completed]
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
        registered
    }

    /// Labels finished for the next epoch while an encode's lookup waits
    /// for memory serve its leaf, which then keeps its place.
    #[test]
    fn labels_finished_while_an_encodes_lookup_waits_are_used() {
        let (_db, replicas) = BesideWhole::open();
        let registered = registers_from_labels_finished_meanwhile([0x7D; 32], &replicas, &|| {
            assert!(
                !crate::storage_jobs::admission().waits_behind_due_for_tests(),
                "LOOKUP-LABELS-PLACE: a lookup gave up its place for a leaf whose labels are kept"
            );
        });
        assert!(
            registered,
            "LOOKUP-LABELS-GIVEN-UP: a leaf whose labels were finished while its lookup waited \
             for memory was given up as too late to label"
        );
    }

    /// As [`labels_finished_while_an_encodes_lookup_waits_are_used`], while
    /// the encode waits for its own memory.
    #[test]
    fn labels_finished_while_an_encode_waits_for_memory_are_used() {
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        assert!(
            registers_from_labels_finished_meanwhile([0x7E; 32], &replicas, &|| {}),
            "ENCODE-LABELS-GIVEN-UP: a leaf whose labels were finished while its encode waited \
             for memory was given up as too late to label"
        );
    }

    /// With memory free, an encode beside a replica stored whole keeps a leaf
    /// it stored before a restart, though labelling it again would miss the
    /// renewal's grace frame: nothing is left to label.
    #[test]
    fn a_leaf_stored_before_is_kept_however_late_beside_a_whole_replica() {
        let (app, member, epoch) = ([0x7Bu8; 32], [0x70u8; 32], 6);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let (_db, replicas) = BesideWhole::open();
        // Data enough for an estimate of a second, the least it tells.
        let crdt = test_crdt();
        for d in 0..4u8 {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(d, d),
                },
                &vec![d; 56 << 10],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let source = current_source(&crdt, &app, epoch);
        let captured = capture_at(&crdt, &app, epoch, &[source]).unwrap();
        let snapshot_frame = quil_types::consensus::storage_snapshot_frame(epoch);
        note_global_frame(snapshot_frame);
        encode_member_with(&captured, &member, &replicas, None).unwrap();
        let grace_frame = snapshot_frame + crate::app_shard_metadata::storage_snapshot_grace();
        assert!(
            misses_grace(epoch, least_nodes(&captured), 0, grace_frame).is_some(),
            "setup: a leaf could still be labelled"
        );
        note_global_frame(grace_frame);
        let again = encode_member_with(&captured, &member, &replicas, None);
        assert!(
            again.is_ok() && !snapshot_given_up(&member, &app, epoch),
            "STORED-GIVEN-UP: a leaf already stored was given up as too late to label: {again:?}"
        );
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// A seal's snapshot taken again beside a replica stored whole stops
    /// waiting for memory at the first frame GLOBAL refuses the seal, not
    /// one before: it held the seat's lane until the window of the epoch it
    /// seals closed, two epochs later.
    #[test]
    fn a_seals_snapshot_taken_again_gives_up_memory_as_its_window_closes() {
        let epoch = 1450;
        let until = (epoch + 2) * quil_types::consensus::epoch_length_frames();
        note_global_frame(until - 700);
        let (_db, replicas) = BesideWhole::open();
        crate::storage_jobs::set_available_for_test(Some(1 << 20));
        let held = crate::storage_jobs::reserve(u64::MAX / 4);
        let taken = std::thread::spawn(move || {
            captured_for(&test_crdt(), &replicas, &[0x79; 32], epoch + 2)
                .map(|_| ())
                .map_err(|error| error.to_string())
        });
        let admission = crate::storage_jobs::admission();
        // The memory's holder and the lookup.
        assert!(admission.waits_of_for_tests(2), "setup: the lookup waits");
        let waits = || admission.still_waits_for_tests(&|| taken.is_finished());
        note_global_frame(until - 1);
        assert!(
            waits(),
            "SOURCES-EARLY: a seal's snapshot lookup does not wait for memory at its window's \
             last frame"
        );
        note_global_frame(until);
        assert!(
            !waits(),
            "SOURCES-KEPT-WAITING: a seal's snapshot lookup still waits for memory after its \
             window closed"
        );
        let error = taken.join().unwrap().expect_err("it had no memory");
        assert!(
            crate::storage_epoch_batch::names_window_closed(&error),
            "{error}"
        );
        drop(held);
        crate::storage_jobs::set_available_for_test(None);
    }

    /// The first frame that opens a seat's leaves beside a replica stored
    /// whole, as after a restart, starts the lookup of each: started one a
    /// frame, a seat committed no root for a frame a leaf.
    #[test]
    fn a_frame_starts_the_lookup_of_every_cold_leaf_of_its_seat() {
        use quil_crypto::storage_proof::{MerkleTree, CAP_HEIGHT, NODE_BYTES};
        let (app, epoch) = ([0x76u8; 32], 3);
        let (_db, replicas) = BesideWhole::open();
        let nodes = vec![0u8; 9 * NODE_BYTES];
        let cap = MerkleTree::from_nodes(&nodes).unwrap().cap(CAP_HEIGHT);
        let leaves = vec![vec![0u32], vec![1]];
        let ids: Vec<_> = leaves
            .iter()
            .map(|prefix| quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix))
            .collect();
        for id in &ids {
            replicas
                .put_hash(epoch, id, &nodes, &cap.to_bytes(), &[7; 96])
                .unwrap();
        }
        let slot = quil_types::consensus::StorageSeatSlot {
            epoch,
            leaves,
            registered_at: 1,
            sealed_at: Some(2),
            frames: 1,
            accumulator: [0; 32],
            chained: Vec::new(),
            open: true,
        };
        let root = commitment(&replicas, &[0x60; 32], &app, &slot, 40, &[0x31; 32]);
        assert!(
            matches!(root, Err(QuilError::ExecutionUnavailable(_))),
            "the frame waits for no lookup: {root:?}"
        );
        let limit = std::time::Duration::from_secs(120);
        assert_eq!(
            quil_store::replica_store::wait_for_background_work(limit),
            0
        );
        for (i, id) in ids.iter().enumerate() {
            let found = replicas.try_get_hash_leaf(epoch, id, || None::<()>);
            assert!(
                matches!(found, Ok(Some(_))),
                "LEAF-A-FRAME: the first frame did not start the lookup of leaf {i}: {:?}",
                found.err()
            );
        }
    }

    /// A leaf's lookup that waits for memory does not keep its store open:
    /// a worker that stopped closes it, however long the wait.
    #[test]
    fn a_leaf_lookup_waiting_for_memory_keeps_no_store_open() {
        let (app, epoch, prefix) = ([0x77u8; 32], 3, vec![0u32]);
        let (db, replicas) = BesideWhole::open();
        crate::storage_jobs::set_available_for_test(Some(1 << 20));
        let held = crate::storage_jobs::reserve(u64::MAX / 4);
        let id = quil_execution::global_intrinsic::leaf_id_bytes(&app, &prefix);
        let memory = lookup_memory(&replicas, &app, epoch, &prefix);
        let looked = replicas.try_get_hash_leaf(epoch, &id, memory);
        assert!(
            matches!(looked, Err(QuilError::ExecutionUnavailable(_))),
            "the lookup is waited for in the background"
        );
        // The memory's holder and the lookup.
        assert!(
            crate::storage_jobs::admission().waits_of_for_tests(2),
            "setup: the lookup waits for memory"
        );
        let open = Arc::downgrade(&db);
        drop((db, replicas));
        assert_eq!(
            open.strong_count(),
            0,
            "LOOKUP-OPEN: a lookup waiting for memory keeps its store open"
        );
        drop(held);
        crate::storage_jobs::set_available_for_test(None);
        let limit = std::time::Duration::from_secs(120);
        assert_eq!(
            quil_store::replica_store::wait_for_background_work(limit),
            0
        );
    }

    /// Nor does a settlement of a leaf that is not stored, whether it looks
    /// it up to note its sector or to open it.
    #[test]
    fn a_settlement_looks_nothing_up_beside_a_whole_replica_without_memory() {
        let epoch = 3;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 1));
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install(dir.path().join("labels"));
        let (db, replicas) = BesideWhole::open();
        let slot = quil_types::consensus::StorageSeatSlot {
            epoch,
            leaves: vec![vec![0]],
            registered_at: 1,
            sealed_at: Some(2),
            frames: 1,
            accumulator: [0; 32],
            chained: vec![(40, 331)],
            open: true,
        };
        let settled = prepare_member_seat(
            &replicas,
            &[0x5F; 32],
            &[0x73; 32],
            epoch,
            None,
            Some((&slot, &[[0x31; 32]])),
        );
        let Err(error) = settled else {
            panic!("a leaf that is not stored was settled");
        };
        assert!(is_missing_replica(&error), "SETTLE-REACHED: {error}");
        let unreserved = db.unreserved();
        assert!(
            unreserved.is_empty(),
            "SETTLE-UNRESERVED: a settlement looked up {unreserved:?}"
        );
    }

    /// The whole shard's data is read at the roots GLOBAL recorded, even
    /// after the state has moved on, and holds every address — the KZG leaf
    /// data held only those starting with bits `00`.
    #[test]
    fn a_snapshot_is_read_at_its_roots_after_the_state_moved_on_and_holds_every_address() {
        let crdt = test_crdt();
        let app = [0x3Au8; 32];
        for (i, lead) in [0x00u8, 0x40, 0x80, 0xC0].into_iter().enumerate() {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(lead, 1),
                },
                &vec![i as u8 + 1; 200],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let source = current_source(&crdt, &app, 5);
        let before = capture_at(&crdt, &app, 5, std::slice::from_ref(&source)).unwrap();
        assert_eq!(before.prefixes, vec![leaf_prefix(&[])]);
        let data = before.leaf_data(&before.prefixes[0]).unwrap();
        let adds = before.entries(&before.prefixes[0]).unwrap();
        assert_eq!(adds.len(), 4, "every address, not a quarter of them");
        assert!(
            adds.windows(2)
                .all(|pair| pair[0].address < pair[1].address),
            "ascending"
        );

        crdt.add_vertex(
            &Location {
                app_address: app,
                data_address: address(0x41, 2),
            },
            &[9; 64],
        )
        .unwrap();
        crdt.remove_vertex(&Location {
            app_address: app,
            data_address: address(0x80, 1),
        })
        .unwrap();
        crdt.commit(2).unwrap();
        let after = capture_at(&crdt, &app, 5, std::slice::from_ref(&source)).unwrap();
        assert_eq!(
            after.leaf_data(&after.prefixes[0]).unwrap(),
            data,
            "read at the recorded roots"
        );
        let now = capture_at(&crdt, &app, 5, &[current_source(&crdt, &app, 5)]).unwrap();
        assert_ne!(now.leaf_data(&now.prefixes[0]).unwrap(), data);
        assert_eq!(
            now.entries(&now.prefixes[0]).unwrap().len(),
            5,
            "a removed vertex stays in its adds tree"
        );
    }

    /// A shard a split creates reads its parent's snapshot under its own
    /// bits; one a merge creates reads each source at its own roots.
    #[test]
    fn a_split_child_reads_its_parent_and_a_merge_reads_each_source_at_its_roots() {
        let crdt = test_crdt();
        let app = [0x3Bu8; 32];
        let filter = |bits: &[bool]| quil_forest::encode_shard_bit_path(&app, bits);
        for (i, lead) in [0x80u8, 0xA0, 0xC0, 0xE0, 0x10].into_iter().enumerate() {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(lead, 3),
                },
                &vec![i as u8 + 1; 150],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let parent = current_source(&crdt, &filter(&[true]), 6);
        let left = capture_at(
            &crdt,
            &filter(&[true, false]),
            6,
            std::slice::from_ref(&parent),
        )
        .unwrap();
        let keys: Vec<u8> = left
            .entries(&left.prefixes[0])
            .unwrap()
            .iter()
            .map(|entry| entry.address[0])
            .collect();
        assert_eq!(keys, vec![0x80, 0xA0], "only the child's addresses");

        // Merge: each child's snapshot recorded at a different version.
        let first = current_source(&crdt, &filter(&[true, false]), 6);
        crdt.add_vertex(
            &Location {
                app_address: app,
                data_address: address(0x90, 4),
            },
            &[7; 80],
        )
        .unwrap();
        crdt.add_vertex(
            &Location {
                app_address: app,
                data_address: address(0xF0, 4),
            },
            &[7; 80],
        )
        .unwrap();
        crdt.commit(2).unwrap();
        let second = current_source(&crdt, &filter(&[true, true]), 6);
        let merged = capture_at(&crdt, &filter(&[true]), 6, &[first, second]).unwrap();
        let keys: Vec<u8> = merged
            .entries(&merged.prefixes[0])
            .unwrap()
            .iter()
            .map(|entry| entry.address[0])
            .collect();
        assert_eq!(
            keys,
            vec![0x80, 0xA0, 0xC0, 0xE0, 0xF0],
            "the left at its roots, the right at its own"
        );
        assert!(
            capture_at(
                &crdt,
                &filter(&[true]),
                6,
                &[current_source(&crdt, &filter(&[false]), 6)]
            )
            .is_err(),
            "a source outside the shard"
        );
    }

    /// A shard larger than a leaf splits by bits until each leaf fits, and
    /// the leaves together hold every entry once.
    #[test]
    fn a_large_shard_splits_into_leaves_that_hold_every_entry_once() {
        let crdt = test_crdt();
        let app = [0x3Cu8; 32];
        for lead in 0u8..32 {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(lead * 8, 5),
                },
                &vec![lead; 300],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let mut captured = capture_at(&crdt, &app, 3, &[current_source(&crdt, &app, 3)]).unwrap();
        let whole = captured.size(&[]).unwrap();
        captured.prefixes = captured
            .partition(leaves::LeafCaps::bytes(whole / 5))
            .unwrap()
            .iter()
            .map(|relative| leaf_prefix(relative))
            .collect();
        assert!(
            captured.prefixes.len() >= 5,
            "{} leaves",
            captured.prefixes.len()
        );
        let mut keys = Vec::new();
        for prefix in &captured.prefixes {
            let relative = quil_forest::shard_bit_path_from_prefix(prefix).unwrap();
            assert!(captured.size(&relative).unwrap() <= whole / 5);
            keys.extend(
                captured
                    .entries(prefix)
                    .unwrap()
                    .into_iter()
                    .map(|entry| entry.address),
            );
        }
        keys.sort();
        let before = keys.len();
        keys.dedup();
        assert_eq!((before, keys.len()), (32, 32));
    }

    /// What the remote does when asked for a source.
    #[derive(Clone)]
    enum Remote {
        /// Syncs it from this holder.
        Holds(Arc<HypergraphCrdt>),
        Fails,
        /// Does not answer until told otherwise.
        Silent,
    }

    /// Each filter's remote, and how often it was asked.
    #[derive(Default)]
    struct Remotes {
        of: std::sync::Mutex<std::collections::HashMap<Vec<u8>, (Remote, u64)>>,
        /// The downloads under way or whose synced source is held, by filter,
        /// and how many ended.
        live: std::sync::Mutex<std::collections::HashMap<Vec<u8>, (usize, usize)>>,
        /// Each download asked for, by filter.
        asked_by: std::sync::Mutex<Vec<(Vec<u8>, Arc<SourceDownload>)>>,
        changed: std::sync::Condvar,
    }

    /// Held by a download and by what it synced, as its scratch store is.
    struct Scratch(Vec<u8>);

    impl Drop for Scratch {
        fn drop(&mut self) {
            remotes().live.lock().unwrap().get_mut(&self.0).unwrap().0 -= 1;
        }
    }

    fn remotes() -> &'static Remotes {
        static REMOTES: std::sync::OnceLock<Remotes> = std::sync::OnceLock::new();
        REMOTES.get_or_init(Default::default)
    }

    impl Remotes {
        fn ask(&self, filter: &[u8], download: &Arc<SourceDownload>) -> Result<Synced> {
            let asked_by = (filter.to_vec(), download.clone());
            self.asked_by.lock().unwrap().push(asked_by);
            let scratch = Scratch(filter.to_vec());
            let live = |of: fn(&mut (usize, usize)) -> &mut usize| {
                let mut live = self.live.lock().unwrap();
                *of(live.entry(filter.to_vec()).or_default()) += 1;
            };
            live(|(held, _)| held);
            let synced = self.answer(filter, download, scratch);
            live(|(_, ended)| ended);
            synced
        }

        fn answer(
            &self,
            filter: &[u8],
            download: &SourceDownload,
            scratch: Scratch,
        ) -> Result<Synced> {
            let none = || QuilError::ExecutionUnavailable("no holder".into());
            let mut of = self.of.lock().unwrap();
            of.get_mut(filter).ok_or_else(none)?.1 += 1;
            self.changed.notify_all();
            loop {
                match of.get(filter).map(|(remote, _)| remote.clone()) {
                    Some(Remote::Holds(crdt)) => {
                        return Ok(Synced {
                            crdt,
                            keep: Box::new(scratch),
                        })
                    }
                    Some(Remote::Silent) if download.unwanted().is_cancelled() => {
                        return Err(none())
                    }
                    Some(Remote::Silent) => {
                        let look = std::time::Duration::from_millis(20);
                        of = self.changed.wait_timeout(of, look).unwrap().0;
                    }
                    Some(Remote::Fails) | None => return Err(none()),
                }
            }
        }

        fn asked(&self, filter: &[u8]) -> u64 {
            self.of.lock().unwrap().get(filter).map_or(0, |(_, n)| *n)
        }

        /// Returns once `filter`'s remote was asked `times`.
        fn wait_asked(&self, filter: &[u8], times: u64) {
            let mut of = self.of.lock().unwrap();
            while of.get(filter).map_or(0, |(_, n)| *n) < times {
                of = self.changed.wait(of).unwrap();
            }
        }

        /// The scratch stores of `filter` there are, and its downloads that
        /// ended.
        fn scratch(&self, filter: &[u8]) -> (usize, usize) {
            let live = self.live.lock().unwrap();
            live.get(filter).copied().unwrap_or_default()
        }

        /// Have `filter`'s first download seem to run for `ran` and to have
        /// received nothing for `quiet`.
        fn set_clock(&self, filter: &[u8], ran: std::time::Duration, quiet: std::time::Duration) {
            let asked_by = self.asked_by.lock().unwrap();
            let (_, download) = asked_by.iter().find(|(of, _)| of == filter).unwrap();
            download.set_clock(ran, quiet);
        }

        /// Whether `filter`'s scratch stores and ended downloads come to be
        /// as `is` has them.
        fn comes_to(&self, filter: &[u8], is: impl Fn((usize, usize)) -> bool) -> bool {
            let started = std::time::Instant::now();
            while !is(self.scratch(filter)) {
                if started.elapsed() > HANGS {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            true
        }
    }

    /// Have the remote answer as `remote` says when asked for `filter`.
    fn remote_of(filter: &[u8], remote: Remote) {
        let mut of = remotes().of.lock().unwrap();
        of.entry(filter.to_vec()).or_insert((Remote::Fails, 0)).0 = remote;
        remotes().changed.notify_all();
        drop(of);
        install_remote(Arc::new(
            |filter: &[u8], _: &[u8; 32], _: &[bool], _: &[[u8; 32]; 4], download: &Arc<_>| {
                remotes().ask(filter, download)
            },
        ));
    }

    /// Have the remote sync the sources of `filter` from `holder`.
    fn held_remotely(filter: &[u8], holder: &Arc<HypergraphCrdt>) {
        remote_of(filter, Remote::Holds(holder.clone()));
    }

    type SealRead = std::sync::mpsc::Receiver<Result<Arc<Captured>>>;

    /// Several of a waiting read's looks at the window.
    const STILL_WAITS: std::time::Duration = std::time::Duration::from_secs(1);

    /// Far above what a read that ends takes: only one that hangs reaches it.
    const HANGS: std::time::Duration = std::time::Duration::from_secs(120);

    /// An app whose snapshot at frame 2 another node holds. This node's store
    /// holds it too, and a changed vertex since. The snapshot's root is newer
    /// than the nodes over that vertex, so a prune can stop between them.
    struct HeldElsewhere {
        app: [u8; 32],
        db: quil_store::RocksDb,
        holder: Arc<HypergraphCrdt>,
        crdt: Arc<HypergraphCrdt>,
        source: Source,
        expected: Captured,
    }

    impl HeldElsewhere {
        const EPOCH: u64 = 4;

        fn new(app: [u8; 32]) -> Self {
            let db = quil_store::RocksDb::open_in_memory().unwrap();
            let (holder, crdt) = (test_crdt(), crdt_over(&db));
            let vertex = |lead| Location {
                app_address: app,
                data_address: address(lead, 6),
            };
            for store in [&holder, &crdt] {
                for (frame, leads) in [(1, &[0x01, 0x02, 0x55][..]), (2, &[0xAA])] {
                    for &lead in leads {
                        store.add_vertex(&vertex(lead), &[lead; 120]).unwrap();
                    }
                    store.commit(frame).unwrap();
                }
            }
            let source = current_source(&holder, &app, Self::EPOCH);
            assert_eq!(source, current_source(&crdt, &app, Self::EPOCH));
            held_remotely(&app, &holder);
            crdt.add_vertex(&vertex(0x01), &[7; 120]).unwrap();
            crdt.commit(3).unwrap();
            let expected =
                capture_at(&holder, &app, Self::EPOCH, std::slice::from_ref(&source)).unwrap();
            Self {
                app,
                db,
                holder,
                crdt,
                source,
                expected,
            }
        }

        fn capture(&self) -> Result<Captured> {
            capture_at(
                &self.crdt,
                &self.app,
                Self::EPOCH,
                std::slice::from_ref(&self.source),
            )
        }

        /// Replicas with the source recorded, as its registration leaves it.
        fn recorded(&self) -> ReplicaStore {
            let replicas =
                ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
            let plan = quil_execution::global_intrinsic::storage_snapshot::encode_plan(&[(
                self.app.to_vec(),
                vec![self.source.clone()],
            )]);
            replicas
                .put_snapshot_sources(Self::EPOCH, &self.app, &plan)
                .unwrap();
            replicas
        }

        /// A seal's read of its snapshot, on a thread of its own.
        fn seal_reads(&self, replicas: &ReplicaStore) -> SealRead {
            let (crdt, replicas, app) = (self.crdt.clone(), replicas.clone(), self.app);
            let (ended, read) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = ended.send(captured_for(&crdt, &replicas, &app, Self::EPOCH));
            });
            read
        }

        /// Prune the first `records` stale records of the added vertices, and
        /// return how many there were.
        fn prune(&self, records: usize) -> usize {
            let (head, _) = self.crdt.serve_forest_head(&self.app, 0).unwrap();
            quil_forest::Forest::with_namespace(self.db.inner(), quil_store::FOREST_NAMESPACE)
                .prune_shard_phase_batch(
                    &self.app,
                    quil_forest::PHASES[0],
                    head,
                    None,
                    records,
                    &|| false,
                )
                .unwrap()
                .0
        }

        /// Empty the store's tree, as a rewind to a state without data does.
        fn empty(&self) {
            self.crdt
                .rewind_app_shard(&self.app, &[[0; 32]; 4])
                .unwrap();
            assert!(!self.rooted(), "premise: emptied");
        }

        /// Empty the store's tree and write another state to it, past the
        /// versions it had.
        fn write_anew(&self) {
            self.empty();
            for frame in 4..12 {
                let vertex = Location {
                    app_address: self.app,
                    data_address: address(frame as u8, 6),
                };
                self.crdt.add_vertex(&vertex, &[9; 120]).unwrap();
                self.crdt.commit(frame).unwrap();
            }
            assert!(!self.rooted(), "premise: another state");
        }

        /// Whether the store still has the source's roots.
        fn rooted(&self) -> bool {
            let roots = &self.source.snapshot.roots;
            self.crdt.snapshot_versions(&self.app, &[], roots).is_some()
        }

        /// What of `captured` is not the source's: its leaves, their data, or
        /// a proof of one of them.
        fn fault(&self, captured: &Captured) -> Option<String> {
            if captured.prefixes != self.expected.prefixes {
                return Some("other leaves".into());
            }
            for prefix in &captured.prefixes {
                let entries = match captured.entries(prefix) {
                    Ok(entries) => entries,
                    Err(error) => return Some(error.to_string()),
                };
                if captured.leaf_data(prefix).ok() != self.expected.leaf_data(prefix).ok() {
                    return Some("other data".into());
                }
                for entry in entries {
                    if let Err(error) = captured.proof(entry.phase, &entry.address) {
                        return Some(error.to_string());
                    }
                }
            }
            None
        }
    }

    /// A prune that stopped can leave a source's root without a node under
    /// it, or without a blob. The source is then not held here, and is synced
    /// from a node that holds it.
    #[test]
    fn a_source_pruned_in_part_is_synced_from_a_node_that_retains_it() {
        let mut cut = 0;
        for records in 1.. {
            let node = HeldElsewhere::new([0x3E; 32]);
            let here = node.capture().unwrap();
            assert!(here.sources[0].synced.is_none(), "SYNCED-WHILE-HELD");
            if node.prune(records) < records {
                break;
            }
            if !node.rooted() {
                continue;
            }
            cut += 1;
            let captured = node.capture().unwrap();
            assert_eq!(
                node.fault(&captured),
                None,
                "PRUNED-IN-PART-READ-HERE: {records} records"
            );
        }
        assert!(cut > 0, "premise: a rooted source, a node under it gone");

        // A pass removes the blobs first, and here gets no further.
        let node = HeldElsewhere::new([0x3E; 32]);
        let policy = quil_hypergraph::RetentionPolicy {
            retain_frames: 0,
            max_node_deletes: Some(0),
            max_value_deletes: Some(0),
            ..quil_hypergraph::RetentionPolicy::for_archive(false)
        };
        node.crdt
            .prune_retaining_policy(&policy, &mut |_| {})
            .unwrap();
        assert!(node.rooted(), "premise: the nodes are held");
        let here = SourceAt {
            crdt: node.crdt.clone(),
            bits: Vec::new(),
            roots: node.source.snapshot.roots,
            versions: node
                .crdt
                .snapshot_versions(&node.app, &[], &node.source.snapshot.roots)
                .unwrap(),
            synced: None,
        };
        let version = here.versions[0].unwrap();
        let entries = here
            .crdt
            .unified_phase_entries_at(&node.app, 0, version, &[]);
        assert!(entries.is_err(), "premise: a blob is pruned");
        let captured = node.capture().unwrap();
        assert_eq!(
            node.fault(&captured),
            None,
            "PRUNED-IN-PART-READ-HERE: blobs"
        );
    }

    /// The snapshot a seal reads was kept when its registration was encoded.
    /// Once retention removed a part of it, it is synced again.
    #[test]
    fn a_kept_snapshot_pruned_since_is_synced_from_a_node_that_retains_it() {
        let node = HeldElsewhere::new([0x3F; 32]);
        let epoch = HeldElsewhere::EPOCH;
        let replicas = node.recorded();
        let taken = || captured_for(&node.crdt, &replicas, &node.app, epoch).unwrap();
        let first = taken();
        assert!(Arc::ptr_eq(&first, &taken()), "a whole one is kept");
        // The first record is the root of frame 1.
        assert!(node.prune(2) == 2 && node.rooted(), "premise: cut");
        assert!(node.fault(&first).is_some(), "premise: read from here");
        assert_eq!(node.fault(&taken()), None, "KEPT-PRUNED");
    }

    /// A restore that empties the shard removes the snapshot kept of it, which
    /// is then synced from a node that holds it.
    #[test]
    fn a_kept_snapshot_of_an_emptied_shard_is_synced_from_a_node_that_retains_it() {
        let node = HeldElsewhere::new([0x50; 32]);
        let replicas = node.recorded();
        let taken = || captured_for(&node.crdt, &replicas, &node.app, HeldElsewhere::EPOCH);
        let first = taken().unwrap();
        node.empty();
        assert!(node.fault(&first).is_some(), "premise: read from here");
        assert_eq!(node.fault(&taken().unwrap()), None, "KEPT-EMPTIED");
        assert_eq!(node.fault(&node.capture().unwrap()), None, "TAKEN-EMPTIED");
    }

    /// An emptied shard counts its versions anew, and what is written to it
    /// then has the versions of the kept snapshot. That one is neither read
    /// there nor returned where no other node gives it: the seal would prove
    /// another state's data.
    #[test]
    fn a_kept_snapshot_is_not_read_from_a_shard_emptied_and_written_anew() {
        let node = HeldElsewhere::new([0x51; 32]);
        let replicas = node.recorded();
        let taken = || captured_for(&node.crdt, &replicas, &node.app, HeldElsewhere::EPOCH);
        let first = taken().unwrap();
        let version = first.sources[0].versions[0].unwrap();
        node.write_anew();
        let (head, _) = node.crdt.serve_forest_head(&node.app, 0).unwrap();
        assert!(head > version, "premise: its version is written anew");
        assert!(!first.pruned(), "premise: whole, of another state");
        remote_of(&node.app, Remote::Fails);
        assert!(taken().is_err(), "REPLACED-RETURNED");
        held_remotely(&node.app, &node.holder);
        assert_eq!(node.fault(&taken().unwrap()), None, "REPLACED-READ-HERE");
    }

    /// Another state can also come while the download of a kept snapshot
    /// pruned in part is waited for. Where that download then fails, its error
    /// is the seal's: the kept snapshot was checked before the wait only, and
    /// was returned with the other state's data.
    #[test]
    fn a_kept_snapshot_is_not_returned_once_replaced_during_its_download() {
        let node = HeldElsewhere::new([0x54; 32]);
        let replicas = node.recorded();
        let kept = captured_for(&node.crdt, &replicas, &node.app, HeldElsewhere::EPOCH).unwrap();
        assert!(node.prune(2) == 2 && kept.pruned(), "premise: cut");
        remote_of(&node.app, Remote::Silent);
        let read = node.seal_reads(&replicas);
        remotes().wait_asked(&node.app, 1);
        node.write_anew();
        let fault = node.fault(&kept);
        assert_eq!(fault.as_deref(), Some("other data"), "premise: replaced");
        remote_of(&node.app, Remote::Fails);
        let read = read.recv_timeout(HANGS).unwrap();
        assert!(read.is_err(), "REPLACED-IN-WAIT-RETURNED");
    }

    /// Of a merge's sources one can be held here while another is waited for.
    /// Where this store takes another state meanwhile, the snapshot is not
    /// taken: the held source was checked before the wait only.
    #[test]
    fn a_source_read_here_is_checked_again_after_another_is_waited_for() {
        let node = HeldElsewhere::new([0x55; 32]);
        let filter = |bit| quil_forest::encode_shard_bit_path(&node.app, &[bit]);
        let other = test_crdt();
        let vertex = Location {
            app_address: node.app,
            data_address: address(0xAB, 6),
        };
        other.add_vertex(&vertex, &[5; 120]).unwrap();
        other.commit(1).unwrap();
        let epoch = HeldElsewhere::EPOCH;
        let here = current_source(&node.holder, &filter(false), epoch);
        let sources = [here, current_source(&other, &filter(true), epoch)];
        let (crdt, app) = (node.crdt.clone(), node.app);
        let take = move || capture_at(&crdt, &app, epoch, &sources);
        held_remotely(&filter(true), &other);
        let whole = take().unwrap();
        let synced = [0, 1].map(|source: usize| whole.sources[source].synced.is_some());
        assert_eq!(synced, [false, true], "premise: one held, one not");
        let data = || whole.leaf_data(&whole.prefixes[0]).unwrap();
        let before = data();

        remote_of(&filter(true), Remote::Silent);
        let taken = std::thread::spawn(take);
        remotes().wait_asked(&filter(true), 2);
        node.write_anew();
        assert!(data() != before, "premise: another state at its version");
        held_remotely(&filter(true), &other);
        assert!(taken.join().unwrap().is_err(), "SOURCE-REPLACED-READ-HERE");
    }

    /// While an install of the shard is unfinished, its snapshot is taken from
    /// this store, and a kept one returned, as long as its version is held: the
    /// install writes later versions. Once it is not, it is synced into a store
    /// of its own, and the shard stays listed as partly installed.
    #[test]
    fn a_snapshot_is_read_beside_an_unfinished_install_of_its_shard() {
        let node = HeldElsewhere::new([0x52; 32]);
        let replicas = node.recorded();
        let taken =
            || captured_for(&node.crdt, &replicas, &node.app, HeldElsewhere::EPOCH).unwrap();
        let first = taken();
        let nothing = quil_forest::Forest::in_memory();
        let mut plan = node
            .crdt
            .prepare_phase_sync(
                &nothing.shard_phase_reader(&node.app, quil_forest::PHASES[0]),
                0,
                &node.app,
                0,
                &[],
                Some(quil_forest::SubtreeSyncAnchor::SubtreeRoot([0; 32])),
                Some(&vec![vec![0; 32]; 4]),
            )
            .unwrap();
        plan.part_of_install();
        node.crdt.apply_sync_chunk(&mut plan, &[vec![]]).unwrap();
        let listed = || node.crdt.sync_incomplete(&node.app, &[]).unwrap();
        assert!(listed() && !plan.remaining().is_empty(), "premise: midway");

        assert!(Arc::ptr_eq(&first, &taken()), "LISTED-KEPT-DROPPED");
        let here = node.capture().unwrap();
        assert!(here.sources[0].synced.is_none(), "LISTED-NOT-READ-HERE");
        assert_eq!(node.fault(&here), None, "LISTED-MIXED");

        node.prune(1024);
        assert!(!node.rooted(), "premise: pruned");
        assert_eq!(node.fault(&taken()), None, "LISTED-NOT-SYNCED");
        assert!(listed(), "LISTED-SETTLED: by a snapshot's download");
    }

    /// While the node asked for a pruned snapshot does not answer, its seal
    /// gets the kept one as its window nears its end, not before: a seal that
    /// does not read the missing part is then still proved in time. The
    /// download goes on, and the next read takes it up.
    #[test]
    fn a_kept_snapshot_is_returned_near_its_windows_end_while_its_download_goes_on() {
        let node = HeldElsewhere::new([0x41; 32]);
        let replicas = node.recorded();
        let kept = captured_for(&node.crdt, &replicas, &node.app, HeldElsewhere::EPOCH).unwrap();
        assert!(node.prune(2) == 2 && kept.pruned(), "premise: cut");
        remote_of(&node.app, Remote::Silent);
        let near = settlement_near_from(HeldElsewhere::EPOCH - 2);
        note_global_frame(near - 1);
        let read = node.seal_reads(&replicas);
        remotes().wait_asked(&node.app, 1);
        assert!(
            read.recv_timeout(STILL_WAITS).is_err(),
            "KEPT-EARLY: the download has until the window is near its end"
        );
        note_global_frame(near);
        let returned = read
            .recv_timeout(HANGS)
            .expect("KEPT-WITHHELD: the seal still waits for a node that does not answer")
            .unwrap();
        assert!(Arc::ptr_eq(&returned, &kept), "the kept one is returned");

        // A read waits for the download one look at most now: read until it
        // has ended.
        held_remotely(&node.app, &node.holder);
        let taken = (0..480).find_map(|_| {
            let read = node.seal_reads(&replicas);
            let taken = read.recv_timeout(HANGS).unwrap().unwrap();
            (!Arc::ptr_eq(&taken, &kept)).then_some(taken)
        });
        let taken = taken.expect("DOWNLOAD-LOST: no later read has the synced snapshot");
        assert_eq!(node.fault(&taken), None);
        assert_eq!(
            remotes().asked(&node.app),
            1,
            "DOWNLOAD-REPEATED: the later read starts another"
        );
    }

    /// Where the node asked fails, the kept snapshot is returned at once, and
    /// the next read asks again.
    #[test]
    fn a_kept_snapshot_is_returned_when_its_download_fails_and_asked_for_again() {
        let node = HeldElsewhere::new([0x42; 32]);
        let replicas = node.recorded();
        let read = || captured_for(&node.crdt, &replicas, &node.app, HeldElsewhere::EPOCH);
        let kept = read().unwrap();
        assert!(node.prune(2) == 2 && kept.pruned(), "premise: cut");
        remote_of(&node.app, Remote::Fails);
        let returned = read().expect("FAILED-NOT-KEPT: a failed download fails the seal");
        assert!(Arc::ptr_eq(&returned, &kept), "the kept one is returned");
        assert_eq!(remotes().asked(&node.app), 1);
        held_remotely(&node.app, &node.holder);
        assert_eq!(
            node.fault(&read().unwrap()),
            None,
            "FAILED-NOT-ASKED-AGAIN: the missing part is still read here"
        );
        assert_eq!(remotes().asked(&node.app), 2);
    }

    /// A seal without a kept snapshot, as after a restart, waits for a node
    /// that does not answer until its window closes, and then ends: it held
    /// its seat's lane for as long as that node stayed silent.
    #[test]
    fn a_seal_without_a_kept_snapshot_stops_waiting_as_its_window_closes() {
        let node = HeldElsewhere::new([0x43; 32]);
        let replicas = node.recorded();
        assert_eq!(node.prune(2), 2, "premise: cut");
        remote_of(&node.app, Remote::Silent);
        let (_, until) = quil_execution::global_intrinsic::storage_seat::settlement_window(
            HeldElsewhere::EPOCH - 2,
        );
        note_global_frame(until - 1);
        let read = node.seal_reads(&replicas);
        remotes().wait_asked(&node.app, 1);
        assert!(
            read.recv_timeout(STILL_WAITS).is_err(),
            "UNKEPT-EARLY: the window is still open"
        );
        note_global_frame(until);
        let error = read
            .recv_timeout(HANGS)
            .expect("UNKEPT-WAITS: the seal still waits after its window closed")
            .map(|_| ())
            .expect_err("nothing was synced")
            .to_string();
        assert!(
            crate::storage_epoch_batch::names_window_closed(&error),
            "{error}"
        );
    }

    /// A seat's registration waits for a node that does not answer until its
    /// renewal's grace frame, told by its renewal or, for a seat that renews no
    /// more, by GLOBAL, and then ends: it held its lane for as long as that node
    /// stayed silent.
    #[test]
    fn a_registration_stops_waiting_for_its_download_at_the_grace_frame() {
        let epoch = HeldElsewhere::EPOCH;
        let grace_frame = crate::app_shard_metadata::renewal_grace_frame(epoch);
        note_global_frame(grace_frame - 1);
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let waiting = |lead: u8| {
            let node = HeldElsewhere::new([lead; 32]);
            assert_eq!(node.prune(2), 2, "premise: cut");
            remote_of(&node.app, Remote::Silent);
            request_member(
                node.crdt.clone(),
                replicas.clone(),
                vec![lead; 32],
                &[lead],
                node.app.to_vec(),
                epoch,
                vec![node.source.clone()],
            );
            remotes().wait_asked(&node.app, 1);
            assert!(
                !crate::storage_jobs::wait_lane_idle(&[lead], STILL_WAITS),
                "REGISTRATION-EARLY: the grace frame has not passed"
            );
        };
        let ends = |lead: u8| crate::storage_jobs::wait_lane_idle(&[lead], HANGS);
        waiting(0x44);
        waiting(0x45);
        note_grace_passed(&[0x44; 32], epoch);
        assert!(ends(0x44), "REGISTRATION-WAITS: its renewal went without");
        assert!(
            crate::storage_jobs::lane_state(&[0x45]).is_some(),
            "REGISTRATION-EARLY: another member's renewal"
        );
        note_global_frame(grace_frame);
        assert!(ends(0x45), "REGISTRATION-WAITS: GLOBAL passed the frame");
    }

    /// Have `lead`'s seat ask a node that does not answer for its snapshot
    /// while its registration waits for it, in the lane `lead`.
    fn registers(lead: u8) -> HeldElsewhere {
        let node = HeldElsewhere::new([lead; 32]);
        assert_eq!(node.prune(2), 2, "premise: cut");
        remote_of(&node.app, Remote::Silent);
        request_member(
            node.crdt.clone(),
            ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap())),
            vec![lead; 32],
            &[lead],
            node.app.to_vec(),
            HeldElsewhere::EPOCH,
            vec![node.source.clone()],
        );
        remotes().wait_asked(&node.app, 1);
        node
    }

    /// Whether a snapshot job failed and is to be tried again.
    pub(crate) fn a_job_is_retried() -> bool {
        let jobs = job_states().lock().unwrap();
        jobs.values().any(|job| job.failed.is_some())
    }

    /// A seat no longer bound notes no grace of its own: as GLOBAL reaches
    /// its renewal's grace frame its snapshot's wait ends as a bound seat's
    /// does, and it is asked for no more. It failed instead, and was tried
    /// again every minute while it was still asked for.
    #[test]
    fn a_seat_no_longer_bound_is_not_tried_again_past_the_grace_frame() {
        let epoch = HeldElsewhere::EPOCH;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch));
        let grace_frame = crate::app_shard_metadata::renewal_grace_frame(epoch);
        note_global_frame(grace_frame - 1);
        let (member, lane) = ([0x4c; 32], [0x4c]);
        let node = registers(0x4c);
        note_global_frame(grace_frame);
        assert!(crate::storage_jobs::wait_lane_idle(&lane, HANGS));
        assert!(!a_job_is_retried(), "TRIED-AGAIN");

        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let ask = || {
            crate::app_shard_metadata::request_storage_snapshots(
                &node.crdt,
                &replicas,
                &[node.app.to_vec()],
                &member,
                epoch,
                &[(node.app.to_vec(), vec![node.source.clone()])],
            )
        };
        // Until it is read that the seat stored nothing.
        let started = std::time::Instant::now();
        while let Err(error) = ask() {
            assert!(started.elapsed() < HANGS, "{error}");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(
            crate::storage_jobs::lane_state(&node.app),
            None,
            "ASKED-AGAIN"
        );
        assert!(!grace_passed(&member, epoch), "only its seat is noted");
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// As an epoch begins, the downloads left of its snapshot end and what
    /// they synced is removed, though no snapshot is kept anew: each epoch's
    /// stayed until a restart where no download ended in time. One a seal
    /// stops waiting for at that frame is not left either. Until then one
    /// that ended keeps what it synced for the seal.
    #[test]
    fn downloads_left_end_and_are_removed_as_their_epoch_begins() {
        let epoch = HeldElsewhere::EPOCH;
        let begins = quil_types::consensus::epoch_start_frame(epoch);
        note_global_frame(crate::app_shard_metadata::renewal_grace_frame(epoch) - 1);
        let (silent, synced) = (registers(0x46), registers(0x47));
        for lead in [0x46, 0x47] {
            note_grace_passed(&[lead; 32], epoch);
            assert!(crate::storage_jobs::wait_lane_idle(&[lead], HANGS));
        }
        held_remotely(&synced.app, &synced.holder);
        assert!(remotes().comes_to(&synced.app, |(_, ended)| ended == 1));
        let sealing = HeldElsewhere::new([0x48; 32]);
        assert_eq!(sealing.prune(2), 2, "premise: cut");
        remote_of(&sealing.app, Remote::Silent);
        let replicas = sealing.recorded();
        let read = sealing.seal_reads(&replicas);
        remotes().wait_asked(&sealing.app, 1);
        note_global_frame(begins - 1);
        std::thread::sleep(STILL_WAITS);
        assert_eq!(remotes().scratch(&silent.app), (1, 0), "ENDED-EARLY");
        assert_eq!(remotes().scratch(&synced.app), (1, 1), "FINISHED-LOST");

        note_global_frame(begins);
        assert!(read.recv_timeout(HANGS).unwrap().is_err());
        for (what, node) in [
            ("LEFT-GOES-ON", &silent),
            ("LEFT-FILES", &synced),
            ("LEFT-AT-THE-TURN", &sealing),
        ] {
            assert!(
                remotes().comes_to(&node.app, |scratch| scratch == (0, 1)),
                "{what}: scratch stores and downloads ended {:?}",
                remotes().scratch(&node.app)
            );
        }
    }

    /// A download that receives nothing more is ended and replaced for the
    /// seal that takes it up, which is then recorded; one that still receives
    /// is not, however long it runs. The seal waited for the first until its
    /// window closed.
    #[test]
    fn a_stalled_download_is_replaced_for_its_seal_and_a_slow_one_is_not() {
        let epoch = HeldElsewhere::EPOCH;
        let (stalled, slow) = (registers(0x4a), registers(0x4b));
        for lead in [0x4a, 0x4b] {
            note_grace_passed(&[lead; 32], epoch);
            assert!(crate::storage_jobs::wait_lane_idle(&[lead], HANGS));
        }
        let (long, quiet) = (HANGS * 1000, std::time::Duration::from_secs(660));
        remotes().set_clock(&stalled.app, long, quiet);
        remotes().set_clock(&slow.app, long, quiet / 2);
        let reads = [&stalled, &slow].map(|node| node.seal_reads(&node.recorded()));
        assert!(
            remotes().comes_to(&stalled.app, |scratch| scratch == (1, 1)),
            "NOT-REPLACED: scratch stores and downloads ended {:?}",
            remotes().scratch(&stalled.app)
        );
        std::thread::sleep(STILL_WAITS);
        assert_eq!(remotes().scratch(&slow.app), (1, 0), "SLOW-CUT-OFF");
        for (node, read) in [&stalled, &slow].into_iter().zip(reads) {
            held_remotely(&node.app, &node.holder);
            let sealed = read.recv_timeout(HANGS).unwrap();
            assert!(sealed.is_ok(), "SEAL-LOST: {:?}", sealed.err());
        }
    }

    /// The scratch store of a snapshot kept for its seal goes once its epoch
    /// is over, though no other snapshot is kept since.
    #[test]
    fn a_kept_snapshots_scratch_store_goes_after_its_epoch() {
        let node = HeldElsewhere::new([0x49; 32]);
        let replicas = node.recorded();
        assert_eq!(node.prune(2), 2, "premise: cut");
        let starts = quil_types::consensus::epoch_start_frame;
        drop(captured_for(&node.crdt, &replicas, &node.app, HeldElsewhere::EPOCH).unwrap());
        note_global_frame(starts(HeldElsewhere::EPOCH + 2));
        std::thread::sleep(STILL_WAITS);
        assert_eq!(remotes().scratch(&node.app).0, 1, "KEPT-LOST");
        note_global_frame(starts(HeldElsewhere::EPOCH + 3));
        assert!(
            remotes().comes_to(&node.app, |(held, _)| held == 0),
            "KEPT-FILES"
        );
    }

    /// Says, as it is dropped, whether the kept snapshots are locked then, and
    /// on which thread.
    struct SaysDropped(std::sync::Mutex<std::sync::mpsc::Sender<(bool, std::thread::ThreadId)>>);

    impl Drop for SaysDropped {
        fn drop(&mut self) {
            let locked = super::kept().try_lock().is_err();
            let dropped = (locked, std::thread::current().id());
            let _ = self.0.lock().unwrap().send(dropped);
        }
    }

    /// The scratch stores of the snapshots a new one drops, one of a past
    /// epoch and the one it takes the place of, are removed after the lock on
    /// the kept ones is released, and not by the caller: an epoch's turn waits
    /// for that lock, and waited for the disk.
    #[test]
    fn a_snapshot_kept_anew_removes_no_scratch_store_under_the_lock() {
        let node = HeldElsewhere::new([0x53; 32]);
        let captured = |epoch| {
            let mut captured = node.capture().unwrap();
            captured.epoch = epoch;
            let (says, dropped) = std::sync::mpsc::channel();
            captured.sources[0].synced = Some(Box::new(SaysDropped(std::sync::Mutex::new(says))));
            (Arc::new(captured), dropped)
        };
        let epoch = HeldElsewhere::EPOCH;
        let ((past, past_dropped), (same, same_dropped)) = (captured(epoch), captured(epoch + 3));
        let (new, new_dropped) = captured(epoch + 3);
        keep(past);
        for (what, next, dropped) in [
            ("a past epoch's", same, past_dropped),
            ("the replaced one's", new, same_dropped),
        ] {
            assert!(dropped.try_recv().is_err(), "premise: {what} is kept");
            keep(next);
            let (locked, by) = dropped.recv_timeout(HANGS).expect("KEPT-FILES");
            assert!(!locked, "REMOVED-UNDER-LOCK: {what}");
            assert_ne!(by, std::thread::current().id(), "REMOVED-BY-CALLER: {what}");
        }
        assert!(new_dropped.try_recv().is_err(), "the new one is kept");
    }

    /// A node the current state names is not removed by retention. Without it
    /// the store is damaged, and the source is not taken for a pruned one: its
    /// read fails.
    #[test]
    fn a_source_damaged_here_is_not_taken_for_pruned() {
        let node = HeldElsewhere::new([0x40; 32]);
        quil_forest::Forest::with_namespace(node.db.inner(), quil_store::FOREST_NAMESPACE)
            .lose_unproven(&node.app, quil_forest::PHASES[0], 5)
            .unwrap();
        assert!(node.rooted(), "premise: the source's root is held");
        let fault = match node.capture() {
            Ok(captured) => node.fault(&captured),
            Err(error) => Some(error.to_string()),
        };
        assert!(fault.is_some(), "DAMAGE-READ-AS-PRUNED");
    }

    /// A node that never held a source reads it from the subtree synced
    /// pinned to its roots, and takes the same snapshot as one that did.
    #[test]
    fn a_source_this_node_does_not_hold_is_read_from_its_synced_subtree() {
        let holder = test_crdt();
        let app = [0x3Du8; 32];
        for lead in [0x01u8, 0x55, 0xAA] {
            holder
                .add_vertex(
                    &Location {
                        app_address: app,
                        data_address: address(lead, 6),
                    },
                    &vec![lead; 120],
                )
                .unwrap();
        }
        holder.commit(1).unwrap();
        let source = current_source(&holder, &app, 4);
        held_remotely(&app, &holder);
        let joiner = test_crdt();
        let synced = capture_at(&joiner, &app, 4, std::slice::from_ref(&source)).unwrap();
        let held = capture_at(&holder, &app, 4, std::slice::from_ref(&source)).unwrap();
        assert_eq!(synced.prefixes, held.prefixes);
        assert_eq!(
            synced.leaf_data(&synced.prefixes[0]).unwrap(),
            held.leaf_data(&held.prefixes[0]).unwrap()
        );
    }

    /// The leaf's encoding and registration, as a member makes them.
    fn registered(captured: &Captured, prefix: &[u32]) -> ([u8; 32], u64) {
        use quil_crypto::storage_proof::{data_nodes, MerkleTree, Tree, NODE_BYTES};
        let nodes = data_nodes(&captured.leaf_data(prefix).unwrap());
        (
            MerkleTree::from_nodes(&nodes)
                .unwrap()
                .commitment(Tree::Data),
            (nodes.len() / NODE_BYTES) as u64,
        )
    }

    /// A member proves its leaf's data is the snapshot's, and GLOBAL checks
    /// it from the recorded roots alone; data that is not, fails.
    #[test]
    fn a_leaf_binding_verifies_from_the_recorded_roots_and_other_data_does_not() {
        let crdt = test_crdt();
        let app = [0x3Fu8; 32];
        for i in 0u8..40 {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(i * 6, i),
                },
                &vec![i; 100 + i as usize * 7],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let source = current_source(&crdt, &app, 8);
        // The state moves on: the binding is to the recorded roots.
        crdt.add_vertex(
            &Location {
                app_address: app,
                data_address: address(0xF1, 9),
            },
            &[3; 90],
        )
        .unwrap();
        crdt.commit(2).unwrap();
        let captured = capture_at(&crdt, &app, 8, std::slice::from_ref(&source)).unwrap();
        let prefix = captured.prefixes[0].clone();
        let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, &prefix);
        let (member, beacon) = ([0x71u8; 32], [0x5Au8; 32]);
        let (comm_d, n) = registered(&captured, &prefix);
        let claim = captured
            .claim(&prefix, &leaf_id, &member, &beacon, comm_d, n)
            .unwrap();
        let proved = captured.prove_binding(&claim).unwrap();
        assert_eq!(binding::verify(&claim, &proved), Ok(()));
        assert_eq!(
            LeafBinding::from_bytes(&proved.to_bytes(), claim.epoch),
            Some(proved.clone())
        );
        assert!(
            proved.coverage.iter().any(|check| check.record.is_some()),
            "coverage found indexed keys"
        );

        // Another beacon draws other samples: these no longer answer them.
        let other = LeafClaim {
            beacon: &[0x5B; 32],
            ..captured
                .claim(&prefix, &leaf_id, &member, &beacon, comm_d, n)
                .unwrap()
        };
        assert!(binding::verify(&other, &proved).is_err());
        // Other roots: the proofs are not of the recorded state.
        let mut moved = captured
            .claim(&prefix, &leaf_id, &member, &beacon, comm_d, n)
            .unwrap();
        moved.sources[0].1 = current_source(&crdt, &app, 8).snapshot.roots;
        assert!(binding::verify(&moved, &proved).is_err());
        // A value tampered with in the binding.
        let mut tampered = proved.clone();
        if let Some(check) = tampered
            .records
            .iter_mut()
            .find(|check| !check.value.is_empty())
        {
            check.value[0] ^= 1;
        }
        assert!(binding::verify(&claim, &tampered).is_err());
        // A coverage check that hides the key it found.
        let mut hidden = proved.clone();
        if let Some(check) = hidden
            .coverage
            .iter_mut()
            .find(|check| check.record.is_some())
        {
            check.record = None;
        }
        assert!(binding::verify(&claim, &hidden).is_err());

        // Data that leaves an entry out cannot answer: its own commitment
        // fails the coverage that finds the missing key, or the records.
        let mut entries = captured.entries(&prefix).unwrap();
        entries.remove(17);
        let short = binding::leaf_data(&app, &prefix, &entries);
        let short_nodes = quil_crypto::storage_proof::data_nodes(&short);
        let short_tree = quil_crypto::storage_proof::MerkleTree::from_nodes(&short_nodes).unwrap();
        let short_claim = captured
            .claim(
                &prefix,
                &leaf_id,
                &member,
                &beacon,
                short_tree.commitment(quil_crypto::storage_proof::Tree::Data),
                (short_nodes.len() / quil_crypto::storage_proof::NODE_BYTES) as u64,
            )
            .unwrap();
        assert!(
            captured.prove_binding(&short_claim).is_err(),
            "the member's own snapshot is not that data"
        );
    }

    /// A seat's epoch replicas, encoded before a restart, settle after it
    /// from the reopened store: encoded the epoch before, evicted below it,
    /// the next epoch encoded from the same data, then the store dropped
    /// and opened again as a restart does (2026-12-02: five seats logged
    /// their leaves encoded and, after a restart, "no stored replica").
    #[test]
    fn a_seat_settles_from_replicas_encoded_before_a_restart() {
        let crdt = test_crdt();
        let app = [0x6Bu8; 32];
        for d in 0u8..3 {
            crdt.add_vertex(
                &quil_hypergraph::Location {
                    app_address: app,
                    data_address: [d; 32],
                },
                &vec![d + 5; 500],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let epoch = 3;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 1));
        let member = [0x5Cu8; 32];
        let dir = tempfile::tempdir().unwrap();
        let open = || ReplicaStore::new(Arc::new(quil_store::RocksDb::open(dir.path()).unwrap()));
        let replicas = open();
        let encode = |e: u64, replicas: &ReplicaStore| {
            let captured = capture_at(&crdt, &app, e, &[current_source(&crdt, &app, e)]).unwrap();
            encode_member(&captured, &member, replicas).unwrap();
            let mut leaves = captured.prefixes.clone();
            leaves.sort();
            leaves
        };
        encode(epoch - 1, &replicas);
        let leaves = encode(epoch, &replicas);
        assert!(replicas.evict_below_epoch_once(epoch - 1, "test").unwrap());
        encode(epoch + 1, &replicas);
        let mut slot = quil_types::consensus::StorageSeatSlot {
            epoch,
            leaves: leaves.clone(),
            registered_at: 300,
            sealed_at: Some(301),
            frames: 2,
            accumulator: [0; 32],
            chained: vec![(40, 331), (47, 336)],
            open: true,
        };
        let beacons = [[0x31u8; 32], [0x33; 32]];
        let roots: Vec<[u8; 32]> = [(40u64, beacons[0]), (47, beacons[1])]
            .iter()
            .map(|(frame, rho_n)| {
                commitment(&replicas, &member, &app, &slot, *frame, rho_n).unwrap()
            })
            .collect();
        slot.accumulator = quil_execution::global_intrinsic::storage_seat::chain(
            [
                (40u64, &beacons[0], &roots[0]),
                (47, &beacons[1], &roots[1]),
            ]
            .into_iter()
            .map(|(frame, rho_n, root)| (frame, &rho_n[..], root)),
        );
        // The input state the restart must keep: every leaf and the
        // epoch's partition stored.
        assert_eq!(
            replicas.get_partition(epoch, &app).unwrap(),
            Some(leaves.clone())
        );
        for prefix in &leaves {
            let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix);
            assert!(replicas.get_hash_leaf(epoch, &leaf_id).unwrap().is_some());
        }

        drop(replicas);
        let reopened = open();
        let seat = prepare_member_seat(
            &reopened,
            &member,
            &app,
            epoch,
            None,
            Some((&slot, &beacons)),
        )
        .unwrap_or_else(|error| panic!("RESTART-SETTLE: settling after a restart failed: {error}"));
        assert_eq!(
            seat.part.frames.iter().map(|f| f.root).collect::<Vec<_>>(),
            roots,
            "RESTART-ROOTS: the reopened replicas give the roots committed before the restart"
        );
    }

    /// A settlement part reserves what opening its replicas holds, never
    /// the replicas whole: four full leaves (4 GiB, as the 3.5 GiB part a
    /// macOS node waited on with no end) are granted at once under strict
    /// admission whose share (768 MiB of 1 GiB available) is below them.
    #[test]
    fn a_settlement_larger_than_the_share_is_granted_its_memory() {
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let leaves: Vec<Vec<u32>> = (0..4).map(|leaf| vec![leaf]).collect();
        let epoch = 3;
        let bytes = seat_part_bytes(
            &replicas,
            &[0x5D; 32],
            &[0x6C; 32],
            None,
            Some((epoch, &leaves)),
        )
        .unwrap();
        let admission = crate::storage_jobs::Admission::strict_with_available_for_tests(1 << 30);
        let (granted, granted_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = granted.send(admission.reserve_settlement_until(
                bytes,
                epoch,
                u64::MAX,
                &|| false,
                &|| false,
            ));
        });
        let reservation = admission.started_for_tests(
            &granted_rx,
            &format!("PART-WHOLE: a settlement of {bytes} bytes waits beyond the share"),
        );
        assert!(reservation.is_some(), "the settlement gave up");
    }

    /// Preparing a persistent settlement's part stops waiting for memory as
    /// its window closes, as proving it does: GLOBAL refuses it from then.
    #[test]
    fn a_persistent_settlement_part_gives_up_memory_as_its_window_closes() {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        part_gives_up_as_its_window_closes("opening its leaves", ReplicaStore::new(Arc::new(db)));
    }

    /// So does converting a leaf an earlier build stored whole, before it.
    #[test]
    fn converting_a_persistent_settlements_leaf_gives_up_memory_as_its_window_closes() {
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        // Its key is all that is looked at before the memory is held.
        let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&[0x6C; 32], &[0]);
        let key = [
            &[quil_store::encoding::STORAGE_REPLICA][..],
            &1500u64.to_be_bytes(),
            &leaf_id,
        ]
        .concat();
        quil_types::store::KvDb::set(&*db, &key, &[1]).unwrap();
        part_gives_up_as_its_window_closes("converting a leaf", ReplicaStore::new(db));
    }

    /// A settlement given no memory reads no replica an earlier build stored
    /// whole beside the records it looks up: one block on disk, which a
    /// lookup of a record that is not stored reads. Settlements start beside
    /// the job holding memory where the headroom left has room for them, so
    /// it is made too small.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_settlement_given_no_memory_reads_no_replica_beside_its_records() {
        use quil_types::store::KvDb as _;
        use rand::RngCore as _;
        let bytes_read = || -> u64 {
            std::fs::read_to_string("/proc/self/io")
                .expect("/proc/self/io")
                .lines()
                .find_map(|line| line.strip_prefix("rchar: ")?.trim().parse().ok())
                .expect("rchar")
        };
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(quil_store::RocksDb::open(dir.path()).unwrap());
        // Of another leaf, in one table file with a key after the records.
        let mut whole = vec![0u8; 160 << 20];
        rand::thread_rng().fill_bytes(&mut whole);
        let bytes = whole.len() as u64;
        let mut key = vec![quil_store::encoding::STORAGE_REPLICA];
        key.extend_from_slice(&1400u64.to_be_bytes());
        key.extend_from_slice(&[0xEE; 40]);
        db.set(&key, &whole).unwrap();
        db.set(&[0xF0, 0xFF, 1], &[1]).unwrap();
        db.inner().flush().unwrap();
        let replicas = ReplicaStore::new(db);

        let before = bytes_read();
        part_gives_up_as_its_window_closes("looking its records up", replicas.clone());
        let read = bytes_read() - before;
        assert!(
            read < bytes / 2,
            "SETTLE-BESIDE: a settlement given no memory read {read} bytes beside a replica of \
             {bytes}"
        );
        let before = bytes_read();
        assert_eq!(replicas.get_partition(1500, &[0x6C; 32]).unwrap(), None);
        let read = bytes_read() - before;
        assert!(
            read >= bytes,
            "the control: a lookup beside a replica stored whole read {read} bytes"
        );
    }

    /// A persistent settlement's part, of a leaf of `replicas`, waits for
    /// memory (`what`) and gives up once its window closed.
    fn part_gives_up_as_its_window_closes(what: &str, replicas: ReplicaStore) {
        let epoch = 1500;
        let (from, until) =
            quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
        note_global_frame(from);
        // The headroom beside the job holding memory is below the part.
        crate::storage_jobs::set_available_for_test(Some(1 << 20));
        let held = crate::storage_jobs::reserve(u64::MAX / 4);
        let (ended, ended_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(epoch));
            let slot = quil_types::consensus::StorageSeatSlot {
                epoch,
                leaves: vec![vec![0]],
                registered_at: 1,
                sealed_at: None,
                frames: 0,
                accumulator: [0; 32],
                chained: Vec::new(),
                open: true,
            };
            let settle = Some((&slot, &[][..]));
            let part =
                prepare_member_seat(&replicas, &[0x5D; 32], &[0x6C; 32], epoch, None, settle);
            let _ = ended.send(part.map(|_| ()).map_err(|error| error.to_string()));
        });
        // What the part came to; `None` once it waits through passes after
        // this call.
        let part = || {
            let hang = std::time::Instant::now() + std::time::Duration::from_secs(120);
            loop {
                match ended_rx.try_recv() {
                    Ok(part) => return Some(part),
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        panic!("setup: the part's thread ended")
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                }
                if crate::storage_jobs::admission().waits_through_for_tests(3) {
                    return None;
                }
                assert!(
                    std::time::Instant::now() < hang,
                    "setup: the part neither waits nor ends"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        };
        assert_eq!(part(), None, "setup: the part did not wait for its memory");
        note_global_frame(until);
        let part = part().unwrap_or_else(|| {
            panic!("PART-KEPT: {what} still waits for memory after the window closed")
        });
        let error = part.expect_err("it had no memory");
        assert!(
            crate::storage_epoch_batch::names_window_closed(&error),
            "{error}"
        );
        drop(held);
        crate::storage_jobs::set_available_for_test(None);
    }

    /// The snapshot of `app`'s one vertex for `epoch`, kept as its
    /// registration's, and the shard store it was taken from.
    pub(crate) fn kept_snapshot(
        app: &[u8; 32],
        epoch: u64,
    ) -> (Arc<HypergraphCrdt>, Arc<Captured>) {
        let crdt = test_crdt();
        let location = quil_hypergraph::Location {
            app_address: *app,
            data_address: [1; 32],
        };
        crdt.add_vertex(&location, b"sealed payload").unwrap();
        crdt.commit(1).unwrap();
        let source = current_source(&crdt, app, epoch);
        let captured = Arc::new(capture_at(&crdt, app, epoch, &[source]).unwrap());
        keep(captured.clone());
        (crdt, captured)
    }

    /// Persistent storage's epochs for this thread and a seat whose sector's
    /// cap is damaged, for an engine's test.
    pub(crate) use super::persistent::tests::{damaged_cap_seat, gates as persistent_gates};

    /// The line warned where a wait for storage memory ended with its
    /// window; a seal line's check quotes only its first words.
    pub(crate) const WAIT_ENDED: &str =
        "the wait for storage memory ended because its window closed";

    /// Preparing a part that seals, before persistent storage, stops
    /// waiting for memory at the first frame GLOBAL refuses the seal, not
    /// one before: it held its seat's lane until memory was free.
    #[test]
    fn a_seal_part_gives_up_memory_as_its_window_closes() {
        seal_part_gives_up_as_its_window_closes("prepare", false);
    }

    /// So does converting a leaf it seals that an earlier build stored
    /// whole, before it.
    #[test]
    fn converting_a_seals_leaf_gives_up_memory_as_its_window_closes() {
        seal_part_gives_up_as_its_window_closes("convert a leaf", true);
    }

    /// A part that seals, of a leaf stored `whole` or nowhere, waits for
    /// memory (to do `what`) through its window's last frame, then gives up,
    /// warned once.
    fn seal_part_gives_up_as_its_window_closes(what: &str, whole: bool) {
        let epoch = 1450;
        let until = (epoch + 2) * quil_types::consensus::epoch_length_frames();
        note_global_frame(until - 700);
        crate::storage_jobs::set_available_for_test(Some(1 << 20));
        let held = crate::storage_jobs::reserve(u64::MAX / 4);
        let logs = crate::outage::test_logs::CapturedLogs::default();
        logs.install_for_process();
        let part = std::thread::spawn(move || {
            quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
            let app = [0x6E; 32];
            let (_crdt, captured) = kept_snapshot(&app, epoch + 2);
            let slot = quil_types::consensus::StorageSeatSlot {
                epoch: epoch + 2,
                leaves: captured.prefixes.clone(),
                registered_at: 1,
                sealed_at: None,
                frames: 0,
                accumulator: [0; 32],
                chained: Vec::new(),
                open: true,
            };
            let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
            for prefix in slot.leaves.iter().filter(|_| whole) {
                // Its key is all that is looked at before the memory is held.
                let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix);
                let key = [
                    &[quil_store::encoding::STORAGE_REPLICA][..],
                    &slot.epoch.to_be_bytes(),
                    &leaf_id,
                ]
                .concat();
                quil_types::store::KvDb::set(&*db, &key, &[1]).unwrap();
            }
            let replicas = ReplicaStore::new(db);
            let seal = Some((&slot, &[9u8; 516][..], &*captured));
            prepare_member_seat(&replicas, &[0x5D; 32], &app, epoch, seal, None)
                .map(|_| ())
                .map_err(|error| error.to_string())
        });
        let waits =
            || crate::storage_jobs::admission().still_waits_for_tests(&|| part.is_finished());
        note_global_frame(until - 1);
        assert!(
            waits(),
            "SEAL-PART-EARLY: a seal part does not wait for memory to {what} at its window's last \
             frame"
        );
        note_global_frame(until);
        assert!(
            !waits(),
            "SEAL-PART-KEPT: a seal part still waits for memory to {what} after its window closed"
        );
        let error = part.join().unwrap().expect_err("it had no memory");
        assert!(
            crate::storage_epoch_batch::names_window_closed(&error),
            "{error}"
        );
        let lines = logs.lines_with(WAIT_ENDED);
        assert!(
            lines.len() == 1
                && lines[0].contains("WARN")
                && lines[0].contains(&format!(" epoch={epoch} window_end={until} bytes="))
                && lines[0].contains(" waited_seconds="),
            "{lines:?}"
        );
        drop(held);
        crate::storage_jobs::set_available_for_test(None);
    }

    /// A settlement missing a replica names why the worker's store lacks
    /// it (never encoded, leaf missing, evicted) and the epochs the store
    /// holds; the store's opening logs those epochs (2026-12-02: twelve
    /// seats failed 68 times each on "no stored replica" alone).
    #[test]
    fn a_missing_replica_names_why_the_store_lacks_it() {
        let crdt = test_crdt();
        let app = [0x6Cu8; 32];
        for d in 0u8..2 {
            crdt.add_vertex(
                &quil_hypergraph::Location {
                    app_address: app,
                    data_address: [d; 32],
                },
                &vec![d + 3; 400],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let epoch = 3;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 1));
        let member = [0x5Du8; 32];
        let db: Arc<dyn quil_types::store::KvDb> =
            Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let replicas = ReplicaStore::new(db.clone());
        let captured =
            capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        encode_member(&captured, &member, &replicas).unwrap();
        let mut leaves = captured.prefixes.clone();
        leaves.sort();
        assert!(HeldReplicas::load(&replicas, &app, epoch, &leaves).is_ok());
        let failed = |at: u64| match HeldReplicas::load(&replicas, &app, at, &leaves) {
            Err(error) => {
                assert!(is_missing_replica(&error), "{error}");
                error.to_string()
            }
            Ok(_) => panic!("epoch {at}'s replicas loaded"),
        };
        let held = format!("holds epochs {epoch} (1 shards, {} leaves)", leaves.len());

        let text = failed(epoch + 1);
        assert!(text.contains("never encoded"), "GAP-NOT-ENCODED: {text}");
        assert!(text.contains(&held), "GAP-HELD: {text}");

        let logs = crate::outage::test_logs::CapturedLogs::default();
        {
            let _logs = logs.install();
            log_held_replicas(7, &db);
        }
        let opened = logs.lines_with("worker replica store opened");
        assert_eq!(opened.len(), 1, "STORE-OPENED-UNLOGGED");
        assert!(opened[0].contains(&held[13..]), "{opened:?}");

        let first = quil_execution::global_intrinsic::leaf_id_bytes(&app, &leaves[0]);
        replicas.delete(epoch, &first).unwrap();
        let text = failed(epoch);
        assert!(
            text.contains("leaf missing: the shard's partition"),
            "GAP-LEAF: {text}"
        );
        replicas.put_unreadable_runs_record(epoch, &first).unwrap();
        let text = missing_replica(&replicas, &app, epoch, &first).to_string();
        assert!(
            text.contains("its record reads an earlier epoch's chunks"),
            "GAP-RUNS: {text}"
        );
        replicas.delete(epoch, &first).unwrap();

        assert!(replicas.evict_below_epoch_once(epoch + 1, "test").unwrap());
        let text = failed(epoch);
        assert!(
            text.contains(&format!("store below epoch {}", epoch + 1)),
            "GAP-EVICTED: {text}"
        );
        assert!(text.contains("holds epochs none"), "{text}");
    }

    /// A frame's storage commitment failing on a missing replica warns once
    /// per worker store, epoch and store change, counting the frames
    /// between, and ends with a line once computed; the epochs a store holds
    /// are read once per change (2026-12-02: every proposed frame warned,
    /// and each warning would scan the store's partitions).
    #[test]
    fn a_commitment_missing_a_replica_warns_once_per_store_change() {
        use std::sync::atomic::Ordering::Relaxed;
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let (filter, epoch) = (vec![0x6Eu8; 32], 3);
        let read = || HELD_LISTINGS_READ.load(Relaxed);
        let before = read();
        let missing = missing_replica(&replicas, &filter, epoch, &[0; 32]);
        missing_replica(&replicas, &filter, epoch, &[1; 32]);
        assert_eq!(
            read() - before,
            1,
            "LISTING-REREAD: read again, its store unchanged"
        );
        let generation = replicas.generation();
        let warns =
            |generation| commitment_gap_warns(&replicas, generation, &filter, epoch, &missing);
        assert_eq!(warns(generation), Some(0), "the first failure warns");
        assert_eq!(
            warns(generation),
            None,
            "COMMIT-WARNS-EACH: a frame failing alike warned again"
        );
        assert_eq!(warns(generation), None);
        let busy = QuilError::ExecutionUnavailable("busy".into());
        assert_eq!(
            commitment_gap_warns(&replicas, generation, &filter, epoch, &busy),
            Some(0),
            "another failure warns each time"
        );
        let other = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        assert_eq!(
            commitment_gap_warns(&other, generation, &filter, epoch, &missing),
            Some(0),
            "another worker's store warns of its own"
        );

        replicas
            .put_partition(epoch + 5, &filter, &[vec![0]])
            .unwrap();
        let changed = replicas.generation();
        assert_eq!(
            warns(changed),
            Some(2),
            "warns again once its store changed, counting the frames since"
        );
        missing_replica(&replicas, &filter, epoch, &[0; 32]);
        assert_eq!(read() - before, 2, "read again once its store changed");

        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _logs = logs.install();
        note_commitment_computed(&replicas, &filter, epoch, 7);
        note_commitment_computed(&replicas, &filter, epoch, 8);
        let found = logs.lines_with("storage openings root computed again");
        assert_eq!(found.len(), 1, "COMMIT-END-UNLOGGED: {found:?}");
        assert!(found[0].contains("repeats=0"), "{found:?}");
    }

    /// A settlement failing on a missing replica warns once and is held
    /// until its store changes; tried again then, failing again is
    /// counted; found, or its window closed, it ends with a line (2026-12-02:
    /// each seat's failure warned every few frames for hours).
    #[test]
    fn a_settlement_failing_on_a_missing_replica_is_held_until_its_store_changes() {
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let (member, filter, epoch) = ([0x5Eu8; 32], vec![0x6Du8; 32], 3);
        let missing =
            || -> Result<()> { Err(missing_replica(&replicas, &filter, epoch, &[0; 32])) };
        let held = |epoch| settlement_held_for_replica(&replicas, &member, &filter, epoch);
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _logs = logs.install();
        assert!(!held(epoch), "nothing held before a failure");

        assert!(note_settlement_outcome(
            &replicas,
            replicas.generation(),
            &member,
            &filter,
            epoch,
            true,
            &missing()
        ));
        assert!(
            held(epoch),
            "HOLD-MISSING: a settlement failing on a missing replica is queued again unchanged"
        );
        assert!(held(epoch));
        // The seat's shard moved to another worker, whose store is at the
        // same generation: it holds the replica, or fails on its own.
        let other = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        assert_eq!(other.generation(), replicas.generation());
        assert!(
            !settlement_held_for_replica(&other, &member, &filter, epoch),
            "HOLD-OTHER-STORE: a hold from one worker's store held the seat on another"
        );
        let other: Result<()> = Err(QuilError::ExecutionUnavailable("busy".into()));
        assert!(!note_settlement_outcome(
            &replicas,
            replicas.generation(),
            &member,
            &filter,
            epoch + 1,
            true,
            &other
        ));
        assert!(!held(epoch + 1), "another failure is not held");

        replicas.put_partition(epoch, &filter, &[vec![1]]).unwrap();
        assert!(!held(epoch), "HOLD-STALE: held after its store changed");
        let generation = replicas.generation();
        assert!(note_settlement_outcome(
            &replicas,
            generation,
            &member,
            &filter,
            epoch,
            true,
            &missing()
        ));
        assert!(held(epoch));
        assert!(!note_settlement_outcome(
            &replicas,
            generation,
            &member,
            &filter,
            epoch,
            true,
            &Ok(())
        ));
        assert!(!held(epoch), "a settlement prepared is not held");

        assert_eq!(
            logs.lines_with("storage settlement cannot be prepared")
                .len(),
            1,
            "HOLD-WARNS: a held settlement warns once"
        );
        let found = logs.lines_with("storage settlement replica found again");
        assert_eq!(found.len(), 1, "HOLD-END-UNLOGGED");
        assert!(found[0].contains("repeats=4"), "HOLD-REPEATS: {found:?}");

        let later = epoch + 1;
        assert!(note_settlement_outcome(
            &replicas,
            replicas.generation(),
            &member,
            &filter,
            later,
            true,
            &missing()
        ));
        let (_, until) = quil_execution::global_intrinsic::storage_seat::settlement_window(later);
        note_global_frame(until);
        assert!(!held(later), "a closed window holds nothing");
        assert_eq!(
            logs.lines_with("its window closed with the replica still missing")
                .len(),
            1,
            "HOLD-CLOSE-UNLOGGED"
        );
    }

    /// A settlement part announced to its node's collection (its first
    /// attempt) that fails on a missing replica warns once that its next
    /// attempt goes alone and is held, never that it was held itself; once
    /// its window closes it ends, logged, though nothing ever asks whether
    /// its seat is held (an announced part's caller does not): its entry
    /// does not stay for the node's uptime.
    #[test]
    fn an_announced_settlement_missing_a_replica_ends_when_its_window_closes() {
        use crate::storage_jobs::missing_replica_next;
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let (member, filter, epoch) = ([0x5Au8; 32], vec![0x6Cu8; 32], 3);
        let key = (
            replicas.store_identity().key(),
            member.to_vec(),
            filter.to_vec(),
            epoch,
        );
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _logs = logs.install();
        let missing: Result<()> = Err(missing_replica(&replicas, &filter, epoch, &[0; 32]));
        assert!(note_settlement_outcome(
            &replicas,
            replicas.generation(),
            &member,
            &filter,
            epoch,
            false,
            &missing
        ));
        let warned = logs.lines_with("storage settlement cannot be prepared");
        assert_eq!(warned.len(), 1, "{warned:?}");
        assert!(
            warned[0].contains(missing_replica_next(false)),
            "{warned:?}"
        );
        assert!(
            !warned[0].contains(&format!("; {}", missing_replica_next(true))),
            "ANNOUNCED-WARN-CLAIMS-HOLD: {warned:?}"
        );
        assert!(settlement_gaps().contains_key(&key), "the gap is noted");

        let (_, until) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
        note_global_frame(until);
        // Another seat's settlement prepared: no hold is asked of anyone.
        assert!(!note_settlement_outcome(
            &replicas,
            replicas.generation(),
            &[0x5Bu8; 32],
            &filter,
            epoch + 1,
            false,
            &Ok(())
        ));
        assert!(
            !settlement_gaps().contains_key(&key),
            "ANNOUNCED-GAP-UNPRUNED: an announced part's gap outlived its window"
        );
        let ended = logs.lines_with("its window closed with the replica still missing");
        assert_eq!(ended.len(), 1, "ANNOUNCED-GAP-UNPRUNED: {ended:?}");
        assert!(ended[0].contains("epoch=3"), "{ended:?}");
    }

    /// A member commits roots from its snapshot replicas and proves a seat's
    /// epoch — the next registration's seal and the roots GLOBAL chained —
    /// in a proof that verifies as GLOBAL checks it.
    #[test]
    fn a_member_epoch_proof_from_its_snapshot_verifies_as_global_checks_it() {
        use crate::storage_epoch_batch::PreparedSeat;
        use quil_execution::global_intrinsic::storage_epoch_proof::{
            self as epoch_proof, CommittedFrame, EpochClaim, SeatClaim, StorageEpochProof,
        };
        let crdt = test_crdt();
        let app = [0x6Du8; 32];
        for d in 0u8..3 {
            crdt.add_vertex(
                &quil_hypergraph::Location {
                    app_address: app,
                    data_address: [d; 32],
                },
                &vec![d + 3; 500],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let epoch = 2;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch));
        let member = [0x5Eu8; 32];
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let mut leaves = Vec::new();
        let mut next = None;
        for e in [epoch, epoch + 2] {
            let captured = capture_at(&crdt, &app, e, &[current_source(&crdt, &app, e)]).unwrap();
            encode_member(&captured, &member, &replicas).unwrap();
            leaves = captured.prefixes.clone();
            next = Some(captured);
        }
        let next = next.unwrap();
        leaves.sort();

        // Three finalized frames commit roots, as their proposer computed
        // them; GLOBAL never executed the second, and chained the others.
        let mut held = quil_types::consensus::StorageSeatSlot {
            epoch,
            leaves: leaves.clone(),
            registered_at: 300,
            sealed_at: Some(301),
            frames: 2,
            accumulator: [0; 32],
            chained: vec![(40, 331), (47, 336)],
            open: true,
        };
        let committed: Vec<CommittedFrame> =
            [(40u64, [0x21u8; 32]), (43, [0x22; 32]), (47, [0x23; 32])]
                .into_iter()
                .map(|(frame_number, rho_n)| CommittedFrame {
                    frame_number,
                    rho_n,
                    root: commitment(&replicas, &member, &app, &held, frame_number, &rho_n)
                        .unwrap(),
                })
                .collect();
        let executed = vec![committed[0].clone(), committed[2].clone()];
        held.accumulator = quil_execution::global_intrinsic::storage_seat::chain(
            executed
                .iter()
                .map(|f| (f.frame_number, &f.rho_n[..], &f.root)),
        );
        let beacons = [[0x21u8; 32], [0x23; 32]];
        let sealing = quil_types::consensus::StorageSeatSlot {
            epoch: epoch + 2,
            leaves: leaves.clone(),
            registered_at: 1000,
            sealed_at: None,
            frames: 0,
            accumulator: [0; 32],
            chained: vec![],
            open: true,
        };
        let beacon_output = vec![0x77u8; 516];
        let seat = prepare_member_seat(
            &replicas,
            &member,
            &app,
            epoch,
            Some((&sealing, &beacon_output, &next)),
            Some((&held, &beacons)),
        )
        .unwrap();
        // The worker hands it to its node.
        let seat = PreparedSeat::from_bytes(&seat.to_bytes()).unwrap();
        assert_eq!(seat.part.frames, executed);
        // Its seal and its settlement each prove alone, as a retry sends
        // them (`storage_epoch_batch::prepare_reusing`).
        let (seal_half, settle_half) = seat.clone().halves();
        for half in [seal_half.unwrap(), settle_half.unwrap()] {
            let claim = EpochClaim {
                member,
                seats: vec![half.claim.clone()],
            };
            let bytes = crate::storage_epoch_batch::prove(vec![half]).unwrap();
            assert_eq!(
                claim.verify(
                    &StorageEpochProof::from_canonical_bytes(&bytes)
                        .unwrap()
                        .proof
                ),
                Ok(())
            );
        }

        // Another shard of the same member: sealing only, proved with the
        // first in one proof.
        let other_app = [0x6Eu8; 32];
        for d in 0u8..2 {
            crdt.add_vertex(
                &quil_hypergraph::Location {
                    app_address: other_app,
                    data_address: [d; 32],
                },
                &vec![d + 9; 700],
            )
            .unwrap();
        }
        crdt.commit(2).unwrap();
        let other_next = capture_at(
            &crdt,
            &other_app,
            epoch + 2,
            &[current_source(&crdt, &other_app, epoch + 2)],
        )
        .unwrap();
        encode_member(&other_next, &member, &replicas).unwrap();
        let mut other_leaves = other_next.prefixes.clone();
        other_leaves.sort();
        let other_sealing = quil_types::consensus::StorageSeatSlot {
            leaves: other_leaves.clone(),
            ..sealing.clone()
        };
        let other_seat = prepare_member_seat(
            &replicas,
            &member,
            &other_app,
            epoch,
            Some((&other_sealing, &beacon_output, &other_next)),
            None,
        )
        .unwrap();
        let bytes = crate::storage_epoch_batch::prove(vec![seat, other_seat]).unwrap();
        let proof = StorageEpochProof::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(proof.seats.len(), 2);
        assert_eq!(proof.seats[0].frames, executed);
        // Each sealed leaf's binding checks as GLOBAL checks it.
        let seal_beacon = quil_crypto::porep::derive_storage_beacon(1001, &beacon_output);
        for (shard, leaves, captured, part) in [
            (&app, &leaves, &next, &proof.seats[0]),
            (&other_app, &other_leaves, &other_next, &proof.seats[1]),
        ] {
            assert_eq!(part.bindings.len(), leaves.len());
            for (prefix, binding) in leaves.iter().zip(&part.bindings) {
                let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(shard, prefix);
                let stored = replicas.get_hash(epoch + 2, &leaf_id).unwrap().unwrap();
                let registered =
                    quil_crypto::storage_proof::parse_registration_root(&stored.registration_root)
                        .unwrap();
                let claim = captured
                    .claim(
                        prefix,
                        &leaf_id,
                        &member,
                        &seal_beacon,
                        registered.comm_d,
                        (stored.replica.len() / quil_crypto::storage_proof::NODE_BYTES) as u64,
                    )
                    .unwrap();
                assert_eq!(binding::verify(&claim, binding), Ok(()));
            }
        }

        // GLOBAL's claim, from the registrations it recorded.
        let registration = |shard: &[u8; 32], e: u64, prefix: &Vec<u32>| {
            let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(shard, prefix);
            let stored = replicas.get_hash(e, &leaf_id).unwrap().unwrap();
            let registered =
                quil_crypto::storage_proof::parse_registration_root(&stored.registration_root)
                    .unwrap();
            (leaf_id, (stored.replica.len() / 32) as u64, registered)
        };
        let sealed = |shard: &[u8; 32], leaves: &[Vec<u32>]| -> Vec<epoch_proof::SealedLeaf> {
            leaves
                .iter()
                .map(|prefix| {
                    let (leaf_id, n, registered) = registration(shard, epoch + 2, prefix);
                    epoch_proof::SealedLeaf {
                        persistent: None,
                        leaf_id,
                        n,
                        registered,
                        beacon: quil_crypto::porep::derive_storage_beacon(1001, &beacon_output),
                    }
                })
                .collect()
        };
        let claim = EpochClaim {
            member,
            seats: vec![
                SeatClaim {
                    seal_epoch: epoch + 2,
                    seals: sealed(&app, &leaves),
                    settle_epoch: epoch,
                    held: leaves
                        .iter()
                        .map(|prefix| {
                            let (leaf_id, n, registered) = registration(&app, epoch, prefix);
                            epoch_proof::HeldLeaf {
                                leaf_id,
                                n,
                                comm_r: registered.comm_r,
                            }
                        })
                        .collect(),
                    frames: proof.seats[0].frames.clone(),
                },
                SeatClaim {
                    seal_epoch: epoch + 2,
                    seals: sealed(&other_app, &other_leaves),
                    settle_epoch: epoch,
                    ..Default::default()
                },
            ],
        };
        assert_eq!(claim.verify(&proof.proof), Ok(()));
        let mut reordered = claim.clone();
        reordered.seats.reverse();
        assert!(
            reordered.verify(&proof.proof).is_err(),
            "the seats in the message's order"
        );
        let mut one = claim.clone();
        one.seats.truncate(1);
        assert!(one.verify(&proof.proof).is_err(), "a seat left out");

        let other = quil_types::consensus::StorageSeatSlot {
            accumulator: [9; 32],
            ..held.clone()
        };
        assert!(
            prepare_member_seat(
                &replicas,
                &member,
                &app,
                epoch,
                None,
                Some((&other, &beacons))
            )
            .is_err(),
            "GLOBAL chained roots this member did not commit"
        );
        assert!(
            prepare_member_seat(
                &replicas,
                &member,
                &app,
                epoch,
                None,
                Some((&held, &beacons[..1]))
            )
            .is_err(),
            "a beacon missing"
        );
        let swapped = [[0x23u8; 32], [0x21; 32]];
        assert!(
            prepare_member_seat(
                &replicas,
                &member,
                &app,
                epoch,
                None,
                Some((&held, &swapped))
            )
            .is_err(),
            "other beacons"
        );
        assert_eq!(claim_epoch_proof(&member, &app, epoch, 1002), Some(1));
        assert_eq!(
            claim_epoch_proof(&member, &app, epoch, 1002 + seal_retry_frames() - 1),
            None,
            "one attempt in flight"
        );
        assert_eq!(
            claim_epoch_proof(&member, &app, epoch, 1002 + seal_retry_frames()),
            Some(2),
            "retried once it may be lost"
        );
        assert_eq!(
            epoch_proof_sent_at(&member, &app, epoch),
            Some(1002 + seal_retry_frames())
        );
        assert_eq!(epoch_proof_sent_at(&member, &app, epoch + 1), None);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }
    /// A seat labelled ahead registers its leaf at the count it was labelled
    /// at, though its data grew a little since; GLOBAL's binding check takes
    /// the padded count, and the seal opened from the kept labels verifies as
    /// GLOBAL checks it. A seat not labelled ahead keeps its labels at its
    /// exact count.
    #[test]
    fn a_seat_labelled_ahead_registers_padded_and_seals_from_its_kept_labels() {
        use crate::storage_epoch_batch::PreparedSeat;
        use quil_crypto::storage_proof::{
            data_node_count, max_padded_nodes, padded_nodes_allowed, parse_registration_root,
            NODE_BYTES,
        };
        use quil_execution::global_intrinsic::storage_epoch_proof::{
            EpochClaim, StorageEpochProof,
        };
        crate::storage_labels::install_with_space(
            std::env::temp_dir().join(format!("quil-labels-tests-{}", std::process::id())),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let crdt = test_crdt();
        let app = [0x7Bu8; 32];
        let add = |from: u8, to: u8| {
            for d in from..to {
                crdt.add_vertex(
                    &Location {
                        app_address: app,
                        data_address: address(d.wrapping_mul(5), d),
                    },
                    &vec![d; 300],
                )
                .unwrap();
            }
        };
        add(0, 30);
        crdt.commit(1).unwrap();
        let epoch = 6;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let member = [0x5Fu8; 32];
        assert!(!crate::storage_labels::precomputed(&member, &app, epoch));
        crate::storage_labels::precompute(store, &crdt, &member, &app, epoch).unwrap();
        assert!(crate::storage_labels::precomputed(&member, &app, epoch));
        // The data grows a little before the snapshot.
        add(30, 31);
        crdt.commit(2).unwrap();
        let captured =
            capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        assert_eq!(captured.prefixes.len(), 1);
        let prefix = captured.prefixes[0].clone();
        let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, &prefix);
        let data = captured.leaf_data(&prefix).unwrap();
        let exact = data_node_count(data.len() as u64);
        let kept = store.find(epoch, &member, &leaf_id, |_| true).unwrap();
        assert!(kept.n > exact && padded_nodes_allowed(exact, kept.n));

        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        encode_member(&captured, &member, &replicas).unwrap();
        let stored = replicas.get_hash(epoch, &leaf_id).unwrap().unwrap();
        assert_eq!(
            stored.replica.len() as u64,
            kept.n * NODE_BYTES as u64,
            "registered at the count labelled ahead"
        );
        assert_eq!(
            replicas.get_leaf_nodes(epoch, &app).unwrap(),
            Some(vec![kept.n])
        );
        let whole = quil_crypto::storage_proof::encode_leaf_at(
            &data,
            &quil_crypto::sdr::replica_key(&member, &leaf_id, epoch),
            &quil_crypto::sdr::SdrParams::default(),
            kept.n,
            &mut |_, _| {},
        );
        assert_eq!(stored.registration_root, whole.registration_root());

        // GLOBAL's binding check takes the padded count, and no count past
        // the bound.
        let registered = parse_registration_root(&stored.registration_root).unwrap();
        let beacon = [0x5Cu8; 32];
        let claim = captured
            .claim(
                &prefix,
                &leaf_id,
                &member,
                &beacon,
                registered.comm_d,
                kept.n,
            )
            .unwrap();
        let proved = captured.prove_binding(&claim).unwrap();
        assert_eq!(binding::verify(&claim, &proved), Ok(()));
        let beyond = captured
            .claim(
                &prefix,
                &leaf_id,
                &member,
                &beacon,
                registered.comm_d,
                max_padded_nodes(exact) + 1,
            )
            .unwrap();
        assert!(binding::verify(&beyond, &proved).is_err());
        assert!(captured.prove_binding(&beyond).is_err());

        // The seal, opened from the kept labels.
        let sealing = quil_types::consensus::StorageSeatSlot {
            epoch,
            leaves: vec![prefix.clone()],
            registered_at: 900,
            sealed_at: None,
            frames: 0,
            accumulator: [0; 32],
            chained: vec![],
            open: true,
        };
        let beacon_output = vec![0x78u8; 516];
        let seat = prepare_member_seat(
            &replicas,
            &member,
            &app,
            epoch - 2,
            Some((&sealing, &beacon_output, &captured)),
            None,
        )
        .unwrap();
        let seat = PreparedSeat::from_bytes(&seat.to_bytes()).unwrap();
        let claim = EpochClaim {
            member,
            seats: vec![seat.claim.clone()],
        };
        let bytes = crate::storage_epoch_batch::prove(vec![seat]).unwrap();
        assert_eq!(
            claim.verify(
                &StorageEpochProof::from_canonical_bytes(&bytes)
                    .unwrap()
                    .proof
            ),
            Ok(())
        );

        // Not labelled ahead: labelled at the snapshot, at its exact count,
        // and kept for the seal.
        let other = [0x60u8; 32];
        encode_member(&captured, &other, &replicas).unwrap();
        assert!(store
            .find(epoch, &other, &leaf_id, |n| n == exact)
            .is_some());
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// From the stable replica key epoch (set for this thread, which the
    /// storage jobs pass on to the threads a snapshot's leaves encode on) a
    /// leaf labelled ahead for one epoch registers and seals
    /// the next epoch from the same labels, with no labelling: the next
    /// epoch's labelling ahead finds them, its snapshot encodes from them and
    /// its seal opens them. Each epoch's proof verifies for that epoch alone.
    /// A leaf whose data outgrows its count is labelled again, at a new one,
    /// and the old count goes at the next sweep.
    #[test]
    fn a_leaf_keeps_its_labels_across_epochs_from_the_stable_key_epoch() {
        use crate::storage_epoch_batch::PreparedSeat;
        use quil_crypto::storage_proof::{data_node_count, padded_nodes_allowed};
        use quil_execution::global_intrinsic::storage_epoch_proof::{
            EpochClaim, StorageEpochProof,
        };
        let first = 6u64;
        quil_types::consensus::set_stable_replica_key_epoch_for_thread(Some(first));
        let dir = std::env::temp_dir().join(format!("quil-labels-stable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::storage_labels::install_with_space(
            dir.clone(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let crdt = test_crdt();
        let app = [0x7Cu8; 32];
        let add = |from: u16, to: u16| {
            for d in from..to {
                crdt.add_vertex(
                    &Location {
                        app_address: app,
                        data_address: address((d % 251) as u8, (d / 251) as u8 + 1),
                    },
                    &vec![d as u8; 300],
                )
                .unwrap();
            }
        };
        add(0, 30);
        crdt.commit(1).unwrap();
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(first - 2));
        let member = [0x5Eu8; 32];
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let ready = || {
            crate::storage_labels::files_under(&dir)
                .into_iter()
                .filter(|path| path.extension().is_some_and(|ext| ext == "ready"))
                .collect::<Vec<_>>()
        };
        // An epoch's labelling ahead, snapshot and seal, as a member's node
        // runs them; returns the stored replica, the proof and its claim.
        let epoch_of = |epoch: u64, beacon: u8| {
            crate::storage_labels::precompute(store, &crdt, &member, &app, epoch).unwrap();
            let captured =
                capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
            assert_eq!(captured.prefixes.len(), 1);
            let prefix = captured.prefixes[0].clone();
            let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, &prefix);
            encode_member(&captured, &member, &replicas).unwrap();
            let stored = replicas.get_hash(epoch, &leaf_id).unwrap().unwrap();
            let sealing = quil_types::consensus::StorageSeatSlot {
                epoch,
                leaves: vec![prefix.clone()],
                registered_at: 900,
                sealed_at: None,
                frames: 0,
                accumulator: [0; 32],
                chained: vec![],
                open: true,
            };
            let beacon_output = vec![beacon; 516];
            let seat = prepare_member_seat(
                &replicas,
                &member,
                &app,
                epoch - 2,
                Some((&sealing, &beacon_output, &captured)),
                None,
            )
            .unwrap();
            let seat = PreparedSeat::from_bytes(&seat.to_bytes()).unwrap();
            let claim = EpochClaim {
                member,
                seats: vec![seat.claim.clone()],
            };
            let bytes = crate::storage_epoch_batch::prove(vec![seat]).unwrap();
            let proof = StorageEpochProof::from_canonical_bytes(&bytes)
                .unwrap()
                .proof;
            (leaf_id, stored, proof, claim)
        };

        let (leaf_id, this, proof, claim) = epoch_of(first, 0x71);
        assert_eq!(claim.verify(&proof), Ok(()));
        let labelled = ready();
        assert_eq!(labelled.len(), 1, "one count labelled for {first}");
        let modified = std::fs::metadata(&labelled[0]).unwrap().modified().unwrap();
        store.sweep(first);

        let (_, next, next_proof, next_claim) = epoch_of(first + 1, 0x72);
        assert_eq!(next_claim.verify(&next_proof), Ok(()));
        assert_eq!(
            next.registration_root, this.registration_root,
            "the unchanged leaf registers the same replica"
        );
        assert_eq!(ready(), labelled, "no count labelled for the next epoch");
        assert_eq!(
            std::fs::metadata(&labelled[0]).unwrap().modified().unwrap(),
            modified
        );
        assert!(
            outcomes(first + 1, &app, LeafWork::FromLabelsAhead).is_empty(),
            "unchanged snapshot aliases its prior chunks without encoding again"
        );
        assert_eq!(next.replica[..], this.replica[..]);
        assert!(outcomes(first + 1, &app, LeafWork::LabellingNow).is_empty());
        assert!(
            next_claim.verify(&proof).is_err(),
            "an epoch's proof replayed for the next"
        );
        assert!(claim.verify(&next_proof).is_err());
        store.sweep(first + 1);
        assert_eq!(ready(), labelled, "the labels serve the next epochs");

        // The data outgrows the count labelled: labelled again, at another.
        add(30, 330);
        crdt.commit(2).unwrap();
        let grown = first + 2;
        crate::storage_labels::precompute(store, &crdt, &member, &app, grown).unwrap();
        let captured =
            capture_at(&crdt, &app, grown, &[current_source(&crdt, &app, grown)]).unwrap();
        let exact =
            data_node_count(captured.leaf_data(&captured.prefixes[0]).unwrap().len() as u64);
        let old = store.find(first, &member, &leaf_id, |_| true).unwrap().n;
        assert!(!padded_nodes_allowed(exact, old));
        assert_eq!(ready().len(), 2, "a new count labelled");
        encode_member(&captured, &member, &replicas).unwrap();
        assert_eq!(
            outcomes(grown, &app, LeafWork::FromLabelsAhead),
            vec![LeafOutcome::Completed]
        );
        store.sweep(grown);
        let left = ready();
        assert_eq!(left.len(), 1, "the old count went at the sweep");
        assert_ne!(left, labelled);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        quil_types::consensus::set_stable_replica_key_epoch_for_thread(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An epoch proof is not sent again until GLOBAL had
    /// [`seal_retry_frames`] to record it from when it went out: a part
    /// claimed long before (a seal relabelling, the node's batch waiting)
    /// was sent again a minute after its proof landed, and GLOBAL refused it
    /// as settling an epoch already settled.
    #[test]
    fn an_epoch_proof_retry_waits_from_when_it_went_out() {
        let (member, app, epoch) = ([0x7A; 32], [0x7B; 32], 41);
        let retry = seal_retry_frames();
        assert_eq!(claim_epoch_proof(&member, &app, epoch, 1000), Some(1));
        // Its proof goes out just before the claim's clock would run out.
        note_global_frame(1000 + retry - 1);
        note_epoch_proof_published(&member, &app, epoch);
        assert_eq!(
            claim_epoch_proof(&member, &app, epoch, 1000 + retry),
            None,
            "sent again right after its proof went out, timed from its claim"
        );
        assert_eq!(
            claim_epoch_proof(&member, &app, epoch, 1000 + 2 * retry - 2),
            None
        );
        assert_eq!(
            claim_epoch_proof(&member, &app, epoch, 1000 + 2 * retry - 1),
            Some(2)
        );
        // A seat never claimed here gets no clock.
        note_epoch_proof_published(&member, &[0x7C; 32], epoch);
        assert_eq!(epoch_proof_sent_at(&member, &[0x7C; 32], epoch), None);
    }

    /// An epoch's replicas are evicted only once GLOBAL is past its
    /// settlement window: a settlement finding them gone finds its window
    /// closed, and one within it finds them.
    #[test]
    fn replicas_are_evicted_only_past_their_settlement_window() {
        for current in 1..12 {
            note_replica_eviction(current);
            let keep_from = crate::app_shard_metadata::replica_keep_from(current);
            for epoch in 0..keep_from {
                assert!(
                    settlement_closed(epoch, 0),
                    "epoch {epoch} evicted in {current}"
                );
            }
            assert!(
                !settlement_closed(current - 1, 0),
                "epoch {} settles during {current}",
                current - 1
            );
        }
    }

    /// How the leaves of `filter` for `epoch` doing `work` ended, in order
    /// ([`LeafProgress::end`]).
    fn outcomes(epoch: u64, filter: &[u8], work: LeafWork) -> Vec<LeafOutcome> {
        running_leaves()
            .ended
            .iter()
            .filter(|(e, f, w, _)| *e == epoch && f == filter && *w == work)
            .map(|&(.., outcome)| outcome)
            .collect()
    }

    /// An encode whose renewal's grace frame passed stops, leaving the
    /// seat's snapshot unencoded, and one not started is not started; the
    /// labelling of a leaf as by a process that keeps no labels stops too
    /// and is otherwise unchanged.
    #[test]
    fn an_encode_past_its_renewals_grace_stops() {
        let crdt = test_crdt();
        let app = [0x7Du8; 32];
        for d in 0..30u8 {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(d.wrapping_mul(5), d),
                },
                &vec![d; 300],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let epoch = 6;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let captured =
            capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        let replicas =
            || ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let (stopped, whole, unchanged) = (replicas(), replicas(), replicas());
        let looks = std::sync::atomic::AtomicUsize::new(0);
        let late = || looks.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 3;
        assert!(encode_member_until(&captured, &[0x62; 32], &stopped, None, &late).is_err());
        assert_eq!(stopped.get_partition(epoch, &app).unwrap(), None);
        let ended = outcomes(epoch, &app, LeafWork::LabellingNow);
        assert!(
            !ended.is_empty() && ended.iter().all(|&o| o == LeafOutcome::Grace),
            "a leaf stopped at the grace ended as {ended:?}"
        );
        encode_member_until(&captured, &[0x62; 32], &unchanged, None, &|| false).unwrap();
        encode_member_with(&captured, &[0x62; 32], &whole, None).unwrap();
        for prefix in &captured.prefixes {
            let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix);
            let expected = quil_crypto::storage_proof::encode_leaf(
                &captured.leaf_data(prefix).unwrap(),
                &quil_crypto::sdr::replica_key(&[0x62; 32], &leaf_id, epoch),
                &quil_crypto::sdr::SdrParams::default(),
            );
            let stored = unchanged.get_hash(epoch, &leaf_id).unwrap().unwrap();
            assert_eq!(stored.registration_root, expected.registration_root());
            assert_eq!(stored, whole.get_hash(epoch, &leaf_id).unwrap().unwrap());
        }

        // The background job: not started past the grace.
        let member = vec![0x63u8; 32];
        note_grace_passed(&member, epoch);
        assert!(grace_passed(&member, epoch) && !grace_passed(&[0x62; 32], epoch));
        let target = replicas();
        let lane = b"test lane: past grace".to_vec();
        request_member(
            crdt.clone(),
            target.clone(),
            member,
            &lane,
            app.to_vec(),
            epoch,
            vec![current_source(&crdt, &app, epoch)],
        );
        lanes_end(&[&lane]);
        assert_eq!(target.get_partition(epoch, &app).unwrap(), None);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// Work due now (a renewal's snapshot) asked for while a leaf is
    /// labelled ahead waits no longer than a short bound for its memory,
    /// and the labelling ahead still completes once that work is done
    /// (2026-10-28: a node's snapshots waited 40 minutes behind one leaf
    /// labelled ahead, past their renewal's grace).
    #[test]
    fn work_due_now_waits_briefly_behind_a_leaf_labelled_ahead() {
        use crate::storage_labels::{ample_space, precompute, precomputed, LabelStore};
        use std::time::{Duration, Instant};
        const BOUND: Duration = Duration::from_secs(2);
        let crdt = test_crdt();
        let app = [0x7Eu8; 32];
        for d in 0..12u8 {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(d.wrapping_mul(3), d),
                },
                &vec![d; 16 << 10],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let epoch = 6;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let captured =
            capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        assert_eq!(captured.prefixes.len(), 1);
        let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, &captured.prefixes[0]);
        let dir = std::env::temp_dir().join(format!("quil-labels-yield-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store: &'static LabelStore =
            Box::leak(Box::new(LabelStore::with_space(dir.clone(), ample_space())));
        let member = [0x64u8; 32];
        let (done_tx, done) = std::sync::mpsc::channel();
        let labelling = crdt.clone();
        let started = Instant::now();
        std::thread::spawn(move || {
            quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
            let result = precompute(store, &labelling, &member, &app, epoch);
            done_tx.send(result).unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(60);
        while !running_leaves()
            .leaves
            .values()
            .any(|leaf| leaf.work == LeafWork::LabellingAhead)
        {
            assert!(Instant::now() < deadline, "the leaf is labelled ahead");
            std::thread::sleep(Duration::from_millis(5));
        }
        let asked = Instant::now();
        let due = crate::storage_jobs::reserve(u64::MAX / 4);
        let waited = asked.elapsed();
        let finished = store.find(epoch, &member, &leaf_id, |_| true).is_some();
        assert!(
            waited < BOUND && !finished,
            "work due now waited {waited:?} for its memory behind a leaf labelled ahead \
             (the labelling ran to its end first: {finished}; it started {:?} before)",
            asked.duration_since(started)
        );
        drop(due);
        let result = done
            .recv_timeout(Duration::from_secs(300))
            .expect("the labelling ahead completes once the work due now is done");
        result.unwrap();
        assert!(precomputed(&member, &app, epoch));
        assert!(
            store.find(epoch, &member, &leaf_id, |_| true).is_some(),
            "the leaf is labelled ahead after all"
        );
        assert_eq!(
            outcomes(epoch, &app, LeafWork::LabellingAhead),
            vec![LeafOutcome::Yielded, LeafOutcome::Completed]
        );
        let _ = std::fs::remove_dir_all(&dir);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// Labelling ahead for an epoch once GLOBAL reached its snapshot frame
    /// labels nothing and reads no leaf's data; a frame before it, it labels
    /// as before (2026-10-28: a node labelled an epoch's leaves ahead for 68
    /// minutes after their renewal's grace had passed).
    #[test]
    fn labelling_ahead_past_its_snapshot_frame_labels_nothing() {
        use crate::storage_labels::{ample_space, files_under, precompute, LabelStore};
        let crdt = test_crdt();
        let app = [0x7Fu8; 32];
        for d in 0..30u8 {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(d.wrapping_mul(5), d),
                },
                &vec![d; 300],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let epoch = 6;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let captured =
            capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        assert!(!captured.prefixes.is_empty());
        let dir = std::env::temp_dir().join(format!("quil-labels-expired-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = LabelStore::with_space(dir.clone(), ample_space());
        let snapshot_frame = quil_types::consensus::storage_snapshot_frame(epoch);
        let (before, past) = ([0x65u8; 32], [0x66u8; 32]);
        note_global_frame(snapshot_frame - 1);
        precompute(&store, &crdt, &before, &app, epoch).unwrap();
        let labelled = files_under(&dir).len();
        assert!(
            labelled > 0,
            "labels were built from metadata before the snapshot frame"
        );
        note_global_frame(snapshot_frame);
        precompute(&store, &crdt, &past, &app, epoch).unwrap();
        assert_eq!(
            files_under(&dir).len(),
            labelled,
            "labelling ahead past the epoch's snapshot frame wrote labels"
        );
        for prefix in &captured.prefixes {
            let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix);
            assert!(
                store.find(epoch, &before, &leaf_id, |_| true).is_some(),
                "labelled a frame before the snapshot frame"
            );
            assert!(store.find(epoch, &past, &leaf_id, |_| true).is_none());
        }
        let _ = std::fs::remove_dir_all(&dir);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// A shard of `app` whose data is one leaf, long enough to label that a
    /// test sees it labelled: the shard's store and the leaf's id.
    fn one_long_leaf(app: [u8; 32], epoch: u64) -> (Arc<HypergraphCrdt>, Vec<u8>) {
        leaf_of(app, epoch, 12)
    }

    /// [`one_long_leaf`] of `values` values of 16 KiB.
    fn leaf_of(app: [u8; 32], epoch: u64, values: u8) -> (Arc<HypergraphCrdt>, Vec<u8>) {
        let crdt = test_crdt();
        for d in 0..values {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(d.wrapping_mul(3), d),
                },
                &vec![d; 16 << 10],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let captured =
            capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        assert_eq!(captured.prefixes.len(), 1);
        let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, &captured.prefixes[0]);
        (crdt, leaf_id)
    }

    /// Labelling ahead on a thread of its own ([`label_ahead_in_background`]).
    struct LabellingAhead {
        done: std::sync::mpsc::Receiver<Result<()>>,
        thread: std::thread::JoinHandle<()>,
        /// Handles of the store before the thread took one.
        held: usize,
        /// The shard whose leaf it labels.
        app: [u8; 32],
    }

    impl LabellingAhead {
        /// The labelling's result, once its thread has ended. The thread
        /// holds the store: a test that returns before it ends lets it close
        /// the store while the process exits, which aborts the process
        /// ("pthread lock: Invalid argument"; CI 2026-10-31).
        fn ended(self, crdt: &Arc<HypergraphCrdt>) -> Result<()> {
            self.ended_within(crdt, std::time::Duration::from_secs(60))
        }

        /// [`Self::ended`], waiting for the labelling to end as long as it
        /// makes progress: it fails when the layers labelled have not changed
        /// for `stall`. A bound on the whole labelling would be a bound on
        /// the host's load, which labels at a fraction of its speed on a busy
        /// runner (2026-11-03: over 60 s against 27 s idle, with the
        /// labelling going on).
        fn ended_within(
            self,
            crdt: &Arc<HypergraphCrdt>,
            stall: std::time::Duration,
        ) -> Result<()> {
            use std::sync::mpsc::RecvTimeoutError;
            use std::time::{Duration, Instant};
            let mut seen = (None, Instant::now());
            let result = loop {
                match self.done.recv_timeout(Duration::from_millis(250)) {
                    Ok(result) => break result,
                    Err(RecvTimeoutError::Timeout) => {
                        let layers = layers_done(&self.app, LeafWork::LabellingAhead);
                        if layers != seen.0 {
                            seen = (layers, Instant::now());
                        }
                        assert!(
                            seen.1.elapsed() < stall,
                            "the labelling ahead made no progress for {stall:?}, at layers {layers:?}"
                        );
                    }
                    Err(RecvTimeoutError::Disconnected) => {
                        panic!("the labelling ahead's thread ended without a result")
                    }
                }
            };
            self.thread.join().expect("the labelling ahead's thread");
            assert_eq!(
                Arc::strong_count(crdt),
                self.held,
                "the labelling ahead's thread still holds the store"
            );
            result
        }
    }

    /// Label `member`'s leaves of `app` ahead for `epoch` into `store` on a
    /// thread of its own, and return once a leaf of `app` is being labelled
    /// ahead.
    fn label_ahead_in_background(
        store: &'static crate::storage_labels::LabelStore,
        crdt: &Arc<HypergraphCrdt>,
        member: [u8; 32],
        app: [u8; 32],
        epoch: u64,
    ) -> LabellingAhead {
        use std::time::{Duration, Instant};
        let (done_tx, done) = std::sync::mpsc::channel();
        let held = Arc::strong_count(crdt);
        let crdt = crdt.clone();
        let thread = std::thread::spawn(move || {
            quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
            let result = crate::storage_labels::precompute(store, &crdt, &member, &app, epoch);
            done_tx.send(result).unwrap();
            // As a loaded runner may: the test goes on before this thread
            // drops its handle of the store.
            std::thread::sleep(Duration::from_millis(50));
        });
        let deadline = Instant::now() + Duration::from_secs(60);
        while !running_leaves()
            .leaves
            .values()
            .any(|leaf| leaf.work == LeafWork::LabellingAhead && leaf.filter == app)
        {
            assert!(Instant::now() < deadline, "the leaf is labelled ahead");
            std::thread::sleep(Duration::from_millis(5));
        }
        LabellingAhead {
            done,
            thread,
            held,
            app,
        }
    }

    /// Whatever `dir` holds is whole layers labelled ahead and their
    /// manifest, for the snapshot to go on from: no labels complete.
    fn only_whole_layers_kept(dir: &std::path::Path) {
        for file in crate::storage_labels::files_under(dir) {
            let kind = file.extension().and_then(|kind| kind.to_str());
            assert!(
                matches!(kind, Some("layers" | "kept")),
                "{} left",
                file.display()
            );
        }
    }

    /// Layers labelled so far of the leaf of `app` doing `work`, if one runs.
    fn layers_done(app: &[u8], work: LeafWork) -> Option<usize> {
        running_leaves()
            .leaves
            .values()
            .find(|leaf| leaf.filter == app && leaf.work == work)
            .and_then(|leaf| leaf.layers)
            .map(|(_, done, _)| done)
    }

    /// A snapshot's leaf labelled now and given up (the node stopping, say)
    /// keeps its whole layers on disk, and the next process's encode goes
    /// on from them, each checked against its digest: a restart costs at
    /// most the layer it was labelling, and the replica is the one encoded
    /// at once (2026-11-01: a restart while a seat's leaf was labelled at
    /// its snapshot labelled it again from its first layer). Past the
    /// renewal's grace what it kept goes, and the encode removes earlier
    /// epochs' labels first.
    #[test]
    fn a_snapshot_encode_given_up_goes_on_after_a_restart_from_its_whole_layers() {
        use crate::storage_labels::{ample_space, files_under, LabelStore};
        let (app, member, epoch) = ([0x84u8; 32], [0x6Bu8; 32], 6);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let (crdt, leaf_id) = one_long_leaf(app, epoch);
        let captured =
            capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        let exact = quil_crypto::storage_proof::data_node_count(
            captured.leaf_data(&captured.prefixes[0]).unwrap().len() as u64,
        );
        let replicas =
            || ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let dir = std::env::temp_dir().join(format!("quil-labels-restart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Labels of an earlier epoch a crash left.
        let stale = dir.join((epoch - 1).to_string()).join("leaf");
        std::fs::create_dir_all(&stale).unwrap();
        std::fs::write(stale.join("64.layers"), [1u8; 64]).unwrap();

        let before = LabelStore::with_space(dir.clone(), ample_space());
        let stopped = replicas();
        let stop = || layers_done(&app, LeafWork::LabellingNow).is_some_and(|done| done >= 3);
        assert!(encode_member_until(&captured, &member, &stopped, Some(&before), &stop).is_err());
        assert_eq!(stopped.get_partition(epoch, &app).unwrap(), None);
        assert!(
            !dir.join((epoch - 1).to_string()).exists(),
            "earlier epochs' labels go first"
        );
        drop(before);
        // A crash midway through writing the fourth layer left part of it.
        let layers = files_under(&dir)
            .into_iter()
            .find(|file| file.extension().is_some_and(|kind| kind == "layers"))
            .expect("whole layers kept");
        let layer = exact * quil_crypto::storage_proof::NODE_BYTES as u64;
        assert_eq!(std::fs::metadata(&layers).unwrap().len(), 3 * layer);
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&layers)
            .unwrap();
        std::io::Write::write_all(&mut file, &[0xAB; 1000]).unwrap();
        drop(file);

        // The next process.
        let after = LabelStore::with_space(dir.clone(), ample_space());
        assert_eq!(
            after.resumable(epoch, &member, &leaf_id, |_| true),
            Some((exact, 3))
        );
        let resumed = replicas();
        encode_member_until(&captured, &member, &resumed, Some(&after), &|| false).unwrap();
        assert_eq!(after.resumed(), vec![(leaf_id.clone(), exact, 3)]);
        let at_once = replicas();
        encode_member_with(&captured, &member, &at_once, None).unwrap();
        let stored = resumed.get_hash(epoch, &leaf_id).unwrap();
        assert!(stored.is_some());
        assert_eq!(stored, at_once.get_hash(epoch, &leaf_id).unwrap());
        assert_eq!(
            resumed.get_partition(epoch, &app).unwrap(),
            at_once.get_partition(epoch, &app).unwrap()
        );
        assert!(
            after
                .find(epoch, &member, &leaf_id, |n| n == exact)
                .is_some(),
            "kept for the seal"
        );
        assert!(
            files_under(&dir)
                .iter()
                .all(|file| file.extension().is_none_or(|kind| kind != "kept")),
            "complete, no manifest is left"
        );

        // Past the renewal's grace, a leaf given up keeps nothing.
        let late = [0x6Cu8; 32];
        let given_up = LabelStore::with_space(dir.clone(), ample_space());
        let stop = || {
            let done = layers_done(&app, LeafWork::LabellingNow).is_some_and(|done| done >= 2);
            if done {
                note_grace_passed(&late, epoch);
            }
            done
        };
        assert!(
            encode_member_until(&captured, &late, &replicas(), Some(&given_up), &stop).is_err()
        );
        assert_eq!(given_up.resumable(epoch, &late, &leaf_id, |_| true), None);
        assert_eq!(
            files_under(&dir)
                .iter()
                .filter(|file| file.extension().is_some_and(|kind| kind == "layers"))
                .count(),
            1,
            "only the first member's labels"
        );
        let _ = std::fs::remove_dir_all(&dir);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// Labelling ahead given up at its epoch's snapshot frame keeps its
    /// whole layers, and the snapshot goes on from them at the count they
    /// were labelled at, which its data may register: the replica is the
    /// leaf encoded at once at that count (2026-11-01: labelling ahead
    /// dropped a leaf of 15 million nodes' layers at the snapshot frame, and
    /// the snapshot, labelling it from its first layer, missed the renewal's
    /// grace).
    #[test]
    fn a_snapshot_goes_on_from_the_layers_labelled_ahead_by_its_snapshot_frame() {
        use crate::storage_labels::{ample_space, files_under, LabelStore};
        use quil_crypto::storage_proof::{data_node_count, precompute_nodes};
        use std::time::{Duration, Instant};
        let (app, member, epoch) = ([0x85u8; 32], [0x6Du8; 32], 6);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let (crdt, leaf_id) = leaf_of(app, epoch, 32);
        let dir =
            std::env::temp_dir().join(format!("quil-labels-ahead-kept-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store: &'static LabelStore =
            Box::leak(Box::new(LabelStore::with_space(dir.clone(), ample_space())));
        let labelling = label_ahead_in_background(store, &crdt, member, app, epoch);
        let deadline = Instant::now() + Duration::from_secs(120);
        while !layers_done(&app, LeafWork::LabellingAhead).is_some_and(|done| done >= 1) {
            assert!(Instant::now() < deadline, "a layer is labelled ahead");
            std::thread::sleep(Duration::from_millis(1));
        }
        note_global_frame(quil_types::consensus::storage_snapshot_frame(epoch));
        labelling.ended(&crdt).unwrap();
        assert_eq!(
            outcomes(epoch, &app, LeafWork::LabellingAhead),
            vec![LeafOutcome::Expired],
            "given up before its last layer"
        );
        only_whole_layers_kept(&dir);
        let captured =
            capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        let data = captured.leaf_data(&captured.prefixes[0]).unwrap();
        let ahead = precompute_nodes(data_node_count(data.len() as u64));
        let (count, kept) = store
            .resumable(epoch, &member, &leaf_id, |_| true)
            .expect("its whole layers kept");
        assert_eq!(count, ahead);
        assert!(kept >= 1, "{kept} layers kept");

        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        encode_member_until(&captured, &member, &replicas, Some(store), &|| false).unwrap();
        assert_eq!(store.resumed(), vec![(leaf_id.clone(), ahead, kept)]);
        let expected = quil_crypto::storage_proof::encode_leaf_at(
            &data,
            &quil_crypto::sdr::replica_key(&member, &leaf_id, epoch),
            &quil_crypto::sdr::SdrParams::default(),
            ahead,
            &mut |_, _| {},
        );
        let stored = replicas.get_hash(epoch, &leaf_id).unwrap().unwrap();
        assert_eq!(stored.registration_root, expected.registration_root());
        assert_eq!(stored.cap, expected.replica_cap.to_bytes());
        assert!(store
            .find(epoch, &member, &leaf_id, |n| n == ahead)
            .is_some());
        let mut kinds: Vec<String> = files_under(&dir)
            .iter()
            .filter_map(|file| file.file_name()?.to_str().map(str::to_string))
            .collect();
        kinds.sort();
        assert_eq!(
            kinds,
            ["cap", "columns", "layers", "ready"].map(|kind| format!("{ahead}.{kind}"))
        );
        let _ = std::fs::remove_dir_all(&dir);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// A leaf being labelled ahead is given up, keeping no more than its
    /// whole layers, once GLOBAL reaches its epoch's snapshot frame.
    #[test]
    fn labelling_ahead_stops_at_its_snapshot_frame() {
        use crate::storage_labels::{ample_space, LabelStore};
        let (app, member, epoch) = ([0x81u8; 32], [0x68u8; 32], 6);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let (crdt, leaf_id) = one_long_leaf(app, epoch);
        let dir = std::env::temp_dir().join(format!("quil-labels-stops-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store: &'static LabelStore =
            Box::leak(Box::new(LabelStore::with_space(dir.clone(), ample_space())));
        let labelling = label_ahead_in_background(store, &crdt, member, app, epoch);
        note_global_frame(quil_types::consensus::storage_snapshot_frame(epoch));
        labelling.ended(&crdt).unwrap();
        assert!(
            store.find(epoch, &member, &leaf_id, |_| true).is_none(),
            "the labelling ahead ran on past the epoch's snapshot frame"
        );
        assert_eq!(
            outcomes(epoch, &app, LeafWork::LabellingAhead),
            vec![LeafOutcome::Expired]
        );
        only_whole_layers_kept(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// Labelling ahead that gave its memory back to work due now gives up,
    /// rather than label its leaf again from its start, when GLOBAL reached
    /// the epoch's snapshot frame meanwhile (2026-10-28: a node labelled an
    /// epoch's leaf ahead again after that epoch's renewal's grace).
    #[test]
    fn labelling_ahead_that_yielded_past_its_snapshot_frame_gives_up() {
        use crate::storage_labels::{ample_space, LabelStore};
        let (app, member, epoch) = ([0x82u8; 32], [0x69u8; 32], 6);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let (crdt, leaf_id) = one_long_leaf(app, epoch);
        let dir = std::env::temp_dir().join(format!("quil-labels-resume-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store: &'static LabelStore =
            Box::leak(Box::new(LabelStore::with_space(dir.clone(), ample_space())));
        let labelling = label_ahead_in_background(store, &crdt, member, app, epoch);
        // Granted once the labelling ahead gives its memory back.
        let due = crate::storage_jobs::reserve(u64::MAX / 4);
        note_global_frame(quil_types::consensus::storage_snapshot_frame(epoch));
        drop(due);
        labelling.ended(&crdt).unwrap();
        assert!(
            store.find(epoch, &member, &leaf_id, |_| true).is_none(),
            "the leaf was labelled ahead again past the epoch's snapshot frame"
        );
        // Given back to the work due now, or given up at the snapshot frame
        // as it was given back: never labelled to its end.
        let ended = outcomes(epoch, &app, LeafWork::LabellingAhead);
        assert!(
            matches!(
                ended.as_slice(),
                [LeafOutcome::Yielded] | [LeafOutcome::Expired]
            ),
            "{ended:?}"
        );
        only_whole_layers_kept(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// Labelling ahead that gave its memory back to work due now labels its
    /// leaf again as soon as its memory fits beside that work, while the work
    /// still holds its own (2026-11-01: labelling ahead waited until no work
    /// due now had held memory for a minute, through every seat's snapshot,
    /// and no large leaf was labelled ahead).
    #[test]
    fn labelling_ahead_that_yielded_resumes_beside_work_due_now_once_it_fits() {
        use crate::storage_labels::{ample_space, LabelStore};
        use std::sync::mpsc;
        use std::time::Duration;
        const GIB: u64 = 1 << 30;
        // Work due now holding memory until its release is dropped.
        let hold = |bytes: u64| {
            let (granted_tx, granted) = mpsc::channel();
            let (release, released) = mpsc::channel::<()>();
            std::thread::spawn(move || {
                let _memory = crate::storage_jobs::reserve(bytes);
                granted_tx.send(()).unwrap();
                let _ = released.recv();
            });
            (granted, release)
        };
        assert!(
            crate::storage_jobs::job_slots() >= 2,
            "two jobs hold memory side by side"
        );
        // 40 GiB available: the jobs share 30.
        crate::storage_jobs::set_available_for_test(Some(40 * GIB));
        let (app, member, epoch) = ([0x86u8; 32], [0x6Du8; 32], 6);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let (crdt, leaf_id) = one_long_leaf(app, epoch);
        let dir = std::env::temp_dir().join(format!("quil-labels-beside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store: &'static LabelStore =
            Box::leak(Box::new(LabelStore::with_space(dir.clone(), ample_space())));
        let (first, first_release) = hold(20 * GIB);
        first
            .recv_timeout(Duration::from_secs(10))
            .expect("alone, it runs");
        let labelling = label_ahead_in_background(store, &crdt, member, app, epoch);
        // 10 GiB more fit beside the first only once the leaf gives its
        // memory back.
        let (second, second_release) = hold(10 * GIB);
        second
            .recv_timeout(Duration::from_secs(10))
            .expect("the labelling ahead gives its memory back to work due now");
        // Once the first ends, the leaf's memory fits beside the second.
        drop(first_release);
        labelling
            .ended_within(&crdt, Duration::from_secs(300))
            .unwrap();
        assert!(
            store.find(epoch, &member, &leaf_id, |_| true).is_some(),
            "the leaf is labelled ahead beside the work due now"
        );
        assert_eq!(
            outcomes(epoch, &app, LeafWork::LabellingAhead),
            vec![LeafOutcome::Yielded, LeafOutcome::Completed]
        );
        drop(second_release);
        let _ = std::fs::remove_dir_all(&dir);
        crate::storage_jobs::set_available_for_test(None);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// A renewal's leaf labelled now pauses labelling ahead beside it but for
    /// one leaf, the most urgent, which goes on
    /// (`crate::storage_jobs::ahead_beside_due`); the paused leaf keeps
    /// its memory and labels on to its end once the leaf labelled now has
    /// ended (2026-11-01: beside three or four leaves labelled ahead, a
    /// renewal's leaf estimated at 37 minutes was still labelled at its
    /// grace, 3,137 s in).
    #[test]
    fn labelling_ahead_pauses_while_a_renewals_leaf_is_labelled_now() {
        use crate::storage_labels::{ample_space, LabelStore};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};
        const GIB: u64 = 1 << 30;
        crate::storage_jobs::set_available_for_test(Some(40 * GIB));
        // Three places, for the urgent leaf, the one labelled ahead and the
        // renewal's: with two, as on a 3-CPU runner, the renewal's leaf asks
        // the one labelled ahead to give its memory back instead of pausing it.
        crate::storage_jobs::set_job_slots_for_test(3);
        let (app, member, epoch) = ([0x87u8; 32], [0x6Eu8; 32], 6);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let (crdt, leaf_id) = one_long_leaf(app, epoch);
        // A renewal's shard of one small leaf, which its snapshot labels now.
        let renewal = [0x88u8; 32];
        let shard = test_crdt();
        for d in 0..30u8 {
            shard
                .add_vertex(
                    &Location {
                        app_address: renewal,
                        data_address: address(d.wrapping_mul(7), d),
                    },
                    &vec![d; 300],
                )
                .unwrap();
        }
        shard.commit(1).unwrap();
        let captured = capture_at(
            &shard,
            &renewal,
            epoch,
            &[current_source(&shard, &renewal, epoch)],
        )
        .unwrap();
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let dir = std::env::temp_dir().join(format!("quil-labels-pause-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store: &'static LabelStore =
            Box::leak(Box::new(LabelStore::with_space(dir.clone(), ample_space())));
        // A leaf only labelling ahead registers: more urgent than the one
        // labelled below, which its snapshot could label within the grace.
        let urgent = crate::storage_jobs::reserve_ahead(
            GIB,
            crate::storage_jobs::AheadOrder {
                deferrable: false,
                seat_leaves: 1,
                seat: 0,
                leaf: 0,
            },
            epoch,
            &|| false,
        )
        .expect("it fits");
        let labelling = label_ahead_in_background(store, &crdt, member, app, epoch);
        let (looked, paused, urgent_paused) = (
            AtomicBool::new(false),
            AtomicBool::new(false),
            AtomicBool::new(false),
        );
        let why = std::sync::Mutex::new(String::new());
        // Looked at while the renewal's leaf is labelled now.
        let stop = || {
            if crate::storage_jobs::labelling_now_count() > 0
                && !looked.swap(true, Ordering::SeqCst)
            {
                // It looks every 1,024 nodes, so it pauses within the layer
                // it labels: wait as long as that takes on this runner,
                // failing once it goes on into a second layer, ends, or makes
                // no progress for a minute.
                let start = layers_done(&app, LeafWork::LabellingAhead);
                let mut seen = (start, Instant::now());
                while crate::storage_jobs::pausing_count() == 0 {
                    let layers = layers_done(&app, LeafWork::LabellingAhead);
                    if layers != seen.0 {
                        seen = (layers, Instant::now());
                    }
                    let gone = layers
                        .zip(start)
                        .map_or(0, |(now, then)| now.saturating_sub(then));
                    let stalled = seen.1.elapsed() >= Duration::from_secs(60);
                    if gone >= 2 || (start.is_some() && layers.is_none()) || stalled {
                        *why.lock().unwrap() = format!(
                            "from layer {start:?} it reached {layers:?}, stalled: {stalled}"
                        );
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                paused.store(crate::storage_jobs::pausing_count() > 0, Ordering::SeqCst);
                urgent_paused.store(urgent.paused(), Ordering::SeqCst);
            }
            false
        };
        encode_member_until(&captured, &[0x64; 32], &replicas, None, &stop).unwrap();
        assert!(
            paused.load(Ordering::SeqCst),
            "labelling ahead paused while the renewal's leaf was labelled now: {}",
            why.lock().unwrap()
        );
        assert!(
            !urgent_paused.load(Ordering::SeqCst),
            "the most urgent leaf labelled ahead went on beside it"
        );
        labelling.ended(&crdt).unwrap();
        assert!(
            store.find(epoch, &member, &leaf_id, |_| true).is_some(),
            "the paused leaf labelled on to its end"
        );
        assert_eq!(
            outcomes(epoch, &app, LeafWork::LabellingAhead),
            vec![LeafOutcome::Completed],
            "it paused rather than gave its memory back"
        );
        assert_eq!(crate::storage_jobs::pausing_count(), 0);
        drop(urgent);
        let _ = std::fs::remove_dir_all(&dir);
        crate::storage_jobs::set_available_for_test(None);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// A leaf is labelled at its snapshot only when its estimate ends by the
    /// renewal's grace frame (2026-10-28: a leaf of 30 million nodes labelled
    /// for 75 minutes of a 54-minute grace).
    #[test]
    fn a_leaf_labelled_now_must_end_by_the_grace_frame() {
        let epoch = 1317;
        let snapshot = quil_types::consensus::storage_snapshot_frame(epoch);
        let grace = snapshot + crate::app_shard_metadata::storage_snapshot_grace();
        assert_eq!((snapshot, grace), (947_536, 947_856));
        // About 75 minutes against 320 frames of 10 s.
        assert_eq!(misses_grace(epoch, 30_000_000, 0, snapshot), Some(320));
        // Measured at 2,406 s: it ends within 320 frames, not 200.
        assert_eq!(misses_grace(epoch, 16_182_813, 0, snapshot), None);
        assert_eq!(misses_grace(epoch, 16_182_813, 0, grace - 200), Some(200));
        assert_eq!(misses_grace(epoch, 1_000, 0, grace - 1), None);
        assert_eq!(misses_grace(epoch, 1_000_000, 0, grace), Some(0));
    }

    /// A leaf whose labelling would take more than half the renewal's grace
    /// is labelled ahead with those that register only from labels computed
    /// ahead, though its snapshot could end it by the grace frame on its
    /// estimate alone (2026-11-01: one of 15 million nodes estimated at 37
    /// minutes was still labelled at its grace, 3,137 s in).
    #[test]
    fn a_leaf_taking_over_half_the_grace_is_not_left_to_its_snapshot() {
        let epoch = 1317;
        // 37 minutes, within the 320 frames of 10 s but over half of them.
        assert_eq!(label_estimate(15_000_000).as_secs() / 60, 37);
        let snapshot = quil_types::consensus::storage_snapshot_frame(epoch);
        assert_eq!(misses_grace(epoch, 15_000_000, 0, snapshot), None);
        assert!(!labels_within_grace(epoch, 15_000_000));
        // Half the grace is 1,600 s: the most nodes estimated within it, and
        // one more.
        assert_eq!(label_estimate(10_744_129).as_secs(), 1_600);
        assert_eq!(label_estimate(10_744_130).as_secs(), 1_601);
        assert!(labels_within_grace(epoch, 10_744_129));
        assert!(!labels_within_grace(epoch, 10_744_130));
        assert!(labels_within_grace(epoch, 1_000_000));
    }

    /// A seat's snapshot whose leaf cannot be labelled by the renewal's grace
    /// frame is given up rather than started: nothing is encoded, and the
    /// seat renews without a storage registration at once, before that frame.
    #[test]
    fn a_snapshot_that_cannot_end_by_the_grace_frame_is_given_up() {
        let crdt = test_crdt();
        let app = [0x83u8; 32];
        for d in 0..12u8 {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(d.wrapping_mul(3), d),
                },
                &vec![d; 64 << 10],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let (member, epoch) = (vec![0x6Au8; 32], 6);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let snapshot_frame = quil_types::consensus::storage_snapshot_frame(epoch);
        // At the grace frame no leaf's labelling ends by it.
        note_global_frame(snapshot_frame + crate::app_shard_metadata::storage_snapshot_grace());
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let lane = b"test lane: given up".to_vec();
        request_member(
            crdt.clone(),
            replicas.clone(),
            member.clone(),
            &lane,
            app.to_vec(),
            epoch,
            vec![current_source(&crdt, &app, epoch)],
        );
        lanes_end(&[&lane]);
        assert_eq!(replicas.get_partition(epoch, &app).unwrap(), None);
        assert!(snapshot_given_up(&member, &app, epoch));
        assert!(!snapshot_given_up(&member, &[0x84; 32], epoch));
        let roots = crate::app_shard_metadata::compute_storage_confirm(
            &crdt,
            &replicas,
            &[app.to_vec()],
            &member,
            epoch,
            64,
            &quil_crypto::sdr::SdrParams::default(),
            snapshot_frame + 30,
            &[],
        )
        .expect("a seat whose snapshot was given up does not wait for it");
        assert!(roots[0].entries.is_empty());
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// A seat whose leaf cannot be labelled by the renewal's grace frame even
    /// at the fewest nodes its values allow is given up before the leaf asks
    /// for memory, so it neither waits for memory other work holds nor takes
    /// a place before other seats' leaves; a seat whose leaf could still end
    /// by then asks for its memory and waits as before (2026-11-01: ten seats'
    /// large leaves waited for memory through the grace each epoch, and work
    /// labelled ahead gave its memory back to them).
    #[test]
    fn a_seat_certain_to_miss_its_grace_is_given_up_before_it_asks_for_memory() {
        use std::time::Duration;
        let crdt = test_crdt();
        let app = [0x85u8; 32];
        for d in 0..12u8 {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(d.wrapping_mul(3), d),
                },
                &vec![d; 64 << 10],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let epoch = 6;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let snapshot_frame = quil_types::consensus::storage_snapshot_frame(epoch);
        let grace_frame = snapshot_frame + crate::app_shard_metadata::storage_snapshot_grace();
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let ask = |member: &[u8], lane: &[u8]| {
            request_member(
                crdt.clone(),
                replicas.clone(),
                member.to_vec(),
                lane,
                app.to_vec(),
                epoch,
                vec![current_source(&crdt, &app, epoch)],
            )
        };
        // Other work holds all the memory: a leaf that asks for it waits.
        let held = crate::storage_jobs::reserve(u64::MAX / 4);
        let (early, late) = ([0x6Bu8; 32], [0x6Cu8; 32]);
        let (early_lane, late_lane) = (
            b"test lane: may end".to_vec(),
            b"test lane: cannot".to_vec(),
        );
        // At the snapshot frame the leaf could end by the grace frame.
        note_global_frame(snapshot_frame);
        ask(&early, &early_lane);
        assert!(
            !crate::storage_jobs::wait_lane_idle(&early_lane, Duration::from_millis(500)),
            "a leaf that could end by the grace frame asks for its memory and waits for it"
        );
        assert!(!snapshot_given_up(&early, &app, epoch));
        // At the grace frame none can.
        note_global_frame(grace_frame);
        ask(&late, &late_lane);
        if let Err(state) = lanes_ended(&[&late_lane]) {
            panic!("a seat certain to miss its grace waited for memory: {state}");
        }
        assert!(snapshot_given_up(&late, &app, epoch));
        // The seat asked earlier is given up too, while it waits: its leaf
        // can no longer end by the grace frame either.
        drop(held);
        lanes_end(&[&early_lane]);
        assert!(snapshot_given_up(&early, &app, epoch));
        assert_eq!(replicas.get_partition(epoch, &app).unwrap(), None);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// A seat's encode is near its renewal's grace frame in the grace's
    /// last 40 of mainnet's 320 frames ([`NEAR_GRACE_SHARE`]), and past it.
    #[test]
    fn an_encode_is_near_its_grace_in_the_graces_last_eighth() {
        let epoch = 6;
        let snapshot_frame = quil_types::consensus::storage_snapshot_frame(epoch);
        assert_eq!(
            crate::app_shard_metadata::storage_snapshot_grace(),
            320,
            "setup: mainnet's grace"
        );
        let end = snapshot_frame + 320;
        println!("NEAR-REACH");
        assert!(!near_grace_at(epoch, snapshot_frame), "TAG-WINDOW");
        assert!(!near_grace_at(epoch, end - 41), "TAG-WINDOW");
        assert!(near_grace_at(epoch, end - 40), "TAG-WINDOW");
        assert!(near_grace_at(epoch, end), "TAG-WINDOW");
        assert!(near_grace_at(epoch, end + 1), "TAG-WINDOW");
    }

    /// How long lanes may stay as they are before a test calls them stalled.
    const LANES_STALL: std::time::Duration = std::time::Duration::from_secs(120);

    /// When what a test waits on last changed.
    struct Progress {
        state: String,
        since: std::time::Instant,
    }

    impl Progress {
        /// Whether the state, `state` at `now`, has not changed for `stall`.
        fn stalled(
            &mut self,
            state: String,
            now: std::time::Instant,
            stall: std::time::Duration,
        ) -> bool {
            if state != self.state {
                *self = Self { state, since: now };
            }
            now.duration_since(self.since) >= stall
        }
    }

    /// What `lanes`, each the lane of the seat on the shard it names, do now:
    /// the job running in each and those queued, its shard's leaves labelled
    /// or encoded now with their layers, and how its leaves ended; then the
    /// memory all storage jobs hold.
    fn lanes_state(lanes: &[&[u8]]) -> String {
        let mut state = String::new();
        for lane in lanes {
            let job = match crate::storage_jobs::lane_state(lane) {
                Some((running, queued)) => format!("runs {running:?}, {queued} queued"),
                None => "idle".into(),
            };
            let running = running_leaves();
            let leaves: Vec<_> = running
                .leaves
                .values()
                .filter(|leaf| leaf.filter == *lane)
                .map(|leaf| (leaf.work, leaf.nodes, leaf.layers))
                .collect();
            let ended: Vec<_> = running
                .ended
                .iter()
                .filter(|(_, filter, ..)| filter == lane)
                .map(|(.., outcome)| outcome)
                .collect();
            state += &format!(
                "lane {}: {job}, leaves (work, nodes, layers from, done, of) {leaves:?}, \
                 ended {ended:?}; ",
                hex::encode(lane)
            );
        }
        state + &format!("{} bytes held", crate::storage_jobs::held_bytes())
    }

    /// Wait until `done`, as long as `lanes` make progress. The error names
    /// what they do: all ended without it, or none changed for `stall`. A
    /// bound on the whole wait would be a bound on the host's load, which
    /// labels at a fraction of its speed on a busy runner (2026-12: over
    /// 120 s, with the labelling going on). Layers are reported only while a
    /// label store is installed (`crate::storage_labels::install_with_space`).
    fn wait_on_lanes(
        lanes: &[&[u8]],
        stall: std::time::Duration,
        done: &dyn Fn() -> bool,
    ) -> std::result::Result<(), String> {
        wait_on_state(lanes, &|| lanes_state(lanes), stall, done)
    }

    /// [`wait_on_lanes`], with what must change for `lanes` to make progress
    /// read by `state`.
    fn wait_on_state(
        lanes: &[&[u8]],
        state: &dyn Fn() -> String,
        stall: std::time::Duration,
        done: &dyn Fn() -> bool,
    ) -> std::result::Result<(), String> {
        let mut progress = Progress {
            state: String::new(),
            since: std::time::Instant::now(),
        };
        loop {
            // Read before `done`: a lane may end between the two.
            let idle = lanes
                .iter()
                .all(|lane| crate::storage_jobs::lane_state(lane).is_none());
            if done() {
                return Ok(());
            }
            let state = state();
            if idle {
                return Err(format!("the lanes ended without it: {state}"));
            }
            if progress.stalled(state, std::time::Instant::now(), stall) {
                return Err(format!("no progress for {stall:?}: {}", progress.state));
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Wait until `done`, as long as `lanes` make progress; the error names
    /// what they do. Unlike [`wait_on_lanes`], the CPU time their jobs use is
    /// progress too: a proof or a sector's repair reports nothing while it
    /// runs. A job that computes for ever is left to nextest's limit.
    pub(crate) fn lanes_until(
        lanes: &[&[u8]],
        done: &dyn Fn() -> bool,
    ) -> std::result::Result<(), String> {
        wait_on_state(lanes, &|| working_state(lanes), LANES_STALL, done)
    }

    /// Let each snapshot job that failed be asked again at once.
    pub(super) fn retry_at_once() {
        job_states()
            .lock()
            .unwrap()
            .retain(|_, job| job.failed.is_none());
    }

    /// [`lanes_until`] no job runs or is queued in `lanes`.
    fn lanes_ended(lanes: &[&[u8]]) -> std::result::Result<(), String> {
        lanes_until(lanes, &|| {
            lanes
                .iter()
                .all(|lane| crate::storage_jobs::lane_state(lane).is_none())
        })
    }

    /// [`lanes_ended`], with a panic that names what the jobs do once they
    /// make no progress.
    #[track_caller]
    pub(crate) fn lanes_end(lanes: &[&[u8]]) {
        if let Err(state) = lanes_ended(lanes) {
            panic!("the storage jobs did not end: {state}");
        }
    }

    /// [`lanes_state`], and the CPU time the process used outside the thread
    /// asking, whose polls are no progress. In whole seconds: a job that only
    /// polls for what it waits on uses far less than one in [`LANES_STALL`].
    fn working_state(lanes: &[&[u8]]) -> String {
        let cpu = cpu_time(libc::CLOCK_PROCESS_CPUTIME_ID)
            .saturating_sub(cpu_time(libc::CLOCK_THREAD_CPUTIME_ID));
        format!("{}, {} CPU s used", lanes_state(lanes), cpu.as_secs())
    }

    /// The CPU time `clock` counts: the process's or the calling thread's.
    fn cpu_time(clock: libc::clockid_t) -> std::time::Duration {
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: clock_gettime writes only the timespec it is given.
        assert_eq!(unsafe { libc::clock_gettime(clock, &mut now) }, 0);
        std::time::Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
    }

    /// A job that computes is progress to [`lanes_end`], though its lane,
    /// leaves and memory stay as they are.
    #[test]
    fn a_job_that_computes_is_progress() {
        use std::time::Duration;
        let lane = b"test lane: computes".as_slice();
        let (start, started) = std::sync::mpsc::channel::<()>();
        let (computed, told) = std::sync::mpsc::channel::<()>();
        let (release, held) = std::sync::mpsc::channel::<()>();
        crate::storage_jobs::spawn(lane, "computing job", move || {
            let _ = started.recv();
            while cpu_time(libc::CLOCK_THREAD_CPUTIME_ID) < Duration::from_secs(2) {
                std::hint::spin_loop();
            }
            let _ = computed.send(());
            let _ = held.recv();
            Ok(())
        });
        let before = working_state(&[lane]);
        start.send(()).unwrap();
        told.recv().unwrap();
        let after = working_state(&[lane]);
        drop(release);
        lanes_end(&[lane]);
        assert_ne!(before, after, "a job's 2 s of computing are no progress");
    }

    /// Lanes that go on changing are waited on however long they take in
    /// all; they stall once they stay as they are for the bound.
    #[test]
    fn lanes_stall_only_without_progress() {
        use std::time::{Duration, Instant};
        let start = Instant::now();
        let mut progress = Progress {
            state: String::new(),
            since: start,
        };
        let step = LANES_STALL - Duration::from_secs(1);
        for layer in 1..=11u32 {
            assert!(
                !progress.stalled(format!("layer {layer}"), start + step * layer, LANES_STALL),
                "layer {layer}, a second within the bound after the one before, is a stall"
            );
        }
        let last = start + step * 11;
        assert!(!progress.stalled("layer 11".into(), last + step, LANES_STALL));
        assert!(
            progress.stalled("layer 11".into(), last + LANES_STALL, LANES_STALL),
            "lanes unchanged for the whole bound are no stall"
        );
    }

    /// A wait that fails names the lane's running job and how many wait
    /// behind it, or that the lane ended without what was waited for.
    #[test]
    fn a_stalled_lane_is_named_with_its_jobs() {
        use std::time::Duration;
        let lane = b"test lane: stalled".as_slice();
        let (release, held) = std::sync::mpsc::channel::<()>();
        crate::storage_jobs::spawn(lane, "held job", move || {
            let _ = held.recv();
            Ok(())
        });
        crate::storage_jobs::spawn(lane, "next job", || Ok(()));
        let stalled = wait_on_lanes(&[lane], Duration::ZERO, &|| false).unwrap_err();
        assert!(
            stalled.starts_with("no progress") && stalled.contains("runs \"held job\", 1 queued"),
            "the stall does not name the lane's jobs: {stalled}"
        );
        drop(release);
        let ended = wait_on_lanes(&[lane], LANES_STALL, &|| false).unwrap_err();
        assert!(
            ended.starts_with("the lanes ended without it") && ended.contains(": idle"),
            "the end does not name the lane: {ended}"
        );
    }

    /// Each shard a split creates encodes its snapshot in a lane of its own
    /// (`crate::app_shard_metadata::request_storage_snapshots`), so both
    /// children are encoded by the grace: the second while the first waits
    /// for memory other work holds, the first once it has it, labelling on
    /// while GLOBAL moves past the frame from which the second would no
    /// longer fit. In its parent seat's lane the second child waited for the
    /// first (at mainnet scale, labelling a child of 16 million nodes took
    /// 1,798 to 1,973 s on a 4-CPU host) and was given up once it started,
    /// though alone it fit the grace, leaving its shard no sealed member
    /// (2026-11-03). Test builds label far slower than the estimates, so the
    /// GLOBAL frame moves only on events, never on time.
    #[test]
    fn each_shard_a_split_creates_encodes_in_a_lane_of_its_own() {
        use std::time::Duration;
        let epoch = 6;
        let snapshot_frame = quil_types::consensus::storage_snapshot_frame(epoch);
        let grace = crate::app_shard_metadata::storage_snapshot_grace();
        // A split of a 32,349,377 node leaf at 10 s frames: each child fits
        // the grace alone, the second not once the first has labelled.
        assert_eq!(label_estimate(16_174_688).as_secs(), 2_410);
        assert_eq!(misses_grace(epoch, 16_174_689, 0, snapshot_frame), None);
        assert_eq!(
            misses_grace(epoch, 16_174_688, 0, snapshot_frame + 184),
            Some(grace - 184)
        );
        if crate::storage_jobs::job_slots() < 2 {
            eprintln!("one storage job slot: the children encode one at a time");
            return;
        }

        // Labels kept: only then does a snapshot's labelling report its
        // layers, the progress waited on below.
        let labels = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            labels.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let crdt = test_crdt();
        let app = [0x86u8; 32];
        let filter = |bits: &[bool]| quil_forest::encode_shard_bit_path(&app, bits);
        let (parent, first, second) = (
            filter(&[true]),
            filter(&[true, false]),
            filter(&[true, true]),
        );
        // The first child holds twice the second's data, as little as keeps
        // each estimate, in whole seconds, above zero: 17,477 and 8,739 nodes
        // at least, 2 s and 1 s (one second per 6,711 nodes), as test builds
        // label far slower than the estimates.
        for (lead, count) in [(0x80u8, 8u8), (0xC0, 4)] {
            for d in 0..count {
                crdt.add_vertex(
                    &Location {
                        app_address: app,
                        data_address: address(lead + d, d),
                    },
                    &vec![d; 64 << 10],
                )
                .unwrap();
            }
        }
        crdt.commit(1).unwrap();
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let source = current_source(&crdt, &parent, epoch);
        // Each child's leaf: its nodes at least and from its data, and the
        // memory it asks for before its data is read.
        let leaf = |child: &[u8]| {
            use quil_crypto::storage_proof::data_node_count;
            let captured = capture_at(&crdt, child, epoch, std::slice::from_ref(&source)).unwrap();
            assert_eq!(captured.prefixes.len(), 1);
            let prefix = &captured.prefixes[0];
            let size = captured.leaf_size(prefix).unwrap();
            let least = data_node_count(u64::try_from(size).unwrap());
            let exact = data_node_count(captured.leaf_data(prefix).unwrap().len() as u64);
            (
                least,
                exact,
                encoding_bytes(data_node_count(estimated_leaf_bytes(size))),
            )
        };
        let ((_, first_exact, first_asks), (second_least, second_exact, second_asks)) =
            (leaf(&first), leaf(&second));
        assert!(first_asks > second_asks);
        // Frames short enough that the first child's estimate spans 300 of
        // the grace's frames.
        let first_ms = label_estimate_from(first_exact, 0).as_millis() as u64;
        let second_ms = label_estimate_from(second_exact, 0).as_millis() as u64;
        assert!(
            second_ms > 0,
            "the second child's estimate is under a second"
        );
        let frame_ms = first_ms / 300 + 1;
        quil_types::consensus::set_frame_time_schedule(vec![(0, frame_ms)]);
        assert_eq!(misses_grace(epoch, first_exact, 0, snapshot_frame), None);
        assert_eq!(misses_grace(epoch, second_exact, 0, snapshot_frame), None);
        // The first GLOBAL frame at which the second child no longer fits.
        let late = (snapshot_frame..snapshot_frame + grace)
            .find(|&frame| misses_grace(epoch, second_least, 0, frame).is_some())
            .expect("the second child misses the grace before it ends");

        // Other work holds memory: the second child fits beside it, the
        // first does not.
        let held_bytes = 64u64 << 20;
        let share = held_bytes + (first_asks + second_asks) / 2;
        let available = share * 100 / crate::storage_jobs::MEMORY_SHARE_PERCENT;
        crate::storage_jobs::set_available_for_test(Some(available));
        let held = crate::storage_jobs::reserve(held_bytes);
        note_global_frame(snapshot_frame);
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let member = [0x6Du8; 32];
        crate::app_shard_metadata::request_storage_snapshots(
            &crdt,
            &replicas,
            &[parent.clone(), first.clone(), second.clone()],
            &member,
            epoch,
            &[
                (first.clone(), vec![source.clone()]),
                (second.clone(), vec![source.clone()]),
            ],
        )
        .unwrap();
        // Each child's job runs in its own lane, none in its parent seat's.
        let busy = |lane: &[u8]| !crate::storage_jobs::wait_lane_idle(lane, Duration::ZERO);
        let apart = busy(&first) && busy(&second) && !busy(&parent);
        let lanes = [parent.as_slice(), &first, &second];
        let encoded = |child: &[u8]| replicas.get_partition(epoch, child).unwrap().is_some();
        if let Err(state) = wait_on_lanes(&lanes, LANES_STALL, &|| encoded(&second)) {
            panic!(
                "the second shard the split creates was not encoded while the first waited for \
                 memory (in a lane of its own each: {apart}): {state}"
            );
        }
        // The other work ends: the first child has its memory and labels
        // (the second is done, so it is the one labelling), and only then
        // GLOBAL reaches the frame from which the second would no longer fit.
        // Moved before the first labels, it gives the first up too
        // (2026-11-04: moved on the second's labelling, it did).
        drop(held);
        if let Err(state) = wait_on_lanes(&lanes, LANES_STALL, &|| {
            crate::storage_jobs::labelling_now_count() > 0 || encoded(&first)
        }) {
            panic!(
                "the first shard the split creates did not start labelling once the memory was \
                 free: {state}"
            );
        }
        note_global_frame(late);
        if let Err(state) = wait_on_lanes(&lanes, LANES_STALL, &|| !lanes.iter().any(|l| busy(l))) {
            panic!("the split's lanes did not end: {state}");
        }
        crate::storage_jobs::set_available_for_test(None);
        quil_types::consensus::set_frame_time_schedule(Vec::new());
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        assert!(
            encoded(&second) && !snapshot_given_up(&member, &second, epoch),
            "the second shard the split creates was given up at GLOBAL frame {late}, {} frames \
             after the snapshot frame: it waited in its parent seat's lane behind the first, \
             though alone it fit the grace (an estimate of {second_ms} ms; the grace, {grace} \
             frames of {frame_ms} ms), so its shard starts with no sealed member",
            late - snapshot_frame
        );
        assert!(
            encoded(&first) && !snapshot_given_up(&member, &first, epoch),
            "the first shard the split creates was not encoded, though it started at the \
             snapshot frame and its estimate ({first_ms} ms) fit the grace"
        );
        assert!(
            apart,
            "the shards the split creates did not encode each in a lane of its own"
        );
    }

    /// The lines logged at info or above from now on, by any thread: storage
    /// jobs log on their own. Installs this process's subscriber (nextest
    /// runs each test in its own process).
    pub(crate) fn capture_logs() -> Arc<std::sync::Mutex<Vec<u8>>> {
        #[derive(Clone)]
        struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Sink(lines.clone());
        tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::INFO)
                .with_ansi(false)
                .with_writer(move || sink.clone())
                .finish(),
        )
        .expect("no other subscriber in this test's process");
        lines
    }

    /// A shard a change creates encodes in a lane of its own, where its leaf
    /// may wait for memory other storage work holds. It waits only while its
    /// estimate still fits the frames left to the renewal's grace frame:
    /// then it is given up, before that frame, with a warning naming the
    /// leaf, its shard, its estimate and the frames left, and its lane ends
    /// though the memory is still held, so the seat renews without it at
    /// once rather than wait on memory until the grace (2026-11-03).
    #[test]
    fn a_created_shard_refused_memory_is_given_up_with_a_warning_not_waited_on() {
        use std::time::Duration;
        let logs = capture_logs();
        let crdt = test_crdt();
        let app = [0x87u8; 32];
        let filter = |bits: &[bool]| quil_forest::encode_shard_bit_path(&app, bits);
        let (parent, child) = (filter(&[true]), filter(&[true, false]));
        for d in 0..12u8 {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(0x80 + d, d),
                },
                &vec![d; 64 << 10],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let (member, epoch) = ([0x6Eu8; 32], 6);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let snapshot_frame = quil_types::consensus::storage_snapshot_frame(epoch);
        let grace_frame = snapshot_frame + crate::app_shard_metadata::storage_snapshot_grace();
        let source = current_source(&crdt, &parent, epoch);
        let captured = capture_at(&crdt, &child, epoch, std::slice::from_ref(&source)).unwrap();
        assert_eq!(captured.prefixes.len(), 1);
        let least = quil_crypto::storage_proof::data_node_count(
            u64::try_from(captured.leaf_size(&captured.prefixes[0]).unwrap()).unwrap(),
        );
        // Frames short enough that the leaf's estimate spans 100 of them.
        let estimate_ms = label_estimate_from(least, 0).as_millis() as u64;
        assert!(
            estimate_ms > 0,
            "the leaf's estimate is under a millisecond"
        );
        quil_types::consensus::set_frame_time_schedule(vec![(0, estimate_ms / 100 + 1)]);
        let late = (snapshot_frame..grace_frame)
            .find(|&frame| misses_grace(epoch, least, 0, frame).is_some())
            .expect("the leaf misses the grace before it ends");
        assert!(late > snapshot_frame && late + 50 < grace_frame);

        // Other work holds all the memory.
        let held = crate::storage_jobs::reserve(u64::MAX / 4);
        note_global_frame(snapshot_frame);
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        crate::app_shard_metadata::request_storage_snapshots(
            &crdt,
            &replicas,
            &[parent.clone(), child.clone()],
            &member,
            epoch,
            &[(child.clone(), vec![source.clone()])],
        )
        .unwrap();
        assert!(
            !crate::storage_jobs::wait_lane_idle(&child, Duration::from_millis(500)),
            "a leaf whose estimate fits the grace waits for its memory"
        );
        assert!(!snapshot_given_up(&member, &child, epoch));
        // GLOBAL reaches the frame from which the leaf could no longer be
        // labelled by the grace frame, which has not passed.
        note_global_frame(late);
        let ended = lanes_ended(&[&child]);
        let given_up = snapshot_given_up(&member, &child, epoch);
        drop(held);
        lanes_end(&[&child]);
        quil_types::consensus::set_frame_time_schedule(Vec::new());
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        assert!(
            ended.is_ok() && given_up,
            "a created shard's leaf refused memory went on waiting for it at GLOBAL frame {late}, \
             {} frames before the grace frame, though its estimate no longer fit the frames left: \
             {ended:?}",
            grace_frame - late
        );
        assert!(!grace_passed(&member, epoch));
        assert_eq!(replicas.get_partition(epoch, &child).unwrap(), None);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let shown = hex::encode(&child);
        let leaf_id = hex::encode(quil_execution::global_intrinsic::leaf_id_bytes(
            &child,
            &captured.prefixes[0],
        ));
        let warned = logs
            .lines()
            .find(|line| {
                line.contains("WARN")
                    && line.contains("storage snapshot given up")
                    && line.contains(&shown)
            })
            .expect("the give-up was not warned");
        for field in [
            format!("leaf={leaf_id}"),
            "estimated_minutes=".to_string(),
            format!("frames_left={}", grace_frame - late),
            "while it waited for memory".to_string(),
        ] {
            assert!(
                warned.contains(&field),
                "the give-up's warning lacks {field}: {warned}"
            );
        }
        let started = logs
            .lines()
            .find(|line| {
                line.contains("storage snapshot taken") && line.contains(&format!("lane={shown}"))
            })
            .expect("the encode's start was not logged in its own lane");
        assert!(
            started.contains(&format!("largest_leaf_nodes={least}")),
            "{started}"
        );
        let end = logs
            .lines()
            .find(|line| line.contains("storage snapshot encode ended") && line.contains(&shown))
            .expect("the encode's end was not logged");
        assert!(
            end.contains("outcome=\"given up\"") && end.contains("seconds="),
            "{end}"
        );
    }

    /// Whether the leaf of `captured`'s seat noted its labels kept when its
    /// encode ended. A leaf this small ends before any stop check could
    /// sample it mid-labelling, so the flag is read as the leaf ends.
    fn encode_kept(
        captured: &Captured,
        member: &[u8],
        store: Option<&crate::storage_labels::LabelStore>,
    ) -> Option<bool> {
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let before = running_leaves().ended_kept.len();
        encode_member_until(captured, member, &replicas, store, &|| false).unwrap();
        let running = running_leaves();
        let ended = &running.ended_kept[before..];
        assert!(ended.iter().all(|(filter, _)| *filter == captured.filter));
        assert!(!ended.is_empty(), "a leaf ran");
        assert!(
            ended.iter().all(|(_, kept)| *kept == ended[0].1),
            "{ended:?}"
        );
        ended[0].1
    }

    /// A restart verdict reads whether a labelling leaf keeps its layers on
    /// disk: kept where the filesystem has room, not where it refused room
    /// or the node keeps no labels (2026-11-05: a restart redoes the second
    /// from zero).
    #[test]
    fn a_labelling_leaf_reports_whether_its_layers_are_kept() {
        use crate::storage_labels::{ample_space, LabelStore};
        let crdt = test_crdt();
        let app = [0x7Du8; 32];
        for d in 0..30u8 {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(d.wrapping_mul(5), d),
                },
                &vec![d; 300],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let epoch = 6;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let captured =
            capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        let member = [0x62u8; 32];
        let dir = std::env::temp_dir().join(format!("quil-labels-kept-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let roomy = LabelStore::with_space(dir.clone(), ample_space());
        assert_eq!(encode_kept(&captured, &member, Some(&roomy)), Some(true));
        // Its own directory: the roomy call's complete labels would be found
        // and the leaf encoded from them (kept), whatever the room.
        let cramped_dir = dir.with_extension("cramped");
        let _ = std::fs::remove_dir_all(&cramped_dir);
        let cramped = LabelStore::with_space(
            cramped_dir.clone(),
            Box::new(|_| {
                Some(quil_forest::storage_health::FsUsage {
                    total_bytes: 100 << 30,
                    free_bytes: 9 << 30,
                    ..Default::default()
                })
            }),
        );
        assert_eq!(
            encode_kept(&captured, &member, Some(&cramped)),
            Some(false),
            "room refused"
        );
        assert_eq!(
            encode_kept(&captured, &member, None),
            Some(false),
            "no store"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&cramped_dir);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// What a restart loses of a seat's running leaf: at most one layer when
    /// its layers are kept, everything it did otherwise; labelling ahead is
    /// no part of a snapshot's seat.
    #[test]
    fn a_restart_loses_a_layer_of_kept_labels_and_all_of_unkept() {
        let filter = b"seat-encode-loss".to_vec();
        let leaf = leaf_started(9, &filter, b"leaf", 15_000_000, LeafWork::LabellingNow);
        let ahead = leaf_started(9, &filter, b"other", 15_000_000, LeafWork::LabellingAhead);
        leaf.layers(4, 11);
        let hour = std::time::Duration::from_secs(3600);
        running_leaves().leaves.get_mut(&leaf.id).unwrap().started =
            std::time::Instant::now() - hour;
        let unkept = seat_encode(std::slice::from_ref(&filter)).unwrap();
        assert!(!unkept.labels_kept);
        assert!(unkept.lost >= hour, "{:?}", unkept.lost);
        assert_eq!((unkept.layers_done, unkept.layers), (4, 11));
        leaf.labels_kept(true);
        let kept = seat_encode(std::slice::from_ref(&filter)).unwrap();
        assert!(kept.labels_kept);
        assert_eq!(kept.lost, label_estimate(15_000_000) / 11);
        drop(ahead);
        drop(leaf);
        assert_eq!(seat_encode(std::slice::from_ref(&filter)), None);
    }

    /// A leaf whose labels' filesystem has no room for them
    /// (`crate::storage_labels::LabelStore::admit`) is not labelled ahead,
    /// and is encoded at its snapshot as by a process that keeps no labels:
    /// the same replica, and no labels left on disk.
    #[test]
    fn a_leaf_without_room_for_its_labels_encodes_as_without_them() {
        use crate::storage_labels::{files_under, precompute, precomputed, LabelStore};
        let crdt = test_crdt();
        let app = [0x7Cu8; 32];
        for d in 0..30u8 {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(d.wrapping_mul(5), d),
                },
                &vec![d; 300],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let epoch = 6;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let dir = std::env::temp_dir().join(format!("quil-labels-full-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // 9 GiB free of 100: below the 10 GiB floor.
        let full = LabelStore::with_space(
            dir.clone(),
            Box::new(|_| {
                Some(quil_forest::storage_health::FsUsage {
                    total_bytes: 100 << 30,
                    free_bytes: 9 << 30,
                    ..Default::default()
                })
            }),
        );
        let member = [0x61u8; 32];
        precompute(&full, &crdt, &member, &app, epoch).unwrap();
        assert!(
            precomputed(&member, &app, epoch),
            "asked again only after a while"
        );
        let captured =
            capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        assert!(!captured.prefixes.is_empty());
        let replicas =
            || ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let (refused, without) = (replicas(), replicas());
        encode_member_with(&captured, &member, &refused, Some(&full)).unwrap();
        encode_member_with(&captured, &member, &without, None).unwrap();
        for prefix in &captured.prefixes {
            let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix);
            assert!(full.find(epoch, &member, &leaf_id, |_| true).is_none());
            assert_eq!(
                refused.get_hash(epoch, &leaf_id).unwrap(),
                without.get_hash(epoch, &leaf_id).unwrap()
            );
        }
        assert_eq!(files_under(&dir), Vec::<std::path::PathBuf>::new());
        let _ = std::fs::remove_dir_all(&dir);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }
    #[test]
    fn an_empty_shard_can_seal_its_canonical_snapshot_after_1393() {
        quil_types::consensus::set_sealed_storage_epoch_for_thread(Some(1393));
        let crdt = test_crdt();
        let app = [0x97; 32];
        let member = [0x74; 32];
        let epoch = 1393;
        let captured =
            capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        assert_eq!(captured.prefixes.len(), 1);
        let prefix = &captured.prefixes[0];
        let leaf = quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix);
        let data = captured.leaf_data(prefix).unwrap();
        let encoded = quil_crypto::storage_proof::encode_leaf(
            &data,
            &quil_crypto::sdr::replica_key(&member, &leaf, epoch),
            &quil_crypto::sdr::SdrParams::default(),
        );
        let claim = captured
            .claim(prefix, &leaf, &member, b"beacon", encoded.comm_d, encoded.n)
            .unwrap();
        let binding = captured
            .prove_binding_with_cap(&claim, Some(&encoded.data_cap))
            .unwrap();
        binding::verify(&claim, &binding).unwrap();
        let dense = captured.prove_binding(&claim).unwrap();
        assert_eq!(binding.to_bytes(), dense.to_bytes());
        quil_types::consensus::set_sealed_storage_epoch_for_thread(None);
    }
    #[test]
    fn sparse_binding_matches_dense_bytes_at_retained_roots() {
        use quil_crypto::storage_proof::{data_nodes, MerkleTree, Tree, CAP_HEIGHT};
        use std::cell::Cell;
        let crdt = test_crdt();
        let app = [0x9D; 32];
        for j in 0u32..1003 {
            let mut key = [0; 32];
            key[..4].copy_from_slice(&(j.wrapping_mul(4_281_766_131)).to_be_bytes());
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: key,
                },
                &vec![j as u8; j as usize % 700 + 1],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let source = current_source(&crdt, &app, 9);
        crdt.add_vertex(
            &Location {
                app_address: app,
                data_address: [255; 32],
            },
            b"later state must not leak into the proof",
        )
        .unwrap();
        crdt.commit(2).unwrap();
        let mut captured = capture_at(&crdt, &app, 9, &[source]).unwrap();
        captured.prefixes = captured
            .partition(leaves::LeafCaps::bytes(80_000))
            .unwrap()
            .iter()
            .map(|b| leaf_prefix(b))
            .collect();
        for prefix in &captured.prefixes {
            let data = captured.leaf_data(prefix).unwrap();
            let nodes = data_nodes(&data);
            let tree = MerkleTree::from_nodes(&nodes).unwrap();
            let cap = tree.cap(CAP_HEIGHT);
            assert_eq!(captured.node_count(prefix).unwrap(), tree.n());
            let leaf = quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix);
            let claim = captured
                .claim(
                    prefix,
                    &leaf,
                    &[8; 32],
                    b"fresh",
                    tree.commitment(Tree::Data),
                    tree.n(),
                )
                .unwrap();
            let dense = captured.prove_binding(&claim).unwrap();
            let values = Cell::new(0);
            let read = |range: std::ops::Range<u64>| {
                Ok(nodes[range.start as usize * 32..range.end as usize * 32].to_vec())
            };
            let source = binding::SparseData::new(&cap, &read);
            let proof = |phase, address: &[u8; 32]| {
                captured.proof(phase, address).map_err(|e| e.to_string())
            };
            let value = |phase: u8, address: &[u8; 32]| {
                values.set(values.get() + 1);
                let source = captured
                    .sources
                    .iter()
                    .find(|s| binding::under(address, &s.bits))
                    .unwrap();
                source
                    .crdt
                    .unified_phase_value_at(
                        &captured.app,
                        phase as usize,
                        source.versions[phase as usize].unwrap(),
                        address,
                    )
                    .map_err(|e| e.to_string())
            };
            let sparse = binding::prove_sparse(&claim, &source, &proof, &value).unwrap();
            assert_eq!(sparse.to_bytes(), dense.to_bytes());
            binding::verify(&claim, &sparse).unwrap();
            assert_eq!(values.get(), binding::BINDING_SAMPLES);
            // From the padding bound both open record 0 as well.
            quil_types::consensus::set_storage_padding_bound_epoch_for_thread(Some(0));
            let dense = captured.prove_binding(&claim).unwrap();
            let sparse = binding::prove_sparse(&claim, &source, &proof, &value).unwrap();
            let verified = binding::verify(&claim, &sparse);
            quil_types::consensus::set_storage_padding_bound_epoch_for_thread(None);
            assert_eq!(sparse.to_bytes(), dense.to_bytes());
            assert_eq!(
                sparse.first.is_empty(),
                captured.entries(prefix).unwrap().len() < 2
            );
            assert_eq!(verified, Ok(()));
            assert!(binding::prove_sparse(&claim, &source, &proof, &|_, _| Err(
                "missing retained value".into()
            ))
            .is_err());
        }
    }

    #[test]
    fn unchanged_snapshot_fingerprint_reuses_chunks_across_epochs() {
        use quil_types::consensus::set_stable_replica_key_epoch_for_thread;
        set_stable_replica_key_epoch_for_thread(Some(9));
        let crdt = test_crdt();
        let app = [0x9E; 32];
        let member = [0xD9; 32];
        crdt.add_vertex(
            &Location {
                app_address: app,
                data_address: [4; 32],
            },
            b"unchanged data",
        )
        .unwrap();
        crdt.commit(1).unwrap();
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let first = capture_at(&crdt, &app, 9, &[current_source(&crdt, &app, 9)]).unwrap();
        encode_member(&first, &member, &replicas).unwrap();
        let next = capture_at(&crdt, &app, 10, &[current_source(&crdt, &app, 10)]).unwrap();
        let prefix = &first.prefixes[0];
        let leaf = quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix);
        assert_eq!(
            first.fingerprint(&member, prefix),
            next.fingerprint(&member, prefix)
        );
        assert_ne!(
            first.fingerprint(&member, prefix),
            next.fingerprint(&[0; 32], prefix)
        );
        encode_member(&next, &member, &replicas).unwrap();
        replicas.evict_below_epoch(10).unwrap();
        assert!(replicas.get_hash(10, &leaf).unwrap().is_some());
        crdt.add_vertex(
            &Location {
                app_address: app,
                data_address: [5; 32],
            },
            b"changed",
        )
        .unwrap();
        crdt.commit(2).unwrap();
        let changed = capture_at(&crdt, &app, 11, &[current_source(&crdt, &app, 11)]).unwrap();
        assert_ne!(
            first.fingerprint(&member, prefix),
            changed.fingerprint(&member, prefix)
        );
        set_stable_replica_key_epoch_for_thread(None);
    }
    #[test]
    fn mainnet_profiles_bound_sector_memory_and_epoch_bandwidth() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-data/storage-mainnet-2026-11-04.json"
        )))
        .unwrap();
        let shards = fixture["shards"].as_array().unwrap();
        let provers = fixture["provers"].as_array().unwrap();
        assert_eq!(shards.len(), 109);
        assert_eq!(provers.len(), 168);
        assert_eq!(
            shards
                .iter()
                .map(|s| s["vertex_records"].as_u64().unwrap())
                .max(),
            Some(5_033_438)
        );
        assert_eq!(
            provers.iter().map(|p| p["seats"].as_u64().unwrap()).max(),
            Some(109)
        );
        let n = WORKER_SECTOR_NODES;
        let params = quil_crypto::sdr::SdrParams::default();
        let encode = quil_crypto::storage_proof::encoding_with_labels_bytes(n);
        let cold = quil_crypto::storage_proof::labelling_peak_bytes(n, &params) + (400 << 20);
        assert!(encode < 3 << 30);
        assert!(cold < 5 << 30);
        // Resident graph memory is charged per job even when shared. Nine
        // 512 MiB sectors still fit the normal-pressure 64 GiB Mac's share.
        let normal_share = 54 * (1u64 << 30) * crate::storage_jobs::MEMORY_SHARE_PERCENT / 100;
        assert!(9 * cold <= normal_share);
        // Budget the largest permitted local sector even on multi-seat nodes:
        // serialized cold admission, shared permanent L, no node-wide 11-layer
        // cache. A 4 GiB host must defer cold work when resident state needs 2 GiB.
        for gib in [4u64, 8, 16, 32] {
            let available = (gib << 30).saturating_sub(2 << 30);
            let parallel = available / cold;
            if gib == 4 {
                assert_eq!(parallel, 0);
            } else {
                assert!(parallel >= 1);
            }
        }
        let depth = quil_crypto::storage_proof::tree_depth(n) as u64;
        let q = quil_crypto::persistent_storage::CHALLENGES as u64;
        // Worst-case dictionary occupancy of three Merkle trees with q queries:
        // no assumptions about zero padding, value compression or query collisions.
        let words_per_tree = q + (0..depth).map(|h| q.min(1u64 << (depth - h))).sum::<u64>();
        let fresh_bytes = 6 + 3 * words_per_tree * 32 + q * 3 * (depth + 1) * 2;
        let mut total_native = 0;
        let mut replicated_native = 0;
        let mut active_seats = 0;
        for shard in shards {
            let records = shard["vertex_records"].as_u64().unwrap();
            let live = shard["live_bytes"].as_u64().unwrap();
            // A sizing model ONLY: live explorer bytes plus raw-record index.
            // Retained blobs/hyperedges and skewed address ranges need a real
            // snapshot run before activation; the fixture does not claim them.
            let model = live.saturating_add(60 * records).saturating_add(120);
            let payload_per_leaf = n * 30 * 3 / 4;
            let leaves = model.div_ceil(payload_per_leaf).max(1).next_power_of_two();
            let native = leaves * fresh_bytes;
            assert!(
                native < (quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME as u64),
                "native proof alone exceeds frame; filter {}",
                shard["filter"]
            );
            total_native += native;
            let replicas = shard["active_seats"].as_u64().unwrap();
            replicated_native += native * replicas;
            active_seats += replicas;
        }
        assert_eq!(active_seats, 2556);
        assert_eq!(provers.iter().map(|p|p["seats"].as_u64().unwrap()).sum::<u64>(),4252,
            "raw allocation profiles are a separate conservative workload, not the effective census");
        let epoch_budget = quil_types::consensus::epoch_length_frames()
            * quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME as u64;
        assert!(
            replicated_native < epoch_budget / 2,
            "fresh native proofs alone crowd out the existing GLOBAL budget"
        );
        eprintln!("mainnet model: shards=109 active_app_provers=168 local_sector_mib={} changed_encode_peak_mib={} cold_peak_mib={} one-copy-native-bytes={total_native} effective-active-seats={active_seats} replicated-native-bytes={replicated_native} epoch-budget-bytes={epoch_budget}",n*32>>20,encode>>20,cold>>20);
    }

    /// A job failing on a local disk error waits twice as long at each
    /// failure, up to 32 minutes; any other failure, or one after it, waits
    /// a minute.
    #[test]
    fn a_job_failing_on_the_disk_is_retried_at_doubling_intervals() {
        let mut job = JobState::default();
        let disk = || QuilError::Io(std::io::Error::other("no space left"));
        let waits: Vec<u64> = (0..7).map(|_| job.failed_with(&disk()).as_secs()).collect();
        assert_eq!(waits, [60, 120, 240, 480, 960, 1920, 1920]);
        let other = QuilError::ExecutionUnavailable("no source".into());
        assert_eq!(job.failed_with(&other).as_secs(), 60);
        assert_eq!(job.failed_with(&disk()).as_secs(), 60);
    }

    /// Labels kept for a leaf whose layers file was torn, its length
    /// unchanged (here the second half of its last layer zeroed, as two
    /// workers writing it at once can leave it), are not encoded from: the
    /// registration is the leaf's own encoding, which its seal can open.
    #[test]
    fn a_torn_kept_label_file_is_not_encoded_from() {
        use crate::storage_labels::{ample_space, files_under, LabelStore, Stage};
        use quil_crypto::storage_proof::{data_node_count, NODE_BYTES};
        use std::os::unix::fs::FileExt;
        let dir = std::env::temp_dir().join(format!("quil-labels-torn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = LabelStore::with_space(dir.clone(), ample_space());
        let crdt = test_crdt();
        let app = [0x7Eu8; 32];
        for d in 0..30u8 {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(d.wrapping_mul(5), d),
                },
                &vec![d; 300],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let epoch = 7;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let member = [0x63u8; 32];
        let captured =
            capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        assert_eq!(captured.prefixes.len(), 1);
        let prefix = captured.prefixes[0].clone();
        let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, &prefix);
        let data = captured.leaf_data(&prefix).unwrap();
        let exact = data_node_count(data.len() as u64);
        let params = quil_crypto::sdr::SdrParams::default();
        let admitted = store
            .admit(epoch, &member, &leaf_id, exact, Stage::Ahead)
            .unwrap();
        assert!(admitted.label(&params).unwrap().kept);
        // Tear the kept layers file.
        let layers = files_under(&dir)
            .into_iter()
            .find(|file| file.extension().is_some_and(|kind| kind == "layers"))
            .expect("the kept layers");
        let half = exact / 2;
        std::fs::OpenOptions::new()
            .write(true)
            .open(&layers)
            .unwrap()
            .write_all_at(
                &vec![0u8; ((exact - half) * NODE_BYTES as u64) as usize],
                ((params.layers as u64 - 1) * exact + half) * NODE_BYTES as u64,
            )
            .unwrap();
        assert!(store
            .find(epoch, &member, &leaf_id, |n| n == exact)
            .is_some());

        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        encode_member_with(&captured, &member, &replicas, Some(&store)).unwrap();
        let stored = replicas.get_hash(epoch, &leaf_id).unwrap().unwrap();
        let whole = quil_crypto::storage_proof::encode_leaf_at(
            &data,
            &quil_crypto::sdr::replica_key(&member, &leaf_id, epoch),
            &params,
            exact,
            &mut |_, _| {},
        );
        let _ = std::fs::remove_dir_all(&dir);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        assert!(
            stored.registration_root == whole.registration_root(),
            "a torn kept label file was encoded from: the registration commits to a \
             replica that is not the leaf's encoding, so its seal can never be proven"
        );
    }

    /// A leaf whose labels cannot be written (here its label directory's
    /// path is taken by a file) is encoded as by a process that keeps no
    /// labels: the snapshot succeeds with the leaf's own encoding, rather
    /// than failing and labelling every leaf again at each retry.
    #[test]
    fn a_failed_label_write_does_not_fail_the_snapshot() {
        use crate::storage_labels::{ample_space, LabelStore};
        use sha3::Digest as _;
        let dir =
            std::env::temp_dir().join(format!("quil-labels-unwritable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = LabelStore::with_space(dir.clone(), ample_space());
        let crdt = test_crdt();
        let app = [0x7Du8; 32];
        for d in 0..30u8 {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(d.wrapping_mul(5), d),
                },
                &vec![d; 300],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let epoch = 8;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let member = [0x64u8; 32];
        let captured =
            capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        assert!(!captured.prefixes.is_empty());
        // Each leaf's label directory, `<epoch>/<member and leaf>` below the
        // store's before the stable replica key epoch, is taken by a file.
        for prefix in &captured.prefixes {
            let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix);
            let mut h = sha3::Sha3_256::new();
            h.update((member.len() as u32).to_be_bytes());
            h.update(member);
            h.update(&leaf_id);
            let path = dir.join(epoch.to_string()).join(hex::encode(h.finalize()));
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"").unwrap();
        }
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let result = encode_member_with(&captured, &member, &replicas, Some(&store));
        let _ = std::fs::remove_dir_all(&dir);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        assert!(
            result.is_ok(),
            "a failed label write failed the snapshot, whose job is then retried every \
             minute, labelling every leaf again: {result:?}"
        );
        let params = quil_crypto::sdr::SdrParams::default();
        for prefix in &captured.prefixes {
            let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix);
            let data = captured.leaf_data(prefix).unwrap();
            let own = quil_crypto::storage_proof::encode_leaf(
                &data,
                &quil_crypto::sdr::replica_key(&member, &leaf_id, epoch),
                &params,
            );
            let stored = replicas.get_hash(epoch, &leaf_id).unwrap().unwrap();
            assert!(stored.registration_root == own.registration_root());
        }
    }

    /// A leaf of 24 vertices of distinct bytes on `app`, captured at `epoch`.
    fn padding_leaf(app: [u8; 32], epoch: u64) -> Captured {
        let crdt = test_crdt();
        for d in 0u8..24 {
            let value: Vec<u8> = (0..200 + d as usize)
                .map(|k| (k * 31 + d as usize * 7) as u8)
                .collect();
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(d.wrapping_mul(9), d),
                },
                &value,
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap()
    }

    /// `bound`'s openings, made against the data tree `from`, opened
    /// against `to`, which holds the same nodes below `exact`.
    fn repath(
        bound: &mut LeafBinding,
        from: &quil_crypto::storage_proof::MerkleTree,
        to: &quil_crypto::storage_proof::MerkleTree,
        exact: u64,
    ) {
        let index: std::collections::HashMap<Vec<[u8; 32]>, u64> =
            (0..exact).map(|i| (from.path(i), i)).collect();
        let mut moved = |opening: &mut binding::Opening| {
            opening.path = to.path(index[&opening.path]);
        };
        bound.header.iter_mut().for_each(&mut moved);
        bound.last.iter_mut().for_each(&mut moved);
        bound.first.iter_mut().for_each(&mut moved);
        for check in &mut bound.records {
            check.records.iter_mut().for_each(&mut moved);
            check.value_node.iter_mut().for_each(&mut moved);
        }
        for check in &mut bound.coverage {
            if let Some((_, openings)) = &mut check.record {
                openings.iter_mut().for_each(&mut moved);
            }
        }
    }

    /// A member pads its leaf's data with the negated last labels, so its
    /// replica is zero on every padding node and it keeps nothing there:
    /// the seal holds (the replica is the data plus the labels) and the
    /// padding is never opened, so GLOBAL's binding check passed it.
    #[test]
    fn a_registration_padded_with_negated_labels_is_not_bound() {
        use quil_crypto::storage_hash as hash;
        use quil_crypto::storage_proof::{
            data_node_count, data_nodes, encode_leaf_at, max_padded_nodes, prove_seal, verify_seal,
            MerkleTree, Registered, SealStatement, Tree, NODE_BYTES,
        };
        let epoch = 6;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        quil_types::consensus::set_storage_padding_bound_epoch_for_thread(Some(epoch));
        let app = [0x6Du8; 32];
        let captured = padding_leaf(app, epoch);
        let prefix = captured.prefixes[0].clone();
        let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, &prefix);
        let data = captured.leaf_data(&prefix).unwrap();
        let exact = data_node_count(data.len() as u64);
        let n = max_padded_nodes(exact);
        let member = [0x4Eu8; 32];
        let key = quil_crypto::sdr::replica_key(&member, &leaf_id, epoch);
        let params = quil_crypto::sdr::SdrParams::default();
        let honest = encode_leaf_at(&data, &key, &params, n, &mut |_, _| {});
        let mut padded = data_nodes(&data);
        padded.resize(n as usize * NODE_BYTES, 0);
        let honest_data = MerkleTree::from_nodes(&padded).unwrap();
        assert_eq!(
            honest_data.commitment(Tree::Data),
            honest.comm_d,
            "harness check: the honest data tree"
        );
        // On the padding the data is zero, so the replica there is the last
        // labels: negate them into the data, and the replica is zero.
        let mut replica = honest.replica.clone();
        replica[exact as usize * NODE_BYTES..].fill(0);
        for v in exact as usize..n as usize {
            let label = hash::from_bytes(&honest.replica[v * NODE_BYTES..][..NODE_BYTES]).unwrap();
            let negated = hash::to_bytes(&hash::sub(&hash::ZERO, &label));
            padded[v * NODE_BYTES..][..NODE_BYTES].copy_from_slice(&negated);
        }
        let cheat_data = MerkleTree::from_nodes(&padded).unwrap();
        let registered = Registered {
            comm_d: cheat_data.commitment(Tree::Data),
            comm_c: honest.comm_c,
            comm_r: MerkleTree::from_nodes(&replica)
                .unwrap()
                .commitment(Tree::Replica),
        };
        let beacon = [0x5Du8; 32];
        let statement = SealStatement {
            member: &member,
            leaf_id: &leaf_id,
            epoch,
            n,
            registered,
            beacon: &beacon,
        };
        let count = quil_types::consensus::STORAGE_SEAL_CHALLENGES;
        let seal = prove_seal(&replica, &statement, &params, count)
            .expect("harness check: the zeroed replica seals");
        assert_eq!(
            verify_seal(&statement, &seal, &params, count),
            Ok(()),
            "harness check: the zeroed replica's seal verifies"
        );
        // The binding a member proves of its honest data, opened against the
        // padded data instead: the nodes below `exact` are the same.
        let honest_claim = captured
            .claim(&prefix, &leaf_id, &member, &beacon, honest.comm_d, n)
            .unwrap();
        let mut bound = captured.prove_binding(&honest_claim).unwrap();
        assert_eq!(binding::verify(&honest_claim, &bound), Ok(()));
        repath(&mut bound, &honest_data, &cheat_data, exact);
        let claim = captured
            .claim(&prefix, &leaf_id, &member, &beacon, registered.comm_d, n)
            .unwrap();
        let verdict = binding::verify(&claim, &bound);
        quil_types::consensus::set_storage_padding_bound_epoch_for_thread(None);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        if verdict.is_ok() {
            panic!(
                "VULNERABLE: a registration padded with the negated last labels was sealed \
                 and bound, its replica zero on {} of its {n} nodes",
                n - exact
            );
        }
    }

    /// From the padding bound epoch the binding shows a registration's
    /// padding zero, at the floor (no padding), one node and the cap: an
    /// honest member's binding verifies and parses, and padding with any
    /// nonzero node, first, last or between, fails, however it is opened.
    /// Before the epoch a padding opening is refused by the check and by
    /// the parse, as a build without the bound refuses its bytes.
    #[test]
    fn from_the_padding_bound_epoch_only_zero_padding_is_bound() {
        use quil_crypto::storage_proof::{
            data_node_count, data_nodes, max_padded_nodes, MerkleTree, Tree, NODE_BYTES,
        };
        use quil_execution::global_intrinsic::storage_epoch_proof::{SeatProof, StorageEpochProof};
        let epoch = 6;
        quil_types::consensus::set_storage_padding_bound_epoch_for_thread(Some(epoch));
        let app = [0x6Eu8; 32];
        let captured = padding_leaf(app, epoch);
        let prefix = captured.prefixes[0].clone();
        let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, &prefix);
        let data = captured.leaf_data(&prefix).unwrap();
        let exact = data_node_count(data.len() as u64);
        let (member, beacon) = ([0x4Fu8; 32], [0x5Eu8; 32]);
        for n in [exact, exact + 1, exact + 2, max_padded_nodes(exact)] {
            let mut padded = data_nodes(&data);
            padded.resize(n as usize * NODE_BYTES, 0);
            let honest = MerkleTree::from_nodes(&padded).unwrap();
            let claim = captured
                .claim(
                    &prefix,
                    &leaf_id,
                    &member,
                    &beacon,
                    honest.commitment(Tree::Data),
                    n,
                )
                .unwrap();
            let proved = captured.prove_binding(&claim).unwrap();
            assert_eq!(binding::verify(&claim, &proved), Ok(()), "{n} of {exact}");
            assert_eq!(proved.padding.is_some(), n > exact, "{n} of {exact}");
            let bytes = proved.to_bytes();
            assert_eq!(LeafBinding::from_bytes(&bytes, epoch), Some(proved.clone()));
            if n == exact {
                let mut extra = proved.clone();
                extra.padding = Some(extra.header[0].clone());
                assert_eq!(
                    binding::verify(&claim, &extra),
                    Err("storage binding: the padding opening".into())
                );
                continue;
            }
            let mut unopened = proved.clone();
            unopened.padding = None;
            assert_eq!(
                binding::verify(&claim, &unopened),
                Err("storage binding: the padding opening".into())
            );
            for spot in [exact, n - 1, exact + (n - exact) / 2] {
                let mut cheat = padded.clone();
                cheat[spot as usize * NODE_BYTES] = 1;
                let cheat_tree = MerkleTree::from_nodes(&cheat).unwrap();
                let cheat_claim = captured
                    .claim(
                        &prefix,
                        &leaf_id,
                        &member,
                        &beacon,
                        cheat_tree.commitment(Tree::Data),
                        n,
                    )
                    .unwrap();
                let mut bound = proved.clone();
                repath(&mut bound, &honest, &cheat_tree, exact);
                for opened in [exact, spot] {
                    let at = opened as usize * NODE_BYTES;
                    for node in [[0u8; 32], cheat[at..at + NODE_BYTES].try_into().unwrap()] {
                        bound.padding = Some(binding::Opening {
                            node,
                            path: cheat_tree.path(opened),
                        });
                        assert_eq!(
                            binding::verify(&cheat_claim, &bound),
                            Err("storage binding: padding that is not zero nodes".into()),
                            "a nonzero padding node at {spot} of {n}, opened at {opened}"
                        );
                    }
                }
            }
            // A seat's proof parses its bindings by the epoch they seal.
            let proof = StorageEpochProof {
                member,
                seats: vec![SeatProof {
                    shard_filter: app.to_vec(),
                    epoch: epoch - 2,
                    seals: true,
                    bindings: vec![proved.clone()],
                    ..Default::default()
                }],
                proof: vec![1],
            };
            let encoded = proof.to_canonical_bytes();
            assert_eq!(
                StorageEpochProof::from_canonical_bytes(&encoded).unwrap(),
                proof
            );
            // Before the epoch: no padding opening is made, and one is refused.
            quil_types::consensus::set_storage_padding_bound_epoch_for_thread(Some(epoch + 1));
            assert!(StorageEpochProof::from_canonical_bytes(&encoded).is_err());
            let earlier = captured.prove_binding(&claim).unwrap();
            assert_eq!(earlier.padding, None);
            assert_eq!(binding::verify(&claim, &earlier), Ok(()));
            assert_eq!(
                binding::verify(&claim, &proved),
                Err("storage binding: the padding opening".into())
            );
            assert_eq!(LeafBinding::from_bytes(&bytes, epoch), None);
            assert_eq!(
                LeafBinding::from_bytes(&earlier.to_bytes(), epoch),
                Some(earlier)
            );
            quil_types::consensus::set_storage_padding_bound_epoch_for_thread(Some(epoch));
        }
        quil_types::consensus::set_storage_padding_bound_epoch_for_thread(None);
    }

    /// A leaf's data with every record's offset moved `gap` nodes on, and
    /// the gap, between the index and the first value, zero.
    fn shifted_data(captured: &Captured, prefix: &[u32], gap: u64) -> Vec<u8> {
        use quil_crypto::storage_hash::DATA_BYTES_PER_NODE;
        let data = captured.leaf_data(prefix).unwrap();
        let header = binding::header_nodes(&captured.filter, prefix) as usize;
        let entries = captured.entries(prefix).unwrap().len();
        // An index record takes two nodes; its offset is its bytes 33..41.
        let values = (header + 2 * entries) * DATA_BYTES_PER_NODE;
        let mut shifted = data[..values].to_vec();
        for r in 0..entries {
            let at = (header + 2 * r) * DATA_BYTES_PER_NODE + 33;
            let offset = u64::from_be_bytes(shifted[at..at + 8].try_into().unwrap());
            if r == 0 {
                assert_eq!(offset, 0, "harness check: record 0's offset");
            }
            let moved = offset + gap * DATA_BYTES_PER_NODE as u64;
            shifted[at..at + 8].copy_from_slice(&moved.to_be_bytes());
        }
        shifted.resize(values + gap as usize * DATA_BYTES_PER_NODE, 0);
        shifted.extend_from_slice(&data[values..]);
        shifted
    }

    /// `bound`, made against the data tree `from` of `exact` nodes, moved
    /// onto `nodes` (tree `to`): the same data with every node from
    /// `values` on `gap` nodes further. Each opening takes its node from
    /// `nodes`.
    fn shift_binding(
        bound: &mut LeafBinding,
        from: &quil_crypto::storage_proof::MerkleTree,
        exact: u64,
        (values, gap): (u64, u64),
        nodes: &[u8],
        to: &quil_crypto::storage_proof::MerkleTree,
    ) {
        use quil_crypto::storage_proof::NODE_BYTES;
        let index: std::collections::HashMap<Vec<[u8; 32]>, u64> =
            (0..exact).map(|i| (from.path(i), i)).collect();
        let mut moved = |opening: &mut binding::Opening| {
            let mut i = index[&opening.path];
            if i >= values {
                i += gap;
            }
            opening.node = nodes[i as usize * NODE_BYTES..][..NODE_BYTES]
                .try_into()
                .unwrap();
            opening.path = to.path(i);
        };
        bound.header.iter_mut().for_each(&mut moved);
        bound.last.iter_mut().for_each(&mut moved);
        bound.first.iter_mut().for_each(&mut moved);
        for check in &mut bound.records {
            check.records.iter_mut().for_each(&mut moved);
            check.value_node.iter_mut().for_each(&mut moved);
        }
        for check in &mut bound.coverage {
            if let Some((_, openings)) = &mut check.record {
                openings.iter_mut().for_each(&mut moved);
            }
        }
    }

    /// A member moves every record's offset on by a gap before the first
    /// value and fills the gap with the negated last labels, so its replica
    /// is zero there and it keeps nothing of it: the seal holds (the
    /// replica is the data plus the labels), the values end at the
    /// registered count so nothing is padded, and no check opens the gap or
    /// reads record 0's offset, so GLOBAL's binding check passed it, with a
    /// gap past the padding cap.
    #[test]
    fn a_gap_before_the_first_value_is_not_bound() {
        use quil_crypto::storage_hash as hash;
        use quil_crypto::storage_proof::{
            data_node_count, data_nodes, encode_leaf_at, max_padded_nodes, prove_seal, verify_seal,
            MerkleTree, Registered, SealStatement, Tree, NODE_BYTES,
        };
        let epoch = 6;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        quil_types::consensus::set_storage_padding_bound_epoch_for_thread(Some(epoch));
        let app = [0x6Cu8; 32];
        let captured = padding_leaf(app, epoch);
        let prefix = captured.prefixes[0].clone();
        let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, &prefix);
        let data = captured.leaf_data(&prefix).unwrap();
        let exact = data_node_count(data.len() as u64);
        let values = binding::header_nodes(&captured.filter, &prefix)
            + 2 * captured.entries(&prefix).unwrap().len() as u64;
        // One node past the padding cap: more than any padding could hold.
        let cap = max_padded_nodes(exact) - exact;
        let gap = cap + 1;
        let shifted = shifted_data(&captured, &prefix, gap);
        let n = data_node_count(shifted.len() as u64);
        assert_eq!(n, exact + gap, "harness check: the shifted data's nodes");
        let member = [0x4Cu8; 32];
        let key = quil_crypto::sdr::replica_key(&member, &leaf_id, epoch);
        let params = quil_crypto::sdr::SdrParams::default();
        let honest = encode_leaf_at(&shifted, &key, &params, n, &mut |_, _| {});
        let mut nodes = data_nodes(&shifted);
        assert_eq!(
            MerkleTree::from_nodes(&nodes)
                .unwrap()
                .commitment(Tree::Data),
            honest.comm_d,
            "harness check: the shifted data tree"
        );
        // On the gap the data is zero, so the replica there is the last
        // labels: negate them into the data, and the replica is zero.
        let mut replica = honest.replica.clone();
        for v in values as usize..(values + gap) as usize {
            let at = v * NODE_BYTES;
            let label = hash::from_bytes(&honest.replica[at..][..NODE_BYTES]).unwrap();
            let negated = hash::to_bytes(&hash::sub(&hash::ZERO, &label));
            nodes[at..at + NODE_BYTES].copy_from_slice(&negated);
            replica[at..at + NODE_BYTES].fill(0);
        }
        let cheat_data = MerkleTree::from_nodes(&nodes).unwrap();
        let registered = Registered {
            comm_d: cheat_data.commitment(Tree::Data),
            comm_c: honest.comm_c,
            comm_r: MerkleTree::from_nodes(&replica)
                .unwrap()
                .commitment(Tree::Replica),
        };
        let beacon = [0x5Cu8; 32];
        let statement = SealStatement {
            member: &member,
            leaf_id: &leaf_id,
            epoch,
            n,
            registered,
            beacon: &beacon,
        };
        let count = quil_types::consensus::STORAGE_SEAL_CHALLENGES;
        let seal = prove_seal(&replica, &statement, &params, count)
            .expect("harness check: the replica zero on the gap seals");
        assert_eq!(
            verify_seal(&statement, &seal, &params, count),
            Ok(()),
            "harness check: the replica zero on the gap's seal verifies"
        );
        // The binding a member proves of the leaf's data, moved onto the
        // shifted data: header and index in place, values `gap` nodes on.
        let plain = MerkleTree::from_nodes(&data_nodes(&data)).unwrap();
        let plain_claim = captured
            .claim(
                &prefix,
                &leaf_id,
                &member,
                &beacon,
                plain.commitment(Tree::Data),
                exact,
            )
            .unwrap();
        let mut bound = captured.prove_binding(&plain_claim).unwrap();
        assert_eq!(binding::verify(&plain_claim, &bound), Ok(()));
        shift_binding(
            &mut bound,
            &plain,
            exact,
            (values, gap),
            &nodes,
            &cheat_data,
        );
        let claim = captured
            .claim(&prefix, &leaf_id, &member, &beacon, registered.comm_d, n)
            .unwrap();
        let verdict = binding::verify(&claim, &bound);
        quil_types::consensus::set_storage_padding_bound_epoch_for_thread(None);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        match verdict {
            Ok(()) => panic!(
                "VULNERABLE: a binding whose values start {gap} nodes past the index was sealed \
                 and bound, its replica zero on those {gap} of its {n} nodes, past the padding \
                 cap of {cap}"
            ),
            Err(e) => assert_eq!(
                e,
                "storage binding: values that do not start at the first record"
            ),
        }
    }

    /// From the padding bound epoch the binding opens record 0 and shows the
    /// values start at its offset 0, adding offsets checked (class guard,
    /// with `only_a_tail_of_zero_nodes_opens_as_padding`): an honest
    /// binding verifies and parses with record 0 in it; moving every offset
    /// on by one node, two or past the padding cap fails, as do record 0
    /// left out or posed by another record, and a last offset that does not
    /// fit beside its length. Before the epoch a moved binding verifies as
    /// every earlier build verifies it, and record 0's nodes are refused by
    /// the check and by the parse.
    #[test]
    fn from_the_padding_bound_epoch_the_values_start_at_record_zero() {
        use quil_crypto::storage_hash::DATA_BYTES_PER_NODE;
        use quil_crypto::storage_proof::{
            data_node_count, data_nodes, max_padded_nodes, MerkleTree, Tree,
        };
        let epoch = 6;
        quil_types::consensus::set_storage_padding_bound_epoch_for_thread(Some(epoch));
        let app = [0x6Bu8; 32];
        let captured = padding_leaf(app, epoch);
        let prefix = captured.prefixes[0].clone();
        let leaf_id = quil_execution::global_intrinsic::leaf_id_bytes(&app, &prefix);
        let data = captured.leaf_data(&prefix).unwrap();
        let exact = data_node_count(data.len() as u64);
        let header = binding::header_nodes(&captured.filter, &prefix);
        let entries = captured.entries(&prefix).unwrap().len() as u64;
        let values = header + 2 * entries;
        let (member, beacon) = ([0x4Bu8; 32], [0x5Bu8; 32]);
        let plain = MerkleTree::from_nodes(&data_nodes(&data)).unwrap();
        let claim = captured
            .claim(
                &prefix,
                &leaf_id,
                &member,
                &beacon,
                plain.commitment(Tree::Data),
                exact,
            )
            .unwrap();
        let proved = captured.prove_binding(&claim).unwrap();
        assert_eq!(binding::verify(&claim, &proved), Ok(()));
        assert_eq!(proved.first.len(), 2, "record 0's two nodes");
        let bytes = proved.to_bytes();
        assert_eq!(LeafBinding::from_bytes(&bytes, epoch), Some(proved.clone()));
        let first_record = Err("storage binding: the first record".to_string());
        let mut unopened = proved.clone();
        unopened.first.clear();
        assert_eq!(binding::verify(&claim, &unopened), first_record);
        // Parsed, a trailer carries record 0 or a padding opening, never
        // neither, so each binding has one encoding.
        let encoded = unopened.to_bytes();
        assert_eq!(
            LeafBinding::from_bytes(&encoded, epoch),
            Some(unopened.clone())
        );
        let mut empty_trailer = encoded;
        empty_trailer.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(LeafBinding::from_bytes(&empty_trailer, epoch), None);
        let mut posed = proved.clone();
        posed.first = proved.last.clone();
        assert_eq!(
            binding::verify(&claim, &posed),
            Err("storage binding: a record node does not open".into())
        );
        let cap = max_padded_nodes(exact) - exact;
        for gap in [1, 2, cap + 1] {
            let nodes = data_nodes(&shifted_data(&captured, &prefix, gap));
            let tree = MerkleTree::from_nodes(&nodes).unwrap();
            let shifted = captured
                .claim(
                    &prefix,
                    &leaf_id,
                    &member,
                    &beacon,
                    tree.commitment(Tree::Data),
                    exact + gap,
                )
                .unwrap();
            let mut bound = proved.clone();
            shift_binding(&mut bound, &plain, exact, (values, gap), &nodes, &tree);
            assert_eq!(
                binding::verify(&shifted, &bound),
                Err("storage binding: values that do not start at the first record".into()),
                "a gap of {gap} nodes"
            );
            quil_types::consensus::set_storage_padding_bound_epoch_for_thread(Some(epoch + 1));
            let mut earlier = bound.clone();
            earlier.first.clear();
            assert_eq!(
                binding::verify(&shifted, &earlier),
                Ok(()),
                "before the epoch, a gap of {gap} nodes binds as it did"
            );
            assert_eq!(binding::verify(&shifted, &bound), first_record);
            assert_eq!(LeafBinding::from_bytes(&bound.to_bytes(), epoch), None);
            quil_types::consensus::set_storage_padding_bound_epoch_for_thread(Some(epoch));
        }
        // The last record's offset is the largest there is: its sum with
        // the length does not fit, and refuses rather than wrapping.
        let mut past = data;
        let at = ((header + 2 * (entries - 1)) as usize) * DATA_BYTES_PER_NODE + 33;
        past[at..at + 8].copy_from_slice(&u64::MAX.to_be_bytes());
        let nodes = data_nodes(&past);
        let tree = MerkleTree::from_nodes(&nodes).unwrap();
        let wrapped = captured
            .claim(
                &prefix,
                &leaf_id,
                &member,
                &beacon,
                tree.commitment(Tree::Data),
                exact,
            )
            .unwrap();
        let mut bound = proved.clone();
        shift_binding(&mut bound, &plain, exact, (values, 0), &nodes, &tree);
        assert_eq!(
            binding::verify(&wrapped, &bound),
            Err("storage binding: an offset past the values' end".into())
        );
        quil_types::consensus::set_storage_padding_bound_epoch_for_thread(None);
    }

    /// A shard of `app` of 32 values of 300 bytes, committed.
    pub(super) fn shard_of_leaves(app: [u8; 32]) -> Arc<HypergraphCrdt> {
        let crdt = test_crdt();
        for lead in 0u8..32 {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: address(lead * 8, 5),
                },
                &vec![lead; 300],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        crdt
    }

    /// `captured` split into leaves of at most a fifth of its data: five or
    /// more.
    pub(super) fn split(mut captured: Captured) -> Captured {
        let whole = captured.size(&[]).unwrap();
        captured.prefixes = captured
            .partition(leaves::LeafCaps::bytes(whole / 5))
            .unwrap()
            .iter()
            .map(|relative| leaf_prefix(relative))
            .collect();
        assert!(captured.prefixes.len() >= 5);
        captured
    }

    fn leaf_ids(captured: &Captured) -> Vec<Vec<u8>> {
        captured
            .prefixes
            .iter()
            .map(|prefix| quil_execution::global_intrinsic::leaf_id_bytes(&captured.filter, prefix))
            .collect()
    }

    fn in_memory_replicas() -> ReplicaStore {
        ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()))
    }

    /// `replicas` holds each leaf of `captured` as `expected` does.
    pub(super) fn same_replicas(
        captured: &Captured,
        replicas: &ReplicaStore,
        expected: &ReplicaStore,
    ) {
        for leaf_id in leaf_ids(captured) {
            let stored = replicas.get_hash(captured.epoch, &leaf_id).unwrap();
            assert!(stored.is_some());
            assert_eq!(stored, expected.get_hash(captured.epoch, &leaf_id).unwrap());
        }
        assert_eq!(
            replicas
                .get_partition(captured.epoch, &captured.filter)
                .unwrap(),
            Some(captured.prefixes.clone())
        );
    }

    /// A restart midway through a snapshot's encode labels only the leaves
    /// it had not stored whole: those it had are kept, each node read back
    /// against its cap, and the replicas are those encoded at once
    /// (2026-11-05: a restart labelled every leaf of a seat's snapshot again,
    /// from its first layer where its labels had no room on disk).
    #[test]
    fn a_restart_labels_only_the_leaves_its_snapshot_had_not_stored() {
        let (app, member, epoch) = ([0x86u8; 32], [0x6Eu8; 32], 6);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let crdt = shard_of_leaves(app);
        let sources = [current_source(&crdt, &app, epoch)];
        let captured = split(capture_at(&crdt, &app, epoch, &sources).unwrap());
        let n = captured.prefixes.len();
        let labelled = || outcomes(epoch, &app, LeafWork::LabellingNow).len();
        // The first process stored k of the leaves, then stopped.
        let k = n / 2;
        let mut before = split(capture_at(&crdt, &app, epoch, &sources).unwrap());
        before.prefixes.truncate(k);
        let restarted = in_memory_replicas();
        encode_member_with(&before, &member, &restarted, None).unwrap();
        assert_eq!(labelled(), k);
        // The next process.
        encode_member_with(&captured, &member, &restarted, None).unwrap();
        assert_eq!(labelled(), n, "only the {} leaves not stored", n - k);
        let at_once = in_memory_replicas();
        encode_member_with(&captured, &member, &at_once, None).unwrap();
        assert_eq!(labelled(), 2 * n);
        same_replicas(&captured, &restarted, &at_once);
        // Once all are stored, none.
        encode_member_with(&captured, &member, &restarted, None).unwrap();
        assert_eq!(labelled(), 2 * n);
        same_replicas(&captured, &restarted, &at_once);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// A snapshot of `app` for `epoch` with every leaf stored for `member`,
    /// each labelled once: the snapshot, its store and its leaves' ids.
    fn stored_snapshot(
        app: [u8; 32],
        member: &[u8],
        epoch: u64,
    ) -> (Captured, ReplicaStore, Vec<Vec<u8>>) {
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 2));
        let crdt = shard_of_leaves(app);
        let sources = [current_source(&crdt, &app, epoch)];
        let captured = split(capture_at(&crdt, &app, epoch, &sources).unwrap());
        let replicas = in_memory_replicas();
        encode_member_with(&captured, member, &replicas, None).unwrap();
        assert_eq!(
            outcomes(epoch, &app, LeafWork::LabellingNow).len(),
            captured.prefixes.len()
        );
        let ids = leaf_ids(&captured);
        (captured, replicas, ids)
    }

    /// A leaf whose write stopped before its source was recorded is labelled
    /// again, and only it.
    #[test]
    fn a_restart_labels_again_a_leaf_cut_short_before_its_source_was_recorded() {
        let (app, member, epoch) = ([0x87u8; 32], [0x6Fu8; 32], 6);
        let (captured, restarted, ids) = stored_snapshot(app, &member, epoch);
        let n = captured.prefixes.len();
        let cut = restarted.get_hash(epoch, &ids[0]).unwrap().unwrap();
        restarted
            .put_hash(
                epoch,
                &ids[0],
                &cut.replica,
                &cut.cap,
                &cut.registration_root,
            )
            .unwrap();
        encode_member_with(&captured, &member, &restarted, None).unwrap();
        assert_eq!(
            outcomes(epoch, &app, LeafWork::LabellingNow).len(),
            n + 1,
            "the leaf cut short"
        );
        let at_once = in_memory_replicas();
        encode_member_with(&captured, &member, &at_once, None).unwrap();
        same_replicas(&captured, &restarted, &at_once);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// A leaf with a node changed, its source recorded, is labelled again,
    /// and only it.
    #[test]
    fn a_restart_labels_again_a_leaf_with_a_node_changed() {
        let (app, member, epoch) = ([0x89u8; 32], [0x72u8; 32], 6);
        let (captured, restarted, ids) = stored_snapshot(app, &member, epoch);
        let n = captured.prefixes.len();
        let damaged = restarted.get_hash(epoch, &ids[1]).unwrap().unwrap();
        let node = quil_crypto::storage_proof::NODE_BYTES;
        let mut changed = damaged.replica.to_vec();
        changed[..2 * node].rotate_left(node);
        assert_ne!(&changed[..], &damaged.replica[..]);
        let plan = quil_execution::global_intrinsic::storage_snapshot::encode_plan(&[(
            app.to_vec(),
            captured.plan.clone(),
        )]);
        let source = leaf_source(
            &member,
            &ids[1],
            epoch,
            &plan,
            &quil_crypto::sdr::SdrParams::default(),
        );
        restarted
            .put_hash(
                epoch,
                &ids[1],
                &changed,
                &damaged.cap,
                &damaged.registration_root,
            )
            .unwrap();
        restarted.put_hash_source(epoch, &ids[1], &source).unwrap();
        encode_member_with(&captured, &member, &restarted, None).unwrap();
        assert_eq!(
            outcomes(epoch, &app, LeafWork::LabellingNow).len(),
            n + 1,
            "the damaged leaf"
        );
        let at_once = in_memory_replicas();
        encode_member_with(&captured, &member, &at_once, None).unwrap();
        same_replicas(&captured, &restarted, &at_once);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// Another member's snapshot of the same shard into the same store labels
    /// every leaf: its replica key differs.
    #[test]
    fn a_restart_labels_every_leaf_again_for_another_member() {
        let (app, member, epoch) = ([0x8Au8; 32], [0x73u8; 32], 6);
        let (captured, restarted, _) = stored_snapshot(app, &member, epoch);
        let n = captured.prefixes.len();
        let other = [0x71u8; 32];
        encode_member_with(&captured, &other, &restarted, None).unwrap();
        assert_eq!(outcomes(epoch, &app, LeafWork::LabellingNow).len(), 2 * n);
        let theirs = in_memory_replicas();
        encode_member_with(&captured, &other, &theirs, None).unwrap();
        same_replicas(&captured, &restarted, &theirs);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// A leaf stored for an earlier epoch from the same sources and replica
    /// key (both epochs past the stable replica key epoch) is aliased, not
    /// labelled, and a restart keeps the alias by the source recorded for
    /// it: a snapshot's own record never keeps another epoch's leaf.
    #[test]
    fn a_restart_keeps_a_leaf_aliased_from_an_earlier_epoch() {
        let (app, member, epoch) = ([0x88u8; 32], [0x70u8; 32], 7);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch - 3));
        quil_types::consensus::set_stable_replica_key_epoch_for_thread(Some(epoch - 2));
        let crdt = shard_of_leaves(app);
        let sources = [current_source(&crdt, &app, epoch - 1)];
        let earlier = split(capture_at(&crdt, &app, epoch - 1, &sources).unwrap());
        let captured = split(capture_at(&crdt, &app, epoch, &sources).unwrap());
        let (n, ids) = (captured.prefixes.len(), leaf_ids(&captured));
        assert_eq!(leaf_ids(&earlier), ids);
        let plan = quil_execution::global_intrinsic::storage_snapshot::encode_plan(&[(
            app.to_vec(),
            captured.plan.clone(),
        )]);
        let params = quil_crypto::sdr::SdrParams::default();
        assert_eq!(
            leaf_source(&member, &ids[0], epoch - 1, &plan, &params),
            leaf_source(&member, &ids[0], epoch, &plan, &params),
            "only the epoch tells them apart"
        );
        let replicas = in_memory_replicas();
        encode_member_with(&earlier, &member, &replicas, None).unwrap();
        assert_eq!(outcomes(epoch - 1, &app, LeafWork::LabellingNow).len(), n);
        let source = leaf_source(&member, &ids[0], epoch, &plan, &params);
        assert_eq!(
            replicas
                .stored_from(epoch, &ids[0], &source, &|| false)
                .unwrap(),
            StoredFrom::Unrecorded,
            "not kept by the earlier epoch's record"
        );
        encode_member_with(&captured, &member, &replicas, None).unwrap();
        assert!(outcomes(epoch, &app, LeafWork::LabellingNow).is_empty());
        // The next process.
        encode_member_with(&captured, &member, &replicas, None).unwrap();
        assert!(
            outcomes(epoch, &app, LeafWork::LabellingNow).is_empty(),
            "the aliases kept"
        );
        assert_eq!(
            replicas
                .stored_from(epoch, &ids[0], &source, &|| false)
                .unwrap(),
            StoredFrom::Whole(replicas.get_hash_leaf(epoch, &ids[0]).unwrap().unwrap().n)
        );
        let at_once = in_memory_replicas();
        encode_member_with(&captured, &member, &at_once, None).unwrap();
        assert_eq!(outcomes(epoch, &app, LeafWork::LabellingNow).len(), n);
        same_replicas(&captured, &replicas, &at_once);
        quil_types::consensus::set_stable_replica_key_epoch_for_thread(None);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }
}
