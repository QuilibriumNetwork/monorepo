//! Per-shard size + commitment metadata derived from the hypergraph CRDT.

use num_bigint::BigInt;
use num_traits::Zero;

use quil_forest::subtree_proof::{same_root, EMPTY_ROOT};
use quil_hypergraph::HypergraphCrdt;
use quil_tries::{get_full_path, NodeMetadata};
use quil_types::error::QuilError;
use quil_types::store::{ClockStore, ShardInfo, ShardKey};

#[derive(Debug, Clone)]
pub struct AppShardMetadata {
    pub prefix: Vec<u32>,
    /// Big-endian, leading zero bytes stripped.
    pub size: Vec<u8>,
    pub data_shards: u64,
    /// `[vertex_adds, vertex_removes, hyperedge_adds, hyperedge_removes]`,
    /// each 64 bytes; missing nodes contribute a 64-byte zero blob.
    pub commitments: [Vec<u8>; 4],
}

impl AppShardMetadata {
    pub fn size_bigint(&self) -> BigInt {
        BigInt::from_bytes_be(num_bigint::Sign::Plus, &self.size)
    }
}

pub fn build_app_shard_full_prefix(l2: &[u8], prefix: &[u32]) -> Vec<i32> {
    let mut full = get_full_path(l2);
    full.reserve(prefix.len());
    for &p in prefix {
        full.push(p as i32);
    }
    full
}

/// `ShardInfo.shard_key` is 35 bytes: `L1[3] ++ L2[32]`.
pub fn shard_key_from_bytes(shard_key: &[u8]) -> Option<ShardKey> {
    if shard_key.len() != 35 {
        return None;
    }
    let mut l1 = [0u8; 3];
    let mut l2 = [0u8; 32];
    l1.copy_from_slice(&shard_key[..3]);
    l2.copy_from_slice(&shard_key[3..]);
    Some(ShardKey { l1, l2 })
}

/// Returns `None` only for a malformed `shard_key`. Empty/missing nodes
/// contribute a 64-byte zero commitment and 0 size.
pub fn get_app_shard_metadata(
    crdt: &HypergraphCrdt,
    shard: &ShardInfo,
) -> Option<AppShardMetadata> {
    let typed_key = shard_key_from_bytes(&shard.shard_key)?;
    let full_prefix = build_app_shard_full_prefix(&typed_key.l2, &shard.prefix);

    let metas = match crdt.phase_set_metadata_at_path(&typed_key, &full_prefix) {
        Ok(m) => m,
        Err(_) => [None, None, None, None],
    };

    let zero64 = || vec![0u8; 64];
    let unwrap_commitment = |m: &Option<NodeMetadata>| -> Vec<u8> {
        match m {
            Some(meta) if meta.commitment.len() == 64 => meta.commitment.clone(),
            _ => zero64(),
        }
    };

    let commitments: [Vec<u8>; 4] = [
        unwrap_commitment(&metas[0]),
        unwrap_commitment(&metas[1]),
        unwrap_commitment(&metas[2]),
        unwrap_commitment(&metas[3]),
    ];

    // `size` and `data_shards` come from vertex_adds only.
    let (size_bytes, data_shards) = match &metas[0] {
        Some(meta) => {
            let bytes = if meta.size.is_zero() {
                Vec::new()
            } else {
                let (_, b) = meta.size.to_bytes_be();
                b
            };
            (bytes, meta.leaf_count)
        }
        None => (Vec::new(), 0u64),
    };

    Some(AppShardMetadata {
        prefix: shard.prefix.clone(),
        size: size_bytes,
        data_shards,
        commitments,
    })
}

/// Maximum bytes per storage leaf (≤1 GiB — the SDR/KZG sweet spot). A leaf is a
/// maximal sub-shard prefix whose committed subtree size does not exceed this.
pub const LEAF_MAX_BYTES: u64 = 1 << 30;

/// The 6-bit-nibble branching factor of the shard vector-commitment tree.
pub const SHARD_TREE_BRANCH: u32 = 64;

/// Partition a shard subtree into storage leaves: the set of maximal prefixes
/// (under `base`) whose committed subtree size is `≤ leaf_max_bytes`. Pure +
/// deterministic over a `size_of(prefix) -> bytes` oracle (`0` = no data at that
/// prefix), so it's identical on every node given the same committed state.
///
/// Descends only into prefixes that still exceed the cap and have data; a node
/// that exceeds the cap but has no children (an indivisible oversized vertex) is
/// emitted as its own leaf. `max_depth` bounds recursion.
pub fn partition_leaves<F: Fn(&[u32]) -> u64>(
    base: &[u32],
    leaf_max_bytes: u64,
    branch_factor: u32,
    max_depth: usize,
    size_of: &F,
) -> Vec<Vec<u32>> {
    fn rec<F: Fn(&[u32]) -> u64>(
        prefix: Vec<u32>,
        cap: u64,
        bf: u32,
        depth_left: usize,
        size_of: &F,
        out: &mut Vec<Vec<u32>>,
    ) {
        let sz = size_of(&prefix);
        if sz == 0 {
            return; // no data under this prefix
        }
        if sz <= cap || depth_left == 0 {
            out.push(prefix);
            return;
        }
        let mut any_child = false;
        for nib in 0..bf {
            let mut child = prefix.clone();
            child.push(nib);
            if size_of(&child) > 0 {
                any_child = true;
                rec(child, cap, bf, depth_left - 1, size_of, out);
            }
        }
        if !any_child {
            // Oversized but indivisible (no children) — can't split further.
            out.push(prefix);
        }
    }
    let mut out = Vec::new();
    rec(
        base.to_vec(),
        leaf_max_bytes,
        branch_factor,
        max_depth,
        size_of,
        &mut out,
    );
    out
}

/// Encode a shard's storage leaves for a confirm/epoch boundary. For each leaf
/// prefix, fetches the leaf's canonical data (`leaf_data_for(prefix)`),
/// SDR-encodes it into the member's unique replica, and commits it. Returns the
/// [`ConfirmLeafRoots`] payload to fold into the `ProverConfirm` (so the roots
/// are registered + authenticated) plus the per-leaf `(prefix, replica)` bytes
/// for the worker to persist (and later answer per-frame openings from).
///
/// Pure over the `leaf_data_for` oracle so it's testable independent of the
/// CRDT subtree read; the integration supplies the real leaf bytes. Requires
/// `bls48581::init()`.
#[allow(clippy::type_complexity)]
pub fn compute_confirm_leaf_roots<F: Fn(&[u32]) -> Vec<u8>>(
    filter: &[u8],
    member: &[u8],
    epoch: u64,
    leaf_prefixes: &[Vec<u32>],
    block_poly_size: u64,
    params: &quil_crypto::sdr::SdrParams,
    leaf_data_for: &F,
) -> (
    quil_execution::global_intrinsic::leaf_root_registration::ConfirmLeafRoots,
    Vec<(Vec<u32>, Vec<u8>)>,
) {
    use quil_execution::global_intrinsic::leaf_id_bytes;
    use quil_execution::global_intrinsic::leaf_root_registration::{
        ConfirmLeafRoots, LeafRootEntry,
    };

    let mut entries = Vec::with_capacity(leaf_prefixes.len());
    let mut replicas = Vec::with_capacity(leaf_prefixes.len());
    for prefix in leaf_prefixes {
        let leaf_id = leaf_id_bytes(filter, prefix);
        let data = leaf_data_for(prefix);
        let (replica, leaf) = quil_crypto::sdr::build_leaf_replica(
            &data,
            member,
            &leaf_id,
            epoch,
            block_poly_size,
            params,
        );
        entries.push(LeafRootEntry {
            prefix: prefix.clone(),
            leaf_root: leaf.root.clone(),
            num_blocks: leaf.block_commitments().len() as u64,
        });
        replicas.push((prefix.clone(), replica));
    }
    (
        ConfirmLeafRoots {
            filter: filter.to_vec(),
            entries,
        },
        replicas,
    )
}

/// Real `leaf_data_for` oracle: the canonical, member-INDEPENDENT byte string
/// for the storage leaf at `relative_prefix` under shard `filter`. The header
/// (`VERSION(0x01) || filter || relative_prefix`) binds the leaf identity so a
/// replica can't be replayed for a different leaf; the body is the committed
/// 4-phase-set subtree at the absolute path `get_full_path(l2) ++ relative_prefix`
/// (`HypergraphCrdt::serialize_phase_subtrees`). Feeds `compute_confirm_leaf_roots`
/// and the per-frame opening producer — wrap it in a `Fn(&[u32]) -> Vec<u8>` closure
/// at the call site. See memory `porep-leaf-data-canonical-spec`.
///
/// CONSENSUS-CRITICAL: every member covering the leaf must produce identical
/// bytes. Do not change this encoding after storage-epoch activation without a
/// network fork. Reads committed CRDT state — call at a commit boundary.
pub fn leaf_data_for(
    crdt: &HypergraphCrdt,
    filter: &[u8],
    shard_key: &ShardKey,
    relative_prefix: &[u32],
) -> quil_types::error::Result<Vec<u8>> {
    const VERSION: u8 = 0x01;
    let mut out: Vec<u8> = Vec::new();
    out.push(VERSION);
    out.extend_from_slice(&(filter.len() as u16).to_be_bytes());
    out.extend_from_slice(filter);
    out.extend_from_slice(&(relative_prefix.len() as u16).to_be_bytes());
    for &p in relative_prefix {
        out.extend_from_slice(&p.to_be_bytes());
    }
    let full_path = build_app_shard_full_prefix(&shard_key.l2, relative_prefix);
    let body = crdt.serialize_phase_subtrees(shard_key, &full_path)?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// [`leaf_data_for`] over committed state as `snapshot` captured it
/// (`HypergraphCrdt::capture_committed_snapshot`): the leaf data a storage
/// registration binds at an epoch's snapshot, read after the state moved on.
/// Byte-identical to [`leaf_data_for`] at the captured commit.
pub fn leaf_data_at(
    snapshot: &dyn quil_types::store::SnapshotReadable,
    filter: &[u8],
    shard_key: &ShardKey,
    relative_prefix: &[u32],
) -> quil_types::error::Result<Vec<u8>> {
    const VERSION: u8 = 0x01;
    let mut out: Vec<u8> = Vec::new();
    out.push(VERSION);
    out.extend_from_slice(&(filter.len() as u16).to_be_bytes());
    out.extend_from_slice(filter);
    out.extend_from_slice(&(relative_prefix.len() as u16).to_be_bytes());
    for &p in relative_prefix {
        out.extend_from_slice(&p.to_be_bytes());
    }
    let full_path = build_app_shard_full_prefix(&shard_key.l2, relative_prefix);
    out.extend_from_slice(&HypergraphCrdt::serialize_phase_subtrees_at(
        snapshot, shard_key, &full_path,
    )?);
    Ok(out)
}

/// Seed a worker's own store with its full coverage filter's data. A store
/// that holds committed state of the shard is never written: that state is
/// what the shard's frames built, and `source` may be older or hold records
/// no member has. A store that cannot tell is an error. Unified
/// workers reject unrelated addresses before retaining blobs and do not write
/// unchanged vertices again. Legacy trees retain whole-app seed semantics.
/// A process worker already uses its own CRDT as the source; skip that copy
/// before enumerating blobs, including before unified mode is enabled.
/// A failed copy leaves nothing staged: a retry would skip the rows it finds
/// staged, and the next frame's commit would take a part of the seed.
pub fn sync_app_shard_to_own_crdt(
    source: &HypergraphCrdt,
    own: &HypergraphCrdt,
    filter: &[u8],
    frame_number: u64,
) -> quil_types::error::Result<usize> {
    let app: [u8; 32] = filter
        .get(..32)
        .and_then(|a| a.try_into().ok())
        .ok_or_else(|| {
            QuilError::InvalidArgument("seed filter lacks an application address".into())
        })?;
    let bits = if own.unified_tree() {
        let bits = own
            .canonical_bits_for_filter(filter)
            .filter(|bits| bits.len() <= 256 && (filter.len() != 33 || filter[32] < 64))
            .ok_or_else(|| QuilError::InvalidArgument("invalid unified seed filter".into()))?;
        Some(bits)
    } else {
        None
    };
    if std::ptr::eq(source, own) || holds_committed_state(own, filter, &app, bits.as_deref())? {
        return Ok(0);
    }
    // The commit below would take these too, and a failure drop them.
    if own.has_staged_mutations() {
        return Err(QuilError::ExecutionUnavailable(
            "the store to seed holds uncommitted rows".into(),
        ));
    }
    let matches = |key: &[u8]| {
        key.len() == 64
            && bits.as_ref().is_none_or(|bits| {
                key[..32] == app
                    && bits
                        .iter()
                        .enumerate()
                        .all(|(i, bit)| (key[32 + i / 8] >> (7 - i % 8) & 1 != 0) == *bit)
            })
    };
    let mut copied = 0usize;
    let mut failure = None;
    let listed = source.for_each_vertex_adds_blob_matching(&app, &matches, &mut |key, blob| {
        if blob.is_empty() || failure.is_some() {
            return;
        }
        let mut id = [0u8; 64];
        id.copy_from_slice(&key);
        let loc = quil_hypergraph::addressing::Location::from_id(&id);
        if bits.is_some() {
            match own.get_vertex_data_checked(&loc) {
                Ok(Some(existing)) if existing == blob => return,
                Ok(_) => {}
                Err(error) => {
                    failure = Some(error);
                    return;
                }
            }
        }
        match own.add_vertex(&loc, &blob) {
            Ok(()) => copied += 1,
            Err(error) => failure = Some(error),
        }
    });
    let mut outcome = listed.and(failure.map_or(Ok(()), Err));
    if outcome.is_ok() && copied > 0 {
        outcome = own.commit(frame_number).map(|_| ());
    }
    if let Err(error) = outcome {
        own.discard_staged_mutations()?;
        return Err(error);
    }
    Ok(copied)
}

/// [`sync_app_shard_to_own_crdt`] for a shard GLOBAL committed no frame of.
/// `None` once it did: `source` does not follow the shard's frames, so its
/// records may be older than the committed state or foreign to it, and a
/// store seeded with them would count as staged. An archive has that state.
/// Without a handoff policy `global` records no shard's frames and is not
/// asked. An error while `global` cannot tell. `clock` holds the shard's
/// frames, for the drop of the empty trees beside a copy
/// ([`drop_unframed_empty_trees`]).
pub fn seed_uncommitted_shard(
    clock: &dyn ClockStore,
    global: Option<&std::sync::Arc<HypergraphCrdt>>,
    source: &HypergraphCrdt,
    own: &HypergraphCrdt,
    filter: &[u8],
    frame_number: u64,
) -> quil_types::error::Result<Option<usize>> {
    if std::ptr::eq(source, own) {
        return Ok(Some(0));
    }
    if global_committed_frames(global, filter)? {
        return Ok(None);
    }
    let copied = sync_app_shard_to_own_crdt(source, own, filter, frame_number)?;
    if copied > 0 {
        drop_unframed_empty_trees(clock, own, filter)?;
    }
    Ok(Some(copied))
}

/// Whether GLOBAL committed frames of the shard `filter`: `false` without a
/// handoff policy, under which `global` records none.
pub(crate) fn global_committed_frames(
    global: Option<&std::sync::Arc<HypergraphCrdt>>,
    filter: &[u8],
) -> quil_types::error::Result<bool> {
    let policy = quil_types::consensus::committee_handoff_policy();
    global
        .filter(|_| policy.is_some())
        .map_or(Ok(false), |global| {
            crate::app_handoff::frames_committed(global, filter)
        })
}

/// Drop the empty phase trees the unified cutover's conversion wrote beside
/// the data of `filter`, a whole application no frame of which materialized
/// in `own`. A phase nothing was ever committed to has the root zeros, and a
/// member refuses zeros against the root of an empty tree. Whether `own` holds
/// such trees depends on whether it was converted before or after its seed;
/// dropped, every member's first state is the same. An application without
/// data keeps them: a store converted with nothing to seed holds them in
/// either order. A part of an application reads zeros in both cases.
///
/// A frame `clock` holds was certified over the roots its members had: its
/// first names them, and only a tree it names zeros for is dropped. So do the
/// roots attested at the shard's base ([`crate::app_handoff::attested_base`]),
/// without a first frame over this data. Roots over other data say nothing
/// about this. With none for this data beside a frame, its first state is
/// unknown and every tree stays. Returns how many trees were dropped.
pub(crate) fn drop_unframed_empty_trees(
    clock: &dyn ClockStore,
    own: &HypergraphCrdt,
    filter: &[u8],
) -> quil_types::error::Result<usize> {
    if !is_unframed_whole_application(own, filter)? {
        return Ok(0);
    }
    let app = &filter[..32];
    if own.sync_incomplete(app, &[])? {
        return Ok(0);
    }
    let data = own.current_forest_phase_root(app, 0)?;
    if same_root(&data, &[0; 32]) {
        return Ok(0);
    }
    let framed = match clock.get_shard_clock_frame_header(filter, 1) {
        Ok(header) => Some(header.state_roots),
        Err(QuilError::NotFound(_)) => None,
        Err(error) => return Err(error),
    };
    let mut first = framed.filter(|roots| roots.first().is_some_and(|root| *root == data));
    if first.is_none() {
        first = crate::app_handoff::attested_base(clock, filter)?.filter(|roots| roots[0] == data);
    }
    if first.is_none() && clock.get_latest_shard_clock_frame_number(filter)? > Some(0) {
        return Ok(0);
    }
    let mut dropped = 0;
    for phase in 1..4 {
        let kept = first
            .as_ref()
            .is_some_and(|roots| roots.get(phase).is_none_or(|root| *root != [0; 32]));
        if !kept && own.current_forest_phase_root(app, phase)? == EMPTY_ROOT {
            own.wipe_shard_phase(app, phase, EMPTY_ROOT)?;
            dropped += 1;
        }
    }
    Ok(dropped)
}

/// `error` of a step over the phase trees of the whole application `filter` in
/// a worker's store `own`, with what the operator does if it is of a lost
/// tree: no sync builds on one, so none repairs it.
pub(crate) fn name_lost_trees(own: &HypergraphCrdt, filter: &[u8], error: QuilError) -> QuilError {
    let lost = match filter.get(..32).map(|app| own.lost_phase_trees(app)) {
        Some(Ok(lost)) if !lost.is_empty() => lost,
        _ => return error,
    };
    // The step names no core; the log line tells which worker it is.
    let next_step = quil_forest::storage_health::damaged_state_next_step(Some(
        quil_forest::StoreRole::Worker(0),
    ));
    QuilError::ExecutionUnavailable(format!(
        "{error}; this worker's store lost the trees of phases {lost:?} and kept their records, \
         which no sync repairs: {next_step}"
    ))
}

/// End a removal of phase trees of the whole application `filter` that stopped
/// midway, a drop of its empty trees ([`drop_unframed_empty_trees`]) or a
/// shard sync's, at any frame: an earlier build removed a tree before the
/// marker of its newest version, and a marker alone makes every later drop and
/// sync fail, and every commit that leaves the phase as it is. Such a phase is
/// empty. One whose records are still there lost its tree: its marker stays,
/// for the seed to report. Returns how many markers were dropped.
pub(crate) fn finish_stopped_drop(
    own: &HypergraphCrdt,
    filter: &[u8],
) -> quil_types::error::Result<usize> {
    if !is_whole_application(own, filter) {
        return Ok(0);
    }
    let app = &filter[..32];
    let dropped = own.finish_stopped_phase_resets(app)?.len();
    let lost = own.orphaned_phase_heads(app)?;
    for phase in (0..4).filter(|phase| lost.iter().all(|(other, _)| other != phase)) {
        // Only a wipe that did not end its clean-up has anything to do here.
        if own.current_forest_phase_root(app, phase)? == [0; 32] {
            own.resume_empty_shard_phase_wipe(app, phase, [0; 32])?;
        }
    }
    Ok(dropped)
}

/// Whether `filter` is a whole application in one tree of `own`.
fn is_whole_application(own: &HypergraphCrdt, filter: &[u8]) -> bool {
    own.unified_tree()
        && own
            .canonical_bits_for_filter(filter)
            .is_some_and(|bits| bits.is_empty())
}

/// [`is_whole_application`], no frame of which materialized in `own`.
pub(crate) fn is_unframed_whole_application(
    own: &HypergraphCrdt,
    filter: &[u8],
) -> quil_types::error::Result<bool> {
    let cursor = quil_store::encoding::consensus_materialized_cursor_key(filter);
    Ok(is_whole_application(own, filter) && own.read_frame_cursor(&cursor)? == 0)
}

/// Whether `own` holds committed state of the shard `filter`: a frame of it
/// materialized, even one that left it empty, or data in the scope a seed
/// writes, which is `bits` of the application, or all of it without them.
fn holds_committed_state(
    own: &HypergraphCrdt,
    filter: &[u8],
    app: &[u8; 32],
    bits: Option<&[bool]>,
) -> quil_types::error::Result<bool> {
    let cursor = quil_store::encoding::consensus_materialized_cursor_key(filter);
    Ok(own.read_frame_cursor(&cursor)? > 0
        || own.holds_committed_app_state(app, bits.unwrap_or_default())?)
}

/// Split a coverage `filter` into its `(app_address(≤32B), forest sub-shard
/// prefix)`. A split-app (QUIL) sub-shard filter is `app(32) ‖ prefix-bytes`
/// (`coverage.rs` appends `prefix as u8` per level); an unsplit app is the bare
/// 32-byte address (empty prefix). The shard-key is ALWAYS over the 32-byte app —
/// `shard_key_from_bytes` requires exactly 35 bytes — so the trailing bytes are
/// threaded as the forest sub-shard prefix instead.
pub(crate) fn split_coverage_filter(filter: &[u8]) -> (&[u8], Vec<u32>) {
    let app = &filter[..filter.len().min(32)];
    // A bit-path filter (`app ‖ bit_len ‖ packed bits`, every shard of a split
    // application on the unified tree) names its subtree in SENTINEL prefix
    // form, which is what the size metadata and the forest index are keyed by.
    // Read as raw bytes, `[0, 1, 0x80]` is not a path anywhere, so every child
    // shard measured 0 after a split: no leaves, no replicas, no attestation,
    // and the storage gate paid its provers nothing.
    if let Some((_, bits)) = quil_forest::decode_shard_bit_path(filter, 32) {
        return (app, quil_forest::bit_path_to_prefix(&bits));
    }
    let prefix = filter
        .get(32..)
        .unwrap_or(&[])
        .iter()
        .map(|&b| b as u32)
        .collect();
    (app, prefix)
}

/// Whether committed data is present in this worker's covered subtree, `None`
/// while the store cannot tell: a read of it failed, or it lost a part. This
/// is a presence check, not proof that the state matches a certified frame;
/// the proposal/verifier pre-state checks enforce that separately. A subtree
/// an interrupted download left partly installed holds leaves but not its
/// state, and does not count until a download of it completes.
pub(crate) fn has_committed_shard_data(crdt: &HypergraphCrdt, filter: &[u8]) -> Option<bool> {
    if crdt.unified_tree() {
        let Some(bits) = crdt.canonical_bits_for_filter(filter) else {
            return Some(false);
        };
        if crdt.sync_incomplete(&filter[..32], &bits).ok()? {
            return Some(false);
        }
        // A sync can install a complete subtree without populating write-time
        // size buckets. Decode the wire bit length and packed path before
        // reading the committed forest.
        let mut known = true;
        for (set, phase) in [
            ("vertex", "adds"),
            ("vertex", "removes"),
            ("hyperedge", "adds"),
            ("hyperedge", "removes"),
        ] {
            match crdt.unified_subtree_leaf_count_checked(set, phase, &filter[..32], &bits) {
                Some(0) => {}
                Some(_) => return Some(true),
                None => known = false,
            }
        }
        return known.then_some(false);
    }
    let (app, sub_prefix) = split_coverage_filter(filter);
    let mut shard_key = quil_hypergraph::addressing::get_bloom_filter_indices(app, 256, 3).to_vec();
    shard_key.extend_from_slice(app);
    let leaves = partition_shard_leaves(crdt, &shard_key, &sub_prefix).ok()?;
    Some(!leaves.is_empty())
}

/// The oldest storage epoch whose replicas a frame in `current_epoch` can
/// still challenge. The previous epoch stays: early in an epoch, frames can
/// still anchor their storage beacon before its boundary (#734).
pub fn replica_keep_from(current_epoch: u64) -> u64 {
    current_epoch.saturating_sub(1)
}

/// Before encoding into `replica_store`, evict the replicas below
/// [`replica_keep_from`], as the master's reconfirmation does for the stores
/// it encodes. A standalone worker's store has no other eviction, so it kept
/// one replica set per epoch. `retired_below` holds the boundary already
/// applied to this store: each boundary is evicted and logged once, and a
/// failure leaves it for the next encoding. Returns whether this call evicted
/// (not when the master's confirmation already evicted this store for it).
pub fn retire_unchallengeable_replicas(
    replica_store: &quil_store::replica_store::ReplicaStore,
    retired_below: &std::sync::atomic::AtomicU64,
    current_epoch: u64,
    filter: &[u8],
    frame_number: u64,
) -> bool {
    use std::sync::atomic::Ordering;
    let keep_from = replica_keep_from(current_epoch);
    let previous = retired_below.load(Ordering::Acquire);
    if keep_from <= previous {
        return false;
    }
    crate::storage_snapshot::note_replica_eviction(current_epoch);
    match crate::storage_snapshot::evict_replicas(replica_store, keep_from, &hex::encode(filter)) {
        Ok(false) => {
            retired_below.fetch_max(keep_from, Ordering::AcqRel);
            false
        }
        Ok(true) => {
            retired_below.fetch_max(keep_from, Ordering::AcqRel);
            // `since_epoch` 0: the first eviction since start, which also
            // drops any backlog an earlier build left.
            tracing::info!(
                frame = frame_number,
                filter = %hex::encode(filter),
                since_epoch = previous,
                keep_from_epoch = keep_from,
                "evicted storage replicas no frame can challenge",
            );
            true
        }
        // In the background, which logs its end; asked again until then.
        Err(quil_types::error::QuilError::ExecutionUnavailable(_)) => false,
        Err(error) => {
            tracing::warn!(
                frame = frame_number,
                filter = %hex::encode(filter),
                keep_from_epoch = keep_from,
                %error,
                "storage replica eviction failed; retrying at the next encoding",
            );
            false
        }
    }
}

/// The duty [`crate::bounded_warn`] follows while a shard's data cannot be sized.
const LEAF_PARTITION: &str =
    "storage leaves of a shard (it registers none and earns no storage reward this epoch)";

/// Worker confirm / epoch-boundary hook (PoRep wiring E). For each shard
/// `filter` the prover is confirming, partition its committed subtree into
/// storage leaves, SDR-encode each into the member's UNIQUE replica, register
/// the leaf roots, and persist the replicas to `replica_store` (keyed by
/// `(epoch, leaf_id)`) so the per-frame producer can answer openings. Returns
/// the per-shard [`ConfirmLeafRoots`] to fold into the ProverConfirm via
/// [`crate::provers::actions::build_confirm_bundle_with_leaf_roots`].
///
/// Reads committed CRDT state — call at a commit boundary. Leaf data is fetched
/// fallibly up front (so a store error aborts rather than silently encoding an
/// empty leaf), then encoded through the pure `compute_confirm_leaf_roots`.
#[allow(clippy::too_many_arguments)]
pub fn compute_storage_confirm(
    crdt: &std::sync::Arc<HypergraphCrdt>,
    replica_store: &quil_store::replica_store::ReplicaStore,
    filters: &[Vec<u8>],
    member: &[u8],
    epoch: u64,
    block_poly_size: u64,
    params: &quil_crypto::sdr::SdrParams,
    frame_number: u64,
    snapshots: &[(
        Vec<u8>,
        Vec<quil_execution::global_intrinsic::storage_snapshot::Source>,
    )],
) -> quil_types::error::Result<
    Vec<quil_execution::global_intrinsic::leaf_root_registration::ConfirmLeafRoots>,
> {
    use quil_execution::global_intrinsic::leaf_id_bytes;
    if quil_types::consensus::hash_storage_proofs_at(epoch) {
        return snapshot_storage_confirm(
            crdt,
            replica_store,
            filters,
            member,
            epoch,
            frame_number,
            snapshots,
        );
    }
    let mut all = Vec::with_capacity(filters.len());
    for filter in filters {
        // 35-byte shard key over the 32-byte APP (a split-app sub-shard filter is
        // `app(32) ‖ prefix`; the trailing bytes are the forest sub-shard prefix,
        // NOT part of the shard key — see `split_coverage_filter`).
        let (app, sub_prefix) = split_coverage_filter(filter);
        let l1 = quil_hypergraph::addressing::get_bloom_filter_indices(app, 256, 3);
        let mut shard_key_bytes = Vec::with_capacity(3 + app.len());
        shard_key_bytes.extend_from_slice(&l1);
        shard_key_bytes.extend_from_slice(app);
        let Some(typed) = shard_key_from_bytes(&shard_key_bytes) else {
            continue;
        };

        // One shard this store cannot size must not cost the others their
        // confirm: it registers no leaf, like an empty one, and is reported.
        let partition = partition_shard_leaves(crdt, &shard_key_bytes, &sub_prefix);
        crate::bounded_warn::note_shard_retry(
            LEAF_PARTITION,
            filter,
            frame_number,
            partition.as_ref().err(),
        );
        let prefixes = partition.unwrap_or_default();
        if prefixes.is_empty() {
            // Empty shard: nothing to attest, register an empty set so the
            // confirm still records (epoch, filter) coverage.
            all.push(
                quil_execution::global_intrinsic::leaf_root_registration::ConfirmLeafRoots {
                    filter: filter.clone(),
                    entries: Vec::new(),
                },
            );
            continue;
        }

        // Fetch every leaf's canonical data up front (fallible), then encode
        // through the pure oracle (a map lookup) so errors propagate.
        let mut data_map: std::collections::HashMap<Vec<u32>, Vec<u8>> =
            std::collections::HashMap::with_capacity(prefixes.len());
        for p in &prefixes {
            data_map.insert(p.clone(), leaf_data_for(crdt, filter, &typed, p)?);
        }
        let oracle = |p: &[u32]| -> Vec<u8> { data_map.get(p).cloned().unwrap_or_default() };

        let (groups, replicas) = compute_confirm_leaf_roots(
            filter,
            member,
            epoch,
            &prefixes,
            block_poly_size,
            params,
            &oracle,
        );
        for (prefix, replica) in &replicas {
            let lid = leaf_id_bytes(filter, prefix);
            replica_store.put(epoch, &lid, replica)?;
        }
        all.push(groups);
    }
    Ok(all)
}

/// The renewal grace, defined beside the snapshot frame so GLOBAL reads it
/// too. A seat whose leaves were labelled ahead (`crate::storage_labels`)
/// needs none.
pub use quil_types::consensus::{storage_snapshot_grace, RENEWAL_INCLUSION_FRAMES};

/// The GLOBAL frame from which `epoch`'s renewal counts its grace as passed
/// (`frame >= renewal_grace_frame`): every reader of the grace takes it here.
pub(crate) fn renewal_grace_frame(epoch: u64) -> u64 {
    quil_types::consensus::storage_snapshot_frame(epoch).saturating_add(storage_snapshot_grace())
}

/// Ask for the snapshot of each of a seat's `filters` (its shard, then the
/// shards a change creates from it) that `member` has not encoded for
/// `epoch` and whose `snapshots` sources are known, to encode in the
/// background, each in the lane of `member`'s seat on that shard
/// (`crate::storage_jobs`). A renewal asks for every seat's before it waits
/// on any, so they encode side by side. A shard a change creates has a lane
/// of its own: in its parent seat's lane the children of a split encoded
/// one after another, and one starting too late for the grace by its
/// estimate was given up, leaving its shard no sealed member (2026-11-03:
/// the second child of a split of a 32 million node leaf, estimated at
/// 2,410 s, would start about 1,840 s into a 3,200 s grace). A shard whose
/// partition is still looked up
/// ([`quil_types::error::QuilError::StorageSnapshotPending`]) does not hold
/// up the shards after it: the first such wait is returned once all are
/// asked for.
pub fn request_storage_snapshots(
    crdt: &std::sync::Arc<HypergraphCrdt>,
    replica_store: &quil_store::replica_store::ReplicaStore,
    filters: &[Vec<u8>],
    member: &[u8],
    epoch: u64,
    snapshots: &[(
        Vec<u8>,
        Vec<quil_execution::global_intrinsic::storage_snapshot::Source>,
    )],
) -> quil_types::error::Result<()> {
    // Past the renewal's grace a seat renews without the snapshot.
    if !quil_types::consensus::hash_storage_proofs_at(epoch)
        || crate::storage_snapshot::grace_passed(member, epoch)
    {
        return Ok(());
    }
    let mut waits = None;
    for filter in filters {
        let Some((_, sources)) = snapshots.iter().find(|(shard, _)| shard == filter) else {
            continue;
        };
        let partition =
            match crate::storage_snapshot::renewal_partition(replica_store, filter, epoch) {
                Err(why @ quil_types::error::QuilError::StorageSnapshotPending(_)) => {
                    waits.get_or_insert(why);
                    continue;
                }
                partition => partition?,
            };
        // A snapshot given up, or past the grace, renews its seat without it.
        if partition.is_none()
            && !crate::storage_snapshot::snapshot_given_up(member, filter, epoch)
            && !crate::storage_snapshot::seat_past_grace(member, filter, epoch)
        {
            crate::storage_snapshot::request_member(
                crdt.clone(),
                replica_store.clone(),
                member.to_vec(),
                filter,
                filter.clone(),
                epoch,
                sources.clone(),
            );
        }
    }
    waits.map_or(Ok(()), Err)
}

/// Whether this is the first renewal of `member`'s seat on `filter` for
/// `epoch` without a storage registration: a renewal is retried until it
/// publishes, and says so once. Two epochs are kept.
fn first_unregistered_renewal(member: &[u8], filter: &[u8], epoch: u64) -> bool {
    static LOGGED: std::sync::Mutex<std::collections::BTreeSet<(Vec<u8>, Vec<u8>, u64)>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let mut logged = LOGGED.lock().unwrap_or_else(|e| e.into_inner());
    logged.retain(|(_, _, logged)| logged.saturating_add(2) >= epoch);
    logged.insert((member.to_vec(), filter.to_vec(), epoch))
}

/// Why a seat on `filter` renews for `epoch` without a storage
/// registration, and what to check: past the renewal's grace frame
/// (`past_grace`), what its snapshot's encode waited on last, if it waited
/// ([`crate::storage_jobs::take_wait`]), rather than load (2026-11-19: a
/// seat waiting on GLOBAL certifying its sector was told to check CPU and
/// disk load), or that there was none to encode, GLOBAL having recorded no
/// snapshot of the shard (`recorded` false).
fn unregistered_reason(
    filter: &[u8],
    epoch: u64,
    past_grace: bool,
    recorded: bool,
) -> (String, &'static str) {
    const LOAD: &str = "check this node's CPU and disk load and how many seats it labels at \
                        once; the next epoch's snapshot starts again";
    if !past_grace {
        return (
            "no snapshot sources known for a shard a recorded change creates".into(),
            LOAD,
        );
    }
    match crate::storage_jobs::take_wait(filter, epoch) {
        Some(why) => (
            format!("the snapshot's encode still waited by the renewal's grace frame: {why}"),
            "nothing to fix in this node's load: it waits for what it cannot hurry (GLOBAL \
             certifying the seat's sector, or a sector initialization slot freeing); check the \
             'storage job waits' lines of this seat's lane if it repeats each epoch; the next \
             epoch's snapshot starts again",
        ),
        None if !recorded => (
            "GLOBAL recorded no storage snapshot of the shard for the epoch by the renewal's grace \
             frame, as this node sees it"
                .into(),
            "nothing to fix in this node's load: there was nothing to encode; check whether the \
             shard produces frames: until they reach GLOBAL its seats renew this way each epoch",
        ),
        None => (
            "the snapshot did not finish by the renewal's grace frame".into(),
            LOAD,
        ),
    }
}

/// GLOBAL frames a renewal past its grace still leaves a lookup of what its
/// seat's snapshot stored, from the first try that found it unread: a node
/// started past the grace reads it then. Well within
/// [`RENEWAL_INCLUSION_FRAMES`].
const LOOKUP_FRAMES: u64 = 2;

/// `member`'s renewal on `filter` at `frame` while what its snapshot for
/// `epoch` stored is not readable yet, for `why`: pending until the grace
/// frame, and for [`LOOKUP_FRAMES`] after a seat's first such try. Then, as
/// one whose snapshot is not encoded, without a storage registration: a seat
/// not renewed by the epoch's end expires.
fn renew_unread(
    member: &[u8],
    filter: &[u8],
    epoch: u64,
    frame: u64,
    why: &str,
) -> quil_types::error::Result<
    quil_execution::global_intrinsic::leaf_root_registration::ConfirmLeafRoots,
> {
    type Tries = std::collections::BTreeMap<(Vec<u8>, Vec<u8>, u64), u64>;
    static FIRST: std::sync::Mutex<Tries> = std::sync::Mutex::new(Tries::new());
    let first = {
        let mut tries = FIRST.lock().unwrap_or_else(|e| e.into_inner());
        tries.retain(|(_, _, tried), _| tried.saturating_add(2) >= epoch);
        *tries
            .entry((member.to_vec(), filter.to_vec(), epoch))
            .or_insert(frame)
    };
    let grace_frame = renewal_grace_frame(epoch);
    if frame < grace_frame.max(first.saturating_add(LOOKUP_FRAMES)) {
        return Err(quil_types::error::QuilError::StorageSnapshotPending(
            format!(
                "leaf snapshot of {} for epoch {epoch} not readable yet: {why}",
                hex::encode(filter)
            ),
        ));
    }
    if first_unregistered_renewal(member, filter, epoch) {
        let reason =
            format!("what its snapshot stored was not read by the renewal's grace frame: {why}");
        tracing::warn!(frame, epoch, filter = %hex::encode(filter), grace_frame, scope = "local",
            %reason,
            action = "check what holds this node's storage job memory (the 'storage job waits' \
                      lines) and its free memory; the replicas an earlier build stored whole go \
                      as they are converted or their epochs evicted",
            "renewing a seat without a storage registration: this seat's frames carry no \
             storage attestation this epoch");
    }
    Ok(
        quil_execution::global_intrinsic::leaf_root_registration::ConfirmLeafRoots {
            filter: filter.to_vec(),
            entries: Vec::new(),
        },
    )
}

/// A hash-proof epoch's registrations: the leaves the member's snapshot for
/// `epoch` encoded (`crate::storage_snapshot`), never the live data, which has
/// moved on from the state archives commit to. A snapshot not encoded yet is
/// taken now from its `snapshots` sources, and the renewal waits for it until
/// the grace, as for one not readable yet ([`renew_unread`]).
fn snapshot_storage_confirm(
    crdt: &std::sync::Arc<HypergraphCrdt>,
    replica_store: &quil_store::replica_store::ReplicaStore,
    filters: &[Vec<u8>],
    member: &[u8],
    epoch: u64,
    frame_number: u64,
    snapshots: &[(
        Vec<u8>,
        Vec<quil_execution::global_intrinsic::storage_snapshot::Source>,
    )],
) -> quil_types::error::Result<
    Vec<quil_execution::global_intrinsic::leaf_root_registration::ConfirmLeafRoots>,
> {
    use quil_execution::global_intrinsic::leaf_id_bytes;
    use quil_execution::global_intrinsic::leaf_root_registration::{
        ConfirmLeafRoots, LeafRootEntry,
    };
    let unavailable = |what: String| quil_types::error::QuilError::ExecutionUnavailable(what);
    let grace_frame = renewal_grace_frame(epoch);
    crate::storage_snapshot::note_global_frame(frame_number);
    if frame_number >= grace_frame {
        // Encodes still running are stopped, their memory free for others.
        crate::storage_snapshot::note_grace_passed(member, epoch);
    }
    use quil_types::error::QuilError::StorageSnapshotPending;
    match request_storage_snapshots(crdt, replica_store, filters, member, epoch, snapshots) {
        // A shard's partition is not looked up yet: its own turn below says.
        Err(StorageSnapshotPending(_)) => {}
        requested => requested?,
    }
    let mut all = Vec::with_capacity(filters.len());
    for (index, filter) in filters.iter().enumerate() {
        // One given up (a leaf of it could not be labelled by the grace
        // frame) has nothing to wait for: it renews without a registration at
        // once.
        let given_up = crate::storage_snapshot::snapshot_given_up(member, filter, epoch);
        let partition =
            match crate::storage_snapshot::renewal_partition(replica_store, filter, epoch) {
                Err(StorageSnapshotPending(_)) if given_up => None,
                Err(StorageSnapshotPending(why)) => {
                    all.push(renew_unread(member, filter, epoch, frame_number, &why)?);
                    continue;
                }
                partition => partition?,
            };
        let Some(prefixes) = partition else {
            // The bound shard (first) waits for its snapshot; a shard a
            // recorded change creates from it waits only while its sources are
            // known, rather than hold the renewal up for one never recorded.
            let sources = snapshots.iter().any(|(shard, _)| shard == filter);
            if (index == 0 || sources) && frame_number < grace_frame && !given_up {
                return Err(quil_types::error::QuilError::StorageSnapshotPending(
                    format!(
                        "leaf snapshot of {} for epoch {epoch} not encoded yet",
                        hex::encode(filter)
                    ),
                ));
            }
            // A renewal is retried until it publishes: say it once a seat.
            if first_unregistered_renewal(member, filter, epoch) {
                if given_up {
                    tracing::info!(frame = frame_number, epoch, filter = %hex::encode(filter),
                        scope = "local", action = "no action needed here: the give-up was warned \
                        when it happened ('storage snapshot given up')",
                        "renewing a seat without a storage registration: its snapshot was given up");
                } else {
                    let (reason, action) =
                        unregistered_reason(filter, epoch, frame_number >= grace_frame, sources);
                    tracing::warn!(frame = frame_number, epoch, filter = %hex::encode(filter),
                        grace_frame, scope = "local", %reason, action,
                        "renewing a seat without a storage registration: this seat's frames carry no \
                         storage attestation this epoch");
                }
            }
            all.push(ConfirmLeafRoots {
                filter: filter.clone(),
                entries: Vec::new(),
            });
            continue;
        };
        let mut entries = Vec::with_capacity(prefixes.len());
        let mut waits = None;
        for prefix in prefixes {
            let lid = leaf_id_bytes(filter, &prefix);
            // The record beside the nodes: a renewal reads no replica. One an
            // earlier build stored whole is converted in the background,
            // within its memory, and a later try registers it.
            let memory =
                crate::storage_snapshot::lookup_memory(replica_store, filter, epoch, &prefix);
            let stored = match replica_store.try_get_hash_leaf(epoch, &lid, memory) {
                Err(quil_types::error::QuilError::ExecutionUnavailable(why)) => {
                    waits.get_or_insert(why);
                    continue;
                }
                stored => stored?,
            }
            .ok_or_else(|| {
                unavailable(format!(
                    "leaf {} of the epoch {epoch} snapshot has no replica",
                    hex::encode(&lid)
                ))
            })?;
            entries.push(LeafRootEntry {
                prefix,
                leaf_root: stored.registration_root.clone(),
                num_blocks: stored.n,
            });
        }
        if let Some(why) = waits {
            all.push(renew_unread(member, filter, epoch, frame_number, &why)?);
            continue;
        }
        all.push(ConfirmLeafRoots {
            filter: filter.clone(),
            entries,
        });
    }
    Ok(all)
}

/// Per-frame producer (PoRep wiring E, part A): build ONE member's possession
/// openings for a frame, from the replicas it persisted at confirm time. For
/// each covered `(filter, prefixes)` it loads the leaf's replica from
/// `replica_store` at `(epoch, leaf_id)`, derives the `(block, point)` challenge
/// for each of `queries` queries from the beacon `rho_n`, and builds the
/// opening. The aggregator assembles these (plus the other committee members'
/// openings, collected via votes) into the frame's `StorageAttestation` with
/// [`quil_crypto::porep::build_frame_storage_attestation`].
///
/// `rho_n = derive_storage_beacon(global_frame_number, global_output)` of the
/// global frame this app-shard frame is anchored to — so the challenge is
/// unpredictable until that VDF output is revealed. Leaves whose replica is
/// missing (never confirmed / evicted) are skipped. Requires `quil_crypto::init()`.
#[allow(clippy::type_complexity)]
pub fn build_member_frame_openings(
    replica_store: &quil_store::replica_store::ReplicaStore,
    covered: &[(Vec<u8>, Vec<Vec<u32>>)],
    member: &[u8],
    epoch: u64,
    rho_n: &[u8],
    poly_size: u64,
    queries: u32,
) -> quil_types::error::Result<Vec<quil_crypto::porep::StorageOpening>> {
    use quil_execution::global_intrinsic::leaf_id_bytes;
    let mut openings = Vec::new();
    let hash = quil_types::consensus::hash_storage_proofs_at(epoch);
    for (filter, prefixes) in covered {
        for prefix in prefixes {
            let lid = leaf_id_bytes(filter, prefix);
            if hash {
                let Some(stored) = replica_store.get_hash(epoch, &lid)? else {
                    continue;
                };
                let Some(cap) = quil_crypto::storage_proof::MerkleCap::from_bytes(&stored.cap)
                else {
                    continue;
                };
                openings.extend((0..queries).filter_map(|q| {
                    quil_crypto::storage_proof::build_opening(
                        &stored.replica,
                        &cap,
                        &stored.registration_root,
                        &lid,
                        epoch,
                        member,
                        q,
                        rho_n,
                    )
                }));
                continue;
            }
            let Some(replica) = replica_store.get(epoch, &lid)? else {
                continue;
            };
            let leaf = quil_crypto::sdr::commit_leaf(&replica, poly_size);
            for q in 0..queries {
                openings.push(quil_crypto::porep::build_storage_opening(
                    &replica, &leaf, &lid, epoch, member, q, rho_n, poly_size,
                ));
            }
        }
    }
    Ok(openings)
}

/// Build the PoRep openings blob a member attaches to its app-shard VOTE: the
/// serialized `StorageAttestation` over this member's openings for every leaf it
/// covers on `filter`, at the per-frame beacon `rho_n`. The vote-aggregator
/// collects these from the rank's votes and assembles the frame attestation
/// (`build_frame_storage_attestation`) when the QC forms. Reads the member's
/// persisted replicas from `replica_store`; returns EMPTY bytes when the member
/// covers no leaves with stored replicas (a not-yet-confirmed member attaches
/// nothing, and the vote serializes byte-identically to the legacy form).
pub fn build_vote_openings(
    crdt: &HypergraphCrdt,
    replica_store: &quil_store::replica_store::ReplicaStore,
    filter: &[u8],
    member: &[u8],
    epoch: u64,
    rho_n: &[u8],
) -> quil_types::error::Result<Vec<u8>> {
    // A split-app (QUIL) sub-shard filter is `app(32) ‖ prefix-bytes`
    // (`coverage.rs` appends `prefix as u8` per level). The shard-key is ALWAYS
    // over the 32-byte APP (`shard_key_from_bytes` requires exactly 35 bytes =
    // L1[3]+L2[32]); the trailing bytes are the forest sub-shard prefix. Without
    // this split, a 33-byte QUIL sub-shard filter yields a 36-byte shard-key that
    // `shard_key_from_bytes` rejects → the shard is silently skipped and NOTHING
    // is ever attested (breaks storage rewards for every split app).
    let prefixes = if quil_types::consensus::hash_storage_proofs_at(epoch) {
        // The leaves registered are the snapshot's, not the live data's.
        replica_store
            .get_partition(epoch, filter)?
            .unwrap_or_default()
    } else {
        let (app, sub_prefix) = split_coverage_filter(filter);
        let l1 = quil_hypergraph::addressing::get_bloom_filter_indices(app, 256, 3);
        let mut shard_key = Vec::with_capacity(3 + app.len());
        shard_key.extend_from_slice(&l1);
        shard_key.extend_from_slice(app);
        partition_shard_leaves(crdt, &shard_key, &sub_prefix)?
    };
    if prefixes.is_empty() {
        return Ok(Vec::new());
    }
    let covered = vec![(filter.to_vec(), prefixes)];
    let openings = build_member_frame_openings(
        replica_store,
        &covered,
        member,
        epoch,
        rho_n,
        quil_types::consensus::STORAGE_BLOCK_POLY_SIZE,
        quil_types::consensus::STORAGE_QUERIES_PER_LEAF,
    )?;
    if openings.is_empty() {
        return Ok(Vec::new());
    }
    let att = quil_types::proto::global::StorageAttestation {
        openings: openings
            .iter()
            .map(quil_crypto::porep::StorageOpening::to_proto)
            .collect(),
    };
    Ok(prost::Message::encode_to_vec(&att))
}

/// Decode the openings a peer attached to its vote (inverse of
/// [`build_vote_openings`]). Empty / malformed blob → no openings.
pub fn decode_vote_openings(blob: &[u8]) -> Vec<quil_crypto::porep::StorageOpening> {
    if blob.is_empty() {
        return Vec::new();
    }
    match <quil_types::proto::global::StorageAttestation as prost::Message>::decode(blob) {
        Ok(att) => att
            .openings
            .iter()
            .map(quil_crypto::porep::StorageOpening::from_proto)
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Partition a shard's subtree into storage-leaf prefixes using the live CRDT's
/// committed size metadata as the oracle. `shard_key` is the 35-byte
/// `L1 ++ L2`. The returned prefixes are the leaves the member must encode +
/// register this epoch (`leaf_id = leaf_id_bytes(filter, prefix)`). An error
/// when the store cannot size the subtree: a part it lost would otherwise
/// leave leaves out, or read as a shard without data.
pub fn partition_shard_leaves(
    crdt: &HypergraphCrdt,
    shard_key: &[u8],
    base_prefix: &[u32],
) -> quil_types::error::Result<Vec<Vec<u32>>> {
    use num_traits::ToPrimitive;
    let failed = std::cell::RefCell::new(None);
    let size_of = |prefix: &[u32]| -> u64 {
        let shard = ShardInfo {
            shard_key: shard_key.to_vec(),
            prefix: prefix.to_vec(),
            size: Vec::new(),
            data_shards: 0,
            commitment: Vec::new(),
        };
        let bucketed = match get_app_shard_metadata(crdt, &shard) {
            Some(md) => md.size_bigint().to_u64().unwrap_or(u64::MAX),
            None => 0,
        };
        if bucketed > 0 {
            return bucketed;
        }
        // The size buckets are written with the data; a subtree this node
        // received by sync, or inherited when its shard split or merged, has
        // none, and a child shard's members then partitioned no leaves, sealed
        // no replicas and attested nothing (every child frame after a split
        // paid 0). The forest's Merkle-sum index sees the data regardless.
        let app: Option<[u8; 32]> = shard_key.get(3..35).and_then(|a| a.try_into().ok());
        let Some(bits) = quil_forest::shard_bit_path_from_prefix(prefix) else {
            return 0;
        };
        let Some(app) = app else {
            return 0;
        };
        match crdt.unified_live_size_checked(&app, &bits) {
            Ok(size) => size.unwrap_or(0),
            Err(error) => {
                failed.borrow_mut().get_or_insert(error);
                0
            }
        }
    };
    let leaves = partition_leaves(base_prefix, LEAF_MAX_BYTES, SHARD_TREE_BRANCH, 32, &size_of);
    if let Some(error) = failed.take() {
        return Err(error);
    }
    // DIAGNOSTIC: the committed size THIS crdt reports for the shard subtree.
    // `root_size == 0` ⇒ this crdt holds NO data for the shard, so there are no
    // leaves to seal/attest — distinct from "replicas not sealed yet". A
    // data-bearing shard reading 0 here (while the global intrinsic sees size > 0)
    // is the cluster-worker possession gap: the worker's own crdt is unsynced /
    // unmaterialized, so it can't prove storage it can't see.
    tracing::debug!(
        shard_key = %hex::encode(shard_key),
        base_prefix = ?base_prefix,
        root_size = size_of(base_prefix),
        leaves = leaves.len(),
        "partition_shard_leaves: shard size seen by this crdt (0 => no data to attest)"
    );
    Ok(leaves)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// A renewal retried every frame without a storage registration says
    /// so once per seat and epoch (132 lines a day for 86 seats on a
    /// regular node), and again for another seat or a later epoch.
    #[test]
    fn a_renewal_without_a_registration_is_logged_once_per_seat_and_epoch() {
        let member = b"test member: unregistered renewal".to_vec();
        let (a, b) = (vec![0xa1; 32], vec![0xb2; 32]);
        assert!(first_unregistered_renewal(&member, &a, 40));
        for _ in 0..5 {
            assert!(!first_unregistered_renewal(&member, &a, 40), "a retry");
        }
        assert!(first_unregistered_renewal(&member, &b, 40), "another seat");
        assert!(first_unregistered_renewal(&member, &a, 41), "a later epoch");
        assert!(!first_unregistered_renewal(&member, &a, 41));
        // Epochs more than two back are forgotten, so the set stays small.
        assert!(first_unregistered_renewal(&member, &a, 44));
        assert!(first_unregistered_renewal(&member, &a, 40));
    }

    /// A seat whose snapshot's encode still waited at the renewal's grace
    /// frame, on GLOBAL certifying its sector say, renews with a warning
    /// naming that wait, not the node's load (2026-11-19: it said to
    /// check CPU and disk load). The wait is read once and ends there.
    #[test]
    fn a_renewal_after_a_wait_names_the_wait_not_load() {
        let logs = crate::storage_snapshot::tests::capture_logs();
        let (member, filter, epoch) = (vec![0x3A; 32], vec![0x3B; 32], 77);
        let why = crate::storage_snapshot::UNCERTIFIED;
        crate::storage_jobs::spawn_in_epoch(&filter, "member", Some(epoch), move || {
            Err(quil_types::error::QuilError::StorageWaiting(why.into()))
        });
        crate::storage_snapshot::tests::lanes_end(&[&filter]);
        let grace_frame = renewal_grace_frame(epoch);
        let replicas = quil_store::replica_store::ReplicaStore::new(Arc::new(
            quil_store::RocksDb::open_in_memory().unwrap(),
        ));
        let confirmed = snapshot_storage_confirm(
            &make_crdt(),
            &replicas,
            std::slice::from_ref(&filter),
            &member,
            epoch,
            grace_frame,
            &[],
        )
        .unwrap();
        assert!(confirmed.iter().all(|confirm| confirm.entries.is_empty()));
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let warned = logs
            .lines()
            .find(|line| line.contains("WARN") && line.contains("renewing a seat without"))
            .expect("the renewal without a registration was not warned");
        assert!(
            warned.contains(why) && !warned.contains("CPU and disk load"),
            "WAIT-REASON-LOST: the renewal's warning does not name its seat's wait: {warned}"
        );
        assert_eq!(crate::storage_jobs::take_wait(&filter, epoch), None);
    }

    /// A seat GLOBAL recorded no snapshot for by the grace frame (its shard
    /// produces no frames) is told so, not to check CPU and disk load; one
    /// whose recorded snapshot did not finish still is.
    #[test]
    fn a_renewal_without_a_recorded_snapshot_names_the_shard_not_load() {
        let logs = crate::storage_snapshot::tests::capture_logs();
        let (member, epoch) = (vec![0x4A; 32], 77);
        let (unrecorded, unfinished) = (vec![0x4B; 32], vec![0x4C; 32]);
        let replicas = quil_store::replica_store::ReplicaStore::new(Arc::new(
            quil_store::RocksDb::open_in_memory().unwrap(),
        ));
        for filter in [&unrecorded, &unfinished] {
            snapshot_storage_confirm(
                &make_crdt(),
                &replicas,
                std::slice::from_ref(filter),
                &member,
                epoch,
                renewal_grace_frame(epoch),
                &[(unfinished.clone(), Vec::new())],
            )
            .unwrap();
        }
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let warned = |filter: &[u8]| {
            logs.lines()
                .find(|line| {
                    line.contains("renewing a seat without") && line.contains(&hex::encode(filter))
                })
                .expect("the renewal without a registration was not warned")
        };
        let line = warned(&unrecorded);
        assert!(
            line.contains("GLOBAL recorded no storage snapshot")
                && !line.contains("CPU and disk load"),
            "UNRECORDED-RENEWAL-BLAMES-LOAD: {line}"
        );
        let line = warned(&unfinished);
        assert!(
            line.contains("did not finish") && line.contains("CPU and disk load"),
            "UNFINISHED-RENEWAL-LOST-ITS-CAUSE: {line}"
        );
    }

    use quil_hypergraph::testing::{MemStore, StubProver};
    use quil_hypergraph::Location;
    use quil_types::crypto::InclusionProver;
    use quil_types::store::HypergraphStore;

    fn make_crdt() -> Arc<HypergraphCrdt> {
        let store: Arc<dyn HypergraphStore> = Arc::new(MemStore::new());
        let prover: Arc<dyn InclusionProver> = Arc::new(StubProver);
        Arc::new(HypergraphCrdt::new(store, prover))
    }

    fn seed_test_crdt(unified: bool) -> (Arc<quil_store::RocksDb>, Arc<HypergraphCrdt>) {
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let crdt = Arc::new(HypergraphCrdt::new(store, Arc::new(StubProver)));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE.to_vec(),
        ));
        crdt.set_unified_tree(unified);
        (db, crdt)
    }

    /// The snapshot reader gives the live reader's bytes at the captured
    /// commit, for the whole shard and for a sub-prefix, and keeps giving them
    /// after the state has moved on.
    #[test]
    fn leaf_data_at_a_snapshot_is_the_live_data_of_that_commit() {
        let (_db, crdt) = seed_test_crdt(true);
        let app = [0x5Bu8; 32];
        let filter = app.to_vec();
        let mut shard_key =
            quil_hypergraph::addressing::get_bloom_filter_indices(&app, 256, 3).to_vec();
        shard_key.extend_from_slice(&app);
        let typed = shard_key_from_bytes(&shard_key).unwrap();
        let addresses: Vec<[u8; 32]> = [0x00u8, 0x13, 0x80, 0x81, 0xF7]
            .iter()
            .map(|&b| {
                let mut a = [b; 32];
                a[31] = b.wrapping_add(1);
                a
            })
            .collect();
        for (i, address) in addresses.iter().enumerate() {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: *address,
                },
                &vec![i as u8 + 1; 300],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        crdt.remove_vertex(&Location {
            app_address: app,
            data_address: addresses[2],
        })
        .unwrap();
        crdt.commit(2).unwrap();
        let snapshot = crdt.capture_committed_snapshot().unwrap();
        // The whole shard, and the sub-prefixes of each address's first six bits.
        let mut prefixes: Vec<Vec<u32>> = vec![vec![]];
        let app_path_len = quil_tries::get_full_path(&app).len();
        for address in &addresses {
            let full = build_app_shard_full_prefix(&app, &[]);
            assert_eq!(full.len(), app_path_len);
            let id = [app.as_slice(), address].concat();
            let nibble = |level: usize| -> u32 {
                (0..6).fold(0u32, |acc, j| {
                    let b = level * 6 + j;
                    (acc << 1) | ((id[b / 8] >> (7 - (b % 8))) & 1) as u32
                })
            };
            prefixes.push(vec![nibble(app_path_len)]);
        }
        let live: Vec<Vec<u8>> = prefixes
            .iter()
            .map(|p| leaf_data_for(&crdt, &filter, &typed, p).unwrap())
            .collect();
        for (prefix, expected) in prefixes.iter().zip(&live) {
            assert_eq!(
                &leaf_data_at(snapshot.as_ref(), &filter, &typed, prefix).unwrap(),
                expected,
                "prefix {prefix:?}"
            );
        }
        crdt.add_vertex(
            &Location {
                app_address: app,
                data_address: [0x13; 32],
            },
            &vec![0xEE; 64],
        )
        .unwrap();
        crdt.commit(3).unwrap();
        assert_ne!(
            leaf_data_for(&crdt, &filter, &typed, &[]).unwrap(),
            live[0],
            "the live state moved on"
        );
        assert_eq!(
            leaf_data_at(snapshot.as_ref(), &filter, &typed, &[]).unwrap(),
            live[0],
            "the snapshot did not"
        );
    }

    #[test]
    fn worker_seed_keeps_only_covered_data_and_unchanged_retries_do_not_write() {
        let (_, source) = seed_test_crdt(true);
        let (db, own) = seed_test_crdt(true);
        let app = [0x71; 32];
        let bits = vec![true, false, true, true, false, true, false, true, true];
        let filter = quil_forest::encode_shard_bit_path(&app, &bits);
        let mut address = [0; 32];
        address[0] = 0xb5;
        address[1] = 0x80;
        let covered = Location {
            app_address: app,
            data_address: address,
        };
        address[1] = 0;
        let sibling = Location {
            app_address: app,
            data_address: address,
        };
        let distant = Location {
            app_address: app,
            data_address: [0; 32],
        };
        for (location, value) in [
            (&covered, b"covered".as_slice()),
            (&sibling, b"sibling"),
            (&distant, b"distant"),
        ] {
            source.add_vertex(location, value).unwrap();
        }
        source.commit(1).unwrap();
        assert_eq!(
            sync_app_shard_to_own_crdt(&source, &own, &filter, 2).unwrap(),
            1,
            "worker must not copy unrelated sub-shards of its application"
        );
        assert_eq!(
            own.get_vertex_data_checked(&covered).unwrap(),
            Some(b"covered".to_vec())
        );
        assert_eq!(own.get_vertex_data_checked(&sibling).unwrap(), None);
        assert_eq!(own.get_vertex_data_checked(&distant).unwrap(), None);
        let shard = quil_hypergraph::shard_key_for_location(&covered);
        let path = build_app_shard_full_prefix(&app, &quil_forest::bit_path_to_prefix(&bits));
        let roots = |crdt: &HypergraphCrdt| {
            crdt.phase_set_metadata_at_path(&shard, &path)
                .unwrap()
                .map(|m| m.map(|m| m.commitment))
        };
        assert_eq!(
            roots(&source),
            roots(&own),
            "covered commitments are unchanged by omitted siblings"
        );
        let sequence = db.inner().latest_sequence_number();
        assert_eq!(
            sync_app_shard_to_own_crdt(&source, &own, &filter, 3).unwrap(),
            0
        );
        assert_eq!(
            db.inner().latest_sequence_number(),
            sequence,
            "an unchanged retry must not create blob/tree history"
        );
        source.add_vertex(&covered, b"updated").unwrap();
        source.commit(4).unwrap();
        assert_eq!(
            sync_app_shard_to_own_crdt(&source, &own, &filter, 5).unwrap(),
            0
        );
        assert_eq!(
            own.get_vertex_data_checked(&covered).unwrap(),
            Some(b"covered".to_vec()),
            "a seeded store keeps its state"
        );
    }

    const SEED_APP: [u8; 32] = [0x71; 32];

    fn put(crdt: &HypergraphCrdt, address: u8, value: &[u8]) {
        let at = Location {
            app_address: SEED_APP,
            data_address: [address; 32],
        };
        crdt.add_vertex(&at, value).unwrap();
    }

    fn get(crdt: &HypergraphCrdt, address: u8) -> Option<Vec<u8>> {
        crdt.get_vertex_data_checked(&Location {
            app_address: SEED_APP,
            data_address: [address; 32],
        })
        .unwrap()
    }

    /// `db`'s store as a restarted process opens it.
    fn reopened(db: &quil_store::RocksDb, unified: bool) -> HypergraphCrdt {
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let crdt = HypergraphCrdt::new(store, Arc::new(StubProver));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE.to_vec(),
        ));
        crdt.set_unified_tree(unified);
        crdt
    }

    /// The master's store may hold an older value of a record, or one no
    /// member has. Neither reaches a store with the shard's committed state,
    /// in one tree or per shard, also before a restarted process has set the
    /// unified flag again.
    #[test]
    fn a_seed_leaves_committed_state_as_it_is() {
        let split: Vec<Vec<u32>> = (0..64).map(|i| vec![i]).collect();
        for (committed, flag, prefixes) in [
            (true, true, None),
            (true, false, None),
            (false, false, None),
            (false, false, Some(split)),
        ] {
            let case = format!("{committed} {flag} {}", prefixes.is_some());
            let (_, source) = seed_test_crdt(true);
            put(&source, 1, b"older");
            put(&source, 2, b"extra");
            source.commit(1).unwrap();
            let (db, own) = seed_test_crdt(committed);
            if let Some(prefixes) = &prefixes {
                own.set_app_shard_prefixes(SEED_APP, prefixes.clone());
            }
            put(&own, 1, b"newer");
            own.commit(4).unwrap();
            drop(own);
            let own = reopened(&db, flag);
            if let Some(prefixes) = prefixes {
                own.set_app_shard_prefixes(SEED_APP, prefixes);
            }
            let before = db.inner().latest_sequence_number();
            let copied = sync_app_shard_to_own_crdt(&source, &own, &SEED_APP, 0).unwrap();
            assert_eq!(
                (copied, get(&own, 1), get(&own, 2)),
                (0, Some(b"newer".to_vec()), None),
                "SEED-OVER-COMMITTED-STATE: {case}"
            );
            assert_eq!(db.inner().latest_sequence_number(), before, "{case}");
        }
    }

    /// Frames that left the shard empty committed a state too.
    #[test]
    fn a_seed_leaves_a_shard_its_frames_left_empty() {
        let (_, source) = seed_test_crdt(true);
        put(&source, 2, b"extra");
        source.commit(1).unwrap();
        let (_, own) = seed_test_crdt(true);
        let cursor = quil_store::encoding::consensus_materialized_cursor_key(&SEED_APP);
        own.commit_with_frame_cursor(3, &cursor).unwrap();
        let copied = sync_app_shard_to_own_crdt(&source, &own, &SEED_APP, 0).unwrap();
        assert_eq!((copied, get(&own, 2)), (0, None), "SEED-OVER-EMPTY-STATE");
    }

    /// A new assignment is seeded beside the shard of the same application
    /// the store already holds, whose state stays.
    #[test]
    fn a_new_assignment_is_seeded_beside_a_held_shard() {
        let (_, source) = seed_test_crdt(true);
        put(&source, 0x01, b"older");
        put(&source, 0x81, b"assigned");
        source.commit(1).unwrap();
        let (_, own) = seed_test_crdt(true);
        put(&own, 0x01, b"newer");
        own.commit(4).unwrap();
        let assigned = quil_forest::encode_shard_bit_path(&SEED_APP, &[true]);
        assert_eq!(
            sync_app_shard_to_own_crdt(&source, &own, &assigned, 0).unwrap(),
            1,
            "NEW-ASSIGNMENT-NOT-SEEDED"
        );
        assert_eq!(get(&own, 0x81), Some(b"assigned".to_vec()));
        assert_eq!(get(&own, 0x01), Some(b"newer".to_vec()));
        assert_eq!(
            own.sub_shard_commitment_for_filter("vertex", "adds", &assigned),
            source.sub_shard_commitment_for_filter("vertex", "adds", &assigned),
        );
    }

    /// A copy that fails on a row or at its commit stages nothing, so the
    /// next frame's commit takes no part of it and a retry copies every row.
    #[test]
    fn a_failed_seed_leaves_nothing_staged() {
        let (_, source) = seed_test_crdt(true);
        put(&source, 1, b"one");
        put(&source, 2, b"two");
        source.commit(1).unwrap();
        for case in ["row", "commit"] {
            let store = Arc::new(quil_hypergraph::testing::MemStore::new());
            let own = HypergraphCrdt::new(store.clone(), Arc::new(StubProver));
            own.set_unified_tree(true);
            if case == "row" {
                // Every record but the first one read fails.
                let mut first: Option<Vec<u8>> = None;
                store.fail_vertex_reads_where(Some(Box::new(move |key: &[u8]| {
                    first.get_or_insert_with(|| key.to_vec()).as_slice() != key
                })));
            } else {
                store.fail_commit_setup(true, false);
            }
            let failed = sync_app_shard_to_own_crdt(&source, &own, &SEED_APP, 0);
            store.fail_vertex_reads_where(None);
            store.fail_commit_setup(false, false);
            assert!(failed.is_err(), "seed_setup: {case}: {failed:?}");
            let staged = own.has_staged_mutations();
            let retried = sync_app_shard_to_own_crdt(&source, &own, &SEED_APP, 0);
            assert!(
                !staged && matches!(retried, Ok(2)),
                "FAILED-SEED-LEFT-ROWS: {case}: staged {staged}, retry {retried:?}"
            );
            assert_eq!(get(&own, 1), Some(b"one".to_vec()), "{case}");
            assert_eq!(get(&own, 2), Some(b"two".to_vec()), "{case}");
        }
    }

    /// Rows something else staged are neither committed nor dropped.
    #[test]
    fn a_seed_waits_for_rows_staged_by_others() {
        let (_, source) = seed_test_crdt(true);
        put(&source, 1, b"one");
        source.commit(1).unwrap();
        let (_, own) = seed_test_crdt(true);
        put(&own, 2, b"staged");
        let copied = sync_app_shard_to_own_crdt(&source, &own, &SEED_APP, 0);
        assert!(
            copied.is_err() && own.has_staged_mutations() && get(&own, 1).is_none(),
            "SEED-TOOK-STAGED-ROWS: {copied:?}"
        );
    }

    /// A store that cannot say whether it holds the shard is not written:
    /// its cursor or a tree's head cannot be read, or its tree's root is lost.
    #[test]
    fn a_store_that_cannot_be_read_is_not_seeded() {
        let (_, source) = seed_test_crdt(true);
        put(&source, 1, b"older");
        source.commit(1).unwrap();
        let cursor = quil_store::encoding::consensus_materialized_cursor_key(&SEED_APP);
        for case in ["cursor", "head", "root"] {
            for flag in [true, false] {
                let (db, own) = seed_test_crdt(true);
                put(&own, 1, b"newer");
                own.commit(4).unwrap();
                drop(own);
                let inner = db.inner();
                let forest = quil_forest::Forest::with_namespace(
                    db.inner(),
                    quil_store::FOREST_NAMESPACE.to_vec(),
                );
                let put_head = |version| {
                    forest
                        .head_version_put(&SEED_APP, quil_forest::PHASES[0], version)
                        .unwrap()
                };
                match case {
                    "cursor" => inner.put(&cursor, b"bad").unwrap(),
                    "head" => inner.put(put_head(1).0, b"bad").unwrap(),
                    _ => {
                        // A head no root was written at.
                        let (key, value) = put_head(99);
                        inner.put(key, value).unwrap();
                    }
                }
                let own = reopened(&db, flag);
                let before = db.inner().latest_sequence_number();
                let copied = sync_app_shard_to_own_crdt(&source, &own, &SEED_APP, 0);
                assert!(
                    copied.is_err() && db.inner().latest_sequence_number() == before,
                    "SEED-INTO-UNREADABLE-STORE: {case} {flag} {copied:?}"
                );
            }
        }
    }

    #[test]
    fn worker_seed_preserves_root_and_legacy_scope_and_rejects_invalid_unified_filters() {
        let (_, source) = seed_test_crdt(true);
        let app = [0x71; 32];
        let a = Location {
            app_address: app,
            data_address: [0; 32],
        };
        let b = Location {
            app_address: app,
            data_address: [0xff; 32],
        };
        source.add_vertex(&a, b"a").unwrap();
        source.add_vertex(&b, b"b").unwrap();
        source.commit(1).unwrap();
        let (_, root) = seed_test_crdt(true);
        assert_eq!(
            sync_app_shard_to_own_crdt(&source, &root, &app, 2).unwrap(),
            2
        );
        let (_, legacy) = seed_test_crdt(false);
        let child = quil_forest::encode_shard_bit_path(&app, &[true]);
        assert_eq!(
            sync_app_shard_to_own_crdt(&source, &legacy, &child, 2).unwrap(),
            2,
            "legacy whole-app roots retain their existing seed semantics"
        );
        let (_, byte_suffix) = seed_test_crdt(true);
        let filter = [app.to_vec(), vec![63]].concat();
        assert_eq!(
            sync_app_shard_to_own_crdt(&source, &byte_suffix, &filter, 2).unwrap(),
            1
        );
        assert!(byte_suffix.get_vertex_data_checked(&a).unwrap().is_none());
        assert_eq!(
            byte_suffix.get_vertex_data_checked(&b).unwrap(),
            Some(b"b".to_vec())
        );
        let (db, invalid) = seed_test_crdt(true);
        let before = db.inner().latest_sequence_number();
        for filter in [
            vec![1; 31],
            [app.to_vec(), vec![0, 1, 0x81]].concat(),
            [app.to_vec(), vec![64]].concat(),
            quil_forest::encode_shard_bit_path(&app, &vec![false; 257]),
        ] {
            assert!(sync_app_shard_to_own_crdt(&source, &invalid, &filter, 2).is_err());
        }
        assert_eq!(db.inner().latest_sequence_number(), before);
    }

    #[test]
    fn worker_seed_from_its_own_crdt_copies_nothing() {
        // A cluster worker wires its own CRDT as the storage source.
        let (db, own) = seed_test_crdt(false);
        let app = [0x71; 32];
        own.add_vertex(
            &Location {
                app_address: app,
                data_address: [0; 32],
            },
            b"a",
        )
        .unwrap();
        own.commit(1).unwrap();
        let before = db.inner().latest_sequence_number();
        assert_eq!(sync_app_shard_to_own_crdt(&own, &own, &app, 2).unwrap(), 0);
        assert_eq!(
            db.inner().latest_sequence_number(),
            before,
            "no re-add or commit of its own data"
        );
    }

    /// A bit-path filter names its subtree in sentinel prefix form; a legacy
    /// byte-suffix filter keeps its bytes. (Read raw, a child shard's filter
    /// tail measured 0 after every split.)
    #[test]
    fn coverage_filter_prefix_is_the_sentinel_path_for_bit_path_filters() {
        let app = [0x71u8; 32];
        let bits = vec![true, false, true];
        let filter = quil_forest::encode_shard_bit_path(&app, &bits);
        let (a, prefix) = split_coverage_filter(&filter);
        assert_eq!(a, &app);
        assert_eq!(prefix, quil_forest::bit_path_to_prefix(&bits));
        let (a, root) = split_coverage_filter(&app);
        assert_eq!((a, root), (&app[..], Vec::new()));
        let mut legacy = app.to_vec();
        legacy.push(0x80);
        assert_eq!(split_coverage_filter(&legacy).1, vec![0x80]);
    }

    #[test]
    fn split_readiness_uses_committed_forest_after_reopen_without_size_buckets() {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let store: Arc<dyn HypergraphStore> =
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let crdt = HypergraphCrdt::new(store.clone(), Arc::new(StubProver));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE.to_vec(),
        ));
        crdt.set_unified_tree(true);
        let app = [0x71; 32];
        // A non-byte-aligned path exercises the wire bit length and padding.
        // Data in this subtree must not mark its empty sibling ready.
        let bits = vec![true, false, true, true, false, true, false, true, true];
        let mut sibling = bits.clone();
        *sibling.last_mut().unwrap() = false;
        let filter = quil_forest::encode_shard_bit_path(&app, &bits);
        let sibling_filter = quil_forest::encode_shard_bit_path(&app, &sibling);
        let mut address = [0; 32];
        address[0] = 0xb5;
        address[1] = 0x80;
        let location = Location {
            app_address: app,
            data_address: address,
        };
        crdt.add_vertex(&location, b"committed covered data")
            .unwrap();
        assert!(
            has_committed_shard_data(&crdt, &filter) == Some(false),
            "staged writes are not possession"
        );
        crdt.commit(1).unwrap();
        assert_eq!(has_committed_shard_data(&crdt, &filter), Some(true));
        assert_eq!(
            has_committed_shard_data(&crdt, &sibling_filter),
            Some(false)
        );
        drop(crdt);

        let reopened = HypergraphCrdt::new(store, Arc::new(StubProver));
        reopened.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE.to_vec(),
        ));
        reopened.set_unified_tree(true);
        assert!(
            reopened.total_size().is_zero(),
            "fixture has not warmed write-time metadata"
        );
        assert_eq!(has_committed_shard_data(&reopened, &filter), Some(true));
        assert_eq!(has_committed_shard_data(&reopened, &app), Some(true));
        assert_eq!(
            has_committed_shard_data(&reopened, &sibling_filter),
            Some(false)
        );
        assert_eq!(
            has_committed_shard_data(&reopened, &filter[..34]),
            Some(false),
            "malformed filter stays gated"
        );
    }

    /// A download interrupted at a child, then at its parent, is listed at
    /// both. One that completes at the parent (as after a merge) ends both,
    /// and one that completes at the child ends the parent's claim on it
    /// alone. Each stayed listed, and gated the shard at its next start.
    #[test]
    fn a_completed_download_ends_an_interrupted_one_of_the_same_data() {
        use quil_forest::{SubtreeSyncAnchor, PHASES};
        let open = || {
            let db = quil_store::RocksDb::open_in_memory().unwrap();
            let store: Arc<dyn HypergraphStore> =
                Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
            let crdt = HypergraphCrdt::new(store, Arc::new(StubProver));
            crdt.set_forest(quil_forest::Forest::with_namespace(
                db.inner(),
                quil_store::FOREST_NAMESPACE.to_vec(),
            ));
            crdt.set_unified_tree(true);
            (db, crdt)
        };
        let app = [0x72; 32];
        let (source_db, source) = open();
        // Two leaves under 101, two under 100; 10 is their parent.
        for first in [0xa1u8, 0xa2, 0x83, 0x84] {
            let mut address = [first; 32];
            address[1] = 1;
            let at = Location {
                app_address: app,
                data_address: address,
            };
            source.add_vertex(&at, &[first; 40]).unwrap();
        }
        source.commit(1).unwrap();
        let (version, _) = source.serve_forest_head(&app, 0).unwrap();
        let source_forest = quil_forest::Forest::with_namespace(
            source_db.inner(),
            quil_store::FOREST_NAMESPACE.to_vec(),
        );
        let reader = source_forest.shard_phase_reader(&app, PHASES[0]);
        let filter = |bits: &[bool]| quil_forest::encode_shard_bit_path(&app, bits);
        let download = |target: &HypergraphCrdt, bits: &[bool], leaves: usize| {
            let root = source.sub_shard_commitment_for_filter("vertex", "adds", &filter(bits));
            let pinned = SubtreeSyncAnchor::SubtreeRoot(root.as_slice().try_into().unwrap());
            let mut plan = target
                .prepare_phase_sync(&reader, version, &app, 0, bits, Some(pinned), None)
                .unwrap();
            let blobs: Vec<_> = plan
                .remaining()
                .iter()
                .take(leaves)
                .map(|(key, _)| vec![key[0]; 40])
                .collect();
            if !blobs.is_empty() {
                target.apply_sync_chunk(&mut plan, &blobs).unwrap();
            }
            if plan.remaining().is_empty() {
                target.finish_phase_sync(&plan).unwrap();
            }
        };
        let (parent, child, sibling) = ([true, false], [true, false, true], [true, false, false]);

        let (_db, merged) = open();
        download(&merged, &child, 1);
        assert_eq!(
            has_committed_shard_data(&merged, &filter(&parent)),
            Some(false)
        );
        download(&merged, &parent, 4);
        assert_eq!(
            has_committed_shard_data(&merged, &filter(&parent)),
            Some(true),
            "the parent's download covers the child's"
        );

        let (_db, split) = open();
        download(&split, &parent, 1);
        download(&split, &child, 4);
        assert_eq!(
            has_committed_shard_data(&split, &filter(&child)),
            Some(true),
            "the child is whole"
        );
        assert!(
            split.sync_incomplete(&app, &sibling).unwrap(),
            "its sibling is not"
        );
        download(&split, &sibling, 4);
        assert_eq!(
            has_committed_shard_data(&split, &filter(&parent)),
            Some(true)
        );
    }

    #[test]
    fn a_partly_downloaded_subtree_is_not_staged_until_its_download_completes() {
        use quil_forest::{SubtreeSyncAnchor, PHASES};
        let open = || {
            let db = quil_store::RocksDb::open_in_memory().unwrap();
            let store: Arc<dyn HypergraphStore> =
                Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
            let crdt = HypergraphCrdt::new(store, Arc::new(StubProver));
            crdt.set_forest(quil_forest::Forest::with_namespace(
                db.inner(),
                quil_store::FOREST_NAMESPACE.to_vec(),
            ));
            crdt.set_unified_tree(true);
            (db, crdt)
        };
        let app = [0x72; 32];
        let bits = vec![true, false, true];
        let filter = quil_forest::encode_shard_bit_path(&app, &bits);
        let (source_db, source) = open();
        for i in 1..=3u8 {
            let mut address = [i; 32];
            address[0] = 0xa0 | i;
            source
                .add_vertex(
                    &Location {
                        app_address: app,
                        data_address: address,
                    },
                    &[i; 40],
                )
                .unwrap();
        }
        source.commit(1).unwrap();
        let (version, _) = source.serve_forest_head(&app, 0).unwrap();
        let source_forest = quil_forest::Forest::with_namespace(
            source_db.inner(),
            quil_store::FOREST_NAMESPACE.to_vec(),
        );
        let reader = source_forest.shard_phase_reader(&app, PHASES[0]);
        let subtree = source.sub_shard_commitment_for_filter("vertex", "adds", &filter);
        let pinned = SubtreeSyncAnchor::SubtreeRoot(subtree.as_slice().try_into().unwrap());

        let (_db, target) = open();
        let mut plan = target
            .prepare_phase_sync(&reader, version, &app, 0, &bits, Some(pinned), None)
            .unwrap();
        assert_eq!(plan.remaining().len(), 3);
        let blob = |plan: &quil_hypergraph::crdt::ForestSyncPlan, n: usize| {
            plan.remaining()[..n]
                .iter()
                .map(|(key, _)| vec![key[0] & 0x0f; 40])
                .collect::<Vec<_>>()
        };
        let first = blob(&plan, 1);
        target.apply_sync_chunk(&mut plan, &first).unwrap();
        assert!(
            target
                .unified_subtree_leaf_count_checked("vertex", "adds", &app, &bits)
                .is_some_and(|leaves| leaves > 0),
            "leaves are installed"
        );
        assert_eq!(
            has_committed_shard_data(&target, &filter),
            Some(false),
            "but the subtree is not staged"
        );
        // Nor is a part of it seeded that no leaf has reached yet.
        let part = vec![true, false, true, false, false, false, true];
        assert_eq!(
            target.unified_subtree_leaf_count_checked("vertex", "adds", &app, &part),
            Some(0)
        );
        let (_, older) = open();
        let at = Location {
            app_address: app,
            data_address: [0xa3; 32],
        };
        older.add_vertex(&at, b"older").unwrap();
        older.commit(1).unwrap();
        let part = quil_forest::encode_shard_bit_path(&app, &part);
        assert_eq!(
            sync_app_shard_to_own_crdt(&older, &target, &part, 0).unwrap(),
            0,
            "SEED-INTO-UNFINISHED-DOWNLOAD"
        );
        let rest = blob(&plan, 2);
        target.apply_sync_chunk(&mut plan, &rest).unwrap();
        target.finish_phase_sync(&plan).unwrap();
        assert_eq!(has_committed_shard_data(&target, &filter), Some(true));
    }

    #[test]
    fn partition_single_leaf_when_under_cap() {
        // Root fits under the cap → one leaf (the root itself).
        let size_of = |p: &[u32]| if p.is_empty() { 500u64 } else { 0 };
        let leaves = partition_leaves(&[], 1000, 64, 8, &size_of);
        assert_eq!(leaves, vec![Vec::<u32>::new()]);
    }

    #[test]
    fn partition_descends_until_under_cap() {
        use std::collections::HashMap;
        // Root = 3000 (> cap 1000); children 0,1,2 each 1000 (≤ cap).
        let mut m: HashMap<Vec<u32>, u64> = HashMap::new();
        m.insert(vec![], 3000);
        m.insert(vec![0], 1000);
        m.insert(vec![1], 1000);
        m.insert(vec![2], 1000);
        let size_of = |p: &[u32]| *m.get(p).unwrap_or(&0);
        let mut leaves = partition_leaves(&[], 1000, 64, 8, &size_of);
        leaves.sort();
        assert_eq!(leaves, vec![vec![0], vec![1], vec![2]]);
    }

    #[test]
    fn partition_recurses_multiple_levels() {
        use std::collections::HashMap;
        // Root 5000 → child [0]=5000 → [0,0]=2000? still >cap → split again.
        let mut m: HashMap<Vec<u32>, u64> = HashMap::new();
        m.insert(vec![], 5000);
        m.insert(vec![0], 5000);
        m.insert(vec![0, 0], 800); // leaf
        m.insert(vec![0, 1], 900); // leaf
        let size_of = |p: &[u32]| *m.get(p).unwrap_or(&0);
        let mut leaves = partition_leaves(&[], 1000, 64, 8, &size_of);
        leaves.sort();
        assert_eq!(leaves, vec![vec![0, 0], vec![0, 1]]);
    }

    #[test]
    fn partition_emits_indivisible_oversized_node() {
        // A node over the cap with no children can't be split — emit it.
        let size_of = |p: &[u32]| if p.is_empty() { 9999u64 } else { 0 };
        let leaves = partition_leaves(&[], 1000, 64, 8, &size_of);
        assert_eq!(leaves, vec![Vec::<u32>::new()]);
    }

    #[test]
    fn partition_empty_shard_yields_nothing() {
        let size_of = |_p: &[u32]| 0u64;
        let leaves = partition_leaves(&[], 1000, 64, 8, &size_of);
        assert!(leaves.is_empty());
    }

    #[test]
    fn confirm_leaf_roots_produce_verifiable_openings() {
        use quil_execution::global_intrinsic::leaf_id_bytes;
        use std::collections::HashMap;
        quil_crypto::init();
        let poly_size = 16u64;
        let params = quil_crypto::sdr::SdrParams::default();
        let filter = vec![0xABu8; 32];
        let member = vec![0x9Au8; 32];
        let epoch = 4u64;
        let rho_n = [0x5Cu8; 32];
        let bitmask = [0x03u8];
        let frame = 11u64;
        let prefixes = vec![vec![0u32], vec![1u32]];

        // 4 blocks of distinct leaf data per prefix.
        let leaf_data_for = |p: &[u32]| -> Vec<u8> {
            let seed = p[0] as u8;
            let nodes = 4 * poly_size as usize;
            (0..nodes * 32)
                .map(|i| (i as u8).wrapping_add(seed))
                .collect()
        };

        // The worker builds the confirm leaf roots + replicas.
        let (groups, replicas) = compute_confirm_leaf_roots(
            &filter,
            &member,
            epoch,
            &prefixes,
            poly_size,
            &params,
            &leaf_data_for,
        );
        assert_eq!(groups.entries.len(), 2);
        assert_eq!(groups.filter, filter);

        // The registry the verifier would build from those (registered) roots.
        let mut reg: HashMap<(Vec<u8>, Vec<u8>, u64), (Vec<u8>, u64, u64)> = HashMap::new();
        for e in &groups.entries {
            let lid = leaf_id_bytes(&filter, &e.prefix);
            reg.insert(
                (member.clone(), lid, epoch),
                (e.leaf_root.clone(), e.num_blocks, epoch),
            );
        }

        // Per-frame openings built from the stored replicas.
        let mut openings = Vec::new();
        for (prefix, replica) in &replicas {
            let lid = leaf_id_bytes(&filter, prefix);
            let leaf = quil_crypto::sdr::commit_leaf(replica, poly_size);
            for q in 0..2u32 {
                openings.push(quil_crypto::porep::build_storage_opening(
                    replica, &leaf, &lid, epoch, &member, q, &rho_n, poly_size,
                ));
            }
        }
        let (att, root) = quil_crypto::porep::build_frame_storage_attestation(
            &openings, frame, &rho_n, &bitmask, poly_size,
        );

        // The verifier accepts against the registered roots for this epoch.
        let good = |m: &[u8], l: &[u8], e: u64| reg.get(&(m.to_vec(), l.to_vec(), e)).cloned();
        assert!(
            quil_crypto::porep::verify_frame_storage_attestation_registered(
                &root, &att, frame, &rho_n, &bitmask, poly_size, epoch, good,
            ),
            "worker-built confirm roots + replicas must yield verifiable openings"
        );
    }

    #[test]
    fn real_crdt_leaf_data_produces_verifiable_openings() {
        use quil_execution::global_intrinsic::leaf_id_bytes;
        use quil_hypergraph::addressing::shard_key_for_location;
        use quil_hypergraph::Location;
        use std::collections::HashMap;
        quil_crypto::init();

        // A real shard with committed vertices.
        let crdt = make_crdt();
        let app = 0x77u8;
        let filter = vec![app; 32]; // app-shard filter == app_address
        for d in 0u8..3 {
            let loc = Location {
                app_address: [app; 32],
                data_address: [d; 32],
            };
            crdt.add_vertex(&loc, &vec![d.wrapping_add(1); 256])
                .unwrap();
        }
        crdt.commit(1).unwrap();
        let shard_key = shard_key_for_location(&Location {
            app_address: [app; 32],
            data_address: [0u8; 32],
        });

        let poly_size = 16u64;
        let params = quil_crypto::sdr::SdrParams::default();
        let member = vec![0x9Au8; 32];
        let epoch = 4u64;
        let rho_n = [0x5Cu8; 32];
        let bitmask = [0x01u8];
        let frame = 11u64;
        // One leaf = the whole shard subtree (relative prefix []).
        let prefixes = vec![Vec::<u32>::new()];

        // The REAL oracle reads the committed CRDT subtree.
        let oracle = |p: &[u32]| -> Vec<u8> {
            leaf_data_for(&crdt, &filter, &shard_key, p).expect("leaf_data_for")
        };
        // Deterministic + carries the committed body (not just the header).
        assert_eq!(oracle(&[]), oracle(&[]));
        assert!(
            oracle(&[]).len() > 5 + filter.len(),
            "leaf data must carry header + committed subtree body"
        );

        let (groups, replicas) = compute_confirm_leaf_roots(
            &filter, &member, epoch, &prefixes, poly_size, &params, &oracle,
        );
        assert_eq!(groups.entries.len(), 1);

        let mut reg: HashMap<(Vec<u8>, Vec<u8>, u64), (Vec<u8>, u64, u64)> = HashMap::new();
        for e in &groups.entries {
            let lid = leaf_id_bytes(&filter, &e.prefix);
            reg.insert(
                (member.clone(), lid, epoch),
                (e.leaf_root.clone(), e.num_blocks, epoch),
            );
        }
        let mut openings = Vec::new();
        for (prefix, replica) in &replicas {
            let lid = leaf_id_bytes(&filter, prefix);
            let leaf = quil_crypto::sdr::commit_leaf(replica, poly_size);
            for q in 0..2u32 {
                openings.push(quil_crypto::porep::build_storage_opening(
                    replica, &leaf, &lid, epoch, &member, q, &rho_n, poly_size,
                ));
            }
        }
        let (att, root) = quil_crypto::porep::build_frame_storage_attestation(
            &openings, frame, &rho_n, &bitmask, poly_size,
        );
        let good = |m: &[u8], l: &[u8], e: u64| reg.get(&(m.to_vec(), l.to_vec(), e)).cloned();
        assert!(
            quil_crypto::porep::verify_frame_storage_attestation_registered(
                &root, &att, frame, &rho_n, &bitmask, poly_size, epoch, good,
            ),
            "real-CRDT leaf data must yield verifiable storage openings"
        );
    }

    #[test]
    fn compute_storage_confirm_persists_replicas_and_folds_roots() {
        use quil_execution::global_intrinsic::leaf_id_bytes;
        use quil_hypergraph::Location;
        quil_crypto::init();

        let crdt = make_crdt();
        let app = 0x33u8;
        let filter = vec![app; 32];
        for d in 0u8..3 {
            crdt.add_vertex(
                &Location {
                    app_address: [app; 32],
                    data_address: [d; 32],
                },
                &vec![d.wrapping_add(1); 256],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();

        let replica_store = quil_store::replica_store::ReplicaStore::new(Arc::new(
            quil_store::RocksDb::open_in_memory().unwrap(),
        ));
        let member = vec![0xC1u8; 32];
        let epoch = 7u64;
        let poly_size = 16u64;
        let params = quil_crypto::sdr::SdrParams::default();

        let roots = compute_storage_confirm(
            &crdt,
            &replica_store,
            std::slice::from_ref(&filter),
            &member,
            epoch,
            poly_size,
            &params,
            0,
            &[],
        )
        .expect("compute_storage_confirm");

        assert_eq!(roots.len(), 1, "one shard confirmed");
        assert_eq!(roots[0].filter, filter);
        assert!(
            !roots[0].entries.is_empty(),
            "a shard with committed data must register at least one leaf root"
        );

        // Every registered leaf's replica was persisted under (epoch, leaf_id)
        // and its commitment matches the registered root — the producer can
        // later answer openings from exactly these bytes.
        for e in &roots[0].entries {
            let lid = leaf_id_bytes(&filter, &e.prefix);
            let replica = replica_store
                .get(epoch, &lid)
                .unwrap()
                .expect("replica persisted at (epoch, leaf_id)");
            let leaf = quil_crypto::sdr::commit_leaf(&replica, poly_size);
            assert_eq!(
                leaf.root, e.leaf_root,
                "registered leaf_root must equal the persisted replica's commitment"
            );
            assert_eq!(leaf.block_commitments().len() as u64, e.num_blocks);
        }
    }

    /// In a hash-proof epoch the confirm registers `comm_D ‖ comm_C ‖ comm_R`
    /// and keeps the replica with its cap, the member's openings verify
    /// against those registrations without BLS, and the registered data
    /// commitment is the leaf data's.
    #[test]
    fn hash_epoch_confirm_and_openings_verify_without_kzg() {
        use quil_execution::global_intrinsic::leaf_id_bytes;
        use quil_hypergraph::Location;
        use std::collections::HashMap;
        let (_db, crdt) = seed_test_crdt(true);
        let app = 0x55u8;
        let filter = vec![app; 32];
        for d in 0u8..3 {
            crdt.add_vertex(
                &Location {
                    app_address: [app; 32],
                    data_address: [d; 32],
                },
                &vec![d.wrapping_add(9); 256],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let replica_store = quil_store::replica_store::ReplicaStore::new(Arc::new(
            quil_store::RocksDb::open_in_memory().unwrap(),
        ));
        let member = vec![0xC2u8; 32];
        let epoch = 7u64;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch));
        let params = quil_crypto::sdr::SdrParams::default();
        let confirm_frame = quil_types::consensus::storage_snapshot_frame(epoch) + 30;
        let confirm = |frame| {
            compute_storage_confirm(
                &crdt,
                &replica_store,
                std::slice::from_ref(&filter),
                &member,
                epoch,
                64,
                &params,
                frame,
                &[],
            )
        };
        assert!(
            confirm(confirm_frame)
                .unwrap_err()
                .is_execution_unavailable(),
            "waits for the snapshot"
        );
        assert!(
            confirm(confirm_frame + storage_snapshot_grace()).unwrap()[0]
                .entries
                .is_empty(),
            "past the grace it renews without a registration"
        );
        let source = crate::storage_snapshot::current_source(&crdt, &filter, epoch);
        let captured = crate::storage_snapshot::capture_at(
            &crdt,
            &filter,
            epoch,
            std::slice::from_ref(&source),
        )
        .unwrap();
        crate::storage_snapshot::encode_member(&captured, &member, &replica_store).unwrap();
        let roots = confirm(confirm_frame).unwrap();
        // A shard a recorded change creates whose sources are not recorded
        // registers nothing, and does not hold up the bound shard's renewal.
        let child = [filter.as_slice(), &[0x01]].concat();
        let with_child = compute_storage_confirm(
            &crdt,
            &replica_store,
            &[filter.clone(), child.clone()],
            &member,
            epoch,
            64,
            &params,
            confirm_frame,
            &[],
        )
        .unwrap();
        assert_eq!(with_child[0], roots[0]);
        assert_eq!(
            (with_child[1].filter.clone(), with_child[1].entries.len()),
            (child, 0)
        );
        let mut registry: HashMap<(Vec<u8>, Vec<u8>), (Vec<u8>, u64, u64)> = HashMap::new();
        for entry in &roots[0].entries {
            let registered = quil_crypto::storage_proof::parse_registration_root(&entry.leaf_root)
                .expect("a hash registration root");
            let data = captured.leaf_data(&entry.prefix).unwrap();
            let nodes = quil_crypto::storage_proof::data_nodes(&data);
            assert_eq!(
                registered.comm_d,
                quil_crypto::storage_proof::MerkleTree::from_nodes(&nodes)
                    .unwrap()
                    .commitment(quil_crypto::storage_proof::Tree::Data),
                "the data commitment is the leaf data's"
            );
            assert_eq!(
                entry.num_blocks as usize,
                nodes.len() / quil_crypto::storage_proof::NODE_BYTES
            );
            let lid = leaf_id_bytes(&filter, &entry.prefix);
            registry.insert(
                (member.clone(), lid),
                (entry.leaf_root.clone(), entry.num_blocks, epoch),
            );
        }
        let covered = vec![(
            filter.clone(),
            roots[0].entries.iter().map(|e| e.prefix.clone()).collect(),
        )];
        let rho_n = [0x3Cu8; 32];
        let openings =
            build_member_frame_openings(&replica_store, &covered, &member, epoch, &rho_n, 64, 2)
                .unwrap();
        assert_eq!(openings.len(), 2 * roots[0].entries.len());
        assert!(
            openings
                .iter()
                .all(|o| o.proof.is_empty() && o.commitment.is_empty()),
            "no KZG fields"
        );
        let attestation = quil_types::proto::global::StorageAttestation {
            openings: openings
                .iter()
                .map(quil_crypto::porep::StorageOpening::to_proto)
                .collect(),
        };
        let root =
            quil_crypto::porep::compute_storage_attestation_root(&openings, 9, &rho_n, &[], 64);
        assert_eq!(root.len(), 32);
        let lookup = |m: &[u8], l: &[u8], _: u64| registry.get(&(m.to_vec(), l.to_vec())).cloned();
        assert_eq!(
            quil_crypto::porep::explain_frame_storage_attestation_registered(
                &root,
                &attestation,
                9,
                &rho_n,
                &[],
                64,
                epoch,
                lookup
            ),
            Ok(())
        );
        let failed = quil_crypto::porep::audit_frame_storage_attestations(
            &openings,
            &rho_n,
            64,
            epoch,
            u64::MAX,
            |m: &[u8], l: &[u8]| registry.get(&(m.to_vec(), l.to_vec())).cloned(),
        );
        assert!(failed.is_empty(), "{failed:?}");
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// A shard whose partition is still looked up beside a replica stored
    /// whole does not hold up the shards after it: their snapshots are asked
    /// for, and the renewal still waits for the first.
    #[test]
    fn a_shard_after_one_still_looked_up_is_asked_for_too() {
        use quil_types::error::QuilError;
        use std::time::{Duration, Instant};
        let (_db, crdt) = seed_test_crdt(true);
        let filters = [vec![0x57u8; 32], vec![0x58u8; 32]];
        for filter in &filters {
            let location = quil_hypergraph::Location {
                app_address: filter[..].try_into().unwrap(),
                data_address: [1; 32],
            };
            crdt.add_vertex(&location, &vec![5; 256]).unwrap();
        }
        crdt.commit(1).unwrap();
        let (_beside, replicas) = crate::storage_snapshot::tests::BesideWhole::open();
        let epoch = 7u64;
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch));
        let deadline = Instant::now() + Duration::from_secs(120);
        let pause = || {
            assert!(
                Instant::now() < deadline,
                "the background work does not end"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        // The later shard's partition is known, the first one's is not.
        let later = &filters[1];
        while crate::storage_snapshot::renewal_partition(&replicas, later, epoch).is_err() {
            pause();
        }
        let snapshots: Vec<_> = filters
            .iter()
            .map(|filter| {
                let source = crate::storage_snapshot::current_source(&crdt, filter, epoch);
                (filter.clone(), vec![source])
            })
            .collect();
        let asked =
            request_storage_snapshots(&crdt, &replicas, &filters, &[0xC4; 32], epoch, &snapshots);
        assert!(
            matches!(asked, Err(QuilError::StorageSnapshotPending(_))),
            "the first shard's partition is looked up: {asked:?}"
        );
        while crate::storage_jobs::lane_state(later).is_some() {
            pause();
        }
        assert!(
            replicas.get_partition(epoch, later).unwrap().is_some(),
            "LATER-SHARD: no snapshot is asked for of a shard after one still looked up"
        );
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// A renewal's request encodes the seat's snapshot in the background, in
    /// the seat's lane of `crate::storage_jobs`, recording each leaf's node
    /// count beside its partition; before hash storage proofs it asks for none.
    #[test]
    fn a_requested_snapshot_encodes_in_the_background_with_its_node_counts() {
        use quil_execution::global_intrinsic::leaf_id_bytes;
        use quil_hypergraph::Location;
        use std::time::{Duration, Instant};
        let (_db, crdt) = seed_test_crdt(true);
        let app = 0x56u8;
        let filter = vec![app; 32];
        for d in 0u8..3 {
            crdt.add_vertex(
                &Location {
                    app_address: [app; 32],
                    data_address: [d; 32],
                },
                &vec![d.wrapping_add(5); 256],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let replica_store = quil_store::replica_store::ReplicaStore::new(Arc::new(
            quil_store::RocksDb::open_in_memory().unwrap(),
        ));
        let member = vec![0xC3u8; 32];
        let epoch = 7u64;
        let source = crate::storage_snapshot::current_source(&crdt, &filter, epoch);
        let snapshots = vec![(filter.clone(), vec![source])];
        let request = || {
            request_storage_snapshots(
                &crdt,
                &replica_store,
                std::slice::from_ref(&filter),
                &member,
                epoch,
                &snapshots,
            )
            .unwrap()
        };
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch + 1));
        request();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(replica_store.get_partition(epoch, &filter).unwrap(), None);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch));
        request();
        let deadline = Instant::now() + Duration::from_secs(60);
        let prefixes = loop {
            if let Some(prefixes) = replica_store.get_partition(epoch, &filter).unwrap() {
                break prefixes;
            }
            assert!(Instant::now() < deadline, "the snapshot was not encoded");
            std::thread::sleep(Duration::from_millis(20));
        };
        let nodes = replica_store
            .get_leaf_nodes(epoch, &filter)
            .unwrap()
            .expect("node counts beside the partition");
        assert_eq!(nodes.len(), prefixes.len());
        assert!(!prefixes.is_empty());
        for (prefix, n) in prefixes.iter().zip(&nodes) {
            let stored = replica_store
                .get_hash(epoch, &leaf_id_bytes(&filter, prefix))
                .unwrap()
                .expect("the leaf's replica");
            assert_eq!(
                stored.replica.len() as u64,
                n * quil_crypto::storage_proof::NODE_BYTES as u64
            );
        }
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// Each boundary evicts once, keeps the previous epoch, and a later
    /// epoch evicts again.
    #[test]
    fn replica_retirement_keeps_the_previous_epoch_and_applies_each_boundary_once() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let replica_store = quil_store::replica_store::ReplicaStore::new(Arc::new(
            quil_store::RocksDb::open_in_memory().unwrap(),
        ));
        for epoch in 3..=7 {
            replica_store.put(epoch, b"leaf", &[epoch as u8]).unwrap();
        }
        let retired_below = AtomicU64::new(0);
        assert!(retire_unchallengeable_replicas(
            &replica_store,
            &retired_below,
            6,
            b"f",
            1
        ));
        assert_eq!(retired_below.load(Ordering::Acquire), 5);
        for epoch in 3..=4 {
            assert!(
                replica_store.get(epoch, b"leaf").unwrap().is_none(),
                "epoch {epoch} is evicted"
            );
        }
        for epoch in 5..=7 {
            assert_eq!(
                replica_store.get(epoch, b"leaf").unwrap(),
                Some(vec![epoch as u8])
            );
        }
        replica_store.put(4, b"leaf", b"late").unwrap();
        assert!(
            !retire_unchallengeable_replicas(&replica_store, &retired_below, 6, b"f", 2),
            "an applied boundary is not evicted or logged again",
        );
        assert!(retire_unchallengeable_replicas(
            &replica_store,
            &retired_below,
            7,
            b"f",
            3
        ));
        assert!(replica_store.get(4, b"leaf").unwrap().is_none());
        assert!(replica_store.get(5, b"leaf").unwrap().is_none());
        assert_eq!(replica_store.get(6, b"leaf").unwrap(), Some(vec![6]));
        // A low epoch cannot underflow the boundary.
        assert!(!retire_unchallengeable_replicas(
            &replica_store,
            &AtomicU64::new(0),
            0,
            b"f",
            4
        ));
    }

    /// Beside a replica stored whole, an eviction looks the chunks up that
    /// later epochs read only within a full leaf's memory, and evicts.
    #[test]
    fn replica_retirement_looks_nothing_up_beside_a_whole_replica_without_memory() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let (db, replicas) = crate::storage_snapshot::tests::BesideWhole::open();
        for epoch in 3..=6 {
            replicas.put(epoch, b"leaf", &[epoch as u8]).unwrap();
        }
        let retired_below = AtomicU64::new(0);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while retired_below.load(Ordering::Acquire) < 5 {
            assert!(
                std::time::Instant::now() < deadline,
                "RETIRE-ENDS: the boundary is not applied"
            );
            retire_unchallengeable_replicas(&replicas, &retired_below, 6, b"f", 1);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let unreserved = db.unreserved();
        assert!(
            unreserved.is_empty(),
            "RETIRE-UNRESERVED: an eviction looked up {unreserved:?}"
        );
        assert_eq!(replicas.get(4, b"leaf").unwrap(), None);
        assert_eq!(replicas.get(5, b"leaf").unwrap(), Some(vec![5]));
    }

    #[test]
    fn member_frame_openings_verify_against_confirm_roots() {
        use quil_execution::global_intrinsic::leaf_id_bytes;
        use quil_hypergraph::Location;
        use std::collections::HashMap;
        quil_crypto::init();

        // Confirm: persist replicas + register roots.
        let crdt = make_crdt();
        let app = 0x44u8;
        let filter = vec![app; 32];
        for d in 0u8..3 {
            crdt.add_vertex(
                &Location {
                    app_address: [app; 32],
                    data_address: [d; 32],
                },
                &vec![d.wrapping_add(1); 256],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let replica_store = quil_store::replica_store::ReplicaStore::new(Arc::new(
            quil_store::RocksDb::open_in_memory().unwrap(),
        ));
        let member = vec![0xD2u8; 32];
        let epoch = 5u64;
        let poly_size = 16u64;
        let params = quil_crypto::sdr::SdrParams::default();
        let roots = compute_storage_confirm(
            &crdt,
            &replica_store,
            std::slice::from_ref(&filter),
            &member,
            epoch,
            poly_size,
            &params,
            0,
            &[],
        )
        .unwrap();

        let mut reg: HashMap<(Vec<u8>, Vec<u8>, u64), (Vec<u8>, u64, u64)> = HashMap::new();
        let mut prefixes: Vec<Vec<u32>> = Vec::new();
        for e in &roots[0].entries {
            let lid = leaf_id_bytes(&filter, &e.prefix);
            reg.insert(
                (member.clone(), lid, epoch),
                (e.leaf_root.clone(), e.num_blocks, epoch),
            );
            prefixes.push(e.prefix.clone());
        }

        // Producer: build this member's openings for a frame anchored to a
        // global frame (beacon from its VDF output).
        let rho_n = quil_crypto::porep::derive_storage_beacon(42, &vec![0x9u8; 516]);
        let covered = vec![(filter.clone(), prefixes)];
        let openings = build_member_frame_openings(
            &replica_store,
            &covered,
            &member,
            epoch,
            &rho_n,
            poly_size,
            2,
        )
        .unwrap();
        assert!(!openings.is_empty(), "covered leaves must yield openings");

        // Single-member committee → bitmask [0x01]. The aggregated frame
        // attestation must verify against the confirm-registered roots.
        let frame = 100u64;
        let bitmask = [0x01u8];
        let (att, root) = quil_crypto::porep::build_frame_storage_attestation(
            &openings, frame, &rho_n, &bitmask, poly_size,
        );
        let good = |m: &[u8], l: &[u8], e: u64| reg.get(&(m.to_vec(), l.to_vec(), e)).cloned();
        assert!(
            quil_crypto::porep::verify_frame_storage_attestation_registered(
                &root, &att, frame, &rho_n, &bitmask, poly_size, epoch, good,
            ),
            "producer openings from persisted replicas must verify against confirm roots"
        );
    }

    #[test]
    fn vote_openings_roundtrip_and_verify() {
        use quil_execution::global_intrinsic::leaf_id_bytes;
        use quil_hypergraph::Location;
        use std::collections::HashMap;
        quil_crypto::init();

        let crdt = make_crdt();
        let app = 0x88u8;
        let filter = vec![app; 32];
        for d in 0u8..3 {
            crdt.add_vertex(
                &Location {
                    app_address: [app; 32],
                    data_address: [d; 32],
                },
                &vec![d.wrapping_add(1); 256],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
        let replica_store = quil_store::replica_store::ReplicaStore::new(Arc::new(
            quil_store::RocksDb::open_in_memory().unwrap(),
        ));
        let member = vec![0xE3u8; 32];
        let epoch = 6u64;
        let poly_size = quil_types::consensus::STORAGE_BLOCK_POLY_SIZE;
        let params = quil_crypto::sdr::SdrParams::default();

        // Confirm: persist replicas + register roots (production constants).
        let roots = compute_storage_confirm(
            &crdt,
            &replica_store,
            std::slice::from_ref(&filter),
            &member,
            epoch,
            poly_size,
            &params,
            0,
            &[],
        )
        .unwrap();
        let mut reg: HashMap<(Vec<u8>, Vec<u8>, u64), (Vec<u8>, u64, u64)> = HashMap::new();
        for e in &roots[0].entries {
            let lid = leaf_id_bytes(&filter, &e.prefix);
            reg.insert(
                (member.clone(), lid, epoch),
                (e.leaf_root.clone(), e.num_blocks, epoch),
            );
        }

        // Producer builds the vote blob; aggregator decodes it.
        let rho_n = quil_crypto::porep::derive_storage_beacon(42, &vec![0x9u8; 516]);
        let blob =
            build_vote_openings(&crdt, &replica_store, &filter, &member, epoch, &rho_n).unwrap();
        assert!(!blob.is_empty(), "a covered member must attach openings");
        let openings = decode_vote_openings(&blob);
        assert!(!openings.is_empty());

        // Aggregator assembles the frame attestation (single-member committee).
        let (att, root) = quil_crypto::porep::build_frame_storage_attestation(
            &openings,
            100,
            &rho_n,
            &[0x01u8],
            poly_size,
        );
        let good = |m: &[u8], l: &[u8], e: u64| reg.get(&(m.to_vec(), l.to_vec(), e)).cloned();
        assert!(
            quil_crypto::porep::verify_frame_storage_attestation_registered(
                &root,
                &att,
                100,
                &rho_n,
                &[0x01u8],
                poly_size,
                epoch,
                good,
            ),
            "decoded vote openings must assemble into a verifiable frame attestation"
        );
    }

    #[test]
    fn shard_key_from_bytes_round_trip() {
        let mut buf = vec![0u8; 35];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        let key = shard_key_from_bytes(&buf).expect("valid 35-byte key");
        assert_eq!(&key.l1[..], &buf[..3]);
        assert_eq!(&key.l2[..], &buf[3..]);
    }

    #[test]
    fn shard_key_from_bytes_rejects_bad_length() {
        assert!(shard_key_from_bytes(&[]).is_none());
        assert!(shard_key_from_bytes(&vec![0u8; 34]).is_none());
        assert!(shard_key_from_bytes(&vec![0u8; 36]).is_none());
    }

    #[test]
    fn build_full_prefix_concats_l2_path_and_shard_prefix() {
        // L2 = [0xAB] => 2 nibbles {42, 48} per `get_full_path` test
        // (lib.rs::full_path_single_byte_ab_has_two_nibbles).
        let l2 = vec![0xABu8];
        let prefix = vec![5u32, 12u32];
        let path = build_app_shard_full_prefix(&l2, &prefix);
        assert_eq!(path, vec![42i32, 48, 5, 12]);
    }

    #[test]
    fn empty_shard_returns_zero_metadata() {
        let crdt = make_crdt();
        let mut shard_key = vec![0u8; 35];
        shard_key[0] = 0x01;
        let shard = ShardInfo {
            shard_key,
            prefix: vec![],
            size: vec![],
            data_shards: 0,
            commitment: vec![],
        };
        let meta = get_app_shard_metadata(&crdt, &shard).expect("valid key");
        assert_eq!(meta.size, Vec::<u8>::new());
        assert_eq!(meta.data_shards, 0);
        for c in &meta.commitments {
            assert_eq!(c, &vec![0u8; 64]);
        }
    }

    #[test]
    fn shard_with_vertex_reports_nonzero_metadata() {
        let crdt = make_crdt();

        let mut app_address = [0xCDu8; 32];
        app_address[0] = 0xAB;
        let location = Location {
            app_address,
            data_address: [0x11u8; 32],
        };
        let payload = b"some-vertex-payload";
        crdt.add_vertex(&location, payload).unwrap();

        let typed = quil_hypergraph::addressing::shard_key_for_location(&location);
        let mut shard_key_bytes = Vec::with_capacity(35);
        shard_key_bytes.extend_from_slice(&typed.l1);
        shard_key_bytes.extend_from_slice(&typed.l2);

        let shard = ShardInfo {
            shard_key: shard_key_bytes,
            prefix: vec![],
            size: vec![],
            data_shards: 0,
            commitment: vec![],
        };

        let meta = get_app_shard_metadata(&crdt, &shard).expect("valid key");
        assert_eq!(meta.commitments.len(), 4);
        for c in &meta.commitments {
            assert_eq!(c.len(), 64, "phase commitment must be 64 bytes");
        }
        assert_eq!(meta.size_bigint(), num_bigint::BigInt::from(payload.len()));
        assert_eq!(meta.data_shards, 1);
    }
}
