//! A shard's storage leaves by the bits of its addresses: the rule every
//! member tiles its shard with, the same count for a merge that has not
//! happened yet, and the operator's line on a seat whose seal nears the
//! GLOBAL frame's size limit.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use super::*;
use crate::coverage::{MergeLeafCounter, ShardCoverageEntry, MERGE_MAX_LEAVES};

/// The most data nodes in one leaf of a persistent sector, which keeps a
/// quarter of [`WORKER_SECTOR_NODES`] free.
const LEAF_MAX_NODES: u64 = WORKER_SECTOR_NODES * 3 / 4;

/// The largest seal seen on mainnet, a leaf: 386 one-seat messages, bindings
/// included, up to 2026-12-25.
const LEAF_SEAL_BYTES: u64 = 231_398;

/// What one leaf may hold.
#[derive(Clone, Copy)]
pub(super) struct LeafCaps {
    pub bytes: u128,
    pub nodes: u64,
}

const LEAF_CAPS: LeafCaps = LeafCaps {
    bytes: crate::app_shard_metadata::LEAF_MAX_BYTES as u128,
    nodes: LEAF_MAX_NODES,
};

#[cfg(test)]
thread_local! {
    static CAPS: std::cell::Cell<Option<LeafCaps>> = const { std::cell::Cell::new(None) };
}

/// Tile this thread's shards with small leaves; `None` restores the real caps.
#[cfg(test)]
pub(super) fn set_leaf_caps_for_thread(caps: Option<LeafCaps>) {
    CAPS.with(|cell| cell.set(caps));
}

pub(super) fn leaf_caps() -> LeafCaps {
    #[cfg(test)]
    if let Some(caps) = CAPS.with(std::cell::Cell::get) {
        return caps;
    }
    LEAF_CAPS
}

impl LeafCaps {
    #[cfg(test)]
    pub(super) fn bytes(bytes: u128) -> Self {
        Self { bytes, ..LEAF_CAPS }
    }

    /// Whether a subtree of `size` value bytes and `nodes` data nodes is one
    /// leaf in `epoch`: its nodes count, and are read, only under persistent
    /// storage.
    pub(super) fn hold(
        &self,
        epoch: u64,
        size: u128,
        nodes: impl FnOnce() -> Result<u64>,
    ) -> Result<bool> {
        Ok(size <= self.bytes
            && (!quil_types::consensus::persistent_storage_at(epoch) || nodes()? <= self.nodes))
    }
}

/// Tile the subtree under a shard of `depth` bits: one that `fits` is one
/// leaf, any other splits in two. The leaves in order, as bits below the
/// shard's, or `None` as soon as there are more than `limit`.
pub(super) fn tile(
    depth: usize,
    limit: usize,
    mut fits: impl FnMut(&[bool]) -> Result<bool>,
) -> Result<Option<Vec<Vec<bool>>>> {
    let mut leaves = Vec::new();
    let mut pending = vec![Vec::new()];
    while let Some(relative) = pending.pop() {
        if fits(&relative)? || depth + relative.len() >= 256 {
            leaves.push(relative);
            continue;
        }
        pending.push([relative.as_slice(), &[true]].concat());
        pending.push([relative.as_slice(), &[false]].concat());
        // Each pending subtree holds a leaf or more.
        if leaves.len() + pending.len() > limit {
            return Ok(None);
        }
    }
    leaves.sort();
    Ok(Some(leaves))
}

/// The data nodes of leaf `prefix` of `filter` with `entries` records whose
/// values total `bytes`.
pub(super) fn layout_nodes(
    filter: &[u8],
    prefix: &[u32],
    entries: u64,
    bytes: u128,
) -> Result<u64> {
    if entries > u32::MAX as u64 {
        return Err(unavailable("snapshot has too many records".into()));
    }
    let bytes = u64::try_from(bytes).map_err(|_| unavailable("snapshot is too large".into()))?;
    Ok(binding::node_count(
        binding::header_nodes(filter, prefix),
        entries,
        bytes,
    ))
}

/// The coverage monitor's count of a merge's leaves
/// ([`crate::coverage::CoverageMonitor::set_merge_leaf_counter`]), read from
/// `crdt`'s committed state.
pub fn merge_leaf_counter(crdt: Arc<HypergraphCrdt>) -> MergeLeafCounter {
    Arc::new(move |parent, children, frame| {
        // A change recorded in this epoch takes effect two epochs on.
        let epoch = quil_types::consensus::epoch_for_frame(frame).saturating_add(2);
        merged_leaves(
            &crdt,
            parent,
            children,
            epoch,
            MERGE_MAX_LEAVES,
            leaf_caps(),
        )
    })
}

/// How many leaves the members of `parent` would tile it into in `epoch`, or
/// `None` over `limit`, from `crdt`'s last committed state. `children` are the
/// merge's shards as the inventory sizes them. An error when that state
/// cannot be read whole: a missing root, node or value, or fewer added bytes
/// than the inventory holds for `children`.
fn merged_leaves(
    crdt: &HypergraphCrdt,
    parent: &[u8],
    children: [&ShardCoverageEntry; 2],
    epoch: u64,
    limit: usize,
    caps: LeafCaps,
) -> Result<Option<usize>> {
    if !crdt.unified_tree() {
        // Persistent leaves are read from the unified tree alone.
        return if quil_types::consensus::persistent_storage_at(epoch) {
            Err(unavailable("this node has no unified app tree yet".into()))
        } else {
            Ok(Some(1))
        };
    }
    let undecodable = || QuilError::InvalidArgument("undecodable shard filter".into());
    let app: [u8; 32] = parent
        .get(..32)
        .and_then(|app| app.try_into().ok())
        .ok_or_else(undecodable)?;
    let bits = crdt
        .canonical_bits_for_filter(parent)
        .ok_or_else(undecodable)?;
    let versions = crdt.unified_added_versions_checked(&app)?;
    if versions.iter().all(|(_, version)| version.is_none()) {
        // An app cut into shards has held data.
        return Err(unavailable(
            "the store holds no root of the app's trees".into(),
        ));
    }
    let layout = |bits: &[bool]| -> Result<(u64, u128)> {
        let (mut entries, mut bytes) = (0u64, 0u128);
        for (phase, version) in versions {
            if let Some(version) = version {
                let (count, size) =
                    crdt.unified_phase_layout_checked(&app, phase, version, bits)?;
                entries = entries.saturating_add(count);
                bytes = bytes.saturating_add(size);
            }
        }
        Ok((entries, bytes))
    };
    let (_, counted) = layout(&bits)?;
    // A removed value stays in the added trees, so they hold no less than
    // the inventory's live size. An empty shard's entry is no size of its
    // data: it stands for deliveries it has yet to take.
    let held: u128 = children
        .iter()
        .filter(|child| {
            crdt.sub_shard_metadata_for_filter(&child.filter)
                .is_some_and(|live| live.size.sign() == num_bigint::Sign::Plus)
        })
        .map(|child| child.size as u128)
        .sum();
    if counted < held {
        return Err(unavailable(format!(
            "the store's trees hold {counted} bytes of a shard sized {held}"
        )));
    }
    let leaves = tile(bits.len(), limit, |relative| {
        let (entries, bytes) = layout(&[bits.as_slice(), relative].concat())?;
        caps.hold(epoch, bytes, || {
            layout_nodes(parent, &leaf_prefix(relative), entries, bytes)
        })
    })?;
    Ok(leaves.map(|leaves| leaves.len()))
}

/// The bytes a leaf of each member's last prepared seal.
fn measured_seals() -> &'static Mutex<HashMap<Vec<u8>, u64>> {
    static MEASURED: OnceLock<Mutex<HashMap<Vec<u8>, u64>>> = OnceLock::new();
    MEASURED.get_or_init(Default::default)
}

/// Note that `member`'s seal of `leaves` leaves took `bytes`, for the
/// estimates of [`note_seal_size`].
pub(super) fn note_seal_bytes(member: &[u8], bytes: usize, leaves: usize) {
    if leaves > 0 {
        measured_seals()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(member.to_vec(), bytes.div_ceil(leaves) as u64);
    }
}

/// What a seal may take of a GLOBAL frame.
const SEAL_BUDGET_BYTES: usize =
    quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME.saturating_sub(4096);

/// The refusal of a seal that takes `bytes` with `reached` of its `total`
/// leaves, over [`SEAL_BUDGET_BYTES`].
pub(super) fn over_budget(bytes: usize, reached: usize, total: usize) -> Option<QuilError> {
    (bytes > SEAL_BUDGET_BYTES).then(|| {
        unavailable(format!(
            "persistent snapshot proof exceeds GLOBAL message budget: {bytes} bytes at leaf \
             {reached} of {total}, budget {SEAL_BUDGET_BYTES}"
        ))
    })
}

/// How a shard's leaves are filled: their number, the empty ones, and the
/// fullest one's share of its cap in hundredths of a percent.
#[derive(Clone, Copy)]
struct Fill {
    leaves: usize,
    empty: usize,
    fullest: u64,
}

impl Fill {
    /// Whether the seal nears its limit: over [`MERGE_MAX_LEAVES`], or at it
    /// with a leaf over 90% full. The leaves of a shard fill together, so
    /// their number doubles in one step and gives no notice of its own.
    fn near_limit(&self) -> bool {
        self.leaves > MERGE_MAX_LEAVES || (self.leaves == MERGE_MAX_LEAVES && self.fullest > 9_000)
    }

    fn of(captured: &Captured, caps: LeafCaps) -> Result<Self> {
        let share = |part: u128, cap: u128| {
            u64::try_from(part.saturating_mul(10_000) / cap.max(1)).unwrap_or(u64::MAX)
        };
        let mut fill = Self {
            leaves: captured.prefixes.len(),
            empty: 0,
            fullest: 0,
        };
        for prefix in &captured.prefixes {
            let size = captured.leaf_size(prefix)?;
            let nodes = captured.node_count(prefix)?;
            fill.empty += usize::from(size == 0);
            fill.fullest = fill
                .fullest
                .max(share(size, caps.bytes))
                .max(share(nodes as u128, caps.nodes as u128));
        }
        Ok(fill)
    }
}

/// The epoch a seat's leaves were last judged for, and whether they neared
/// the limit.
type Judged = HashMap<(Vec<u8>, Vec<u8>), (u64, bool)>;

fn judged() -> &'static Mutex<Judged> {
    static JUDGED: OnceLock<Mutex<Judged>> = OnceLock::new();
    JUDGED.get_or_init(Default::default)
}

/// Tell the operator, once an epoch, that `member`'s seat on the captured
/// shard has a seal near its size limit, and once that it no longer has. It
/// only reports: the seal is prepared either way.
pub(super) fn note_seal_size(member: &[u8], captured: &Captured) {
    let epoch = captured.epoch;
    if !quil_types::consensus::persistent_storage_at(epoch) {
        return;
    }
    let key = (member.to_vec(), captured.filter.clone());
    let mut judged = judged().lock().unwrap_or_else(PoisonError::into_inner);
    // A seat not captured for two epochs was given up or its shard changed.
    judged.retain(|_, (at, _)| at.saturating_add(3) > epoch);
    let last = judged.get(&key).copied();
    if last.is_some_and(|(at, _)| at >= epoch) {
        return;
    }
    let filter = hex::encode(&captured.filter);
    let fill = match Fill::of(captured, leaf_caps()) {
        Ok(fill) => fill,
        Err(error) => {
            warn!(epoch, filter = %filter, %error,
                "shard storage seal not measured against its size limit: this node could not read \
                 its leaves; tried again at the seat's next snapshot");
            return;
        }
    };
    let near = fill.near_limit();
    judged.insert(key, (epoch, near));
    drop(judged);
    let was_near = last.is_some_and(|(_, near)| near);
    if !near && !was_near {
        return;
    }
    let a_leaf = measured_seals()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(member)
        .copied()
        .unwrap_or(LEAF_SEAL_BYTES);
    let estimated = a_leaf.saturating_mul(fill.leaves as u64);
    let share = estimated.saturating_mul(100) / SEAL_BUDGET_BYTES as u64;
    let fullest = fill.fullest / 100;
    if near {
        warn!(epoch, filter = %filter, leaves = fill.leaves, empty = fill.empty,
            fullest_leaf_percent = fullest, estimated_bytes = estimated,
            budget_bytes = SEAL_BUDGET_BYTES, share_percent = share,
            "shard storage seal near its size limit: nothing for the operator to do; its leaves \
             double as the shard fills, and past 100% of the budget the shard must split before \
             its seal can be sent");
    } else {
        info!(epoch, filter = %filter, leaves = fill.leaves, empty = fill.empty,
            fullest_leaf_percent = fullest, estimated_bytes = estimated,
            budget_bytes = SEAL_BUDGET_BYTES, share_percent = share,
            "shard storage seal no longer near its size limit");
    }
}

#[cfg(test)]
mod tests;
