//! What the rows of a worker's store without a forest say about the order they
//! were written in. Such a worker kept its trees in memory and wrote each blob
//! at its tree's version, which began at zero again whenever the worker
//! started. A tree the other members of the shard hold depends on that order
//! twice: a vertex has its newest blob, and a removal records the size of the
//! blob it removed, whatever was written after it.
//!
//! The frames its roots were committed at order the runs, but only within one
//! shard: each shard of an application numbers its own frames.

use std::collections::{BTreeMap, HashMap};

use quil_forest::{Forest, Phase};
use quil_store::RocksHypergraphStore;
use quil_types::store::ShardKey;

/// The size each removed vertex had, by vertex key.
pub(crate) type RemovedSizes = HashMap<Vec<u8>, u64>;

type Leaves = Vec<(Vec<u8>, Vec<u8>)>;

/// The address of GLOBAL's own tree.
const GLOBAL: [u8; 32] = [0xff; 32];

/// The leaves of a removes tree: `vertices`, each recording its size.
pub(crate) fn removal_leaves(
    vertices: impl IntoIterator<Item = Vec<u8>>,
    sizes: &RemovedSizes,
) -> anyhow::Result<Leaves> {
    vertices
        .into_iter()
        .map(|vertex| {
            let size = sizes.get(&vertex).copied().unwrap_or(0);
            let data = match vertex.get(32..64) {
                Some(data) => data.to_vec(),
                None => vertex,
            };
            Ok((data, quil_tries::sized_tombstone_leaf_value(size)?))
        })
        .collect()
}

/// The frames one tree's versions were committed at.
struct Commits {
    frames: BTreeMap<u64, u64>,
    /// The newest root.
    root: [u8; 32],
}

impl Commits {
    /// `None` if the versions do not rise with the frames, so the worker
    /// restarted between them, if a row up to `newest` has no commit, or if the
    /// root with the greatest frame may not be the newest.
    fn read(
        hg: &RocksHypergraphStore,
        set: &str,
        phase: &str,
        shard: &ShardKey,
        newest: u64,
    ) -> anyhow::Result<Option<Self>> {
        let history = hg.root_history(set, phase, &shard.l2)?;
        let rising = history.windows(2).all(|pair| pair[0].1 < pair[1].1);
        Ok(match history.last() {
            Some((frame, last, root))
                if rising && *last >= newest && is_newest(hg, shard, *frame)? =>
            {
                Some(Self {
                    frames: history.iter().map(|(frame, v, _)| (*v, *frame)).collect(),
                    root: *root,
                })
            }
            _ => None,
        })
    }

    /// The first and last frame `version` can be of: one frame, unless the
    /// tree returned to its root later, which moved that root's entry.
    fn frames_of(&self, version: u64) -> (u64, u64) {
        if let Some(frame) = self.frames.get(&version) {
            return (*frame, *frame);
        }
        let before = self.frames.range(..version).next_back();
        let after = self.frames.range(version..).next();
        (
            before.map_or(0, |(_, frame)| *frame),
            after.map_or(u64::MAX, |(_, frame)| *frame),
        )
    }
}

/// Whether the root of `shard`'s tree with the greatest frame, `greatest`, is
/// the one committed last. Another shard of the application, or the same one
/// after its cursor went back, commits newer roots at lower frames. GLOBAL's
/// tree has one line of frames, and no shard's cursor.
fn is_newest(hg: &RocksHypergraphStore, shard: &ShardKey, greatest: u64) -> anyhow::Result<bool> {
    if shard.l2 == GLOBAL {
        return Ok(true);
    }
    let cursor = hg.sole_shard_cursor(&shard.l2)?;
    Ok(cursor.is_some_and(|cursor| greatest <= cursor))
}

fn refuse(set: &str, shard: &ShardKey, why: &str) -> anyhow::Error {
    let app: String = shard.l2.iter().map(|byte| format!("{byte:02x}")).collect();
    anyhow::anyhow!(
        "NOT migrated: {why} in the {set} rows of application {app}, so the state its committee \
         holds cannot be told from them. Run with --discard-worker-state on this store's path: the \
         worker keeps its frames and votes, and takes the state again when it starts, from the \
         shard's other members or an archive, one of which must still hold it"
    )
}

/// The root a tree of the worker's has with `leaves`.
fn root_of(shard: &ShardKey, leaves: Leaves) -> anyhow::Result<[u8; 32]> {
    // The root does not depend on the phase.
    Forest::in_memory().commit_shard_phase_raw(&shard.l2, Phase::VertexAdds, 0, leaves)
}

/// Fail unless the greatest version of every vertex of `set` is its newest: in
/// a store restarted between them an older blob can have the greater one. The
/// frames of the roots do not always show the restart, since a root the tree
/// returned to loses its older entry; the newest root does, since it is of the
/// blobs the worker held last. A store that may hold two shards' frames does
/// not tell which root that is.
pub(crate) fn check_adds(
    hg: &RocksHypergraphStore,
    set: &str,
    shard: &ShardKey,
) -> anyhow::Result<()> {
    let mut greatest: HashMap<Vec<u8>, (u64, Vec<u8>)> = HashMap::new();
    let mut newest = 0;
    let mut differ = false;
    hg.for_each_vertex_v2_row(set, "adds", shard, |vertex, version, blob| {
        newest = newest.max(version);
        match greatest.get_mut(vertex) {
            Some(held) => {
                differ |= held.1 != blob;
                if held.0 < version {
                    *held = (version, blob.to_vec());
                }
            }
            None => {
                greatest.insert(vertex.to_vec(), (version, blob.to_vec()));
            }
        }
    })?;
    // The last write of a vertex always has its row, so with one value there
    // is no order to know.
    if !differ {
        return Ok(());
    }
    if let Some(commits) = Commits::read(hg, set, "adds", shard, newest)? {
        let held = greatest
            .into_iter()
            .map(|(vertex, (_, blob))| (vertex, blob));
        if root_of(shard, crate::per_vertex_phase_leaves(held)?)? == commits.root {
            return Ok(());
        }
    }
    Err(refuse(
        set,
        shard,
        "the worker restarted, or changed its shard, between two values of one entry",
    ))
}

/// The size of each removed vertex of `set` when it was last removed. The
/// removal's row does not hold it; the vertex's blobs and the frames of both
/// trees do, but for a vertex both removed and written in one frame. The
/// worker's own newest root settles that, and confirms every size read from
/// versioned rows, or missing because the coin conversion deleted the blob.
/// Fails where the root does not.
pub(crate) fn removed_sizes(
    hg: &RocksHypergraphStore,
    set: &str,
    shard: &ShardKey,
) -> anyhow::Result<RemovedSizes> {
    // The version of each vertex's last removal, `None` for a row older than
    // versions.
    let mut removed: HashMap<Vec<u8>, Option<u64>> = HashMap::new();
    hg.for_each_vertex_unversioned_ordered(set, "removes", shard, |vertex, _| {
        removed.insert(vertex.to_vec(), None);
        Ok(())
    })?;
    let mut newest_removal = 0;
    hg.for_each_vertex_v2_row(set, "removes", shard, |vertex, version, _| {
        let last = removed.entry(vertex.to_vec()).or_default();
        *last = (*last).max(Some(version));
        newest_removal = newest_removal.max(version);
    })?;
    if removed.is_empty() {
        return Ok(RemovedSizes::new());
    }

    let mut sizes = RemovedSizes::new();
    hg.for_each_vertex_unversioned_ordered(set, "adds", shard, |vertex, blob| {
        if removed.contains_key(vertex) {
            sizes.insert(vertex.to_vec(), blob.len() as u64);
        }
        Ok(())
    })?;
    let mut written: HashMap<Vec<u8>, BTreeMap<u64, u64>> = HashMap::new();
    let mut newest_add = 0;
    hg.for_each_vertex_v2_row(set, "adds", shard, |vertex, version, blob| {
        newest_add = newest_add.max(version);
        if removed.get(vertex).is_some_and(Option::is_some) {
            written
                .entry(vertex.to_vec())
                .or_default()
                .insert(version, blob.len() as u64);
        }
    })?;
    let missing = removed
        .iter()
        .any(|(vertex, version)| version.is_some() && !sizes.contains_key(vertex));
    if written.is_empty() && !missing {
        return Ok(sizes);
    }

    let restarted = || {
        refuse(
            set,
            shard,
            "the worker restarted, or changed its shard, between a write and a removal",
        )
    };
    let removals =
        Commits::read(hg, set, "removes", shard, newest_removal)?.ok_or_else(restarted)?;
    let adds = if written.is_empty() {
        None
    } else {
        Some(Commits::read(hg, set, "adds", shard, newest_add)?.ok_or_else(restarted)?)
    };
    // The sizes if a write in the removal's own frame came first, and if it
    // came second.
    let mut second = sizes.clone();
    for (vertex, versions) in &written {
        let (Some(removal), Some(adds)) = (removed[vertex], adds.as_ref()) else {
            continue;
        };
        let (from, to) = removals.frames_of(removal);
        for (version, size) in versions {
            let (first, last) = adds.frames_of(*version);
            if first <= to {
                sizes.insert(vertex.clone(), *size);
            }
            if last < from {
                second.insert(vertex.clone(), *size);
            }
        }
    }
    for candidate in [sizes, second] {
        let versioned = removed
            .iter()
            .filter(|(_, version)| version.is_some())
            .map(|(vertex, _)| vertex.clone());
        if root_of(shard, removal_leaves(versioned, &candidate)?)? == removals.root {
            return Ok(candidate);
        }
    }
    Err(refuse(
        set,
        shard,
        "the sizes of the removed entries do not give the worker's last root",
    ))
}
