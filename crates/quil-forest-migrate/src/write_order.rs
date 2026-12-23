//! What the rows of a worker's store without a forest say about the order they
//! were written in. Such a worker kept its trees in memory and wrote each blob
//! at its tree's version, which began at zero again whenever the worker
//! started. A tree the other members of the shard hold depends on that order
//! twice: a vertex has its newest blob, and a removal records the size of the
//! blob it removed, whatever was written after it.

use std::collections::{BTreeMap, HashMap};

use quil_forest::{Forest, Phase};
use quil_store::RocksHypergraphStore;
use quil_types::store::ShardKey;

/// The size each removed vertex had, by vertex key.
pub(crate) type RemovedSizes = HashMap<Vec<u8>, u64>;

type Leaves = Vec<(Vec<u8>, Vec<u8>)>;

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
    /// restarted between them, or if a row up to `newest` has no commit.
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
            Some((_, last, root)) if rising && *last >= newest => Some(Self {
                frames: history.iter().map(|(frame, v, _)| (*v, *frame)).collect(),
                root: *root,
            }),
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

fn refuse(set: &str, shard: &ShardKey, why: &str) -> anyhow::Error {
    let app: String = shard.l2.iter().map(|byte| format!("{byte:02x}")).collect();
    anyhow::anyhow!(
        "NOT migrated: {why} in the {set} rows of application {app}, so the state its committee \
         holds cannot be told from them. Run with --discard-worker-state on this store's path: the \
         worker keeps its frames and votes, and takes the state again when it starts, from the \
         shard's other members or an archive, one of which must still hold it"
    )
}

/// Fail unless the greatest version of every vertex of `set` is its newest: in
/// a store restarted between them an older blob can have the greater one.
pub(crate) fn check_adds(
    hg: &RocksHypergraphStore,
    set: &str,
    shard: &ShardKey,
) -> anyhow::Result<()> {
    let mut newest = None;
    hg.for_each_vertex_v2_row(set, "adds", shard, |_, version, _| {
        newest = newest.max(Some(version));
    })?;
    let Some(newest) = newest else { return Ok(()) };
    if Commits::read(hg, set, "adds", shard, newest)?.is_some() {
        return Ok(());
    }
    let mut seen: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
    let mut differ = false;
    hg.for_each_vertex_v2_row(set, "adds", shard, |vertex, _, blob| {
        match seen.get(vertex) {
            Some(other) => differ |= other != blob,
            None => {
                seen.insert(vertex.to_vec(), blob.to_vec());
            }
        }
    })?;
    if differ {
        return Err(refuse(
            set,
            shard,
            "the worker restarted between two values of one entry",
        ));
    }
    Ok(())
}

/// The size of each removed vertex of `set` when it was last removed. The
/// removal's row does not hold it; the vertex's blobs and the frames of both
/// trees do, but for a vertex both removed and written in one frame, which the
/// worker's own newest root settles. Fails where nothing does.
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
    if written.is_empty() {
        return Ok(sizes);
    }

    let restarted = || {
        refuse(
            set,
            shard,
            "the worker restarted between a write and a removal",
        )
    };
    let removals =
        Commits::read(hg, set, "removes", shard, newest_removal)?.ok_or_else(restarted)?;
    let adds = Commits::read(hg, set, "adds", shard, newest_add)?.ok_or_else(restarted)?;
    // The sizes if a write in the removal's own frame came first, and if it
    // came second.
    let mut second = sizes.clone();
    let mut settled = true;
    for (vertex, versions) in &written {
        let Some(removal) = removed[vertex] else {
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
        settled &= sizes.get(vertex) == second.get(vertex);
    }
    if settled {
        return Ok(sizes);
    }
    for candidate in [sizes, second] {
        let versioned = removed
            .iter()
            .filter(|(_, version)| version.is_some())
            .map(|(vertex, _)| vertex.clone());
        let root = Forest::in_memory().commit_shard_phase_raw(
            &shard.l2,
            Phase::VertexRemoves,
            0,
            removal_leaves(versioned, &candidate)?,
        )?;
        if root == removals.root {
            return Ok(candidate);
        }
    }
    Err(refuse(
        set,
        shard,
        "entries were written and removed in one frame, in an order the last root does not settle",
    ))
}
