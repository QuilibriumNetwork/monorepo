//! CRDT-level prover-tree sync round-trip: a stale/empty "follower" CRDT syncs
//! the global prover shard from a "leader" CRDT and its prover root converges to
//! the leader's. This is the invariant behind the archive "prover root MISMATCH"
//! reports — a follower that syncs correctly MUST reach the source root — and it
//! had no end-to-end coverage (only the forest primitive `diff_leaves` was
//! tested, not `sync_shard_phase_from` + `compute_shard_root` together).
//!
//! The sync runs fully in-process: an [`InProcTreeReader`] calls the source
//! CRDT's `serve_forest_node` / `serve_forest_value` (the same server methods
//! the gRPC `RemoteTreeReader` wraps), so no network is involved.

use std::sync::Arc;

use jmt::storage::{LeafNode, Node, NodeKey, TreeReader};
use jmt::{KeyHash, OwnedValue, Version};

use quil_hypergraph::testing::{MemStore, StubProver};
use quil_hypergraph::{HypergraphCrdt, Location};

/// The global intrinsic (prover) shard. `compute_shard_root` uses only `l2`;
/// the forest tree-id / sync `shard_id` for this single-shard app is `l2`.
const GLOBAL_APP: [u8; 32] = [0xffu8; 32];

fn global_prover_shard() -> quil_types::store::ShardKey {
    quil_types::store::ShardKey {
        l1: [0u8; 3],
        l2: GLOBAL_APP,
    }
}

fn fresh_crdt() -> Arc<HypergraphCrdt> {
    Arc::new(HypergraphCrdt::new(
        Arc::new(MemStore::new()),
        Arc::new(StubProver),
    ))
}

/// A [`TreeReader`] over a source CRDT's forest, calling its `serve_forest_*`
/// methods directly (no gRPC). Mirrors `quil_rpc::RemoteTreeReader`.
struct InProcTreeReader {
    source: Arc<HypergraphCrdt>,
    shard_id: Vec<u8>,
    phase: usize,
}

impl quil_forest::BatchTreeReader for InProcTreeReader {}

impl TreeReader for InProcTreeReader {
    fn get_node_option(&self, node_key: &NodeKey) -> anyhow::Result<Option<Node>> {
        let key_bytes = borsh::to_vec(node_key)?;
        match self
            .source
            .serve_forest_node(&self.shard_id, self.phase, &key_bytes)
        {
            Some(b) => Ok(Some(borsh::from_slice(&b)?)),
            None => Ok(None),
        }
    }

    fn get_value_option(
        &self,
        max_version: Version,
        key_hash: KeyHash,
    ) -> anyhow::Result<Option<OwnedValue>> {
        Ok(self
            .source
            .serve_forest_value(&self.shard_id, self.phase, max_version, key_hash.0))
    }

    fn get_rightmost_leaf(&self) -> anyhow::Result<Option<(NodeKey, LeafNode)>> {
        // Merkle-diff sync never calls this (it addresses nodes explicitly).
        Ok(None)
    }
}

/// Seed `n` distinct prover-like vertices under the global app into `crdt` and
/// commit at `frame`.
fn seed_and_commit(crdt: &HypergraphCrdt, n: u8, frame: u64) {
    for i in 0..n {
        let mut data = [0u8; 32];
        data[0] = i;
        data[31] = i.wrapping_mul(11);
        crdt.add_vertex(
            &Location {
                app_address: GLOBAL_APP,
                data_address: data,
            },
            &vec![i; 48 + i as usize],
        )
        .unwrap();
    }
    crdt.commit(frame).unwrap();
}

/// Sync phase 0 (vertex-adds) of the global shard from `source` into `target`
/// and return the target's new prover root. Mirrors `forest_sync::sync_one_phase`
/// minus the blob fetch (roots are what the mismatch check compares).
fn sync_prover_phase0(target: &HypergraphCrdt, source: Arc<HypergraphCrdt>) -> Vec<u8> {
    let shard_id = GLOBAL_APP.to_vec();
    let (source_version, _root) = source
        .serve_forest_head(&shard_id, 0)
        .expect("source has a committed vertex-adds head for the prover shard");
    let reader = InProcTreeReader {
        source,
        shard_id: shard_id.clone(),
        phase: 0,
    };
    let (root, _ver, _changed) = target
        .sync_shard_phase_from(&reader, source_version, &shard_id, 0)
        .expect("sync_shard_phase_from");
    let _ = root;
    target.compute_shard_root("vertex", "adds", &global_prover_shard())
}

/// A follower that starts EMPTY converges to the leader's prover root.
#[test]
fn empty_follower_converges_to_leader_prover_root() {
    let leader = fresh_crdt();
    seed_and_commit(&leader, 10, 1);
    let leader_root = leader.compute_shard_root("vertex", "adds", &global_prover_shard());
    assert_eq!(leader_root.len(), 32);
    assert!(leader_root.iter().any(|&b| b != 0));

    let follower = fresh_crdt();
    // Sanity: the follower's prover root differs before sync.
    let before = follower.compute_shard_root("vertex", "adds", &global_prover_shard());
    assert_ne!(before, leader_root, "empty follower must differ pre-sync");

    let after = sync_prover_phase0(&follower, leader.clone());
    assert_eq!(
        after, leader_root,
        "after syncing the prover shard the follower root must equal the leader's"
    );
}

#[test]
fn atomic_subtree_chunks_preserve_siblings_and_install_readable_data() {
    use quil_forest::{bit_path_to_prefix, shard_prefix_to_filter, SubtreeSyncAnchor};
    let app = [0x71; 32];
    let bits = [false, false, true];
    let filter = shard_prefix_to_filter(&app, &bit_path_to_prefix(&bits));
    let location = |byte| Location {
        app_address: app,
        data_address: [byte; 32],
    };
    let source = fresh_crdt();
    source.set_unified_tree(true);
    for byte in [0x20, 0x30, 0x60] {
        source.add_vertex(&location(byte), &[byte; 48]).unwrap();
    }
    source.commit(1).unwrap();
    let (version, _) = source.serve_forest_head(&app, 0).unwrap();
    let root = source
        .sub_shard_commitment_for_filter("vertex", "adds", &filter)
        .try_into()
        .unwrap();
    let reader = InProcTreeReader {
        source,
        shard_id: app.to_vec(),
        phase: 0,
    };
    let target = fresh_crdt();
    target.set_unified_tree(true);
    target
        .add_vertex(&location(0xe0), b"local sibling")
        .unwrap();
    target.commit(1).unwrap();
    let mut plan = target
        .prepare_phase_sync(
            &reader,
            version,
            &app,
            0,
            &bits,
            Some(SubtreeSyncAnchor::SubtreeRoot(root)),
            None,
        )
        .unwrap();
    assert_eq!(plan.remaining().len(), 2);
    while let Some((key, _)) = plan.remaining().first() {
        let byte = key[0];
        target
            .apply_sync_chunk(&mut plan, &[vec![byte; 48]])
            .unwrap();
        assert_eq!(
            target.get_vertex_data_checked(&location(byte)).unwrap(),
            Some(vec![byte; 48])
        );
    }
    assert_eq!(target.finish_phase_sync(&plan).unwrap(), root);
    assert_eq!(
        target.get_vertex_data_checked(&location(0xe0)).unwrap(),
        Some(b"local sibling".to_vec())
    );
    assert!(target
        .get_vertex_data_checked(&location(0x60))
        .unwrap()
        .is_none());
}

/// A sync stopped between chunks (a recovery handing its turn back) leaves
/// those chunks installed and its scope marked incomplete; a sync prepared
/// afresh plans only the rest and completes the subtree.
#[test]
fn an_interrupted_sync_resumes_from_its_installed_chunks() {
    use quil_forest::{bit_path_to_prefix, shard_prefix_to_filter, SubtreeSyncAnchor};
    let app = [0x72; 32];
    let bits = [false, true];
    let filter = shard_prefix_to_filter(&app, &bit_path_to_prefix(&bits));
    let location = |byte| Location {
        app_address: app,
        data_address: [byte; 32],
    };
    let source = fresh_crdt();
    source.set_unified_tree(true);
    let bytes = [0x40, 0x48, 0x50, 0x58];
    for byte in bytes {
        source.add_vertex(&location(byte), &[byte; 48]).unwrap();
    }
    source.commit(1).unwrap();
    let (version, _) = source.serve_forest_head(&app, 0).unwrap();
    let root = source
        .sub_shard_commitment_for_filter("vertex", "adds", &filter)
        .try_into()
        .unwrap();
    let reader = InProcTreeReader {
        source,
        shard_id: app.to_vec(),
        phase: 0,
    };
    let target = fresh_crdt();
    target.set_unified_tree(true);
    let prepare = || {
        target
            .prepare_phase_sync(
                &reader,
                version,
                &app,
                0,
                &bits,
                Some(SubtreeSyncAnchor::SubtreeRoot(root)),
                None,
            )
            .unwrap()
    };
    let mut plan = prepare();
    assert_eq!(plan.remaining().len(), 4);
    assert!(plan.resumable());
    let mut installed = Vec::new();
    for _ in 0..2 {
        let byte = plan.remaining()[0].0[0];
        target
            .apply_sync_chunk(&mut plan, &[vec![byte; 48]])
            .unwrap();
        installed.push(byte);
    }
    drop(plan);
    assert!(target.sync_incomplete(&app, &bits).unwrap());
    let mut plan = prepare();
    assert!(
        plan.resumable(),
        "a sync begun on an empty scope is no repair"
    );
    assert_eq!(
        plan.remaining().len(),
        2,
        "only the leaves not yet installed are planned"
    );
    assert!(plan
        .remaining()
        .iter()
        .all(|(key, _)| !installed.contains(&key[0])));
    while let Some((key, _)) = plan.remaining().first() {
        let byte = key[0];
        target
            .apply_sync_chunk(&mut plan, &[vec![byte; 48]])
            .unwrap();
    }
    assert_eq!(target.finish_phase_sync(&plan).unwrap(), root);
    assert!(!target.sync_incomplete(&app, &bits).unwrap());
    for byte in bytes {
        assert_eq!(
            target.get_vertex_data_checked(&location(byte)).unwrap(),
            Some(vec![byte; 48])
        );
    }
}

/// A failed local GLOBAL replay can create records that never existed at the
/// authenticated source. Repair must remove them, including when JMT leaves
/// collapse to a different branch shape, and retain source values at common keys.
#[test]
fn anchored_global_sync_reconciles_local_only_records() {
    use quil_forest::SubtreeSyncAnchor;
    for phase in [0, 2] {
        let add = if phase == 0 {
            HypergraphCrdt::add_vertex
        } else {
            HypergraphCrdt::add_hyperedge
        };
        let read = if phase == 0 {
            HypergraphCrdt::get_vertex_data_checked
        } else {
            HypergraphCrdt::get_hyperedge_data_checked
        };
        for (canonical, local) in [
            (vec![0x10], vec![0x10, 0x11, 0xe0]),
            (vec![0x10, 0x11, 0x12, 0xf0], vec![0x10, 0x80]),
            (vec![0x10, 0x11, 0x12, 0xf0], vec![0x10, 0x11, 0x12, 0x80]),
            (vec![0x10], vec![0x80]),
        ] {
            for audited in [false, true] {
                let location = |key| Location {
                    app_address: GLOBAL_APP,
                    data_address: [key; 32],
                };
                let source = fresh_crdt();
                for &key in &canonical {
                    add(&source, &location(key), &[key; 48]).unwrap();
                }
                source.commit(1).unwrap();
                let (version, root) = source.serve_forest_head(&GLOBAL_APP, phase).unwrap();
                let reader = InProcTreeReader {
                    source,
                    shard_id: GLOBAL_APP.to_vec(),
                    phase,
                };
                let target = fresh_crdt();
                for &key in &local {
                    let value = if key != 0x10 && canonical.contains(&key) {
                        vec![key; 48]
                    } else {
                        b"stale local record".to_vec()
                    };
                    add(&target, &location(key), &value).unwrap();
                }
                target.commit(1).unwrap();
                if audited {
                    // The reverse diff must also work once the one-time data audit
                    // is complete and the forward diff prunes equal branches.
                    let self_reader = InProcTreeReader {
                        source: target.clone(),
                        shard_id: GLOBAL_APP.to_vec(),
                        phase,
                    };
                    let (v, r) = target.serve_forest_head(&GLOBAL_APP, phase).unwrap();
                    let mut audit = target
                        .prepare_phase_sync(
                            &self_reader,
                            v,
                            &GLOBAL_APP,
                            phase,
                            &[],
                            Some(SubtreeSyncAnchor::AppRoot(r)),
                            None,
                        )
                        .unwrap();
                    let blobs: Vec<_> = audit
                        .remaining()
                        .iter()
                        .map(|(key, _)| read(&target, &location(key[0])).unwrap().unwrap())
                        .collect();
                    target.apply_sync_chunk(&mut audit, &blobs).unwrap();
                    target.finish_phase_sync(&audit).unwrap();
                }
                let mut plan = target
                    .prepare_phase_sync(
                        &reader,
                        version,
                        &GLOBAL_APP,
                        phase,
                        &[],
                        Some(SubtreeSyncAnchor::AppRoot(root)),
                        None,
                    )
                    .unwrap();
                assert!(plan.remaining().iter().any(|(_, value)| value.is_none()));
                while let Some((key, value)) = plan.remaining().first() {
                    let blob = if value.is_some() {
                        vec![key[0]; 48]
                    } else {
                        Vec::new()
                    };
                    target.apply_sync_chunk(&mut plan, &[blob]).unwrap();
                }
                assert_eq!(target.finish_phase_sync(&plan).unwrap(), root);
                for &key in &canonical {
                    assert_eq!(read(&target, &location(key)).unwrap(), Some(vec![key; 48]));
                }
                for &key in local.iter().filter(|key| !canonical.contains(key)) {
                    assert!(read(&target, &location(key)).unwrap().is_none());
                }
                assert!(target
                    .prepare_phase_sync(
                        &reader,
                        version,
                        &GLOBAL_APP,
                        phase,
                        &[],
                        Some(SubtreeSyncAnchor::AppRoot(root)),
                        None
                    )
                    .unwrap()
                    .remaining()
                    .is_empty());
            }
        }
    }
}

/// A sync's source that records each node key asked of it.
struct Asked {
    inner: InProcTreeReader,
    nodes: std::cell::RefCell<Vec<NodeKey>>,
}

impl TreeReader for Asked {
    fn get_node_option(&self, key: &NodeKey) -> anyhow::Result<Option<Node>> {
        self.nodes.borrow_mut().push(key.clone());
        self.inner.get_node_option(key)
    }
    fn get_value_option(
        &self,
        max_version: Version,
        key: KeyHash,
    ) -> anyhow::Result<Option<OwnedValue>> {
        self.inner.get_value_option(max_version, key)
    }
    fn get_rightmost_leaf(&self) -> anyhow::Result<Option<(NodeKey, LeafNode)>> {
        self.inner.get_rightmost_leaf()
    }
}

impl quil_forest::BatchTreeReader for Asked {}

/// A follower that synced its GLOBAL tree from an archive, after which the
/// archive changed 60 of its 300 records and added 25, and the follower
/// created 15 of its own.
struct Diverged {
    source: InProcTreeReader,
    source_version: u64,
    source_root: [u8; 32],
    target: Arc<HypergraphCrdt>,
    local_only: std::collections::BTreeSet<[u8; 32]>,
}

fn diverged(seed: u64, phase: usize) -> Diverged {
    use sha3::Digest;
    let add = if phase == 0 {
        HypergraphCrdt::add_vertex
    } else {
        HypergraphCrdt::add_hyperedge
    };
    let read = if phase == 0 {
        HypergraphCrdt::get_vertex_data_checked
    } else {
        HypergraphCrdt::get_hyperedge_data_checked
    };
    // A third of the keys share their first byte, so branches are uneven.
    let key = |i: u64| -> [u8; 32] {
        let mut key: [u8; 32] =
            sha3::Sha3_256::digest([seed.to_be_bytes(), i.to_be_bytes()].concat()).into();
        if key[31].is_multiple_of(3) {
            key[0] = seed as u8;
        }
        key
    };
    let location = |data_address| Location {
        app_address: GLOBAL_APP,
        data_address,
    };
    let source = fresh_crdt();
    for i in 0..300 {
        add(&source, &location(key(i)), &[1; 48]).unwrap();
    }
    source.commit(1).unwrap();
    let (version, root) = source.serve_forest_head(&GLOBAL_APP, phase).unwrap();
    let reader = InProcTreeReader {
        source: source.clone(),
        shard_id: GLOBAL_APP.to_vec(),
        phase,
    };
    let target = fresh_crdt();
    let anchor = Some(quil_forest::SubtreeSyncAnchor::AppRoot(root));
    let mut plan = target
        .prepare_phase_sync(&reader, version, &GLOBAL_APP, phase, &[], anchor, None)
        .unwrap();
    let blobs: Vec<Vec<u8>> = plan
        .remaining()
        .iter()
        .map(|(key, _)| read(&source, &location(*key)).unwrap().unwrap())
        .collect();
    target.apply_sync_chunk(&mut plan, &blobs).unwrap();
    assert_eq!(target.finish_phase_sync(&plan).unwrap(), root);

    for i in (0..300).step_by(5).chain(300..325) {
        add(&source, &location(key(i)), &[2; 48]).unwrap();
    }
    source.commit(2).unwrap();
    let local_only: std::collections::BTreeSet<_> = (1000..1015).map(key).collect();
    for key in &local_only {
        add(&target, &location(*key), &[3; 48]).unwrap();
    }
    target.commit(2).unwrap();
    let (source_version, source_root) = source.serve_forest_head(&GLOBAL_APP, phase).unwrap();
    Diverged {
        source: reader,
        source_version,
        source_root,
        target,
        local_only,
    }
}

/// The forward and the reverse walk of a GLOBAL sync ask the archive for a
/// node once between them.
#[test]
fn a_global_sync_asks_for_no_remote_node_twice() {
    for phase in [0, 2] {
        let pair = diverged(1, phase);
        let source = Asked {
            inner: pair.source,
            nodes: Default::default(),
        };
        let anchor = quil_forest::SubtreeSyncAnchor::AppRoot(pair.source_root);
        let plan = pair
            .target
            .prepare_phase_sync(
                &source,
                pair.source_version,
                &GLOBAL_APP,
                phase,
                &[],
                Some(anchor),
                None,
            )
            .unwrap();
        let planned = plan.remaining().len();
        assert!(
            (100..300).contains(&planned),
            "premise: 60 changed, 25 added and 15 local-only keys, not a whole tree: {planned}"
        );
        let asked = source.nodes.into_inner();
        let distinct: std::collections::HashSet<_> = asked.iter().collect();
        assert_eq!(
            asked.len(),
            distinct.len(),
            "asked_once: a remote node was asked for twice"
        );
    }
}

/// A GLOBAL sync plans what two separate walks of the remote tree find: the
/// source's value at each key it holds differently, and a removal of each key
/// only the follower has.
#[test]
fn a_global_sync_plans_what_two_plain_walks_find() {
    use quil_forest::diff_leaves_under_prefix;
    for phase in [0, 2] {
        for seed in 0..8 {
            let pair = diverged(seed, phase);
            let local = InProcTreeReader {
                source: pair.target.clone(),
                shard_id: GLOBAL_APP.to_vec(),
                phase,
            };
            let (local_version, _) = pair.target.serve_forest_head(&GLOBAL_APP, phase).unwrap();
            let (source, version) = (&pair.source, pair.source_version);
            let (forward, _) =
                diff_leaves_under_prefix(source, version, &local, local_version, &[], None)
                    .unwrap();
            let (reverse, _) =
                diff_leaves_under_prefix(&local, local_version, source, version, &[], None)
                    .unwrap();
            let mut expected: std::collections::BTreeMap<[u8; 32], Option<Vec<u8>>> = forward
                .into_iter()
                .map(|(key, value)| (key.0, Some(value)))
                .collect();
            for (key, _) in reverse {
                expected.entry(key.0).or_insert(None);
            }

            let anchor = quil_forest::SubtreeSyncAnchor::AppRoot(pair.source_root);
            let plan = pair
                .target
                .prepare_phase_sync(source, version, &GLOBAL_APP, phase, &[], Some(anchor), None)
                .unwrap_or_else(|e| panic!("same_plan: phase {phase} seed {seed}: {e}"));
            assert_eq!(
                plan.remaining(),
                expected.into_iter().collect::<Vec<_>>(),
                "same_plan: phase {phase} seed {seed}"
            );
            let removed: std::collections::BTreeSet<_> = plan
                .remaining()
                .iter()
                .filter(|(_, value)| value.is_none())
                .map(|(key, _)| *key)
                .collect();
            assert_eq!(removed, pair.local_only, "phase {phase} seed {seed}");
        }
    }
}

#[test]
fn global_reconciliation_requires_a_valid_anchor_and_never_prunes_application_data() {
    use quil_forest::SubtreeSyncAnchor;
    for phase in [0, 2] {
        let add = if phase == 0 {
            HypergraphCrdt::add_vertex
        } else {
            HypergraphCrdt::add_hyperedge
        };
        let read = if phase == 0 {
            HypergraphCrdt::get_vertex_data_checked
        } else {
            HypergraphCrdt::get_hyperedge_data_checked
        };
        for app in [GLOBAL_APP, [0x71; 32]] {
            let location = |key| Location {
                app_address: app,
                data_address: [key; 32],
            };
            let source = fresh_crdt();
            add(&source, &location(1), b"canonical").unwrap();
            source.commit(1).unwrap();
            let (version, root) = source.serve_forest_head(&app, phase).unwrap();
            let reader = InProcTreeReader {
                source,
                shard_id: app.to_vec(),
                phase,
            };
            let target = fresh_crdt();
            add(&target, &location(2), b"local only").unwrap();
            target.commit(1).unwrap();
            let before = target.serve_forest_head(&app, phase);
            let mut wrong = root;
            wrong[0] ^= 1;
            assert!(target
                .prepare_phase_sync(
                    &reader,
                    version,
                    &app,
                    phase,
                    &[],
                    Some(SubtreeSyncAnchor::AppRoot(wrong)),
                    None
                )
                .is_err());
            assert!(target
                .prepare_phase_sync(&reader, version, &app, phase, &[], None, None)
                .is_err());
            if app != GLOBAL_APP {
                assert!(target
                    .prepare_phase_sync(
                        &reader,
                        version,
                        &app,
                        phase,
                        &[],
                        Some(SubtreeSyncAnchor::AppRoot(root)),
                        None
                    )
                    .is_err());
            }
            assert_eq!(target.serve_forest_head(&app, phase), before);
            assert_eq!(
                read(&target, &location(2)).unwrap(),
                Some(b"local only".to_vec())
            );
            assert!(read(&target, &location(1)).unwrap().is_none());
        }
    }
}

/// A follower that is STALE (holds an older subset) converges after sync — the
/// Merkle diff carries only the missing/changed leaves and reaches the leader root.
#[test]
fn stale_follower_converges_to_leader_prover_root() {
    // Follower first: 4 vertices committed.
    let follower = fresh_crdt();
    seed_and_commit(&follower, 4, 1);
    let stale_root = follower.compute_shard_root("vertex", "adds", &global_prover_shard());

    // Leader: the same 4 PLUS 6 more (superset), committed.
    let leader = fresh_crdt();
    seed_and_commit(&leader, 10, 1);
    let leader_root = leader.compute_shard_root("vertex", "adds", &global_prover_shard());
    assert_ne!(
        stale_root, leader_root,
        "stale subset must differ from the leader"
    );

    let after = sync_prover_phase0(&follower, leader.clone());
    assert_eq!(
        after, leader_root,
        "stale follower converges to the leader prover root"
    );
}

/// Unified: a follower syncs a SPLIT app committed in UNIFIED mode as
/// ONE tree (shard_id = app `l2`, not 64 sub-shard trees) and converges to the
/// leader's app-phase root — the single-tree sync path the dispatch now routes
/// unified apps to (`prover_tree_syncer_prod::sync_shard_tree`).
#[test]
fn unified_split_app_follower_converges_via_single_tree_sync() {
    let app = *b"quil-app-address-0123456789abcd!";
    let sk = quil_types::store::ShardKey {
        l1: [0u8; 3],
        l2: app,
    };

    // Seed a 64-way split app in UNIFIED mode: all vertices land in ONE tree
    // keyed by the app address, spread (by top-6-bits) across logical sub-shards.
    let seed = |crdt: &HypergraphCrdt, n: u8| {
        crdt.set_shard_partition(app, 1); // 64-way
        crdt.set_unified_tree(true);
        for i in 0..n {
            let mut data = [0u8; 32];
            data[0] = i.wrapping_mul(4); // top-6-bits vary → different logical shards
            data[31] = i;
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: data,
                },
                &vec![i; 40 + i as usize],
            )
            .unwrap();
        }
        crdt.commit(1).unwrap();
    };

    let leader = fresh_crdt();
    seed(&leader, 12);
    let leader_root = leader.compute_shard_root("vertex", "adds", &sk);
    assert_eq!(leader_root.len(), 32);
    assert!(leader_root.iter().any(|&b| b != 0));

    let follower = fresh_crdt();
    follower.set_shard_partition(app, 1);
    follower.set_unified_tree(true);
    let before = follower.compute_shard_root("vertex", "adds", &sk);
    assert_ne!(
        before, leader_root,
        "empty unified follower differs pre-sync"
    );

    // Sync the ONE app tree (shard_id = app l2), phase 0 — no per-sub-shard heads.
    let shard_id = app.to_vec();
    let (v_s, _r) = leader
        .serve_forest_head(&shard_id, 0)
        .expect("leader has a committed app-tree head");
    let reader = InProcTreeReader {
        source: leader.clone(),
        shard_id: shard_id.clone(),
        phase: 0,
    };
    follower
        .sync_shard_phase_from(&reader, v_s, &shard_id, 0)
        .expect("sync_shard_phase_from");
    let after = follower.compute_shard_root("vertex", "adds", &sk);
    assert_eq!(
        after, leader_root,
        "unified split-app follower converges to the leader app root via single-tree sync"
    );
}

/// Shard-prover SUBTREE-RANGE sync: a follower covering ONLY shard X
/// pulls just X's subtree from the leader's app tree — NOT shards Y or the far
/// shard — authenticated against the leader's app root, and its local shard
/// commitment matches the leader's. This is what lets a shard prover store only
/// its shard yet stay consensus-consistent.
#[test]
fn shard_prover_pulls_only_its_subtree() {
    use quil_types::store::ShardKey;

    let app = *b"quil-app-address-0123456789abcd!";
    let sk = ShardKey {
        l1: [0u8; 3],
        l2: app,
    };
    // Vertices in shard X (prefix [0], top-6-bits 0), shard Y (prefix [1]), + far.
    let vx = Location {
        app_address: app,
        data_address: [0x00u8; 32],
    };
    let vy = Location {
        app_address: app,
        data_address: [0x04u8; 32],
    };
    let vfar = Location {
        app_address: app,
        data_address: [0x80u8; 32],
    };

    // LEADER: full unified app tree.
    let leader = fresh_crdt();
    leader.set_shard_partition(app, 1);
    leader.set_unified_tree(true);
    leader.add_vertex(&vx, b"x-data").unwrap();
    leader.add_vertex(&vy, b"y-data").unwrap();
    leader.add_vertex(&vfar, b"far-data").unwrap();
    leader.commit(1).unwrap();
    let leader_app_root = leader.compute_shard_root("vertex", "adds", &sk);
    let leader_x_commit = leader.sub_shard_commitment("vertex", "adds", &sk, &[0u32]);
    assert_eq!(leader_app_root.len(), 32);
    let pinned = <[u8; 32]>::try_from(leader_app_root.as_slice()).unwrap();

    // FOLLOWER covering shard X only: EMPTY unified app tree.
    let follower = fresh_crdt();
    follower.set_shard_partition(app, 1);
    follower.set_unified_tree(true);
    let bits_x = follower.canonical_bits_for_prefix(&app, &[0u32]);

    // Sync ONLY shard X's subtree (phase 0), pinned to the leader's app root.
    let shard_id = app.to_vec();
    let (v_s, _r) = leader
        .serve_forest_head(&shard_id, 0)
        .expect("leader app-tree head");
    let reader = InProcTreeReader {
        source: leader.clone(),
        shard_id: shard_id.clone(),
        phase: 0,
    };
    let (subtree_root, _ver, changed) = follower
        .sync_shard_subtree_phase_from(
            &reader,
            v_s,
            &app,
            0,
            &bits_x,
            Some(quil_forest::SubtreeSyncAnchor::AppRoot(pinned)),
        )
        .expect("subtree sync");

    // Subtree-scoping: ONLY shard X's leaves transferred (byte0 in 0x00..0x03) —
    // no shard Y (0x04..) and no far shard (0x80). (Blobs are fetched separately
    // via `fetch_changed_blobs` in the wired path; here we assert on the forest.)
    assert!(!changed.is_empty(), "shard X leaves transferred");
    for (k, _) in &changed {
        assert!(
            k[0] < 0x04,
            "only shard X leaves transfer, got byte0 {:#x}",
            k[0]
        );
    }

    // The follower's local shard-X commitment equals the leader's (composes to
    // the app root) and equals the authenticated subtree root returned by sync.
    let follower_x_commit = follower.sub_shard_commitment("vertex", "adds", &sk, &[0u32]);
    assert_eq!(
        follower_x_commit, leader_x_commit,
        "shard X commitment matches leader"
    );
    assert_eq!(
        follower_x_commit.as_slice(),
        subtree_root.as_slice(),
        "== authenticated subtree root"
    );

    // Shard Y was NOT pulled → the follower's Y subtree is still empty, while the
    // leader's is populated. Concretely proves the sync did not fetch the whole app.
    let follower_y_commit = follower.sub_shard_commitment("vertex", "adds", &sk, &[1u32]);
    let leader_y_commit = leader.sub_shard_commitment("vertex", "adds", &sk, &[1u32]);
    assert_eq!(
        follower_y_commit,
        vec![0u8; 32],
        "follower shard Y stays empty (not pulled)"
    );
    assert_ne!(
        leader_y_commit,
        vec![0u8; 32],
        "leader shard Y is populated"
    );
}

/// SPIKE: a worker holding ONLY its covered
/// subtree reproduces the correct SUBTREE commitment, but NOT the whole-app
/// AGGREGATE root — the un-held sibling subtrees read as empty.
/// `app_engine` publishes the per-shard `state_root` as `compute_shard_root(app)`
/// (the whole-app aggregate over ALL sub-shards), which a subtree-only worker
/// canNOT reproduce. So the sharded unified design requires the per-shard
/// `state_root` to become the SUBTREE root (`sub_shard_commitment` /
/// `app_subtree_root(bit_path)`), bound to the app root via the co-path — not
/// the aggregate. Wiring the unified flip into workers is necessary but NOT
/// sufficient without this state_root semantic change.
#[test]
fn partial_worker_reproduces_subtree_root_but_not_app_aggregate() {
    use quil_types::store::ShardKey;
    let app = *b"quil-app-address-0123456789abcd!";
    let sk = ShardKey {
        l1: [0u8; 3],
        l2: app,
    };
    let vx = Location {
        app_address: app,
        data_address: [0x00u8; 32],
    };
    let vy = Location {
        app_address: app,
        data_address: [0x04u8; 32],
    };

    // Leader: full unified app tree, data in shard X ([0]) and Y ([1]).
    let leader = fresh_crdt();
    leader.set_shard_partition(app, 1);
    leader.set_unified_tree(true);
    leader.add_vertex(&vx, b"x-data").unwrap();
    leader.add_vertex(&vy, b"y-data").unwrap();
    leader.commit(1).unwrap();
    let leader_app_root = leader.compute_shard_root("vertex", "adds", &sk);
    let leader_x_commit = leader.sub_shard_commitment("vertex", "adds", &sk, &[0u32]);
    let pinned = <[u8; 32]>::try_from(leader_app_root.as_slice()).unwrap();

    // Follower covers shard X only; sync ONLY X's subtree.
    let follower = fresh_crdt();
    follower.set_shard_partition(app, 1);
    follower.set_unified_tree(true);
    let bits_x = follower.canonical_bits_for_prefix(&app, &[0u32]);
    let shard_id = app.to_vec();
    let (v_s, _r) = leader.serve_forest_head(&shard_id, 0).unwrap();
    let reader = InProcTreeReader {
        source: leader.clone(),
        shard_id: shard_id.clone(),
        phase: 0,
    };
    follower
        .sync_shard_subtree_phase_from(
            &reader,
            v_s,
            &app,
            0,
            &bits_x,
            Some(quil_forest::SubtreeSyncAnchor::AppRoot(pinned)),
        )
        .unwrap();

    // (1) The SUBTREE commitment reproduces exactly on partial storage.
    let follower_x_commit = follower.sub_shard_commitment("vertex", "adds", &sk, &[0u32]);
    assert_eq!(
        follower_x_commit, leader_x_commit,
        "subtree root reproduces on partial storage"
    );

    // (2) The WHOLE-APP AGGREGATE does NOT — shard Y is un-held (empty) here.
    let follower_app_root = follower.compute_shard_root("vertex", "adds", &sk);
    assert_ne!(
        follower_app_root, leader_app_root,
        "partial worker CANNOT reproduce compute_shard_root(app) — the per-shard \
         state_root must be the SUBTREE root, not the whole-app aggregate"
    );
}

/// (A) producer/verifier symmetry: a subtree-only worker reproduces the exact
/// per-shard `state_root` (`sub_shard_commitment_for_filter`) that a full-holder
/// leader commits — from PARTIAL storage — and it differs from the whole-app
/// aggregate. This is what makes the sharded `state_root` (A) sound.
#[test]
fn sub_shard_commitment_for_filter_matches_leader_from_partial_storage() {
    use quil_types::store::ShardKey;
    let app = *b"quil-app-address-0123456789abcd!";
    let sk = ShardKey {
        l1: [0u8; 3],
        l2: app,
    };
    let vx = Location {
        app_address: app,
        data_address: [0x00u8; 32],
    };
    let vy = Location {
        app_address: app,
        data_address: [0x04u8; 32],
    };

    let leader = fresh_crdt();
    leader.set_shard_partition(app, 1); // 64-way; shard X = prefix [0]
    leader.set_unified_tree(true);
    leader.add_vertex(&vx, b"x-data").unwrap();
    leader.add_vertex(&vy, b"y-data").unwrap();
    leader.commit(1).unwrap();

    // Wire filter for shard X (prefix [0]) = app ‖ 0x00 (byte-suffix encoding).
    let filter_x = {
        let mut f = app.to_vec();
        f.push(0x00);
        f
    };
    let leader_app = leader.compute_shard_root("vertex", "adds", &sk);
    let leader_x = leader.sub_shard_commitment_for_filter("vertex", "adds", &filter_x);
    assert_eq!(leader_x.len(), 32);
    assert_ne!(
        leader_x, leader_app,
        "per-shard state_root (subtree) differs from the whole-app aggregate on a split app"
    );

    // Follower covers X only; sync just X's subtree.
    let follower = fresh_crdt();
    follower.set_shard_partition(app, 1);
    follower.set_unified_tree(true);
    let bits_x = follower.canonical_bits_for_prefix(&app, &[0u32]);
    let shard_id = app.to_vec();
    let (v_s, _r) = leader.serve_forest_head(&shard_id, 0).unwrap();
    let pinned = <[u8; 32]>::try_from(leader_app.as_slice()).unwrap();
    let reader = InProcTreeReader {
        source: leader.clone(),
        shard_id: shard_id.clone(),
        phase: 0,
    };
    follower
        .sync_shard_subtree_phase_from(
            &reader,
            v_s,
            &app,
            0,
            &bits_x,
            Some(quil_forest::SubtreeSyncAnchor::AppRoot(pinned)),
        )
        .unwrap();

    // The subtree-only follower computes the SAME per-shard state_root.
    let follower_x = follower.sub_shard_commitment_for_filter("vertex", "adds", &filter_x);
    assert_eq!(
        follower_x, leader_x,
        "subtree-only worker reproduces the leader's per-shard state_root from partial storage"
    );
    // Its proposal finds every node on the path to the shard.
    let roots = follower.proposal_state_roots(&filter_x);
    assert_eq!(roots.expect("SYNCED-SUBTREE")[0], leader_x);
}

/// (A) unsplit app is a no-op: the bare-app filter's subtree root IS the app
/// root, so switching producer/verifier to `sub_shard_commitment_for_filter`
/// changes nothing for an unsplit app (or any app before its first split).
#[test]
fn sub_shard_commitment_for_filter_unsplit_app_is_app_root() {
    use quil_types::store::ShardKey;
    let app = *b"quil-app-address-0123456789abcd!";
    let sk = ShardKey {
        l1: [0u8; 3],
        l2: app,
    };
    let crdt = fresh_crdt();
    crdt.set_unified_tree(true); // single-shard (no partition) → empty prefix
    let v = Location {
        app_address: app,
        data_address: [0x11u8; 32],
    };
    crdt.add_vertex(&v, b"data").unwrap();
    crdt.commit(1).unwrap();

    let filter_bare = app.to_vec(); // unsplit: bare 32-byte app filter
    let sub = crdt.sub_shard_commitment_for_filter("vertex", "adds", &filter_bare);
    let agg = crdt.compute_shard_root("vertex", "adds", &sk);
    assert_eq!(
        sub, agg,
        "unsplit app: subtree root == whole-app aggregate (no-op)"
    );
    assert_eq!(sub.len(), 32);
}

/// Resolve the actual shard-header commitment after the archive advances this
/// shard and its sibling, then recover only the shard at the cited version.
#[test]
fn unified_shard_sync_uses_the_header_subtree_at_its_retained_version() {
    use quil_forest::{bit_path_to_prefix, shard_prefix_to_filter, SubtreeSyncAnchor};
    for depth in [1, 4, 5, 6, 9] {
        let app = [0x51; 32];
        let bits = vec![false; depth];
        let filter = shard_prefix_to_filter(&app, &bit_path_to_prefix(&bits));
        let archive = fresh_crdt();
        archive.set_unified_tree(true);
        // The encoded path is meaningful even before grid metadata arrives.
        for (first, tag) in [(0u8, 1u8), (0, 2), (0x80, 3)] {
            let mut address = [0; 32];
            address[0] = first;
            address[31] = tag;
            archive
                .add_vertex(
                    &Location {
                        app_address: app,
                        data_address: address,
                    },
                    &[tag; 32],
                )
                .unwrap();
        }
        archive.commit(1).unwrap();
        let header_root: [u8; 32] = archive
            .sub_shard_commitment_for_filter("vertex", "adds", &filter)
            .try_into()
            .unwrap();
        let (version, app_root) = archive.serve_forest_head(&app, 0).unwrap();
        assert_ne!(
            header_root, app_root,
            "a shard header does not carry the app root"
        );
        let mut newer = [0; 32];
        newer[31] = 4;
        archive
            .add_vertex(
                &Location {
                    app_address: app,
                    data_address: newer,
                },
                b"newer shard state",
            )
            .unwrap();
        archive
            .add_vertex(
                &Location {
                    app_address: app,
                    data_address: [0x80; 32],
                },
                b"newer sibling",
            )
            .unwrap();
        archive.commit(2).unwrap();
        let (resolved, _) = archive
            .resolve_root(&filter, 0, header_root)
            .expect("retained shard root");
        assert_eq!(resolved, version);

        let worker = fresh_crdt();
        worker.set_unified_tree(true);
        assert_eq!(
            worker.canonical_bits_for_filter(&filter),
            Some(bits.clone())
        );
        let reader = InProcTreeReader {
            source: archive.clone(),
            shard_id: app.to_vec(),
            phase: 0,
        };
        assert!(
            worker
                .sync_shard_subtree_phase_from(
                    &reader,
                    resolved,
                    &app,
                    0,
                    &bits,
                    Some(SubtreeSyncAnchor::AppRoot(header_root)),
                )
                .is_err(),
            "the former app-root interpretation must fail on this fixture"
        );
        let (got, _, changed) = worker
            .sync_shard_subtree_phase_from(
                &reader,
                resolved,
                &app,
                0,
                &bits,
                Some(SubtreeSyncAnchor::SubtreeRoot(header_root)),
            )
            .unwrap();
        assert_eq!(got, header_root);
        assert_eq!(
            changed.len(),
            2,
            "only this shard at the cited version transfers"
        );
        assert_eq!(
            worker.sub_shard_commitment_for_filter("vertex", "adds", &filter),
            header_root
        );
        let before = worker.serve_forest_head(&app, 0);
        let mut wrong = header_root;
        wrong[0] ^= 1;
        assert!(worker
            .sync_shard_subtree_phase_from(
                &reader,
                resolved,
                &app,
                0,
                &bits,
                Some(SubtreeSyncAnchor::SubtreeRoot(wrong)),
            )
            .is_err());
        assert_eq!(
            worker.serve_forest_head(&app, 0),
            before,
            "bad anchor must not write state"
        );
        assert!(archive.resolve_root(&filter, 0, wrong).is_none());

        let ahead = fresh_crdt();
        ahead.set_unified_tree(true);
        let mut extra = [0; 32];
        extra[31] = 99;
        ahead
            .add_vertex(
                &Location {
                    app_address: app,
                    data_address: extra,
                },
                b"extra local leaf",
            )
            .unwrap();
        ahead.commit(1).unwrap();
        let before = ahead.serve_forest_head(&app, 0);
        assert!(
            ahead
                .sync_shard_subtree_phase_from(
                    &reader,
                    resolved,
                    &app,
                    0,
                    &bits,
                    Some(SubtreeSyncAnchor::SubtreeRoot(header_root)),
                )
                .is_err(),
            "an incompatible local tree must not be merged and published"
        );
        assert_eq!(
            ahead.serve_forest_head(&app, 0),
            before,
            "failed reconstruction leaves the prior tree intact"
        );
    }
}

/// An indexed shard root is served in full after more changes of the shard's
/// subtree than a lookup searches; one that was not indexed is unavailable.
#[test]
fn an_indexed_shard_root_syncs_after_more_changes_than_a_lookup_searches() {
    use quil_forest::{bit_path_to_prefix, shard_prefix_to_filter, SubtreeSyncAnchor};
    let app = [0x52; 32];
    let bits = [false];
    let filter = shard_prefix_to_filter(&app, &bit_path_to_prefix(&bits));
    // A real store: the in-memory one keeps no root index.
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let archive = Arc::new(HypergraphCrdt::new(
        Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
        Arc::new(StubProver),
    ));
    archive.set_forest(quil_forest::Forest::with_namespace(
        db.inner(),
        quil_store::FOREST_NAMESPACE,
    ));
    archive.set_unified_tree(true);
    let write = |tag: u64, frame: u64| {
        let mut data_address = [0; 32];
        data_address[24..].copy_from_slice(&tag.to_be_bytes());
        let location = Location {
            app_address: app,
            data_address,
        };
        archive.add_vertex(&location, &tag.to_be_bytes()).unwrap();
        archive.commit(frame).unwrap();
        let root: [u8; 32] = archive
            .sub_shard_commitment_for_filter("vertex", "adds", &filter)
            .try_into()
            .unwrap();
        root
    };
    write(1, 1);
    let sealed = write(2, 2);
    let unindexed = write(3, 3);
    let index = |root: [u8; 32]| {
        let shard = quil_hypergraph::SealedShard {
            filter: filter.clone(),
            generation: 1,
            sealed_frame: 2,
            recorded_at: 2,
            roots: [root, [0; 32], [0; 32], [0; 32]],
        };
        let settled = archive.settle_sealed_shards(b"test/owed", 1, &[], &[shard], &[]);
        settled.unwrap().indexed.remove(0).unwrap()
    };
    let first = index(sealed);
    assert_eq!((first.added, first.missing), (1, vec![]));
    let again = index(sealed);
    assert_eq!((again.added, again.missing), (0, vec![]), "written once");
    let unknown = index([7; 32]);
    assert_eq!((unknown.added, unknown.missing), (0, vec![0]));
    for change in 0..=720 {
        write(100 + change, 10 + change);
    }
    assert!(archive.resolve_root(&filter, 0, unindexed).is_none());

    let (version, _) = archive
        .resolve_root(&filter, 0, sealed)
        .expect("the indexed root");
    let member = fresh_crdt();
    member.set_unified_tree(true);
    let reader = InProcTreeReader {
        source: archive.clone(),
        shard_id: app.to_vec(),
        phase: 0,
    };
    let (got, _, changed) = member
        .sync_shard_subtree_phase_from(
            &reader,
            version,
            &app,
            0,
            &bits,
            Some(SubtreeSyncAnchor::SubtreeRoot(sealed)),
        )
        .unwrap();
    assert_eq!(got, sealed);
    assert_eq!(changed.len(), 2, "exactly the sealed records");
}

/// Re-syncing an already-converged follower is a no-op: the root is unchanged
/// (the diff is empty). Guards against a re-sync perturbing an in-sync node —
/// which would manifest as a node that oscillates in/out of "mismatch".
#[test]
fn resync_when_already_converged_is_stable() {
    let leader = fresh_crdt();
    seed_and_commit(&leader, 8, 1);
    let leader_root = leader.compute_shard_root("vertex", "adds", &global_prover_shard());

    let follower = fresh_crdt();
    let first = sync_prover_phase0(&follower, leader.clone());
    assert_eq!(first, leader_root, "first sync converges");

    let second = sync_prover_phase0(&follower, leader.clone());
    assert_eq!(
        second, leader_root,
        "re-sync of a converged follower leaves the root unchanged"
    );
}

/// Legacy sync could publish the complete tree before downloading its blobs.
/// Equal roots must therefore trigger a data audit until every leaf is readable.
#[test]
fn matching_legacy_roots_repair_missing_empty_and_stale_blobs() {
    use quil_forest::SubtreeSyncAnchor;
    use quil_types::store::HypergraphStore;

    for phase in [0, 2] {
        let add = if phase == 0 {
            HypergraphCrdt::add_vertex
        } else {
            HypergraphCrdt::add_hyperedge
        };
        let read = if phase == 0 {
            HypergraphCrdt::get_vertex_data_checked
        } else {
            HypergraphCrdt::get_hyperedge_data_checked
        };
        let set = if phase == 0 { "vertex" } else { "hyperedge" };
        for bad_blob in [None, Some(Vec::new()), Some(b"stale payload".to_vec())] {
            let location = |key| Location {
                app_address: GLOBAL_APP,
                data_address: [key; 32],
            };
            let source = fresh_crdt();
            for key in 1..=3 {
                add(&source, &location(key), &[key; 48]).unwrap();
            }
            source.commit(1).unwrap();
            let (source_version, root) = source.serve_forest_head(&GLOBAL_APP, phase).unwrap();
            let reader = InProcTreeReader {
                source,
                shard_id: GLOBAL_APP.to_vec(),
                phase,
            };
            let store = Arc::new(MemStore::new());
            let target = HypergraphCrdt::new(store.clone(), Arc::new(StubProver));
            let (_, local_version, _) = target
                .sync_shard_phase_from(&reader, source_version, &GLOBAL_APP, phase)
                .unwrap();
            assert_eq!(
                target
                    .current_forest_phase_root(&GLOBAL_APP, phase)
                    .unwrap(),
                root
            );
            assert!(!target.sync_data_ready(&GLOBAL_APP, phase, &[]).unwrap());
            if let Some(blob) = bad_blob {
                let shard = quil_types::store::ShardKey {
                    l1: quil_hypergraph::addressing::get_bloom_filter_indices(&GLOBAL_APP, 256, 3),
                    l2: GLOBAL_APP,
                };
                let txn = store.new_transaction(false).unwrap();
                for key in 1..=3 {
                    store
                        .save_vertex_underlying_versioned(
                            txn.as_ref(),
                            set,
                            "adds",
                            &shard,
                            &location(key).to_id(),
                            &blob,
                            local_version,
                        )
                        .unwrap();
                }
                txn.commit().unwrap();
            }
            for key in 1..=3 {
                assert_ne!(read(&target, &location(key)).unwrap(), Some(vec![key; 48]));
            }
            let mut plan = target
                .prepare_phase_sync(
                    &reader,
                    source_version,
                    &GLOBAL_APP,
                    phase,
                    &[],
                    Some(SubtreeSyncAnchor::AppRoot(root)),
                    None,
                )
                .unwrap();
            assert_eq!(
                plan.remaining().len(),
                3,
                "equal roots must not hide legacy blob holes"
            );

            // A peer's unbound bytes must neither change the head nor mark the
            // audit complete. A later valid response can resume the same plan.
            let before = target.serve_forest_head(&GLOBAL_APP, phase);
            assert!(target
                .apply_sync_chunk(&mut plan, &[b"wrong peer data".to_vec()])
                .is_err());
            assert_eq!(target.serve_forest_head(&GLOBAL_APP, phase), before);
            assert_eq!(plan.remaining().len(), 3);
            assert!(!target.sync_data_ready(&GLOBAL_APP, phase, &[]).unwrap());
            while let Some((key, _)) = plan.remaining().first() {
                let byte = key[0];
                target
                    .apply_sync_chunk(&mut plan, &[vec![byte; 48]])
                    .unwrap();
                assert_eq!(
                    read(&target, &location(byte)).unwrap(),
                    Some(vec![byte; 48])
                );
                assert_eq!(
                    target.sync_data_ready(&GLOBAL_APP, phase, &[]).unwrap(),
                    plan.remaining().is_empty()
                );
                assert_eq!(
                    target
                        .current_forest_phase_root(&GLOBAL_APP, phase)
                        .unwrap(),
                    root
                );
            }
            assert_eq!(target.finish_phase_sync(&plan).unwrap(), root);
            for key in 1..=3 {
                assert_eq!(read(&target, &location(key)).unwrap(), Some(vec![key; 48]));
            }
            let before = target.serve_forest_head(&GLOBAL_APP, phase);
            let repeat = target
                .prepare_phase_sync(
                    &reader,
                    source_version,
                    &GLOBAL_APP,
                    phase,
                    &[],
                    Some(SubtreeSyncAnchor::AppRoot(root)),
                    None,
                )
                .unwrap();
            assert!(
                repeat.remaining().is_empty(),
                "a completed audit must not redownload unchanged leaves"
            );
            assert_eq!(target.finish_phase_sync(&repeat).unwrap(), root);
            assert_eq!(target.serve_forest_head(&GLOBAL_APP, phase), before);
        }
    }
}

/// A local commit landing mid-download rebases the sync instead of throwing
/// the download away: a key the commit created is removed again (GLOBAL), a
/// key it changed outside the plan goes back to the certified value, and a
/// planned key it overwrote after installation is installed again.
#[test]
fn a_local_commit_mid_download_rebases_the_sync() {
    use quil_forest::SubtreeSyncAnchor;
    use quil_hypergraph::crdt::sync_phase_advanced;
    let location = |key| Location {
        app_address: GLOBAL_APP,
        data_address: [key; 32],
    };
    let source = fresh_crdt();
    for key in [0x10u8, 0x20, 0x30, 0x40] {
        source.add_vertex(&location(key), &[key; 48]).unwrap();
    }
    source.commit(5).unwrap();
    let (version, root) = source.serve_forest_head(&GLOBAL_APP, 0).unwrap();
    let reader = InProcTreeReader {
        source,
        shard_id: GLOBAL_APP.to_vec(),
        phase: 0,
    };

    let target = fresh_crdt();
    // 0x10 and 0x40 already match; 0x20 and 0x30 must transfer.
    target.add_vertex(&location(0x10), &[0x10; 48]).unwrap();
    target.add_vertex(&location(0x40), &[0x40; 48]).unwrap();
    target.commit(1).unwrap();
    // The one-time data audit of existing local state, so the sync below
    // plans only what differs.
    {
        let self_reader = InProcTreeReader {
            source: target.clone(),
            shard_id: GLOBAL_APP.to_vec(),
            phase: 0,
        };
        let (v, r) = target.serve_forest_head(&GLOBAL_APP, 0).unwrap();
        let mut audit = target
            .prepare_phase_sync(
                &self_reader,
                v,
                &GLOBAL_APP,
                0,
                &[],
                Some(SubtreeSyncAnchor::AppRoot(r)),
                None,
            )
            .unwrap();
        let blobs: Vec<_> = audit
            .remaining()
            .iter()
            .map(|(key, _)| {
                target
                    .get_vertex_data_checked(&location(key[0]))
                    .unwrap()
                    .unwrap()
            })
            .collect();
        target.apply_sync_chunk(&mut audit, &blobs).unwrap();
        target.finish_phase_sync(&audit).unwrap();
    }
    let mut plan = target
        .prepare_phase_sync(
            &reader,
            version,
            &GLOBAL_APP,
            0,
            &[],
            Some(SubtreeSyncAnchor::AppRoot(root)),
            None,
        )
        .unwrap();
    assert_eq!(plan.remaining().len(), 2);
    target
        .apply_sync_chunk(&mut plan, &[vec![0x20; 48]])
        .unwrap();

    // The node commits frames of its own while the rest downloads: it
    // overwrites the installed 0x20, changes the unplanned 0x40 and creates 0x50.
    target
        .add_vertex(&location(0x20), b"local frame write")
        .unwrap();
    target
        .add_vertex(&location(0x40), b"local frame write")
        .unwrap();
    target
        .add_vertex(&location(0x50), b"local frame write")
        .unwrap();
    target.commit(2).unwrap();
    let advanced = target
        .apply_sync_chunk(&mut plan, &[vec![0x30; 48]])
        .unwrap_err();
    assert!(sync_phase_advanced(&advanced), "{advanced}");

    let left = target.rebase_phase_sync(&mut plan).unwrap();
    assert_eq!(left, 4, "0x20 again, 0x30, 0x40 back, 0x50 removed");
    while let Some((key, value)) = plan.remaining().first() {
        let blob = if value.is_some() {
            vec![key[0]; 48]
        } else {
            Vec::new()
        };
        target.apply_sync_chunk(&mut plan, &[blob]).unwrap();
    }
    assert_eq!(target.finish_phase_sync(&plan).unwrap(), root);
    for key in [0x10u8, 0x20, 0x30, 0x40] {
        assert_eq!(
            target.get_vertex_data_checked(&location(key)).unwrap(),
            Some(vec![key; 48])
        );
    }
    assert!(target
        .get_vertex_data_checked(&location(0x50))
        .unwrap()
        .is_none());
}

/// A frame of an application that materializes under a sync of it keeps its
/// writes, a leaf it created and a value it changed, whether or not the sync
/// removes leaves its source lacks: the rebase is refused with the store as
/// the frame left it.
#[test]
fn a_sync_never_undoes_a_frame_of_its_application() {
    use quil_forest::SubtreeSyncAnchor;
    use quil_hypergraph::crdt::sync_phase_advanced;
    let app = [0x72; 32];
    let location = |key| Location {
        app_address: app,
        data_address: [key; 32],
    };
    let source = fresh_crdt();
    source.set_unified_tree(true);
    for key in [0x10u8, 0x20, 0x30] {
        source.add_vertex(&location(key), &[key; 48]).unwrap();
    }
    source.commit(5).unwrap();
    let (version, root) = source.serve_forest_head(&app, 0).unwrap();
    let reader = InProcTreeReader {
        source,
        shard_id: app.to_vec(),
        phase: 0,
    };
    let pinned = [root.to_vec(), vec![0; 32], vec![0; 32], vec![0; 32]];
    for removes in [true, false] {
        let target = fresh_crdt();
        target.set_unified_tree(true);
        target.add_vertex(&location(0x10), &[0x10; 48]).unwrap();
        if removes {
            target.add_vertex(&location(0x40), &[0x40; 48]).unwrap();
        }
        target.commit(1).unwrap();
        let mut plan = target
            .prepare_phase_sync(
                &reader,
                version,
                &app,
                0,
                &[],
                Some(SubtreeSyncAnchor::AppRoot(root)),
                removes.then_some(&pinned[..]),
            )
            .unwrap();
        // The frame changes a leaf that matched the source, and creates one.
        target.add_vertex(&location(0x10), b"frame").unwrap();
        if removes {
            target.add_vertex(&location(0x60), b"frame").unwrap();
        }
        target.commit(2).unwrap();
        let certified = target.current_forest_phase_root(&app, 0).unwrap();

        // The sync as its caller runs it: rebased when the tree advanced.
        let mut refused = None;
        while let Some((key, value)) = plan.remaining().first() {
            let blob = value.as_ref().map_or(Vec::new(), |_| vec![key[0]; 48]);
            match target.apply_sync_chunk(&mut plan, &[blob]) {
                Ok(()) => {}
                Err(e) if sync_phase_advanced(&e) => {
                    if let Err(e) = target.rebase_phase_sync(&mut plan) {
                        refused = Some(e);
                        break;
                    }
                }
                Err(e) => panic!("{e}"),
            }
        }
        assert_eq!(
            target.current_forest_phase_root(&app, 0).unwrap(),
            certified,
            "FRAME-UNDONE: removes {removes}"
        );
        let changed = if removes {
            &[0x10u8, 0x60][..]
        } else {
            &[0x10]
        };
        for key in changed {
            assert_eq!(
                target.get_vertex_data_checked(&location(*key)).unwrap(),
                Some(b"frame".to_vec()),
                "FRAME-UNDONE: removes {removes}"
            );
        }
        assert!(
            refused.as_ref().is_some_and(sync_phase_advanced),
            "removes {removes}: {refused:?}"
        );
    }
}

/// A pinned sync of a shard whose path is no whole number of tree nibbles
/// goes on past a local commit beside that path, keeping what it wrote, and
/// reaches its root; one inside the path refuses it, and a plan made anew
/// reaches the root only where it may remove the commit's leaf.
#[test]
fn a_pinned_sync_of_an_unaligned_path_meets_a_local_commit_between_chunks() {
    use quil_forest::SubtreeSyncAnchor;
    use quil_hypergraph::crdt::sync_phase_advanced;
    let app = [0x73; 32];
    let location = |key| Location {
        app_address: app,
        data_address: [key; 32],
    };
    // Keys 0x40 to 0x5f.
    let path = [false, true, false];
    let filter = quil_forest::encode_shard_bit_path(&app, &path);
    let root_of = |crdt: &HypergraphCrdt| -> [u8; 32] {
        crdt.sub_shard_commitment_for_filter("vertex", "adds", &filter)
            .try_into()
            .unwrap()
    };
    let source = fresh_crdt();
    source.set_unified_tree(true);
    for key in [0x41u8, 0x42, 0x51, 0x52, 0x61] {
        source.add_vertex(&location(key), &[key; 48]).unwrap();
    }
    source.commit(5).unwrap();
    let (version, _) = source.serve_forest_head(&app, 0).unwrap();
    let root = root_of(&source);
    let reader = InProcTreeReader {
        source,
        shard_id: app.to_vec(),
        phase: 0,
    };
    let pinned = [root.to_vec(), vec![0; 32], vec![0; 32], vec![0; 32]];
    for (wrote, inside, removes) in [
        (0x62u8, false, false),
        (0x61, false, false),
        (0x81, false, true),
        (0x53, true, false),
        (0x41, true, false),
        (0x53, true, true),
    ] {
        let case = format!("key {wrote:x} removes {removes}");
        let target = fresh_crdt();
        target.set_unified_tree(true);
        for key in [0x41u8, 0x61] {
            target.add_vertex(&location(key), &[key; 48]).unwrap();
        }
        target.commit(1).unwrap();
        let prepare = || {
            target.prepare_phase_sync(
                &reader,
                version,
                &app,
                0,
                &path,
                Some(SubtreeSyncAnchor::SubtreeRoot(root)),
                removes.then_some(&pinned[..]),
            )
        };
        let mut plan = prepare().unwrap();
        // A first sync of a path checks the leaves it finds there too.
        assert_eq!(plan.remaining().len(), 4, "{case}");
        let first = vec![plan.remaining()[0].0[0]; 48];
        target.apply_sync_chunk(&mut plan, &[first]).unwrap();
        target.add_vertex(&location(wrote), b"local").unwrap();
        target.commit(2).unwrap();
        let finish = |plan: &mut quil_hypergraph::crdt::ForestSyncPlan| {
            while let Some((key, value)) = plan.remaining().first() {
                let blob = value.as_ref().map_or(Vec::new(), |_| vec![key[0]; 48]);
                match target.apply_sync_chunk(plan, &[blob]) {
                    Err(e) if sync_phase_advanced(&e) => {
                        target.rebase_phase_sync(plan)?;
                    }
                    applied => applied?,
                }
            }
            target.finish_phase_sync(plan)
        };
        let synced = finish(&mut plan);
        if inside {
            assert!(
                synced.as_ref().is_err_and(sync_phase_advanced),
                "{case}: {synced:?}"
            );
            // The store now holds a leaf the source lacks.
            match prepare() {
                Ok(mut again) => {
                    finish(&mut again).unwrap();
                }
                Err(_) => {
                    assert!(!removes, "{case}");
                    assert_ne!(wrote, 0x41, "{case}: a changed leaf can be put back");
                    continue;
                }
            }
        } else {
            synced.unwrap();
            assert_eq!(
                target.get_vertex_data_checked(&location(wrote)).unwrap(),
                Some(b"local".to_vec()),
                "{case}"
            );
        }
        assert!(
            !inside || removes || wrote == 0x41,
            "{case}: a leaf was shed"
        );
        assert_eq!(root_of(&target), root, "{case}");
    }
}

/// Outside a pinned GLOBAL add phase a sync never removes keys, so a local
/// commit creating a key the source lacks cannot be rebased onto.
#[test]
fn a_rebase_cannot_remove_application_keys() {
    use quil_forest::SubtreeSyncAnchor;
    use quil_hypergraph::crdt::sync_phase_advanced;
    let app = [0x71; 32];
    let location = |key| Location {
        app_address: app,
        data_address: [key; 32],
    };
    let source = fresh_crdt();
    source.add_vertex(&location(0x10), &[0x10; 48]).unwrap();
    source.add_vertex(&location(0x20), &[0x20; 48]).unwrap();
    source.commit(5).unwrap();
    let (version, root) = source.serve_forest_head(&app, 0).unwrap();
    let reader = InProcTreeReader {
        source,
        shard_id: app.to_vec(),
        phase: 0,
    };
    let target = fresh_crdt();
    target.add_vertex(&location(0x10), &[0x10; 48]).unwrap();
    target.commit(1).unwrap();
    let mut plan = target
        .prepare_phase_sync(
            &reader,
            version,
            &app,
            0,
            &[],
            Some(SubtreeSyncAnchor::AppRoot(root)),
            None,
        )
        .unwrap();
    target.add_vertex(&location(0x60), b"local").unwrap();
    target.commit(2).unwrap();
    let error = target.rebase_phase_sync(&mut plan).unwrap_err();
    assert!(sync_phase_advanced(&error), "{error}");
}

/// A sync's subscribers see its completion at the commit installing its
/// last chunk: not at an earlier chunk, not again when nothing is left,
/// and not for another shard.
#[test]
fn a_sync_signals_its_completion_at_its_last_chunk() {
    use quil_forest::{bit_path_to_prefix, shard_prefix_to_filter, SubtreeSyncAnchor};
    let app = [0x74; 32];
    let bits = [true, false];
    let filter = shard_prefix_to_filter(&app, &bit_path_to_prefix(&bits));
    let location = |byte| Location {
        app_address: app,
        data_address: [byte; 32],
    };
    let source = fresh_crdt();
    source.set_unified_tree(true);
    for byte in [0x80, 0x88, 0x90] {
        source.add_vertex(&location(byte), &[byte; 48]).unwrap();
    }
    source.commit(1).unwrap();
    let (version, _) = source.serve_forest_head(&app, 0).unwrap();
    let root = source
        .sub_shard_commitment_for_filter("vertex", "adds", &filter)
        .try_into()
        .unwrap();
    let reader = InProcTreeReader {
        source,
        shard_id: app.to_vec(),
        phase: 0,
    };
    let target = fresh_crdt();
    target.set_unified_tree(true);
    let mut completions = target.sync_completions(&app);
    let other = target.sync_completions(&[0x75; 32]);
    let mut plan = target
        .prepare_phase_sync(
            &reader,
            version,
            &app,
            0,
            &bits,
            Some(SubtreeSyncAnchor::SubtreeRoot(root)),
            None,
        )
        .unwrap();
    assert_eq!(plan.remaining().len(), 3);
    while let Some((key, _)) = plan.remaining().first() {
        assert!(
            !completions.has_changed().unwrap(),
            "{} leaves left",
            plan.remaining().len()
        );
        let byte = key[0];
        target
            .apply_sync_chunk(&mut plan, &[vec![byte; 48]])
            .unwrap();
    }
    assert!(
        completions.has_changed().unwrap(),
        "the install completed at its last chunk"
    );
    completions.borrow_and_update();
    assert_eq!(target.finish_phase_sync(&plan).unwrap(), root);
    assert!(!completions.has_changed().unwrap(), "nothing left");
    assert!(!target.sync_incomplete(&app, &bits).unwrap());
    assert!(!other.has_changed().unwrap(), "another shard");
}

/// Each committed chunk of a GLOBAL plan counts as a GLOBAL sync install,
/// in any phase, whatever it adds, replaces or removes; an application
/// shard's chunks do not. Readers caching GLOBAL records (session records
/// among them) compare the count before trusting them.
#[test]
fn global_sync_chunks_count_as_installs() {
    use quil_forest::SubtreeSyncAnchor;
    let location = |app, key| Location {
        app_address: app,
        data_address: [key; 32],
    };
    let target = fresh_crdt();
    let installs = target.global_sync_installs();
    let mut chunks = 0;
    for phase in [0, 2] {
        let add = if phase == 0 {
            HypergraphCrdt::add_vertex
        } else {
            HypergraphCrdt::add_hyperedge
        };
        let source = fresh_crdt();
        for key in [0x10, 0x20] {
            add(&source, &location(GLOBAL_APP, key), &[key; 48]).unwrap();
        }
        source.commit(1).unwrap();
        add(&target, &location(GLOBAL_APP, 0x80), b"local only").unwrap();
        target.commit(1).unwrap();
        let (version, root) = source.serve_forest_head(&GLOBAL_APP, phase).unwrap();
        let reader = InProcTreeReader {
            source,
            shard_id: GLOBAL_APP.to_vec(),
            phase,
        };
        let mut plan = target
            .prepare_phase_sync(
                &reader,
                version,
                &GLOBAL_APP,
                phase,
                &[],
                Some(SubtreeSyncAnchor::AppRoot(root)),
                None,
            )
            .unwrap();
        while let Some((key, value)) = plan.remaining().first() {
            let blob = if value.is_some() {
                vec![key[0]; 48]
            } else {
                Vec::new()
            };
            target.apply_sync_chunk(&mut plan, &[blob]).unwrap();
            chunks += 1;
        }
        assert_eq!(target.finish_phase_sync(&plan).unwrap(), root);
    }
    assert!(chunks >= 4, "premise: adds and a removal in both phases");
    assert_eq!(
        installs.load(std::sync::atomic::Ordering::Acquire),
        chunks,
        "global_installs_counted: one install per GLOBAL chunk"
    );

    let app = [0x73; 32];
    let source = fresh_crdt();
    source.set_unified_tree(true);
    source
        .add_vertex(&location(app, 0x40), &[0x40; 48])
        .unwrap();
    source.commit(1).unwrap();
    let (version, root) = source.serve_forest_head(&app, 0).unwrap();
    let reader = InProcTreeReader {
        source,
        shard_id: app.to_vec(),
        phase: 0,
    };
    let app_target = fresh_crdt();
    app_target.set_unified_tree(true);
    let mut plan = app_target
        .prepare_phase_sync(
            &reader,
            version,
            &app,
            0,
            &[],
            Some(SubtreeSyncAnchor::AppRoot(root)),
            None,
        )
        .unwrap();
    let mut app_chunks = 0;
    while let Some((key, _)) = plan.remaining().first() {
        let byte = key[0];
        app_target
            .apply_sync_chunk(&mut plan, &[vec![byte; 48]])
            .unwrap();
        app_chunks += 1;
    }
    assert_eq!(app_chunks, 1, "premise: an application chunk installed");
    assert_eq!(
        app_target
            .global_sync_installs()
            .load(std::sync::atomic::Ordering::Acquire),
        0,
        "app_installs_not_counted: an application shard's chunk counted"
    );
}
