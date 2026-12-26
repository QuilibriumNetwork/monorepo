use super::*;
use crate::store::ForestStore;
use crate::{Forest, Phase, TreeId};

const APP: [u8; 32] = [7; 32];
const PHASE: Phase = Phase::VertexAdds;
const NAMESPACE: &[u8] = b"lost-nodes-test/";

struct Tree {
    _dir: tempfile::TempDir,
    db: crate::CoordinatedDb,
    forest: Forest,
    memory: LostNodes,
}

impl Tree {
    /// 40 leaves at version 0, half of them spread over the tree and half
    /// sharing their first 20 bits.
    fn new(limits: RebuildLimits) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::CoordinatedDb::new(rocksdb::DB::open_default(dir.path()).unwrap());
        let forest = Forest::with_namespace(db.clone(), NAMESPACE);
        let tree = Self {
            _dir: dir,
            db,
            forest,
            memory: LostNodes::with_limits(limits),
        };
        tree.commit(0, (0..40).map(|n| (n, 1 + u64::from(n))));
        tree
    }

    fn key(n: u8) -> [u8; 32] {
        let mut key = [n; 32];
        if n < 20 {
            key[0] = n.wrapping_mul(97);
        } else {
            key[..3].copy_from_slice(&[0x5a, 0x5a, 0x50 | (n & 0x0f)]);
        }
        key
    }

    fn commit(&self, version: u64, leaves: impl IntoIterator<Item = (u8, u64)>) {
        let leaves = leaves.into_iter().map(|(n, size)| {
            let value = [vec![n; 32], size.to_be_bytes().to_vec()].concat();
            (KeyHash(Self::key(n)), value)
        });
        let (_, batch) = crate::commit_update_keyhash(&self.store(), version, leaves).unwrap();
        self.store().apply_update(&batch).unwrap();
    }

    fn store(&self) -> TreeStore {
        self.forest.store(&TreeId::shard_phase(&APP, PHASE))
    }

    /// The node at `path` in `version`, with the hash its parent (for the
    /// root, the caller) has of it.
    fn node(&self, version: u64, path: &[usize]) -> (NodeKey, [u8; 32]) {
        let mut key = NodeKey::new(version, NibblePath::new(vec![]));
        let mut node = self.store().get_node_option(&key).unwrap().unwrap();
        let root = self.forest.shard_phase_root(&APP, PHASE, version);
        let mut hash = root.unwrap().unwrap();
        for step in path {
            let Node::Internal(held) = &node else {
                panic!("expected branch");
            };
            let (nibble, child) = held
                .children_sorted()
                .find(|(nibble, _)| nibble.as_usize() == *step)
                .unwrap();
            (key, hash) = (key.gen_child_node_key(child.version, nibble), child.hash);
            node = self.store().get_node_option(&key).unwrap().unwrap();
        }
        (key, hash)
    }

    /// Lose a node, and every memoized sum. Returns its row.
    fn lose(&self, node: &NodeKey) -> (Vec<u8>, Vec<u8>) {
        self.forest.clear_size_index(&APP, PHASE).unwrap();
        let mut row = NAMESPACE.to_vec();
        row.extend_from_slice(&TreeId::shard_phase(&APP, PHASE).prefix());
        row.push(b'n');
        row.extend_from_slice(&borsh::to_vec(node).unwrap());
        let held = self.db.get(&row).unwrap().expect("a row to lose");
        self.db.delete(&row).unwrap();
        (row, held.to_vec())
    }

    fn plain(&self, version: u64, bits: &[bool]) -> u128 {
        self.forest
            .app_subtree_size(&APP, PHASE, version, bits)
            .unwrap()
    }

    fn recovered(&self, version: u64, bits: &[bool], root: LostRoot) -> RecoveredSize {
        self.forest
            .app_subtree_size_recovered(&APP, PHASE, version, bits, &self.memory, &|_| root.clone())
            .unwrap()
    }
}

/// Prefixes of every length to 30 bits of some leaves, and beside them.
fn prefixes() -> Vec<Vec<bool>> {
    let mut all = Vec::new();
    for n in [0, 3, 11, 20, 27] {
        let key = KeyHash(Tree::key(n));
        for depth in 0..=30 {
            let mut bits: Vec<bool> = (0..depth).map(|i| bit(&key, i)).collect();
            all.push(bits.clone());
            if let Some(last) = bits.last_mut() {
                *last = !*last;
                all.push(bits);
            }
        }
    }
    all
}

/// The size under any prefix is the whole tree's, whichever node on the way
/// is lost, and a node's leaves are read once per table of sums.
#[test]
fn sizes_over_a_lost_node_are_the_whole_trees() {
    for path in [&[][..], &[5], &[5, 10], &[5, 10, 5, 10, 5], &[0]] {
        let tree = Tree::new(RebuildLimits::default());
        let whole: Vec<u128> = prefixes().iter().map(|bits| tree.plain(0, bits)).collect();
        assert_eq!(whole[0], (1..=40).sum::<u128>());
        let (node, hash) = tree.node(0, path);
        tree.lose(&node);
        for (bits, whole) in prefixes().iter().zip(&whole) {
            let read = tree.recovered(0, bits, LostRoot::Recorded(hash));
            assert_eq!(read.size, *whole, "LOST-SUM: {path:?} lost, {bits:?}");
            for lost in &read.lost {
                assert_eq!(lost.gap.path.len(), path.len());
                assert!(lost.found.is_ok() && lost.unreadable.is_none(), "{lost:?}");
            }
        }
        let read = tree.recovered(0, &[], LostRoot::Recorded(hash));
        assert_eq!(read.lost.len(), 1, "{path:?}");
        // At most the node's own table and one more for each deep prefix.
        let rebuilds = tree.memory.rebuilds();
        assert!((1..=20).contains(&rebuilds), "{path:?}: {rebuilds}");
        for bits in prefixes() {
            tree.recovered(0, &bits, LostRoot::Recorded(hash));
        }
        assert_eq!(tree.memory.rebuilds(), rebuilds, "LOST-TWICE: {path:?}");
    }
}

/// A whole tree is read as ever: same sizes, memoized or not, no rebuild.
#[test]
fn a_whole_tree_is_never_rebuilt() {
    let tree = Tree::new(RebuildLimits::default());
    let no_root = |_: bool| -> LostRoot { panic!("a held root was asked for") };
    for cold in [true, false] {
        for bits in prefixes() {
            let clear = || tree.forest.clear_size_index(&APP, PHASE).unwrap();
            if cold {
                clear();
            }
            let plain = tree.plain(0, &bits);
            if cold {
                clear();
            }
            let read = tree
                .forest
                .app_subtree_size_recovered(&APP, PHASE, 0, &bits, &tree.memory, &no_root)
                .unwrap();
            assert_eq!(read.size, plain, "{bits:?}");
            assert!(
                read.lost.is_empty() && read.value_gap.is_none(),
                "WHOLE-REBUILT: {read:?}"
            );
        }
    }
    assert_eq!(tree.memory.rebuilds(), 0, "WHOLE-REBUILT");
}

/// Old versions of a value count against the limit on rows. At a limit the
/// leaves are not proven: the answer says so and names it, once and for all.
#[test]
fn a_rebuild_stops_at_its_limits() {
    let whole = RebuildLimits::default();
    for (limits, proven) in [
        (RebuildLimits { rows: 60, ..whole }, true),
        (RebuildLimits { rows: 59, ..whole }, false),
        (
            RebuildLimits {
                leaves: 40,
                ..whole
            },
            true,
        ),
        (
            RebuildLimits {
                leaves: 39,
                ..whole
            },
            false,
        ),
        (
            RebuildLimits {
                bytes: 1_600,
                ..whole
            },
            true,
        ),
        (
            RebuildLimits {
                bytes: 1_599,
                ..whole
            },
            false,
        ),
    ] {
        let tree = Tree::new(limits);
        // Ten leaves are written twice more, at the same size.
        for version in [1, 2] {
            tree.commit(version, (0..10).map(|n| (n, 1 + u64::from(n))));
        }
        let (root, hash) = tree.node(2, &[]);
        tree.lose(&root);
        for _ in 0..2 {
            let read = tree.recovered(2, &[], LostRoot::Recorded(hash));
            let [lost] = &read.lost[..] else {
                panic!("one lost node: {read:?}");
            };
            assert_eq!(lost.found.is_ok(), proven, "LIMIT: {limits:?}: {lost:?}");
            match &lost.found {
                Ok(found) => assert_eq!((found.leaves, found.rows, read.size), (40, 60, 820)),
                Err(why) => {
                    assert!(matches!(why, Unproven::Limit(_)), "LIMIT-KIND: {why:?}");
                    assert_eq!(read.size, 0, "today's value");
                }
            }
        }
        assert_eq!(tree.memory.rebuilds(), 1, "LIMIT-LOOP: {limits:?}");
    }
}

/// Leaves count only if they give both the recorded hash and the recorded
/// number of leaves; with no record at all, none do and none are read.
#[test]
fn leaves_are_proven_by_hash_and_count() {
    let tree = Tree::new(RebuildLimits::default());
    let (node, hash) = tree.node(0, &[5]);
    let store = tree.store();
    let proven = |expected| {
        let memory = LostNodes::default();
        let recovery = Recovery {
            store: &store,
            tree: Vec::new(),
            memory: &memory,
            bits: &[],
            met: RecoveredSize::default(),
        };
        let (size, found) = recovery.proven(&node, expected, false).unwrap();
        (size, found.map(|_| ()), memory.rebuilds())
    };
    let under = |hash, leaves| {
        Some(Expected {
            hash,
            leaves: Some(leaves),
        })
    };
    let (size, found, _) = proven(under(hash, 20));
    assert!(found.is_ok() && size > 0, "the leaves of the node: {size}");
    for (expected, control) in [
        (under(hash, 21), "PROOF-COUNT"),
        (under([9; 32], 20), "PROOF-HASH"),
    ] {
        let (size, found, rebuilds) = proven(expected);
        assert_eq!((size, rebuilds), (0, 1), "{control}");
        assert!(
            matches!(found, Err(Unproven::Mismatch(_))),
            "{control}: {found:?}"
        );
    }
    assert_eq!(proven(None), (0, Err(Unproven::NoRecord), 0));
}

/// The record of a lost root is looked for once, whatever it says: that reads
/// all the records of its tree. An empty tree is not remembered as one.
#[test]
fn the_record_of_a_lost_root_is_looked_for_once() {
    for known in [true, false] {
        let tree = Tree::new(RebuildLimits::default());
        let (node, hash) = tree.node(0, &[]);
        let (row, held) = tree.lose(&node);
        let looks = std::cell::Cell::new(0);
        let read = |says: &LostRoot| {
            let look = |_: bool| {
                looks.set(looks.get() + 1);
                says.clone()
            };
            tree.forest
                .app_subtree_size_recovered(&APP, PHASE, 0, &[], &tree.memory, &look)
                .unwrap()
                .size
        };
        for _ in 0..2 {
            assert_eq!(read(&LostRoot::Empty), 0);
        }
        assert_eq!(looks.replace(0), 2);

        let (says, size) = if known {
            (LostRoot::Recorded(hash), 820)
        } else {
            (LostRoot::Unread("test".into()), 0)
        };
        for _ in 0..5 {
            assert_eq!(read(&says), size);
        }
        assert_eq!(looks.replace(0), 1, "ROOT-SCANS: five reads of one root");

        if known {
            // The root reads, and is lost anew: it is looked for anew.
            tree.db.put(&row, &held).unwrap();
            assert_eq!(read(&says), 820);
            tree.lose(&node);
            assert_eq!(read(&says), 820);
            assert_eq!(looks.get(), 1);
        }
    }
}

/// What was concluded without a node goes once the node reads again, and only
/// that.
#[test]
fn a_node_that_reads_again_is_forgotten() {
    let tree = Tree::new(RebuildLimits::default());
    let whole = tree.plain(0, &[]);
    let nodes = [&[5][..], &[0]].map(|path| tree.node(0, path).0);
    let (row, held) = tree.lose(&nodes[0]);
    tree.lose(&nodes[1]);
    let read = || {
        let read = tree.recovered(0, &[], LostRoot::Unrecorded);
        (read.size, read.lost.len())
    };
    assert_eq!(read(), (whole, 2));
    tree.db.put(&row, &held).unwrap();
    assert_eq!(read(), (whole, 1));
    let entries = tree.memory.entries();
    let left = [
        entries.by_key.len(),
        entries.order.len(),
        entries.places.len(),
        entries.trees.values().sum(),
    ];
    assert_eq!(left, [1; 4]);
    let sums: usize = entries
        .by_key
        .values()
        .map(|entry| entry.sums.0.len())
        .sum();
    assert_eq!(entries.sums, sums);
}

/// The same place in another version is another node, proven by itself.
#[test]
fn a_rewritten_node_is_proven_again() {
    let tree = Tree::new(RebuildLimits::default());
    tree.commit(1, [(20, 1_000)]);
    let whole = [0, 1].map(|version| tree.plain(version, &[]));
    assert_eq!(whole[1] - whole[0], 1_000 - 21);
    let nodes = [0, 1].map(|version| tree.node(version, &[5]).0);
    assert_ne!(nodes[0], nodes[1]);
    for node in &nodes {
        tree.lose(node);
    }
    for _ in 0..2 {
        for (version, whole) in whole.iter().enumerate() {
            let read = tree.recovered(version as u64, &[], LostRoot::Unrecorded);
            assert_eq!(read.size, *whole, "version {version}");
        }
    }
    assert_eq!(tree.memory.rebuilds(), 2);
}

/// What is remembered is bounded: the oldest entries go.
#[test]
fn the_oldest_lost_nodes_are_forgotten() {
    let memory = LostNodes::default();
    let key = |n: usize| LostKey {
        place: Place {
            tree: n.to_be_bytes().to_vec(),
            generation: 0,
            node: NodeKey::new(0, NibblePath::new(vec![])),
        },
        hash: None,
        below: Vec::new(),
    };
    let entry = |sums: usize| {
        Arc::new(Remembered {
            found: Err(Unproven::NoRecord),
            sums: Sums(vec![(1, 1); sums]),
        })
    };
    let knows = |n: usize| memory.knows(&n.to_be_bytes());
    for n in 0..MAX_ENTRIES + 2 {
        memory.entries().insert(key(n), entry(0));
    }
    assert_eq!(memory.entries().by_key.len(), MAX_ENTRIES, "LOST-GROWS");
    assert_eq!([0, 1, 2].map(knows), [false, false, true]);

    // A few large tables push out all that is older.
    for n in 0..3 {
        memory.entries().insert(key(n), entry(MAX_SUMS / 2));
    }
    let entries = memory.entries();
    assert!(entries.sums <= MAX_SUMS, "{} sums", entries.sums);
    assert!(
        entries.by_key.len() <= 2,
        "{} entries",
        entries.by_key.len()
    );
    assert_eq!(entries.by_key.len(), entries.trees.len());
}
