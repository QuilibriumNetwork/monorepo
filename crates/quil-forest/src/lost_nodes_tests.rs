use std::cell::Cell;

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

    fn parts<'a>(
        &'a self,
        frame: Option<u64>,
        root: &'a dyn Fn(bool) -> LostRoot,
    ) -> LostParts<'a> {
        LostParts {
            memory: &self.memory,
            frame,
            root,
            stored: false,
        }
    }

    fn recovered(&self, version: u64, bits: &[bool], root: LostRoot) -> RecoveredSize {
        let root = |_: bool| root.clone();
        self.forest
            .app_subtree_size_recovered(&APP, PHASE, version, bits, &self.parts(None, &root))
            .unwrap()
    }

    /// The whole stored size at version 0 in `frame`, where the record of a
    /// lost root `says` this. Counts the `looks` for it.
    fn asked(&self, frame: Option<u64>, says: &LostRoot, looks: &Cell<u32>) -> u128 {
        self.asked_as(true, frame, says, looks)
    }

    /// [`Self::asked`], for a size that is `stored` or not.
    fn asked_as(
        &self,
        stored: bool,
        frame: Option<u64>,
        says: &LostRoot,
        looks: &Cell<u32>,
    ) -> u128 {
        let root = |_: bool| {
            looks.set(looks.get() + 1);
            says.clone()
        };
        let parts = LostParts {
            stored,
            ..self.parts(frame, &root)
        };
        self.forest
            .app_subtree_size_recovered(&APP, PHASE, 0, &[], &parts)
            .unwrap()
            .size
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
                .app_subtree_size_recovered(&APP, PHASE, 0, &bits, &tree.parts(None, &no_root))
                .unwrap();
            assert_eq!(read.size, plain, "{bits:?}");
            assert!(
                read.lost.is_empty() && read.value_gap.is_none() && read.leaves.is_none(),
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
        let root = |_: bool| LostRoot::Unrecorded;
        let parts = LostParts {
            memory: &memory,
            frame: None,
            root: &root,
            stored: false,
        };
        let mut recovery = Recovery::new(&store, Vec::new(), &parts, 0);
        let ((leaves, size), found) = recovery.proven(&node, expected, false).unwrap();
        ((leaves, size), found.map(|_| ()), memory.rebuilds())
    };
    let under = |hash, leaves| {
        Some(Expected {
            hash,
            leaves: Some(leaves),
        })
    };
    let (size, found, _) = proven(under(hash, 20));
    assert!(found.is_ok(), "the leaves of the node: {found:?}");
    assert!(
        size.0 == 20 && size.1 > 0,
        "the leaves of the node: {size:?}"
    );
    for (expected, control) in [
        (under(hash, 21), "PROOF-COUNT"),
        (under([9; 32], 20), "PROOF-HASH"),
    ] {
        let (size, found, rebuilds) = proven(expected);
        assert_eq!((size, rebuilds), ((0, 0), 1), "{control}");
        assert!(
            matches!(found, Err(Unproven::Mismatch(_))),
            "{control}: {found:?}"
        );
    }
    assert_eq!(proven(None), ((0, 0), Err(Unproven::NoRecord), 0));
}

/// The record of a lost root is looked for once, whatever it says: that reads
/// all the records of its tree. An empty tree is not remembered as one.
#[test]
fn the_record_of_a_lost_root_is_looked_for_once() {
    for known in [true, false] {
        let tree = Tree::new(RebuildLimits::default());
        let (node, hash) = tree.node(0, &[]);
        let (row, held) = tree.lose(&node);
        let looks = Cell::new(0);
        let read = |says: &LostRoot| tree.asked(Some(1), says, &looks);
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
            // The root reads, and is lost anew: what is known of it holds.
            tree.db.put(&row, &held).unwrap();
            assert_eq!(read(&says), 820);
            tree.lose(&node);
            assert_eq!(read(&says), 820);
            assert_eq!(looks.get(), 0);
        }
    }
}

/// A record that could not be read is looked for again in the next frame, and
/// in the same one once the wait is over: a frame may be waiting for it.
#[test]
fn a_record_that_could_not_be_read_is_soon_looked_for_again() {
    let hour = Duration::from_secs(3_600);
    for (wait, frame, control) in [
        (hour, Some(2), "RECORD-HELD: past its frame"),
        (hour, None, "RECORD-HELD: with no frame to tell its end"),
        (Duration::ZERO, Some(1), "RECORD-WAIT: past its wait"),
    ] {
        let mut tree = Tree::new(RebuildLimits::default());
        tree.memory.record_wait = wait;
        let (node, hash) = tree.node(0, &[]);
        tree.lose(&node);
        let looks = Cell::new(0);
        let failed = LostRoot::Unread("test".into());
        for _ in 0..3 {
            assert_eq!(tree.asked(Some(1), &failed, &looks), 0);
        }
        let first = if wait.is_zero() { 3 } else { 1 };
        assert_eq!(looks.replace(0), first, "RECORD-WAIT: {wait:?}");

        let size = tree.asked(frame, &LostRoot::Recorded(hash), &looks);
        assert_eq!((size, looks.get()), (820, 1), "{control}");
    }
}

/// A size that is not stored looks for the record again although a stored one
/// just failed to read it, and what it finds answers for both.
#[test]
fn a_failed_record_answers_stored_sizes_only() {
    let mut tree = Tree::new(RebuildLimits::default());
    tree.memory.record_wait = Duration::from_secs(3_600);
    let (node, hash) = tree.node(0, &[]);
    tree.lose(&node);
    let looks = Cell::new(0);
    let failed = LostRoot::Unread("test".into());
    let asked = |stored, says| tree.asked_as(stored, Some(1), says, &looks);
    assert_eq!((asked(true, &failed), asked(true, &failed)), (0, 0));
    assert_eq!(looks.replace(0), 1);
    let found = LostRoot::Recorded(hash);
    let sizes = [asked(false, &found), asked(true, &failed)];
    assert_eq!(
        (sizes, looks.get()),
        ([820; 2], 1),
        "RECORD-SPLIT: a kept failure answered a size that is not stored"
    );
}

/// What a node's leaves did not prove goes once the node reads again; what
/// they proved stays, and nothing else changes.
#[test]
fn a_node_that_reads_again_is_forgotten() {
    // The first of the nodes is over 20 leaves, the other over fewer.
    let tree = Tree::new(RebuildLimits {
        leaves: 19,
        ..RebuildLimits::default()
    });
    let whole = tree.plain(0, &[]);
    let nodes = [&[5][..], &[0]].map(|path| tree.node(0, path).0);
    let rows = nodes.each_ref().map(|node| tree.lose(node));
    let read = || {
        let read = tree.recovered(0, &[], LostRoot::Unrecorded);
        (read.size, read.lost.len())
    };
    let (part, lost) = read();
    assert!(part < whole && lost == 2, "{part} of {whole}, {lost} lost");
    for (row, held) in &rows {
        tree.db.put(row, held).unwrap();
    }
    assert_eq!(read(), (whole, 0));
    let entries = tree.memory.entries();
    let left = [
        entries.by_key.len(),
        entries.order.len(),
        entries.places.len(),
        entries.trees.values().sum(),
    ];
    assert_eq!(left, [1; 4]);
    assert!(entries.by_key.values().all(|entry| entry.found.is_ok()));
    let sums: usize = entries
        .by_key
        .values()
        .map(|entry| entry.sums.0.len())
        .sum();
    assert_eq!(entries.sums, sums);
}

/// A row that comes and goes costs one rebuild: its hash proved its leaves
/// for good.
#[test]
fn a_node_that_comes_and_goes_is_proven_once() {
    for path in [&[][..], &[5]] {
        let tree = Tree::new(RebuildLimits::default());
        let whole = tree.plain(0, &[]);
        let (node, hash) = tree.node(0, path);
        for turn in 0..4 {
            let (row, held) = tree.lose(&node);
            for lost in [1, 0] {
                let read = tree.recovered(0, &[], LostRoot::Recorded(hash));
                assert_eq!((read.size, read.lost.len()), (whole, lost));
                tree.db.put(&row, &held).unwrap();
            }
            let rebuilds = tree.memory.rebuilds();
            assert_eq!(rebuilds, 1, "PROOF-DROPPED: {path:?}, turn {turn}");
        }
    }
}

/// Many subtrees under one lost node, in as many tables of sums as there are,
/// take one read of its leaves, and give the leaves and sizes of a whole tree.
#[test]
fn many_sizes_under_a_lost_node_take_one_rebuild() {
    let prefixes = prefixes();
    let paths: Vec<&[bool]> = prefixes.iter().map(Vec::as_slice).collect();
    for path in [&[][..], &[5], &[5, 10, 5, 10, 5]] {
        let tree = Tree::new(RebuildLimits::default());
        let whole: Vec<(u64, u128)> = paths
            .iter()
            .map(|bits| {
                let count = tree.forest.app_subtree_leaf_count(&APP, PHASE, 0, bits);
                (count.unwrap(), tree.plain(0, bits))
            })
            .collect();
        let (node, hash) = tree.node(0, path);
        tree.lose(&node);
        let root = |_: bool| LostRoot::Recorded(hash);
        let parts = tree.parts(None, &root);
        let reads = tree
            .forest
            .app_subtree_sizes_recovered(&APP, PHASE, 0, &paths, &parts)
            .unwrap();
        assert_eq!(reads.len(), whole.len());
        for ((bits, read), (leaves, size)) in paths.iter().zip(&reads).zip(whole) {
            assert_eq!(read.size, size, "{path:?} lost, {bits:?}");
            let counted = read.leaves.unwrap_or(leaves);
            assert_eq!(counted, leaves, "LOST-COUNT: {path:?} lost, {bits:?}");
            assert!(read.lost.is_empty() || read.leaves.is_some());
        }
        assert_eq!(tree.memory.rebuilds(), 1, "LEAVES-AGAIN: {path:?}");
    }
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
            sums: Sums(vec![(1, 1, 1); sums]),
            unread: None,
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

/// Where nothing proves a missing node, a stored size is a plain read's under
/// every prefix, whatever sums of it are memoized.
#[test]
fn a_stored_size_without_proof_is_a_plain_reads() {
    for path in [&[][..], &[5], &[5, 10], &[5, 10, 5]] {
        // How many sums on the way to the lost node are memoized, from the root.
        for memoized in 0..=path.len() + 1 {
            let tree = Tree::new(RebuildLimits::default());
            for bits in prefixes() {
                tree.plain(0, &bits);
            }
            let (node, _) = tree.node(0, path);
            let sums: Vec<_> = (0..=path.len())
                .map(|depth| tree.node(0, &path[..depth]).0)
                .map(|key| (tree.store().get_size_sum(&key).unwrap(), key))
                .collect();
            tree.lose(&node);
            for (sum, key) in sums.into_iter().take(memoized) {
                let sum = sum.expect("a memoized sum");
                tree.store().put_size_sum(&key, sum).unwrap();
            }
            // The last leaf's value, so that the rest give another hash.
            let mut value = NAMESPACE.to_vec();
            value.extend_from_slice(&TreeId::shard_phase(&APP, PHASE).prefix());
            value.push(b'v');
            value.extend_from_slice(&Tree::key(30));
            value.extend_from_slice(&0u64.to_be_bytes());
            assert!(tree.db.get(&value).unwrap().is_some());
            tree.db.delete(&value).unwrap();

            let hash = tree.forest.shard_phase_root(&APP, PHASE, 0);
            let hash = hash.ok().flatten().unwrap_or([1; 32]);
            let root = |_: bool| LostRoot::Recorded(hash);
            let parts = LostParts {
                stored: true,
                ..tree.parts(None, &root)
            };
            // Once more by what the first round remembered.
            for _ in 0..2 {
                for bits in prefixes() {
                    let read = tree
                        .forest
                        .app_subtree_size_recovered(&APP, PHASE, 0, &bits, &parts)
                        .unwrap();
                    assert_eq!(
                        read.size,
                        tree.plain(0, &bits),
                        "STORED-DIFFERS: {path:?}, memoized {memoized}, {bits:?}: {:?}",
                        read.lost
                    );
                }
            }
            assert!(tree
                .memory
                .knows(&TreeId::shard_phase(&APP, PHASE).prefix()));
        }
    }
}

/// The wait before leaves that failed to read are read again doubles with
/// each failure, to a bound.
#[test]
fn the_wait_after_unread_leaves_grows_to_a_bound() {
    let first = RebuildLimits::default().unread_wait;
    let mut wait = next_wait(first, None);
    let mut waits = vec![wait.as_secs()];
    for _ in 0..7 {
        wait = next_wait(first, Some(wait));
        waits.push(wait.as_secs());
    }
    assert_eq!(waits, [10, 20, 40, 80, 160, 320, 320, 320], "UNREAD-WAIT");
}
