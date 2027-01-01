use super::*;
use quil_forest::{CoordinatedDb, Forest, Phase};
use quil_hypergraph::{HypergraphCrdt, Location};
use std::sync::Mutex;

pub(super) const APP: [u8; 32] = [0x11; 32];

/// The warn and error lines of the size reads, every field in them as
/// `name=value`.
#[derive(Clone, Default)]
struct Warnings(Arc<Mutex<Vec<String>>>);

struct Line(String);

impl tracing::field::Visit for Line {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0 += &format!("{}={value:?} ", field.name());
    }
}

impl tracing::Subscriber for Warnings {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.is_event()
            && metadata.target().starts_with("quil_hypergraph")
            && *metadata.level() <= tracing::Level::WARN
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = Line(format!("{} ", event.metadata().level()));
        event.record(&mut line);
        self.0.lock().unwrap().push(line.0);
    }
}

/// What `read` returned and the lines it warned.
pub(super) fn warned<T>(read: impl FnOnce() -> T) -> (T, Vec<String>) {
    let warnings = Warnings::default();
    let value = tracing::subscriber::with_default(warnings.clone(), read);
    let lines = std::mem::take(&mut *warnings.0.lock().unwrap());
    (value, lines)
}

/// A store with four vertices of 48 bytes, two in each half of the app.
pub(super) struct Sized {
    pub(super) dir: tempfile::TempDir,
    pub(super) db: CoordinatedDb,
    pub(super) store: Arc<RocksHypergraphStore>,
}

impl Sized {
    pub(super) fn new() -> Self {
        let mut options = rocksdb::Options::default();
        options.create_if_missing(true);
        Self::filled(tempfile::tempdir().unwrap(), &options)
    }

    pub(super) fn opened(dir: tempfile::TempDir, options: &rocksdb::Options) -> Self {
        let db = CoordinatedDb::new(rocksdb::DB::open(options, dir.path()).unwrap());
        let store = Arc::new(RocksHypergraphStore::new(db.clone()));
        Self { dir, db, store }
    }

    pub(super) fn filled(dir: tempfile::TempDir, options: &rocksdb::Options) -> Self {
        let tree = Self::opened(dir, options);
        let node = tree.open();
        for key in [0x01, 0x02, 0x81, 0x82] {
            node.add_vertex(&Self::vertex(key), &[key; 48]).unwrap();
        }
        node.commit(1).unwrap();
        tree
    }

    fn vertex(key: u8) -> Location {
        Location {
            app_address: APP,
            data_address: [key; 32],
        }
    }

    pub(super) fn forest(&self) -> Forest {
        Forest::with_namespace(self.db.clone(), FOREST_NAMESPACE)
    }

    /// The store as a restarted node opens it.
    pub(super) fn open(&self) -> HypergraphCrdt {
        let node =
            HypergraphCrdt::new(self.store.clone(), Arc::new(quil_tries::ShaInclusionProver));
        node.set_forest(self.forest());
        node.set_unified_tree(true);
        node
    }

    /// Remove the upper half's two vertices.
    pub(super) fn remove_upper(&self) {
        let node = self.open();
        for key in [0x81, 0x82] {
            node.remove_vertex(&Self::vertex(key)).unwrap();
        }
        node.commit(2).unwrap();
    }

    /// Lose the node of `phase` that holds the upper half, and the memoized
    /// sizes that would still answer for it.
    pub(super) fn lose_upper(&self, phase: Phase) {
        self.forest().clear_size_index(&APP, phase).unwrap();
        self.db.delete(self.newest_node(phase, 1)).unwrap();
    }

    /// What the row keys of the tree of `phase` start with, before their tag.
    fn tree_prefix(phase: Phase) -> Vec<u8> {
        Self::shard_tree_prefix(&APP, phase)
    }

    /// [`Self::tree_prefix`] of the tree of `shard`.
    fn shard_tree_prefix(shard: &[u8], phase: Phase) -> Vec<u8> {
        let mut prefix = FOREST_NAMESPACE.to_vec();
        prefix.extend_from_slice(&[3, shard.len() as u8 + 1, phase as u8]);
        prefix.extend_from_slice(shard);
        prefix
    }

    /// All row keys of the tree of `phase`.
    fn forest_rows(&self, phase: Phase) -> Vec<Box<[u8]>> {
        let prefix = Self::tree_prefix(phase);
        let from = rocksdb::IteratorMode::From(&prefix, rocksdb::Direction::Forward);
        self.db
            .iterator(from)
            .map(|row| row.unwrap().0)
            .take_while(|key| key.starts_with(&prefix))
            .collect()
    }

    /// The row key of the newest node of `phase`, `nibbles` levels deep.
    pub(super) fn newest_node(&self, phase: Phase, nibbles: u64) -> Box<[u8]> {
        self.newest_shard_node(&APP, phase, nibbles)
    }

    /// [`Self::newest_node`] of the tree of `shard`.
    fn newest_shard_node(&self, shard: &[u8], phase: Phase, nibbles: u64) -> Box<[u8]> {
        let mut prefix = Self::shard_tree_prefix(shard, phase);
        prefix.push(b'n');
        // Then the node's version and its depth, eight bytes each.
        let depth = prefix.len() + 8;
        self.db
            .iterator(rocksdb::IteratorMode::From(
                &prefix,
                rocksdb::Direction::Forward,
            ))
            .map(|row| row.unwrap().0)
            .take_while(|key| key.starts_with(&prefix))
            .filter(|key| key[depth..depth + 8] == nibbles.to_le_bytes())
            .last()
            .expect("a node that deep")
    }

    /// The value of the record of the vertex adds' root, moved to a frame that no
    /// other row names, so that damage is of this row.
    fn lone_record(&self) -> Vec<u8> {
        let forest = self.forest();
        let head = forest.read_head_version(&APP, Phase::VertexAdds).unwrap();
        let head = head.expect("a committed tree");
        let root = self
            .store
            .root_at_version("vertex", "adds", &APP, head)
            .unwrap()
            .expect("the root's record");
        let frame = 0x0102_0304_0506_0708;
        let txn = self.store.new_transaction(false).unwrap();
        self.store
            .put_root_version(txn.as_ref(), "vertex", "adds", &APP, &root, head, frame)
            .unwrap();
        txn.commit().unwrap();
        [head.to_be_bytes(), frame.to_be_bytes()].concat()
    }

    /// Lose the stored value of the leaf at `key`.
    fn lose_value(&self, phase: Phase, key: u8) {
        self.db.delete(self.value_row(phase, key)).unwrap();
    }

    /// The row key of that value.
    pub(super) fn value_row(&self, phase: Phase, key: u8) -> Box<[u8]> {
        let mut prefix = FOREST_NAMESPACE.to_vec();
        prefix.extend_from_slice(&[3, 33, phase as u8]);
        prefix.extend_from_slice(&APP);
        prefix.extend_from_slice(&[b'v', key]);
        let mode = rocksdb::IteratorMode::From(&prefix, rocksdb::Direction::Forward);
        let row = self.db.iterator(mode).next().expect("a value row");
        let row = row.unwrap().0;
        assert!(row.starts_with(&prefix));
        row
    }

    /// The size a split goes by, and the lines told, on a node of its own.
    fn split(&self) -> (Option<u64>, Vec<String>) {
        warned(|| {
            self.open()
                .unified_live_size_at_bits(&APP, &[])
                .expect("only what cannot be read stops a frame")
        })
    }

    /// The live size both consensus readers give, each on a node of its own.
    fn sizes(&self) -> (Option<u64>, num_bigint::BigInt) {
        let split = self.open().unified_live_size_at_bits(&APP, &[]).unwrap();
        let node = self.open();
        node.rebucket_app(&APP).unwrap();
        (split, node.total_size())
    }
}

pub(super) fn has_all(line: &str, fields: &[&str]) -> bool {
    fields.iter().all(|field| line.contains(field))
}

/// Whether the lines name the lost upper half of `phase`, and that its size
/// was recomputed: one for a split, and one for a rebucket.
fn names_upper(lines: &[String], phase: usize) -> bool {
    let (app, phase) = (hex::encode(APP), format!("phase={phase} "));
    let app = format!("application=\"{app}\" ");
    let named = [
        phase.as_str(),
        "path=\"8\" ",
        "repeats=1 ",
        &app,
        "WARN ",
        RECOMPUTED,
        "reason=\"missing\" ",
        "leaves=2 ",
    ];
    lines.iter().all(|line| has_all(line, &named))
}

/// The text of a line that tells of a lost node made up for, and of one that
/// is not.
const RECOMPUTED: &str = "recomputed from this node's own leaves and matches the committed hash";
const UNPROVEN: &str = "this node's leaves do not match the committed hash; this archive's sizes \
                        may differ from the others'";
const UNRECORDED: &str = "this node has no record of the committed hash; this archive's sizes may \
                          differ from the others'";

/// A lost node of the adds changes neither the size a split goes by nor the
/// one a rebucket stores, and each reader names the node.
#[test]
fn a_size_over_a_lost_adds_node_is_whole_and_named() {
    let tree = Sized::new();
    tree.lose_upper(Phase::VertexAdds);
    let (sizes, lines) = warned(|| tree.sizes());
    assert_eq!(
        sizes,
        (Some(192), 192.into()),
        "GAP-ZERO: a size without the lost node"
    );
    assert!(
        lines.len() == 2 && names_upper(&lines, 0),
        "GAP-SILENT-ADDS: a size without a lost node was not told: {lines:?}"
    );
}

/// Nor does a lost node of the removes, without which removed data would
/// count again.
#[test]
fn a_size_over_a_lost_removes_node_is_whole_and_named() {
    let tree = Sized::new();
    tree.remove_upper();
    assert_eq!(tree.sizes(), (Some(96), 96.into()));
    tree.lose_upper(Phase::VertexRemoves);
    let (sizes, lines) = warned(|| tree.sizes());
    assert_eq!(
        sizes,
        (Some(96), 96.into()),
        "GAP-ZERO: a size without the lost node"
    );
    assert!(
        lines.len() == 2 && names_upper(&lines, 1),
        "GAP-SILENT-REMOVES: a size without a lost node was not told: {lines:?}"
    );
}

/// A head marker whose tree a reset deleted names an empty tree, not a loss.
#[test]
fn an_orphaned_head_is_an_empty_tree_and_no_gap() {
    let tree = Sized::new();
    tree.forest()
        .write_head_version(&APP, Phase::VertexRemoves, 5)
        .unwrap();
    let (sizes, lines) = warned(|| tree.sizes());
    assert_eq!(sizes, (Some(192), 192.into()));
    assert!(
        lines.is_empty(),
        "ORPHAN-WARNED: an empty tree was told as a loss: {lines:?}"
    );
}

/// A whole store's sizes, with and without memoized sums, and no line.
#[test]
fn a_whole_store_is_sized_as_ever_without_a_line() {
    let tree = Sized::new();
    tree.remove_upper();
    for cold in [false, true] {
        if cold {
            for phase in quil_forest::PHASES {
                tree.forest().clear_size_index(&APP, phase).unwrap();
            }
        }
        let (sizes, lines) = warned(|| tree.sizes());
        assert_eq!(sizes, (Some(96), 96.into()));
        assert_eq!(
            tree.open()
                .unified_live_size_at_bits(&APP, &[true])
                .unwrap(),
            Some(0)
        );
        assert!(lines.is_empty(), "WHOLE-WARNED: {lines:?}");
    }
}

/// A size read each frame warns at its 1st, 2nd, 4th and 8th loss, with the
/// count, on one node and its execution branches together.
#[test]
fn repeats_of_a_gap_are_counted_and_warned_ever_less() {
    let tree = Sized::new();
    tree.lose_upper(Phase::VertexAdds);
    let node = tree.open();
    let (_, lines) = warned(|| {
        for _ in 0..10 {
            node.unified_live_size_at_bits(&APP, &[]).unwrap();
        }
    });
    let repeats: Vec<bool> = ["repeats=1 ", "repeats=2 ", "repeats=4 ", "repeats=8 "]
        .iter()
        .zip(&lines)
        .map(|(count, line)| line.contains(count))
        .collect();
    assert!(
        lines.len() == 4 && repeats == [true; 4],
        "GAP-REPEATS: ten reads warned {} lines: {lines:?}",
        lines.len()
    );
}

/// The readers this node decides by answer "unknown" over a loss and over a
/// head that cannot be read, never "empty".
#[test]
fn local_readers_do_not_take_a_loss_for_an_empty_tree() {
    let tree = Sized::new();
    let stats = tree.open().dump_app_forest_stats(&APP).unwrap();
    assert_eq!(stats.unified[0].0, 4, "the whole tree is counted");
    tree.lose_upper(Phase::VertexAdds);
    let node = tree.open();
    assert!(
        node.unified_live_size_checked(&APP, &[]).is_err(),
        "UNKNOWN-EMPTY: a size over a loss was given as whole"
    );
    assert_eq!(
        node.unified_live_size_checked(&APP, &[false]).unwrap(),
        Some(96),
        "the half the store holds is known"
    );
    let count = |bits| node.unified_subtree_leaf_count_checked("vertex", "adds", &APP, bits);
    assert_eq!(count(&[]), Some(4), "the root holds this count");
    assert_eq!(count(&[true, false, false, false]), None);

    let (head, _) = tree
        .forest()
        .head_version_put(&APP, Phase::VertexAdds, 1)
        .unwrap();
    tree.db.put(&head, b"bad").unwrap();
    let node = tree.open();
    assert!(node.unified_live_size_checked(&APP, &[false]).is_err());
    assert!(node.dump_app_forest_stats(&APP).is_err());
    assert!(
        node.serve_forest_head(&APP, 0).is_none(),
        "a peer is told of no head"
    );
}

/// An empty subtree is settled by empty roots. One whose root the store lost,
/// or whose head cannot be read, is not.
#[test]
fn empty_roots_settle_no_subtree_the_store_cannot_read() {
    let tree = Sized::new();
    let settle =
        |app: [u8; 32], bits: &[bool]| tree.open().settle_synced_subtree(&app, bits, &[[0; 32]; 4]);
    assert!(settle([0x22; 32], &[]).unwrap(), "no tree at all");
    assert!(
        settle(APP, &[false, true]).unwrap(),
        "an empty part of a whole tree"
    );
    tree.forest()
        .write_head_version(&APP, Phase::VertexRemoves, 5)
        .unwrap();
    assert!(
        settle(APP, &[false, true]).unwrap(),
        "the head of a reset tree"
    );

    let root = tree.newest_node(Phase::VertexAdds, 0);
    let held = tree.db.get(&root).unwrap().unwrap();
    tree.db.delete(&root).unwrap();
    for bits in [&[][..], &[false, true]] {
        let settled = settle(APP, bits);
        assert!(
            matches!(settled, Ok(false)),
            "SETTLED-LOST: a lost root settled as empty: {settled:?}"
        );
    }
    tree.db.put(&root, held).unwrap();
    assert!(settle(APP, &[false, true]).unwrap());

    let (head, _) = tree
        .forest()
        .head_version_put(&APP, Phase::VertexAdds, 1)
        .unwrap();
    tree.db.put(&head, b"bad").unwrap();
    let settled = settle(APP, &[false, true]);
    assert!(
        settled.is_err(),
        "SETTLED-LOST: an unread head settled as empty: {settled:?}"
    );
}

/// A sync restores a tree whose root the store lost: it reads the tree as
/// absent, not as damage it cannot go on from, and fetches every leaf again.
#[test]
fn a_sync_restores_a_tree_whose_root_was_lost() {
    let (source, tree) = (Sized::new(), Sized::new());
    let phase = Phase::VertexAdds;
    let (version, root) = source.open().serve_forest_head(&APP, 0).unwrap();
    let forest = source.forest();
    let reader = forest.shard_phase_reader(&APP, phase);
    tree.db.delete(tree.newest_node(phase, 0)).unwrap();

    let node = tree.open();
    let lost = tree.forest().app_subtree_root(&APP, phase, version, &[]);
    assert!(lost.is_err(), "premise: lost");
    let anchor = quil_forest::SubtreeSyncAnchor::AppRoot(root);
    let mut plan = node
        .prepare_phase_sync(&reader, version, &APP, 0, &[], Some(anchor), None)
        .expect("SYNC-REFUSED: a lost root stops its own repair");
    assert_eq!(plan.remaining().len(), 4);
    let blobs: Vec<_> = plan
        .remaining()
        .iter()
        .map(|(key, _)| vec![key[0]; 48])
        .collect();
    node.apply_sync_chunk(&mut plan, &blobs).unwrap();
    assert_eq!(node.finish_phase_sync(&plan).unwrap(), root);
    assert_eq!(node.serve_forest_head(&APP, 0).unwrap().1, root);
}

/// A rewind over a head whose root the store lost restores the target. Of a
/// part of the application, whose target a search from the head would find, it
/// says that the target is not held here: its caller then asks an archive.
#[test]
fn a_rewind_over_a_lost_root_restores_its_target_or_has_none_here() {
    let tree = Sized::new();
    let upper = quil_forest::encode_shard_bit_path(&APP, &[true]);
    let roots = |filter: &[u8]| tree.open().capture_committed_shard(filter).unwrap().roots;
    let (whole, part) = (roots(&APP), roots(&upper));
    let node = tree.open();
    node.add_vertex(&Sized::vertex(0x83), &[0x83; 48]).unwrap();
    node.commit(2).unwrap();
    drop(node);
    assert_ne!(roots(&APP), whole, "premise: changed since");
    tree.db
        .delete(tree.newest_node(Phase::VertexAdds, 0))
        .unwrap();

    let error = tree
        .open()
        .rewind_app_shard(&upper, &part)
        .expect_err("nothing was found")
        .to_string();
    assert!(
        error.contains("not retained here"),
        "PART-NOT-ASKED-FOR: {error}"
    );
    let rewound = tree.open().rewind_app_shard(&APP, &whole);
    assert!(rewound.is_ok(), "REWIND-REFUSED: {rewound:?}");
    assert_eq!(roots(&APP), whole);
}

/// A head whose root the store lost is not indexed as an empty tree.
#[test]
fn a_lost_root_is_not_indexed_as_an_empty_tree() {
    let tree = Sized::new();
    tree.db
        .delete(tree.newest_node(Phase::VertexAdds, 0))
        .unwrap();
    tree.open().index_synced_root(&APP, 0, &[0; 32], 7).unwrap();
    assert_eq!(
        tree.store
            .get_root_version("vertex", "adds", &APP, &[0; 32])
            .unwrap(),
        None,
        "LOST-INDEXED"
    );
}

/// The proof of a vertex in a split application states the root of every
/// shard. One whose root the store lost fails it: with a zero in its place the
/// proof would verify against no header.
#[test]
fn a_membership_proof_fails_over_a_shard_whose_root_was_lost() {
    let tree = Sized::opened(tempfile::tempdir().unwrap(), &{
        let mut options = rocksdb::Options::default();
        options.create_if_missing(true);
        options
    });
    let open = || {
        let node = tree.open();
        node.set_unified_tree(false);
        node.set_shard_partition(APP, 1);
        node
    };
    let (own, sibling) = (Sized::vertex(0x01), Sized::vertex(0x81));
    let node = open();
    for location in [&own, &sibling] {
        node.add_vertex(location, b"held").unwrap();
    }
    node.commit(1).unwrap();
    drop(node);
    let shard = quil_hypergraph::shard_key_for_location(&own);
    let prove = || {
        let vertex = (own.to_id().to_vec(), Vec::new());
        open().build_membership_proof("vertex", "adds", &shard, &[vertex])
    };
    assert!(prove().is_ok(), "premise: both are held");
    let sibling = Forest::addr_path_shard_id(&APP, &[0x81 >> 2]);
    tree.db
        .delete(tree.newest_shard_node(&sibling, Phase::VertexAdds, 0))
        .unwrap();
    assert!(prove().is_err(), "PROOF-STATES-ZERO");
}

/// A node read that fails, where a lost one reads as absent, reaches each
/// checked reader's caller, and the sizes are right once it succeeds.
#[test]
fn a_failed_node_read_is_unknown_until_it_succeeds() {
    let tree = Sized::new();
    let phase = Phase::VertexAdds;
    let head = tree.forest().read_head_version(&APP, phase).unwrap();
    let head = head.expect("a committed tree");
    let upper = [true, false, false, false];
    let roots = tree.open().capture_committed_shard(&APP).unwrap().roots;
    tree.forest().clear_size_index(&APP, phase).unwrap();
    let row = tree.newest_node(phase, 1);
    let held = tree.db.get(&row).unwrap().unwrap();
    tree.db.put(&row, b"bad").unwrap();

    let node = tree.open();
    for _ in 0..2 {
        for bits in [&[][..], &upper] {
            assert!(node.unified_live_size_checked(&APP, bits).is_err());
            assert!(node
                .unified_phase_layout_checked(&APP, 0, head, bits)
                .is_err());
        }
        assert_eq!(
            node.unified_subtree_leaf_count_checked("vertex", "adds", &APP, &upper),
            None
        );
        assert!(node.settle_synced_subtree(&APP, &upper, &roots).is_err());
    }

    tree.db.put(&row, held).unwrap();
    for (bits, leaves) in [(&[][..], 4), (&upper, 2)] {
        let size = leaves * 48;
        assert_eq!(
            node.unified_live_size_checked(&APP, bits).unwrap(),
            Some(size)
        );
        assert_eq!(
            node.unified_phase_layout_checked(&APP, 0, head, bits)
                .unwrap(),
            (leaves, size.into())
        );
        assert_eq!(
            node.unified_subtree_leaf_count_checked("vertex", "adds", &APP, bits),
            Some(leaves)
        );
    }
    assert!(node.settle_synced_subtree(&APP, &[], &roots).unwrap());
}

/// A node row that cannot be read is made up for like a missing one, and told
/// as what it is.
#[test]
fn a_split_size_over_an_unreadable_node_is_whole() {
    for (nibbles, leaves) in [(1, "leaves=2 "), (0, "leaves=4 ")] {
        let tree = Sized::new();
        let phase = Phase::VertexAdds;
        tree.forest().clear_size_index(&APP, phase).unwrap();
        tree.db
            .put(tree.newest_node(phase, nibbles), b"bad")
            .unwrap();
        let (size, lines) = tree.split();
        assert_eq!(size, Some(192), "GAP-UNREAD: {lines:?}");
        assert!(
            lines.len() == 1
                && has_all(
                    &lines[0],
                    &[
                        "WARN ",
                        "a stored tree node cannot be read; its size was ",
                        RECOMPUTED,
                        "reason=\"unreadable\" ",
                        leaves,
                    ]
                ),
            "GAP-UNREAD: {lines:?}"
        );
    }
}

/// Leaves that do not give the node's hash are not counted: the size is what
/// it was, the frame goes on, and an error names the store as damaged.
#[test]
fn a_split_size_without_proof_is_what_it_was_and_told_as_an_error() {
    let tree = Sized::new();
    let phase = Phase::VertexAdds;
    tree.lose_value(phase, 0x82);
    tree.lose_upper(phase);
    let (size, lines) = tree.split();
    assert_eq!(size, Some(96), "GAP-UNPROVEN: {lines:?}");
    assert!(
        lines.len() == 1 && has_all(&lines[0], &unproven("a stored tree node is missing and ")),
        "GAP-UNPROVEN: {lines:?}"
    );
}

/// What an error line says of the upper half without one of its leaves.
fn unproven(told: &str) -> [&str; 5] {
    [
        "ERROR ",
        told,
        UNPROVEN,
        "why=its 1 leaves give another hash ",
        "path=\"8\" ",
    ]
}

/// A row that cannot be read, and that nothing makes up for, gives no split
/// size, as this node alone would order the children by a guess. The same
/// node goes on once the row reads.
#[test]
fn a_split_size_is_an_error_while_its_tree_cannot_be_read() {
    let phase = Phase::VertexAdds;
    for (what, tells) in [
        ("head", vec!["WARN ", "reason=\"unreadable: "]),
        (
            "node",
            unproven("a stored tree node cannot be read and ").to_vec(),
        ),
    ] {
        let tree = Sized::new();
        let row = if what == "head" {
            tree.forest().head_version_put(&APP, phase, 1).unwrap().0
        } else {
            tree.lose_value(phase, 0x82);
            tree.forest().clear_size_index(&APP, phase).unwrap();
            tree.newest_node(phase, 1).to_vec()
        };
        let held = tree.db.get(&row).unwrap().unwrap().to_vec();
        tree.db.put(&row, b"bad").unwrap();
        let node = tree.open();
        let size = || node.unified_live_size_at_bits(&APP, &[]);
        let (size_then, lines) = warned(size);
        assert!(
            matches!(
                size_then,
                Err(quil_types::error::QuilError::ExecutionUnavailable(_))
            ),
            "SPLIT-GUESS-{what}: {size_then:?}"
        );
        assert!(
            lines.len() == 1 && has_all(&lines[0], &tells),
            "{what}: {lines:?}"
        );
        assert!(size().is_err(), "SPLIT-GUESS-{what}: the second time");

        tree.db.put(&row, held).unwrap();
        // The lost value of a node that is held counts as nothing.
        let mended = if what == "head" { 192 } else { 144 };
        assert_eq!(size().unwrap(), Some(mended), "{what}");
    }
}

/// A lost root is proven by the record of the root of that very version, and
/// is never an empty tree; without the record its leaves are not counted.
#[test]
fn a_lost_root_is_proven_by_its_own_record() {
    let tree = Sized::new();
    let phase = Phase::VertexAdds;
    // Another version, whose root is recorded too.
    tree.remove_upper();
    let node = tree.open();
    node.add_vertex(&Sized::vertex(0x03), &[3; 48]).unwrap();
    node.commit(3).unwrap();
    assert_eq!(tree.split(), (Some(144), vec![]));
    let head = tree.forest().read_head_version(&APP, phase).unwrap();
    let head = head.expect("a committed tree");
    let root = tree
        .store
        .root_at_version("vertex", "adds", &APP, head)
        .unwrap()
        .expect("the root's record");

    tree.forest().clear_size_index(&APP, phase).unwrap();
    tree.db.delete(tree.newest_node(phase, 0)).unwrap();
    let (size, lines) = tree.split();
    assert_eq!(size, Some(144), "GAP-ROOT: {lines:?}");
    assert!(
        lines.len() == 1 && has_all(&lines[0], &["WARN ", RECOMPUTED, "leaves=5 ", "depth=0 "]),
        "GAP-ROOT: {lines:?}"
    );

    let record = crate::encoding::hypergraph_root_version_key("vertex", "adds", &APP, &root);
    assert!(tree.db.get(&record).unwrap().is_some());
    tree.db.delete(&record).unwrap();
    let (size, lines) = tree.split();
    // Nothing added, and two vertices removed.
    assert_eq!(size, Some(0), "GAP-ROOT: {lines:?}");
    assert!(
        lines.len() == 1 && has_all(&lines[0], &["ERROR ", UNRECORDED, "no record of the root"]),
        "GAP-ROOT: {lines:?}"
    );
}

/// The records of a tree's roots, by version: the newest frame's where two
/// have one version, and never those of another tree.
#[test]
fn a_root_is_found_by_its_version() {
    let tree = Sized::new();
    let put = |app: &[u8], root: [u8; 32], version, frame| {
        let txn = tree.store.new_transaction(false).unwrap();
        tree.store
            .put_root_version(txn.as_ref(), "vertex", "adds", app, &root, version, frame)
            .unwrap();
        txn.commit().unwrap();
    };
    let app = [0x33; 32];
    put(&app, [1; 32], 7, 20);
    put(&app, [2; 32], 7, 30);
    put(&app, [3; 32], 7, 10);
    put(&app, [4; 32], 8, 40);
    put(&[&app[..], &[0; 4]].concat(), [0; 32], 9, 50);
    let find = |version| {
        tree.store
            .root_at_version("vertex", "adds", &app, version)
            .unwrap()
    };
    assert_eq!(
        find(7),
        Some([2; 32]),
        "ROOT-VERSION: another root was found"
    );
    assert_eq!(find(8), Some([4; 32]));
    assert_eq!(find(9), None);
    assert_eq!(
        tree.store
            .root_at_version("vertex", "removes", &app, 7)
            .unwrap(),
        None
    );
}

fn overlay_store(
    overlay: Arc<quil_forest::ExecutionOverlay>,
) -> quil_types::error::Result<Arc<dyn HypergraphStore>> {
    Ok(Arc::new(OverlayHypergraphStore::new(overlay)))
}

/// An execution branch of `node`, as a frame gets one. The node's own size
/// record is loaded, from before any damage: that is no read of the tree.
fn branch(node: &HypergraphCrdt) -> Arc<HypergraphCrdt> {
    let limits = quil_hypergraph::ExecutionForkLimits {
        overlay: quil_forest::OverlayLimits {
            max_delta_bytes: 16 << 20,
            max_delta_entries: 100_000,
            max_record_bytes: 2 << 20,
            max_read_bytes: 128 << 20,
            max_read_operations: 100_000,
            max_cursors: 32,
        },
        max_metadata_entries: 10_000,
        max_metadata_bytes: 4 << 20,
    };
    let capture = node.lock_execution_capture().unwrap();
    capture.fork(limits, overlay_store).unwrap().crdt
}

/// Frames run on branches of one node, and all go by one proof of a lost
/// node, whether its leaves gave the hash or not.
#[test]
fn a_later_frame_does_not_read_the_leaves_again() {
    for proven in [true, false] {
        let tree = Sized::new();
        tree.open().warm_sizes(&[APP]).unwrap();
        if !proven {
            tree.lose_value(Phase::VertexAdds, 0x82);
        }
        tree.lose_upper(Phase::VertexAdds);
        let node = tree.open();
        node.warm_sizes(&[APP]).unwrap();
        assert_eq!(node.lost_node_rebuilds(), 0);
        let whole = if proven { 192 } else { 96 };
        for _ in 0..3 {
            let frame = branch(&node);
            for _ in 0..2 {
                let size = frame.unified_live_size_at_bits(&APP, &[]).unwrap();
                assert_eq!(size, Some(whole));
            }
        }
        node.unified_live_size_at_bits(&APP, &[]).unwrap();
        assert_eq!(
            node.lost_node_rebuilds(),
            1,
            "GAP-AGAIN: a later frame paid for the proof again"
        );
    }
}

/// A row that cannot be read fails a branch, whose frame then runs on the
/// node itself. That answers, and the next branch goes by its proof.
#[test]
fn a_branch_that_met_an_unreadable_node_does_not_fail_again() {
    let tree = Sized::new();
    let phase = Phase::VertexAdds;
    tree.open().warm_sizes(&[APP]).unwrap();
    tree.forest().clear_size_index(&APP, phase).unwrap();
    tree.db.put(tree.newest_node(phase, 1), b"bad").unwrap();
    let node = tree.open();
    node.warm_sizes(&[APP]).unwrap();
    let size = |node: &HypergraphCrdt| node.unified_live_size_at_bits(&APP, &[]);
    assert!(size(&branch(&node)).is_err());
    assert_eq!(size(&node).unwrap(), Some(192));
    for _ in 0..2 {
        assert_eq!(
            size(&branch(&node)).ok(),
            Some(Some(192)),
            "GAP-LOOP: a later branch failed on the same row"
        );
    }
    assert_eq!(node.lost_node_rebuilds(), 1);
}

/// A node whose size could not be proven has its real size once its row reads
/// again, on the running node and on its branches.
#[test]
fn a_node_that_reads_again_has_its_real_size_without_a_restart() {
    for (damage, in_branch) in [(false, false), (false, true), (true, false), (true, true)] {
        let tree = Sized::new();
        let phase = Phase::VertexAdds;
        tree.open().warm_sizes(&[APP]).unwrap();
        let node = tree.open();
        node.warm_sizes(&[APP]).unwrap();
        let row = tree.newest_node(phase, 1);
        let held = tree.db.get(&row).unwrap().unwrap().to_vec();
        let value = tree.value_row(phase, 0x82);
        let kept = tree.db.get(&value).unwrap().unwrap().to_vec();
        tree.lose_value(phase, 0x82);
        tree.lose_upper(phase);
        if damage {
            tree.db.put(&row, b"bad").unwrap();
        }
        // Unread and unproven is an error; missing leaves out the part.
        let was = if damage { None } else { Some(Some(96)) };
        let size = |node: &HypergraphCrdt| node.unified_live_size_at_bits(&APP, &[]).ok();
        for _ in 0..2 {
            assert_eq!(size(&node), was);
            assert_eq!(size(&branch(&node)), was);
        }
        assert_eq!(node.lost_node_rebuilds(), 1);

        tree.db.put(&value, kept).unwrap();
        tree.db.put(&row, held).unwrap();
        let read = if in_branch {
            size(&branch(&node))
        } else {
            size(&node)
        };
        assert_eq!(
            read,
            Some(Some(192)),
            "GAP-STICKS: unreadable {damage}, in a branch {in_branch}"
        );
        assert_eq!(node.lost_node_rebuilds(), 1, "nothing left to prove");
    }
}

/// The records are searched for a lost root's once: the node goes on by what
/// it found when they are gone.
#[test]
fn many_reads_over_a_lost_root_search_the_records_once() {
    let tree = Sized::new();
    let phase = Phase::VertexAdds;
    let head = tree.forest().read_head_version(&APP, phase).unwrap();
    let root = tree
        .store
        .root_at_version("vertex", "adds", &APP, head.unwrap())
        .unwrap()
        .expect("the root's record");
    tree.forest().clear_size_index(&APP, phase).unwrap();
    tree.db.delete(tree.newest_node(phase, 0)).unwrap();
    let node = tree.open();
    let size = |node: &HypergraphCrdt| node.unified_live_size_at_bits(&APP, &[]).unwrap();
    assert_eq!(size(&node), Some(192));
    let record = crate::encoding::hypergraph_root_version_key("vertex", "adds", &APP, &root);
    tree.db.delete(&record).unwrap();
    for _ in 0..5 {
        assert_eq!(
            size(&node),
            Some(192),
            "ROOT-SCANS: the records were read again"
        );
    }
    assert_eq!(size(&tree.open()), Some(0), "a node started now finds none");
}

/// Options of a store with a block for every row, so damage is of one row.
pub(super) fn a_block_a_row() -> rocksdb::Options {
    let mut options = rocksdb::Options::default();
    options.create_if_missing(true);
    options.set_compression_type(rocksdb::DBCompressionType::None);
    let mut table = rocksdb::BlockBasedOptions::default();
    table.set_block_size(1);
    options.set_block_based_table_factory(&table);
    options
}

/// The record of a lost root fails to read once and then reads: no split size
/// is given and no bucket stored without it, and the next split size goes by
/// it, in the same frame and although the buckets just failed to read it too.
#[test]
fn a_record_that_failed_to_read_is_read_again_for_the_next_split_size() {
    let options = a_block_a_row();
    let tree = Sized::filled(tempfile::tempdir().unwrap(), &options);
    let phase = Phase::VertexAdds;
    let node = tree.open();
    node.rebucket_app(&APP).unwrap();
    assert_eq!(node.total_size(), 192.into());
    let record = tree.lone_record();
    tree.forest().clear_size_index(&APP, phase).unwrap();
    tree.db.delete(tree.newest_node(phase, 0)).unwrap();
    tree.db.flush().unwrap();
    let flip = || crate::test_damage::flip_in_table(tree.dir.path(), &record);
    flip();

    let size = || node.unified_live_size_at_bits(&APP, &[]).ok();
    node.record_prover_root(10, Vec::new());
    let (sizes, lines) = warned(|| {
        let first = size();
        let stored = node.rebucket_app(&APP);
        assert!(
            stored.is_err() && node.total_size() == 192.into(),
            "BUCKET-GUESS: stored without the record: {stored:?}, {}",
            node.total_size()
        );
        [first, size()]
    });
    assert_eq!(
        sizes, [None; 2],
        "RECORD-GUESS: a size without the record to prove the leaves by"
    );
    assert!(
        lines
            .iter()
            .all(|line| line.contains("record of the committed hash cannot be read")),
        "{lines:?}"
    );
    flip();
    assert_eq!(
        size(),
        Some(Some(192)),
        "RECORD-HELD: a split size went by the failed read"
    );
    node.rebucket_app(&APP)
        .expect("BUCKET-STICKS: the record reads");
    assert_eq!(node.total_size(), 192.into());
}

/// A tree committed before heads were stored has none, but its root's record
/// tells of it: a root of it that cannot be read, and that nothing proves, is
/// an error and not an empty tree.
#[test]
fn an_unproven_root_without_a_head_gives_no_split_size() {
    for why in ["mismatch", "limit", "record"] {
        let tree = Sized::filled(tempfile::tempdir().unwrap(), &a_block_a_row());
        let phase = Phase::VertexAdds;
        let record = tree.lone_record();
        let head = tree.forest().head_version_put(&APP, phase, 0).unwrap().0;
        tree.db.delete(&head).unwrap();
        tree.forest().clear_size_index(&APP, phase).unwrap();
        let size = |node: &HypergraphCrdt| node.unified_live_size_at_bits(&APP, &[]);
        assert_eq!(size(&tree.open()).unwrap(), Some(192), "a tree that reads");
        tree.forest().clear_size_index(&APP, phase).unwrap();

        let root = tree.newest_node(phase, 0);
        let held = tree.db.get(&root).unwrap().unwrap().to_vec();
        tree.db.put(&root, b"bad").unwrap();
        tree.db.flush().unwrap();
        let mut node = tree.open();
        match why {
            "mismatch" => tree.lose_value(phase, 0x82),
            "limit" => node.set_rebuild_limits(quil_forest::RebuildLimits {
                leaves: 1,
                ..Default::default()
            }),
            _ => crate::test_damage::flip_in_table(tree.dir.path(), &record),
        }
        let unproven = size(&node);
        assert!(
            matches!(
                unproven,
                Err(quil_types::error::QuilError::ExecutionUnavailable(_))
            ),
            "SPLIT-HEADLESS-{why}: {unproven:?}"
        );

        tree.db.put(&root, held).unwrap();
        // The lost value of a node that is held counts as nothing.
        let mended = if why == "mismatch" { 144 } else { 192 };
        assert_eq!(size(&node).unwrap(), Some(mended), "{why}");
    }
}

/// Such a tree with no record of its root either is not taken for one that was
/// never committed: it holds keys. One that holds none counts as nothing.
#[test]
fn an_unreadable_root_that_nothing_tells_of_is_no_empty_tree() {
    let tree = Sized::filled(tempfile::tempdir().unwrap(), &a_block_a_row());
    let phase = Phase::VertexAdds;
    let forest = tree.forest();
    let head = forest.read_head_version(&APP, phase).unwrap().unwrap();
    let hash = forest.shard_phase_root(&APP, phase, head).unwrap().unwrap();
    let record = crate::encoding::hypergraph_root_version_key("vertex", "adds", &APP, &hash);
    assert!(tree.db.get(&record).unwrap().is_some());
    tree.db.delete(&record).unwrap();
    let marker = forest.head_version_put(&APP, phase, 0).unwrap().0;
    tree.db.delete(&marker).unwrap();
    forest.clear_size_index(&APP, phase).unwrap();
    let size = |node: &HypergraphCrdt| node.unified_live_size_at_bits(&APP, &[]);
    // The other three phases were never committed, and count as nothing.
    assert_eq!(size(&tree.open()).unwrap(), Some(192), "a tree that reads");

    forest.clear_size_index(&APP, phase).unwrap();
    let root = tree.newest_node(phase, 0);
    let held = tree.db.get(&root).unwrap().unwrap().to_vec();
    tree.db.put(&root, b"bad").unwrap();
    let node = tree.open();
    let unproven = size(&node);
    assert!(
        matches!(
            unproven,
            Err(quil_types::error::QuilError::ExecutionUnavailable(_))
        ),
        "SPLIT-UNTOLD: {unproven:?}"
    );
    tree.db.put(&root, held).unwrap();
    assert_eq!(size(&node).unwrap(), Some(192), "the row reads again");
}

/// Leaf values that cannot be read give no size at all, over a lost node and
/// under a held one: the frame must not apply on a guess.
#[test]
fn unreadable_leaf_values_are_an_error() {
    for lost in [true, false] {
        let options = a_block_a_row();
        let dir = tempfile::tempdir().unwrap();
        let tree = Sized::filled(dir, &options);
        let phase = Phase::VertexAdds;
        if lost {
            tree.lose_upper(phase);
        } else {
            tree.forest().clear_size_index(&APP, phase).unwrap();
        }
        let value = tree.db.get(tree.value_row(phase, 0x82)).unwrap().unwrap();
        tree.db.flush().unwrap();
        let Sized { dir, db, store } = tree;
        drop((db, store));
        crate::test_damage::flip_in_table(dir.path(), &value);

        let tree = Sized::opened(dir, &options);
        let node = tree.open();
        let size = node.unified_live_size_at_bits(&APP, &[]);
        assert!(
            matches!(
                size,
                Err(quil_types::error::QuilError::ExecutionUnavailable(_))
            ),
            "GAP-VALUES: a size without unread values was given: {size:?}"
        );
        assert_eq!(
            node.unified_live_size_at_bits(&APP, &[false]).unwrap(),
            Some(96),
            "the other half is read"
        );
    }
}

/// A tree that lost its head marker, after its first version was pruned, does
/// not count as nothing: the store of another archive that kept the marker
/// sizes it, and rewards by it. Phases never committed still count as nothing.
#[test]
fn a_tree_without_its_head_marker_is_no_empty_tree() {
    let (whole, lost) = (Sized::new(), Sized::new());
    let phase = Phase::VertexAdds;
    for tree in [&whole, &lost] {
        let first = tree.newest_node(phase, 0);
        let node = tree.open();
        node.add_vertex(&Sized::vertex(0x83), &[0x83; 48]).unwrap();
        node.commit(2).unwrap();
        assert_ne!(tree.newest_node(phase, 0), first, "a second version");
        tree.db.delete(&first).unwrap();
        tree.forest().clear_size_index(&APP, phase).unwrap();
    }
    let size = |tree: &Sized| tree.open().unified_live_size_at_bits(&APP, &[]);
    assert_eq!(size(&whole).unwrap(), Some(240));
    assert_eq!(size(&lost).unwrap(), Some(240));

    let forest = lost.forest();
    let head = forest.read_head_version(&APP, phase).unwrap().unwrap();
    let marker = forest.head_version_put(&APP, phase, head).unwrap().0;
    let held = lost.db.get(&marker).unwrap().unwrap().to_vec();
    lost.db.delete(&marker).unwrap();
    let unmarked = size(&lost);
    assert!(
        matches!(
            unmarked,
            Err(quil_types::error::QuilError::ExecutionUnavailable(_))
        ),
        "HEADLESS-ZERO: {unmarked:?} where the other archive has 240"
    );
    let rebucketed = lost.open().rebucket_app(&APP);
    assert!(rebucketed.is_err(), "HEADLESS-BUCKET: {rebucketed:?}");
    lost.db.put(&marker, held).unwrap();
    assert_eq!(size(&lost).unwrap(), Some(240), "the marker is back");
}

/// A size read that a reset of its phase overtakes can leave a size row in the
/// emptied tree, as it holds no lock the reset waits for. The phase was still
/// reset, and counts as nothing.
#[test]
fn a_size_row_a_reset_left_behind_is_no_tree() {
    let phase = Phase::VertexAdds;
    let app = Sized::new();
    let left = || {
        let mut rows = app.forest_rows(phase);
        rows.retain(|key| key[Sized::tree_prefix(phase).len()] == b'z');
        rows
    };
    // Until a read loses the race between a node it read and its size row.
    let stranded = (1u64..10_000).find(|frame| {
        let node = app.open();
        if app.forest_rows(phase).is_empty() {
            for key in 1..=64 {
                node.add_vertex(&Sized::vertex(key * 3), &[key; 48])
                    .unwrap();
            }
            node.commit(*frame).unwrap();
        }
        assert!(!app.forest_rows(phase).is_empty(), "harness: no tree");
        app.forest().clear_size_index(&APP, phase).unwrap();
        std::thread::scope(|scope| {
            let read = scope.spawn(|| {
                // Either size, or an error of the moment, may be the answer.
                let _ = node.unified_live_size_at_bits(&APP, &[]);
            });
            while left().is_empty() && !read.is_finished() {
                std::hint::spin_loop();
            }
            node.reset_shard_forest_trees(&APP).unwrap();
        });
        !left().is_empty()
    });
    assert!(stranded.is_some(), "harness: no read lost the race");
    let forest = app.forest();
    assert_eq!(forest.read_head_version(&APP, phase).unwrap(), None);
    assert_eq!(app.forest_rows(phase), left(), "harness: a tree is left");

    let node = app.open();
    let size = node.unified_live_size_at_bits(&APP, &[]);
    assert!(
        matches!(size, Ok(Some(0))),
        "SIZE-ROW-TREE: {size:?} for a phase that was reset"
    );
    node.rebucket_app(&APP)
        .expect("SIZE-ROW-BUCKET: the size of a phase that was reset");
}

/// A leader has its shard's roots wherever nothing is lost: over an
/// application without data, over a half without data, and over a store that
/// got only its own half. A lost node above the shard is an error until it is
/// back.
#[test]
fn a_healthy_shard_has_its_roots_and_a_lost_node_ends_with_a_restore() {
    let halves = [vec![0u32], vec![128]];
    let filter = |half: u8| [&APP[..], &[half]].concat();
    let opened = |tree: &Sized| {
        let node = tree.open();
        node.set_app_shard_prefixes(APP, halves.to_vec());
        node
    };
    let empty = Sized::opened(tempfile::tempdir().unwrap(), &{
        let mut options = rocksdb::Options::default();
        options.create_if_missing(true);
        options
    });
    let none = [vec![0; 32], vec![0; 32], vec![0; 32], vec![0; 32]];
    for half in [0, 128] {
        let roots = opened(&empty).proposal_state_roots(&filter(half));
        assert_eq!(roots.expect("EMPTY-SHARD"), none);
    }
    assert_eq!(opened(&empty).proposal_state_roots(&APP).unwrap(), none);

    // Only the upper half's leaves: a split child without data, and what a
    // store of the upper half alone holds.
    let whole = Sized::new();
    let upper = Sized::opened(tempfile::tempdir().unwrap(), &{
        let mut options = rocksdb::Options::default();
        options.create_if_missing(true);
        options
    });
    let node = upper.open();
    for key in [0x81, 0x82] {
        node.add_vertex(&Sized::vertex(key), &[key; 48]).unwrap();
    }
    node.commit(1).unwrap();
    let child = opened(&upper).proposal_state_roots(&filter(0));
    // The tree's hash of no leaves, as the split's halves are hashed with.
    let no_leaves = b"SPARSE_MERKLE_PLACEHOLDER_HASH__".to_vec();
    let [adds, rest @ ..] = child.expect("EMPTY-CHILD");
    assert_eq!((adds, &rest[..]), (no_leaves, &none[1..]));
    let own = opened(&upper).proposal_state_roots(&filter(128));
    let own = own.expect("SUBTREE-ONLY");
    assert_ne!(own, none);
    assert_eq!(
        own,
        opened(&whole).proposal_state_roots(&filter(128)).unwrap()
    );

    // A shard under the node the tree's root names for the upper leaves.
    let deep = quil_forest::encode_shard_bit_path(&APP, &[true, false, false, false, false]);
    let own = opened(&upper).proposal_state_roots(&deep);
    let own = own.expect("SUBTREE-ONLY");
    assert_ne!(own, none);
    let row = whole.newest_node(Phase::VertexAdds, 1);
    let held = whole.db.get(&row).unwrap().unwrap().to_vec();
    whole.db.delete(&row).unwrap();
    let node = opened(&whole);
    let lost = node.proposal_state_roots(&deep);
    assert!(lost.is_err(), "LOST-NODE: {lost:?}");
    whole.db.put(&row, held).unwrap();
    assert_eq!(node.proposal_state_roots(&deep).unwrap(), own);
}
