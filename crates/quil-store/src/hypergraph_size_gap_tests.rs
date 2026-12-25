use super::*;
use quil_forest::{CoordinatedDb, Forest, Phase};
use quil_hypergraph::{HypergraphCrdt, Location};
use std::sync::Mutex;

const APP: [u8; 32] = [0x11; 32];

/// The warn lines of the size reads, every field in them as `name=value`.
#[derive(Clone, Default)]
struct Warnings(Arc<Mutex<Vec<String>>>);

#[derive(Default)]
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
            && *metadata.level() == tracing::Level::WARN
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = Line::default();
        event.record(&mut line);
        self.0.lock().unwrap().push(line.0);
    }
}

/// What `read` returned and the lines it warned.
fn warned<T>(read: impl FnOnce() -> T) -> (T, Vec<String>) {
    let warnings = Warnings::default();
    let value = tracing::subscriber::with_default(warnings.clone(), read);
    let lines = std::mem::take(&mut *warnings.0.lock().unwrap());
    (value, lines)
}

/// A store with four vertices of 48 bytes, two in each half of the app.
struct Sized {
    _dir: tempfile::TempDir,
    db: CoordinatedDb,
    store: Arc<RocksHypergraphStore>,
}

impl Sized {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = CoordinatedDb::new(rocksdb::DB::open_default(dir.path()).unwrap());
        let store = Arc::new(RocksHypergraphStore::new(db.clone()));
        let tree = Self {
            _dir: dir,
            db,
            store,
        };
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

    fn forest(&self) -> Forest {
        Forest::with_namespace(self.db.clone(), FOREST_NAMESPACE)
    }

    /// The store as a restarted node opens it.
    fn open(&self) -> HypergraphCrdt {
        let node =
            HypergraphCrdt::new(self.store.clone(), Arc::new(quil_tries::ShaInclusionProver));
        node.set_forest(self.forest());
        node.set_unified_tree(true);
        node
    }

    /// Remove the upper half's two vertices.
    fn remove_upper(&self) {
        let node = self.open();
        for key in [0x81, 0x82] {
            node.remove_vertex(&Self::vertex(key)).unwrap();
        }
        node.commit(2).unwrap();
    }

    /// Lose the node of `phase` that holds the upper half, and the memoized
    /// sizes that would still answer for it.
    fn lose_upper(&self, phase: Phase) {
        self.forest().clear_size_index(&APP, phase).unwrap();
        self.db.delete(self.newest_node(phase, 1)).unwrap();
    }

    /// The row key of the newest node of `phase`, `nibbles` levels deep.
    fn newest_node(&self, phase: Phase, nibbles: u64) -> Box<[u8]> {
        let mut prefix = FOREST_NAMESPACE.to_vec();
        prefix.extend_from_slice(&[3, 33, phase as u8]);
        prefix.extend_from_slice(&APP);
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

    /// The live size both consensus readers give, each on a node of its own.
    fn sizes(&self) -> (Option<u64>, num_bigint::BigInt) {
        let split = self.open().unified_live_size_at_bits(&APP, &[]);
        let node = self.open();
        node.rebucket_app(&APP).unwrap();
        (split, node.total_size())
    }
}

/// Whether every line names the lost upper half of `phase`.
fn names_upper(lines: &[String], phase: usize) -> bool {
    // The app and an empty bit path.
    let shard = format!("shard={}0000 ", hex::encode(APP));
    lines.iter().all(|line| {
        [
            shard.as_str(),
            &format!("phase={phase} "),
            "path=\"8\" ",
            "reason=\"node absent\" ",
            "repeats=1 ",
        ]
        .iter()
        .all(|field| line.contains(field))
    })
}

/// A lost node of the adds makes a size smaller. The value stays what it was
/// (every node must size a shard alike), and each reader names the node.
#[test]
fn a_size_over_a_lost_adds_node_is_kept_and_named() {
    let tree = Sized::new();
    tree.lose_upper(Phase::VertexAdds);
    let (sizes, lines) = warned(|| tree.sizes());
    assert_eq!(sizes, (Some(96), 96.into()), "the value changed");
    assert!(
        lines.len() == 2 && names_upper(&lines, 0),
        "GAP-SILENT-ADDS: a size without a lost node was not told: {lines:?}"
    );
}

/// A lost node of the removes makes a size larger: removed data counts again.
#[test]
fn a_size_over_a_lost_removes_node_is_kept_and_named() {
    let tree = Sized::new();
    tree.remove_upper();
    assert_eq!(tree.sizes(), (Some(96), 96.into()));
    tree.lose_upper(Phase::VertexRemoves);
    let (sizes, lines) = warned(|| tree.sizes());
    assert_eq!(sizes, (Some(192), 192.into()), "the value changed");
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
            tree.open().unified_live_size_at_bits(&APP, &[true]),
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
            node.unified_live_size_at_bits(&APP, &[]);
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
