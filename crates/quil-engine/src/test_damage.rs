//! Test support: a state tree of a store whose root node does not read.

use quil_forest::{CoordinatedDb, Forest, Phase};

/// The newest root node of one tree, overwritten so that no read decodes it.
pub(crate) struct UnreadRoot {
    db: CoordinatedDb,
    row: Box<[u8]>,
    held: Vec<u8>,
}

impl UnreadRoot {
    /// Damage the root of `phase` of `app`'s tree in `db`, and drop what could
    /// make up for it: the stored sizes, and the record of the root's hash.
    pub(crate) fn new(db: CoordinatedDb, app: &[u8; 32], phase: Phase) -> Self {
        let forest = Forest::with_namespace(db.clone(), quil_store::FOREST_NAMESPACE);
        forest.clear_size_index(app, phase).unwrap();
        let head = forest.read_head_version(app, phase).unwrap();
        let root = forest
            .shard_phase_root(app, phase, head.expect("a committed tree"))
            .unwrap()
            .expect("the root of its head");
        let (set, of) = match phase {
            Phase::VertexAdds => ("vertex", "adds"),
            Phase::VertexRemoves => ("vertex", "removes"),
            Phase::HyperedgeAdds => ("hyperedge", "adds"),
            Phase::HyperedgeRemoves => ("hyperedge", "removes"),
        };
        db.delete(quil_store::encoding::hypergraph_root_version_key(
            set, of, app, &root,
        ))
        .unwrap();

        let mut prefix = quil_store::FOREST_NAMESPACE.to_vec();
        prefix.extend_from_slice(&[3, 33, phase as u8]);
        prefix.extend_from_slice(app);
        prefix.push(b'n');
        // Then the node's version and its depth, eight bytes each.
        let depth = prefix.len() + 8;
        let (row, held) = db
            .iterator(rocksdb::IteratorMode::From(
                &prefix,
                rocksdb::Direction::Forward,
            ))
            .map(|row| row.unwrap())
            .take_while(|(key, _)| key.starts_with(&prefix))
            .filter(|(key, _)| key[depth..depth + 8] == [0; 8])
            .last()
            .expect("a root node");
        db.put(&row, b"bad").unwrap();
        Self {
            db,
            row,
            held: held.into_vec(),
        }
    }

    /// The row reads again.
    pub(crate) fn mend(self) {
        self.db.put(&self.row, &self.held).unwrap();
    }
}
