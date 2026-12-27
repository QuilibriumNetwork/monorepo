//! Damage a test does to a forest's stored rows.

use anyhow::Context;

use super::*;

impl Forest {
    /// Lose the node at `nibble` under the root of `app_address`'s `phase`
    /// tree, every memoized sum of that tree, and the values of the last leaf
    /// under the node, so that its leaves do not prove it.
    pub fn lose_unproven(&self, app_address: &[u8], phase: Phase, nibble: u8) -> Result<()> {
        let Backend::Rocks { db, namespace } = &self.backend else {
            anyhow::bail!("only stored rows can be lost");
        };
        let version = self
            .read_head_version(app_address, phase)?
            .context("a committed tree")?;
        let tree = TreeId::shard_phase(app_address, phase);
        let store = self.store(&tree);
        let root = NodeKey::new(version, NibblePath::new(vec![]));
        let Some(Node::Internal(node)) = store.get_node_option(&root)? else {
            anyhow::bail!("a root over several leaves");
        };
        let (at, child) = node
            .children_sorted()
            .find(|(at, _)| at.as_usize() == usize::from(nibble))
            .context("a node there")?;
        let row = |tag: u8, key: &[u8]| {
            let mut row = namespace.clone();
            row.extend_from_slice(&tree.prefix());
            row.push(tag);
            row.extend_from_slice(key);
            row
        };
        let lost = root.gen_child_node_key(child.version, at);
        self.clear_size_index(app_address, phase)?;
        db.delete(row(b'n', &borsh::to_vec(&lost)?))?;

        let (mut first, mut last) = ([0; 32], [0xff; 32]);
        first[0] = nibble << 4;
        last[0] = (nibble << 4) | 0x0f;
        let leaves = || store.leaves_between(version, &first, &last, None, usize::MAX, usize::MAX);
        let (held, _) = leaves()?;
        let (leaf, _) = held.last().context("a leaf there")?;
        for version in 0..=version {
            let key = [&leaf.0[..], &version.to_be_bytes()].concat();
            db.delete(row(b'v', &key))?;
        }
        anyhow::ensure!(
            store.get_node_option(&lost)?.is_none() && leaves()?.0.len() < held.len(),
            "the rows are still there"
        );
        Ok(())
    }
}
