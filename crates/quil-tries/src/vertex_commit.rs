//! Per-vertex commitment: reduce one vertex's serialized field subtree to a
//! canonical 32-byte commitment, plus the shard-leaf encoding `commitment ‖
//! size`.
//!
//! Each vertex/hyperedge add is stored (in the KV) as a serialized
//! `VectorCommitmentTree` of its `(field_key → value)` fields. Under the
//! per-vertex-subtree state model, that tree is committed with a **hash** prover
//! (SHA-256 via `ShaInclusionProver`, not KZG) to a 32-byte root — the vertex
//! commitment — which becomes the *value* of the vertex's leaf in the raw-key
//! (address-keyed) shard JMT. The vertex's byte size rides alongside so the
//! shard/app size aggregates are readable straight from the tree.

use sha2::{Digest, Sha256};

use quil_types::crypto::{InclusionProver, Multiproof};
use quil_types::error::{QuilError, Result};

use crate::go_format::{deserialize_go_tree, serialize_go_tree};
use crate::node::VectorCommitmentNode;
use crate::tree::VectorCommitmentTree;

/// Fixed width of the shard-leaf encoding: `commitment(32) ‖ size(u64 BE)`.
pub const VERTEX_LEAF_LEN: usize = 32 + 8;

/// SHA-256 hash-based inclusion prover — the post-quantum replacement for KZG in
/// the per-vertex commitment trees. `commit_raw` is a plain SHA-256 of a node's
/// 4096-byte child-commitment vector (cheap — no BLS multiexp), so a
/// [`VectorCommitmentTree`] committed with this prover is a hash-Merkle tree
/// whose 32-byte root is the vertex commitment.
///
/// The proof methods are Merkle sibling-revelation shaped, not KZG-opening
/// shaped, and are not implemented (only the state-root commitment is used).
/// They error rather than return a wrong/forgeable result.
pub struct ShaInclusionProver;

impl InclusionProver for ShaInclusionProver {
    fn commit_raw(&self, data: &[u8], _poly_size: u64) -> Result<Vec<u8>> {
        Ok(Sha256::digest(data).to_vec())
    }

    fn prove_raw(&self, _data: &[u8], _index: u64, _poly_size: u64) -> Result<Vec<u8>> {
        Err(QuilError::Internal(
            "ShaInclusionProver: prove_raw (Merkle opening) not yet implemented".into(),
        ))
    }

    fn verify_raw(
        &self,
        _data: &[u8],
        _commit: &[u8],
        _index: u64,
        _proof: &[u8],
        _poly_size: u64,
    ) -> Result<bool> {
        Err(QuilError::Internal(
            "ShaInclusionProver: verify_raw (Merkle opening) not yet implemented".into(),
        ))
    }

    fn prove_multiple(
        &self,
        _commitments: &[&[u8]],
        _polys: &[&[u8]],
        _indices: &[u64],
        _poly_size: u64,
    ) -> Result<Box<dyn Multiproof>> {
        Err(QuilError::Internal(
            "ShaInclusionProver: prove_multiple not yet implemented".into(),
        ))
    }

    fn verify_multiple(
        &self,
        _commitments: &[&[u8]],
        _evaluations: &[&[u8]],
        _indices: &[u64],
        _poly_size: u64,
        _multi_commitment: &[u8],
        _proof: &[u8],
    ) -> bool {
        false
    }
}

/// Canonical 32-byte commitment of a vertex's serialized field subtree.
///
/// An empty blob (an OR-set removes tombstone, or an add-side placeholder for a
/// removed-but-never-added id) commits to all-zeros — a present-but-empty leaf,
/// distinct from any real vertex, so removals still move the shard root.
///
/// The tree's root commitment is a branch (SHA-256, 32 B) for a multi-field
/// vertex but a leaf (SHA-512, 64 B) for a single-field one, so we fold the raw
/// root through one more SHA-256 to get a fixed 32-byte commitment regardless of
/// shape.
pub fn vertex_commitment(blob: &[u8]) -> Result<[u8; 32]> {
    if blob.is_empty() {
        return Ok([0u8; 32]);
    }
    match deserialize_go_tree(blob) {
        Ok(Some(root)) => {
            let mut tree = VectorCommitmentTree { root: Some(root) };
            let root_commit = tree.commit(&ShaInclusionProver);
            Ok(Sha256::digest(&root_commit).into())
        }
        // Not a decodable go-tree (a raw non-tree value, or an empty tree) →
        // commit the raw bytes directly. Production vertex blobs are always
        // go-trees; this mirrors the old flatten's raw-leaf fallback so odd
        // values (or test blobs) don't fail the commit.
        _ => Ok(Sha256::digest(blob).into()),
    }
}

/// The shard-leaf value for a vertex: `commitment(32) ‖ size(u64 BE)`, where
/// `size` is the serialized blob's byte length — matching the legacy
/// `Σ blob.len()` size accounting, now committed into the state root.
/// A removes-phase tombstone leaf that carries the removed vertex's `size` (its
/// original add-blob byte length) in the size field, while keeping the empty
/// commitment of the historical tombstone (`vertex_leaf_value(&[])`). This lets
/// the forest removes-tree subtree-size aggregate equal the sum of removed
/// sizes, so a shard's LIVE size is the O(depth) subtree subtraction
/// `adds − removes` (see `HypergraphCrdt::forest_app_buckets`). The commitment
/// is unchanged from the old size-0 tombstone, so ONLY the 8 size bytes differ;
/// this changes the removes-tree root only for shards that actually record a
/// remove (none on mainnet QUIL today) — a forward, non-retroactive encoding
/// that every node must adopt before removes begin.
pub fn sized_tombstone_leaf_value(size: u64) -> Result<Vec<u8>> {
    let mut v = vertex_leaf_value(&[])?;
    v[32..VERTEX_LEAF_LEN].copy_from_slice(&size.to_be_bytes());
    Ok(v)
}

/// A vertex blob with every byte its commitment does not bind replaced by a
/// function of those it does, at the blob's length ([`BoundForm`]): the
/// tree re-encoded with each leaf's key and the bytes its commitment binds
/// as its key, and every field no commitment binds empty (stored
/// commitments, sizes, counts, the root's prefix), then the ciphertexts
/// under hash targets in tree order, then zeros. It parses as a tree of the
/// blob's commitment, so it has the blob's [`vertex_leaf_value`]; two blobs
/// with one state value map to one result up to their ciphertexts. A blob
/// that is not a go-tree is bound whole and returned as it is.
pub fn bound_vertex_blob(blob: &[u8]) -> Vec<u8> {
    bound_vertex_form(blob).bytes
}

/// A vertex blob's [`bound_vertex_blob`] and what its state value says of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundForm {
    pub bytes: Vec<u8>,
    /// How many leading bytes the state value fixes: a go-tree's re-encoded
    /// tree, which holds just what its commitment binds, or all of another
    /// blob. A leaf commits `SHA-512(0 ‖ key ‖ value)`, or its hash target
    /// in the value's place, with no length between them: so the bound form
    /// holds them as one key, however a copy splits them, and a copy may
    /// hold a target's ciphertext, other ciphertext, or none where a value
    /// took the target's place. What follows the tree is not fixed.
    pub fixed: usize,
    /// Whether no other blob of this state value has another fixed prefix:
    /// all but those of a root commitment's length (32 or 64 bytes), which
    /// a tree shares with its root commitment as a raw blob.
    pub unique: bool,
}

/// [`bound_vertex_blob`] with what its state value fixes of it ([`BoundForm`]).
pub fn bound_vertex_form(blob: &[u8]) -> BoundForm {
    let raw = || BoundForm {
        bytes: blob.to_vec(),
        fixed: blob.len(),
        unique: !matches!(blob.len(), 32 | 64),
    };
    let Ok(Some(mut root)) = deserialize_go_tree(blob) else {
        return raw();
    };
    let mut ciphertexts = Vec::new();
    bind(&mut root, &mut ciphertexts);
    if let VectorCommitmentNode::Branch(branch) = &mut root {
        branch.prefix.clear();
    }
    let Ok(mut bytes) = serialize_go_tree(Some(&root)) else {
        // Committed as the tree it parses as.
        return BoundForm {
            unique: false,
            ..raw()
        };
    };
    let fixed = bytes.len().min(blob.len());
    bytes.extend_from_slice(&ciphertexts);
    bytes.resize(blob.len(), 0);
    BoundForm {
        bytes,
        fixed,
        unique: !matches!(blob.len(), 32 | 64),
    }
}

/// Reduce `node` and its children to what their commitments bind, moving
/// the ciphertexts under hash targets to `ciphertexts` in tree order: each
/// leaf's key followed by its hash target, or value when it has none,
/// becomes its key, which its commitment hashes alike; every field no
/// commitment binds is emptied.
fn bind(node: &mut VectorCommitmentNode, ciphertexts: &mut Vec<u8>) {
    match node {
        VectorCommitmentNode::Leaf(leaf) => {
            let value = std::mem::take(&mut leaf.value);
            if leaf.hash_target.is_empty() {
                leaf.key.extend_from_slice(&value);
            } else {
                leaf.key.append(&mut leaf.hash_target);
                ciphertexts.extend_from_slice(&value);
            }
            leaf.commitment.clear();
            leaf.size = Default::default();
        }
        VectorCommitmentNode::Branch(branch) => {
            branch.commitment.clear();
            branch.size = Default::default();
            branch.leaf_count = 0;
            branch.longest_branch = 0;
            for child in branch.children.iter_mut().flatten() {
                bind(child, ciphertexts);
            }
        }
    }
}

pub fn vertex_leaf_value(blob: &[u8]) -> Result<Vec<u8>> {
    let commitment = vertex_commitment(blob)?;
    let mut v = Vec::with_capacity(VERTEX_LEAF_LEN);
    v.extend_from_slice(&commitment);
    v.extend_from_slice(&(blob.len() as u64).to_be_bytes());
    Ok(v)
}

/// Split a shard-leaf value back into `(commitment, size)`. Tolerates a bare
/// 32-byte commitment (size defaults to 0) for forward/backward flexibility.
pub fn split_vertex_leaf(value: &[u8]) -> Option<([u8; 32], u64)> {
    if value.len() < 32 {
        return None;
    }
    let mut commitment = [0u8; 32];
    commitment.copy_from_slice(&value[..32]);
    let size = if value.len() >= VERTEX_LEAF_LEN {
        u64::from_be_bytes(value[32..VERTEX_LEAF_LEN].try_into().unwrap())
    } else {
        0
    };
    Some((commitment, size))
}

#[cfg(test)]
mod bound_tests {
    use super::*;
    use crate::node::{BranchNode, LeafNode};

    /// A two-field vertex blob: a plain leaf and one under a hash target
    /// holding `cipher`; `fill` sets every byte no commitment binds, and
    /// `pad` trailing bytes follow the tree.
    fn vertex(fill: u8, commitment_len: usize, cipher: u8, pad: usize) -> Vec<u8> {
        let leaf = |key: u8, value: Vec<u8>, hash_target: Vec<u8>| {
            Box::new(VectorCommitmentNode::Leaf(LeafNode {
                key: vec![key; 8],
                value,
                hash_target,
                commitment: vec![fill; commitment_len],
                size: num_bigint::BigInt::from(fill),
            }))
        };
        let mut root = BranchNode::new(vec![fill as i32]);
        root.children[0] = Some(leaf(1, vec![0x22; 40], Vec::new()));
        root.children[5] = Some(leaf(2, vec![cipher; 64], vec![0x33; 32]));
        root.commitment = vec![fill; commitment_len];
        root.size = num_bigint::BigInt::from(fill);
        root.leaf_count = fill as usize;
        root.longest_branch = fill as usize;
        let mut out = serialize_go_tree(Some(&VectorCommitmentNode::Branch(root))).unwrap();
        out.resize(out.len() + pad, fill);
        out
    }

    #[test]
    fn blobs_of_one_state_value_have_one_bound_form() {
        let a = vertex(0, 64, 0x44, 96);
        // Shorter stored commitments, longer trailing bytes, other fill
        // (three one-byte sizes).
        let b = vertex(0xAA, 32, 0x44, 96 + 3 * 32 - 3);
        assert_eq!(a.len(), b.len());
        assert_ne!(a, b);
        assert_eq!(
            vertex_leaf_value(&a).unwrap(),
            vertex_leaf_value(&b).unwrap()
        );
        let bound = bound_vertex_blob(&a);
        assert_eq!(bound.len(), a.len());
        assert_eq!(bound, bound_vertex_blob(&b), "unbound bytes kept");
        assert_eq!(
            vertex_leaf_value(&bound).unwrap(),
            vertex_leaf_value(&a).unwrap()
        );
        // Ciphertext under a hash target is compared as it is.
        let c = vertex(0, 64, 0x45, 96);
        assert_eq!(
            vertex_leaf_value(&c).unwrap(),
            vertex_leaf_value(&a).unwrap()
        );
        assert_ne!(bound_vertex_blob(&c), bound);
        // A blob that is not a go-tree is bound whole.
        assert_eq!(bound_vertex_blob(&[0x99; 7]), vec![0x99; 7]);
    }

    #[test]
    fn the_state_fixes_a_bound_form_up_to_its_ciphertexts() {
        let BoundForm {
            bytes: a, fixed, ..
        } = bound_vertex_form(&vertex(0, 64, 0x44, 96));
        // Other ciphertext, one byte longer, over one trailing byte so the
        // blob keeps its length: one state value.
        let mut longer = vertex(0, 64, 0x45, 96);
        let root = deserialize_go_tree(&longer).unwrap().unwrap();
        let VectorCommitmentNode::Branch(mut branch) = root else {
            panic!("branch")
        };
        if let Some(VectorCommitmentNode::Leaf(leaf)) = branch.children[5].as_deref_mut() {
            leaf.value.push(0x45);
        }
        let grown = serialize_go_tree(Some(&VectorCommitmentNode::Branch(branch))).unwrap();
        longer.splice(..grown.len(), grown);
        assert_eq!(longer.len(), vertex(0, 64, 0x44, 96).len());
        assert_eq!(
            vertex_leaf_value(&longer).unwrap(),
            vertex_leaf_value(&vertex(0, 64, 0x44, 96)).unwrap()
        );
        let BoundForm {
            bytes: b,
            fixed: fixed_b,
            ..
        } = bound_vertex_form(&longer);
        assert_eq!(fixed, fixed_b);
        // The two forms first differ in the first byte of the ciphertext,
        // so the fixed prefix ends exactly where it begins.
        let common = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
        assert_eq!(common, fixed, "fixed prefix not at the ciphertext");
        assert_eq!(a[fixed..fixed + 64], [0x44; 64]);
        // A value in its target's place, with no ciphertext behind it: the
        // fixed prefix is the same, and nothing follows it.
        let root = deserialize_go_tree(&vertex(0, 64, 0x44, 96))
            .unwrap()
            .unwrap();
        let VectorCommitmentNode::Branch(mut branch) = root else {
            panic!("branch")
        };
        if let Some(VectorCommitmentNode::Leaf(leaf)) = branch.children[5].as_deref_mut() {
            leaf.value = std::mem::take(&mut leaf.hash_target);
        }
        let mut plain = serialize_go_tree(Some(&VectorCommitmentNode::Branch(branch))).unwrap();
        plain.resize(a.len(), 0);
        assert_eq!(
            vertex_leaf_value(&plain).unwrap(),
            vertex_leaf_value(&longer).unwrap()
        );
        let form = bound_vertex_form(&plain);
        assert_eq!(form.bytes[..form.fixed], a[..fixed]);
        assert!(form.bytes[form.fixed..].iter().all(|&byte| byte == 0));
        // A blob that is not a go-tree is fixed whole.
        assert_eq!(bound_vertex_form(&[0x99; 7]).fixed, 7);
    }

    #[test]
    fn a_tree_has_one_bound_form_however_its_leaves_split() {
        let mut a = vertex(0, 64, 0x44, 96);
        // A field's key and value split elsewhere; a hash target's bytes
        // moved into the key: one state value.
        let root = deserialize_go_tree(&a).unwrap().unwrap();
        let VectorCommitmentNode::Branch(mut branch) = root else {
            panic!("branch")
        };
        if let Some(VectorCommitmentNode::Leaf(leaf)) = branch.children[0].as_deref_mut() {
            leaf.key.extend(leaf.value.drain(..8));
        }
        if let Some(VectorCommitmentNode::Leaf(leaf)) = branch.children[5].as_deref_mut() {
            leaf.key.extend(leaf.hash_target.drain(..8));
        }
        let mut b = serialize_go_tree(Some(&VectorCommitmentNode::Branch(branch))).unwrap();
        b.resize(a.len(), 0);
        assert_ne!(a, b);
        assert_eq!(
            vertex_leaf_value(&a).unwrap(),
            vertex_leaf_value(&b).unwrap()
        );
        let (form_a, form_b) = (bound_vertex_form(&a), bound_vertex_form(&b));
        assert_eq!(form_a, form_b, "a split kept");
        assert!(form_a.unique, "a tree's form shared");
        // Of a root commitment's length, a raw blob may share it.
        a.truncate(64);
        assert!(!bound_vertex_form(&a).unique);
    }
}
