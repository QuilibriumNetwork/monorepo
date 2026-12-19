use super::*;
use crate::storage_hash as hash;

const LEAF: &[u8] = b"leaf-A";
const EPOCH: u64 = 9;

#[test]
fn bounded_scratch_and_owned_encoding_preserve_replicas_and_commitments() {
    let raw = data(1025 * hash::DATA_BYTES_PER_NODE, 71);
    let key = sdr::replica_key(&member(72), LEAF, EPOCH);
    for layers in [3, 11] {
        let p = SdrParams { layers, ..params() };
        let reference = encode_leaf(&raw, &key, &p);
        let (last, columns) =
            with_label_memory_budget(0, || label_leaf(reference.n, &key, &p, &mut |_, _| {}));
        let comm_c = MerkleCap::from_digests(&columns, seal_cap_height(reference.n))
            .commitment(Tree::Column);
        let encoded = encode_owned_with_labels(raw.clone(), reference.n, &last, comm_c).unwrap();
        assert_eq!(encoded.replica, reference.replica);
        assert_eq!(encoded.registration_root(), reference.registration_root());
        assert_eq!(encoded.data_cap.to_bytes(), reference.data_cap.to_bytes());
        assert_eq!(
            encoded.replica_cap.to_bytes(),
            reference.replica_cap.to_bytes()
        );
        let graph_bytes = reference.n * 56;
        let bounded = label_leaf_peak_bytes_with_budget(reference.n, &p, reference.n * 32);
        let resident = label_leaf_peak_bytes_with_budget(
            reference.n,
            &p,
            label_scratch_memory_bytes(reference.n, &p),
        );
        assert_eq!(resident - bounded, graph_bytes);
        let owner = member(72);
        let stmt = statement(&owner, &encoded, b"bounded-memory-beacon");
        let seal = prove_seal(&encoded.replica, &stmt, &p, 8).unwrap();
        assert!(verify_seal(&stmt, &seal, &p, 8).is_ok());
    }
}

fn member(seed: u8) -> Vec<u8> {
    vec![seed; 32]
}

fn data(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn params() -> SdrParams {
    SdrParams::default()
}

/// `n` canonical serialized nodes (any `n`: trees take any leaf count).
fn nodes(n: usize, seed: u8) -> Vec<u8> {
    let mut nodes = data_nodes(&data(n * hash::DATA_BYTES_PER_NODE, seed));
    nodes.truncate(n * NODE_BYTES);
    nodes
}

fn node_at(nodes: &[u8], v: u64) -> Node {
    let at = v as usize * NODE_BYTES;
    nodes[at..at + NODE_BYTES].try_into().expect("32 bytes")
}

fn statement<'a>(member: &'a [u8], encoded: &EncodedLeaf, beacon: &'a [u8]) -> SealStatement<'a> {
    SealStatement {
        member,
        leaf_id: LEAF,
        epoch: EPOCH,
        n: encoded.n,
        registered: Registered {
            comm_d: encoded.comm_d,
            comm_c: encoded.comm_c,
            comm_r: encoded.comm_r,
        },
        beacon,
    }
}

fn encode(member: &[u8], data: &[u8]) -> EncodedLeaf {
    encode_leaf(data, &sdr::replica_key(member, LEAF, EPOCH), &params())
}

#[test]
fn every_leaf_opens_against_the_commitment_and_nothing_else_does() {
    for n in [1u64, 2, 3, 5, 8, 33, 1000] {
        let nodes = nodes(n as usize, n as u8);
        let tree = MerkleTree::from_nodes(&nodes).unwrap();
        let commitment = tree.commitment(Tree::Replica);
        for index in 0..n {
            let value = node_at(&nodes, index);
            let path = tree.path(index);
            assert!(
                verify_path(Tree::Replica, n, &commitment, index, &value, &path),
                "n={n} index={index}"
            );
            let mut wrong = value;
            wrong[0] ^= 1;
            assert!(!verify_path(
                Tree::Replica,
                n,
                &commitment,
                index,
                &wrong,
                &path
            ));
            assert!(
                !verify_path(Tree::Data, n, &commitment, index, &value, &path),
                "another tree's commitment"
            );
            assert!(
                !verify_path(Tree::Replica, n + 1, &commitment, index, &value, &path),
                "another leaf count"
            );
        }
        assert!(
            !verify_path(
                Tree::Replica,
                n,
                &commitment,
                n,
                &[0; 32],
                &tree.path(n - 1)
            ),
            "a padding position"
        );
    }
    let mut non_canonical = nodes(4, 1);
    non_canonical[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(
        MerkleTree::from_nodes(&non_canonical).is_none(),
        "nodes must be canonical field elements"
    );
    assert!(MerkleTree::from_nodes(&[]).is_none());
}

#[test]
fn a_cap_gives_the_same_paths_as_the_whole_tree() {
    for n in [1u64, 7, 1024, 1025, 3000, 4096] {
        let nodes = nodes(n as usize, 3);
        let tree = MerkleTree::from_nodes(&nodes).unwrap();
        for height in [0usize, 3, CAP_HEIGHT, 20] {
            let cap = tree.cap(height);
            assert_eq!(
                cap.commitment(Tree::Replica),
                tree.commitment(Tree::Replica)
            );
            for index in [0, n / 3, n / 2, n - 1] {
                assert_eq!(
                    cap.path(&nodes, index),
                    Some(tree.path(index)),
                    "n={n} height={height} index={index}"
                );
                // The same path from only the leaves below the cap.
                let below = cap.subtree(index).unwrap();
                let subtree =
                    &nodes[below.start as usize * NODE_BYTES..below.end as usize * NODE_BYTES];
                assert!(below.end - below.start <= 1 << cap.height);
                assert_eq!(cap.subtree_path(subtree, index), Some(tree.path(index)));
                assert_eq!(cap.subtree_path(&subtree[NODE_BYTES..], index), None);
            }
            assert_eq!(cap.subtree(n), None);
            assert_eq!(MerkleCap::from_bytes(&cap.to_bytes()), Some(cap.clone()));
            let mut other = nodes.clone();
            other[0] ^= 1;
            assert_eq!(cap.path(&other, 0), None, "leaves that are not the tree's");
        }
    }
    let cap = MerkleTree::from_nodes(&nodes(3000, 3))
        .unwrap()
        .cap(CAP_HEIGHT);
    let mut bytes = cap.to_bytes();
    bytes[20] ^= 1;
    assert_eq!(
        MerkleCap::from_bytes(&bytes),
        None,
        "levels that do not hash up"
    );
    assert_eq!(
        MerkleCap::from_bytes(&cap.to_bytes()[..100]),
        None,
        "truncated"
    );
}

#[test]
fn the_replica_is_the_data_plus_the_members_last_labels() {
    let m = member(1);
    for len in [30usize, 640, 4096] {
        let raw = data(len, 7);
        let encoded = encode(&m, &raw);
        let layers = all_layers(encoded.n as usize, &sdr::replica_key(&m, LEAF, EPOCH));
        let replica = hash::digests_from_bytes(&encoded.replica).unwrap();
        let recovered: Vec<u8> = replica
            .iter()
            .zip(layers.last().unwrap())
            .flat_map(|(r, l)| hash::unpack_node(&hash::sub(r, l)).unwrap())
            .collect();
        assert_eq!(&recovered[..len], raw.as_slice());
        assert!(recovered[len..].iter().all(|&b| b == 0), "zero padding");
        assert_eq!(
            MerkleTree::from_nodes(&data_nodes(&raw))
                .unwrap()
                .commitment(Tree::Data),
            encoded.comm_d
        );
    }
    // Data that is not whole nodes, or too little, is zero-padded to at least
    // two nodes.
    assert_eq!(encode(&m, &data(70, 1)).n, 3);
    assert_eq!(encode(&m, &data(20, 1)).n, 2);
    assert_eq!(encode(&m, &[]).n, 2);
    assert_ne!(
        encode(&m, &data(640, 7)).replica,
        encode(&member(2), &data(640, 7)).replica,
        "member-unique"
    );
}

#[test]
fn an_honest_seal_verifies() {
    let m = member(1);
    let encoded = encode(&m, &data(300 * NODE_BYTES + 5, 2));
    let stmt = statement(&m, &encoded, b"beacon-1");
    let proof = prove_seal(&encoded.replica, &stmt, &params(), 16).unwrap();
    assert_eq!(verify_seal(&stmt, &proof, &params(), 16), Ok(()));
    let bytes = proof.to_bytes();
    assert_eq!(
        SealProof::from_bytes(&bytes, encoded.n, params().layers, 16),
        Some(proof.clone())
    );
    assert_eq!(
        SealProof::from_bytes(&bytes[..bytes.len() - 1], encoded.n, params().layers, 16),
        None
    );
    assert_eq!(
        SealProof::from_bytes(
            &[bytes.as_slice(), &[0]].concat(),
            encoded.n,
            params().layers,
            16
        ),
        None
    );
    assert_eq!(
        SealProof::from_bytes(&bytes, encoded.n, params().layers, 15),
        None,
        "more openings than allowed"
    );
    assert!(
        verify_seal(&stmt, &proof, &params(), 17).is_err(),
        "too few openings"
    );
}

#[test]
fn a_seal_answers_only_its_own_beacon() {
    let m = member(1);
    let encoded = encode(&m, &data(200 * NODE_BYTES, 2));
    let proof = prove_seal(
        &encoded.replica,
        &statement(&m, &encoded, b"beacon-1"),
        &params(),
        16,
    )
    .unwrap();
    assert!(verify_seal(&statement(&m, &encoded, b"beacon-2"), &proof, &params(), 16).is_err());
}

/// Copycat: B registers A's commitments as its own. B cannot prove them, A's
/// proof answers other challenges, and even answering B's own challenges from
/// A's replica and A's (public) labelling fails: the labels are recomputed
/// with B's key.
#[test]
fn another_members_replica_cannot_be_sealed() {
    let (a, b) = (member(1), member(2));
    let raw = data(200 * NODE_BYTES, 2);
    let encoded = encode(&a, &raw);
    let as_b = statement(&b, &encoded, b"beacon");
    assert!(prove_seal(&encoded.replica, &as_b, &params(), 16).is_err());
    let a_proof = prove_seal(
        &encoded.replica,
        &statement(&a, &encoded, b"beacon"),
        &params(),
        16,
    )
    .unwrap();
    assert!(verify_seal(&as_b, &a_proof, &params(), 16).is_err());

    let n = encoded.n;
    let layers = all_layers(n as usize, &sdr::replica_key(&a, LEAF, EPOCH));
    let column_labels = |v: u64| -> Vec<Node> {
        layers
            .iter()
            .map(|layer| hash::to_bytes(&layer[v as usize]))
            .collect()
    };
    let columns: Vec<u8> = (0..n)
        .flat_map(|v| column_digest(&column_labels(v)).unwrap())
        .collect();
    let column_tree = MerkleTree::from_nodes(&columns).unwrap();
    let padded = data_nodes(&raw);
    let (data_tree, replica_tree) = (
        MerkleTree::from_nodes(&padded).unwrap(),
        MerkleTree::from_nodes(&encoded.replica).unwrap(),
    );
    let column = |v: u64| ColumnOpening {
        labels: column_labels(v),
        path: column_tree.path(v),
    };
    let copied = SealProof {
        openings: seal_challenges(&as_b, 16)
            .into_iter()
            .map(|j| {
                let (same_layer, layer_below) = parents_of(j, n, &params());
                SealOpening {
                    data: node_at(&padded, j),
                    data_path: data_tree.path(j),
                    replica: node_at(&encoded.replica, j),
                    replica_path: replica_tree.path(j),
                    column: column(j),
                    parents: same_layer
                        .iter()
                        .chain(&layer_below)
                        .map(|&p| column(p))
                        .collect(),
                }
            })
            .collect(),
    };
    let err = verify_seal(&as_b, &copied, &params(), 16).unwrap_err();
    assert!(err.contains("label is not this member's"), "{err}");
}

/// Sybil: one identity's replica registered under a second identity, both
/// committing to the same data. The second identity's labels differ in every
/// node, so its seal fails.
#[test]
fn one_replica_cannot_serve_two_identities() {
    let (a, b) = (member(1), member(2));
    let raw = data(200 * NODE_BYTES, 4);
    let ea = encode(&a, &raw);
    let eb = encode(&b, &raw);
    assert_eq!(ea.comm_d, eb.comm_d, "the same data");
    assert_ne!(ea.comm_r, eb.comm_r, "but different replicas");
    let shared = SealStatement {
        registered: Registered {
            comm_r: ea.comm_r,
            ..Registered {
                comm_d: eb.comm_d,
                comm_c: eb.comm_c,
                comm_r: eb.comm_r,
            }
        },
        ..statement(&b, &eb, b"beacon")
    };
    assert!(prove_seal(&ea.replica, &shared, &params(), 16).is_err());
}

/// Every layer's labels of a leaf of `n` nodes, for building forgeries.
fn all_layers(n: usize, key: &[u8]) -> Vec<Vec<hash::Digest>> {
    let mut layers = Vec::new();
    label_layers(n, &hash::key_digest(key), &params(), &mut |_, layer| {
        layers.push(layer.to_vec())
    });
    layers
}

/// Junk: a replica of cheap bytes registered beside the honest data and column
/// commitments. The cheater answers every challenge with honest data, honest
/// labels and honest parent columns, and its junk replica nodes: the replica
/// is still not the data under its labels.
#[test]
fn a_junk_replica_fails_its_seal() {
    let m = member(1);
    let raw = data(200 * NODE_BYTES, 5);
    let honest = encode(&m, &raw);
    let n = honest.n;
    let junk = vec![0u8; honest.replica.len()];
    let junk_tree = MerkleTree::from_nodes(&junk).unwrap();
    let stmt = SealStatement {
        registered: Registered {
            comm_r: junk_tree.commitment(Tree::Replica),
            ..statement(&m, &honest, b"beacon").registered
        },
        ..statement(&m, &honest, b"beacon")
    };
    let layers = all_layers(n as usize, &sdr::replica_key(&m, LEAF, EPOCH));
    let column_labels = |v: u64| -> Vec<Node> {
        layers
            .iter()
            .map(|layer| hash::to_bytes(&layer[v as usize]))
            .collect()
    };
    let columns: Vec<u8> = (0..n)
        .flat_map(|v| column_digest(&column_labels(v)).unwrap())
        .collect();
    let column_tree = MerkleTree::from_nodes(&columns).unwrap();
    assert_eq!(column_tree.commitment(Tree::Column), honest.comm_c);
    let padded = data_nodes(&raw);
    let data_tree = MerkleTree::from_nodes(&padded).unwrap();
    let column = |v: u64| ColumnOpening {
        labels: column_labels(v),
        path: column_tree.path(v),
    };
    let forged = SealProof {
        openings: seal_challenges(&stmt, 16)
            .into_iter()
            .map(|j| {
                let (same_layer, layer_below) = parents_of(j, n, &params());
                SealOpening {
                    data: node_at(&padded, j),
                    data_path: data_tree.path(j),
                    replica: node_at(&junk, j),
                    replica_path: junk_tree.path(j),
                    column: column(j),
                    parents: same_layer
                        .iter()
                        .chain(&layer_below)
                        .map(|&p| column(p))
                        .collect(),
                }
            })
            .collect(),
    };
    let err = verify_seal(&stmt, &forged, &params(), 16).unwrap_err();
    assert!(err.contains("not its data"), "{err}");
    assert!(
        prove_seal(&junk, &stmt, &params(), 16).is_err(),
        "nor can the prover seal it"
    );
}

/// Wrong data: the replica encodes data other than the registered data.
#[test]
fn a_replica_of_other_data_fails_its_seal() {
    let m = member(1);
    let real = encode(&m, &data(200 * NODE_BYTES, 6));
    let other = encode(&m, &data(200 * NODE_BYTES, 7));
    let stmt = SealStatement {
        registered: Registered {
            comm_d: real.comm_d,
            ..statement(&m, &other, b"beacon").registered
        },
        ..statement(&m, &other, b"beacon")
    };
    assert!(prove_seal(&other.replica, &stmt, &params(), 16).is_err());
}

#[test]
fn a_tampered_parent_column_fails() {
    let m = member(1);
    let encoded = encode(&m, &data(200 * NODE_BYTES, 8));
    let stmt = statement(&m, &encoded, b"beacon");
    let mut proof = prove_seal(&encoded.replica, &stmt, &params(), 4).unwrap();
    proof.openings[1].parents[2].labels[3][0] ^= 1;
    assert!(verify_seal(&stmt, &proof, &params(), 4).is_err());
}

#[test]
fn an_opening_verifies_only_for_its_member_frame_and_epoch() {
    let (a, b) = (member(1), member(2));
    let encoded = encode(&a, &data(3000 * NODE_BYTES, 9));
    let root = encoded.registration_root();
    let open = |member: &[u8], query, rho: &[u8]| {
        build_opening(
            &encoded.replica,
            &encoded.replica_cap,
            &root,
            LEAF,
            EPOCH,
            member,
            query,
            rho,
        )
        .unwrap()
    };
    let opening = open(&a, 0, b"rho-1");
    assert!(verify_opening(&opening, b"rho-1"));
    assert!(
        !verify_opening(&opening, b"rho-2"),
        "replayed in a later frame"
    );
    let as_b = crate::porep::StorageOpening {
        member_id: b.clone(),
        ..opening.clone()
    };
    assert!(!verify_opening(&as_b, b"rho-1"), "another member's opening");
    let other_epoch = crate::porep::StorageOpening {
        epoch: EPOCH + 1,
        ..opening.clone()
    };
    assert!(
        !verify_opening(&other_epoch, b"rho-1"),
        "replayed in another epoch"
    );
    if opening_index(b"rho-1", LEAF, EPOCH, &a, 1, encoded.n)
        != opening_index(b"rho-1", LEAF, EPOCH, &a, 0, encoded.n)
    {
        let other_query = crate::porep::StorageOpening {
            query: 1,
            ..opening.clone()
        };
        assert!(
            !verify_opening(&other_query, b"rho-1"),
            "reused for another query"
        );
    }
    let mut wrong = opening.clone();
    wrong.value[0] ^= 1;
    assert!(!verify_opening(&wrong, b"rho-1"));
    let kzg_fields = crate::porep::StorageOpening {
        proof: vec![1],
        ..opening.clone()
    };
    assert!(
        !verify_opening(&kzg_fields, b"rho-1"),
        "only the hash fields may be set"
    );
}

#[test]
fn an_openings_root_binds_the_frame_and_every_value_in_order() {
    let values: Vec<Node> = (0..3).map(|i| node_at(&nodes(3, 9), i)).collect();
    let root = openings_root(7, &values).unwrap();
    assert_ne!(openings_root(8, &values).unwrap(), root, "another frame");
    assert_ne!(
        openings_root(7, &values[..2]).unwrap(),
        root,
        "a value left out"
    );
    let reversed: Vec<Node> = values.iter().rev().copied().collect();
    assert_ne!(openings_root(7, &reversed).unwrap(), root, "another order");
    let mut other = values.clone();
    other[1][0] ^= 1;
    assert_ne!(openings_root(7, &other), Some(root));
    assert!(openings_root(7, &[[0xFF; 32]]).is_none(), "non-canonical");
}

#[test]
fn the_attestation_root_binds_the_opening_set_in_any_order() {
    let a = member(1);
    let encoded = encode(&a, &data(500 * NODE_BYTES, 1));
    let root = encoded.registration_root();
    let openings: Vec<_> = (0..3)
        .map(|q| {
            build_opening(
                &encoded.replica,
                &encoded.replica_cap,
                &root,
                LEAF,
                EPOCH,
                &a,
                q,
                b"rho",
            )
            .unwrap()
        })
        .collect();
    let reversed: Vec<_> = openings.iter().rev().cloned().collect();
    let r = attestation_root(&openings, 5, b"rho", b"\x01");
    assert_eq!(r.len(), 32);
    assert_eq!(attestation_root(&reversed, 5, b"rho", b"\x01"), r);
    assert_ne!(attestation_root(&openings[..2], 5, b"rho", b"\x01"), r);
    assert_ne!(attestation_root(&openings, 6, b"rho", b"\x01"), r);
    assert_ne!(attestation_root(&openings, 5, b"rho", b"\x03"), r);
    assert!(attestation_root(&[], 5, b"rho", b"\x01").is_empty());
}

/// The shared `porep` entry points take the hash path from the activation
/// epoch, and only for openings of an epoch at or after it.
#[test]
fn porep_verifies_hash_openings_from_the_activation_epoch() {
    let a = member(1);
    let encoded = encode(&a, &data(500 * NODE_BYTES, 1));
    let root = encoded.registration_root();
    let openings: Vec<_> = (0..2)
        .map(|q| {
            build_opening(
                &encoded.replica,
                &encoded.replica_cap,
                &root,
                LEAF,
                EPOCH,
                &a,
                q,
                b"rho",
            )
            .unwrap()
        })
        .collect();
    let verify = |att_root: &[u8]| {
        crate::porep::verify_frame_storage_attestation(att_root, &openings, 5, b"rho", b"\x01", 64)
    };
    quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(EPOCH));
    let att_root =
        crate::porep::compute_storage_attestation_root(&openings, 5, b"rho", b"\x01", 64);
    assert_eq!(att_root, attestation_root(&openings, 5, b"rho", b"\x01"));
    assert!(verify(&att_root));
    assert!(!verify(&[0u8; 32]), "another opening set's root");
    quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(EPOCH + 1));
    assert!(
        !verify(&att_root),
        "before activation the openings are read as KZG"
    );
    quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
}

/// BLS48-581 is not post-quantum. Its last live use is the KZG storage proofs
/// (`porep`, `sdr`, `inclusion`), kept to verify epochs before
/// `hash_storage_proof_epoch`. Any other code that calls the library directly
/// fails here: the July KZG→JMT migration traced callers of the tree's
/// interfaces and missed these direct ones (2026-10-20).
#[test]
fn bls48581_stays_confined_to_the_kzg_storage_proofs() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crates directory");
    let allowed = [
        "bls48581/",
        "bls48581-wasm/",
        "quil-crypto/src/inclusion.rs",
        "quil-crypto/src/porep.rs",
        "quil-crypto/src/sdr.rs",
        "quil-crypto/src/lib.rs",
    ];
    let needle = ["bls48581", "::"].concat(); // not spelled out, or this file would match
    let mut offenders = Vec::new();
    let mut pending = vec![crates.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir)
            .expect("readable source tree")
            .flatten()
        {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() {
                if name != "target" && !name.starts_with('.') {
                    pending.push(path);
                }
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let relative = path
                .strip_prefix(crates)
                .expect("under crates")
                .to_string_lossy()
                .replace('\\', "/");
            if allowed.iter().any(|prefix| relative.starts_with(prefix)) {
                continue;
            }
            let Ok(source) = std::fs::read_to_string(&path) else {
                continue;
            };
            for (number, line) in source.lines().enumerate() {
                if !line.trim_start().starts_with("//") && line.contains(&needle) {
                    offenders.push(format!("{relative}:{}", number + 1));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "direct bls48581 calls outside the KZG storage proofs: {offenders:?}"
    );
}

/// Labels kept in memory, as a member keeps them on disk.
struct Kept {
    layers: Vec<Vec<hash::Digest>>,
    columns: Vec<hash::Digest>,
}

impl Kept {
    fn label(n: u64, key: &[u8]) -> (Self, Node) {
        let mut layers = Vec::new();
        let (_, columns) = label_leaf(n, key, &params(), &mut |_, layer| {
            layers.push(layer.to_vec())
        });
        let comm_c = MerkleTree::from_digests(columns.clone()).commitment(Tree::Column);
        (Self { layers, columns }, comm_c)
    }
}

impl LabelSource for Kept {
    fn label(&self, layer: usize, v: u64) -> Option<Node> {
        Some(hash::to_bytes(self.layers.get(layer)?.get(v as usize)?))
    }
    fn columns(&self) -> Option<Vec<hash::Digest>> {
        Some(self.columns.clone())
    }
    fn last_layer(&self) -> Option<Vec<hash::Digest>> {
        self.layers.last().cloned()
    }
}

/// Labels do not depend on the data, so a leaf labelled ahead at a padded
/// count and given its data later is the leaf encoded whole at that count.
#[test]
fn a_leaf_from_labels_kept_ahead_is_the_leaf_encoded_whole() {
    let m = member(4);
    let key = sdr::replica_key(&m, LEAF, EPOCH);
    let leaf = data(3_000, 7);
    let exact = data_node_count(leaf.len() as u64);
    let n = precompute_nodes(exact);
    assert!(padded_nodes_allowed(exact, n));
    let mut streamed = Vec::new();
    let whole = encode_leaf_at(&leaf, &key, &params(), n, &mut |layer, labels| {
        streamed.push((layer, labels.len()))
    });
    assert_eq!(whole.n, n);
    assert_eq!(
        streamed,
        (0..params().layers)
            .map(|l| (l, n as usize))
            .collect::<Vec<_>>()
    );
    let (kept, comm_c) = Kept::label(n, &key);
    let ahead = encode_with_labels(&leaf, n, kept.layers.last().unwrap(), comm_c).unwrap();
    assert_eq!(ahead.replica, whole.replica);
    assert_eq!(
        (ahead.comm_d, ahead.comm_c, ahead.comm_r),
        (whole.comm_d, whole.comm_c, whole.comm_r)
    );
    assert_eq!(ahead.replica_cap, whole.replica_cap);
    assert!(
        encode_with_labels(&data(200_000, 7), n, kept.layers.last().unwrap(), comm_c).is_err(),
        "data larger than the labels"
    );
}

/// A seal opened from kept labels is the relabelled seal, verifies at a
/// padded count, and refuses labels that are not the registration's.
#[test]
fn a_seal_from_kept_labels_is_the_relabelled_seal() {
    let m = member(5);
    let key = sdr::replica_key(&m, LEAF, EPOCH);
    let leaf = data(2_000, 9);
    let n = precompute_nodes(data_node_count(leaf.len() as u64));
    let (kept, comm_c) = Kept::label(n, &key);
    let encoded = encode_with_labels(&leaf, n, kept.layers.last().unwrap(), comm_c).unwrap();
    let beacon = [3u8; 32];
    let statement = statement(&m, &encoded, &beacon);
    let relabelled = prove_seal(&encoded.replica, &statement, &params(), 16).unwrap();
    let opened =
        prove_seal_with_labels(&encoded.replica, &statement, &params(), 16, &kept).unwrap();
    assert_eq!(opened, relabelled);
    verify_seal(&statement, &opened, &params(), 16).unwrap();

    let mut wrong = Kept {
        layers: kept.layers.clone(),
        columns: kept.columns.clone(),
    };
    let challenged = seal_challenges(&statement, 1)[0] as usize;
    wrong.layers[3][challenged] = hash::add(&wrong.layers[3][challenged], &[hash::felt(1); 8]);
    assert!(
        prove_seal_with_labels(&encoded.replica, &statement, &params(), 16, &wrong).is_err(),
        "a label that is not its column's"
    );
    let (other, _) = Kept::label(n, &sdr::replica_key(&member(6), LEAF, EPOCH));
    assert!(
        prove_seal_with_labels(&encoded.replica, &statement, &params(), 16, &other).is_err(),
        "another member's labels"
    );
}

/// [`statement`] for `epoch`.
fn statement_at<'a>(
    member: &'a [u8],
    encoded: &EncodedLeaf,
    epoch: u64,
    beacon: &'a [u8],
) -> SealStatement<'a> {
    SealStatement {
        epoch,
        ..statement(member, encoded, beacon)
    }
}

/// From the stable replica key epoch an unchanged leaf registers the same
/// replica and commitments every epoch, and each epoch's seal still answers
/// that epoch alone: a proof of epoch E is refused for E+1 at a later beacon
/// and even at E's own, and so is an opening of E replayed as E+1's.
#[test]
fn a_stable_key_keeps_an_unchanged_leaf_and_each_proof_to_its_epoch() {
    quil_types::consensus::set_stable_replica_key_epoch_for_thread(Some(EPOCH));
    let m = member(1);
    let raw = data(200 * NODE_BYTES, 2);
    let at = |epoch| encode_leaf(&raw, &sdr::replica_key(&m, LEAF, epoch), &params());
    let (this, next) = (at(EPOCH), at(EPOCH + 1));
    assert_eq!(
        this.replica, next.replica,
        "an unchanged leaf keeps its replica"
    );
    assert_eq!(this.registration_root(), next.registration_root());
    let proof = prove_seal(
        &this.replica,
        &statement_at(&m, &this, EPOCH, b"beacon-1"),
        &params(),
        16,
    )
    .unwrap();
    let verify = |epoch, beacon: &[u8], proof: &SealProof| {
        verify_seal(
            &statement_at(&m, &this, epoch, beacon),
            proof,
            &params(),
            16,
        )
    };
    assert_eq!(verify(EPOCH, b"beacon-1", &proof), Ok(()));
    assert!(
        verify(EPOCH + 1, b"beacon-2", &proof).is_err(),
        "an epoch's seal replayed for the next at its beacon"
    );
    assert!(
        verify(EPOCH + 1, b"beacon-1", &proof).is_err(),
        "an epoch's seal replayed for the next at the same beacon"
    );
    let again = prove_seal(
        &next.replica,
        &statement_at(&m, &next, EPOCH + 1, b"beacon-2"),
        &params(),
        16,
    )
    .unwrap();
    assert_eq!(
        verify(EPOCH + 1, b"beacon-2", &again),
        Ok(()),
        "the next epoch seals the same replica afresh"
    );

    let root = this.registration_root();
    let rho = (0u8..=255)
        .map(|i| [i; 32])
        .find(|rho| {
            opening_index(rho, LEAF, EPOCH, &m, 0, this.n)
                != opening_index(rho, LEAF, EPOCH + 1, &m, 0, this.n)
        })
        .expect("a beacon whose epochs open different nodes");
    let open = |epoch| {
        build_opening(
            &this.replica,
            &this.replica_cap,
            &root,
            LEAF,
            epoch,
            &m,
            0,
            &rho,
        )
        .unwrap()
    };
    assert!(verify_opening(&open(EPOCH), &rho));
    assert!(verify_opening(&open(EPOCH + 1), &rho));
    let replayed = crate::porep::StorageOpening {
        epoch: EPOCH + 1,
        ..open(EPOCH)
    };
    assert!(
        !verify_opening(&replayed, &rho),
        "an epoch's opening replayed for the next at the same beacon"
    );
    quil_types::consensus::set_stable_replica_key_epoch_for_thread(None);
}

/// With a stable key a member can label a leaf long before it registers it,
/// but not prove its seal: a proof made before the beacon, at a guess of it,
/// is refused at the beacon GLOBAL fixes after the registration.
#[test]
fn a_seal_proved_before_its_beacon_is_refused() {
    quil_types::consensus::set_stable_replica_key_epoch_for_thread(Some(EPOCH));
    let m = member(1);
    let encoded = encode(&m, &data(200 * NODE_BYTES, 3));
    let guessed = prove_seal(
        &encoded.replica,
        &statement(&m, &encoded, b"guessed"),
        &params(),
        16,
    )
    .unwrap();
    assert_eq!(
        verify_seal(
            &statement(&m, &encoded, b"guessed"),
            &guessed,
            &params(),
            16
        ),
        Ok(())
    );
    assert!(
        verify_seal(&statement(&m, &encoded, b"fixed"), &guessed, &params(), 16).is_err(),
        "a precomputed seal"
    );
    quil_types::consensus::set_stable_replica_key_epoch_for_thread(None);
}

/// A leaf whose data changes at the same node count keeps its labels under a
/// stable key, so only the data's part is encoded again, and the new replica
/// seals. A seal an older build proves with the epoch-bound key for the same
/// epoch is refused.
#[test]
fn a_changed_leaf_reuses_its_labels_and_an_epoch_keyed_seal_fails() {
    use quil_types::consensus::set_stable_replica_key_epoch_for_thread;
    set_stable_replica_key_epoch_for_thread(Some(EPOCH));
    let m = member(2);
    let before = data(200 * NODE_BYTES, 4);
    let after = data(200 * NODE_BYTES, 5);
    let n = data_node_count(before.len() as u64);
    let key = sdr::replica_key(&m, LEAF, EPOCH);
    assert_eq!(key, sdr::replica_key(&m, LEAF, EPOCH + 1));
    let (kept, comm_c) = Kept::label(n, &key);
    let old = encode_with_labels(&before, n, kept.layers.last().unwrap(), comm_c).unwrap();
    let new = encode_with_labels(&after, n, kept.layers.last().unwrap(), comm_c).unwrap();
    assert_eq!(new.comm_c, old.comm_c, "the same labels");
    assert_ne!(new.replica, old.replica);
    let whole = encode_leaf_at(&after, &key, &params(), n, &mut |_, _| {});
    assert_eq!(new.registration_root(), whole.registration_root());
    let next = |encoded| statement_at(&m, encoded, EPOCH + 1, b"beacon");
    let proof = prove_seal(&new.replica, &next(&new), &params(), 16).unwrap();
    assert_eq!(verify_seal(&next(&new), &proof, &params(), 16), Ok(()));

    // An older build: the epoch-bound key, a self-consistent registration
    // and seal under it.
    set_stable_replica_key_epoch_for_thread(Some(u64::MAX));
    let old_key = sdr::replica_key(&m, LEAF, EPOCH + 1);
    assert_ne!(old_key, key);
    let stale = encode_leaf_at(&after, &old_key, &params(), n, &mut |_, _| {});
    let stale_proof = prove_seal(&stale.replica, &next(&stale), &params(), 16).unwrap();
    assert_eq!(
        verify_seal(&next(&stale), &stale_proof, &params(), 16),
        Ok(())
    );
    set_stable_replica_key_epoch_for_thread(Some(EPOCH));
    assert!(
        verify_seal(&next(&stale), &stale_proof, &params(), 16).is_err(),
        "a seal under the epoch-bound key past the stable key epoch"
    );
    assert!(
        prove_seal(&stale.replica, &next(&stale), &params(), 16).is_err(),
        "its labels are not the stable key's"
    );
    set_stable_replica_key_epoch_for_thread(None);
}

/// The padding bound (class guard): a zero tail opens at its first node for
/// every leaf count and boundary, and a nonzero node anywhere from that
/// node on, at either end or between, fails it, whatever node it opens and
/// however the tail is opened; a nonzero node before it does not.
#[test]
fn only_a_tail_of_zero_nodes_opens_as_padding() {
    let zero = hash::to_bytes(&hash::ZERO);
    let mut counts: Vec<u64> = (2..=40).collect();
    counts.extend([63, 64, 65, 127, 128, 129, 1000, 1024, 1025]);
    for n in counts {
        let data = nodes(n as usize, 7);
        let mut firsts: Vec<u64> = (1..n.min(34)).collect();
        firsts.extend([n / 2, n - 2, n - 1]);
        firsts.retain(|&first| first > 0 && first < n);
        firsts.dedup();
        for first in firsts {
            let mut padded = data.clone();
            padded[first as usize * NODE_BYTES..].fill(0);
            let tree = MerkleTree::from_nodes(&padded).unwrap();
            let comm = tree.commitment(Tree::Data);
            assert!(
                verify_zero_padding(n, &comm, first, &zero, &tree.path(first)),
                "a zero tail of {n} from {first}"
            );
            let nonzero = node_at(&data, 0);
            assert!(
                !verify_zero_padding(n, &comm, first, &nonzero, &tree.path(first)),
                "a nonzero first node posed as zero"
            );
            let mut spots = vec![first, n - 1, first + (n - first) / 2];
            if first + 1 < n {
                spots.push(first + 1);
            }
            for spot in spots {
                let mut cheat = padded.clone();
                cheat[spot as usize * NODE_BYTES] = 1;
                let tree = MerkleTree::from_nodes(&cheat).unwrap();
                let comm = tree.commitment(Tree::Data);
                for opened in [first, spot] {
                    assert!(
                        !verify_zero_padding(n, &comm, opened, &zero, &tree.path(opened)),
                        "a nonzero node at {spot} of {n} passed as padding from {opened}"
                    );
                }
                let own = node_at(&cheat, first);
                assert!(
                    !verify_zero_padding(n, &comm, first, &own, &tree.path(first)),
                    "a nonzero tail of {n} opened as itself"
                );
            }
            // Data before the padding is the data's own.
            let mut before = padded.clone();
            before[(first - 1) as usize * NODE_BYTES] = 1;
            let tree = MerkleTree::from_nodes(&before).unwrap();
            assert!(verify_zero_padding(
                n,
                &tree.commitment(Tree::Data),
                first,
                &zero,
                &tree.path(first)
            ));
        }
    }
}

/// A count labelled ahead stays registrable while the data changes by a few
/// percent, and a registration never pads past an eighth and the floor.
#[test]
fn a_count_labelled_ahead_stays_registrable_while_the_data_changes_a_little() {
    for exact in [2u64, 100, 4_096, 1_000_000, 35_791_394] {
        let n = precompute_nodes(exact);
        let grown = exact + exact / 16;
        let shrunk = exact - exact / 20;
        assert!(padded_nodes_allowed(grown, n), "grown {exact}");
        assert!(padded_nodes_allowed(shrunk.max(1), n), "shrunk {exact}");
        assert!(!padded_nodes_allowed(n + 1, n), "data past the labels");
    }
    assert!(padded_nodes_allowed(10, 10));
    assert!(!padded_nodes_allowed(10, 9));
    assert!(padded_nodes_allowed(800, 800 + 100 + PAD_FLOOR_NODES));
    assert!(!padded_nodes_allowed(800, 800 + 101 + PAD_FLOOR_NODES));
}

/// Labelling given up when told to stop hands on no further layer and
/// returns nothing; one never told to stop is [`label_leaf`]'s.
#[test]
fn labelling_stops_when_told_and_is_unchanged_otherwise() {
    use std::cell::Cell;
    let n = STOP_CHECK_NODES as u64 + 7;
    let key = b"stop-key";
    let whole = label_leaf(n, key, &params(), &mut |_, _| {});
    assert_eq!(
        label_leaf_until(n, key, &params(), &mut |_, _| {}, &|| false),
        Some(whole)
    );
    // Worker polling is timed: stop immediately after the first callback.
    let done = Cell::new(false);
    let stopped_looks = Cell::new(0usize);
    let mut layers = Vec::new();
    let stopped = label_leaf_until(
        n,
        key,
        &params(),
        &mut |index, _| {
            layers.push(index);
            done.set(true);
        },
        &|| {
            if done.get() {
                stopped_looks.set(stopped_looks.get() + 1);
                true
            } else {
                false
            }
        },
    );
    assert_eq!(stopped, None);
    assert_eq!(layers, vec![0], "no layer after the stop");
    assert_eq!(
        stopped_looks.get(),
        1,
        "stops at the first affirmative look"
    );
}

#[test]
fn streaming_caps_match_full_trees_including_partial_subtrees() {
    for n in [1, 2, 3, 7, 1024, 1025, 3000] {
        let bytes = nodes(n, 3);
        let digests = hash::digests_from_bytes(&bytes).unwrap();
        let full = MerkleTree::from_digests(digests.clone());
        for height in [0, 3, CAP_HEIGHT, 20] {
            let cap = MerkleCap::from_digests(&digests, height);
            assert_eq!(cap, full.cap(height), "n={n} height={height}");
            for i in [0, n / 2, n - 1] {
                assert_eq!(cap.path(&bytes, i as u64), Some(full.path(i as u64)));
            }
        }
    }
}

#[test]
fn concurrent_labels_match_the_scalar_reference_on_every_layer() {
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for (id, n) in [17usize, 18, 19, 17].into_iter().enumerate() {
            let barrier = &barrier;
            scope.spawn(move || {
                let key = [id as u8 + 1; 32];
                let expected = all_layers(n, &key);
                let thread = std::thread::current().id();
                let mut layers = Vec::new();
                barrier.wait();
                let (last, columns) = label_leaf(n as u64, &key, &params(), &mut |_, layer| {
                    assert_eq!(thread, std::thread::current().id());
                    layers.push(layer.to_vec());
                });
                assert_eq!(layers, expected);
                assert_eq!(last, *expected.last().unwrap());
                for v in 0..n {
                    let column: Vec<Node> =
                        expected.iter().map(|l| hash::to_bytes(&l[v])).collect();
                    assert_eq!(hash::to_bytes(&columns[v]), column_digest(&column).unwrap());
                }
            });
        }
    });
}

#[test]
fn cancelling_one_batched_leaf_does_not_cancel_its_peers() {
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for id in 0..4 {
            let barrier = &barrier;
            scope.spawn(move || {
                let stopped = std::cell::Cell::new(false);
                barrier.wait();
                let result = label_leaf_until(
                    73,
                    &[id; 32],
                    &params(),
                    &mut |_, _| {
                        if id == 0 {
                            stopped.set(true);
                        }
                    },
                    &|| stopped.get(),
                );
                assert_eq!(result.is_none(), id == 0);
                if let Some((last, _)) = result {
                    assert_eq!(last, *all_layers(73, &[id; 32]).last().unwrap());
                }
            });
        }
    });
}

#[test]
fn sparse_seals_equal_dense_seals_and_reject_stale_cache_roots() {
    struct Sparse {
        kept: Kept,
        encoded: EncodedLeaf,
        data: Vec<u8>,
        column: Vec<u8>,
        cap: MerkleCap,
    }
    impl LabelSource for Sparse {
        fn label(&self, layer: usize, v: u64) -> Option<Node> {
            self.kept.label(layer, v)
        }
        fn columns(&self) -> Option<Vec<Digest>> {
            panic!("sparse seals must not load full columns")
        }
        fn last_layer(&self) -> Option<Vec<Digest>> {
            panic!("sparse seals must not load a full label layer")
        }
        fn cap(&self, tree: Tree) -> Option<MerkleCap> {
            Some(match tree {
                Tree::Data => self.encoded.data_cap.clone(),
                Tree::Column => self.cap.clone(),
                Tree::Replica => self.encoded.replica_cap.clone(),
            })
        }
        fn nodes(&self, tree: Tree, range: std::ops::Range<u64>) -> Option<Vec<u8>> {
            assert!(range.end - range.start <= 1 << CAP_HEIGHT);
            let bytes = match tree {
                Tree::Data => &self.data,
                Tree::Column => &self.column,
                Tree::Replica => &self.encoded.replica,
            };
            Some(bytes[range.start as usize * NODE_BYTES..range.end as usize * NODE_BYTES].to_vec())
        }
    }
    let m = member(3);
    let raw = data(1025 * 30, 9);
    let key = sdr::replica_key(&m, LEAF, EPOCH);
    let (kept, comm_c) = Kept::label(1025, &key);
    let encoded = encode_with_labels(&raw, 1025, kept.layers.last().unwrap(), comm_c).unwrap();
    let stmt = statement(&m, &encoded, b"beacon");
    let dense = prove_seal_with_labels(&encoded.replica, &stmt, &params(), 8, &kept).unwrap();
    let source = Sparse {
        cap: MerkleCap::from_digests(&kept.columns, CAP_HEIGHT),
        column: hash::digests_to_bytes(&kept.columns),
        data: data_nodes(&raw),
        kept,
        encoded,
    };
    let sparse = prove_seal_with_labels(&[], &stmt, &params(), 8, &source).unwrap();
    assert_eq!(sparse, dense);
    verify_seal(&stmt, &sparse, &params(), 8).unwrap();
    let wrong = SealStatement {
        epoch: EPOCH + 1,
        ..stmt
    };
    assert!(prove_seal_with_labels(&[], &wrong, &params(), 8, &source).is_err());
    let wrong = SealStatement {
        registered: Registered {
            comm_d: [0; NODE_BYTES],
            ..stmt.registered
        },
        ..stmt
    };
    assert!(prove_seal_with_labels(&[], &wrong, &params(), 8, &source).is_err());
}

#[test]
fn stable_keys_start_at_1393_and_still_bind_the_identity_and_leaf() {
    quil_types::consensus::set_stable_replica_key_epoch_for_thread(Some(1393));
    assert_ne!(
        sdr::replica_key(b"a", b"leaf", 1391),
        sdr::replica_key(b"a", b"leaf", 1392)
    );
    assert_ne!(
        sdr::replica_key(b"a", b"leaf", 1392),
        sdr::replica_key(b"a", b"leaf", 1393)
    );
    assert_eq!(
        sdr::replica_key(b"a", b"leaf", 1393),
        sdr::replica_key(b"a", b"leaf", 1394)
    );
    assert_ne!(
        sdr::replica_key(b"a", b"leaf", 1393),
        sdr::replica_key(b"b", b"leaf", 1393)
    );
    assert_ne!(
        sdr::replica_key(b"a", b"leaf", 1393),
        sdr::replica_key(b"a", b"other", 1393)
    );
    quil_types::consensus::set_stable_replica_key_epoch_for_thread(None);
}

/// Labelling resumed from the whole layers a stopped attempt handed on
/// gives the leaf's labels, column digests and column commitment as
/// labelling it at once does, handing on only the layers after them; one
/// whose kept layers cannot be read gives nothing.
#[test]
fn labelling_resumed_from_kept_layers_is_the_leaf_labelled_at_once() {
    use std::cell::Cell;
    let n = STOP_CHECK_NODES as u64 + 7;
    let key = b"resume-key";
    let mut whole_layers = Vec::new();
    let (last, columns) = label_leaf(n, key, &params(), &mut |_, layer| {
        whole_layers.push(layer.to_vec())
    });
    let comm_c =
        |columns: Vec<hash::Digest>| MerkleTree::from_digests(columns).commitment(Tree::Column);
    let expected = comm_c(columns.clone());
    // Stop after three complete callbacks, independent of worker timing.
    let done = Cell::new(0usize);
    let mut kept = Vec::new();
    let stopped = label_leaf_until(
        n,
        key,
        &params(),
        &mut |index, layer| {
            kept.push(layer.to_vec());
            done.set(index + 1);
        },
        &|| done.get() >= 3,
    );
    assert!(stopped.is_none());
    assert_eq!(kept.len(), 3);
    for from in [kept.len(), 1, params().layers - 1, params().layers] {
        let source = if from <= kept.len() {
            &kept
        } else {
            &whole_layers
        };
        let mut read = Vec::new();
        let mut handed = Vec::new();
        let resumed = label_leaf_resume(
            n,
            key,
            &params(),
            from,
            &mut |index, into| {
                read.push(index);
                into.copy_from_slice(&source[index]);
                true
            },
            &mut |index, layer| {
                assert_eq!(layer, whole_layers[index].as_slice(), "layer {index}");
                handed.push(index);
            },
            &|| false,
        );
        let (resumed_last, resumed_columns) = resumed.expect("resumed to the end");
        assert_eq!(resumed_last, last, "the last layer, from layer {from}");
        assert_eq!(
            resumed_columns, columns,
            "the column digests, from layer {from}"
        );
        assert_eq!(comm_c(resumed_columns), expected);
        assert_eq!(read, (0..from).collect::<Vec<_>>());
        assert_eq!(handed, (from..params().layers).collect::<Vec<_>>());
    }
    let unreadable = label_leaf_resume(
        n,
        key,
        &params(),
        3,
        &mut |index, _| index < 2,
        &mut |_, _| panic!("no layer is labelled past an unreadable one"),
        &|| false,
    );
    assert!(unreadable.is_none());
}

#[test]
fn cached_subtree_paths_match_full_trees_including_short_tails() {
    for n in [1, 2, 3, 5, 31, 32, 33, 1000, 1025] {
        let nodes = nodes(n, 9);
        let tree = MerkleTree::from_nodes(&nodes).unwrap();
        for height in [0, 1, 3, 10] {
            let cap = tree.cap(height);
            for index in [0, n / 2, n - 1] {
                let range = cap.subtree(index as u64).unwrap();
                let subtree = MerkleTree::from_nodes(
                    &nodes[range.start as usize * 32..range.end as usize * 32],
                )
                .unwrap();
                assert_eq!(
                    cap.path_from_subtree(&subtree, index as u64),
                    Some(tree.path(index as u64)),
                    "n={n},height={height},index={index}"
                );
                let mut corrupt =
                    nodes[range.start as usize * 32..range.end as usize * 32].to_vec();
                corrupt[0] ^= 1;
                let corrupt = MerkleTree::from_nodes(&corrupt).unwrap();
                assert!(cap.path_from_subtree(&corrupt, index as u64).is_none());
            }
            assert!(cap.path_from_subtree(&tree, n as u64).is_none());
        }
    }
}

#[test]
fn logarithmic_zero_commitment_matches_dense_padding() {
    assert!(zero_commitment(Tree::Data, 0).is_none());
    for n in [1, 2, 3, 5, 8, 31, 33, 1025] {
        let tree = MerkleTree::from_nodes(&vec![0; n * 32]).unwrap();
        for kind in [Tree::Data, Tree::Replica, Tree::Column] {
            assert_eq!(
                zero_commitment(kind, n as u64),
                Some(tree.commitment(kind)),
                "n={n}"
            );
        }
    }
}

/// A leaf labelled under one replica key and sealed under another (a node
/// that upgraded across a change of the key rule between its encode and its
/// seal; mainnet, 2026-11-08) fails at its column commitment with
/// [`COLUMNS_NOT_REGISTERED`], which a worker reads as final: the columns
/// depend on the key alone, so relabelling again fails the same way. Kept
/// columns that disagree fail otherwise: a damaged copy is not final.
#[test]
fn a_leaf_labelled_under_another_replica_key_fails_for_good_at_its_columns() {
    use quil_types::consensus::set_stable_replica_key_epoch_for_thread;
    let m = member(1);
    set_stable_replica_key_epoch_for_thread(Some(u64::MAX));
    let encoded = encode(&m, &data(200 * NODE_BYTES, 2));
    set_stable_replica_key_epoch_for_thread(Some(EPOCH));
    let stmt = statement(&m, &encoded, b"beacon");
    let relabelled = prove_seal(&encoded.replica, &stmt, &params(), 16);
    let current = encode(&m, &data(200 * NODE_BYTES, 2));
    let sealed = prove_seal(
        &current.replica,
        &statement(&m, &current, b"beacon"),
        &params(),
        16,
    );
    let (kept, _) = Kept::label(encoded.n, &sdr::replica_key(&m, LEAF, EPOCH));
    let opened = prove_seal_with_labels(&encoded.replica, &stmt, &params(), 16, &kept);
    set_stable_replica_key_epoch_for_thread(None);
    assert_eq!(
        relabelled,
        Err(COLUMNS_NOT_REGISTERED.to_string()),
        "columns_not_final"
    );
    assert!(sealed.is_ok(), "the same leaf encoded under the key seals");
    assert!(
        opened.is_err_and(|error| error != COLUMNS_NOT_REGISTERED),
        "kept_columns_final"
    );
}

/// The tree over `leaves`, one scalar hash at a time: what every level of
/// [`MerkleTree`], [`MerkleCap`] and [`encode_with_labels`] must equal,
/// however they split the hashing across SIMD lanes, blocks and threads.
fn scalar_levels(leaves: &[Digest]) -> Vec<Vec<Digest>> {
    let mut levels = vec![leaves.to_vec()];
    for height in 0..tree_depth(leaves.len() as u64) {
        let below = levels.last().expect("a level");
        let next = below
            .chunks(2)
            .map(|pair| {
                let right = pair
                    .get(1)
                    .copied()
                    .unwrap_or_else(|| empty_subtree(height));
                hash::compress(&pair[0], &right, Domain::Node)
            })
            .collect();
        levels.push(next);
    }
    levels
}

fn scalar_commitment(tree: Tree, leaves: &[Digest]) -> Node {
    let levels = scalar_levels(leaves);
    hash::to_bytes(&bind(tree, leaves.len() as u64, &levels.last().unwrap()[0]))
}

#[test]
fn trees_caps_and_encoding_match_a_scalar_tree_on_any_thread_count() {
    let leaves: Vec<Vec<Digest>> = [1, 2, 3, 1023, 1025, 9000]
        .iter()
        .map(|&n| hash::digests_from_bytes(&nodes(n, 5)).unwrap())
        .collect();
    let reference: Vec<_> = leaves.iter().map(|l| scalar_levels(l)).collect();
    let n = 5000u64;
    let raw = data(4000 * hash::DATA_BYTES_PER_NODE + 7, 7);
    let last = hash::digests_from_bytes(&nodes(n as usize, 9)).unwrap();
    let mut padded = packed_data(&raw);
    padded.resize(n as usize, hash::ZERO);
    let replica: Vec<Digest> = padded
        .iter()
        .zip(&last)
        .map(|(d, l)| hash::add(d, l))
        .collect();
    for threads in [1, 3, 8] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        pool.install(|| {
            for (digests, levels) in leaves.iter().zip(&reference) {
                let n = digests.len();
                let tree = MerkleTree::from_digests(digests.clone());
                assert!(tree.levels == *levels, "PIN-TREE n={n} threads={threads}");
                let bytes = hash::digests_to_bytes(digests);
                for height in [0, 3, CAP_HEIGHT] {
                    let at = height.min(levels.len() - 1);
                    let cap = MerkleCap::from_digests(digests, height);
                    assert!(
                        cap.levels == levels[at..],
                        "PIN-CAP n={n} height={height} threads={threads}"
                    );
                    let read = MerkleCap::from_reader(n as u64, height, |range| {
                        Some(digests[range.start as usize..range.end as usize].to_vec())
                    });
                    assert!(
                        read.as_ref() == Some(&cap),
                        "PIN-READ n={n} height={height} threads={threads}"
                    );
                    for i in [0, n / 2, n - 1] {
                        let path: Vec<Node> = (0..levels.len() - 1)
                            .map(|h| {
                                hash::to_bytes(
                                    &levels[h]
                                        .get((i >> h) ^ 1)
                                        .copied()
                                        .unwrap_or_else(|| empty_subtree(h)),
                                )
                            })
                            .collect();
                        assert!(
                            cap.path(&bytes, i as u64) == Some(path),
                            "PIN-PATH n={n} height={height} index={i} threads={threads}"
                        );
                    }
                }
            }
            let encoded = encode_with_labels(&raw, n, &last, [3; NODE_BYTES]).unwrap();
            let data_levels = scalar_levels(&padded);
            let replica_levels = scalar_levels(&replica);
            assert!(
                encoded.replica == hash::digests_to_bytes(&replica)
                    && encoded.comm_d == scalar_commitment(Tree::Data, &padded)
                    && encoded.comm_r == scalar_commitment(Tree::Replica, &replica)
                    && encoded.comm_c == [3; NODE_BYTES]
                    && encoded.data_cap.levels == data_levels[seal_cap_height(n)..]
                    && encoded.replica_cap.levels == replica_levels[CAP_HEIGHT..],
                "PIN-ENCODE threads={threads}"
            );
        });
        println!("REACH pin-scalar threads={threads}");
    }
}

#[test]
fn parent_blocks_give_every_thread_work_on_short_levels() {
    for width in [1, 4, 8, 16] {
        for threads in [1, 2, 6, 16, 64] {
            for parents in [1, 15, 16, 17, 256, 512, 4096, 1 << 20, 20_000_000] {
                let block = parent_block(parents, width, threads);
                let blocks = parents.div_ceil(block);
                assert!(
                    block.is_multiple_of(width)
                        && block <= 256 * width
                        && blocks >= threads.min(parents / 16.max(width)),
                    "BLOCKS-IDLE parents={parents} width={width} threads={threads} block={block}"
                );
            }
        }
    }
    // Whole levels keep their blocks of 256 SIMD groups.
    assert_eq!(parent_block(20_000_000, 8, 6), 2048, "BLOCKS-WHOLE");
    println!("REACH parent-block");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn kernel_trees_and_encodings_equal_generic() {
    use crate::storage_kernel::tests::{random_digests, unchecked};
    let Some(kernel) = unchecked() else {
        return;
    };
    for n in [1, 2, 3, 15, 16, 17, 33, 1023, 1024, 1025, 4097] {
        let nodes = random_digests(n, n as u64);
        let expected = MerkleTree::from_digests(nodes.clone());
        let tree = MerkleTree::from_digests_with(kernel, nodes.clone());
        assert!(tree.levels == expected.levels, "tree of {n}");
        for height in [0, 3, CAP_HEIGHT] {
            let expected = expected.cap(height);
            let cap = MerkleCap::from_digests_with(kernel, &nodes, height);
            assert!(cap == expected, "cap of {n} at {height}");
            let read = MerkleCap::from_reader_with(kernel, n as u64, height, |range| {
                Some(nodes[range.start as usize..range.end as usize].to_vec())
            });
            assert!(read == Some(expected), "cap read of {n} at {height}");
        }
        if n < MIN_NODES {
            continue;
        }
        let raw = data((n - 1) * hash::DATA_BYTES_PER_NODE + 7, 5);
        let expected = encode_with_labels(&raw, n as u64, &nodes, [3; 32]).unwrap();
        for encoded in [
            encode_with_labels_with(kernel, &raw, n as u64, &nodes, [3; 32]).unwrap(),
            encode_owned_with_labels_with(kernel, raw.clone(), n as u64, &nodes, [3; 32]).unwrap(),
        ] {
            assert!(encoded.replica == expected.replica, "replica of {n}");
            assert_eq!(encoded.registration_root(), expected.registration_root());
            assert!(encoded.data_cap == expected.data_cap);
            assert!(encoded.replica_cap == expected.replica_cap);
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn members_labelling_together_with_a_kernel_get_the_generic_labels() {
    let Some(kernel) = crate::storage_kernel::tests::unchecked() else {
        return;
    };
    let n = 1100;
    let batched = SdrParams {
        layers: 3,
        ..params()
    };
    // Another shape of graph is labelled alone; only its columns use the kernel.
    let alone = SdrParams {
        drg_degree: 2,
        ..batched.clone()
    };
    for p in [batched, alone] {
        let expected: Vec<_> = (0..8u8)
            .map(|lane| label_leaf(n, &[lane; 32], &p, &mut |_, _| {}))
            .collect();
        for kernel in [kernel, Kernel::Generic] {
            let labels: Vec<_> = std::thread::scope(|scope| {
                let members: Vec<_> = (0..8u8)
                    .map(|lane| {
                        let p = &p;
                        scope.spawn(move || {
                            label_leaf_until_with(
                                &Labeller::batched(kernel, &BatchId::default()),
                                n,
                                &[lane; 32],
                                p,
                                &mut |_| {},
                                &|| false,
                            )
                        })
                    })
                    .collect();
                members.into_iter().map(|m| m.join().unwrap()).collect()
            });
            for (lane, (labels, expected)) in labels.iter().zip(&expected).enumerate() {
                assert!(
                    labels.as_ref() == Some(expected),
                    "labels of lane {lane} with {kernel:?}"
                );
            }
        }
    }
}

/// Parents that go wrong anywhere in a tree, a cap or an encoding's two
/// trees: the kernel goes off, and every node is the generic one.
#[cfg(target_arch = "x86_64")]
#[test]
fn trees_with_a_wrong_parent_are_hashed_again() {
    use crate::storage_kernel::tests::{random_digests, unchecked};
    use crate::storage_kernel::Sampled;
    let n = 4097;
    let nodes = random_digests(n, 1);
    let raw = data((n - 1) * hash::DATA_BYTES_PER_NODE + 7, 5);
    let tree = MerkleTree::from_digests(nodes.clone());
    let cap = tree.cap(CAP_HEIGHT);
    let encoded = encode_with_labels(&raw, n as u64, &nodes, [3; 32]).unwrap();
    // A wrong parent among the last of the sample's 1,025, and the few not
    // counted in it, may be missed.
    let seen_by = |parents: usize| (0..parents - 1200).step_by(211);
    // One thread, so one sample.
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    let planted = |after| {
        let kernel = unchecked()?;
        kernel.plant_fault(Sampled::Compress, after);
        Some(kernel)
    };
    for after in seen_by(n) {
        let Some(kernel) = planted(after) else {
            return;
        };
        let wrong = pool.install(|| MerkleTree::from_digests_with(kernel, nodes.clone()));
        assert!(kernel.is_off(), "PARENT-CHECK: after {after}");
        assert!(wrong.levels == tree.levels, "TREE-AGAIN: after {after}");

        let kernel = planted(after).unwrap();
        let wrong = pool.install(|| MerkleCap::from_digests_with(kernel, &nodes, CAP_HEIGHT));
        assert!(kernel.is_off() && wrong == cap, "CAP-AGAIN: after {after}");

        let kernel = planted(after).unwrap();
        let read = pool.install(|| {
            MerkleCap::from_reader_with(kernel, n as u64, CAP_HEIGHT, |range| {
                Some(nodes[range.start as usize..range.end as usize].to_vec())
            })
        });
        assert!(
            kernel.is_off() && read.as_ref() == Some(&cap),
            "READ-AGAIN: after {after}"
        );
    }
    for after in seen_by(2 * n) {
        let kernel = planted(after).unwrap();
        let wrong = pool
            .install(|| encode_with_labels_with(kernel, &raw, n as u64, &nodes, [3; 32]))
            .unwrap();
        assert!(kernel.is_off(), "encoding, after {after}");
        assert!(wrong.replica == encoded.replica);
        assert!(
            wrong.data_cap == encoded.data_cap && wrong.replica_cap == encoded.replica_cap,
            "ENCODE-AGAIN: after {after}"
        );
        assert_eq!(wrong.registration_root(), encoded.registration_root());
    }
}

/// [`label_leaf_resume_with`] for a graph shape of its own: a fold gone wrong
/// is done again from the first layer, and no layer is handed over twice.
#[cfg(target_arch = "x86_64")]
#[test]
fn a_wrong_fold_of_another_graph_shape_is_folded_again() {
    use crate::storage_kernel::{tests::unchecked, Sampled};
    let n = 4200;
    let p = SdrParams {
        layers: 3,
        drg_degree: 2,
        ..params()
    };
    let mut layers = Vec::new();
    let expected = label_leaf(n, &[1; 32], &p, &mut |_, layer| layers.push(layer.to_vec()));
    for kept in 0..=3 {
        for after in [0, n as usize + 10] {
            let Some(kernel) = unchecked() else {
                return;
            };
            kernel.plant_fault(Sampled::Fold, after);
            let mut handed = Vec::new();
            let labels = label_leaf_resume_with(
                &Labeller::alone(kernel),
                n,
                &[1; 32],
                &p,
                kept,
                &mut |index, into| {
                    into.copy_from_slice(&layers[index]);
                    true
                },
                &mut |step| match step {
                    Step::Layer(index, _) => handed.push(index),
                    Step::Restart => panic!("its labels are right"),
                },
                &|| false,
            );
            assert!(
                kernel.is_off() && labels.as_ref() == Some(&expected),
                "SHAPE-AGAIN: kept {kept}, after {after}"
            );
            assert_eq!(handed, (kept..3).collect::<Vec<_>>());
        }
    }
}
