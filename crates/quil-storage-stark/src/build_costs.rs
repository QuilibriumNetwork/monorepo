//! What labelling, encoding, proving and verifying cost in the build that
//! runs this, at mainnet's parameters: to compare a generic x86-64 build with
//! one compiled for AVX2, and with a generic build whose storage hashing uses
//! the kernel `QUIL_COST_KERNEL` names (`generic` or `avx2`). Each run leaves
//! its results in `QUIL_COST_DIR`: those of the runs named in
//! `QUIL_COST_PEERS` must have the same labels, trees and replica, and proofs
//! this build verifies.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Instant;

use quil_crypto::persistent_storage::{self as sector, Profile, Registration};
use quil_crypto::sdr::{self, SdrParams};
use quil_crypto::storage_hash::{self as hash, Digest, Kernel};
use quil_crypto::storage_proof::{
    self, BatchId, LabelSource, Labeller, MerkleCap, Node, SealStatement, Step, Tree, CAP_HEIGHT,
};

use sha3::{Digest as _, Sha3_256};

use crate::seal::{self, EpochStatement, FrameOpenings, Held, Opened};

const MEMBER: [u8; 32] = [7; 32];
/// The first mainnet epoch of persistent storage and its 3-layer profile.
const EPOCH: u64 = 1467;
const BEACON: &[u8] = b"build-costs";
/// A mainnet seat's settlement, as `SETTLEMENT_SEAT_PROVING_BYTES` was
/// measured: 26 frames, 4 held leaves of 2^24 nodes each.
const SEAT_FRAMES: usize = 26;
const SEAT_LEAVES: usize = 4;
const HELD_NODES: usize = 1 << 24;
const QUERIES: u32 = 2;
/// Sectors labelled at once, up to the lanes of an AVX2 vector.
const TOGETHER: [u8; 4] = [1, 2, 4, 8];

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn kernel() -> Kernel {
    let name = env("QUIL_COST_KERNEL");
    let kernel = match name.as_str() {
        "generic" => Kernel::Generic,
        _ => Kernel::detect(),
    };
    assert_eq!(format!("{kernel:?}"), name, "this host's kernel");
    kernel
}

/// CPU seconds this process has used, at Linux's 100 ticks a second.
fn cpu_seconds() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let fields: Vec<&str> = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .collect();
    let ticks = |at: usize| fields[at].parse::<u64>().unwrap();
    (ticks(11) + ticks(12)) as f64 / 100.0
}

/// Run `work` `reps` times and print its wall times and mean CPU time; the
/// last result.
fn timed<R>(step: &str, reps: usize, mut work: impl FnMut() -> R) -> R {
    let mut walls = Vec::with_capacity(reps);
    let mut result = None;
    let cpu = cpu_seconds();
    for _ in 0..reps {
        drop(result.take());
        let started = Instant::now();
        result = Some(work());
        walls.push(started.elapsed().as_secs_f64() * 1e3);
    }
    let cpu = (cpu_seconds() - cpu) * 1e3 / reps as f64;
    walls.sort_by(f64::total_cmp);
    println!(
        "COST run={} step={step} reps={reps} wall_ms_median={:.2} wall_ms_min={:.2} wall_ms_max={:.2} cpu_ms_mean={cpu:.1}",
        env("QUIL_COST_RUN"),
        walls[reps / 2],
        walls[0],
        walls[reps - 1],
    );
    result.unwrap()
}

/// Keep this run's `bytes` as `name`, and hand `check` each peer run's.
fn exchange(name: &str, bytes: &[u8], check: impl Fn(&[u8]) -> Result<(), String>) {
    let dir = PathBuf::from(env("QUIL_COST_DIR"));
    let run = env("QUIL_COST_RUN");
    std::fs::write(dir.join(format!("{run}.{name}")), bytes).unwrap();
    for peer in env("QUIL_COST_PEERS")
        .split(',')
        .filter(|peer| !peer.is_empty())
    {
        let theirs = std::fs::read(dir.join(format!("{peer}.{name}"))).unwrap();
        check(&theirs).unwrap_or_else(|e| panic!("{run} refuses {peer}'s {name}: {e}"));
        println!(
            "CROSS run={run} peer={peer} what={name} accepted=true same_bytes={} len={}",
            theirs == bytes,
            theirs.len()
        );
    }
}

/// [`exchange`] of results that every run must have the same.
fn exchange_same(name: &str, bytes: &[u8]) {
    exchange(name, bytes, |theirs| {
        if theirs == bytes {
            Ok(())
        } else {
            Err("not the same".into())
        }
    });
}

/// A digest of each of `parts`, to compare runs without keeping gigabytes.
fn fingerprints<'a>(parts: impl Iterator<Item = &'a [Digest]>) -> Vec<u8> {
    parts
        .flat_map(|nodes| {
            let mut hasher = Sha3_256::new();
            for nodes in nodes.chunks(4096) {
                hasher.update(hash::digests_to_bytes(nodes));
            }
            hasher.finalize().to_vec()
        })
        .collect()
}

/// A zero-data sector's labels and trees, as the node keeps them.
struct Kept {
    layers: Vec<Vec<Digest>>,
    columns: Vec<Digest>,
    caps: [MerkleCap; 3],
}

impl LabelSource for Kept {
    fn label(&self, layer: usize, v: u64) -> Option<Node> {
        Some(hash::to_bytes(self.layers.get(layer)?.get(v as usize)?))
    }
    fn columns(&self) -> Option<Vec<Digest>> {
        Some(self.columns.clone())
    }
    fn last_layer(&self) -> Option<Vec<Digest>> {
        self.layers.last().cloned()
    }
    fn cap(&self, tree: Tree) -> Option<MerkleCap> {
        Some(self.caps[tree as usize].clone())
    }
    fn nodes(&self, tree: Tree, range: std::ops::Range<u64>) -> Option<Vec<u8>> {
        let range = range.start as usize..range.end as usize;
        Some(match tree {
            Tree::Data => vec![0; range.len() * 32],
            Tree::Column => hash::digests_to_bytes(self.columns.get(range)?),
            Tree::Replica => hash::digests_to_bytes(self.layers.last()?.get(range)?),
        })
    }
}

/// Every layer and the column digests of sector `id`, with the memory the
/// node reserves for them.
fn label(n: u64, id: [u8; 32], params: &SdrParams) -> (Vec<Vec<Digest>>, Vec<Digest>) {
    let key = sdr::stable_replica_key(&MEMBER, &id);
    let mut layers = Vec::new();
    let budget = storage_proof::label_scratch_memory_bytes(n, params);
    let (_, columns) = storage_proof::with_label_memory_budget(budget, || {
        storage_proof::label_leaf_until_with(
            &Labeller::batched(kernel(), &BatchId::default()),
            n,
            &key,
            params,
            &mut |step| match step {
                Step::Layer(_, layer) => layers.push(layer.to_vec()),
                Step::Restart => layers.clear(),
            },
            &|| false,
        )
        .unwrap()
    });
    (layers, columns)
}

/// One sector of `n` nodes: labelled, certified, encoded and sealed.
fn sector_costs(n: u64) {
    let id = [9u8; 32];
    let params = SdrParams::for_profile(Profile::Three);
    let mut labelled = HashMap::new();
    let mut sector = None;
    for count in TOGETHER {
        let before = storage_proof::label_compute_metrics();
        let sectors: Vec<_> = timed(&format!("label_{count}_together"), 1, || {
            std::thread::scope(|scope| {
                let lanes: Vec<_> = (0..count)
                    .map(|lane| {
                        let params = &params;
                        scope.spawn(move || label(n, [lane + id[0]; 32], params))
                    })
                    .collect();
                lanes.into_iter().map(|lane| lane.join().unwrap()).collect()
            })
        });
        let after = storage_proof::label_compute_metrics();
        println!(
            "LABEL_BATCHES run={} together={count} scalar={} packed={}",
            env("QUIL_COST_RUN"),
            after.scalar_batches - before.scalar_batches,
            after.packed_batches - before.packed_batches
        );
        let mut results = Vec::new();
        for (lane, (layers, columns)) in sectors.iter().enumerate() {
            assert_eq!(layers.len(), params.layers);
            let parts = layers.iter().chain([columns]).map(Vec::as_slice);
            let result = fingerprints(parts);
            let first = labelled.entry(lane).or_insert_with(|| result.clone());
            assert_eq!(*first, result, "sector {lane} among {count}");
            results.extend(result);
        }
        exchange_same(&format!("labels_{count}"), &results);
        // Lane 0 has this sector's id.
        sector = sectors.into_iter().next();
    }
    let (layers, columns) = sector.unwrap();

    let last = layers.last().unwrap().clone();
    let zeros = vec![hash::ZERO; n as usize];
    let caps = timed("label_trees", 3, || {
        [&zeros, &columns, &last]
            .map(|nodes| MerkleCap::from_digests_with(kernel(), nodes, CAP_HEIGHT))
    });
    for (name, cap) in ["data", "column", "label"].iter().zip(&caps) {
        exchange_same(&format!("cap_{name}"), &cap.to_bytes());
    }
    let comm_c = caps[Tree::Column as usize].commitment(Tree::Column);
    let labels = caps[Tree::Replica as usize].commitment(Tree::Replica);
    let data: Vec<u8> = (0..n as usize * hash::DATA_BYTES_PER_NODE)
        .map(|i| (i as u8).wrapping_mul(37).wrapping_add((i >> 8) as u8))
        .collect();
    let encoded = timed("encode_with_labels", 3, || {
        storage_proof::encode_with_labels_with(kernel(), &data, n, &last, comm_c).unwrap()
    });
    let replica = hash::digests_from_bytes(&encoded.replica).unwrap();
    exchange_same("replica", &fingerprints([&replica[..]].into_iter()));
    exchange_same("cap_encoded_data", &encoded.data_cap.to_bytes());
    exchange_same("cap_replica", &encoded.replica_cap.to_bytes());
    drop(replica);
    let root = Registration {
        profile: Profile::Three,
        data: encoded.comm_d,
        labels,
        replica: encoded.comm_r,
        sector: id,
        columns: comm_c,
    };
    exchange_same("registration", &root.to_bytes());

    let challenge = sector::certificate_beacon(&MEMBER, &id, EPOCH, n, &root, BEACON);
    let statement = SealStatement {
        member: &MEMBER,
        leaf_id: &id,
        epoch: EPOCH,
        n,
        registered: root.certificate(n).registered().unwrap(),
        beacon: &challenge,
    };
    let kept = Kept {
        layers,
        columns,
        caps,
    };
    let plain = timed("certificate_witness", 5, || {
        storage_proof::prove_seal_with_labels(&[], &statement, &params, sector::CHALLENGES, &kept)
            .unwrap()
    });
    let proof = timed("certificate_prove", 5, || {
        crate::persistent::prove(&MEMBER, &id, EPOCH, n, &root, BEACON, &plain).unwrap()
    });
    let verify =
        |bytes: &[u8]| crate::persistent::verify(&MEMBER, &id, EPOCH, n, &root, BEACON, bytes);
    timed("certificate_verify", 50, || verify(&proof).unwrap());
    exchange("certificate", &proof, verify);

    let data_nodes = storage_proof::data_nodes(&data);
    let label_nodes = hash::digests_to_bytes(&last);
    let open = |tree: Tree, index: u64| match tree {
        Tree::Data => sector::open(&encoded.data_cap, &data_nodes, index),
        Tree::Column => sector::open(&kept.caps[Tree::Replica as usize], &label_nodes, index),
        Tree::Replica => sector::open(&encoded.replica_cap, &encoded.replica, index),
    };
    let native = timed("epoch_seal_prove", 20, || {
        let proof = sector::prove(&MEMBER, &id, EPOCH, n, &root, BEACON, &open).unwrap();
        sector::encode_proof(&proof, n).unwrap()
    });
    let verify = |bytes: &[u8]| {
        let proof = sector::decode_proof(bytes, n).ok_or("malformed openings")?;
        sector::verify(&MEMBER, &id, EPOCH, n, &root, BEACON, &proof)
    };
    timed("epoch_seal_verify", 50, || verify(&native).unwrap());
    exchange("epoch_seal", &native, verify);
}

/// The settlements of `seats` mainnet seats in one proof. Every held leaf
/// has the same replica tree, under its own id and so its own openings.
fn settlement_costs(seats: usize, cap: &MerkleCap, nodes: &[u8], reps: usize) {
    let params = SdrParams::default();
    let n = cap.n;
    let comm_r = cap.commitment(Tree::Replica);
    let ids: Vec<String> = (0..seats * SEAT_LEAVES)
        .map(|leaf| format!("held-{leaf}"))
        .collect();
    let rhos: Vec<String> = (0..seats * SEAT_FRAMES)
        .map(|frame| format!("rho-{frame}"))
        .collect();
    let mut opened = Vec::new();
    let mut frames = Vec::new();
    for (frame, rho) in rhos.iter().enumerate() {
        let seat = frame / SEAT_FRAMES;
        let held: Vec<usize> = (seat * SEAT_LEAVES..(seat + 1) * SEAT_LEAVES).collect();
        let mut values = Vec::new();
        for &leaf in &held {
            for query in 0..QUERIES {
                let index = storage_proof::opening_index(
                    rho.as_bytes(),
                    ids[leaf].as_bytes(),
                    EPOCH,
                    &MEMBER,
                    query,
                    n,
                );
                let (value, path) = sector::open(cap, nodes, index).unwrap();
                values.push(value);
                opened.push(Opened { value, path });
            }
        }
        let frame_number = frame as u64 + 1;
        frames.push(FrameOpenings {
            frame_number,
            rho_n: rho.as_bytes(),
            root: storage_proof::openings_root(frame_number, &values).unwrap(),
            held,
        });
    }
    let statement = EpochStatement {
        seals: Vec::new(),
        count: 0,
        held: ids
            .iter()
            .map(|id| Held {
                member: &MEMBER,
                leaf_id: id.as_bytes(),
                epoch: EPOCH,
                n,
                comm_r,
            })
            .collect(),
        frames,
        queries: QUERIES,
    };
    println!(
        "SETTLEMENT run={} seats={seats} openings={} estimated_bytes={}",
        env("QUIL_COST_RUN"),
        opened.len(),
        seal::estimate_proving_memory_bytes(&statement, &params).unwrap()
    );
    let proof = timed(&format!("settlement_{seats}_prove"), reps, || {
        seal::prove_epoch(&statement, &params, &[], &opened).unwrap()
    });
    let verify = |bytes: &[u8]| seal::verify_epoch(&statement, &params, bytes);
    timed(&format!("settlement_{seats}_verify"), 50, || {
        verify(&proof).unwrap()
    });
    exchange(&format!("settlement_{seats}"), &proof, verify);
}

#[test]
#[ignore = "a measurement: needs QUIL_COST_* and a release build"]
fn build_costs() {
    let n: u64 = env("QUIL_COST_NODES").parse().unwrap();
    println!(
        "BUILD run={} kernel={:?} packing_width={} threads={} debug_assertions={}",
        env("QUIL_COST_RUN"),
        kernel(),
        hash::packing_width(),
        std::thread::available_parallelism().unwrap(),
        cfg!(debug_assertions)
    );
    assert_eq!(
        hash::packing_width().to_string(),
        env("QUIL_COST_WIDTH"),
        "the build is not its arm's"
    );
    sector_costs(n);

    let nodes: Vec<Digest> = (0..HELD_NODES as u32).map(|v| [hash::felt(v); 8]).collect();
    let cap = timed("tree_of_2^24_nodes", 1, || {
        MerkleCap::from_digests_with(kernel(), &nodes, CAP_HEIGHT)
    });
    let nodes = hash::digests_to_bytes(&nodes);
    settlement_costs(1, &cap, &nodes, 5);
    // The most seats within SETTLEMENT_PROOF_BYTES: 64 MiB and 86 MiB a seat.
    settlement_costs(23, &cap, &nodes, 3);
}
