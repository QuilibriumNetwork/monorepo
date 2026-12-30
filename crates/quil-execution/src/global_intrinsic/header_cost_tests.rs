//! Cost of a GLOBAL frame's shard headers at mainnet's scale (2026-10-25: 93
//! headers of 17 participants each, every member opening its leaf twice):
//! the rewards/activity and storage-audit steps of each header, executed
//! three times like a frame's proposal check, vote and publication.

use super::*;
use crate::global_intrinsic::frame_header::FrameHeader;
use crate::global_intrinsic::materialize;
use crate::global_intrinsic::prover_shard_update::{
    materialize_prover_shard_update_with_fees, HeaderIssuance, ShardMetadata,
};
use crate::prover_registry::{rebuild_vertex_tree_from_blob, vertex_tree_to_blob};
use num_bigint::BigInt;
use quil_types::consensus::{
    ProverAllocation, ProverAllocationInfo, ProverInfo, ProverStatus, RewardIssuance,
};
use rayon::prelude::*;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const HEADERS: usize = 93;
const PARTICIPANTS: usize = 17;
/// Blocks of each member's leaf: two path levels above the blocks.
const NUM_BLOCKS: u64 = 256;
const WORLD_SIZE: u64 = 1 << 34;
const SHARD_SIZE: u64 = 1 << 24;

/// The PoMW issuance arithmetic the node installs.
struct PomwIssuance;
impl RewardIssuance for PomwIssuance {
    fn calculate(
        &self,
        difficulty: u64,
        world_state_bytes: u64,
        units: u64,
        provers: &[HashMap<String, ProverAllocation>],
        divisor: quil_types::consensus::ShardRewardDivisor,
    ) -> Result<Vec<BigInt>> {
        let basis = crate::pricing::pomw_basis(difficulty, world_state_bytes, units);
        let world = BigInt::from(world_state_bytes);
        Ok(provers
            .iter()
            .map(|allocations| {
                allocations
                    .values()
                    .map(|a| {
                        crate::pricing::allocation_ring_reward(
                            &basis,
                            &BigInt::from(a.state_size),
                            &world,
                            a.ring,
                            a.shards,
                            divisor,
                        )
                    })
                    .sum::<BigInt>()
            })
            .collect())
    }
}

struct Seat {
    public_key: Vec<u8>,
    address: [u8; 32],
}

fn seat(header: usize, member: usize) -> Seat {
    let mut public_key = vec![0x5Au8; 897];
    public_key[0] = header as u8;
    public_key[1] = member as u8;
    let address = materialize::prover_address_from_pubkey(&public_key).unwrap();
    Seat {
        public_key,
        address,
    }
}

fn shard_filter(header: usize) -> Vec<u8> {
    let mut filter = vec![0x3Cu8; 32];
    filter[0] = header as u8;
    filter
}

fn open_state(db: &quil_store::RocksDb) -> HypergraphState {
    let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
    let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
        store,
        Arc::new(quil_tries::ShaInclusionProver),
    ));
    crdt.set_forest(quil_forest::Forest::with_namespace(
        db.inner(),
        quil_store::FOREST_NAMESPACE,
    ));
    HypergraphState::new(crdt)
}

fn vertex(state: &HypergraphState, address: &[u8]) -> quil_tries::VectorCommitmentTree {
    let va_disc = vertex_adds_discriminator().unwrap();
    let blob = state
        .get(&GLOBAL_INTRINSIC_ADDRESS[..], address, &va_disc)
        .unwrap()
        .unwrap();
    rebuild_vertex_tree_from_blob(&blob)
}

fn prover_info(seat: &Seat, filter: &[u8], ring: u8) -> ProverInfo {
    ProverInfo {
        public_key: seat.public_key.clone(),
        address: seat.address.to_vec(),
        status: ProverStatus::Active,
        kick_frame_number: 0,
        allocations: vec![ProverAllocationInfo {
            status: ProverStatus::Active,
            confirmation_filter: filter.to_vec(),
            rejection_filter: Vec::new(),
            join_frame_number: 1,
            leave_frame_number: 0,
            pause_frame_number: 0,
            resume_frame_number: 0,
            kick_frame_number: 0,
            join_confirm_frame_number: 0,
            join_reject_frame_number: 0,
            leave_confirm_frame_number: 0,
            leave_reject_frame_number: 0,
            last_active_frame_number: 0,
            last_signed_frame_number: 0,
            epoch: 0,
            ring,
            vertex_address: materialize::allocation_address(&seat.public_key, filter)
                .unwrap()
                .to_vec(),
        }],
        available_storage: 0,
        seniority: 0,
        delegate_address: Vec::new(),
    }
}

fn ms(total: Duration) -> f64 {
    total.as_secs_f64() * 1e3
}

#[test]
#[ignore = "measurement"]
fn measure_global_frame_header_cost() {
    quil_crypto::init();
    let poly_size = quil_types::consensus::STORAGE_BLOCK_POLY_SIZE;
    let queries = quil_types::consensus::STORAGE_QUERIES_PER_LEAF;
    let prior_frame = 2_000u64;
    let frame = prior_frame + 1;
    let anchor = frame - 1;
    let epoch = quil_types::consensus::epoch_for_frame(anchor);
    // The test clock store holds no frames: the beacon of an empty output.
    let rho_n = quil_crypto::porep::derive_storage_beacon(anchor, &[]);
    let va_disc = vertex_adds_discriminator().unwrap();
    let domain = &GLOBAL_INTRINSIC_ADDRESS[..];

    // One replica leaf stands in for every member's: the audit's cost
    // depends on the leaf's shape, not on its bytes.
    let replica: Vec<u8> = (0..NUM_BLOCKS as usize * poly_size as usize * 32)
        .map(|i| if i % 32 == 31 { (i / 32) as u8 } else { 0 })
        .collect();
    let leaf = quil_crypto::sdr::commit_leaf(&replica, poly_size);
    let seats: Vec<Vec<Seat>> = (0..HEADERS)
        .map(|h| (0..PARTICIPANTS).map(|m| seat(h, m)).collect())
        .collect();

    let directory = tempfile::tempdir().unwrap();
    let db = quil_store::RocksDb::open(directory.path()).unwrap();
    let state = open_state(&db);
    for (h, members) in seats.iter().enumerate() {
        let filter = shard_filter(h);
        for seat in members {
            let join =
                materialize::materialize_prover_join(&seat.public_key, &[filter.clone()], 1, 1_000)
                    .unwrap();
            state
                .set(
                    domain,
                    &join.prover_address,
                    &va_disc,
                    1,
                    vertex_tree_to_blob(&join.prover_tree),
                )
                .unwrap();
            for (address, tree) in &join.allocations {
                state
                    .set(domain, address, &va_disc, 1, vertex_tree_to_blob(tree))
                    .unwrap();
            }
            let registration = materialize::materialize_leaf_root_registration(
                &seat.address,
                &crate::global_intrinsic::LeafRootRegistration {
                    shard_filter: filter.clone(),
                    prefix: Vec::new(),
                    epoch,
                    leaf_root: leaf.root.clone(),
                    num_blocks: NUM_BLOCKS,
                    frame_number: 1,
                    public_key_signature_bls48581: None,
                },
            )
            .unwrap();
            state
                .set(
                    domain,
                    &registration.address,
                    &va_disc,
                    1,
                    vertex_tree_to_blob(&registration.tree),
                )
                .unwrap();
        }
    }
    state.commit().unwrap();
    state.abort();
    state.crdt().commit(1).unwrap();

    let registry: Arc<dyn quil_types::consensus::ProverRegistry> =
        Arc::new(crate::prover_registry::SharedProverRegistry::new());
    let frame_prover: Arc<dyn quil_types::crypto::FrameProver> =
        Arc::new(quil_crypto::WesolowskiFrameProver::new(2048));
    let issuance: Arc<dyn RewardIssuance> = Arc::new(PomwIssuance);
    let participants: Vec<usize> = (0..PARTICIPANTS).collect();
    let shard = || ShardMetadata {
        state_size: SHARD_SIZE,
        shard_count: 1,
    };
    let header = |h: usize, attestation: Vec<u8>| FrameHeader {
        address: shard_filter(h),
        frame_number: 5,
        difficulty: 100_000,
        prover: seats[h][0].address.to_vec(),
        global_frame_number: anchor,
        storage_attestation: attestation,
        ..Default::default()
    };

    // The prior frame: every participant has been rewarded and active, and
    // its ring is recorded, as on a running network.
    for h in 0..HEADERS {
        let provers = seats[h]
            .iter()
            .map(|s| prover_info(s, &shard_filter(h), 0))
            .collect();
        let prior = header(h, Vec::new());
        materialize_prover_shard_update_with_fees(
            &prior,
            prior_frame,
            &state,
            &registry,
            &frame_prover,
            &issuance,
            WORLD_SIZE,
            provers,
            &participants,
            shard(),
            0,
            None,
            None,
            HeaderIssuance::claimed(&prior),
        )
        .unwrap();
        state.commit().unwrap();
        state.abort();
    }
    state.crdt().commit(prior_frame).unwrap();
    let provers: Vec<Vec<ProverInfo>> = (0..HEADERS)
        .map(|h| {
            let filter = shard_filter(h);
            seats[h]
                .iter()
                .map(|s| {
                    let allocation = vertex(
                        &state,
                        &materialize::allocation_address(&s.public_key, &filter).unwrap(),
                    );
                    let ring = read_field(&allocation, "allocation:ProverAllocation", "Ring")
                        .and_then(|bytes| bytes.first().copied())
                        .unwrap_or(0);
                    prover_info(s, &filter, ring)
                })
                .collect()
        })
        .collect();
    drop(state);

    let started = Instant::now();
    let ops: Vec<FrameHeader> = (0..HEADERS)
        .into_par_iter()
        .map(|h| {
            let leaf_id = crate::global_intrinsic::leaf_id_bytes(&shard_filter(h), &[]);
            let openings: Vec<quil_crypto::porep::StorageOpening> = seats[h]
                .iter()
                .flat_map(|s| (0..queries).map(move |q| (s, q)))
                .map(|(s, q)| {
                    quil_crypto::porep::build_storage_opening(
                        &replica, &leaf, &leaf_id, epoch, &s.address, q, &rho_n, poly_size,
                    )
                })
                .collect();
            // Certified as its producer certifies it, so GLOBAL audits it.
            let storage_attestation_root = quil_crypto::porep::compute_storage_attestation_root(
                &openings,
                5,
                &rho_n,
                &[],
                poly_size,
            );
            let attestation = quil_types::proto::global::StorageAttestation {
                openings: openings
                    .iter()
                    .map(quil_crypto::porep::StorageOpening::to_proto)
                    .collect(),
            };
            FrameHeader {
                storage_attestation_root,
                ..header(h, prost::Message::encode_to_vec(&attestation))
            }
        })
        .collect();
    eprintln!(
        "{HEADERS} headers x {PARTICIPANTS} participants, {queries} openings each of a {NUM_BLOCKS}-block leaf \
         (built in {:.1} s)",
        started.elapsed().as_secs_f64()
    );

    let gi = GlobalIntrinsic::new(Arc::new(crate::testing::NoopKeyManager))
        .with_clock_store(Arc::new(quil_store::testing::InMemoryClockStore::new()));
    for execution in 1..=3 {
        let state = open_state(&db);
        let (mut rewards, mut audit) = (Duration::ZERO, Duration::ZERO);
        for (h, op) in ops.iter().enumerate() {
            let started = Instant::now();
            materialize_prover_shard_update_with_fees(
                op,
                frame,
                &state,
                &registry,
                &frame_prover,
                &issuance,
                WORLD_SIZE,
                provers[h].clone(),
                &participants,
                shard(),
                0,
                None,
                None,
                HeaderIssuance::claimed(op),
            )
            .unwrap();
            let credited = Instant::now();
            gi.audit_storage_attestation(frame, op, &[], &state, &va_disc)
                .unwrap();
            audit += credited.elapsed();
            rewards += credited - started;
            state.commit().unwrap();
            state.abort();
        }
        eprintln!(
            "execution {execution}: per header rewards/activity {:.2} ms, storage audit {:.2} ms; \
             per frame {:.0} ms + {:.0} ms",
            ms(rewards) / HEADERS as f64,
            ms(audit) / HEADERS as f64,
            ms(rewards),
            ms(audit),
        );
        // Every opening is honest: the audit evicts nobody.
        for members in &seats {
            for s in members {
                let status = read_field(&vertex(&state, &s.address), "prover:Prover", "Status");
                assert_ne!(
                    status.as_deref(),
                    Some(&[4u8][..]),
                    "an honest member was evicted"
                );
            }
        }
    }
}

/// In-place GLOBAL frames at mainnet's 2026-11-29 shape (165 headers of 22
/// participants), each executed with seats, committed, and followed by the
/// registry catch-up, as an archive trailing the head runs them: once
/// reading every prover-shard row from the store, once keeping the rows
/// the previous commit wrote. Reports each frame's time by step and, with
/// the rows kept, the store reads they answered; on mainnet an archive's
/// read costs about 1.5 ms.
#[test]
#[ignore = "measurement"]
fn measure_in_place_frames_with_kept_rows() {
    const HEADERS: usize = 165;
    const PARTICIPANTS: usize = 22;
    const FRAMES: u64 = 4;
    quil_crypto::init();
    for keep in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let db = quil_store::RocksDb::open(directory.path()).unwrap();
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            Arc::new(quil_tries::ShaInclusionProver),
        ));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        if keep {
            assert!(crdt.enable_committed_rows(
                Arc::new(quil_store::encoding::prover_registry_row_of_key),
                512 << 20,
            ));
        }
        let state = HypergraphState::new(crdt.clone());
        let va_disc = vertex_adds_discriminator().unwrap();
        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
        let seats: Vec<Vec<Seat>> = (0..HEADERS)
            .map(|h| (0..PARTICIPANTS).map(|m| seat(h, m)).collect())
            .collect();
        for (h, members) in seats.iter().enumerate() {
            let filter = shard_filter(h);
            for seat in members {
                let join = materialize::materialize_prover_join(
                    &seat.public_key,
                    std::slice::from_ref(&filter),
                    1,
                    1_000,
                )
                .unwrap();
                state
                    .set(
                        domain,
                        &join.prover_address,
                        &va_disc,
                        1,
                        vertex_tree_to_blob(&join.prover_tree),
                    )
                    .unwrap();
                for (address, tree) in &join.allocations {
                    state
                        .set(domain, address, &va_disc, 1, vertex_tree_to_blob(tree))
                        .unwrap();
                }
            }
        }
        state.commit().unwrap();
        state.abort();
        crdt.commit(1).unwrap();
        let registry = crate::prover_registry::SharedProverRegistry::new();
        registry.refresh_from_store(store.as_ref()).unwrap();
        let journal = |database: u64, sequence: u64| crdt.watched_writes_since(database, sequence);
        let known =
            |point: &quil_types::store::ScanPoint, phase: &str, address: &[u8; 32], max: usize| {
                crdt.committed_registry_row(point, phase, address, max)
            };

        let registry_dyn: Arc<dyn quil_types::consensus::ProverRegistry> =
            Arc::new(crate::prover_registry::SharedProverRegistry::new());
        let frame_prover: Arc<dyn quil_types::crypto::FrameProver> =
            Arc::new(quil_crypto::WesolowskiFrameProver::new(2048));
        let issuance: Arc<dyn RewardIssuance> = Arc::new(PomwIssuance);
        let participants: Vec<usize> = (0..PARTICIPANTS).collect();
        let provers: Vec<Vec<ProverInfo>> = (0..HEADERS)
            .map(|h| {
                seats[h]
                    .iter()
                    .map(|s| prover_info(s, &shard_filter(h), 0))
                    .collect()
            })
            .collect();
        let cursor = quil_store::encoding::global_materialized_cursor_key();
        let first = 2_000u64;
        for frame in first..first + FRAMES {
            let rows_before = crdt.committed_row_stats().unwrap_or_default();
            let anchor = frame - 1;
            let mut storage = crate::global_intrinsic::prover_shard_update::StorageFrame {
                epoch: quil_types::consensus::epoch_for_frame(anchor),
                commitment: None,
                kicks: Vec::new(),
            };
            let started = Instant::now();
            let archive = crate::archive_frame::ArchiveFrame::begin(frame);
            for h in 0..HEADERS {
                let op = FrameHeader {
                    address: shard_filter(h),
                    frame_number: frame,
                    difficulty: 100_000,
                    prover: seats[h][0].address.to_vec(),
                    global_frame_number: anchor,
                    ..Default::default()
                };
                materialize_prover_shard_update_with_fees(
                    &op,
                    frame,
                    &state,
                    &registry_dyn,
                    &frame_prover,
                    &issuance,
                    WORLD_SIZE,
                    provers[h].clone(),
                    &participants,
                    ShardMetadata {
                        state_size: SHARD_SIZE,
                        shard_count: 1,
                    },
                    0,
                    None,
                    Some(&mut storage),
                    HeaderIssuance::claimed(&op),
                )
                .unwrap();
                state.commit().unwrap();
                state.abort();
            }
            drop(archive);
            let executed = started.elapsed();
            let started = Instant::now();
            let _ = quil_hypergraph::take_commit_timing();
            crdt.commit_with_global_cursor(frame, &cursor).unwrap();
            let committed = started.elapsed();
            let parts = quil_hypergraph::take_commit_timing();
            let started = Instant::now();
            let caught_up = registry
                .catch_up_knowing(store.as_ref(), journal, keep.then_some(&known as _))
                .unwrap();
            let catch_up = started.elapsed();
            let rows = crdt.committed_row_stats().unwrap_or_default();
            eprintln!(
                "keep={keep} frame {frame}: execute {:.0} ms, commit {:.0} ms, registry {:.0} ms ({caught_up:?}); \
                 kept rows answered {} reads, left {} to the store ({} rows kept)",
                ms(executed),
                ms(committed),
                ms(catch_up),
                rows.hits - rows_before.hits,
                rows.misses - rows_before.misses,
                rows.rows,
            );
            eprintln!("    commit parts: {parts:?}");
        }
    }
}

/// [`measure_in_place_frames_with_kept_rows`] for frames executed as a
/// caught-up archive executes them: each on a branch forked from the durable
/// CRDT, committed there, then published to the store.
#[test]
#[ignore = "measurement"]
fn measure_branch_frames_with_kept_rows() {
    branch_frames(
        BranchFrames {
            headers: 165,
            participants: 22,
            distinct: 165,
            ..Default::default()
        },
        &[false, true],
    );
}

/// A publication-sized frame against a GLOBAL store sized like an
/// archive's: where the shard headers' rewards and activity spend.
#[test]
#[ignore = "measurement"]
fn measure_reward_activity_split() {
    branch_frames(
        BranchFrames {
            headers: 150,
            participants: 18,
            distinct: 150,
            filler: 60_000,
            history: 60,
            descendants: 2,
            private: false,
        },
        &[true],
    );
}

/// What publications read, and at what cost a read, alone and while private
/// executions run over the same store; with and without kept rows.
#[test]
#[ignore = "measurement"]
fn measure_publications_beside_private_executions() {
    publications_beside_private_executions(&[(false, false), (false, true), (true, true)]);
}

/// Each of `runs` keeps rows or not, and executes privately alongside or not.
fn publications_beside_private_executions(runs: &[(bool, bool)]) {
    for &(keep, private) in runs {
        eprintln!("keep={keep}, private executions alongside: {private}");
        branch_frames(
            BranchFrames {
                headers: 150,
                participants: 18,
                distinct: 150,
                filler: 60_000,
                history: 10,
                descendants: 0,
                private,
            },
            &[keep],
        );
    }
}

/// Frames executed on branches write the same bytes whether their reads come
/// from the kept rows and their ancestors' commits or from the store: the
/// state root and every prover-shard row of each, over three generations of
/// unpublished frames whose headers share members, while private executions
/// read the same rows.
#[test]
fn branch_frames_write_the_same_bytes_with_and_without_kept_rows() {
    let written = branch_frames(
        BranchFrames {
            headers: 6,
            participants: 5,
            distinct: 2,
            filler: 10,
            history: 3,
            descendants: 2,
            private: true,
        },
        &[false, true],
    );
    let [plain, kept] = &written[..] else {
        panic!("two runs");
    };
    assert_eq!(plain.len(), 12, "four frames and two descendants of each");
    for (plain, kept) in plain.iter().zip(kept) {
        // A seat and an allocation per participant of each header, and each
        // distinct prover.
        assert!(
            plain.rows.len() >= 6 * 5 * 2 + 2 * 5,
            "{}",
            plain.rows.len()
        );
        let at = format!("frame {} generation {}", plain.frame, plain.generation);
        assert!(plain.roots == kept.roots, "{at}: state roots differ");
        assert!(
            plain.rows.keys().eq(kept.rows.keys()),
            "{at}: written keys differ"
        );
        for (key, value) in &plain.rows {
            assert!(
                kept.rows[key] == *value,
                "{at}: row {} differs",
                hex::encode(key)
            );
        }
    }
}

#[derive(Clone, Copy, Default)]
struct BranchFrames {
    headers: usize,
    participants: usize,
    /// Headers whose members are distinct; later ones repeat them.
    distinct: usize,
    /// Further GLOBAL vertices in the store.
    filler: usize,
    /// Older versions of each row the frames rewrite, pruned as retention
    /// does.
    history: u64,
    /// Frames executed over each frame before it is published, each over
    /// the one before.
    descendants: u64,
    /// Execute privately over the canonical store on another thread, over
    /// and over, while each frame executes and publishes.
    private: bool,
}

/// Set when dropped, on a panic too, so a scope's threads end.
#[derive(Default)]
struct StopOnDrop(Arc<std::sync::atomic::AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

/// What one executed frame's overlay holds.
struct Written {
    frame: u64,
    generation: u64,
    roots: std::collections::BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
    rows: std::collections::BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl Written {
    fn of(
        overlay: &quil_forest::ExecutionOverlay,
        roots: HashMap<quil_types::store::ShardKey, Vec<Vec<u8>>>,
        frame: u64,
        generation: u64,
    ) -> Self {
        let mut keys = Vec::new();
        overlay
            .visit_watched_writes(|key| {
                keys.push(key.to_vec());
                Some(())
            })
            .unwrap();
        Self {
            frame,
            generation,
            roots: roots
                .into_iter()
                .map(|(shard, roots)| ([&shard.l1[..], &shard.l2[..]].concat(), roots))
                .collect(),
            rows: keys
                .into_iter()
                .map(|key| {
                    let value = overlay.get(&key).unwrap();
                    (key, value)
                })
                .collect(),
        }
    }
}

/// Executes four GLOBAL frames on a branch each, as an archive master does,
/// with each of `keeps` in turn, and returns what each run's frames wrote.
fn branch_frames(shape: BranchFrames, keeps: &[bool]) -> Vec<Vec<Written>> {
    use crate::global_intrinsic::storage_seat;
    let BranchFrames {
        headers,
        participants,
        distinct,
        filler,
        history,
        descendants,
        private,
    } = shape;
    let mut runs = Vec::new();
    const FRAMES: u64 = 4;
    quil_crypto::init();
    let limits = quil_hypergraph::ExecutionForkLimits {
        overlay: quil_forest::OverlayLimits {
            max_delta_bytes: 1 << 30,
            max_delta_entries: 10_000_000,
            max_record_bytes: 16 << 20,
            max_read_bytes: u64::MAX,
            max_read_operations: u64::MAX,
            max_cursors: 64,
        },
        max_metadata_entries: 1_000_000,
        max_metadata_bytes: 256 << 20,
    };
    let record_store = |overlay: Arc<quil_forest::ExecutionOverlay>| {
        Ok(Arc::new(quil_store::OverlayHypergraphStore::new(overlay))
            as Arc<dyn quil_types::store::HypergraphStore>)
    };
    // As an archive master does.
    crate::global_intrinsic::storage_seat::enable_archive_seat_address_cache();
    for &keep in keeps {
        let directory = tempfile::tempdir().unwrap();
        let db = quil_store::RocksDb::open(directory.path()).unwrap();
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            Arc::new(quil_tries::ShaInclusionProver),
        ));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        crdt.set_app_shard_prefixes(GLOBAL_INTRINSIC_ADDRESS, vec![vec![]]);
        crdt.warm_sizes(&[GLOBAL_INTRINSIC_ADDRESS]).unwrap();
        if keep {
            assert!(crdt.enable_committed_rows(
                Arc::new(quil_store::encoding::prover_registry_row_of_key),
                512 << 20,
            ));
        }
        let state = HypergraphState::new(crdt.clone());
        let va_disc = vertex_adds_discriminator().unwrap();
        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
        let seat_epoch = quil_types::consensus::epoch_for_frame(1_999);
        let seats: Vec<Vec<Seat>> = (0..headers)
            .map(|h| (0..participants).map(|m| seat(h % distinct, m)).collect())
            .collect();
        for (h, members) in seats.iter().enumerate() {
            let filter = shard_filter(h);
            for seat in members {
                let join = materialize::materialize_prover_join(
                    &seat.public_key,
                    std::slice::from_ref(&filter),
                    1,
                    1_000,
                )
                .unwrap();
                state
                    .set(
                        domain,
                        &join.prover_address,
                        &va_disc,
                        1,
                        vertex_tree_to_blob(&join.prover_tree),
                    )
                    .unwrap();
                for (address, tree) in &join.allocations {
                    state
                        .set(domain, address, &va_disc, 1, vertex_tree_to_blob(tree))
                        .unwrap();
                }
                let mut held = storage_seat::Seat::new(seat.address, filter.clone());
                held.register(seat_epoch, &[vec![]], 1);
                assert!(held.seal(seat_epoch, 1));
                storage_seat::write(&state, 1, &held).unwrap();
            }
        }
        // Other GLOBAL vertices, allocation-sized, at spread addresses.
        let filler_blob = {
            let join = materialize::materialize_prover_join(
                &seats[0][0].public_key,
                &[shard_filter(0)],
                1,
                1_000,
            )
            .unwrap();
            vertex_tree_to_blob(&join.allocations[0].1)
        };
        for i in 0..filler {
            let mut preimage = b"filler".to_vec();
            preimage.extend_from_slice(&(i as u64).to_be_bytes());
            let address = quil_crypto::poseidon::hash_bytes_to_32(&preimage).unwrap();
            state
                .set(domain, &address, &va_disc, 1, filler_blob.clone())
                .unwrap();
        }
        state.commit().unwrap();
        state.abort();
        crdt.commit(1).unwrap();
        drop(state);

        for version in 2..2 + history {
            let state = HypergraphState::new(crdt.clone());
            for (h, members) in seats.iter().enumerate() {
                for seat in members {
                    let allocation =
                        materialize::allocation_address(&seat.public_key, &shard_filter(h))
                            .unwrap();
                    let held = storage_seat::seat_address(&seat.address, &shard_filter(h)).unwrap();
                    for address in [allocation, held, seat.address] {
                        let mut tree = vertex(&state, &address);
                        tree.insert(&[0xFE], &version.to_be_bytes(), &[], &BigInt::from(8))
                            .unwrap();
                        state
                            .set(
                                domain,
                                &address,
                                &va_disc,
                                version,
                                vertex_tree_to_blob(&tree),
                            )
                            .unwrap();
                    }
                }
            }
            state.commit().unwrap();
            state.abort();
            crdt.commit(version).unwrap();
        }
        if history > 0 {
            crdt.prune_retaining(1, usize::MAX).unwrap();
        }

        let registry_dyn: Arc<dyn quil_types::consensus::ProverRegistry> =
            Arc::new(crate::prover_registry::SharedProverRegistry::new());
        let frame_prover: Arc<dyn quil_types::crypto::FrameProver> =
            Arc::new(quil_crypto::WesolowskiFrameProver::new(2048));
        let issuance: Arc<dyn RewardIssuance> = Arc::new(PomwIssuance);
        let members: Vec<usize> = (0..participants).collect();
        let provers: Vec<Vec<ProverInfo>> = (0..headers)
            .map(|h| {
                seats[h]
                    .iter()
                    .map(|s| prover_info(s, &shard_filter(h), 0))
                    .collect()
            })
            .collect();
        let cursor = quil_store::encoding::global_materialized_cursor_key();
        let first = 2_000u64;
        let execute = |crdt: &Arc<quil_hypergraph::HypergraphCrdt>, frame: u64| {
            let state = HypergraphState::new(crdt.clone());
            let anchor = frame - 1;
            let mut storage = crate::global_intrinsic::prover_shard_update::StorageFrame {
                epoch: quil_types::consensus::epoch_for_frame(anchor),
                commitment: None,
                kicks: Vec::new(),
            };
            let started = Instant::now();
            let archive = crate::archive_frame::ArchiveFrame::begin(frame);
            let sections = crate::step_timing::collect_for_archive(true);
            for h in 0..headers {
                let op = FrameHeader {
                    address: shard_filter(h),
                    frame_number: frame,
                    difficulty: 100_000,
                    prover: seats[h][0].address.to_vec(),
                    global_frame_number: anchor,
                    ..Default::default()
                };
                let _header = crate::step_timing::section("shard header");
                materialize_prover_shard_update_with_fees(
                    &op,
                    frame,
                    &state,
                    &registry_dyn,
                    &frame_prover,
                    &issuance,
                    WORLD_SIZE,
                    provers[h].clone(),
                    &members,
                    ShardMetadata {
                        state_size: SHARD_SIZE,
                        shard_count: 1,
                    },
                    0,
                    None,
                    Some(&mut storage),
                    HeaderIssuance::claimed(&op),
                )
                .unwrap();
                state.commit().unwrap();
                state.abort();
            }
            let (steps, activity) = sections.finish_with_activity();
            drop(archive);
            let executed = started.elapsed();
            let steps: Vec<String> = steps
                .iter()
                .map(|(name, count, total)| format!("{name} {count}×{:.0} ms", ms(*total)))
                .collect();
            eprintln!("    steps: {}", steps.join(", "));
            eprintln!("    activity: {activity:?}");
            executed
        };
        let mut written = Vec::new();
        for frame in first..first + FRAMES {
            let stop = StopOnDrop::default();
            let stopping = stop.0.clone();
            let (execute, crdt) = (&execute, &crdt);
            std::thread::scope(|scope| {
                if private {
                    let (ready, started) = std::sync::mpsc::channel();
                    scope.spawn(move || {
                        while !stopping.load(std::sync::atomic::Ordering::Acquire) {
                            let fork = crdt
                                .lock_execution_capture()
                                .and_then(|capture| capture.fork(limits, record_store));
                            let Ok(fork) = fork else { continue };
                            let _ = ready.send(());
                            let read = quil_hypergraph::thread_row_reads();
                            let executed = execute(&fork.crdt, frame);
                            eprintln!(
                                "    private execution: {:.0} ms, {:?}",
                                ms(executed),
                                quil_hypergraph::thread_row_reads().since(read),
                            );
                            fork.overlay.close();
                        }
                    });
                    started.recv().unwrap();
                }
                let _stop = stop;
                let rows_before = crdt.committed_row_stats().unwrap_or_default();
                let started = Instant::now();
                let branch = crdt
                    .lock_execution_capture()
                    .unwrap()
                    .fork(limits, record_store)
                    .unwrap();
                let captured = started.elapsed();
                let read = quil_hypergraph::thread_row_reads();
                let executed = execute(&branch.crdt, frame);
                let read = quil_hypergraph::thread_row_reads().since(read);
                let started = Instant::now();
                let roots = branch
                    .crdt
                    .commit_with_global_cursor(frame, &cursor)
                    .unwrap();
                let committed = started.elapsed();
                written.push(Written::of(&branch.overlay, roots, frame, 0));
                let mut children: Vec<quil_hypergraph::ExecutionFork> = Vec::new();
                for generation in 1..=descendants {
                    let parent = children.last().unwrap_or(&branch);
                    let before = crdt.committed_row_stats().unwrap_or_default();
                    let child = parent
                        .crdt
                        .lock_execution_capture()
                        .unwrap()
                        .fork(limits, record_store)
                        .unwrap();
                    let reads = child.overlay.stats().read_operations;
                    let executed = execute(&child.crdt, frame + generation);
                    let rows = crdt.committed_row_stats().unwrap_or_default();
                    eprintln!(
                    "keep={keep} generation {generation} over frame {frame}: execute {:.0} ms, \
                     {} overlay read operations; kept rows answered {} reads, left {} and \
                     {} bypassed to the store",
                    ms(executed),
                    child.overlay.stats().read_operations - reads,
                    rows.hits - before.hits,
                    rows.misses - before.misses,
                    rows.bypassed - before.bypassed,
                );
                    let roots = child
                        .crdt
                        .commit_with_global_cursor(frame + generation, &cursor)
                        .unwrap();
                    written.push(Written::of(&child.overlay, roots, frame, generation));
                    children.push(child);
                }
                for child in children.iter().rev() {
                    child.overlay.close();
                }
                drop(children);
                let started = Instant::now();
                {
                    let capture = crdt.lock_execution_capture().unwrap();
                    let mut adoption = capture
                        .prepare_adoption(&branch.crdt, &branch.overlay, limits, record_store)
                        .unwrap();
                    let plan = branch.overlay.prepare_commit().unwrap();
                    let inner = db.inner();
                    let mut write = inner.lock_writes().unwrap();
                    adoption
                        .commit_storage(|| plan.commit_locked(&mut write))
                        .unwrap();
                    adoption.adopt();
                }
                let published = started.elapsed();
                let rows = crdt.committed_row_stats().unwrap_or_default();
                eprintln!(
                    "keep={keep} branch frame {frame}: capture {:.0} ms, execute {:.0} ms, \
                 commit {:.0} ms, publish {:.0} ms; its execution: {read:?}; every thread: \
                 kept rows answered {} reads, left {} to the store ({} rows kept, {} \
                 committed by publications)",
                    ms(captured),
                    ms(executed),
                    ms(committed),
                    ms(published),
                    rows.hits - rows_before.hits,
                    rows.misses - rows_before.misses,
                    rows.rows,
                    rows.committed - rows_before.committed,
                );
            });
        }
        runs.push(written);
    }
    runs
}
