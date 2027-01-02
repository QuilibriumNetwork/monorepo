use super::*;
use quil_types::crypto::Signer as _;
use std::sync::atomic::AtomicUsize;

#[path = "frame_materializer_selected_parent_tests.rs"]
mod selected_parent_tests;

#[path = "frame_materializer_publication_tests.rs"]
mod publication_tests;

#[path = "frame_materializer_layout_refresh_tests.rs"]
mod layout_refresh_tests;

#[path = "frame_materializer_uncitable_citation_tests.rs"]
mod uncitable_citation_tests;

#[path = "frame_materializer_layout_tests.rs"]
mod layout_tests;

#[path = "frame_materializer_stage_tests.rs"]
mod stage_tests;

fn limits() -> MaterializerBranchLimits {
    MaterializerBranchLimits {
        execution: ExecutionBranchLimits {
            state: quil_hypergraph::ExecutionForkLimits {
                overlay: quil_forest::OverlayLimits {
                    max_delta_bytes: 16 << 20,
                    max_delta_entries: 100_000,
                    max_record_bytes: 2 << 20,
                    max_read_bytes: 128 << 20,
                    max_read_operations: 2_000_000,
                    max_cursors: 128,
                },
                max_metadata_entries: 10_000,
                max_metadata_bytes: 4 << 20,
            },
            registry: quil_execution::RegistryLimits {
                max_vertices: 10_000,
                max_record_bytes: 2 << 20,
                max_input_bytes: 16 << 20,
                max_cache_entries: 100_000,
                max_cache_bytes: 16 << 20,
            },
            max_summary_rebuilds: 1000,
        },
        max_metadata_entries: 1000,
        max_metadata_bytes: 1 << 20,
        max_frame_bytes: 4 << 20,
        max_frame_items: 10_000,
    }
}

fn frame(number: u64, root: [u8; 32]) -> quil_types::proto::global::GlobalFrame {
    quil_types::proto::global::GlobalFrame {
        header: Some(quil_types::proto::global::GlobalFrameHeader {
            frame_number: number,
            difficulty: 200_000,
            prover_tree_commitment: root.to_vec(),
            output: vec![number as u8; 516],
            parent_selector: vec![0; 32],
            ..Default::default()
        }),
        requests: vec![quil_types::proto::global::MessageBundle::default()],
    }
}

struct Fixture {
    db: Arc<quil_store::RocksDb>,
    store: Arc<quil_store::RocksHypergraphStore>,
    clock: Arc<quil_store::RocksClockStore>,
    source: FrameMaterializer,
    current: Arc<CurrentFrame>,
    notifications: Arc<AtomicUsize>,
    catchup: tokio::sync::mpsc::UnboundedReceiver<(quil_types::proto::global::GlobalFrame, u64)>,
}
impl Fixture {
    fn new(key: Option<&[u8]>) -> Self {
        Self::seeded(key, |_| {})
    }

    /// [`Self::new`], with `seed` adding to the state before its first commit.
    fn seeded(
        key: Option<&[u8]>,
        seed: impl FnOnce(&Arc<quil_hypergraph::HypergraphCrdt>),
    ) -> Self {
        let stubs = quil_execution::testing::NoopExecutionCrypto::new();
        Self::seeded_checking(key, stubs.key_manager, seed)
    }

    /// [`Self::seeded`], its engines checking signatures with `key_manager`.
    fn seeded_checking(
        key: Option<&[u8]>,
        key_manager: Arc<dyn quil_types::crypto::KeyManager>,
        seed: impl FnOnce(&Arc<quil_hypergraph::HypergraphCrdt>),
    ) -> Self {
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        Self::open_with_keys(
            db,
            Some(|crdt: &Arc<quil_hypergraph::HypergraphCrdt>| {
                if let Some(key) = key {
                    crate::genesis::seed_active_prover_on_filter(crdt, key, 1000, 0, &[]).unwrap();
                }
                seed(crdt);
            }),
            key_manager,
        )
    }

    /// A restarted process over the store a stopped one left in `db`: its
    /// caches are empty and it has executed nothing yet.
    fn restarted(db: Arc<quil_store::RocksDb>) -> Self {
        Self::open(db, None::<fn(&Arc<quil_hypergraph::HypergraphCrdt>)>)
    }

    /// A process over `db`; with `genesis`, that writes the state first and
    /// commits it as frame 0's.
    fn open(
        db: Arc<quil_store::RocksDb>,
        genesis: Option<impl FnOnce(&Arc<quil_hypergraph::HypergraphCrdt>)>,
    ) -> Self {
        let keys = quil_execution::testing::NoopExecutionCrypto::new().key_manager;
        Self::open_with_keys(db, genesis, keys)
    }

    /// [`Self::open`], with `keys` judging signatures.
    fn open_with_keys(
        db: Arc<quil_store::RocksDb>,
        genesis: Option<impl FnOnce(&Arc<quil_hypergraph::HypergraphCrdt>)>,
        keys: Arc<dyn quil_types::crypto::KeyManager>,
    ) -> Self {
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let prover = Arc::new(quil_tries::ShaInclusionProver);
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            prover.clone(),
        ));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        crdt.set_unified_tree(true);
        crdt.warm_sizes(&[]).unwrap();
        let seeded = genesis.is_some();
        if let Some(genesis) = genesis {
            genesis(&crdt);
        }
        let stubs = quil_execution::testing::NoopExecutionCrypto::new();
        let manager = Arc::new(
            quil_execution::ExecutionEngineManager::new_with_shards(
                prover,
                keys,
                crdt.clone(),
                stubs.circuit_compiler,
                clock.clone(),
                Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
                true,
                Some(Arc::new(quil_store::RocksShardsStore::new(db.inner()))),
                Some(db.clone()),
            )
            .with_pricing_network(1),
        );
        if seeded {
            crdt.commit_with_global_cursor(
                0,
                &quil_store::encoding::global_materialized_cursor_key(),
            )
            .unwrap();
            let root = crdt.current_forest_phase_root(&[0xff; 32], 0).unwrap();
            crdt.record_prover_root(0, root.to_vec());
        }
        let registry = Arc::new(ConcreteProverRegistry::new());
        registry.refresh_from_store(store.as_ref()).unwrap();
        let current = CurrentFrame::new();
        let notifications = Arc::new(AtomicUsize::new(0));
        let source = FrameMaterializer::new(
            manager,
            registry.clone(),
            clock.clone(),
            crdt,
            store.clone(),
            Arc::new(crate::rewards::OptRewardIssuance),
            vec![8; 32],
            true,
        )
        .with_eviction_registry(registry)
        .with_current_frame(current.clone())
        .with_shard_admission_refresh({
            let calls = notifications.clone();
            Arc::new(move |_frame| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        });
        let (tx, catchup) = tokio::sync::mpsc::unbounded_channel();
        *source.catchup_tx.lock().unwrap() = Some(tx);
        Self {
            db,
            store,
            clock,
            source,
            current,
            notifications,
            catchup,
        }
    }

    fn advance_checkpoint(&self, cursor: u64) {
        self.source
            .hypergraph
            .commit_with_global_cursor(
                cursor,
                &quil_store::encoding::global_materialized_cursor_key(),
            )
            .unwrap();
        self.source.seed_cursor(cursor);
        self.source.record_current_prover_root();
        self.current.materialize(cursor);
    }

    /// A fixture whose genesis prover tree holds `paid`'s settlement record,
    /// with that genesis (frame 0) in its clock, and the genesis root.
    fn paying(key: Option<&[u8]>, paid: &PaidDeploy) -> (Self, [u8; 32]) {
        let fixture = Self::seeded(key, |crdt| paid.seed(crdt));
        let root = fixture
            .source
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)
            .unwrap();
        let txn = fixture.clock.new_transaction(false).unwrap();
        fixture
            .clock
            .put_global_clock_frame(&frame(0, root), txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
        (fixture, root)
    }
}

/// A token deploy paid as a wallet pays it (`send_paid_request`): a
/// settlement claim opens the bundle and proves a GLOBAL settlement record
/// at the genesis prover root. Every node refuses a priced deploy without
/// one, with or without the token proof suite. Any other requests of one
/// application are paid the same way ([`Self::claiming`]).
struct PaidDeploy {
    deploys: Vec<quil_types::proto::global::MessageRequest>,
    claim: quil_execution::token_intrinsic::settlement_claim::SettlementClaim,
}

impl PaidDeploy {
    fn new(deploy: &quil_execution::token_intrinsic::TokenDeploy) -> Self {
        Self::paying(std::slice::from_ref(deploy), [0x5e; 32])
    }

    /// `deploys` in one bundle, paid by the settlement record at `receipt`.
    fn paying(deploys: &[quil_execution::token_intrinsic::TokenDeploy], receipt: [u8; 32]) -> Self {
        let deploys: Vec<_> = deploys
            .iter()
            .map(|deploy| quil_types::proto::global::MessageRequest {
                timestamp: 0,
                request: Some(
                    quil_types::proto::global::message_request::Request::TokenDeploy(
                        quil_execution::token_intrinsic::conversions::token_deploy_to_proto(deploy)
                            .unwrap(),
                    ),
                ),
            })
            .collect();
        Self::claiming(
            quil_execution::token_intrinsic::constants::token_base_domain(),
            deploys,
            receipt,
        )
    }

    /// `deploys` (any requests of `application`) in one bundle, paid by the
    /// settlement record at `receipt`.
    fn claiming(
        application: [u8; 32],
        deploys: Vec<quil_types::proto::global::MessageRequest>,
        receipt: [u8; 32],
    ) -> Self {
        // The claim binds the rest of its bundle: every request but the first.
        let unpaid = crate::consensus_wire::proto_message_bundle_to_canonical_bytes(
            &quil_types::proto::global::MessageBundle {
                requests: deploys.clone(),
                timestamp: 0,
            },
        )
        .unwrap();
        let mut rest =
            quil_execution::message_envelope::CanonicalMessageBundle::from_canonical_bytes(&unpaid)
                .unwrap();
        rest.requests.insert(0, None);
        let claim = quil_execution::token_intrinsic::settlement_claim::SettlementClaim {
            network: [1; 32],
            application,
            cited_global_frame: 0,
            global_root: [0; 32],
            receipt,
            settlement: 1 << 40,
            context: quil_execution::token_intrinsic::settlement_claim::bundle_context(&rest)
                .unwrap(),
            payment_address: [0; 32],
            payment: 0,
            claimant_key_type: 0,
            claimant_public_key: Vec::new(),
            claimant_signature: Vec::new(),
            forest_proof: Vec::new(),
        };
        Self { deploys, claim }
    }

    /// The same paid by a pre-funded record: it names `claimant`, not one
    /// bundle, so several bundles may cite it and the first to run uses it up.
    fn prefunded_by(mut self, claimant: &quil_crypto::FalconSigner) -> Self {
        use quil_execution::token_intrinsic::settlement_claim::claimant_message;
        let claim = &mut self.claim;
        claim.claimant_signature = claimant
            .sign_with_domain(
                &claimant_message(
                    &claim.network,
                    &claim.application,
                    &claim.receipt,
                    &claim.context,
                ),
                &quil_lattice_ct::confidential::transfer::parameter_context(
                    &claim.network,
                    &claim.application,
                ),
            )
            .unwrap();
        claim.context = [0; 32];
        claim.claimant_key_type = claimant.key_type() as u32;
        claim.claimant_public_key = claimant.public_key().to_vec();
        self
    }

    /// Write the GLOBAL settlement record (a fixture's seed).
    fn seed(&self, crdt: &Arc<quil_hypergraph::HypergraphCrdt>) {
        let record = quil_execution::token_intrinsic::settlement_record::create_record(
            &self.claim.entry().unwrap(),
        )
        .unwrap();
        crdt.add_vertex(
            &quil_hypergraph::Location {
                app_address: quil_execution::domains::GLOBAL,
                data_address: self.claim.receipt,
            },
            &record,
        )
        .unwrap();
        crdt.commit(0).unwrap();
    }

    /// The paid bundle: the claim proving the record at `crdt`'s global
    /// prover root `root` (frame 0's), then the deploy.
    fn bundle(
        &self,
        crdt: &quil_hypergraph::HypergraphCrdt,
        root: [u8; 32],
    ) -> quil_types::proto::global::MessageBundle {
        let proof = crdt
            .global_vertex_membership_at_root(&root, &self.claim.receipt)
            .unwrap()
            .expect("the seeded settlement record is held at the genesis root");
        let claim = quil_execution::token_intrinsic::settlement_claim::SettlementClaim {
            global_root: root,
            forest_proof: quil_forest::MembershipProof {
                inputs: vec![proof],
            }
            .to_bytes(),
            ..self.claim.clone()
        };
        let mut requests = vec![quil_types::proto::global::MessageRequest {
            timestamp: 0,
            request: Some(
                quil_types::proto::global::message_request::Request::TokenOperation(
                    quil_types::proto::token::TokenOperation {
                        canonical_bytes: claim.encode().unwrap(),
                    },
                ),
            ),
        }];
        requests.extend(self.deploys.iter().cloned());
        quil_types::proto::global::MessageBundle {
            requests,
            timestamp: 0,
        }
    }
}

/// A first refusal whose declared state may be pulled now.
fn refused_long_ago() -> std::time::Instant {
    std::time::Instant::now()
        .checked_sub(FORK_TARGET_AGE)
        .unwrap()
}

/// Each frame number's first refusal logs that its state is held back, later
/// ones at that number nothing.
#[test]
fn a_held_back_state_is_one_line_a_frame_number() {
    let fixture = Fixture::new(None);
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _installed = logs.install();
    for (byte, parent) in [(7u8, 0u64), (8, 0), (7, 1), (7, 2)] {
        let state = ForkTarget {
            root: vec![byte; 32],
            frame: parent,
        };
        fixture
            .source
            .note_declared_state(DeclaredState::refused(state, None));
    }
    let held = logs.lines_with("prover root is held back");
    assert_eq!(held.len(), 3, "HELD_BACK_LINES: {held:?}");
    for (line, frame) in held.iter().zip(1..) {
        for field in [
            format!("frame={frame}"),
            "age_secs=0".into(),
            "highest_finalized=0".into(),
        ] {
            assert!(line.contains(&field), "HELD_BACK_LINES: {field}: {line}");
        }
    }
}

/// A frame finalizes whose proposal this node refused for an auxiliary root:
/// phase 0 matches, and the header proves the other phase's mismatch. It
/// stands until a header's auxiliary roots match or a pull converges. Without
/// that refusal the header proves it over a tree this node did not execute,
/// and not over one its receipt vouches for.
#[test]
fn a_finalized_auxiliary_root_a_refusal_named_proves_a_mismatch() {
    let key = quil_crypto::FalconSigner::generate().public_key().to_vec();
    let root = |fixture: &Fixture, phase| {
        fixture
            .source
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], phase)
            .unwrap()
    };
    for index in [0usize, 2] {
        for (refused, executed) in [(true, true), (false, true), (false, false)] {
            let fixture = Fixture::new(Some(&key));
            let mut number = 1;
            if executed {
                let first = frame(1, root(&fixture, 0));
                fixture.source.materialize(&first).unwrap();
                number = 2;
            }
            let proves = refused || !executed;
            let mut input = frame(number, root(&fixture, 0));
            let mut committed = vec![
                root(&fixture, 1).to_vec(),
                vec![0xee; 32],
                root(&fixture, 3).to_vec(),
            ];
            let matching = committed.clone();
            committed[index] = vec![0x5a; 32];
            let header = input.header.as_mut().unwrap();
            header.prover_tree_aux_roots = committed;
            if refused {
                fixture.source.note_declared_state(DeclaredState::refused(
                    ForkTarget::declared_by(header),
                    None,
                ));
            }
            assert!(!fixture.source.prover_root_mismatch_detected());
            fixture.source.materialize(&input).unwrap();
            assert_eq!(
                fixture.source.prover_root_mismatch_detected(),
                proves,
                "MISSES_AUX: phase {} refused={refused} executed={executed}",
                index + 1
            );
            if proves {
                let mut next = frame(number + 1, root(&fixture, 0));
                next.header.as_mut().unwrap().prover_tree_aux_roots = matching;
                fixture.source.materialize(&next).unwrap();
                assert!(!fixture.source.prover_root_mismatch_detected());
            }
        }
    }
}

#[test]
fn captured_materializer_matches_durable_execution_without_publication() {
    let key = quil_crypto::FalconSigner::generate().public_key().to_vec();
    let mut primary = Fixture::new(Some(&key));
    let expected = Fixture::new(Some(&key));
    let target = ForkTarget {
        root: vec![77; 32],
        frame: 0,
    };
    // A refused proposal's state due for a pull is no mismatch, and neither
    // the branch nor its execution touches it.
    for leader in [[1; 32], [2; 32]] {
        primary.source.note_declared_state_at(
            DeclaredState::refused(target.clone(), Some(leader)),
            refused_long_ago(),
        );
    }
    primary
        .source
        .set_coverage_halt_durations(std::collections::HashMap::from([(vec![6; 32], 41)]));
    let sequence = primary.db.inner().latest_sequence_number();
    let notifications = primary.notifications.load(Ordering::SeqCst);
    let mut branch = primary.source.capture_execution_branch(limits()).unwrap();
    assert!(branch.materializer.current_frame.is_none());
    assert!(branch.materializer.shard_admission_refresh.is_none());
    assert!(branch.materializer.catchup_tx.lock().unwrap().is_none());
    assert!(!branch.materializer.prover_root_mismatch_detected());
    primary
        .source
        .set_coverage_halt_durations(std::collections::HashMap::new());
    assert_eq!(
        branch
            .materializer
            .coverage_halt_durations
            .lock()
            .unwrap()
            .get(&vec![6; 32]),
        Some(&41)
    );
    let input = frame(1, branch.prover_root().unwrap());
    let result = branch.materialize(&input).unwrap();
    let expected_result = expected.source.materialize(&input).unwrap();
    assert_eq!(
        (result.processed, result.skipped),
        (expected_result.processed, expected_result.skipped)
    );
    assert_eq!(
        result.prover_root,
        expected
            .source
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)
            .unwrap()
    );
    assert_eq!(
        branch
            .execution
            .clock_store()
            .get_global_clock_frame_outcomes(1)
            .unwrap(),
        expected.clock.get_global_clock_frame_outcomes(1).unwrap()
    );
    assert_eq!(branch.cursor().unwrap(), 1);
    assert_eq!(read_cursor(primary.store.as_ref()).unwrap(), 0);
    assert_eq!(primary.source.last_materialized_frame(), 0);
    assert_eq!(primary.current.materialized(), 0);
    assert_eq!(primary.notifications.load(Ordering::SeqCst), notifications);
    assert!(primary.catchup.try_recv().is_err());
    assert!(!primary.source.prover_root_mismatch_detected());
    assert_eq!(primary.source.fork_target(), Some(target));
    assert!(primary
        .source
        .execution_manager
        .global_venue_fee_snapshot(1)
        .unwrap()
        .is_none());
    assert!(branch
        .execution
        .manager()
        .global_venue_fee_snapshot(1)
        .unwrap()
        .is_some());
    let retained = branch.execution.hypergraph_store().clone();
    let mut child = branch.capture_child(limits()).unwrap();
    drop(branch);
    assert!(retained.new_transaction(false).is_err());
    let input = frame(2, child.prover_root().unwrap());
    let next = child.materialize(&input).unwrap();
    expected.source.materialize(&input).unwrap();
    assert_eq!(
        next.prover_root,
        expected
            .source
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)
            .unwrap()
    );
    assert_eq!(child.cursor().unwrap(), 2);
    assert_eq!(primary.db.inner().latest_sequence_number(), sequence);
}

#[test]
fn archive_epoch_frame_uses_changed_registry_rows_and_publishes_across_a_parent_replay() {
    let key = quil_crypto::FalconSigner::generate().public_key().to_vec();
    let fixture = Fixture::new(Some(&key));
    let shard = quil_store::encoding::prover_registry_shard();
    let vertex = |id: u8| [[0xff; 32], [id; 32]].concat();
    let txn = fixture.store.new_transaction(false).unwrap();
    for id in 1..=128 {
        let row =
            quil_store::encoding::hypergraph_vertex_data_key("vertex", "adds", &shard, &vertex(id));
        txn.set(&row, b"unrelated vertex").unwrap();
    }
    txn.commit().unwrap();
    fixture
        .source
        .eviction_registry
        .as_ref()
        .unwrap()
        .refresh_from_store(fixture.store.as_ref())
        .unwrap();
    let boundary = quil_types::consensus::epoch_length_frames();
    fixture.advance_checkpoint(boundary - 1);
    fixture
        .source
        .last_eviction_pass_epoch
        .store(0, Ordering::SeqCst);
    let root = fixture
        .source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    let parent = frame(boundary - 1, root);
    fixture.clock.put_global_frame(&parent, None).unwrap();

    let mut archive = fixture.source.capture_execution_branch(limits()).unwrap();
    let mut regular = fixture.source.capture_execution_branch(limits()).unwrap();
    regular.materializer.archive_mode = false;
    let tree =
        quil_execution::global_intrinsic::materialize::create_prover_vertex_tree(&[0xcd; 57], 0)
            .unwrap();
    let blob = quil_execution::prover_registry::vertex_tree_to_blob(&tree);
    let input = frame(boundary, root);
    let execute = |branch: &mut MaterializerBranch| {
        let store = branch.execution.hypergraph_store();
        let txn = store.new_transaction(false).unwrap();
        store
            .save_vertex_underlying(txn.as_ref(), "vertex", "adds", &shard, &vertex(0xa5), &blob)
            .unwrap();
        txn.commit().unwrap();
        assert!(branch
            .execution
            .registry()
            .get_prover_info(&[0xa5; 32])
            .unwrap()
            .is_none());
        let before = branch.storage_usage().read_operations;
        let result = branch.materialize(&input).unwrap();
        assert!(branch
            .execution
            .registry()
            .get_prover_info(&[0xa5; 32])
            .unwrap()
            .is_some());
        (result, branch.storage_usage().read_operations - before)
    };
    let (fast, archive_reads) = execute(&mut archive);
    let (full, regular_reads) = execute(&mut regular);
    assert_eq!(fast.checkpoint, full.checkpoint);
    assert_eq!(fast.prover_root, full.prover_root);
    assert!(
        archive_reads + 128 < regular_reads,
        "archive {archive_reads}, regular {regular_reads} reads"
    );
    let plan = archive.execution.overlay().prepare_commit().unwrap();
    let mut replay = parent.clone();
    replay.requests.clear();
    fixture.clock.put_global_frame(&replay, None).unwrap();
    plan.commit(&fixture.db.inner()).unwrap();
    assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), boundary);
    assert_eq!(
        fixture.clock.get_global_frame(boundary - 1).unwrap(),
        parent
    );
}

/// A GLOBAL frame executed atomically touches no key an archive stores its
/// served application frames under: storing one between capture and commit
/// leaves the execution publishable.
#[test]
fn a_global_execution_publishes_across_storing_a_served_shard_frame() {
    use quil_types::store::ClockStore as _;
    let key = quil_crypto::FalconSigner::generate().public_key().to_vec();
    let fixture = Fixture::new(Some(&key));
    let mut branch = fixture.source.capture_execution_branch(limits()).unwrap();
    let input = frame(1, branch.prover_root().unwrap());
    // As a selected-parent execution does, the branch's clock records the frame.
    let clock = branch.execution.clock_store().clone();
    let txn = clock.new_transaction(false).unwrap();
    clock.put_global_clock_frame(&input, txn.as_ref()).unwrap();
    txn.commit().unwrap();
    branch.materialize(&input).unwrap();
    let address = vec![0x31; 32];
    let served = quil_types::proto::global::AppShardFrame {
        header: Some(quil_types::proto::global::FrameHeader {
            address: address.clone(),
            frame_number: 7,
            output: vec![7; 32],
            ..Default::default()
        }),
        ..Default::default()
    };
    fixture
        .clock
        .store_shard_clock_frame_for_serving(&[0xaa; 32], &served)
        .unwrap();
    let plan = branch.execution.overlay().prepare_commit().unwrap();
    plan.commit(&fixture.db.inner()).unwrap();
    assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), 1);
    assert_eq!(
        fixture
            .clock
            .get_latest_shard_clock_frame_number(&address)
            .unwrap(),
        Some(7)
    );
}

#[test]
fn tentative_deployment_matches_durable_application_state_and_continues_in_child() {
    let config = quil_execution::token_intrinsic::config::TokenConfiguration {
        behavior: quil_execution::token_intrinsic::constants::DIVISIBLE as u32,
        name: b"materializer branch token".to_vec(),
        owner_public_key: vec![1; 32],
        ..Default::default()
    };
    let app = quil_execution::token_intrinsic::materialize::token_deploy_domain(&config).unwrap();
    let deploy = quil_execution::token_intrinsic::TokenDeploy {
        config: config.to_canonical_bytes().unwrap(),
        rdf_schema: Vec::new(),
    };
    let paid = PaidDeploy::new(&deploy);
    let (fixture, genesis) = Fixture::paying(None, &paid);
    let (expected, _) = Fixture::paying(None, &paid);
    let sequence = fixture.db.inner().latest_sequence_number();
    let mut branch = fixture.source.capture_execution_branch(limits()).unwrap();
    let mut input = frame(1, branch.prover_root().unwrap());
    input.requests[0] = paid.bundle(&fixture.source.hypergraph, genesis);
    let result = branch.materialize(&input).unwrap();
    let outcomes = branch
        .execution
        .clock_store()
        .get_global_clock_frame_outcomes(1)
        .unwrap();
    assert_eq!(result.processed, 1, "{outcomes:?}");
    assert_eq!(result.skipped, 0);
    assert_eq!(
        result.consumed_bundles,
        vec![
            crate::consensus_wire::proto_message_bundle_to_canonical_bytes(&input.requests[0])
                .unwrap()
        ]
    );
    expected.source.materialize(&input).unwrap();
    let metadata = quil_hypergraph::addressing::Location {
        app_address: app,
        data_address: [0xff; 32],
    };
    let deployed = branch
        .materializer
        .hypergraph
        .get_vertex_data_checked(&metadata)
        .unwrap()
        .unwrap();
    assert_eq!(
        expected
            .source
            .hypergraph
            .get_vertex_data_checked(&metadata)
            .unwrap(),
        Some(deployed.clone())
    );
    assert!(fixture
        .source
        .hypergraph
        .get_vertex_data_checked(&metadata)
        .unwrap()
        .is_none());
    let application_root = branch
        .materializer
        .hypergraph
        .current_forest_phase_root(&app, 0)
        .unwrap();
    assert_eq!(
        application_root,
        expected
            .source
            .hypergraph
            .current_forest_phase_root(&app, 0)
            .unwrap()
    );
    assert_eq!(
        branch.materializer.hypergraph.total_size(),
        expected.source.hypergraph.total_size()
    );
    assert!(branch.materializer.hypergraph.total_size() > fixture.source.hypergraph.total_size());
    let mut child = branch.capture_child(limits()).unwrap();
    drop(branch);
    assert_eq!(
        child
            .materializer
            .hypergraph
            .get_vertex_data_checked(&metadata)
            .unwrap(),
        Some(deployed)
    );
    // Replaying the deployment in a different frame must have the same
    // acceptance/state behavior as the independent durable executor.
    input.header = frame(2, child.prover_root().unwrap()).header;
    let child_result = child.materialize(&input).unwrap();
    let durable_result = expected.source.materialize(&input).unwrap();
    assert_eq!(
        (child_result.processed, child_result.skipped),
        (durable_result.processed, durable_result.skipped)
    );
    assert_eq!(
        child
            .materializer
            .hypergraph
            .current_forest_phase_root(&app, 0)
            .unwrap(),
        expected
            .source
            .hypergraph
            .current_forest_phase_root(&app, 0)
            .unwrap()
    );
    assert_eq!(fixture.db.inner().latest_sequence_number(), sequence);
}

/// The GLOBAL materializer executes a frame's deploys with the PoMW basis
/// of the frame's header: what an application's creation floor is a
/// quarter of. Without it, every deploy after the floor frame is refused.
#[test]
fn global_execution_carries_the_frame_pomw_basis() {
    let config = quil_execution::token_intrinsic::config::TokenConfiguration {
        behavior: quil_execution::token_intrinsic::constants::DIVISIBLE as u32,
        name: b"materializer basis token".to_vec(),
        owner_public_key: vec![1; 32],
        ..Default::default()
    };
    let deploy = quil_execution::token_intrinsic::TokenDeploy {
        config: config.to_canonical_bytes().unwrap(),
        rdf_schema: Vec::new(),
    };
    let paid = PaidDeploy::new(&deploy);
    let (fixture, genesis) = Fixture::paying(None, &paid);
    let seen = fixture
        .source
        .execution_manager
        .record_contexts_for_test("token");
    let root = fixture
        .source
        .capture_execution_branch(limits())
        .unwrap()
        .prover_root()
        .unwrap();
    let mut input = frame(1, root);
    let header = input.header.as_mut().unwrap();
    header.world_state_size = 1 << 30;
    let basis = quil_execution::pricing::frame_pomw_basis(
        header.difficulty as u64,
        header.world_state_size,
    )
    .unwrap();
    input.requests[0] = paid.bundle(&fixture.source.hypergraph, genesis);
    fixture.source.materialize(&input).unwrap();
    println!("REACH creation-floor basis");
    let seen = seen.lock().unwrap();
    assert!(
        !seen.is_empty(),
        "harness: the deploy reached the token engine"
    );
    for context in seen.iter() {
        assert_eq!(
            context.pomw_basis,
            Some(basis),
            "global_basis_unwired: frame {} executed without its PoMW basis",
            context.frame_number
        );
    }
}

/// A finalized frame's deploy, its validation and execution each refused
/// a busy proof worker twice, waits in place: the frame is applied, the
/// deploy executed once, to the state an unrefused node reaches. Its busy
/// waits count the deploy as one message and end with the frame's messages,
/// before its commit.
#[test]
fn a_busy_proof_worker_delays_a_finalized_frame_without_failing_it() {
    let config = quil_execution::token_intrinsic::config::TokenConfiguration {
        behavior: quil_execution::token_intrinsic::constants::DIVISIBLE as u32,
        name: b"materializer busy token".to_vec(),
        owner_public_key: vec![1; 32],
        ..Default::default()
    };
    let app = quil_execution::token_intrinsic::materialize::token_deploy_domain(&config).unwrap();
    let deploy = quil_execution::token_intrinsic::TokenDeploy {
        config: config.to_canonical_bytes().unwrap(),
        rdf_schema: Vec::new(),
    };
    let paid = PaidDeploy::new(&deploy);
    let (fixture, genesis) = Fixture::paying(None, &paid);
    let (expected, _) = Fixture::paying(None, &paid);
    let busy = || {
        quil_types::error::QuilError::ExecutionUnavailable(
            quil_execution::token_intrinsic::PROOF_WORKER_BUSY.into(),
        )
    };
    let executed = fixture.source.execution_manager.refuse_for_test(
        "token",
        vec![busy(), busy()],
        vec![busy(), busy()],
    );
    let root = fixture
        .source
        .capture_execution_branch(limits())
        .unwrap()
        .prover_root()
        .unwrap();
    let mut input = frame(1, root);
    input.requests[0] = paid.bundle(&fixture.source.hypergraph, genesis);
    let (result, log) = materialize_logged(&fixture, &input);
    println!("REACH busy proof worker");
    let result = result.unwrap_or_else(|error| {
        panic!("busy_stopped_the_frame: a busy proof worker failed frame 1: {error}")
    });
    let ends = busy_wait_ends(&log);
    assert!(
        ends.len() == 1 && ends[0].contains("refusals=4 "),
        "the frame's four refusals end with one line: {ends:?}"
    );
    assert!(
        ends[0].contains("messages=1 ") && ends[0].contains("skipped=0 "),
        "busy_message_counted_per_wait: one message refused at validation and at execution: {}",
        ends[0]
    );
    let end = log.find(ends[0]).unwrap();
    let executed_all = log
        .find("GLOBAL frame stage entered stage=\"request outcomes record\"")
        .expect("harness: the line that follows the frame's messages");
    assert!(
        end < executed_all,
        "busy_wait_ends_after_the_messages: the end line follows the frame's messages:\n{log}"
    );
    let messages = crate::frame_stages::tests::last_time(crate::frame_stages::Stage::Messages);
    assert!(
        messages >= 4 * PROOF_WORKER_BUSY_FIRST_WAIT,
        "STAGE-BOUNDS: four waits among the messages, whose stage took {messages:?}"
    );
    assert_eq!(
        (result.processed, result.skipped),
        (1, 0),
        "busy_skipped_the_deploy"
    );
    assert_eq!(
        executed.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the deploy executed once"
    );
    assert_eq!(fixture.source.last_materialized_frame(), 1);
    expected.source.materialize(&input).unwrap();
    let metadata = quil_hypergraph::addressing::Location {
        app_address: app,
        data_address: [0xff; 32],
    };
    assert!(fixture
        .source
        .hypergraph
        .get_vertex_data_checked(&metadata)
        .unwrap()
        .is_some());
    assert_eq!(
        fixture
            .source
            .hypergraph
            .get_vertex_data_checked(&metadata)
            .unwrap(),
        expected
            .source
            .hypergraph
            .get_vertex_data_checked(&metadata)
            .unwrap()
    );
    assert_eq!(
        fixture
            .source
            .hypergraph
            .current_forest_phase_root(&app, 0)
            .unwrap(),
        expected
            .source
            .hypergraph
            .current_forest_phase_root(&app, 0)
            .unwrap()
    );
    assert_eq!(
        fixture.source.hypergraph.total_size(),
        expected.source.hypergraph.total_size()
    );
}

/// Execution unavailable for another reason than a busy proof worker still
/// fails the finalized frame, at once: only that refusal waits in place.
#[test]
fn an_unavailable_execution_other_than_busy_still_fails_the_frame() {
    let config = quil_execution::token_intrinsic::config::TokenConfiguration {
        behavior: quil_execution::token_intrinsic::constants::DIVISIBLE as u32,
        name: b"materializer timeout token".to_vec(),
        owner_public_key: vec![1; 32],
        ..Default::default()
    };
    let deploy = quil_execution::token_intrinsic::TokenDeploy {
        config: config.to_canonical_bytes().unwrap(),
        rdf_schema: Vec::new(),
    };
    let paid = PaidDeploy::new(&deploy);
    let (fixture, genesis) = Fixture::paying(None, &paid);
    let executed = fixture.source.execution_manager.refuse_for_test(
        "token",
        Vec::new(),
        vec![quil_types::error::QuilError::ExecutionUnavailable(
            "token proof worker: Timeout".into(),
        )],
    );
    let root = fixture
        .source
        .capture_execution_branch(limits())
        .unwrap()
        .prover_root()
        .unwrap();
    let mut input = frame(1, root);
    input.requests[0] = paid.bundle(&fixture.source.hypergraph, genesis);
    let result = fixture.source.materialize(&input);
    println!("REACH unavailable execution");
    assert!(
        matches!(&result, Err(error) if error.to_string().contains("Timeout")),
        "unavailable_retried: an unavailable execution did not fail the frame: {:?}",
        result.map(|result| result.processed)
    );
    assert_eq!(
        executed.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the refused deploy was not executed"
    );
}

/// Frame 1 holding a paid token deploy, whose token engine fails its first
/// executions with `process`, and the deploys that engine handed on.
fn refused_deploy(
    name: &[u8],
    process: Vec<quil_types::error::QuilError>,
) -> (
    Fixture,
    quil_types::proto::global::GlobalFrame,
    Arc<AtomicUsize>,
) {
    let config = quil_execution::token_intrinsic::config::TokenConfiguration {
        behavior: quil_execution::token_intrinsic::constants::DIVISIBLE as u32,
        name: name.to_vec(),
        owner_public_key: vec![1; 32],
        ..Default::default()
    };
    let deploy = quil_execution::token_intrinsic::TokenDeploy {
        config: config.to_canonical_bytes().unwrap(),
        rdf_schema: Vec::new(),
    };
    let paid = PaidDeploy::new(&deploy);
    let (fixture, genesis) = Fixture::paying(None, &paid);
    let executed = fixture
        .source
        .execution_manager
        .refuse_for_test("token", Vec::new(), process);
    let root = fixture
        .source
        .capture_execution_branch(limits())
        .unwrap()
        .prover_root()
        .unwrap();
    let mut input = frame(1, root);
    input.requests[0] = paid.bundle(&fixture.source.hypergraph, genesis);
    (fixture, input, executed)
}

fn busy() -> quil_types::error::QuilError {
    quil_types::error::QuilError::ExecutionUnavailable(
        quil_execution::token_intrinsic::PROOF_WORKER_BUSY.into(),
    )
}

/// What materializing `input` returns, and what it logs.
fn materialize_logged(
    fixture: &Fixture,
    input: &quil_types::proto::global::GlobalFrame,
) -> (Result<MaterializeResult>, String) {
    let mut result = None;
    let log = crate::frame_materializer::tests::logged(|| {
        result = Some(fixture.source.materialize(input));
    });
    (result.unwrap(), log)
}

/// The lines of `log` that end a frame's busy waits, its execution going on.
fn busy_wait_ends(log: &str) -> Vec<&str> {
    log.lines()
        .filter(|line| line.contains("went on past the refusals"))
        .collect()
}

/// A message refused a busy proof worker and then found invalid is skipped,
/// and the end of the frame's busy waits counts it so: whether its
/// validation or its execution fails, and though only the validation before
/// that execution was refused.
#[test]
fn a_busy_then_invalid_message_is_counted_skipped() {
    let invalid = || quil_types::error::QuilError::InvalidArgument("not a valid deploy".into());
    for (case, validate, process) in [
        ("validation", vec![busy(), invalid()], vec![]),
        ("execution", vec![], vec![busy(), invalid()]),
        ("execution-unrefused", vec![busy()], vec![invalid()]),
    ] {
        let (fixture, input, executed) =
            refused_deploy(format!("materializer busy {case} token").as_bytes(), vec![]);
        fixture
            .source
            .execution_manager
            .refuse_for_test("token", validate, process);
        let (result, log) = materialize_logged(&fixture, &input);
        println!("REACH busy then invalid");
        let result = result.unwrap();
        assert_eq!((result.processed, result.skipped), (0, 1), "{case}");
        assert_eq!(executed.load(Ordering::SeqCst), 0, "{case}");
        let ends = busy_wait_ends(&log);
        assert_eq!(ends.len(), 1, "{case}: {log}");
        assert!(
            ends[0].contains("refusals=1 ")
                && ends[0].contains("messages=1 ")
                && ends[0].contains("skipped=1 "),
            "busy_skip_uncounted: {case} failed after a refusal: {}",
            ends[0]
        );
    }
}

/// A busy wait that ends in an unavailable execution other than busy says
/// the frame stops, not that GLOBAL execution goes on.
#[test]
fn a_busy_wait_ending_in_a_fatal_error_logs_that_the_frame_stops() {
    let (fixture, input, _) = refused_deploy(
        b"materializer busy then timeout token",
        vec![
            busy(),
            quil_types::error::QuilError::ExecutionUnavailable(
                "token proof worker: Timeout".into(),
            ),
        ],
    );
    let mut result = None;
    let log = crate::frame_materializer::tests::logged(|| {
        result = Some(fixture.source.materialize(&input));
    });
    println!("REACH busy then fatal");
    assert!(
        matches!(result, Some(Err(ref error)) if error.to_string().contains("Timeout")),
        "the timeout fails the frame"
    );
    let ends: Vec<_> = log
        .lines()
        .filter(|line| line.contains("refusals=1 ") && !line.contains("retrying in place"))
        .collect();
    assert!(
        ends.len() == 1 && ends[0].contains("the frame stops"),
        "busy_end_misnamed: the busy wait's end line does not say the frame stops: {ends:?}"
    );
}

/// A busy wait stops when the node shuts down: the frame fails with the
/// busy refusal at once, its deploy not executed, for the next start.
#[test]
fn a_busy_wait_stops_at_shutdown() {
    let (mut fixture, input, executed) = refused_deploy(
        b"materializer busy at shutdown token",
        vec![busy(), busy(), busy()],
    );
    let shutdown = tokio_util::sync::CancellationToken::new();
    fixture.source.shutdown = shutdown.clone();
    shutdown.cancel();
    let result = fixture.source.materialize(&input);
    println!("REACH busy at shutdown");
    assert!(
        result
            .as_ref()
            .is_err_and(quil_execution::token_intrinsic::is_proof_worker_busy),
        "busy_wait_ignored_shutdown: a busy wait went on through shutdown: {:?}",
        result.map(|result| result.processed)
    );
    assert_eq!(executed.load(Ordering::SeqCst), 0);
}

#[test]
fn capture_rejects_busy_opaque_foreign_and_inconsistent_sources() {
    let mut fixture = Fixture::new(None);
    let sequence = fixture.db.inner().latest_sequence_number();
    {
        let _busy = fixture.source.frame_execution.lock().unwrap();
        assert!(fixture
            .source
            .capture_execution_branch(limits())
            .err()
            .unwrap()
            .to_string()
            .contains("busy"));
    }
    let calls = Arc::new(AtomicUsize::new(0));
    fixture.source.prover_tree_reset = Some({
        let calls = calls.clone();
        Arc::new(move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            true
        })
    });
    assert!(fixture
        .source
        .capture_execution_branch(limits())
        .err()
        .unwrap()
        .to_string()
        .contains("opaque"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    fixture.source.prover_tree_reset = None;
    let registry = fixture.source.eviction_registry.take();
    fixture.source.eviction_registry = Some(Arc::new(ConcreteProverRegistry::new()));
    assert!(fixture
        .source
        .capture_execution_branch(limits())
        .err()
        .unwrap()
        .to_string()
        .contains("registry differs"));
    fixture.source.eviction_registry = registry;
    let other = Fixture::new(None);
    fixture.source.clock_store = other.clock.clone();
    assert!(fixture
        .source
        .capture_execution_branch(limits())
        .err()
        .unwrap()
        .to_string()
        .contains("provider store mismatch"));
    fixture.source.clock_store = fixture.clock.clone();
    fixture.source.seed_cursor(1);
    assert!(fixture
        .source
        .capture_execution_branch(limits())
        .err()
        .unwrap()
        .to_string()
        .contains("durable cursor differs"));
    fixture
        .source
        .last_materialized_frame
        .store(0, Ordering::SeqCst);
    fixture
        .source
        .hypergraph
        .record_prover_root(0, vec![99; 32]);
    assert!(fixture
        .source
        .capture_execution_branch(limits())
        .err()
        .unwrap()
        .to_string()
        .contains("prover root differs"));
    assert_eq!(fixture.db.inner().latest_sequence_number(), sequence);
    assert_eq!(
        fixture
            .db
            .inner()
            .property_int_value("rocksdb.num-snapshots")
            .unwrap(),
        Some(0)
    );
}

#[test]
fn materializer_metadata_and_captured_cursor_are_bounded_and_checked() {
    let fixture = Fixture::new(None);
    fixture
        .source
        .set_coverage_halt_durations(std::collections::HashMap::from([(vec![5; 37], 17)]));
    let branch = fixture.source.capture_execution_branch(limits()).unwrap();
    let usage = branch.metadata_usage();
    drop(branch);
    let mut budget = limits();
    budget.max_metadata_entries = usage.entries - 1;
    assert!(fixture.source.capture_execution_branch(budget).is_err());
    budget.max_metadata_entries = usage.entries;
    budget.max_metadata_bytes = usage.bytes - 1;
    assert!(fixture.source.capture_execution_branch(budget).is_err());
    budget.max_metadata_bytes = usage.bytes;
    assert!(fixture.source.capture_execution_branch(budget).is_ok());
    let txn = fixture.store.new_transaction(false).unwrap();
    txn.set(
        &quil_store::encoding::global_materialized_cursor_key(),
        &[1, 2, 3],
    )
    .unwrap();
    txn.commit().unwrap();
    assert!(fixture
        .source
        .capture_execution_branch(limits())
        .err()
        .unwrap()
        .to_string()
        .contains("invalid captured materializer cursor"));
    assert_eq!(
        fixture
            .db
            .inner()
            .property_int_value("rocksdb.num-snapshots")
            .unwrap(),
        Some(0)
    );
}

#[test]
fn skipped_or_mismatched_frames_close_the_branch_even_when_clock_is_ahead() {
    let fixture = Fixture::new(None);
    let txn = fixture.clock.new_transaction(false).unwrap();
    fixture
        .clock
        .put_global_clock_frame(&frame(100, [0; 32]), txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    let sequence = fixture.db.inner().latest_sequence_number();
    for (number, bad_root) in [(2, false), (0, false), (1, true)] {
        let mut branch = fixture.source.capture_execution_branch(limits()).unwrap();
        let root = if bad_root {
            [99; 32]
        } else {
            branch.prover_root().unwrap()
        };
        assert!(branch.materialize(&frame(number, root)).is_err());
        assert!(branch.storage_usage().closed);
        assert!(branch.cursor().is_err());
        assert!(branch.capture_child(limits()).is_err());
    }
    assert_eq!(fixture.db.inner().latest_sequence_number(), sequence);
}

#[test]
fn frame_input_limits_reject_before_execution_and_accept_the_exact_boundary() {
    let fixture = Fixture::new(None);
    let root = fixture
        .source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    let input = frame(1, root);
    let bytes = crate::global_frame_size::GlobalFrameForm::Decoded(&input).bytes();
    let sequence = fixture.db.inner().latest_sequence_number();
    for budget in [
        MaterializerBranchLimits {
            max_frame_bytes: bytes - 1,
            ..limits()
        },
        MaterializerBranchLimits {
            max_frame_items: 0,
            ..limits()
        },
    ] {
        let mut branch = fixture.source.capture_execution_branch(budget).unwrap();
        assert!(branch
            .materialize(&input)
            .unwrap_err()
            .to_string()
            .contains("input budget"));
        assert!(branch.storage_usage().closed);
    }
    let mut branch = fixture
        .source
        .capture_execution_branch(MaterializerBranchLimits {
            max_frame_bytes: bytes,
            max_frame_items: 1,
            ..limits()
        })
        .unwrap();
    branch.materialize(&input).unwrap();
    assert_eq!(branch.cursor().unwrap(), 1);
    assert_eq!(fixture.db.inner().latest_sequence_number(), sequence);
}

#[test]
fn swallowed_storage_failure_prevents_reuse_but_not_existing_children() {
    let fixture = Fixture::new(None);
    let sequence = fixture.db.inner().latest_sequence_number();
    let mut branch = fixture.source.capture_execution_branch(limits()).unwrap();
    let mut child = branch.capture_child(limits()).unwrap();
    let root = child.prover_root().unwrap();
    let retained = branch.execution.hypergraph_store().clone();
    // Simulate a caller swallowing a staging error before commit.
    let txn = retained.new_transaction(false).unwrap();
    assert!(txn.set(b"oversized", &vec![0; (2 << 20) + 1]).is_err());
    txn.abort().unwrap();
    assert!(branch.materialize(&frame(1, root)).is_err());
    assert!(branch.storage_usage().closed);
    assert!(retained.new_transaction(false).is_err());
    child.materialize(&frame(1, root)).unwrap();
    assert_eq!(child.cursor().unwrap(), 1);
    assert_eq!(fixture.db.inner().latest_sequence_number(), sequence);
}

#[test]
fn late_registry_failure_discards_the_frame_and_its_cursor() {
    let fixture = Fixture::new(None);
    let sequence = fixture.db.inner().latest_sequence_number();
    let mut branch = fixture.source.capture_execution_branch(limits()).unwrap();
    let root = branch.prover_root().unwrap();
    let retained = branch.execution.hypergraph_store().clone();
    let txn = retained.new_transaction(false).unwrap();
    retained
        .save_root(
            txn.as_ref(),
            "vertex",
            "adds",
            &quil_types::store::ShardKey {
                l1: [0; 3],
                l2: [0xff; 32],
            },
            b"invalid legacy registry blob",
        )
        .unwrap();
    txn.commit().unwrap();
    assert!(branch.materialize(&frame(1, root)).is_err());
    assert!(branch.storage_usage().closed);
    assert!(retained.new_transaction(false).is_err());
    assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), 0);
    assert!(fixture
        .clock
        .get_global_clock_frame_outcomes(1)
        .unwrap()
        .is_empty());
    assert_eq!(fixture.current.materialized(), 0);
    assert_eq!(fixture.db.inner().latest_sequence_number(), sequence);
}

#[test]
fn captured_materializer_runs_bound_reset_before_publishing_only_private_state() {
    let old_key = quil_crypto::FalconSigner::generate().public_key().to_vec();
    let new_key = quil_crypto::FalconSigner::generate().public_key().to_vec();
    let mut fixture = Fixture::new(Some(&old_key));
    let mut expected = Fixture::new(Some(&old_key));
    fixture.source.frozen_era_recovery_enabled = false;
    expected.source.frozen_era_recovery_enabled = false;
    let policy = crate::frame_maintenance::GlobalMaintenance::new(1, hex::encode(&new_key), vec![]);
    fixture.source.global_maintenance = Some(policy.clone());
    expected.source.global_maintenance = Some(policy);
    let reset = quil_execution::global_intrinsic::materialize::quil_grid_reset_v2_frame();
    fixture.advance_checkpoint(reset - 1);
    expected.advance_checkpoint(reset - 1);
    // A reset may fall inside an epoch whose census already ran. Its registry
    // must still refresh, including before a descendant reconstructs its cache.
    let epoch = quil_types::consensus::epoch_for_frame(reset);
    fixture
        .source
        .last_eviction_pass_epoch
        .store(epoch, Ordering::SeqCst);
    expected
        .source
        .last_eviction_pass_epoch
        .store(epoch, Ordering::SeqCst);
    let sequence = fixture.db.inner().latest_sequence_number();
    let mut branch = fixture.source.capture_execution_branch(limits()).unwrap();
    let parent = branch.prover_root().unwrap();
    let input = frame(reset, parent);
    let result = branch.materialize(&input).unwrap();
    expected.source.materialize(&input).unwrap();
    assert_ne!(result.prover_root, parent);
    let old_address =
        quil_execution::global_intrinsic::materialize::prover_address_from_pubkey(&old_key)
            .unwrap();
    let new_address =
        quil_execution::global_intrinsic::materialize::prover_address_from_pubkey(&new_key)
            .unwrap();
    for materializer in [&branch.materializer, &expected.source] {
        assert!(
            materializer
                .prover_registry
                .get_prover_info(&old_address)
                .unwrap()
                .is_none(),
            "the reset must discard the old registry cache within the current epoch"
        );
        assert!(materializer
            .prover_registry
            .get_prover_info(&new_address)
            .unwrap()
            .is_some());
    }
    let marker = crate::frame_maintenance::GRID_RESET_V2_MARKER_KEY;
    assert_eq!(
        branch
            .materializer
            .hypergraph
            .read_execution_record(marker)
            .unwrap(),
        Some(vec![1])
    );
    assert_eq!(
        fixture
            .source
            .hypergraph
            .read_execution_record(marker)
            .unwrap(),
        None
    );
    assert_eq!(
        fixture
            .source
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)
            .unwrap(),
        parent
    );
    assert_eq!(fixture.current.materialized(), reset - 1);
    assert_eq!(fixture.db.inner().latest_sequence_number(), sequence);
    let mut child = branch.capture_child(limits()).unwrap();
    assert_eq!(child.cursor().unwrap(), reset);
    let next = frame(reset + 1, result.prover_root);
    let continued = branch.materialize(&next).unwrap();
    let descendant = child.materialize(&next).unwrap();
    expected.source.materialize(&next).unwrap();
    assert_eq!(continued.prover_root, descendant.prover_root);
    assert_eq!(
        continued.prover_root,
        expected
            .source
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)
            .unwrap()
    );
    assert_eq!(expected.source.last_materialized_frame(), reset + 1);
    assert_eq!(fixture.db.inner().latest_sequence_number(), sequence);
}

#[test]
fn frozen_tentative_frame_keeps_state_and_outcomes_private() {
    let mut fixture = Fixture::new(None);
    fixture.source.frozen_era_recovery_enabled = true;
    fixture.advance_checkpoint(FROZEN_ERA_RECOVERY_START - 1);
    let sequence = fixture.db.inner().latest_sequence_number();
    let mut branch = fixture.source.capture_execution_branch(limits()).unwrap();
    let parent = branch.prover_root().unwrap();
    let result = branch
        .materialize(&frame(FROZEN_ERA_RECOVERY_START, parent))
        .unwrap();
    assert_eq!(result.prover_root, parent);
    assert_eq!(result.skipped, 1);
    let outcomes = branch
        .execution
        .clock_store()
        .get_global_clock_frame_outcomes(FROZEN_ERA_RECOVERY_START)
        .unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].status, quil_types::store::RequestStatus::Failed);
    assert_eq!(
        fixture.current.materialized(),
        FROZEN_ERA_RECOVERY_START - 1
    );
    assert_eq!(fixture.db.inner().latest_sequence_number(), sequence);
}

#[test]
fn unwound_frame_closes_private_state_and_leaves_existing_children_usable() {
    let fixture = Fixture::new(None);
    let sequence = fixture.db.inner().latest_sequence_number();
    let mut branch = fixture.source.capture_execution_branch(limits()).unwrap();
    let mut child = branch.capture_child(limits()).unwrap();
    let retained = branch.execution.hypergraph_store().clone();
    let input = frame(1, branch.prover_root().unwrap());
    // This lock is consulted after the private state/cursor batch commits.
    // Poisoning it exercises unwinding beyond the ordinary Result paths.
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = branch.materializer.coverage_halt_durations.lock().unwrap();
        panic!("injected coverage failure");
    }))
    .is_err());
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        branch.materialize(&input)
    }))
    .is_err());
    assert!(branch.storage_usage().closed);
    assert!(retained.new_transaction(false).is_err());
    assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), 0);
    assert!(fixture
        .clock
        .get_global_clock_frame_outcomes(1)
        .unwrap()
        .is_empty());
    assert_eq!(fixture.current.materialized(), 0);
    assert!(fixture.source.frame_execution.try_lock().is_ok());
    assert!(fixture.source.coverage_halt_durations.lock().is_ok());
    assert_eq!(fixture.db.inner().latest_sequence_number(), sequence);
    assert_eq!(child.materialize(&input).unwrap().frame_number, 1);
}

#[test]
fn tentative_maintenance_requires_a_bound_policy_before_state_changes() {
    use quil_execution::global_intrinsic::materialize as m;
    for (number, unified) in [
        (m::unified_tree_cutover_frame(), false),
        (m::quil_grid_reset_v2_frame(), true),
    ] {
        let fixture = Fixture::new(None);
        fixture.source.hypergraph.set_unified_tree(unified);
        fixture.advance_checkpoint(number - 1);
        let sequence = fixture.db.inner().latest_sequence_number();
        let mut branch = fixture.source.capture_execution_branch(limits()).unwrap();
        let root = branch.prover_root().unwrap();
        assert!(matches!(branch.materialize(&frame(number, root)),
            Err(QuilError::ExecutionUnavailable(message)) if message.contains("bound policy")));
        assert!(branch.storage_usage().closed);
        assert_eq!(fixture.source.hypergraph.unified_tree(), unified);
        assert_eq!(fixture.current.materialized(), number - 1);
        assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), number - 1);
        assert_eq!(fixture.db.inner().latest_sequence_number(), sequence);
    }
}

#[test]
fn completed_execution_binds_header_and_body_without_binding_the_certificate_carrier() {
    let fixture = Fixture::new(None);
    let expected = Fixture::new(None);
    let mut branch = fixture.source.capture_execution_branch(limits()).unwrap();
    assert_eq!(
        branch.completed_checkpoint().unwrap(),
        None,
        "a legacy cursor cannot invent an executed frame identity"
    );
    let input = frame(1, branch.prover_root().unwrap());
    let result = branch.materialize(&input).unwrap();
    let checkpoint = branch.completed_checkpoint().unwrap().unwrap();
    assert_eq!(checkpoint, result.checkpoint);
    assert_eq!(checkpoint.frame_number(), 1);
    assert_eq!(
        checkpoint.frame_identity(),
        quil_crypto::poseidon::hash_bytes_to_32(&input.header.as_ref().unwrap().output).unwrap()
    );
    assert!(checkpoint.matches_frame(&input).unwrap());
    let mut certified = input.clone();
    certified
        .header
        .as_mut()
        .unwrap()
        .public_key_signature_bls48581
        .get_or_insert_with(Default::default)
        .signature = vec![1, 2, 3];
    assert!(
        checkpoint.matches_frame(&certified).unwrap(),
        "matching execution input does not itself validate a certificate"
    );
    for changed in 0..4 {
        let mut foreign = input.clone();
        match changed {
            0 => foreign.header.as_mut().unwrap().rank += 1,
            1 => foreign.header.as_mut().unwrap().parent_selector = vec![9; 32],
            2 => foreign.requests.push(Default::default()),
            _ => foreign.header.as_mut().unwrap().output[0] ^= 1,
        }
        assert!(!checkpoint.matches_frame(&foreign).unwrap());
    }
    expected.source.materialize(&input).unwrap();
    let persisted = expected.source.capture_execution_branch(limits()).unwrap();
    assert_eq!(
        persisted.completed_checkpoint().unwrap(),
        Some(checkpoint.clone())
    );
    let child = branch.capture_child(limits()).unwrap();
    drop(branch);
    assert_eq!(child.completed_checkpoint().unwrap(), Some(checkpoint));
    assert!(fixture
        .source
        .capture_execution_branch(limits())
        .unwrap()
        .completed_checkpoint()
        .unwrap()
        .is_none());
}

#[test]
fn pending_execution_prevents_blind_retry_and_cannot_authorize_a_parent() {
    let mut fixture = Fixture::new(None);
    fixture.source.global_maintenance = Some(crate::frame_maintenance::GlobalMaintenance::new(
        1,
        "invalid genesis key".into(),
        vec![],
    ));
    let reset = quil_execution::global_intrinsic::materialize::quil_grid_reset_v2_frame();
    fixture.advance_checkpoint(reset - 1);
    let root = fixture
        .source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    let input = frame(reset, root);
    assert!(fixture.source.materialize(&input).is_err());
    let pending = quil_store::encoding::global_execution_pending_key();
    assert!(fixture
        .source
        .hypergraph
        .read_execution_record(&pending)
        .unwrap()
        .is_some());
    assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), reset - 1);
    let sequence = fixture.db.inner().latest_sequence_number();
    // Even repairing the input policy cannot prove that arbitrary prior
    // maintenance or request writes were rolled back.
    fixture.source.global_maintenance = Some(crate::frame_maintenance::GlobalMaintenance::new(
        1,
        hex::encode(quil_crypto::FalconSigner::generate().public_key()),
        vec![],
    ));
    assert!(matches!(fixture.source.materialize(&input),
        Err(QuilError::ExecutionUnavailable(message)) if message.contains("recovery before retry")));
    let captured = fixture.source.capture_execution_branch(limits()).unwrap();
    assert!(matches!(captured.completed_checkpoint(),
        Err(QuilError::ExecutionUnavailable(message)) if message.contains("unfinished GLOBAL")));
    assert_eq!(fixture.db.inner().latest_sequence_number(), sequence);

    // A crash can leave the state/cursor batch committed without its completion
    // record. Startup seeding that cursor must not turn a replay into success.
    fixture.advance_checkpoint(reset);
    let sequence = fixture.db.inner().latest_sequence_number();
    for retry in [input, frame(reset + 1, root), frame(reset + 2, root)] {
        assert!(matches!(fixture.source.materialize(&retry),
            Err(QuilError::ExecutionUnavailable(message)) if message.contains("recovery before retry")));
    }
    assert_eq!(fixture.db.inner().latest_sequence_number(), sequence);
}

#[test]
fn completed_frame_replay_rejects_different_execution_input_without_writes() {
    let fixture = Fixture::new(None);
    let root = fixture
        .source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    let input = frame(1, root);
    fixture.source.materialize(&input).unwrap();
    let sequence = fixture.db.inner().latest_sequence_number();
    fixture.source.materialize(&input).unwrap();

    let mut certified = input.clone();
    certified
        .header
        .as_mut()
        .unwrap()
        .public_key_signature_bls48581
        .get_or_insert_with(Default::default)
        .signature = vec![1, 2, 3];
    fixture.source.materialize(&certified).unwrap();
    for changed in 0..4 {
        let mut foreign = input.clone();
        match changed {
            0 => foreign.header.as_mut().unwrap().rank += 1,
            1 => foreign.header.as_mut().unwrap().parent_selector = vec![9; 32],
            2 => foreign.requests.push(Default::default()),
            _ => foreign.header.as_mut().unwrap().output[0] ^= 1,
        }
        assert!(matches!(fixture.source.materialize(&foreign),
            Err(QuilError::ExecutionUnavailable(message)) if message.contains("replay differs")));
    }
    assert_eq!(fixture.db.inner().latest_sequence_number(), sequence);
    assert!(fixture
        .source
        .hypergraph
        .read_execution_record(&quil_store::encoding::global_execution_pending_key())
        .unwrap()
        .is_none());
}

#[test]
fn frozen_missing_frame_skip_cannot_bypass_unfinished_execution() {
    let mut fixture = Fixture::new(None);
    fixture.source.frozen_era_recovery_enabled = true;
    fixture.advance_checkpoint(FROZEN_ERA_RECOVERY_START - 1);
    let root = fixture
        .source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    let input = frame(FROZEN_ERA_RECOVERY_START, root);
    fixture.source.begin_execution_checkpoint(&input).unwrap();
    fixture.advance_checkpoint(FROZEN_ERA_RECOVERY_START);
    let sequence = fixture.db.inner().latest_sequence_number();
    for cursor in [FROZEN_ERA_RECOVERY_START, FROZEN_ERA_RECOVERY_START + 1] {
        assert!(matches!(fixture.source.frozen_era_skip(cursor),
            Err(QuilError::ExecutionUnavailable(message)) if message.contains("recovery before retry")));
    }
    assert_eq!(fixture.db.inner().latest_sequence_number(), sequence);
}

#[test]
fn execution_checkpoint_rejects_malformed_records_and_ignores_one_for_changed_state() {
    let fixture = Fixture::new(None);
    let mut parent = fixture.source.capture_execution_branch(limits()).unwrap();
    let input = frame(1, parent.prover_root().unwrap());
    parent.materialize(&input).unwrap();
    let key = quil_store::encoding::global_execution_checkpoint_key();
    let bytes = parent
        .materializer
        .hypergraph
        .read_execution_record(&key)
        .unwrap()
        .unwrap();
    for bad in [Vec::new(), bytes[..bytes.len() - 1].to_vec(), {
        let mut bad = bytes.clone();
        bad[0] ^= 0xff;
        bad
    }] {
        let branch = parent.capture_child(limits()).unwrap();
        let txn = branch
            .execution
            .hypergraph_store()
            .new_transaction(false)
            .unwrap();
        txn.set(&key, &bad).unwrap();
        txn.commit().unwrap();
        assert!(branch.completed_checkpoint().is_err());
    }
    let branch = parent.capture_child(limits()).unwrap();
    let key = quil_crypto::FalconSigner::generate().public_key().to_vec();
    crate::genesis::seed_active_prover_on_filter(
        &branch.materializer.hypergraph,
        &key,
        1000,
        2,
        &[],
    )
    .unwrap();
    // A prover tree changed outside execution (a peer reconcile) makes the
    // receipt stale: it reads as absent, never as authority for this state.
    assert!(branch.completed_checkpoint().unwrap().is_none());
    assert!(parent.completed_checkpoint().unwrap().is_some());
}

#[test]
fn checkpoint_and_unfinished_execution_survive_database_reopen() {
    for interrupted in [false, true] {
        let fixture = Fixture::new(None);
        let path = fixture.db.inner().path().to_path_buf();
        let input = frame(
            1,
            fixture
                .source
                .hypergraph
                .current_forest_phase_root(&[0xff; 32], 0)
                .unwrap(),
        );
        fixture.source.materialize(&input).unwrap();
        let complete = fixture
            .source
            .capture_execution_branch(limits())
            .unwrap()
            .completed_checkpoint()
            .unwrap()
            .unwrap();
        if interrupted {
            let next = frame(
                2,
                fixture
                    .source
                    .hypergraph
                    .current_forest_phase_root(&[0xff; 32], 0)
                    .unwrap(),
            );
            // Simulate exit after the main cursor batch, before post-commit
            // stages finish and the completion transaction clears the marker.
            fixture.source.begin_execution_checkpoint(&next).unwrap();
            fixture
                .source
                .execution_manager
                .commit_frame_with_global_cursor(2)
                .unwrap();
        }
        drop(fixture);
        let db = quil_store::RocksDb::open_for_read_only(&path).unwrap();
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let crdt = quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            Arc::new(quil_tries::ShaInclusionProver),
        );
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        crdt.set_unified_tree(true);
        crdt.warm_sizes(&[]).unwrap();
        let cursor = read_cursor(store.as_ref()).unwrap();
        let recovered = execution_checkpoint::read_completed(store.as_ref(), &crdt, cursor);
        if interrupted {
            assert_eq!(cursor, 2);
            assert!(
                matches!(recovered, Err(QuilError::ExecutionUnavailable(message))
                if message.contains("unfinished GLOBAL"))
            );
        } else {
            assert_eq!(cursor, 1);
            assert_eq!(recovered.unwrap(), Some(complete));
        }
    }
}

#[test]
fn unavailable_global_bucket_cannot_be_checkpointed_as_empty() {
    let fixture = Fixture::new(None);
    let mut branch = fixture.source.capture_execution_branch(limits()).unwrap();
    let input = frame(1, branch.prover_root().unwrap());
    let forest =
        quil_forest::Forest::with_namespace(fixture.db.inner(), quil_store::FOREST_NAMESPACE);
    let (key, value) = forest.global_head_version_put(17, 900).unwrap();
    let txn = branch
        .execution
        .hypergraph_store()
        .new_transaction(false)
        .unwrap();
    txn.set(&key, &value).unwrap();
    txn.commit().unwrap();
    assert!(
        matches!(branch.materialize(&input), Err(QuilError::ExecutionUnavailable(message))
        if message.contains("global commitment"))
    );
    assert!(branch.storage_usage().closed);
    assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), 0);
}

/// A process stopped inside the in-place path leaves an unfinished-execution
/// marker that refuses every later execution. Startup resolves it by the
/// durable cursor, which lands in one batch with the frame's state.
#[test]
fn startup_recovers_an_unfinished_execution_by_its_cursor() {
    let root = |fixture: &Fixture| {
        fixture
            .source
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)
            .unwrap()
    };
    let receipt = |fixture: &Fixture| {
        fixture
            .source
            .hypergraph
            .read_execution_record(&quil_store::encoding::global_execution_checkpoint_key())
            .unwrap()
    };
    let pending = |fixture: &Fixture| {
        fixture
            .source
            .hypergraph
            .read_execution_record(&quil_store::encoding::global_execution_pending_key())
            .unwrap()
    };

    // Stopped before the state batch: the frame runs again on its receipted base.
    let fixture = Fixture::new(None);
    fixture
        .source
        .materialize(&frame(1, root(&fixture)))
        .unwrap();
    let base_receipt = receipt(&fixture);
    let second = frame(2, root(&fixture));
    fixture.source.begin_execution_checkpoint(&second).unwrap();
    assert!(matches!(fixture.source.materialize(&second),
        Err(QuilError::ExecutionUnavailable(message)) if message.contains("recovery before retry")));
    assert_eq!(
        fixture.source.recover_unfinished_execution().unwrap(),
        Some(UnfinishedExecution::NotApplied(2))
    );
    assert!(pending(&fixture).is_none());
    assert_eq!(
        receipt(&fixture),
        base_receipt,
        "a receipt describing the state is kept"
    );
    fixture.source.materialize(&second).unwrap();
    assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), 2);
    assert_eq!(fixture.source.recover_unfinished_execution().unwrap(), None);

    // Stopped after the state batch: the frame is not applied again, and the
    // stale receipt is dropped so a certified child authenticates the state.
    let fixture = Fixture::new(None);
    fixture
        .source
        .materialize(&frame(1, root(&fixture)))
        .unwrap();
    let second = frame(2, root(&fixture));
    fixture.source.begin_execution_checkpoint(&second).unwrap();
    fixture
        .source
        .execution_manager
        .commit_frame_with_global_cursor(2)
        .unwrap();
    assert_eq!(
        fixture.source.recover_unfinished_execution().unwrap(),
        Some(UnfinishedExecution::Applied(2))
    );
    assert!(pending(&fixture).is_none());
    assert!(receipt(&fixture).is_none());
    assert_eq!(fixture.source.last_materialized_frame(), 2);
    let sequence = fixture.db.inner().latest_sequence_number();
    fixture.source.materialize(&second).unwrap();
    assert_eq!(
        fixture.db.inner().latest_sequence_number(),
        sequence,
        "not applied twice"
    );
    fixture
        .source
        .materialize(&frame(3, root(&fixture)))
        .unwrap();
    assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), 3);

    // A cursor that is neither is refused, and the marker stays.
    let fixture = Fixture::new(None);
    fixture
        .source
        .materialize(&frame(1, root(&fixture)))
        .unwrap();
    fixture
        .source
        .begin_execution_checkpoint(&frame(2, root(&fixture)))
        .unwrap();
    fixture
        .source
        .execution_manager
        .commit_frame_with_global_cursor(5)
        .unwrap();
    assert!(matches!(fixture.source.recover_unfinished_execution(),
        Err(QuilError::ExecutionUnavailable(message)) if message.contains("must be resynced")));
    assert!(pending(&fixture).is_some());

    // Mutations a failed attempt left staged in this process would be
    // published by any later commit: only a restart recovers.
    let fixture = Fixture::new(None);
    fixture
        .source
        .materialize(&frame(1, root(&fixture)))
        .unwrap();
    fixture
        .source
        .begin_execution_checkpoint(&frame(2, root(&fixture)))
        .unwrap();
    fixture
        .source
        .hypergraph
        .add_vertex(
            &quil_hypergraph::Location {
                app_address: [0xff; 32],
                data_address: [7; 32],
            },
            b"staged by a failed attempt",
        )
        .unwrap();
    assert!(matches!(fixture.source.recover_unfinished_execution(),
        Err(QuilError::ExecutionUnavailable(message)) if message.contains("restart to recover")));
    assert!(pending(&fixture).is_some());
}

/// Every execution in place writes its marker while it runs, under the frame
/// lock: only one that stands with nothing running is a held frame.
#[test]
fn a_running_execution_is_not_reported_as_a_held_frame() {
    let fixture = Fixture::new(None);
    let source = &fixture.source;
    let root = source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    source.begin_execution_checkpoint(&frame(1, root)).unwrap();
    let running = source.frame_execution.lock().unwrap();
    assert_eq!(
        source.execution_held_frame(),
        None,
        "RUNNING_AS_HELD: the marker of a running execution was reported as a hold"
    );
    drop(running);
    assert_eq!(source.execution_held_frame(), Some(1));
}

/// In-place execution reads the prover rows written since the canonical
/// registry's last scan, as an atomic capture would, without reading every
/// row again. Until then a capture would read them all, which an archive
/// catching up skips.
#[test]
fn in_place_execution_catches_the_registry_up_with_rows_written_since_its_scan() {
    let key = quil_crypto::FalconSigner::generate().public_key().to_vec();
    let fixture = Fixture::new(Some(&key));
    let source = &fixture.source;
    let registry = source
        .prover_registry
        .as_any()
        .and_then(|r| r.downcast_ref::<ConcreteProverRegistry>())
        .unwrap()
        .clone();
    // Past this epoch's refresh, which would read every row anyway.
    source
        .last_eviction_pass_epoch
        .store(quil_types::consensus::epoch_for_frame(1), Ordering::SeqCst);
    assert!(
        source.capture_would_seed(),
        "the registry was read at startup"
    );
    // A prover row written beside the registry, as an in-place frame writes.
    let tree =
        quil_execution::global_intrinsic::materialize::create_prover_vertex_tree(&[0xcd; 57], 0)
            .unwrap();
    let mut vertex = vec![0xff; 32];
    vertex.extend_from_slice(&[7; 32]);
    fixture
        .store
        .save_vertex_underlying(
            "vertex",
            "adds",
            &quil_store::encoding::prover_registry_shard(),
            &vertex,
            &quil_execution::prover_registry::vertex_tree_to_blob(&tree),
        )
        .unwrap();
    assert!(!source.capture_would_seed());
    assert!(registry.get_prover_info(&[7; 32]).unwrap().is_none());

    let root = source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    source.materialize(&frame(1, root)).unwrap();
    assert_eq!(source.last_materialized_frame(), 1);
    assert!(
        registry.get_prover_info(&[7; 32]).unwrap().is_some(),
        "the row was read before the frame executed"
    );
    assert_eq!(
        source.execution_counts().registry_reads,
        0,
        "without reading every row"
    );
    assert!(
        source.capture_would_seed(),
        "the rows the frame wrote were taken in after it"
    );
}

#[test]
fn in_place_archive_registry_catches_up_across_large_retention_batches() {
    let key = quil_crypto::FalconSigner::generate().public_key().to_vec();
    let fixture = Fixture::new(Some(&key));
    let source = &fixture.source;
    let shard = quil_store::encoding::prover_registry_shard();
    let vertex = [[0xff; 32], [7; 32]].concat();
    let mut batch = rocksdb::WriteBatch::default();
    for version in 0..100_000 {
        batch.delete(quil_store::encoding::hypergraph_vertex_data_v2_key(
            "vertex", "adds", &shard, &vertex, version,
        ));
    }
    fixture.db.inner().write(batch).unwrap();
    assert!(!source.capture_would_seed());
    source.catch_up_registry(1);
    assert!(source.capture_would_seed());
    assert_eq!(source.execution_counts().registry_reads, 0);

    let mut range = rocksdb::WriteBatch::default();
    let start =
        quil_store::encoding::hypergraph_vertex_data_v2_key("vertex", "adds", &shard, &vertex, 0);
    let end =
        quil_store::encoding::hypergraph_vertex_data_v2_key("vertex", "adds", &shard, &vertex, 1);
    range.delete_range(start, end);
    fixture.db.inner().write(range).unwrap();
    source.catch_up_registry(2);
    assert_eq!(source.execution_counts().registry_reads, 1);
    assert!(source.capture_would_seed());
}

/// A bundle for `shard`, whose venue its active committee decides.
fn shard_bundle(shard: [u8; 32]) -> quil_types::proto::global::MessageBundle {
    use quil_types::proto::global::{message_request::Request, MessageRequest};
    quil_types::proto::global::MessageBundle {
        requests: vec![MessageRequest {
            timestamp: 0,
            request: Some(Request::VertexAdd(
                quil_types::proto::hypergraph::VertexAdd {
                    domain: shard.to_vec(),
                    ..Default::default()
                },
            )),
        }],
        timestamp: 0,
    }
}

/// REGISTRY-ERROR-RETRIES, a frame: executed in place over a registry that
/// cannot be read, it fails and moves nothing, and the line says what to do.
/// After that restart the same frame commits.
#[test]
fn a_frame_waits_for_a_restart_while_the_registry_is_unreadable() {
    let key = quil_crypto::FalconSigner::generate().public_key().to_vec();
    let fixture = Fixture::new(Some(&key));
    let source = &fixture.source;
    let root = || {
        source
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)
            .unwrap()
    };
    let before = root();
    let mut input = frame(1, before);
    input.requests = vec![shard_bundle([9; 32])];
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();

    source
        .prover_registry
        .as_any()
        .and_then(|r| r.downcast_ref::<ConcreteProverRegistry>())
        .unwrap()
        .poison_for_tests();
    let result = source.materialize(&input).map(|r| (r.processed, r.skipped));
    assert!(
        matches!(&result, Err(error) if error.is_execution_unavailable()),
        "EXECUTED BLIND: {result:?}"
    );
    assert_eq!(source.last_materialized_frame(), 0);
    assert_eq!(root(), before, "nothing is committed");
    assert!(
        !source.hypergraph.has_staged_mutations(),
        "nothing is staged"
    );
    assert_eq!(
        logs.lines_with("the frame or message is not at fault")
            .len(),
        1,
        "SILENT: the archive says what to do"
    );

    let db = fixture.db.clone();
    drop(fixture);
    let restarted = Fixture::restarted(db);
    restarted.source.recover_unfinished_execution().unwrap();
    restarted.source.materialize(&input).unwrap();
    assert_eq!(restarted.source.last_materialized_frame(), 1);
}

/// A shard's GLOBAL venue route depends on its active committee count, which
/// a confirm written earlier in the epoch changes. In-place execution counts
/// what an atomic capture counts, not the registry as the epoch began.
#[test]
fn in_place_execution_routes_by_the_committee_an_atomic_capture_sees() {
    let key = quil_crypto::FalconSigner::generate().public_key().to_vec();
    let fixture = Fixture::new(Some(&key));
    let source = &fixture.source;
    let registry = source
        .prover_registry
        .as_any()
        .and_then(|r| r.downcast_ref::<ConcreteProverRegistry>())
        .unwrap()
        .clone();
    let shard = [9u8; 32];
    let floor = quil_execution::token_intrinsic::constants::min_active_provers_for_shard_frames(
        source.execution_manager.pricing_network(),
    );
    let bundle = shard_bundle(shard);
    let is_uncovered = |materializer: &FrameMaterializer| {
        materializer
            .materialization_route(&bundle, true, 1)
            .unwrap()
            == shard
    };
    let seed = || {
        let key = quil_crypto::FalconSigner::generate().public_key().to_vec();
        crate::genesis::seed_active_prover_on_filter(&source.hypergraph, &key, 1000, 0, &shard)
            .unwrap();
    };
    for _ in 1..floor {
        seed();
    }
    registry.refresh_from_store(fixture.store.as_ref()).unwrap();
    source
        .last_eviction_pass_epoch
        .store(quil_types::consensus::epoch_for_frame(1), Ordering::SeqCst);
    assert!(
        is_uncovered(source),
        "one prover short of producing its own frames"
    );

    // Confirmed earlier in the epoch, by a frame executed in place.
    seed();
    let root = source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    source.hypergraph.record_prover_root(0, root.to_vec());
    let branch = source.capture_execution_branch(limits()).unwrap();
    assert!(
        !is_uncovered(&branch.materializer),
        "a capture counts the new member"
    );
    assert!(
        is_uncovered(source),
        "the registry as the epoch began does not"
    );

    // What an in-place frame does before executing.
    source.catch_up_registry(1);
    assert_eq!(is_uncovered(source), is_uncovered(&branch.materializer));
    assert_eq!(
        source.execution_counts().registry_reads,
        0,
        "without reading every row"
    );
}
