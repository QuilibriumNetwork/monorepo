//! The live GLOBAL materializer at a frame whose proof checks have no verdict:
//! what ends the hold of a frame execution never reaches, a shutdown while it
//! waits, and layouts owed, a missing record or a prover tree pull beside the
//! wait.
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use quil_engine::frame_materializer::FrameMaterializer;
use quil_engine::global_finalization::SequencedIngest;
use quil_execution::domains::QUIL_TOKEN;
use quil_lattice_ct::confidential::relation::backend::worker_client::WorkerVerifier;
use quil_types::proto::global::{FrameHeader, GlobalFrame, MessageBundle};

use super::super::fh_r1_tests::{single, Rig, StubFrameProver, Tokens};
use super::super::partial_pull_tests::stopped;
use super::super::reconcile_hold_tests::{
    execute_after_ingest, executed, install_prover_tree, refuse_long_ago, shard_frames,
};
use super::*;

const OWNER: [u8; 57] = [0x5b; 57];
const AMOUNT: u128 = 1 << 100;
const FEE: u128 = 1 << 80;
/// How often the loop comes back to a frame before a test judges what it did
/// there: each time but the last has ended then.
const ASKS: usize = 3;
/// Far past anything a test waits for: only a failure lasts as long.
const LIMIT: Duration = Duration::from_secs(120);

/// Wait until `reached`, or fail with `never`.
async fn until(never: &str, reached: impl Fn() -> bool) {
    let begun = std::time::Instant::now();
    while !reached() {
        assert!(begun.elapsed() < LIMIT, "{never}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn owner_public() -> Vec<u8> {
    quil_crypto::Ed448Signer::derive_public(&OWNER).unwrap()
}

/// The owner's legacy coin, and its address.
fn legacy_coin() -> (quil_tries::VectorCommitmentTree, [u8; 32]) {
    use quil_execution::token_intrinsic::{legacy_migration, materialize};
    let tree = legacy_migration::create_transparent_coin_tree(
        &legacy_migration::TransparentCoin {
            owner_address: quil_crypto::poseidon::hash_bytes_to_32(&owner_public()).unwrap(),
            amount: AMOUNT,
        },
        &legacy_migration::transparent_type_hash(&QUIL_TOKEN).unwrap(),
        &[0x70; 32],
    )
    .unwrap();
    let address = materialize::coin_content_address(&tree).unwrap();
    (tree, address)
}

fn hold_legacy_coin(crdt: &Arc<quil_hypergraph::HypergraphCrdt>) {
    use quil_execution::hypergraph_state::{vertex_adds_discriminator, HypergraphState};
    let (tree, address) = legacy_coin();
    let state = HypergraphState::new(crdt.clone());
    state
        .set(
            &QUIL_TOKEN,
            &address,
            &vertex_adds_discriminator().unwrap(),
            1,
            quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap(),
        )
        .unwrap();
    state.commit().unwrap();
    state.abort();
}

/// A signed shield of the legacy coin carrying well-formed proof bytes: only
/// the proof worker can judge it.
fn shield() -> MessageBundle {
    use quil_lattice_ct::confidential::{
        address::RecipientAddress,
        memo::create_output,
        relation::membership::RecipientSecret,
        shield::{Shield, ShieldStatement},
        transfer::parameter_context,
    };
    use quil_types::crypto::Signer as _;
    use quil_types::proto::global::{message_request::Request, MessageRequest};
    let network = quil_execution::token_intrinsic::dispatch::TokenPolicy::for_network(1).network;
    let context = parameter_context(&network, &QUIL_TOKEN);
    let public = owner_public();
    let output = |seed: u8, amount: u128| {
        let recipient = RecipientSecret::from_seed(&context, &[seed; 32]);
        let address = RecipientAddress::new(&context, &recipient, &[7; 1158]).unwrap();
        create_output(&context, &address, amount).unwrap().output
    };
    let statement = ShieldStatement {
        network,
        application: QUIL_TOKEN,
        transparent_address: legacy_coin().1,
        owner_public_key: public.clone().try_into().unwrap(),
        amount: AMOUNT,
        fee: FEE,
        outputs: vec![output(0x40, AMOUNT - FEE - 256), output(0x41, 256)],
    };
    let mut proof = vec![0; 40];
    proof[..8].copy_from_slice(b"QPF6\0\0\0\0");
    let signature = quil_crypto::Ed448Signer::from_bytes(&OWNER, &public)
        .unwrap()
        .sign(&statement.context_bytes().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let canonical_bytes = Shield {
        statement,
        signature,
        proof,
    }
    .encode()
    .unwrap();
    MessageBundle {
        requests: vec![MessageRequest {
            request: Some(Request::TokenOperation(
                quil_types::proto::token::TokenOperation { canonical_bytes },
            )),
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// A worker that notes each run in `dir/runs` and ends with the exit code in
/// `dir/answer` once there is one.
fn answering_worker(dir: &Path) -> WorkerVerifier {
    use std::os::unix::fs::PermissionsExt as _;
    let script = dir.join("answering.sh");
    let text = format!(
        "#!/bin/sh\ncat > /dev/null\necho run >> '{0}/runs'\n\
         until [ -s '{0}/answer' ] || [ ! -d '{0}' ]; do sleep 0.05; done\nexit $(cat '{0}/answer')\n",
        dir.display(),
    );
    std::fs::write(&script, text).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    WorkerVerifier::new(script, 600, Duration::from_secs(600)).unwrap()
}

type Signals = tokio::sync::mpsc::UnboundedSender<(GlobalFrame, u64)>;

/// An archive that executed GLOBAL frames 1 and 2 and stores later ones, its
/// proof worker answering what the test says.
struct Archive {
    dir: tempfile::TempDir,
    rig: Rig,
    second: GlobalFrame,
    /// How often its loop asked the application ingest for a frame.
    asked: Arc<AtomicUsize>,
    /// Whether that ingest fails.
    ingest_fails: Arc<AtomicBool>,
    /// The lowest GLOBAL frame its backfill fetches.
    record_floor: Option<u64>,
    /// Idle while its loop waits for a signal.
    probe: Arc<probe::ThreadProbe>,
}

impl Archive {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let rig = Rig::with_tokens(Tokens {
            worker: answering_worker(dir.path()),
            seed: hold_legacy_coin,
        });
        let second = rig.publish_through(&rig.pipeline(), 2);
        Self {
            dir,
            rig,
            second,
            asked: Arc::default(),
            ingest_fails: Arc::default(),
            record_floor: None,
            probe: probe::ThreadProbe::new(),
        }
    }

    /// Store the child of `parent` carrying `requests`, not executed.
    fn store(&self, parent: &GlobalFrame, requests: Vec<MessageBundle>) -> GlobalFrame {
        let frame = self.rig.next_frame(parent, requests);
        self.rig.clock.put_global_frame(&frame, None).unwrap();
        frame
    }

    /// Store frame 3, which carries `header`, and adopt into `m` the state a
    /// peer has after it, as a prover tree reconcile does. This archive never
    /// executes it.
    fn adopt_third(&self, m: &FrameMaterializer, header: FrameHeader) {
        let peer = self.rig.twin();
        for number in 1..=2 {
            let frame = self.rig.clock.get_global_frame(number).unwrap();
            peer.clock.put_global_frame(&frame, None).unwrap();
            peer.source.materialize(&frame).unwrap();
        }
        let third = self.store(&self.second, vec![single(header)]);
        peer.clock.put_global_frame(&third, None).unwrap();
        peer.source.materialize(&third).unwrap();
        install_prover_tree(&peer, &self.rig);
        let pulled = peer.crdt.current_forest_phase_root(&[0xff; 32], 0).unwrap();
        adopt_synced_head(m, 3, [&pulled, &[], &[], &[]]);
        assert_eq!(m.last_materialized_frame(), 3, "setup: adopted");
        assert_eq!(self.rig.height(), 0, "setup: the shard has yet to move");
    }

    /// End the proof check, and every later one, with a refusal.
    fn refuse_the_proof(&self) {
        // Written whole before the worker can read it.
        let answer = self.dir.path().join("answer.next");
        std::fs::write(&answer, "80").unwrap();
        std::fs::rename(answer, self.dir.path().join("answer")).unwrap();
    }

    fn checks(&self) -> usize {
        std::fs::read_to_string(self.dir.path().join("runs")).map_or(0, |runs| runs.lines().count())
    }

    /// The loop over `m`, with `ingest` on what `app_ingest` holds, told of
    /// GLOBAL frame `target`.
    fn worker(
        &self,
        m: &Arc<FrameMaterializer>,
        app_ingest: &AppIngestCell,
        target: u64,
    ) -> (
        Signals,
        impl std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
    ) {
        let (signals, live) = self.untold_worker(m, app_ingest);
        signals.send((GlobalFrame::default(), target)).unwrap();
        (signals, live)
    }

    /// [`Self::worker`], told of no frame.
    fn untold_worker(
        &self,
        m: &Arc<FrameMaterializer>,
        app_ingest: &AppIngestCell,
    ) -> (
        Signals,
        impl std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
    ) {
        let rig = &self.rig;
        let hook = sequenced_ingest_hook(
            app_ingest.clone(),
            rig.crdt.clone(),
            Arc::new(StubFrameProver),
            rig.registry.clone(),
            rig.clock.clone(),
            rig.wanted.clone(),
        );
        let asked = self.asked.clone();
        let fails = self.ingest_fails.clone();
        let settling = hook.clone();
        let ingest = SequencedIngest::new(move |frame: &GlobalFrame| {
            asked.fetch_add(1, Ordering::SeqCst);
            if fails.load(Ordering::SeqCst) {
                return Err(quil_types::error::QuilError::Internal("ingest".into()));
            }
            hook(frame)
        })
        .with_settle(move |published| settling.settle(published));
        let worker = GlobalMaterializer {
            m: m.clone(),
            cov: Arc::new(quil_engine::coverage::CoverageMonitor::new(
                rig.registry.clone(),
                Arc::new(quil_engine::event_distributor::InMemoryEventDistributor::new()),
                quil_engine::coverage::CoverageThresholds::testnet(1),
                Arc::default(),
            )),
            mc: Arc::new(quil_engine::message_collector::MessageCollector::new()),
            cf: quil_engine::current_frame::CurrentFrame::new(),
            pa: vec![0; 32],
            cs: rig.clock.clone(),
            crdt: rig.crdt.clone(),
            shards_store: rig.shards.clone(),
            sizes: Arc::default(),
            registry: rig.registry.clone(),
            finalization: Arc::default(),
            ingest: Some(ingest),
            app_ingest: app_ingest.clone(),
            records: rig.wanted.clone(),
            record_floor: self.record_floor,
            materializer_probe: self.probe.clone(),
        };
        let (signals, rx) = tokio::sync::mpsc::unbounded_channel();
        (signals, worker.run(rx))
    }

    async fn asked_again(&self) {
        let enough = self.asked.load(Ordering::SeqCst) + ASKS;
        until("setup: the loop does not come back to the frame", || {
            self.asked.load(Ordering::SeqCst) >= enough
        })
        .await;
    }
}

// The next frame has a proof to check and rewards an application frame no peer
// serves yet. A process that starts holds it, since the one before may have
// waited for the proof. The ingest never lets execution ask for the verdict,
// so that hold must end without one; once the application frame comes, the
// wait begins and holds as ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_the_ingest_never_passes_does_not_hold_the_reconcile() {
    let archive = Archive::new();
    let missing = archive.rig.certified(1, 2);
    archive.store(&archive.second, vec![single(missing.clone()), shield()]);
    let m = archive.rig.reopened();
    assert_eq!(m.execution_held_frame(), Some(3), "setup: held at start");

    let (_signals, live) = archive.worker(&m, &archive.rig.ingest, 3);
    tokio::spawn(live);
    archive.asked_again().await;
    assert_eq!(
        m.execution_held_frame(),
        None,
        "HELD FOR EVER: the ingest does not pass the frame, so its proof is never asked for"
    );
    assert_eq!((m.last_materialized_frame(), archive.checks()), (2, 0));

    archive.rig.admit_body(&missing);
    until("the proof is not checked", || archive.checks() > 0).await;
    assert_eq!(m.execution_held_frame(), Some(3), "a wait that began holds");
    archive.refuse_the_proof();
    until("the frame does not execute", || {
        m.last_materialized_frame() == 3
    })
    .await;
}

// Until the ingest is built its answer says nothing about the frame, and a
// frame the process before waited at must stay held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_stays_held_until_the_ingest_is_built() {
    let archive = Archive::new();
    let missing = archive.rig.certified(1, 2);
    archive.store(&archive.second, vec![single(missing), shield()]);
    let m = archive.rig.reopened();

    let unbuilt = AppIngestCell::default();
    let (_signals, live) = archive.worker(&m, &unbuilt, 3);
    tokio::spawn(live);
    archive.asked_again().await;
    assert_eq!(
        m.execution_held_frame(),
        Some(3),
        "LET GO BEFORE THE INGEST: nothing looked at the frame yet"
    );

    let built = archive.rig.ingest.get().unwrap().clone();
    assert!(unbuilt.set(built).is_ok());
    archive.asked_again().await;
    assert_eq!(m.execution_held_frame(), None, "HELD FOR EVER once built");
}

// A stored body its header does not commit never executes here, so the frame's
// proofs are never asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_with_a_refused_body_does_not_hold_the_reconcile() {
    // Read once, by the first rig of this process.
    std::env::set_var("QUIL_GLOBAL_SYNC_AUTHENTICATION_FRAME", "3");
    quil_types::consensus::init_global_sync_authentication_frame(1);
    let archive = Archive::new();
    let mut frame = archive.rig.next_frame(&archive.second, vec![shield()]);
    frame.header.as_mut().unwrap().requests_root[0] ^= 1;
    archive.rig.clock.put_global_frame(&frame, None).unwrap();
    assert!(execution_refuses(&frame), "setup: refused");
    let m = archive.rig.reopened();
    assert_eq!(m.execution_held_frame(), Some(3), "setup: held at start");

    let (_signals, live) = archive.worker(&m, &archive.rig.ingest, 3);
    tokio::spawn(live);
    until("HELD FOR EVER: execution refuses the frame's body", || {
        m.execution_held_frame().is_none()
    })
    .await;
    assert_eq!(archive.asked.load(Ordering::SeqCst), 0);
    assert_eq!((m.last_materialized_frame(), archive.checks()), (2, 0));
}

// The node stops while the frame waits for its proof: the loop goes with the
// supervisor, and a verdict that comes after executes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shutdown_ends_the_wait_and_executes_nothing() {
    let archive = Archive::new();
    archive.store(&archive.second, vec![shield()]);
    let m = archive.rig.source.clone();
    let idle = Arc::strong_count(&m);

    let mut supervisor = quil_lifecycle::Supervisor::<anyhow::Error>::new()
        .with_shutdown_timeout(Duration::from_millis(100));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    supervisor.spawn("stop", move |_| async move {
        let _ = stopped.await;
        Ok(())
    });
    let (signals, live) = archive.worker(&m, &archive.rig.ingest, 3);
    supervisor
        .detached_spawner()
        .detach("global-materializer", live);
    let node = tokio::spawn(supervisor.run());
    until("setup: the proof is not checked", || archive.checks() == 1).await;
    archive.rig.wanted.lock().unwrap().needed.clear();
    assert_eq!(m.proof_awaited_frame(), Some(3), "setup: the frame waits");

    stop.send(()).unwrap();
    until("THE LOOP OUTLIVES THE NODE", || node.is_finished()).await;
    assert!(signals.is_closed(), "THE LOOP OUTLIVES THE NODE");
    archive.refuse_the_proof();
    until("setup: no verdict comes", || {
        m.finalized_proof_wait().is_none()
    })
    .await;
    // A pass that was running when the node stopped has ended by then.
    until("A PASS OUTLIVES THE NODE", || Arc::strong_count(&m) == idle).await;
    assert_eq!(m.last_materialized_frame(), 2, "EXECUTED AFTER SHUTDOWN");
}

// Shard layouts the last frame could not load are tried again while the next
// one waits for its proof, not once that wait ends. The loop itself begins no
// wait while layouts are owed, so the test begins it as another caller would.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owed_layouts_are_retried_while_a_proof_is_checked() {
    use quil_engine::frame_materializer::OwedLayouts;
    // A read that fails within the frame refuses it, and the state it staged
    // stays. So each try has a node of its own and lets through one read more,
    // until only those after the frame's commit fail.
    let (archive, third) = (0..20)
        .find_map(|after| {
            let archive = Archive::new();
            let third = archive.store(&archive.second, Vec::new());
            archive.rig.shards.fail_reads(after, usize::MAX);
            let _ = archive.rig.source.materialize(&third);
            (archive.rig.source.last_materialized_frame() == 3).then_some((archive, third))
        })
        .expect("setup: executed");
    let m = archive.rig.source.clone();
    let shards = &archive.rig.shards;
    assert!(
        matches!(m.retry_owed_layouts(), OwedLayouts::Retry(_)),
        "setup: its layouts are owed"
    );
    shards.fail_reads(0, 0);
    let fourth = archive.store(&third, vec![shield()]);
    assert!(m.awaits_finalized_proofs(&fourth), "setup: it waits");
    until("setup: the proof is not checked", || archive.checks() == 1).await;

    shards.fail_reads(0, 2);
    let (_signals, live) = archive.worker(&m, &archive.rig.ingest, 4);
    tokio::spawn(live);
    until("LAYOUTS BEHIND THE CHECK: not tried again", || {
        shards.failing_reads() == 0
    })
    .await;
    assert_eq!(m.proof_awaited_frame(), Some(4), "the check has no answer");
    assert_eq!((m.last_materialized_frame(), archive.checks()), (3, 1));

    archive.refuse_the_proof();
    until("the frame does not execute", || {
        m.last_materialized_frame() == 4
    })
    .await;
}

// An archive behind the network pulls the prover tree of frame 4, and frame 3
// comes to wait for a proof check meanwhile. The pulled tree holds frame 3
// already: it must not execute on it once its check ends. What the archive has
// at its cursor is what one that never pulled has there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_checked_during_a_pull_does_not_execute_on_the_pulled_tree() {
    let archive = Archive::new();
    let peer = archive.rig.twin();
    for number in 1..=2 {
        let frame = archive.rig.clock.get_global_frame(number).unwrap();
        peer.clock.put_global_frame(&frame, None).unwrap();
        peer.source.materialize(&frame).unwrap();
    }
    let (first_moved, then_moved) = shard_frames(&archive.rig);
    let requests = vec![single(first_moved.clone()), shield()];
    let third = archive.rig.next_frame(&archive.second, requests);

    let m = archive.rig.source.clone();
    refuse_long_ago(
        &m,
        quil_engine::frame_materializer::ForkTarget {
            root: vec![7; 32],
            frame: 4,
        },
    );
    let pull = prover_tree_pull(Some(m.as_ref()), true);
    assert!(matches!(pull, ProverTreePull::Pull { .. }), "setup: held");
    archive.rig.admit_body(&first_moved);
    archive.rig.clock.put_global_frame(&third, None).unwrap();
    assert!(m.awaits_finalized_proofs(&third), "setup: it waits");
    // The peer executes the frame only now: this process keeps one verdict for
    // both, and the frame would not have waited here.
    archive.refuse_the_proof();
    let at_third = execute_after_ingest(&peer, &third, &first_moved);
    let fourth = peer.next_frame(&third, vec![single(then_moved.clone())]);
    let at_fourth = execute_after_ingest(&peer, &fourth, &then_moved);
    install_prover_tree(&peer, &archive.rig);
    let pulled = peer.crdt.current_forest_phase_root(&[0xff; 32], 0).unwrap();
    adopt_synced_head(&m, 4, [&pulled, &[], &[], &[]]);

    let (_signals, live) = archive.worker(&m, &archive.rig.ingest, 3);
    tokio::spawn(live);
    until("nothing is executed or adopted", || {
        m.last_materialized_frame() > 2
    })
    .await;
    let left = executed(&archive.rig);
    let never_pulled = match m.last_materialized_frame() {
        3 => at_third,
        _ => at_fourth,
    };
    assert_eq!(
        left, never_pulled,
        "EXECUTED ON A PULLED TREE: left, this archive; right, one that never pulled"
    );
}

// The ingest fails at the next frame, so execution never asks for the frame's
// verdicts here: its hold from the start must end without one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_the_ingest_fails_at_does_not_hold_the_reconcile() {
    let archive = Archive::new();
    archive.store(&archive.second, vec![shield()]);
    let m = archive.rig.reopened();
    assert_eq!(m.execution_held_frame(), Some(3), "setup: held at start");

    archive.ingest_fails.store(true, Ordering::SeqCst);
    let (_signals, live) = archive.worker(&m, &archive.rig.ingest, 3);
    tokio::spawn(live);
    until("HELD FOR EVER: the ingest fails at the frame", || {
        m.execution_held_frame().is_none()
    })
    .await;
    assert_eq!((m.last_materialized_frame(), archive.checks()), (2, 0));

    archive.ingest_fails.store(false, Ordering::SeqCst);
    until("the proof is not checked", || archive.checks() > 0).await;
    assert_eq!(m.execution_held_frame(), Some(3), "a wait that began holds");
}

// A pull stopped partway and the process restarted. Execution waits for the
// pull that makes the tree whole, so it never asks for the next frame's
// verdicts here, and that frame must not hold the pull back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_with_a_proof_does_not_hold_the_repair_of_a_partly_pulled_tree() {
    let archive = Archive::new();
    archive.store(&archive.second, vec![shield()]);
    stopped(&archive.rig).await;
    let m = archive.rig.reopened();
    let held = prover_tree_pull(Some(m.as_ref()), true);
    assert_eq!(held, ProverTreePull::Held(3), "setup: held at start");

    let (_signals, live) = archive.worker(&m, &archive.rig.ingest, 3);
    tokio::spawn(live);
    until(
        "HELD FOR EVER: the frame waits for the pull, and the pull for the frame's proof",
        || m.execution_held_frame().is_none(),
    )
    .await;
    assert_eq!(
        prover_tree_pull(Some(m.as_ref()), true),
        ProverTreePull::Pull {
            mismatch_recovery: true,
            fork: None,
        }
    );
    assert_eq!((m.last_materialized_frame(), archive.checks()), (2, 0));
}

// The next frame came to wait for its proof during the pull that then stopped
// partway: the wait ends with the check, though nothing executes yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_proof_wait_ends_while_the_tree_is_partly_pulled() {
    let archive = Archive::new();
    let third = archive.store(&archive.second, vec![shield()]);
    let m = archive.rig.source.clone();
    assert!(m.awaits_finalized_proofs(&third), "setup: it waits");
    until("setup: the proof is not checked", || archive.checks() == 1).await;
    stopped(&archive.rig).await;

    let (_signals, live) = archive.worker(&m, &archive.rig.ingest, 3);
    tokio::spawn(live);
    archive.refuse_the_proof();
    until(
        "WAIT NEVER ENDS: the proof is checked, and its frame still holds the pull back",
        || m.execution_held_frame().is_none(),
    )
    .await;
    assert_eq!(m.last_materialized_frame(), 2);
}

/// An archive that had the verdicts of GLOBAL frame 5, failed at it in place
/// for want of frame 2's record and restarted; its next process's execution,
/// which has none of them; and frame 5.
fn restarted_without_a_record() -> (Archive, Arc<FrameMaterializer>, GlobalFrame) {
    let archive = Archive::new();
    let source = &archive.rig.source;
    let third = archive.store(&archive.second, Vec::new());
    source.materialize(&third).unwrap();
    let fourth = archive.store(&third, Vec::new());
    source.materialize(&fourth).unwrap();
    let needs = single(archive.rig.certified(1, 2));
    archive.rig.clock.delete_global_frame_range(2, 2).unwrap();
    // The test process keeps its verdicts, so the frame comes to carry its
    // proof only once the process before failed at it.
    let failed = archive.store(&fourth, vec![needs.clone()]);
    let error = source.materialize(&failed).unwrap_err();
    assert_eq!(error.missing_global_record_frame(), Some(2), "{error}");
    let fifth = archive.store(&fourth, vec![needs, shield()]);

    let (_, m) = archive.rig.restarted();
    m.recover_unfinished_execution().unwrap();
    assert_eq!(m.awaited_record(), Some((5, 2)), "setup");
    assert_eq!(m.execution_held_frame(), Some(5), "setup: held at start");
    (archive, m, fifth)
}

// The next frame needs a record that may never come, and has a proof whose
// verdict only the process before had: the record comes first, so its verdicts
// are never asked for here, and its hold must end without one. The process
// before left nothing of the frame, so a reconcile may pass it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_that_waits_for_a_record_does_not_hold_the_reconcile() {
    let (mut archive, m, _) = restarted_without_a_record();
    archive.record_floor = Some(1);
    assert!(!m.verify_prover_root(5, &[1; 32], &[2; 32], &[]));
    let held = prover_tree_pull(Some(m.as_ref()), true);
    assert_eq!(held, ProverTreePull::Held(5), "setup: held at start");
    let (_signals, live) = archive.worker(&m, &archive.rig.ingest, 5);
    tokio::spawn(live);
    until("HELD FOR EVER: the frame waits for a record", || {
        m.execution_held_frame().is_none()
    })
    .await;
    assert_eq!(archive.asked.load(Ordering::SeqCst), 0);
    assert!(!m.execution_unfinished(), "something of the frame is left");
    assert_eq!((m.last_materialized_frame(), archive.checks()), (4, 0));
    let pull = prover_tree_pull(Some(m.as_ref()), true);
    assert_eq!(
        pull,
        ProverTreePull::Pull {
            mismatch_recovery: true,
            fork: None,
        },
        "HELD FOR EVER: the frame waits for a record and the tree is not pulled"
    );
}

// The next frame needs a record no archive serves, and its proof check runs:
// the node stops for the record at once, not once the check ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_none_serves_stops_the_node_while_a_proof_is_checked() {
    let (mut archive, m, fifth) = restarted_without_a_record();
    assert!(m.awaits_finalized_proofs(&fifth), "setup: it waits");
    archive.record_floor = Some(3);
    let (_signals, live) = archive.worker(&m, &archive.rig.ingest, 5);
    let stopped = tokio::time::timeout(LIMIT, live).await;
    let error = stopped.expect("RECORD BEHIND THE CHECK: the node does not stop");
    let error = format!("{:#}", error.unwrap_err());
    assert!(error.contains("no archive serves a record"), "{error}");
    assert_eq!(m.proof_awaited_frame(), Some(5), "the check has no answer");
}

// Far behind the head no attempt is made on a branch, so a frame whose
// verdicts nobody asked for has its proof checked by the execution in place,
// under the frame lock. The loop asks first and holds nothing meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_catch_up_checks_a_proof_outside_the_frame_lock() {
    let archive = Archive::new();
    archive.store(&archive.second, vec![shield()]);
    let m = archive.rig.source.clone();
    let (_signals, live) = archive.worker(&m, &archive.rig.ingest, 40);
    tokio::spawn(live);
    until("the proof is not checked", || archive.checks() == 1).await;
    assert_eq!(
        quil_types::global_execution::frame_lock_holder(),
        None,
        "LIVE CHECKS IN EXECUTION: the frame lock is held while a proof is checked"
    );
    assert_eq!(m.proof_awaited_frame(), Some(3));
    archive.refuse_the_proof();
    until("the frame does not execute", || {
        m.last_materialized_frame() == 3
    })
    .await;
    assert_eq!(archive.checks(), 1, "checked again");
}

// The last canonical frame carried a session header and nothing follows it:
// its own headers still move their shards, since proposals and votes on it
// wait for that, and the pass that finds no next frame would end first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_canonical_frame_settles_though_no_frame_follows() {
    use quil_execution::global_intrinsic::handoff;
    // Read once in this process; the loop runs on a thread of its own.
    std::env::set_var("QUIL_PRESENCE_REPORT_FRAME", "0");
    std::env::set_var("QUIL_FOLLOW_EXECUTED_TIP_FRAME", "3");
    handoff::init_presence_report_frame(1);
    assert_eq!(handoff::init_follow_executed_tip_frame(1), 3);
    let archive = Archive::new();
    let header = archive.rig.certified(1, 2);
    archive.rig.admit_body(&header);
    archive.store(&archive.second, vec![single(header)]);
    let m = archive.rig.reopened();

    let (_signals, live) = archive.worker(&m, &archive.rig.ingest, 3);
    tokio::spawn(live);
    until("setup: the frame does not execute", || {
        m.last_materialized_frame() == 3
    })
    .await;
    until("NEVER SETTLED: its header did not move its shard", || {
        archive.rig.height() == 1
    })
    .await;
}

/// Set the follow executed tip frame, read once in this process: the loop runs
/// on a thread of its own.
fn follow_from_frame_3() {
    use quil_execution::global_intrinsic::handoff;
    std::env::set_var("QUIL_PRESENCE_REPORT_FRAME", "0");
    std::env::set_var("QUIL_FOLLOW_EXECUTED_TIP_FRAME", "3");
    handoff::init_presence_report_frame(1);
    assert_eq!(handoff::init_follow_executed_tip_frame(1), 3);
}

// The archive has nothing to execute and its loop is idle when a reconcile
// adopts the state after frame 3, whose record it holds and never executes. No
// frame follows, so only the adoption can wake the loop, and what frame 3's
// header names has yet to move its shard: until it does, proposals and votes
// on frame 3 wait here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_adopted_frame_settles_though_no_frame_follows() {
    follow_from_frame_3();
    let archive = Archive::new();
    let header = archive.rig.certified(1, 2);
    archive.rig.admit_body(&header);
    let m = archive.rig.reopened();

    let (signals, live) = archive.worker(&m, &archive.rig.ingest, 2);
    m.set_catchup_sender(signals.clone());
    tokio::spawn(live);
    until("setup: the loop does not come to rest", || {
        archive.probe.snapshot().idle()
    })
    .await;
    archive.adopt_third(&m, header);

    until(
        "NOT WOKEN: the adopted frame's header did not move its shard",
        || archive.rig.height() == 1,
    )
    .await;
}

// A process starts at the state after frame 3, which moved no shard yet, and
// nothing tells its loop of a frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_started_archive_settles_its_cursor_frame_unasked() {
    follow_from_frame_3();
    let archive = Archive::new();
    let header = archive.rig.certified(1, 2);
    archive.rig.admit_body(&header);
    let m = archive.rig.reopened();
    archive.adopt_third(&m, header);

    let (_signals, live) = archive.untold_worker(&m, &archive.rig.ingest);
    tokio::spawn(live);
    until(
        "NO FIRST PASS: the cursor frame's header did not move its shard",
        || archive.rig.height() == 1,
    )
    .await;
}
