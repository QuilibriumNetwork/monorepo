//! A shard whose GLOBAL frames cannot be read takes no committee: read as
//! none stored, its committee was the one at its own frame's number, an
//! unrelated GLOBAL frame.
use super::proof_units_tests::anchor_at;
use super::shield_hold_tests::{half, rig, Proofs, Rig};
use super::*;
use quil_consensus::leader_provider::LeaderProvider as _;
use quil_store::encoding::{clock_global_frame_key, clock_global_latest_index};

/// The latest GLOBAL frame.
const LATEST: u64 = 102;

/// A shard with its GLOBAL frames in a store of their own.
fn shard() -> (Rig, quil_store::RocksDb) {
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let mut rig = rig(half(false), Proofs::Unconfigured);
    let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
    rig.leader.global_anchor_store = clock.clone();
    rig.engine.global_anchor_store = clock;
    (rig, db)
}

/// The keys whose failed read hides the anchor: the head's index, and the
/// frame the margin below the head.
fn anchor_keys() -> [Vec<u8>; 2] {
    [
        clock_global_latest_index().to_vec(),
        clock_global_frame_key(LATEST - GLOBAL_ANCHOR_SAFETY_MARGIN).to_vec(),
    ]
}

#[tokio::test]
async fn a_leader_without_a_readable_anchor_names_no_committee_and_proposes_nothing() {
    let (rig, db) = shard();
    let genesis = quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap();
    assert!(
        rig.leader.get_next_leaders(None).is_err(),
        "setup: no prover"
    );
    anchor_at(&rig, LATEST);
    for key in anchor_keys() {
        db.inner().fail_reads_of(Some(&key));
        let leaders = rig.leader.get_next_leaders(None);
        let proposed = rig
            .leader
            .prove_next_state(1, &rig.leader.filter, 0, &genesis.to_vec())
            .map(|_| ());
        db.inner().fail_reads_of(None);
        assert!(leaders.is_err(), "LEADERS-AT-NO-ANCHOR: {leaders:?}");
        // Any other error ends the shard's event loop.
        assert!(
            matches!(&proposed, Err(QuilError::NoVote(why)) if why.contains("GLOBAL anchor")),
            "PROPOSED-AT-NO-ANCHOR: {proposed:?}"
        );
    }
    assert!(rig.leader.get_next_leaders(None).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn consensus_does_not_start_without_a_readable_anchor() {
    let (mut rig, db) = shard();
    anchor_at(&rig, LATEST);
    let signer = || Box::new(quil_crypto::FalconSigner::generate());
    for key in anchor_keys() {
        db.inner().fail_reads_of(Some(&key));
        let refused = rig.engine.start_consensus_cw(signer()).await.is_err();
        db.inner().fail_reads_of(None);
        assert!(
            refused && rig.engine.cw_committee_fp.is_none(),
            "COMMITTEE-AT-NO-ANCHOR: refused {refused}"
        );
    }
    let started = rig.engine.start_consensus_cw(signer()).await;
    assert!(rig.engine.cw_committee_fp.is_some(), "setup: no committee");
    if let Ok(host) = started {
        host.shutdown_and_join().await.unwrap();
    }
}

/// Read as anchor 0, before the cutover, a worker past it went on to propose
/// and vote on roots of the old layout.
#[tokio::test]
async fn an_unreadable_anchor_defers_the_unified_cutover() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let (mut rig, db) = shard();
    let cutover = quil_execution::global_intrinsic::materialize::unified_tree_cutover_frame();
    let latest = cutover + GLOBAL_ANCHOR_SAFETY_MARGIN;
    anchor_at(&rig, latest);
    let folded_at = Arc::new(AtomicU64::new(0));
    let hook = folded_at.clone();
    rig.engine.unified_cutover_hook = Some(Arc::new(move |_: &[u8], frame| {
        hook.store(frame, Ordering::SeqCst);
        true
    }));
    let unified = |rig: &Rig| rig.engine.hypergraph.as_ref().unwrap().unified_tree();
    for key in [
        clock_global_latest_index().to_vec(),
        clock_global_frame_key(cutover).to_vec(),
    ] {
        db.inner().fail_reads_of(Some(&key));
        let settled = rig.engine.maybe_flip_unified_at_cutover();
        db.inner().fail_reads_of(None);
        assert!(!settled, "CUTOVER-NOT-DEFERRED");
        assert!(!unified(&rig) && folded_at.load(Ordering::SeqCst) == 0);
    }
    assert!(rig.engine.maybe_flip_unified_at_cutover());
    assert!(unified(&rig), "the next readable anchor flips it");
    // The only frame stored, so the anchor.
    assert_eq!(folded_at.load(Ordering::SeqCst), latest);
}

/// A committee nobody can read is no changed one: the running instance is
/// not stopped for it.
#[tokio::test]
async fn an_unreadable_anchor_keeps_the_running_committee() {
    let (mut rig, db) = shard();
    anchor_at(&rig, LATEST);
    // The instance of another committee than the anchor's.
    rig.engine.cw_committee_fp = Some([1; 32]);
    for key in anchor_keys() {
        db.inner().fail_reads_of(Some(&key));
        let changed = rig.engine.changed_committee();
        db.inner().fail_reads_of(None);
        assert_eq!(changed, None, "INSTANCE-REPLACED-UNREAD");
    }
    let members = rig.engine.changed_committee();
    let members = members.expect("the next readable anchor shows the change");
    rig.engine.cw_committee_fp = Some(AppConsensusEngine::committee_fp(&members));
    assert_eq!(rig.engine.changed_committee(), None, "the same committee");
}
