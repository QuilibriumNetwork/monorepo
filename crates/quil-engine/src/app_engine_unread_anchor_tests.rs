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
