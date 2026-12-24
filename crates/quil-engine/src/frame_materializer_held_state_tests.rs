//! GLOBAL proposes, votes and publishes over any number of applications that
//! already live: what an execution is charged for is what its frames change.
use super::*;

#[path = "frame_materializer_kept_prefix_tests.rs"]
mod kept_prefix_tests;

/// Applications that live before the frames under test. Each is several
/// metadata entries, so together they are past the 100,000 of the caps a node
/// runs with, which these tests keep.
const LIVE: u32 = 12_000;

fn deploy_payment() -> PaidDeploy {
    let mut paid = PaidDeploy::new(&Rig::token_deploy());
    // Above the price of a deploy over this state.
    paid.claim.settlement = 1 << 100;
    paid
}

/// A genesis of `live` applications of one vertex each, one of which pays for
/// [`deploy_payment`].
fn genesis(signer: &quil_crypto::FalconSigner, live: u32) -> Fixture {
    Fixture::seeded(Some(signer.public_key()), |crdt| {
        deploy_payment().seed(crdt);
        for n in 0..live {
            let mut app_address = [0x11; 32];
            // The first byte spreads them over the GLOBAL trees.
            app_address[0] = n as u8 & 0x7f;
            app_address[1..5].copy_from_slice(&n.to_be_bytes());
            let location = quil_hypergraph::Location {
                app_address,
                data_address: [1; 32],
            };
            crdt.add_vertex(&location, b"deployed").unwrap();
        }
    })
}

/// A member with the caps a node runs with.
fn member(signer: &Arc<quil_crypto::FalconSigner>, fixture: Fixture) -> Rig {
    let mut rig = Rig::over(signer.clone(), fixture);
    rig.executor = Arc::new(
        GlobalParentExecutor::new(
            rig.source.clone(),
            rig.leader.clone(),
            0,
            0,
            rig.genesis,
            GlobalParentLimits::default(),
        )
        .with_trial_clock(Arc::new(|| std::time::Duration::ZERO)),
    );
    rig
}

/// Frame 1 of `rig`, with the paid deploy.
fn deploying(rig: &Rig) -> GlobalFrame {
    let genesis = rig.clock.get_global_clock_frame(0).unwrap();
    let root = genesis.header.unwrap().prover_tree_commitment;
    let mut frame = state_frame(&rig.source, 1, 41, rig.genesis);
    frame
        .requests
        .push(deploy_payment().bundle(&rig.source.hypergraph, root.try_into().unwrap()));
    body_root(&mut frame);
    frame
}

/// `leader` proposes on `parent` and `voter` votes for what it proposed.
#[track_caller]
fn proposes_and_votes(leader: &Rig, voter: &Rig, parent: &GlobalFrame) -> GlobalFrame {
    let context = leader.context(parent);
    let proposed = leader.seam(parent).propose_with_context(context);
    let Some((digest, bytes)) = proposed else {
        let number = parent.header.as_ref().unwrap().frame_number;
        let refused = leader
            .executor
            .prepare(context, number, &leader.blocks, &leader.verifier, true)
            .map(|_| ())
            .map_err(|error| error.to_string());
        panic!("HELD-PROPOSE: no proposal: {refused:?}");
    };
    assert!(
        voter
            .seam(parent)
            .verify_with_context(context, digest, Some(bytes.clone())),
        "HELD-VOTE: no vote"
    );
    crate::consensus_wire::decode_global_frame(&bytes).unwrap()
}

#[test]
fn global_proposes_votes_and_publishes_over_more_applications_than_a_branch_may_add() {
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let rig = member(&signer, genesis(&signer, LIVE));
    let mut parent = deploying(&rig);
    rig.put(&parent);
    proposes_and_votes(&rig, &rig, &parent);
    certify(&mut parent, &signer, 0);
    let published = rig.executor.finalize_frame(&parent, &rig.verifier);
    assert!(
        matches!(published, Ok(Some(_))),
        "HELD-PUBLISH: {:?}",
        published.err()
    );
    assert_eq!(rig.source.last_materialized_frame(), 1);
    proposes_and_votes(&rig, &rig, &parent);
}

/// A process that restarted holds the metadata of the applications it has
/// touched since; one that kept running holds that of every one.
#[test]
fn a_member_that_restarted_and_one_that_did_not_accept_the_same_frames() {
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let running = member(&signer, genesis(&signer, LIVE));
    let stopped = genesis(&signer, LIVE).db;
    let restarted = member(&signer, Fixture::restarted(stopped));
    assert_eq!(running.genesis, restarted.genesis);
    let mut parent = deploying(&running);
    for member in [&running, &restarted] {
        member.put(&parent);
    }
    proposes_and_votes(&running, &restarted, &parent);
    proposes_and_votes(&restarted, &running, &parent);
    certify(&mut parent, &signer, 0);
    for member in [&running, &restarted] {
        let published = member.executor.finalize_frame(&parent, &member.verifier);
        assert!(
            matches!(published, Ok(Some(_))),
            "HELD-PUBLISH: {:?}",
            published.err()
        );
    }
    assert_eq!(
        running
            .source
            .hypergraph
            .global_commitments_checked()
            .unwrap(),
        restarted
            .source
            .hypergraph
            .global_commitments_checked()
            .unwrap()
    );
    assert_eq!(
        running.source.hypergraph.total_size(),
        restarted.source.hypergraph.total_size()
    );
    proposes_and_votes(&running, &restarted, &parent);
    proposes_and_votes(&restarted, &running, &parent);
}
