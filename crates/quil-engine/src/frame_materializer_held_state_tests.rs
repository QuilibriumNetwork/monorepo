//! GLOBAL proposes, votes and publishes over any number of applications that
//! already live: what an execution is charged for is what its frames change.
use super::*;
use crate::frame_materializer::selected_parent::UNREAD_TRIAL_METADATA;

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

/// A frame 1 on `rig` that carries `raw`.
fn frame_carrying(rig: &Rig, raw: &[u8]) -> GlobalFrame {
    let mut frame = state_frame(&rig.source, 1, 41, rig.genesis);
    frame
        .requests
        .push(crate::consensus_wire::decode_message_bundle(raw).unwrap());
    body_root(&mut frame);
    frame
}

/// Voters weigh no frame they vote on, so a certified one may add more than
/// a leader puts in its own. It is executed as an ancestor, in a process that
/// restarted too, carries children with messages, and is published.
#[test]
fn a_certified_frame_past_one_frames_metadata_is_built_on_and_published() {
    let (mut rig, raw) = rig_with_paid_bundles(&[&[0; 4], &[0]]);
    let mut parent = frame_carrying(&rig, &raw[0]);
    let added = added_metadata(&rig, &[&parent])[0];
    for process in ["running", "restarted"] {
        if process == "restarted" {
            rig = Rig::over(rig.signer.clone(), Fixture::restarted(rig.db.clone()));
        }
        rig.executor = metadata_capped_executor(&rig, added - 1);
        rig.put(&parent);
        assert!(rig.collector.add_message(1, raw[1].clone()));
        let child = proposes_and_votes(&rig, &rig, &parent);
        assert_eq!(
            carried(&child.requests),
            vec![raw[1].clone()],
            "OVER-CHILD: {process}: the child leaves the pending message out"
        );
        let executed = executes_as_parent(&rig, &rig.executor, &child);
        assert_eq!(executed, Ok(()), "OVER-GRANDCHILD: {process}");
    }
    certify(&mut parent, &rig.signer, 0);
    let published = rig.executor.finalize_frame(&parent, &rig.verifier);
    assert!(
        matches!(published, Ok(Some(_))),
        "OVER-PUBLISH: {:?}",
        published.err()
    );
    assert_eq!(rig.source.last_materialized_frame(), 1);
    let child = proposes_and_votes(&rig, &rig, &parent);
    assert_eq!(carried(&child.requests), vec![raw[1].clone()]);
}

/// The most a frame of the cheapest deploys can add is within what an
/// ancestry may.
#[test]
fn the_largest_frame_of_deploys_is_within_an_ancestrys_metadata() {
    let (rig, raw) = rig_with_paid_bundles(&[&[0; 2], &[0; 10]]);
    let [few, many] = [&raw[0], &raw[1]].map(|raw| {
        let frame = frame_carrying(&rig, raw);
        let mut branch = rig.source.capture_execution_branch(limits()).unwrap();
        assert_eq!(branch.materialize(&frame).unwrap().processed, 1);
        let crdt = branch.execution().manager().crdt();
        let added = crdt.execution_metadata_usage().unwrap();
        let written = branch.storage_usage();
        [
            raw.len(),
            added.entries,
            added.bytes,
            written.delta_entries,
            written.delta_bytes,
        ]
    });
    // Eight more deploys in one bundle: what one adds, rounded up.
    let [size, entries, bytes, delta_entries, delta_bytes] =
        std::array::from_fn(|at| (many[at] - few[at]).div_ceil(8));
    let limits = GlobalParentLimits::default();
    let deploys = (limits.branch.max_frame_bytes / size).min(limits.branch.max_frame_items);
    let ancestry = limits.ancestry_branch().execution.state;
    let figures = format!(
        "FRAME-BOUND: a deploy of {size} bytes adds {entries} entries and {bytes} bytes of \
         metadata, {delta_entries} entries and {delta_bytes} bytes of delta; {deploys} fit a frame"
    );
    println!("{figures}");
    assert!(
        deploys * entries <= ancestry.max_metadata_entries
            && deploys * bytes <= ancestry.max_metadata_bytes
            && deploys * delta_entries <= ancestry.overlay.max_delta_entries
            && deploys * delta_bytes <= ancestry.overlay.max_delta_bytes,
        "{figures}"
    );
}

/// What each of `frames`, executed in turn over the rig's published state,
/// adds to the metadata of the state it executes on.
fn added_metadata(rig: &Rig, frames: &[&GlobalFrame]) -> Vec<usize> {
    let mut branch = rig.source.capture_execution_branch(limits()).unwrap();
    frames
        .iter()
        .map(|frame| {
            let clock = branch.execution().clock_store().clone();
            let txn = clock.new_transaction(false).unwrap();
            clock.put_global_clock_frame(frame, txn.as_ref()).unwrap();
            txn.commit().unwrap();
            branch.materialize(frame).unwrap();
            let crdt = branch.execution().manager().crdt().clone();
            let added = crdt.execution_metadata_usage().unwrap().entries;
            branch = branch.capture_child(limits()).unwrap();
            added
        })
        .collect()
}

/// `limits()` under which a frame may add `entries` metadata entries.
fn metadata_cap(entries: usize) -> crate::frame_materializer::MaterializerBranchLimits {
    let mut capped = limits();
    capped.execution.state.max_metadata_entries = entries;
    capped
}

fn metadata_capped_executor(rig: &Rig, entries: usize) -> Arc<GlobalParentExecutor> {
    Arc::new(
        GlobalParentExecutor::new(
            rig.source.clone(),
            rig.leader.clone(),
            0,
            0,
            rig.genesis,
            GlobalParentLimits {
                branch: metadata_cap(entries),
                ..GlobalParentLimits::default()
            },
        )
        .with_trial_clock(Arc::new(|| std::time::Duration::ZERO)),
    )
}

/// A frame past what one may add is refused under one frame's limits before
/// anything is written, and publishes under those of a final frame, where the
/// shards this node finds halted are no reason to refuse it either.
#[test]
fn a_final_frame_past_one_frames_metadata_is_published() {
    let rig = Rig::new();
    let frame = rig.deploy();
    let added = added_metadata(&rig, &[&frame])[0];
    assert!(added > 1, "the frame adds metadata: {added}");
    let mut capped = metadata_cap(added - 1);
    let publish = |limits| {
        rig.source
            .materialize_atomically(&frame, limits, |_| Ok(true))
    };
    let refused = publish(capped).map(|_| ()).expect_err("PUBLISH-CAP");
    assert!(
        refused
            .to_string()
            .contains("execution metadata budget exceeded"),
        "PUBLISH-CAP: {refused}"
    );
    assert_eq!(rig.source.last_materialized_frame(), 0);
    capped.max_metadata_entries = 1;
    let refused = publish(capped).map(|_| ()).expect_err("PUBLISH-CAP");
    assert!(
        refused
            .to_string()
            .contains("materializer metadata budget exceeded"),
        "PUBLISH-CAP: {refused}"
    );
    let published = publish(capped.for_finalized_frame());
    assert!(
        matches!(published, Ok(Some(_))),
        "PUBLISH-FINAL: {:?}",
        published.err()
    );
    assert_eq!(rig.source.last_materialized_frame(), 1);
}

/// Every cap on what the frames of a branch add up to is one frame's times
/// the ancestors.
#[test]
fn an_ancestry_has_one_frames_limits_for_each_ancestor() {
    let limits = GlobalParentLimits::default();
    let (one, all) = (limits.branch, limits.ancestry_branch());
    let accumulating = |limits: crate::frame_materializer::MaterializerBranchLimits| {
        let (state, registry) = (limits.execution.state, limits.execution.registry);
        [
            state.overlay.max_delta_bytes,
            state.overlay.max_delta_entries,
            state.overlay.max_read_bytes as usize,
            state.overlay.max_read_operations as usize,
            state.overlay.max_record_bytes,
            state.max_metadata_entries,
            state.max_metadata_bytes,
            registry.max_vertices,
            registry.max_input_bytes,
            registry.max_cache_entries,
            registry.max_cache_bytes,
            limits.max_metadata_entries,
            limits.max_metadata_bytes,
        ]
    };
    assert_eq!(
        accumulating(all),
        accumulating(one).map(|cap| cap * limits.max_ancestors),
        "ANCESTRY-CAPS"
    );
    assert!(
        limits.ancestry_bytes() >= (limits.max_ancestors + 1) * one.max_frame_bytes,
        "ANCESTRY-BYTES: the base and the largest ancestors do not fit"
    );
}

/// A leader leaves out what would take its frame past the metadata a frame
/// may add, for members could not execute on that frame as a parent.
#[test]
fn a_proposal_past_one_frames_metadata_is_trimmed_and_one_at_it_is_not() {
    let rig = Rig::paying();
    let parent = rig.deploy();
    rig.put(&parent);
    let empty = proposed_frame(&rig, &rig.executor, &parent);
    let raw = paid_request(&rig);
    assert!(rig.collector.add_message(1, raw.clone()));
    let full = proposed_frame(&rig, &rig.executor, &parent);
    assert_eq!(carried(&full.requests), vec![raw.clone()]);
    let with_empty = added_metadata(&rig, &[&parent, &empty]);
    let with_full = added_metadata(&rig, &[&parent, &full]);
    let at = with_full[1];
    assert!(
        at > with_full[0].max(with_empty[1]),
        "the deploy adds more than the parent or an empty frame: {with_full:?} {with_empty:?}"
    );
    let within = proposed_frame(&rig, &metadata_capped_executor(&rig, at), &parent);
    assert_eq!(
        carried(&within.requests),
        vec![raw.clone()],
        "PROPOSAL-METADATA: a frame at the cap carries its message"
    );
    let trimmed = proposed_frame(&rig, &metadata_capped_executor(&rig, at - 1), &parent);
    assert!(
        trimmed.requests.is_empty(),
        "PROPOSAL-METADATA: a frame past the cap was proved as collected"
    );
    assert_eq!(
        rig.collector.collect_for_rank(1),
        vec![raw],
        "a message a trimmed proposal leaves out stays pending"
    );
}

/// A trial that cannot read what metadata its frame added has not shown that
/// it fits: the message waits.
#[test]
fn a_proposal_whose_metadata_cannot_be_read_is_not_proved_as_collected() {
    let rig = Rig::paying();
    let parent = rig.deploy();
    rig.put(&parent);
    let raw = paid_request(&rig);
    assert!(rig.collector.add_message(1, raw.clone()));
    UNREAD_TRIAL_METADATA.set(true);
    let unread = proposed_frame(&rig, &rig.executor, &parent);
    UNREAD_TRIAL_METADATA.set(false);
    assert!(
        unread.requests.is_empty(),
        "PROPOSAL-UNREAD: a frame of unread metadata was proved as collected"
    );
    let read = proposed_frame(&rig, &rig.executor, &parent);
    assert_eq!(carried(&read.requests), vec![raw]);
}
