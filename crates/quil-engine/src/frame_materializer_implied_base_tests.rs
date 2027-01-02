//! An ancestor Simplex finalized only through a certified descendant has no
//! certificate of its own. Publishing it makes it the canonical head, and
//! every execution that starts from that head asks for a certificate. These
//! tests run such an ancestor and its descendant through the executions a
//! node has (private for a proposal or vote, atomic at publication, in place)
//! and compare the state each reaches.
//!
//! Some assert what the code does today where that is wrong: their comments
//! start with `Today` and name the correct outcome.

use super::*;

#[path = "frame_materializer_settle_tests.rs"]
mod settle_tests;

const NO_CERTIFICATE: &str = "GLOBAL execution base is not finalized by its committee";
const OTHER_STATE: &str = "GLOBAL finalization does not extend the executed parent";
const RETRYING: &str = "atomic GLOBAL finalization unavailable; retrying";

/// What a child of the executed frame declares of its parent's state.
#[derive(Clone, Debug, PartialEq)]
struct Declared {
    prover: String,
    auxiliary: Vec<String>,
}

impl Declared {
    fn by(frame: &GlobalFrame) -> Self {
        let header = frame.header.as_ref().unwrap();
        Self {
            prover: hex::encode(&header.prover_tree_commitment),
            auxiliary: header
                .prover_tree_aux_roots
                .iter()
                .map(hex::encode)
                .collect(),
        }
    }

    /// The state `source` holds.
    fn held(source: &FrameMaterializer) -> Self {
        Self::by(&state_frame(source, 0, 0, digest_from_identity([0; 32])))
    }
}

/// Archives of one network at genesis, and frame 1: it carries a shard header
/// whose reward moves the prover tree, and has no certificate.
struct Network {
    global: Arc<quil_crypto::FalconSigner>,
    shard: quil_crypto::FalconSigner,
    ancestor: GlobalFrame,
}

impl Network {
    fn new() -> Self {
        let global = Arc::new(quil_crypto::FalconSigner::generate());
        let shard = quil_crypto::FalconSigner::generate();
        let rig = Rig::over(global.clone(), rewarding_fixture(&global, &shard, false));
        let ancestor = with_shard_header(state_frame(&rig.source, 1, 41, rig.genesis), &shard);
        Self {
            global,
            shard,
            ancestor,
        }
    }

    /// An archive at genesis that holds frame 1 as consensus leaves it: in
    /// its block store and as a candidate.
    fn archive(&self) -> Rig {
        let fixture = rewarding_fixture(&self.global, &self.shard, false);
        let rig = Rig::over(self.global.clone(), fixture);
        hold(&rig, &self.ancestor);
        rig
    }

    /// A node that executed frame 1 in place, `ingested` telling whether the
    /// application frame its publication sequences was ingested first.
    fn executed(&self, ingested: bool) -> Fixture {
        let twin = rewarding_fixture(&self.global, &self.shard, ingested);
        twin.source.materialize(&self.ancestor).unwrap();
        twin
    }

    /// Frame 2 as a leader over `parent_state` builds it, certified. It
    /// carries the shard's next header, so it moves the prover tree too.
    fn descendant(&self, parent_state: &FrameMaterializer) -> GlobalFrame {
        let rank = self.ancestor.header.as_ref().unwrap().rank;
        let frame = state_frame(parent_state, 2, rank + 5, id(&self.ancestor));
        let mut frame = with_shard_header_of(frame, &self.shard, 2);
        certify_parent(&mut frame, &self.global, 0, rank);
        frame
    }
}

fn hold(rig: &Rig, frame: &GlobalFrame) {
    rig.put(frame);
    rig.clock
        .put_global_clock_frame_candidate(frame, &crate::cw_global_seams::NoopTxn)
        .unwrap();
}

/// A pipeline of `rig` that ingests one application frame of the rewarded
/// shard before the first frame it publishes, as an archive that held the
/// application frame back until then does.
fn ingesting_pipeline(rig: &Rig) -> GlobalFinalizationPipeline {
    let (pipeline, _) = pipeline(rig, vec![], 8);
    let crdt = rig.source.hypergraph.clone();
    let done = AtomicBool::new(false);
    pipeline.with_sequenced_ingest(sequenced(
        move |_: &GlobalFrame| -> quil_types::error::Result<bool> {
            if !done.swap(true, Ordering::SeqCst) {
                grow(&crdt)?;
            }
            Ok(true)
        },
    ))
}

fn publish_ancestor(pipeline: &GlobalFinalizationPipeline, ancestor: &GlobalFrame) {
    let FinalizationStep::Published { frame, .. } = pipeline.step(1) else {
        panic!("the ancestor must publish");
    };
    assert_eq!(&frame, ancestor);
}

/// Step frame 2 until the pipeline stops retrying: the retries, and the step
/// that ended them.
fn step_descendant(pipeline: &GlobalFinalizationPipeline) -> (usize, FinalizationStep) {
    let mut retries = 0;
    loop {
        match pipeline.step(2) {
            FinalizationStep::Retry(_) if retries < 8 => retries += 1,
            step => return (retries, step),
        }
    }
}

/// The state a leader's private execution through `parent` declares, after a
/// vote's private execution accepted the state `in_place` holds.
fn declared_privately(rig: &Rig, parent: &GlobalFrame, in_place: &FrameMaterializer) -> Declared {
    let context = rig.context(parent);
    let number = parent.header.as_ref().unwrap().frame_number;
    let prepare = |for_proposal| {
        rig.executor
            .prepare(context, number, &rig.blocks, &rig.verifier, for_proposal)
            .map_err(|error| error.to_string())
            .unwrap()
    };
    let child = state_frame(in_place, number + 1, context.view, context.parent);
    let vote = prepare(false);
    assert!(
        vote.matches_child(child.header.as_ref().unwrap()),
        "ROOTS: a vote's private execution of frame {number} differs from the one in place"
    );
    drop(vote);
    let state = prepare(true).prove(&[]).unwrap();
    Declared::by(&crate::cw_global_seams::global_frame_from_state(&state))
}

/// The step after [`a_certified_descendant_publishes_its_notarized_ancestor`].
///
/// Today the descendant is never published atomically: its base, the ancestor
/// it finalized itself, has no certificate, so three attempts are refused and
/// the worker executes it in place. Correct: the descendant's certificate
/// finalizes the ancestor, so the first attempt publishes it.
#[test]
fn the_descendant_of_an_implied_ancestor_executes_in_place_after_three_refusals() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::paying();
    let ancestor = rig.paid_deploy();
    hold(&rig, &ancestor);
    let expected = rig.expected();
    expected.source.materialize(&ancestor).unwrap();
    let rank = ancestor.header.as_ref().unwrap().rank;
    let mut descendant = state_frame(&expected.source, 2, rank + 5, id(&ancestor));
    certify_parent(&mut descendant, &rig.signer, 0, rank);
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    assert!(pipeline.offer(descendant.clone()));
    publish_ancestor(&pipeline, &ancestor);
    assert_eq!(
        Declared::held(&rig.source),
        Declared::by(&descendant),
        "the descendant extends the published state: only its base is refused"
    );

    let (retries, step) = step_descendant(&pipeline);
    assert!(
        matches!(step, FinalizationStep::Legacy),
        "IMPLIED-BASE: the descendant did not go in place"
    );
    assert_eq!(retries, 2, "the third refusal hands it over");
    let counts = rig.source.execution_counts();
    assert_eq!((counts.atomic_published, counts.atomic_failed), (1, 3));
    let refused = logs.lines_with(RETRYING);
    assert!(
        !refused.is_empty() && refused.iter().all(|line| line.contains(NO_CERTIFICATE)),
        "{refused:?}"
    );

    assert!(
        pipeline.attempted(2),
        "the worker does not attempt it again"
    );
    rig.source.materialize(&descendant).unwrap();
    assert!(pipeline.finish_legacy(&descendant));
    assert_eq!(rig.source.last_materialized_frame(), 2);
    assert!(!rig.source.prover_root_mismatch_detected());
}

/// Without application frames to ingest, private execution, publication
/// through the descendant and in-place execution reach one state, after the
/// ancestor and after the descendant.
#[test]
fn an_implied_ancestor_and_its_descendant_reach_one_state_on_every_path() {
    let network = Network::new();
    let private = network.archive();
    let genesis = Declared::held(&private.source);
    let in_place = network.executed(false);
    let after_ancestor = Declared::held(&in_place.source);
    assert_ne!(after_ancestor, genesis, "frame 1 moves the prover tree");
    assert_eq!(
        declared_privately(&private, &network.ancestor, &in_place.source),
        after_ancestor,
        "ROOTS: private and in-place execution of the ancestor differ"
    );

    let descendant = network.descendant(&in_place.source);
    let publisher = network.archive();
    let (pipeline, _) = pipeline(&publisher, vec![], 8);
    assert!(pipeline.offer(descendant.clone()));
    publish_ancestor(&pipeline, &network.ancestor);
    assert_eq!(
        Declared::held(&publisher.source),
        after_ancestor,
        "ROOTS: publication and in-place execution of the ancestor differ"
    );

    in_place.source.materialize(&descendant).unwrap();
    let after_descendant = Declared::held(&in_place.source);
    assert_ne!(
        after_descendant, after_ancestor,
        "frame 2 moves the prover tree"
    );
    private.put(&descendant);
    assert_eq!(
        declared_privately(&private, &descendant, &in_place.source),
        after_descendant,
        "ROOTS: private and in-place execution of the descendant differ"
    );
    // Today publication hands the descendant over; see
    // the_descendant_of_an_implied_ancestor_executes_in_place_after_three_refusals.
    assert!(matches!(
        step_descendant(&pipeline).1,
        FinalizationStep::Legacy
    ));
    publisher.source.materialize(&descendant).unwrap();
    assert_eq!(
        Declared::held(&publisher.source),
        after_descendant,
        "ROOTS: the publishing archive and in-place execution of the descendant differ"
    );
    for source in [&*publisher.source, &in_place.source] {
        assert!(!source.prover_root_mismatch_detected());
    }
}

/// Frame 2, proposed and voted on over frame 1 before anything finalized
/// frame 1, and then certified. `certified` gives frame 1 a certificate too.
/// Returns why frame 2's first atomic attempt was refused.
fn descendant_proposed_before_the_ingest(certified: bool) -> String {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let mut network = Network::new();
    if certified {
        certify(&mut network.ancestor, &network.global, 0);
    }
    let ancestor = &network.ancestor;
    let rank = ancestor.header.as_ref().unwrap().rank;
    let without_ingest = Declared::held(&network.executed(false).source);
    let with_ingest = Declared::held(&network.executed(true).source);
    assert_ne!(without_ingest, with_ingest, "the ingest moves the reward");

    // Both archives wait for ingest, but only while a finalized frame waits
    // to publish, and none is finalized yet.
    let leader = network.archive();
    let _leader_pipeline = ingesting_pipeline(&leader);
    let context = leader.context(ancestor);
    let mut descendant = proposed(leader.seam(ancestor).propose_with_context(context))
        .expect("a leader proposes on a parent not finalized here");
    assert_eq!(Declared::by(&descendant), without_ingest);
    let archive = network.archive();
    let pipeline = ingesting_pipeline(&archive);
    assert_eq!(
        vote_on(&archive.seam(ancestor), context, &descendant),
        Ok(true),
        "a voter accepts the state executed without the ingest"
    );

    certify_parent(&mut descendant, &network.global, 0, rank);
    if certified {
        assert!(pipeline.offer(ancestor.clone()));
    }
    assert!(pipeline.offer(descendant.clone()));
    publish_ancestor(&pipeline, ancestor);
    let published = Declared::held(&archive.source);
    assert_eq!(
        published, with_ingest,
        "INGEST: publication ingests before it executes the ancestor"
    );
    assert_ne!(
        published,
        Declared::by(&descendant),
        "the committee certified a parent state no archive published"
    );

    let (retries, step) = step_descendant(&pipeline);
    assert!(matches!(step, FinalizationStep::Legacy));
    assert_eq!(retries, 2);
    assert!(!archive.source.prover_root_mismatch_detected());
    archive.source.materialize(&descendant).unwrap();
    assert_eq!(archive.source.last_materialized_frame(), 2);
    assert!(
        archive.source.prover_root_mismatch_detected(),
        "in place the certified frame executes over another state than it declares"
    );
    logs.lines_with(RETRYING).remove(0)
}

/// Below the follow executed tip frame a proposal made before the certificate
/// executes the ancestor without the application frames its publication
/// ingests, voters accept it, and the certified descendant declares a prover
/// root no archive publishes. From that frame on the declared root is the one
/// publication reaches:
/// `settle_tests::a_child_proposed_before_its_parent_published_declares_the_published_state`.
///
/// The missing certificate is not the cause: with one, the first refusal
/// names the state instead, and the same mismatch follows.
#[test]
fn a_descendant_proposed_before_its_ancestors_ingest_declares_a_root_no_archive_publishes() {
    let refused = descendant_proposed_before_the_ingest(false);
    assert!(refused.contains(NO_CERTIFICATE), "{refused}");
    let refused = descendant_proposed_before_the_ingest(true);
    assert!(refused.contains(OTHER_STATE), "{refused}");
}

/// Today no proposal or vote runs on a head without a certificate: each is
/// refused at once, in every view, until a certified frame is the executed
/// head or a certified copy replaces the head's record. No number of refusals
/// ends it. Correct: the head is final through its descendant, so both run on
/// it as on a certified one.
#[test]
fn an_uncertified_head_refuses_proposals_and_votes_until_a_certified_one() {
    let refusal = |rig: &Rig, context, number| {
        rig.executor
            .prepare(context, number, &rig.blocks, &rig.verifier, true)
            .err()
            .map_or_else(String::new, |error| error.to_string())
    };
    // Ended by the descendant, or by a certified copy of the head.
    for replaced in [false, true] {
        let network = Network::new();
        let in_place = network.executed(false);
        let descendant = network.descendant(&in_place.source);
        let rig = network.archive();
        let (pipeline, _) = pipeline(&rig, vec![], 8);
        assert!(pipeline.offer(descendant.clone()));
        publish_ancestor(&pipeline, &network.ancestor);

        let seam = rig
            .seam(&network.ancestor)
            .with_publication_priority(Duration::ZERO);
        let mut context = rig.context(&network.ancestor);
        for view in 73..93 {
            context.view = view;
            let child = state_frame(&in_place.source, 2, view, context.parent);
            let refused = refusal(&rig, context, 1);
            assert!(
                refused.contains(NO_CERTIFICATE),
                "HEAD-REFUSED: view {view} on a head without a certificate: {refused:?}"
            );
            assert_eq!(vote_on(&seam, context, &child), Ok(false), "view {view}");
            assert!(seam.propose_with_context(context).is_none(), "view {view}");
        }

        if replaced {
            let mut copy = network.ancestor.clone();
            certify(&mut copy, &network.global, 0);
            assert!(
                !rig.verifier.holds_global_block(&rig.clock, &copy),
                "the record without a certificate is replaced by a certified copy"
            );
            save(rig.clock.as_ref(), &copy);
            let child = state_frame(&in_place.source, 2, context.view, context.parent);
            assert_eq!(vote_on(&seam, context, &child), Ok(true));
            assert!(seam.propose_with_context(context).is_some());
            assert!(matches!(
                pipeline.step(2),
                FinalizationStep::Published { .. }
            ));
            continue;
        }

        // A parent above that head is refused through it, once the vote has
        // yielded to the pending publication, as it does once in every view.
        rig.put(&descendant);
        let context = rig.context(&descendant);
        let seam = rig
            .seam(&descendant)
            .with_publication_priority(Duration::ZERO);
        in_place.source.materialize(&descendant).unwrap();
        let child = state_frame(&in_place.source, 3, context.view, context.parent);
        assert!(refusal(&rig, context, 2).contains(NO_CERTIFICATE));
        assert!(vote_on(&seam, context, &child).is_err());
        assert_eq!(vote_on(&seam, context, &child), Ok(false));

        assert!(matches!(
            step_descendant(&pipeline).1,
            FinalizationStep::Legacy
        ));
        rig.source.materialize(&descendant).unwrap();
        assert!(pipeline.finish_legacy(&descendant));
        assert_eq!(vote_on(&seam, context, &child), Ok(true));
        assert!(seam.propose_with_context(context).is_some());
    }
}
