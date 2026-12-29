//! From the follow executed tip frame a published GLOBAL frame's own headers
//! move their shards before anything executes on it (it settles). Then private
//! execution, publication, replay and in-place execution of its child read the
//! same sizes, so whatever order certificates, proposals and restarts come in,
//! the root a proposal declares is the one publication reaches.

use super::*;
use crate::vote_tally::{Cause, Votes};
use std::collections::BTreeSet;
use std::sync::Mutex;

#[path = "frame_materializer_reader_rig_tests.rs"]
mod reader_rig_tests;

#[path = "frame_materializer_reader_rule_tests.rs"]
mod reader_rule_tests;

/// This thread's follow executed tip frame, until dropped.
struct FollowTip;

impl FollowTip {
    fn from(frame: u64) -> Self {
        quil_execution::global_intrinsic::handoff::set_follow_executed_tip_frame_for_thread(Some(
            frame,
        ));
        Self
    }
}

impl Drop for FollowTip {
    fn drop(&mut self) {
        quil_execution::global_intrinsic::handoff::set_follow_executed_tip_frame_for_thread(None);
    }
}

/// The rewarded application as an archive's ingest moves it: each GLOBAL
/// frame's header brings one more application frame.
#[derive(Clone)]
struct Shards {
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    /// The GLOBAL frames whose headers moved it, as its store keeps them.
    moved: Arc<Mutex<BTreeSet<u64>>>,
    /// The GLOBAL frame whose application records its archive lacks, or 0.
    lacks: Arc<std::sync::atomic::AtomicU64>,
}

impl Shards {
    fn of(source: &FrameMaterializer) -> Self {
        Self {
            crdt: source.hypergraph.clone(),
            moved: Arc::default(),
            lacks: Arc::default(),
        }
    }

    /// Moves the shards of `number`, or waits for what the archive lacks.
    fn settle(&self, number: u64) -> quil_types::error::Result<bool> {
        if number > 0 && self.lacks.load(Ordering::SeqCst) == number {
            return Ok(false);
        }
        self.apply(number).map(|()| true)
    }

    fn apply(&self, number: u64) -> quil_types::error::Result<()> {
        if number == 0 || !self.moved.lock().unwrap().insert(number) {
            return Ok(());
        }
        let (location, value) = app_data(0x80 + number as u8);
        self.crdt.add_vertex(&location, &value)?;
        self.crdt.commit(0).map(drop)
    }

    /// The hook of an archive: the headers of the frame before from the follow
    /// executed tip frame on, the frame's own below it.
    fn ingest(&self) -> SequencedIngest {
        let (before, settling) = (self.clone(), self.clone());
        sequenced(move |frame: &GlobalFrame| {
            let number = frame.header.as_ref().unwrap().frame_number;
            let from = quil_execution::global_intrinsic::handoff::follow_executed_tip_frame();
            if number > from && !before.settle(number - 1)? {
                return Ok(false);
            }
            if number < from {
                before.apply(number)?;
            }
            Ok(true)
        })
        .with_settle(move |published| settling.settle(published))
    }
}

/// An archive's pipeline over `shards`, and the hook it shares with its
/// catch-up worker.
fn following(rig: &Rig, shards: &Shards) -> (GlobalFinalizationPipeline, SequencedIngest) {
    let ingest = shards.ingest();
    let (pipeline, _) = pipeline(rig, vec![], 8);
    (pipeline.with_sequenced_ingest(ingest.clone()), ingest)
}

/// An archive of `network` that holds frame 1, its shards and its pipeline.
struct Archive {
    rig: Rig,
    shards: Shards,
    pipeline: GlobalFinalizationPipeline,
    ingest: SequencedIngest,
}

impl Archive {
    fn of(network: &Network) -> Self {
        Self::over(network.archive(), None)
    }

    fn over(rig: Rig, shards: Option<Shards>) -> Self {
        let shards = shards.unwrap_or_else(|| Shards::of(&rig.source));
        let (pipeline, ingest) = following(&rig, &shards);
        rig.leader.keep_readers(false);
        Self {
            rig,
            shards,
            pipeline,
            ingest,
        }
    }

    /// Its next process: the same store, nothing of what it held in memory.
    fn restarted(self) -> Self {
        self.restarted_with(None)
    }

    /// [`Self::restarted`], its frame poller listening to `poke`.
    fn restarted_with(self, poke: Option<Arc<crate::poller_poke::PollerPoke>>) -> Self {
        let Self { rig, shards, .. } = self;
        let mut executor = GlobalParentExecutor::new(
            rig.source.clone(),
            rig.leader.clone(),
            0,
            0,
            rig.genesis,
            GlobalParentLimits {
                branch: limits(),
                ..GlobalParentLimits::default()
            },
        )
        .with_trial_clock(Arc::new(|| Duration::ZERO));
        if let Some(poke) = poke {
            executor = executor.with_poller_poke(poke);
        }
        let executor = Arc::new(executor);
        Self::over(Rig { executor, ..rig }, Some(shards))
    }

    fn publish(&self, frame: &GlobalFrame) {
        let number = frame.header.as_ref().unwrap().frame_number;
        assert!(self.pipeline.offer(frame.clone()));
        let step = self.pipeline.step(number);
        assert!(
            matches!(step, FinalizationStep::Published { .. }),
            "setup: frame {number} publishes: {step:?}"
        );
    }

    fn settle(&self, number: u64) {
        assert!(self.ingest.settle(number).unwrap(), "setup: settled");
    }

    fn propose_on(&self, parent: &GlobalFrame) -> Option<GlobalFrame> {
        self.rig.put(parent);
        let context = self.rig.context(parent);
        proposed(self.rig.seam(parent).propose_with_context(context))
    }

    fn vote_on_child_of(
        &self,
        parent: &GlobalFrame,
        canonical: &FrameMaterializer,
    ) -> std::result::Result<bool, quil_cw_consensus::adapters::Deferral> {
        self.rig.put(parent);
        let context = self.rig.context(parent);
        let child = child_of(canonical, parent, context);
        vote_on(&self.rig.seam(parent), context, &child)
    }
}

fn child_of(
    canonical: &FrameMaterializer,
    parent: &GlobalFrame,
    context: ProposalContext,
) -> GlobalFrame {
    let number = parent.header.as_ref().unwrap().frame_number;
    state_frame(canonical, number + 1, context.view, context.parent)
}

/// `network` with a certificate on frame 1.
fn certified_network() -> Network {
    let mut network = Network::new();
    certify(&mut network.ancestor, &network.global, 0);
    network
}

/// A node that executed `frames` in order, each after the shards moved as the
/// follow executed tip rule moves them.
fn canonical(network: &Network, frames: &[&GlobalFrame]) -> Fixture {
    let twin = rewarding_fixture(&network.global, &network.shard, false);
    let ingest = Shards::of(&twin.source).ingest();
    for frame in frames {
        assert!(ingest(frame).unwrap());
        twin.source.materialize(frame).unwrap();
    }
    twin
}

/// Frame 2 of `network`, and the states canonical execution reaches after
/// frame 1 and after it. Without what frame 1's header moved, frame 2 reaches
/// another.
fn second_frame(network: &Network) -> (GlobalFrame, Fixture, Fixture) {
    let first = canonical(network, &[&network.ancestor]);
    let second = network.descendant(&first.source);
    let after = canonical(network, &[&network.ancestor, &second]);
    let unmoved = network.executed(false);
    unmoved.source.materialize(&second).unwrap();
    assert_ne!(
        Declared::held(&unmoved.source),
        Declared::held(&after.source),
        "setup: frame 2's reward reads what frame 1's header moved"
    );
    (second, first, after)
}

fn world_size(frame: &GlobalFrame) -> u64 {
    frame.header.as_ref().unwrap().world_state_size
}

/// Frame 2 is proposed and voted on over frame 1 before anything finalized
/// frame 1, then certified; so is frame 1 itself if `certified`. The state
/// frame 2 declares is the one frame 1 publishes with, and executing it finds
/// no other.
fn proposed_before_its_parent_published(certified: bool) {
    let _follow = FollowTip::from(1);
    let mut network = Network::new();
    let ancestor = &network.ancestor;
    let leader = Archive::of(&network);
    let mut descendant = leader
        .propose_on(ancestor)
        .expect("a leader proposes on a parent not finalized here");
    let archive = Archive::of(&network);
    let context = archive.rig.context(ancestor);
    assert_eq!(
        vote_on(&archive.rig.seam(ancestor), context, &descendant),
        Ok(true)
    );
    let rank = ancestor.header.as_ref().unwrap().rank;
    certify_parent(&mut descendant, &network.global, 0, rank);

    if certified {
        certify(&mut network.ancestor, &network.global, 0);
        assert!(archive.pipeline.offer(network.ancestor.clone()));
    }
    assert!(archive.pipeline.offer(descendant.clone()));
    publish_ancestor(&archive.pipeline, &network.ancestor);
    archive.settle(1);
    let (published, declared) = (
        Declared::held(&archive.rig.source),
        Declared::by(&descendant),
    );
    assert_eq!(
        published, declared,
        "PARTED: frame 1 (certified {certified}) published another state than its child declares"
    );
    assert_eq!(
        archive.rig.source.hypergraph.world_size_at(1),
        Some(world_size(&descendant)),
        "the size at the end of frame 1, not after its headers moved their shards"
    );

    if let FinalizationStep::Legacy = step_descendant(&archive.pipeline).1 {
        archive.rig.source.materialize(&descendant).unwrap();
    }
    assert_eq!(archive.rig.source.last_materialized_frame(), 2);
    assert!(!archive.rig.source.prover_root_mismatch_detected());
}

#[test]
fn a_child_proposed_before_its_parent_published_declares_the_published_state() {
    proposed_before_its_parent_published(false);
    proposed_before_its_parent_published(true);
}

/// Frame 1 published and its header has yet to move its shard. A private
/// execution of frame 2 now would miss that, and so would the messages a
/// proposal on frame 1 executes: both wait. A vote on a child of frame 1
/// executes nothing and does not.
#[test]
fn a_private_execution_waits_until_the_published_frame_settled() {
    let _follow = FollowTip::from(1);
    let network = certified_network();
    let (second, first, after) = second_frame(&network);
    let archive = Archive::of(&network);
    archive.publish(&network.ancestor);
    assert!(archive.ingest.settle_due(1), "setup: not settled");

    assert!(
        archive.propose_on(&second).is_none(),
        "UNSETTLED: a proposal executed frame 2 before frame 1's headers moved their shards"
    );
    assert!(
        archive.vote_on_child_of(&second, &after.source).is_err(),
        "UNSETTLED: a vote executed frame 2 before frame 1's headers moved their shards"
    );
    assert!(
        archive.propose_on(&network.ancestor).is_none(),
        "UNSETTLED: a proposal on frame 1 before its headers moved their shards"
    );
    assert_eq!(
        archive.vote_on_child_of(&network.ancestor, &first.source),
        Ok(true),
        "a vote on a child of the published frame does not wait"
    );
    assert!(!archive.rig.executor.busy(), "waiting takes no lease");

    archive.settle(1);
    let frame = archive.propose_on(&second).expect("then it proposes");
    assert_eq!(Declared::by(&frame), Declared::held(&after.source));
    assert_eq!(
        archive.vote_on_child_of(&second, &after.source),
        Ok(true),
        "and votes"
    );
    assert!(archive.propose_on(&network.ancestor).is_some());
}

/// Frame 3 is proposed on frame 2 before anything finalized frame 2 here. The
/// state it declares is the one frame 2 publishes with.
#[test]
fn a_child_of_an_unpublished_frame_declares_the_state_it_publishes_with() {
    let _follow = FollowTip::from(1);
    let network = certified_network();
    let (second, _, after) = second_frame(&network);
    let archive = Archive::of(&network);
    archive.publish(&network.ancestor);
    archive.settle(1);
    let third = archive.propose_on(&second).expect("it proposes");
    archive.publish(&second);
    let published = Declared::held(&archive.rig.source);
    assert_eq!(published, Declared::held(&after.source));
    assert_eq!(
        published,
        Declared::by(&third),
        "NOT-SETTLED: frame 2 published another state than its child declares"
    );
    assert_eq!(
        archive.rig.source.hypergraph.world_size_at(2),
        Some(world_size(&third))
    );
}

/// The certificate of a frame reaches one of four archives before a proposal
/// on it, and the others after. All four declare one state.
#[test]
fn four_archives_declare_one_state_when_a_certificate_reaches_one() {
    let _follow = FollowTip::from(1);
    let mut network = Network::new();
    let (second, first, after) = second_frame(&network);
    let members: Vec<_> = (0..4).map(|_| Archive::of(&network)).collect();
    // The archives hold frame 1 without its certificate until it reaches them.
    certify(&mut network.ancestor, &network.global, 0);
    for (frame, canonical) in [(&network.ancestor, &first), (&second, &after)] {
        let number = frame.header.as_ref().unwrap().frame_number;
        members[0].publish(frame);
        members[0].settle(number);
        for (member, archive) in members.iter().enumerate() {
            let child = archive.propose_on(frame).expect("each proposes");
            assert_eq!(
                Declared::by(&child),
                Declared::held(&canonical.source),
                "LATE-CERTIFICATE: member {member} declares another state after frame {number}"
            );
            assert_eq!(
                archive.vote_on_child_of(frame, &canonical.source),
                Ok(true),
                "member {member} votes on frame {number}'s child"
            );
        }
        for late in &members[1..] {
            late.publish(frame);
            late.settle(number);
        }
    }
}

/// An archive restarts between the publication of frame 1 and its settling:
/// the next process waits for that as the last one did, and every way it may
/// execute frame 2 reaches one state.
#[test]
fn a_restart_before_the_published_frame_settled_reaches_the_same_state() {
    let _follow = FollowTip::from(1);
    let network = certified_network();
    let (second, _, after) = second_frame(&network);
    let expected = Declared::held(&after.source);
    let restarted = || {
        let archive = Archive::of(&network);
        archive.publish(&network.ancestor);
        archive.restarted()
    };

    // Privately, for a proposal.
    let archive = restarted();
    assert!(
        archive.propose_on(&second).is_none(),
        "RESTART: executed privately before frame 1's headers moved their shards"
    );
    assert!(archive.ingest.settle_due(1));
    archive.settle(1);
    let third = archive.propose_on(&second).expect("then it proposes");
    assert_eq!(Declared::by(&third), expected, "RESTART: private");

    // Published atomically, and replayed in place from the canonical record.
    let archive = restarted();
    archive.publish(&second);
    assert_eq!(
        Declared::held(&archive.rig.source),
        expected,
        "RESTART: published"
    );
    let archive = restarted();
    save(archive.rig.clock.as_ref(), &second);
    assert!((archive.ingest)(&second).unwrap());
    archive.rig.source.materialize(&second).unwrap();
    assert_eq!(
        Declared::held(&archive.rig.source),
        expected,
        "RESTART: replayed"
    );
    // Settled again: the frame had settled when the process ended.
    let archive = Archive::of(&network);
    archive.publish(&network.ancestor);
    archive.settle(1);
    let archive = archive.restarted();
    assert!(archive.ingest.settle_due(1));
    archive.settle(1);
    let third = archive.propose_on(&second).expect("it proposes");
    assert_eq!(Declared::by(&third), expected, "RESTART: settled twice");
}

/// Frame 2 goes in place after three refused publications, its base frame 1
/// being final only through it: the state is the same.
#[test]
fn a_frame_executed_in_place_after_three_refusals_reaches_the_same_state() {
    let _follow = FollowTip::from(1);
    let network = Network::new();
    let (second, _, after) = second_frame(&network);
    let archive = Archive::of(&network);
    assert!(archive.pipeline.offer(second.clone()));
    publish_ancestor(&archive.pipeline, &network.ancestor);
    let archive = archive.restarted();
    assert!(archive.pipeline.offer(second.clone()));
    let (retries, step) = step_descendant(&archive.pipeline);
    assert!(
        matches!(step, FinalizationStep::Legacy) && retries == 2,
        "setup: {retries} retries, then {step:?}"
    );
    archive.rig.source.materialize(&second).unwrap();
    assert_eq!(
        Declared::held(&archive.rig.source),
        Declared::held(&after.source)
    );
}

/// An archive restarts with frame 1 certified and stored, not published. The
/// store alone says so, and no proposal or vote may execute frame 1 before the
/// worker publishes it. A stored candidate that fails authentication holds
/// nothing, and below the follow executed tip frame nothing changes.
#[test]
fn a_restarted_archive_waits_for_its_stored_certified_frame() {
    let network = certified_network();
    let after = network.executed(false);
    {
        let _follow = FollowTip::from(1);
        let archive = Archive::of(&network);
        assert_eq!(
            archive.rig.executor.sequenced_publication_wait(1).unwrap(),
            publishing(0, 1),
            "DURABLE-NOT-NOTED: the archive does not know that frame 1 is final"
        );
        assert!(archive.propose_on(&network.ancestor).is_none());
        assert!(archive
            .vote_on_child_of(&network.ancestor, &after.source)
            .is_err());
        assert!(matches!(
            archive.pipeline.step(1),
            FinalizationStep::Published { .. }
        ));
        archive.settle(1);
        assert_eq!(
            archive.vote_on_child_of(&network.ancestor, &after.source),
            Ok(true)
        );
        assert!(archive.propose_on(&network.ancestor).is_some());

        let mut forged = certified_network();
        forged.ancestor.requests.clear();
        let archive = Archive::of(&forged);
        assert_eq!(
            archive.rig.executor.sequenced_publication_wait(1).unwrap(),
            None,
            "a candidate whose body its header does not commit is not final"
        );
        let step = archive.pipeline.step(1);
        assert!(
            !matches!(step, FinalizationStep::Published { .. }),
            "{step:?}"
        );
        assert_eq!(archive.rig.executor.finalized_frame(), 0);
    }
    let archive = Archive::of(&network);
    assert_eq!(
        archive.rig.executor.sequenced_publication_wait(1).unwrap(),
        None,
        "without the follow executed tip frame, as before"
    );
}

/// The size a proposal declares for a parent this node executed privately is
/// compared with its own record. A difference is logged, with bounds, and
/// never costs the vote.
#[test]
fn a_proposal_declaring_another_world_size_is_logged_and_voted_on() {
    use crate::outage::test_logs::CapturedLogs;
    const DIFFERS: &str = "declares another world size than this node recorded";
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let _follow = FollowTip::from(1);
    let network = Network::new();
    let first = canonical(&network, &[&network.ancestor]);
    let archive = Archive::of(&network);
    let mut context = archive.rig.context(&network.ancestor);
    let seam = archive.rig.seam(&network.ancestor);
    let child = child_of(&first.source, &network.ancestor, context);
    assert_eq!(vote_on(&seam, context, &child), Ok(true));
    assert!(logs.lines_with(DIFFERS).is_empty(), "the sizes agree");

    for view in [80, 81] {
        context.view = view;
        let mut child = child_of(&first.source, &network.ancestor, context);
        child.header.as_mut().unwrap().world_state_size += 7;
        assert_eq!(vote_on(&seam, context, &child), Ok(true), "view {view}");
    }
    let lines = logs.lines_with(DIFFERS);
    assert_eq!(lines.len(), 1, "SIZE-LOG: {lines:?}");
    let recorded = world_size(&child);
    for field in [
        "WARN".to_string(),
        format!("recorded={recorded}"),
        format!("declared={}", recorded + 7),
        "view=80".into(),
        "frame=2".into(),
    ] {
        assert!(lines[0].contains(&field), "no {field}: {}", lines[0]);
    }
}

/// A vote that waits and is then given in time leaves no line, and is counted.
#[test]
fn a_vote_that_waited_and_was_given_in_time_is_counted() {
    let _follow = FollowTip::from(1);
    let network = certified_network();
    let (second, _, after) = second_frame(&network);
    let archive = Archive::of(&network);
    archive.publish(&network.ancestor);
    archive.rig.put(&second);
    let context = archive.rig.context(&second);
    let seam = archive.rig.seam(&second);
    let child = child_of(&after.source, &second, context);
    for _ in 0..3 {
        assert!(vote_on(&seam, context, &child).is_err(), "setup: it waits");
    }
    archive.settle(1);
    assert_eq!(vote_on(&seam, context, &child), Ok(true));

    let mut expected = Votes {
        voted: 1,
        arrived: 1,
        ..Votes::default()
    };
    expected.deferred[Cause::Settling as usize] = 1;
    let mut counts = seam.vote_counts();
    counts.longest = Duration::ZERO;
    assert_eq!(
        counts, expected,
        "NOT-COUNTED: one view waited for one cause and ended with a vote"
    );
}
