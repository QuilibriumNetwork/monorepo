//! What a member's vote waits for: the verdicts of the confidential operations
//! a frame carries, on each path a vote takes and in each state the member's
//! proof worker can be in. The voter's check is the production one, over the
//! real admission queue of the process.
use super::progress::Node;
use super::*;
use crate::cw_app_seams::AppSeamProposer;
use quil_cw_consensus::adapters::{Deferral, GlobalProposer as _, ProposalContext};

const APPLICATION: [u8; 32] = quil_execution::domains::QUIL_TOKEN;

/// Shuts the proof worker's gate again on `shut`, and opens it for good when
/// dropped, so no worker outlives its test.
struct Gate(tempfile::TempDir);

impl Gate {
    fn path(&self) -> std::path::PathBuf {
        self.0.path().join("gate")
    }
    fn open(&self) {
        std::fs::write(self.path(), b"").unwrap();
    }
    fn shut(&self) {
        std::fs::remove_file(self.path()).unwrap();
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        let _ = std::fs::write(self.path(), b"");
    }
}

/// A member whose proof worker answers only behind the gate, `count`
/// operations, and the coins they spend, which it does not hold yet.
fn gated(count: u8) -> (Gate, Arc<Node>, Vec<MessageBundle>, Vec<LegacyCoin>) {
    let (_, operations, coins, _) = shield_requests(count, &[80]);
    let gate = Gate(tempfile::tempdir().unwrap());
    let node = Node::new(gate.0.path(), "member", &[]);
    (gate, node, operations, coins)
}

/// A proof worker that fails at once while `gate` is shut, and accepts once it
/// is open.
fn failing_worker(gate: &Gate) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let script = gate.0.path().join("worker.sh");
    let text = format!(
        "#!/bin/sh\ncat > /dev/null\n[ -e {} ] || exit 1\nexit 80\n",
        gate.path().display(),
    );
    std::fs::write(&script, text).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

/// A proposal over the shard's first frame.
struct Proposed {
    parent: AppShardFrame,
    context: ProposalContext,
    digest: Digest,
    frame: AppShardFrame,
}

/// The proposal of view `view` carrying `requests`. `on_branch` acts on the
/// parent's private execution before the proposal is built over it.
fn propose(
    node: &Node,
    view: u64,
    requests: &[MessageBundle],
    on_branch: impl Fn(&PrivateAppParent),
) -> Proposed {
    let (parent, digest) = parent(&node.rig, 0);
    offer(&node.rig, &parent);
    let prepared = node.parents.prepare(digest, RANK).unwrap();
    on_branch(&prepared);
    let frame = child_with(&node.rig, &prepared, digest, view, 0, requests);
    Proposed {
        parent,
        context: ProposalContext {
            epoch: 0,
            view,
            parent_view: RANK,
            parent: digest,
            leader: None,
        },
        digest: app_frame_digest(&frame).unwrap(),
        frame,
    }
}

impl Proposed {
    fn vote(&self, seam: &AppSeamProposer) -> std::result::Result<bool, Deferral> {
        let bytes = prost::Message::encode_to_vec(&self.frame);
        seam.verify_or_defer(self.context, self.digest, Some(bytes))
    }
}

/// A proposer over `parents` whose frame check is `body`.
fn seam_checking(
    node: &Node,
    parents: Option<Arc<AppParentExecutor>>,
    body: AppRequestsRootCheck,
) -> AppSeamProposer {
    let rig = &node.rig;
    let proposer = AppSeamProposer::new(
        leader(rig, rig.clock.clone()),
        validator(),
        Arc::new(|_: &quil_consensus::models::State<crate::app_types::AppShardState>| None),
        rig.filter.clone(),
        Some(body),
        Arc::new(AtomicBool::new(true)),
    )
    .with_readiness(Some(crate::app_engine::build_readiness_check(
        rig.manager.clone(),
        rig.filter.clone(),
        rig.filter.clone(),
        None,
    )));
    let sent = Arc::new(Sent::default());
    crate::cw_app_seams::bind_private_parents(proposer, parents, &rig.blocks, sent, false)
}

fn canonical(bundle: &MessageBundle) -> Vec<u8> {
    crate::consensus_wire::app_bundle_to_canonical_bytes(bundle).unwrap()
}

fn key(bundle: &MessageBundle) -> [u8; 32] {
    crate::admission_verify::digest(&canonical(bundle))
}

/// Verify `bundle` on `node`'s worker now: its size class is measured then.
fn verify(node: &Node, bundle: &MessageBundle) {
    let pair = [(APPLICATION.to_vec(), canonical(bundle))];
    node.rig.manager.preverify_bundles(&pair);
    assert!(
        node.rig
            .manager
            .verified_to_execute(&APPLICATION, &canonical(bundle)),
        "setup: it verified"
    );
}

/// Wait until `done`, which the process's admission queue brings about; the
/// runner's own limit ends a test it never does.
fn until(done: impl Fn() -> bool) {
    while !done() {
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn waits(vote: std::result::Result<bool, Deferral>) -> Option<String> {
    vote.err().map(|deferral| deferral.why.unwrap_or_default())
}

/// Each path a vote takes to its yes waits for the verdict of an operation
/// this member has not verified: over the canonical tip, with and without
/// private parents, and over an unfinalized parent's private state. Over a
/// parent that does not execute privately there is no yes to wait for.
#[test]
fn every_path_to_a_vote_waits_for_an_operation_without_a_verdict() {
    let (_gate, node, operation, coins) = gated(1);
    write_coins(&node.rig, &coins);
    let proposed = propose(&node, RANK + 1, &operation, |_| ());
    let votes = std::cell::RefCell::new(Vec::new());
    let ask = |path: &str, seam: &AppSeamProposer| {
        let vote = proposed.vote(seam);
        println!("measured: {path}: {vote:?}");
        votes.borrow_mut().push((path.to_string(), waits(vote)));
    };
    ask("private parent", &node.seam);
    let accepting: AppRequestsRootCheck = Arc::new(|_: &AppShardFrame| Ok(()));
    let unexecutable = executor(&node.rig, node.rig.clock.clone(), false, accepting.clone());
    let unexecuted = seam_checking(&node, Some(Arc::new(unexecutable)), accepting);
    // Its number does not refuse it.
    unexecuted.note_frame(proposed.context.parent, 1);
    let vote = proposed.vote(&unexecuted);
    assert!(
        matches!(vote, Ok(false)),
        "VOTED WITHOUT A PARENT: its parent does not execute here: {vote:?}"
    );
    execute_empty(&node.rig, &proposed.parent);
    let check = canonical_check(&node.rig);
    ask(
        "canonical parent",
        &seam_checking(&node, Some(node.parents.clone()), check.clone()),
    );
    let alone = seam_checking(&node, None, check);
    alone.note_frame(proposed.context.parent, 1);
    ask("no private parents", &alone);
    for (path, waited) in votes.into_inner() {
        assert!(
            waited.is_some_and(|why| why.contains("no verdict here yet")),
            "VOTED UNCHECKED: {path}: the vote did not wait for the operation's verdict"
        );
    }
}

/// A vote waits first for its parent's canonical execution, as long as the
/// view lasts, and then for its operation's verdict, within the vote's
/// patience; once both ended it is a yes. A second frame at the parent's
/// number waits for the parent only: its number refuses it, however long its
/// operation would take to verify.
#[test]
fn a_vote_waits_for_its_parent_and_then_for_its_operation() {
    let (gate, node, operation, coins) = gated(1);
    write_coins(&node.rig, &coins);
    let proposed = propose(&node, RANK + 1, &operation, |_| ());
    let mut repeated = proposed.frame.clone();
    let header = repeated.header.as_mut().unwrap();
    header.frame_number = 1;
    header.output = proposal_output(header);
    let second = Proposed {
        parent: proposed.parent.clone(),
        context: proposed.context,
        digest: app_frame_digest(&repeated).unwrap(),
        frame: repeated,
    };
    // Finalized, not executed yet, and this executor holds no private
    // execution of it.
    commit_canonical_parent(&node.rig, &proposed.parent);
    let seam = seam_checking(&node, Some(plain(&node.rig)), canonical_check(&node.rig));
    for frame in [&proposed, &second] {
        let wait = frame.vote(&seam).expect_err("its parent is executing");
        println!("measured: {wait:?}");
        assert!(
            wait.until_view_end && wait.why.iter().any(|why| why.contains(EXECUTING)),
            "NOT THE PARENT'S WAIT: {wait:?}"
        );
    }
    execute_empty(&node.rig, &proposed.parent);
    let vote = second.vote(&seam);
    assert!(
        matches!(vote, Ok(false)),
        "WAITED FOR A REFUSED FRAME: it repeats its parent's number: {vote:?}"
    );
    let wait = proposed
        .vote(&seam)
        .expect_err("its operation has no verdict");
    println!("measured: {wait:?}");
    assert!(
        !wait.until_view_end && waits(Err(wait)).unwrap().contains("no verdict here yet"),
        "NOT THE OPERATION'S WAIT"
    );
    gate.open();
    until(|| {
        node.rig
            .manager
            .verified_to_execute(&APPLICATION, &canonical(&operation[0]))
    });
    let vote = proposed.vote(&seam);
    assert!(
        matches!(vote, Ok(true)),
        "NO VOTE: both waits ended: {vote:?}"
    );
}

/// An operation whose source only the unfinalized parent's private state
/// holds is judged against that state: the member that can verify it in time
/// votes for it, as the leader, which judges it by the same state, proposes
/// it.
#[test]
fn a_source_the_parents_private_state_holds_is_judged_there() {
    let (gate, node, operations, coins) = gated(2);
    gate.open();
    write_coins(&node.rig, &coins[..1]);
    verify(&node, &operations[0]);
    gate.shut();
    let carried = &operations[1..];
    let proposed = propose(&node, RANK + 1, carried, |parent| {
        let global = node.rig.manager.crdt();
        let outlook = |manager: &quil_execution::ExecutionEngineManager| {
            manager.commit_outlook(&global, &node.rig.filter, &canonical(&carried[0]))
        };
        use quil_execution::manager::CommitOutlook;
        assert_eq!(
            outlook(&parent.manager),
            CommitOutlook::Pending,
            "setup: no state holds its source"
        );
        write_coins_to(&parent.manager.crdt(), &coins[1..]);
        assert_eq!(
            outlook(&parent.manager),
            CommitOutlook::Open,
            "setup: the leader over that parent proposes it"
        );
        assert_eq!(
            outlook(&node.rig.manager),
            CommitOutlook::Pending,
            "setup: the canonical state does not hold its source"
        );
    });
    let vote = proposed.vote(&node.seam);
    assert!(
        matches!(vote, Ok(true)),
        "SOURCE JUDGED ELSEWHERE: {vote:?}"
    );
}

/// The readiness is asked for a vote only: a parent another quorum certified
/// is valid although its operation has no verdict here. It executes once its
/// proofs verified, and again on another executor.
#[test]
fn a_certified_parent_with_an_unchecked_operation_executes() {
    // The worker fails until the gate opens, however often it is asked, so no
    // check finds a verdict before. The operation pays for itself: a frame
    // skips one that does not before its proof.
    let (_, operation, coins, _) = shield_requests_paying(1 << 24, 1, &[80]);
    let gate = Gate(tempfile::tempdir().unwrap());
    let node = Node::over(token_rig(None, failing_worker(&gate), secs(30)), &coins);
    let proposed = propose(&node, RANK + 1, &operation, |_| ());
    let digest = offer(&node.rig, &proposed.frame);
    let refusal = |executor: &AppParentExecutor| {
        let refusal = executor.prepare(digest, RANK + 1).err();
        let refusal = refusal.map(|error| error.to_string());
        println!("measured: {refusal:?}");
        assert!(
            !refusal
                .iter()
                .any(|why| why.contains("fails proposal validation")),
            "CERTIFIED PARENT REFUSED: {refusal:?}"
        );
        refusal
    };
    let executor = plain(&node.rig);
    let steps = at_steps(&executor, |_| ());
    let refused = refusal(&executor);
    assert!(refused.is_some(), "setup: its proof has no verdict");
    // The frame is the second of its chain.
    assert!(
        count(&steps, Step::Frame(1)) > 0,
        "setup: the parent's own check ran: {refused:?}"
    );
    let bytes = canonical(&operation[0]);
    assert!(
        !node.rig.manager.verified_to_execute(&APPLICATION, &bytes),
        "setup: the check found no verdict"
    );
    gate.open();
    until(|| refusal(&executor).is_none());
    assert!(
        node.rig.manager.verified_to_execute(&APPLICATION, &bytes),
        "EXECUTED UNVERIFIED: the operation has no verdict"
    );
    let another = plain(&node.rig);
    until(|| refusal(&another).is_none());
}

/// A member without a proof worker never has a verdict: it votes on the
/// frame's other checks, as it did.
#[test]
fn a_member_without_a_proof_worker_votes() {
    let (_, operation, coins, _) = shield_requests(1, &[80]);
    let node = Node::over(rig(), &coins);
    let proposed = propose(&node, RANK + 1, &operation, |_| ());
    let vote = proposed.vote(&node.seam);
    assert!(matches!(vote, Ok(true)), "NO WORKER, NO VOTE: {vote:?}");
}

/// Operations that each verify within the budget but not all together are
/// waited for, and each is queued, and the member votes once they verified.
#[test]
fn operations_over_the_budget_together_are_waited_for_and_queued() {
    let (gate, node, operations, coins) = gated(3);
    write_coins(&node.rig, &coins);
    // The first takes over half of the budget to verify.
    let budget = node.rig.manager.token_verification_budget().unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            // However late the worker starts, it runs that long.
            until(|| runs(gate.0.path()) > 0);
            std::thread::sleep(Duration::from_secs_f64(budget * 0.55));
            gate.open();
        });
        verify(&node, &operations[0]);
    });
    gate.shut();
    let bytes = canonical(&operations[1]);
    let pair = [(APPLICATION.to_vec(), bytes)];
    let one = node.rig.manager.unverified_confidential_operations(&pair)[0];
    let one = quil_execution::ExecutionEngineManager::estimated_operation_secs(&one);
    assert!(
        one <= budget && 2.0 * one > budget,
        "setup: one takes {one} s of {budget} s"
    );
    let single = propose(&node, RANK + 1, &operations[1..2], |_| ());
    let vote = single.vote(&node.seam);
    assert!(matches!(vote, Ok(true)), "setup: one alone fits: {vote:?}");
    let proposed = propose(&node, RANK + 2, &operations[1..], |_| ());
    let vote = proposed.vote(&node.seam);
    assert!(
        waits(vote).is_some_and(|why| why.contains("together")),
        "VOTED ON EACH ALONE: the operations exceed the budget together"
    );
    let queue = crate::admission_verify::global();
    for bundle in &operations[1..] {
        assert!(
            queue.pending(&key(bundle)),
            "NOT QUEUED: the vote waits for an operation nothing verifies"
        );
    }
    gate.open();
    until(|| proposed.vote(&node.seam).is_ok());
    assert!(matches!(proposed.vote(&node.seam), Ok(true)));
}

/// An operation whose source the parent's state does not hold, as one the
/// same frame creates, may be decided another way when the frame executes.
#[test]
fn an_operation_whose_source_the_parent_lacks_is_waited_for() {
    let (_gate, node, operation, _) = gated(1);
    let proposed = propose(&node, RANK + 1, &operation, |_| ());
    let vote = proposed.vote(&node.seam);
    println!("measured: {vote:?}");
    assert!(
        waits(vote).is_some_and(|why| !why.contains("no verdict here yet")),
        "PENDING SOURCE DECIDED: the member voted for an operation it cannot decide"
    );
}

/// A member whose worker failed on an operation as often as it is tried
/// keeps declining the frames that carry it, and votes for one that does not.
#[test]
fn a_member_whose_worker_keeps_failing_declines_and_votes_for_the_next_frame() {
    let (rig, operation, coins, _dir) = shield_requests(1, &[1]);
    let node = Node::over(rig, &coins);
    let proposed = propose(&node, RANK + 1, &operation, |_| ());
    let queue = crate::admission_verify::global();
    let digest = key(&operation[0]);
    until(|| {
        let _ = proposed.vote(&node.seam);
        queue.released(&digest) && !queue.pending(&digest)
    });
    for _ in 0..3 {
        let vote = proposed.vote(&node.seam);
        assert!(
            vote.is_err() && !queue.pending(&digest),
            "RELEASED IS NOT CHECKED: {vote:?}"
        );
    }
    let empty = propose(&node, RANK + 2, &[], |_| ());
    let vote = empty.vote(&node.seam);
    assert!(matches!(vote, Ok(true)), "THE NEXT FRAME TOO: {vote:?}");
}

/// After its last failed attempt a submission this node still holds is
/// verified again once its pause ends. The verdict that gives counts as any
/// other: the member votes.
#[test]
fn a_member_votes_once_the_last_verification_gave_a_verdict() {
    let (rig, operation, coins, dir) = shield_requests(1, &[1, 1, 1, 80]);
    let node = Node::over(rig, &coins);
    let proposed = propose(&node, RANK + 1, &operation, |_| ());
    let queue = crate::admission_verify::global();
    let digest = key(&operation[0]);
    until(|| {
        let _ = proposed.vote(&node.seam);
        queue.released(&digest) && !queue.pending(&digest)
    });
    assert_eq!(runs(dir.path()), 3, "setup: every attempt failed");
    queue.hold_here(digest);
    queue.end_pauses();
    until(|| runs(dir.path()) >= 4 && !queue.pending(&digest));
    let vote = proposed.vote(&node.seam);
    println!("measured: {} worker runs: {vote:?}", runs(dir.path()));
    assert!(
        matches!(vote, Ok(true)),
        "DECLINED FOR GOOD: no verification followed the failed ones: {vote:?}"
    );
}

/// An operation this member's worker rejected is decided: it votes, as for
/// any frame that skips it.
#[test]
fn a_member_votes_with_a_rejecting_verdict() {
    let (rig, operation, coins, _dir) = shield_requests(1, &[81]);
    let node = Node::over(rig, &coins);
    let proposed = propose(&node, RANK + 1, &operation, |_| ());
    let pair = [(APPLICATION.to_vec(), canonical(&operation[0]))];
    node.rig.manager.preverify_bundles(&pair);
    let vote = proposed.vote(&node.seam);
    assert!(matches!(vote, Ok(true)), "REJECTED IS UNDECIDED: {vote:?}");
}

/// While a vote waits, only what it waits for is asked again: the frame's own
/// checks run once before it and once more before the yes.
#[test]
fn a_waiting_vote_repeats_the_complete_check_once() {
    let (gate, node, operation, coins) = gated(1);
    write_coins(&node.rig, &coins);
    let proposed = propose(&node, RANK + 1, &operation, |_| ());
    execute_empty(&node.rig, &proposed.parent);
    let complete = Arc::new(AtomicU32::new(0));
    let (check, count) = (canonical_check(&node.rig), complete.clone());
    let counted: AppRequestsRootCheck = Arc::new(move |frame: &AppShardFrame| {
        count.fetch_add(1, Ordering::SeqCst);
        check(frame)
    });
    let seam = seam_checking(&node, Some(node.parents.clone()), counted);
    for _ in 0..5 {
        assert!(proposed.vote(&seam).is_err(), "setup: the gate is shut");
    }
    let waiting = complete.load(Ordering::SeqCst);
    gate.open();
    until(|| {
        node.rig
            .manager
            .verified_to_execute(&APPLICATION, &canonical(&operation[0]))
    });
    assert!(matches!(proposed.vote(&seam), Ok(true)));
    let complete = complete.load(Ordering::SeqCst);
    assert_eq!(
        (waiting, complete),
        (1, 2),
        "CHECKED AGAIN: complete checks while the vote waited, and in all"
    );
}
