//! Whether GLOBAL keeps finalizing frames while its members' checks are held
//! shut. A committee of mainnet's size since its succession, each member with
//! its own store, its real proposer, voter and finalization, and its own proof
//! worker, goes view by view; a member's worker ends only once the test opens
//! that member's gate. A member counts as waiting once its vote is put off for
//! a check behind the shut gate, never after a time.
use super::*;
use quil_execution::token_intrinsic::dispatch::TokenPolicy;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{mpsc, Mutex};
use std::thread::JoinHandle;

const MEMBERS: usize = 4;
const QUORUM: usize = 3;
/// The view whose leader, member 0, carries the operation.
const CARRYING: u64 = 2;
/// The views after it: each member leads one of them.
const LATER: u64 = MEMBERS as u64;
const POLL: Duration = Duration::from_millis(20);

/// [`TestFrameProver`], naming each frame it proves apart: two proposals of
/// one height are two frames.
struct NamingProver(std::sync::atomic::AtomicU64);
impl FrameProver for NamingProver {
    fn prove_frame_header(
        &self,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &[Vec<u8>],
        _: &[u8],
        _: i64,
        _: u32,
        _: u64,
        _: u64,
        _: &[u8],
        _: u64,
    ) -> Result<quil_types::proto::global::FrameHeader> {
        unreachable!()
    }
    fn prove_global_frame_header(
        &self,
        parent: &GlobalFrameHeader,
        commitments: &[Vec<u8>],
        root: &[u8],
        auxiliary: &[Vec<u8>],
        requests: &[u8],
        size: u64,
        signer: &dyn Signer,
        timestamp: i64,
        difficulty: u32,
        index: u8,
    ) -> Result<GlobalFrameHeader> {
        let mut header = TestFrameProver.prove_global_frame_header(
            parent,
            commitments,
            root,
            auxiliary,
            requests,
            size,
            signer,
            timestamp,
            difficulty,
            index,
        )?;
        let name = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        header.output[8..16].copy_from_slice(&name.to_be_bytes());
        Ok(header)
    }
    fn verify_global_frame_header(&self, h: &GlobalFrameHeader) -> Result<Vec<u8>> {
        TestFrameProver.verify_global_frame_header(h)
    }
    fn calculate_multi_proof(&self, _: &[u8; 32], _: u32, _: &[&[u8]], _: u32) -> Result<Vec<u8>> {
        Ok(Vec::new())
    }
    fn verify_multi_proof(&self, _: &[u8; 32], _: u32, _: &[&[u8]], _: &[&[u8]]) -> Result<bool> {
        Ok(true)
    }
}

/// A proof worker that marks its run in `dir` and accepts once `dir/gate`
/// exists.
fn gated_worker(dir: &Path) -> WorkerVerifier {
    use std::os::unix::fs::PermissionsExt as _;
    let script = dir.join("gated.sh");
    let text = format!(
        "#!/bin/sh\ncat > /dev/null\n: > '{0}/run'\n\
         until [ -e '{0}/gate' ]; do sleep 0.05; done\nexit 80\n",
        dir.display(),
    );
    std::fs::write(&script, text).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    WorkerVerifier::new(script, 600, Duration::from_secs(600))
        .and_then(|w| w.with_concurrency(2))
        .unwrap()
}

/// One member's node.
struct Node {
    rig: Rig,
    seam: GlobalSeamProposer,
    dir: PathBuf,
    /// Finalized frames it has not published yet, lowest first.
    finalized: Mutex<VecDeque<GlobalFrame>>,
}

impl Node {
    fn new(
        dir: PathBuf,
        index: usize,
        signer: &Arc<quil_crypto::FalconSigner>,
        prover: Arc<dyn FrameProver>,
        verifies: bool,
    ) -> Arc<Self> {
        std::fs::create_dir(&dir).unwrap();
        // The process keeps verdicts by what the policy verifies under: a
        // budget of its own keeps this member's checks its own.
        let mut policy = TokenPolicy::for_network(1);
        policy.native_budget.max_native_bytes -= index;
        let stubs = quil_execution::testing::NoopExecutionCrypto::new();
        let fixture = token_fixture_under(
            policy,
            signer.public_key(),
            verifies.then(|| gated_worker(&dir)),
            stubs.key_manager,
            |crdt| {
                legacy_coin(Some(crdt));
            },
        );
        let rig = Rig::over_with_prover(signer.clone(), fixture, None, None, prover);
        let seam = rig.seam(&rig.clock.get_global_clock_frame(0).unwrap());
        Arc::new(Self {
            rig,
            seam,
            dir,
            finalized: Mutex::default(),
        })
    }

    fn open(&self) {
        let _ = std::fs::write(self.dir.join("gate"), b"");
    }

    fn is_open(&self) -> bool {
        self.dir.join("gate").exists()
    }

    /// Whether its publication of a finalized frame waits for the check of
    /// what that carries, behind its shut gate.
    fn is_held(&self) -> bool {
        self.is_behind() && self.rig.source.proof_awaited_frame().is_some()
    }

    /// Whether it cannot publish a finalized frame until its gate opens.
    fn is_behind(&self) -> bool {
        let finalized = self.finalized.lock().unwrap();
        !self.is_open() && finalized.iter().any(|frame| !frame.requests.is_empty())
    }

    /// Verify `message` as this node's queue does, ahead of any frame.
    fn check(&self, message: &[u8]) {
        self.open();
        let frame = GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: CARRYING,
                ..Default::default()
            }),
            requests: vec![crate::consensus_wire::decode_message_bundle_at(
                message,
                Some(CARRYING),
            )
            .unwrap()],
        };
        let routed = self.rig.source.routed_global_bundles(&frame).unwrap();
        self.rig
            .source
            .execution_manager
            .preverify_global_bundles(CARRYING, &routed);
        assert!(self.dir.join("run").exists(), "setup: the worker was asked");
    }

    /// Publish its finalized frames in order, as the finalization worker does.
    fn publish(&self) {
        let begun = Instant::now();
        loop {
            let Some(frame) = self.finalized.lock().unwrap().front().cloned() else {
                return;
            };
            let retried = match self
                .rig
                .executor
                .attempt_finalization(&frame, &self.rig.verifier)
            {
                GlobalFinalizationAttempt::Published(_) | GlobalFinalizationAttempt::Replayed => {
                    self.finalized.lock().unwrap().pop_front();
                    continue;
                }
                GlobalFinalizationAttempt::Busy => "busy".to_string(),
                GlobalFinalizationAttempt::Unverified => "waits for its check".to_string(),
                GlobalFinalizationAttempt::Unavailable {
                    error,
                    retryable: true,
                } => error.to_string(),
                GlobalFinalizationAttempt::Unavailable { error, .. }
                | GlobalFinalizationAttempt::Rejected(error) => {
                    panic!("setup: a finalized frame cannot be published: {error}")
                }
            };
            assert!(
                begun.elapsed() < PROGRESS_LIMIT,
                "setup: a finalized frame does not publish: {retried}"
            );
            std::thread::sleep(POLL);
        }
    }
}

/// When a member executes the frame that carries the operation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Order {
    /// Its finalization publishes it before the next vote is asked.
    PublicationFirst,
    /// The next vote is asked before its finalization is.
    VoteFirst,
}

struct Committee {
    dir: tempfile::TempDir,
    nodes: Vec<Arc<Node>>,
    operation: Vec<u8>,
    order: Order,
    /// Open every gate once a member waits, instead of reporting the wait.
    opens_after_a_wait: bool,
    /// Members without a proof worker: they execute no confidential frame.
    without_worker: Vec<usize>,
    /// Members that vote without asking for a verdict.
    unasking: Vec<usize>,
    /// A member that neither proposes nor votes.
    silent: Option<usize>,
    /// Member 0 keeps the operation in its pool and may carry it again.
    carries_again: bool,
    /// Members that publish no finalized frame past the first.
    late: Vec<usize>,
    /// The views whose proposal carried the operation.
    carried: Vec<u64>,
    /// The last finalized frame: its number, view and digest.
    tip: (u64, u64, Digest),
    waits: Vec<String>,
    publishing: Vec<Option<JoinHandle<()>>>,
    voting: Vec<JoinHandle<()>>,
}

impl Drop for Committee {
    fn drop(&mut self) {
        self.open();
    }
}

impl Committee {
    /// A committee in which every member but `unchecked` has verified the
    /// operation that member 0 holds, after one empty finalized frame.
    fn new(unchecked: &[usize], order: Order) -> Self {
        Self::with(unchecked, order, &[])
    }

    /// [`Self::new`], the members `without_worker` having no proof worker.
    fn with(unchecked: &[usize], order: Order, without_worker: &[usize]) -> Self {
        static BUILT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let apart = BUILT.fetch_add(MEMBERS, std::sync::atomic::Ordering::Relaxed);
        let dir = tempfile::tempdir().unwrap();
        let signer = Arc::new(quil_crypto::FalconSigner::generate());
        let prover = Arc::new(NamingProver(Default::default()));
        let nodes: Vec<_> = (0..MEMBERS)
            .map(|n| {
                let home = dir.path().join(format!("member-{n}"));
                let verifies = !without_worker.contains(&n);
                Node::new(home, apart + n, &signer, prover.clone(), verifies)
            })
            .collect();
        let genesis = nodes[0].rig.genesis;
        assert!(
            nodes.iter().all(|node| node.rig.genesis == genesis),
            "setup: the members share a genesis"
        );
        let operation = raw(shield());
        for (n, node) in nodes.iter().enumerate() {
            if !unchecked.contains(&n) && !without_worker.contains(&n) {
                node.check(&operation);
            }
        }
        let mut committee = Self {
            dir,
            nodes,
            operation,
            order,
            opens_after_a_wait: false,
            without_worker: without_worker.to_vec(),
            unasking: Vec::new(),
            silent: None,
            carries_again: false,
            late: Vec::new(),
            carried: Vec::new(),
            tip: (0, 0, genesis),
            waits: Vec::new(),
            publishing: (0..MEMBERS).map(|_| None).collect(),
            voting: Vec::new(),
        };
        assert!(
            committee.view(CARRYING - 1),
            "setup: an empty frame finalizes: {:?}",
            committee.waits
        );
        let leader = &committee.nodes[0].rig;
        assert!(leader
            .collector
            .add_message(CARRYING, committee.operation.clone()));
        committee
    }

    fn open(&self) {
        for node in &self.nodes {
            node.open();
        }
    }

    /// Have `member` vote as before the rule.
    fn vote_unchecked(&mut self, member: usize) {
        self.nodes[member].seam.vote_unchecked();
        self.unasking.push(member);
    }

    /// `member` waits for its check: note it, or open the gates.
    fn waited(&mut self, view: u64, member: usize, what: &str) {
        self.waits
            .push(format!("view {view}: member {member}: {what}"));
        if self.opens_after_a_wait {
            self.open();
        }
    }

    /// `member`'s turn as `context`'s leader.
    fn propose(&mut self, member: usize, context: ProposalContext) -> Option<(Digest, Vec<u8>)> {
        let node = self.nodes[member].clone();
        let begun = Instant::now();
        while begun.elapsed() < PROGRESS_LIMIT {
            if let Some(proposed) = node.seam.propose_with_context(context) {
                return Some(proposed);
            }
            if node.is_behind() {
                break;
            }
            std::thread::sleep(POLL);
        }
        let (blocks, verifier) = (&node.rig.blocks, &*node.rig.verifier);
        let why = node
            .rig
            .executor
            .prepare(context, self.tip.0, blocks, verifier, true)
            .err()
            .map_or_else(|| "no reason left".into(), |error| error.to_string());
        self.waited(
            context.view,
            member,
            &format!("leads and cannot propose: {why}"),
        );
        None
    }

    /// `member`'s vote, asked again when it is put off as the consensus
    /// adapter does, until it answers or waits behind its shut gate.
    fn vote(
        &mut self,
        member: usize,
        context: ProposalContext,
        digest: Digest,
        bytes: &[u8],
    ) -> bool {
        let node = self.nodes[member].clone();
        let carries = !crate::consensus_wire::decode_global_frame(bytes)
            .unwrap()
            .requests
            .is_empty();
        let asks = carries && !self.unasking.contains(&member);
        let begun = Instant::now();
        loop {
            let (send, answers) = mpsc::channel();
            let (asked, body) = (node.clone(), bytes.to_vec());
            self.voting.push(std::thread::spawn(move || {
                let _ = send.send(asked.seam.verify_or_defer(context, digest, Some(body)));
            }));
            let deferral = loop {
                assert!(
                    begun.elapsed() < PROGRESS_LIMIT,
                    "a vote neither ended nor waited for a check"
                );
                match answers.recv_timeout(POLL) {
                    Ok(Ok(vote)) => {
                        if !vote {
                            self.waits
                                .push(format!("view {}: member {member} refuses", context.view));
                        }
                        return vote;
                    }
                    Ok(Err(deferral)) => break deferral,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => panic!("a member's vote panicked"),
                }
            };
            // Any other deferral, as for an execution in use, passes by itself.
            let behind = node.is_behind();
            if behind || (asks && !node.is_open()) {
                self.waited(
                    context.view,
                    member,
                    &format!("its vote is put off (a finalized frame waits: {behind})"),
                );
                if !self.opens_after_a_wait {
                    return false;
                }
            }
            std::thread::sleep(deferral.delay);
        }
    }

    /// Have `member` publish its finalized frames, until it did or waits
    /// behind its shut gate.
    fn publish(&mut self, view: u64, member: usize) {
        let node = self.nodes[member].clone();
        loop {
            match self.publishing[member].take() {
                Some(running) if !running.is_finished() => {
                    self.publishing[member] = Some(running);
                    if node.is_held() {
                        self.waited(view, member, "its finalization runs the check");
                        if !self.opens_after_a_wait {
                            return;
                        }
                    }
                    std::thread::sleep(POLL);
                }
                ended => {
                    if let Some(ended) = ended {
                        ended.join().expect("a finalization ends");
                    }
                    if node.finalized.lock().unwrap().is_empty() {
                        return;
                    }
                    let publisher = node.clone();
                    self.publishing[member] = Some(std::thread::spawn(move || publisher.publish()));
                }
            }
        }
    }

    /// One view: its leader proposes a child of the tip, the others vote,
    /// and a quorum finalizes it, the leader's own vote counted unless the
    /// gates open. Returns whether it did.
    fn view(&mut self, view: u64) -> bool {
        // Member 0 leads the carrying view.
        let leader = (view + MEMBERS as u64 - CARRYING) as usize % MEMBERS;
        if self.silent == Some(leader) {
            return false;
        }
        let (number, parent_view, parent) = self.tip;
        let context = ProposalContext {
            epoch: 0,
            view,
            parent_view,
            parent,
            leader: None,
        };
        let Some((digest, bytes)) = self.propose(leader, context) else {
            return false;
        };
        let mut frame = crate::consensus_wire::decode_global_frame(&bytes).unwrap();
        if !frame.requests.is_empty() {
            self.carried.push(view);
        }
        assert!(
            self.carries_again || frame.requests.len() == usize::from(view == CARRYING),
            "setup: only member 0's first proposal carries the operation"
        );
        if view == CARRYING && !self.carries_again {
            let leads = &self.nodes[leader].rig.leader;
            leads.refuse_for(&self.operation, "proposed once");
        }
        let mut votes = usize::from(!self.opens_after_a_wait);
        let silent = self.silent;
        for member in (0..MEMBERS).filter(|n| *n != leader && Some(*n) != silent) {
            votes += usize::from(self.vote(member, context, digest, &bytes));
        }
        if votes < QUORUM {
            return false;
        }
        self.tip = (number + 1, view, digest);
        certify_parent(&mut frame, &self.nodes[0].rig.signer, 0, parent_view);
        for member in 0..MEMBERS {
            let node = self.nodes[member].clone();
            node.rig.blocks.put(digest, bytes.clone());
            node.seam.note_frame(digest, number + 1);
            // Nothing here executes such a frame, nor any later one.
            if self.without_worker.contains(&member) && !self.carried.is_empty() {
                continue;
            }
            node.finalized.lock().unwrap().push_back(frame.clone());
            let publishes = self.order == Order::PublicationFirst && !self.late.contains(&member);
            if publishes || view < CARRYING {
                node.rig.executor.note_finalized(number + 1);
                self.publish(view, member);
            }
        }
        true
    }

    /// Open the gates and let every call that waited end.
    fn settle(&mut self, view: u64) {
        self.open();
        for call in std::mem::take(&mut self.voting) {
            call.join()
                .expect("a waiting vote ends once its gate opens");
        }
        for member in 0..MEMBERS {
            self.publish(view, member);
        }
    }

    /// The carrying view, then [`LATER`] views with the gates as they are,
    /// and one more once they open, which shows that nothing but the checks
    /// held GLOBAL. Returns whether the first finalized and how many of the
    /// later ones did.
    fn run(&mut self) -> (bool, u64) {
        let carried = self.view(CARRYING);
        let later = (1..=LATER).filter(|n| self.view(CARRYING + n)).count() as u64;
        for wait in &self.waits {
            println!("measured: {wait}");
        }
        println!("measured: carrying frame finalized {carried}, later views finalized {later}");
        let last = CARRYING + LATER + 1;
        self.settle(last);
        assert!(
            self.view(last),
            "setup: GLOBAL finalizes once the checks end: {:?}",
            self.waits.last()
        );
        assert!(self.dir.path().exists());
        (carried, later)
    }
}

fn assert_global_keeps_finalizing(unchecked: &[usize], order: Order) {
    let mut committee = Committee::new(unchecked, order);
    let (carried, later) = committee.run();
    assert_eq!(
        later, LATER,
        "GLOBAL STOPPED: {later} of {LATER} views finalized while the checks of members \
         {unchecked:?} were shut (the carrying frame finalized: {carried}); {:#?}",
        committee.waits
    );
}

/// One leader proposes an operation no other member has checked. Whatever its
/// own view comes to, every later one finalizes while the checks are shut.
#[test]
fn global_keeps_finalizing_after_a_leaders_unchecked_operation() {
    assert_global_keeps_finalizing(&[1, 2, 3], Order::PublicationFirst);
}

/// The same when the next vote is asked before the members publish.
#[test]
fn global_keeps_finalizing_when_votes_precede_publication() {
    assert_global_keeps_finalizing(&[1, 2, 3], Order::VoteFirst);
}

/// The same when only two members have not checked it: one more than a
/// quorum can miss.
#[test]
fn global_keeps_finalizing_while_two_members_checks_are_shut() {
    assert_global_keeps_finalizing(&[2, 3], Order::PublicationFirst);
}

/// One member that has not checked it costs GLOBAL at most its own turn.
#[test]
fn one_members_shut_check_costs_only_its_own_turn() {
    let mut committee = Committee::new(&[3], Order::PublicationFirst);
    let (carried, later) = committee.run();
    assert!(carried, "the other three finalize the carrying frame");
    assert!(
        later >= LATER - 1,
        "MORE THAN ITS TURN: {later} of {LATER} views finalized; {:#?}",
        committee.waits
    );
}

/// The simulation finalizes every view, the carrying one included, when the
/// checks run: they end only after a member waited for one, and the leader's
/// own vote is not counted.
#[test]
fn every_view_finalizes_while_the_checks_run() {
    let mut committee = Committee::new(&[1, 2, 3], Order::PublicationFirst);
    committee.opens_after_a_wait = true;
    let views = LATER + 1;
    let finalized = (0..views).filter(|n| committee.view(CARRYING + n)).count() as u64;
    assert_eq!(
        finalized, views,
        "NOT FINALIZED with the checks running; {:#?}",
        committee.waits
    );
    assert!(
        !committee.waits.is_empty(),
        "NOT CHECKED: no member waited for its check"
    );
}

/// A committee whose members `old` still vote unchecked and whose others vote
/// only on what they checked: whether one leader's operation finalizes, and
/// whether every later view does, while the checks of all others are shut.
fn assert_mixed(old: &[usize], carries: bool, goes_on: bool) {
    let mut committee = Committee::new(&[1, 2, 3], Order::PublicationFirst);
    for member in old {
        committee.vote_unchecked(*member);
    }
    let (carried, later) = committee.run();
    assert_eq!(
        (carried, later == LATER),
        (carries, goes_on),
        "MIXED COMMITTEE: with members {old:?} voting unchecked the carrying frame finalized: \
         {carried}, and {later} of {LATER} later views; {:#?}",
        committee.waits
    );
}

#[test]
fn four_unchecked_votes_stop_global() {
    assert_mixed(&[0, 1, 2, 3], true, false);
}

#[test]
fn a_quorum_of_unchecked_votes_stops_global() {
    assert_mixed(&[0, 1, 2], true, false);
}

/// One unchecked vote fewer than a quorum: GLOBAL goes on.
#[test]
fn two_unchecked_votes_do_not_stop_global() {
    assert_mixed(&[0, 1], false, true);
}

#[test]
fn an_unchecked_vote_of_the_leader_does_not_stop_global() {
    assert_mixed(&[0], false, true);
}

#[test]
fn an_unchecked_vote_of_another_member_does_not_stop_global() {
    assert_mixed(&[1], false, true);
}

/// With two members of each kind, one verdict among the two that ask for one
/// is enough for a certificate that a quorum cannot execute.
#[test]
fn one_verdict_among_two_new_members_certifies_with_two_old_ones() {
    let mut committee = Committee::new(&[1, 3], Order::PublicationFirst);
    for member in [0, 1] {
        committee.vote_unchecked(member);
    }
    let (carried, later) = committee.run();
    assert!(carried, "members 0, 1 and 2 vote yes");
    assert!(later < LATER, "the members with a verdict are no quorum");
}

/// Archives without a proof worker decline what carries a confidential
/// operation. One leaves a quorum; with two such operations never finalize,
/// and GLOBAL goes on without them.
#[test]
fn archives_without_a_worker_cost_confidential_operations_not_global() {
    let mut one = Committee::with(&[], Order::PublicationFirst, &[3]);
    assert!(
        one.view(CARRYING),
        "ONE WITHOUT WORKER: three verdicts are a quorum; {:#?}",
        one.waits
    );
    let mut two = Committee::with(&[], Order::PublicationFirst, &[2, 3]);
    let (carried, later) = two.run();
    assert_eq!(
        (carried, later),
        (false, LATER),
        "TWO WITHOUT WORKER: {:#?}",
        two.waits
    );
}

/// One member is silent and one has no verdict: the honest leader's frame is
/// lost. It leaves the operation out of its next turns, whose frames
/// finalize, and carries it again once the pause ends and the check too.
#[test]
fn a_leader_carries_an_operation_again_once_its_pause_ends() {
    let turn = MEMBERS as u64;
    let mut committee = Committee::new(&[2], Order::PublicationFirst);
    committee.silent = Some(3);
    committee.carries_again = true;
    assert!(!committee.view(CARRYING), "two verdicts are no quorum");
    for view in CARRYING + 1..=CARRYING + turn {
        let silent = view == CARRYING + 3;
        assert_eq!(
            committee.view(view),
            !silent,
            "TURN LOST AGAIN: view {view}; {:#?}",
            committee.waits
        );
    }
    assert_eq!(committee.carried, [CARRYING], "the operation is paused");
    committee.open();
    let pauses = committee.nodes[0].rig.leader.pauses();
    pauses.advance(Duration::from_secs(60));
    for view in CARRYING + turn + 1..=CARRYING + 2 * turn {
        committee.view(view);
    }
    assert_eq!(
        committee.carried,
        [CARRYING, CARRYING + 2 * turn],
        "NOT CARRIED AGAIN: the first pause is 60 s"
    );
    assert_eq!(committee.tip.1, CARRYING + 2 * turn, "and it finalizes");
}

/// Member 0's frame spends a coin. Member 1, the next leader, verified
/// another spend of that coin, which no other member has a verdict for. It
/// proposes without that one, and the view certifies. The `late` members
/// have not published member 0's frame.
fn assert_a_refused_spend_is_held(late: &[usize]) {
    use quil_execution::manager::{ConfidentialStanding, ExecutingFrame};
    let mut committee = Committee::new(&[], Order::PublicationFirst);
    committee.late = late.to_vec();
    committee.carries_again = true;
    let other = raw(shield_paying(0x70, 0x50));
    committee.nodes[1].check(&other);
    let next = &committee.nodes[1].rig;
    assert!(next.collector.add_message(CARRYING, other.clone()));
    assert!(committee.view(CARRYING), "setup: {:#?}", committee.waits);
    // Whoever published refuses the other spend and never checks it.
    for (n, node) in committee.nodes.iter().enumerate() {
        if !late.contains(&n) {
            std::fs::remove_file(node.dir.join("gate")).unwrap();
        }
    }
    let finalized = committee.view(CARRYING + 1);
    assert_eq!(
        (committee.carried.as_slice(), finalized),
        (&[CARRYING][..], true),
        "REFUSED SPEND CARRIED: the parent's state refuses it, late {late:?}; {:#?}",
        committee.waits
    );
    let pair = [(APPLICATION.to_vec(), other)];
    for (n, node) in committee.nodes.iter().enumerate() {
        let manager = &node.rig.source.execution_manager;
        let judged = manager.vote_operations(ExecutingFrame::Global(CARRYING + 1), &pair);
        let cached = matches!(judged[0].standing, ConfidentialStanding::Cached);
        assert_eq!(cached, n == 1, "setup: member {n}'s verdict");
    }
}

#[test]
fn a_leader_holds_a_verified_spend_its_parent_state_refuses() {
    assert_a_refused_spend_is_held(&[]);
}

/// The coin's spend stands in an ancestor no member published.
#[test]
fn a_leader_holds_a_verified_spend_an_unpublished_ancestor_refuses() {
    assert_a_refused_spend_is_held(&[0, 1, 2, 3]);
}

/// The leader published less than the others, or more: it judges by the
/// frame it builds on either way.
#[test]
fn a_leader_at_another_height_holds_a_refused_spend() {
    assert_a_refused_spend_is_held(&[1]);
    assert_a_refused_spend_is_held(&[0, 2, 3]);
}

/// A verified spend that no state refuses rides.
#[test]
fn a_leader_carries_a_verified_spend_state_accepts() {
    let mut committee = Committee::new(&[], Order::PublicationFirst);
    committee.carries_again = true;
    let finalized = committee.view(CARRYING);
    assert_eq!(
        (committee.carried.as_slice(), finalized),
        (&[CARRYING][..], true),
        "VERIFIED SPEND HELD: state accepts it; {:#?}",
        committee.waits
    );
}
