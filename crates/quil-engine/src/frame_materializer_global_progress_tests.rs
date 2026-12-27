//! Whether GLOBAL keeps finalizing frames while its members' checks are held
//! shut. A committee of mainnet's size since its succession, each member with
//! its own store, its real proposer, voter and finalization, and its own proof
//! worker, goes view by view; a member's worker ends only once the test opens
//! that member's gate. A member counts as waiting once its check runs behind
//! the shut gate or its vote is put off, never after a time.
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
            Some(gated_worker(&dir)),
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

    /// Whether its GLOBAL execution is held by a check behind its shut gate.
    fn is_held(&self) -> bool {
        !self.is_open() && self.dir.join("run").exists() && self.rig.executor.busy()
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
        let dir = tempfile::tempdir().unwrap();
        let signer = Arc::new(quil_crypto::FalconSigner::generate());
        let prover = Arc::new(NamingProver(Default::default()));
        let nodes: Vec<_> = (0..MEMBERS)
            .map(|n| {
                let home = dir.path().join(format!("member-{n}"));
                Node::new(home, n, &signer, prover.clone())
            })
            .collect();
        let genesis = nodes[0].rig.genesis;
        assert!(
            nodes.iter().all(|node| node.rig.genesis == genesis),
            "setup: the members share a genesis"
        );
        let operation = raw(shield());
        for (n, node) in nodes.iter().enumerate() {
            if !unchecked.contains(&n) {
                node.check(&operation);
            }
        }
        let mut committee = Self {
            dir,
            nodes,
            operation,
            order,
            opens_after_a_wait: false,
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
        for _ in 0..50 {
            if let Some(proposed) = node.seam.propose_with_context(context) {
                return Some(proposed);
            }
            if !node.is_open() && self.tip.1 >= CARRYING {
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
                    Err(mpsc::RecvTimeoutError::Timeout) if node.is_held() => {
                        self.waited(context.view, member, "its vote runs the check itself");
                        if !self.opens_after_a_wait {
                            return false;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => panic!("a member's vote panicked"),
                }
            };
            if !node.is_open() {
                let held = node.is_held();
                self.waited(
                    context.view,
                    member,
                    &format!("its vote is put off (a check holds its execution: {held})"),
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
        assert_eq!(
            frame.requests.len(),
            usize::from(view == CARRYING),
            "setup: only member 0's first proposal carries the operation"
        );
        if view == CARRYING {
            let leads = &self.nodes[leader].rig.leader;
            leads.refuse_for(&self.operation, "proposed once");
        }
        let mut votes = usize::from(!self.opens_after_a_wait);
        for member in (0..MEMBERS).filter(|n| *n != leader) {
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
            node.finalized.lock().unwrap().push_back(frame.clone());
            if self.order == Order::PublicationFirst || view < CARRYING {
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
