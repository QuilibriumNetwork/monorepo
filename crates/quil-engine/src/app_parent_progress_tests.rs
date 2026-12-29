//! Whether a shard's frames keep finalizing while its members' checks are
//! held shut. A committee of four, each member with its own store, its real
//! proposer and its own proof worker, votes view by view; the worker of every
//! member ends only once the test opens the gate. A member counts as waiting
//! once a check it needs runs behind the shut gate or its vote is put off,
//! never after a time. One that gives no answer and takes no step for
//! [`SILENCE`] has stopped, and the test says so.
use super::*;
use crate::app_engine::shield_hold_tests as hold;
use crate::cw_app_seams::AppSeamProposer;
use quil_cw_consensus::adapters::{Deferral, GlobalProposer as _, ProposalContext};
use std::sync::mpsc;

/// The members whose votes the test asks; the fourth leads the view that
/// carries the operation and votes for its own proposal only.
const ASKED: usize = 3;
const QUORUM: usize = 3;
/// The views after that one, each led by a member that carries nothing.
const LATER: u64 = 3;
/// How long a member may give no answer and take no step before it counts as
/// stopped. A whole test takes seconds, and the runner ends one after ten
/// minutes without a word of what stopped.
const SILENCE: Duration = Duration::from_secs(60);

/// A proof worker that marks its run in `marks` and accepts once `gate`
/// exists.
fn gated_worker(marks: &std::path::Path, name: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let script = marks.join(name);
    let text = format!(
        "#!/bin/sh\ncat > /dev/null\nmkdir -p {0}/run-$$\n\
         until [ -e {0}/gate ]; do sleep 0.1; done\nexit 80\n",
        marks.display(),
    );
    std::fs::write(&script, text).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

/// One member's node.
pub(super) struct Node {
    pub(super) rig: Rig,
    pub(super) parents: Arc<AppParentExecutor>,
    pub(super) seam: AppSeamProposer,
    steps: Arc<Mutex<Vec<Step>>>,
}

impl Node {
    pub(super) fn new(marks: &std::path::Path, name: &str, coins: &[LegacyCoin]) -> Arc<Self> {
        // The worker's own limit never ends a check here.
        let rig = token_rig(None, gated_worker(marks, name), secs(3_600));
        Self::over(rig, coins)
    }

    /// The node over `rig`, whose store holds `coins`.
    pub(super) fn over(rig: Rig, coins: &[LegacyCoin]) -> Arc<Self> {
        write_coins(&rig, coins);
        let parents = plain(&rig);
        let steps = at_steps(&parents, |_| ());
        let led = leader(&rig, rig.clock.clone());
        let seam = seam(&rig, led, parents.clone(), Arc::new(Sent::default()));
        Arc::new(Self {
            rig,
            parents,
            seam,
            steps,
        })
    }

    /// Whether it is at the proofs of a parent it has not executed. It passes
    /// here over a parent that has none to verify, too.
    fn verifies_a_parent(&self) -> bool {
        self.parents.is_executing() && self.steps.lock().unwrap().last() == Some(&Step::Proofs)
    }
}

/// What a member did when it was asked.
#[derive(Debug, PartialEq, Eq)]
enum Did<T> {
    Answered(T),
    /// It answers only once a check behind the gate ends, or it stopped.
    Waited(String),
}

/// A finalized frame.
#[derive(Clone, Copy)]
struct Final {
    digest: Digest,
    view: u64,
    /// Every frame up to this one carries nothing to verify.
    clean: bool,
}

struct Committee {
    marks: tempfile::TempDir,
    /// The node of whichever member leads: it executes the frames it builds
    /// on, and holds none of them as canonical.
    leader: Arc<Node>,
    members: Vec<Arc<Node>>,
    tip: Final,
    /// What each member and leader waited for.
    waits: Vec<String>,
    /// Open the gate once an answer was put off and a check runs, and ask
    /// again, instead of reporting the wait.
    opens_after_a_wait: bool,
    /// [`SILENCE`], or less where a test stops a member itself.
    silence: Duration,
    waiting: Vec<std::thread::JoinHandle<()>>,
}

impl Drop for Committee {
    fn drop(&mut self) {
        self.open();
    }
}

impl Committee {
    /// A committee whose tip is an empty frame, and an operation it can
    /// carry.
    fn new() -> (Self, Vec<MessageBundle>) {
        let (_, operation, coins, _) = shield_requests(1, &[80]);
        let marks = tempfile::tempdir().unwrap();
        let node = |name: &str| Node::new(marks.path(), name, &coins);
        let leader = node("leader");
        let members: Vec<_> = (0..ASKED).map(|n| node(&format!("member-{n}"))).collect();
        let (first, digest) = parent(&leader.rig, 0);
        offer(&leader.rig, &first);
        for member in &members {
            offer(&member.rig, &first);
            execute_empty(&member.rig, &first);
        }
        let committee = Self {
            marks,
            leader,
            members,
            tip: Final {
                digest,
                view: RANK,
                clean: true,
            },
            waits: Vec::new(),
            opens_after_a_wait: false,
            silence: SILENCE,
            waiting: Vec::new(),
        };
        (committee, operation)
    }

    fn open(&self) {
        let _ = std::fs::write(self.marks.path().join("gate"), b"");
    }

    fn is_open(&self) -> bool {
        self.marks.path().join("gate").exists()
    }

    /// Run `ask` on a thread of `node` until it answers or waits for a check
    /// behind the shut gate, or stops. Once the gate is open a deferred answer
    /// is asked for again, as the consensus adapter does.
    fn ask<T: Send + 'static>(
        &mut self,
        node: &Arc<Node>,
        ask: impl Fn(&Node) -> std::result::Result<T, Deferral> + Send + Clone + 'static,
    ) -> Did<T> {
        let silence = self.silence;
        let mut last = (0, std::time::Instant::now());
        let mut stopped = || {
            let steps = node.steps.lock().unwrap();
            if steps.len() != last.0 {
                last = (steps.len(), std::time::Instant::now());
            }
            (last.1.elapsed() >= silence).then(|| {
                let step = steps.last();
                format!("STOPPED: no answer and no step for {silence:?}, last step {step:?}")
            })
        };
        loop {
            let (send, answers) = mpsc::channel();
            let (asked, call) = (node.clone(), ask.clone());
            self.waiting.push(std::thread::spawn(move || {
                let _ = send.send(call(&asked));
            }));
            let deferral = loop {
                match answers.recv_timeout(Duration::from_millis(20)) {
                    Ok(Ok(answer)) => return Did::Answered(answer),
                    Ok(Err(deferral)) => break deferral,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        // Over a clean tip a node only passes this step,
                        // whatever check another member's vote started. Over
                        // one that carries the operation the shut gate holds
                        // it there, in a check it started or joined: the
                        // nodes of a process share the running ones, so the
                        // marks do not say whose check it is.
                        let held = !self.tip.clean && runs(self.marks.path()) > 0;
                        if !self.is_open() && held && node.verifies_a_parent() {
                            return Did::Waited("the parent's proofs, before executing it".into());
                        }
                        if let Some(why) = stopped() {
                            return Did::Waited(why);
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => panic!("a member's call panicked"),
                }
            };
            if self.opens_after_a_wait {
                if runs(self.marks.path()) > 0 {
                    self.open();
                }
            } else if !self.is_open() {
                return Did::Waited(deferral.why.unwrap_or_default());
            }
            if let Some(why) = stopped() {
                let deferred = deferral.why.unwrap_or_default();
                return Did::Waited(format!("{why}, put off: {deferred}"));
            }
            std::thread::sleep(deferral.delay);
        }
    }

    /// The view after the last one held: its leader proposes a child of the
    /// tip carrying `requests`, the members vote, and a quorum finalizes it.
    /// Returns whether it did.
    fn view(&mut self, view: u64, requests: &[MessageBundle], leader_votes: bool) -> bool {
        let tip = self.tip;
        let leader = self.leader.clone();
        let prepared = self.ask(&leader, move |node| {
            node.parents.prepare(tip.digest, tip.view).map_err(|error| {
                assert!(
                    matches!(
                        error,
                        QuilError::PrivateExecutionBusy(_) | QuilError::ExecutionUnavailable(_)
                    ),
                    "the leader cannot execute the tip: {error}"
                );
                Deferral::busy(error.to_string())
            })
        });
        let (digest, bytes) = match prepared {
            Did::Answered(prepared) => {
                let child = child_with(&leader.rig, &prepared, tip.digest, view, 0, requests);
                let digest = offer(&leader.rig, &child);
                (digest, prost::Message::encode_to_vec(&child))
            }
            Did::Waited(why) => {
                self.waits
                    .push(format!("view {view}: the leader waits: {why}"));
                // No honest member can propose. One that has the tip's state
                // could: the members are asked for a vote on that tip.
                (
                    digest_from_identity([view as u8; 32]),
                    b"a proposal".to_vec(),
                )
            }
        };
        let context = ProposalContext {
            epoch: 0,
            view,
            parent_view: tip.view,
            parent: tip.digest,
            leader: None,
        };
        let mut votes = usize::from(leader_votes);
        for (index, member) in self.members.clone().iter().enumerate() {
            let bytes = bytes.clone();
            let vote = self.ask(member, move |node| {
                node.seam
                    .verify_or_defer(context, digest, Some(bytes.clone()))
            });
            match vote {
                Did::Answered(vote) => votes += usize::from(vote),
                Did::Waited(why) => self
                    .waits
                    .push(format!("view {view}: member {index} waits: {why}")),
            }
        }
        if votes < QUORUM {
            return false;
        }
        let frame: AppShardFrame = prost::Message::decode(&bytes[..]).unwrap();
        let clean = tip.clean && requests.is_empty();
        for member in &self.members {
            offer(&member.rig, &frame);
            // A frame past an operation nobody verified waits for its proofs
            // to materialize too.
            if clean {
                execute_empty(&member.rig, &frame);
            }
        }
        self.tip = Final {
            digest,
            view,
            clean,
        };
        true
    }
}

/// A leader's frame carries `requests` with the members' checks shut, and
/// [`LATER`] views follow. Then the gate opens and one more view finalizes,
/// which shows that nothing but the checks held the shard.
fn assert_the_shard_keeps_finalizing(
    mut committee: Committee,
    requests: &[MessageBundle],
    leader_votes: bool,
) {
    let carried = committee.view(RANK + 1, requests, leader_votes);
    let later = (0..LATER)
        .filter(|n| committee.view(RANK + 2 + n, &[], false))
        .count() as u64;
    let waits = std::mem::take(&mut committee.waits);
    for wait in &waits {
        println!("measured: {wait}");
    }
    println!("measured: carrying frame finalized {carried}, later views finalized {later}");
    committee.open();
    let resumed = committee.view(RANK + 2 + LATER, &[], false);
    assert!(
        resumed,
        "SHARD STOPPED: no view finalizes once the checks end either; {waits:#?}, then {:#?}",
        committee.waits
    );
    for call in std::mem::take(&mut committee.waiting) {
        call.join()
            .expect("a waiting call ends once the gate opens");
    }
    assert_eq!(
        later, LATER,
        "SHARD STOPPED: {later} of {LATER} views finalized while the members' checks were shut \
         (the frame carrying the operation finalized: {carried}); {waits:#?}"
    );
}

/// One leader puts an operation no other member has seen in its proposal.
/// Whatever its own view comes to, every later one finalizes while the
/// members' checks are shut.
#[test]
fn a_shard_keeps_finalizing_after_a_leaders_unseen_operation() {
    let (committee, operation) = Committee::new();
    assert_the_shard_keeps_finalizing(committee, &operation, true);
}

/// The leader of the last of those views is slow over a tip that carries
/// nothing to verify, while the members' checks run. It passes the step where
/// a parent's proofs are verified and has no check of its own behind the
/// gate: it proposes, and is not one that waits.
#[test]
fn a_leader_passing_an_empty_parents_proofs_is_not_waiting() {
    // The tip executed for the carrying view, then the two finalized after.
    const LAST: u32 = LATER as u32;
    let (committee, operation) = Committee::new();
    let passed = Arc::new(AtomicU32::new(0));
    let (steps, count) = (committee.leader.steps.clone(), passed.clone());
    let marks = committee.marks.path().to_path_buf();
    *committee.leader.parents.at_step.lock().unwrap() = Some(Arc::new(move |step| {
        steps.lock().unwrap().push(step);
        if step == Step::Proofs && count.fetch_add(1, Ordering::SeqCst) + 1 == LAST {
            while runs(&marks) == 0 {
                std::thread::sleep(Duration::from_millis(20));
            }
            // Many times what the committee waits before it looks at the step.
            std::thread::sleep(Duration::from_millis(500));
        }
    }));
    assert_the_shard_keeps_finalizing(committee, &operation, true);
    let passed = passed.load(Ordering::SeqCst);
    assert!(
        passed >= LAST,
        "setup: the leader was never slow: it passed the step {passed} times"
    );
}

/// The same when an honest leader holds a long operation that arrived 12 s
/// ago and that it alone verified: what it carries is its own choice.
#[test]
fn a_shard_keeps_finalizing_after_an_honest_leaders_recent_operation() {
    let carried = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(async { honest_leader_carries(12) });
    println!("measured: an honest leader carries it at 12 s of age: {carried}");
    let (committee, operation) = Committee::new();
    let requests = if carried { &operation[..] } else { &[] };
    assert_the_shard_keeps_finalizing(committee, requests, true);
}

/// A leader that stops over a tip that carries nothing to verify is named: the
/// test neither takes it for one that passes nor waits for it without end.
#[test]
fn a_leader_stopped_over_an_empty_parent_is_named() {
    let (mut committee, _) = Committee::new();
    committee.silence = secs(1);
    let steps = committee.leader.steps.clone();
    let gate = committee.marks.path().join("gate");
    *committee.leader.parents.at_step.lock().unwrap() = Some(Arc::new(move |step| {
        steps.lock().unwrap().push(step);
        // A leader that is waited for goes on after many times the silence,
        // and its view finalizes.
        let held = std::time::Instant::now();
        while step == Step::Proofs && !gate.exists() && held.elapsed() < secs(30) {
            std::thread::sleep(Duration::from_millis(20));
        }
    }));
    let finalized = committee.view(RANK + 1, &[], false);
    let waits = &committee.waits;
    println!("measured: finalized {finalized}, {waits:?}");
    let named = |why: &String| why.contains("the leader waits: STOPPED");
    assert!(
        !finalized && waits.iter().any(named),
        "NOT NAMED: the test waited for a stopped leader: finalized {finalized}, {waits:?}"
    );
}

/// The simulation finalizes every view, the carrying one included, when the
/// members' checks run. They end only after a member put its vote off, so the
/// first vote is asked without a verdict.
#[test]
fn every_view_finalizes_while_the_members_checks_run() {
    let (mut committee, operation) = Committee::new();
    committee.opens_after_a_wait = true;
    let views = LATER + 1;
    let finalized = (0..views)
        .filter(|n| {
            let requests = if *n == 0 { &operation[..] } else { &[] };
            // The leader's vote would make up for a member that refuses.
            committee.view(RANK + 1 + n, requests, false)
        })
        .count() as u64;
    assert_eq!(finalized, views, "NOT FINALIZED with the checks running");
    assert!(
        committee.is_open(),
        "NOT CHECKED: no member's vote waited for its check"
    );
}

/// Whether the real leader of a committee of 19 carries a long operation it
/// verified, `age` seconds after it arrived.
fn honest_leader_carries(age: u64) -> bool {
    use quil_execution::token_intrinsic::global_commit::set_batch_shield_frame_for_thread;
    use quil_lattice_ct::confidential::relation::membership::IDENTITY_BYTES;
    set_batch_shield_frame_for_thread(Some(0));
    let mut rig = hold::rig(hold::half(false), hold::Proofs::Accepting);
    let member = |n: u8| quil_types::consensus::ProverInfo {
        public_key: vec![n; 57],
        address: vec![n; 32],
        status: quil_types::consensus::ProverStatus::Active,
        kick_frame_number: 0,
        allocations: vec![],
        available_storage: 0,
        seniority: 0,
        delegate_address: vec![],
    };
    rig.registry.set_provers((1..=19).map(member).collect());
    let shield = hold::formed_batch_shield_with(&rig, [5; IDENTITY_BYTES], b"RECENT");
    let data = hold::bundle(vec![shield]);
    rig.engine.handle_prover_message(&data);
    assert_eq!(rig.collector.total_pending(), 1, "setup: it is collected");
    let application = quil_execution::domains::QUIL_TOKEN.to_vec();
    let exec = rig.engine.execution_engine.as_ref().unwrap();
    exec.preverify_bundles(&[(application.clone(), data.clone())]);
    assert!(
        exec.verified_to_execute(&application, &data),
        "setup: the leader verified it"
    );
    let key = crate::admission_verify::digest(&canonical_app_message(&data));
    rig.leader
        .routing_seen
        .lock()
        .unwrap()
        .get_mut(&key)
        .expect("setup: the arrival is stamped")
        .arrived = std::time::Instant::now().checked_sub(secs(age)).unwrap();
    hold::turn(&rig.leader, 1);
    let proposed = rig.leader.frame_requests.lock().unwrap();
    assert_eq!(proposed.len(), 1, "setup: the leader proposed a frame");
    let carried = proposed.values().flatten().count() > 0;
    drop(proposed);
    set_batch_shield_frame_for_thread(None);
    carried
}
