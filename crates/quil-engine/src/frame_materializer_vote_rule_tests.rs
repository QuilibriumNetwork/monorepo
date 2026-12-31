//! What a member answers a GLOBAL proposal whose confidential operations it
//! has or has not checked. Three yes votes finalize a frame, and finalized it
//! runs those checks in place: a yes without a verdict of one's own lets one
//! leader stop GLOBAL.
use super::*;

/// The coins the voter's genesis holds: a shield of one is judged by the
/// worker, a shield of any other is refused by state before its proof.
const COINS: std::ops::Range<u8> = 0x70..0x73;
/// The view of the first proposal a test votes on.
const VIEW: u64 = 73;
/// How often a vote that waits is asked again before the test goes on.
const ASKS: usize = 10;

/// A proposal as consensus hands it to a vote.
struct Proposed {
    context: ProposalContext,
    digest: Digest,
    bytes: Vec<u8>,
}

/// One member, its proof worker answering what the test says.
struct Voter {
    dir: tempfile::TempDir,
    rig: Rig,
    seam: GlobalSeamProposer,
    genesis: GlobalFrame,
}

/// A worker that notes each run in `dir/runs` and ends with the exit code in
/// `dir/answer` once there is one.
fn answering_worker(dir: &Path) -> WorkerVerifier {
    use std::os::unix::fs::PermissionsExt as _;
    let script = dir.join("answering.sh");
    let text = format!(
        "#!/bin/sh\ncat > /dev/null\necho run >> '{0}/runs'\n\
         until [ -s '{0}/answer' ] || [ ! -d '{0}' ]; do sleep 0.05; done\nexit $(cat '{0}/answer')\n",
        dir.display(),
    );
    std::fs::write(&script, text).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    WorkerVerifier::new(script, 600, Duration::from_secs(600))
        .and_then(|w| w.with_concurrency(2))
        .unwrap()
}

impl Voter {
    fn new() -> Self {
        Self::with(|dir| Some(answering_worker(dir)))
    }

    fn with(worker: impl FnOnce(&Path) -> Option<WorkerVerifier>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let signer = Arc::new(quil_crypto::FalconSigner::generate());
        let fixture = token_fixture_seeded(signer.public_key(), worker(dir.path()), |crdt| {
            for salt in COINS {
                legacy_coin_of(salt, Some(crdt));
            }
        });
        Self::over(dir, Rig::over(signer, fixture))
    }

    fn over(dir: tempfile::TempDir, rig: Rig) -> Self {
        let genesis = rig.clock.get_global_clock_frame(0).unwrap();
        let seam = rig.seam(&genesis);
        Self {
            dir,
            rig,
            seam,
            genesis,
        }
    }

    /// End every run of the worker with `code` from now on.
    fn say(&self, code: u8) {
        // Written whole before the worker can read it.
        let answer = self.dir.path().join("answer.next");
        std::fs::write(&answer, code.to_string()).unwrap();
        std::fs::rename(answer, self.dir.path().join("answer")).unwrap();
    }

    /// Hold the worker's next runs.
    fn say_nothing(&self) {
        std::fs::remove_file(self.dir.path().join("answer")).unwrap();
    }

    fn runs(&self) -> usize {
        std::fs::read_to_string(self.dir.path().join("runs")).map_or(0, |runs| runs.lines().count())
    }

    /// `view`'s proposal of the first frame, carrying `messages`.
    fn proposed(&self, view: u64, messages: &[Vec<u8>]) -> Proposed {
        self.child(&self.rig.source, &self.genesis, view, messages)
    }

    /// `view`'s proposal of a child of `parent`, whose execution leaves the
    /// state of `source`.
    fn child(
        &self,
        source: &FrameMaterializer,
        parent: &GlobalFrame,
        view: u64,
        messages: &[Vec<u8>],
    ) -> Proposed {
        let above = parent.header.as_ref().unwrap();
        let number = above.frame_number + 1;
        let mut frame = state_frame(source, number, view, id(parent));
        for message in messages {
            let decoded = crate::consensus_wire::decode_message_bundle_at(message, Some(number));
            frame.requests.push(decoded.unwrap());
        }
        body_root(&mut frame);
        // Two proposals of one height are two frames.
        frame.header.as_mut().unwrap().output[8..16].copy_from_slice(&view.to_be_bytes());
        Proposed {
            context: ProposalContext {
                view,
                ..self.rig.context(parent)
            },
            digest: id(&frame),
            bytes: crate::consensus_wire::encode_global_frame(&frame).unwrap(),
        }
    }

    /// The vote on `proposed`, asked once, or that it waits.
    fn vote(&self, proposed: &Proposed) -> Option<bool> {
        let body = Some(proposed.bytes.clone());
        self.seam
            .verify_or_defer(proposed.context, proposed.digest, body)
            .ok()
    }

    /// Whether the vote on `proposed` waits each time it is asked again, its
    /// GLOBAL execution free meanwhile.
    fn waits(&self, proposed: &Proposed) -> std::result::Result<(), String> {
        for ask in 1..=ASKS {
            if let Some(vote) = self.vote(proposed) {
                return Err(format!("ask {ask} was answered {vote}"));
            }
            if self.rig.executor.busy() {
                return Err(format!("after ask {ask} the execution was held"));
            }
        }
        Ok(())
    }

    /// The vote on `proposed` once it waits no longer.
    fn answer(&self, proposed: &Proposed) -> bool {
        let begun = Instant::now();
        loop {
            if let Some(vote) = self.vote(proposed) {
                return vote;
            }
            assert!(begun.elapsed() < PROGRESS_LIMIT, "the vote never ended");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Have the worker give `message` the verdict `code`, ahead of any frame.
    fn check(&self, message: &[u8], code: u8) {
        self.say(code);
        let runs = self.runs();
        let frame = ancestor_of(&self.rig, &[message.to_vec()]);
        let routed = self.rig.source.routed_global_bundles(&frame).unwrap();
        self.rig
            .source
            .execution_manager
            .preverify_global_bundles(1, &routed);
        assert_eq!(self.runs(), runs + 1, "setup: the worker judged it");
        self.say_nothing();
    }
}

/// A vote on an operation this member has not checked waits, holding nothing,
/// and is a yes once the check, which it asked for, accepts.
#[test]
fn a_vote_waits_for_the_verdict_it_asked_for() {
    let voter = Voter::new();
    let proposed = voter.proposed(VIEW, &[raw(shield())]);
    let waited = voter.waits(&proposed);
    assert_eq!(
        waited,
        Ok(()),
        "VOTED UNCHECKED: an operation without a verdict here"
    );
    voter.say(80);
    assert!(voter.answer(&proposed), "the check accepted the operation");
    assert_eq!(voter.runs(), 1, "one check");
}

/// Execution leaves an operation the worker rejected out, so a frame of
/// rejected operations needs nothing more from this member.
#[test]
fn a_rejected_operation_alone_does_not_hold_the_vote() {
    let voter = Voter::new();
    let rejected = raw(shield_of(COINS.start));
    voter.check(&rejected, 81);
    let vote = voter.vote(&voter.proposed(VIEW, &[rejected]));
    assert_eq!(vote, Some(true), "REJECTED HELD: it has a verdict");
}

/// Each operation answers for itself: a rejected one does not stand for the
/// unchecked one beside it.
#[test]
fn a_rejected_operation_does_not_hide_an_unchecked_one() {
    let voter = Voter::new();
    let rejected = raw(shield_of(COINS.start));
    voter.check(&rejected, 81);
    let unchecked = raw(shield_of(COINS.start + 1));
    let waited = voter.waits(&voter.proposed(VIEW, &[rejected, unchecked]));
    assert_eq!(
        waited,
        Ok(()),
        "UNCHECKED HIDDEN: the rejected operation answered for the frame"
    );
}

/// What this member's state refuses before its proof has no verdict: the
/// leader's state may admit it. The vote waits, and nothing is checked.
#[test]
fn an_operation_state_refuses_puts_the_vote_off_and_is_not_checked() {
    let voter = Voter::new();
    let refused = raw(shield_of(COINS.end));
    let waited = voter.waits(&voter.proposed(VIEW, &[refused]));
    assert_eq!(
        waited,
        Ok(()),
        "REFUSED VOTED: another state may run the check this one skipped"
    );
    voter.say(80);
    queue_ran();
    assert_eq!(
        voter.runs(),
        0,
        "REFUSED CHECKED: its check settles nothing"
    );
}

/// An archive without a proof worker never has a verdict: it declines at
/// once instead of waiting its patience out.
#[test]
fn an_archive_without_a_proof_worker_declines_at_once() {
    let voter = Voter::with(|_| None);
    let shielding = voter.proposed(VIEW, &[raw(shield())]);
    let logs = crate::frame_materializer::tests::logged(|| {
        for ask in 0..3 {
            let vote = voter.vote(&shielding);
            assert_eq!(vote, Some(false), "NO VERIFIER: ask {ask}");
        }
    });
    let lines = logs.matches("no confidential proof verifier").count();
    assert_eq!(lines, 1, "one operator line per interval: {logs}");
    let empty = voter.vote(&voter.proposed(VIEW + 1, &[]));
    assert_eq!(empty, Some(true), "it votes for what it can execute");
}

/// A vote over an unfinalized ancestor whose operation this member has not
/// checked waits too, instead of running the check inside its execution.
#[test]
fn a_vote_over_an_unchecked_ancestor_does_not_check_it_in_place() {
    let voter = Voter::new();
    // At once: a check run in place ends, and the first ask is answered.
    voter.say(80);
    let ancestor = ancestor_of(&voter.rig, &[raw(shield())]);
    voter.rig.put(&ancestor);
    voter.seam.note_frame(id(&ancestor), 1);
    let expected = executed(&voter.rig, &ancestor);
    let child = voter.child(&expected.source, &ancestor, VIEW, &[]);
    let first = voter.vote(&child);
    assert_eq!(
        first, None,
        "CHECKED IN PLACE: the vote ran the ancestor's check while it held the execution"
    );
    assert!(!voter.rig.executor.busy(), "the execution is free");
    assert!(voter.answer(&child), "the queue checked the ancestor's");
}

/// A node of its own that executed `frame` over `rig`'s genesis. The process
/// keeps verdicts by the policy they were given under, so it has another.
fn executed(rig: &Rig, frame: &GlobalFrame) -> Fixture {
    let mut policy = quil_execution::token_intrinsic::dispatch::TokenPolicy::for_network(1);
    policy.native_budget.max_native_bytes -= 1;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("answer"), b"80").unwrap();
    let fixture = token_fixture_under(
        policy,
        rig.signer.public_key(),
        Some(answering_worker(dir.path())),
        quil_execution::testing::NoopExecutionCrypto::new().key_manager,
        |crdt| {
            for salt in COINS {
                legacy_coin_of(salt, Some(crdt));
            }
        },
    );
    let outcome = fixture.source.materialize(frame).unwrap();
    assert_eq!(outcome.processed, frame.requests.len(), "setup: it runs");
    fixture
}

#[path = "frame_materializer_vote_checks_tests.rs"]
mod vote_checks_tests;

#[path = "frame_materializer_finalized_slot_tests.rs"]
mod finalized_slot_tests;

#[path = "frame_materializer_finalized_wait_tests.rs"]
mod finalized_wait_tests;
