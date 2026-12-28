//! The wait of a repeated seal ([`ParentSource::reseal_wait`]) through the
//! handoff proposer, over GLOBAL's own session, request and tip records and
//! the shard's stored frames.

use super::successor_tests::{commit, crdt, global_state};
use super::*;
use crate::test_support::begin_global_sync;
use quil_cw_consensus::adapters::{
    digest_from_identity, BlockStore, Deferral, Digest, GlobalProposer,
};
use quil_cw_consensus::handoff::automaton::{AuthorizedParent, HandoffProposer};
use quil_cw_consensus::handoff::reseal_wait::{RESEAL_WAIT_CAP, RESEAL_WAIT_POLL};
use quil_execution::global_intrinsic::handoff::DesiredCommittee;
use quil_execution::hypergraph_state::HypergraphState;
use quil_execution::token_intrinsic::coin_blocks;
use quil_store::testing::InMemoryClockStore;
use quil_types::crypto::Signer as _;
use quil_types::proto::global::{AppShardFrame, FrameHeader, GlobalFrame, GlobalFrameHeader};
use std::sync::atomic::AtomicU64;
use std::time::Duration;

/// The next case's application: a shard's warning is bounded per filter, so
/// each case needs its own to be seen.
static APPLICATIONS: AtomicU64 = AtomicU64::new(1);
/// The GLOBAL frame the frame with requests is anchored to.
const ANCHOR: u64 = 10;
/// GLOBAL frames after a header's anchor from which it can ride no more.
const WINDOW: u64 = 14;

/// Why the session closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Closing {
    Split,
    Merge,
    /// A split below the width of a coin block: neither child owns the block
    /// the shard owned whole.
    UnownedBlock,
    Membership,
}

impl Closing {
    /// The shards that close, the session's first, and those that follow.
    fn shards(self) -> (Vec<Vec<bool>>, Vec<Vec<bool>>) {
        let halves = |path: Vec<bool>| {
            [false, true]
                .map(|bit| [path.clone(), vec![bit]].concat())
                .to_vec()
        };
        match self {
            Self::Split => (vec![vec![true]], halves(vec![true])),
            Self::Merge => (halves(vec![true]), vec![vec![true]]),
            Self::UnownedBlock => {
                let path = vec![true; usize::from(coin_blocks::INITIAL_BLOCK_BITS)];
                let whole = (1 << coin_blocks::INITIAL_BLOCK_BITS) - 1;
                let block = coin_blocks::block_id(coin_blocks::INITIAL_BLOCK_BITS, whole).unwrap();
                let owns = |shard: &Vec<bool>| coin_blocks::shard_owns_block(shard, block);
                let children = halves(path.clone());
                assert!(owns(&path) && !children.iter().any(owns), "setup");
                (vec![path], children)
            }
            Self::Membership => (vec![vec![true]], vec![vec![true]]),
        }
    }
}

struct NoData;
impl GlobalProposer for NoData {
    fn propose(&self, _: u64, _: Digest) -> Option<(Digest, Vec<u8>)> {
        None
    }
    fn verify(&self, _: u64, _: Digest, _: Digest, _: Option<Vec<u8>>) -> bool {
        false
    }
}

/// What a [`Case`]'s private execution fails with.
type Execution = Arc<Mutex<Box<dyn Fn() -> QuilError + Send>>>;

/// A closing session above a seal of its last frame that did not finalize.
struct Case {
    global: Arc<HypergraphCrdt>,
    state: HypergraphState,
    session: Session,
    anchors: Arc<InMemoryClockStore>,
    shard: Arc<InMemoryClockStore>,
    source: Arc<ParentSource>,
    checkpoint: Checkpoint,
    proposer: HandoffProposer,
    /// Asked only while the checkpoint's own frame is not stored.
    execution: Execution,
    request: [u8; 32],
    above: ProposalContext,
    /// The body of the seal to repeat.
    first: Vec<u8>,
    /// The bodies this member holds.
    blocks: BlockStore,
    waits: Arc<ResealWaits>,
    /// The seconds this member's own clock shows.
    clock: Arc<AtomicU64>,
    /// GLOBAL's last committed frame.
    committed: u64,
}

impl Case {
    /// The session's frames from 1 on, each with its GLOBAL anchor and its
    /// number of requests; without any the seal is of the session's base.
    fn new(closing: Closing, frames: &[(u64, usize)]) -> Self {
        let mut application = [0x11; 32];
        let own = APPLICATIONS.fetch_add(1, Ordering::Relaxed);
        application[..8].copy_from_slice(&own.to_be_bytes());
        let (global, state) = global_state();
        let mut members: Vec<Vec<u8>> = (0..3)
            .map(|_| quil_crypto::FalconSigner::generate().public_key().to_vec())
            .collect();
        members.sort();
        let filters = |shards: Vec<Vec<bool>>| -> Vec<Vec<u8>> {
            shards
                .iter()
                .map(|path| quil_forest::encode_shard_bit_path(&application, path))
                .collect()
        };
        let (sources, targets) = closing.shards();
        let (sources, targets) = (filters(sources), filters(targets));
        let sessions: Vec<_> = sources
            .iter()
            .map(|filter| Session {
                chain_id: [7; 32],
                filter: filter.clone(),
                generation: 1,
                genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
                base_frame: 0,
                authorization: [0; 32],
                members: members.clone(),
            })
            .collect();
        commit(&global, &state, 1);
        for session in &sessions {
            handoff::initialize(&state, 2, session).unwrap();
        }
        commit(&global, &state, 2);
        let targets = targets
            .into_iter()
            .map(|filter| DesiredCommittee {
                filter,
                members: members.clone(),
            })
            .collect();
        let request = handoff::schedule(&state, 3, sources, targets).unwrap();
        commit(&global, &state, 3);

        let session = sessions[0].clone();
        let shard = Arc::new(InMemoryClockStore::new());
        let mut checkpoint = Checkpoint {
            frame: 0,
            view: 0,
            digest: session.genesis,
            state_roots: [[0; 32]; 4],
            history_root: [0; 32],
        };
        for (index, (anchor, requests)) in frames.iter().enumerate() {
            let number = index as u64 + 1;
            checkpoint = Checkpoint {
                frame: number,
                view: 2 * number,
                digest: put(&shard, &session.filter, number, *anchor, *requests),
                ..checkpoint
            };
        }
        let anchors = Arc::new(InMemoryClockStore::new());
        let source = ParentSource::new(
            session.clone(),
            global.clone(),
            crdt(),
            shard.clone() as Arc<dyn ClockStore>,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap();
        let clock = Arc::new(AtomicU64::new(0));
        let seconds = clock.clone();
        let waits = Arc::new(ResealWaits::with_clock(move || {
            Duration::from_secs(seconds.load(Ordering::Relaxed))
        }));
        let execution: Execution =
            Arc::new(Mutex::new(Box::new(|| unavailable("nothing executed"))));
        let failure = execution.clone();
        let execute: CheckpointExecutor = Arc::new(move |_| Err(failure.lock().unwrap()()));
        let wait = ResealWait {
            waits: waits.clone(),
            ..source.reseal_wait(anchors.clone(), Some(execute))
        };
        let request = request.id().unwrap();
        let tip = AuthorizedParent {
            checkpoint: checkpoint.clone(),
            closing_request: Some(request),
        };
        let reader: ParentReader = Arc::new(move |_| Ok(tip.clone()));
        let store = BlockStore::new();
        let proposer = HandoffProposer::new(Arc::new(NoData), session.clone(), reader.clone())
            .unwrap()
            .with_seal_parents(store.clone(), reader)
            .with_reseal_wait(Some(wait));
        let first = ProposalContext {
            epoch: session.generation,
            view: checkpoint.view + 1,
            parent_view: checkpoint.view,
            parent: digest_from_identity(checkpoint.digest),
            leader: None,
        };
        let (digest, bytes) = proposer
            .propose_or_defer(first)
            .expect("a first seal never waits")
            .expect("setup: a first seal");
        assert_eq!(
            proposer.verify_or_defer(first, digest, Some(bytes.clone())),
            Ok(true),
            "a first seal never waits for a vote"
        );
        store.seal(digest, bytes.clone());
        let above = ProposalContext {
            view: first.view + 1,
            parent_view: first.view,
            parent: digest,
            ..first
        };
        Self {
            global,
            state,
            session,
            anchors,
            shard,
            source,
            checkpoint,
            proposer,
            execution,
            request,
            above,
            first: bytes,
            blocks: store,
            waits,
            clock,
            committed: 3,
        }
    }

    /// Frame 1 with a request, then two without, anchored `later` after it.
    fn drained(closing: Closing, later: u64) -> Self {
        let last = ANCHOR + later;
        Self::new(closing, &[(ANCHOR, 1), (last, 0), (last, 0)])
    }

    /// Whether the seal is repeated now, by the leader and by the voters.
    fn repeats(&self) -> bool {
        let seal = self.repetition();
        let (digest, bytes) = (digest_from_identity(seal.digest()), seal.encode());
        let vote = self
            .proposer
            .verify_or_defer(self.above, digest, Some(bytes.clone()));
        match self.proposer.propose_or_defer(self.above) {
            Ok(proposed) => {
                assert_eq!(proposed, Some((digest, bytes)));
                assert_eq!(vote, Ok(true));
                true
            }
            Err(deferral) => {
                assert_eq!(deferral, Deferral::from(RESEAL_WAIT_POLL));
                assert_eq!(vote, Err(deferral), "a voter waits as the leader does");
                false
            }
        }
    }

    /// The seal that repeats the one to repeat now.
    fn repetition(&self) -> Seal {
        Seal {
            request: self.request,
            session: self.session.id().unwrap(),
            view: self.above.view,
            checkpoint: Checkpoint {
                view: self.above.parent_view,
                ..self.checkpoint.clone()
            },
        }
    }

    /// The checkpoint's own frame is not stored, and executing it fails so.
    fn unexecuted(&self, error: impl Fn() -> QuilError + Send + 'static) {
        self.lose(self.checkpoint.frame);
        *self.execution.lock().unwrap() = Box::new(error);
    }

    /// The shard's frame `number` is held no more.
    fn lose(&self, number: u64) {
        self.source
            .clock
            .delete_shard_clock_frame_range(&self.session.filter, number, number)
            .unwrap();
    }

    /// GLOBAL commits its frame `frame`, having executed the session's
    /// `executed`, if any.
    fn commit(&mut self, frame: u64, executed: Option<u64>) {
        assert!(frame > self.committed);
        self.committed = frame;
        if let Some(executed) = executed {
            let tip = Checkpoint {
                frame: executed,
                ..self.checkpoint.clone()
            };
            let id = self.session.id().unwrap();
            handoff::record_session_tip(&self.state, frame, &id, &tip).unwrap();
        }
        commit(&self.global, &self.state, frame);
    }

    /// This node receives GLOBAL's header `frame`.
    fn receive(&self, frame: u64) {
        self.anchors.seed_frame(GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: frame,
                ..Default::default()
            }),
            ..Default::default()
        });
    }
}

/// Store the shard's frame `number`; its digest.
fn put(
    clock: &InMemoryClockStore,
    filter: &[u8],
    number: u64,
    anchor: u64,
    requests: usize,
) -> [u8; 32] {
    let frame = AppShardFrame {
        header: Some(FrameHeader {
            address: filter.to_vec(),
            frame_number: number,
            rank: 2 * number,
            global_frame_number: anchor,
            output: vec![number as u8; 516],
            ..Default::default()
        }),
        requests: vec![Default::default(); requests],
        ..Default::default()
    };
    let digest =
        quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref().unwrap().output).unwrap();
    let txn = clock.new_transaction(false).unwrap();
    clock
        .stage_shard_clock_frame(&digest, &frame, txn.as_ref())
        .unwrap();
    clock
        .commit_shard_clock_frame(filter, number, &digest, txn.as_ref(), false)
        .unwrap();
    txn.commit().unwrap();
    digest
}

const ENDED: &str = "a split or merge seal is repeated before";

/// Leader and voter keep a split's or merge's repeated seal back until GLOBAL
/// executed the last frame with requests, whether or not a child owns the
/// coins it delivers; the frames without any above it need not be. That end
/// is the ordinary one and logs nothing.
#[test]
fn a_repeated_seal_waits_until_global_executed_the_last_requests() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();
    for closing in [Closing::Split, Closing::Merge, Closing::UnownedBlock] {
        let last = ANCHOR;
        let frames = [(ANCHOR, 1), (last, 0), (last, 2), (last, 0), (last, 0)];
        let mut case = Case::new(closing, &frames);
        assert!(!case.repeats(), "{closing:?}: overtakes frames 1 and 3");
        case.commit(12, Some(2));
        assert!(!case.repeats(), "{closing:?}: overtakes frame 3");
        case.commit(13, Some(3));
        assert!(case.repeats(), "{closing:?}: nothing is left behind");
    }
    assert_eq!(logs.lines_with(ENDED), Vec::<String>::new());
}

/// A header that never rides: the wait ends when GLOBAL passes the window of
/// the checkpoint's own header, however much later than the requested frame
/// it is anchored, with one line.
#[test]
fn the_wait_ends_with_the_window_of_the_checkpoint_s_header() {
    for later in 0..=5 {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _logs = logs.install();
        let case = Case::drained(Closing::Split, later);
        let end = ANCHOR + later + WINDOW;
        for received in ANCHOR..end {
            case.receive(received);
            assert!(!case.repeats(), "anchored {later} later: at {received}");
        }
        assert_eq!(logs.lines_with(ENDED), Vec::<String>::new());
        case.clock.store(200, Ordering::Relaxed);
        case.receive(end);
        for _ in 0..3 {
            assert!(case.repeats(), "anchored {later} later: at {end}");
        }
        let lines = logs.lines_with(ENDED);
        assert_eq!(lines.len(), 1, "one line per wait: {lines:?}");
        for field in [
            format!("filter={}", hex::encode(&case.session.filter)),
            "checkpoint_frame=3".into(),
            "requested_frame=1".into(),
            "executed_frame=0".into(),
            format!("global_frame={end}"),
            "waited_s=200".into(),
            "GLOBAL passed the last frame".into(),
            " WARN ".into(),
        ] {
            assert!(lines[0].contains(&field), "{field} missing: {lines:?}");
        }
    }
}

/// The committed GLOBAL view ends the wait as a received header does.
#[test]
fn a_committed_global_frame_ends_the_wait_too() {
    let mut case = Case::drained(Closing::Merge, 1);
    case.commit(ANCHOR + 1 + WINDOW - 1, None);
    assert!(!case.repeats());
    case.commit(ANCHOR + 1 + WINDOW, None);
    assert!(case.repeats());
}

/// A member whose GLOBAL view stands still waits by its own clock, and says
/// once that it stopped.
#[test]
fn a_member_that_sees_no_global_frame_waits_at_most_the_cap() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();
    let case = Case::drained(Closing::Split, 0);
    let cap = RESEAL_WAIT_CAP.as_secs();
    for second in [0, 1, cap / 2, cap - 1] {
        case.clock.store(second, Ordering::Relaxed);
        assert!(!case.repeats(), "after {second} s");
    }
    assert_eq!(logs.lines_with(ENDED), Vec::<String>::new());
    for second in [cap, cap + 1, 3 * cap] {
        case.clock.store(second, Ordering::Relaxed);
        assert!(case.repeats(), "after {second} s");
    }
    let lines = logs.lines_with(ENDED);
    assert_eq!(lines.len(), 1, "one line per wait: {lines:?}");
    for field in ["global_frame=3", "waited_s=600", "the longest wait passed"] {
        assert!(lines[0].contains(field), "{field} missing: {lines:?}");
    }
}

/// The cap counts from the seal's notarization, which the shard's finalizer
/// is told of with or without the seal's body, not from this member's first
/// turn or vote.
#[test]
fn the_cap_counts_from_the_seal_s_notarization() {
    cap_counts_from_the_notarization(true);
}

#[test]
fn the_cap_counts_from_the_notarization_of_a_seal_without_its_body() {
    cap_counts_from_the_notarization(false);
}

/// The shard's finalizer, which is told of `case`'s notarizations.
fn finalizer(case: &Case) -> crate::cw_app_seams::AppSeamFinalizer {
    crate::cw_app_seams::AppSeamFinalizer::new(
        Arc::new(|_| panic!("a seal is no data frame")),
        Arc::new(|_, _, _, _| true),
        BlockStore::new(),
        case.session.filter.clone(),
    )
    .with_reseal_waits(case.session.id().unwrap(), case.waits.clone())
}

fn cap_counts_from_the_notarization(held: bool) {
    use quil_cw_consensus::adapters::FrameFinalizer as _;
    let case = Case::drained(Closing::Split, 0);
    let finalizer = finalizer(&case);
    let cap = RESEAL_WAIT_CAP.as_secs();
    case.clock.store(7, Ordering::Relaxed);
    let seal = held.then(|| case.first.clone());
    finalizer.on_notarized(case.above.parent_view, case.above.parent, seal);
    case.clock.store(7 + cap - 1, Ordering::Relaxed);
    assert!(!case.repeats(), "before the cap");
    case.clock.store(7 + cap, Ordering::Relaxed);
    assert!(case.repeats(), "the cap counts from the notarization");
}

/// The first seal was notarized without its body here, and this member was
/// never asked to repeat it. The seal that repeated it was notarized and not
/// finalized either: the cap still counts from the first one's notarization,
/// whether the second's body was here when it was notarized or came later.
#[test]
fn the_cap_counts_from_the_first_seal_when_its_repetition_is_repeated() {
    use quil_cw_consensus::adapters::FrameFinalizer as _;
    let cap = RESEAL_WAIT_CAP.as_secs();
    for late in [false, true] {
        let mut case = Case::drained(Closing::Split, 0);
        let finalizer = finalizer(&case);
        case.clock.store(7, Ordering::Relaxed);
        finalizer.on_notarized(case.above.parent_view, case.above.parent, None);

        let second = case.repetition();
        let (digest, bytes) = (digest_from_identity(second.digest()), second.encode());
        case.clock.store(7 + cap / 2, Ordering::Relaxed);
        finalizer.on_notarized(second.view, digest, (!late).then(|| bytes.clone()));
        case.blocks.seal(digest, bytes);
        case.above = ProposalContext {
            view: second.view + 1,
            parent_view: second.view,
            parent: digest,
            ..case.above
        };
        case.clock.store(7 + cap - 1, Ordering::Relaxed);
        assert!(!case.repeats(), "body late {late}: before the cap");
        case.clock.store(7 + cap, Ordering::Relaxed);
        assert!(
            case.repeats(),
            "body late {late}: the cap counts from the first notarization"
        );
    }
}

const UNREAD_BODY: &str = "cannot read whether a frame GLOBAL has not executed has requests";
const UNREAD_CHECKPOINT: &str = "cannot read whether a repeated seal leaves";
const UNREAD_HEAD: &str = "cannot read the newest GLOBAL frame";
const NOT_YET: &str = "a repeated seal waits to learn";
const NEVER_LEARNED: &str = "a split or merge seal is repeated although";
/// What only a storage error advises.
const DISK: &str = "disk";

/// A frame whose body is missing may be the one with requests. With no other
/// found the seal is repeated, and one line names the frame; a later frame
/// with requests is waited for as ever, and the missing one is named once
/// GLOBAL executed that.
#[test]
fn a_missing_body_does_not_close_silently() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();
    let case = Case::drained(Closing::Split, 0);
    case.lose(1);
    for _ in 0..3 {
        assert!(case.repeats(), "nothing found to wait for");
    }
    let lines = logs.lines_with(UNREAD_BODY);
    assert_eq!(lines.len(), 1, "one bounded line: {lines:?}");
    for field in [
        format!("filter={}", hex::encode(&case.session.filter)),
        " frame=1 ".into(),
        "unread_frames=1".into(),
        "checkpoint_frame=3".into(),
        "executed_frame=0".into(),
        "check that this node's shard store holds the frame's body".into(),
        " WARN ".into(),
    ] {
        assert!(lines[0].contains(&field), "{field} missing: {lines:?}");
    }

    let frames = [(ANCHOR, 1), (ANCHOR, 1), (ANCHOR, 1), (ANCHOR, 0)];
    let mut case = Case::new(Closing::Merge, &frames);
    case.lose(3);
    let lines = || logs.lines_with(UNREAD_BODY).len();
    assert!(!case.repeats(), "frame 2 is waited for");
    assert_eq!(lines(), 1);
    case.commit(12, Some(2));
    assert!(case.repeats());
    assert_eq!(lines(), 2, "frame 3 may be left behind");
    assert_eq!(logs.lines_with(UNREAD_CHECKPOINT), Vec::<String>::new());
}

/// Nothing waits when a repeated seal leaves nothing behind that a wait could
/// save: a membership change, whose shard goes on; a seal of the session's
/// base; frames without requests; a checkpoint without an anchor.
#[test]
fn a_seal_with_nothing_to_wait_for_is_repeated_at_once() {
    let cases = [
        ("membership", Case::drained(Closing::Membership, 0)),
        ("base", Case::new(Closing::Split, &[])),
        (
            "no requests",
            Case::new(Closing::Split, &[(ANCHOR, 0), (ANCHOR, 0)]),
        ),
        (
            "no anchor",
            Case::new(Closing::Split, &[(ANCHOR, 1), (ANCHOR, 0), (0, 0)]),
        ),
    ];
    for (name, case) in cases {
        assert!(case.repeats(), "{name}");
    }
}

/// A checkpoint this node cannot read is not waited for: here its frame is
/// stored under another digest and nothing executed it privately. One line
/// says so.
#[test]
fn a_checkpoint_that_cannot_be_read_is_not_waited_for() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();
    let case = Case::drained(Closing::Split, 0);
    let wait = case.source.reseal_wait(case.anchors.clone(), None);
    assert!((wait.uncarried)(case.above, &case.checkpoint).is_some());
    let unread = Checkpoint {
        digest: [0x77; 32],
        ..case.checkpoint.clone()
    };
    assert_eq!(logs.lines_with(UNREAD_CHECKPOINT), Vec::<String>::new());
    for _ in 0..3 {
        assert_eq!((wait.uncarried)(case.above, &unread), None);
    }
    let lines = logs.lines_with(UNREAD_CHECKPOINT);
    assert_eq!(lines.len(), 1, "one bounded line: {lines:?}");
    for field in [
        format!("filter={}", hex::encode(&case.session.filter)),
        "checkpoint_frame=3".into(),
        "another frame is held at its number".into(),
        "check this node's shard and GLOBAL stores".into(),
        " WARN ".into(),
    ] {
        assert!(lines[0].contains(&field), "{field} missing: {lines:?}");
    }
}

/// A session's host builds its proposer anew at each start; the wait's start
/// is not the proposer's.
#[test]
fn a_host_started_again_resumes_its_wait() {
    let case = Case::drained(Closing::Split, 0);
    let started = || case.source.reseal_wait(case.anchors.clone(), None).waits;
    assert!(Arc::ptr_eq(&started(), &started()));
}

/// The newest received GLOBAL header cannot be read: the committed view alone
/// bounds the wait, as before, and one line names the error and what to
/// check. An empty clock is no error.
#[test]
fn an_unreadable_newest_global_header_is_reported() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();
    let mut case = Case::drained(Closing::Split, 0);
    assert!(!case.repeats());
    assert_eq!(logs.lines_with(UNREAD_HEAD), Vec::<String>::new(), "empty");
    case.receive(ANCHOR + WINDOW);
    case.anchors.fail_header_reads(true);
    for _ in 0..3 {
        assert!(!case.repeats(), "the header that ends the wait is unread");
    }
    let lines = logs.lines_with(UNREAD_HEAD);
    assert_eq!(lines.len(), 1, "one bounded line: {lines:?}");
    for field in [
        format!("filter={}", hex::encode(&case.session.filter)),
        "checkpoint_frame=3".into(),
        "injected header read failure".into(),
        "check this node's GLOBAL store".into(),
        " WARN ".into(),
    ] {
        assert!(lines[0].contains(&field), "{field} missing: {lines:?}");
    }
    case.commit(ANCHOR + WINDOW, None);
    assert!(case.repeats(), "the committed view ends the wait");
}

/// An execution that fails only for now says nothing of the checkpoint: the
/// seal waits, no disk is blamed, and the cap still ends the wait.
fn waits_for_a_passing_error(error: impl Fn() -> QuilError + Send + 'static) {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();
    let text = error().to_string();
    let case = Case::drained(Closing::Split, 0);
    case.unexecuted(error);
    let cap = RESEAL_WAIT_CAP.as_secs();
    for second in [0, 1, cap - 1] {
        case.clock.store(second, Ordering::Relaxed);
        assert!(!case.repeats(), "{text}: after {second} s");
    }
    let lines = logs.lines_with(NOT_YET);
    assert_eq!(lines.len(), 1, "one bounded line: {lines:?}");
    assert!(lines[0].contains(&text), "{lines:?}");
    case.clock.store(cap, Ordering::Relaxed);
    for _ in 0..3 {
        assert!(case.repeats(), "{text}: the cap is the end");
    }
    let ended = logs.lines_with(NEVER_LEARNED);
    assert_eq!(ended.len(), 1, "one line per wait: {ended:?}");
    assert!(ended[0].contains("waited_s=600"), "{ended:?}");
    assert_eq!(logs.lines_with(UNREAD_CHECKPOINT), Vec::<String>::new());
    assert_eq!(logs.lines_with(DISK), Vec::<String>::new());
}

#[test]
fn a_busy_execution_is_waited_for() {
    waits_for_a_passing_error(|| QuilError::PrivateExecutionBusy("all are taken".into()));
}

#[test]
fn a_stopped_execution_is_waited_for() {
    waits_for_a_passing_error(|| QuilError::StorageWorkStopped("the turn is over".into()));
}

#[test]
fn an_executing_parent_is_waited_for() {
    waits_for_a_passing_error(|| QuilError::ParentExecuting("the tip moved".into()));
}

#[test]
fn a_busy_proof_worker_is_waited_for() {
    waits_for_a_passing_error(|| {
        QuilError::ExecutionUnavailable(quil_execution::token_intrinsic::PROOF_WORKER_BUSY.into())
    });
}

/// A proof whose check overran its deadline has no verdict yet either.
#[test]
fn a_timed_out_proof_worker_is_waited_for() {
    waits_for_a_passing_error(|| {
        QuilError::ExecutionUnavailable(
            quil_execution::token_intrinsic::PROOF_WORKER_TIMEOUT.into(),
        )
    });
}

/// A member asked to repeat the seal of a checkpoint above its own tip, which
/// it executes for each ask.
struct AboveTheTip {
    case: Case,
    proposer: HandoffProposer,
    tip: Arc<Mutex<AuthorizedParent>>,
}

impl AboveTheTip {
    /// Every execution of the checkpoint fails with `error`.
    fn new(error: fn() -> QuilError) -> Self {
        let case = Case::drained(Closing::Split, 0);
        let tip = Arc::new(Mutex::new(AuthorizedParent {
            checkpoint: Checkpoint {
                frame: case.checkpoint.frame - 1,
                ..case.checkpoint.clone()
            },
            closing_request: Some(case.request),
        }));
        let read = tip.clone();
        let reader: ParentReader = Arc::new(move |_| Ok(read.lock().unwrap().clone()));
        let execute: CheckpointExecutor = Arc::new(move |_| Err(error()));
        let proposer = HandoffProposer::new(Arc::new(NoData), case.session.clone(), reader.clone())
            .unwrap()
            .with_seal_parents(case.blocks.clone(), reader)
            .with_private_checkpoint_reader(Some(case.source.checkpoint_reader(execute)));
        Self {
            case,
            proposer,
            tip,
        }
    }

    /// The vote on the seal's repetition.
    fn vote(&self) -> std::result::Result<bool, Deferral> {
        let seal = self.case.repetition();
        let digest = digest_from_identity(seal.digest());
        self.proposer
            .verify_or_defer(self.case.above, digest, Some(seal.encode()))
    }
}

/// A checkpoint whose execution got no answer on a proof refuses no vote: it
/// is asked again until the checkpoint reads. A turn is asked again too, but
/// a bounded number of times.
fn a_vote_outlasts(error: fn() -> QuilError) {
    let text = error().to_string();
    let member = AboveTheTip::new(error);
    for _ in 0..3 {
        assert_eq!(
            member.vote(),
            Err(Deferral::busy(text.clone())),
            "the vote on a repeated seal was refused at once"
        );
    }
    let asks = (1..100).find(|_| {
        assert_eq!(
            member.proposer.propose_or_defer(member.case.above),
            Ok(None)
        );
        member.proposer.propose_retry().is_none()
    });
    assert!(
        asks.is_some_and(|asks| asks > 1),
        "asks of a turn: {asks:?}"
    );
    member.tip.lock().unwrap().checkpoint = member.case.checkpoint.clone();
    assert_eq!(member.vote(), Ok(true), "{text}: the checkpoint reads now");
}

#[test]
fn a_vote_outlasts_a_busy_proof_worker() {
    a_vote_outlasts(|| {
        QuilError::ExecutionUnavailable(quil_execution::token_intrinsic::PROOF_WORKER_BUSY.into())
    });
}

#[test]
fn a_vote_outlasts_a_timed_out_proof_worker() {
    a_vote_outlasts(|| {
        QuilError::ExecutionUnavailable(
            quil_execution::token_intrinsic::PROOF_WORKER_TIMEOUT.into(),
        )
    });
}

/// The sync began while the checkpoint was executed.
#[test]
fn a_vote_outlasts_a_global_sync_that_withholds_the_checkpoint() {
    a_vote_outlasts(|| unavailable(handoff::GLOBAL_SYNC_IN_PROGRESS));
}

/// Any other failed execution still refuses the vote at once.
#[test]
fn a_vote_is_refused_when_the_checkpoint_cannot_be_executed() {
    let errors: [fn() -> QuilError; 3] = [
        || unavailable("seal checkpoint body is not available"),
        || QuilError::ExecutionUnavailable("token proof worker: Process(Crashed)".into()),
        || QuilError::Store("injected read failure".into()),
    ];
    for error in errors {
        assert_eq!(
            AboveTheTip::new(error).vote(),
            Ok(false),
            "a vote waits for {}",
            error()
        );
    }
}

/// The checkpoint commits between the read of its header and its execution,
/// which then fails: its header is read again.
#[test]
fn a_checkpoint_committed_meanwhile_is_waited_for() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();
    let case = Case::drained(Closing::Split, 0);
    let (clock, filter) = (case.source.clock.clone(), case.session.filter.clone());
    let last = clock
        .get_shard_clock_frame(&filter, case.checkpoint.frame, false)
        .unwrap();
    let digest = case.checkpoint.digest;
    case.unexecuted(move || {
        let txn = clock.new_transaction(false).unwrap();
        let number = last.header.as_ref().unwrap().frame_number;
        clock
            .stage_shard_clock_frame(&digest, &last, txn.as_ref())
            .unwrap();
        clock
            .commit_shard_clock_frame(&filter, number, &digest, txn.as_ref(), false)
            .unwrap();
        txn.commit().unwrap();
        unavailable("the checkpoint is below the materialized tip")
    });
    assert!(!case.repeats(), "frame 1 is still to be executed");
    assert_eq!(logs.lines_with(UNREAD_CHECKPOINT), Vec::<String>::new());
}

/// While a state sync installs, GLOBAL's records cannot be read: a session
/// known to close for a split waits, one that closes for a membership change
/// does not.
#[test]
fn an_installing_global_sync_is_waited_for() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();
    let case = Case::drained(Closing::Split, 0);
    assert!(!case.repeats());
    begin_global_sync(&case.global);
    assert!(!case.repeats(), "the sync says nothing of the frames");
    assert_eq!(logs.lines_with(NOT_YET).len(), 1);
    case.clock
        .store(RESEAL_WAIT_CAP.as_secs(), Ordering::Relaxed);
    assert!(case.repeats(), "the cap is the end");

    // Known from the read of the parent that precedes every repeated seal.
    let case = Case::drained(Closing::Merge, 0);
    let _ = (case.source.tip_reader())(case.above);
    begin_global_sync(&case.global);
    assert!(!case.repeats(), "the first turn meets the sync");
    assert_eq!(logs.lines_with(DISK), Vec::<String>::new());
}

#[test]
fn a_membership_change_does_not_wait_for_a_global_sync() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();
    let case = Case::drained(Closing::Membership, 0);
    let _ = (case.source.tip_reader())(case.above);
    begin_global_sync(&case.global);
    assert!(case.repeats());
    assert_eq!(logs.lines_with(DISK), Vec::<String>::new());
}

/// A storage error does not pass: the seal is repeated at once, and one line
/// sends the operator to the disk. Any other failure names the stores alone.
#[test]
fn a_storage_error_is_not_waited_for() {
    type Failure = fn() -> QuilError;
    let failures: [(Failure, bool); 4] = [
        (|| QuilError::Store("corrupt block".into()), true),
        (
            || QuilError::Io(std::io::Error::other("unreadable sector")),
            true,
        ),
        (
            || QuilError::Serialization("undecodable record".into()),
            true,
        ),
        (|| unavailable("the frame does not execute"), false),
    ];
    for (error, disk) in failures {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _logs = logs.install();
        let text = error().to_string();
        let case = Case::drained(Closing::Split, 0);
        case.unexecuted(error);
        for _ in 0..3 {
            assert!(case.repeats(), "{text}: nothing to wait for");
        }
        let lines = logs.lines_with(UNREAD_CHECKPOINT);
        assert_eq!(lines.len(), 1, "one bounded line: {lines:?}");
        assert!(lines[0].contains(&text), "{lines:?}");
        assert!(lines[0].contains("check this node's shard and GLOBAL stores"));
        assert_eq!(lines[0].contains(DISK), disk, "{lines:?}");
    }
}

/// Nor does an execution that is busy hide that the checkpoint's own frame
/// cannot be read, or that what is stored of it does not decode.
#[test]
fn a_storage_error_is_named_while_the_execution_is_busy() {
    named_while_the_execution_is_busy(
        |shard| shard.fail_header_reads(true),
        "injected header read failure",
    );
}

#[test]
fn an_undecodable_header_is_named_while_the_execution_is_busy() {
    named_while_the_execution_is_busy(
        |shard| shard.garble_headers(),
        "injected undecodable header",
    );
}

fn named_while_the_execution_is_busy(fail: fn(&InMemoryClockStore), text: &str) {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();
    let case = Case::drained(Closing::Split, 0);
    case.unexecuted(|| QuilError::PrivateExecutionBusy("all are taken".into()));
    fail(&case.shard);
    assert!(case.repeats(), "nothing to wait for");
    let lines = logs.lines_with(UNREAD_CHECKPOINT);
    assert_eq!(lines.len(), 1, "one bounded line: {lines:?}");
    for text in [text, DISK] {
        assert!(lines[0].contains(text), "{text} missing: {lines:?}");
    }
}
