use super::*;

use std::collections::BTreeSet;

use quil_execution::global_intrinsic::prover_filter_ops::ProverLeave;
use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};

use crate::frame_sync::{followed_head, ArchivePollerConfig};

/// GLOBAL makes a frame every 10 s, and frame 100 is the first.
const FIRST: u64 = 100;
const FRAME_SECS: u64 = 10;
/// The shard one of this node's leaves names.
const LEFT: [u8; 32] = [7; 32];
/// A header of this rank stands for one whose certificate does not hold.
const FORGED: u64 = u64::MAX;

/// The thread of each check of a request body, and what each waits first.
static CHECKED_ON: Mutex<Vec<std::thread::ThreadId>> = Mutex::new(Vec::new());
static CHECK_TAKES: Mutex<Duration> = Mutex::new(Duration::ZERO);

pub(super) fn body_check_begins() {
    let on = std::thread::current().id();
    CHECKED_ON.lock().unwrap().push(on);
    let takes = *CHECK_TAKES.lock().unwrap();
    std::thread::sleep(takes);
}

/// What the warning of a slow body check says.
const SLOW_CHECK: &str = "checking the requests of a GLOBAL frame for this node's operation";

fn handoff_from(activation_frame: u64) {
    use quil_types::consensus::{
        set_committee_handoff_policy, CommitteeHandoffPolicy, LegacyHistory,
    };
    set_committee_handoff_policy(Some(CommitteeHandoffPolicy {
        activation_frame,
        chain_id: [7; 32],
        legacy_history: LegacyHistory::Discard,
        membership_boundary_frame: u64::MAX,
        first_session_boundary_frame: u64::MAX,
    }));
}

/// The leave this node awaits, as it published it.
fn own_leave() -> Vec<u8> {
    ProverLeave {
        filters: vec![LEFT.to_vec()],
        frame_number: FIRST,
        public_key_signature_bls48581: None,
    }
    .to_canonical_bytes()
    .unwrap()
}

/// Frame `number` whole, holding [`own_leave`] if `leave`, else an empty
/// bundle.
fn whole(number: u64, leave: bool) -> GlobalFrame {
    let requests = if leave {
        vec![Some(CanonicalMessageRequest::wrap(own_leave()).unwrap())]
    } else {
        Vec::new()
    };
    let bundle = CanonicalMessageBundle {
        requests,
        timestamp: number as i64,
    }
    .to_canonical_bytes()
    .unwrap();
    let requests: Vec<MessageBundle> =
        vec![quil_engine::consensus_wire::decode_message_bundle(&bundle).unwrap()];
    GlobalFrame {
        header: Some(GlobalFrameHeader {
            frame_number: number,
            output: number.to_be_bytes().repeat(4),
            requests_root: quil_engine::leader_provider::compute_global_requests_root(
                &[bundle],
                &quil_tries::ShaInclusionProver,
            ),
            ..Default::default()
        }),
        requests,
    }
}

/// A node following GLOBAL by header in paused time. While it is on the
/// topic, gossip stores each frame.
struct Following {
    secs: u64,
    /// From and until which second GLOBAL makes no frame.
    stops: &'static [(u64, u64)],
    /// A number the chain skipped.
    skipped: Option<u64>,
    /// The archives forge this header.
    forged: Option<u64>,
    /// The frame including this node's leave, awaited from the start.
    leave_in: Option<u64>,
    handoff: u64,
}

impl Default for Following {
    fn default() -> Self {
        Self {
            // The 60th frame, and the time to poll for it.
            secs: 605,
            stops: &[],
            skipped: None,
            forged: None,
            leave_in: None,
            handoff: 0,
        }
    }
}

#[derive(Default)]
struct Followed {
    /// Each change of the subscription, with its second.
    topic: Vec<(u64, bool)>,
    /// The frames asked for whole.
    bodies: BTreeSet<u64>,
    accepted: Vec<u64>,
    stored: u64,
    freshness: u64,
    leave_included: Option<u64>,
    ended: bool,
    lines: Vec<BTreeMap<String, String>>,
}

struct Chain {
    started: Instant,
    stops: &'static [(u64, u64)],
    skipped: Option<u64>,
    forged: Option<u64>,
    leave_in: Option<u64>,
    bodies: Mutex<BTreeSet<u64>>,
}

impl Chain {
    fn second(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    fn stopped(&self, second: u64) -> bool {
        let mut stops = self.stops.iter();
        stops.any(|&(from, until)| (from..until).contains(&second))
    }

    fn head(&self) -> u64 {
        let made = (1..=self.second())
            .filter(|second| second % FRAME_SECS == 0)
            .filter(|second| !self.stopped(*second))
            .count();
        FIRST + made as u64
    }

    fn frame(&self, number: u64) -> Option<GlobalFrame> {
        let there = number <= self.head() && Some(number) != self.skipped;
        there.then(|| whole(number, Some(number) == self.leave_in))
    }
}

fn not_found() -> ArchiveClientError {
    ArchiveClientError::Rpc(tonic::Status::not_found("no such frame"))
}

#[tonic::async_trait]
impl HeaderSource for Arc<Chain> {
    async fn header(&mut self, number: u64) -> Result<GlobalFrame, ArchiveClientError> {
        let number = if number == 0 { self.head() } else { number };
        let mut frame = self.frame(number).ok_or_else(not_found)?;
        frame.requests.clear();
        if self.forged == Some(number) {
            frame.header.as_mut().unwrap().rank = FORGED;
        }
        Ok(frame)
    }
    async fn whole(&mut self, number: u64) -> Result<GlobalFrame, ArchiveClientError> {
        self.bodies.lock().unwrap().insert(number);
        self.frame(number).ok_or_else(not_found)
    }
}

impl Following {
    fn run(self) -> Followed {
        let mut followed = Followed::default();
        let lines = crate::health_conditions::tests::logged(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .unwrap();
            followed = runtime.block_on(self.followed());
        });
        followed.lines = lines;
        followed
    }

    async fn followed(self) -> Followed {
        handoff_from(self.handoff);
        let chain = Arc::new(Chain {
            started: Instant::now(),
            stops: self.stops,
            skipped: self.skipped,
            forged: self.forged,
            leave_in: self.leave_in,
            bodies: Mutex::default(),
        });
        let tmp = tempfile::TempDir::new().unwrap();
        let db = quil_store::RocksDb::open(tmp.path()).unwrap();
        let clock = Arc::new(RocksClockStore::new(db.inner()));
        clock.put_global_frame(&whole(FIRST, false), None).unwrap();
        clock.strip_global_requests();
        let ops: &'static OwnProverOps = Box::leak(Box::default());
        if self.leave_in.is_some() {
            ops.submitted(&own_leave(), FIRST);
        }
        let pool = Arc::new(ArchiveEndpointPool::new(Duration::ZERO));
        for archive in ["archive-a:1", "archive-b:1"] {
            pool.add(archive.into()).await;
        }
        let topic: Arc<Mutex<Vec<(u64, bool)>>> = Arc::default();
        let accepted: Arc<Mutex<Vec<u64>>> = Arc::default();
        let freshness = GossipFreshness::new();
        let config = HeaderFollowConfig {
            pool,
            clock: clock.clone(),
            freshness: freshness.clone(),
            verifier: Arc::new(quil_engine::test_support::global_committee_verifier(vec![])),
            check: Arc::new(|frame| frame.header.as_ref().unwrap().rank != FORGED),
            accepted: {
                let accepted = accepted.clone();
                Arc::new(move |number| accepted.lock().unwrap().push(number))
            },
            topic: {
                let (topic, chain) = (topic.clone(), chain.clone());
                Arc::new(move |join| {
                    topic.lock().unwrap().push((chain.second(), join));
                    Box::pin(std::future::ready(()))
                })
            },
            ops,
        };
        let follow = Arc::new(HeaderFollow::default());
        follow.start();
        let cancel = CancellationToken::new();
        let task = tokio::spawn({
            let (follow, chain, cancel) = (follow.clone(), chain.clone(), cancel.clone());
            async move {
                let connect = move |_: String| std::future::ready(Ok(chain.clone()));
                follow.follow(&config, &connect, cancel).await;
            }
        });
        let mut gossiped = FIRST;
        for second in 1..=self.secs {
            tokio::time::sleep_until(chain.started + Duration::from_secs(second)).await;
            let head = chain.head();
            if !follow.off_topic() {
                for frame in (gossiped + 1..=head).filter_map(|n| chain.frame(n)) {
                    ops.observe_frame(number(&frame), &frame.requests);
                    follow.note_whole(&frame);
                    header_is_enough(clock.put_global_frame(&frame, None)).unwrap();
                }
            }
            gossiped = head;
        }
        let ended = task.is_finished();
        cancel.cancel();
        task.await.unwrap();
        let (topic, accepted) = (topic.lock().unwrap(), accepted.lock().unwrap());
        let bodies = chain.bodies.lock().unwrap().clone();
        Followed {
            topic: topic.clone(),
            bodies,
            accepted: accepted.clone(),
            stored: clock.latest_frame_number().unwrap().unwrap(),
            freshness: freshness.head(),
            leave_included: ops.leave_included(&LEFT),
            ended,
            lines: Vec::new(),
        }
    }
}

/// The lines saying the switch has no effect, each with its reason.
fn refusals(lines: &[BTreeMap<String, String>]) -> Vec<String> {
    lines
        .iter()
        .filter(|line| line["level"] == "WARN" && line["message"].contains("has no effect"))
        .map(|line| line["reason"].clone())
        .collect()
}

fn switched(value: &str, archive: bool, network: u8, strips: bool) -> (bool, Vec<String>) {
    std::env::set_var(HEADER_FOLLOW_ENV, value);
    let mut follows = false;
    let lines = crate::health_conditions::tests::logged(|| {
        follows = HeaderFollow::new(archive, network, strips).is_some();
    });
    (follows, refusals(&lines))
}

#[test]
fn the_switch_is_refused_on_an_archive() {
    let (follows, why) = switched("1", true, 0, true);
    assert!(!follows, "HEADER-FOLLOW-ON-ARCHIVE");
    assert!(
        matches!(&why[..], [why] if why.contains("archive")),
        "{why:?}"
    );
}

#[test]
fn the_switch_is_refused_where_the_store_keeps_bodies() {
    let (follows, why) = switched("1", false, 0, false);
    assert!(!follows, "HEADER-FOLLOW-ON-WHOLE-STORE");
    assert!(
        matches!(&why[..], [why] if why.contains("store keeps")),
        "{why:?}"
    );
}

#[test]
fn the_switch_is_refused_on_network_99() {
    let (follows, why) = switched("1", false, 99, true);
    assert!(!follows, "HEADER-FOLLOW-ON-99");
    assert!(matches!(&why[..], [why] if why.contains("99")), "{why:?}");
}

#[test]
fn the_switch_is_refused_before_the_committee_handoff() {
    let followed = Following {
        handoff: 1_000_000,
        ..Default::default()
    }
    .run();
    assert_eq!(followed.topic, [], "HEADER-FOLLOW-BEFORE-HANDOFF");
    assert!(followed.ended);
    let why = refusals(&followed.lines);
    assert!(
        matches!(&why[..], [why] if why.contains("handoff")),
        "{why:?}"
    );
}

#[test]
fn only_one_turns_the_switch_on() {
    std::env::remove_var(HEADER_FOLLOW_ENV);
    assert!(HeaderFollow::new(false, 0, true).is_none());
    for off in ["0", "", "true"] {
        assert_eq!(switched(off, false, 0, true), (false, Vec::new()), "{off}");
    }
    assert_eq!(switched("1", false, 0, true), (true, Vec::new()));
}

/// The archive poller asks for the head whole above its own record, as
/// without the switch, except while the node is off the topic.
#[test]
fn the_poller_asks_as_before_unless_the_node_is_off_the_topic() {
    let gossip = GossipFreshness::new();
    gossip.stamp(9);
    let mut config = ArchivePollerConfig {
        gossip_freshness: Some(gossip),
        ..Default::default()
    };
    assert_eq!(followed_head(&config), 0, "HEADER-FOLLOW-OFF-CHANGES-POLLS");
    let follow = Arc::new(HeaderFollow::default());
    config.header_follow = Some(follow.clone());
    assert_eq!(followed_head(&config), 0, "on the topic");
    follow.off_topic.store(true, Ordering::Release);
    assert_eq!(followed_head(&config), 9);
}

#[test]
fn a_steady_run_of_headers_takes_the_node_off_the_topic() {
    let followed = Following::default().run();
    let [(left, false)] = followed.topic[..] else {
        panic!("one leave: {:?}", followed.topic)
    };
    assert!((240..=260).contains(&left), "left at {left} s");
    assert_eq!(followed.stored, FIRST + 60, "each header is stored");
    assert_eq!(followed.freshness, FIRST + 60);
    let first = followed.accepted[0];
    assert!(first <= FIRST + 26, "{first}");
    assert_eq!(followed.accepted, Vec::from_iter(first..=FIRST + 60));
    assert_eq!(followed.bodies, BTreeSet::new(), "no operation is awaited");
}

#[test]
fn a_skipped_number_does_not_stall_the_following() {
    let followed = Following {
        skipped: Some(FIRST + 40),
        ..Default::default()
    }
    .run();
    // Stalled, it would have joined the topic again.
    let topic = &followed.topic;
    assert_eq!(topic.len(), 1, "HEADER-FOLLOW-STALLED: {topic:?}");
    assert_eq!(followed.stored, FIRST + 60, "HEADER-FOLLOW-STALLED");
    assert!(followed.accepted.contains(&(FIRST + 43)));
}

/// A header the check refuses is not stored and moves nothing, so the node
/// is back on the topic in time.
#[test]
fn a_refused_header_is_not_stored_and_moves_no_head() {
    let forged = FIRST + 40;
    let followed = Following {
        secs: 420,
        forged: Some(forged),
        // The latest stays the forged one.
        stops: &[(401, 2_000)],
        ..Default::default()
    }
    .run();
    assert_eq!(followed.topic.len(), 1, "{:?}", followed.topic);
    assert_eq!(
        (followed.stored, followed.freshness),
        (forged - 1, forged - 1),
        "HEADER-FOLLOW-FORGED"
    );
    assert_eq!(followed.accepted.last(), Some(&(forged - 1)));
}

/// GLOBAL stops for ten minutes but for one frame half way, then goes on.
#[test]
fn a_ten_minute_stop_joins_the_topic_once_at_120_s() {
    let followed = Following {
        secs: 1_700,
        stops: &[(601, 900), (901, 1_201)],
        ..Default::default()
    }
    .run();
    let joined = |join| -> Vec<u64> {
        let of = followed.topic.iter().filter(|(_, j)| *j == join);
        of.map(|(second, _)| *second).collect()
    };
    let (left, rejoined) = (joined(false), joined(true));
    // The last header came at 600 s, or a poll later.
    assert!(
        matches!(rejoined[..], [at, ..] if (720..=722).contains(&at)),
        "HEADER-FOLLOW-REJOIN: {:?}",
        followed.topic
    );
    assert_eq!(
        rejoined.len(),
        1,
        "HEADER-FOLLOW-CYCLES: {:?}",
        followed.topic
    );
    assert_eq!(left.len(), 2, "HEADER-FOLLOW-CYCLES: {:?}", followed.topic);
    assert!(left[1] >= 1_440, "a new steady run: {left:?}");
    let warned: Vec<_> = followed
        .lines
        .iter()
        .filter(|line| line["message"].contains("joined the GLOBAL frame topic again"))
        .collect();
    assert_eq!(warned.len(), 1);
    assert_eq!(warned[0]["level"], "WARN");
    assert_eq!(
        warned[0]["reason"],
        "the archives hold no newer GLOBAL frame"
    );
}

/// The bodies are read from the leave of the topic until the operation is
/// found, and no longer.
#[test]
fn a_pending_operation_is_reported_included() {
    let included = FIRST + 28;
    let followed = Following {
        leave_in: Some(included),
        ..Default::default()
    }
    .run();
    assert_eq!(
        followed.leave_included,
        Some(included),
        "HEADER-FOLLOW-OWN-OPERATION"
    );
    let first = followed.accepted[0];
    assert!(first < included, "{first}");
    let asked = Vec::from_iter(followed.bodies.iter().copied());
    assert_eq!(asked.last(), Some(&included), "{asked:?}");
    assert!(asked.len() >= 2, "{asked:?}");
    assert!(followed
        .lines
        .iter()
        .any(|line| line["message"].contains("own prover operation included")));
}

/// A check computes the root of a whole body: inline, it held up every other
/// task of a runtime thread.
#[test]
fn a_body_for_a_pending_operation_is_checked_off_the_runtime() {
    CHECKED_ON.lock().unwrap().clear();
    let followed = Following {
        leave_in: Some(FIRST + 28),
        ..Default::default()
    }
    .run();
    assert_eq!(followed.leave_included, Some(FIRST + 28));
    let checked_on = CHECKED_ON.lock().unwrap();
    assert!(!checked_on.is_empty(), "premise: a body was checked");
    assert!(
        !checked_on.contains(&std::thread::current().id()),
        "BODY-CHECKED-ON-THE-RUNTIME"
    );
    let slow = followed.lines.iter();
    let slow = slow.filter(|line| line["message"].contains(SLOW_CHECK));
    assert_eq!(slow.count(), 0, "QUICK-BODY-CHECK-WARNED");
}

#[test]
fn slow_checks_of_bodies_for_a_pending_operation_are_warned_of_once() {
    *CHECK_TAKES.lock().unwrap() = SLOW_BODY_CHECK + Duration::from_millis(100);
    let lines = crate::health_conditions::tests::logged(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for (number, good) in [(7, true), (8, false)] {
            let GlobalFrame { header, requests } = whole(number, false);
            let requests = if good { requests } else { Vec::new() };
            let checked = checked_body(header.unwrap(), requests.clone(), 40);
            assert_eq!(runtime.block_on(checked), (requests, good));
        }
    });
    let slow: Vec<_> = lines
        .iter()
        .filter(|line| line["message"].contains(SLOW_CHECK))
        .collect();
    assert_eq!(slow.len(), 1, "SLOW-BODY-CHECK-LINES: {lines:?}");
    assert_eq!(slow[0]["level"], "WARN");
    for (field, value) in [("frame", "7"), ("bundles", "1"), ("bytes", "40")] {
        assert_eq!(slow[0][field], value, "{field}: {slow:?}");
    }
    assert!(slow[0]["ms"].parse::<u64>().unwrap() >= 1_100, "{slow:?}");
}

#[test]
fn the_report_counts_headers_by_source() {
    let followed = Following::default().run();
    let reports: Vec<_> = followed
        .lines
        .iter()
        .filter(|line| line["message"] == "GLOBAL header follow")
        .collect();
    let [report] = reports[..] else {
        panic!("one report in 605 s")
    };
    let count = |name: &str| report[name].parse::<u64>().unwrap();
    let left = followed.topic[0].0;
    assert_eq!(count("topic_leaves"), 1);
    assert_eq!(count("topic_rejoins"), 0);
    assert!(count("headers_polled") >= 58, "{report:?}");
    assert!(count("whole_frames") >= left / FRAME_SECS - 1, "{report:?}");
    assert!(count("whole_frames") <= left / FRAME_SECS + 1, "{report:?}");
    assert!(count("header_bytes") > 0 && count("whole_bytes") > 0);
    assert!(report.contains_key("polled_late_p90_ms"));
}

#[test]
fn percentiles_are_by_nearest_rank() {
    let late: Vec<u64> = (1..=10).collect();
    assert_eq!(percentile(&late, 50), Some(5));
    assert_eq!(percentile(&late, 90), Some(9));
    assert_eq!(percentile(&[4], 90), Some(4));
    assert_eq!(percentile(&[], 50), None);
}
