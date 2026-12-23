use super::*;
use quil_rpc::health_conditions::global_progress_notice;
use quil_types::proto::diagnostics::{
    ConditionKind, GlobalProgress, HealthCondition, HealthConditions,
};

const START: u64 = 1_000_000;
const NEVER: (u64, u64) = (u64::MAX - 1, u64::MAX);
/// Fake seconds a run may wait in all: a run still waiting past them would
/// wait for ever.
const CLOCK_GUARD: u64 = 100_000;
/// Seconds of unreadable judgement after which a run gives up.
const GIVE_UP: u64 = 1_800;

/// A fake clock and fake reads: sleeping and proving only advance time.
struct Fake {
    now: u64,
    node: Box<dyn Fn(u64) -> GlobalRead>,
    /// Whether the node's GLOBAL judgement fails to read at a time.
    unreadable: Box<dyn Fn(u64) -> bool>,
    /// Seconds a read takes to fail.
    fail_secs: u64,
    /// Seconds a batch's proof takes.
    proof_secs: Box<dyn Fn(usize) -> u64>,
    /// Seconds after submission at which a batch reads included, or never.
    inclusion: Box<dyn Fn(usize) -> Option<u64>>,
    /// The time from which a batch's shard has no active prover, or never.
    gone: Box<dyn Fn(usize) -> Option<u64>>,
    /// Each read of a batch's shard, and when.
    shard_reads: Vec<(usize, u64)>,
    proves: Vec<(usize, u64)>,
    submits: Vec<(usize, u64)>,
    events: Vec<ShieldEvent>,
}

impl Fake {
    fn new(
        node: impl Fn(u64) -> GlobalRead + 'static,
        inclusion: impl Fn(usize) -> Option<u64> + 'static,
    ) -> Self {
        Self {
            now: START,
            node: Box::new(node),
            unreadable: Box::new(|_| false),
            fail_secs: 0,
            proof_secs: Box::new(|_| 150),
            inclusion: Box::new(inclusion),
            gone: Box::new(|_| None),
            shard_reads: Vec::new(),
            proves: Vec::new(),
            submits: Vec::new(),
            events: Vec::new(),
        }
    }

    fn healthy(inclusion: impl Fn(usize) -> Option<u64> + 'static) -> Self {
        Self::new(node_with_stall(NEVER.0, NEVER.1), inclusion)
    }

    fn gaps(&self) -> Vec<u64> {
        self.submits.windows(2).map(|w| w[1].1 - w[0].1).collect()
    }

    fn position(&self, wanted: fn(&ShieldEvent) -> bool) -> Option<usize> {
        self.events.iter().position(wanted)
    }
}

impl ShieldIo for Fake {
    type Proof = usize;
    fn now(&self) -> u64 {
        self.now
    }
    fn unix(&self) -> u64 {
        1_700_000_000 + self.now
    }
    async fn sleep(&mut self, secs: u64) {
        self.now += secs;
        assert!(
            self.now - START <= CLOCK_GUARD,
            "the run still waits after {CLOCK_GUARD} s of fake time"
        );
    }
    async fn global(&mut self) -> anyhow::Result<GlobalRead> {
        if (self.unreadable)(self.now) {
            self.now += self.fail_secs;
            anyhow::bail!("connection refused");
        }
        Ok((self.node)(self.now))
    }
    fn coins(&self, _index: usize) -> usize {
        96
    }
    fn shard(&self, index: usize) -> String {
        format!("...feedbeef{index:02x}")
    }
    async fn prove(&mut self, index: usize) -> anyhow::Result<Option<usize>> {
        self.proves.push((index, self.now));
        self.now += (self.proof_secs)(index);
        Ok(Some(index))
    }
    async fn submit(&mut self, index: usize, _proof: usize) -> anyhow::Result<()> {
        self.submits.push((index, self.now));
        Ok(())
    }
    async fn included(&mut self, index: usize) -> anyhow::Result<bool> {
        let sent = self.submits.iter().find(|(i, _)| *i == index).unwrap().1;
        Ok((self.inclusion)(index).is_some_and(|after| self.now >= sent + after))
    }
    async fn shard_live(&mut self, index: usize) -> anyhow::Result<bool> {
        self.shard_reads.push((index, self.now));
        Ok((self.gone)(index).is_none_or(|from| self.now < from))
    }
    fn event(&mut self, event: &ShieldEvent) {
        self.events.push(event.clone());
    }
}

fn pacing(min_interval: u64) -> Pacing {
    Pacing {
        min_interval,
        inclusion_timeout: DEFAULT_INCLUSION_TIMEOUT_SECS,
    }
}

/// The next batch is proved only after the previous one is included.
#[tokio::test]
async fn shield_pacing_proves_the_next_batch_after_inclusion() {
    let mut io = Fake::healthy(|_| Some(400));
    assert_eq!(run(&mut io, 3, pacing(0)).await.unwrap(), 3);
    for i in 1..3 {
        let included = io.submits[i - 1].1 + 400;
        assert!(
            io.proves[i].1 >= included,
            "batch {i} was proved at {} before batch {} was included at {included}",
            io.proves[i].1,
            i - 1,
        );
    }
    let included = io
        .events
        .iter()
        .filter(|e| matches!(e, ShieldEvent::Included { .. }))
        .count();
    assert_eq!(included, 3);
    assert!(matches!(
        io.events.last(),
        Some(ShieldEvent::Progress {
            done: 3,
            total: 3,
            ..
        })
    ));
}

/// Submissions are exactly the minimum interval apart when proving and
/// inclusion are faster; with interval 0 (devnets) only they space batches.
#[tokio::test]
async fn shield_pacing_keeps_the_minimum_interval_between_submissions() {
    let mut io = Fake::healthy(|_| Some(30));
    run(&mut io, 4, pacing(300)).await.unwrap();
    assert_eq!(io.gaps(), vec![300, 300, 300], "{:?}", io.submits);
    assert!(io
        .events
        .iter()
        .any(|e| matches!(e, ShieldEvent::WaitingInterval { .. })));

    let mut io = Fake::healthy(|_| Some(30));
    run(&mut io, 3, pacing(0)).await.unwrap();
    assert!(io.gaps().iter().all(|gap| *gap < 300), "{:?}", io.gaps());
}

/// A batch never included stops the run: the message says the batch may
/// still land, names the shard it waits on, the check to run before a rerun
/// and when its coins rejoin new runs; the next batch is not proved.
#[tokio::test]
async fn shield_pacing_stops_when_inclusion_times_out() {
    let mut io = Fake::healthy(|_| None);
    let error = run(&mut io, 3, pacing(0)).await.unwrap_err().to_string();
    assert!(error.contains("batch 1/3"), "{error}");
    assert!(error.contains("still read unshielded"), "{error}");
    assert!(error.contains("may still land"), "{error}");
    assert!(
        error.contains("shard ...feedbeef00's next frame"),
        "{error}"
    );
    assert!(
        error.contains("Check `qclient token legacy` before rerunning"),
        "{error}"
    );
    let sent_unix = 1_700_000_000 + io.submits[0].1;
    let until = utc(sent_unix + SUBMITTED_EXCLUSION_SECS);
    assert!(
        error.contains(&format!("a new run leaves its coins out until {until}")),
        "{error}"
    );
    assert_eq!(io.proves.len(), 1, "the next batch must not be proved");
    let waited = io.now - io.submits[0].1;
    let timeout = DEFAULT_INCLUSION_TIMEOUT_SECS;
    assert!(
        (timeout..timeout + 2 * POLL_SECS).contains(&waited),
        "{waited}"
    );
}

/// A batch whose shard loses its last active prover while it waits is left
/// within two shard reads, not after the hour: the line names the shard,
/// says the batch may still land and when its coins rejoin new runs; the
/// run goes on with the next batches and ends with an error naming the
/// batch left and the rerun.
#[tokio::test]
async fn shield_pacing_leaves_a_batch_whose_shard_lost_its_provers() {
    let mut io = Fake::healthy(|index| (index > 0).then_some(30));
    // Batch 1 is submitted at START + 150; its shard empties 10 min on.
    io.gone = Box::new(|index| (index == 0).then_some(START + 750));
    let error = run(&mut io, 3, pacing(0)).await.unwrap_err().to_string();
    let sent = io.submits[0].1;
    assert_eq!(sent, START + 150);
    let Some(gone) = io
        .events
        .iter()
        .find(|e| matches!(e, ShieldEvent::ShardGone { index: 0, .. }))
    else {
        panic!("no ShardGone event in {:#?}", io.events);
    };
    let ShieldEvent::ShardGone {
        submitted: Some(Unconfirmed { waited, rejoins }),
        ..
    } = gone
    else {
        panic!("batch 1 was submitted: {gone:?}");
    };
    assert!(
        *waited <= 600 + u64::from(SHARD_GONE_READS) * SHARD_CHECK_SECS,
        "left after {waited} s"
    );
    let sent_unix = 1_700_000_000 + sent;
    assert_eq!(*rejoins, sent_unix + SUBMITTED_EXCLUSION_SECS);
    let line = gone.line();
    for part in [
        "Batch 1/3: shard ...feedbeef00 has no active provers in the node's shard list",
        "stopped waiting after",
        "It may still land if provers return",
        &format!(
            "a new run includes its coins from {}",
            utc(sent_unix + SUBMITTED_EXCLUSION_SECS)
        ),
        "plans them onto the live shard covering them",
        "The run goes on with the next batch.",
    ] {
        assert!(line.contains(part), "{part:?} not in {line}");
    }
    assert_eq!(io.submits.len(), 3, "{:?}", io.submits);
    let included = io
        .events
        .iter()
        .filter(|e| matches!(e, ShieldEvent::Included { .. }))
        .count();
    assert_eq!(included, 2);
    assert!(
        error.starts_with("1 batch of 3 left (batch 1): shard ...feedbeef00 had no active provers"),
        "{error}"
    );
    assert!(
        error.contains("Check `qclient token legacy`, then rerun"),
        "{error}"
    );
    assert!(
        error.contains(&format!(
            "rejoin new runs from {}",
            utc(sent_unix + SUBMITTED_EXCLUSION_SECS)
        )),
        "{error}"
    );
}

/// A batch whose shard has no active prover by its turn is neither proved
/// nor submitted (its coins stay free for a rerun); the next is.
#[tokio::test]
async fn shield_pacing_skips_a_batch_whose_shard_is_gone_before_its_proof() {
    let mut io = Fake::healthy(|_| Some(30));
    io.gone = Box::new(|index| (index == 1).then_some(START));
    let error = run(&mut io, 3, pacing(0)).await.unwrap_err().to_string();
    let proved: Vec<usize> = io.proves.iter().map(|(index, _)| *index).collect();
    assert_eq!(proved, [0, 2]);
    let submitted: Vec<usize> = io.submits.iter().map(|(index, _)| *index).collect();
    assert_eq!(submitted, [0, 2]);
    let gone = io
        .events
        .iter()
        .find(|e| matches!(e, ShieldEvent::ShardGone { .. }))
        .expect("a ShardGone event");
    assert!(
        matches!(
            gone,
            ShieldEvent::ShardGone {
                index: 1,
                submitted: None,
                ..
            }
        ),
        "{gone:?}"
    );
    assert_eq!(
        gone.line(),
        "Batch 2/3: shard ...feedbeef01 has no active provers in the node's shard list; not \
         proved. A rerun plans its coins onto the live shard covering them. The run goes on \
         with the next batch."
    );
    assert_eq!(
        error,
        "1 batch of 3 left (batch 2): shard ...feedbeef01 had no active provers in the node's \
         shard list. Check `qclient token legacy`, then rerun: it plans their coins onto the \
         live shard covering them."
    );
}

/// A live shard changes nothing: the run waits for the inclusion as
/// before, and reads the shard list once per batch and once every
/// [`SHARD_CHECK_SECS`] while waiting, not at every poll.
#[tokio::test]
async fn shield_pacing_live_shard_reads_are_bounded() {
    let mut io = Fake::healthy(|_| Some(1_864));
    assert_eq!(run(&mut io, 1, pacing(0)).await.unwrap(), 1);
    assert!(!io
        .events
        .iter()
        .any(|e| matches!(e, ShieldEvent::ShardGone { .. })));
    let sent = io.submits[0].1;
    let waiting = io.shard_reads.iter().filter(|(_, at)| *at > sent).count() as u64;
    let polls = 1_864 / POLL_SECS + 1;
    assert_eq!(waiting, 1_864 / SHARD_CHECK_SECS, "{:?}", io.shard_reads);
    assert!(waiting * 4 < polls, "{waiting} reads over {polls} polls");
    assert_eq!(
        io.shard_reads.iter().filter(|(_, at)| *at <= sent).count(),
        1
    );
}

/// A timeout whose shard has no active prover by then says so: the batch
/// cannot commit until provers return, and a rerun plans its coins onto
/// the live shard covering them. One such read alone does not leave the
/// batch early.
#[tokio::test]
async fn shield_pacing_timeout_names_a_shard_without_provers() {
    let mut io = Fake::healthy(|_| None);
    // Submitted at START + 150: the shard empties 10 s before the timeout.
    let timeout = DEFAULT_INCLUSION_TIMEOUT_SECS;
    io.gone = Box::new(move |_| Some(START + 150 + timeout - 10));
    let error = run(&mut io, 1, pacing(0)).await.unwrap_err().to_string();
    assert!(
        !io.events
            .iter()
            .any(|e| matches!(e, ShieldEvent::ShardGone { .. })),
        "{:#?}",
        io.events
    );
    for part in [
        "batch 1/1: its coins still read unshielded after",
        "Shard ...feedbeef00 has no active provers in the node's shard list now",
        "the batch may still land if provers return",
        "Check `qclient token legacy` before rerunning",
        "a new run leaves its coins out until",
        "a rerun plans them onto the live shard covering them",
    ] {
        assert!(error.contains(part), "{part:?} not in {error}");
    }
    assert!(!error.contains("shards have stalled"), "{error}");
    let waited = io.now - io.submits[0].1;
    assert!(
        (timeout..timeout + 2 * POLL_SECS).contains(&waited),
        "{waited}"
    );
}

/// The default timeout outlasts the shard stalls seen after frames carrying
/// batches: on mainnet a batch committed 1,864 s after its submission
/// (2026-11-01), which the run must report as included, as it must one that
/// takes 55 minutes.
#[tokio::test]
async fn shield_pacing_default_timeout_outlasts_a_shard_stall() {
    let mut io = Fake::healthy(|_| Some(1_864));
    assert_eq!(run(&mut io, 1, pacing(0)).await.unwrap(), 1);

    let mut io = Fake::healthy(|_| Some(3_300));
    run(&mut io, 1, pacing(0))
        .await
        .expect("an inclusion after 55 minutes of healthy GLOBAL is no timeout");
}

/// A submitted batch's coins stay out of new runs at least as long as the
/// default timeout, so a run stopped by it never frees them early; after a
/// long pause the message says they are no longer left out.
#[tokio::test]
async fn shield_pacing_submitted_coins_stay_out_past_the_timeout() {
    assert!(
        SUBMITTED_EXCLUSION_SECS >= DEFAULT_INCLUSION_TIMEOUT_SECS,
        "{SUBMITTED_EXCLUSION_SECS} < {DEFAULT_INCLUSION_TIMEOUT_SECS}"
    );
    // GLOBAL stands still 5,000 s from shortly after the submission.
    let (from, to) = (START + 300, START + 5_300);
    let mut io = Fake::new(node_with_stall(from, to), |_| None);
    let error = run(&mut io, 1, pacing(0)).await.unwrap_err().to_string();
    assert!(
        error.contains("a new run no longer leaves its coins out"),
        "{error}"
    );
}

/// Each submission names the shard whose members verify it, in short form.
#[tokio::test]
async fn shield_pacing_submitted_line_names_the_shard() {
    let mut io = Fake::healthy(|_| Some(30));
    run(&mut io, 2, pacing(0)).await.unwrap();
    let lines: Vec<String> = io
        .events
        .iter()
        .filter(|e| matches!(e, ShieldEvent::Submitted { .. }))
        .map(ShieldEvent::line)
        .collect();
    assert_eq!(lines.len(), 2);
    assert!(
        lines[1].contains("96 legacy coins of shard ...feedbeef01 submitted at"),
        "{}",
        lines[1]
    );

    let address = [0xab; 32];
    let label = |suffix: &[u8]| shard_label(&[&address[..], suffix].concat());
    assert_eq!(label(&[]), "...abababab");
    assert_eq!(label(&[0x2f]), "...abababab2f");
    assert_eq!(label(&[0x00, 0x06, 0xfc]), "...abababab0006fc");
}

/// The node's GLOBAL head condition before the submission holds it until
/// the node has reported GLOBAL healthy for the recovery time; both changes
/// are reported, the pause with the node's notice.
#[tokio::test]
async fn shield_pacing_pauses_while_global_stalls_and_resumes_after_recovery() {
    let (from, to) = (START + 20, START + 2_000);
    let mut io = Fake::new(node_with_stall(from, to), |_| Some(30));
    run(&mut io, 1, pacing(0)).await.unwrap();
    let sent = io.submits[0].1;
    assert!(
        sent >= to + RECOVERY_SECS,
        "submitted at {sent} before GLOBAL had been healthy for {RECOVERY_SECS} s after {to}"
    );
    assert!(sent < to + RECOVERY_SECS + 2 * POLL_SECS, "{sent}");
    let paused = io
        .position(|e| matches!(e, ShieldEvent::Paused { .. }))
        .unwrap();
    let resumed = io
        .position(|e| matches!(e, ShieldEvent::Resumed { .. }))
        .unwrap();
    assert!(paused < resumed);
    let ShieldEvent::Paused { reason, .. } = &io.events[paused] else {
        unreachable!()
    };
    assert_eq!(reason, "Global head unchanged >120s");
    assert!(
        io.position(|e| matches!(e, ShieldEvent::StillPaused { .. }))
            .is_some(),
        "a long pause repeats its notice"
    );
}

/// The wait for inclusion does not count time GLOBAL stood still: an
/// inclusion after a long stall is not a timeout.
#[tokio::test]
async fn shield_pacing_inclusion_timeout_excludes_global_pauses() {
    // Submitted near START+150; GLOBAL stands still 3,600 s from START+200.
    let (from, to) = (START + 200, START + 3_800);
    let mut io = Fake::new(node_with_stall(from, to), |_| Some(3_900));
    run(&mut io, 1, pacing(0))
        .await
        .expect("a stalled GLOBAL is not an inclusion timeout");
}

/// What the run reads from a node health report holding these GLOBAL
/// conditions (`ShieldAllIo::global`): its stall notice, if any.
fn reported(kinds: &[ConditionKind]) -> Option<String> {
    let conditions = kinds
        .iter()
        .map(|kind| HealthCondition {
            kind: *kind as i32,
            threshold: if *kind == ConditionKind::GlobalFramesSlow {
                330
            } else {
                120
            },
            global: Some(GlobalProgress {
                advanced_frames: 280,
                span_secs: 3_600,
                ..Default::default()
            }),
            ..Default::default()
        })
        .collect();
    global_progress_notice(&HealthConditions {
        conditions,
        sources: Vec::new(),
    })
}

/// GLOBAL advancing under 330 frames an hour (`Global frames slow`) is no
/// stall: it still includes each batch, so the run goes on at its pace and
/// never pauses.
#[tokio::test]
async fn shield_pacing_does_not_pause_while_global_frames_are_slow() {
    // 300 frames an hour, reported slow, for the first 3,000 s.
    let slow_until = START + 3_000;
    let node = move |t: u64| GlobalRead {
        head: 1_000 + t / 12,
        degraded: if t < slow_until {
            reported(&[ConditionKind::GlobalFramesSlow])
        } else {
            None
        },
    };
    let mut io = Fake::new(node, |_| Some(30));
    run(&mut io, 3, pacing(300)).await.unwrap();
    assert!(
        io.position(|e| matches!(e, ShieldEvent::Paused { .. }))
            .is_none(),
        "a slow GLOBAL paused the run: {:#?}",
        io.events
    );
    assert_eq!(io.submits[0].1, START + 150);
    assert!(io.submits[2].1 < slow_until, "{:?}", io.submits);
}

/// A reported stall pauses the run, with the stall's notice, although the
/// report also holds `Global frames slow`; the run resumes after the
/// recovery time once the stall ends, while the hour's frames stay slow.
#[tokio::test]
async fn shield_pacing_pauses_for_a_reported_global_stall_only() {
    let (from, to) = (START + 20, START + 2_000);
    let slow_until = to + 3_600;
    let stall = node_with_stall(from, to);
    let node = move |t: u64| {
        let mut kinds = Vec::new();
        if t >= from + 120 && t < to {
            kinds.push(ConditionKind::GlobalHeadUnchanged);
        }
        if t >= from + 120 && t < slow_until {
            kinds.push(ConditionKind::GlobalFramesSlow);
        }
        GlobalRead {
            head: stall(t).head,
            degraded: reported(&kinds),
        }
    };
    let mut io = Fake::new(node, |_| Some(30));
    run(&mut io, 1, pacing(0)).await.unwrap();
    let paused = io
        .position(|e| matches!(e, ShieldEvent::Paused { .. }))
        .expect("a stall pauses the run");
    let ShieldEvent::Paused { reason, .. } = &io.events[paused] else {
        unreachable!()
    };
    assert_eq!(reason, "Global head unchanged >120s");
    let sent = io.submits[0].1;
    assert!(
        sent >= to + RECOVERY_SECS && sent < to + RECOVERY_SECS + 2 * POLL_SECS,
        "submitted at {sent}, not {RECOVERY_SECS} s after the stall ended at {to}"
    );
}

/// A repeated pause notice names the node's state as the decision reads it
/// then, not the condition that started the pause; recovery counts only
/// time the node reports GLOBAL healthy.
#[test]
fn shield_pacing_still_paused_names_the_nodes_current_state() {
    let read = |degraded: Option<&str>| {
        Ok(GlobalRead {
            head: 700,
            degraded: degraded.map(str::to_owned),
        })
    };
    let head = "Global head unchanged >120s";
    let again = "Global head unchanged >120s: 2 of 9 GLOBAL provers reachable, 6 needed";
    let mut health = Health::default();
    assert_eq!(health.observe(0, read(None)), None);
    assert_eq!(
        health.observe(15, read(Some(head))),
        Some(Change::Paused(head.into()))
    );
    assert_eq!(health.observe(315, read(None)), None);
    assert_eq!(
        health.observe(615, read(None)),
        Some(Change::StillPaused {
            secs: 600,
            reason: "the node reports GLOBAL healthy for 300 s of the 600 s needed".into(),
        })
    );
    // GLOBAL stalls again: the recovery starts again.
    assert_eq!(health.observe(700, read(Some(again))), None);
    assert_eq!(
        health.observe(1_215, read(Some(again))),
        Some(Change::StillPaused {
            secs: 1_200,
            reason: again.into(),
        })
    );
    assert_eq!(health.degraded(), Some(head));
    assert_eq!(health.observe(1_300, read(None)), None);
    assert_eq!(
        health.observe(1_900, read(None)),
        Some(Change::Resumed { paused_secs: 1_885 })
    );
    assert_eq!(health.degraded(), None);
}

/// A node whose judgement cannot be read (unreachable, or older than
/// health conditions) says nothing of GLOBAL: the run pauses after a minute.
#[test]
fn shield_pacing_pauses_when_the_nodes_judgement_cannot_be_read() {
    let mut health = Health::default();
    let healthy = GlobalRead {
        head: 10,
        degraded: None,
    };
    assert_eq!(health.observe(0, Ok(healthy.clone())), None);
    assert_eq!(health.observe(10, Err("refused".into())), None);
    assert_eq!(health.observe(69, Err("refused".into())), None);
    assert_eq!(
        health.observe(70, Err("refused".into())),
        Some(Change::Paused(
            "this node's GLOBAL judgement unreadable for 60 s (refused)".into()
        ))
    );
    assert_eq!(health.head(), Some(10));
}

/// A node whose judgement never reads ends the run before its submission
/// after the give-up time, not by polling for ever: the error names the
/// read error, what to check, that nothing was spent and that a rerun is
/// safe.
#[tokio::test]
async fn shield_pacing_gives_up_on_an_unreadable_node_before_submitting() {
    let mut io = Fake::healthy(|_| Some(30));
    io.unreadable = Box::new(|_| true);
    let error = run(&mut io, 2, pacing(0)).await.unwrap_err().to_string();
    assert!(io.submits.is_empty(), "{:?}", io.submits);
    assert_eq!(io.proves.len(), 1, "the next batch must not be proved");
    for part in [
        "batch 1/2: this node's GLOBAL judgement could not be read for",
        "(connection refused)",
        "check that the node is running and answers this qclient's RPC",
        "nothing was spent",
        "a rerun is safe",
    ] {
        assert!(error.contains(part), "{part:?} missing: {error}");
    }
    let waited = io.now - START;
    assert!(
        (GIVE_UP..GIVE_UP + 2 * POLL_SECS).contains(&waited),
        "{waited}"
    );
}

/// A node that stops answering while a submitted batch waits for inclusion
/// ends the run after the give-up time: the error says the batch may still
/// land, the check before a rerun and when its coins rejoin new runs.
#[tokio::test]
async fn shield_pacing_gives_up_on_an_unreadable_node_while_waiting_for_inclusion() {
    let mut io = Fake::healthy(|_| None);
    // Submitted at START + 150; the node stops answering from START + 200.
    let silent = START + 200;
    io.unreadable = Box::new(move |t| t >= silent);
    let error = run(&mut io, 2, pacing(0)).await.unwrap_err().to_string();
    assert_eq!(io.submits.len(), 1, "{:?}", io.submits);
    assert_eq!(io.proves.len(), 1, "the next batch must not be proved");
    let until = utc(1_700_000_000 + io.submits[0].1 + SUBMITTED_EXCLUSION_SECS);
    for part in [
        "batch 1/2: submitted, but this node's GLOBAL judgement could not be read for",
        "(connection refused)",
        "may still land",
        "Check `qclient token legacy` before rerunning",
        &format!("a new run leaves its coins out until {until}"),
    ] {
        assert!(error.contains(part), "{part:?} missing: {error}");
    }
    let waited = io.now - silent;
    assert!(
        (GIVE_UP..GIVE_UP + 2 * POLL_SECS).contains(&waited),
        "{waited}"
    );
}

/// Reads that fail for less than the give-up time and then answer for the
/// recovery time resume the run; the resume clears the count, so a second
/// outage in a later pause, which with the first would pass the give-up
/// time, does not end it either.
#[tokio::test]
async fn shield_pacing_resumes_when_an_unreadable_node_answers_again() {
    let mut io = Fake::healthy(|_| Some(30));
    // Batch 1 goes out after the first outage (1,695 s unread) and its
    // recovery, at about START + 2,310; the second outage (1,545 s unread)
    // starts as it is included, before batch 2's proof.
    let second = START + 2_330..START + 3_900;
    let back = second.end;
    io.unreadable = Box::new(move |t| t < START + 1_700 || second.contains(&t));
    run(&mut io, 2, pacing(0))
        .await
        .expect("a held recovery clears the unreadable count");
    assert_eq!(io.submits.len(), 2, "{:?}", io.submits);
    assert!(
        io.submits[0].1 >= START + 1_700 + RECOVERY_SECS,
        "{:?}",
        io.submits
    );
    assert!(io.submits[1].1 >= back + RECOVERY_SECS, "{:?}", io.submits);
}

/// Whether a read at `t` fails on a node that answers one read in every
/// 29 min from `from` on: each answer comes before the give-up time, and
/// the failures after it break each recovery.
fn flapping(from: u64) -> impl Fn(u64) -> bool {
    move |t| t >= from && !(1_700..1_715).contains(&((t - from) % 1_740))
}

/// A node that answers one read now and then, never for the recovery time,
/// ends the run before its submission once its judgement has been
/// unreadable for the give-up time over the pause: an answer does not
/// start the count again.
#[tokio::test]
async fn shield_pacing_gives_up_on_a_flapping_node_before_submitting() {
    let mut io = Fake::healthy(|_| Some(30));
    io.unreadable = Box::new(flapping(START));
    let error = run(&mut io, 2, pacing(0)).await.unwrap_err().to_string();
    assert!(io.submits.is_empty(), "{:?}", io.submits);
    for part in [
        "batch 1/2: this node's GLOBAL judgement could not be read for",
        "in all over a",
        "(connection refused)",
        "nothing was spent",
    ] {
        assert!(error.contains(part), "{part:?} missing: {error}");
    }
    // One answer at about START + 1,710, before the give-up time.
    let waited = io.now - START;
    assert!(
        (GIVE_UP..GIVE_UP + 4 * POLL_SECS).contains(&waited),
        "{waited}"
    );
}

/// The same flapping node while a submitted batch waits for inclusion ends
/// the wait after the give-up time over the pause.
#[tokio::test]
async fn shield_pacing_gives_up_on_a_flapping_node_while_waiting_for_inclusion() {
    let mut io = Fake::healthy(|_| None);
    // Submitted at START + 150; the node flaps from START + 200.
    let silent = START + 200;
    io.unreadable = Box::new(flapping(silent));
    let error = run(&mut io, 2, pacing(0)).await.unwrap_err().to_string();
    assert_eq!(io.submits.len(), 1, "{:?}", io.submits);
    for part in [
        "batch 1/2: submitted, but this node's GLOBAL judgement could not be read for",
        "in all over a",
        "may still land",
    ] {
        assert!(error.contains(part), "{part:?} missing: {error}");
    }
    let waited = io.now - silent;
    assert!(
        (GIVE_UP..GIVE_UP + 4 * POLL_SECS).contains(&waited),
        "{waited}"
    );
}

/// Seconds a slow read takes to fail in the tests below: its timeout.
const SLOW: u64 = 120;

/// Whether a read at `t` fails on a node that answers every fifth read
/// from `from` on, and all before.
fn every_fifth_answers(from: u64) -> impl Fn(u64) -> bool {
    let reads = std::cell::Cell::new(0u32);
    move |t| {
        if t < from {
            return false;
        }
        reads.set(reads.get() + 1);
        !reads.get().is_multiple_of(5)
    }
}

/// Reads that each take minutes to fail count whole: a node that answers
/// one now and then ends the run at the give-up time, not hours later.
#[tokio::test]
async fn shield_pacing_counts_slow_failed_reads_whole() {
    let mut io = Fake::healthy(|_| Some(30));
    io.fail_secs = SLOW;
    io.unreadable = Box::new(every_fifth_answers(START));
    let error = run(&mut io, 1, pacing(0)).await.unwrap_err().to_string();
    assert!(error.contains("could not be read for"), "{error}");
    let waited = io.now - START;
    assert!(
        (GIVE_UP..GIVE_UP + 2 * (SLOW + POLL_SECS)).contains(&waited),
        "gave up after {waited} s of slow reads"
    );
}

/// A long proof between two slow failed reads of a pause does not count as
/// unreadable; the reads around it count whole.
#[tokio::test]
async fn shield_pacing_leaves_a_long_proof_out_of_slow_failed_reads() {
    const PROOF: u64 = 900;
    // Batch 1 goes out at START + 150 and is left in the pause, its shard
    // without provers; batch 2 is proved between two failed reads.
    let silent = START + 200;
    let mut io = Fake::healthy(|_| None);
    io.gone = Box::new(|index| (index == 0).then_some(START + 160));
    io.proof_secs = Box::new(|index| if index == 0 { 150 } else { PROOF });
    io.fail_secs = SLOW;
    io.unreadable = Box::new(every_fifth_answers(silent));
    let error = run(&mut io, 2, pacing(0)).await.unwrap_err().to_string();
    assert!(error.contains("batch 2/2: this node's"), "{error}");
    let waited = io.now - silent;
    let least = GIVE_UP + PROOF;
    assert!(
        (least..least + 2 * (SLOW + POLL_SECS)).contains(&waited),
        "gave up after {waited} s with a {PROOF} s proof"
    );
}

/// The error says the node answered between failures only when it did: not
/// after a GLOBAL stall followed by one unbroken outage.
#[tokio::test]
async fn shield_pacing_names_answers_between_failures_only_when_there_were_any() {
    let clause = "s pause, answering only between failures (connection refused)";
    let mut io = Fake::healthy(|_| Some(30));
    io.unreadable = Box::new(flapping(START));
    let error = run(&mut io, 1, pacing(0)).await.unwrap_err().to_string();
    assert!(error.contains(clause), "{error}");

    let mut io = Fake::new(node_with_stall(START + 20, NEVER.1), |_| Some(30));
    io.unreadable = Box::new(|t| t >= START + 1_000);
    let error = run(&mut io, 1, pacing(0)).await.unwrap_err().to_string();
    assert!(
        !error.contains("answering only"),
        "no answer came between failures: {error}"
    );
    assert!(error.contains("s pause (connection refused)"), "{error}");
}

#[test]
fn shield_pacing_formats_utc() {
    assert_eq!(utc(0), "1970-01-01 00:00:00Z");
    assert_eq!(utc(1_793_606_400), "2026-11-02 08:00:00Z");
    assert_eq!(utc(1_793_606_400 + 3_661), "2026-11-02 09:01:01Z");
    assert_eq!(utc(1_709_164_800), "2024-02-29 00:00:00Z");
}
