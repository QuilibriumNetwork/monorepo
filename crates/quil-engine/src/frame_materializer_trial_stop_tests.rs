//! A leader's trial of its proposal stops a message that costs too much.
use super::*;
use crate::frame_materializer::selected_parent::{TRIAL_MESSAGE_SHARE, TRIAL_SHARE};
use std::sync::atomic::AtomicU64;
use std::sync::Mutex;
use std::time::Duration;

/// A clock that only work moves: each reading, one at every write a trial
/// executes, takes `step`.
#[derive(Default)]
struct WorkClock {
    readings: AtomicU64,
}

impl WorkClock {
    fn trial_clock(self: &Arc<Self>, step: Duration) -> quil_hypergraph::trial_limit::TrialClock {
        let clock = self.clone();
        Arc::new(move || {
            let readings = clock.readings.fetch_add(1, Ordering::Relaxed);
            step * u32::try_from(readings).unwrap()
        })
    }

    /// Readings since the last call.
    fn taken(&self) -> u64 {
        self.readings.swap(0, Ordering::Relaxed)
    }
}

const LEADER_TIMEOUT: Duration = Duration::from_secs(30);

fn timed_executor(rig: &Rig, clock: &Arc<WorkClock>, step: Duration) -> Arc<GlobalParentExecutor> {
    Arc::new(executor_within(rig, |_| {}).with_trial_clock(clock.trial_clock(step)))
}

/// What a proposal of everything pending reads the clock for.
fn work_of_proposal(rig: &Rig, parent: &GlobalFrame) -> u64 {
    let clock = Arc::new(WorkClock::default());
    proposed_frame(rig, &timed_executor(rig, &clock, Duration::ZERO), parent);
    clock.taken()
}

/// What `act` logs.
fn logged(act: impl FnOnce()) -> String {
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, act);
    let text = lines.0.lock().unwrap().clone();
    String::from_utf8(text).unwrap()
}

/// A message that alone takes more than one may of the leader's time is
/// stopped there. The light ones behind it are proposed in the same turn,
/// and the next turn spends no time on it.
#[test]
fn a_message_past_the_leaders_time_is_stopped_and_set_aside() {
    let many = [0usize; 400];
    let (rig, raw) = rig_with_paid_bundles(&[&many, &[0], &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    for light in &raw[1..] {
        assert!(rig.collector.add_message(1, light.clone()));
    }
    let light_work = work_of_proposal(&rig, &parent);

    let (rig, raw) = rig_with_paid_bundles(&[&many, &[0], &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let work = work_of_proposal(&rig, &parent);
    // All of it takes twice what one message may, so the light ones start
    // within the trial's time.
    let step = LEADER_TIMEOUT.mul_f64(TRIAL_MESSAGE_SHARE * 2.0) / u32::try_from(work).unwrap();
    eprintln!("REACH readings {work}, of the light ones {light_work}, step {step:?}");
    assert!(
        step * u32::try_from(light_work).unwrap()
            < LEADER_TIMEOUT.mul_f64(TRIAL_SHARE - TRIAL_MESSAGE_SHARE),
        "the light ones fit the time left: {light_work} readings of {step:?}"
    );

    let clock = Arc::new(WorkClock::default());
    let executor = timed_executor(&rig, &clock, step);
    let mut first = None;
    let lines = logged(|| first = Some(proposed_frame(&rig, &executor, &parent)));
    let used = clock.taken();
    assert_eq!(
        carried(&first.unwrap().requests),
        raw[1..].to_vec(),
        "TIME-STOP: a message past the leader's time was not stopped, or kept the light ones out"
    );
    assert!(
        used < work * 7 / 10,
        "TIME-STOP: the trial went on: {used} of {work}"
    );
    let allowed = LEADER_TIMEOUT.mul_f64(TRIAL_MESSAGE_SHARE);
    assert!(
        lines.contains("GLOBAL message set aside")
            && lines.contains(&format!("message_bytes={}", raw[0].len()))
            && lines.contains(&format!("used_ms={}", allowed.as_secs()))
            && lines.contains("stopped_for=Some(Time)"),
        "SET-ASIDE-LINE: {lines}"
    );

    let second = proposed_frame(&rig, &executor, &parent);
    let used = clock.taken();
    assert_eq!(carried(&second.requests), raw[1..].to_vec());
    assert!(
        used <= light_work * 2,
        "SET-ASIDE: the next turn executed it again: {used} readings, {light_work} for the light ones"
    );
    assert_eq!(
        rig.collector.collect_for_rank(1),
        raw,
        "it stays pending here and for other leaders"
    );
}

/// A message whose own writes pass the frame's budget is stopped once they
/// do, however fast it executes.
#[test]
fn a_message_past_the_write_budget_is_stopped_there() {
    let many = [0usize; 96];
    let (rig, raw) = rig_with_paid_bundles(&[&many, &[0], &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let full = proposed_frame(&rig, &rig.executor, &parent);
    let (bytes, _) = writes_of(&rig, &parent, &full);
    let work = work_of_proposal(&rig, &parent);
    let clock = Arc::new(WorkClock::default());
    let capped = Arc::new(
        capped_executor(&rig, bytes / 4).with_trial_clock(clock.trial_clock(Duration::ZERO)),
    );
    let trimmed = proposed_frame(&rig, &capped, &parent);
    let used = clock.taken();
    eprintln!("REACH bytes {bytes}, readings {work}, capped {used}");
    assert_eq!(carried(&trimmed.requests), raw[1..].to_vec());
    assert!(
        used < work * 3 / 4,
        "WRITES-STOP: the message executed on past the budget: {used} of {work}"
    );
    assert_eq!(rig.collector.set_aside_held(), 1);
}

/// A message that nearly fills one frame's write budget, and takes about the
/// part of the leader's time such a one does, is carried by the first
/// proposal that meets it, and executes as a parent under that budget.
#[test]
fn a_message_that_fills_the_write_budget_is_carried() {
    let many = [0usize; 96];
    let (rig, raw) = rig_with_paid_bundles(&[&many]);
    let parent = rig.deploy();
    rig.put(&parent);
    assert!(rig.collector.add_message(1, raw[0].clone()));
    let full = proposed_frame(&rig, &rig.executor, &parent);
    let (bytes, _) = writes_of(&rig, &parent, &full);
    let cap = bytes + bytes / 50;
    let work = work_of_proposal(&rig, &parent);
    let step = LEADER_TIMEOUT.mul_f64(0.6) / u32::try_from(work).unwrap();
    let clock = Arc::new(WorkClock::default());
    let capped = Arc::new(capped_executor(&rig, cap).with_trial_clock(clock.trial_clock(step)));
    let frame = proposed_frame(&rig, &capped, &parent);
    eprintln!("REACH bytes {bytes} of {cap}, readings {work}, step {step:?}");
    assert_eq!(
        carried(&frame.requests),
        raw,
        "BUDGET-FILLING: a message within the write budget was not carried"
    );
    assert_eq!(rig.collector.set_aside_held(), 0);
    executes_as_parent(&rig, &capped, &frame).expect("members execute it as a parent");
}

/// Two messages that each fit the leader's time and together do not: the
/// first is proposed and the second, which only lacked its turn, rides the
/// next proposal.
#[test]
fn a_message_that_did_not_get_its_turn_is_not_set_aside() {
    let many = [0usize; 32];
    let (rig, raw) = rig_with_paid_bundles(&[&many, &many]);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let work = work_of_proposal(&rig, &parent);
    // Half of it is below one message's part.
    const { assert!(TRIAL_SHARE * 0.6 < TRIAL_MESSAGE_SHARE) };
    let step = LEADER_TIMEOUT.mul_f64(TRIAL_SHARE * 1.2) / u32::try_from(work).unwrap();
    let clock = Arc::new(WorkClock::default());
    let executor = timed_executor(&rig, &clock, step);
    let first = proposed_frame(&rig, &executor, &parent);
    assert_eq!(
        carried(&first.requests),
        raw[..1].to_vec(),
        "TRIAL-TIME: the trial ran past its part of the turn"
    );
    assert_eq!(
        rig.collector.set_aside_held(),
        0,
        "TURN: a message that did not get its turn was set aside"
    );
    rig.collector.mark_finalized(&raw[..1]);
    clock.taken();
    let next = proposed_frame(&rig, &executor, &parent);
    assert_eq!(
        carried(&next.requests),
        raw[1..].to_vec(),
        "TURN: a message that fits alone was not carried"
    );
}

/// Members execute a frame whole, however long it takes and whatever this
/// node's leader would have left out of it.
#[test]
fn a_members_execution_reads_no_trial_limit() {
    let many = [0usize; 16];
    let (rig, raw) = rig_with_paid_bundles(&[&many, &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let full = proposed_frame(&rig, &rig.executor, &parent);
    assert_eq!(carried(&full.requests), raw);
    rig.put(&full);
    let context = ProposalContext {
        epoch: 0,
        view: 74,
        parent_view: full.header.as_ref().unwrap().rank,
        parent: id(&full),
        leader: None,
    };
    // Every reading is a day: no message of a trial gets its turn.
    let clock = Arc::new(WorkClock::default());
    let late = timed_executor(&rig, &clock, Duration::from_secs(86_400));
    let (_, child) = rig
        .seam(&full)
        .propose_with_context(context)
        .expect("a leader under no pressure proves on it");
    let child = crate::consensus_wire::decode_global_frame(&child).unwrap();
    let lease = late
        .prepare(context, 2, &rig.blocks, &rig.verifier, false)
        .expect("a member executes the frame");
    assert!(
        lease.matches_child(child.header.as_ref().unwrap()),
        "MEMBER-LIMIT: a member's execution depends on its leader's limit"
    );
    assert_eq!(clock.taken(), 0, "MEMBER-LIMIT: it read the trial's clock");
    drop(lease);
    let trimmed = proposed_frame(&rig, &late, &parent);
    assert!(trimmed.requests.is_empty(), "the leader's own trial does");
}
