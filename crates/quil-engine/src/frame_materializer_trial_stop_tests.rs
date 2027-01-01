//! A leader's trial of its proposal stops a message that costs too much.
use super::*;
use crate::frame_materializer::selected_parent::{trial_fault, TRIAL_MESSAGE_SHARE, TRIAL_SHARE};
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
    let many = [0usize; 800];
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

/// A trial that fails for something this node lacks, not a cap, measures
/// nothing: the proposal goes out as collected, and one warning says so
/// however many proposals follow.
#[test]
fn a_trial_that_fails_for_no_cap_is_warned_of_once_and_proposed_as_proved() {
    let (rig, raw) = rig_with_paid_bundles(&[&[0], &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    trial_fault::set(Some("planted trial fault"));
    let mut proposals = Vec::new();
    let lines = logged(|| {
        for _ in 0..2 {
            proposals.push(proposed_frame(&rig, &rig.executor, &parent));
        }
    });
    trial_fault::set(None);
    for proposal in &proposals {
        assert_eq!(
            carried(&proposal.requests),
            raw,
            "TRIAL-FAULT: a fault of this node kept messages out of its proposal"
        );
    }
    let warned: Vec<_> = lines
        .lines()
        .filter(|line| line.contains("GLOBAL proposal write trial failed"))
        .collect();
    assert_eq!(
        warned.len(),
        1,
        "TRIAL-FAULT-LINE: not one warning for two failed trials: {lines}"
    );
    assert!(
        warned[0].contains("WARN") && warned[0].contains("error=planted trial fault"),
        "TRIAL-FAULT-LINE: {}",
        warned[0]
    );
}

/// A trial stops its first message for time and then fails for something this
/// node lacks: the warning of the failure counts the stop, which no other line
/// of that trial tells.
#[test]
fn the_warning_of_a_failed_trial_counts_the_messages_it_stopped() {
    let (rig, raw) = rig_with_paid_bundles(&[&[0], &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let executor = executor_stopping_the_first(&rig);
    trial_fault::set(Some("planted trial fault"));
    let lines = logged(|| {
        proposed_frame(&rig, &executor, &parent);
    });
    trial_fault::set(None);
    let failed: Vec<_> = lines
        .lines()
        .filter(|line| line.contains("GLOBAL proposal write trial failed"))
        .collect();
    assert_eq!(failed.len(), 1, "one trial failed: {lines}");
    assert!(
        failed[0].contains(" stopped=1 "),
        "FAILED-STOPPED: the warning does not count the stop: {}",
        failed[0]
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

/// Two messages that each fit a frame and the leader's time but not together
/// are ahead of light ones. The first trial stops the second where the sum
/// passes the budget, so what it executed is proposed. Executed whole, they
/// left the next trial no time, and every proposal went out empty.
#[test]
fn two_messages_that_do_not_fit_together_empty_no_proposal() {
    let many = [0usize; IN_TURN];
    let (rig, raw) = rig_with_paid_bundles(&[&many, &many, &[0], &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    assert!(rig.collector.add_message(1, raw[0].clone()));
    let one = proposed_frame(&rig, &rig.executor, &parent);
    let (bytes, _) = writes_of(&rig, &parent, &one);
    for message in &raw[1..] {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let work = work_of_proposal(&rig, &parent);
    // Both take less than the trial's part, and leave a second one too little.
    let step = LEADER_TIMEOUT.mul_f64(TRIAL_MESSAGE_SHARE * 0.97) / u32::try_from(work).unwrap();
    let clock = Arc::new(WorkClock::default());
    let capped =
        Arc::new(capped_executor(&rig, bytes * 3 / 2).with_trial_clock(clock.trial_clock(step)));
    let frame = proposed_frame(&rig, &capped, &parent);
    let used = clock.taken();
    eprintln!("REACH bytes {bytes}, readings {used} of {work}, step {step:?}");
    assert_eq!(
        carried(&frame.requests),
        [&raw[..1], &raw[2..]].concat(),
        "TOGETHER: the first and the light ones were not proposed"
    );
    assert!(used < work, "TOGETHER: the second executed whole");
    assert_eq!(rig.collector.set_aside_held(), 0, "each fits alone");
    executes_as_parent(&rig, &capped, &frame).expect("members execute it as a parent");
}

/// Three messages that each overrun alone are ahead of light ones: the first
/// leader to meet them carries the light ones.
#[test]
fn several_overrunning_messages_do_not_keep_the_light_ones_out() {
    let many = [0usize; 800];
    let (rig, raw) = rig_with_paid_bundles(&[&many, &many, &many, &[0], &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let work = work_of_proposal(&rig, &parent);
    let step = LEADER_TIMEOUT.mul_f64(TRIAL_MESSAGE_SHARE * 4.0) / u32::try_from(work).unwrap();
    let clock = Arc::new(WorkClock::default());
    let executor = timed_executor(&rig, &clock, step);
    let frame = proposed_frame(&rig, &executor, &parent);
    let used = clock.taken();
    eprintln!("REACH readings {used} of {work}, step {step:?}");
    assert_eq!(
        carried(&frame.requests),
        raw[3..].to_vec(),
        "SEVERAL-HEAVY: they kept the light ones out"
    );
    assert!(step * u32::try_from(used).unwrap() < LEADER_TIMEOUT.mul_f64(TRIAL_SHARE));
}

/// What a trial kept passes the budget with the frame's own writes, and the
/// trial that would show fewer of them fit has no time left. The proposal
/// goes out empty, and those after it aim lower until one carries a message.
#[test]
fn a_proposal_still_past_the_budget_when_trimmed_aims_lower_the_next_time() {
    let bundles: [&[usize]; 8] = [&[0]; 8];
    let (rig, raw) = rig_with_paid_bundles(&bundles);
    let parent = rig.deploy();
    rig.put(&parent);
    // What a frame of the first two writes: one byte more than the cap.
    for message in &raw[..2] {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let frame = proposed_frame(&rig, &rig.executor, &parent);
    assert_eq!(carried(&frame.requests), raw[..2]);
    let cap = writes_of(&rig, &parent, &frame).0 - 1;
    for message in &raw[2..] {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let capped = |clock: &Arc<WorkClock>, step| {
        Arc::new(capped_executor(&rig, cap).with_trial_clock(clock.trial_clock(step)))
    };
    let clock = Arc::new(WorkClock::default());
    let in_time = proposed_frame(&rig, &capped(&clock, Duration::ZERO), &parent);
    let work = clock.taken();
    assert!(!in_time.requests.is_empty(), "given the time, one fits");
    // Both trials together run past the leader's part, the first does not.
    let step = LEADER_TIMEOUT.mul_f64(TRIAL_SHARE + 0.02) / u32::try_from(work).unwrap();
    let slow = capped(&clock, step);
    let counts: Vec<usize> = (0..4)
        .map(|_| {
            let frame = proposed_frame(&rig, &slow, &parent);
            assert!(writes_of(&rig, &parent, &frame).0 <= cap);
            frame.requests.len()
        })
        .collect();
    eprintln!("REACH cap {cap}, readings {work}, carried {counts:?}");
    assert_eq!(counts[0], 0, "the first trim has no time to show it fits");
    assert!(
        counts[3] > 0,
        "TRIM-AIM: every proposal stayed empty although a message fits"
    );
}

/// The time a leader spends on its parent is taken from its trial. Counted
/// from the trial's start, a slow parent and a message that fits alone
/// together passed the leader timeout. The message rides once the parent is
/// kept, behind the light one, as a large bundle does; nothing rides where
/// the parent leaves no time.
#[test]
fn a_slow_parent_leaves_its_messages_less_time() {
    let (parents, many) = ([0usize; 96], [0usize; 800]);
    let (rig, raw) = rig_with_paid_bundles(&[&parents, &many, &[0]]);
    let first = rig.deploy();
    rig.put(&first);
    assert!(rig.collector.add_message(1, raw[0].clone()));
    let parent = proposed_frame(&rig, &rig.executor, &first);
    assert_eq!(carried(&parent.requests), raw[..1].to_vec());
    rig.put(&parent);
    for message in &raw[1..] {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    rig.collector.mark_finalized(&raw[..1]);
    // A message's writes are staged once it is done, so they time only the
    // parent; the trial's messages are timed by their readings of the clock.
    let staged = || quil_hypergraph::staged_writes_on_this_thread().count;
    let from = staged();
    let mut member = rig.context(&parent);
    member.view = 74;
    Arc::new(executor_within(&rig, |_| {}))
        .prepare(member, 2, &rig.blocks, &rig.verifier, false)
        .expect("a member executes the parent");
    let parent_writes = staged() - from;
    assert!(parent_writes >= parents.len() as u64, "{parent_writes}");
    let leader = |clock: &Arc<WorkClock>, step, parent_takes: f64| {
        let write = LEADER_TIMEOUT.mul_f64(parent_takes / parent_writes as f64);
        let (from, work) = (staged(), clock.trial_clock(step));
        let clock = Arc::new(move || {
            let writes = (staged() - from).min(parent_writes);
            work() + write * u32::try_from(writes).unwrap()
        });
        Arc::new(executor_within(&rig, |_| {}).with_trial_clock(clock))
    };
    let propose = |executor: &Arc<GlobalParentExecutor>, view| {
        let seam = GlobalSeamProposer::new(
            rig.leader.clone(),
            rig.verifier.clone(),
            vec![],
            rig.clock.clone(),
            None,
        )
        .with_block_store(rig.blocks.clone())
        .with_selected_execution(executor.clone());
        seam.note_frame(id(&parent), parent.header.as_ref().unwrap().frame_number);
        let mut context = rig.context(&parent);
        context.view = view;
        let (_, bytes) = seam.propose_with_context(context).expect("it proposes");
        let frame = crate::consensus_wire::decode_global_frame(&bytes).unwrap();
        carried(&frame.requests)
    };

    let clock = Arc::new(WorkClock::default());
    let both = [raw[2].clone(), raw[1].clone()];
    assert_eq!(propose(&leader(&clock, Duration::ZERO, 0.0), 74), both);
    let work = clock.taken();
    // The parent takes half of the timeout, and so do the messages.
    let step = LEADER_TIMEOUT.mul_f64(0.5) / u32::try_from(work).unwrap();
    let slow = leader(&clock, step, 0.5);
    let first = propose(&slow, 74);
    eprintln!(
        "REACH a slow parent: {parent_writes} writes, messages {work} readings of {step:?}, {} read, {} carried",
        clock.readings.load(Ordering::Relaxed),
        first.len()
    );
    assert_eq!(
        first,
        raw[2..].to_vec(),
        "SLOW-PARENT: the trial did not count its time"
    );
    assert_eq!(rig.collector.set_aside_held(), 0, "it fits a quick parent");
    let second = propose(&slow, 75);
    assert_eq!(second, both, "QUICK-PARENT: it was left out");

    let none = propose(&leader(&Default::default(), step, 0.8), 74);
    assert!(none.is_empty(), "NO-TIME: {} carried", none.len());
    assert_eq!(rig.collector.set_aside_held(), 0);
}

/// Members execute a frame whole, however long it takes and whatever this
/// node's leader would have left out of it.
#[test]
fn a_members_execution_reads_no_trial_limit() {
    let many = [0usize; IN_TURN];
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
        .expect("MEMBER-LIMIT: a member executes the frame");
    assert!(
        lease.matches_child(child.header.as_ref().unwrap()),
        "MEMBER-LIMIT: a member's execution depends on its leader's limit"
    );
    assert_eq!(clock.taken(), 0, "MEMBER-LIMIT: it read the trial's clock");
    drop(lease);
    let trimmed = proposed_frame(&rig, &late, &parent);
    assert!(trimmed.requests.is_empty(), "the leader's own trial does");
}

/// A leader's trial stops a message for time and its frame leaves it out. This
/// leader, a node whose trial met no limit and one that ran no trial at all
/// execute that frame to the same state.
#[test]
fn a_frame_proposed_past_a_stop_leaves_one_state_on_every_node() {
    let many = [0usize; 800];
    let (rig, raw) = rig_with_paid_bundles(&[&many, &[0], &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let work = work_of_proposal(&rig, &parent);
    let step = LEADER_TIMEOUT.mul_f64(TRIAL_MESSAGE_SHARE * 2.0) / u32::try_from(work).unwrap();
    let stopping = timed_executor(&rig, &Arc::new(WorkClock::default()), step);
    let frame = proposed_frame(&rig, &stopping, &parent);
    assert_eq!(
        carried(&frame.requests),
        raw[1..].to_vec(),
        "the trial did not stop the first message"
    );

    rig.put(&frame);
    let context = ProposalContext {
        epoch: 0,
        view: 74,
        parent_view: frame.header.as_ref().unwrap().rank,
        parent: id(&frame),
        leader: None,
    };
    let (_, child) = rig
        .seam(&frame)
        .propose_with_context(context)
        .expect("a leader without the stop proves on it");
    let child = crate::consensus_wire::decode_global_frame(&child).unwrap();
    let member = Arc::new(executor_within(&rig, |_| {}));
    for (node, executor) in [("its leader", &stopping), ("a member", &member)] {
        let lease = executor
            .prepare(context, 2, &rig.blocks, &rig.verifier, false)
            .expect("it executes the frame");
        assert!(
            lease.matches_child(child.header.as_ref().unwrap()),
            "ONE-STATE: {node} executed the frame to another state"
        );
    }
}

/// The part of the leader timeout `readings` of `step` are.
fn part_of_timeout(readings: u64, step: Duration) -> f64 {
    (step * u32::try_from(readings).unwrap()).as_secs_f64() / LEADER_TIMEOUT.as_secs_f64()
}

/// Light messages keep coming, and a large bundle, which rides behind them,
/// writes more than a frame holds. The first leader to meet it sets it aside;
/// stopped where it no longer fitted beside the light ones, it was executed
/// up to there again in every turn.
#[test]
fn a_large_bundle_past_the_write_budget_costs_one_turn_behind_light_ones() {
    let many = [0usize; 96];
    let (rig, raw) =
        rig_with_paid_bundles(&[&many, &[0], &[0], &[0], &[0], &[0], &[0], &[0], &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    assert!(rig.collector.add_message(1, raw[0].clone()));
    let one = proposed_frame(&rig, &rig.executor, &parent);
    let (bytes, _) = writes_of(&rig, &parent, &one);
    let work = work_of_proposal(&rig, &parent);
    // Too long for one turn; what a frame holds of it is not.
    let step = LEADER_TIMEOUT.mul_f64(1.2) / u32::try_from(work).unwrap();
    let clock = Arc::new(WorkClock::default());
    let capped =
        Arc::new(capped_executor(&rig, bytes / 4).with_trial_clock(clock.trial_clock(step)));
    let mut turns = Vec::new();
    for light in raw[1..].chunks(2) {
        for message in light {
            assert!(rig.collector.add_message(1, message.clone()));
        }
        let frame = proposed_frame(&rig, &capped, &parent);
        assert_eq!(carried(&frame.requests), light, "the light ones ride");
        turns.push(part_of_timeout(clock.taken(), step));
        rig.collector.mark_finalized(light);
    }
    eprintln!("REACH parts of the leader timeout each turn took: {turns:.3?}");
    assert!(turns[0] > 0.3, "the first turn executed it: {turns:?}");
    assert_eq!(
        rig.collector.set_aside_held(),
        1,
        "OWN-WRITES: a message past the budget alone was not set aside behind light ones"
    );
    assert!(
        turns[1..].iter().all(|turn| *turn < turns[0] * 0.6),
        "OWN-WRITES: later turns executed it again: {turns:?}"
    );
}

/// The light messages of each turn take a fifth of the leader timeout, and
/// the large bundle behind them more than one message may. It is executed
/// once in the time they leave, not again in no more, and set aside for its
/// time by the first turn that gives it one message's.
#[test]
fn a_large_bundle_past_the_leaders_time_costs_one_turn_behind_light_ones() {
    let (many, light) = ([0usize; 400], [0usize; IN_TURN]);
    let (rig, raw) = rig_with_paid_bundles(&[&many, &light, &light, &light, &light]);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw[1..] {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let light_work = work_of_proposal(&rig, &parent);
    assert!(rig.collector.add_message(1, raw[0].clone()));
    let work = work_of_proposal(&rig, &parent);
    let step = LEADER_TIMEOUT.mul_f64(0.2) / u32::try_from(light_work).unwrap();
    assert!(part_of_timeout(work - light_work, step) > TRIAL_MESSAGE_SHARE * 1.2);
    let clock = Arc::new(WorkClock::default());
    let executor = timed_executor(&rig, &clock, step);
    let turns: Vec<f64> = (0..4)
        .map(|_| {
            let frame = proposed_frame(&rig, &executor, &parent);
            assert_eq!(carried(&frame.requests), raw[1..], "the light ones ride");
            part_of_timeout(clock.taken(), step)
        })
        .collect();
    eprintln!("REACH parts of the leader timeout each turn took: {turns:.3?}");
    assert!(turns[0] > 0.5, "the first turn executed it: {turns:?}");
    assert!(turns.iter().all(|turn| *turn < TRIAL_SHARE), "{turns:?}");
    assert!(
        turns[1..].iter().all(|turn| *turn < 0.3),
        "NO-MORE-TIME: later turns executed it again in no more time: {turns:?}"
    );
    assert_eq!(rig.collector.set_aside_held(), 0, "none gave it its time");

    rig.collector.mark_finalized(&raw[1..]);
    let alone = proposed_frame(&rig, &executor, &parent);
    assert!(alone.requests.is_empty());
    assert_eq!(
        rig.collector.set_aside_held(),
        1,
        "MORE-TIME: a turn with one message's time did not execute it"
    );
}

/// A large bundle that fits a frame, but not beside the light messages of
/// each turn, waits for a turn of fewer: it is not set aside, costs the turns
/// between nothing, and rides the first that has room for it.
#[test]
fn a_large_bundle_that_fits_alone_waits_at_no_cost_and_rides_once_there_is_room() {
    let (many, light) = ([0usize; 96], [0usize; IN_TURN]);
    let (rig, raw) =
        rig_with_paid_bundles(&[&many, &light, &light, &light, &light, &light, &light]);
    let parent = rig.deploy();
    rig.put(&parent);
    assert!(rig.collector.add_message(1, raw[0].clone()));
    let one = proposed_frame(&rig, &rig.executor, &parent);
    let (bytes, _) = writes_of(&rig, &parent, &one);
    for message in &raw[1..] {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let roomy = proposed_frame(&rig, &rig.executor, &parent);
    assert_eq!(
        carried(&roomy.requests),
        [&raw[1..], &raw[..1]].concat(),
        "with room for all, it rides the first turn, last"
    );
    let work = work_of_proposal(&rig, &parent);
    let step = LEADER_TIMEOUT.mul_f64(TRIAL_MESSAGE_SHARE * 0.9) / u32::try_from(work).unwrap();
    let clock = Arc::new(WorkClock::default());
    let capped =
        Arc::new(capped_executor(&rig, bytes * 3 / 2).with_trial_clock(clock.trial_clock(step)));
    let turns: Vec<f64> = (0..4)
        .map(|_| {
            let frame = proposed_frame(&rig, &capped, &parent);
            assert_eq!(carried(&frame.requests), raw[1..], "the light ones ride");
            part_of_timeout(clock.taken(), step)
        })
        .collect();
    eprintln!("REACH bytes {bytes}, parts of the leader timeout: {turns:.3?}");
    assert_eq!(rig.collector.set_aside_held(), 0, "FITS-ALONE: set aside");

    rig.collector.mark_finalized(&raw[1..6]);
    let frame = proposed_frame(&rig, &capped, &parent);
    assert_eq!(
        carried(&frame.requests),
        [&raw[6..], &raw[..1]].concat(),
        "ROOM-AGAIN: a turn with room for it did not carry it"
    );
    executes_as_parent(&rig, &capped, &frame).expect("members execute it as a parent");
    assert!(
        turns[1..].iter().all(|turn| *turn < turns[0] * 0.7),
        "NO-MORE-ROOM: later turns executed it again in no more room: {turns:?}"
    );
}

/// [`two_messages_that_do_not_fit_together_empty_no_proposal`] for large
/// bundles, which ride last: the light ones and the first are proposed within
/// the trial's part of the turn, and the second rides the next proposal.
#[test]
fn two_large_bundles_that_do_not_fit_together_ride_one_after_the_other() {
    let many = [0usize; 96];
    let (rig, raw) = rig_with_paid_bundles(&[&many, &many, &[0], &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    assert!(rig.collector.add_message(1, raw[0].clone()));
    let one = proposed_frame(&rig, &rig.executor, &parent);
    let (bytes, _) = writes_of(&rig, &parent, &one);
    for message in &raw[1..] {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let work = work_of_proposal(&rig, &parent);
    let step = LEADER_TIMEOUT.mul_f64(TRIAL_MESSAGE_SHARE * 0.97) / u32::try_from(work).unwrap();
    let clock = Arc::new(WorkClock::default());
    let capped =
        Arc::new(capped_executor(&rig, bytes * 3 / 2).with_trial_clock(clock.trial_clock(step)));
    let frame = proposed_frame(&rig, &capped, &parent);
    let took = part_of_timeout(clock.taken(), step);
    eprintln!("REACH bytes {bytes}, part of the leader timeout {took:.3}");
    assert_eq!(
        carried(&frame.requests),
        [&raw[2..], &raw[..1]].concat(),
        "TOGETHER-LARGE: the light ones and the first were not proposed"
    );
    assert!(took < TRIAL_SHARE);
    assert_eq!(rig.collector.set_aside_held(), 0, "each fits alone");
    executes_as_parent(&rig, &capped, &frame).expect("members execute it as a parent");

    rig.collector
        .mark_finalized(&[&raw[2..], &raw[..1]].concat());
    let next = proposed_frame(&rig, &capped, &parent);
    assert_eq!(
        carried(&next.requests),
        raw[1..2],
        "TOGETHER-LARGE: the second did not ride the next"
    );
}

/// Light messages, a large bundle refused for its own reason (one of them
/// spends the settlement record it cites) and a large one that has no room
/// beside them.
struct Refused {
    rig: Rig,
    parent: GlobalFrame,
    /// The light ones, the refused one, the waiting one.
    raw: Vec<Vec<u8>>,
    capped: Arc<GlobalParentExecutor>,
    clock: Arc<WorkClock>,
}

fn refused_beside_a_waiting_one() -> Refused {
    let (many, light) = ([0usize; 96], [0usize; IN_TURN]);
    let bundles: [&[usize]; 8] = [&light, &light, &light, &light, &light, &light, &many, &many];
    let build = || {
        let (rig, raw) = rig_with_bundles_paid_by(&bundles, &[0, 1, 2, 3, 4, 5, 0, 6]);
        let parent = rig.deploy();
        rig.put(&parent);
        (rig, parent, raw)
    };
    let (rig, parent, raw) = build();
    assert!(rig.collector.add_message(1, raw[7].clone()));
    let one = proposed_frame(&rig, &rig.executor, &parent);
    let (bytes, _) = writes_of(&rig, &parent, &one);
    let (rig, parent, raw) = build();
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let clock = Arc::new(WorkClock::default());
    let capped = Arc::new(
        capped_executor(&rig, bytes * 3 / 2).with_trial_clock(clock.trial_clock(Duration::ZERO)),
    );
    Refused {
        rig,
        parent,
        raw,
        capped,
        clock,
    }
}

/// A message refused for its own reason, beside one the trial stopped, rides
/// as it does in a frame proved without a trim: members refuse it too, and it
/// is consumed. Left out, it was executed again in every turn.
#[test]
fn a_message_refused_beside_a_stopped_one_is_carried_and_consumed() {
    let Refused {
        rig,
        parent,
        raw,
        capped,
        clock,
    } = refused_beside_a_waiting_one();
    let turns: Vec<(Vec<Vec<u8>>, u64)> = (0..3)
        .map(|_| {
            let frame = proposed_frame(&rig, &capped, &parent);
            (carried(&frame.requests), clock.taken())
        })
        .collect();
    let counts: Vec<_> = turns.iter().map(|(c, work)| (c.len(), work)).collect();
    eprintln!("REACH each turn carried and read the clock: {counts:?}");
    for (carried, _) in &turns {
        assert_eq!(carried[..6], raw[..6], "the light ones keep their place");
        assert_eq!(
            carried[6..],
            raw[6..7],
            "REFUSED-LEFT-OUT: a refused message was not carried, so no frame consumes it"
        );
    }
    assert_eq!(rig.collector.set_aside_held(), 0);
    rig.collector.mark_finalized(&raw[..7]);
    let next = proposed_frame(&rig, &capped, &parent);
    assert_eq!(carried(&next.requests), raw[7..], "the waiting one rides");
}

/// Members execute such a frame to the state a leader without any limit
/// builds on, and refuse the same message.
#[test]
fn members_refuse_what_the_trial_refused_to_the_same_state() {
    let Refused {
        rig,
        parent,
        capped,
        ..
    } = refused_beside_a_waiting_one();
    let frame = proposed_frame(&rig, &capped, &parent);
    let mut branch = rig.source.capture_execution_branch(limits()).unwrap();
    for frame in [&parent, &frame] {
        let clock = branch.execution().clock_store().clone();
        let txn = clock.new_transaction(false).unwrap();
        clock.put_global_clock_frame(frame, txn.as_ref()).unwrap();
        txn.commit().unwrap();
        branch.materialize(frame).unwrap();
    }
    let writes = branch.bundle_writes();
    let refused: Vec<_> = (0..writes.len())
        .filter(|&at| writes[at].is_none())
        .collect();
    eprintln!("REACH members execute {}, refuse {refused:?}", writes.len());
    assert_eq!(refused, [6], "MEMBER-REFUSES: not what the trial refused");
    drop(branch);

    rig.put(&frame);
    let context = ProposalContext {
        epoch: 0,
        view: 74,
        parent_view: frame.header.as_ref().unwrap().rank,
        parent: id(&frame),
        leader: None,
    };
    let (_, child) = rig
        .seam(&frame)
        .propose_with_context(context)
        .expect("a leader without the cap proves on it");
    let child = crate::consensus_wire::decode_global_frame(&child).unwrap();
    let lease = capped
        .prepare(context, 2, &rig.blocks, &rig.verifier, false)
        .expect("a member executes it as a parent");
    assert!(
        lease.matches_child(child.header.as_ref().unwrap()),
        "MEMBER-STATE: a member's state differs"
    );
}

/// What a large bundle writes passes the budget only as measured, with no
/// other message in the frame: no estimate stops it. It costs one turn. With
/// nothing recorded it was executed in every one, each proposed empty.
#[test]
fn a_large_bundle_measured_past_the_budget_alone_costs_one_turn() {
    let many = [0usize; 96];
    let (rig, raw) = rig_with_paid_bundles(&[&many, &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    assert!(rig.collector.add_message(1, raw[0].clone()));
    let one = proposed_frame(&rig, &rig.executor, &parent);
    let (bytes, _) = writes_of(&rig, &parent, &one);
    let clock = Arc::new(WorkClock::default());
    let capped = Arc::new(
        capped_executor(&rig, bytes - 1).with_trial_clock(clock.trial_clock(Duration::ZERO)),
    );
    let mut turns = Vec::new();
    let lines = logged(|| {
        for _ in 0..3 {
            let frame = proposed_frame(&rig, &capped, &parent);
            assert!(frame.requests.is_empty(), "no frame holds it");
            turns.push(clock.taken());
        }
    });
    eprintln!("REACH bytes {bytes}, readings of each turn {turns:?}");
    assert!(
        !lines.contains("stopped_for=Some"),
        "no estimate stopped it: {lines}"
    );
    assert!(turns[0] > many.len() as u64, "the first executed it");
    assert!(
        turns[1..].iter().all(|turn| *turn < turns[0] / 4),
        "MEASURED-ALONE: later turns executed it again: {turns:?}"
    );
    assert_eq!(rig.collector.set_aside_held(), 1);
    assert_eq!(rig.collector.collect_for_rank(1), raw[..1], "it is pending");
    assert!(rig.collector.add_message(1, raw[1].clone()));
    let light = proposed_frame(&rig, &capped, &parent);
    assert_eq!(carried(&light.requests), raw[1..], "a light one rides");
}

/// The same beside light messages, with a large bundle that fits alone: it
/// is executed again only once there is more room, and then rides.
#[test]
fn a_large_bundle_measured_past_the_budget_beside_light_ones_waits_for_room() {
    let (many, light) = ([0usize; 96], [0usize; IN_TURN]);
    let (rig, raw) = rig_with_paid_bundles(&[&many, &light, &light, &light, &light]);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let full = proposed_frame(&rig, &rig.executor, &parent);
    assert_eq!(full.requests.len(), raw.len());
    let (bytes, _) = writes_of(&rig, &parent, &full);
    let clock = Arc::new(WorkClock::default());
    let capped = Arc::new(
        capped_executor(&rig, bytes - 1).with_trial_clock(clock.trial_clock(Duration::ZERO)),
    );
    let mut turns = Vec::new();
    let lines = logged(|| {
        for _ in 0..3 {
            let frame = proposed_frame(&rig, &capped, &parent);
            assert_eq!(carried(&frame.requests), raw[1..], "the light ones ride");
            turns.push(clock.taken());
        }
    });
    eprintln!("REACH bytes {bytes}, readings of each turn {turns:?}");
    assert!(
        lines.contains("stopped=0"),
        "no estimate stopped it: {lines}"
    );
    assert!(
        turns[1..].iter().all(|turn| *turn < turns[0] * 2 / 3),
        "MEASURED-BESIDE: later turns executed it again in no more room: {turns:?}"
    );
    assert_eq!(rig.collector.set_aside_held(), 0, "it fits a frame alone");
    rig.collector.mark_finalized(&raw[1..3]);
    let frame = proposed_frame(&rig, &capped, &parent);
    assert_eq!(
        carried(&frame.requests),
        [&raw[3..], &raw[..1]].concat(),
        "MEASURED-ROOM: a turn with room for it did not carry it"
    );
    executes_as_parent(&rig, &capped, &frame).expect("members execute it as a parent");
}

/// After a proposal that did not fit when trimmed, what a trial's messages
/// may write together is halved until one fits as collected. A large bundle
/// that waits only for the other half must not keep it halved: with light
/// messages in every turn it would age out, though a frame holds them all.
#[test]
fn a_waiting_large_bundle_does_not_keep_the_budget_halved() {
    let (many, light) = ([0usize; 96], [0usize; IN_TURN]);
    let (rig, raw) = rig_with_paid_bundles(&[&many, &light]);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let all = [raw[1].clone(), raw[0].clone()];
    let full = proposed_frame(&rig, &rig.executor, &parent);
    assert_eq!(carried(&full.requests), all);
    let (bytes, _) = writes_of(&rig, &parent, &full);
    let capped = Arc::new(capped_executor(&rig, bytes * 11 / 10));
    capped.halve_trims(1);
    let turns: Vec<_> = (0..4)
        .map(|_| carried(&proposed_frame(&rig, &capped, &parent).requests))
        .collect();
    let counts: Vec<_> = turns.iter().map(Vec::len).collect();
    eprintln!("REACH bytes {bytes}, each turn carried {counts:?}");
    assert_eq!(turns[0], raw[1..], "half the budget holds the light one");
    assert_eq!(
        turns[3], all,
        "HALVED-WAIT: a waiting message kept the budget halved, and waits for ever"
    );
}
