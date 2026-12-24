use super::*;
use crate::util::log_capture::Capture;
use quil_p2p::FrameStatus;
use quil_types::store::ClockStore as _;
use std::sync::{mpsc, Arc};
use std::time::Duration;

/// Only turns a hang into a failure: every wait below ends on a signal.
const ANSWER: Duration = Duration::from_secs(30);

fn frame(number: u64) -> GlobalFrame {
    GlobalFrame {
        header: Some(quil_types::proto::global::GlobalFrameHeader {
            frame_number: number,
            output: vec![number as u8; 516],
            ..Default::default()
        }),
        ..Default::default()
    }
}

enum Message {
    GlobalFrame(u64),
    Other(&'static str),
}

/// The message loop's part under test: one message after the other.
fn receive(frames: &GossipFrameStore, messages: Vec<Message>, handled: &mpsc::Sender<()>) {
    for message in messages {
        match message {
            Message::GlobalFrame(number) => drop(frames.submit(frame(number))),
            Message::Other(message) => tracing::info!(message, "message handled"),
        }
        let _ = handled.send(());
    }
}

/// An archive's loop handles and logs the next message while the store of a
/// GLOBAL frame waits for the write barrier.
#[test]
fn the_loop_goes_on_while_an_archive_stores_a_frame() {
    let logs = Capture::default();
    let _logs = logs.install();
    let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
    let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
    let (accepted, stored) = mpsc::channel();
    let frames = {
        let clock = clock.clone();
        GossipFrameStore::archive(
            Arc::new(GlobalFrameGate::new()),
            None,
            move |frame| clock.put_global_frame(frame, None).is_ok(),
            move |number| accepted.send(number).unwrap(),
        )
    };
    let (handled, progress) = mpsc::channel();
    let barrier = db.inner();
    std::thread::scope(|scope| {
        // Owned here, so that an unwinding test frees it.
        let write = barrier.lock_writes().unwrap();
        scope.spawn(|| {
            let _logs = logs.install();
            let messages = vec![Message::GlobalFrame(1), Message::Other("vote")];
            receive(&frames, messages, &handled);
        });
        for message in ["frame", "vote"] {
            assert!(
                progress.recv_timeout(ANSWER).is_ok(),
                "the loop waits for the frame's store before the {message} is done"
            );
        }
        assert_eq!(logs.lines_with("message handled").len(), 1);
        assert!(
            stored.try_recv().is_err(),
            "premise: the frame is not stored"
        );
        drop(write);
    });
    assert_eq!(stored.recv_timeout(ANSWER), Ok(1));
    assert_eq!(clock.get_global_clock_frame(1).unwrap(), frame(1));
}

/// An archive's frames whose store waits for the test's answer.
struct Rig {
    gate: Arc<GlobalFrameGate>,
    frames: GossipFrameStore,
    /// The number of each frame whose store began.
    began: mpsc::Receiver<u64>,
    /// Whether the store that began succeeds.
    answer: mpsc::Sender<bool>,
    accepted: mpsc::Receiver<u64>,
}

impl Rig {
    fn new() -> Self {
        let gate = Arc::new(GlobalFrameGate::new());
        let (began_tx, began) = mpsc::channel();
        let (answer, answers) = mpsc::channel();
        let (accepted_tx, accepted) = mpsc::channel();
        let answers = Mutex::new(answers);
        let marked = gate.clone();
        let frames = GossipFrameStore::archive(
            gate.clone(),
            None,
            move |frame| {
                began_tx.send(number(frame)).unwrap();
                answers.lock().unwrap().recv_timeout(ANSWER).unwrap()
            },
            move |number| {
                marked.mark_accepted(number);
                accepted_tx.send(number).unwrap();
            },
        );
        Self {
            gate,
            frames,
            began,
            answer,
            accepted,
        }
    }

    /// One copy of a frame reaches the loop, which drops a known one.
    fn gossip(&self, number: u64) {
        if self.gate.status(number) == FrameStatus::New {
            assert!(self.frames.submit(frame(number)).is_none());
        }
    }

    fn began(&self) -> u64 {
        self.began.recv_timeout(ANSWER).expect("no store began")
    }

    fn stored(&self) -> u64 {
        self.answer.send(true).unwrap();
        self.accepted.recv_timeout(ANSWER).expect("nothing stored")
    }
}

#[test]
fn a_full_queue_drops_counts_and_warns_once() {
    let logs = Capture::default();
    let _logs = logs.install();
    let rig = Rig::new();
    rig.gossip(1);
    assert_eq!(rig.began(), 1);
    let fitting = 2..2 + QUEUED_FRAMES as u64;
    for number in fitting.clone() {
        rig.gossip(number);
    }
    rig.frames.report_dropped(30);
    let warned = || logs.lines_with("archive dropped gossiped GLOBAL frames");
    assert_eq!(warned().len(), 0, "premise: the queue holds these");
    for number in [fitting.end, fitting.end + 1] {
        rig.gossip(number);
        assert_eq!(
            rig.gate.status(number),
            FrameStatus::New,
            "a frame past the queue's bound was queued"
        );
    }
    rig.frames.report_dropped(30);
    rig.frames.report_dropped(30);
    let warned = warned();
    assert_eq!(warned.len(), 1);
    assert!(warned[0].contains("frames=2"), "{}", warned[0]);
    assert!(
        warned[0].contains(&format!("queued={QUEUED_FRAMES}")),
        "{}",
        warned[0]
    );
    // In order, each once.
    assert_eq!(rig.stored(), 1);
    for number in fitting {
        assert_eq!(rig.began(), number);
        assert_eq!(rig.stored(), number);
    }
}

#[test]
fn a_stop_finishes_the_frame_in_store_and_drops_the_rest() {
    let rig = Rig::new();
    for number in 1..=3 {
        rig.gossip(number);
    }
    assert_eq!(rig.began(), 1);
    stop_workers();
    rig.gossip(4);
    assert_eq!(
        wait_for_workers(Duration::ZERO),
        1,
        "premise: a store is in progress"
    );
    assert_eq!(rig.stored(), 1);
    assert_eq!(wait_for_workers(ANSWER), 0);
    assert!(
        rig.began.try_recv().is_err(),
        "a queued frame was stored after the stop"
    );
    for number in 2..=4 {
        assert_eq!(rig.gate.status(number), FrameStatus::New);
    }
}

/// Copies of a waiting frame must not take the room of other frames. A frame
/// that was not stored must not lose its next copy.
#[test]
fn copies_of_a_waiting_frame_take_no_room_and_a_failed_store_admits_the_next_copy() {
    let rig = Rig::new();
    rig.gossip(1);
    assert_eq!(rig.began(), 1);
    for _ in 0..QUEUED_FRAMES + 1 {
        rig.gossip(1);
        rig.gossip(2);
    }
    rig.gossip(3);
    rig.answer.send(false).unwrap();
    assert_eq!(rig.began(), 2);
    assert_eq!(rig.gate.status(1), FrameStatus::New, "it was not stored");
    rig.gossip(1);
    assert_eq!(rig.stored(), 2);
    assert_eq!(rig.gate.status(2), FrameStatus::Accepted);
    assert_eq!(rig.began(), 3, "copies filled the queue");
    assert_eq!(rig.stored(), 3);
    assert_eq!(rig.began(), 1);
    assert_eq!(rig.stored(), 1);
}
