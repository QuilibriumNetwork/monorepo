use super::*;
use crate::util::log_capture::Capture;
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
