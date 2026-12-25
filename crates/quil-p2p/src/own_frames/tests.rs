use std::sync::Arc;

use futures::StreamExt;
use libp2p::core::{transport::MemoryTransport, upgrade::Version, Transport};
use libp2p::gossipsub::TopicHash;
use libp2p::identity::Keypair;
use libp2p::{Multiaddr, Swarm};

use super::*;
use crate::BlossomSubBehaviour;

fn frame(number: u64, topic: &str, len: usize) -> RawMessage {
    RawMessage {
        source: None,
        data: vec![0; len],
        sequence_number: Some(number),
        topic: TopicHash::from_raw(topic),
        signature: None,
        key: None,
        validated: true,
    }
}

/// Publishes frame `number` at `at`, with these copies.
fn publish(own: &OwnFrames, number: u64, at: Instant, copies: &[(CopyEvent, u64)]) {
    let message = frame(number, GLOBAL_FRAME, LARGE + 1);
    own.publishing(&message, at);
    for (event, after_ms) in copies {
        assert!(own.follows(&message));
        let at = at + Duration::from_millis(*after_ms);
        own.copy((&message).into(), *event, at);
    }
}

#[test]
fn a_frames_copies_and_its_last_byte_are_counted() {
    use CopyEvent::*;
    let own = OwnFrames::default();
    let start = Instant::now();
    publish(&own, 1, start, &[(Published, 0), (Written, 400)]);
    // A slow peer took the second frame's last copy; one copy waited out
    // the publish timeout, one answer the forward timeout, and one copy
    // was never written.
    let copies = [
        (Published, 0),
        (Published, 0),
        (Published, 0),
        (Published, 0),
        (Written, 900),
        (Answered, 2_000),
        (Answered, 2_000),
        (ForwardTimedOut, 3_000),
        (PublishTimedOut, 5_000),
        (Written, 9_300),
    ];
    publish(&own, 2, start, &copies);
    publish(&own, 3, start, &[(Published, 0), (Written, 700)]);
    // Not followed: smaller, or another topic's.
    for message in [frame(4, GLOBAL_FRAME, LARGE), frame(5, "00", LARGE + 1)] {
        own.publishing(&message, start);
        assert!(!own.follows(&message));
    }
    // Published to nobody.
    publish(&own, 6, start, &[]);

    assert_eq!(own.take(start + SETTLED / 2), None, "not settled yet");
    let settled = start + SETTLED;
    // Published late in the interval, so it is of the next one.
    publish(&own, 7, settled, &[(Published, 0)]);
    let report = own.take(settled).unwrap();
    assert_eq!(
        (report.publish_timeouts, report.forward_timeouts),
        (1, 1),
        "each dropped copy under its own timeout"
    );
    assert_eq!(
        report,
        OwnFramesReport {
            frames: 3,
            first_copies: 6,
            answers: 2,
            publish_timeouts: 1,
            forward_timeouts: 1,
            unfinished: 1,
            last_byte: Some((Duration::from_millis(700), Duration::from_millis(9_300))),
        }
    );
    let next = own.take(settled + SETTLED).unwrap();
    assert_eq!((next.frames, next.unfinished, next.last_byte), (1, 1, None));
    assert_eq!(own.take(settled + SETTLED), None, "each frame once");
}

#[test]
fn the_frames_followed_are_bounded() {
    let own = OwnFrames::default();
    for number in 0..2 * MAX_FRAMES as u64 {
        own.publishing(&frame(number, GLOBAL_FRAME, LARGE + 1), Instant::now());
    }
    let kept = own.frames().len();
    assert_eq!(kept, MAX_FRAMES, "frames kept within the bound");
}

/// A node on the in-memory transport, its connections polled only while the
/// swarm is.
fn node() -> Swarm<BlossomSubBehaviour> {
    let key = Keypair::generate_ed25519();
    let peer = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1)
        .authenticate(libp2p::noise::Config::new(&key).unwrap())
        .multiplex(libp2p::yamux::Config::default())
        .boxed();
    let mut behaviour = BlossomSubBehaviour::new(0);
    behaviour.set_signing_identity(peer, key);
    behaviour.subscribe(vec![0, 0]);
    let config = libp2p::swarm::Config::without_executor()
        .with_idle_connection_timeout(Duration::from_secs(600));
    Swarm::new(transport, behaviour, peer, config)
}

async fn poll_until(
    swarms: &mut [&mut Swarm<BlossomSubBehaviour>],
    mut done: impl FnMut(&[&mut Swarm<BlossomSubBehaviour>]) -> bool,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while !done(swarms) {
        let events = swarms.iter_mut().map(|swarm| swarm.next());
        tokio::select! {
            _ = futures::future::select_all(events) => {}
            // `done` may turn true without an event.
            _ = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
        assert!(tokio::time::Instant::now() < deadline, "no progress");
    }
}

/// A frame's time runs until its slowest peer took its last byte: while one
/// peer reads nothing, only the other's copy is written.
#[tokio::test]
async fn the_last_byte_waits_for_a_slow_peer() {
    let (mut publisher, mut fast, mut slow) = (node(), node(), node());
    publisher.listen_on("/memory/0".parse().unwrap()).unwrap();
    let address: Multiaddr = loop {
        if let libp2p::swarm::SwarmEvent::NewListenAddr { address, .. } =
            publisher.select_next_some().await
        {
            break address;
        }
    };
    fast.dial(address.clone()).unwrap();
    slow.dial(address).unwrap();
    poll_until(&mut [&mut publisher, &mut fast, &mut slow], |swarms| {
        swarms[0].behaviour().subscribed_peer_count(&[0, 0]) == 2
    })
    .await;

    let traffic: Arc<_> = publisher.behaviour().traffic();
    let written = || {
        let frames = traffic.own_frames.frames();
        let frame = frames.values().next().unwrap();
        (frame.first_copies, frame.written, frame.last_byte)
    };
    let payload = vec![7u8; 4 * LARGE];
    publisher
        .behaviour_mut()
        .publish(vec![0, 0], payload)
        .unwrap();
    let published = Instant::now();
    // The fast peer has the frame; the slow peer's window is far smaller.
    poll_until(&mut [&mut publisher, &mut fast], |swarms| {
        let received = swarms[1].behaviour().traffic().snapshot().total().received;
        written().1 > 0 && received.messages > 0
    })
    .await;
    let (first_copies, copies, at_fast) = written();
    assert_eq!(first_copies, 2);
    assert_eq!(
        copies, 1,
        "a copy counts as written only once its peer took it"
    );
    let resumed = published.elapsed();

    poll_until(&mut [&mut publisher, &mut fast, &mut slow], |_| {
        written().1 == 2
    })
    .await;
    let (_, _, at_slow) = written();
    assert!(
        at_slow >= resumed && at_slow > at_fast,
        "the last byte is the slow peer's: {at_slow:?}, it read on after {resumed:?}"
    );
    let report = traffic.own_frames.take(Instant::now() + SETTLED).unwrap();
    assert_eq!(report.last_byte, Some((at_slow, at_slow)));
    assert_eq!((report.first_copies, report.unfinished), (2, 0));
}

/// The line an operator sees: one, with every count.
#[test]
fn the_interval_has_one_line() {
    #[derive(Clone, Default)]
    struct Written(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Written {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let report = OwnFramesReport {
        frames: 40,
        first_copies: 4_480,
        answers: 780,
        publish_timeouts: 12,
        forward_timeouts: 5,
        unfinished: 3,
        last_byte: Some((Duration::from_millis(2_400), Duration::from_millis(9_300))),
    };
    let written = Written::default();
    let writer = written.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        report.log(crate::gossip_traffic::LOG_INTERVAL);
    });
    let line = String::from_utf8(written.0.lock().unwrap().clone()).unwrap();
    println!("{line}");
    assert_eq!(line.lines().count(), 1, "one line");
    let fields: Vec<&str> = line.split_whitespace().collect();
    for field in [
        "interval_secs=600",
        "frames=40",
        "first_copies_per_frame=112.0",
        "answers_per_frame=19.5",
        "copies_dropped_by_publish_timeout=12",
        "answers_dropped_by_forward_timeout=5",
        "first_copies_unfinished=3",
        "publish_to_last_byte_p50_ms=2400",
        "publish_to_last_byte_max_ms=9300",
    ] {
        assert!(fields.contains(&field), "{field} is missing from: {line}");
    }
}
