//! A receiver answers a direct message only once its application takes it,
//! holding the message's stream for up to the take wait. A peer whose
//! messages it holds can fill the connection's stream cap, past which libp2p
//! drops a new stream unanswered and the sender's own sends on that
//! connection fail. A burst over the receiver's share must be answered
//! "refused" at once, leaving streams free.

use std::time::Duration;

use futures::StreamExt;
use quil_p2p::direct::DIRECT_TAKE_WAIT;
use quil_p2p::node::{ListenFamily, ListenTransport, CONNECT_WAIT};
use quil_p2p::{DirectOutcome, P2PNode};

/// Streams one connection's direct handler runs at once: the most sends a
/// sender can have in flight on it.
const STREAM_CAP: usize = 256;

/// Messages the receiver may hold untaken on one connection: three quarters
/// of the cap.
const HELD_CAP: usize = STREAM_CAP * 3 / 4;

/// Sends made once the burst's refusals are back, while the held ones still
/// wait for their take.
const AFTER: usize = 32;

#[tokio::test]
async fn reproduces_a_burst_filling_the_stream_cap_with_held_messages() {
    let mut sup = quil_lifecycle::Supervisor::<anyhow::Error>::new();
    let config = quil_config::P2PConfig {
        network: 99,
        bootstrap_peers: Vec::new(),
        direct_peers: Vec::new(),
        ..Default::default()
    };

    let receiver = P2PNode::new_with_options(&config, true, None).unwrap();
    let receiver_id = receiver.peer_id;
    // The receive queue is never read: nothing is taken, so every accepted
    // message is held until the take wait ends.
    let (receiver, _inbound, receiver_port) = receiver
        .start_on_loopback(&mut sup, ListenTransport::Tcp, ListenFamily::Ip4)
        .await
        .unwrap();

    let mut sender_config = config.clone();
    sender_config.bootstrap_peers = vec![format!(
        "/ip4/127.0.0.1/tcp/{receiver_port}/p2p/{receiver_id}"
    )];
    let sender = P2PNode::new_with_options(&sender_config, true, None).unwrap();
    let (sender, _, _) = sender
        .start_on_loopback(&mut sup, ListenTransport::Tcp, ListenFamily::Ip4)
        .await
        .unwrap();

    let allowed = vec![1, 7, 7];
    receiver.allow_direct(allowed.clone()).await;
    let deadline = tokio::time::Instant::now() + CONNECT_WAIT;
    loop {
        let outcome = sender
            .send_direct(receiver_id, allowed.clone(), vec![0])
            .await;
        if outcome != DirectOutcome::NotConnected {
            // Held and never taken: refused once the take wait ends.
            assert_eq!(outcome, DirectOutcome::Refused, "the first send");
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the sender never reached the receiver: {outcome:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // The burst: one send per stream of the cap, all at once.
    let send = |sender: quil_p2p::node::P2PHandle, bitmask: Vec<u8>| async move {
        let started = tokio::time::Instant::now();
        let outcome = sender.send_direct(receiver_id, bitmask, vec![0]).await;
        (outcome, started.elapsed())
    };
    let (answers_tx, mut answers) = tokio::sync::mpsc::unbounded_channel();
    for _ in 0..STREAM_CAP {
        let answers_tx = answers_tx.clone();
        let sent = send(sender.clone(), allowed.clone());
        tokio::spawn(async move {
            let _ = answers_tx.send(sent.await);
        });
    }
    drop(answers_tx);

    // Those over the receiver's share come back before the take wait ends;
    // wait for them, but no longer than most of that wait.
    let mut burst = Vec::with_capacity(STREAM_CAP);
    let wait_until = tokio::time::Instant::now() + DIRECT_TAKE_WAIT / 2;
    while burst.len() < STREAM_CAP - HELD_CAP {
        match tokio::time::timeout_at(wait_until, answers.recv()).await {
            Ok(Some(answer)) => burst.push(answer),
            _ => break,
        }
    }
    let early = burst.len();

    // More sends while the held messages still wait: the streams the
    // refusals freed carry them.
    let after = futures::stream::iter(0..AFTER)
        .map(|_| send(sender.clone(), allowed.clone()))
        .buffer_unordered(AFTER)
        .collect::<Vec<_>>();
    let rest = async {
        while let Some(answer) = answers.recv().await {
            burst.push(answer);
        }
    };
    let (after, ()) = futures::join!(after, rest);

    let failed: Vec<_> = burst
        .iter()
        .chain(&after)
        .filter(|(outcome, _)| *outcome != DirectOutcome::Refused)
        .collect();
    let at_once = burst
        .iter()
        .filter(|(outcome, took)| *outcome == DirectOutcome::Refused && *took < DIRECT_TAKE_WAIT)
        .count();
    println!(
        "REACH burst answered: {} of {STREAM_CAP} and {} of {AFTER} after it",
        burst.len(),
        after.len()
    );
    assert!(
        failed.is_empty() && at_once >= STREAM_CAP - HELD_CAP,
        "a burst of {STREAM_CAP} sends to a receiver that takes none: {at_once} were refused \
         before the take wait ({early} within half of it), at least {} expected; {} of them \
         and of {AFTER} sends after it were not refused but {failed:?}",
        STREAM_CAP - HELD_CAP,
        failed.len(),
    );
}
