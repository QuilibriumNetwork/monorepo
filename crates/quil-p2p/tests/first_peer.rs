//! Two real nodes on loopback: each sees the other connect, and the process
//! logs its first peer once.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use quil_p2p::node::{ListenFamily, ListenTransport, CONNECT_WAIT};
use quil_p2p::P2PNode;

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn the_first_peer_is_logged_once_per_start() {
    let lines = Lines::default();
    let sink = lines.clone();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish(),
    )
    .unwrap();
    let mut sup = quil_lifecycle::Supervisor::<anyhow::Error>::new();
    let mut config = quil_config::P2PConfig {
        network: 99,
        bootstrap_peers: Vec::new(),
        direct_peers: Vec::new(),
        ..Default::default()
    };
    let first = P2PNode::new_with_options(&config, true, None).unwrap();
    let first_id = first.peer_id;
    let (first, _first_in, port) = first
        .start_on_loopback(&mut sup, ListenTransport::Tcp, ListenFamily::Ip4)
        .await
        .unwrap();
    config.bootstrap_peers = vec![format!("/ip4/127.0.0.1/tcp/{port}/p2p/{first_id}")];
    let (second, _second_in, _) = P2PNode::new_with_options(&config, true, None)
        .unwrap()
        .start_on_loopback(&mut sup, ListenTransport::Tcp, ListenFamily::Ip4)
        .await
        .unwrap();

    // Both ends saw a peer connect.
    let deadline = tokio::time::Instant::now() + CONNECT_WAIT;
    while first.peer_count() == 0 || second.peer_count() == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the two nodes did not connect"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // A node answers a command only after the event that set its count, whose
    // line is out by then.
    for node in [&first, &second] {
        node.send_direct(first_id, vec![9], Vec::new()).await;
    }
    let logged = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    let logged: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("first peer connected"))
        .collect();
    assert_eq!(logged.len(), 1, "first peer lines, one expected per start");
    assert!(logged[0].contains("since_start_secs="), "{logged:?}");
}
