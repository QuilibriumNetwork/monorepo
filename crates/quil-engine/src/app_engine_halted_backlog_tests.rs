//! A mempool filled while halted, which holds several proposals' bytes, at and
//! after recovery. Only interfaces of the release base, so the same file shows
//! there the proposal the network refuses.
use super::halted_intake_tests::{halt, proposed};
use super::shield_hold_tests::{bundle, half, rig, Proofs, Rig};
use super::*;
use crate::outage::test_logs::CapturedLogs;
use prost::Message as _;
use quil_p2p::protocol::MAX_MESSAGE_SIZE;

/// What a rank of the mempool holds.
const FULL: usize = 64 << 20;
/// Past every rank a collection keeps, as a halt of minutes leaves its rank.
const RECOVERY: u64 = 50;

/// Submission `n`, a code deployment with a circuit of `size` bytes.
pub(super) fn deployment(n: u32, size: usize) -> Vec<u8> {
    let mut circuit = vec![0x5a; size];
    circuit[..4].copy_from_slice(&n.to_be_bytes());
    let deployment = quil_execution::compute_intrinsic::CodeDeployment {
        circuit,
        input_types: vec![b"uint64".to_vec()],
        output_types: vec![b"bool".to_vec()],
        domain: [7; 32],
    };
    bundle(vec![deployment.to_canonical_bytes().unwrap()])
}

/// The bytes of the bundles last proposed, in a frame's encoding.
fn frame_bytes(rig: &Rig) -> usize {
    let requests = rig.leader.frame_requests.lock().unwrap();
    let frame = quil_types::proto::global::AppShardFrame {
        requests: requests.values().flatten().cloned().collect(),
        ..Default::default()
    };
    frame.encoded_len()
}

/// Every submission of a mempool that sixteen relays filled during a halt, past
/// the shares a carry leaves them, is proposed after it, in the order they
/// arrived, by frames the gossip carries.
#[tokio::test]
async fn a_mempool_filled_during_a_halt_is_proposed_in_frames_the_network_carries() {
    const SIZE: usize = 1 << 20;
    let mut rig = rig(half(false), Proofs::Unconfigured);
    halt(&rig, true);
    let mut sent = Vec::new();
    for n in 0.. {
        let data = deployment(n, SIZE);
        rig.engine
            .handle_prover_message_by(&data, &[b'r', (n % 16) as u8]);
        if rig.collector.total_pending() == sent.len() {
            break;
        }
        sent.push(canonical_app_message(&data));
    }
    assert!(
        (sent.len() + 1) * (SIZE + 1024) > FULL,
        "setup: {} submissions do not fill the mempool",
        sent.len()
    );
    halt(&rig, false);
    let mut carried = Vec::new();
    let mut rank = RECOVERY;
    while carried.len() < sent.len() {
        let now = proposed(&rig, rank);
        let bytes = frame_bytes(&rig);
        assert!(
            bytes < MAX_MESSAGE_SIZE,
            "PROPOSAL REFUSED BY THE NETWORK: {bytes} bytes in {} bundles at rank {rank}",
            now.len()
        );
        assert!(
            !now.is_empty(),
            "BACKLOG LOST: {} of {} submissions proposed by rank {rank}, {} held",
            carried.len(),
            sent.len(),
            rig.collector.total_pending()
        );
        rig.collector.mark_finalized(&now);
        carried.extend(now);
        rank += 1;
    }
    assert!(carried == sent, "proposed twice or out of order");
    assert_eq!(rig.collector.total_pending(), 0);
}

/// Proposals that are not finalized take nothing from the backlog behind them:
/// what they had no room for is proposed once they leave the mempool, a
/// retention window of ranks later.
#[tokio::test]
async fn a_backlog_outlasts_proposals_that_are_not_finalized() {
    let mut rig = rig(half(false), Proofs::Unconfigured);
    halt(&rig, true);
    let sent: Vec<Vec<u8>> = (0..30).map(|n| deployment(n, 1 << 20)).collect();
    for data in &sent {
        rig.engine.handle_prover_message(data);
    }
    halt(&rig, false);
    let first = proposed(&rig, RECOVERY);
    assert!(
        !first.is_empty() && first.len() < sent.len(),
        "BACKLOG UNBOUNDED: the first proposal holds {} of {}",
        first.len(),
        sent.len()
    );
    let left: Vec<Vec<u8>> = sent[first.len()..]
        .iter()
        .map(|data| canonical_app_message(data))
        .collect();
    let (second, third) = left.split_at(first.len());
    for rank in RECOVERY + 1..=RECOVERY + 15 {
        let next = proposed(&rig, rank);
        let expected = if rank <= RECOVERY + 10 { second } else { third };
        assert!(
            next == expected,
            "BACKLOG LOST: {} proposed at rank {rank}",
            next.len()
        );
    }
}

/// A submission no frame has room for is not proposed and one line names it;
/// the others are proposed, and it ages out.
#[tokio::test]
async fn a_submission_larger_than_a_frame_is_named_and_ages_out() {
    let rig = rig(half(false), Proofs::Unconfigured);
    let small = canonical_app_message(&deployment(1, 1000));
    let large = canonical_app_message(&deployment(2, MAX_MESSAGE_SIZE));
    assert!(rig.collector.add_message(1, large));
    assert!(rig.collector.add_message(1, small.clone()));
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    for rank in 1..=20 {
        let now = proposed(&rig, rank);
        assert!(
            now.iter().all(|data| *data == small),
            "PROPOSAL REFUSED BY THE NETWORK at rank {rank}"
        );
        assert_eq!(now.len(), usize::from(rank <= 12), "rank {rank}");
    }
    let lines = logs.lines_with("bundle takes more bytes than a frame the network carries");
    assert_eq!(lines.len(), 1, "UNPROPOSABLE UNNAMED: {lines:?}");
    assert_eq!(rig.collector.total_pending(), 0, "UNPROPOSABLE KEPT");
}
