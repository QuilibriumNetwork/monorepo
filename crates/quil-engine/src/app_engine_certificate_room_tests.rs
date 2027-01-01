//! What a leader proposes when its committee's certificate takes a large part
//! of the message that carries the full frame.
use super::halted_backlog_tests::deployment;
use super::halted_intake_tests::proposed;
use super::shield_hold_tests::{half, rig, Proofs};
use super::*;
use crate::outage::test_logs::CapturedLogs;
use quil_cw_consensus::handoff::MAX_MEMBERS;

/// A submission whose frame the network carries with a small committee's
/// certificate, and not with the largest's, is proposed by the first. The
/// second names it and proposes what came with it, and it ages out.
#[tokio::test]
async fn a_bundle_without_room_for_its_committees_certificate_is_named_and_ages_out() {
    const NAMED: &str = "bundle takes more bytes than a frame the network carries";
    for (members, carried) in [(4, true), (MAX_MEMBERS, false)] {
        let mut rig = rig(half(false), Proofs::Unconfigured);
        rig.leader.committee_members = members;
        let small = canonical_app_message(&deployment(1, 1000));
        let large = canonical_app_message(&deployment(members as u32, 15 << 20));
        assert!(rig.collector.add_message(1, large.clone()));
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        assert_eq!(
            proposed(&rig, 1) == [large.clone()],
            carried,
            "CERTIFICATE WITHOUT ROOM: {members} members"
        );
        let lines = logs.lines_with(NAMED);
        assert_eq!(
            lines.len(),
            usize::from(!carried),
            "UNPROPOSABLE UNNAMED: {lines:?}"
        );
        if carried {
            continue;
        }
        assert!(rig.collector.add_message(2, small.clone()));
        for rank in 2..=20 {
            let now = proposed(&rig, rank);
            assert!(
                now.iter().all(|data| *data == small),
                "CERTIFICATE WITHOUT ROOM at rank {rank}"
            );
            assert!(rank > 12 || now.len() == 1, "the others wait at {rank}");
        }
        assert_eq!(rig.collector.total_pending(), 0, "UNPROPOSABLE KEPT");
    }
}
