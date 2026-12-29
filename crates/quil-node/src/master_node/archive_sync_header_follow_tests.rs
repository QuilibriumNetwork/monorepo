//! The check a node following GLOBAL by header takes a served header with:
//! a real certificate and a real VDF.

use std::collections::HashSet;
use std::sync::Arc;

use quil_rpc::header_follow::{take_header, HeaderRefused};
use quil_types::crypto::{FrameProver, Signer};
use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};

/// Above every legacy frame and the sync authentication frame.
const NUMBER: u64 = 1_000_000;

struct Rig {
    _dir: tempfile::TempDir,
    clock: quil_store::RocksClockStore,
    check: quil_rpc::frame_sync::FrameValidator,
    /// A header its committee finalized.
    header: GlobalFrameHeader,
}

fn rig() -> Rig {
    use quil_types::consensus::{
        set_committee_handoff_policy, set_global_sync_authentication_frame_for_thread,
        CommitteeHandoffPolicy, LegacyHistory,
    };
    quil_crypto::init();
    set_global_sync_authentication_frame_for_thread(Some(1));
    set_committee_handoff_policy(Some(CommitteeHandoffPolicy {
        activation_frame: 0,
        chain_id: [7; 32],
        legacy_history: LegacyHistory::Discard,
        membership_boundary_frame: u64::MAX,
        first_session_boundary_frame: u64::MAX,
    }));
    let member = quil_crypto::FalconSigner::generate();
    let prover = Arc::new(quil_crypto::WesolowskiFrameProver::new(2048));
    let previous = GlobalFrameHeader {
        frame_number: NUMBER - 1,
        output: vec![7; 516],
        ..Default::default()
    };
    let mut header = prover
        .prove_global_frame_header(
            &previous,
            &[],
            &[1; 32],
            &[],
            &[5; 64],
            0,
            &member,
            1_234,
            128,
            0,
        )
        .unwrap();
    header.rank = NUMBER;
    header.public_key_signature_bls48581 = Some(quil_engine::test_support::global_finalization(
        &member,
        &header.output,
        NUMBER,
        NUMBER,
    ));
    let verifier = super::global_frame_verifier(
        prover,
        1,
        &[hex::encode(member.public_key())],
        &[String::new()],
    );
    let dir = tempfile::tempdir().unwrap();
    let db = quil_store::RocksDb::open(dir.path()).unwrap();
    let clock = quil_store::RocksClockStore::new(db.inner());
    clock.strip_global_requests();
    Rig {
        _dir: dir,
        clock,
        check: super::join_header_check(HashSet::from([header.prover.clone()]), verifier),
        header,
    }
}

impl Rig {
    fn take(&self, header: GlobalFrameHeader) -> Result<bool, HeaderRefused> {
        let frame = GlobalFrame {
            header: Some(header),
            requests: Vec::new(),
        };
        let held = |frame: &GlobalFrame| self.clock.holds_global_block(frame, |_| true);
        take_header(&self.clock, &self.check, held, &frame, true)
    }

    fn assert_refused(&self, header: GlobalFrameHeader, label: &str) {
        let taken = self.take(header);
        assert!(matches!(taken, Err(HeaderRefused::NotFinal)), "{label}");
        assert_eq!(self.clock.latest_frame_number().unwrap(), None, "{label}");
        assert!(self.clock.get_global_frame(NUMBER).is_err(), "{label}");
        // The control: the header it was made from is taken.
        assert!(matches!(self.take(self.header.clone()), Ok(false)));
        assert_eq!(self.clock.latest_frame_number().unwrap(), Some(NUMBER));
        assert!(matches!(self.take(self.header.clone()), Ok(true)));
    }
}

#[test]
fn a_followed_header_with_a_forged_certificate_is_not_stored() {
    let rig = rig();
    let mut forged = rig.header.clone();
    forged.public_key_signature_bls48581 = Some(quil_engine::test_support::global_finalization(
        &quil_crypto::FalconSigner::generate(),
        &forged.output,
        NUMBER,
        NUMBER,
    ));
    rig.assert_refused(forged, "HEADER-FOLLOW-FORGED-CERTIFICATE");
}

/// As a proposal of a view that was then nullified: its VDF holds.
#[test]
fn a_followed_header_without_a_certificate_is_not_stored() {
    let rig = rig();
    let mut uncertified = rig.header.clone();
    uncertified.public_key_signature_bls48581 = None;
    rig.assert_refused(uncertified, "HEADER-FOLLOW-UNCERTIFIED");
}

/// The certificate still holds: it signs the output alone.
#[test]
fn a_followed_header_with_a_changed_requests_root_is_not_stored() {
    let rig = rig();
    let mut changed = rig.header.clone();
    changed.requests_root = vec![6; 64];
    rig.assert_refused(changed, "HEADER-FOLLOW-REQUESTS-ROOT");
}
