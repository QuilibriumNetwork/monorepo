//! A GLOBAL member that learns a notarization or finalization from its
//! certificate before it verified the block hands its finalizer a body held
//! under the certified digest. The digest names only the header's output, so
//! another member can send, ahead of the leader's block, a body with the
//! leader's output and rank but its own frame number. That body is not the
//! block the committee certified: it must not become a candidate or the
//! canonical frame.

use super::*;
use quil_cw_consensus::{
    _consensus::{
        simplex::{
            scheme::Namespace,
            types::{Activity, Finalization, Notarization, Proposal, Subject},
        },
        types::{Epoch, Round, View},
        Reporter as _,
    },
    _crypto::Signer as _,
    _utils::{ordered::Set, N3f1},
    adapters::{BlockStore, FalconReporter},
    falcon_base::FalconPrivateKey,
    falcon_scheme::Generic,
    falcon_simplex::SimplexFalconScheme,
};
use quil_types::crypto::{FrameProver as _, Signer as _};

/// The frame number another member's body claims.
const OTHER_NUMBER: u64 = u64::MAX / 2;

/// The leader's frame 7 at view 7, with a real header proof, and another
/// member's body under its digest: the same output and rank, another frame
/// number.
fn bodies() -> (GlobalFrame, GlobalFrame) {
    let prover = quil_crypto::WesolowskiFrameProver::new(2048);
    let parent = GlobalFrameHeader {
        frame_number: 6,
        output: vec![3; 516],
        ..Default::default()
    };
    let requests_root =
        crate::leader_provider::compute_global_requests_root(&[], &quil_tries::ShaInclusionProver);
    let signer = quil_crypto::FalconSigner::generate();
    let mut header = prover
        .prove_global_frame_header(
            &parent,
            &[],
            &[],
            &[],
            &requests_root,
            0,
            &signer,
            1_700_000_000_000,
            1_000,
            0,
        )
        .unwrap();
    // Consensus proposals carry no signature: the certificate is attached
    // at finalization.
    header.public_key_signature_bls48581 = None;
    header.rank = 7;
    let leader = GlobalFrame {
        header: Some(header),
        ..Default::default()
    };
    let mut other = leader.clone();
    other.header.as_mut().unwrap().frame_number = OTHER_NUMBER;
    (leader, other)
}

/// Four members, of which three sign each certificate.
fn committee() -> Vec<Generic<Namespace>> {
    let mut keys: Vec<FalconPrivateKey> = (0..4)
        .map(|_| {
            let key = quil_crypto::FalconSigner::generate();
            FalconPrivateKey::from_bytes(key.private_key(), key.public_key()).unwrap()
        })
        .collect();
    keys.sort_by_key(|key| key.public_key().as_ref().to_vec());
    let participants: Set<_> = keys
        .iter()
        .map(|key| key.public_key())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    keys.into_iter()
        .map(|key| Generic::signer(b"global", participants.clone(), key).unwrap())
        .collect()
}

fn proposal(digest: Digest) -> Proposal<Digest> {
    Proposal::new(
        Round::new(Epoch::new(0), View::new(7)),
        View::new(6),
        digest,
    )
}

fn notarization(digest: Digest) -> Notarization<SimplexFalconScheme, Digest> {
    let members = committee();
    let proposal = proposal(digest);
    let votes: Vec<_> = members[..3]
        .iter()
        .map(|member| {
            member
                .sign::<SimplexFalconScheme, Digest>(Subject::Notarize {
                    proposal: &proposal,
                })
                .unwrap()
        })
        .collect();
    let certificate = members[0]
        .assemble::<SimplexFalconScheme, _, N3f1>(votes)
        .unwrap();
    Notarization {
        proposal,
        certificate,
    }
}

fn finalization(digest: Digest) -> Finalization<SimplexFalconScheme, Digest> {
    let members = committee();
    let proposal = proposal(digest);
    let votes: Vec<_> = members[..3]
        .iter()
        .map(|member| {
            member
                .sign::<SimplexFalconScheme, Digest>(Subject::Finalize {
                    proposal: &proposal,
                })
                .unwrap()
        })
        .collect();
    let certificate = members[0]
        .assemble::<SimplexFalconScheme, _, N3f1>(votes)
        .unwrap();
    Finalization {
        proposal,
        certificate,
    }
}

/// A member that never verified the block: another member's body arrived
/// under the leader's digest first, the leader's second.
struct Replica {
    digest: Digest,
    clock: Arc<quil_store::testing::InMemoryClockStore>,
    heads: Arc<Mutex<Vec<u64>>>,
    store: BlockStore,
}

impl Replica {
    fn new() -> Self {
        let (leader, other) = bodies();
        let digest = frame_digest(leader.header.as_ref().unwrap()).unwrap();
        assert_eq!(
            frame_digest(other.header.as_ref().unwrap()),
            Some(digest),
            "harness check: both bodies are under the leader's digest"
        );
        let store = BlockStore::new();
        store.put_from(digest, encode_global_frame(&other).unwrap(), b"member");
        store.put_from(digest, encode_global_frame(&leader).unwrap(), b"leader");
        assert_eq!(store.candidates(&digest).len(), 2, "harness check");
        Self {
            digest,
            clock: Arc::new(quil_store::testing::InMemoryClockStore::new()),
            heads: Arc::new(Mutex::new(Vec::new())),
            store,
        }
    }

    /// The finalizer an archive's consensus host builds over this replica's
    /// clock; its head hook records each frame it announces.
    fn finalizer(&self) -> GlobalSeamFinalizer {
        let heads = self.heads.clone();
        GlobalSeamFinalizer::new(
            self.clock.clone(),
            tokio::sync::mpsc::unbounded_channel().0,
            Arc::new(move |frame, _| heads.lock().unwrap().push(frame)),
            None,
            vec![],
        )
    }

    /// Consensus reports `activity` to `finalizer` over this replica's
    /// block store.
    fn report_to(
        &self,
        finalizer: GlobalSeamFinalizer,
        activity: quil_cw_consensus::adapters::FalconActivity,
    ) {
        let mut reporter = FalconReporter::new(Arc::new(finalizer), self.store.clone());
        let _ = reporter.report(activity);
    }

    fn report(&self, activity: quil_cw_consensus::adapters::FalconActivity) {
        self.report_to(self.finalizer(), activity);
    }

    fn candidate(&self, number: u64) -> bool {
        self.clock
            .get_global_clock_frame_candidate(number, self.digest.as_ref())
            .is_ok()
    }

    fn canonical(&self) -> Option<u64> {
        self.clock
            .get_latest_global_clock_frame()
            .ok()
            .and_then(|frame| frame.header)
            .map(|header| header.frame_number)
    }
}

#[test]
fn reproduces_a_notarized_global_candidate_from_another_members_body() {
    let replica = Replica::new();
    replica.report(Activity::Notarization(notarization(replica.digest)));
    assert!(
        !replica.candidate(OTHER_NUMBER),
        "VULNERABLE: the reporter handed the finalizer the first body held under the \
         notarized digest, another member's; it was written as the GLOBAL candidate of \
         frame {OTHER_NUMBER}, which the committee never notarized"
    );
}

#[test]
fn reproduces_a_finalized_global_frame_from_another_members_body() {
    let replica = Replica::new();
    replica.report(Activity::Finalization(finalization(replica.digest)));
    assert_ne!(
        replica.canonical(),
        Some(OTHER_NUMBER),
        "VULNERABLE: the reporter handed the finalizer the first body held under the \
         finalized digest, another member's; frame {OTHER_NUMBER} became the canonical \
         GLOBAL head (head hook {:?})",
        replica.heads.lock().unwrap()
    );
}

/// What the warning of slow checks says.
const SLOW: &str = "GLOBAL consensus waited for the checks of a certified frame's bodies";

/// Checks header proofs, each for longer than half a second.
struct SlowProver(quil_crypto::WesolowskiFrameProver);

impl quil_types::crypto::FrameProver for SlowProver {
    fn prove_frame_header(
        &self,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &[Vec<u8>],
        _: &[u8],
        _: i64,
        _: u32,
        _: u64,
        _: u64,
        _: &[u8],
        _: u64,
    ) -> quil_types::error::Result<quil_types::proto::global::FrameHeader> {
        unreachable!()
    }
    fn prove_global_frame_header(
        &self,
        _: &GlobalFrameHeader,
        _: &[Vec<u8>],
        _: &[u8],
        _: &[Vec<u8>],
        _: &[u8],
        _: u64,
        _: &dyn quil_types::crypto::Signer,
        _: i64,
        _: u32,
        _: u8,
    ) -> quil_types::error::Result<GlobalFrameHeader> {
        unreachable!()
    }
    fn verify_global_frame_header(
        &self,
        header: &GlobalFrameHeader,
    ) -> quil_types::error::Result<Vec<u8>> {
        std::thread::sleep(std::time::Duration::from_millis(600));
        self.0.verify_global_frame_header(header)
    }
    fn calculate_multi_proof(
        &self,
        _: &[u8; 32],
        _: u32,
        _: &[&[u8]],
        _: u32,
    ) -> quil_types::error::Result<Vec<u8>> {
        unreachable!()
    }
    fn verify_multi_proof(
        &self,
        _: &[u8; 32],
        _: u32,
        _: &[&[u8]],
        _: &[&[u8]],
    ) -> quil_types::error::Result<bool> {
        unreachable!()
    }
}

/// The checks of every body tried for one report count together: each takes
/// under a second here, both over one. A second such report adds no line.
#[test]
fn slow_checks_of_certified_bodies_are_warned_of_once() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();
    let replica = Replica::new();
    let bytes: usize = replica
        .store
        .candidates(&replica.digest)
        .iter()
        .map(Vec::len)
        .sum();
    let prover = SlowProver(quil_crypto::WesolowskiFrameProver::new(2048));
    let verifier = Arc::new(GlobalFrameVerifier::new(Arc::new(prover)));
    for _ in 0..2 {
        replica.report_to(
            replica.finalizer().with_verifier(verifier.clone()),
            Activity::Notarization(notarization(replica.digest)),
        );
        assert!(replica.candidate(7), "the leader's body is the candidate");
    }
    let lines = logs.lines_with(SLOW);
    assert_eq!(lines.len(), 1, "SLOW-CHECKS-LINES: {lines:?}");
    let bytes = format!("bytes={bytes}");
    for field in [
        "WARN", "view=7", " frame=7", "bodies=2", "scope=", "action=", &bytes,
    ] {
        assert!(lines[0].contains(field), "no {field}: {lines:?}");
    }
}

// Fix-only tests below (the base copy of this file ends here).

fn verifier() -> Arc<GlobalFrameVerifier> {
    Arc::new(GlobalFrameVerifier::new(Arc::new(
        quil_crypto::WesolowskiFrameProver::new(2048),
    )))
}

impl Replica {
    /// [`Self::report`] to a finalizer that checks header proofs, as
    /// [`activate_global_consensus_cw`] builds it.
    fn report_verified(&self, activity: quil_cw_consensus::adapters::FalconActivity) {
        self.report_to(self.finalizer().with_verifier(verifier()), activity);
    }
}

/// With the header proof checked, the leader's body is the one taken, though
/// another came first under its digest.
#[test]
fn a_certified_body_this_node_did_not_verify_is_the_one_that_authenticates() {
    let replica = Replica::new();
    replica.report_verified(Activity::Notarization(notarization(replica.digest)));
    assert!(replica.candidate(7), "the leader's body is the candidate");
    assert!(!replica.candidate(OTHER_NUMBER));
    replica.report_verified(Activity::Finalization(finalization(replica.digest)));
    assert_eq!(
        replica.canonical(),
        Some(7),
        "the leader's frame is canonical"
    );
    assert_eq!(*replica.heads.lock().unwrap(), vec![7]);
}

/// Without a verifier no body this node did not verify is taken: the
/// finalization waits for its body as one reported without it.
#[test]
fn without_a_verifier_no_unverified_body_is_taken() {
    let replica = Replica::new();
    replica.report(Activity::Notarization(notarization(replica.digest)));
    replica.report(Activity::Finalization(finalization(replica.digest)));
    assert!(!replica.candidate(7) && !replica.candidate(OTHER_NUMBER));
    assert_eq!(replica.canonical(), None);
    assert!(replica.heads.lock().unwrap().is_empty());
}

/// A body this node verified is taken as it is.
#[test]
fn a_verified_body_is_taken_without_the_header_check() {
    let (leader, _) = bodies();
    let replica = Replica::new();
    replica
        .store
        .seal(replica.digest, encode_global_frame(&leader).unwrap());
    replica.report(Activity::Finalization(finalization(replica.digest)));
    assert_eq!(replica.canonical(), Some(7));
}

/// What a voter checks of a body before executing it: its digest, view,
/// requests and header proof. The other member's body fails on the proof.
#[test]
fn a_body_authenticates_only_with_its_own_header_proof() {
    let (leader, other) = bodies();
    let digest = frame_digest(leader.header.as_ref().unwrap()).unwrap();
    let verifier = verifier();
    let leader = encode_global_frame(&leader).unwrap();
    assert!(global_body_authenticates(
        &verifier,
        Some(7),
        &digest,
        &leader
    ));
    assert!(global_body_authenticates(&verifier, None, &digest, &leader));
    assert!(!global_body_authenticates(
        &verifier,
        Some(8),
        &digest,
        &leader
    ));
    let other = encode_global_frame(&other).unwrap();
    assert!(
        !global_body_authenticates(&verifier, Some(7), &digest, &other),
        "another frame number fails the header proof"
    );
    assert!(!global_body_authenticates(
        &verifier,
        None,
        &digest,
        &[0xff]
    ));
}

/// The cheapest substitution keeps the leader's whole header, so its digest,
/// view, frame number and header proof are the leader's, and swaps the
/// requests: only the requests root tells it apart.
#[test]
fn a_body_with_the_leaders_header_and_other_requests_does_not_authenticate() {
    let (leader, _) = bodies();
    let digest = frame_digest(leader.header.as_ref().unwrap()).unwrap();
    let mut swapped = leader.clone();
    swapped.requests = vec![quil_types::proto::global::MessageBundle::default()];
    let verifier = verifier();
    assert!(global_body_authenticates(
        &verifier,
        Some(7),
        &digest,
        &encode_global_frame(&leader).unwrap()
    ));
    assert!(
        !global_body_authenticates(
            &verifier,
            Some(7),
            &digest,
            &encode_global_frame(&swapped).unwrap()
        ),
        "a body with the leader's header and other requests authenticates"
    );
}

/// The finalizer a GLOBAL host builds checks the certified bodies it did
/// not verify: it takes the leader's, though another came first.
#[test]
fn a_global_hosts_finalizer_authenticates_certified_bodies() {
    let replica = Replica::new();
    let heads = replica.heads.clone();
    let finalizer = host_finalizer(
        replica.clock.clone(),
        tokio::sync::mpsc::unbounded_channel().0,
        Arc::new(move |frame, _| heads.lock().unwrap().push(frame)),
        None,
        vec![],
        None,
        verifier(),
    );
    replica.report_to(
        finalizer,
        Activity::Finalization(finalization(replica.digest)),
    );
    assert_eq!(
        replica.canonical(),
        Some(7),
        "the host's finalizer took no certified body it did not verify"
    );
}

/// Reports `activity` of `replica` with every check counted as slow.
fn report_all_slow(replica: &Replica, activity: quil_cw_consensus::adapters::FalconActivity) {
    let mut finalizer = replica.finalizer().with_verifier(verifier());
    finalizer.slow_checks = std::time::Duration::ZERO;
    replica.report_to(finalizer, activity);
}

/// A body this node verified is decoded and its requests root computed again:
/// that counts too, for a notarization as for a finalization.
#[test]
fn the_requests_root_of_a_verified_body_counts_as_a_check() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();
    let (leader, _) = bodies();
    let bytes = encode_global_frame(&leader).unwrap();
    let size = format!("bytes={}", bytes.len());
    let replica = Replica::new();
    let sealed = frame_digest(leader.header.as_ref().unwrap()).unwrap();
    replica.store.seal(sealed, bytes);
    report_all_slow(&replica, Activity::Notarization(notarization(sealed)));
    report_all_slow(&replica, Activity::Finalization(finalization(sealed)));
    for report in ["notarization", "finalization"] {
        let lines = logs.lines_with(&format!("report=\"{report}\""));
        assert_eq!(lines.len(), 1, "ROOT-CHECK-UNTIMED: {report}: {lines:?}");
        for field in ["frame=7", "bodies=1", &size] {
            assert!(lines[0].contains(field), "no {field}: {lines:?}");
        }
    }
}

/// Bodies of which none is the certified one are warned of too, with no frame:
/// the number they claim is not proven.
#[test]
fn slow_checks_that_no_body_passed_are_warned_of_without_a_frame() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();
    let (_, other) = bodies();
    let digest = frame_digest(other.header.as_ref().unwrap()).unwrap();
    let mut replica = Replica::new();
    replica.store = BlockStore::new();
    let bytes = encode_global_frame(&other).unwrap();
    replica.store.put_from(digest, bytes, b"member");
    report_all_slow(&replica, Activity::Notarization(notarization(digest)));
    report_all_slow(&replica, Activity::Finalization(finalization(digest)));
    let lines = logs.lines_with(SLOW);
    assert_eq!(lines.len(), 2, "REFUSED-BODIES-UNSAID: {lines:?}");
    for line in &lines {
        assert!(
            line.contains("bodies=1") && !line.contains(" frame="),
            "{line}"
        );
    }
}

/// Checks within the limit say nothing.
#[test]
fn quick_checks_of_certified_bodies_are_not_warned_of() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();
    let replica = Replica::new();
    let mut finalizer = replica.finalizer().with_verifier(verifier());
    assert_eq!(finalizer.slow_checks, std::time::Duration::from_secs(1));
    // A loaded machine may take longer than a second.
    finalizer.slow_checks = std::time::Duration::from_secs(3600);
    replica.report_to(
        finalizer,
        Activity::Notarization(notarization(replica.digest)),
    );
    assert!(replica.candidate(7), "the leader's body is the candidate");
    let lines = logs.lines_with(SLOW);
    assert!(lines.is_empty(), "QUICK-CHECKS-WARNED: {lines:?}");
}

/// What the reporter tells its finalizer of votes.
#[derive(Default)]
struct VoteLog(Mutex<Vec<(u64, bool)>>);

impl FrameFinalizer for VoteLog {
    fn on_votes(&self, view: u64, quorum: bool) {
        self.0.lock().unwrap().push((view, quorum));
    }
    fn on_notarized(&self, _: u64, _: Digest, _: Option<Vec<u8>>) {}
    fn on_finalized(&self, _: u64, _: Digest, _: Option<Vec<u8>>, _: Option<Vec<u8>>, _: bool) {}
}

/// The time from the first vote to quorum needs both: each vote and each
/// certificate reaches the finalizer with its view.
#[test]
fn votes_and_certificates_reach_the_finalizer_with_their_view() {
    let digest = Replica::new().digest;
    let proposal = proposal(digest);
    let attestation = committee()[0]
        .sign::<SimplexFalconScheme, Digest>(Subject::Notarize {
            proposal: &proposal,
        })
        .unwrap();
    let votes = Arc::new(VoteLog::default());
    let mut reporter = FalconReporter::new(votes.clone(), BlockStore::new());
    for activity in [
        Activity::Notarize(quil_cw_consensus::_consensus::simplex::types::Notarize {
            proposal,
            attestation,
        }),
        Activity::Notarization(notarization(digest)),
        Activity::Finalization(finalization(digest)),
    ] {
        let _ = reporter.report(activity);
    }
    let seen = votes.0.lock().unwrap().clone();
    assert_eq!(
        seen,
        [(7, false), (7, true), (7, true)],
        "UNREPORTED-VOTES: (view, quorum) as the finalizer saw them"
    );
}
