//! An archive keeps finding the state GLOBAL sealed a shard session at.

use super::tests::boundary_pass_materializer_over;
use super::*;
use quil_cw_consensus::handoff::{Checkpoint, Seal, Session};
use quil_execution::global_intrinsic::handoff::{
    self, CertificateSubmission, DesiredCommittee, SealSubmission,
};
use quil_execution::hypergraph_state::HypergraphState;
use quil_hypergraph::{HypergraphCrdt, Location, SealedShard};
use quil_types::crypto::Signer;
use quil_types::proto::global::{
    message_request::Request, GlobalFrame, MessageBundle, MessageRequest,
};
use sha2::{Digest, Sha256};

/// The GLOBAL frame that carries the seal.
pub(super) const SEAL_FRAME: u64 = 4;
/// The shard frame a session is sealed at.
pub(super) const SEALED_AT: u64 = 6;
/// The changes of a subtree a root lookup searches back over.
const LOOKBACK: u64 = 720;

const PHASES: [(&str, &str); 4] = [
    ("vertex", "adds"),
    ("vertex", "removes"),
    ("hyperedge", "adds"),
    ("hyperedge", "removes"),
];

fn use_forest(crdt: &HypergraphCrdt, db: &quil_store::RocksDb) {
    crdt.set_forest(quil_forest::Forest::with_namespace(
        db.inner(),
        quil_store::FOREST_NAMESPACE,
    ));
    crdt.set_unified_tree(true);
}

/// An archive over `db`.
fn archive(db: &quil_store::RocksDb) -> FrameMaterializer {
    let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
    let (materializer, _) = boundary_pass_materializer_over(store);
    use_forest(&materializer.hypergraph, db);
    materializer
}

/// Write one vertex of `app` whose address starts with `first`, as the frame
/// of a shard that covers it does.
pub(super) fn write(crdt: &HypergraphCrdt, app: [u8; 32], first: u8, tag: u64, frame: u64) {
    let mut data_address = [0; 32];
    data_address[0] = first;
    data_address[24..].copy_from_slice(&tag.to_be_bytes());
    crdt.add_vertex(
        &Location {
            app_address: app,
            data_address,
        },
        &tag.to_be_bytes(),
    )
    .unwrap();
    crdt.commit(frame).unwrap();
}

/// The phase roots `crdt` holds for shard `filter`.
pub(super) fn shard_roots(crdt: &HypergraphCrdt, filter: &[u8]) -> [[u8; 32]; 4] {
    PHASES.map(|(set, phase)| {
        crdt.sub_shard_commitment_for_filter(set, phase, filter)
            .try_into()
            .unwrap_or_default()
    })
}

/// A shard session covering half of an app, asked to close: for a split into
/// that half's two halves, or for a successor on the same shard.
pub(super) struct Split {
    pub(super) origin: Vec<u8>,
    session: Session,
    request: [u8; 32],
    signers: Vec<quil_crypto::FalconSigner>,
}

impl Split {
    /// Asked to split, in `crdt`'s GLOBAL state at frames 2 and 3.
    fn scheduled(crdt: &Arc<HypergraphCrdt>, app: [u8; 32]) -> Self {
        Self::closing(crdt, app, &[[0, 2, 0], [0, 2, 0x40]])
    }

    /// Asked to hand over to a successor on the same shard, there too.
    pub(super) fn renewed(crdt: &Arc<HypergraphCrdt>, app: [u8; 32]) -> Self {
        Self::closing(crdt, app, &[[0, 1, 0]])
    }

    fn closing(crdt: &Arc<HypergraphCrdt>, app: [u8; 32], targets: &[[u8; 3]]) -> Self {
        let part = |path: &[u8; 3]| [app.as_slice(), path].concat();
        let origin = part(&[0, 1, 0]);
        let signers: Vec<_> = (0..3)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let mut members: Vec<Vec<u8>> = signers.iter().map(|s| s.public_key().to_vec()).collect();
        members.sort();
        let session = Session {
            chain_id: [7; 32],
            filter: origin.clone(),
            generation: 1,
            genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
            base_frame: 0,
            authorization: [0; 32],
            members: members.clone(),
        };
        let state = HypergraphState::new(crdt.clone());
        handoff::initialize(&state, 2, &session).unwrap();
        commit(crdt, &state, 2);
        let targets = targets.iter().map(|target| DesiredCommittee {
            filter: part(target),
            members: members.clone(),
        });
        let request =
            handoff::schedule(&state, 3, vec![origin.clone()], targets.collect()).unwrap();
        commit(crdt, &state, 3);
        Self {
            origin,
            session,
            request: request.id().unwrap(),
            signers,
        }
    }

    /// The session's certified seal at `state_roots`.
    pub(super) fn seal(&self, state_roots: [[u8; 32]; 4]) -> CertificateSubmission {
        let seal = Seal {
            request: self.request,
            session: self.session.id().unwrap(),
            view: 9,
            checkpoint: Checkpoint {
                frame: SEALED_AT,
                view: 8,
                digest: [0x66; 32],
                state_roots,
                history_root: [0x67; 32],
            },
        };
        let certificate = crate::test_support::certify_seal(&self.session, &self.signers, &seal);
        CertificateSubmission { seal, certificate }
    }
}

fn commit(crdt: &HypergraphCrdt, state: &HypergraphState, frame: u64) {
    state.commit().unwrap();
    state.abort();
    crdt.commit(frame).unwrap();
}

/// GLOBAL accepts `submission` at [`SEAL_FRAME`].
pub(super) fn accept(crdt: &Arc<HypergraphCrdt>, submission: &CertificateSubmission) {
    let state = HypergraphState::new(crdt.clone());
    let seal = &submission.seal;
    handoff::record_session_tip(&state, SEAL_FRAME, &seal.session, &seal.checkpoint).unwrap();
    handoff::apply_submission(&state, SEAL_FRAME, submission).unwrap();
    commit(crdt, &state, SEAL_FRAME);
}

/// `crdt` holds shard `filter`'s state after its frame `frame`.
pub(super) fn applied(crdt: &HypergraphCrdt, filter: &[u8], frame: u64) {
    let cursor = quil_store::encoding::consensus_materialized_cursor_key(filter);
    crdt.checkpoint_frame_cursor(frame, &cursor).unwrap();
}

/// A GLOBAL frame that carries `submission`.
pub(super) fn carrying(submission: &CertificateSubmission) -> GlobalFrame {
    let bytes = SealSubmission {
        submission: submission.clone(),
        drain: Vec::new(),
    }
    .to_canonical_bytes()
    .unwrap();
    GlobalFrame {
        requests: vec![MessageBundle {
            requests: vec![MessageRequest {
                request: Some(Request::CommitteeHandoff(bytes)),
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// A CRDT over what `db` holds, as after a restart.
fn reopened(db: &quil_store::RocksDb) -> Arc<HypergraphCrdt> {
    let crdt = HypergraphCrdt::new(
        Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
        Arc::new(quil_types::crypto::NoopInclusionProver),
    );
    use_forest(&crdt, db);
    Arc::new(crdt)
}

/// After a split, one half waits for a quorum while the other produces: each
/// of those frames changes the origin's subtree, past what a root lookup
/// searches. The archive still names the version that holds the origin's
/// sealed state, also once restarted.
#[test]
fn an_archive_serves_a_sealed_origin_after_its_other_half_moved_on() {
    let app = [0x31; 32];
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let archive = archive(&db);
    let crdt = archive.hypergraph.clone();
    for (first, tag) in [(0, 1), (0x40, 2), (0x80, 3)] {
        write(&crdt, app, first, tag, 1);
    }
    let split = Split::scheduled(&crdt, app);
    let roots = shard_roots(&crdt, &split.origin);
    assert_ne!(roots[0], [0; 32]);
    let (sealed_at, _) = crdt.serve_forest_head(&app, 0).unwrap();
    let submission = split.seal(roots);
    accept(&crdt, &submission);
    applied(&crdt, &split.origin, SEALED_AT);
    archive
        .complete_frame(SEAL_FRAME, Some(&carrying(&submission)), None, || Ok(()))
        .unwrap();

    for change in 0..=LOOKBACK {
        write(&crdt, app, 0, 100 + change, 10 + change);
    }
    let restarted = reopened(&db);
    for (which, crdt) in [("running", &*crdt), ("restarted", &restarted)] {
        let (version, _) = crdt
            .resolve_root(&split.origin, 0, roots[0])
            .unwrap_or_else(|| panic!("{which}: the origin's sealed state is not found"));
        assert_eq!(version, sealed_at, "{which}");
    }
    let forest = quil_forest::Forest::with_namespace(db.inner(), quil_store::FOREST_NAMESPACE);
    let at_seal = forest
        .app_subtree_root(&app, quil_forest::Phase::VertexAdds, sealed_at, &[false])
        .unwrap();
    assert_eq!(
        at_seal, roots[0],
        "the tree at that version is the sealed one"
    );
}

/// `archive` settles `sealed`, the seals GLOBAL frame `frame` carried.
fn settle(archive: &FrameMaterializer, frame: u64, sealed: Vec<SealedShard>) {
    let (notes, crdt) = (&archive.seal_notes, &archive.hypergraph);
    crate::sealed_shards::settle(notes, crdt, frame, sealed).unwrap();
}

/// The index entry of `root` for `filter`'s vertex adds, in the archive's store.
fn entry(archive: &FrameMaterializer, filter: &[u8], root: &[u8; 32]) -> Option<(u64, u64)> {
    archive
        .hypergraph_store
        .get_root_version("vertex", "adds", filter, root)
        .unwrap()
}

/// Only a seal GLOBAL recorded is indexed, not one a frame merely carries, and
/// only by an archive: other nodes serve no history.
#[test]
fn only_an_archive_indexes_and_only_a_recorded_seal() {
    let app = [0x32; 32];
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let mut archive = archive(&db);
    let crdt = archive.hypergraph.clone();
    write(&crdt, app, 0, 1, 1);
    let split = Split::scheduled(&crdt, app);
    let roots = shard_roots(&crdt, &split.origin);
    let submission = split.seal(roots);
    let complete = |archive: &FrameMaterializer| {
        archive
            .complete_frame(SEAL_FRAME, Some(&carrying(&submission)), None, || Ok(()))
            .unwrap();
        entry(archive, &split.origin, &roots[0])
    };
    applied(&crdt, &split.origin, SEALED_AT);
    assert_eq!(complete(&archive), None, "refused");
    accept(&crdt, &submission);
    archive.archive_mode = false;
    assert_eq!(complete(&archive), None, "not an archive");
    archive.archive_mode = true;
    assert!(complete(&archive).is_some());
}

/// An archive that applied the sealed frame on other state completes the
/// GLOBAL frame, says so,
/// and answers that the root is unavailable.
#[test]
fn an_archive_without_the_sealed_state_says_so_and_indexes_nothing() {
    let app = [0x33; 32];
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let archive = archive(&db);
    let crdt = archive.hypergraph.clone();
    write(&crdt, app, 0, 1, 1);
    let split = Split::scheduled(&crdt, app);
    let absent = [0x44; 32];
    let submission = split.seal([absent, [0; 32], [0; 32], [0; 32]]);
    accept(&crdt, &submission);
    applied(&crdt, &split.origin, SEALED_AT);
    let log = super::tests::logged(|| {
        archive
            .complete_frame(SEAL_FRAME, Some(&carrying(&submission)), None, || Ok(()))
            .unwrap();
    });
    assert!(
        log.contains("but does not hold the sealed state"),
        "the missing state is not reported: {log}"
    );
    assert_eq!(entry(&archive, &split.origin, &absent), None);
    assert_eq!(crdt.resolve_root(&split.origin, 0, absent), None);
}

/// A session of half of `app` whose seal closes on a frame the archive has not
/// applied, accepted by GLOBAL.
struct Drained {
    db: quil_store::RocksDb,
    archive: FrameMaterializer,
    app: [u8; 32],
    shard: Split,
    roots: [[u8; 32]; 4],
    seal: GlobalFrame,
}

impl Drained {
    fn new(app: [u8; 32], close: fn(&Arc<HypergraphCrdt>, [u8; 32]) -> Split) -> Self {
        let written = |db: &quil_store::RocksDb| {
            let archive = archive(db);
            write(&archive.hypergraph, app, 0, 1, 1);
            write(&archive.hypergraph, app, 0x80, 2, 1);
            archive
        };
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let archive = written(&db);
        let shard = close(&archive.hypergraph, app);
        let committee = quil_store::RocksDb::open_in_memory().unwrap();
        let committee = written(&committee).hypergraph;
        write(&committee, app, 0, 3, 2);
        let roots = shard_roots(&committee, &shard.origin);
        let submission = shard.seal(roots);
        accept(&archive.hypergraph, &submission);
        applied(&archive.hypergraph, &shard.origin, SEALED_AT - 1);
        let mut seal = carrying(&submission);
        seal.header = Some(quil_types::proto::global::GlobalFrameHeader {
            frame_number: SEAL_FRAME,
            ..Default::default()
        });
        Self {
            db,
            archive,
            app,
            shard,
            roots,
            seal,
        }
    }

    fn complete(&self, frame: u64, body: &GlobalFrame) {
        self.archive
            .complete_frame(frame, Some(body), None, || Ok(()))
            .unwrap();
    }

    /// Restart the archive and apply the sealed frame there.
    fn restart_and_apply(&mut self) {
        self.archive = archive(&self.db);
        let crdt = &self.archive.hypergraph;
        write(crdt, self.app, 0, 3, 5);
        applied(crdt, &self.shard.origin, SEALED_AT);
        assert_eq!(shard_roots(crdt, &self.shard.origin), self.roots);
    }

    /// Change the shard's subtree past a lookup's reach, then find the sealed
    /// state in the running archive and once reopened.
    fn assert_found_after_many_changes(&self) {
        let crdt = &self.archive.hypergraph;
        for change in 0..=LOOKBACK {
            write(crdt, self.app, 0, 100 + change, 10 + change);
        }
        for (which, crdt) in [("running", crdt), ("reopened", &reopened(&self.db))] {
            assert!(
                crdt.resolve_root(&self.shard.origin, 0, self.roots[0])
                    .is_some(),
                "{which}: the drained sealed state is not found"
            );
        }
    }
}

/// A seal that closes a session on frames the archive has not applied is
/// indexed once a later frame of the shard brought them, restarts included.
#[test]
fn a_drained_seal_is_indexed_once_its_frame_is_applied() {
    let mut drained = Drained::new([0x35; 32], Split::renewed);
    drained.complete(SEAL_FRAME, &drained.seal);
    drained.restart_and_apply();
    drained.complete(SEAL_FRAME + 1, &GlobalFrame::default());
    drained.assert_found_after_many_changes();
}

/// The same where the archive adopted a reconciled head past the GLOBAL frame
/// that carried the seal, so it never executed that frame.
#[test]
fn a_drained_seal_in_a_frame_a_reconcile_passed_over_is_indexed() {
    let mut drained = Drained::new([0x36; 32], Split::renewed);
    let clock = quil_store::testing::InMemoryClockStore::new();
    clock.seed_frame(drained.seal.clone());
    drained.archive.clock_store = Arc::new(clock);
    let head = SEAL_FRAME + 1;
    assert_eq!(
        drained
            .archive
            .adopt_reconciled_head(head, [&[]; 4])
            .unwrap(),
        ReconciledHead::Adopted { from: 0, to: head }
    );
    drained.restart_and_apply();
    drained.complete(head + 1, &GlobalFrame::default());
    drained.assert_found_after_many_changes();
}

impl Drained {
    /// The seals recorded as not applied yet.
    fn owed(&self) -> Vec<SealedShard> {
        self.archive
            .hypergraph
            .owed_sealed_shards(&quil_store::encoding::owed_sealed_shards_key())
            .unwrap()
            .expect("a record that decodes")
    }
}

/// A recorded seal leaves the record with the write that indexes it, and is
/// not recorded again when its frame completes again.
#[test]
fn a_met_seal_leaves_the_record() {
    let mut drained = Drained::new([0x37; 32], Split::renewed);
    let log = super::tests::logged(|| {
        drained.complete(SEAL_FRAME, &drained.seal);
        drained.complete(SEAL_FRAME, &drained.seal);
    });
    assert!(log.contains("a sealed shard's state is awaited"), "{log}");
    assert!(!log.contains("WARN"), "a drained seal is normal: {log}");
    let owed = drained.owed();
    assert_eq!(owed.len(), 1, "one per seal");
    assert_eq!(
        (owed[0].sealed_frame, owed[0].recorded_at, owed[0].roots),
        (SEALED_AT, SEAL_FRAME, drained.roots)
    );
    drained.restart_and_apply();
    drained.complete(SEAL_FRAME + 1, &GlobalFrame::default());
    assert_eq!(drained.owed(), [], "met");
    let origin = &drained.shard.origin;
    assert!(entry(&drained.archive, origin, &drained.roots[0]).is_some());
    drained.complete(SEAL_FRAME, &drained.seal);
    assert_eq!(drained.owed(), [], "met before");
}

/// Where the sealed session's successors cover other shards, the wait for its
/// state ends after one epoch, with a warning.
#[test]
fn a_wait_for_a_sealed_state_ends_at_the_bound() {
    let drained = Drained::new([0x38; 32], Split::scheduled);
    drained.complete(SEAL_FRAME, &drained.seal);
    let bound = SEAL_FRAME + quil_types::consensus::epoch_length_frames();
    drained.complete(bound - 1, &GlobalFrame::default());
    assert_eq!(drained.owed().len(), 1, "ended early");
    let log = super::tests::logged(|| drained.complete(bound, &GlobalFrame::default()));
    assert_eq!(drained.owed(), [], "never ended");
    assert!(
        log.contains("WARN") && log.contains("no longer waits for a sealed shard's state"),
        "{log}"
    );
}

/// The wait ends as well where the archive settled no frame at the bound, at
/// the next one it settles.
#[test]
fn a_wait_ends_at_the_first_frame_settled_past_the_bound() {
    let drained = Drained::new([0x46; 32], Split::scheduled);
    drained.complete(SEAL_FRAME, &drained.seal);
    let bound = SEAL_FRAME + quil_types::consensus::epoch_length_frames();
    drained.complete(bound - 1, &GlobalFrame::default());
    let log = super::tests::logged(|| drained.complete(bound + 1, &GlobalFrame::default()));
    assert_eq!(drained.owed(), [], "the wait skipped its end");
    assert_eq!(
        lines_with(&log, "no longer waits for a sealed shard's state"),
        1,
        "{log}"
    );
}

/// Where the session's successor covers the same shard, the wait is reported
/// at the bound, and lasts.
#[test]
fn a_drained_seal_of_a_renewed_session_is_reported_overdue_and_kept() {
    let drained = Drained::new([0x39; 32], Split::renewed);
    drained.complete(SEAL_FRAME, &drained.seal);
    let bound = SEAL_FRAME + quil_types::consensus::epoch_length_frames();
    let log = super::tests::logged(|| drained.complete(bound, &GlobalFrame::default()));
    assert!(
        log.contains("WARN") && log.contains("a sealed shard's state is overdue"),
        "not reported: {log}"
    );
    assert_eq!(drained.owed().len(), 1, "kept");
}

/// The record is bounded: past the bound the oldest seals leave it.
#[test]
fn the_record_drops_its_oldest_seals_past_its_bound() {
    let drained = Drained::new([0x3a; 32], Split::renewed);
    drained.complete(SEAL_FRAME, &drained.seal);
    let first = drained.owed().remove(0);
    let more = |shards: std::ops::RangeInclusive<u8>| {
        let numbered = shards.flat_map(|shard| (0..=255u8).map(move |low| [shard, low]));
        let more = numbered.map(|number| SealedShard {
            filter: [[0x3b; 32].as_slice(), &number, &[0]].concat(),
            ..first.clone()
        });
        let more = more.collect();
        super::tests::logged(|| settle(&drained.archive, SEAL_FRAME + 1, more))
    };
    let log = more(1..=4);
    let owed = drained.owed();
    assert_eq!(owed.len(), 1024, "past the bound");
    assert!(!owed.contains(&first), "the oldest");
    let dropped = |log: &str| {
        let line = log.lines().find(|line| line.contains("too many sealed"));
        line.unwrap_or_else(|| panic!("not reported: {log}"))
            .to_string()
    };
    let line = dropped(&log);
    let filter = hex::encode(&first.filter);
    assert!(
        line.contains("dropped=1 ") && line.contains(&format!("filters={filter} bound=")),
        "the dropped shard is not named: {line}"
    );
    let line = dropped(&more(5..=5));
    let named = line.matches(&hex::encode([0x3b; 32])).count();
    assert!(line.contains("dropped=256 "), "{line}");
    assert!(
        named == 4 && line.contains(" and 252 more"),
        "names not bounded: {line}"
    );
}

/// The state of half of `app` in `crdt`, as sealed at [`SEALED_AT`] and carried
/// by GLOBAL frame [`SEAL_FRAME`].
pub(super) fn sealed_half(crdt: &HypergraphCrdt, app: [u8; 32]) -> SealedShard {
    write(crdt, app, 0, 1, 1);
    let filter = [app.as_slice(), &[0, 1, 0]].concat();
    SealedShard {
        generation: 1,
        sealed_frame: SEALED_AT,
        recorded_at: SEAL_FRAME,
        roots: shard_roots(crdt, &filter),
        filter,
    }
}

/// `shard`'s cursor holds bytes that are no frame number.
pub(super) fn unreadable_cursor(db: &quil_store::RocksDb, shard: &SealedShard) {
    let cursor = quil_store::encoding::consensus_materialized_cursor_key(&shard.filter);
    db.inner().put(cursor, b"cut").unwrap();
}

/// `shard`'s cursor holds its sealed frame again.
fn readable_cursor(db: &quil_store::RocksDb, crdt: &HypergraphCrdt, shard: &SealedShard) {
    let cursor = quil_store::encoding::consensus_materialized_cursor_key(&shard.filter);
    db.inner().delete(cursor).unwrap();
    applied(crdt, &shard.filter, SEALED_AT);
}

/// How many of `log`'s lines hold `text`.
fn lines_with(log: &str, text: &str) -> usize {
    log.lines().filter(|line| line.contains(text)).count()
}

/// The seals `archive` has recorded.
fn recorded(archive: &FrameMaterializer) -> Vec<SealedShard> {
    let key = quil_store::encoding::owed_sealed_shards_key();
    let recorded = archive.hypergraph.owed_sealed_shards(&key).unwrap();
    recorded.expect("a record that decodes")
}

const UNREAD: &str = "sealed shard states could not be read";

/// A record that does not decode is reported and removed by the first GLOBAL
/// frame that settles it, not by each frame that reads it.
#[test]
fn a_malformed_record_is_removed_and_reported_once() {
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let archive = archive(&db);
    let key = quil_store::encoding::owed_sealed_shards_key();
    db.inner().put(&key, b"cut").unwrap();
    let log = super::tests::logged(|| {
        for frame in 1..=2 {
            crate::sealed_shards::settle_applied(&archive.hypergraph, &[1; 35], frame).unwrap();
        }
        for frame in SEAL_FRAME..SEAL_FRAME + 3 {
            archive
                .complete_frame(frame, Some(&GlobalFrame::default()), None, || Ok(()))
                .unwrap();
        }
    });
    assert_eq!(db.inner().get(&key).unwrap(), None, "the record stays");
    assert_eq!(lines_with(&log, "malformed"), 1, "not reported once: {log}");
}

/// A recorded seal whose shard's cursor cannot be read stays recorded, warned
/// of at first and then once per epoch, while the others are indexed. It is
/// indexed once it can be read.
#[test]
fn an_unreadable_seal_stays_recorded_and_the_others_are_indexed() {
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let archive = archive(&db);
    let crdt = &archive.hypergraph;
    let [bad, good, late] = [0x3c, 0x3d, 0x3e].map(|app| sealed_half(crdt, [app; 32]));
    for shard in [&good, &late] {
        applied(crdt, &shard.filter, SEALED_AT);
    }
    unreadable_cursor(&db, &bad);
    let key = quil_store::encoding::owed_sealed_shards_key();
    crdt.settle_sealed_shards(&key, 8, &[bad.clone(), good.clone()], &[], &[])
        .unwrap();
    let settle = |frame, sealed| super::tests::logged(|| settle(&archive, frame, sealed));
    let owed = || crdt.owed_sealed_shards(&key).unwrap().unwrap();

    let log = settle(SEAL_FRAME + 1, vec![late.clone()]);
    for shard in [&good, &late] {
        assert!(
            entry(&archive, &shard.filter, &shard.roots[0]).is_some(),
            "one unreadable seal kept another from its index"
        );
    }
    assert_eq!(owed(), std::slice::from_ref(&bad));
    let warned = log.lines().find(|line| line.contains(UNREAD));
    let warned = warned.unwrap_or_else(|| panic!("not reported: {log}"));
    assert!(
        warned.contains(&hex::encode(&bad.filter)) && warned.contains("malformed materialized"),
        "names neither shard nor error: {warned}"
    );
    let epoch = quil_types::consensus::epoch_length_frames();
    let quiet = settle(SEAL_FRAME + 2, Vec::new());
    assert_eq!(lines_with(&quiet, UNREAD), 0, "each frame: {quiet}");
    let again = settle(epoch, Vec::new()) + &settle(epoch + 1, Vec::new());
    assert_eq!(lines_with(&again, UNREAD), 1, "once per epoch: {again}");

    readable_cursor(&db, crdt, &bad);
    // The third try failed at `epoch`: the next is four frames later.
    settle(epoch + 4, Vec::new());
    assert_eq!(owed(), []);
    assert!(entry(&archive, &bad.filter, &bad.roots[0]).is_some());
}

/// A seal that stays unreadable is tried at growing intervals and given up
/// after an epoch, with a warning: it no longer holds a place in the record.
#[test]
fn an_unreadable_seal_is_tried_at_intervals_and_given_up_after_an_epoch() {
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let archive = archive(&db);
    let crdt = &archive.hypergraph;
    let bad = sealed_half(crdt, [0x47; 32]);
    unreadable_cursor(&db, &bad);
    let settle = |frame, sealed| super::tests::logged(|| settle(&archive, frame, sealed));
    let key = quil_store::encoding::owed_sealed_shards_key();
    let owed = || crdt.owed_sealed_shards(&key).unwrap().unwrap();
    const GIVEN_UP: &str = "gives up a sealed shard's state it could not read";

    settle(SEAL_FRAME, vec![bad.clone()]);
    let end = SEAL_FRAME + quil_types::consensus::epoch_length_frames();
    for frame in SEAL_FRAME + 1..end {
        let log = settle(frame, Vec::new());
        assert_eq!(lines_with(&log, GIVEN_UP), 0, "early, at {frame}: {log}");
    }
    assert_eq!(owed(), std::slice::from_ref(&bad), "ended early");

    let mut given_up = Vec::new();
    for frame in end..end + 64 {
        let log = settle(frame, Vec::new());
        if lines_with(&log, GIVEN_UP) > 0 {
            assert!(log.contains(&hex::encode(&bad.filter)), "{log}");
            given_up.push(frame);
        }
    }
    assert_eq!(given_up.len(), 1, "never given up, or not once");
    assert!(given_up[0] > end, "tried at every frame: {given_up:?}");
    assert_eq!(owed(), []);
}

/// GLOBAL frames that jump an epoch give no tries in between: a seal that
/// failed once before is given up only after spaced tries past the jump.
#[test]
fn a_jump_of_an_epoch_does_not_give_up_an_unreadable_seal() {
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let archive = archive(&db);
    let bad = sealed_half(&archive.hypergraph, [0x4b; 32]);
    unreadable_cursor(&db, &bad);
    settle(&archive, SEAL_FRAME, vec![bad.clone()]);
    let jumped = SEAL_FRAME + quil_types::consensus::epoch_length_frames() + 1;
    // The second try, then five more at intervals of 2, 4, 8, 16 and 32.
    let last = jumped + 62;
    for frame in jumped..last {
        settle(&archive, frame, Vec::new());
        assert_eq!(
            recorded(&archive),
            std::slice::from_ref(&bad),
            "given up at {frame}, {} frames past the jump",
            frame - jumped
        );
    }
    settle(&archive, last, Vec::new());
    assert_eq!(recorded(&archive), [], "never given up");
}

/// A seal the last GLOBAL frame could not read is indexed by the shard frame
/// applied next: the shard can change past a lookup's reach before another
/// GLOBAL frame.
#[test]
fn an_applied_shard_frame_indexes_a_seal_that_could_not_be_read() {
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let archive = archive(&db);
    let crdt = &archive.hypergraph;
    let shard = sealed_half(crdt, [0x4c; 32]);
    unreadable_cursor(&db, &shard);
    settle(&archive, SEAL_FRAME, vec![shard.clone()]);
    assert_eq!(recorded(&archive), std::slice::from_ref(&shard));

    readable_cursor(&db, crdt, &shard);
    crate::sealed_shards::settle_applied(crdt, &shard.filter, SEALED_AT).unwrap();
    assert!(
        entry(&archive, &shard.filter, &shard.roots[0]).is_some(),
        "left to the next GLOBAL frame"
    );
    assert_eq!(recorded(&archive), []);
}

/// A sealed state this archive did not hold is indexed when a sync brought it
/// before GLOBAL frames carry the seal again.
#[test]
fn a_sealed_state_a_sync_brought_is_indexed_when_carried_again() {
    let app = [0x4d; 32];
    let source_db = quil_store::RocksDb::open_in_memory().unwrap();
    let source = archive(&source_db).hypergraph;
    let shard = sealed_half(&source, app);
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let archive = archive(&db);
    let crdt = &archive.hypergraph;
    applied(crdt, &shard.filter, SEALED_AT);
    settle(&archive, SEAL_FRAME, vec![shard.clone()]);
    assert_eq!(entry(&archive, &shard.filter, &shard.roots[0]), None);

    let (version, _) = source.serve_forest_head(&app, 0).unwrap();
    let forest =
        quil_forest::Forest::with_namespace(source_db.inner(), quil_store::FOREST_NAMESPACE);
    let reader = forest.shard_phase_reader(&app, quil_forest::PHASES[0]);
    let mut plan = crdt
        .prepare_phase_sync(&reader, version, &app, 0, &[], None, None)
        .unwrap();
    crdt.apply_sync_chunk(&mut plan, &[1u64.to_be_bytes().to_vec()])
        .unwrap();
    crdt.finish_phase_sync(&plan).unwrap();
    assert_eq!(shard_roots(crdt, &shard.filter)[0], shard.roots[0]);

    settle(&archive, SEAL_FRAME + 1, vec![shard.clone()]);
    assert!(
        entry(&archive, &shard.filter, &shard.roots[0]).is_some(),
        "still taken for missing"
    );
}

/// Two archives of one process settle the same seals: what one lacks or cannot
/// read does not keep the other from its index.
#[test]
fn what_one_archive_misses_does_not_bind_another() {
    let dbs = [(); 2].map(|()| quil_store::RocksDb::open_in_memory().unwrap());
    let [lacking, holding] = [&dbs[0], &dbs[1]].map(archive);
    let [missed, unread] =
        [[0x4e; 32], [0x4f; 32]].map(|app| sealed_half(&holding.hypergraph, app));
    applied(&lacking.hypergraph, &missed.filter, SEALED_AT);
    unreadable_cursor(&dbs[0], &unread);
    // The other archive awaits the second seal.
    settle(&holding, SEAL_FRAME, vec![unread.clone()]);
    let both = vec![missed.clone(), unread.clone()];
    settle(&lacking, SEAL_FRAME, both);
    // Its second try: the next is two frames later.
    settle(&lacking, SEAL_FRAME + 1, Vec::new());

    for shard in [&missed, &unread] {
        applied(&holding.hypergraph, &shard.filter, SEALED_AT);
    }
    settle(&holding, SEAL_FRAME + 2, vec![missed.clone()]);
    for (which, shard) in [("missed", &missed), ("unread", &unread)] {
        assert!(
            entry(&holding, &shard.filter, &shard.roots[0]).is_some(),
            "{which} by the other archive"
        );
    }
}

/// A seal GLOBAL frames carry again is not searched for again, whether this
/// archive holds its state or not, nor one a frame carries twice.
#[test]
fn a_seal_carried_again_is_not_searched_for_again() {
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let archive = archive(&db);
    let crdt = &archive.hypergraph;
    let mut body = GlobalFrame::default();
    // The second seal names a root this archive does not hold.
    let [held, _] = [([0x48; 32], None), ([0x49; 32], Some([0x4a; 32]))].map(|(app, other)| {
        write(crdt, app, 0, 1, 1);
        let shard = Split::renewed(crdt, app);
        let mut roots = shard_roots(crdt, &shard.origin);
        roots[0] = other.unwrap_or(roots[0]);
        let submission = shard.seal(roots);
        accept(crdt, &submission);
        applied(crdt, &shard.origin, SEALED_AT);
        for _ in 0..2 {
            body.requests.extend(carrying(&submission).requests);
        }
        (shard.origin, roots[0])
    });
    let searches = |frame| {
        let before = crdt.shard_root_searches();
        archive
            .complete_frame(frame, Some(&body), None, || Ok(()))
            .unwrap();
        crdt.shard_root_searches() - before
    };
    assert_eq!(searches(SEAL_FRAME), 2, "one search per seal");
    assert!(entry(&archive, &held.0, &held.1).is_some());
    assert_eq!(searches(SEAL_FRAME + 1), 0, "searched for again");
}

/// A seal this GLOBAL frame carried is recorded, to be tried again, also when
/// its shard's cursor cannot be read.
#[test]
fn a_new_seal_with_an_unreadable_cursor_is_recorded() {
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let archive = archive(&db);
    let bad = sealed_half(&archive.hypergraph, [0x3f; 32]);
    unreadable_cursor(&db, &bad);
    settle(&archive, SEAL_FRAME, vec![bad.clone()]);
    let key = quil_store::encoding::owed_sealed_shards_key();
    let owed = archive.hypergraph.owed_sealed_shards(&key).unwrap();
    assert_eq!(owed, Some(vec![bad]), "lost");
}

/// A carried seal whose GLOBAL record cannot be read is reported, and the
/// frame's other seals are indexed.
#[test]
fn a_carried_seal_without_a_readable_record_leaves_the_others_indexed() {
    use quil_execution::global_schema::GLOBAL_INTRINSIC_ADDRESS;
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let archive = archive(&db);
    let crdt = &archive.hypergraph;
    let mut body = GlobalFrame::default();
    let [bad, good] = [[0x44; 32], [0x45; 32]].map(|app| {
        write(crdt, app, 0, 1, 1);
        let shard = Split::renewed(crdt, app);
        let submission = shard.seal(shard_roots(crdt, &shard.origin));
        accept(crdt, &submission);
        applied(crdt, &shard.origin, SEALED_AT);
        body.requests.extend(carrying(&submission).requests);
        (shard.origin, submission.seal)
    });
    // The record's vertex, without the record in it.
    let mut address = Sha256::new();
    address.update(b"quil/global/app-handoff/v1/");
    let key = [bad.1.request, bad.1.session].concat();
    for part in [b"seal".as_slice(), &key] {
        address.update((part.len() as u32).to_be_bytes());
        address.update(part);
    }
    let mut tree = quil_tries::VectorCommitmentTree::new();
    tree.insert(&[1], b"cut", &[], &3.into()).unwrap();
    let state = HypergraphState::new(crdt.clone());
    state
        .set(
            &GLOBAL_INTRINSIC_ADDRESS,
            &address.finalize(),
            &quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap(),
            SEAL_FRAME,
            quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap(),
        )
        .unwrap();
    commit(crdt, &state, SEAL_FRAME);

    let log = super::tests::logged(|| {
        archive
            .complete_frame(SEAL_FRAME, Some(&body), None, || Ok(()))
            .unwrap();
    });
    let root = &good.1.checkpoint.state_roots[0];
    assert!(entry(&archive, &good.0, root).is_some(), "lost: {log}");
    let warned = log
        .lines()
        .find(|line| line.contains("seals this GLOBAL frame carried could not be read"));
    assert!(
        warned.is_some_and(|line| line.contains(&hex::encode(bad.1.session))),
        "not reported: {log}"
    );
}

/// The settling write keeps an applied seal recorded when its application's
/// tree cannot be read, and indexes the others.
#[test]
fn a_seal_over_an_unreadable_tree_stays_recorded_and_the_others_are_indexed() {
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let archive = archive(&db);
    let crdt = &archive.hypergraph;
    let [bad, good] = [0x40, 0x41].map(|app| sealed_half(crdt, [app; 32]));
    for shard in [&bad, &good] {
        applied(crdt, &shard.filter, SEALED_AT);
    }
    let tree = |key: &[u8]| {
        key.starts_with(quil_store::FOREST_NAMESPACE)
            && key
                .windows(32)
                .any(|part| part == bad.filter[..32].as_ref())
    };
    let nodes: Vec<_> = db
        .inner()
        .iterator(rocksdb::IteratorMode::Start)
        .map(|row| row.unwrap().0)
        .filter(|key| tree(key))
        .collect();
    assert!(!nodes.is_empty());
    for node in nodes {
        db.inner().put(node, [0xff]).unwrap();
    }
    let log =
        super::tests::logged(|| settle(&archive, SEAL_FRAME, vec![bad.clone(), good.clone()]));
    let key = quil_store::encoding::owed_sealed_shards_key();
    assert_eq!(
        crdt.owed_sealed_shards(&key).unwrap(),
        Some(vec![bad.clone()]),
        "lost"
    );
    assert!(entry(&archive, &good.filter, &good.roots[0]).is_some());
    let warned = log.lines().find(|line| line.contains(UNREAD));
    assert!(
        warned.is_some_and(|line| line.contains(&hex::encode(&bad.filter))),
        "{log}"
    );
}
