//! An archive serves the shard frame GLOBAL sequenced, not the one a fence
//! discarded. One GLOBAL frame can end a shard's session and carry that
//! session's next header: archives execute and store the frame, GLOBAL discards
//! it, and the successor session makes the number again. The rig is
//! `fh_r1_tests`' archive, on the hypergraph's base domain so that frames can
//! carry real signed writes.

use std::sync::Arc;

use quil_cw_consensus::{app_cert::wrap_cert_for_header, handoff::Session};
use quil_engine::{
    archive_ingest::{lock_ingest, ArchiveAppShardIngest},
    global_finalization::{FinalizationStep, GlobalFinalizationPipeline},
};
use quil_execution::{
    global_intrinsic::handoff,
    hypergraph_intrinsic::{self, confidential, HypergraphConfigResolver},
    hypergraph_state::HypergraphState,
};
use quil_types::{
    crypto::Signer as _,
    proto::{
        global::{
            message_request::Request, AppShardFrame, FrameHeader, GlobalFrame, MessageBundle,
            MessageRequest,
        },
        hypergraph::VertexAdd,
        keys::Bls48581AggregateSignature,
    },
    store::ClockStore as _,
};

use super::fh_r1_tests::{global_output, sign_finalization, single, Rig, StubFrameProver};
use crate::util::log_capture::Capture;

/// Shard frames anchored from this GLOBAL frame must vote in bounds. Frames
/// anchored before it vote zero here, so a write in them needs no payment.
const BOUND: u64 = 4;
/// The anchors of an ordinary frame and of one voting out of bounds.
const FREE: u64 = 3;
const BOUNDED: u64 = BOUND;
/// The addresses the discarded and the sequenced frame write.
const DISCARDED: u8 = 0xa1;
const SEQUENCED: u8 = 0xb2;

#[derive(Clone)]
struct WriteKey(Vec<u8>);
impl HypergraphConfigResolver for WriteKey {
    fn for_execution_context(
        &self,
        _: Arc<quil_hypergraph::HypergraphCrdt>,
    ) -> quil_types::error::Result<Arc<dyn HypergraphConfigResolver>> {
        Ok(Arc::new(self.clone()))
    }
    fn write_public_key(&self, _: &[u8]) -> Option<Vec<u8>> {
        Some(self.0.clone())
    }
}

/// Run `test` where every thread it uses, the header checks' pool included,
/// has the fee vote bound at [`BOUND`].
fn with_settings(test: impl FnOnce() + Send) {
    rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .start_handler(|_| {
            quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(Some(BOUND));
        })
        .build()
        .unwrap()
        .install(test);
}

/// An archive and its pipeline past [`BOUNDED`]: GLOBAL frame 4 executed the
/// shard's frame 1.
struct Shard {
    rig: Rig,
    /// The bodies the archive's ingest asks the network for.
    asks: tokio::sync::mpsc::Receiver<(Vec<u8>, u64)>,
    pipeline: GlobalFinalizationPipeline,
    tip: GlobalFrame,
    first: FrameHeader,
}

fn rig(signer: &quil_crypto::FalconSigner) -> Rig {
    Rig::resolving(
        hypergraph_intrinsic::hypergraph_base_domain().to_vec(),
        Arc::new(WriteKey(signer.public_key().to_vec())),
    )
}

impl Shard {
    fn new(rig: Rig, first: Option<FrameHeader>) -> Self {
        let asks = start_ingest(&rig);
        let pipeline = rig.pipeline();
        let parent = rig.publish_through(&pipeline, 3);
        let first = first.unwrap_or_else(|| {
            make(&rig, &rig.session, 1, FREE, None, &[], &[])
                .header
                .unwrap()
        });
        rig.admit_body(&first);
        let mut shard = Self {
            rig,
            asks,
            pipeline,
            tip: parent,
            first: first.clone(),
        };
        assert_eq!(
            shard.publish(&[&first]),
            (1, 0),
            "SETUP: GLOBAL executes the shard's first frame"
        );
        assert_eq!(shard.rig.height(), 1);
        shard
    }

    /// Publish the next GLOBAL frame carrying `headers`: how many of them it
    /// processed and skipped. One refused at execution, as a frame past its
    /// session's fence is, counts as processed: only its writes roll back.
    fn publish(&mut self, headers: &[&FrameHeader]) -> (usize, usize) {
        let requests = headers.iter().map(|&header| single(header.clone()));
        let input = self.rig.next_frame(&self.tip, requests.collect());
        let number = input.header.as_ref().unwrap().frame_number;
        assert!(self.pipeline.offer(input.clone()));
        self.tip = input;
        for _ in 0..8 {
            match self.pipeline.step(number) {
                FinalizationStep::Published { result, .. } => {
                    return (result.processed, result.skipped)
                }
                FinalizationStep::Retry(_) => {}
                _ => panic!("GLOBAL frame {number} neither published nor retried"),
            }
        }
        panic!("GLOBAL frame {number} never published: a body it needs is not held");
    }

    /// The shard's session at its head.
    fn head(&self) -> Session {
        let state = HypergraphState::new(self.rig.crdt.clone());
        handoff::head(&state, &self.rig.session.filter)
            .unwrap()
            .unwrap()
    }

    fn holds(&self, address: u8) -> bool {
        self.rig
            .crdt
            .get_vertex_data(&quil_hypergraph::addressing::Location {
                app_address: self.rig.session.filter.as_slice().try_into().unwrap(),
                data_address: [address; 32],
            })
            .is_some()
    }

    /// The application's state roots, one per phase.
    fn roots(&self) -> Vec<[u8; 32]> {
        (0..4)
            .map(|phase| {
                self.rig
                    .crdt
                    .current_forest_phase_root(&self.rig.session.filter, phase)
                    .unwrap()
            })
            .collect()
    }

    /// The copy of frame `number` this archive serves.
    fn served(&self, number: u64) -> AppShardFrame {
        self.rig
            .clock
            .get_shard_clock_frame(&self.rig.session.filter, number, false)
            .unwrap()
    }

    /// The process starts again: nothing but the stores is left.
    fn restart(&mut self) {
        self.asks = start_ingest(&self.rig);
    }

    /// Give the archive `frames`' bodies and publish one GLOBAL frame for each
    /// of their headers.
    fn execute(&mut self, frames: &[&AppShardFrame]) {
        for &frame in frames {
            self.rig.admit_frame(frame.clone());
            assert_eq!(
                self.publish(&[frame.header.as_ref().unwrap()]),
                (1, 0),
                "SETUP: GLOBAL executes the frame"
            );
        }
    }

    /// The numbers of the bodies the ingest asks for in its next pass.
    fn asked(&mut self) -> Vec<u64> {
        lock_ingest(self.rig.ingest.get().unwrap()).retry_pending();
        std::iter::from_fn(|| self.asks.try_recv().ok())
            .map(|(_, number)| number)
            .collect()
    }

    /// Replay the shard's frame after this node's last from `source` alone, as
    /// a member does: its validator checks the copy `source` serves, then the
    /// frame executes.
    fn replay_next_from(&mut self, source: &Shard) -> Result<(), String> {
        let frame = source.served(self.rig.height() + 1);
        let validator = lock_ingest(self.rig.ingest.get().unwrap()).validator();
        match validator.validate_certified_without_storage(&frame) {
            Ok(true) => {}
            Ok(false) => return Err("certificate rejected".into()),
            Err(error) => return Err(error.to_string()),
        }
        self.execute(&[&frame]);
        Ok(())
    }
}

/// A new ingest over `rig`'s stores in place of the one it runs, and what it
/// asks the network for.
fn start_ingest(rig: &Rig) -> tokio::sync::mpsc::Receiver<(Vec<u8>, u64)> {
    let (sender, asks) = tokio::sync::mpsc::channel(16);
    *lock_ingest(rig.ingest.get().unwrap()) = ArchiveAppShardIngest::new(
        rig.registry.clone(),
        Arc::new(quil_crypto::FalconKeyConstructor),
        Arc::new(StubFrameProver),
        rig.manager.clone(),
        Arc::new(quil_tries::ShaInclusionProver),
        rig.crdt.clone(),
        rig.clock.clone(),
    )
    .sequenced()
    .with_prefetch(sender);
    asks
}

/// A signed write at `address` of the shard, with no settlement claim.
fn write(signer: &quil_crypto::FalconSigner, address: u8) -> MessageBundle {
    let domain = hypergraph_intrinsic::hypergraph_base_domain();
    let field = confidential::ConfidentialField {
        commitment: [address; 32],
        kem_ct: vec![0; confidential::KEM_CT_LEN],
        nonce: [0; confidential::NONCE_LEN],
        aead_ct: vec![0; confidential::SALT_LEN + confidential::TAG_LEN],
    };
    let chunks = vec![confidential::encode(&field)];
    let data_address = vec![address; 32];
    let mut signed = hypergraph_intrinsic::vertex_add_domain_separator(&domain).unwrap();
    signed.extend(
        hypergraph_intrinsic::vertex_add_signing_message(&domain, &data_address, &chunks).unwrap(),
    );
    MessageBundle {
        requests: vec![MessageRequest {
            request: Some(Request::VertexAdd(VertexAdd {
                domain: domain.to_vec(),
                data_address,
                data: hypergraph_intrinsic::pack_vertex_add_proof_chunks(&chunks).unwrap(),
                signature: signer.sign_with_domain(&signed, &[]).unwrap(),
            })),
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn identity(header: &FrameHeader) -> Vec<u8> {
    quil_crypto::poseidon::hash_bytes_to_32(&header.output)
        .unwrap()
        .to_vec()
}

/// The root `quil_engine` commits a frame's requests to on a forest store.
fn requests_root(rig: &Rig, number: u64, requests: &[MessageBundle]) -> Vec<u8> {
    use sha3::{Digest as _, Sha3_256};
    if requests.is_empty() {
        return vec![0; 32];
    }
    let leaves: Vec<(Vec<u8>, Vec<u8>)> = requests
        .iter()
        .enumerate()
        .map(|(index, bundle)| {
            let payload =
                quil_engine::consensus_wire::app_bundle_to_canonical_bytes(bundle).unwrap();
            let mut keyed = (index as u64).to_be_bytes().to_vec();
            keyed.extend_from_slice(&payload);
            let locked = rig
                .manager
                .lock(number, &rig.session.filter, &payload)
                .unwrap_or_default();
            (
                Sha3_256::digest(&keyed).to_vec(),
                locked.into_iter().flatten().collect(),
            )
        })
        .collect();
    let _ = rig.manager.unlock();
    quil_forest::commit(&quil_forest::MemTreeStore::default(), 0, leaves)
        .unwrap()
        .0
        .to_vec()
}

/// Frame `number` of `session` voting zero at GLOBAL frame `anchor`, over
/// `parent` (the session's genesis for its first frame), as its committee
/// certified it.
fn make(
    rig: &Rig,
    session: &Session,
    number: u64,
    anchor: u64,
    parent: Option<&FrameHeader>,
    requests: &[MessageBundle],
    accumulator: &[u8],
) -> AppShardFrame {
    let view = 5 + number;
    let mut header = FrameHeader {
        address: session.filter.clone(),
        frame_number: number,
        rank: view,
        difficulty: 50_000,
        timestamp: 1_700_000_000_000,
        global_frame_number: anchor,
        parent_selector: parent.map_or_else(|| session.genesis.to_vec(), identity),
        requests_root: requests_root(rig, number, requests),
        state_roots: vec![vec![0; 32]; 4],
        accumulator: accumulator.to_vec(),
        ..Default::default()
    };
    header.output = quil_crypto::porep::deterministic_app_frame_output(
        &header.parent_selector,
        &header.requests_root,
        &header.state_roots,
        &quil_crypto::porep::derive_storage_beacon(anchor, &global_output(anchor)),
        header.frame_number,
        header.rank,
        &header.prover,
        header.difficulty,
        header.fee_multiplier_vote,
        header.timestamp,
        &header.storage_attestation_root,
        0,
        &header.settlements,
        &header.accumulator,
        &header.spends,
    );
    let certificate = sign_finalization(
        &session.namespace().unwrap(),
        session.generation,
        &rig.keys,
        3,
        view,
        if parent.is_some() { view - 1 } else { 0 },
        quil_crypto::poseidon::hash_bytes_to_32(&header.output).unwrap(),
    );
    header.public_key_signature_bls48581 = Some(Bls48581AggregateSignature {
        signature: wrap_cert_for_header(&certificate),
        ..Default::default()
    });
    AppShardFrame {
        header: Some(header),
        requests: requests.to_vec(),
        storage_attestation: None,
    }
}

/// Frame `number` of the shard's head session, over `parent`.
fn next(
    shard: &Shard,
    number: u64,
    parent: Option<&AppShardFrame>,
    requests: &[MessageBundle],
) -> AppShardFrame {
    let parent = parent.map(|frame| frame.header.as_ref().unwrap());
    make(
        &shard.rig,
        &shard.head(),
        number,
        FREE,
        parent,
        requests,
        &[],
    )
}

/// The header of the head session's frame `number` over `parent`, voting out
/// of bounds: GLOBAL fences the session for it.
fn evidence(shard: &Shard, number: u64, parent: &AppShardFrame) -> FrameHeader {
    let parent = parent.header.as_ref();
    make(&shard.rig, &shard.head(), number, BOUNDED, parent, &[], &[])
        .header
        .unwrap()
}

/// Have one GLOBAL frame fence the shard's session at frame 1 and carry the
/// session's `discarded` frames above it: the archive executes and serves them,
/// GLOBAL does not. Returns the evidence.
fn fence_below(archive: &mut Shard, discarded: &[&AppShardFrame]) -> FrameHeader {
    let last = *discarded.last().unwrap();
    let above = last.header.as_ref().unwrap().frame_number + 1;
    let evidence = evidence(archive, above, last);
    let mut headers = vec![&evidence];
    for &frame in discarded {
        archive.rig.admit_frame(frame.clone());
        headers.push(frame.header.as_ref().unwrap());
    }
    archive.publish(&headers);
    let successor = archive.head();
    assert_eq!(
        (successor.generation, successor.base_frame),
        (2, 1),
        "SETUP: the session is fenced at the executed frame 1"
    );
    for &frame in discarded {
        let number = frame.header.as_ref().unwrap().frame_number;
        assert_eq!(
            archive.served(number).header,
            frame.header,
            "SETUP: the archive serves the discarded frame"
        );
    }
    evidence
}

fn first_of(shard: &Shard) -> AppShardFrame {
    AppShardFrame {
        header: Some(shard.first.clone()),
        ..Default::default()
    }
}

fn assert_serves(archive: &Shard, frame: &AppShardFrame, what: &str) {
    let served = archive.served(frame.header.as_ref().unwrap().frame_number);
    assert_eq!(served.header, frame.header, "{what}");
    assert_eq!(served.requests, frame.requests, "{what}");
}

/// What a leader, and a voter, count as held for `frame`'s header.
fn counted(archive: &Shard, frame: &AppShardFrame) -> (Option<u64>, Option<u64>) {
    let held = lock_ingest(archive.rig.ingest.get().unwrap()).held_bodies();
    let mut need =
        quil_engine::leader_provider::ShardBodyNeed::for_vote(frame.header.as_ref().unwrap());
    let voter = held.held_for_vote(&need);
    need.vote = false;
    (held.frames_held_for(&need), voter)
}

/// The devnet case (d5, 2026-12-19: a session fenced at 327 beside its header
/// of 328). GLOBAL goes on while no peer gives the body, this archive's vote
/// and proposals included, only the sequenced frame takes the discarded one's
/// place, and a late member whose only source is this archive replays past the
/// fence. The body arrives after the next frame executed, or before.
#[test]
fn a_late_member_replays_past_a_fence_from_an_archive_that_took_the_discarded_frame() {
    with_settings(|| {
        let signer = quil_crypto::FalconSigner::generate();
        for replaced_first in [false, true] {
            let mut archive = Shard::new(rig(&signer), None);
            let mut member = Shard::new(archive.rig.twin(), Some(archive.first.clone()));
            let discarded = next(&archive, 2, Some(&first_of(&archive)), &[]);
            let evidence = fence_below(&mut archive, &[&discarded]);
            assert_eq!(member.publish(&[&evidence]), (1, 0));

            let second = next(&archive, 2, None, &[]);
            let third = next(&archive, 3, Some(&second), &[]);
            assert_eq!(
                archive.publish(&[second.header.as_ref().unwrap()]),
                (1, 0),
                "SETUP: GLOBAL sequences the successor's frame 2"
            );
            let mut votes = vec![counted(&archive, &third)];
            archive.rig.admit_frame(third.clone());
            votes.push(counted(&archive, &third));
            if !replaced_first {
                archive.execute(&[&third]);
            }
            let asked = [archive.asked(), archive.asked()];
            archive.rig.admit_frame(discarded.clone());
            let kept = archive.served(2);
            archive.rig.admit_frame(second.clone());
            if replaced_first {
                votes.push(counted(&archive, &third));
                archive.execute(&[&third]);
            }

            for number in 2..=3 {
                if let Err(refused) = member.replay_next_from(&archive) {
                    panic!("LATE MEMBER: frame {number} from its only source refused: {refused}");
                }
            }
            assert_eq!(member.rig.height(), 3);
            assert_serves(&archive, &second, "the successor's frame 2");
            assert_eq!(
                asked,
                [vec![2], vec![]],
                "OWED BODY: asked for once, not at each pass"
            );
            assert_eq!(
                kept.header, discarded.header,
                "another body than the sequenced one is not stored in its place"
            );
            assert_eq!(
                votes,
                vec![(Some(1), Some(1)); votes.len()],
                "NEXT FRAME: leader and voter, by its header alone, with its body, and (replaced \
                 first: {replaced_first}) once the sequenced frame 2 is stored"
            );
        }
    });
}

/// Both frames write, each elsewhere: the archive serves the sequenced one, and
/// its application state, which GLOBAL rewards read and every other archive
/// holds too, keeps the discarded one's write. One warning says so.
#[test]
fn an_archive_replaces_a_discarded_frame_it_serves_but_not_the_state_it_made() {
    with_settings(|| {
        let logs = Capture::default();
        let _guard = logs.install();
        let signer = quil_crypto::FalconSigner::generate();
        let mut archive = Shard::new(rig(&signer), None);
        let writes = [write(&signer, DISCARDED)];
        let discarded = next(&archive, 2, Some(&first_of(&archive)), &writes);
        fence_below(&mut archive, &[&discarded]);
        let second = next(&archive, 2, None, &[write(&signer, SEQUENCED)]);
        assert_eq!(archive.publish(&[second.header.as_ref().unwrap()]), (1, 0));
        assert!(archive.holds(DISCARDED), "SETUP: the discarded write");
        let roots = archive.roots();
        archive.rig.admit_frame(second.clone());

        assert_serves(
            &archive,
            &second,
            "DIFFERING REQUESTS: the archive still serves the discarded frame",
        );
        assert_eq!(
            archive.roots(),
            roots,
            "APPLICATION STATE: replacing the copy changed it"
        );
        assert!(archive.holds(DISCARDED) && !archive.holds(SEQUENCED));
        let warned = logs.lines_with("archive executed a shard frame that GLOBAL then discarded");
        assert_eq!(warned.len(), 1, "ONE WARNING: {warned:?}");
        assert!(warned[0].contains("WARN"), "{warned:?}");
    });
}

/// The process stops while two discarded frames are stored and their bodies
/// owed. The next one finds the upper one in its stores at the shard's first
/// GLOBAL frame, and the lower one by the parent the upper one's replacement
/// names.
#[test]
fn a_restarted_archive_replaces_the_discarded_frames_it_stores() {
    with_settings(|| {
        let signer = quil_crypto::FalconSigner::generate();
        let mut archive = Shard::new(rig(&signer), None);
        let lower = next(&archive, 2, Some(&first_of(&archive)), &[]);
        let upper = next(&archive, 3, Some(&lower), &[]);
        fence_below(&mut archive, &[&lower, &upper]);
        let second = next(&archive, 2, None, &[]);
        let third = next(&archive, 3, Some(&second), &[]);
        let fourth = next(&archive, 4, Some(&third), &[]);
        let fifth = next(&archive, 5, Some(&fourth), &[]);
        for frame in [&second, &third] {
            let header = frame.header.as_ref().unwrap();
            assert_eq!(archive.publish(&[header]), (1, 0));
        }
        archive.execute(&[&fourth]);

        archive.restart();
        archive.execute(&[&fifth]);
        assert_eq!(
            archive.asked(),
            [3],
            "RESTART: the stored copy of frame 3 is not the sequenced one"
        );
        archive.rig.admit_frame(third.clone());
        assert_eq!(archive.asked(), [2], "RESTART: nor is the one below it");
        archive.rig.admit_frame(second.clone());
        for frame in [&second, &third, &fourth, &fifth] {
            assert_serves(&archive, frame, "RESTART: every frame is the sequenced one");
        }
        assert!(archive.asked().is_empty());
    });
}

/// The successor is fenced too, at the very frame the archive stores another
/// copy of: no frame names that one as its parent, only the checkpoint does.
#[test]
fn a_restarted_archive_replaces_a_discarded_frame_at_a_later_checkpoint() {
    with_settings(|| {
        let signer = quil_crypto::FalconSigner::generate();
        let mut archive = Shard::new(rig(&signer), None);
        let discarded = next(&archive, 2, Some(&first_of(&archive)), &[]);
        fence_below(&mut archive, &[&discarded]);
        let second = next(&archive, 2, None, &[]);
        assert_eq!(archive.publish(&[second.header.as_ref().unwrap()]), (1, 0));
        let fences = evidence(&archive, 3, &second);
        assert_eq!(archive.publish(&[&fences]), (1, 0));
        let third_session = archive.head();
        assert_eq!(
            (third_session.generation, third_session.base_frame),
            (3, 2),
            "SETUP: the successor is fenced at its frame 2"
        );
        let third = next(&archive, 3, None, &[]);
        let fourth = next(&archive, 4, Some(&third), &[]);
        archive.execute(&[&third]);

        archive.restart();
        archive.execute(&[&fourth]);
        assert_eq!(
            archive.asked(),
            [2],
            "CHECKPOINT: the stored copy of frame 2 is not the one the session closed at"
        );
        archive.rig.admit_frame(second.clone());
        assert_serves(&archive, &second, "CHECKPOINT: the frame it closed at");
    });
}

/// Frames no fence discarded, then a fence that discards none, then a restart:
/// the archive asks for nothing and serves what it executed.
#[test]
fn an_archive_replaces_nothing_where_no_frame_was_discarded() {
    with_settings(|| {
        let logs = Capture::default();
        let _guard = logs.install();
        let signer = quil_crypto::FalconSigner::generate();
        let mut archive = Shard::new(rig(&signer), None);
        let writes = [write(&signer, SEQUENCED)];
        let second = next(&archive, 2, Some(&first_of(&archive)), &writes);
        let third = next(&archive, 3, Some(&second), &[]);
        archive.execute(&[&second, &third]);
        assert!(
            archive.asked().is_empty(),
            "ORDINARY FRAMES: nothing to ask"
        );

        let fences = evidence(&archive, 4, &third);
        assert_eq!(archive.publish(&[&fences]), (1, 0));
        assert_eq!(archive.head().base_frame, 3, "SETUP: fenced at frame 3");
        let fourth = next(&archive, 4, None, &[]);
        let fifth = next(&archive, 5, Some(&fourth), &[]);
        archive.execute(&[&fourth]);
        assert!(archive.asked().is_empty(), "CLEAN FENCE: nothing to ask");
        archive.restart();
        archive.execute(&[&fifth]);
        assert!(archive.asked().is_empty(), "CLEAN RESTART: nothing to ask");

        for frame in [&second, &third, &fourth, &fifth] {
            assert_serves(&archive, frame, "the frame executed");
        }
        assert!(archive.holds(SEQUENCED));
        for line in ["archive stores another copy", "archive replaced its copy"] {
            assert!(logs.lines_with(line).is_empty(), "{line}");
        }
    });
}
