//! A GLOBAL frame its voters accepted at the byte limit executes, publishes
//! and is built on with the certificate it gains, and one byte more is
//! refused by voters and executors alike.
use super::*;
use crate::consensus_wire::{decode_global_frame, encode_global_frame};
use crate::global_finalization::{
    FinalizationStep, FinalizedFrameAnnouncer, GlobalFinalizationLimits, GlobalFinalizationPipeline,
};
use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
use std::time::Duration;

/// The bytes members vote on: `frame`'s canonical encoding, uncertified.
fn voted_bytes(frame: &GlobalFrame) -> Vec<u8> {
    let mut frame = frame.clone();
    frame.header.as_mut().unwrap().public_key_signature_bls48581 = None;
    encode_global_frame(&frame).unwrap()
}

/// The wire form of `frame` with `bundles` as its body, in the bytes its
/// leader chose for them.
fn sent(frame: &GlobalFrame, bundles: &[Vec<u8>]) -> Vec<u8> {
    let mut frame = frame.clone();
    frame.requests.clear();
    let mut bytes = voted_bytes(&frame);
    bytes.truncate(bytes.len() - 4);
    bytes.extend_from_slice(&(bundles.len() as u32).to_be_bytes());
    for bundle in bundles {
        bytes.extend_from_slice(&(bundle.len() as u32).to_be_bytes());
        bytes.extend_from_slice(bundle);
    }
    bytes
}

/// What voters read of `frame` and no executor's measure counts, since
/// neither its proof nor its certificate covers them: the prover, and the
/// lengths between its commitments.
fn uncovered(frame: &GlobalFrame) -> usize {
    let header = frame.header.as_ref().unwrap();
    header.prover.len() + 4 * header.global_commitments.len()
}

/// `rig`, its executor under these limits as `set` changes them.
fn bound(rig: &mut Rig, limits: GlobalParentLimits, set: impl FnOnce(&mut GlobalParentLimits)) {
    let mut limits = limits;
    set(&mut limits);
    rig.executor = Arc::new(
        GlobalParentExecutor::new(
            rig.source.clone(),
            rig.leader.clone(),
            0,
            0,
            rig.genesis,
            limits,
        )
        .with_trial_clock(Arc::new(|| Duration::ZERO)),
    );
}

fn small_limits() -> GlobalParentLimits {
    GlobalParentLimits {
        branch: limits(),
        ..GlobalParentLimits::default()
    }
}

/// A frame at `number` on `parent` carrying one token operation of 200 KB,
/// which execution refuses: a large body that changes no application state.
fn large_frame(rig: &Rig, number: u64, rank: u64, parent: Digest) -> GlobalFrame {
    loaded_frame(&rig.source, number, rank, parent, 1)
}

/// [`large_frame`] on the state of `source`, carrying `operations` of them.
fn loaded_frame(
    source: &FrameMaterializer,
    number: u64,
    rank: u64,
    parent: Digest,
    operations: usize,
) -> GlobalFrame {
    let mut operation = vec![19; 200_000];
    operation[..4].copy_from_slice(&0x0512u32.to_be_bytes());
    operation[4..12].copy_from_slice(b"QCT3TX\0\x02");
    operation[44..76].copy_from_slice(&quil_execution::domains::QUIL_TOKEN);
    let mut frame = state_frame(source, number, rank, parent);
    let request = quil_types::proto::global::MessageRequest {
        request: Some(
            quil_types::proto::global::message_request::Request::TokenOperation(
                quil_types::proto::token::TokenOperation {
                    canonical_bytes: operation,
                },
            ),
        ),
        ..Default::default()
    };
    frame.requests = vec![quil_types::proto::global::MessageBundle {
        requests: vec![request; operations],
        timestamp: 1,
    }];
    body_root(&mut frame);
    frame
}

fn pipeline(rig: &Rig) -> GlobalFinalizationPipeline {
    GlobalFinalizationPipeline::new(
        rig.executor.clone(),
        rig.verifier.clone(),
        rig.clock.clone(),
        FinalizedFrameAnnouncer::new(Arc::new(|_, _| {}), None, vec![]),
        GlobalFinalizationLimits {
            max_queued: 8,
            max_attempts: 3,
            busy_patience: Duration::from_secs(60),
            retry: Duration::from_millis(1),
            max_ahead: 32,
        },
    )
}

/// A leader prepares its proposal on `parent`.
fn builds_on(rig: &Rig, parent: &GlobalFrame) -> std::result::Result<(), String> {
    let number = parent.header.as_ref().unwrap().frame_number;
    let mut context = rig.context(parent);
    context.view = context.parent_view + 1;
    rig.executor
        .prepare(context, number, &rig.blocks, &rig.verifier, true)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

#[test]
fn a_frame_at_the_byte_limit_publishes_with_its_certificate_and_is_built_on() {
    let mut rig = Rig::new();
    let mut frame = large_frame(&rig, 1, 41, rig.genesis);
    let limit = voted_bytes(&frame).len();
    bound(&mut rig, small_limits(), |l| {
        l.branch.max_frame_bytes = limit
    });
    certify(&mut frame, &rig.signer, 0);
    let published = rig.executor.finalize_frame(&frame, &rig.verifier);
    assert!(
        matches!(published, Ok(Some(_))),
        "SIZE-FINALIZE: a frame voters accept was refused once certified: {:?}",
        published.err()
    );
    assert_eq!(rig.clock.get_latest_global_clock_frame().unwrap(), frame);
    assert_eq!(builds_on(&rig, &frame), Ok(()), "SIZE-BASE");
}

#[test]
fn the_finalization_step_publishes_a_frame_at_the_byte_limit() {
    let mut rig = Rig::new();
    let mut frame = large_frame(&rig, 1, 41, rig.genesis);
    let limit = voted_bytes(&frame).len();
    bound(&mut rig, small_limits(), |l| {
        l.branch.max_frame_bytes = limit
    });
    certify(&mut frame, &rig.signer, 0);
    let pipeline = pipeline(&rig);
    assert!(pipeline.offer(frame.clone()));
    let step = pipeline.step(1);
    assert!(
        matches!(&step, FinalizationStep::Published { frame: published, .. } if *published == frame),
        "SIZE-STEP: legacy {}",
        matches!(step, FinalizationStep::Legacy)
    );
    assert_eq!(builds_on(&rig, &frame), Ok(()));
}

/// A store whose canonical head is such a frame, executed in place by a
/// build that refused to publish it: the next frame is prepared on it and
/// published.
#[test]
fn a_canonical_head_at_the_byte_limit_executed_in_place_is_built_on() {
    let mut rig = Rig::new();
    let mut frame = large_frame(&rig, 1, 41, rig.genesis);
    let limit = voted_bytes(&frame).len();
    certify(&mut frame, &rig.signer, 0);
    save(rig.clock.as_ref(), &frame);
    rig.source.materialize(&frame).unwrap();
    bound(&mut rig, small_limits(), |l| {
        l.branch.max_frame_bytes = limit
    });
    assert_eq!(builds_on(&rig, &frame), Ok(()), "SIZE-UPGRADE");
    let mut next = large_frame(&rig, 2, 42, id(&frame));
    assert_eq!(voted_bytes(&next).len(), limit);
    certify_parent(&mut next, &rig.signer, 0, 41);
    let pipeline = pipeline(&rig);
    assert!(pipeline.offer(next.clone()));
    assert!(matches!(
        pipeline.step(2),
        FinalizationStep::Published { .. }
    ));
    assert_eq!(rig.source.last_materialized_frame(), 2);
}

/// Leader, voter and executor take a frame at the limit. Leader and voter
/// refuse it at one byte less, and executors at one byte less than they can
/// count of it, whatever they hold of it.
#[test]
fn voters_and_executors_refuse_the_same_frame_sizes() {
    let mut rig = Rig::new();
    let genesis = rig.clock.get_global_clock_frame(0).unwrap();
    let context = rig.context(&genesis);
    let (digest, bytes) = rig
        .seam(&genesis)
        .propose_with_context(context)
        .expect("the leader proposes");
    let frame = decode_global_frame(&bytes).unwrap();
    assert_eq!(voted_bytes(&frame), bytes);
    let mut certified = frame.clone();
    certify(&mut certified, &rig.signer, 0);
    let counted = bytes.len() - uncovered(&frame);
    for (limit, accepted) in [(bytes.len() - 1, false), (bytes.len(), true)] {
        bound(&mut rig, small_limits(), |l| {
            l.branch.max_frame_bytes = limit
        });
        assert_eq!(
            rig.seam(&genesis).propose_with_context(context).is_some(),
            accepted,
            "SIZE-PROPOSE at {limit}"
        );
        assert_eq!(
            rig.seam(&genesis)
                .verify_with_context(context, digest, Some(bytes.clone())),
            accepted,
            "SIZE-VOTE at {limit}"
        );
    }
    for (limit, accepted) in [(counted - 1, false), (counted, true)] {
        bound(&mut rig, small_limits(), |l| {
            l.branch.max_frame_bytes = limit
        });
        for (form, frame) in [("voted", &frame), ("certified", &certified)] {
            let executed = executes_as_parent(&rig, &rig.executor, frame);
            assert_eq!(
                executed.is_ok(),
                accepted,
                "SIZE-PARENT {form} at {limit}: {executed:?}"
            );
        }
        let published = rig.executor.finalize_frame(&certified, &rig.verifier);
        assert_eq!(
            published.is_ok(),
            accepted,
            "SIZE-PUBLISH at {limit}: {:?}",
            published.err()
        );
    }
}

/// The ancestry a parent is executed over is bounded by the same measure, at
/// what its frames may weigh together: a base does not outgrow it by the
/// certificate it was published with.
#[test]
fn the_ancestry_byte_limit_leaves_out_certificates() {
    let mut rig = Rig::new();
    let mut base = large_frame(&rig, 1, 41, rig.genesis);
    certify(&mut base, &rig.signer, 0);
    assert!(rig
        .executor
        .finalize_frame(&base, &rig.verifier)
        .unwrap()
        .is_some());
    let parent = large_frame(&rig, 2, 42, id(&base));
    let counted = |frame: &GlobalFrame| voted_bytes(frame).len() - uncovered(frame);
    let limit = counted(&base);
    assert_eq!(limit, counted(&parent));
    // Read as stored: its bytes on the wire are more than are counted.
    rig.clock
        .put_global_clock_frame_candidate(&parent, &crate::cw_global_seams::NoopTxn)
        .unwrap();
    for (limit, accepted) in [(limit - 1, false), (limit, true)] {
        bound(&mut rig, small_limits(), |l| {
            l.max_ancestors = 1;
            l.branch.max_frame_bytes = limit;
        });
        let executed = executes_as_parent(&rig, &rig.executor, &parent);
        assert_eq!(
            executed.is_ok(),
            accepted,
            "SIZE-ANCESTRY at {limit}: {executed:?}"
        );
    }
}

/// A final base and `ancestors` frames on it that are not final yet, each of
/// `operations` operations, as members of `rig` (a paying one) hold them.
fn unfinalized(rig: &Rig, ancestors: u64, operations: usize) -> Vec<GlobalFrame> {
    let expected = rig.expected();
    let mut frames: Vec<GlobalFrame> = Vec::new();
    for number in 1..=1 + ancestors {
        let parent = frames.last().map_or(rig.genesis, id);
        let frame = loaded_frame(&expected.source, number, 40 + number, parent, operations);
        expected.source.materialize(&frame).unwrap();
        frames.push(frame);
    }
    certify(&mut frames[0], &rig.signer, 0);
    let base = rig.executor.finalize_frame(&frames[0], &rig.verifier);
    assert!(matches!(base, Ok(Some(_))), "{:?}", base.err());
    for frame in &frames[1..] {
        rig.put(frame);
    }
    frames
}

/// Over a base and six ancestors of 12 MiB that are not final yet, a leader
/// proposes and a member votes. Were the parent refused for what they weigh
/// together, no child could make any of them final.
#[test]
fn a_vote_is_taken_over_six_large_ancestors_that_are_not_final() {
    const BODY: usize = 12 << 20;
    let mut rig = Rig::paying();
    bound(&mut rig, GlobalParentLimits::default(), |_| {});
    let frames = unfinalized(&rig, 6, BODY.div_ceil(200_000));
    assert!(frames.iter().all(|frame| voted_bytes(frame).len() > BODY));
    let parent = &frames[6];
    assert_eq!(builds_on(&rig, parent), Ok(()), "SIZE-LARGE-ANCESTRY");
    let context = rig.context(parent);
    let (digest, bytes) = rig
        .seam(parent)
        .propose_with_context(context)
        .expect("the leader proposes");
    assert!(
        rig.seam(parent)
            .verify_with_context(context, digest, Some(bytes)),
        "a member votes"
    );
}

/// What a leader's line reports: the ancestors that are not final, without
/// the base under them.
#[test]
fn a_leader_counts_the_bytes_of_its_ancestors_that_are_not_final() {
    let rig = Rig::paying();
    let frames = unfinalized(&rig, 2, 1);
    let counted = |frame: &GlobalFrame| voted_bytes(frame).len() - uncovered(frame);
    for (at, ancestors) in [(1, &frames[1..2]), (2, &frames[1..])] {
        let mut context = rig.context(&frames[at]);
        context.view = context.parent_view + 1;
        let prepared = rig
            .executor
            .prepare(context, at as u64 + 1, &rig.blocks, &rig.verifier, true)
            .unwrap();
        assert_eq!(
            prepared.ancestor_bytes(),
            ancestors.iter().map(counted).sum::<usize>(),
            "SIZE-ANCESTORS"
        );
    }
}

/// A deploy whose name is not UTF-8 is up to three times longer decoded than
/// on the wire. A frame carrying one at the limit its voters read has the
/// longest encoding of any: it is executed, published and stored, and what a
/// node then serves of it is taken by the one that fetches it.
#[test]
fn a_frame_longer_decoded_than_on_the_wire_executes_publishes_and_is_served() {
    let mut rig = Rig::new();
    bound(&mut rig, GlobalParentLimits::default(), |_| {});
    let empty = state_frame(&rig.source, 1, 41, rig.genesis);
    let named = |length: usize| {
        let config = quil_execution::token_intrinsic::config::TokenConfiguration {
            behavior: quil_execution::token_intrinsic::constants::DIVISIBLE as u32,
            name: vec![0xff; length],
            owner_public_key: vec![1; 32],
            ..Default::default()
        };
        let deploy = quil_execution::token_intrinsic::TokenDeploy {
            config: config.to_canonical_bytes().unwrap(),
            rdf_schema: Vec::new(),
        };
        [CanonicalMessageBundle {
            requests: vec![Some(
                CanonicalMessageRequest::wrap(deploy.to_canonical_bytes().unwrap()).unwrap(),
            )],
            timestamp: 1,
        }
        .to_canonical_bytes()
        .unwrap()]
    };
    let limit = crate::frame_materializer::MAX_GLOBAL_FRAME_BYTES;
    assert_eq!(GlobalParentLimits::default().branch.max_frame_bytes, limit);
    let bundles = named(limit - (sent(&empty, &named(1)).len() - 1));
    let mut frame = decode_global_frame(&sent(&empty, &bundles)).unwrap();
    body_root(&mut frame);
    let bytes = sent(&frame, &bundles);
    assert_eq!(bytes.len(), limit);
    assert_eq!(decode_global_frame(&bytes).unwrap(), frame);
    assert!(prost::Message::encoded_len(&frame.requests[0]) > 2 * limit);

    rig.blocks.put(id(&frame), bytes);
    let executed = builds_on(&rig, &frame);
    assert_eq!(executed, Ok(()), "SIZE-RECORD as a parent");
    certify(&mut frame, &rig.signer, 0);
    let published = rig.executor.finalize_frame(&frame, &rig.verifier);
    assert!(
        matches!(published, Ok(Some(_))),
        "SIZE-RECORD published: {:?}",
        published.err()
    );
    let stored = rig.clock.get_global_clock_frame(1).unwrap();
    assert!(stored == frame, "SIZE-RECORD stored");
    let served = prost::Message::encode_to_vec(&stored);
    assert!(served.len() <= quil_p2p::protocol::MAX_GRPC_MESSAGE_SIZE);
    let fetched = crate::frame_bound::check_fetched_global_frame(&served);
    assert!(fetched.is_ok(), "SIZE-FETCH: {:?}", fetched.err());
    assert_eq!(builds_on(&rig, &frame), Ok(()));
}

/// A peer may serve a final frame with more in the fields that neither its
/// proof, its certificate nor its requests root covers. It is still that
/// frame: it publishes as synced, and is built on.
#[test]
fn a_synced_frame_padded_in_the_fields_nothing_covers_publishes_and_is_built_on() {
    use quil_types::proto::global::{message_request::Request, MessageBundle, MessageRequest};
    use quil_types::proto::keys::{Bls48581AggregateSignature, Bls48581g2PublicKey};
    const PADDING: usize = 1 << 20;
    /// The shard header that request `at` carries.
    fn shard(frame: &mut GlobalFrame, at: usize) -> &mut quil_types::proto::global::FrameHeader {
        match &mut frame.requests[0].requests[at].request {
            Some(Request::Shard(header)) => header,
            _ => unreachable!("request {at} is a shard header"),
        }
    }
    type Pad = fn(&mut GlobalFrame);
    let cases: [(&str, Pad); 7] = [
        ("finalization certificate's bitmask", |frame| {
            let certificate = &mut shard(frame, 0).public_key_signature_bls48581;
            certificate.as_mut().unwrap().bitmask = vec![1; PADDING];
        }),
        ("aggregate with a key that cannot be written", |frame| {
            shard(frame, 1).public_key_signature_bls48581 = Some(Bls48581AggregateSignature {
                signature: vec![1; PADDING],
                public_key: Some(Bls48581g2PublicKey {
                    key_value: vec![2; 5],
                }),
                bitmask: vec![],
            });
        }),
        ("fee total of another length", |frame| {
            shard(frame, 1).fee_total = vec![1; PADDING];
        }),
        ("token operation past its own limit", |frame| {
            frame.requests[0].requests[2].request = Some(Request::TokenOperation(
                quil_types::proto::token::TokenOperation {
                    canonical_bytes: vec![1; PADDING],
                },
            ));
        }),
        ("requests written as absent", |frame| {
            for request in &mut frame.requests[0].requests[2..] {
                request.request = Some(Request::Update(quil_types::proto::global::ProverUpdate {
                    frame_number: u64::MAX,
                    ..Default::default()
                }));
            }
        }),
        ("prover", |frame| {
            frame.header.as_mut().unwrap().prover = vec![1; PADDING];
        }),
        ("empty commitments", |frame| {
            let header = frame.header.as_mut().unwrap();
            header.global_commitments.resize(100_000, Vec::new());
        }),
    ];
    for (name, pad) in cases {
        let mut rig = Rig::new();
        let header = quil_types::proto::global::FrameHeader {
            address: vec![1; 32],
            frame_number: 1,
            output: vec![2; 516],
            parent_selector: vec![3; 32],
            requests_root: vec![4; 32],
            state_roots: vec![vec![5; 64]; 4],
            prover: vec![6; 32],
            ..Default::default()
        };
        let mut certificate = quil_cw_consensus::app_cert::CW_CERT_MAGIC.to_vec();
        certificate.extend_from_slice(&[9; 700]);
        let certified = quil_types::proto::global::FrameHeader {
            public_key_signature_bls48581: Some(Bls48581AggregateSignature {
                signature: certificate,
                ..Default::default()
            }),
            ..header.clone()
        };
        let mut requests = vec![
            Some(Request::Shard(certified)),
            Some(Request::Shard(header)),
        ];
        // Enough that their padding passes what the measure leaves out.
        requests.resize(1_000, None);
        let mut frame = state_frame(&rig.source, 1, 41, rig.genesis);
        frame.requests = vec![MessageBundle {
            requests: requests
                .into_iter()
                .map(|request| MessageRequest {
                    request,
                    ..Default::default()
                })
                .collect(),
            timestamp: 1,
        }];
        body_root(&mut frame);
        let limit = voted_bytes(&frame).len();
        bound(&mut rig, small_limits(), |l| {
            l.branch.max_frame_bytes = limit
        });
        certify(&mut frame, &rig.signer, 0);
        let mut padded = frame.clone();
        pad(&mut padded);
        // As an archive serves it and a node takes it.
        let synced = crate::frame_validator::GlobalFrameVerifier::decode_frame(
            &prost::Message::encode_to_vec(&padded),
        )
        .unwrap();
        assert_eq!(synced, padded, "{name}: the decode keeps it");
        assert!(rig.verifier.validate(&synced).unwrap(), "{name}");
        let header = synced.header.as_ref().unwrap();
        assert!(
            rig.verifier
                .verify_global_requests_root(header, &synced.requests),
            "{name}: the requests root does not cover it"
        );
        let pipeline = pipeline(&rig);
        assert!(pipeline.offer_synced(&synced), "{name}");
        let step = pipeline.step(1);
        assert!(
            matches!(&step, FinalizationStep::Published { frame, .. } if *frame == synced),
            "SIZE-PADDED {name}: a final frame was refused"
        );
        assert_eq!(rig.clock.get_latest_global_clock_frame().unwrap(), synced);
        assert_eq!(
            builds_on(&rig, &synced),
            Ok(()),
            "SIZE-PADDED {name}: as a base"
        );
    }
}

/// A frame close to the byte limit whose record is three times its bytes on
/// the wire, and whose many small deploys each write a schema far longer than
/// themselves: together past the writes one frame's budget allows its
/// leader. Members execute it as a parent, so it publishes too.
#[test]
fn a_frame_past_one_frames_writes_publishes_as_its_voters_executed_it() {
    use quil_execution::token_intrinsic::constants::{ACCEPTABLE, EXPIRABLE};
    let deploys: Vec<_> = (0..4_500u32)
        .map(|nth| {
            // A token's address covers the first 64 bytes of its name, as
            // decoded text.
            let mut name = nth.to_string().into_bytes();
            if nth == 0 {
                name.resize(15_000_000, 0xff);
            }
            let config = quil_execution::token_intrinsic::config::TokenConfiguration {
                behavior: (ACCEPTABLE | EXPIRABLE) as u32,
                name,
                owner_public_key: vec![1; 32],
                ..Default::default()
            };
            quil_execution::token_intrinsic::TokenDeploy {
                config: config.to_canonical_bytes().unwrap(),
                rdf_schema: Vec::new(),
            }
        })
        .collect();
    let mut paid = PaidDeploy::paying(&deploys, [0x5e; 32]);
    // Above the price of all it writes.
    paid.claim.settlement = 1 << 100;
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let fixture = Fixture::seeded(Some(signer.public_key()), |crdt| paid.seed(crdt));
    let mut rig = Rig::over(signer, fixture);
    bound(&mut rig, GlobalParentLimits::default(), |_| {});
    let genesis = rig.clock.get_global_clock_frame(0).unwrap();
    let root = genesis.header.unwrap().prover_tree_commitment;
    let bundle = paid.bundle(&rig.source.hypergraph, root.try_into().unwrap());
    let Some(quil_types::proto::global::message_request::Request::TokenOperation(claim)) =
        &bundle.requests[0].request
    else {
        unreachable!("a claim opens the bundle");
    };
    let payloads = std::iter::once(claim.canonical_bytes.clone())
        .chain(deploys.iter().map(|d| d.to_canonical_bytes().unwrap()));
    let bundles = [CanonicalMessageBundle {
        requests: payloads
            .map(|payload| Some(CanonicalMessageRequest::wrap(payload).unwrap()))
            .collect(),
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap()];
    let mut frame = state_frame(&rig.source, 1, 41, rig.genesis);
    frame.requests = vec![bundle];
    body_root(&mut frame);
    let bytes = sent(&frame, &bundles);
    assert_eq!(decode_global_frame(&bytes).unwrap(), frame);
    let limit = crate::frame_materializer::MAX_GLOBAL_FRAME_BYTES;
    assert!(bytes.len() <= limit, "{} of {limit} bytes", bytes.len());

    rig.blocks.put(id(&frame), bytes);
    let executed = builds_on(&rig, &frame);
    assert_eq!(executed, Ok(()), "SIZE-WRITES as a parent");
    let limits = GlobalParentLimits::default();
    let mut branch = rig
        .source
        .capture_execution_branch(limits.ancestry_branch())
        .unwrap();
    let clock = branch.execution().clock_store().clone();
    save(clock.as_ref(), &frame);
    let result = branch.materialize(&frame).unwrap();
    assert_eq!(
        (result.processed, result.skipped),
        (1, 0),
        "{:?}",
        clock.get_global_clock_frame_outcomes(1)
    );
    let written = branch.storage_usage().delta_bytes;
    let budget = limits.branch.execution.state.overlay.max_delta_bytes;
    assert!(written > budget, "{written} of {budget} bytes written");
    drop((clock, branch));

    certify(&mut frame, &rig.signer, 0);
    let published = rig.executor.finalize_frame(&frame, &rig.verifier);
    assert!(
        matches!(published, Ok(Some(_))),
        "SIZE-WRITES published: {:?}",
        published.err()
    );
    assert_eq!(builds_on(&rig, &frame), Ok(()));
}

/// A leader whose messages do not fit a frame leaves out the ones that pass
/// the limit instead of proposing nothing.
#[test]
fn a_proposal_past_the_byte_limit_is_trimmed_to_one_that_fits() {
    let (mut rig, raw) = rig_with_paid_bundles(&[&[400_000], &[0], &[0], &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    bound(&mut rig, small_limits(), |l| {
        l.branch.max_frame_bytes = 300_000
    });
    let proposed = rig
        .seam(&parent)
        .propose_with_context(rig.context(&parent))
        .map(|(_, bytes)| carried(&decode_global_frame(&bytes).unwrap().requests));
    let proposed = proposed.expect("SIZE-TRIM: the leader proposed nothing");
    assert!(!proposed.is_empty());
    assert!(!proposed.contains(&raw[0]));
    assert_eq!(rig.collector.collect_for_rank(1), raw, "it stays pending");
}

/// A message that passes the byte limit with a frame's header alone is left
/// out of later proposals once met; those that only do not fit together are
/// not, and ride.
#[test]
fn a_message_no_frame_has_the_bytes_for_is_set_aside() {
    let (mut rig, raw) = rig_with_paid_bundles(&[&[400_000], &[160_000], &[160_000], &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    bound(&mut rig, small_limits(), |l| {
        l.branch.max_frame_bytes = 300_000
    });
    let mut rode = Vec::new();
    for turn in 0..2 {
        let (_, bytes) = rig
            .seam(&parent)
            .propose_with_context(rig.context(&parent))
            .unwrap();
        let proposed = carried(&decode_global_frame(&bytes).unwrap().requests);
        assert!(!proposed.contains(&raw[0]));
        assert_eq!(
            rig.collector.set_aside_held(),
            1,
            "SIZE-ASIDE: turn {turn} carried {}",
            proposed.len()
        );
        rode.extend(proposed);
    }
    assert!(
        rode.contains(&raw[1]) || rode.contains(&raw[2]),
        "SIZE-ALONE: a message that fits a frame did not ride"
    );
}
