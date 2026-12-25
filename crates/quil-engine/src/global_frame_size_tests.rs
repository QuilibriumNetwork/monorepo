use super::*;
use crate::consensus_wire::{decode_global_frame, encode_global_frame};
use quil_types::proto::global::MessageBundle;
use quil_types::proto::keys::{Bls48581AggregateSignature, Bls48581g2PublicKey};

fn carrying(requests: Vec<Option<Request>>) -> GlobalFrame {
    GlobalFrame {
        header: Some(GlobalFrameHeader {
            frame_number: 7,
            rank: 9,
            timestamp: 11,
            difficulty: 13,
            output: vec![1; 516],
            parent_selector: vec![2; 32],
            global_commitments: vec![vec![3; 64], vec![], vec![4; 74]],
            prover_tree_commitment: vec![5; 64],
            requests_root: vec![6; 32],
            prover_tree_aux_roots: vec![vec![7; 64], vec![]],
            prover: vec![8; 32],
            world_state_size: 17,
            ..Default::default()
        }),
        requests: vec![
            MessageBundle::default(),
            MessageBundle {
                requests: requests
                    .into_iter()
                    .map(|request| MessageRequest {
                        request,
                        ..Default::default()
                    })
                    .collect(),
                timestamp: 1,
            },
        ],
    }
}

fn token_operation(length: usize) -> Request {
    let mut bytes = vec![19; length];
    bytes[..4].copy_from_slice(&0x0512u32.to_be_bytes());
    bytes[4..12].copy_from_slice(b"QCT3TX\0\x02");
    bytes[44..76].copy_from_slice(&quil_execution::domains::QUIL_TOKEN);
    Request::TokenOperation(quil_types::proto::token::TokenOperation {
        canonical_bytes: bytes,
    })
}

fn shard() -> FrameHeader {
    FrameHeader {
        address: vec![1; 40],
        frame_number: 3,
        rank: 4,
        timestamp: 5,
        difficulty: 6,
        output: vec![2; 516],
        parent_selector: vec![3; 32],
        requests_root: vec![4; 32],
        state_roots: vec![vec![5; 64], vec![], vec![6; 64], vec![7; 64]],
        prover: vec![8; 32],
        global_frame_number: 6,
        ..Default::default()
    }
}

fn aggregate() -> Bls48581AggregateSignature {
    Bls48581AggregateSignature {
        signature: vec![1; 666],
        public_key: Some(Bls48581g2PublicKey {
            key_value: vec![2; 897],
        }),
        bitmask: vec![3; 32],
    }
}

/// What voters read of the header of [`carrying`] and the measure of a
/// decoded frame leaves out: the prover and each commitment's length.
const UNCOVERED: usize = 32 + 3 * U32;

/// Shard headers whose canonical bytes have one form.
fn shards() -> Vec<FrameHeader> {
    let mut certificate = quil_cw_consensus::app_cert::CW_CERT_MAGIC.to_vec();
    certificate.extend_from_slice(&[9; 700]);
    let certified = FrameHeader {
        public_key_signature_bls48581: Some(Bls48581AggregateSignature {
            signature: certificate,
            ..Default::default()
        }),
        storage_attestation_root: vec![1; 32],
        ..shard()
    };
    vec![
        shard(),
        FrameHeader {
            public_key_signature_bls48581: Some(aggregate()),
            ..shard()
        },
        FrameHeader {
            fee_total: vec![1; 16],
            ..certified.clone()
        },
        FrameHeader {
            settlements: vec![1; 90],
            storage_attestation: vec![2; 3000],
            ..certified.clone()
        },
        FrameHeader {
            storage_attestation: vec![2; 3000],
            ..certified.clone()
        },
        certified,
    ]
}

/// Voters read the encoded frame, executors the decoded one: both measures
/// are the encoded length, but for what only the encoding vouches for, and a
/// certificate adds nothing to it.
#[test]
fn a_decoded_frame_measures_what_its_voters_read() {
    let mut requests = vec![
        None,
        Some(token_operation(5_000)),
        Some(token_operation(76)),
    ];
    requests.extend(shards().into_iter().map(|h| Some(Request::Shard(h))));
    for world_state_size in [0, 17] {
        let mut frame = carrying(requests.clone());
        frame.header.as_mut().unwrap().world_state_size = world_state_size;
        let wire = encode_global_frame(&frame).unwrap();
        assert_eq!(decode_global_frame(&wire).unwrap().requests.len(), 2);
        for certificate in [0, 2_700] {
            frame.header.as_mut().unwrap().public_key_signature_bls48581 =
                (certificate > 0).then(|| Bls48581AggregateSignature {
                    signature: vec![1; certificate],
                    ..Default::default()
                });
            for (form, length) in [
                (GlobalFrameForm::Wire(&wire), wire.len()),
                (GlobalFrameForm::Decoded(&frame), wire.len() - UNCOVERED),
            ] {
                assert_eq!(form.bytes(), length, "MEASURE-EXACT");
                assert!(form.fits(length));
                assert!(!form.fits(length - 1));
            }
        }
    }
}

/// A decoder takes shorter forms than the encoder writes. The frame then
/// encodes to more bytes than its voters read, and measures no more.
#[test]
fn a_decoded_frame_never_measures_more_than_its_voters_read() {
    use quil_execution::global_intrinsic::prover_ops::ProverConfirm;
    use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
    let confirm = ProverConfirm {
        frame_number: 1,
        filters: vec![vec![1; 32]],
        ..Default::default()
    }
    .to_canonical_bytes()
    .unwrap();
    // The same confirm without its 32 reserved bytes.
    let short_confirm = [&confirm[..4], &[0; 4], &confirm[40..]].concat();
    let header = |h: FrameHeader| {
        quil_execution::global_intrinsic::conversions::frame_header_from_proto(&h)
            .to_canonical_bytes()
            .unwrap()
    };
    let plain = header(FrameHeader {
        global_frame_number: 0,
        ..shard()
    });
    // A shard header without the fields after its certificate.
    let short_shard = plain[..plain.len() - 12].to_vec();
    let aggregate = header(FrameHeader {
        public_key_signature_bls48581: Some(aggregate()),
        ..shard()
    });
    for (name, payload, shorter) in [
        ("confirm", confirm, false),
        ("short confirm", short_confirm, true),
        ("shard", plain, false),
        ("short shard", short_shard, true),
        ("aggregate", aggregate, false),
    ] {
        let bundle = CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest::wrap(payload).unwrap())],
            timestamp: 1,
        }
        .to_canonical_bytes()
        .unwrap();
        let mut empty = carrying(vec![]);
        empty.requests.clear();
        let mut wire = encode_global_frame(&empty).unwrap();
        wire.truncate(wire.len() - 4);
        wire.extend_from_slice(&1u32.to_be_bytes());
        wire.extend_from_slice(&(bundle.len() as u32).to_be_bytes());
        wire.extend_from_slice(&bundle);
        let frame = decode_global_frame(&wire).unwrap();
        assert!(
            frame.requests[0].requests[0].request.is_some(),
            "{name} decodes"
        );
        let encoded = encode_global_frame(&frame).unwrap().len();
        assert_eq!(encoded > wire.len(), shorter, "{name} encodes to {encoded}");
        let measured = GlobalFrameForm::Decoded(&frame).bytes();
        assert!(
            measured <= wire.len(),
            "MEASURE-FLOOR: {name} measures {measured} of {}",
            wire.len()
        );
    }
}

/// A small deterministic generator (SplitMix64).
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }
}

fn delimited(tag: u32, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    prost::encoding::encode_key(tag, prost::encoding::WireType::LengthDelimited, &mut out);
    prost::encoding::encode_varint(value.len() as u64, &mut out);
    out.extend_from_slice(value);
    out
}

/// Protobuf fields of a message only known by what `decodes` takes: each
/// field left out, or given a number, bytes of a length some encoder rule
/// turns on, or fields of its own.
fn message(random: &mut Random, depth: usize, decodes: &dyn Fn(&[u8]) -> bool) -> Vec<u8> {
    let mut out = Vec::new();
    for tag in 1..=20 {
        for _ in 0..random.below(3) {
            let mut number = Vec::new();
            prost::encoding::encode_key(tag, prost::encoding::WireType::Varint, &mut number);
            prost::encoding::encode_varint(random.pick(&[0, 1, 9, u64::MAX]), &mut number);
            let length = random.pick(&[0, 1, 15, 16, 17, 32, 64, 585, 666, 897, 1_794, 9_000]);
            let mut text = vec![random.pick(b"\0n"); length];
            if length > 4 && random.below(3) == 0 {
                text[..4].copy_from_slice(quil_cw_consensus::app_cert::CW_CERT_MAGIC);
            }
            let mut choices = vec![number, delimited(tag, &text)];
            if depth > 0 {
                let within = |inner: &[u8]| {
                    decodes(&[out.as_slice(), delimited(tag, inner).as_slice()].concat())
                };
                // Neither bytes nor a field that the message does not have.
                if within(&[]) && !within(&[0xff]) {
                    choices.push(delimited(tag, &message(random, depth - 1, &within)));
                }
            }
            while !choices.is_empty() {
                let choice = choices.swap_remove(random.below(choices.len()));
                let longer = [out.as_slice(), choice.as_slice()].concat();
                if decodes(&longer) {
                    out = longer;
                    break;
                }
            }
        }
    }
    out
}

/// Whatever a decoded frame holds, in requests of every kind, their headers
/// and certificates and its own header, it measures at most the bytes it is
/// encoded to: a field the encoder leaves out or shortens is not counted.
#[test]
fn no_decoded_frame_measures_more_than_it_encodes_to() {
    use prost::Message;
    let mut random = Random(1804);
    let mut kinds = std::collections::HashSet::new();
    let mut shapes = [0usize; 4];
    let mut served = 0;
    for tag in 1..=60 {
        let request = |inner: &[u8]| {
            MessageRequest::decode(delimited(tag, inner).as_slice())
                .ok()
                .and_then(|decoded| decoded.request)
        };
        let Some(kind) = request(&[]) else {
            continue;
        };
        // A shard header has the most rules.
        let rounds = if matches!(kind, Request::Shard(_)) {
            600
        } else {
            40
        };
        for _ in 0..rounds {
            let inner = message(&mut random, 2, &|inner| request(inner).is_some());
            let request = request(&inner).unwrap();
            let header = message(&mut random, 1, &|header| {
                GlobalFrameHeader::decode(header).is_ok()
            });
            let mut frame = carrying(vec![Some(request.clone())]);
            frame.header = Some(GlobalFrameHeader::decode(header.as_slice()).unwrap());
            let measured = GlobalFrameForm::Decoded(&frame).bytes();
            frame.header.as_mut().unwrap().public_key_signature_bls48581 = None;
            if let Request::Shard(shard) = &request {
                match ShardCertificateForm::of(shard.public_key_signature_bls48581.as_ref()) {
                    ShardCertificateForm::Empty => {
                        shapes[usize::from(shard.public_key_signature_bls48581.is_some())] += 1
                    }
                    ShardCertificateForm::Finalization(_) => shapes[2] += 1,
                    ShardCertificateForm::Aggregate { .. } => shapes[3] += 1,
                }
            }
            // Bytes that no bundle can carry fail its requests root too.
            let Ok(encoded) = encode_global_frame(&frame) else {
                continue;
            };
            assert!(
                measured <= encoded.len(),
                "MEASURE-ENCODED: {measured} of {}: {}",
                encoded.len(),
                format!("{request:?}").chars().take(300).collect::<String>()
            );
            // As peers serve what its voters decoded.
            let Ok(voted) = decode_global_frame(&encoded) else {
                continue;
            };
            served += 1;
            let measured = encoded_frame_bytes(&voted.encode_to_vec(), 0).unwrap();
            assert!(
                measured <= encoded.len(),
                "MEASURE-SERVED: {measured} of {}: {}",
                encoded.len(),
                format!("{request:?}").chars().take(300).collect::<String>()
            );
        }
        kinds.insert(std::mem::discriminant(&kind));
    }
    assert_eq!(kinds.len(), 30, "every request kind");
    assert!(served > 600, "{served} frames decoded again");
    assert!(
        shapes.iter().all(|n| *n > 0),
        "every certificate: {shapes:?}"
    );
    // The forms no random bytes take.
    for length in [76, (1 << 20) - 1, 1 << 20] {
        let frame = carrying(vec![Some(token_operation(length))]);
        let encoded = encode_global_frame(&frame).unwrap().len();
        let measured = GlobalFrameForm::Decoded(&frame).bytes();
        assert_eq!(
            measured,
            encoded - UNCOVERED,
            "MEASURE-ENCODED: a token operation of {length}"
        );
    }
}

/// Text that is not UTF-8 is longer decoded than its voters read it, up to
/// three times, and lists of empty fields are shorter: neither measures more
/// encoded than the bytes voted on, and the certificate is left out.
#[test]
fn an_encoded_frame_never_measures_more_than_its_voters_read() {
    use prost::Message;
    use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
    use quil_execution::token_intrinsic::{config::TokenConfiguration, constants, TokenDeploy};
    use quil_types::proto::global::{ProverKick, ProverLeave};
    let of = |requests: Vec<Option<CanonicalMessageRequest>>| {
        let bundle = CanonicalMessageBundle {
            requests,
            timestamp: 1,
        }
        .to_canonical_bytes()
        .unwrap();
        let mut empty = carrying(vec![]);
        empty.requests.clear();
        let mut wire = encode_global_frame(&empty).unwrap();
        wire.truncate(wire.len() - 4);
        wire.extend_from_slice(&1u32.to_be_bytes());
        wire.extend_from_slice(&(bundle.len() as u32).to_be_bytes());
        wire.extend_from_slice(&bundle);
        wire
    };
    let deploy = |name: Vec<u8>| {
        let config = TokenConfiguration {
            behavior: constants::DIVISIBLE as u32,
            name: name.clone(),
            symbol: name,
            owner_public_key: vec![1; 32],
            ..Default::default()
        };
        let deploy = TokenDeploy {
            config: config.to_canonical_bytes().unwrap(),
            rdf_schema: Vec::new(),
        };
        CanonicalMessageRequest::wrap(deploy.to_canonical_bytes().unwrap()).unwrap()
    };
    // Each with the least it may measure: a bound on what a peer sends is of
    // use only while it is close.
    let mut wires: Vec<(&str, Vec<u8>, usize)> = [
        ("invalid", vec![0xff; 90_000]),
        ("cut short", [0xe2, 0x82].repeat(45_000)),
        ("replaced", "\u{fffd}".repeat(30_000).into_bytes()),
        ("plain", vec![b'n'; 90_000]),
    ]
    .into_iter()
    .map(|(name, text)| (name, of(vec![Some(deploy(text))]), 60_000))
    .collect();
    let empties = |requests| encode_global_frame(&carrying(requests)).unwrap();
    wires.push((
        "empty filters",
        empties(vec![
            Some(Request::Leave(ProverLeave {
                filters: vec![Vec::new(); 100],
                ..Default::default()
            }));
            50
        ]),
        2 * 100 * 50,
    ));
    wires.push((
        "empty sub-proofs",
        empties(vec![Some(Request::Kick(ProverKick {
            traversal_proof: Some(quil_types::proto::application::TraversalProof {
                sub_proofs: vec![Default::default(); 1_000],
                ..Default::default()
            }),
            ..Default::default()
        }))]),
        2 * 1_000,
    ));
    for (name, wire, least) in wires {
        let mut frame = decode_global_frame(&wire).unwrap();
        let voted = frame.encode_to_vec();
        let measured = encoded_frame_bytes(&voted, 0).unwrap();
        assert!(
            measured <= wire.len(),
            "MEASURE-SERVED: {name} measures {measured} of {}, encoded as {}",
            wire.len(),
            voted.len()
        );
        if name == "invalid" {
            assert!(voted.len() > 2 * wire.len(), "{name} grows");
        }
        assert!(
            measured >= least,
            "{name} measures {measured} of {}",
            wire.len()
        );
        frame.header.as_mut().unwrap().public_key_signature_bls48581 =
            Some(Bls48581AggregateSignature {
                signature: vec![1; 2_700],
                ..Default::default()
            });
        assert_eq!(
            encoded_frame_bytes(&frame.encode_to_vec(), 2_700),
            Some(measured),
            "MEASURE-CERTIFICATE: {name}"
        );
    }
}
