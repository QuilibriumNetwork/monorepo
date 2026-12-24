//! Bounds on a GLOBAL frame a peer answers a fetch with, counted from its
//! protobuf encoding before it is decoded. Nothing about the answer is
//! authenticated yet, and a valid certificate does not cover the header's
//! other signature fields, so a peer can pad those of a genuine frame.

use std::sync::LazyLock;
use std::time::Instant;

use quil_cw_consensus::handoff::MAX_RECORD_BYTES;
use quil_types::decode_cost::{CostRefusal, DecodeCost};
use quil_types::proto::global::GlobalFrame;
use tracing::warn;

use super::{FrameItems, FrameRefusal, RefusalLine, WireReader, MAX_GLOBAL_FRAME_ITEMS};

/// Bytes a GLOBAL frame's header may take beside its certificate: 64 KiB.
/// The largest a release writes takes about 21 KiB: 256 commitments and four
/// prover-tree roots of up to 74 bytes, a 516-byte output, and about 1 KiB
/// of other roots, addresses, numbers and a legacy signer key.
pub const MAX_GLOBAL_HEADER_BYTES: usize = 64 << 10;

/// Bytes its certificate may take: what the certificate's decoder reads at
/// most, where one of 4,096 members takes 2.7 MiB.
pub const MAX_GLOBAL_CERTIFICATE_BYTES: usize = MAX_RECORD_BYTES;

/// The heap a GLOBAL frame's decode may take: 256 MiB, 16 times the 16 MiB
/// a member proposes or accepts encoded
/// ([`crate::frame_materializer::MAX_GLOBAL_FRAME_BYTES`]).
pub const MAX_GLOBAL_FRAME_DECODED: u64 = 256 << 20;

/// What decoding a GLOBAL frame takes.
static GLOBAL_FRAME_COST: LazyLock<DecodeCost> = LazyLock::new(|| {
    DecodeCost::of("quilibrium.node.global.pb.GlobalFrame")
        .expect("the embedded descriptors hold the GLOBAL frame")
});

static FETCHED_GLOBAL_REFUSED: RefusalLine = RefusalLine::new();

/// Why a fetched GLOBAL frame is refused before it is decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchedGlobalRefusal {
    /// Not well-formed, as far as the walk reads it.
    Malformed,
    /// More bundles and requests than [`MAX_GLOBAL_FRAME_ITEMS`].
    TooMany(FrameItems),
    /// A header past [`MAX_GLOBAL_HEADER_BYTES`] beside its certificate, or
    /// a certificate past [`MAX_GLOBAL_CERTIFICATE_BYTES`].
    Header { certificate: usize, other: usize },
    /// A decode taking more than [`MAX_GLOBAL_FRAME_DECODED`]: at least this
    /// many bytes.
    TooLarge(u64),
}

impl From<FrameRefusal> for FetchedGlobalRefusal {
    /// The reader refuses only what is malformed.
    fn from(_: FrameRefusal) -> Self {
        Self::Malformed
    }
}

impl std::fmt::Display for FetchedGlobalRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed => write!(f, "malformed encoding"),
            Self::TooMany(items) => write!(
                f,
                "{} bundles and requests, past the {MAX_GLOBAL_FRAME_ITEMS} a GLOBAL frame \
                 carries",
                items.total()
            ),
            Self::Header { certificate, other } => write!(
                f,
                "a header with a certificate of {certificate} bytes and {other} bytes beside \
                 it, past the {MAX_GLOBAL_CERTIFICATE_BYTES} and {MAX_GLOBAL_HEADER_BYTES} a \
                 GLOBAL header takes"
            ),
            Self::TooLarge(decoded) => write!(
                f,
                "a decode of at least {decoded} bytes, past the {MAX_GLOBAL_FRAME_DECODED} a \
                 GLOBAL frame may take"
            ),
        }
    }
}

/// Counts what the encoded GLOBAL frame `data` carries, without allocating,
/// and refuses it past [`MAX_GLOBAL_FRAME_ITEMS`],
/// [`MAX_GLOBAL_HEADER_BYTES`], [`MAX_GLOBAL_CERTIFICATE_BYTES`] or
/// [`MAX_GLOBAL_FRAME_DECODED`], or malformed. Every occurrence of a field is
/// counted, as the decoder merges them.
pub fn check_fetched_global_frame(data: &[u8]) -> Result<FrameItems, FetchedGlobalRefusal> {
    let mut items = FrameItems::default();
    let (mut header_bytes, mut certificate) = (0, 0);
    let mut frame = WireReader::new(data);
    while !frame.is_empty() {
        match frame.varint32()? {
            // `header` (1).
            10 => {
                let header = frame.len_delimited()?;
                header_bytes += header.len();
                certificate += certificate_bytes(header)?;
            }
            // `requests` (2): a bundle, whose `requests` (1) are counted.
            18 => {
                items.bundles += 1;
                let mut bundle = WireReader::new(frame.len_delimited()?);
                while !bundle.is_empty() {
                    match bundle.varint32()? {
                        10 => {
                            items.requests += 1;
                            bundle.len_delimited()?;
                        }
                        tag => bundle.skip(tag)?,
                    }
                }
            }
            tag => frame.skip(tag)?,
        }
    }
    if items.total() > MAX_GLOBAL_FRAME_ITEMS {
        return Err(FetchedGlobalRefusal::TooMany(items));
    }
    let other = header_bytes - certificate;
    if certificate > MAX_GLOBAL_CERTIFICATE_BYTES || other > MAX_GLOBAL_HEADER_BYTES {
        return Err(FetchedGlobalRefusal::Header { certificate, other });
    }
    match GLOBAL_FRAME_COST.bytes(data, MAX_GLOBAL_FRAME_DECODED) {
        Ok(_) => Ok(items),
        Err(CostRefusal::Malformed) => Err(FetchedGlobalRefusal::Malformed),
        Err(CostRefusal::Over(decoded)) => Err(FetchedGlobalRefusal::TooLarge(decoded)),
    }
}

/// Bytes of the certificate the encoded GLOBAL header `header` carries: the
/// `signature` (1) of its `public_key_signature_bls48581` (11).
fn certificate_bytes(header: &[u8]) -> Result<usize, FrameRefusal> {
    let mut bytes = 0;
    let mut header = WireReader::new(header);
    while !header.is_empty() {
        match header.varint32()? {
            90 => {
                let mut signature = WireReader::new(header.len_delimited()?);
                while !signature.is_empty() {
                    match signature.varint32()? {
                        10 => bytes += signature.len_delimited()?.len(),
                        tag => signature.skip(tag)?,
                    }
                }
            }
            tag => header.skip(tag)?,
        }
    }
    Ok(bytes)
}

/// [`check_fetched_global_frame`] for the answer of `endpoint`; a refusal is
/// logged.
pub fn admit_fetched_global_frame(
    endpoint: &str,
    data: &[u8],
) -> Result<FrameItems, FetchedGlobalRefusal> {
    check_fetched_global_frame(data).inspect_err(|refusal| {
        if let Some(refused) = FETCHED_GLOBAL_REFUSED.due(Instant::now()) {
            warn!(
                endpoint,
                bytes = data.len(),
                refused_since_last_line = refused,
                reason = %refusal,
                check = "the endpoint's build; no genuine frame is refused, and another \
                         archive is asked",
                "fetched GLOBAL frame refused before decoding"
            );
        }
    })
}

/// The heap decoding `frame` took. Its encoding can be a small part of it: an
/// empty request is two bytes encoded and a whole struct decoded.
pub fn decoded_global_frame(frame: &GlobalFrame) -> u64 {
    let encoded = prost::Message::encode_to_vec(frame);
    GLOBAL_FRAME_COST
        .bytes(&encoded, u64::MAX)
        .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus_wire::{
        decode_global_frame, decode_message_bundle_at, encode_global_frame,
        proto_message_bundle_to_canonical_bytes_at,
    };
    use crate::frame_materializer::MAX_GLOBAL_FRAME_BYTES;
    use quil_types::proto::application::{TraversalProof, TraversalSubProof};
    use quil_types::proto::compute::{CodeExecute, ExecuteOperation};
    use quil_types::proto::global::message_request::Request;
    use quil_types::proto::global::{GlobalFrameHeader, MessageBundle, MessageRequest, ProverKick};
    use quil_types::proto::keys::{Bls48581AggregateSignature, Bls48581g2PublicKey};

    /// The largest header a release writes, with a certificate of
    /// `certificate` bytes and a signer key of `key`.
    fn header(certificate: usize, key: usize) -> GlobalFrameHeader {
        GlobalFrameHeader {
            frame_number: u64::MAX,
            rank: u64::MAX,
            timestamp: i64::MAX,
            difficulty: u32::MAX,
            output: vec![1; 516],
            parent_selector: vec![2; 32],
            global_commitments: vec![vec![3; 74]; 256],
            prover_tree_commitment: vec![4; 74],
            requests_root: vec![5; 74],
            prover: vec![6; 32],
            public_key_signature_bls48581: Some(Bls48581AggregateSignature {
                signature: vec![7; certificate],
                public_key: Some(Bls48581g2PublicKey {
                    key_value: vec![8; key],
                }),
                bitmask: vec![9; 512],
            }),
            prover_tree_aux_roots: vec![vec![10; 74]; 3],
            world_state_size: u64::MAX,
        }
    }

    fn encoded(header: GlobalFrameHeader, requests: Vec<MessageRequest>) -> Vec<u8> {
        prost::Message::encode_to_vec(&GlobalFrame {
            header: Some(header),
            requests: vec![MessageBundle {
                requests,
                timestamp: i64::MAX,
            }],
        })
    }

    /// A frame as large as a committee finalizes on every bound at once is
    /// admitted: 100,000 bundles and requests, the longest encoding, a
    /// certificate of 4,096 members and the largest header.
    #[test]
    fn the_largest_genuine_global_frame_is_admitted() {
        let mut requests = vec![MessageRequest::default(); MAX_GLOBAL_FRAME_ITEMS - 1];
        let padding = crate::frame_materializer::MAX_GLOBAL_FRAME_BYTES;
        requests[0].request = Some(Request::CommitteeHandoff(vec![11; padding]));
        let certificate = 4096 * 700;
        let data = encoded(header(certificate, 897), requests);
        let beside = prost::Message::encoded_len(&header(0, 897));
        eprintln!(
            "MEASURE largest GLOBAL frame: {} bytes, {} decoded of {MAX_GLOBAL_FRAME_DECODED}; \
             header beside its certificate {beside} of {MAX_GLOBAL_HEADER_BYTES}",
            data.len(),
            GLOBAL_FRAME_COST.bytes(&data, u64::MAX).unwrap()
        );
        assert_eq!(
            check_fetched_global_frame(&data).map(|items| items.total()),
            Ok(MAX_GLOBAL_FRAME_ITEMS),
            "GLOBAL-FETCH-HONEST: the largest genuine frame was refused"
        );
    }

    /// The bytes `bundle` takes in a proposal, its length included, and what
    /// members decode it to.
    fn voted(bundle: &MessageBundle) -> (usize, MessageBundle) {
        let canonical = |bundle: &MessageBundle| {
            proto_message_bundle_to_canonical_bytes_at(bundle, Some(9)).unwrap()
        };
        let bytes = canonical(bundle);
        let decoded = decode_message_bundle_at(&bytes, Some(9)).unwrap();
        assert_eq!(canonical(&decoded), bytes, "members recompute the body");
        (bytes.len() + 4, decoded)
    }

    /// The largest header a release's leader proposes: unsigned.
    fn proposed() -> GlobalFrameHeader {
        GlobalFrameHeader {
            public_key_signature_bls48581: None,
            ..header(0, 0)
        }
    }

    /// The protobuf encoding of a frame of `header` carrying each bundle as
    /// often as named, as members decode it from a proposal, checked to be
    /// within what members and materializers hold a frame to.
    fn votable(header: GlobalFrameHeader, parts: &[(MessageBundle, usize)]) -> Vec<u8> {
        let mut frame = GlobalFrame {
            header: Some(header),
            requests: Vec::new(),
        };
        let proposal = encode_global_frame(&frame).unwrap();
        frame = decode_global_frame(&proposal).unwrap();
        let mut canonical = proposal.len();
        let mut data = prost::Message::encode_to_vec(&frame);
        frame.header = None;
        for (bundle, count) in parts {
            let (bytes, decoded) = voted(bundle);
            canonical += bytes * count;
            frame.requests = vec![decoded];
            data.extend(prost::Message::encode_to_vec(&frame).repeat(*count));
        }
        for bytes in [canonical, data.len()] {
            assert!(bytes <= MAX_GLOBAL_FRAME_BYTES, "{bytes} bytes");
        }
        data
    }

    fn bundle(request: Option<Request>) -> MessageBundle {
        MessageBundle {
            requests: vec![MessageRequest {
                request,
                timestamp: 0,
            }],
            timestamp: 5,
        }
    }

    /// Members check a proposal's size and items, not what it takes decoded,
    /// so whatever frame passes them can finalize and must be admitted from a
    /// fetch: one of empty operations, and one of kicks whose traversal
    /// proofs are empty sub-proofs, one past a doubling of their `Vec`.
    #[test]
    fn a_frame_members_can_finalize_is_admitted_whatever_it_takes_decoded() {
        const ROOM: usize = MAX_GLOBAL_FRAME_BYTES - (64 << 10);
        let execute = |operations: usize| {
            bundle(Some(Request::CodeExecute(CodeExecute {
                domain: vec![1; 32],
                rendezvous: vec![2; 32],
                execute_operations: vec![
                    ExecuteOperation {
                        dependencies: vec![Vec::new()],
                        ..Default::default()
                    };
                    operations
                ],
                ..Default::default()
            })))
        };
        let empties = MAX_GLOBAL_FRAME_ITEMS / 2 - 1;
        let room = ROOM - empties * voted(&bundle(None)).0;
        let each = voted(&execute(2)).0 - voted(&execute(1)).0;
        let operations = (room - voted(&execute(0)).0) / each;
        let kick = bundle(Some(Request::Kick(ProverKick {
            traversal_proof: Some(TraversalProof {
                sub_proofs: vec![TraversalSubProof::default(); 1025],
                ..Default::default()
            }),
            ..Default::default()
        })));
        let kicks = ROOM / voted(&kick).0;
        for (name, parts) in [
            ("kicks", vec![(kick, kicks)]),
            (
                "operations",
                vec![(bundle(None), empties), (execute(operations), 1)],
            ),
        ] {
            let data = votable(proposed(), &parts);
            let counted = GLOBAL_FRAME_COST.bytes(&data, u64::MAX).unwrap();
            eprintln!(
                "MEASURE votable GLOBAL frame of {name}: {} bytes encoded, {counted} counted \
                 decoded",
                data.len()
            );
            assert!(
                check_fetched_global_frame(&data).is_ok(),
                "GLOBAL-FETCH-VOTED: a frame of {name} members can finalize was refused, \
                 {counted} bytes decoded"
            );
        }
    }

    /// Nor do members check how many commitments a header carries, or the
    /// signer key of a proposal without a signature, which a frame finalized
    /// through its descendant keeps: the leader chooses both.
    #[test]
    fn a_header_members_can_finalize_is_admitted_whatever_it_carries() {
        let commitments = GlobalFrameHeader {
            global_commitments: vec![Vec::new(); 4_000_000],
            ..proposed()
        };
        for (name, header) in [
            ("4,000,000 empty commitments", commitments),
            ("a signer key of 15 MiB", header(0, 15 << 20)),
        ] {
            assert!(
                check_fetched_global_frame(&votable(header, &[])).is_ok(),
                "GLOBAL-FETCH-HEADER: a header of {name} members can finalize was refused"
            );
        }
    }

    /// One item past the bound, a header padded in any field beside its
    /// certificate, a certificate past its decoder's limit and a decode past
    /// the heap bound are each refused, split over two occurrences or not.
    #[test]
    fn a_fetched_global_frame_past_a_bound_is_refused() {
        let over = encoded(
            header(0, 0),
            vec![MessageRequest::default(); MAX_GLOBAL_FRAME_ITEMS],
        );
        assert!(matches!(
            check_fetched_global_frame(&over),
            Err(FetchedGlobalRefusal::TooMany(items)) if items.total() == MAX_GLOBAL_FRAME_ITEMS + 1
        ));

        for (certificate, key) in [
            (0, MAX_GLOBAL_HEADER_BYTES),
            (MAX_GLOBAL_CERTIFICATE_BYTES + 1, 0),
        ] {
            assert!(
                matches!(
                    check_fetched_global_frame(&encoded(header(certificate, key), Vec::new())),
                    Err(FetchedGlobalRefusal::Header { .. })
                ),
                "a header of a {certificate}-byte certificate and a {key}-byte key was admitted"
            );
        }
        let twice = |key: usize| {
            let mut data = encoded(header(0, key), Vec::new());
            data.extend(encoded(header(0, key), Vec::new()));
            check_fetched_global_frame(&data)
        };
        assert!(twice(0).is_ok());
        assert!(matches!(
            twice(MAX_GLOBAL_HEADER_BYTES / 2),
            Err(FetchedGlobalRefusal::Header { .. })
        ));
    }

    /// Repeated fields inside a request are what the item count misses: two
    /// bytes each encoded and a `Vec` decoded.
    #[test]
    fn a_fetched_global_frame_past_the_heap_bound_is_refused() {
        use quil_types::proto::global::ProverLeave;
        let request = MessageRequest {
            request: Some(Request::Leave(ProverLeave {
                filters: vec![Vec::new(); 9 << 20],
                ..Default::default()
            })),
            ..Default::default()
        };
        let data = encoded(header(0, 0), vec![request]);
        assert!(data.len() < 32 << 20);
        assert!(
            matches!(
                check_fetched_global_frame(&data),
                Err(FetchedGlobalRefusal::TooLarge(_))
            ),
            "GLOBAL-FETCH-HEAP: {} encoded bytes were admitted",
            data.len()
        );
    }

    /// An encoding cut inside a field is refused, never a panic.
    #[test]
    fn malformed_fetched_global_frames_are_refused() {
        let data = encoded(header(9, 9), vec![MessageRequest::default(); 2]);
        for end in 0..data.len() {
            if check_fetched_global_frame(&data[..end]).is_ok() {
                assert!(<GlobalFrame as prost::Message>::decode(&data[..end]).is_ok());
            }
        }
        assert_eq!(
            check_fetched_global_frame(&data[..data.len() - 1]),
            Err(FetchedGlobalRefusal::Malformed)
        );
    }
}
