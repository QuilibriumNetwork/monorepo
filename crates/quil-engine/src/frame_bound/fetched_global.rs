//! Bounds on a GLOBAL frame a peer answers a fetch with, counted from its
//! protobuf encoding before it is decoded. Nothing about the answer is
//! authenticated yet, and a valid certificate does not cover the header's
//! other signature fields, so a peer can pad those of a genuine frame.

use std::time::Instant;

use quil_cw_consensus::app_cert::unwrap_cert_from_header;
use quil_cw_consensus::handoff::MAX_RECORD_BYTES;
use quil_types::proto::global::GlobalFrame;
use tracing::warn;

use super::{FrameItems, FrameRefusal, RefusalLine, WireReader, MAX_GLOBAL_FRAME_ITEMS};
use crate::frame_materializer::MAX_GLOBAL_FRAME_BYTES;
use crate::global_frame_size::{encoded_frame_bytes, GLOBAL_FRAME_COST};

/// Bytes the proposal of a fetched GLOBAL frame may have taken, at the least
/// its encoding admits ([`encoded_frame_bytes`]): the 16 MiB members hold a
/// proposal to. A frame past that finalizes nowhere, so no node needs it.
///
/// The answer itself may be longer. Text that is not UTF-8 decodes to up to
/// three times its bytes, so a finalized frame can take close to 48 MiB
/// encoded, beside its certificate. What bounds the raw answer is the
/// transport, which refuses one past `quil_p2p::protocol::MAX_GRPC_MESSAGE_SIZE`
/// (64 MiB) at its length prefix; this check then reads it in place.
///
/// Nothing tighter is safe. Members check a proposal's encoded size alone: a
/// kick's traversal proof decodes to about 70 times its encoding, so a frame
/// they vote for can count over 1 GiB decoded ([`decoded_global_frame`]), and
/// its leader chooses how many commitments its header carries. A lower bound
/// on either could refuse a finalized frame from every archive.
pub const MAX_FETCHED_GLOBAL_BYTES: usize = MAX_GLOBAL_FRAME_BYTES;

/// Bytes a certificate may take: what its decoder reads at most, where one
/// of 4,096 members takes 2.7 MiB.
pub const MAX_GLOBAL_CERTIFICATE_BYTES: usize = MAX_RECORD_BYTES;

/// Bytes the signer key and bitmask beside a certificate may take: 64 KiB.
/// The certificate does not cover them and a finalizer writes both empty, so
/// only a peer pads them. Without a certificate they are the leader's, and
/// members bound them by the frame's size alone.
pub const MAX_GLOBAL_SIGNER_BYTES: usize = 64 << 10;

static FETCHED_GLOBAL_REFUSED: RefusalLine = RefusalLine::new();

/// Why a fetched GLOBAL frame is refused before it is decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchedGlobalRefusal {
    /// Not well-formed, as far as the walk reads it.
    Malformed,
    /// More bundles and requests than [`MAX_GLOBAL_FRAME_ITEMS`].
    TooMany(FrameItems),
    /// A certificate past [`MAX_GLOBAL_CERTIFICATE_BYTES`], or signer fields
    /// past [`MAX_GLOBAL_SIGNER_BYTES`] beside one.
    Signature { certificate: usize, signer: usize },
    /// The proposal took at least this many bytes, past
    /// [`MAX_FETCHED_GLOBAL_BYTES`].
    TooLarge(usize),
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
            Self::Signature {
                certificate,
                signer,
            } => write!(
                f,
                "a certificate of {certificate} bytes with signer fields of {signer}, past the \
                 {MAX_GLOBAL_CERTIFICATE_BYTES} and {MAX_GLOBAL_SIGNER_BYTES} they take"
            ),
            Self::TooLarge(bytes) => write!(
                f,
                "a proposal of at least {bytes} bytes, past the {MAX_FETCHED_GLOBAL_BYTES} a \
                 GLOBAL frame takes"
            ),
        }
    }
}

/// Counts what the encoded GLOBAL frame `data` carries, without allocating,
/// and refuses it past [`MAX_GLOBAL_FRAME_ITEMS`],
/// [`MAX_GLOBAL_CERTIFICATE_BYTES`], [`MAX_GLOBAL_SIGNER_BYTES`] or
/// [`MAX_FETCHED_GLOBAL_BYTES`], or malformed as far as it reads. Every
/// occurrence of a field is counted, as the decoder merges them.
pub fn check_fetched_global_frame(data: &[u8]) -> Result<FrameItems, FetchedGlobalRefusal> {
    let mut items = FrameItems::default();
    let (mut certificate, mut signer) = (0, 0);
    let mut frame = WireReader::new(data);
    while !frame.is_empty() {
        match frame.varint32()? {
            // `header` (1).
            10 => {
                let (certified, beside) = signature_bytes(frame.len_delimited()?)?;
                certificate += certified;
                signer += beside;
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
    if certificate > MAX_GLOBAL_CERTIFICATE_BYTES
        || (certificate > 0 && signer > MAX_GLOBAL_SIGNER_BYTES)
    {
        return Err(FetchedGlobalRefusal::Signature {
            certificate,
            signer,
        });
    }
    let bytes = encoded_frame_bytes(data, certificate).ok_or(FetchedGlobalRefusal::Malformed)?;
    if bytes > MAX_FETCHED_GLOBAL_BYTES {
        return Err(FetchedGlobalRefusal::TooLarge(bytes));
    }
    Ok(items)
}

/// Bytes of the certificate the encoded GLOBAL header `header` carries, the
/// `signature` (1) of its `public_key_signature_bls48581` (11) when a
/// finalizer wrapped one there, and of that field's rest.
fn signature_bytes(header: &[u8]) -> Result<(usize, usize), FrameRefusal> {
    let (mut certificate, mut all) = (0, 0);
    let mut header = WireReader::new(header);
    while !header.is_empty() {
        match header.varint32()? {
            90 => {
                let field = header.len_delimited()?;
                all += field.len();
                let mut signature = WireReader::new(field);
                while !signature.is_empty() {
                    match signature.varint32()? {
                        10 => {
                            let bytes = signature.len_delimited()?;
                            if unwrap_cert_from_header(bytes).is_some() {
                                certificate += bytes.len();
                            }
                        }
                        tag => signature.skip(tag)?,
                    }
                }
            }
            tag => header.skip(tag)?,
        }
    }
    Ok((certificate, all - certificate))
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
    use quil_cw_consensus::app_cert::wrap_cert_for_header;
    use quil_types::proto::application::{TraversalProof, TraversalSubProof};
    use quil_types::proto::compute::{CodeExecute, ExecuteOperation};
    use quil_types::proto::global::message_request::Request;
    use quil_types::proto::global::{
        GlobalFrameHeader, MessageBundle, MessageRequest, ProverKick, ProverLeave,
    };
    use quil_types::proto::keys::{Bls48581AggregateSignature, Bls48581g2PublicKey};

    /// The largest header a release writes, with a certificate of
    /// `certificate` bytes, its wrapping included (none for 0), and a signer
    /// key of `key`.
    fn header(certificate: usize, key: usize) -> GlobalFrameHeader {
        let wrapping = wrap_cert_for_header(&[]).len();
        let signature = certificate
            .checked_sub(wrapping)
            .map(|bytes| wrap_cert_for_header(&vec![7; bytes]))
            .unwrap_or_default();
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
                signature,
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

    /// A frame of 100,000 bundles and requests measuring `bytes`, with a
    /// certificate of 4,096 members, under the largest header.
    fn largest(bytes: usize) -> Vec<u8> {
        const CERTIFICATE: usize = 4096 * 700;
        let of = |padding: usize| {
            let mut requests = vec![MessageRequest::default(); MAX_GLOBAL_FRAME_ITEMS - 1];
            requests[0].request = Some(Request::CommitteeHandoff(vec![11; padding]));
            encoded(header(CERTIFICATE, 897), requests)
        };
        let near = bytes - (1 << 20);
        let measure = |data: &[u8]| encoded_frame_bytes(data, CERTIFICATE).unwrap();
        let data = of(near + bytes - measure(&of(near)));
        assert_eq!(measure(&data), bytes);
        data
    }

    /// A frame as large as a committee finalizes on every bound at once is
    /// admitted: 100,000 bundles and requests, the longest encoding, a
    /// certificate of 4,096 members and the largest header. One byte more
    /// beside the certificate is refused.
    #[test]
    fn the_largest_genuine_global_frame_is_admitted() {
        assert_eq!(
            check_fetched_global_frame(&largest(MAX_FETCHED_GLOBAL_BYTES))
                .map(|items| items.total()),
            Ok(MAX_GLOBAL_FRAME_ITEMS),
            "GLOBAL-FETCH-HONEST: the largest genuine frame was refused"
        );
        assert_eq!(
            check_fetched_global_frame(&largest(MAX_FETCHED_GLOBAL_BYTES + 1)),
            Err(FetchedGlobalRefusal::TooLarge(MAX_FETCHED_GLOBAL_BYTES + 1)),
            "GLOBAL-FETCH-BYTES: a frame past the bound was admitted"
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
    /// within what members hold a proposal to.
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
        assert!(canonical <= MAX_GLOBAL_FRAME_BYTES, "{canonical} bytes");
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

    /// One item past the bound, a signer key padded beside a certificate and
    /// a certificate past its decoder's limit are each refused, split over
    /// two occurrences or not.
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
            (700, MAX_GLOBAL_SIGNER_BYTES),
            (MAX_GLOBAL_CERTIFICATE_BYTES + 1, 0),
        ] {
            assert!(
                matches!(
                    check_fetched_global_frame(&encoded(header(certificate, key), Vec::new())),
                    Err(FetchedGlobalRefusal::Signature { .. })
                ),
                "GLOBAL-FETCH-SIGNER: a {certificate}-byte certificate beside a {key}-byte key \
                 was admitted"
            );
        }
        let twice = |key: usize| {
            let mut data = encoded(header(700, key), Vec::new());
            data.extend(encoded(header(700, key), Vec::new()));
            check_fetched_global_frame(&data)
        };
        assert!(twice(0).is_ok());
        assert!(matches!(
            twice(MAX_GLOBAL_SIGNER_BYTES / 2),
            Err(FetchedGlobalRefusal::Signature { .. })
        ));
    }

    /// Repeated fields inside a request are what the item count misses: two
    /// bytes each encoded and a `Vec` decoded. The bound on bytes holds them.
    #[test]
    fn a_fetched_global_frame_of_repeated_fields_is_bounded_by_its_bytes() {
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
            "GLOBAL-FETCH-REPEATED: {} encoded bytes were admitted",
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
