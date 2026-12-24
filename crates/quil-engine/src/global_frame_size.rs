//! The size of a GLOBAL frame, one measure for the members that vote on it
//! and for those that execute it once it is certified.
//!
//! A member votes on the canonical bytes its leader sent, which carry no
//! certificate, and bounds their length. Every later check of the same frame
//! (executing it as a parent, publishing it, capturing a child of it) holds
//! the decoded frame, by then with its certificate. A larger measure there
//! would refuse a frame that is final, which nothing can replace. So would
//! one of the encoded frame a peer answers a fetch with, which is measured
//! before it is decoded ([`encoded_frame_bytes`]).
use std::sync::LazyLock;

use quil_execution::global_intrinsic::{
    conversions::ShardCertificateForm, frame_header::fee_total_from_bytes,
};
use quil_types::decode_cost::DecodeCost;
use quil_types::proto::global::{
    message_request::Request, FrameHeader, GlobalFrame, GlobalFrameHeader, MessageRequest,
};

/// A GLOBAL frame as the code that bounds it holds it.
#[derive(Clone, Copy)]
pub(crate) enum GlobalFrameForm<'a> {
    /// The canonical bytes a leader sends and members vote on.
    Wire(&'a [u8]),
    /// The decoded frame, with or without its certificate.
    Decoded(&'a GlobalFrame),
}

impl GlobalFrameForm<'_> {
    /// Whether the frame is at most `max` bytes.
    pub(crate) fn fits(self, max: usize) -> bool {
        self.bytes() <= max
    }

    /// The canonical bytes the frame was voted on with: their number for
    /// [`Self::Wire`], and for [`Self::Decoded`] never more than it.
    ///
    /// A decoded frame is measured by arithmetic on its field lengths,
    /// without encoding or copying it: one step a request, as its protobuf
    /// length costs. Only what the canonical encoder writes and the frame's
    /// proof or requests root covers is counted: a copy of the frame fetched
    /// from a peer may hold more in its other fields, and is the same final
    /// frame. The certificate is not counted. The requests that make frames
    /// large (token operations, committee handoffs, presence reports, storage
    /// epoch proofs, shard frame headers) are counted in full. The others
    /// are counted as an absent request, the least any of them is written
    /// as: one that cannot be converted is written so, and a leader may send
    /// the rest in a form shorter than this node would write. Their exact
    /// size is not in the decoded frame, and an estimate above it could
    /// refuse a frame that members voted for. The voter's own check of the
    /// wire bytes has already bounded them.
    pub(crate) fn bytes(self) -> usize {
        match self {
            Self::Wire(bytes) => bytes.len(),
            Self::Decoded(frame) => decoded(frame),
        }
    }
}

/// What decoding a GLOBAL frame takes, and the fields its encoding has.
pub(crate) static GLOBAL_FRAME_COST: LazyLock<DecodeCost> = LazyLock::new(|| {
    DecodeCost::of("quilibrium.node.global.pb.GlobalFrame")
        .expect("the embedded descriptors hold the GLOBAL frame")
});

/// [`GlobalFrameForm::bytes`] for a frame still in its protobuf encoding,
/// `certificate` bytes of it its certificate: never more than the canonical
/// bytes it was voted on with, and `None` where it is malformed. Read in
/// place, without allocating.
///
/// Both forms write the contents of every `bytes` field alike. The canonical
/// one writes a length for each element of a list, where the protobuf's may
/// take two bytes, and text as the bytes it was before it was made UTF-8,
/// which can be a third of what the protobuf holds
/// ([`DecodeCost::content_bytes`]). Unlike a decoded frame's measure this
/// counts requests of every kind, and the fields that nothing covers: the
/// voter's check of the wire bytes has not bounded what a peer answers.
pub(crate) fn encoded_frame_bytes(data: &[u8], certificate: usize) -> Option<usize> {
    let bytes = GLOBAL_FRAME_COST.content_bytes(data).ok()?;
    Some(usize::try_from(bytes).ok()?.saturating_sub(certificate))
}

const U32: usize = 4;
const U64: usize = 8;
/// A request's length prefix, type and payload length.
const REQUEST_FRAMING: usize = 3 * U32;

fn sum(parts: impl IntoIterator<Item = usize>) -> usize {
    parts.into_iter().fold(0, usize::saturating_add)
}

/// A length-prefixed field.
fn field(bytes: &[u8]) -> usize {
    U32 + bytes.len()
}

/// An absent request: its zero length.
const ABSENT: usize = U32;

/// A counted list of length-prefixed fields.
fn fields(list: &[Vec<u8>]) -> usize {
    U32 + sum(list.iter().map(|bytes| field(bytes)))
}

fn decoded(frame: &GlobalFrame) -> usize {
    // Type, header length, bundle count.
    3 * U32
        + frame.header.as_ref().map_or(0, global_header)
        + sum(frame.requests.iter().map(|bundle| {
            // Length, type, request count, timestamp.
            3 * U32 + U64 + sum(bundle.requests.iter().map(request))
        }))
}

fn global_header(h: &GlobalFrameHeader) -> usize {
    sum([
        // Type, frame number, rank, timestamp, difficulty.
        2 * U32 + 3 * U64,
        field(&h.output),
        field(&h.parent_selector),
        // The frame's proof covers these commitments joined, not how many
        // they are or where each ends.
        U32 + sum(h.global_commitments.iter().map(Vec::len)),
        field(&h.prover_tree_commitment),
        field(&h.requests_root),
        fields(&h.prover_tree_aux_roots),
        // The prover, which neither the proof nor the certificate covers.
        U32,
        // The certificate, empty in the bytes voted on.
        U32,
        if h.world_state_size != 0 { U64 } else { 0 },
    ])
}

fn request(request: &MessageRequest) -> usize {
    match &request.request {
        None => ABSENT,
        Some(Request::TokenOperation(op)) => {
            // One the encoder does not take is written as absent.
            if quil_execution::token_intrinsic::wire::domain(&op.canonical_bytes).is_ok() {
                REQUEST_FRAMING + op.canonical_bytes.len()
            } else {
                ABSENT
            }
        }
        // Invalid bytes in these fail the encoding of their whole bundle.
        Some(
            Request::CommitteeHandoff(bytes)
            | Request::PresenceReport(bytes)
            | Request::StorageEpochProof(bytes),
        ) => REQUEST_FRAMING + bytes.len(),
        Some(Request::Shard(header)) => REQUEST_FRAMING + shard_header(header),
        // See `GlobalFrameForm::bytes`. Named one by one, so that a new kind
        // is placed on purpose.
        Some(
            Request::Join(_)
            | Request::Leave(_)
            | Request::Pause(_)
            | Request::Resume(_)
            | Request::Confirm(_)
            | Request::Reject(_)
            | Request::Kick(_)
            | Request::Update(_)
            | Request::TokenDeploy(_)
            | Request::TokenUpdate(_)
            | Request::HypergraphDeploy(_)
            | Request::HypergraphUpdate(_)
            | Request::VertexAdd(_)
            | Request::VertexRemove(_)
            | Request::HyperedgeAdd(_)
            | Request::HyperedgeRemove(_)
            | Request::ComputeDeploy(_)
            | Request::ComputeUpdate(_)
            | Request::CodeDeploy(_)
            | Request::CodeExecute(_)
            | Request::CodeFinalize(_)
            | Request::AltShardUpdate(_)
            | Request::SeniorityMerge(_)
            | Request::ShardSplit(_)
            | Request::ShardMerge(_),
        ) => ABSENT,
    }
}

/// A shard frame header's canonical length, or that of the shortest form its
/// parser takes when that is less.
fn shard_header(h: &FrameHeader) -> usize {
    let relays = fee_total_from_bytes(&h.fee_total) != 0
        || !h.settlements.is_empty()
        || !h.accumulator.is_empty()
        || !h.spends.is_empty();
    let attested = !h.storage_attestation.is_empty();
    // The fields after the certificate may be left out together.
    let trailer =
        relays || attested || h.global_frame_number != 0 || !h.storage_attestation_root.is_empty();
    sum([
        // Type, frame number, rank, timestamp, difficulty, fee vote.
        2 * U32 + 4 * U64,
        field(&h.address),
        field(&h.output),
        field(&h.parent_selector),
        field(&h.requests_root),
        fields(&h.state_roots),
        field(&h.prover),
        U32 + ShardCertificateForm::of(h.public_key_signature_bls48581.as_ref()).canonical_len(),
        if trailer {
            field(&h.storage_attestation_root) + U64
        } else {
            0
        },
        if relays {
            // Tag and fee total.
            1 + 16 + field(&h.settlements) + field(&h.accumulator) + field(&h.spends)
        } else {
            0
        },
        if attested {
            field(&h.storage_attestation)
        } else {
            0
        },
    ])
}

#[cfg(test)]
#[path = "global_frame_size_tests.rs"]
mod tests;
