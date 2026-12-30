//! What a worker's canonical GLOBAL request is: for the master that takes it,
//! and for the log lines of both.

use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
use quil_execution::global_intrinsic::handoff::presence::PresenceReport;
use quil_execution::global_intrinsic::handoff::{TYPE_COMMITTEE_HANDOFF, TYPE_PRESENCE_REPORT};
use quil_execution::global_intrinsic::persistent_storage::CapacityMessage;
use quil_execution::global_intrinsic::storage_epoch_proof::{
    StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
};

use crate::storage_epoch_batch::{SeatMessage, TYPE_SEAT_WITNESS};

/// The sector precommit or certificate in a storage epoch proof's bytes, or
/// why they hold none; `None` for a request of another type.
pub fn capacity(request: &[u8]) -> Option<Result<CapacityMessage, String>> {
    (request.get(..4)? == TYPE_STORAGE_EPOCH_PROOF.to_be_bytes()).then(|| {
        let proof =
            StorageEpochProof::from_canonical_bytes(request).map_err(|error| error.to_string())?;
        CapacityMessage::decode(&proof)
    })
}

/// The kind of a worker's request and the full shard filter it names: none
/// for a kind that names no shard, or a request that cannot be read.
pub fn describe(request: &[u8]) -> (&'static str, String) {
    let prefix = request
        .get(..4)
        .and_then(|prefix| prefix.try_into().ok())
        .map(u32::from_be_bytes);
    match prefix {
        Some(TYPE_FRAME_HEADER) => (
            "reward_proof",
            FrameHeader::from_canonical_bytes(request)
                .map(|header| hex::encode(header.address))
                .unwrap_or_default(),
        ),
        Some(TYPE_PRESENCE_REPORT) => (
            "presence_report",
            PresenceReport::from_canonical_bytes(request)
                .map(|report| hex::encode(report.filter))
                .unwrap_or_default(),
        ),
        Some(TYPE_COMMITTEE_HANDOFF) => ("committee_handoff", String::new()),
        Some(TYPE_STORAGE_EPOCH_PROOF) => {
            let kind = match capacity(request) {
                Some(Ok(message)) if message.proof.is_empty() => "capacity_precommit",
                Some(Ok(_)) => "capacity_certificate",
                _ => "storage_epoch_proof",
            };
            (kind, String::new())
        }
        Some(TYPE_SEAT_WITNESS) => (
            "storage_seat_part",
            match SeatMessage::from_bytes(request) {
                Ok(SeatMessage::Part(seat)) => hex::encode(seat.part.shard_filter),
                Ok(SeatMessage::Announce(_, key) | SeatMessage::Withdraw(_, key)) => {
                    hex::encode(key.filter)
                }
                Err(_) => String::new(),
            },
        ),
        _ => ("other", String::new()),
    }
}
