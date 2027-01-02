//! What a GLOBAL proposal on a parent this archive has not published leaves out.
//!
//! An archive moves the application shards a GLOBAL frame's shard headers name
//! only when that frame publishes. A private execution of an unpublished frame
//! executes the headers without moving their shards. So an operation whose
//! execution reads shard sizes or application state, a *reader*, gives another
//! result here than on an archive that published that frame, and the prover
//! root the next proposal declares parts from theirs. The leader proposes at
//! once without its readers; they stay pending for a frame whose leader owns
//! the parent.
use quil_types::consensus::ProverRegistry;
use quil_types::proto::global::message_request::Request;

use crate::frame_materializer::{
    bundle_token_reward_domain, decoded_global_route, note_registry_unreadable,
};
use crate::global_finalization::settles_when_published;

/// Held-message bucket: the message reads application state, and this archive
/// does not own the parent frame ([`owns`]).
pub(crate) const PARENT_NOT_OWNED: &str =
    "reads application state, and this archive has not published the parent frame";

/// Whether published frame `frame` settled here, `settled` being the highest
/// frame that did, or `None` where publication moves no shards. A frame before
/// the follow executed tip frame has no such mark, and none is asked of it.
pub(crate) fn settled_here(frame: u64, settled: Option<u64>) -> bool {
    !settles_when_published(frame) || settled.is_none_or(|settled| settled >= frame)
}

/// Whether this archive holds the state that executing frame `number` leaves
/// on every archive: it executed the frame, its execution cursor being
/// `cursor`, and the frame settled. The caller checked that the proposal
/// descends from the frame at the cursor. A frame known final is not owned by
/// that alone, nor is a held certificate or a candidate.
pub(crate) fn owns(number: u64, cursor: u64, settled: Option<u64>) -> bool {
    number <= cursor && settled_here(number, settled)
}

/// Whether executing `raw` in GLOBAL frame `frame_number` reads shard sizes or
/// application state: it carries a shard frame header, whose reward reads the
/// sizes of its shard and of the world, or a shard split, whose children are
/// sized from their parent, or GLOBAL executes it in an application whose
/// shard no committee covers. A QUIL reward mint changes GLOBAL state only.
///
/// Every shard counts as moved by the parent, whichever its headers name. One
/// that does not decode is no reader: validation refuses it. One whose route
/// an unreadable prover registry hides is: nothing shows it stays in GLOBAL.
pub(crate) fn reads_application_state(
    raw: &[u8],
    frame_number: u64,
    pricing_network: u8,
    registry: &dyn ProverRegistry,
) -> bool {
    let Ok(bundle) = crate::consensus_wire::decode_message_bundle_at(raw, Some(frame_number))
    else {
        return false;
    };
    if bundle.requests.iter().any(|request| {
        matches!(
            request.request,
            Some(Request::Shard(_) | Request::ShardSplit(_))
        )
    }) {
        return true;
    }
    bundle_token_reward_domain(&bundle).is_none()
        && decoded_global_route(&bundle, frame_number, pricing_network, registry)
            .inspect_err(|error| note_registry_unreadable("proposal", frame_number, error))
            .map_or(true, |route| route != quil_execution::domains::GLOBAL)
}
