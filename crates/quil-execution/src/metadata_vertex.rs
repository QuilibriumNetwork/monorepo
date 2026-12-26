//! A hypergraph application's metadata vertex holds the configuration and
//! schema its owner deployed. From the strict validation epoch
//! ([`quil_types::consensus::MAINNET_STRICT_VALIDATION_EPOCH`]) execution
//! refuses a vertex write or removal at that address, and with it the whole
//! bundle.
//!
//! An application shard's frame is judged by its GLOBAL anchor, which its
//! leader picks among the GLOBAL frames its voters hold. A voter whose own
//! latest GLOBAL frame has reached the epoch therefore refuses a proposal
//! anchored before it that carries an op [`writes_metadata_vertex`] finds,
//! and leaders and admission leave such bundles out once the epoch is set.

use crate::hypergraph_intrinsic::canonical::{TYPE_HYPERGRAPH_DEPLOYMENT, TYPE_HYPERGRAPH_UPDATE};
use crate::hypergraph_intrinsic::dispatch::{decode_and_validate, DispatchedMessage};
use crate::message_envelope::CanonicalMessageBundle;

/// Whether this network has a strict validation epoch, reached or not.
pub fn strict_validation_scheduled() -> bool {
    quil_types::consensus::strict_validation_epoch() != u64::MAX
}

/// Whether `bundle`, a canonical message bundle routed to `routing`, carries
/// a vertex write or removal that execution refuses from the strict
/// validation epoch and runs before it, when `routing` selects the
/// hypergraph engine (only it runs these ops; see
/// [`crate::ExecutionEngineManager::routes_to_hypergraph`]): one at the
/// metadata address of the application it is routed to. An op that does not
/// decode, or names another domain or a system-managed one, is refused on
/// both sides of the epoch, so it is not counted. An application holding an
/// owner key refuses the op on both sides too, but the bundle does not show
/// that key, so its op is counted.
pub fn writes_metadata_vertex(routing: &[u8], bundle: &[u8]) -> bool {
    // A shard's filter extends its application's 32-byte address.
    let Some(application) = routing.get(..32) else {
        return false;
    };
    if [
        &crate::domains::GLOBAL,
        &crate::domains::COMPUTE,
        &crate::domains::QUIL_TOKEN,
    ]
    .iter()
    .any(|system| application == &system[..])
    {
        return false;
    }
    let Ok(bundle) = CanonicalMessageBundle::from_canonical_bytes(bundle) else {
        return false;
    };
    bundle.requests.iter().flatten().any(|request| {
        let prefix = request.inner_type_prefix;
        if !crate::hypergraph_engine::is_hypergraph_type_prefix(prefix)
            || matches!(prefix, TYPE_HYPERGRAPH_DEPLOYMENT | TYPE_HYPERGRAPH_UPDATE)
        {
            return false;
        }
        let (domain, address) = match decode_and_validate(&request.inner_bytes) {
            Ok(DispatchedMessage::VertexAdd(op)) => (op.domain, op.data_address),
            Ok(DispatchedMessage::VertexRemove(op)) => (op.domain, op.data_address),
            _ => return false,
        };
        domain == application && address == crate::hypergraph_state::HYPERGRAPH_METADATA_ADDRESS
    })
}
