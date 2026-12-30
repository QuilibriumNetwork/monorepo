//! QCT3 token operations, configuration, state adapters and transparent migration.

#[cfg(feature = "confidential-tokens")]
pub mod cost;
pub mod wire;

pub mod accumulator_header;
#[cfg(feature = "confidential-tokens")]
pub mod coin_blocks;
#[cfg(all(feature = "confidential-tokens", feature = "native-proof"))]
pub mod commit_apply;
#[cfg(feature = "native-proof")]
pub mod commit_verify;
pub mod config;
pub mod config_resolver;
pub mod constants;
pub mod conversions;
#[cfg(feature = "native-proof")]
pub mod custom_mint;
#[cfg(feature = "native-proof")]
pub mod delivery;
pub mod deploy;
#[cfg(feature = "native-proof")]
pub mod dispatch;
pub mod entitlement;
#[cfg(feature = "confidential-tokens")]
pub mod escrow;
#[cfg(feature = "confidential-tokens")]
pub mod global_accumulator;
#[cfg(feature = "confidential-tokens")]
pub mod global_commit;
pub mod legacy_migration;
pub mod materialize;
pub mod metadata_schema;
#[cfg(feature = "native-proof")]
pub mod mint;
#[cfg(feature = "confidential-tokens")]
pub mod mint_authorization;
pub mod mint_authorization_witness;
#[cfg(feature = "native-proof")]
pub mod mint_claim;
#[cfg(feature = "native-proof")]
pub mod pending_claim;
pub mod rdf_schema;
pub mod reward_witness;
#[cfg(feature = "confidential-tokens")]
pub mod roots;
#[cfg(feature = "confidential-tokens")]
pub mod scan;
#[cfg(feature = "confidential-tokens")]
pub mod settlement_claim;
pub mod settlement_record;
#[cfg(feature = "confidential-tokens")]
pub mod shard_accumulator;
#[cfg(feature = "native-proof")]
pub mod shield;
pub mod signature;
#[cfg(feature = "native-proof")]
pub mod spend_entries;
pub mod spend_relay;
#[cfg(feature = "confidential-tokens")]
pub mod spent;
pub mod spent_check;
#[cfg(feature = "confidential-tokens")]
pub mod state;
#[cfg(feature = "confidential-tokens")]
pub mod summary_tree;
#[cfg(feature = "confidential-tokens")]
pub mod witness_index;
#[cfg(feature = "confidential-tokens")]
pub mod witnesses;

// Re-export all types for convenience
pub use config::{
    Authority, FeeBasisStruct, TokenConfiguration, TokenMintStrategy, TYPE_AUTHORITY,
    TYPE_FEE_BASIS_STRUCT, TYPE_TOKEN_CONFIGURATION, TYPE_TOKEN_MINT_STRATEGY,
};
pub use deploy::{TokenDeploy, TokenUpdate, TYPE_TOKEN_DEPLOY, TYPE_TOKEN_UPDATE};

pub use constants::{
    TYPE_LATTICE_MINT, TYPE_LATTICE_MINT_CLAIM, TYPE_LATTICE_PENDING, TYPE_LATTICE_PENDING_CLAIM,
    TYPE_LATTICE_SETTLEMENT, TYPE_LATTICE_SHIELD, TYPE_LATTICE_TRANSACTION,
};

// Re-export the crate-wide canonical cursor helpers.
pub(crate) mod cursor {
    pub use crate::canonical_cursor::*;
}

// Retired operation codes remain recognizable so execution rejects them.
pub use constants::{TYPE_MINT_TRANSACTION, TYPE_PENDING_TRANSACTION, TYPE_TRANSACTION};

/// Whether operations of type `tp` commit through the global frame; false in
/// builds without native proofs, which relay nothing.
pub fn spend_entries_relayed(tp: u32) -> bool {
    #[cfg(feature = "native-proof")]
    {
        spend_entries::is_relayed(tp)
    }
    #[cfg(not(feature = "native-proof"))]
    {
        let _ = tp;
        false
    }
}

/// What the error of every verification without a verdict begins with; the
/// proof worker's own error follows.
pub(crate) const PROOF_WORKER_ERROR: &str = "token proof worker: ";

/// The error of a verification refused for want of a free proof-worker slot:
/// local contention, neither a verdict nor a fault of the operation or of the
/// frame carrying it.
pub const PROOF_WORKER_BUSY: &str = "token proof worker: Busy";

/// Whether `error` is [`PROOF_WORKER_BUSY`].
pub fn is_proof_worker_busy(error: &quil_types::error::QuilError) -> bool {
    matches!(error, quil_types::error::QuilError::ExecutionUnavailable(message) if message == PROOF_WORKER_BUSY)
}

/// The error of a verification whose proof-worker child overran its deadline
/// and was killed: local unavailability like [`PROOF_WORKER_BUSY`], never a
/// verdict, and nothing is cached. The next verification of the operation
/// gets the whole `proofWorker.wallTimeoutSecs`.
pub const PROOF_WORKER_TIMEOUT: &str = "token proof worker: Process(Timeout)";

/// Whether `error` is [`PROOF_WORKER_TIMEOUT`].
pub fn is_proof_worker_timeout(error: &quil_types::error::QuilError) -> bool {
    matches!(error, quil_types::error::QuilError::ExecutionUnavailable(message) if message == PROOF_WORKER_TIMEOUT)
}

/// Whether `error` is a proof check that gave no verdict: no proof worker was
/// free, or the check overran its deadline.
pub fn proof_unanswered(error: &quil_types::error::QuilError) -> bool {
    is_proof_worker_busy(error) || is_proof_worker_timeout(error)
}

/// Whether `error` is a proof check that gave no verdict because the proof
/// worker crashed or could not run: any worker error but the two of
/// [`proof_unanswered`], which end by themselves.
pub fn is_proof_worker_failed(error: &quil_types::error::QuilError) -> bool {
    matches!(error, quil_types::error::QuilError::ExecutionUnavailable(message)
        if message.starts_with(PROOF_WORKER_ERROR))
        && !proof_unanswered(error)
}

#[cfg(test)]
thread_local! {
    /// Test only: the index, among the token requests this thread runs next,
    /// of the one the proof worker refuses busy ([`refused_by_test_hook`]).
    static REFUSE_TOKEN_REQUEST: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

/// Test only: make the `index`th token request this thread runs next (0 the
/// first) read as refused by a busy proof worker, before any of its writes;
/// `None` disarms it.
#[cfg(test)]
pub(crate) fn refuse_token_request_for_test(index: Option<usize>) {
    REFUSE_TOKEN_REQUEST.with(|refuse| refuse.set(index));
}

/// Test only: the busy refusal [`refuse_token_request_for_test`] armed for
/// this token request, counting it off.
#[cfg(test)]
pub(crate) fn refused_by_test_hook() -> Option<quil_types::error::QuilError> {
    REFUSE_TOKEN_REQUEST.with(|refuse| match refuse.get()? {
        0 => {
            refuse.set(None);
            Some(quil_types::error::QuilError::ExecutionUnavailable(
                PROOF_WORKER_BUSY.into(),
            ))
        }
        left => {
            refuse.set(Some(left - 1));
            None
        }
    })
}

/// The error of a materialization put off while its frame's confidential
/// proofs verify on a background thread: the frame is fine, the engine keeps
/// running, and the materialization is retried once the verdicts are cached.
pub const PROOF_VERIFICATION_PENDING: &str =
    "token proofs of this frame are verifying in the background";

/// Whether `error` is [`PROOF_VERIFICATION_PENDING`].
pub fn is_proof_verification_pending(error: &quil_types::error::QuilError) -> bool {
    matches!(error, quil_types::error::QuilError::ExecutionUnavailable(message) if message == PROOF_VERIFICATION_PENDING)
}

/// The error of a refund executed before its escrow's refund deadline at the
/// executing frame's GLOBAL anchor, the deadline at most
/// [`constants::REFUSED_FOR_NOW_HORIZON`] frames past it.
pub const REFUND_BEFORE_DEADLINE: &str = "pending claim: refund before global deadline";

/// The error of a mint claim, mint or delivery citing a GLOBAL frame past the
/// executing frame's anchor, at most [`constants::REFUSED_FOR_NOW_HORIZON`]
/// frames past it. The message goes on with the cited frame and the anchor.
pub const FUTURE_REWARD_FRAME: &str = "mint: future global reward frame";

/// The error of a mint whose reward root cites a GLOBAL frame past the
/// executing frame's anchor, at most [`constants::REFUSED_FOR_NOW_HORIZON`]
/// frames past it.
pub const MINT_FUTURE_ROOT: &str = "mint: reward root of a future global frame";

/// The error of a batch shield executed before the batch shield frame.
pub const BATCH_SHIELDS_INACTIVE: &str = "shield: batch shields are not active yet";

/// The error of a shield whose source coin holds the signing key's owner in
/// its migrated form, executed before the migrated owner frame.
pub const SOURCE_OWNER_BEFORE_MIGRATION: &str =
    "shield: source owner in its migrated form before the migrated owner frame";

/// The error of an operation that needs the executing frame's GLOBAL anchor
/// in a frame naming none. The message goes on with the operation.
pub const NO_GLOBAL_ANCHOR: &str = "requires the frame's global anchor";

/// [`NO_GLOBAL_ANCHOR`] for `operation`.
pub(crate) fn no_global_anchor(operation: &str) -> quil_types::error::QuilError {
    quil_types::error::QuilError::InvalidArgument(format!("{NO_GLOBAL_ANCHOR} ({operation})"))
}

/// The refusals of an operation that a frame with a later GLOBAL anchor, or
/// one naming an anchor, may take: an application shard keeps such a bundle
/// collectable, behind every bundle not so refused, instead of consuming it.
/// A sender can name a frame just past the anchor, so a kept bundle must not
/// ride ahead of others. Each depends on the frame's anchor, which the
/// frame's leader picks; one that depends on a frame the operation names
/// counts only within [`constants::REFUSED_FOR_NOW_HORIZON`] of the anchor,
/// so a bundle naming a far frame is consumed at once. A refusal that a
/// later anchor keeps, or one that starts only from an activation frame
/// (owner canonicality), is not one of them.
const REFUSED_FOR_NOW: [&str; 6] = [
    REFUND_BEFORE_DEADLINE,
    FUTURE_REWARD_FRAME,
    MINT_FUTURE_ROOT,
    BATCH_SHIELDS_INACTIVE,
    SOURCE_OWNER_BEFORE_MIGRATION,
    NO_GLOBAL_ANCHOR,
];

/// Whether `error` refuses an operation only at the executing frame's GLOBAL
/// anchor (one of the refusals listed above).
pub fn is_refused_only_at_this_anchor(error: &quil_types::error::QuilError) -> bool {
    let quil_types::error::QuilError::InvalidArgument(message) = error else {
        return false;
    };
    REFUSED_FOR_NOW
        .iter()
        .any(|refusal| message.starts_with(refusal))
}

/// The refusals of an operation that pays less than the growth of state it
/// is priced for. Each goes on with what it pays and the price
/// ([`below_dynamic_cost`]).
pub(crate) const SETTLEMENT_BELOW_COST: &str =
    "settlement claim: settlement below the bundle's dynamic cost";
pub(crate) const QUIL_FEE_BELOW_COST: &str =
    "token dispatcher: QUIL fee below operation's dynamic cost";

/// `refusal` of an operation paying `paid` where its growth costs `price`.
pub(crate) fn below_dynamic_cost(
    refusal: &str,
    paid: u128,
    price: &num_bigint::BigInt,
) -> quil_types::error::QuilError {
    quil_types::error::QuilError::InvalidArgument(format!("{refusal}: pays {paid} of {price}"))
}

/// Whether `error` refuses an operation, priced at the fee vote `vote` its
/// frame's leader picked, for a payment that covers the price at the lowest
/// vote a leader may pick: the next leader's vote may take it. The price of
/// growth is a multiple of the vote (`pricing::fee_multiplier_for_cost`).
pub fn is_refused_only_at_this_vote(error: &quil_types::error::QuilError, vote: u64) -> bool {
    use num_bigint::BigInt;
    let quil_types::error::QuilError::InvalidArgument(message) = error else {
        return false;
    };
    let Some((paid, price)) = [SETTLEMENT_BELOW_COST, QUIL_FEE_BELOW_COST]
        .iter()
        .find_map(|refusal| message.strip_prefix(refusal)?.strip_prefix(": pays "))
        .and_then(|amounts| amounts.split_once(" of "))
    else {
        return false;
    };
    let (Ok(paid), Ok(price)) = (paid.parse::<BigInt>(), price.parse::<BigInt>()) else {
        return false;
    };
    price * crate::fee_vote::MIN_FEE_MULTIPLIER_VOTE <= paid * vote
}

/// SHA3-256 of an operation's bytes: the id the global commit decides it by.
pub fn global_commit_tx_id(operation: &[u8]) -> [u8; 32] {
    use sha3::Digest;
    sha3::Sha3_256::digest(operation).into()
}

/// Poseidon type markers of one family, by the 32-byte context or domain each
/// binds. A marker costs about 0.66 ms and depends on nothing else, and a coin
/// scan decodes every vertex of an application: rehashing one marker for each
/// of an archive's QUIL vertices held GLOBAL 945,000 for hours (2026-10-28).
/// Only successful results are kept, as for the state discriminators.
pub(crate) struct MarkerCache(std::sync::Mutex<Vec<([u8; 32], [u8; 32])>>);

/// Contexts one family keeps: one per network and application in use.
const MARKER_CONTEXTS: usize = 64;

impl MarkerCache {
    pub(crate) const fn new() -> Self {
        Self(std::sync::Mutex::new(Vec::new()))
    }

    /// `poseidon(preimage())`, the marker of `context`: computed once per
    /// 32-byte context, and every time for any other length.
    pub(crate) fn get(
        &self,
        context: &[u8],
        preimage: impl FnOnce() -> Vec<u8>,
    ) -> quil_types::error::Result<[u8; 32]> {
        let Ok(key) = <[u8; 32]>::try_from(context) else {
            return quil_crypto::poseidon::hash_bytes_to_32(&preimage());
        };
        if let Some((_, marker)) = self.entries().iter().find(|(held, _)| *held == key) {
            return Ok(*marker);
        }
        let marker = quil_crypto::poseidon::hash_bytes_to_32(&preimage())?;
        let mut entries = self.entries();
        if !entries.iter().any(|(held, _)| *held == key) {
            if entries.len() >= MARKER_CONTEXTS {
                entries.remove(0);
            }
            entries.push((key, marker));
        }
        Ok(marker)
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, Vec<([u8; 32], [u8; 32])>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(all(test, feature = "native-proof"))]
mod uncitable_citation_tests;

#[cfg(test)]
mod tests {
    use super::MarkerCache;

    /// A cached marker is the Poseidon hash of its preimage, per context, for
    /// contexts of other lengths and after older contexts are dropped.
    #[test]
    fn a_cached_marker_is_its_hash() {
        static MARKERS: MarkerCache = MarkerCache::new();
        let preimage = |context: &[u8]| {
            let mut bytes = b"marker\0".to_vec();
            bytes.extend_from_slice(context);
            bytes
        };
        let direct =
            |context: &[u8]| quil_crypto::poseidon::hash_bytes_to_32(&preimage(context)).unwrap();
        let contexts: Vec<[u8; 32]> = (0..=super::MARKER_CONTEXTS as u8)
            .map(|i| [i; 32])
            .collect();
        for _ in 0..2 {
            for context in &contexts {
                assert_eq!(
                    MARKERS.get(context, || preimage(context)).unwrap(),
                    direct(context)
                );
            }
        }
        assert_ne!(direct(&contexts[0]), direct(&contexts[1]));
        let short = [5u8; 7];
        assert_eq!(
            MARKERS.get(&short, || preimage(&short)).unwrap(),
            direct(&short)
        );
        assert!(MARKERS.entries().len() <= super::MARKER_CONTEXTS);
    }
}
