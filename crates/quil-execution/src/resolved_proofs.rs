//! Confidential proofs resolved when they are queued and verified later. A
//! verdict holds whatever the state, so the job carries the policy, the
//! worker and the operations, never a manager: by its turn the state that
//! asked may be closed, and another one may refuse what that state admits.
use super::*;

/// The confidential operations of one message as a queue verifies them at a
/// later turn, without reading state
/// ([`ExecutionEngineManager::resolve_proofs`],
/// [`ExecutionEngineManager::resolve_ancestor_proofs`]).
pub struct ResolvedProofs {
    #[cfg(feature = "native-proof")]
    policy: crate::token_intrinsic::dispatch::TokenPolicy,
    #[cfg(feature = "native-proof")]
    worker: quil_lattice_ct::confidential::relation::backend::worker_client::WorkerVerifier,
    /// `(address, bytes, type)` of each to verify.
    #[cfg(feature = "native-proof")]
    operations: Vec<(Vec<u8>, Vec<u8>, u32)>,
    /// Whether one was left out as refused, without a verdict here.
    #[cfg(feature = "native-proof")]
    left_out: bool,
}

/// Whether an operation `(network, address, bytes, type)` is refused before
/// its proof.
#[cfg(feature = "native-proof")]
type Refusal<'a> = dyn Fn(&[u8; 32], &[u8], &[u8], u32) -> bool + 'a;

impl ResolvedProofs {
    /// Verify the operations without a verdict here, paced by `pacing`.
    pub fn verify(&self, pacing: &PreverifyPacing<'_>) -> PreverifyCounts {
        #[cfg(feature = "native-proof")]
        {
            // A cached-only execution verifies nothing, here either.
            if crate::token_intrinsic::dispatch::executing_cached_only() {
                return PreverifyCounts::default();
            }
            TokenExecutionEngine::preverify_operations(
                self.policy,
                &self.worker,
                &self.operations,
                pacing,
            )
        }
        #[cfg(not(feature = "native-proof"))]
        {
            let _ = pacing;
            PreverifyCounts::default()
        }
    }

    /// Where the operations stand by their verdicts here:
    /// [`ConfidentialStanding::Refused`] when only those left out lack one.
    pub fn standing(&self) -> ConfidentialStanding {
        #[cfg(feature = "native-proof")]
        {
            let policy = &self.policy;
            if self
                .operations
                .iter()
                .any(|(address, bytes, tp)| policy.verdict_rejected(address, bytes, *tp))
            {
                return ConfidentialStanding::Rejected;
            }
            let uncached: Vec<_> = self
                .operations
                .iter()
                .filter(|(address, bytes, tp)| !policy.verdict_cached(address, bytes, *tp))
                .map(|(_, bytes, tp)| OperationEstimate {
                    bytes: bytes.len(),
                    floor_secs: crate::token_intrinsic::dispatch::verify_floor_secs(bytes, *tp),
                })
                .collect();
            if !uncached.is_empty() {
                ConfidentialStanding::Uncached(uncached)
            } else if self.left_out {
                ConfidentialStanding::Refused
            } else {
                ConfidentialStanding::Cached
            }
        }
        #[cfg(not(feature = "native-proof"))]
        ConfidentialStanding::NoVerifier
    }
}

impl ExecutionEngineManager {
    /// The confidential operations of `bundles`, executed by `frame`, that
    /// this state does not refuse before their proof: what
    /// [`Self::confidential_standing_for`] judged, now, for a verification
    /// that runs once this state may be gone. `None` when none is left, and
    /// without a proof worker.
    pub fn resolve_proofs(
        &self,
        frame: ExecutingFrame,
        bundles: &[(Vec<u8>, Vec<u8>)],
    ) -> Option<ResolvedProofs> {
        #[cfg(feature = "native-proof")]
        {
            let routed = |address: &[u8]| self.select_engine(address).is_ok_and(|e| e == "token");
            self.resolve(bundles, &routed, &|network, address, bytes, tp| {
                self.proof_refused(network, address, bytes, tp, frame)
            })
        }
        #[cfg(not(feature = "native-proof"))]
        {
            let _ = (frame, bundles);
            None
        }
    }

    /// The confidential operations of `bundles`, of GLOBAL frame `frame`,
    /// an unfinalized ancestor of a proposal. An earlier operation of the
    /// ancestry may lift what this state refuses (deploy the application,
    /// publish the root), so only what their bytes alone refuse is left
    /// out. A committee certified the frame: a sender chooses nothing here.
    /// `None` when none is left, and without a proof worker.
    pub fn resolve_ancestor_proofs(
        &self,
        frame: u64,
        bundles: &[(Vec<u8>, Vec<u8>)],
    ) -> Option<ResolvedProofs> {
        #[cfg(feature = "native-proof")]
        {
            // An application without an engine here may be a token the
            // ancestry deploys.
            let routed = |address: &[u8]| {
                self.select_engine(address)
                    .map_or(address.len() >= 32, |engine| engine == "token")
            };
            let anchor = ExecutingFrame::Global(frame).anchor_floor_now();
            self.resolve(bundles, &routed, &|network, address, bytes, tp| {
                Self::refused_in_any_state(network, address, bytes, tp, anchor)
            })
        }
        #[cfg(not(feature = "native-proof"))]
        {
            let _ = (frame, bundles);
            None
        }
    }

    /// The operations of the `bundles` whose address is `routed` that are
    /// not `refused(network, address, bytes, type)`.
    #[cfg(feature = "native-proof")]
    fn resolve(
        &self,
        bundles: &[(Vec<u8>, Vec<u8>)],
        routed: &dyn Fn(&[u8]) -> bool,
        refused: &Refusal<'_>,
    ) -> Option<ResolvedProofs> {
        let (policy, worker) = self
            .engines
            .read()
            .ok()?
            .get("token")
            .and_then(|engine| engine.as_any())
            .and_then(|engine| engine.downcast_ref::<TokenExecutionEngine>())
            .and_then(TokenExecutionEngine::token_verifier)?;
        let bundles: Vec<_> = bundles
            .iter()
            .filter(|(address, _)| routed(address))
            .cloned()
            .collect();
        let mut left_out = false;
        let mut operations = TokenExecutionEngine::confidential_operations(&bundles);
        operations.retain(|(address, bytes, tp)| {
            let refused = refused(&policy.network, address, bytes, *tp);
            left_out |= refused && !policy.verdict_cached(address, bytes, *tp);
            !refused
        });
        (!operations.is_empty()).then_some(ResolvedProofs {
            policy,
            worker,
            operations,
            left_out,
        })
    }

    /// Whether the global venue refuses confidential operation `bytes` (type
    /// `tp`) of `address` before its proof for its bytes alone, whatever
    /// state it executes on, at the lowest anchor `anchor`.
    #[cfg(feature = "native-proof")]
    fn refused_in_any_state(
        network: &[u8; 32],
        address: &[u8],
        bytes: &[u8],
        tp: u32,
        anchor: Option<u64>,
    ) -> bool {
        use crate::token_intrinsic::{shield, spend_entries};
        use quil_lattice_ct::confidential::shield::AnyShield;
        let Some(Ok(application)) = address.get(..32).map(<[u8; 32]>::try_from) else {
            return false;
        };
        Self::refused_by_bytes(network, &application, tp, bytes, anchor).is_some()
            || (spend_entries::commits_globally(&application, tp)
                && spend_entries::check_coin_owners(network, &application, tp, bytes).is_err())
            || (tp == crate::token_engine::TYPE_LATTICE_SHIELD
                && AnyShield::decode(bytes, network, &application)
                    .is_ok_and(|tx| shield::check_authorization(&tx).is_err()))
    }
}
