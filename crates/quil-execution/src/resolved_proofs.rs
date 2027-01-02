//! Confidential proofs resolved when they are queued and verified later. A
//! verdict holds whatever the state, so the job carries the policy, the
//! worker and the operations, never a manager: by its turn the state that
//! asked may be closed, and another one may refuse what that state admits.
use super::*;
#[cfg(feature = "native-proof")]
use crate::token_intrinsic::dispatch::{executing_cached_only, TokenPolicy};
#[cfg(feature = "native-proof")]
use quil_lattice_ct::confidential::relation::backend::worker_client::WorkerVerifier;
#[cfg(feature = "native-proof")]
use std::cell::RefCell;

/// The confidential operations of one message as a queue verifies them at a
/// later turn, without reading state
/// ([`ExecutionEngineManager::resolve_proofs`], [`MissesScope::missed`]).
pub struct ResolvedProofs {
    #[cfg(feature = "native-proof")]
    policy: TokenPolicy,
    #[cfg(feature = "native-proof")]
    worker: WorkerVerifier,
    /// `(address, bytes, type)` of each to verify.
    #[cfg(feature = "native-proof")]
    operations: Vec<(Vec<u8>, Vec<u8>, u32)>,
    /// Whether one was left out as refused, without a verdict here.
    #[cfg(feature = "native-proof")]
    left_out: bool,
}

impl ResolvedProofs {
    /// Verify the operations without a verdict here, paced by `pacing`.
    pub fn verify(&self, pacing: &PreverifyPacing<'_>) -> PreverifyCounts {
        #[cfg(feature = "native-proof")]
        {
            // A cached-only execution verifies nothing, here either.
            if executing_cached_only() {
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

/// One confidential proof a cached-only execution missed.
pub struct MissedProof {
    /// The operation's identity: its application, type and bytes.
    pub digest: [u8; 32],
    /// The operation's bytes.
    pub bytes: usize,
    /// It alone, ready to verify.
    pub proofs: ResolvedProofs,
}

/// One confidential operation of a GLOBAL frame as a vote on it asks
/// ([`ExecutionEngineManager::vote_operations`]).
pub struct VoteOperation {
    /// Its identity, as [`MissedProof::digest`].
    pub digest: [u8; 32],
    /// Its bytes.
    pub bytes: usize,
    /// Which of the asked bundles carries it.
    pub bundle: usize,
    /// Where it stands here, alone: never [`ConfidentialStanding::Clear`].
    pub standing: ConfidentialStanding,
    /// It alone, ready to verify, when it is uncached.
    pub proofs: Option<ResolvedProofs>,
}

/// What a cached-only execution on this thread missed so far.
#[cfg(feature = "native-proof")]
#[derive(Default)]
struct Misses {
    /// The operations without a verdict its pre-verification saw, in
    /// execution order ([`ExecutionEngineManager::uncached_proofs`]).
    seen: Option<ResolvedProofs>,
    /// The one it stopped at.
    stopped_at: Option<(Vec<u8>, Vec<u8>, u32)>,
}

#[cfg(feature = "native-proof")]
thread_local! {
    static MISSES: RefCell<Option<Misses>> = const { RefCell::new(None) };
}

/// [`cached_only_scope`], recording what the execution misses, as it routes
/// and judges it. Nobody routes or judges the proofs again: on another state
/// the answer may differ.
pub fn recorded_misses_scope() -> MissesScope {
    #[cfg(feature = "native-proof")]
    MISSES.set(Some(Misses::default()));
    MissesScope {
        _cached_only: cached_only_scope(),
    }
}

/// The scope of [`recorded_misses_scope`].
#[must_use = "cached-only execution ends when the guard is dropped"]
pub struct MissesScope {
    _cached_only: CachedOnlyScope,
}

impl MissesScope {
    /// End the scope: what the execution missed, the proof it stopped at
    /// first, then those its pre-verification saw. Each once. Empty without
    /// a proof worker.
    pub fn missed(self) -> Vec<MissedProof> {
        #[cfg(feature = "native-proof")]
        {
            let Some(Misses {
                seen: Some(seen),
                stopped_at,
            }) = MISSES.take()
            else {
                return Vec::new();
            };
            let mut digests = std::collections::HashSet::new();
            stopped_at
                .into_iter()
                .chain(seen.operations)
                .filter_map(|operation| {
                    let digest = operation_digest(&operation);
                    digests.insert(digest).then(|| MissedProof {
                        digest,
                        bytes: operation.1.len(),
                        proofs: ResolvedProofs {
                            policy: seen.policy,
                            worker: seen.worker.clone(),
                            operations: vec![operation],
                            left_out: false,
                        },
                    })
                })
                .collect()
        }
        #[cfg(not(feature = "native-proof"))]
        Vec::new()
    }

    /// End the scope: the proof the execution stopped at, alone. What its
    /// pre-verification saw besides may be refused by state, unchecked.
    pub fn stopped(self) -> Option<MissedProof> {
        #[cfg(feature = "native-proof")]
        {
            let Misses { seen, stopped_at } = MISSES.take()?;
            let (seen, operation) = (seen?, stopped_at?);
            Some(MissedProof {
                digest: operation_digest(&operation),
                bytes: operation.1.len(),
                proofs: ResolvedProofs {
                    policy: seen.policy,
                    worker: seen.worker.clone(),
                    operations: vec![operation],
                    left_out: false,
                },
            })
        }
        #[cfg(not(feature = "native-proof"))]
        None
    }
}

impl Drop for MissesScope {
    fn drop(&mut self) {
        #[cfg(feature = "native-proof")]
        MISSES.set(None);
    }
}

/// Record that this thread's cached-only execution stopped at the
/// operation `bytes` of `application`: its type leads its bytes.
#[cfg(feature = "native-proof")]
pub(crate) fn stopped_at(application: &[u8; 32], bytes: &[u8]) {
    let Some(tp) = bytes.first_chunk::<4>() else {
        return;
    };
    MISSES.with_borrow_mut(|misses| {
        if let Some(misses) = misses {
            let operation = (
                application.to_vec(),
                bytes.to_vec(),
                u32::from_be_bytes(*tp),
            );
            misses.stopped_at.get_or_insert(operation);
        }
    });
}

/// The identity of one operation, apart from any message's digest.
#[cfg(feature = "native-proof")]
fn operation_digest((address, bytes, tp): &(Vec<u8>, Vec<u8>, u32)) -> [u8; 32] {
    use sha3::Digest;
    let mut hash = sha3::Sha3_256::new();
    hash.update(b"quil/token/missed/v1\0");
    // The application: an address may go on past it.
    hash.update(address.get(..32).unwrap_or(address));
    hash.update(tp.to_le_bytes());
    hash.update(bytes);
    hash.finalize().into()
}

impl ExecutionEngineManager {
    /// The identity, as [`MissedProof::digest`], of each confidential
    /// operation of bundle `canonical` executed at `address`: each once, in
    /// execution order. None without the native proof feature.
    pub fn confidential_operation_digests(address: &[u8], canonical: &[u8]) -> Vec<[u8; 32]> {
        #[cfg(feature = "native-proof")]
        {
            let pair = (address.to_vec(), canonical.to_vec());
            let mut seen = std::collections::HashSet::new();
            TokenExecutionEngine::confidential_operations(std::slice::from_ref(&pair))
                .iter()
                .map(operation_digest)
                .filter(|digest| seen.insert(*digest))
                .collect()
        }
        #[cfg(not(feature = "native-proof"))]
        {
            let _ = (address, canonical);
            Vec::new()
        }
    }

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
            let (policy, worker) = self.token_verifier()?;
            let mut operations = self.token_operations(bundles, |_| false);
            let mut left_out = false;
            operations.retain(|(address, bytes, tp)| {
                let refused = self.proof_refused(&policy.network, address, bytes, *tp, frame);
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
        #[cfg(not(feature = "native-proof"))]
        {
            let _ = (frame, bundles);
            None
        }
    }

    /// Where each confidential operation of `bundles`, executed by `frame`,
    /// stands on this node, in execution order. Judged one by one, so that a
    /// rejected operation hides no unchecked one, as it does in
    /// [`Self::confidential_standing_for`]. An application without an engine
    /// here refuses its operations, though an earlier one of the frame may
    /// deploy it.
    pub fn vote_operations(
        &self,
        frame: ExecutingFrame,
        bundles: &[(Vec<u8>, Vec<u8>)],
    ) -> Vec<VoteOperation> {
        #[cfg(feature = "native-proof")]
        {
            let verifier = self.token_verifier();
            let mut asked = Vec::new();
            for (bundle, pair) in bundles.iter().enumerate() {
                let deployed = self.select_engine(&pair.0).is_ok();
                for operation in
                    self.token_operations(std::slice::from_ref(pair), |address| address.len() >= 32)
                {
                    let digest = operation_digest(&operation);
                    let bytes = operation.1.len();
                    let mut proofs = None;
                    let standing = match &verifier {
                        None => ConfidentialStanding::NoVerifier,
                        Some((policy, worker)) => {
                            let (address, body, tp) = &operation;
                            if policy.verdict_rejected(address, body, *tp) {
                                ConfidentialStanding::Rejected
                            } else if policy.verdict_cached(address, body, *tp) {
                                ConfidentialStanding::Cached
                            } else if !deployed
                                || self.proof_refused(&policy.network, address, body, *tp, frame)
                            {
                                ConfidentialStanding::Refused
                            } else {
                                proofs
                                    .insert(ResolvedProofs {
                                        policy: *policy,
                                        worker: worker.clone(),
                                        operations: vec![operation],
                                        left_out: false,
                                    })
                                    .standing()
                            }
                        }
                    };
                    asked.push(VoteOperation {
                        digest,
                        bytes,
                        bundle,
                        standing,
                        proofs,
                    });
                }
            }
            asked
        }
        #[cfg(not(feature = "native-proof"))]
        {
            let _ = (frame, bundles);
            Vec::new()
        }
    }

    /// Whether this state refuses a confidential operation of `bundles`,
    /// executed by `frame`, whatever its verdict: a verdict judges the proof
    /// alone, and execution skips what state refuses. What an earlier
    /// operation of `frame` would lift is refused too. `false` without a
    /// proof worker.
    pub fn state_refuses(&self, frame: ExecutingFrame, bundles: &[(Vec<u8>, Vec<u8>)]) -> bool {
        #[cfg(feature = "native-proof")]
        {
            let Some((policy, _)) = self.token_verifier() else {
                return false;
            };
            self.token_operations(bundles, |address| address.len() >= 32)
                .iter()
                .any(|(address, bytes, tp)| {
                    self.select_engine(address).is_err()
                        || self.proof_refused(&policy.network, address, bytes, *tp, frame)
                })
        }
        #[cfg(not(feature = "native-proof"))]
        {
            let _ = (frame, bundles);
            false
        }
    }

    /// Record the uncached proofs of `bundles`, which `frame` executes on
    /// this state next, when this thread records its misses.
    #[cfg(feature = "native-proof")]
    pub(super) fn record_uncached(&self, frame: ExecutingFrame, bundles: &[(Vec<u8>, Vec<u8>)]) {
        if MISSES.with_borrow(Option::is_some) {
            let seen = self.uncached_proofs(frame, bundles);
            MISSES.with_borrow_mut(|misses| {
                if let Some(misses) = misses {
                    misses.seen = seen;
                }
            });
        }
    }

    /// The confidential operations of `bundles` without a verdict here, in
    /// execution order. What this state refuses stays in, as an earlier
    /// operation of `frame` may lift it (it deploys the application,
    /// publishes the root); what the bytes alone refuse is left out. `None`
    /// without a proof worker.
    #[cfg(feature = "native-proof")]
    fn uncached_proofs(
        &self,
        frame: ExecutingFrame,
        bundles: &[(Vec<u8>, Vec<u8>)],
    ) -> Option<ResolvedProofs> {
        let (policy, worker) = self.token_verifier()?;
        // An application without an engine here may be a token `frame`
        // deploys.
        let mut operations = self.token_operations(bundles, |address| address.len() >= 32);
        operations.retain(|(address, bytes, tp)| {
            !policy.verdict_cached(address, bytes, *tp)
                && !Self::refused_in_any_state(&policy.network, address, bytes, *tp, frame)
        });
        Some(ResolvedProofs {
            policy,
            worker,
            operations,
            left_out: false,
        })
    }

    /// Whether confidential proofs are verified by a worker process here.
    /// Without one no verdict on them is kept.
    pub fn has_proof_worker(&self) -> bool {
        #[cfg(feature = "native-proof")]
        {
            self.token_verifier().is_some()
        }
        #[cfg(not(feature = "native-proof"))]
        false
    }

    /// The token engine's policy and worker.
    #[cfg(feature = "native-proof")]
    pub(super) fn token_verifier(&self) -> Option<(TokenPolicy, WorkerVerifier)> {
        self.engines
            .read()
            .ok()?
            .get("token")
            .and_then(|engine| engine.as_any())
            .and_then(|engine| engine.downcast_ref::<TokenExecutionEngine>())
            .and_then(TokenExecutionEngine::token_verifier)
    }

    /// The confidential operations of the `bundles` the token engine
    /// executes, or of an address without an engine that is `undeployed`.
    #[cfg(feature = "native-proof")]
    fn token_operations(
        &self,
        bundles: &[(Vec<u8>, Vec<u8>)],
        undeployed: impl Fn(&[u8]) -> bool,
    ) -> Vec<(Vec<u8>, Vec<u8>, u32)> {
        let routed: Vec<_> = bundles
            .iter()
            .filter(|(address, _)| {
                self.select_engine(address)
                    .map_or_else(|_| undeployed(address), |engine| engine == "token")
            })
            .cloned()
            .collect();
        TokenExecutionEngine::confidential_operations(&routed)
    }

    /// Whether `frame` refuses confidential operation `bytes` (type `tp`) of
    /// `address` before its proof for its bytes and its anchor alone,
    /// whatever state it executes on.
    #[cfg(feature = "native-proof")]
    fn refused_in_any_state(
        network: &[u8; 32],
        address: &[u8],
        bytes: &[u8],
        tp: u32,
        frame: ExecutingFrame,
    ) -> bool {
        use crate::token_intrinsic::{shield, spend_entries};
        use quil_lattice_ct::confidential::shield::AnyShield;
        let Some(Ok(application)) = address.get(..32).map(<[u8; 32]>::try_from) else {
            return false;
        };
        let anchor = frame.anchor_floor_now();
        Self::refused_by_bytes(network, &application, tp, bytes, anchor).is_some()
            || Self::claim_refused_by(frame, network, &application, tp, bytes)
            || (spend_entries::commits_globally(&application, tp)
                && spend_entries::check_coin_owners(network, &application, tp, bytes).is_err())
            || (tp == crate::token_engine::TYPE_LATTICE_SHIELD
                && AnyShield::decode(bytes, network, &application)
                    .is_ok_and(|tx| shield::check_authorization(&tx).is_err()))
    }
}
