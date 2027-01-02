use std::sync::Arc;

use num_bigint::BigInt;
use prost::Message as _;
use quil_types::crypto::InclusionProver;
use quil_types::error::{QuilError, Result};
use quil_types::execution::{ProcessMessageResult, ShardExecutionEngine};
use quil_types::proto::global::message_request::Request as MessageRequestInner;
use quil_types::proto::{global, node};

use crate::domains;
use crate::hypergraph_intrinsic::dispatch as hg_dispatch;
use crate::message_envelope::{
    CanonicalMessageBundle, CanonicalMessageRequest, TYPE_MESSAGE_BUNDLE, TYPE_MESSAGE_REQUEST,
};

/// Shared helper: decode `bytes` as a prost-encoded `MessageRequest`
/// (the wire format clients use for the consensus RPCs), confirm the
/// oneof variant routes to the engine identified by `engine_name`,
/// and return the proto. The `accepts` predicate inspects the inner
/// variant — each engine impl supplies its own accept set so the
/// dispatcher stays type-safe.
/// Refuse a token configuration whose mint policy names a classical authority
/// key. Application authority is post-quantum only;
/// checked on deploy and on update, so neither path can install one.
fn check_post_quantum_token_config(
    config: &crate::token_intrinsic::TokenConfiguration,
) -> Result<()> {
    if config.mint_strategy.is_empty() {
        return Ok(());
    }
    let strategy = crate::token_intrinsic::config::TokenMintStrategy::from_canonical_bytes(
        &config.mint_strategy,
    )?;
    crate::token_intrinsic::config_resolver::StaticTokenConfigResolver::check_post_quantum_authority(
        &strategy,
    )
}

fn decode_proto_message_request_for_engine<F>(
    bytes: &[u8],
    accepts: F,
    engine_name: &'static str,
) -> Result<global::MessageRequest>
where
    F: FnOnce(&Option<MessageRequestInner>) -> bool,
{
    let req = global::MessageRequest::decode(bytes).map_err(|e| {
        QuilError::InvalidArgument(format!(
            "{} prove: decode MessageRequest proto failed: {e}",
            engine_name
        ))
    })?;
    if !accepts(&req.request) {
        return Err(QuilError::InvalidArgument(format!(
            "{} prove: oneof variant does not route to this engine",
            engine_name
        )));
    }
    Ok(req)
}

/// Engine type discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineType {
    Global,
    Token,
    Compute,
    Hypergraph,
}

impl EngineType {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Global => "global",
            Self::Token => "token",
            Self::Compute => "compute",
            Self::Hypergraph => "hypergraph",
        }
    }
}

/// Execution venue supplied by the manager. Global materialization also routes
/// uncovered applications here; covered applications execute in app mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionMode {
    Global,
    Application,
}

#[path = "engine_fork.rs"]
mod execution_fork;

/// Global execution engine — handles prover joins/leaves, shard management,
/// and global state transitions.
pub struct GlobalExecutionEngine {
    /// Held so the engine can commit request trees once global inclusion
    /// proving is wired in; the intrinsic does its own committing today.
    #[allow(dead_code)]
    inclusion_prover: Arc<dyn InclusionProver>,
    intrinsic: Option<crate::global_intrinsic::intrinsic::GlobalIntrinsic>,
    crdt: Option<Arc<quil_hypergraph::HypergraphCrdt>>,
    /// The HypergraphState used for invoke_step materialization.
    /// Created lazily when the CRDT is available.
    state: Option<Arc<crate::hypergraph_state::HypergraphState>>,
    /// [`Self::local_seal_verdict`]'s judged proofs, by sha256 of a proof's
    /// bytes: a match or a mismatch is a fact of this archive's copies at a
    /// pinned snapshot, so the voter and the next leader reuse it; a miss is
    /// not kept, as the copy may arrive. Cleared at [`SEAL_VERDICTS_HELD`].
    seal_verdicts: Arc<std::sync::Mutex<SealVerdicts>>,
    /// The sampled values and bindings those judgements settled, so one
    /// that a deadline or read budget cut short resumes in the next frame.
    seal_judgements: Arc<crate::global_intrinsic::storage_binding::Judgements>,
}

type SealVerdicts =
    std::collections::HashMap<[u8; 32], crate::global_intrinsic::storage_binding::LocalVerdict>;

/// Judged seal proofs a GLOBAL engine keeps, a few hundred KiB at most;
/// past it the cache starts over.
pub const SEAL_VERDICTS_HELD: usize = 4096;

impl GlobalExecutionEngine {
    pub fn new(inclusion_prover: Arc<dyn InclusionProver>) -> Self {
        Self {
            inclusion_prover,
            intrinsic: None,
            crdt: None,
            state: None,
            seal_verdicts: Default::default(),
            seal_judgements: Default::default(),
        }
    }

    /// Install the prover_registry + reward_issuance + hypergraph
    /// dependencies that `invoke_frame_header` needs to actually
    /// mutate state. Without this call, FrameHeader requests
    /// (shard-coverage attributions) reach `invoke_frame_header` but
    /// return `Ok(())` early — no `LastActiveFrameNumber` advance, no
    /// reward distribution, no eviction tracking. Mirrors Go's
    /// `materializer.NewProverShardUpdateMaterializer` wiring.
    ///
    /// The hypergraph dep is needed for `shard_metadata_for_address`
    /// (the per-ring reward calculation reads state size / shard
    /// count from the CRDT). It's normally available because the
    /// engine was built `new_with_intrinsic(.., crdt)`, but the
    /// intrinsic's internal hypergraph slot is separate from the
    /// engine's `crdt` field and has to be set independently.
    pub fn install_frame_header_deps(
        &mut self,
        prover_registry: Arc<dyn quil_types::consensus::ProverRegistry>,
        reward_issuance: Arc<dyn quil_types::consensus::RewardIssuance>,
        bls_constructor: Arc<dyn quil_types::crypto::BlsConstructor>,
        inclusion_prover: Arc<dyn quil_types::crypto::InclusionProver>,
        frame_prover: Arc<dyn quil_types::crypto::FrameProver>,
    ) {
        if let Some(intrinsic) = self.intrinsic.take() {
            let mut updated = intrinsic
                .with_frame_header_deps(prover_registry, reward_issuance)
                .with_frame_prover(frame_prover);
            if let Some(crdt) = self.crdt.clone() {
                updated = updated.with_kick_verify_deps(bls_constructor, crdt, inclusion_prover);
            }
            self.intrinsic = Some(updated);
        }
    }

    /// Install the config the unified-tree split reset needs at the flag day: the
    /// archive KEEP-set (records that survive the drop) and the network's QUIL
    /// genesis shard-prefix set (the grid is rebuilt to it). See
    /// [`crate::global_intrinsic::intrinsic::GlobalIntrinsic::maybe_apply_split_reset`].
    /// Archive-materializing nodes only; without it the reset no-ops and the node
    /// syncs the post-reset state.
    pub fn install_split_reset_config(
        &mut self,
        archive_prover_addresses: Arc<std::collections::HashSet<Vec<u8>>>,
        reset_genesis_prefixes: Arc<Vec<Vec<u32>>>,
    ) {
        if let Some(intrinsic) = self.intrinsic.take() {
            self.intrinsic = Some(
                intrinsic
                    .with_archive_prover_addresses(archive_prover_addresses)
                    .with_reset_genesis_prefixes(reset_genesis_prefixes),
            );
        }
    }

    /// Install only the `frame_prover` on the intrinsic. This is the
    /// minimum needed to verify frame-header attestations
    /// (`verify_frame_header_signature` in `GlobalIntrinsic::validate`);
    /// the broader `install_frame_header_deps` also wires
    /// materializer-side registry/issuance/kick deps and is only needed
    /// on nodes that locally materialize global frames (archives).
    /// Non-archive masters call this so the archive-poller callback can
    /// validate frame headers without taking on archive-only
    /// materialization. (ProverJoin no longer requires a VDF proof.)
    pub fn install_frame_prover(&mut self, frame_prover: Arc<dyn quil_types::crypto::FrameProver>) {
        if let Some(intrinsic) = self.intrinsic.take() {
            self.intrinsic = Some(intrinsic.with_frame_prover(frame_prover));
        }
    }

    /// Create with full dependencies for real signature verification
    /// and state materialization.
    pub fn new_with_intrinsic(
        inclusion_prover: Arc<dyn InclusionProver>,
        key_manager: Arc<dyn quil_types::crypto::KeyManager>,
        crdt: Arc<quil_hypergraph::HypergraphCrdt>,
        clock_store: Arc<dyn quil_types::store::ClockStore>,
        shards_store: Option<Arc<dyn quil_types::store::ShardsStore>>,
        shards_db: Option<Arc<dyn quil_types::store::KvDb>>,
    ) -> Self {
        let state = Arc::new(crate::hypergraph_state::HypergraphState::new(crdt.clone()));
        let mut intrinsic = crate::global_intrinsic::intrinsic::GlobalIntrinsic::new(key_manager)
            .with_clock_store(clock_store);
        // Shard split/merge topology changes only persist/apply when BOTH the
        // shards store and its KvDb are wired (see GlobalIntrinsic::with_shards_*).
        if let Some(s) = shards_store {
            intrinsic = intrinsic.with_shards_store(s);
        }
        if let Some(db) = shards_db {
            intrinsic = intrinsic.with_shards_db(db);
        }
        Self {
            inclusion_prover,
            intrinsic: Some(intrinsic),
            crdt: Some(crdt),
            state: Some(state),
            seal_verdicts: Default::default(),
            seal_judgements: Default::default(),
        }
    }

    /// Apply epoch-aligned shard topology changes (split/merge) that have reached
    /// their E+2 effective epoch, ONCE per global frame — decoupled from
    /// `invoke_frame_header` so a staged `PendingShardChange` flips deterministically
    /// at its boundary even when NO app-shard `FrameHeader` is materialized in the
    /// frame. (Field failure mode: `apply_due_shard_changes` was reachable ONLY from
    /// `invoke_frame_header`, so when app-shard header flow to the global chain
    /// stalled, the flip never fired at the due frame and the split re-proposed
    /// forever.) Writes go onto the frame's state changeset; `state.commit()` pushes
    /// them into the in-memory CRDT trees exactly like `process_message`, so the
    /// materializer's `commit_frame` flushes them durably. No-op when the
    /// intrinsic/state is absent or nothing is due.
    pub fn apply_due_shard_changes(&self, frame_number: u64) -> Result<()> {
        if let (Some(intrinsic), Some(state)) = (&self.intrinsic, &self.state) {
            let checkpoint = state.changeset_len();
            let start = std::time::Instant::now();
            let sections = crate::step_timing::collect_alone();
            let result = (|| {
                intrinsic.apply_due_shard_changes(frame_number, state)?;
                // A cutover reset supersedes any topology applied in this frame.
                intrinsic.maybe_apply_split_reset(frame_number, state)?;
                state.commit()
            })();
            if let Err(error) = result {
                state.rollback_to(checkpoint);
                return Err(error);
            }
            if start.elapsed().as_millis() > 500 {
                tracing::warn!(
                    frame = frame_number,
                    ms = start.elapsed().as_millis() as u64,
                    changeset = state.changeset_len(),
                    sections = %longest_sections(sections),
                    "shard maintenance staging is slow"
                );
            }
            // CRDT staging owns both forest and metadata writes until the frame
            // transaction succeeds. The message changeset can now be cleared.
            state.abort();
        }
        Ok(())
    }
}

/// The longest sections of a slow pass, as `name entered×ms`. Sections
/// nest, so an outer section's time includes its inner ones. Empty when the
/// frame's own collection holds them.
fn longest_sections(sections: Option<crate::step_timing::Collection>) -> String {
    let mut sections = sections.map(|s| s.finish()).unwrap_or_default();
    sections.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(b.0)));
    sections
        .iter()
        .take(8)
        .map(|(name, entered, total)| format!("{name} {entered}×{} ms", total.as_millis()))
        .collect::<Vec<_>>()
        .join(", ")
}

impl GlobalExecutionEngine {
    /// Credit this global frame's token fees to its prover. Rides the same
    /// pre-commit hook shape as `apply_due_shard_changes`: the credit is staged into the CRDT and the
    /// materializer's `commit_frame` flushes it durably.
    pub fn credit_global_frame_fees(
        &self,
        frame_number: u64,
        prover_public_key: &[u8],
        fee_total: u128,
    ) -> Result<bool> {
        let (Some(ref intrinsic), Some(ref state)) = (&self.intrinsic, &self.state) else {
            return Ok(false);
        };
        let credited = intrinsic.credit_global_frame_fees(
            frame_number,
            prover_public_key,
            fee_total,
            state,
        )?;
        if credited {
            state.commit()?;
            state.abort();
        }
        Ok(credited)
    }
}

impl GlobalExecutionEngine {
    /// What this archive's own copies say of the values sealed by the
    /// storage epoch proofs in a GLOBAL `message` (a bundle or a request),
    /// folded as one seal's bindings are: a mismatch over a miss over a
    /// match. For a leader choosing what to propose and a voter judging a
    /// proposal; execution never reads it. A message without such a proof
    /// matches; one this node cannot judge misses, as does every sampled
    /// value not yet compared once `deadline` has passed, so a caller's
    /// wait passes it by at most one record's read and one proof's
    /// cryptographic checks. A judgement cut short resumes in the next
    /// call; a miss is due when its proof's latest seal is.
    pub fn local_seal_verdict(
        &self,
        frame_number: u64,
        message: &[u8],
        deadline: Option<std::time::Instant>,
    ) -> crate::global_intrinsic::storage_binding::LocalVerdict {
        use crate::global_intrinsic::storage_binding::LocalVerdict::{Match, Mismatch, Missing};
        use crate::global_intrinsic::storage_binding::Misses;
        use crate::global_intrinsic::storage_epoch_proof::TYPE_STORAGE_EPOCH_PROOF;
        if quil_types::consensus::local_value_epoch() == u64::MAX {
            return Match;
        }
        let tp = message
            .get(..4)
            .and_then(|tp| <[u8; 4]>::try_from(tp).ok())
            .map(u32::from_be_bytes);
        let requests: Vec<CanonicalMessageRequest> = match tp {
            Some(TYPE_MESSAGE_BUNDLE) => CanonicalMessageBundle::from_canonical_bytes(message)
                .map(|bundle| bundle.requests.into_iter().flatten().collect())
                .unwrap_or_default(),
            Some(TYPE_MESSAGE_REQUEST) => CanonicalMessageRequest::from_canonical_bytes(message)
                .map(|request| vec![request])
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        let mut verdict = Match;
        for request in requests
            .iter()
            .filter(|request| request.inner_type_prefix == TYPE_STORAGE_EPOCH_PROOF)
        {
            use sha2::Digest as _;
            let key: [u8; 32] = sha2::Sha256::digest(&request.inner_bytes).into();
            let held = self
                .seal_verdicts
                .lock()
                .ok()
                .and_then(|held| held.get(&key).copied());
            let unjudged = || {
                use crate::global_intrinsic::storage_epoch_proof::StorageEpochProof;
                let due = StorageEpochProof::from_canonical_bytes(&request.inner_bytes)
                    .map_or(0, |proof| proof.local_seal_due());
                Missing(Misses::UNJUDGED).due_at(due)
            };
            let next = match (held, &self.intrinsic) {
                (Some(held), _) => held,
                (None, _) if deadline.is_some_and(|at| std::time::Instant::now() >= at) => {
                    unjudged()
                }
                (None, None) => unjudged(),
                (None, Some(intrinsic)) => {
                    let judged = intrinsic
                        .local_seal_verdict(
                            frame_number,
                            &request.inner_bytes,
                            deadline,
                            Some(&self.seal_judgements),
                        )
                        .unwrap_or_else(|_| unjudged());
                    if !matches!(judged, Missing(_)) {
                        if let Ok(mut held) = self.seal_verdicts.lock() {
                            if held.len() >= SEAL_VERDICTS_HELD {
                                held.clear();
                            }
                            held.insert(key, judged);
                        }
                    }
                    judged
                }
            };
            verdict = verdict.fold(next);
            if verdict == Mismatch {
                return Mismatch;
            }
        }
        verdict
    }
}

impl ShardExecutionEngine for GlobalExecutionEngine {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }

    fn get_name(&self) -> &str {
        "global"
    }

    fn validate_message(&self, frame_number: u64, address: &[u8], message: &[u8]) -> Result<()> {
        if address != domains::GLOBAL {
            return Err(QuilError::InvalidArgument("not a global message".into()));
        }
        if message.len() < 4 {
            return Ok(());
        }
        let mut buf = [0u8; 4];
        buf.copy_from_slice(&message[..4]);
        let tp = u32::from_be_bytes(buf);

        // Helper: validate a single inner op with full signature verification.
        // Loads prover/allocation trees from the CRDT for BLS signature checks.
        let validate_inner = |inner_bytes: &[u8], inner_tp: u32| -> Result<()> {
            if inner_tp == crate::global_intrinsic::handoff::TYPE_PRESENCE_REPORT {
                use crate::global_intrinsic::handoff::presence;
                let op = presence::PresenceOp::from_canonical_bytes(inner_bytes)?;
                op.require_active(frame_number)?;
                let (Some(intrinsic), Some(state)) = (&self.intrinsic, &self.state) else {
                    return Err(QuilError::ExecutionUnavailable(
                        "presence report validation requires authenticated global state".into(),
                    ));
                };
                return intrinsic.verify_presence_op(frame_number, &op, state.as_ref());
            }
            if inner_tp == crate::global_intrinsic::handoff::TYPE_COMMITTEE_HANDOFF {
                let state = self.state.as_ref().ok_or_else(|| {
                    QuilError::ExecutionUnavailable(
                        "handoff validation requires authenticated global state".into(),
                    )
                })?;
                use crate::global_intrinsic::handoff;
                let sealed = handoff::SealSubmission::from_canonical_bytes(inner_bytes)?;
                let verified = match self.intrinsic.as_ref() {
                    Some(intrinsic) => {
                        intrinsic.verify_seal_submission(frame_number, &sealed, state.as_ref())
                    }
                    None if sealed.drain.is_empty() => {
                        handoff::verify_submission(state.as_ref(), frame_number, &sealed.submission)
                            .map(|_| ())
                    }
                    None => Err(QuilError::ExecutionUnavailable(
                        "seal drain headers need the global intrinsic".into(),
                    )),
                };
                handoff::superseded::flush_due(frame_number);
                if let Err(error) = &verified {
                    if matches!(error, QuilError::InvalidArgument(_)) {
                        let executed =
                            handoff::session_tip(state.as_ref(), &sealed.submission.seal.session)
                                .ok()
                                .flatten()
                                .map(|tip| tip.frame);
                        handoff::note_refused_seal(frame_number, &sealed, executed, error);
                    }
                }
                return verified;
            }
            if !crate::global_engine::is_global_type_prefix_at(inner_tp, frame_number) {
                return Ok(()); // not a global op, skip
            }
            if let (Some(ref intrinsic), Some(ref state)) = (&self.intrinsic, &self.state) {
                // From the seniority succession epoch a seniority merge is
                // decided over the GLOBAL state published so far (earlier
                // messages of the frame included), as its execution decides
                // it.
                if inner_tp == crate::global_intrinsic::TYPE_PROVER_SENIORITY_MERGE
                    && quil_types::consensus::seniority_succession_active(frame_number)
                {
                    let op = crate::global_intrinsic::ProverSeniorityMerge::from_canonical_bytes(
                        inner_bytes,
                    )?;
                    let committed =
                        crate::hypergraph_state::HypergraphState::new(state.crdt().clone());
                    return intrinsic.validate_seniority_merge(frame_number, &op, &committed);
                }
                // Extract the prover address from the addressed signature
                // to load the prover and allocation trees.
                let (prover_tree, alloc_tree) =
                    load_trees_for_validation(inner_bytes, inner_tp, state);
                match intrinsic.validate(
                    frame_number,
                    inner_bytes,
                    prover_tree.as_ref(),
                    alloc_tree.as_ref(),
                )? {
                    true => Ok(()),
                    false => Err(QuilError::InvalidArgument(format!(
                        "global: signature verification failed (op={}, prover_tree={}, alloc_tree={})",
                        crate::global_engine::peek_global_message_kind(inner_bytes)
                            .map(|k| format!("{k:?}"))
                            .unwrap_or_else(|_| "unknown".into()),
                        prover_tree.is_some(),
                        alloc_tree.is_some(),
                    ))),
                }
            } else if let Some(ref intrinsic) = self.intrinsic {
                // Intrinsic present but no state — structural only
                match intrinsic.validate(frame_number, inner_bytes, None, None)? {
                    true => Ok(()),
                    false => Err(QuilError::InvalidArgument(format!(
                        "global: signature verification failed (op={}, no-state)",
                        crate::global_engine::peek_global_message_kind(inner_bytes)
                            .map(|k| format!("{k:?}"))
                            .unwrap_or_else(|_| "unknown".into()),
                    ))),
                }
            } else {
                crate::global_engine::peek_global_message_kind(inner_bytes)?;
                Ok(())
            }
        };

        match tp {
            TYPE_MESSAGE_BUNDLE => {
                let bundle = CanonicalMessageBundle::from_canonical_bytes(message)?;
                // A refused request skips its whole bundle: a presence report
                // travels alone, so it neither drops other requests nor rides
                // in with them.
                if bundle.requests.len() != 1
                    && bundle.requests.iter().flatten().any(|request| {
                        request.inner_type_prefix
                            == crate::global_intrinsic::handoff::TYPE_PRESENCE_REPORT
                    })
                {
                    return Err(QuilError::InvalidArgument(
                        "global: a presence report must be its bundle's only request".into(),
                    ));
                }
                for r in bundle.requests.iter().flatten() {
                    validate_inner(&r.inner_bytes, r.inner_type_prefix)?;
                }
                Ok(())
            }
            TYPE_MESSAGE_REQUEST => {
                let req = CanonicalMessageRequest::from_canonical_bytes(message)?;
                validate_inner(&req.inner_bytes, req.inner_type_prefix)
            }
            _ => Err(QuilError::InvalidArgument(
                "global: unsupported message type".into(),
            )),
        }
    }

    fn process_message(
        &self,
        _frame_number: u64,
        _fee_multiplier: &BigInt,
        _address: &[u8],
        message: &[u8],
    ) -> Result<ProcessMessageResult> {
        if message.len() < 4 {
            return Ok(ProcessMessageResult {
                messages: Vec::new(),
                state: Vec::new(),
                seat_parts: Vec::new(),
            });
        }
        let state = self.state.as_deref();
        let checkpoint = state.map_or(0, |state| state.changeset_len());
        let seat_parts =
            invoke_global_message(self.intrinsic.as_ref(), state, _frame_number, message)?;
        // Staging failure must abort frame processing. Successful publication
        // clears the changeset so later requests do not reapply prior writes.
        let _timing = crate::step_timing::section("stage changes");
        publish_execution_changes(state, checkpoint)?;
        Ok(ProcessMessageResult {
            messages: Vec::new(),
            state: Vec::new(),
            seat_parts,
        })
    }

    fn prove(
        &self,
        _domain: &[u8],
        _frame_number: u64,
        message: &[u8],
    ) -> Result<global::MessageRequest> {
        // Client-side helper: decode `message` as a prost-encoded
        // MessageRequest and confirm its oneof variant routes to the
        // global engine. Proving (signature/proof generation) is the
        // caller's responsibility — by the time bytes reach this
        // method they are expected to be a fully-proven request.
        decode_proto_message_request_for_engine(
            message,
            |inner| match inner {
                Some(MessageRequestInner::Join(_))
                | Some(MessageRequestInner::Leave(_))
                | Some(MessageRequestInner::Pause(_))
                | Some(MessageRequestInner::Resume(_))
                | Some(MessageRequestInner::Confirm(_))
                | Some(MessageRequestInner::Reject(_))
                | Some(MessageRequestInner::Kick(_))
                | Some(MessageRequestInner::Update(_))
                | Some(MessageRequestInner::Shard(_))
                | Some(MessageRequestInner::SeniorityMerge(_))
                | Some(MessageRequestInner::CommitteeHandoff(_))
                | Some(MessageRequestInner::PresenceReport(_))
                | Some(MessageRequestInner::StorageEpochProof(_)) => true,
                _ => false,
            },
            "global",
        )
    }

    fn lock(&self, _frame_number: u64, _address: &[u8], _message: &[u8]) -> Result<Vec<Vec<u8>>> {
        // Global ops don't declare lock addresses in the current protocol.
        Ok(Vec::new())
    }

    fn unlock(&self) -> Result<()> {
        Ok(())
    }

    fn get_cost(&self, message: &[u8]) -> Result<BigInt> {
        Ok(crate::global_engine::global_engine_cost(message))
    }

    fn get_capabilities(&self) -> Vec<node::Capability> {
        crate::global_engine::global_engine_capabilities()
    }
}

/// Token execution engine — handles token deploys, transfers,
/// minting, and pending transactions.
///
/// Confidential operations require the configured QCT3 policy, state and
/// isolated amount-proof worker. Retired confidential formats are rejected.
pub struct TokenExecutionEngine {
    /// Set at construction and carried for parity with the Go engines;
    /// dispatch no longer branches on it.
    #[allow(dead_code)]
    mode: ExecutionMode,
    #[cfg(feature = "native-proof")]
    token_policy: Option<crate::token_intrinsic::dispatch::TokenPolicy>,
    #[cfg(feature = "native-proof")]
    token_execution: std::sync::Mutex<()>,
    #[cfg(feature = "native-proof")]
    token_worker:
        Option<quil_lattice_ct::confidential::relation::backend::worker_client::WorkerVerifier>,
    /// Network selector whose first citable global frame bounds the
    /// settlement claims this engine admits without a token policy (mainnet
    /// unless [`Self::set_network`] names another).
    #[cfg(feature = "native-proof")]
    network: u8,
    inclusion_prover: Arc<dyn InclusionProver>,
    state: Option<Arc<crate::hypergraph_state::HypergraphState>>,
    key_manager: Arc<dyn quil_types::crypto::KeyManager>,
    clock_store: Arc<dyn quil_types::store::ClockStore>,
    config_resolver: Arc<dyn crate::token_intrinsic::config_resolver::TokenConfigResolver>,
}

/// Whether a confidential operation `(address, bytes, type)` is refused
/// before its proof, so no verification of it is needed.
pub type RefusedBeforeProof<'a> = dyn Fn(&[u8], &[u8], u32) -> bool + 'a;

impl TokenExecutionEngine {
    /// Select the token suite explicitly for this engine. Requires real
    /// state; unintegrated confidential operations reject without old fallback.
    /// Node defaults remain unchanged pending the complete swap/security gates.
    #[cfg(feature = "native-proof")]
    pub fn with_token_proofs(
        mut self,
        policy: crate::token_intrinsic::dispatch::TokenPolicy,
    ) -> Result<Self> {
        if self.state.is_none() {
            return Err(QuilError::InvalidArgument(
                "token engine requires state".into(),
            ));
        }
        self.token_policy = Some(policy);
        Ok(self)
    }

    /// Use a locally configured child process for amount proofs.
    /// Share clones of one client across engines to share its admission limit.
    /// Requires the token policy first; worker failure never falls back
    /// to in-process native verification or to the earlier token suite.
    #[cfg(feature = "native-proof")]
    pub fn with_token_worker(
        mut self,
        worker: quil_lattice_ct::confidential::relation::backend::worker_client::WorkerVerifier,
    ) -> Result<Self> {
        if self.token_policy.is_none() {
            return Err(QuilError::InvalidArgument(
                "token policy must be configured before its worker".into(),
            ));
        }
        self.token_worker = Some(worker);
        Ok(self)
    }

    /// Configure both parts together before a manager publishes this engine.
    #[cfg(feature = "native-proof")]
    pub(crate) fn configure_token_worker(
        &mut self,
        policy: crate::token_intrinsic::dispatch::TokenPolicy,
        worker: quil_lattice_ct::confidential::relation::backend::worker_client::WorkerVerifier,
    ) -> Result<()> {
        if self.state.is_none() {
            return Err(QuilError::InvalidArgument(
                "token engine requires state".into(),
            ));
        }
        self.token_policy = Some(policy);
        self.token_worker = Some(worker);
        Ok(())
    }

    /// The network selector this engine executes for; every node of a
    /// network sets the same one.
    #[cfg(feature = "native-proof")]
    pub fn set_network(&mut self, network: u8) {
        self.network = network;
    }

    /// The network whose first citable global frame bounds the settlement
    /// claims this engine admits: the token policy's, else the one set by
    /// [`Self::set_network`] (a node without the token proof suite).
    #[cfg(feature = "native-proof")]
    fn citation_network(&self) -> [u8; 32] {
        self.token_policy.map_or_else(
            || crate::token_intrinsic::state::network_identifier(self.network),
            |policy| policy.network,
        )
    }

    /// Confidential operations inside canonical bundles: `(address, inner bytes,
    /// type prefix)` for every request the token suite would verify.
    #[cfg(feature = "native-proof")]
    pub fn confidential_operations(bundles: &[(Vec<u8>, Vec<u8>)]) -> Vec<(Vec<u8>, Vec<u8>, u32)> {
        let mut operations = Vec::new();
        for (address, bytes) in bundles {
            let Ok(bundle) =
                crate::message_envelope::CanonicalMessageBundle::from_canonical_bytes(bytes)
            else {
                continue;
            };
            for request in bundle.requests.into_iter().flatten() {
                if crate::token_intrinsic::dispatch::is_confidential_type(request.inner_type_prefix)
                {
                    operations.push((
                        address.clone(),
                        request.inner_bytes,
                        request.inner_type_prefix,
                    ));
                }
            }
        }
        operations
    }

    /// Verify a frame's confidential operations concurrently (up to the
    /// worker's admission slots) so the sequential materialization loop finds
    /// their verdicts cached. Never holds the execution lock; never fails.
    #[cfg(feature = "native-proof")]
    pub fn preverify_bundles(
        &self,
        bundles: &[(Vec<u8>, Vec<u8>)],
    ) -> crate::manager::PreverifyCounts {
        match self.token_verifier() {
            Some((policy, worker)) => Self::preverify_with(
                policy,
                &worker,
                bundles,
                &crate::manager::PreverifyPacing::default(),
                &|_, _, _| false,
            ),
            None => Default::default(),
        }
    }

    /// The token policy and a clone of its worker client (sharing its
    /// admission slots), so a caller verifies without holding this engine.
    #[cfg(feature = "native-proof")]
    pub fn token_verifier(
        &self,
    ) -> Option<(
        crate::token_intrinsic::dispatch::TokenPolicy,
        quil_lattice_ct::confidential::relation::backend::worker_client::WorkerVerifier,
    )> {
        Some((self.token_policy?, self.token_worker.clone()?))
    }

    /// [`Self::preverify_bundles`] with `policy` and `worker`, paced by
    /// `pacing`: at most its parallelism at once, each operation counted
    /// into its progress, and none started while its pause holds or once its
    /// stop does. An
    /// operation `refused(address, bytes, type)` is not verified (it counts
    /// in `operations` only): execution refuses it before its proof.
    #[cfg(feature = "native-proof")]
    pub fn preverify_with(
        policy: crate::token_intrinsic::dispatch::TokenPolicy,
        worker: &quil_lattice_ct::confidential::relation::backend::worker_client::WorkerVerifier,
        bundles: &[(Vec<u8>, Vec<u8>)],
        pacing: &crate::manager::PreverifyPacing<'_>,
        refused: &RefusedBeforeProof<'_>,
    ) -> crate::manager::PreverifyCounts {
        let mut operations = Self::confidential_operations(bundles);
        let carried = operations.len();
        operations.retain(|(address, bytes, tp)| !refused(address, bytes, *tp));
        crate::manager::PreverifyCounts {
            operations: carried,
            ..Self::preverify_operations(policy, worker, &operations, pacing)
        }
    }

    /// [`Self::preverify_with`] of `operations`
    /// ([`Self::confidential_operations`]), none refused: it reads no state.
    #[cfg(feature = "native-proof")]
    pub(crate) fn preverify_operations(
        policy: crate::token_intrinsic::dispatch::TokenPolicy,
        worker: &quil_lattice_ct::confidential::relation::backend::worker_client::WorkerVerifier,
        operations: &[(Vec<u8>, Vec<u8>, u32)],
        pacing: &crate::manager::PreverifyPacing<'_>,
    ) -> crate::manager::PreverifyCounts {
        use crate::token_intrinsic::dispatch::Preverified;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mut counts = crate::manager::PreverifyCounts {
            operations: operations.len(),
            ..Default::default()
        };
        if operations.is_empty() {
            return counts;
        }
        // The lanes verify on threads of their own: what the caller knows
        // of the verification travels in the worker, not in thread state.
        let mut paced = worker.clone();
        if pacing.background {
            paced = paced.background();
        }
        if pacing.frame
            != quil_lattice_ct::confidential::relation::backend::worker_client::FrameCheck::No
        {
            paced = paced.for_frame(pacing.frame);
        }
        if let Some(times) = &pacing.times {
            paced = paced.timed(times.clone());
        }
        let worker = &paced;
        let parallelism = pacing
            .parallelism
            .unwrap_or_else(|| worker.concurrency())
            .clamp(1, operations.len());
        if !policy.admit_together(worker, operations, parallelism) {
            return counts;
        }
        // The caller's scope bounds these verifications too.
        let verifications = crate::verification_scope::VerificationScope::current();
        let next = AtomicUsize::new(0);
        let tallies: [AtomicUsize; 5] = Default::default();
        std::thread::scope(|scope| {
            for lane in 0..parallelism {
                std::thread::Builder::new()
                    .name(format!("preverify-{lane}"))
                    .spawn_scoped(scope, || {
                        let _entered = verifications.as_ref().map(|scope| scope.enter());
                        loop {
                            let stopped = || pacing.stop.is_some_and(|stop| stop());
                            if let Some(pause) = pacing.pause {
                                while pause() && !stopped() {
                                    std::thread::sleep(std::time::Duration::from_millis(50));
                                }
                            }
                            if stopped() {
                                break;
                            }
                            let index = next.fetch_add(1, Ordering::Relaxed);
                            let Some((address, bytes, tp)) = operations.get(index) else {
                                break;
                            };
                            let tally = match policy.preverify(worker, address, bytes, *tp) {
                                Preverified::Cached => Some(0),
                                Preverified::Verified => Some(1),
                                Preverified::Joined => {
                                    tallies[4].fetch_add(1, Ordering::Relaxed);
                                    Some(1)
                                }
                                Preverified::Busy => Some(2),
                                Preverified::Unavailable => Some(3),
                                Preverified::NotApplicable => None,
                            };
                            if let Some(tally) = tally {
                                tallies[tally].fetch_add(1, Ordering::Relaxed);
                            }
                            if let Some(done) = pacing.done {
                                done.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    })
                    .expect("spawn a proof pre-verification thread");
            }
        });
        counts.cached = tallies[0].load(Ordering::Relaxed);
        counts.verified = tallies[1].load(Ordering::Relaxed);
        counts.busy = tallies[2].load(Ordering::Relaxed);
        counts.unavailable = tallies[3].load(Ordering::Relaxed);
        counts.joined = tallies[4].load(Ordering::Relaxed);
        counts
    }

    /// The confidential operations in `bundles` whose verdicts `policy` has
    /// not cached yet, with their structure's verification floor: what
    /// executing them would still verify (not those `refused`, which
    /// execution refuses before their proof).
    #[cfg(feature = "native-proof")]
    pub fn unverified_operation_estimates(
        policy: &crate::token_intrinsic::dispatch::TokenPolicy,
        bundles: &[(Vec<u8>, Vec<u8>)],
        refused: &RefusedBeforeProof<'_>,
    ) -> Vec<crate::manager::OperationEstimate> {
        Self::confidential_operations(bundles)
            .into_iter()
            .filter(|(address, bytes, tp)| {
                !policy.verdict_cached(address, bytes, *tp) && !refused(address, bytes, *tp)
            })
            .map(|(_, bytes, tp)| crate::manager::OperationEstimate {
                bytes: bytes.len(),
                floor_secs: crate::token_intrinsic::dispatch::verify_floor_secs(&bytes, tp),
            })
            .collect()
    }

    /// The per-frame verification budget, in worker-seconds (budget seconds
    /// times the slots it counts, [`WorkerVerifier::budget_concurrency`]);
    /// `None` without a configured worker.
    ///
    /// [`WorkerVerifier::budget_concurrency`]: quil_lattice_ct::confidential::relation::backend::worker_client::WorkerVerifier::budget_concurrency
    #[cfg(feature = "native-proof")]
    pub fn verification_budget(&self) -> Option<f64> {
        self.token_worker.as_ref().map(|worker| {
            crate::token_intrinsic::dispatch::verification_budget_secs()
                * worker.budget_concurrency().max(1) as f64
        })
    }

    /// Confidential operations a proposal may schedule under the verification
    /// budget; unbounded without a configured worker.
    #[cfg(feature = "native-proof")]
    pub fn verification_capacity(&self) -> usize {
        match self.token_worker.as_ref() {
            Some(worker) => crate::token_intrinsic::dispatch::frame_verification_capacity(
                worker.budget_concurrency(),
            ),
            None => usize::MAX,
        }
    }

    /// Build a `TokenExecutionEngine` with all crypto + store
    /// dependencies. There is no fallback path — every dispatch
    /// branch that needed `Option::as_deref` to short-circuit now
    /// unconditionally consumes the provided traits.
    pub fn new(
        mode: ExecutionMode,
        inclusion_prover: Arc<dyn InclusionProver>,
        key_manager: Arc<dyn quil_types::crypto::KeyManager>,
        clock_store: Arc<dyn quil_types::store::ClockStore>,
    ) -> Self {
        Self {
            mode,
            #[cfg(feature = "native-proof")]
            token_policy: None,
            #[cfg(feature = "native-proof")]
            token_execution: std::sync::Mutex::new(()),
            #[cfg(feature = "native-proof")]
            token_worker: None,
            #[cfg(feature = "native-proof")]
            network: crate::pricing::MAINNET_NETWORK,
            inclusion_prover,
            state: None,
            key_manager,
            clock_store,
            config_resolver: Arc::new(
                crate::token_intrinsic::config_resolver::QuilOnlyConfigResolver,
            ),
        }
    }

    /// Build a `TokenExecutionEngine` wired up with a hypergraph
    /// `state` so materialize-writes land on the CRDT.
    pub fn new_with_state(
        mode: ExecutionMode,
        inclusion_prover: Arc<dyn InclusionProver>,
        crdt: Arc<quil_hypergraph::HypergraphCrdt>,
        key_manager: Arc<dyn quil_types::crypto::KeyManager>,
        clock_store: Arc<dyn quil_types::store::ClockStore>,
    ) -> Self {
        let state = Arc::new(crate::hypergraph_state::HypergraphState::new(crdt));
        Self {
            mode,
            #[cfg(feature = "native-proof")]
            token_policy: None,
            #[cfg(feature = "native-proof")]
            token_execution: std::sync::Mutex::new(()),
            #[cfg(feature = "native-proof")]
            token_worker: None,
            #[cfg(feature = "native-proof")]
            network: crate::pricing::MAINNET_NETWORK,
            inclusion_prover,
            state: Some(state),
            key_manager,
            clock_store,
            config_resolver: Arc::new(
                crate::token_intrinsic::config_resolver::QuilOnlyConfigResolver,
            ),
        }
    }

    /// Install a `TokenConfigResolver` for non-QUIL mint dispatch.
    /// Needed when the engine must verify+materialize mints for
    /// custom-deployed tokens using MintWithAuthority/Signature/Verkle
    /// /Payment variants. The default is `QuilOnlyConfigResolver`.
    pub fn with_config_resolver(
        mut self,
        resolver: Arc<dyn crate::token_intrinsic::config_resolver::TokenConfigResolver>,
    ) -> Self {
        self.config_resolver = resolver;
        self
    }
}

/// Stub inclusion prover for when no real prover is available.
struct NoopInclusionProver;
impl InclusionProver for NoopInclusionProver {
    fn commit_raw(&self, _: &[u8], _: u64) -> Result<Vec<u8>> {
        Ok(vec![0u8; 64])
    }
    fn prove_raw(&self, _: &[u8], _: u64, _: u64) -> Result<Vec<u8>> {
        Ok(vec![])
    }
    fn verify_raw(&self, _: &[u8], _: &[u8], _: u64, _: &[u8], _: u64) -> Result<bool> {
        Ok(true)
    }
    fn prove_multiple(
        &self,
        _: &[&[u8]],
        _: &[&[u8]],
        _: &[u64],
        _: u64,
    ) -> Result<Box<dyn quil_types::crypto::Multiproof>> {
        Err(QuilError::Internal(
            "batch multiproof generation not supported".into(),
        ))
    }
    fn verify_multiple(
        &self,
        _: &[&[u8]],
        _: &[&[u8]],
        _: &[u64],
        _: u64,
        _: &[u8],
        _: &[u8],
    ) -> bool {
        true
    }
}

/// A confidential token operation reached an engine without a proof policy
/// (`proofWorker.disabled`, or a build without the native verifier). This
/// node cannot tell whether the operation is valid, so it must not skip it as
/// invalid while verifying replicas apply it: the frame fails here instead.
fn token_proofs_unconfigured() -> QuilError {
    QuilError::ExecutionUnavailable("token proof verification is not configured".into())
}

impl ShardExecutionEngine for TokenExecutionEngine {
    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn get_name(&self) -> &str {
        "token"
    }

    fn validate_message(&self, _frame_number: u64, _address: &[u8], message: &[u8]) -> Result<()> {
        // Defense-in-depth domain reject. Upstream routing
        // selects this engine by destination address but the
        // validate_message contract should not silently accept
        // GLOBAL/COMPUTE addresses if a future routing bug sends one.
        // A token write to a system-managed domain would let the
        // token materialize at materialize-time write into the wrong
        // tree.
        if _address.len() >= 32
            && (_address[..32] == crate::domains::GLOBAL
                || _address[..32] == crate::domains::COMPUTE)
        {
            return Err(QuilError::InvalidArgument(format!(
                "token engine: refusing to validate message addressed to \
                     system-managed domain {}",
                hex::encode(&_address[..32]),
            )));
        }
        if message.len() < 4 {
            return Ok(());
        }
        let mut buf = [0u8; 4];
        buf.copy_from_slice(&message[..4]);
        let tp = u32::from_be_bytes(buf);

        // Validate a single inner token op — decode + structural checks
        let validate_token_inner = |inner_bytes: &[u8], inner_tp: u32| -> Result<()> {
            if !crate::token_engine::is_token_type_prefix(inner_tp) {
                return Ok(());
            }
            #[cfg(feature = "native-proof")]
            if let Some(policy) = &self.token_policy {
                if crate::token_intrinsic::dispatch::is_confidential_type(inner_tp)
                    || inner_tp == crate::token_intrinsic::constants::TYPE_COIN_DELIVERY
                {
                    policy.check_venue(self.mode, _address, inner_tp)?;
                    return policy.preflight(_address, inner_bytes, inner_tp);
                }
            }
            match inner_tp {
                // Decaf448 token types are RETIRED (post-PQ flag day): the
                // confidential-value path is now the lattice-CT types (0x0512–
                // 0x0516). decaf448 was never live on mainnet (legacy coins are
                // migrated via the verenc→transparent→shield path), so these
                // types are rejected outright rather than crypto-verified.
                crate::token_engine::TYPE_TRANSACTION
                | crate::token_engine::TYPE_MINT_TRANSACTION
                | crate::token_engine::TYPE_PENDING_TRANSACTION => {
                    return Err(QuilError::InvalidArgument(
                        "decaf448 token type retired; use lattice-CT types (0x0512–0x0516)".into(),
                    ));
                }
                crate::token_engine::TYPE_LATTICE_TRANSACTION
                | crate::token_engine::TYPE_LATTICE_MINT
                | crate::token_engine::TYPE_LATTICE_PENDING
                | crate::token_engine::TYPE_LATTICE_PENDING_CLAIM
                | crate::token_engine::TYPE_LATTICE_SHIELD
                | crate::token_engine::TYPE_LATTICE_MINT_CLAIM
                | crate::token_engine::TYPE_LATTICE_SETTLEMENT
                | crate::token_intrinsic::constants::TYPE_COIN_DELIVERY => {
                    return Err(token_proofs_unconfigured());
                }
                _ => {
                    crate::token_engine::peek_token_message_kind(inner_bytes)?;
                }
            }
            Ok(())
        };

        match tp {
            TYPE_MESSAGE_BUNDLE => {
                let bundle = CanonicalMessageBundle::from_canonical_bytes(message)?;
                for r in bundle.requests.iter().flatten() {
                    validate_token_inner(&r.inner_bytes, r.inner_type_prefix)?;
                }
                Ok(())
            }
            TYPE_MESSAGE_REQUEST => {
                let req = CanonicalMessageRequest::from_canonical_bytes(message)?;
                validate_token_inner(&req.inner_bytes, req.inner_type_prefix)
            }
            _ => Err(QuilError::InvalidArgument(
                "token: unsupported message type".into(),
            )),
        }
    }

    fn process_message(
        &self,
        frame_number: u64,
        fee_multiplier: &BigInt,
        address: &[u8],
        message: &[u8],
    ) -> Result<ProcessMessageResult> {
        self.process_message_with_context(
            quil_types::execution::FrameExecutionContext {
                frame_number,
                finalized_global_frame: None,
                venue: None,
                shard: quil_types::execution::ShardPath::WHOLE,
                pomw_basis: None,
            },
            fee_multiplier,
            address,
            message,
        )
    }

    fn process_message_with_context(
        &self,
        context: quil_types::execution::FrameExecutionContext,
        _fee_multiplier: &BigInt,
        _address: &[u8],
        message: &[u8],
    ) -> Result<ProcessMessageResult> {
        let _frame_number = context.frame_number;
        #[cfg(feature = "native-proof")]
        let _token_guard = if self.token_policy.is_some() {
            Some(self.token_execution.lock().map_err(|_| {
                QuilError::ExecutionUnavailable("token execution lock poisoned".into())
            })?)
        } else {
            None
        };
        if message.len() < 4 {
            return Ok(ProcessMessageResult {
                messages: Vec::new(),
                state: Vec::new(),
                seat_parts: Vec::new(),
            });
        }
        let mut buf = [0u8; 4];
        buf.copy_from_slice(&message[..4]);
        let tp = u32::from_be_bytes(buf);

        let state_checkpoint = self.state.as_ref().map_or(0, |s| s.changeset_len());
        // A payment admitted from the bundle's settlement claim, consumed by
        // the first custom mint of the bundle (a paid mint policy's price).
        #[cfg(feature = "native-proof")]
        let paid_allowance: std::cell::Cell<
            Option<crate::token_intrinsic::custom_mint::PaidMintAllowance>,
        > = std::cell::Cell::new(None);

        let invoke_token = |inner_bytes: &[u8], inner_tp: u32| -> Result<()> {
            if !crate::token_engine::is_token_type_prefix(inner_tp) {
                return Ok(());
            }
            let state = match &self.state {
                Some(s) => s,
                None if matches!(
                    inner_tp,
                    crate::token_engine::TYPE_LATTICE_TRANSACTION
                        | crate::token_engine::TYPE_LATTICE_MINT
                        | crate::token_engine::TYPE_LATTICE_PENDING
                        | crate::token_engine::TYPE_LATTICE_PENDING_CLAIM
                        | crate::token_engine::TYPE_LATTICE_SHIELD
                        | crate::token_engine::TYPE_LATTICE_MINT_CLAIM
                        | crate::token_engine::TYPE_LATTICE_SETTLEMENT
                        | crate::token_intrinsic::constants::TYPE_COIN_DELIVERY
                ) =>
                {
                    return Err(token_proofs_unconfigured());
                }
                None => return Ok(()), // other stateless operations skip materialization
            };
            #[cfg(test)]
            if let Some(refused) = crate::token_intrinsic::refused_by_test_hook() {
                return Err(refused);
            }
            #[cfg(feature = "native-proof")]
            if let Some(policy) = &self.token_policy {
                // An explicit anchor is authoritative: app-shard
                // materialization (workers, archive ingest) passes the
                // frame's certified global anchor, the global materializer
                // passes frame − 1. Only a global-venue caller without one
                // derives it from the frame number. The executing shard is a
                // property of the frame, not of this rebuilt anchor.
                let anchored = quil_types::execution::FrameExecutionContext {
                    frame_number: _frame_number,
                    finalized_global_frame: settlement_global_bound(
                        effective_mode(self.mode, context),
                        context,
                    ),
                    venue: context.venue,
                    shard: context.shard,
                    pomw_basis: context.pomw_basis,
                };
                if inner_tp == crate::token_intrinsic::constants::TYPE_COIN_DELIVERY {
                    policy.check_venue(effective_mode(self.mode, context), _address, inner_tp)?;
                    return policy.dispatch_delivery(
                        state,
                        anchored,
                        self.clock_store.as_ref(),
                        _address,
                        inner_bytes,
                        self.shard_store(),
                    );
                }
                if crate::token_intrinsic::dispatch::is_confidential_type(inner_tp) {
                    // A shard holding part of the application runs these too:
                    // it only verifies and relays, and the global frame decides.
                    // What an operation still needs from local state — a
                    // shield's legacy coin, a custom mint's deployed policy — is
                    // checked where it is read.
                    policy.check_venue(effective_mode(self.mode, context), _address, inner_tp)?;
                    // The fee is priced by the venue where the operation
                    // COMMITS, not by the frame that happens to carry it. An
                    // operation that commits through the global frame is priced
                    // at that frame's vote of 1, which is the quote a wallet is
                    // given (`GetTokenFeeQuote` answers QUIL from the global
                    // snapshot and refuses a global-venue quote whose vote is
                    // not 1); the app shard that verifies and relays it prices
                    // it the same way, by voting 1 for such a bundle
                    // (`materialize_app_shard_requests`). The check stays HERE,
                    // before the relay: nothing re-validates the fee of a
                    // relayed entry at the global commit, which credits the
                    // entry's own `fee`.
                    policy.check_self_paid_fee(_address, inner_bytes, inner_tp, _fee_multiplier)?;
                    // Every operation that consumes or creates coins commits
                    // through the global frame: app shards verify and relay,
                    // the global venue commits inline.
                    let commits = <[u8; 32]>::try_from(_address).is_ok_and(|application| {
                        crate::token_intrinsic::spend_entries::commits_globally(
                            &application,
                            inner_tp,
                        )
                    });
                    // Execution runs only frames, finalized or replayed:
                    // the frame waits on these checks, on this thread, within
                    // their caller's deadline.
                    let frame_worker = self.token_worker.as_ref().map(|worker| {
                        worker.for_frame(
                            quil_lattice_ct::confidential::relation::backend::worker_client::FrameCheck::Inline,
                        )
                    });
                    if commits {
                        return match effective_mode(self.mode, context) {
                            ExecutionMode::Application => policy.dispatch_for_commit(
                                state,
                                anchored,
                                self.clock_store.as_ref(),
                                _address,
                                inner_bytes,
                                inner_tp,
                                frame_worker.as_ref(),
                                paid_allowance.take(),
                            ),
                            ExecutionMode::Global => policy.dispatch_commit_inline(
                                state,
                                anchored,
                                self.clock_store.as_ref(),
                                _address,
                                inner_bytes,
                                inner_tp,
                                frame_worker.as_ref(),
                                paid_allowance.take(),
                            ),
                        };
                    }
                    if inner_tp == crate::token_engine::TYPE_LATTICE_MINT {
                        return policy.dispatch_global_mint(
                            state,
                            _frame_number,
                            self.clock_store.as_ref(),
                            _address,
                            inner_bytes,
                            frame_worker.as_ref(),
                        );
                    }
                    // Every other confidential operation commits through the
                    // global frame (handled above); nothing stages locally.
                    return Err(QuilError::InvalidArgument(
                        "confidential operation has no local execution path".into(),
                    ));
                }
            }
            let va_disc = crate::hypergraph_state::vertex_adds_discriminator()?;

            match inner_tp {
                crate::token_engine::TYPE_TRANSACTION => {
                    // Retired (decaf448): the confidential-value path is now
                    // the lattice-CT types (0x0512-0x0516). Rejected at validate;
                    // this is a defense-in-depth reject (unreachable in process).
                    return Err(QuilError::InvalidArgument(
                        "decaf448 token type retired; use lattice-CT (0x0512-0x0516)".into(),
                    ));
                }
                crate::token_engine::TYPE_LATTICE_TRANSACTION
                | crate::token_engine::TYPE_LATTICE_MINT
                | crate::token_engine::TYPE_LATTICE_PENDING
                | crate::token_engine::TYPE_LATTICE_PENDING_CLAIM
                | crate::token_engine::TYPE_LATTICE_SHIELD
                | crate::token_engine::TYPE_LATTICE_MINT_CLAIM
                | crate::token_engine::TYPE_LATTICE_SETTLEMENT
                | crate::token_intrinsic::constants::TYPE_COIN_DELIVERY => {
                    return Err(token_proofs_unconfigured());
                }
                crate::token_engine::TYPE_MINT_TRANSACTION => {
                    // Retired (decaf448): the confidential-value path is now
                    // the lattice-CT types (0x0512-0x0516). Rejected at validate;
                    // this is a defense-in-depth reject (unreachable in process).
                    return Err(QuilError::InvalidArgument(
                        "decaf448 token type retired; use lattice-CT (0x0512-0x0516)".into(),
                    ));
                }
                crate::token_engine::TYPE_PENDING_TRANSACTION => {
                    // Retired (decaf448): the confidential-value path is now
                    // the lattice-CT types (0x0512-0x0516). Rejected at validate;
                    // this is a defense-in-depth reject (unreachable in process).
                    return Err(QuilError::InvalidArgument(
                        "decaf448 token type retired; use lattice-CT (0x0512-0x0516)".into(),
                    ));
                }
                // TokenDeploy / TokenUpdate: write the
                // `TokenConfigurationMetadata` tree at the metadata
                // vertex's outer key `[16<<2]`. Mirrors Go
                // `TokenIntrinsic.Deploy` at
                // `node/execution/intrinsics/token/token_intrinsic.go:208-248`.
                // Deploy gates on owner_public_key signature; Update
                // additionally validates Behavior parity + supply
                // non-decrease. The domain comes from the message
                // envelope (`_address`).
                crate::token_intrinsic::TYPE_TOKEN_DEPLOY => {
                    // A deploy DERIVES a new token domain from its config
                    // (Go token_intrinsic.go deploy branch) — it does NOT
                    // write at the routing `_address`. materialize_token_
                    // deploy_init builds the full metadata vertex (config +
                    // RDF + the 0xff*32 type-domain) at the derived domain
                    // so the manager routes it to the token engine.
                    let deploy =
                        crate::token_intrinsic::TokenDeploy::from_canonical_bytes(inner_bytes)?;
                    if !deploy.config.is_empty() {
                        let cfg = crate::token_intrinsic::TokenConfiguration::from_canonical_bytes(
                            &deploy.config,
                        )?;
                        check_post_quantum_token_config(&cfg)?;
                        if crate::config_replay::config_replay_guarded(context) {
                            crate::config_replay::refuse_redeploy(
                                state,
                                &crate::token_intrinsic::materialize::token_deploy_domain(&cfg)?,
                                "token",
                            )?;
                        }
                        let derived =
                            crate::token_intrinsic::materialize::materialize_token_deploy_init(
                                state,
                                &cfg,
                                _frame_number,
                                self.inclusion_prover.as_ref(),
                            )?;
                        self.config_resolver.invalidate(&derived);
                    }
                }
                crate::token_intrinsic::TYPE_TOKEN_UPDATE if _address.len() == 32 => {
                    let update =
                        crate::token_intrinsic::TokenUpdate::from_canonical_bytes(inner_bytes)?;
                    if !update.config.is_empty() {
                        let new_cfg =
                            crate::token_intrinsic::TokenConfiguration::from_canonical_bytes(
                                &update.config,
                            )?;

                        // Update gates: BLS signature on the
                        // existing owner key, then behavior
                        // parity + supply non-decrease. Read
                        // prior config from the metadata vertex.
                        let metadata_addr = crate::hypergraph_state::HYPERGRAPH_METADATA_ADDRESS;
                        let mut prior_cfg: Option<crate::token_intrinsic::TokenConfiguration> =
                            None;
                        if let Ok(Some(blob)) = state.get(_address, &metadata_addr, &va_disc) {
                            if let Ok(root) = quil_tries::deserialize_go_tree(&blob) {
                                let outer = quil_tries::VectorCommitmentTree { root };
                                if let Some(inner_blob) = outer.get(
                                    &crate::token_intrinsic::materialize::TOKEN_CONFIG_OUTER_KEY,
                                ) {
                                    if let Ok(inner_root) =
                                        quil_tries::deserialize_go_tree(inner_blob)
                                    {
                                        let inner_tree =
                                            quil_tries::VectorCommitmentTree { root: inner_root };
                                        if let Ok(prior) =
                                                crate::token_intrinsic::metadata_schema::decode_token_config_from_tree(&inner_tree)
                                            {
                                                prior_cfg = Some(prior);
                                            }
                                    }
                                }
                            }
                        }

                        // BLS owner-key signature gate. Mirrors
                        // Go's `TokenIntrinsic.Deploy` update
                        // branch at `token_intrinsic.go:145-154`.
                        // The signed message is the canonical-bytes
                        // encoding of the TokenUpdate with its
                        // signature field cleared, domain
                        // `address || "TOKEN_UPDATE"`, followed from
                        // the config replay frame by the digest of the
                        // metadata vertex it replaces, so an update
                        // applies once.
                        let prior = prior_cfg.as_ref().ok_or_else(|| {
                            QuilError::InvalidArgument(
                                "token update: prior config not found — \
                                     cannot verify owner-key signature"
                                    .into(),
                            )
                        })?;
                        if prior.owner_public_key.is_empty() {
                            return Err(QuilError::InvalidArgument(
                                "token update: prior config has empty owner_public_key".into(),
                            ));
                        }
                        // Re-encode the update with the signature
                        // field cleared to recover the signed
                        // message bytes.
                        let mut without_sig = update.clone();
                        without_sig.public_key_signature_bls48581 = Vec::new();
                        let signed_message = without_sig.to_canonical_bytes()?;
                        // Post-quantum owner auth: a single FALCON signature
                        // (no aggregation envelope — the field carries the
                        // Falcon sig bytes directly now).
                        if update.public_key_signature_bls48581.is_empty() {
                            return Err(QuilError::InvalidArgument(
                                "token update: missing signature".into(),
                            ));
                        }
                        let guarded = crate::config_replay::config_replay_guarded(context);
                        let binding = if guarded {
                            crate::config_replay::stored_binding(state, _address)?
                        } else {
                            None
                        };
                        let domain = crate::config_replay::update_signing_domain(
                            _address,
                            crate::config_replay::TOKEN_UPDATE_TAG,
                            binding.as_deref(),
                        );
                        let ok = self.key_manager.validate_signature(
                            quil_types::crypto::KeyType::Falcon512,
                            &prior.owner_public_key,
                            &signed_message,
                            &update.public_key_signature_bls48581,
                            &domain,
                        )?;
                        if !ok {
                            return Err(QuilError::InvalidArgument(
                                "token update: signature does not verify against \
                                     prior config's owner public key"
                                    .into(),
                            ));
                        }
                        if prior.behavior != new_cfg.behavior {
                            return Err(QuilError::InvalidArgument(
                                "token update: behavior cannot be updated".into(),
                            ));
                        }
                        // Supply non-decrease (compare big-endian unsigned).
                        if !prior.supply.is_empty() && !new_cfg.supply.is_empty() {
                            use num_bigint::BigUint;
                            let prior_sup = BigUint::from_bytes_be(&prior.supply);
                            let new_sup = BigUint::from_bytes_be(&new_cfg.supply);
                            if new_sup < prior_sup {
                                return Err(QuilError::InvalidArgument(
                                    "token update: supply cannot be reduced".into(),
                                ));
                            }
                        }

                        check_post_quantum_token_config(&new_cfg)?;
                        crate::token_intrinsic::materialize::materialize_token_deploy(
                            state,
                            _address,
                            &new_cfg,
                            _frame_number,
                            self.inclusion_prover.as_ref(),
                        )?;
                        if guarded {
                            crate::config_replay::advance_update_sequence(
                                state,
                                _address,
                                _frame_number,
                            )?;
                        }
                    }
                    self.config_resolver.invalidate(_address);
                }
                _ => {}
            }
            Ok(())
        };

        // Run one inner op, rolling its partial changeset writes back on
        // error. invoke_token accumulates `state.set` calls as it goes
        // (spent-markers, output coins, PoMW balance decrements); a
        // failure partway through must not leave those half-applied. We
        // snapshot the changeset length before the call and truncate
        // back to it on `Err`. Every rejection propagates; frame callers
        // distinguish deterministic rejection from retryable local failures.
        let run_one = |inner_bytes: &[u8], inner_tp: u32| -> Result<()> {
            let savepoint = self.state.as_ref().map(|s| s.changeset_len());
            finish_token_step(
                self.state.as_deref(),
                savepoint,
                inner_tp,
                invoke_token(inner_bytes, inner_tp),
            )
        };

        // Persist the frame's accepted token writes into the CRDT. The
        // token engine previously never committed its HypergraphState,
        // so spent-markers and output coins lived only in the in-memory
        // changeset and never reached the CRDT (and thence the on-disk
        // trees via `crdt.commit(frame)`): the spent-set was effectively
        // empty on the next frame, making every spend replayable.
        // Mirrors GlobalExecutionEngine's per-message `state.commit()`.
        let commit_state = || publish_execution_changes(self.state.as_deref(), state_checkpoint);

        match tp {
            TYPE_MESSAGE_BUNDLE => {
                let bundle = CanonicalMessageBundle::from_canonical_bytes(message)?;
                refuse_creation_off_base_domain(_address, bundle.requests.iter().flatten())?;
                let claim_checkpoint = self.state.as_ref().map(|s| s.changeset_len());
                // Operations on any application other than QUIL carry a QUIL
                // fee. A custom-token bundle that grows state at a nonzero
                // price must open with a settlement claim covering that growth
                // (paid to the executing shard's provers); the claim may also
                // carry a paid mint's price to the token's payment address.
                // Every engine that writes state admits it, with or without
                // the token proof suite: one that skipped the claim applied
                // a priced deploy or update the others refused, and left the
                // claim's record unconsumed.
                #[cfg(feature = "native-proof")]
                if self.state.is_some()
                    && _address.len() >= 32
                    && _address[..32] != crate::domains::QUIL_TOKEN
                {
                    let network = self.citation_network();
                    let growth = bundle
                        .requests
                        .iter()
                        .flatten()
                        .try_fold(0u64, |total, r| {
                            token_consumer_cost(r).map(|cost| total.saturating_add(cost))
                        })?;
                    let admitted = crate::token_intrinsic::settlement_claim::admit_bundle(
                        &crate::token_intrinsic::settlement_claim::PaymentContext {
                            state: self.state.as_deref(),
                            clock: Some(self.clock_store.as_ref()),
                            network: &network,
                            global_bound: settlement_global_bound(
                                effective_mode(self.mode, context),
                                context,
                            ),
                            frame_number: _frame_number,
                            multiplier: _fee_multiplier,
                            basis: context.pomw_basis,
                            shard: context.shard,
                        },
                        _address,
                        &bundle,
                        growth,
                    )?;
                    if let Some(admitted) = admitted.filter(|admitted| admitted.payment > 0) {
                        paid_allowance.set(Some(
                            crate::token_intrinsic::custom_mint::PaidMintAllowance {
                                payment_address: admitted.payment_address,
                                payment: admitted.payment,
                            },
                        ));
                    }
                }
                if let Err(error) = run_token_bundle(self.state.as_deref(), &bundle, run_one) {
                    // Also drop the claim's consumption marker.
                    if let (Some(state), Some(checkpoint)) =
                        (self.state.as_deref(), claim_checkpoint)
                    {
                        state.rollback_to(checkpoint);
                    }
                    return Err(error);
                }
                commit_state()?;
                Ok(ProcessMessageResult {
                    messages: Vec::new(),
                    state: Vec::new(),
                    seat_parts: Vec::new(),
                })
            }
            TYPE_MESSAGE_REQUEST => {
                let req = CanonicalMessageRequest::from_canonical_bytes(message)?;
                refuse_creation_off_base_domain(_address, std::iter::once(&req))?;
                // A claim funds the bundle it opens, so a lone custom-token
                // request carrying one is refused by every replica alike. Any
                // other is admitted only when it grows no state or the price
                // is zero, with or without the token proof suite, as a bundle is.
                #[cfg(feature = "native-proof")]
                if self.state.is_some()
                    && _address.len() >= 32
                    && _address[..32] != crate::domains::QUIL_TOKEN
                {
                    if req.inner_type_prefix
                        == crate::token_intrinsic::settlement_claim::TYPE_SETTLEMENT_CLAIM
                    {
                        return Err(QuilError::InvalidArgument(
                            "token: a settlement claim must open a bundle".into(),
                        ));
                    }
                    let network = self.citation_network();
                    let growth = token_consumer_cost(&req)?;
                    let single = CanonicalMessageBundle {
                        requests: vec![Some(req.clone())],
                        timestamp: 0,
                    };
                    crate::token_intrinsic::settlement_claim::admit_bundle(
                        &crate::token_intrinsic::settlement_claim::PaymentContext {
                            state: None,
                            clock: None,
                            network: &network,
                            global_bound: None,
                            frame_number: _frame_number,
                            multiplier: _fee_multiplier,
                            basis: context.pomw_basis,
                            shard: context.shard,
                        },
                        _address,
                        &single,
                        growth,
                    )?;
                }
                run_one(&req.inner_bytes, req.inner_type_prefix)?;
                commit_state()?;
                Ok(ProcessMessageResult {
                    messages: Vec::new(),
                    state: Vec::new(),
                    seat_parts: Vec::new(),
                })
            }
            _ => Err(QuilError::InvalidArgument(
                "token: unsupported message type".into(),
            )),
        }
    }

    fn prove(
        &self,
        _domain: &[u8],
        _frame_number: u64,
        message: &[u8],
    ) -> Result<global::MessageRequest> {
        decode_proto_message_request_for_engine(
            message,
            |inner| {
                matches!(
                    inner,
                    Some(MessageRequestInner::TokenDeploy(_))
                        | Some(MessageRequestInner::TokenUpdate(_))
                        | Some(MessageRequestInner::TokenOperation(_)),
                )
            },
            "token",
        )
    }

    fn lock(&self, _frame_number: u64, _address: &[u8], _message: &[u8]) -> Result<Vec<Vec<u8>>> {
        Ok(Vec::new())
    }

    fn unlock(&self) -> Result<()> {
        Ok(())
    }

    fn get_cost(&self, message: &[u8]) -> Result<BigInt> {
        if message.len() < 8 {
            return Ok(BigInt::from(0));
        }
        // Try to decode as MessageRequest and dispatch to per-type cost.
        if let Ok(req) = CanonicalMessageRequest::from_canonical_bytes(message) {
            if crate::token_engine::is_token_type_prefix(req.inner_type_prefix) {
                match req.inner_type_prefix {
                    crate::token_intrinsic::TYPE_TOKEN_DEPLOY => {
                        let d = crate::token_intrinsic::TokenDeploy::from_canonical_bytes(
                            &req.inner_bytes,
                        )?;
                        return Ok(BigInt::from(d.config.len() as i64));
                    }
                    crate::token_intrinsic::TYPE_TOKEN_UPDATE => {
                        let u = crate::token_intrinsic::TokenUpdate::from_canonical_bytes(
                            &req.inner_bytes,
                        )?;
                        return Ok(BigInt::from(u.config.len() as i64));
                    }
                    crate::token_engine::TYPE_TRANSACTION
                    | crate::token_engine::TYPE_PENDING_TRANSACTION
                    | crate::token_engine::TYPE_MINT_TRANSACTION => {
                        return Err(QuilError::InvalidArgument("retired token operation".into()));
                    }
                    // Confidential operations are priced like every other
                    // primitive: by the bytes of world state their admission
                    // adds (coins, escrow, markers), never by proof size.
                    crate::token_engine::TYPE_LATTICE_TRANSACTION
                    | crate::token_engine::TYPE_LATTICE_MINT
                    | crate::token_engine::TYPE_LATTICE_PENDING
                    | crate::token_engine::TYPE_LATTICE_PENDING_CLAIM
                    | crate::token_engine::TYPE_LATTICE_SHIELD
                    | crate::token_engine::TYPE_LATTICE_MINT_CLAIM
                    | crate::token_engine::TYPE_LATTICE_SETTLEMENT => {
                        #[cfg(feature = "confidential-tokens")]
                        {
                            return Ok(BigInt::from(crate::token_intrinsic::cost::state_growth(
                                &req.inner_bytes,
                            )?));
                        }
                        #[cfg(not(feature = "confidential-tokens"))]
                        {
                            return Ok(BigInt::from(req.inner_bytes.len() as u64));
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(BigInt::from(0))
    }

    fn get_capabilities(&self) -> Vec<node::Capability> {
        crate::token_engine::token_engine_capabilities()
    }
}

// =====================================================================
// Global validation helpers — tree loading for signature verification
// =====================================================================

/// Extract the prover address from a global op's addressed signature,
/// then load the prover vertex tree (and optionally the allocation tree)
/// from the HypergraphState for BLS signature verification.
///
/// Returns `(Option<prover_tree>, Option<allocation_tree>)`.
/// Both are None if the address can't be extracted or the vertex doesn't
/// exist (which means structural-only validation runs).
fn load_trees_for_validation(
    inner_bytes: &[u8],
    inner_tp: u32,
    state: &crate::hypergraph_state::HypergraphState,
) -> (
    Option<quil_tries::VectorCommitmentTree>,
    Option<quil_tries::VectorCommitmentTree>,
) {
    // Extract the 32-byte prover address from the op's addressed signature.
    let prover_address = extract_prover_address(inner_bytes, inner_tp);
    let prover_address = match prover_address {
        Some(addr) if addr.len() >= 32 => addr,
        _ => return (None, None),
    };

    let va_disc = match crate::hypergraph_state::vertex_adds_discriminator() {
        Ok(d) => d,
        Err(_) => return (None, None),
    };

    let domain = &crate::global_schema::GLOBAL_INTRINSIC_ADDRESS[..];

    // Load prover vertex
    let prover_tree = state
        .get(domain, &prover_address, &va_disc)
        .ok()
        .flatten()
        .and_then(|data| {
            if data.is_empty() {
                return None;
            }
            let tree = crate::prover_registry::rebuild_vertex_tree_from_blob(&data);
            Some(tree)
        });

    // For filter-based ops (Pause/Resume/Leave), also load the allocation tree.
    let alloc_tree = if needs_allocation_tree(inner_tp) {
        extract_filter_and_load_alloc(
            inner_bytes,
            inner_tp,
            &prover_address,
            state,
            domain,
            &va_disc,
        )
    } else {
        None
    };

    (prover_tree, alloc_tree)
}

/// Extract the prover address from an op's addressed signature field.
/// Each global op type stores the signature differently.
fn extract_prover_address(inner_bytes: &[u8], inner_tp: u32) -> Option<Vec<u8>> {
    use crate::global_intrinsic::prover_filter_ops::*;
    use crate::global_intrinsic::prover_join::*;
    use crate::global_intrinsic::prover_ops::*;

    match inner_tp {
        TYPE_PROVER_PAUSE => ProverPause::from_canonical_bytes(inner_bytes)
            .ok()
            .and_then(|op| op.public_key_signature_bls48581.map(|s| s.address)),
        TYPE_PROVER_RESUME => ProverResume::from_canonical_bytes(inner_bytes)
            .ok()
            .and_then(|op| op.public_key_signature_bls48581.map(|s| s.address)),
        TYPE_PROVER_LEAVE => ProverLeave::from_canonical_bytes(inner_bytes)
            .ok()
            .and_then(|op| op.public_key_signature_bls48581.map(|s| s.address)),
        TYPE_PROVER_CONFIRM => ProverConfirm::from_canonical_bytes(inner_bytes)
            .ok()
            .and_then(|op| op.public_key_signature_bls48581.map(|s| s.address)),
        TYPE_PROVER_REJECT => ProverReject::from_canonical_bytes(inner_bytes)
            .ok()
            .and_then(|op| op.public_key_signature_bls48581.map(|s| s.address)),
        TYPE_PROVER_UPDATE => {
            crate::global_intrinsic::prover_ops::ProverUpdate::from_canonical_bytes(inner_bytes)
                .ok()
                .and_then(|op| op.public_key_signature_bls48581.map(|s| s.address))
        }
        // ShardSplit, ShardMerge, and ProverSeniorityMerge all sign
        // with the prover's BLS key and carry the prover's address
        // in `AddressedSignature.address`. These entries must be
        // present so `load_trees_for_validation` can resolve the
        // signer's prover tree — otherwise validate falls through to
        // `Ok(true)` and anyone could propose shard splits/merges or
        // claim seniority unverified.
        crate::global_intrinsic::prover_ops::TYPE_SHARD_SPLIT => {
            crate::global_intrinsic::prover_ops::ShardSplit::from_canonical_bytes(inner_bytes)
                .ok()
                .and_then(|op| op.public_key_signature_bls48581.map(|s| s.address))
        }
        crate::global_intrinsic::prover_ops::TYPE_SHARD_MERGE => {
            crate::global_intrinsic::prover_ops::ShardMerge::from_canonical_bytes(inner_bytes)
                .ok()
                .and_then(|op| op.public_key_signature_bls48581.map(|s| s.address))
        }
        crate::global_intrinsic::prover_ops::TYPE_PROVER_SENIORITY_MERGE => {
            crate::global_intrinsic::prover_ops::ProverSeniorityMerge::from_canonical_bytes(
                inner_bytes,
            )
            .ok()
            .and_then(|op| op.public_key_signature_bls48581.map(|s| s.address))
        }
        TYPE_PROVER_JOIN => {
            // ProverJoin uses a different signature structure (SignatureWithPop)
            ProverJoin::from_canonical_bytes(inner_bytes)
                .ok()
                .and_then(|op| {
                    op.public_key_signature_bls48581
                        .as_ref()
                        .and_then(|s| s.public_key.as_ref())
                        .and_then(|pk| {
                            crate::global_intrinsic::materialize::prover_address_from_pubkey(pk)
                                .ok()
                        })
                        .map(|addr| addr.to_vec())
                })
        }
        _ => None,
    }
}

/// Whether this op type needs an allocation tree for validation.
fn needs_allocation_tree(inner_tp: u32) -> bool {
    use crate::global_intrinsic::prover_filter_ops::*;
    matches!(inner_tp, TYPE_PROVER_PAUSE | TYPE_PROVER_RESUME)
}

/// Load the allocation tree for filter-based ops.
fn extract_filter_and_load_alloc(
    inner_bytes: &[u8],
    inner_tp: u32,
    prover_address: &[u8],
    state: &crate::hypergraph_state::HypergraphState,
    domain: &[u8],
    va_disc: &[u8; 32],
) -> Option<quil_tries::VectorCommitmentTree> {
    use crate::global_intrinsic::prover_filter_ops::*;

    // Get the filter from the op
    let filter = match inner_tp {
        TYPE_PROVER_PAUSE => ProverPause::from_canonical_bytes(inner_bytes)
            .ok()
            .map(|op| op.filter),
        TYPE_PROVER_RESUME => ProverResume::from_canonical_bytes(inner_bytes)
            .ok()
            .map(|op| op.filter),
        _ => None,
    }?;

    // Load the prover tree to get public key for allocation address computation
    let prover_data = state.get(domain, prover_address, va_disc).ok()??;
    if prover_data.is_empty() {
        return None;
    }
    let prover_tree = crate::prover_registry::rebuild_vertex_tree_from_blob(&prover_data);
    let pubkey = crate::global_schema::read_field(&prover_tree, "prover:Prover", "PublicKey")?;
    if pubkey.is_empty() {
        return None;
    }

    // Compute allocation address
    let alloc_addr =
        crate::global_intrinsic::materialize::allocation_address(&pubkey, &filter).ok()?;

    // Load allocation vertex
    let alloc_data = state.get(domain, &alloc_addr, va_disc).ok()??;
    if alloc_data.is_empty() {
        return None;
    }
    Some(crate::prover_registry::rebuild_vertex_tree_from_blob(
        &alloc_data,
    ))
}

// =====================================================================
// Token transaction helpers
// =====================================================================

/// Write materialized coin and spent marker vertices to the HypergraphState.
/// Roll back an unsuccessful operation before distinguishing a deterministic
/// rejection from a local failure that must abort frame processing.
fn finish_token_step(
    state: Option<&crate::hypergraph_state::HypergraphState>,
    savepoint: Option<usize>,
    inner_tp: u32,
    result: Result<()>,
) -> Result<()> {
    if let Err(e) = result {
        if let (Some(state), Some(savepoint)) = (state, savepoint) {
            state.rollback_to(savepoint);
        }
        let _ = inner_tp;
        return Err(e);
    }
    Ok(())
}

/// How often one prover's rejections of one operation kind get a line.
const REJECTION_LINE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
/// Provers and kinds tracked at once. Past it a newcomer waits for an entry to
/// age out, so rejected operations cannot grow the map or the log without
/// bound: at most this many lines per interval.
const REJECTION_LINE_KEYS: usize = 64;

/// Whether a rejection of `key` (operation type, prover) gets a line at `now`.
fn rejection_line_due(
    seen: &mut std::collections::HashMap<(u32, Vec<u8>), std::time::Instant>,
    key: (u32, Vec<u8>),
    now: std::time::Instant,
) -> bool {
    if seen.len() >= REJECTION_LINE_KEYS {
        seen.retain(|_, at| now.duration_since(*at) < REJECTION_LINE_INTERVAL);
    }
    match seen.get(&key) {
        Some(at) if now.duration_since(*at) < REJECTION_LINE_INTERVAL => false,
        None if seen.len() >= REJECTION_LINE_KEYS => false,
        _ => {
            seen.insert(key, now);
            true
        }
    }
}

/// Run a GLOBAL message's requests on `state`, without publishing: a
/// refused request's writes roll back to its own savepoint, a failed
/// message's to the message's. Returns the storage seat parts the
/// message's standing steps applied.
pub(crate) fn invoke_global_message(
    intrinsic: Option<&crate::global_intrinsic::intrinsic::GlobalIntrinsic>,
    state: Option<&crate::hypergraph_state::HypergraphState>,
    frame_number: u64,
    message: &[u8],
) -> Result<Vec<quil_types::execution::SeatPartChange>> {
    if message.len() < 4 {
        return Ok(Vec::new());
    }
    let mut buf = [0u8; 4];
    buf.copy_from_slice(&message[..4]);
    let tp = u32::from_be_bytes(buf);

    let checkpoint = state.map_or(0, |state| state.changeset_len());
    let invoke = |inner_bytes: &[u8], inner_tp: u32| -> Result<()> {
        if (inner_tp == crate::global_intrinsic::handoff::TYPE_COMMITTEE_HANDOFF
            || inner_tp == crate::global_intrinsic::handoff::TYPE_PRESENCE_REPORT
            || inner_tp == crate::global_intrinsic::storage_epoch_proof::TYPE_STORAGE_EPOCH_PROOF)
            && (intrinsic.is_none() || state.is_none())
        {
            return Err(QuilError::ExecutionUnavailable(
                "handoff execution requires authenticated global state".into(),
            ));
        }
        if !crate::global_engine::is_global_type_prefix_at(inner_tp, frame_number) {
            return Ok(());
        }
        if let (Some(intrinsic), Some(state)) = (intrinsic, state) {
            let step_checkpoint = state.changeset_len();
            if let Err(error) = intrinsic.invoke_step(frame_number, inner_bytes, state) {
                return finish_global_step(
                    state,
                    step_checkpoint,
                    frame_number,
                    inner_bytes,
                    inner_tp,
                    error,
                );
            }
        }
        Ok(())
    };
    let result = match tp {
        TYPE_MESSAGE_BUNDLE => {
            let bundle = CanonicalMessageBundle::from_canonical_bytes(message)?;
            bundle
                .requests
                .iter()
                .flatten()
                .try_for_each(|request| invoke(&request.inner_bytes, request.inner_type_prefix))
        }
        TYPE_MESSAGE_REQUEST => {
            let request = CanonicalMessageRequest::from_canonical_bytes(message)?;
            invoke(&request.inner_bytes, request.inner_type_prefix)
        }
        _ => Err(QuilError::InvalidArgument(
            "global: unsupported message type".into(),
        )),
    };
    if let Err(error) = result {
        if let Some(state) = state {
            state.rollback_to(checkpoint);
        }
        return Err(error);
    }
    Ok(state.map_or_else(Vec::new, |state| state.seat_parts_since(checkpoint)))
}

/// Global lifecycle rejections remain per-operation skips. Infrastructure
/// failures must reach the frame caller, and a leader's trial learns of its own
/// stop, which refuses nothing. None may retain partial step writes.
/// A rejection also says so at info, bounded: the sender was told only that
/// the message went out. Logging only; every node decides the same either way.
fn finish_global_step(
    state: &crate::hypergraph_state::HypergraphState,
    checkpoint: usize,
    frame_number: u64,
    inner_bytes: &[u8],
    inner_type: u32,
    error: QuilError,
) -> Result<()> {
    state.rollback_to(checkpoint);
    if error.is_execution_unavailable() || error.is_trial_stopped() {
        return Err(error);
    }
    tracing::debug!(inner_type, %error, "global operation rejected");
    static SEEN: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<(u32, Vec<u8>), std::time::Instant>>,
    > = std::sync::OnceLock::new();
    let prover = extract_prover_address(inner_bytes, inner_type).unwrap_or_default();
    let due = SEEN
        .get_or_init(Default::default)
        .lock()
        .is_ok_and(|mut seen| {
            rejection_line_due(
                &mut seen,
                (inner_type, prover.clone()),
                std::time::Instant::now(),
            )
        });
    if due {
        let kind = crate::global_engine::peek_global_message_kind(inner_bytes)
            .map_or_else(|_| "unknown".to_string(), |kind| format!("{kind:?}"));
        tracing::info!(frame = frame_number, kind = %kind, prover = %hex::encode(&prover), %error,
            scope = "the sending prover",
            action = "the operation had no effect; if the prover is yours, check its allocations \
                      with qclient node prover status and send it again",
            "global operation rejected at execution and rolled back \
             (at most one line per prover and kind per minute)");
    }
    Ok(())
}

/// Publish the accepted changeset, or discard this attempt's changes
/// before returning a retryable staging failure. Atomic CRDT batch preparation
/// guarantees that an error has not published part of this changeset.
fn publish_execution_changes(
    state: Option<&crate::hypergraph_state::HypergraphState>,
    checkpoint: usize,
) -> Result<()> {
    if let Some(state) = state {
        if let Err(error) = state.commit() {
            state.rollback_to(checkpoint);
            return Err(error);
        }
        // Published data is now readable through the CRDT fallback. Do not
        // accumulate and replay successful changesets on subsequent messages.
        state.abort();
    }
    Ok(())
}

/// Refuse a token message creating an application unless it is addressed to
/// the token base domain. Settlement admission prices a creation by the
/// message's address, and the QUIL token's own messages skip it (they pay in
/// QUIL), so a token deploy carried there created an application unpaid. The
/// client and the global frame address every deploy to the base domain.
fn refuse_creation_off_base_domain<'a>(
    address: &[u8],
    mut requests: impl Iterator<Item = &'a CanonicalMessageRequest>,
) -> Result<()> {
    let base = crate::token_intrinsic::constants::token_base_domain();
    if address.get(..32) == Some(&base[..]) {
        return Ok(());
    }
    if requests.any(|r| r.inner_type_prefix == crate::token_intrinsic::TYPE_TOKEN_DEPLOY) {
        return Err(QuilError::InvalidArgument(
            "token: a deploy creates an application only at the token base domain".into(),
        ));
    }
    Ok(())
}

/// Stage a token bundle atomically. No fee producer or earlier operation may
/// survive a later rejection merely because its individual step succeeded.
/// CRDT commit remains the caller's responsibility after all steps succeed.
/// World-state growth (bytes) a request adds to a custom-token application,
/// the unit its QUIL fee is priced in: a confidential operation's staged growth
/// and a deploy or update's configuration. Other requests cost nothing here
/// (a settlement claim's own marker is priced by the claim admission).
#[cfg(feature = "native-proof")]
/// State growth a token request adds beyond what `request_cost` already
/// prices: the staged growth of a confidential operation. Deploys and updates
/// are priced by `request_cost`, which the paying wallet uses too, so they must
/// not be counted again here.
fn token_consumer_cost(request: &CanonicalMessageRequest) -> Result<u64> {
    if crate::token_intrinsic::dispatch::is_confidential_type(request.inner_type_prefix) {
        return crate::token_intrinsic::cost::state_growth(&request.inner_bytes);
    }
    Ok(0)
}

fn run_token_bundle(
    state: Option<&crate::hypergraph_state::HypergraphState>,
    bundle: &CanonicalMessageBundle,
    mut run_one: impl FnMut(&[u8], u32) -> Result<()>,
) -> Result<()> {
    let checkpoint = state.map(|s| s.changeset_len());
    for request in bundle.requests.iter().flatten() {
        if let Err(error) = run_one(&request.inner_bytes, request.inner_type_prefix) {
            if let (Some(state), Some(checkpoint)) = (state, checkpoint) {
                state.rollback_to(checkpoint);
            }
            return Err(error);
        }
    }
    Ok(())
}

/// Compute execution engine — handles circuit deployment and execution.
///
/// Crypto + compiler dependencies are mandatory. There is no longer a
/// "structural peek only" fallback at dispatch time.
pub struct ComputeExecutionEngine {
    /// Set at construction and carried for parity with the Go engines;
    /// dispatch no longer branches on it.
    #[allow(dead_code)]
    mode: ExecutionMode,
    state: Option<Arc<crate::hypergraph_state::HypergraphState>>,
    key_manager: Arc<dyn quil_types::crypto::KeyManager>,
    circuit_compiler: Arc<dyn quil_types::execution::CircuitCompiler>,
    /// Canonical global frames, for settlement claims funding compute writes.
    global_clock: Option<Arc<dyn quil_types::store::ClockStore>>,
    /// Network selector whose first citable global frame bounds those claims
    /// (mainnet unless [`Self::set_network`] names another).
    network: u8,
}

impl TokenExecutionEngine {
    /// The venue this engine executes in.
    pub fn mode(&self) -> ExecutionMode {
        self.mode
    }

    /// Whether this engine's store holds only the shard whose frames it
    /// executes: a worker's own store. Workers configure the application
    /// venue (`with_application_venue`); a manager built without the global
    /// engine starts there too. A manager in the global venue (the master's:
    /// GLOBAL, and an archive replaying every shard into one store) holds the
    /// whole application, whatever venue a frame's context names.
    pub fn shard_store(&self) -> bool {
        self.mode == ExecutionMode::Application
    }

    /// Read canonical global frames (reward mint and mint-claim citations)
    /// from `store`. A thread worker's own clock store holds only its app-shard
    /// chain; the master's store holds the global chain.
    pub fn set_global_clock_store(&mut self, store: Arc<dyn quil_types::store::ClockStore>) {
        self.clock_store = store;
    }

    /// Set the venue: application workers execute app-shard frames, whose
    /// claims are bounded by the frame's certified global anchor rather than
    /// by the execution frame number.
    pub fn set_mode(&mut self, mode: ExecutionMode) {
        self.mode = mode;
    }
}

impl ComputeExecutionEngine {
    /// Build a `ComputeExecutionEngine`. Proof-of-payment now uses Falcon
    /// (post-quantum) — no bulletproof/decaf dependency.
    pub fn new(
        mode: ExecutionMode,
        key_manager: Arc<dyn quil_types::crypto::KeyManager>,
        circuit_compiler: Arc<dyn quil_types::execution::CircuitCompiler>,
    ) -> Self {
        Self {
            mode,
            state: None,
            key_manager,
            circuit_compiler,
            global_clock: None,
            network: crate::pricing::MAINNET_NETWORK,
        }
    }

    /// Construct with hypergraph state so materialize writes the
    /// deploy / execute / finalize vertices.
    pub fn new_with_state(
        mode: ExecutionMode,
        crdt: Arc<quil_hypergraph::HypergraphCrdt>,
        key_manager: Arc<dyn quil_types::crypto::KeyManager>,
        circuit_compiler: Arc<dyn quil_types::execution::CircuitCompiler>,
    ) -> Self {
        let state = Arc::new(crate::hypergraph_state::HypergraphState::new(crdt));
        Self {
            mode,
            state: Some(state),
            key_manager,
            circuit_compiler,
            global_clock: None,
            network: crate::pricing::MAINNET_NETWORK,
        }
    }
}

/// The venue a frame executes in: the context's, when it names one, else the
/// engine's configured venue.
#[cfg_attr(not(feature = "native-proof"), allow(dead_code))]
fn effective_mode(
    own: ExecutionMode,
    context: quil_types::execution::FrameExecutionContext,
) -> ExecutionMode {
    match context.venue {
        Some(quil_types::execution::Venue::Global) => ExecutionMode::Global,
        Some(quil_types::execution::Venue::Application) => ExecutionMode::Application,
        None => own,
    }
}

/// Newest global frame a claim (mint, pending or settlement) may cite. An
/// explicit anchor is authoritative: app-shard materialization (workers,
/// archive ingest, including managers built for the global venue) passes the
/// frame's certified global anchor and the global materializer passes frame − 1.
/// Only a global-venue caller without one derives it from the frame number.
fn settlement_global_bound(
    mode: ExecutionMode,
    context: quil_types::execution::FrameExecutionContext,
) -> Option<u64> {
    match (mode, context.finalized_global_frame) {
        (_, Some(anchor)) => Some(anchor),
        (ExecutionMode::Global, None) => context.frame_number.checked_sub(1),
        (ExecutionMode::Application, None) => None,
    }
}

impl ComputeExecutionEngine {
    /// Store holding canonical global frames (settlement claim citations).
    pub fn set_global_clock_store(&mut self, store: Arc<dyn quil_types::store::ClockStore>) {
        self.global_clock = Some(store);
    }

    /// The network selector this engine executes for; every node of a
    /// network sets the same one.
    pub fn set_network(&mut self, network: u8) {
        self.network = network;
    }
}

impl ShardExecutionEngine for ComputeExecutionEngine {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn get_name(&self) -> &str {
        "compute"
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }

    fn process_message(
        &self,
        frame_number: u64,
        fee_multiplier: &BigInt,
        address: &[u8],
        message: &[u8],
    ) -> Result<ProcessMessageResult> {
        self.process_message_with_context(
            quil_types::execution::FrameExecutionContext {
                frame_number,
                finalized_global_frame: None,
                venue: None,
                shard: quil_types::execution::ShardPath::WHOLE,
                pomw_basis: None,
            },
            fee_multiplier,
            address,
            message,
        )
    }

    /// Admit the message's payment (a settlement claim covering its state
    /// growth), execute it, and commit its writes atomically.
    fn process_message_with_context(
        &self,
        context: quil_types::execution::FrameExecutionContext,
        fee_multiplier: &BigInt,
        address: &[u8],
        message: &[u8],
    ) -> Result<ProcessMessageResult> {
        let result = (|| {
            #[cfg(feature = "confidential-tokens")]
            crate::token_intrinsic::settlement_claim::admit_paid_message(
                &crate::token_intrinsic::settlement_claim::PaymentContext {
                    state: self.state.as_deref(),
                    clock: self.global_clock.as_deref(),
                    network: &crate::token_intrinsic::state::network_identifier(self.network),
                    global_bound: settlement_global_bound(
                        effective_mode(self.mode, context),
                        context,
                    ),
                    frame_number: context.frame_number,
                    multiplier: fee_multiplier,
                    basis: context.pomw_basis,
                    shard: context.shard,
                },
                address,
                message,
            )?;
            #[cfg(not(feature = "confidential-tokens"))]
            let _ = fee_multiplier;
            self.process_unpaid(context, address, message)
        })();
        match (self.state.as_ref(), result) {
            (Some(state), Ok(outcome)) => {
                state.commit()?;
                state.abort();
                Ok(outcome)
            }
            (Some(state), Err(e)) => {
                state.abort();
                Err(e)
            }
            (None, result) => result,
        }
    }

    fn validate_message(&self, _: u64, address: &[u8], message: &[u8]) -> Result<()> {
        if message.len() < 4 {
            return Ok(());
        }
        let mut buf = [0u8; 4];
        buf.copy_from_slice(&message[..4]);
        let tp = u32::from_be_bytes(buf);
        match tp {
            TYPE_MESSAGE_BUNDLE => {
                let bundle = CanonicalMessageBundle::from_canonical_bytes(message)?;
                for r in bundle.requests.iter().flatten() {
                    self.validate_inner_op(address, r.inner_type_prefix, &r.inner_bytes)?;
                }
                Ok(())
            }
            TYPE_MESSAGE_REQUEST => {
                let req = CanonicalMessageRequest::from_canonical_bytes(message)?;
                self.validate_inner_op(address, req.inner_type_prefix, &req.inner_bytes)
            }
            _ => Err(QuilError::InvalidArgument(
                "compute: unsupported message type".into(),
            )),
        }
    }

    fn prove(&self, _: &[u8], _: u64, message: &[u8]) -> Result<global::MessageRequest> {
        decode_proto_message_request_for_engine(
            message,
            |inner| {
                matches!(
                    inner,
                    Some(MessageRequestInner::ComputeDeploy(_))
                        | Some(MessageRequestInner::ComputeUpdate(_))
                        | Some(MessageRequestInner::CodeDeploy(_))
                        | Some(MessageRequestInner::CodeExecute(_))
                        | Some(MessageRequestInner::CodeFinalize(_)),
                )
            },
            "compute",
        )
    }
    fn lock(&self, _: u64, _: &[u8], _: &[u8]) -> Result<Vec<Vec<u8>>> {
        Ok(Vec::new())
    }
    fn unlock(&self) -> Result<()> {
        Ok(())
    }
    fn get_cost(&self, _: &[u8]) -> Result<BigInt> {
        Ok(BigInt::from(0))
    }
    fn get_capabilities(&self) -> Vec<node::Capability> {
        crate::compute_engine::compute_engine_capabilities()
    }
}

impl ComputeExecutionEngine {
    /// What admission checks of one op: its kind, and for an update whether
    /// the stored owner signed it. An engine without state cannot tell, and
    /// executes no update either.
    fn validate_inner_op(&self, address: &[u8], inner_tp: u32, inner_bytes: &[u8]) -> Result<()> {
        if !crate::compute_engine::is_compute_type_prefix(inner_tp) {
            return Ok(());
        }
        crate::compute_engine::peek_compute_message_kind(inner_bytes)?;
        if inner_tp == crate::compute_intrinsic::config::TYPE_COMPUTE_UPDATE {
            if let Some(state) = self.state.as_deref() {
                self.verified_update(state, address, inner_bytes, None)?;
            }
        }
        Ok(())
    }

    /// Decode a compute update of the application at `address` and verify it
    /// ([`crate::owner_key::verify_update`]); return it with its new
    /// configuration, if it names one.
    fn verified_update(
        &self,
        state: &crate::hypergraph_state::HypergraphState,
        address: &[u8],
        inner_bytes: &[u8],
        context: Option<quil_types::execution::FrameExecutionContext>,
    ) -> Result<(
        crate::compute_intrinsic::config::ComputeUpdate,
        Option<crate::compute_intrinsic::config::ComputeConfiguration>,
    )> {
        use crate::compute_intrinsic::config::{ComputeConfiguration, ComputeUpdate};
        let update = ComputeUpdate::from_canonical_bytes(inner_bytes)?;
        if address.len() != 32 {
            return Err(QuilError::InvalidArgument(
                "compute update: address must be 32 bytes".into(),
            ));
        }
        if update.public_key_signature_bls48581.is_empty() {
            return Err(QuilError::InvalidArgument(
                "compute update: missing signature".into(),
            ));
        }
        let config = if update.config.is_empty() {
            None
        } else {
            Some(ComputeConfiguration::from_canonical_bytes(&update.config)?)
        };
        let mut without_sig = update.clone();
        without_sig.public_key_signature_bls48581 = Vec::new();
        crate::owner_key::verify_update(
            state,
            address,
            &crate::owner_key::COMPUTE_UPDATE,
            &crate::owner_key::SignedUpdate {
                config_owner: config.as_ref().map(|c| c.owner_public_key.as_slice()),
                rdf_schema: &update.rdf_schema,
                message: &without_sig.to_canonical_bytes()?,
                signature: &update.public_key_signature_bls48581,
            },
            self.key_manager.as_ref(),
            context,
        )?;
        if let Some(config) = &config {
            config.check_key_lengths()?;
        }
        Ok((update, config))
    }

    fn process_unpaid(
        &self,
        context: quil_types::execution::FrameExecutionContext,
        address: &[u8],
        message: &[u8],
    ) -> Result<ProcessMessageResult> {
        let frame_number = context.frame_number;
        if message.len() < 4 {
            return Ok(ProcessMessageResult {
                messages: Vec::new(),
                state: Vec::new(),
                seat_parts: Vec::new(),
            });
        }
        let mut buf = [0u8; 4];
        buf.copy_from_slice(&message[..4]);
        let tp = u32::from_be_bytes(buf);

        let invoke_compute = |inner_bytes: &[u8], inner_tp: u32| -> Result<()> {
            if !crate::compute_engine::is_compute_type_prefix(inner_tp) {
                return Ok(());
            }
            // State is required for materialization; if absent, we run
            // verify-only and skip the state writes.
            let state = self.state.as_deref();
            // Crypto/compiler are mandatory engine inputs — no
            // conditional verify gates.
            let km = self.key_manager.as_ref();
            let cc = self.circuit_compiler.as_ref();
            match inner_tp {
                crate::compute_intrinsic::TYPE_CODE_DEPLOYMENT => {
                    let dep = crate::compute_intrinsic::CodeDeployment::from_canonical_bytes(
                        inner_bytes,
                    )?;
                    if crate::compute_domain::compute_domain_guarded(context) {
                        crate::compute_intrinsic::intrinsic::check_op_domain(
                            "code deploy",
                            &dep.domain,
                            address,
                        )?;
                    }
                    let _ = crate::compute_intrinsic::intrinsic::verify_code_deployment(
                        cc,
                        &dep.circuit,
                    )?;
                    if let Some(s) = state {
                        let _ = crate::compute_intrinsic::materialize::materialize_code_deploy(
                            s,
                            &dep,
                            frame_number,
                        )?;
                    }
                }
                crate::compute_intrinsic::TYPE_CODE_EXECUTE => {
                    let ex =
                        crate::compute_intrinsic::CodeExecute::from_canonical_bytes(inner_bytes)?;
                    if crate::compute_domain::compute_domain_guarded(context) {
                        crate::compute_intrinsic::intrinsic::check_op_domain(
                            "code execute",
                            &ex.domain,
                            address,
                        )?;
                    }
                    let ok = crate::compute_intrinsic::intrinsic::verify_code_execute(&ex)?;
                    if !ok {
                        return Err(QuilError::InvalidArgument(
                            "code execute: verify failed".into(),
                        ));
                    }
                    if let Some(s) = state {
                        let _ = crate::compute_intrinsic::materialize::materialize_code_execute(
                            s,
                            &ex,
                            frame_number,
                        )?;
                    }
                }
                crate::compute_intrinsic::TYPE_CODE_FINALIZE => {
                    let fin =
                        crate::compute_intrinsic::CodeFinalize::from_canonical_bytes(inner_bytes)?;
                    if address.len() != 32 {
                        return Err(QuilError::InvalidArgument(
                            "code finalize: address must be 32 bytes".into(),
                        ));
                    }
                    let mut domain = [0u8; 32];
                    domain.copy_from_slice(&address[..32]);
                    // The application's write key signs a finalize; it is
                    // read from the metadata vertex.
                    let s = state.ok_or_else(|| {
                        QuilError::InvalidArgument(
                            "code finalize: hypergraph state not installed — \
                         cannot resolve write_public_key"
                                .into(),
                        )
                    })?;
                    let write_key = if crate::owner_key::owner_key_stored(context) {
                        crate::owner_key::code_finalize_key(s, address)?
                    } else {
                        unscheduled_code_finalize_key(s, address)?
                    };
                    let _ = crate::compute_intrinsic::intrinsic::verify_code_finalize(
                        &fin, &domain, &write_key, km,
                    )?;
                    crate::compute_intrinsic::materialize::materialize_code_finalize(
                        s,
                        &fin,
                        &domain,
                        frame_number,
                    )?;
                }
                crate::compute_intrinsic::config::TYPE_COMPUTE_DEPLOY => {
                    // Initial deploy: derive the new compute app's domain
                    // and write the full metadata vertex (config + RDF +
                    // COMPUTE_INTRINSIC_DOMAIN type-domain) so the manager
                    // routes the derived domain to the compute engine.
                    // Mirrors Go ComputeIntrinsic.Deploy deploy branch.
                    let deploy =
                        crate::compute_intrinsic::config::ComputeDeploy::from_canonical_bytes(
                            inner_bytes,
                        )?;
                    if !deploy.config.is_empty() {
                        let cfg = crate::compute_intrinsic::config::ComputeConfiguration::from_canonical_bytes(&deploy.config)?;
                        let s = state.ok_or_else(|| {
                            QuilError::InvalidArgument(
                                "compute deploy: hypergraph state not installed".into(),
                            )
                        })?;
                        let store_owner = crate::owner_key::owner_key_stored(context);
                        if crate::config_replay::config_replay_guarded(context) {
                            let (_, domain) =
                                crate::compute_intrinsic::materialize::compute_deployment(
                                    &cfg,
                                    store_owner,
                                )?;
                            crate::config_replay::refuse_redeploy(s, &domain, "compute")?;
                        }
                        // The compute engine has no inclusion_prover field
                        // of its own; commit metadata sub-trees with the
                        // CRDT's prover (same one the frame commit uses).
                        let prover = s.crdt().prover().clone();
                        let _derived =
                            crate::compute_intrinsic::materialize::materialize_compute_deploy_init(
                                s,
                                &cfg,
                                &deploy.rdf_schema,
                                store_owner,
                                frame_number,
                                prover.as_ref(),
                            )?;
                    }
                }
                crate::compute_intrinsic::config::TYPE_COMPUTE_UPDATE => {
                    // Only the stored owner updates an application: a FALCON
                    // signature over the update with its signature cleared.
                    // From the config replay frame it also covers the digest
                    // of the metadata vertex the update replaces.
                    let s = state.ok_or_else(|| {
                        QuilError::InvalidArgument(
                            "compute update: hypergraph state not installed".into(),
                        )
                    })?;
                    let (update, cfg) =
                        self.verified_update(s, address, inner_bytes, Some(context))?;
                    let prover = s.crdt().prover().clone();
                    crate::compute_intrinsic::materialize::materialize_compute_update(
                        s,
                        address,
                        cfg.as_ref(),
                        &update.rdf_schema,
                        frame_number,
                        prover.as_ref(),
                    )?;
                    if crate::config_replay::config_replay_guarded(context) {
                        crate::config_replay::advance_update_sequence(s, address, frame_number)?;
                    }
                }
                _ => {
                    crate::compute_engine::peek_compute_message_kind(inner_bytes)?;
                }
            }
            Ok(())
        };

        match tp {
            TYPE_MESSAGE_BUNDLE => {
                let bundle = CanonicalMessageBundle::from_canonical_bytes(message)?;
                for r in bundle.requests.iter().flatten() {
                    invoke_compute(&r.inner_bytes, r.inner_type_prefix)?;
                }
                Ok(ProcessMessageResult {
                    messages: Vec::new(),
                    state: Vec::new(),
                    seat_parts: Vec::new(),
                })
            }
            TYPE_MESSAGE_REQUEST => {
                let req = CanonicalMessageRequest::from_canonical_bytes(message)?;
                invoke_compute(&req.inner_bytes, req.inner_type_prefix)?;
                Ok(ProcessMessageResult {
                    messages: Vec::new(),
                    state: Vec::new(),
                    seat_parts: Vec::new(),
                })
            }
            _ => Err(QuilError::InvalidArgument(
                "compute: unsupported message type".into(),
            )),
        }
    }
}

/// The key a code finalize is verified with before the owner key frame, read
/// as builds without that frame read it, so that every node gives the same
/// verdict. It takes the metadata vertex for a canonical configuration, which
/// a deploy never writes there: the finalize of any deployed application is
/// refused here.
fn unscheduled_code_finalize_key(
    state: &crate::hypergraph_state::HypergraphState,
    address: &[u8],
) -> Result<Vec<u8>> {
    let vertex = state
        .get(
            address,
            &crate::hypergraph_state::HYPERGRAPH_METADATA_ADDRESS,
            &crate::hypergraph_state::vertex_adds_discriminator()?,
        )?
        .ok_or_else(|| {
            QuilError::InvalidArgument(
                "code finalize: compute config metadata vertex not found for this domain".into(),
            )
        })?;
    let config =
        crate::compute_intrinsic::config::ComputeConfiguration::from_canonical_bytes(&vertex)?;
    if config.write_public_key.is_empty() {
        return Err(QuilError::InvalidArgument(
            "code finalize: compute config has empty write_public_key".into(),
        ));
    }
    Ok(config.write_public_key)
}

/// Hypergraph execution engine — handles vertex/hyperedge add/remove.
pub struct HypergraphExecutionEngine {
    /// Set at construction and carried for parity with the Go engines;
    /// dispatch no longer branches on it.
    #[allow(dead_code)]
    mode: ExecutionMode,
    state: Option<Arc<crate::hypergraph_state::HypergraphState>>,
    inclusion_prover: Arc<dyn InclusionProver>,
    /// Mandatory. Resolves the Ed448 `WritePublicKey` for each
    /// hypergraph domain. Every VertexAdd/VertexRemove/HyperedgeAdd/
    /// HyperedgeRemove op must sign with this key; without a resolver
    /// no op can be verified, which means the engine cannot safely
    /// run.
    config_resolver: Arc<dyn crate::hypergraph_intrinsic::HypergraphConfigResolver>,
    /// Key manager for verifying `HypergraphUpdate` BLS48-581 aggregate
    /// signatures against the owner public key resolved from the config
    /// resolver. Optional only because `HypergraphExecutionEngine::new`
    /// is used by tests that don't exercise the update path; production
    /// wiring via `ExecutionEngineManager::new` always supplies it.
    /// The verify path returns `Err` when `update` traffic reaches an
    /// engine without a key manager installed.
    key_manager: Option<Arc<dyn quil_types::crypto::KeyManager>>,
    /// Canonical global frames, for settlement claims funding writes.
    global_clock: Option<Arc<dyn quil_types::store::ClockStore>>,
    /// Network selector whose first citable global frame bounds those claims
    /// (mainnet unless [`Self::set_network`] names another).
    network: u8,
}

impl HypergraphExecutionEngine {
    /// Store holding canonical global frames (settlement claim citations).
    pub fn set_global_clock_store(&mut self, store: Arc<dyn quil_types::store::ClockStore>) {
        self.global_clock = Some(store);
    }

    /// The network selector this engine executes for; every node of a
    /// network sets the same one.
    pub fn set_network(&mut self, network: u8) {
        self.network = network;
    }

    pub fn new(
        mode: ExecutionMode,
        config_resolver: Arc<dyn crate::hypergraph_intrinsic::HypergraphConfigResolver>,
    ) -> Self {
        Self {
            mode,
            state: None,
            inclusion_prover: Arc::new(NoopInclusionProver),
            config_resolver,
            key_manager: None,
            global_clock: None,
            network: crate::pricing::MAINNET_NETWORK,
        }
    }

    pub fn new_with_state(
        mode: ExecutionMode,
        crdt: Arc<quil_hypergraph::HypergraphCrdt>,
        config_resolver: Arc<dyn crate::hypergraph_intrinsic::HypergraphConfigResolver>,
    ) -> Self {
        let state = Arc::new(crate::hypergraph_state::HypergraphState::new(crdt));
        Self {
            mode,
            state: Some(state),
            inclusion_prover: Arc::new(NoopInclusionProver),
            config_resolver,
            key_manager: None,
            global_clock: None,
            network: crate::pricing::MAINNET_NETWORK,
        }
    }

    pub fn with_inclusion_prover(mut self, inclusion_prover: Arc<dyn InclusionProver>) -> Self {
        self.inclusion_prover = inclusion_prover;
        self
    }

    pub fn with_key_manager(
        mut self,
        key_manager: Arc<dyn quil_types::crypto::KeyManager>,
    ) -> Self {
        self.key_manager = Some(key_manager);
        self
    }

    // Accessor for the mandatory dependency above; the op paths hold their
    // own reference.
    #[allow(dead_code)]
    fn inclusion_prover(&self) -> &Arc<dyn InclusionProver> {
        &self.inclusion_prover
    }
}

impl HypergraphExecutionEngine {
    /// Materialize a single hypergraph op (VertexAdd/Remove, HyperedgeAdd/Remove).
    /// `strict`: the frame executes under the strict validation epoch
    /// ([`quil_types::consensus::MAINNET_STRICT_VALIDATION_EPOCH`]).
    fn invoke_hypergraph_op(
        &self,
        frame_number: u64,
        strict: bool,
        inner_bytes: &[u8],
        domain: &[u8],
    ) -> Result<()> {
        let state = match &self.state {
            Some(s) => s,
            None => return Ok(()), // no state = skip
        };
        let msg = hg_dispatch::decode_and_validate(inner_bytes)?;

        // Authority gate. Three layers:
        //   1. Inner message `domain` matches routing `domain`.
        //   2. Domain is not a system-managed address (global,
        //      compute, QUIL token — written exclusively by their
        //      intrinsic materializers).
        //   3. Ed448 signature verifies against the hypergraph's
        //      `WritePublicKey` (when a resolver is configured).
        //      Without #3, any valid Ed448 key can impersonate a
        //      hypergraph owner.
        let inner_domain: &[u8] = match &msg {
            hg_dispatch::DispatchedMessage::VertexAdd(v) => &v.domain,
            hg_dispatch::DispatchedMessage::VertexRemove(v) => &v.domain,
            hg_dispatch::DispatchedMessage::HyperedgeAdd(h) => &h.domain,
            hg_dispatch::DispatchedMessage::HyperedgeRemove(h) => &h.domain,
        };
        if inner_domain != domain {
            return Err(QuilError::InvalidArgument(format!(
                "hypergraph: inner-domain/routing-domain mismatch (inner={}, routing={})",
                hex::encode(inner_domain),
                hex::encode(domain),
            )));
        }
        if inner_domain == &crate::domains::GLOBAL[..]
            || inner_domain == &crate::domains::COMPUTE[..]
            || inner_domain == &crate::domains::QUIL_TOKEN[..]
        {
            return Err(QuilError::InvalidArgument(format!(
                "hypergraph: write to system-managed domain {} rejected",
                hex::encode(inner_domain),
            )));
        }
        // An application holding an owner key, changes of this message
        // included: a write key its owner replaced signs nothing further.
        let owned = crate::owner_key::stored_application(
            state,
            domain,
            &crate::hypergraph_intrinsic::hypergraph_base_domain(),
        )?
        .filter(|application| application.owner_public_key().is_some());
        self.verify_op_authority(&msg, owned.as_ref())?;

        let va_disc = crate::hypergraph_state::vertex_adds_discriminator()?;
        let vr_disc = crate::hypergraph_state::vertex_removes_discriminator()?;
        let ha_disc = crate::hypergraph_state::hyperedge_adds_discriminator()?;
        let hr_disc = crate::hypergraph_state::hyperedge_removes_discriminator()?;

        // A settlement consumption marker is engine-owned: a vertex write or
        // removal at its address would let the record fund a second bundle.
        if let hg_dispatch::DispatchedMessage::VertexAdd(
            crate::hypergraph_intrinsic::types::VertexAdd {
                domain,
                data_address,
                ..
            },
        )
        | hg_dispatch::DispatchedMessage::VertexRemove(
            crate::hypergraph_intrinsic::types::VertexRemove {
                domain,
                data_address,
                ..
            },
        ) = &msg
        {
            // The metadata vertex holds the configuration and schema the
            // owner deployed: only the owner's update changes it, as code
            // execute already refuses that address. Where the application
            // holds an owner key this rests on that alone, not on the epoch.
            if (strict || owned.is_some())
                && data_address.as_slice()
                    == &crate::hypergraph_state::HYPERGRAPH_METADATA_ADDRESS[..]
            {
                return Err(QuilError::InvalidArgument(
                    "hypergraph: vertex address is the application's metadata vertex".into(),
                ));
            }
            #[cfg(feature = "confidential-tokens")]
            if state
                .get(domain, data_address, &va_disc)?
                .is_some_and(|blob| {
                    crate::token_intrinsic::settlement_claim::is_consumption_marker(&blob)
                })
            {
                return Err(QuilError::InvalidArgument(
                    "hypergraph: vertex address holds a settlement consumption marker".into(),
                ));
            }
            #[cfg(not(feature = "confidential-tokens"))]
            let _ = (domain, data_address);
        }

        match msg {
            hg_dispatch::DispatchedMessage::VertexAdd(v) => {
                // Build the vertex-data tree from the confidential-field chunk
                // list. `v.data` is the wire-encoded list (u16 count + per-field
                // u16 size + bytes); each field is a commit-and-encrypt
                // ConfidentialField stored verbatim under its BE-u64 index.
                let chunks = crate::hypergraph_intrinsic::split_vertex_add_proof_chunks(&v.data)
                    .unwrap_or_default();
                let tree = crate::hypergraph_intrinsic::encrypted_to_vertex_tree(&chunks)?;
                let blob = crate::prover_registry::vertex_tree_to_blob(&tree);
                state.set(&v.domain, &v.data_address, &va_disc, frame_number, blob)?;
            }
            hg_dispatch::DispatchedMessage::VertexRemove(v) => {
                state.delete(&v.domain, &v.data_address, &vr_disc, frame_number)?;
            }
            hg_dispatch::DispatchedMessage::HyperedgeAdd(h) => {
                // Hyperedge address is the data_address half of the
                // hyperedge ID, NOT a recomputed `poseidon(value)`. Go
                // writes at `hyperedgeID[32:]`. See
                // `hypergraph_hyperedge_add.go:57-83`.
                let addr = crate::hypergraph_intrinsic::extract_hyperedge_id(&h.value)
                    .map(|id| {
                        let mut a = [0u8; 32];
                        a.copy_from_slice(crate::hypergraph_intrinsic::hyperedge_id_data_address(
                            &id,
                        ));
                        a
                    })
                    .unwrap_or([0u8; 32]);
                state.set(&h.domain, &addr, &ha_disc, frame_number, h.value.clone())?;
            }
            hg_dispatch::DispatchedMessage::HyperedgeRemove(h) => {
                let addr = crate::hypergraph_intrinsic::extract_hyperedge_id(&h.value)
                    .map(|id| {
                        let mut a = [0u8; 32];
                        a.copy_from_slice(crate::hypergraph_intrinsic::hyperedge_id_data_address(
                            &id,
                        ));
                        a
                    })
                    .unwrap_or([0u8; 32]);
                state.delete(&h.domain, &addr, &hr_disc, frame_number)?;
            }
        }
        Ok(())
    }

    /// Resolve the hypergraph's `WritePublicKey` for the inner-domain
    /// and Ed448-verify the op's signature. Behavior by resolver state:
    ///
    /// - `None` (no resolver configured): logs a warning and accepts.
    ///   Existing system-shard gate is still enforced upstream.
    /// - `Some` but `write_public_key(domain) == None`: rejects.
    ///   An op against an undeployed hypergraph is always invalid.
    /// - `Some` and key resolves: rejects on signature mismatch.
    ///
    /// `owned` is the application when it holds an owner key; its own write
    /// key then decides, not the resolver's.
    fn verify_op_authority(
        &self,
        msg: &hg_dispatch::DispatchedMessage,
        owned: Option<&crate::owner_key::StoredApplication>,
    ) -> Result<()> {
        use crate::hypergraph_intrinsic::auth::{
            verify_op_signature, verify_op_signature_with_key, AuthCheck, OpForAuth,
        };
        let verify = |op: &OpForAuth<'_>| match owned {
            Some(application) => match application.write_public_key() {
                Some(key) => verify_op_signature_with_key(key, op),
                None => Ok(AuthCheck::UnknownDomain),
            },
            None => verify_op_signature(&self.config_resolver, op),
        };
        let op = match msg {
            hg_dispatch::DispatchedMessage::VertexAdd(v) => OpForAuth::VertexAdd(v),
            hg_dispatch::DispatchedMessage::VertexRemove(v) => OpForAuth::VertexRemove(v),
            hg_dispatch::DispatchedMessage::HyperedgeAdd(h) => {
                let commit = self.compute_hyperedge_commit(&h.value)?;
                let check = verify(&OpForAuth::HyperedgeAdd {
                    op: h,
                    commit: &commit,
                })?;
                return Self::auth_check_to_result(check, "hyperedge_add");
            }
            hg_dispatch::DispatchedMessage::HyperedgeRemove(h) => OpForAuth::HyperedgeRemove(h),
        };
        let check = verify(&op)?;
        let label = match msg {
            hg_dispatch::DispatchedMessage::VertexAdd(_) => "vertex_add",
            hg_dispatch::DispatchedMessage::VertexRemove(_) => "vertex_remove",
            hg_dispatch::DispatchedMessage::HyperedgeRemove(_) => "hyperedge_remove",
            hg_dispatch::DispatchedMessage::HyperedgeAdd(_) => unreachable!(),
        };
        Self::auth_check_to_result(check, label)
    }

    fn auth_check_to_result(
        check: crate::hypergraph_intrinsic::auth::AuthCheck,
        op_label: &str,
    ) -> Result<()> {
        use crate::hypergraph_intrinsic::auth::AuthCheck;
        match check {
            AuthCheck::Verified => Ok(()),
            AuthCheck::UnknownDomain => Err(QuilError::InvalidArgument(format!(
                "hypergraph {}: unknown deployment (no write key resolves)",
                op_label,
            ))),
            AuthCheck::Invalid => Err(QuilError::InvalidArgument(format!(
                "hypergraph {}: signature does not verify against write key",
                op_label,
            ))),
        }
    }

    /// Per-op materialization dispatch. Re-runs the verify path
    /// (defense-in-depth: a caller might invoke `process_message`
    /// without first calling `validate_message`) and then routes to
    /// the appropriate materializer. Deploy and Update materialization
    /// isn't ported yet — those branches return `Err` so they can't
    /// silently no-op past their verify gate.
    fn process_inner_op(
        &self,
        context: quil_types::execution::FrameExecutionContext,
        address: &[u8],
        inner_type_prefix: u32,
        inner_bytes: &[u8],
    ) -> Result<()> {
        let frame_number = context.frame_number;
        use crate::hypergraph_intrinsic::canonical::{
            TYPE_HYPERGRAPH_DEPLOYMENT, TYPE_HYPERGRAPH_UPDATE,
        };
        if !crate::hypergraph_engine::is_hypergraph_type_prefix(inner_type_prefix) {
            return Ok(());
        }
        // Defense-in-depth: re-verify before materializing. The
        // frame boundary wires validate_message before process_message,
        // but engines should not assume the caller has done that check.
        self.validate_inner_op(address, inner_type_prefix, inner_bytes, Some(context))?;
        match inner_type_prefix {
            TYPE_HYPERGRAPH_DEPLOYMENT => {
                // Derive the new hypergraph app's domain and write the
                // full metadata vertex (config + RDF + HYPERGRAPH_BASE_
                // DOMAIN type-domain) so the manager routes the derived
                // domain to the hypergraph engine. Mirrors Go
                // HypergraphIntrinsic.Deploy deploy branch.
                let dispatched =
                    crate::hypergraph_intrinsic::decode_and_validate_deploy(inner_bytes)?;
                if let (Some(cfg), Some(state)) =
                    (dispatched.deploy.config.as_ref(), self.state.as_ref())
                {
                    let store_owner = crate::owner_key::owner_key_stored(context);
                    if crate::config_replay::config_replay_guarded(context) {
                        let (_, domain) =
                            crate::hypergraph_intrinsic::hypergraph_deployment(cfg, store_owner)?;
                        crate::config_replay::refuse_redeploy(state, &domain, "hypergraph")?;
                    }
                    let _derived = crate::hypergraph_intrinsic::materialize_hypergraph_deploy_init(
                        state,
                        cfg,
                        &dispatched.deploy.rdf_schema,
                        store_owner,
                        frame_number,
                        self.inclusion_prover.as_ref(),
                    )?;
                }
                Ok(())
            }
            TYPE_HYPERGRAPH_UPDATE => {
                // The owner-key signature was already verified in
                // validate_inner_op → validate_hypergraph_update (run
                // before this match). Materialize the config/RDF swap
                // into the existing metadata vertex.
                let dispatched =
                    crate::hypergraph_intrinsic::dispatch::decode_and_validate_update(inner_bytes)?;
                if let Some(state) = self.state.as_ref() {
                    crate::hypergraph_intrinsic::materialize_hypergraph_update(
                        state,
                        address,
                        dispatched.update.config.as_ref(),
                        &dispatched.update.rdf_schema,
                        frame_number,
                        self.inclusion_prover.as_ref(),
                    )?;
                    if crate::config_replay::config_replay_guarded(context) {
                        crate::config_replay::advance_update_sequence(
                            state,
                            address,
                            frame_number,
                        )?;
                    }
                }
                Ok(())
            }
            _ => {
                // Vertex add/remove, hyperedge add/remove — existing
                // materialization path.
                let strict = quil_types::consensus::strict_validation_active(
                    context
                        .finalized_global_frame
                        .unwrap_or(context.frame_number),
                );
                self.invoke_hypergraph_op(frame_number, strict, inner_bytes, address)
            }
        }
    }

    /// Per-op validation dispatch. Routes the six hypergraph type
    /// prefixes (deploy, update, vertex add/remove, hyperedge
    /// add/remove) through their respective verify paths. Returns
    /// `Ok(())` for non-hypergraph prefixes (other engines might own
    /// them in the bundle) — engine routing already filtered by
    /// destination address.
    fn validate_inner_op(
        &self,
        address: &[u8],
        inner_type_prefix: u32,
        inner_bytes: &[u8],
        context: Option<quil_types::execution::FrameExecutionContext>,
    ) -> Result<()> {
        use crate::hypergraph_intrinsic::canonical::{
            TYPE_HYPERGRAPH_DEPLOYMENT, TYPE_HYPERGRAPH_UPDATE,
        };
        if !crate::hypergraph_engine::is_hypergraph_type_prefix(inner_type_prefix) {
            return Ok(());
        }
        match inner_type_prefix {
            TYPE_HYPERGRAPH_DEPLOYMENT => {
                // Structural validation only. The deploy creates a new
                // hypergraph addressed by a Poseidon hash of its config
                // commitment — that binding IS the auth check. There
                // is no signature on a Deploy in Go either (see
                // `HypergraphIntrinsic.Deploy` new-deploy branch).
                let dispatched =
                    crate::hypergraph_intrinsic::decode_and_validate_deploy(inner_bytes)?;
                // Defense-in-depth — re-assert config key lengths
                // after dispatch's structural validate. The
                // `HypergraphDeploy::validate()` already chains into
                // `config.validate()`, but a future refactor could
                // separate them; this explicit check keeps the
                // 57/57/(0|585) key-length invariant attached to the
                // engine entrypoint, not just the canonical decoder.
                if let Some(c) = dispatched.deploy.config.as_ref() {
                    c.validate()?;
                }
                Ok(())
            }
            TYPE_HYPERGRAPH_UPDATE => {
                self.validate_hypergraph_update(address, inner_bytes, context)
            }
            _ => {
                // Vertex add/remove, hyperedge add/remove — existing
                // dispatch path (structural decode + per-op validate).
                let msg = hg_dispatch::decode_and_validate(inner_bytes)?;
                // VertexAdd carries embedded verenc proofs. Mirrors
                // Go's Verify() which calls `d.Verify()` on every
                // proof (hypergraph_vertex_add.go:185-192) BEFORE
                // the signature check. Without this, a VertexAdd
                // with byte-shaped-but-cryptographically-invalid
                // proofs passes validation and corrupts the on-disk
                // tree at materialize time.
                if let hg_dispatch::DispatchedMessage::VertexAdd(v) = &msg {
                    let chunks =
                        crate::hypergraph_intrinsic::split_vertex_add_proof_chunks(&v.data)?;
                    crate::hypergraph_intrinsic::vertex_ops::verify_vertex_add_proofs(&chunks)?;
                }
                Ok(())
            }
        }
    }

    /// HypergraphUpdate verify path: the application at `domain`, the routing
    /// address, must hold an owner key, and that owner must have signed the
    /// update ([`crate::owner_key::verify_update`]). In a frame (`context`)
    /// the signature must bind exactly as the frame requires: from the config
    /// replay frame, to the digest of the metadata vertex the update
    /// replaces. Admission, which knows no frame, accepts either form.
    fn validate_hypergraph_update(
        &self,
        domain: &[u8],
        inner_bytes: &[u8],
        context: Option<quil_types::execution::FrameExecutionContext>,
    ) -> Result<()> {
        let dispatched = crate::hypergraph_intrinsic::decode_and_validate_update(inner_bytes)?;
        let update = &dispatched.update;
        // Re-assert config key lengths after dispatch's structural
        // validate. Same rationale as the deploy branch above.
        if let Some(c) = update.config.as_ref() {
            c.validate()?;
        }
        let sig = update
            .public_key_signature_bls48581
            .as_ref()
            .ok_or_else(|| {
                QuilError::InvalidArgument(
                    "hypergraph update: missing BLS48-581 aggregate signature".into(),
                )
            })?;
        let key_manager = self.key_manager.as_ref().ok_or_else(|| {
            QuilError::Internal(
                "hypergraph update: key_manager not installed — cannot verify signature".into(),
            )
        })?;
        let state = self.state.as_ref().ok_or_else(|| {
            QuilError::InvalidArgument("hypergraph update: hypergraph state not installed".into())
        })?;
        crate::owner_key::verify_update(
            state,
            domain,
            &crate::owner_key::HYPERGRAPH_UPDATE,
            &crate::owner_key::SignedUpdate {
                config_owner: update
                    .config
                    .as_ref()
                    .map(|c| c.owner_public_key.as_slice()),
                rdf_schema: &update.rdf_schema,
                message: &update.to_canonical_bytes_without_signature()?,
                signature: &sig.signature,
            },
            key_manager.as_ref(),
            context,
        )
    }

    /// Commit the extrinsic tree carried in a hyperedge atom's `value`.
    /// Layout: `[0x01][32 app_address][32 data_address][tree_bytes]`
    /// where `tree_bytes` is Go's `SerializeNonLazyTree` wire format.
    ///
    /// The extrinsic tree itself must structurally deserialize, and
    /// the resulting commit must be non-empty. Mirrors Go
    /// `hypergraph_hyperedge_add.go:166-172`. Without the non-empty
    /// gate, a hyperedge value can carry junk tail bytes that
    /// `deserialize_go_tree` accepts as an empty tree — verify would
    /// pass on an essentially-empty extrinsic, and materialize would
    /// write garbage.
    fn compute_hyperedge_commit(&self, value: &[u8]) -> Result<Vec<u8>> {
        // Single source of truth shared with the client's build path: the
        // extrinsic tree is committed with the SHA-256 hash-Merkle prover
        // (`ShaInclusionProver`), NOT KZG — matching how every other
        // vertex/shard commitment is formed now (`quil_tries::vertex_commitment`
        // / `hypergraph_state::tree_content_digest`). The wired
        // `self.inclusion_prover` is a stale KZG leftover; committing with it
        // here would make the client (which has no ceremony SRS) unable to
        // reproduce the signed commitment. This was the ONLY live consensus
        // caller of the wired prover, so delegating to the SHA path removes the
        // last KZG dependency from the hyperedge-add auth path.
        crate::hypergraph_intrinsic::hyperedge_ops::hyperedge_extrinsic_commit(value)
    }
}

impl ShardExecutionEngine for HypergraphExecutionEngine {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn get_name(&self) -> &str {
        "hypergraph"
    }

    fn validate_message(&self, _frame_number: u64, address: &[u8], message: &[u8]) -> Result<()> {
        let kind = crate::hypergraph_engine::peek_top_level_kind(message)?;
        match kind {
            crate::hypergraph_engine::MessageKindTopLevel::Bundle => {
                let bundle = CanonicalMessageBundle::from_canonical_bytes(message)?;
                for r in bundle.requests.iter().flatten() {
                    self.validate_inner_op(address, r.inner_type_prefix, &r.inner_bytes, None)?;
                }
                Ok(())
            }
            crate::hypergraph_engine::MessageKindTopLevel::Request => {
                let req = CanonicalMessageRequest::from_canonical_bytes(message)?;
                self.validate_inner_op(address, req.inner_type_prefix, &req.inner_bytes, None)?;
                Ok(())
            }
        }
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }

    fn process_message(
        &self,
        frame_number: u64,
        fee_multiplier: &BigInt,
        address: &[u8],
        message: &[u8],
    ) -> Result<ProcessMessageResult> {
        self.process_message_with_context(
            quil_types::execution::FrameExecutionContext {
                frame_number,
                finalized_global_frame: None,
                venue: None,
                shard: quil_types::execution::ShardPath::WHOLE,
                pomw_basis: None,
            },
            fee_multiplier,
            address,
            message,
        )
    }

    fn process_message_with_context(
        &self,
        context: quil_types::execution::FrameExecutionContext,
        fee_multiplier: &BigInt,
        address: &[u8],
        message: &[u8],
    ) -> Result<ProcessMessageResult> {
        let frame_number = context.frame_number;
        let kind = crate::hypergraph_engine::peek_top_level_kind(message)?;
        // Process the message's op(s), accumulating writes into the
        // HypergraphState changeset.
        let result: Result<()> = (|| {
            // Payment first: a state-growing bundle must open with a
            // settlement claim covering its dynamic cost; the claim's
            // consumption marker joins this message's changeset.
            #[cfg(feature = "confidential-tokens")]
            crate::token_intrinsic::settlement_claim::admit_paid_message(
                &crate::token_intrinsic::settlement_claim::PaymentContext {
                    state: self.state.as_deref(),
                    clock: self.global_clock.as_deref(),
                    network: &crate::token_intrinsic::state::network_identifier(self.network),
                    global_bound: settlement_global_bound(
                        effective_mode(self.mode, context),
                        context,
                    ),
                    frame_number,
                    multiplier: fee_multiplier,
                    basis: context.pomw_basis,
                    shard: context.shard,
                },
                address,
                message,
            )?;
            #[cfg(not(feature = "confidential-tokens"))]
            let _ = fee_multiplier;
            match kind {
                crate::hypergraph_engine::MessageKindTopLevel::Bundle => {
                    let bundle = CanonicalMessageBundle::from_canonical_bytes(message)?;
                    for r in bundle.requests.iter().flatten() {
                        self.process_inner_op(
                            context,
                            address,
                            r.inner_type_prefix,
                            &r.inner_bytes,
                        )?;
                    }
                }
                crate::hypergraph_engine::MessageKindTopLevel::Request => {
                    let req = CanonicalMessageRequest::from_canonical_bytes(message)?;
                    self.process_inner_op(
                        context,
                        address,
                        req.inner_type_prefix,
                        &req.inner_bytes,
                    )?;
                }
            }
            Ok(())
        })();

        // Flush accepted writes to the CRDT (`state.commit()` → `crdt.add_vertex`
        // / `remove_vertex` / `add_hyperedge` / `remove_hyperedge`), then clear
        // the changeset. On ANY error, discard this message's partial changeset —
        // mirrors GlobalExecutionEngine / TokenExecutionEngine's per-message
        // commit/abort. Without this the hypergraph engine's writes (deploy
        // metadata vertices AND vertex/hyperedge data) never reached the CRDT.
        if let Some(state) = self.state.as_ref() {
            match result {
                Ok(()) => {
                    state.commit()?;
                    state.abort();
                }
                Err(e) => {
                    state.abort();
                    return Err(e);
                }
            }
        } else {
            result?;
        }
        Ok(ProcessMessageResult {
            messages: Vec::new(),
            state: Vec::new(),
            seat_parts: Vec::new(),
        })
    }

    fn prove(&self, _: &[u8], _: u64, message: &[u8]) -> Result<global::MessageRequest> {
        decode_proto_message_request_for_engine(
            message,
            |inner| {
                matches!(
                    inner,
                    Some(MessageRequestInner::HypergraphDeploy(_))
                        | Some(MessageRequestInner::HypergraphUpdate(_))
                        | Some(MessageRequestInner::VertexAdd(_))
                        | Some(MessageRequestInner::VertexRemove(_))
                        | Some(MessageRequestInner::HyperedgeAdd(_))
                        | Some(MessageRequestInner::HyperedgeRemove(_)),
                )
            },
            "hypergraph",
        )
    }

    fn lock(&self, _frame_number: u64, _address: &[u8], message: &[u8]) -> Result<Vec<Vec<u8>>> {
        if message.len() < 4 {
            return Ok(Vec::new());
        }
        let kind = crate::hypergraph_engine::peek_top_level_kind(message);
        match kind {
            Ok(crate::hypergraph_engine::MessageKindTopLevel::Bundle) => {
                let bundle = CanonicalMessageBundle::from_canonical_bytes(message)?;
                let mut all_addrs = Vec::new();
                for r in bundle.requests.iter().flatten() {
                    if crate::hypergraph_engine::is_hypergraph_type_prefix(r.inner_type_prefix) {
                        if let Ok(msg) = hg_dispatch::decode_message(&r.inner_bytes) {
                            let (_, writes) = msg.lock_addresses()?;
                            all_addrs.extend(writes);
                        }
                    }
                }
                Ok(all_addrs)
            }
            _ => {
                // Try as a single op
                if let Ok(msg) = hg_dispatch::decode_message(message) {
                    let (_, writes) = msg.lock_addresses()?;
                    return Ok(writes);
                }
                Ok(Vec::new())
            }
        }
    }

    fn unlock(&self) -> Result<()> {
        Ok(())
    }

    fn get_cost(&self, message: &[u8]) -> Result<BigInt> {
        if message.len() < 8 {
            return Ok(BigInt::from(0));
        }
        let req = CanonicalMessageRequest::from_canonical_bytes(message)?;
        // Route based on inner type prefix to the per-op cost helpers.
        match req.inner_type_prefix {
            crate::hypergraph_intrinsic::canonical::TYPE_VERTEX_ADD => {
                let va =
                    crate::hypergraph_intrinsic::VertexAdd::from_canonical_bytes(&req.inner_bytes)?;
                va.get_cost()
            }
            crate::hypergraph_intrinsic::canonical::TYPE_VERTEX_REMOVE => Ok(BigInt::from(
                crate::hypergraph_intrinsic::VERTEX_REMOVE_COST,
            )),
            crate::hypergraph_intrinsic::canonical::TYPE_HYPEREDGE_REMOVE => Ok(BigInt::from(
                crate::hypergraph_intrinsic::HYPEREDGE_REMOVE_COST,
            )),
            crate::hypergraph_intrinsic::canonical::TYPE_HYPERGRAPH_DEPLOYMENT
            | crate::hypergraph_intrinsic::canonical::TYPE_HYPERGRAPH_UPDATE => {
                // Deploy/update cost is schema+keys — needs config decode
                // which we have but don't want to duplicate the logic from
                // hypergraph_engine::get_cost_from_request. For now return 0.
                Ok(BigInt::from(0))
            }
            _ => Ok(BigInt::from(0)),
        }
    }

    fn get_capabilities(&self) -> Vec<node::Capability> {
        crate::hypergraph_engine::hypergraph_capabilities()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quil_types::crypto::Multiproof;

    #[test]
    fn seal_verdicts_fold_a_mismatch_over_a_miss_over_a_match() {
        use crate::global_intrinsic::storage_binding::LocalVerdict::{Match, Mismatch, Missing};
        use crate::global_intrinsic::storage_binding::Misses;
        use crate::global_intrinsic::storage_epoch_proof::TYPE_STORAGE_EPOCH_PROOF;
        use sha2::Digest as _;
        let proof = |tag: u8| {
            let mut inner = TYPE_STORAGE_EPOCH_PROOF.to_be_bytes().to_vec();
            inner.push(tag);
            CanonicalMessageRequest {
                inner_type_prefix: TYPE_STORAGE_EPOCH_PROOF,
                inner_bytes: inner,
            }
        };
        let bundle = |tags: &[u8]| {
            CanonicalMessageBundle {
                requests: tags.iter().map(|&tag| Some(proof(tag))).collect(),
                timestamp: 0,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let engine = GlobalExecutionEngine::new(Arc::new(quil_tries::ShaInclusionProver));
        for (tag, verdict) in [(1u8, Match), (2, Mismatch)] {
            let key: [u8; 32] = sha2::Sha256::digest(&proof(tag).inner_bytes).into();
            engine.seal_verdicts.lock().unwrap().insert(key, verdict);
        }
        let past = Some(std::time::Instant::now());
        quil_types::consensus::set_local_value_epoch_for_thread(Some(1));
        let at = |tags: &[u8], deadline| engine.local_seal_verdict(5, &bundle(tags), deadline);
        let judged = [
            at(&[1], None),
            at(&[1, 3], None),
            at(&[3, 2, 1], None),
            at(&[2], past),
            at(&[1, 3], past),
        ];
        quil_types::consensus::set_local_value_epoch_for_thread(None);
        let before = at(&[2], None);
        assert_eq!(
            judged,
            [
                Match,
                Missing(Misses::UNJUDGED),
                Mismatch,
                Mismatch,
                Missing(Misses::UNJUDGED)
            ],
            "a miss folded over a mismatch"
        );
        assert_eq!(before, Match, "a seal judged before the local value epoch");
    }

    /// A seal this node did not start judging, its deadline passed or no
    /// intrinsic to read with, misses as due as its latest seal is, so a
    /// leader warns in that seal's last frame.
    #[test]
    fn an_unjudged_seal_is_due_when_its_latest_seal_is() {
        use crate::global_intrinsic::storage_binding::LocalVerdict::Missing;
        use crate::global_intrinsic::storage_binding::Misses;
        use crate::global_intrinsic::storage_epoch_proof::{
            SeatProof, StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
        };
        let seat = |epoch: u64, seals: bool| SeatProof {
            shard_filter: vec![epoch as u8; 32],
            epoch,
            seals,
            settles: !seals,
            ..SeatProof::default()
        };
        let proof = StorageEpochProof {
            member: [0x11; 32],
            seats: vec![seat(3, true), seat(7, true), seat(9, false)],
            proof: vec![0x22; 8],
        };
        let bundle = CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest {
                inner_type_prefix: TYPE_STORAGE_EPOCH_PROOF,
                inner_bytes: proof.to_canonical_bytes(),
            })],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap();
        let engine = GlobalExecutionEngine::new(Arc::new(quil_tries::ShaInclusionProver));
        quil_types::consensus::set_local_value_epoch_for_thread(Some(6));
        let due = proof.local_seal_due();
        assert_eq!(
            StorageEpochProof::from_canonical_bytes(&proof.to_canonical_bytes()).ok(),
            Some(proof.clone()),
            "the premise: a proof every node reads"
        );
        let judged = [
            engine.local_seal_verdict(5, &bundle, Some(std::time::Instant::now())),
            engine.local_seal_verdict(5, &bundle, None),
        ];
        quil_types::consensus::set_local_value_epoch_for_thread(None);
        let latest = 9 * quil_types::consensus::epoch_length_frames();
        assert_eq!(due, latest, "the latest seal from the local value epoch");
        assert_eq!(
            judged,
            [Missing(Misses::UNJUDGED).due_at(latest); 2],
            "an unjudged seal's miss not due when the seal is"
        );
    }

    #[test]
    fn token_backend_failure_rolls_back_and_propagates_instead_of_rejecting() {
        let state = crate::hypergraph_state::HypergraphState::new(Arc::new(
            quil_hypergraph::HypergraphCrdt::new(
                Arc::new(quil_hypergraph::testing::MemStore::new()),
                Arc::new(quil_types::crypto::NoopInclusionProver),
            ),
        ));
        let disc = crate::hypergraph_state::vertex_adds_discriminator().unwrap();
        state.set(&[1; 32], &[2; 32], &disc, 1, vec![3]).unwrap();
        let checkpoint = state.changeset_len();
        for error in [
            QuilError::ExecutionUnavailable("native allocation budget".into()),
            QuilError::Store("read unavailable".into()),
            QuilError::Io(std::io::Error::other("disk unavailable")),
            QuilError::InvalidArgument("invalid proof".into()),
        ] {
            state.set(&[1; 32], &[4; 32], &disc, 1, vec![5]).unwrap();
            let result = finish_token_step(
                Some(&state),
                Some(checkpoint),
                crate::token_engine::TYPE_LATTICE_TRANSACTION,
                Err(error),
            );
            assert!(result.is_err());
            assert_eq!(state.changeset_len(), checkpoint);
            assert_eq!(state.get(&[1; 32], &[2; 32], &disc).unwrap(), Some(vec![3]));
            assert!(state.get(&[1; 32], &[4; 32], &disc).unwrap().is_none());
        }
    }

    #[test]
    fn global_publication_failure_reaches_caller_and_success_clears_changes() {
        use crate::hypergraph_state::{
            hyperedge_adds_discriminator, vertex_adds_discriminator, HypergraphState,
        };
        use quil_hypergraph::{testing::MemStore, HypergraphCrdt};
        for bundled in [false, true] {
            let store = Arc::new(MemStore::new());
            let crdt = Arc::new(HypergraphCrdt::new(
                store.clone(),
                Arc::new(quil_types::crypto::NoopInclusionProver),
            ));
            let state = Arc::new(HypergraphState::new(crdt.clone()));
            let va = vertex_adds_discriminator().unwrap();
            let ha = hyperedge_adds_discriminator().unwrap();
            state
                .set(&[7; 32], &[8; 32], &va, 1, b"vertex".to_vec())
                .unwrap();
            state
                .set(&[7; 32], &[9; 32], &ha, 1, b"edge".to_vec())
                .unwrap();
            let mut engine = global_engine();
            engine.state = Some(state.clone());
            let inner = make_prover_pause_canonical();
            let message = if bundled {
                make_bundle(vec![inner])
            } else {
                CanonicalMessageRequest::wrap(inner)
                    .unwrap()
                    .to_canonical_bytes()
                    .unwrap()
            };
            store.fail_vertex_reads(Some("removes"));
            assert!(engine
                .process_message(1, &BigInt::from(0), &domains::GLOBAL, &message)
                .unwrap_err()
                .is_execution_unavailable());
            assert_eq!(state.changeset_len(), 2); // earlier checkpoint retained
            store.fail_vertex_reads(None);
            engine
                .process_message(1, &BigInt::from(0), &domains::GLOBAL, &message)
                .unwrap();
            assert_eq!(state.changeset_len(), 0);
            crdt.commit(1).unwrap();
            let reopened = HypergraphState::new(Arc::new(HypergraphCrdt::new(
                store,
                Arc::new(quil_types::crypto::NoopInclusionProver),
            )));
            assert_eq!(
                reopened.get(&[7; 32], &[8; 32], &va).unwrap(),
                Some(b"vertex".to_vec())
            );
            assert_eq!(
                reopened.get(&[7; 32], &[9; 32], &ha).unwrap(),
                Some(b"edge".to_vec())
            );
        }
    }

    #[test]
    fn global_step_errors_rollback_and_distinguish_infrastructure() {
        use crate::hypergraph_state::{vertex_adds_discriminator, HypergraphState};
        use quil_hypergraph::{testing::MemStore, HypergraphCrdt};
        let state = HypergraphState::new(Arc::new(HypergraphCrdt::new(
            Arc::new(MemStore::new()),
            Arc::new(quil_types::crypto::NoopInclusionProver),
        )));
        let va = vertex_adds_discriminator().unwrap();
        state
            .set(&[7; 32], &[8; 32], &va, 1, b"earlier".to_vec())
            .unwrap();
        let checkpoint = state.changeset_len();
        for unavailable in [false, true] {
            state
                .set(&[7; 32], &[9; 32], &va, 1, b"partial".to_vec())
                .unwrap();
            let error = if unavailable {
                QuilError::Store("temporarily unavailable".into())
            } else {
                QuilError::InvalidArgument("rejected operation".into())
            };
            let result = finish_global_step(&state, checkpoint, 1, &[], 0, error);
            assert_eq!(result.is_err(), unavailable);
            assert_eq!(state.changeset_len(), checkpoint);
            assert_eq!(state.get(&[7; 32], &[9; 32], &va).unwrap(), None);
        }
    }

    /// A leader's trial stops a bundle in its second step. The step passes the
    /// stop on and logs no rejection, and nothing of the bundle may stay: the
    /// proposal leaves it out.
    #[test]
    fn a_bundle_stopped_in_a_later_step_commits_none_of_its_steps() {
        use crate::hypergraph_state::{vertex_adds_discriminator, HypergraphState};
        use quil_hypergraph::trial_limit::{TrialBudget, TrialLimit, TrialStop};
        use quil_hypergraph::{testing::MemStore, HypergraphCrdt, Location};
        use std::time::Duration;
        let crdt = Arc::new(HypergraphCrdt::new(
            Arc::new(MemStore::new()),
            Arc::new(quil_types::crypto::NoopInclusionProver),
        ));
        let second = Duration::from_secs(1);
        let limit = Arc::new(TrialLimit::new(
            TrialBudget {
                bytes: 1 << 20,
                writes: 1,
                summed_bytes: 1 << 20,
                summed_writes: 1,
                write_bytes: 0,
                time: second,
                late: second,
                end: second,
            },
            Arc::new(|| Duration::ZERO),
        ));
        crdt.limit_trial(limit.clone());
        let state = HypergraphState::new(crdt.clone());
        let va = vertex_adds_discriminator().unwrap();
        limit.begin_message().unwrap();
        state
            .set(&[7; 32], &[8; 32], &va, 1, b"first step".to_vec())
            .unwrap();
        let checkpoint = state.changeset_len();
        let stopped = state
            .set(&[7; 32], &[9; 32], &va, 1, b"second step".to_vec())
            .unwrap_err();
        let lines = InfoLines::default();
        let step = tracing::subscriber::with_default(lines.clone(), || {
            finish_global_step(&state, checkpoint, 1, &[], 0, stopped)
        });
        assert!(
            step.is_err_and(|error| error.to_string().contains("Writes")),
            "STEP-STOP: the step took the trial's stop for a refusal of its own"
        );
        let lines = lines.0.lock().unwrap();
        assert!(lines.is_empty(), "STEP-STOP: {lines:?}");
        let published = publish_execution_changes(Some(&state), 0);
        eprintln!("REACH stopped bundle published {published:?}");
        assert_eq!(limit.messages()[0].stop, Some(TrialStop::Writes));
        assert!(
            published.is_err_and(|error| !error.is_execution_unavailable()),
            "STOPPED-COMMIT: the earlier steps of a stopped bundle were let stay"
        );
        assert_eq!(state.changeset_len(), 0);
        let first = Location {
            app_address: [7; 32],
            data_address: [8; 32],
        };
        assert_eq!(crdt.get_vertex_data_checked(&first).unwrap(), None);
    }

    /// Records the messages of the info events it sees.
    #[derive(Clone, Default)]
    struct InfoLines(Arc<std::sync::Mutex<Vec<String>>>);
    struct Text<'a>(&'a mut String);
    impl tracing::field::Visit for Text<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push_str(&format!("{}={value:?} ", field.name()));
        }
    }
    impl tracing::Subscriber for InfoLines {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::INFO {
                let mut line = String::new();
                event.record(&mut Text(&mut line));
                self.0.lock().unwrap().push(line);
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// A rejected operation says so at info with its frame, kind, prover and
    /// reason, once per prover and kind per interval; a rejection for another
    /// prover still speaks, and an infrastructure failure, which reaches the
    /// frame caller, does not.
    #[test]
    fn a_rejected_operation_logs_a_bounded_line_with_its_reason() {
        use crate::global_intrinsic::addressed_signature::AddressedSignature;
        use crate::global_intrinsic::prover_filter_ops::{ProverLeave, TYPE_PROVER_LEAVE};
        use crate::hypergraph_state::HypergraphState;
        use quil_hypergraph::{testing::MemStore, HypergraphCrdt};
        let state = HypergraphState::new(Arc::new(HypergraphCrdt::new(
            Arc::new(MemStore::new()),
            Arc::new(quil_types::crypto::NoopInclusionProver),
        )));
        let leave = |address: u8| {
            ProverLeave {
                filters: vec![vec![0xAA; 32]],
                frame_number: 5,
                public_key_signature_bls48581: Some(AddressedSignature {
                    address: vec![address; 32],
                    signature: vec![1; AddressedSignature::SIG_LEN_SINGLE],
                }),
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let lines = InfoLines::default();
        let rejected = || QuilError::InvalidArgument("allocation status is 4".into());
        tracing::subscriber::with_default(lines.clone(), || {
            for bytes in [leave(0xD1), leave(0xD1), leave(0xD2)] {
                finish_global_step(&state, 0, 7, &bytes, TYPE_PROVER_LEAVE, rejected()).unwrap();
            }
            assert!(finish_global_step(
                &state,
                0,
                7,
                &leave(0xD3),
                TYPE_PROVER_LEAVE,
                QuilError::Store("temporarily unavailable".into()),
            )
            .is_err());
        });
        let lines = lines.0.lock().unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
        for (line, prover) in lines.iter().zip(["d1", "d2"]) {
            assert!(!line.contains("Some("), "{line}");
            for text in [
                "frame=7",
                "kind=ProverLeave",
                &format!("prover={}", prover.repeat(32)),
                "allocation status is 4",
                "rolled back",
            ] {
                assert!(line.contains(text), "{text} in {line}");
            }
        }
    }

    /// A prover's next line waits out the interval, and the map stays bounded
    /// however many provers are rejected: past the cap a newcomer waits for an
    /// entry to age out.
    #[test]
    fn rejection_lines_are_bounded_by_prover_kind_and_interval() {
        let mut seen = std::collections::HashMap::new();
        let start = std::time::Instant::now();
        let later = start + REJECTION_LINE_INTERVAL;
        let key = |n: usize| (1u32, n.to_be_bytes().to_vec());
        assert!(rejection_line_due(&mut seen, key(0), start));
        assert!(!rejection_line_due(&mut seen, key(0), start));
        assert!(rejection_line_due(&mut seen, (2, key(0).1), start));
        assert!(rejection_line_due(&mut seen, key(0), later));
        for n in 1..REJECTION_LINE_KEYS * 2 {
            let due = rejection_line_due(&mut seen, key(n), start);
            assert_eq!(due, n + 2 <= REJECTION_LINE_KEYS, "newcomer {n}");
        }
        assert_eq!(seen.len(), REJECTION_LINE_KEYS);
        let aged = later + REJECTION_LINE_INTERVAL;
        assert!(rejection_line_due(&mut seen, key(1_000), aged));
        assert_eq!(seen.len(), 1, "aged entries leave");
    }

    #[test]
    fn failed_token_publication_discards_attempt_before_reexecution() {
        use crate::hypergraph_state::{
            hyperedge_adds_discriminator, vertex_adds_discriminator, HypergraphState,
        };
        use quil_hypergraph::{testing::MemStore, HypergraphCrdt, Location};
        let store = Arc::new(MemStore::new());
        let crdt = Arc::new(HypergraphCrdt::new(
            store.clone(),
            Arc::new(quil_types::crypto::NoopInclusionProver),
        ));
        let state = HypergraphState::new(crdt.clone());
        let app = [7; 32];
        let prior = [8; 32];
        let first = [9; 32];
        let second = [10; 32];
        let va = vertex_adds_discriminator().unwrap();
        let ha = hyperedge_adds_discriminator().unwrap();
        state.set(&app, &prior, &va, 1, b"prior".to_vec()).unwrap();
        let checkpoint = state.changeset_len();
        let execute = || {
            assert_eq!(state.get(&app, &first, &va).unwrap(), None);
            assert_eq!(state.get(&app, &second, &ha).unwrap(), None);
            state.set(&app, &first, &va, 1, b"first".to_vec()).unwrap();
            state
                .set(&app, &second, &ha, 1, b"second".to_vec())
                .unwrap();
        };
        execute();
        store.fail_vertex_reads(Some("removes"));
        assert!(publish_execution_changes(Some(&state), checkpoint)
            .unwrap_err()
            .is_execution_unavailable());
        assert_eq!(state.changeset_len(), checkpoint);
        store.fail_vertex_reads(None);
        assert_eq!(
            state.get(&app, &prior, &va).unwrap(),
            Some(b"prior".to_vec())
        );
        assert_eq!(
            crdt.get_vertex_data_checked(&Location {
                app_address: app,
                data_address: first
            })
            .unwrap(),
            None
        );
        execute();
        publish_execution_changes(Some(&state), checkpoint).unwrap();
        assert_eq!(state.changeset_len(), 0);
        crdt.commit(1).unwrap();
        let reopened = HypergraphState::new(Arc::new(HypergraphCrdt::new(
            store,
            Arc::new(quil_types::crypto::NoopInclusionProver),
        )));
        assert_eq!(
            reopened.get(&app, &prior, &va).unwrap(),
            Some(b"prior".to_vec())
        );
        assert_eq!(
            reopened.get(&app, &first, &va).unwrap(),
            Some(b"first".to_vec())
        );
        assert_eq!(
            reopened.get(&app, &second, &ha).unwrap(),
            Some(b"second".to_vec())
        );
    }

    #[test]
    fn token_bundle_rejection_discards_prior_steps_and_stops_execution() {
        let state = crate::hypergraph_state::HypergraphState::new(Arc::new(
            quil_hypergraph::HypergraphCrdt::new(
                Arc::new(quil_hypergraph::testing::MemStore::new()),
                Arc::new(quil_types::crypto::NoopInclusionProver),
            ),
        ));
        let disc = crate::hypergraph_state::vertex_adds_discriminator().unwrap();
        state.set(&[1; 32], &[2; 32], &disc, 1, vec![3]).unwrap();
        let checkpoint = state.changeset_len();
        let request = CanonicalMessageRequest::wrap(
            crate::token_engine::TYPE_LATTICE_TRANSACTION
                .to_be_bytes()
                .to_vec(),
        )
        .unwrap();
        let bytes = make_bundle(vec![
            request.inner_bytes.clone(),
            request.inner_bytes.clone(),
            request.inner_bytes,
        ]);
        let bundle = CanonicalMessageBundle::from_canonical_bytes(&bytes).unwrap();
        for unavailable in [false, true] {
            let mut calls = 0;
            let result = run_token_bundle(Some(&state), &bundle, |_, _| {
                calls += 1;
                state.set(&[1; 32], &[4; 32], &disc, 1, vec![calls])?;
                if calls == 2 {
                    return Err(if unavailable {
                        QuilError::ExecutionUnavailable("worker busy".into())
                    } else {
                        QuilError::InvalidArgument("operation rejected".into())
                    });
                }
                Ok(())
            });
            assert_eq!(result.unwrap_err().is_execution_unavailable(), unavailable);
            assert_eq!(calls, 2);
            assert_eq!(state.changeset_len(), checkpoint);
            assert!(state.get(&[1; 32], &[4; 32], &disc).unwrap().is_none());
            assert_eq!(state.get(&[1; 32], &[2; 32], &disc).unwrap(), Some(vec![3]));
        }
    }

    #[test]
    fn token_engine_reports_rejected_operation_to_frame_caller() {
        let state = Arc::new(crate::hypergraph_state::HypergraphState::new(Arc::new(
            quil_hypergraph::HypergraphCrdt::new(
                Arc::new(quil_hypergraph::testing::MemStore::new()),
                Arc::new(quil_types::crypto::NoopInclusionProver),
            ),
        )));
        let mut engine = token_engine_test(ExecutionMode::Application);
        engine.state = Some(state.clone());
        // A retired type is a deterministic rejection with or without a
        // proof policy; an unverifiable confidential type fails the frame.
        let mut unsupported = Vec::from(crate::token_engine::TYPE_TRANSACTION.to_be_bytes());
        unsupported.extend_from_slice(b"QCT3");
        let request = CanonicalMessageRequest::wrap(unsupported.clone())
            .unwrap()
            .to_canonical_bytes()
            .unwrap();
        for bytes in [request, make_bundle(vec![unsupported])] {
            let error = engine
                .process_message(1, &BigInt::from(1), &domains::QUIL_TOKEN, &bytes)
                .unwrap_err();
            assert!(!error.is_execution_unavailable());
            assert_eq!(state.changeset_len(), 0);
        }
    }

    #[test]
    fn unconfigured_token_engine_fails_on_all_confidential_types_before_decoding() {
        use crate::token_engine::*;
        for (mode, stateful) in [
            (ExecutionMode::Application, false),
            (ExecutionMode::Application, true),
            (ExecutionMode::Global, false),
            (ExecutionMode::Global, true),
        ] {
            let state = Arc::new(crate::hypergraph_state::HypergraphState::new(Arc::new(
                quil_hypergraph::HypergraphCrdt::new(
                    Arc::new(quil_hypergraph::testing::MemStore::new()),
                    Arc::new(quil_types::crypto::NoopInclusionProver),
                ),
            )));
            let mut engine = token_engine_test(mode);
            if stateful {
                engine.state = Some(state.clone());
            }
            for tp in [
                TYPE_LATTICE_TRANSACTION,
                TYPE_LATTICE_MINT,
                TYPE_LATTICE_PENDING,
                TYPE_LATTICE_PENDING_CLAIM,
                TYPE_LATTICE_SHIELD,
                TYPE_LATTICE_MINT_CLAIM,
                TYPE_LATTICE_SETTLEMENT,
                crate::token_intrinsic::constants::TYPE_COIN_DELIVERY,
            ] {
                for body in [b"QLCT".as_slice(), b"QCT3".as_slice(), b"".as_slice()] {
                    let mut inner = tp.to_be_bytes().to_vec();
                    inner.extend_from_slice(body);
                    let single = CanonicalMessageRequest::wrap(inner.clone())
                        .unwrap()
                        .to_canonical_bytes()
                        .unwrap();
                    for message in [single, make_bundle(vec![inner])] {
                        for result in [
                            engine.validate_message(1, &domains::QUIL_TOKEN, &message),
                            engine
                                .process_message(
                                    1,
                                    &BigInt::from(1),
                                    &domains::QUIL_TOKEN,
                                    &message,
                                )
                                .map(|_| ()),
                        ] {
                            assert!(
                                matches!(result, Err(QuilError::ExecutionUnavailable(ref reason))
                                if reason == "token proof verification is not configured")
                            );
                        }
                        assert_eq!(state.changeset_len(), 0);
                    }
                }
            }
        }
    }

    /// A/B reproducer for unverifiable confidential operations: a node
    /// without a token proof policy (`proofWorker.disabled`) rejected them as
    /// invalid, so its materialization skipped what verifying replicas apply
    /// and its state forked silently. A build that fails the frame instead
    /// returns an execution failure.
    #[test]
    fn reproduces_unverifiable_confidential_operation_skipped() {
        let state = Arc::new(crate::hypergraph_state::HypergraphState::new(Arc::new(
            quil_hypergraph::HypergraphCrdt::new(
                Arc::new(quil_hypergraph::testing::MemStore::new()),
                Arc::new(quil_types::crypto::NoopInclusionProver),
            ),
        )));
        let mut engine = token_engine_test(ExecutionMode::Application);
        engine.state = Some(state);
        let mut inner = crate::token_engine::TYPE_LATTICE_TRANSACTION
            .to_be_bytes()
            .to_vec();
        inner.extend_from_slice(b"QCT3");
        let message = CanonicalMessageRequest::wrap(inner)
            .unwrap()
            .to_canonical_bytes()
            .unwrap();
        for result in [
            engine.validate_message(1, &domains::QUIL_TOKEN, &message),
            engine
                .process_message(1, &BigInt::from(1), &domains::QUIL_TOKEN, &message)
                .map(|_| ()),
        ] {
            assert!(
                result
                    .as_ref()
                    .is_err_and(QuilError::is_execution_unavailable),
                "a confidential operation this node cannot verify was skipped as invalid \
                 ({result:?}) while verifying replicas apply it"
            );
        }
    }

    /// Class guard for unverifiable operations: every token type a proof
    /// policy verifies (the types `validate_message` hands to the policy)
    /// fails the frame on an engine without one, in every mode, instead of
    /// being rejected or skipped. A newly verified type fails here until the
    /// unconfigured arms list it.
    #[cfg(feature = "native-proof")]
    #[test]
    fn unconfigured_token_engine_fails_on_every_policy_verified_type() {
        let verified: Vec<u32> = (0x0500u32..=0x05ff)
            .filter(|tp| {
                crate::token_intrinsic::dispatch::is_confidential_type(*tp)
                    || *tp == crate::token_intrinsic::constants::TYPE_COIN_DELIVERY
            })
            .collect();
        assert!(!verified.is_empty());
        for (mode, stateful) in [
            (ExecutionMode::Application, false),
            (ExecutionMode::Application, true),
            (ExecutionMode::Global, false),
            (ExecutionMode::Global, true),
        ] {
            let mut engine = token_engine_test(mode);
            if stateful {
                engine.state = Some(Arc::new(crate::hypergraph_state::HypergraphState::new(
                    Arc::new(quil_hypergraph::HypergraphCrdt::new(
                        Arc::new(quil_hypergraph::testing::MemStore::new()),
                        Arc::new(quil_types::crypto::NoopInclusionProver),
                    )),
                )));
            }
            for &tp in &verified {
                let message = make_bundle(vec![tp.to_be_bytes().to_vec()]);
                for result in [
                    engine.validate_message(1, &domains::QUIL_TOKEN, &message),
                    engine
                        .process_message(1, &BigInt::from(1), &domains::QUIL_TOKEN, &message)
                        .map(|_| ()),
                ] {
                    assert!(
                        result
                            .as_ref()
                            .is_err_and(QuilError::is_execution_unavailable),
                        "token type {tp:#06x} is verified by a proof policy, but an engine \
                         without one returned {result:?} instead of failing the frame"
                    );
                }
            }
        }
    }

    // Stub InclusionProver for GlobalExecutionEngine construction.
    struct StubInclusionProver;
    impl InclusionProver for StubInclusionProver {
        fn commit_raw(&self, _data: &[u8], _poly_size: u64) -> Result<Vec<u8>> {
            Ok(vec![])
        }
        fn prove_raw(&self, _data: &[u8], _index: u64, _poly_size: u64) -> Result<Vec<u8>> {
            Ok(vec![])
        }
        fn verify_raw(
            &self,
            _data: &[u8],
            _commit: &[u8],
            _index: u64,
            _proof: &[u8],
            _poly_size: u64,
        ) -> Result<bool> {
            Ok(true)
        }
        fn prove_multiple(
            &self,
            _commitments: &[&[u8]],
            _polys: &[&[u8]],
            _indices: &[u64],
            _poly_size: u64,
        ) -> Result<Box<dyn Multiproof>> {
            Err(QuilError::Internal(
                "batch multiproof generation not supported".into(),
            ))
        }
        fn verify_multiple(
            &self,
            _commitments: &[&[u8]],
            _evaluations: &[&[u8]],
            _indices: &[u64],
            _poly_size: u64,
            _multi_commitment: &[u8],
            _proof: &[u8],
        ) -> bool {
            true
        }
    }

    fn global_engine() -> GlobalExecutionEngine {
        GlobalExecutionEngine::new(Arc::new(StubInclusionProver))
    }

    /// Build a `TokenExecutionEngine` for tests with the noop crypto
    /// stubs slotted in. Production-side `new(...)` requires real
    /// crypto; tests reach for this helper.
    fn token_engine_test(mode: ExecutionMode) -> TokenExecutionEngine {
        let stubs = crate::testing::NoopExecutionCrypto::new();
        TokenExecutionEngine::new(
            mode,
            Arc::new(StubInclusionProver),
            stubs.key_manager,
            stubs.clock_store,
        )
    }

    /// Build a `ComputeExecutionEngine` for tests.
    fn compute_engine_test(mode: ExecutionMode) -> ComputeExecutionEngine {
        let stubs = crate::testing::NoopExecutionCrypto::new();
        ComputeExecutionEngine::new(mode, stubs.key_manager, stubs.circuit_compiler)
    }

    // =================================================================
    // EngineType
    // =================================================================

    #[test]
    fn engine_type_as_str_covers_all_variants() {
        assert_eq!(EngineType::Global.as_str(), "global");
        assert_eq!(EngineType::Token.as_str(), "token");
        assert_eq!(EngineType::Compute.as_str(), "compute");
        assert_eq!(EngineType::Hypergraph.as_str(), "hypergraph");
    }

    #[test]
    fn engine_type_variants_are_distinct() {
        let all = [
            EngineType::Global,
            EngineType::Token,
            EngineType::Compute,
            EngineType::Hypergraph,
        ];
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                if i == j {
                    assert_eq!(a, b);
                } else {
                    assert_ne!(a, b);
                }
            }
        }
    }

    // =================================================================
    // ExecutionMode
    // =================================================================

    #[test]
    fn execution_mode_variants_are_distinct() {
        assert_ne!(ExecutionMode::Global, ExecutionMode::Application);
    }

    // =================================================================
    // GlobalExecutionEngine
    // =================================================================

    #[test]
    fn global_engine_name_is_global() {
        let e = global_engine();
        assert_eq!(e.get_name(), "global");
    }

    #[test]
    fn global_engine_validate_accepts_global_domain_address() {
        let e = global_engine();
        assert!(e.validate_message(0, &domains::GLOBAL, b"").is_ok());
    }

    #[test]
    fn global_engine_validate_rejects_non_global_address() {
        let e = global_engine();
        let err = e.validate_message(0, &[0x11u8; 32], b"").unwrap_err();
        assert!(matches!(err, QuilError::InvalidArgument(_)));
    }

    #[test]
    fn global_engine_validate_rejects_short_address() {
        let e = global_engine();
        let err = e.validate_message(0, &[0xFFu8; 16], b"").unwrap_err();
        assert!(matches!(err, QuilError::InvalidArgument(_)));
    }

    #[test]
    fn global_engine_process_message_returns_empty_result() {
        // Current stub — verify it returns empty but doesn't panic.
        let e = global_engine();
        let r = e
            .process_message(0, &BigInt::from(1), &domains::GLOBAL, b"")
            .unwrap();
        assert!(r.messages.is_empty());
        assert!(r.state.is_empty());
    }

    #[test]
    fn global_engine_capabilities_advertise_protocol_v1() {
        let e = global_engine();
        let caps = e.get_capabilities();
        assert_eq!(caps.len(), 4);
        assert_eq!(
            caps[0].protocol_identifier,
            crate::capabilities::GLOBAL_PROTOCOL_V1
        );
        assert!(caps[0].additional_metadata.is_empty());
    }

    #[test]
    fn global_engine_lock_and_unlock_are_noops() {
        let e = global_engine();
        assert!(e.lock(0, &domains::GLOBAL, b"").unwrap().is_empty());
        assert!(e.unlock().is_ok());
    }

    #[test]
    fn global_engine_get_cost_is_zero() {
        let e = global_engine();
        assert_eq!(e.get_cost(b"any-message").unwrap(), BigInt::from(0));
    }

    // =================================================================
    // TokenExecutionEngine
    // =================================================================

    #[test]
    fn token_engine_name_is_token() {
        let e = token_engine_test(ExecutionMode::Application);
        assert_eq!(e.get_name(), "token");
    }

    #[test]
    fn token_engine_rejects_system_managed_domains() {
        // Token engine must explicitly reject GLOBAL/COMPUTE-addressed
        // messages even if routing slipped up. Non-system domains
        // (custom token domains, QUIL_TOKEN) continue to validate
        // normally.
        let e = token_engine_test(ExecutionMode::Application);
        // Custom token domain [0; 32] is allowed.
        assert!(e.validate_message(0, &[0u8; 32], b"").is_ok());
        // GLOBAL = [0xFF; 32] must be rejected.
        let err = e
            .validate_message(0, &crate::domains::GLOBAL, b"")
            .unwrap_err();
        assert!(format!("{err}").contains("system-managed domain"));
        // COMPUTE must also be rejected.
        let err = e
            .validate_message(0, &crate::domains::COMPUTE, b"")
            .unwrap_err();
        assert!(format!("{err}").contains("system-managed domain"));
    }

    #[test]
    fn token_engine_capabilities_advertise_protocol_v1() {
        let e = token_engine_test(ExecutionMode::Application);
        let caps = e.get_capabilities();
        assert_eq!(caps.len(), 4);
        assert_eq!(
            caps[0].protocol_identifier,
            crate::capabilities::TOKEN_PROTOCOL_V1
        );
    }

    #[test]
    fn token_engine_can_be_constructed_in_both_modes() {
        let app = token_engine_test(ExecutionMode::Application);
        let global = token_engine_test(ExecutionMode::Global);
        assert_eq!(app.get_name(), "token");
        assert_eq!(global.get_name(), "token");
    }

    // =================================================================
    // ComputeExecutionEngine
    // =================================================================

    #[test]
    fn compute_engine_name_is_compute() {
        let e = compute_engine_test(ExecutionMode::Application);
        assert_eq!(e.get_name(), "compute");
    }

    #[test]
    fn compute_engine_capabilities_advertise_protocol_v1() {
        let e = compute_engine_test(ExecutionMode::Application);
        let caps = e.get_capabilities();
        assert_eq!(caps.len(), 12);
        assert_eq!(
            caps[0].protocol_identifier,
            crate::capabilities::COMPUTE_PROTOCOL_V1
        );
    }

    #[test]
    fn compute_engine_process_returns_empty() {
        let e = compute_engine_test(ExecutionMode::Application);
        let r = e
            .process_message(0, &BigInt::from(1), &domains::COMPUTE, b"")
            .unwrap();
        assert!(r.messages.is_empty());
        assert!(r.state.is_empty());
    }

    // =================================================================
    // Compute ops write only into the application they are routed to
    // =================================================================

    /// A compiler that accepts every circuit, so a CodeDeployment reaches
    /// its domain checks and materialization.
    struct AcceptingCompiler;

    impl quil_types::execution::CircuitCompiler for AcceptingCompiler {
        fn compile(&self, _: &str, _: &[Vec<i32>]) -> Result<Vec<u8>> {
            Ok(vec![0xAA; 16])
        }
        fn validate_circuit(&self, _: &[u8]) -> Result<()> {
            Ok(())
        }
    }

    const APP_A: [u8; 32] = [0x11; 32];
    const APP_B: [u8; 32] = [0x22; 32];

    fn compute_crdt() -> Arc<quil_hypergraph::HypergraphCrdt> {
        Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_hypergraph::testing::MemStore::new()),
            Arc::new(quil_types::crypto::NoopInclusionProver),
        ))
    }

    fn compute_engine_on(crdt: &Arc<quil_hypergraph::HypergraphCrdt>) -> ComputeExecutionEngine {
        let stubs = crate::testing::NoopExecutionCrypto::new();
        ComputeExecutionEngine::new_with_state(
            ExecutionMode::Application,
            crdt.clone(),
            stubs.key_manager,
            Arc::new(AcceptingCompiler),
        )
    }

    /// A one-request bundle carrying `inner` (canonical bytes with prefix).
    fn compute_bundle(inner: Vec<u8>) -> Vec<u8> {
        compute_bundle_of(vec![inner])
    }

    /// A bundle carrying each of `inners` as a request, in order.
    fn compute_bundle_of(inners: Vec<Vec<u8>>) -> Vec<u8> {
        CanonicalMessageBundle {
            requests: inners
                .into_iter()
                .map(|inner| {
                    Some(CanonicalMessageRequest {
                        inner_type_prefix: u32::from_be_bytes(inner[..4].try_into().unwrap()),
                        inner_bytes: inner,
                    })
                })
                .collect(),
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// Run `message` routed to `route` through the engine and say what it did.
    fn route_compute(
        crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
        route: &[u8; 32],
        message: &[u8],
    ) -> Result<ProcessMessageResult> {
        route_compute_in(crdt, Placement::Bare(7), route, message)
    }

    /// The frame a compute op executes in, with the context production
    /// passes for it.
    #[derive(Clone, Copy, Debug)]
    enum Placement {
        /// GLOBAL frame `n`: the GLOBAL materializer passes `n - 1` as its
        /// finalized GLOBAL frame, in the global venue.
        Global(u64),
        /// An application shard's frame `frame`, anchored at GLOBAL frame
        /// `anchor`, in the application venue.
        Shard { frame: u64, anchor: u64 },
        /// A context naming no GLOBAL frame (an unanchored application frame,
        /// a direct `process_message`), judged by its own number.
        Bare(u64),
    }

    impl Placement {
        fn context(self) -> quil_types::execution::FrameExecutionContext {
            use quil_types::execution::Venue;
            let (frame_number, finalized_global_frame, venue) = match self {
                Placement::Global(n) => (n, n.checked_sub(1), Some(Venue::Global)),
                Placement::Shard { frame, anchor } => {
                    (frame, Some(anchor), Some(Venue::Application))
                }
                Placement::Bare(n) => (n, None, None),
            };
            quil_types::execution::FrameExecutionContext {
                frame_number,
                finalized_global_frame,
                venue,
                shard: quil_types::execution::ShardPath::WHOLE,
                pomw_basis: None,
            }
        }
    }

    /// As [`route_compute`], in the frame `placement` names.
    fn route_compute_in(
        crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
        placement: Placement,
        route: &[u8; 32],
        message: &[u8],
    ) -> Result<ProcessMessageResult> {
        let result = compute_engine_on(crdt).process_message_with_context(
            placement.context(),
            &BigInt::from(0),
            route,
            message,
        );
        println!(
            "REACH compute op routed to {} in {placement:?} processed: {}",
            hex::encode(&route[..4]),
            match &result {
                Ok(_) => "admitted".to_string(),
                Err(e) => format!("refused ({e})"),
            }
        );
        result
    }

    fn vertex_at(
        crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
        domain: &[u8; 32],
        address: &[u8; 32],
    ) -> Option<Vec<u8>> {
        let disc = crate::hypergraph_state::vertex_adds_discriminator().unwrap();
        crate::hypergraph_state::HypergraphState::new(crdt.clone())
            .get(domain, address, &disc)
            .unwrap()
    }

    /// A free (zero-payer) CodeExecute naming `domain`, writing `rendezvous`.
    fn free_execute(domain: [u8; 32], rendezvous: [u8; 32], identifier: &[u8]) -> Vec<u8> {
        use crate::compute_intrinsic::intrinsic::EXECUTION_CONTEXT_HYPERGRAPH;
        use crate::compute_intrinsic::{Application, CodeExecute, ExecuteOperation};
        let operation = ExecuteOperation {
            application: Application {
                address: domain.to_vec(),
                execution_context: EXECUTION_CONTEXT_HYPERGRAPH,
            }
            .to_canonical_bytes()
            .unwrap(),
            identifier: identifier.to_vec(),
            dependencies: Vec::new(),
        }
        .to_canonical_bytes()
        .unwrap();
        CodeExecute {
            proof_of_payment: vec![vec![0u8; 57]],
            domain,
            rendezvous,
            execute_operations: vec![operation],
        }
        .to_canonical_bytes()
        .unwrap()
    }

    fn code_deploy(domain: [u8; 32], circuit: &[u8]) -> Vec<u8> {
        crate::compute_intrinsic::CodeDeployment {
            circuit: circuit.to_vec(),
            input_types: Vec::new(),
            output_types: Vec::new(),
            domain,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// A free CodeExecute routed to application A may not overwrite a vertex
    /// of application B: the op's domain must be the routing domain.
    #[test]
    fn compute_code_execute_refuses_a_domain_other_than_its_route() {
        let crdt = compute_crdt();
        // B's own vertex, written by an op routed to B (the control: an op
        // naming its routing domain executes).
        let victim_address = [0x33; 32];
        let victim = compute_bundle(free_execute(APP_B, victim_address, b"owner"));
        route_compute(&crdt, &APP_B, &victim).unwrap();
        let before = vertex_at(&crdt, &APP_B, &victim_address);
        assert!(before.is_some());

        let foreign = compute_bundle(free_execute(APP_B, victim_address, b"intruder"));
        let result = route_compute(&crdt, &APP_A, &foreign);
        assert_eq!(
            vertex_at(&crdt, &APP_B, &victim_address),
            before,
            "foreign domain written: a bundle routed to A overwrote B's vertex"
        );
        assert!(result.is_err(), "foreign domain admitted: {result:?}");
    }

    /// A bundle routed to A whose first op names A and whose second names B
    /// fails as a whole: neither op's vertex is written, so a foreign op
    /// cannot ride behind an op of the application it is routed to, and the
    /// refusal leaves no partial write behind.
    #[test]
    fn compute_bundle_with_a_foreign_op_writes_none_of_its_ops() {
        let own_address = [0x55; 32];
        let foreign_address = [0x66; 32];
        let own = free_execute(APP_A, own_address, b"owner");

        // Control: the first op alone is written.
        let alone = compute_crdt();
        route_compute(&alone, &APP_A, &compute_bundle(own.clone())).unwrap();
        assert!(vertex_at(&alone, &APP_A, &own_address).is_some());

        let crdt = compute_crdt();
        let mixed = compute_bundle_of(vec![own, free_execute(APP_B, foreign_address, b"intruder")]);
        let result = route_compute(&crdt, &APP_A, &mixed);
        assert!(
            vertex_at(&crdt, &APP_B, &foreign_address).is_none(),
            "mixed bundle wrote its foreign op"
        );
        assert!(result.is_err(), "mixed bundle admitted: {result:?}");
        assert!(
            vertex_at(&crdt, &APP_A, &own_address).is_none(),
            "mixed bundle kept its own-domain op"
        );
    }

    /// A CodeDeployment may not write into GLOBAL (routed to the compute base
    /// domain, as a bundle opening with a ComputeDeploy is) nor into an
    /// application it is not routed to.
    #[test]
    fn compute_code_deploy_refuses_global_and_foreign_domains() {
        let crdt = compute_crdt();
        let circuit = b"circuit".to_vec();
        let at = |domain: &[u8; 32]| {
            crate::compute_intrinsic::intrinsic::code_deployment_address(domain, &circuit).unwrap()
        };

        // Control: a deployment into its own application is written.
        route_compute(&crdt, &APP_A, &compute_bundle(code_deploy(APP_A, &circuit))).unwrap();
        assert!(vertex_at(&crdt, &APP_A, &at(&APP_A)).is_some());

        let global = route_compute(
            &crdt,
            &domains::COMPUTE,
            &compute_bundle(code_deploy(domains::GLOBAL, &circuit)),
        );
        assert!(
            vertex_at(&crdt, &domains::GLOBAL, &at(&domains::GLOBAL)).is_none(),
            "deploy into global written"
        );
        assert!(global.is_err(), "deploy into global admitted: {global:?}");

        let foreign = route_compute(&crdt, &APP_A, &compute_bundle(code_deploy(APP_B, &circuit)));
        assert!(
            vertex_at(&crdt, &APP_B, &at(&APP_B)).is_none(),
            "foreign deploy written"
        );
        assert!(foreign.is_err(), "foreign deploy admitted: {foreign:?}");
    }

    /// A CodeDeployment routed to the compute base domain may not write into
    /// that system-managed domain itself.
    #[test]
    fn compute_code_deploy_refuses_the_compute_base_domain() {
        let crdt = compute_crdt();
        let circuit = b"circuit".to_vec();
        let result = route_compute(
            &crdt,
            &domains::COMPUTE,
            &compute_bundle(code_deploy(domains::COMPUTE, &circuit)),
        );
        let at = crate::compute_intrinsic::intrinsic::code_deployment_address(
            &domains::COMPUTE,
            &circuit,
        )
        .unwrap();
        assert!(
            vertex_at(&crdt, &domains::COMPUTE, &at).is_none(),
            "compute base deploy written"
        );
        assert!(result.is_err(), "compute base deploy admitted: {result:?}");
    }

    /// The GLOBAL frame the domain frame tests pin through the test-network
    /// setting; nextest runs each test in its own process.
    const DOMAIN_FRAME: u64 = 100;

    fn pin_domain_frame() {
        std::env::set_var("QUIL_COMPUTE_DOMAIN_FRAME", DOMAIN_FRAME.to_string());
    }

    /// On a fresh state, whether a free CodeExecute routed to A naming B and
    /// a CodeDeployment into GLOBAL routed to the compute base domain each
    /// wrote its vertex, in the frame `placement` names.
    fn cross_domain_writes(placement: Placement) -> [bool; 2] {
        let crdt = compute_crdt();
        let rendezvous = [0x44; 32];
        let execute = compute_bundle(free_execute(APP_B, rendezvous, b"intruder"));
        let executed = route_compute_in(&crdt, placement, &APP_A, &execute);
        let circuit = b"circuit".to_vec();
        let deploy = compute_bundle(code_deploy(domains::GLOBAL, &circuit));
        let deployed = route_compute_in(&crdt, placement, &domains::COMPUTE, &deploy);
        let at = crate::compute_intrinsic::intrinsic::code_deployment_address(
            &domains::GLOBAL,
            &circuit,
        )
        .unwrap();
        let written = [
            vertex_at(&crdt, &APP_B, &rendezvous).is_some(),
            vertex_at(&crdt, &domains::GLOBAL, &at).is_some(),
        ];
        assert_eq!(
            written,
            [executed.is_ok(), deployed.is_ok()],
            "an op wrote only if admitted: {executed:?} {deployed:?}"
        );
        written
    }

    /// Before the domain frame a cross-domain compute op executes as older
    /// builds execute it, so replayed history and a mixed network agree.
    /// GLOBAL frame `DOMAIN_FRAME` is judged by the frame before it, and an
    /// application shard's frame by its GLOBAL anchor, whatever its own
    /// number.
    #[test]
    fn compute_cross_domain_ops_run_before_the_domain_frame() {
        pin_domain_frame();
        for placement in [
            Placement::Global(2),
            Placement::Global(DOMAIN_FRAME),
            Placement::Shard {
                frame: DOMAIN_FRAME + 400,
                anchor: DOMAIN_FRAME - 1,
            },
            Placement::Bare(DOMAIN_FRAME - 1),
        ] {
            assert_eq!(
                cross_domain_writes(placement),
                [true, true],
                "refused before the domain frame: {placement:?}"
            );
        }
    }

    /// At the domain frame both cross-domain ops are refused: by GLOBAL from
    /// frame `DOMAIN_FRAME + 1` (judged by `DOMAIN_FRAME`), and in an
    /// application shard's frame anchored at `DOMAIN_FRAME`.
    #[test]
    fn compute_cross_domain_ops_are_refused_at_the_domain_frame() {
        pin_domain_frame();
        for placement in [
            Placement::Global(DOMAIN_FRAME + 1),
            Placement::Shard {
                frame: 5,
                anchor: DOMAIN_FRAME,
            },
            Placement::Bare(DOMAIN_FRAME),
        ] {
            assert_eq!(
                cross_domain_writes(placement),
                [false, false],
                "written at the domain frame: {placement:?}"
            );
        }
    }

    /// After the domain frame both cross-domain ops stay refused, whatever
    /// an application frame's own number.
    #[test]
    fn compute_cross_domain_ops_are_refused_after_the_domain_frame() {
        pin_domain_frame();
        for placement in [
            Placement::Global(DOMAIN_FRAME + 2),
            Placement::Global(1_000_000),
            Placement::Shard {
                frame: 5,
                anchor: DOMAIN_FRAME + 1,
            },
            Placement::Bare(DOMAIN_FRAME + 1),
        ] {
            assert_eq!(
                cross_domain_writes(placement),
                [false, false],
                "written after the domain frame: {placement:?}"
            );
        }
    }

    // =================================================================
    // HypergraphExecutionEngine
    // =================================================================

    #[test]
    fn hypergraph_engine_name_is_hypergraph() {
        let e = HypergraphExecutionEngine::new(
            ExecutionMode::Application,
            std::sync::Arc::new(crate::testing::NoopHypergraphConfigResolver),
        );
        assert_eq!(e.get_name(), "hypergraph");
    }

    #[test]
    fn hypergraph_engine_advertises_four_capabilities() {
        let e = HypergraphExecutionEngine::new(
            ExecutionMode::Application,
            std::sync::Arc::new(crate::testing::NoopHypergraphConfigResolver),
        );
        let caps = e.get_capabilities();
        assert_eq!(caps.len(), 4);
        assert_eq!(
            caps[0].protocol_identifier,
            crate::hypergraph_engine::HYPERGRAPH_PROTOCOL_V1
        );
    }

    #[test]
    fn hypergraph_engine_process_rejects_short_message() {
        let e = HypergraphExecutionEngine::new(
            ExecutionMode::Application,
            std::sync::Arc::new(crate::testing::NoopHypergraphConfigResolver),
        );
        assert!(e
            .process_message(0, &BigInt::from(1), &[0u8; 32], b"")
            .is_err());
    }

    // =================================================================
    // Cost / lock / unlock uniformity across engines
    // =================================================================

    #[test]
    fn all_engines_report_zero_cost() {
        let g = global_engine();
        let t = token_engine_test(ExecutionMode::Application);
        let c = compute_engine_test(ExecutionMode::Application);
        let h = HypergraphExecutionEngine::new(
            ExecutionMode::Application,
            std::sync::Arc::new(crate::testing::NoopHypergraphConfigResolver),
        );
        let zero = BigInt::from(0);
        assert_eq!(g.get_cost(b"").unwrap(), zero);
        assert_eq!(t.get_cost(b"").unwrap(), zero);
        assert_eq!(c.get_cost(b"").unwrap(), zero);
        assert_eq!(h.get_cost(b"").unwrap(), zero);
    }

    #[test]
    fn all_engines_lock_unlock_are_noops() {
        let g = global_engine();
        let t = token_engine_test(ExecutionMode::Application);
        let c = compute_engine_test(ExecutionMode::Application);
        let h = HypergraphExecutionEngine::new(
            ExecutionMode::Application,
            std::sync::Arc::new(crate::testing::NoopHypergraphConfigResolver),
        );
        for e in [
            &g as &dyn ShardExecutionEngine,
            &t as &dyn ShardExecutionEngine,
            &c as &dyn ShardExecutionEngine,
            &h as &dyn ShardExecutionEngine,
        ] {
            assert!(e.lock(0, &[0u8; 32], b"").unwrap().is_empty());
            assert!(e.unlock().is_ok());
        }
    }

    // =================================================================
    // GlobalExecutionEngine: wire-to-dispatch integration tests
    // =================================================================

    fn make_prover_pause_canonical() -> Vec<u8> {
        use crate::global_intrinsic::AddressedSignature;
        crate::global_intrinsic::ProverPause {
            filter: vec![0xAAu8; 32],
            frame_number: 42,
            public_key_signature_bls48581: Some(AddressedSignature {
                signature: vec![0xBBu8; 74],
                address: vec![0xCCu8; 32],
            }),
        }
        .to_canonical_bytes()
        .unwrap()
    }

    fn make_prover_join_canonical() -> Vec<u8> {
        crate::global_intrinsic::ProverJoin {
            filters: vec![vec![0x01u8; 32]],
            frame_number: 100,
            public_key_signature_bls48581: None,
            delegate_address: vec![],
            merge_targets: vec![],
            proof: vec![],
        }
        .to_canonical_bytes()
        .unwrap()
    }

    #[test]
    fn global_engine_validate_accepts_bundle_with_prover_ops() {
        let e = global_engine();
        let bundle = make_bundle(vec![
            make_prover_pause_canonical(),
            make_prover_join_canonical(),
        ]);
        assert!(e.validate_message(1, &domains::GLOBAL, &bundle).is_ok());
    }

    #[test]
    fn global_engine_validate_accepts_single_request_with_prover_op() {
        let e = global_engine();
        let inner = make_prover_pause_canonical();
        let req = crate::message_envelope::CanonicalMessageRequest::wrap(inner)
            .unwrap()
            .to_canonical_bytes()
            .unwrap();
        assert!(e.validate_message(1, &domains::GLOBAL, &req).is_ok());
    }

    #[test]
    fn global_engine_validate_rejects_unknown_top_level_prefix() {
        let e = global_engine();
        let garbage = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x00];
        assert!(e.validate_message(1, &domains::GLOBAL, &garbage).is_err());
    }

    #[test]
    fn global_engine_process_accepts_bundle_with_prover_ops() {
        let e = global_engine();
        let bundle = make_bundle(vec![make_prover_pause_canonical()]);
        let r = e
            .process_message(1, &BigInt::from(1), &domains::GLOBAL, &bundle)
            .unwrap();
        assert!(r.messages.is_empty());
    }

    // =================================================================
    // HypergraphExecutionEngine: wire-to-dispatch integration tests
    // =================================================================

    /// Helper: wrap a canonical-bytes inner payload in a MessageRequest
    /// envelope, then in a MessageBundle envelope.
    fn make_bundle(inner_payloads: Vec<Vec<u8>>) -> Vec<u8> {
        use crate::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let requests: Vec<Option<CanonicalMessageRequest>> = inner_payloads
            .into_iter()
            .map(|inner| Some(CanonicalMessageRequest::wrap(inner).unwrap()))
            .collect();
        CanonicalMessageBundle {
            requests,
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    fn make_vertex_add_canonical() -> Vec<u8> {
        use crate::hypergraph_intrinsic::conversions::pack_vertex_add_proof_chunks;
        // The validate path requires each chunk to decode as a well-formed
        // commit-and-encrypt ConfidentialField — seal one to a throwaway reader.
        let kp = quil_crypto::sntrup761::Sntrup761KeyPair::generate();
        let field = crate::hypergraph_intrinsic::confidential::seal(
            b"vertex-field",
            &kp.public,
            &[0x11u8; 32],
            &[0x22u8; 12],
        )
        .unwrap();
        let proofs: Vec<Vec<u8>> = vec![crate::hypergraph_intrinsic::confidential::encode(&field)];
        crate::hypergraph_intrinsic::VertexAdd {
            domain: vec![0xAAu8; 32],
            data_address: vec![0xBBu8; 32],
            data: pack_vertex_add_proof_chunks(&proofs).unwrap(),
            signature: vec![0xCCu8; 114],
        }
        .to_canonical_bytes()
        .unwrap()
    }

    fn make_vertex_remove_canonical() -> Vec<u8> {
        crate::hypergraph_intrinsic::VertexRemove {
            domain: vec![0xAAu8; 32],
            data_address: vec![0xBBu8; 32],
            signature: vec![0xCCu8; 114],
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// A QUIL settlement pays for a hypergraph write end to end: the GLOBAL
    /// record proven at a certified root admits the bundle once, its marker
    /// blocks a replay, and the app's own write key cannot erase the marker.
    #[cfg(feature = "confidential-tokens")]
    #[test]
    fn paid_hypergraph_bundle_consumes_its_settlement_once() {
        use crate::hypergraph_intrinsic::{
            vertex_add_domain_separator, vertex_add_signing_message,
            vertex_remove_domain_separator, vertex_remove_signing_message,
            HypergraphConfigResolver,
        };
        use crate::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        use crate::token_intrinsic::{settlement_claim::*, settlement_record::*};
        use quil_types::crypto::Signer;
        use quil_types::execution::FrameExecutionContext;
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};

        struct Resolver(Vec<u8>);
        impl HypergraphConfigResolver for Resolver {
            fn write_public_key(&self, _domain: &[u8]) -> Option<Vec<u8>> {
                Some(self.0.clone())
            }
        }
        let app = [0xAAu8; 32];
        let network = [1u8; 32];
        let signer = quil_crypto::FalconSigner::generate();
        let sign = |separator: Vec<u8>, message: Vec<u8>| {
            signer
                .sign_with_domain(&[separator, message].concat(), &[])
                .unwrap()
        };
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_hypergraph::testing::MemStore::new()),
            Arc::new(quil_types::crypto::NoopInclusionProver),
        ));
        let mut engine = HypergraphExecutionEngine::new_with_state(
            ExecutionMode::Application,
            crdt.clone(),
            Arc::new(Resolver(signer.public_key().to_vec())),
        );
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        engine.set_global_clock_store(clock.clone());
        // A test network: its claims may cite frames from 0, like this frame 9.
        engine.set_network(1);

        // The consumer write: a signed vertex add, bound by the payer's context.
        let kp = quil_crypto::sntrup761::Sntrup761KeyPair::generate();
        let field = crate::hypergraph_intrinsic::confidential::seal(
            b"paid",
            &kp.public,
            &[0x11; 32],
            &[0x22; 12],
        )
        .unwrap();
        let chunks = vec![crate::hypergraph_intrinsic::confidential::encode(&field)];
        let data_address = vec![0xBBu8; 32];
        let add = crate::hypergraph_intrinsic::VertexAdd {
            domain: app.to_vec(),
            data_address: data_address.clone(),
            data: crate::hypergraph_intrinsic::conversions::pack_vertex_add_proof_chunks(&chunks)
                .unwrap(),
            signature: sign(
                vertex_add_domain_separator(&app).unwrap(),
                vertex_add_signing_message(&app, &data_address, &chunks).unwrap(),
            ),
        }
        .to_canonical_bytes()
        .unwrap();
        let mut bundle = CanonicalMessageBundle {
            requests: vec![None, Some(CanonicalMessageRequest::wrap(add).unwrap())],
            timestamp: 7,
        };
        let context = bundle_context(&bundle).unwrap();
        let cost = request_cost(bundle.requests[1].as_ref().unwrap()).unwrap()
            + marker_record().unwrap().len() as u64;
        let settlement = u128::from(cost) * 3;

        // The GLOBAL record, certified at global frame 9.
        let entry = SettlementEntry {
            receipt: [0x5E; 32],
            parameter_context: quil_lattice_ct::confidential::transfer::parameter_context(
                &network,
                &crate::domains::QUIL_TOKEN,
            ),
            destination: app,
            context,
            settlement,
            payment_address: [0; 32],
            payment: 0,
            claimant: [0; 32],
        };
        let blob = create_record(&entry).unwrap();
        let forest = quil_forest::Forest::in_memory();
        let root = forest
            .commit_shard_phase_raw(
                b"settlement-test",
                quil_forest::Phase::VertexAdds,
                0,
                [(
                    entry.receipt.to_vec(),
                    quil_tries::vertex_leaf_value(&blob).unwrap(),
                )],
            )
            .unwrap();
        let address = [crate::domains::GLOBAL.to_vec(), entry.receipt.to_vec()].concat();
        let membership = forest
            .build_vertex_membership_proof(
                b"settlement-test",
                quil_forest::Phase::VertexAdds,
                0,
                &address,
                &blob,
            )
            .unwrap();
        let proof = quil_forest::MembershipProof {
            inputs: vec![membership],
        }
        .to_bytes();
        clock.seed_frame(GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: 9,
                prover_tree_commitment: root.to_vec(),
                ..Default::default()
            }),
            ..Default::default()
        });
        let claim = SettlementClaim {
            network,
            application: app,
            cited_global_frame: 9,
            global_root: root,
            receipt: entry.receipt,
            settlement,
            context,
            payment_address: [0; 32],
            payment: 0,
            forest_proof: proof,
            claimant_key_type: 0,
            claimant_public_key: Vec::new(),
            claimant_signature: Vec::new(),
        };
        bundle.requests[0] = Some(CanonicalMessageRequest::wrap(claim.encode().unwrap()).unwrap());
        let bytes = bundle.to_canonical_bytes().unwrap();
        let context_at = |anchor| FrameExecutionContext {
            frame_number: 10,
            finalized_global_frame: Some(anchor),
            venue: None,
            shard: quil_types::execution::ShardPath::WHOLE,
            pomw_basis: None,
        };
        let disc = crate::hypergraph_state::vertex_adds_discriminator().unwrap();
        let view = crate::hypergraph_state::HypergraphState::new(crdt.clone());
        let marker = consumption_marker(&app, &entry.receipt).unwrap();

        // Underpaid at this price, or citing past the anchor: nothing lands.
        assert!(engine
            .process_message_with_context(context_at(9), &BigInt::from(4), &app, &bytes)
            .is_err());
        assert!(engine
            .process_message_with_context(context_at(8), &BigInt::from(3), &app, &bytes)
            .is_err());
        assert!(view.get(&app, &marker, &disc).unwrap().is_none());
        // A claim for another destination (same record) is refused.
        let mut other = bundle.clone();
        other.requests[0] = Some(
            CanonicalMessageRequest::wrap(
                SettlementClaim {
                    application: [0xAB; 32],
                    ..claim.clone()
                }
                .encode()
                .unwrap(),
            )
            .unwrap(),
        );
        assert!(engine
            .process_message_with_context(
                context_at(9),
                &BigInt::from(3),
                &[0xAB; 32],
                &other.to_canonical_bytes().unwrap()
            )
            .is_err());

        // Paid: the write and the consumption marker land together.
        engine
            .process_message_with_context(context_at(9), &BigInt::from(3), &app, &bytes)
            .unwrap();
        assert!(view.get(&app, &data_address, &disc).unwrap().is_some());
        assert!(is_consumption_marker(
            &view.get(&app, &marker, &disc).unwrap().unwrap()
        ));
        assert_eq!(message_settlement_amount(&bytes), settlement);

        // The record funds one bundle only.
        let replay = engine
            .process_message_with_context(context_at(9), &BigInt::from(3), &app, &bytes)
            .unwrap_err();
        assert!(replay.to_string().contains("already consumed"), "{replay}");

        // The app's write key cannot remove the marker to reuse the record.
        let remove = crate::hypergraph_intrinsic::VertexRemove {
            domain: app.to_vec(),
            data_address: marker.to_vec(),
            signature: sign(
                vertex_remove_domain_separator(&app).unwrap(),
                vertex_remove_signing_message(&app, &marker).unwrap(),
            ),
        }
        .to_canonical_bytes()
        .unwrap();
        let remove = CanonicalMessageRequest::wrap(remove)
            .unwrap()
            .to_canonical_bytes()
            .unwrap();
        let error = engine
            .process_message_with_context(context_at(9), &BigInt::from(0), &app, &remove)
            .unwrap_err();
        assert!(error.to_string().contains("consumption marker"), "{error}");
        assert!(is_consumption_marker(
            &view.get(&app, &marker, &disc).unwrap().unwrap()
        ));

        // A second write, funded by a settlement paid before this bundle
        // existed: its record names the payer's claimant key, and the claim
        // carries that key's signature over the bundle instead of a context.
        let second_address = vec![0xCCu8; 32];
        let second_add = crate::hypergraph_intrinsic::VertexAdd {
            domain: app.to_vec(),
            data_address: second_address.clone(),
            data: crate::hypergraph_intrinsic::conversions::pack_vertex_add_proof_chunks(&chunks)
                .unwrap(),
            signature: sign(
                vertex_add_domain_separator(&app).unwrap(),
                vertex_add_signing_message(&app, &second_address, &chunks).unwrap(),
            ),
        }
        .to_canonical_bytes()
        .unwrap();
        let mut second = CanonicalMessageBundle {
            requests: vec![
                None,
                Some(CanonicalMessageRequest::wrap(second_add).unwrap()),
            ],
            timestamp: 11,
        };
        let second_context = bundle_context(&second).unwrap();
        let claimant = quil_crypto::FalconSigner::generate();
        let claimant_key = claimant.public_key().to_vec();
        let prefunded_entry = SettlementEntry {
            receipt: [0x5F; 32],
            context: [0; 32],
            claimant: crate::token_intrinsic::settlement_record::claimant_address(
                quil_types::crypto::KeyType::Falcon512 as u32,
                &claimant_key,
            )
            .unwrap(),
            ..entry
        };
        let blob = create_record(&prefunded_entry).unwrap();
        let root = forest
            .commit_shard_phase_raw(
                b"prefunded-test",
                quil_forest::Phase::VertexAdds,
                0,
                [(
                    prefunded_entry.receipt.to_vec(),
                    quil_tries::vertex_leaf_value(&blob).unwrap(),
                )],
            )
            .unwrap();
        let address = [
            crate::domains::GLOBAL.to_vec(),
            prefunded_entry.receipt.to_vec(),
        ]
        .concat();
        let membership = forest
            .build_vertex_membership_proof(
                b"prefunded-test",
                quil_forest::Phase::VertexAdds,
                0,
                &address,
                &blob,
            )
            .unwrap();
        clock.seed_frame(GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: 9,
                prover_tree_commitment: root.to_vec(),
                ..Default::default()
            }),
            ..Default::default()
        });
        let prefunded_proof = quil_forest::MembershipProof {
            inputs: vec![membership],
        }
        .to_bytes();
        let prefunded_claim = |context: &[u8; 32]| SettlementClaim {
            network,
            application: app,
            cited_global_frame: 9,
            global_root: root,
            receipt: prefunded_entry.receipt,
            settlement,
            context: [0; 32],
            payment_address: [0; 32],
            payment: 0,
            claimant_key_type: quil_types::crypto::KeyType::Falcon512 as u32,
            claimant_public_key: claimant_key.clone(),
            claimant_signature: claimant
                .sign_with_domain(
                    &crate::token_intrinsic::settlement_claim::claimant_message(
                        &network,
                        &app,
                        &prefunded_entry.receipt,
                        context,
                    ),
                    &quil_lattice_ct::confidential::transfer::parameter_context(&network, &app),
                )
                .unwrap(),
            forest_proof: prefunded_proof.clone(),
        };
        // A signature over another bundle does not authorize this one.
        let mut wrong = second.clone();
        wrong.requests[0] = Some(
            CanonicalMessageRequest::wrap(prefunded_claim(&context).encode().unwrap()).unwrap(),
        );
        let error = engine
            .process_message_with_context(
                context_at(9),
                &BigInt::from(3),
                &app,
                &wrong.to_canonical_bytes().unwrap(),
            )
            .unwrap_err();
        assert!(
            error.to_string().contains("claimant did not authorize"),
            "{error}"
        );
        second.requests[0] = Some(
            CanonicalMessageRequest::wrap(prefunded_claim(&second_context).encode().unwrap())
                .unwrap(),
        );
        let second_bytes = second.to_canonical_bytes().unwrap();
        engine
            .process_message_with_context(context_at(9), &BigInt::from(3), &app, &second_bytes)
            .unwrap();
        assert!(view.get(&app, &second_address, &disc).unwrap().is_some());
        let prefunded_marker = consumption_marker(&app, &prefunded_entry.receipt).unwrap();
        assert!(is_consumption_marker(
            &view.get(&app, &prefunded_marker, &disc).unwrap().unwrap()
        ));
        // And it funds that one bundle only, like any other settlement.
        let replay = engine
            .process_message_with_context(context_at(9), &BigInt::from(3), &app, &second_bytes)
            .unwrap_err();
        assert!(replay.to_string().contains("already consumed"), "{replay}");
    }

    #[test]
    fn hypergraph_engine_validate_accepts_valid_vertex_add_bundle() {
        let e = HypergraphExecutionEngine::new(
            ExecutionMode::Application,
            std::sync::Arc::new(crate::testing::NoopHypergraphConfigResolver),
        );
        let bundle = make_bundle(vec![make_vertex_add_canonical()]);
        assert!(e.validate_message(1, &[0u8; 32], &bundle).is_ok());
    }

    #[test]
    fn hypergraph_engine_validate_rejects_structurally_invalid_op_in_bundle() {
        let e = HypergraphExecutionEngine::new(
            ExecutionMode::Application,
            std::sync::Arc::new(crate::testing::NoopHypergraphConfigResolver),
        );
        // VertexAdd with empty data field → structural validation fails
        let bad_va = crate::hypergraph_intrinsic::VertexAdd {
            domain: vec![0u8; 32],
            data_address: vec![0u8; 32],
            data: vec![], // empty = invalid
            signature: vec![0u8; 1],
        }
        .to_canonical_bytes()
        .unwrap();
        let bundle = make_bundle(vec![bad_va]);
        assert!(e.validate_message(1, &[0u8; 32], &bundle).is_err());
    }

    #[test]
    fn hypergraph_engine_validate_accepts_single_request() {
        let e = HypergraphExecutionEngine::new(
            ExecutionMode::Application,
            std::sync::Arc::new(crate::testing::NoopHypergraphConfigResolver),
        );
        let inner = make_vertex_add_canonical();
        let req = crate::message_envelope::CanonicalMessageRequest::wrap(inner)
            .unwrap()
            .to_canonical_bytes()
            .unwrap();
        assert!(e.validate_message(1, &[0u8; 32], &req).is_ok());
    }

    #[test]
    fn hypergraph_engine_process_accepts_single_request() {
        let e = HypergraphExecutionEngine::new(
            ExecutionMode::Application,
            std::sync::Arc::new(crate::testing::NoopHypergraphConfigResolver),
        );
        let inner = make_vertex_add_canonical();
        let req = crate::message_envelope::CanonicalMessageRequest::wrap(inner)
            .unwrap()
            .to_canonical_bytes()
            .unwrap();
        // Single requests are processed (materialization skipped without state)
        // when free; at a nonzero price the unpaid write is refused.
        assert!(e
            .process_message(1, &BigInt::from(0), &[0u8; 32], &req)
            .is_ok());
        #[cfg(feature = "confidential-tokens")]
        assert!(e
            .process_message(1, &BigInt::from(1), &[0u8; 32], &req)
            .unwrap_err()
            .to_string()
            .contains("settlement claim"));
    }

    #[test]
    fn hypergraph_engine_process_accepts_bundle() {
        let e = HypergraphExecutionEngine::new(
            ExecutionMode::Application,
            std::sync::Arc::new(crate::testing::NoopHypergraphConfigResolver),
        );
        let bundle = make_bundle(vec![
            make_vertex_add_canonical(),
            make_vertex_remove_canonical(),
        ]);
        let r = e
            .process_message(1, &BigInt::from(0), &[0u8; 32], &bundle)
            .unwrap();
        assert!(r.messages.is_empty());
        #[cfg(feature = "confidential-tokens")]
        assert!(e
            .process_message(1, &BigInt::from(1), &[0u8; 32], &bundle)
            .is_err());
    }

    #[test]
    fn hypergraph_engine_lock_extracts_addresses_from_bundle() {
        let e = HypergraphExecutionEngine::new(
            ExecutionMode::Application,
            std::sync::Arc::new(crate::testing::NoopHypergraphConfigResolver),
        );
        let bundle = make_bundle(vec![
            make_vertex_add_canonical(),
            make_vertex_remove_canonical(),
        ]);
        let addrs = e.lock(1, &[0u8; 32], &bundle).unwrap();
        // Both vertex ops target the same domain+data_address →
        // should produce addresses (may overlap).
        assert!(!addrs.is_empty());
        for addr in &addrs {
            assert_eq!(addr.len(), 64); // domain(32) + data_address(32)
        }
    }

    #[test]
    fn hypergraph_engine_get_cost_for_vertex_add_request() {
        let e = HypergraphExecutionEngine::new(
            ExecutionMode::Application,
            std::sync::Arc::new(crate::testing::NoopHypergraphConfigResolver),
        );
        let inner = make_vertex_add_canonical();
        let req = crate::message_envelope::CanonicalMessageRequest::wrap(inner)
            .unwrap()
            .to_canonical_bytes()
            .unwrap();
        let cost = e.get_cost(&req).unwrap();
        // make_vertex_add_canonical carries 1 confidential field; the cost
        // model charges per field. Cost = 1 × 55 = 55.
        assert_eq!(cost, BigInt::from(55));
    }

    #[test]
    fn hypergraph_engine_get_cost_for_vertex_remove_request() {
        let e = HypergraphExecutionEngine::new(
            ExecutionMode::Application,
            std::sync::Arc::new(crate::testing::NoopHypergraphConfigResolver),
        );
        let inner = make_vertex_remove_canonical();
        let req = crate::message_envelope::CanonicalMessageRequest::wrap(inner)
            .unwrap()
            .to_canonical_bytes()
            .unwrap();
        let cost = e.get_cost(&req).unwrap();
        assert_eq!(cost, BigInt::from(64));
    }

    // =================================================================
    // Traversal-proof mandatory-gate regression test
    //
    // Closes the gap previously documented at `engines.rs:752` (the
    // skip-when-empty clause): a Transaction with non-empty inputs but
    // empty `traversal_proof` MUST be rejected. Without the gate, an
    // attacker can pass hidden-Schnorr + spent-marker + bulletproof
    // checks with fabricated inputs that never existed on-chain. See
    // the long docstring above the gate in `process_message`'s
    // TYPE_TRANSACTION arm for the full attack chain.
    // =================================================================
}

#[cfg(all(test, feature = "native-proof"))]
#[path = "token_settlement_parity_tests.rs"]
mod token_settlement_parity_tests;

#[cfg(test)]
#[path = "token_deploy_replay_tests.rs"]
mod token_deploy_replay_tests;

#[cfg(test)]
#[path = "token_bundle_refusal_tests.rs"]
mod token_bundle_refusal_tests;

#[cfg(test)]
#[path = "update_replay_tests.rs"]
mod update_replay_tests;

#[cfg(test)]
#[path = "owner_update_tests.rs"]
mod owner_update_tests;

#[cfg(test)]
#[path = "owner_key_tests.rs"]
mod owner_key_tests;

#[cfg(all(test, feature = "confidential-tokens"))]
#[path = "creation_floor_engine_tests.rs"]
mod creation_floor_engine_tests;

#[cfg(all(test, feature = "confidential-tokens"))]
#[path = "settlement_marker_engine_tests.rs"]
mod settlement_marker_engine_tests;
