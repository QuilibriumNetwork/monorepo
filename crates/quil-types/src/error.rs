use thiserror::Error;

#[derive(Error, Debug)]
pub enum QuilError {
    #[error("store error: {0}")]
    Store(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("consensus error: {0}")]
    Consensus(String),

    #[error("p2p error: {0}")]
    P2p(String),

    #[error("execution error: {0}")]
    Execution(String),

    /// Local execution could not produce a verification result. This must
    /// abort frame processing, never become a deterministic rejected operation.
    #[error("execution unavailable: {0}")]
    ExecutionUnavailable(String),

    /// A seat's leaf snapshot for the epoch its renewal registers is not
    /// encoded yet: execution unavailable like [`Self::ExecutionUnavailable`],
    /// and a renewal leaves the seat out and retries it while the others go
    /// ahead.
    #[error("execution unavailable: {0}")]
    StorageSnapshotPending(String),

    /// A private execution of another parent runs, and only one runs at a
    /// time. It says nothing about the parent asked for: asked again once that
    /// one ended, this node answers. Named while that execution runs.
    #[error("private execution busy: {0}")]
    PrivateExecutionBusy(String),

    /// A selected parent cannot be read because this node is executing it, or
    /// the frames below it: execution unavailable like
    /// [`Self::ExecutionUnavailable`], but only until that execution ends, so
    /// a vote for the parent's child asks again instead of refusing. Also a
    /// parent or a seal's checkpoint whose private execution got no answer on
    /// a proof.
    #[error("execution unavailable: {0}")]
    ParentExecuting(String),

    /// The private execution of a selected parent, or of a seal's checkpoint,
    /// failed because this node's proof worker crashed or could not run:
    /// execution unavailable like [`Self::ExecutionUnavailable`], but no wait
    /// ends it. A busy or timed-out worker is [`Self::ParentExecuting`].
    #[error("execution unavailable: {0}")]
    ProofWorkerFailed(String),

    /// A selected parent this node read fails this node's own checks of it:
    /// execution unavailable like [`Self::ExecutionUnavailable`], but checked
    /// again it fails again.
    #[error("execution unavailable: {0}")]
    SelectedParentInvalid(String),

    /// The private execution of a selected parent, or a read of its result,
    /// stopped at a limit this node sets on it, or its view of the store
    /// reached its age: execution unavailable like
    /// [`Self::ExecutionUnavailable`], and no fault of the store.
    #[error("private execution limit: {0}")]
    ExecutionLimited(String),

    /// Storage work done ahead of when it is needed stopped before its end
    /// when told to, keeping what it did: to give its memory back to more
    /// urgent work, or as its caller stops. Not a failure: it goes on from
    /// what it kept when next asked.
    #[error("stopped: {0}")]
    StorageWorkStopped(String),

    /// Storage work waits for what this node cannot hurry: GLOBAL to
    /// certify the sector a leaf is encoded into, or a sector initialization
    /// slot to free. Not a failure: it is tried again when next asked, and
    /// goes ahead once that happens.
    #[error("waiting: {0}")]
    StorageWaiting(String),

    /// The committed state itself refuses a step: every node holding the
    /// same state computes the same refusal, so it is never a local fault.
    /// Only steps that name their refusals return it (the epoch boundary
    /// pass records a stage refused only on this error).
    #[error("refused by the committed state: {0}")]
    StateRefused(String),

    /// A leader's trial of its own proposal stopped the message it executes,
    /// for what that costs. It says nothing about the message or the state, so
    /// no step may take it for a refusal: every step passes it on to the
    /// trial. Not "unavailable", which would end the whole trial. No other
    /// execution returns it.
    #[error("stopped in this leader's trial: {0}")]
    TrialStopped(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("internal error: {0}")]
    Internal(String),

    /// A sync's diff against its authenticated source is complete, and the
    /// local state holds leaves that source lacks: adding what is missing
    /// never reaches the source's roots, only removing does. Never a failure
    /// to reach or read the source.
    #[error("internal error: {0}")]
    SyncRootsDiffer(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Sentinel: safety rules declined to vote for a proposal. This is an
    /// _expected_ outcome during normal consensus operation.
    #[error("no vote: {0}")]
    NoVote(String),

    /// Sentinel: safety rules declined to produce a timeout.
    #[error("no timeout: {0}")]
    NoTimeout(String),

    /// Sentinel: committee lookup returned "not a valid signer" (ejected /
    /// self-ejected / non-member).
    #[error("invalid signer: {0}")]
    InvalidSigner(String),

    /// Sentinel: a voter equivocated -- voted for two different states at
    /// the same rank. Carries Byzantine evidence.
    #[error("double vote: {0}")]
    DoubleVote(String),

    /// Sentinel: a vote was submitted to a cache/collector for the wrong rank.
    #[error("vote for incompatible rank: {0}")]
    IncompatibleRank(String),

    /// Sentinel: same voter submitted the same vote twice (identical
    /// identifier + source + signature).
    #[error("repeated vote: {0}")]
    RepeatedVote(String),

    /// Sentinel: a vote references a different state than the collector
    /// is working on.
    #[error("vote for incompatible state: {0}")]
    IncompatibleState(String),

    /// Sentinel: a vote has an invalid signature or signer.
    #[error("invalid vote: {0}")]
    InvalidVote(String),

    /// Sentinel: a signer has already been added to a signature aggregator.
    #[error("duplicated signer: {0}")]
    DuplicatedSigner(String),

    /// Sentinel: not enough signatures to aggregate a quorum.
    #[error("insufficient signatures: {0}")]
    InsufficientSignatures(String),

    /// Sentinel: cryptographic signature verification failed.
    #[error("invalid signature: {0}")]
    InvalidSignature(String),

    /// Sentinel: a quorum certificate failed structural or signature validation.
    #[error("invalid quorum certificate: {0}")]
    InvalidQuorumCertificate(String),

    /// Sentinel: a timeout certificate failed structural or signature validation.
    #[error("invalid timeout certificate: {0}")]
    InvalidTimeoutCertificate(String),

    /// Sentinel: a timeout state failed structural or signature validation.
    #[error("invalid timeout: {0}")]
    InvalidTimeout(String),

    /// Sentinel: a proposal failed structural or signature validation.
    #[error("invalid proposal: {0}")]
    InvalidProposal(String),

    /// Sentinel: the requested rank isn't known to a rank-indexed store.
    #[error("rank unknown: {0}")]
    RankUnknown(String),

    /// Sentinel: a replica sent two different timeout states for the same rank.
    #[error("double timeout: {0}")]
    DoubleTimeout(String),

    /// Sentinel: same replica submitted an identical timeout state twice.
    #[error("repeated timeout: {0}")]
    RepeatedTimeout(String),
}

/// What precedes the number of a missing GLOBAL frame in
/// [`QuilError::missing_global_record`], and what follows it.
const MISSING_GLOBAL_RECORD: (&str, &str) = ("anchored global frame ", " unavailable");

/// What [`QuilError::prover_registry_unreadable`] says.
const PROVER_REGISTRY_UNREADABLE: &str = "prover registry unreadable; restart this node";

impl QuilError {
    /// A writer of this node's prover registry panicked and left it half
    /// changed, so no read can be trusted until the node restarts. It says
    /// nothing about the frame or message that needed the read: every other
    /// node can judge those.
    pub fn prover_registry_unreadable() -> Self {
        Self::ExecutionUnavailable(PROVER_REGISTRY_UNREADABLE.into())
    }

    /// Whether this is [`Self::prover_registry_unreadable`], wrapped or not.
    pub fn is_prover_registry_unreadable(&self) -> bool {
        matches!(self, Self::ExecutionUnavailable(reason)
            if reason.contains(PROVER_REGISTRY_UNREADABLE))
    }

    /// `reader` needs the record of GLOBAL frame `frame`, which this node
    /// lacks. An archive fetches the record this names
    /// ([`Self::missing_global_record_frame`]).
    pub fn missing_global_record(reader: &str, frame: u64) -> Self {
        let (before, after) = MISSING_GLOBAL_RECORD;
        Self::ExecutionUnavailable(format!("{reader}: {before}{frame}{after}"))
    }

    /// The GLOBAL frame whose missing record made this error, as
    /// [`Self::missing_global_record`] names it.
    pub fn missing_global_record_frame(&self) -> Option<u64> {
        let Self::ExecutionUnavailable(reason) = self else {
            return None;
        };
        let (before, after) = MISSING_GLOBAL_RECORD;
        let (_, rest) = reason.split_once(before)?;
        rest.split_once(after)?.0.parse().ok()
    }

    /// A local infrastructure/backend failure is not evidence against the
    /// transaction. Callers must propagate it before advancing frame state.
    pub fn is_execution_unavailable(&self) -> bool {
        matches!(
            self,
            Self::Store(_)
                | Self::Io(_)
                | Self::ExecutionUnavailable(_)
                | Self::StorageSnapshotPending(_)
                | Self::PrivateExecutionBusy(_)
                | Self::ParentExecuting(_)
                | Self::ProofWorkerFailed(_)
                | Self::SelectedParentInvalid(_)
                | Self::ExecutionLimited(_)
                | Self::StorageWorkStopped(_)
                | Self::StorageWaiting(_)
        )
    }

    /// Whether a selected parent is only unreadable until this node has
    /// executed it ([`Self::ParentExecuting`]).
    pub fn is_parent_executing(&self) -> bool {
        matches!(self, Self::ParentExecuting(_))
    }

    /// Whether the committed state itself refused the step
    /// ([`Self::StateRefused`]).
    pub fn is_state_refused(&self) -> bool {
        matches!(self, Self::StateRefused(_))
    }

    /// Whether a complete diff showed local leaves the source lacks
    /// ([`Self::SyncRootsDiffer`]).
    pub fn is_sync_roots_differ(&self) -> bool {
        matches!(self, Self::SyncRootsDiffer(_))
    }

    /// Whether a leader's trial stopped the message ([`Self::TrialStopped`]).
    pub fn is_trial_stopped(&self) -> bool {
        matches!(self, Self::TrialStopped(_))
    }

    pub fn is_no_vote(&self) -> bool {
        matches!(self, QuilError::NoVote(_))
    }

    pub fn is_no_timeout(&self) -> bool {
        matches!(self, QuilError::NoTimeout(_))
    }

    pub fn is_invalid_signer(&self) -> bool {
        matches!(self, QuilError::InvalidSigner(_))
    }

    pub fn is_double_vote(&self) -> bool {
        matches!(self, QuilError::DoubleVote(_))
    }

    pub fn is_repeated_vote(&self) -> bool {
        matches!(self, QuilError::RepeatedVote(_))
    }

    pub fn is_incompatible_rank(&self) -> bool {
        matches!(self, QuilError::IncompatibleRank(_))
    }

    pub fn is_incompatible_state(&self) -> bool {
        matches!(self, QuilError::IncompatibleState(_))
    }

    pub fn is_invalid_vote(&self) -> bool {
        matches!(self, QuilError::InvalidVote(_))
    }

    pub fn is_duplicated_signer(&self) -> bool {
        matches!(self, QuilError::DuplicatedSigner(_))
    }

    pub fn is_insufficient_signatures(&self) -> bool {
        matches!(self, QuilError::InsufficientSignatures(_))
    }

    pub fn is_invalid_signature(&self) -> bool {
        matches!(self, QuilError::InvalidSignature(_))
    }

    pub fn is_invalid_quorum_certificate(&self) -> bool {
        matches!(self, QuilError::InvalidQuorumCertificate(_))
    }

    pub fn is_invalid_timeout_certificate(&self) -> bool {
        matches!(self, QuilError::InvalidTimeoutCertificate(_))
    }

    pub fn is_invalid_timeout(&self) -> bool {
        matches!(self, QuilError::InvalidTimeout(_))
    }

    pub fn is_invalid_proposal(&self) -> bool {
        matches!(self, QuilError::InvalidProposal(_))
    }

    pub fn is_rank_unknown(&self) -> bool {
        matches!(self, QuilError::RankUnknown(_))
    }

    pub fn is_double_timeout(&self) -> bool {
        matches!(self, QuilError::DoubleTimeout(_))
    }

    pub fn is_repeated_timeout(&self) -> bool {
        matches!(self, QuilError::RepeatedTimeout(_))
    }
}

pub type Result<T> = std::result::Result<T, QuilError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unreadable_prover_registry_is_told_from_other_waits() {
        let error = QuilError::prover_registry_unreadable();
        assert!(error.is_execution_unavailable() && error.is_prover_registry_unreadable());
        assert!(error.to_string().contains("restart this node"), "{error}");
        let wrapped = QuilError::ExecutionUnavailable(format!("frame 7: {error}"));
        assert!(wrapped.is_prover_registry_unreadable());
        for other in [
            QuilError::missing_global_record("storage beacon", 7),
            QuilError::InvalidArgument(error.to_string()),
        ] {
            assert!(!other.is_prover_registry_unreadable(), "{other}");
        }
    }

    #[test]
    fn a_missing_global_record_names_its_frame() {
        let error = QuilError::missing_global_record("storage beacon", 861_840);
        assert!(error.is_execution_unavailable());
        assert_eq!(error.missing_global_record_frame(), Some(861_840));
        let wrapped = QuilError::ExecutionUnavailable(format!("frame 7: {error}"));
        assert_eq!(wrapped.missing_global_record_frame(), Some(861_840));
        for other in [
            QuilError::ExecutionUnavailable("backend stopped".into()),
            QuilError::ExecutionUnavailable("anchored global frame x unavailable".into()),
            QuilError::InvalidArgument("anchored global frame 5 unavailable".into()),
        ] {
            assert_eq!(other.missing_global_record_frame(), None);
        }
    }
}
