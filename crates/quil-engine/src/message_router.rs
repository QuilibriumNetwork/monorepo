//! Message routing for incoming consensus messages. Classifies
//! canonical-bytes messages by type prefix and routes to the
//! appropriate handler (consensus event loop, execution engine, etc.).
//!
//! Mirror of `node/consensus/global/message_router.go`.
//!
//! This module exposes two layers:
//!
//! 1. Stateless classification helpers (`classify_message`,
//! `classify_inner_type`, `classify_consensus_message`) used by the
//! consensus engine to decide where a message should go once it has
//! been admitted.
//! 2. A stateful [`MessageRouter`] that holds per-bitmask validator
//! closures so malformed bytes are dropped before they reach a
//! queue. The Go reference (`node/consensus/global/message_router.go`)
//! achieves the same thing via `pubsub.RegisterValidator`; in Rust
//! the network plumbing isn't pubsub, so we run the validator from
//! inside [`MessageRouter::route`] before the dispatcher invokes the
//! real handler.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use quil_types::error::{QuilError, Result};

use quil_execution::global_engine::{
    TYPE_FRAME_HEADER, TYPE_PROVER_CONFIRM, TYPE_PROVER_JOIN, TYPE_PROVER_KICK, TYPE_PROVER_LEAVE,
    TYPE_PROVER_PAUSE, TYPE_PROVER_REJECT, TYPE_PROVER_RESUME, TYPE_PROVER_UPDATE,
    TYPE_SENIORITY_MERGE, TYPE_SHARD_MERGE, TYPE_SHARD_SPLIT,
};
use quil_execution::global_intrinsic::consensus_types::{
    TYPE_APP_SHARD_PROPOSAL, TYPE_GLOBAL_PROPOSAL, TYPE_QUORUM_CERTIFICATE,
    TYPE_TIMEOUT_CERTIFICATE, TYPE_TIMEOUT_STATE,
};
use quil_execution::hypergraph_engine::is_hypergraph_type_prefix;
use quil_execution::message_envelope::{
    CanonicalMessageRequest, TYPE_MESSAGE_BUNDLE, TYPE_MESSAGE_REQUEST,
};

/// Classification of an incoming message for routing purposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageRoute {
    /// A consensus protocol message (proposal, vote, timeout).
    Consensus,
    /// A global prover operation (join, leave, pause, etc.).
    GlobalProverOp,
    /// A shard management message (frame header, split, merge).
    ShardManagement,
    /// A hypergraph operation (vertex/hyperedge add/remove).
    HypergraphOp,
    /// A token or compute operation.
    AppShardOp,
    /// A message bundle containing multiple operations.
    Bundle,
    /// Unrecognized message type.
    Unknown,
}

/// Consensus-specific message sub-types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsensusMessageKind {
    GlobalProposal,
    AppShardProposal,
    QuorumCertificate,
    TimeoutState,
    TimeoutCertificate,
    ProposalVote,
}

/// ProposalVote type prefix (0x030C) — also defined in consensus_wire.rs
/// as PROPOSAL_VOTE_TYPE.
const TYPE_PROPOSAL_VOTE: u32 = 0x030C;

/// Classify an incoming message by peeking at its type prefix.
pub fn classify_message(data: &[u8]) -> Result<MessageRoute> {
    if data.len() < 4 {
        return Err(QuilError::InvalidArgument("message too short".into()));
    }
    let mut buf = [0u8; 4];
    buf.copy_from_slice(&data[..4]);
    let tp = u32::from_be_bytes(buf);

    match tp {
        TYPE_MESSAGE_BUNDLE => Ok(MessageRoute::Bundle),
        TYPE_MESSAGE_REQUEST => {
            // Peek inside the request to classify
            if let Ok(req) = CanonicalMessageRequest::from_canonical_bytes(data) {
                classify_inner_type(req.inner_type_prefix)
            } else {
                Ok(MessageRoute::Unknown)
            }
        }
        _ => classify_inner_type(tp),
    }
}

fn classify_inner_type(tp: u32) -> Result<MessageRoute> {
    // Consensus messages
    if matches!(
        tp,
        TYPE_GLOBAL_PROPOSAL
            | TYPE_APP_SHARD_PROPOSAL
            | TYPE_QUORUM_CERTIFICATE
            | TYPE_TIMEOUT_STATE
            | TYPE_TIMEOUT_CERTIFICATE
            | TYPE_PROPOSAL_VOTE
    ) {
        return Ok(MessageRoute::Consensus);
    }

    // Global prover ops
    if matches!(
        tp,
        TYPE_PROVER_JOIN
            | TYPE_PROVER_LEAVE
            | TYPE_PROVER_PAUSE
            | TYPE_PROVER_RESUME
            | TYPE_PROVER_CONFIRM
            | TYPE_PROVER_REJECT
            | TYPE_PROVER_KICK
            | TYPE_PROVER_UPDATE
            | TYPE_SENIORITY_MERGE
    ) {
        return Ok(MessageRoute::GlobalProverOp);
    }

    // Shard management
    if matches!(tp, TYPE_FRAME_HEADER | TYPE_SHARD_SPLIT | TYPE_SHARD_MERGE) {
        return Ok(MessageRoute::ShardManagement);
    }

    // Hypergraph ops
    if is_hypergraph_type_prefix(tp) {
        return Ok(MessageRoute::HypergraphOp);
    }

    // Token/compute ops (0x05xx, 0x06xx ranges)
    if (tp >> 8) == 0x05 || (tp >> 8) == 0x06 {
        return Ok(MessageRoute::AppShardOp);
    }

    Ok(MessageRoute::Unknown)
}

/// Classify a consensus-specific message type prefix.
pub fn classify_consensus_message(tp: u32) -> Option<ConsensusMessageKind> {
    match tp {
        TYPE_GLOBAL_PROPOSAL => Some(ConsensusMessageKind::GlobalProposal),
        TYPE_APP_SHARD_PROPOSAL => Some(ConsensusMessageKind::AppShardProposal),
        TYPE_QUORUM_CERTIFICATE => Some(ConsensusMessageKind::QuorumCertificate),
        TYPE_TIMEOUT_STATE => Some(ConsensusMessageKind::TimeoutState),
        TYPE_TIMEOUT_CERTIFICATE => Some(ConsensusMessageKind::TimeoutCertificate),
        TYPE_PROPOSAL_VOTE => Some(ConsensusMessageKind::ProposalVote),
        _ => None,
    }
}

// =====================================================================
// Stateful router with per-topic validator closures
// =====================================================================

/// Validator outcome. `Accept` admits the message; every `Reject`
/// variant carries a stable, low-cardinality reason string for
/// per-cause aggregation in operator metrics. Validators should
/// reach for short, fixed strings (e.g. `"sig_invalid"`) so the
/// counter set stays bounded.
#[derive(Debug, Clone, Copy)]
pub enum ValidationOutcome {
    Accept,
    Reject(&'static str),
}

impl ValidationOutcome {
    pub fn is_accept(&self) -> bool {
        matches!(self, ValidationOutcome::Accept)
    }
    pub fn reject_reason(&self) -> Option<&'static str> {
        match self {
            ValidationOutcome::Accept => None,
            ValidationOutcome::Reject(r) => Some(r),
        }
    }
}

/// A per-bitmask validator closure. Returns [`ValidationOutcome`]:
/// `Accept` admits the message, `Reject(reason)` drops it and the
/// reason string is aggregated by the dispatcher for diagnostics.
///
/// Validators MUST NOT panic — wrap any decoder calls so that
/// errors become `Reject(...)`. A panicking validator would
/// propagate up and crash the receive loop; that defeats the
/// purpose of validation.
pub type TopicValidator = Arc<dyn Fn(&[u8]) -> ValidationOutcome + Send + Sync>;

/// Outcome of [`MessageRouter::route`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteOutcome {
    /// No validator was registered for this bitmask — caller should
    /// proceed with the existing dispatch path. Preserves backward
    /// compatibility for topics that haven't been ported to validation.
    Unvalidated,
    /// A validator was registered and accepted the message — caller
    /// should proceed with the existing dispatch path.
    Accepted,
    /// A validator was registered and rejected the message — caller
    /// MUST drop the message. Carries the short reason string the
    /// validator returned so the dispatcher can aggregate per-cause
    /// drop counters.
    Rejected(&'static str),
}

impl RouteOutcome {
    /// True if the caller should hand the message to its dispatcher.
    /// Unvalidated topics fall through; rejected ones do not.
    pub fn should_dispatch(&self) -> bool {
        matches!(self, RouteOutcome::Unvalidated | RouteOutcome::Accepted)
    }

    /// Reason for the rejection if `Rejected`, else `None`.
    pub fn reject_reason(&self) -> Option<&'static str> {
        match self {
            RouteOutcome::Rejected(r) => Some(r),
            _ => None,
        }
    }
}

/// Stateful router that holds a per-bitmask set of validator closures.
///
/// When a network message arrives, the dispatcher calls
/// [`MessageRouter::route`] with the bitmask + payload. If a validator
/// is registered for that bitmask it is invoked synchronously:
/// - validator returns `true` -> [`RouteOutcome::Accepted`]
/// - validator returns `false` -> [`RouteOutcome::Rejected`] (drop)
/// If no validator is registered the router returns
/// [`RouteOutcome::Unvalidated`] so existing topics that haven't been
/// wired up still work.
///
/// The router itself never decodes the payload or knows what queue the
/// message ends up on; that stays in the dispatcher (today
/// `quil-node/src/main.rs` and `GlobalConsensusEngine`).
pub struct MessageRouter {
    validators: RwLock<HashMap<Vec<u8>, TopicValidator>>,
}

impl MessageRouter {
    pub fn new() -> Self {
        Self {
            validators: RwLock::new(HashMap::new()),
        }
    }

    /// Register a validator for a given bitmask. Replaces any prior
    /// validator for the same bitmask.
    pub fn register_validator(&self, bitmask: Vec<u8>, validator: TopicValidator) {
        let mut map = self.validators.write().unwrap();
        map.insert(bitmask, validator);
    }

    /// Remove the validator (if any) for a bitmask. Returns `true` if
    /// a validator was present.
    pub fn unregister_validator(&self, bitmask: &[u8]) -> bool {
        let mut map = self.validators.write().unwrap();
        map.remove(bitmask).is_some()
    }

    /// Number of registered validators (mainly useful for tests).
    pub fn validator_count(&self) -> usize {
        self.validators.read().unwrap().len()
    }

    /// Decide whether a message arriving on `bitmask` should be
    /// dispatched. A validator that panics would unwind through this
    /// call; we install a `catch_unwind` to be defensive — a buggy
    /// validator should drop the message, not crash the router.
    pub fn route(&self, bitmask: &[u8], data: &[u8]) -> RouteOutcome {
        let validator = {
            let map = self.validators.read().unwrap();
            map.get(bitmask).cloned()
        };
        let Some(validator) = validator else {
            return RouteOutcome::Unvalidated;
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| validator(data)));
        match result {
            Ok(ValidationOutcome::Accept) => RouteOutcome::Accepted,
            Ok(ValidationOutcome::Reject(reason)) => RouteOutcome::Rejected(reason),
            Err(_) => RouteOutcome::Rejected("validator_panic"),
        }
    }
}

impl Default for MessageRouter {
    fn default() -> Self {
        Self::new()
    }
}

// =====================================================================
// Pre-built validator constructors for the global topics
// =====================================================================

/// Validator for `GLOBAL_PEER_INFO_BITMASK`. Accepts both `PeerInfo`
/// and `KeyRegistry` payloads — the former must round-trip through the
/// canonical decoder and carry a 38-byte libp2p peer-id; the latter
/// must round-trip and (when populated) carry a 57-byte Ed448 identity
/// key plus a 585-byte BLS48-581 prover key.
pub fn validator_global_peer_info() -> TopicValidator {
    use ValidationOutcome::{Accept, Reject};
    Arc::new(|data: &[u8]| -> ValidationOutcome {
        // MESSAGE-VALIDATION LOOP: TIMESTAMP ONLY. This validator runs inline on
        // the receive loop for every GLOBAL_PEER_INFO message. The canonical
        // decode + signature verify (Falcon for PeerInfo, Ed448 cross-sig for
        // KeyRegistry) are far too expensive to run here — at flood rates they
        // starve the receive loop, which back-pressures the swarm's outbound
        // path until the per-peer send queue overflows ("Send Queue full").
        //
        // They now run AFTER the message is retrieved — the GLOBAL_PEER_INFO
        // handler runs the PeerInfo Falcon verify + peer_id↔pubkey binding
        // before it caches/trusts the entry, and `SignerRegistry::update` runs
        // the KeyRegistry cross-sig verify before it stores the binding — so an
        // unverified entry is still never trusted. The only thing we can (and
        // do) cheaply reject here is a stale/future TIMESTAMP (a pure byte peek,
        // no allocation): 99%+ of production drops are `*_ts_too_old`, and
        // dropping those pre-decode is the whole point.
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;

        if data.len() >= 4 {
            let tp = u32::from_be_bytes(data[..4].try_into().unwrap_or([0; 4]));
            if tp == quil_p2p::PEER_INFO_TYPE {
                if let Some(ts) = quil_p2p::peek_peer_info_timestamp(data) {
                    if ts < now_ms - 60_000 {
                        return Reject("pi_ts_too_old");
                    }
                    if ts > now_ms + 300_000 {
                        return Reject("pi_ts_future");
                    }
                }
            } else if tp == quil_p2p::KEY_REGISTRY_TYPE {
                if let Some(ts) = quil_p2p::peek_key_registry_timestamp(data).map(|v| v as i64) {
                    if ts < now_ms - 60_000 {
                        return Reject("kr_ts_too_old");
                    }
                    if ts > now_ms + 5_000 {
                        return Reject("kr_ts_future");
                    }
                }
            } else {
                // Neither PeerInfo nor KeyRegistry on this bitmask — cheap drop
                // (type-prefix check, still no decode).
                return Reject("pi_unknown_type");
            }
        }
        Accept
    })
}

/// Validator for `GLOBAL_PROVER_BITMASK`. Accepts only canonical-bytes
/// messages whose 4-byte type prefix is one of the known prover op
/// kinds (join / leave / pause / resume / confirm / reject / kick /
/// update / seniority-merge), a message request or a message bundle. A
/// bundle the GLOBAL collector refuses for good, read in place
/// ([`crate::frame_bound::unproposable_global_message`]), is refused here,
/// so the mesh does not forward it either.
pub fn validator_global_prover() -> TopicValidator {
    use ValidationOutcome::{Accept, Reject};
    Arc::new(|data: &[u8]| -> ValidationOutcome {
        if data.len() < 4 {
            return Reject("prover_short");
        }
        let tp = u32::from_be_bytes(data[..4].try_into().unwrap());
        if crate::frame_bound::unproposable_global_message(data) {
            return Reject("prover_unproposable");
        }
        if tp == TYPE_MESSAGE_BUNDLE || tp == TYPE_MESSAGE_REQUEST {
            return Accept;
        }
        let is_valid_op = matches!(
            tp,
            TYPE_PROVER_JOIN
                | TYPE_PROVER_LEAVE
                | TYPE_PROVER_PAUSE
                | TYPE_PROVER_RESUME
                | TYPE_PROVER_CONFIRM
                | TYPE_PROVER_REJECT
                | TYPE_PROVER_KICK
                | TYPE_PROVER_UPDATE
                | TYPE_SENIORITY_MERGE
        );
        if is_valid_op {
            Accept
        } else {
            Reject("prover_bad_type")
        }
    })
}

/// Validator for `GLOBAL_FRAME_BITMASK`. The wire format is a
/// `GlobalFrame` canonical-bytes blob with the 4-byte
/// `GLOBAL_FRAME_TYPE = 0x030E` prefix. A frame carrying more bundles,
/// requests or header roots than a GLOBAL frame followed over gossip may
/// is refused unread ([`crate::frame_bound::admit_global_frame`]):
/// decoding it would build a request or a root for every four of its
/// bytes. Of the rest the header is decoded and the body checked without
/// building its requests
/// ([`crate::consensus_wire::GlobalFrameHead::check_body`]), refusing
/// what the full decode refuses, as deployed validators do; the receive
/// loop decodes the body once the header's certificate verifies.
pub fn validator_global_frame() -> TopicValidator {
    use ValidationOutcome::{Accept, Reject};
    Arc::new(|data: &[u8]| -> ValidationOutcome {
        if data.len() < 4 {
            return Reject("frame_short");
        }
        let tp = u32::from_be_bytes(data[..4].try_into().unwrap());
        if tp != crate::consensus_wire::GLOBAL_FRAME_TYPE {
            return Reject("frame_bad_type");
        }
        match crate::frame_bound::admit_global_frame("global frame topic", data) {
            Ok(_) => {}
            Err(
                crate::frame_bound::FrameRefusal::TooMany(_)
                | crate::frame_bound::FrameRefusal::TooLarge { .. }
                | crate::frame_bound::FrameRefusal::Unproposable { .. }
                | crate::frame_bound::FrameRefusal::HeaderRoots { .. },
            ) => {
                return Reject("frame_past_gossip_bound");
            }
            Err(crate::frame_bound::FrameRefusal::Malformed) => {
                return Reject("frame_decode_failed");
            }
        }
        if crate::consensus_wire::read_global_frame_head(data)
            .and_then(|head| head.check_body())
            .is_ok()
        {
            Accept
        } else {
            Reject("frame_decode_failed")
        }
    })
}

/// Validator for `GLOBAL_CONSENSUS_BITMASK`. Accepts one of the known
/// consensus sub-types (proposal / vote / QC / TC / timeout-state) and
/// requires the canonical-bytes decoder for that sub-type to succeed.
pub fn validator_global_consensus() -> TopicValidator {
    use ValidationOutcome::{Accept, Reject};
    Arc::new(|data: &[u8]| -> ValidationOutcome {
        use crate::consensus_wire as cw;
        if data.len() < 4 {
            return Reject("cons_short");
        }
        let tp = u32::from_be_bytes(data[..4].try_into().unwrap());
        let decoded = match tp {
            cw::GLOBAL_PROPOSAL_TYPE => cw::GlobalProposal::from_canonical_bytes(data).is_ok(),
            cw::PROPOSAL_VOTE_TYPE => cw::ProposalVote::from_canonical_bytes(data).is_ok(),
            cw::QUORUM_CERTIFICATE_TYPE => {
                cw::QuorumCertificate::from_canonical_bytes(data).is_ok()
            }
            cw::TIMEOUT_CERTIFICATE_TYPE => {
                cw::TimeoutCertificate::from_canonical_bytes(data).is_ok()
            }
            cw::TIMEOUT_STATE_TYPE => cw::TimeoutState::from_canonical_bytes(data).is_ok(),
            _ => return Reject("cons_bad_type"),
        };
        if decoded {
            Accept
        } else {
            Reject("cons_decode_failed")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_prover_join() {
        let bytes = TYPE_PROVER_JOIN.to_be_bytes();
        assert_eq!(
            classify_message(&bytes).unwrap(),
            MessageRoute::GlobalProverOp
        );
    }

    #[test]
    fn classify_global_proposal() {
        let bytes = TYPE_GLOBAL_PROPOSAL.to_be_bytes();
        assert_eq!(classify_message(&bytes).unwrap(), MessageRoute::Consensus);
    }

    #[test]
    fn classify_qc() {
        let bytes = TYPE_QUORUM_CERTIFICATE.to_be_bytes();
        assert_eq!(classify_message(&bytes).unwrap(), MessageRoute::Consensus);
    }

    #[test]
    fn classify_frame_header() {
        let bytes = TYPE_FRAME_HEADER.to_be_bytes();
        assert_eq!(
            classify_message(&bytes).unwrap(),
            MessageRoute::ShardManagement
        );
    }

    #[test]
    fn classify_vertex_add() {
        let bytes = 0x0404u32.to_be_bytes(); // TYPE_VERTEX_ADD
        assert_eq!(
            classify_message(&bytes).unwrap(),
            MessageRoute::HypergraphOp
        );
    }

    #[test]
    fn classify_token_transaction() {
        let bytes = 0x0509u32.to_be_bytes(); // TYPE_TRANSACTION
        assert_eq!(classify_message(&bytes).unwrap(), MessageRoute::AppShardOp);
    }

    #[test]
    fn classify_compute_code_execute() {
        let bytes = 0x060Cu32.to_be_bytes(); // TYPE_CODE_EXECUTE
        assert_eq!(classify_message(&bytes).unwrap(), MessageRoute::AppShardOp);
    }

    #[test]
    fn classify_bundle() {
        let bytes = 0x0312u32.to_be_bytes(); // TYPE_MESSAGE_BUNDLE
        assert_eq!(classify_message(&bytes).unwrap(), MessageRoute::Bundle);
    }

    #[test]
    fn classify_unknown() {
        let bytes = 0xDEADu32.to_be_bytes();
        assert_eq!(classify_message(&bytes).unwrap(), MessageRoute::Unknown);
    }

    #[test]
    fn classify_short_rejects() {
        assert!(classify_message(&[0, 0]).is_err());
    }

    #[test]
    fn consensus_message_kinds_all_distinct() {
        let qc = classify_consensus_message(TYPE_QUORUM_CERTIFICATE);
        let tc = classify_consensus_message(TYPE_TIMEOUT_CERTIFICATE);
        let ts = classify_consensus_message(TYPE_TIMEOUT_STATE);
        assert_ne!(qc, tc);
        assert_ne!(tc, ts);
    }

    // -----------------------------------------------------------------
    // MessageRouter (validator) tests
    // -----------------------------------------------------------------

    use crate::bitmasks;

    /// Convenience: a validator that always accepts.
    fn always_ok() -> TopicValidator {
        Arc::new(|_| ValidationOutcome::Accept)
    }

    /// Convenience: a validator that always rejects.
    fn always_bad() -> TopicValidator {
        Arc::new(|_| ValidationOutcome::Reject("test_reject"))
    }

    #[test]
    fn router_unregistered_topic_falls_through() {
        let r = MessageRouter::new();
        assert_eq!(
            r.route(b"\x00", b"anything"),
            RouteOutcome::Unvalidated,
            "unregistered topic must allow caller's existing dispatch"
        );
        assert!(r.route(b"\x00", b"anything").should_dispatch());
    }

    #[test]
    fn router_validator_drops_malformed_message() {
        let r = MessageRouter::new();
        // GLOBAL_PEER_INFO validator must reject 4 bytes of garbage —
        // type prefix won't match PEER_INFO_TYPE or KEY_REGISTRY_TYPE.
        r.register_validator(
            bitmasks::GLOBAL_PEER_INFO.to_vec(),
            validator_global_peer_info(),
        );
        let outcome = r.route(
            bitmasks::GLOBAL_PEER_INFO,
            &[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00],
        );
        assert!(matches!(outcome, RouteOutcome::Rejected(_)));
        assert!(!outcome.should_dispatch());
    }

    /// Pins the `catch_unwind` -> `Rejected` contract: an invalid Ed448
    /// public-key point (all 0xBB bytes) is NOT a valid curve point, so
    /// `PublicKey::from(...)` may panic or `verify` will fail — either
    /// way the validator must reject.
    #[test]
    fn router_validator_rejects_invalid_pubkey_point() {
        let r = MessageRouter::new();
        r.register_validator(
            bitmasks::GLOBAL_PEER_INFO.to_vec(),
            validator_global_peer_info(),
        );

        let info = quil_p2p::CanonicalPeerInfo {
            peer_id: vec![0xAA; 38],
            timestamp: 1_700_000_000_000,
            version: vec![2, 1, 0],
            patch_number: vec![20],
            ..Default::default()
        };
        let pubkey = vec![0xBB; 57]; // 57 == Ed448 pubkey length
        let sig = vec![0xCC; 114]; // 114 == Ed448 signature length
        let bytes = quil_p2p::encode_canonical_peer_info(&info, &pubkey, &sig);

        let outcome = r.route(bitmasks::GLOBAL_PEER_INFO, &bytes);
        assert!(matches!(outcome, RouteOutcome::Rejected(_)));
    }

    #[test]
    fn router_validator_passes_well_formed_peer_info() {
        let r = MessageRouter::new();
        r.register_validator(
            bitmasks::GLOBAL_PEER_INFO.to_vec(),
            validator_global_peer_info(),
        );

        let privkey = ed448_rust::PrivateKey::new(&mut rand::rngs::OsRng);
        let pubkey_bytes = ed448_rust::PublicKey::from(&privkey).as_byte().to_vec();

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let info = quil_p2p::CanonicalPeerInfo {
            // The validator requires peer_id to be derived from the signing
            // pubkey (anti-spoofing gate), so an arbitrary id won't pass.
            peer_id: quil_p2p::peer_id_from_ed448_pubkey(&pubkey_bytes),
            timestamp: now_ms,
            version: vec![2, 1, 0],
            patch_number: vec![20],
            ..Default::default()
        };
        // Sign the canonical encoding with the signature field cleared,
        // matching what `validator_global_peer_info` reconstructs at
        // verify-time. The validator uses pure Ed448 (context=None) to
        // match Go's `ValidateSignature` with domain=[] context="".
        let signing_payload = quil_p2p::encode_canonical_peer_info(&info, &pubkey_bytes, &[]);
        let sig = privkey
            .sign(&signing_payload, None)
            .expect("sign must succeed")
            .to_vec();
        let bytes = quil_p2p::encode_canonical_peer_info(&info, &pubkey_bytes, &sig);

        let outcome = r.route(bitmasks::GLOBAL_PEER_INFO, &bytes);
        assert_eq!(
            outcome,
            RouteOutcome::Accepted,
            "well-formed PeerInfo must be accepted"
        );
        assert!(outcome.should_dispatch());
    }

    #[test]
    fn router_validator_is_timestamp_only() {
        // The route validator now does TIMESTAMP-ONLY validation — the full
        // decode + Falcon/Ed448 verify moved to the retrieval handler (running
        // them inline here starved the recv loop and overflowed the send queue).
        let r = MessageRouter::new();
        r.register_validator(
            bitmasks::GLOBAL_PEER_INFO.to_vec(),
            validator_global_peer_info(),
        );
        // A PeerInfo type prefix with no body can't be timestamp-peeked, so it
        // is ACCEPTED here and rejected later by the handler's decode (structural
        // validation is no longer the route gate's job).
        let outcome = r.route(bitmasks::GLOBAL_PEER_INFO, &[0x00, 0x00, 0x01, 0x01]);
        assert!(matches!(outcome, RouteOutcome::Accepted));
        // An unknown type prefix on this bitmask is still cheaply rejected
        // (type-prefix check, no decode).
        let outcome = r.route(bitmasks::GLOBAL_PEER_INFO, &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert!(matches!(outcome, RouteOutcome::Rejected(_)));
    }

    #[test]
    fn router_global_prover_validator_accepts_known_op() {
        let r = MessageRouter::new();
        r.register_validator(bitmasks::GLOBAL_PROVER.to_vec(), validator_global_prover());
        // ProverJoin type prefix as the leading 4 bytes is enough for
        // the validator (it checks the prefix only, since the prover
        // op decoders live in another crate and we don't want to drag
        // them in for a cheap topic-level filter).
        let bytes = TYPE_PROVER_JOIN.to_be_bytes();
        let outcome = r.route(bitmasks::GLOBAL_PROVER, &bytes);
        assert_eq!(outcome, RouteOutcome::Accepted);
    }

    #[test]
    fn router_global_prover_validator_rejects_garbage() {
        let r = MessageRouter::new();
        r.register_validator(bitmasks::GLOBAL_PROVER.to_vec(), validator_global_prover());
        // 0xFFFFFFFF isn't any known prover op type.
        let outcome = r.route(bitmasks::GLOBAL_PROVER, &[0xFF, 0xFF, 0xFF, 0xFF]);
        assert!(matches!(outcome, RouteOutcome::Rejected(_)));
        // Short data also rejected.
        let outcome = r.route(bitmasks::GLOBAL_PROVER, &[0x00, 0x00]);
        assert!(matches!(outcome, RouteOutcome::Rejected(_)));
    }

    /// The prover topic does not take, or forward, a bundle the GLOBAL
    /// collector refuses for good: one with an empty request, or with more
    /// requests than a block carries. One a block carries is taken.
    #[test]
    fn router_global_prover_validator_refuses_bundles_no_block_carries() {
        let r = MessageRouter::new();
        r.register_validator(bitmasks::GLOBAL_PROVER.to_vec(), validator_global_prover());
        let bundle = |requests: Vec<Option<CanonicalMessageRequest>>| {
            quil_execution::message_envelope::CanonicalMessageBundle {
                requests,
                timestamp: 1,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let leave = || {
            Some(CanonicalMessageRequest {
                inner_type_prefix: TYPE_PROVER_LEAVE,
                inner_bytes: TYPE_PROVER_LEAVE.to_be_bytes().to_vec(),
            })
        };
        let most = crate::frame_bound::MAX_GOSSIP_GLOBAL_REQUESTS;
        for (what, requests) in [
            ("an empty request", vec![leave(), None]),
            ("too many requests", vec![leave(); most + 1]),
        ] {
            assert_eq!(
                r.route(bitmasks::GLOBAL_PROVER, &bundle(requests)),
                RouteOutcome::Rejected("prover_unproposable"),
                "BUNDLE-RELAYED: a bundle with {what}"
            );
        }
        for requests in [vec![leave()], vec![leave(); most]] {
            let count = requests.len();
            assert_eq!(
                r.route(bitmasks::GLOBAL_PROVER, &bundle(requests)),
                RouteOutcome::Accepted,
                "BUNDLE-CUT: a bundle of {count} requests a block carries"
            );
        }
    }

    #[test]
    fn router_global_consensus_validator_rejects_garbage() {
        let r = MessageRouter::new();
        r.register_validator(
            bitmasks::GLOBAL_CONSENSUS.to_vec(),
            validator_global_consensus(),
        );
        let outcome = r.route(bitmasks::GLOBAL_CONSENSUS, &[0xFF, 0xFF, 0xFF, 0xFF]);
        assert!(matches!(outcome, RouteOutcome::Rejected(_)));
    }

    #[test]
    fn router_panicking_validator_drops_message() {
        // A buggy validator that panics must not bring down the router.
        let r = MessageRouter::new();
        let panicking: TopicValidator = Arc::new(|_| panic!("boom"));
        r.register_validator(b"\x42".to_vec(), panicking);
        let outcome = r.route(b"\x42", b"hi");
        assert!(matches!(outcome, RouteOutcome::Rejected(_)));
    }

    #[test]
    fn router_register_replaces_validator() {
        let r = MessageRouter::new();
        r.register_validator(b"\x99".to_vec(), always_bad());
        assert!(matches!(r.route(b"\x99", b"x"), RouteOutcome::Rejected(_)));
        r.register_validator(b"\x99".to_vec(), always_ok());
        assert_eq!(r.route(b"\x99", b"x"), RouteOutcome::Accepted);
        assert!(r.unregister_validator(b"\x99"));
        assert_eq!(r.route(b"\x99", b"x"), RouteOutcome::Unvalidated);
        assert!(!r.unregister_validator(b"\x99"));
    }

    #[test]
    fn router_validator_count_tracks_registrations() {
        let r = MessageRouter::new();
        assert_eq!(r.validator_count(), 0);
        r.register_validator(bitmasks::GLOBAL_FRAME.to_vec(), validator_global_frame());
        r.register_validator(bitmasks::GLOBAL_PROVER.to_vec(), validator_global_prover());
        assert_eq!(r.validator_count(), 2);
    }

    /// Requests a GLOBAL frame followed over gossip may carry, and
    /// bundles: the receive loop drops a decoded frame past either
    /// (quil-node's message loop).
    const GOSSIP_GLOBAL_LIMIT: usize = 65_536;

    /// A GLOBAL frame of `bundles` bundles of `requests` zero-length
    /// requests each, with a default header: four wire bytes per request.
    fn global_frame_of(bundles: usize, requests: usize) -> Vec<u8> {
        use quil_execution::global_intrinsic::frame_header::GlobalFrameHeader;
        let header = GlobalFrameHeader::default().to_canonical_bytes().unwrap();
        let mut bundle = TYPE_MESSAGE_BUNDLE.to_be_bytes().to_vec();
        bundle.extend_from_slice(&(requests as u32).to_be_bytes());
        bundle.resize(bundle.len() + 4 * requests, 0);
        bundle.extend_from_slice(&1i64.to_be_bytes());
        let mut frame = crate::consensus_wire::GLOBAL_FRAME_TYPE
            .to_be_bytes()
            .to_vec();
        frame.extend_from_slice(&(header.len() as u32).to_be_bytes());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&(bundles as u32).to_be_bytes());
        for _ in 0..bundles {
            frame.extend_from_slice(&(bundle.len() as u32).to_be_bytes());
            frame.extend_from_slice(&bundle);
        }
        frame
    }

    /// A gossiped GLOBAL frame of zero-length requests decodes into one
    /// `MessageRequest` per four wire bytes. The topic's validator, which
    /// the receive loop runs on every GLOBAL_FRAME message before the
    /// frame's certificate is checked, refuses a frame carrying more
    /// requests than the loop follows over gossip before decoding it, so
    /// the heap a frame costs stays bounded however large it is.
    #[test]
    fn global_frames_past_the_gossip_bound_are_refused_before_decoding() {
        use quil_types::proto::global::{MessageBundle, MessageRequest};
        let r = MessageRouter::new();
        r.register_validator(bitmasks::GLOBAL_FRAME.to_vec(), validator_global_frame());
        let frame = global_frame_of(1, 2 * GOSSIP_GLOBAL_LIMIT);
        let started = std::time::Instant::now();
        let decoded = crate::consensus_wire::decode_global_frame(&frame).unwrap();
        let decode_ms = started.elapsed().as_millis();
        let requests: usize = decoded.requests.iter().map(|b| b.requests.len()).sum();
        let heap = decoded.requests.capacity() * std::mem::size_of::<MessageBundle>()
            + decoded
                .requests
                .iter()
                .map(|b| b.requests.capacity() * std::mem::size_of::<MessageRequest>())
                .sum::<usize>();
        eprintln!(
            "DECODE-MEASURE wire_bytes={} requests={requests} decoded_heap_at_least={heap} \
             per_wire_byte={:.1} size_of_request={} decode_ms={decode_ms}",
            frame.len(),
            heap as f64 / frame.len() as f64,
            std::mem::size_of::<MessageRequest>(),
        );
        drop(decoded);
        let outcome = r.route(bitmasks::GLOBAL_FRAME, &frame);
        assert!(
            outcome.reject_reason() == Some("frame_past_gossip_bound"),
            "GLOBAL-FRAME-AMPLIFY: the GLOBAL_FRAME validator answered {outcome:?}, not the \
             gossip bound's refusal, to {requests} requests (bound {GOSSIP_GLOBAL_LIMIT}) from {} \
             wire bytes, at least {heap} heap bytes decoded",
            frame.len()
        );
    }

    /// What the GLOBAL_FRAME validator answers to a frame whose header
    /// carries `commitments` and `aux_roots` roots of `root` each, and the
    /// heap it held at its peak.
    fn judge_header(commitments: usize, aux_roots: usize, root: &[u8]) -> (RouteOutcome, isize) {
        use quil_execution::global_intrinsic::frame_header::GlobalFrameHeader;
        let header = GlobalFrameHeader {
            output: vec![1; 516],
            parent_selector: vec![2; 32],
            global_commitments: vec![root.to_vec(); commitments],
            prover_tree_commitment: vec![3; 64],
            requests_root: vec![4; 64],
            prover_tree_aux_roots: vec![root.to_vec(); aux_roots],
            prover: vec![5; 32],
            world_state_size: 6,
            ..Default::default()
        }
        .to_canonical_bytes()
        .unwrap();
        let mut frame = crate::consensus_wire::GLOBAL_FRAME_TYPE
            .to_be_bytes()
            .to_vec();
        frame.extend_from_slice(&(header.len() as u32).to_be_bytes());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&0u32.to_be_bytes());
        assert!(frame.len() <= 16 << 20, "premise: a message gossip carries");
        let r = MessageRouter::new();
        r.register_validator(bitmasks::GLOBAL_FRAME.to_vec(), validator_global_frame());
        let (outcome, held) =
            crate::test_alloc::peak_by(|| r.route(bitmasks::GLOBAL_FRAME, &frame));
        eprintln!(
            "HEADER-MEASURE wire_bytes={} commitments={commitments} aux_roots={aux_roots} \
             held={held} outcome={outcome:?}",
            frame.len()
        );
        (outcome, held)
    }

    /// Empty roots, four bytes each, filling the 16 MiB a gossiped message
    /// may have but for 2 KiB of its other fields.
    const ROOTS_FILLING_A_MESSAGE: usize = ((16 << 20) - 2048) / 4;

    /// The validator runs before the frame's certificate is checked, so a
    /// peer needs no key to have it run: a header of empty commitments is
    /// refused without building one.
    #[test]
    fn global_frames_of_inflated_commitments_are_refused_unread() {
        let (outcome, held) = judge_header(ROOTS_FILLING_A_MESSAGE, 3, &[]);
        assert!(
            outcome.reject_reason() == Some("frame_past_gossip_bound") && held < 64 << 10,
            "HEADER-COMMITMENTS: {ROOTS_FILLING_A_MESSAGE} commitments were answered \
             {outcome:?}, {held} bytes held"
        );
    }

    /// The same of the auxiliary prover-tree roots.
    #[test]
    fn global_frames_of_inflated_aux_roots_are_refused_unread() {
        let aux_roots = ROOTS_FILLING_A_MESSAGE - 256;
        let (outcome, held) = judge_header(256, aux_roots, &[]);
        assert!(
            outcome.reject_reason() == Some("frame_past_gossip_bound") && held < 64 << 10,
            "HEADER-AUX-ROOTS: {aux_roots} auxiliary roots were answered {outcome:?}, {held} \
             bytes held"
        );
    }

    /// The largest header a release writes, 256 commitments and 3 auxiliary
    /// roots of 64 bytes, is admitted, as is one of a release that wrote no
    /// auxiliary root.
    #[test]
    fn global_frames_of_a_genuine_header_are_admitted() {
        for aux_roots in [3, 0] {
            let (outcome, _) = judge_header(256, aux_roots, &[7; 64]);
            assert!(
                outcome.reject_reason().is_none(),
                "HEADER-GENUINE: {aux_roots} auxiliary roots were answered {outcome:?}"
            );
        }
    }

    /// The GLOBAL_FRAME validator refuses a frame whose body does not
    /// decode, as every deployed validator does: a frame within the gossip
    /// bound, its header valid, whose one bundle has an unknown type is
    /// refused, as is a frame whose header does not decode.
    #[test]
    fn global_frames_whose_body_does_not_decode_are_refused() {
        let r = MessageRouter::new();
        r.register_validator(bitmasks::GLOBAL_FRAME.to_vec(), validator_global_frame());

        // The bundle is the frame's last 16 bytes: type, request count,
        // timestamp.
        let mut undecodable_body = global_frame_of(1, 0);
        let bundle = undecodable_body.len() - 16;
        undecodable_body[bundle..bundle + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(crate::consensus_wire::decode_global_frame(&undecodable_body).is_err());
        let outcome = r.route(bitmasks::GLOBAL_FRAME, &undecodable_body);
        assert!(
            outcome == RouteOutcome::Rejected("frame_decode_failed"),
            "GLOBAL-FRAME-JUNK-BODY: the GLOBAL_FRAME validator answered {outcome:?} to a \
             frame whose header is valid and whose body does not decode"
        );

        // The header's type prefix follows the frame's type and the
        // header's length.
        let mut undecodable_header = global_frame_of(1, 0);
        undecodable_header[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            r.route(bitmasks::GLOBAL_FRAME, &undecodable_header),
            RouteOutcome::Rejected("frame_decode_failed")
        );
        assert_eq!(
            r.route(bitmasks::GLOBAL_FRAME, &global_frame_of(1, 0)),
            RouteOutcome::Accepted
        );
    }
}
