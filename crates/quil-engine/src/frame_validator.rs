use std::sync::Arc;

use prost::Message;
use tracing::{debug, info, warn};

use quil_types::consensus::{
    AppFrameValidator, GlobalFrameValidator, ProverRegistry as ProverRegistryTrait,
};
use quil_types::crypto::{BlsConstructor, FrameProver};
use quil_types::error::{QuilError, Result};
use quil_types::proto::global::{AppShardFrame, GlobalFrame, GlobalFrameHeader};

use crate::off_runtime::checked;

#[cfg(test)]
#[path = "frame_validator_history_tests.rs"]
pub(crate) mod history_tests;

/// What precedes the store's error in the text of a check that a failed read
/// of this node's store ended, unlike a record it does not hold.
pub(crate) const STORE_READ_FAILED: &str = "store read failed: ";

/// `error` of a store read after [`STORE_READ_FAILED`], unless it only says
/// that the record is not held.
fn read_failure(error: &QuilError) -> Option<String> {
    (!matches!(error, QuilError::NotFound(_))).then(|| format!("{STORE_READ_FAILED}{error}"))
}

/// Whether the bundle `canonical` carries a delivery, which only the proposer
/// of a shard frame builds.
pub(crate) fn carries_delivery(canonical: &[u8]) -> bool {
    crate::frame_bound::bundle_deliveries(canonical) > 0
}

/// Judges the deliveries of bundles by the orphan records of one GLOBAL
/// state, for a voter ([`BlsAppFrameValidator::delivery_into_moved_block_now`])
/// and for the leader choosing what to propose, so the two agree on one node.
/// Reads GLOBAL state only for a bundle that carries a delivery.
pub(crate) struct MovedBlocks {
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    application: [u8; 32],
    state: Option<quil_execution::hypergraph_state::HypergraphState>,
}

impl MovedBlocks {
    /// For `address`, a shard's address or its application's. `None` when it
    /// is too short to name an application.
    pub(crate) fn new(crdt: Arc<quil_hypergraph::HypergraphCrdt>, address: &[u8]) -> Option<Self> {
        Some(Self {
            crdt,
            application: address.get(..32)?.try_into().ok()?,
            state: None,
        })
    }

    /// The moved block a delivery in the bundle `canonical` names, `None`
    /// when none does; `Err` when an orphan record cannot be read.
    pub(crate) fn named_by(&mut self, canonical: &[u8]) -> Result<Option<u64>> {
        use quil_execution::message_envelope::CanonicalMessageBundle;
        use quil_execution::token_intrinsic::{constants::TYPE_COIN_DELIVERY, global_commit};
        let Ok(bundle) = CanonicalMessageBundle::from_canonical_bytes(canonical) else {
            return Ok(None);
        };
        for request in bundle.requests.iter().flatten() {
            if request.inner_type_prefix != TYPE_COIN_DELIVERY {
                continue;
            }
            let state = self.state.get_or_insert_with(|| {
                quil_execution::hypergraph_state::HypergraphState::new(self.crdt.clone())
            });
            let moved = global_commit::moved_delivery_block(
                state,
                &self.application,
                &request.inner_bytes,
            )?;
            if moved.is_some() {
                return Ok(moved);
            }
        }
        Ok(None)
    }
}

/// Validates received global frames by verifying VDF proof and BLS signature.
pub struct GlobalFrameVerifier {
    frame_prover: Arc<dyn FrameProver>,
    bls_constructor: Option<Arc<dyn BlsConstructor>>,
    /// Fixed global committee (genesis archives' Falcon pubkeys). When set, a
    /// CW-finalized global frame carrying the simplex FINALIZATION cert (CWCT
    /// magic in the header sig field) is verified against it — defense-in-depth
    /// over the VDF, which is publicly computable. Empty ⇒ cert check skipped
    /// (legacy / callers that don't know the committee).
    ///
    /// It finalizes the frames of GLOBAL consensus epoch 0, those below
    /// [`quil_types::consensus::global_committee_succession_frame`].
    global_committee: Vec<Vec<u8>>,
    /// The committee that finalizes every later frame, in epoch 1. Empty when
    /// the network has no succession; a frame of epoch 1 is then refused.
    successor_committee: Vec<Vec<u8>>,
}

/// Whether `child` extends `parent` on one app shard: the same shard, the
/// next frame, a later rank, and `child.parent_selector` naming `parent`'s
/// output identity. The child's output binds its `parent_selector`, and the
/// parent's output binds its own fields, so a certified child authenticates a
/// parent that has no certificate of its own (Simplex finalizes a view's
/// ancestors with it).
pub fn app_frame_links_to_child(
    parent: &quil_types::proto::global::FrameHeader,
    child: &quil_types::proto::global::FrameHeader,
) -> bool {
    parent.address == child.address
        && parent.frame_number.checked_add(1) == Some(child.frame_number)
        && child.rank > parent.rank
        && quil_crypto::poseidon::hash_bytes_to_32(&parent.output)
            .is_ok_and(|identity| child.parent_selector == identity.as_slice())
}

/// Whether `frame` carries a certificate, checked or not.
pub(crate) fn has_certificate(frame: &AppShardFrame) -> bool {
    frame
        .header
        .as_ref()
        .and_then(|header| header.public_key_signature_bls48581.as_ref())
        .is_some_and(|signature| !signature.signature.is_empty())
}

/// `frame` without its body: what links the frame below it to the one above.
/// Without a certificate its header's copy of the storage attestation goes
/// too, which its output does not bind and no check of a linked frame reads.
pub(crate) fn without_body(frame: AppShardFrame) -> AppShardFrame {
    let certified = has_certificate(&frame);
    let mut header = frame.header;
    if let Some(header) = header.as_mut().filter(|_| !certified) {
        header.storage_attestation = Vec::new();
    }
    AppShardFrame {
        header,
        ..Default::default()
    }
}

/// What a run of linked frames keeps of `child`, one of them without a
/// certificate: [`without_body`], its encoded bytes added to `held`. None
/// past [`MAX_LINKED_HEADER_BYTES`], or without the four state roots a frame
/// has, so that memory follows the encoded bytes: an empty root takes twelve
/// times its encoding.
pub(crate) fn hold_linked(child: AppShardFrame, held: &mut usize) -> Option<AppShardFrame> {
    use prost::Message as _;
    let child = without_body(child);
    *held += child.encoded_len();
    let roots = child.header.as_ref().map_or(0, |h| h.state_roots.len());
    (roots == 4 && *held <= MAX_LINKED_HEADER_BYTES).then_some(child)
}

/// Certified descendants a replayed frame is authenticated through at most.
/// Of those below the certified one a replay holds the headers only
/// ([`without_body`]), at most [`MAX_LINKED_HEADER_BYTES`] of them.
pub(crate) const MAX_REPLAY_DESCENDANTS: usize = 32;
/// The largest header without a certificate that members vote on, encoded:
/// each checks the two relays and the accumulator report against its own,
/// which their encoders bound. The rest are hashes, roots and numbers.
const MAX_VOTED_HEADER_BYTES: usize = {
    use quil_execution::token_intrinsic::{settlement_record, shard_accumulator, spend_relay};
    let spends = spend_relay::RELAY_WINDOW_FRAMES as usize
        * (8 + 2 + spend_relay::MAX_ENTRIES_PER_FRAME * (2 + spend_relay::MAX_ENTRY_BYTES));
    let settlements = settlement_record::MAX_RELAY_ENTRIES * settlement_record::RELAY_ENTRY_BYTES;
    settlements + spends + shard_accumulator::MAX_REPORT_BYTES + 4096
};
/// Encoded bytes of headers without a certificate held above one frame at
/// most: a full run of the largest that members vote on. A lower total would
/// refuse a chain that nothing can replace, and the shard's replay would stop
/// there.
pub(crate) const MAX_LINKED_HEADER_BYTES: usize = MAX_REPLAY_DESCENDANTS * MAX_VOTED_HEADER_BYTES;
/// The largest application frame members can vote on: its leader sends it by
/// gossip, which carries no more.
pub(crate) const MAX_REPLAY_FRAME_BYTES: usize = quil_p2p::protocol::MAX_MESSAGE_SIZE;
/// Bytes an archive's ingest reads ahead of a shard's frames at once
/// (`archive_ingest`).
pub(crate) const MAX_REPLAY_CHAIN_BYTES: usize = 16 * 1024 * 1024;

/// Whether `frame` is one members can have voted on, by its size: at most
/// [`MAX_REPLAY_FRAME_BYTES`] without the certificate it gained since, which
/// takes no more than its decoder reads.
pub(crate) fn fits_replay(frame: &AppShardFrame) -> bool {
    use prost::encoding::encoded_len_varint;
    /// A field of `len` bytes whose key takes one byte.
    fn field(len: usize) -> usize {
        1 + encoded_len_varint(len as u64) + len
    }
    let encoded = frame.encoded_len();
    let certificate = frame.header.as_ref().and_then(|header| {
        let signature = header.public_key_signature_bls48581.as_ref()?;
        quil_cw_consensus::app_cert::unwrap_cert_from_header(&signature.signature)?;
        Some((header.encoded_len(), field(signature.encoded_len())))
    });
    let voted = match certificate {
        Some((_, bytes)) if bytes > field(quil_cw_consensus::handoff::MAX_RECORD_BYTES) => {
            return false
        }
        Some((header, bytes)) => encoded - field(header) + field(header - bytes),
        None => encoded,
    };
    voted <= MAX_REPLAY_FRAME_BYTES
}

/// Authenticate a missing frame through a bounded certified descendant chain.
/// The terminal callback must verify its historical committee certificate;
/// linked validation must bind the deterministic output of every frame below
/// it, and the body of `frame`. Those between may come without theirs
/// ([`without_body`]): each is checked when it is replayed itself.
pub(crate) fn validate_archive_replay_chain(
    frame: &AppShardFrame,
    descendants: &[AppShardFrame],
    certified: impl FnOnce(&AppShardFrame) -> Result<bool>,
    mut linked: impl FnMut(&AppShardFrame) -> Result<bool>,
) -> Result<()> {
    if descendants.is_empty()
        || descendants.len() > MAX_REPLAY_DESCENDANTS
        || !std::iter::once(frame).chain(descendants).all(fits_replay)
    {
        return Err(QuilError::InvalidArgument(
            "invalid archive replay chain bounds".into(),
        ));
    }
    let terminal = descendants.last().unwrap();
    if !certified(terminal)? {
        return Err(QuilError::InvalidSignature(
            "archive replay descendant certificate rejected".into(),
        ));
    }
    let mut child = terminal;
    for parent in descendants[..descendants.len() - 1]
        .iter()
        .rev()
        .chain(std::iter::once(frame))
    {
        if !parent
            .header
            .as_ref()
            .zip(child.header.as_ref())
            .is_some_and(|(parent, child)| app_frame_links_to_child(parent, child))
            || !linked(parent)?
        {
            return Err(QuilError::InvalidSignature(
                "archive replay ancestor chain rejected".into(),
            ));
        }
        child = parent;
    }
    Ok(())
}

/// Fetch the GLOBAL anchors [`validate_archive_replay_chain`] checks the
/// linked frames' outputs against, walking down from the certified
/// `descendants` terminal, which the caller has authenticated, while each
/// frame links to its child. Validation reads anchors from this node's clock
/// only, so a frame anchored in a hole of its GLOBAL chain was refused on
/// every retry. Anchors at or above the local GLOBAL head are left to
/// validation, which names both frames. Stops at the first fetch failure.
pub(crate) async fn prepare_archive_replay_anchors(
    validator: &BlsAppFrameValidator,
    frame: &AppShardFrame,
    descendants: &[AppShardFrame],
) -> Result<()> {
    let Some((mut child, linked)) = descendants.split_last() else {
        return Ok(());
    };
    if descendants.len() > MAX_REPLAY_DESCENDANTS {
        return Ok(());
    }
    for parent in linked.iter().rev().chain(std::iter::once(frame)) {
        if !parent
            .header
            .as_ref()
            .zip(child.header.as_ref())
            .is_some_and(|(parent, child)| app_frame_links_to_child(parent, child))
        {
            break;
        }
        if validator
            .missing_global_anchor(parent)
            .is_some_and(|(wanted, latest)| latest.is_some_and(|latest| wanted < latest))
        {
            validator.prepare_global_anchor(parent).await?;
        }
        child = parent;
    }
    Ok(())
}

/// True iff the request BODY hashes to the header's `requests_root`.
///
/// The header is authenticated (VDF binds `requests_root`; the finalization cert
/// binds `output`), but `frame.requests` is a separate field an attacker can
/// swap. Every path that ingests a global frame from an untrusted source — the
/// gossip receiver, the CW consensus `verify`/`on_finalized` seams — MUST call
/// this to bind the executed body to the certified header. Free function (no
/// committee state needed) so the seams can reuse it without a verifier handle.
/// Fails closed on any decode/length mismatch. Uses `ShaInclusionProver` — the
/// prover the global producer commits with; it MUST match or roots won't agree.
pub fn global_frame_body_matches_requests_root(
    header: &GlobalFrameHeader,
    requests: &[quil_types::proto::global::MessageBundle],
) -> bool {
    // Presence encodings are judged at the header's frame, as every build
    // judges the same body.
    let canonical: Vec<Vec<u8>> = requests
        .iter()
        .filter_map(|b| {
            crate::consensus_wire::proto_message_bundle_to_canonical_bytes_at(
                b,
                Some(header.frame_number),
            )
            .ok()
        })
        .collect();
    if canonical.len() != requests.len() {
        return false;
    }
    let recomputed = crate::leader_provider::compute_global_requests_root(
        &canonical,
        &quil_tries::ShaInclusionProver,
    );
    recomputed == header.requests_root
}

/// Whether an archive-sourced GLOBAL `frame` carries the body its header
/// commits: from [`quil_types::consensus::global_sync_authentication_frame`]
/// on, its requests must hash to `requests_root` before it is stored or
/// executed; below it the earlier, unchecked behaviour holds. An archive
/// serves only whole frames (a frame whose requests it pruned is refused),
/// so a whole frame of the finalized chain always passes. A headerless
/// frame never does.
pub fn archive_global_body_authenticated(frame: &GlobalFrame) -> bool {
    let Some(header) = frame.header.as_ref() else {
        return false;
    };
    !quil_types::consensus::global_sync_authenticated_at(header.frame_number)
        || global_frame_body_matches_requests_root(header, &frame.requests)
}

/// How often, at most, the newer-committee upgrade warning repeats.
const NEWER_COMMITTEE_WARN_SECS: u64 = 600;

/// The consensus epoch `cert` claims, when it is later than `expected_epoch`,
/// the epoch this build expects for the certificate's GLOBAL frame: the
/// network moved to a successor committee this build does not know. Read
/// before any verification, so it is a hint, never an acceptance.
fn newer_certificate_epoch(expected_epoch: u64, cert: &[u8]) -> Option<u64> {
    quil_cw_consensus::app_cert::unverified_finalization_epoch(cert)
        .filter(|epoch| *epoch > expected_epoch)
}

/// GLOBAL frames refused while their certificate claims a newer committee,
/// process-wide: when the warning last fired (unix seconds, 0 for never)
/// and how many such frames were refused since.
struct NewerCommitteeFrames {
    last_warn_secs: std::sync::atomic::AtomicU64,
    frames: std::sync::atomic::AtomicU64,
}

impl NewerCommitteeFrames {
    const fn new() -> Self {
        Self {
            last_warn_secs: std::sync::atomic::AtomicU64::new(0),
            frames: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Count one refused frame; when the warning is due at `now_secs` (first
    /// time, or [`NEWER_COMMITTEE_WARN_SECS`] after the previous one), the
    /// frames refused since the previous warning, this one included.
    fn note(&self, now_secs: u64) -> Option<u64> {
        use std::sync::atomic::Ordering::Relaxed;
        self.frames.fetch_add(1, Relaxed);
        let last = self.last_warn_secs.load(Relaxed);
        if last != 0 && now_secs < last.saturating_add(NEWER_COMMITTEE_WARN_SECS) {
            return None;
        }
        self.last_warn_secs
            .compare_exchange(last, now_secs.max(1), Relaxed, Relaxed)
            .ok()?;
        Some(self.frames.swap(0, Relaxed))
    }
}

static NEWER_COMMITTEE_FRAMES: NewerCommitteeFrames = NewerCommitteeFrames::new();

/// Warn, at a bounded rate, when GLOBAL frame `frame` was refused and its
/// certificate claims a later epoch than `expected_epoch`: this build cannot
/// follow GLOBAL until it is upgraded to a release that knows the successor
/// committee. The refusal itself is unchanged.
fn warn_if_newer_committee(frame: u64, expected_epoch: u64, cert: &[u8]) {
    let Some(certificate_epoch) = newer_certificate_epoch(expected_epoch, cert) else {
        return;
    };
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    if let Some(frames) = NEWER_COMMITTEE_FRAMES.note(now_secs) {
        warn!(
            frame,
            expected_epoch,
            certificate_epoch,
            frames,
            scope = "local",
            action = "upgrade the node to the current release; until then it cannot follow GLOBAL",
            "GLOBAL frames are certified by a newer committee than this build knows: upgrade required"
        );
    }
}

impl GlobalFrameVerifier {
    pub fn new(frame_prover: Arc<dyn FrameProver>) -> Self {
        Self {
            frame_prover,
            bls_constructor: None,
            global_committee: Vec::new(),
            successor_committee: Vec::new(),
        }
    }

    /// Create with BLS signature verification enabled.
    pub fn with_bls(
        frame_prover: Arc<dyn FrameProver>,
        bls_constructor: Arc<dyn BlsConstructor>,
    ) -> Self {
        Self {
            frame_prover,
            bls_constructor: Some(bls_constructor),
            global_committee: Vec::new(),
            successor_committee: Vec::new(),
        }
    }

    /// Attach the fixed global committee so CW finalization certs are verified.
    pub fn with_global_committee(mut self, committee: Vec<Vec<u8>>) -> Self {
        self.global_committee = committee;
        self
    }

    /// Attach the committee that finalizes the frames from the succession
    /// frame on ([`quil_types::consensus::global_committee_epoch`]).
    pub fn with_global_committee_successor(mut self, committee: Vec<Vec<u8>>) -> Self {
        self.successor_committee = committee;
        self
    }

    /// The committee that finalizes GLOBAL frame `frame_number`, and the
    /// consensus epoch it does so in.
    pub fn committee_for_frame(&self, frame_number: u64) -> (u64, &[Vec<u8>]) {
        match quil_types::consensus::global_committee_epoch(frame_number) {
            0 => (0, &self.global_committee),
            epoch => (epoch, &self.successor_committee),
        }
    }

    /// `header`'s finalization certificate, verified against the committee
    /// that finalizes its frame, in that committee's epoch. A certificate from
    /// the other committee or epoch is refused: each frame has one committee.
    fn verified_finalization(
        &self,
        header: &GlobalFrameHeader,
    ) -> Option<quil_cw_consensus::app_cert::VerifiedFinalization> {
        let cert = header
            .public_key_signature_bls48581
            .as_ref()
            .and_then(|s| quil_cw_consensus::app_cert::unwrap_cert_from_header(&s.signature))?;
        let (epoch, committee) = self.committee_for_frame(header.frame_number);
        Self::finalization_by(cert, epoch, committee, &header.output)
    }

    /// `cert` over `output`, verified against `committee` in `epoch`.
    fn finalization_by(
        cert: &[u8],
        epoch: u64,
        committee: &[Vec<u8>],
        output: &[u8],
    ) -> Option<quil_cw_consensus::app_cert::VerifiedFinalization> {
        if committee.is_empty() {
            return None;
        }
        let digest = quil_crypto::poseidon::hash_bytes_to_32(output).ok()?;
        quil_cw_consensus::app_cert::verify_finalization_details(cert, committee, b"global", digest)
            .filter(|verified| verified.finalization.proposal.round.epoch().get() == epoch)
    }

    /// Whether finalization certificates can be checked at all.
    pub fn knows_global_committee(&self) -> bool {
        !self.global_committee.is_empty()
    }

    /// Strict authentication for global frames arriving over the UNTRUSTED
    /// gossip mesh. The frame MUST carry a simplex FINALIZATION cert (CWCT magic
    /// in the header sig field) that verifies against the fixed global committee.
    ///
    /// This differs from [`Self::validate`], which trusts its mTLS-authenticated
    /// poller/archive source and — for backward/bootstrap compatibility — accepts
    /// a frame on its VDF alone when no cert is present. On the gossip path the
    /// source is any mesh peer and the VDF is publicly computable, so VDF-only
    /// acceptance would let an attacker who knows the public chain head forge a
    /// frame and inject it into our state. This check FAILS CLOSED: no committee,
    /// no cert, or an invalid cert ⇒ reject. Callers should run it BEFORE the
    /// (more expensive) VDF verify so forged frames are dropped cheaply.
    pub fn verify_global_finalization_cert(&self, header: &GlobalFrameHeader) -> bool {
        // A node that doesn't know the committee cannot authenticate a
        // gossiped frame — refuse it and let the mTLS poller be the source.
        self.verified_finalization(header).is_some()
    }

    /// Authentication of a durable execution base: finalized by the committee
    /// of its frame, in that committee's epoch, at the header's view.
    pub(crate) fn verify_global_execution_base(&self, header: &GlobalFrameHeader) -> bool {
        self.global_finalization_parent(header).is_some()
    }

    /// Whether `clock`'s canonical record at `frame`'s height already holds
    /// its block ([`quil_store::RocksClockStore::holds_global_block`]), the
    /// stored certificate judged as an execution base is: a record held
    /// against every later copy is one execution can start from, so a
    /// record execution refuses is still replaced.
    pub fn holds_global_block(
        &self,
        clock: &quil_store::RocksClockStore,
        frame: &GlobalFrame,
    ) -> bool {
        clock.holds_global_block(frame, |stored| self.verify_global_execution_base(stored))
    }

    /// Authenticated parent view from a finalization by the committee of the
    /// header's frame, in its epoch and at the header's view. Callers also
    /// bind its digest, height and state roots.
    pub(crate) fn global_finalization_parent(&self, header: &GlobalFrameHeader) -> Option<u64> {
        self.verified_finalization(header)
            .filter(|verified| verified.finalization.proposal.round.view().get() == header.rank)
            .map(|verified| verified.finalization.proposal.parent.get())
    }

    /// Bind a global frame's request BODY to its authenticated header.
    ///
    /// The cert + VDF authenticate the header (including `requests_root`), but the
    /// executed `frame.requests` list is a separate field. Without this check an
    /// attacker could take a real frame's valid header+cert+VDF and swap in a
    /// different (individually intrinsic-valid) request set, diverging a receiver's
    /// state from the real chain. We recompute the root from the carried requests
    /// and require it to equal the authenticated `header.requests_root`.
    ///
    /// Uses `ShaInclusionProver` — the prover the global producer commits with
    /// (see `GlobalLeaderProvider::compute_requests_root`); it MUST match or the
    /// roots won't agree. Fails closed on any decode/length mismatch.
    pub fn verify_global_requests_root(
        &self,
        header: &GlobalFrameHeader,
        requests: &[quil_types::proto::global::MessageBundle],
    ) -> bool {
        global_frame_body_matches_requests_root(header, requests)
    }

    /// Decode raw bytes into a GlobalFrame.
    pub fn decode_frame(data: &[u8]) -> Result<GlobalFrame> {
        GlobalFrame::decode(data)
            .map_err(|e| QuilError::Serialization(format!("failed to decode GlobalFrame: {}", e)))
    }

    /// Validate a global frame by verifying its VDF proof.
    pub fn validate(&self, frame: &GlobalFrame) -> Result<bool> {
        let header = frame
            .header
            .as_ref()
            .ok_or_else(|| QuilError::InvalidArgument("frame has no header".into()))?;

        // Verify the VDF proof
        match self.frame_prover.verify_global_frame_header(header) {
            Ok(_output) => {
                debug!(
                    frame = header.frame_number,
                    difficulty = header.difficulty,
                    "frame VDF proof valid"
                );
            }
            Err(e) => {
                if let Some(attempts) =
                    crate::bounded_warn::due("frame VDF proof invalid", &[], &[])
                {
                    warn!(
                        attempts,
                        frame = header.frame_number,
                        error = %e,
                        "frame VDF proof invalid"
                    );
                }
                return Ok(false);
            }
        }

        // CW-finalized global frame: the header sig field carries the simplex
        // FINALIZATION cert (CWCT magic) over Poseidon(output), signed by the
        // fixed global committee (genesis archives). Verify it when we know the
        // committee — this proves the committee finalized the frame, not just
        // that someone solved the (publicly computable) VDF. No committee ⇒ skip
        // (legacy behavior); a present-but-invalid cert is rejected.
        if !self.global_committee.is_empty() {
            if let Some(cert) = header
                .public_key_signature_bls48581
                .as_ref()
                .and_then(|s| quil_cw_consensus::app_cert::unwrap_cert_from_header(&s.signature))
            {
                // Against the committee of this frame, in its epoch.
                if self.verified_finalization(header).is_none() {
                    // Named here, on the authenticated archive path with the
                    // VDF already checked, not on gossip: anyone can gossip a
                    // certificate that claims a later epoch.
                    warn_if_newer_committee(
                        header.frame_number,
                        self.committee_for_frame(header.frame_number).0,
                        cert,
                    );
                    if let Some(attempts) = crate::bounded_warn::due(
                        "global CW finalization cert verification failed",
                        &[],
                        &[],
                    ) {
                        warn!(
                            attempts,
                            frame = header.frame_number,
                            "global CW finalization cert verification failed",
                        );
                    }
                    return Ok(false);
                }
                debug!(
                    frame = header.frame_number,
                    "global CW finalization cert verified"
                );
                return Ok(true);
            }
        }

        // From the sync authentication frame on, only the committee's
        // finalization certificate authenticates a frame. Any other signature
        // could only be checked against a key the frame carries itself, which
        // whoever built the frame chose. Commonware frames carry a certificate
        // or no signature at all; one without is uncertified, as before.
        if quil_types::consensus::global_sync_authenticated_at(header.frame_number)
            && header
                .public_key_signature_bls48581
                .as_ref()
                .is_some_and(|s| {
                    !s.signature.is_empty()
                        && quil_cw_consensus::app_cert::unwrap_cert_from_header(&s.signature)
                            .is_none()
                })
        {
            warn!(
                frame = header.frame_number,
                scope = "peer",
                "GLOBAL frame carries a signature that is not a committee certificate: refused"
            );
            return Ok(false);
        }

        // Verify BLS aggregate signature if verifier is configured
        if let Some(ref bls) = self.bls_constructor {
            if let Some(ref agg_sig) = header.public_key_signature_bls48581 {
                let pubkey_bytes = agg_sig
                    .public_key
                    .as_ref()
                    .map(|pk| pk.key_value.clone())
                    .unwrap_or_default();

                if !pubkey_bytes.is_empty() && !agg_sig.signature.is_empty() {
                    // Go signs `filter || stateID || rank:u64(BE)` with
                    // domain "global", where `stateID` is the RAW 32-byte
                    // poseidon selector (not hex). Rust's
                    // `make_vote_message` takes an `Identity` alias of
                    // `String`, which would require valid UTF-8 — the
                    // raw poseidon bytes aren't, so we build the
                    // message manually here.
                    let selector =
                        quil_crypto::poseidon::hash_bytes_to_32(&header.output).unwrap_or_default();
                    let mut vote_msg = Vec::with_capacity(selector.len() + 8);
                    vote_msg.extend_from_slice(&selector);
                    vote_msg.extend_from_slice(&header.rank.to_be_bytes());
                    if bls.verify_signature_raw(
                        &pubkey_bytes,
                        &agg_sig.signature,
                        &vote_msg,
                        b"global",
                    ) {
                        debug!(frame = header.frame_number, "BLS signature valid");
                    } else {
                        if let Some(attempts) =
                            crate::bounded_warn::due("BLS signature INVALID", &[], &[])
                        {
                            warn!(
                                attempts,
                                frame = header.frame_number,
                                "BLS signature INVALID"
                            );
                        }
                        return Ok(false);
                    }
                }
            }
        }

        Ok(true)
    }

    /// Validate that a frame's header fields are consistent.
    pub fn validate_header_fields(header: &GlobalFrameHeader) -> Result<()> {
        if header.output.is_empty() {
            return Err(QuilError::InvalidArgument("frame has empty output".into()));
        }
        if header.prover.is_empty() {
            return Err(QuilError::InvalidArgument("frame has empty prover".into()));
        }
        if header.parent_selector.is_empty() && header.frame_number > 0 {
            return Err(QuilError::InvalidArgument(
                "non-genesis frame has empty parent selector".into(),
            ));
        }
        Ok(())
    }
}

/// Pipeline that decodes, validates, and stores frames.
pub struct FramePipeline {
    _verifier: GlobalFrameVerifier,
    clock_store: Arc<quil_store::RocksClockStore>,
}

impl FramePipeline {
    pub fn new(
        frame_prover: Arc<dyn FrameProver>,
        clock_store: Arc<quil_store::RocksClockStore>,
    ) -> Self {
        Self {
            _verifier: GlobalFrameVerifier::new(frame_prover),
            clock_store,
        }
    }

    /// Process a raw frame from the network: decode → validate → store.
    /// Returns the frame number if successful.
    pub fn process_raw_frame(&self, data: &[u8]) -> Result<u64> {
        // 1. Decode
        let frame = GlobalFrameVerifier::decode_frame(data)?;
        let frame_number = frame.header.as_ref().map(|h| h.frame_number).unwrap_or(0);

        // 2. Validate header fields
        if let Some(header) = &frame.header {
            GlobalFrameVerifier::validate_header_fields(header)?;
        }

        // 3. VDF verification.
        // Genesis (frame 0) has no VDF proof to verify. For all other
        // frames, VDF correctness is enforced by the frame_prover's
        // verify_global_frame_header() call in BlsGlobalFrameValidator.
        // During initial bulk-sync the global validators are the
        // primary entry point, so standalone VDF re-verification here
        // is unnecessary — the proof has already been checked before
        // the frame reaches process_raw_frame().
        if frame_number == 0 {
            debug!("genesis frame — skipping VDF verification");
        }

        // 4. Store
        self.clock_store
            .put_global_frame(&frame, None)
            .map_err(quil_store::StoreFrameError::into_failure)?;

        info!(frame = frame_number, "stored frame");
        Ok(frame_number)
    }

    /// Get the latest stored frame number.
    pub fn latest_frame(&self) -> Option<u64> {
        self.clock_store
            .get_latest_global_frame()
            .ok()
            .and_then(|f| f.header.map(|h| h.frame_number))
    }
}

// ---------------------------------------------------------------------------
// BLS-aware frame validators
// ---------------------------------------------------------------------------
//
// Rust ports of:
//   - `node/consensus/validator/bls_global_frame_validator.go`
//   - `node/consensus/validator/bls_app_shard_frame_validator.go`
//
// Global validation checks the VDF and committee authentication. App validation
// checks the deterministic beacon-bound digest, storage attestation and committee
// authentication. Both also enforce structural field widths. Legacy signature
// carriers use `BlsConstructor` for their aggregate-public-key checks.

/// The exact declared width of the VDF `output` field on a global frame header.
pub const GLOBAL_FRAME_OUTPUT_LEN: usize = 516;

/// How a missing historical storage registration reads: the one validation
/// failure a notarized parent is excused (`validate_notarized_parent`).
const HISTORY_UNAVAILABLE: &str = "historical storage registration unavailable";

/// Validates a `GlobalFrame` by:
/// 1. Checking structural fields on the header.
/// 2. Running the VDF proof through `FrameProver`.
/// 3. Aggregating the public keys of active provers selected by the
/// VDF's returned bitmask and comparing to the claimed aggregate.
///
/// Genesis frames (frame_number == 0) skip signature checks entirely.
pub struct BlsGlobalFrameValidator {
    prover_registry: Arc<dyn ProverRegistryTrait>,
    bls_constructor: Arc<dyn BlsConstructor>,
    frame_prover: Arc<dyn FrameProver>,
}

impl BlsGlobalFrameValidator {
    pub fn new(
        prover_registry: Arc<dyn ProverRegistryTrait>,
        bls_constructor: Arc<dyn BlsConstructor>,
        frame_prover: Arc<dyn FrameProver>,
    ) -> Self {
        Self {
            prover_registry,
            bls_constructor,
            frame_prover,
        }
    }
}

impl GlobalFrameValidator for BlsGlobalFrameValidator {
    fn validate(&self, frame: &GlobalFrame) -> Result<bool> {
        let header = frame
            .header
            .as_ref()
            .ok_or_else(|| QuilError::InvalidArgument("frame or header is nil".into()))?;

        if header.output.len() != GLOBAL_FRAME_OUTPUT_LEN {
            return Err(QuilError::InvalidArgument(format!(
                "invalid output length: {}",
                header.output.len()
            )));
        }

        // Genesis: no signature required.
        if header.frame_number == 0 {
            debug!("validating genesis frame - no signature required");
            return Ok(true);
        }

        let sig = match header.public_key_signature_bls48581.as_ref() {
            Some(s) => s,
            None => return Err(QuilError::InvalidArgument("no bls signature".into())),
        };
        let (Some(pk), sig_bytes) = (sig.public_key.as_ref(), &sig.signature) else {
            return Err(QuilError::InvalidArgument(
                "signature or public key is nil".into(),
            ));
        };
        if sig_bytes.is_empty() {
            return Err(QuilError::InvalidArgument(
                "signature or public key is nil".into(),
            ));
        }
        if sig.bitmask.is_empty() {
            return Err(QuilError::InvalidArgument("bitmask is nil".into()));
        }

        // 1. VDF proof verification. The trait's return value is the
        // VDF output (not a bitmask) — we discard it; the participant
        // bitmask comes from the BLS aggregate signature carrier
        // directly (mirroring Go's
        // `WesolowskiFrameProver.VerifyGlobalFrameHeader` which
        // returns `GetSetBitIndices(sig.Bitmask)` after the VDF check).
        // Treating the VDF output as a participant bitmask (the prior
        // bug) caused every prover whose index byte happened to
        // appear in the 516-byte VDF output to be included in the
        // aggregate — for a typical committee size on a uniformly-
        // looking VDF output this is "approximately all of them",
        // letting an attacker pair any committee subset with a
        // matching forged `pk.key_value`.
        if let Err(e) = self.frame_prover.verify_global_frame_header(header) {
            debug!(
                frame_number = header.frame_number,
                parent_selector = %hex::encode(&header.parent_selector),
                error = %e,
                "frame verification failed"
            );
            return Err(QuilError::Crypto(format!(
                "global frame header verification: {}",
                e
            )));
        }
        let participant_indices: Vec<usize> =
            quil_consensus::bitmask::set_bit_indices(&sig.bitmask).collect();

        // 2. Aggregate-key check.
        // Go uses `proverRegistry.GetActiveProvers(nil)` for the
        // global filter case, which for our Rust impl means an
        // empty byte slice.
        let active = self
            .prover_registry
            .get_active_provers(&[], header.frame_number)?;
        let mut active_public_keys: Vec<&[u8]> = Vec::new();
        let mut throwaway: Vec<&[u8]> = Vec::new();
        for (i, prover) in active.iter().enumerate() {
            if participant_indices.contains(&i) {
                active_public_keys.push(&prover.public_key);
                // Matches Go's quirky pattern of passing the frame's
                // own signature as the "throwaway" signature list
                // (the aggregator uses the signatures only for key
                // derivation; it doesn't care which one).
                throwaway.push(sig_bytes);
            }
        }

        let aggregate = self
            .bls_constructor
            .aggregate(&active_public_keys, &throwaway)
            .map_err(|e| QuilError::Crypto(format!("aggregate: {}", e)))?;
        if aggregate.public_key != pk.key_value {
            debug!(
                frame_number = header.frame_number,
                expected = %hex::encode(&pk.key_value),
                actual = %hex::encode(&aggregate.public_key),
                "could not verify aggregated keys"
            );
            return Err(QuilError::Crypto("could not verify aggregated keys".into()));
        }

        // 3. BLS signature verification. The aggregate-key check
        // above only proves the *claimed* aggregate pubkey is
        // consistent with the bitmask, not that the signature bytes
        // are a valid signature under that aggregate key. Without
        // this final check, an attacker who can produce a valid VDF
        // could pair any committee subset (named via the bitmask)
        // with a matching forged `pk.key_value` and arbitrary
        // `sig.signature` bytes, and the frame would validate.
        //
        // Mirrors Go's `WesolowskiFrameProver.VerifyGlobalHeaderSignature`
        // (which Go's validator should call but does not; we close
        // the gap here rather than copy Go's omission).
        match self
            .frame_prover
            .verify_global_header_signature(header, self.bls_constructor.as_ref())
        {
            Ok(true) => {}
            Ok(false) => {
                debug!(
                    frame_number = header.frame_number,
                    "global frame BLS signature verification rejected"
                );
                return Err(QuilError::Crypto(
                    "global frame BLS signature verification rejected".into(),
                ));
            }
            Err(e) => {
                debug!(
                    frame_number = header.frame_number,
                    error = %e,
                    "global frame BLS signature verification errored"
                );
                return Err(QuilError::Crypto(format!(
                    "global frame BLS signature verification: {}",
                    e
                )));
            }
        }

        debug!(
            frame_number = header.frame_number,
            parent_selector = %hex::encode(&header.parent_selector),
            "global frame verification passed"
        );
        Ok(true)
    }
}

/// The latest GLOBAL frame number `clock` holds, `None` when it holds none.
/// A failed read is an error that says so ([`STORE_READ_FAILED`]).
fn latest_global_frame_number(clock: &dyn quil_types::store::ClockStore) -> Result<Option<u64>> {
    match clock.get_latest_global_clock_frame_header() {
        Ok(header) => Ok(Some(header.frame_number)),
        Err(QuilError::NotFound(_)) => Ok(None),
        Err(error) => Err(QuilError::Store(format!(
            "latest GLOBAL frame: {STORE_READ_FAILED}{error}"
        ))),
    }
}

/// Validates an `AppShardFrame` by:
/// 1. Checking structural fields (non-empty address, exactly 4 state
/// roots of length 32, 64 or 74).
/// 2. Recomputing its deterministic output against the selected global beacon.
/// 3. Verifying committee authentication and the required storage attestation.
/// App frames, including genesis, have no VDF.
///
/// A clone shares every cache with its original, for a check on another
/// thread ([`crate::off_runtime`]).
#[derive(Clone)]
pub struct BlsAppFrameValidator {
    prover_registry: Arc<dyn ProverRegistryTrait>,
    bls_constructor: Arc<dyn BlsConstructor>,
    frame_prover: Arc<dyn FrameProver>,
    /// Optional global clock store, needed only to verify storage attestations
    /// (it supplies `global_frame[N].output` for the beacon). When absent, the
    /// storage-attestation check is skipped (e.g. pre-storage-attestation
    /// frames, where `storage_attestation_root` is empty anyway).
    clock_store: Option<Arc<dyn quil_types::store::ClockStore>>,
    /// Authenticated GLOBAL state, distinct from a worker's local app trees.
    /// Each finalized-frame check captures one committed authorization view.
    handoff_authority: Option<Arc<quil_hypergraph::HypergraphCrdt>>,
    storage_history: Arc<crate::storage_history::StorageHistory>,
    storage_history_source: Option<crate::storage_history::GlobalVertexProofSource>,
    global_anchor_source: Option<crate::global_anchor::GlobalAnchorSource>,
    /// Committees a legacy frame's certificate may have been signed by, when
    /// today's registry cannot reproduce it (see `historical_committee`).
    historical_committee_source: Option<crate::historical_committee::HistoricalCommitteeSource>,
    historical_committees: Arc<crate::historical_committee::HistoricalCommittees>,
    /// Whether execution here routes a shard's messages to the compute
    /// engine ([`quil_execution::ExecutionEngineManager::routes_to_compute`]).
    compute_route: Option<ComputeRoute>,
    /// The same for the hypergraph engine
    /// ([`quil_execution::ExecutionEngineManager::routes_to_hypergraph`]).
    hypergraph_route: Option<ComputeRoute>,
}

/// Whether this node's execution routes a message addressed to a shard to
/// one engine: compute, or hypergraph
/// ([`BlsAppFrameValidator::with_hypergraph_route`]).
pub type ComputeRoute = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

impl BlsAppFrameValidator {
    pub fn new(
        prover_registry: Arc<dyn ProverRegistryTrait>,
        bls_constructor: Arc<dyn BlsConstructor>,
        frame_prover: Arc<dyn FrameProver>,
    ) -> Self {
        Self {
            prover_registry,
            bls_constructor,
            frame_prover,
            clock_store: None,
            handoff_authority: None,
            storage_history: Default::default(),
            storage_history_source: None,
            global_anchor_source: None,
            historical_committee_source: None,
            historical_committees: Default::default(),
            compute_route: None,
            hypergraph_route: None,
        }
    }

    pub fn with_historical_committee_source(
        mut self,
        source: crate::historical_committee::HistoricalCommitteeSource,
    ) -> Self {
        self.historical_committee_source = Some(source);
        self
    }

    /// Whether today's registry reproduces the committee that signed
    /// `header`'s legacy certificate.
    fn live_committee_certifies(
        &self,
        header: &quil_types::proto::global::FrameHeader,
    ) -> Result<bool> {
        #[cfg(test)]
        crate::off_runtime::checks::note();
        let Some(cert) = header
            .public_key_signature_bls48581
            .as_ref()
            .and_then(|s| quil_cw_consensus::app_cert::unwrap_cert_from_header(&s.signature))
        else {
            return Ok(false);
        };
        let digest = quil_crypto::poseidon::hash_bytes_to_32(&header.output)?;
        Ok(quil_cw_consensus::app_cert::verify_finalization_details(
            cert,
            &self.live_legacy_committee(header)?,
            &legacy_namespace(header),
            digest,
        )
        .is_some())
    }

    /// Before validating a certified legacy frame from an archive (recovery,
    /// a restart head): when today's registry does not reproduce the committee
    /// that signed it, fetch the committees the GLOBAL prover tree gave around
    /// its anchor, so `validate` can try them. Session certificates, frames
    /// the live committee verifies, and nodes without a source are untouched.
    pub async fn prepare_historical_committee(&self, frame: &AppShardFrame) -> Result<()> {
        let Some(source) = self.historical_committee_source.as_ref() else {
            return Ok(());
        };
        let Some(header) = frame.header.as_ref() else {
            return Ok(());
        };
        let Some(cert) = header
            .public_key_signature_bls48581
            .as_ref()
            .and_then(|s| quil_cw_consensus::app_cert::unwrap_cert_from_header(&s.signature))
        else {
            return Ok(());
        };
        if header.frame_number == 0
            || quil_cw_consensus::app_cert::unverified_finalization_epoch(cert) != Some(0)
        {
            return Ok(());
        }
        // A certificate no committee could decide (a generation-0 wrapper
        // on a managed shard, or past the flag day) is refused as it is.
        if !self.legacy_committee_applies(header) {
            return Ok(());
        }
        let anchor = legacy_committee_frame(header);
        if self
            .historical_committees
            .get(&header.address, anchor)
            .is_some()
        {
            return Ok(());
        }
        // A reconstruction of this anchor failed a short while ago: in-actor
        // callers (sync anchors, engine start) get that answer at once.
        if let Some(ago) = self
            .historical_committees
            .failed_ago(&header.address, anchor)
        {
            return Err(QuilError::ExecutionUnavailable(format!(
                "the historical committee of GLOBAL frame {anchor} could not be rebuilt {}s ago; tried again after {}s",
                ago.as_secs(), crate::historical_committee::FAILED_KEPT_FOR.as_secs())));
        }
        let validator = self.clone();
        let (_, live) = checked(header.clone(), move |header| {
            validator.live_committee_certifies(header)
        })
        .await;
        if live? {
            return Ok(());
        }
        let _rebuilding = match self.historical_committees.begin(&header.address, anchor) {
            crate::historical_committee::Begun::Rebuild(rebuilding) => rebuilding,
            // Another frame or copy is rebuilding them: wait on it, as on a
            // reconstruction of one's own, and take what it found.
            crate::historical_committee::Begun::Wait(mut done) => {
                let _ = tokio::time::timeout(
                    crate::historical_committee::HISTORICAL_COMMITTEE_TIMEOUT,
                    done.changed(),
                )
                .await;
                return match self.historical_committees.get(&header.address, anchor) {
                    Some(_) => Ok(()),
                    None => Err(QuilError::ExecutionUnavailable(format!(
                        "the historical committee of GLOBAL frame {anchor} could not be rebuilt"
                    ))),
                };
            }
        };
        // Rebuilt by another just before this one began.
        if self
            .historical_committees
            .get(&header.address, anchor)
            .is_some()
        {
            return Ok(());
        }
        // At most a few reconstructions node-wide at a time, the wait for one
        // within the reconstruction's own time.
        let rebuilt = tokio::time::timeout(
            crate::historical_committee::HISTORICAL_COMMITTEE_TIMEOUT,
            async {
                let _permit = crate::historical_committee::REBUILDS
                    .acquire()
                    .await
                    .map_err(|_| {
                        QuilError::Internal("historical committee rebuilds closed".into())
                    })?;
                source(header.address.clone(), anchor).await
            },
        )
        .await
        .map_err(|_| {
            QuilError::ExecutionUnavailable("historical committee reconstruction timed out".into())
        })
        .and_then(|candidates| candidates)
        .and_then(|candidates| match candidates.is_empty() {
            // Nothing found is no answer, kept as a failure.
            true => Err(QuilError::ExecutionUnavailable(format!(
                "no historical committee of GLOBAL frame {anchor} could be rebuilt"
            ))),
            false => Ok(candidates),
        });
        let candidates = match rebuilt {
            Ok(candidates) => candidates,
            Err(error) => {
                self.historical_committees
                    .failed(header.address.clone(), anchor);
                return Err(error);
            }
        };
        tracing::info!(
            filter = %hex::encode(&header.address),
            frame = header.frame_number,
            anchor,
            candidates = candidates.len(),
            "reconstructed historical committees for a legacy certificate",
        );
        self.historical_committees
            .put(header.address.clone(), anchor, candidates);
        Ok(())
    }

    /// Whether a historical committee could decide `header`'s certificate:
    /// a legacy (generation-0) commonware certificate of a frame after
    /// genesis, before the committee-handoff flag day, that GLOBAL's
    /// committed view leaves to the legacy verifier (legacy history, or a
    /// shard no session manages). The refusal of any other certificate
    /// stands whatever committee could be had: a generation-0 wrapper on a
    /// managed shard ("generation has no authorization"), or one past the
    /// flag day.
    pub fn legacy_committee_applies(
        &self,
        header: &quil_types::proto::global::FrameHeader,
    ) -> bool {
        let Some(cert) = header
            .public_key_signature_bls48581
            .as_ref()
            .and_then(|s| quil_cw_consensus::app_cert::unwrap_cert_from_header(&s.signature))
        else {
            return false;
        };
        if header.frame_number == 0
            || quil_cw_consensus::app_cert::unverified_finalization_epoch(cert) != Some(0)
            || self.refuse_legacy_after_flag_day(header).is_err()
        {
            return false;
        }
        let view = match &self.handoff_authority {
            Some(crdt) => match crate::app_handoff::committed_view(crdt) {
                Ok(view) => view,
                Err(_) => return false,
            },
            None => None,
        };
        let Some(view) = view else { return true };
        let Ok(digest) = quil_crypto::poseidon::hash_bytes_to_32(&header.output) else {
            return false;
        };
        use quil_execution::global_intrinsic::handoff::frames;
        let claim = frames::FrameClaim {
            filter: &header.address,
            frame: header.frame_number,
            view: header.rank,
            parent: &header.parent_selector,
            digest,
        };
        matches!(frames::verify_history(&view, &claim, cert), Ok(None))
    }

    /// No legacy certificate is accepted from the committee-handoff flag day
    /// on (`frames::refuse_legacy_after_flag_day`): neither a frame anchored
    /// at or after activation nor any legacy frame once this node's GLOBAL
    /// chain has reached activation, when it discards its legacy history. None
    /// either while this node cannot read its latest GLOBAL frame.
    fn refuse_legacy_after_flag_day(
        &self,
        header: &quil_types::proto::global::FrameHeader,
    ) -> Result<()> {
        let local = self.latest_global()?.unwrap_or(0);
        quil_execution::global_intrinsic::handoff::frames::refuse_legacy_after_flag_day(
            header.global_frame_number.max(local),
        )
    }

    fn live_legacy_committee(
        &self,
        header: &quil_types::proto::global::FrameHeader,
    ) -> Result<Vec<Vec<u8>>> {
        let active = self
            .prover_registry
            .get_active_provers(&header.address, legacy_committee_frame(header))?;
        Ok(active.iter().map(|p| p.public_key.clone()).collect())
    }

    /// Verify a legacy certificate under the live registry's committee at its
    /// anchor, then under any prepared historical committee for that anchor.
    fn verify_legacy_certificate(
        &self,
        header: &quil_types::proto::global::FrameHeader,
        cert_bytes: &[u8],
        output_digest: [u8; 32],
    ) -> Result<quil_cw_consensus::app_cert::VerifiedFinalization> {
        let namespace = legacy_namespace(header);
        let live = self.live_legacy_committee(header)?;
        if let Some(verified) = quil_cw_consensus::app_cert::verify_finalization_details(
            cert_bytes,
            &live,
            &namespace,
            output_digest,
        ) {
            return Ok(verified);
        }
        let historical = self
            .historical_committees
            .get(&header.address, legacy_committee_frame(header));
        for committee in historical.iter().flat_map(|c| c.iter()) {
            if let Some(verified) = quil_cw_consensus::app_cert::verify_finalization_details(
                cert_bytes,
                committee,
                &namespace,
                output_digest,
            ) {
                return Ok(verified);
            }
        }
        Err(QuilError::InvalidSignature(
            "app shard frame CW finalization cert verification failed".into(),
        ))
    }

    /// Attach a clock store so storage attestations can be verified (supplies
    /// the global VDF output for the per-frame beacon).
    pub fn with_clock_store(mut self, clock_store: Arc<dyn quil_types::store::ClockStore>) -> Self {
        self.clock_store = Some(clock_store);
        self
    }

    pub fn with_handoff_authority(mut self, crdt: Arc<quil_hypergraph::HypergraphCrdt>) -> Self {
        self.handoff_authority = Some(crdt);
        self
    }

    /// Judge compute ops only on shards `route` sends to the compute engine
    /// ([`Self::cross_domain_compute_now`]).
    pub fn with_compute_route(mut self, route: ComputeRoute) -> Self {
        self.compute_route = Some(route);
        self
    }

    /// Judge vertex ops only on shards `route` sends to the hypergraph
    /// engine ([`Self::content_rule_escaped_now`]).
    pub fn with_hypergraph_route(mut self, route: ComputeRoute) -> Self {
        self.hypergraph_route = Some(route);
        self
    }

    pub fn with_storage_history_source(
        mut self,
        source: crate::storage_history::GlobalVertexProofSource,
    ) -> Self {
        self.storage_history_source = Some(source);
        self
    }

    pub fn with_global_anchor_source(
        mut self,
        source: crate::global_anchor::GlobalAnchorSource,
    ) -> Self {
        self.global_anchor_source = Some(source);
        self
    }

    /// This node's latest GLOBAL frame, `None` without a clock or a frame. A
    /// voter reads it once per proposal and hands it to each check below that
    /// takes `latest`: without it, no such check can tell whether its rule
    /// applies yet, so a failed read refuses the proposal.
    pub fn latest_global(&self) -> Result<Option<u64>> {
        match &self.clock_store {
            Some(clock) => latest_global_frame_number(clock.as_ref()),
            None => Ok(None),
        }
    }

    /// This node's `latest` GLOBAL frame when `frame` names no GLOBAL anchor
    /// and that frame is in or past the required-anchor epoch
    /// ([`quil_types::consensus::MAINNET_REQUIRED_ANCHOR_EPOCH`]): GLOBAL
    /// refuses such a frame then, so a vote for it would certify a frame no
    /// GLOBAL frame can carry. `None` otherwise, and without a clock.
    pub fn unanchored_after_activation(
        &self,
        frame: &AppShardFrame,
        latest: Option<u64>,
    ) -> Option<u64> {
        if frame.header.as_ref()?.global_frame_number != 0 {
            return None;
        }
        let latest = latest?;
        quil_types::consensus::required_anchor_active(latest).then_some(latest)
    }

    /// This node's latest GLOBAL frame, when the fee vote bounds apply from
    /// it and `frame`'s vote lies outside them. A voter refuses such a
    /// proposal even when its anchor predates the bounds, which validation,
    /// judged by the anchor, lets pass.
    pub fn fee_vote_out_of_bounds_now(
        &self,
        frame: &AppShardFrame,
        latest: Option<u64>,
    ) -> Option<u64> {
        if crate::fees::fee_vote_in_bounds(frame.header.as_ref()?.fee_multiplier_vote) {
            return None;
        }
        let latest = latest?;
        crate::fees::fee_vote_bounded_at(latest).then_some(latest)
    }

    /// This node's latest GLOBAL frame, when it has reached the config
    /// replay frame ([`quil_execution::config_replay`]) while `frame`
    /// executes before it and carries a token, hypergraph or compute deploy
    /// or update. Execution judges a shard frame by its GLOBAL anchor (by
    /// its own number without one, as `materialize_app_shard_requests`
    /// passes it), which its leader picks: such a frame would apply an
    /// update signed before the replay frame again, or a replaced deploy. A
    /// voter refuses it, so no leader replays one by citing an older anchor.
    /// `None` otherwise, and without a clock.
    pub fn config_replay_stale_now(
        &self,
        frame: &AppShardFrame,
        latest: Option<u64>,
    ) -> Option<u64> {
        use quil_execution::config_replay::{carries_configuration_op, config_replay_guarded_at};
        let header = frame.header.as_ref()?;
        let judged = match header.global_frame_number {
            0 => header.frame_number,
            anchor => anchor,
        };
        if config_replay_guarded_at(judged) {
            return None;
        }
        let latest = latest?;
        if !config_replay_guarded_at(latest) {
            return None;
        }
        frame
            .requests
            .iter()
            .filter_map(|bundle| crate::consensus_wire::app_bundle_to_canonical_bytes(bundle).ok())
            .any(|bytes| carries_configuration_op(&bytes))
            .then_some(latest)
    }

    /// This node's latest GLOBAL frame, when it has reached the owner key
    /// frame ([`quil_execution::owner_key`]) while `frame`, judged as by
    /// [`Self::config_replay_stale_now`], executes before it and carries a
    /// deploy naming an owner: execution would store that deploy without its
    /// owner, at the address of an application nobody can update. A voter
    /// refuses it, so no leader makes one by citing an older anchor. `None`
    /// otherwise, and without a clock.
    pub fn ownerless_deploy_now(&self, frame: &AppShardFrame, latest: Option<u64>) -> Option<u64> {
        use quil_execution::owner_key::{carries_owned_deploy, owner_key_stored_at};
        let header = frame.header.as_ref()?;
        let judged = match header.global_frame_number {
            0 => header.frame_number,
            anchor => anchor,
        };
        if owner_key_stored_at(judged) {
            return None;
        }
        let latest = latest?;
        if !owner_key_stored_at(latest) {
            return None;
        }
        frame
            .requests
            .iter()
            .filter_map(|bundle| crate::consensus_wire::app_bundle_to_canonical_bytes(bundle).ok())
            .any(|bytes| carries_owned_deploy(&bytes))
            .then_some(latest)
    }

    /// This node's latest GLOBAL frame, when it has reached the compute
    /// domain frame ([`quil_execution::compute_domain`]) while `frame` is
    /// anchored before it (or names no anchor) and carries a compute op
    /// naming a domain other than its application's: execution, judged by
    /// the anchor, would run that op, which it refuses from the domain
    /// frame. A voter refuses such a proposal, so no leader runs the op by
    /// citing an older anchor. Only a shard the compute engine executes is
    /// judged ([`Self::with_compute_route`]; without a route, every shard
    /// is). `None` otherwise, and without a clock.
    ///
    /// A frame naming no anchor is judged as before the domain frame, while
    /// execution judges it by its own number. On mainnet no such frame gets
    /// here once the domain frame is reached: from the required-anchor
    /// epoch, which the domain frame follows, a voter refuses it first
    /// ([`Self::unanchored_after_activation`]).
    pub fn cross_domain_compute_now(
        &self,
        frame: &AppShardFrame,
        latest: Option<u64>,
    ) -> Option<u64> {
        use quil_execution::compute_domain::{compute_domain_guarded_at, crosses_domain};
        let header = frame.header.as_ref()?;
        let anchor = header.global_frame_number;
        if anchor != 0 && compute_domain_guarded_at(anchor) {
            return None;
        }
        let latest = latest?;
        if !compute_domain_guarded_at(latest) {
            return None;
        }
        if self
            .compute_route
            .as_ref()
            .is_some_and(|routes| !routes(&header.address))
        {
            return None;
        }
        frame
            .requests
            .iter()
            .filter_map(|bundle| crate::consensus_wire::app_bundle_to_canonical_bytes(bundle).ok())
            .any(|bytes| crosses_domain(&header.address, &bytes))
            .then_some(latest)
    }

    /// This node's latest GLOBAL frame and the payment rule `frame` escapes
    /// ([`quil_execution::token_intrinsic::settlement_claim::escaped_payment_rule`]):
    /// this node has reached the rule's frame while `frame` executes before
    /// it and carries a bundle the rule judges. Execution judges a shard
    /// frame by its GLOBAL anchor (by its own number without one), which its
    /// leader picks: such a frame would credit a consumed settlement again,
    /// or create an application below the floor. A voter refuses it. `None`
    /// otherwise, and without a clock.
    pub fn payment_rule_escaped_now(
        &self,
        frame: &AppShardFrame,
        latest: Option<u64>,
    ) -> Option<(u64, &'static str)> {
        use quil_execution::token_intrinsic::settlement_claim::escaped_payment_rule;
        let header = frame.header.as_ref()?;
        let judged = match header.global_frame_number {
            0 => header.frame_number,
            anchor => anchor,
        };
        let latest = latest?;
        frame
            .requests
            .iter()
            .filter_map(|bundle| crate::consensus_wire::app_bundle_to_canonical_bytes(bundle).ok())
            .find_map(|bytes| escaped_payment_rule(judged, latest, &bytes))
            .map(|rule| (latest, rule))
    }

    /// This node's latest GLOBAL frame and the content rule `frame` escapes:
    /// this node has reached the rule's frame while `frame` is judged by an
    /// earlier one, its GLOBAL anchor, which its leader picks, and carries
    /// what the rule refuses. The rules are the proof cap
    /// ([`crate::frame_bound::MAINNET_PROOF_CAP_FRAME`]), the delivery cap
    /// ([`crate::frame_bound::MAINNET_DELIVERY_CAP_FRAME`]) and, on a shard
    /// the hypergraph engine executes ([`Self::with_hypergraph_route`];
    /// without a route, every shard), a write to the application's metadata
    /// vertex ([`quil_execution::metadata_vertex`]). Only a vote on a live
    /// proposal asks this: a certified frame is judged by its anchor alone,
    /// the same on every node. No bundle is decoded while no rule's frame
    /// lies between the two. `None` otherwise, and without a clock.
    ///
    /// A frame naming no anchor is never held to a cap, each of which
    /// follows the epoch from which voters refuse such a frame
    /// ([`Self::unanchored_after_activation`]); execution judges its vertex
    /// ops by its own number, and so does this.
    pub fn content_rule_escaped_now(
        &self,
        frame: &AppShardFrame,
        latest: Option<u64>,
    ) -> Option<(u64, &'static str)> {
        use crate::frame_bound::{
            deliveries_past_cap, delivery_cap_binds_at, proof_cap_binds_at, proof_units_past_cap,
        };
        use quil_types::consensus::strict_validation_active;
        let header = frame.header.as_ref()?;
        if frame.requests.is_empty() {
            return None;
        }
        let anchor = header.global_frame_number;
        let judged = match anchor {
            0 => header.frame_number,
            anchor => anchor,
        };
        let latest = latest?;
        let escapes =
            |binds_at: fn(u64) -> bool| anchor != 0 && !binds_at(anchor) && binds_at(latest);
        let proofs = escapes(proof_cap_binds_at);
        let deliveries = escapes(delivery_cap_binds_at);
        let strict = !strict_validation_active(judged)
            && strict_validation_active(latest)
            && self
                .hypergraph_route
                .as_ref()
                .is_none_or(|routes| routes(&header.address));
        if !proofs && !deliveries && !strict {
            return None;
        }
        let bundles: Vec<Vec<u8>> = frame
            .requests
            .iter()
            .filter_map(|bundle| crate::consensus_wire::app_bundle_to_canonical_bytes(bundle).ok())
            .collect();
        if proofs && proof_units_past_cap(&bundles).is_some() {
            return Some((latest, "proof cap"));
        }
        if deliveries && deliveries_past_cap(&bundles).is_some() {
            return Some((latest, "delivery cap"));
        }
        let writes = |bundle: &Vec<u8>| {
            quil_execution::metadata_vertex::writes_metadata_vertex(&header.address, bundle)
        };
        (strict && bundles.iter().any(writes)).then_some((latest, "metadata vertex"))
    }

    /// The block a delivery in `frame` delivers into when that block's orphan
    /// record, in this node's GLOBAL state ([`Self::with_handoff_authority`]),
    /// is moved: GLOBAL gave its outputs fresh records in the blocks their
    /// addresses select, so a delivery citing the old record places a coin
    /// those records deliver again, and the builder lists no such delivery
    /// (`quil_execution::token_intrinsic::delivery::pending_census`).
    /// Execution proves the delivery at the root it cites, which its leader
    /// picks, so only a voter judges it by GLOBAL state now. `Ok(None)` when
    /// no delivery does, or without GLOBAL state; `Err` when the record
    /// cannot be read, which refuses too.
    pub fn delivery_into_moved_block_now(&self, frame: &AppShardFrame) -> Result<Option<u64>> {
        let (Some(crdt), Some(header)) = (self.handoff_authority.as_ref(), frame.header.as_ref())
        else {
            return Ok(None);
        };
        let Some(mut moved) = MovedBlocks::new(crdt.clone(), &header.address) else {
            return Ok(None);
        };
        for bundle in &frame.requests {
            let Ok(bytes) = crate::consensus_wire::app_bundle_to_canonical_bytes(bundle) else {
                continue;
            };
            if let Some(block) = moved.named_by(&bytes)? {
                return Ok(Some(block));
            }
        }
        Ok(None)
    }

    /// The GLOBAL frame `frame` is anchored to, when this node's clock does
    /// not hold it, with the latest GLOBAL frame it does hold (`None`: none
    /// or no clock). `None` when the anchor is held or the frame has none.
    pub fn missing_global_anchor(&self, frame: &AppShardFrame) -> Option<(u64, Option<u64>)> {
        let wanted = frame.header.as_ref()?.global_frame_number;
        if wanted == 0 {
            return None;
        }
        let Some(clock) = self.clock_store.as_ref() else {
            return Some((wanted, None));
        };
        if clock.get_global_clock_frame_header(wanted).is_ok() {
            return None;
        }
        Some((wanted, self.latest_global().ok().flatten()))
    }

    fn storage_registration(
        &self,
        root: Option<[u8; 32]>,
        member: &[u8],
        leaf: &[u8],
        epoch: u64,
    ) -> Result<Option<crate::storage_history::Registration>> {
        if let Some(root) = root {
            let address =
                quil_execution::global_intrinsic::materialize::leaf_root_address(member, leaf)?;
            if let Some(value) = self.storage_history.get(root, address, epoch) {
                return Ok(value);
            }
            if let Some(global) = self.handoff_authority.as_ref() {
                if global.global_root_available(&root)? {
                    let Some(proof) = global.global_vertex_membership_at_root(&root, &address)?
                    else {
                        return Ok(None);
                    };
                    let bytes = quil_forest::MembershipProof {
                        inputs: vec![proof],
                    }
                    .to_bytes();
                    return self
                        .storage_history
                        .insert(root, member, leaf, epoch, &bytes);
                }
            }
        }
        // Preserve the live registry path when this node did not sync the
        // exact anchor. Old registrations can instead be recovered by prepare.
        let current = self.prover_registry.get_leaf_root(member, leaf, epoch)?;
        if current.is_none()
            && (self.handoff_authority.is_some() || self.storage_history_source.is_some())
        {
            return Err(QuilError::ExecutionUnavailable(format!(
                "{HISTORY_UNAVAILABLE} at epoch {epoch}"
            )));
        }
        Ok(current)
    }

    /// Fetch only missing historical registrations before synchronous frame
    /// validation. The callback supplies untrusted bytes; every proof is bound
    /// to this frame's canonical GLOBAL anchor and decoded identity here.
    pub async fn prepare_storage_history(&self, frame: &AppShardFrame) -> Result<()> {
        self.prepare_storage_history_with(frame, true).await
    }

    /// [`Self::prepare_storage_history`] for a frame final only through its
    /// certified child, which has no certificate of its own. The caller has
    /// authenticated it: the child's certificate, and the child naming this
    /// frame as its parent (`app_frame_links_to_child`). Its structure and
    /// output are still checked before any read.
    pub async fn prepare_storage_history_of_linked(&self, frame: &AppShardFrame) -> Result<()> {
        self.prepare_storage_history_with(frame, false).await
    }

    /// Fetch `frame`'s GLOBAL anchor from this node's own master when its
    /// clock lacks it ([`crate::global_anchor::ensure_global_anchor`]); the
    /// frame's output is checked against it. Without an anchor source the
    /// clock is used as it is.
    pub async fn prepare_global_anchor(&self, frame: &AppShardFrame) -> Result<()> {
        if let (Some(source), Some(header)) =
            (self.global_anchor_source.as_ref(), frame.header.as_ref())
        {
            let store = self.clock_store.as_ref().ok_or_else(|| {
                QuilError::ExecutionUnavailable("GLOBAL anchor has no clock store".into())
            })?;
            crate::global_anchor::ensure_global_anchor(
                store.as_ref(),
                source,
                header.global_frame_number,
            )
            .await?;
        }
        Ok(())
    }

    async fn prepare_storage_history_with(
        &self,
        frame: &AppShardFrame,
        certified: bool,
    ) -> Result<()> {
        self.prepare_global_anchor(frame).await?;
        let Some(source) = self.storage_history_source.as_ref() else {
            return Ok(());
        };
        let (Some(header), Some(attestation)) =
            (frame.header.as_ref(), frame.storage_attestation.as_ref())
        else {
            return Ok(());
        };
        if attestation.openings.is_empty() {
            return Ok(());
        }
        let global_header = self
            .clock_store
            .as_ref()
            .ok_or_else(|| {
                QuilError::ExecutionUnavailable("storage history has no clock source".into())
            })?
            .get_global_clock_frame_header(header.global_frame_number)?;
        let Ok(root) = <[u8; 32]>::try_from(global_header.prover_tree_commitment.as_slice()) else {
            // Historical proofs apply to forest roots. Legacy commitments
            // retain their existing live-registry validation path.
            return Ok(());
        };
        // Authenticate before local proof reads as well as before peer fetches.
        // Full possession verification follows after preparation.
        let validator = self.clone();
        let (_, authenticated) = checked(frame.clone(), move |frame| {
            validator.validate_with_mode(frame, certified, false)
        })
        .await;
        authenticated?;
        let epoch = quil_types::consensus::epoch_for_frame(header.global_frame_number);
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            let mut attempted = std::collections::BTreeSet::new();
            for opening in &attestation.openings {
                // The ordinary validator reports malformed epoch bindings.
                if opening.epoch != epoch {
                    continue;
                }
                let existing = self.storage_registration(
                    Some(root),
                    &opening.member_id,
                    &opening.shard_id,
                    epoch,
                );
                match existing {
                    Ok(Some((registered, blocks, registered_epoch)))
                        if registered == opening.leaf_root
                            && blocks == opening.num_blocks
                            && registered_epoch == epoch =>
                    {
                        continue
                    }
                    Ok(None) => continue, // authenticated absence: reject in validate
                    _ => {}
                }
                let address = quil_execution::global_intrinsic::materialize::leaf_root_address(
                    &opening.member_id,
                    &opening.shard_id,
                )?;
                if !attempted.insert(address) {
                    continue;
                }
                if attempted.len() > 128 {
                    return Err(QuilError::ExecutionUnavailable(
                        "storage history fetch budget exceeded".into(),
                    ));
                }
                let bytes = source(root, address).await?.ok_or_else(|| {
                    QuilError::ExecutionUnavailable(
                        "peer lacks historical storage registration".into(),
                    )
                })?;
                self.storage_history.insert(
                    root,
                    &opening.member_id,
                    &opening.shard_id,
                    epoch,
                    &bytes,
                )?;
                info!(frame = header.frame_number, global_anchor = header.global_frame_number,
                    epoch, record = %hex::encode(address), proof_bytes = bytes.len(),
                    "recovered authenticated historical storage registration");
            }
            Ok(())
        })
        .await
        .map_err(|_| QuilError::ExecutionUnavailable("storage history fetch timed out".into()))?
    }
}

impl BlsAppFrameValidator {
    /// Shared validation. `require_signature = true` for finalized frames (the
    /// full committee quorum signature is mandatory). `false` for **proposal
    /// gating**: a proposed frame is not yet certified — it has no aggregate
    /// signature (votes haven't formed the QC), and the proposer's authenticity
    /// is verified separately by `gate_proposal`/`validate_vote`. In proposal
    /// mode we still verify the deterministic output, storage attestation and
    /// structural shape (and any signature present), but don't require a signature.
    fn validate_with(&self, frame: &AppShardFrame, require_signature: bool) -> Result<bool> {
        self.validate_with_mode(frame, require_signature, true)
    }

    fn validate_with_mode(
        &self,
        frame: &AppShardFrame,
        require_signature: bool,
        verify_storage: bool,
    ) -> Result<bool> {
        self.validate_checked(frame, require_signature, verify_storage, true)
    }

    /// [`Self::validate_with_mode`]; `bound_fee_vote` false skips only the
    /// fee vote bound ([`Self::validate_fee_fence_evidence`]).
    fn validate_checked(
        &self,
        frame: &AppShardFrame,
        require_signature: bool,
        verify_storage: bool,
        bound_fee_vote: bool,
    ) -> Result<bool> {
        #[cfg(test)]
        crate::off_runtime::checks::note();
        let header = frame
            .header
            .as_ref()
            .ok_or_else(|| QuilError::InvalidArgument("frame or header is nil".into()))?;

        if header.address.is_empty() {
            return Err(QuilError::InvalidArgument("address is empty".into()));
        }
        if header.state_roots.len() != 4 {
            return Err(QuilError::InvalidArgument(format!(
                "invalid state roots count: {}",
                header.state_roots.len()
            )));
        }
        for (i, root) in header.state_roots.iter().enumerate() {
            // 32 = forest (JMT) root; 64 = empty/placeholder phase;
            // 74 = legacy KZG commitment (tests / pre-migration).
            if root.len() != 32 && root.len() != 64 && root.len() != 74 {
                return Err(QuilError::InvalidArgument(format!(
                    "invalid state root length at index {}: {}",
                    i,
                    root.len()
                )));
            }
        }

        // The frame prices its application writes at its fee vote, which its
        // leader chose: refuse one outside the bounds every leader computes
        // (a vote of zero would make those writes free). Judged by the anchor,
        // so every replica and archive decides alike.
        if bound_fee_vote {
            crate::fees::check_fee_vote(
                header.frame_number,
                header.global_frame_number,
                header.fee_multiplier_vote,
            )?;
        }

        // 1. Verify the deterministic app output. The global chain supplies
        // the storage beacon; app frames perform no VDF verification.
        if header.global_frame_number > 0 {
            // Storage attestation is always-on: any frame anchored to a real
            // global frame (`global_frame_number > 0`) is a storage frame and
            // requires a storage attestation.
            // Recompute the deterministic ρ_N-bound output (the producer's
            // identity basis) and require it to match the header. ρ_N is derived
            // from the anchored global frame's VDF output, resolved from our own
            // clock store (never trusting the wire).
            let global_anchor = self
                .clock_store
                .as_ref()
                .map(|cs| cs.get_global_clock_frame_header(header.global_frame_number));
            let (global_output, global_timestamp) = match global_anchor {
                Some(Ok(h)) => (h.output, h.timestamp),
                unread => {
                    // Which frame, and how far this node is from it, tells a
                    // GLOBAL view moments behind from a hole or a stalled one.
                    let latest = self
                        .clock_store
                        .as_ref()
                        .and_then(|cs| latest_global_frame_number(cs.as_ref()).ok().flatten());
                    let failed = unread
                        .and_then(|read| read_failure(&read.err()?))
                        .map_or_else(String::new, |failed| format!("; {failed}"));
                    return Err(QuilError::Crypto(format!(
                        "storage frame: anchored global frame {} unavailable for ρ_N (latest local global frame: {}){failed}",
                        header.global_frame_number,
                        latest.map_or_else(|| "none".to_string(), |n| n.to_string()),
                    )));
                }
            };
            let rho_n = quil_crypto::porep::derive_storage_beacon(
                header.global_frame_number,
                &global_output,
            );
            let expected = quil_crypto::porep::deterministic_app_frame_output(
                &header.parent_selector,
                &header.requests_root,
                &header.state_roots,
                &rho_n,
                header.frame_number,
                header.rank,
                &header.prover,
                header.difficulty,
                header.fee_multiplier_vote,
                header.timestamp,
                &header.storage_attestation_root,
                quil_execution::global_intrinsic::frame_header::fee_total_from_bytes(
                    &header.fee_total,
                ),
                &header.settlements,
                &header.accumulator,
                &header.spends,
            );
            if expected != header.output {
                return Err(QuilError::Crypto(
                    "storage frame: deterministic output does not match header".into(),
                ));
            }

            // Timestamp sanity. Although `timestamp` is bound into
            // the deterministic output, a malicious leader can still stamp
            // an arbitrary value and have the committee certify it unless voters
            // reject out-of-range timestamps before signing.
            //
            // Two independent bounds:
            //  * Future bound (wall clock, Bitcoin-style ±tolerance). The window
            //    is far wider than any honest clock skew, so honest leaders never
            //    trip it, and catch-up replay of already-finalized frames — whose
            //    timestamps are in the PAST — always passes. A strict deterministic
            //    verdict isn't required here (borderline-future frames don't occur
            //    honestly), which is the standard approach for block timestamps.
            //  * Backdating bound against the consensus-certified anchored global
            //    frame, applied ONLY when that anchor carries a real timestamp.
            //    This is deterministic (resolved from our own clock store) and is
            //    skipped for timestampless genesis anchors (global frame with
            //    timestamp 0), which otherwise have no meaningful time reference.
            if header.timestamp <= 0 {
                return Err(QuilError::InvalidArgument(
                    "storage frame: non-positive timestamp".into(),
                ));
            }
            const MAX_FUTURE_MS: i64 = 2 * 60 * 60 * 1000; // 2h ahead of wall clock
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            if now_ms > 0 && header.timestamp > now_ms.saturating_add(MAX_FUTURE_MS) {
                return Err(QuilError::InvalidArgument(format!(
                    "storage frame: timestamp {} too far in the future (now {}, >{}ms)",
                    header.timestamp, now_ms, MAX_FUTURE_MS,
                )));
            }
            const MAX_BEHIND_MS: i64 = 60 * 60 * 1000; // 1h behind the anchor
            if global_timestamp > 0
                && header.timestamp < global_timestamp.saturating_sub(MAX_BEHIND_MS)
            {
                return Err(QuilError::InvalidArgument(format!(
                    "storage frame: timestamp {} too far behind anchored global frame {} (>{}ms)",
                    header.timestamp, global_timestamp, MAX_BEHIND_MS,
                )));
            }
        } else {
            // Genesis / no global anchor. App-shard frames use NO VDF at all
            // (removed): recompute the deterministic output with a ZERO-ANCHOR ρ_N
            // (`derive_storage_beacon(0, &[])`, matching the producer) and require
            // it to match the header — the same check as the storage branch above,
            // minus the ρ_N global anchor which does not exist pre-global-chain.
            let rho_n = quil_crypto::porep::derive_storage_beacon(0, &[]);
            let expected = quil_crypto::porep::deterministic_app_frame_output(
                &header.parent_selector,
                &header.requests_root,
                &header.state_roots,
                &rho_n,
                header.frame_number,
                header.rank,
                &header.prover,
                header.difficulty,
                header.fee_multiplier_vote,
                header.timestamp,
                &header.storage_attestation_root,
                quil_execution::global_intrinsic::frame_header::fee_total_from_bytes(
                    &header.fee_total,
                ),
                &header.settlements,
                &header.accumulator,
                &header.spends,
            );
            if expected != header.output {
                return Err(QuilError::Crypto(
                    "genesis app-shard frame: deterministic output does not match header".into(),
                ));
            }
        }

        // 2. Committee authentication is required for every finalized
        // post-genesis frame. Recomputing the public deterministic digest alone
        // does not authenticate a frame. Genesis has no signature. The error
        // names the frame, so it can be fetched from an archive for review.
        if require_signature
            && header.frame_number != 0
            && header.public_key_signature_bls48581.is_none()
        {
            return Err(QuilError::InvalidArgument(format!(
                "app shard frame {} (parent selector {}) missing BLS signature \
                 (post-genesis frames must be signed)",
                header.frame_number,
                hex::encode(&header.parent_selector),
            )));
        }
        // A commonware-simplex-finalized shard frame carries the simplex
        // FINALIZATION certificate (magic-prefixed) in the sig field's
        // `signature` bytes. Verify it against the authorized historical session
        // over `poseidon(output)`; unmanaged apps retain the legacy namespace,
        // mirroring the global reward path (`prover_shard_update.rs`) and the
        // finalize-side attach in `app_engine::handle_cw_finalized_frame`. This
        // is how a follower / archive (non-committee member) accepts a CW frame.
        let cw_cert: Option<&[u8]> = header
            .public_key_signature_bls48581
            .as_ref()
            .and_then(|s| quil_cw_consensus::app_cert::unwrap_cert_from_header(&s.signature));
        // Without a handoff policy a node may hold no GLOBAL cursor; nothing
        // is managed then, so frames verify as legacy ones.
        let handoff_view = || match &self.handoff_authority {
            Some(crdt) => crate::app_handoff::committed_view(crdt),
            None => Ok(None),
        };
        if cw_cert.is_none()
            && (require_signature || header.public_key_signature_bls48581.is_some())
        {
            self.refuse_legacy_after_flag_day(header)?;
            if let Some(view) = handoff_view()? {
                quil_execution::global_intrinsic::handoff::frames::require_legacy_allowed(
                    &view,
                    &header.address,
                    header.frame_number,
                )?;
            }
        }
        if let Some(cert_bytes) = cw_cert {
            let output_digest = quil_crypto::poseidon::hash_bytes_to_32(&header.output)?;
            let authorized = if let Some(view) = handoff_view()? {
                use quil_execution::global_intrinsic::handoff::frames;
                frames::verify_history(
                    &view,
                    &frames::FrameClaim {
                        filter: &header.address,
                        frame: header.frame_number,
                        view: header.rank,
                        parent: &header.parent_selector,
                        digest: output_digest,
                    },
                    cert_bytes,
                )?
                .is_some()
            } else {
                false
            };
            if !authorized {
                if quil_cw_consensus::app_cert::unverified_finalization_epoch(cert_bytes) != Some(0)
                {
                    return Err(QuilError::ExecutionUnavailable(
                        "app session certificate requires authenticated global authorization"
                            .into(),
                    ));
                }
                self.refuse_legacy_after_flag_day(header)?;
                let verified = self.verify_legacy_certificate(header, cert_bytes, output_digest)?;
                if verified.finalization.proposal.round.view().get() != header.rank {
                    return Err(QuilError::InvalidSignature(
                        "app header rank differs from certified view".into(),
                    ));
                }
            }
        } else if let Some(sig) = header.public_key_signature_bls48581.as_ref() {
            let Some(pk) = sig.public_key.as_ref() else {
                return Err(QuilError::InvalidArgument(
                    "signature has no public key".into(),
                ));
            };

            let participant_indices: Vec<usize> =
                quil_consensus::bitmask::set_bit_indices(&sig.bitmask).collect();

            // Committee epoch is GLOBAL-frame-defined — reconstruct it at the
            // frame's stamped `global_frame_number` (the proposer's `anchor_gfn`),
            // NOT the app-shard-local `frame_number` (unrelated to global). Using
            // the app-shard counter here compared app-shard epochs to the
            // proposer's global epoch → committee/index mismatch on verify.
            let committee_frame = if header.global_frame_number > 0 {
                header.global_frame_number
            } else {
                header.frame_number // genesis/legacy: no anchor, epoch 0 either way
            };
            let active = self
                .prover_registry
                .get_active_provers(&header.address, committee_frame)?;

            // Generate a throwaway key pair once — Go does this via
            // `blsConstructor.New()`. The throwaway signature bytes
            // are used as placeholder signatures in the aggregation
            // call because it only consumes them to derive keys.
            let (_throwaway_signer, throwaway_public) = self
                .bls_constructor
                .new_key()
                .map_err(|e| QuilError::Crypto(format!("throwaway key: {}", e)))?;

            let mut active_public_keys: Vec<&[u8]> = Vec::new();
            let mut throwaway_list: Vec<&[u8]> = Vec::new();
            for (i, prover) in active.iter().enumerate() {
                if participant_indices.contains(&i) {
                    active_public_keys.push(&prover.public_key);
                    throwaway_list.push(&throwaway_public);
                }
            }

            let aggregate = self
                .bls_constructor
                .aggregate(&active_public_keys, &throwaway_list)
                .map_err(|e| QuilError::Crypto(format!("aggregate: {}", e)))?;
            if aggregate.public_key != pk.key_value {
                debug!(
                    frame_number = header.frame_number,
                    address = %hex::encode(&header.address),
                    expected = %hex::encode(&pk.key_value),
                    actual = %hex::encode(&aggregate.public_key),
                    bitmask = %hex::encode(&sig.bitmask),
                    "could not verify aggregated keys"
                );
                return Err(QuilError::Crypto("could not verify aggregated keys".into()));
            }

            // BLS signature verification. See the matching comment in
            // `BlsGlobalFrameValidator::validate` — the aggregate-key
            // consistency check alone doesn't prove `sig.signature`
            // is a valid signature under the aggregate key. Without
            // this an attacker pairs a real-subset bitmask + matching
            // aggregate pubkey with arbitrary signature bytes.
            match self.frame_prover.verify_frame_header_signature(
                header,
                self.bls_constructor.as_ref(),
                None,
            ) {
                Ok(true) => {}
                Ok(false) => {
                    debug!(
                        frame_number = header.frame_number,
                        address = %hex::encode(&header.address),
                        "app shard frame BLS signature rejected"
                    );
                    return Err(QuilError::Crypto(
                        "app shard frame BLS signature rejected".into(),
                    ));
                }
                Err(e) => {
                    debug!(
                        frame_number = header.frame_number,
                        address = %hex::encode(&header.address),
                        error = %e,
                        "app shard frame BLS signature errored"
                    );
                    return Err(QuilError::Crypto(format!(
                        "app shard frame BLS signature: {}",
                        e
                    )));
                }
            }
        }

        // Storage-attestation verification (full-frame holder / committee
        // member): recompute the committed root from the carried openings,
        // re-verify possession 100%, and cross-check every opening against the
        // member's registered leaf root for the active epoch. Skipped when the
        // header carries no storage attestation (pre-fork frames) or no clock
        // store is attached (the beacon source).
        // Hash storage proofs (decided 2026-10-21): a frame commits one root
        // its proposer's epoch proof proves later and carries no openings;
        // nothing here can check the root without the proposer's replica.
        // The commitment names its beacon frame, at or after the anchor
        // (`storage_seat::encode_commitment`).
        let hash_epoch = header.global_frame_number > 0
            && quil_types::consensus::hash_storage_proofs_at(
                quil_types::consensus::epoch_for_frame(header.global_frame_number),
            );
        if hash_epoch {
            let canonical = quil_execution::global_intrinsic::storage_seat::commitment_acceptable(
                &header.storage_attestation_root,
                header.global_frame_number,
            );
            let carries_openings = frame
                .storage_attestation
                .as_ref()
                .is_some_and(|a| !a.openings.is_empty());
            if !canonical || carries_openings {
                return Err(QuilError::Crypto(
                    "app shard frame storage attestation rejected: a hash-proof epoch's frame commits one \
                     canonical openings root with its beacon frame, at or after its anchor, and carries no \
                     openings".into(),
                ));
            }
        }
        if verify_storage && !hash_epoch && !header.storage_attestation_root.is_empty() {
            if let Some(clock_store) = self.clock_store.as_ref() {
                let global = clock_store
                    .get_global_clock_frame_header(header.global_frame_number)
                    .map_err(|e| {
                        QuilError::Crypto(format!(
                            "storage attestation: global frame {} unavailable: {}",
                            header.global_frame_number,
                            read_failure(&e).unwrap_or_else(|| e.to_string())
                        ))
                    })?;
                let global_output = global.output.clone();
                let rho_n = quil_crypto::porep::derive_storage_beacon(
                    header.global_frame_number,
                    &global_output,
                );
                let active_epoch =
                    quil_types::consensus::epoch_for_frame(header.global_frame_number);
                let attestation = frame.storage_attestation.clone().unwrap_or_default();
                let bitmask = header
                    .public_key_signature_bls48581
                    .as_ref()
                    .map(|s| s.bitmask.clone())
                    .unwrap_or_default();
                let registration_root: Option<[u8; 32]> =
                    global.prover_tree_commitment.as_slice().try_into().ok();
                let lookup_error = std::cell::RefCell::new(None);
                let verdict = quil_crypto::porep::explain_frame_storage_attestation_registered(
                    &header.storage_attestation_root,
                    &attestation,
                    header.frame_number,
                    &rho_n,
                    &bitmask,
                    // Must match the poly_size every producer/audit/encode site
                    // uses (app_glue, app_shard_metadata, prover_pipeline,
                    // intrinsic reward audit). derive_challenge_index folds
                    // poly_size into both the challenge point and the modulus, so
                    // a mismatch here re-derives different points than the producer
                    // and rejects every storage-bearing frame. The crypto-layer
                    // sdr::BLOCK_POLY_SIZE (256) is the SDR block partition, NOT the
                    // consensus opening domain.
                    quil_types::consensus::STORAGE_BLOCK_POLY_SIZE,
                    active_epoch,
                    |member: &[u8], leaf_id: &[u8], epoch: u64| match self.storage_registration(
                        registration_root,
                        member,
                        leaf_id,
                        epoch,
                    ) {
                        Ok(value) => value,
                        Err(error) => {
                            *lookup_error.borrow_mut() = Some(error);
                            None
                        }
                    },
                );
                if let Some(error) = lookup_error.into_inner() {
                    return Err(error);
                }
                if let Err(reason) = verdict {
                    return Err(QuilError::Crypto(format!(
                        "app shard frame storage attestation rejected: {reason}"
                    )));
                }
            } else {
                // No beacon source (e.g. the archive-ingest validator): skip —
                // the storage attestation is verified by full-frame holders on
                // the gossip path, and the archive re-materializes the frame.
                debug!(
                    frame_number = header.frame_number,
                    address = %hex::encode(&header.address),
                    "storage attestation present but no clock store — skipping storage verification"
                );
            }
        }

        debug!(
            frame_number = header.frame_number,
            address = %hex::encode(&header.address),
            parent_selector = %hex::encode(&header.parent_selector),
            "app shard frame verification passed"
        );
        Ok(true)
    }

    /// Gate an inbound **proposal**: structure, deterministic output and storage
    /// attestation validation (and any
    /// signature that is present), but the committee quorum signature is NOT
    /// required — a proposed frame is not yet certified. The proposer's
    /// authenticity is verified separately by `gate_proposal`/`validate_vote`.
    pub fn validate_proposal(&self, frame: &AppShardFrame) -> Result<bool> {
        self.validate_with(frame, false)
    }

    /// Validate a **certified** frame whose storage registrations no archive
    /// retains any longer: its quorum certificate, structure and output are
    /// checked, its possession proof is not. The quorum verified possession
    /// when it certified the frame, and GLOBAL credited it then. A shard halted
    /// past the archives' retention could otherwise never be recovered: its
    /// members re-check the head's registrations at the historical GLOBAL root
    /// before starting consensus, and every sync anchor is that same head.
    pub fn validate_certified_without_storage(&self, frame: &AppShardFrame) -> Result<bool> {
        self.validate_with_mode(frame, true, false)
    }

    /// Whether `frame` is fee vote fence evidence GLOBAL can take
    /// (`quil_execution::global_intrinsic::handoff::fee_fence`): it votes out
    /// of bounds at its anchor, and its certificate, structure and output
    /// validate as a certified frame's do but for that vote. Its possession
    /// proof is not checked: GLOBAL never executes the frame.
    pub fn validate_fee_fence_evidence(&self, frame: &AppShardFrame) -> Result<bool> {
        let Some(header) = frame.header.as_ref() else {
            return Ok(false);
        };
        if !quil_execution::fee_vote::fee_vote_out_of_bounds_at(
            header.global_frame_number,
            header.fee_multiplier_vote,
        ) {
            return Ok(false);
        }
        self.validate_checked(frame, true, false, false)
    }

    /// The same for a frame final only through its certified child, which the
    /// caller has authenticated (see [`Self::prepare_storage_history_of_linked`]):
    /// structure and output, no certificate of its own, no possession proof.
    pub fn validate_linked_without_storage(&self, frame: &AppShardFrame) -> Result<bool> {
        self.validate_with_mode(frame, false, false)
    }

    /// Whether `frame` is the frame GLOBAL committed for its shard at its
    /// number, by the digest of its output
    /// ([`crate::app_handoff::committed_or_sealed_digest`]), a sealed last
    /// frame below a later session boundary included:
    /// GLOBAL verified that frame's certificate, or the seal that made it
    /// final, so it is authenticated without a certificate of its own.
    /// False without a handoff authority.
    pub fn committed_by_global(&self, frame: &AppShardFrame) -> bool {
        let (Some(global), Some(header)) = (self.handoff_authority.as_ref(), frame.header.as_ref())
        else {
            return false;
        };
        let Ok(digest) = quil_crypto::poseidon::hash_bytes_to_32(&header.output) else {
            return false;
        };
        crate::app_handoff::committed_or_sealed_digest(global, &header.address, header.frame_number)
            .ok()
            .flatten()
            == Some(digest)
    }

    /// A notarized frame used as the parent of the next proposal (a private
    /// parent and its unfinalized ancestors): validated as a proposal, and
    /// without possession when the only failure is a registration this node
    /// no longer holds. The notarizing quorum verified possession. After a
    /// restart a shard's unfinalized frames can be hours old; without this,
    /// every member refuses them ("historical storage registration
    /// unavailable") and abstains.
    pub fn validate_notarized_parent(&self, frame: &AppShardFrame) -> Result<bool> {
        match self.validate_with(frame, false) {
            Err(QuilError::ExecutionUnavailable(message))
                if message.starts_with(HISTORY_UNAVAILABLE) =>
            {
                self.validate_with_mode(frame, false, false)
            }
            other => other,
        }
    }
}

/// Whether `root` commits to no requests: all zeros, at the forest (32-byte)
/// or legacy (64-byte) width.
pub(crate) fn commits_no_requests(root: &[u8]) -> bool {
    matches!(root.len(), 32 | 64) && root.iter().all(|&byte| byte == 0)
}

/// Whether `frame` carried no requests and comes without the storage
/// attestation its body would carry: an empty frame rebuilt from the
/// certified header a GLOBAL frame carries, which is all archives hold of
/// some frames (`prover_tree_syncer::rebuild_from_carried_header`), when
/// that header holds no attestation either (the member that submitted it
/// held none; one rebuilt with the attestation is validated in full). Its
/// possession proof cannot be verified here, and need not be: the quorum
/// verified it when it certified the frame. The certificate binds the
/// output and the output binds the empty requests root, so such a frame is
/// validated by [`BlsAppFrameValidator::validate_certified_without_storage`];
/// a frame with requests, or without a certificate, gets no exception.
pub(crate) fn empty_without_attestation(frame: &AppShardFrame) -> bool {
    frame.storage_attestation.is_none()
        && frame.requests.is_empty()
        && frame
            .header
            .as_ref()
            .is_some_and(|header| commits_no_requests(&header.requests_root))
}

impl AppFrameValidator for BlsAppFrameValidator {
    /// Validate a **finalized** frame: full quorum signature required.
    fn validate(&self, frame: &AppShardFrame) -> Result<bool> {
        self.validate_with(frame, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_app_frame_links_only_to_the_parent_its_selector_names() {
        use quil_types::proto::global::FrameHeader;
        let parent = FrameHeader {
            address: vec![1; 32],
            frame_number: 66,
            rank: 66,
            output: vec![6; 32],
            ..Default::default()
        };
        let selector = quil_crypto::poseidon::hash_bytes_to_32(&parent.output)
            .unwrap()
            .to_vec();
        let child = FrameHeader {
            address: vec![1; 32],
            frame_number: 67,
            rank: 68,
            parent_selector: selector,
            ..Default::default()
        };
        assert!(app_frame_links_to_child(&parent, &child));
        for bad in [
            FrameHeader {
                address: vec![2; 32],
                ..child.clone()
            },
            FrameHeader {
                frame_number: 68,
                ..child.clone()
            },
            FrameHeader {
                rank: 66,
                ..child.clone()
            },
            FrameHeader {
                parent_selector: vec![0; 32],
                ..child.clone()
            },
        ] {
            assert!(!app_frame_links_to_child(&parent, &bad));
        }
    }

    fn replay_chain() -> Vec<AppShardFrame> {
        let mut frames = Vec::new();
        for number in 10..14 {
            let selector = frames
                .last()
                .map(|parent: &AppShardFrame| {
                    quil_crypto::poseidon::hash_bytes_to_32(&parent.header.as_ref().unwrap().output)
                        .unwrap()
                        .to_vec()
                })
                .unwrap_or_default();
            frames.push(AppShardFrame {
                header: Some(quil_types::proto::global::FrameHeader {
                    address: vec![1; 32],
                    frame_number: number,
                    rank: number * 2,
                    output: vec![number as u8; 32],
                    parent_selector: selector,
                    ..Default::default()
                }),
                ..Default::default()
            });
        }
        frames
    }

    #[test]
    fn replay_chain_authenticates_all_ancestors_before_replay() {
        let frames = replay_chain();
        let mut seen = Vec::new();
        validate_archive_replay_chain(
            &frames[0],
            &frames[1..],
            |terminal| Ok(terminal.header.as_ref().unwrap().frame_number == 13),
            |parent| {
                seen.push(parent.header.as_ref().unwrap().frame_number);
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(seen, [12, 11, 10]);
        assert!(validate_archive_replay_chain(
            &frames[0],
            &frames[1..],
            |_| Ok(false),
            |_| panic!("must not trust ancestors without a certificate")
        )
        .is_err());
        assert!(validate_archive_replay_chain(
            &frames[0],
            &frames[1..],
            |_| Err(QuilError::InvalidSignature(
                "wrong historical session".into()
            )),
            |_| panic!("must not trust a wrong-session certificate")
        )
        .is_err());
    }

    #[test]
    fn replay_chain_rejects_bad_links_and_intermediate_bodies() {
        let frames = replay_chain();
        for index in 1..frames.len() {
            for change in 0..4 {
                let mut bad = frames.clone();
                let header = bad[index].header.as_mut().unwrap();
                match change {
                    0 => header.address = vec![2; 32],
                    1 => header.frame_number += 1,
                    2 => header.rank = 0,
                    _ => header.parent_selector = vec![0; 32],
                }
                assert!(validate_archive_replay_chain(
                    &bad[0],
                    &bad[1..],
                    |_| Ok(true),
                    |_| Ok(true)
                )
                .is_err());
            }
        }
        for invalid in 10..13 {
            assert!(validate_archive_replay_chain(
                &frames[0],
                &frames[1..],
                |_| Ok(true),
                |parent| Ok(parent.header.as_ref().unwrap().frame_number != invalid)
            )
            .is_err());
        }
    }

    #[test]
    fn replay_chain_rejects_empty_overlong_and_oversized_inputs_before_verification() {
        let frames = replay_chain();
        for descendants in [
            Vec::new(),
            vec![frames[1].clone(); MAX_REPLAY_DESCENDANTS + 1],
        ] {
            assert!(validate_archive_replay_chain(
                &frames[0],
                &descendants,
                |_| panic!("bounds checked first"),
                |_| panic!("bounds checked first")
            )
            .is_err());
        }
        let mut oversized = frames[0].clone();
        oversized.header.as_mut().unwrap().output = vec![0; MAX_REPLAY_FRAME_BYTES];
        assert!(validate_archive_replay_chain(
            &oversized,
            &frames[1..],
            |_| panic!("byte limit checked first"),
            |_| panic!("byte limit checked first")
        )
        .is_err());
    }

    /// `frame` with a body of `bytes`, and a certificate of `certificate`
    /// bytes if any.
    fn weighing(mut frame: AppShardFrame, bytes: usize, certificate: usize) -> AppShardFrame {
        let header = frame.header.as_mut().unwrap();
        header.settlements = vec![1; bytes];
        header.public_key_signature_bls48581 =
            (certificate > 0).then(|| quil_types::proto::keys::Bls48581AggregateSignature {
                signature: quil_cw_consensus::app_cert::wrap_cert_for_header(&vec![2; certificate]),
                ..Default::default()
            });
        frame
    }

    fn replays(frames: &[AppShardFrame]) -> bool {
        validate_archive_replay_chain(&frames[0], &frames[1..], |_| Ok(true), |_| Ok(true)).is_ok()
    }

    /// The frames of a chain are bounded one by one: together they may weigh
    /// more than any of them may.
    #[test]
    fn a_replay_chain_of_large_uncertified_frames_is_taken() {
        let frames = replay_chain();
        let chain = [
            weighing(frames[0].clone(), 9 << 20, 0),
            weighing(frames[1].clone(), 9 << 20, 0),
            weighing(frames[2].clone(), 9 << 20, 1 << 20),
        ];
        assert!(replays(&chain), "REPLAY-CHAIN-TOTAL");
    }

    /// A frame at the size members can vote on replays with the certificate
    /// it gained; one byte more of the frame, or a certificate its decoder
    /// refuses, does not.
    #[test]
    fn a_replayed_frame_is_measured_as_it_was_voted_on() {
        let frames = replay_chain();
        let empty = weighing(frames[1].clone(), 9 << 20, 0).encoded_len() - (9 << 20);
        let most = MAX_REPLAY_FRAME_BYTES - empty;
        let at_most = weighing(frames[1].clone(), most, 0);
        assert_eq!(at_most.encoded_len(), MAX_REPLAY_FRAME_BYTES);
        for certificate in [0, 1, 700, 1_800_000] {
            for (body, fits) in [(most, true), (most + 1, false)] {
                let terminal = weighing(frames[1].clone(), body, certificate);
                assert_eq!(
                    replays(&[frames[0].clone(), terminal]),
                    fits,
                    "REPLAY-AS-VOTED: a body of {body} with a certificate of {certificate}"
                );
            }
        }
        let padded = quil_cw_consensus::handoff::MAX_RECORD_BYTES + 1;
        let terminal = weighing(frames[1].clone(), 9, padded);
        assert!(
            !replays(&[frames[0].clone(), terminal]),
            "REPLAY-CERTIFICATE: a certificate no decoder reads was held"
        );
    }

    #[test]
    fn global_frame_nil_header_rejected() {
        use quil_types::proto::global::GlobalFrame;
        let v = BlsGlobalFrameValidator::new(
            Arc::new(StubProverRegistry::default()),
            Arc::new(StubBls::default()),
            Arc::new(StubFrameProver::default()),
        );
        let empty = GlobalFrame {
            header: None,
            requests: Vec::new(),
        };
        assert!(v.validate(&empty).is_err());
    }

    #[test]
    fn global_frame_wrong_output_length_rejected() {
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
        let v = BlsGlobalFrameValidator::new(
            Arc::new(StubProverRegistry::default()),
            Arc::new(StubBls::default()),
            Arc::new(StubFrameProver::default()),
        );
        let header = GlobalFrameHeader {
            output: vec![0u8; 100], // wrong
            ..Default::default()
        };
        let frame = GlobalFrame {
            header: Some(header),
            requests: Vec::new(),
        };
        let err = v.validate(&frame).unwrap_err();
        assert!(err.to_string().contains("invalid output length"));
    }

    #[test]
    fn global_frame_genesis_passes_without_signature() {
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
        let v = BlsGlobalFrameValidator::new(
            Arc::new(StubProverRegistry::default()),
            Arc::new(StubBls::default()),
            Arc::new(StubFrameProver::default()),
        );
        let header = GlobalFrameHeader {
            output: vec![0u8; GLOBAL_FRAME_OUTPUT_LEN],
            frame_number: 0,
            ..Default::default()
        };
        let frame = GlobalFrame {
            header: Some(header),
            requests: Vec::new(),
        };
        assert!(v.validate(&frame).unwrap());
    }

    #[test]
    fn app_frame_missing_state_roots_rejected() {
        use quil_types::proto::global::{AppShardFrame, FrameHeader};
        let v = BlsAppFrameValidator::new(
            Arc::new(StubProverRegistry::default()),
            Arc::new(StubBls::default()),
            Arc::new(StubFrameProver::default()),
        );
        let header = FrameHeader {
            address: vec![0x01; 32],
            state_roots: vec![vec![0u8; 64], vec![0u8; 64]], // wrong count
            ..Default::default()
        };
        let frame = AppShardFrame {
            header: Some(header),
            requests: Vec::new(),
            storage_attestation: None,
        };
        let err = v.validate(&frame).unwrap_err();
        assert!(err.to_string().contains("invalid state roots count"));
    }

    #[test]
    fn global_frame_post_genesis_without_signature_rejected() {
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
        let v = BlsGlobalFrameValidator::new(
            Arc::new(StubProverRegistry::default()),
            Arc::new(StubBls::default()),
            Arc::new(StubFrameProver::default()),
        );
        let header = GlobalFrameHeader {
            output: vec![0u8; GLOBAL_FRAME_OUTPUT_LEN],
            frame_number: 5,
            public_key_signature_bls48581: None,
            ..Default::default()
        };
        let frame = GlobalFrame {
            header: Some(header),
            requests: Vec::new(),
        };
        let err = v.validate(&frame).unwrap_err();
        assert!(err.to_string().contains("no bls signature"));
    }

    #[test]
    fn global_frame_empty_signature_bytes_rejected() {
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
        use quil_types::proto::keys::{Bls48581AggregateSignature, Bls48581g2PublicKey};
        let v = BlsGlobalFrameValidator::new(
            Arc::new(StubProverRegistry::default()),
            Arc::new(StubBls::default()),
            Arc::new(StubFrameProver::default()),
        );
        let header = GlobalFrameHeader {
            output: vec![0u8; GLOBAL_FRAME_OUTPUT_LEN],
            frame_number: 5,
            public_key_signature_bls48581: Some(Bls48581AggregateSignature {
                signature: Vec::new(), // empty signature
                public_key: Some(Bls48581g2PublicKey {
                    key_value: vec![0x01u8; 96],
                }),
                bitmask: vec![0x01],
            }),
            ..Default::default()
        };
        let frame = GlobalFrame {
            header: Some(header),
            requests: Vec::new(),
        };
        let err = v.validate(&frame).unwrap_err();
        assert!(err.to_string().contains("signature or public key is nil"));
    }

    /// A publication's prover root is readable before the registry it brings:
    /// a frame its new committee signed is refused until both are.
    #[test]
    fn a_committee_the_registry_does_not_hold_yet_is_refused() {
        use quil_types::consensus::{ProverAllocationInfo, ProverInfo, ProverStatus};
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
        use quil_types::proto::keys::{Bls48581AggregateSignature, Bls48581g2PublicKey};
        let member = |id: u8| ProverInfo {
            public_key: vec![id; 4],
            address: vec![id; 32],
            status: ProverStatus::Active,
            kick_frame_number: 0,
            allocations: vec![ProverAllocationInfo {
                status: ProverStatus::Active,
                confirmation_filter: Vec::new(),
                rejection_filter: Vec::new(),
                join_frame_number: 0,
                leave_frame_number: 0,
                pause_frame_number: 0,
                resume_frame_number: 0,
                kick_frame_number: 0,
                join_confirm_frame_number: 0,
                join_reject_frame_number: 0,
                leave_confirm_frame_number: 0,
                leave_reject_frame_number: 0,
                last_active_frame_number: 0,
                last_signed_frame_number: 0,
                epoch: 0,
                ring: 0,
                vertex_address: vec![id; 32],
            }],
            available_storage: 0,
            seniority: 0,
            delegate_address: Vec::new(),
        };
        let registry = Arc::new(quil_execution::prover_registry::SharedProverRegistry::new());
        registry.write_for_tests(|registry| registry.insert_prover_for_tests(member(1)));
        let validator = BlsGlobalFrameValidator::new(
            registry.clone(),
            Arc::new(StubBls { joins_keys: true }),
            Arc::new(StubFrameProver),
        );
        let frame = GlobalFrame {
            header: Some(GlobalFrameHeader {
                output: vec![0; GLOBAL_FRAME_OUTPUT_LEN],
                frame_number: 5,
                public_key_signature_bls48581: Some(Bls48581AggregateSignature {
                    signature: vec![0xAA; 74],
                    public_key: Some(Bls48581g2PublicKey {
                        key_value: [[1; 4], [2; 4]].concat(),
                    }),
                    bitmask: vec![0b11],
                }),
                ..Default::default()
            }),
            requests: Vec::new(),
        };
        let refused = validator.validate(&frame);
        assert!(
            refused.as_ref().is_err_and(|error| error
                .to_string()
                .contains("could not verify aggregated keys")),
            "a committee the registry does not hold was accepted: {refused:?}"
        );
        registry.write_for_tests(|registry| registry.insert_prover_for_tests(member(2)));
        assert!(validator.validate(&frame).unwrap());
    }

    #[test]
    fn global_frame_empty_bitmask_rejected() {
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
        use quil_types::proto::keys::{Bls48581AggregateSignature, Bls48581g2PublicKey};
        let v = BlsGlobalFrameValidator::new(
            Arc::new(StubProverRegistry::default()),
            Arc::new(StubBls::default()),
            Arc::new(StubFrameProver::default()),
        );
        let header = GlobalFrameHeader {
            output: vec![0u8; GLOBAL_FRAME_OUTPUT_LEN],
            frame_number: 5,
            public_key_signature_bls48581: Some(Bls48581AggregateSignature {
                signature: vec![0xAAu8; 74],
                public_key: Some(Bls48581g2PublicKey {
                    key_value: vec![0x01u8; 96],
                }),
                bitmask: Vec::new(), // empty bitmask
            }),
            ..Default::default()
        };
        let frame = GlobalFrame {
            header: Some(header),
            requests: Vec::new(),
        };
        let err = v.validate(&frame).unwrap_err();
        assert!(err.to_string().contains("bitmask is nil"));
    }

    #[test]
    fn app_frame_empty_address_rejected() {
        use quil_types::proto::global::{AppShardFrame, FrameHeader};
        let v = BlsAppFrameValidator::new(
            Arc::new(StubProverRegistry::default()),
            Arc::new(StubBls::default()),
            Arc::new(StubFrameProver::default()),
        );
        let header = FrameHeader {
            address: Vec::new(), // empty
            state_roots: vec![vec![0u8; 64]; 4],
            ..Default::default()
        };
        let frame = AppShardFrame {
            header: Some(header),
            requests: Vec::new(),
            storage_attestation: None,
        };
        let err = v.validate(&frame).unwrap_err();
        assert!(err.to_string().contains("address is empty"));
    }

    #[test]
    fn app_frame_bad_state_root_length_rejected() {
        use quil_types::proto::global::{AppShardFrame, FrameHeader};
        let v = BlsAppFrameValidator::new(
            Arc::new(StubProverRegistry::default()),
            Arc::new(StubBls::default()),
            Arc::new(StubFrameProver::default()),
        );
        let header = FrameHeader {
            address: vec![0x01u8; 32],
            // correct count (4) but one root is the wrong length.
            state_roots: vec![vec![0u8; 64], vec![0u8; 64], vec![0u8; 10], vec![0u8; 64]],
            ..Default::default()
        };
        let frame = AppShardFrame {
            header: Some(header),
            requests: Vec::new(),
            storage_attestation: None,
        };
        let err = v.validate(&frame).unwrap_err();
        assert!(err.to_string().contains("invalid state root length"));
    }

    #[test]
    fn app_frame_nil_header_rejected() {
        use quil_types::proto::global::AppShardFrame;
        let v = BlsAppFrameValidator::new(
            Arc::new(StubProverRegistry::default()),
            Arc::new(StubBls::default()),
            Arc::new(StubFrameProver::default()),
        );
        let frame = AppShardFrame {
            header: None,
            requests: Vec::new(),
            storage_attestation: None,
        };
        assert!(v.validate(&frame).is_err());
    }

    #[test]
    fn app_frame_post_genesis_without_signature_rejected() {
        use quil_types::proto::global::{AppShardFrame, FrameHeader};
        let v = BlsAppFrameValidator::new(
            Arc::new(StubProverRegistry::default()),
            Arc::new(StubBls::default()),
            Arc::new(StubFrameProver::default()),
        );
        let mut header = FrameHeader {
            address: vec![0x01u8; 32],
            state_roots: vec![vec![0u8; 64]; 4],
            frame_number: 3,
            public_key_signature_bls48581: None,
            ..Default::default()
        };
        // App-shard frames use NO VDF: the (genesis, global_frame_number==0)
        // verify path recomputes the deterministic zero-anchor ρ_N output and
        // requires it to match. Stamp the correct output so validation gets PAST
        // the output check and reaches the BLS-signature requirement this test
        // exercises. (Previously this hit the now-removed VDF branch.)
        let rho_n = quil_crypto::porep::derive_storage_beacon(0, &[]);
        header.output = quil_crypto::porep::deterministic_app_frame_output(
            &header.parent_selector,
            &header.requests_root,
            &header.state_roots,
            &rho_n,
            header.frame_number,
            header.rank,
            &header.prover,
            header.difficulty,
            header.fee_multiplier_vote,
            header.timestamp,
            &header.storage_attestation_root,
            quil_execution::global_intrinsic::frame_header::fee_total_from_bytes(&header.fee_total),
            &header.settlements,
            &header.accumulator,
            &header.spends,
        );
        let frame = AppShardFrame {
            header: Some(header),
            requests: Vec::new(),
            storage_attestation: None,
        };
        let err = v.validate(&frame).unwrap_err();
        assert!(err.to_string().contains("missing BLS signature"));
        assert!(
            err.to_string().contains("app shard frame 3 "),
            "the error names the frame: {err}"
        );
    }

    #[test]
    fn validate_header_fields_rejects_empty_output() {
        use quil_types::proto::global::GlobalFrameHeader;
        let header = GlobalFrameHeader {
            output: Vec::new(),
            prover: vec![0x01u8; 32],
            ..Default::default()
        };
        let err = GlobalFrameVerifier::validate_header_fields(&header).unwrap_err();
        assert!(err.to_string().contains("empty output"));
    }

    #[test]
    fn validate_header_fields_rejects_empty_prover() {
        use quil_types::proto::global::GlobalFrameHeader;
        let header = GlobalFrameHeader {
            output: vec![0x01u8; 516],
            prover: Vec::new(),
            ..Default::default()
        };
        let err = GlobalFrameVerifier::validate_header_fields(&header).unwrap_err();
        assert!(err.to_string().contains("empty prover"));
    }

    #[test]
    fn validate_header_fields_rejects_nongenesis_empty_parent_selector() {
        use quil_types::proto::global::GlobalFrameHeader;
        let header = GlobalFrameHeader {
            output: vec![0x01u8; 516],
            prover: vec![0x01u8; 32],
            parent_selector: Vec::new(),
            frame_number: 7,
            ..Default::default()
        };
        let err = GlobalFrameVerifier::validate_header_fields(&header).unwrap_err();
        assert!(err.to_string().contains("empty parent selector"));
    }

    #[test]
    fn validate_header_fields_accepts_genesis_empty_parent_selector() {
        use quil_types::proto::global::GlobalFrameHeader;
        let header = GlobalFrameHeader {
            output: vec![0x01u8; 516],
            prover: vec![0x01u8; 32],
            parent_selector: Vec::new(),
            frame_number: 0,
            ..Default::default()
        };
        assert!(GlobalFrameVerifier::validate_header_fields(&header).is_ok());
    }

    #[test]
    fn decode_frame_rejects_garbage() {
        // Random bytes are not a valid protobuf GlobalFrame in general;
        // ensure the decode path surfaces a serialization error rather
        // than panicking.
        let res = GlobalFrameVerifier::decode_frame(&[0xFFu8; 8]);
        assert!(res.is_err());
    }

    // ---- gossip untrusted-source cert gate ----

    #[test]
    fn gossip_cert_gate_rejects_when_committee_empty() {
        use quil_types::proto::global::GlobalFrameHeader;
        // No committee configured ⇒ cannot authenticate a gossiped frame ⇒
        // must fail closed even if the frame otherwise looks fine.
        let v = GlobalFrameVerifier::with_bls(
            Arc::new(StubFrameProver::default()),
            Arc::new(StubBls::default()),
        );
        let header = GlobalFrameHeader {
            output: vec![0x01u8; 516],
            prover: vec![0x01u8; 32],
            ..Default::default()
        };
        assert!(!v.verify_global_finalization_cert(&header));
    }

    #[test]
    fn gossip_cert_gate_rejects_absent_and_garbage_cert() {
        use quil_types::proto::global::GlobalFrameHeader;
        use quil_types::proto::keys::{Bls48581AggregateSignature, Bls48581g2PublicKey};
        // Committee is set, so the ONLY thing standing between a forged frame and
        // acceptance is a real cert. A frame with no sig, and a frame with a
        // bogus (non-CWCT / unverifiable) sig, must both be rejected.
        let v = GlobalFrameVerifier::with_bls(
            Arc::new(StubFrameProver::default()),
            Arc::new(StubBls::default()),
        )
        .with_global_committee(vec![vec![0x09u8; 897]]);

        // (a) no signature field at all — the exact VDF-only forgery vector.
        let no_sig = GlobalFrameHeader {
            output: vec![0x01u8; 516],
            prover: vec![0x01u8; 32],
            ..Default::default()
        };
        assert!(
            !v.verify_global_finalization_cert(&no_sig),
            "a frame with no committee cert must be rejected on the gossip path"
        );

        // (b) a signature field that is not a valid CWCT cert (random bytes).
        let garbage_sig = GlobalFrameHeader {
            output: vec![0x01u8; 516],
            prover: vec![0x01u8; 32],
            public_key_signature_bls48581: Some(Bls48581AggregateSignature {
                public_key: Some(Bls48581g2PublicKey {
                    key_value: Vec::new(),
                }),
                signature: vec![0xAAu8; 128],
                bitmask: Vec::new(),
            }),
            ..Default::default()
        };
        assert!(
            !v.verify_global_finalization_cert(&garbage_sig),
            "a frame with a bogus/unverifiable cert must be rejected"
        );
    }

    #[test]
    fn a_certificate_of_a_later_epoch_is_named_and_still_refused() {
        use quil_cw_consensus::{
            _codec::Encode as _,
            _consensus::{
                simplex::types::Proposal,
                types::{Epoch, Round, View},
            },
            _crypto::sha256::Digest,
            app_cert::wrap_cert_for_header,
        };
        use quil_types::proto::{global::GlobalFrameHeader, keys::Bls48581AggregateSignature};
        // The epoch lookup reads the proposal prefix, which is all a
        // certificate of an unknown committee can be checked for.
        let cert = |epoch| {
            Proposal::new(
                Round::new(Epoch::new(epoch), View::new(43)),
                View::new(42),
                Digest([9; 32]),
            )
            .encode()
            .to_vec()
        };
        assert_eq!(
            newer_certificate_epoch(0, &cert(1)),
            Some(1),
            "the succession, on a build without it"
        );
        assert_eq!(newer_certificate_epoch(1, &cert(2)), Some(2));
        assert_eq!(
            newer_certificate_epoch(0, &cert(0)),
            None,
            "an invalid certificate of the expected epoch"
        );
        assert_eq!(
            newer_certificate_epoch(1, &cert(0)),
            None,
            "an older epoch is not an upgrade"
        );
        assert_eq!(newer_certificate_epoch(0, &[0xAA; 128]), None, "garbage");

        // The frame is refused as before.
        let v = GlobalFrameVerifier::with_bls(
            Arc::new(StubFrameProver::default()),
            Arc::new(StubBls::default()),
        )
        .with_global_committee(vec![vec![0x09u8; 897]]);
        let header = GlobalFrameHeader {
            frame_number: 5,
            output: vec![0x01u8; 516],
            prover: vec![0x01u8; 32],
            public_key_signature_bls48581: Some(Bls48581AggregateSignature {
                signature: wrap_cert_for_header(&cert(1)),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(v.committee_for_frame(5).0, 0);
        assert!(!v.verify_global_finalization_cert(&header));
    }

    #[test]
    fn the_newer_committee_warning_repeats_at_most_every_ten_minutes_with_a_count() {
        let frames = NewerCommitteeFrames::new();
        assert_eq!(frames.note(1_000), Some(1), "the first refusal warns");
        assert_eq!(frames.note(1_001), None);
        assert_eq!(frames.note(1_599), None);
        assert_eq!(
            frames.note(1_600),
            Some(3),
            "ten minutes later, with the refusals since"
        );
        assert_eq!(frames.note(1_601), None);
        assert_eq!(frames.note(2_200), Some(2));
    }

    #[test]
    fn requests_root_gate_binds_body_to_header() {
        use quil_types::proto::global::{GlobalFrameHeader, MessageBundle};
        let v = GlobalFrameVerifier::with_bls(
            Arc::new(StubFrameProver::default()),
            Arc::new(StubBls::default()),
        );
        // A header whose requests_root is the authentic root of an EMPTY body.
        let empty_root = crate::leader_provider::compute_global_requests_root(
            &[],
            &quil_tries::ShaInclusionProver,
        );
        let header = GlobalFrameHeader {
            output: vec![0x01u8; 516],
            prover: vec![0x01u8; 32],
            requests_root: empty_root,
            ..Default::default()
        };
        // Matching (empty) body ⇒ accept.
        assert!(v.verify_global_requests_root(&header, &[]));
        // A body swapped in under the SAME authenticated header ⇒ its root no
        // longer matches ⇒ reject (this is the forgery we're closing).
        let swapped = vec![MessageBundle::default()];
        assert!(
            !v.verify_global_requests_root(&header, &swapped),
            "a body that doesn't hash to the authenticated requests_root must be rejected"
        );
        // A header claiming a bogus root with an empty body ⇒ reject.
        let bad_header = GlobalFrameHeader {
            requests_root: vec![0xEEu8; 32],
            ..header.clone()
        };
        assert!(!v.verify_global_requests_root(&bad_header, &[]));
    }

    /// From the sync authentication frame on, a frame without any signature
    /// (a commonware proposal, or an ancestor finalized through a
    /// descendant) still validates on its VDF: callers treat it as
    /// uncertified.
    #[test]
    fn an_unsigned_frame_still_validates_from_the_sync_authentication_frame() {
        use quil_types::proto::global::GlobalFrameHeader;
        let v = GlobalFrameVerifier::with_bls(
            Arc::new(StubFrameProver::default()),
            Arc::new(StubBls::default()),
        )
        .with_global_committee(vec![vec![0x09u8; 897]]);
        let frame = GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: 907_920,
                output: vec![0x01u8; 516],
                prover: vec![0x01u8; 32],
                ..Default::default()
            }),
            requests: Vec::new(),
        };
        quil_types::consensus::set_global_sync_authentication_frame_for_thread(Some(907_920));
        let valid = v.validate(&frame).unwrap();
        quil_types::consensus::set_global_sync_authentication_frame_for_thread(None);
        assert!(valid);
    }

    #[test]
    fn an_archive_frame_body_must_match_its_requests_root_from_the_activation() {
        use quil_types::proto::global::MessageBundle;
        quil_types::consensus::set_global_sync_authentication_frame_for_thread(Some(100));
        let empty_root = crate::leader_provider::compute_global_requests_root(
            &[],
            &quil_tries::ShaInclusionProver,
        );
        let frame = |number: u64, requests: Vec<MessageBundle>| GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: number,
                requests_root: empty_root.clone(),
                ..Default::default()
            }),
            requests,
        };
        assert!(archive_global_body_authenticated(&frame(100, Vec::new())));
        assert!(
            !archive_global_body_authenticated(&frame(100, vec![MessageBundle::default()])),
            "a body swapped under the header is refused"
        );
        assert!(
            archive_global_body_authenticated(&frame(99, vec![MessageBundle::default()])),
            "below the activation the earlier behaviour holds"
        );
        assert!(!archive_global_body_authenticated(&GlobalFrame::default()));
        quil_types::consensus::set_global_sync_authentication_frame_for_thread(None);
    }

    /// A node that cannot read its latest GLOBAL frame cannot tell whether it
    /// passed the committee-handoff flag day: it accepts no legacy certificate
    /// until the read works, and says that its store failed.
    /// Control: `QUIL_MUTATION_FLAG_DAY_READ_ERROR_IS_ZERO`.
    #[test]
    fn a_legacy_certificate_is_refused_while_the_latest_global_frame_cannot_be_read() {
        use quil_types::consensus::{
            set_committee_handoff_policy, CommitteeHandoffPolicy, LegacyHistory,
        };
        use quil_types::store::ClockStore as _;
        set_committee_handoff_policy(Some(CommitteeHandoffPolicy {
            activation_frame: 100,
            chain_id: [7; 32],
            legacy_history: LegacyHistory::Discard,
            membership_boundary_frame: u64::MAX,
            first_session_boundary_frame: u64::MAX,
        }));
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let validator = BlsAppFrameValidator::new(
            Arc::new(StubProverRegistry::default()),
            Arc::new(StubBls::default()),
            Arc::new(StubFrameProver),
        )
        .with_clock_store(clock.clone());
        let legacy = quil_types::proto::global::FrameHeader {
            address: vec![1; 32],
            frame_number: 7,
            global_frame_number: 99,
            ..Default::default()
        };
        assert!(
            validator.refuse_legacy_after_flag_day(&legacy).is_ok(),
            "a node without a GLOBAL frame"
        );
        for (latest, accepted) in [(99, true), (100, false)] {
            let txn = clock.new_transaction(false).unwrap();
            clock
                .put_global_clock_frame(
                    &GlobalFrame {
                        header: Some(GlobalFrameHeader {
                            frame_number: latest,
                            output: vec![100; 516],
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    txn.as_ref(),
                )
                .unwrap();
            txn.commit().unwrap();
            let unreadable = quil_store::testing::UnreadableValue::new(
                &db.inner(),
                &quil_store::encoding::clock_global_latest_index(),
            );
            let error = validator
                .refuse_legacy_after_flag_day(&legacy)
                .expect_err("FLAG-DAY-SKIPPED: accepted without knowing the day")
                .to_string();
            assert!(error.contains(STORE_READ_FAILED), "{error}");
            unreadable.repair();
            assert_eq!(
                validator.refuse_legacy_after_flag_day(&legacy).is_ok(),
                accepted,
                "at GLOBAL frame {latest}"
            );
        }
        set_committee_handoff_policy(None);
    }

    /// Without a GLOBAL anchor execution judges a shard frame by its own
    /// number, and so does a voter's config replay check: past the replay
    /// frame it refuses an unanchored frame numbered before it that carries
    /// an owner's update, and not one numbered at it.
    #[test]
    fn an_unanchored_frame_is_judged_by_its_own_number_for_config_replay() {
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        use quil_types::crypto::Signer as _;
        use quil_types::proto::global::FrameHeader;
        use quil_types::store::ClockStore as _;
        quil_execution::config_replay::set_config_replay_frame_for_thread(Some(100));
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let txn = clock.new_transaction(false).unwrap();
        clock
            .put_global_clock_frame(
                &GlobalFrame {
                    header: Some(GlobalFrameHeader {
                        frame_number: 100,
                        output: vec![100; 516],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                txn.as_ref(),
            )
            .unwrap();
        txn.commit().unwrap();
        let validator = BlsAppFrameValidator::new(
            Arc::new(StubProverRegistry::default()),
            Arc::new(StubBls::default()),
            Arc::new(StubFrameProver),
        )
        .with_clock_store(clock);
        let update = quil_execution::token_intrinsic::TokenUpdate {
            config: quil_execution::token_intrinsic::TokenConfiguration {
                behavior: 1,
                units: vec![1],
                name: b"zero".to_vec(),
                symbol: b"RPL".to_vec(),
                owner_public_key: quil_crypto::FalconSigner::generate().public_key().to_vec(),
                ..Default::default()
            }
            .to_canonical_bytes()
            .unwrap(),
            rdf_schema: Vec::new(),
            public_key_signature_bls48581: Vec::new(),
        }
        .to_canonical_bytes()
        .unwrap();
        let canonical = CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest {
                inner_type_prefix: u32::from_be_bytes(update[..4].try_into().unwrap()),
                inner_bytes: update,
            })],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap();
        let bundle = crate::consensus_wire::decode_app_message_bundle(&canonical).unwrap();
        assert_eq!(
            crate::consensus_wire::app_bundle_to_canonical_bytes(&bundle).unwrap(),
            canonical,
            "harness: the update did not survive the frame encoding"
        );
        let frame = |frame_number: u64| AppShardFrame {
            header: Some(FrameHeader {
                address: vec![1; 32],
                frame_number,
                ..Default::default()
            }),
            requests: vec![bundle.clone()],
            ..Default::default()
        };
        assert_eq!(
            validator.config_replay_stale_now(&frame(99), validator.latest_global().unwrap()),
            Some(100),
            "an unanchored frame numbered before the replay frame replayed a configuration update"
        );
        assert_eq!(
            validator.config_replay_stale_now(&frame(100), validator.latest_global().unwrap()),
            None,
            "voter refused an unanchored frame numbered at the replay frame"
        );
        quil_execution::config_replay::set_config_replay_frame_for_thread(None);
    }

    // ---- test stubs ----

    // Shared stub from `crate::test_support`. Replaces a 60-line
    // local impl that re-declared every trait method as a no-op /
    // empty return. `get_next_prover` differs slightly — the
    // shared stub returns an empty Vec when no provers are
    // registered, whereas the frame_validator tests previously
    // returned a "stub" NotFound error. Empty Vec is equivalent
    // for these tests: the validator's caller treats both as "no
    // leader" and skips further checks.
    type StubProverRegistry = crate::test_support::TestProverRegistry;

    #[derive(Default)]
    struct StubBls {
        /// Aggregate by joining the keys, rather than fail.
        joins_keys: bool,
    }
    impl BlsConstructor for StubBls {
        fn new_key(&self) -> Result<(Box<dyn quil_types::crypto::Signer>, Vec<u8>)> {
            Err(QuilError::Internal("stub".into()))
        }
        fn from_bytes(&self, _: &[u8], _: &[u8]) -> Result<Box<dyn quil_types::crypto::Signer>> {
            Err(QuilError::Internal("stub".into()))
        }
        fn verify_signature_raw(&self, _: &[u8], _: &[u8], _: &[u8], _: &[u8]) -> bool {
            false
        }
        fn verify_multi_message_signature_raw(
            &self,
            _: &[u8],
            _: &[u8],
            _: &[&[u8]],
            _: &[u8],
        ) -> bool {
            false
        }
        fn aggregate(
            &self,
            keys: &[&[u8]],
            _: &[&[u8]],
        ) -> Result<quil_types::crypto::BlsAggregateOutput> {
            if !self.joins_keys {
                return Err(QuilError::Internal("stub".into()));
            }
            Ok(quil_types::crypto::BlsAggregateOutput {
                signature: Vec::new(),
                public_key: keys.concat(),
            })
        }
    }

    #[derive(Default)]
    struct StubFrameProver;
    impl FrameProver for StubFrameProver {
        fn prove_frame_header(
            &self,
            _: &[u8],
            _: &[u8],
            _: &[u8],
            _: &[Vec<u8>],
            _: &[u8],
            _: i64,
            _: u32,
            _: u64,
            _: u64,
            _: &[u8],
            _: u64,
        ) -> Result<quil_types::proto::global::FrameHeader> {
            Err(QuilError::Internal("stub".into()))
        }
        fn prove_global_frame_header(
            &self,
            _: &quil_types::proto::global::GlobalFrameHeader,
            _: &[Vec<u8>],
            _: &[u8],
            _: &[Vec<u8>],
            _: &[u8],
            _: u64,
            _: &dyn quil_types::crypto::Signer,
            _: i64,
            _: u32,
            _: u8,
        ) -> Result<quil_types::proto::global::GlobalFrameHeader> {
            Err(QuilError::Internal("stub".into()))
        }
        fn verify_global_frame_header(
            &self,
            _: &quil_types::proto::global::GlobalFrameHeader,
        ) -> Result<Vec<u8>> {
            Ok(Vec::new())
        }
        fn verify_global_header_signature(
            &self,
            _: &quil_types::proto::global::GlobalFrameHeader,
            _: &dyn BlsConstructor,
        ) -> Result<bool> {
            Ok(true)
        }
        fn calculate_multi_proof(
            &self,
            _: &[u8; 32],
            _: u32,
            _: &[&[u8]],
            _: u32,
        ) -> Result<Vec<u8>> {
            Ok(Vec::new())
        }
        fn verify_multi_proof(
            &self,
            _: &[u8; 32],
            _: u32,
            _: &[&[u8]],
            _: &[&[u8]],
        ) -> Result<bool> {
            Ok(true)
        }
    }
}

/// The GLOBAL frame a legacy app frame's committee is read at: its anchor,
/// or its own number for a frame without one.
fn legacy_committee_frame(header: &quil_types::proto::global::FrameHeader) -> u64 {
    if header.global_frame_number > 0 {
        header.global_frame_number
    } else {
        header.frame_number
    }
}

/// The signing namespace of a legacy app shard's certificates.
fn legacy_namespace(header: &quil_types::proto::global::FrameHeader) -> Vec<u8> {
    let mut namespace = b"appshard".to_vec();
    namespace.extend_from_slice(&header.address);
    namespace
}
