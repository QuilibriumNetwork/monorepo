//! Global chain leader provider. Port of
//! `node/consensus/global/consensus_leader_provider.go`.
//!
//! Selects leaders from the prover registry and produces new global
//! frames when this node is the elected leader.

use std::sync::Arc;

use sha2::{Digest, Sha256};

use quil_consensus::leader_provider::LeaderProvider;
use quil_consensus::models::{Identity, State};
use quil_execution::global_intrinsic::storage_binding::LocalVerdict;
use quil_execution::global_intrinsic::storage_epoch_proof::refusal_lasts_from;
use quil_types::consensus::{DifficultyAdjuster, ProverRegistry};
use quil_types::crypto::{FrameProver, InclusionProver, Signer};
use quil_types::error::{QuilError, Result};
use quil_types::store::ClockStore;

use crate::committee::address_to_identity;
use crate::consensus_types::GlobalState;
use crate::left_out_headers::{LeftOut, Reason};
use crate::message_collector::MessageCollector;

/// Expected length of a valid VDF output (258-byte Y + 258-byte proof).
const VDF_OUTPUT_LEN: usize = 516;

/// The global op kinds a collected bundle carries, for timing logs.
pub(crate) fn message_kinds(raw: &[u8]) -> String {
    let Ok(bundle) =
        quil_execution::message_envelope::CanonicalMessageBundle::from_canonical_bytes(raw)
    else {
        return "undecodable".into();
    };
    let kinds: Vec<String> = bundle
        .requests
        .iter()
        .flatten()
        .map(|request| {
            quil_execution::global_engine::peek_global_message_kind(&request.inner_bytes)
                .map(|kind| format!("{kind:?}"))
                .unwrap_or_else(|_| format!("0x{:08x}", request.inner_type_prefix))
        })
        .collect();
    if kinds.is_empty() {
        "empty".into()
    } else {
        kinds.join("+")
    }
}

/// How long a leader waits at `now_ms` before producing frame `frame_number`
/// on a parent recorded at `parent_timestamp_ms`: a header's timestamp is its
/// production instant plus its frame's GLOBAL frame interval
/// ([`quil_types::consensus::ideal_frame_time_ms_at`]), so waiting until it
/// spaces production one interval apart. Capped at the interval of the frame
/// being proposed, so a localnet schedule that shortens the interval takes
/// effect at its start frame; a parent in the past needs none.
pub fn proposal_pacing_wait(
    frame_number: u64,
    parent_timestamp_ms: i64,
    now_ms: i64,
) -> std::time::Duration {
    pacing_wait_within(
        parent_timestamp_ms,
        now_ms,
        quil_types::consensus::ideal_frame_time_ms_at(frame_number),
    )
}

/// [`proposal_pacing_wait`] for a frame interval of `interval_ms`.
fn pacing_wait_within(
    parent_timestamp_ms: i64,
    now_ms: i64,
    interval_ms: u64,
) -> std::time::Duration {
    let interval_ms = i64::try_from(interval_ms).unwrap_or(i64::MAX);
    let wait = parent_timestamp_ms
        .saturating_sub(now_ms)
        .clamp(0, interval_ms);
    std::time::Duration::from_millis(wait as u64)
}

/// Refusals remembered for one validation context.
const REJECTED_MESSAGES_KEPT: usize = 4096;

/// What a proposal's message validation reads: the frame being proposed, the
/// parent it builds on, and the GLOBAL frame committed in the validator's
/// state (the parent's own height in an execution branch).
type ValidationContext = (u64, Vec<u8>, u64);

/// Messages validation refused under one [`ValidationContext`], shared by a
/// node's leader and every execution-branch leader it makes. A proposal
/// validates a private copy of the mempool and drops what it refuses from
/// the public pool too, but a refused message sent again is copied again:
/// after the split at 837360, 36 of them took most of every proposal's
/// validation time at one height.
#[derive(Default)]
struct RejectedMessages {
    context: Option<ValidationContext>,
    reasons: std::collections::HashMap<[u8; 32], String>,
    /// Committee-handoff seal copies refused, kept across contexts
    /// ([`Self::copy_refused`]).
    copies: std::collections::HashMap<[u8; 32], CopyRefusal>,
    #[cfg(test)]
    reused: usize,
    /// Messages whose validation a test decides: refused for the text given,
    /// or reported beyond this node to judge
    /// ([`GlobalLeaderProvider::hold_unverifiable`]).
    #[cfg(test)]
    staged: std::collections::HashMap<[u8; 32], Option<String>>,
    /// Messages a test carries past the confidential gate
    /// ([`GlobalLeaderProvider::carry_ungated`]).
    #[cfg(test)]
    ungated: std::collections::HashSet<[u8; 32]>,
}

/// GLOBAL frames a seal copy's refusal stands while the sources of the seals
/// it carries stay executed through the same frames: about a message's stay
/// in the mempool (`RETENTION_WINDOW` ranks). An execution branch validates
/// a copy of the public pool, so without it a refused copy was validated
/// again in each frame it stayed there.
const SEAL_COPY_REFUSAL_FRAMES: u64 = 10;

/// Why a seal copy was refused, in which GLOBAL frame, and the frame each
/// seal's source was executed through then ([`seal_tips`]).
struct CopyRefusal {
    frame: u64,
    tips: Vec<Option<u64>>,
    reason: String,
}

impl RejectedMessages {
    /// Forget refusals made under any other context. `None` (the committed
    /// frame could not be read) remembers nothing.
    fn enter(&mut self, context: Option<ValidationContext>) {
        if context.is_none() || self.context != context {
            self.reasons.clear();
        }
        self.context = context;
    }

    /// What a test made validation of `hash` report.
    #[cfg(test)]
    fn staged(&self, hash: &[u8; 32]) -> Option<QuilError> {
        Some(match self.staged.get(hash)? {
            Some(reason) => QuilError::InvalidArgument(reason.clone()),
            None => QuilError::ExecutionUnavailable("a test holds it unverifiable".into()),
        })
    }

    fn refused(&mut self, hash: &[u8; 32]) -> Option<String> {
        let reason = self.reasons.get(hash).cloned();
        #[cfg(test)]
        if reason.is_some() {
            self.reused += 1;
        }
        reason
    }

    fn remember(&mut self, context: &Option<ValidationContext>, hash: [u8; 32], reason: String) {
        if context.is_some() && self.context == *context {
            if self.reasons.len() < REJECTED_MESSAGES_KEPT {
                self.reasons.insert(hash, reason);
            } else {
                Self::note_full("GLOBAL proposal refusals");
            }
        }
    }

    fn has_copy(&self, hash: &[u8; 32]) -> bool {
        self.copies.contains_key(hash)
    }

    /// Why the seal copy `hash` was refused, if that was within
    /// [`SEAL_COPY_REFUSAL_FRAMES`] before `frame` and its seals' sources
    /// were executed through `tips` then too.
    fn copy_refused(
        &mut self,
        hash: &[u8; 32],
        frame: u64,
        tips: &[Option<u64>],
    ) -> Option<String> {
        let refusal = self.copies.get(hash)?;
        let window = refusal.frame..refusal.frame.saturating_add(SEAL_COPY_REFUSAL_FRAMES);
        let reason =
            (window.contains(&frame) && refusal.tips == tips).then(|| refusal.reason.clone());
        #[cfg(test)]
        if reason.is_some() {
            self.reused += 1;
        }
        reason
    }

    /// Remember that GLOBAL frame `frame` refused the seal copy `hash`, its
    /// seals' sources executed through `tips`; refusals past their window
    /// make room.
    fn remember_copy(
        &mut self,
        hash: [u8; 32],
        frame: u64,
        tips: Vec<Option<u64>>,
        reason: String,
    ) {
        if self.copies.len() >= REJECTED_MESSAGES_KEPT {
            self.copies.retain(|_, refusal| {
                refusal.frame.saturating_add(SEAL_COPY_REFUSAL_FRAMES) > frame
            });
        }
        if self.copies.len() < REJECTED_MESSAGES_KEPT {
            self.copies.insert(
                hash,
                CopyRefusal {
                    frame,
                    tips,
                    reason,
                },
            );
        } else {
            Self::note_full("committee-handoff copy refusals");
        }
    }

    fn note_full(table: &'static str) {
        crate::bounded_warn::note_full(
            table,
            REJECTED_MESSAGES_KEPT,
            "a flood of refused GLOBAL messages: each proposal validates the ones not remembered again",
        );
    }
}

/// Held-message bucket: this archive builds no confidential proof verifier.
pub(crate) const NO_VERIFIER: &str = "no confidential proof verifier on this archive";
/// Held-message bucket: the proof worker failed this message's proofs
/// [`crate::global_proof_lane::MAX_FAILURES`] times.
pub(crate) const RELEASED_HERE: &str = "confidential proof released here";
/// Held-message bucket: the state this leader builds on, or the one it
/// published, refuses this message's confidential operation, verified or not.
/// Once state stops, the proof lane verifies it unless it has its verdict;
/// until then it is held as long as the mempool keeps any message, and one
/// the lane accepted at most [`crate::global_proof_lane::HELD_LIMIT`] longer.
pub(crate) const REFUSED_HERE: &str =
    "confidential operation refused by current state before its proof";
/// Held-message bucket: a recent GLOBAL proposal carried the message's
/// confidential operation and did not finalize yet
/// ([`crate::global_proposal_pause`]).
pub(crate) const PAUSED_HERE: &str = "confidential operation paused after a proposal carried it";
/// Held-message bucket: this archive cannot tell which venue executes the
/// message.
pub(crate) const UNROUTABLE_HERE: &str = "prover registry unreadable on this archive; restart it";

/// What a leader does with a GLOBAL message's confidential proofs
/// ([`GlobalLeaderProvider::confidential_gate`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfidentialGate {
    /// None, or verified here and settled: validated as any message.
    Proceed,
    /// Left out of this proposal, kept in the mempool, under this bucket.
    Hold(&'static str),
    /// A proof this node's verifier rejected.
    Refuse,
}

/// Longest a leader spends validating mempool messages for one proposal. The
/// proof and execution must still fit the selected-parent deadline (60 s) and
/// the frame cadence; the rest wait for a later frame.
const MESSAGE_VALIDATION_BUDGET: std::time::Duration = std::time::Duration::from_secs(3);

/// Longest a GLOBAL voter spends comparing a proposal's sealed values with
/// its own copies, within the selected-parent deadline (60 s); a seal left
/// unjudged counts as one it cannot read, which never declines the vote.
pub(crate) const SEAL_VOTE_CHECK_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// A shard header a GLOBAL proposal would carry, as the application frame
/// bodies executing it needs: archives materialize the shard through
/// `frame_number` before they execute the GLOBAL frame. `empty`: the header
/// proves that frame carried no requests, so it stands in for its own body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShardBodyNeed {
    pub address: Vec<u8>,
    pub frame_number: u64,
    pub empty: bool,
    /// The GLOBAL frame the header anchors to (0: none).
    pub anchor: u64,
    /// Asked by a GLOBAL voter about a proposal's header, which no one has
    /// verified yet: answered without recording anything for the ingest
    /// ([`GlobalLeaderProvider::unheld_shard_body`]).
    pub vote: bool,
    /// The frame's identity, `Poseidon(output)`, which its certificate signs
    /// (`None`: the output does not hash). Sequenced ingest materializes at
    /// the header's number only the frame of this identity, and below it
    /// the parents the held chain names, so a body counts as held only as
    /// that frame ([`crate::archive_ingest::HeldBodies::held_for_vote`]).
    pub selector: Option<[u8; 32]>,
    /// The identity of the frame below, the header's `parent_selector`.
    pub parent: Option<[u8; 32]>,
}

impl ShardBodyNeed {
    /// The need of a shard header's fields; `vote` as [`Self::vote`].
    fn of_header(
        address: Vec<u8>,
        frame_number: u64,
        anchor: u64,
        requests_root: &[u8],
        output: &[u8],
        parent_selector: &[u8],
        vote: bool,
    ) -> Self {
        ShardBodyNeed {
            address,
            frame_number,
            empty: crate::archive_ingest::requests_root_is_empty(requests_root),
            anchor,
            vote,
            selector: quil_crypto::poseidon::hash_bytes_to_32(output).ok(),
            parent: <[u8; 32]>::try_from(parent_selector).ok(),
        }
    }

    /// A GLOBAL voter's need for the bodies of a proposal's shard `header`.
    pub fn for_vote(header: &quil_types::proto::global::FrameHeader) -> Self {
        Self::of_header(
            header.address.clone(),
            header.frame_number,
            header.global_frame_number,
            &header.requests_root,
            &header.output,
            &header.parent_selector,
            true,
        )
    }
}

/// Whether this GLOBAL prover holds the application frame bodies each need
/// requires, one answer per need
/// ([`GlobalLeaderProvider::with_body_availability`]): `Some` with the
/// application frames archives materialize executing the header (those above
/// the shard's cursor through it), `None` when a body is not held.
pub type ShardBodyAvailability = Arc<dyn Fn(&[ShardBodyNeed]) -> Vec<Option<u64>> + Send + Sync>;

/// Ask at once for the application frame bodies of a shard header a GLOBAL
/// proposal carries and this voter lacks, once GLOBAL execution of the
/// proposed frame, whose number the second argument gives, would vouch for
/// the header ([`GlobalLeaderProvider::with_body_fetch`]), and say what it
/// did. Never waits: the voter asks on its vote check, which defers and
/// checks again rather than block, and sequenced execution holds the ingest
/// while it materializes. The voter does not hold the GLOBAL execution lease
/// then: it read the lease free and takes it only afterwards, to execute the
/// proposal. So the header is judged against this node's live state, which
/// is the state execution judges it against only while this node has
/// executed exactly the proposal's parent; a refusal found against any
/// other state is not judged yet ([`ShardBodyAsk::Unavailable`]), so it
/// holds the vote, as a refused header no longer does.
pub type ShardBodyFetch =
    Arc<dyn Fn(&quil_types::proto::global::FrameHeader, u64) -> ShardBodyAsk + Send + Sync>;

/// What a GLOBAL voter's ask for a shard header's bodies did
/// ([`ShardBodyFetch`]), named when the vote declines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShardBodyAsk {
    /// GLOBAL execution would vouch for the header: the frames this archive
    /// lacks are asked for, or already were.
    Asked,
    /// GLOBAL execution refuses the header: its bodies are never asked for,
    /// and it does not hold the vote, as sequenced ingest never waits for
    /// them ([`first_unheld_shard_body`]).
    Refused,
    /// [`Self::Refused`], answered from a verdict this voter remembers:
    /// verified nothing, so it costs no ask ([`VOTE_BODY_ASKS`]).
    RefusedBefore,
    /// This archive holds a body at frame `frame` of the shard, but of
    /// another frame than the one the header names there, or the parent the
    /// held chain below it names: sequenced ingest would drop it and wait
    /// for the named one ([`crate::archive_ingest::HeldBodies::held_for_vote`]).
    /// Not asked for: the gap fetch reads this archive's own copy first.
    OtherFrame { frame: u64 },
    /// This archive holds a body at frame `frame` of the shard whose
    /// identity it no longer remembers, so it cannot tell whether it is the
    /// frame the header names there.
    UnknownFrame { frame: u64 },
    /// The header anchors to GLOBAL frame `anchor`, which this node's clock
    /// lacks: not judged yet, and asked for once the anchor arrives.
    UnheldAnchor { anchor: u64 },
    /// The header's certificate cannot be checked yet (state or prover
    /// registry unavailable): judged again on a later check.
    Unavailable,
    /// This archive's application frame ingest could not take the ask (not
    /// built yet, in use, or its store unreadable): asked again on the next
    /// check.
    IngestUnavailable,
}

/// The most shard headers a GLOBAL voter asks for on one check of a
/// proposal ([`first_unheld_shard_body`]), the first ones it lacks bodies
/// of. Asked one at a time, a voter missing several shards' bodies, after a
/// restart or a gossip gap, waited for each before asking for the next, and
/// declined once their summed fetch times passed the 20 s vote patience. The
/// fetch verifies each header it has not judged once and remembers 256
/// verdicts; a bound well below that keeps a proposal crammed with forged
/// headers from evicting its own verdicts and making every check verify
/// them all again. A refusal the fetch remembers ([`ShardBodyAsk::RefusedBefore`])
/// verifies nothing and does not count, so refused headers ahead of a
/// vouched one cannot keep it from being asked for. A header past the bound
/// is not judged on that check, so it holds the vote as any unheld header
/// does, also one execution would refuse.
pub(crate) const VOTE_BODY_ASKS: usize = 16;

/// The first shard header a GLOBAL proposal carries whose bodies a voter
/// lacks and waits for ([`first_unheld_shard_body`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnheldShardBody {
    pub need: ShardBodyNeed,
    /// What asking for its bodies did; `None` without a fetch, or past
    /// [`VOTE_BODY_ASKS`].
    pub ask: Option<ShardBodyAsk>,
    /// How many of the proposal's shard headers lack bodies the vote waits
    /// for, this one included.
    pub unheld: usize,
}

/// Whether this GLOBAL prover holds a shard's header back while archives
/// verify the expensive confidential operations of the frames it would make
/// them materialize, `(address, cursor, through)`, so GLOBAL does not wait
/// for those proofs ([`GlobalLeaderProvider::with_proof_settlement`],
/// `crate::archive_preverify::ProofSettlement`). Every hold ends, within the
/// spend relay window of a shard that keeps producing.
pub type ShardProofSettlement = Arc<dyn Fn(&[u8], u64, u64) -> bool + Send + Sync>;

/// A settlement hold ends this many GLOBAL frames before the header's anchor
/// leaves `STORAGE_ANCHOR_LOCKSTEP_WINDOW`: a shard that stopped producing
/// offers no newer header, and past the window this one could never ride, so
/// the spends it relays would wait for the shard to resume.
pub const SETTLE_ANCHOR_MARGIN: u64 = 2;

/// The header anchored at `anchor` may no longer wait for proofs at GLOBAL
/// frame `frame_number`: it would soon leave the anchor window. An unanchored
/// header (0, genesis or legacy) never leaves it.
fn anchor_closing(anchor: u64, frame_number: u64) -> bool {
    use quil_execution::global_intrinsic::frame_header::STORAGE_ANCHOR_LOCKSTEP_WINDOW;
    anchor != 0
        && frame_number.saturating_sub(1).saturating_sub(anchor)
            >= STORAGE_ANCHOR_LOCKSTEP_WINDOW.saturating_sub(SETTLE_ANCHOR_MARGIN)
}

/// Application frames the shard headers one GLOBAL proposal carries make
/// archives materialize, at most, beyond the one header furthest behind of
/// those that do not fit ([`hold_back_unavailable_shard_proofs`]).
///
/// Every archive materializes them, holding its application frame ingest,
/// before it publishes the GLOBAL frame, and GLOBAL waits for the slowest.
/// Before 2026-10-27 archives materialized about 4,000–6,000 application
/// frames per 10 minutes while GLOBAL made about 38 frames, so about 130 per
/// GLOBAL frame, executed within the frame cadence. Twice that keeps a frame
/// that catches shards up within about three times a routine frame's
/// materialization, while about 100 shards 300–600 frames behind are carried
/// again within about 100 GLOBAL frames.
///
/// This is the least. A proposal's budget is
/// [`PROPOSAL_APP_FRAMES_PER_SHARD`] times the distinct shards whose bodies
/// the leader holds, at most [`PROPOSAL_APP_FRAME_BUDGET_MAX`]
/// ([`scaled_app_frame_budget`]): each producing shard adds about one
/// application frame per GLOBAL frame, so a fixed budget below the shard
/// count leaves the excess further behind at every proposal, while twice the
/// count carries every shard and has as much again to catch up with.
/// `QUIL_PROPOSAL_APP_FRAME_BUDGET`, when set, replaces all of it, unclamped.
/// Leader policy only: which headers a proposal carries is the leader's
/// choice, and verification and execution are unchanged.
const PROPOSAL_APP_FRAME_BUDGET: u64 = 256;

/// The budget's application frames per distinct shard whose bodies are held.
const PROPOSAL_APP_FRAMES_PER_SHARD: u64 = 2;

/// The most a scaled budget reaches, at 512 shards: what a GLOBAL frame that
/// makes archives materialize more application frames than this costs them is
/// unmeasured.
const PROPOSAL_APP_FRAME_BUDGET_MAX: u64 = 1024;

/// The application frame budget of a proposal whose leader holds the bodies
/// of `shards` distinct shards ([`PROPOSAL_APP_FRAME_BUDGET`]).
fn scaled_app_frame_budget(shards: usize) -> u64 {
    (shards as u64)
        .saturating_mul(PROPOSAL_APP_FRAMES_PER_SHARD)
        .clamp(PROPOSAL_APP_FRAME_BUDGET, PROPOSAL_APP_FRAME_BUDGET_MAX)
}

/// The budget `QUIL_PROPOSAL_APP_FRAME_BUDGET` sets, in place of the scaled
/// one; none when unset or not a number.
fn set_app_frame_budget() -> Option<u64> {
    static BUDGET: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *BUDGET.get_or_init(|| {
        parse_app_frame_budget(
            std::env::var("QUIL_PROPOSAL_APP_FRAME_BUDGET")
                .ok()
                .as_deref(),
        )
    })
}

fn parse_app_frame_budget(value: Option<&str>) -> Option<u64> {
    value.and_then(|value| value.parse().ok())
}

/// The bodies the shard headers a proof bundle carries need. A header voting
/// out of bounds at its anchor needs none: archives refuse its frame, and
/// GLOBAL executes it only as the fence of its session
/// (`quil_execution::global_intrinsic::handoff::fee_fence`), which
/// materializes nothing. Held back for a body no archive holds, it would
/// never ride, and the session would stall unfenced.
pub(crate) fn shard_body_needs(raw: &[u8]) -> Vec<ShardBodyNeed> {
    use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
    use quil_execution::message_envelope::CanonicalMessageBundle;
    let Ok(bundle) = CanonicalMessageBundle::from_canonical_bytes(raw) else {
        return Vec::new();
    };
    bundle
        .requests
        .into_iter()
        .flatten()
        .filter(|request| request.inner_type_prefix == TYPE_FRAME_HEADER)
        .filter_map(|request| FrameHeader::from_canonical_bytes(&request.inner_bytes).ok())
        .filter(|header| !header.address.is_empty())
        .filter(|header| {
            !quil_execution::fee_vote::fee_vote_out_of_bounds_at(
                header.global_frame_number,
                header.fee_multiplier_vote as u64,
            )
        })
        .map(|header| {
            ShardBodyNeed::of_header(
                header.address,
                header.frame_number,
                header.global_frame_number,
                &header.requests_root,
                &header.output,
                &header.parent_selector,
                false,
            )
        })
        .collect()
}

/// The first shard header `frame` carries whose application frame bodies
/// `available` does not report held, as a voter's need; an answer missing
/// from a short reply counts as not held. `fetch` asks for the bodies of
/// every such header, up to [`VOTE_BODY_ASKS`] in the proposal's order, at
/// once, given the number of the GLOBAL frame proposed, so their fetches run
/// together within the vote patience. A header the fetch finds GLOBAL
/// execution refuses ([`ShardBodyAsk::Refused`], warned there) does not hold
/// the vote: execution skips it and sequenced ingest never waits for its
/// bodies, so declining it only cost a leader on another build each view it
/// carried one. A header voting out of bounds at its anchor needs no body,
/// as for a leader ([`shard_body_needs`]): GLOBAL executes it only as its
/// session's fence, so it neither holds the vote nor is asked for.
pub(crate) fn first_unheld_shard_body(
    frame: &quil_types::proto::global::GlobalFrame,
    available: &dyn Fn(&[ShardBodyNeed]) -> Vec<Option<u64>>,
    fetch: Option<&ShardBodyFetch>,
) -> Option<UnheldShardBody> {
    use quil_types::proto::global::message_request::Request;
    let headers: Vec<&quil_types::proto::global::FrameHeader> = frame
        .requests
        .iter()
        .flat_map(|bundle| bundle.requests.iter())
        .filter_map(|request| match request.request.as_ref() {
            Some(Request::Shard(header)) if !header.address.is_empty() => Some(header),
            _ => None,
        })
        .filter(|header| {
            !quil_execution::fee_vote::fee_vote_out_of_bounds_at(
                header.global_frame_number,
                header.fee_multiplier_vote,
            )
        })
        .collect();
    if headers.is_empty() {
        return None;
    }
    let needs: Vec<ShardBodyNeed> = headers
        .iter()
        .copied()
        .map(ShardBodyNeed::for_vote)
        .collect();
    let answers = available(needs.as_slice());
    let unheld: Vec<(&quil_types::proto::global::FrameHeader, ShardBodyNeed)> = headers
        .into_iter()
        .zip(needs)
        .zip(answers.into_iter().map(Some).chain(std::iter::repeat(None)))
        .filter_map(|(pair, held)| held.flatten().is_none().then_some(pair))
        .collect();
    let proposed = frame.header.as_ref().map_or(0, |h| h.frame_number);
    let mut asks: Vec<ShardBodyAsk> = Vec::new();
    if let Some(fetch) = fetch {
        let mut counted = 0;
        for (header, _) in &unheld {
            if counted == VOTE_BODY_ASKS {
                break;
            }
            let ask = fetch(header, proposed);
            if ask != ShardBodyAsk::RefusedBefore {
                counted += 1;
            }
            asks.push(ask);
        }
    }
    let waited: Vec<(ShardBodyNeed, Option<ShardBodyAsk>)> = unheld
        .into_iter()
        .map(|(_, need)| need)
        .zip(asks.into_iter().map(Some).chain(std::iter::repeat(None)))
        .filter(|(_, ask)| {
            !matches!(
                ask,
                Some(ShardBodyAsk::Refused | ShardBodyAsk::RefusedBefore)
            )
        })
        .collect();
    let count = waited.len();
    let (need, ask) = waited.into_iter().next()?;
    Some(UnheldShardBody {
        need,
        ask,
        unheld: count,
    })
}

/// A GLOBAL proposal's settlement check of the shard tips it may carry
/// ([`hold_back_unavailable_shard_proofs`]).
#[derive(Clone, Copy)]
pub(crate) struct SettlementCheck<'a> {
    /// The GLOBAL frame being proposed.
    pub frame_number: u64,
    /// Whether archives still settle `(address, cursor, through)`.
    pub settling: &'a dyn Fn(&[u8], u64, u64) -> bool,
}

/// The shard proofs a GLOBAL proposal carries
/// ([`hold_back_unavailable_shard_proofs`]).
#[derive(Debug, Default)]
pub(crate) struct ShardProofSelection {
    /// The proofs that ride, in the order given.
    pub ready: Vec<Vec<u8>>,
    /// The needs whose bodies are not held.
    pub missing: Vec<ShardBodyNeed>,
    /// Proofs whose bodies are held, left in the mempool while archives
    /// verify the expensive confidential operations they would sequence.
    pub settling: usize,
    /// The application frame budget used: the one set, or scaled by the
    /// shards whose bodies are held ([`PROPOSAL_APP_FRAME_BUDGET`]).
    pub budget: u64,
    /// Application frames the proofs that ride make archives materialize.
    pub frames: u64,
    /// Proofs whose bodies are held, left for a later proposal by the budget.
    pub deferred: usize,
    /// Application frames those would have added, and the most one would.
    pub deferred_frames: u64,
    pub largest_deferred: u64,
    /// Every shard whose bodies are held, in the order given.
    pub shards: Vec<HeldShard>,
    /// The shard of the proof furthest behind of those the budget does not
    /// fit, which rides anyway.
    pub furthest: Option<HeldShard>,
    /// The headers of the proofs that do not ride.
    pub left_out: LeftOut,
}

/// A shard a proof whose bodies are held carries a header of
/// ([`hold_back_unavailable_shard_proofs`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HeldShard {
    pub address: Vec<u8>,
    /// The application frame archives executed the shard through.
    pub cursor: u64,
    /// Application frames above it the header makes archives materialize.
    pub frames: u64,
    /// Whether its proof rides this proposal.
    pub rides: bool,
}

/// Split shard proofs into those whose headers' bodies `available` reports
/// held, which may ride this proposal, and the needs it does not report
/// held. A proof with any such need stays in the mempool, for a later
/// proposal within its anchor window once the bodies arrive.
///
/// Of the proofs whose bodies are held, those making archives materialize
/// the fewest application frames ride first, within the budget, so as many
/// shards as fit stay current. The budget is `set_budget`, or without one
/// scales with the distinct shards whose bodies are held, those still
/// settling included ([`scaled_app_frame_budget`]). Of those that do not fit,
/// the one furthest behind rides too, whatever its size; the rest stay in the
/// mempool and ride a later proposal, with the shard's newer header. Carried
/// all at once after headers were held back for long, about 100 shards
/// 300–600 frames behind would make every archive materialize some 45,000
/// frames before executing one GLOBAL frame.
///
/// Carrying the furthest behind, not the smallest that does not fit, bounds
/// every shard's wait while inflow exceeds the budget: the smallest gaps are
/// the shards carried last, so the smallest-overflow rule kept carrying them
/// and the shards furthest behind never rode again. Now, while at most `d`
/// proofs are deferred per proposal and no shard adds more than `r`
/// application frames per GLOBAL frame, no shard falls more than `(d + 1)·r`
/// frames behind once a backlog has drained: the `k`-th furthest behind stays
/// within `(d + 2 − k)·r`, as each proposal carries the furthest and the rest
/// grow by at most `r`. Shards producing at one rate are carried oldest
/// first, so each rides within `d + 1` GLOBAL frames, and a backlog of `n`
/// shards drains furthest behind first within `n`. A proposal then makes
/// archives materialize at most the budget plus `(d + 1)·r` frames.
///
/// Before the budget, a proof of a shard that `settlement` reports still
/// settling (`(address, cursor, through)`) stays in the mempool too, and
/// counts against no budget: archives are verifying the expensive proofs its
/// frames carry, and GLOBAL would wait for them. It rides once its anchor is
/// about to leave the anchor window ([`SETTLE_ANCHOR_MARGIN`]).
pub(crate) fn hold_back_unavailable_shard_proofs(
    proofs: Vec<Vec<u8>>,
    available: &dyn Fn(&[ShardBodyNeed]) -> Vec<Option<u64>>,
    settlement: Option<SettlementCheck<'_>>,
    set_budget: Option<u64>,
) -> ShardProofSelection {
    let needs: Vec<Vec<ShardBodyNeed>> = proofs.iter().map(|raw| shard_body_needs(raw)).collect();
    let all: Vec<ShardBodyNeed> = needs.iter().flatten().cloned().collect();
    let mut answers = available(all.as_slice()).into_iter();
    let mut selection = ShardProofSelection::default();
    // (proof, the frames it makes archives materialize, its shards)
    let mut held: Vec<(Vec<u8>, u64, Vec<HeldShard>)> = Vec::with_capacity(proofs.len());
    let mut held_shards = std::collections::HashSet::new();
    for (raw, needs) in proofs.into_iter().zip(needs) {
        let before = selection.missing.len();
        let closing = settlement.is_some_and(|check| {
            needs
                .iter()
                .any(|need| anchor_closing(need.anchor, check.frame_number))
        });
        // A shard materializes once, through its highest header.
        let mut shards: Vec<HeldShard> = Vec::new();
        for need in needs {
            match answers.next().flatten() {
                Some(count) => {
                    let cursor = need.frame_number.saturating_sub(count);
                    match shards
                        .iter_mut()
                        .find(|shard| shard.address == need.address)
                    {
                        Some(shard) if shard.frames >= count => {}
                        Some(shard) => (shard.cursor, shard.frames) = (cursor, count),
                        None => shards.push(HeldShard {
                            address: need.address,
                            cursor,
                            frames: count,
                            rides: false,
                        }),
                    }
                }
                None => selection.missing.push(need),
            }
        }
        if selection.missing.len() == before {
            held_shards.extend(shards.iter().map(|shard| shard.address.clone()));
            if !closing
                && settlement.is_some_and(|check| {
                    shards.iter().any(|shard| {
                        (check.settling)(
                            &shard.address,
                            shard.cursor,
                            shard.cursor.saturating_add(shard.frames),
                        )
                    })
                })
            {
                selection.settling += 1;
                selection.left_out.note_bundle(&raw, Reason::Settling);
                continue;
            }
            let frames = shards
                .iter()
                .fold(0u64, |sum, shard| sum.saturating_add(shard.frames));
            held.push((raw, frames, shards));
        } else {
            selection.left_out.note_bundle(&raw, Reason::NoBodies);
        }
    }
    let budget = set_budget.unwrap_or_else(|| scaled_app_frame_budget(held_shards.len()));
    selection.budget = budget;
    let mut order: Vec<usize> = (0..held.len()).collect();
    order.sort_by_key(|&index| (held[index].1, index));
    let mut rides = vec![false; held.len()];
    // The smallest gaps, while they fit.
    let fitting = order
        .iter()
        .take_while(|&&index| {
            let fits = selection.frames.saturating_add(held[index].1) <= budget;
            if fits {
                selection.frames = selection.frames.saturating_add(held[index].1);
            }
            fits
        })
        .count();
    for &index in &order[..fitting] {
        rides[index] = true;
    }
    // Then the furthest behind of the rest, whatever its size.
    if let Some((&furthest, rest)) = order[fitting..].split_last() {
        rides[furthest] = true;
        selection.frames = selection.frames.saturating_add(held[furthest].1);
        selection.furthest = held[furthest]
            .2
            .iter()
            .max_by_key(|shard| shard.frames)
            .map(|shard| HeldShard {
                rides: true,
                ..shard.clone()
            });
        for &index in rest {
            let frames = held[index].1;
            selection
                .left_out
                .note_bundle(&held[index].0, Reason::AppFrameBudget);
            selection.deferred += 1;
            selection.deferred_frames = selection.deferred_frames.saturating_add(frames);
            selection.largest_deferred = selection.largest_deferred.max(frames);
        }
    }
    let mut ready = Vec::with_capacity(held.len());
    for ((raw, _, shards), rides) in held.into_iter().zip(rides) {
        selection
            .shards
            .extend(shards.into_iter().map(|shard| HeldShard { rides, ..shard }));
        if rides {
            ready.push(raw);
        }
    }
    selection.ready = ready;
    selection
}

/// `error` as a log bucket: digit runs become '#', so per-epoch and
/// per-frame variants group together, cut to 90 characters.
fn reason_bucket(error: &str) -> String {
    error
        .chars()
        .map(|c| if c.is_ascii_digit() { '#' } else { c })
        .take(90)
        .collect()
}

/// Remove `invalid`, the messages a leader's validation refused, from its
/// `collector` and the mempool; returns how many left the mempool. A
/// branch leader's collector is its proposal's copy of the public
/// `mempool`, with the frame its branch was executed over: the state
/// validation ran on holds the frames executed above it, any of which may
/// yet be abandoned. So a message whose seat parts `applied_of` reads all
/// sit above both that frame and the finalized one stays in the mempool,
/// until that frame finalizes ([`MessageCollector::learn_published`]) or
/// is abandoned and the message validates. Every other message leaves it,
/// none remembered as refused: those refused for good left before
/// ([`MessageCollector::remove_refused`]). The parts at or below both
/// are learned ([`MessageCollector::learn_committed`]), which re-teaches a
/// mempool that restarted and never saw those frames applied. A leader
/// over the mempool itself (`mempool` `None`) drops all of `invalid`.
pub(crate) fn release_applied(
    collector: &MessageCollector,
    mempool: Option<(&MessageCollector, u64)>,
    invalid: &[Vec<u8>],
    applied_of: impl Fn(&[u8]) -> Vec<quil_types::execution::SeatPartChange>,
) -> usize {
    let applied: Vec<Vec<quil_types::execution::SeatPartChange>> =
        invalid.iter().map(|raw| applied_of(raw)).collect();
    let parts: Vec<quil_types::execution::SeatPartChange> =
        applied.iter().flatten().cloned().collect();
    match mempool {
        Some((mempool, base)) => {
            collector.remove(invalid);
            let leaving: Vec<Vec<u8>> = invalid
                .iter()
                .zip(&applied)
                .filter(|(_, parts)| {
                    parts.is_empty() || parts.iter().any(|part| mempool.is_committed(part, base))
                })
                .map(|(raw, _)| raw.clone())
                .collect();
            mempool.learn_committed(&parts, base) + mempool.remove_counted(&leaving)
        }
        None => collector.learn_committed(&parts, u64::MAX) + collector.remove_counted(invalid),
    }
}

/// What a proposal's executed ancestors did
/// ([`GlobalLeaderProvider::for_execution_branch`]).
pub(crate) struct ExecutedAncestors<'a> {
    /// The frame they were executed over, the branch's executed base:
    /// they may yet be abandoned, it may not.
    pub base: u64,
    /// Whether this archive owns the last of them, the proposal's parent
    /// ([`crate::reader_rule::owns`]).
    pub parent_owned: bool,
    /// The bundles they consumed.
    pub consumed: &'a [Vec<u8>],
    /// The storage seat parts they applied.
    pub seat_parts: &'a [quil_types::execution::SeatPartChange],
}

/// Global chain leader provider. Selects leaders based on the prover
/// registry's ordered prover list, seeded by the parent frame's
/// `parent_selector`. Produces frames by collecting messages, computing
/// VDF proofs, and assembling GlobalFrameHeaders.
pub struct GlobalLeaderProvider {
    prover_registry: Arc<dyn ProverRegistry>,
    frame_prover: Arc<dyn FrameProver>,
    difficulty_adjuster: Arc<dyn DifficultyAdjuster>,
    clock_store: Arc<dyn ClockStore>,
    message_collector: Arc<MessageCollector>,
    /// This node's prover address (32-byte Poseidon hash of BLS pubkey).
    local_prover_address: Vec<u8>,
    /// This node's BLS48-581 public key (585 bytes).
    /// Held for parity with Go's provider struct; signing goes through
    /// `signer` and identity comparisons use `local_prover_address`.
    #[allow(dead_code)]
    local_public_key: Vec<u8>,
    /// BLS48-581 signer used by `ProveGlobalFrameHeader` to sign the
    /// (challenge || output) payload under the "global" domain. Mirrors
    /// Go's `provingKey qcrypto.Signer` parameter at
    /// `vdf/wesolowski_frame_prover.go:402`.
    signer: Arc<dyn Signer>,
    /// KZG-style inclusion prover used to commit the request tree.
    /// Mirrors Go's `p.engine.inclusionProver` at
    /// `consensus_leader_provider.go:307`. The explicit `+ Send + Sync`
    /// bound is required because `VectorCommitmentTree::commit` walks
    /// branches in parallel via rayon.
    inclusion_prover: Arc<dyn InclusionProver + Send + Sync>,
    /// Execution manager used to validate collected messages before they
    /// ride into a proposal. Mirrors Go's
    /// `executionManager.ValidateMessage` gate in the liveness provider's
    /// collect loop (`consensus_liveness_provider.go:86-97`): a message
    /// that fails validation is dropped from the mempool
    /// (`MessageCollector::remove`) instead of being re-collected and
    /// re-proposed every rank until it ages out. `None` disables the gate
    /// (tests / nodes without an execution manager wired).
    message_validator: Option<Arc<quil_execution::ExecutionEngineManager>>,
    rejected: Arc<std::sync::Mutex<RejectedMessages>>,
    /// Hypergraph CRDT used to compute the `prover_tree_commitment` the
    /// leader binds into the frame header (and the VDF challenge) at
    /// proving time. Mirrors Go's `rebuildShardCommitments`, which commits
    /// the CRDT and reads the global prover shard's (`L1=[0;3]`,
    /// `L2=[0xff;32]`) phase-0 root — the state-through-parent commitment
    /// every follower re-derives and cross-checks in the materializer
    /// (`verify_prover_root`), POMW mint, prover-kick verification, and
    /// state-jump sync anchoring. `None` (unit tests without a store)
    /// leaves the commitment empty, which those consumers tolerate.
    hypergraph: Option<Arc<quil_hypergraph::HypergraphCrdt>>,
    /// Whether this node holds the application frame bodies a shard proof's
    /// headers need ([`ShardBodyAvailability`]). `None` proposes every
    /// verified proof, as a node without an archive ingest does.
    body_availability: Option<ShardBodyAvailability>,
    /// Asks for the bodies of a header a GLOBAL proposal carries that this
    /// voter lacks ([`ShardBodyFetch`]). `None` asks for nothing.
    body_fetch: Option<ShardBodyFetch>,
    /// Whether a shard's header waits for archives to verify the expensive
    /// proofs it would sequence ([`ShardProofSettlement`]). `None` never
    /// waits.
    proof_settlement: Option<ShardProofSettlement>,
    /// Verifies, off the execution lease, the confidential proofs this
    /// leader holds back ([`crate::global_proof_lane`]). `None`: they are
    /// held and offered nowhere.
    proof_lane: Option<Arc<crate::global_proof_lane::GlobalProofLane>>,
    /// The confidential operations recent proposals carried, which this
    /// leader's next proposals leave out for a while.
    pauses: Arc<crate::global_proposal_pause::ProposalPauses>,
    /// What the public mempool held when this execution-branch leader's
    /// proposal copied it ([`MessageCollector::take_proposal_pool`]), for
    /// the proposal line.
    pool: Option<crate::proposal_pool::ProposalPool>,
    /// The public mempool an execution-branch leader's `message_collector`
    /// copied ([`Self::for_execution_branch`]), with its branch's executed
    /// base. What its proposal refuses leaves both ([`Self::drop_messages`]),
    /// save proofs refused only for seat parts applied above that base and
    /// the finalized frame, which stay public; it learns parts applied at
    /// or below both ([`release_applied`]). `None` for a leader over the
    /// mempool itself.
    mempool: Option<(Arc<MessageCollector>, u64)>,
    /// The published state's manager, for an execution-branch leader; `None`
    /// for a leader whose own validator reads it.
    published: Option<Arc<quil_execution::ExecutionEngineManager>>,
    /// The only messages that may ride the proposal, by hash
    /// ([`Self::carry_only`]); `None` for no restriction.
    carried_only: std::sync::Mutex<Option<std::collections::HashSet<[u8; 32]>>>,
    /// The shard headers this leader's proposal leaves out so far
    /// ([`Self::log_left_out`]).
    left_out: std::sync::Mutex<LeftOut>,
    /// Whether the parent this leader proposes on is owned here: a proposal on
    /// any other leaves out what reads application state
    /// ([`crate::reader_rule`]).
    parent_owned: bool,
    /// How many messages the last proposal left out for that.
    held_readers: std::sync::atomic::AtomicUsize,
    /// Lead as before the reader rule: every parent passes for owned.
    #[cfg(test)]
    keeps_readers: std::sync::atomic::AtomicBool,
}

impl GlobalLeaderProvider {
    /// The 256 global bucket roots of the parent state, for the header of
    /// `frame_number`. A root that cannot be read declines the proposal (the
    /// view nullifies), as an empty one would misstate the bucket; the next
    /// leader turn reads it again. No archive executes a frame over such a
    /// bucket either, so one that no archive can read stops GLOBAL.
    fn bucket_commitments(&self, frame_number: u64) -> Result<Vec<Vec<u8>>> {
        let Some(hg) = self.hypergraph.as_ref() else {
            return Ok(Vec::new());
        };
        hg.global_commitments_checked().map_err(|error| {
            QuilError::Consensus(format!(
                "cannot produce frame {frame_number}: a global bucket root cannot be read \
                 ({error}); the next leader turn reads it again; check the store's disk, and \
                 restore the store from a healthy archive if it stays: {}",
                quil_forest::restore_keeps!()
            ))
        })
    }

    /// Prove later proposals with no message but those of `messages`
    /// (canonical bytes), in the order they would ride. The rest are not
    /// refused: they stay pending, in this leader's copy and the public
    /// mempool, for a later frame. The selected-parent executor trims a
    /// proposal whose execution would exceed the per-frame write budget
    /// parent execution allows.
    pub(crate) fn carry_only<'a>(&self, messages: impl IntoIterator<Item = &'a [u8]>) {
        let hashes = messages
            .into_iter()
            .map(|raw| Sha256::digest(raw).into())
            .collect();
        *self.carried_only.lock().unwrap() = Some(hashes);
    }

    /// Log the shard headers the proposal of `frame` at `rank` leaves out,
    /// once its last proof stands.
    pub(crate) fn log_left_out(&self, frame: u64, rank: u64) {
        std::mem::take(&mut *self.left_out.lock().unwrap()).log(frame, rank);
    }

    /// Leave `raw` out of this node's later proposals while it is pending
    /// ([`MessageCollector::set_aside`]).
    pub(crate) fn set_aside(&self, raw: &[u8]) {
        self.pending().set_aside(raw);
    }

    /// Remember what a trial learned `raw` to cost, while it is pending
    /// ([`MessageCollector::note_least_cost`]).
    pub(crate) fn note_least_cost(
        &self,
        raw: &[u8],
        cost: quil_hypergraph::trial_limit::TrialMessage,
    ) {
        self.pending().note_least_cost(raw, cost);
    }

    /// The least `raw` is known to cost ([`Self::note_least_cost`]).
    pub(crate) fn least_cost(&self, raw: &[u8]) -> quil_hypergraph::trial_limit::TrialMessage {
        self.pending().least_cost(raw)
    }

    /// The collector that holds the pending messages: the public mempool, or
    /// this leader's own without one.
    fn pending(&self) -> &MessageCollector {
        self.mempool
            .as_ref()
            .map_or(&self.message_collector, |(mempool, _)| mempool)
    }

    /// `messages`, in order, while the block carrying them reaches every
    /// node ([`crate::frame_bound::GlobalBlockBudget`]): its members refuse
    /// a block past their bound before decoding it, and the view times out.
    /// A message no block carries leaves the mempool for good: kept, every
    /// later leader met it again. One the block has no room for beside
    /// those before it stays pending for a later frame.
    fn within_global_block(
        &self,
        frame: u64,
        rank: u64,
        messages: Vec<Vec<u8>>,
        left_out: &mut LeftOut,
    ) -> Vec<Vec<u8>> {
        let mut block = crate::frame_bound::GlobalBlockBudget::default();
        let (mut carried, mut never, mut deferred) = (Vec::new(), Vec::new(), 0usize);
        for raw in messages {
            let requests = crate::frame_bound::global_message_requests(&raw);
            if !crate::frame_bound::GlobalBlockBudget::carries(requests) {
                left_out.note_bundle(&raw, Reason::BlockLimit);
                never.push(raw);
            } else if block.take(requests) {
                carried.push(raw);
            } else {
                left_out.note_bundle(&raw, Reason::BlockLimit);
                deferred += 1;
            }
        }
        if deferred > 0 {
            tracing::debug!(
                frame,
                rank,
                carried = carried.len(),
                deferred,
                "GLOBAL proposal trimmed to the bundles and requests a block carries; the rest stay pending",
            );
        }
        if !never.is_empty() {
            self.drop_messages(&never);
            if let Some(attempts) =
                crate::bounded_warn::due("GLOBAL message no block carries dropped", &[], &[])
            {
                tracing::warn!(
                    attempts,
                    frame,
                    rank,
                    dropped = never.len(),
                    most_requests = never
                        .iter()
                        .map(|raw| crate::frame_bound::global_message_requests(raw))
                        .max()
                        .unwrap_or(0),
                    limit = crate::frame_bound::MAX_GOSSIP_GLOBAL_REQUESTS,
                    check = "this node's build: its GLOBAL collector refuses such a bundle on arrival",
                    "GLOBAL message with more requests than any block carries dropped from the mempool",
                );
            }
        }
        carried
    }

    pub(crate) fn matches_execution_source(
        &self,
        manager: &Arc<quil_execution::ExecutionEngineManager>,
    ) -> bool {
        self.message_validator
            .as_ref()
            .is_some_and(|m| Arc::ptr_eq(m, manager))
            && self
                .hypergraph
                .as_ref()
                .is_some_and(|h| Arc::ptr_eq(h, &manager.crdt()))
            && self.clock_store.backing_store_identity().is_some()
            && self.clock_store.backing_store_identity() == manager.crdt().backing_store_identity()
    }

    /// Why the current validation context refused `raw`, if it did.
    #[cfg(test)]
    pub(crate) fn refused_message(&self, raw: &[u8]) -> Option<String> {
        self.rejected
            .lock()
            .unwrap()
            .reasons
            .get(&<[u8; 32]>::from(Sha256::digest(raw)))
            .cloned()
    }

    /// Make validation report this node unable to judge `raw` while
    /// `unverifiable`, as a missing header or store read does.
    #[cfg(test)]
    pub(crate) fn hold_unverifiable(&self, raw: &[u8], unverifiable: bool) {
        let hash = <[u8; 32]>::from(Sha256::digest(raw));
        let mut rejected = self.rejected.lock().unwrap();
        if unverifiable {
            rejected.staged.insert(hash, None);
        } else {
            rejected.staged.remove(&hash);
        }
    }

    /// Make validation refuse `raw` for `reason`.
    #[cfg(test)]
    pub(crate) fn refuse_for(&self, raw: &[u8], reason: &str) {
        let hash = <[u8; 32]>::from(Sha256::digest(raw));
        let staged = Some(reason.to_string());
        self.rejected.lock().unwrap().staged.insert(hash, staged);
    }

    /// Carry `raw` past the confidential gate, as one whose verdict leaves
    /// the cache after the gate read it.
    #[cfg(test)]
    pub(crate) fn carry_ungated(&self, raw: &[u8]) {
        let hash = <[u8; 32]>::from(Sha256::digest(raw));
        self.rejected.lock().unwrap().ungated.insert(hash);
    }

    /// How many messages were dropped on a remembered refusal.
    #[cfg(test)]
    pub(crate) fn refusals_reused(&self) -> usize {
        self.rejected.lock().unwrap().reused
    }

    /// The messages this leader proposes from: an execution-branch
    /// leader's copy of the mempool, with its branch's executed base.
    #[cfg(test)]
    pub(crate) fn proposal_messages(&self) -> (&MessageCollector, Option<u64>) {
        (
            &self.message_collector,
            self.mempool.as_ref().map(|(_, base)| *base),
        )
    }

    /// A leader over a private execution branch proposing `frame_number` at
    /// `rank`, with a copy of the pending messages within the proposal budget
    /// ([`MessageCollector::proposal_copy`]); what the executed `ancestors`
    /// carried or applied is left out.
    pub(crate) fn for_execution_branch(
        &self,
        branch: &quil_execution::ExecutionBranch,
        rank: u64,
        frame_number: u64,
        max_bytes: usize,
        max_items: usize,
        ancestors: ExecutedAncestors<'_>,
    ) -> Result<Self> {
        let collector = Arc::new(self.message_collector.proposal_copy(
            rank,
            max_bytes,
            max_items,
            frame_number,
            ancestors.consumed,
            ancestors.seat_parts,
        )?);
        let mut leader = Self::new(
            Arc::new(branch.registry().clone()),
            self.frame_prover.clone(),
            self.difficulty_adjuster.clone(),
            branch.clock_store().clone(),
            collector,
            self.local_prover_address.clone(),
            self.local_public_key.clone(),
            self.signer.clone(),
            self.inclusion_prover.clone(),
            Some(branch.manager().clone()),
            Some(branch.manager().crdt()),
        );
        leader.rejected = self.rejected.clone();
        leader.body_availability = self.body_availability.clone();
        leader.body_fetch = self.body_fetch.clone();
        leader.proof_settlement = self.proof_settlement.clone();
        leader.proof_lane = self.proof_lane.clone();
        leader.pauses = self.pauses.clone();
        leader.pool = self.message_collector.take_proposal_pool();
        if let Some(pool) = leader.pool.as_mut() {
            leader.left_out = std::mem::take(&mut pool.left_out).into();
        }
        leader.mempool = Some((self.message_collector.clone(), ancestors.base));
        leader.published = self.message_validator.clone();
        leader.parent_owned = ancestors.parent_owned;
        #[cfg(test)]
        {
            leader.parent_owned |= self.keeps_readers.load(std::sync::atomic::Ordering::SeqCst);
        }
        Ok(leader)
    }

    /// Drop `raw` from the mempool: from an execution-branch leader's copy
    /// and the public collector it copied. Dropped from the copy alone, a
    /// message stayed held for every later proposal to copy and drop again,
    /// a storage epoch proof with its sender's seat to its window's end.
    fn drop_messages(&self, raw: &[Vec<u8>]) {
        self.message_collector.remove(raw);
        if let Some((mempool, _)) = &self.mempool {
            mempool.remove(raw);
        }
    }

    pub fn new(
        prover_registry: Arc<dyn ProverRegistry>,
        frame_prover: Arc<dyn FrameProver>,
        difficulty_adjuster: Arc<dyn DifficultyAdjuster>,
        clock_store: Arc<dyn ClockStore>,
        message_collector: Arc<MessageCollector>,
        local_prover_address: Vec<u8>,
        local_public_key: Vec<u8>,
        signer: Arc<dyn Signer>,
        inclusion_prover: Arc<dyn InclusionProver + Send + Sync>,
        message_validator: Option<Arc<quil_execution::ExecutionEngineManager>>,
        hypergraph: Option<Arc<quil_hypergraph::HypergraphCrdt>>,
    ) -> Self {
        Self {
            prover_registry,
            frame_prover,
            difficulty_adjuster,
            clock_store,
            message_collector,
            local_prover_address,
            local_public_key,
            signer,
            inclusion_prover,
            message_validator,
            rejected: Default::default(),
            hypergraph,
            body_availability: None,
            body_fetch: None,
            proof_settlement: None,
            proof_lane: None,
            pauses: Default::default(),
            pool: None,
            mempool: None,
            published: None,
            carried_only: std::sync::Mutex::new(None),
            left_out: Default::default(),
            parent_owned: true,
            held_readers: Default::default(),
            #[cfg(test)]
            keeps_readers: Default::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn keep_readers(&self, keep: bool) {
        self.keeps_readers
            .store(keep, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether a proposal of `frame_number` in view `rank`, on a parent this
    /// archive does not own, would leave out a pending message for that. Not
    /// counted are the messages its ancestors `carried`.
    pub(crate) fn would_hold_a_reader(
        &self,
        rank: u64,
        frame_number: u64,
        carried: &[Vec<u8>],
    ) -> bool {
        #[cfg(test)]
        if self.keeps_readers.load(std::sync::atomic::Ordering::SeqCst) {
            return false;
        }
        let Some(validator) = self.message_validator.as_ref() else {
            return false;
        };
        let network = validator.pricing_network();
        self.message_collector
            .any_pending_for(rank, frame_number, carried, |raw| {
                crate::reader_rule::reads_application_state(
                    raw,
                    frame_number,
                    network,
                    &*self.prover_registry,
                )
            })
    }

    /// How many messages the last proposal left pending because this archive
    /// does not own its parent.
    pub(crate) fn held_readers(&self) -> usize {
        self.held_readers.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether `frame` seals a value this archive holds, with the state's
    /// recorded hash, as other bytes: a voter declines only that, as the
    /// leader proposes a seal only on a match. A value it cannot read never
    /// declines a vote, so archives lacking a record cannot halt GLOBAL;
    /// nor does one left unjudged past [`SEAL_VOTE_CHECK_BUDGET`].
    pub(crate) fn seals_a_value_unlike_its_copy(
        &self,
        frame: &quil_types::proto::global::GlobalFrame,
    ) -> bool {
        let Some(validator) = self.message_validator.as_ref() else {
            return false;
        };
        if quil_types::consensus::local_value_epoch() == u64::MAX {
            return false;
        }
        let number = frame.header.as_ref().map_or(0, |h| h.frame_number);
        let started = std::time::Instant::now();
        let deadline = started + SEAL_VOTE_CHECK_BUDGET;
        let mismatch = frame.requests.iter().any(|bundle| {
            crate::consensus_wire::proto_message_bundle_to_canonical_bytes_at(bundle, Some(number))
                .is_ok_and(|raw| {
                    validator.local_seal_verdict(number, &[0xFF; 32], &raw, Some(deadline))
                        == LocalVerdict::Mismatch
                })
        });
        if !mismatch && started.elapsed() >= SEAL_VOTE_CHECK_BUDGET {
            tracing::info!(
                frame = number,
                elapsed_ms = started.elapsed().as_millis() as u64,
                budget_ms = SEAL_VOTE_CHECK_BUDGET.as_millis() as u64,
                "cw verify: seal checks against this archive's copies overran their budget; the unjudged seals count as unreadable and the vote proceeds",
            );
        }
        mismatch
    }

    /// Propose a shard's certified header only while `available` reports
    /// every application frame body executing it needs held: an archive's
    /// execution waits for those bodies, so a header whose body its
    /// committee withholds would otherwise halt GLOBAL on every archive.
    /// `None` proposes every verified proof.
    pub fn with_body_availability(mut self, available: Option<ShardBodyAvailability>) -> Self {
        self.body_availability = available;
        self
    }

    /// Ask for the bodies of the shard headers a GLOBAL proposal carries that
    /// this voter lacks ([`Self::unheld_shard_body`]) through `fetch`, which
    /// asks only once GLOBAL execution would vouch for a header. `None` asks
    /// for nothing.
    pub fn with_body_fetch(mut self, fetch: Option<ShardBodyFetch>) -> Self {
        self.body_fetch = fetch;
        self
    }

    /// The first shard header `frame` carries whose application frame
    /// bodies this node's availability check ([`Self::with_body_availability`])
    /// does not report held, with what asking for them did; `None` when every
    /// one is, or without a check. A header execution refuses does not
    /// count ([`first_unheld_shard_body`]).
    ///
    /// A GLOBAL voter applies the leader's rule to the proposal: archives
    /// execute a finalized frame only once they hold every body its headers
    /// sequence, and wait for them without a bound, so a frame finalized
    /// with a header whose body no archive holds halts GLOBAL on all of
    /// them. The leader's own check binds only an honest leader running it.
    /// The check records nothing, as no one has verified the headers yet;
    /// the headers found go to [`Self::with_body_fetch`], which asks for
    /// their bodies at once once execution would vouch for them, so the vote
    /// can follow within the patience.
    pub(crate) fn unheld_shard_body(
        &self,
        frame: &quil_types::proto::global::GlobalFrame,
    ) -> Option<UnheldShardBody> {
        let available = self.body_availability.as_ref()?;
        first_unheld_shard_body(frame, available.as_ref(), self.body_fetch.as_ref())
    }

    /// Hold a shard's header back while `settlement` reports archives still
    /// verifying the expensive confidential operations it would sequence:
    /// each archive verifies them before it executes the GLOBAL frame
    /// carrying the header, and GLOBAL waits for the third of four. A header
    /// with bodies held but not reported settled stays in the mempool, within
    /// the spend relay window. `None` never holds.
    pub fn with_proof_settlement(mut self, settlement: Option<ShardProofSettlement>) -> Self {
        self.proof_settlement = settlement;
        self
    }

    /// The pauses of the confidential operations proposals carried.
    pub(crate) fn pauses(&self) -> &crate::global_proposal_pause::ProposalPauses {
        &self.pauses
    }

    /// The mempool this leader proposes from.
    pub(crate) fn pool(&self) -> &Arc<MessageCollector> {
        &self.message_collector
    }

    /// Offer the confidential proofs this leader holds back to `lane`.
    pub fn with_proof_lane(
        mut self,
        lane: Option<Arc<crate::global_proof_lane::GlobalProofLane>>,
    ) -> Self {
        self.proof_lane = lane;
        self
    }

    /// Whether GLOBAL message `raw`, with confidential operations, may ride
    /// this leader's proposal of frame `frame_number`: only once this node
    /// verified its proofs, their settlement margin passed and no state
    /// refuses them ([`Self::refused_by_state`]). Anything else is held (offered to the proof lane) or refused, never verified
    /// here: this runs under the GLOBAL execution lease.
    fn confidential_gate(
        &self,
        validator: &Arc<quil_execution::ExecutionEngineManager>,
        frame_number: u64,
        raw: &[u8],
    ) -> ConfidentialGate {
        #[cfg(test)]
        if self
            .rejected
            .lock()
            .unwrap()
            .ungated
            .contains(&<[u8; 32]>::from(Sha256::digest(raw)))
        {
            return ConfidentialGate::Proceed;
        }
        self.confidential_gate_with(self.proof_lane.as_ref(), validator, frame_number, raw)
    }

    /// [`Self::confidential_gate`] offering to `lane`.
    pub(crate) fn confidential_gate_with(
        &self,
        lane: Option<&Arc<crate::global_proof_lane::GlobalProofLane>>,
        validator: &Arc<quil_execution::ExecutionEngineManager>,
        frame_number: u64,
        raw: &[u8],
    ) -> ConfidentialGate {
        use crate::global_proof_lane::Settlement;
        use quil_execution::manager::{ConfidentialStanding, ExecutingFrame};
        let address = match crate::frame_materializer::global_message_route(
            raw,
            frame_number,
            validator.pricing_network(),
            &*self.prover_registry,
        ) {
            Ok(Some(address)) => address,
            Ok(None) => return ConfidentialGate::Proceed,
            Err(error) => {
                crate::frame_materializer::note_registry_unreadable(
                    "proposal",
                    frame_number,
                    &error,
                );
                return ConfidentialGate::Hold(UNROUTABLE_HERE);
            }
        };
        let pair = [(address.clone(), raw.to_vec())];
        let digest = crate::admission_verify::digest(raw);
        let standing =
            validator.confidential_standing_for(ExecutingFrame::Global(frame_number), &pair);
        match standing {
            ConfidentialStanding::Clear => ConfidentialGate::Proceed,
            ConfidentialStanding::NoVerifier => ConfidentialGate::Hold(NO_VERIFIER),
            ConfidentialStanding::Rejected => ConfidentialGate::Refuse,
            // A message before it in the frame could lift the refusal.
            ConfidentialStanding::Refused => ConfidentialGate::Hold(REFUSED_HERE),
            _ if lane.is_some_and(|lane| lane.released(&digest)) => {
                ConfidentialGate::Hold(RELEASED_HERE)
            }
            ConfidentialStanding::Cached
                if self.refused_by_state(validator, frame_number, &pair) =>
            {
                ConfidentialGate::Hold(REFUSED_HERE)
            }
            ConfidentialStanding::Cached => match lane {
                Some(lane)
                    if lane.settlement_of(
                        &digest,
                        raw.len(),
                        &quil_execution::ExecutionEngineManager::confidential_operation_digests(
                            &address, raw,
                        ),
                        std::time::Instant::now(),
                    ) == Settlement::Unsettled =>
                {
                    ConfidentialGate::Hold(quil_execution::manager::NOT_VERIFIED_HERE_YET)
                }
                _ if !self.pauses.is_empty()
                    && validator
                        .vote_operations(ExecutingFrame::Global(frame_number), &pair)
                        .iter()
                        .any(|operation| self.pauses.paused(&operation.digest)) =>
                {
                    ConfidentialGate::Hold(PAUSED_HERE)
                }
                _ => ConfidentialGate::Proceed,
            },
            ConfidentialStanding::Uncached(_) => {
                if let Some(lane) = lane {
                    crate::global_proof_lane::offer_held(
                        lane,
                        validator,
                        &address,
                        raw,
                        frame_number,
                    );
                }
                ConfidentialGate::Hold(quil_execution::manager::NOT_VERIFIED_HERE_YET)
            }
        }
    }

    /// Whether state refuses a verified operation of `pair`. A member
    /// without a verdict declines such an operation unchecked, so carrying it
    /// loses the view; frames that finalized since the verdict may have spent
    /// what it spends. `validator` holds the state the frame builds on, with
    /// the unfinalized ancestors executed: it is the same whatever this
    /// leader published. The published state stands for the members': what an
    /// ancestor alone makes valid waits until this node published that one.
    fn refused_by_state(
        &self,
        validator: &quil_execution::ExecutionEngineManager,
        frame_number: u64,
        pair: &[(Vec<u8>, Vec<u8>)],
    ) -> bool {
        let frame = quil_execution::manager::ExecutingFrame::Global(frame_number);
        validator.state_refuses(frame, pair)
            || (self.published.as_ref())
                .is_some_and(|published| published.state_refuses(frame, pair))
    }

    /// Compute the `prover_tree_commitment` for the frame being proved:
    /// the global prover shard's (`L1=[0;3]`, `L2=[0xff;32]`) vertex-adds
    /// forest root of the PARENT frame (`frame_number - 1`) — the state the
    /// new frame builds on, which every follower cross-checks in
    /// `verify_prover_root`.
    ///
    /// Reads the DETERMINISTIC recorded parent root via
    /// [`prover_root_at`](quil_hypergraph::HypergraphCrdt::prover_root_at), NOT
    /// the live forest. The live forest is RACY at proposal time: the async
    /// materializer may or may not have already advanced it to `frame_number`,
    /// so a live read lands on the parent OR self unpredictably and forks the
    /// commitment across nodes (the prover-root-mismatch storm). The recorded
    /// per-frame map is identical network-wide (all nodes materialize a frame to
    /// the same root), so binding `prover_root_at(N-1)` is stable and every
    /// follower reproduces it. Falls back to a live read only before the parent
    /// has been recorded (bootstrap).
    ///
    /// Returns empty only when no CRDT is wired (unit tests) or the shard
    /// truly has no root — tolerated by the empty-root branch in
    /// `verify_prover_root`.
    /// Non-blocking single read of the local prover root for `frame_number`: the
    /// deterministic post-materialize-(N-1) value recorded by the frame
    /// materializer, with the genesis (frame ≤ 1) live-forest fallback. `None` when
    /// the parent (N-1) is not yet recorded (frame > 1). Do NOT read the LIVE
    /// forest for a post-genesis frame — it is RACY (the async materializer lags
    /// the faster produce path, so a live read lands on N-2/N-1 unpredictably and
    /// forks the commitment). Shared by the blocking produce path
    /// (`compute_prover_root`) and the non-blocking vote-verify path
    /// (`LeaderProvider::local_prover_root`) so both bind the identical root.
    /// The certified world-state size frame `frame_number` must declare: the
    /// size recorded when this node materialized the parent. Genesis reads the
    /// live (deterministic, identical everywhere) genesis size.
    fn world_state_size_read(&self, frame_number: u64) -> Option<u64> {
        let hg = self.hypergraph.as_ref()?;
        if frame_number <= 1 {
            use num_traits::ToPrimitive;
            return hg.total_size().to_u64();
        }
        hg.world_size_at(frame_number - 1)
    }

    fn prover_root_read(&self, frame_number: u64) -> Option<Vec<u8>> {
        let hg = self.hypergraph.as_ref()?;
        let parent = frame_number.saturating_sub(1);
        let root = match hg.prover_root_at(parent) {
            Some(r) => r,
            // Genesis has no parent to materialize — read the live genesis forest
            // (deterministic; every node's genesis is identical).
            None if frame_number <= 1 => {
                let global_shard = quil_types::store::ShardKey {
                    l1: [0u8; 3],
                    l2: [0xffu8; 32],
                };
                hg.compute_shard_root("vertex", "adds", &global_shard)
            }
            // Post-genesis parent not recorded yet — the caller decides (produce
            // blocks then declines; vote-verify nullifies). NEVER a live read.
            None => return None,
        };
        // A real forest root is 32 bytes; reject the empty/degenerate case.
        if root.len() == 32 || root.len() >= 64 {
            Some(root)
        } else {
            None
        }
    }

    fn compute_prover_root(&self, frame_number: u64) -> Vec<u8> {
        if self.hypergraph.is_none() {
            return Vec::new();
        }
        // SERIAL/MONOTONIC GATE: the leader must not produce frame N until its
        // materializer has recorded the parent (N-1) root (see `prover_root_read`
        // for why a live read is racy). Produce outruns the async materializer by
        // ~1-2 frames, so briefly BLOCK for the in-flight materialize(N-1) to
        // record rather than reading the lagging forest. Bounded so a genuinely-
        // behind materializer (deep catch-up) can't wedge proposing — past the
        // deadline we DECLINE (empty → the view nullifies) rather than producing on
        // a stale/frozen root (which is exactly what let a fleet-wide materializer
        // wedge keep advancing the chain on FROZEN state).
        let mut recorded = self.prover_root_read(frame_number);
        if recorded.is_none() && frame_number > 1 {
            // How long the leader blocks for the in-flight materialize(N-1) to
            // record before declining (view nullifies). Env-tunable so nodes on
            // slower hardware can absorb residual jitter within their view budget.
            // Keep it below the CW leader timeout so a genuinely-wedged materializer
            // still yields the view rather than holding it to the end.
            let max_wait_ms: u64 = std::env::var("QUIL_MATERIALIZE_WAIT_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(5000);
            let max_wait = std::time::Duration::from_millis(max_wait_ms);
            const POLL: std::time::Duration = std::time::Duration::from_millis(25);
            let deadline = std::time::Instant::now() + max_wait;
            while recorded.is_none() && std::time::Instant::now() < deadline {
                std::thread::sleep(POLL);
                recorded = self.prover_root_read(frame_number);
            }
            if recorded.is_none() {
                tracing::warn!(
                    frame = frame_number,
                    parent = frame_number.saturating_sub(1),
                    "parent (N-1) prover root not materialized before deadline — \
                     declining to produce (never build N on an unmaterialized N-1)"
                );
                return Vec::new();
            }
        }
        recorded.unwrap_or_default()
    }

    /// Compute the prover shard's phase 1/2/3 roots (vertex-removes,
    /// hyperedge-adds, hyperedge-removes) — the companions to
    /// [`Self::compute_prover_root`] (phase 0). The global prover shard uses
    /// removes + hyperedge-adds (not just vertex-adds), so these must be
    /// committed too. An empty/degenerate phase normalizes to the
    /// zero root so the aux vector always has exactly 3 fixed-length entries
    /// (matching what `sync_single_shard`'s zero-anchor expects).
    fn compute_prover_aux_roots(&self) -> Vec<Vec<u8>> {
        let Some(hg) = self.hypergraph.as_ref() else {
            return Vec::new();
        };
        let global_shard = quil_types::store::ShardKey {
            l1: [0u8; 3],
            l2: [0xffu8; 32],
        };
        let zero = vec![0u8; if hg.has_forest() { 32 } else { 64 }];
        [
            ("vertex", "removes"),
            ("hyperedge", "adds"),
            ("hyperedge", "removes"),
        ]
        .iter()
        .map(|(s, p)| {
            // The prover shard's HYPEREDGE-ADDS root is NOT committed. That
            // phase holds only the denormalized prover→allocation index
            // (`build_prover_allocation_hyperedge_blob`) — redundant with the
            // phase-0 allocation VERTICES the prover registry actually reads
            // (`prover_registry::refresh` walks vertices, never hyperedges), and
            // consumed by no committee/verifier. Committing it required a LIVE
            // forest read here (there is no materialized-N-1 anchor for aux
            // phases, unlike `compute_prover_root`), which races the async
            // materializer and yields a non-reproducible root: a peer serving
            // its now-advanced live head fails the sync anchor-check forever
            // (the phase-2 "peer phase root != header-committed root" storm).
            // Emit an EMPTY root so the syncer treats it as "no anchor / trust"
            // and skips the phase. Empty is VDF-bound like any other value and
            // read straight from the header by verifiers, so this is
            // rolling-upgrade safe. vertex/hyperedge REMOVES stay empty (zero
            // root) in the prover shard, so they remain stable and are kept.
            if *s == "hyperedge" && *p == "adds" {
                return Vec::new();
            }
            let r = hg.compute_shard_root(s, p, &global_shard);
            if r.len() == 32 || r.len() >= 64 {
                r
            } else {
                zero.clone()
            }
        })
        .collect()
    }

    /// Compute the parent selector from a VDF output: Poseidon hash of
    /// the output bytes, yielding a 32-byte selector. Falls back to
    /// SHA-256 if the Poseidon hash fails (should not happen with
    /// well-formed output).
    fn compute_parent_selector(output: &[u8]) -> [u8; 32] {
        match quil_crypto::poseidon::hash_bytes_to_32(output) {
            Ok(hash) => hash,
            Err(_) => {
                // Fallback: this should not happen with valid 516-byte
                // VDF output. Log would be appropriate here but we keep
                // the function pure and let callers notice via
                // mismatched selectors.
                let hash = Sha256::digest(output);
                let mut out = [0u8; 32];
                out.copy_from_slice(&hash);
                out
            }
        }
    }

    /// Compute the QC identity. Mirror of Go's
    /// `QuorumCertificate.Identity()` at `protobufs/global.go:46-48`
    /// which returns `models.Identity(g.Selector)` — i.e. the Selector
    /// bytes interpreted as the identity directly (Go strings are byte
    /// sequences).
    // Mirror kept alongside `frame_identity`; call sites use the selector
    // bytes directly.
    #[allow(dead_code)]
    fn qc_identity(qc: &quil_types::proto::global::QuorumCertificate) -> Identity {
        qc.selector.clone()
    }

    /// Compute the identity of a GlobalFrame. Mirror of Go's
    /// `GlobalFrame.Identity()` at `protobufs/global.go:142-149`:
    /// `poseidon.HashBytes(g.Header.Output).FillBytes(make([]byte, 32))`.
    fn frame_identity(header: &quil_types::proto::global::GlobalFrameHeader) -> Identity {
        match quil_crypto::poseidon::hash_bytes_to_32(&header.output) {
            Ok(hash) => hash.to_vec(),
            Err(_) => Vec::new(),
        }
    }

    /// Build the request root: a `VectorCommitmentTree` over the
    /// collected MessageBundle payloads, keyed by `sha3_256(payload)`.
    /// Mirrors Go's `consensus_leader_provider.go:256-307`:
    ///
    /// ```go
    /// requestTree := &tries.VectorCommitmentTree{}
    /// for _, msgData := range collectedMessages {
    /// id := sha3.Sum256(msgData)
    /// requestTree.Insert(id[:], msgData, nil, big.NewInt(0))
    /// }
    /// requestRoot := requestTree.Commit(inclusionProver, false)
    /// ```
    ///
    /// Empty inputs yield the canonical empty-root `[0u8; 64]` produced
    /// by `VectorCommitmentTree::commit` on an empty tree. Insert
    /// failures are logged and skipped, matching Go's `if err != nil`
    /// soft-fail (a single bad bundle does not abort the whole frame).
    fn compute_requests_root(&self, messages: &[Vec<u8>]) -> Vec<u8> {
        compute_global_requests_root(messages, self.inclusion_prover.as_ref())
    }
}

/// Compute a global frame's `requests_root` over its canonical request bytes.
///
/// Free function (shared by the producer in [`GlobalLeaderProvider`] and the
/// receive-path verifier that binds a gossiped frame's body to its authenticated
/// header). Keys each request by `SHA3(index_be ‖ msg)` so the commitment binds
/// request ORDER + MULTIPLICITY. The `prover` MUST match the one the producer
/// used (`quil_tries::ShaInclusionProver` in production) or the roots won't agree.
pub fn compute_global_requests_root(
    messages: &[Vec<u8>],
    prover: &dyn quil_types::crypto::InclusionProver,
) -> Vec<u8> {
    use sha3::{Digest as _, Sha3_256};
    let mut tree = quil_tries::VectorCommitmentTree::new();
    for (i, msg) in messages.iter().enumerate() {
        let mut keyed = (i as u64).to_be_bytes().to_vec();
        keyed.extend_from_slice(msg);
        let id: [u8; 32] = Sha3_256::digest(&keyed).into();
        if let Err(e) = tree.insert(&id, msg, &[], &num_bigint::BigInt::from(0)) {
            tracing::warn!(error = %e, "failed to add global request to tree");
            continue;
        }
    }
    tree.commit(prover)
}

/// Unverified candidates a leader checks per shard and proposal, highest
/// first. An archive verifies shard frames on admission, so its candidates
/// arrive verified and this bounds only the work an unverified backlog can
/// cost; a shard whose top candidates all fail waits for a later frame.
pub(crate) const MAX_TIP_VERIFICATIONS: usize = 3;

/// A leader's check of an unverified shard proof.
pub(crate) enum TipCheck {
    Valid,
    Invalid(String),
    /// The parent state cannot judge it now; it stays for a later frame.
    Unavailable,
}

/// The shard proofs a proposal carries, and what it drops.
#[derive(Default)]
pub(crate) struct ShardTips {
    /// One verified proof per shard (its tip), plus any bundle that is not a
    /// single-shard frame (0 or >1 shard frames — e.g. a multi-shard bundle —
    /// passes through untouched).
    pub kept: Vec<Vec<u8>>,
    /// Proofs at or below a shard's tip (the caller drops them).
    pub superseded: Vec<Vec<u8>>,
    /// Proofs that failed verification, with the reason.
    pub invalid: Vec<(Vec<u8>, String)>,
    /// Proofs left in the mempool unchecked or unjudged.
    pub deferred: usize,
    /// The headers of the proofs not kept.
    pub left_out: LeftOut,
}

/// Coalesce shard-frame proof messages to the TIP per shard address: its
/// highest LOCAL frame (`FrameHeader.frame_number`) that is VERIFIED — held
/// verified by the collector (`verified`) or passing `verify` now.
///
/// The global proposer's lockstep filter admits a shard proof by its ANCHOR
/// (`global_frame_number`), NOT its count, so a shard that produced several local
/// frames all anchored to the prior global frame passes them ALL. Rewards are
/// per-global-frame and the tip's state roots subsume its ancestors, so only the
/// tip needs to ride the global frame — this bounds the request set to O(#shards).
///
/// A declared frame number is not evidence. Picking the highest before any
/// certificate check (until 2026-10-15) let any authenticated peer submit a
/// forged higher header for every shard each frame: execution skipped it, and
/// the real proofs it had displaced never rode, so no shard was rewarded.
/// Equal frame numbers (another member's copy of the same frame) collapse to
/// the verified copy whose certificate names the most signers, as GLOBAL pays
/// each signer, then the first in arrival order.
pub(crate) fn select_shard_tips(
    shard_frame_msgs: Vec<Vec<u8>>,
    verified: impl Fn(&[u8]) -> bool + Sync,
    verify: impl Fn(&[u8]) -> TipCheck + Sync,
) -> ShardTips {
    let mut out = ShardTips::default();
    type Candidates = Vec<(u64, usize, Vec<u8>)>;
    let mut shards: std::collections::HashMap<Vec<u8>, Candidates> =
        std::collections::HashMap::new();
    for raw in shard_frame_msgs {
        let mut copies = crate::message_collector::extract_shard_frame_copies(&raw);
        if copies.len() == 1 {
            let (address, frame, signers) = copies.pop().unwrap();
            shards
                .entry(address)
                .or_default()
                .push((frame, signers, raw));
        } else {
            out.kept.push(raw);
        }
    }
    let select = |(address, mut candidates): (Vec<u8>, Candidates), out: &mut ShardTips| {
        // Highest first, then most signers; a stable sort keeps arrival
        // order within those.
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
        let (mut tip, mut checked) = (false, 0);
        for (frame, _, raw) in candidates {
            let mut leave = |reason| out.left_out.note((address.clone(), frame), reason);
            if tip {
                leave(Reason::NewerSelected);
                out.superseded.push(raw);
            } else if verified(&raw) {
                out.kept.push(raw);
                tip = true;
            } else if checked == MAX_TIP_VERIFICATIONS {
                leave(Reason::Unchecked);
                out.deferred += 1;
            } else {
                checked += 1;
                match verify(&raw) {
                    TipCheck::Valid => {
                        out.kept.push(raw);
                        tip = true;
                    }
                    TipCheck::Invalid(reason) => {
                        leave(Reason::Invalid);
                        out.invalid.push((raw, reason));
                    }
                    TipCheck::Unavailable => {
                        leave(Reason::NotJudgeable);
                        out.deferred += 1;
                    }
                }
            }
        }
    };
    let shards: Vec<_> = shards.into_iter().collect();
    let threads = std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .min(shards.len() / 16)
        .max(1);
    if threads == 1 {
        for candidates in shards {
            select(candidates, &mut out);
        }
        return out;
    }
    let chunk = shards.len().div_ceil(threads);
    let mut shards = shards.into_iter();
    let parts: Vec<ShardTips> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|lane| {
                let part: Vec<_> = shards.by_ref().take(chunk).collect();
                let select = &select;
                std::thread::Builder::new()
                    .name(format!("shard-tips-{lane}"))
                    .spawn_scoped(scope, move || {
                        let mut out = ShardTips::default();
                        for candidates in part {
                            select(candidates, &mut out);
                        }
                        out
                    })
                    .expect("spawn a shard tip selection thread")
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("shard tip selection panicked"))
            .collect()
    });
    for part in parts {
        out.kept.extend(part.kept);
        out.superseded.extend(part.superseded);
        out.invalid.extend(part.invalid);
        out.deferred += part.deferred;
        out.left_out.merge(part.left_out);
    }
    out
}

impl LeaderProvider<GlobalState> for GlobalLeaderProvider {
    /// Non-blocking local prover root for `frame_number` (the vote-verify side of
    /// `compute_prover_root`): reads the recorded post-materialize-(N-1) value
    /// without the produce-path blocking wait. `None` if this node hasn't
    /// materialized N-1 yet — the vote seam nullifies in that case, which paces
    /// production to materialization instead of signing a root it can't reproduce.
    fn local_prover_root(&self, frame_number: u64) -> Option<Vec<u8>> {
        self.prover_root_read(frame_number)
    }

    fn local_world_state_size(&self, frame_number: u64) -> Option<u64> {
        self.world_state_size_read(frame_number)
    }

    /// Return leaders for the next rank, ordered by the prover
    /// registry's VDF-distance walk seeded by the parent frame's
    /// Poseidon-hashed output.
    fn get_next_leaders(&self, prior: Option<&State<GlobalState>>) -> Result<Vec<Identity>> {
        // The prior state must have a valid VDF output to seed the
        // ordering. Without it we cannot determine leader order.
        let prior = prior
            .ok_or_else(|| QuilError::Consensus("no prior frame for leader selection".into()))?;

        if prior.state.output.len() != VDF_OUTPUT_LEN {
            return Err(QuilError::Consensus(format!(
                "prior frame output length {} != expected {}",
                prior.state.output.len(),
                VDF_OUTPUT_LEN,
            )));
        }

        // Compute the parent selector: Poseidon(output) -> 32 bytes.
        let parent_selector = Self::compute_parent_selector(&prior.state.output);

        // Get provers ordered by VDF distance to the parent selector.
        // Empty filter = global chain (matches Go's `nil` filter).
        // Committee/leader-rotation set for the frame being decided
        // (parent + 1) — the epoch-aligned membership at that frame.
        let ordered_addresses = self.prover_registry.get_ordered_provers(
            &parent_selector,
            &[],
            prior.state.frame_number + 1,
        )?;

        if ordered_addresses.is_empty() {
            return Err(QuilError::Consensus("no active provers in registry".into()));
        }

        let leaders: Vec<Identity> = ordered_addresses
            .iter()
            .map(|addr| address_to_identity(addr))
            .collect();

        if !leaders.is_empty() {
            tracing::debug!(
                count = leaders.len(),
                first = %hex::encode(&leaders[0]),
                "determined next global leaders",
            );
        }

        Ok(leaders)
    }

    /// Produce a new global frame at the given rank. Full port of Go's
    /// `ProveNextState`:
    ///
    /// 1. Fetch the latest QC and resolve the prior frame
    /// 2. Validate that the prior frame identity matches `prior_state_id`
    /// 3. Collect pending messages from the message collector
    /// 4. Compute the request root from collected messages
    /// 5. Determine prover index among active provers
    /// 6. Compute next difficulty via ASERT
    /// 7. Call `frame_prover.prove_global_frame_header()` (blocks for VDF)
    /// 8. Assemble `GlobalState` with all fields populated
    /// 9. Return `State<GlobalState>`
    fn prove_next_state(
        &self,
        rank: u64,
        _filter: &[u8],
        prior_frame_number: u64,
        prior_state_id: &Identity,
    ) -> Result<State<GlobalState>> {
        // ------------------------------------------------------------------
        // 1. Resolve the prior frame the CONSENSUS layer chose to build on.
        //
        // `(prior_frame_number, prior_state_id)` come straight from the
        // newest QC the pacemaker handed the state producer. We must build
        // on EXACTLY that parent. Historically this re-read the clock
        // store's OWN `get_latest_quorum_certificate`, but that QC can
        // diverge from the consensus newest-QC — e.g. after a coordinated
        // halt the clock store may still name an uncommitted candidate
        // (frame N) that consensus has NOT adopted (its newest-QC is the
        // committed head N-1), or a peer's candidate this node never
        // received. Reading it there made the producer try to load a frame
        // that isn't local (`frame N not found`) or build on a different
        // parent than consensus asked for (a fork). Resolving purely from
        // the passed parent removes that whole divergence class.
        //
        // Resolve the parent by the consensus-chosen IDENTITY, not merely by
        // height. The committed frame at `prior_frame_number` can be a DIFFERENT
        // fork candidate than the one consensus certified (`prior_state_id`) —
        // e.g. this node materialized fork A while the newest QC is on fork B at
        // the same height. Looking up the COMMITTED frame first and only falling
        // back to the candidate on error (the previous order) accepted that
        // wrong-fork committed frame and never consulted the candidate the node
        // actually anchored on, wedging the leader in a permanent "needs sync".
        // So query the candidate keyed by the exact consensus identity FIRST
        // (returns the anchored tip when we hold it), then fall back to the
        // committed frame — whose identity is validated just below, yielding a
        // clean "needs sync + catch-up" only when we genuinely lack the parent.
        let prior = if prior_frame_number == 0 {
            self.clock_store.get_global_clock_frame(0)?
        } else {
            self.clock_store
                .get_global_clock_frame_candidate(prior_frame_number, prior_state_id)
                .or_else(|_| self.clock_store.get_global_clock_frame(prior_frame_number))?
        };

        let prior_header = prior
            .header
            .as_ref()
            .ok_or_else(|| QuilError::Consensus("prior frame has no header".into()))?;

        // ------------------------------------------------------------------
        // 2. Validate the resolved frame's identity matches what consensus
        //    asked for. A mismatch means this node doesn't hold the parent
        //    consensus wants (it needs to sync it) — a clean, recoverable
        //    skip, not a fork.
        // ------------------------------------------------------------------
        let prior_identity = Self::frame_identity(prior_header);
        if prior_identity != *prior_state_id {
            return Err(QuilError::Consensus(format!(
                "needs sync: local frame {} has identity {} but consensus parent is {} — \
                 fetch the parent via catch-up and retry",
                prior_frame_number,
                hex::encode(&prior_identity),
                hex::encode(prior_state_id),
            )));
        }

        let frame_number = prior_header.frame_number + 1;

        // ------------------------------------------------------------------
        // 2b. Pace the chain to the mainnet inter-frame interval.
        //
        // commonware-simplex has no minimum block time: it proposes,
        // finalizes, and immediately opens the next view as fast as the
        // network + VDF prove allow. With the VDF difficulty pinned near
        // the floor that round is ~3s, so frames land at the testnet rate
        // regardless of the frame interval. The VDF is NOT the pace-setter
        // under CW — the proposer is. So gate proposal production here.
        //
        // Each header's `timestamp` is set to `production_now + interval`
        // (step 6 below; `ideal_frame_time_ms`, 10s on mainnet), so the
        // parent's timestamp is 1 interval ahead of the instant the parent
        // was produced. Sleeping until `now >= prior_header.timestamp`
        // therefore spaces our production instant exactly one interval
        // after the parent's — a clean 10s mainnet cadence in both
        // wall-clock and recorded timestamps — without any dependence on
        // VDF difficulty.
        //
        // Capped at one interval so a parent timestamp far in the future
        // (cross-leader clock skew, or a misbehaving prior leader) can
        // never stall this node more than a single frame; if the parent
        // timestamp is already in the past we proceed immediately (we're
        // catching up, don't slow down).
        //
        // The consensus adapter waits this out before preparing the proposal
        // (`GlobalProposer::proposal_pacing`), so a selected-parent leader
        // does not hold its execution lease through it; this is the backstop,
        // checked on the authenticated parent.
        // An execution-branch leader copied its messages before this point:
        // pacing here means it copied them early (logged with the proposal).
        let paced_in_build = {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as i64;
            let wait = proposal_pacing_wait(frame_number, prior_header.timestamp, now_ms);
            if !wait.is_zero() {
                tracing::debug!(
                    frame = frame_number,
                    wait_ms = wait.as_millis() as u64,
                    "pacing global proposal to mainnet interval",
                );
                std::thread::sleep(wait);
            }
            wait
        };
        // Timed from here: the pacing above is deliberate.
        let mut clock = crate::stage_clock::StageClock::start("GLOBAL proposal", frame_number);

        // ------------------------------------------------------------------
        // 3. Collect pending messages, then drop protocol-invalid ones.
        //
        // Collection is non-destructive (so a timed-out proposal doesn't
        // vaporize the mempool). That means a message which fails protocol
        // validation would otherwise be re-collected and re-proposed every
        // rank until it ages out of the retention window. Mirror Go's
        // liveness-provider collect loop
        // (`consensus_liveness_provider.go:86-97`): validate each collected
        // message and `MessageCollector::remove` the failures so they leave
        // the mempool the moment we know they're invalid. Only the
        // surviving (valid) messages ride into this proposal.
        //
        // Shard-`FrameHeader` bundles are NOT re-validated here: they are
        // deduplicated at ingest and fully validated by the materializer,
        // and re-verifying their per-proof VDF multiproofs (unbatchable,
        // and now uncapped — a frame can carry thousands) would load the
        // latency-sensitive prove path. Structurally-invalid bundles were
        // already rejected at ingest.
        // ------------------------------------------------------------------
        let collected = fee_fence_copies_by_signers(capacity_last(
            self.message_collector.collect_for_rank(rank),
        ));
        // The shard headers this proof leaves out. An execution branch's
        // leader starts from those its copy left ([`Self::for_execution_branch`]).
        let mut left_out = match self.mempool {
            Some(_) => LeftOut::default(),
            None => self
                .message_collector
                .replaced_headers(frame_number, &Default::default()),
        };
        // The VDF must commit exactly the body we can serialize. A permissive
        // engine validator can accept bytes that are not a canonical bundle;
        // hashing those and dropping them during the later decode makes our
        // own proposal fail its request-root check.
        let mut malformed = Vec::new();
        let collected: Vec<_> = collected
            .into_iter()
            .filter(|raw| {
                let round_trip =
                    crate::consensus_wire::decode_message_bundle_at(raw, Some(frame_number))
                        .and_then(|bundle| {
                            crate::consensus_wire::proto_message_bundle_to_canonical_bytes_at(
                                &bundle,
                                Some(frame_number),
                            )
                        });
                if round_trip.as_ref().is_ok_and(|canonical| canonical == raw) {
                    true
                } else {
                    left_out.note_bundle(raw, Reason::NonCanonical);
                    malformed.push(raw.clone());
                    false
                }
            })
            .collect();
        if !malformed.is_empty() {
            tracing::warn!(
                frame = frame_number,
                rejected = malformed.len(),
                "discarding non-canonical GLOBAL proposal inputs"
            );
            self.drop_messages(&malformed);
        }
        // Committee-handoff seals: every member of a closing committee submits
        // the same seal and resubmits until its own view shows it recorded,
        // and any peer can send other copies of it (a seal is named by its
        // request and session, public in every copy). One valid copy per seal
        // rides a proposal: copies are validated in the order
        // `order_handoff_copies` gives, and the first that passes rides, so a
        // copy that fails costs one validation and holds no valid one back.
        // Copies of a seal GLOBAL already recorded leave the mempool (each
        // would re-verify a certificate to change nothing).
        let view = self.message_validator.as_ref().and_then(|validator| {
            quil_execution::global_intrinsic::handoff::CommittedView::capture(&validator.crdt())
                .ok()
        });
        let mut handoff = {
            let copies = order_handoff_copies(collected, view.as_ref());
            if !copies.settled.is_empty() {
                tracing::debug!(
                    frame = frame_number,
                    settled = copies.settled.len(),
                    "dropping committee-handoff seals GLOBAL already recorded"
                );
                self.drop_messages(&copies.settled);
            }
            copies
        };
        let messages = match self.message_validator.as_ref() {
            Some(validator) => {
                // The collector holds GLOBAL messages, validated against the
                // global intrinsic engine address (0xff..), matching Go's
                // `globalMessageAddress`.
                let global_addr = [0xFFu8; 32];
                // With each message's collection index, to restore that order.
                let mut valid: Vec<(usize, Vec<u8>)> = Vec::with_capacity(handoff.remaining());
                let mut invalid: Vec<Vec<u8>> = Vec::new();
                // Those of them no later frame accepts, judged over the frame
                // `final_frame` at the latest: the published base of an
                // execution branch, whose own frames may be abandoned.
                let mut refused_for_good: Vec<Vec<u8>> = Vec::new();
                let final_frame = match &self.mempool {
                    Some((_, base)) => *base,
                    None => frame_number.saturating_sub(1),
                };
                // Categorized drop breakdown: `"<msg_type> :: <reason>" -> count`,
                // logged with the summary below. The per-message reason is otherwise
                // debug-only, hiding WHICH message types + reasons dominate the drops
                // (e.g. below-quorum shard-frame certs vs benign duplicate re-confirms).
                let mut drop_reasons: std::collections::HashMap<String, usize> =
                    std::collections::HashMap::new();
                let msg_type = |raw: &[u8]| -> String {
                    if raw.len() >= 4 {
                        format!(
                            "0x{:08x}",
                            u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
                        )
                    } else {
                        "short".to_string()
                    }
                };
                // First pass: hold in-lockstep shard proofs for tip coalescing
                // (below); validate non-shard messages inline.
                let mut in_lockstep_shard: Vec<Vec<u8>> = Vec::new();
                // A proposal must fit its execution deadline. Messages left
                // unvalidated once the budget is spent stay in the mempool for
                // a later frame; on a loaded node, 30 prover messages took
                // 160 s here and no leader could propose.
                let validation_started = std::time::Instant::now();
                let (mut deferred, mut deferred_capacity) = (0usize, 0usize);
                let mut unjudged_seals = 0usize;
                // Fee vote fence headers: one copy per shard frame rides, the
                // first that validates in `fee_fence_copies_by_signers`'
                // order, and the others wait in the mempool.
                let mut fence_riding: std::collections::HashSet<(Vec<u8>, u64)> =
                    std::collections::HashSet::new();
                // What this proposal leaves out without refusing it, by
                // `"<msg_type> :: <reason>"`: messages this node cannot judge
                // now (a header, anchor or store read it lacks: no evidence
                // against them) and shard proofs anchored ahead of this frame.
                // They are not remembered as refused and stay in the mempool
                // until one validates, is refused or its window evicts it.
                // Refused (until 2026-11-20), each left the public mempool
                // for good and its sender had to send it again.
                let mut held: std::collections::HashMap<String, usize> =
                    std::collections::HashMap::new();
                // Those that read application state over a parent this archive
                // does not own ([`crate::reader_rule`]).
                let mut held_readers = 0usize;
                let mut fence_unavailable = 0usize;
                // Op kinds → (messages, total ms, slowest ms), logged when
                // validation is slow, to tell one costly op from a slow store.
                let mut validation_ms: std::collections::HashMap<String, (usize, u64, u64)> =
                    std::collections::HashMap::new();
                // A refusal stands while validation reads the same state.
                let context = validator
                    .crdt()
                    .read_frame_cursor(&quil_store::encoding::global_materialized_cursor_key())
                    .ok()
                    .map(|committed| (frame_number, prior_state_id.to_vec(), committed));
                self.rejected.lock().unwrap().enter(context.clone());
                if let Some(lane) = &self.proof_lane {
                    lane.expire(std::time::Instant::now());
                }
                while let Some((index, raw)) = handoff.next_message() {
                    if crate::message_collector::bundle_has_shard_frame(&raw) {
                        // Windowed lockstep: a shard proof rides ONLY if its ANCHOR
                        // (`global_frame_number`) lies in this frame's window (or is
                        // genesis anchor 0) — NOT by its local frame number. GLOBAL
                        // validation and execution refuse any other and skip it, so a
                        // packed one earns nothing — drop it here.
                        if crate::message_collector::bundle_shard_frames_in_lockstep(
                            &raw,
                            frame_number,
                        ) {
                            if self.parent_owned {
                                in_lockstep_shard.push(raw);
                            } else {
                                left_out.note_bundle(&raw, Reason::ParentNotOwned);
                                held_readers += 1;
                                *held
                                    .entry(format!(
                                        "{} :: {}",
                                        msg_type(&raw),
                                        crate::reader_rule::PARENT_NOT_OWNED
                                    ))
                                    .or_insert(0) += 1;
                            }
                        } else if crate::message_collector::bundle_shard_frames_ahead(
                            &raw,
                            frame_number,
                        ) {
                            // A later frame may carry it.
                            left_out.note_bundle(&raw, Reason::AnchorAhead);
                            *held
                                .entry(format!(
                                    "{} :: shard proof anchored ahead of this frame",
                                    msg_type(&raw)
                                ))
                                .or_insert(0) += 1;
                        } else {
                            left_out.note_bundle(&raw, Reason::AnchorOut);
                            *drop_reasons
                                .entry(format!("{} :: out-of-lockstep-shard-frame", msg_type(&raw)))
                                .or_insert(0) += 1;
                            tracing::debug!(
                                frame = frame_number,
                                "dropping out-of-lockstep shard frame proof from this proposal's inputs",
                            );
                            invalid.push(raw);
                        }
                        continue;
                    }
                    // A copy of seals that another copy already carries waits
                    // in the mempool, unvalidated.
                    if handoff.held_back(index) {
                        continue;
                    }
                    let fence_keys = crate::message_collector::fee_fence_keys(&raw);
                    if !fence_keys.is_empty()
                        && fence_keys.iter().all(|key| fence_riding.contains(key))
                    {
                        continue;
                    }
                    let hash: [u8; 32] = Sha256::digest(&raw).into();
                    if let Some(reason) = self.rejected.lock().unwrap().refused(&hash) {
                        *drop_reasons
                            .entry(format!("{} :: refused earlier: {}", msg_type(&raw), reason))
                            .or_insert(0) += 1;
                        invalid.push(raw);
                        continue;
                    }
                    // A seal copy refused while its seals' sources stood
                    // where they stand now, in a recent frame on any parent.
                    let remembered = self.rejected.lock().unwrap().has_copy(&hash);
                    let tips = handoff
                        .seals_of(index)
                        .filter(|_| remembered)
                        .and_then(|seals| seal_tips(view.as_ref(), seals));
                    let copy_refusal = tips.and_then(|tips| {
                        self.rejected
                            .lock()
                            .unwrap()
                            .copy_refused(&hash, frame_number, &tips)
                    });
                    if let Some(reason) = copy_refusal {
                        *drop_reasons
                            .entry(format!("{} :: refused earlier: {}", msg_type(&raw), reason))
                            .or_insert(0) += 1;
                        invalid.push(raw);
                        continue;
                    }
                    if !self.parent_owned
                        && crate::reader_rule::reads_application_state(
                            &raw,
                            frame_number,
                            validator.pricing_network(),
                            &*self.prover_registry,
                        )
                    {
                        held_readers += 1;
                        *held
                            .entry(format!(
                                "{} :: {}",
                                msg_type(&raw),
                                crate::reader_rule::PARENT_NOT_OWNED
                            ))
                            .or_insert(0) += 1;
                        continue;
                    }
                    if validation_started.elapsed() >= MESSAGE_VALIDATION_BUDGET {
                        deferred += 1;
                        if crate::message_collector::carries_capacity_message(&raw) {
                            deferred_capacity += 1;
                        }
                        continue;
                    }
                    let started = std::time::Instant::now();
                    #[cfg(test)]
                    let staged = self.rejected.lock().unwrap().staged(&hash);
                    #[cfg(not(test))]
                    let staged = None;
                    // Confidential proofs ride only verified here and
                    // settled: none is verified under the lease.
                    let gate = match staged {
                        Some(_) => ConfidentialGate::Proceed,
                        None => self.confidential_gate(validator, frame_number, &raw),
                    };
                    if let ConfidentialGate::Hold(reason) = gate {
                        if reason == NO_VERIFIER {
                            if let Some(since_last) = crate::bounded_warn::due(
                                "GLOBAL leader without a proof verifier",
                                &[],
                                &[],
                            ) {
                                tracing::warn!(
                                    frame = frame_number,
                                    message = %hex::encode(&hash[..8]),
                                    since_last,
                                    check = "this archive's proposals leave confidential messages out; others carry them; enable this archive's proof worker",
                                    "GLOBAL leader holds a confidential message: no confidential proof verifier on this archive",
                                );
                            }
                        }
                        *held
                            .entry(format!("{} :: {}", msg_type(&raw), reason))
                            .or_insert(0) += 1;
                        continue;
                    }
                    // A seal proof rides only when this archive's own copies
                    // of its sampled values match it; one it cannot check
                    // stays in the mempool for a leader that can.
                    let outcome = match staged {
                        Some(error) => Err(error),
                        None if gate == ConfidentialGate::Refuse => Err(QuilError::InvalidArgument(
                            "confidential proof rejected by this node's verifier".into(),
                        )),
                        None => validator
                            .validate_message(frame_number, &global_addr, &raw)
                            .and_then(|()| {
                                match validator.local_seal_verdict(
                                    frame_number,
                                    &global_addr,
                                    &raw,
                                    Some(validation_started + MESSAGE_VALIDATION_BUDGET),
                                ) {
                                    LocalVerdict::Match => Ok(true),
                                    // Refused forever, a seal whose only misses
                                    // no archive can close would halt its seat.
                                    LocalVerdict::Missing(misses)
                                        if misses.proposable_at(frame_number) =>
                                    {
                                        tracing::info!(
                                            message = %hex::encode(&hash[..8]),
                                            frame = frame_number,
                                            due = misses.due,
                                            cipher = misses.cipher,
                                            "seal proposed unjudged in its last frames before its deadline: every sampled record read and held with the state's value; misses only in ciphertext the state does not bind",
                                        );
                                        Ok(true)
                                    }
                                    LocalVerdict::Missing(misses) => {
                                        if frame_number.saturating_add(1) == misses.due {
                                            tracing::warn!(
                                                message = %hex::encode(&hash[..8]),
                                                frame = frame_number,
                                                due = misses.due,
                                                cipher = misses.cipher,
                                                differs = misses.differs,
                                                budget = misses.budget,
                                                unheld = misses.unheld,
                                                other_value = misses.other_value,
                                                unjudged = misses.unjudged,
                                                "seal not proposed in its last frame; GLOBAL refuses it from frame `due`: check that this archive holds its sampled records at the seal's snapshot (unheld) with the state's value (other_value), in the sealed form (differs: another form of that value, which archives holding it propose); records left unread by the read budget (budget) or the validation budget (unjudged) resume in the next frame, so persistent counts mean its checks fall behind",
                                            );
                                        }
                                        Ok(false)
                                    }
                                    LocalVerdict::Mismatch => Err(QuilError::InvalidArgument(
                                        "storage epoch proof: a sealed value is not this archive's copy of the state's".into(),
                                    )),
                                }
                            }),
                    };
                    let ms = started.elapsed().as_millis() as u64;
                    let entry = validation_ms
                        .entry(message_kinds(&raw))
                        .or_insert((0, 0, 0));
                    *entry = (entry.0 + 1, entry.1 + ms, entry.2.max(ms));
                    match outcome {
                        Ok(false) => unjudged_seals += 1,
                        Ok(true) => {
                            handoff.ride(index);
                            fence_riding.extend(fence_keys);
                            valid.push((index, raw));
                        }
                        // A message this node cannot judge now waits for a
                        // later frame, as a shard tip does: held, never
                        // refused. Fence evidence dropped would leave its
                        // session's members waiting on a frame GLOBAL never
                        // fences.
                        Err(e) if e.is_execution_unavailable() => {
                            if !fence_keys.is_empty() {
                                fence_unavailable += 1;
                            }
                            *held
                                .entry(format!(
                                    "{} :: {}",
                                    msg_type(&raw),
                                    reason_bucket(&e.to_string())
                                ))
                                .or_insert(0) += 1;
                            tracing::debug!(
                                frame = frame_number,
                                error = %e,
                                fence_header = !fence_keys.is_empty(),
                                "GLOBAL message not verifiable this frame; left for a later one",
                            );
                        }
                        Err(e) => {
                            let error = e.to_string();
                            crate::storage_proof_refusal::note(frame_number, &raw, &error);
                            if refusal_lasts_from(&error).is_some_and(|from| from <= final_frame) {
                                refused_for_good.push(raw.clone());
                            }
                            let reason = reason_bucket(&error);
                            *drop_reasons
                                .entry(format!("{} :: {}", msg_type(&raw), reason))
                                .or_insert(0) += 1;
                            handoff.refuse(index);
                            let tips = handoff
                                .seals_of(index)
                                .and_then(|seals| seal_tips(view.as_ref(), seals));
                            if let (QuilError::InvalidArgument(_), Some(tips)) = (&e, tips) {
                                self.rejected.lock().unwrap().remember_copy(
                                    hash,
                                    frame_number,
                                    tips,
                                    reason.clone(),
                                );
                            }
                            self.rejected
                                .lock()
                                .unwrap()
                                .remember(&context, hash, reason);
                            tracing::debug!(
                                frame = frame_number,
                                error = %e,
                                "dropping protocol-invalid message from this proposal's inputs",
                            );
                            invalid.push(raw);
                        }
                    }
                }
                valid.sort_by_key(|(index, _)| *index);
                let mut valid: Vec<Vec<u8>> = valid.into_iter().map(|(_, raw)| raw).collect();
                let validated_in = validation_started.elapsed();
                if validated_in >= crate::stage_clock::SLOW_EXECUTION {
                    crate::stage_clock::note_slow("GLOBAL message validation", validated_in);
                }
                if validated_in >= crate::stage_clock::WARN_AFTER {
                    let mut by_kind: Vec<_> = validation_ms.into_iter().collect();
                    by_kind.sort_by(|a, b| b.1 .1.cmp(&a.1 .1));
                    tracing::warn!(
                        frame = frame_number,
                        total_ms = validation_started.elapsed().as_millis() as u64,
                        by_kind = %by_kind
                            .iter()
                            .map(|(kind, (n, total, max))| format!("{n}× {kind}: {total} ms (max {max})"))
                            .collect::<Vec<_>>()
                            .join(" | "),
                        "slow GLOBAL message validation",
                    );
                }
                // Tip-per-shard coalescing. The lockstep gate admits a shard
                // proof by its ANCHOR, NOT its count — a shard that produced several
                // local frames all anchored to the same prior global frame passes them
                // ALL, ballooning the request set (N× attestation verify + apply-due
                // scan in materialize). Rewards are per-global-frame and the tip's
                // state roots subsume its ancestors, so only the HIGHEST LOCAL frame
                // per shard address needs to ride the global frame. Coalesce to the
                // tip → request set O(#shards).
                if unjudged_seals > 0 {
                    tracing::info!(
                        frame = frame_number,
                        unjudged_seals,
                        "seal proofs whose sampled values this archive cannot read at their snapshot; left in the mempool for a leader that holds them",
                    );
                }
                if deferred > 0 {
                    tracing::warn!(
                        frame = frame_number,
                        deferred,
                        deferred_capacity,
                        validated = valid.len() + invalid.len(),
                        budget_ms = MESSAGE_VALIDATION_BUDGET.as_millis() as u64,
                        "GLOBAL message validation budget spent; deferring the rest to a later frame (deferred_capacity of them persistent-sector capacity messages, which are validated last)",
                    );
                }
                crate::message_collector::order_copies_by_signers(&mut in_lockstep_shard);
                // Each shard's tip must be verified: held verified by the
                // collector (an archive verifies on admission) or checked here,
                // with refusals remembered under this validation context.
                let mut tips = {
                    let (collector, rejected) = (&self.message_collector, &self.rejected);
                    let (context, global_addr) = (&context, &global_addr);
                    select_shard_tips(
                        in_lockstep_shard,
                        |raw| collector.is_verified(raw),
                        |raw| {
                            let hash: [u8; 32] = Sha256::digest(raw).into();
                            if let Some(reason) = rejected.lock().unwrap().refused(&hash) {
                                return TipCheck::Invalid(reason);
                            }
                            match validator.validate_message(frame_number, global_addr, raw) {
                                Ok(()) => TipCheck::Valid,
                                Err(e) if e.is_execution_unavailable() => TipCheck::Unavailable,
                                Err(e) => {
                                    let reason = reason_bucket(&e.to_string());
                                    rejected.lock().unwrap().remember(
                                        context,
                                        hash,
                                        reason.clone(),
                                    );
                                    TipCheck::Invalid(reason)
                                }
                            }
                        },
                    )
                };
                left_out.merge(std::mem::take(&mut tips.left_out));
                // A verified tip rides only while this node holds every
                // application frame body executing it needs. Archives wait
                // for those bodies before they execute the GLOBAL frame, so
                // one a committee certified but never released would halt
                // GLOBAL on all of them. The rest stay in the mempool, for a
                // later frame within their anchor window.
                if let Some(available) = self.body_availability.as_ref() {
                    let kept = std::mem::take(&mut tips.kept);
                    let offered = kept.len();
                    let settlement =
                        self.proof_settlement
                            .as_ref()
                            .map(|settling| SettlementCheck {
                                frame_number,
                                settling: &**settling,
                            });
                    let selection = hold_back_unavailable_shard_proofs(
                        kept,
                        &**available,
                        settlement,
                        set_app_frame_budget(),
                    );
                    tips.kept = selection.ready;
                    left_out.merge(selection.left_out);
                    let held_back =
                        offered - tips.kept.len() - selection.deferred - selection.settling;
                    let first = selection.missing.first();
                    // Counted into one summary line per interval
                    // ([`crate::inclusion_summary`]), not logged per proposal.
                    crate::inclusion_summary::note_proposal(
                        frame_number,
                        offered,
                        tips.kept.len(),
                        held_back,
                        first.map(|need| (need.address.as_slice(), need.frame_number)),
                        selection.deferred,
                        selection.largest_deferred,
                    );
                    crate::inclusion_summary::note_budget(
                        frame_number,
                        selection.budget,
                        &selection.shards,
                        selection.furthest.as_ref(),
                        selection.deferred,
                    );
                    tracing::debug!(
                        frame = frame_number,
                        offered,
                        carried = tips.kept.len(),
                        carried_app_frames = selection.frames,
                        held_back,
                        first_held_back_shard = %first.map_or(String::new(), |need| hex::encode(&need.address)),
                        first_held_back_frame = first.map_or(0, |need| need.frame_number),
                        deferred = selection.deferred,
                        deferred_app_frames = selection.deferred_frames,
                        largest_deferred_gap = selection.largest_deferred,
                        settling = selection.settling,
                        budget = selection.budget,
                        "shard tips selected for this GLOBAL proposal: those whose application frame bodies this \
                         archive holds, smallest gap first within the application frame budget, and the furthest \
                         behind of the rest"
                    );
                }
                valid.extend(tips.kept);
                for s in &tips.superseded {
                    *drop_reasons
                        .entry(format!("{} :: coalesced-superseded-shard-tip", msg_type(s)))
                        .or_insert(0) += 1;
                }
                invalid.extend(tips.superseded);
                for (raw, reason) in tips.invalid {
                    *drop_reasons
                        .entry(format!("{} :: shard tip: {}", msg_type(&raw), reason))
                        .or_insert(0) += 1;
                    invalid.push(raw);
                }
                if tips.deferred > 0 {
                    *held
                        .entry("shard tip :: not verifiable this frame".to_string())
                        .or_insert(0) += tips.deferred;
                }
                self.held_readers
                    .store(held_readers, std::sync::atomic::Ordering::Relaxed);
                if !held.is_empty() {
                    let mut breakdown: Vec<(String, usize)> = held.into_iter().collect();
                    breakdown.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                    tracing::info!(
                        frame = frame_number,
                        held = breakdown.iter().map(|(_, n)| n).sum::<usize>(),
                        fence_headers = fence_unavailable,
                        by_reason = %breakdown
                            .iter()
                            .map(|(k, n)| format!("{n}× {k}"))
                            .collect::<Vec<_>>()
                            .join(" | "),
                        scope = "this node",
                        until = "each validates, is refused, or its window evicts it",
                        "GLOBAL messages left out of this proposal unrefused; they stay in the mempool",
                    );
                }
                if !invalid.is_empty() {
                    // Sorted, human-readable breakdown of WHY messages were dropped —
                    // turns the opaque `removed=N` count into per-type/reason buckets
                    // so a persistent stall (e.g. legitimate confirms being dropped)
                    // is visible without debug logging.
                    let mut breakdown: Vec<(String, usize)> = drop_reasons.into_iter().collect();
                    breakdown.sort_by(|a, b| b.1.cmp(&a.1));
                    let by_reason = breakdown
                        .iter()
                        .map(|(k, n)| format!("{n}× {k}"))
                        .collect::<Vec<_>>()
                        .join(" | ");
                    let mempool = match &self.mempool {
                        Some((mempool, _)) => mempool,
                        None => &self.message_collector,
                    };
                    let left_for_good = mempool.remove_refused(&refused_for_good, final_frame);
                    let left_mempool = release_applied(
                        &self.message_collector,
                        self.mempool
                            .as_ref()
                            .map(|(mempool, base)| (mempool.as_ref(), *base)),
                        &invalid,
                        |raw| validator.applied_seat_parts(raw),
                    );
                    tracing::info!(
                        frame = frame_number,
                        removed = invalid.len(),
                        from = if self.mempool.is_some() {
                            "proposal copy and global mempool"
                        } else {
                            "global mempool"
                        },
                        left_mempool = left_mempool + left_for_good,
                        refused_for_good = refused_for_good.len(),
                        by_reason = %by_reason,
                        "dropped protocol-invalid messages",
                    );
                }
                valid
            }
            None => handoff.first_copies(),
        };
        // A trimmed proposal carries the messages chosen to fit, in the
        // order above.
        let mut messages = messages;
        if let Some(only) = self.carried_only.lock().unwrap().as_ref() {
            let offered = messages.len();
            messages.retain(|raw| {
                let rides = only.contains(&<[u8; 32]>::from(Sha256::digest(raw)));
                if !rides {
                    left_out.note_bundle(raw, Reason::WriteOrTimeBudget);
                }
                rides
            });
            tracing::debug!(
                frame = frame_number,
                rank,
                carried = messages.len(),
                deferred = offered - messages.len(),
                "GLOBAL proposal trimmed to its write budget; the rest stay pending",
            );
        }
        let messages = self.within_global_block(frame_number, rank, messages, &mut left_out);
        {
            let mut all = self.left_out.lock().unwrap();
            if self.mempool.is_none() {
                *all = LeftOut::default();
            }
            all.merge(left_out);
            all.carry(&messages);
        }

        match &self.pool {
            // One line per own proposal; the pool fields describe the public
            // mempool when this proposal copied it, the intake fields the
            // shard-frame submits since the previous proposal's copy.
            Some(pool) => tracing::info!(
                frame = frame_number,
                rank,
                message_count = messages.len(),
                pool_shards = pool.shards,
                pool_anchored_parent = pool.anchored_parent,
                pool_anchored_earlier = pool.anchored_earlier,
                pool_out_of_window = pool.out_of_window,
                pool_applied_skipped = pool.applied_skipped,
                pool_seals = pool.seals,
                pool_seal_bytes = pool.seal_bytes,
                pool_verified = pool.verified,
                pool_unverified = pool.unverified,
                verifying = pool.verifying,
                verify_tasks = pool.gate_in_flight,
                submits_accepted = pool.intake.accepted,
                held_unverifiable = pool.intake.held_unverifiable,
                held_verifier_busy = pool.intake.held_verifier_busy,
                refused_rank_full = pool.intake.refused_rank_full,
                refused_awaiting_execution = pool.intake.refused_awaiting_execution,
                refused_invalid = pool.intake.refused_invalid,
                refused_unknown_shard = pool.intake.refused_unknown_shard,
                refused_verifier_busy = pool.intake.refused_verifier_busy,
                verify_tasks_dropped = pool.intake.gate_dropped,
                since_accepted_ms = crate::proposal_pool::ms_field(pool.intake.since_accepted_ms),
                since_published_ms = crate::proposal_pool::ms_field(pool.intake.since_published_ms),
                paced_after_copy_ms = paced_in_build.as_millis() as u64,
                "proving next global state",
            ),
            None => tracing::info!(
                frame = frame_number,
                rank,
                message_count = messages.len(),
                "proving next global state",
            ),
        }
        if let Some(pool) = &self.pool {
            crate::inclusion_summary::note_pool(frame_number, pool);
        }
        if !paced_in_build.is_zero() && self.pool.is_some() {
            tracing::warn!(
                frame = frame_number,
                rank,
                paced_after_copy_ms = paced_in_build.as_millis() as u64,
                scope = "local",
                action = "report",
                check = "this GLOBAL proposal copied the mempool before its frame was due and carries only what had arrived by then; report this line with the proposal line above it",
                "GLOBAL proposal copied its messages before waiting out its frame interval",
            );
        }
        clock.mark("collect messages");

        // ------------------------------------------------------------------
        // 4. Compute request root from collected messages
        // ------------------------------------------------------------------
        let requests_root = self.compute_requests_root(&messages);
        clock.mark("requests root");

        // ------------------------------------------------------------------
        // 5. Verify this node is an active prover and find our index
        // ------------------------------------------------------------------
        let active_provers = self.prover_registry.get_active_provers(&[], frame_number)?;
        let prover_index = active_provers
            .iter()
            .position(|p| p.address == self.local_prover_address);

        if prover_index.is_none() {
            return Err(QuilError::Consensus("not a prover".into()));
        }
        clock.mark("active provers");

        // ------------------------------------------------------------------
        // 6. Compute difficulty
        // ------------------------------------------------------------------
        // Go adds 10 seconds to the timestamp for the difficulty
        // calculation, matching the expected block interval. A localnet that
        // sets `QUIL_FRAME_TIME_MS` adds its shorter interval instead, which
        // step 2b's pacing then waits out.
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        let frame_time_ms =
            i64::try_from(quil_types::consensus::ideal_frame_time_ms_at(frame_number))
                .unwrap_or(i64::MAX);
        let timestamp = now_ms.saturating_add(frame_time_ms); // +10s on mainnet, matching Go
        let difficulty = self
            .difficulty_adjuster
            .get_next_difficulty(rank, timestamp);

        tracing::debug!(
            difficulty,
            frame = frame_number,
            "next difficulty for frame",
        );

        // ------------------------------------------------------------------
        // 7. VDF prove + sign — blocks for seconds.
        //
        // ProveGlobalFrameHeader internally computes
        //   parent = poseidon(previous_frame.output[:516])
        //   challenge = sha3(frame# || timestamp || difficulty ||
        //                     parent || commitments... || prover_root ||
        //                     request_root)
        //   output = WesolowskiSolve(challenge, difficulty)
        //   signature = signer.SignWithDomain(challenge||output, "global")
        //
        // `prover_root` is the global prover shard commitment over the
        // committed state through the parent frame — bound into the VDF
        // challenge here AND carried on the header (`prover_tree_commitment`)
        // so every follower re-derives and cross-checks it in the
        // materializer, POMW mint, prover-kick verification, and state
        // sync. Computed from the CRDT (Go's `rebuildShardCommitments`
        // proverRoot). The per-L1 `global_commitments` array is still a
        // placeholder (not cross-checked at runtime, only VDF-bound) —
        // follow-up wiring.
        let prover_index_u8 = prover_index.map(|i| i as u8).unwrap_or(0);
        // The 256 Level-1 global bucket commitments (per first address byte),
        // retrieved live from the CRDT forest. Bound into the VDF challenge and
        // carried on the header via `GlobalState.global_commitments`.
        let commitments = self.bucket_commitments(frame_number)?;
        clock.mark("global commitments");
        let prover_root: Vec<u8> = self.compute_prover_root(frame_number);
        clock.mark("prover root");
        if prover_root.is_empty() && frame_number > 1 {
            // STRICT GATE (see compute_prover_root): the parent (N-1) prover root is
            // not materialized, so we cannot bind a valid prover_tree_commitment.
            // DECLINE — `propose` maps this Err to a nullified view — rather than
            // producing on a stale/empty root. Never build N without materializing
            // N-1. Resumes once the materializer catches the parent up.
            return Err(QuilError::Consensus(format!(
                "cannot produce frame {frame_number}: parent {} not materialized \
                 (prover root unavailable)",
                frame_number.saturating_sub(1)
            )));
        }
        if prover_root.is_empty() {
            tracing::warn!(
                frame = frame_number,
                "proving genesis global frame with EMPTY prover_tree_commitment",
            );
        }
        // Prover shard phases 1/2/3 roots — bound into the VDF
        // challenge + carried on the header so catch-up authenticates all phases.
        let prover_aux_roots: Vec<Vec<u8>> = self.compute_prover_aux_roots();
        clock.mark("prover aux roots");
        // Certified pricing input: the network size recorded with the parent's
        // prover root (the prover-root gate above already waited for it).
        let world_state_size: u64 = if self.hypergraph.is_some() {
            self.world_state_size_read(frame_number).ok_or_else(|| {
                QuilError::Consensus(format!(
                    "cannot produce frame {frame_number}: parent {} world-state size not recorded",
                    frame_number.saturating_sub(1)
                ))
            })?
        } else {
            0
        };
        clock.mark("world size");
        let prove_start = std::time::Instant::now();
        let header = self.frame_prover.prove_global_frame_header(
            prior_header,
            &commitments,
            &prover_root,
            &prover_aux_roots,
            &requests_root,
            world_state_size,
            self.signer.as_ref(),
            timestamp,
            difficulty as u32,
            prover_index_u8,
        )?;
        let proving = prove_start.elapsed();
        crate::metrics::record_vdf_prove_duration(proving.as_secs_f64());
        crate::global_turn::note_proof(proving);
        clock.mark("vdf");

        // ------------------------------------------------------------------
        // 9. Assemble GlobalState
        // ------------------------------------------------------------------
        // The prover_tree_commitment is the CRDT prover-shard root we just
        // bound into the VDF challenge above — it MUST equal the
        // `prover_root` passed to `prove_global_frame_header`, since the
        // stored header is rebuilt from THIS `GlobalState`
        // (`cw_global_seams::global_frame_from_state`) and every follower's
        // `verify_global_frame_header` recomputes the challenge from the
        // header's own `prover_tree_commitment`. The signature is populated
        // by the consensus signing step after the proposal is voted on.
        // Decode each canonical bundle into a prost `MessageBundle`
        // (the proto type the materializer expects). Bundles that
        // fail decode are skipped — `requests_root` was hashed over
        // the canonical bytes, so a partial set here would mismatch,
        // but in practice the same `decode_message_bundle` call has
        // already round-tripped these on every other replica's
        // receive path, so a leader-side failure indicates the same
        // bundle would also fail downstream.
        let proto_messages: Vec<quil_types::proto::global::MessageBundle> = messages
            .iter()
            .filter_map(|raw| {
                crate::consensus_wire::decode_message_bundle_at(raw, Some(frame_number)).ok()
            })
            .collect();
        let state = GlobalState::new(
            frame_number,
            rank,
            timestamp,
            difficulty as u32,
            header.output.clone(),
            header.parent_selector.clone(),
            self.local_prover_address.clone(),
            prover_root.clone(), // prover_tree_commitment — must match the VDF challenge
            requests_root,
            Vec::new(), // signature — populated by consensus signing step
        )
        // Attach the collected messages so they ride with the proposal
        // into `GlobalFrame.requests` and reach every replica's
        // materializer on finalization.
        .with_messages(proto_messages)
        // Carry the 256 global commitments bound into the VDF challenge so the
        // rebuilt header (`global_frame_from_state`) reproduces them verbatim.
        .with_global_commitments(commitments)
        // Same for the prover shard's phase 1/2/3 roots.
        .with_prover_aux_roots(prover_aux_roots)
        .with_world_state_size(world_state_size);

        // ------------------------------------------------------------------
        // 10. Build and return State<GlobalState>
        // ------------------------------------------------------------------
        let identifier = state.compute_identity();

        tracing::info!(
            frame = frame_number,
            rank,
            identifier = %hex::encode(&identifier),
            "proved global frame",
        );

        // A leader over an execution branch may prove this frame again with
        // fewer messages: its lease logs once, after the last proof.
        if self.mempool.is_none() {
            self.log_left_out(frame_number, rank);
        }
        Ok(State {
            rank,
            identifier,
            proposer_id: address_to_identity(&self.local_prover_address),
            parent_qc_identity: prior_state_id.clone(),
            parent_qc_rank: rank.saturating_sub(1),
            // Leader-side construction: `prove_next_state` doesn't
            // receive the parent QC trait object. The QC arc is
            // populated on the receiver side from the wire-decoded
            // proposal.
            parent_quorum_certificate: None,
            timestamp: timestamp as u64,
            state,
        })
    }
}

// `prove_next_state` (the VDF/clock-store path) is integration-tested
// via the consensus bootstrap tests on real stores. The unit tests
// below cover `get_next_leaders` (leader selection) and the pure
// helper functions, which need only a `ProverRegistry`.

/// `collected` with persistent-sector capacity messages behind every other
/// message, each part in its own order, so the validation budget reaches
/// shard headers, storage epoch proofs and prover messages first: a capacity
/// certificate costs a STARK verification, and on 2026-11-08 a leader
/// validated 220 messages and deferred 843 behind them. Leader policy only:
/// a frame carries its messages in the order its leader gives, and every
/// archive executes that order.
pub(crate) fn capacity_last(collected: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let (capacity, rest): (Vec<_>, Vec<_>) = collected
        .into_iter()
        .partition(|raw| crate::message_collector::carries_capacity_message(raw));
    rest.into_iter().chain(capacity).collect()
}

/// `collected` with the bundles carrying fee vote fence headers
/// ([`crate::message_collector::fee_fence_keys`]) in their own places, most
/// signers first, read from each certificate's bitmap and not verified; every
/// other bundle keeps its place. A proposal carries the first copy of each
/// fence that validates.
pub(crate) fn fee_fence_copies_by_signers(mut collected: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let places: Vec<usize> = (0..collected.len())
        .filter(|&place| !crate::message_collector::fee_fence_keys(&collected[place]).is_empty())
        .collect();
    let mut copies: Vec<Vec<u8>> = places
        .iter()
        .map(|&place| std::mem::take(&mut collected[place]))
        .collect();
    crate::message_collector::order_copies_by_signers(&mut copies);
    for (place, copy) in places.into_iter().zip(copies) {
        collected[place] = copy;
    }
    collected
}

/// The committee-handoff submissions a bundle carries, when it carries
/// nothing else (`None` otherwise, or when it does not decode).
fn handoff_only_submissions(
    raw: &[u8],
) -> Option<Vec<quil_execution::global_intrinsic::handoff::SealSubmission>> {
    use quil_execution::global_intrinsic::handoff::{SealSubmission, TYPE_COMMITTEE_HANDOFF};
    let bundle =
        quil_execution::message_envelope::CanonicalMessageBundle::from_canonical_bytes(raw).ok()?;
    if bundle.requests.is_empty() {
        return None;
    }
    bundle
        .requests
        .iter()
        .map(|request| match request {
            Some(request) if request.inner_type_prefix == TYPE_COMMITTEE_HANDOFF => {
                SealSubmission::from_canonical_bytes(&request.inner_bytes).ok()
            }
            _ => None,
        })
        .collect()
}

/// A committee-handoff seal: its request and source session.
type SealKey = ([u8; 32], [u8; 32]);

/// Copies of one committee-handoff seal a proposal may see refused in
/// [`order_handoff_copies`]'s order, furthest claimed reach first; its other
/// copies are then tried in collection order, as any other message is. The
/// reach is what a copy claims: uncapped, every copy claiming more than the
/// members' own would be validated ahead of theirs, each a certificate
/// check, and enough of them would spend the validation budget.
pub(crate) const SEAL_COPIES_REFUSED_BY_REACH: usize = 1;

/// The bundles a proposal collected, committee-handoff seal copies in the
/// order they are tried ([`order_handoff_copies`]).
pub(crate) struct HandoffCopies {
    /// Every unsettled bundle with its collection index, in collection order;
    /// `None` is a handoff-only bundle's place, which takes the next copy to
    /// try ([`Self::next_message`]).
    places: std::collections::VecDeque<Option<(usize, Vec<u8>)>>,
    /// The handoff-only bundles with their collection index, in collection
    /// order, each taken when tried.
    copies: Vec<Option<(usize, Vec<u8>)>>,
    /// Positions in `copies`, furthest-reaching first.
    by_reach: Vec<usize>,
    /// The next position to look at in `by_reach`, and in `copies`.
    next_by_reach: usize,
    next_by_arrival: usize,
    /// Handoff-only bundles whose every seal the view shows settled
    /// (`handoff::submission_settled`), which leave the mempool.
    pub(crate) settled: Vec<Vec<u8>>,
    /// The seals of each handoff-only bundle, by collection index.
    seals: std::collections::HashMap<usize, Vec<SealKey>>,
    /// Seals a copy already rides for.
    riding: std::collections::HashSet<SealKey>,
    /// How many copies of each seal validation refused.
    refused: std::collections::HashMap<SealKey, usize>,
}

impl HandoffCopies {
    /// Bundles not yet returned by [`Self::next_message`].
    pub(crate) fn remaining(&self) -> usize {
        self.places.len()
    }

    /// The next bundle, with its collection index: other bundles in their
    /// places, and in each handoff-only bundle's place the next copy to try.
    /// Copies go furthest-reaching first while no seal they carry has
    /// [`SEAL_COPIES_REFUSED_BY_REACH`] copies refused ([`Self::refuse`]),
    /// then in collection order.
    pub(crate) fn next_message(&mut self) -> Option<(usize, Vec<u8>)> {
        while let Some(place) = self.places.pop_front() {
            if let Some(message) = place.or_else(|| self.next_copy()) {
                return Some(message);
            }
        }
        None
    }

    fn next_copy(&mut self) -> Option<(usize, Vec<u8>)> {
        while let Some(&position) = self.by_reach.get(self.next_by_reach) {
            self.next_by_reach += 1;
            let capped = self.copies[position]
                .as_ref()
                .is_some_and(|(index, _)| self.capped(*index));
            if !capped {
                if let Some(copy) = self.copies[position].take() {
                    return Some(copy);
                }
            }
        }
        while let Some(copy) = self.copies.get_mut(self.next_by_arrival) {
            self.next_by_arrival += 1;
            if let Some(copy) = copy.take() {
                return Some(copy);
            }
        }
        None
    }

    /// Whether a seal the bundle at `index` carries has had its share of
    /// copies refused.
    fn capped(&self, index: usize) -> bool {
        self.seals.get(&index).is_some_and(|keys| {
            keys.iter().any(|key| {
                self.refused
                    .get(key)
                    .is_some_and(|refused| *refused >= SEAL_COPIES_REFUSED_BY_REACH)
            })
        })
    }

    /// The seals the handoff-only bundle at `index` carries.
    pub(crate) fn seals_of(&self, index: usize) -> Option<&[SealKey]> {
        self.seals.get(&index).map(Vec::as_slice)
    }

    /// Whether the bundle at `index` carries only seals another copy already
    /// rides for: it stays in the mempool.
    pub(crate) fn held_back(&self, index: usize) -> bool {
        self.seals
            .get(&index)
            .is_some_and(|keys| keys.iter().all(|key| self.riding.contains(key)))
    }

    /// The bundle at `index` rides: its seals need no other copy.
    pub(crate) fn ride(&mut self, index: usize) {
        if let Some(keys) = self.seals.get(&index) {
            self.riding.extend(keys.iter().copied());
        }
    }

    /// Validation refused the bundle at `index`.
    pub(crate) fn refuse(&mut self, index: usize) {
        if let Some(keys) = self.seals.get(&index) {
            for key in keys {
                *self.refused.entry(*key).or_default() += 1;
            }
        }
    }

    /// Without validation: the first copy of each seal in trial order, with
    /// every other bundle, in collection order.
    pub(crate) fn first_copies(mut self) -> Vec<Vec<u8>> {
        let mut kept = Vec::with_capacity(self.remaining());
        while let Some((index, raw)) = self.next_message() {
            if !self.held_back(index) {
                self.ride(index);
                kept.push((index, raw));
            }
        }
        kept.sort_by_key(|(index, _)| *index);
        kept.into_iter().map(|(_, raw)| raw).collect()
    }
}

/// The source frame GLOBAL has executed each of `seals` through in `view`
/// (`None` for a source with no recorded tip); `None` when one cannot be read.
fn seal_tips(
    view: Option<&quil_execution::global_intrinsic::handoff::CommittedView>,
    seals: &[SealKey],
) -> Option<Vec<Option<u64>>> {
    let view = view?;
    seals
        .iter()
        .map(|(_, session)| {
            quil_execution::global_intrinsic::handoff::session_tip(view, session)
                .ok()
                .map(|tip| tip.map(|tip| tip.frame))
        })
        .collect()
}

/// `collected` with the copies of each committee-handoff seal ordered for
/// trial; other bundles keep their places. Of a seal's copies the one whose
/// drain reaches furthest is tried first, then the one carrying the most
/// headers (GLOBAL passes over headers it already executed), so a copy
/// without the headers GLOBAL lacks cannot crowd out one that brings them
/// (#699), nor a partial drain a member sent from an older view of GLOBAL
/// the next part; ties go to the earliest. The reach is what a copy claims,
/// and any peer can send a copy of a seal: the leader validates the copies
/// in this order and the first valid one rides ([`HandoffCopies::held_back`],
/// [`HandoffCopies::ride`]), so a copy claiming more than it brings is
/// refused and the next tried; once [`SEAL_COPIES_REFUSED_BY_REACH`] copies
/// of a seal are refused, its others are tried in collection order. A
/// bundle carrying several seals is tried at its least-reaching one, never
/// before a better copy of any seal it carries. Handoff-only bundles whose
/// every seal `view` shows settled are returned apart, to leave the mempool.
pub(crate) fn order_handoff_copies(
    collected: Vec<Vec<u8>>,
    view: Option<&quil_execution::global_intrinsic::handoff::CommittedView>,
) -> HandoffCopies {
    // How far a copy's drain reaches (its last header's frame), then how many
    // headers it carries.
    type Reach = (u64, usize);
    let reach = |sealed: &quil_execution::global_intrinsic::handoff::SealSubmission| -> Reach {
        let last = sealed
            .drain
            .last()
            .and_then(|bytes| {
                quil_execution::global_intrinsic::frame_header::FrameHeader::from_canonical_bytes(
                    bytes,
                )
                .ok()
            })
            .map_or(0, |header| header.frame_number);
        (last, sealed.drain.len())
    };
    let mut copies = HandoffCopies {
        places: std::collections::VecDeque::with_capacity(collected.len()),
        copies: Vec::new(),
        by_reach: Vec::new(),
        next_by_reach: 0,
        next_by_arrival: 0,
        settled: Vec::new(),
        seals: std::collections::HashMap::new(),
        riding: std::collections::HashSet::new(),
        refused: std::collections::HashMap::new(),
    };
    // Each handoff-only bundle's least reach.
    let mut reaches: Vec<Reach> = Vec::new();
    for (index, raw) in collected.into_iter().enumerate() {
        let Some(submissions) = handoff_only_submissions(&raw) else {
            copies.places.push_back(Some((index, raw)));
            continue;
        };
        let done = view.is_some_and(|view| {
            submissions.iter().all(|sealed| {
                quil_execution::global_intrinsic::handoff::submission_settled(
                    view,
                    &sealed.submission,
                )
                .unwrap_or(false)
            })
        });
        if done {
            copies.settled.push(raw);
            continue;
        }
        let least = submissions.iter().map(reach).min().unwrap_or_default();
        copies.seals.insert(
            index,
            submissions
                .iter()
                .map(|sealed| {
                    (
                        sealed.submission.seal.request,
                        sealed.submission.seal.session,
                    )
                })
                .collect(),
        );
        copies.places.push_back(None);
        copies.copies.push(Some((index, raw)));
        reaches.push(least);
    }
    // Furthest first; the stable sort keeps arrival order among equals.
    copies.by_reach = (0..reaches.len()).collect();
    copies
        .by_reach
        .sort_by_key(|&position| std::cmp::Reverse(reaches[position]));
    copies
}

/// `collected` with one bundle per committee-handoff seal, chosen without
/// validation ([`HandoffCopies::first_copies`]), and the settled bundles.
#[cfg(test)]
pub(crate) fn reduce_handoff_bundles(
    collected: Vec<Vec<u8>>,
    view: Option<&quil_execution::global_intrinsic::handoff::CommittedView>,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let copies = order_handoff_copies(collected, view);
    let settled = copies.settled.clone();
    (copies.first_copies(), settled)
}

#[cfg(test)]
mod tests {
    /// A leader validates persistent-sector capacity messages after every
    /// other message, each part in its collection order.
    #[test]
    fn capacity_messages_are_validated_after_every_other_message() {
        use quil_crypto::persistent_storage::{Certificate, Profile};
        use quil_execution::global_intrinsic::persistent_storage::CapacityMessage;
        use quil_execution::global_intrinsic::storage_epoch_proof::TYPE_STORAGE_EPOCH_PROOF;
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let capacity = |member: u8| {
            let message = CapacityMessage {
                member: [member; 32],
                epoch: 1500,
                certificate: Certificate {
                    profile: Profile::Eleven,
                    sector: [1; 32],
                    n: 32,
                    columns: [0; 32],
                    labels: [0; 32],
                },
                signed_at: 9,
                signature: vec![member; 74],
                proof: Vec::new(),
            };
            CanonicalMessageBundle {
                requests: vec![Some(CanonicalMessageRequest {
                    inner_type_prefix: TYPE_STORAGE_EPOCH_PROOF,
                    inner_bytes: message.envelope().to_canonical_bytes(),
                })],
                timestamp: 0,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let (first, second) = (capacity(1), capacity(2));
        let collected = vec![
            first.clone(),
            b"join".to_vec(),
            second.clone(),
            b"proof".to_vec(),
        ];
        assert_eq!(
            super::capacity_last(collected),
            vec![b"join".to_vec(), b"proof".to_vec(), first, second],
            "class-share capacity-last: capacity messages are validated before other messages"
        );
    }

    /// A localnet's shorter frame interval caps the pacing wait at that
    /// interval, and a parent in the past still needs none; the default
    /// keeps the ten-second cap.
    #[test]
    fn proposal_pacing_clamps_to_the_frame_interval_override() {
        use std::time::Duration;
        let now = 1_800_000_000_000;
        assert_eq!(
            super::pacing_wait_within(now + 60_000, now, 2_000),
            Duration::from_millis(2_000),
            "one shortened interval at most"
        );
        assert_eq!(
            super::pacing_wait_within(now + 1_500, now, 2_000),
            Duration::from_millis(1_500)
        );
        assert_eq!(
            super::pacing_wait_within(now - 1_000, now, 2_000),
            Duration::ZERO
        );
        assert_eq!(
            super::proposal_pacing_wait(1, now + 60_000, now),
            Duration::from_millis(10_000),
            "the default interval when no override is set"
        );
    }

    /// Every member of a closing committee submits the same seal, in bundles
    /// that differ only by timestamp: one rides a proposal, the rest wait.
    #[test]
    fn a_proposal_carries_one_copy_of_each_committee_handoff_seal() {
        use quil_cw_consensus::handoff::{Checkpoint, Seal};
        use quil_execution::global_intrinsic::handoff::{
            CertificateSubmission, TYPE_COMMITTEE_HANDOFF,
        };
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let bundle = |request: u8, timestamp: i64| {
            let submission = CertificateSubmission {
                seal: Seal {
                    request: [request; 32],
                    session: [7; 32],
                    view: 1,
                    checkpoint: Checkpoint {
                        frame: 0,
                        view: 0,
                        digest: [0; 32],
                        state_roots: [[0; 32]; 4],
                        history_root: [0; 32],
                    },
                },
                certificate: vec![request; 40],
            };
            CanonicalMessageBundle {
                requests: vec![Some(CanonicalMessageRequest {
                    inner_type_prefix: TYPE_COMMITTEE_HANDOFF,
                    inner_bytes: submission.to_canonical_bytes().unwrap(),
                })],
                timestamp,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let other = b"not a bundle".to_vec();
        let collected = vec![
            bundle(1, 10),
            bundle(1, 11),
            other.clone(),
            bundle(2, 12),
            bundle(1, 13),
            bundle(2, 14),
        ];
        let (kept, settled) = reduce_handoff_bundles(collected, None);
        assert_eq!(kept, vec![bundle(1, 10), other.clone(), bundle(2, 12)]);
        assert!(settled.is_empty(), "nothing is settled without a view");

        // A copy that brings the drain headers GLOBAL lacks rides instead of
        // an earlier one without them (#699).
        let drained = |request: u8, timestamp: i64, headers: usize| {
            let raw = bundle(request, timestamp);
            let mut decoded = CanonicalMessageBundle::from_canonical_bytes(&raw).unwrap();
            let request = decoded.requests[0].as_mut().unwrap();
            let submission =
                CertificateSubmission::from_canonical_bytes(&request.inner_bytes).unwrap();
            request.inner_bytes = quil_execution::global_intrinsic::handoff::SealSubmission {
                submission,
                drain: vec![vec![9; 16]; headers],
            }
            .to_canonical_bytes()
            .unwrap();
            decoded.to_canonical_bytes().unwrap()
        };
        let collected = vec![
            bundle(1, 10),
            drained(1, 11, 1),
            other.clone(),
            drained(1, 12, 2),
            bundle(2, 13),
            drained(1, 14, 2),
        ];
        let (kept, _) = reduce_handoff_bundles(collected, None);
        assert_eq!(
            kept,
            vec![other.clone(), drained(1, 12, 2), bundle(2, 13)],
            "the longest drain, the earliest of equals"
        );

        // Partial drains, each eight headers from the tip its sender saw: the
        // one reaching furthest rides, a copy from an older view stays back.
        let partial = |timestamp: i64, from: u64| {
            let raw = bundle(1, timestamp);
            let mut decoded = CanonicalMessageBundle::from_canonical_bytes(&raw).unwrap();
            let request = decoded.requests[0].as_mut().unwrap();
            let submission =
                CertificateSubmission::from_canonical_bytes(&request.inner_bytes).unwrap();
            let drain = (from..from + 8)
                .map(|frame_number| {
                    quil_execution::global_intrinsic::frame_header::FrameHeader {
                        frame_number,
                        ..Default::default()
                    }
                    .to_canonical_bytes()
                    .unwrap()
                })
                .collect();
            request.inner_bytes =
                quil_execution::global_intrinsic::handoff::SealSubmission { submission, drain }
                    .to_canonical_bytes()
                    .unwrap();
            decoded.to_canonical_bytes().unwrap()
        };
        let collected = vec![
            partial(20, 2),
            partial(21, 4),
            drained(1, 22, 2),
            partial(23, 3),
        ];
        assert_eq!(
            reduce_handoff_bundles(collected, None).0,
            vec![partial(21, 4)]
        );
    }

    /// Copies of a seal are tried furthest-reaching first, then by the most
    /// headers, ties by arrival; a bundle of several seals at its
    /// least-reaching one; other bundles keep their places. A copy refused
    /// holds nothing back: the seal's other copies are tried, in collection
    /// order once one is refused, and each seal rides once.
    #[test]
    fn seal_copies_are_tried_furthest_first_and_a_refused_one_holds_none_back() {
        use quil_cw_consensus::handoff::{Checkpoint, Seal};
        use quil_execution::global_intrinsic::handoff::{
            CertificateSubmission, SealSubmission, TYPE_COMMITTEE_HANDOFF,
        };
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        // One request per (seal request, last drain frame, headers).
        let bundle = |seals: &[(u8, u64, usize)], timestamp: i64| {
            let requests = seals
                .iter()
                .map(|&(request, last, headers)| {
                    let submission = CertificateSubmission {
                        seal: Seal {
                            request: [request; 32],
                            session: [7; 32],
                            view: 1,
                            checkpoint: Checkpoint {
                                frame: 0,
                                view: 0,
                                digest: [0; 32],
                                state_roots: [[0; 32]; 4],
                                history_root: [0; 32],
                            },
                        },
                        certificate: vec![request; 40],
                    };
                    let drain = (0..headers as u64)
                        .map(|n| {
                            quil_execution::global_intrinsic::frame_header::FrameHeader {
                                frame_number: last - (headers as u64 - 1 - n),
                                ..Default::default()
                            }
                            .to_canonical_bytes()
                            .unwrap()
                        })
                        .collect();
                    Some(CanonicalMessageRequest {
                        inner_type_prefix: TYPE_COMMITTEE_HANDOFF,
                        inner_bytes: SealSubmission { submission, drain }
                            .to_canonical_bytes()
                            .unwrap(),
                    })
                })
                .collect();
            CanonicalMessageBundle {
                requests,
                timestamp,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let short = bundle(&[(1, 3, 2)], 10);
        let other = b"not a bundle".to_vec();
        let full = bundle(&[(1, 3, 3)], 11);
        let forged = bundle(&[(1, u64::MAX, 1)], 12);
        let second = bundle(&[(2, 5, 1)], 13);
        let both = bundle(&[(1, 9, 1), (2, 1, 1)], 14);
        let collected = vec![
            short.clone(),
            other.clone(),
            full.clone(),
            forged.clone(),
            second.clone(),
            both.clone(),
        ];
        // The bundles in the order they come, those tried, and those riding,
        // when validation refuses `refused`.
        let trial = |refused: &[u8]| {
            let mut copies = order_handoff_copies(collected.clone(), None);
            let (mut order, mut tried, mut rode) = (Vec::new(), Vec::new(), Vec::new());
            while let Some((index, raw)) = copies.next_message() {
                order.push(index);
                if copies.held_back(index) {
                    continue;
                }
                tried.push(index);
                if raw == refused {
                    copies.refuse(index);
                } else {
                    copies.ride(index);
                    rode.push(index);
                }
            }
            (order, tried, rode)
        };
        let (order, tried, rode) = trial(b"");
        assert_eq!(
            order,
            vec![3, 1, 4, 2, 0, 5],
            "furthest first in the handoff places, the two-seal bundle at its least reach"
        );
        assert_eq!(
            tried,
            vec![3, 1, 4],
            "nothing refused: the first copy rides"
        );
        assert_eq!(rode, tried);
        let (order, tried, rode) = trial(&forged);
        assert_eq!(
            order,
            vec![3, 1, 4, 0, 2, 5],
            "once a copy of a seal is refused its others come in collection order"
        );
        assert_eq!(tried, vec![3, 1, 4, 0], "each copy tried at most once");
        assert_eq!(
            rode,
            vec![1, 4, 0],
            "past the refused copy the next copy of its seal rides; the rest stay back"
        );
    }

    /// Forged copies of one seal, each claiming more reach than the last,
    /// all collected after a member's: one is tried and refused, then the
    /// member's copy, the oldest, rides; the others are never validated.
    #[test]
    fn forged_seal_copies_claiming_more_reach_cost_one_refusal_each_proposal() {
        use quil_cw_consensus::handoff::{Checkpoint, Seal};
        use quil_execution::global_intrinsic::handoff::{
            CertificateSubmission, SealSubmission, TYPE_COMMITTEE_HANDOFF,
        };
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let copy = |last: u64| {
            let submission = CertificateSubmission {
                seal: Seal {
                    request: [1; 32],
                    session: [7; 32],
                    view: 1,
                    checkpoint: Checkpoint {
                        frame: 0,
                        view: 0,
                        digest: [0; 32],
                        state_roots: [[0; 32]; 4],
                        history_root: [0; 32],
                    },
                },
                certificate: vec![1; 40],
            };
            let drain = vec![
                quil_execution::global_intrinsic::frame_header::FrameHeader {
                    frame_number: last,
                    ..Default::default()
                }
                .to_canonical_bytes()
                .unwrap(),
            ];
            CanonicalMessageBundle {
                requests: vec![Some(CanonicalMessageRequest {
                    inner_type_prefix: TYPE_COMMITTEE_HANDOFF,
                    inner_bytes: SealSubmission { submission, drain }
                        .to_canonical_bytes()
                        .unwrap(),
                })],
                timestamp: last as i64,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let member = copy(3);
        let collected: Vec<_> = std::iter::once(member.clone())
            .chain((4..20).map(copy))
            .collect();
        let mut copies = order_handoff_copies(collected, None);
        let mut tried = Vec::new();
        while let Some((index, raw)) = copies.next_message() {
            if copies.held_back(index) {
                continue;
            }
            tried.push(index);
            if raw == member {
                copies.ride(index);
            } else {
                copies.refuse(index);
            }
        }
        assert_eq!(
            tried,
            vec![16, 0],
            "the furthest-reaching forged copy, then the member's"
        );
    }

    /// A seal copy's refusal stands across validation contexts while each
    /// seal it carries has its source executed through the same frame, for
    /// `SEAL_COPY_REFUSAL_FRAMES` frames from the one that refused it.
    #[test]
    fn a_refused_seal_copy_stands_while_its_sources_stay_executed_through_the_same_frames() {
        let mut rejected = RejectedMessages::default();
        let (copy, other) = ([1u8; 32], [2u8; 32]);
        let tips = vec![Some(8), None];
        rejected.remember_copy(copy, 100, tips.clone(), "gap after the executed tip".into());
        // Another parent or height does not forget it.
        rejected.enter(Some((101, vec![9; 32], 100)));
        assert!(rejected.has_copy(&copy));
        assert!(!rejected.has_copy(&other));
        for frame in [100, 101, 100 + SEAL_COPY_REFUSAL_FRAMES - 1] {
            assert_eq!(
                rejected.copy_refused(&copy, frame, &tips).as_deref(),
                Some("gap after the executed tip"),
                "frame {frame}"
            );
        }
        // A source executed further, or outside the window: validated again.
        for (frame, now) in [
            (101, vec![Some(9), None]),
            (101, vec![Some(8), Some(1)]),
            (100 + SEAL_COPY_REFUSAL_FRAMES, tips.clone()),
            (99, tips.clone()),
        ] {
            assert_eq!(
                rejected.copy_refused(&copy, frame, &now),
                None,
                "frame {frame}, tips {now:?}"
            );
        }
        for n in 0..REJECTED_MESSAGES_KEPT + 10 {
            let mut hash = [0u8; 32];
            hash[..8].copy_from_slice(&(n as u64).to_be_bytes());
            rejected.remember_copy(hash, 100, tips.clone(), "refused".into());
        }
        assert_eq!(rejected.copies.len(), REJECTED_MESSAGES_KEPT);
        rejected.remember_copy(
            other,
            100 + SEAL_COPY_REFUSAL_FRAMES,
            tips.clone(),
            "refused".into(),
        );
        assert_eq!(
            rejected.copies.len(),
            1,
            "refusals past their window make room"
        );
    }

    use super::*;
    use quil_types::consensus::{ProverInfo, ProverStatus};
    use quil_types::proto::global::GlobalFrameHeader;

    use crate::difficulty::AsertDifficultyAdjuster;
    use crate::test_support::TestProverRegistry;

    /// Minimal `FrameProver` stub — `get_next_leaders` never invokes it.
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
            _: &GlobalFrameHeader,
            _: &[Vec<u8>],
            _: &[u8],
            _: &[Vec<u8>],
            _: &[u8],
            _: u64,
            _: &dyn Signer,
            _: i64,
            _: u32,
            _: u8,
        ) -> Result<GlobalFrameHeader> {
            Err(QuilError::Internal("stub".into()))
        }
        fn verify_global_frame_header(&self, _: &GlobalFrameHeader) -> Result<Vec<u8>> {
            Ok(Vec::new())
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

    fn make_prover(addr_byte: u8) -> ProverInfo {
        ProverInfo {
            public_key: vec![addr_byte; 96],
            address: vec![addr_byte; 32],
            status: ProverStatus::Active,
            kick_frame_number: 0,
            allocations: vec![],
            available_storage: 0,
            seniority: 1,
            delegate_address: vec![],
        }
    }

    /// Structure-only signer (never actually invoked by these tests).
    struct DummySigner;
    impl Signer for DummySigner {
        fn key_type(&self) -> quil_types::crypto::KeyType {
            quil_types::crypto::KeyType::Bls48581G1
        }
        fn public_key(&self) -> &[u8] {
            &[]
        }
        fn private_key(&self) -> &[u8] {
            &[0u8]
        }
        fn sign(&self, _: &[u8]) -> Result<Vec<u8>> {
            Ok(vec![0xAA; 74])
        }
        fn sign_with_domain(&self, _: &[u8], _: &[u8]) -> Result<Vec<u8>> {
            Ok(vec![0xAA; 74])
        }
    }

    fn provider_with(registry: Arc<dyn ProverRegistry>) -> GlobalLeaderProvider {
        let signer: Arc<dyn Signer> = Arc::new(DummySigner);
        GlobalLeaderProvider::new(
            registry,
            Arc::new(StubFrameProver),
            Arc::new(AsertDifficultyAdjuster::new(0, 0, 100)),
            Arc::new(quil_store::testing::InMemoryClockStore::new()),
            Arc::new(MessageCollector::new()),
            vec![0xABu8; 32],
            vec![0xABu8; 96],
            signer,
            // Real KZG prover so `compute_requests_root` reflects tree
            // contents (the noop prover returns all-zero roots).
            Arc::new(quil_crypto::KzgInclusionProver),
            // No execution manager in these unit tests — the validate-and-
            // drop gate is exercised via integration tests on real stores.
            None,
            // No CRDT wired — prover_tree_commitment stays empty (tolerated).
            None,
        )
    }

    fn provider_with_prover(
        prover: Arc<dyn quil_types::crypto::InclusionProver + Send + Sync>,
    ) -> GlobalLeaderProvider {
        let signer: Arc<dyn Signer> = Arc::new(DummySigner);
        GlobalLeaderProvider::new(
            Arc::new(TestProverRegistry::new()),
            Arc::new(StubFrameProver),
            Arc::new(AsertDifficultyAdjuster::new(0, 0, 100)),
            Arc::new(quil_store::testing::InMemoryClockStore::new()),
            Arc::new(MessageCollector::new()),
            vec![0xABu8; 32],
            vec![0xABu8; 96],
            signer,
            prover,
            None,
            None,
        )
    }

    /// Regression for the archive-consensus `requests_root = 0x00..00` bug.
    /// `compute_requests_root` builds a VectorCommitmentTree and commits it
    /// via the WIRED inclusion prover. A `NoopInclusionProver` commits any
    /// BRANCH (>= 2 messages) to 64 zero bytes — so every non-trivial frame
    /// shipped a zero root. A single message is a LEAF (SHA-512), non-zero
    /// even under Noop, which is exactly why the bug was invisible on
    /// near-empty frames. The real KZG prover yields a non-zero root. The
    /// archive path had been wired with Noop (fixed to Kzg); this pins the
    /// contract so it can't silently regress.
    #[test]
    fn requests_root_zero_under_noop_nonzero_under_kzg_for_branch() {
        let msgs: Vec<Vec<u8>> = vec![vec![1u8; 40], vec![2u8; 40], vec![3u8; 40]];

        let noop = provider_with_prover(Arc::new(quil_types::crypto::NoopInclusionProver));
        assert_eq!(
            noop.compute_requests_root(&msgs),
            vec![0u8; 64],
            "Noop prover commits the multi-message branch to zeros — the bug"
        );

        let kzg = provider_with_prover(Arc::new(quil_crypto::KzgInclusionProver));
        assert_ne!(
            kzg.compute_requests_root(&msgs),
            vec![0u8; 64],
            "real KZG prover must produce a non-zero requests_root for a multi-message frame"
        );
    }

    fn prior_state(output_len: usize) -> State<GlobalState> {
        let gs = GlobalState::new(
            5,                        // frame_number
            5,                        // rank
            0,                        // timestamp
            100,                      // difficulty
            vec![0x11u8; output_len], // output
            vec![0x03u8; 32],         // parent_selector
            vec![0x02u8; 32],         // prover
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        State {
            rank: 5,
            identifier: vec![0x01u8; 32],
            proposer_id: vec![0x02u8; 32],
            parent_qc_identity: vec![0x03u8; 32],
            parent_qc_rank: 4,
            parent_quorum_certificate: None,
            timestamp: 0,
            state: gs,
        }
    }

    #[test]
    fn get_next_leaders_errors_without_prior() {
        let p = provider_with(Arc::new(TestProverRegistry::new()));
        let err = p.get_next_leaders(None).unwrap_err();
        assert!(err.to_string().contains("no prior frame"));
    }

    #[test]
    fn get_next_leaders_errors_on_wrong_output_length() {
        let p = provider_with(Arc::new(TestProverRegistry::with_provers(vec![
            make_prover(1),
        ])));
        let prior = prior_state(100); // != VDF_OUTPUT_LEN
        let err = p.get_next_leaders(Some(&prior)).unwrap_err();
        assert!(err.to_string().contains("output length"));
    }

    #[test]
    fn get_next_leaders_errors_when_registry_empty() {
        let p = provider_with(Arc::new(TestProverRegistry::new()));
        let prior = prior_state(VDF_OUTPUT_LEN);
        let err = p.get_next_leaders(Some(&prior)).unwrap_err();
        assert!(err.to_string().contains("no active provers"));
    }

    #[test]
    fn get_next_leaders_returns_ordered_identities() {
        let registry = TestProverRegistry::with_provers(vec![
            make_prover(0xAA),
            make_prover(0xBB),
            make_prover(0xCC),
        ]);
        let p = provider_with(Arc::new(registry));
        let prior = prior_state(VDF_OUTPUT_LEN);
        let leaders = p.get_next_leaders(Some(&prior)).unwrap();
        assert_eq!(leaders.len(), 3);
        // Identities are the raw 32-byte addresses (address_to_identity).
        assert_eq!(leaders[0], vec![0xAAu8; 32]);
        assert_eq!(leaders[1], vec![0xBBu8; 32]);
        assert_eq!(leaders[2], vec![0xCCu8; 32]);
    }

    #[test]
    fn compute_parent_selector_is_deterministic_and_32_bytes() {
        let out = vec![0x42u8; VDF_OUTPUT_LEN];
        let a = GlobalLeaderProvider::compute_parent_selector(&out);
        let b = GlobalLeaderProvider::compute_parent_selector(&out);
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
        // Different input → different selector.
        let c = GlobalLeaderProvider::compute_parent_selector(&vec![0x43u8; VDF_OUTPUT_LEN]);
        assert_ne!(a, c);
    }

    #[test]
    fn frame_identity_hashes_output() {
        let header = GlobalFrameHeader {
            output: vec![0x55u8; VDF_OUTPUT_LEN],
            ..Default::default()
        };
        let id = GlobalLeaderProvider::frame_identity(&header);
        assert_eq!(id.len(), 32);
        // Matches the direct poseidon hash of the output.
        let expected = quil_crypto::poseidon::hash_bytes_to_32(&header.output).unwrap();
        assert_eq!(id, expected.to_vec());
    }

    #[test]
    fn qc_identity_returns_selector_bytes() {
        let qc = quil_types::proto::global::QuorumCertificate {
            selector: vec![0x77u8; 32],
            ..Default::default()
        };
        assert_eq!(GlobalLeaderProvider::qc_identity(&qc), vec![0x77u8; 32]);
    }

    #[test]
    fn compute_requests_root_empty_vs_nonempty_differ() {
        let p = provider_with(Arc::new(TestProverRegistry::new()));
        let empty = p.compute_requests_root(&[]);
        let nonempty = p.compute_requests_root(&[vec![0x01u8; 16], vec![0x02u8; 16]]);
        assert_ne!(empty, nonempty);
        // Deterministic for the same input.
        assert_eq!(empty, p.compute_requests_root(&[]));
    }

    /// Regression: the requests_root MUST bind
    /// request ORDER and MULTIPLICITY. Before keying leaves by `SHA3(index‖msg)`,
    /// a reordered or duplicated body produced the SAME root — a collision-free
    /// consensus-divergence vector (e.g. two conflicting spends `[A,B]` vs `[B,A]`
    /// share a certified root but execute differently).
    #[test]
    fn compute_requests_root_binds_order_and_multiplicity() {
        let p = provider_with(Arc::new(TestProverRegistry::new()));
        let a = vec![0x0Au8; 16];
        let b = vec![0x0Bu8; 16];
        // Order: [A,B] != [B,A].
        assert_ne!(
            p.compute_requests_root(&[a.clone(), b.clone()]),
            p.compute_requests_root(&[b.clone(), a.clone()]),
            "requests_root must bind request order",
        );
        // Multiplicity: [A] != [A,A].
        assert_ne!(
            p.compute_requests_root(&[a.clone()]),
            p.compute_requests_root(&[a.clone(), a.clone()]),
            "requests_root must bind request multiplicity",
        );
        // Still deterministic for the exact same ordered sequence.
        assert_eq!(
            p.compute_requests_root(&[a.clone(), b.clone()]),
            p.compute_requests_root(&[a, b]),
        );
    }

    /// Build a leader whose only non-default wiring is the hypergraph CRDT,
    /// so `compute_prover_root` can be exercised in isolation.
    fn provider_with_crdt(
        crdt: Option<Arc<quil_hypergraph::HypergraphCrdt>>,
    ) -> GlobalLeaderProvider {
        let signer: Arc<dyn Signer> = Arc::new(DummySigner);
        GlobalLeaderProvider::new(
            Arc::new(TestProverRegistry::new()),
            Arc::new(StubFrameProver),
            Arc::new(AsertDifficultyAdjuster::new(0, 0, 100)),
            Arc::new(quil_store::testing::InMemoryClockStore::new()),
            Arc::new(MessageCollector::new()),
            vec![0xABu8; 32],
            vec![0xABu8; 96],
            signer,
            Arc::new(quil_crypto::KzgInclusionProver),
            None,
            crdt,
        )
    }

    /// The `prover_tree_commitment` the leader binds into the VDF challenge
    /// is the global prover shard's (`L1=[0;3]`, `L2=[0xff;32]`) live
    /// vertex-adds forest root — read via `compute_shard_root`, the same
    /// value `commit_inner` writes into the header, and the value every
    /// follower re-derives. Seeding that shard and committing must yield a
    /// real (32-byte, non-zero) root that `compute_prover_root` returns,
    /// matching a direct `compute_shard_root`, while a populated distractor
    /// shard's root is NOT returned (targets the global shard specifically).
    #[test]
    fn compute_prover_root_reads_live_global_shard_root() {
        use quil_hypergraph::testing::{MemStore, StubProver};
        use quil_hypergraph::Location;
        use quil_types::store::ShardKey;

        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(MemStore::new()),
            Arc::new(StubProver),
        ));
        let global_shard = ShardKey {
            l1: [0u8; 3],
            l2: [0xffu8; 32],
        };
        // Seed real state into the global prover shard (app == global
        // address) plus a distractor app shard, then commit to the forest.
        crdt.add_vertex(
            &Location {
                app_address: [0xff; 32],
                data_address: [0x01; 32],
            },
            b"prover-state",
        )
        .unwrap();
        crdt.add_vertex(
            &Location {
                app_address: [0x2a; 32],
                data_address: [0x07; 32],
            },
            b"distractor",
        )
        .unwrap();
        crdt.commit(1).unwrap();

        let expected = crdt.compute_shard_root("vertex", "adds", &global_shard);
        let distractor = crdt.compute_shard_root(
            "vertex",
            "adds",
            &ShardKey {
                l1: [0u8; 3],
                l2: [0x2a; 32],
            },
        );

        let provider = provider_with_crdt(Some(crdt.clone()));
        let got = provider.compute_prover_root(0);

        assert_eq!(
            got, expected,
            "compute_prover_root must return the live global-shard vertex-adds root",
        );
        assert_eq!(got.len(), 32, "a real forest root is 32 bytes");
        assert!(
            got.iter().any(|&b| b != 0),
            "global shard has data → non-zero root"
        );
        assert_ne!(
            got, distractor,
            "must target the global shard, not another app shard"
        );
        // Deterministic across re-proves of the same committed state.
        assert_eq!(got, provider.compute_prover_root(0));
    }

    /// No CRDT wired (unit-test / degraded node) → empty commitment, which
    /// `verify_prover_root`'s empty-root branch tolerates without a halt.
    #[test]
    fn compute_prover_root_empty_without_crdt() {
        let provider = provider_with_crdt(None);
        assert!(provider.compute_prover_root(0).is_empty());
    }

    /// Build a canonical shard-frame proof bundle carrying one
    /// `FrameHeader` for `addr` at LOCAL frame `local_frame`.
    /// Tip selection over proofs the collector holds verified.
    fn coalesce_verified(msgs: Vec<Vec<u8>>) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let tips = select_shard_tips(
            msgs,
            |_| true,
            |_: &[u8]| -> TipCheck { unreachable!("every candidate is verified") },
        );
        assert!(tips.invalid.is_empty() && tips.deferred == 0);
        (tips.kept, tips.superseded)
    }

    fn frame_of(raw: &[u8]) -> u64 {
        crate::message_collector::extract_shard_frame_keys(raw)[0].1
    }

    /// Of one frame's copies, the tip is the verified one naming the most
    /// signers; a higher frame still wins, and an invalid copy gives way to
    /// the next.
    #[test]
    fn equal_frames_prefer_the_copy_with_the_most_signers() {
        use crate::message_collector::certified_shard_bundle;
        let quorum = certified_shard_bundle(0x11, 5, 5, 0);
        let all = certified_shard_bundle(0x11, 5, 7, 0);
        let more = certified_shard_bundle(0x11, 5, 6, 0);
        let (kept, superseded) = coalesce_verified(vec![quorum.clone(), all.clone(), more.clone()]);
        assert_eq!(kept, vec![all.clone()]);
        assert_eq!(superseded, vec![more, quorum.clone()]);
        let higher = certified_shard_bundle(0x11, 6, 5, 0);
        let (kept, _) = coalesce_verified(vec![all.clone(), higher.clone()]);
        assert_eq!(kept, vec![higher]);
        let tips = select_shard_tips(
            vec![quorum.clone(), all.clone()],
            |raw| raw == quorum.as_slice(),
            |_: &[u8]| TipCheck::Invalid("certificate".into()),
        );
        assert_eq!(tips.kept, vec![quorum]);
        assert_eq!(tips.invalid.len(), 1);
    }

    #[test]
    fn a_forged_higher_header_cannot_displace_a_verified_tip() {
        let real = make_shard_frame(0x11, 877);
        let lower = make_shard_frame(0x11, 876);
        let forged = make_shard_frame(0x11, 1_000_000);
        let other = make_shard_frame(0x22, 500);
        let tips = select_shard_tips(
            vec![lower.clone(), forged.clone(), real.clone(), other.clone()],
            |raw| raw != forged.as_slice(),
            |raw| {
                if raw == forged.as_slice() {
                    TipCheck::Invalid("certificate".into())
                } else {
                    TipCheck::Valid
                }
            },
        );
        let mut kept = tips.kept.clone();
        kept.sort();
        let mut want = vec![real, other];
        want.sort();
        assert_eq!(kept, want, "the verified tip rides, not the forged header");
        assert_eq!(tips.invalid.len(), 1);
        assert_eq!(tips.invalid[0].0, forged);
        assert_eq!(tips.superseded, vec![lower]);
        assert_eq!(tips.deferred, 0);
    }

    #[test]
    fn unverified_candidates_are_checked_highest_first_and_bounded() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let checks = AtomicUsize::new(0);
        let msgs: Vec<_> = (1..=5).map(|n| make_shard_frame(0x11, n)).collect();
        let tips = select_shard_tips(
            msgs,
            |_| false,
            |_| {
                checks.fetch_add(1, Ordering::SeqCst);
                TipCheck::Valid
            },
        );
        assert_eq!(checks.load(Ordering::SeqCst), 1, "only the tip is checked");
        assert_eq!(
            tips.kept.iter().map(|m| frame_of(m)).collect::<Vec<_>>(),
            vec![5]
        );
        assert_eq!(tips.superseded.len(), 4);

        // Forged headers above an unverified real one: the work is bounded and
        // the shard waits for a later frame rather than carrying a forgery.
        let checks = AtomicUsize::new(0);
        let mut msgs: Vec<_> = (100..110).map(|n| make_shard_frame(0x11, n)).collect();
        msgs.push(make_shard_frame(0x11, 7));
        let tips = select_shard_tips(
            msgs,
            |_| false,
            |raw| {
                checks.fetch_add(1, Ordering::SeqCst);
                if frame_of(raw) >= 100 {
                    TipCheck::Invalid("certificate".into())
                } else {
                    TipCheck::Valid
                }
            },
        );
        assert_eq!(checks.load(Ordering::SeqCst), MAX_TIP_VERIFICATIONS);
        assert!(tips.kept.is_empty());
        assert_eq!(tips.invalid.len(), MAX_TIP_VERIFICATIONS);
        assert_eq!(tips.deferred, 11 - MAX_TIP_VERIFICATIONS);
    }

    #[test]
    fn an_unjudged_tip_leaves_the_next_verified_proof_in_its_place() {
        let high = make_shard_frame(0x11, 9);
        let low = make_shard_frame(0x11, 8);
        let tips = select_shard_tips(
            vec![high, low.clone()],
            |raw| raw == low.as_slice(),
            |_| TipCheck::Unavailable,
        );
        assert_eq!(tips.kept, vec![low]);
        assert_eq!(tips.deferred, 1, "the higher proof stays for a later frame");
        assert!(tips.superseded.is_empty() && tips.invalid.is_empty());
    }

    #[test]
    fn many_shards_select_in_parallel_with_the_same_result() {
        let msgs: Vec<_> = (0..64u8)
            .flat_map(|a| (1..=3).map(move |n| make_shard_frame(a, n)))
            .collect();
        let (kept, superseded) = coalesce_verified(msgs);
        assert_eq!(kept.len(), 64);
        assert!(kept.iter().all(|m| frame_of(m) == 3));
        assert_eq!(superseded.len(), 128);
    }

    /// A GLOBAL voter's check names the first shard header of a proposal
    /// whose bodies are not held, across bundles, past headers that are held
    /// and requests that are not shard headers; an answer missing from a
    /// short reply counts as not held. Every unheld header is asked for at
    /// once, the check returns what the named header's ask did and how many
    /// lack bodies, and every need is asked as a voter's, which records
    /// nothing. A header execution refuses is neither named nor counted:
    /// no archive waits for its bodies.
    #[test]
    fn a_voter_names_the_first_unheld_of_several_shard_headers() {
        use quil_types::proto::global::{
            message_request::Request, FrameHeader as ProtoHeader, GlobalFrame, GlobalFrameHeader,
            MessageBundle, MessageRequest,
        };
        let header = |addr: u8, frame_number: u64, empty: bool| ProtoHeader {
            address: vec![addr; 32],
            frame_number,
            requests_root: vec![u8::from(!empty); 32],
            ..Default::default()
        };
        let shard = |header: ProtoHeader| MessageRequest {
            request: Some(Request::Shard(header)),
            ..Default::default()
        };
        let frame = GlobalFrame {
            requests: vec![
                MessageBundle {
                    requests: vec![
                        shard(header(0x11, 5, false)),
                        MessageRequest::default(),
                        shard(header(0x22, 7, true)),
                    ],
                    ..Default::default()
                },
                MessageBundle {
                    requests: vec![
                        shard(ProtoHeader::default()),
                        shard(header(0x33, 9, false)),
                        shard(header(0x44, 2, false)),
                    ],
                    ..Default::default()
                },
            ],
            header: Some(GlobalFrameHeader {
                frame_number: 12,
                ..Default::default()
            }),
        };
        let fetched = Arc::new(std::sync::Mutex::new(Vec::<(Vec<u8>, u64, u64)>::new()));
        let fetch: ShardBodyFetch = {
            let fetched = fetched.clone();
            Arc::new(move |header: &ProtoHeader, proposed: u64| {
                fetched.lock().unwrap().push((
                    header.address.clone(),
                    header.frame_number,
                    proposed,
                ));
                if header.address[0] == 0x33 {
                    ShardBodyAsk::Refused
                } else {
                    ShardBodyAsk::Asked
                }
            })
        };

        // Two answers for four headers: 0x33 and 0x44 have none.
        let asked = std::sync::Mutex::new(Vec::new());
        let short = |needs: &[ShardBodyNeed]| -> Vec<Option<u64>> {
            asked.lock().unwrap().extend(needs.iter().cloned());
            vec![Some(1), Some(1)]
        };
        let unheld = first_unheld_shard_body(&frame, &short, Some(&fetch));
        assert!(
            unheld.is_some(),
            "vote_short_answer: an answer missing from a short reply counts as not held"
        );
        assert_eq!(
            *fetched.lock().unwrap(),
            vec![(vec![0x33; 32], 9, 12), (vec![0x44; 32], 2, 12)],
            "vote_no_fetch: every unheld header is asked for at once, with the proposed frame"
        );
        assert_eq!(
            unheld
                .as_ref()
                .map(|unheld| (unheld.need.address.clone(), unheld.need.frame_number)),
            Some((vec![0x44; 32], 2)),
            "vote_refused_counts: the refused 0x33 is passed over for the next unheld header"
        );
        assert_eq!(
            unheld.as_ref().map(|unheld| (unheld.ask, unheld.unheld)),
            Some((Some(ShardBodyAsk::Asked), 1)),
            "vote_refused_counts: the check returns the named header's ask and counts only \
             headers the vote waits for"
        );
        let asked = asked.into_inner().unwrap();
        assert_eq!(
            asked
                .iter()
                .map(|need| (need.address[0], need.frame_number, need.empty, need.vote))
                .collect::<Vec<_>>(),
            vec![
                (0x11, 5, false, true),
                (0x22, 7, true, true),
                (0x33, 9, false, true),
                (0x44, 2, false, true),
            ]
        );

        // A full reply: the provably empty 0x22 is not held either.
        let full = |needs: &[ShardBodyNeed]| -> Vec<Option<u64>> {
            needs
                .iter()
                .map(|need| (need.address != vec![0x22u8; 32]).then_some(1))
                .collect()
        };
        assert_eq!(
            first_unheld_shard_body(&frame, &full, None).map(|unheld| (
                unheld.need.frame_number,
                unheld.ask,
                unheld.unheld
            )),
            Some((7, None, 1))
        );

        // Every unheld header refused: nothing holds the vote.
        let refuse: ShardBodyFetch = Arc::new(|_: &ProtoHeader, _| ShardBodyAsk::Refused);
        let none = |needs: &[ShardBodyNeed]| -> Vec<Option<u64>> { vec![None; needs.len()] };
        assert_eq!(
            first_unheld_shard_body(&frame, &none, Some(&refuse)),
            None,
            "vote_refused_counts: headers execution refuses do not hold the vote"
        );

        // Every body held: nothing named, nothing asked for.
        fetched.lock().unwrap().clear();
        let all = |needs: &[ShardBodyNeed]| -> Vec<Option<u64>> { vec![Some(1); needs.len()] };
        assert_eq!(first_unheld_shard_body(&frame, &all, Some(&fetch)), None);
        assert!(fetched.lock().unwrap().is_empty());

        // No shard header: the check is not asked.
        let never =
            |_: &[ShardBodyNeed]| -> Vec<Option<u64>> { panic!("asked without a shard header") };
        assert_eq!(
            first_unheld_shard_body(&GlobalFrame::default(), &never, None),
            None
        );
    }

    /// A voter missing several shards' bodies asks for every one on its first
    /// check, so their fetches run together within the vote patience instead
    /// of one after another, and for at most [`VOTE_BODY_ASKS`], the first
    /// in the proposal's order, so a proposal crammed with headers cannot
    /// make each check verify them all.
    #[test]
    fn a_voter_asks_for_every_unheld_shard_header_at_once_up_to_a_bound() {
        use quil_types::proto::global::{
            message_request::Request, FrameHeader as ProtoHeader, GlobalFrame, GlobalFrameHeader,
            MessageBundle, MessageRequest,
        };
        let frame = |shards: u8| GlobalFrame {
            requests: vec![MessageBundle {
                requests: (1..=shards)
                    .map(|addr| MessageRequest {
                        request: Some(Request::Shard(ProtoHeader {
                            address: vec![addr; 32],
                            frame_number: u64::from(addr),
                            requests_root: vec![1; 32],
                            ..Default::default()
                        })),
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            }],
            header: Some(GlobalFrameHeader {
                frame_number: 30,
                ..Default::default()
            }),
        };
        let fetched = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let fetch: ShardBodyFetch = {
            let fetched = fetched.clone();
            Arc::new(move |header: &ProtoHeader, proposed: u64| {
                assert_eq!(proposed, 30);
                fetched.lock().unwrap().push(header.address[0]);
                ShardBodyAsk::Asked
            })
        };
        let none = |needs: &[ShardBodyNeed]| -> Vec<Option<u64>> { vec![None; needs.len()] };

        let two = first_unheld_shard_body(&frame(2), &none, Some(&fetch));
        assert_eq!(
            *fetched.lock().unwrap(),
            vec![1, 2],
            "vote_fetch_first_only: both unheld headers are asked for on the first check"
        );
        assert_eq!(two.map(|unheld| unheld.unheld), Some(2));

        fetched.lock().unwrap().clear();
        let many = first_unheld_shard_body(&frame(40), &none, Some(&fetch));
        assert_eq!(
            *fetched.lock().unwrap(),
            (1..=VOTE_BODY_ASKS as u8).collect::<Vec<_>>(),
            "vote_fetch_unbounded: one check asks for the first {VOTE_BODY_ASKS} unheld headers only"
        );
        assert_eq!(
            many.map(|unheld| (unheld.need.frame_number, unheld.ask, unheld.unheld)),
            Some((1, Some(ShardBodyAsk::Asked), 40)),
            "the check still counts every unheld header"
        );
    }

    /// Refusals the fetch remembers verify nothing, so they do not count
    /// against [`VOTE_BODY_ASKS`]: a proposal carrying that many refused
    /// headers ahead of a vouched one still gets the vouched one asked for
    /// and named, instead of being declined without it ever being judged.
    /// Fresh refusals still count, so a check verifies at most the bound.
    #[test]
    fn remembered_refusals_do_not_use_up_a_voters_asks() {
        use quil_types::proto::global::{
            message_request::Request, FrameHeader as ProtoHeader, GlobalFrame, GlobalFrameHeader,
            MessageBundle, MessageRequest,
        };
        let refused = VOTE_BODY_ASKS as u8;
        let frame = GlobalFrame {
            requests: vec![MessageBundle {
                requests: (1..=refused + 1)
                    .map(|addr| MessageRequest {
                        request: Some(Request::Shard(ProtoHeader {
                            address: vec![addr; 32],
                            frame_number: u64::from(addr),
                            requests_root: vec![1; 32],
                            ..Default::default()
                        })),
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            }],
            header: Some(GlobalFrameHeader {
                frame_number: 30,
                ..Default::default()
            }),
        };
        let none = |needs: &[ShardBodyNeed]| -> Vec<Option<u64>> { vec![None; needs.len()] };
        let fetched = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let fetch_with = |first_refusal: ShardBodyAsk| -> ShardBodyFetch {
            let fetched = fetched.clone();
            Arc::new(move |header: &ProtoHeader, _| {
                fetched.lock().unwrap().push(header.address[0]);
                if header.address[0] <= refused {
                    first_refusal
                } else {
                    ShardBodyAsk::Asked
                }
            })
        };

        let unheld = first_unheld_shard_body(
            &frame,
            &none,
            Some(&fetch_with(ShardBodyAsk::RefusedBefore)),
        );
        assert_eq!(
            fetched.lock().unwrap().last().copied(),
            Some(refused + 1),
            "vote_asks_refused_counted: {refused} remembered refusals kept the vouched header \
             from being asked for"
        );
        assert_eq!(
            unheld.map(|unheld| (unheld.need.address[0], unheld.ask, unheld.unheld)),
            Some((refused + 1, Some(ShardBodyAsk::Asked), 1)),
            "vote_asks_refused_counted: the vouched header is named, the refused ones are not"
        );

        fetched.lock().unwrap().clear();
        let fresh =
            first_unheld_shard_body(&frame, &none, Some(&fetch_with(ShardBodyAsk::Refused)));
        assert_eq!(
            fetched.lock().unwrap().len(),
            VOTE_BODY_ASKS,
            "fresh refusals count: one check judges at most {VOTE_BODY_ASKS} headers"
        );
        assert_eq!(
            fresh.map(|unheld| (unheld.need.address[0], unheld.ask)),
            Some((refused + 1, None)),
            "past the bound the vouched header holds the vote unasked"
        );
    }

    /// A verified tip rides only while the bodies its headers need are held:
    /// a tip whose body was withheld stays back, a bundle stays back whole
    /// when any of its headers does, and a header with an empty requests
    /// root says so.
    #[test]
    fn shard_tips_whose_bodies_are_not_held_stay_back() {
        use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let bundle = |headers: Vec<FrameHeader>| {
            CanonicalMessageBundle {
                requests: headers
                    .into_iter()
                    .map(|header| {
                        Some(CanonicalMessageRequest {
                            inner_type_prefix: TYPE_FRAME_HEADER,
                            inner_bytes: header.to_canonical_bytes().unwrap(),
                        })
                    })
                    .collect(),
                timestamp: 0,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let header = |addr: u8, frame_number: u64| FrameHeader {
            address: vec![addr; 32],
            frame_number,
            global_frame_number: 99,
            ..Default::default()
        };
        let need = |addr: u8, frame_number: u64| ShardBodyNeed {
            address: vec![addr; 32],
            frame_number,
            empty: false,
            anchor: 99,
            vote: false,
            selector: no_output_selector(),
            parent: None,
        };
        // Shard 0x22's frame 9 body was never released.
        let available = |needs: &[ShardBodyNeed]| -> Vec<Option<u64>> {
            needs
                .iter()
                .map(|n| (n.address != vec![0x22u8; 32] || n.frame_number < 9).then_some(1))
                .collect()
        };
        let held = make_shard_frame(0x11, 7);
        let withheld = make_shard_frame(0x22, 9);
        let both = bundle(vec![header(0x33, 4), header(0x22, 9)]);
        let junk = b"not a bundle".to_vec();
        let (kept, superseded) = coalesce_verified(vec![
            held.clone(),
            make_shard_frame(0x22, 8),
            withheld.clone(),
            both,
            junk.clone(),
        ]);
        assert_eq!(superseded.len(), 1);
        let ShardProofSelection {
            mut ready, missing, ..
        } = hold_back_unavailable_shard_proofs(kept, &available, None, Some(u64::MAX));
        ready.sort();
        let mut want = vec![held, junk];
        want.sort();
        assert_eq!(
            ready, want,
            "the withheld tip and the bundle carrying it stay back"
        );
        assert_eq!(missing, vec![need(0x22, 9), need(0x22, 9)]);

        let mut empty = header(0x11, 3);
        empty.requests_root = vec![0; 32];
        assert_eq!(
            shard_body_needs(&bundle(vec![empty, header(0x11, 4)])),
            vec![
                ShardBodyNeed {
                    empty: true,
                    ..need(0x11, 3)
                },
                need(0x11, 4)
            ]
        );
        // Nothing held: every proof with a shard header stays back.
        let none_held = |needs: &[ShardBodyNeed]| vec![None; needs.len()];
        let ShardProofSelection { ready, missing, .. } =
            hold_back_unavailable_shard_proofs(vec![withheld], &none_held, None, Some(u64::MAX));
        assert!(ready.is_empty());
        assert_eq!(missing, vec![need(0x22, 9)]);
    }

    /// Under the process default (mainnet's), a header voting out of bounds
    /// and anchored at the fee vote bound frame is fence evidence: it needs no
    /// body, rides though no body is held, and the collector holds it as no
    /// shard frame, so its session's next frame cannot supersede it. Anchored
    /// the frame before, or voting in bounds, it is a shard frame as before.
    #[test]
    fn a_header_voting_out_of_bounds_rides_as_fence_evidence_without_a_body() {
        use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        const BOUND: u64 = 1_097_280;
        let bundle = |anchor: u64, vote: i64| {
            CanonicalMessageBundle {
                requests: vec![Some(CanonicalMessageRequest {
                    inner_type_prefix: TYPE_FRAME_HEADER,
                    inner_bytes: FrameHeader {
                        address: vec![0x44; 32],
                        frame_number: 7,
                        global_frame_number: anchor,
                        fee_multiplier_vote: vote,
                        ..Default::default()
                    }
                    .to_canonical_bytes()
                    .unwrap(),
                })],
                timestamp: 0,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let none_held = |needs: &[ShardBodyNeed]| vec![None; needs.len()];
        for (anchor, vote) in [(BOUND - 1, 0), (BOUND, 90), (BOUND, 100), (BOUND, 110)] {
            let frame = bundle(anchor, vote);
            assert_eq!(shard_body_needs(&frame).len(), 1, "{anchor} {vote}");
            assert!(crate::message_collector::bundle_has_shard_frame(&frame));
            let selection =
                hold_back_unavailable_shard_proofs(vec![frame], &none_held, None, Some(u64::MAX));
            assert!(selection.ready.is_empty(), "{anchor} {vote}");
        }
        for vote in [0, 89, 111, -1] {
            let evidence = bundle(BOUND, vote);
            assert!(
                shard_body_needs(&evidence).is_empty(),
                "a header voting {vote} waited for a body no archive holds"
            );
            assert!(
                !crate::message_collector::bundle_has_shard_frame(&evidence),
                "the collector held a header voting {vote} as a shard frame"
            );
            let selection = hold_back_unavailable_shard_proofs(
                vec![evidence.clone()],
                &none_held,
                None,
                Some(u64::MAX),
            );
            assert_eq!(selection.ready, vec![evidence], "vote {vote}");
        }
    }

    /// Under the process default (mainnet's), a voter lacking the body of a
    /// header voting out of bounds at the fee vote bound frame votes as a
    /// leader carries it: GLOBAL executes it only as its session's fence, so
    /// it holds no vote, without a fetch or while the fetch cannot judge it
    /// yet, and is never asked for, so it spends none of the voter's asks.
    /// Anchored the frame before, it is a shard frame and holds the vote.
    #[test]
    fn a_voter_lacking_a_fence_headers_body_does_not_wait_for_it() {
        use quil_types::proto::global::{
            message_request::Request, FrameHeader as ProtoHeader, GlobalFrame, GlobalFrameHeader,
            MessageBundle, MessageRequest,
        };
        const BOUND: u64 = 1_097_280;
        let header = |addr: u8, anchor: u64, vote: u64| ProtoHeader {
            address: vec![addr; 32],
            frame_number: 7,
            global_frame_number: anchor,
            fee_multiplier_vote: vote,
            requests_root: vec![1; 32],
            ..Default::default()
        };
        let frame = |headers: Vec<ProtoHeader>| GlobalFrame {
            requests: vec![MessageBundle {
                requests: headers
                    .into_iter()
                    .map(|header| MessageRequest {
                        request: Some(Request::Shard(header)),
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            }],
            header: Some(GlobalFrameHeader {
                frame_number: BOUND + 1,
                ..Default::default()
            }),
        };
        let none_held = |needs: &[ShardBodyNeed]| vec![None; needs.len()];
        let fetched = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let fetch: ShardBodyFetch = {
            let fetched = fetched.clone();
            Arc::new(move |header: &ProtoHeader, _proposed: u64| {
                fetched.lock().unwrap().push(header.address[0]);
                ShardBodyAsk::Unavailable
            })
        };

        for vote in [0, 89, 111] {
            let fence = frame(vec![header(0x55, BOUND, vote)]);
            let held = first_unheld_shard_body(&fence, &none_held, None);
            assert!(
                held.is_none(),
                "fence_vote_held: a fence header voting {vote} held the vote without a fetch: \
                 {held:?}"
            );
            let held = first_unheld_shard_body(&fence, &none_held, Some(&fetch));
            assert!(
                held.is_none(),
                "fence_vote_held: a fence header voting {vote} the fetch cannot judge yet held \
                 the vote: {held:?}"
            );
        }
        assert!(
            fetched.lock().unwrap().is_empty(),
            "fence_asked: a fence header was asked for"
        );

        let shard = header(0x66, BOUND, 100);
        let mixed = frame(vec![header(0x55, BOUND, 0), shard.clone()]);
        let held = first_unheld_shard_body(&mixed, &none_held, Some(&fetch))
            .expect("the in-bounds header holds the vote");
        assert_eq!(held.need, ShardBodyNeed::for_vote(&shard));
        assert_eq!(held.ask, Some(ShardBodyAsk::Unavailable));
        assert_eq!(held.unheld, 1, "fence_vote_held: the fence header counted");
        assert_eq!(*fetched.lock().unwrap(), vec![0x66], "fence_asked");

        let before = header(0x77, BOUND - 1, 0);
        let held = first_unheld_shard_body(&frame(vec![before.clone()]), &none_held, None)
            .expect("a header anchored before the bound frame holds the vote");
        assert_eq!(held.need, ShardBodyNeed::for_vote(&before));
    }

    /// Shard headers whose bodies are held ride smallest gap first within the
    /// application frame budget, plus the furthest behind of those that do
    /// not fit, so a shard further behind than the budget is still carried;
    /// the rest wait for a later proposal, and a header whose body is not
    /// held never rides, however small.
    #[test]
    fn shard_tips_ride_smallest_gap_first_and_the_furthest_behind_beyond_the_budget() {
        // Shard `addr` is `addr` frames behind; 0x05's bodies are not held.
        let available = |needs: &[ShardBodyNeed]| -> Vec<Option<u64>> {
            needs
                .iter()
                .map(|n| (n.address[0] != 0x05).then_some(n.address[0] as u64 * 10))
                .collect()
        };
        let gaps = [0x30u8, 0x01, 0x14, 0x05, 0x02, 0x40, 0x03];
        let proofs: Vec<Vec<u8>> = gaps.iter().map(|&a| make_shard_frame(a, 7)).collect();
        let junk = b"not a bundle".to_vec();
        let mut with_junk = proofs.clone();
        with_junk.push(junk.clone());

        // Budget 100: 10 + 20 + 30 = 60 fit, 200 does not; of 200, 480 and
        // 640, the furthest behind rides and the others wait. 0x05 is held
        // back for its body.
        let selection = hold_back_unavailable_shard_proofs(with_junk, &available, None, Some(100));
        assert_eq!(
            selection.ready,
            vec![
                proofs[1].clone(),
                proofs[4].clone(),
                proofs[5].clone(),
                proofs[6].clone(),
                junk.clone(),
            ],
            "the smallest gaps, the furthest behind and the proof without headers ride, in the order given"
        );
        assert_eq!(selection.frames, 60 + 640);
        assert_eq!(selection.deferred, 2);
        assert_eq!(selection.deferred_frames, 200 + 480);
        assert_eq!(selection.largest_deferred, 480);
        assert_eq!(
            selection.furthest,
            Some(HeldShard {
                address: vec![0x40; 32],
                cursor: 0,
                frames: 640,
                rides: true,
            })
        );
        let riding: Vec<(u8, bool)> = selection
            .shards
            .iter()
            .map(|shard| (shard.address[0], shard.rides))
            .collect();
        assert_eq!(
            riding,
            vec![
                (0x30, false),
                (0x01, true),
                (0x14, false),
                (0x02, true),
                (0x40, true),
                (0x03, true),
            ]
        );
        assert_eq!(
            selection.missing,
            vec![ShardBodyNeed {
                address: vec![0x05; 32],
                frame_number: 7,
                empty: false,
                anchor: 99,
                vote: false,
                selector: no_output_selector(),
                parent: None,
            }]
        );

        // A shard further behind than the whole budget still rides alone.
        let selection = hold_back_unavailable_shard_proofs(
            vec![proofs[5].clone(), proofs[0].clone()],
            &available,
            None,
            Some(100),
        );
        assert_eq!(selection.ready, vec![proofs[5].clone()]);
        assert_eq!((selection.deferred, selection.largest_deferred), (1, 480));

        // Within the budget everything rides and nothing is deferred.
        let selection =
            hold_back_unavailable_shard_proofs(proofs.clone(), &available, None, Some(u64::MAX));
        assert_eq!(selection.ready.len(), proofs.len() - 1);
        assert_eq!(selection.deferred, 0);
        assert_eq!(selection.furthest, None);
    }

    /// A shard whose frames still settle stays in the mempool, is not
    /// counted as a missing body and takes no budget; once it settles it
    /// rides. Without a settlement every held proof rides.
    #[test]
    fn a_shard_tip_waits_in_the_mempool_while_its_expensive_proofs_settle() {
        // Shard `addr` is `addr` frames behind.
        let available = |needs: &[ShardBodyNeed]| -> Vec<Option<u64>> {
            needs.iter().map(|n| Some(n.address[0] as u64)).collect()
        };
        let proofs: Vec<Vec<u8>> = [0x02u8, 0x03, 0x04]
            .iter()
            .map(|&a| make_shard_frame(a, 7))
            .collect();
        let asked = std::sync::Mutex::new(Vec::new());
        let settled = std::sync::atomic::AtomicBool::new(false);
        let settling = |address: &[u8], cursor: u64, through: u64| {
            asked.lock().unwrap().push((address[0], cursor, through));
            address[0] == 0x03 && !settled.load(std::sync::atomic::Ordering::SeqCst)
        };
        let settlement = Some(SettlementCheck {
            frame_number: 100,
            settling: &settling,
        });
        // Budget 6: 0x02 and 0x04 fit; 0x03 would not, but it settles and
        // takes none of it.
        let selection =
            hold_back_unavailable_shard_proofs(proofs.clone(), &available, settlement, Some(6));
        assert_eq!(selection.ready, vec![proofs[0].clone(), proofs[2].clone()]);
        assert_eq!(
            (selection.settling, selection.deferred, selection.frames),
            (1, 0, 6)
        );
        assert!(
            selection.missing.is_empty(),
            "settling is not a missing body"
        );
        assert!(selection
            .shards
            .iter()
            .all(|shard| shard.address[0] != 0x03));
        assert!(
            asked.lock().unwrap().contains(&(0x03, 7 - 3, 7)),
            "asked with the shard's cursor and the header's frame"
        );
        settled.store(true, std::sync::atomic::Ordering::SeqCst);
        let selection =
            hold_back_unavailable_shard_proofs(proofs.clone(), &available, settlement, Some(9));
        assert_eq!(selection.ready, proofs, "once settled it rides");
        assert_eq!(selection.settling, 0);
        settled.store(false, std::sync::atomic::Ordering::SeqCst);
        let selection =
            hold_back_unavailable_shard_proofs(proofs.clone(), &available, None, Some(9));
        assert_eq!(selection.ready, proofs);
    }

    /// A shard proof carrying one header of shard `address`.
    fn shard_proof(address: u8, frame: u64, anchor: u64) -> Vec<u8> {
        use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let header = FrameHeader {
            address: vec![address; 32],
            frame_number: frame,
            global_frame_number: anchor,
            ..Default::default()
        };
        CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest {
                inner_type_prefix: TYPE_FRAME_HEADER,
                inner_bytes: header.to_canonical_bytes().unwrap(),
            })],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// A shard that keeps producing while its expensive proofs never verify
    /// here: a new header every GLOBAL frame (the mempool keeps only the
    /// highest), the real prewarm's ledger deciding. Every source frame stays
    /// in the relay window of a carried header, so its spends commit, and the
    /// shard both waits and rides again and again. Vulnerable outcome: the
    /// hold outlasts the window and frames leave it uncovered.
    #[test]
    fn a_settlement_hold_keeps_every_frame_in_a_carried_headers_relay_window() {
        use crate::archive_preverify::{OperationCost, ProofPrewarm};
        use quil_execution::manager::{PreverifyCounts, PreverifyPacing};
        use quil_execution::token_intrinsic::spend_relay::{relay_window, RELAY_WINDOW_FRAMES};
        use quil_types::proto::global::MessageBundle;
        type Pairs = [(Vec<u8>, Vec<u8>)];
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let verifier_gate = gate.clone();
        let prewarm = ProofPrewarm::new(Arc::new(move |_: &Pairs, _: &PreverifyPacing<'_>| {
            let (open, opened) = &*verifier_gate;
            let mut open = open.lock().unwrap();
            while !*open {
                open = opened.wait(open).unwrap();
            }
            PreverifyCounts::default()
        }))
        .with_classifier(Arc::new(|pairs: &Pairs| OperationCost {
            operations: pairs.len(),
            expensive: pairs.len(),
        }));
        let ledger = prewarm.settlement();
        let settling = |address: &[u8], cursor: u64, through: u64| {
            ledger.check(address, cursor, through).holds()
        };
        let address = vec![0x42u8; 32];
        let (first, mut carried, mut held) = (100u64, vec![100u64], 0);
        let mut covered: std::collections::BTreeSet<u64> = Default::default();
        for step in 1..=300u64 {
            let frame = first + step;
            let global = 1000 + step;
            prewarm.offer(
                &address,
                frame,
                Some(global),
                &[MessageBundle {
                    requests: Vec::new(),
                    timestamp: frame as i64,
                }],
            );
            let cursor = *carried.last().unwrap();
            let available = |needs: &[ShardBodyNeed]| -> Vec<Option<u64>> {
                needs
                    .iter()
                    .map(|need| Some(need.frame_number.saturating_sub(cursor)))
                    .collect()
            };
            let selection = hold_back_unavailable_shard_proofs(
                vec![shard_proof(0x42, frame, global - 1)],
                &available,
                Some(SettlementCheck {
                    frame_number: global,
                    settling: &settling,
                }),
                Some(u64::MAX),
            );
            held += selection.settling;
            if !selection.ready.is_empty() {
                carried.push(frame);
                covered.extend(relay_window(frame));
            }
        }
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        assert!(held > 0, "the shard was held at all");
        assert!(carried.len() > 20, "it kept riding: {carried:?}");
        for pair in carried.windows(2) {
            assert!(
                pair[1] - pair[0] <= RELAY_WINDOW_FRAMES,
                "a header {} frames above the one before: a hold outlasted the relay window",
                pair[1] - pair[0]
            );
        }
        for frame in first..*carried.last().unwrap() {
            assert!(
                covered.contains(&frame),
                "frame {frame} left every carried header's relay window: its spends never commit"
            );
        }
    }

    /// A shard that stopped producing offers no newer header: a held one
    /// rides before its anchor leaves the window. A header without an anchor
    /// is left to the wall-clock limit.
    #[test]
    fn a_held_tip_rides_before_its_anchor_leaves_the_window() {
        use quil_execution::global_intrinsic::frame_header::STORAGE_ANCHOR_LOCKSTEP_WINDOW;
        let available = |needs: &[ShardBodyNeed]| vec![Some(1); needs.len()];
        let always = |_: &[u8], _: u64, _: u64| true;
        let rides = |anchor: u64, frame_number: u64| {
            !hold_back_unavailable_shard_proofs(
                vec![shard_proof(0x42, 7, anchor)],
                &available,
                Some(SettlementCheck {
                    frame_number,
                    settling: &always,
                }),
                Some(u64::MAX),
            )
            .ready
            .is_empty()
        };
        let anchor = 1000;
        // `frame - 1 - anchor` is the anchor's age; the window admits up to W.
        let last_held = anchor + STORAGE_ANCHOR_LOCKSTEP_WINDOW - SETTLE_ANCHOR_MARGIN;
        assert!(!rides(anchor, anchor + 1), "a fresh header is held");
        assert!(!rides(anchor, last_held), "still inside the margin");
        assert!(rides(anchor, last_held + 1), "the margin reached");
        assert!(
            crate::message_collector::anchor_in_lockstep(
                anchor,
                last_held + 1 + SETTLE_ANCHOR_MARGIN
            ),
            "the proposals of the margin can still carry it"
        );
        assert!(!rides(0, anchor + 1_000), "no anchor, no margin");
    }

    /// What [`drive_budget`] saw.
    #[derive(Debug, PartialEq)]
    struct BudgetRun {
        /// Per shard, the most GLOBAL frames between its carries, counting
        /// from the start and, at the end, to the last proposal.
        longest_wait: Vec<u64>,
        /// Per shard, the first proposal carrying it.
        first_carried: Vec<Option<u64>>,
        /// The most application frames a shard was behind at a proposal,
        /// from proposal `settle` on.
        most_behind: u64,
        /// The most proofs one proposal deferred, from proposal `settle` on.
        most_deferred: u64,
        /// The fewest proofs one proposal carried.
        fewest_carried: usize,
        /// The budget each proposal used.
        budgets: Vec<u64>,
        /// The most application frames one proposal carried beside the shard
        /// furthest behind, which rides whatever its size.
        most_within_budget: u64,
    }

    /// The address of shard `k` in [`drive_budget`].
    fn indexed_address(k: usize) -> Vec<u8> {
        let mut address = vec![0x77; 32];
        address[..2].copy_from_slice(&(k as u16).to_be_bytes());
        address
    }

    /// The shard [`indexed_address`] names.
    fn address_index(address: &[u8]) -> usize {
        u16::from_be_bytes([address[0], address[1]]) as usize
    }

    /// Runs `proposals` GLOBAL proposals through
    /// [`hold_back_unavailable_shard_proofs`], each with the budget
    /// `set_budget(proposal)` sets, or the scaled one. Shard `k` starts
    /// `start[k]` application frames above its cursor and adds
    /// `rate(k, proposal)` before each proposal; each shard with frames above
    /// its cursor offers one tip, and a carried shard's cursor moves to its
    /// tip.
    fn drive_budget(
        start: &[u64],
        set_budget: impl Fn(u64) -> Option<u64>,
        proposals: u64,
        settle: u64,
        rate: impl Fn(usize, u64) -> u64,
    ) -> BudgetRun {
        let tips: Vec<Vec<u8>> = (0..start.len())
            .map(|k| make_shard_frame_at(indexed_address(k), 7))
            .collect();
        let mut behind = start.to_vec();
        let mut last = vec![0u64; start.len()];
        let mut run = BudgetRun {
            longest_wait: vec![0; start.len()],
            first_carried: vec![None; start.len()],
            most_behind: 0,
            most_deferred: 0,
            fewest_carried: usize::MAX,
            budgets: Vec::new(),
            most_within_budget: 0,
        };
        for proposal in 1..=proposals {
            for (k, frames) in behind.iter_mut().enumerate() {
                *frames += rate(k, proposal);
            }
            let offered: Vec<Vec<u8>> = (0..tips.len())
                .filter(|&k| behind[k] > 0)
                .map(|k| tips[k].clone())
                .collect();
            let now = behind.clone();
            let available = move |needs: &[ShardBodyNeed]| -> Vec<Option<u64>> {
                needs
                    .iter()
                    .map(|need| Some(now[address_index(&need.address)]))
                    .collect()
            };
            let selection =
                hold_back_unavailable_shard_proofs(offered, &available, None, set_budget(proposal));
            run.budgets.push(selection.budget);
            let beyond = selection.furthest.as_ref().map_or(0, |shard| shard.frames);
            run.most_within_budget = run.most_within_budget.max(selection.frames - beyond);
            if proposal >= settle {
                run.most_behind = run
                    .most_behind
                    .max(behind.iter().copied().max().unwrap_or(0));
                run.most_deferred = run.most_deferred.max(selection.deferred as u64);
            }
            run.fewest_carried = run.fewest_carried.min(selection.ready.len());
            for shard in selection.shards.iter().filter(|shard| shard.rides) {
                let k = address_index(&shard.address);
                run.longest_wait[k] = run.longest_wait[k].max(proposal - last[k]);
                if run.first_carried[k].is_none() {
                    run.first_carried[k] = Some(proposal);
                }
                last[k] = proposal;
                behind[k] = 0;
            }
        }
        for (k, &at) in last.iter().enumerate() {
            run.longest_wait[k] = run.longest_wait[k].max(proposals - at);
        }
        run
    }

    /// Inflow above the budget at one rate: 100 shards adding 3 application
    /// frames per GLOBAL frame against a budget of 256. Smallest gap first
    /// keeps 85 shards current; the other 15 take turns at the furthest
    /// behind slot, so no shard waits more than `d + 1` GLOBAL frames or
    /// falls more than `(d + 1)·r` frames behind (`d` the proofs deferred,
    /// here 14), and every proposal carries 86 shards. Carrying the smallest
    /// that does not fit left 14 shards behind for good.
    #[test]
    fn app_frame_budget_carries_every_shard_within_d_plus_one_frames_at_one_rate() {
        let run = drive_budget(&[0; 100], |_| Some(256), 400, 1, |_, _| 3);
        let d = run.most_deferred;
        assert_eq!(d, 14);
        assert_eq!(
            run.fewest_carried, 86,
            "as many as the budget fits, plus one"
        );
        let longest = run.longest_wait.iter().copied().max().unwrap();
        assert_eq!(
            longest,
            d + 1,
            "every shard rides within d + 1 GLOBAL frames: {:?}",
            run.longest_wait
        );
        assert_eq!(
            run.most_behind,
            (d + 1) * 3,
            "no shard falls more than (d + 1)·r frames behind"
        );
    }

    /// Inflow above the budget at unequal rates: shards add 1 to 5
    /// application frames per GLOBAL frame in turn, or a pseudo-random 0 to 6
    /// each frame. No shard falls more than `(d + 1)·r` frames behind, `r`
    /// the most one adds per frame, and every shard keeps riding.
    #[test]
    fn app_frame_budget_bounds_how_far_behind_shards_fall_at_unequal_rates() {
        let run = drive_budget(&[0; 100], |_| Some(256), 400, 1, |k, _| 1 + (k as u64 % 5));
        assert!(run.most_deferred > 0, "inflow exceeds the budget");
        assert!(
            run.most_behind <= (run.most_deferred + 1) * 5,
            "{} frames behind, {} deferred",
            run.most_behind,
            run.most_deferred
        );
        // A shard adding at least 1 frame per GLOBAL frame rides within
        // (d + 1)·r of them.
        let bound = (run.most_deferred + 1) * 5;
        assert!(
            run.longest_wait.iter().all(|&wait| wait <= bound),
            "{:?}",
            run.longest_wait
        );

        let noise = |k: usize, proposal: u64| {
            let x = (k as u64 + 1)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(proposal.wrapping_mul(0xBF58_476D_1CE4_E5B9));
            (x ^ (x >> 29)) % 7
        };
        // The first 20 proposals let shards start apart.
        let run = drive_budget(&[0; 100], |_| Some(256), 400, 20, noise);
        assert!(run.most_deferred > 0, "inflow exceeds the budget");
        assert!(
            run.most_behind <= (run.most_deferred + 1) * 6,
            "{} frames behind, {} deferred",
            run.most_behind,
            run.most_deferred
        );
        assert!(
            run.longest_wait.iter().all(|&wait| wait < 100),
            "{:?}",
            run.longest_wait
        );
    }

    /// A backlog drains furthest behind first: 100 shards 300 to 597
    /// application frames behind, each adding 3 per GLOBAL frame against a
    /// budget of 256, are carried one per proposal from the furthest, all
    /// within 100 GLOBAL frames, and then stay within `(d + 1)·r` frames.
    #[test]
    fn app_frame_budget_drains_a_backlog_furthest_behind_first() {
        let start: Vec<u64> = (0..100).map(|k| 300 + 3 * k).collect();
        let run = drive_budget(&start, |_| Some(256), 400, 200, |_, _| 3);
        let first: Vec<u64> = run.first_carried.iter().map(|at| at.unwrap()).collect();
        assert_eq!(
            first,
            (1..=100).rev().collect::<Vec<u64>>(),
            "furthest behind first, one per proposal"
        );
        assert!(
            run.longest_wait.iter().all(|&wait| wait <= 100),
            "{:?}",
            run.longest_wait
        );
        assert!(
            run.most_behind <= (run.most_deferred + 1) * 3,
            "{} frames behind, {} deferred",
            run.most_behind,
            run.most_deferred
        );
    }

    /// 314 producing shards, each adding one application frame per GLOBAL
    /// frame: the budget scales to 628, every proposal carries every shard
    /// and none falls further behind than the frame it just added. A budget
    /// fixed at 256 deferred 57 shards at each proposal.
    #[test]
    fn app_frame_budget_carries_314_shards_every_proposal() {
        let run = drive_budget(&[0; 314], |_| None, 40, 1, |_, _| 1);
        assert_eq!(
            run.most_deferred, 0,
            "budget-314: a proposal deferred {} of 314 shards",
            run.most_deferred
        );
        assert_eq!((run.most_behind, run.fewest_carried), (1, 314));
        assert_eq!(run.budgets, vec![628; 40]);
    }

    /// 600 producing shards at one application frame per GLOBAL frame all
    /// ride every proposal, though the budget is clamped at 1,024.
    #[test]
    fn app_frame_budget_carries_600_shards_every_proposal() {
        let run = drive_budget(&[0; 600], |_| None, 40, 1, |_, _| 1);
        assert_eq!(
            run.most_deferred, 0,
            "budget-600: a proposal deferred {} of 600 shards",
            run.most_deferred
        );
        assert_eq!((run.most_behind, run.fewest_carried), (1, 600));
        assert_eq!(run.budgets, vec![1024; 40]);
    }

    /// A spend commits only while a carried header's relay window covers its
    /// frame. With 314 shards and one GLOBAL leader in four scaling its
    /// budget, no header advances a shard by more than that window; while
    /// every leader keeps 256, shards fall far beyond it.
    #[test]
    fn app_frame_budget_of_one_leader_in_four_keeps_shards_in_the_relay_window() {
        use quil_execution::token_intrinsic::spend_relay::RELAY_WINDOW_FRAMES;
        let fixed = drive_budget(&[0; 314], |_| Some(256), 400, 1, |_, _| 1);
        assert!(
            fixed.most_behind > RELAY_WINDOW_FRAMES,
            "premise: 256 alone leaves shards {} frames behind",
            fixed.most_behind
        );
        let mixed = drive_budget(
            &[0; 314],
            |proposal| (proposal % 4 != 0).then_some(256),
            400,
            1,
            |_, _| 1,
        );
        assert!(
            mixed.most_behind <= RELAY_WINDOW_FRAMES,
            "budget-relay: a header advanced a shard {} frames, beyond the relay window of {}",
            mixed.most_behind,
            RELAY_WINDOW_FRAMES
        );
    }

    /// A backlog of 314 shards 300 application frames behind drains within
    /// one proposal per shard, and no proposal carries more than its budget
    /// of 628 beside the one shard furthest behind.
    #[test]
    fn app_frame_budget_bounds_each_proposal_of_a_314_shard_backlog() {
        let run = drive_budget(&[300; 314], |_| None, 400, 320, |_, _| 1);
        assert!(
            run.most_within_budget <= 628,
            "budget-backlog: a proposal carried {} application frames beside the furthest behind, over 628",
            run.most_within_budget
        );
        assert!(
            run.first_carried
                .iter()
                .all(|at| at.is_some_and(|at| at <= 314)),
            "{:?}",
            run.first_carried
        );
        assert_eq!(
            (run.most_deferred, run.most_behind),
            (0, 1),
            "drained: every shard rides every proposal again"
        );
    }

    /// Up to 128 shards the budget stays 256, and 100 shards adding 3
    /// application frames each ride exactly as with 256 set.
    #[test]
    fn app_frame_budget_stays_256_for_few_shards() {
        let scaled = drive_budget(&[0; 100], |_| None, 400, 1, |_, _| 3);
        assert_eq!(
            scaled.budgets,
            vec![256; 400],
            "budget-floor: under 256 for 100 shards"
        );
        assert_eq!((scaled.most_deferred, scaled.fewest_carried), (14, 86));
        let fixed = drive_budget(&[0; 100], |_| Some(256), 400, 1, |_, _| 3);
        assert_eq!(scaled, fixed);
    }

    /// The budget `QUIL_PROPOSAL_APP_FRAME_BUDGET` sets replaces the scaled
    /// one, below its least and above its most.
    #[test]
    fn app_frame_budget_set_by_the_environment_wins_unclamped() {
        for (value, budget) in [("100", 100), ("5000", 5000)] {
            let set = parse_app_frame_budget(Some(value));
            let run = drive_budget(&[0; 314], |_| set, 1, 1, |_, _| 1);
            assert_eq!(
                run.budgets,
                vec![budget],
                "budget-override: {value} was set"
            );
            assert_eq!(run.fewest_carried as u64, 314.min(budget + 1));
        }
        for value in [None, Some(""), Some("many")] {
            assert_eq!(parse_app_frame_budget(value), None, "{value:?}");
        }
    }

    /// The scaled budget stops at 1,024: of 600 shards 2 application frames
    /// behind, 512 fit, one more rides as the furthest behind and 87 wait.
    #[test]
    fn app_frame_budget_scales_to_1024_at_most() {
        let run = drive_budget(&[0; 600], |_| None, 1, 1, |_, _| 2);
        assert_eq!(
            run.budgets,
            vec![1024],
            "budget-clamp: 600 shards scale past 1,024"
        );
        assert_eq!((run.fewest_carried, run.most_deferred), (513, 87));
        assert_eq!(run.most_within_budget, 1024);
    }

    /// The budget of one proposal offering `per_shard` tips of each of 200
    /// shards, the bodies of the first `unheld` not held and the next
    /// `settling` still settling.
    fn budget_of_200_shards(per_shard: u64, unheld: usize, settling: usize) -> u64 {
        let tips: Vec<Vec<u8>> = (0..200)
            .flat_map(|k| {
                (0..per_shard).map(move |frame| make_shard_frame_at(indexed_address(k), 7 + frame))
            })
            .collect();
        let available = |needs: &[ShardBodyNeed]| -> Vec<Option<u64>> {
            needs
                .iter()
                .map(|need| (address_index(&need.address) >= unheld).then_some(1))
                .collect()
        };
        let settles = |address: &[u8], _: u64, _: u64| address_index(address) < unheld + settling;
        let selection = hold_back_unavailable_shard_proofs(
            tips,
            &available,
            Some(SettlementCheck {
                frame_number: 100,
                settling: &settles,
            }),
            None,
        );
        assert_eq!(selection.missing.len(), unheld * per_shard as usize);
        assert_eq!(selection.settling, settling * per_shard as usize);
        selection.budget
    }

    /// Two proofs of one shard count as one shard.
    #[test]
    fn app_frame_budget_counts_a_shard_once() {
        assert_eq!(
            budget_of_200_shards(2, 0, 0),
            400,
            "budget-distinct: two proofs of each of 200 shards"
        );
    }

    /// A shard whose bodies are not held adds nothing to the budget.
    #[test]
    fn app_frame_budget_counts_only_shards_whose_bodies_are_held() {
        assert_eq!(
            budget_of_200_shards(1, 60, 0),
            280,
            "budget-held: 60 of 200 shards lack bodies"
        );
    }

    /// A shard whose proofs still settle has its bodies held and counts.
    #[test]
    fn app_frame_budget_counts_settling_shards() {
        assert_eq!(
            budget_of_200_shards(1, 0, 60),
            400,
            "budget-settling: 60 of 200 shards settle"
        );
    }

    /// The identity of a test header without an output.
    fn no_output_selector() -> Option<[u8; 32]> {
        quil_crypto::poseidon::hash_bytes_to_32(&[]).ok()
    }

    fn make_shard_frame(addr: u8, local_frame: u64) -> Vec<u8> {
        make_shard_frame_at(vec![addr; 32], local_frame)
    }

    fn make_shard_frame_at(address: Vec<u8>, local_frame: u64) -> Vec<u8> {
        use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let fh = FrameHeader {
            address,
            frame_number: local_frame,
            global_frame_number: 99,
            ..Default::default()
        };
        let req = CanonicalMessageRequest {
            inner_type_prefix: TYPE_FRAME_HEADER,
            inner_bytes: fh.to_canonical_bytes().unwrap(),
        };
        CanonicalMessageBundle {
            requests: vec![Some(req)],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    // Post-split, every proposal at one height validated the same 36 refused
    // messages again.
    #[test]
    fn a_refusal_stands_until_the_height_parent_or_committed_frame_moves() {
        let mut rejected = RejectedMessages::default();
        let (bad, other) = ([1u8; 32], [2u8; 32]);
        let at =
            |frame: u64, parent: u8, committed: u64| Some((frame, vec![parent; 32], committed));
        rejected.enter(at(837364, 7, 837363));
        rejected.remember(
            &at(837364, 7, 837363),
            bad,
            "invalid allocation status".into(),
        );
        rejected.enter(at(837364, 7, 837363));
        assert_eq!(
            rejected.refused(&bad).as_deref(),
            Some("invalid allocation status")
        );
        assert_eq!(rejected.refused(&other), None);

        // A refusal made under a context that has since changed is not kept.
        rejected.remember(&at(837364, 7, 837362), other, "stale".into());
        assert_eq!(rejected.refused(&other), None);

        for moved in [
            at(837365, 7, 837363),
            at(837364, 8, 837363),
            at(837364, 7, 837364),
            None,
        ] {
            rejected.enter(at(837364, 7, 837363));
            rejected.remember(&at(837364, 7, 837363), bad, "refused".into());
            rejected.enter(moved.clone());
            assert_eq!(rejected.refused(&bad), None, "{moved:?}");
        }
        // Without a readable committed frame nothing is remembered.
        rejected.remember(&None, bad, "refused".into());
        assert_eq!(rejected.refused(&bad), None);

        rejected.enter(at(1, 0, 0));
        for n in 0..REJECTED_MESSAGES_KEPT + 10 {
            let mut hash = [0u8; 32];
            hash[..8].copy_from_slice(&(n as u64).to_be_bytes());
            rejected.remember(&at(1, 0, 0), hash, "refused".into());
        }
        assert_eq!(rejected.reasons.len(), REJECTED_MESSAGES_KEPT);
    }

    #[test]
    fn coalesce_keeps_only_the_tip_per_shard() {
        // Shard A (0x11): local frames 876, 878, 877 (out of order) + a duplicate
        // 877. Shard B (0x22): a single frame 500. All share one anchor, so the
        // lockstep filter would admit them ALL — coalescing must keep only the tip
        // (highest LOCAL frame) per shard.
        let msgs = vec![
            make_shard_frame(0x11, 876),
            make_shard_frame(0x11, 878),
            make_shard_frame(0x11, 877),
            make_shard_frame(0x11, 877), // duplicate serialization of the same height
            make_shard_frame(0x22, 500),
        ];

        let (kept, superseded) = coalesce_verified(msgs);

        // One tip per shard → 2 kept; the other 3 (876, 877, dup 877) superseded.
        assert_eq!(kept.len(), 2, "one tip per shard address (A + B)");
        assert_eq!(
            superseded.len(),
            3,
            "876, 877 and the duplicate 877 dropped"
        );

        // The kept tips are exactly A@878 and B@500 (order-independent).
        let mut kept_keys: Vec<(Vec<u8>, u64)> = kept
            .iter()
            .flat_map(|m| crate::message_collector::extract_shard_frame_keys(m))
            .collect();
        kept_keys.sort();
        assert_eq!(
            kept_keys,
            vec![(vec![0x11u8; 32], 878), (vec![0x22u8; 32], 500)],
            "kept exactly the highest LOCAL frame per shard",
        );

        // Every superseded proof is shard A below its tip — nothing from B lost.
        for m in &superseded {
            let keys = crate::message_collector::extract_shard_frame_keys(m);
            assert_eq!(keys.len(), 1);
            assert_eq!(
                keys[0].0,
                vec![0x11u8; 32],
                "only shard A frames superseded"
            );
            assert!(keys[0].1 < 878, "superseded frame is below the tip");
        }
    }

    #[test]
    fn coalesce_bounds_a_deep_backlog_to_one_per_shard() {
        // A 1000-frame backlog for one shard (the mainnet balloon) collapses to 1.
        let msgs: Vec<Vec<u8>> = (1..=1000u64).map(|n| make_shard_frame(0x11, n)).collect();
        let (kept, superseded) = coalesce_verified(msgs);
        assert_eq!(kept.len(), 1, "backlog bounded to the single tip");
        assert_eq!(superseded.len(), 999);
        let keys = crate::message_collector::extract_shard_frame_keys(&kept[0]);
        assert_eq!(
            keys,
            vec![(vec![0x11u8; 32], 1000)],
            "tip is the highest frame"
        );
    }

    #[test]
    fn coalesce_passes_through_undecodable_and_leaves_empty_empty() {
        // A non-bundle message has 0 shard-frame keys → passes through untouched.
        let junk = b"not a bundle".to_vec();
        let (kept, superseded) = coalesce_verified(vec![junk.clone()]);
        assert_eq!(kept, vec![junk]);
        assert!(superseded.is_empty());
        // Empty in → empty out.
        let (k, s) = coalesce_verified(Vec::new());
        assert!(k.is_empty() && s.is_empty());
    }

    /// The reasons `raws` leave a proposal for as shard tips, `raws[0]`
    /// checked as `check` when it is not `verified`.
    fn tip_reasons(raws: Vec<Vec<u8>>, verified: bool, check: TipCheck) -> Vec<(u8, u64, Reason)> {
        let first = raws[0].clone();
        let check = std::sync::Mutex::new(Some(check));
        select_shard_tips(
            raws,
            |raw| verified || raw != first.as_slice(),
            |_| check.lock().unwrap().take().expect("one unverified proof"),
        )
        .left_out
        .reasons()
    }

    #[test]
    fn a_shard_proof_below_the_tip_is_left_out_for_the_newer_one() {
        let raws = vec![make_shard_frame(0x11, 9), make_shard_frame(0x11, 8)];
        assert_eq!(
            tip_reasons(raws, true, TipCheck::Valid),
            vec![(0x11, 8, Reason::NewerSelected)],
            "LEFT-NEWER: the proof below the tip has no reason"
        );
    }

    #[test]
    fn a_shard_proof_that_fails_verification_is_left_out_as_invalid() {
        let raws = vec![make_shard_frame(0x11, 9), make_shard_frame(0x11, 8)];
        assert_eq!(
            tip_reasons(raws, false, TipCheck::Invalid("certificate".into())),
            vec![(0x11, 9, Reason::Invalid)],
            "LEFT-INVALID: the invalid proof has no reason"
        );
    }

    #[test]
    fn a_shard_proof_this_node_cannot_judge_is_left_out() {
        let raws = vec![make_shard_frame(0x11, 9), make_shard_frame(0x11, 8)];
        assert_eq!(
            tip_reasons(raws, false, TipCheck::Unavailable),
            vec![(0x11, 9, Reason::NotJudgeable)],
            "LEFT-UNJUDGED: the unjudged proof has no reason"
        );
    }

    #[test]
    fn a_shard_proof_whose_bodies_are_not_held_is_left_out() {
        let none = |needs: &[ShardBodyNeed]| -> Vec<Option<u64>> { vec![None; needs.len()] };
        let proofs = vec![make_shard_frame(0x11, 7)];
        let selection = hold_back_unavailable_shard_proofs(proofs, &none, None, Some(100));
        assert_eq!(
            selection.left_out.reasons(),
            vec![(0x11, 7, Reason::NoBodies)],
            "LEFT-BODIES: the proof without bodies has no reason"
        );
    }

    #[test]
    fn a_shard_proof_whose_frames_settle_is_left_out() {
        let held = |needs: &[ShardBodyNeed]| -> Vec<Option<u64>> { vec![Some(1); needs.len()] };
        let settling = |address: &[u8], _: u64, _: u64| address[0] == 0x11;
        let settlement = Some(SettlementCheck {
            frame_number: 100,
            settling: &settling,
        });
        let proofs = vec![make_shard_frame(0x11, 7), make_shard_frame(0x22, 7)];
        let selection = hold_back_unavailable_shard_proofs(proofs, &held, settlement, Some(100));
        assert_eq!(
            selection.left_out.reasons(),
            vec![(0x11, 7, Reason::Settling)],
            "LEFT-SETTLING: the settling proof has no reason"
        );
    }

    /// Past the budget the shard furthest behind rides all the same.
    #[test]
    fn a_shard_proof_past_the_application_frame_budget_is_left_out() {
        let behind = |needs: &[ShardBodyNeed]| -> Vec<Option<u64>> {
            needs.iter().map(|n| Some(n.address[0] as u64)).collect()
        };
        let proofs = vec![make_shard_frame(0x11, 7), make_shard_frame(0x22, 7)];
        let selection = hold_back_unavailable_shard_proofs(proofs, &behind, None, Some(1));
        assert_eq!(
            selection.left_out.reasons(),
            vec![(0x11, 7, Reason::AppFrameBudget)],
            "LEFT-APP-FRAMES: the proof past the budget has no reason"
        );
    }
}
