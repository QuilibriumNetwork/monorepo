//! QUIL token operations since 2.1, for `/token/supply`'s `token_ops`.
//!
//! The ledger is built from stored GLOBAL frames, from the relay activation
//! frame (2.1 on mainnet) through GLOBAL's materialized frame, then kept
//! current frame by frame. It counts, per epoch and in total:
//!
//! - `claims`, `claimed_subunits`: reward claims of QUIL reward mints in
//!   bundles that succeeded. GLOBAL routes a bundle as a reward mint only
//!   when every request in it is one, and debits each claim's value from
//!   the claimant's reward balance; the claims pay the minted outputs and
//!   the mint's fee.
//! - `fees_paid_subunits`: those mints' fees plus the fee of every QUIL
//!   operation the global commit committed in that frame, read from the
//!   spend relays of the shard headers (certified or drained) the frame
//!   carries and confirmed by the operation's decision record. A mint
//!   claim's relayed fee is the reward mint's, counted once. Custom-token
//!   fees (other units) and a header's `fee_total` (settlement payments
//!   credited to provers) are not fees paid in QUIL operations.
//! - `shielded_legacy_coins`: legacy coins consumed by committed shields
//!   (one consumption per legacy source).
//! - `unknown_frames`: frames the ledger could not read exactly: missing or
//!   without outcomes past [`OUTCOME_GRACE`] (the latter only when they
//!   carry a reward mint), or pruned before they were read.
//!
//! Exact by construction: a decision record is written once, when its
//! operation commits, and is never removed, so a backfill reads the same
//! decision a live read did. GLOBAL commits QUIL operations only from shard
//! relays: inline GLOBAL commits are for applications no shard covers.
//!
//! The ledger is small (one row per epoch with operations) and is saved to
//! a file, so it outlives the request bodies a regular node prunes; a
//! restart resumes after the last frame read. Each tick reads frames for at
//! most [`TICK_BUDGET`] on a blocking worker.
use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quil_execution::domains::{GLOBAL, QUIL_TOKEN};
use quil_execution::global_intrinsic::frame_header::FrameHeader;
use quil_execution::token_intrinsic::constants::{TYPE_LATTICE_MINT_CLAIM, TYPE_LATTICE_SHIELD};
use quil_execution::token_intrinsic::global_commit::{self, Decision};
use quil_types::error::{QuilError, Result};
use quil_types::proto::global::{message_request::Request, GlobalFrame, MessageBundle};
use quil_types::store::{RequestOutcome, RequestStatus};
use serde::{Deserialize, Serialize};

use crate::production::{FrameSource, StoreSource, OUTCOME_GRACE};

/// Ledger tick.
pub const TICK: Duration = Duration::from_secs(1);
/// Most time one tick reads frames for.
pub const TICK_BUDGET: Duration = Duration::from_millis(250);
/// Most frames one tick reads.
pub const MAX_FRAMES_PER_TICK: u64 = 4096;
/// Backfill progress is logged this often.
pub const PROGRESS_INTERVAL: Duration = Duration::from_secs(60);
/// The ledger is saved at most this often while it changes.
pub const SAVE_INTERVAL: Duration = Duration::from_secs(60);
/// Unknown frames and read failures are logged at most this often.
pub const WARN_INTERVAL: Duration = Duration::from_secs(600);
/// Version of the file and of how the ledger is computed: bump it with any
/// change to either, so a node never serves counts an older build saved.
pub const FORMAT: u32 = 1;
/// Largest file read (about 150 bytes per epoch row).
pub const MAX_FILE_BYTES: u64 = 16 << 20;

/// Operations counted over a span of frames.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub claims: u64,
    #[serde(with = "decimal")]
    pub claimed_subunits: u128,
    #[serde(with = "decimal")]
    pub fees_paid_subunits: u128,
    pub shielded_legacy_coins: u64,
    pub unknown_frames: u64,
}

impl Counts {
    fn add(&mut self, other: &Counts) {
        self.claims = self.claims.saturating_add(other.claims);
        self.claimed_subunits = self.claimed_subunits.saturating_add(other.claimed_subunits);
        self.fees_paid_subunits = self
            .fees_paid_subunits
            .saturating_add(other.fees_paid_subunits);
        self.shielded_legacy_coins = self
            .shielded_legacy_coins
            .saturating_add(other.shielded_legacy_coins);
        self.unknown_frames = self.unknown_frames.saturating_add(other.unknown_frames);
    }

    fn is_empty(&self) -> bool {
        *self == Counts::default()
    }
}

/// u128 amounts as decimal strings: JSON readers lose integers past 2^53.
mod decimal {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &u128, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        String::deserialize(d)?.parse().map_err(D::Error::custom)
    }
}

/// The frame a global commit decision says operation `tx_id` of
/// `application` committed in.
pub trait Decisions {
    fn committed_frame(&self, application: &[u8; 32], tx_id: &[u8; 32]) -> Result<Option<u64>>;
}

impl Decisions for quil_hypergraph::HypergraphCrdt {
    fn committed_frame(&self, application: &[u8; 32], tx_id: &[u8; 32]) -> Result<Option<u64>> {
        let location = quil_hypergraph::Location {
            app_address: GLOBAL,
            data_address: global_commit::decision_address(application, tx_id)?,
        };
        let Some(blob) = self.get_vertex_data_checked(&location)? else {
            return Ok(None);
        };
        Ok(match global_commit::decode_decision(&blob)? {
            Some(Decision::Committed { frame }) => Some(frame),
            _ => None,
        })
    }
}

/// Reads the drain headers of a `committee_handoff` payload; injected so
/// tests need no real seals.
pub type DrainHeaders = fn(&[u8]) -> Vec<FrameHeader>;

/// The drain headers a seal submission carries.
pub fn seal_drain_headers(payload: &[u8]) -> Vec<FrameHeader> {
    use quil_execution::global_intrinsic::handoff::SealSubmission;
    let Ok(sealed) = SealSubmission::from_canonical_bytes(payload) else {
        return Vec::new();
    };
    sealed
        .drain
        .iter()
        .filter_map(|bytes| FrameHeader::from_canonical_bytes(bytes).ok())
        .collect()
}

/// Whether GLOBAL routes `bundle` as QUIL reward mints: every request is
/// one (as the frame materializer routes it).
fn is_reward_mint_bundle(bundle: &MessageBundle) -> bool {
    !bundle.requests.is_empty()
        && bundle.requests.iter().all(|request| {
            let Some(Request::TokenOperation(token)) = &request.request else {
                return false;
            };
            let bytes = &token.canonical_bytes;
            bytes.get(..4) == Some(0x0513u32.to_be_bytes().as_slice())
                && bytes.get(4..12) == Some(b"QCT3MT\0\x02".as_slice())
                && quil_execution::token_intrinsic::wire::domain(bytes).ok() == Some(QUIL_TOKEN)
        })
}

/// The claims and fee of a reward-mint bundle, `None` if one cannot be
/// decoded.
fn reward_mints(bundle: &MessageBundle) -> Option<Counts> {
    use quil_lattice_ct::confidential::mint::Mint;
    let mut counts = Counts::default();
    for request in &bundle.requests {
        let Some(Request::TokenOperation(token)) = &request.request else {
            return None;
        };
        let bytes = &token.canonical_bytes;
        let network: [u8; 32] = bytes.get(12..44)?.try_into().ok()?;
        let mint = Mint::decode(bytes, &network, &QUIL_TOKEN).ok()?;
        let statement = &mint.statement;
        counts.claims = counts.claims.saturating_add(statement.claims.len() as u64);
        for claim in &statement.claims {
            counts.claimed_subunits = counts.claimed_subunits.saturating_add(claim.value);
        }
        counts.fees_paid_subunits = counts.fees_paid_subunits.saturating_add(statement.fee);
    }
    Some(counts)
}

/// One GLOBAL frame's operations. `outcomes` aligns to `frame.requests`;
/// `None` (outcomes past the grace) leaves the frame unknown if it carries
/// a reward mint, whose result only the outcome records. Relayed operations
/// count from their decision records either way.
pub fn frame_ops(
    frame: &GlobalFrame,
    outcomes: Option<&[RequestOutcome]>,
    decisions: &dyn Decisions,
    drains: DrainHeaders,
) -> Result<Counts> {
    let n = frame.header.as_ref().map_or(0, |h| h.frame_number);
    let mut counts = Counts::default();
    let mut unknown = false;
    let mut seen = HashSet::new();
    // Relayed counts gather apart from the mints the loop adds.
    let mut relayed = Counts::default();
    let mut relay = |filter: &[u8], header_frame: u64, spends: &[u8]| -> Result<()> {
        if spends.is_empty() || filter.get(..32) != Some(QUIL_TOKEN.as_slice()) {
            return Ok(());
        }
        // A relay that does not verify commits nothing.
        let Ok(frames) = global_commit::verify_relay(n, header_frame, spends) else {
            return Ok(());
        };
        for entry in frames.into_iter().flat_map(|(_, entries)| entries) {
            if !seen.insert(entry.tx_id) {
                continue;
            }
            if decisions.committed_frame(&QUIL_TOKEN, &entry.tx_id)? != Some(n) {
                continue;
            }
            if entry.kind != TYPE_LATTICE_MINT_CLAIM {
                relayed.fees_paid_subunits = relayed.fees_paid_subunits.saturating_add(entry.fee);
            }
            if entry.kind == TYPE_LATTICE_SHIELD {
                relayed.shielded_legacy_coins = relayed
                    .shielded_legacy_coins
                    .saturating_add(entry.consumptions.len() as u64);
            }
        }
        Ok(())
    };
    for (i, bundle) in frame.requests.iter().enumerate() {
        if is_reward_mint_bundle(bundle) {
            let status = outcomes.and_then(|o| o.get(i)).map(|o| &o.status);
            match status {
                Some(RequestStatus::Succeeded) => match reward_mints(bundle) {
                    Some(mints) => counts.add(&mints),
                    None => unknown = true,
                },
                Some(_) => {}
                None => unknown = true,
            }
            continue;
        }
        for request in &bundle.requests {
            match &request.request {
                Some(Request::Shard(header)) => {
                    relay(&header.address, header.frame_number, &header.spends)?
                }
                Some(Request::CommitteeHandoff(payload)) => {
                    for header in drains(payload) {
                        relay(&header.address, header.frame_number, &header.spends)?;
                    }
                }
                _ => {}
            }
        }
    }
    counts.add(&relayed);
    counts.unknown_frames = u64::from(unknown);
    Ok(counts)
}

/// The last stored frame read, to tie a saved ledger to its chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    pub frame: u64,
    pub timestamp: i64,
}

/// Token operations from `since_frame` through `through_frame`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ledger {
    /// The relay activation frame: 2.1's first frame on mainnet.
    pub activation_frame: u64,
    /// The first frame counted: the activation frame, or above it when the
    /// store held no older frame or request bodies.
    pub since_frame: u64,
    pub through_frame: Option<u64>,
    pub anchor: Option<Anchor>,
    pub epoch_frames: u64,
    pub totals: Counts,
    /// Epochs with operations or unknown frames, by epoch number.
    pub epochs: BTreeMap<u64, Counts>,
}

/// Where [`Ledger::advance`] reads frames, outcomes and decisions.
pub struct Reads<'a> {
    pub source: &'a dyn FrameSource,
    pub decisions: &'a dyn Decisions,
    pub drains: DrainHeaders,
}

/// What [`Ledger::advance`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Step {
    pub indexed: u64,
    /// Frames counted unknown: missing, without outcomes, or pruned.
    pub unknown: Vec<u64>,
    /// Frames skipped as pruned before they were read (also unknown).
    pub pruned: Option<(u64, u64)>,
    /// The frame the ledger waits for.
    pub waiting: Option<u64>,
    pub error: Option<String>,
}

impl Ledger {
    pub fn new(activation_frame: u64, since_frame: u64) -> Self {
        Self {
            activation_frame,
            since_frame: since_frame.max(activation_frame),
            through_frame: None,
            anchor: None,
            epoch_frames: quil_types::consensus::epoch_length_frames().max(1),
            totals: Counts::default(),
            epochs: BTreeMap::new(),
        }
    }

    pub fn next_frame(&self) -> u64 {
        self.through_frame
            .map_or(self.since_frame, |t| t.saturating_add(1))
    }

    /// Every frame since activation is counted exactly.
    pub fn complete(&self) -> bool {
        self.since_frame <= self.activation_frame
            && self.through_frame.is_some()
            && self.totals.unknown_frames == 0
    }

    fn record(&mut self, n: u64, counts: &Counts) {
        if !counts.is_empty() {
            self.epochs
                .entry(n / self.epoch_frames)
                .or_default()
                .add(counts);
            self.totals.add(counts);
        }
        self.through_frame = Some(n);
    }

    /// Frames `first..=last` were pruned before they were read.
    fn record_pruned(&mut self, first: u64, last: u64) {
        let mut n = first;
        while n <= last {
            let epoch = n / self.epoch_frames;
            let end = ((epoch + 1) * self.epoch_frames - 1).min(last);
            let lost = Counts {
                unknown_frames: end - n + 1,
                ..Counts::default()
            };
            self.epochs.entry(epoch).or_default().add(&lost);
            self.totals.add(&lost);
            n = end + 1;
        }
        self.through_frame = Some(last);
    }

    /// Count frames from the next one through `materialized`, until
    /// `deadline` or `max` frames. Frames below `floor` (the lowest frame
    /// stored with its request bodies) are counted unknown at once. A frame
    /// missing, or carrying requests without outcomes, waits until GLOBAL
    /// has materialized [`OUTCOME_GRACE`] frames past it.
    pub fn advance(
        &mut self,
        reads: &Reads,
        materialized: u64,
        floor: u64,
        max: u64,
        deadline: Instant,
    ) -> Step {
        let mut step = Step::default();
        let next = self.next_frame();
        if next < floor && next <= materialized {
            let last = (floor - 1).min(materialized);
            self.record_pruned(next, last);
            step.pruned = Some((next, last));
        }
        let past_grace = |n: u64| materialized >= n.saturating_add(OUTCOME_GRACE);
        while step.indexed < max && Instant::now() < deadline {
            let n = self.next_frame();
            if n > materialized {
                break;
            }
            let frame = match reads.source.frame(n) {
                Ok(frame) => {
                    frame.filter(|f| f.header.as_ref().is_some_and(|h| h.frame_number == n))
                }
                Err(e) => {
                    step.error = Some(e.to_string());
                    break;
                }
            };
            let Some(frame) = frame else {
                if !past_grace(n) {
                    step.waiting = Some(n);
                    break;
                }
                self.record(
                    n,
                    &Counts {
                        unknown_frames: 1,
                        ..Counts::default()
                    },
                );
                step.unknown.push(n);
                step.indexed += 1;
                continue;
            };
            let outcomes = if frame.requests.is_empty() {
                Vec::new()
            } else {
                reads.source.outcomes(n)
            };
            let complete = outcomes.len() >= frame.requests.len();
            if !complete && !past_grace(n) {
                step.waiting = Some(n);
                break;
            }
            let outcomes = complete.then_some(outcomes.as_slice());
            let counts = match frame_ops(&frame, outcomes, reads.decisions, reads.drains) {
                Ok(counts) => counts,
                Err(e) => {
                    step.error = Some(e.to_string());
                    break;
                }
            };
            if counts.unknown_frames > 0 {
                step.unknown.push(n);
            }
            self.record(n, &counts);
            if let Some(header) = frame.header.as_ref() {
                self.anchor = Some(Anchor {
                    frame: n,
                    timestamp: header.timestamp,
                });
            }
            step.indexed += 1;
        }
        step
    }

    /// Whether a loaded ledger is internally consistent.
    fn check(&self) -> std::result::Result<(), String> {
        if self.since_frame < self.activation_frame {
            return Err("counts start below the activation frame".into());
        }
        if self
            .through_frame
            .is_some_and(|t| t.saturating_add(1) < self.since_frame)
        {
            return Err("counts end below their start".into());
        }
        let top_epoch = self.through_frame.map(|t| t / self.epoch_frames.max(1));
        if self
            .epochs
            .keys()
            .next_back()
            .is_some_and(|e| top_epoch.is_none_or(|top| *e > top))
        {
            return Err("an epoch row past the last frame read".into());
        }
        let mut sum = Counts::default();
        self.epochs.values().for_each(|c| sum.add(c));
        if sum != self.totals {
            return Err("totals differ from the sum of the epoch rows".into());
        }
        Ok(())
    }
}

/// What the ledger was computed with: a file computed otherwise is ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Params {
    pub network: u8,
    pub epoch_frames: u64,
    pub activation_frame: u64,
}

#[derive(Deserialize)]
struct Format {
    format: u32,
}

#[derive(Serialize, Deserialize)]
struct Saved {
    format: u32,
    params: Params,
    ledger: Ledger,
}

/// What [`LedgerFile::load`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum Loaded {
    Absent,
    /// Saved with another format or parameters.
    Outdated(String),
    /// Unreadable, malformed, inconsistent, or not of this store's chain.
    Invalid(String),
    Ledger(Box<Ledger>),
}

/// Where the ledger is saved, and the network it is of.
#[derive(Clone, Debug)]
pub struct LedgerFile {
    pub path: PathBuf,
    pub network: u8,
}

impl LedgerFile {
    pub fn new(path: PathBuf, network: u8) -> Self {
        Self { path, network }
    }

    fn params(&self, activation_frame: u64) -> Params {
        Params {
            network: self.network,
            epoch_frames: quil_types::consensus::epoch_length_frames(),
            activation_frame,
        }
    }

    pub fn encode(&self, ledger: &Ledger) -> std::io::Result<Vec<u8>> {
        serde_json::to_vec(&Saved {
            format: FORMAT,
            params: self.params(ledger.activation_frame),
            ledger: ledger.clone(),
        })
        .map_err(std::io::Error::other)
    }

    /// Replace the file with `body`: written beside it, synced, renamed over it.
    pub fn write(&self, body: &[u8]) -> std::io::Result<()> {
        let pending = self.path.with_extension("pending");
        let mut file = std::fs::File::create(&pending)?;
        file.write_all(body)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&pending, &self.path)?;
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    }

    /// The saved ledger, or why there is none. Its last frame read must be
    /// stored with the same timestamp, unless the store no longer holds
    /// frames that old (`earliest`).
    pub fn load(
        &self,
        source: &dyn FrameSource,
        activation_frame: u64,
        earliest: Option<u64>,
    ) -> Loaded {
        let len = match std::fs::metadata(&self.path) {
            Ok(meta) => meta.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Loaded::Absent,
            Err(e) => return Loaded::Invalid(format!("cannot read it: {e}")),
        };
        if len > MAX_FILE_BYTES {
            return Loaded::Invalid(format!("{len} bytes, more than the {MAX_FILE_BYTES} read"));
        }
        let body = match std::fs::read(&self.path) {
            Ok(body) => body,
            Err(e) => return Loaded::Invalid(format!("cannot read it: {e}")),
        };
        match serde_json::from_slice::<Format>(&body) {
            Ok(f) if f.format != FORMAT => {
                return Loaded::Outdated(format!("format {}, this build reads {FORMAT}", f.format))
            }
            Ok(_) => {}
            Err(e) => return Loaded::Invalid(format!("malformed: {e}")),
        }
        let saved: Saved = match serde_json::from_slice(&body) {
            Ok(saved) => saved,
            Err(e) => return Loaded::Invalid(format!("malformed: {e}")),
        };
        let current = self.params(activation_frame);
        if saved.params != current
            || saved.ledger.activation_frame != activation_frame
            || saved.ledger.epoch_frames != current.epoch_frames
        {
            return Loaded::Outdated(format!(
                "computed with {:?}, this node computes {current:?}",
                saved.params
            ));
        }
        if let Err(reason) = saved.ledger.check() {
            return Loaded::Invalid(reason);
        }
        if let Some(anchor) = saved.ledger.anchor {
            let pruned = earliest.is_some_and(|e| anchor.frame < e);
            if !pruned {
                let stored = match source.frame(anchor.frame) {
                    Ok(frame) => frame.and_then(|f| f.header).map(|h| h.timestamp),
                    Err(e) => return Loaded::Invalid(format!("cannot read its last frame: {e}")),
                };
                if stored != Some(anchor.timestamp) {
                    return Loaded::Invalid(format!(
                        "its last frame {} is not stored with timestamp {} (another chain or store)",
                        anchor.frame, anchor.timestamp
                    ));
                }
            }
        }
        Loaded::Ledger(Box::new(saved.ledger))
    }
}

// ---------------------------------------------------------------------------
// Ledger task
// ---------------------------------------------------------------------------

/// The lowest frame stored with its request bodies, and the earliest
/// stored frame; `None` while the store holds no GLOBAL frame.
fn floor(state: &crate::ExplorerState) -> Result<Option<(u64, u64)>> {
    let earliest = match state.clock_store.get_earliest_global_clock_frame() {
        Ok(frame) => frame.header.map(|h| h.frame_number),
        Err(QuilError::NotFound(_)) => None,
        Err(e) => return Err(e),
    };
    let retained = state.requests_retained_from.as_ref().and_then(|f| f());
    Ok(earliest.map(|e| (retained.map_or(e, |r| r.max(e)), e)))
}

fn materialized_frame(state: &crate::ExplorerState) -> Option<u64> {
    quil_execution::global_intrinsic::handoff::CommittedView::capture(&state.crdt)
        .ok()
        .map(|view| view.frame())
}

struct Backfill {
    started: Instant,
    from: u64,
    last_progress: Instant,
}

/// The task's state, moved to a blocking worker for each tick.
#[derive(Default)]
struct Worker {
    /// The file was read (on the first tick, and after a failed tick).
    restored: bool,
    ledger: Option<Ledger>,
    backfill: Option<Backfill>,
    unsaved: bool,
    saved_at: Option<Instant>,
    save_failing: Option<String>,
    failing: Option<(String, Instant)>,
    unknown: Vec<u64>,
    unknown_logged: Option<Instant>,
}

impl Worker {
    fn tick(&mut self, state: &crate::ExplorerState, file: Option<&LedgerFile>, now: Instant) {
        if !self.restored {
            self.restored = true;
            self.ledger = file.and_then(|file| restore(state, file));
            if let Some(ledger) = self.ledger.as_ref() {
                *state.token_ops.write() = Some(Arc::new(ledger.clone()));
            }
        }
        let Some(materialized) = materialized_frame(state) else {
            return;
        };
        let (floor, earliest) = match floor(state) {
            Ok(Some(floor)) => floor,
            Ok(None) => return,
            Err(e) => return self.fail(e.to_string(), now),
        };
        let activation = global_commit::relay_activation_frame();
        let ledger = self.ledger.get_or_insert_with(|| {
            let ledger = Ledger::new(activation, floor);
            tracing::info!(
                activation_frame = activation,
                since_frame = ledger.since_frame,
                earliest_stored = earliest,
                bodies_from = floor,
                complete_possible = ledger.since_frame <= activation,
                "explorer token-ops ledger starts empty: counts reward claims, fees and shields \
                 from stored GLOBAL frames; frames below since_frame are not stored here",
            );
            ledger
        });
        if self.backfill.is_none() && materialized > ledger.next_frame() + OUTCOME_GRACE {
            tracing::info!(
                from = ledger.next_frame(),
                to = materialized,
                frames = materialized + 1 - ledger.next_frame(),
                "explorer token-ops backfill started",
            );
            self.backfill = Some(Backfill {
                started: now,
                from: ledger.next_frame(),
                last_progress: now,
            });
        }
        let reads = Reads {
            source: &StoreSource(state.clock_store.as_ref()),
            decisions: state.crdt.as_ref(),
            drains: seal_drain_headers,
        };
        let step = ledger.advance(
            &reads,
            materialized,
            floor,
            MAX_FRAMES_PER_TICK,
            now + TICK_BUDGET,
        );
        if let Some((first, last)) = step.pruned {
            tracing::warn!(
                first,
                last,
                frames = last - first + 1,
                "explorer token-ops: frames pruned before they were read are counted unknown; \
                 the totals are then partial (the ledger was off longer than request bodies are kept)",
            );
        }
        if step.indexed > 0 || step.pruned.is_some() {
            self.unsaved = true;
            *state.token_ops.write() = Some(Arc::new(ledger.clone()));
        }
        let through = ledger.through_frame;
        let (totals, complete) = (ledger.totals, ledger.complete());
        self.unknown.extend(step.unknown.iter().copied());
        match step.error {
            Some(e) => self.fail(e, now),
            None => {
                if let Some((error, _)) = self.failing.take() {
                    tracing::info!(previous_error = %error, "explorer token-ops reads recovered");
                }
            }
        }
        self.log_unknown(now);
        if let Some(backfill) = self.backfill.as_mut() {
            let behind = materialized.saturating_sub(through.unwrap_or(0));
            if behind <= OUTCOME_GRACE {
                tracing::info!(
                    from = backfill.from,
                    through = ?through,
                    elapsed_s = backfill.started.elapsed().as_secs(),
                    claims = totals.claims,
                    claimed_subunits = %totals.claimed_subunits,
                    fees_paid_subunits = %totals.fees_paid_subunits,
                    shielded_legacy_coins = totals.shielded_legacy_coins,
                    unknown_frames = totals.unknown_frames,
                    complete,
                    "explorer token-ops backfill done; the ledger now follows each frame",
                );
                self.backfill = None;
            } else if now.saturating_duration_since(backfill.last_progress) >= PROGRESS_INTERVAL {
                backfill.last_progress = now;
                tracing::info!(
                    through = ?through,
                    remaining = behind,
                    elapsed_s = backfill.started.elapsed().as_secs(),
                    unknown_frames = totals.unknown_frames,
                    "explorer token-ops backfill progress",
                );
            }
        }
        if let Some(file) = file {
            let due = self
                .saved_at
                .is_none_or(|at| now.saturating_duration_since(at) >= SAVE_INTERVAL);
            if self.unsaved && due {
                self.saved_at = Some(now);
                self.save(file);
            }
        }
    }

    fn fail(&mut self, error: String, now: Instant) {
        let repeat = self
            .failing
            .as_ref()
            .is_none_or(|(_, at)| now.saturating_duration_since(*at) >= WARN_INTERVAL);
        if repeat {
            tracing::warn!(
                %error,
                "explorer token-ops cannot read the store; retried every second, token_ops stays \
                 at its last frame",
            );
            self.failing = Some((error, now));
        }
    }

    fn log_unknown(&mut self, now: Instant) {
        let due = self
            .unknown_logged
            .is_none_or(|at| now.saturating_duration_since(at) >= WARN_INTERVAL);
        if self.unknown.is_empty() || !due {
            return;
        }
        tracing::warn!(
            frames = self.unknown.len(),
            first = self.unknown.first().copied(),
            last = self.unknown.last().copied(),
            "explorer token-ops: frames missing, or carrying a reward mint without outcomes, \
             past the grace are counted unknown; token_ops is then partial",
        );
        self.unknown.clear();
        self.unknown_logged = Some(now);
    }

    fn save(&mut self, file: &LedgerFile) {
        let Some(ledger) = self.ledger.as_ref() else {
            return;
        };
        match file.encode(ledger).and_then(|body| file.write(&body)) {
            Ok(()) => {
                self.unsaved = false;
                if let Some(error) = self.save_failing.take() {
                    tracing::info!(previous_error = %error, "explorer token-ops file saved again");
                }
            }
            Err(e) => {
                if self.save_failing.is_none() {
                    tracing::warn!(
                        error = %e,
                        "explorer token-ops file not saved; retried each minute; a restart \
                         recounts from stored frames",
                    );
                }
                self.save_failing = Some(e.to_string());
            }
        }
    }
}

fn restore(state: &crate::ExplorerState, file: &LedgerFile) -> Option<Ledger> {
    let earliest = floor(state).ok().flatten().map(|(_, earliest)| earliest);
    let activation = global_commit::relay_activation_frame();
    match file.load(
        &StoreSource(state.clock_store.as_ref()),
        activation,
        earliest,
    ) {
        Loaded::Ledger(ledger) => {
            tracing::info!(
                since_frame = ledger.since_frame,
                through = ?ledger.through_frame,
                epochs = ledger.epochs.len(),
                unknown_frames = ledger.totals.unknown_frames,
                "explorer token-ops ledger restored from its file; counting resumes after its last frame",
            );
            Some(*ledger)
        }
        Loaded::Absent => None,
        Loaded::Outdated(reason) => {
            tracing::info!(
                %reason,
                "explorer token-ops file was saved by a build that counts otherwise: ignored; \
                 the ledger is rebuilt from stored GLOBAL frames",
            );
            None
        }
        Loaded::Invalid(reason) => {
            tracing::warn!(
                %reason,
                "explorer token-ops file ignored; the ledger is rebuilt from stored GLOBAL \
                 frames and the file replaced",
            );
            None
        }
    }
}

/// Keep the ledger `/token/supply` serves: restore it from its file on the
/// first tick, then count frames every [`TICK`] on a blocking worker, saving it as it
/// changes and at shutdown. Returns once `shutdown` resolves.
pub async fn run<E>(
    state: crate::ExplorerState,
    shutdown: impl std::future::Future<Output = ()>,
) -> std::result::Result<(), E> {
    let file = state.token_ops_file.clone();
    let mut worker: Option<Worker> = None;
    let mut shutdown = std::pin::pin!(shutdown);
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = ticker.tick() => {}
        }
        // A failed tick loses its worker: the next one restores the file.
        let mut working = worker.take().unwrap_or_default();
        let (st, file) = (state.clone(), file.clone());
        match tokio::task::spawn_blocking(move || {
            working.tick(&st, file.as_ref(), Instant::now());
            working
        })
        .await
        {
            Ok(working) => worker = Some(working),
            Err(e) => {
                tracing::warn!(error = %e, "explorer token-ops tick failed; the next tick restores the file")
            }
        }
    }
    if let (Some(file), Some(mut working)) = (file, worker) {
        if working.unsaved {
            let saved = tokio::task::spawn_blocking(move || working.save(&file)).await;
            if let Err(e) = saved {
                tracing::warn!(error = %e, "explorer token-ops save at shutdown failed");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
