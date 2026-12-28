//! The shard headers a GLOBAL leader leaves out of the frame it proposes,
//! and why.
//!
//! A leader carries one header per shard, the newest verified. An older one
//! it replaces is executed by no archive: header `N` relays the spends of
//! the eight frames below it only, and a header not executed credits no
//! reward. The frame shows which headers rode, never which its leader held.
//! Logging only: nothing here chooses what rides.
//!
//! Headers refused on arrival are counted on the proposal line instead
//! ([`crate::proposal_pool`]), and messages that age out of the mempool on
//! its own line. Fee vote fence evidence is no shard frame to carry and is
//! not counted.

use crate::message_collector::{extract_shard_frame_keys, RETENTION_WINDOW};
use quil_execution::global_intrinsic::frame_header::anchor_window;
use std::collections::{BTreeMap, HashSet};

/// Headers a line names.
const EXAMPLES: usize = 8;

/// Headers [`Replaced`] remembers per reason.
const REPLACED_KEPT: usize = 4096;

/// A shard's address and one of its frame numbers.
pub(crate) type HeaderKey = (Vec<u8>, u64);

/// Why a header is left out: replaced by a newer one, or passed over by a
/// rule of the proposal. One that aged out of the mempool has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Reason {
    /// The mempool dropped it for a newer verified one of its shard.
    ReplacedHeld,
    /// It arrived below a newer verified one, and was not held.
    ArrivedLate,
    /// Held beside a newer verified one, which was selected.
    NewerSelected,
    /// Behind as many unverified ones as a leader checks per shard.
    Unchecked,
    /// Set aside by an earlier proposal that overran its budget.
    SetAside,
    /// Filed above the proposal's rank.
    AboveRank,
    /// Anchored behind the frame's window, or where no later frame admits it.
    AnchorOut,
    /// Anchored ahead of the frame's window.
    AnchorAhead,
    /// It reads application state, and this archive has not published the
    /// parent frame ([`crate::reader_rule`]).
    ParentNotOwned,
    /// Past the bytes or items a proposal copies.
    ProposalBudget,
    /// Its bundle is not in its canonical encoding.
    NonCanonical,
    /// This node cannot judge it now.
    NotJudgeable,
    /// It failed verification.
    Invalid,
    /// This archive lacks a body its frames need.
    NoBodies,
    /// Archives still verify the proofs its frames carry.
    Settling,
    /// Past the application frames a proposal makes archives materialize.
    AppFrameBudget,
    /// Trimmed to fit one frame's write budget or its leader's time.
    WriteOrTimeBudget,
    /// Past the bundles or requests a block carries.
    BlockLimit,
}

impl Reason {
    fn text(self) -> &'static str {
        match self {
            Self::ReplacedHeld => "replaced in the mempool by a newer one",
            Self::ArrivedLate => "arrived after a newer one",
            Self::NewerSelected => "newer one selected",
            Self::Unchecked => "behind unverified ones",
            Self::SetAside => "set aside",
            Self::AboveRank => "above the proposal's rank",
            Self::AnchorOut => "anchor out of window",
            Self::AnchorAhead => "anchor ahead",
            Self::ParentNotOwned => "parent not published here",
            Self::ProposalBudget => "proposal budget",
            Self::NonCanonical => "not canonical",
            Self::NotJudgeable => "not verifiable now",
            Self::Invalid => "invalid",
            Self::NoBodies => "bodies not held",
            Self::Settling => "proofs settling",
            Self::AppFrameBudget => "application frame budget",
            Self::WriteOrTimeBudget => "write or time budget",
            Self::BlockLimit => "block limit",
        }
    }

    /// A newer header stands in for it. Another copy of the same header left
    /// out for any other reason says more.
    fn replaced(self) -> bool {
        matches!(
            self,
            Self::ReplacedHeld | Self::ArrivedLate | Self::NewerSelected
        )
    }
}

/// The headers left out of one proposal, each once whatever its copies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LeftOut(BTreeMap<HeaderKey, Reason>);

impl LeftOut {
    pub fn note(&mut self, header: HeaderKey, reason: Reason) {
        let kept = self.0.entry(header).or_insert(reason);
        if kept.replaced() && !reason.replaced() {
            *kept = reason;
        }
    }

    /// [`Self::note`] for each header the bundle `raw` carries.
    pub fn note_bundle(&mut self, raw: &[u8], reason: Reason) {
        for header in extract_shard_frame_keys(raw) {
            self.note(header, reason);
        }
    }

    pub fn merge(&mut self, other: Self) {
        for (header, reason) in other.0 {
            self.note(header, reason);
        }
    }

    /// Forget the headers `messages` carry.
    pub fn carry(&mut self, messages: &[Vec<u8>]) {
        if self.0.is_empty() {
            return;
        }
        for header in messages
            .iter()
            .flat_map(|raw| extract_shard_frame_keys(raw))
        {
            self.0.remove(&header);
        }
    }

    /// Forget the headers `carried` reports an earlier frame carried.
    pub fn forget(&mut self, carried: impl Fn(&HeaderKey) -> bool) {
        self.0.retain(|header, _| !carried(header));
    }

    #[cfg(test)]
    pub fn reasons(&self) -> Vec<(u8, u64, Reason)> {
        let first = |((address, frame), reason): (&HeaderKey, &Reason)| {
            (address.first().copied().unwrap_or(0), *frame, *reason)
        };
        self.0.iter().map(first).collect()
    }

    /// One line for GLOBAL frame `frame`, proposed at `rank`; none when it
    /// left nothing out. The examples take the reasons in turn.
    pub fn log(&self, frame: u64, rank: u64) {
        if self.0.is_empty() {
            return;
        }
        let mut by_reason: BTreeMap<Reason, Vec<&HeaderKey>> = BTreeMap::new();
        for (header, reason) in &self.0 {
            by_reason.entry(*reason).or_default().push(header);
        }
        let counts: Vec<String> = by_reason
            .iter()
            .map(|(reason, headers)| format!("{}× {}", headers.len(), reason.text()))
            .collect();
        let most = by_reason.values().map(Vec::len).max().unwrap_or(0);
        let examples: Vec<String> = (0..most.min(EXAMPLES))
            .flat_map(|nth| {
                by_reason
                    .iter()
                    .map(move |(r, headers)| (r, headers.get(nth)))
            })
            .filter_map(|(reason, header)| {
                let (address, number) = header?;
                Some(format!(
                    "{}@{number} ({})",
                    hex::encode(address),
                    reason.text()
                ))
            })
            .take(EXAMPLES)
            .collect();
        tracing::info!(
            frame,
            rank,
            left_out = self.0.len(),
            by_reason = %counts.join(" | "),
            examples = %examples.join(", "),
            scope = "this node",
            check = "a header replaced, late or passed over for a newer one is covered only within 8 frames below its shard's next carried one; the others stay pending unless invalid, not canonical or out of window",
            "shard headers left out of this GLOBAL proposal",
        );
    }
}

/// The headers a mempool dropped for a newer verified one of their shard, by
/// reason and anchor, until no later frame could carry them. Each reason has
/// its own [`REPLACED_KEPT`]: any active prover can send late headers, which
/// are noted unverified and must push out none that was held.
#[derive(Debug, Default)]
pub(crate) struct Replaced(BTreeMap<Reason, BTreeMap<(u64, HeaderKey), Option<u64>>>);

impl Replaced {
    /// Note `header`, while `next` is the next GLOBAL frame to finalize, 0 if
    /// unknown. None is kept anchored past `next`'s window plus
    /// [`RETENTION_WINDOW`], as none is held there
    /// ([`crate::message_collector::bundle_shard_frames_ahead`]). Past the cap
    /// the oldest anchors go first; while `next` is unknown the newest do, as
    /// nothing else tells one far ahead.
    pub fn note(&mut self, next: u64, anchor: u64, header: HeaderKey, reason: Reason) {
        let noted = self.0.entry(reason).or_default();
        noted.entry((anchor, header)).or_insert(None);
        if next > 0 {
            let last = anchor_window(next).1.saturating_add(RETENTION_WINDOW);
            while noted.last_key_value().is_some_and(|(k, _)| k.0 > last) {
                noted.pop_last();
            }
        }
        while noted.len() > REPLACED_KEPT {
            if next > 0 {
                noted.pop_first();
            } else {
                noted.pop_last();
            }
        }
    }

    /// Those GLOBAL frame `frame` could have carried by their anchor, each
    /// for one frame only, however often this node proposes it. Drops those
    /// anchored behind the frame's window.
    pub fn of_frame(&mut self, frame: u64) -> LeftOut {
        let (oldest, _) = anchor_window(frame);
        let mut left_out = LeftOut::default();
        for (reason, noted) in &mut self.0 {
            noted.retain(|(anchor, _), _| *anchor == 0 || *anchor >= oldest);
            for ((anchor, header), reported) in noted {
                if crate::message_collector::anchor_in_lockstep(*anchor, frame)
                    && *reported.get_or_insert(frame) == frame
                {
                    left_out.note(header.clone(), *reason);
                }
            }
        }
        left_out
    }
}

/// The headers the executed ancestors in `consumed` carried.
pub(crate) fn headers_of(consumed: &[Vec<u8>]) -> HashSet<HeaderKey> {
    consumed
        .iter()
        .flat_map(|raw| extract_shard_frame_keys(raw))
        .collect()
}
