//! A seat's leaves, kept while its encode waits on their sectors.
//!
//! What the certificate gate reads ([`super::persistent::sectors_certified`])
//! is each leaf's id and node count, fixed by the snapshot's roots. Kept from
//! the capture the gate refused, they let each retry ask the gate alone: a
//! source this node does not hold is synced again only once every sector is
//! certified, not once a minute while they wait.
//!
//! One entry per waiting seat and epoch, a few dozen bytes per leaf. It is
//! dropped once the gate opens, at the renewal's grace frame, when the
//! snapshot is given up and when its epoch begins.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use quil_execution::global_intrinsic::storage_snapshot::Source;
use quil_hypergraph::HypergraphCrdt;
use quil_types::error::Result;

use super::Captured;

/// The leaves of a seat's snapshot, as its certificate gate reads them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SeatLeaves {
    pub(super) filter: Vec<u8>,
    pub(super) epoch: u64,
    /// Each leaf's id and exact node count.
    pub(super) leaves: Vec<(Vec<u8>, u64)>,
}

impl SeatLeaves {
    pub(super) fn of(captured: &Captured) -> Result<Self> {
        let leaves = captured
            .prefixes
            .iter()
            .map(|prefix| {
                let leaf =
                    quil_execution::global_intrinsic::leaf_id_bytes(&captured.filter, prefix);
                Ok((leaf, captured.node_count(prefix)?))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            filter: captured.filter.clone(),
            epoch: captured.epoch,
            leaves,
        })
    }
}

/// What fixes a snapshot's leaves: the shard's bits, and each source's
/// filter, bits and roots. A shard split or merged since has others.
#[derive(Debug, PartialEq, Eq)]
struct Origin {
    bits: Vec<bool>,
    sources: Vec<SourceOrigin>,
}

#[derive(Debug, PartialEq, Eq)]
struct SourceOrigin {
    filter: Vec<u8>,
    bits: Vec<bool>,
    roots: [[u8; 32]; 4],
}

impl Origin {
    fn of(crdt: &HypergraphCrdt, filter: &[u8], sources: &[Source]) -> Option<Self> {
        Some(Self {
            bits: crdt.canonical_bits_for_filter(filter)?,
            sources: sources
                .iter()
                .map(|source| {
                    Some(SourceOrigin {
                        filter: source.filter.clone(),
                        bits: crdt.canonical_bits_for_filter(&source.filter)?,
                        roots: source.snapshot.roots,
                    })
                })
                .collect::<Option<_>>()?,
        })
    }
}

/// The waiting seats' leaves, by member, shard and epoch.
type Kept = HashMap<(Vec<u8>, Vec<u8>, u64), (Origin, SeatLeaves)>;

fn seats() -> MutexGuard<'static, Kept> {
    static SEATS: OnceLock<Mutex<Kept>> = OnceLock::new();
    SEATS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Keep `leaves`, captured from `sources` for `member`, whose gate refused
/// them. Nothing is kept for a seat that no longer waits: what ends its wait
/// is noted before its entry is dropped, so looking under the lock misses
/// none.
pub(super) fn keep(crdt: &HypergraphCrdt, member: &[u8], sources: &[Source], leaves: SeatLeaves) {
    let Some(origin) = Origin::of(crdt, &leaves.filter, sources) else {
        return;
    };
    let mut seats = seats();
    let begun = super::global_frame()
        .is_some_and(|frame| quil_types::consensus::epoch_for_frame(frame) >= leaves.epoch);
    if begun
        || super::grace_passed(member, leaves.epoch)
        || super::snapshot_given_up(member, &leaves.filter, leaves.epoch)
    {
        return;
    }
    let key = (member.to_vec(), leaves.filter.clone(), leaves.epoch);
    seats.insert(key, (origin, leaves));
}

/// The leaves kept of `member`'s snapshot of `filter` for `epoch`, if they
/// were captured from these `sources`.
pub(super) fn kept(
    crdt: &HypergraphCrdt,
    member: &[u8],
    filter: &[u8],
    epoch: u64,
    sources: &[Source],
) -> Option<SeatLeaves> {
    let now = Origin::of(crdt, filter, sources)?;
    seats()
        .get(&(member.to_vec(), filter.to_vec(), epoch))
        .filter(|(origin, _)| *origin == now)
        .map(|(_, leaves)| leaves.clone())
}

/// Drop what is kept of `member`'s snapshot of `filter` for `epoch`.
pub(super) fn forget(member: &[u8], filter: &[u8], epoch: u64) {
    seats().remove(&(member.to_vec(), filter.to_vec(), epoch));
}

/// Drop what is kept of `member`'s snapshots for `epoch` and earlier.
pub(super) fn forget_member(member: &[u8], epoch: u64) {
    seats().retain(|(of, _, e), _| of != member || *e > epoch);
}

/// Drop what is kept for epochs up to `epoch`, which began.
pub(super) fn epoch_began(epoch: u64) {
    seats().retain(|(_, _, e), _| *e > epoch);
}
