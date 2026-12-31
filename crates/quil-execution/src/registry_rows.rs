//! The vertex rows a prover registry was built from, so that a change to some
//! of them updates only the records they feed. Publication used to rescan
//! every registry row after each GLOBAL frame: 3 s per frame on one archive,
//! three times per frame while it caught up, for frames that wrote a handful.
//!
//! The update reproduces a refresh exactly: the same rows in address order,
//! the same two passes, the same charges. Where it cannot (the registry came
//! from the legacy tree, a cache was edited directly, no rows would remain),
//! it declines and the caller refreshes.
use super::*;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Key length of every paged registry row: the shard's domain then the address.
const VK_LEN: usize = 64;

type LeafRootKey = (Vec<u8>, Vec<u8>, u64);
type SeatKey = (Vec<u8>, Vec<u8>);
type SeatSlots = Vec<quil_types::consensus::StorageSeatSlot>;
type SnapshotKey = (Vec<u8>, u8);

/// An absent ring is an unassigned allocation, not decoded ring zero.
#[derive(Clone, Copy)]
pub(super) enum CommittedRing {
    Unassigned,
    Assigned(u8),
    Invalid,
}

/// Only archive registries retain committee inputs. The ordinary row already
/// holds the prover, allocation and decoded seat. Allocation ring keys and
/// releases are the only fields the ordinary registry does not keep.
#[derive(Clone)]
enum CommitteeRow {
    Prover,
    Seat,
    Allocation(
        Option<crate::global_intrinsic::prover_rings::RingKey>,
        Option<crate::global_intrinsic::prover_release::Release>,
    ),
}

/// What one `adds` row contributes to each pass of a refresh.
#[derive(Clone)]
pub(super) struct DecodedRow {
    first: FirstPass,
    /// Assignment and validity of the activated policy's committed fields.
    committed_ring: CommittedRing,
    /// Rows typed as allocations: the owner and allocation, `None` when the
    /// row does not decode. Counted in the second pass either way.
    allocation: Option<Option<(Vec<u8>, ProverAllocationInfo)>>,
}

#[derive(Clone)]
enum FirstPass {
    /// Undecodable rows and allocations: no first-pass effect.
    Nothing,
    Unknown,
    /// A retired prover has no row of its own; its key names the row
    /// synthesized for its allocations.
    Prover {
        info: Option<ProverInfo>,
        retired_key: Vec<u8>,
    },
    Reward,
    LeafRoot {
        records: Vec<(LeafRootKey, LeafRootRecord)>,
    },
    /// A storage seat (`None`: it does not decode).
    Seat(Option<(SeatKey, SeatSlots)>),
    /// A storage snapshot record (`None`: it does not decode).
    Snapshot(Option<(SnapshotKey, quil_types::consensus::StorageSnapshotRoots)>),
}

/// Decode one `adds` row as both passes of `decode_vertices` read it.
fn decode_row(vk: &[u8], data: &[u8], committee: Option<&mut Option<CommitteeRow>>) -> DecodedRow {
    let root = match deserialize_go_tree(data) {
        Ok(Some(root)) => root,
        _ => {
            return DecodedRow {
                first: FirstPass::Nothing,
                allocation: None,
                committed_ring: CommittedRing::Invalid,
            }
        }
    };
    let Some(type_hash) = root.find_leaf_value(&[0xFFu8; 32]) else {
        return DecodedRow {
            first: FirstPass::Unknown,
            allocation: None,
            committed_ring: CommittedRing::Invalid,
        };
    };
    let first = match class_for_type_hash(&type_hash) {
        Some("prover:Prover") => match decode_prover(vk, &root) {
            Some(info) => FirstPass::Prover {
                info: Some(info),
                retired_key: Vec::new(),
            },
            None => FirstPass::Prover {
                info: None,
                retired_key: read_bytes(&root, "prover:Prover", "PublicKey"),
            },
        },
        Some("reward:ProverReward") => FirstPass::Reward,
        Some("leafroot:LeafRootRegistration") => FirstPass::LeafRoot {
            records: decode_leaf_root(&root),
        },
        Some("storage:StorageSeat") => FirstPass::Seat(decode_seat(&root)),
        Some("storage:StorageSnapshot") => FirstPass::Snapshot(decode_snapshot(&root)),
        Some("allocation:ProverAllocation") => FirstPass::Nothing,
        _ => FirstPass::Unknown,
    };
    let allocation = (type_hash == TYPE_HASH_ALLOCATION).then(|| decode_allocation(vk, &root));
    let field = |name| {
        field_key("allocation:ProverAllocation", name).and_then(|key| root.find_leaf_value(&key))
    };
    let committed_ring = if allocation.as_ref().is_some_and(|decoded| decoded.is_some()) {
        let key = (field("RingEpoch"), field("RingSeniority"));
        let valid_key = matches!(&key, (Some(epoch), Some(seniority))
            if epoch.len() == 8 && seniority.len() == 8);
        match field("Ring") {
            None if valid_key || matches!(key, (None, None)) => CommittedRing::Unassigned,
            Some(ring) if ring.len() == 1 && valid_key => CommittedRing::Assigned(ring[0]),
            _ => CommittedRing::Invalid,
        }
    } else {
        CommittedRing::Invalid
    };
    if let Some(entry) = committee {
        *entry = match (&first, &allocation) {
            (FirstPass::Prover { info: Some(_), .. }, _) => Some(CommitteeRow::Prover),
            (FirstPass::Seat(Some(_)), _) => Some(CommitteeRow::Seat),
            (_, Some(Some(_))) => Some(CommitteeRow::Allocation(
                decode_ring_key(&root),
                crate::global_intrinsic::prover_release::Release::from_bytes(&read_bytes(
                    &root,
                    "allocation:ProverAllocation",
                    "Release",
                )),
            )),
            _ => None,
        };
    }
    DecodedRow {
        first,
        allocation,
        committed_ring,
    }
}

fn append_committee_row(
    scan: &mut CommittedProverScan,
    row: &DecodedRow,
    kind: &CommitteeRow,
) -> Result<(), &'static str> {
    const MISMATCH: &str = "an indexed row does not match its record";
    match kind {
        CommitteeRow::Prover => {
            let FirstPass::Prover {
                info: Some(info), ..
            } = &row.first
            else {
                return Err(MISMATCH);
            };
            scan.seniority.insert(info.address.clone(), info.seniority);
            scan.addr_to_pubkey
                .insert(info.address.clone(), info.public_key.clone());
        }
        CommitteeRow::Allocation(ring, release) => {
            let Some(Some(allocation)) = &row.allocation else {
                return Err(MISMATCH);
            };
            scan.allocations.push(allocation.clone());
            scan.ring_keys.push(*ring);
            scan.releases.push(*release);
        }
        CommitteeRow::Seat => {
            let FirstPass::Seat(Some((key, slots))) = &row.first else {
                return Err(MISMATCH);
            };
            let epochs = crate::global_intrinsic::storage_seat::sealed_epochs(
                slots
                    .iter()
                    .map(|s| (s.epoch, s.sealed_at, !s.leaves.is_empty())),
            );
            // The full scan visits versioned seats before legacy seats.
            // Preserve its winner if two records name the same seat.
            if scan.seats.insert(key.clone(), epochs).is_some() {
                return Err("two seats name one prover and shard");
            }
        }
    }
    Ok(())
}

fn vertex_key(address: &[u8; 32]) -> Vec<u8> {
    let mut key = quil_store::encoding::prover_registry_shard().l2.to_vec();
    key.extend_from_slice(address);
    key
}

/// One `adds` row. Most of the shard's rows feed no record and only count, so
/// a row takes the space of a [`DecodedRow`] only when it has one to hold.
#[derive(Clone)]
struct AddedRow {
    value_len: usize,
    decoded: HeldDecoded,
}

/// A [`DecodedRow`]: by name for the rows that carry nothing, boxed otherwise.
#[derive(Clone)]
enum HeldDecoded {
    Nothing,
    Unknown,
    Reward,
    Boxed(Box<DecodedRow>),
}

impl DecodedRow {
    const fn plain(first: FirstPass) -> Self {
        Self {
            first,
            committed_ring: CommittedRing::Invalid,
            allocation: None,
        }
    }
}

static NOTHING_ROW: DecodedRow = DecodedRow::plain(FirstPass::Nothing);
static UNKNOWN_ROW: DecodedRow = DecodedRow::plain(FirstPass::Unknown);
static REWARD_ROW: DecodedRow = DecodedRow::plain(FirstPass::Reward);

impl AddedRow {
    fn new(value_len: usize, decoded: DecodedRow) -> Self {
        // Without an allocation the committed ring is always `Invalid`.
        let decoded = match (&decoded.first, &decoded.allocation) {
            (FirstPass::Nothing, None) => HeldDecoded::Nothing,
            (FirstPass::Unknown, None) => HeldDecoded::Unknown,
            (FirstPass::Reward, None) => HeldDecoded::Reward,
            _ => HeldDecoded::Boxed(Box::new(decoded)),
        };
        Self { value_len, decoded }
    }

    fn decoded(&self) -> &DecodedRow {
        match &self.decoded {
            HeldDecoded::Nothing => &NOTHING_ROW,
            HeldDecoded::Unknown => &UNKNOWN_ROW,
            HeldDecoded::Reward => &REWARD_ROW,
            HeldDecoded::Boxed(decoded) => decoded,
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct RegistryRows {
    committee: Option<BTreeMap<[u8; 32], CommitteeRow>>,
    adds: BTreeMap<[u8; 32], AddedRow>,
    /// `removes` rows: their value lengths. They hide the `adds` row there.
    removes: BTreeMap<[u8; 32], usize>,
    /// Key + value and value sizes of every row read, with multiplicity.
    row_sizes: BTreeMap<usize, usize>,
    value_sizes: BTreeMap<usize, usize>,
    /// Effective allocation rows by owner. A refresh appends each owner's
    /// allocations in address order.
    owned: HashMap<Vec<u8>, BTreeSet<[u8; 32]>>,
    /// Effective rows naming each leaf-root key; a refresh keeps the highest.
    leaf_sources: HashMap<LeafRootKey, BTreeSet<[u8; 32]>>,
    /// The same for each storage seat key.
    seat_sources: HashMap<SeatKey, BTreeSet<[u8; 32]>>,
    /// And for each storage snapshot key.
    snapshot_sources: HashMap<SnapshotKey, BTreeSet<[u8; 32]>>,
}

impl RegistryRows {
    pub(super) fn new(archive: bool) -> Self {
        Self {
            committee: archive.then(BTreeMap::new),
            ..Self::default()
        }
    }

    pub(super) fn committee_indexed(&self) -> bool {
        self.committee.is_some()
    }

    /// The committee scan these rows give under `overlay`; the inner error
    /// says why they give none.
    pub(super) fn committee_scan(
        &self,
        overlay: Option<quil_store::CommitteeOverlayRows>,
    ) -> QuilResult<Result<CommittedProverScan, &'static str>> {
        let Some(index) = self.committee.as_ref() else {
            return Ok(Err(NO_COMMITTEE_ROWS));
        };
        let mut scan = CommittedProverScan::default();
        let mut cached = index.iter().peekable();
        // Merge branch-local rows into the ordered base. No tentative row
        // escapes the pass or becomes visible to a sibling after rollback.
        let mut append_before = |until: Option<&[u8; 32]>, scan: &mut CommittedProverScan| {
            while let Some((address, kind)) =
                cached.next_if(|(address, _)| until.is_none_or(|end| *address < end))
            {
                if let Some(row) = self.effective(address) {
                    append_committee_row(scan, row, kind)?;
                }
            }
            if until.is_some_and(|end| cached.peek().is_some_and(|(address, _)| *address == end)) {
                cached.next();
            }
            Ok(())
        };
        if let Some(overlay) = overlay {
            let shard = quil_store::encoding::prover_registry_shard();
            for (address, phases) in rows_of_keys(overlay.written) {
                if let Err(reason) = append_before(Some(&address), &mut scan) {
                    return Ok(Err(reason));
                }
                let read = |phase| {
                    overlay.snapshot.get_vertex_underlying_fixed(
                        "vertex",
                        phase,
                        &shard,
                        &shard.l2,
                        &address,
                        usize::MAX,
                    )
                };
                let removed = if phases.removes {
                    read("removes")?.is_some()
                } else {
                    self.removes.contains_key(&address)
                };
                if removed {
                    continue;
                }
                if !phases.adds {
                    // Removing a tombstone can reveal the cached add.
                    if let (Some(kind), Some(row)) = (index.get(&address), self.adds.get(&address))
                    {
                        if let Err(reason) = append_committee_row(&mut scan, row.decoded(), kind) {
                            return Ok(Err(reason));
                        }
                    }
                } else if let Some(data) = read("adds")? {
                    let mut kind = None;
                    let row = decode_row(&vertex_key(&address), &data, Some(&mut kind));
                    if let Some(kind) = kind {
                        if let Err(reason) = append_committee_row(&mut scan, &row, &kind) {
                            return Ok(Err(reason));
                        }
                    }
                }
            }
        }
        Ok(append_before(None, &mut scan).map(|_| scan))
    }

    pub(super) fn committed_ring(&self, address: &[u8]) -> CommittedRing {
        <[u8; 32]>::try_from(address)
            .ok()
            .and_then(|address| self.effective(&address))
            .map(|row| row.committed_ring)
            .unwrap_or(CommittedRing::Invalid)
    }

    /// Record an `adds` row the refresh read (and charged).
    pub(super) fn add(
        &mut self,
        address: [u8; 32],
        data: &[u8],
        timing: Option<&RegistryUpdateTiming>,
    ) {
        let mut entry = None;
        let decoded = measure(timing.map(|t| &t.decode), || {
            decode_row(
                &vertex_key(&address),
                data,
                self.committee.as_ref().map(|_| &mut entry),
            )
        });
        measure(timing.map(|t| &t.rebuild), || {
            self.note_size(data.len());
            if let (Some(index), Some(entry)) = (&mut self.committee, entry) {
                index.insert(address, entry);
            }
            self.adds
                .insert(address, AddedRow::new(data.len(), decoded));
        });
    }

    /// Record a `removes` row the refresh read (and charged).
    pub(super) fn remove(&mut self, address: [u8; 32], value_len: usize) {
        self.note_size(value_len);
        self.removes.insert(address, value_len);
    }

    pub(super) fn has_adds(&self) -> bool {
        !self.adds.is_empty()
    }

    /// The largest key + value and value among the rows read.
    pub(super) fn largest(&self) -> (usize, usize) {
        (
            self.row_sizes.keys().next_back().copied().unwrap_or(0),
            self.value_sizes.keys().next_back().copied().unwrap_or(0),
        )
    }

    fn note_size(&mut self, value: usize) {
        *self
            .row_sizes
            .entry(VK_LEN.saturating_add(value))
            .or_default() += 1;
        *self.value_sizes.entry(value).or_default() += 1;
    }

    fn forget_size(&mut self, value: usize) {
        for (sizes, size) in [
            (&mut self.row_sizes, VK_LEN.saturating_add(value)),
            (&mut self.value_sizes, value),
        ] {
            if let Some(count) = sizes.get_mut(&size) {
                *count -= 1;
                if *count == 0 {
                    sizes.remove(&size);
                }
            }
        }
    }

    /// The `adds` row at `address` unless a `removes` row hides it.
    fn effective(&self, address: &[u8; 32]) -> Option<&DecodedRow> {
        if self.removes.contains_key(address) {
            return None;
        }
        self.adds.get(address).map(AddedRow::decoded)
    }

    fn index(&mut self, address: &[u8; 32], row: &DecodedRow) {
        if let Some(Some((owner, _))) = &row.allocation {
            self.owned
                .entry(owner.clone())
                .or_default()
                .insert(*address);
        }
        if let FirstPass::LeafRoot { records } = &row.first {
            for (key, _) in records {
                self.leaf_sources
                    .entry(key.clone())
                    .or_default()
                    .insert(*address);
            }
        }
        if let FirstPass::Seat(Some((key, _))) = &row.first {
            self.seat_sources
                .entry(key.clone())
                .or_default()
                .insert(*address);
        }
        if let FirstPass::Snapshot(Some((key, _))) = &row.first {
            self.snapshot_sources
                .entry(key.clone())
                .or_default()
                .insert(*address);
        }
    }

    fn unindex(&mut self, address: &[u8; 32], row: &DecodedRow) {
        if let Some(Some((owner, _))) = &row.allocation {
            if let Some(rows) = self.owned.get_mut(owner) {
                rows.remove(address);
                if rows.is_empty() {
                    self.owned.remove(owner);
                }
            }
        }
        if let FirstPass::LeafRoot { records } = &row.first {
            for (key, _) in records {
                if let Some(rows) = self.leaf_sources.get_mut(key) {
                    rows.remove(address);
                    if rows.is_empty() {
                        self.leaf_sources.remove(key);
                    }
                }
            }
        }
        if let FirstPass::Seat(Some((key, _))) = &row.first {
            if let Some(rows) = self.seat_sources.get_mut(key) {
                rows.remove(address);
                if rows.is_empty() {
                    self.seat_sources.remove(key);
                }
            }
        }
        if let FirstPass::Snapshot(Some((key, _))) = &row.first {
            if let Some(rows) = self.snapshot_sources.get_mut(key) {
                rows.remove(address);
                if rows.is_empty() {
                    self.snapshot_sources.remove(key);
                }
            }
        }
    }

    /// `owner`'s effective allocations, in the order a refresh attaches them.
    fn allocations_of(&self, owner: &[u8]) -> Vec<ProverAllocationInfo> {
        self.owned
            .get(owner)
            .into_iter()
            .flatten()
            .filter_map(|address| match &self.effective(address)?.allocation {
                Some(Some((_, allocation))) => Some(allocation.clone()),
                _ => None,
            })
            .collect()
    }
}

/// The charges of one address's rows: each row read, and what the `adds`
/// row decodes to unless removed. `None` past the record limit.
fn contribution(
    limits: RegistryLimits,
    adds: Option<(usize, &DecodedRow)>,
    removes: Option<usize>,
) -> Option<RegistryUsage> {
    let mut usage = RegistryUsage::default();
    if let Some((len, _)) = adds {
        usage = usage.plus(RegistryBudget::row_charge(limits, VK_LEN, len)?);
    }
    if let Some(len) = removes {
        usage = usage.plus(RegistryBudget::row_charge(limits, VK_LEN, len)?);
    }
    if let (Some((_, decoded)), None) = (adds, removes) {
        match &decoded.first {
            FirstPass::Prover {
                info: Some(info), ..
            } => usage = usage.plus(RegistryBudget::prover_charge(info)),
            FirstPass::LeafRoot { records, .. } => {
                for (key, record) in records {
                    usage = usage.plus(RegistryBudget::leaf_root_charge(key, record));
                }
            }
            _ => {}
        }
        if let Some(Some((owner, allocation))) = &decoded.allocation {
            usage = usage.plus(RegistryBudget::allocation_charge(owner, allocation));
        }
    }
    Some(usage)
}

/// One row of `phase` at `address`, read as a refresh pages it.
fn read_row(
    snapshot: &dyn SnapshotReadable,
    phase: &str,
    shard: &ShardKey,
    address: &[u8; 32],
    limits: VertexPageLimits,
) -> QuilResult<Option<Vec<u8>>> {
    snapshot.get_vertex_underlying_fixed(
        "vertex",
        phase,
        shard,
        &shard.l2,
        address,
        limits.max_bytes,
    )
}

/// Consume one phase in address order. Archive row indexes share the
/// snapshot's version iterator across each page of changed addresses.
/// Batched rows are paired with their addresses; a request out of that
/// order is an error, never another address's row.
/// A row the caller holds exactly as a snapshot at the given point reads it
/// (`phase`, address, the fixed read's byte bound): `Some` answers, `None`
/// reads the snapshot. An archive's CRDT holds the rows its own commit
/// wrote ([`quil_hypergraph::HypergraphCrdt::committed_registry_row`]).
pub type KnownRow<'a> =
    &'a dyn Fn(&quil_types::store::ScanPoint, &str, &[u8; 32], usize) -> Option<Option<Vec<u8>>>;

/// A row the caller holds exactly as the snapshot being read holds it
/// (`phase`, address, the fixed read's byte bound): `Some` answers, `None`
/// reads the snapshot. An execution branch's CRDT holds the rows its own
/// commits staged ([`quil_hypergraph::HypergraphCrdt::branch_written_row`]).
pub(crate) type HeldRow<'a> = &'a dyn Fn(&str, &[u8; 32], usize) -> Option<Option<Vec<u8>>>;

#[cfg(test)]
pub(super) fn phase_reader<'a>(
    snapshot: &'a dyn SnapshotReadable,
    shard: &'a ShardKey,
    phase: &'static str,
    written: &'a BTreeMap<[u8; 32], Written>,
    limits: VertexPageLimits,
    batch: bool,
) -> impl FnMut(&[u8; 32]) -> QuilResult<Option<Vec<u8>>> + 'a {
    phase_reader_knowing(snapshot, shard, phase, written, limits, batch, None)
}

/// [`phase_reader`], asking `known` for each row before the snapshot.
pub(super) fn phase_reader_knowing<'a>(
    snapshot: &'a dyn SnapshotReadable,
    shard: &'a ShardKey,
    phase: &'static str,
    written: &'a BTreeMap<[u8; 32], Written>,
    limits: VertexPageLimits,
    batch: bool,
    known: Option<HeldRow<'a>>,
) -> impl FnMut(&[u8; 32]) -> QuilResult<Option<Vec<u8>>> + 'a {
    let mut remaining = written
        .iter()
        .filter(move |(_, w)| if phase == "adds" { w.adds } else { w.removes })
        .map(|(a, _)| *a);
    let mut buffered = Vec::new().into_iter();
    let known_row =
        move |address: &[u8; 32]| known.and_then(|row| row(phase, address, limits.max_bytes));
    move |address| {
        if !batch {
            if let Some(row) = known_row(address) {
                return Ok(row);
            }
            return read_row(snapshot, phase, shard, address, limits);
        }
        let out_of_order = || QuilError::Store("registry row read out of address order".into());
        if let Some((buffered_address, row)) = buffered.next() {
            if buffered_address != *address {
                return Err(out_of_order());
            }
            return Ok(row);
        }
        let addresses: Vec<_> = remaining
            .by_ref()
            .take(quil_types::store::VERTEX_READ_BATCH)
            .collect();
        if addresses.first() != Some(address) {
            return Err(out_of_order());
        }
        let mut rows: Vec<Option<Option<Vec<u8>>>> = addresses.iter().map(&known_row).collect();
        let unknown: Vec<[u8; 32]> = addresses
            .iter()
            .zip(&rows)
            .filter(|(_, row)| row.is_none())
            .map(|(address, _)| *address)
            .collect();
        if !unknown.is_empty() {
            let read = snapshot.vertex_batch(
                phase,
                shard,
                &shard.l2,
                &unknown,
                quil_types::store::VertexBatchRead::Registry {
                    max_bytes: limits.max_bytes,
                },
            )?;
            if read.len() != unknown.len() {
                return Err(QuilError::Store("incomplete registry row batch".into()));
            }
            let mut read = read.into_iter();
            for row in rows.iter_mut().filter(|row| row.is_none()) {
                *row = read.next();
            }
        }
        let rows: Vec<Option<Vec<u8>>> = rows.into_iter().map(Option::unwrap_or_default).collect();
        let pairs: Vec<_> = addresses.into_iter().zip(rows).collect();
        buffered = pairs.into_iter();
        buffered
            .next()
            .map(|(_, row)| row)
            .ok_or_else(|| QuilError::Store("empty registry row batch".into()))
    }
}

/// Which phases of one address a branch wrote.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Written {
    pub adds: bool,
    pub removes: bool,
}

/// The registry rows, by address and phase, that writes of `keys` changed.
pub(super) fn rows_of_keys(keys: impl IntoIterator<Item = Vec<u8>>) -> BTreeMap<[u8; 32], Written> {
    let prefixes = quil_store::encoding::prover_registry_row_prefixes();
    let mut written: BTreeMap<[u8; 32], Written> = BTreeMap::new();
    for key in keys {
        for (phase, prefix) in &prefixes {
            let Some(address) = key
                .get(prefix.len()..prefix.len() + 32)
                .filter(|_| key.starts_with(prefix))
            else {
                continue;
            };
            let entry = written.entry(address.try_into().unwrap()).or_default();
            if *phase == "adds" {
                entry.adds = true;
            } else {
                entry.removes = true;
            }
        }
    }
    written
}

/// One address's rows after the update: `Some` for a phase it re-read.
pub(super) struct Change {
    address: [u8; 32],
    committee: Option<CommitteeRow>,
    adds: Option<Option<AddedRow>>,
    removes: Option<Option<usize>>,
}

/// The read half of [`InMemoryProverRegistry::update_rows_holding`]: every
/// `written` row as `snapshot` holds it, decoded. `committee_indexed`: the
/// registry it is for indexes its committee rows.
pub(super) fn read_changes(
    snapshot: &dyn SnapshotReadable,
    written: &BTreeMap<[u8; 32], Written>,
    limits: RegistryLimits,
    committee_indexed: bool,
    timing: Option<&mut RegistryUpdateTiming>,
    known: Option<HeldRow<'_>>,
) -> QuilResult<Vec<Change>> {
    let shard = quil_store::encoding::prover_registry_shard();
    let page = limits.page();
    let mut read_add = phase_reader_knowing(
        snapshot,
        &shard,
        "adds",
        written,
        page,
        committee_indexed,
        known,
    );
    let mut read_remove = phase_reader_knowing(
        snapshot,
        &shard,
        "removes",
        written,
        page,
        committee_indexed,
        known,
    );
    // Read and decode first, so a failure changes nothing.
    let mut changes = Vec::with_capacity(written.len());
    for (address, phases) in written {
        let mut committee = None;
        let adds = if phases.adds {
            Some(
                measure(timing.as_ref().map(|t| &t.read), || read_add(address))?.map(|data| {
                    let decoded = measure(timing.as_ref().map(|t| &t.decode), || {
                        decode_row(
                            &vertex_key(address),
                            &data,
                            committee_indexed.then_some(&mut committee),
                        )
                    });
                    AddedRow::new(data.len(), decoded)
                }),
            )
        } else {
            None
        };
        let removes = if phases.removes {
            Some(
                measure(timing.as_ref().map(|t| &t.read), || read_remove(address))?
                    .map(|data| data.len()),
            )
        } else {
            None
        };
        changes.push(Change {
            address: *address,
            committee,
            adds,
            removes,
        });
    }
    Ok(changes)
}

impl InMemoryProverRegistry {
    /// Build every cache from `rows` as `decode_vertices` builds them from
    /// the same effective rows in address order, indexing as it goes.
    pub(super) fn compose_from_rows(
        &mut self,
        rows: &mut RegistryRows,
        budget: &mut RegistryBudget,
    ) -> QuilResult<()> {
        let RegistryRows {
            adds,
            removes,
            owned,
            leaf_sources,
            seat_sources,
            snapshot_sources,
            ..
        } = rows;
        let effective = || {
            adds.iter()
                .filter(|(address, _)| !removes.contains_key(*address))
        };
        let mut retired_keys: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
        for (address, row) in effective() {
            match &row.decoded().first {
                FirstPass::Nothing => {}
                FirstPass::Unknown => self.unknown_vertex_count += 1,
                FirstPass::Prover { info, retired_key } => {
                    self.prover_vertex_count += 1;
                    match info {
                        Some(info) => {
                            budget.prover(info)?;
                            self.prover_cache.insert(info.address.clone(), info.clone());
                        }
                        None if !retired_key.is_empty() => {
                            retired_keys.insert(address.to_vec(), retired_key.clone());
                        }
                        None => {}
                    }
                }
                FirstPass::Reward => self.reward_vertex_count += 1,
                FirstPass::LeafRoot { records } => {
                    self.leaf_root_vertex_count += 1;
                    for (key, record) in records {
                        budget.leaf_root(key, record)?;
                        self.leaf_root_cache.insert(key.clone(), record.clone());
                        leaf_sources
                            .entry(key.clone())
                            .or_default()
                            .insert(*address);
                    }
                }
                FirstPass::Seat(None) => {}
                FirstPass::Seat(Some((key, slots))) => {
                    self.seat_cache.insert(key.clone(), slots.clone());
                    seat_sources
                        .entry(key.clone())
                        .or_default()
                        .insert(*address);
                }
                FirstPass::Snapshot(None) => {}
                FirstPass::Snapshot(Some((key, snapshot))) => {
                    self.snapshot_cache.insert(key.clone(), snapshot.clone());
                    snapshot_sources
                        .entry(key.clone())
                        .or_default()
                        .insert(*address);
                }
            }
        }
        for (address, row) in effective() {
            let Some(allocation) = &row.decoded().allocation else {
                continue;
            };
            self.allocation_vertex_count += 1;
            let Some((owner, allocation)) = allocation else {
                continue;
            };
            budget.allocation(owner, allocation)?;
            owned.entry(owner.clone()).or_default().insert(*address);
            self.attach_allocation(owner, allocation.clone(), retired_keys.get(owner));
        }
        Ok(())
    }

    /// [`Self::update_rows_holding`], reading every row from `snapshot`.
    #[cfg(test)]
    pub(super) fn update_rows(
        &mut self,
        snapshot: &dyn SnapshotReadable,
        written: &BTreeMap<[u8; 32], Written>,
        limits: RegistryLimits,
        timing: Option<&mut RegistryUpdateTiming>,
    ) -> QuilResult<bool> {
        self.update_rows_holding(snapshot, written, limits, timing, None)
    }

    /// Bring the caches up to date with the `written` rows of `snapshot`, as a
    /// refresh of `snapshot` would leave them when this registry matched every
    /// other row, taking each row `known` answers instead of reading it from
    /// `snapshot`. `Ok(false)`, changing nothing, when only a refresh can: the
    /// registry is not built from rows, a cache was edited directly, or no
    /// `adds` row would remain (a refresh falls back to the legacy tree). An
    /// error is one a refresh would fail with, and changes nothing.
    pub(super) fn update_rows_holding(
        &mut self,
        snapshot: &dyn SnapshotReadable,
        written: &BTreeMap<[u8; 32], Written>,
        limits: RegistryLimits,
        mut timing: Option<&mut RegistryUpdateTiming>,
        known: Option<HeldRow<'_>>,
    ) -> QuilResult<bool> {
        let Some(committee) = self.committee_rows_indexed() else {
            return Ok(false);
        };
        let changes = read_changes(
            snapshot,
            written,
            limits,
            committee,
            timing.as_deref_mut(),
            known,
        )?;
        self.apply_changes(changes, limits, timing)
    }

    /// Whether the rows index the committee; `None` when the caches are not
    /// exactly a set of rows, so no update of rows can bring them up to date.
    pub(super) fn committee_rows_indexed(&self) -> Option<bool> {
        self.rows
            .as_ref()
            .filter(|_| self.from_rows && !self.diverged)
            .map(|rows| rows.committee_indexed())
    }

    /// The apply half of [`Self::update_rows_holding`], on rows
    /// [`read_changes`] read: it reads no store.
    pub(super) fn apply_changes(
        &mut self,
        changes: Vec<Change>,
        limits: RegistryLimits,
        mut timing: Option<&mut RegistryUpdateTiming>,
    ) -> QuilResult<bool> {
        let Some(rows) = self
            .rows
            .as_ref()
            .filter(|_| self.from_rows && !self.diverged)
        else {
            return Ok(false);
        };
        let mut usage = self.resource_usage;
        let mut adds_left = rows.adds.len();
        for change in &changes {
            let old_adds = rows
                .adds
                .get(&change.address)
                .map(|row| (row.value_len, row.decoded()));
            let old_removes = rows.removes.get(&change.address).copied();
            let new_adds = match &change.adds {
                Some(new) => new.as_ref().map(|row| (row.value_len, row.decoded())),
                None => old_adds,
            };
            let new_removes = change.removes.unwrap_or(old_removes);
            let Some(old) = contribution(limits, old_adds, old_removes) else {
                return Ok(false);
            };
            let new =
                contribution(limits, new_adds, new_removes).ok_or_else(registry_budget::limit)?;
            let Some(without) = usage.checked_minus(old) else {
                return Ok(false);
            };
            usage = without.plus(new);
            adds_left =
                adds_left - usize::from(old_adds.is_some()) + usize::from(new_adds.is_some());
        }
        if adds_left == 0 {
            return Ok(false);
        }
        if !RegistryBudget::admits(limits, usage) {
            return Err(registry_budget::limit());
        }

        let mut rows_arc = self.rows.take().expect("checked above");
        if let Some(t) = timing.as_mut() {
            t.copied = Some(Arc::strong_count(&rows_arc) > 1);
        }
        let rows = measure(timing.as_ref().map(|t| &t.copy), || {
            Arc::make_mut(&mut rows_arc)
        });
        let rebuild = timing.as_ref().map(|_| std::time::Instant::now());
        // The provers and leaf-root keys any changed row feeds, before or
        // after, and each such prover's allocation filters before.
        let mut provers: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut leaf_keys: HashSet<LeafRootKey> = HashSet::new();
        let mut seat_keys: HashSet<SeatKey> = HashSet::new();
        let mut snapshot_keys: HashSet<SnapshotKey> = HashSet::new();
        for change in &changes {
            let new = match &change.adds {
                Some(new) => new.as_ref().map(AddedRow::decoded),
                None => rows.adds.get(&change.address).map(AddedRow::decoded),
            }
            .filter(|_| {
                change
                    .removes
                    .unwrap_or(rows.removes.get(&change.address).copied())
                    .is_none()
            });
            for row in [rows.effective(&change.address), new].into_iter().flatten() {
                if matches!(row.first, FirstPass::Prover { .. }) {
                    provers.insert(change.address.to_vec());
                }
                if let Some(Some((owner, _))) = &row.allocation {
                    provers.insert(owner.clone());
                }
                if let FirstPass::LeafRoot { records } = &row.first {
                    leaf_keys.extend(records.iter().map(|(key, _)| key.clone()));
                }
                if let FirstPass::Seat(Some((key, _))) = &row.first {
                    seat_keys.insert(key.clone());
                }
                if let FirstPass::Snapshot(Some((key, _))) = &row.first {
                    snapshot_keys.insert(key.clone());
                }
            }
        }
        let filters_before: HashMap<Vec<u8>, BTreeSet<Vec<u8>>> = provers
            .iter()
            .map(|prover| {
                let filters = rows
                    .allocations_of(prover)
                    .into_iter()
                    .map(|a| a.confirmation_filter)
                    .collect();
                (prover.clone(), filters)
            })
            .collect();

        for change in changes {
            if let Some(old) = rows.effective(&change.address).cloned() {
                self.count(&old, false);
                rows.unindex(&change.address, &old);
            }
            if let Some(adds) = change.adds {
                if let Some(index) = &mut rows.committee {
                    if let Some(entry) = change.committee {
                        index.insert(change.address, entry);
                    } else {
                        index.remove(&change.address);
                    }
                }
                if let Some(old) = rows.adds.remove(&change.address) {
                    rows.forget_size(old.value_len);
                }
                if let Some(row) = adds {
                    rows.note_size(row.value_len);
                    rows.adds.insert(change.address, row);
                }
            }
            if let Some(removes) = change.removes {
                if let Some(old) = rows.removes.remove(&change.address) {
                    rows.forget_size(old);
                }
                if let Some(value_len) = removes {
                    rows.note_size(value_len);
                    rows.removes.insert(change.address, value_len);
                }
            }
            if let Some(new) = rows.effective(&change.address).cloned() {
                self.count(&new, true);
                rows.index(&change.address, &new);
            }
        }

        for key in leaf_keys {
            let record = rows
                .leaf_sources
                .get(&key)
                .and_then(|sources| sources.last())
                .and_then(|address| {
                    match &rows.effective(address)?.first {
                        // A row naming a key twice keeps its last record, as a refresh inserts in order.
                        FirstPass::LeafRoot { records, .. } => records
                            .iter()
                            .rev()
                            .find(|(k, _)| *k == key)
                            .map(|(_, r)| r.clone()),
                        _ => None,
                    }
                });
            match record {
                Some(record) => {
                    self.leaf_root_cache.insert(key, record);
                }
                None => {
                    self.leaf_root_cache.remove(&key);
                }
            }
        }
        for key in seat_keys {
            // A refresh inserts in address order: the last row naming a key wins.
            let slots = rows
                .seat_sources
                .get(&key)
                .and_then(|sources| sources.last())
                .and_then(|address| match &rows.effective(address)?.first {
                    FirstPass::Seat(Some((_, slots))) => Some(slots.clone()),
                    _ => None,
                });
            match slots {
                Some(slots) => {
                    self.seat_cache.insert(key, slots);
                }
                None => {
                    self.seat_cache.remove(&key);
                }
            }
        }
        for key in snapshot_keys {
            let snapshot = rows
                .snapshot_sources
                .get(&key)
                .and_then(|sources| sources.last())
                .and_then(|address| match &rows.effective(address)?.first {
                    FirstPass::Snapshot(Some((_, snapshot))) => Some(snapshot.clone()),
                    _ => None,
                });
            match snapshot {
                Some(snapshot) => {
                    self.snapshot_cache.insert(key, snapshot);
                }
                None => {
                    self.snapshot_cache.remove(&key);
                }
            }
        }
        for prover in &provers {
            self.recompose_prover(rows, prover, &filters_before[prover]);
        }
        (self.largest_row, self.largest_value) = rows.largest();
        if let (Some(t), Some(start)) = (timing, rebuild) {
            t.rebuild.set(t.rebuild.get() + start.elapsed());
        }
        self.rows = Some(rows_arc);
        self.resource_usage = usage;
        // These caches now hold the branch's rows, not a database scan.
        self.scanned = None;
        Ok(true)
    }

    fn count(&mut self, row: &DecodedRow, add: bool) {
        let step = |count: &mut usize| if add { *count += 1 } else { *count -= 1 };
        match &row.first {
            FirstPass::Nothing => {}
            FirstPass::Unknown => step(&mut self.unknown_vertex_count),
            FirstPass::Prover { .. } => step(&mut self.prover_vertex_count),
            FirstPass::Reward => step(&mut self.reward_vertex_count),
            FirstPass::LeafRoot { .. } => step(&mut self.leaf_root_vertex_count),
            FirstPass::Seat(_) | FirstPass::Snapshot(_) => {}
        }
        if row.allocation.is_some() {
            step(&mut self.allocation_vertex_count);
        }
    }

    /// Rebuild `prover`'s entry and its filter indexes from `rows`, as a
    /// refresh composes them. `before`: its allocation filters before.
    fn recompose_prover(
        &mut self,
        rows: &RegistryRows,
        prover: &Vec<u8>,
        before: &BTreeSet<Vec<u8>>,
    ) {
        let allocations = rows.allocations_of(prover);
        let own_row = <[u8; 32]>::try_from(prover.as_slice())
            .ok()
            .and_then(|address| rows.effective(&address));
        let entry = match own_row.map(|row| &row.first) {
            Some(FirstPass::Prover {
                info: Some(info), ..
            }) => Some(ProverInfo {
                allocations: allocations.clone(),
                ..info.clone()
            }),
            own if !allocations.is_empty() => Some(ProverInfo {
                public_key: match own {
                    Some(FirstPass::Prover {
                        info: None,
                        retired_key,
                    }) => retired_key.clone(),
                    _ => Vec::new(),
                },
                address: prover.clone(),
                status: ProverStatus::Unknown,
                kick_frame_number: 0,
                allocations: allocations.clone(),
                available_storage: 0,
                seniority: 0,
                delegate_address: Vec::new(),
            }),
            _ => None,
        };
        match entry {
            Some(entry) => {
                self.prover_cache.insert(prover.clone(), entry);
            }
            None => {
                self.prover_cache.remove(prover);
            }
        }
        let after: BTreeSet<Vec<u8>> = allocations
            .iter()
            .map(|a| a.confirmation_filter.clone())
            .collect();
        for filter in before.difference(&after) {
            if let Some(list) = self.filter_cache.get_mut(filter) {
                if let Ok(index) = list.binary_search_by(|a| a.as_slice().cmp(prover.as_slice())) {
                    list.remove(index);
                }
                if list.is_empty() {
                    self.filter_cache.remove(filter);
                }
            }
        }
        for filter in after.difference(before) {
            let list = self.filter_cache.entry(filter.clone()).or_default();
            if let Err(index) = list.binary_search_by(|a| a.as_slice().cmp(prover.as_slice())) {
                list.insert(index, prover.clone());
            }
        }
        let mut active: Vec<Vec<u8>> = Vec::new();
        for allocation in &allocations {
            if allocation.status == ProverStatus::Active
                && !active.contains(&allocation.confirmation_filter)
            {
                active.push(allocation.confirmation_filter.clone());
            }
        }
        if active.is_empty() {
            self.address_to_filters.remove(prover);
        } else {
            self.address_to_filters.insert(prover.clone(), active);
        }
    }
}
