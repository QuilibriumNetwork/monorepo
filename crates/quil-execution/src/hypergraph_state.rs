//! HypergraphState — changeset accumulator bridging the execution
//! engine and the hypergraph CRDT. Port of
//! `node/execution/state/hypergraph/hypergraph_state.go`.
//!
//! The state object accumulates `StateChange` entries during message
//! processing, then commits them atomically to the CRDT when the
//! frame is finalized.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use num_bigint::BigInt;
use quil_crypto::poseidon::hash_bytes_to_32;
use quil_tries::{get_full_path, serialize_go_tree, VectorCommitmentTree};
use quil_types::crypto::InclusionProver;
use quil_types::error::{QuilError, Result};
use quil_types::execution::{StateChange, StateChangeEvent};

use quil_hypergraph::addressing::Location;
use quil_hypergraph::HypergraphCrdt;

// =====================================================================
// Discriminator constants
// =====================================================================

/// A PQ-safe content digest of a vector-commitment tree: `SHA-512` over its flat
/// `(field_key, value)` leaves. Replaces the KZG/BLS48-581 `commit()` for the
/// vestigial metadata `hash_target` and the compute-deploy domain — hashes tree
/// CONTENT, not a curve commitment. Deterministic ⇒ consensus-safe. The one
/// definition sits beside the tree, where a sync checks a sealed leaf.
pub(crate) fn tree_content_digest(tree: &VectorCommitmentTree) -> Vec<u8> {
    tree.content_digest()
}

/// `poseidon("vertex:adds")` — 32 bytes.
pub fn vertex_adds_discriminator() -> Result<[u8; 32]> {
    static VALUE: OnceLock<[u8; 32]> = OnceLock::new();
    cached_discriminator(&VALUE, b"vertex:adds")
}

/// `poseidon("vertex:removes")` — 32 bytes.
pub fn vertex_removes_discriminator() -> Result<[u8; 32]> {
    static VALUE: OnceLock<[u8; 32]> = OnceLock::new();
    cached_discriminator(&VALUE, b"vertex:removes")
}

/// `poseidon("hyperedge:adds")` — 32 bytes.
pub fn hyperedge_adds_discriminator() -> Result<[u8; 32]> {
    static VALUE: OnceLock<[u8; 32]> = OnceLock::new();
    cached_discriminator(&VALUE, b"hyperedge:adds")
}

/// `poseidon("hyperedge:removes")` — 32 bytes.
pub fn hyperedge_removes_discriminator() -> Result<[u8; 32]> {
    static VALUE: OnceLock<[u8; 32]> = OnceLock::new();
    cached_discriminator(&VALUE, b"hyperedge:removes")
}

// These protocol labels never vary by application or network. Rehashing them
// on every state read made a bounded block-summary recovery spend seconds in
// Poseidon even when every block was absent. Cache only successful results;
// initialization errors remain retryable with their original error type.
fn cached_discriminator(cache: &OnceLock<[u8; 32]>, label: &[u8]) -> Result<[u8; 32]> {
    if let Some(value) = cache.get() {
        return Ok(*value);
    }
    let value = hash_bytes_to_32(label)?;
    let _ = cache.set(value);
    Ok(value)
}

/// The special metadata address within each hypergraph domain.
/// `bytes.Repeat([]byte{0xff}, 32)` in Go.
pub const HYPERGRAPH_METADATA_ADDRESS: [u8; 32] = [0xFF; 32];

/// Vertex data deletion interval (ms). ~600 frames after deletion.
pub const VERTEX_DATA_DELETION_INTERVAL_MS: i64 = 10 * 60 * 1000;

/// Seal a sub-tree into the metadata tree at key `[index << 2]`, mirroring
/// Go `HypergraphState.sealMetadataStateAtIndex`
/// (hypergraph_state.go:395-432): commit the sub-tree, serialize it with
/// the non-lazy (Go-wire) format, and insert `(value=serialized,
/// hash_target=commitment, size=sub-tree size)`. `index` must be ≤ 63.
/// The key is shifted up two bits so the index lives in the first nibble.
pub fn seal_metadata_state_at_index(
    metadata: &mut VectorCommitmentTree,
    sub_data: &mut VectorCommitmentTree,
    index: u8,
    _prover: &(dyn InclusionProver + Sync),
) -> Result<()> {
    if index > 63 {
        return Err(QuilError::InvalidArgument(
            "seal metadata state at index: index out of range".into(),
        ));
    }
    // hash_target = SHA-512 content digest (retired from the KZG commit; it is a
    // vestigial go-tree leaf annotation, not a forest L3 leaf, so this only
    // changes stored-blob bytes, never a state root).
    let sub_commit = tree_content_digest(sub_data);
    let sub_bytes = serialize_go_tree(sub_data.root.as_ref())
        .map_err(|e| QuilError::Internal(format!("seal metadata: serialize: {e}")))?;
    let sub_size = sub_data
        .root
        .as_ref()
        .map(|n| n.size().clone())
        .unwrap_or_else(|| BigInt::from(0));
    metadata
        .insert(&[index << 2], &sub_bytes, &sub_commit, &sub_size)
        .map_err(|e| QuilError::Internal(format!("seal metadata: insert: {e}")))?;
    Ok(())
}

// =====================================================================
// HypergraphState
// =====================================================================

/// A state change's `(domain, address, discriminator, value)`.
#[cfg(test)]
pub(crate) type StateEntry = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

enum ExecutionChange {
    State(StateChange),
    Record(quil_types::store::RecordMutation),
    /// A storage seat part the message applied: no write, a report that
    /// a savepoint rollback drops with the writes it describes.
    SeatPart(quil_types::execution::SeatPartChange),
}

/// Message changeset with savepoints for state and ancillary records. `commit`
/// publishes the complete changeset to CRDT staging; the frame commit makes it
/// durable. Callers clear this buffer after successful staging with `abort`.
pub struct HypergraphState {
    crdt: Arc<HypergraphCrdt>,
    changeset: Mutex<Vec<ExecutionChange>>,
    /// Reads of [`Self::get`] and [`Self::get_record`] the changeset did not
    /// answer.
    crdt_reads: AtomicU64,
}

impl HypergraphState {
    pub fn new(crdt: Arc<HypergraphCrdt>) -> Self {
        Self {
            crdt,
            changeset: Mutex::new(Vec::new()),
            crdt_reads: AtomicU64::new(0),
        }
    }

    /// How many reads this state passed on to the CRDT.
    pub(crate) fn crdt_reads(&self) -> u64 {
        self.crdt_reads.load(Ordering::Relaxed)
    }

    /// Borrow the underlying CRDT. Needed by executors that have to run
    /// their own reads against the committed state — e.g. the legacy
    /// pre-2.1 pending-transaction verifier loads the coin's underlying
    /// VerEnc-encoded vertex data.
    pub fn crdt(&self) -> &Arc<HypergraphCrdt> {
        &self.crdt
    }

    /// Require coverage of every address in a domain before staging an
    /// operation whose writes must all survive the commit coverage filter.
    /// The last 6-bit path group straddles the domain/data boundary.
    /// This checks configured coverage only, not synchronization completeness
    /// or ownership of the domain's canonical execution venue.
    pub fn require_full_domain_coverage(&self, domain: &[u8; 32]) -> Result<()> {
        let prefix = self.crdt.get_covered_prefix();
        let path = quil_tries::get_full_path(domain);
        if prefix.len() > domain.len() * 8 / quil_tries::BRANCH_BITS
            || path[..prefix.len()] != prefix
        {
            return Err(QuilError::ExecutionUnavailable(
                "operation requires complete domain coverage".into(),
            ));
        }
        Ok(())
    }

    /// Get a value from the CRDT. Checks the pending changeset first
    /// (reverse order for most recent), then falls back to the CRDT.
    ///
    /// Returns the data payload for the matching change, or looks up
    /// the vertex/hyperedge data from the CRDT directly.
    pub fn get(
        &self,
        domain: &[u8],
        address: &[u8],
        discriminator: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        // Check changeset (most recent first)
        let step = crate::step_timing::section("state get: message");
        let changeset = self.changeset.lock().unwrap();
        for change in changeset.iter().rev() {
            let ExecutionChange::State(change) = change else {
                continue;
            };
            if change.domain == domain
                && change.address == address
                && change.discriminator == discriminator
            {
                return Ok(Some(change.value.clone()));
            }
        }
        drop(changeset);
        drop(step);

        // Fall back to CRDT lookup — returns actual vertex/hyperedge data bytes.
        let _step = crate::step_timing::section("state get: crdt");
        self.crdt_reads.fetch_add(1, Ordering::Relaxed);
        let va_disc = vertex_adds_discriminator()?;
        let ha_disc = hyperedge_adds_discriminator()?;

        if discriminator == va_disc.as_slice() {
            let loc = location_from_domain_address(domain, address)?;
            return self.crdt.get_vertex_data_checked(&loc);
        }

        if discriminator == ha_disc.as_slice() {
            let loc = location_from_domain_address(domain, address)?;
            return self.crdt.get_hyperedge_data_checked(&loc);
        }

        Err(QuilError::InvalidArgument(
            "HypergraphState::get: invalid discriminator".into(),
        ))
    }

    /// The bytes last written at a vertex address, by this message or
    /// before it, also where a removal record hides the vertex from `get`.
    pub(crate) fn get_written_vertex(
        &self,
        domain: &[u8],
        address: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let add = vertex_adds_discriminator()?;
        for change in self.changeset.lock().unwrap().iter().rev() {
            let ExecutionChange::State(change) = change else {
                continue;
            };
            if change.domain == domain && change.address == address && change.discriminator == add {
                return Ok(Some(change.value.clone()));
            }
        }
        self.crdt
            .get_written_vertex_checked(&location_from_domain_address(domain, address)?)
    }

    /// Resolve GLOBAL vertex adds just as `get` does. One reverse pass
    /// supplies the latest message-local write for each requested address.
    pub(crate) fn global_vertex_batch(
        &self,
        addresses: &[[u8; 32]],
    ) -> Result<std::collections::BTreeMap<[u8; 32], Vec<u8>>> {
        use crate::global_schema::GLOBAL_INTRINSIC_ADDRESS as DOMAIN;
        use std::collections::{BTreeMap, BTreeSet};
        let add = vertex_adds_discriminator()?;
        let mut needed: BTreeSet<_> = addresses.iter().copied().collect();
        let mut rows = BTreeMap::new();
        let step = crate::step_timing::section("state batch: message");
        for change in self.changeset.lock().unwrap().iter().rev() {
            if needed.is_empty() {
                break;
            }
            let ExecutionChange::State(change) = change else {
                continue;
            };
            if change.domain != DOMAIN || change.discriminator != add {
                continue;
            }
            let Ok(address) = <[u8; 32]>::try_from(change.address.as_slice()) else {
                continue;
            };
            if needed.remove(&address) && !change.value.is_empty() {
                rows.insert(address, change.value.clone());
            }
        }
        drop(step);
        let _step = crate::step_timing::section("state batch: crdt");
        rows.extend(
            self.crdt
                .get_vertex_data_batch(&DOMAIN, &needed.into_iter().collect::<Vec<_>>())?,
        );
        Ok(rows)
    }

    /// Verify a seniority memo against the newest message write, or the
    /// CRDT stage after an accepted message. A savepoint rollback, discard,
    /// or different prover write automatically removes the proof of credit.
    pub(crate) fn staged_global_vertex_matches(&self, address: &[u8; 32], expected: &[u8]) -> bool {
        let domain = &crate::global_schema::GLOBAL_INTRINSIC_ADDRESS;
        let (Ok(add), Ok(remove)) = (vertex_adds_discriminator(), vertex_removes_discriminator())
        else {
            return false;
        };
        let changes = self.changeset.lock().unwrap();
        for change in changes.iter().rev() {
            if let ExecutionChange::State(change) = change {
                if change.domain.as_slice() == domain.as_slice()
                    && change.address.as_slice() == address
                {
                    if change.discriminator == add {
                        return change.value == expected;
                    }
                    if change.discriminator == remove {
                        return false;
                    }
                }
            }
        }
        self.crdt.staged_vertex_matches(
            &Location {
                app_address: *domain,
                data_address: *address,
            },
            expected,
        )
    }

    /// Set (create or update) a state entry. Appends to the changeset.
    ///
    /// The change is labelled `Update` whether or not the entry exists: every
    /// reader of the changeset (`commit`, `pending_vertex_adds`) treats
    /// `Create` and `Update` alike, so telling them apart cost a store read
    /// (two, with the tombstone) per write and decided nothing. GLOBAL
    /// execution writes three vertices per participant of every shard header.
    pub fn set(
        &self,
        domain: &[u8],
        address: &[u8],
        discriminator: &[u8],
        _frame_number: u64,
        value: Vec<u8>,
    ) -> Result<()> {
        location_from_domain_address(domain, address)?;
        let va_disc = vertex_adds_discriminator()?;
        let ha_disc = hyperedge_adds_discriminator()?;
        if discriminator != va_disc.as_slice() && discriminator != ha_disc.as_slice() {
            return Err(QuilError::InvalidArgument(
                "HypergraphState::set: invalid discriminator".into(),
            ));
        }
        // An id is the 32-byte domain and address.
        self.crdt
            .admit_trial_write([domain, address, discriminator], 64 + value.len())?;

        self.changeset
            .lock()
            .unwrap()
            .push(ExecutionChange::State(StateChange {
                domain: domain.to_vec(),
                address: address.to_vec(),
                discriminator: discriminator.to_vec(),
                state_change: StateChangeEvent::Update,
                value,
            }));

        Ok(())
    }

    /// Initialize a deployed intrinsic's metadata vertex — the Rust port
    /// of Go `HypergraphState.Init` (hypergraph_state.go:531-630). Builds
    /// the `publicStateInformation` tree:
    ///   - `[0<<2]` consensus metadata sub-tree (sealed; empty for all
    ///     current intrinsics)
    ///   - `[1<<2]` sumcheck info sub-tree (sealed; empty)
    ///   - `[2<<2]` RDF schema, raw string bytes
    /// - `[(i+3)<<2]` each `additional_data[i]` with `i+3 >= 16`
    ///   (sealed). `additional_data[13]` → key `[0x40]` is the
    ///   intrinsic's configuration tree. Indices `i+3 < 16` are
    ///   reserved and MUST be `None`.
    /// - `0xff*32` the `intrinsic_type` (base domain), raw
    ///   then writes it as a vertex at `(domain, HYPERGRAPH_METADATA_ADDRESS)`
    ///   in the vertex-adds set. `domain` must be 32 bytes. The metadata
    ///   vertex is committed before serialization so the stored blob carries
    ///   node commitments (mirroring the existing deploy materialize path).
    #[allow(clippy::too_many_arguments)]
    pub fn init_metadata_vertex(
        &self,
        domain: &[u8],
        consensus_metadata: &mut VectorCommitmentTree,
        sumcheck_info: &mut VectorCommitmentTree,
        rdf_schema: &str,
        additional_data: &mut [Option<VectorCommitmentTree>],
        intrinsic_type: &[u8],
        frame_number: u64,
        prover: &(dyn InclusionProver + Sync),
    ) -> Result<()> {
        if domain.len() != 32 {
            return Err(QuilError::InvalidArgument(
                "init metadata vertex: domain must be 32 bytes".into(),
            ));
        }

        let mut public = VectorCommitmentTree::new();

        // Index 0 / 1: consensus + sumcheck sub-trees (empty today).
        seal_metadata_state_at_index(&mut public, consensus_metadata, 0, prover)?;
        seal_metadata_state_at_index(&mut public, sumcheck_info, 1, prover)?;

        // Index 2 (key [0x08]): RDF schema, raw bytes (nil commitment in Go).
        let rdf_bytes = rdf_schema.as_bytes();
        public
            .insert(&[2u8 << 2], rdf_bytes, &[], &BigInt::from(rdf_bytes.len()))
            .map_err(|e| QuilError::Internal(format!("init metadata: rdf insert: {e}")))?;

        // additionalData: indices 3..15 reserved (must be None), 16.. sealed.
        for (i, add) in additional_data.iter_mut().enumerate() {
            let index = i + 3;
            if index < 16 {
                if add.is_some() {
                    return Err(QuilError::InvalidArgument(
                        "init metadata vertex: reserved metadata index".into(),
                    ));
                }
                continue;
            }
            match add {
                Some(t) => seal_metadata_state_at_index(&mut public, t, index as u8, prover)?,
                None => {
                    return Err(QuilError::InvalidArgument(format!(
                        "init metadata vertex: nil additional data at index {index}"
                    )));
                }
            }
        }

        // Type-domain at key 0xff*32 (nil commitment in Go).
        public
            .insert(
                &[0xFFu8; 32],
                intrinsic_type,
                &[],
                &BigInt::from(intrinsic_type.len()),
            )
            .map_err(|e| QuilError::Internal(format!("init metadata: type-domain insert: {e}")))?;

        // Node commitments in the serialized blob are no longer KZG-computed
        // (retired — they are forest-irrelevant; the flattened leaf values, not
        // node commitments, form the state root). Serialize as-is.
        let public_blob = serialize_go_tree(public.root.as_ref())
            .map_err(|e| QuilError::Internal(format!("init metadata: serialize: {e}")))?;
        let va_disc = vertex_adds_discriminator()?;
        self.set(
            domain,
            &HYPERGRAPH_METADATA_ADDRESS,
            &va_disc,
            frame_number,
            public_blob,
        )?;
        Ok(())
    }

    /// Delete a state entry. Appends a delete event to the changeset.
    pub fn delete(
        &self,
        domain: &[u8],
        address: &[u8],
        discriminator: &[u8],
        _frame_number: u64,
    ) -> Result<()> {
        self.crdt
            .admit_trial_write([domain, address, discriminator], 64)?;
        self.changeset
            .lock()
            .unwrap()
            .push(ExecutionChange::State(StateChange {
                domain: domain.to_vec(),
                address: address.to_vec(),
                discriminator: discriminator.to_vec(),
                state_change: StateChangeEvent::Delete,
                value: Vec::new(),
            }));
        Ok(())
    }

    /// Atomically stage the accumulated changeset in the CRDT. Walks each change
    /// and applies it:
    /// - Create/Update on vertex_adds → `crdt.add_vertex`
    /// - Delete on vertex_removes → `crdt.remove_vertex`
    /// - Create/Update on hyperedge_adds → `crdt.add_hyperedge`
    /// - Delete on hyperedge_removes → `crdt.remove_hyperedge`
    ///
    /// Each change is gated by the CRDT's `covered_prefix`: vertices
    /// or hyperedges whose 64-byte id (`app || data`) doesn't begin
    /// with the configured nibble prefix are silently skipped. This
    /// mirrors the Go `coveredPrefix` short-circuit at
    /// `node/execution/state/hypergraph/hypergraph_state.go:78-80`,
    /// `:173-175`, `:250-252`, `:319-322` — without it, a node would
    /// accept vertices for shards it shouldn't store and produce
    /// roots that diverge from any peer that correctly drops them.
    ///
    /// A leader's trial of its own proposal can refuse it; the pending
    /// changes are then discarded.
    pub fn commit(&self) -> Result<()> {
        if let Err(stopped) = self.crdt.admit_trial_commit() {
            self.abort();
            return Err(stopped);
        }
        let va_disc = vertex_adds_discriminator()?;
        let vr_disc = vertex_removes_discriminator()?;
        let ha_disc = hyperedge_adds_discriminator()?;
        let hr_disc = hyperedge_removes_discriminator()?;

        let prefix = self.crdt.get_covered_prefix();

        let changeset = self.changeset.lock().unwrap();
        let mut mutations = Vec::new();
        for change in changeset.iter() {
            let change = match change {
                ExecutionChange::State(change) => change,
                ExecutionChange::Record(record) => {
                    mutations.push(quil_hypergraph::Mutation::Record(record));
                    continue;
                }
                ExecutionChange::SeatPart(_) => continue,
            };
            let loc = location_from_domain_address(&change.domain, &change.address)?;

            // covered_prefix gate — drop changes whose nibble path
            // doesn't begin with our prefix. Empty prefix accepts all.
            if !prefix.is_empty() {
                let id = loc.to_id();
                let path = get_full_path(&id);
                if path.len() < prefix.len() || path[..prefix.len()] != prefix[..] {
                    continue;
                }
            }

            if change.discriminator == va_disc.as_slice() {
                match change.state_change {
                    StateChangeEvent::Create
                    | StateChangeEvent::Update
                    | StateChangeEvent::Initialize => {
                        mutations.push(quil_hypergraph::Mutation::AddVertex(loc, &change.value));
                    }
                    StateChangeEvent::Delete => {}
                }
            } else if change.discriminator == vr_disc.as_slice() {
                mutations.push(quil_hypergraph::Mutation::RemoveVertex(loc));
            } else if change.discriminator == ha_disc.as_slice() {
                match change.state_change {
                    StateChangeEvent::Create
                    | StateChangeEvent::Update
                    | StateChangeEvent::Initialize => {
                        mutations.push(quil_hypergraph::Mutation::AddHyperedge(loc, &change.value));
                    }
                    StateChangeEvent::Delete => {}
                }
            } else if change.discriminator == hr_disc.as_slice() {
                mutations.push(quil_hypergraph::Mutation::RemoveHyperedge(loc));
            }
        }

        self.crdt.apply_mutations(&mutations)
    }

    /// Ancillary writes share the message savepoint and the durable frame batch.
    pub(crate) fn stage_records(
        &self,
        records: impl IntoIterator<Item = quil_types::store::RecordMutation>,
    ) {
        self.changeset
            .lock()
            .unwrap()
            .extend(records.into_iter().map(ExecutionChange::Record));
    }

    pub(crate) fn pending_records(&self) -> std::collections::BTreeMap<Vec<u8>, Option<Vec<u8>>> {
        let changeset = self.changeset.lock().unwrap();
        let mut records = self.crdt.staged_records();
        for change in changeset.iter() {
            if let ExecutionChange::Record(record) = change {
                records.insert(record.key.clone(), record.value.clone());
            }
        }
        records
    }

    pub(crate) fn get_record(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let changeset = self.changeset.lock().unwrap();
        for change in changeset.iter().rev() {
            if let ExecutionChange::Record(record) = change {
                if record.key == key {
                    return Ok(record.value.clone());
                }
            }
        }
        self.crdt_reads.fetch_add(1, Ordering::Relaxed);
        self.crdt.read_execution_record(key)
    }

    /// Report a storage seat part the current message applied. It leaves
    /// with a rollback past it, so only parts of steps that stand remain.
    pub(crate) fn note_seat_part(&self, part: quil_types::execution::SeatPartChange) {
        self.changeset
            .lock()
            .unwrap()
            .push(ExecutionChange::SeatPart(part));
    }

    /// The storage seat parts noted after `savepoint`, in order.
    pub fn seat_parts_since(&self, savepoint: usize) -> Vec<quil_types::execution::SeatPartChange> {
        let changeset = self.changeset.lock().unwrap();
        changeset
            .iter()
            .skip(savepoint)
            .filter_map(|change| match change {
                ExecutionChange::SeatPart(part) => Some(part.clone()),
                _ => None,
            })
            .collect()
    }

    /// Abort — discard all pending changes.
    pub fn abort(&self) {
        self.changeset.lock().unwrap().clear();
    }

    /// Discard changeset entries appended after `savepoint` (a value
    /// previously returned by [`changeset_len`]), undoing a single
    /// failed message's partial writes while preserving earlier
    /// accepted ones. A savepoint beyond the current length is a no-op.
    ///
    /// This is the rollback the execution engine needs when a token
    /// operation fails midway: e.g. a PoMW mint that decrements several
    /// prover balances via `set` and then hits a bad input would
    /// otherwise leave those decrements in the committed changeset.
    pub fn rollback_to(&self, savepoint: usize) {
        let mut cs = self.changeset.lock().unwrap();
        if savepoint < cs.len() {
            cs.truncate(savepoint);
        }
    }

    /// Number of pending changes.
    pub fn changeset_len(&self) -> usize {
        self.changeset.lock().unwrap().len()
    }

    /// Every pending state change, in application order.
    #[cfg(test)]
    pub(crate) fn state_changes(&self) -> Vec<StateEntry> {
        self.changeset
            .lock()
            .unwrap()
            .iter()
            .filter_map(|change| match change {
                ExecutionChange::State(change) => Some((
                    change.domain.clone(),
                    change.address.clone(),
                    change.discriminator.clone(),
                    change.value.clone(),
                )),
                _ => None,
            })
            .collect()
    }

    /// Snapshot staged vertex-adds writes for a domain in application order.
    /// Derived state (such as the coin accumulator) must include these writes
    /// before commit so it can be rolled back together with its source entries.
    pub(crate) fn pending_vertex_adds(&self, domain: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let disc = vertex_adds_discriminator()?;
        Ok(self
            .changeset
            .lock()
            .unwrap()
            .iter()
            .filter_map(|change| match change {
                ExecutionChange::State(change) => Some(change),
                _ => None,
            })
            .filter(|change| {
                change.domain == domain
                    && change.discriminator == disc
                    && matches!(
                        change.state_change,
                        StateChangeEvent::Create
                            | StateChangeEvent::Update
                            | StateChangeEvent::Initialize
                    )
            })
            .map(|change| (change.address.clone(), change.value.clone()))
            .collect())
    }
}

fn location_from_domain_address(domain: &[u8], address: &[u8]) -> Result<Location> {
    if domain.len() < 32 || address.len() < 32 {
        return Err(QuilError::InvalidArgument(
            "HypergraphState: domain and address must be at least 32 bytes".into(),
        ));
    }
    let mut app = [0u8; 32];
    let mut data = [0u8; 32];
    app.copy_from_slice(&domain[..32]);
    data.copy_from_slice(&address[..32]);
    Ok(Location {
        app_address: app,
        data_address: data,
    })
}

// =====================================================================
// In-memory HypergraphStore for use when RocksDB trait impl isn't ready
// =====================================================================

/// Minimal in-memory HypergraphStore. All writes are no-ops and all
/// reads return empty. Used as a placeholder until `RocksHypergraphStore`
/// implements the `HypergraphStore` trait.
pub struct InMemoryHypergraphStore {
    nodes: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
    per_vertex: std::sync::Mutex<std::collections::HashMap<(String, Vec<u8>), Vec<u8>>>,
}

impl Default for InMemoryHypergraphStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryHypergraphStore {
    pub fn new() -> Self {
        Self {
            nodes: std::sync::Mutex::new(std::collections::HashMap::new()),
            per_vertex: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }
    fn key(s: &str, p: &str, sk: &quil_types::store::ShardKey, k: &[u8]) -> String {
        format!("{}/{}/{:?}/{:?}", s, p, sk.l1, k)
    }
    fn scope(s: &str, p: &str, sk: &quil_types::store::ShardKey) -> String {
        format!("{}/{}/{:?}", s, p, sk.l1)
    }
}

struct NoopTxn;
impl quil_types::store::Transaction for NoopTxn {
    fn get(&self, _: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn set(&self, _: &[u8], _: &[u8]) -> Result<()> {
        Ok(())
    }
    fn commit(self: Box<Self>) -> Result<()> {
        Ok(())
    }
    fn delete(&self, _: &[u8]) -> Result<()> {
        Ok(())
    }
    fn abort(self: Box<Self>) -> Result<()> {
        Ok(())
    }
    fn new_iter(&self, _: &[u8], _: &[u8]) -> Result<Box<dyn quil_types::store::Iterator>> {
        Err(QuilError::Internal(
            "iterator not supported on in-memory state".into(),
        ))
    }
    fn delete_range(&self, _: &[u8], _: &[u8]) -> Result<()> {
        Ok(())
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl quil_types::store::HypergraphStore for InMemoryHypergraphStore {
    fn new_transaction(&self, _: bool) -> Result<Box<dyn quil_types::store::Transaction>> {
        Ok(Box::new(NoopTxn))
    }
    fn get_node_by_key(
        &self,
        s: &str,
        p: &str,
        sk: &quil_types::store::ShardKey,
        k: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        Ok(self
            .nodes
            .lock()
            .unwrap()
            .get(&Self::key(s, p, sk, k))
            .cloned())
    }
    fn get_node_by_path(
        &self,
        _: &str,
        _: &str,
        _: &quil_types::store::ShardKey,
        _: &[i32],
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn insert_node(
        &self,
        _: &dyn quil_types::store::Transaction,
        s: &str,
        p: &str,
        sk: &quil_types::store::ShardKey,
        k: &[u8],
        _: &[i32],
        d: &[u8],
    ) -> Result<()> {
        self.nodes
            .lock()
            .unwrap()
            .insert(Self::key(s, p, sk, k), d.to_vec());
        if k != [0xFFu8; 32] {
            self.per_vertex
                .lock()
                .unwrap()
                .insert((Self::scope(s, p, sk), k.to_vec()), d.to_vec());
        }
        Ok(())
    }
    fn save_root(
        &self,
        _: &dyn quil_types::store::Transaction,
        _: &str,
        _: &str,
        _: &quil_types::store::ShardKey,
        _: &[u8],
    ) -> Result<()> {
        Ok(())
    }
    fn delete_node(
        &self,
        _: &dyn quil_types::store::Transaction,
        _: &str,
        _: &str,
        _: &quil_types::store::ShardKey,
        _: &[u8],
        _: &[i32],
    ) -> Result<()> {
        Ok(())
    }
    fn set_covered_prefix(&self, _: &[i32]) -> Result<()> {
        Ok(())
    }
    fn set_shard_commit(
        &self,
        _: &dyn quil_types::store::Transaction,
        _: u64,
        _: &str,
        _: &str,
        _: &[u8],
        _: &[u8],
    ) -> Result<()> {
        Ok(())
    }
    fn get_shard_commit(&self, _: u64, _: &str, _: &str, _: &[u8]) -> Result<Vec<u8>> {
        Ok(vec![])
    }
    fn get_root_commits(
        &self,
        _: u64,
    ) -> Result<std::collections::HashMap<quil_types::store::ShardKey, Vec<Vec<u8>>>> {
        Ok(std::collections::HashMap::new())
    }
    fn load_vertex_underlying_raw(
        &self,
        s: &str,
        p: &str,
        sk: &quil_types::store::ShardKey,
        k: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        Ok(self
            .nodes
            .lock()
            .unwrap()
            .get(&Self::key(s, p, sk, k))
            .cloned())
    }
    fn save_vertex_underlying(
        &self,
        _txn: &dyn quil_types::store::Transaction,
        s: &str,
        p: &str,
        sk: &quil_types::store::ShardKey,
        k: &[u8],
        d: &[u8],
    ) -> Result<()> {
        self.nodes
            .lock()
            .unwrap()
            .insert(Self::key(s, p, sk, k), d.to_vec());
        self.per_vertex
            .lock()
            .unwrap()
            .insert((Self::scope(s, p, sk), k.to_vec()), d.to_vec());
        Ok(())
    }
    fn for_each_vertex_underlying(
        &self,
        s: &str,
        p: &str,
        sk: &quil_types::store::ShardKey,
        callback: &mut dyn FnMut(Vec<u8>, Vec<u8>),
    ) -> Result<usize> {
        let scope = Self::scope(s, p, sk);
        let mut count = 0usize;
        for ((sc, vk), v) in self.per_vertex.lock().unwrap().iter() {
            if sc == &scope {
                callback(vk.clone(), v.clone());
                count += 1;
            }
        }
        Ok(count)
    }
    fn apply_snapshot(&self, _: &str) -> Result<()> {
        Ok(())
    }
    fn set_alt_shard_commit(
        &self,
        _: &dyn quil_types::store::Transaction,
        _: u64,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &[u8],
    ) -> Result<()> {
        Ok(())
    }
    fn get_latest_alt_shard_commit(
        &self,
        _: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> {
        Ok((vec![], vec![], vec![], vec![]))
    }
    fn range_alt_shard_addresses(&self) -> Result<Vec<Vec<u8>>> {
        Ok(vec![])
    }
    fn reap_old_changesets(&self, _: &dyn quil_types::store::Transaction, _: u64) -> Result<()> {
        Ok(())
    }
    fn track_change(
        &self,
        _: &dyn quil_types::store::Transaction,
        _: &[u8],
        _: Option<&[u8]>,
        _: u64,
        _: &str,
        _: &str,
        _: &quil_types::store::ShardKey,
    ) -> Result<()> {
        Ok(())
    }
    fn get_changes(
        &self,
        _: u64,
        _: u64,
        _: &str,
        _: &str,
        _: &quil_types::store::ShardKey,
    ) -> Result<Vec<quil_types::store::ChangeRecord>> {
        Ok(vec![])
    }
    fn untrack_change(
        &self,
        _: &dyn quil_types::store::Transaction,
        _: &[u8],
        _: u64,
        _: &str,
        _: &str,
        _: &quil_types::store::ShardKey,
    ) -> Result<()> {
        Ok(())
    }
}

// =====================================================================
// Tests
// =====================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use quil_hypergraph::testing::MemStore;
    use quil_types::crypto::NoopInclusionProver;

    fn stub_state() -> HypergraphState {
        let crdt = Arc::new(HypergraphCrdt::new(
            Arc::new(MemStore::new()),
            Arc::new(NoopInclusionProver),
        ));
        HypergraphState::new(crdt)
    }

    fn domain() -> Vec<u8> {
        vec![0xAAu8; 32]
    }
    fn addr() -> Vec<u8> {
        vec![0xBBu8; 32]
    }

    // -----------------------------------------------------------------
    // Discriminators
    // -----------------------------------------------------------------

    #[test]
    fn discriminators_are_32_bytes_and_distinct() {
        let va = vertex_adds_discriminator().unwrap();
        let vr = vertex_removes_discriminator().unwrap();
        let ha = hyperedge_adds_discriminator().unwrap();
        let hr = hyperedge_removes_discriminator().unwrap();
        assert_eq!(va.len(), 32);
        assert_ne!(va, vr);
        assert_ne!(va, ha);
        assert_ne!(ha, hr);
    }

    #[test]
    fn discriminators_are_deterministic() {
        assert_eq!(
            vertex_adds_discriminator().unwrap(),
            vertex_adds_discriminator().unwrap()
        );
    }

    /// A seat part noted after a savepoint leaves with a rollback to it,
    /// as the writes it describes do; one noted before stays.
    #[test]
    fn a_rolled_back_seat_part_is_not_reported() {
        use quil_types::execution::{SeatPartChange, SeatPartKind};
        let s = stub_state();
        let part = |shard: u8| SeatPartChange {
            member: [7; 32],
            shard: vec![shard; 32],
            kind: SeatPartKind::Sealed,
            epoch: 1502,
            frame: 9_000,
        };
        s.note_seat_part(part(1));
        let savepoint = s.changeset_len();
        s.note_seat_part(part(2));
        assert_eq!(s.seat_parts_since(0), vec![part(1), part(2)], "premise");
        s.rollback_to(savepoint);
        assert_eq!(
            s.seat_parts_since(0),
            vec![part(1)],
            "SEAT-PART-ROLLBACK: a seat part noted past a savepoint survived a rollback to it"
        );
    }

    // -----------------------------------------------------------------
    // State operations
    // -----------------------------------------------------------------

    #[test]
    fn set_and_get_from_changeset() {
        let s = stub_state();
        let disc = vertex_adds_discriminator().unwrap();
        s.set(&domain(), &addr(), &disc, 1, b"data".to_vec())
            .unwrap();
        let val = s.get(&domain(), &addr(), &disc).unwrap();
        assert_eq!(val, Some(b"data".to_vec()));
    }

    #[test]
    fn get_returns_most_recent_change() {
        let s = stub_state();
        let disc = vertex_adds_discriminator().unwrap();
        s.set(&domain(), &addr(), &disc, 1, b"old".to_vec())
            .unwrap();
        s.set(&domain(), &addr(), &disc, 2, b"new".to_vec())
            .unwrap();
        assert_eq!(
            s.get(&domain(), &addr(), &disc).unwrap(),
            Some(b"new".to_vec())
        );
    }

    #[test]
    fn database_read_errors_stop_reads_but_writes_stage_without_reading() {
        let store = Arc::new(MemStore::new());
        let state = HypergraphState::new(Arc::new(HypergraphCrdt::new(
            store.clone(),
            Arc::new(NoopInclusionProver),
        )));
        let va = vertex_adds_discriminator().unwrap();
        let ha = hyperedge_adds_discriminator().unwrap();
        for disc in [va, ha] {
            for phase in ["adds", "removes"] {
                store.fail_vertex_reads(Some(phase));
                assert!(state.get(&domain(), &addr(), &disc).is_err());
                // A write reads nothing, so it stages the same change whether
                // or not the store can be read.
                state
                    .set(&domain(), &addr(), &disc, 1, b"data".to_vec())
                    .unwrap();
                assert_eq!(state.changeset_len(), 1);
                assert_eq!(
                    state.get(&domain(), &addr(), &disc).unwrap(),
                    Some(b"data".to_vec())
                );
                // Staging reads the entry's adds (a vertex) or tombstone (a
                // hyperedge): a store that cannot serve it stops the commit,
                // and the changeset stays for a retry.
                if (disc == va && phase == "adds") || (disc == ha && phase == "removes") {
                    assert!(state.commit().unwrap_err().is_execution_unavailable());
                    assert_eq!(state.changeset_len(), 1);
                }
                state.abort();
            }
            store.fail_vertex_reads(None);
            assert_eq!(state.get(&domain(), &addr(), &disc).unwrap(), None);
            state
                .set(&domain(), &addr(), &disc, 1, b"pending".to_vec())
                .unwrap();
            store.fail_vertex_reads(Some("adds"));
            assert_eq!(
                state.get(&domain(), &addr(), &disc).unwrap(),
                Some(b"pending".to_vec())
            );
            state.abort();
            assert!(state.get(&domain(), &addr(), &disc).is_err());
            store.fail_vertex_reads(None);
        }
    }

    /// Stage `value` as `set` did while it read the store to label the change:
    /// `Create` for an absent entry, `Update` for a present one.
    fn stage_labelled(
        state: &HypergraphState,
        address: &[u8],
        disc: &[u8],
        value: &[u8],
    ) -> StateChangeEvent {
        let loc = location_from_domain_address(&domain(), address).unwrap();
        let present = if disc == vertex_adds_discriminator().unwrap().as_slice() {
            state.crdt.get_vertex_data_checked(&loc).unwrap().is_some()
        } else {
            state
                .crdt
                .get_hyperedge_data_checked(&loc)
                .unwrap()
                .is_some()
        };
        let event = if present {
            StateChangeEvent::Update
        } else {
            StateChangeEvent::Create
        };
        state
            .changeset
            .lock()
            .unwrap()
            .push(ExecutionChange::State(StateChange {
                domain: domain(),
                address: address.to_vec(),
                discriminator: disc.to_vec(),
                state_change: event,
                value: value.to_vec(),
            }));
        event
    }

    #[test]
    fn set_commits_what_the_create_and_update_labels_committed() {
        // The same writes go to two stores: through `set`, and labelled as
        // `set` labelled them when it read the store. The first frame creates
        // every entry, the second updates them.
        let va = vertex_adds_discriminator().unwrap();
        let ha = hyperedge_adds_discriminator().unwrap();
        let (unread, labelled) = (stub_state(), stub_state());
        let addresses = [addr(), vec![0xBCu8; 32]];
        for (frame, value, label) in [
            (1u64, b"created".as_slice(), StateChangeEvent::Create),
            (2, b"updated".as_slice(), StateChangeEvent::Update),
        ] {
            for disc in [va, ha] {
                for address in &addresses {
                    unread
                        .set(&domain(), address, &disc, frame, value.to_vec())
                        .unwrap();
                    assert_eq!(stage_labelled(&labelled, address, &disc, value), label);
                }
            }
            assert_eq!(
                unread.pending_vertex_adds(&domain()).unwrap(),
                labelled.pending_vertex_adds(&domain()).unwrap(),
            );
            assert_eq!(
                unread.pending_vertex_adds(&domain()).unwrap().len(),
                addresses.len()
            );
            let mut roots = Vec::new();
            for state in [&unread, &labelled] {
                state.commit().unwrap();
                state.abort();
                roots.push(state.crdt.commit(frame).unwrap());
                for address in &addresses {
                    let loc = location_from_domain_address(&domain(), address).unwrap();
                    assert_eq!(
                        state.crdt.get_vertex_data_checked(&loc).unwrap().as_deref(),
                        Some(value)
                    );
                    assert_eq!(
                        state
                            .crdt
                            .get_hyperedge_data_checked(&loc)
                            .unwrap()
                            .as_deref(),
                        Some(value)
                    );
                }
            }
            assert_eq!(roots[0], roots[1], "frame {frame}");
        }
    }

    #[test]
    fn commit_failure_keeps_the_entire_changeset_out_of_crdt() {
        let store = Arc::new(MemStore::new());
        let crdt = Arc::new(HypergraphCrdt::new(
            store.clone(),
            Arc::new(NoopInclusionProver),
        ));
        let state = HypergraphState::new(crdt.clone());
        let first = Location {
            app_address: [7; 32],
            data_address: [8; 32],
        };
        let second = Location {
            app_address: [7; 32],
            data_address: [9; 32],
        };
        // Earlier accepted staging must survive a later batch failure.
        crdt.add_vertex(&first, b"earlier-accepted").unwrap();
        let va = vertex_adds_discriminator().unwrap();
        let ha = hyperedge_adds_discriminator().unwrap();
        state.stage_records([quil_types::store::RecordMutation {
            key: b"test/atomic-record".to_vec(),
            value: Some(vec![42]),
        }]);
        state
            .set(
                &first.app_address,
                &first.data_address,
                &va,
                1,
                b"replacement".to_vec(),
            )
            .unwrap();
        state
            .set(
                &second.app_address,
                &second.data_address,
                &ha,
                1,
                b"new-edge".to_vec(),
            )
            .unwrap();
        // Vertex preparation succeeds, then the hyperedge tombstone read fails.
        store.fail_vertex_reads(Some("removes"));
        assert!(state.commit().unwrap_err().is_execution_unavailable());
        assert_eq!(state.changeset_len(), 3);
        assert!(
            crdt.staged_records().is_empty(),
            "metadata cannot escape failed state staging"
        );
        store.fail_vertex_reads(None);
        assert_eq!(
            crdt.get_vertex_data_checked(&first).unwrap(),
            Some(b"earlier-accepted".to_vec())
        );
        assert_eq!(crdt.get_hyperedge_data_checked(&second).unwrap(), None);
        // Retry exactly the same changeset, without restaging it.
        state.commit().unwrap();
        assert_eq!(
            crdt.read_execution_record(b"test/atomic-record").unwrap(),
            Some(vec![42])
        );
        crdt.commit(1).unwrap();
        let reopened = HypergraphCrdt::new(store, Arc::new(NoopInclusionProver));
        assert_eq!(
            reopened.get_vertex_data_checked(&first).unwrap(),
            Some(b"replacement".to_vec())
        );
        assert_eq!(
            reopened.get_hyperedge_data_checked(&second).unwrap(),
            Some(b"new-edge".to_vec())
        );
    }

    #[test]
    fn get_missing_returns_none() {
        let s = stub_state();
        let disc = vertex_adds_discriminator().unwrap();
        assert_eq!(s.get(&domain(), &addr(), &disc).unwrap(), None);
    }

    #[test]
    fn delete_appends_to_changeset() {
        let s = stub_state();
        let disc = vertex_removes_discriminator().unwrap();
        s.delete(&domain(), &addr(), &disc, 1).unwrap();
        assert_eq!(s.changeset_len(), 1);
    }

    #[test]
    fn abort_clears_changeset() {
        let s = stub_state();
        let disc = vertex_adds_discriminator().unwrap();
        s.set(&domain(), &addr(), &disc, 1, b"data".to_vec())
            .unwrap();
        assert_eq!(s.changeset_len(), 1);
        s.abort();
        assert_eq!(s.changeset_len(), 0);
    }

    #[test]
    fn commit_applies_vertex_add_to_crdt() {
        let s = stub_state();
        let disc = vertex_adds_discriminator().unwrap();
        s.set(&domain(), &addr(), &disc, 1, b"vertex-data".to_vec())
            .unwrap();
        s.commit().unwrap();
        let loc = Location {
            app_address: [0xAAu8; 32],
            data_address: [0xBBu8; 32],
        };
        assert!(s.crdt.lookup_vertex(&loc));
    }

    #[test]
    fn commit_applies_vertex_remove_to_crdt() {
        let s = stub_state();
        let va_disc = vertex_adds_discriminator().unwrap();
        let vr_disc = vertex_removes_discriminator().unwrap();
        // First add
        s.set(&domain(), &addr(), &va_disc, 1, b"data".to_vec())
            .unwrap();
        s.commit().unwrap();
        let loc = Location {
            app_address: [0xAAu8; 32],
            data_address: [0xBBu8; 32],
        };
        assert!(s.crdt.lookup_vertex(&loc));
        // Then remove
        s.delete(&domain(), &addr(), &vr_disc, 2).unwrap();
        s.commit().unwrap();
        assert!(!s.crdt.lookup_vertex(&loc));
    }

    #[test]
    fn commit_applies_hyperedge_add() {
        let s = stub_state();
        let disc = hyperedge_adds_discriminator().unwrap();
        s.set(&domain(), &addr(), &disc, 1, b"edge".to_vec())
            .unwrap();
        s.commit().unwrap();
        let loc = Location {
            app_address: [0xAAu8; 32],
            data_address: [0xBBu8; 32],
        };
        assert!(s.crdt.lookup_hyperedge(&loc));
    }

    #[test]
    fn metadata_address_is_all_ff() {
        assert_eq!(HYPERGRAPH_METADATA_ADDRESS, [0xFFu8; 32]);
    }

    // -----------------------------------------------------------------
    // covered_prefix gate
    // -----------------------------------------------------------------

    #[test]
    fn covered_prefix_drops_out_of_prefix_vertices_silently() {
        let s = stub_state();

        // Set a non-empty covered_prefix that won't match our test address.
        // address = 0xAA*32 || 0xBB*32. The full nibble path begins with the
        // first 6 bits of 0xAA = 10101010 => first nibble = 101010 = 42.
        // Use a prefix whose first nibble is 0 — the path won't match.
        s.crdt.set_covered_prefix(&[0, 0, 0, 0]).unwrap();

        let disc = vertex_adds_discriminator().unwrap();
        s.set(&domain(), &addr(), &disc, 1, b"data".to_vec())
            .unwrap();
        // commit must NOT error and must NOT add the vertex (out of prefix).
        s.commit().unwrap();

        let loc = Location {
            app_address: [0xAAu8; 32],
            data_address: [0xBBu8; 32],
        };
        assert!(
            !s.crdt.lookup_vertex(&loc),
            "out-of-prefix vertex was wrongly added"
        );

        // Now switch to a matching prefix. First nibble of 0xAA is 42 (0b101010).
        s.crdt.set_covered_prefix(&[42]).unwrap();
        // Re-issue the change (commit consumed the changeset's intent but
        // doesn't drain it — set up a fresh state object to keep the test
        // explicit).
        let s2 = stub_state();
        s2.crdt.set_covered_prefix(&[42]).unwrap();
        s2.set(&domain(), &addr(), &disc, 1, b"data".to_vec())
            .unwrap();
        s2.commit().unwrap();
        assert!(
            s2.crdt.lookup_vertex(&loc),
            "in-prefix vertex should be added"
        );
    }

    #[test]
    fn full_domain_coverage_excludes_subtree_and_other_domain_prefixes() {
        let s = stub_state();
        let domain = [0xAA; 32];
        let path = quil_tries::get_full_path(&domain);
        let complete_groups = domain.len() * 8 / quil_tries::BRANCH_BITS;
        for length in 0..=complete_groups {
            s.crdt.set_covered_prefix(&path[..length]).unwrap();
            s.require_full_domain_coverage(&domain).unwrap();
        }
        s.crdt
            .set_covered_prefix(&path[..complete_groups + 1])
            .unwrap();
        assert!(s.require_full_domain_coverage(&domain).is_err());
        s.crdt.set_covered_prefix(&[0]).unwrap();
        assert!(s.require_full_domain_coverage(&domain).is_err());
        s.crdt.set_covered_prefix(&[]).unwrap();
        s.require_full_domain_coverage(&crate::domains::GLOBAL)
            .unwrap();
    }
}
