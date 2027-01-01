//! Local execution provenance. This record is not a consensus certificate and
//! does not authorize selecting or finalizing a frame by itself.
use super::*;
use prost::Message;
use quil_types::consensus::epoch_length_frames;
use quil_types::proto::global::GlobalFrame;
use sha2::{Digest, Sha256};

const VERSION: u8 = 2;
/// Receipts whose state summary also bound bucket roots and world size. They
/// are read as absent: the certified canonical head then serves as the base.
const LEGACY_VERSION: u8 = 1;
const ENCODED_LEN: usize = 1 + 8 + 32 + 32 + 32;

/// What startup did with an unfinished-execution marker for a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnfinishedExecution {
    /// Its state batch never landed; the frame executes again.
    NotApplied(u64),
    /// Its state batch landed with the cursor.
    Applied(u64),
    /// The same, and a pull of the prover tree wrote part of it since
    /// ([`FrameMaterializer::prover_tree_unfinished`]): the frame's hold
    /// ended without its boundary pass and with no root recorded.
    PartlyPulled(u64),
}

/// What [`FrameMaterializer::adopt_reconciled_head`] did with the head a
/// verified prover-tree reconcile synced to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconciledHead {
    /// GLOBAL execution holds this frame (at its epoch boundary pass, while
    /// it waits for a proof check, or its unfinished-execution marker
    /// stands): nothing was recorded, and the reconcile is retried once the
    /// hold ends.
    Held(u64),
    /// The synced state is of a frame below the cursor, here: the frames
    /// between are not in it. Nothing was recorded, and only a pull of the
    /// cursor's state or a later one is adopted.
    Behind { cursor: u64 },
    /// The tree here is no longer the one that was synced: a frame executed
    /// on it, or another change replaced it, before the adoption. Nothing was
    /// recorded.
    Replaced { cursor: u64 },
    /// The durable cursor moved from `from` to `to` (equal when the head is
    /// at it), with the boundary-pass marker naming `to`'s epoch.
    Adopted { from: u64, to: u64 },
}

/// An unfinished-execution marker resolved: the outcome, the durable cursor
/// and the marker.
type Unfinished = (UnfinishedExecution, u64, GlobalExecutionCheckpoint);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalExecutionCheckpoint {
    frame_number: u64,
    frame_identity: [u8; 32],
    input_hash: [u8; 32],
    state_hash: [u8; 32],
}

fn unavailable(message: &str) -> QuilError {
    QuilError::ExecutionUnavailable(message.into())
}

impl GlobalExecutionCheckpoint {
    /// The GLOBAL frame whose missing record failed the execution this
    /// unfinished marker is for. A marker has no state yet to hash, so the
    /// number takes the first bytes of that field, zero where none is named.
    fn missing_record(&self) -> Option<u64> {
        let number = u64::from_be_bytes(self.state_hash[..8].try_into().unwrap());
        (number != 0).then_some(number)
    }

    pub fn frame_number(&self) -> u64 {
        self.frame_number
    }
    pub fn frame_identity(&self) -> [u8; 32] {
        self.frame_identity
    }

    /// Match the executed header and ordered request body. Authentication of
    /// this input, its ancestry and consensus coordinates is a separate check.
    /// Different certificates for the same executed input remain equivalent.
    pub fn matches_frame(&self, frame: &GlobalFrame) -> Result<bool> {
        let input = Self::for_frame(frame)?;
        Ok(self.frame_number == input.frame_number
            && self.frame_identity == input.frame_identity
            && self.input_hash == input.input_hash)
    }

    fn for_frame(frame: &GlobalFrame) -> Result<Self> {
        let mut header = frame
            .header
            .clone()
            .ok_or_else(|| unavailable("execution input has no header"))?;
        let identity = quil_crypto::poseidon::hash_bytes_to_32(&header.output)
            .map_err(|_| unavailable("execution input has no identity"))?;
        // This carrier changes when consensus attaches or replaces a valid
        // finalization certificate; it never changes execution of the frame.
        header.public_key_signature_bls48581 = None;
        let mut hash = Sha256::new();
        hash.update(b"quil/global-execution-input/v1");
        let header_bytes = header.encode_to_vec();
        hash.update((header_bytes.len() as u64).to_be_bytes());
        hash.update(header_bytes);
        hash.update((frame.requests.len() as u64).to_be_bytes());
        // Bound transient encoding to one bundle rather than another full
        // copy of the frame. Owning branches check their input budget first.
        for bundle in &frame.requests {
            let bytes = bundle.encode_to_vec();
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        }
        Ok(Self {
            frame_number: header.frame_number,
            frame_identity: identity,
            input_hash: hash.finalize().into(),
            state_hash: [0; 32],
        })
    }

    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(ENCODED_LEN);
        bytes.push(VERSION);
        bytes.extend_from_slice(&self.frame_number.to_be_bytes());
        bytes.extend_from_slice(&self.frame_identity);
        bytes.extend_from_slice(&self.input_hash);
        bytes.extend_from_slice(&self.state_hash);
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Option<Self>> {
        if bytes.len() == ENCODED_LEN && bytes[0] == LEGACY_VERSION {
            return Ok(None);
        }
        if bytes.len() != ENCODED_LEN || bytes[0] != VERSION {
            return Err(unavailable("invalid GLOBAL execution checkpoint"));
        }
        Ok(Some(Self {
            frame_number: u64::from_be_bytes(bytes[1..9].try_into().unwrap()),
            frame_identity: bytes[9..41].try_into().unwrap(),
            input_hash: bytes[41..73].try_into().unwrap(),
            state_hash: bytes[73..105].try_into().unwrap(),
        }))
    }
}

/// Binds the GLOBAL-owned prover tree. Bucket roots and world size also cover
/// application data that archives ingest between GLOBAL frames, so binding
/// them would invalidate the receipt on the first state-changing ingest and
/// halt GLOBAL. Incomplete bucket state is still refused.
fn state_hash(crdt: &quil_hypergraph::HypergraphCrdt) -> Result<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(b"quil/global-execution-state/v2");
    for phase in 0..4 {
        hash.update(crdt.current_forest_phase_root(&[0xff; 32], phase)?);
    }
    crdt.global_commitments_checked()?;
    Ok(hash.finalize().into())
}

pub(super) fn read_completed(
    store: &dyn HypergraphStore,
    crdt: &quil_hypergraph::HypergraphCrdt,
    cursor: u64,
) -> Result<Option<GlobalExecutionCheckpoint>> {
    let txn = store.new_transaction(false)?;
    let pending = txn.get(&quil_store::encoding::global_execution_pending_key())?;
    let bytes = txn.get(&quil_store::encoding::global_execution_checkpoint_key())?;
    txn.abort()?;
    if pending.is_some() {
        return Err(unavailable("unfinished GLOBAL execution requires recovery"));
    }
    let Some(bytes) = bytes else { return Ok(None) };
    let Some(checkpoint) = GlobalExecutionCheckpoint::decode(&bytes)? else {
        return Ok(None);
    };
    if checkpoint.frame_number != cursor || checkpoint.state_hash != state_hash(crdt)? {
        // The prover tree changed outside execution: a peer reconcile after a
        // divergence, or a state jump. The receipt no longer describes this
        // state. Refusing on it wedges reconciled archives (GLOBAL halts once
        // two of four have reconciled); instead the certified head serves
        // as the base, and its next certified child authenticates the state.
        tracing::warn!(
            cursor,
            receipt = checkpoint.frame_number,
            "GLOBAL execution receipt no longer matches the prover tree; treating it as absent"
        );
        return Ok(None);
    }
    Ok(Some(checkpoint))
}

impl FrameMaterializer {
    fn checkpoint_store_available(&self) -> Result<bool> {
        let Some(identity) = self.hypergraph.backing_store_identity() else {
            return Ok(false);
        };
        if self.hypergraph_store.backing_store_identity().as_ref() != Some(&identity)
            || self.clock_store.backing_store_identity().as_ref() != Some(&identity)
        {
            return Err(unavailable(
                "GLOBAL checkpoint providers do not share the execution store",
            ));
        }
        Ok(true)
    }

    /// Whether an in-place execution began and did not finish. In the process
    /// it failed in, its mutations stay staged, and any later commit would
    /// publish them without the cursor.
    pub fn execution_unfinished(&self) -> bool {
        self.ensure_no_pending_execution().is_err()
    }

    /// Write the record frame `number` failed for in place into its
    /// unfinished-execution marker: only a restart undoes that failure, and
    /// the next process must wait for the record, not fail the same way.
    pub(super) fn mark_missing_record(&self, number: u64) {
        let missing = *self.missing_record.lock().unwrap();
        let Some((_, missing)) = missing.filter(|(failed, _)| *failed == number) else {
            return;
        };
        let marked = (|| -> Result<()> {
            if !self.checkpoint_store_available()? {
                return Ok(());
            }
            let key = quil_store::encoding::global_execution_pending_key();
            let txn = self.hypergraph_store.new_transaction(false)?;
            let pending = match txn.get(&key)? {
                Some(bytes) => GlobalExecutionCheckpoint::decode(&bytes)?,
                None => None,
            };
            let Some(mut pending) = pending.filter(|marker| marker.frame_number == number) else {
                return txn.abort();
            };
            pending.state_hash[..8].copy_from_slice(&missing.to_be_bytes());
            txn.set(&key, &pending.encode())?;
            txn.commit()
        })();
        if let Err(error) = marked {
            warn!(
                frame = number, missing, %error,
                "the record a failed GLOBAL execution needs was not noted for the restart"
            );
        }
    }

    pub(super) fn ensure_no_pending_execution(&self) -> Result<()> {
        if self.checkpoint_store_available()?
            && self
                .hypergraph
                .read_execution_record(&quil_store::encoding::global_execution_pending_key())?
                .is_some()
        {
            return Err(unavailable(
                "unfinished GLOBAL execution requires recovery before retry",
            ));
        }
        Ok(())
    }

    /// Whether a pull of the prover tree wrote part of it and none since left
    /// it whole. No frame executes on such a tree, here or on a branch; only
    /// a pull that ends whole lifts that, so [`Self::execution_held_frame`],
    /// which holds the pulls back, does not name it.
    pub fn prover_tree_unfinished(&self) -> Result<bool> {
        Ok(self.checkpoint_store_available()? && self.hypergraph.prover_tree_unfinished()?)
    }

    /// Refuse an execution in place on a partly pulled prover tree.
    pub(super) fn ensure_whole_prover_tree(&self) -> Result<()> {
        if self.prover_tree_unfinished()? {
            self.prover_tree_refused.store(true, Ordering::SeqCst);
            return Err(unavailable(
                "the prover tree is partly pulled; execution waits for a pull that ends whole",
            ));
        }
        Ok(())
    }

    /// Withdraw the marker of an execution refused before it staged anything.
    pub(super) fn withdraw_execution_checkpoint(
        &self,
        checkpoint: Option<&GlobalExecutionCheckpoint>,
    ) -> Result<()> {
        if checkpoint.is_none() {
            return Ok(());
        }
        let txn = self.hypergraph_store.new_transaction(false)?;
        txn.delete(&quil_store::encoding::global_execution_pending_key())?;
        txn.commit()
    }

    /// The frame the unfinished-execution marker names, if one stands.
    pub(super) fn unfinished_execution_frame(&self) -> Result<Option<u64>> {
        if !self.checkpoint_store_available()? {
            return Ok(None);
        }
        let Some(pending) = self
            .hypergraph
            .read_execution_record(&quil_store::encoding::global_execution_pending_key())?
        else {
            return Ok(None);
        };
        GlobalExecutionCheckpoint::decode(&pending)?
            .map(|marked| Some(marked.frame_number))
            .ok_or_else(|| unavailable("unfinished GLOBAL execution marker has a retired encoding"))
    }

    /// The frame the unfinished-execution marker names, if one stands
    /// (`u64::MAX`: a marker of a retired encoding, which names none).
    pub(super) fn standing_marker(&self) -> Result<Option<u64>> {
        let pending = self
            .hypergraph
            .read_execution_record(&quil_store::encoding::global_execution_pending_key())?;
        pending
            .map(|pending| {
                Ok(GlobalExecutionCheckpoint::decode(&pending)?
                    .map_or(u64::MAX, |marked| marked.frame_number))
            })
            .transpose()
    }

    /// The frame GLOBAL execution holds, for which no pull of the prover tree
    /// starts: at its epoch boundary pass, while it waits for a proof check,
    /// or by an unfinished-execution marker nothing here is resolving. What a
    /// pull that ran already does with a hold is
    /// [`Self::adopt_reconciled_head`]'s. Every execution in place writes that
    /// marker while it runs, so no marker is reported while the frame lock is
    /// taken; the other two are, whoever has the lock.
    pub fn execution_held_frame(&self) -> Option<u64> {
        if let Some(frame) = self
            .boundary_held_frame()
            .or_else(|| self.proof_held_frame())
        {
            return Some(frame);
        }
        let _idle = self.frame_execution.try_lock().ok()?;
        self.standing_marker().ok().flatten()
    }

    /// Resolve the unfinished-execution marker a process leaves when it stops
    /// inside the in-place path. Call at startup, before any execution.
    ///
    /// A frame's execution state and its cursor land in one batch, so the
    /// durable cursor says whether that batch did: one below the marked frame
    /// ([`UnfinishedExecution::NotApplied`], the frame runs again) or at it
    /// ([`UnfinishedExecution::Applied`]; effects after that batch, such as an
    /// eviction flush, may be missing). Any other cursor is refused. An
    /// applied epoch boundary frame runs its boundary pass here, on the state
    /// it committed, before the marker clears: that pass runs at no other
    /// frame, and its marker tells which of its stages already landed. An
    /// applied frame is then completed as a normal run completes it
    /// ([`Self::complete_frame`]); its receipt alone is not written, since
    /// the state was not produced in one run: the next certified frame
    /// authenticates it.
    ///
    /// On a partly pulled prover tree an applied frame is not completed
    /// ([`UnfinishedExecution::PartlyPulled`]): the pass would run on the
    /// state of no frame. Its marker clears, so that a pull can end whole;
    /// the state that pull brings holds the pass, and its adoption records
    /// the root ([`Self::adopt_reconciled_head`]).
    ///
    /// The completed receipt is kept only while it still describes the state
    /// at the cursor (as [`read_completed`] judges it). Otherwise the store is
    /// left receipt-less, the state older stores already have: publication
    /// then requires a certified child's parent roots to equal the local state,
    /// and a mismatch takes the existing reconcile. That also covers mutations
    /// a failed attempt staged and a later commit published without its
    /// cursor. Refused while this process still holds staged mutations.
    ///
    /// The record the frame failed for, if any, is awaited again
    /// ([`Self::awaited_record`]).
    pub fn recover_unfinished_execution(&self) -> Result<Option<UnfinishedExecution>> {
        let _execution = self
            .frame_execution
            .lock()
            .map_err(|_| unavailable("materializer frame lock poisoned"))?;
        let _named = self.name_frame_lock(
            "unfinished-execution recovery",
            self.last_materialized_frame(),
        );
        if !self.checkpoint_store_available()? {
            return Ok(None);
        }
        let _forest = self.hypergraph.lock_forest_writes();
        let txn = self.hypergraph_store.new_transaction(false)?;
        let pending_key = quil_store::encoding::global_execution_pending_key();
        let resolved = (|| -> Result<Option<Unfinished>> {
            let Some(pending) = txn.get(&pending_key)? else {
                return Ok(None);
            };
            let Some(marked) = GlobalExecutionCheckpoint::decode(&pending)? else {
                return Err(unavailable(
                    "unfinished GLOBAL execution marker has a retired encoding",
                ));
            };
            let frame = marked.frame_number;
            if self.hypergraph.has_staged_mutations() {
                return Err(QuilError::ExecutionUnavailable(format!(
                    "unfinished GLOBAL execution of frame {frame}: this process still holds its \
                     staged mutations; restart to recover"
                )));
            }
            let cursor = match txn.get(&quil_store::encoding::global_materialized_cursor_key())? {
                None => 0,
                Some(bytes) => u64::from_be_bytes(
                    bytes
                        .as_slice()
                        .try_into()
                        .map_err(|_| unavailable("malformed GLOBAL materialized cursor"))?,
                ),
            };
            if cursor.checked_add(1) == Some(frame) {
                Ok(Some((
                    UnfinishedExecution::NotApplied(frame),
                    cursor,
                    marked,
                )))
            } else if cursor == frame {
                let outcome = if self.prover_tree_unfinished()? {
                    UnfinishedExecution::PartlyPulled(frame)
                } else {
                    UnfinishedExecution::Applied(frame)
                };
                Ok(Some((outcome, cursor, marked)))
            } else {
                Err(QuilError::ExecutionUnavailable(format!(
                    "unfinished GLOBAL execution of frame {frame} does not match the cursor \
                     {cursor}; the state must be resynced"
                )))
            }
        })();
        txn.abort()?;
        let Some((outcome, cursor, marked)) = resolved? else {
            return Ok(None);
        };
        let frame = match outcome {
            UnfinishedExecution::NotApplied(frame)
            | UnfinishedExecution::Applied(frame)
            | UnfinishedExecution::PartlyPulled(frame) => frame,
        };
        let mut receipt_holds = false;
        let mut settle = || -> Result<()> {
            receipt_holds = self.clear_unfinished_execution(cursor)?;
            Ok(())
        };
        match outcome {
            // The frame runs again, and completes then.
            UnfinishedExecution::NotApplied(_) => {
                settle()?;
                if let Some(missing) = marked.missing_record() {
                    *self.missing_record.lock().unwrap() = Some((frame, missing));
                }
                self.last_materialized_frame
                    .fetch_max(cursor, Ordering::SeqCst);
            }
            UnfinishedExecution::Applied(_) => {
                let mut stages = FrameStages::start_recovery(frame);
                self.boundary_pass_after_restart(frame)?;
                // The body is read for its alt shard records alone.
                stages.enter(Stage::AltShards);
                let input = self.unfinished_input(&marked);
                self.complete_frame(frame, input.as_ref(), Some(&mut stages), settle)?;
                stages.completed();
            }
            UnfinishedExecution::PartlyPulled(_) => {
                settle()?;
                self.last_materialized_frame
                    .fetch_max(cursor, Ordering::SeqCst);
                warn!(
                    frame,
                    scope = "this node",
                    action = "none while a prover tree pull completes",
                    "ended the hold of a GLOBAL frame without its epoch boundary pass: the prover \
                     tree is partly pulled, and the pull that ends whole brings that pass"
                );
                return Ok(Some(outcome));
            }
        }
        warn!(
            frame, cursor, receipt_kept = receipt_holds, ?outcome,
            "recovered unfinished GLOBAL execution; the next certified frame authenticates the state"
        );
        Ok(Some(outcome))
    }

    /// Adopt the state a verified prover-tree reconcile left in the forest,
    /// which is the state after `head`, if each non-empty root of `pins`, by
    /// phase, is still the live tree's: in one store batch, move the durable
    /// cursor up to `head` and mark the boundary pass of the cursor's epoch
    /// done, then record the live prover root at the cursor (the vote gate
    /// and the next frame's check read it there). The synced state already
    /// holds that pass; a marker left from this node's own run would describe
    /// a state it no longer has.
    ///
    /// Nothing is recorded while GLOBAL execution holds a frame, at its
    /// epoch boundary pass or by its unfinished-execution marker: moving the
    /// cursor past it leaves the marker naming a frame the cursor no longer
    /// matches, which no retry or restart then recovers. The caller tries
    /// again after the hold ends. Runs under the frame lock, so no frame
    /// executes meanwhile.
    ///
    /// No pull starts while a frame waits for a proof check
    /// ([`Self::execution_held_frame`]), so one that waits now came to it
    /// during the pull and left nothing behind yet. What the synced state
    /// holds decides:
    /// - the frame itself: the cursor moves past it, which ends its wait.
    ///   Refused, it would execute a second time, on a tree it is part of.
    /// - the frame's parent and no more: the frame goes on waiting, and
    ///   executes on that state.
    /// - less than its parent, as the cursor is above `head`: nothing is
    ///   adopted, and the next reconcile follows the frame.
    ///
    /// With no frame held, a state below the cursor is not adopted either: the
    /// cursor would name frames the tree lacks. The next frame's header refutes
    /// that tree, and the frame waits for the pull its own header pins
    /// ([`Self::awaits_reconcile`]).
    ///
    /// Whatever is refused, the pull replaced the tree already: the live root
    /// is recorded at the cursor in place of the old tree's, which the next
    /// frame's check and the vote gate would otherwise pass on.
    ///
    /// The shard sessions sealed in the frames passed over are recorded
    /// first, so a crash before the cursor moves adopts and records again.
    pub fn adopt_reconciled_head(&self, head: u64, pins: [&[u8]; 4]) -> Result<ReconciledHead> {
        let _execution = self
            .frame_execution
            .lock()
            .map_err(|_| unavailable("materializer frame lock poisoned"))?;
        let _named = self.name_frame_lock("prover tree reconcile", head);
        // A wait for a proof check begins under this lock too.
        let waits_above = self
            .proof_held_frame()
            .filter(|&frame| frame > head.saturating_add(1));
        if let Some(frame) = self.boundary_held_frame().or(waits_above) {
            return self.refuse_reconciled(ReconciledHead::Held(frame));
        }
        if let Some(frame) = self.standing_marker()? {
            return self.refuse_reconciled(ReconciledHead::Held(frame));
        }
        let cursor_key = quil_store::encoding::global_materialized_cursor_key();
        let cursor = self.hypergraph.read_frame_cursor(&cursor_key)?;
        if head < cursor {
            return self.refuse_reconciled(ReconciledHead::Behind { cursor });
        }
        self.index_passed_over_seals(cursor, head);
        let forest = self.hypergraph.lock_forest_writes();
        if !self.holds_pinned_roots(pins)? {
            drop(forest);
            return self.refuse_reconciled(ReconciledHead::Replaced { cursor });
        }
        let txn = self.hypergraph_store.new_transaction(false)?;
        let from = match txn.get(&cursor_key)? {
            None => 0,
            Some(bytes) => u64::from_be_bytes(
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| unavailable("malformed GLOBAL materialized cursor"))?,
            ),
        };
        let to = from.max(head);
        if to > from {
            txn.set(&cursor_key, &to.to_be_bytes())?;
        }
        txn.set(
            &quil_store::encoding::global_boundary_pass_key(),
            &quil_execution::prover_registry::boundary_pass_marker(
                quil_types::consensus::epoch_for_frame(to),
                quil_execution::prover_registry::BOUNDARY_PASS_PENALTIES
                    | quil_execution::prover_registry::BOUNDARY_PASS_EVICTIONS,
            ),
        )?;
        txn.commit()?;
        drop(forest);
        self.last_materialized_frame.fetch_max(to, Ordering::SeqCst);
        self.record_current_prover_root();
        self.reconcile_wait.lock().unwrap().adopted();
        if let Some(cf) = &self.current_frame {
            cf.materialize(to);
        }
        Ok(ReconciledHead::Adopted { from, to })
    }

    /// Nothing is adopted of a pulled state, for `refusal`; the live root
    /// replaces the one recorded at the cursor. Not while the cursor in memory
    /// is behind the store's: a frame is being finished then, which records its
    /// own root.
    fn refuse_reconciled(&self, refusal: ReconciledHead) -> Result<ReconciledHead> {
        let cursor_key = quil_store::encoding::global_materialized_cursor_key();
        if self.hypergraph.read_frame_cursor(&cursor_key)? == self.last_materialized_frame() {
            self.record_current_prover_root();
        }
        Ok(refusal)
    }

    /// Whether the live prover tree has each root `pins` names, by phase; an
    /// empty one names none.
    fn holds_pinned_roots(&self, pins: [&[u8]; 4]) -> Result<bool> {
        // An empty phase has either root.
        let filled =
            |root: &[u8]| *root != [0; 32] && *root != quil_forest::subtree_proof::EMPTY_ROOT;
        for (phase, pin) in pins.into_iter().enumerate() {
            if pin.is_empty() {
                continue;
            }
            let live = self
                .hypergraph
                .current_forest_phase_root(&[0xff; 32], phase)?;
            if *pin != live && (filled(pin) || filled(&live)) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Index or record the shard sessions sealed in the GLOBAL frames above
    /// `from` through `to`, which this node adopts the state after instead of
    /// executing them. Only an epoch of them is read, the latest: older seals
    /// are left to a lookup's own search, as is a frame not stored here. A
    /// failure costs that lookup, never the adoption.
    fn index_passed_over_seals(&self, from: u64, to: u64) {
        if !self.archive_mode || to <= from {
            return;
        }
        let read_from = (from + 1).max((to + 1).saturating_sub(epoch_length_frames()));
        let mut absent = 0u64;
        for number in read_from..=to {
            let Ok(frame) = self.clock_store.get_global_clock_frame(number) else {
                absent += 1;
                continue;
            };
            let indexed = self.index_sealed_roots(number, Some(&frame));
            crate::bounded_warn::note_retry(SEALED_ROOTS, number, indexed.as_ref().err());
        }
        let unread = read_from - from - 1;
        if absent + unread > 0 {
            warn!(
                from,
                to,
                absent,
                unread,
                bound_frames = epoch_length_frames(),
                "shard sessions sealed in GLOBAL frames this archive passed over unread are not \
                 indexed; successors that start late may need another archive for their state"
            );
        }
    }

    /// The stored frame `marked` names, whose body holds the records its
    /// completion writes. Without it they are left out and the frame still
    /// completes: no root covers them.
    fn unfinished_input(&self, marked: &GlobalExecutionCheckpoint) -> Option<GlobalFrame> {
        let frame = marked.frame_number;
        let stored = self
            .clock_store
            .get_global_clock_frame(frame)
            .and_then(|stored| Ok(marked.matches_frame(&stored)?.then_some(stored)));
        match stored {
            Ok(Some(stored)) => Some(stored),
            other => {
                warn!(
                    frame,
                    error = ?other.err(),
                    scope = "this node",
                    action = "none: no root covers these records",
                    "the unfinished frame's body is not stored; its alt shard records, if any, \
                     are not written"
                );
                None
            }
        }
    }

    /// Whether no completed receipt describes the live prover tree at the
    /// cursor: this node did not execute it. A pull and the adoption of its
    /// head leave the receipt of the frame executed before them. An unfinished
    /// execution is no matter here. `false` on a store that keeps no receipts.
    pub(super) fn tree_lacks_receipt(&self) -> Result<bool> {
        if !self.checkpoint_store_available()? {
            return Ok(false);
        }
        let txn = self.hypergraph_store.new_transaction(false)?;
        let bytes = txn.get(&quil_store::encoding::global_execution_checkpoint_key())?;
        txn.abort()?;
        let receipt = match bytes {
            None => None,
            Some(bytes) => GlobalExecutionCheckpoint::decode(&bytes)?,
        };
        Ok(!receipt.is_some_and(|receipt| {
            receipt.frame_number == self.last_materialized_frame()
                && state_hash(&self.hypergraph).is_ok_and(|state| state == receipt.state_hash)
        }))
    }

    /// Delete the unfinished-execution marker, and the completed receipt
    /// unless it describes the state at `cursor`; returns whether it does (or
    /// none stands).
    fn clear_unfinished_execution(&self, cursor: u64) -> Result<bool> {
        let txn = self.hypergraph_store.new_transaction(false)?;
        let receipt_key = quil_store::encoding::global_execution_checkpoint_key();
        let receipt_holds = match txn.get(&receipt_key)? {
            None => true,
            Some(bytes) => GlobalExecutionCheckpoint::decode(&bytes)?.is_some_and(|receipt| {
                receipt.frame_number == cursor
                    && state_hash(&self.hypergraph).is_ok_and(|state| state == receipt.state_hash)
            }),
        };
        if !receipt_holds {
            txn.delete(&receipt_key)?;
        }
        txn.delete(&quil_store::encoding::global_execution_pending_key())?;
        txn.commit()?;
        Ok(receipt_holds)
    }

    pub(super) fn verify_execution_replay(&self, frame: &GlobalFrame, cursor: u64) -> Result<()> {
        if !self.checkpoint_store_available()? {
            return Ok(());
        }
        let _guard = self.hypergraph.lock_forest_writes();
        let Some(checkpoint) =
            read_completed(self.hypergraph_store.as_ref(), &self.hypergraph, cursor)?
        else {
            // A legacy cursor still lacks identity evidence. Skipping it does
            // not create a completion record or authorize a selected parent.
            return Ok(());
        };
        if frame
            .header
            .as_ref()
            .is_some_and(|h| h.frame_number == cursor)
            && !checkpoint.matches_frame(frame)?
        {
            return Err(unavailable(
                "GLOBAL replay differs from the completed execution input",
            ));
        }
        Ok(())
    }

    pub(super) fn begin_execution_checkpoint(
        &self,
        frame: &GlobalFrame,
    ) -> Result<Option<GlobalExecutionCheckpoint>> {
        // Legacy/nonpersistent test adapters cannot supply an execution-bound
        // checkpoint. They keep their existing behavior and never get one.
        if !self.checkpoint_store_available()? {
            return Ok(None);
        }
        let checkpoint = GlobalExecutionCheckpoint::for_frame(frame)?;
        let txn = self.hypergraph_store.new_transaction(false)?;
        let key = quil_store::encoding::global_execution_pending_key();
        if txn.get(&key)?.is_some() {
            return Err(unavailable(
                "unfinished GLOBAL execution requires recovery before retry",
            ));
        }
        txn.set(&key, &checkpoint.encode())?;
        txn.commit()?;
        Ok(Some(checkpoint))
    }

    pub(super) fn finish_execution_checkpoint(
        &self,
        checkpoint: Option<GlobalExecutionCheckpoint>,
    ) -> Result<()> {
        let Some(mut checkpoint) = checkpoint else {
            return Ok(());
        };
        let pending = checkpoint.encode();
        checkpoint.state_hash = state_hash(&self.hypergraph)?;
        let txn = self.hypergraph_store.new_transaction(false)?;
        let pending_key = quil_store::encoding::global_execution_pending_key();
        if txn.get(&pending_key)?.as_deref() != Some(pending.as_slice())
            || txn
                .get(&quil_store::encoding::global_materialized_cursor_key())?
                .as_deref()
                != Some(checkpoint.frame_number.to_be_bytes().as_slice())
        {
            return Err(unavailable(
                "GLOBAL execution completion lost its pending input or cursor",
            ));
        }
        txn.set(
            &quil_store::encoding::global_execution_checkpoint_key(),
            &checkpoint.encode(),
        )?;
        txn.delete(&pending_key)?;
        txn.commit()
    }
}
