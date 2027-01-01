//! The start of a session whose shard was re-created by a split or merge
//! ([`crate::app_handoff::InheritedBase`]). A shard's first session starts at
//! frame 0 with no cursor, frame or relay record, which every member has. A
//! re-created shard starts at its old height, where a member needs the
//! origins' state, the shard's old frame at the base and a cursor there, and
//! relays nothing from before it: the members come from the origins, and
//! none, some or all of them hold the old shard's records.

use super::*;
use crate::app_handoff::{drop_old_lineage_past_base, inherited_base, FenceRewind, InheritedBase};

/// How often a worker asks again for the state its session starts from. The
/// start retries every 10 s, and each request takes a recovery turn.
pub(super) const REQUEST_EVERY: Duration = Duration::from_secs(60);

/// Marks the refusal of a start that waits for that state.
pub(super) const ORIGINS_STATE_WAIT: &str = "awaiting the state this shard's session starts from";

/// Why a recovery installs an archive's checkpoint over a lineage of the
/// shard from before it was split or merged away.
pub(crate) const LINEAGE_BEFORE_RECREATION: &str =
    "this worker's lineage is from before the shard was split or merged away and re-created";

/// Which session's base this worker staged or asked for.
#[derive(Default)]
pub(super) struct InheritedBaseProgress {
    /// The session whose origins' state a sync installed, which is all that
    /// tells it is held when no certified root covers it.
    synced: Option<[u8; 32]>,
    /// The session whose cursor and relay records were written.
    staged: Option<[u8; 32]>,
    requested: Option<([u8; 32], std::time::Instant)>,
}

impl InheritedBaseProgress {
    /// Whether to ask for `session`'s base state at `now`.
    pub(super) fn request_due(&mut self, session: [u8; 32], now: std::time::Instant) -> bool {
        let due = self.requested.is_none_or(|(asked, at)| {
            asked != session || now.saturating_duration_since(at) >= REQUEST_EVERY
        });
        if due {
            self.requested = Some((session, now));
        }
        due
    }
}

impl AppConsensusEngine {
    /// The base this worker's session inherits, if it still stands at or
    /// below it. Its state is not held while an install over the shard is
    /// unfinished: the roots can then be the sealed ones over leaves whose
    /// blobs are missing. A sync of the origins ends that.
    pub(super) fn inherited_base(&self) -> Result<Option<InheritedBase>> {
        let mut base = self.inherited_base_by_roots()?;
        if let Some(base) = base.as_mut() {
            base.state_held &= !self.install_unfinished();
        }
        Ok(base)
    }

    /// [`Self::inherited_base`], its state held if the roots are the sealed
    /// ones, whether or not an install is unfinished.
    fn inherited_base_by_roots(&self) -> Result<Option<InheritedBase>> {
        let (Some(global), Some(manager)) = (
            self.global_hypergraph.as_ref(),
            self.execution_engine.as_ref(),
        ) else {
            return Ok(None);
        };
        if quil_types::consensus::committee_handoff_policy().is_none() {
            return Ok(None);
        }
        let mut base = inherited_base(
            global,
            &manager.crdt(),
            self.clock_store.as_ref(),
            &self.filter,
            self.last_materialized_frame,
        )?;
        if let Some(base) = base.as_mut() {
            base.state_held |=
                base.anchors.is_empty() && self.inherited_base.synced == Some(base.session);
        }
        Ok(base)
    }

    /// The base the archive recovery stages: not held in full, and GLOBAL
    /// executed no frame above it, so no archive has a checkpoint of the
    /// session.
    pub(super) fn unstaged_inherited_base(&self) -> Result<Option<InheritedBase>> {
        Ok(self
            .inherited_base()?
            .filter(|base| !base.executed && !base.held()))
    }

    /// Whether a replay of this worker's lineage cannot reach its session: it
    /// is of the old shard, and GLOBAL already executed frames of the new. One
    /// at the sealed roots can, also over an unfinished install.
    pub(super) fn lineage_before_recreation(&self) -> bool {
        matches!(self.inherited_base_by_roots(), Ok(Some(base))
            if base.executed && !base.held())
    }

    /// Admit the start of a session with an inherited base: stage what this
    /// worker holds, else ask for the rest and refuse, naming it.
    pub(super) async fn admit_inherited_base(&mut self) -> Result<()> {
        self.leave_old_lineage()?;
        let Some(base) = self.inherited_base()? else {
            return Ok(());
        };
        if base.held() {
            return self.stage_at_inherited_base(&base).await;
        }
        let asked = self
            .inherited_base
            .request_due(base.session, std::time::Instant::now());
        if asked {
            let _ = self
                .event_tx
                .send(AppEngineEvent::ShardDataBootstrapRequested {
                    filter: self.filter.clone(),
                });
        }
        let held = |held| if held { "held" } else { "not held" };
        Err(QuilError::ExecutionUnavailable(format!(
            "{ORIGINS_STATE_WAIT}: session generation {} starts at frame {}, this worker is materialized \
             through {}; its origins' sealed state: {}, the shard's frame {}: {}; shard sync: {}",
            base.generation,
            base.frame,
            self.last_materialized_frame,
            held(base.state_held),
            base.frame,
            held(base.frame_held),
            recovery_wait(
                self.execution.snapshot().recovery.as_ref(),
                crate::worker_execution::now_ms()
            ),
        )))
    }

    /// Drop what this worker holds of the old shard past an inherited base,
    /// or above its own state there, and stand at the base if it applied any
    /// ([`drop_old_lineage_past_base`]).
    fn leave_old_lineage(&mut self) -> Result<()> {
        let (Some(global), Some(manager)) = (
            self.global_hypergraph.as_ref(),
            self.execution_engine.as_ref(),
        ) else {
            return Ok(());
        };
        if quil_types::consensus::committee_handoff_policy().is_none() {
            return Ok(());
        }
        let mut records = 0;
        let Some(FenceRewind::Unapplied {
            fence,
            fenced,
            generation,
            dropped,
        }) = drop_old_lineage_past_base(
            global,
            &manager.crdt(),
            self.clock_store.as_ref(),
            &self.filter,
            &mut |fence, fenced, generation| {
                records += self.discard_unapplied_records(fence, fenced, generation)?;
                Ok(())
            },
        )?
        else {
            return Ok(());
        };
        let from = self.last_materialized_frame;
        if from > fence {
            self.set_materialized_frame(fence);
            self.drop_held_chain_state();
            let _ = self.fee_manager.rewind_to_frame(&self.filter, fence);
        }
        records += self.forget_unapplied(fence, &fenced, generation, dropped)?;
        if from > fence || dropped > 0 || records > 0 {
            info!(
                core_id = self.core_id,
                filter = hex::encode(&self.filter),
                session_generation = generation,
                clock_head = fence,
                from,
                dropped_frames = dropped,
                dropped_records = records,
                "dropped the frames past this session's base that are of the shard before it was re-created"
            );
        }
        Ok(())
    }

    /// Whether this worker stands at an inherited base with other state than
    /// GLOBAL sealed for it, or with an unfinished install over it: no sync
    /// may admit it to propose or vote.
    pub(super) fn base_state_refused(&self) -> Result<bool> {
        Ok(self
            .inherited_base()?
            .is_some_and(|base| base.state_refused()))
    }

    /// Whether a worker without staged data may ask for it now: at a base no
    /// archive has a later checkpoint for, at the pace of the start's requests.
    pub(super) fn base_state_request_due(&mut self) -> bool {
        match self.unstaged_inherited_base() {
            Ok(Some(base)) => self
                .inherited_base
                .request_due(base.session, std::time::Instant::now()),
            _ => true,
        }
    }

    /// Whether proposals and seals that disagree with this worker's state
    /// are no evidence against it: it is the state GLOBAL sealed for the base
    /// it stands at, and GLOBAL executed no frame above it that an archive
    /// could serve. Otherwise a base whose state nothing certifies is owed a
    /// new sync, which the recovery serves once the last no longer counts.
    pub(super) fn base_state_certified(&mut self) -> bool {
        self.inherited_base.synced = None;
        matches!(self.inherited_base(), Ok(Some(base)) if base.held() && !base.executed)
    }

    /// Write the cursor at the base and the relay records of the frames
    /// before it, empty for every member, as those of a first session are.
    /// The base is held, so it ends a heal's gate too.
    async fn stage_at_inherited_base(&mut self, base: &InheritedBase) -> Result<()> {
        if self.inherited_base.staged != Some(base.session) {
            self.write_inherited_base(base).await?;
        }
        self.inherit_pending
            .store(false, std::sync::atomic::Ordering::Release);
        self.data_ready
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    async fn write_inherited_base(&mut self, base: &InheritedBase) -> Result<()> {
        let from = self.last_materialized_frame;
        let relayed =
            quil_execution::token_intrinsic::settlement_record::relay_window(base.frame + 1);
        let (outflows, clock) = (&self.frame_outflows, self.clock_store.as_ref());
        for frame in relayed {
            record_fee_total(outflows, clock, &self.filter, frame, 0);
            record_frame_settlements(outflows, clock, &self.filter, frame, &[]);
            record_frame_accumulator(outflows, clock, &self.filter, frame, &[]);
            record_frame_spends(outflows, clock, &self.filter, frame, &[]);
        }
        self.reconcile_with_sync(base.frame).await?;
        self.inherited_base.staged = Some(base.session);
        info!(
            core_id = self.core_id,
            filter = hex::encode(&self.filter),
            session_generation = base.generation,
            base_frame = base.frame,
            from,
            "re-created shard starts from its origins' sealed state at its base frame"
        );
        Ok(())
    }

    /// A sync installed the origins' state for `session`, and fetched the
    /// shard's frame at its base unless this worker held it.
    pub(super) async fn complete_inherited_base(
        &mut self,
        session: [u8; 32],
        frame: Option<quil_types::proto::global::AppShardFrame>,
    ) -> Result<()> {
        let base = self
            .inherited_base()?
            .filter(|base| base.session == session)
            .ok_or_else(|| {
                QuilError::ExecutionUnavailable(
                    "the shard's session changed while its base state was synced".into(),
                )
            })?;
        // Also of a base without sealed roots to refuse other state by.
        if self.install_unfinished() {
            return Err(QuilError::ExecutionUnavailable(
                "an install over the shard is unfinished after the sync of the session's base"
                    .into(),
            ));
        }
        if base.state_refused() {
            return Err(QuilError::ExecutionUnavailable(
                "the archive's shard sync left other state than GLOBAL sealed for the session's base"
                    .into(),
            ));
        }
        if let Some(frame) = frame {
            // Fetches the GLOBAL anchor the output check below reads; without
            // it, that check refuses the frame and names what is missing.
            let _ = storage_history_unavailable(&self.frame_validator(), &frame).await;
            let (validator, filter) = (self.frame_validator(), self.filter.clone());
            let (number, digest) = (base.frame, base.digest);
            let (frame, sealed) = checked(frame, move |frame| {
                Ok::<_, QuilError>(
                    crate::app_handoff::is_frame(frame, &filter, number, &digest)?
                        && output_binds_header(&validator, frame)?,
                )
            })
            .await;
            if !sealed? {
                return Err(QuilError::Consensus(format!(
                    "the archive's shard frame {} is not the one GLOBAL sealed",
                    base.frame
                )));
            }
            self.commit_shard_clock_head(&frame, base.frame)?;
            // Frames above it hold the clock head there.
            self.leave_old_lineage()?;
        }
        self.inherited_base.synced = Some(session);
        self.stage_at_inherited_base(&base).await
    }
}

impl AppEngineHandle {
    /// [`AppConsensusEngine::unstaged_inherited_base`].
    pub(crate) async fn unstaged_inherited_base(&self) -> Result<Option<InheritedBase>> {
        self.ask_inherited_base(|reply| AppEngineMessage::InheritedBase { reply })
            .await
    }

    /// [`AppConsensusEngine::complete_inherited_base`].
    pub(crate) async fn complete_inherited_base(
        &self,
        session: [u8; 32],
        frame: Option<quil_types::proto::global::AppShardFrame>,
    ) -> Result<()> {
        self.ask_inherited_base(|reply| AppEngineMessage::InheritedBaseSynced {
            session,
            frame,
            reply,
        })
        .await
    }

    async fn ask_inherited_base<T>(
        &self,
        message: impl FnOnce(tokio::sync::oneshot::Sender<Result<T>>) -> AppEngineMessage,
    ) -> Result<T> {
        let (reply, receive) = tokio::sync::oneshot::channel();
        let stopped = || QuilError::ExecutionUnavailable("shard engine stopped".into());
        tokio::time::timeout(Duration::from_secs(30), async {
            self.msg_tx
                .send(message(reply))
                .await
                .map_err(|_| stopped())?;
            receive.await.map_err(|_| stopped())?
        })
        .await
        .map_err(|_| {
            QuilError::ExecutionUnavailable("the session base's staging timed out".into())
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::super::inherited_base_tests::{
        engine, install_other, install_sealed, recreated, stores, BASE,
    };
    use super::*;

    #[test]
    fn a_base_state_is_asked_for_once_a_minute_and_at_each_session() {
        let mut progress = InheritedBaseProgress::default();
        let start = std::time::Instant::now();
        assert!(progress.request_due([1; 32], start));
        assert!(
            !progress.request_due([1; 32], start + REQUEST_EVERY / 2),
            "request_unpaced"
        );
        assert!(progress.request_due([1; 32], start + REQUEST_EVERY));
        assert!(progress.request_due([2; 32], start + REQUEST_EVERY));
    }

    /// A start at the base takes the state the origins sealed and the frame
    /// GLOBAL sealed there, and no other of either.
    #[tokio::test]
    async fn a_base_is_staged_with_the_sealed_state_and_the_sealed_frame_only() {
        let shard = recreated();
        let stores = stores();
        let (mut engine, _handle, _events) = engine(&shard, &stores);
        let base = engine.unstaged_inherited_base().unwrap().unwrap();
        assert_eq!(
            (base.frame, base.state_held, base.frame_held),
            (BASE, false, false)
        );
        install_other(&shard, &stores);
        let taken = engine
            .complete_inherited_base(base.session, Some(shard.old_frame.clone()))
            .await;
        assert!(taken.is_err(), "other_state_staged");
        assert_eq!(engine.last_materialized_frame, 0);
        install_sealed(&shard, &stores);
        let mut unsealed = shard.old_frame.clone();
        unsealed.header.as_mut().unwrap().output = vec![0x41; 32];
        let mut unbound = shard.old_frame.clone();
        unbound.header.as_mut().unwrap().timestamp += 1;
        for (forged, refusal) in [
            (unsealed, "unsealed_frame_taken"),
            (unbound, "unbound_header_taken"),
        ] {
            let taken = engine
                .complete_inherited_base(base.session, Some(forged))
                .await;
            assert!(taken.is_err(), "{refusal}");
        }
        assert_eq!(engine.last_materialized_frame, 0);
        assert!(engine.admit_inherited_base().await.is_err());
        engine
            .complete_inherited_base(base.session, Some(shard.old_frame.clone()))
            .await
            .unwrap();
        assert_eq!(engine.last_materialized_frame, BASE);
        crate::off_runtime::checks::assert_off_the_runtime(1);
        engine
            .admit_inherited_base()
            .await
            .expect("staged_base_refused");
    }
}
