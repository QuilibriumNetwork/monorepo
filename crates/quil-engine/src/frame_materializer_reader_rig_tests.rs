//! Four GLOBAL archives over the real consensus engine, proposer, voter,
//! finalizer, pipeline and execution, each on its own store. Frame 1 (F)
//! carries a shard header, frame 2 (D) the same shard's next one: executed
//! before frame 1's headers moved their shard, D reaches another state than
//! after. The rig measures what a certified frame on that other state costs.
//!
//! Not run here: the worker loop is `quil-node`'s, mirrored in
//! [`Member::work`], and so is the pull that replaces a refuted prover tree,
//! which needs peers: every archive waits for it in vain, as the four hold one
//! tree. Time is the runtime's; an execution takes none of it.

use super::*;
use crate::frame_materializer::CanonicalAttempt;
use quil_cw_consensus::_codec::{Decode as _, DecodeExt as _};
use quil_cw_consensus::_consensus::simplex::types::{Certificate, Vote};
use quil_cw_consensus::_runtime::{
    deterministic, Clock as _, IoBuf, Runner as _, Spawner as _, Supervisor as _,
};
use quil_cw_consensus::_utils::ordered::Set;
use quil_cw_consensus::adapters::{Deferral, FrameFinalizer, FrameSink, Recipients};
use quil_cw_consensus::engine_host::{build_global_engine, GlobalEngineParams};
use quil_cw_consensus::falcon_base::{FalconPrivateKey, FalconPublicKey};
use quil_cw_consensus::falcon_simplex::SimplexFalconScheme;
use quil_cw_consensus::p2p_bridge::{build_channel, build_vote_channel, NoopBlocker};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::AtomicU64;
use std::time::Instant;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

const MEMBERS: usize = 4;
/// The frame an archive that lacks its size was restored at: the first whose
/// size is another than the one it declares.
const CURSOR: u64 = 2;
type Inbound = UnboundedSender<(FalconPublicKey, IoBuf)>;

/// [`TestFrameProver`], but no two frames share an identity.
struct RigProver {
    member: u8,
    made: AtomicU64,
}

impl FrameProver for RigProver {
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
        unreachable!()
    }
    fn prove_global_frame_header(
        &self,
        parent: &GlobalFrameHeader,
        commitments: &[Vec<u8>],
        root: &[u8],
        auxiliary: &[Vec<u8>],
        requests: &[u8],
        size: u64,
        signer: &dyn Signer,
        timestamp: i64,
        difficulty: u32,
        index: u8,
    ) -> Result<GlobalFrameHeader> {
        let mut header = TestFrameProver.prove_global_frame_header(
            parent,
            commitments,
            root,
            auxiliary,
            requests,
            size,
            signer,
            timestamp,
            difficulty,
            index,
        )?;
        let made = self.made.fetch_add(1, Ordering::SeqCst);
        header.output[0] = 1;
        header.output[1] = self.member;
        header.output[2..10].copy_from_slice(&made.to_be_bytes());
        Ok(header)
    }
    fn verify_global_frame_header(&self, header: &GlobalFrameHeader) -> Result<Vec<u8>> {
        TestFrameProver.verify_global_frame_header(header)
    }
    fn calculate_multi_proof(
        &self,
        challenge: &[u8; 32],
        difficulty: u32,
        ids: &[&[u8]],
        index: u32,
    ) -> Result<Vec<u8>> {
        TestFrameProver.calculate_multi_proof(challenge, difficulty, ids, index)
    }
    fn verify_multi_proof(
        &self,
        challenge: &[u8; 32],
        difficulty: u32,
        ids: &[&[u8]],
        proofs: &[&[u8]],
    ) -> Result<bool> {
        TestFrameProver.verify_multi_proof(challenge, difficulty, ids, proofs)
    }
}

/// When an archive that lacks the recorded size of its cursor frame trusts its
/// own records again.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Regain {
    /// After a published frame declared the record's value and not its
    /// parent's own (the design).
    Proven,
    /// From the frame after the cursor on (the critique).
    AfterCursor,
}

/// A rule on the size a frame declares for its parent, which no code has yet.
#[derive(Clone, Copy, Debug)]
struct SizeRule {
    /// This many archives lack the size recorded at [`CURSOR`] and before.
    lacking: usize,
    regain: Regain,
    /// This many archives recorded one more than the others.
    off_by_one: usize,
    /// A leader declares the parent's own value after a nullified view.
    yields: bool,
}

/// What the network does to the votes, by the number of the frame they name.
#[derive(Clone, Debug, Default)]
struct Faults {
    /// These frames' finalize votes never arrive.
    finalize_lost: BTreeSet<u64>,
    /// Frame `.0`'s finalize votes arrive once frame `.1` is certified at all.
    finalize_late: Option<(u64, u64)>,
    /// Frame `.0`'s finalize votes reach archive `.1` alone, and no
    /// finalization of it reaches any.
    finalize_to: Option<(u64, usize)>,
}

/// Where an archive's next process finds that frame 1 is final. Its store
/// holds the certified frame each time.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Restart {
    /// Its consensus journal holds the finalization too.
    JournalKept,
    /// The journals of the four are gone.
    JournalLost,
    /// The others' journals hold frame 1 certified and not final: they
    /// fetched it, as an archive's poller does, from this archive, which
    /// alone saw it final.
    Fetched(usize),
}

#[derive(Clone, Debug)]
struct Plan {
    /// Every frame up to this one carries the shard's next header.
    headers: u64,
    faults: Faults,
    size_rule: Option<SizeRule>,
    /// Leaders put readers on a parent they have not published, as before the
    /// leader's rule ([`crate::reader_rule`]).
    faulty_leaders: bool,
    /// Gossip brings each header to every archive, not only to the leader of
    /// its frame, so that one left out is there for a later leader. This
    /// fleet has no pace: every leader is asked for its proposal the moment
    /// its parent certifies, before that parent can be final.
    gossiped: bool,
    /// A rule no code has yet: an archive votes for a reader only once
    /// it published the parent, and only a faulty first leader proposes one.
    reader_rule: bool,
    /// Stop once every archive executed this frame.
    goal: u64,
    limit: Duration,
    /// Restart the four with frame 1 final and unpublished everywhere.
    restart: Option<Restart>,
    /// The workers start this long after consensus does.
    worker_after: Duration,
    /// This many archives lack an application record frame 1's header names.
    lacking_records: usize,
    /// They get it once consensus is in this view.
    records_at: Option<u64>,
}

impl Plan {
    fn readers(headers: u64, faults: Faults) -> Self {
        Self {
            headers,
            faults,
            size_rule: None,
            faulty_leaders: false,
            gossiped: false,
            reader_rule: false,
            goal: 7,
            limit: Duration::from_secs(600),
            restart: None,
            worker_after: Duration::ZERO,
            lacking_records: 0,
            records_at: None,
        }
    }

    fn sized(rule: SizeRule) -> Self {
        Self {
            size_rule: Some(rule),
            goal: 9,
            ..Self::readers(9, Faults::default())
        }
    }
}

/// A certified frame, the archives that saw it so, and when the first did.
type Certified = (GlobalFrame, BTreeSet<usize>, u64);

/// What the four saw, and the frames they made.
#[derive(Default)]
struct Shared {
    now_ms: AtomicU64,
    view: AtomicU64,
    frames: Mutex<HashMap<Digest, GlobalFrame>>,
    /// The world size at the end of each frame, as its next leaders executed it.
    sizes: Mutex<BTreeMap<(u64, Digest), BTreeSet<u64>>>,
    certified: Mutex<BTreeMap<u64, Certified>>,
    /// Every frame certified at each number.
    rivals: Mutex<BTreeMap<u64, BTreeSet<Digest>>>,
    /// Each frame finalized by a certificate of its own, and when.
    finalized: Mutex<BTreeMap<u64, (GlobalFrame, u64)>>,
    inbound: Mutex<HashMap<FalconPublicKey, [Inbound; 3]>>,
    /// Every archive's mempool, if the plan has headers reach them all.
    mempools: Mutex<Vec<Arc<MessageCollector>>>,
}

fn number_of(frame: &GlobalFrame) -> u64 {
    frame.header.as_ref().unwrap().frame_number
}

fn view_of(frame: &GlobalFrame) -> u64 {
    frame.header.as_ref().unwrap().rank
}

impl Shared {
    fn now(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }

    fn frame(&self, digest: &Digest) -> Option<GlobalFrame> {
        self.frames.lock().unwrap().get(digest).cloned()
    }

    fn certified_at_all(&self, number: u64) -> bool {
        let certified = self.certified.lock().unwrap();
        certified
            .get(&number)
            .is_some_and(|(_, members, _)| members.len() == MEMBERS)
    }
}

/// One archive's process.
struct Member {
    index: usize,
    key: FalconPublicKey,
    rig: Rig,
    shards: Shards,
    pipeline: Arc<GlobalFinalizationPipeline>,
    ingest: SequencedIngest,
    handed_over: AtomicU64,
    trusts_record: AtomicBool,
    /// The states it held when it finished each frame.
    states: Mutex<BTreeMap<u64, Declared>>,
    /// The newest frame it knew final as its process began, and as its
    /// worker did.
    knew_final: Mutex<Vec<u64>>,
}

impl Member {
    fn new(index: usize, key: FalconPublicKey, rig: Rig, shards: Shards) -> Self {
        let (pipeline, ingest) = following(&rig, &shards);
        let knew_final = Mutex::new(vec![rig.executor.finalized_frame()]);
        Self {
            index,
            key,
            rig,
            shards,
            pipeline: Arc::new(pipeline),
            ingest,
            handed_over: AtomicU64::new(0),
            trusts_record: AtomicBool::new(true),
            states: Mutex::default(),
            knew_final,
        }
    }

    /// Its next process over the same store.
    fn restarted(&self) -> Self {
        let rig = &self.rig;
        let executor = Arc::new(
            GlobalParentExecutor::new(
                rig.source.clone(),
                rig.leader.clone(),
                0,
                0,
                rig.genesis,
                GlobalParentLimits {
                    branch: limits(),
                    ..GlobalParentLimits::default()
                },
            )
            .with_trial_clock(Arc::new(|| Duration::ZERO)),
        );
        let rig = Rig {
            db: rig.db.clone(),
            source: rig.source.clone(),
            clock: rig.clock.clone(),
            collector: rig.collector.clone(),
            signer: rig.signer.clone(),
            leader: rig.leader.clone(),
            verifier: rig.verifier.clone(),
            executor,
            blocks: BlockStore::new(),
            genesis: rig.genesis,
        };
        Self::new(self.index, self.key.clone(), rig, self.shards.clone())
    }

    fn cursor(&self) -> u64 {
        self.rig.source.last_materialized_frame()
    }

    /// The size this archive goes by for the end of `number`, whose execution
    /// gives `size`: none if it lacks the record, or two frames are unpublished.
    fn known_size(&self, rule: &SizeRule, number: u64, size: u64) -> Option<u64> {
        let lacks = number <= CURSOR && self.index < rule.lacking;
        if lacks || !self.trusts_record.load(Ordering::SeqCst) || self.cursor() + 1 < number {
            return None;
        }
        Some(self.own_size(rule, size))
    }

    fn own_size(&self, rule: &SizeRule, size: u64) -> u64 {
        size + u64::from(self.index >= MEMBERS - rule.off_by_one)
    }

    fn published(&self, frame: &GlobalFrame, plan: &Plan) {
        let number = number_of(frame);
        self.states
            .lock()
            .unwrap()
            .insert(number, Declared::held(&self.rig.source));
        let Some(rule) = plan.size_rule.as_ref().filter(|_| number > 1) else {
            return;
        };
        let parent = self.rig.clock.get_global_clock_frame(number - 1).unwrap();
        let declared = world_size(frame);
        let recorded = self.rig.source.hypergraph.world_size_at(number - 1);
        let own = recorded.map(|size| self.own_size(rule, size));
        if Some(declared) == own && declared != world_size(&parent) {
            self.trusts_record.store(true, Ordering::SeqCst);
        }
    }

    /// One pass of the archive's worker, in the order of `quil-node`'s
    /// `archive_sync_global_materializer`: how long until the next.
    fn work(&self, now: Instant, plan: &Plan) -> Duration {
        const IDLE: Duration = Duration::from_millis(50);
        let source = &self.rig.source;
        loop {
            let next = self.cursor() + 1;
            if self.ingest.settle_due(next - 1) && !self.ingest.settle(next - 1).unwrap() {
                return Duration::from_secs(1);
            }
            if let Some(wait) = source.finalized_proof_wait() {
                return wait;
            }
            self.pipeline.prune_through(next - 1);
            let Ok(frame) = self.rig.clock.get_global_clock_frame(next) else {
                match self.pipeline.step(next) {
                    FinalizationStep::Published { frame, result } => {
                        self.learn(
                            &frame,
                            &result.consumed_bundles,
                            &result.skipped_bundles,
                            &result.seat_parts,
                        );
                        self.pipeline.announce(&frame);
                        self.published(&frame, plan);
                    }
                    FinalizationStep::Legacy => {
                        if self.pipeline.attempted(next) {
                            self.handed_over.store(next, Ordering::SeqCst);
                        }
                    }
                    FinalizationStep::Retry(wait) => return wait.max(Duration::from_millis(1)),
                    FinalizationStep::Idle => return IDLE,
                }
                continue;
            };
            if source.awaits_reconcile_at(&frame, now) {
                return Duration::from_secs(1);
            }
            if !(self.ingest)(&frame).unwrap() {
                return Duration::from_secs(1);
            }
            if source.awaits_finalized_proofs(&frame) {
                return IDLE;
            }
            let attempts = if self.handed_over.load(Ordering::SeqCst) == next {
                0
            } else {
                3
            };
            let attempt = (0..attempts)
                .map(|_| {
                    source.materialize_canonical_atomically(
                        &frame,
                        GlobalParentLimits::default().finalized_branch(),
                    )
                })
                .find(|attempt| !matches!(attempt, CanonicalAttempt::Unavailable(_)));
            match attempt {
                Some(CanonicalAttempt::Published(result)) => self.learn(
                    &frame,
                    &result.consumed_bundles,
                    &result.skipped_bundles,
                    &result.seat_parts,
                ),
                Some(CanonicalAttempt::Replayed) => continue,
                Some(CanonicalAttempt::Unverified) => return IDLE,
                Some(CanonicalAttempt::Unavailable(_)) | None => {
                    let result = source
                        .materialize(&frame)
                        .unwrap_or_else(|error| panic!("NODE-STOPS: frame {next}: {error}"));
                    self.learn(
                        &frame,
                        &result.finalized_bundles,
                        &result.skipped_bundles,
                        &result.seat_parts,
                    );
                }
            }
            if self.pipeline.finish_legacy(&frame) {
                self.pipeline.announce(&frame);
            }
            self.published(&frame, plan);
        }
    }

    fn learn(
        &self,
        frame: &GlobalFrame,
        consumed: &[Vec<u8>],
        skipped: &[Vec<u8>],
        seat_parts: &[quil_types::execution::SeatPartChange],
    ) {
        self.rig.collector.learn_published(
            crate::message_collector::Published {
                consumed,
                skipped,
                seat_parts,
                frame: Some((number_of(frame), view_of(frame))),
            },
            0,
        );
    }
}

/// The real proposer and voter, with the shard headers that reach a leader's
/// mempool, and the size rule if the plan has it.
struct RigProposer {
    seam: GlobalSeamProposer,
    member: Arc<Member>,
    shared: Arc<Shared>,
    plan: Arc<Plan>,
    /// The shard's headers, by the GLOBAL frame that carries each.
    headers: Arc<Vec<Vec<u8>>>,
}

impl RigProposer {
    fn parent(&self, context: ProposalContext) -> Option<GlobalFrame> {
        if context.parent == self.member.rig.genesis {
            return self.member.rig.clock.get_global_clock_frame(0).ok();
        }
        self.shared.frame(&context.parent)
    }

    fn declare(&self, context: ProposalContext, frame: &mut GlobalFrame) {
        let Some(rule) = &self.plan.size_rule else {
            return;
        };
        let parent = self.parent(context).unwrap();
        let number = number_of(&parent);
        if number == 0 {
            return;
        }
        let nullified = context.view > context.parent_view + 1;
        frame.header.as_mut().unwrap().world_state_size = self
            .member
            .known_size(rule, number, world_size(frame))
            .filter(|_| !(rule.yields && nullified))
            .unwrap_or(world_size(&parent));
    }

    /// The voter's half of the reader and size rules: `None` leaves the vote to the real voter.
    fn judge(
        &self,
        context: ProposalContext,
        bytes: Option<&[u8]>,
    ) -> Option<std::result::Result<bool, Deferral>> {
        let wait = || Some(Err(Duration::from_millis(250).into()));
        let frame = crate::consensus_wire::decode_global_frame(bytes?).ok()?;
        let parent = self.parent(context)?;
        let number = number_of(&parent);
        if self.plan.reader_rule && !frame.requests.is_empty() && self.member.cursor() < number {
            return wait();
        }
        let rule = self.plan.size_rule.as_ref()?;
        if number == 0 || world_size(&frame) == world_size(&parent) {
            return None;
        }
        let sizes = self.shared.sizes.lock().unwrap();
        let size = *sizes[&(number, context.parent)].last().unwrap();
        match self.member.known_size(rule, number, size) {
            Some(size) if size == world_size(&frame) => None,
            Some(_) => Some(Ok(false)),
            None => wait(),
        }
    }
}

impl GlobalProposer for RigProposer {
    fn propose(&self, view: u64, parent: Digest) -> Option<(Digest, Vec<u8>)> {
        self.seam.propose(view, parent)
    }
    fn verify(&self, view: u64, parent: Digest, digest: Digest, bytes: Option<Vec<u8>>) -> bool {
        self.seam.verify(view, parent, digest, bytes)
    }
    fn propose_retry(&self) -> Option<Duration> {
        self.seam.propose_retry()
    }
    fn lacks_parent(&self) -> bool {
        self.seam.lacks_parent()
    }
    fn propose_or_defer(
        &self,
        context: ProposalContext,
    ) -> std::result::Result<Option<(Digest, Vec<u8>)>, Deferral> {
        self.shared.view.fetch_max(context.view, Ordering::SeqCst);
        if let Some(parent) = self.parent(context) {
            let number = number_of(&parent);
            let withheld = self.plan.reader_rule
                && self.member.cursor() < number
                && context.view > context.parent_view + 1;
            let faulty = self.plan.faulty_leaders && !withheld;
            self.member.rig.leader.keep_readers(faulty);
            if let Some(header) = self.headers.get(number as usize).filter(|_| !withheld) {
                self.member
                    .rig
                    .collector
                    .add_message(context.view, header.clone());
                for mempool in self.shared.mempools.lock().unwrap().iter() {
                    mempool.add_message(context.view, header.clone());
                }
            }
        }
        let Some((digest, bytes)) = self.seam.propose_or_defer(context)? else {
            return Ok(None);
        };
        let mut frame = crate::consensus_wire::decode_global_frame(&bytes).unwrap();
        let parent = number_of(&self.parent(context).unwrap());
        self.shared
            .sizes
            .lock()
            .unwrap()
            .entry((parent, context.parent))
            .or_default()
            .insert(world_size(&frame));
        self.declare(context, &mut frame);
        let bytes = crate::consensus_wire::encode_global_frame(&frame).unwrap();
        self.shared.frames.lock().unwrap().insert(digest, frame);
        Ok(Some((digest, bytes)))
    }
    fn still_deferred(&self, context: ProposalContext) -> bool {
        self.seam.still_deferred(context)
    }
    fn verify_delay(&self, context: ProposalContext, bytes: &[u8]) -> Option<Duration> {
        self.seam.verify_delay(context, bytes)
    }
    fn verify_or_defer(
        &self,
        context: ProposalContext,
        digest: Digest,
        bytes: Option<Vec<u8>>,
    ) -> std::result::Result<bool, Deferral> {
        self.shared.view.fetch_max(context.view, Ordering::SeqCst);
        if let Some(decision) = self.judge(context, bytes.as_deref()) {
            return decision;
        }
        self.seam.verify_or_defer(context, digest, bytes)
    }
    fn verify_patience_ran_out(&self, context: ProposalContext, waited: Duration) {
        self.seam.verify_patience_ran_out(context, waited)
    }
}

/// The real finalizer, and the shared record of what it was told.
struct RigFinalizer {
    seam: Arc<crate::cw_global_seams::GlobalSeamFinalizer>,
    member: usize,
    shared: Arc<Shared>,
}

impl FrameFinalizer for RigFinalizer {
    fn on_notarized(&self, view: u64, digest: Digest, bytes: Option<Vec<u8>>) {
        if let Some(frame) = self.shared.frame(&digest) {
            let now = self.shared.now();
            let mut rivals = self.shared.rivals.lock().unwrap();
            rivals.entry(number_of(&frame)).or_default().insert(digest);
            let mut certified = self.shared.certified.lock().unwrap();
            certified
                .entry(number_of(&frame))
                .or_insert_with(|| (frame, BTreeSet::new(), now))
                .1
                .insert(self.member);
        }
        self.seam.on_notarized(view, digest, bytes);
    }
    fn on_finalized(
        &self,
        view: u64,
        digest: Digest,
        bytes: Option<Vec<u8>>,
        cert: Option<Vec<u8>>,
        locally_verified: bool,
    ) {
        if let Some(frame) = self.shared.frame(&digest) {
            let now = self.shared.now();
            let mut finalized = self.shared.finalized.lock().unwrap();
            finalized.entry(number_of(&frame)).or_insert((frame, now));
        }
        self.seam
            .on_finalized(view, digest, bytes, cert, locally_verified);
    }
    fn on_equivocation(&self, view: u64) {
        self.seam.on_equivocation(view)
    }
    fn authenticates(&self, view: u64, digest: &Digest, bytes: &[u8]) -> bool {
        self.seam.authenticates(view, digest, bytes)
    }
}

/// Every proposed body reaches every other archive.
struct RigSink {
    from: usize,
    keys: Vec<FalconPublicKey>,
    stores: Vec<BlockStore>,
}

impl FrameSink for RigSink {
    fn broadcast(&self, digest: Digest, bytes: Vec<u8>, _: Recipients<FalconPublicKey>) {
        for (to, store) in self.stores.iter().enumerate() {
            if to != self.from {
                store.put_from(digest, bytes.clone(), self.keys[self.from].as_ref());
            }
        }
    }
}

/// What became of a run.
struct Outcome {
    shared: Arc<Shared>,
    members: Vec<Arc<Member>>,
    reached: bool,
    ended_ms: u64,
}

impl Outcome {
    /// The four hold one state after every frame they all executed.
    fn one_state(&self) -> bool {
        let states: Vec<_> = self
            .members
            .iter()
            .map(|member| member.states.lock().unwrap().clone())
            .collect();
        states[0].iter().all(|(number, state)| {
            states[1..]
                .iter()
                .all(|other| other.get(number).is_none_or(|other| other == state))
        })
    }

    /// The frames certified on another state than the four reached.
    fn parted(&self) -> Vec<u64> {
        let states = self.members[0].states.lock().unwrap();
        let certified = self.shared.certified.lock().unwrap();
        certified
            .iter()
            .filter(|(number, (frame, _, _))| {
                number.checked_sub(1).is_some_and(|parent| {
                    states
                        .get(&parent)
                        .is_some_and(|held| *held != Declared::by(frame))
                })
            })
            .map(|(number, _)| *number)
            .collect()
    }

    /// The numbers at which more than one frame was certified.
    fn rivals(&self) -> Vec<u64> {
        let rivals = self.shared.rivals.lock().unwrap();
        rivals
            .iter()
            .filter(|(_, frames)| frames.len() > 1)
            .map(|(number, _)| *number)
            .collect()
    }

    /// How many bundles each final frame that has any carries.
    fn carried(&self) -> Vec<usize> {
        let clock = &self.members[0].rig.clock;
        (1..=self.members[0].cursor())
            .map(|number| clock.get_global_clock_frame(number).unwrap().requests.len())
            .filter(|bundles| *bundles > 0)
            .collect()
    }

    /// [`Member::knew_final`] of each.
    fn knew_final(&self) -> Vec<Vec<u64>> {
        self.members
            .iter()
            .map(|member| member.knew_final.lock().unwrap().clone())
            .collect()
    }

    /// The views that brought no frame, up to the newest certified one.
    fn lost_views(&self) -> u64 {
        let certified = self.shared.certified.lock().unwrap();
        let (number, (frame, _, _)) = certified.last_key_value().unwrap();
        view_of(frame) - number
    }

    /// The frames whose recorded size is not the one a leader on them executed
    /// to: the number, the leaders' sizes, the record.
    fn sizes_apart(&self) -> Vec<(u64, BTreeSet<u64>, u64)> {
        let source = &self.members[0].rig.source;
        let clock = &self.members[0].rig.clock;
        let sizes = self.shared.sizes.lock().unwrap();
        let output = |frame: &GlobalFrame| frame.header.as_ref().unwrap().output.clone();
        sizes
            .iter()
            .filter_map(|((number, digest), sizes)| {
                let frame = self.shared.frame(digest)?;
                let held = clock.get_global_clock_frame(*number).ok()?;
                let recorded = source.hypergraph.world_size_at(*number)?;
                (output(&held) == output(&frame) && !sizes.iter().eq([&recorded]))
                    .then(|| (*number, sizes.clone(), recorded))
            })
            .collect()
    }

    /// The final frames that declare another size than their parent did.
    fn recorded_sizes(&self) -> Vec<u64> {
        let clock = &self.members[0].rig.clock;
        (2..=self.members[0].cursor())
            .filter(|number| {
                let frame = clock.get_global_clock_frame(*number).unwrap();
                let parent = clock.get_global_clock_frame(number - 1).unwrap();
                world_size(&frame) != world_size(&parent)
            })
            .collect()
    }
}

impl std::fmt::Debug for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shape = |frame: &GlobalFrame, ms: u64| (view_of(frame), ms, frame.requests.len());
        let certified: BTreeMap<_, _> = self
            .shared
            .certified
            .lock()
            .unwrap()
            .iter()
            .map(|(number, (frame, members, ms))| (*number, (shape(frame, *ms), members.len())))
            .collect();
        let finalized: BTreeMap<_, _> = self
            .shared
            .finalized
            .lock()
            .unwrap()
            .iter()
            .map(|(number, (frame, ms))| (*number, shape(frame, *ms)))
            .collect();
        let cursors: Vec<_> = self.members.iter().map(|member| member.cursor()).collect();
        write!(
            f,
            "reached {} at {} ms in view {}; certified (view, ms, bodies), archives {certified:?}; \
             finalized {finalized:?}; rivals {:?}; cursors {cursors:?}; knew final {:?}; \
             parted {:?}; one state {}; \
             recorded sizes in {:?}; lost views {}; sizes apart {:?}",
            self.reached,
            self.ended_ms,
            self.shared.view.load(Ordering::SeqCst),
            self.rivals(),
            self.knew_final(),
            self.parted(),
            self.one_state(),
            self.recorded_sizes(),
            self.lost_views(),
            self.sizes_apart(),
        )
    }
}

/// The four archives at genesis, in the committee's order.
fn fleet() -> (Vec<Member>, Set<FalconPublicKey>, Arc<Vec<Vec<u8>>>) {
    let shard = quil_crypto::FalconSigner::generate();
    let mut signers: Vec<_> = (0..MEMBERS)
        .map(|_| Arc::new(quil_crypto::FalconSigner::generate()))
        .collect();
    let key_of = |signer: &quil_crypto::FalconSigner| {
        FalconPublicKey::from_bytes(signer.public_key()).unwrap()
    };
    signers.sort_by_key(|signer| key_of(signer));
    let committee: Vec<_> = signers.iter().map(|s| s.public_key().to_vec()).collect();
    let members: Vec<_> = signers
        .iter()
        .enumerate()
        .map(|(index, signer)| {
            let fixture = Fixture::seeded(None, |crdt| {
                for key in &committee {
                    crate::genesis::seed_active_prover_on_filter(crdt, key, 1000, 0, &[]).unwrap();
                }
                crate::genesis::seed_active_prover_on_filter(
                    crdt,
                    shard.public_key(),
                    1000,
                    0,
                    &REWARDED_APP,
                )
                .unwrap();
                let (location, value) = app_data(1);
                crdt.add_vertex(&location, &value).unwrap();
                crdt.commit(0).unwrap();
            });
            fixture
                .source
                .execution_manager
                .install_global_frame_header_deps(
                    fixture.source.prover_registry.clone(),
                    Arc::new(crate::rewards::OptRewardIssuance),
                    Arc::new(quil_crypto::FalconKeyConstructor),
                    Arc::new(quil_tries::ShaInclusionProver),
                    Arc::new(TestFrameProver),
                )
                .unwrap();
            let prover = Arc::new(RigProver {
                member: index as u8,
                made: AtomicU64::new(0),
            });
            let rig = Rig::over_with_prover(signer.clone(), fixture, None, None, prover.clone());
            let verifier =
                Arc::new(GlobalFrameVerifier::new(prover).with_global_committee(committee.clone()));
            let rig = Rig { verifier, ..rig };
            let shards = Shards::of(&rig.source);
            Member::new(index, key_of(signer), rig, shards)
        })
        .collect();
    let carrier = |number| {
        let frame = state_frame(&members[0].rig.source, number, 0, members[0].rig.genesis);
        let frame = with_shard_header_of(frame, &shard, number);
        crate::consensus_wire::proto_message_bundle_to_canonical_bytes(&frame.requests[0]).unwrap()
    };
    let headers = Arc::new((1..=16).map(carrier).collect());
    let keys: Set<FalconPublicKey> = members
        .iter()
        .map(|member| member.key.clone())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    (members, keys, headers)
}

/// Delivers what `from` sends, subject to the plan's faults.
async fn route(
    from: FalconPublicKey,
    mut out: UnboundedReceiver<quil_cw_consensus::p2p_bridge::Outbound<FalconPublicKey>>,
    shared: Arc<Shared>,
    faults: Faults,
    keys: Arc<[FalconPublicKey]>,
    clock: deterministic::Context,
) {
    let alone = |digest: &Digest| {
        let number = shared.frame(digest).map_or(0, |f| number_of(&f));
        faults.finalize_to.filter(|(alone, _)| *alone == number)
    };
    let mut held = Vec::new();
    loop {
        while let Ok(sent) = out.try_recv() {
            let mut only = None;
            let release: Option<u64> = match sent.channel {
                0 => match Vote::<SimplexFalconScheme, Digest>::decode(&sent.bytes[..]) {
                    Ok(Vote::Finalize(vote)) => {
                        let number = shared
                            .frame(&vote.proposal.payload)
                            .map_or(0, |f| number_of(&f));
                        if faults.finalize_lost.contains(&number) {
                            continue;
                        }
                        only = alone(&vote.proposal.payload).map(|(_, to)| keys[to].clone());
                        faults
                            .finalize_late
                            .filter(|(late, _)| *late == number)
                            .map(|(_, until)| until)
                    }
                    _ => None,
                },
                1 => {
                    let bytes = &sent.bytes[..];
                    match Certificate::<SimplexFalconScheme, Digest>::decode_cfg(bytes, &MEMBERS) {
                        Ok(Certificate::Finalization(of))
                            if alone(&of.proposal.payload).is_some() =>
                        {
                            continue
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            held.push((release, only, sent));
        }
        let mut kept = Vec::new();
        for (release, only, sent) in held {
            let due = match release {
                None => true,
                Some(number) => shared.certified_at_all(number),
            };
            if !due {
                kept.push((release, only, sent));
                continue;
            }
            let inbound = shared.inbound.lock().unwrap();
            let meant = |to: &&FalconPublicKey| {
                **to != from && only.as_ref().is_none_or(|only| only == *to)
            };
            for to in sent.recipients.iter().filter(meant) {
                if let Some(channels) = inbound.get(to) {
                    let _ = channels[sent.channel as usize]
                        .send((from.clone(), IoBuf::from(sent.bytes.clone())));
                }
            }
        }
        held = kept;
        clock.sleep(Duration::from_millis(5)).await;
    }
}

/// What the four share.
struct RigNetwork {
    keys: Set<FalconPublicKey>,
    headers: Arc<Vec<Vec<u8>>>,
    shared: Arc<Shared>,
    plan: Arc<Plan>,
}

/// Starts `member`'s consensus, and its worker unless `paused`: the tasks.
fn start(
    runtime: &deterministic::Context,
    life: u64,
    member: &Arc<Member>,
    stores: Vec<BlockStore>,
    network: &RigNetwork,
    paused: bool,
) -> Vec<quil_cw_consensus::_runtime::Handle<()>> {
    let RigNetwork {
        keys,
        headers,
        shared,
        plan,
    } = network;
    let peers: Arc<[FalconPublicKey]> = keys.iter().cloned().collect::<Vec<_>>().into();
    let (out, sent) = unbounded_channel();
    let votes = build_vote_channel(0, peers.clone(), out.clone(), Some(member.key.clone()));
    let certificates = build_channel(1, peers.clone(), out.clone());
    let resolver = build_channel(2, peers.clone(), out);
    shared.inbound.lock().unwrap().insert(
        member.key.clone(),
        [
            votes.inbound_tx.clone(),
            certificates.inbound_tx.clone(),
            resolver.inbound_tx.clone(),
        ],
    );
    let name = format!("{}-{life}", member.index);
    let routing = {
        let (from, shared, faults) = (member.key.clone(), shared.clone(), plan.faults.clone());
        let keys = peers.clone();
        runtime
            .child("route")
            .with_attribute("member", &name)
            .spawn(move |clock| route(from, sent, shared, faults, keys, clock))
    };

    let (jobs, _) = unbounded_channel();
    let finalizer = Arc::new(
        crate::cw_global_seams::GlobalSeamFinalizer::new(
            member.rig.clock.clone(),
            jobs,
            Arc::new(|_, _| {}),
            None,
            vec![],
        )
        .with_verifier(member.rig.verifier.clone())
        .with_pipeline(Some(member.pipeline.clone())),
    );
    let seam = GlobalSeamProposer::new(
        member.rig.leader.clone(),
        member.rig.verifier.clone(),
        vec![],
        member.rig.clock.clone(),
        None,
    )
    .with_block_store(member.rig.blocks.clone())
    .with_selected_execution(member.rig.executor.clone())
    .with_publication_priority(Duration::ZERO)
    .with_finalizer(finalizer.clone());
    seam.note_frame(member.rig.genesis, 0);
    let head = match member.rig.clock.get_latest_global_clock_frame() {
        Err(quil_types::error::QuilError::NotFound(_)) => None,
        head => Some(head.unwrap()),
    };
    seam.recover_pending(head, &member.rig.blocks).unwrap();
    let proposer = Arc::new(RigProposer {
        seam,
        member: member.clone(),
        shared: shared.clone(),
        plan: plan.clone(),
        headers: Arc::new(headers[..plan.headers as usize].to_vec()),
    });
    let sink = Arc::new(RigSink {
        from: member.index,
        keys: peers.to_vec(),
        stores,
    });
    let finalizer = Arc::new(RigFinalizer {
        seam: finalizer,
        member: member.index,
        shared: shared.clone(),
    });
    let lost = life > 0 && plan.restart == Some(Restart::JournalLost);
    let journal = if lost { life } else { 0 };
    let partition = format!("reader-rig-{}-{journal}", member.index);
    let mut params = GlobalEngineParams::new(partition, 0, member.rig.genesis);
    if lost {
        // As a node whose vote ledger is gone with its journal, but for the
        // gate's window, which passes in real time: none of the runtime's.
        params = params
            .with_cold_start(None)
            .with_cold_window(Duration::ZERO);
    }
    let signer = &member.rig.signer;
    let key = FalconPrivateKey::from_bytes(signer.private_key(), signer.public_key()).unwrap();
    let engine = build_global_engine(
        runtime.child("engine").with_attribute("member", &name),
        SimplexFalconScheme::signer(b"global", keys.clone(), key).unwrap(),
        NoopBlocker::default(),
        proposer,
        sink,
        finalizer,
        member.rig.blocks.clone(),
        params,
    )
    .start(
        (votes.sender, votes.receiver),
        (certificates.sender, certificates.receiver),
        (resolver.sender, resolver.receiver),
    );
    let mut tasks = vec![routing, engine];
    if !paused {
        let (member, plan) = (member.clone(), plan.clone());
        let task = runtime.child("worker").with_attribute("member", &name);
        tasks.push(task.spawn(move |clock| async move {
            // The virtual clock's start, as the instants the waits compare.
            let (base, began) = (Instant::now(), clock.current());
            clock.sleep(plan.worker_after).await;
            let knows = member.rig.executor.finalized_frame();
            member.knew_final.lock().unwrap().push(knows);
            loop {
                let elapsed = clock.current().duration_since(began).unwrap();
                let wait = member.work(base + elapsed, &plan);
                clock.sleep(wait).await;
            }
        }));
    }
    tasks
}

/// Every other archive gets frame 1 and its certificate from archive `from`.
fn fetch_first(members: &[Arc<Member>], from: usize) {
    let clock = &members[from].rig.clock;
    let stored = clock.range_global_clock_frame_candidates(1, 1, 9);
    let stored = stored.unwrap();
    let fetched = |member: &Arc<Member>| {
        assert_eq!(member.rig.executor.finalized_frame(), 0);
        stored.iter().any(|f| member.pipeline.offer_synced(f))
    };
    let mut others = members.iter().filter(|member| member.index != from);
    assert!(others.all(fetched), "setup: fetched");
}

fn run(plan: Plan) -> Outcome {
    // A leader stamps and paces by the frame interval, in real time.
    quil_types::consensus::set_frame_time_schedule(vec![(0, 1)]);
    let _follow = FollowTip::from(1);
    let (members, keys, headers) = fleet();
    let mut members: Vec<_> = members.into_iter().map(Arc::new).collect();
    if let Some(rule) = plan.size_rule.filter(|rule| rule.regain == Regain::Proven) {
        for member in &members[..rule.lacking] {
            member.trusts_record.store(false, Ordering::SeqCst);
        }
    }
    let short = &members[..plan.lacking_records];
    let lacks: Vec<_> = short
        .iter()
        .map(|member| member.shards.lacks.clone())
        .collect();
    for lacks in &lacks {
        lacks.store(1, Ordering::SeqCst);
    }
    let shared = Arc::new(Shared::default());
    let plan = Arc::new(plan);
    let network = RigNetwork {
        keys,
        headers,
        shared: shared.clone(),
        plan: plan.clone(),
    };
    deterministic::Runner::timed(plan.limit + Duration::from_secs(600)).start(
        |runtime| async move {
            let began = runtime.current();
            let elapsed = || runtime.current().duration_since(began).unwrap();
            let begin = |life, members: &[Arc<Member>], paused| -> Vec<_> {
                let stores: Vec<_> = members.iter().map(|m| m.rig.blocks.clone()).collect();
                if plan.gossiped {
                    let mempools = members.iter().map(|m| m.rig.collector.clone());
                    *shared.mempools.lock().unwrap() = mempools.collect();
                }
                members
                    .iter()
                    .flat_map(|member| {
                        start(&runtime, life, member, stores.clone(), &network, paused)
                    })
                    .collect()
            };
            let mut tasks = begin(0, &members, plan.restart.is_some());
            if let Some(restart) = plan.restart {
                let held = |member: &Arc<Member>| member.rig.executor.finalized_frame() >= 1;
                let ready = || match restart {
                    Restart::Fetched(from) => shared.certified_at_all(1) && held(&members[from]),
                    _ => members.iter().all(held),
                };
                while !ready() {
                    assert!(elapsed() < plan.limit, "setup: frame 1 is final at all");
                    runtime.sleep(Duration::from_millis(5)).await;
                }
                for task in tasks.drain(..) {
                    task.abort();
                }
                runtime.sleep(Duration::from_secs(1)).await;
                assert!(members.iter().all(|member| member.cursor() == 0));
                if let Restart::Fetched(from) = restart {
                    fetch_first(&members, from);
                }
                members = members.iter().map(|m| Arc::new(m.restarted())).collect();
                tasks = begin(1, &members, false);
            }
            let mut reached = false;
            while !reached && elapsed() < plan.limit {
                runtime.sleep(Duration::from_millis(10)).await;
                shared
                    .now_ms
                    .store(elapsed().as_millis() as u64, Ordering::SeqCst);
                let view = shared.view.load(Ordering::SeqCst);
                if plan.records_at.is_some_and(|at| view >= at) {
                    for lacks in &lacks {
                        lacks.store(0, Ordering::SeqCst);
                    }
                }
                let able = match plan.records_at {
                    Some(_) => 0,
                    None => plan.lacking_records,
                };
                reached = members[able..]
                    .iter()
                    .all(|member| member.cursor() >= plan.goal);
            }
            for task in tasks {
                task.abort();
            }
            Outcome {
                ended_ms: elapsed().as_millis() as u64,
                shared,
                members,
                reached,
            }
        },
    )
}

/// Frame 1 loses its finalize votes, as do the others `lost` names; frame 2's
/// arrive once frame 3 is certified. With two headers, frame 3 then stands on
/// the state without what frame 1's header moved, unless frame 2's leader
/// leaves the second out.
fn unowned_parents(headers: u64, lost: &[u64]) -> Plan {
    Plan::readers(
        headers,
        Faults {
            finalize_lost: lost.iter().copied().collect(),
            finalize_late: Some((2, 3)),
            ..Faults::default()
        },
    )
}

/// [`unowned_parents`] under leaders that leave no reader out.
fn conflict(headers: u64, lost: &[u64]) -> Plan {
    Plan {
        faulty_leaders: true,
        ..unowned_parents(headers, lost)
    }
}

/// It reached its goal, and the four hold one state.
fn went_on(name: &str, plan: Plan) -> Outcome {
    let outcome = run(plan);
    println!("MEASURE {name}: {outcome:?}");
    assert!(outcome.reached, "HALTED: {name}: {outcome:?}");
    assert!(outcome.one_state(), "FORKED: {name}: {outcome:?}");
    outcome
}

/// No frame past `last` in ten more views, and in the plan's whole time.
fn halted(name: &str, plan: Plan, last: u64) -> Outcome {
    let outcome = run(plan);
    println!("MEASURE {name}: {outcome:?}");
    assert!(!outcome.reached, "WENT-ON: {name}: {outcome:?}");
    assert!(outcome.one_state(), "FORKED: {name}: {outcome:?}");
    let newest = {
        let certified = outcome.shared.certified.lock().unwrap();
        let (number, (frame, _, _)) = certified.last_key_value().unwrap();
        (*number, view_of(frame))
    };
    assert_eq!(newest.0, last, "{name}: {outcome:?}");
    let view = outcome.shared.view.load(Ordering::SeqCst);
    assert!(view >= newest.1 + 10, "{name}: {outcome:?}");
    outcome
}

/// Neither a reader over a frame published in time nor the lost votes alone
/// cost a view.
#[test]
fn without_a_conflict_no_view_is_lost() {
    for (name, plan) in [
        ("no fault", Plan::readers(2, Faults::default())),
        ("the faults, no reader", conflict(1, &[1, 3])),
    ] {
        let outcome = went_on(name, plan);
        assert_eq!(outcome.parted(), [0; 0], "{name}: {outcome:?}");
        assert_eq!(outcome.lost_views(), 0, "{name}: {outcome:?}");
    }
}

/// Frame 3, on the state without frame 1's settlement, is final: the archives
/// refute its root, wait for a pull that brings nothing, and go on in place.
#[test]
fn a_conflict_with_a_final_child_stalls_for_the_reconcile_wait() {
    let outcome = went_on("conflict, child final", conflict(2, &[1]));
    assert_eq!(outcome.parted(), [3], "NO-CONFLICT: {outcome:?}");
    assert!(outcome.lost_views() >= 1, "{outcome:?}");
    assert!(outcome.ended_ms >= 120_000, "{outcome:?}");
}

/// Frame 3 is certified and never final. Every leader must build on it, and
/// none holds the state it declares.
#[test]
fn a_conflict_whose_child_is_never_final_halts() {
    let outcome = halted("conflict, child not final", conflict(2, &[1, 3]), 3);
    assert_eq!(outcome.parted(), [3], "NO-CONFLICT: {outcome:?}");
    assert!(outcome.members.iter().all(|member| member.cursor() == 2));
}

/// The same faults, and leaders that leave a reader out on a parent they have
/// not published: frame 2 comes in its own view, without the second header,
/// which lands later in a frame whose leader published the parent.
#[test]
fn the_leader_rule_prevents_that_halt() {
    for lost in [&[1][..], &[1, 3]] {
        let plan = Plan {
            gossiped: true,
            ..unowned_parents(2, lost)
        };
        let outcome = went_on("conflict, leader rule", plan);
        assert_eq!(
            outcome.parted(),
            [0; 0],
            "LEADER KEEPS THE CONFLICT: {outcome:?}"
        );
        assert_eq!(outcome.lost_views(), 0, "{outcome:?}");
        assert_eq!(outcome.carried(), [1, 1], "NEVER LANDED: {outcome:?}");
    }
}

/// Every parent certifies too late for any pacing, view after view, and each
/// becomes final soon after: the leaders wait for that, and headers land.
#[test]
fn headers_keep_landing_when_no_view_has_any_pace() {
    let plan = Plan {
        gossiped: true,
        goal: 14,
        ..Plan::readers(14, Faults::default())
    };
    let outcome = went_on("no pace", plan);
    let carried = outcome.carried().len();
    assert!(
        carried >= 12,
        "NO HEADER LANDS: {carried} of 14 frames carry one: {outcome:?}"
    );
    assert_eq!(outcome.parted(), [0; 0], "{outcome:?}");
    assert_eq!(outcome.lost_views(), 0, "{outcome:?}");
}

/// The same faults, and an archive votes for a reader only once it published
/// the parent: the conflict is not certified.
#[test]
fn the_voter_rule_prevents_that_halt() {
    let plan = Plan {
        reader_rule: true,
        ..conflict(2, &[1, 3])
    };
    let outcome = went_on("conflict, voter rule", plan);
    assert_eq!(outcome.parted(), [0; 0], "{outcome:?}");
    assert_eq!(outcome.lost_views(), 1, "{outcome:?}");
}

/// The four stop with frame 1 final and unpublished. In their next processes
/// they lead on it before their workers publish it.
fn restarting(restart: Restart) -> Plan {
    let from = match restart {
        Restart::Fetched(from) => Some((1, from)),
        _ => None,
    };
    Plan {
        restart: Some(restart),
        worker_after: Duration::from_secs(45),
        ..Plan::readers(
            2,
            Faults {
                finalize_late: Some((2, 3)),
                finalize_to: from,
                ..Faults::default()
            },
        )
    }
}

/// Consensus replays the finalization its journal holds before it votes, and
/// the finalizer notes the frame then: this passes whether or not the archives
/// read their stores for it.
#[test]
fn a_restarted_fleet_settles_a_final_frame_before_it_executes_the_child() {
    let outcome = went_on("restart", restarting(Restart::JournalKept));
    assert_eq!(outcome.parted(), [0; 0], "UNSETTLED: {outcome:?}");
}

/// Three archives hold frame 1's certificate only because they fetched it, so
/// no journal of theirs replays it: their stores alone tell them to wait.
/// Archive 2 has it from consensus; archive 3 leads the first view that can
/// bring a frame.
#[test]
fn a_restarted_fleet_settles_a_final_frame_only_its_stores_hold() {
    let outcome = went_on("restart, fetched", restarting(Restart::Fetched(2)));
    assert_eq!(outcome.parted(), [0; 0], "UNSETTLED: {outcome:?}");
    let knew = outcome.knew_final();
    assert!(knew.iter().all(|knew| knew[0] == 1), "{outcome:?}");
}

/// Without the four journals consensus starts over at genesis and certifies a
/// second frame 1, whatever the stores hold: this restart shows nothing about
/// what the archives read from them.
#[test]
fn a_fleet_without_its_journals_certifies_a_second_first_frame() {
    let outcome = went_on("restart, no journal", restarting(Restart::JournalLost));
    assert_eq!(outcome.rivals(), [1], "NO-RIVAL: {outcome:?}");
}

/// `archives` of the four lack a record they need to settle frame 1, until
/// view `at` if one is given. Frames up to `headers` read the shard's state.
fn holding(archives: usize, headers: u64, at: Option<u64>) -> Plan {
    Plan {
        lacking_records: archives,
        records_at: at,
        ..Plan::readers(headers, Faults::default())
    }
}

/// It leads no frame, and the other three are a quorum: its views are lost.
#[test]
fn one_archive_that_cannot_settle_costs_the_views_it_leads() {
    let none = went_on("0 short", holding(0, 2, None));
    assert_eq!(none.lost_views(), 0, "{none:?}");
    for headers in [1, 2] {
        let outcome = went_on("1 short", holding(1, headers, None));
        assert_eq!(outcome.members[0].cursor(), 1, "{outcome:?}");
        assert_eq!(outcome.lost_views(), 2, "{outcome:?}");
    }
}

/// They vote for frame 2 and for nothing above it, whether or not a frame
/// after frame 1 reads the shard's state. No view and no time ends that. The
/// wait alone does it, and so, without the wait, does the refusal to capture
/// a published state that has not settled.
#[test]
fn two_archives_that_cannot_settle_halt_global() {
    for headers in [1, 2] {
        let outcome = halted("2 short", holding(2, headers, None), 2);
        let finalized = outcome.shared.finalized.lock().unwrap();
        assert_eq!(finalized.last_key_value().unwrap().0, &2, "{outcome:?}");
    }
}

/// The records are all it takes: GLOBAL goes on, and every archive catches up.
#[test]
fn archives_that_can_settle_again_recover_unaided() {
    for archives in [1, 2] {
        let name = format!("{archives} short, supplied");
        went_on(&name, holding(archives, 2, Some(12)));
    }
}

fn lacking(lacking: usize, regain: Regain) -> Plan {
    Plan::sized(SizeRule {
        lacking,
        regain,
        off_by_one: 0,
        yields: false,
    })
}

fn off_by_one(archives: usize, yields: bool) -> Plan {
    Plan::sized(SizeRule {
        lacking: 0,
        regain: Regain::AfterCursor,
        off_by_one: archives,
        yields,
    })
}

/// Each frame declares the size its parent's execution gave.
#[test]
fn archives_that_hold_every_size_declare_it() {
    let outcome = went_on("none lacking", lacking(0, Regain::Proven));
    let moved = outcome.recorded_sizes();
    assert_eq!(moved, [3, 4, 5, 6, 7, 8, 9], "FROZEN: {outcome:?}");
    assert_eq!(outcome.lost_views(), 0, "{outcome:?}");
}

/// The design's regain rule: two of four archives never see their record
/// proven, as no frame with a new size gets three votes; nor do four of four.
#[test]
fn a_record_trusted_once_proven_is_never_trusted_again() {
    let two = went_on("2 lacking, proven", lacking(2, Regain::Proven));
    let four = went_on("4 lacking, proven", lacking(4, Regain::Proven));
    for outcome in [&two, &four] {
        assert_eq!(outcome.recorded_sizes(), [0; 0], "REGAINED: {outcome:?}");
    }
    assert!(two.lost_views() >= 4, "{two:?}");
    assert_eq!(four.lost_views(), 0, "{four:?}");
}

/// The critique's rule: only the cursor frame's size is repeated.
#[test]
fn a_record_trusted_after_the_cursor_frame_recovers_at_once() {
    for archives in [2, 4] {
        let plan = lacking(archives, Regain::AfterCursor);
        let outcome = went_on(&format!("{archives} lacking, after the cursor"), plan);
        let moved = outcome.recorded_sizes();
        assert_eq!(moved, [4, 5, 6, 7, 8, 9], "NOT-REGAINED: {outcome:?}");
        assert!(outcome.lost_views() <= 2, "{outcome:?}");
    }
}

/// Two of four recorded another size: neither pair's gets three votes.
#[test]
fn a_strict_size_halts_when_two_archives_differ() {
    let one = went_on("1 off", off_by_one(1, false));
    assert!(one.lost_views() >= 1, "ANY-SIZE: {one:?}");
    halted("2 off, strict", off_by_one(2, false), 2);
}

/// A leader repeats the parent's size after a nullified view: one view lost
/// per frame, and the size never moves.
#[test]
fn repeating_the_size_after_a_nullified_view_ends_that_halt() {
    let outcome = went_on("2 off, yields", off_by_one(2, true));
    assert!(outcome.lost_views() >= 7, "{outcome:?}");
    assert_eq!(outcome.recorded_sizes(), [0; 0], "{outcome:?}");
}
