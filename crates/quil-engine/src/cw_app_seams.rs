//! Real-state implementations of the commonware-simplex consensus seams for
//! APP-SHARD consensus. Analogous to [`crate::cw_global_seams`] but for the
//! per-shard chains.
//!
//! Structural differences from the global path (why this can't be a copy-paste):
//! - The app leader provider (`AppLeaderProvider`) is PRIVATE to `app_engine.rs`
//! and tightly coupled to the engine (it shares the `frame_requests` map and
//! `halted` flag). So instead of extracting it, the CW app path is activated
//! INSIDE `AppConsensusEngine::start_consensus`, reusing the `Arc<dyn
//! LeaderProvider<AppShardState>>` already built there.
//! - The full `AppShardFrame{header, requests}` cannot be rebuilt from the
//! consensus `State` alone — the `requests` live in the engine's per-frame
//! `frame_requests` map. So the engine supplies an ASSEMBLER callback that
//! turns a produced `State<AppShardState>` into the full frame.
//! - `verify` only needs the header (`BlsAppFrameValidator::validate_proposal`
//! checks the deterministic output, storage attestation and structure), but the block shipped to peers must
//! carry the FULL frame so `on_finalized` can materialize it.
//!
//! The three commonware seam traits are reused verbatim from
//! `quil_cw_consensus::adapters` — they are generic over the 32-byte `Sha256`
//! digest, so the `Global*` naming is incidental.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use quil_cw_consensus::adapters::{
    build_step, digest_from_identity, digest_to_identity, BuildStep, Deferral, Digest,
    FrameFinalizer, FrameSink, GlobalProposer, Liveness, ProposalContext, Recipients, Step,
};
use quil_cw_consensus::falcon_base::FalconPublicKey;
use quil_cw_consensus::handoff::automaton::{
    execution_wait, parent_fault, HandoffProposer, ParentReader, PARENT_EXECUTING,
    PARENT_EXECUTION_LIMITED, PARENT_NOT_HELD, PARENT_NOT_USABLE,
};
use quil_cw_consensus::handoff::reseal_wait::{ResealWait, ResealWaits};
use quil_cw_consensus::handoff::{Seal, Session};

use quil_consensus::leader_provider::LeaderProvider;
use quil_consensus::models::State;
use quil_types::consensus::AppFrameValidator as _;
use quil_types::error::QuilError;
use quil_types::proto::global::AppShardFrame;

use crate::app_types::AppShardState;
use crate::cw_global_seams::{BodyChecks, SLOW_CHECKS};
use crate::frame_validator::BlsAppFrameValidator;

/// simplex channel id reserved for out-of-band app block (frame-bytes) delivery
/// — the app analog of `cw_global_seams::CW_BLOCK_CHANNEL`.
pub const CW_APP_BLOCK_CHANNEL: u64 = 3;

/// The simplex resolver's channel: requests for missing certificates and their
/// responses, each addressed to one committee member
/// ([`crate::app_engine::AppEngineEvent::CwOut`]). One lost is asked again, so
/// a member on an earlier build, which answers a direct send once queued,
/// counts as served on this channel only.
pub const CW_APP_RESOLVER_CHANNEL: u64 = 2;

/// Build the full `AppShardFrame{header, requests}` from a produced consensus
/// state. Supplied by `AppConsensusEngine` (it owns the per-frame `frame_requests`
/// map the leader recorded); returns `None` if assembly fails.
pub type AppFrameAssembler =
    Arc<dyn Fn(&State<AppShardState>) -> Option<AppShardFrame> + Send + Sync>;

/// Called with a finalized `AppShardFrame` — the engine materializes its requests
/// (`materialize_app_shard_requests`) and publishes the full frame on
/// `shard_frame_bitmask` for archives/followers.
pub type AppFrameSink = Arc<dyn Fn(AppShardFrame) + Send + Sync>;

/// Like [`AppFrameSink`] but also carries the serialized simplex finalization
/// certificate (proposal + Falcon quorum cert), so the engine can attach it to
/// the reward-coverage bundle for global-level verification.
/// The boolean marks whether this exact frame was locally validated and sealed
/// before finalization (vs. a certificate-only replica that learned the cert
/// without locally verifying the bytes).
/// Return true only when the engine accepted the notification. Must be
/// nonblocking and must not re-enter the finalizer.
///
/// The last argument carries the frame's implied ancestors, lowest first, each
/// with its verified flag: frames the committee notarized without finalizing
/// on their own, which the finalized frame makes final (see
/// [`AppSeamFinalizer::implied_ancestors`]). They carry no certificate of
/// their own; the finalized frame's certificate authenticates them through
/// the parent links.
pub type AppFinalizedSink =
    Arc<dyn Fn(AppShardFrame, Vec<u8>, bool, Vec<(AppShardFrame, bool)>) -> bool + Send + Sync>;

/// Called with a finalized terminal seal's bytes and its finalization
/// certificate. Same contract as [`AppFinalizedSink`]: nonblocking, returns
/// true only when the engine accepted the notification. The last argument
/// carries the data frames the seal makes final that never finalized on their
/// own, lowest first, its checkpoint frame last (see
/// [`AppSeamFinalizer::seal_implied`]).
pub type AppSealedSink =
    Arc<dyn Fn(Vec<u8>, Vec<u8>, Vec<(AppShardFrame, bool)>) -> bool + Send + Sync>;

/// A globally authorized committee session for this host. Its namespace, epoch
/// and genesis replace the legacy `appshard‖filter` / epoch-zero configuration,
/// and proposals pass through the terminal-seal automaton.
pub struct SessionHost {
    pub session: Session,
    pub read_parent: ParentReader,
    /// Authorizes a selected parent that is notarized but not yet
    /// materialized, from its private execution (see `AppParentExecutor`).
    pub read_private_parent: Option<ParentReader>,
    /// Locally reconstruct the data state underlying an unmaterialized seal.
    pub read_private_checkpoint: Option<quil_cw_consensus::handoff::automaton::CheckpointReader>,
    /// The authorized checkpoint at the materialized tip, whatever the
    /// selection: what a re-seal of a notarized seal is checked against
    /// (`HandoffProposer::with_seal_parents`).
    pub read_tip: ParentReader,
    pub on_sealed: AppSealedSink,
    /// Records the session's votes and certificates for operators.
    pub liveness: Arc<quil_cw_consensus::adapters::Liveness>,
    /// Told whether each seal this member verifies shares its state roots
    /// (`HandoffProposer::with_checkpoint_votes`).
    pub checkpoint_votes: Option<quil_cw_consensus::handoff::automaton::CheckpointVotes>,
    /// Says why no closing request authorizes a seal, and whether a refresh
    /// of the committed GLOBAL view is on its way
    /// (`HandoffProposer::with_closing_probe`).
    pub closing_probe: Option<quil_cw_consensus::handoff::automaton::ClosingProbe>,
    /// Says why this member is behind for longer than a leader's parent
    /// waits (`HandoffProposer::with_behind_probe`).
    pub behind: Option<quil_cw_consensus::handoff::automaton::BehindProbe>,
    /// Keeps a repeated split or merge seal back until GLOBAL executed the
    /// shard's last frames with requests (`HandoffProposer::with_reseal_wait`).
    pub reseal_wait: Option<ResealWait>,
}

/// Build the full `AppShardFrame` from a produced consensus state + the leader's
/// recorded request bundles. Mirrors the finalized-frame rebuild at
/// `app_engine.rs:2805` but sourced from `AppShardState` (the fields carry
/// through losslessly). At propose time there is no committee quorum signature
/// yet — `verify` uses `validate_proposal` (deterministic output + storage + structure), which doesn't
/// require one — so `public_key_signature_bls48581` is left `None`.
///
/// This is the pure core of the engine-supplied `AppFrameAssembler`: the engine's
/// closure reads `frame_requests[state.frame_number]` and calls this.
pub fn app_frame_from_state(
    state: &State<AppShardState>,
    requests: Vec<quil_types::proto::global::MessageBundle>,
    storage_attestation: Vec<u8>,
) -> AppShardFrame {
    let app = &state.state;
    let header = quil_types::proto::global::FrameHeader {
        address: app.filter.clone(),
        frame_number: app.frame_number,
        rank: app.rank,
        timestamp: app.timestamp,
        difficulty: app.difficulty,
        output: app.output.clone(),
        parent_selector: app.parent_selector.clone(),
        requests_root: app.requests_root.clone(),
        state_roots: app.state_roots.clone(),
        prover: app.prover.clone(),
        fee_multiplier_vote: app.fee_multiplier,
        public_key_signature_bls48581: None,
        storage_attestation_root: app.storage_attestation_root.clone(),
        global_frame_number: app.global_frame_number,
        fee_total: quil_execution::global_intrinsic::frame_header::fee_total_field(app.fee_total),
        settlements: app.settlements.clone(),
        accumulator: app.accumulator.clone(),
        spends: app.spends.clone(),
        ..Default::default()
    };
    // Proposer self storage-attestation (CW PoRep port): the serialized
    // `StorageAttestation` openings the leader stashed at prove time, decoded onto
    // the full frame so followers/archives + the global reward audit see them.
    // Empty blob → no attestation (pre-storage-fork / uncovered frame).
    let storage_attestation = if storage_attestation.is_empty() {
        None
    } else {
        <quil_types::proto::global::StorageAttestation as prost::Message>::decode(
            storage_attestation.as_slice(),
        )
        .ok()
    };
    AppShardFrame {
        header: Some(header),
        requests,
        storage_attestation,
    }
}

/// Frame identity (`Poseidon(output)[..32]`) as the consensus digest — identical
/// scheme to global (`AppShardState`/`GlobalFrame` share `compute_output_identity`).
pub(crate) fn app_frame_digest(frame: &AppShardFrame) -> Option<Digest> {
    let output = &frame.header.as_ref()?.output;
    let id = quil_crypto::poseidon::hash_bytes_to_32(output).ok()?;
    Some(digest_from_identity(id))
}

fn encode_app_frame(frame: &AppShardFrame) -> Vec<u8> {
    prost::Message::encode_to_vec(frame)
}

/// A frame past the bundles and requests, or storage openings, a frame
/// may carry (`frame_bound`) is refused unread: no member votes for one, as no
/// follower or archive takes it. A seal, held and notarized beside data
/// frames, is none and no refusal: it is neither counted nor logged.
pub(crate) fn decode_app_frame(bytes: &[u8]) -> Option<AppShardFrame> {
    if Seal::is_encoding(bytes) {
        return None;
    }
    crate::frame_bound::decode_frame("consensus", bytes)
}

// ---------------------------------------------------------------------------
// Proposer (GlobalProposer seam)
// ---------------------------------------------------------------------------

/// Builds/validates app-shard frames via the engine's own `AppLeaderProvider`
/// (passed as `Arc<dyn LeaderProvider<AppShardState>>`) + `BlsAppFrameValidator`.
/// Engine-supplied proposal predicate run in `verify` BEFORE signing; returns
/// `Ok` iff the proposal is safe to sign, else why not. It performs the two body/state
/// integrity checks the lightweight seam validator can't (no exec manager /
/// inclusion prover / hypergraph):
/// - **body-root** — recompute `requests_root` from the carried
///   `frame.requests` and reject a mismatch, so every replica executes the one
///   body that matches the declared+certified root (no divergence);
/// - **pre-state `state_roots`** — when this node is EXACTLY at
///   frame N-1, recompute the 4 deterministic phase roots and reject if they
///   don't equal `header.state_roots`, so an honest member never signs a
///   leader's false pre-state root claim; a lagging member rejects verification
///   until it catches up. Under the unified sharded model the
///   per-shard root is the covered SUBTREE root
///   (`sub_shard_commitment_for_filter`, computable from partial storage); legacy
///   pre-cutover uses the whole-app aggregate (`compute_shard_root`).
///
/// The engine builds it capturing its deps; `None` disables proposing and
/// verification because the body and state cannot be checked.
pub type AppRequestsRootCheck = Arc<
    dyn Fn(&quil_types::proto::global::AppShardFrame) -> Result<(), CheckRefusal> + Send + Sync,
>;

/// What this member's vote on a frame that passed every check waits for: the
/// first bundle it could not execute without a long verification.
#[derive(Clone, Debug)]
pub struct NotReady {
    pub reason: &'static str,
    /// The bundle's digest in the admission queue.
    pub bundle: [u8; 32],
    /// Since the bundle reached this node, if it did on its own.
    pub age: Option<std::time::Duration>,
    /// Where its verification stands here.
    pub check: &'static str,
    /// How many wait ahead of it, while it is queued.
    pub queued_ahead: Option<usize>,
}

/// Whether this member can execute a frame it is about to vote for. Unlike
/// [`AppRequestsRootCheck`], only a vote asks: a frame a quorum certified is
/// executed whatever this member has verified.
pub type AppReadinessCheck =
    Arc<dyn Fn(&quil_types::proto::global::AppShardFrame) -> Result<(), NotReady> + Send + Sync>;

/// The duty of recording a finalized shard frame before its delivery, which
/// goes ahead without the record.
const FINALIZED_RECORD: &str = "finalized shard frame record (the frame is delivered without it)";

/// Why a proposal failed an [`AppRequestsRootCheck`]: a short reason, counted
/// per session ([`Liveness`]), and its specifics.
pub type CheckRefusal = (&'static str, String);

/// Durable copies of the proposal bodies this node SEALED: the ones it built
/// or verified, which are exactly the ones its votes refer to.
///
/// The consensus journal survives a restart and remembers every view this node
/// voted to notarize; the [`BlockStore`] holding the bytes behind those digests
/// does not. After a whole-committee restart the protocol then insists on a
/// parent nobody can produce: leaders cannot build on it, voters cannot check a
/// child against it, and a finalization for it has no frame to deliver. (A live
/// run wedged a shard exactly there.) Bodies are written before the vote can
/// leave the node and are dropped once a later frame is delivered.
pub struct SealedBodies {
    directory: std::path::PathBuf,
}

impl SealedBodies {
    pub fn open(directory: std::path::PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&directory)?;
        Ok(Self { directory })
    }

    fn path(&self, digest: &Digest) -> std::path::PathBuf {
        self.directory.join(hex::encode(digest_to_identity(digest)))
    }

    /// Write-then-rename, synced: a torn file must never be read back as a body.
    ///
    /// Each call stages under a name of its own ([`STAGED_SUFFIX`]): two calls
    /// for one body (the proposer's and the verifier's) must not share a file,
    /// and [`Self::prune_through`] leaves staged files alone. A rename that
    /// finds its file gone while the body is in place is a success.
    fn persist(&self, digest: &Digest, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        static STAGED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = self.path(digest);
        if path.exists() {
            return Ok(());
        }
        let staged = path.with_extension(format!(
            "{}.{}{STAGED_SUFFIX}",
            std::process::id(),
            STAGED.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let mut file = std::fs::File::create(&staged)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        if let Err(error) = std::fs::rename(&staged, &path) {
            let _ = std::fs::remove_file(&staged);
            if !path.exists() {
                return Err(error);
            }
        }
        std::fs::File::open(&self.directory)?.sync_all()
    }

    /// Every body whose file name is the identity of its own contents. Anything
    /// else (a stray or damaged file) is removed rather than trusted.
    fn load(&self) -> std::io::Result<Vec<(Digest, Vec<u8>)>> {
        let mut bodies = Vec::new();
        for entry in std::fs::read_dir(&self.directory)? {
            let path = entry?.path();
            let bytes = std::fs::read(&path)?;
            let named = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| hex::decode(n).ok());
            let actual = if Seal::is_encoding(&bytes) {
                Seal::decode(&bytes).ok().map(|seal| seal.digest())
            } else {
                decode_app_frame(&bytes)
                    .as_ref()
                    .and_then(app_frame_digest)
                    .map(|d| digest_to_identity(&d))
            };
            match (named, actual) {
                (Some(named), Some(actual)) if named == actual => {
                    bodies.push((digest_from_identity(actual), bytes))
                }
                _ => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        Ok(bodies)
    }

    /// Drop data-frame bodies at or below a delivered frame; they can no longer
    /// be a parent anyone needs.
    fn prune_through(&self, frame_number: u64) {
        let Ok(entries) = std::fs::read_dir(&self.directory) else {
            return;
        };
        for path in entries.flatten().map(|entry| entry.path()) {
            // A file being staged belongs to the persist writing it.
            if path.to_str().is_some_and(|p| p.ends_with(STAGED_SUFFIX)) {
                continue;
            }
            let stale = std::fs::read(&path)
                .ok()
                .and_then(|bytes| decode_app_frame(&bytes))
                .and_then(|frame| frame.header.map(|h| h.frame_number))
                .is_some_and(|number| number <= frame_number);
            if stale {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

/// What a body's staging file name ends in; [`SealedBodies::load`] removes
/// any left by a crash, as it does any file not named for its contents.
const STAGED_SUFFIX: &str = ".staged";

/// Durable copies of finalized data frames, with their finalization
/// certificates, kept until the engine has materialized them.
///
/// Delivery to the engine is a nonblocking queue send. A frame whose delivery
/// was queued but not yet committed by the engine is gone after a restart: the
/// restarted instance resumes from the engine's certified head, and Simplex
/// does not report a finalization again. A sole-member shard can lose frame 2
/// that way: the restarted instance finalizes frame 3 on top of it, no node
/// holds frame 2, and every archive's sequenced ingest waits on it forever, so
/// GLOBAL halts. Records are written before the queue send, pruned
/// only below the engine's materialized cursor, and replayed at host start.
pub struct FinalizedRecords {
    directory: std::path::PathBuf,
}

/// One record [`FinalizedRecords`] loads: `(frame_number, frame bytes, cert,
/// locally_verified)`, with no cert for an implied ancestor.
type FinalizedRecord = (u64, Vec<u8>, Option<Vec<u8>>, bool);

impl FinalizedRecords {
    pub fn open(directory: std::path::PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&directory)?;
        Ok(Self { directory })
    }

    fn path(&self, frame_number: u64) -> std::path::PathBuf {
        self.directory.join(format!("{frame_number:020}"))
    }

    fn implied_path(&self, frame_number: u64) -> std::path::PathBuf {
        self.directory.join(format!("{frame_number:020}.implied"))
    }

    /// Where a record of `frame` goes: `slot`, its frame number's file,
    /// unless that holds another frame's record and this one is not
    /// verified: then a file of its own beside it, named by the frame's
    /// hash. A body under a certified digest this node did not verify can
    /// claim any frame number; replacing the record let it put the honest
    /// frame of that number, not yet materialized, out of the replay after a
    /// restart. Both replay, and the engine checks the unverified ones.
    fn slot_for(
        slot: std::path::PathBuf,
        verified: bool,
        frame: &[u8],
        held_frame: fn(&[u8]) -> Option<&[u8]>,
    ) -> std::path::PathBuf {
        if verified {
            return slot;
        }
        let Ok(present) = std::fs::read(&slot) else {
            return slot;
        };
        if held_frame(&present).is_none_or(|held| held == frame) {
            return slot;
        }
        use sha2::Digest as _;
        let hash = sha2::Sha256::digest(frame);
        let mut name = slot.into_os_string();
        name.push(format!(".{}", hex::encode(&hash[..8])));
        name.into()
    }

    /// The frame bytes of a record [`Self::persist`] wrote.
    fn certified_frame(record: &[u8]) -> Option<&[u8]> {
        let (cert_len, rest) = record.split_first_chunk::<4>()?;
        let cert_len = u32::from_be_bytes(*cert_len) as usize;
        rest.get(cert_len..)?.get(1..)
    }

    /// The frame bytes of a record [`Self::persist_implied`] wrote.
    fn implied_frame(record: &[u8]) -> Option<&[u8]> {
        record.get(1..)
    }

    fn write_synced(
        &self,
        path: &std::path::Path,
        staged: &std::path::Path,
        record: &[u8],
    ) -> std::io::Result<()> {
        if std::fs::read(path).is_ok_and(|present| present == record) {
            return Ok(());
        }
        std::fs::write(staged, record)?;
        std::fs::File::open(staged)?.sync_all()?;
        std::fs::rename(staged, path)?;
        std::fs::File::open(&self.directory)?.sync_all()
    }

    /// A frame the committee notarized that a finalized descendant makes
    /// final: `locally_verified (1) ‖ frame bytes`. It is delivered again only
    /// with a certified descendant that links to it, never on its own.
    pub(crate) fn persist_implied(
        &self,
        frame_number: u64,
        verified: bool,
        bytes: &[u8],
    ) -> std::io::Result<()> {
        let mut record = Vec::with_capacity(1 + bytes.len());
        record.push(verified as u8);
        record.extend_from_slice(bytes);
        let staged = self
            .directory
            .join(format!("{frame_number:020}.implied-staged"));
        let path = Self::slot_for(
            self.implied_path(frame_number),
            verified,
            bytes,
            Self::implied_frame,
        );
        self.write_synced(&path, &staged, &record)
    }

    /// `cert_len (4, BE) ‖ cert ‖ locally_verified (1) ‖ frame bytes`;
    /// write-then-rename, synced. The latest delivery of a frame wins, and
    /// of a frame number when verified ([`Self::slot_for`]); an identical
    /// record is not rewritten (backpressured deliveries retry).
    fn persist(
        &self,
        frame_number: u64,
        cert: &[u8],
        verified: bool,
        bytes: &[u8],
    ) -> std::io::Result<()> {
        let path = Self::slot_for(
            self.path(frame_number),
            verified,
            bytes,
            Self::certified_frame,
        );
        let cert_len = u32::try_from(cert.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "certificate too large")
        })?;
        let mut record = Vec::with_capacity(5 + cert.len() + bytes.len());
        record.extend_from_slice(&cert_len.to_be_bytes());
        record.extend_from_slice(cert);
        record.push(verified as u8);
        record.extend_from_slice(bytes);
        let staged = path.with_extension("tmp");
        self.write_synced(&path, &staged, &record)
    }

    /// The frame number a record's file name carries, and whether it is an
    /// implied ancestor. `None` for anything else, including staged writes.
    fn record_name(path: &std::path::Path) -> Option<(u64, bool)> {
        let name = path.file_name()?.to_str()?;
        // A record beside its frame number's file ([`Self::slot_for`]).
        let name = match name.rsplit_once('.') {
            Some((name, hash))
                if hash.len() == 16
                    && hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
            {
                name
            }
            _ => name,
        };
        match name.strip_suffix(".implied") {
            Some(number) => Some((number.parse().ok()?, true)),
            None => Some((name.parse().ok()?, false)),
        }
    }

    /// Records above `after`, in frame order: `(frame_number, frame bytes,
    /// cert, locally_verified)`, with no cert for an implied ancestor. A
    /// record that does not decode to a frame of its own number is removed
    /// rather than trusted.
    fn load_above(
        &self,
        after: u64,
    ) -> std::io::Result<Vec<(u64, Vec<u8>, Option<Vec<u8>>, bool)>> {
        Ok(self
            .load_files_above(after)?
            .into_iter()
            .map(|(_, record)| record)
            .collect())
    }

    /// [`Self::load_above`], each record with its file.
    fn load_files_above(
        &self,
        after: u64,
    ) -> std::io::Result<Vec<(std::path::PathBuf, FinalizedRecord)>> {
        let mut records = Vec::new();
        for entry in std::fs::read_dir(&self.directory)? {
            let path = entry?.path();
            let named = Self::record_name(&path);
            let bytes = std::fs::read(&path)?;
            let parsed = (|| {
                let (cert, rest) = if named?.1 {
                    (None, bytes.as_slice())
                } else {
                    let (cert_len, rest) = bytes.split_first_chunk::<4>()?;
                    let cert_len = u32::from_be_bytes(*cert_len) as usize;
                    (Some(rest.get(..cert_len)?.to_vec()), rest.get(cert_len..)?)
                };
                let (&verified, frame) = rest.split_first()?;
                let number = decode_app_frame(frame)?.header?.frame_number;
                Some((number, frame.to_vec(), cert, verified == 1))
            })();
            match (named, parsed) {
                (Some((named, _)), Some(record)) if named == record.0 => {
                    if record.0 > after {
                        records.push((path, record));
                    }
                }
                _ => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        records.sort_by(|(a_path, a), (b_path, b)| {
            (a.0, a.2.is_some(), a_path).cmp(&(b.0, b.2.is_some(), b_path))
        });
        Ok(records)
    }

    /// Delete a record's file, if it is still there.
    fn remove(path: &std::path::Path) -> std::io::Result<()> {
        match std::fs::remove_file(path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    /// Drop records above `frame_number`: frames a GLOBAL fence discarded,
    /// after the shard rewound to the fence. An error when one may be left,
    /// which the next start would replay.
    pub(crate) fn discard_above(&self, frame_number: u64) -> std::io::Result<()> {
        for entry in std::fs::read_dir(&self.directory)? {
            let path = entry?.path();
            if Self::record_name(&path).is_some_and(|(number, _)| number > frame_number) {
                Self::remove(&path)?;
            }
        }
        Ok(())
    }

    /// Whether a frame above `frame_number` is recorded as finalized here,
    /// or that cannot be told.
    pub(crate) fn any_above(&self, frame_number: u64) -> bool {
        match std::fs::read_dir(&self.directory) {
            Ok(mut entries) => entries.any(|entry| {
                entry.map_or(true, |entry| {
                    Self::record_name(&entry.path())
                        .is_some_and(|(number, _)| number > frame_number)
                })
            }),
            Err(error) => error.kind() != std::io::ErrorKind::NotFound,
        }
    }

    /// Drop the records above `fence` of a fenced session, which a member at
    /// or below the fence never applied: each that extends what one of
    /// `fenced` names, or a dropped one, and each whose certificate claims a
    /// generation other than `generation`, the session authorized from the
    /// fence. Its own records stay: its first frame names its genesis.
    /// Returns how many were dropped, or an error when one may be left.
    pub(crate) fn discard_unapplied_above(
        &self,
        fence: u64,
        fenced: &[[u8; 32]],
        generation: u64,
    ) -> std::io::Result<usize> {
        let records = self.load_files_above(fence)?;
        let mut discarded: std::collections::HashSet<Vec<u8>> =
            fenced.iter().map(|digest| digest.to_vec()).collect();
        let mut paths = Vec::new();
        for (path, (_, bytes, cert, _)) in records {
            let Some(header) = decode_app_frame(&bytes).and_then(|frame| frame.header) else {
                continue;
            };
            let foreign = discarded.contains(&header.parent_selector)
                || cert.as_deref().is_some_and(|cert| {
                    quil_cw_consensus::app_cert::unverified_finalization_epoch(cert)
                        != Some(generation)
                });
            if foreign {
                paths.push(path);
                if let Ok(selector) = quil_crypto::poseidon::hash_bytes_to_32(&header.output) {
                    discarded.insert(selector.to_vec());
                }
            }
        }
        // The highest first: stopped before all are gone, what is left still
        // extends what `fenced` names, and the next call finds it.
        for path in paths.iter().rev() {
            Self::remove(path)?;
        }
        Ok(paths.len())
    }

    /// Drop records of frames anchored before GLOBAL frame `activation`: a
    /// committee-handoff flag day discarded that history, and every session
    /// frame anchors at or after it. Returns how many were dropped, or an
    /// error when one may be left.
    pub(crate) fn discard_anchored_before(&self, activation: u64) -> std::io::Result<usize> {
        let mut dropped = 0;
        for (path, (_, bytes, _, _)) in self.load_files_above(0)? {
            let anchored = decode_app_frame(&bytes)
                .and_then(|frame| frame.header)
                .map_or(0, |h| h.global_frame_number);
            if anchored < activation {
                Self::remove(&path)?;
                dropped += 1;
            }
        }
        Ok(dropped)
    }

    /// Drop records at or below a materialized frame.
    fn prune_through(&self, frame_number: u64) {
        let Ok(entries) = std::fs::read_dir(&self.directory) else {
            return;
        };
        for path in entries.flatten().map(|entry| entry.path()) {
            let done = Self::record_name(&path).is_some_and(|(number, _)| number <= frame_number);
            if done {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

/// A synced write on a consensus host's own thread that takes longer than
/// this is reported.
const SLOW_WRITE: std::time::Duration = std::time::Duration::from_secs(1);

/// Run `write`, a synced write a consensus host waits for, and warn when it
/// took longer than [`SLOW_WRITE`]: the host sends no vote meanwhile.
pub(crate) fn timed_write<T>(
    site: &'static str,
    frame: u64,
    bytes: usize,
    write: impl FnOnce() -> T,
) -> T {
    let started = std::time::Instant::now();
    let written = write();
    let elapsed = started.elapsed();
    if elapsed > SLOW_WRITE {
        if let Some(attempts) =
            crate::bounded_warn::due("slow consensus write", site.as_bytes(), &[])
        {
            tracing::warn!(
                attempts,
                site,
                frame,
                bytes,
                ms = elapsed.as_millis() as u64,
                scope = "local",
                action = "check this node's disk: it is slow or busy, and votes wait for it",
                "a consensus host waited over 1 s for a synced write"
            );
        }
    }
    written
}

/// Gives terminal seals the durability [`AppSeamProposer`] gives data frames.
/// The handoff automaton builds and verifies seals itself, above the data
/// proposer, so they pass through here on their way to the vote.
struct PersistingSeals<P> {
    inner: P,
    bodies: Option<Arc<SealedBodies>>,
}

impl<P> PersistingSeals<P> {
    fn keep(&self, digest: &Digest, bytes: &[u8]) -> bool {
        match self.bodies.as_ref().filter(|_| Seal::is_encoding(bytes)) {
            Some(bodies) => bodies
                .persist(digest, bytes)
                .inspect_err(|error| {
                    if let Some(attempts) = crate::bounded_warn::due("cw app: could not persist a terminal seal", bodies.directory.as_os_str().as_encoded_bytes(), &[]) {
                        tracing::warn!(attempts, %error, "cw app: could not persist a terminal seal; abstaining");
                    }
                })
                .is_ok(),
            None => true,
        }
    }
}

impl<P: GlobalProposer> GlobalProposer for PersistingSeals<P> {
    fn propose(&self, view: u64, parent: Digest) -> Option<(Digest, Vec<u8>)> {
        self.inner.propose(view, parent)
    }
    fn verify(&self, view: u64, parent: Digest, digest: Digest, bytes: Option<Vec<u8>>) -> bool {
        self.inner.verify(view, parent, digest, bytes)
    }
    fn propose_retry(&self) -> Option<std::time::Duration> {
        self.inner.propose_retry()
    }
    fn proposal_pacing(&self, context: ProposalContext) -> Option<std::time::Duration> {
        self.inner.proposal_pacing(context)
    }
    fn verify_delay(&self, context: ProposalContext, bytes: &[u8]) -> Option<std::time::Duration> {
        self.inner.verify_delay(context, bytes)
    }
    fn propose_with_context(
        &self,
        context: quil_cw_consensus::adapters::ProposalContext,
    ) -> Option<(Digest, Vec<u8>)> {
        self.inner
            .propose_with_context(context)
            .filter(|(digest, bytes)| self.keep(digest, bytes))
    }
    fn propose_or_defer(
        &self,
        context: ProposalContext,
    ) -> std::result::Result<Option<(Digest, Vec<u8>)>, Deferral> {
        let built = self.inner.propose_or_defer(context)?;
        build_step(BuildStep::StoreWrite);
        Ok(built.filter(|(digest, bytes)| self.keep(digest, bytes)))
    }
    fn still_deferred(&self, context: ProposalContext) -> bool {
        self.inner.still_deferred(context)
    }
    fn verify_with_context(
        &self,
        context: quil_cw_consensus::adapters::ProposalContext,
        digest: Digest,
        bytes: Option<Vec<u8>>,
    ) -> bool {
        let copy = bytes.clone();
        self.inner.verify_with_context(context, digest, bytes)
            && copy.is_none_or(|bytes| self.keep(&digest, &bytes))
    }
    // The inner proposer's own waits (a vote whose parent a GLOBAL state
    // sync withholds, another private execution) and its end of patience pass through.
    fn verify_or_defer(
        &self,
        context: ProposalContext,
        digest: Digest,
        bytes: Option<Vec<u8>>,
    ) -> std::result::Result<bool, Deferral> {
        let copy = bytes.clone();
        self.inner
            .verify_or_defer(context, digest, bytes)
            .map(|verified| verified && copy.is_none_or(|bytes| self.keep(&digest, &bytes)))
    }
    fn verify_patience_ran_out(&self, context: ProposalContext, waited: std::time::Duration) {
        self.inner.verify_patience_ran_out(context, waited)
    }
}

pub struct AppSeamProposer {
    leader_provider: Arc<dyn LeaderProvider<AppShardState>>,
    validator: Arc<BlsAppFrameValidator>,
    assemble: AppFrameAssembler,
    filter: Vec<u8>,
    /// digest → frame_number (resolves the parent frame number from the simplex
    /// parent digest, which carries only the identity).
    block_meta: Arc<Mutex<HashMap<Digest, u64>>>,
    /// Body-root cross-check; see [`AppRequestsRootCheck`].
    requests_root_check: Option<AppRequestsRootCheck>,
    /// Whether this member can execute a frame it votes for, against the
    /// canonical state; a private parent brings its own.
    readiness: Option<AppReadinessCheck>,
    /// The body whose vote waits on that.
    passed: Mutex<Option<PassedVote>>,
    /// Whether this member has staged the covered sub-shard's committed data into
    /// its own CRDT. A member covers its shard's DATA before it can honestly
    /// produce/attest: without the leaves, `build_vote_openings` yields no storage
    /// openings, so the frame carries no attestation and the global proof-of-storage
    /// gate zeroes the shard reward. Until staged, proposal production and
    /// verification are disabled. Set true once the join-time / bootstrap
    /// data sync converges (see `AppEngineEvent::ShardDataBootstrapRequested`).
    data_ready: Arc<std::sync::atomic::AtomicBool>,
    /// See [`SealedBodies`]. `None` for an ephemeral (journal-less) host.
    sealed_bodies: Option<Arc<SealedBodies>>,
    /// The last declined turn was an expected skip (`no vote:`), which clears by
    /// itself: the cadence gate at the next global frame, an allocation on its
    /// way to Active at the next lifecycle step.
    paced: std::sync::atomic::AtomicBool,
    /// The last declined turn did not know its parent's height
    /// ([`GlobalProposer::lacks_parent`]).
    height_unknown: std::sync::atomic::AtomicBool,
    /// Executes a selected parent that is notarized but not yet materialized.
    private_parents: Option<Arc<crate::app_engine::AppParentExecutor>>,
    /// Wait for the parent to materialize before building on a private copy.
    /// A committee session's handoff proposer already waited.
    gate_private_proposals: bool,
    /// `(view, retries)` spent waiting for the selected parent to materialize
    /// or for its height to be readable.
    private_waits: Mutex<(u64, u32)>,
    /// Where a session notes why this member declines a turn or refuses a vote.
    liveness: Option<Arc<Liveness>>,
    /// Takes the unfinalized chain a proposal over a private parent builds
    /// on ([`Self::resend_parent_bodies`]).
    ancestor_sink: Option<Arc<dyn FrameSink>>,
    /// Bounds the re-send log lines while this host keeps re-sending.
    resent: Mutex<crate::bounded_warn::WarnLimiter<()>>,
}

/// What a vote checks against the selected parent.
#[derive(Clone, Copy)]
struct VoteChecks<'a> {
    /// The parent's number; `None` when unknown, which refuses.
    parent_number: Option<u64>,
    body: Option<&'a AppRequestsRootCheck>,
    ready: Option<&'a AppReadinessCheck>,
}

/// A proposal that passed every check in `view` and waits for this member's
/// proof verifications, by the hash of its bytes.
struct PassedVote {
    view: u64,
    body: [u8; 32],
    /// What it waited for when last asked.
    waits: NotReady,
}

/// Wait between two looks at the verifications a vote waits for.
const READINESS_DEFER: std::time::Duration = std::time::Duration::from_secs(2);

/// How far ahead of this node's latest GLOBAL frame a proposal's anchor may
/// be and still be waited for rather than refused.
const ANCHOR_DEFER_AHEAD: u64 = 2;

/// Wait between checks of a proposal whose anchor is on its way.
const ANCHOR_DEFER: std::time::Duration = std::time::Duration::from_millis(250);

/// Proposal retries (250 ms apart) waiting for a selected parent to
/// materialize before a leader builds on a private execution of it. Normally
/// the parent finalizes and materializes moments after its notarization.
const PRIVATE_PARENT_WAITS: u32 = 12;

impl AppSeamProposer {
    pub fn new(
        leader_provider: Arc<dyn LeaderProvider<AppShardState>>,
        validator: Arc<BlsAppFrameValidator>,
        assemble: AppFrameAssembler,
        filter: Vec<u8>,
        requests_root_check: Option<AppRequestsRootCheck>,
        data_ready: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            leader_provider,
            validator,
            assemble,
            filter,
            block_meta: Arc::new(Mutex::new(HashMap::new())),
            requests_root_check,
            readiness: None,
            passed: Mutex::new(None),
            data_ready,
            sealed_bodies: None,
            paced: std::sync::atomic::AtomicBool::new(false),
            height_unknown: std::sync::atomic::AtomicBool::new(false),
            private_parents: None,
            gate_private_proposals: true,
            private_waits: Mutex::new((0, 0)),
            liveness: None,
            ancestor_sink: None,
            resent: Mutex::new(crate::bounded_warn::WarnLimiter::new()),
        }
    }

    pub fn with_liveness(mut self, liveness: Option<Arc<Liveness>>) -> Self {
        self.liveness = liveness;
        self
    }

    fn note(&self, step: Step, view: u64, reason: &'static str, detail: impl Into<String>) {
        if let Some(liveness) = self.liveness.as_ref() {
            liveness.note(step, view, reason, detail);
        }
    }

    /// Vote only for frames `readiness` says this member can execute.
    pub(crate) fn with_readiness(mut self, readiness: Option<AppReadinessCheck>) -> Self {
        self.readiness = readiness;
        self
    }

    pub(crate) fn with_private_parents(
        mut self,
        executor: Arc<crate::app_engine::AppParentExecutor>,
        gate_proposals: bool,
    ) -> Self {
        self.private_parents = Some(executor);
        self.gate_private_proposals = gate_proposals;
        self
    }

    pub fn with_sealed_bodies(mut self, bodies: Arc<SealedBodies>) -> Self {
        self.sealed_bodies = Some(bodies);
        self
    }

    fn with_ancestor_sink(mut self, sink: Arc<dyn FrameSink>) -> Self {
        self.ancestor_sink = Some(sink);
        self
    }

    /// Returns false when a durable copy is required and could not be written:
    /// the caller must then neither propose nor vote for these bytes.
    fn persist_sealed(&self, digest: &Digest, bytes: &[u8]) -> bool {
        let Some(bodies) = self.sealed_bodies.as_ref() else {
            return true;
        };
        match bodies.persist(digest, bytes) {
            Ok(()) => true,
            Err(error) => {
                if let Some(attempts) = crate::bounded_warn::due(
                    "cw app: could not persist a sealed proposal body",
                    bodies.directory.as_os_str().as_encoded_bytes(),
                    &[],
                ) {
                    tracing::warn!(attempts, %error, "cw app: could not persist a sealed proposal body; abstaining");
                }
                false
            }
        }
    }

    /// Build peer ingress without capturing the validated parent-height index.
    /// Peer bytes are candidates until consensus verifies them; the digest does
    /// not authenticate a claimed height. Only validated or recovered frames
    /// may populate `block_meta`. A block from a named committee member is
    /// held as that member's ([`BlockStore::put_from`]). `arriving` hears each
    /// decoded block's digest and view just before it is stored.
    fn peer_ingress(self: &Arc<Self>, store: BlockStore) -> AppBlockIngress {
        Arc::new(
            move |bytes: Vec<u8>, sender: Option<&[u8]>, arriving: Arriving<'_>| {
                let hold = |digest: Digest, bytes: Vec<u8>| match sender {
                    Some(sender) => store.put_from(digest, bytes, sender),
                    None => store.put(digest, bytes),
                };
                if Seal::is_encoding(&bytes) {
                    // A peer's terminal-seal proposal: a candidate until this
                    // member's own automaton verifies it against its parent.
                    if let Ok(seal) = Seal::decode(&bytes) {
                        let digest = digest_from_identity(seal.digest());
                        arriving(digest, seal.view);
                        hold(digest, bytes);
                    }
                    return;
                }
                let Some(frame) = decode_app_frame(&bytes) else {
                    tracing::debug!("cw app block ingress: undecodable frame, dropping");
                    return;
                };
                let Some(header) = frame.header.as_ref() else {
                    return;
                };
                let Some(digest) = app_frame_digest(&frame) else {
                    return;
                };
                let frame_number = header.frame_number;
                arriving(digest, header.rank);
                hold(digest, bytes);
                tracing::debug!(
                    frame = frame_number,
                    "cw app block ingress: stored peer frame"
                );
            },
        )
    }

    /// Record the height of a validated or locally recovered frame.
    pub fn note_frame(&self, digest: Digest, frame_number: u64) {
        self.block_meta.lock().unwrap().insert(digest, frame_number);
    }

    fn recover_head(
        &self,
        store: &BlockStore,
        frame: &AppShardFrame,
    ) -> quil_types::error::Result<()> {
        let header = frame.header.as_ref().ok_or_else(|| {
            quil_types::error::QuilError::Internal("recovered app head has no header".into())
        })?;
        if header.address != self.filter {
            return Err(quil_types::error::QuilError::Internal(
                "recovered app head belongs to another shard".into(),
            ));
        }
        let digest = app_frame_digest(frame).ok_or_else(|| {
            quil_types::error::QuilError::Internal(
                "cannot derive recovered app head identity".into(),
            )
        })?;
        store.put(digest, encode_app_frame(frame));
        self.note_frame(digest, header.frame_number);
        Ok(())
    }
}

impl GlobalProposer for AppSeamProposer {
    fn propose_retry(&self) -> Option<std::time::Duration> {
        self.paced
            .load(std::sync::atomic::Ordering::Acquire)
            .then_some(std::time::Duration::from_millis(250))
    }

    fn lacks_parent(&self) -> bool {
        self.height_unknown
            .load(std::sync::atomic::Ordering::Acquire)
    }

    fn propose(&self, view: u64, parent_digest: Digest) -> Option<(Digest, Vec<u8>)> {
        self.propose_with(
            self.leader_provider.as_ref(),
            view,
            parent_digest,
            Err("not validated by this member".into()),
        )
    }

    fn propose_with_context(&self, context: ProposalContext) -> Option<(Digest, Vec<u8>)> {
        self.propose_or_defer(context).unwrap_or(None)
    }

    /// Deferred while another parent's private execution runs: this leader
    /// builds once it ended.
    fn propose_or_defer(
        &self,
        context: ProposalContext,
    ) -> std::result::Result<Option<(Digest, Vec<u8>)>, Deferral> {
        build_step(BuildStep::Parent);
        self.height_unknown
            .store(false, std::sync::atomic::Ordering::Release);
        let Some(parents) = self.private_parents.as_ref() else {
            return Ok(self.propose(context.view, context.parent));
        };
        let canonical = match parents.materialized_height(context.parent) {
            Ok(None) => None,
            Ok(Some(height)) => Some(Ok(height)),
            // A state this executor cannot read now: only a height this
            // member validated serves.
            Err(error) => Some(Err(error.to_string())),
        };
        if let Some(height) = canonical {
            let materialized = height.is_ok();
            let proposal = self.propose_with(
                self.leader_provider.as_ref(),
                context.view,
                context.parent,
                height,
            );
            if materialized && proposal.is_some() {
                self.settle_resends();
            }
            return Ok(proposal);
        }
        if self.gate_private_proposals && self.count_parent_wait(context.view) {
            self.note(
                Step::Propose,
                context.view,
                "waiting for the selected parent to materialize",
                format!("parent view {}", context.parent_view),
            );
            self.paced.store(true, std::sync::atomic::Ordering::Release);
            return Ok(None);
        }
        let (parent, leader) = match parents
            .prepare(context.parent, context.parent_view)
            .and_then(|parent| {
                parents
                    .leader_for(&parent, context.view)
                    .map(|leader| (parent, leader))
            }) {
            Ok(prepared) => prepared,
            Err(error) => {
                if let Some(reason) = execution_wait(&error) {
                    return Err(self.wait_busy(Step::Propose, context.view, reason, &error));
                }
                tracing::debug!(view = context.view, %error, "cw app propose: selected parent not executable privately");
                self.note(
                    Step::Propose,
                    context.view,
                    self.unusable_parent(context.parent),
                    error.to_string(),
                );
                self.paced.store(true, std::sync::atomic::Ordering::Release);
                return Ok(None);
            }
        };
        // Linked number by number from the materialized tip, not claimed.
        let height = Ok(parent.frame_number);
        let proposal = self.propose_with(leader.as_ref(), context.view, context.parent, height);
        // Only with a proposal that goes out: a declined turn is asked again
        // every 250 ms and would send the chain each time.
        if proposal.is_some() {
            self.resend_parent_bodies(&parent, context);
        }
        Ok(proposal)
    }

    fn still_deferred(&self, context: ProposalContext) -> bool {
        self.private_parents
            .as_ref()
            .is_some_and(|parents| parents.keeps_waiting(context.parent))
    }

    fn verify_with_context(
        &self,
        context: ProposalContext,
        digest: Digest,
        bytes: Option<Vec<u8>>,
    ) -> bool {
        self.check_proposal(context, digest, bytes).unwrap_or(false)
    }

    /// [`Self::verify_with_context`], waiting while the selected parent is
    /// executing here: refused at once, its honest child would lose this
    /// member's vote.
    fn verify_or_defer(
        &self,
        context: ProposalContext,
        digest: Digest,
        bytes: Option<Vec<u8>>,
    ) -> std::result::Result<bool, Deferral> {
        if let Some(delay) = bytes
            .as_deref()
            .and_then(|bytes| self.verify_delay(context, bytes))
        {
            return Err(delay.into());
        }
        self.check_proposal(context, digest, bytes)
    }

    fn verify(&self, view: u64, parent: Digest, digest: Digest, bytes: Option<Vec<u8>>) -> bool {
        let checks = self.canonical_checks(self.noted_number(&parent));
        self.verify_with(checks, None, view, parent, digest, bytes)
            .unwrap_or(false)
    }

    /// One bounded line for a view this member declines because a
    /// verification did not end in time.
    fn verify_patience_ran_out(&self, context: ProposalContext, waited: std::time::Duration) {
        let waits = self
            .passed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|passed| passed.view == context.view)
            .map(|passed| passed.waits.clone());
        let Some(waits) = waits else {
            return;
        };
        let leader = context.leader;
        if let Some(declined) = crate::bounded_warn::due(
            "shard proposal: not verified here in time",
            &self.filter,
            leader.as_ref().map_or(&[][..], |leader| &leader[..]),
        ) {
            tracing::info!(
                filter = %hex::encode(&self.filter),
                view = context.view,
                leader = %leader.map(hex::encode).unwrap_or_default(),
                declined,
                waited_secs = waited.as_secs(),
                bundle = %hex::encode(&waits.bundle[..4]),
                age_secs = waits.age.map(|age| age.as_secs()),
                not_checked = waits.reason,
                check = waits.check,
                queued_ahead = waits.queued_ahead,
                frames_waited = crate::app_engine::FRAMES_WAITED
                    .load(std::sync::atomic::Ordering::Relaxed),
                scope = "this worker",
                action = "an expected wait: the verification goes on, and a later proposal carries the \
                          operation again; if one leader's proposals repeat it, report this line \
                          with its shard to the maintainer",
                "declined a shard proposal: an operation it carries was not verified here in time \
                 (frames_waited: finalized frames whose execution waited for a verification all the same)"
            );
        }
    }

    /// Waits while the proposal's anchored GLOBAL frame is just ahead of this
    /// node's latest: members build on a GLOBAL frame as soon as it
    /// finalizes, and one that receives it moments later refused (nullified)
    /// their proposals instead. The adapter asks again while the view lasts;
    /// an anchor further ahead, or one below this node's head (a hole), is
    /// checked and refused as before.
    fn verify_delay(&self, context: ProposalContext, bytes: &[u8]) -> Option<std::time::Duration> {
        let frame = decode_app_frame(bytes)?;
        let (wanted, Some(latest)) = self.validator.missing_global_anchor(&frame)? else {
            return None;
        };
        if wanted > latest && wanted - latest <= ANCHOR_DEFER_AHEAD {
            tracing::debug!(
                view = context.view,
                wanted,
                latest,
                "cw app verify: anchored global frame not here yet; deferring the vote"
            );
            self.note(
                Step::Verify,
                context.view,
                "anchored GLOBAL frame not here yet",
                format!("anchor {wanted}, latest {latest}"),
            );
            return Some(ANCHOR_DEFER);
        }
        None
    }
}

impl AppSeamProposer {
    /// Count one more retry spent on `view`'s parent; false once
    /// [`PRIVATE_PARENT_WAITS`] are spent.
    fn count_parent_wait(&self, view: u64) -> bool {
        let mut waits = self.private_waits.lock().unwrap_or_else(|e| e.into_inner());
        *waits = if waits.0 == view {
            (view, waits.1.saturating_add(1))
        } else {
            (view, 1)
        };
        waits.1 <= PRIVATE_PARENT_WAITS
    }

    /// Why a turn cannot build on `parent`, by whether a body of it is here.
    fn unusable_parent(&self, parent: Digest) -> &'static str {
        let held = self
            .private_parents
            .as_ref()
            .is_some_and(|parents| parents.holds_body(parent));
        if held {
            PARENT_NOT_USABLE
        } else {
            PARENT_NOT_HELD
        }
    }

    /// Note that `step` waits for an execution here, and why, and wait.
    fn wait_busy(
        &self,
        step: Step,
        view: u64,
        reason: &'static str,
        error: &QuilError,
    ) -> Deferral {
        let detail = error.to_string();
        self.note(step, view, reason, detail.clone());
        Deferral::busy(detail)
    }

    /// The vote's checks against the canonical state, at frame
    /// `parent_number`.
    fn canonical_checks(&self, parent_number: Option<u64>) -> VoteChecks<'_> {
        VoteChecks {
            parent_number,
            body: self.requests_root_check.as_ref(),
            ready: self.readiness.as_ref(),
        }
    }

    /// Build on `parent_digest` at `height`: the materialized tip's or the
    /// private execution's, or why neither gives one, when only a height this
    /// member validated or recovered (`block_meta`) serves. A body merely
    /// received never does: its digest does not cover the number it claims.
    fn propose_with(
        &self,
        leader_provider: &dyn LeaderProvider<AppShardState>,
        view: u64,
        parent_digest: Digest,
        height: std::result::Result<u64, String>,
    ) -> Option<(Digest, Vec<u8>)> {
        self.paced
            .store(false, std::sync::atomic::Ordering::Release);
        // Don't take our leader turn until the covered shard's data is staged —
        // proposing on empty state produces a frame with no storage attestation
        // (reward withheld) and forks the shard's real state. Skipping lets the
        // view rotate to a staged member.
        if !self.data_ready.load(std::sync::atomic::Ordering::Acquire)
            || self.requests_root_check.is_none()
        {
            tracing::debug!(
                view,
                data_ready = self.data_ready.load(std::sync::atomic::Ordering::Acquire),
                validator = self.requests_root_check.is_some(),
                "cw app propose: not ready — skipping turn",
            );
            self.note(Step::Propose, view, self.unready_reason(), String::new());
            return None;
        }
        tracing::debug!(view, "cw app propose: building proposal");
        build_step(BuildStep::StateRead);
        let prior_state_id: Vec<u8> = digest_to_identity(&parent_digest).to_vec();
        let height = height.or_else(|why| {
            let known = self.block_meta.lock().unwrap().get(&parent_digest).copied();
            known.ok_or(why)
        });
        let prior_frame_number = match height {
            Ok(number) => number,
            Err(why) => {
                // The parent may finalize here, or the state become readable,
                // moments from now: ask again, for seconds and not the whole
                // leader timeout. Counted by reason in the refusal summary.
                let again = self.count_parent_wait(view);
                self.height_unknown
                    .store(true, std::sync::atomic::Ordering::Release);
                self.paced
                    .store(again, std::sync::atomic::Ordering::Release);
                tracing::debug!(view, %why, "cw app propose: parent height unknown");
                self.note(
                    Step::Propose,
                    view,
                    self.unusable_parent(parent_digest),
                    format!(
                        "{}: height unknown: {why}",
                        hex::encode(&prior_state_id[..4])
                    ),
                );
                return None;
            }
        };

        // The leader checks that its local shard head matches this exact
        // consensus-selected number and identity before building a child.
        let state = match leader_provider.prove_next_state(
            view,
            &self.filter,
            prior_frame_number,
            &prior_state_id,
        ) {
            Ok(state) => state,
            Err(error) => {
                // "no vote: …" is the expected skip while this leader's shard
                // head catches up to the chosen parent; anything else is a fault.
                // Every "no vote:" refusal clears by itself (the next global
                // frame, a lifecycle transition, a parent landing): hold the
                // turn rather than nullify at network speed.
                if error.to_string().contains("no vote:") {
                    self.paced.store(true, std::sync::atomic::Ordering::Release);
                }
                if error.to_string().contains("no vote:") {
                    tracing::debug!(view, prior_frame_number, %error, "cw app propose: cannot build on the parent yet — skipping turn");
                    self.note(
                        Step::Propose,
                        view,
                        "leader not ready to build on the parent",
                        format!("parent frame {prior_frame_number}: {error}"),
                    );
                } else {
                    if let Some(attempts) = crate::bounded_warn::due(
                        "prove_next_state failed — skipping turn",
                        &self.filter,
                        &[],
                    ) {
                        tracing::warn!(attempts, view, prior_frame_number, %error, "cw app propose: prove_next_state failed — skipping turn");
                    }
                    self.note(
                        Step::Propose,
                        view,
                        "building the next state failed",
                        format!("parent frame {prior_frame_number}: {error}"),
                    );
                }
                return None;
            }
        };

        build_step(BuildStep::Other);
        // The engine assembles the FULL frame (header + recorded requests).
        let Some(frame) = (self.assemble)(&state) else {
            if let Some(attempts) =
                crate::bounded_warn::due("frame assembly failed — skipping turn", &self.filter, &[])
            {
                tracing::warn!(
                    attempts,
                    view,
                    prior_frame_number,
                    "cw app propose: frame assembly failed — skipping turn"
                );
            }
            self.note(
                Step::Propose,
                view,
                "frame assembly failed",
                format!("parent frame {prior_frame_number}"),
            );
            return None;
        };
        let (Some(header), Some(digest)) = (frame.header.as_ref(), app_frame_digest(&frame)) else {
            self.note(
                Step::Propose,
                view,
                "frame assembly failed",
                "no header or identity",
            );
            return None;
        };
        if header.address != self.filter
            || header.rank != view
            || header.parent_selector != parent_digest.as_ref()
        {
            if let Some(attempts) = crate::bounded_warn::due(
                "assembled frame changed the selected shard, view",
                &self.filter,
                &[],
            ) {
                tracing::warn!(
                    attempts,
                    view,
                    "cw app propose: assembled frame changed the selected shard, view or parent"
                );
            }
            self.note(
                Step::Propose,
                view,
                "assembled frame changed its shard, view or parent",
                String::new(),
            );
            return None;
        }
        let frame_number = header.frame_number;
        let bytes = encode_app_frame(&frame);

        build_step(BuildStep::StoreWrite);
        let persisted = self.persist_sealed(&digest, &bytes);
        build_step(BuildStep::Other);
        if !persisted {
            self.note(
                Step::Propose,
                view,
                "proposal body not persisted",
                String::new(),
            );
            return None;
        }
        self.block_meta.lock().unwrap().insert(digest, frame_number);
        Some((digest, bytes))
    }

    /// The height of a validated or recovered frame ([`Self::note_frame`]).
    fn noted_number(&self, digest: &Digest) -> Option<u64> {
        self.block_meta.lock().unwrap().get(digest).copied()
    }

    /// A vote's complete check. The proposal is judged against its selected
    /// parent's own state and number: the materialized tip, or a private
    /// execution of the parent. With neither there is no vote: the canonical
    /// state is then another frame's, the parent's pre-state among them, and
    /// a second frame at the parent's number passes against it. `Err` waits as
    /// long as the view: while the parent is executing here, while another
    /// parent's private execution runs, and when this one's was stopped or got
    /// no answer on a proof. The last wait, for this member's proof
    /// verifications, is bounded ([`Self::verify_with`]).
    fn check_proposal(
        &self,
        context: ProposalContext,
        digest: Digest,
        bytes: Option<Vec<u8>>,
    ) -> std::result::Result<bool, Deferral> {
        let check = |checks: VoteChecks<'_>, bytes| {
            self.verify_with(
                checks,
                context.leader,
                context.view,
                context.parent,
                digest,
                bytes,
            )
        };
        let Some(parents) = self.private_parents.as_ref() else {
            let number = self.noted_number(&context.parent);
            return check(self.canonical_checks(number), bytes);
        };
        if !self.data_ready.load(std::sync::atomic::Ordering::Acquire) {
            // Refused whatever the parent is.
            return check(self.canonical_checks(None), bytes);
        }
        let tip = parents.materialized_height(context.parent);
        self.note_tip_read(context.view, tip.as_ref().err());
        match tip {
            Ok(Some(height)) => return check(self.canonical_checks(Some(height)), bytes),
            Ok(None) => {}
            Err(error) => {
                self.note(
                    Step::Verify,
                    context.view,
                    parent_fault(&error).unwrap_or("materialized tip unreadable"),
                    error.to_string(),
                );
                return Ok(false);
            }
        }
        let error = match parents.prepare(context.parent, context.parent_view) {
            Ok(parent) => {
                let checks = VoteChecks {
                    parent_number: Some(parent.frame_number),
                    body: Some(&parent.check),
                    ready: self.readiness.as_ref().map(|_| &parent.readiness),
                };
                return check(checks, bytes);
            }
            Err(error) => error,
        };
        // The parent may have become the tip since the read above: the next
        // ask then checks against it.
        let waits = execution_wait(&error).or_else(|| {
            (error.is_parent_executing()
                || quil_execution::token_intrinsic::proof_unanswered(&error)
                || parents
                    .is_canonical_parent(context.parent)
                    .unwrap_or_default())
            .then_some(PARENT_EXECUTING)
        });
        if let Some(reason) = waits {
            return Err(self.wait_busy(Step::Verify, context.view, reason, &error));
        }
        tracing::debug!(view = context.view, %error, "cw app verify: selected parent not executable privately");
        let error = crate::app_handoff::named_crash(error);
        self.note(
            Step::Verify,
            context.view,
            parent_fault(&error).unwrap_or(if error.is_execution_unavailable() {
                crate::app_stall::PARENT_UNAVAILABLE
            } else {
                "selected parent not executable privately"
            }),
            error.to_string(),
        );
        Ok(false)
    }

    /// Log a vote's read of the materialized tip: its first failure, repeats
    /// at most every [`crate::bounded_warn::WARN_REPEAT`], and its recovery.
    fn note_tip_read(&self, view: u64, error: Option<&quil_types::error::QuilError>) {
        use crate::bounded_warn::{failed, succeeded, Report};
        let key = ("shard-vote-tip-read", self.filter.clone(), 0, 0);
        match error {
            Some(error) => {
                if let Some(Report::Failing { attempts, duration }) = failed(&key, 0) {
                    tracing::warn!(
                        view,
                        filter = %hex::encode(&self.filter),
                        attempts,
                        ongoing_secs = duration.as_secs(),
                        %error,
                        scope = "this worker",
                        action = %format!(
                            "it votes for no proposal of this shard until the read succeeds; check this node's \
                             disk, its free space and the store's file permissions; if it repeats, {}",
                            quil_forest::storage_health::damaged_state_next_step(Some(
                                quil_forest::StoreRole::Worker(0),
                            ))
                        ),
                        "refused to vote for a shard proposal: this node's materialized tip is unreadable"
                    );
                }
            }
            None => {
                if let Some(Report::Recovered { attempts, duration }) = succeeded(&key, 0) {
                    tracing::info!(
                        view,
                        filter = %hex::encode(&self.filter),
                        attempts,
                        duration_secs = duration.as_secs(),
                        "this node's materialized tip is readable again; voting on shard proposals resumes"
                    );
                }
            }
        }
    }

    /// Refuse a proposal because this node's store failed ([`is_store_fault`])
    /// to give what checks it. The fault is this node's, whoever proposed, so
    /// the shard has one line for it, repeated at most every
    /// [`crate::bounded_warn::WARN_REPEAT`] until [`Self::note_store_reads`].
    fn refuse_for_store(&self, view: u64, frame: u64, reason: &'static str, detail: String) {
        use crate::bounded_warn::{failed, Report};
        if let Some(Report::Failing { attempts, duration }) = failed(&self.store_fault_key(), 0) {
            tracing::warn!(
                attempts,
                ongoing_secs = duration.as_secs(),
                view,
                frame,
                reason,
                %detail,
                filter = %hex::encode(&self.filter),
                scope = "this worker",
                action = proposal_refusal_action(reason),
                "refused to vote for a shard proposal: {}",
                refusal_text(reason)
            );
        }
        self.note(Step::Verify, view, reason, detail);
    }

    /// The store gave all a proposal is checked against: say once that an
    /// episode of [`Self::refuse_for_store`] ended.
    fn note_store_reads(&self, view: u64) {
        use crate::bounded_warn::{succeeded, Report};
        if let Some(Report::Recovered { attempts, duration }) =
            succeeded(&self.store_fault_key(), 0)
        {
            tracing::info!(
                view,
                filter = %hex::encode(&self.filter),
                attempts,
                duration_secs = duration.as_secs(),
                "this node's store gives its records again; voting on shard proposals resumes"
            );
        }
    }

    fn store_fault_key(&self) -> (&'static str, Vec<u8>, u64, u64) {
        ("shard-vote-records-read", self.filter.clone(), 0, 0)
    }

    /// The vote on a proposal: no, yes, or later. A frame that passes every
    /// check but that this member cannot execute without a long verification
    /// ([`AppReadinessCheck`]) gets no yes: the vote is asked again while the
    /// verification may still end in time. Until then only that is asked, not
    /// the checks this body passed in this view; they run once more before
    /// the yes.
    fn verify_with(
        &self,
        checks: VoteChecks<'_>,
        leader: Option<[u8; 32]>,
        view: u64,
        parent: Digest,
        digest: Digest,
        bytes: Option<Vec<u8>>,
    ) -> std::result::Result<bool, Deferral> {
        let frame = bytes.as_deref().and_then(decode_app_frame);
        let body = bytes.as_deref().map(|bytes| (bytes, frame.as_ref()));
        let hash: Option<[u8; 32]> = bytes.as_deref().map(|bytes| {
            use sha2::Digest as _;
            sha2::Sha256::digest(bytes).into()
        });
        let passed = self
            .passed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|passed| passed.view == view && Some(passed.body) == hash);
        if let (true, Some(frame)) = (passed, frame.as_ref()) {
            self.ready(checks.ready, frame, hash, view)?;
        }
        if !self.passes_checks(checks, leader, view, parent, digest, body)? {
            return Ok(false);
        }
        let (Some(bytes), Some(frame)) = (bytes.as_deref(), frame.as_ref()) else {
            return Ok(false);
        };
        self.ready(checks.ready, frame, hash, view)?;
        if !self.persist_sealed(&digest, bytes) {
            self.note(
                Step::Verify,
                view,
                "proposal body not persisted",
                String::new(),
            );
            return Ok(false);
        }
        if let Some(header) = frame.header.as_ref() {
            self.block_meta
                .lock()
                .unwrap()
                .insert(digest, header.frame_number);
        }
        Ok(true)
    }

    /// Whether `frame`, of hash `body`, waits for this member's proof
    /// verifications, which defers its vote in `view` and remembers that the
    /// body passed the checks.
    fn ready(
        &self,
        check: Option<&AppReadinessCheck>,
        frame: &AppShardFrame,
        body: Option<[u8; 32]>,
        view: u64,
    ) -> std::result::Result<(), Deferral> {
        let Some(waits) = check.and_then(|check| check(frame).err()) else {
            return Ok(());
        };
        tracing::debug!(
            view,
            reason = waits.reason,
            check = waits.check,
            "cw app verify: an operation of the frame is not verified here; deferring the vote"
        );
        self.note(
            Step::Verify,
            view,
            "an operation of the frame is not verified here yet",
            waits.reason,
        );
        let why = waits.reason.to_string();
        if let Some(body) = body {
            *self.passed.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(PassedVote { view, body, waits });
        }
        Err(Deferral {
            delay: READINESS_DEFER,
            until_view_end: false,
            why: Some(why),
        })
    }

    /// Every check of a proposal but [`Self::ready`]'s, each refusal noted.
    /// `body` is its bytes and, where they decode, its frame. `Err` waits, as
    /// long as the view, for the engine's height to reach the parent.
    fn passes_checks(
        &self,
        checks: VoteChecks<'_>,
        leader: Option<[u8; 32]>,
        view: u64,
        parent: Digest,
        digest: Digest,
        body: Option<(&[u8], Option<&AppShardFrame>)>,
    ) -> std::result::Result<bool, Deferral> {
        let VoteChecks {
            parent_number,
            body: requests_root_check,
            ..
        } = checks;
        // Approval is a vote and seals these bytes as locally verified. A
        // syncing member must never approve data it cannot validate.
        if !self.data_ready.load(std::sync::atomic::Ordering::Acquire)
            || requests_root_check.is_none()
        {
            // Counted by reason in the worker's refusal summary.
            tracing::debug!(
                view,
                "cw app verify: state or validation dependencies unavailable"
            );
            self.note(Step::Verify, view, self.unready_reason(), String::new());
            return Ok(false);
        }
        let Some((bytes, frame)) = body else {
            // Counted by reason in the worker's refusal summary.
            tracing::debug!(view, "cw app verify: block not delivered (nullify)");
            self.note(Step::Verify, view, "block not delivered", String::new());
            return Ok(false);
        };
        let Some(frame) = frame else {
            if let Some(attempts) = crate::bounded_warn::due(
                "shard proposal: its block does not decode",
                &self.filter,
                leader.as_ref().map_or(&[][..], |leader| &leader[..]),
            ) {
                tracing::warn!(attempts, view, filter = %hex::encode(&self.filter), bytes = bytes.len(),
                    leader = %leader.map(hex::encode).unwrap_or_default(), action = "no action needed for a one-off refusal; if the same leader repeats it, report this \
                              line with its shard and frame to the maintainer",
                    "refused to vote for a shard proposal: its block does not decode");
            }
            self.note(
                Step::Verify,
                view,
                "undecodable block",
                format!("{} bytes", bytes.len()),
            );
            return Ok(false);
        };
        let Some(header) = frame.header.as_ref() else {
            self.note(Step::Verify, view, "undecodable block", "no header");
            return Ok(false);
        };
        if header.address != self.filter
            || header.rank != view
            || header.parent_selector != parent.as_ref()
        {
            if let Some(attempts) = crate::bounded_warn::due(
                "shard proposal: it names another shard, view or parent",
                &self.filter,
                leader.as_ref().map_or(&[][..], |leader| &leader[..]),
            ) {
                tracing::warn!(
                    attempts,
                    view,
                    rank = header.rank,
                    frame = header.frame_number,
                    filter = %hex::encode(&self.filter),
                    leader = %leader.map(hex::encode).unwrap_or_default(),
                    action = "no action needed for a one-off refusal; if the same leader repeats it, report this \
                              line with its shard and frame to the maintainer",
                    "refused to vote for a shard proposal: it names another shard, view or parent"
                );
            }
            self.note(
                Step::Verify,
                view,
                "shard, view or parent differs",
                format!(
                    "frame {} rank {}, shard matches {}, parent matches {}",
                    header.frame_number,
                    header.rank,
                    header.address == self.filter,
                    header.parent_selector == parent.as_ref(),
                ),
            );
            return Ok(false);
        }
        // The digest of the parent does not bind this frame's number: a frame
        // repeating the parent's number, or skipping one, is refused here.
        // Frame number 0 follows no parent.
        let expected = parent_number.and_then(|number| number.checked_add(1));
        if expected != Some(header.frame_number) {
            if let Some(attempts) = crate::bounded_warn::due(
                "shard proposal: its number does not follow its parent's",
                &self.filter,
                leader.as_ref().map_or(&[][..], |leader| &leader[..]),
            ) {
                tracing::warn!(
                    attempts,
                    view,
                    frame = header.frame_number,
                    parent_frame = parent_number,
                    filter = %hex::encode(&self.filter),
                    leader = %leader.map(hex::encode).unwrap_or_default(),
                    action = "no action needed for a one-off refusal; if the same leader repeats it, report this \
                              line with its shard and frame to the maintainer",
                    "refused to vote for a shard proposal: its number does not follow its parent's"
                );
            }
            self.note(
                Step::Verify,
                view,
                "frame number does not follow its parent's",
                format!(
                    "frame {}, parent frame {parent_number:?}",
                    header.frame_number
                ),
            );
            return Ok(false);
        }
        // Hash storage proofs (decided 2026-10-21): GLOBAL chains a frame's
        // openings root into its proposer's storage seat and withholds the
        // storage share (before epoch 1342: kicks) of a member that never
        // proves what was chained there, so a frame must name the view's
        // leader as its proposer.
        let hash_storage = header.global_frame_number > 0
            && quil_types::consensus::hash_storage_proofs_at(
                quil_types::consensus::epoch_for_frame(header.global_frame_number),
            );
        if let Some(leader) =
            leader.filter(|leader| hash_storage && header.prover.as_slice() != leader)
        {
            if let Some(attempts) = crate::bounded_warn::due(
                "it names another proposer than the view's leader",
                &self.filter,
                &leader[..],
            ) {
                tracing::warn!(attempts, view, frame = header.frame_number, prover = %hex::encode(&header.prover),
                    leader = %hex::encode(leader), filter = %hex::encode(&self.filter), action = "no action needed for a one-off refusal; if the same leader repeats it, report this \
                              line with its shard and frame to the maintainer",
                    "refused to vote for a shard proposal: it names another proposer than the view's leader");
            }
            self.note(
                Step::Verify,
                view,
                "proposer is not the view's leader",
                format!("frame {}", header.frame_number),
            );
            return Ok(false);
        }
        let latest = match self.validator.latest_global() {
            Ok(latest) => latest,
            Err(error) => {
                let detail = format!("frame {}, {error}", header.frame_number);
                self.refuse_for_store(view, header.frame_number, RECORDS_UNREADABLE, detail);
                return Ok(false);
            }
        };
        if let Some(latest) = self.validator.unanchored_after_activation(frame, latest) {
            if let Some(attempts) = crate::bounded_warn::due(
                "shard proposal: it names no GLOBAL anchor, which GLOBAL requires now",
                &self.filter,
                leader.as_ref().map_or(&[][..], |leader| &leader[..]),
            ) {
                tracing::warn!(
                    attempts,
                    view,
                    frame = header.frame_number,
                    latest_global = latest,
                    filter = %hex::encode(&self.filter),
                    leader = %leader.map(hex::encode).unwrap_or_default(),
                    action = "no action needed for a one-off refusal; if the same leader repeats it, report this \
                              line with its shard and frame to the maintainer",
                    "refused to vote for a shard proposal: it names no GLOBAL anchor, which GLOBAL requires now"
                );
            }
            self.note(
                Step::Verify,
                view,
                "frame names no GLOBAL anchor",
                format!(
                    "frame {}, latest GLOBAL frame {latest}",
                    header.frame_number
                ),
            );
            return Ok(false);
        }
        if let Some(latest) = self.validator.fee_vote_out_of_bounds_now(frame, latest) {
            if let Some(attempts) = crate::bounded_warn::due(
                "shard proposal: its fee vote is outside the bounds every leader computes",
                &self.filter,
                leader.as_ref().map_or(&[][..], |leader| &leader[..]),
            ) {
                tracing::warn!(
                    attempts,
                    view,
                    frame = header.frame_number,
                    fee_vote = header.fee_multiplier_vote,
                    anchor = header.global_frame_number,
                    latest_global = latest,
                    filter = %hex::encode(&self.filter),
                    leader = %leader.map(hex::encode).unwrap_or_default(),
                    action = "no action needed for a one-off refusal; if the same leader repeats it, report this \
                              line with its shard and frame to the maintainer",
                    "refused to vote for a shard proposal: its fee vote is outside the bounds every leader computes"
                );
            }
            self.note(
                Step::Verify,
                view,
                "fee vote out of range",
                format!(
                    "frame {}, vote {}, latest GLOBAL frame {latest}",
                    header.frame_number, header.fee_multiplier_vote
                ),
            );
            return Ok(false);
        }
        if let Some(latest) = self.validator.config_replay_stale_now(frame, latest) {
            if let Some(attempts) = crate::bounded_warn::due(
                "shard proposal: config replay",
                &self.filter,
                leader.as_ref().map_or(&[][..], |leader| &leader[..]),
            ) {
                tracing::warn!(
                    attempts,
                    view,
                    frame = header.frame_number,
                    anchor = header.global_frame_number,
                    latest_global = latest,
                    filter = %hex::encode(&self.filter),
                    leader = %leader.map(hex::encode).unwrap_or_default(),
                    action = "no action needed for a one-off refusal; if the same leader repeats it, report this \
                              line with its shard and frame to the maintainer",
                    "refused to vote for a shard proposal: anchored before the config replay frame, it carries a \
                     deploy or an owner's update"
                );
            }
            self.note(
                Step::Verify,
                view,
                "frame replays a configuration op",
                format!(
                    "frame {}, anchor {}, latest GLOBAL frame {latest}",
                    header.frame_number, header.global_frame_number
                ),
            );
            return Ok(false);
        }
        if let Some(latest) = self.validator.ownerless_deploy_now(frame, latest) {
            if let Some(attempts) = crate::bounded_warn::due(
                "shard proposal: owner key",
                &self.filter,
                leader.as_ref().map_or(&[][..], |leader| &leader[..]),
            ) {
                tracing::warn!(
                    attempts,
                    view,
                    frame = header.frame_number,
                    anchor = header.global_frame_number,
                    latest_global = latest,
                    filter = %hex::encode(&self.filter),
                    leader = %leader.map(hex::encode).unwrap_or_default(),
                    action = "no action needed for a one-off refusal; if the same leader repeats it, report this \
                              line with its shard and frame to the maintainer",
                    "refused to vote for a shard proposal: anchored before the owner key frame, it carries a \
                     deploy naming an owner"
                );
            }
            self.note(
                Step::Verify,
                view,
                "frame deploys without the owner",
                format!(
                    "frame {}, anchor {}, latest GLOBAL frame {latest}",
                    header.frame_number, header.global_frame_number
                ),
            );
            return Ok(false);
        }
        if let Some(latest) = self.validator.cross_domain_compute_now(frame, latest) {
            if let Some(attempts) = crate::bounded_warn::due(
                "shard proposal: cross-domain compute",
                &self.filter,
                leader.as_ref().map_or(&[][..], |leader| &leader[..]),
            ) {
                tracing::warn!(
                    attempts,
                    view,
                    frame = header.frame_number,
                    anchor = header.global_frame_number,
                    latest_global = latest,
                    filter = %hex::encode(&self.filter),
                    leader = %leader.map(hex::encode).unwrap_or_default(),
                    action = "no action needed for a one-off refusal; if the same leader repeats it, report this \
                              line with its shard and frame to the maintainer",
                    "refused to vote for a shard proposal: anchored before the compute domain frame, it runs a \
                     compute op naming another application"
                );
            }
            self.note(
                Step::Verify,
                view,
                "frame runs a cross-domain compute op",
                format!(
                    "frame {}, anchor {}, latest GLOBAL frame {latest}",
                    header.frame_number, header.global_frame_number
                ),
            );
            return Ok(false);
        }
        if let Some((latest, rule)) = self.validator.payment_rule_escaped_now(frame, latest) {
            if let Some(attempts) = crate::bounded_warn::due(
                "shard proposal: payment rule",
                &self.filter,
                leader.as_ref().map_or(&[][..], |leader| &leader[..]),
            ) {
                tracing::warn!(
                    attempts,
                    view,
                    frame = header.frame_number,
                    anchor = header.global_frame_number,
                    latest_global = latest,
                    rule,
                    filter = %hex::encode(&self.filter),
                    leader = %leader.map(hex::encode).unwrap_or_default(),
                    action = "no action needed for a one-off refusal; if the same leader repeats it, report this \
                              line with its shard and frame to the maintainer",
                    "refused to vote for a shard proposal: anchored before the frame a payment rule starts at, it \
                     carries a bundle that rule judges"
                );
            }
            self.note(
                Step::Verify,
                view,
                "frame anchored before a payment rule",
                format!(
                    "frame {}, anchor {}, latest GLOBAL frame {latest}, rule {rule}",
                    header.frame_number, header.global_frame_number
                ),
            );
            return Ok(false);
        }
        if let Some((latest, rule)) = self.validator.content_rule_escaped_now(frame, latest) {
            if let Some(attempts) = crate::bounded_warn::due(
                "shard proposal: content rule",
                &self.filter,
                leader.as_ref().map_or(&[][..], |leader| &leader[..]),
            ) {
                tracing::warn!(
                    attempts,
                    view,
                    frame = header.frame_number,
                    anchor = header.global_frame_number,
                    latest_global = latest,
                    rule,
                    filter = %hex::encode(&self.filter),
                    leader = %leader.map(hex::encode).unwrap_or_default(),
                    action = "no action needed for a one-off refusal; if the same leader repeats it, report this \
                              line with its shard and frame to the maintainer",
                    "refused to vote for a shard proposal: anchored before the frame a content rule starts at, it \
                     carries what that rule refuses"
                );
            }
            self.note(
                Step::Verify,
                view,
                "frame anchored before a content rule",
                format!(
                    "frame {}, anchor {}, latest GLOBAL frame {latest}, rule {rule}",
                    header.frame_number, header.global_frame_number
                ),
            );
            return Ok(false);
        }
        let moved = match self.validator.delivery_into_moved_block_now(frame) {
            Ok(None) => None,
            Ok(Some(block)) => Some(format!("block {block}")),
            Err(error) => Some(format!("orphan record unreadable: {error}")),
        };
        if let Some(detail) = moved {
            if let Some(attempts) = crate::bounded_warn::due(
                "shard proposal: delivers into a moved block",
                &self.filter,
                leader.as_ref().map_or(&[][..], |leader| &leader[..]),
            ) {
                tracing::warn!(
                    attempts,
                    view,
                    frame = header.frame_number,
                    anchor = header.global_frame_number,
                    %detail,
                    filter = %hex::encode(&self.filter),
                    leader = %leader.map(hex::encode).unwrap_or_default(),
                    action = "no action needed for a one-off refusal; if the same leader repeats it, report \
                              this line with its shard and frame to the maintainer",
                    "refused to vote for a shard proposal: it delivers into a block whose outputs GLOBAL \
                     moved to other blocks"
                );
            }
            self.note(
                Step::Verify,
                view,
                "frame delivers into a moved block",
                format!("frame {}, {detail}", header.frame_number),
            );
            return Ok(false);
        }
        if app_frame_digest(frame) != Some(digest) {
            if let Some(attempts) = crate::bounded_warn::due(
                "shard proposal: its block does not match the proposed digest",
                &self.filter,
                leader.as_ref().map_or(&[][..], |leader| &leader[..]),
            ) {
                tracing::warn!(
                    attempts,
                    view,
                    frame = header.frame_number,
                    filter = %hex::encode(&self.filter),
                    leader = %leader.map(hex::encode).unwrap_or_default(),
                    action = "no action needed for a one-off refusal; if the same leader repeats it, report this \
                              line with its shard and frame to the maintainer",
                    "refused to vote for a shard proposal: its block does not match the proposed digest"
                );
            }
            self.note(
                Step::Verify,
                view,
                "digest mismatch",
                format!("frame {}", header.frame_number),
            );
            return Ok(false);
        }
        // Validate the app digest, storage attestation and structure before voting.
        match self.validator.validate_proposal(frame) {
            Ok(true) => {
                // Body-root cross-check. `validate_proposal`
                // recomputes the output from the DECLARED `requests_root` but
                // never checks the carried `frame.requests` against it, so a
                // proposal can pair a legitimate header/root with a mismatched
                // body. Reject before signing so no honest member certifies a
                // body its declared (and soon certified) root does not cover.
                // Missing validation dependencies and failed checks both prevent
                // a vote. A node must finish synchronization before participating.
                match requests_root_check {
                    Some(check) => {
                        if let Err((reason, detail)) = check(frame) {
                            if is_store_fault(reason) {
                                self.refuse_for_store(view, header.frame_number, reason, detail);
                                return Ok(false);
                            }
                            if reason == "not at the parent frame" {
                                // This worker's lag, counted by reason in its
                                // refusal summary.
                                tracing::debug!(view, frame = header.frame_number, reason, %detail,
                                    "cw app verify: not at the parent frame — nullify");
                            } else {
                                if let Some(attempts) = crate::bounded_warn::due(
                                    reason,
                                    &self.filter,
                                    leader.as_ref().map_or(&[][..], |leader| &leader[..]),
                                ) {
                                    tracing::warn!(attempts, view, frame = header.frame_number, reason, %detail,
                                        filter = %hex::encode(&self.filter),
                                        leader = %leader.map(hex::encode).unwrap_or_default(),
                                        action = proposal_refusal_action(reason),
                                        "refused to vote for a shard proposal: {}", refusal_text(reason));
                                }
                            }
                            self.note(Step::Verify, view, reason, detail);
                            // Execution commits the parent before the engine's
                            // height reaches it; the frame's number is right,
                            // so the check passes once it does.
                            if reason == "not at the parent frame"
                                && self
                                    .private_parents
                                    .as_ref()
                                    .zip(parent_number)
                                    .is_some_and(|(parents, number)| {
                                        parents.height_may_reach(number)
                                    })
                            {
                                return Err(Deferral::busy(reason));
                            }
                            return Ok(false);
                        }
                    }
                    None => {
                        return Ok(false);
                    }
                }
                self.note_store_reads(view);
                Ok(true)
            }
            other => {
                let detail = match &other {
                    Err(error) => error.to_string(),
                    _ => "invalid".to_string(),
                };
                let reason = validation_reason(&detail);
                if is_store_fault(reason) {
                    let detail = format!("frame {}: {detail}", header.frame_number);
                    self.refuse_for_store(view, header.frame_number, reason, detail);
                    return Ok(false);
                }
                if reason == "anchored GLOBAL frame missing" {
                    // This worker's lag, counted by reason in its refusal
                    // summary.
                    tracing::debug!(view, frame = header.frame_number, reason, %detail,
                        "cw app verify: validate failed");
                } else {
                    if let Some(attempts) = crate::bounded_warn::due(
                        reason,
                        &self.filter,
                        leader.as_ref().map_or(&[][..], |leader| &leader[..]),
                    ) {
                        tracing::warn!(attempts, view, frame = header.frame_number, reason, %detail,
                            filter = %hex::encode(&self.filter),
                            leader = %leader.map(hex::encode).unwrap_or_default(),
                            action = proposal_refusal_action(reason),
                            "refused to vote for a shard proposal: frame validation failed");
                    }
                }
                self.note(
                    Step::Verify,
                    view,
                    reason,
                    format!("frame {}: {detail}", header.frame_number),
                );
                Ok(false)
            }
        }
    }

    /// Queue the bodies of a private parent's unfinalized chain, oldest
    /// first, on the shard's consensus topic ahead of the proposal built on
    /// it, once a view was nullified since the parent's. A voter executes
    /// that chain before it can check the proposal, and holds a body only if
    /// the block channel delivered it: no peer serves bodies, and archives
    /// hold only finalized frames. A member that missed one refuses every
    /// child of the parent, and a committee one vote short of quorum stays
    /// stuck, since finalizing the parent takes a child's quorum. Right after
    /// the parent's view every member that voted for it holds it, and the
    /// parent usually finalizes moments later: nothing is re-sent then.
    /// Receivers keep the bodies as candidates (peer ingress) and validate
    /// the whole chain before voting. At most `MAX_PRIVATE_CHAIN` bodies per
    /// proposal; none once the parent materializes. Returns how many went.
    fn resend_parent_bodies(
        &self,
        parent: &crate::app_engine::PrivateAppParent,
        context: ProposalContext,
    ) -> usize {
        let Some(sink) = self.ancestor_sink.as_ref() else {
            return 0;
        };
        if context.view <= context.parent_view.saturating_add(1) {
            return 0;
        }
        for (digest, _, bytes) in &parent.chain_bodies {
            sink.broadcast(*digest, bytes.clone(), Recipients::All);
        }
        let report = self
            .resent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .failed_at(&(), parent.frame_number, std::time::Instant::now());
        if let Some(crate::bounded_warn::Report::Failing { attempts, duration }) = report {
            let frames: Vec<u64> = parent
                .chain_bodies
                .iter()
                .map(|(_, number, _)| *number)
                .collect();
            let digests: Vec<String> = parent
                .chain_bodies
                .iter()
                .map(|(digest, _, _)| hex::encode(&digest_to_identity(digest)[..4]))
                .collect();
            tracing::info!(
                filter = %hex::encode(&self.filter), ?frames, ?digests, view = context.view,
                parent_view = context.parent_view, resends = attempts, since_secs = duration.as_secs(),
                "re-sent unfinalized parent bodies to the committee",
            );
        }
        parent.chain_bodies.len()
    }

    /// A proposal on the materialized tip ends a run of re-sends.
    fn settle_resends(&self) {
        let report = self
            .resent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .succeeded_at(&(), u64::MAX, std::time::Instant::now());
        if let Some(crate::bounded_warn::Report::Recovered { attempts, duration }) = report {
            tracing::info!(
                filter = %hex::encode(&self.filter), resends = attempts, duration_secs = duration.as_secs(),
                "stopped re-sending unfinalized parent bodies: proposing on the materialized tip",
            );
        }
    }

    fn unready_reason(&self) -> &'static str {
        if !self.data_ready.load(std::sync::atomic::Ordering::Acquire) {
            "covered shard data not staged"
        } else {
            "no state to check proposals against"
        }
    }
}

/// The counted reason for a proposal `validate_proposal` refused.
fn validation_reason(error: &str) -> &'static str {
    if error.contains("anchored global frame")
        || error.contains("storage attestation: global frame")
    {
        if error.contains(crate::frame_validator::STORE_READ_FAILED) {
            ANCHOR_UNREADABLE
        } else {
            "anchored GLOBAL frame missing"
        }
    } else if error.contains("historical storage registration unavailable") {
        "storage registration unavailable"
    } else if error.contains("storage attestation rejected") {
        "storage attestation rejected"
    } else if error.contains("deterministic output") {
        "output does not match the header"
    } else if error.contains("timestamp") {
        "timestamp out of range"
    } else if error.contains("fee multiplier vote") {
        "fee vote out of range"
    } else {
        "frame validation failed"
    }
}

/// Bind a host's private-parent executor to its block store, and the
/// leader's re-sends of unfinalized parents to its block channel.
pub(crate) fn bind_private_parents(
    proposer: AppSeamProposer,
    parents: Option<Arc<crate::app_engine::AppParentExecutor>>,
    store: &BlockStore,
    sink: Arc<dyn FrameSink>,
    gate_proposals: bool,
) -> AppSeamProposer {
    let Some(parents) = parents else {
        return proposer;
    };
    parents.bind_blocks(store.clone());
    proposer
        .with_private_parents(parents, gate_proposals)
        .with_ancestor_sink(sink)
}

// ---------------------------------------------------------------------------
// Sink (FrameSink seam) — ships block bytes to the shard committee.
// ---------------------------------------------------------------------------

/// Carries app-shard simplex channel messages over the node's per-shard gossip
/// (`shard_consensus_bitmask`) — the app analog of `GlobalConsensusTransport`.
/// The node implements this over BlossomSub; `channel` is tagged so the peer
/// demuxes back to the right simplex channel (0=vote,1=cert,2=resolver,3=block).
pub trait AppConsensusTransport: Send + Sync + 'static {
    fn deliver(&self, channel: u64, recipients: Vec<FalconPublicKey>, bytes: Vec<u8>);
}

/// Ships the full app frame bytes to the shard committee over the CW block channel.
pub struct AppSeamSink {
    transport: Arc<dyn AppConsensusTransport>,
    peers: Arc<[FalconPublicKey]>,
}

impl AppSeamSink {
    pub fn new(transport: Arc<dyn AppConsensusTransport>, peers: Arc<[FalconPublicKey]>) -> Self {
        Self { transport, peers }
    }
}

impl FrameSink for AppSeamSink {
    fn broadcast(&self, _digest: Digest, bytes: Vec<u8>, recipients: Recipients<FalconPublicKey>) {
        let to: Vec<FalconPublicKey> = match recipients {
            Recipients::All => self.peers.to_vec(),
            Recipients::Some(r) => r,
            Recipients::One(r) => vec![r],
        };
        self.transport.deliver(CW_APP_BLOCK_CHANNEL, to, bytes);
    }
}

// ---------------------------------------------------------------------------
// Finalizer (FrameFinalizer seam) — materialize on finalize.
// ---------------------------------------------------------------------------

/// Frames an [`AppSeamFinalizer`] remembers handing to the engine without
/// having verified their bodies ([`AppSeamFinalizer::handed`]).
const HANDED_UNVERIFIED: usize = 256;

/// How long the head of the pending finalizations may stay undeliverable
/// before the wait is logged.
const HEAD_STALL_NOTE_AFTER: std::time::Duration = std::time::Duration::from_secs(30);
/// How long before the operator is warned: a miss clears by itself well
/// within this on a healthy node. The warning repeats at this interval too.
const HEAD_STALL_WARN_AFTER: std::time::Duration = std::time::Duration::from_secs(600);
const HEAD_STALL_REPEAT: std::time::Duration = HEAD_STALL_WARN_AFTER;

/// Why a pending finalization was not delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// The frame body is not in the block store.
    BodyMissing,
    /// The stored bytes are not this shard's frame or seal under the
    /// certified digest.
    BodyMismatch,
    /// The closing certificate could not be stored durably.
    SealNotPersisted,
    /// The engine did not accept the notification.
    SinkRefused,
}

impl Held {
    fn reason(self) -> &'static str {
        match self {
            Held::BodyMissing => "frame body not held by this worker",
            Held::BodyMismatch => "stored bytes do not match the certified digest",
            Held::SealNotPersisted => "closing certificate not persisted",
            Held::SinkRefused => "engine did not accept the frame",
        }
    }

    fn action(self) -> &'static str {
        match self {
            Held::BodyMissing => "expected to clear once archive replay materializes the frame; until then this worker follows the shard by archive replay and its seat signs little; if it recurs, 'app shard body delivery summary' lines tell this node's link from its load (arrived_late_held near arrived_late: bodies waited inside this node); report this line if it persists",
            Held::BodyMismatch => "a peer served other bytes under this digest; report this line if it persists",
            Held::SealNotPersisted => "check free space and permissions of this node's store",
            Held::SinkRefused => "the engine is busy or stalled; check this worker's materialized height",
        }
    }

    /// What a head held for this reason waits for, and what ends the wait.
    fn wait(self) -> &'static str {
        match self {
            Held::BodyMissing => "the frame's body has not arrived by gossip; it ends when the body arrives, or once archive replay has passed the frame and a later finalization with a verified body shows it",
            Held::BodyMismatch => "the stored bytes are not the certified frame; it ends when the certified body arrives",
            Held::SealNotPersisted => "it ends when the closing certificate is stored",
            Held::SinkRefused => "it ends when the engine takes the frame",
        }
    }
}

/// The first pending finalization, in view order, that was not delivered.
struct Head {
    view: u64,
    digest: Digest,
    held: Held,
    frame: Option<u64>,
    /// Pending finalizations at later views, waiting behind it.
    behind: usize,
}

/// How long the same head has been undeliverable, and when it was reported.
struct HeadStall {
    digest: Digest,
    view: u64,
    since: std::time::Instant,
    /// The wait was logged, so its end is too.
    noted: bool,
    warned: Option<std::time::Instant>,
}

/// Pending finalizations dropped since the last line about them.
#[derive(Default)]
struct DropReport {
    last: Option<std::time::Instant>,
    dropped: usize,
    /// The lowest and highest dropped view.
    views: Option<(u64, u64)>,
    /// Dropped since the head was last looked at, to say how a stall ended.
    since_head: HashSet<Digest>,
}

/// What ran the checks of a certified app body, and so waited for them.
#[derive(Clone, Copy)]
enum BodyCheckCaller {
    Notarized,
    Finalized,
    RetryTimer,
    PeerBlock,
    SessionStart,
}

impl BodyCheckCaller {
    /// Its name, and what waited for it.
    fn told(self) -> (&'static str, &'static str) {
        match self {
            Self::Notarized => ("notarization report", "this node's votes in this shard"),
            Self::Finalized => ("finalization report", "this node's votes in this shard"),
            Self::RetryTimer => (
                "retry timer",
                "the sending of this shard's consensus messages",
            ),
            Self::PeerBlock => ("arrived block", "this shard's engine"),
            Self::SessionStart => ("session start", "the start of this shard's session"),
        }
    }
}

/// What [`AppSeamFinalizer::retry_pending_at`] told the operator.
#[derive(Debug, PartialEq, Eq)]
enum HeadSignal {
    Noted,
    Stalled,
    StillStalled,
    Cleared(&'static str),
}

/// Materializes finalized app frames + writes candidates on notarize, via
/// engine-supplied callbacks (materialize + full-frame publish live in the
/// engine, keyed by the per-shard hypergraph the seam has no handle to).
pub struct AppSeamFinalizer {
    /// Called on notarize with the (uncommitted) frame — optional candidate persist.
    on_notarized: AppFrameSink,
    /// Called on finalize — materialize + publish the full frame + coverage. Also
    /// receives the serialized finalization certificate for reward attribution.
    on_finalized: AppFinalizedSink,
    store: BlockStore,
    filter: Vec<u8>,
    /// Receives a finalized terminal seal and its certificate (session hosts).
    on_sealed: Option<AppSealedSink>,
    sealed_bodies: Option<Arc<SealedBodies>>,
    closing_certificate: Option<Arc<crate::closing_certificate::ClosingCertificate>>,
    seal_persist_error: std::sync::atomic::AtomicBool,
    /// See [`FinalizedRecords`]. `None` for an ephemeral (journal-less) host.
    finalized_records: Option<Arc<FinalizedRecords>>,
    /// The engine's contiguous materialized cursor: bodies and records at or
    /// below it are no longer needed. `None` prunes through each delivered
    /// frame, as before records existed.
    materialized: Option<Arc<std::sync::atomic::AtomicU64>>,
    /// The highest frame number handed to the engine with a body this node
    /// verified, so a later walk does not hand over again an ancestor already
    /// queued there.
    delivered: std::sync::atomic::AtomicU64,
    /// The digests of the latest frames handed to the engine with bodies
    /// this node did not verify, oldest first, at most
    /// [`HANDED_UNVERIFIED`]. Such a body's frame number is its own claim:
    /// another member's body under the certified digest can carry the
    /// leader's output with any number, and the engine refuses it only
    /// after this. A walk stops at them instead.
    handed: Mutex<std::collections::VecDeque<Digest>>,
    // Only consensus-validated finalization certificates enter this queue.
    // Repeated reports for the same digest coalesce; bytes stay in BlockStore.
    // The flag marks a finalization this instance reported, or its own
    // closing certificate replayed: its view is in this session's numbering.
    // A replayed record carries the rank of whichever session finalized it.
    pending: Mutex<HashMap<Digest, (u64, Vec<u8>, bool)>>,
    /// Set once this instance's engine reports a finalization (replayed
    /// records are not reports): its members agreed on its genesis.
    reported: Arc<std::sync::atomic::AtomicBool>,
    /// The undeliverable head of `pending`, for the operator warning.
    head_stall: Mutex<Option<HeadStall>>,
    /// `(materialized cursor, pending count)` at the last scan for entries
    /// already materialized, so a stuck queue is not rescanned every tick.
    scanned: Mutex<Option<(u64, usize)>>,
    /// Entries dropped as already materialized, for the operator.
    drop_report: Mutex<DropReport>,
    /// This worker's body delivery counts, kept across its consensus hosts.
    delivery: Arc<crate::app_body_delivery::BodyDelivery>,
    /// `(generation, members)`, to name the leader of a view in `delivery`.
    committee: Option<(u64, usize)>,
    /// Pending finalizations seen without a body, counted once each.
    missing_bodies: Mutex<HashSet<Digest>>,
    /// The session, and the waits its notarized seals start.
    reseal_waits: Option<([u8; 32], Arc<ResealWaits>)>,
    /// [`SLOW_CHECKS`], or a test's own.
    slow_checks: std::time::Duration,
}

impl AppSeamFinalizer {
    pub fn new(
        on_notarized: AppFrameSink,
        on_finalized: AppFinalizedSink,
        store: BlockStore,
        filter: Vec<u8>,
    ) -> Self {
        Self {
            on_notarized,
            on_finalized,
            store,
            filter,
            on_sealed: None,
            sealed_bodies: None,
            closing_certificate: None,
            seal_persist_error: Default::default(),
            finalized_records: None,
            materialized: None,
            delivered: std::sync::atomic::AtomicU64::new(0),
            handed: Default::default(),
            pending: Mutex::new(HashMap::new()),
            reported: Default::default(),
            head_stall: Default::default(),
            scanned: Default::default(),
            drop_report: Default::default(),
            delivery: Default::default(),
            committee: None,
            missing_bodies: Default::default(),
            reseal_waits: None,
            slow_checks: SLOW_CHECKS,
        }
    }

    /// Warn, bounded, when the `checks` that `caller` ran of the bodies
    /// certified at `view` took long. `unnamed` says why, where the checks
    /// name no frame.
    fn warn_of_slow_checks(
        &self,
        caller: BodyCheckCaller,
        view: u64,
        checks: &BodyChecks,
        unnamed: &'static str,
    ) {
        if checks.took <= self.slow_checks {
            return;
        }
        let (caller, waited) = caller.told();
        let reason = "slow checks of certified app bodies";
        if let Some(attempts) = crate::bounded_warn::due(reason, &self.filter, caller.as_bytes()) {
            tracing::warn!(
                attempts,
                filter = %hex::encode(&self.filter),
                caller,
                waited,
                view,
                frame = checks.frame,
                no_frame = checks.frame.is_none().then_some(unnamed),
                bodies = checks.bodies,
                bytes = checks.bytes,
                ms = checks.took.as_millis() as u64,
                scope = "this node",
                action = "check this node's CPU load",
                "the checks of an app shard's certified bodies took long"
            );
        }
    }

    /// Start the wait of a repeated seal in `waits` when a seal of `session`
    /// is notarized ([`ResealWaits::seal_notarized`]).
    pub(crate) fn with_reseal_waits(mut self, session: [u8; 32], waits: Arc<ResealWaits>) -> Self {
        self.reseal_waits = Some((session, waits));
        self
    }

    /// Count body delivery into `delivery`, naming leaders of the host's
    /// committee of `members` in generation `epoch`.
    fn with_body_delivery(
        mut self,
        delivery: Arc<crate::app_body_delivery::BodyDelivery>,
        epoch: u64,
        members: usize,
    ) -> Self {
        self.delivery = delivery;
        self.committee = Some((epoch, members));
        self
    }

    /// Count a finalization's body as missing once. Only a finalization this
    /// instance reported has a view in its own numbering, naming its leader.
    fn note_missing_body(&self, digest: Digest, view: u64) {
        if !self.missing_bodies.lock().unwrap().insert(digest) {
            return;
        }
        let reported = self
            .pending
            .lock()
            .unwrap()
            .get(&digest)
            .is_some_and(|(_, _, reported)| *reported);
        let leader = self
            .committee
            .filter(|_| reported)
            .and_then(|(epoch, members)| {
                quil_cw_consensus::engine_host::round_robin_leader(epoch, view, members)
            });
        self.delivery.body_missing(leader);
    }

    /// Count a body `digest` of `view` about to be stored, after `waited`
    /// inside this node, if known. A later copy counts for nothing.
    fn note_body_arriving(&self, digest: Digest, view: u64, waited: Option<std::time::Duration>) {
        let Some(gave_up) = self.store.first_arrival(&digest) else {
            return;
        };
        let late = gave_up || self.missing_bodies.lock().unwrap().contains(&digest);
        self.delivery
            .body_arrived(std::time::Instant::now(), view, late, waited);
    }

    /// The lowest view whose finalized body this finalizer still has to
    /// deliver, for the block store's window (`BlockStore::hold_from`); `0`
    /// while it holds a replayed record, whose view may be another
    /// instance's.
    pub fn held_view(&self) -> Option<u64> {
        let pending = self.pending.lock().ok()?;
        pending
            .values()
            .map(|(view, _, reported)| if *reported { *view } else { 0 })
            .min()
    }

    /// Whether the engine has reported a finalization (see `reported`).
    pub fn reported(&self) -> Arc<std::sync::atomic::AtomicBool> {
        self.reported.clone()
    }

    pub fn with_sealed_bodies(mut self, bodies: Arc<SealedBodies>) -> Self {
        self.sealed_bodies = Some(bodies);
        self
    }

    /// Keep finalized frames durably until the engine's `materialized` cursor
    /// passes them, and prune sealed bodies by that cursor too.
    pub fn with_finalized_records(
        mut self,
        records: Arc<FinalizedRecords>,
        materialized: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        self.finalized_records = Some(records);
        self.materialized = Some(materialized);
        self
    }

    /// Queue again every finalized frame recorded above the materialized
    /// cursor, in order, with its own certificate: frames an earlier instance
    /// finalized whose delivery the engine never committed. Run at host start,
    /// before the host can finalize anything new.
    pub fn replay_finalized_records(&self) -> std::io::Result<usize> {
        let (Some(records), Some(materialized)) =
            (self.finalized_records.as_ref(), self.materialized.as_ref())
        else {
            return Ok(0);
        };
        let after = materialized.load(std::sync::atomic::Ordering::SeqCst);
        let mut replayed = 0;
        for (number, bytes, cert, verified) in records.load_above(after)? {
            let Some(frame) = decode_app_frame(&bytes) else {
                continue;
            };
            let Some(digest) = app_frame_digest(&frame) else {
                continue;
            };
            // Delivery refuses another shard's frame, and a queued frame that
            // can never be delivered would hold back every later one.
            if frame.header.as_ref().map(|h| h.address.as_slice()) != Some(self.filter.as_slice()) {
                continue;
            }
            let view = frame.header.as_ref().map_or(number, |h| h.rank);
            if verified {
                self.store.seal(digest, bytes)
            } else {
                self.store.put(digest, bytes)
            }
            self.store.recorded_final(&digest);
            // An implied ancestor is only a body: it is delivered again with
            // the certified descendant that links to it.
            let Some(cert) = cert else { continue };
            self.pending
                .lock()
                .unwrap()
                .entry(digest)
                .or_insert_with(|| (view, cert, false));
            replayed += 1;
        }
        self.deliver_pending(BodyCheckCaller::SessionStart, std::time::Instant::now());
        Ok(replayed)
    }

    /// Whether `digest`'s frame was handed to the engine with a body this
    /// node did not verify ([`Self::handed`]).
    fn was_handed(&self, digest: &Digest) -> bool {
        self.handed.lock().unwrap().contains(digest)
    }

    fn prune_delivered(&self, delivered: u64) {
        let through = match self.materialized.as_ref() {
            Some(cursor) => cursor.load(std::sync::atomic::Ordering::SeqCst),
            None => delivered,
        };
        if let Some(bodies) = self.sealed_bodies.as_ref() {
            bodies.prune_through(through);
        }
        if let Some(records) = self.finalized_records.as_ref() {
            records.prune_through(through);
        }
    }

    fn with_closing_certificate(
        mut self,
        record: Arc<crate::closing_certificate::ClosingCertificate>,
    ) -> Self {
        self.closing_certificate = Some(record);
        self
    }

    fn replay_closing_certificate(&self) -> std::io::Result<bool> {
        let Some(record) = self.closing_certificate.as_ref() else {
            return Ok(false);
        };
        let Some(submission) = record.load()? else {
            return Ok(false);
        };
        let digest = digest_from_identity(submission.seal.digest());
        self.store.seal(digest, submission.seal.encode());
        self.pending.lock().unwrap().entry(digest).or_insert((
            submission.seal.view,
            submission.certificate,
            true,
        ));
        self.deliver_pending(BodyCheckCaller::SessionStart, std::time::Instant::now());
        Ok(true)
    }

    pub fn with_sealed_sink(mut self, on_sealed: AppSealedSink) -> Self {
        self.on_sealed = Some(on_sealed);
        self
    }

    /// The body to deliver for `digest`, with whether this node verified it:
    /// the sealed one, else the first held body that is this shard's frame,
    /// or a seal, under `digest`, else the first held body (whose mismatch
    /// the caller reports). Peer ingress keeps a different later body beside
    /// the first instead of replacing it ([`BlockStore::put`]), so the
    /// matching body may be an alternate.
    fn deliverable_body(&self, digest: &Digest) -> Option<(Vec<u8>, bool)> {
        let (first, verified) = self.store.get_with_verification(digest)?;
        if verified {
            return Some((first, true));
        }
        let matching = self.store.candidates(digest).into_iter().find(|bytes| {
            if Seal::is_encoding(bytes) {
                return Seal::decode(bytes).is_ok_and(|seal| seal.digest() == digest.0);
            }
            decode_app_frame(bytes).is_some_and(|frame| {
                frame.header.as_ref().map(|h| h.address.as_slice()) == Some(self.filter.as_slice())
                    && app_frame_digest(&frame) == Some(*digest)
            })
        });
        Some((matching.unwrap_or(first), false))
    }

    /// The ancestors `frame`'s finalization makes final that the engine has
    /// not been handed: every frame from just above the engine's cursor (or
    /// the last delivered frame) up to `frame`'s parent, lowest first, each
    /// with its bytes and verified flag.
    ///
    /// Simplex finalizes a view's ancestors with it, and a member may build on
    /// a notarized parent before that parent finalizes (it executes it
    /// privately). Such a parent never gets a finalization of its own; a live
    /// run's GLOBAL halted waiting for one. Each ancestor must link to its
    /// child exactly (`app_frame_links_to_child`) and be held in the block
    /// store; if the chain is incomplete, none is returned and the frame is
    /// delivered alone, as before.
    fn implied_ancestors(&self, frame: &AppShardFrame) -> Vec<(AppShardFrame, bool, Vec<u8>)> {
        use std::sync::atomic::Ordering;
        let Some(materialized) = self.materialized.as_ref() else {
            return Vec::new();
        };
        let Some(header) = frame.header.as_ref() else {
            return Vec::new();
        };
        let floor = materialized
            .load(Ordering::SeqCst)
            .max(self.delivered.load(Ordering::SeqCst));
        let mut chain = Vec::new();
        let mut child = header.clone();
        while child.frame_number > floor.saturating_add(1) {
            let Ok(identity) = <[u8; 32]>::try_from(child.parent_selector.as_slice()) else {
                return Vec::new();
            };
            let digest = digest_from_identity(identity);
            if self.was_handed(&digest) {
                break;
            }
            let Some((bytes, verified)) = self.deliverable_body(&digest) else {
                return Vec::new();
            };
            if Seal::is_encoding(&bytes) {
                return Vec::new();
            }
            let Some(parent) = decode_app_frame(&bytes) else {
                return Vec::new();
            };
            let links = parent.header.as_ref().is_some_and(|parent_header| {
                parent_header.address == self.filter
                    && crate::frame_validator::app_frame_links_to_child(parent_header, &child)
            });
            if !links || app_frame_digest(&parent) != Some(digest) {
                return Vec::new();
            }
            child = parent.header.clone().expect("checked above");
            chain.push((parent, verified, bytes));
        }
        chain.reverse();
        chain
    }

    /// The data frames `seal`'s finalization makes final that the engine has
    /// not been handed: its checkpoint frame, when it never finalized on its
    /// own, and that frame's own implied ancestors, lowest first. A seal
    /// built on a notarized parent finalizes it with no certificate of its
    /// own; handed nothing, the engine never committed the checkpoint frame,
    /// its seal went to GLOBAL without the frame as a drain header, and was
    /// refused until GLOBAL fenced the session (eight sessions, 2026-10-15).
    /// Empty when the chain is incomplete, as for a data frame.
    fn seal_implied(&self, seal: &Seal) -> Vec<(AppShardFrame, bool, Vec<u8>)> {
        use std::sync::atomic::Ordering;
        let Some(materialized) = self.materialized.as_ref() else {
            return Vec::new();
        };
        let floor = materialized
            .load(Ordering::SeqCst)
            .max(self.delivered.load(Ordering::SeqCst));
        if seal.checkpoint.frame <= floor {
            return Vec::new();
        }
        let digest = digest_from_identity(seal.checkpoint.digest);
        if self.was_handed(&digest) {
            return Vec::new();
        }
        let Some((bytes, verified)) = self.deliverable_body(&digest) else {
            return Vec::new();
        };
        if Seal::is_encoding(&bytes) {
            return Vec::new();
        }
        let Some(frame) = decode_app_frame(&bytes) else {
            return Vec::new();
        };
        let sealed = frame.header.as_ref().is_some_and(|header| {
            header.address == self.filter && header.frame_number == seal.checkpoint.frame
        });
        if !sealed || app_frame_digest(&frame) != Some(digest) {
            return Vec::new();
        }
        let mut chain = self.implied_ancestors(&frame);
        if chain.is_empty() && seal.checkpoint.frame > floor.saturating_add(1) {
            return Vec::new();
        }
        chain.push((frame, verified, bytes));
        chain
    }

    /// Record `implied` durably before it goes to the engine: a restart
    /// between the send and the engine's commit must not lose them. Returns
    /// the writes that failed.
    fn persist_implied(&self, implied: &[(AppShardFrame, bool, Vec<u8>)]) -> Vec<std::io::Error> {
        let Some(records) = self.finalized_records.as_ref() else {
            return Vec::new();
        };
        implied
            .iter()
            .filter_map(|(frame, verified, bytes)| {
                let number = frame.header.as_ref().map_or(0, |h| h.frame_number);
                records.persist_implied(number, *verified, bytes).err()
            })
            .collect()
    }

    /// Note one outcome for all the records of a delivery through `number`:
    /// a later record written does not stand for one that was not.
    fn note_records(&self, number: u64, failed: Vec<std::io::Error>) {
        crate::bounded_warn::note_shard_retry(
            FINALIZED_RECORD,
            &self.filter,
            number,
            crate::bounded_warn::joined(failed).as_ref(),
        );
    }

    /// The engine's materialized cursor, or, for a host without one, the
    /// highest frame handed to the engine.
    fn materialized_floor(&self) -> u64 {
        match self.materialized.as_ref() {
            Some(cursor) => cursor.load(std::sync::atomic::Ordering::SeqCst),
            None => self.delivered.load(std::sync::atomic::Ordering::SeqCst),
        }
    }

    /// [`Self::persist_implied`] below frame `frame`, warning when slow.
    fn persist_implied_timed(
        &self,
        implied: &[(AppShardFrame, bool, Vec<u8>)],
        frame: u64,
    ) -> Vec<std::io::Error> {
        let bytes = implied.iter().map(|(_, _, body)| body.len()).sum();
        timed_write("implied finalized records", frame, bytes, || {
            self.persist_implied(implied)
        })
    }

    /// Hand one pending finalization to the engine, or say why it is still
    /// held. One that can never be delivered here is dropped instead.
    fn try_deliver(
        &self,
        digest: Digest,
        checks: &mut BodyChecks,
    ) -> Result<(), (Held, Option<u64>)> {
        // Serializes delivery across the host, ingress and retry timer. The
        // engine callback only attempts a nonblocking channel send.
        let mut pending = self.pending.lock().unwrap();
        let Some((view, cert, _)) = pending.get(&digest) else {
            return Ok(());
        };
        let view = *view;
        let Some((bytes, locally_verified)) = checks.time(|| self.deliverable_body(&digest)) else {
            return Err((Held::BodyMissing, None));
        };
        (checks.bodies, checks.bytes) = (1, bytes.len());
        if Seal::is_encoding(&bytes) {
            let Some(seal) = checks
                .time(|| Seal::decode(&bytes))
                .ok()
                .filter(|seal| seal.digest() == digest.0)
            else {
                return Err((Held::BodyMismatch, None));
            };
            let checkpoint = Some(seal.checkpoint.frame);
            checks.frame = checkpoint;
            // A terminal seal is not a data frame. Only a session host installs
            // the sink; elsewhere the reserved encoding can never be delivered,
            // and kept, it would hold back every later finalization.
            let Some(on_sealed) = self.on_sealed.as_ref() else {
                if let Some(attempts) =
                    crate::bounded_warn::due("finalized terminal seal dropped", &self.filter, &[])
                {
                    tracing::warn!(attempts, filter = %hex::encode(&self.filter), view,
                        digest = %hex::encode(&digest.0[..4]), checkpoint = seal.checkpoint.frame,
                        "dropping a finalized terminal seal this legacy consensus instance cannot deliver: a peer proposed a seal outside a session and the committee finalized it; report this line");
                }
                pending.remove(&digest);
                return Ok(());
            };
            if let Some(record) = self.closing_certificate.as_ref() {
                let persisted = timed_write(
                    "closing certificate",
                    seal.checkpoint.frame,
                    bytes.len(),
                    || record.persist(&bytes, cert),
                );
                if let Err(error) = persisted {
                    if !self
                        .seal_persist_error
                        .swap(true, std::sync::atomic::Ordering::Relaxed)
                    {
                        tracing::warn!(%error, "closing certificate persistence failed; retaining for retry");
                    }
                    return Err((Held::SealNotPersisted, checkpoint));
                }
                self.seal_persist_error
                    .store(false, std::sync::atomic::Ordering::Relaxed);
            }
            let implied = checks.time(|| self.seal_implied(&seal));
            count_implied(checks, &implied);
            let through = implied
                .last()
                .and_then(|(frame, _, _)| frame.header.as_ref().map(|h| h.frame_number));
            let failed = self.persist_implied_timed(&implied, seal.checkpoint.frame);
            if let (Some(_), Some(number)) = (self.finalized_records.as_ref(), through) {
                self.note_records(number, failed);
            }
            if !implied.is_empty() {
                tracing::info!(checkpoint = seal.checkpoint.frame, implied = implied.len(),
                    "finalized seal makes its notarized checkpoint final; delivering it with the seal");
            }
            let implied = implied
                .into_iter()
                .map(|(frame, verified, _)| (frame, verified))
                .collect();
            if on_sealed(bytes, cert.clone(), implied) {
                pending.remove(&digest);
                if let Some(number) = through {
                    self.delivered
                        .fetch_max(number, std::sync::atomic::Ordering::SeqCst);
                }
                return Ok(());
            }
            return Err((Held::SinkRefused, checkpoint));
        }
        let Some(frame) = checks.time(|| decode_app_frame(&bytes)) else {
            return Err((Held::BodyMismatch, None));
        };
        let delivered = frame.header.as_ref().map(|h| h.frame_number);
        if frame.header.as_ref().map(|h| h.address.as_slice()) != Some(self.filter.as_slice())
            || checks.time(|| app_frame_digest(&frame)) != Some(digest)
        {
            return Err((Held::BodyMismatch, delivered));
        }
        checks.frame = delivered;
        let implied = checks.time(|| self.implied_ancestors(&frame));
        count_implied(checks, &implied);
        // Durable before the queue send: a restart between the send and the
        // engine's commit must not lose a finalized frame.
        if let (Some(records), Some(number)) = (self.finalized_records.as_ref(), delivered) {
            let _write = quil_types::thread_probe::section(
                quil_types::thread_probe::Section::FinalizedRecordWrite,
            );
            let mut failed = self.persist_implied_timed(&implied, number);
            failed.extend(
                timed_write("finalized record", number, bytes.len(), || {
                    records.persist(number, cert, locally_verified, &bytes)
                })
                .err(),
            );
            self.note_records(number, failed);
        }
        if !implied.is_empty() {
            tracing::info!(
                frame = delivered,
                implied = implied.len(),
                "finalized app frame makes notarized ancestors final; delivering them first"
            );
        }
        let implied: Vec<(AppShardFrame, bool)> = implied
            .into_iter()
            .map(|(ancestor, verified, _)| (ancestor, verified))
            .collect();
        if (self.on_finalized)(frame, cert.clone(), locally_verified, implied) {
            pending.remove(&digest);
            // Only a verified body's frame number counts as delivered; the
            // engine checks any other before it materializes, and the
            // materialized cursor then moves.
            if locally_verified {
                if let Some(number) = delivered {
                    self.delivered
                        .fetch_max(number, std::sync::atomic::Ordering::SeqCst);
                }
            } else {
                let mut handed = self.handed.lock().unwrap();
                if handed.len() >= HANDED_UNVERIFIED {
                    handed.pop_front();
                }
                handed.push_back(digest);
            }
            let through = self.delivered.load(std::sync::atomic::Ordering::SeqCst);
            timed_write("finalized record prune", through, 0, || {
                self.prune_delivered(through)
            });
            return Ok(());
        }
        Err((Held::SinkRefused, delivered))
    }

    fn retry_pending(&self) {
        self.retry_pending_at(std::time::Instant::now());
    }

    fn retry_pending_at(&self, now: std::time::Instant) -> Option<HeadSignal> {
        self.deliver_pending(BodyCheckCaller::RetryTimer, now)
    }

    /// Deliver pending finalizations in view order, up to the first that
    /// cannot be delivered, and warn at `now` when that head stays stuck.
    fn deliver_pending(
        &self,
        caller: BodyCheckCaller,
        now: std::time::Instant,
    ) -> Option<HeadSignal> {
        let mut head = self.deliver_in_order(caller);
        if head.is_some() && self.drop_materialized(now) > 0 {
            head = self.deliver_in_order(caller);
        }
        self.note_head(head, now)
    }

    fn deliver_in_order(&self, caller: BodyCheckCaller) -> Option<Head> {
        let mut entries: Vec<_> = self
            .pending
            .lock()
            .unwrap()
            .iter()
            .map(|(digest, (view, _, _))| (*view, *digest))
            .collect();
        entries.sort_by_key(|(view, _)| *view);
        let count = entries.len();
        for (index, (view, digest)) in entries.into_iter().enumerate() {
            // Do not knowingly deliver newer finalizations ahead of a missing
            // earlier body or a backpressured notification.
            let mut checks = BodyChecks::default();
            let delivered = self.try_deliver(digest, &mut checks);
            let unnamed = match checks.bodies {
                0 => "this node does not hold the finalized body",
                _ => "no body held is the finalized one",
            };
            self.warn_of_slow_checks(caller, view, &checks, unnamed);
            if let Err((held, frame)) = delivered {
                if held == Held::BodyMissing {
                    self.note_missing_body(digest, view);
                }
                return Some(Head {
                    view,
                    digest,
                    held,
                    frame,
                    behind: count - index - 1,
                });
            }
            if self.missing_bodies.lock().unwrap().remove(&digest) {
                self.delivery.body_late();
            }
        }
        None
    }

    /// Drop pending finalizations whose bodies this worker never held once a
    /// later verified frame or seal shows them materialized. Such a
    /// finalization (one reported across a restart, its block broadcast
    /// before it) does not say its frame number, and archive replay, which
    /// materializes the frame meanwhile, does not supply the body. Finalized
    /// views form one chain, though: one at a lower view than a frame whose
    /// parent is materialized, or than a seal whose checkpoint is, finalized
    /// a frame at or below the cursor too. Only this session's own reports,
    /// with bytes this node verified, set that bound. An entry with a body is
    /// never dropped: it is delivered as usual, and the engine republishes a
    /// materialized frame with its reward proof, which archive replay never
    /// sends. Returns how many were dropped.
    fn drop_materialized(&self, now: std::time::Instant) -> usize {
        let floor = self.materialized_floor();
        let mut pending = self.pending.lock().unwrap();
        let key = (floor, pending.len());
        if self.scanned.lock().unwrap().replace(key) == Some(key) {
            return 0;
        }
        let mut through = None;
        for (digest, (view, _, reported)) in pending.iter() {
            if !*reported {
                continue;
            }
            let Some((bytes, true)) = self.store.get_with_verification(digest) else {
                continue;
            };
            let below = if Seal::is_encoding(&bytes) {
                Seal::decode(&bytes)
                    .ok()
                    .filter(|seal| seal.digest() == digest.0)
                    .map(|seal| seal.checkpoint.frame)
            } else {
                decode_app_frame(&bytes)
                    .filter(|frame| app_frame_digest(frame) == Some(*digest))
                    .and_then(|frame| frame.header)
                    .filter(|header| header.address == self.filter)
                    .map(|header| header.frame_number.saturating_sub(1))
            };
            if below.is_some_and(|below| below <= floor) {
                through = through.max(Some(*view));
            }
        }
        let Some(through) = through else { return 0 };
        let before = pending.len();
        let mut report = self.drop_report.lock().unwrap();
        pending.retain(|digest, (view, _, _)| {
            let dropped = *view < through && self.store.get(digest).is_none();
            if dropped {
                report.views = Some(report.views.map_or((*view, *view), |(low, high)| {
                    (low.min(*view), high.max(*view))
                }));
                report.since_head.insert(*digest);
                self.missing_bodies.lock().unwrap().remove(digest);
            }
            !dropped
        });
        let dropped = before - pending.len();
        drop(pending);
        self.delivery.body_never(dropped as u64);
        report.dropped += dropped;
        if dropped > 0
            && report
                .last
                .is_none_or(|last| now.saturating_duration_since(last) >= HEAD_STALL_REPEAT)
        {
            self.flush_drops(&mut report, now);
        }
        dropped
    }

    /// Log the entries dropped since the last such line, if any.
    fn flush_drops(&self, report: &mut DropReport, now: std::time::Instant) {
        let Some((low, high)) = report.views.take() else {
            return;
        };
        tracing::info!(filter = %hex::encode(&self.filter), dropped = report.dropped,
            views = %format!("{low}-{high}"), materialized = self.materialized_floor(),
            "dropped pending finalizations whose bodies this worker never held: archive replay had already materialized their frames, and later finalizations deliver in order");
        report.dropped = 0;
        report.last = Some(now);
    }

    /// Log the wait once the same head has been undeliverable for
    /// [`HEAD_STALL_NOTE_AFTER`], warn at [`HEAD_STALL_WARN_AFTER`] and again
    /// every [`HEAD_STALL_REPEAT`], and say when and how it clears. A missing
    /// body with nothing behind it holds nothing back: it is the engine's own
    /// gap, which the engine reports.
    fn note_head(&self, head: Option<Head>, now: std::time::Instant) -> Option<HeadSignal> {
        let mut stall = self.head_stall.lock().unwrap();
        let mut signal = None;
        let dropped = std::mem::take(&mut self.drop_report.lock().unwrap().since_head);
        let moved = stall
            .as_ref()
            .is_some_and(|stall| head.as_ref().is_none_or(|head| head.digest != stall.digest));
        if let Some(previous) = stall.take_if(|_| moved) {
            if previous.noted {
                let how = if dropped.contains(&previous.digest) {
                    "dropped"
                } else {
                    "delivered"
                };
                self.delivery.stall_ended(now);
                tracing::info!(filter = %hex::encode(&self.filter), view = previous.view,
                    digest = %hex::encode(&previous.digest.0[..4]),
                    stalled_secs = now.saturating_duration_since(previous.since).as_secs(),
                    materialized = self.materialized_floor(), how,
                    "finalized app frame delivery resumed: the pending finalization that held back later ones cleared");
                signal = Some(HeadSignal::Cleared(how));
            }
        }
        let Some(head) = head else {
            self.flush_drops(&mut self.drop_report.lock().unwrap(), now);
            return signal;
        };
        let stall = stall.get_or_insert_with(|| HeadStall {
            digest: head.digest,
            view: head.view,
            since: now,
            noted: false,
            warned: None,
        });
        let stuck = now.saturating_duration_since(stall.since);
        if stuck < HEAD_STALL_NOTE_AFTER || (head.held == Held::BodyMissing && head.behind == 0) {
            return signal;
        }
        if !stall.noted {
            stall.noted = true;
            self.delivery.stall_noted(stall.since);
            tracing::info!(filter = %hex::encode(&self.filter), view = head.view,
                digest = %hex::encode(&head.digest.0[..4]),
                frame = %head.frame.map_or_else(|| "unknown".to_string(), |frame| frame.to_string()),
                reason = head.held.reason(), materialized = self.materialized_floor(),
                stalled_secs = stuck.as_secs(), held_back = head.behind, wait = head.held.wait(),
                "waiting for a pending finalization that holds back later ones: this clears by itself and takes no action");
            signal = Some(HeadSignal::Noted);
        }
        if stuck < HEAD_STALL_WARN_AFTER
            || stall
                .warned
                .is_some_and(|warned| now.saturating_duration_since(warned) < HEAD_STALL_REPEAT)
        {
            return signal;
        }
        let first = stall.warned.replace(now).is_none();
        tracing::warn!(filter = %hex::encode(&self.filter), view = head.view,
            digest = %hex::encode(&head.digest.0[..4]),
            frame = %head.frame.map_or_else(|| "unknown".to_string(), |frame| frame.to_string()),
            reason = head.held.reason(), materialized = self.materialized_floor(),
            stalled_secs = stuck.as_secs(), held_back = head.behind, scope = "this node", action = head.held.action(),
            "finalized app frames are not reaching this worker's engine: the oldest pending finalization cannot be delivered and holds back later finalizations");
        Some(if first {
            HeadSignal::Stalled
        } else {
            HeadSignal::StillStalled
        })
    }
}

/// Count the bodies of `implied` into `checks`.
fn count_implied(checks: &mut BodyChecks, implied: &[(AppShardFrame, bool, Vec<u8>)]) {
    checks.bodies += implied.len();
    checks.bytes += implied
        .iter()
        .map(|(_, _, bytes)| bytes.len())
        .sum::<usize>();
}

impl FrameFinalizer for AppSeamFinalizer {
    fn on_notarized(&self, view: u64, digest: Digest, bytes: Option<Vec<u8>>) {
        if let Some((session, waits)) = self.reseal_waits.as_ref() {
            waits.seal_notarized(*session, view, &digest, bytes.as_deref());
        }
        let Some(bytes) = bytes else { return };
        let mut checks = BodyChecks {
            bodies: 1,
            bytes: bytes.len(),
            ..Default::default()
        };
        let frame = checks.time(|| decode_app_frame(&bytes));
        checks.frame = frame
            .as_ref()
            .and_then(|frame| frame.header.as_ref())
            .map(|header| header.frame_number);
        let unnamed = match Seal::is_encoding(&bytes) {
            true => "the notarized body is the session's closing seal",
            false => "the notarized body does not decode as a frame",
        };
        self.warn_of_slow_checks(BodyCheckCaller::Notarized, view, &checks, unnamed);
        let Some(frame) = frame else { return };
        (self.on_notarized)(frame);
    }

    fn on_finalized(
        &self,
        view: u64,
        digest: Digest,
        _bytes: Option<Vec<u8>>,
        cert: Option<Vec<u8>>,
        _locally_verified: bool,
    ) {
        // Read bytes + verification status together from BlockStore when
        // delivering, including after a delayed body arrives. A certificate by
        // itself never upgrades an unverified candidate into verified data.
        self.reported
            .store(true, std::sync::atomic::Ordering::Release);
        let mut pending = self.pending.lock().unwrap();
        if !pending.contains_key(&digest) {
            self.delivery.finalized();
        }
        pending
            .entry(digest)
            .or_insert_with(|| (view, cert.unwrap_or_default(), true));
        drop(pending);
        self.deliver_pending(BodyCheckCaller::Finalized, std::time::Instant::now());
    }
}

// ---------------------------------------------------------------------------
// Live activation (analog of `cw_global_seams::activate_global_consensus_cw`).
// ---------------------------------------------------------------------------

use quil_cw_consensus::adapters::BlockStore;
use quil_cw_consensus::engine_host::{spawn_global_host, GlobalEngineParams, GlobalHostHandle};
use quil_cw_consensus::falcon_simplex::SimplexFalconScheme;

/// Assemble an app-shard CW committee from the shard's active provers.
///
/// EQUAL VOTES: reuses the count-based [`build_global_committee`] — there is no
/// seniority weighting in the CW path (that was the legacy app-shard model this
/// migration drops). The committee members are the active provers' Falcon
/// `public_key`s (the same keys `BlsAppFrameValidator` verifies votes against);
/// this node signs with its own q-prover-key (`my_signing_key`/`my_public_key`).
/// The domain namespace is `b"appshard"‖app_address`, matching the legacy app
/// vote domain so the Falcon domain separation is shard-scoped.
///
/// Returns `None` if any key is malformed, the set is empty, or this node's key
/// is not in the active set.
pub fn build_app_committee(
    member_pubkeys: &[Vec<u8>],
    my_signing_key: &[u8],
    my_public_key: &[u8],
    app_address: &[u8],
) -> Option<(SimplexFalconScheme, Arc<[FalconPublicKey]>)> {
    let mut namespace = b"appshard".to_vec();
    namespace.extend_from_slice(app_address);
    build_committee_in_namespace(member_pubkeys, my_signing_key, my_public_key, &namespace)
}

/// The committee of an authorized session: exactly its members, signing in the
/// session's own namespace.
pub fn build_session_committee(
    session: &Session,
    my_signing_key: &[u8],
    my_public_key: &[u8],
) -> Option<(SimplexFalconScheme, Arc<[FalconPublicKey]>)> {
    build_committee_in_namespace(
        &session.members,
        my_signing_key,
        my_public_key,
        &session.namespace().ok()?,
    )
}

fn build_committee_in_namespace(
    member_pubkeys: &[Vec<u8>],
    my_signing_key: &[u8],
    my_public_key: &[u8],
    namespace: &[u8],
) -> Option<(SimplexFalconScheme, Arc<[FalconPublicKey]>)> {
    let committee = quil_cw_consensus::committee::build_global_committee(
        member_pubkeys,
        my_signing_key,
        my_public_key,
        namespace,
    )?;
    Some((committee.scheme, committee.peers))
}

/// What a restarting instance resumes from at its recovered `header`, which
/// the caller has validated under the committee that certified it (a
/// historical one if need be): this committee's finalization of it, the
/// Simplex floor at its actual view.
///
/// `Ok(None)` only for a legacy instance whose genesis is this head
/// (`head_is_genesis`) when this committee did not certify it: the instance
/// starts from the head as genesis. A legacy committee follows the registry
/// and has no handoff to carry a finalized floor across a membership change,
/// so its members restart from the head they share (public issue #664). An
/// authorized session changes committee only through its handoff, and a head
/// its own committee cannot authenticate stops it.
pub fn restart_finalization(
    header: &quil_types::proto::global::FrameHeader,
    peers: &[FalconPublicKey],
    namespace: &[u8],
    epoch: u64,
    head_is_genesis: bool,
) -> quil_types::error::Result<Option<quil_cw_consensus::app_cert::VerifiedFinalization>> {
    use quil_types::error::QuilError;
    #[cfg(test)]
    crate::off_runtime::checks::note();
    let certificate = header
        .public_key_signature_bls48581
        .as_ref()
        .and_then(|signature| {
            quil_cw_consensus::app_cert::unwrap_cert_from_header(&signature.signature)
        });
    let keys: Vec<Vec<u8>> = peers.iter().map(|key| key.as_ref().to_vec()).collect();
    let identity = quil_crypto::poseidon::hash_bytes_to_32(&header.output)?;
    let verified = certificate.and_then(|certificate| {
        quil_cw_consensus::app_cert::verify_finalization_details(
            certificate,
            &keys,
            namespace,
            identity,
        )
    });
    let Some(verified) = verified else {
        if head_is_genesis {
            return Ok(None);
        }
        return Err(QuilError::ExecutionUnavailable(match certificate {
            None => "app restart needs a finalized certificate or an authenticated committee handoff",
            Some(_) => "app restart certificate does not authenticate under this committee; a handoff is required",
        }.into()));
    };
    if verified.finalization.proposal.round.epoch().get() != epoch {
        return Err(QuilError::ExecutionUnavailable(
            "app restart head was certified in another committee generation".into(),
        ));
    }
    if verified.finalization.proposal.round.view().get() != header.rank {
        return Err(QuilError::ExecutionUnavailable(
            "app restart head rank disagrees with its certified view".into(),
        ));
    }
    Ok(Some(verified))
}

/// Hears the digest and view of a block about to be stored.
type Arriving<'a> = &'a dyn Fn(Digest, u64);

/// Stores a delivered app block's bytes, naming the committee member that sent
/// it when known, and tells [`Arriving`] of it just before.
type AppBlockIngress = Arc<dyn Fn(Vec<u8>, Option<&[u8]>, Arriving<'_>) + Send + Sync>;

/// Stores a peer-delivered app block's bytes, naming the committee member
/// that sent it and how long the block waited inside this node, if known.
pub type PeerAppBlockIngress =
    Arc<dyn Fn(Vec<u8>, &[u8], Option<std::time::Duration>) + Send + Sync>;

/// The engine's handle to a running simplex-backed app-shard consensus. On each
/// inbound CW‑tagged shard‑consensus message the node demuxes the channel id:
/// - channels 0/1/2 (vote/cert/resolver) → `inbound[channel].send(...)`;
/// - channel 3 (block) → `ingest_block(bytes, sender, waited)` (feeds the shared
///   `BlockStore`).
pub struct AppConsensusCwHandle {
    /// Declared first so it drops first: the shutdown flag is set before the
    /// inbound senders close, and the host reports a requested stop.
    _stop_on_drop: StopOnDrop,
    pub inbound: [tokio::sync::mpsc::UnboundedSender<
        quil_cw_consensus::p2p_bridge::Message<FalconPublicKey>,
    >; 3],
    /// Feed a peer-delivered app frame's bytes into the engine's `BlockStore`
    /// so `verify` finds the block behind a proposed digest. Peer ingress never
    /// records an unverified height. Drops malformed bytes. The second
    /// argument is the committee key of the member that sent the block.
    pub ingest_block: PeerAppBlockIngress,
    /// Cooperative shutdown flag for the simplex host thread. Set it to stop this
    /// instance (the engine drops + the runtime thread returns) — used to REBUILD
    /// the committee when the shard's active-prover set changes.
    pub shutdown: Arc<std::sync::atomic::AtomicBool>,
    /// `Some(frame)`: a legacy instance that started from its recovered head
    /// as genesis because another committee certified that head (see
    /// [`restart_finalization`]).
    pub adopted_genesis: Option<u64>,
    /// Set once this instance finalizes anything.
    pub finalized: Arc<std::sync::atomic::AtomicBool>,
    thread: std::thread::JoinHandle<()>,
    outbound_task: tokio::task::JoinHandle<()>,
}

/// Sets a host's shutdown flag when its handle is dropped without
/// `shutdown_and_join`, as when the owning runtime is torn down.
struct StopOnDrop(Arc<std::sync::atomic::AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

impl AppConsensusCwHandle {
    /// A handle whose host has already returned: an engine with it counts as
    /// running consensus, and materializes nothing.
    #[cfg(test)]
    pub(crate) fn idle_for_test() -> Self {
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        AppConsensusCwHandle {
            _stop_on_drop: StopOnDrop(shutdown.clone()),
            inbound: std::array::from_fn(|_| tokio::sync::mpsc::unbounded_channel().0),
            ingest_block: Arc::new(|_: Vec<u8>, _: &[u8], _| {}),
            shutdown,
            adopted_genesis: None,
            finalized: Default::default(),
            thread: std::thread::spawn(|| {}),
            outbound_task: tokio::spawn(std::future::pending()),
        }
    }

    /// The host thread has returned without being asked: its engine stopped
    /// (an actor panicked, for instance) and this shard is taking no part in
    /// consensus until the owner rebuilds the host.
    pub fn is_dead(&self) -> bool {
        !self.shutdown.load(std::sync::atomic::Ordering::Acquire) && self.thread.is_finished()
    }

    /// Stop and join the complete runtime before a replacement can use its
    /// journal. Aborting the drain also discards queued outbound old votes.
    pub async fn shutdown_and_join(self) -> Result<(), String> {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Release);
        self.outbound_task.abort();
        let _ = self.outbound_task.await;
        tokio::task::spawn_blocking(move || self.thread.join())
            .await
            .map_err(|e| format!("joining consensus host task: {e}"))?
            .map_err(|_| "consensus host panicked before shutdown".to_string())
    }
}

/// An application shard's engine tunables. Its transport
/// ([`AppConsensusTransport`]) reaches every member a message names, directly
/// or else through the shard's gossip topic every member reads, so
/// certificates go out from `f+1` members
/// ([`GlobalEngineParams::certificate_fanout`]).
fn app_engine_params(
    partition: String,
    epoch: u64,
    genesis_digest: Digest,
    leader_timeout_secs: u64,
) -> GlobalEngineParams {
    GlobalEngineParams::new(partition, epoch, genesis_digest)
        .with_leader_timeout_secs(leader_timeout_secs)
        .with_relaying_transport()
}

/// Assemble + start the simplex-backed app-shard consensus for one shard.
/// Must be called from within the node's tokio runtime (spawns the outbound
/// drain there); the engine runs on its own runtime thread.
///
/// `namespace` = `b"appshard"‖app_address` (matches the legacy app vote domain).
/// `partition` should be unique per shard (e.g. `app-<filter-hex>`).
#[allow(clippy::too_many_arguments)]
pub fn activate_app_consensus_cw(
    scheme: SimplexFalconScheme,
    peers: Arc<[FalconPublicKey]>,
    leader_provider: Arc<dyn LeaderProvider<AppShardState>>,
    validator: Arc<BlsAppFrameValidator>,
    assemble: AppFrameAssembler,
    on_notarized: AppFrameSink,
    on_finalized: AppFinalizedSink,
    filter: Vec<u8>,
    partition: String,
    epoch: u64,
    genesis_digest: Digest,
    genesis_frame_number: u64,
    recovered_head: Option<AppShardFrame>,
    leader_timeout_secs: u64,
    transport: Arc<dyn AppConsensusTransport>,
    // Persistent per-shard simplex-journal dir. `Some(dir)` resumes across
    // restarts; `None` uses the runtime default (ephemeral random temp).
    storage_directory: Option<std::path::PathBuf>,
    // This seat's vote ledger, one per filter beside its journals on the same
    // store: unless it reads Fresh, the seat starts through the cold-start
    // gate ([`GlobalEngineParams::with_vote_ledger`]). `None`: the host's
    // default, beside `storage_directory` if any.
    vote_ledger: Option<std::path::PathBuf>,
    // Body-root cross-check for the verify path; see
    // [`AppRequestsRootCheck`]. `None` disables proposal production and voting.
    requests_root_check: Option<AppRequestsRootCheck>,
    // Whether this member can execute a frame before it votes for it; see
    // [`AppReadinessCheck`].
    readiness: Option<AppReadinessCheck>,
    // Gates propose/verify until the covered shard's data is staged (see
    // `AppSeamProposer::data_ready`).
    data_ready: Arc<std::sync::atomic::AtomicBool>,
    // `Some` runs an authorized committee session; `epoch`/`genesis_*` must be
    // that session's generation, genesis and base frame. Generation zero is
    // the exception: it continues a legacy instance, whose journal keeps the
    // genesis it began with and which resumes from its certified local head.
    session: Option<SessionHost>,
    // Executes a selected parent that is notarized but not yet materialized.
    private_parents: Option<Arc<crate::app_engine::AppParentExecutor>>,
    // Where this shard's finalized frames are kept (one directory per filter,
    // across sessions) and the engine's contiguous materialized cursor they
    // are kept until (see [`FinalizedRecords`]).
    finalized_records: Option<(std::path::PathBuf, Arc<std::sync::atomic::AtomicU64>)>,
    reporting: crate::app_body_delivery::HostReporting,
    // Keeps the finalize votes that come after each certificate, for the
    // copy published to GLOBAL; built over `scheme`'s committee.
    late_finalizes: Option<Arc<quil_cw_consensus::late_finalize::LateFinalizes>>,
) -> quil_types::error::Result<AppConsensusCwHandle> {
    // An instance that restarts from its certified local head: every legacy
    // instance, and generation zero, which continues one.
    let resumes_legacy = session
        .as_ref()
        .is_none_or(|host| host.session.generation == 0);
    if let Some(host) = session.as_ref() {
        let anchored = host.session.generation == 0
            || (genesis_digest.0 == host.session.genesis
                && genesis_frame_number == host.session.base_frame);
        if epoch != host.session.generation || !anchored {
            return Err(quil_types::error::QuilError::Internal(
                "app session host configuration differs from its authorization".into(),
            ));
        }
        // Generation zero's instance must already hold its base, the legacy
        // tip GLOBAL registered, or its first proposal has no certified parent.
        let head = recovered_head
            .as_ref()
            .and_then(|frame| frame.header.as_ref())
            .map(|h| h.frame_number);
        if host.session.generation == 0 && head.is_none_or(|head| head < host.session.base_frame) {
            return Err(quil_types::error::QuilError::ExecutionUnavailable(
                "local shard head precedes the registered legacy tip; recover the source state first".into()));
        }
    }
    let sealed_bodies = storage_directory
        .as_ref()
        .map(|dir| SealedBodies::open(dir.with_extension("bodies")).map(Arc::new))
        .transpose()
        .map_err(|e| {
            quil_types::error::QuilError::Internal(format!("open sealed proposal bodies: {e}"))
        })?;
    let finalized_records = finalized_records
        .map(|(dir, cursor)| FinalizedRecords::open(dir).map(|records| (Arc::new(records), cursor)))
        .transpose()
        .map_err(|e| {
            quil_types::error::QuilError::Internal(format!("open finalized app frames: {e}"))
        })?;
    let mut proposer = AppSeamProposer::new(
        leader_provider,
        validator,
        assemble,
        filter,
        requests_root_check,
        data_ready,
    )
    .with_readiness(readiness);
    if let Some(bodies) = sealed_bodies.clone() {
        proposer = proposer.with_sealed_bodies(bodies);
    }
    proposer = proposer.with_liveness(session.as_ref().map(|host| host.liveness.clone()));
    let store = BlockStore::with_limits(
        quil_cw_consensus::adapters::BlockStoreLimits::default(),
        format!("app shard {}", hex::encode(&proposer.filter)),
    );
    let sink = Arc::new(AppSeamSink::new(transport.clone(), peers.clone()));
    // A session's handoff proposer waits for the parent before using its
    // private execution; the plain host waits here.
    proposer = bind_private_parents(
        proposer,
        private_parents.clone(),
        &store,
        sink.clone(),
        session.is_none(),
    );
    let proposer = Arc::new(proposer);
    // Seed the genesis parent so the first proposal resolves its frame number.
    proposer.note_frame(genesis_digest, genesis_frame_number);
    // Restore what this node sealed in an earlier life BEFORE the host can
    // replay a journal that refers to it.
    if let Some(bodies) = sealed_bodies.as_ref() {
        let restored = bodies.load().map_err(|e| {
            quil_types::error::QuilError::Internal(format!("load sealed proposal bodies: {e}"))
        })?;
        for (digest, bytes) in restored {
            if let Some(number) =
                decode_app_frame(&bytes).and_then(|f| f.header.map(|h| h.frame_number))
            {
                proposer.note_frame(digest, number);
            }
            store.seal(digest, bytes);
        }
    }
    let mut finalizer = AppSeamFinalizer::new(
        on_notarized,
        on_finalized,
        store.clone(),
        proposer.filter.clone(),
    );
    if let Some(host) = session.as_ref() {
        finalizer = finalizer.with_sealed_sink(host.on_sealed.clone());
        if let Some(wait) = host.reseal_wait.as_ref() {
            finalizer = finalizer.with_reseal_waits(host.session.id()?, wait.waits.clone());
        }
        if let Some(directory) = storage_directory.as_ref() {
            finalizer = finalizer.with_closing_certificate(Arc::new(
                crate::closing_certificate::ClosingCertificate::new(
                    directory.with_extension("closing-certificate"),
                    host.session.clone(),
                ),
            ));
        }
    }
    if let Some(bodies) = sealed_bodies.clone() {
        finalizer = finalizer.with_sealed_bodies(bodies);
    }
    if let Some((records, cursor)) = finalized_records {
        finalizer = finalizer.with_finalized_records(records, cursor);
    }
    reporting.delivery.host_started(std::time::Instant::now());
    let finalizer = Arc::new(finalizer.with_body_delivery(reporting.delivery, epoch, peers.len()));
    // Finalized bodies wait in the store until the engine takes them, in
    // order: keep the window open below the oldest one still waiting.
    store.hold_from({
        let finalizer = Arc::downgrade(&finalizer);
        Arc::new(move || {
            finalizer
                .upgrade()
                .and_then(|finalizer| finalizer.held_view())
        })
    });
    let finalized = finalizer.reported();
    // Frames an earlier instance finalized but the engine never materialized
    // go to the engine again, in order, before anything new is finalized.
    let replayed = finalizer.replay_finalized_records().map_err(|e| {
        quil_types::error::QuilError::Internal(format!("load finalized app frames: {e}"))
    })?;
    if replayed > 0 {
        tracing::info!(filter = %hex::encode(&proposer.filter), replayed,
            "delivering app frames finalized before a restart");
    }
    if finalizer.replay_closing_certificate().map_err(|error| {
        quil_types::error::QuilError::Internal(format!(
            "load finalized closing certificate: {error}"
        ))
    })? {
        tracing::info!(filter = %hex::encode(&proposer.filter),
            "replaying authenticated closing certificate after restart");
    }
    let mut params = app_engine_params(partition, epoch, genesis_digest, leader_timeout_secs);
    params.liveness = session.as_ref().map(|host| host.liveness.clone());
    params.thread_tag = reporting.thread_tag;
    params.late_finalizes = late_finalizes;
    if let Some(ledger) = vote_ledger {
        params = params.with_vote_ledger(ledger);
    }
    // Cooperative shutdown so the caller can stop this instance to rebuild the
    // committee (dynamic app-shard membership). A running private execution
    // ends with it: the host waits for its calls to return.
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    if let Some(parents) = private_parents.as_ref() {
        parents.bind_stop(shutdown.clone());
    }
    // A leader skips nullified notarized parents too deep to execute privately.
    params.parent_fallback = private_parents
        .map(|parents| parents as Arc<dyn quil_cw_consensus::engine_host::ParentFallback>);
    let mut adopted_genesis = None;
    // Populate the persisted head BEFORE the host can replay its journal. These
    // bytes are candidates, not proof that this process validated historical
    // pre-state. Intermediate and unfinalized journal bodies still need recovery.
    if let Some(frame) = recovered_head {
        proposer.recover_head(&store, &frame)?;
        let header = frame.header.as_ref().ok_or_else(|| {
            quil_types::error::QuilError::Internal("recovered app head has no header".into())
        })?;
        if session
            .as_ref()
            .is_some_and(|host| header.frame_number < host.session.base_frame)
        {
            return Err(quil_types::error::QuilError::ExecutionUnavailable(
                "local shard head precedes the session genesis; recover the source state first"
                    .into(),
            ));
        }
        // A session's base frame was certified by its predecessor and is bound
        // by the authorization itself; only later heads carry this committee's
        // certificate. A legacy or generation-zero head, including generation
        // zero's base, carries the legacy committee's own certificate.
        if header.frame_number > 0 && (resumes_legacy || header.frame_number > genesis_frame_number)
        {
            // The certificate authenticates the output digest. Recompute that
            // output before using the header's height/rank as restart metadata;
            // possessing certified output bytes does not authenticate a changed
            // header. Body/pre-state validation remains on the materializer path.
            if !proposer.validator.validate(&frame)? {
                return Err(quil_types::error::QuilError::ExecutionUnavailable(
                    "app restart head failed frame validation".into(),
                ));
            }
            let namespace = match session.as_ref() {
                Some(host) => host.session.namespace()?,
                None => {
                    let mut namespace = b"appshard".to_vec();
                    namespace.extend_from_slice(&proposer.filter);
                    namespace
                }
            };
            let identity = quil_crypto::poseidon::hash_bytes_to_32(&header.output)?;
            // Only a legacy instance whose genesis IS this head may start from
            // it without this committee's certificate.
            let head_is_genesis = session.is_none()
                && header.frame_number == genesis_frame_number
                && genesis_digest == digest_from_identity(identity);
            match restart_finalization(header, &peers, &namespace, epoch, head_is_genesis)? {
                Some(verified) => {
                    let certified_view = verified.finalization.proposal.round.view().get();
                    params =
                        params
                            .with_finalized_floor(verified.finalization)
                            .map_err(|error| {
                                quil_types::error::QuilError::ExecutionUnavailable(error.into())
                            })?;
                    tracing::info!(
                        filter = %hex::encode(&proposer.filter), frame = header.frame_number,
                        view = certified_view, epoch,
                        "resuming app consensus from certified floor",
                    );
                }
                None => {
                    adopted_genesis = Some(header.frame_number);
                    tracing::info!(
                        filter = %hex::encode(&proposer.filter), frame = header.frame_number,
                        members = peers.len(),
                        "starting legacy app consensus from its head as genesis: another committee certified it",
                    );
                }
            }
        }
    }

    let GlobalHostHandle {
        inbound,
        mut outbound,
        thread,
    } = match session {
        Some(host) => spawn_global_host(
            scheme,
            peers,
            Arc::new(PersistingSeals {
                inner: HandoffProposer::new(
                    proposer.clone() as Arc<dyn GlobalProposer>,
                    host.session,
                    host.read_parent,
                )?
                .with_private_reader(host.read_private_parent)
                .with_private_checkpoint_reader(host.read_private_checkpoint)
                .with_seal_parents(store.clone(), host.read_tip)
                .with_checkpoint_votes(host.checkpoint_votes)
                .with_closing_probe(host.closing_probe)
                .with_behind_probe(host.behind)
                .with_reseal_wait(host.reseal_wait)
                .with_liveness(Some(host.liveness)),
                bodies: sealed_bodies.clone(),
            }),
            sink,
            finalizer.clone(),
            store.clone(),
            params,
            storage_directory,
            Some(shutdown.clone()),
        ),
        None => spawn_global_host(
            scheme,
            peers,
            proposer.clone(),
            sink,
            finalizer.clone(),
            store.clone(),
            params,
            storage_directory,
            Some(shutdown.clone()),
        ),
    };

    // Drain the engine's outbound (votes/certs/resolver) onto the shard transport.
    let retry_finalizer = finalizer.clone();
    let outbound_task = tokio::spawn(quil_types::thread_probe::probed(
        quil_types::thread_probe::Section::ConsensusOutbound,
        async move {
            let mut retry = tokio::time::interval(std::time::Duration::from_millis(250));
            retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    ob = outbound.recv() => match ob {
                        Some(ob) => transport.deliver(ob.channel, ob.recipients, ob.bytes),
                        None => break,
                    },
                    _ = retry.tick() => retry_finalizer.retry_pending(),
                }
            }
        },
    ));

    // Peer ingress can store candidates, but cannot change trusted heights.
    let ingress = proposer.peer_ingress(store.clone());
    let ingest_block: PeerAppBlockIngress =
        Arc::new(move |bytes: Vec<u8>, sender: &[u8], waited| {
            ingress(bytes, Some(sender), &|digest, view| {
                finalizer.note_body_arriving(digest, view, waited)
            });
            finalizer.deliver_pending(BodyCheckCaller::PeerBlock, std::time::Instant::now());
        });

    Ok(AppConsensusCwHandle {
        _stop_on_drop: StopOnDrop(shutdown.clone()),
        inbound,
        ingest_block,
        shutdown,
        adopted_genesis,
        finalized,
        thread,
        outbound_task,
    })
}

/// The refusals of a proposal when this worker does not hold its own record of
/// a frame below it, so it cannot tell whether what the header declares of that
/// frame is right. It makes a frame's record as it applies the frame.
pub(crate) const FEE_TOTAL_NOT_HELD: &str = "fee total not held";
pub(crate) const SETTLEMENTS_NOT_HELD: &str = "settlement relay not held";
pub(crate) const ACCUMULATOR_NOT_HELD: &str = "accumulator report not held";
pub(crate) const SPENDS_NOT_HELD: &str = "spend relay not held";

/// The refusal of a proposal whose declared pre-state is not this worker's.
pub(crate) const PRE_STATE_DIFFERS: &str = "pre-state root differs";

/// The refusals of a proposal when a read of this node's store failed: of this
/// worker's record of a frame below it, and of the GLOBAL frame it is
/// anchored to.
pub(crate) const RECORDS_UNREADABLE: &str = "own records not readable from the store";
pub(crate) const ANCHOR_UNREADABLE: &str = "anchored GLOBAL frame not readable from the store";

/// Whether `reason` names a record this node's store failed to give.
pub(crate) fn is_store_fault(reason: &str) -> bool {
    matches!(reason, RECORDS_UNREADABLE | ANCHOR_UNREADABLE)
}

/// Whether `reason` names a record this worker does not hold.
pub(crate) fn is_record_not_held(reason: &str) -> bool {
    matches!(
        reason,
        FEE_TOTAL_NOT_HELD | SETTLEMENTS_NOT_HELD | ACCUMULATOR_NOT_HELD | SPENDS_NOT_HELD
    )
}

/// What an operator does about a proposal refused for `reason`.
fn proposal_refusal_action(reason: &str) -> &'static str {
    if is_record_not_held(reason) {
        "no action needed for a one-off refusal: this worker makes the missing record as it applies frames; if the \
         same reason repeats for over 15 minutes, report this line with its shard and frame to the maintainer"
    } else if is_store_fault(reason) {
        "check this node's disk for errors, its free space and the store's file permissions: detail gives the store's \
         error; if all are in order, report this line with its shard and frame to the maintainer"
    } else if reason == PARENT_EXECUTION_LIMITED {
        "no action needed for a one-off refusal: this worker stopped at its own limit on private execution, which \
         detail names, and tries again; if it repeats, check this node's free memory, CPU and disk space, then report \
         this line with its shard and frame to the maintainer"
    } else {
        "no action needed for a one-off refusal; if the same leader repeats it, report this line with its shard and \
         frame to the maintainer"
    }
}

/// What is wrong with a proposal whose check failed for `reason`, for the
/// refusal's line.
fn refusal_text(reason: &str) -> &'static str {
    if is_record_not_held(reason) {
        "this worker does not hold its own record of an earlier frame to check it against"
    } else if is_store_fault(reason) {
        "this node's store failed to give a record to check it against"
    } else if reason == PARENT_EXECUTION_LIMITED {
        "this worker stopped at its own limit on the private execution of its parent"
    } else if reason == crate::frame_bound::PAST_PROOF_CAP {
        "it carries more proofs than a proposal may"
    } else if reason == crate::frame_bound::PAST_DELIVERY_CAP {
        "it carries more coin deliveries than a proposal may"
    } else {
        "its contents do not match its declared roots"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quil_types::crypto::Signer as _;

    /// A proposal past the proof cap or the delivery cap is not reported as a
    /// root mismatch.
    #[test]
    fn a_refusal_past_a_cap_names_its_cause() {
        assert!(refusal_text(crate::frame_bound::PAST_DELIVERY_CAP).contains("coin deliveries"));
        assert!(refusal_text(crate::frame_bound::PAST_PROOF_CAP).contains("more proofs"));
        assert!(refusal_text("fee total differs").contains("declared roots"));
        assert!(proposal_refusal_action("fee total differs").contains("same leader"));
    }

    /// A record this worker lacks is not blamed on the proposal or its leader.
    /// Control: `QUIL_MUTATION_NOT_HELD_BLAMES_PROPOSAL`.
    #[test]
    fn a_refusal_for_a_record_not_held_blames_no_leader() {
        for reason in [
            FEE_TOTAL_NOT_HELD,
            SETTLEMENTS_NOT_HELD,
            ACCUMULATOR_NOT_HELD,
            SPENDS_NOT_HELD,
        ] {
            assert!(refusal_text(reason).contains("does not hold"), "{reason}");
            assert!(!proposal_refusal_action(reason).contains("leader"));
        }
    }

    /// Nor is a failed read of this node's store, or this worker's own limit,
    /// blamed on the proposal or its leader; the limit names no disk error.
    #[test]
    fn a_refusal_for_this_nodes_own_fault_blames_no_leader() {
        for (reason, says) in [
            ("own records not readable from the store", "store failed"),
            (
                "anchored GLOBAL frame not readable from the store",
                "store failed",
            ),
            (
                "parent execution stopped at this node's limit",
                "its own limit",
            ),
        ] {
            assert!(refusal_text(reason).contains(says), "{reason}");
            let action = proposal_refusal_action(reason);
            assert!(!action.contains("leader"), "{action}");
            let store = says == "store failed";
            assert_eq!(action.contains("disk for errors"), store, "{action}");
        }
        let unread = "storage frame: anchored global frame 7 unavailable for ρ_N";
        assert_eq!(validation_reason(unread), "anchored GLOBAL frame missing");
        assert_eq!(
            validation_reason(&format!("{unread}; store read failed: I/O error")),
            "anchored GLOBAL frame not readable from the store"
        );
    }

    /// An application shard's certificates go out from `f+1` members over
    /// its gossip, with waits from the engine's `fetch_timeout`.
    #[test]
    fn app_shard_certificates_fan_out_from_f_plus_one() {
        use quil_cw_consensus::_consensus::simplex::CertificateFanout;
        let genesis = digest_from_identity([0; 32]);
        let params = app_engine_params("app-fanout".into(), 1, genesis, 0);
        let fanout = params
            .certificate_fanout()
            .expect("an app shard fans out certificates over its gossip");
        let waits = CertificateFanout::from_fetch_timeout(params.fetch_timeout);
        assert_eq!(
            fanout, waits,
            "an app shard fans out, waiting from fetch_timeout"
        );
    }

    /// A consensus frame past the bundles and requests a frame may carry is
    /// refused unread; one at the bound decodes.
    #[test]
    fn consensus_frames_past_the_frame_bound_are_refused_unread() {
        use crate::frame_bound::{bundles_of, refused_here, MAX_APP_FRAME_ITEMS};
        let carrying = |items: usize| {
            encode_app_frame(&AppShardFrame {
                requests: bundles_of(items),
                ..Default::default()
            })
        };
        let before = refused_here();
        assert!(
            decode_app_frame(&carrying(MAX_APP_FRAME_ITEMS + 1)).is_none(),
            "FRAME-BOUND: a consensus frame past the bound was decoded"
        );
        assert_eq!(refused_here(), before + 1);
        let at = decode_app_frame(&carrying(MAX_APP_FRAME_ITEMS));
        assert_eq!(at.map(|frame| frame.requests.len()), Some(2));
        assert_eq!(refused_here(), before + 1);
    }

    #[tokio::test]
    async fn shutdown_waits_for_host_exit() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let shutdown = Arc::new(AtomicBool::new(false));
        let stopped = Arc::new(AtomicBool::new(false));
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let thread = {
            let flag = shutdown.clone();
            let stopped = stopped.clone();
            std::thread::spawn(move || {
                while !flag.load(Ordering::Acquire) {
                    std::thread::park_timeout(std::time::Duration::from_millis(1));
                }
                let _ = observed_tx.send(());
                release_rx.recv().unwrap();
                stopped.store(true, Ordering::Release);
            })
        };
        let handle = AppConsensusCwHandle {
            _stop_on_drop: StopOnDrop(shutdown.clone()),
            inbound: std::array::from_fn(|_| tokio::sync::mpsc::unbounded_channel().0),
            ingest_block: Arc::new(|_: Vec<u8>, _: &[u8], _| {}),
            shutdown,
            adopted_genesis: None,
            finalized: Default::default(),
            thread,
            outbound_task: tokio::spawn(std::future::pending()),
        };
        let joining = tokio::spawn(handle.shutdown_and_join());
        tokio::time::timeout(quil_cw_consensus::engine_host::TEST_HANG, observed_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !joining.is_finished(),
            "replacement must wait for runtime exit"
        );
        release_tx.send(()).unwrap();
        tokio::time::timeout(quil_cw_consensus::engine_host::TEST_HANG, joining)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(stopped.load(Ordering::Acquire));
    }

    /// A handle dropped without `shutdown_and_join` (its runtime torn down at
    /// process stop) asks its host to stop before closing the host's inputs,
    /// so the host reports a requested stop rather than a failure.
    #[tokio::test]
    async fn a_dropped_handle_requests_the_stop_before_closing_inputs() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let observer = {
            let flag = shutdown.clone();
            std::thread::spawn(move || {
                assert!(rx.blocking_recv().is_none());
                flag.load(Ordering::Acquire)
            })
        };
        let handle = AppConsensusCwHandle {
            _stop_on_drop: StopOnDrop(shutdown.clone()),
            inbound: [
                tx,
                tokio::sync::mpsc::unbounded_channel().0,
                tokio::sync::mpsc::unbounded_channel().0,
            ],
            ingest_block: Arc::new(|_: Vec<u8>, _: &[u8], _| {}),
            shutdown: shutdown.clone(),
            adopted_genesis: None,
            finalized: Default::default(),
            thread: std::thread::spawn(|| {}),
            outbound_task: tokio::spawn(std::future::pending()),
        };
        assert!(!shutdown.load(Ordering::Acquire));
        drop(handle);
        assert!(
            observer.join().unwrap(),
            "inputs closed before the stop was requested"
        );
    }

    /// Certify `header` (its output digest at its rank) by `signer` alone.
    fn certify_head(
        header: &mut quil_types::proto::global::FrameHeader,
        signer: &quil_crypto::FalconSigner,
        namespace: &[u8],
    ) {
        use quil_cw_consensus::{
            _consensus::{
                simplex::{
                    scheme::Namespace,
                    types::{Finalization, Proposal, Subject},
                },
                types::{Epoch, Round, View},
            },
            _crypto::{sha256::Digest, Signer as _},
            _utils::{ordered::Set, N3f1},
            app_cert::{encode_finalization, wrap_cert_for_header},
            falcon_base::FalconPrivateKey,
            falcon_scheme::Generic,
            falcon_simplex::SimplexFalconScheme,
        };
        let key = FalconPrivateKey::from_bytes(signer.private_key(), signer.public_key()).unwrap();
        let participants: Set<_> = vec![key.public_key()].try_into().unwrap();
        let scheme = Generic::<Namespace>::signer(namespace, participants, key).unwrap();
        let proposal = Proposal::new(
            Round::new(Epoch::new(0), View::new(header.rank)),
            View::new(header.rank - 1),
            Digest(quil_crypto::poseidon::hash_bytes_to_32(&header.output).unwrap()),
        );
        let vote = scheme
            .sign::<SimplexFalconScheme, Digest>(Subject::Finalize {
                proposal: &proposal,
            })
            .unwrap();
        let certificate = scheme
            .assemble::<SimplexFalconScheme, _, N3f1>(vec![vote])
            .unwrap();
        header.public_key_signature_bls48581 =
            Some(quil_types::proto::keys::Bls48581AggregateSignature {
                signature: wrap_cert_for_header(&encode_finalization(&Finalization {
                    proposal,
                    certificate,
                })),
                bitmask: vec![1],
                ..Default::default()
            });
    }

    #[test]
    fn a_head_another_committee_certified_is_only_a_legacy_instances_genesis() {
        let then = quil_crypto::FalconSigner::generate();
        let now = quil_crypto::FalconSigner::generate();
        let committee = |signer: &quil_crypto::FalconSigner| {
            vec![FalconPublicKey::from_bytes(signer.public_key()).unwrap()]
        };
        let namespace = [b"appshard".as_slice(), &[7; 32]].concat();
        let mut head = quil_types::proto::global::FrameHeader {
            address: vec![7; 32],
            frame_number: 40,
            rank: 900,
            output: vec![4; 516],
            ..Default::default()
        };
        certify_head(&mut head, &then, &namespace);

        // The committee that certified it resumes from its finalization.
        for head_is_genesis in [false, true] {
            let verified =
                restart_finalization(&head, &committee(&then), &namespace, 0, head_is_genesis)
                    .unwrap()
                    .expect("its own committee's floor");
            assert_eq!(verified.finalization.proposal.round.view().get(), 900);
        }
        // Another committee starts from it only as the instance's genesis.
        assert!(
            restart_finalization(&head, &committee(&now), &namespace, 0, true)
                .unwrap()
                .is_none()
        );
        let Err(refused) = restart_finalization(&head, &committee(&now), &namespace, 0, false)
        else {
            panic!("accepted")
        };
        assert!(
            refused.to_string().contains("a handoff is required"),
            "{refused}"
        );
        // Another namespace (an authorized session's) never authenticates it.
        let session = [b"appsession".as_slice(), &[7; 32]].concat();
        assert!(restart_finalization(&head, &committee(&then), &session, 0, false).is_err());
        // Its own committee still refuses a head relabeled to another view or
        // a floor in another generation.
        let relabeled = quil_types::proto::global::FrameHeader {
            rank: 901,
            ..head.clone()
        };
        assert!(restart_finalization(&relabeled, &committee(&then), &namespace, 0, true).is_err());
        assert!(restart_finalization(&head, &committee(&then), &namespace, 1, true).is_err());
        // A head without a certificate has no floor to offer.
        let bare = quil_types::proto::global::FrameHeader {
            public_key_signature_bls48581: None,
            ..head.clone()
        };
        assert!(
            restart_finalization(&bare, &committee(&then), &namespace, 0, true)
                .unwrap()
                .is_none()
        );
        let Err(refused) = restart_finalization(&bare, &committee(&then), &namespace, 0, false)
        else {
            panic!("accepted")
        };
        assert!(
            refused
                .to_string()
                .contains("needs a finalized certificate"),
            "{refused}"
        );
    }

    #[tokio::test]
    async fn a_host_that_returns_unasked_is_dead() {
        use std::sync::atomic::AtomicBool;
        let (exit_tx, exit_rx) = std::sync::mpsc::channel::<()>();
        let shutdown = Arc::new(AtomicBool::new(false));
        let handle = AppConsensusCwHandle {
            _stop_on_drop: StopOnDrop(shutdown.clone()),
            inbound: std::array::from_fn(|_| tokio::sync::mpsc::unbounded_channel().0),
            ingest_block: Arc::new(|_: Vec<u8>, _: &[u8], _| {}),
            shutdown,
            adopted_genesis: None,
            finalized: Default::default(),
            thread: std::thread::spawn(move || {
                let _ = exit_rx.recv();
            }),
            outbound_task: tokio::spawn(std::future::pending()),
        };
        assert!(!handle.is_dead());
        exit_tx.send(()).unwrap();
        while !handle.thread.is_finished() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(handle.is_dead());
        handle.shutdown_and_join().await.unwrap();
    }

    fn closing_test_certificate() -> (Session, Seal, Vec<u8>) {
        use quil_types::crypto::Signer;
        let signer = quil_crypto::FalconSigner::generate();
        let session = Session {
            chain_id: [1; 32],
            filter: vec![1; 32],
            generation: 1,
            genesis: [2; 32],
            base_frame: 0,
            authorization: [3; 32],
            members: vec![signer.public_key().to_vec()],
        };
        let seal = Seal {
            request: [4; 32],
            session: session.id().unwrap(),
            view: 9,
            checkpoint: quil_cw_consensus::handoff::Checkpoint {
                frame: 0,
                view: 0,
                digest: session.genesis,
                state_roots: [[5; 32]; 4],
                history_root: [6; 32],
            },
        };
        let certificate = crate::test_support::certify_seal(&session, &[signer], &seal);
        (session, seal, certificate)
    }

    #[test]
    fn closing_certificate_survives_restart_before_or_after_queue_acceptance() {
        let (session, seal, certificate) = closing_test_certificate();
        let digest = digest_from_identity(seal.digest());
        for (durable, accepted) in [(false, true), (true, false), (true, true)] {
            let directory = test_directory("closing-certificate-replay");
            std::fs::create_dir_all(&directory).unwrap();
            let record = Arc::new(crate::closing_certificate::ClosingCertificate::new(
                directory.join("certificate"),
                session.clone(),
            ));
            let host = |store: BlockStore, seen: Arc<Mutex<Vec<(Vec<u8>, Vec<u8>)>>>, accepted| {
                let mut finalizer = AppSeamFinalizer::new(
                    Arc::new(|_| panic!("seal cannot become data")),
                    Arc::new(|_, _, _, _| panic!("seal cannot become data")),
                    store,
                    session.filter.clone(),
                )
                .with_sealed_sink(Arc::new(move |bytes, cert, _| {
                    seen.lock().unwrap().push((bytes, cert));
                    accepted
                }));
                if durable {
                    finalizer = finalizer.with_closing_certificate(record.clone());
                }
                finalizer
            };
            let store = BlockStore::new();
            store.seal(digest, seal.encode());
            let first = host(store, Default::default(), accepted);
            first.on_finalized(seal.view, digest, None, Some(certificate.clone()), true);
            assert_eq!(first.pending.lock().unwrap().is_empty(), accepted);
            drop(first);
            let seen = Arc::new(Mutex::new(Vec::new()));
            let restarted = host(BlockStore::new(), seen.clone(), true);
            assert_eq!(restarted.replay_closing_certificate().unwrap(), durable);
            assert_eq!(
                seen.lock().unwrap().as_slice(),
                if durable {
                    vec![(seal.encode(), certificate.clone())]
                } else {
                    vec![]
                }
                .as_slice()
            );
            assert!(restarted.pending.lock().unwrap().is_empty());
            std::fs::remove_dir_all(directory).unwrap();
        }
    }

    #[test]
    fn closing_certificate_replay_requires_the_original_session_and_valid_finalization() {
        let (session, seal, certificate) = closing_test_certificate();
        let directory = test_directory("closing-certificate-auth");
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("certificate");
        let record =
            crate::closing_certificate::ClosingCertificate::new(path.clone(), session.clone());
        assert!(
            record.persist(&seal.encode(), &[]).is_err(),
            "notarization/body alone is insufficient"
        );
        assert!(record.load().unwrap().is_none());
        record.persist(&seal.encode(), &certificate).unwrap();
        let mut wrong = session;
        wrong.generation += 1;
        assert!(
            crate::closing_certificate::ClosingCertificate::new(path.clone(), wrong)
                .load()
                .is_err()
        );
        let mut bytes = std::fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(
            record.load().is_err(),
            "corrupted finalization must not be replayed"
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn closing_certificate_io_failure_retains_pending_delivery_until_durable() {
        let (session, seal, certificate) = closing_test_certificate();
        let directory = test_directory("closing-certificate-io");
        std::fs::create_dir_all(&directory).unwrap();
        let blocked = directory.join("blocked");
        std::fs::write(&blocked, b"preserve").unwrap();
        let record = Arc::new(crate::closing_certificate::ClosingCertificate::new(
            blocked.join("certificate"),
            session.clone(),
        ));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let captured = seen.clone();
        let store = BlockStore::new();
        let digest = digest_from_identity(seal.digest());
        store.seal(digest, seal.encode());
        let finalizer = AppSeamFinalizer::new(
            Arc::new(|_| unreachable!()),
            Arc::new(|_, _, _, _| unreachable!()),
            store,
            session.filter,
        )
        .with_closing_certificate(record.clone())
        .with_sealed_sink(Arc::new(move |bytes, cert, _| {
            captured.lock().unwrap().push((bytes, cert));
            true
        }));
        finalizer.on_finalized(seal.view, digest, None, Some(certificate.clone()), true);
        assert!(seen.lock().unwrap().is_empty());
        assert!(finalizer.pending.lock().unwrap().contains_key(&digest));
        assert_eq!(std::fs::read(&blocked).unwrap(), b"preserve");
        std::fs::remove_file(&blocked).unwrap();
        finalizer.retry_pending();
        assert_eq!(*seen.lock().unwrap(), vec![(seal.encode(), certificate)]);
        assert!(record.load().unwrap().is_some());
        assert!(finalizer.pending.lock().unwrap().is_empty());
        std::fs::remove_dir_all(directory).unwrap();
    }

    fn finalized_test_frame(number: u64) -> AppShardFrame {
        AppShardFrame {
            header: Some(quil_types::proto::global::FrameHeader {
                address: vec![1; 32],
                frame_number: number,
                output: vec![number as u8; 32],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// Frames `from..=to` of one shard, each linked to the one before it.
    fn linked_frames(from: u64, to: u64) -> Vec<AppShardFrame> {
        let mut frames: Vec<AppShardFrame> = Vec::new();
        for number in from..=to {
            let mut frame = finalized_test_frame(number);
            let header = frame.header.as_mut().unwrap();
            header.rank = number + 10;
            if let Some(parent) = frames.last() {
                header.parent_selector = quil_crypto::poseidon::hash_bytes_to_32(
                    &parent.header.as_ref().unwrap().output,
                )
                .unwrap()
                .to_vec();
            }
            frames.push(frame);
        }
        frames
    }

    type Delivered = Arc<Mutex<Vec<(u64, Vec<u8>, Vec<u64>)>>>;

    fn implied_host(
        records: &std::path::Path,
        cursor: u64,
        delivered: Delivered,
    ) -> (BlockStore, AppSeamFinalizer) {
        gap_host(
            records,
            Arc::new(std::sync::atomic::AtomicU64::new(cursor)),
            delivered,
        )
    }

    /// [`implied_host`] with a materialized cursor the test moves, as archive
    /// replay does.
    fn gap_host(
        records: &std::path::Path,
        cursor: Arc<std::sync::atomic::AtomicU64>,
        delivered: Delivered,
    ) -> (BlockStore, AppSeamFinalizer) {
        let store = BlockStore::new();
        let finalizer = AppSeamFinalizer::new(
            Arc::new(|_| {}),
            Arc::new(
                move |frame: AppShardFrame, cert, _, implied: Vec<(AppShardFrame, bool)>| {
                    delivered.lock().unwrap().push((
                        frame.header.unwrap().frame_number,
                        cert,
                        implied
                            .into_iter()
                            .map(|(ancestor, _)| ancestor.header.unwrap().frame_number)
                            .collect(),
                    ));
                    true
                },
            ),
            store.clone(),
            vec![1; 32],
        )
        .with_finalized_records(
            Arc::new(FinalizedRecords::open(records.to_path_buf()).unwrap()),
            cursor,
        );
        (store, finalizer)
    }

    /// A member built on a notarized parent before it finalized; the child's
    /// finalization makes the parent final, and GLOBAL halts if no member ever
    /// delivers it.
    #[test]
    fn a_finalized_frame_delivers_the_notarized_parent_it_makes_final() {
        let directory = test_directory("implied-parent");
        let frames = linked_frames(1, 3);
        let delivered: Delivered = Default::default();
        let (store, finalizer) = implied_host(&directory, 1, delivered.clone());
        for frame in &frames[1..] {
            store.seal(app_frame_digest(frame).unwrap(), encode_app_frame(frame));
        }
        finalizer.on_finalized(
            13,
            app_frame_digest(&frames[2]).unwrap(),
            None,
            Some(vec![3]),
            true,
        );
        assert_eq!(*delivered.lock().unwrap(), vec![(3, vec![3], vec![2])]);

        // After a restart that kept only the records, the chain is delivered
        // once more, from the certified descendant; the ancestor alone never is.
        let again: Delivered = Default::default();
        let (_, restarted) = implied_host(&directory, 1, again.clone());
        assert_eq!(restarted.replay_finalized_records().unwrap(), 1);
        assert_eq!(*again.lock().unwrap(), vec![(3, vec![3], vec![2])]);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// What the warning of slow body checks says.
    const SLOW: &str = "the checks of an app shard's certified bodies took long";

    /// The checks of a finalized body and of the parent it makes final count
    /// together, as do those of a notarized one; each report says it once.
    #[test]
    fn slow_checks_of_certified_app_bodies_are_warned_of_once() {
        let directory = test_directory("slow-body-checks");
        let frames = linked_frames(1, 4);
        let delivered: Delivered = Default::default();
        let (store, mut finalizer) = implied_host(&directory, 1, delivered.clone());
        assert_eq!(finalizer.slow_checks, std::time::Duration::from_secs(1));
        finalizer.slow_checks = std::time::Duration::ZERO;
        let bodies: Vec<_> = frames.iter().map(encode_app_frame).collect();
        for (frame, body) in frames.iter().zip(&bodies).skip(1) {
            store.seal(app_frame_digest(frame).unwrap(), body.clone());
        }
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _installed = logs.install();
        for (view, at) in [(13, 2), (14, 3)] {
            let digest = app_frame_digest(&frames[at]).unwrap();
            finalizer.on_notarized(view, digest, Some(bodies[at].clone()));
            finalizer.on_finalized(view, digest, None, Some(vec![3]), true);
        }
        assert_eq!(
            delivered.lock().unwrap().len(),
            2,
            "premise: both delivered"
        );
        let of_both = bodies[1].len() + bodies[2].len();
        for (caller, count, bytes) in [
            ("notarization report", 1, bodies[2].len()),
            ("finalization report", 2, of_both),
        ] {
            let lines = logs.lines_with(&format!("caller=\"{caller}\""));
            assert_eq!(
                lines.len(),
                1,
                "APP-BODY-CHECKS-UNTIMED: {caller}: {lines:?}"
            );
            assert!(!lines[0].contains("no_frame="), "{lines:?}");
            let (bodies, bytes) = (format!("bodies={count} "), format!("bytes={bytes} "));
            for field in ["WARN", SLOW, "view=13 ", " frame=3 ", &bodies, &bytes] {
                assert!(lines[0].contains(field), "no {field}: {lines:?}");
            }
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A held body that is not the certified one is warned of with no frame;
    /// checks within the limit say nothing.
    #[test]
    fn checks_that_no_app_body_passed_name_no_frame_and_quick_ones_say_nothing() {
        let directory = test_directory("slow-refused-body-checks");
        let frames = linked_frames(1, 3);
        let (store, mut finalizer) = implied_host(&directory, 1, Default::default());
        // A loaded machine may take longer than a second.
        finalizer.slow_checks = std::time::Duration::from_secs(3600);
        let digest = app_frame_digest(&frames[2]).unwrap();
        store.put(digest, encode_app_frame(&frames[1]));
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _installed = logs.install();
        finalizer.on_finalized(13, digest, None, Some(vec![3]), false);
        let lines = logs.lines_with(SLOW);
        assert!(lines.is_empty(), "QUICK-APP-CHECKS-WARNED: {lines:?}");
        finalizer.slow_checks = std::time::Duration::ZERO;
        finalizer.retry_pending();
        let lines = logs.lines_with(SLOW);
        assert!(
            matches!(&lines[..], [line] if line.contains("bodies=1 ") && !line.contains(" frame=")),
            "REFUSED-APP-BODY-UNSAID: {lines:?}"
        );
        // The timer ran them, not the voter.
        for field in [
            "caller=\"retry timer\"",
            "waited=\"the sending of this shard's consensus messages\"",
            "no_frame=\"no body held is the finalized one\"",
        ] {
            assert!(lines[0].contains(field), "TIMER-CHECKS-MISTOLD: {lines:?}");
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A notarized seal is no frame: the line says that, not that the body is
    /// a wrong one.
    #[test]
    fn slow_checks_of_a_notarized_seal_say_that_it_is_one() {
        let directory = test_directory("slow-seal-checks");
        let (_, mut finalizer) = implied_host(&directory, 1, Default::default());
        finalizer.slow_checks = std::time::Duration::ZERO;
        let (_, seal, _) = closing_test_certificate();
        let digest = digest_from_identity(seal.digest());
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _installed = logs.install();
        finalizer.on_notarized(13, digest, Some(seal.encode()));
        let lines = logs.lines_with(SLOW);
        let told = "no_frame=\"the notarized body is the session's closing seal\"";
        assert!(
            matches!(&lines[..], [line] if line.contains(told) && !line.contains(" frame=")),
            "NOTARIZED-SEAL-MISTOLD: {lines:?}"
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// An ancestor's record that fails is not reported as written because its
    /// descendant's was.
    #[test]
    fn a_failed_ancestor_record_is_not_ended_by_its_descendants() {
        let directory = test_directory("implied-record-fails");
        let frames = linked_frames(1, 3);
        let delivered: Delivered = Default::default();
        let (store, finalizer) = implied_host(&directory, 1, delivered.clone());
        for frame in &frames[1..] {
            store.seal(app_frame_digest(frame).unwrap(), encode_app_frame(frame));
        }
        // A directory in the record's place refuses the write.
        let records = FinalizedRecords::open(directory.clone()).unwrap();
        std::fs::create_dir(records.implied_path(2)).unwrap();
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _installed = logs.install();
        finalizer.on_finalized(
            13,
            app_frame_digest(&frames[2]).unwrap(),
            None,
            Some(vec![3]),
            true,
        );
        assert_eq!(*delivered.lock().unwrap(), vec![(3, vec![3], vec![2])]);
        assert!(records.path(3).is_file(), "the certified record is written");
        let lines = logs.lines_with(FINALIZED_RECORD);
        assert_eq!(lines.len(), 1, "FALSE-END record: {lines:?}");
        assert!(lines[0].contains("failed; retrying"), "{lines:?}");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A seal built on a notarized checkpoint makes that frame (and a notarized
    /// frame under it) final with no certificate of its own. They reach the
    /// engine with the seal, and again after a restart that kept only the
    /// records; one already delivered, or a broken chain, is not handed over.
    #[test]
    fn a_finalized_seal_delivers_the_notarized_checkpoint_it_makes_final() {
        use quil_types::crypto::Signer;
        let signer = quil_crypto::FalconSigner::generate();
        let session = Session {
            chain_id: [1; 32],
            filter: vec![1; 32],
            generation: 1,
            genesis: [2; 32],
            base_frame: 0,
            authorization: [3; 32],
            members: vec![signer.public_key().to_vec()],
        };
        let frames = linked_frames(1, 3);
        let checkpoint = &frames[2];
        let seal = Seal {
            request: [4; 32],
            session: session.id().unwrap(),
            view: 20,
            checkpoint: quil_cw_consensus::handoff::Checkpoint {
                frame: 3,
                view: checkpoint.header.as_ref().unwrap().rank,
                digest: app_frame_digest(checkpoint).unwrap().0,
                state_roots: [[5; 32]; 4],
                history_root: [6; 32],
            },
        };
        let certificate = crate::test_support::certify_seal(&session, &[signer], &seal);
        let digest = digest_from_identity(seal.digest());
        type Sealed = Arc<Mutex<Vec<Vec<u64>>>>;
        let host = |directory: &std::path::Path, cursor: u64, sealed: Sealed| {
            let store = BlockStore::new();
            let finalizer = AppSeamFinalizer::new(
                Arc::new(|_| {}),
                Arc::new(|_, _, _, _| panic!("no data frame finalized")),
                store.clone(),
                vec![1; 32],
            )
            .with_finalized_records(
                Arc::new(FinalizedRecords::open(directory.join("records")).unwrap()),
                Arc::new(std::sync::atomic::AtomicU64::new(cursor)),
            )
            .with_closing_certificate(Arc::new(
                crate::closing_certificate::ClosingCertificate::new(
                    directory.join("certificate"),
                    session.clone(),
                ),
            ))
            .with_sealed_sink(Arc::new(
                move |_, _, implied: Vec<(AppShardFrame, bool)>| {
                    sealed.lock().unwrap().push(
                        implied
                            .into_iter()
                            .map(|(frame, _)| frame.header.unwrap().frame_number)
                            .collect(),
                    );
                    true
                },
            ));
            (store, finalizer)
        };
        let deliver = |directory: &std::path::Path, cursor: u64, bodies: &[&AppShardFrame]| {
            std::fs::create_dir_all(directory).unwrap();
            let sealed: Sealed = Default::default();
            let (store, finalizer) = host(directory, cursor, sealed.clone());
            for frame in bodies {
                store.seal(app_frame_digest(frame).unwrap(), encode_app_frame(frame));
            }
            store.seal(digest, seal.encode());
            finalizer.on_finalized(seal.view, digest, None, Some(certificate.clone()), true);
            assert!(finalizer.pending.lock().unwrap().is_empty());
            let delivered = sealed.lock().unwrap().clone();
            delivered
        };

        let directory = test_directory("seal-implied");
        assert_eq!(
            deliver(&directory, 1, &[&frames[1], &frames[2]]),
            vec![vec![2, 3]]
        );
        let again: Sealed = Default::default();
        let (_, restarted) = host(&directory, 1, again.clone());
        assert_eq!(
            restarted.replay_finalized_records().unwrap(),
            0,
            "implied frames are bodies only"
        );
        assert!(restarted.replay_closing_certificate().unwrap());
        assert_eq!(*again.lock().unwrap(), vec![vec![2, 3]]);
        std::fs::remove_dir_all(&directory).unwrap();

        let directory = test_directory("seal-implied-delivered");
        assert_eq!(
            deliver(&directory, 3, &[&frames[1], &frames[2]]),
            vec![Vec::<u64>::new()]
        );
        std::fs::remove_dir_all(&directory).unwrap();
        let directory = test_directory("seal-implied-broken");
        assert_eq!(
            deliver(&directory, 1, &[&frames[2]]),
            vec![Vec::<u64>::new()],
            "frame 2's body is missing"
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_parent_that_does_not_link_is_not_delivered() {
        let directory = test_directory("implied-unlinked");
        for corrupt in [0, 1, 2] {
            let mut frames = linked_frames(1, 3);
            let parent = frames[1].header.as_mut().unwrap();
            match corrupt {
                0 => parent.rank = 20,
                1 => parent.address = vec![2; 32],
                _ => frames[2].header.as_mut().unwrap().parent_selector = vec![9; 32],
            }
            let delivered: Delivered = Default::default();
            let (store, finalizer) =
                implied_host(&directory.join(corrupt.to_string()), 1, delivered.clone());
            for frame in &frames[1..] {
                store.seal(app_frame_digest(frame).unwrap(), encode_app_frame(frame));
            }
            finalizer.on_finalized(
                13,
                app_frame_digest(&frames[2]).unwrap(),
                None,
                Some(vec![3]),
                true,
            );
            assert_eq!(
                *delivered.lock().unwrap(),
                vec![(3, vec![3], vec![])],
                "case {corrupt}"
            );
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn finalization_waits_for_body_and_coalesces_pending_reports() {
        let store = BlockStore::new();
        let delivered = Arc::new(Mutex::new(Vec::new()));
        let out = delivered.clone();
        let finalizer = AppSeamFinalizer::new(
            Arc::new(|_| {}),
            Arc::new(move |frame, cert, verified, _implied| {
                out.lock().unwrap().push((frame, cert, verified));
                true
            }),
            store.clone(),
            vec![1; 32],
        );
        let frame = finalized_test_frame(1);
        let digest = app_frame_digest(&frame).unwrap();
        for _ in 0..2 {
            finalizer.on_finalized(1, digest, None, Some(vec![7]), false);
        }
        assert_eq!(finalizer.pending.lock().unwrap().len(), 1);
        assert!(delivered.lock().unwrap().is_empty());
        store.put(digest, encode_app_frame(&frame));
        finalizer.retry_pending();
        finalizer.retry_pending();
        assert_eq!(*delivered.lock().unwrap(), vec![(frame, vec![7], false)]);
        assert!(finalizer.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn finalizations_retry_backpressure_in_view_order_and_preserve_verification() {
        let store = BlockStore::new();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        tx.try_send((finalized_test_frame(0), vec![], false))
            .unwrap();
        let finalizer = AppSeamFinalizer::new(
            Arc::new(|_| {}),
            Arc::new(move |frame, cert, verified, _implied| {
                tx.try_send((frame, cert, verified)).is_ok()
            }),
            store.clone(),
            vec![1; 32],
        );
        let first = finalized_test_frame(1);
        let second = finalized_test_frame(2);
        let first_id = app_frame_digest(&first).unwrap();
        let second_id = app_frame_digest(&second).unwrap();
        finalizer.on_finalized(10, first_id, None, Some(vec![10]), false);
        store.seal(second_id, encode_app_frame(&second));
        finalizer.on_finalized(
            20,
            second_id,
            Some(encode_app_frame(&second)),
            Some(vec![20]),
            true,
        );
        store.put(first_id, encode_app_frame(&first));
        finalizer.retry_pending();
        assert_eq!(
            finalizer.pending.lock().unwrap().len(),
            2,
            "full queue retains both"
        );
        rx.try_recv().unwrap(); // clear the occupied slot
        finalizer.retry_pending();
        assert_eq!(rx.try_recv().unwrap(), (first, vec![10], false));
        assert_eq!(finalizer.pending.lock().unwrap().len(), 1);
        finalizer.retry_pending();
        assert_eq!(rx.try_recv().unwrap(), (second, vec![20], true));
        assert!(finalizer.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn sealed_bodies_survive_a_restart_and_reject_anything_but_their_own_contents() {
        let directory = std::env::temp_dir().join(format!(
            "quil-sealed-bodies-{}-{:?}",
            std::process::id(),
            std::time::Instant::now()
        ));
        let bodies = SealedBodies::open(directory.clone()).unwrap();
        let frames: Vec<_> = (5..8).map(finalized_test_frame).collect();
        for frame in &frames {
            bodies
                .persist(&app_frame_digest(frame).unwrap(), &encode_app_frame(frame))
                .unwrap();
        }
        // A stray file and a body stored under another body's name are dropped.
        std::fs::write(directory.join("not-a-body"), b"junk").unwrap();
        std::fs::write(
            directory.join(hex::encode([7u8; 32])),
            encode_app_frame(&frames[0]),
        )
        .unwrap();
        let reopened = SealedBodies::open(directory.clone()).unwrap();
        let mut restored = reopened.load().unwrap();
        restored.sort_by_key(|(_, bytes)| {
            decode_app_frame(bytes)
                .unwrap()
                .header
                .unwrap()
                .frame_number
        });
        assert_eq!(
            restored,
            frames
                .iter()
                .map(|f| (app_frame_digest(f).unwrap(), encode_app_frame(f)))
                .collect::<Vec<_>>()
        );
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 3);
        // Delivering frame 6 makes it and everything below it unnecessary.
        reopened.prune_through(6);
        let left = reopened.load().unwrap();
        assert_eq!(
            left,
            vec![(
                app_frame_digest(&frames[2]).unwrap(),
                encode_app_frame(&frames[2])
            )]
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A seal shares the sealed bodies and the notarized path with data
    /// frames; reading one there is no refused frame, so it neither counts
    /// nor takes the refusal line a peer's oversized frame needs.
    #[test]
    fn a_held_seal_is_no_refused_frame() {
        use quil_cw_consensus::handoff::Checkpoint;
        let seal = Seal {
            request: [1; 32],
            session: [2; 32],
            view: 9,
            checkpoint: Checkpoint {
                frame: 6,
                view: 7,
                digest: [3; 32],
                state_roots: [[4; 32]; 4],
                history_root: [5; 32],
            },
        };
        let directory = sealed_bodies_test_dir("held-seal");
        let bodies = SealedBodies::open(directory.clone()).unwrap();
        let seal_digest = digest_from_identity(seal.digest());
        bodies.persist(&seal_digest, &seal.encode()).unwrap();
        let frame = finalized_test_frame(5);
        bodies
            .persist(
                &app_frame_digest(&frame).unwrap(),
                &encode_app_frame(&frame),
            )
            .unwrap();
        let notarized = Arc::new(Mutex::new(0usize));
        let finalizer = AppSeamFinalizer::new(
            Arc::new({
                let notarized = notarized.clone();
                move |_| *notarized.lock().unwrap() += 1
            }),
            Arc::new(|_, _, _, _| true),
            BlockStore::new(),
            vec![1; 32],
        );
        let before = crate::frame_bound::refused_here();
        bodies.prune_through(6);
        finalizer.on_notarized(9, seal_digest, Some(seal.encode()));
        assert_eq!(
            crate::frame_bound::refused_here(),
            before,
            "a seal is no refused frame"
        );
        assert_eq!(*notarized.lock().unwrap(), 0, "a seal is no data frame");
        assert_eq!(
            bodies.load().unwrap(),
            vec![(seal_digest, seal.encode())],
            "the data frame is pruned, the seal is kept"
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    fn sealed_bodies_test_dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "quil-sealed-{tag}-{}-{:?}",
            std::process::id(),
            std::time::Instant::now()
        ))
    }

    fn sealed_bodies_test_pairs(count: u64) -> Vec<(Digest, Vec<u8>)> {
        (1..=count)
            .map(|n| {
                let frame = finalized_test_frame(n);
                (app_frame_digest(&frame).unwrap(), encode_app_frame(&frame))
            })
            .collect()
    }

    /// The proposer and the verifier persist one body: neither may fail
    /// because the other renamed the staging file first (a live node logged
    /// "No such file or directory" and abstained from the view).
    #[test]
    fn two_persists_of_one_sealed_body_both_succeed() {
        let directory = sealed_bodies_test_dir("twice");
        let bodies = Arc::new(SealedBodies::open(directory.clone()).unwrap());
        let pairs = Arc::new(sealed_bodies_test_pairs(400));
        let start = Arc::new(std::sync::Barrier::new(2));
        let writers: Vec<_> = (0..2)
            .map(|_| {
                let (bodies, pairs, start) = (bodies.clone(), pairs.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    pairs
                        .iter()
                        .filter_map(|(digest, bytes)| bodies.persist(digest, bytes).err())
                        .map(|error| error.to_string())
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let errors: Vec<String> = writers
            .into_iter()
            .flat_map(|writer| writer.join().unwrap())
            .collect();
        assert!(
            errors.is_empty(),
            "a persist of an already-persisting body failed {} times, first: {:?}",
            errors.len(),
            errors.first()
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// The finalizer prunes while the automaton persists the next body: a
    /// prune must not take the file a persist is still staging.
    #[test]
    fn a_prune_does_not_take_a_body_being_staged() {
        let directory = sealed_bodies_test_dir("prune");
        let bodies = Arc::new(SealedBodies::open(directory.clone()).unwrap());
        let pairs = sealed_bodies_test_pairs(400);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let pruner = {
            let (bodies, stop) = (bodies.clone(), stop.clone());
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    bodies.prune_through(u64::MAX);
                }
            })
        };
        let errors: Vec<String> = pairs
            .iter()
            .filter_map(|(digest, bytes)| bodies.persist(digest, bytes).err())
            .map(|error| error.to_string())
            .collect();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        pruner.join().unwrap();
        assert!(
            errors.is_empty(),
            "a prune took a body mid-persist {} times, first: {:?}",
            errors.len(),
            errors.first()
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A staging file a crash left is not a body: a reopen removes it.
    #[test]
    fn a_crash_left_staging_file_is_removed_on_load() {
        let directory = sealed_bodies_test_dir("crash");
        let bodies = SealedBodies::open(directory.clone()).unwrap();
        let pairs = sealed_bodies_test_pairs(2);
        bodies.persist(&pairs[0].0, &pairs[0].1).unwrap();
        let name = hex::encode(digest_to_identity(&pairs[1].0));
        std::fs::write(
            directory.join(format!("{name}.1.2{STAGED_SUFFIX}")),
            &pairs[1].1,
        )
        .unwrap();
        assert_eq!(bodies.load().unwrap().len(), 1);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    fn test_directory(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "quil-{name}-{}-{:?}",
            std::process::id(),
            std::time::Instant::now()
        ))
    }

    #[test]
    fn finalized_records_survive_a_restart_and_drop_malformed_ones() {
        let directory = test_directory("finalized-records");
        let records = FinalizedRecords::open(directory.clone()).unwrap();
        for number in 5..8 {
            let bytes = encode_app_frame(&finalized_test_frame(number));
            records
                .persist(number, &[number as u8; 3], number % 2 == 0, &bytes)
                .unwrap();
        }
        // The latest delivery of a frame number wins.
        records
            .persist(
                6,
                &[0xee],
                false,
                &encode_app_frame(&finalized_test_frame(6)),
            )
            .unwrap();
        records
            .persist(
                6,
                &[6; 3],
                true,
                &encode_app_frame(&finalized_test_frame(6)),
            )
            .unwrap();
        // A stray file, a record under another frame's number and a truncated
        // record are dropped.
        std::fs::write(directory.join("not-a-record"), b"junk").unwrap();
        std::fs::copy(records.path(5), records.path(9)).unwrap();
        std::fs::write(records.path(10), [0, 0, 0, 9, 1]).unwrap();
        let reopened = FinalizedRecords::open(directory.clone()).unwrap();
        let loaded = reopened.load_above(5).unwrap();
        assert_eq!(
            loaded,
            (6..8)
                .map(|number| (
                    number,
                    encode_app_frame(&finalized_test_frame(number)),
                    Some(vec![number as u8; 3]),
                    number % 2 == 0,
                ))
                .collect::<Vec<_>>()
        );
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 3);
        reopened.prune_through(6);
        assert_eq!(
            reopened
                .load_above(0)
                .unwrap()
                .iter()
                .map(|r| r.0)
                .collect::<Vec<_>>(),
            vec![7]
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A member at a fence that never applied the frame after it kept the
    /// fenced session's finalized records past the fence, and replayed them
    /// into its successor at every start (devnet r6, 2026-11-11). They go:
    /// each that extends the fenced frame or a dropped one, or whose
    /// certificate claims another generation. The successor's own stay.
    #[test]
    fn a_fenced_sessions_records_past_the_fence_go_and_the_successors_stay() {
        use quil_cw_consensus::_codec::Encode as _;
        use quil_cw_consensus::_consensus::{
            simplex::types::Proposal,
            types::{Epoch, Round, View},
        };
        let certificate = |generation: u64| {
            Proposal::new(
                Round::new(Epoch::new(generation), View::new(5)),
                View::new(0),
                quil_cw_consensus::_crypto::sha256::Digest([0; 32]),
            )
            .encode()
            .to_vec()
        };
        let directory = test_directory("unapplied-records");
        let records = FinalizedRecords::open(directory.clone()).unwrap();
        let fenced = finalized_test_frame(10);
        let digest = |frame: &AppShardFrame| {
            quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref().unwrap().output).unwrap()
        };
        let extending = |number: u64, parent: &AppShardFrame| {
            let mut frame = finalized_test_frame(number);
            frame.header.as_mut().unwrap().parent_selector = digest(parent).to_vec();
            frame
        };
        // The fenced session's past it: the refused frame 11, which extends
        // the fenced frame whatever generation its certificate claims; a
        // frame 12 certified for generation 1, linked to none held; and an
        // implied frame 13 extending that one.
        let refused = extending(11, &fenced);
        let mut stray = finalized_test_frame(12);
        stray.header.as_mut().unwrap().parent_selector = vec![0x77; 32];
        let implied = extending(13, &stray);
        records
            .persist(11, &certificate(2), false, &encode_app_frame(&refused))
            .unwrap();
        records
            .persist(12, &certificate(1), false, &encode_app_frame(&stray))
            .unwrap();
        records
            .persist_implied(13, false, &encode_app_frame(&implied))
            .unwrap();
        // The successor's own, generation 2: its first frame names its
        // genesis, the next extends that one. A record below the fence stays.
        let mut first = finalized_test_frame(11);
        first.header.as_mut().unwrap().output = vec![0xa1; 32];
        first.header.as_mut().unwrap().parent_selector = vec![0x9e; 32];
        let own_next = extending(12, &first);
        records
            .persist(11, &certificate(2), false, &encode_app_frame(&first))
            .unwrap();
        records
            .persist(12, &certificate(2), false, &encode_app_frame(&own_next))
            .unwrap();
        let below = encode_app_frame(&finalized_test_frame(9));
        records.persist(9, &certificate(1), true, &below).unwrap();
        assert_eq!(records.load_above(10).unwrap().len(), 5, "SETUP");

        let dropped = records
            .discard_unapplied_above(10, &[digest(&fenced)], 2)
            .unwrap();
        let left: Vec<(u64, Vec<u8>)> = records
            .load_above(0)
            .unwrap()
            .into_iter()
            .map(|(number, bytes, _, _)| (number, bytes))
            .collect();
        assert_eq!(
            left,
            vec![
                (9, encode_app_frame(&finalized_test_frame(9))),
                (11, encode_app_frame(&first)),
                (12, encode_app_frame(&own_next)),
            ],
            "REPLAY: the fenced session's records past the fence stayed, or the successor's went"
        );
        assert_eq!(dropped, 3);
        assert_eq!(
            records
                .discard_unapplied_above(10, &[digest(&fenced)], 2)
                .unwrap(),
            0,
            "once"
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A body a member delivered under a certified digest this node did not
    /// verify can claim any frame number. Its record must not replace the
    /// honest record of that number the engine has not materialized yet, or
    /// that frame is lost to the replay after a restart; both are kept and
    /// replayed, and a verified record still replaces its number's.
    #[test]
    fn a_forged_frame_number_does_not_replace_an_honest_record() {
        let directory = test_directory("forged-frame-number");
        let records = FinalizedRecords::open(directory.clone()).unwrap();
        let honest = encode_app_frame(&finalized_test_frame(6));
        let mut forged = finalized_test_frame(6);
        forged.header.as_mut().unwrap().output = vec![0xf0; 32];
        let forged = encode_app_frame(&forged);
        let implied = encode_app_frame(&finalized_test_frame(4));
        let mut forged_implied = finalized_test_frame(4);
        forged_implied.header.as_mut().unwrap().output = vec![0xf0; 32];
        let forged_implied = encode_app_frame(&forged_implied);
        records.persist(6, &[6; 3], false, &honest).unwrap();
        records.persist(6, &[9; 3], false, &forged).unwrap();
        records.persist_implied(4, false, &implied).unwrap();
        records.persist_implied(4, false, &forged_implied).unwrap();
        let loaded = FinalizedRecords::open(directory.clone())
            .unwrap()
            .load_above(0)
            .unwrap();
        assert!(
            loaded.contains(&(6, honest.clone(), Some(vec![6; 3]), false)),
            "VULNERABLE: a forged body claiming frame 6 replaced its honest record"
        );
        assert!(
            loaded.contains(&(4, implied.clone(), None, false)),
            "VULNERABLE: a forged body claiming implied frame 4 replaced its honest record"
        );
        assert!(loaded.contains(&(6, forged.clone(), Some(vec![9; 3]), false)));
        assert_eq!(loaded.len(), 4);
        records.persist(6, &[6; 3], true, &forged).unwrap();
        let loaded = records.load_above(0).unwrap();
        assert!(loaded.contains(&(6, forged.clone(), Some(vec![6; 3]), true)));
        assert!(!loaded.contains(&(6, honest.clone(), Some(vec![6; 3]), false)));
        records.prune_through(6);
        assert!(records.load_above(0).unwrap().is_empty());
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A sole-member shard's frame 2: delivery is queued, the process restarts
    /// before the engine materializes it, the next instance finalizes frame 3,
    /// and without replay GLOBAL waits on frame 2 forever.
    #[test]
    fn a_finalized_frame_the_engine_never_materialized_is_delivered_again_after_a_restart() {
        let records_dir = test_directory("finalized-replay");
        let bodies_dir = test_directory("finalized-replay-bodies");
        let materialized = Arc::new(std::sync::atomic::AtomicU64::new(1));
        let frame = |number: u64| {
            let mut frame = finalized_test_frame(number);
            frame.header.as_mut().unwrap().rank = number + 10;
            frame
        };
        let host = |delivered: Arc<Mutex<Vec<(u64, Vec<u8>, bool)>>>| {
            let store = BlockStore::new();
            let finalizer = AppSeamFinalizer::new(
                Arc::new(|_| {}),
                Arc::new(move |frame: AppShardFrame, cert, verified, _implied| {
                    delivered.lock().unwrap().push((
                        frame.header.unwrap().frame_number,
                        cert,
                        verified,
                    ));
                    true
                }),
                store.clone(),
                vec![1; 32],
            )
            .with_sealed_bodies(Arc::new(SealedBodies::open(bodies_dir.clone()).unwrap()))
            .with_finalized_records(
                Arc::new(FinalizedRecords::open(records_dir.clone()).unwrap()),
                materialized.clone(),
            );
            (store, finalizer)
        };
        let finalize = |store: &BlockStore, finalizer: &AppSeamFinalizer, number: u64| {
            let frame = frame(number);
            let digest = app_frame_digest(&frame).unwrap();
            store.seal(digest, encode_app_frame(&frame));
            finalizer
                .sealed_bodies
                .as_ref()
                .unwrap()
                .persist(&digest, &encode_app_frame(&frame))
                .unwrap();
            finalizer.on_finalized(number + 10, digest, None, Some(vec![number as u8]), true);
        };

        // The first instance hands frames 2 and 3 to the engine, which never
        // materializes them.
        let first = Arc::new(Mutex::new(Vec::new()));
        let (store, finalizer) = host(first.clone());
        finalize(&store, &finalizer, 2);
        finalize(&store, &finalizer, 3);
        assert_eq!(
            *first.lock().unwrap(),
            vec![(2, vec![2], true), (3, vec![3], true)]
        );
        assert_eq!(
            SealedBodies::open(bodies_dir.clone())
                .unwrap()
                .load()
                .unwrap()
                .len(),
            2,
            "bodies are kept until materialized, not until delivered"
        );
        drop((store, finalizer));
        // Another shard's record in the directory must not hold back delivery.
        let mut foreign = frame(4);
        foreign.header.as_mut().unwrap().address = vec![2; 32];
        FinalizedRecords::open(records_dir.clone())
            .unwrap()
            .persist(4, &[9], true, &encode_app_frame(&foreign))
            .unwrap();

        // The restarted instance holds nothing in memory; its records deliver
        // both frames again, in order, with their own certificates.
        let second = Arc::new(Mutex::new(Vec::new()));
        let (store, finalizer) = host(second.clone());
        assert_eq!(finalizer.replay_finalized_records().unwrap(), 2);
        assert_eq!(
            *second.lock().unwrap(),
            vec![(2, vec![2], true), (3, vec![3], true)]
        );
        assert!(finalizer.pending.lock().unwrap().is_empty());

        // Once the engine has materialized them, the next delivery prunes them.
        materialized.store(3, std::sync::atomic::Ordering::SeqCst);
        finalize(&store, &finalizer, 5);
        let left: Vec<u64> = FinalizedRecords::open(records_dir.clone())
            .unwrap()
            .load_above(0)
            .unwrap()
            .iter()
            .map(|record| record.0)
            .collect();
        assert_eq!(left, vec![4, 5]);
        assert_eq!(
            SealedBodies::open(bodies_dir.clone())
                .unwrap()
                .load()
                .unwrap()
                .len(),
            1
        );
        for directory in [records_dir, bodies_dir] {
            std::fs::remove_dir_all(directory).unwrap();
        }
    }

    #[test]
    fn a_finalized_seal_reaches_only_a_session_host_and_never_the_data_sink() {
        use quil_cw_consensus::handoff::Checkpoint;
        let seal = Seal {
            request: [1; 32],
            session: [2; 32],
            view: 9,
            checkpoint: Checkpoint {
                frame: 4,
                view: 7,
                digest: [3; 32],
                state_roots: [[4; 32]; 4],
                history_root: [5; 32],
            },
        };
        let digest = digest_from_identity(seal.digest());
        let data = Arc::new(Mutex::new(0usize));
        let sealed = Arc::new(Mutex::new(Vec::new()));
        let build = |with_sink: bool| {
            let store = BlockStore::new();
            let data = data.clone();
            let mut finalizer = AppSeamFinalizer::new(
                Arc::new(|_| {}),
                Arc::new(move |_, _, _, _| {
                    *data.lock().unwrap() += 1;
                    true
                }),
                store.clone(),
                vec![1; 32],
            );
            if with_sink {
                let sealed = sealed.clone();
                finalizer = finalizer.with_sealed_sink(Arc::new(move |bytes, cert, _| {
                    sealed.lock().unwrap().push((bytes, cert));
                    true
                }));
            }
            (store, finalizer)
        };
        // A legacy host has nowhere to deliver the reserved encoding.
        let (store, legacy) = build(false);
        store.put(digest, seal.encode());
        legacy.on_finalized(9, digest, None, Some(vec![7]), false);
        assert!(
            legacy.pending.lock().unwrap().is_empty(),
            "dropped: it could never be delivered here"
        );
        // Bytes stored under another digest are not this seal.
        let (store, host) = build(true);
        store.put(digest_from_identity([9; 32]), seal.encode());
        host.on_finalized(9, digest_from_identity([9; 32]), None, Some(vec![7]), false);
        assert!(sealed.lock().unwrap().is_empty());
        // (A fresh host: pending finalizations deliver in view order, so the
        // undeliverable one above would rightly hold back anything after it.)
        let (store, host) = build(true);
        store.put(digest, seal.encode());
        host.on_finalized(9, digest, None, Some(vec![8]), false);
        assert_eq!(*sealed.lock().unwrap(), vec![(seal.encode(), vec![8])]);
        assert_eq!(*data.lock().unwrap(), 0);
    }

    /// A finalization reported across a restart whose block this worker never
    /// verified: its body went with the old process, and archive replay
    /// materializes the frame instead. Later finalizations, the seal included,
    /// must still reach the engine (2026-10-21: seven workers materialized
    /// every frame by archive replay until their next session started).
    #[test]
    fn a_finalization_whose_body_was_lost_across_a_restart_does_not_hold_back_later_ones() {
        use quil_cw_consensus::handoff::Checkpoint;
        use std::sync::atomic::{AtomicU64, Ordering};
        let directory = test_directory("restart-gap");
        let frames = linked_frames(5, 9);
        let digest = |number: u64| app_frame_digest(&frames[number as usize - 5]).unwrap();
        let body = |number: u64| encode_app_frame(&frames[number as usize - 5]);
        let cursor = Arc::new(AtomicU64::new(5));
        let delivered: Delivered = Default::default();
        let sealed = Arc::new(Mutex::new(Vec::new()));
        let (store, finalizer) = gap_host(&directory, cursor.clone(), delivered.clone());
        let finalizer = finalizer.with_sealed_sink({
            let sealed = sealed.clone();
            Arc::new(
                move |bytes: Vec<u8>, cert: Vec<u8>, implied: Vec<(AppShardFrame, bool)>| {
                    sealed.lock().unwrap().push((bytes, cert, implied.len()));
                    true
                },
            )
        });
        // Frame 6 finalized across the restart; only the bodies of frames 7
        // and 8 are held.
        finalizer.on_finalized(16, digest(6), None, Some(vec![6]), true);
        for number in [7, 8] {
            store.seal(digest(number), body(number));
            finalizer.on_finalized(
                number + 10,
                digest(number),
                None,
                Some(vec![number as u8]),
                true,
            );
        }
        assert!(
            delivered.lock().unwrap().is_empty(),
            "frames 7 and 8 wait for frame 6"
        );

        // Archive replay materializes all three, without the block store.
        // Frames 7 and 8 still reach the engine, which republishes them with
        // their reward proofs; frame 6 has no body to deliver.
        cursor.store(8, Ordering::SeqCst);
        finalizer.retry_pending();
        assert!(finalizer.pending.lock().unwrap().is_empty());
        assert_eq!(
            *delivered.lock().unwrap(),
            vec![(7, vec![7], vec![]), (8, vec![8], vec![])]
        );

        // A seal waits behind another lost body until replay passes it.
        let seal = Seal {
            request: [4; 32],
            session: [5; 32],
            view: 20,
            checkpoint: Checkpoint {
                frame: 9,
                view: 19,
                digest: digest(9).0,
                state_roots: [[6; 32]; 4],
                history_root: [7; 32],
            },
        };
        let seal_digest = digest_from_identity(seal.digest());
        finalizer.on_finalized(19, digest(9), None, Some(vec![9]), true);
        store.seal(seal_digest, seal.encode());
        finalizer.on_finalized(20, seal_digest, None, Some(vec![20]), true);
        assert!(
            sealed.lock().unwrap().is_empty(),
            "the seal waits for frame 9"
        );
        cursor.store(9, Ordering::SeqCst);
        finalizer.retry_pending();
        assert_eq!(*sealed.lock().unwrap(), vec![(seal.encode(), vec![20], 0)]);
        assert!(finalizer.pending.lock().unwrap().is_empty());
        assert_eq!(delivered.lock().unwrap().len(), 2);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A head dropped as materialized says so; one under the 30 s mark never
    /// logged a wait, so its end stays silent too.
    #[test]
    fn a_head_dropped_as_materialized_reports_how_it_ended() {
        use std::sync::atomic::Ordering;
        use std::time::Duration;
        let directory = test_directory("head-dropped");
        let frames = linked_frames(5, 9);
        let digest = |index: usize| app_frame_digest(&frames[index]).unwrap();
        let start = std::time::Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let cursor = Arc::new(std::sync::atomic::AtomicU64::new(5));
        let (store, finalizer) =
            gap_host(&directory.join("noted"), cursor.clone(), Default::default());
        finalizer.on_finalized(16, digest(1), None, Some(vec![6]), true);
        store.seal(digest(2), encode_app_frame(&frames[2]));
        finalizer.on_finalized(17, digest(2), None, Some(vec![7]), true);
        assert_eq!(finalizer.retry_pending_at(at(0)), None);
        assert_eq!(finalizer.retry_pending_at(at(31)), Some(HeadSignal::Noted));
        // Archive replay passes frame 6; frame 7's verified body shows it.
        cursor.store(6, Ordering::SeqCst);
        assert_eq!(
            finalizer.retry_pending_at(at(40)),
            Some(HeadSignal::Cleared("dropped"))
        );
        assert!(finalizer.pending.lock().unwrap().is_empty());

        let cursor = Arc::new(std::sync::atomic::AtomicU64::new(5));
        let (store, finalizer) = gap_host(
            &directory.join("silent"),
            cursor.clone(),
            Default::default(),
        );
        finalizer.on_finalized(16, digest(1), None, Some(vec![6]), true);
        store.seal(digest(2), encode_app_frame(&frames[2]));
        finalizer.on_finalized(17, digest(2), None, Some(vec![7]), true);
        assert_eq!(finalizer.retry_pending_at(at(0)), None);
        cursor.store(6, Ordering::SeqCst);
        assert_eq!(finalizer.retry_pending_at(at(10)), None);
        assert!(finalizer.pending.lock().unwrap().is_empty());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A body that arrives after its finalization counts as late once, with
    /// the time it waited inside this node; one no one waited for, and a
    /// later copy, do not.
    #[test]
    fn a_body_arriving_after_its_finalization_counts_late_once() {
        let directory = test_directory("late-arrival");
        let frames = linked_frames(5, 9);
        let digest = |index: usize| app_frame_digest(&frames[index]).unwrap();
        let delivery = Arc::new(crate::app_body_delivery::BodyDelivery::default());
        let cursor = Arc::new(std::sync::atomic::AtomicU64::new(5));
        let (store, finalizer) = gap_host(&directory, cursor, Default::default());
        let finalizer = Arc::new(finalizer.with_body_delivery(delivery.clone(), 2, 5));
        let held = Some(quil_cw_consensus::adapters::BODY_WAIT);

        finalizer.on_finalized(16, digest(1), None, Some(vec![6]), true);
        finalizer.retry_pending();
        for _ in 0..2 {
            finalizer.note_body_arriving(digest(1), 16, held);
            store.put(digest(1), encode_app_frame(&frames[1]));
        }
        finalizer.note_body_arriving(digest(2), 17, held);

        let late = delivery.late_within(std::time::Instant::now());
        assert_eq!(
            (late.arrived, late.timed, late.held),
            (1, 1, 1),
            "only the body a finalization waited for is late, once"
        );
        assert_eq!(delivery.bodies_in(16..=17).len(), 2);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// What the summary line counts here: each finalization once, a body that
    /// came late, one that never came and the leader of the missing ones.
    #[test]
    fn body_delivery_counts_late_and_never_delivered_bodies_and_their_leader() {
        use std::sync::atomic::Ordering;
        let directory = test_directory("delivery-counts");
        let frames = linked_frames(5, 9);
        let digest = |index: usize| app_frame_digest(&frames[index]).unwrap();
        let delivery = Arc::new(crate::app_body_delivery::BodyDelivery::default());
        let cursor = Arc::new(std::sync::atomic::AtomicU64::new(5));
        let (store, finalizer) = gap_host(&directory, cursor.clone(), Default::default());
        // Generation 2 of 5 members: view 16 is member 3's, view 17 member 4's.
        let finalizer = Arc::new(finalizer.with_body_delivery(delivery.clone(), 2, 5));
        let start = std::time::Instant::now();
        delivery.take_summary(start);

        finalizer.on_finalized(16, digest(1), None, Some(vec![6]), true);
        finalizer.on_finalized(16, digest(1), None, Some(vec![6]), true);
        finalizer.retry_pending();
        store.put(digest(1), encode_app_frame(&frames[1]));
        finalizer.retry_pending();
        assert!(finalizer.pending.lock().unwrap().is_empty());

        finalizer.on_finalized(17, digest(2), None, Some(vec![7]), true);
        store.seal(digest(3), encode_app_frame(&frames[3]));
        cursor.store(7, Ordering::SeqCst);
        finalizer.on_finalized(18, digest(3), None, Some(vec![8]), true);
        assert!(finalizer.pending.lock().unwrap().is_empty());
        assert!(finalizer.missing_bodies.lock().unwrap().is_empty());

        let summary = delivery
            .take_summary(start + std::time::Duration::from_secs(300))
            .unwrap();
        assert_eq!(summary.finalized, 3, "a repeated report counts once");
        assert_eq!(summary.body_late, 1);
        assert_eq!(summary.body_never, 1);
        assert_eq!(summary.top_leader, Some((3, 1)), "lowest of a tie");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A lost body above the materialized cursor still holds back later
    /// frames: delivering frame 7 first would skip frame 6. Once the body
    /// arrives, both go in order, each recorded before it is handed over.
    #[test]
    fn a_missing_body_above_the_cursor_still_holds_back_later_finalizations() {
        let directory = test_directory("gap-in-order");
        let frames = linked_frames(5, 7);
        let delivered: Delivered = Default::default();
        let (store, finalizer) = implied_host(&directory, 5, delivered.clone());
        finalizer.on_finalized(
            16,
            app_frame_digest(&frames[1]).unwrap(),
            None,
            Some(vec![6]),
            true,
        );
        store.seal(
            app_frame_digest(&frames[2]).unwrap(),
            encode_app_frame(&frames[2]),
        );
        finalizer.on_finalized(
            17,
            app_frame_digest(&frames[2]).unwrap(),
            None,
            Some(vec![7]),
            true,
        );
        finalizer.retry_pending();
        assert!(delivered.lock().unwrap().is_empty());
        assert_eq!(finalizer.pending.lock().unwrap().len(), 2);
        store.put(
            app_frame_digest(&frames[1]).unwrap(),
            encode_app_frame(&frames[1]),
        );
        finalizer.retry_pending();
        assert_eq!(
            *delivered.lock().unwrap(),
            vec![(6, vec![6], vec![]), (7, vec![7], vec![])]
        );
        let recorded: Vec<u64> = FinalizedRecords::open(directory.clone())
            .unwrap()
            .load_above(5)
            .unwrap()
            .iter()
            .map(|record| record.0)
            .collect();
        assert_eq!(
            recorded,
            vec![6, 7],
            "kept until the engine materializes them"
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A finalization that arrives after archive replay materialized its
    /// frame still reaches the engine: it republishes the frame with its
    /// reward proof, which archive replay never sends.
    #[test]
    fn a_finalization_the_engine_already_materialized_is_still_handed_over() {
        let directory = test_directory("already-materialized");
        let frames = linked_frames(5, 7);
        let delivered: Delivered = Default::default();
        let (store, finalizer) = implied_host(&directory, 6, delivered.clone());
        for frame in &frames[1..] {
            store.seal(app_frame_digest(frame).unwrap(), encode_app_frame(frame));
        }
        finalizer.on_finalized(
            16,
            app_frame_digest(&frames[1]).unwrap(),
            None,
            Some(vec![6]),
            true,
        );
        assert!(finalizer.pending.lock().unwrap().is_empty());
        finalizer.on_finalized(
            17,
            app_frame_digest(&frames[2]).unwrap(),
            None,
            Some(vec![7]),
            true,
        );
        assert_eq!(
            *delivered.lock().unwrap(),
            vec![(6, vec![6], vec![]), (7, vec![7], vec![])]
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A record replayed from an earlier session carries that session's view
    /// numbering; it must not drop this session's finalizations as if they
    /// were below it.
    #[test]
    fn a_record_from_an_earlier_session_does_not_drop_finalizations_of_this_one() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let directory = test_directory("cross-session-anchor");
        let mut frames = linked_frames(5, 7);
        frames[1].header.as_mut().unwrap().rank = 900;
        FinalizedRecords::open(directory.clone())
            .unwrap()
            .persist(6, &[6], true, &encode_app_frame(&frames[1]))
            .unwrap();
        let accept = Arc::new(AtomicBool::new(false));
        let delivered = Arc::new(Mutex::new(Vec::new()));
        let finalizer = {
            let (accept, out) = (accept.clone(), delivered.clone());
            AppSeamFinalizer::new(
                Arc::new(|_| {}),
                Arc::new(move |frame: AppShardFrame, _, _, _| {
                    let accepted = accept.load(Ordering::SeqCst);
                    if accepted {
                        out.lock().unwrap().push(frame.header.unwrap().frame_number);
                    }
                    accepted
                }),
                BlockStore::new(),
                vec![1; 32],
            )
            .with_finalized_records(
                Arc::new(FinalizedRecords::open(directory.clone()).unwrap()),
                Arc::new(AtomicU64::new(5)),
            )
        };
        assert_eq!(finalizer.replay_finalized_records().unwrap(), 1);
        // This session's view 16 finalized frame 7, whose body was lost.
        let later = app_frame_digest(&frames[2]).unwrap();
        finalizer.on_finalized(16, later, None, Some(vec![7]), true);
        finalizer.retry_pending();
        assert!(finalizer.pending.lock().unwrap().contains_key(&later));
        assert!(delivered.lock().unwrap().is_empty());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// After a lost body is dropped, the next frame is still recorded before
    /// it is handed to the engine.
    #[test]
    fn the_frame_after_a_dropped_entry_is_recorded_before_the_send() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let directory = test_directory("record-after-drop");
        let frames = linked_frames(5, 7);
        let cursor = Arc::new(AtomicU64::new(5));
        let recorded_at_send = Arc::new(Mutex::new(Vec::new()));
        let store = BlockStore::new();
        let finalizer = {
            let (seen, records) = (recorded_at_send.clone(), directory.clone());
            AppSeamFinalizer::new(
                Arc::new(|_| {}),
                Arc::new(move |frame: AppShardFrame, _, _, _| {
                    let held: Vec<u64> = FinalizedRecords::open(records.clone())
                        .unwrap()
                        .load_above(0)
                        .unwrap()
                        .iter()
                        .map(|record| record.0)
                        .collect();
                    seen.lock()
                        .unwrap()
                        .push((frame.header.unwrap().frame_number, held));
                    true
                }),
                store.clone(),
                vec![1; 32],
            )
            .with_finalized_records(
                Arc::new(FinalizedRecords::open(directory.clone()).unwrap()),
                cursor.clone(),
            )
        };
        finalizer.on_finalized(
            16,
            app_frame_digest(&frames[1]).unwrap(),
            None,
            Some(vec![6]),
            true,
        );
        store.seal(
            app_frame_digest(&frames[2]).unwrap(),
            encode_app_frame(&frames[2]),
        );
        finalizer.on_finalized(
            17,
            app_frame_digest(&frames[2]).unwrap(),
            None,
            Some(vec![7]),
            true,
        );
        cursor.store(6, Ordering::SeqCst);
        finalizer.retry_pending();
        assert_eq!(*recorded_at_send.lock().unwrap(), vec![(7, vec![7])]);
        assert!(finalizer.pending.lock().unwrap().is_empty());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Bytes this node did not verify cannot make a pending finalization look
    /// materialized: the digest binds only the output, so a peer can store a
    /// header with a lower frame number under it.
    #[test]
    fn unverified_bytes_do_not_drop_pending_finalizations() {
        let directory = test_directory("unverified-anchor");
        let frames = linked_frames(5, 7);
        let delivered: Delivered = Default::default();
        let (store, finalizer) = implied_host(&directory, 5, delivered.clone());
        let mut forged = frames[2].clone();
        forged.header.as_mut().unwrap().frame_number = 3;
        let forged_digest = app_frame_digest(&forged).unwrap();
        assert_eq!(forged_digest, app_frame_digest(&frames[2]).unwrap());
        finalizer.on_finalized(
            16,
            app_frame_digest(&frames[1]).unwrap(),
            None,
            Some(vec![6]),
            true,
        );
        store.put(forged_digest, encode_app_frame(&forged));
        finalizer.on_finalized(17, forged_digest, None, Some(vec![7]), true);
        finalizer.retry_pending();
        assert_eq!(finalizer.pending.lock().unwrap().len(), 2);
        assert!(delivered.lock().unwrap().is_empty());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A body under a finalized digest that this node never verified names
    /// its own frame number. Another member's, with the leader's output and
    /// a far higher number, goes to the engine (which refuses it), but must
    /// not stop the notarized ancestors of later finalizations from being
    /// delivered.
    #[test]
    fn an_unverified_frame_number_does_not_move_the_delivered_floor() {
        let directory = test_directory("forged-number");
        let frames = linked_frames(1, 4);
        let delivered: Delivered = Default::default();
        let cursor = Arc::new(std::sync::atomic::AtomicU64::new(1));
        let (store, finalizer) = gap_host(&directory, cursor.clone(), delivered.clone());
        let digest = app_frame_digest(&frames[1]).unwrap();
        let mut forged = frames[1].clone();
        forged.header.as_mut().unwrap().frame_number = 1_000_000;
        assert_eq!(app_frame_digest(&forged), Some(digest), "rig check");
        store.put(digest, encode_app_frame(&forged));
        finalizer.on_finalized(12, digest, None, Some(vec![2]), false);
        assert_eq!(
            *delivered.lock().unwrap(),
            vec![(1_000_000, vec![2], vec![])],
            "rig check"
        );
        // The engine refused it, and the shard sync materialized frame 2.
        cursor.store(2, std::sync::atomic::Ordering::SeqCst);
        for frame in &frames[2..] {
            store.seal(app_frame_digest(frame).unwrap(), encode_app_frame(frame));
        }
        finalizer.on_finalized(
            14,
            app_frame_digest(&frames[3]).unwrap(),
            None,
            Some(vec![4]),
            true,
        );
        assert_eq!(
            delivered.lock().unwrap().last(),
            Some(&(4, vec![4], vec![3])),
            "a forged frame number moved the delivered floor: frame 4's finalization \
             did not deliver the notarized frame 3 it makes final"
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A frame handed to the engine with a body this node did not verify is
    /// not handed again as the implied parent of a later finalization: its
    /// own delivery carried it, and the engine has not materialized it yet.
    #[test]
    fn a_frame_handed_unverified_is_not_handed_again_as_a_parent() {
        let directory = test_directory("handed-parent");
        let frames = linked_frames(1, 3);
        let delivered: Delivered = Default::default();
        let (store, finalizer) = implied_host(&directory, 1, delivered.clone());
        let parent = app_frame_digest(&frames[1]).unwrap();
        store.put(parent, encode_app_frame(&frames[1]));
        finalizer.on_finalized(12, parent, None, Some(vec![2]), false);
        assert_eq!(
            *delivered.lock().unwrap(),
            vec![(2, vec![2], vec![])],
            "rig check"
        );
        let child = app_frame_digest(&frames[2]).unwrap();
        store.seal(child, encode_app_frame(&frames[2]));
        finalizer.on_finalized(13, child, None, Some(vec![3]), true);
        assert_eq!(
            delivered.lock().unwrap().last(),
            Some(&(3, vec![3], vec![])),
            "the engine was handed frame 2 twice: again as the parent frame 3 makes final"
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A checkpoint frame handed to the engine with a body this node did not
    /// verify is not handed again with the seal whose finalization makes it
    /// final.
    #[test]
    fn a_checkpoint_handed_unverified_is_not_handed_again_with_its_seal() {
        use quil_types::crypto::Signer;
        let signer = quil_crypto::FalconSigner::generate();
        let session = Session {
            chain_id: [1; 32],
            filter: vec![1; 32],
            generation: 1,
            genesis: [2; 32],
            base_frame: 0,
            authorization: [3; 32],
            members: vec![signer.public_key().to_vec()],
        };
        let frames = linked_frames(1, 3);
        let checkpoint = &frames[2];
        let checkpoint_digest = app_frame_digest(checkpoint).unwrap();
        let seal = Seal {
            request: [4; 32],
            session: session.id().unwrap(),
            view: 20,
            checkpoint: quil_cw_consensus::handoff::Checkpoint {
                frame: 3,
                view: checkpoint.header.as_ref().unwrap().rank,
                digest: checkpoint_digest.0,
                state_roots: [[5; 32]; 4],
                history_root: [6; 32],
            },
        };
        let certificate = crate::test_support::certify_seal(&session, &[signer], &seal);
        let directory = test_directory("handed-checkpoint");
        std::fs::create_dir_all(&directory).unwrap();
        let delivered: Delivered = Default::default();
        let sealed: Arc<Mutex<Vec<Vec<u64>>>> = Default::default();
        let (store, finalizer) = gap_host(
            &directory.join("records"),
            Arc::new(std::sync::atomic::AtomicU64::new(2)),
            delivered.clone(),
        );
        let on_sealed = sealed.clone();
        let finalizer = finalizer
            .with_closing_certificate(Arc::new(
                crate::closing_certificate::ClosingCertificate::new(
                    directory.join("certificate"),
                    session.clone(),
                ),
            ))
            .with_sealed_sink(Arc::new(
                move |_, _, implied: Vec<(AppShardFrame, bool)>| {
                    on_sealed.lock().unwrap().push(
                        implied
                            .into_iter()
                            .map(|(frame, _)| frame.header.unwrap().frame_number)
                            .collect(),
                    );
                    true
                },
            ));
        store.put(checkpoint_digest, encode_app_frame(checkpoint));
        finalizer.on_finalized(13, checkpoint_digest, None, Some(vec![3]), false);
        assert_eq!(
            *delivered.lock().unwrap(),
            vec![(3, vec![3], vec![])],
            "rig check"
        );
        let digest = digest_from_identity(seal.digest());
        store.seal(digest, seal.encode());
        finalizer.on_finalized(seal.view, digest, None, Some(certificate), true);
        assert!(finalizer.pending.lock().unwrap().is_empty(), "rig check");
        assert_eq!(
            *sealed.lock().unwrap(),
            vec![Vec::<u64>::new()],
            "the engine was handed checkpoint frame 3 twice: again with its seal"
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A legacy host drops a finalized seal it can never deliver instead of
    /// holding every later finalization behind it.
    #[test]
    fn a_seal_a_legacy_host_cannot_deliver_does_not_hold_back_later_frames() {
        use quil_cw_consensus::handoff::Checkpoint;
        let seal = Seal {
            request: [1; 32],
            session: [2; 32],
            view: 9,
            checkpoint: Checkpoint {
                frame: 4,
                view: 7,
                digest: [3; 32],
                state_roots: [[4; 32]; 4],
                history_root: [5; 32],
            },
        };
        let seal_digest = digest_from_identity(seal.digest());
        let store = BlockStore::new();
        let delivered = Arc::new(Mutex::new(Vec::new()));
        let out = delivered.clone();
        let finalizer = AppSeamFinalizer::new(
            Arc::new(|_| {}),
            Arc::new(move |frame: AppShardFrame, _, _, _| {
                out.lock().unwrap().push(frame.header.unwrap().frame_number);
                true
            }),
            store.clone(),
            vec![1; 32],
        );
        store.seal(seal_digest, seal.encode());
        finalizer.on_finalized(9, seal_digest, None, Some(vec![9]), true);
        let frame = finalized_test_frame(5);
        store.seal(app_frame_digest(&frame).unwrap(), encode_app_frame(&frame));
        finalizer.on_finalized(
            10,
            app_frame_digest(&frame).unwrap(),
            None,
            Some(vec![10]),
            true,
        );
        assert_eq!(*delivered.lock().unwrap(), vec![5]);
        assert!(finalizer.pending.lock().unwrap().is_empty());
    }

    /// A stuck head is logged after 30 s, warned of after 10 min and every
    /// 10 min from then on, and its end says how; a missing body with nothing
    /// behind it is the engine's own gap and stays silent here.
    #[test]
    fn a_stuck_head_logs_at_thirty_seconds_warns_at_ten_minutes_and_reports_how_it_ended() {
        use crate::outage::test_logs::CapturedLogs;
        use std::time::Duration;
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        let directory = test_directory("head-stall");
        let frames = linked_frames(5, 7);
        let (_, alone) = implied_host(&directory.join("alone"), 5, Default::default());
        alone.on_finalized(
            16,
            app_frame_digest(&frames[1]).unwrap(),
            None,
            Some(vec![6]),
            true,
        );
        let start = std::time::Instant::now();
        assert_eq!(
            alone.retry_pending_at(start + Duration::from_secs(40)),
            None
        );

        let delivered: Delivered = Default::default();
        let (store, finalizer) = implied_host(&directory.join("held"), 5, delivered.clone());
        finalizer.on_finalized(
            16,
            app_frame_digest(&frames[1]).unwrap(),
            None,
            Some(vec![6]),
            true,
        );
        store.seal(
            app_frame_digest(&frames[2]).unwrap(),
            encode_app_frame(&frames[2]),
        );
        finalizer.on_finalized(
            17,
            app_frame_digest(&frames[2]).unwrap(),
            None,
            Some(vec![7]),
            true,
        );
        let start = std::time::Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        assert_eq!(finalizer.retry_pending_at(at(20)), None);
        assert!(logs
            .lines_with("waiting for a pending finalization")
            .is_empty());
        assert_eq!(finalizer.retry_pending_at(at(31)), Some(HeadSignal::Noted));
        let noted = logs.lines_with("waiting for a pending finalization");
        assert_eq!(noted.len(), 1, "{noted:?}");
        for field in ["INFO", "has not arrived by gossip", "held_back=1"] {
            assert!(noted[0].contains(field), "{field}: {}", noted[0]);
        }
        assert_eq!(finalizer.retry_pending_at(at(590)), None);
        assert!(logs
            .lines_with("not reaching this worker's engine")
            .is_empty());
        assert_eq!(
            finalizer.retry_pending_at(at(601)),
            Some(HeadSignal::Stalled)
        );
        let warned = logs.lines_with("not reaching this worker's engine");
        assert_eq!(warned.len(), 1, "{warned:?}");
        assert!(warned[0].contains("WARN"), "{}", warned[0]);
        assert!(warned[0].contains("its seat signs little"), "{}", warned[0]);
        assert!(!warned[0].contains("reward proofs"), "{}", warned[0]);
        assert_eq!(finalizer.retry_pending_at(at(1200)), None);
        assert_eq!(
            finalizer.retry_pending_at(at(1201)),
            Some(HeadSignal::StillStalled)
        );
        store.put(
            app_frame_digest(&frames[1]).unwrap(),
            encode_app_frame(&frames[1]),
        );
        assert_eq!(
            finalizer.retry_pending_at(at(1202)),
            Some(HeadSignal::Cleared("delivered"))
        );
        let resumed = logs.lines_with("delivery resumed");
        assert_eq!(resumed.len(), 1, "{resumed:?}");
        for field in ["how=\"delivered\"", "stalled_secs=120"] {
            assert!(resumed[0].contains(field), "{field}: {}", resumed[0]);
        }
        assert_eq!(finalizer.retry_pending_at(at(1203)), None);
        assert_eq!(
            delivered
                .lock()
                .unwrap()
                .iter()
                .map(|d| d.0)
                .collect::<Vec<_>>(),
            vec![6, 7]
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn finalization_retains_certificate_until_matching_body_arrives() {
        let store = BlockStore::new();
        let delivered = Arc::new(Mutex::new(Vec::new()));
        let out = delivered.clone();
        let finalizer = AppSeamFinalizer::new(
            Arc::new(|_| {}),
            Arc::new(move |frame, _, _, _| {
                out.lock().unwrap().push(frame);
                true
            }),
            store.clone(),
            vec![1; 32],
        );
        let frame = finalized_test_frame(1);
        let digest = app_frame_digest(&frame).unwrap();
        finalizer.on_finalized(1, digest, None, Some(vec![7]), false);
        let mut wrong_shard = frame.clone();
        wrong_shard.header.as_mut().unwrap().address = vec![2; 32];
        for bytes in [
            vec![0xff],
            encode_app_frame(&wrong_shard),
            encode_app_frame(&finalized_test_frame(2)),
        ] {
            store.put(digest, bytes);
            finalizer.retry_pending();
            assert!(delivered.lock().unwrap().is_empty());
            assert_eq!(finalizer.pending.lock().unwrap().len(), 1);
        }
        store.put(digest, encode_app_frame(&frame));
        finalizer.retry_pending();
        assert_eq!(*delivered.lock().unwrap(), vec![frame]);
    }

    struct NoProposal;
    impl LeaderProvider<AppShardState> for NoProposal {
        fn get_next_leaders(
            &self,
            _: Option<&State<AppShardState>>,
        ) -> quil_types::error::Result<Vec<quil_consensus::models::Identity>> {
            unreachable!("an unavailable voter must not select a leader")
        }

        fn prove_next_state(
            &self,
            _: u64,
            _: &[u8],
            _: u64,
            _: &quil_consensus::models::Identity,
        ) -> quil_types::error::Result<State<AppShardState>> {
            unreachable!("an unavailable voter must not produce a proposal")
        }
    }

    #[test]
    fn peer_ingress_preserves_validated_parent_height_and_delivers_seals() {
        let proposer = Arc::new(AppSeamProposer::new(
            Arc::new(NoProposal),
            Arc::new(BlsAppFrameValidator::new(
                Arc::new(crate::test_support::TestProverRegistry::default()),
                Arc::new(quil_crypto::FalconKeyConstructor),
                Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            )),
            Arc::new(|_| unreachable!()),
            vec![1; 32],
            Some(Arc::new(|_| Ok(()))),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        ));
        let store = BlockStore::new();
        let ingress = proposer.peer_ingress(store.clone());
        let mut frame = AppShardFrame {
            header: Some(quil_types::proto::global::FrameHeader {
                address: vec![1; 32],
                frame_number: 7,
                output: vec![3; 32],
                ..Default::default()
            }),
            ..Default::default()
        };
        let digest = app_frame_digest(&frame).unwrap();
        let honest = encode_app_frame(&frame);
        proposer.note_frame(digest, 7);
        ingress(honest.clone(), None, &|_, _| {});
        assert_eq!(store.get(&digest), Some(honest.clone()));
        // A frame below those already held, such as an unfinalized parent a
        // leader re-sends, is kept under its own digest, still unvalidated.
        let older = AppShardFrame {
            header: Some(quil_types::proto::global::FrameHeader {
                address: vec![1; 32],
                frame_number: 3,
                output: vec![5; 32],
                ..Default::default()
            }),
            ..Default::default()
        };
        let older_digest = app_frame_digest(&older).unwrap();
        ingress(encode_app_frame(&older), None, &|_, _| {});
        assert_eq!(
            store.get_with_verification(&older_digest),
            Some((encode_app_frame(&older), false))
        );
        assert!(!proposer
            .block_meta
            .lock()
            .unwrap()
            .contains_key(&older_digest));
        frame.header.as_mut().unwrap().frame_number = u64::MAX / 2;
        assert_eq!(app_frame_digest(&frame), Some(digest));
        let forged = encode_app_frame(&frame);
        ingress(forged.clone(), None, &|_, _| {});
        // The first body stays; the different later one waits beside it.
        assert_eq!(store.get(&digest), Some(honest.clone()));
        assert_eq!(
            store.candidates(&digest),
            vec![honest.clone(), forged.clone()]
        );
        assert_eq!(proposer.block_meta.lock().unwrap().get(&digest), Some(&7));
        store.seal(digest, honest.clone());
        ingress(forged, None, &|_, _| {});
        assert_eq!(store.candidates(&digest), vec![honest]);
        ingress(vec![0xff], None, &|_, _| {});
        frame.header.as_mut().unwrap().output = vec![4; 32];
        let unknown = app_frame_digest(&frame).unwrap();
        ingress(encode_app_frame(&frame), None, &|_, _| {});
        assert!(!proposer.block_meta.lock().unwrap().contains_key(&unknown));
        let seal = Seal {
            request: [1; 32],
            session: [2; 32],
            view: 9,
            checkpoint: quil_cw_consensus::handoff::Checkpoint {
                frame: 4,
                view: 7,
                digest: [3; 32],
                state_roots: [[4; 32]; 4],
                history_root: [5; 32],
            },
        };
        let bytes = seal.encode();
        ingress(bytes.clone(), None, &|_, _| {});
        assert_eq!(store.get(&digest_from_identity(seal.digest())), Some(bytes));
        assert_eq!(proposer.block_meta.lock().unwrap().len(), 1);
        assert_eq!(proposer.block_meta.lock().unwrap().get(&digest), Some(&7));
    }

    #[test]
    fn unavailable_state_or_validation_disables_voting() {
        for (ready, has_check) in [(false, true), (true, false), (false, false)] {
            let validator = Arc::new(BlsAppFrameValidator::new(
                Arc::new(crate::test_support::TestProverRegistry::default()),
                Arc::new(quil_crypto::FalconKeyConstructor),
                Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            ));
            let check: Option<AppRequestsRootCheck> = has_check.then(|| {
                Arc::new(|_: &AppShardFrame| -> Result<(), CheckRefusal> {
                    panic!("state is unavailable")
                }) as AppRequestsRootCheck
            });
            let proposer = AppSeamProposer::new(
                Arc::new(NoProposal),
                validator,
                Arc::new(|_| unreachable!()),
                vec![1; 32],
                check,
                Arc::new(std::sync::atomic::AtomicBool::new(ready)),
            );
            let digest = digest_from_identity([0; 32]);
            assert!(proposer.propose(1, digest).is_none());
            assert!(!proposer.verify(1, digest, digest, None));
        }
    }

    #[test]
    fn app_proposal_must_match_consensus_shard_view_and_parent() {
        let filter = vec![1; 32];
        let proposer = AppSeamProposer::new(
            Arc::new(NoProposal),
            Arc::new(BlsAppFrameValidator::new(
                Arc::new(crate::test_support::TestProverRegistry::default()),
                Arc::new(quil_crypto::FalconKeyConstructor),
                Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            )),
            Arc::new(|_| unreachable!()),
            filter.clone(),
            Some(Arc::new(|_| Ok(()))),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        let liveness = Arc::new(Liveness::default());
        let proposer = proposer.with_liveness(Some(liveness.clone()));
        proposer.note_frame(digest_from_identity([7; 32]), 6);
        let mut header = quil_types::proto::global::FrameHeader {
            address: filter,
            frame_number: 7,
            rank: 43,
            parent_selector: vec![7; 32],
            state_roots: vec![vec![0; 32]; 4],
            ..Default::default()
        };
        header.output = quil_crypto::porep::deterministic_app_frame_output(
            &header.parent_selector,
            &header.requests_root,
            &header.state_roots,
            &quil_crypto::porep::derive_storage_beacon(0, &[]),
            header.frame_number,
            header.rank,
            &header.prover,
            header.difficulty,
            header.fee_multiplier_vote,
            header.timestamp,
            &header.storage_attestation_root,
            0,
            &header.settlements,
            &header.accumulator,
            &header.spends,
        );
        let frame = AppShardFrame {
            header: Some(header),
            ..Default::default()
        };
        let digest = app_frame_digest(&frame).unwrap();
        let parent = digest_from_identity([7; 32]);
        assert!(proposer.verify(43, parent, digest, Some(encode_app_frame(&frame))));
        assert!(!proposer.verify(44, parent, digest, Some(encode_app_frame(&frame))));
        assert!(!proposer.verify(
            43,
            digest_from_identity([8; 32]),
            digest,
            Some(encode_app_frame(&frame))
        ));
        let mut wrong_shard = frame;
        wrong_shard.header.as_mut().unwrap().address = vec![2; 32];
        assert!(!proposer.verify(43, parent, digest, Some(encode_app_frame(&wrong_shard))));
        // Each refusal is noted under its view with why.
        liveness.settle(Step::Verify, 43, false);
        liveness.settle(Step::Verify, 44, false);
        let refused = liveness.decisions().refused;
        assert_eq!(refused.get("shard, view or parent differs"), Some(&2));
        assert!(!proposer.verify(43, parent, digest, None));
        liveness.settle(Step::Verify, 43, false);
        assert_eq!(
            liveness.decisions().refused.get("block not delivered"),
            Some(&1)
        );
    }

    /// A frame prices its application writes at the fee vote its leader
    /// chose. From the fee vote bound frame a member refuses a frame whose
    /// vote lies outside the bounds every leader computes, zero included,
    /// and sync refuses it too; inside the bounds, and before the frame, they
    /// accept it as before. A voter judges by its own latest GLOBAL frame as
    /// well, so an anchor older than the bound frame does not evade it.
    #[test]
    fn a_frame_with_a_fee_vote_out_of_range_is_refused() {
        use quil_types::store::ClockStore as _;
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let put_global = |number: u64| {
            let frame = quil_types::proto::global::GlobalFrame {
                header: Some(quil_types::proto::global::GlobalFrameHeader {
                    frame_number: number,
                    output: vec![number as u8; 516],
                    ..Default::default()
                }),
                ..Default::default()
            };
            let txn = clock.new_transaction(false).unwrap();
            clock.put_global_clock_frame(&frame, txn.as_ref()).unwrap();
            txn.commit().unwrap();
        };
        put_global(5);
        let filter = vec![1; 32];
        let validator = Arc::new(
            BlsAppFrameValidator::new(
                Arc::new(crate::test_support::TestProverRegistry::default()),
                Arc::new(quil_crypto::FalconKeyConstructor),
                Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            )
            .with_clock_store(clock.clone()),
        );
        let proposer = AppSeamProposer::new(
            Arc::new(NoProposal),
            validator.clone(),
            Arc::new(|_| unreachable!()),
            filter.clone(),
            Some(Arc::new(|_| Ok(()))),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        let liveness = Arc::new(Liveness::default());
        let proposer = proposer.with_liveness(Some(liveness.clone()));
        proposer.note_frame(digest_from_identity([7; 32]), 6);
        // A frame anchored at GLOBAL frame 5, valid but for its vote.
        let frame = |vote: u64| {
            let mut header = quil_types::proto::global::FrameHeader {
                address: filter.clone(),
                frame_number: 7,
                rank: 43,
                parent_selector: vec![7; 32],
                state_roots: vec![vec![0; 32]; 4],
                global_frame_number: 5,
                timestamp: 1_000,
                fee_multiplier_vote: vote,
                ..Default::default()
            };
            header.output = quil_crypto::porep::deterministic_app_frame_output(
                &header.parent_selector,
                &header.requests_root,
                &header.state_roots,
                &quil_crypto::porep::derive_storage_beacon(5, &[5; 516]),
                header.frame_number,
                header.rank,
                &header.prover,
                header.difficulty,
                header.fee_multiplier_vote,
                header.timestamp,
                &header.storage_attestation_root,
                0,
                &header.settlements,
                &header.accumulator,
                &header.spends,
            );
            AppShardFrame {
                header: Some(header),
                ..Default::default()
            }
        };
        let votes_for = |frame: &AppShardFrame| {
            proposer.verify(
                43,
                digest_from_identity([7; 32]),
                app_frame_digest(frame).unwrap(),
                Some(encode_app_frame(frame)),
            )
        };

        crate::fees::set_fee_vote_bound_frame_for_thread(Some(6));
        assert!(votes_for(&frame(0)), "before the bound frame");
        assert!(validator
            .validate_linked_without_storage(&frame(0))
            .unwrap());

        crate::fees::set_fee_vote_bound_frame_for_thread(Some(5));
        for vote in [0, 1, 89, 111, u64::MAX] {
            assert!(!votes_for(&frame(vote)), "vote {vote}");
            liveness.settle(Step::Verify, 43, false);
            let error = validator
                .validate_linked_without_storage(&frame(vote))
                .unwrap_err()
                .to_string();
            assert!(error.contains("fee multiplier vote"), "{error}");
        }
        assert_eq!(
            liveness.decisions().refused.get("fee vote out of range"),
            Some(&5)
        );
        for vote in [90, 100, 110] {
            assert!(votes_for(&frame(vote)), "vote {vote}");
            assert!(validator
                .validate_linked_without_storage(&frame(vote))
                .unwrap());
        }

        // Anchored before the bound frame, judged by this voter's head.
        crate::fees::set_fee_vote_bound_frame_for_thread(Some(6));
        put_global(6);
        assert!(
            !votes_for(&frame(0)),
            "an older anchor does not evade the bounds"
        );
        assert!(votes_for(&frame(100)));
        assert!(
            validator
                .validate_linked_without_storage(&frame(0))
                .unwrap(),
            "sync judges by the anchor"
        );
        crate::fees::set_fee_vote_bound_frame_for_thread(None);
    }

    /// From the compute domain frame, execution refuses a CodeExecute naming
    /// an application other than the one its shard serves, judged by the
    /// frame's GLOBAL anchor; one anchored before the frame still runs it.
    /// A voter whose latest GLOBAL frame has reached the domain frame
    /// refuses a proposal anchored before it that carries such an op, so a
    /// leader cannot run one by citing an older anchor it holds. It votes
    /// for one anchored at the domain frame (execution refuses the op
    /// there), for one whose ops name the shard's own application, and for
    /// any before the domain frame.
    #[test]
    fn a_stale_anchor_does_not_run_a_cross_domain_compute_op() {
        use quil_types::store::ClockStore as _;
        // The test-network setting; nextest runs each test in its own process.
        std::env::set_var("QUIL_COMPUTE_DOMAIN_FRAME", "100");
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let put_global = |number: u64| {
            let frame = quil_types::proto::global::GlobalFrame {
                header: Some(quil_types::proto::global::GlobalFrameHeader {
                    frame_number: number,
                    output: vec![number as u8; 516],
                    ..Default::default()
                }),
                ..Default::default()
            };
            let txn = clock.new_transaction(false).unwrap();
            clock.put_global_clock_frame(&frame, txn.as_ref()).unwrap();
            txn.commit().unwrap();
        };
        put_global(99);
        let filter = vec![1; 32];
        let validator = Arc::new(
            BlsAppFrameValidator::new(
                Arc::new(crate::test_support::TestProverRegistry::default()),
                Arc::new(quil_crypto::FalconKeyConstructor),
                Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            )
            .with_clock_store(clock.clone()),
        );
        let proposer = AppSeamProposer::new(
            Arc::new(NoProposal),
            validator.clone(),
            Arc::new(|_| unreachable!()),
            filter.clone(),
            Some(Arc::new(|_| Ok(()))),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        let liveness = Arc::new(Liveness::default());
        let proposer = proposer.with_liveness(Some(liveness.clone()));
        proposer.note_frame(digest_from_identity([7; 32]), 6);
        // A free CodeExecute naming `domain`, as the shard's one bundle.
        let execute = |domain: [u8; 32]| {
            use quil_execution::message_envelope::{
                CanonicalMessageBundle, CanonicalMessageRequest,
            };
            let inner = quil_execution::compute_intrinsic::CodeExecute {
                proof_of_payment: vec![vec![0u8; 57]],
                domain,
                rendezvous: [0x44; 32],
                execute_operations: Vec::new(),
            }
            .to_canonical_bytes()
            .unwrap();
            let bundle = CanonicalMessageBundle {
                requests: vec![Some(CanonicalMessageRequest {
                    inner_type_prefix: u32::from_be_bytes(inner[..4].try_into().unwrap()),
                    inner_bytes: inner,
                })],
                timestamp: 0,
            }
            .to_canonical_bytes()
            .unwrap();
            crate::consensus_wire::decode_app_message_bundle(&bundle).unwrap()
        };
        // A frame of shard `filter` anchored at `anchor`, carrying that op.
        let frame = |anchor: u64, domain: [u8; 32]| {
            let mut header = quil_types::proto::global::FrameHeader {
                address: filter.clone(),
                frame_number: 7,
                rank: 43,
                parent_selector: vec![7; 32],
                state_roots: vec![vec![0; 32]; 4],
                global_frame_number: anchor,
                timestamp: 1_000,
                fee_multiplier_vote: 100,
                ..Default::default()
            };
            header.output = quil_crypto::porep::deterministic_app_frame_output(
                &header.parent_selector,
                &header.requests_root,
                &header.state_roots,
                &quil_crypto::porep::derive_storage_beacon(anchor, &[anchor as u8; 516]),
                header.frame_number,
                header.rank,
                &header.prover,
                header.difficulty,
                header.fee_multiplier_vote,
                header.timestamp,
                &header.storage_attestation_root,
                0,
                &header.settlements,
                &header.accumulator,
                &header.spends,
            );
            AppShardFrame {
                header: Some(header),
                requests: vec![execute(domain)],
                ..Default::default()
            }
        };
        let votes_for = |frame: &AppShardFrame| {
            proposer.verify(
                43,
                digest_from_identity([7; 32]),
                app_frame_digest(frame).unwrap(),
                Some(encode_app_frame(frame)),
            )
        };
        let own = [1u8; 32];
        let foreign = [2u8; 32];

        assert!(
            votes_for(&frame(99, foreign)),
            "voter refused before the domain frame"
        );

        // This voter has reached the domain frame; the leader cites 99.
        put_global(100);
        assert!(
            !votes_for(&frame(99, foreign)),
            "a stale anchor ran a cross-domain op after the domain frame"
        );
        liveness.settle(Step::Verify, 43, false);
        assert_eq!(
            liveness
                .decisions()
                .refused
                .get("frame runs a cross-domain compute op"),
            Some(&1)
        );
        assert!(
            votes_for(&frame(99, own)),
            "voter refused an op naming the shard's own application"
        );
        assert!(
            votes_for(&frame(100, foreign)),
            "voter refused a frame anchored at the domain frame"
        );
    }

    /// GLOBAL moves an orphaned block's undelivered outputs to the blocks
    /// their addresses select, with fresh records there, and marks the old
    /// block's orphan record moved. A delivery citing the old record still
    /// proves at the root it cites, so execution places the coin, which the
    /// fresh record delivers again. A voter refuses a proposal carrying a
    /// delivery into a block its GLOBAL state shows moved, coin or escrow,
    /// and votes for one into the block the output moved to.
    #[test]
    fn a_voter_refuses_a_delivery_into_a_moved_block() {
        use quil_execution::hypergraph_state::HypergraphState;
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        use quil_execution::token_intrinsic::{
            coin_blocks,
            delivery::{CoinDelivery, Delivered, DELIVERY_VERSION},
            global_commit,
        };
        use quil_types::execution::ShardPath;
        use quil_types::store::ClockStore as _;
        let application = [2u8; 32];
        let directory = tempfile::tempdir().unwrap();
        let db = quil_store::RocksDb::open(directory.path()).unwrap();
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_types::crypto::NoopInclusionProver),
        ));
        crdt.set_forest(quil_forest::Forest::new(db.inner()));
        let global = HypergraphState::new(crdt.clone());
        let seal = |frame: u64| {
            global.commit().unwrap();
            crdt.commit(frame).unwrap();
        };
        // Two outputs committed to one six-bit block, its seq 0 and seq 1.
        let address = |seed: u8| {
            let mut address = [seed; 32];
            address[0] = 0b1010_1100;
            address
        };
        let block =
            coin_blocks::block_for_address(coin_blocks::INITIAL_BLOCK_BITS, &address(1)).unwrap();
        assert_eq!(
            coin_blocks::block_for_address(coin_blocks::INITIAL_BLOCK_BITS, &address(2)).unwrap(),
            block
        );
        let tx_id = [9u8; 32];
        let mut marker = tx_id;
        marker[31] = 1;
        let outcome = global_commit::commit_entry(
            &global,
            100,
            &application,
            &global_commit::SpendEntry {
                kind: 0x0512,
                tx_id,
                source_frame: 5,
                context: [8; 32],
                root_digest: None,
                consumptions: vec![marker],
                outputs: vec![address(1), address(2)],
                escrow_create: None,
                escrow_claim: None,
                fee: 0,
                settlement: None,
            },
            ShardPath::from_bits(&[false; 6]),
        )
        .unwrap();
        assert!(
            matches!(outcome, global_commit::Outcome::Committed { .. }),
            "{outcome:?}"
        );
        seal(100);

        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let anchor = 103;
        let txn = clock.new_transaction(false).unwrap();
        clock
            .put_global_clock_frame(
                &quil_types::proto::global::GlobalFrame {
                    header: Some(quil_types::proto::global::GlobalFrameHeader {
                        frame_number: anchor,
                        output: vec![anchor as u8; 516],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                txn.as_ref(),
            )
            .unwrap();
        txn.commit().unwrap();
        let filter = application.to_vec();
        let validator = Arc::new(
            BlsAppFrameValidator::new(
                Arc::new(crate::test_support::TestProverRegistry::default()),
                Arc::new(quil_crypto::FalconKeyConstructor),
                Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            )
            .with_clock_store(clock.clone())
            .with_handoff_authority(crdt.clone()),
        );
        let proposer = AppSeamProposer::new(
            Arc::new(NoProposal),
            validator.clone(),
            Arc::new(|_| unreachable!()),
            filter.clone(),
            Some(Arc::new(|_| Ok(()))),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        let liveness = Arc::new(Liveness::default());
        let proposer = proposer.with_liveness(Some(liveness.clone()));
        proposer.note_frame(digest_from_identity([7; 32]), 6);
        // A delivery into `block` at `seq`, as the shard's one bundle: an
        // escrow's, or with `coin` the coin envelope, whose header is the
        // same bar its version. The voter reads the header only; execution
        // checks the rest.
        let delivery = |block: u64, seq: u64, coin: bool| {
            let mut inner = CoinDelivery {
                network: [1; 32],
                application,
                cited_global_frame: 101,
                global_root: [3; 32],
                block,
                seq,
                source_frame: 5,
                tx_id,
                source_shard: ShardPath::from_bits(&[false; 6]),
                delivered: Delivered::Escrow(vec![5; 8]),
                forest_proof: vec![4; 16],
            }
            .encode()
            .unwrap();
            if coin {
                inner[4..12].copy_from_slice(DELIVERY_VERSION);
            }
            let bundle = CanonicalMessageBundle {
                requests: vec![Some(CanonicalMessageRequest {
                    inner_type_prefix: u32::from_be_bytes(inner[..4].try_into().unwrap()),
                    inner_bytes: inner,
                })],
                timestamp: 0,
            }
            .to_canonical_bytes()
            .unwrap();
            crate::consensus_wire::decode_app_message_bundle(&bundle).unwrap()
        };
        let frame = |requests: Vec<quil_types::proto::global::MessageBundle>| {
            let mut header = quil_types::proto::global::FrameHeader {
                address: filter.clone(),
                frame_number: 7,
                rank: 43,
                parent_selector: vec![7; 32],
                state_roots: vec![vec![0; 32]; 4],
                global_frame_number: anchor,
                timestamp: 1_000,
                fee_multiplier_vote: 100,
                ..Default::default()
            };
            header.output = quil_crypto::porep::deterministic_app_frame_output(
                &header.parent_selector,
                &header.requests_root,
                &header.state_roots,
                &quil_crypto::porep::derive_storage_beacon(anchor, &[anchor as u8; 516]),
                header.frame_number,
                header.rank,
                &header.prover,
                header.difficulty,
                header.fee_multiplier_vote,
                header.timestamp,
                &header.storage_attestation_root,
                0,
                &header.settlements,
                &header.accumulator,
                &header.spends,
            );
            AppShardFrame {
                header: Some(header),
                requests,
                ..Default::default()
            }
        };
        let votes_for = |frame: &AppShardFrame| {
            proposer.verify(
                43,
                digest_from_identity([7; 32]),
                app_frame_digest(frame).unwrap(),
                Some(encode_app_frame(frame)),
            )
        };
        assert!(
            votes_for(&frame(vec![delivery(block, 1, false)])),
            "voter refused a delivery before the move"
        );

        // A split orphans the block, its holder attests one coin, and GLOBAL
        // moves seq 1 to the block its address selects at width seven.
        let path = coin_blocks::block_path(block);
        let halves: Vec<Vec<bool>> = [false, true]
            .iter()
            .map(|bit| path.iter().copied().chain([*bit]).collect())
            .collect();
        global_commit::reconcile_orphans(&global, 102, &application, &halves, &[]).unwrap();
        global_commit::raise_placement_width(&global, 102, &application, 7).unwrap();
        assert!(
            global_commit::apply_orphan_attestation(&global, 102, &application, block, 1, 0)
                .unwrap()
        );
        let target = coin_blocks::block_for_address(7, &address(2)).unwrap();
        assert_ne!(target, block);
        seal(102);

        for (coin, kind) in [(false, "escrow"), (true, "coin")] {
            assert!(
                !votes_for(&frame(vec![delivery(block, 1, coin)])),
                "voter accepted a {kind} delivery into a moved block"
            );
            liveness.settle(Step::Verify, 43, false);
        }
        assert_eq!(
            liveness
                .decisions()
                .refused
                .get("frame delivers into a moved block"),
            Some(&2)
        );
        assert!(
            votes_for(&frame(vec![delivery(target, 0, false)])),
            "voter refused the delivery into the block the output moved to"
        );
        assert!(
            votes_for(&frame(Vec::new())),
            "voter refused an empty frame"
        );
    }

    /// The voter's cross-domain check, past the domain frame for a proposal
    /// anchored before it, on each kind of compute op: a CodeDeployment
    /// naming another application, a deploy or execute into the compute base
    /// domain (system-managed), and ops naming the shard's own application,
    /// which pass. A sub-shard, whose filter is longer than its application's
    /// address, is judged by that application. A shard the compute engine
    /// does not run (a token or hypergraph application) is not judged: its
    /// engine ignores these ops on both sides of the frame. Without a route
    /// every shard is judged.
    #[test]
    fn a_voter_judges_each_compute_op_by_the_shard_it_runs_on() {
        use quil_execution::compute_intrinsic::{CodeDeployment, CodeExecute};
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        use quil_types::store::ClockStore as _;
        // The test-network setting; nextest runs each test in its own process.
        std::env::set_var("QUIL_COMPUTE_DOMAIN_FRAME", "100");
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let latest = quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: 100,
                output: vec![100; 516],
                ..Default::default()
            }),
            ..Default::default()
        };
        let txn = clock.new_transaction(false).unwrap();
        clock.put_global_clock_frame(&latest, txn.as_ref()).unwrap();
        txn.commit().unwrap();
        let voter = |route: Option<crate::frame_validator::ComputeRoute>| {
            let validator = BlsAppFrameValidator::new(
                Arc::new(crate::test_support::TestProverRegistry::default()),
                Arc::new(quil_crypto::FalconKeyConstructor),
                Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            )
            .with_clock_store(clock.clone());
            match route {
                Some(route) => validator.with_compute_route(route),
                None => validator,
            }
        };
        // A frame of shard `shard` anchored before the domain frame, carrying
        // one bundle of `inner`.
        let frame = |shard: [u8; 32], inner: Vec<u8>| {
            let bundle = CanonicalMessageBundle {
                requests: vec![Some(CanonicalMessageRequest {
                    inner_type_prefix: u32::from_be_bytes(inner[..4].try_into().unwrap()),
                    inner_bytes: inner,
                })],
                timestamp: 0,
            }
            .to_canonical_bytes()
            .unwrap();
            AppShardFrame {
                header: Some(quil_types::proto::global::FrameHeader {
                    address: shard.to_vec(),
                    frame_number: 7,
                    global_frame_number: 99,
                    ..Default::default()
                }),
                requests: vec![crate::consensus_wire::decode_app_message_bundle(&bundle).unwrap()],
                ..Default::default()
            }
        };
        let execute = |domain: [u8; 32]| {
            CodeExecute {
                proof_of_payment: vec![vec![0u8; 57]],
                domain,
                rendezvous: [0x44; 32],
                execute_operations: Vec::new(),
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let deploy = |domain: [u8; 32]| {
            CodeDeployment {
                circuit: vec![0xAA; 16],
                input_types: Vec::new(),
                output_types: Vec::new(),
                domain,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let app = [1u8; 32];
        let foreign = [2u8; 32];
        let base = quil_execution::domains::COMPUTE;
        let compute = voter(Some(Arc::new(|_: &[u8]| true)));
        let crosses = |voter: &crate::frame_validator::BlsAppFrameValidator,
                       frame: &AppShardFrame| {
            voter.cross_domain_compute_now(frame, voter.latest_global().unwrap())
        };

        assert!(
            crosses(&compute, &frame(app, deploy(foreign))).is_some(),
            "voter passed a cross-domain deploy at a stale anchor"
        );
        assert!(
            crosses(&compute, &frame(base, deploy(base))).is_some(),
            "voter passed a compute base deploy written at a stale anchor"
        );
        assert!(
            crosses(&compute, &frame(base, execute(base))).is_some(),
            "voter passed an execute into the compute base domain at a stale anchor"
        );
        for inner in [execute(app), deploy(app)] {
            assert!(
                crosses(&compute, &frame(app, inner)).is_none(),
                "voter refused an op naming the shard's own application"
            );
        }
        // A sub-shard's filter extends its application's address.
        let sub_shard = |inner: Vec<u8>| {
            let mut shard_frame = frame(app, inner);
            if let Some(header) = shard_frame.header.as_mut() {
                header.address.extend_from_slice(&[0x05, 0x80]);
            }
            shard_frame
        };
        for inner in [execute(app), deploy(app)] {
            assert!(
                crosses(&compute, &sub_shard(inner)).is_none(),
                "voter refused an op naming its sub-shard's application"
            );
        }
        assert!(
            crosses(&compute, &sub_shard(execute(foreign))).is_some(),
            "voter passed a cross-domain execute on a sub-shard"
        );
        assert!(
            crosses(
                &voter(Some(Arc::new(|_: &[u8]| false))),
                &frame(app, execute(foreign))
            )
            .is_none(),
            "voter refused a compute op on a shard the compute engine does not run"
        );
        assert!(
            crosses(&voter(None), &frame(app, execute(foreign))).is_some(),
            "voter without a route passed a cross-domain execute"
        );
    }

    /// From the config replay frame, an owner's update signs the metadata
    /// vertex it replaces, so an update applies once. Execution judges an
    /// application shard's frame by its GLOBAL anchor, which the shard's
    /// leader picks among the GLOBAL frames its voters hold: a frame
    /// anchored before the replay frame runs an update signed before it,
    /// over its domain alone, again. A voter whose latest GLOBAL frame has
    /// reached the replay frame refuses a proposal anchored before it that
    /// carries a deploy or an update. It votes for one anchored at the
    /// replay frame (execution binds the update there), for a stale-anchored
    /// one carrying neither, and for any before the replay frame.
    #[test]
    fn a_stale_anchor_does_not_replay_a_configuration_update() {
        use quil_types::store::ClockStore as _;
        quil_execution::config_replay::set_config_replay_frame_for_thread(Some(100));
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let put_global = |number: u64| {
            let frame = quil_types::proto::global::GlobalFrame {
                header: Some(quil_types::proto::global::GlobalFrameHeader {
                    frame_number: number,
                    output: vec![number as u8; 516],
                    ..Default::default()
                }),
                ..Default::default()
            };
            let txn = clock.new_transaction(false).unwrap();
            clock.put_global_clock_frame(&frame, txn.as_ref()).unwrap();
            txn.commit().unwrap();
        };
        put_global(99);
        let filter = vec![1; 32];
        let validator = Arc::new(
            BlsAppFrameValidator::new(
                Arc::new(crate::test_support::TestProverRegistry::default()),
                Arc::new(quil_crypto::FalconKeyConstructor),
                Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            )
            .with_clock_store(clock.clone()),
        );
        let proposer = AppSeamProposer::new(
            Arc::new(NoProposal),
            validator.clone(),
            Arc::new(|_| unreachable!()),
            filter.clone(),
            Some(Arc::new(|_| Ok(()))),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        let liveness = Arc::new(Liveness::default());
        let proposer = proposer.with_liveness(Some(liveness.clone()));
        proposer.note_frame(digest_from_identity([7; 32]), 6);
        let bundle = |inner: Vec<u8>| {
            use quil_execution::message_envelope::{
                CanonicalMessageBundle, CanonicalMessageRequest,
            };
            let canonical = CanonicalMessageBundle {
                requests: vec![Some(CanonicalMessageRequest {
                    inner_type_prefix: u32::from_be_bytes(inner[..4].try_into().unwrap()),
                    inner_bytes: inner,
                })],
                timestamp: 0,
            }
            .to_canonical_bytes()
            .unwrap();
            let bundle = crate::consensus_wire::decode_app_message_bundle(&canonical).unwrap();
            assert_eq!(
                crate::consensus_wire::app_bundle_to_canonical_bytes(&bundle).unwrap(),
                canonical,
                "harness: the op did not survive the frame encoding"
            );
            bundle
        };
        // The owner's update of the token at `filter`, signed the way a
        // client signed it before the replay frame: over its domain alone.
        let owner = quil_crypto::FalconSigner::generate();
        let mut update = quil_execution::token_intrinsic::TokenUpdate {
            config: quil_execution::token_intrinsic::TokenConfiguration {
                behavior: 1,
                units: vec![1],
                name: b"zero".to_vec(),
                symbol: b"RPL".to_vec(),
                owner_public_key: owner.public_key().to_vec(),
                ..Default::default()
            }
            .to_canonical_bytes()
            .unwrap(),
            rdf_schema: Vec::new(),
            public_key_signature_bls48581: Vec::new(),
        };
        update.public_key_signature_bls48581 = owner
            .sign_with_domain(
                &update.to_canonical_bytes().unwrap(),
                &quil_execution::config_replay::update_signing_domain(
                    &filter,
                    quil_execution::config_replay::TOKEN_UPDATE_TAG,
                    None,
                ),
            )
            .unwrap();
        let replayed = bundle(update.to_canonical_bytes().unwrap());
        // A free CodeExecute of the shard's own application: no deploy or
        // update.
        let execute = bundle(
            quil_execution::compute_intrinsic::CodeExecute {
                proof_of_payment: vec![vec![0u8; 57]],
                domain: [1; 32],
                rendezvous: [0x44; 32],
                execute_operations: Vec::new(),
            }
            .to_canonical_bytes()
            .unwrap(),
        );
        // A frame of shard `filter` anchored at `anchor`, carrying `body`.
        let frame = |anchor: u64, body: &quil_types::proto::global::MessageBundle| {
            let mut header = quil_types::proto::global::FrameHeader {
                address: filter.clone(),
                frame_number: 7,
                rank: 43,
                parent_selector: vec![7; 32],
                state_roots: vec![vec![0; 32]; 4],
                global_frame_number: anchor,
                timestamp: 1_000,
                fee_multiplier_vote: 100,
                ..Default::default()
            };
            header.output = quil_crypto::porep::deterministic_app_frame_output(
                &header.parent_selector,
                &header.requests_root,
                &header.state_roots,
                &quil_crypto::porep::derive_storage_beacon(anchor, &[anchor as u8; 516]),
                header.frame_number,
                header.rank,
                &header.prover,
                header.difficulty,
                header.fee_multiplier_vote,
                header.timestamp,
                &header.storage_attestation_root,
                0,
                &header.settlements,
                &header.accumulator,
                &header.spends,
            );
            AppShardFrame {
                header: Some(header),
                requests: vec![body.clone()],
                ..Default::default()
            }
        };
        let votes_for = |frame: &AppShardFrame| {
            proposer.verify(
                43,
                digest_from_identity([7; 32]),
                app_frame_digest(frame).unwrap(),
                Some(encode_app_frame(frame)),
            )
        };

        assert!(
            votes_for(&frame(99, &replayed)),
            "voter refused before the replay frame"
        );

        // This voter has reached the replay frame; the leader cites 99.
        put_global(100);
        assert!(
            !votes_for(&frame(99, &replayed)),
            "a stale anchor replayed a configuration update after the replay frame"
        );
        liveness.settle(Step::Verify, 43, false);
        assert_eq!(
            liveness
                .decisions()
                .refused
                .get("frame replays a configuration op"),
            Some(&1)
        );
        assert!(
            votes_for(&frame(99, &execute)),
            "voter refused a stale-anchored frame without a configuration op"
        );
        assert!(
            votes_for(&frame(100, &replayed)),
            "voter refused a frame anchored at the replay frame"
        );
        quil_execution::config_replay::set_config_replay_frame_for_thread(None);
    }

    /// A voter of shard `[1; 32]` whose clock holds GLOBAL frames 99 and
    /// 100: past a config replay frame of 100.
    struct ReplayVoter {
        _db: quil_store::RocksDb,
        proposer: AppSeamProposer,
        liveness: Arc<Liveness>,
    }

    impl ReplayVoter {
        fn new() -> Self {
            use quil_types::store::ClockStore as _;
            let db = quil_store::RocksDb::open_in_memory().unwrap();
            let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
            for number in [99, 100] {
                let frame = quil_types::proto::global::GlobalFrame {
                    header: Some(quil_types::proto::global::GlobalFrameHeader {
                        frame_number: number,
                        output: vec![number as u8; 516],
                        ..Default::default()
                    }),
                    ..Default::default()
                };
                let txn = clock.new_transaction(false).unwrap();
                clock.put_global_clock_frame(&frame, txn.as_ref()).unwrap();
                txn.commit().unwrap();
            }
            let validator = BlsAppFrameValidator::new(
                Arc::new(crate::test_support::TestProverRegistry::default()),
                Arc::new(quil_crypto::FalconKeyConstructor),
                Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            )
            .with_clock_store(clock);
            let liveness = Arc::new(Liveness::default());
            let proposer = AppSeamProposer::new(
                Arc::new(NoProposal),
                Arc::new(validator),
                Arc::new(|_| unreachable!()),
                vec![1; 32],
                Some(Arc::new(|_| Ok(()))),
                Arc::new(std::sync::atomic::AtomicBool::new(true)),
            )
            .with_liveness(Some(liveness.clone()));
            Self {
                _db: db,
                proposer,
                liveness,
            }
        }

        /// Whether it votes for `frame` in view 43. A refusal must be the
        /// config replay check's.
        fn votes_for(&self, frame: &AppShardFrame) -> bool {
            self.votes_unless(frame, "frame replays a configuration op")
        }

        /// Whether it votes for `frame` in view 43. A refusal must be for
        /// `reason`.
        fn votes_unless(&self, frame: &AppShardFrame, reason: &str) -> bool {
            let refusals = || {
                self.liveness
                    .decisions()
                    .refused
                    .get(reason)
                    .copied()
                    .unwrap_or_default()
            };
            let before = refusals();
            // The parent is the frame below, whichever number is judged.
            let number = frame.header.as_ref().unwrap().frame_number;
            self.proposer
                .note_frame(digest_from_identity([7; 32]), number - 1);
            let voted = self.proposer.verify(
                43,
                digest_from_identity([7; 32]),
                app_frame_digest(frame).unwrap(),
                Some(encode_app_frame(frame)),
            );
            if !voted {
                self.liveness.settle(Step::Verify, 43, false);
                assert_eq!(
                    refusals(),
                    before + 1,
                    "harness: refused for another reason: {:?}",
                    self.liveness.decisions().refused
                );
            }
            voted
        }
    }

    /// The bundle of one canonical request `inner`, as a shard frame
    /// carries it.
    fn replay_bundle(inner: Vec<u8>) -> quil_types::proto::global::MessageBundle {
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let canonical = CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest {
                inner_type_prefix: u32::from_be_bytes(inner[..4].try_into().unwrap()),
                inner_bytes: inner,
            })],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap();
        let bundle = crate::consensus_wire::decode_app_message_bundle(&canonical).unwrap();
        assert_eq!(
            crate::consensus_wire::app_bundle_to_canonical_bytes(&bundle).unwrap(),
            canonical,
            "harness: the request did not survive the frame encoding"
        );
        bundle
    }

    /// A frame of shard `[1; 32]` in view 43, numbered `number`, anchored
    /// at `anchor` (0: none) and carrying `bundles`.
    fn replay_frame(
        number: u64,
        anchor: u64,
        bundles: &[quil_types::proto::global::MessageBundle],
    ) -> AppShardFrame {
        let mut header = quil_types::proto::global::FrameHeader {
            address: vec![1; 32],
            frame_number: number,
            rank: 43,
            parent_selector: vec![7; 32],
            state_roots: vec![vec![0; 32]; 4],
            global_frame_number: anchor,
            timestamp: 1_000,
            fee_multiplier_vote: 100,
            ..Default::default()
        };
        let beacon = match anchor {
            0 => quil_crypto::porep::derive_storage_beacon(0, &[]),
            anchor => quil_crypto::porep::derive_storage_beacon(anchor, &[anchor as u8; 516]),
        };
        header.output = quil_crypto::porep::deterministic_app_frame_output(
            &header.parent_selector,
            &header.requests_root,
            &header.state_roots,
            &beacon,
            header.frame_number,
            header.rank,
            &header.prover,
            header.difficulty,
            header.fee_multiplier_vote,
            header.timestamp,
            &header.storage_attestation_root,
            0,
            &header.settlements,
            &header.accumulator,
            &header.spends,
        );
        AppShardFrame {
            header: Some(header),
            requests: bundles.to_vec(),
            ..Default::default()
        }
    }

    /// A token, a hypergraph and a compute deploy and update, named.
    fn configuration_ops() -> [(&'static str, Vec<u8>); 6] {
        use quil_execution::compute_intrinsic::config::{ComputeDeploy, ComputeUpdate};
        use quil_execution::hypergraph_intrinsic::canonical::AggregateSignature;
        use quil_execution::hypergraph_intrinsic::types::{
            HypergraphConfiguration, HypergraphDeploy, HypergraphUpdate,
        };
        use quil_execution::token_intrinsic::{TokenDeploy, TokenUpdate};
        let schema = b"schema".to_vec();
        let signature = vec![0x66; 74];
        let hypergraph = HypergraphConfiguration {
            read_public_key: vec![0x11; 1158],
            write_public_key: vec![0x22; 897],
            owner_public_key: vec![0x33; 897],
        };
        [
            (
                "token deploy",
                TokenDeploy {
                    config: Vec::new(),
                    rdf_schema: schema.clone(),
                }
                .to_canonical_bytes()
                .unwrap(),
            ),
            (
                "token update",
                TokenUpdate {
                    config: Vec::new(),
                    rdf_schema: schema.clone(),
                    public_key_signature_bls48581: signature.clone(),
                }
                .to_canonical_bytes()
                .unwrap(),
            ),
            (
                "hypergraph deploy",
                HypergraphDeploy {
                    config: Some(hypergraph.clone()),
                    rdf_schema: schema.clone(),
                }
                .to_canonical_bytes()
                .unwrap(),
            ),
            (
                "hypergraph update",
                HypergraphUpdate {
                    config: Some(hypergraph),
                    rdf_schema: Vec::new(),
                    // One Falcon signature's length: the aggregate's decoder
                    // refuses a length no Falcon signature list has.
                    public_key_signature_bls48581: Some(AggregateSignature {
                        signature: vec![0x66; quil_crypto::FALCON_SIGNATURE_LEN],
                        public_key: None,
                        bitmask: Vec::new(),
                    }),
                }
                .to_canonical_bytes()
                .unwrap(),
            ),
            (
                "compute deploy",
                ComputeDeploy {
                    config: Vec::new(),
                    rdf_schema: schema.clone(),
                }
                .to_canonical_bytes()
                .unwrap(),
            ),
            (
                "compute update",
                ComputeUpdate {
                    config: Vec::new(),
                    rdf_schema: schema,
                    public_key_signature_bls48581: signature,
                }
                .to_canonical_bytes()
                .unwrap(),
            ),
        ]
    }

    /// A free CodeExecute of the shard's own application: no deploy or
    /// update.
    fn replay_free_execute() -> Vec<u8> {
        quil_execution::compute_intrinsic::CodeExecute {
            proof_of_payment: vec![vec![0u8; 57]],
            domain: [1; 32],
            rendezvous: [0x44; 32],
            execute_operations: Vec::new(),
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// Past the config replay frame a voter refuses a proposal anchored
    /// before it that carries a token, hypergraph or compute deploy or
    /// update, each of them, and votes for one anchored at it.
    #[test]
    fn a_stale_anchor_replays_no_deploy_or_update_of_any_kind() {
        quil_execution::config_replay::set_config_replay_frame_for_thread(Some(100));
        let voter = ReplayVoter::new();
        for (name, op) in configuration_ops() {
            let bundle = replay_bundle(op);
            assert!(
                !voter.votes_for(&replay_frame(7, 99, std::slice::from_ref(&bundle))),
                "a stale anchor replayed a {name}"
            );
            assert!(
                voter.votes_for(&replay_frame(7, 100, &[bundle])),
                "voter refused a {name} anchored at the replay frame"
            );
        }
        quil_execution::config_replay::set_config_replay_frame_for_thread(None);
    }

    /// Once a voter's GLOBAL head reached the owner key frame it refuses a
    /// proposal anchored before it that carries a hypergraph or compute
    /// deploy naming an owner, in any bundle: execution would store the
    /// deploy without its owner. It votes for the same deploy anchored at
    /// the frame and, whatever the anchor, for anything else.
    #[test]
    fn a_stale_anchor_deploys_no_application_without_its_owner() {
        use quil_execution::compute_intrinsic::config::{ComputeConfiguration, ComputeDeploy};
        use quil_execution::hypergraph_intrinsic::types::{
            HypergraphConfiguration, HypergraphDeploy,
        };
        const REASON: &str = "frame deploys without the owner";
        // Only the owner key frame lies past the anchors here.
        quil_execution::config_replay::set_config_replay_frame_for_thread(Some(0));
        quil_execution::owner_key::set_owner_key_frame_for_thread(Some(100));
        let voter = ReplayVoter::new();
        let deploys = |owner_public_key: Vec<u8>| {
            let hypergraph = HypergraphDeploy {
                config: Some(HypergraphConfiguration {
                    read_public_key: vec![0x11; 1158],
                    write_public_key: vec![0x22; 897],
                    owner_public_key: owner_public_key.clone(),
                }),
                rdf_schema: b"schema".to_vec(),
            };
            let compute = ComputeDeploy {
                config: ComputeConfiguration {
                    read_public_key: vec![0x11; 1158],
                    write_public_key: vec![0x22; 897],
                    owner_public_key,
                }
                .to_canonical_bytes()
                .unwrap(),
                rdf_schema: b"schema".to_vec(),
            };
            [
                ("hypergraph", hypergraph.to_canonical_bytes().unwrap()),
                ("compute", compute.to_canonical_bytes().unwrap()),
            ]
        };
        let execute = replay_bundle(replay_free_execute());
        for (name, op) in deploys(vec![0x33; 897]) {
            let bundles = [execute.clone(), replay_bundle(op)];
            assert!(
                !voter.votes_unless(&replay_frame(7, 99, &bundles), REASON),
                "OWNER-STALE-ANCHOR: a voter took a {name} deploy that loses its owner"
            );
            assert!(
                voter.votes_unless(&replay_frame(7, 100, &bundles), REASON),
                "OWNER-AT-FRAME: a voter refused a {name} deploy anchored at the frame"
            );
        }
        let [_, _, _, _, _, (_, update)] = configuration_ops();
        let [(_, ownerless), (_, ownerless_compute)] = deploys(Vec::new());
        let others = [
            execute,
            replay_bundle(ownerless),
            replay_bundle(ownerless_compute),
            replay_bundle(update),
        ];
        assert!(
            voter.votes_unless(&replay_frame(7, 99, &others), REASON),
            "OWNER-OTHERS: a voter refused a stale anchor without a deploy naming an owner"
        );
        quil_execution::owner_key::set_owner_key_frame_for_thread(None);
        quil_execution::config_replay::set_config_replay_frame_for_thread(None);
    }

    /// A voter reads every bundle of a stale-anchored proposal: a deploy or
    /// update in any one of them refuses it.
    #[test]
    fn a_configuration_op_in_any_bundle_of_a_stale_frame_is_refused() {
        quil_execution::config_replay::set_config_replay_frame_for_thread(Some(100));
        let voter = ReplayVoter::new();
        let execute = replay_bundle(replay_free_execute());
        let [_, _, _, (_, update), ..] = configuration_ops();
        let update = replay_bundle(update);
        assert!(
            voter.votes_for(&replay_frame(
                7,
                99,
                &[execute.clone(), execute.clone(), execute.clone()]
            )),
            "voter refused a stale-anchored frame whose bundles carry no deploy or update"
        );
        assert!(
            !voter.votes_for(&replay_frame(
                7,
                99,
                &[execute.clone(), update.clone(), execute.clone()]
            )),
            "a deploy or update in a stale frame's middle bundle was replayed"
        );
        assert!(
            !voter.votes_for(&replay_frame(7, 99, &[execute.clone(), execute, update])),
            "a deploy or update in a stale frame's last bundle was replayed"
        );
        quil_execution::config_replay::set_config_replay_frame_for_thread(None);
    }

    /// Without a GLOBAL anchor a voter judges a proposal by its own number,
    /// as execution does: past the replay frame it refuses an unanchored
    /// one numbered before it that carries an update, and votes for one
    /// carrying none or numbered at the replay frame.
    #[test]
    fn an_unanchored_proposal_is_judged_by_its_own_number_for_config_replay() {
        quil_execution::config_replay::set_config_replay_frame_for_thread(Some(100));
        // From the required-anchor epoch an unanchored proposal is refused
        // before this check.
        quil_types::consensus::set_required_anchor_epoch_for_thread(Some(u64::MAX));
        let voter = ReplayVoter::new();
        let [_, (_, update), ..] = configuration_ops();
        let update = replay_bundle(update);
        let execute = replay_bundle(replay_free_execute());
        assert!(
            !voter.votes_for(&replay_frame(99, 0, std::slice::from_ref(&update))),
            "an unanchored frame numbered before the replay frame replayed a configuration update"
        );
        assert!(
            voter.votes_for(&replay_frame(99, 0, &[execute])),
            "voter refused an unanchored frame without a deploy or update"
        );
        assert!(
            voter.votes_for(&replay_frame(100, 0, &[update])),
            "voter refused an unanchored frame numbered at the replay frame"
        );
        quil_types::consensus::set_required_anchor_epoch_for_thread(None);
        quil_execution::config_replay::set_config_replay_frame_for_thread(None);
    }

    /// Under the process default, which is mainnet's, sync accepts a frame
    /// whose fee vote lies outside the bounds when it is anchored at the GLOBAL
    /// frame before the bound frame, and refuses it anchored at the bound
    /// frame; a vote inside the bounds passes at both.
    #[test]
    fn the_fee_vote_bound_starts_at_the_mainnet_frame_by_default() {
        use quil_types::store::ClockStore as _;
        const BOUND: u64 = 1_097_280;
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        for number in [BOUND - 1, BOUND] {
            let frame = quil_types::proto::global::GlobalFrame {
                header: Some(quil_types::proto::global::GlobalFrameHeader {
                    frame_number: number,
                    output: vec![number as u8; 516],
                    ..Default::default()
                }),
                ..Default::default()
            };
            let txn = clock.new_transaction(false).unwrap();
            clock.put_global_clock_frame(&frame, txn.as_ref()).unwrap();
            txn.commit().unwrap();
        }
        let validator = BlsAppFrameValidator::new(
            Arc::new(crate::test_support::TestProverRegistry::default()),
            Arc::new(quil_crypto::FalconKeyConstructor),
            Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
        )
        .with_clock_store(clock.clone());
        let frame = |anchor: u64, vote: u64| {
            let mut header = quil_types::proto::global::FrameHeader {
                address: vec![1; 32],
                frame_number: 7,
                rank: 43,
                parent_selector: vec![7; 32],
                state_roots: vec![vec![0; 32]; 4],
                global_frame_number: anchor,
                timestamp: 1_000,
                fee_multiplier_vote: vote,
                ..Default::default()
            };
            header.output = quil_crypto::porep::deterministic_app_frame_output(
                &header.parent_selector,
                &header.requests_root,
                &header.state_roots,
                &quil_crypto::porep::derive_storage_beacon(anchor, &[anchor as u8; 516]),
                header.frame_number,
                header.rank,
                &header.prover,
                header.difficulty,
                header.fee_multiplier_vote,
                header.timestamp,
                &header.storage_attestation_root,
                0,
                &header.settlements,
                &header.accumulator,
                &header.spends,
            );
            AppShardFrame {
                header: Some(header),
                ..Default::default()
            }
        };
        for vote in [90, 100, 110] {
            for anchor in [BOUND - 1, BOUND] {
                assert!(
                    validator
                        .validate_linked_without_storage(&frame(anchor, vote))
                        .unwrap(),
                    "vote {vote} anchored at {anchor}"
                );
            }
        }
        for vote in [0, 89, 111, u64::MAX] {
            assert!(
                validator
                    .validate_linked_without_storage(&frame(BOUND - 1, vote))
                    .unwrap(),
                "vote {vote} before the bound frame"
            );
            let refused = validator
                .validate_linked_without_storage(&frame(BOUND, vote))
                .expect_err("sync accepted a frame voting out of bounds at the bound frame")
                .to_string();
            assert!(refused.contains("fee multiplier vote"), "{refused}");
        }
    }

    /// A voter whose latest GLOBAL frame is in the required-anchor epoch
    /// refuses a proposal that names no GLOBAL anchor: GLOBAL would refuse
    /// the frame. Before the epoch it votes as before. While its store fails
    /// to give its latest GLOBAL frame, it cannot tell whether the epoch, or
    /// the frame of any other rule voters judge by it, is reached, and refuses.
    /// Control: `QUIL_MUTATION_LATEST_GLOBAL_READ_ERROR_IS_NONE`.
    #[test]
    fn a_proposal_without_a_global_anchor_is_refused_from_the_required_anchor_epoch() {
        use quil_types::store::ClockStore as _;
        quil_types::consensus::set_required_anchor_epoch_for_thread(Some(10));
        let first = 10 * quil_types::consensus::epoch_length_frames();
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let put_global = |number: u64| {
            let frame = quil_types::proto::global::GlobalFrame {
                header: Some(quil_types::proto::global::GlobalFrameHeader {
                    frame_number: number,
                    output: vec![number as u8; 516],
                    ..Default::default()
                }),
                ..Default::default()
            };
            let txn = clock.new_transaction(false).unwrap();
            clock.put_global_clock_frame(&frame, txn.as_ref()).unwrap();
            txn.commit().unwrap();
        };
        put_global(first - 1);
        let filter = vec![1; 32];
        let proposer = AppSeamProposer::new(
            Arc::new(NoProposal),
            Arc::new(
                BlsAppFrameValidator::new(
                    Arc::new(crate::test_support::TestProverRegistry::default()),
                    Arc::new(quil_crypto::FalconKeyConstructor),
                    Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
                )
                .with_clock_store(clock.clone()),
            ),
            Arc::new(|_| unreachable!()),
            filter.clone(),
            Some(Arc::new(|_| Ok(()))),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        let liveness = Arc::new(Liveness::default());
        let proposer = proposer.with_liveness(Some(liveness.clone()));
        proposer.note_frame(digest_from_identity([7; 32]), 6);
        let mut header = quil_types::proto::global::FrameHeader {
            address: filter,
            frame_number: 7,
            rank: 43,
            parent_selector: vec![7; 32],
            state_roots: vec![vec![0; 32]; 4],
            ..Default::default()
        };
        header.output = quil_crypto::porep::deterministic_app_frame_output(
            &header.parent_selector,
            &header.requests_root,
            &header.state_roots,
            &quil_crypto::porep::derive_storage_beacon(0, &[]),
            header.frame_number,
            header.rank,
            &header.prover,
            header.difficulty,
            header.fee_multiplier_vote,
            header.timestamp,
            &header.storage_attestation_root,
            0,
            &header.settlements,
            &header.accumulator,
            &header.spends,
        );
        let frame = AppShardFrame {
            header: Some(header),
            ..Default::default()
        };
        let digest = app_frame_digest(&frame).unwrap();
        let parent = digest_from_identity([7; 32]);
        assert!(
            proposer.verify(43, parent, digest, Some(encode_app_frame(&frame))),
            "before the epoch"
        );
        put_global(first);
        let unreadable = quil_store::testing::UnreadableValue::new(
            &db.inner(),
            &quil_store::encoding::clock_global_latest_index(),
        );
        assert!(
            !proposer.verify(43, parent, digest, Some(encode_app_frame(&frame))),
            "RULES-SKIPPED: a voter that cannot read its latest GLOBAL frame voted"
        );
        liveness.settle(Step::Verify, 43, false);
        assert_eq!(
            liveness.decisions().refused.get(RECORDS_UNREADABLE),
            Some(&1)
        );
        unreadable.repair();
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let installed = logs.install();
        for _ in 0..5 {
            assert!(!proposer.verify(43, parent, digest, Some(encode_app_frame(&frame))));
        }
        drop(installed);
        liveness.settle(Step::Verify, 43, false);
        assert_eq!(
            liveness
                .decisions()
                .refused
                .get("frame names no GLOBAL anchor"),
            Some(&1)
        );
        let refusals = logs.lines_with("it names no GLOBAL anchor");
        assert_eq!(
            refusals.len(),
            1,
            "UNBOUNDED-WARN shard refusal: {refusals:?}"
        );
        quil_types::consensus::set_required_anchor_epoch_for_thread(None);
    }

    /// A proposal anchored one or two GLOBAL frames past this node's latest
    /// waits for the anchor rather than being refused; once it arrives the
    /// proposal is checked as usual. Further ahead, or a hole below the head,
    /// is refused, naming the frame and this node's latest.
    #[test]
    fn a_proposal_anchored_just_ahead_waits_for_its_global_frame() {
        use quil_cw_consensus::adapters::{GlobalProposer as _, ProposalContext};
        use quil_types::store::ClockStore as _;
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let put_global = |number: u64| {
            let frame = quil_types::proto::global::GlobalFrame {
                header: Some(quil_types::proto::global::GlobalFrameHeader {
                    frame_number: number,
                    output: vec![number as u8; 516],
                    ..Default::default()
                }),
                ..Default::default()
            };
            let txn = clock.new_transaction(false).unwrap();
            clock.put_global_clock_frame(&frame, txn.as_ref()).unwrap();
            txn.commit().unwrap();
        };
        for number in [5, 7, 8, 9, 10] {
            put_global(number);
        }
        let filter = vec![1; 32];
        let validator = Arc::new(
            BlsAppFrameValidator::new(
                Arc::new(crate::test_support::TestProverRegistry::default()),
                Arc::new(quil_crypto::FalconKeyConstructor),
                Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            )
            .with_clock_store(clock.clone()),
        );
        let proposer = AppSeamProposer::new(
            Arc::new(NoProposal),
            validator.clone(),
            Arc::new(|_| unreachable!()),
            filter.clone(),
            Some(Arc::new(|_| Ok(()))),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        proposer.note_frame(digest_from_identity([7; 32]), 6);
        let proposal = |anchor: u64| {
            let frame = AppShardFrame {
                header: Some(quil_types::proto::global::FrameHeader {
                    address: filter.clone(),
                    frame_number: 7,
                    rank: 43,
                    parent_selector: vec![7; 32],
                    state_roots: vec![vec![0; 32]; 4],
                    global_frame_number: anchor,
                    output: vec![3; 32],
                    ..Default::default()
                }),
                ..Default::default()
            };
            let context = ProposalContext {
                epoch: 0,
                view: 43,
                parent_view: 42,
                parent: digest_from_identity([7; 32]),
                leader: None,
            };
            (
                frame.clone(),
                context,
                app_frame_digest(&frame).unwrap(),
                Some(encode_app_frame(&frame)),
            )
        };
        for anchor in [11, 12] {
            let (_, context, digest, bytes) = proposal(anchor);
            assert_eq!(
                proposer.verify_or_defer(context, digest, bytes),
                Err(ANCHOR_DEFER.into()),
                "anchor {anchor}"
            );
        }
        for anchor in [13, 6] {
            let (frame, context, digest, bytes) = proposal(anchor);
            assert_eq!(
                proposer.verify_or_defer(context, digest, bytes),
                Ok(false),
                "anchor {anchor}"
            );
            let error = validator.validate_proposal(&frame).unwrap_err().to_string();
            assert!(
                error.contains(&format!("anchored global frame {anchor} unavailable"))
                    && error.contains("latest local global frame: 10"),
                "{error}"
            );
        }
        put_global(11);
        let (frame, context, digest, bytes) = proposal(11);
        assert_eq!(validator.missing_global_anchor(&frame), None);
        assert!(
            proposer.verify_or_defer(context, digest, bytes).is_ok(),
            "checked once it arrives"
        );
    }

    #[test]
    fn unknown_parent_does_not_fall_back_to_genesis() {
        let proposer = AppSeamProposer::new(
            Arc::new(NoProposal),
            Arc::new(BlsAppFrameValidator::new(
                Arc::new(crate::test_support::TestProverRegistry::default()),
                Arc::new(quil_crypto::FalconKeyConstructor),
                Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            )),
            Arc::new(|_| unreachable!()),
            vec![1; 32],
            Some(Arc::new(|_| Ok(()))),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        proposer.note_frame(digest_from_identity([1; 32]), 0);
        assert!(proposer.propose(1, digest_from_identity([2; 32])).is_none());
        let store = BlockStore::new();
        let frame = AppShardFrame {
            header: Some(quil_types::proto::global::FrameHeader {
                address: vec![1; 32],
                frame_number: 7,
                output: vec![3; 32],
                ..Default::default()
            }),
            ..Default::default()
        };
        proposer.recover_head(&store, &frame).unwrap();
        let digest = app_frame_digest(&frame).unwrap();
        assert_eq!(proposer.block_meta.lock().unwrap().get(&digest), Some(&7));
        assert_eq!(
            store.get_with_verification(&digest),
            Some((encode_app_frame(&frame), false))
        );
        let mut wrong_shard = frame;
        wrong_shard.header.as_mut().unwrap().address = vec![2; 32];
        assert!(proposer.recover_head(&store, &wrong_shard).is_err());
    }

    #[test]
    fn app_committee_builds_and_scopes_by_shard() {
        // This node + 2 other shard members.
        let me = quil_crypto::FalconSigner::generate();
        let others: Vec<quil_crypto::FalconSigner> = (0..2)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let mut members: Vec<Vec<u8>> = others.iter().map(|s| s.public_key().to_vec()).collect();
        members.push(me.public_key().to_vec());

        let app_a = vec![0xAAu8; 32];
        let (_scheme, peers) =
            build_app_committee(&members, me.private_key(), me.public_key(), &app_a)
                .expect("app committee builds");
        assert_eq!(peers.len(), 3);

        // A different shard address yields a distinct domain (scheme differs),
        // but the same member set → same peer set.
        let app_b = vec![0xBBu8; 32];
        let (_scheme_b, peers_b) =
            build_app_committee(&members, me.private_key(), me.public_key(), &app_b)
                .expect("app committee builds for shard B");
        assert_eq!(peers_b.len(), 3);

        // A node not in the active set cannot build a signer.
        let outsider = quil_crypto::FalconSigner::generate();
        assert!(build_app_committee(
            &members,
            outsider.private_key(),
            outsider.public_key(),
            &app_a,
        )
        .is_none());
    }

    /// A vote the handoff proposer defers (its parent read withheld while a
    /// GLOBAL state sync installs) stays deferred through the seal wrapper,
    /// and the end of its patience reaches the proposer. The wrapper used to
    /// check such a vote at once, refusing it.
    #[test]
    fn the_seal_wrapper_passes_a_deferred_vote_and_its_end_through() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Deferring(AtomicUsize);
        impl GlobalProposer for Deferring {
            fn propose(&self, _: u64, _: Digest) -> Option<(Digest, Vec<u8>)> {
                None
            }
            fn verify(&self, _: u64, _: Digest, _: Digest, _: Option<Vec<u8>>) -> bool {
                false
            }
            fn verify_or_defer(
                &self,
                _: ProposalContext,
                _: Digest,
                _: Option<Vec<u8>>,
            ) -> std::result::Result<bool, Deferral> {
                Err(std::time::Duration::from_millis(250).into())
            }
            fn verify_patience_ran_out(&self, _: ProposalContext, _: std::time::Duration) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let wrapper = PersistingSeals {
            inner: Deferring(AtomicUsize::new(0)),
            bodies: None,
        };
        let context = ProposalContext {
            epoch: 1,
            view: 2,
            parent_view: 1,
            parent: digest_from_identity([0; 32]),
            leader: None,
        };
        let digest = digest_from_identity([1; 32]);
        assert!(
            wrapper
                .verify_or_defer(context, digest, Some(b"DATA".to_vec()))
                .is_err(),
            "a deferral of the wrapped proposer was refused at once"
        );
        wrapper.verify_patience_ran_out(context, quil_cw_consensus::adapters::VERIFY_PATIENCE);
        assert_eq!(
            wrapper.inner.0.load(Ordering::SeqCst),
            1,
            "the end of a vote's patience did not reach the wrapped proposer"
        );
    }

    /// A synced write that holds a consensus host over a second is warned of
    /// by its site and frame; a quick one is not, and both return the write's
    /// result.
    #[test]
    fn a_slow_consensus_write_is_warned_of() {
        #[derive(Clone, Default)]
        struct Lines(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logged = |site: &'static str, held: std::time::Duration| {
            let lines = Lines::default();
            let writer = lines.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::WARN)
                .with_writer(move || writer.clone())
                .finish();
            let written = tracing::subscriber::with_default(subscriber, || {
                timed_write(site, 41, 512, || {
                    std::thread::sleep(held);
                    7
                })
            });
            assert_eq!(written, 7);
            let text = lines.0.lock().unwrap().clone();
            String::from_utf8(text).unwrap()
        };
        let slow = logged(
            "a slow test write",
            SLOW_WRITE + std::time::Duration::from_millis(50),
        );
        assert!(
            slow.contains("waited over 1 s for a synced write")
                && slow.contains("a slow test write")
                && slow.contains("frame=41"),
            "no warning of a slow consensus write: {slow}"
        );
        // Not timed at zero: a loaded machine may hold any write a while, but
        // not for a second.
        assert_eq!(logged("a quick test write", std::time::Duration::ZERO), "");
    }
}
