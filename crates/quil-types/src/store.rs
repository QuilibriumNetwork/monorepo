use crate::error::{QuilError, Result};
use crate::proto;
use num_bigint::BigInt;

// ---------------------------------------------------------------------------
// Core KV abstractions
// ---------------------------------------------------------------------------

/// Opaque process-local identity of one backing database or execution overlay.
/// It keeps the owner alive but grants no read/write access. Equal identities
/// name the same allocation, not merely the same path or on-disk contents.
#[derive(Clone)]
pub struct BackingStoreIdentity(std::sync::Arc<dyn std::any::Any + Send + Sync>);

impl BackingStoreIdentity {
    pub fn of<T: std::any::Any + Send + Sync>(owner: &std::sync::Arc<T>) -> Self {
        Self(owner.clone())
    }
}

impl PartialEq for BackingStoreIdentity {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for BackingStoreIdentity {}

/// One ancillary record staged with an execution frame. `None` deletes the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordMutation {
    pub key: Vec<u8>,
    pub value: Option<Vec<u8>>,
}

/// Maximum distinct addresses in a local-cache adoption notification. Journals
/// may retain fewer keys when execution metadata headroom is smaller.
pub const LOCAL_VERTEX_COMMIT_KEYS_LIMIT: usize = 16_384;

/// Optional local-cache notification after a successful durable CRDT commit:
/// the committed vertex-adds blobs, then the execution records it wrote.
/// The callback must not block, perform I/O, or reenter the CRDT. Dropped
/// notifications are permitted: consumers must validate/rebuild their caches.
pub trait LocalVertexCommitObserver: Send + Sync {
    fn committed<'a>(&self, vertices: &mut dyn std::iter::Iterator<Item = (&'a [u8], &'a [u8])>);
    /// Addresses whose vertex-remove tombstones became durable. Kept separate
    /// from adds blobs so existing observers never interpret a removal as data.
    fn removed<'a>(&self, _keys: &mut dyn std::iter::Iterator<Item = &'a [u8]>) {}
    /// Immutable app domains for keys-only notifications after atomic adoption.
    /// Captured once per journal, so private commits invoke no observer code.
    /// Empty by default: legacy observers allocate no journal and retain their
    /// committed-payload behavior. Must not block, perform I/O, or reenter the
    /// CRDT, and must return the same domains for this observer's lifetime.
    fn execution_key_domains(&self) -> &'static [[u8; 32]] {
        &[]
    }
    /// Changed vertex addresses (adds and removes) after canonical adoption.
    /// Only opted-in apps are included. No payloads or tentative execution
    /// records are replayed as legacy `committed` notifications.
    fn committed_keys(&self, _keys: Vec<[u8; 64]>) {
        self.invalidated();
    }
    fn watches_sync(&self, _app: &[u8]) -> bool {
        false
    }
    fn invalidated(&self) {}
}

/// A database's open point-in-time snapshots. Each keeps every key version
/// deleted or overwritten after it on disk until released.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpenSnapshots {
    pub count: u64,
    /// Age of the oldest in seconds; 0 with none.
    pub oldest_age_secs: u64,
}

/// Local, rebuildable QCT3 witness index. GLOBAL execution records also use
/// ASCII keys beginning with `quil/` but live outside this namespace.
pub const LOCAL_WITNESS_INDEX_PREFIX: &[u8] = b"quil/local/qct3-witness/v3/";

/// The size and free space of the filesystem holding a database's files.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskSpace {
    pub total_bytes: u64,
    /// What an unprivileged writer may still use.
    pub free_bytes: u64,
}

/// What a database's live blob files take: the large values it keeps
/// beside its table files rather than in them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlobFileBytes {
    /// Bytes of the live blob files.
    pub live: u64,
    /// Of those, the bytes of values no table file reads any more: what
    /// blob garbage collection frees, or deleting a file wholly garbage.
    pub garbage: u64,
}

/// Low-level key-value database interface (Pebble in Go, RocksDB in Rust).
pub trait KvDb: Send + Sync {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;
    /// Show `key`'s value to `read` where the store keeps it, without
    /// copying it out where the store allows (RocksDB pins it); whether the
    /// key exists. For values too large to copy.
    fn get_with(&self, key: &[u8], read: &mut dyn FnMut(&[u8])) -> Result<bool> {
        Ok(self.get(key)?.map(|value| read(&value)).is_some())
    }
    fn set(&self, key: &[u8], value: &[u8]) -> Result<()>;
    fn delete(&self, key: &[u8]) -> Result<()>;
    fn new_batch(&self, indexed: bool) -> Result<Box<dyn Transaction>>;
    /// Atomically write only the declared two-byte key prefixes. Coordinated
    /// stores keep these writes independent of execution branches which never
    /// touched those prefixes; branches that did touch them still conflict.
    /// Other stores retain ordinary transaction semantics. Validate the entire
    /// batch before writing, including on stores without a conflict ledger.
    fn write_disjoint(
        &self,
        prefixes: &'static [[u8; 2]],
        mutations: &[RecordMutation],
    ) -> Result<()> {
        if mutations.iter().any(|m| {
            m.key
                .get(..2)
                .is_none_or(|prefix| !prefixes.iter().any(|p| p.as_slice() == prefix))
        }) {
            return Err(QuilError::Store(
                "disjoint write outside declared prefixes".into(),
            ));
        }
        if mutations.is_empty() {
            return Ok(());
        }
        let batch = self.new_batch(false)?;
        for mutation in mutations {
            match &mutation.value {
                Some(value) => batch.set(&mutation.key, value)?,
                None => batch.delete(&mutation.key)?,
            }
        }
        batch.commit()
    }

    /// An unindexed batch for extending the local witness index. Stores that
    /// track conflicts can check and record its complete key namespace.
    /// Other stores use an ordinary atomic batch.
    fn new_witness_index_batch(&self) -> Result<Box<dyn Transaction>> {
        self.new_batch(false)
    }
    fn new_iter(&self, lower: &[u8], upper: &[u8]) -> Result<Box<dyn Iterator>>;
    /// At most `limit` keys in ascending order from `[lower, upper)`. Values
    /// are not needed; persistent adapters should avoid materializing them.
    fn key_page(&self, lower: &[u8], upper: &[u8], limit: usize) -> Result<Vec<Vec<u8>>> {
        if lower >= upper || limit == 0 {
            return Ok(Vec::new());
        }
        let mut iter = self.new_iter(lower, upper)?;
        let mut keys = Vec::new();
        let mut valid = iter.first();
        while valid && keys.len() < limit {
            keys.push(iter.key().to_vec());
            valid = iter.next();
        }
        iter.close()?;
        Ok(keys)
    }
    /// The first key in `[lower, upper)`, or `None`: a probe of a range
    /// whose values are too large to read, which RocksDB answers without
    /// reading them out. Elsewhere through [`Self::new_iter`], which may
    /// read the whole range.
    fn first_key_in(&self, lower: &[u8], upper: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut iter = self.new_iter(lower, upper)?;
        let key = iter.first().then(|| iter.key().to_vec());
        iter.close()?;
        Ok(key)
    }
    fn compact(&self, start: &[u8], end: &[u8], parallelize: bool) -> Result<()>;
    /// Compact `[start, end)` through the bottommost level, without holding
    /// off automatic compactions, when a live file overlapping it is at
    /// least `min_file_bytes`: deleted values there stop taking space and
    /// stop being read by lookups of keys beside them. Whether it ran.
    fn compact_reclaiming(&self, start: &[u8], end: &[u8], min_file_bytes: u64) -> Result<bool> {
        let _ = min_file_bytes;
        self.compact(start, end, false).map(|()| true)
    }
    /// Whether [`Self::compact_reclaiming`] would compact: a live file
    /// overlapping `[start, end)` is at least `min_file_bytes`.
    fn holds_file_of(&self, start: &[u8], end: &[u8], min_file_bytes: u64) -> Result<bool> {
        let _ = (start, end, min_file_bytes);
        Ok(true)
    }
    /// Whether a live file of at least `min_file_bytes` starts before
    /// `lower` and ends at or past `upper`, told without reading any: a
    /// lookup of an absent key between the two may read the value stored
    /// before them there, whatever its size. `false` where the store keeps
    /// no such files.
    fn holds_file_spanning(&self, lower: &[u8], upper: &[u8], min_file_bytes: u64) -> Result<bool> {
        let _ = (lower, upper, min_file_bytes);
        Ok(false)
    }
    /// Whether `key` may be stored, told without reading any of the store's
    /// files, for a value too large to read by surprise: `false` only where
    /// it is not. `true` where the store cannot tell.
    fn may_hold_key(&self, key: &[u8]) -> Result<bool> {
        let _ = key;
        Ok(true)
    }
    /// [`Self::compact_reclaiming`] of `[start, end)` that also moves the
    /// live values its keys read out of every blob file, not only the
    /// oldest: a blob file only those keys read then holds nothing live
    /// and is deleted, its garbage with it. It writes every such value
    /// again. Where the store keeps no blob files it is that compaction.
    fn compact_collecting_blobs(&self, start: &[u8], end: &[u8]) -> Result<bool> {
        self.compact_reclaiming(start, end, 0)
    }
    /// Bytes of the store's live table files: all of them, or with `range`
    /// `[start, end)` those whose keys overlap it (an upper bound on what the
    /// range takes: a file there may also hold keys beside it). `0` where
    /// the store keeps no table files.
    fn live_file_bytes(&self, range: Option<(&[u8], &[u8])>) -> Result<u64> {
        let _ = range;
        Ok(0)
    }
    /// Bytes of all the store's files, its table files' and its blob
    /// files': what it takes on disk. `0` where it keeps no files.
    fn store_file_bytes(&self) -> Result<u64> {
        self.live_file_bytes(None)
    }
    /// What the store's live blob files take, or `None` where it keeps
    /// none: its values then all lie in its table files.
    fn blob_file_bytes(&self) -> Result<Option<BlobFileBytes>> {
        Ok(None)
    }
    fn compact_all(&self) -> Result<()>;
    /// Write the store's write-ahead log to disk and wait until it is
    /// there: writes made without a sync before it then do not wait for
    /// the next synced commit to take them. Nothing where the store keeps
    /// no log.
    fn sync_wal(&self) -> Result<()> {
        Ok(())
    }
    fn close(&self) -> Result<()>;
    fn delete_range(&self, start: &[u8], end: &[u8]) -> Result<()>;
    /// Approximate bytes of process memory this DB instance holds (block
    /// cache + memtables + table-reader index/filter blocks). Used by memory
    /// diagnostics to attribute RSS to RocksDB — especially worker DBs, which
    /// run in separate threads invisible to the master's structural snapshot.
    /// Default `0` for non-RocksDB (in-memory / test) impls.
    fn approximate_memory_bytes(&self) -> u64 {
        0
    }
    /// Open point-in-time snapshots, for diagnostics. `None` where the store
    /// does not track them (in-memory / test impls).
    fn open_snapshots(&self) -> Option<OpenSnapshots> {
        None
    }
    /// The filesystem holding the store's files, as it is now. `None`
    /// where the store keeps no files or it cannot be read.
    fn disk_space(&self) -> Option<DiskSpace> {
        None
    }
}

/// Batch/transaction abstraction over the KV store.
pub trait Transaction: Send + std::any::Any {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;
    fn set(&self, key: &[u8], value: &[u8]) -> Result<()>;
    /// Attribute a conflicting database write to the committing operation.
    #[track_caller]
    fn commit(self: Box<Self>) -> Result<()>;
    fn delete(&self, key: &[u8]) -> Result<()>;
    fn abort(self: Box<Self>) -> Result<()>;
    fn new_iter(&self, lower: &[u8], upper: &[u8]) -> Result<Box<dyn Iterator>>;
    fn delete_range(&self, lower: &[u8], upper: &[u8]) -> Result<()>;
    /// Downcast hook: concrete impls (e.g. `RocksTxn`) that expose a
    /// `rocksdb::WriteBatch` return `self` via `Any` so store impls
    /// can batch writes into the backing batch rather than going
    /// straight to the DB. No-op txn types (MemStore, NoopTxn) should
    /// also return `self` here; it's the caller's job to inspect the
    /// concrete type.
    fn as_any(&self) -> &dyn std::any::Any;
}

/// Forward/reverse iterator over KV ranges.
pub trait Iterator: Send {
    fn key(&self) -> &[u8];
    fn value(&self) -> &[u8];
    fn first(&mut self) -> bool;
    fn next(&mut self) -> bool;
    fn prev(&mut self) -> bool;
    fn valid(&self) -> bool;
    fn close(&mut self) -> Result<()>;
    fn seek_lt(&mut self, target: &[u8]) -> bool;
    fn seek_ge(&mut self, target: &[u8]) -> bool;
    fn last(&mut self) -> bool;
}

// ---------------------------------------------------------------------------
// Shard info
// ---------------------------------------------------------------------------

/// Metadata about an application shard.
#[derive(Debug, Clone)]
pub struct ShardInfo {
    pub shard_key: Vec<u8>,
    pub prefix: Vec<u32>,
    pub size: Vec<u8>,
    pub data_shards: u64,
    pub commitment: Vec<Vec<u8>>,
}

/// The kind of a staged shard topology change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShardChangeKind {
    /// Parent shard splits into the listed child sub-shards.
    Split,
    /// The listed child sub-shards merge back into the parent.
    Merge,
}

/// A staged (epoch-aligned) shard topology change. A split/merge proposed in
/// epoch E is recorded as pending and only flips the live topology at the E+2
/// boundary (`effective_epoch`), keeping committee membership frozen within an
/// epoch. Recorded deterministically by every node that materializes the op, so
/// the shards store stays consistent across the network. See
/// `[[epoch-aligned-lifecycle-design]]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingShardChange {
    pub kind: ShardChangeKind,
    /// The parent shard address (split source / merge target).
    pub parent: Vec<u8>,
    /// The child sub-shard addresses (split targets / merge sources).
    pub children: Vec<Vec<u8>>,
    /// The epoch at which the change takes effect (= epoch_for_frame(proposed)+2).
    pub effective_epoch: u64,
    /// The frame the op was materialized at (for diagnostics / ordering).
    pub proposed_frame: u64,
}

impl PendingShardChange {
    /// True when this pending change touches the given shard address — either as
    /// the parent or one of the children. Used by the join-freeze gate: a join
    /// targeting a shard with a pending change (between E and E+2) is rejected
    /// because the shard's existence/identity is about to change.
    pub fn affects_shard(&self, shard: &[u8]) -> bool {
        self.parent == shard || self.children.iter().any(|c| c == shard)
    }
}

// ---------------------------------------------------------------------------
// Domain-specific stores
// ---------------------------------------------------------------------------

/// The result of MATERIALIZING one request bundle in a finalized frame.
/// A frame carries every structurally-valid bundle, but that does not mean the
/// bundle's op actually applied — it may fail signature validation or execution.
/// Recorded per bundle (in frame order) so the explorer can show whether each
/// request took effect. Deterministic across nodes (same frame → same outcomes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestStatus {
    /// `process_message` succeeded — the op applied.
    Succeeded,
    /// Failed signature / PoP / protocol validation before execution.
    Rejected,
    /// Passed validation but `process_message` returned an error.
    Failed,
    /// Structurally unusable (canonical-encode failure / too short).
    Skipped,
}

impl RequestStatus {
    pub fn as_u8(&self) -> u8 {
        match self {
            RequestStatus::Succeeded => 0,
            RequestStatus::Rejected => 1,
            RequestStatus::Failed => 2,
            RequestStatus::Skipped => 3,
        }
    }
    pub fn from_u8(b: u8) -> Self {
        match b {
            1 => RequestStatus::Rejected,
            2 => RequestStatus::Failed,
            3 => RequestStatus::Skipped,
            _ => RequestStatus::Succeeded,
        }
    }
    /// Lowercase wire name for the explorer JSON.
    pub fn name(&self) -> &'static str {
        match self {
            RequestStatus::Succeeded => "succeeded",
            RequestStatus::Rejected => "rejected",
            RequestStatus::Failed => "failed",
            RequestStatus::Skipped => "skipped",
        }
    }
}

/// One bundle's materialization outcome: status + a short reason (empty for
/// `Succeeded`/`Skipped`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestOutcome {
    pub status: RequestStatus,
    pub error: String,
}

/// Clock/frame storage.
/// A prepared local cache change. Acquire all fallible locks before the durable
/// execution batch; adoption performs no I/O and must not reenter the store.
/// Retain the guard until all related execution metadata has been adopted.
pub trait ExecutionPublicationObserver {
    fn adopt(&mut self);
}

pub trait ClockStore: Send + Sync {
    /// Process-local backing storage identity for constructing execution contexts.
    fn backing_store_identity(&self) -> Option<BackingStoreIdentity> {
        None
    }

    fn prepare_execution_publication(&self) -> Result<Box<dyn ExecutionPublicationObserver + '_>> {
        Err(QuilError::ExecutionUnavailable(
            "clock does not support canonical execution publication".into(),
        ))
    }

    fn new_transaction(&self, indexed: bool) -> Result<Box<dyn Transaction>>;

    // Global frames
    fn get_latest_global_clock_frame(&self) -> Result<proto::global::GlobalFrame>;
    /// The latest global frame's header alone, for a reader that needs no
    /// request bundle: a view bounded at an anchor held only as a header
    /// has it when it has no whole frame there.
    fn get_latest_global_clock_frame_header(&self) -> Result<proto::global::GlobalFrameHeader> {
        self.get_latest_global_clock_frame()?.header.ok_or_else(|| {
            crate::error::QuilError::NotFound("latest global frame has no header".into())
        })
    }
    fn get_earliest_global_clock_frame(&self) -> Result<proto::global::GlobalFrame>;
    fn get_global_clock_frame(&self, frame_number: u64) -> Result<proto::global::GlobalFrame>;
    /// The canonical global frame's header alone, without its request
    /// bundles: shard-header execution reads each anchor frame's output
    /// several times, and a frame's bundles are most of its bytes.
    fn get_global_clock_frame_header(
        &self,
        frame_number: u64,
    ) -> Result<proto::global::GlobalFrameHeader> {
        self.get_global_clock_frame(frame_number)?
            .header
            .ok_or_else(|| {
                crate::error::QuilError::NotFound(format!(
                    "global frame {frame_number} has no header"
                ))
            })
    }
    #[track_caller]
    fn put_global_clock_frame(
        &self,
        frame: &proto::global::GlobalFrame,
        txn: &dyn Transaction,
    ) -> Result<()>;
    /// Store `header` as its frame's record in a store that keeps no GLOBAL
    /// request body, as a standalone worker's: the store is then marked as
    /// one, so no reader takes the record for a whole frame. Refused by a
    /// store that keeps bodies.
    fn put_global_clock_frame_header(
        &self,
        header: &proto::global::GlobalFrameHeader,
    ) -> Result<()> {
        let frame = proto::global::GlobalFrame {
            header: Some(header.clone()),
            requests: Vec::new(),
        };
        let txn = self.new_transaction(false)?;
        self.put_global_clock_frame(&frame, txn.as_ref())?;
        txn.commit()
    }
    fn put_global_clock_frame_candidate(
        &self,
        frame: &proto::global::GlobalFrame,
        txn: &dyn Transaction,
    ) -> Result<()>;
    fn get_global_clock_frame_candidate(
        &self,
        frame_number: u64,
        selector: &[u8],
    ) -> Result<proto::global::GlobalFrame>;
    /// Persist the per-bundle MATERIALIZATION outcomes for a frame (in frame
    /// order, one per `frame.requests` bundle). Written by the materializer
    /// AFTER the frame + its requests are stored. Default no-op for backends
    /// that don't record outcomes (tests / in-memory).
    fn put_global_clock_frame_outcomes(
        &self,
        _frame_number: u64,
        _outcomes: &[RequestOutcome],
    ) -> Result<()> {
        Ok(())
    }
    /// Persist the fee total (QUIL base units) of a materialized shard frame:
    /// the next proposal carries it as `FrameHeader.fee_total` and every
    /// validator recomputes it, so it must survive a restart. Default no-op.
    fn put_shard_frame_fee_total(
        &self,
        _filter: &[u8],
        _frame_number: u64,
        _fee_total: u128,
    ) -> Result<()> {
        Ok(())
    }
    /// The persisted fee total of a materialized shard frame, if recorded.
    fn get_shard_frame_fee_total(
        &self,
        _filter: &[u8],
        _frame_number: u64,
    ) -> Result<Option<u128>> {
        Ok(None)
    }
    /// Persist the settlement relay entries a materialized shard frame
    /// produced (canonical `settlement_record::encode_entries` bytes, empty
    /// for none). Later frame headers relay them. Default no-op.
    fn put_shard_frame_settlements(
        &self,
        _filter: &[u8],
        _frame_number: u64,
        _entries: &[u8],
    ) -> Result<()> {
        Ok(())
    }
    /// The persisted settlement entries of a shard frame, if recorded.
    fn get_shard_frame_settlements(
        &self,
        _filter: &[u8],
        _frame_number: u64,
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    /// Persist a materialized shard frame's accumulator record: the digest of
    /// the shard's report at that frame (empty for none), and the report bytes
    /// under that digest. Later frame headers carry the report. Default no-op.
    fn put_shard_frame_accumulator(
        &self,
        _filter: &[u8],
        _frame_number: u64,
        _digest: &[u8],
        _report: &[u8],
    ) -> Result<()> {
        Ok(())
    }
    /// The recorded accumulator-report digest of a shard frame, if recorded.
    fn get_shard_frame_accumulator(
        &self,
        _filter: &[u8],
        _frame_number: u64,
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    /// Persist the spend entries a materialized shard frame produced
    /// (`spend_relay::encode_frame_entries` bytes). Default no-op.
    fn put_shard_frame_spends(
        &self,
        _filter: &[u8],
        _frame_number: u64,
        _entries: &[u8],
    ) -> Result<()> {
        Ok(())
    }
    /// The recorded spend entries of a shard frame, if recorded.
    fn get_shard_frame_spends(
        &self,
        _filter: &[u8],
        _frame_number: u64,
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    /// The report bytes stored under `digest`, if recorded.
    fn get_shard_accumulator_report(
        &self,
        _filter: &[u8],
        _digest: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    /// Read the per-bundle materialization outcomes for a frame (empty if the
    /// frame hasn't materialized yet or the backend doesn't record them).
    fn get_global_clock_frame_outcomes(&self, _frame_number: u64) -> Result<Vec<RequestOutcome>> {
        Ok(Vec::new())
    }
    /// Returns up to `limit` candidate frames in
    /// `[min_frame_number, max_frame_number]` (any selector). Used as
    /// a fallback when the certified frame isn't available — mirrors
    /// Go's `RangeGlobalClockFrameCandidates` at
    /// `clock_store.go:RangeGlobalClockFrameCandidates`. Default
    /// implementation returns an empty vec for backends that don't
    /// store candidates; kick-verify treats that as "no fallback
    /// available" and surfaces the certified-fetch error.
    fn range_global_clock_frame_candidates(
        &self,
        _min_frame_number: u64,
        _max_frame_number: u64,
        _limit: usize,
    ) -> Result<Vec<proto::global::GlobalFrame>> {
        Ok(Vec::new())
    }
    /// The highest candidate frame in `[min_frame_number, max_frame_number]`
    /// whose header carries a finalization certificate: a frame the network
    /// finalized that this node holds durably but has not yet published
    /// canonically. Proposals and votes kept as candidates carry none, so
    /// they are never returned. `None` when there is none in the range, and
    /// for backends that don't store candidates.
    fn highest_certified_global_clock_frame_candidate(
        &self,
        _min_frame_number: u64,
        _max_frame_number: u64,
    ) -> Result<Option<proto::global::GlobalFrame>> {
        Ok(None)
    }
    fn delete_global_clock_frame_range(&self, min_frame: u64, max_frame: u64) -> Result<()>;
    fn reset_global_clock_frames(&self) -> Result<()>;

    // Global certified state
    fn get_latest_certified_global_state(&self) -> Result<proto::global::GlobalProposal>;
    fn get_earliest_certified_global_state(&self) -> Result<proto::global::GlobalProposal>;
    fn get_certified_global_state(&self, rank: u64) -> Result<proto::global::GlobalProposal>;
    fn put_certified_global_state(
        &self,
        state: &proto::global::GlobalProposal,
        txn: &dyn Transaction,
    ) -> Result<()>;

    // Quorum certificates
    fn get_latest_quorum_certificate(
        &self,
        filter: &[u8],
    ) -> Result<proto::global::QuorumCertificate>;
    fn get_quorum_certificate(
        &self,
        filter: &[u8],
        rank: u64,
    ) -> Result<proto::global::QuorumCertificate>;
    fn put_quorum_certificate(
        &self,
        qc: &proto::global::QuorumCertificate,
        txn: &dyn Transaction,
    ) -> Result<()>;

    // Timeout certificates
    fn get_latest_timeout_certificate(
        &self,
        filter: &[u8],
    ) -> Result<proto::global::TimeoutCertificate>;
    fn get_timeout_certificate(
        &self,
        filter: &[u8],
        rank: u64,
    ) -> Result<proto::global::TimeoutCertificate>;
    fn put_timeout_certificate(
        &self,
        tc: &proto::global::TimeoutCertificate,
        txn: &dyn Transaction,
    ) -> Result<()>;

    // Shard frames
    fn get_latest_shard_clock_frame(&self, filter: &[u8]) -> Result<proto::global::AppShardFrame>;
    /// The latest stored frame number of shard `filter`, without reading the
    /// frame: an application frame can be megabytes, and status queries need
    /// only its number. `None` when the shard has no frame.
    fn get_latest_shard_clock_frame_number(&self, filter: &[u8]) -> Result<Option<u64>> {
        match self.get_latest_shard_clock_frame(filter) {
            Ok(frame) => Ok(frame.header.map(|header| header.frame_number)),
            Err(crate::error::QuilError::NotFound(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }
    fn get_shard_clock_frame(
        &self,
        filter: &[u8],
        frame_number: u64,
        truncate: bool,
    ) -> Result<proto::global::AppShardFrame>;
    /// The header of shard `filter`'s frame `frame_number`, without decoding
    /// its requests: an application frame can be megabytes, and a header
    /// comparison needs none of them. `NotFound` only when no frame is
    /// stored there: a stored one without a header is damaged, an error.
    fn get_shard_clock_frame_header(
        &self,
        filter: &[u8],
        frame_number: u64,
    ) -> Result<proto::global::FrameHeader> {
        self.get_shard_clock_frame(filter, frame_number, true)?
            .header
            .ok_or_else(|| QuilError::Serialization("shard frame without a header".into()))
    }
    fn commit_shard_clock_frame(
        &self,
        filter: &[u8],
        frame_number: u64,
        selector: &[u8],
        txn: &dyn Transaction,
        backfill: bool,
    ) -> Result<()>;
    fn stage_shard_clock_frame(
        &self,
        selector: &[u8],
        frame: &proto::global::AppShardFrame,
        txn: &dyn Transaction,
    ) -> Result<()>;
    fn get_staged_shard_clock_frame(
        &self,
        filter: &[u8],
        frame_number: u64,
        parent_selector: &[u8],
        truncate: bool,
    ) -> Result<proto::global::AppShardFrame>;
    /// Store an authenticated application frame, whose output hashes to
    /// `selector`, where shard frames are served from: as
    /// [`Self::stage_shard_clock_frame`] then [`Self::commit_shard_clock_frame`]
    /// leave it. A store may write it as a batch confined to the shard-frame
    /// keys, so that a concurrent execution plan conflicts at commit only if
    /// it touched them.
    fn store_shard_clock_frame_for_serving(
        &self,
        selector: &[u8],
        frame: &proto::global::AppShardFrame,
    ) -> Result<()> {
        let header = frame.header.as_ref().ok_or_else(|| {
            crate::error::QuilError::InvalidArgument("shard frame has no header".into())
        })?;
        // Two transactions: the commit reads the staged copy from the store.
        let txn = self.new_transaction(false)?;
        self.stage_shard_clock_frame(selector, frame, txn.as_ref())?;
        txn.commit()?;
        let txn = self.new_transaction(false)?;
        self.commit_shard_clock_frame(
            &header.address,
            header.frame_number,
            selector,
            txn.as_ref(),
            false,
        )?;
        txn.commit()
    }
    /// Delete the application frame stored at `frame_number` of `filter`
    /// for serving when its header's `output` is `output`: a copy found not
    /// to be the frame the shard's chain carries there. Never the frame the
    /// shard's latest index names, which only advances. Returns whether it
    /// was deleted; a store that cannot delete one frame keeps it.
    fn forget_served_shard_frame(
        &self,
        _filter: &[u8],
        _frame_number: u64,
        _output: &[u8],
    ) -> Result<bool> {
        Ok(false)
    }
    fn set_latest_shard_clock_frame_number(&self, filter: &[u8], frame_number: u64) -> Result<()>;
    fn delete_shard_clock_frame_range(
        &self,
        filter: &[u8],
        min_frame: u64,
        max_frame: u64,
    ) -> Result<()>;
    /// Make `head` the latest frame of `filter` and delete its frames
    /// `from_frame..to_frame` in one write: apart, a stop between the two
    /// left frames above the head that no later start looks for.
    fn move_shard_clock_head_back(
        &self,
        _filter: &[u8],
        _head: u64,
        _from_frame: u64,
        _to_frame: u64,
    ) -> Result<()> {
        Err(crate::error::QuilError::Internal(
            "this clock store cannot move a shard's head back".into(),
        ))
    }
    fn reset_shard_clock_frames(&self, filter: &[u8]) -> Result<()>;

    /// Committee-handoff flag day: discard every application-shard frame
    /// chain this store holds (frames, their indexes and staged copies,
    /// per-frame relay records, application cursors and legacy consensus
    /// keys), keeping application state and every GLOBAL frame, and record
    /// that it ran at `global_frame`. One write; idempotent.
    fn discard_app_frame_history(&self, _global_frame: u64) -> Result<()> {
        Err(crate::error::QuilError::Internal(
            "this clock store cannot discard application frame history".into(),
        ))
    }

    /// The GLOBAL frame [`Self::discard_app_frame_history`] ran at, if it has.
    fn app_frame_history_discarded(&self) -> Result<Option<u64>> {
        Ok(None)
    }

    // Shard certified state
    fn get_latest_certified_app_shard_state(
        &self,
        filter: &[u8],
    ) -> Result<proto::global::AppShardProposal>;
    fn put_certified_app_shard_state(
        &self,
        state: &proto::global::AppShardProposal,
        txn: &dyn Transaction,
    ) -> Result<()>;

    // Proposal / timeout votes
    fn put_proposal_vote(
        &self,
        txn: &dyn Transaction,
        vote: &proto::global::ProposalVote,
    ) -> Result<()>;
    fn get_proposal_vote(
        &self,
        filter: &[u8],
        rank: u64,
        identity: &[u8],
    ) -> Result<proto::global::ProposalVote>;
    fn get_proposal_votes(
        &self,
        filter: &[u8],
        rank: u64,
    ) -> Result<Vec<proto::global::ProposalVote>>;
    fn put_timeout_vote(
        &self,
        txn: &dyn Transaction,
        vote: &proto::global::TimeoutState,
    ) -> Result<()>;
    fn get_timeout_vote(
        &self,
        filter: &[u8],
        rank: u64,
        identity: &[u8],
    ) -> Result<proto::global::TimeoutState>;
    fn get_timeout_votes(
        &self,
        filter: &[u8],
        rank: u64,
    ) -> Result<Vec<proto::global::TimeoutState>>;

    // Distance / seniority
    fn get_total_distance(
        &self,
        filter: &[u8],
        frame_number: u64,
        selector: &[u8],
    ) -> Result<BigInt>;
    fn set_total_distance(
        &self,
        filter: &[u8],
        frame_number: u64,
        selector: &[u8],
        total_distance: &BigInt,
    ) -> Result<()>;
    fn get_peer_seniority_map(
        &self,
        filter: &[u8],
    ) -> Result<std::collections::HashMap<String, u64>>;
    fn put_peer_seniority_map(
        &self,
        txn: &dyn Transaction,
        filter: &[u8],
        seniority_map: &std::collections::HashMap<String, u64>,
    ) -> Result<()>;

    // Compaction
    fn compact_data(&self, data_filter: &[u8]) -> Result<()>;
}

/// Token/balance storage.
pub trait TokenStore: Send + Sync {
    fn new_transaction(&self, indexed: bool) -> Result<Box<dyn Transaction>>;

    // Coins (legacy)
    fn get_coins_for_owner(
        &self,
        owner: &[u8],
    ) -> Result<(Vec<u64>, Vec<Vec<u8>>, Vec<proto::node::Coin>)>;
    fn get_coin_by_address(&self, address: &[u8]) -> Result<(u64, proto::node::Coin)>;
    fn put_coin(
        &self,
        txn: &dyn Transaction,
        frame_number: u64,
        address: &[u8],
        coin: &proto::node::Coin,
    ) -> Result<()>;
    fn delete_coin(
        &self,
        txn: &dyn Transaction,
        address: &[u8],
        coin: &proto::node::Coin,
    ) -> Result<()>;

    // Materialized transactions
    fn get_transactions_for_owner(
        &self,
        domain: &[u8],
        owner: &[u8],
    ) -> Result<Vec<proto::node::MaterializedTransaction>>;
    fn get_transaction_by_address(
        &self,
        domain: &[u8],
        address: &[u8],
    ) -> Result<proto::node::MaterializedTransaction>;
    fn put_transaction(
        &self,
        txn: &dyn Transaction,
        domain: &[u8],
        owner: &[u8],
        transaction: &proto::node::MaterializedTransaction,
    ) -> Result<()>;
    fn delete_transaction(
        &self,
        txn: &dyn Transaction,
        domain: &[u8],
        address: &[u8],
        owner: &[u8],
    ) -> Result<()>;

    // Pending transactions
    fn get_pending_transactions_for_owner(
        &self,
        domain: &[u8],
        owner: &[u8],
    ) -> Result<Vec<proto::node::MaterializedPendingTransaction>>;
    fn get_pending_transaction_by_address(
        &self,
        domain: &[u8],
        address: &[u8],
    ) -> Result<proto::node::MaterializedPendingTransaction>;
    fn put_pending_transaction(
        &self,
        txn: &dyn Transaction,
        domain: &[u8],
        owner: &[u8],
        pending: &proto::node::MaterializedPendingTransaction,
    ) -> Result<()>;
    fn delete_pending_transaction(
        &self,
        txn: &dyn Transaction,
        domain: &[u8],
        owner: &[u8],
        pending: &proto::node::MaterializedPendingTransaction,
    ) -> Result<()>;
}

/// Key registry storage.
pub trait KeyStore: Send + Sync {
    fn new_transaction(&self) -> Result<Box<dyn Transaction>>;
    fn put_identity_key(
        &self,
        txn: &dyn Transaction,
        address: &[u8],
        key: &proto::keys::Ed448PublicKey,
    ) -> Result<()>;
    fn get_identity_key(&self, address: &[u8]) -> Result<proto::keys::Ed448PublicKey>;
    fn put_proving_key(
        &self,
        txn: &dyn Transaction,
        address: &[u8],
        key: &proto::keys::Bls48581SignatureWithProofOfPossession,
    ) -> Result<()>;
    fn get_proving_key(
        &self,
        address: &[u8],
    ) -> Result<proto::keys::Bls48581SignatureWithProofOfPossession>;
    fn put_cross_signature(
        &self,
        txn: &dyn Transaction,
        identity_key_address: &[u8],
        proving_key_address: &[u8],
        identity_sig_of_proving: &[u8],
        proving_sig_of_identity: &[u8],
    ) -> Result<()>;
    fn get_cross_signature_by_identity_key(&self, identity_key_address: &[u8]) -> Result<Vec<u8>>;
    fn get_cross_signature_by_proving_key(&self, proving_key_address: &[u8]) -> Result<Vec<u8>>;
    fn put_signed_x448_key(
        &self,
        txn: &dyn Transaction,
        address: &[u8],
        key: &proto::keys::SignedX448Key,
    ) -> Result<()>;
    fn get_signed_x448_key(&self, address: &[u8]) -> Result<proto::keys::SignedX448Key>;
    fn get_signed_x448_keys_by_parent(
        &self,
        parent_key_address: &[u8],
        key_purpose: &str,
    ) -> Result<Vec<proto::keys::SignedX448Key>>;
    fn get_key_registry(&self, identity_key_address: &[u8]) -> Result<proto::keys::KeyRegistry>;
    fn get_key_registry_by_prover(
        &self,
        prover_key_address: &[u8],
    ) -> Result<proto::keys::KeyRegistry>;
}

/// Persisted per-worker state. Mirrors Go's `store.WorkerInfo` —
/// kept on disk so that `manually_managed` and the assigned
/// `filter` survive node restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedWorkerInfo {
    pub core_id: u32,
    pub filter: Vec<u8>,
    pub manually_managed: bool,
    pub allocated: bool,
    pub pending_filter_frame: u64,
}

/// Worker registry storage. Persists `(core_id, filter,
/// manually_managed, allocated, pending_filter_frame)` so the
/// operator's intent (manual mode + which shard the worker is
/// pinned to) carries across restarts. Mirrors Go's
/// `store.WorkerStore`.
pub trait WorkerStore: Send + Sync {
    fn get_worker(&self, core_id: u32) -> Result<Option<PersistedWorkerInfo>>;
    fn put_worker(&self, worker: &PersistedWorkerInfo) -> Result<()>;
    fn delete_worker(&self, core_id: u32) -> Result<()>;
    fn range_workers(&self) -> Result<Vec<PersistedWorkerInfo>>;
}

/// Application shard metadata storage.
pub trait ShardsStore: Send + Sync {
    /// Identity of the committed backing store. A staged metadata batch is
    /// deliberately not an independently capturable committed store.
    fn backing_store_identity(&self) -> Option<BackingStoreIdentity> {
        None
    }

    fn range_app_shards(&self) -> Result<Vec<ShardInfo>>;
    fn get_app_shards(&self, shard_key: &[u8], prefix: &[u32]) -> Result<Vec<ShardInfo>>;
    fn put_app_shard(&self, txn: &dyn Transaction, shard: &ShardInfo) -> Result<()>;
    fn delete_app_shard(
        &self,
        txn: &dyn Transaction,
        shard_key: &[u8],
        prefix: &[u32],
    ) -> Result<()>;

    // ---- Epoch-aligned pending topology changes -----------------------------
    // Default no-ops so light/test stores don't need to implement staging; the
    // persistent RocksDB store overrides them.

    /// Stage a pending split/merge. Recorded by `invoke_shard_split/merge` at
    /// proposal time; applied at the `effective_epoch` boundary.
    fn put_pending_shard_change(
        &self,
        _txn: &dyn Transaction,
        _change: &PendingShardChange,
    ) -> Result<()> {
        Ok(())
    }

    /// All pending changes that take effect at exactly `effective_epoch` — the
    /// set the epoch-boundary materializer applies when the chain crosses into
    /// that epoch.
    fn get_pending_shard_changes(&self, _effective_epoch: u64) -> Result<Vec<PendingShardChange>> {
        Ok(Vec::new())
    }

    /// Every staged change not yet applied — used by the join-freeze gate to ask
    /// "does any pending change touch this shard?".
    fn all_pending_shard_changes(&self) -> Result<Vec<PendingShardChange>> {
        Ok(Vec::new())
    }

    /// Remove a staged change after it has been applied (or superseded).
    fn delete_pending_shard_change(
        &self,
        _txn: &dyn Transaction,
        _parent: &[u8],
        _effective_epoch: u64,
    ) -> Result<()> {
        Ok(())
    }
}

/// A PoMW reward-mint witness (see [`CoinWitnessProvider::prover_reward_witness`]):
/// the forest membership proof of the owner's `reward:ProverReward` vertex, the
/// current claimable `value` (the Balance field), and the `cited_frame` whose
/// header `prover_tree_commitment` is the reward root the proof verifies against.
#[derive(Debug, Clone, Default)]
pub struct RewardWitnessData {
    pub found: bool,
    pub forest_proof: Vec<u8>,
    pub value: u128,
    pub cited_frame: u64,
    pub reward_root: Vec<u8>,
}

/// Historical global membership, not proof that the authorization is unspent.
/// The consumer must verify its exact receipt/output fields and consensus root.
#[derive(Debug, Clone, Default)]
pub struct MintAuthorizationWitnessData {
    pub found: bool,
    pub forest_proof: Vec<u8>,
    pub cited_frame: u64,
    pub global_root: Vec<u8>,
}

/// Where a mint authorization stands on this node; see
/// `GetMintAuthorizationStatusResponse` for each field.
#[derive(Debug, Clone, Default)]
pub struct MintAuthorizationStatusData {
    pub state: crate::proto::node::MintAuthorizationState,
    pub found: bool,
    pub inclusion_frame: u64,
    pub inclusion_frame_earliest: u64,
    pub claim_cap: u64,
    pub cap_from_shard_anchor: bool,
    pub head_frame: u64,
    pub searched_frame: u64,
    pub cited_frame: u64,
    pub first_root_frame: u64,
    pub reason: String,
}

/// Coin witness transport data, independent of lattice implementation types.
pub struct CoinWitnessData {
    pub address: [u8; 32],
    pub found: bool,
    pub siblings: Vec<Vec<u8>>,
    pub right: Vec<bool>,
}
pub struct CoinWitnessBundle {
    pub network: [u8; 32],
    pub root_record: Vec<u8>,
    pub depth: u8,
    pub witnesses: Vec<CoinWitnessData>,
}

#[derive(Debug)]
pub struct CoinData {
    pub address: [u8; 32],
    pub frame_number: u64,
    /// Accumulator leaf index; part of the coin's committed content address.
    pub position: u64,
    pub owner: Vec<u8>,
    pub commitment: Vec<u8>,
    pub memo: Vec<u8>,
}
pub struct EscrowPageData {
    pub network: [u8; 32],
    pub snapshot_id: [u8; 32],
    pub escrows: Vec<([u8; 32], Vec<u8>)>,
    pub cursor: Option<[u8; 32]>,
    pub has_more: bool,
}

pub struct CoinPageData {
    pub network: [u8; 32],
    pub snapshot_id: [u8; 32],
    pub root_record: Vec<u8>,
    pub coins: Vec<CoinData>,
    pub cursor: Option<[u8; 32]>,
    pub has_more: bool,
    /// Arrival watermark from this page's retained snapshot. Empty when the
    /// provider does not support incremental discovery.
    pub change_cursor: Vec<u8>,
}

/// Public encrypted outputs committed after a snapshot's arrival watermark.
#[derive(Debug)]
pub struct CoinChangesPageData {
    pub network: [u8; 32],
    pub coins: Vec<CoinData>,
    pub cursor: Vec<u8>,
    pub has_more: bool,
    /// Continuity was lost; discard the cursor and restart ListCoins.
    pub reset: bool,
}

pub const MAX_COIN_CHANGE_CURSOR_BYTES: usize = 64 * 1024;
/// Maximum local source ranges represented by one Coin change cursor.
pub const MAX_COIN_CHANGE_SOURCES: usize = 256;

/// One legacy (transparent) coin of an owner. Owner, amount and origin are
/// public; `shielded` is whether GLOBAL has recorded it consumed by a shield.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyCoinData {
    pub address: [u8; 32],
    pub amount: u128,
    pub origin: [u8; 32],
    pub shielded: bool,
}

/// One page of an owner's legacy coins, ascending by address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacyCoinPageData {
    pub coins: Vec<LegacyCoinData>,
    pub cursor: Option<[u8; 32]>,
    pub has_more: bool,
}

/// Legacy coins one page carries.
pub const MAX_LEGACY_COINS_PER_PAGE: usize = 512;

/// Coins (or escrows) a wallet scan page carries unless its request asks for
/// more: the page every node and wallet used before `max_coins`, and the
/// page a [`CoinWitnessProvider`] answers.
pub const DEFAULT_SCAN_PAGE_ENTRIES: usize = 8;
/// The most coins (or escrows) a wallet scan page carries on request.
pub const MAX_SCAN_PAGE_ENTRIES: usize = 64;

/// The page size a scan request's `max_coins` asks for: unset (zero) and
/// values below [`DEFAULT_SCAN_PAGE_ENTRIES`] mean the default, values above
/// [`MAX_SCAN_PAGE_ENTRIES`] the maximum.
pub fn scan_page_entries(max_coins: u32) -> usize {
    usize::try_from(max_coins)
        .unwrap_or(MAX_SCAN_PAGE_ENTRIES)
        .clamp(DEFAULT_SCAN_PAGE_ENTRIES, MAX_SCAN_PAGE_ENTRIES)
}

/// The most bytes an encoded scan page of `entries` coins or escrows takes:
/// 32 KiB an entry, 256 KiB for the default page.
pub fn scan_page_bytes(entries: usize) -> usize {
    entries.saturating_mul(32 * 1024)
}

/// Node-side QCT3 wallet discovery, membership and mint-witness provider.
pub trait CoinWitnessProvider: Send + Sync {
    fn coin_changes(
        &self,
        _domain: &[u8; 32],
        _cursor: &[u8],
        _max_coins: usize,
    ) -> Result<Option<CoinChangesPageData>> {
        Ok(None)
    }

    /// `owner`'s legacy coins in `domain` after `after`. `None` when this node
    /// cannot list them (no complete owner index): the caller asks an
    /// archive instead.
    fn legacy_coins(
        &self,
        _domain: &[u8; 32],
        _owner: &[u8; 32],
        _after: Option<&[u8; 32]>,
    ) -> Result<Option<LegacyCoinPageData>> {
        Ok(None)
    }

    fn escrow_page(
        &self,
        _domain: &[u8; 32],
        _snapshot_id: Option<&[u8; 32]>,
        _after: Option<&[u8; 32]>,
    ) -> Result<Option<EscrowPageData>> {
        Ok(None)
    }

    fn mint_authorization_witness(
        &self,
        _receipt: &[u8; 32],
    ) -> Result<MintAuthorizationWitnessData> {
        Err(crate::error::QuilError::ExecutionUnavailable(
            "mint authorization witnesses unavailable".into(),
        ))
    }

    fn mint_authorization_status(
        &self,
        _receipt: &[u8; 32],
    ) -> Result<MintAuthorizationStatusData> {
        Err(crate::error::QuilError::ExecutionUnavailable(
            "mint authorization status unavailable".into(),
        ))
    }

    fn coin_page(
        &self,
        _domain: &[u8; 32],
        _snapshot_id: Option<&[u8; 32]>,
        _after: Option<&[u8; 32]>,
    ) -> Result<Option<CoinPageData>> {
        Ok(None)
    }

    /// How long the snapshot `coin_page` named `snapshot_id` can still be
    /// paged, however often it is; `None` when unknown or busy. Never waits.
    fn coin_scan_remaining(
        &self,
        _domain: &[u8; 32],
        _snapshot_id: &[u8; 32],
    ) -> Option<std::time::Duration> {
        None
    }

    /// None means the provider has not enabled the token suite.
    fn coin_witnesses(
        &self,
        _domain: &[u8; 32],
        _addresses: &[[u8; 32]],
    ) -> Result<Option<CoinWitnessBundle>> {
        Ok(None)
    }

    /// Build a PoMW reward-mint witness for `owner_prover_address` in `domain`
    /// (for the `token mint` flow). Default `found = false` so existing
    /// providers compile without change.
    fn prover_reward_witness(
        &self,
        _domain: &[u8],
        _owner_prover_address: &[u8],
    ) -> Result<RewardWitnessData> {
        Ok(RewardWitnessData::default())
    }
}

/// Bounds retained page data; excludes iterator/internal database memory.
#[derive(Clone, Copy)]
pub struct VertexPageLimits {
    pub max_entries: usize,
    pub max_bytes: usize,
}

pub struct VertexDataPage {
    /// Address and latest blob, in ascending address order, for one domain.
    pub entries: Vec<([u8; 32], Vec<u8>)>,
    pub has_more: bool,
}

/// A page of the large-vertex index ([`SnapshotReadable::page_large_vertices_skipping`]).
pub struct IndexedVertexPage {
    /// Address and latest blob, in ascending address order, for one domain.
    pub entries: Vec<([u8; 32], Vec<u8>)>,
    /// The last address examined, returned or not: a page can hold no entry
    /// and still move the scan on.
    pub cursor: Option<[u8; 32]>,
    /// Index entries examined, including passed-over and stale ones.
    pub examined: usize,
    pub has_more: bool,
}

/// Whether a store's index of its large vertex rows can answer a scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LargeVertexIndexState {
    /// The backend keeps no such index; scans walk the whole keyspace.
    Unsupported,
    /// The rows the store held before it kept the index are still being
    /// walked: `rows_walked` so far.
    Building { rows_walked: u64 },
    /// Every large row has an entry.
    Complete,
}

/// A retention plan read without the commit lock
/// ([`HypergraphStore::retention_plan`]): where a pass should look, not what
/// it may delete.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionScan {
    /// `(shard id, phase index, watermark)` of each tree the index let be
    /// pruned when read.
    pub trees: Vec<(Vec<u8>, usize, u64)>,
    /// Blob keyspaces every tree of which had a watermark when read.
    pub keyspaces: Vec<RetentionKeyspace>,
    /// Root-version index entries read.
    pub index_entries: usize,
}

/// One blob keyspace of a [`RetentionScan`]: the `(set, phase)` bytes and
/// application its keys share, and the least watermark of its trees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionKeyspace {
    pub set: u8,
    pub phase: u8,
    pub application: [u8; 32],
    pub watermark: u64,
}

/// The retention plan of the trees under one `(set, phase, scope)`, read
/// from the live index under the commit lock
/// ([`HypergraphStore::retention_replan`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionLive {
    /// `(shard id, phase index, watermark)` of each prunable tree.
    pub trees: Vec<(Vec<u8>, usize, u64)>,
    /// Index entries below their tree's watermark.
    pub delete_roots: Vec<Vec<u8>>,
    /// The watermark of the blob keyspace `scope` names, when `scope` is an
    /// application every tree of which has one.
    pub keyspace: Option<u64>,
}

pub trait HypergraphStore: Send + Sync {
    /// Clear legacy and versioned underlying rows in all four phases of one
    /// shard. Forest maintenance is separate and must share the same barrier.
    fn clear_shard_underlying(&self, _shard: &ShardKey) -> Result<()> {
        Err(QuilError::ExecutionUnavailable(
            "shard record reset unsupported".into(),
        ))
    }

    /// Delete every `root → (version, frame)` index entry of one shard id's four
    /// phase trees, for a tree that was just wiped. Returns how many.
    fn clear_root_versions(&self, _shard_id: &[u8]) -> Result<usize> {
        Ok(0)
    }

    /// [`Self::clear_root_versions`] for one `(set, phase)` tree.
    fn clear_phase_root_versions(
        &self,
        _set_type: &str,
        _phase_type: &str,
        _shard_id: &[u8],
    ) -> Result<usize> {
        Ok(0)
    }

    /// Required when constructing an execution fork: the forest and record
    /// store must address the same backing database/overlay. Unknown backends
    /// cannot claim this invariant by default.
    fn backing_store_identity(&self) -> Option<BackingStoreIdentity> {
        None
    }

    /// Page fixed 64-byte domain/address keys, merging latest MVCC and legacy
    /// values. The cursor is exclusive. Each call is a consistent snapshot;
    /// separate calls are not automatically pinned to the same version.
    fn page_vertex_underlying_fixed(
        &self,
        _set_type: &str,
        _phase_type: &str,
        _shard: &ShardKey,
        _domain: &[u8; 32],
        _after: Option<&[u8; 32]>,
        _limits: VertexPageLimits,
    ) -> Result<VertexDataPage> {
        Err(QuilError::Store(
            "fixed vertex paging is unsupported by this backend".into(),
        ))
    }

    fn new_transaction(&self, indexed: bool) -> Result<Box<dyn Transaction>>;

    fn get_node_by_key(
        &self,
        set_type: &str,
        phase_type: &str,
        shard_key: &ShardKey,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>>;

    fn get_node_by_path(
        &self,
        set_type: &str,
        phase_type: &str,
        shard_key: &ShardKey,
        path: &[i32],
    ) -> Result<Option<Vec<u8>>>;

    fn insert_node(
        &self,
        txn: &dyn Transaction,
        set_type: &str,
        phase_type: &str,
        shard_key: &ShardKey,
        key: &[u8],
        path: &[i32],
        data: &[u8],
    ) -> Result<()>;

    fn save_root(
        &self,
        txn: &dyn Transaction,
        set_type: &str,
        phase_type: &str,
        shard_key: &ShardKey,
        data: &[u8],
    ) -> Result<()>;

    fn delete_node(
        &self,
        txn: &dyn Transaction,
        set_type: &str,
        phase_type: &str,
        shard_key: &ShardKey,
        key: &[u8],
        path: &[i32],
    ) -> Result<()>;

    fn set_covered_prefix(&self, covered_prefix: &[i32]) -> Result<()>;

    fn set_shard_commit(
        &self,
        txn: &dyn Transaction,
        frame_number: u64,
        phase_type: &str,
        set_type: &str,
        shard_address: &[u8],
        commitment: &[u8],
    ) -> Result<()>;

    fn get_shard_commit(
        &self,
        frame_number: u64,
        phase_type: &str,
        set_type: &str,
        shard_address: &[u8],
    ) -> Result<Vec<u8>>;

    fn get_root_commits(
        &self,
        frame_number: u64,
    ) -> Result<std::collections::HashMap<ShardKey, Vec<Vec<u8>>>>;

    /// Delete the shard-commit roots (all four phases) recorded under a frame
    /// number for a single shard, identified by its 32-byte shard address (the
    /// `ShardKey.l2`). `commit(frame_number)` does not need this to flush
    /// writes made after that frame's first commit: it commits every shard
    /// with staged writes, whatever is recorded. Default no-op for stores
    /// without per-frame records (test/in-memory impls).
    fn delete_shard_commits(&self, _frame_number: u64, _shard_address: &[u8]) -> Result<()> {
        Ok(())
    }

    /// Invalidate local discovery cursors after a destructive state change.
    /// This metadata is outside the committed hypergraph.
    fn invalidate_coin_changes(&self) -> Result<()> {
        Ok(())
    }

    /// Stage invalidation with the destructive write where the backend supports
    /// it, so an aborted transaction does not discard valid discovery history.
    fn invalidate_coin_changes_in_transaction(&self, _txn: &dyn Transaction) -> Result<()> {
        self.invalidate_coin_changes()
    }

    /// Suspend incremental discovery during a multi-batch replacement.
    /// Keep the fence after failure until the same scope is repaired.
    fn set_coin_changes_installing(&self, _scope: &[u8], _installing: bool) -> Result<()> {
        self.invalidate_coin_changes()
    }

    /// Retain the intended roots so a completed rewind can be recognized
    /// after a crash without replaying or changing canonical state.
    fn begin_coin_changes_rewind(&self, scope: &[u8], _roots: &[[u8; 32]; 4]) -> Result<()> {
        self.set_coin_changes_installing(scope, true)
    }

    /// Check this replacement scope. Durable backends return an error for
    /// unknown recovery state.
    fn is_coin_changes_installing(&self, _scope: &[u8]) -> Result<bool> {
        Ok(false)
    }

    /// Load one vertex's underlying data blob (Go-serialized tree format
    /// per `SerializeNonLazyTree`), or `Ok(None)` if absent. Used by
    /// `NodeService::GetVertexData` / `GetHyperedgeData` to serve
    /// `full_data=true` responses and to enumerate known leaf indices.
    fn load_vertex_underlying_raw(
        &self,
        set_type: &str,
        phase_type: &str,
        shard_key: &ShardKey,
        vertex_key: &[u8],
    ) -> Result<Option<Vec<u8>>>;

    /// Persist one vertex's underlying data blob to the per-vertex
    /// keyspace. Mirrors Go's `SetVertexData` —
    /// `vertex_key` is the 64-byte `domain || address` identifier and
    /// `data` is the Go-serialized sub-tree blob. The per-vertex
    /// keyspace is the canonical record of vertex content; the lazy
    /// commitment tree blob is metadata-only.
    ///
    /// The write joins `txn` (staged into its batch) so that vertex
    /// content becomes durable atomically with the tree nodes and shard
    /// commit of the surrounding transaction — matching Go's
    /// `SaveVertexTree`, which threads the transaction through to
    /// `txn.Set`.
    fn save_vertex_underlying(
        &self,
        txn: &dyn Transaction,
        set_type: &str,
        phase_type: &str,
        shard_key: &ShardKey,
        vertex_key: &[u8],
        data: &[u8],
    ) -> Result<()>;

    /// Iterate every `(vertex_key, data)` pair persisted for the given
    /// `(set, phase, shard)`. The callback receives owned bytes.
    /// Returns the count of entries visited.
    fn for_each_vertex_underlying(
        &self,
        set_type: &str,
        phase_type: &str,
        shard_key: &ShardKey,
        callback: &mut dyn FnMut(Vec<u8>, Vec<u8>),
    ) -> Result<usize>;

    /// Read candidate application domains from vertex-adds tree roots,
    /// without walking their vertex data.
    fn range_vertex_adds_domains(&self) -> Result<Vec<[u8; 32]>> {
        Err(QuilError::Store(
            "vertex-adds shard enumeration is unsupported by this backend".into(),
        ))
    }

    /// Enumerate only vertices accepted by `matches`, with the same newest-version
    /// and legacy precedence as `for_each_vertex_underlying`. Returns the number
    /// emitted. Backends may reject keys before retaining their blob bytes; the
    /// default preserves compatibility for stores without a selective walk.
    /// `matches` must be a stable predicate on the vertex key.
    fn for_each_vertex_underlying_matching(
        &self,
        set_type: &str,
        phase_type: &str,
        shard_key: &ShardKey,
        matches: &dyn Fn(&[u8]) -> bool,
        callback: &mut dyn FnMut(Vec<u8>, Vec<u8>),
    ) -> Result<usize> {
        let mut count = 0;
        self.for_each_vertex_underlying(set_type, phase_type, shard_key, &mut |key, blob| {
            if matches(&key) {
                callback(key, blob);
                count += 1;
            }
        })?;
        Ok(count)
    }

    // -------------------------------------------------------------------
    // Versioned (MVCC) blob store + root→version index + split-app manifest.
    // Default impls make the versioned store degrade to the legacy unversioned
    // behavior so mocks and alternate backends compile unchanged;
    // RocksHypergraphStore overrides
    // them with real MVCC semantics.
    // -------------------------------------------------------------------

    /// Persist a vertex blob at a specific per-`(shard,phase)` commit `version`,
    /// staged into `txn`. The read path (`load_vertex_underlying_at`) resolves
    /// the latest write with version ≤ a requested version.
    fn save_vertex_underlying_versioned(
        &self,
        txn: &dyn Transaction,
        set_type: &str,
        phase_type: &str,
        shard_key: &ShardKey,
        vertex_key: &[u8],
        data: &[u8],
        _version: u64,
    ) -> Result<()> {
        // Default: fall back to the unversioned write (latest-only).
        self.save_vertex_underlying(txn, set_type, phase_type, shard_key, vertex_key, data)
    }

    /// MVCC read: the blob for `vertex_key` as-of `version` (latest write ≤ V).
    fn load_vertex_underlying_at(
        &self,
        set_type: &str,
        phase_type: &str,
        shard_key: &ShardKey,
        vertex_key: &[u8],
        _version: u64,
    ) -> Result<Option<Vec<u8>>> {
        // Default: no versioning — return the latest.
        self.load_vertex_underlying_raw(set_type, phase_type, shard_key, vertex_key)
    }

    /// Delete every stored version of `vertex_key`'s blob from `first` on,
    /// staged into `txn`; from 0, its unversioned (pre-versioning) blob too.
    /// A shard rewind uses it for removals made after the state it restores:
    /// any removes-phase blob hides its vertex, so a newer empty one cannot
    /// undo a removal. Default: unsupported.
    fn delete_vertex_underlying_versions_from(
        &self,
        _txn: &dyn Transaction,
        _set_type: &str,
        _phase_type: &str,
        _shard_key: &ShardKey,
        _vertex_key: &[u8],
        _first: u64,
    ) -> Result<()> {
        Err(crate::error::QuilError::Internal(
            "this store keeps no blob versions to delete".into(),
        ))
    }

    /// Record `root_hash → (version, global_frame)` for a `(shard, phase)` tree,
    /// staged into `txn`. Written atomically with the tree/blob commit so any
    /// committed root resolves to the local version that can fully serve it.
    fn put_root_version(
        &self,
        _txn: &dyn Transaction,
        _set_type: &str,
        _phase_type: &str,
        _shard_id: &[u8],
        _root_hash: &[u8],
        _version: u64,
        _frame_number: u64,
    ) -> Result<()> {
        Ok(())
    }

    /// Resolve a `(shard, phase)` tree root → `(version, global_frame)` on this
    /// node. `None` if this node never committed that root (behind or pruned).
    fn get_root_version(
        &self,
        _set_type: &str,
        _phase_type: &str,
        _shard_id: &[u8],
        _root_hash: &[u8],
    ) -> Result<Option<(u64, u64)>> {
        Ok(None)
    }

    /// The root of a `(shard, phase)` tree at exactly `version`, by the same
    /// records, for a tree whose own root node is lost. Of several recorded at
    /// one version, the one of the newest frame. `None` without a record.
    /// Reads every record the tree has.
    fn root_at_version(
        &self,
        _set_type: &str,
        _phase_type: &str,
        _shard_id: &[u8],
        _version: u64,
    ) -> Result<Option<[u8; 32]>> {
        Ok(None)
    }

    /// Record a split app's `app_root → [(prefix, sub_root, version)]` manifest,
    /// staged into `txn`, so a sync-by-hash of the aggregate root can be split
    /// into per-sub-shard syncs. `entries` are `(prefix_bytes, sub_root(32), ver)`.
    fn put_app_manifest(
        &self,
        _txn: &dyn Transaction,
        _set_type: &str,
        _phase_type: &str,
        _app_address: &[u8],
        _app_root: &[u8],
        _entries: &[(Vec<u8>, [u8; 32], u64)],
        _frame_number: u64,
    ) -> Result<()> {
        Ok(())
    }

    /// Resolve a split app's `app_root` → its sub-shard manifest on this node.
    fn get_app_manifest(
        &self,
        _set_type: &str,
        _phase_type: &str,
        _app_address: &[u8],
        _app_root: &[u8],
    ) -> Result<Option<Vec<(Vec<u8>, [u8; 32], u64)>>> {
        Ok(None)
    }

    /// Prune superseded versioned state older than the 2-epoch retention
    /// watermark derived from `cull_frame` (the versioned blob keyspace, the
    /// `root→version` index, and split-app manifests). Returns per-tree
    /// `(shard_id, phase_idx, min_readable_version)` so the caller can prune the
    /// matching forest trees in lockstep. Default: no-op (unversioned backends).
    fn prune_versioned(&self, _cull_frame: u64) -> Result<Vec<(Vec<u8>, usize, u64)>> {
        Ok(Vec::new())
    }

    /// The retention plan of the whole index, read without any lock: each
    /// tree keeps the last `retain_frames` of its own indexed frames. `head`
    /// gives a tree's current version, `(shard id, phase index)`. Trees whose
    /// versions restart are left untouched; with a head known, a tree whose
    /// frames fall while its versions rise is pruned conservatively. Nothing
    /// is deleted: the plan only says where to look, and every deletion is
    /// decided again from the live index ([`Self::retention_replan`]).
    fn retention_plan(
        &self,
        _retain_frames: u64,
        _head: &dyn Fn(&[u8], usize) -> Option<u64>,
    ) -> Result<RetentionScan> {
        Ok(RetentionScan::default())
    }

    /// The vertices of one blob keyspace of a [`Self::retention_plan`] that
    /// hold a version below their newest one at or below `watermark`, read
    /// without any lock, until about `budget` such versions are found
    /// (decremented). Returns them in key order, each followed by the oldest
    /// version it holds (8 bytes, big-endian), and the keys read.
    fn retention_blob_candidates(
        &self,
        _keyspace: &RetentionKeyspace,
        _budget: &mut usize,
    ) -> Result<(Vec<Vec<u8>>, usize)> {
        Ok((Vec::new(), 0))
    }

    /// The live retention plan of the trees indexed under `(set, phase,
    /// scope)` (`scope`: an application, or a shorter tree id), for a caller
    /// holding the commit lock, so that no commit, reset or sync interleaves
    /// with the deletions it decides.
    fn retention_replan(
        &self,
        _retain_frames: u64,
        _set: u8,
        _phase: u8,
        _scope: &[u8],
        _head: &dyn Fn(&[u8], usize) -> Option<u64>,
    ) -> Result<RetentionLive> {
        Ok(RetentionLive::default())
    }

    /// Stage into `txn` the deletion of each of `vertices`' blob versions in
    /// `keyspace` below its newest one at or below the keyspace's watermark,
    /// as the store holds them now, at most `budget` (decremented). The
    /// watermark must come from a [`Self::retention_replan`] under the same
    /// commit lock. Once `stop` says so, checked after each vertex (at least
    /// one is judged), the rest are left for a later call. A vertex followed by
    /// its oldest version, as [`Self::retention_blob_candidates`] returns it, is
    /// read from there on, not over the versions deleted before. Returns the
    /// number staged and the number of `vertices` judged.
    fn retention_prune_vertices(
        &self,
        _txn: &dyn Transaction,
        _keyspace: &RetentionKeyspace,
        vertices: &[Vec<u8>],
        _budget: &mut usize,
        _stop: &dyn Fn() -> bool,
    ) -> Result<(usize, usize)> {
        Ok((0, vertices.len()))
    }

    fn apply_snapshot(&self, db_path: &str) -> Result<()>;

    fn set_alt_shard_commit(
        &self,
        txn: &dyn Transaction,
        frame_number: u64,
        shard_address: &[u8],
        vertex_adds_root: &[u8],
        vertex_removes_root: &[u8],
        hyperedge_adds_root: &[u8],
        hyperedge_removes_root: &[u8],
    ) -> Result<()>;

    fn get_latest_alt_shard_commit(
        &self,
        shard_address: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)>;

    fn range_alt_shard_addresses(&self) -> Result<Vec<Vec<u8>>>;

    fn reap_old_changesets(&self, txn: &dyn Transaction, frame_number: u64) -> Result<()>;

    fn track_change(
        &self,
        txn: &dyn Transaction,
        key: &[u8],
        old_value: Option<&[u8]>,
        frame_number: u64,
        phase_type: &str,
        set_type: &str,
        shard_key: &ShardKey,
    ) -> Result<()>;

    fn get_changes(
        &self,
        frame_start: u64,
        frame_end: u64,
        phase_type: &str,
        set_type: &str,
        shard_key: &ShardKey,
    ) -> Result<Vec<ChangeRecord>>;

    fn untrack_change(
        &self,
        txn: &dyn Transaction,
        key: &[u8],
        frame_number: u64,
        phase_type: &str,
        set_type: &str,
        shard_key: &ShardKey,
    ) -> Result<()>;

    /// Capture a point-in-time snapshot of all known per-shard tree
    /// blobs. Used by the snapshot manager to bind a published root to
    /// the exact backing-store state at publish time, so concurrent
    /// writes after the publish do not corrupt the bytes a sync client
    /// receives. Returns `None` if the implementation cannot capture a
    /// snapshot (default behaviour); callers fall back to the live
    /// store. Mirrors Go `TreeBackingStore.NewDBSnapshot`.
    fn capture_tree_snapshot(&self) -> Result<Option<std::sync::Arc<dyn SnapshotReadable>>> {
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// Supporting types used across store traits
// ---------------------------------------------------------------------------

/// Where a read-only scan read one database: the database instance and an
/// interval containing the sequence of the snapshot it read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanPoint {
    pub database: u64,
    pub from: u64,
    pub to: u64,
}

/// A captured view of one database, with the sequence of the last write to
/// the database's watched keys when it was captured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapturePoint {
    pub database: u64,
    pub sequence: u64,
    pub watched: u64,
}

impl CapturePoint {
    /// Whether a scan of the watched keys at `scan` read exactly what this
    /// view holds there: the same database, no later than this view, and no
    /// watched write after the scan's snapshot.
    pub fn sees_watched_keys_of(&self, scan: &ScanPoint) -> bool {
        scan.database == self.database && scan.to <= self.sequence && self.watched <= scan.from
    }
}

/// Shard key: L1 bloom filter (3 bytes) + L2 app address (32 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ShardKey {
    pub l1: [u8; 3],
    pub l2: [u8; 32],
}

/// A record of a tree mutation, for reversion support.
#[derive(Debug, Clone)]
pub struct ChangeRecord {
    pub key: Vec<u8>,
    pub old_value: Option<Vec<u8>>,
    pub frame: u64,
}

/// Fixed registry rows skip interleaved keys of other lengths. An execution
/// read uses the legacy value when its latest physical key has the wrong length.
#[derive(Clone, Copy)]
pub enum VertexBatchRead {
    Registry { max_bytes: usize },
    Execution,
}

pub const VERTEX_READ_BATCH: usize = 32;

/// Point-in-time read interface for hypergraph trees, used by the
/// snapshot manager. A `SnapshotReadable` reflects the state of the
/// hypergraph store at the moment it was captured: subsequent writes
/// to the live store are NOT visible through this interface.
///
/// Mirror of Go's `tries.DBSnapshot` (`hypergraph/snapshot_manager.go`)
/// at the level the sync server actually consumes — `load_tree_for_phase`
/// only ever calls `load_tree_blob`, so that's the only required
/// method. Additional read methods can be added as future sync code
/// paths require them; in the meantime callers must still go to the
/// live store for anything not covered here.
pub trait SnapshotReadable: Send + Sync {
    /// All physical registry keys changed since this branch's immutable base,
    /// including inherited edits, at the sequence this snapshot reads. None
    /// requests a full refresh when the changes cannot be enumerated.
    fn written_registry_keys(&self) -> Result<Option<Vec<Vec<u8>>>> {
        Ok(None)
    }

    /// Read at most `VERTEX_READ_BATCH` fixed-width addresses, in request
    /// order, from this captured view. Backends can share a version iterator.
    fn vertex_batch(
        &self,
        phase: &str,
        shard: &ShardKey,
        domain: &[u8; 32],
        addresses: &[[u8; 32]],
        kind: VertexBatchRead,
    ) -> Result<Vec<Option<Vec<u8>>>> {
        if addresses.len() > VERTEX_READ_BATCH {
            return Err(QuilError::InvalidArgument("vertex read batch limit".into()));
        }
        addresses
            .iter()
            .map(|address| match kind {
                VertexBatchRead::Registry { max_bytes } => self.get_vertex_underlying_fixed(
                    "vertex", phase, shard, domain, address, max_bytes,
                ),
                VertexBatchRead::Execution => {
                    let key = [domain.as_slice(), address].concat();
                    self.load_vertex_underlying_raw("vertex", phase, shard, &key)
                }
            })
            .collect()
    }

    /// Read a metadata key at the same captured sequence as the tree data.
    /// Consumers of commit cursors must not substitute a live-store read.
    fn read_record(&self, _key: &[u8]) -> Result<Option<Vec<u8>>> {
        Err(QuilError::Store(
            "snapshot metadata reads are unsupported by this backend".into(),
        ))
    }

    /// Page fixed domain/address vertex keys from this retained snapshot.
    /// Reusing the same handle across pages keeps concurrent commits invisible.
    /// Callers must bound handle lifetime/count because snapshots retain old DB data.
    fn page_vertex_underlying_fixed(
        &self,
        _set_type: &str,
        _phase_type: &str,
        _shard: &ShardKey,
        _domain: &[u8; 32],
        _after: Option<&[u8; 32]>,
        _limits: VertexPageLimits,
    ) -> Result<VertexDataPage> {
        Err(QuilError::Store(
            "fixed vertex snapshot paging is unsupported by this backend".into(),
        ))
    }

    /// Fixed-key paging for a full scan, with the same snapshot, limits and
    /// results as [`Self::page_vertex_underlying_fixed`]. Backends may keep
    /// scanned blocks out of their point-read cache. The default delegates
    /// without changing cache policy.
    fn page_vertex_underlying_fixed_for_scan(
        &self,
        set_type: &str,
        phase_type: &str,
        shard: &ShardKey,
        domain: &[u8; 32],
        after: Option<&[u8; 32]>,
        limits: VertexPageLimits,
    ) -> Result<VertexDataPage> {
        self.page_vertex_underlying_fixed(set_type, phase_type, shard, domain, after, limits)
    }

    /// Read one fixed domain/address row at the captured sequence, charging
    /// its 64-byte key and value against the same byte limit as a page.
    fn get_vertex_underlying_fixed(
        &self,
        set_type: &str,
        phase_type: &str,
        shard: &ShardKey,
        domain: &[u8; 32],
        address: &[u8; 32],
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>> {
        let after = address.iter().rposition(|&byte| byte != 0).map(|index| {
            let mut before = *address;
            before[index] -= 1;
            before[index + 1..].fill(0xff);
            before
        });
        let page = self.page_vertex_underlying_fixed(
            set_type,
            phase_type,
            shard,
            domain,
            after.as_ref(),
            VertexPageLimits {
                max_entries: 1,
                max_bytes,
            },
        )?;
        if page.has_more && page.entries.is_empty() {
            return Err(QuilError::Store(
                "fixed vertex page made no progress".into(),
            ));
        }
        Ok(page
            .entries
            .into_iter()
            .next()
            .filter(|(found, _)| found == address)
            .map(|(_, data)| data))
    }

    /// [`Self::page_vertex_underlying_fixed`], passing over the rows whose
    /// address `skip` names without copying, returning or counting them, so
    /// a large row the caller does not want cannot fail its pages.
    fn page_vertex_underlying_fixed_skipping(
        &self,
        _set_type: &str,
        _phase_type: &str,
        _shard: &ShardKey,
        _domain: &[u8; 32],
        _after: Option<&[u8; 32]>,
        _limits: VertexPageLimits,
        _skip: &dyn Fn(&[u8; 32]) -> bool,
    ) -> Result<VertexDataPage> {
        Err(QuilError::Store(
            "fixed vertex snapshot paging is unsupported by this backend".into(),
        ))
    }

    /// The store this snapshot reads (`master`, `worker N`), for log lines.
    fn store_name(&self) -> Option<String> {
        None
    }

    /// Whether [`Self::page_large_vertices_skipping`] lists every large row.
    fn large_vertex_index_state(&self) -> Result<LargeVertexIndexState> {
        Ok(LargeVertexIndexState::Unsupported)
    }

    /// [`Self::page_vertex_underlying_fixed_skipping`] over only the rows the
    /// large-vertex index names (at least `LARGE_VERTEX_MIN_BYTES`), so a scan
    /// for large records passes over the small ones without reading them.
    /// Index entries whose row is gone are passed over. Valid only while
    /// [`Self::large_vertex_index_state`] is `Complete`.
    fn page_large_vertices_skipping(
        &self,
        _set_type: &str,
        _phase_type: &str,
        _shard: &ShardKey,
        _domain: &[u8; 32],
        _after: Option<&[u8; 32]>,
        _limits: VertexPageLimits,
        _skip: &dyn Fn(&[u8; 32]) -> bool,
    ) -> Result<IndexedVertexPage> {
        Err(QuilError::Store(
            "large vertex index paging is unsupported by this backend".into(),
        ))
    }

    /// Load the serialized tree blob for `(set_type, phase_type, shard_key)`
    /// as it existed when the snapshot was captured, or `None` if absent.
    fn load_tree_blob(
        &self,
        set_type: &str,
        phase_type: &str,
        shard_key: &ShardKey,
    ) -> Result<Option<Vec<u8>>>;

    /// Read one tree node by its by-path index, point-in-time consistent
    /// at the captured sequence. Mirrors
    /// [`HypergraphStore::get_node_by_path`] (SeekGE + prefix
    /// compression). Lets a consumer walk a whole tree over a single
    /// consistent snapshot (e.g. the prover shard) instead of issuing
    /// non-isolated live reads. Default `Ok(None)` for blob-only snapshot
    /// impls that don't support per-node reads.
    fn get_node_by_path(
        &self,
        _set_type: &str,
        _phase_type: &str,
        _shard_key: &ShardKey,
        _path: &[i32],
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    /// Whether underlying vertex reads are supported at the captured sequence.
    /// Recovery must distinguish an unsupported reader (whose default returns
    /// `None`) from authenticated absence. Live-store adapters must leave this
    /// false because they do not pin a generation.
    fn has_snapshot_vertex_reads(&self) -> bool {
        false
    }

    /// The database state this snapshot's reads of the database's watched
    /// keys see, if it has one. Live-store adapters must leave this `None`.
    fn scan_point(&self) -> Option<ScanPoint> {
        None
    }

    /// Read one vertex's underlying data blob at the captured sequence.
    /// Mirrors [`HypergraphStore::load_vertex_underlying_raw`]. Default
    /// `Ok(None)`.
    fn load_vertex_underlying_raw(
        &self,
        _set_type: &str,
        _phase_type: &str,
        _shard_key: &ShardKey,
        _vertex_key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    /// [`HypergraphStore::get_root_version`] at the captured sequence.
    fn root_version(
        &self,
        _set_type: &str,
        _phase_type: &str,
        _shard_id: &[u8],
        _root_hash: &[u8],
    ) -> Result<Option<(u64, u64)>> {
        Err(QuilError::Store(
            "snapshot root index reads are unsupported by this backend".into(),
        ))
    }

    /// [`HypergraphStore::load_vertex_underlying_at`] at the captured
    /// sequence: the blob as of tree version `version`.
    fn vertex_underlying_at(
        &self,
        _set_type: &str,
        _phase_type: &str,
        _shard_key: &ShardKey,
        _vertex_key: &[u8],
        _version: u64,
    ) -> Result<Option<Vec<u8>>> {
        Err(QuilError::Store(
            "snapshot versioned vertex reads are unsupported by this backend".into(),
        ))
    }
}

#[cfg(test)]
mod scan_page_tests {
    use super::*;

    /// A request without `max_coins` gets the page it always got; a larger
    /// one is bounded by the node's maximum.
    #[test]
    fn a_scan_page_size_defaults_to_eight_and_is_bounded() {
        assert_eq!(scan_page_entries(0), DEFAULT_SCAN_PAGE_ENTRIES);
        assert_eq!(scan_page_entries(1), DEFAULT_SCAN_PAGE_ENTRIES);
        assert_eq!(scan_page_entries(20), 20);
        assert_eq!(scan_page_entries(64), MAX_SCAN_PAGE_ENTRIES);
        assert_eq!(scan_page_entries(u32::MAX), MAX_SCAN_PAGE_ENTRIES);
        assert_eq!(scan_page_bytes(DEFAULT_SCAN_PAGE_ENTRIES), 256 * 1024);
        assert_eq!(scan_page_bytes(MAX_SCAN_PAGE_ENTRIES), 2 << 20);
    }
}
