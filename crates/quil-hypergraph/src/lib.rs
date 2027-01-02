pub mod addressing;
pub mod commit_timing;
pub mod committed_rows;
pub mod crdt;
pub mod retention;
mod sealed_shards;
mod shared_map;
pub mod snapshot;
pub mod trial_limit;

#[cfg(any(test, feature = "test-utils"))]
pub mod testing;

pub use addressing::{shard_key_for_location, Location};
pub use commit_timing::{take_commit_timing, CommitTiming, ProverLeaf, ProverShardTiming};
pub use committed_rows::{thread_row_reads, CommittedRowStats, RowOfKey, ThreadRowReads};
pub use crdt::{
    commit_lock_wait_on_this_thread, staged_writes_on_this_thread, ApplicationChange,
    ApplicationState, ExecutionCapture, ExecutionFork, ExecutionForkLimits, ExecutionMetadataUsage,
    ForestConfinement, ForestWriteGuard, HypergraphCrdt, IndexedShardRoots, LineageRecord,
    Mutation, OrphanedPhaseCause, PreparedCrdtAdoption, ProposalSnapshot, SettledShards,
    ShardMetadata, StagedWrites,
};
pub use retention::{
    snapshot_pin_limit_from_env, spawn_retention_pruner, RetentionPacing, RetentionPass,
    RetentionPolicy, RetentionStep,
};
pub use sealed_shards::SealedShard;
pub use snapshot::{
    GenerationHandle, SnapshotManager, MAX_GENERATIONS as SNAPSHOT_MAX_GENERATIONS,
};

/// Vertex ID is 64 bytes: [32 bytes app_address][32 bytes data_address].
pub const VERTEX_ID_LEN: usize = 64;

/// Discriminators for the four CRDT phase sets.
pub const VERTEX_ADDS: &str = "vertex";
pub const VERTEX_REMOVES: &str = "vertex";
pub const HYPEREDGE_ADDS: &str = "hyperedge";
pub const HYPEREDGE_REMOVES: &str = "hyperedge";

pub const PHASE_ADDS: &str = "adds";
pub const PHASE_REMOVES: &str = "removes";
