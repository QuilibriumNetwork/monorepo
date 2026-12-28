/// Key encoding matching Go's Pebble format byte-for-byte.
/// Constants and key builders must produce identical bytes to Go's
/// `node/store/constants.go` + `node/store/clock.go`.
/// All integers are big-endian.

// -----------------------------------------------------------------------
// Store type prefixes (first byte) — from Go's constants.go:4-20
// -----------------------------------------------------------------------

/// Declares each store type prefix (a key's first byte) and lists them all
/// in [`STORE_PREFIXES`] with the keyspace a store's size line counts its
/// keys under ([`size_keyspaces`]). Every store prefix is declared here.
macro_rules! store_prefixes {
    ($($(#[$meta:meta])* $name:ident = $tag:literal => $keyspace:literal,)*) => {
        $($(#[$meta])* pub const $name: u8 = $tag;)*
        /// Every store type prefix, with the keyspace name its keys count
        /// under in a store's size line.
        pub const STORE_PREFIXES: &[(&str, u8)] = &[$(($keyspace, $name)),*];
    };
}

store_prefixes! {
    CLOCK_FRAME = 0x00 => "clock",
    PROVING_KEY = 0x01 => "proving_keys",
    PROVING_KEY_STAGED = 0x02 => "proving_keys_staged",
    KEY_BUNDLE = 0x03 => "key_bundles",
    DATA_PROOF = 0x04 => "data_proofs",
    DATA_TIME_PROOF = 0x05 => "data_time_proofs",
    PEERSTORE = 0x06 => "peerstore",
    COIN = 0x07 => "coins",
    PROOF = 0x08 => "proofs",
    HYPERGRAPH_SHARD = 0x09 => "hypergraph",
    SHARD = 0x0A => "shards",
    INBOX = 0x0B => "inbox",
    CONSENSUS = 0x0C => "consensus",
    /// Per-member SDR storage replicas for proof-of-storage attestation, keyed
    /// `[STORAGE_REPLICA][epoch:u64 BE][leaf_id]` (epoch-first so dropping a stale
    /// epoch is a single `delete_range`). Rust-only (no Go counterpart).
    STORAGE_REPLICA = 0x0D => "storage_replica",
    /// Explorer's per-vertex token supply contributions. Rust-only local index.
    EXPLORER_SUPPLY = 0x0E => "explorer_supply",
    /// Lazy tree cache blobs (Rust-only; see the hypergraph indexes below).
    HG_TREE_BLOB_PREFIX = 0x2F => "tree_blobs",
    /// Unversioned vertex data (Rust-only; see the hypergraph indexes below).
    HG_VERTEX_DATA_PREFIX = 0x30 => "blobs_legacy",
    /// Versioned vertex data (see the versioned blob keyspace below).
    HG_VERTEX_DATA_V2 = 0x31 => "blobs_app",
    /// Per-node lazy tree nodes by key (see the hypergraph indexes below).
    HG_TREE_NODE_BY_KEY = 0x33 => "tree_nodes_by_key",
    /// Per-node lazy tree by-path index (see the hypergraph indexes below).
    HG_TREE_NODE_BY_PATH = 0x34 => "tree_nodes_by_path",
    /// `root_hash → (version, global_frame)` index — written atomically with the
    /// forest+blobs so any committed root resolves to the local version that serves it.
    HG_ROOT_VERSION = 0x35 => "root_index",
    /// `app_root → [(prefix, sub_root, version)]` manifest for split apps, so a
    /// sync-by-hash of an aggregate app root can be broken into per-sub-shard syncs.
    HG_APP_MANIFEST = 0x36 => "app_manifest",
    /// Index of the large vertex-adds rows ([`crate::large_vertex_index`]).
    LARGE_VERTEX_INDEX = 0x37 => "large_vertex_index",
    /// Dispatch inbox messages ([`crate::RocksInboxStore`]).
    DISPATCH_INBOX_MESSAGE = 0x40 => "dispatch_inbox",
    /// Dispatch hub association adds.
    DISPATCH_HUB_ADD = 0x41 => "dispatch_hubs",
    /// Dispatch hub association deletes (tombstones).
    DISPATCH_HUB_DELETE = 0x42 => "dispatch_hubs",
    /// `M`, of the one text key `MIGRATION` ([`crate::migration`]).
    SCHEMA_VERSION = 0x4D => "schema_version",
    /// `h`, of the text keys starting `hgsz:` (the hypergraph's live-size
    /// buckets and the markers of its size index).
    SIZE_RECORD = 0x68 => "size_records",
    /// `l`, of the text keys starting `local:` (the engine's node-local
    /// records: remote workers, allocation reasons and lifecycle journals).
    LOCAL_RECORD = 0x6C => "local_records",
    /// `q`, of the records under text keys starting `quil/`
    /// ([`crate::coin_changes`] and node-local records).
    NAMED_RECORD = 0x71 => "named_records",
    MIGRATION = 0xF0 => "migration",
    /// The forest's namespace ([`crate::FOREST_NAMESPACE`]).
    FOREST_PREFIX = 0xF7 => "forest_other",
    WORKER = 0xFF => "workers",
}
/// Sub-discriminators under CONSENSUS — match Go's
/// `node/store/constants.go:178-179`. The Rust consensus store
/// historically wrote these at top-level prefixes 0x01/0x02 which
/// collide with PROVING_KEY / PROVING_KEY_STAGED. Moved here so the
/// keyspace is internally consistent and survives a Go store
/// migration without overwriting key-bundle data.
pub const CONSENSUS_STATE: u8 = 0x00;
pub const CONSENSUS_LIVENESS: u8 = 0x01;
/// Rust-node-only: highest app-shard frame whose `requests` have been
/// materialized into the hypergraph CRDT, persisted per shard filter so
/// the in-memory cursor survives restart (it would otherwise reset to 0
/// and re-materialize, or — worse — silently skip frames the CRDT
/// already advanced past). Go has no equivalent record, so 0x02 under
/// CONSENSUS is unused by a migrated Go store.
pub const CONSENSUS_MATERIALIZED_CURSOR: u8 = 0x02;
/// Rust-node-only: highest GLOBAL frame whose `requests` have been
/// materialized into the hypergraph CRDT (reward balances + prover/shard
/// state). Unlike [`CONSENSUS_MATERIALIZED_CURSOR`] this is a SINGLE global
/// key (no filter) and is written ATOMICALLY inside the CRDT commit's own
/// RocksTxn batch — so the durable cursor can never diverge from the CRDT
/// frontier. On restart the materializer re-materializes only the
/// un-committed tail `[cursor+1 ..= clock_head]`, which is the only safe
/// window given reward minting is additive (no per-frame idempotency).
/// Go has no equivalent record, so 0x03 under CONSENSUS is unused by a
/// migrated Go store.
pub const CONSENSUS_GLOBAL_MATERIALIZED_CURSOR: u8 = 0x03;
/// Local, resumable audit of a committee session's outgoing history.
pub const CONSENSUS_HISTORY_RECOVERY: u8 = 0x04;
/// Local GLOBAL execution identity, distinct from a consensus certificate.
pub const CONSENSUS_GLOBAL_EXECUTION_CHECKPOINT: u8 = 0x05;
/// Present from before frame mutations until all materializer stages finish.
pub const CONSENSUS_GLOBAL_EXECUTION_PENDING: u8 = 0x06;
/// `[CONSENSUS, 0x07]` → 8-byte BE GLOBAL frame: this store discarded its
/// application-shard frame history at the committee-handoff flag day.
pub const CONSENSUS_APP_HISTORY_DISCARDED: u8 = 0x07;
/// `[CONSENSUS, 0x08] ‖ filter` → a shard re-anchor at its session fence
/// whose rebase has not committed: generation, fence and the materialized
/// cursor it began at, each an 8-byte BE `u64`, then the 32-byte digest of
/// the local frame at that cursor (zero for none): 56 bytes. A 24-byte
/// value is the same without the digest.
pub const CONSENSUS_APP_REANCHOR: u8 = 0x08;
/// `[CONSENSUS, 0x09] ‖ filter` → 8-byte BE materialized cursor: a payload
/// eviction dropped this shard's subtree from the store while its frames and
/// cursor stayed, at that cursor. The state those frames claim is gone, so a
/// later binding re-anchors the shard rather than replay onto nothing.
pub const CONSENSUS_APP_LINEAGE_DROPPED: u8 = 0x09;
/// `[CONSENSUS, 0x0A]` → the GLOBAL epoch whose boundary registry pass this
/// store committed (8-byte BE epoch), then one byte naming its stages done
/// (bit 0 seniority penalties, bit 1 evictions). Each stage writes it in the
/// batch of its own writes, so a restart between the boundary frame's commit
/// and its pass can tell which stages are still owed.
pub const CONSENSUS_GLOBAL_BOUNDARY_PASS: u8 = 0x0A;
/// `[CONSENSUS, 0x0B]` → an archive's sealed shard states still to index: the
/// states GLOBAL sealed shard sessions at whose sealed frame this store has
/// not applied yet, at most one per sealed session
/// (`HypergraphCrdt::settle_sealed_shards`). Absent when none is.
pub const CONSENSUS_OWED_SEALED_SHARDS: u8 = 0x0B;
/// `[CONSENSUS, 0x0D]` → 8-byte BE GLOBAL frame, then 8-byte BE world size:
/// the size at the end of the last frame this store completed, written in the
/// batch that completes it. The live size moves on before the next frame
/// executes (that frame's application frames are ingested first), so a restart
/// in between cannot read it back from the state.
pub const CONSENSUS_GLOBAL_WORLD_SIZE: u8 = 0x0D;
/// `[CONSENSUS, 0x0E] ‖ filter` → the four 32-byte roots an archive's certified
/// first frame of an ended session attested for the shard's base, which GLOBAL
/// executed no frame past: this store synced, or is to sync, that state.
pub const CONSENSUS_APP_ATTESTED_BASE: u8 = 0x0E;
/// `[CONSENSUS, 0x0F]` → an archive's state jump that has not completed: the
/// four 32-byte roots of the GLOBAL prover tree before it took any state, or
/// nothing once it took some. Absent when no jump is unfinished.
pub const CONSENSUS_STATE_JUMP_UNFINISHED: u8 = 0x0F;

// Worker store sub-prefixes (second byte) — Go parity with
// `node/store/constants.go:172-173`.
pub const WORKER_BY_CORE: u8 = 0x00;
pub const WORKER_BY_FILTER: u8 = 0x01;

// -----------------------------------------------------------------------
// Clock store indexes (second byte) — from Go's constants.go:23-76
// -----------------------------------------------------------------------

pub const CLOCK_GLOBAL_FRAME: u8 = 0x00;
pub const CLOCK_SHARD_FRAME: u8 = 0x01;
pub const CLOCK_SHARD_STAGED: u8 = 0x02;
pub const CLOCK_SHARD_FRAME_FRECENCY: u8 = 0x03;
pub const CLOCK_TOTAL_DISTANCE: u8 = 0x04;
pub const CLOCK_COMPACTION: u8 = 0x05;
pub const CLOCK_PEER_SENIORITY: u8 = 0x06;
pub const CLOCK_APP_CERTIFIED_STATE: u8 = 0x07;
pub const CLOCK_GLOBAL_FRAME_REQUEST: u8 = 0x08;
/// Rust-node-only: per-frame MATERIALIZATION outcomes (one per request bundle).
/// Not a Go concept; keyed like the frame itself so it prunes with the frame.
// 0x09 is the existing certified-state namespace. Older Rust outcome writers
// reused it and could overwrite certification records at the same number.
pub const CLOCK_GLOBAL_FRAME_OUTCOMES: u8 = 0xF2;
pub const CLOCK_GLOBAL_CERTIFIED_STATE: u8 = 0x09;
pub const CLOCK_SHARD_CERTIFIED_STATE: u8 = 0x0A;
pub const CLOCK_QUORUM_CERTIFICATE: u8 = 0x0B;
pub const CLOCK_TIMEOUT_CERTIFICATE: u8 = 0x0C;
pub const CLOCK_PROPOSAL_VOTE: u8 = 0x0D;
pub const CLOCK_TIMEOUT_VOTE: u8 = 0x0E;
pub const CLOCK_GLOBAL_FRAME_CANDIDATE: u8 = 0x0F;
/// Per-frame-candidate request bundles. Mirrors Go's
/// `CLOCK_GLOBAL_FRAME_REQUEST_CANDIDATE` (`node/store/constants.go:75`).
pub const CLOCK_GLOBAL_FRAME_REQUEST_CANDIDATE: u8 = 0xF8;
/// Per-shard-frame fee total (QUIL base units) recorded at materialization;
/// carried by the next frame header for the shard's provers.
pub const CLOCK_SHARD_FRAME_FEE_TOTAL: u8 = 0xF7;
/// Per-shard-frame settlement relay entries recorded at materialization.
pub const CLOCK_SHARD_FRAME_SETTLEMENTS: u8 = 0xF6;
/// Per-shard-frame digest of the shard's accumulator report at that frame
/// (empty for a shard holding no coins), recorded at materialization.
pub const CLOCK_SHARD_FRAME_ACCUMULATOR: u8 = 0xF5;
/// A shard's accumulator report bytes, stored once per distinct digest.
pub const CLOCK_SHARD_ACCUMULATOR_REPORT: u8 = 0xF4;
/// Per-shard-frame spend entries recorded at materialization; later headers
/// relay them for the global commit.
pub const CLOCK_SHARD_FRAME_SPENDS: u8 = 0xF3;
/// Headers of GLOBAL frames held without their request bodies at a height
/// where the store keeps bodies: kept apart from the frame records, which
/// count as whole there (`RocksClockStore::put_global_frame`).
pub const CLOCK_GLOBAL_FRAME_HEADER_ONLY: u8 = 0xF1;
/// Node-local Coin feed route table under the clock keyspace. The `q` tag is
/// reserved so disjoint writes cannot overlap another clock record family.
pub const CLOCK_COIN_FEED_ROUTE_CACHE: u8 = b'q';
pub const COIN_FEED_ROUTE_TAGS: &[[u8; 2]] = &[[CLOCK_FRAME, CLOCK_COIN_FEED_ROUTE_CACHE]];
pub const COIN_FEED_ROUTES_KEY: &[u8] = b"\x00quil/node/coin-feed-proxy/routes/v1";

pub const INDEX_EARLIEST: u8 = 0x10;
pub const INDEX_LATEST: u8 = 0x20;
pub const INDEX_PARENT: u8 = 0x30;

// -----------------------------------------------------------------------
// Hypergraph store indexes — from Go's constants.go:98-130
// -----------------------------------------------------------------------

pub const HG_SHARD_COMMIT: u8 = 0x00;
pub const HG_VERTEX_ADDS_TREE_NODE: u8 = 0x02;
pub const HG_VERTEX_REMOVES_TREE_NODE: u8 = 0x12;
pub const HG_HYPEREDGE_ADDS_TREE_NODE: u8 = 0x03;
pub const HG_HYPEREDGE_REMOVES_TREE_NODE: u8 = 0x13;
pub const HG_VERTEX_ADDS_TREE_NODE_BY_PATH: u8 = 0x22;
pub const HG_VERTEX_REMOVES_TREE_NODE_BY_PATH: u8 = 0x32;
pub const HG_VERTEX_ADDS_SHARD_COMMIT: u8 = 0xE0;
pub const HG_VERTEX_REMOVES_SHARD_COMMIT: u8 = 0xE1;
pub const HG_HYPEREDGE_ADDS_SHARD_COMMIT: u8 = 0xE2;
pub const HG_HYPEREDGE_REMOVES_SHARD_COMMIT: u8 = 0xE3;
pub const HG_ALT_SHARD_COMMIT: u8 = 0xE4;
pub const HG_ALT_SHARD_COMMIT_LATEST: u8 = 0xE5;
pub const HG_ALT_SHARD_ADDRESS_INDEX: u8 = 0xE6;
pub const HG_VERTEX_DATA: u8 = 0xF0;
pub const HG_VERTEX_ADDS_CHANGE_RECORD: u8 = 0x42;
pub const HG_VERTEX_REMOVES_CHANGE_RECORD: u8 = 0x52;
pub const HG_HYPEREDGE_ADDS_CHANGE_RECORD: u8 = 0x43;
pub const HG_HYPEREDGE_REMOVES_CHANGE_RECORD: u8 = 0x53;
pub const HG_HYPERGRAPH_COVERED_PREFIX: u8 = 0xFA;
pub const HG_VERTEX_ADDS_TREE_ROOT: u8 = 0xFC;
pub const HG_VERTEX_REMOVES_TREE_ROOT: u8 = 0xFD;
pub const HG_HYPEREDGE_ADDS_TREE_ROOT: u8 = 0xFE;
pub const HG_HYPEREDGE_REMOVES_TREE_ROOT: u8 = 0xFF;

// Rust-only blob prefixes for the lazy tree cache path.
// These don't conflict with Go's hypergraph indexes (which live
// under the HYPERGRAPH_SHARD=0x09 store prefix, not standalone).
// HG_TREE_BLOB_PREFIX (0x2F) and HG_VERTEX_DATA_PREFIX (0x30) are declared
// with the other store prefixes (`store_prefixes!`).

// Per-node lazy tree backend prefixes. Each radix-trie node lives at
// its own RocksDB key, so loading a 700 GB shard's tree doesn't require
// materializing the whole thing into memory. The migration tool reads
// Go's `[0x09, {0x02,0x12,0x03,0x13}, ...]` per-node entries, decodes
// them via `tries.DeserializeLeafNode`/`DeserializeBranchNode`, then
// re-emits each node into the Rust layout below (using
// `quil_tries::serialize_node_solo`). Go's on-disk node bytes are
// never read by Rust — the migration is the only point of contact.
//
// [0x33, set_byte, phase_byte, l1(1), l2(32), node_key] → solo-node bytes
// [0x34, set_byte, phase_byte, l1(1), l2(32), path_i32_BE × depth] → by-key pointer
//
// `set_byte` and `phase_byte` are the same single-byte encoding as
// the legacy blob layout (see `set_type_byte`/`phase_type_byte`).
//
// The by-path index value is the *full RocksDB by-key key* for that
// node — the lazy walker SeekGE's the by-path index to find the
// deepest covering branch (mirrors Go's `GetNodeByPath`), then issues
// a second `Get` against the returned by-key pointer to fetch the
// node bytes. This is exactly the dual-index scheme Go uses, just
// reshuffled into Rust's keyspace.
// HG_TREE_NODE_BY_KEY (0x33) and HG_TREE_NODE_BY_PATH (0x34) are declared
// with the other store prefixes (`store_prefixes!`).

// -----------------------------------------------------------------------
// Coin store indexes — from Go's constants.go:78-86
// -----------------------------------------------------------------------

pub const COIN_BY_ADDRESS: u8 = 0x00;
pub const COIN_BY_OWNER: u8 = 0x01;
pub const TRANSACTION_BY_ADDRESS: u8 = 0x02;
pub const TRANSACTION_BY_OWNER: u8 = 0x03;
pub const PENDING_TRANSACTION_BY_ADDRESS: u8 = 0x04;
pub const PENDING_TRANSACTION_BY_OWNER: u8 = 0x05;

// -----------------------------------------------------------------------
// Key store indexes — from Go's constants.go:132-152
// -----------------------------------------------------------------------

pub const KEY_DATA: u8 = 0x00;
pub const KEY_IDENTITY: u8 = 0x30;
pub const KEY_PROVING: u8 = 0x31;
pub const KEY_CROSS_SIGNATURE: u8 = 0x40;
pub const KEY_X448_SIGNED_KEY_BY_ID: u8 = 0x50;
pub const KEY_X448_SIGNED_KEY_BY_PARENT: u8 = 0x51;
pub const KEY_X448_SIGNED_KEY_BY_PURPOSE: u8 = 0x52;
pub const KEY_X448_SIGNED_KEY_BY_EXPIRY: u8 = 0x53;
pub const KEY_DECAF448_SIGNED_KEY_BY_ID: u8 = 0x54;
pub const KEY_DECAF448_SIGNED_KEY_BY_PARENT: u8 = 0x55;
pub const KEY_DECAF448_SIGNED_KEY_BY_PURPOSE: u8 = 0x56;
pub const KEY_DECAF448_SIGNED_KEY_BY_EXPIRY: u8 = 0x57;

// -----------------------------------------------------------------------
// Shard store indexes — from Go's constants.go:155-157
// -----------------------------------------------------------------------

pub const APP_SHARD_DATA: u8 = 0x00;

// -----------------------------------------------------------------------
// Dispatch (inbox) store indexes — from Go's constants.go:160-168
// -----------------------------------------------------------------------

pub const INBOX_MESSAGE: u8 = 0x00;
pub const INBOX_MESSAGE_DATA: u8 = 0x01;
pub const INBOX_MESSAGE_BY_ADDR: u8 = 0x02;
pub const INBOX_HUB_BY_ADDR: u8 = 0x10;
pub const INBOX_HUB_ADDS: u8 = 0x11;
pub const INBOX_HUB_DELETES: u8 = 0x12;

// -----------------------------------------------------------------------
// Clock store key builders — matching Go's clock.go exactly
// -----------------------------------------------------------------------

/// [0x00, 0x00, frame_number(8 BE)]
pub fn clock_global_frame_key(frame_number: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(10);
    key.push(CLOCK_FRAME);
    key.push(CLOCK_GLOBAL_FRAME);
    key.extend_from_slice(&frame_number.to_be_bytes());
    key
}

/// [0x00, 0xF1, frame_number(8 BE)]: a GLOBAL header kept apart.
pub fn clock_global_frame_header_only_key(frame_number: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(10);
    key.push(CLOCK_FRAME);
    key.push(CLOCK_GLOBAL_FRAME_HEADER_ONLY);
    key.extend_from_slice(&frame_number.to_be_bytes());
    key
}

/// [0x00, 0x08, frame_number(8 BE), request_index(2 BE)]
pub fn clock_global_frame_request_key(frame_number: u64, request_index: u16) -> Vec<u8> {
    let mut key = Vec::with_capacity(12);
    key.push(CLOCK_FRAME);
    key.push(CLOCK_GLOBAL_FRAME_REQUEST);
    key.extend_from_slice(&frame_number.to_be_bytes());
    key.extend_from_slice(&request_index.to_be_bytes());
    key
}

/// [0x00, 0xF7, filter, frame_number BE]
pub fn clock_shard_frame_fee_total_key(filter: &[u8], frame_number: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(10 + filter.len());
    key.push(CLOCK_FRAME);
    key.push(CLOCK_SHARD_FRAME_FEE_TOTAL);
    key.extend_from_slice(filter);
    key.extend_from_slice(&frame_number.to_be_bytes());
    key
}

/// [0x00, 0xF6, filter, frame_number BE]
pub fn clock_shard_frame_settlements_key(filter: &[u8], frame_number: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(10 + filter.len());
    key.push(CLOCK_FRAME);
    key.push(CLOCK_SHARD_FRAME_SETTLEMENTS);
    key.extend_from_slice(filter);
    key.extend_from_slice(&frame_number.to_be_bytes());
    key
}

pub fn clock_shard_frame_accumulator_key(filter: &[u8], frame_number: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(10 + filter.len());
    key.push(CLOCK_FRAME);
    key.push(CLOCK_SHARD_FRAME_ACCUMULATOR);
    key.extend_from_slice(filter);
    key.extend_from_slice(&frame_number.to_be_bytes());
    key
}

pub fn clock_shard_frame_spends_key(filter: &[u8], frame_number: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(10 + filter.len());
    key.push(CLOCK_FRAME);
    key.push(CLOCK_SHARD_FRAME_SPENDS);
    key.extend_from_slice(filter);
    key.extend_from_slice(&frame_number.to_be_bytes());
    key
}

pub fn clock_shard_accumulator_report_key(filter: &[u8], digest: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + filter.len() + digest.len());
    key.push(CLOCK_FRAME);
    key.push(CLOCK_SHARD_ACCUMULATOR_REPORT);
    key.extend_from_slice(filter);
    key.extend_from_slice(digest);
    key
}

/// Per-frame materialization outcomes: [0x00, 0xF2, frame_number(8 BE)].
pub fn clock_global_frame_outcomes_key(frame_number: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(10);
    key.push(CLOCK_FRAME);
    key.push(CLOCK_GLOBAL_FRAME_OUTCOMES);
    key.extend_from_slice(&frame_number.to_be_bytes());
    key
}

/// [0x00, 0x20]
pub fn clock_global_latest_index() -> Vec<u8> {
    vec![CLOCK_FRAME, INDEX_LATEST | CLOCK_GLOBAL_FRAME]
}

/// [0x00, 0x10]
pub fn clock_global_earliest_index() -> Vec<u8> {
    vec![CLOCK_FRAME, INDEX_EARLIEST | CLOCK_GLOBAL_FRAME]
}

/// [0x00, 0x18]: the lowest global frame whose request bodies are kept. A
/// node that keeps only recent bodies records here where they begin; frames
/// below it keep their headers only.
pub fn clock_global_requests_retained_index() -> Vec<u8> {
    vec![CLOCK_FRAME, INDEX_EARLIEST | CLOCK_GLOBAL_FRAME_REQUEST]
}

/// [0x00, 0x0F, frame_number(8 BE), selector(32 bytes)]
pub fn clock_global_frame_candidate_key(frame_number: u64, selector: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(10 + 32);
    key.push(CLOCK_FRAME);
    key.push(CLOCK_GLOBAL_FRAME_CANDIDATE);
    key.extend_from_slice(&frame_number.to_be_bytes());
    key.extend_from_slice(&right_align(selector, 32));
    key
}

/// [0x00, 0x2F]
pub fn clock_global_frame_candidate_latest_index() -> Vec<u8> {
    vec![CLOCK_FRAME, INDEX_LATEST | CLOCK_GLOBAL_FRAME_CANDIDATE]
}

/// Staged application-shard frames. Only `commit_shard_clock_frame` reads
/// them; no execution plan does, so their cleanup is declared disjoint.
pub const CLOCK_SHARD_STAGED_PREFIXES: &[[u8; 2]] = &[[CLOCK_FRAME, CLOCK_SHARD_STAGED]];

/// Committed application-shard frames and their latest index. An archive
/// stores each frame it admits for serving as a write confined to these
/// prefixes, which makes stale only an execution plan that touched them
/// (`CoordinatedDb::commit_execution`); an ordinary write made every
/// concurrent atomic GLOBAL execution stale. Safety rests on that check, not
/// on what execution reads: GLOBAL execution is not expected to touch them,
/// and one that does still conflicts.
pub const CLOCK_SHARD_SERVING_PREFIXES: &[[u8; 2]] = &[
    [CLOCK_FRAME, CLOCK_SHARD_FRAME],
    [CLOCK_FRAME, INDEX_LATEST | CLOCK_SHARD_FRAME],
];

/// Committed GLOBAL request bodies and their retention index. Only frame
/// reads touch them; a regular node does not execute GLOBAL requests.
pub const GLOBAL_REQUEST_PREFIXES: &[[u8; 2]] = &[
    [CLOCK_FRAME, CLOCK_GLOBAL_FRAME_REQUEST],
    [CLOCK_FRAME, INDEX_EARLIEST | CLOCK_GLOBAL_FRAME_REQUEST],
];

/// GLOBAL headers kept apart from the frame records. Only header reads of a
/// frame with no record reach them, an execution branch's included; a write
/// confined to them does not invalidate an execution plan that read none.
pub const GLOBAL_HEADER_ONLY_PREFIXES: &[[u8; 2]] =
    &[[CLOCK_FRAME, CLOCK_GLOBAL_FRAME_HEADER_ONLY]];

/// GLOBAL candidate headers and request bodies. Execution does not read these;
/// writes confined to them do not invalidate an execution plan that never
/// touched them.
pub const GLOBAL_CANDIDATE_PREFIXES: &[[u8; 2]] = &[
    [CLOCK_FRAME, CLOCK_GLOBAL_FRAME_CANDIDATE],
    [CLOCK_FRAME, CLOCK_GLOBAL_FRAME_REQUEST_CANDIDATE],
];

/// Go's `clockGlobalFrameRequestCandidateKey`:
/// `[0x00, 0xF8, selector, frame_number(8 BE), request_index(2 BE)]`.
/// Note Go appends selector with no width-aligning, so the selector
/// bytes flow into the key as-is.
pub fn clock_global_frame_request_candidate_key(
    selector: &[u8],
    frame_number: u64,
    request_index: u16,
) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + selector.len() + 8 + 2);
    key.push(CLOCK_FRAME);
    key.push(CLOCK_GLOBAL_FRAME_REQUEST_CANDIDATE);
    key.extend_from_slice(selector);
    key.extend_from_slice(&frame_number.to_be_bytes());
    key.extend_from_slice(&request_index.to_be_bytes());
    key
}

/// [0x00, 0x09, rank(8 BE)]
pub fn clock_global_certified_state_key(rank: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(10);
    key.push(CLOCK_FRAME);
    key.push(CLOCK_GLOBAL_CERTIFIED_STATE);
    key.extend_from_slice(&rank.to_be_bytes());
    key
}

/// [0x00, 0x29]
pub fn clock_global_certified_state_latest_index() -> Vec<u8> {
    vec![CLOCK_FRAME, INDEX_LATEST | CLOCK_GLOBAL_CERTIFIED_STATE]
}

/// [0x00, 0x19]
pub fn clock_global_certified_state_earliest_index() -> Vec<u8> {
    vec![CLOCK_FRAME, INDEX_EARLIEST | CLOCK_GLOBAL_CERTIFIED_STATE]
}

/// Go's clockQuorumCertificateKey: [0x00, 0x0B, rank(8 BE)]
/// NOTE: Go ignores the filter parameter — key does NOT include filter.
pub fn clock_quorum_certificate_key(rank: u64, _filter: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(10);
    key.push(CLOCK_FRAME);
    key.push(CLOCK_QUORUM_CERTIFICATE);
    key.extend_from_slice(&rank.to_be_bytes());
    key
}

/// [0x00, 0x2B, filter...]
pub fn clock_quorum_certificate_latest_index(filter: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + filter.len());
    key.push(CLOCK_FRAME);
    key.push(INDEX_LATEST | CLOCK_QUORUM_CERTIFICATE);
    key.extend_from_slice(filter);
    key
}

/// [0x00, 0x0C, rank(8 BE)]
pub fn clock_timeout_certificate_key(rank: u64, _filter: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(10);
    key.push(CLOCK_FRAME);
    key.push(CLOCK_TIMEOUT_CERTIFICATE);
    key.extend_from_slice(&rank.to_be_bytes());
    key
}

/// [0x00, 0x2C, filter...]
pub fn clock_timeout_certificate_latest_index(filter: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + filter.len());
    key.push(CLOCK_FRAME);
    key.push(INDEX_LATEST | CLOCK_TIMEOUT_CERTIFICATE);
    key.extend_from_slice(filter);
    key
}

/// [0x00, 0x1C, filter...]
pub fn clock_timeout_certificate_earliest_index(filter: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + filter.len());
    key.push(CLOCK_FRAME);
    key.push(INDEX_EARLIEST | CLOCK_TIMEOUT_CERTIFICATE);
    key.extend_from_slice(filter);
    key
}

/// Go's `clockShardParentIndexKey`:
/// `[0x00, 0x31, frame_number(8 BE), filter..., right_align(selector, 32)]`
/// (`CLOCK_SHARD_FRAME_INDEX_PARENT` = `0x30 | CLOCK_SHARD_FRAME` = `0x31`)
pub fn clock_shard_parent_index_key(filter: &[u8], frame_number: u64, selector: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(2 + 8 + filter.len() + 32);
    k.push(CLOCK_FRAME);
    k.push(INDEX_PARENT | CLOCK_SHARD_FRAME);
    k.extend_from_slice(&frame_number.to_be_bytes());
    k.extend_from_slice(filter);
    k.extend_from_slice(&right_align(selector, 32));
    k
}

/// Go's `clockProverTrieKey`:
/// `[0x00, 0x03, ring(2 BE), frame_number(8 BE), filter...]`
pub fn clock_prover_trie_key(filter: &[u8], ring: u16, frame_number: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(2 + 2 + 8 + filter.len());
    k.push(CLOCK_FRAME);
    k.push(CLOCK_SHARD_FRAME_FRECENCY);
    k.extend_from_slice(&ring.to_be_bytes());
    k.extend_from_slice(&frame_number.to_be_bytes());
    k.extend_from_slice(filter);
    k
}

/// Go's `clockDataTotalDistanceKey`:
/// `[0x00, 0x04, frame_number(8 BE), filter..., right_align(selector, 32)]`
pub fn clock_data_total_distance_key(filter: &[u8], frame_number: u64, selector: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(2 + 8 + filter.len() + 32);
    k.push(CLOCK_FRAME);
    k.push(CLOCK_TOTAL_DISTANCE);
    k.extend_from_slice(&frame_number.to_be_bytes());
    k.extend_from_slice(filter);
    k.extend_from_slice(&right_align(selector, 32));
    k
}

// -----------------------------------------------------------------------
// Shard frame key builders — matching Go's clock.go argument order
// -----------------------------------------------------------------------

pub fn clock_shard_frame_key(filter: &[u8], frame_number: u64) -> Vec<u8> {
    let mut k = vec![CLOCK_FRAME, CLOCK_SHARD_FRAME];
    k.extend_from_slice(filter);
    k.extend_from_slice(&frame_number.to_be_bytes());
    k
}

pub fn clock_shard_latest_index(filter: &[u8]) -> Vec<u8> {
    let mut k = vec![CLOCK_FRAME, INDEX_LATEST | CLOCK_SHARD_FRAME];
    k.extend_from_slice(filter);
    k
}

pub fn clock_shard_staged_key(selector: &[u8], frame_number: u64) -> Vec<u8> {
    let mut k = vec![CLOCK_FRAME, CLOCK_SHARD_STAGED];
    k.extend_from_slice(selector);
    k.extend_from_slice(&frame_number.to_be_bytes());
    k
}

/// Go: clockProposalVoteKey(rank, filter, identity)
/// Key: [0x00, 0x0D, rank(8 BE), filter..., identity...]
pub fn clock_proposal_vote_key(filter: &[u8], rank: u64, identity: &[u8]) -> Vec<u8> {
    let mut k = vec![CLOCK_FRAME, CLOCK_PROPOSAL_VOTE];
    k.extend_from_slice(&rank.to_be_bytes());
    k.extend_from_slice(filter);
    k.extend_from_slice(identity);
    k
}

pub fn clock_proposal_vote_prefix(filter: &[u8], rank: u64) -> Vec<u8> {
    let mut k = vec![CLOCK_FRAME, CLOCK_PROPOSAL_VOTE];
    k.extend_from_slice(&rank.to_be_bytes());
    k.extend_from_slice(filter);
    k
}

/// Go: clockTimeoutVoteKey(rank, filter, identity)
/// Key: [0x00, 0x0E, rank(8 BE), filter..., identity...]
pub fn clock_timeout_vote_key(filter: &[u8], rank: u64, identity: &[u8]) -> Vec<u8> {
    let mut k = vec![CLOCK_FRAME, CLOCK_TIMEOUT_VOTE];
    k.extend_from_slice(&rank.to_be_bytes());
    k.extend_from_slice(filter);
    k.extend_from_slice(identity);
    k
}

pub fn clock_timeout_vote_prefix(filter: &[u8], rank: u64) -> Vec<u8> {
    let mut k = vec![CLOCK_FRAME, CLOCK_TIMEOUT_VOTE];
    k.extend_from_slice(&rank.to_be_bytes());
    k.extend_from_slice(filter);
    k
}

pub fn clock_total_distance_key(filter: &[u8], frame_number: u64, selector: &[u8]) -> Vec<u8> {
    let mut k = vec![CLOCK_FRAME, CLOCK_TOTAL_DISTANCE];
    k.extend_from_slice(filter);
    k.extend_from_slice(&frame_number.to_be_bytes());
    k.extend_from_slice(selector);
    k
}

pub fn clock_peer_seniority_key(filter: &[u8]) -> Vec<u8> {
    let mut k = vec![CLOCK_FRAME, CLOCK_PEER_SENIORITY];
    k.extend_from_slice(filter);
    k
}

pub fn clock_app_certified_state_key(filter: &[u8], rank: u64) -> Vec<u8> {
    let mut k = vec![CLOCK_FRAME, CLOCK_APP_CERTIFIED_STATE];
    k.extend_from_slice(filter);
    k.extend_from_slice(&rank.to_be_bytes());
    k
}

pub fn clock_app_certified_state_latest_index(filter: &[u8]) -> Vec<u8> {
    let mut k = vec![CLOCK_FRAME, INDEX_LATEST | CLOCK_APP_CERTIFIED_STATE];
    k.extend_from_slice(filter);
    k
}

/// Shard certified state: [0x00, 0x0A, rank(8 BE), filter...]
pub fn clock_shard_certified_state_key(rank: u64, filter: &[u8]) -> Vec<u8> {
    let mut k = vec![CLOCK_FRAME, CLOCK_SHARD_CERTIFIED_STATE];
    k.extend_from_slice(&rank.to_be_bytes());
    k.extend_from_slice(filter);
    k
}

// -----------------------------------------------------------------------
// Hypergraph shard commit key builders — using Go's HYPERGRAPH_SHARD=0x09
// -----------------------------------------------------------------------

/// Shard commit type discriminators matching Go's 0xE0-0xE3.
pub fn shard_commit_type_byte(phase_type: &str, set_type: &str) -> u8 {
    match (set_type, phase_type) {
        ("vertex", "adds") => HG_VERTEX_ADDS_SHARD_COMMIT,
        ("vertex", "removes") => HG_VERTEX_REMOVES_SHARD_COMMIT,
        ("hyperedge", "adds") => HG_HYPEREDGE_ADDS_SHARD_COMMIT,
        ("hyperedge", "removes") => HG_HYPEREDGE_REMOVES_SHARD_COMMIT,
        _ => 0xFF,
    }
}

/// Shard commit key matching Go: [0x09, frame_number(8 BE), commit_type, shard_address...]
pub fn hypergraph_shard_commit_key(
    frame_number: u64,
    phase_type: &str,
    set_type: &str,
    shard_address: &[u8],
) -> Vec<u8> {
    let mut k = Vec::with_capacity(1 + 8 + 1 + shard_address.len());
    k.push(HYPERGRAPH_SHARD);
    k.extend_from_slice(&frame_number.to_be_bytes());
    k.push(shard_commit_type_byte(phase_type, set_type));
    k.extend_from_slice(shard_address);
    k
}

/// Prefix for all shard commits at a given frame: [0x09, frame_number(8 BE)]
pub fn hypergraph_shard_commit_frame_prefix(frame_number: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(1 + 8);
    k.push(HYPERGRAPH_SHARD);
    k.extend_from_slice(&frame_number.to_be_bytes());
    k
}

/// Alt shard commit key: `[0x09, 0xE4, frame_number(8 BE), shard_address...]`.
/// Matches Go's `hypergraphAltShardCommitKey`.
pub fn hypergraph_alt_shard_commit_key(frame_number: u64, shard_address: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(2 + 8 + shard_address.len());
    k.push(HYPERGRAPH_SHARD);
    k.push(HG_ALT_SHARD_COMMIT);
    k.extend_from_slice(&frame_number.to_be_bytes());
    k.extend_from_slice(shard_address);
    k
}

/// Latest-frame marker for an alt shard: `[0x09, 0xE5, shard_address...]`.
pub fn hypergraph_alt_shard_commit_latest_key(shard_address: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(2 + shard_address.len());
    k.push(HYPERGRAPH_SHARD);
    k.push(HG_ALT_SHARD_COMMIT_LATEST);
    k.extend_from_slice(shard_address);
    k
}

/// Address existence index for iterating alt shards.
pub fn hypergraph_alt_shard_address_index_key(shard_address: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(2 + shard_address.len());
    k.push(HYPERGRAPH_SHARD);
    k.push(HG_ALT_SHARD_ADDRESS_INDEX);
    k.extend_from_slice(shard_address);
    k
}

/// Prefix for iterating all alt shard address index entries.
pub fn hypergraph_alt_shard_address_prefix() -> Vec<u8> {
    vec![HYPERGRAPH_SHARD, HG_ALT_SHARD_ADDRESS_INDEX]
}

/// Top-level covered-prefix key — Go writes/reads this at
/// `[0x09, 0xFA]` (see `node/store/hypergraph.go:727`).
pub fn hypergraph_covered_prefix_key() -> Vec<u8> {
    vec![HYPERGRAPH_SHARD, HG_HYPERGRAPH_COVERED_PREFIX]
}

/// Mirror of Go's `hypergraphChangeRecordKey`:
/// `[0x09, change_type, l1(3), l2(32), frame_number(8 BE), key...]`.
/// Returns `None` when the `set_type` / `phase_type` pair doesn't map
/// to a known change-record discriminator (Go silently writes a
/// zero-byte; Rust prefers explicit None so callers can guard).
pub fn hypergraph_change_record_key(
    set_type: &str,
    phase_type: &str,
    shard_key: &quil_types::store::ShardKey,
    frame_number: u64,
    key: &[u8],
) -> Option<Vec<u8>> {
    let change_type = change_record_type_byte(set_type, phase_type)?;
    let mut k = Vec::with_capacity(2 + 3 + 32 + 8 + key.len());
    k.push(HYPERGRAPH_SHARD);
    k.push(change_type);
    k.extend_from_slice(&shard_key.l1);
    k.extend_from_slice(&shard_key.l2);
    k.extend_from_slice(&frame_number.to_be_bytes());
    k.extend_from_slice(key);
    Some(k)
}

/// Mirror of Go's per-set/phase change-record discriminator switch
/// (see `node/store/hypergraph.go:612-628`).
pub fn change_record_type_byte(set_type: &str, phase_type: &str) -> Option<u8> {
    match (set_type, phase_type) {
        ("vertex", "adds") => Some(HG_VERTEX_ADDS_CHANGE_RECORD),
        ("vertex", "removes") => Some(HG_VERTEX_REMOVES_CHANGE_RECORD),
        ("hyperedge", "adds") => Some(HG_HYPEREDGE_ADDS_CHANGE_RECORD),
        ("hyperedge", "removes") => Some(HG_HYPEREDGE_REMOVES_CHANGE_RECORD),
        _ => None,
    }
}

/// Prefix used by `reap_old_changesets` to enumerate every tree-root
/// entry under HYPERGRAPH_SHARD. Go iterates
/// `[0x09, VERTEX_ADDS_TREE_ROOT]..[0x0A, 0x00]` (see
/// `node/store/hypergraph.go:1846-1848`).
pub fn hypergraph_tree_roots_iter_bounds() -> (Vec<u8>, Vec<u8>) {
    (
        vec![HYPERGRAPH_SHARD, HG_VERTEX_ADDS_TREE_ROOT],
        vec![HYPERGRAPH_SHARD + 1, 0x00],
    )
}

// -----------------------------------------------------------------------
// Hypergraph tree blob keys (Rust lazy-cache path)
// -----------------------------------------------------------------------

pub fn hypergraph_tree_blob_key(
    set_type: &str,
    phase_type: &str,
    shard_key: &quil_types::store::ShardKey,
) -> Vec<u8> {
    let mut k = Vec::with_capacity(1 + 1 + 1 + 3 + 32);
    k.push(HG_TREE_BLOB_PREFIX);
    k.push(set_type_byte(set_type));
    k.push(phase_type_byte(phase_type));
    k.extend_from_slice(&shard_key.l1);
    k.extend_from_slice(&shard_key.l2);
    k
}

pub fn hypergraph_vertex_data_prefix(
    set_type: &str,
    phase_type: &str,
    shard_key: &quil_types::store::ShardKey,
) -> Vec<u8> {
    let mut k = Vec::with_capacity(1 + 1 + 1 + 3 + 32);
    k.push(HG_VERTEX_DATA_PREFIX);
    k.push(set_type_byte(set_type));
    k.push(phase_type_byte(phase_type));
    k.extend_from_slice(&shard_key.l1);
    k.extend_from_slice(&shard_key.l2);
    k
}

pub fn hypergraph_vertex_data_key(
    set_type: &str,
    phase_type: &str,
    shard_key: &quil_types::store::ShardKey,
    vertex_key: &[u8],
) -> Vec<u8> {
    let mut k = hypergraph_vertex_data_prefix(set_type, phase_type, shard_key);
    k.extend_from_slice(vertex_key);
    k
}

// -----------------------------------------------------------------------
// Versioned (MVCC) blob keyspace
//
// The forest is version-addressable but the blob KV historically was not, which
// let an incremental sync diff the forest at a pinned version while fetching the
// LATEST blob → a race. The v2 keyspace carries the per-`(shard,phase)` commit
// version (NON-inverted, big-endian) as an 8-byte SUFFIX so a reverse-seek to
// `vk_prefix ‖ V` lands on the latest write with version ≤ V (MVCC read). The
// version is fixed-width, so `vk = key[shard_prefix .. len-8]` recovers it
// regardless of vertex-key length. Distinct prefix byte (0x31) from the legacy
// unversioned keyspace (0x30) so the two coexist during migration.
// -----------------------------------------------------------------------
// HG_VERTEX_DATA_V2 (0x31), HG_ROOT_VERSION (0x35) and HG_APP_MANIFEST
// (0x36) are declared with the other store prefixes (`store_prefixes!`).

/// `[0x31][set][phase][l1(3)][l2(32)]` — scan prefix for all versioned blobs of a shard.
pub fn hypergraph_vertex_data_v2_shard_prefix(
    set_type: &str,
    phase_type: &str,
    shard_key: &quil_types::store::ShardKey,
) -> Vec<u8> {
    let mut k = Vec::with_capacity(1 + 1 + 1 + 3 + 32);
    k.push(HG_VERTEX_DATA_V2);
    k.push(set_type_byte(set_type));
    k.push(phase_type_byte(phase_type));
    k.extend_from_slice(&shard_key.l1);
    k.extend_from_slice(&shard_key.l2);
    k
}

/// `…shard_prefix ‖ vertex_key` — the per-vertex prefix a version suffix appends to.
pub fn hypergraph_vertex_data_v2_vk_prefix(
    set_type: &str,
    phase_type: &str,
    shard_key: &quil_types::store::ShardKey,
    vertex_key: &[u8],
) -> Vec<u8> {
    let mut k = hypergraph_vertex_data_v2_shard_prefix(set_type, phase_type, shard_key);
    k.extend_from_slice(vertex_key);
    k
}

/// The shard holding every prover, allocation and leaf-root registration.
pub fn prover_registry_shard() -> quil_types::store::ShardKey {
    quil_types::store::ShardKey {
        l1: [0; 3],
        l2: [0xff; 32],
    }
}

/// Every key prefix a prover registry scan reads: the fixed vertex rows of
/// the prover shard's add and remove phases, legacy and versioned. Stores
/// watch these so a registry scan can be reused while none was written.
pub fn prover_registry_key_prefixes() -> Vec<Vec<u8>> {
    prover_registry_row_prefixes()
        .into_iter()
        .map(|(_, prefix)| prefix)
        .collect()
}

/// Keep the entire vertex address for every phase and both key layouts.
/// A suffix beyond this width cannot distinguish two logical registry rows.
pub fn prover_registry_row_watch() -> (Vec<Vec<u8>>, usize) {
    let prefixes = prover_registry_key_prefixes();
    let width = prefixes.iter().map(Vec::len).max().unwrap_or_default() + 32;
    (prefixes, width)
}

/// [`prover_registry_key_prefixes`] with each prefix's phase. A row's
/// 32-byte vertex address follows its prefix (then, versioned, its version).
pub fn prover_registry_row_prefixes() -> Vec<(&'static str, Vec<u8>)> {
    let shard = prover_registry_shard();
    let mut prefixes = Vec::new();
    for phase in ["adds", "removes"] {
        for mut prefix in [
            hypergraph_vertex_data_prefix("vertex", phase, &shard),
            hypergraph_vertex_data_v2_shard_prefix("vertex", phase, &shard),
        ] {
            prefix.extend_from_slice(&shard.l2);
            prefixes.push((phase, prefix));
        }
    }
    prefixes
}

/// The phase index (0 adds, 1 removes) and data address of the prover-shard
/// vertex row a store key writes: one of [`prover_registry_row_prefixes`]
/// followed by the address, then, versioned, its version. `None` for any
/// other key, including one under those prefixes of another length.
pub fn prover_registry_row_of_key(key: &[u8]) -> Option<(usize, [u8; 32])> {
    static PREFIXES: std::sync::OnceLock<Vec<(usize, usize, Vec<u8>)>> = std::sync::OnceLock::new();
    let prefixes = PREFIXES.get_or_init(|| {
        prover_registry_row_prefixes()
            .into_iter()
            .map(|(phase, prefix)| {
                let index = usize::from(phase == "removes");
                let versioned = prefix.first() == Some(&HG_VERTEX_DATA_V2);
                (
                    index,
                    prefix.len() + 32 + if versioned { 8 } else { 0 },
                    prefix,
                )
            })
            .collect()
    });
    let (phase, _, prefix) = prefixes
        .iter()
        .find(|(_, len, prefix)| key.len() == *len && key.starts_with(prefix))?;
    let address = key.get(prefix.len()..prefix.len() + 32)?.try_into().ok()?;
    Some((*phase, address))
}

/// `…vk_prefix ‖ version_be(8)` — the full MVCC key for one vertex at one version.
pub fn hypergraph_vertex_data_v2_key(
    set_type: &str,
    phase_type: &str,
    shard_key: &quil_types::store::ShardKey,
    vertex_key: &[u8],
    version: u64,
) -> Vec<u8> {
    let mut k = hypergraph_vertex_data_v2_vk_prefix(set_type, phase_type, shard_key, vertex_key);
    k.extend_from_slice(&version.to_be_bytes());
    k
}

/// `[0x35][set][phase][l1(3)][l2(32)][root_hash(32)]` — root→version index key.
pub fn hypergraph_root_version_key(
    set_type: &str,
    phase_type: &str,
    shard_id: &[u8],
    root_hash: &[u8],
) -> Vec<u8> {
    let mut k = Vec::with_capacity(1 + 1 + 1 + shard_id.len() + root_hash.len());
    k.push(HG_ROOT_VERSION);
    k.push(set_type_byte(set_type));
    k.push(phase_type_byte(phase_type));
    k.extend_from_slice(shard_id);
    k.extend_from_slice(root_hash);
    k
}

/// `[0x36][set][phase][app(32)][app_root(32)]` — split-app manifest key.
pub fn hypergraph_app_manifest_key(
    set_type: &str,
    phase_type: &str,
    app_address: &[u8],
    app_root: &[u8],
) -> Vec<u8> {
    let mut k = Vec::with_capacity(1 + 1 + 1 + app_address.len() + app_root.len());
    k.push(HG_APP_MANIFEST);
    k.push(set_type_byte(set_type));
    k.push(phase_type_byte(phase_type));
    k.extend_from_slice(app_address);
    k.extend_from_slice(app_root);
    k
}

// -----------------------------------------------------------------------
// Per-node lazy tree backend key builders.
//
// `node_key` is whatever bytes the in-memory tree uses as the node's
// identity (Go uses sha3 of the path; Rust just hands the same bytes
// through, since the value isn't interpreted by the store).
// `path` is the radix-trie nibble path for this node, as a slice of
// i32 nibbles big-endian-encoded into the key.
// -----------------------------------------------------------------------

pub fn hypergraph_tree_node_by_key_prefix(
    set_type: &str,
    phase_type: &str,
    shard_key: &quil_types::store::ShardKey,
) -> Vec<u8> {
    let mut k = Vec::with_capacity(3 + 1 + 32);
    k.push(HG_TREE_NODE_BY_KEY);
    k.push(set_type_byte(set_type));
    k.push(phase_type_byte(phase_type));
    k.extend_from_slice(&shard_key.l1);
    k.extend_from_slice(&shard_key.l2);
    k
}

pub fn hypergraph_tree_node_by_key(
    set_type: &str,
    phase_type: &str,
    shard_key: &quil_types::store::ShardKey,
    node_key: &[u8],
) -> Vec<u8> {
    let mut k = hypergraph_tree_node_by_key_prefix(set_type, phase_type, shard_key);
    k.extend_from_slice(node_key);
    k
}

pub fn hypergraph_tree_node_by_path_prefix(
    set_type: &str,
    phase_type: &str,
    shard_key: &quil_types::store::ShardKey,
) -> Vec<u8> {
    let mut k = Vec::with_capacity(3 + 1 + 32);
    k.push(HG_TREE_NODE_BY_PATH);
    k.push(set_type_byte(set_type));
    k.push(phase_type_byte(phase_type));
    k.extend_from_slice(&shard_key.l1);
    k.extend_from_slice(&shard_key.l2);
    k
}

/// Path is encoded as one big-endian u64 per nibble. Go writes nibbles
/// in by-path keys as `binary.BigEndian.AppendUint64(key, uint64(p))`
/// at `node/store/hypergraph.go:553` — 8 bytes per nibble. The earlier
/// Rust port used 4 bytes (i32), which made every cross-implementation
/// SeekGE land on the wrong sort position and miss every migrated
/// child entry. Match Go exactly here.
pub fn hypergraph_tree_node_by_path(
    set_type: &str,
    phase_type: &str,
    shard_key: &quil_types::store::ShardKey,
    path: &[i32],
) -> Vec<u8> {
    let mut k = hypergraph_tree_node_by_path_prefix(set_type, phase_type, shard_key);
    for &p in path {
        k.extend_from_slice(&(p as u64).to_be_bytes());
    }
    k
}

// -----------------------------------------------------------------------
// Consensus store key builders. `[CONSENSUS(0x0C), CONSENSUS_STATE(0x00),
// filter]` and `[CONSENSUS(0x0C), CONSENSUS_LIVENESS(0x01), filter]`
// — same layout Go's `node/store/consensus.go` uses, so a node that
// migrated from Go writes back into the same keyspace.
// -----------------------------------------------------------------------

pub fn consensus_state_key(filter: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(2 + filter.len());
    k.push(CONSENSUS);
    k.push(CONSENSUS_STATE);
    k.extend_from_slice(filter);
    k
}

pub fn consensus_liveness_key(filter: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(2 + filter.len());
    k.push(CONSENSUS);
    k.push(CONSENSUS_LIVENESS);
    k.extend_from_slice(filter);
    k
}

/// Key for the per-shard "highest materialized frame" cursor. Value is
/// an 8-byte big-endian `u64`. See [`CONSENSUS_MATERIALIZED_CURSOR`].
pub fn consensus_materialized_cursor_key(filter: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(2 + filter.len());
    k.push(CONSENSUS);
    k.push(CONSENSUS_MATERIALIZED_CURSOR);
    k.extend_from_slice(filter);
    k
}

/// Key for the single GLOBAL "highest materialized frame" cursor. Value is
/// an 8-byte big-endian `u64`. There is exactly ONE such key (no filter) —
/// it tracks the global materializer's CRDT frontier and is staged into the
/// CRDT commit's own batch. See [`CONSENSUS_GLOBAL_MATERIALIZED_CURSOR`].
pub fn global_materialized_cursor_key() -> Vec<u8> {
    vec![CONSENSUS, CONSENSUS_GLOBAL_MATERIALIZED_CURSOR]
}

pub fn app_history_discarded_key() -> Vec<u8> {
    vec![CONSENSUS, CONSENSUS_APP_HISTORY_DISCARDED]
}

/// Key of `filter`'s pending re-anchor at its session fence. See
/// [`CONSENSUS_APP_REANCHOR`].
pub fn app_reanchor_key(filter: &[u8]) -> Vec<u8> {
    let mut key = vec![CONSENSUS, CONSENSUS_APP_REANCHOR];
    key.extend_from_slice(filter);
    key
}

/// Key of `filter`'s dropped-lineage record. See
/// [`CONSENSUS_APP_LINEAGE_DROPPED`].
pub fn app_lineage_dropped_key(filter: &[u8]) -> Vec<u8> {
    let mut key = vec![CONSENSUS, CONSENSUS_APP_LINEAGE_DROPPED];
    key.extend_from_slice(filter);
    key
}

/// Key of `filter`'s attested base roots. See
/// [`CONSENSUS_APP_ATTESTED_BASE`].
pub fn app_attested_base_key(filter: &[u8]) -> Vec<u8> {
    let mut key = vec![CONSENSUS, CONSENSUS_APP_ATTESTED_BASE];
    key.extend_from_slice(filter);
    key
}

/// The key ranges that hold application-shard frame chains (as opposed to
/// application state and GLOBAL frames), each `[start, end)`:
/// - clock: shard frames, staged shard frames, prover-trie and total-distance
///   rows, app and shard certified states, and the shard earliest, latest,
///   certified-latest and parent indexes;
/// - per-frame relay records: spends, accumulator reports and digests,
///   settlements and fee totals (`0xF3..0xF8`; GLOBAL outcomes are `0xF2`,
///   GLOBAL request candidates `0xF8`);
/// - consensus: per-filter legacy state and liveness (a GLOBAL row has no
///   filter and is kept), application materialized cursors, history
///   recovery progress, pending re-anchors, dropped-lineage records, the
///   sealed shard states still to index and attested base roots.
pub fn app_frame_history_ranges() -> Vec<(Vec<u8>, Vec<u8>)> {
    let clock = |from: u8, to: u8| (vec![CLOCK_FRAME, from], vec![CLOCK_FRAME, to]);
    vec![
        clock(CLOCK_SHARD_FRAME, CLOCK_SHARD_FRAME + 1),
        clock(CLOCK_SHARD_STAGED, CLOCK_SHARD_STAGED + 1),
        clock(CLOCK_SHARD_FRAME_FRECENCY, CLOCK_SHARD_FRAME_FRECENCY + 1),
        clock(CLOCK_TOTAL_DISTANCE, CLOCK_TOTAL_DISTANCE + 1),
        clock(CLOCK_APP_CERTIFIED_STATE, CLOCK_APP_CERTIFIED_STATE + 1),
        clock(CLOCK_SHARD_CERTIFIED_STATE, CLOCK_SHARD_CERTIFIED_STATE + 1),
        clock(
            INDEX_EARLIEST | CLOCK_SHARD_FRAME,
            (INDEX_EARLIEST | CLOCK_SHARD_FRAME) + 1,
        ),
        clock(
            INDEX_LATEST | CLOCK_SHARD_FRAME,
            (INDEX_LATEST | CLOCK_SHARD_FRAME) + 1,
        ),
        clock(
            INDEX_LATEST | CLOCK_APP_CERTIFIED_STATE,
            (INDEX_LATEST | CLOCK_APP_CERTIFIED_STATE) + 1,
        ),
        clock(
            INDEX_PARENT | CLOCK_SHARD_FRAME,
            (INDEX_PARENT | CLOCK_SHARD_FRAME) + 1,
        ),
        clock(
            CLOCK_SHARD_FRAME_SPENDS,
            CLOCK_GLOBAL_FRAME_REQUEST_CANDIDATE,
        ),
        (
            vec![CONSENSUS, CONSENSUS_STATE, 0x00],
            vec![CONSENSUS, CONSENSUS_LIVENESS],
        ),
        (
            vec![CONSENSUS, CONSENSUS_LIVENESS, 0x00],
            vec![CONSENSUS, CONSENSUS_MATERIALIZED_CURSOR],
        ),
        (
            vec![CONSENSUS, CONSENSUS_MATERIALIZED_CURSOR],
            vec![CONSENSUS, CONSENSUS_MATERIALIZED_CURSOR + 1],
        ),
        (
            vec![CONSENSUS, CONSENSUS_HISTORY_RECOVERY],
            vec![CONSENSUS, CONSENSUS_HISTORY_RECOVERY + 1],
        ),
        (
            vec![CONSENSUS, CONSENSUS_APP_REANCHOR],
            vec![CONSENSUS, CONSENSUS_APP_REANCHOR + 1],
        ),
        (
            vec![CONSENSUS, CONSENSUS_APP_LINEAGE_DROPPED],
            vec![CONSENSUS, CONSENSUS_APP_LINEAGE_DROPPED + 1],
        ),
        (
            vec![CONSENSUS, CONSENSUS_OWED_SEALED_SHARDS],
            vec![CONSENSUS, CONSENSUS_OWED_SEALED_SHARDS + 1],
        ),
        (
            vec![CONSENSUS, CONSENSUS_APP_ATTESTED_BASE],
            vec![CONSENSUS, CONSENSUS_APP_ATTESTED_BASE + 1],
        ),
    ]
}

pub fn global_execution_checkpoint_key() -> Vec<u8> {
    vec![CONSENSUS, CONSENSUS_GLOBAL_EXECUTION_CHECKPOINT]
}

pub fn global_execution_pending_key() -> Vec<u8> {
    vec![CONSENSUS, CONSENSUS_GLOBAL_EXECUTION_PENDING]
}

/// See [`CONSENSUS_STATE_JUMP_UNFINISHED`].
pub fn state_jump_unfinished_key() -> Vec<u8> {
    vec![CONSENSUS, CONSENSUS_STATE_JUMP_UNFINISHED]
}

pub fn global_boundary_pass_key() -> Vec<u8> {
    vec![CONSENSUS, CONSENSUS_GLOBAL_BOUNDARY_PASS]
}

/// See [`CONSENSUS_GLOBAL_WORLD_SIZE`].
pub fn global_world_size_key() -> Vec<u8> {
    vec![CONSENSUS, CONSENSUS_GLOBAL_WORLD_SIZE]
}

/// See [`CONSENSUS_OWED_SEALED_SHARDS`].
pub fn owed_sealed_shards_key() -> Vec<u8> {
    vec![CONSENSUS, CONSENSUS_OWED_SEALED_SHARDS]
}

pub fn app_history_recovery_key(filter: &[u8], session: &[u8; 32]) -> Vec<u8> {
    let mut key = vec![CONSENSUS, CONSENSUS_HISTORY_RECOVERY];
    key.extend_from_slice(filter);
    key.extend_from_slice(session);
    key
}

// -----------------------------------------------------------------------
// Token store key builders
// -----------------------------------------------------------------------

pub fn coin_key(address: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + address.len());
    key.push(COIN);
    key.push(COIN_BY_ADDRESS);
    key.extend_from_slice(address);
    key
}

pub fn coin_by_owner_key(owner: &[u8], address: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + owner.len() + address.len());
    key.push(COIN);
    key.push(COIN_BY_OWNER);
    key.extend_from_slice(owner);
    key.extend_from_slice(address);
    key
}

pub fn transaction_key(domain: &[u8], address: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + domain.len() + address.len());
    key.push(COIN);
    key.push(TRANSACTION_BY_ADDRESS);
    key.extend_from_slice(domain);
    key.extend_from_slice(address);
    key
}

pub fn transaction_by_owner_key(domain: &[u8], owner: &[u8], address: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + domain.len() + owner.len() + address.len());
    key.push(COIN);
    key.push(TRANSACTION_BY_OWNER);
    key.extend_from_slice(domain);
    key.extend_from_slice(owner);
    key.extend_from_slice(address);
    key
}

pub fn pending_transaction_key(domain: &[u8], address: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + domain.len() + address.len());
    key.push(COIN);
    key.push(PENDING_TRANSACTION_BY_ADDRESS);
    key.extend_from_slice(domain);
    key.extend_from_slice(address);
    key
}

pub fn pending_transaction_by_owner_key(domain: &[u8], owner: &[u8], address: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + domain.len() + owner.len() + address.len());
    key.push(COIN);
    key.push(PENDING_TRANSACTION_BY_OWNER);
    key.extend_from_slice(domain);
    key.extend_from_slice(owner);
    key.extend_from_slice(address);
    key
}

// -----------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------

fn set_type_byte(set_type: &str) -> u8 {
    match set_type {
        "vertex" => 0,
        "hyperedge" => 1,
        _ => 0xFF,
    }
}

fn phase_type_byte(phase_type: &str) -> u8 {
    match phase_type {
        "adds" => 0,
        "removes" => 1,
        _ => 0xFF,
    }
}

/// The first key past every key starting with `prefix`; empty past `ff..`.
fn prefix_end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    while end.last() == Some(&0xff) {
        end.pop();
    }
    if let Some(last) = end.last_mut() {
        *last += 1;
    }
    end
}

/// The keyspaces a store's size line names
/// ([`quil_forest::storage_health::log_store_sizes`]): each top-level
/// prefix, with GLOBAL's forest trees and versioned blobs, and the GLOBAL
/// and shard frames, apart from the rest of theirs. Sorted and disjoint.
pub fn size_keyspaces() -> Vec<quil_forest::storage_health::Keyspace> {
    let global = prover_registry_shard();
    // Tree ids encode their length in a byte: the current 33-byte
    // phase+application id and GLOBAL's longer legacy ones.
    let forest_global: Vec<Vec<u8>> = (33..=255u8)
        .flat_map(|length| (0..4u8).map(move |phase| (length, phase)))
        .map(|(length, phase)| {
            let mut prefix = crate::FOREST_NAMESPACE.to_vec();
            prefix.extend_from_slice(&[3, length, phase]);
            prefix.extend_from_slice(&global.l2);
            prefix
        })
        .collect();
    let blobs_global: Vec<Vec<u8>> = [
        ("vertex", "adds"),
        ("vertex", "removes"),
        ("hyperedge", "adds"),
        ("hyperedge", "removes"),
    ]
    .iter()
    .map(|(set, phase)| hypergraph_vertex_data_v2_shard_prefix(set, phase, &global))
    .collect();
    let mut prefixes = STORE_PREFIXES.to_vec();
    prefixes.sort_by_key(|(_, prefix)| *prefix);
    let mut keyspaces = Vec::new();
    let mut add = |name, start: Vec<u8>, end: Vec<u8>| {
        keyspaces.push(quil_forest::storage_health::Keyspace { name, start, end })
    };
    for (name, prefix) in prefixes {
        let parts: Vec<(&'static str, Vec<Vec<u8>>)> = match prefix {
            CLOCK_FRAME => vec![
                ("global_frames", vec![vec![CLOCK_FRAME, CLOCK_GLOBAL_FRAME]]),
                ("shard_frames", vec![vec![CLOCK_FRAME, CLOCK_SHARD_FRAME]]),
            ],
            HG_VERTEX_DATA_V2 => vec![("blobs_global", blobs_global.clone())],
            FOREST_PREFIX => vec![("forest_global", forest_global.clone())],
            _ => Vec::new(),
        };
        let mut inner: Vec<_> = parts
            .into_iter()
            .flat_map(|(part, starts)| starts.into_iter().map(move |start| (part, start)))
            .collect();
        inner.sort_by(|a, b| a.1.cmp(&b.1));
        // The rest of the prefix fills the gaps between its parts.
        let mut at = vec![prefix];
        for (part, start) in inner {
            let end = prefix_end(&start);
            if at < start {
                add(name, at, start.clone());
            }
            add(part, start, end.clone());
            at = end;
        }
        let end = prefix_end(&[prefix]);
        if end.is_empty() || at < end {
            add(name, at, end);
        }
    }
    keyspaces
}

fn right_align(data: &[u8], size: usize) -> Vec<u8> {
    let l = data.len();
    if l == size {
        return data.to_vec();
    }
    if l > size {
        return data[l - size..].to_vec();
    }
    let mut result = vec![0u8; size];
    result[size - l..].copy_from_slice(data);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The size line's keyspaces are sorted and disjoint, and set GLOBAL's
    /// forest trees, versioned blobs and frames apart from the rest of
    /// their prefixes, which still count.
    #[test]
    fn size_keyspaces_set_global_apart_and_cover_the_rest_of_each_prefix() {
        let keyspaces = size_keyspaces();
        for pair in keyspaces.windows(2) {
            assert!(
                !pair[0].end.is_empty() && pair[0].end <= pair[1].start,
                "{pair:?}"
            );
        }
        let name = |key: &[u8]| {
            keyspaces
                .iter()
                .find(|space| {
                    space.start.as_slice() <= key
                        && (space.end.is_empty() || key < space.end.as_slice())
                })
                .map(|space| space.name)
        };
        let tree = |length: u8, app: [u8; 32]| {
            let mut key = vec![0xf7, 3, length, 2];
            key.extend_from_slice(&app);
            key.extend_from_slice(b"n-node");
            key
        };
        let app = quil_types::store::ShardKey {
            l1: [1; 3],
            l2: [0xaa; 32],
        };
        let blob = |shard: &quil_types::store::ShardKey| {
            let mut key = hypergraph_vertex_data_v2_shard_prefix("hyperedge", "removes", shard);
            key.extend_from_slice(&[7; 40]);
            key
        };
        for (key, expected) in [
            (clock_global_frame_key(42), "global_frames"),
            (vec![CLOCK_FRAME, CLOCK_SHARD_FRAME, 9], "shard_frames"),
            (vec![CLOCK_FRAME, CLOCK_COMPACTION, 9], "clock"),
            (tree(33, [0xff; 32]), "forest_global"),
            (tree(40, [0xff; 32]), "forest_global"),
            (tree(33, [0xaa; 32]), "forest_other"),
            (vec![0xf7, 0xfe, 3, 33], "forest_other"),
            (blob(&prover_registry_shard()), "blobs_global"),
            (blob(&app), "blobs_app"),
            (vec![HG_ROOT_VERSION, 1], "root_index"),
            (vec![WORKER, 0xff, 0xff], "workers"),
            (vec![0x37, 0x01, 9], "large_vertex_index"),
            (b"MIGRATION".to_vec(), "schema_version"),
            (b"hgsz:buckets".to_vec(), "size_records"),
            (b"local:remote-workers:".to_vec(), "local_records"),
            (b"quil/local/".to_vec(), "named_records"),
        ] {
            assert_eq!(name(&key), Some(expected), "{key:02x?}");
        }
        assert_eq!(name(&[0x50, 1]), None, "an unknown prefix stays unlisted");
    }

    /// Every store prefix is covered whole by keyspaces of its own name or
    /// its named parts, the lazy tree node indexes included; a first byte no
    /// store prefix declares stays unlisted.
    #[test]
    fn every_store_prefix_lands_in_its_named_keyspace() {
        for byte in 0..=u8::MAX {
            let declared = STORE_PREFIXES.iter().filter(|(_, p)| *p == byte).count();
            assert!(declared <= 1, "{byte:#04x} declared twice");
        }
        let keyspaces = size_keyspaces();
        let name = |key: &[u8]| {
            keyspaces
                .iter()
                .find(|space| {
                    space.start.as_slice() <= key
                        && (space.end.is_empty() || key < space.end.as_slice())
                })
                .map(|space| space.name)
        };
        for (expected, prefix) in STORE_PREFIXES {
            assert_eq!(name(&[*prefix]), Some(*expected), "{prefix:#04x}");
            let mut at = vec![*prefix];
            for space in keyspaces.iter().filter(|space| space.start[0] == *prefix) {
                assert_eq!(space.start, at, "a gap in {prefix:#04x}");
                at = space.end.clone();
            }
            assert_eq!(at, prefix_end(&[*prefix]), "{prefix:#04x} ends early");
        }
        assert_eq!(
            name(&[HG_TREE_NODE_BY_KEY, 0, 2]),
            Some("tree_nodes_by_key")
        );
        assert_eq!(
            name(&[HG_TREE_NODE_BY_PATH, 0, 2]),
            Some("tree_nodes_by_path")
        );
        for byte in 0..=u8::MAX {
            if STORE_PREFIXES.iter().all(|(_, p)| *p != byte) {
                assert_eq!(name(&[byte, 1]), None, "{byte:#04x}");
            }
        }
    }

    #[test]
    fn global_frame_key_matches_go() {
        let key = clock_global_frame_key(42);
        assert_eq!(key.len(), 10);
        assert_eq!(key[0], CLOCK_FRAME); // 0x00
        assert_eq!(key[1], CLOCK_GLOBAL_FRAME); // 0x00
        assert_eq!(&key[2..], &42u64.to_be_bytes());
    }

    #[test]
    fn materialized_cursor_key_layout() {
        // [CONSENSUS(0x0C), CONSENSUS_MATERIALIZED_CURSOR(0x02), filter...]
        let key = consensus_materialized_cursor_key(&[0xAB, 0xCD]);
        assert_eq!(key.len(), 4);
        assert_eq!(key[0], CONSENSUS); // 0x0C
        assert_eq!(key[1], CONSENSUS_MATERIALIZED_CURSOR); // 0x02
        assert_eq!(&key[2..], &[0xAB, 0xCD]);
        // Distinct from the state/liveness keys for the same filter so
        // the cursor can't clobber persisted consensus/liveness state.
        assert_ne!(key, consensus_state_key(&[0xAB, 0xCD]));
        assert_ne!(key, consensus_liveness_key(&[0xAB, 0xCD]));
    }

    #[test]
    fn proposal_vote_key_matches_go() {
        // Go: [0x00, 0x0D, rank(8BE), filter..., identity...]
        let key = clock_proposal_vote_key(&[0xAA], 5, &[0xBB]);
        assert_eq!(key[0], 0x00);
        assert_eq!(key[1], 0x0D); // CLOCK_PROPOSAL_VOTE
        assert_eq!(&key[2..10], &5u64.to_be_bytes()); // rank
        assert_eq!(key[10], 0xAA); // filter
        assert_eq!(key[11], 0xBB); // identity
    }

    #[test]
    fn timeout_vote_key_matches_go() {
        let key = clock_timeout_vote_key(&[0xCC], 7, &[0xDD]);
        assert_eq!(key[1], 0x0E); // CLOCK_TIMEOUT_VOTE
        assert_eq!(&key[2..10], &7u64.to_be_bytes());
    }

    #[test]
    fn quorum_certificate_key_ignores_filter_like_go() {
        // Go ignores the filter parameter
        let key1 = clock_quorum_certificate_key(10, &[0xAA, 0xBB]);
        let key2 = clock_quorum_certificate_key(10, &[]);
        assert_eq!(key1, key2); // filter doesn't affect key
        assert_eq!(key1.len(), 10);
        assert_eq!(key1[1], 0x0B);
    }

    #[test]
    fn shard_commit_uses_hypergraph_shard_prefix() {
        let key = hypergraph_shard_commit_key(100, "adds", "vertex", &[0xAA; 4]);
        assert_eq!(key[0], HYPERGRAPH_SHARD); // 0x09, not 0x31
        assert_eq!(&key[1..9], &100u64.to_be_bytes());
        assert_eq!(key[9], HG_VERTEX_ADDS_SHARD_COMMIT); // 0xE0
    }

    #[test]
    fn total_distance_key_matches_go() {
        let key = clock_total_distance_key(&[0x01], 42, &[0x02]);
        assert_eq!(key[1], 0x04); // CLOCK_TOTAL_DISTANCE = 0x04
    }

    #[test]
    fn timeout_certificate_key_matches_go() {
        let key = clock_timeout_certificate_key(99, &[]);
        assert_eq!(key[1], 0x0C); // CLOCK_TIMEOUT_CERTIFICATE
        assert_eq!(key.len(), 10);
    }

    #[test]
    fn latest_index() {
        assert_eq!(clock_global_latest_index(), vec![0x00, 0x20]);
    }

    #[test]
    fn global_frame_request_key() {
        let key = clock_global_frame_request_key(42, 3);
        assert_eq!(key.len(), 12);
        assert_eq!(key[1], 0x08);
    }

    #[test]
    fn right_align_exact() {
        assert_eq!(right_align(&[1, 2, 3], 3), vec![1, 2, 3]);
    }

    #[test]
    fn right_align_pad() {
        assert_eq!(right_align(&[1, 2], 4), vec![0, 0, 1, 2]);
    }

    #[test]
    fn right_align_trim() {
        assert_eq!(right_align(&[1, 2, 3, 4], 2), vec![3, 4]);
    }
}
