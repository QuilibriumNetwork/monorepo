mod autonat_health;
mod autonat_servers;
pub mod blossomsub_behaviour;
mod dial_guard;
pub mod direct;
mod dns_config;
pub mod ed448_identity;
pub mod ed448_noise;
pub mod ed448_noise_transport;
pub mod ed448_peer;
pub mod external_addr;
pub mod falcon_identity;
pub mod global_frame_gate;
pub mod gossip_traffic;
pub mod handler;
pub mod metrics;
pub mod node;
pub mod onion;
mod own_frames;
pub mod peer_authenticator;
pub mod peer_info;
pub mod pqnoise;
pub mod pqnoise_transport;
pub mod protocol;
mod quic_close;
pub mod signer_registry;
pub mod tls_debug;

// The BlossomSub behaviour + event + validation-result surface come from the
// `blossomsub_behaviour` bridge over stock `libp2p::gossipsub`.
pub use blossomsub_behaviour::{BlossomSubBehaviour, BlossomSubEvent, ValidationResult};
pub use direct::{DirectOutcome, DirectStatsSnapshot};
pub use ed448_identity::{peer_id_from_ed448_pubkey, Ed448Identity};
pub use falcon_identity::{
    falcon_identity_self_check, generate_falcon_signing_key, peer_id_base58_from_falcon_pubkey,
    peer_id_from_falcon_pubkey,
};
pub use global_frame_gate::{FrameStatus, GlobalFrameGate};
pub use gossip_traffic::{
    ClassTraffic, Flow, GossipClass, GossipTraffic, GossipTrafficSnapshot, TrafficKind,
};
pub use libp2p::identity::Keypair;
pub use libp2p::PeerId;
pub use node::{set_strict_shard_gossip, strict_shard_gossip, P2PHandle, P2PNode, ReceivedMessage};
pub use peer_authenticator::{AllowedPeerPolicy, AuthState, PeerAuthenticator};
pub use peer_info::{
    build_worker_reachability, classify_peer_info_message, decode_canonical_key_registry,
    decode_canonical_peer_info, encode_canonical_peer_info, encode_key_registry,
    encode_signed_key_registry, key_registry_timestamp_message, peek_key_registry_timestamp,
    peek_peer_info_timestamp, set_strict_peer_info_validation, strict_peer_info_validation,
    verify_key_registry_timestamp, verify_peer_info, CanonicalCapability, CanonicalKeyRegistry,
    CanonicalPeerInfo, CanonicalReachability, InMemoryPeerInfoManager, PeerInfoMessage,
    ARCHIVE_SERVICE_CAPABILITY_ID, BUILD_FINGERPRINT_CAPABILITY_ID, KEY_REGISTRY_TIMESTAMP_DOMAIN,
    KEY_REGISTRY_TYPE, PEER_INFO_TYPE, RELEASE_SUBPATCH_CAPABILITY_ID,
};
pub use pqnoise_transport::{upgrade as pq_upgrade, PqNoiseError, PqOutput};
pub use signer_registry::{SignerEntry, SignerRegistry};

/// BlossomSub protocol identifiers.
pub const BLOSSOMSUB_PROTOCOL_V2_0: &str = "/blossomsub/2.0.0";
pub const BLOSSOMSUB_PROTOCOL_V2_1: &str = "/blossomsub/2.1.0";

/// Default BlossomSub parameters (matching Go implementation).
pub mod params {
    use std::time::Duration;

    pub const D_LO: usize = 6;
    pub const D_SAME: usize = 3;
    pub const D_SAME_LO: usize = 2;
    // Bumped from 9/6 for WAN testnets: a peer that briefly drops
    // (NAT mapping churn, jitter, packet loss) needs the gossip
    // window long enough to discover missing messages via IHAVE
    // before they age out. The prior 4.2s gossip window (6
    // heartbeats × 700ms) was tight enough that any WAN blip past a
    // few hundred ms left consensus votes unrecoverable.
    pub const HISTORY_LENGTH: usize = 24;
    pub const HISTORY_GOSSIP: usize = 16;
    pub const GOSSIP_FACTOR: f64 = 0.25;
    pub const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(700);
    pub const HEARTBEAT_INITIAL_DELAY: Duration = Duration::from_millis(100);
    pub const FANOUT_TTL: Duration = Duration::from_secs(60);
    // Bumped from 60s. WAN-driven score dips (transient drops,
    // brief disconnects) trigger PRUNE; with a 60s backoff the
    // peer is locked out of the mesh for a full minute and the
    // consensus rounds in that window depend on fanout-only
    // gossip. 15s gives transient drops time to recover without
    // becoming sticky.
    pub const PRUNE_BACKOFF: Duration = Duration::from_secs(15);
    pub const UNSUBSCRIBE_BACKOFF: Duration = Duration::from_secs(10);
    pub const IDONT_WANT_MESSAGE_THRESHOLD: usize = 1024;
    /// How long to wait for an IWANT response before considering
    /// the gossip ad lost and (optionally) re-IWANTing from a
    /// different advertiser. Matches Go gossipsub's default.
    pub const IWANT_FOLLOWUP_TIME: Duration = Duration::from_secs(3);
    /// Hard cap on the total bytes of message payloads held in the
    /// IHAVE/IWANT message cache (`MessageCache`). The cache retains
    /// `HISTORY_LENGTH` (24) windows × `HEARTBEAT_INTERVAL` (700ms) ≈ 17s
    /// of *subscribed* traffic, cloning each message's full payload. Under
    /// a catch-up flood of large consensus frames that window alone reached
    /// 14+ GB (jeprof: dominant stack through `on_connection_handler_event`
    /// → `handle_rpc` → `mcache.put`). Window-count bounding does not bound
    /// bytes; this does. 512 MiB is far more than gossip recovery needs
    /// while keeping the cache from driving OOM.
    pub const MCACHE_MAX_BYTES: usize = 512 * 1024 * 1024;
    /// Encoded size above which a relayed message is pushed to only
    /// LAZY_EAGER_PEERS mesh peers and announced (IHAVE) to the rest, which
    /// pull it (IWANT) if no push reaches them. A peer sends IDONTWANT only
    /// once a whole copy has arrived, so a multi-megabyte GLOBAL frame
    /// pushed to every mesh peer reaches a node from most of its mesh at
    /// once. At 256 KiB the transfer takes about a WAN round trip at
    /// 50 Mbps, the cost of the pull (about 1.5 round trips a hop). In a
    /// 10-minute sample on one node (Nov 16) only GLOBAL frames were larger;
    /// shard blocks and frames reached 128-256 KiB. A larger one is pulled
    /// too.
    pub const LAZY_FORWARD_THRESHOLD: usize = 256 * 1024;
    /// Random mesh peers that are still pushed a message over
    /// LAZY_FORWARD_THRESHOLD. With a mesh of D peers (5 to 12) each pushing
    /// to 2 at random, a node gets no push about (1 - 2/D)^D of the time
    /// (a model: a relay picks among its peers other than the source): 7.8%
    /// to 11.2%, at most e^-2 = 13.5%, more while expired IDONTWANTs (3 s)
    /// return peers to the pool. The first IHAVE usually lands before a push
    /// completes, so a node also pulls one copy unless a push came first:
    /// about k + 1 - k/(D - 1) copies for k peers (2.6 at k = 2, D = 6), not
    /// one per mesh peer. Pulls are a regular path, not only recovery.
    pub const LAZY_EAGER_PEERS: usize = 2;
    /// How long a mesh peer that announced a message has to deliver it
    /// after our IWANT; then the announcer with the latest first IHAVE that
    /// still serves it is asked. Serving counts from an announcer's first
    /// IHAVE, a repeat changes nothing: HISTORY_LENGTH - 1 heartbeats
    /// (16.1 s) for a mesh peer, HISTORY_LENGTH - 1 - HISTORY_GOSSIP
    /// (4.9 s) for one outside the mesh (libp2p-gossipsub PATCHES.md has
    /// the rule). A relay answers IWANT from its cache on
    /// arrival for at least that long (less if MCACHE_MAX_BYTES evicts it),
    /// so this time does not shorten that window.
    /// The transfer of a GLOBAL frame (1-8 MiB, up to 15 MiB) must fit: at
    /// 8 s a 4 MiB frame needs 4.2 Mbit/s and a 15 MiB one 15.7 Mbit/s. A
    /// slower transfer breaks the promise and pulls one more copy.
    pub const LAZY_FOLLOWUP_TIME: Duration = Duration::from_secs(8);
}

/// Runtime-configurable BlossomSub parameters. Behaviour holds an
/// instance and reads from `self.params.*` instead of from the
/// `params::*` constants directly, so operators can tune for
/// WAN/LAN by setting non-zero values in `P2PConfig` without a
/// rebuild. `Default::default()` produces the WAN-friendly defaults
/// from the `params::*` constants.
#[derive(Debug, Clone)]
pub struct BlossomsubParams {
    pub d_lo: usize,
    pub history_length: usize,
    pub history_gossip: usize,
    pub gossip_factor: f64,
    pub heartbeat_interval: std::time::Duration,
    pub heartbeat_initial_delay: std::time::Duration,
    pub fanout_ttl: std::time::Duration,
    pub prune_backoff: std::time::Duration,
    pub unsubscribe_backoff: std::time::Duration,
    pub iwant_followup_time: std::time::Duration,
    pub idont_want_message_threshold: usize,
    /// Hard byte cap on the IHAVE/IWANT message cache. See
    /// [`params::MCACHE_MAX_BYTES`]. Bounds memory under catch-up floods
    /// that window-count history alone cannot.
    pub mcache_max_bytes: usize,
    /// See [`params::LAZY_FORWARD_THRESHOLD`].
    pub lazy_forward_threshold: usize,
    /// See [`params::LAZY_EAGER_PEERS`].
    pub lazy_eager_peers: usize,
    /// See [`params::LAZY_FOLLOWUP_TIME`].
    pub lazy_followup_time: std::time::Duration,
}

impl Default for BlossomsubParams {
    fn default() -> Self {
        Self {
            d_lo: params::D_LO,
            history_length: params::HISTORY_LENGTH,
            history_gossip: params::HISTORY_GOSSIP,
            gossip_factor: params::GOSSIP_FACTOR,
            heartbeat_interval: params::HEARTBEAT_INTERVAL,
            heartbeat_initial_delay: params::HEARTBEAT_INITIAL_DELAY,
            fanout_ttl: params::FANOUT_TTL,
            prune_backoff: params::PRUNE_BACKOFF,
            unsubscribe_backoff: params::UNSUBSCRIBE_BACKOFF,
            iwant_followup_time: params::IWANT_FOLLOWUP_TIME,
            idont_want_message_threshold: params::IDONT_WANT_MESSAGE_THRESHOLD,
            mcache_max_bytes: params::MCACHE_MAX_BYTES,
            lazy_forward_threshold: params::LAZY_FORWARD_THRESHOLD,
            lazy_eager_peers: params::LAZY_EAGER_PEERS,
            lazy_followup_time: params::LAZY_FOLLOWUP_TIME,
        }
    }
}

impl BlossomsubParams {
    /// Build a `BlossomsubParams` from operator-supplied
    /// `P2PConfig` values, falling back to defaults for any zero /
    /// unset fields. Treats `0` as "use default" because
    /// `serde(default)` produces zero-valued ints and durations
    /// from missing YAML keys, which we don't want to silently
    /// override sensible defaults with.
    pub fn from_p2p_config(cfg: &quil_config::P2PConfig) -> Self {
        let d = Self::default();
        let pos = |v: i32, fallback: usize| if v > 0 { v as usize } else { fallback };
        let dur_ms = |ms: u64, fallback: std::time::Duration| {
            if ms > 0 {
                std::time::Duration::from_millis(ms)
            } else {
                fallback
            }
        };
        Self {
            d_lo: pos(cfg.d_lo, d.d_lo),
            history_length: pos(cfg.history_length, d.history_length),
            history_gossip: pos(cfg.history_gossip, d.history_gossip),
            gossip_factor: if cfg.gossip_factor > 0.0 {
                cfg.gossip_factor
            } else {
                d.gossip_factor
            },
            heartbeat_interval: dur_ms(cfg.heartbeat_interval_ms, d.heartbeat_interval),
            heartbeat_initial_delay: dur_ms(
                cfg.heartbeat_initial_delay_ms,
                d.heartbeat_initial_delay,
            ),
            fanout_ttl: dur_ms(cfg.fanout_ttl_ms, d.fanout_ttl),
            prune_backoff: dur_ms(cfg.prune_backoff_ms, d.prune_backoff),
            unsubscribe_backoff: dur_ms(cfg.unsubscribe_backoff_ms, d.unsubscribe_backoff),
            iwant_followup_time: dur_ms(cfg.iwant_followup_time_ms, d.iwant_followup_time),
            idont_want_message_threshold: if cfg.idont_want_message_threshold > 0 {
                cfg.idont_want_message_threshold as usize
            } else {
                d.idont_want_message_threshold
            },
            // No P2PConfig field yet: a 512 MiB ceiling, enforced by
            // the vendored gossipsub's message cache.
            mcache_max_bytes: d.mcache_max_bytes,
            lazy_forward_threshold: d.lazy_forward_threshold,
            lazy_eager_peers: d.lazy_eager_peers,
            lazy_followup_time: d.lazy_followup_time,
        }
    }
}
