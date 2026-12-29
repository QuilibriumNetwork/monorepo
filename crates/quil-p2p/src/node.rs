use std::time::Duration;

use futures::StreamExt;
use libp2p::identity::Keypair;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::dial_opts::DialOpts;
use libp2p::swarm::NetworkBehaviour;
use libp2p::{Multiaddr, PeerId, SwarmBuilder};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};

use crate::autonat_health::{AutonatHealth, ProbeContext, ProbeFailure};
use crate::external_addr::{ConfirmedExternalAddrs, ExternalAddrTracker};

use quil_config::P2PConfig;
use quil_types::error::QuilError;

use crate::blossomsub_behaviour::{BlossomSubBehaviour, BlossomSubEvent};

/// How often the swarm logs what it did with other nodes' AutoNAT dial-back
/// requests, when it did anything.
const AUTONAT_SERVER_SUMMARY_EVERY: Duration = Duration::from_secs(60 * 60);

/// A received message from the network.
#[derive(Debug, Clone)]
pub struct ReceivedMessage {
    pub bitmask: Vec<u8>,
    pub data: Vec<u8>,
    /// Who sent it: the gossip message's signer (any key its publisher
    /// chose), or the direct sender.
    pub from: Vec<u8>,
    /// The connected peer it arrived from: gossip's propagation source, or
    /// the direct sender. Unlike a signer, a peer cannot mint these freely:
    /// each takes a connection. Empty when it came from this node.
    pub via: Vec<u8>,
    /// Delivered point-to-point ([`crate::direct`]) rather than by gossip.
    pub direct: bool,
    /// A direct message's answer to its sender, owed once it is taken
    /// ([`ReceivedMessage::taken`]); dropped, it answers "not taken" and the
    /// sender gossips it instead.
    pub ack: Option<crate::direct::DirectAck>,
    /// When its last byte was read off its connection. `None` when it did
    /// not come from the network.
    pub received: Option<std::time::Instant>,
}

impl ReceivedMessage {
    /// The application took this message: a direct sender is told so.
    pub fn taken(&self) {
        self.answer(crate::direct::DirectAnswer::Taken);
    }

    /// Answer a direct sender (the first answer counts; none for gossip).
    pub fn answer(&self, answer: crate::direct::DirectAnswer) {
        if let Some(ack) = &self.ack {
            ack.answer(answer);
        }
    }
}

/// The P2P node.
pub struct P2PNode {
    pub peer_id: PeerId,
    keypair: Keypair,
    bootstrap_peers: Vec<(PeerId, Multiaddr)>,
    /// Operator-configured direct peers (e.g. genesis global archives).
    /// Pinned into every gossip mesh via `add_direct_peer` in `start()`
    /// so sparse committee topics — `GLOBAL_CONSENSUS` is subscribed by
    /// only the handful of global archives and relayed by no one else —
    /// keep propagating even when the broader swarm churns.
    direct_peers: Vec<(PeerId, Multiaddr)>,
    /// `p2p.additionalListenMultiaddrs`; none on a worker's swarm.
    additional_listen: Vec<String>,
    /// What the node made of its configured peer lists.
    peer_list_notes: PeerListNotes,
    network: u8,
    /// If a new Ed448 key was generated, the hex-encoded config key (228 chars).
    /// The caller should persist this in the config file.
    pub generated_key_hex: Option<String>,
    /// BlossomSub runtime params resolved from operator config at
    /// construction time. Plumbed into `BlossomSubBehaviour` in
    /// `start()` so operators can tune heartbeat / prune backoff /
    /// history length / IWANT follow-up timeout from `P2PConfig`
    /// without a rebuild.
    blossomsub_params: crate::BlossomsubParams,
    /// Optional pubsub signing identity, distinct from the libp2p
    /// host `keypair`. When set, pubsub messages are signed with this
    /// keypair and `msg.from` carries its derived peer ID; the host
    /// itself still uses `keypair` for connection-level identity.
    ///
    /// Standalone worker processes set this to the real prover key
    /// while using a deterministic synthetic key for `keypair` (see
    /// [`Self::new_for_worker`]). When `None`, pubsub signs with the
    /// host's own keypair (the master / single-node default).
    pubsub_signing_keypair: Option<Keypair>,
    /// Pubsub `from` peer ID. Mirrors `pubsub_signing_keypair`: when
    /// that field is set, this is the peer ID derived from the
    /// signing keypair's public key. `None` falls back to the host's
    /// own peer ID.
    pubsub_from_peer_id: Option<PeerId>,
    /// The resolver config `start()` builds the DNS transport from: the
    /// system's, with a bounded wait (tests inject a reader).
    dns: crate::dns_config::DnsSource,
}

/// What a node made of its configured peer lists, for the operator.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PeerListNotes {
    /// Bootstrap peers `p2p.extraBootstrapPeers` added to the network's
    /// list: peers it did not name, each once however many addresses it is
    /// listed at ([`quil_config::distinct_peer_count`]).
    pub added_bootstrap_peers: usize,
    /// Each configured entry the node does not dial, with its config key.
    pub rejected: Vec<(&'static str, String)>,
}

impl PeerListNotes {
    /// Warn of each rejected entry and say how many bootstrap peers
    /// `p2p.extraBootstrapPeers` added.
    pub fn log(&self) {
        for (key, entry) in &self.rejected {
            warn!(
                key = %key,
                entry = %entry,
                "a configured peer is not a multiaddr with a /p2p/<peer-id> segment, so the node \
                 does not dial it; fix or remove the entry in config.yml"
            );
        }
        if self.added_bootstrap_peers > 0 {
            info!(
                added = self.added_bootstrap_peers,
                "p2p.extraBootstrapPeers adds {} bootstrap peers to the network's list",
                self.added_bootstrap_peers
            );
        }
    }
}

/// Parse operator-configured multiaddr strings into `(PeerId, Multiaddr)`
/// pairs, applying the same `/dnsaddr/` → `/dns/` rewrite (and QUIC marker
/// synthesis) the Quilibrium bootstrap entries require. Returns the pairs and
/// each entry that does not parse or lacks a `/p2p/<peer-id>` segment; blank
/// entries are skipped. Shared by both bootstrap-peer and direct-peer parsing
/// so the two stay in lockstep.
fn parse_peer_multiaddrs(entries: &[String]) -> (Vec<(PeerId, Multiaddr)>, Vec<String>) {
    let mut peers = Vec::new();
    let mut rejected = Vec::new();
    for entry in entries.iter().map(|e| e.trim()).filter(|e| !e.is_empty()) {
        match parse_peer_multiaddr(entry) {
            Some(peer) => peers.push(peer),
            None => rejected.push(entry.to_string()),
        }
    }
    (peers, rejected)
}

/// Configured `(peer, address)` entries as one entry per peer, in the order
/// peers are first listed, each with its distinct addresses in listed order:
/// an archive listed at its IPv4 and its IPv6 address is one peer.
fn group_by_peer<'a>(
    entries: impl IntoIterator<Item = &'a (PeerId, Multiaddr)>,
) -> Vec<(PeerId, Vec<Multiaddr>)> {
    let mut peers: Vec<(PeerId, Vec<Multiaddr>)> = Vec::new();
    for (peer, addr) in entries {
        match peers.iter_mut().find(|(listed, _)| listed == peer) {
            Some((_, addrs)) if addrs.contains(addr) => {}
            Some((_, addrs)) => addrs.push(addr.clone()),
            None => peers.push((*peer, vec![addr.clone()])),
        }
    }
    peers
}

/// Whether `addr` is in the listened family (`listen_v6` names that of
/// `listenMultiaddr`) or has no fixed family: an IP of that family, a
/// `/dns4` or `/dns6` name of it, or a `/dns` name, whose family shows on
/// connect.
fn in_listened_family(addr: &Multiaddr, listen_v6: bool) -> bool {
    match addr.iter().next() {
        Some(Protocol::Ip4(_) | Protocol::Dns4(_)) => !listen_v6,
        Some(Protocol::Ip6(_) | Protocol::Dns6(_)) => listen_v6,
        _ => true,
    }
}

/// `addrs` split for the two-stage dial: those in the listened family
/// (see [`in_listened_family`]) first, the others after, each in listed
/// order.
fn split_by_family(addrs: &[Multiaddr], listen_v6: bool) -> (Vec<Multiaddr>, Vec<Multiaddr>) {
    addrs
        .iter()
        .cloned()
        .partition(|addr| in_listened_family(addr, listen_v6))
}

/// Configured `(peer, address)` entries as one entry per peer (see
/// [`group_by_peer`]), each with only its addresses in the listened family
/// (see [`in_listened_family`]), or all of them when it has none there:
/// the addresses Kademlia and AutoNAT get. A server dials back over the
/// family a probe arrives on, so a probe sent over a family this node does
/// not listen on fails and reads as private.
pub(crate) fn configured_peers_in_family<'a>(
    entries: impl IntoIterator<Item = &'a (PeerId, Multiaddr)>,
    listen_v6: bool,
) -> Vec<(PeerId, Vec<Multiaddr>)> {
    let mut peers = group_by_peer(entries);
    for (_, addrs) in &mut peers {
        let (listened, _) = split_by_family(addrs, listen_v6);
        if !listened.is_empty() {
            *addrs = listened;
        }
    }
    peers
}

/// An accepted direct message's answer channel, resolved with the
/// application's answer and the connection that holds it.
type DirectHold = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = (
                    libp2p::request_response::ResponseChannel<crate::direct::DirectAnswer>,
                    crate::direct::DirectAnswer,
                    libp2p::swarm::ConnectionId,
                ),
            > + Send,
    >,
>;

/// The second stage of configured peers' dials: the addresses outside the
/// listened family, by the first stage's connection. Each entry ends with
/// its dial: the connection opens or the dial fails, and each address's
/// transport timeout bounds it.
type FallbackDials =
    std::collections::HashMap<libp2p::swarm::ConnectionId, (PeerId, Vec<Multiaddr>)>;

/// Dials configured peer `peer` at `addrs`, unless it is connected or being
/// dialed: one dial over its addresses in the listened family (see
/// [`in_listened_family`]), then, if that dial fails, one over the others
/// ([`dial_fallback`]); a peer with addresses in one group only is dialed
/// over that group at once. libp2p tries a dial's addresses together and
/// keeps the first connection that opens, so a peer listed at several
/// addresses holds one connection, not one per address: two would fill
/// the per-peer limit and leave no room for an AutoNAT dial-back. A dial
/// starts every address's transport timeout at once, so the second group
/// gets a dial of its own rather than a place behind the first.
fn dial_configured_peer(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    fallback: &mut FallbackDials,
    peer: PeerId,
    addrs: &[Multiaddr],
    listen_v6: bool,
) -> Result<(), libp2p::swarm::DialError> {
    if swarm.is_connected(&peer) {
        return Ok(());
    }
    let (listened, other) = split_by_family(addrs, listen_v6);
    let known = if listened.is_empty() {
        &other
    } else {
        &listened
    };
    for addr in known {
        swarm
            .behaviour_mut()
            .kademlia
            .add_address(&peer, addr.clone());
    }
    if listened.is_empty() || other.is_empty() {
        return ignore_dialing(swarm.dial(configured_dial(peer, addrs.to_vec())));
    }
    two_stage_dial(|opts| swarm.dial(opts), fallback, peer, listened, other)
}

/// The first stage of configured peer `peer`'s dial over `listened`, with
/// `other` kept for the second ([`dial_fallback`]); `dial` starts a dial.
/// A dial refused because the peer is being dialed keeps nothing: that
/// dial's connection would never end the entry.
fn two_stage_dial(
    mut dial: impl FnMut(DialOpts) -> Result<(), libp2p::swarm::DialError>,
    fallback: &mut FallbackDials,
    peer: PeerId,
    listened: Vec<Multiaddr>,
    other: Vec<Multiaddr>,
) -> Result<(), libp2p::swarm::DialError> {
    let opts = configured_dial(peer, listened);
    let connection = opts.connection_id();
    match dial(opts) {
        Ok(()) => {
            fallback.insert(connection, (peer, other));
            Ok(())
        }
        Err(libp2p::swarm::DialError::DialPeerConditionFalse(_)) => Ok(()),
        // Refused before any address was tried: try the others now.
        Err(_) => ignore_dialing(dial(configured_dial(peer, other))),
    }
}

/// The second stage of a configured peer's dial (see
/// [`dial_configured_peer`]) once the first, `connection`, failed: one dial
/// over the peer's addresses outside the listened family, unless the peer
/// is connected meanwhile. It does not wait for another dial of the peer,
/// such as Kademlia's over the same failing family.
fn dial_fallback(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    fallback: &mut FallbackDials,
    connection: libp2p::swarm::ConnectionId,
) {
    let Some((peer, other)) =
        fallback_to_dial(fallback, connection, |peer| swarm.is_connected(peer))
    else {
        return;
    };
    debug!(%peer, addrs = ?other, "configured peer not reached over the listened family; dialing its other addresses");
    let opts = DialOpts::peer_id(peer)
        .condition(libp2p::swarm::dial_opts::PeerCondition::Disconnected)
        .addresses(other)
        .allocate_new_port()
        .build();
    if let Err(e) = swarm.dial(opts) {
        debug!(%e, %peer, "configured peer's other addresses not dialed");
    }
}

/// The entry of failed first-stage dial `connection` (see
/// [`dial_fallback`]), removed; `None` without one or once the peer is
/// `connected` meanwhile.
fn fallback_to_dial(
    fallback: &mut FallbackDials,
    connection: libp2p::swarm::ConnectionId,
    connected: impl Fn(&PeerId) -> bool,
) -> Option<(PeerId, Vec<Multiaddr>)> {
    let (peer, other) = fallback.remove(&connection)?;
    (!connected(&peer)).then_some((peer, other))
}

/// One dial of configured peer `peer` over `addrs` (see
/// [`dial_configured_peer`]).
fn configured_dial(peer: PeerId, addrs: Vec<Multiaddr>) -> DialOpts {
    DialOpts::peer_id(peer)
        .addresses(addrs)
        .allocate_new_port()
        .build()
}

/// A dial refused because the peer is connected or being dialed is no
/// failure.
fn ignore_dialing(
    result: Result<(), libp2p::swarm::DialError>,
) -> Result<(), libp2p::swarm::DialError> {
    match result {
        Err(libp2p::swarm::DialError::DialPeerConditionFalse(_)) => Ok(()),
        other => other,
    }
}

/// One entry of [`parse_peer_multiaddrs`].
fn parse_peer_multiaddr(addr_str: &str) -> Option<(PeerId, Multiaddr)> {
    let raw: Multiaddr = addr_str.parse().ok()?;
    let was_dnsaddr = raw.iter().any(|p| matches!(p, Protocol::Dnsaddr(_)));
    let mut rewritten = Multiaddr::empty();
    let mut last_was_udp = false;
    let mut quic_inserted = false;
    for proto in raw.iter() {
        match proto {
            Protocol::Dnsaddr(host) => {
                rewritten.push(Protocol::Dns(host));
                last_was_udp = false;
            }
            Protocol::Udp(_) => {
                rewritten.push(proto);
                last_was_udp = true;
            }
            other => {
                // Quilibrium `/dnsaddr/` entries omit the QUIC
                // marker that TXT records would have supplied —
                // synthesize it.
                if was_dnsaddr
                    && last_was_udp
                    && !quic_inserted
                    && !matches!(other, Protocol::QuicV1 | Protocol::Quic)
                {
                    rewritten.push(Protocol::QuicV1);
                    quic_inserted = true;
                }
                rewritten.push(other);
                last_was_udp = false;
            }
        }
    }
    let peer_id = rewritten.iter().find_map(|p| match p {
        Protocol::P2p(id) => Some(id),
        _ => None,
    })?;
    Some((peer_id, rewritten))
}

impl P2PNode {
    pub fn new(config: &P2PConfig) -> quil_types::error::Result<Self> {
        Self::new_with_options(config, false, None)
    }

    /// Construct with the Falcon `q-prover-key` as the libp2p network identity
    /// (the Rust-only flag-day peer-id). `falcon_signing_key` is the raw
    /// 1281-byte Falcon-512 signing key from the keystore
    /// (`FileKeyManager::get_private_key(Falcon512)`). The Ed448
    /// `config.peer_priv_key` is retained untouched as the seniority root and
    /// no longer derives the network peer-id.
    pub fn new_with_falcon_identity(
        config: &P2PConfig,
        falcon_signing_key: &[u8],
    ) -> quil_types::error::Result<Self> {
        Self::new_with_options(config, false, Some(falcon_signing_key))
    }

    pub fn new_with_options(
        config: &P2PConfig,
        force_ed25519: bool,
        falcon_signing_key: Option<&[u8]>,
    ) -> quil_types::error::Result<Self> {
        let (keypair, generated_key_hex) = if force_ed25519 {
            debug!("using Ed25519 identity (--ed25519 flag)");
            (Keypair::generate_ed25519(), None)
        } else if let Some(falcon_sk) = falcon_signing_key {
            // Network identity = the Falcon q-prover-key. The Ed448
            // config.peer_priv_key stays as the seniority root and is NOT the
            // network peer-id.
            let kp = Keypair::falcon_from_bytes(falcon_sk)
                .map_err(|e| QuilError::P2p(format!("falcon identity key: {}", e)))?;
            (kp, None)
        } else if config.peer_priv_key.is_empty() {
            // Generate Ed448 key
            let id = crate::ed448_identity::Ed448Identity::generate()?;
            let config_hex = id.to_config_hex();
            let kp = Keypair::ed448_from_config_bytes(&hex::decode(&config_hex).unwrap())
                .map_err(|e| QuilError::P2p(format!("ed448 key error: {}", e)))?;
            (kp, Some(config_hex))
        } else {
            let key_bytes = hex::decode(&config.peer_priv_key)
                .map_err(|e| QuilError::P2p(format!("invalid hex key: {}", e)))?;
            let kp = match key_bytes.len() {
                114 => Keypair::ed448_from_config_bytes(&key_bytes),
                57 => Keypair::ed448_from_bytes(&key_bytes),
                32 => Keypair::ed25519_from_bytes(key_bytes),
                n => {
                    return Err(QuilError::P2p(format!(
                        "unexpected key length: {} (expected 114/57/32)",
                        n
                    )))
                }
            }
            .map_err(|e| QuilError::P2p(format!("invalid key: {}", e)))?;
            (kp, None)
        };

        let peer_id = PeerId::from_public_key(&keypair.public());
        debug!(%peer_id, "initialized P2P identity");

        // Rewrite `/dnsaddr/<host>/...` → `/dns/<host>/...` at parse
        // time. The `/dnsaddr/` protocol is libp2p's TXT-record peer
        // discovery scheme (`_dnsaddr.<host>`), which is not deployed
        // for the Quilibrium bootstrap hosts and consistently returns
        // "No matching records found." Go dropped `/dnsaddr/` and
        // expects a plain A/AAAA lookup — `/dns/` does exactly that.
        //
        // Additionally, the Quilibrium `/dnsaddr/` bootstrap entries
        // were authored with the transport segment omitted (just
        // `.../udp/8339/p2p/<peer>`) on the assumption that the TXT
        // records would supply `/quic-v1/`. Once we rewrite to
        // `/dns/`, libp2p resolves to a bare `/ip4/.../udp/8339/p2p/...`
        // which it can't dial ("Unsupported resolved address"). Inject
        // `/quic-v1/` between `/udp/<port>` and `/p2p/<id>` for any
        // address that came in as `/dnsaddr/`.
        let (mut bootstrap_peers, rejected_bootstrap) =
            parse_peer_multiaddrs(&config.bootstrap_peers);
        // `p2p.extraBootstrapPeers` adds to the network's list here, where
        // the dial list is built, so a saved config keeps both as written.
        let (extra_bootstrap_peers, rejected_extra) =
            parse_peer_multiaddrs(&config.extra_bootstrap_peers);
        let peers = |entries: &[(PeerId, Multiaddr)]| {
            quil_config::distinct_peer_count(entries.iter().map(|(_, addr)| addr.to_string()))
        };
        let network_peers = peers(&bootstrap_peers);
        for peer in extra_bootstrap_peers {
            if !bootstrap_peers.contains(&peer) {
                bootstrap_peers.push(peer);
            }
        }
        let added_bootstrap_peers = peers(&bootstrap_peers) - network_peers;
        // Operator-configured direct peers (e.g. the genesis global
        // archives). Parsed identically to bootstrap peers; entries must
        // carry a `/p2p/<peer-id>` segment so we can pin them by PeerId.
        // These are registered via `add_direct_peer` + persistently dialed
        // in `start()`.
        let (direct_peers, rejected_direct) = parse_peer_multiaddrs(&config.direct_peers);
        let rejected = [
            ("p2p.bootstrapPeers", rejected_bootstrap),
            ("p2p.extraBootstrapPeers", rejected_extra),
            ("p2p.directPeers", rejected_direct),
        ]
        .into_iter()
        .flat_map(|(key, entries)| entries.into_iter().map(move |entry| (key, entry)))
        .collect();

        Ok(Self {
            peer_id,
            keypair,
            bootstrap_peers,
            direct_peers,
            additional_listen: config.additional_listen_multiaddrs.clone(),
            peer_list_notes: PeerListNotes {
                added_bootstrap_peers,
                rejected,
            },
            network: config.network,
            generated_key_hex,
            blossomsub_params: crate::BlossomsubParams::from_p2p_config(config),
            pubsub_signing_keypair: None,
            pubsub_from_peer_id: None,
            dns: crate::dns_config::DnsSource::system(),
        })
    }

    /// What the node made of its configured peer lists; the master logs it
    /// once ([`PeerListNotes::log`]).
    pub fn peer_list_notes(&self) -> &PeerListNotes {
        &self.peer_list_notes
    }

    /// Replaces the resolver config source `start()` reads.
    #[cfg(test)]
    pub(crate) fn with_dns_source(mut self, dns: crate::dns_config::DnsSource) -> Self {
        self.dns = dns;
        self
    }

    /// Construct a P2P node for a standalone worker process.
    ///
    /// The libp2p host identity (used for connections + peer store)
    /// is a deterministic synthetic Ed448 key derived from the real
    /// prover key and `core_id` (mirrors `node/p2p/blossomsub.go:477-496`).
    /// This avoids peer-id collisions between the master and its
    /// workers all running off the same prover key.
    ///
    /// Pubsub messages are signed with the REAL prover key and carry
    /// the real prover's peer ID in `msg.from`, so peers attribute
    /// messages to the node regardless of which worker emitted them.
    pub fn new_for_worker(
        p2p: &P2PConfig,
        core_id: u32,
        falcon_signing_key: Option<&[u8]>,
    ) -> quil_types::error::Result<Self> {
        if p2p.peer_priv_key.is_empty() {
            return Err(QuilError::P2p(
                "worker p2p requires p2p.peerPrivKey to be set".into(),
            ));
        }
        // Real prover key: parse the same hex blob the master uses.
        let real_bytes = hex::decode(&p2p.peer_priv_key)
            .map_err(|e| QuilError::P2p(format!("invalid peer_priv_key hex: {}", e)))?;
        let real_seed: [u8; 57] = match real_bytes.len() {
            114 => {
                let mut s = [0u8; 57];
                s.copy_from_slice(&real_bytes[..57]);
                s
            }
            57 => {
                let mut s = [0u8; 57];
                s.copy_from_slice(&real_bytes);
                s
            }
            n => {
                return Err(QuilError::P2p(format!(
                    "worker p2p: peer_priv_key must be 57 or 114 bytes, got {}",
                    n
                )));
            }
        };
        // Real signing identity = the node's network identity. Under the
        // Falcon flag day this is the Falcon q-prover-key (so a worker's pubsub
        // messages carry the real node's Falcon peer-id in `msg.from`); falls
        // back to the legacy Ed448 identity when no Falcon key is supplied.
        let (real_keypair, real_peer_id) = if let Some(falcon_sk) = falcon_signing_key {
            let kp = Keypair::falcon_from_bytes(falcon_sk)
                .map_err(|e| QuilError::P2p(format!("real falcon key: {}", e)))?;
            let pid = kp.public().to_peer_id();
            (kp, pid)
        } else {
            let kp = Keypair::ed448_from_bytes(&real_seed)
                .map_err(|e| QuilError::P2p(format!("real ed448 key: {}", e)))?;
            let pid = kp.public().to_peer_id();
            (kp, pid)
        };

        // Synthetic worker key for host identity (connection-level only, keeps
        // worker processes from colliding on the real node's peer-id). Remains
        // a deterministic Ed448 synthetic derived from the Ed448 seed + core_id.
        let worker_identity = crate::ed448_identity::derive_worker_identity(&real_seed, core_id)?;
        let mut worker_seed = [0u8; 57];
        worker_seed.copy_from_slice(&worker_identity.private_key);
        let worker_keypair = Keypair::ed448_from_bytes(&worker_seed)
            .map_err(|e| QuilError::P2p(format!("worker ed448 key: {}", e)))?;
        let worker_peer_id = worker_keypair.public().to_peer_id();

        tracing::info!(
            core_id,
            worker_peer_id = %worker_peer_id,
            real_peer_id = %real_peer_id,
            "derived worker p2p identity (synthetic host, real signing)"
        );

        // Reuse the master's bootstrap-peer parsing logic by calling
        // `new_with_options` first, then swap in the worker-specific
        // identity + signing config.
        let mut base = Self::new_with_options(p2p, false, None)?;
        base.additional_listen = Vec::new();
        base.keypair = worker_keypair;
        base.peer_id = worker_peer_id;
        base.pubsub_signing_keypair = Some(real_keypair);
        base.pubsub_from_peer_id = Some(real_peer_id);
        Ok(base)
    }

    /// Compute a standalone worker's libp2p listen address. Prefers an
    /// explicit per-worker entry from `data_worker_p2p_multiaddrs`,
    /// falls back to formatting `data_worker_base_listen_multiaddr`
    /// with `data_worker_base_p2p_port + core_id - 1`.
    pub fn worker_listen_multiaddr(
        engine: &quil_config::EngineConfig,
        core_id: u32,
    ) -> quil_types::error::Result<String> {
        let idx = core_id.saturating_sub(1) as usize;
        if idx < engine.data_worker_p2p_multiaddrs.len() {
            let m = &engine.data_worker_p2p_multiaddrs[idx];
            if !m.is_empty() {
                return Ok(m.clone());
            }
        }
        if engine.data_worker_base_p2p_port > 0 {
            let port = engine
                .data_worker_base_p2p_port
                .saturating_add(core_id.saturating_sub(1) as u16);
            if engine.data_worker_base_listen_multiaddr.contains("%d") {
                return Ok(engine
                    .data_worker_base_listen_multiaddr
                    .replace("%d", &port.to_string()));
            }
        }
        Err(QuilError::P2p(format!(
            "worker p2p listen address unresolvable for core_id {}: \
             neither data_worker_p2p_multiaddrs[{}] nor \
             data_worker_base_p2p_port is configured",
            core_id, idx,
        )))
    }

    /// Start the P2P swarm.
    ///
    /// The swarm event loop is registered on the supplied supervisor as
    /// `"p2p-swarm"` (or `name` if customized by the caller via a future
    /// extension), so a panic inside the libp2p event loop propagates
    /// through `Supervisor::run` and terminates the process — rather
    /// than being silently swallowed by a detached `tokio::spawn`.
    pub async fn start(
        self,
        sup: &mut quil_lifecycle::Supervisor<anyhow::Error>,
        listen_addr: &str,
    ) -> quil_types::error::Result<(P2PHandle, mpsc::Receiver<ReceivedMessage>)> {
        let listen_multiaddr: Multiaddr = listen_addr
            .parse()
            .map_err(|e| QuilError::P2p(format!("invalid listen address: {}", e)))?;

        let network = self.network;
        let blossomsub_params = self.blossomsub_params.clone();
        let pubsub_signing_keypair = self.pubsub_signing_keypair.clone();
        let pubsub_from_peer_id = self.pubsub_from_peer_id;

        // yamux multiplexer configured with a higher per-connection
        // stream cap and a 30-second window timeout. Default
        // `max_num_streams` is 8192; we've seen production
        // accumulate that many on a single connection during
        // chronic-mesh-shortage events that flood
        // `BlossomSubEvent::NeedPeers` and (previously unthrottled)
        // trigger one Kademlia `get_providers` per event. The query
        // throttle below caps the new-stream rate; raising the
        // yamux cap is the second half — a defense for any future
        // path that opens streams faster than they're acked.
        // Surfaces as yamux's
        // `ConnectionError::TooManyStreams ("maximum number of
        // streams reached")` in logs.
        let yamux_config_fn = || {
            let mut cfg = libp2p::yamux::Config::default();
            cfg.set_max_num_streams(65536);
            cfg
        };
        // A host can start the node before its resolver config lists a
        // nameserver (boot race): wait a bounded time, then start without
        // DNS resolution rather than exit. See `crate::dns_config`.
        let dns = self.dns.config().await;
        // On mainnet, a dial to an address a peer supplied goes out only
        // when every host in it is public; see `crate::dial_guard`.
        let dial_policy = crate::dial_guard::DialPolicy::new(
            network,
            self.bootstrap_peers
                .iter()
                .chain(&self.direct_peers)
                .map(|(_, addr)| addr),
        );
        let dial_guard_stats = std::sync::Arc::new(crate::dial_guard::DialGuardStats::default());
        let transport_stats = dial_guard_stats.clone();
        let mut swarm = SwarmBuilder::with_existing_identity(self.keypair)
            .with_tokio()
            // Post-quantum, forward-secret security upgrade: PQNoise
            // (sntrup761 KEM) replaces classical Noise_XX_25519 on the TCP
            // path. See `crate::pqnoise_transport`. QUIC is ALSO
            // post-quantum now: the vendored `libp2p-tls` fork negotiates
            // the sntrup761 TLS key-exchange group, so both transports are
            // pure-NTRU — no classical fallback.
            .with_other_transport(|key| {
                crate::dial_guard::transport(
                    key,
                    yamux_config_fn(),
                    dns,
                    dial_policy,
                    transport_stats,
                )
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
            })
            .map_err(|e| QuilError::P2p(format!("transport: {}", e)))?
            .with_behaviour(|key| {
                let local_peer_id = PeerId::from_public_key(&key.public());

                // Kademlia DHT for peer discovery
                // Go mainnet uses default IPFS DHT protocol (/ipfs/kad/1.0.0)
                // Testnet uses /testnet prefix
                let mut kad_config = if network == 0 {
                    libp2p::kad::Config::default()
                } else {
                    let proto = format!("/testnet/kad/1.0.0");
                    libp2p::kad::Config::new(
                        libp2p::StreamProtocol::try_from_owned(proto).expect("valid protocol"),
                    )
                };
                kad_config.set_record_ttl(Some(std::time::Duration::from_secs(3600)));
                // Go bootstrap nodes have huge routing tables (~500KB responses).
                // Default libp2p-kad limit is 16KB — must increase to accept them.
                kad_config.set_max_packet_size(1024 * 1024);
                let kad_store = libp2p::kad::store::MemoryStore::new(local_peer_id);
                let kademlia =
                    libp2p::kad::Behaviour::with_config(local_peer_id, kad_store, kad_config);

                let ping = libp2p::ping::Behaviour::default();
                let identify = libp2p::identify::Behaviour::new(
                    libp2p::identify::Config::new(
                        format!("/quilibrium/2.0.2/{}", network),
                        key.public(),
                    )
                    .with_push_listen_addr_updates(true),
                );
                let mut blossomsub =
                    BlossomSubBehaviour::with_params(network, blossomsub_params.clone());
                // Set signing identity so published messages pass Go's
                // StrictSign verification (WithStrictSignatureVerification(true)).
                // Pubsub signing identity. Workers use the REAL
                // prover key here so `msg.from` carries the prover's
                // peer ID; the libp2p host (`key`) is the synthetic
                // worker key for connection-level identity.
                let (sign_peer_id, sign_key) =
                    match (pubsub_from_peer_id, pubsub_signing_keypair.clone()) {
                        (Some(pid), Some(kp)) => (pid, kp),
                        _ => (key.public().to_peer_id(), key.clone()),
                    };
                blossomsub.set_signing_identity(sign_peer_id, sign_key);
                // Do NOT pre-subscribe to global bitmasks here. The
                // caller (`main.rs` or `run_worker_node`) selects
                // subscriptions based on node role:
                //   - Archive: all global + [0xFF;32] bulk shard
                //   - Non-archive master: GLOBAL_PEER_INFO only
                //   - Worker: GLOBAL_PEER_INFO only (per-shard added
                //     dynamically on Respawn)
                //
                // Pre-subscribing here bypasses those gates and causes
                // every node to receive and relay ALL global traffic
                // regardless of role — the root cause of bandwidth
                // explosion on non-archive clusters.
                // Probes go to the servers `ProbeServers` registers below.
                let autonat = libp2p::autonat::Behaviour::new(
                    local_peer_id,
                    crate::autonat_servers::autonat_config(),
                );

                // Hard cap on swarm connections. Without these limits
                // the swarm accepts unbounded inbound connections and
                // pays the per-connection memory tax (QUIC/TCP buffers,
                // multiplexer state, BlossomSub mesh tracking) for
                // every one. Observed in prod: 4596 peers consuming
                // ~13 GB RSS with negligible application-level cache
                // growth. The cap shape mirrors typical libp2p
                // application defaults — keep dial outbound headroom
                // for kademlia and bootstrap, hard-cap inbound so a
                // chatty network can't fill us up.
                let conn_limits = libp2p::connection_limits::ConnectionLimits::default()
                    .with_max_established(Some(512))
                    .with_max_established_incoming(Some(384))
                    .with_max_established_outgoing(Some(256))
                    .with_max_established_per_peer(Some(2))
                    .with_max_pending_incoming(Some(64))
                    .with_max_pending_outgoing(Some(64));
                let connection_limits = libp2p::connection_limits::Behaviour::new(conn_limits);

                // The newer protocol first: an earlier build answers on the other.
                let direct = libp2p::request_response::Behaviour::new(
                    [
                        (
                            crate::direct::direct_taken_protocol(network),
                            libp2p::request_response::ProtocolSupport::Full,
                        ),
                        (
                            crate::direct::direct_protocol(network),
                            libp2p::request_response::ProtocolSupport::Full,
                        ),
                    ],
                    libp2p::request_response::Config::default()
                        .with_request_timeout(crate::direct::DIRECT_REQUEST_TIMEOUT)
                        .with_max_concurrent_streams(crate::direct::MAX_CONCURRENT_STREAMS),
                );

                Ok(NodeBehaviour {
                    connection_limits,
                    kademlia,
                    ping,
                    identify,
                    blossomsub,
                    autonat,
                    direct,
                })
            })
            .map_err(|e| QuilError::P2p(format!("behaviour: {}", e)))?
            .with_swarm_config(|cfg| {
                cfg.with_idle_connection_timeout(Duration::from_secs(120))
                    .with_max_negotiating_inbound_streams(32)
            })
            .build();

        // Respect the configured transport: a user who set
        // `listen_multiaddr = "/ip4/0.0.0.0/tcp/8336"` doesn't want a
        // QUIC listener silently bound on UDP/8336 too. Walk the
        // configured multiaddr's protocol stack and only start the
        // listeners it actually names; if neither TCP nor QUIC is
        // present (e.g. malformed config), fall back to the historic
        // "listen on both" default so we don't leave the node
        // unreachable.
        use libp2p::multiaddr::Protocol;
        let mut want_tcp: Option<u16> = None;
        let mut want_quic: Option<u16> = None;
        let mut last_udp_port: Option<u16> = None;
        for proto in listen_multiaddr.iter() {
            match proto {
                Protocol::Tcp(port) => want_tcp = Some(port),
                Protocol::Udp(port) => last_udp_port = Some(port),
                Protocol::QuicV1 | Protocol::Quic => {
                    if let Some(p) = last_udp_port {
                        want_quic = Some(p);
                    }
                }
                _ => {}
            }
        }
        if want_tcp.is_none() && want_quic.is_none() {
            let port = listen_multiaddr
                .to_string()
                .split('/')
                .filter_map(|s| s.parse::<u16>().ok())
                .last()
                .unwrap_or(8336);
            warn!(
                listen = %listen_multiaddr,
                fallback_port = port,
                "listen multiaddr names no transport — defaulting to TCP+QUIC for backward compat"
            );
            want_tcp = Some(port);
            want_quic = Some(port);
        }

        // A configured IPv6 address binds as written; any other address names
        // only a port and transport and binds `0.0.0.0`.
        let bind = bind_ip(&listen_multiaddr);
        let listen_v6 = matches!(bind, Protocol::Ip6(_));
        let mut listeners: Vec<Multiaddr> = Vec::new();
        if let Some(port) = want_quic {
            listeners.push(quic_listener(&bind, port));
        }
        if let Some(port) = want_tcp {
            listeners.push(tcp_listener(&bind, port));
        }
        for raw in &self.additional_listen {
            match additional_listener(raw, listen_v6) {
                Ok(addr) => listeners.push(addr),
                Err(reason) => warn!(
                    configured = %raw,
                    reason,
                    "ignoring an entry of p2p.additionalListenMultiaddrs; it must be \
                     /ip4/HOST/... or /ip6/HOST/... in the address family listenMultiaddr \
                     does not name, over TCP or QUIC"
                ),
            }
        }
        let mut started = 0usize;
        let mut failed = Vec::new();
        for addr in listeners {
            match swarm.listen_on(addr.clone()) {
                Ok(_) => {
                    debug!(%addr, "p2p listener starting");
                    started += 1;
                }
                Err(e) => failed.push((addr, e)),
            }
        }
        // A listener that does not start is not fatal while another runs: a
        // host without IPv6 keeps listening on IPv4.
        for (addr, e) in &failed {
            let ipv6 = addr
                .iter()
                .next()
                .is_some_and(|p| matches!(p, Protocol::Ip6(_)));
            if ipv6 && started > 0 {
                warn!(
                    %addr,
                    error = format!("{:?}", e),
                    listening = started,
                    "the IPv6 p2p listener failed to start, so peers reach this node over IPv4 \
                     only; IPv4 continues. A host without IPv6 can set p2p.listenMultiaddr and \
                     drop /ip6 entries of p2p.additionalListenMultiaddrs to silence this"
                );
            } else {
                warn!(
                    %addr,
                    error = format!("{:?}", e),
                    listening = started,
                    "a p2p listener failed to start, so peers cannot dial this address; check \
                     that the host has the address family and the port is free"
                );
            }
        }
        if started == 0 {
            warn!(
                listen = %listen_multiaddr,
                "no p2p listener started, so this node dials no bootstrap peer and peers cannot \
                 dial it; fix p2p.listenMultiaddr and restart"
            );
        }

        let configured_listen = listen_multiaddr.clone();
        let peer_id = self.peer_id;
        // One entry per configured peer with every address it is listed at,
        // so each peer is dialed and pinned once, not once per address. The
        // dials try the listened family first; AutoNAT pins only its
        // addresses in that family when it has any.
        let bootstrap_peers = group_by_peer(&self.bootstrap_peers);
        let direct_peers = group_by_peer(&self.direct_peers);
        let configured_peers = configured_peers_in_family(
            self.bootstrap_peers.iter().chain(&self.direct_peers),
            listen_v6,
        );
        let (msg_tx, msg_rx) = mpsc::channel::<ReceivedMessage>(4096);
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<P2PCommand>(256);
        let peer_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pc_writer = peer_count.clone();
        // The current AutoNAT-confirmed external address of each listener
        // transport (see `external_addr`), published to the handle.
        let mut external_tracker = crate::external_addr::ExternalAddrTracker::new(
            want_tcp,
            want_quic,
            listen_v6,
            is_routable,
        );
        let (external_tx, external_addrs) =
            tokio::sync::watch::channel(crate::external_addr::ConfirmedExternalAddrs::default());
        // The listeners' current addresses, one per bound interface address.
        let (listen_tx, listen_addrs) = tokio::sync::watch::channel(Vec::<String>::new());
        // AutoNAT's servers: peers that serve it, one per remote IP, and the
        // configured bootstrap and direct peers.
        // Those of the family of `listenMultiaddr`, which PeerInfo announces.
        let mut probe_servers =
            crate::autonat_servers::ProbeServers::new(is_routable, !listen_v6, listen_v6);
        // Operator lines on AutoNAT's status and failing probes.
        let mut autonat_health = AutonatHealth::new(std::time::Instant::now());
        // P2P prometheus registry: the blossomsub behaviour owns it (its
        // `blossomsub_*` families are registered at construction); add the
        // swarm-level `libp2p_*` connection families alongside, and hand the
        // registry to the P2PHandle so the node can render it.
        let metrics_registry = swarm.behaviour().blossomsub.metrics_registry();
        let swarm_metrics = {
            let mut reg = metrics_registry
                .lock()
                .expect("fresh registry lock cannot be poisoned");
            crate::metrics::SwarmMetrics::register(reg.sub_registry_with_prefix("libp2p"))
        };

        let direct_stats: std::sync::Arc<crate::direct::DirectStats> = Default::default();
        let loop_direct_stats = direct_stats.clone();
        let direct_answers: SharedDirectAnswers = Default::default();
        let loop_direct_answers = direct_answers.clone();
        let gossip_traffic = swarm.behaviour().blossomsub.traffic();
        let gossip_stream_buffers = swarm.behaviour().blossomsub.stream_buffer_bytes();
        let loop_gossip_traffic = gossip_traffic.clone();
        sup.spawn("p2p-swarm", move |cancel_token| async move {
            debug!("P2P swarm event loop started");
            let direct_stats = loop_direct_stats;
            let direct_answers = loop_direct_answers;
            // One `gossip traffic by class` line per interval.
            let mut traffic_timer = tokio::time::interval_at(
                tokio::time::Instant::now() + crate::gossip_traffic::LOG_INTERVAL,
                crate::gossip_traffic::LOG_INTERVAL,
            );
            traffic_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut traffic_logged = loop_gossip_traffic.snapshot();
            // Direct delivery state: sends awaiting their outcome, by bitmask,
            // with when each was sent;
            // peers that lack the protocol or answer only "queued" on a bitmask
            // (until `UNSUPPORTED_RETRY_AFTER`); and the bitmasks this node takes
            // direct messages on.
            let mut direct_pending: std::collections::HashMap<
                libp2p::request_response::OutboundRequestId,
                (Vec<u8>, bool, std::time::Instant, oneshot::Sender<crate::direct::DirectOutcome>),
            > = std::collections::HashMap::new();
            let mut direct_allowed: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
            // Per-peer budgets of inbound direct messages, and the receive
            // queue's share kept for gossip ([`crate::direct::DirectAdmission`]).
            let mut direct_admission = crate::direct::DirectAdmission::default();
            // Accepted direct messages awaiting the application's take, each
            // with the channel its answer goes back on.
            let mut direct_holds: futures::stream::FuturesUnordered<DirectHold> =
                futures::stream::FuturesUnordered::new();
            // Of them, those each connection holds, and one summary line per
            // interval of what was refused or dropped at a stream cap.
            let mut direct_held = crate::direct::DirectHeld::default();
            let mut held_timer = tokio::time::interval_at(
                tokio::time::Instant::now() + DIRECT_HELD_SUMMARY_EVERY,
                DIRECT_HELD_SUMMARY_EVERY,
            );
            held_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut streams_dropped = crate::direct::inbound_streams_dropped();
            let mut bootstrapped = false;
            let mut discovery_timer = tokio::time::interval(DISCOVERY_INTERVAL);
            discovery_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut discovery_count = 0u32;
            let mut ticks_without_listener = 0u32;
            let mut autonat_server_summary_at = std::time::Instant::now();
            // Throttle NeedPeers-driven Kademlia discovery. BlossomSub
            // can fire `NeedPeers` repeatedly when the mesh is short
            // of peers (bootstrap, partition, sustained churn); each
            // event used to fire `kademlia.get_providers` with no
            // rate-limit, opening DHT substreams to many peers. Burst
            // floods pushed per-connection stream counts past yamux's
            // 8192 cap, breaking connections with "maximum number of
            // streams reached". The periodic `discovery_timer` above
            // already runs the same query every [`DISCOVERY_INTERVAL`],
            // so this throttle suppresses redundant NeedPeers re-issues
            // inside that window. It is the timer's cadence — any
            // tighter is wasteful, any looser delays recovery from a
            // real partition.
            let need_peers_throttle = DISCOVERY_INTERVAL;
            let mut last_need_peers_query: Option<std::time::Instant> = None;
            // Operator lines on QUIC connections that end on a transport error.
            let mut quic_closes = crate::quic_close::QuicCloses::default();
            // Configured peers' dials over the listened family, with the
            // addresses to dial if they fail.
            let mut fallback_dials = FallbackDials::new();
            loop {
                tokio::select! {
                    _ = cancel_token.cancelled() => {
                        debug!("P2P swarm shutting down — supervisor cancelled");
                        break;
                    }
                    Some((channel, answer, connection)) = direct_holds.next(), if !direct_holds.is_empty() => {
                        direct_held.release(connection);
                        if answer == crate::direct::DirectAnswer::Refused {
                            direct_stats.received_untaken.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        let _ = swarm.behaviour_mut().direct.send_response(channel, answer);
                    }
                    _ = held_timer.tick() => {
                        let dropped_total = crate::direct::inbound_streams_dropped();
                        let dropped = dropped_total.saturating_sub(streams_dropped);
                        streams_dropped = dropped_total;
                        if let Some(summary) = direct_held.take_summary(dropped) {
                            summary.log(DIRECT_HELD_SUMMARY_EVERY);
                        }
                    }
                    _ = traffic_timer.tick() => {
                        let now = loop_gossip_traffic.snapshot();
                        crate::gossip_traffic::log_interval(&now.since(&traffic_logged));
                        if let Some(own) = loop_gossip_traffic.own_frames.take(std::time::Instant::now()) {
                            own.log(crate::gossip_traffic::LOG_INTERVAL);
                        }
                        traffic_logged = now;
                        dial_guard_stats.log_interval(crate::gossip_traffic::LOG_INTERVAL);
                    }
                    _ = discovery_timer.tick() => {
                        if let Some(line) = quic_closes.on_tick(std::time::Instant::now()) {
                            line.log();
                        }
                        // Other nodes' AutoNAT dial-back requests: one line
                        // per hour, only when there were any.
                        let summary_secs = autonat_server_summary_at.elapsed();
                        if summary_secs >= AUTONAT_SERVER_SUMMARY_EVERY {
                            autonat_server_summary_at = std::time::Instant::now();
                            let stats = swarm.behaviour_mut().autonat.take_server_stats();
                            if !stats.is_empty() {
                                tracing::info!(
                                    interval_secs = summary_secs.as_secs(),
                                    served = stats.served,
                                    served_requesters = stats.served_clients.len(),
                                    failed = stats.failed,
                                    failed_requesters = stats.failed_clients.len(),
                                    failed_by_address = %stats.failed_by_address(),
                                    failed_by_error = %stats.failed_by_error(),
                                    most_failed = %stats.top_failed_clients(3),
                                    refused = stats.refused.values().sum::<u32>(),
                                    refused_by_reason = %stats.refused_by_reason(),
                                    request_failures = stats.request_failures,
                                    "AutoNAT dial-back requests of other nodes this node handled: served \
                                     reached the requester, failed reached none of its addresses (by the \
                                     first address tried: tcp/quic and default 8336, worker, ephemeral or \
                                     other port; by error: refused, timeout, reset, no_route, wrong_peer), \
                                     refused were declined by this node (denied: this node's connection \
                                     limits, usually two connections already held to the requester; \
                                     throttled: rate limits); background work for the network, no action \
                                     needed"
                                );
                            }
                        }
                        // Everything below waits for a first listen address: a
                        // listener can bind and hold none, as `::` on a host with
                        // IPv6 disabled does. The first tick fires at once.
                        if !bootstrapped {
                            ticks_without_listener = ticks_without_listener.saturating_add(1);
                            if ticks_without_listener % NO_LISTENER_WARN_TICKS == 2 {
                                warn!(
                                    listen = %configured_listen,
                                    waited_secs = u64::from(ticks_without_listener - 1) * DISCOVERY_INTERVAL.as_secs(),
                                    "no p2p listener has an address, so this node dials no peer \
                                     and peers cannot dial it; check that the host has an address \
                                     in the family of p2p.listenMultiaddr, and that its port is free"
                                );
                            }
                        }
                        // Keep operator-configured direct peers (e.g. the
                        // genesis global archives) connected at all times.
                        // Unlike bootstrap re-dial, this is gated only on
                        // `bootstrapped` — NOT on low overall connectivity or
                        // the discovery_count cap — because sparse committee
                        // topics (GLOBAL_CONSENSUS) ride exclusively on these
                        // links: no other peers relay that traffic, so a
                        // dropped direct peer must always be re-dialed.
                        if bootstrapped {
                            for (dp_peer, dp_addrs) in &direct_peers {
                                let _ = dial_configured_peer(&mut swarm, &mut fallback_dials, *dp_peer, dp_addrs, listen_v6);
                            }
                        }
                        if bootstrapped && discovery_count < 30 {
                            discovery_count += 1;
                            let connected = swarm.connected_peers().count();
                            let mesh_total: usize = swarm.behaviour().blossomsub.mesh_peer_counts();
                            debug!(
                                peers = connected,
                                mesh = mesh_total,
                                round = discovery_count,
                                "peer discovery"
                            );

                            // Re-dial bootstraps if connectivity drops.
                            if connected < 3 {
                                debug!(connected, "low connectivity, re-dialing bootstrap peers");
                                for (bp_peer, bp_addrs) in &bootstrap_peers {
                                    let _ = dial_configured_peer(&mut swarm, &mut fallback_dials, *bp_peer, bp_addrs, listen_v6);
                                }
                            }

                            if discovery_count <= 5 {
                                // Use GetProviders with the same key derivation as Go:
                                // CIDv1(codec=Raw, hash=SHA2-256(namespace))
                                // The RecordKey is the multihash part of the CID
                                let namespace = "quilibrium-2.0.2-dusk-mainnet";
                                let hash = Sha256::digest(namespace.as_bytes());
                                // Multihash: 0x12 (SHA2-256) + 0x20 (32 bytes) + hash
                                let mut mh = vec![0x12u8, 0x20];
                                mh.extend_from_slice(&hash);
                                let key = libp2p::kad::RecordKey::new(&mh);
                                swarm.behaviour_mut().kademlia.get_providers(key);
                                debug!(
                                    connected,
                                    discovery_round = discovery_count,
                                    "DHT discovery: GetProviders for namespace"
                                );
                            } else {
                                // Later: random walk to fill routing table
                                let random_peer = PeerId::random();
                                swarm.behaviour_mut().kademlia.get_closest_peers(random_peer);
                                debug!(
                                    connected,
                                    discovery_round = discovery_count,
                                    "DHT discovery: random walk"
                                );
                            }
                        }
                    }
                    event = swarm.select_next_some() => {
                        match event {
                            libp2p::swarm::SwarmEvent::NewListenAddr { address, .. } => {
                                info!(%address, "p2p listener bound");
                                listen_tx.send_if_modified(|addrs| add_listen_addr(addrs, &address));
                                // Dial bootstrap peers and start DHT bootstrap
                                if !bootstrapped {
                                    bootstrapped = true;
                                    for (bp_peer, bp_addrs) in &bootstrap_peers {
                                        debug!(%bp_peer, addrs = ?bp_addrs, "dialing bootstrap peer");
                                        if let Err(e) = dial_configured_peer(&mut swarm, &mut fallback_dials, *bp_peer, bp_addrs, listen_v6) {
                                            debug!(%e, %bp_peer, "dial failed");
                                        }
                                    }
                                    // Register + dial operator-configured
                                    // direct peers (e.g. genesis archives).
                                    // `add_direct_peer` pins each into every
                                    // gossip mesh (see `behaviour.rs`), so the
                                    // sparse GLOBAL_CONSENSUS committee mesh
                                    // forms and holds regardless of swarm
                                    // churn; the dial establishes the
                                    // connection that graft needs.
                                    for (dp_peer, dp_addrs) in &direct_peers {
                                        debug!(%dp_peer, addrs = ?dp_addrs, "registering + dialing direct peer");
                                        swarm.behaviour_mut().blossomsub.add_direct_peer(*dp_peer);
                                        if let Err(e) = dial_configured_peer(&mut swarm, &mut fallback_dials, *dp_peer, dp_addrs, listen_v6) {
                                            debug!(%e, %dp_peer, "direct peer dial failed");
                                        }
                                    }
                                    // The configured peers are AutoNAT servers
                                    // from the start, so the first probe does not
                                    // wait for identify.
                                    for (peer, addrs) in &configured_peers {
                                        let autonat = &mut swarm.behaviour_mut().autonat;
                                        for addr in addrs {
                                            autonat.add_server(*peer, Some(addr.clone()));
                                        }
                                        crate::autonat_servers::apply(autonat, probe_servers.pin(*peer, addrs));
                                    }
                                    // Start Kademlia bootstrap
                                    if let Err(e) = swarm.behaviour_mut().kademlia.bootstrap() {
                                        debug!(%e, "kad bootstrap failed");
                                    } else {
                                        debug!("Kademlia bootstrap started");
                                    }

                                    // Advertise ourselves on the network namespace
                                    let ns = "quilibrium-2.0.2-dusk-mainnet";
                                    let ns_hash = Sha256::digest(ns.as_bytes());
                                    let mut mh = vec![0x12u8, 0x20];
                                    mh.extend_from_slice(&ns_hash);
                                    let provider_key = libp2p::kad::RecordKey::new(&mh);
                                    if let Err(e) = swarm.behaviour_mut().kademlia.start_providing(provider_key) {
                                        debug!(%e, "kad start_providing failed");
                                    } else {
                                        debug!("Kademlia: advertising as Quilibrium peer");
                                    }
                                }
                            }
                            libp2p::swarm::SwarmEvent::ExpiredListenAddr { address, .. } => {
                                info!(%address, "p2p listener address gone");
                                listen_tx.send_if_modified(|addrs| remove_listen_addrs(addrs, std::slice::from_ref(&address)));
                            }
                            libp2p::swarm::SwarmEvent::ListenerClosed { addresses, reason, .. } => {
                                match reason {
                                    Ok(()) => info!(?addresses, "p2p listener closed"),
                                    Err(e) => warn!(
                                        ?addresses,
                                        error = %e,
                                        "a p2p listener closed on an error, so peers cannot dial \
                                         these addresses until a restart"
                                    ),
                                }
                                listen_tx.send_if_modified(|addrs| remove_listen_addrs(addrs, &addresses));
                            }
                            libp2p::swarm::SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. } => {
                                fallback_dials.remove(&connection_id);
                                quic_closes.on_established(connection_id, std::time::Instant::now());
                                crate::autonat_servers::apply(
                                    &mut swarm.behaviour_mut().autonat,
                                    probe_servers.on_connection(connection_id, peer_id, endpoint.get_remote_address()),
                                );
                                let count = swarm.connected_peers().count();
                                pc_writer.store(count, std::sync::atomic::Ordering::Relaxed);
                                swarm_metrics
                                    .connections_established
                                    .get_or_create(&crate::metrics::SwarmMetrics::direction_of(&endpoint))
                                    .inc();
                                swarm_metrics.connected_peers.set(count as i64);
                                debug!(%peer_id, peers = count, "peer connected");
                                log_first_peer();
                            }
                            libp2p::swarm::SwarmEvent::ConnectionClosed { peer_id, connection_id, cause, endpoint, num_established, .. } => {
                                crate::autonat_servers::apply(
                                    &mut swarm.behaviour_mut().autonat,
                                    probe_servers.on_connection_closed(connection_id, peer_id, num_established),
                                );
                                let count = swarm.connected_peers().count();
                                pc_writer.store(count, std::sync::atomic::Ordering::Relaxed);
                                swarm_metrics
                                    .connections_closed
                                    .get_or_create(&crate::metrics::SwarmMetrics::direction_of(&endpoint))
                                    .inc();
                                swarm_metrics.connected_peers.set(count as i64);
                                debug!(%peer_id, cause = ?cause, peers = count, "peer disconnected");
                                for line in quic_closes.on_closed(
                                    connection_id,
                                    peer_id,
                                    &endpoint,
                                    cause.as_ref(),
                                    std::time::Instant::now(),
                                ) {
                                    line.log();
                                }
                            }
                            libp2p::swarm::SwarmEvent::OutgoingConnectionError { peer_id, connection_id, error } => {
                                swarm_metrics.dial_failures.inc();
                                debug!(peer = ?peer_id, error = %error, "outgoing connection failed");
                                dial_fallback(&mut swarm, &mut fallback_dials, connection_id);
                            }
                            libp2p::swarm::SwarmEvent::IncomingConnectionError { error, .. } => {
                                swarm_metrics.incoming_failures.inc();
                                debug!(error = %error, "incoming connection failed");
                            }
                            libp2p::swarm::SwarmEvent::ExternalAddrConfirmed { address } => {
                                // Nothing emits this: the vendored AutoNAT confirms
                                // no address to the swarm, and `sync_swarm_external`
                                // adds the tracker's (which raises no event).
                                debug!(%address, "external address confirmed");
                            }
                            libp2p::swarm::SwarmEvent::ExternalAddrExpired { address } => {
                                // Nothing emits this today; handled for completeness.
                                let applied = external_tracker.apply(
                                    crate::external_addr::ExternalAddrEvent::Expired(&address),
                                    &swarm.behaviour().autonat.nat_status(),
                                    std::time::Instant::now(),
                                );
                                debug!(%address, ?applied, "external address expired");
                                publish_external(
                                    &external_tx,
                                    &mut external_tracker,
                                    &autonat_health,
                                    &swarm.behaviour().autonat.nat_status(),
                                );
                                sync_swarm_external(&mut swarm, &external_tracker);
                            }
                            libp2p::swarm::SwarmEvent::Behaviour(event) => match event {
                                NodeBehaviourEvent::Identify(
                                    libp2p::identify::Event::Received { connection_id, peer_id, info, .. }
                                ) => {
                                    // Which IP this peer sees us at: AutoNAT takes an
                                    // answer at an IP no listen address has only when
                                    // a peer other than its server saw us there. It
                                    // keeps one observation per observer IP group, so
                                    // the observer's remote IP goes with it.
                                    if let Some(observer_ip) =
                                        probe_servers.ip_of_connection(connection_id, peer_id)
                                    {
                                        swarm.behaviour_mut().autonat.note_observed_address(
                                            peer_id,
                                            observer_ip,
                                            &info.observed_addr,
                                        );
                                    }
                                    let serves_autonat =
                                        info.protocols.contains(&libp2p::autonat::DEFAULT_PROTOCOL_NAME);
                                    crate::autonat_servers::apply(
                                        &mut swarm.behaviour_mut().autonat,
                                        probe_servers.on_identify(connection_id, peer_id, serves_autonat),
                                    );
                                    let proto_list: Vec<String> = info.protocols.iter()
                                        .map(|p| p.to_string()).collect();
                                    let routable: Vec<&Multiaddr> = info.listen_addrs.iter()
                                        .filter(|a| is_routable(a))
                                        .collect();
                                    debug!(
                                        %peer_id,
                                        agent = %info.agent_version,
                                        protos = proto_list.len(),
                                        routable = routable.len(),
                                        protocols = ?proto_list,
                                        "identified peer"
                                    );
                                    // Only feed publicly routable addresses into Kademlia.
                                    // Identify includes loopback/private addrs which would
                                    // otherwise cause thousands of failed local dials.
                                    for addr in routable {
                                        swarm.behaviour_mut().kademlia.add_address(&peer_id, addr.clone());
                                    }
                                    // If peer supports BlossomSub, send subscriptions
                                    let has_blossomsub = info.protocols.iter()
                                        .any(|p| p.as_ref().contains("blossomsub"));
                                    if has_blossomsub {
                                        swarm.behaviour_mut().blossomsub
                                            .send_subscriptions_to_peer(peer_id);
                                    }
                                }
                                NodeBehaviourEvent::Kademlia(event) => {
                                    match &event {
                                        libp2p::kad::Event::RoutingUpdated { peer, addresses, .. } => {
                                            let addr_count = addresses.len();
                                            let connected_count = swarm.connected_peers().count();
                                            // Only dial publicly-routable addresses.
                                            // Kademlia's routing table accumulates
                                            // peer records from FIND_NODE responses,
                                            // which often include 127.0.0.1 / RFC1918
                                            // listeners that are unreachable from us
                                            // and just generate EINVAL/ECONNREFUSED
                                            // dial spam.
                                            let routable: Vec<libp2p::Multiaddr> = addresses
                                                .iter()
                                                .filter(|a| is_routable(a))
                                                .cloned()
                                                .collect();
                                            if !routable.is_empty()
                                                && !swarm.is_connected(&peer)
                                                && connected_count < 50
                                            {
                                                debug!(
                                                    %peer,
                                                    addrs = addr_count,
                                                    routable_addrs = routable.len(),
                                                    connected = connected_count,
                                                    "kad: new peer with addresses, dialing"
                                                );
                                                // `.addresses(...)` defaults
                                                // `extend_addresses_through_behaviour=false`
                                                // — exactly what we want here so the
                                                // dial sticks to the filtered set.
                                                let opts = DialOpts::peer_id(*peer)
                                                    .addresses(routable)
                                                    .allocate_new_port()
                                                    .build();
                                                let _ = swarm.dial(opts);
                                            }
                                        }
                                        libp2p::kad::Event::OutboundQueryProgressed { result, .. } => {
                                            match result {
                                                libp2p::kad::QueryResult::Bootstrap(Ok(r)) => {
                                                    debug!(
                                                        peer = %r.peer,
                                                        remaining = r.num_remaining,
                                                        "kad: bootstrap progress"
                                                    );
                                                }
                                                libp2p::kad::QueryResult::GetClosestPeers(Ok(r)) => {
                                                    let connected_count = swarm.connected_peers().count();
                                                    let with_addrs: Vec<_> = r.peers.iter()
                                                        .filter(|p| !p.addrs.is_empty() && !swarm.is_connected(&p.peer_id))
                                                        .take(2.max(10usize.saturating_sub(connected_count)))
                                                        .collect();
                                                    for peer_info in with_addrs {
                                                        let routable: Vec<libp2p::Multiaddr> = peer_info.addrs
                                                            .iter()
                                                            .filter(|a| is_routable(a))
                                                            .cloned()
                                                            .collect();
                                                        if routable.is_empty() {
                                                            continue;
                                                        }
                                                        for addr in &routable {
                                                            swarm.behaviour_mut().kademlia
                                                                .add_address(&peer_info.peer_id, addr.clone());
                                                        }
                                                        let opts = DialOpts::peer_id(peer_info.peer_id)
                                                            .addresses(routable)
                                                            .allocate_new_port()
                                                            .build();
                                                        let _ = swarm.dial(opts);
                                                    }
                                                }
                                                libp2p::kad::QueryResult::GetProviders(Ok(
                                                    libp2p::kad::GetProvidersOk::FoundProviders { providers, .. }
                                                )) => {
                                                    debug!(
                                                        count = providers.len(),
                                                        "kad: found providers (Quilibrium peers)"
                                                    );
                                                    // Note: we don't dial provider
                                                    // peers directly here — the
                                                    // FoundProviders event doesn't
                                                    // include addresses, and
                                                    // `DialOpts::peer_id` alone would
                                                    // pull unfiltered records from
                                                    // kademlia (loopback / RFC1918)
                                                    // and spam EINVAL/ECONNREFUSED.
                                                    // We rely on the subsequent
                                                    // `RoutingUpdated` event (which
                                                    // does carry addresses) to do a
                                                    // routable-filtered dial.
                                                    let _ = providers;
                                                }
                                                libp2p::kad::QueryResult::GetProviders(Ok(
                                                    libp2p::kad::GetProvidersOk::FinishedWithNoAdditionalRecord { .. }
                                                )) => {
                                                    debug!("kad: provider search finished");
                                                }
                                                _ => {
                                                    debug!("kad: other query result");
                                                }
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                NodeBehaviourEvent::Autonat(libp2p::autonat::Event::OutboundProbe(probe)) => {
                                    use crate::external_addr::ExternalAddrEvent;
                                    use libp2p::autonat::OutboundProbeEvent;
                                    let now = std::time::Instant::now();
                                    let (event, notice) = match &probe {
                                        // Sent, not finished.
                                        OutboundProbeEvent::Request { .. } => (None, None),
                                        OutboundProbeEvent::Response { peer, address, .. } => {
                                            let server = crate::external_addr::ProbeServer {
                                                peer: *peer,
                                                ip: probe_servers.ip_of_server(peer),
                                            };
                                            (
                                                Some(ExternalAddrEvent::Confirmed(address, server)),
                                                autonat_health.on_success(now),
                                            )
                                        }
                                        OutboundProbeEvent::Error { peer, error, .. } => {
                                            let server_ip = peer.as_ref().and_then(|p| probe_servers.ip_of_server(p));
                                            let failure = ProbeFailure::of(error);
                                            (
                                                Some(ExternalAddrEvent::Failed(failure.miss())),
                                                autonat_health.on_failure(failure, server_ip, now),
                                            )
                                        }
                                    };
                                    if let Some(event) = event {
                                        // The status already reflects this probe.
                                        let nat = swarm.behaviour().autonat.nat_status();
                                        let applied = external_tracker.apply(event, &nat, now);
                                        debug!(?probe, ?nat, ?applied, "AutoNAT probe finished");
                                        // A first address waits for a second server: ask
                                        // one now, not a retry interval later.
                                        if external_tracker.probe_again_now(applied) {
                                            swarm.behaviour_mut().autonat.probe_now();
                                        }
                                        publish_external(&external_tx, &mut external_tracker, &autonat_health, &nat);
                                        sync_swarm_external(&mut swarm, &external_tracker);
                                        let owed = autonat_health.flush_status(&nat, now);
                                        for notice in owed.iter().chain(&notice) {
                                            crate::autonat_health::log(
                                                notice,
                                                &probe_context(&swarm.behaviour().autonat, &probe_servers),
                                            );
                                        }
                                    }
                                }
                                NodeBehaviourEvent::Autonat(
                                    libp2p::autonat::Event::StatusChanged { old, new }
                                ) => {
                                    let applied = external_tracker.apply(
                                        crate::external_addr::ExternalAddrEvent::StatusChanged,
                                        &new,
                                        std::time::Instant::now(),
                                    );
                                    debug!(?old, ?new, ?applied, "AutoNAT status changed");
                                    if let Some(notice) =
                                        autonat_health.on_status_changed(&new, std::time::Instant::now())
                                    {
                                        crate::autonat_health::log(
                                            &notice,
                                            &probe_context(&swarm.behaviour().autonat, &probe_servers),
                                        );
                                    }
                                    publish_external(&external_tx, &mut external_tracker, &autonat_health, &new);
                                    sync_swarm_external(&mut swarm, &external_tracker);
                                }
                                NodeBehaviourEvent::Direct(event) => {
                                    use crate::direct::DirectOutcome;
                                    use libp2p::request_response::{Event, Message, OutboundFailure};
                                    match event {
                                        Event::Message { peer, connection_id, message: Message::Request { request, channel, .. } } => {
                                            // Delivered as a gossip message on its bitmask would
                                            // be, from the authenticated connection's peer, and
                                            // answered once the application takes it; refused
                                            // at once while its connection holds its share of
                                            // the stream cap untaken.
                                            let (ack, answered) = crate::direct::DirectAck::new();
                                            let accepted = direct_allowed.contains(&request.bitmask)
                                                && direct_held.admit(peer, connection_id)
                                                && direct_admission.admit(peer, msg_tx.capacity(), std::time::Instant::now())
                                                && msg_tx.try_send(ReceivedMessage {
                                                    bitmask: request.bitmask,
                                                    data: request.data,
                                                    from: peer.to_bytes(),
                                                    via: peer.to_bytes(),
                                                    direct: true,
                                                    ack: Some(ack),
                                                    received: request.received,
                                                }).is_ok();
                                            let counter = if accepted { &direct_stats.received } else { &direct_stats.received_refused };
                                            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                            if accepted {
                                                direct_held.hold(connection_id);
                                                direct_holds.push(Box::pin(async move {
                                                    let answer = tokio::time::timeout(crate::direct::DIRECT_TAKE_WAIT, answered).await;
                                                    (channel, answer.ok().and_then(Result::ok).unwrap_or(crate::direct::DirectAnswer::Refused), connection_id)
                                                }));
                                            } else {
                                                let _ = swarm.behaviour_mut().direct.send_response(
                                                    channel,
                                                    crate::direct::DirectAnswer::Refused,
                                                );
                                            }
                                        }
                                        Event::Message { peer, message: Message::Response { request_id, response }, .. } => {
                                            if let Some((bitmask, needs_taken, sent, ack)) = direct_pending.remove(&request_id) {
                                                let outcome = DirectOutcome::answered(response);
                                                lock_answers(&direct_answers).note(peer, &bitmask, outcome, needs_taken, sent, std::time::Instant::now());
                                                direct_stats.note(outcome);
                                                let _ = ack.send(outcome);
                                            }
                                        }
                                        Event::OutboundFailure { peer, request_id, error, .. } => {
                                            let outcome = match error {
                                                OutboundFailure::UnsupportedProtocols => {
                                                    // Kept per peer: the bitmask does not matter.
                                                    let now = std::time::Instant::now();
                                                    lock_answers(&direct_answers).note(peer, &[], DirectOutcome::Unsupported, false, now, now);
                                                    DirectOutcome::Unsupported
                                                }
                                                OutboundFailure::DialFailure => DirectOutcome::NotConnected,
                                                other => {
                                                    debug!(%peer, error = %other, "direct send failed");
                                                    DirectOutcome::Failed
                                                }
                                            };
                                            if let Some((_, _, _, ack)) = direct_pending.remove(&request_id) {
                                                direct_stats.note(outcome);
                                                let _ = ack.send(outcome);
                                            }
                                        }
                                        Event::InboundFailure { peer, error, .. } => {
                                            debug!(%peer, %error, "direct receive failed");
                                        }
                                        Event::ResponseSent { .. } => {}
                                    }
                                }
                                NodeBehaviourEvent::Blossomsub(bss_event) => match bss_event {
                                    BlossomSubEvent::Message {
                                        propagation_source, message, received, ..
                                    } => {
                                        // Moved, not copied: the event owns the message.
                                        let result = msg_tx.try_send(ReceivedMessage {
                                            bitmask: message.bitmask,
                                            data: message.data,
                                            from: message.from,
                                            via: propagation_source.to_bytes(),
                                            direct: false,
                                            ack: None,
                                            received,
                                        });
                                        direct_stats.note_gossip_receive(&result);
                                    }
                                    BlossomSubEvent::Subscribed { peer_id, bitmask } => {
                                        debug!(%peer_id, bitmask = hex::encode(&bitmask), "peer subscribed");
                                    }
                                    BlossomSubEvent::Unsubscribed { peer_id, bitmask } => {
                                        debug!(%peer_id, bitmask = hex::encode(&bitmask), "peer unsubscribed");
                                    }
                                    BlossomSubEvent::NeedPeers { connected, .. } => {
                                        // BlossomSub needs more mesh peers — trigger DHT
                                        // discovery, but throttled. Unthrottled,
                                        // sustained NeedPeers floods opened enough
                                        // kademlia substreams per connection to hit
                                        // yamux's 8192-stream cap.
                                        let now = std::time::Instant::now();
                                        let throttled = match last_need_peers_query {
                                            Some(prev) => now.duration_since(prev) < need_peers_throttle,
                                            None => false,
                                        };
                                        if throttled {
                                            debug!(
                                                connected,
                                                "BlossomSub needs peers — DHT query throttled (recent query in flight)"
                                            );
                                        } else {
                                            debug!(connected, "BlossomSub needs peers, triggering DHT discovery");
                                            let ns = "quilibrium-2.0.2-dusk-mainnet";
                                            let ns_hash = Sha256::digest(ns.as_bytes());
                                            let mut mh = vec![0x12u8, 0x20];
                                            mh.extend_from_slice(&ns_hash);
                                            let key = libp2p::kad::RecordKey::new(&mh);
                                            swarm.behaviour_mut().kademlia.get_providers(key);
                                            last_need_peers_query = Some(now);
                                        }
                                    }
                                },
                                _ => {}
                            },
                            _ => {}
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(P2PCommand::Subscribe(bitmask)) => {
                                swarm.behaviour_mut().blossomsub.subscribe(bitmask);
                            }
                            Some(P2PCommand::SubscribeConfirmed { bitmask, ack }) => {
                                swarm.behaviour_mut().blossomsub.subscribe(bitmask);
                                let _ = ack.send(());
                            }
                            Some(P2PCommand::SubscribedPeerCount { bitmask, ack }) => {
                                let _ = ack.send(swarm.behaviour().blossomsub.subscribed_peer_count(&bitmask));
                            }
                            Some(P2PCommand::MeshPeerCount { bitmask, ack }) => {
                                let _ = ack.send(swarm.behaviour().blossomsub.mesh_peers(&bitmask));
                            }
                            Some(P2PCommand::SetCommitteePeers { peers, ack }) => {
                                let count = peers.len();
                                swarm.behaviour_mut().blossomsub.set_committee_peers(peers);
                                let _ = ack.send(count);
                            }
                            Some(P2PCommand::Unsubscribe(bitmask)) => {
                                swarm.behaviour_mut().blossomsub.unsubscribe(&bitmask);
                            }
                            Some(P2PCommand::SetForwardFilter(filter)) => {
                                swarm.behaviour_mut().blossomsub.set_forward_filter_boxed(filter);
                            }
                            Some(P2PCommand::RegisterValidator { bitmask, validator }) => {
                                swarm
                                    .behaviour_mut()
                                    .blossomsub
                                    .register_validator(bitmask, validator);
                            }
                            Some(P2PCommand::RegisterAuthoredValidator { bitmask, validator }) => {
                                swarm
                                    .behaviour_mut()
                                    .blossomsub
                                    .register_authored_validator(bitmask, validator);
                            }
                            Some(P2PCommand::RegisterFallbackValidator { validator }) => {
                                swarm
                                    .behaviour_mut()
                                    .blossomsub
                                    .register_fallback_validator(validator);
                            }
                            Some(P2PCommand::Publish { bitmask, data, ack }) => {
                                let result = swarm.behaviour_mut().blossomsub.publish(bitmask, data);
                                if let Err(ref e) = result {
                                    tracing::debug!(error = %e, "BlossomSub publish failed");
                                }
                                if let Some(ack) = ack {
                                    // Receiver may have dropped (caller didn't await);
                                    // treat that as best-effort fire-and-forget.
                                    let _ = ack.send(result);
                                }
                            }
                            Some(P2PCommand::SendDirect { peer, bitmask, data, needs_taken, ack }) => {
                                use crate::direct::DirectOutcome;
                                // Only an existing connection: no dial, so a send
                                // never waits on reaching a peer behind NAT.
                                let skipped = lock_answers(&direct_answers).skip(&peer, &bitmask, needs_taken, std::time::Instant::now());
                                let refused = if let Some(skipped) = skipped {
                                    Some(skipped)
                                } else if !swarm.is_connected(&peer) {
                                    Some(DirectOutcome::NotConnected)
                                } else {
                                    None
                                };
                                match refused {
                                    Some(outcome) => {
                                        direct_stats.note(outcome);
                                        let _ = ack.send(outcome);
                                    }
                                    None => {
                                        let id = swarm.behaviour_mut().direct.send_request(
                                            &peer,
                                            crate::direct::DirectRequest { bitmask: bitmask.clone(), data, received: None },
                                        );
                                        direct_pending.insert(id, (bitmask, needs_taken, std::time::Instant::now(), ack));
                                    }
                                }
                            }
                            Some(P2PCommand::AllowDirect(bitmask)) => {
                                direct_allowed.insert(bitmask);
                            }
                            Some(P2PCommand::RevokeDirect(bitmask)) => {
                                direct_allowed.remove(&bitmask);
                            }
                            Some(P2PCommand::BlacklistPeer(peer_id)) => {
                                debug!(%peer_id, "blacklisting peer");
                                swarm.behaviour_mut().blossomsub.blacklist_peer(peer_id);
                            }
                            Some(P2PCommand::GetPeerScore { peer, ack }) => {
                                let s = swarm.behaviour().blossomsub.score(&peer);
                                let _ = ack.send(s);
                            }
                            Some(P2PCommand::SetPeerScore { peer, score }) => {
                                swarm.behaviour_mut()
                                    .blossomsub
                                    .set_application_score(peer, score);
                            }
                            Some(P2PCommand::AddPeerScore { peer, delta }) => {
                                swarm.behaviour_mut()
                                    .blossomsub
                                    .add_application_score(peer, delta);
                            }
                            Some(P2PCommand::Reconnect { peer, ack }) => {
                                let _ = swarm.disconnect_peer_id(peer);
                                let res = match swarm.dial(peer) {
                                    Ok(()) => Ok(()),
                                    Err(e) => Err(format!("dial: {}", e)),
                                };
                                let _ = ack.send(res);
                            }
                            Some(P2PCommand::Bootstrap { ack }) => {
                                let res = swarm
                                    .behaviour_mut()
                                    .kademlia
                                    .bootstrap()
                                    .map(|_| ())
                                    .map_err(|e| format!("kad bootstrap: {}", e));
                                let _ = ack.send(res);
                            }
                            Some(P2PCommand::DiscoverPeers { ack }) => {
                                // Trigger a Kademlia random-walk-style query
                                // by asking for closest peers to a fresh
                                // random key. `get_closest_peers` accepts
                                // any `Into<Vec<u8>>` key — we pass the
                                // 32 random bytes directly.
                                let mut key_bytes = [0u8; 32];
                                rand::Rng::fill(&mut rand::thread_rng(), &mut key_bytes);
                                swarm
                                    .behaviour_mut()
                                    .kademlia
                                    .get_closest_peers(key_bytes.to_vec());
                                let _ = ack.send(Ok(()));
                            }
                            Some(P2PCommand::Shutdown) | None => {
                                debug!("P2P swarm shutting down");
                                break;
                            }
                        }
                    }
                }
            }
            Ok(())
        });

        Ok((
            P2PHandle {
                peer_id,
                cmd_tx,
                external_addrs,
                listen_addrs,
                listen_v6,
                peer_count,
                metrics_registry,
                direct_stats,
                direct_answers,
                gossip_traffic,
                gossip_stream_buffers,
                global_frame_gate: Default::default(),
            },
            msg_rx,
        ))
    }

    /// Start the node on port 0 of the loopback in `family`, over
    /// `transport`, and return the port once its listener holds it; for
    /// tests. A port probed free before the start can be taken by another
    /// socket before the node binds it, which leaves the node with no
    /// listener.
    #[doc(hidden)]
    pub async fn start_on_loopback(
        self,
        sup: &mut quil_lifecycle::Supervisor<anyhow::Error>,
        transport: ListenTransport,
        family: ListenFamily,
    ) -> quil_types::error::Result<(P2PHandle, mpsc::Receiver<ReceivedMessage>, u16)> {
        let (handle, inbound) = self
            .start(sup, &family.loopback_port_zero(transport))
            .await?;
        let port = handle.bound_port(transport, family).await?;
        Ok((handle, inbound, port))
    }
}

/// Logs, once per start, that a first peer connected: until then the node
/// can neither sync from the network nor hear its shards.
fn log_first_peer() {
    static LOGGED: quil_types::process_start::Once = quil_types::process_start::Once::new();
    if LOGGED.first() {
        info!(
            since_start_secs = quil_types::process_start::secs(),
            "first peer connected since this process started"
        );
    }
}

/// How long a test waits for a node's bootstrap peer to connect: past the
/// discovery tick, which re-dials a bootstrap peer whose first dial failed.
#[doc(hidden)]
pub const CONNECT_WAIT: Duration = Duration::from_secs(DISCOVERY_INTERVAL.as_secs() + 10);

/// A wait that ends before the discovery tick's first re-dial: a test
/// that sees a bootstrap peer connect sooner saw the node's first dial.
#[doc(hidden)]
pub const BEFORE_A_TICK: Duration = Duration::from_secs(DISCOVERY_INTERVAL.as_secs() - 5);

/// How often the node runs peer discovery and re-dials a bootstrap peer it
/// is not connected to; the first round runs at the start.
const DISCOVERY_INTERVAL: Duration = Duration::from_secs(30);

/// How often the swarm logs inbound direct messages refused or dropped at a
/// stream cap ([`crate::direct::HeldSummary`]), when there were any.
const DIRECT_HELD_SUMMARY_EVERY: Duration = Duration::from_secs(60);

/// Discovery ticks between repeats of the no-listener warning: about an
/// hour.
const NO_LISTENER_WARN_TICKS: u32 = (3600 / DISCOVERY_INTERVAL.as_secs()) as u32;

/// A listener's transport, for [`P2PNode::start_on_loopback`] and
/// [`P2PHandle::bound_port`].
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenTransport {
    Tcp,
    /// QUIC v1, over UDP.
    QuicV1,
}

/// A listener's address family, for [`P2PNode::start_on_loopback`] and
/// [`P2PHandle::bound_port`].
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenFamily {
    Ip4,
    Ip6,
}

impl ListenFamily {
    /// Port 0 of this family's loopback over `transport`.
    fn loopback_port_zero(self, transport: ListenTransport) -> String {
        let ip = match self {
            ListenFamily::Ip4 => "/ip4/127.0.0.1",
            ListenFamily::Ip6 => "/ip6/::1",
        };
        match transport {
            ListenTransport::Tcp => format!("{ip}/tcp/0"),
            ListenTransport::QuicV1 => format!("{ip}/udp/0/quic-v1"),
        }
    }
}

/// How long [`P2PHandle::bound_port`] waits for its listener's address; it
/// comes on the swarm's first poll, so reaching this is a failure.
const LISTEN_PORT_CAP: Duration = Duration::from_secs(60);

/// The port of `addr` when it is a bound listener's whole address over
/// `transport` in `family`: `/ip4/HOST/tcp/PORT` or
/// `/ip6/HOST/udp/PORT/quic-v1`, nothing after it, and a port other than 0.
fn bound_port_of(addr: &str, transport: ListenTransport, family: ListenFamily) -> Option<u16> {
    let addr: Multiaddr = addr.parse().ok()?;
    let mut parts = addr.iter();
    match (parts.next()?, family) {
        (Protocol::Ip4(_), ListenFamily::Ip4) | (Protocol::Ip6(_), ListenFamily::Ip6) => {}
        _ => return None,
    }
    let port = match (parts.next()?, transport) {
        (Protocol::Tcp(port), ListenTransport::Tcp) => port,
        (Protocol::Udp(port), ListenTransport::QuicV1)
            if matches!(parts.next(), Some(Protocol::QuicV1)) =>
        {
            port
        }
        _ => return None,
    };
    (port != 0 && parts.next().is_none()).then_some(port)
}

/// Why [`wait_for_bound_port`] returned no port.
#[derive(Debug, PartialEq, Eq)]
enum PortWait {
    /// No such listener was listed within the cap.
    Timeout,
    /// The node stopped: its listen-address watch closed.
    Closed,
}

/// The port of a bound listener over `transport` in `family`, once
/// `addrs` lists one; waits at most `cap`.
async fn wait_for_bound_port(
    addrs: &mut tokio::sync::watch::Receiver<Vec<String>>,
    transport: ListenTransport,
    family: ListenFamily,
    cap: Duration,
) -> Result<u16, PortWait> {
    let mut port = None;
    let listed = addrs.wait_for(|addrs| {
        port = addrs
            .iter()
            .find_map(|a| bound_port_of(a, transport, family));
        port.is_some()
    });
    match tokio::time::timeout(cap, listed).await {
        Ok(Ok(_)) => port.ok_or(PortWait::Closed),
        Ok(Err(_)) => Err(PortWait::Closed),
        Err(_) => Err(PortWait::Timeout),
    }
}

/// [`crate::direct::DirectAnswers`], shared by the swarm event loop, which
/// keeps it, and [`P2PHandle::direct_skip`], which reads it.
type SharedDirectAnswers = std::sync::Arc<std::sync::Mutex<crate::direct::DirectAnswers>>;

/// The shared record, even if a holder panicked: it holds only timestamps.
fn lock_answers(
    answers: &SharedDirectAnswers,
) -> std::sync::MutexGuard<'_, crate::direct::DirectAnswers> {
    answers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Clone)]
pub struct P2PHandle {
    pub peer_id: PeerId,
    cmd_tx: mpsc::Sender<P2PCommand>,
    /// The current AutoNAT-confirmed external addresses, kept by the swarm
    /// event loop.
    external_addrs: tokio::sync::watch::Receiver<crate::external_addr::ConfirmedExternalAddrs>,
    /// The listeners' current addresses, kept by the swarm event loop.
    listen_addrs: tokio::sync::watch::Receiver<Vec<String>>,
    /// Whether `listenMultiaddr` is IPv6, the family AutoNAT probes.
    listen_v6: bool,
    /// Connected peer count, updated by the swarm event loop.
    peer_count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// P2P prometheus registry (`blossomsub_*` + `libp2p_*` families),
    /// rendered on demand via [`render_metrics`](Self::render_metrics).
    metrics_registry: crate::metrics::SharedRegistry,
    direct_stats: std::sync::Arc<crate::direct::DirectStats>,
    /// The peers direct sends skip, kept by the swarm event loop.
    direct_answers: SharedDirectAnswers,
    /// This process's gossip traffic by class, counted by the swarm.
    gossip_traffic: std::sync::Arc<crate::gossip_traffic::GossipTraffic>,
    /// The bytes the gossip streams' buffers hold, counted by the streams.
    gossip_stream_buffers: std::sync::Arc<libp2p::gossipsub::StreamBufferBytes>,
    /// GLOBAL_FRAME admission state, shared by the gossip validator and the
    /// receive loop that verifies frames.
    global_frame_gate: std::sync::Arc<crate::global_frame_gate::GlobalFrameGate>,
}

impl P2PHandle {
    /// The GLOBAL_FRAME admission state: the receive loop records verified
    /// headers and accepted frames in it, and the node sets the committee.
    pub fn global_frame_gate(&self) -> std::sync::Arc<crate::global_frame_gate::GlobalFrameGate> {
        self.global_frame_gate.clone()
    }

    pub async fn subscribe(&self, bitmask: Vec<u8>) {
        let _ = self.cmd_tx.send(P2PCommand::Subscribe(bitmask)).await;
    }

    /// Subscribe and wait until the swarm loop has actually applied it.
    pub async fn subscribe_confirmed(&self, bitmask: Vec<u8>) -> quil_types::error::Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(P2PCommand::SubscribeConfirmed {
                bitmask,
                ack: ack_tx,
            })
            .await
            .map_err(|_| {
                QuilError::P2p("p2p command channel closed (swarm shutting down?)".into())
            })?;
        ack_rx.await.map_err(|_| {
            QuilError::P2p("p2p swarm dropped subscribe ack (event loop exited)".into())
        })
    }

    /// Count connected peers which advertised this exact topic subscription.
    pub async fn subscribed_peer_count(
        &self,
        bitmask: Vec<u8>,
    ) -> quil_types::error::Result<usize> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(P2PCommand::SubscribedPeerCount {
                bitmask,
                ack: ack_tx,
            })
            .await
            .map_err(|_| {
                QuilError::P2p("p2p command channel closed (swarm shutting down?)".into())
            })?;
        ack_rx.await.map_err(|_| {
            QuilError::P2p("p2p swarm dropped topic-peer-count ack (event loop exited)".into())
        })
    }

    /// Peers in this node's mesh for a subscription.
    pub async fn mesh_peer_count(&self, bitmask: Vec<u8>) -> quil_types::error::Result<usize> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(P2PCommand::MeshPeerCount {
                bitmask,
                ack: ack_tx,
            })
            .await
            .map_err(|_| {
                QuilError::P2p("p2p command channel closed (swarm shutting down?)".into())
            })?;
        ack_rx.await.map_err(|_| {
            QuilError::P2p("p2p swarm dropped mesh-count ack (event loop exited)".into())
        })
    }

    /// Refresh peers derived from committed committees; never trust PeerInfo
    /// for this exemption. Only the IP-colocation penalty is exempted.
    pub async fn set_committee_peers(
        &self,
        peers: std::collections::HashSet<PeerId>,
    ) -> quil_types::error::Result<usize> {
        if peers.len() > 16_384 {
            return Err(QuilError::P2p(
                "committee peer policy exceeds its bounds".into(),
            ));
        }
        let (ack, received) = oneshot::channel();
        self.cmd_tx
            .send(P2PCommand::SetCommitteePeers { peers, ack })
            .await
            .map_err(|_| QuilError::P2p("p2p command channel closed".into()))?;
        received
            .await
            .map_err(|_| QuilError::P2p("p2p swarm dropped committee policy ack".into()))
    }

    /// Register a blossomsub-level validator on `bitmask` (GLOBAL_PEER_INFO)
    /// that checks PeerInfo / KeyRegistry BEFORE the mesh forwards them
    /// ([`crate::peer_info::peer_info_gossip_verdict`]): the timestamp peek,
    /// then size, full decode and the Falcon signatures. The Ed448 half of a
    /// KeyRegistry binding is still verified by the receive loop.
    ///
    /// A fresh record is accepted. One aged in transit, dated ahead of this
    /// node's clock or stale (older than about 5 min) is dropped without a
    /// peer penalty (`Ignore`), so it is not forwarded either. Staleness
    /// depends on the receiver's clock, and a `Reject` feeds gossipsub's P₄
    /// invalid-message score on every topic: rejecting stale records
    /// graylisted honest relays and originators a few minutes slow, and
    /// releases that forward records unchecked.
    ///
    /// A message no release accepts (malformed, oversized, unknown type, bad
    /// signature) is dropped without penalty until strict validation
    /// ([`crate::peer_info::strict_peer_info_validation`]) and rejected after:
    /// releases before these checks forward such messages, and penalising
    /// them for it would cut them off the mesh.
    pub async fn register_peer_info_staleness_validator(&self, bitmask: Vec<u8>) {
        let validator: GossipValidator = Box::new(|_peer, data| {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as i64;
            crate::peer_info::peer_info_gossip_result(
                crate::peer_info::peer_info_gossip_verdict(data, now_ms),
                crate::peer_info::strict_peer_info_validation(),
            )
        });
        let _ = self
            .cmd_tx
            .send(P2PCommand::RegisterValidator { bitmask, validator })
            .await;
    }

    /// Mesh-level gate for GLOBAL_ALERT: only an alert the receive loop can
    /// verify is forwarded ([`global_alert_verdict`]; the Ed448 signature
    /// itself is verified there).
    pub async fn register_global_alert_validator(&self, bitmask: Vec<u8>) {
        let validator: GossipValidator = Box::new(|_peer, data| {
            global_alert_verdict(data, crate::peer_info::strict_peer_info_validation())
        });
        let _ = self
            .cmd_tx
            .send(P2PCommand::RegisterValidator { bitmask, validator })
            .await;
    }

    /// Mesh-level gate for the GLOBAL_FRAME topic, see
    /// [`GlobalFrameAdmission`](crate::global_frame_gate::GlobalFrameAdmission).
    /// It runs in the gossip poll thread BEFORE a message is delivered to the
    /// app recv loop or forwarded to the mesh, so it stays O(1): it does not
    /// decode the frame (up to ~15 MiB) or verify the committee cert. It
    /// rejects a wrong type prefix, ignores copies of frames the recv loop
    /// already accepted (or stale ones), and rate-limits the rest per committee
    /// author or, for frames the committee did not sign, per forwarding peer.
    /// The authoritative checks (genesis prover, committee finalization cert,
    /// VDF, requests root) still run in the recv loop.
    pub async fn register_global_frame_validator(&self, bitmask: Vec<u8>, frame_type: u32) {
        let admission = crate::global_frame_gate::GlobalFrameAdmission::new(
            frame_type,
            self.global_frame_gate.clone(),
        );
        let validator: Box<
            dyn Fn(&PeerId, Option<&PeerId>, &[u8]) -> crate::ValidationResult + Send + Sync,
        > = Box::new(move |peer, author, data| {
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            admission.admit(peer, author, data, now_secs)
        });
        let _ = self
            .cmd_tx
            .send(P2PCommand::RegisterAuthoredValidator { bitmask, validator })
            .await;
    }

    /// Register a mesh-level validator on `bitmask`. Like the validators
    /// above, it runs in the gossip poll thread BEFORE a message is delivered
    /// to the app recv loop or forwarded to the mesh, so it must stay cheap.
    /// `Ignore` drops a message without penalising its forwarder; `Reject`
    /// also penalises it, so it is only for messages no release forwards.
    pub async fn register_gossip_validator(&self, bitmask: Vec<u8>, validator: GossipValidator) {
        let _ = self
            .cmd_tx
            .send(P2PCommand::RegisterValidator { bitmask, validator })
            .await;
    }

    /// Register the mesh-level validator of every bitmask without a validator
    /// of its own (the shard topics, which come and go with the shards this
    /// node serves). It gets the forwarding peer, the message's signed
    /// publisher, its sequence number, the bitmask and the data;
    /// see [`register_gossip_validator`](Self::register_gossip_validator).
    pub async fn register_fallback_validator(&self, validator: FallbackGossipValidator) {
        let _ = self
            .cmd_tx
            .send(P2PCommand::RegisterFallbackValidator { validator })
            .await;
    }

    pub async fn unsubscribe(&self, bitmask: Vec<u8>) {
        let _ = self.cmd_tx.send(P2PCommand::Unsubscribe(bitmask)).await;
    }

    /// Install a per-(source, target) gossip forward filter. When the filter
    /// returns `false` for a `(source, target)` pair, the relay to that target
    /// is suppressed. Used by the devnet proxy to impose network partitions;
    /// with no filter installed (the default) all forwards are allowed.
    pub async fn set_forward_filter(
        &self,
        filter: impl Fn(&PeerId, &PeerId) -> bool + Send + Sync + 'static,
    ) {
        let _ = self
            .cmd_tx
            .send(P2PCommand::SetForwardFilter(Box::new(filter)))
            .await;
    }

    /// Publish data to a bitmask topic. This is the send path —
    /// broadcasts the data to all peers subscribed to the bitmask.
    ///
    /// Returns `Ok(())` for empty-mesh / no-peer scenarios (BlossomSub
    /// silently buffers) and on every successful dispatch. Returns
    /// `Err` only on _true_ failures: the swarm
    /// command channel is closed (e.g. shutdown), the swarm loop has
    /// exited without acknowledging the publish, or the underlying
    /// BlossomSub behaviour rejected the message (e.g. local node not
    /// subscribed to the bitmask).
    pub async fn publish(&self, bitmask: Vec<u8>, data: Vec<u8>) -> quil_types::error::Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        let queued = self.cmd_tx.max_capacity() - self.cmd_tx.capacity();
        let capacity = self.cmd_tx.max_capacity();
        let sent = std::time::Instant::now();
        self.cmd_tx
            .send(P2PCommand::Publish {
                bitmask,
                data,
                ack: Some(ack_tx),
            })
            .await
            .map_err(|_| {
                QuilError::P2p("p2p command channel closed (swarm shutting down?)".into())
            })?;
        match ack_rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(reason)) => Err(QuilError::P2p(publish_failure(
                &reason,
                queued,
                capacity,
                sent.elapsed(),
            ))),
            Err(_) => Err(QuilError::P2p(
                "p2p swarm dropped publish ack (event loop exited)".into(),
            )),
        }
    }

    /// Blacklist a peer — future connections will be denied.
    pub async fn blacklist_peer(&self, peer_id: PeerId) {
        let _ = self.cmd_tx.send(P2PCommand::BlacklistPeer(peer_id)).await;
    }

    /// Read the current score for a peer (computed weighted score plus
    /// any operator-applied application score). Returns `0.0` if the
    /// command channel has shut down.
    pub async fn get_peer_score(&self, peer: PeerId) -> f64 {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(P2PCommand::GetPeerScore { peer, ack: tx })
            .await
            .is_err()
        {
            return 0.0;
        }
        rx.await.unwrap_or(0.0)
    }

    /// Replace a peer's application score.
    pub async fn set_peer_score(&self, peer: PeerId, score: f64) {
        let _ = self
            .cmd_tx
            .send(P2PCommand::SetPeerScore { peer, score })
            .await;
    }

    /// Add `delta` to a peer's application score.
    pub async fn add_peer_score(&self, peer: PeerId, delta: f64) {
        let _ = self
            .cmd_tx
            .send(P2PCommand::AddPeerScore { peer, delta })
            .await;
    }

    /// Disconnect and immediately redial a peer.
    pub async fn reconnect_peer(&self, peer: PeerId) -> quil_types::error::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(P2PCommand::Reconnect { peer, ack: tx })
            .await
            .map_err(|_| QuilError::P2p("p2p command channel closed".into()))?;
        match rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(QuilError::P2p(format!("reconnect failed: {}", e))),
            Err(_) => Err(QuilError::P2p("reconnect ack dropped".into())),
        }
    }

    /// Re-trigger Kademlia bootstrap.
    pub async fn bootstrap(&self) -> quil_types::error::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(P2PCommand::Bootstrap { ack: tx })
            .await
            .map_err(|_| QuilError::P2p("p2p command channel closed".into()))?;
        match rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(QuilError::P2p(format!("bootstrap failed: {}", e))),
            Err(_) => Err(QuilError::P2p("bootstrap ack dropped".into())),
        }
    }

    /// Re-trigger Kademlia peer discovery via a random-walk closest-peers
    /// query.
    pub async fn discover_peers(&self) -> quil_types::error::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(P2PCommand::DiscoverPeers { ack: tx })
            .await
            .map_err(|_| QuilError::P2p("p2p command channel closed".into()))?;
        match rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(QuilError::P2p(format!("discover_peers failed: {}", e))),
            Err(_) => Err(QuilError::P2p("discover_peers ack dropped".into())),
        }
    }

    /// Number of currently connected peers.
    pub fn peer_count(&self) -> usize {
        self.peer_count.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Render the p2p prometheus registry (blossomsub mesh/graft/prune/
    /// message families + libp2p connection families) to prometheus text.
    /// Empty string if the registry is unavailable — never fails.
    pub fn render_metrics(&self) -> String {
        crate::metrics::render(&self.metrics_registry)
    }

    pub async fn shutdown(&self) {
        let _ = self.cmd_tx.send(P2PCommand::Shutdown).await;
    }

    /// Deliver `data` on `bitmask` to `peer` over an existing connection
    /// ([`crate::direct`]). Only `Delivered` means the peer's application
    /// took it; `Queued` (an earlier build) that its receive queue did.
    /// Anything else means the caller should use gossip.
    pub async fn send_direct(
        &self,
        peer: PeerId,
        bitmask: Vec<u8>,
        data: Vec<u8>,
    ) -> crate::direct::DirectOutcome {
        self.send_direct_with(peer, bitmask, data, false).await
    }

    /// [`Self::send_direct`] for a message only a take serves: a peer that
    /// recently answered "queued" is skipped (`Unsupported`, nothing sent;
    /// [`crate::direct::DirectAnswers`]).
    pub async fn send_direct_taken(
        &self,
        peer: PeerId,
        bitmask: Vec<u8>,
        data: Vec<u8>,
    ) -> crate::direct::DirectOutcome {
        self.send_direct_with(peer, bitmask, data, true).await
    }

    async fn send_direct_with(
        &self,
        peer: PeerId,
        bitmask: Vec<u8>,
        data: Vec<u8>,
        needs_taken: bool,
    ) -> crate::direct::DirectOutcome {
        let (ack, outcome) = oneshot::channel();
        if self
            .cmd_tx
            .send(P2PCommand::SendDirect {
                peer,
                bitmask,
                data,
                needs_taken,
                ack,
            })
            .await
            .is_err()
        {
            return crate::direct::DirectOutcome::Failed;
        }
        outcome
            .await
            .unwrap_or(crate::direct::DirectOutcome::Failed)
    }

    /// What a direct send to `peer` on `bitmask` would get now without being
    /// sent, if anything ([`crate::direct::DirectAnswers::skip`]): the
    /// record the send itself would consult, for a caller deciding before it
    /// sends whether only gossip can serve that peer.
    pub fn direct_skip(
        &self,
        peer: &PeerId,
        bitmask: &[u8],
        needs_taken: bool,
    ) -> Option<crate::direct::DirectOutcome> {
        lock_answers(&self.direct_answers).skip(
            peer,
            bitmask,
            needs_taken,
            std::time::Instant::now(),
        )
    }

    /// Accept direct messages on `bitmask` (delivered like its gossip).
    pub async fn allow_direct(&self, bitmask: Vec<u8>) {
        let _ = self.cmd_tx.send(P2PCommand::AllowDirect(bitmask)).await;
    }

    /// Stop accepting direct messages on `bitmask`.
    pub async fn revoke_direct(&self, bitmask: Vec<u8>) {
        let _ = self.cmd_tx.send(P2PCommand::RevokeDirect(bitmask)).await;
    }

    /// Record that a send went over gossip after its direct attempt.
    pub fn note_direct_fallback(&self) {
        self.direct_stats
            .fallbacks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn direct_stats(&self) -> crate::direct::DirectStatsSnapshot {
        self.direct_stats.snapshot()
    }

    /// This process's gossip traffic by class since it started.
    pub fn gossip_traffic(&self) -> crate::gossip_traffic::GossipTrafficSnapshot {
        self.gossip_traffic.snapshot()
    }

    /// Bytes this process's gossip streams hold in their buffers, both
    /// directions together: messages in flight and a small buffer per stream.
    pub fn gossip_stream_buffer_bytes(&self) -> usize {
        self.gossip_stream_buffers.get()
    }

    /// The counters behind [`gossip_traffic`](Self::gossip_traffic), for a
    /// reader that outlives this handle's borrow.
    pub fn gossip_traffic_counters(&self) -> std::sync::Arc<crate::gossip_traffic::GossipTraffic> {
        self.gossip_traffic.clone()
    }

    /// The node's current AutoNAT-confirmed external addresses: at most one
    /// per listener transport, most recently accepted first, globally
    /// routable and on a listen port (see [`crate::external_addr`]).
    pub fn observed_addresses(&self) -> Vec<String> {
        self.external_addrs.borrow().addrs.clone()
    }

    /// The p2p listeners' current addresses: one per bound interface
    /// address, as the swarm reports them (a wildcard listener reports each
    /// interface's address).
    pub fn listen_addresses(&self) -> Vec<String> {
        self.listen_addrs.borrow().clone()
    }

    /// The port of this node's bound listener over `transport` in
    /// `family`, once the node lists one; for tests that start a node on
    /// port 0 and dial the port the kernel gave it.
    #[doc(hidden)]
    pub async fn bound_port(
        &self,
        transport: ListenTransport,
        family: ListenFamily,
    ) -> quil_types::error::Result<u16> {
        let mut addrs = self.listen_addrs.clone();
        wait_for_bound_port(&mut addrs, transport, family, LISTEN_PORT_CAP)
            .await
            .map_err(|why| {
                QuilError::P2p(format!(
                    "no {transport:?} listener in {family:?} bound ({why:?}, cap \
                     {LISTEN_PORT_CAP:?}); listening on {:?}",
                    self.listen_addresses()
                ))
            })
    }

    /// Whether AutoNAT probes IPv6 rather than IPv4: its servers and the
    /// addresses it confirms are of the family of `listenMultiaddr`, which
    /// PeerInfo announces.
    pub fn autonat_probes_ipv6(&self) -> bool {
        self.listen_v6
    }

    /// Follow changes to [`observed_addresses`](Self::observed_addresses).
    pub fn watch_external_addresses(
        &self,
    ) -> tokio::sync::watch::Receiver<crate::external_addr::ConfirmedExternalAddrs> {
        self.external_addrs.clone()
    }

    /// Construct a stub `P2PHandle` for tests that exercise callers of
    /// `publish` without booting a real libp2p swarm. The handle's
    /// command-receiver task simply acks every publish with a fixed
    /// outcome (`Ok` if `fail_on_publish` is `false`, `Err` otherwise).
    /// The peer ID is a random placeholder — sufficient for code
    /// that only uses publish/peer_count.
    #[doc(hidden)]
    pub fn for_test(fail_on_publish: bool) -> Self {
        Self::for_test_at(
            fail_on_publish,
            tokio::sync::watch::channel(Default::default()).1,
        )
    }

    /// [`for_test`](Self::for_test) with the confirmed external addresses
    /// the test sends.
    #[doc(hidden)]
    pub fn for_test_at(
        fail_on_publish: bool,
        external_addrs: tokio::sync::watch::Receiver<crate::external_addr::ConfirmedExternalAddrs>,
    ) -> Self {
        let peer_id = PeerId::random();
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<P2PCommand>(16);
        tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                if let P2PCommand::Publish { ack, .. } = cmd {
                    if let Some(ack) = ack {
                        let _ = ack.send(if fail_on_publish {
                            Err("test stub: simulated publish failure".to_string())
                        } else {
                            Ok(())
                        });
                    }
                }
                // other commands are silently consumed
            }
        });
        Self {
            peer_id,
            cmd_tx,
            external_addrs,
            listen_addrs: tokio::sync::watch::channel(Vec::new()).1,
            listen_v6: false,
            peer_count: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            metrics_registry: std::sync::Arc::new(std::sync::Mutex::new(
                prometheus_client::registry::Registry::default(),
            )),
            direct_stats: Default::default(),
            direct_answers: Default::default(),
            gossip_traffic: Default::default(),
            gossip_stream_buffers: Default::default(),
            global_frame_gate: Default::default(),
        }
    }
}

enum P2PCommand {
    Subscribe(Vec<u8>),
    SubscribeConfirmed {
        bitmask: Vec<u8>,
        ack: oneshot::Sender<()>,
    },
    SubscribedPeerCount {
        bitmask: Vec<u8>,
        ack: oneshot::Sender<usize>,
    },
    MeshPeerCount {
        bitmask: Vec<u8>,
        ack: oneshot::Sender<usize>,
    },
    SetCommitteePeers {
        peers: std::collections::HashSet<PeerId>,
        ack: oneshot::Sender<usize>,
    },
    Unsubscribe(Vec<u8>),
    /// Install a per-(source, target) gossip forward filter. Used by the
    /// devnet test proxy to impose bipartite network partitions.
    SetForwardFilter(Box<dyn Fn(&PeerId, &PeerId) -> bool + Send + Sync>),
    /// Register a blossomsub-level per-bitmask validator. It runs on the
    /// receive path BEFORE the mesh forwards or the app is notified, so a
    /// `Reject`/`Ignore` stops re-gossip at the source (used to drop stale
    /// PeerInfo/KeyRegistry before the composite broker re-broadcasts them).
    RegisterValidator {
        bitmask: Vec<u8>,
        validator: GossipValidator,
    },
    /// Register a validator that also sees the message's signed author
    /// (`None` for an unsigned message); see `RegisterValidator`.
    RegisterAuthoredValidator {
        bitmask: Vec<u8>,
        validator:
            Box<dyn Fn(&PeerId, Option<&PeerId>, &[u8]) -> crate::ValidationResult + Send + Sync>,
    },
    /// Register the validator of every bitmask without one of its own; it
    /// gets the forwarding peer, the signed publisher, its sequence number,
    /// the bitmask and the data.
    RegisterFallbackValidator {
        validator: FallbackGossipValidator,
    },
    Publish {
        bitmask: Vec<u8>,
        data: Vec<u8>,
        /// Optional oneshot used by `P2PHandle::publish` so callers can
        /// observe true publish failures (channel closed, behaviour
        /// rejected the message, etc.). Empty-mesh / no-peers scenarios
        /// remain `Ok` — the swarm event loop just buffers nothing.
        ack: Option<oneshot::Sender<std::result::Result<(), String>>>,
    },
    BlacklistPeer(PeerId),
    /// Deliver `data` on `bitmask` to one connected peer ([`crate::direct`]).
    SendDirect {
        peer: PeerId,
        bitmask: Vec<u8>,
        data: Vec<u8>,
        /// Skip a peer that answers only "queued".
        needs_taken: bool,
        ack: oneshot::Sender<crate::direct::DirectOutcome>,
    },
    /// Accept direct messages on `bitmask`.
    AllowDirect(Vec<u8>),
    /// Stop accepting direct messages on `bitmask`.
    RevokeDirect(Vec<u8>),
    /// Read a peer's current score (computed + application override).
    GetPeerScore {
        peer: PeerId,
        ack: oneshot::Sender<f64>,
    },
    /// Replace a peer's application score override.
    SetPeerScore {
        peer: PeerId,
        score: f64,
    },
    /// Add `delta` to a peer's application score override.
    AddPeerScore {
        peer: PeerId,
        delta: f64,
    },
    /// Disconnect + redial a peer.
    Reconnect {
        peer: PeerId,
        ack: oneshot::Sender<std::result::Result<(), String>>,
    },
    /// Re-trigger Kademlia bootstrap.
    Bootstrap {
        ack: oneshot::Sender<std::result::Result<(), String>>,
    },
    /// Re-trigger Kademlia peer discovery via random walk.
    DiscoverPeers {
        ack: oneshot::Sender<std::result::Result<(), String>>,
    },
    Shutdown,
}

/// A mesh-level gossip validator: it gets the forwarding peer and the data.
pub type GossipValidator = Box<dyn Fn(&PeerId, &[u8]) -> crate::ValidationResult + Send + Sync>;

/// The validator of every bitmask without one of its own: it gets the
/// forwarding peer, the message's signed publisher, its sequence number, the
/// bitmask and the data.
pub type FallbackGossipValidator = Box<
    dyn Fn(&PeerId, Option<&PeerId>, Option<u64>, &[u8], &[u8]) -> crate::ValidationResult
        + Send
        + Sync,
>;

type KademliaBehaviour = libp2p::kad::Behaviour<libp2p::kad::store::MemoryStore>;

#[derive(NetworkBehaviour)]
struct NodeBehaviour {
    /// Connection-count cap. With no cap, observed deployments
    /// accumulated 4k+ peers on a 4 GB box — each connection brings
    /// QUIC/TCP buffers (~256-512 KB) plus libp2p multiplexer and
    /// BlossomSub mesh state. 4596 peers × ~700 KB ≈ 3.2 GB of
    /// swarm-only overhead, with continued growth as additional
    /// peers connect. Cap mirrors libp2p sample defaults.
    connection_limits: libp2p::connection_limits::Behaviour,
    kademlia: KademliaBehaviour,
    ping: libp2p::ping::Behaviour,
    identify: libp2p::identify::Behaviour,
    blossomsub: BlossomSubBehaviour,
    autonat: libp2p::autonat::Behaviour,
    /// Point-to-point delivery to a connected peer; see [`crate::direct`].
    direct: libp2p::request_response::Behaviour<crate::direct::DirectCodec>,
}

/// The mesh verdict on a GLOBAL_ALERT: `Accept` for an alert of exactly the
/// canonical layout ([`crate::peer_info::global_alert_well_formed`] with no
/// trailing bytes). One that is not well formed is dropped without penalty
/// until strict validation, rejected after. Trailing bytes are dropped without
/// penalty in any case: releases before this check forward such copies (the
/// signature does not cover them, so they replay a genuine alert under a new
/// message id), and penalising those relays would cut them off the mesh.
pub(crate) fn global_alert_verdict(data: &[u8], strict: bool) -> crate::ValidationResult {
    if !crate::peer_info::global_alert_well_formed(data) {
        return if strict {
            crate::ValidationResult::Reject
        } else {
            crate::ValidationResult::Ignore
        };
    }
    let msg_len = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    if data.len() == 8 + msg_len + 4 + 114 {
        crate::ValidationResult::Accept
    } else {
        crate::ValidationResult::Ignore
    }
}

static STRICT_SHARD_GOSSIP: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Switch strict shard gossip (the node sets it from its GLOBAL head and
/// `quil_types::consensus::strict_shard_gossip_active`). Returns the previous
/// setting.
pub fn set_strict_shard_gossip(active: bool) -> bool {
    STRICT_SHARD_GOSSIP.swap(active, std::sync::atomic::Ordering::Relaxed)
}

/// Whether strict shard gossip is on.
pub fn strict_shard_gossip() -> bool {
    STRICT_SHARD_GOSSIP.load(std::sync::atomic::Ordering::Relaxed)
}

/// Compute the BlossomSub message ID: `[0x01, SHA256(data)...]` —
/// 33 bytes, leading byte 0x01. Other implementations that emit the
/// 32-byte digest alone would compute non-matching dedup IDs for the
/// same payload, corrupting IHAVE/IWANT gossip.
pub fn message_id(data: &[u8]) -> Vec<u8> {
    let mut id = Vec::with_capacity(33);
    id.push(0x01);
    id.extend_from_slice(&Sha256::digest(data));
    id
}

/// Whether `bitmask` is a shard's CW topic (`0x01 ‖ appFilter`, 32 bytes).
fn is_shard_cw_bitmask(bitmask: &[u8]) -> bool {
    bitmask.len() == 33 && bitmask[0] == 0x01
}

/// The gossip id of `data` published by `source` (its author's peer ID bytes)
/// on `bitmask`. Under strict shard gossip ([`strict_shard_gossip`]) a
/// shard CW topic's id is `[0x01, SHA256(source ‖ data)...]`: a CW vote names
/// its signer only in the channel's committee, while the receive loop
/// attributes it to its gossip author, so with the content id alone a copy
/// another peer re-published first was delivered and the author's own copy
/// dropped as its duplicate. Every other topic keeps the content id
/// ([`message_id`]): their payloads authenticate themselves. Before the
/// strict epoch every topic keeps it, because releases before this rule
/// compute it: a promise to deliver a message under one id and a delivery
/// under the other counts as broken, and broken promises lower a peer's score.
pub fn gossip_message_id(bitmask: &[u8], source: &[u8], data: &[u8], strict: bool) -> Vec<u8> {
    if !(strict && is_shard_cw_bitmask(bitmask)) {
        return message_id(data);
    }
    let mut hasher = Sha256::new();
    hasher.update(source);
    hasher.update(data);
    let mut id = Vec::with_capacity(33);
    id.push(0x01);
    id.extend_from_slice(&hasher.finalize());
    id
}

/// The id releases before strict shard gossip compute for `data` on `bitmask`, where it
/// differs from [`gossip_message_id`]: under strict shard gossip, the content id of a shard CW
/// topic's message. `None` elsewhere. A peer that answers a request for this id runs such a
/// release.
pub fn pre_strict_gossip_message_id(bitmask: &[u8], data: &[u8], strict: bool) -> Option<Vec<u8>> {
    (strict && is_shard_cw_bitmask(bitmask)).then(|| message_id(data))
}

/// The IP the swarm binds for the configured listen address: an IPv6 address
/// as written, `::` for a `/dns6` name; any other address `0.0.0.0`, whatever
/// IP it names.
fn bind_ip(listen: &Multiaddr) -> Protocol<'static> {
    match listen.iter().next() {
        Some(Protocol::Ip6(ip)) => Protocol::Ip6(ip),
        Some(Protocol::Dns6(_)) => Protocol::Ip6(std::net::Ipv6Addr::UNSPECIFIED),
        _ => Protocol::Ip4(std::net::Ipv4Addr::UNSPECIFIED),
    }
}

fn quic_listener(ip: &Protocol<'static>, port: u16) -> Multiaddr {
    Multiaddr::empty()
        .with(ip.clone())
        .with(Protocol::Udp(port))
        .with(Protocol::QuicV1)
}

fn tcp_listener(ip: &Protocol<'static>, port: u16) -> Multiaddr {
    Multiaddr::empty()
        .with(ip.clone())
        .with(Protocol::Tcp(port))
}

/// The listener of a `p2p.additionalListenMultiaddrs` entry, bound as written,
/// or why it cannot be one. It serves the address family `listenMultiaddr` does
/// not name; the swarm's IPv6 sockets take IPv6 only, whatever
/// `net.ipv6.bindv6only` says.
fn additional_listener(raw: &str, listen_v6: bool) -> Result<Multiaddr, &'static str> {
    let addr: Multiaddr = raw.parse().map_err(|_| "not a multiaddr")?;
    let ip = match addr.iter().next() {
        Some(Protocol::Ip4(ip)) if listen_v6 => Protocol::Ip4(ip),
        Some(Protocol::Ip6(ip)) if !listen_v6 => Protocol::Ip6(ip),
        Some(Protocol::Ip4(_) | Protocol::Ip6(_)) => return Err("same address family"),
        _ => return Err("names no IP address"),
    };
    match crate::external_addr::transport_and_port(&addr) {
        Some((crate::external_addr::ExternalTransport::Quic, port)) => Ok(quic_listener(&ip, port)),
        Some((crate::external_addr::ExternalTransport::Tcp, port)) => Ok(tcp_listener(&ip, port)),
        None => Err("names no TCP or QUIC transport"),
    }
}

/// Add a listener's new address; whether the list changed.
fn add_listen_addr(addrs: &mut Vec<String>, address: &Multiaddr) -> bool {
    let address = address.to_string();
    if addrs.contains(&address) {
        return false;
    }
    addrs.push(address);
    true
}

/// Remove addresses a listener no longer has; whether the list changed.
fn remove_listen_addrs(addrs: &mut Vec<String>, gone: &[Multiaddr]) -> bool {
    let before = addrs.len();
    addrs.retain(|addr| !gone.iter().any(|g| g.to_string() == *addr));
    addrs.len() != before
}

/// Drop the addresses no dial-back confirmed for too long, publish the
/// confirmed addresses with AutoNAT's current view when either changed, and
/// log the tracker's pending-move and hold lines. Runs after every AutoNAT
/// event, so an address goes at the first probe past its window.
fn publish_external(
    tx: &tokio::sync::watch::Sender<ConfirmedExternalAddrs>,
    tracker: &mut ExternalAddrTracker,
    health: &AutonatHealth,
    nat: &libp2p::autonat::NatStatus,
) {
    let now = std::time::Instant::now();
    tracker.expire_unconfirmed(now);
    for notice in tracker.pending_notices(now) {
        crate::external_addr::log_pending(&notice);
    }
    for notice in tracker.hold_notices() {
        crate::external_addr::log_hold(
            &notice,
            crate::autonat_health::status_str(nat),
            &health.run_failures(),
        );
    }
    let next = ConfirmedExternalAddrs {
        autonat: health.summary(nat),
        ..tracker.snapshot()
    };
    tx.send_if_modified(|current| {
        if *current == next {
            return false;
        }
        *current = next;
        true
    });
}

/// Make the swarm's external addresses the tracker's accepted ones. The
/// swarm announces them through identify, peers add them to Kademlia, and
/// Kademlia serves while one exists, so one server's answer must not add
/// one (the vendored AutoNAT no longer does); an address servers on two IPs
/// confirmed goes in, and one the tracker moved off or dropped goes out.
/// Runs after every tracker update.
fn sync_swarm_external(swarm: &mut libp2p::Swarm<NodeBehaviour>, tracker: &ExternalAddrTracker) {
    let (remove, add) = tracker.swarm_changes(swarm.external_addresses());
    if remove.is_empty() && add.is_empty() {
        return;
    }
    for addr in &remove {
        swarm.remove_external_address(addr);
    }
    for addr in &add {
        swarm.add_external_address(addr.clone());
    }
    info!(
        added = ?add.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
        removed = ?remove.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
        "external addresses announced to peers changed: AutoNAT servers on two IPs confirmed \
         the added ones; the removed ones were moved off or went unconfirmed"
    );
}

/// AutoNAT's server and request state for an operator line.
fn probe_context(
    autonat: &libp2p::autonat::Behaviour,
    servers: &crate::autonat_servers::ProbeServers,
) -> ProbeContext {
    ProbeContext {
        eligible_servers: autonat.eligible_servers(),
        servers: servers.count(),
        addresses_sent: autonat.last_probe_addresses().len(),
        confidence: autonat.confidence(),
    }
}

/// Returns `true` if every IP component of the multiaddr is publicly routable
/// (not loopback, link-local, private, shared or reserved) and it names no host
/// by DNS. Identify shares all listen addresses including localhost/private —
/// we must drop those before adding them to Kademlia/dial, otherwise we
/// generate thousands of useless dials against our own machine and rate-limit
/// ourselves out of the network. The addresses are the peer's to choose: every
/// IP component is checked, as the transport dials the last one (a public one
/// in front would hide a loopback one behind it), and a DNS name can resolve to
/// any address, so it is refused (configured bootstrap and direct peers are
/// dialled without this filter).
pub(crate) fn is_routable(addr: &Multiaddr) -> bool {
    let mut has_ip = false;
    for proto in addr.iter() {
        let routable = match proto {
            Protocol::Ip4(ip) => ipv4_routable(ip),
            Protocol::Ip6(ip) => ipv6_routable(ip),
            Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) | Protocol::Dnsaddr(_) => {
                false
            }
            _ => continue,
        };
        if !routable {
            return false;
        }
        has_ip = true;
    }
    has_ip
}

/// Whether a peer may be dialed at `ip`, an address it names for itself, on
/// `network`: on mainnet (0) only a globally routable one, as the mesh keeps
/// for advertised addresses; another network, where devnets and tests run on
/// loopback and private ranges, keeps any unicast address.
pub fn is_dialable_peer_ip(ip: std::net::IpAddr, network: u8) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) if network == 0 => ipv4_routable(v4),
        IpAddr::V6(v6) if network == 0 => ipv6_routable(v6),
        IpAddr::V4(v4) => !(v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()),
        IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_multicast()),
    }
}

/// The socket address a peer may be dialed at for a stream multiaddr it
/// names for itself on `network`: `/ip4/A/tcp/P` or `/ip6/A/tcp/P`, with
/// at most a trailing `/p2p/ID`, at an address [`is_dialable_peer_ip`]
/// keeps. A DNS name is refused: it resolves at dial time, past this rule,
/// so a peer could name one resolving to the dialing node's own host or
/// network. So is a stacked address, whose first host is not the one a
/// relay behind it would reach.
pub fn peer_stream_socket_addr(ma: &str, network: u8) -> Option<std::net::SocketAddr> {
    let mut parts = ma.strip_prefix('/')?.split('/');
    let (family, host, transport, port) =
        (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let rest: Vec<&str> = parts.filter(|part| !part.is_empty()).collect();
    if transport != "tcp" || !matches!(rest.as_slice(), [] | ["p2p", _]) {
        return None;
    }
    let ip: std::net::IpAddr = match family {
        "ip4" => std::net::IpAddr::V4(host.parse().ok()?),
        "ip6" => std::net::IpAddr::V6(host.parse().ok()?),
        _ => return None,
    };
    let port: u16 = port.parse().ok()?;
    is_dialable_peer_ip(ip, network).then(|| std::net::SocketAddr::new(ip, port))
}

/// Whether `ip` is a globally routable IPv4 address.
pub(crate) fn ipv4_routable(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_loopback()
        || ip.is_link_local()
        || ip.is_private()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        // "This network", 0.0.0.0/8.
        || a == 0
        // Shared address space (carrier-grade NAT), 100.64.0.0/10.
        || (a == 100 && (b & 0xc0) == 64)
        // IETF protocol assignments, 192.0.0.0/24.
        || (a == 192 && b == 0 && c == 0)
        // Benchmarking, 198.18.0.0/15.
        || (a == 198 && (b & 0xfe) == 18)
        // 6to4 relay anycast, 192.88.99.0/24 (deprecated).
        || (a == 192 && b == 88 && c == 99)
        // Reserved, 240.0.0.0/4.
        || a >= 240)
}

/// Whether `ip` is a globally routable IPv6 address: global unicast
/// (2000::/3) outside its special-purpose ranges. An IPv4-mapped or 6to4
/// address is judged as the IPv4 address it embeds; one that reaches an
/// embedded IPv4 address through a translator or tunnel the node cannot see
/// (IPv4-compatible, IPv4-translated, NAT64, Teredo) is not routable, nor is
/// any other address outside 2000::/3 (loopback, unspecified, discard,
/// unique-local, link-local, site-local, multicast, SRv6).
pub(crate) fn ipv6_routable(ip: std::net::Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return ipv4_routable(v4);
    }
    let s = ip.segments();
    if (s[0] & 0xe000) != 0x2000 {
        return false;
    }
    // 6to4, 2002::/16.
    if s[0] == 0x2002 {
        let [a, b] = s[1].to_be_bytes();
        let [c, d] = s[2].to_be_bytes();
        return ipv4_routable(std::net::Ipv4Addr::new(a, b, c, d));
    }
    !(
        // Teredo, 2001::/32.
        (s[0] == 0x2001 && s[1] == 0)
        // Benchmarking, 2001:2::/48.
        || (s[0] == 0x2001 && s[1] == 2 && s[2] == 0)
        // ORCHID, 2001:10::/28, and ORCHIDv2, 2001:20::/28.
        || (s[0] == 0x2001 && matches!(s[1] & 0xfff0, 0x10 | 0x20))
        // Documentation, 2001:db8::/32 and 3fff::/20.
        || (s[0] == 0x2001 && s[1] == 0xdb8)
        || (s[0] == 0x3fff && (s[1] & 0xf000) == 0)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `p2p.extraBootstrapPeers` adds each new dialable entry to the
    /// network's list and counts only those; an entry of any peer list
    /// without a peer id, or not an address, is named with its key.
    #[test]
    fn extra_bootstrap_peers_add_only_dialable_entries() {
        let own = format!("/ip4/192.0.2.1/udp/8336/quic-v1/p2p/{}", PeerId::random());
        let extra = format!("/ip6/2001:db8::1/udp/8336/quic-v1/p2p/{}", PeerId::random());
        let config = P2PConfig {
            network: 99,
            bootstrap_peers: vec![own.clone(), "/ip4/192.0.2.9/udp/8336/quic-v1".into()],
            extra_bootstrap_peers: vec![
                format!(" {extra} "),
                extra.clone(),
                own.clone(),
                "/ip6/2001:db8::2/udp/8336/quic-v1".into(),
                "not an address".into(),
                String::new(),
            ],
            direct_peers: vec!["/dns/archive/udp/8336/quic-v1".into()],
            ..P2PConfig::default()
        };
        let node = P2PNode::new_with_options(&config, true, None).unwrap();
        let dialed: Vec<String> = node
            .bootstrap_peers
            .iter()
            .map(|(_, addr)| addr.to_string())
            .collect();
        assert_eq!(
            dialed,
            [own, extra],
            "extra peers not added to the dial list"
        );
        assert_eq!(
            node.peer_list_notes(),
            &PeerListNotes {
                added_bootstrap_peers: 1,
                rejected: vec![
                    (
                        "p2p.bootstrapPeers",
                        "/ip4/192.0.2.9/udp/8336/quic-v1".into()
                    ),
                    (
                        "p2p.extraBootstrapPeers",
                        "/ip6/2001:db8::2/udp/8336/quic-v1".into()
                    ),
                    ("p2p.extraBootstrapPeers", "not an address".into()),
                    ("p2p.directPeers", "/dns/archive/udp/8336/quic-v1".into()),
                ],
            },
            "an entry no node dials counted or not named"
        );
    }

    /// `p2p.extraBootstrapPeers` counts peers, not entries: one extra peer
    /// at both families adds one peer, another address of a listed peer
    /// none, though both entries are dialed.
    #[test]
    fn extra_bootstrap_peers_are_counted_in_peers() {
        let own = PeerId::random();
        let extra = PeerId::random();
        let entry = |addr: &str, peer: PeerId| format!("{addr}/udp/8336/quic-v1/p2p/{peer}");
        let config = P2PConfig {
            network: 99,
            bootstrap_peers: vec![entry("/ip4/192.0.2.1", own)],
            extra_bootstrap_peers: vec![
                entry("/ip4/192.0.2.2", extra),
                entry("/ip6/2001:db8::2", extra),
                entry("/ip6/2001:db8::1", own),
            ],
            ..P2PConfig::default()
        };
        let node = P2PNode::new_with_options(&config, true, None).unwrap();
        assert_eq!(node.bootstrap_peers.len(), 4, "premise: every entry kept");
        assert_eq!(
            node.peer_list_notes().added_bootstrap_peers,
            1,
            "extra bootstrap entries counted as peers"
        );
    }

    /// One [`two_stage_dial`] run by [`first_stage`].
    struct FirstStage {
        peer: PeerId,
        result: Result<(), libp2p::swarm::DialError>,
        /// Each dial's connection and `Debug` text, the only view of its
        /// addresses.
        dials: Vec<(libp2p::swarm::ConnectionId, String)>,
        fallback: FallbackDials,
    }

    /// Runs [`two_stage_dial`] of a peer at one listened and one other
    /// address, its first dial returning `first`.
    fn first_stage(first: fn() -> Result<(), libp2p::swarm::DialError>) -> FirstStage {
        let peer = PeerId::random();
        let listened = vec!["/ip4/192.0.2.1/udp/8336/quic-v1".parse().unwrap()];
        let other = vec!["/ip6/2001:db8::1/udp/8336/quic-v1".parse().unwrap()];
        let mut fallback = FallbackDials::new();
        let mut dials = Vec::new();
        let result = two_stage_dial(
            |opts| {
                dials.push((opts.connection_id(), format!("{opts:?}")));
                if dials.len() == 1 {
                    first()
                } else {
                    Ok(())
                }
            },
            &mut fallback,
            peer,
            listened,
            other,
        );
        FirstStage {
            peer,
            result,
            dials,
            fallback,
        }
    }

    /// A first stage that started keeps the other addresses by its
    /// connection; one refused because the peer is being dialed keeps
    /// nothing, as no event of that connection would end the entry, and
    /// dials nothing more.
    #[test]
    fn a_first_stage_refused_as_dialing_keeps_no_fallback() {
        let FirstStage {
            peer,
            result,
            dials,
            fallback,
        } = first_stage(|| Ok(()));
        assert!(result.is_ok());
        assert_eq!(dials.len(), 1, "premise: one dial");
        let (connection, _) = fallback
            .iter()
            .next()
            .expect("a started dial kept no fallback");
        assert_eq!((*connection, fallback[connection].0), (dials[0].0, peer));

        let FirstStage {
            result,
            dials,
            fallback,
            ..
        } = first_stage(|| {
            Err(libp2p::swarm::DialError::DialPeerConditionFalse(
                libp2p::swarm::dial_opts::PeerCondition::DisconnectedAndNotDialing,
            ))
        });
        assert!(result.is_ok(), "a dial refused as dialing is a failure");
        assert_eq!(dials.len(), 1, "a dial refused as dialing dialed again");
        assert!(
            fallback.is_empty(),
            "a dial refused as dialing kept a fallback no event ends"
        );
    }

    /// A first stage refused before any address was tried dials the other
    /// addresses at once and keeps nothing.
    #[test]
    fn a_first_stage_refused_outright_dials_the_others_at_once() {
        let FirstStage {
            result,
            dials,
            fallback,
            ..
        } = first_stage(|| {
            Err(libp2p::swarm::DialError::Denied {
                cause: libp2p::swarm::ConnectionDenied::new("pending dial limit"),
            })
        });
        assert!(result.is_ok());
        assert_eq!(
            dials.len(),
            2,
            "a refused first stage did not dial the other addresses at once"
        );
        assert!(dials[0].1.contains("/ip4/192.0.2.1/") && !dials[0].1.contains("2001:db8"));
        assert!(dials[1].1.contains("/ip6/2001:db8::1/") && !dials[1].1.contains("192.0.2.1"));
        assert!(fallback.is_empty(), "a refused first stage kept a fallback");
    }

    /// A failed first stage's entry is taken once; a peer connected
    /// meanwhile is not dialed again.
    #[test]
    fn a_peer_connected_meanwhile_gets_no_second_stage() {
        let peer = PeerId::random();
        let other: Vec<Multiaddr> = vec!["/ip6/2001:db8::1/udp/8336/quic-v1".parse().unwrap()];
        let connection = libp2p::swarm::ConnectionId::new_unchecked(7);
        let mut fallback = FallbackDials::from([(connection, (peer, other.clone()))]);
        assert_eq!(
            fallback_to_dial(&mut fallback, connection, |_| true),
            None,
            "a peer connected meanwhile dialed again"
        );
        assert!(fallback.is_empty(), "a taken entry kept");
        fallback.insert(connection, (peer, other.clone()));
        assert_eq!(
            fallback_to_dial(&mut fallback, connection, |_| false),
            Some((peer, other))
        );
        assert_eq!(fallback_to_dial(&mut fallback, connection, |_| false), None);
    }

    /// An archive listed at its IPv4 and its IPv6 address, in the bootstrap
    /// and the direct list, is one peer with both addresses, each once;
    /// peers keep the order they are first listed in.
    #[test]
    fn configured_entries_of_one_peer_are_one_peer() {
        let archive = PeerId::random();
        let other = PeerId::random();
        let at = |addr: &str, peer: PeerId| -> Multiaddr {
            format!("{addr}/p2p/{peer}").parse().unwrap()
        };
        let v4 = at("/ip4/192.0.2.10/udp/8336/quic-v1", archive);
        let v6 = at("/ip6/2001:db8:5::1/udp/8336/quic-v1", archive);
        let o = at("/ip4/192.0.2.11/udp/8336/quic-v1", other);
        let bootstrap = [
            (archive, v4.clone()),
            (other, o.clone()),
            (archive, v6.clone()),
        ];
        let direct = [(archive, v6.clone()), (archive, v4.clone())];
        assert_eq!(
            group_by_peer(bootstrap.iter().chain(&direct)),
            vec![(archive, vec![v4, v6]), (other, vec![o])]
        );
    }

    /// A configured peer's dial tries its addresses in the listened family
    /// first, with DNS names of no fixed family, and the others after,
    /// whatever order they are listed in; Kademlia and AutoNAT get only the
    /// listened family's when the peer has any there, else all.
    #[test]
    fn configured_peers_are_tried_over_the_listened_family_first() {
        let archive = PeerId::random();
        let v4_only = PeerId::random();
        let v6_only = PeerId::random();
        let named = PeerId::random();
        let at = |addr: &str, peer: PeerId| -> Multiaddr {
            format!("{addr}/p2p/{peer}").parse().unwrap()
        };
        let v4 = at("/ip4/192.0.2.10/udp/8336/quic-v1", archive);
        let v6 = at("/ip6/2001:db8:5::1/udp/8336/quic-v1", archive);
        let o4 = at("/ip4/192.0.2.11/udp/8336/quic-v1", v4_only);
        let o6 = at("/ip6/2001:db8:6::1/udp/8336/quic-v1", v6_only);
        let dns = at("/dns/archive.example/udp/8336/quic-v1", named);
        let d4 = at("/dns4/archive.example/udp/8336/quic-v1", named);
        let n6 = at("/ip6/2001:db8:7::1/udp/8336/quic-v1", named);
        for listen_v6 in [false, true] {
            let (own, other) = if listen_v6 { (&v6, &v4) } else { (&v4, &v6) };
            for order in [[v4.clone(), v6.clone()], [v6.clone(), v4.clone()]] {
                let case = format!("listen v6 {listen_v6}, archive listed {order:?}");
                eprintln!("REACH v6-bootstrap checked: {case}");
                assert_eq!(
                    split_by_family(&order, listen_v6),
                    (vec![own.clone()], vec![other.clone()]),
                    "{case}"
                );
                let entries = [
                    (archive, order[0].clone()),
                    (v4_only, o4.clone()),
                    (archive, order[1].clone()),
                    (v6_only, o6.clone()),
                    (named, dns.clone()),
                    (named, d4.clone()),
                    (named, n6.clone()),
                ];
                let peers = configured_peers_in_family(&entries, listen_v6);
                assert_eq!(
                    peers[0],
                    (archive, vec![own.clone()]),
                    "an archive listed at both families is pinned at the family this node does \
                     not listen on: {other} ({case})"
                );
                assert_eq!(peers[1], (v4_only, vec![o4.clone()]), "{case}");
                assert_eq!(peers[2], (v6_only, vec![o6.clone()]), "{case}");
                let named_addrs = if listen_v6 {
                    vec![dns.clone(), n6.clone()]
                } else {
                    vec![dns.clone(), d4.clone()]
                };
                assert_eq!(peers[3], (named, named_addrs), "{case}");
            }
        }
    }

    fn routable(addr: &str) -> bool {
        is_routable(&addr.parse().unwrap())
    }

    /// Public addresses of every transport the node dials are routable.
    #[test]
    fn public_addresses_are_routable() {
        assert!(routable("/ip4/8.8.8.8/tcp/8336"));
        assert!(routable("/ip4/8.8.8.8/udp/8336/quic-v1"));
        assert!(routable(&format!(
            "/ip4/8.8.8.8/tcp/8336/p2p/{}",
            PeerId::random()
        )));
        assert!(routable("/ip6/2606:4700::1111/tcp/8336"));
        assert!(routable("/ip4/100.128.0.1/tcp/8336"));
        // 6to4 embedding a public IPv4 address.
        assert!(routable("/ip6/2002:808:808::1/tcp/8336"));
        // Global unicast next to the special ranges refused below.
        assert!(routable("/ip6/2001:4860::8888/tcp/8336"));
        assert!(routable("/ip6/2001:db9::1/tcp/8336"));
        assert!(routable("/ip6/2a00:1450::1/tcp/8336"));
        assert!(routable("/ip6/2400:cb00::1/tcp/8336"));
        assert!(routable("/ip4/192.88.98.1/tcp/8336"));
    }

    /// Only an alert of exactly the canonical layout is forwarded; trailing
    /// bytes are dropped without penalty, also under strict validation.
    #[test]
    fn global_alerts_with_trailing_bytes_are_ignored() {
        use crate::ValidationResult::{Accept, Ignore, Reject};
        let message = b"maintenance at 12:00 UTC";
        let mut alert = 0x0911u32.to_be_bytes().to_vec();
        alert.extend_from_slice(&(message.len() as u32).to_be_bytes());
        alert.extend_from_slice(message);
        alert.extend_from_slice(&114u32.to_be_bytes());
        alert.extend_from_slice(&[7; 114]);
        assert_eq!(global_alert_verdict(&alert, false), Accept);
        assert_eq!(global_alert_verdict(&alert, true), Accept);
        let mut trailing = alert.clone();
        trailing.push(0);
        assert_eq!(global_alert_verdict(&trailing, false), Ignore);
        assert_eq!(global_alert_verdict(&trailing, true), Ignore);
        let truncated = &alert[..alert.len() - 1];
        assert_eq!(global_alert_verdict(truncated, false), Ignore);
        assert_eq!(global_alert_verdict(truncated, true), Reject);
    }

    /// Local, shared, reserved and mapped-local addresses are not, nor is
    /// an IPv6 address outside global unicast (2000::/3), one embedding an
    /// IPv4 address the network cannot judge or that is not routable
    /// (IPv4-compatible, IPv4-translated, NAT64 even with a public IPv4
    /// address, Teredo, 6to4 with a private one) or one of the special
    /// ranges inside 2000::/3.
    #[test]
    fn local_shared_and_reserved_addresses_are_not_routable() {
        let mut unroutable = vec![
            // 6to4 relay anycast, 192.88.99.0/24.
            "/ip4/192.88.99.1/tcp/8336",
            // IPv4-compatible, ::/96.
            "/ip6/::127.0.0.1/tcp/8336",
            "/ip6/::a00:1/tcp/8336",
            "/ip6/::808:808/tcp/8336",
            // IPv4-translated, ::ffff:0:0:0/96.
            "/ip6/::ffff:0:a00:1/tcp/8336",
            // NAT64, 64:ff9b::/96 and 64:ff9b:1::/48.
            "/ip6/64:ff9b::a00:1/tcp/8336",
            "/ip6/64:ff9b::808:808/tcp/8336",
            "/ip6/64:ff9b:1::1/tcp/8336",
            // Discard-only, 100::/64.
            "/ip6/100::1/tcp/8336",
            // 6to4 embedding a private IPv4 address.
            "/ip6/2002:a00:1::1/tcp/8336",
            "/ip6/2002:7f00:1::1/tcp/8336",
            // Teredo, 2001::/32.
            "/ip6/2001::1/tcp/8336",
            // Benchmarking, 2001:2::/48.
            "/ip6/2001:2::1/tcp/8336",
            // ORCHID, 2001:10::/28, and ORCHIDv2, 2001:20::/28.
            "/ip6/2001:10::1/tcp/8336",
            "/ip6/2001:2f::1/tcp/8336",
            // Documentation, 2001:db8::/32 and 3fff::/20.
            "/ip6/2001:db8::1/tcp/8336",
            "/ip6/3fff::1/tcp/8336",
            // Site-local, fec0::/10, and SRv6 SIDs, 5f00::/16.
            "/ip6/fec0::1/tcp/8336",
            "/ip6/5f00::1/tcp/8336",
            // Outside 2000::/3.
            "/ip6/4000::1/tcp/8336",
            "/ip6/1fff::1/tcp/8336",
        ];
        unroutable.retain(|addr| routable(addr));
        assert!(
            unroutable.is_empty(),
            "non-global addresses counted as routable: {unroutable:?}"
        );
        for addr in [
            "/ip4/127.0.0.1/tcp/8337",
            "/ip4/10.0.0.1/tcp/8336",
            "/ip4/100.64.0.1/tcp/8336",
            "/ip4/100.127.255.254/tcp/8336",
            "/ip4/192.0.0.8/tcp/8336",
            "/ip4/198.18.0.1/tcp/8336",
            "/ip4/240.0.0.1/tcp/8336",
            "/ip4/0.1.2.3/tcp/8336",
            "/ip6/::1/tcp/8336",
            "/ip6/::ffff:127.0.0.1/tcp/8337",
            "/ip6/fd00::1/tcp/8336",
            "/tcp/8336",
        ] {
            assert!(!routable(addr), "{addr} counted as routable");
        }
    }
}

/// The text of a refused publish. A refusal because every recipient's send
/// queue is full (`AllQueuesFull`) has two causes this separates: a swarm loop
/// too busy to drain its queues (its command queue deep, its answer slow) and
/// peers that read slowly while the loop is prompt (a shallow command queue,
/// a fast answer).
fn publish_failure(reason: &str, queued: usize, capacity: usize, answered_in: Duration) -> String {
    format!(
        "blossomsub publish failed: {reason} (swarm command queue {queued}/{capacity} \
         when sent, swarm answered after {} ms)",
        answered_in.as_millis()
    )
}

#[cfg(test)]
mod publish_failure_tests {
    use super::publish_failure;
    use std::time::Duration;

    /// A refused publish names the swarm's command queue depth and how long
    /// the swarm took to answer, and keeps the reason the retry check reads.
    #[test]
    fn a_refused_publish_names_the_swarm_queue_and_answer_time() {
        let text = publish_failure("AllQueuesFull(5)", 37, 256, Duration::from_millis(1840));
        assert_eq!(
            text,
            "blossomsub publish failed: AllQueuesFull(5) (swarm command queue 37/256 \
             when sent, swarm answered after 1840 ms)"
        );
        let none = publish_failure("NoPeersSubscribedToTopic", 0, 256, Duration::ZERO);
        assert!(none.contains("NoPeersSubscribedToTopic"), "{none}");
    }
}

#[cfg(test)]
mod listen_addr_tests {
    use super::{
        add_listen_addr, additional_listener, bind_ip, quic_listener, remove_listen_addrs,
        tcp_listener,
    };
    use libp2p::Multiaddr;

    fn ma(s: &str) -> Multiaddr {
        s.parse().unwrap()
    }

    /// IPv4 configs keep today's listeners exactly; IPv6 binds as written.
    #[test]
    fn listeners_bind_ipv6_as_written_and_everything_else_on_the_ipv4_wildcard() {
        for (listen, tcp, quic) in [
            (
                "/ip4/0.0.0.0/udp/8336/quic-v1",
                "/ip4/0.0.0.0/tcp/8336",
                "/ip4/0.0.0.0/udp/8336/quic-v1",
            ),
            (
                "/ip4/192.0.2.10/tcp/8336",
                "/ip4/0.0.0.0/tcp/8336",
                "/ip4/0.0.0.0/udp/8336/quic-v1",
            ),
            (
                "/dns4/node.example.com/tcp/8336",
                "/ip4/0.0.0.0/tcp/8336",
                "/ip4/0.0.0.0/udp/8336/quic-v1",
            ),
            (
                "/dns/proxy/udp/8336/quic-v1",
                "/ip4/0.0.0.0/tcp/8336",
                "/ip4/0.0.0.0/udp/8336/quic-v1",
            ),
            (
                "/ip6/::/udp/8336/quic-v1",
                "/ip6/::/tcp/8336",
                "/ip6/::/udp/8336/quic-v1",
            ),
            (
                "/ip6/2001:db8::7/tcp/8336",
                "/ip6/2001:db8::7/tcp/8336",
                "/ip6/2001:db8::7/udp/8336/quic-v1",
            ),
            (
                "/dns6/node.example.com/tcp/8336",
                "/ip6/::/tcp/8336",
                "/ip6/::/udp/8336/quic-v1",
            ),
        ] {
            let bind = bind_ip(&ma(listen));
            assert_eq!(tcp_listener(&bind, 8336), ma(tcp), "{listen}");
            assert_eq!(quic_listener(&bind, 8336), ma(quic), "{listen}");
        }
    }

    #[test]
    fn additional_listener_takes_the_other_family_as_written() {
        for (raw, listen_v6) in [
            ("/ip6/::/udp/8336/quic-v1", false),
            ("/ip6/2001:db8::7/tcp/8340", false),
            ("/ip4/0.0.0.0/udp/8336/quic-v1", true),
            ("/ip4/192.0.2.10/tcp/8336", true),
        ] {
            assert_eq!(additional_listener(raw, listen_v6), Ok(ma(raw)), "{raw}");
        }
        for (raw, listen_v6, reason) in [
            ("/ip4/0.0.0.0/tcp/8336", false, "same address family"),
            ("/ip6/::/tcp/8336", true, "same address family"),
            (
                "/dns6/node.example.com/tcp/8336",
                false,
                "names no IP address",
            ),
            ("/ip6/::", false, "names no TCP or QUIC transport"),
            ("/ip6/::/udp/8336", false, "names no TCP or QUIC transport"),
            ("not a multiaddr", false, "not a multiaddr"),
        ] {
            assert_eq!(additional_listener(raw, listen_v6), Err(reason), "{raw}");
        }
    }

    #[test]
    fn listen_addresses_follow_new_expired_and_closed_listeners() {
        let mut addrs = Vec::new();
        assert!(add_listen_addr(&mut addrs, &ma("/ip4/192.0.2.10/tcp/8336")));
        assert!(add_listen_addr(&mut addrs, &ma("/ip4/127.0.0.1/tcp/8336")));
        // A repeated report changes nothing.
        assert!(!add_listen_addr(
            &mut addrs,
            &ma("/ip4/192.0.2.10/tcp/8336")
        ));
        assert!(add_listen_addr(
            &mut addrs,
            &ma("/ip4/192.0.2.10/udp/8336/quic-v1")
        ));
        assert_eq!(
            addrs,
            [
                "/ip4/192.0.2.10/tcp/8336",
                "/ip4/127.0.0.1/tcp/8336",
                "/ip4/192.0.2.10/udp/8336/quic-v1"
            ]
        );
        assert!(remove_listen_addrs(
            &mut addrs,
            &[ma("/ip4/127.0.0.1/tcp/8336")]
        ));
        assert!(!remove_listen_addrs(
            &mut addrs,
            &[ma("/ip4/198.51.100.1/tcp/8336")]
        ));
        assert!(remove_listen_addrs(
            &mut addrs,
            &[
                ma("/ip4/192.0.2.10/tcp/8336"),
                ma("/ip4/192.0.2.10/udp/8336/quic-v1")
            ]
        ));
        assert!(addrs.is_empty());
    }
}

#[cfg(test)]
mod loopback_tests {
    use super::{
        bound_port_of, wait_for_bound_port, ListenFamily, ListenTransport, P2PNode, PortWait,
    };
    use std::time::Duration;

    /// The node holds the port it returns: no other socket can bind it, as
    /// another test could bind a port only probed free.
    #[tokio::test]
    async fn a_node_started_on_loopback_holds_the_port_it_returns() {
        let mut sup = quil_lifecycle::Supervisor::<anyhow::Error>::new();
        let config = quil_config::P2PConfig {
            network: 99,
            bootstrap_peers: Vec::new(),
            direct_peers: Vec::new(),
            ..Default::default()
        };
        let node = P2PNode::new_with_options(&config, true, None).unwrap();
        let (node, _inbound, port) = node
            .start_on_loopback(&mut sup, ListenTransport::Tcp, ListenFamily::Ip4)
            .await
            .unwrap();
        let listening = node.listen_addresses();
        assert!(
            listening
                .iter()
                .any(|a| bound_port_of(a, ListenTransport::Tcp, ListenFamily::Ip4) == Some(port)),
            "port {port} is not among {listening:?}"
        );
        let other = std::net::TcpListener::bind(("127.0.0.1", port));
        assert!(
            other.is_err(),
            "another socket bound port {port}, which the node should hold"
        );
    }

    #[test]
    fn only_a_bound_tcp_port_is_read() {
        let tcp = |addr| bound_port_of(addr, ListenTransport::Tcp, ListenFamily::Ip4);
        assert_eq!(tcp("/ip4/127.0.0.1/tcp/4001"), Some(4001));
        assert_eq!(
            tcp("/ip4/127.0.0.1/tcp/0"),
            None,
            "tcp/0 asks for a port; it names none"
        );
        assert_eq!(tcp("not an address"), None);
    }

    /// A listener's address is read only when its whole address is the
    /// transport and family asked for.
    #[test]
    fn a_listen_address_is_read_only_for_its_transport_and_family() {
        use ListenFamily::{Ip4, Ip6};
        use ListenTransport::{QuicV1, Tcp};
        let quic4 = "/ip4/127.0.0.1/udp/4002/quic-v1";
        let tcp6 = "/ip6/::1/tcp/4003";
        assert_eq!(bound_port_of(quic4, QuicV1, Ip4), Some(4002));
        assert_eq!(bound_port_of(tcp6, Tcp, Ip6), Some(4003));
        assert_eq!(bound_port_of(tcp6, Tcp, Ip4), None, "another family");
        assert_eq!(bound_port_of(quic4, QuicV1, Ip6), None, "another family");
        assert_eq!(bound_port_of(quic4, Tcp, Ip4), None, "another transport");
        assert_eq!(bound_port_of(tcp6, QuicV1, Ip6), None, "another transport");
        assert_eq!(
            bound_port_of("/ip4/127.0.0.1/udp/4004", QuicV1, Ip4),
            None,
            "UDP without QUIC"
        );
        assert_eq!(
            bound_port_of("/ip4/127.0.0.1/tcp/4005/ws", Tcp, Ip4),
            None,
            "a protocol after the port"
        );
        assert_eq!(
            bound_port_of("/dns4/localhost/tcp/4006", Tcp, Ip4),
            None,
            "a name, not an address"
        );
    }

    /// A port listed after the wait starts ends it, and an address of
    /// another transport listed before does not.
    #[tokio::test]
    async fn the_wait_returns_a_port_listed_after_it_starts() {
        let (tx, mut rx) = tokio::sync::watch::channel(Vec::<String>::new());
        let listing = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            tx.send_replace(vec!["/ip4/127.0.0.1/udp/4007/quic-v1".to_string()]);
            tokio::time::sleep(Duration::from_millis(100)).await;
            tx.send_modify(|addrs| addrs.push("/ip4/127.0.0.1/tcp/4008".to_string()));
            tx
        });
        let cap = Duration::from_secs(60);
        let found =
            wait_for_bound_port(&mut rx, ListenTransport::Tcp, ListenFamily::Ip4, cap).await;
        assert_eq!(found, Ok(4008), "a listed tcp port ends the wait");
        drop(listing.await.unwrap());
    }

    /// Without such a listener the wait ends at its cap, as a timeout.
    #[tokio::test]
    async fn the_wait_ends_at_its_cap_without_such_a_listener() {
        let (tx, mut rx) =
            tokio::sync::watch::channel(vec!["/ip4/127.0.0.1/udp/4009/quic-v1".to_string()]);
        let cap = Duration::from_millis(200);
        let started = tokio::time::Instant::now();
        let found =
            wait_for_bound_port(&mut rx, ListenTransport::Tcp, ListenFamily::Ip4, cap).await;
        assert_eq!(found, Err(PortWait::Timeout), "no such listener: a timeout");
        assert!(started.elapsed() >= cap, "ended before its cap");
        drop(tx);
    }

    /// A node that stops before it lists the listener ends the wait at
    /// once, as closed.
    #[tokio::test]
    async fn the_wait_ends_when_the_node_stops() {
        let (tx, mut rx) = tokio::sync::watch::channel(Vec::<String>::new());
        drop(tx);
        let cap = Duration::from_secs(60);
        let found =
            wait_for_bound_port(&mut rx, ListenTransport::Tcp, ListenFamily::Ip4, cap).await;
        assert_eq!(found, Err(PortWait::Closed), "a stopped node: closed");
    }
}
