use quil_engine::message_collector::allowance_takes;
use tracing::{info, warn};

use quil_lifecycle::Supervisor;

pub(crate) struct P2pHandles {
    pub p2p_handle: quil_p2p::node::P2PHandle,
    pub msg_rx: tokio::sync::mpsc::Receiver<quil_p2p::node::ReceivedMessage>,
    pub peer_id: quil_p2p::PeerId,
    pub consensus_loopback_tx: tokio::sync::mpsc::Sender<quil_p2p::node::ReceivedMessage>,
    pub consensus_loopback_rx: tokio::sync::mpsc::Receiver<quil_p2p::node::ReceivedMessage>,
    pub listen_addr: String,
}

/// The master's p2p listen address and the config its node starts from.
/// A config naming no listen address also listens on IPv6; a host without
/// IPv6 keeps its IPv4 listener (`P2PNode::start`). CLI `--network` is the
/// source of truth: it overrides the YAML's `p2p.network` so a single config
/// file can be reused across networks without the BlossomSub protocol id
/// falling back to the mainnet variant on testnet runs.
pub(crate) fn p2p_node_config(
    p2p: &quil_config::P2PConfig,
    network: u8,
) -> (String, quil_config::P2PConfig) {
    let (listen_addr, additional_listen) = p2p.listen_multiaddrs();
    let mut p2p_config = p2p.clone();
    p2p_config.network = network;
    p2p_config.additional_listen_multiaddrs = additional_listen;
    (listen_addr, p2p_config)
}

pub(crate) async fn init(
    sup: &mut Supervisor<anyhow::Error>,
    config: &quil_config::Config,
    config_dir: &std::path::Path,
    network: u8,
    archive_mode: bool,
    // Raw 1281-byte Falcon-512 signing key (the q-prover-key) — the libp2p
    // NETWORK identity under the Rust-only flag day.
    falcon_signing_key: &[u8],
) -> anyhow::Result<P2pHandles> {
    // ---------------------------------------------------------------
    // 5. Start P2P networking
    // ---------------------------------------------------------------
    let (listen_addr, mut p2p_config) = p2p_node_config(&config.p2p, network);

    // Ensure the Ed448 SENIORITY-ROOT key exists (persisted in
    // config.p2p.peer_priv_key). It is NO LONGER the network identity — that is
    // the Falcon q-prover-key below — but seniority is anchored to it, so a
    // fresh node must still have one.
    if p2p_config.peer_priv_key.is_empty() {
        let id = quil_p2p::Ed448Identity::generate()?;
        let key_hex = id.to_config_hex();
        p2p_config.peer_priv_key = key_hex.clone();
        let mut updated_config = config.clone();
        updated_config.p2p.peer_priv_key = key_hex;
        if let Err(e) = quil_config::save_config(config_dir, &updated_config) {
            warn!(error = %e, "failed to save generated Ed448 seniority-root key to config");
        } else {
            info!("generated Ed448 seniority-root key (saved to config)");
        }
    }

    // Network identity = the Falcon q-prover-key. The Ed448 key above is kept
    // only as the seniority root and never derives the peer-id.
    let p2p_node =
        quil_p2p::node::P2PNode::new_with_falcon_identity(&p2p_config, falcon_signing_key)?;
    let peer_id = p2p_node.peer_id;
    info!(%peer_id, since_start_secs = quil_types::process_start::secs(),
        "P2P identity ready (Falcon network identity)");
    p2p_node.peer_list_notes().log();

    info!(%peer_id, "starting P2P networking");

    let (p2p_handle, msg_rx) = p2p_node.start(sup, &listen_addr).await?;
    info!(listen = %listen_addr, "P2P swarm started");

    // Self-loopback channel for consensus messages — used by
    // `DirectGlobalConsensusPublisher::fan_out` to feed the local node's
    // own outbound message back into the dispatcher when loopback is
    // requested (the :8340 fan-out does not deliver to self).
    // Capacity sized to absorb bursts of peer proposals/votes without
    // dropping. The delivery handler drops a peer's consensus message when
    // this fills (grpc.rs), and dropped peer votes directly threaten the
    // 2f+1 quorum, so give the drain task ample headroom over the small
    // global committee's per-rank message volume.
    let (consensus_loopback_tx, consensus_loopback_rx) =
        tokio::sync::mpsc::channel::<quil_p2p::node::ReceivedMessage>(4096);

    // GLOBAL_FRAME subscription is archive-only — non-archive nodes
    // get the chain head via the archive poller and don't need the
    // gossip firehose (matches Go's behavior). Subscribing on a
    // In Go, all global-bitmask subscriptions except GLOBAL_PEER_INFO
    // are gated on `isConsensusParticipant()` which is `ArchiveMode ||
    // Network == 99`. Non-archive nodes receive frames from the
    // archive poller, submit prover messages via direct gRPC, and
    // participate in per-shard consensus only (subscribed dynamically
    // by the AppConsensusEngine). Subscribing to GLOBAL_CONSENSUS on
    // a non-archive causes every global-frame vote/proposal from every
    // archive to be relayed through the non-archive — massive
    // bandwidth and processing overhead with zero benefit.
    //
    // Archives also do a bulk subscribe to `[0xFF; 32]` (catches all
    // shard traffic via bloom overlap) for the app-frames queue.
    // GLOBAL_FRAME is now subscribed by ALL nodes: the CW committee gossip-
    // publishes each finalized global frame (see `GlobalSeamFinalizer`), so
    // regular/non-committee nodes receive the chain head over gossip instead of
    // RPC-polling archives (the archive poller stays as gap-fill / catch-up).
    // GLOBAL_CONSENSUS/GLOBAL_PROVER + the bulk-shard subscribes remain archive-
    // only — their bandwidth rationale (vote firehose, all-shard coverage) still
    // holds and non-archives don't need them.
    let role = if archive_mode {
        MeshRole::Archive
    } else {
        MeshRole::Master
    };
    join_global_topics(&p2p_handle, role).await;
    if archive_mode {
        // Bulk shard subscription — an all-ones bitmask bit-COVERS every
        // specific per-shard bloom, so coverage classification meshes the
        // archive with the provers. The four per-shard channels are different
        // LENGTHS due to their prefix bytes: frame=`filter` (32),
        // consensus=`0x00‖filter` (33), dispatch=`0x00 0x00‖filter` (34),
        // prover=`0x00 0x00 0x00‖filter` (35). `bitmask_covers` requires equal
        // length, so we subscribe at EACH length — otherwise the archive relays
        // proposals (frame) but not votes (consensus) and app-shard consensus
        // stalls with no QC.
        for len in ARCHIVE_BULK_LENGTHS {
            p2p_handle.subscribe(vec![0xFFu8; len]).await;
        }
    }
    if archive_mode {
        info!("subscribed to all global + bulk shard bitmasks (archive mode)");
    } else {
        info!("subscribed to GLOBAL_FRAME + GLOBAL_PEER_INFO + GLOBAL_ALERT (non-archive)");
    }

    // Apply engine blacklist — deny connections from blacklisted peers.
    // Blacklist entries are peer ID strings (Qm... multihash format).
    for peer_str in &config.engine.blacklist {
        if let Ok(peer_id) = peer_str.parse::<quil_p2p::PeerId>() {
            p2p_handle.blacklist_peer(peer_id).await;
            info!(peer = %peer_id, "blacklisted peer from config");
        }
    }

    Ok(P2pHandles {
        p2p_handle,
        msg_rx,
        peer_id,
        consensus_loopback_tx,
        consensus_loopback_rx,
        listen_addr,
    })
}

/// Bitmask lengths of an archive's bulk shard subscriptions, `[0xFF; len]`
/// (see `init`).
pub(crate) const ARCHIVE_BULK_LENGTHS: [usize; 4] = [32, 33, 34, 35];

/// The p2p whose global topics and mesh checks [`join_global_topics`] sets up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MeshRole {
    /// A master that is not an archive.
    Master,
    /// An archive master.
    Archive,
    /// A standalone worker's own p2p (`engine.enableMasterProxy` off).
    Worker,
}

/// The mesh check of a global topic (see [`register_mesh_checks`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GlobalCheck {
    /// GLOBAL_FRAME's gate: type prefix and per-author rate.
    Frame,
    /// GLOBAL_CONSENSUS: nothing any release reads.
    Consensus,
    /// GLOBAL_PROVER: a prover operation, bundle or request.
    Prover,
    /// GLOBAL_PEER_INFO: freshness, size and signatures.
    PeerInfo,
    /// GLOBAL_ALERT: the canonical layout.
    Alert,
}

/// The global topics a node of `role` subscribes, each with its mesh check.
/// Every master subscribes GLOBAL_FRAME (the committee gossips each
/// finalized global frame), GLOBAL_PEER_INFO and GLOBAL_ALERT; archives also
/// GLOBAL_CONSENSUS and GLOBAL_PROVER. A standalone worker's own p2p
/// subscribes GLOBAL_PEER_INFO (peer discovery) and GLOBAL_ALERT only: it gets
/// frames over the master's stream, submits prover messages over gRPC, and
/// serves per-shard consensus only, subscribed as its shard starts.
pub(crate) fn global_topics(role: MeshRole) -> Vec<(&'static [u8], GlobalCheck)> {
    use quil_engine::bitmasks::{
        GLOBAL_ALERT, GLOBAL_CONSENSUS, GLOBAL_FRAME, GLOBAL_PEER_INFO, GLOBAL_PROVER,
    };
    let mut topics = Vec::new();
    if role != MeshRole::Worker {
        topics.push((GLOBAL_FRAME, GlobalCheck::Frame));
    }
    if role == MeshRole::Archive {
        topics.push((GLOBAL_CONSENSUS, GlobalCheck::Consensus));
        topics.push((GLOBAL_PROVER, GlobalCheck::Prover));
    }
    topics.push((GLOBAL_PEER_INFO, GlobalCheck::PeerInfo));
    topics.push((GLOBAL_ALERT, GlobalCheck::Alert));
    topics
}

/// Registers the mesh checks of a node of `role`, then subscribes its
/// global topics ([`global_topics`]), so that nothing a topic carries is
/// delivered or forwarded unchecked. A standalone worker's p2p gets the
/// master's checks: without them it forwarded what masters refuse, an
/// invalid PeerInfo among it, and their scores of it fell.
pub(crate) async fn join_global_topics(p2p: &quil_p2p::node::P2PHandle, role: MeshRole) {
    register_mesh_checks(p2p, role).await;
    for (topic, _) in global_topics(role) {
        p2p.subscribe(topic.to_vec()).await;
    }
}

/// Registers the mesh check of each global topic of `role` and the fallback
/// of every other topic ([`shard_gossip_verdict`]). They run in the gossip
/// poll thread before a message is delivered or forwarded, so they stay
/// cheap; the receive loop still runs the authoritative checks.
pub(crate) async fn register_mesh_checks(p2p: &quil_p2p::node::P2PHandle, role: MeshRole) {
    for (topic, check) in global_topics(role) {
        match check {
            // Shed wrong-type garbage and rate-limit per peer BEFORE
            // delivery/forward, so a peer flooding the topic (the CPU-DoS
            // vector — each frame otherwise forces a downstream VDF verify) is
            // penalised by gossip scoring and its floods stop propagating. The
            // authoritative genesis-prover + committee-cert + VDF checks still
            // run in the recv loop.
            GlobalCheck::Frame => {
                p2p.register_global_frame_validator(
                    topic.to_vec(),
                    quil_engine::consensus_wire::GLOBAL_FRAME_TYPE,
                )
                .await;
            }
            // The archive-only global topics: a prover message must be a
            // prover operation, bundle or request (the receive loop's own
            // check), and GLOBAL_CONSENSUS carries nothing any release reads.
            // Refused messages are ignored, not rejected: releases before
            // these checks forward them, and penalising those relays would cut
            // them off the mesh.
            GlobalCheck::Prover => {
                let prover_check = quil_engine::message_router::validator_global_prover();
                p2p.register_gossip_validator(
                    topic.to_vec(),
                    Box::new(move |_peer: &quil_p2p::PeerId, data: &[u8]| {
                        if prover_check(data).is_accept() {
                            quil_p2p::ValidationResult::Accept
                        } else {
                            quil_p2p::ValidationResult::Ignore
                        }
                    }),
                )
                .await;
            }
            GlobalCheck::Consensus => {
                p2p.register_gossip_validator(
                    topic.to_vec(),
                    Box::new(|_peer: &quil_p2p::PeerId, _data: &[u8]| {
                        quil_p2p::ValidationResult::Ignore
                    }),
                )
                .await;
            }
            // Drop stale or invalid PeerInfo/KeyRegistry at the MESH (before
            // forward), not just at the app router. Both ride the
            // GLOBAL_PEER_INFO bitmask; without this the composite broker
            // re-gossips millions of already-stale PeerInfo/KeyRegistry per
            // hour (`*_ts_too_old`), self-amplifying the flood and bloating the
            // gossip dedup caches. The app router still fully validates the
            // fresh ones.
            GlobalCheck::PeerInfo => {
                p2p.register_peer_info_staleness_validator(topic.to_vec())
                    .await;
            }
            // Forward only alerts the receive loop can verify.
            GlobalCheck::Alert => {
                p2p.register_global_alert_validator(topic.to_vec()).await;
            }
        }
    }
    // Topics without a validator of their own: the shard topics, subscribed as
    // shards come and go.
    let check = ShardMeshCheck::default();
    p2p.register_fallback_validator(Box::new(
        move |_via: &quil_p2p::PeerId,
              publisher: Option<&quil_p2p::PeerId>,
              seqno: Option<u64>,
              bitmask: &[u8],
              data: &[u8]| {
            check.verdict_at(std::time::Instant::now(), publisher, seqno, bitmask, data)
        },
    ))
    .await;
}

/// The mesh check of every topic without one of its own
/// ([`shard_gossip_verdict`]), given the message's signed publisher and its
/// sequence number. On a shard's dispatch topic or an application's
/// submission topic it also holds each publisher to its budget
/// ([`PUBLISHER_MESSAGES`]): a shard's mempool charges a submission to the
/// peer that relayed it, so without the budget honest peers relayed one
/// publisher's flood into their shares of every node's mempool and their
/// own submissions were refused there.
#[derive(Default)]
pub(crate) struct ShardMeshCheck {
    state: std::sync::Mutex<MeshBudgets>,
}

#[derive(Default)]
struct MeshBudgets {
    publishers: PublisherBudgets,
    /// Refusals of new submissions over a budget: a flood.
    flood: BudgetLog,
    /// Refusals of reordered and stale ones past their allowances, which
    /// leave the publisher's new ones taken.
    behind: BudgetLog,
    untracked: UntrackedLog,
}

impl ShardMeshCheck {
    /// The verdict on `data`, published by `publisher` with sequence number
    /// `seqno` on `bitmask`, at `now`. A submission over its publisher's
    /// budget is ignored, not rejected: releases before the budget forward
    /// it, and penalising those relays would cut them off the mesh.
    pub(crate) fn verdict_at(
        &self,
        now: std::time::Instant,
        publisher: Option<&quil_p2p::PeerId>,
        seqno: Option<u64>,
        bitmask: &[u8],
        data: &[u8],
    ) -> quil_p2p::ValidationResult {
        let verdict = shard_gossip_verdict(bitmask, data);
        let submission = matches!(
            shard_topic(bitmask),
            Some(ShardTopic::Dispatch | ShardTopic::Prover)
        );
        let (quil_p2p::ValidationResult::Accept, true, Some(publisher)) =
            (verdict, submission, publisher)
        else {
            return verdict;
        };
        let mut guard = self.state.lock().unwrap();
        let state = &mut *guard;
        match state
            .publishers
            .admit(now, publisher, bitmask, seqno, data.len())
        {
            Ok(taken) => {
                state.flood.taken(now);
                state.behind.taken(now);
                match taken {
                    Taken::Counted if state.publishers.full() => {}
                    Taken::Counted => state.untracked.has_room(now),
                    Taken::Untracked => state.untracked.taken(now),
                }
                quil_p2p::ValidationResult::Accept
            }
            Err(refusal) => {
                let log = match refusal.number {
                    Number::New => &mut state.flood,
                    Number::Reordered | Number::Stale => &mut state.behind,
                };
                log.refused(now, publisher, bitmask, refusal);
                quil_p2p::ValidationResult::Ignore
            }
        }
    }
}

/// The submissions one publisher may have the mesh take on one submission
/// topic in a [`PUBLISHER_WINDOW`], and their bytes ([`PUBLISHER_BYTES`]).
/// A topic is an application's, which all its shards share, or a shard's
/// dispatch topic, so a gateway's budget covers all its submissions to an
/// application. With the reorder and stale allowances
/// ([`REORDER_MESSAGES`], [`STALE_MESSAGES`]) a window takes 1152 of a
/// publisher's submissions and 1 MiB, and with the restart allowance
/// ([`RESTART_MESSAGES`]) at most 1168 and 1408 KiB, of a relaying peer's
/// share of a shard mempool's rank (8192 messages and 8 MiB). However the
/// peers relaying a flood split it, a rank lasting under eight windows
/// keeps room by count in each one's share; one peer relaying one
/// publisher's flood keeps room through seven windows of a rank that does
/// not advance, such as a stalled shard's, and fills it in the eighth. By
/// bytes the share keeps room through seven windows, or five if each also
/// takes the whole restart allowance, for submissions up to a megabyte.
/// Legal bundles are larger (a vertex add holds up to 5 MiB), so a window takes one submission over
/// what its budget has left, its first new one up to what gossip carries
/// (`allowance_takes`); a flood of those fills a share in a window or two.
/// A flood signed by a fresh key per message is not bounded here. A frame
/// is due every window, and an honest node submits far less; a gateway's
/// rate is not measured.
const PUBLISHER_MESSAGES: u32 = 1024;
/// The bytes a window takes of a publisher's submissions on a topic, of
/// every kind but those from the restart allowance: five shields, the
/// largest submissions live, in order. Its reordered and stale ones take at
/// most their allowances' bytes of it, so replays leave its new ones three
/// shields ([`SHIELD_BYTES`]).
const PUBLISHER_BYTES: usize = 1 << 20;
/// The size the allowances give a shield: a regular node saw shields of
/// 173,150 to 177,518 bytes (2026-11-14 to 11-16).
const SHIELD_BYTES: usize = 192 << 10;
const PUBLISHER_WINDOW: std::time::Duration = std::time::Duration::from_secs(10);
/// What a window takes, apart from the budget, of a publisher's reordered
/// submissions on a topic: those numbered below the highest seen there, not
/// seen yet and within [`SEEN_SPAN`] of it ([`SeenNumbers`]). A submission
/// that arrives after a later one, through this topic's mesh or another's,
/// is reordered; so is an old one a replayer held past the duplicate cache
/// once the entry that saw it was pruned. Only a number above the highest
/// seen spends the budget, so such replays can have a publisher's reordered
/// submissions ignored, never its new ones, and each held number is
/// reordered once. A live publisher's reordered submissions in a window are
/// far fewer than the allowance's count; its bytes hold two shields, those
/// below the newest of a burst of three, and are part of the window's
/// ([`PUBLISHER_BYTES`]).
const REORDER_MESSAGES: u32 = PUBLISHER_MESSAGES / 16;
const REORDER_BYTES: usize = 2 * SHIELD_BYTES;
/// What a window takes, apart from the budget, of a publisher's stale
/// submissions on a topic: those without a sequence number, or whose number
/// this node has seen there or is over [`SEEN_SPAN`] below the highest seen
/// there ([`SeenNumbers`]). A replay of a publisher's old submissions, once
/// the duplicate cache has forgotten them, is stale, so it cannot spend the
/// publisher's budget and have its new submissions ignored. An honest stale
/// one comes from a sibling process of its identity or a process whose
/// clock was stepped back ([`RESTART_MESSAGES`]).
const STALE_MESSAGES: u32 = PUBLISHER_MESSAGES / 16;
const STALE_BYTES: usize = 64 << 10;
const _: () = assert!(PUBLISHER_BYTES - REORDER_BYTES - STALE_BYTES >= 3 * SHIELD_BYTES);
/// What a window takes, on top of all the above, of a publisher's stale
/// submissions the stale allowance refuses, if numbered over [`SEEN_SPAN`]
/// below its highest while that has not risen for a window: those of a
/// process restarted with its clock stepped back, or of a sibling of its
/// identity once the other is quiet. Numbers start at a process's clock in
/// nanoseconds and rise by one a submission, so this lasts until its next
/// start with the clock past that highest. One larger than the allowance is
/// refused until then.
/// They are taken in any order, two shields a window. A replayer's copies of
/// old submissions look the same and can spend this allowance ahead of a
/// restarted publisher's; it is part of no other, so they cost a publisher
/// whose highest rises nothing.
const RESTART_MESSAGES: u32 = 16;
const RESTART_BYTES: usize = 2 * SHIELD_BYTES;
/// The publishers and topics tracked at once. Past it, once a window has
/// pruned those not seen for a window, a new one is taken untracked: neither
/// counted nor charged, but reported ([`UntrackedLog`]). None is evicted for
/// it: an entry made for a publisher whose numbers were forgotten would
/// charge its budget for its replays. The bound keeps the check's memory,
/// and a flood signed by fresh keys is not bounded here anyway. A
/// publisher's budget and the numbers seen of it are one entry, so a budget
/// is charged only where replays are known. An entry pruned while the table was full and made
/// again by a replay of its publisher's older submissions takes those, in
/// order, as new until the publisher's next submission there is seen; a
/// replayer can so have at most that window's new submissions ignored.
/// Those it holds below that submission are then reordered
/// ([`REORDER_MESSAGES`]).
const MAX_PUBLISHERS: usize = 16_384;
/// How far below the highest sequence number seen of a publisher on a
/// topic a submission not seen yet is reordered, not stale: the reordering
/// one topic's mesh, another's and gossip's later hops leave.
const SEEN_SPAN: u64 = 2048;
const SEEN_WORDS: usize = SEEN_SPAN as usize / 64;

/// Each publisher's submissions on each shard topic: its current window and
/// the sequence numbers this node has seen.
#[derive(Default)]
struct PublisherBudgets {
    windows: std::collections::HashMap<(quil_p2p::PeerId, Vec<u8>), PublisherWindow>,
    /// When entries not seen for a window were last pruned.
    pruned: Option<std::time::Instant>,
}

struct PublisherWindow {
    start: std::time::Instant,
    /// When its last submission was seen; the table prunes by it.
    seen: std::time::Instant,
    numbers: SeenNumbers,
    /// When the highest of `numbers` last rose.
    rose: std::time::Instant,
    fresh: Allowance,
    reordered: Allowance,
    stale: Allowance,
    restarted: Allowance,
}

/// How a submission was taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Taken {
    /// Counted against its publisher's budget or an allowance.
    Counted,
    /// Without a budget: the table is full ([`MAX_PUBLISHERS`]).
    Untracked,
}

/// The submissions a window took of one kind and their bytes, part of the
/// window's ([`PUBLISHER_BYTES`]) but for the restart allowance's.
#[derive(Default)]
struct Allowance {
    messages: u32,
    bytes: usize,
}

impl Allowance {
    /// Whether a submission of `len` bytes fits under `max_messages` and
    /// `max_bytes` and, with the `window` bytes all kinds took, under the
    /// window's ([`PUBLISHER_BYTES`]); only the budget's first may be over
    /// what is left (`oversized`, `allowance_takes`). It is counted if so.
    fn take(
        &mut self,
        window: usize,
        len: usize,
        max_messages: u32,
        max_bytes: usize,
        oversized: bool,
    ) -> bool {
        let count = self.messages as usize;
        let max_count = max_messages as usize;
        if !allowance_takes(count, self.bytes, len, max_count, max_bytes, oversized)
            || !allowance_takes(count, window, len, max_count, PUBLISHER_BYTES, oversized)
        {
            return false;
        }
        self.messages += 1;
        self.bytes = self.bytes.saturating_add(len);
        true
    }
}

impl PublisherBudgets {
    /// Whether the table has no place for a publisher or topic not in it.
    fn full(&self) -> bool {
        self.windows.len() >= MAX_PUBLISHERS
    }

    /// Whether `publisher` may have a submission numbered `seqno`, of `len`
    /// bytes, taken on `bitmask` at `now`: from its budget if numbered above
    /// all seen, else from its reorder or stale allowance ([`Number`]), and
    /// from its restart allowance ([`RESTART_MESSAGES`]) if that applies; it
    /// is counted if so, or taken untracked while the table is full.
    fn admit(
        &mut self,
        now: std::time::Instant,
        publisher: &quil_p2p::PeerId,
        bitmask: &[u8],
        seqno: Option<u64>,
        len: usize,
    ) -> Result<Taken, Refusal> {
        let key = (*publisher, bitmask.to_vec());
        if !self.windows.contains_key(&key) && self.full() {
            if self
                .pruned
                .is_some_and(|at| now.saturating_duration_since(at) < PUBLISHER_WINDOW)
            {
                return Ok(Taken::Untracked);
            }
            self.pruned = Some(now);
            self.windows
                .retain(|_, w| now.saturating_duration_since(w.seen) < PUBLISHER_WINDOW);
            if self.full() {
                return Ok(Taken::Untracked);
            }
        }
        let window = self.windows.entry(key).or_insert(PublisherWindow {
            start: now,
            seen: now,
            numbers: SeenNumbers::default(),
            rose: now,
            fresh: Allowance::default(),
            reordered: Allowance::default(),
            stale: Allowance::default(),
            restarted: Allowance::default(),
        });
        window.seen = window.seen.max(now);
        if now.saturating_duration_since(window.start) >= PUBLISHER_WINDOW {
            window.start = now;
            window.fresh = Allowance::default();
            window.reordered = Allowance::default();
            window.stale = Allowance::default();
            window.restarted = Allowance::default();
        }
        let highest = window.numbers.highest;
        let number = window.numbers.record(seqno);
        if number == Number::New {
            window.rose = now;
        }
        let quiet = now.saturating_duration_since(window.rose) >= PUBLISHER_WINDOW;
        let restarted = quiet && window.numbers.far_above(seqno);
        let bytes = window.fresh.bytes + window.reordered.bytes + window.stale.bytes;
        let taken = match number {
            Number::New => window
                .fresh
                .take(bytes, len, PUBLISHER_MESSAGES, PUBLISHER_BYTES, true),
            Number::Reordered => {
                window
                    .reordered
                    .take(bytes, len, REORDER_MESSAGES, REORDER_BYTES, false)
            }
            Number::Stale => window
                .stale
                .take(bytes, len, STALE_MESSAGES, STALE_BYTES, false),
        } || (restarted
            && window
                .restarted
                .take(0, len, RESTART_MESSAGES, RESTART_BYTES, false));
        if taken {
            Ok(Taken::Counted)
        } else {
            Err(Refusal {
                number,
                restarted,
                seqno,
                highest,
                len,
            })
        }
    }
}

/// A submission [`PublisherBudgets::admit`] refused, for the log: its
/// number's kind, whether the restart allowance refused it too, its number
/// and bytes, and the highest number seen of its publisher on its topic
/// before it.
#[derive(Clone, Copy, Debug)]
struct Refusal {
    number: Number,
    restarted: bool,
    seqno: Option<u64>,
    highest: Option<u64>,
    len: usize,
}

impl Refusal {
    /// The last allowance that refused it: its name and its count and bytes.
    fn allowance(&self) -> (&'static str, u32, usize) {
        if self.restarted {
            ("restart", RESTART_MESSAGES, RESTART_BYTES)
        } else {
            self.number.allowance()
        }
    }
}

/// The sequence numbers of one publisher's submissions on one topic this
/// node has seen: the highest, and which of the [`SEEN_SPAN`] below it. A
/// process numbers its messages on every topic counting up from its start
/// time in nanoseconds, so a publisher's new submissions on a topic, after
/// a restart too, number above the highest seen there or are not seen yet
/// just below it, and its old ones replayed are seen or far below. Those
/// below the first number seen count as seen. If two processes sign with
/// one identity on one topic, the one started later numbers far above the
/// other, so the earlier one's submissions there are stale while the later
/// one sends and the mesh takes of them only the stale allowance
/// ([`STALE_MESSAGES`]) each window; on topics only one of them uses, each
/// keeps its budget. Once the later one is quiet for a window, the earlier
/// one's, as those of a process restarted with its clock behind its last
/// run's numbers, have the restart allowance too ([`RESTART_MESSAGES`]).
#[derive(Default)]
struct SeenNumbers {
    highest: Option<u64>,
    /// Bit `i` is set once number `highest - 1 - i` is seen.
    below: [u64; SEEN_WORDS],
}

/// How a submission's sequence number stands to those seen of its publisher
/// on its topic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Number {
    /// The first seen, or above the highest seen: charged to the budget.
    New,
    /// Not seen yet, below the highest and within [`SEEN_SPAN`] of it.
    Reordered,
    /// Seen, far below the highest, below the first seen, or unnumbered.
    Stale,
}

impl Number {
    /// The allowance a window takes such submissions from, for the log: its
    /// name and its count and bytes.
    fn allowance(self) -> (&'static str, u32, usize) {
        match self {
            Number::New => ("budget", PUBLISHER_MESSAGES, PUBLISHER_BYTES),
            Number::Reordered => ("reorder", REORDER_MESSAGES, REORDER_BYTES),
            Number::Stale => ("stale", STALE_MESSAGES, STALE_BYTES),
        }
    }
}

impl SeenNumbers {
    /// How a submission numbered `seqno` stands ([`Number`]); a new or
    /// reordered one is recorded as seen.
    fn record(&mut self, seqno: Option<u64>) -> Number {
        let Some(seqno) = seqno else {
            return Number::Stale;
        };
        let Some(highest) = self.highest else {
            self.highest = Some(seqno);
            self.below = [u64::MAX; SEEN_WORDS];
            return Number::New;
        };
        if seqno > highest {
            self.shift(seqno - highest);
            self.highest = Some(seqno);
            return Number::New;
        }
        let Some(i) = (highest - seqno).checked_sub(1) else {
            return Number::Stale;
        };
        if i >= SEEN_SPAN {
            return Number::Stale;
        }
        let (word, bit) = (i as usize / 64, 1u64 << (i % 64));
        if self.below[word] & bit != 0 {
            return Number::Stale;
        }
        self.below[word] |= bit;
        Number::Reordered
    }

    /// Whether the highest seen is over [`SEEN_SPAN`] above `seqno`.
    fn far_above(&self, seqno: Option<u64>) -> bool {
        self.highest
            .zip(seqno)
            .is_some_and(|(highest, seqno)| highest.saturating_sub(seqno) > SEEN_SPAN)
    }

    /// Moves the highest up by `by`, the old highest becoming seen.
    fn shift(&mut self, by: u64) {
        if by > SEEN_SPAN {
            self.below = [0; SEEN_WORDS];
            return;
        }
        let (words, bits) = (by as usize / 64, (by % 64) as u32);
        for j in (0..SEEN_WORDS).rev() {
            let lower = j.checked_sub(words).map_or(0, |k| self.below[k]);
            let carry = j
                .checked_sub(words + 1)
                .filter(|_| bits > 0)
                .map_or(0, |k| self.below[k] >> (64 - bits));
            self.below[j] = (lower << bits) | carry;
        }
        let i = by - 1;
        self.below[i as usize / 64] |= 1u64 << (i % 64);
    }
}

/// This node's own submissions on each submission topic in the last
/// [`OWN_SUBMISSION_SPAN`]. Every node takes at most a budget of one
/// publisher's submissions in a window ([`PublisherBudgets`]) and ignores the
/// rest, so this node refuses its own past it to retry instead of answering
/// them as sent (`deliver_shard_submission`). The span is a window and a
/// margin for delivery, so however another node's window aligns, what it
/// counts of this node's fits the budget.
#[derive(Default)]
struct OwnSubmissions {
    topics: std::collections::HashMap<Vec<u8>, OwnSent>,
}

/// When each submission was sent, and its bytes.
type OwnSent = std::collections::VecDeque<(std::time::Instant, usize)>;

const OWN_SUBMISSION_SPAN: std::time::Duration =
    PUBLISHER_WINDOW.saturating_add(std::time::Duration::from_secs(2));

static OWN_SUBMISSIONS: std::sync::LazyLock<std::sync::Mutex<OwnSubmissions>> =
    std::sync::LazyLock::new(Default::default);

impl OwnSubmissions {
    /// Whether this node may send a submission of `len` bytes on `bitmask` at
    /// `now`, by the mesh's rule for a publisher's budget over the span; it
    /// is counted if so.
    fn admit(&mut self, now: std::time::Instant, bitmask: &[u8], len: usize) -> bool {
        self.topics.retain(|_, sent| {
            while sent
                .front()
                .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= OWN_SUBMISSION_SPAN)
            {
                sent.pop_front();
            }
            !sent.is_empty()
        });
        let sent = self.topics.entry(bitmask.to_vec()).or_default();
        let bytes = sent.iter().map(|(_, len)| *len).sum::<usize>();
        let max_count = PUBLISHER_MESSAGES as usize;
        if !allowance_takes(sent.len(), bytes, len, max_count, PUBLISHER_BYTES, true) {
            return false;
        }
        sent.push_back((now, len));
        true
    }

    /// Uncounts a submission [`Self::admit`] counted at `at` that was not sent.
    fn unsent(&mut self, at: std::time::Instant, bitmask: &[u8], len: usize) {
        if let Some(sent) = self.topics.get_mut(bitmask) {
            if let Some(i) = sent.iter().position(|entry| *entry == (at, len)) {
                sent.remove(i);
            }
        }
    }
}

/// Counts this node's submission of `len` bytes on `bitmask` against what
/// every node takes from one publisher ([`OwnSubmissions`]): the time it was
/// counted at, or the refusal to retry it past that. One over what gossip
/// carries is refused not to retry before the budget, and counts nothing:
/// no resend makes it fit, so a full budget must not ask for one.
pub(crate) fn own_submission_counted(
    bitmask: &[u8],
    len: usize,
) -> Result<std::time::Instant, quil_rpc::SubmitRefusal> {
    let limit = quil_engine::message_collector::MAX_SUBMISSION_BYTES;
    if len > limit {
        return Err(quil_rpc::SubmitRefusal::invalid(format!(
            "submission too large for gossip (MessageTooLarge): {len} bytes, over the {limit} any node carries; no resend can make it fit"
        )));
    }
    let now = std::time::Instant::now();
    if OWN_SUBMISSIONS.lock().unwrap().admit(now, bitmask, len) {
        return Ok(now);
    }
    Err(quil_rpc::SubmitRefusal::retry_later(format!(
        "this node's submissions to this application are over the budget every node takes from one publisher ({PUBLISHER_MESSAGES} submissions and {PUBLISHER_BYTES} bytes in {} s); resend it in a few seconds",
        PUBLISHER_WINDOW.as_secs()
    )))
}

/// Uncounts a submission [`own_submission_counted`] counted at `at` that was
/// not sent.
pub(crate) fn own_submission_unsent(at: std::time::Instant, bitmask: &[u8], len: usize) {
    OWN_SUBMISSIONS.lock().unwrap().unsent(at, bitmask, len);
}

/// A stretch of submissions the mesh ignored over their publisher's budget
/// or allowances: its start, a line a minute while it lasts and its end.
/// Each count is by the kind of the submissions' numbers ([`Number`]), the
/// allowance that refused them: new, reordered and stale.
#[derive(Default)]
struct BudgetLog {
    /// Refusals since the last line.
    unreported: [u64; 3],
    total: [u64; 3],
    /// When the stretch began, the last line and the last refusal.
    began: Option<std::time::Instant>,
    logged: Option<std::time::Instant>,
    refused: Option<std::time::Instant>,
}

const BUDGET_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

// The refusal line names this value in its text.
const _: () = assert!(SEEN_SPAN == 2048);

/// A sequence number for the log, `none` if absent.
fn number_text(number: Option<u64>) -> String {
    number.map_or_else(|| "none".to_owned(), |n| n.to_string())
}

impl BudgetLog {
    fn refused(
        &mut self,
        now: std::time::Instant,
        publisher: &quil_p2p::PeerId,
        bitmask: &[u8],
        refusal: Refusal,
    ) {
        let number = refusal.number;
        self.unreported[number as usize] += 1;
        self.total[number as usize] += 1;
        self.refused = Some(now);
        let began = *self.began.get_or_insert(now);
        if self
            .logged
            .is_some_and(|at| now.saturating_duration_since(at) < BUDGET_LOG_EVERY)
        {
            return;
        }
        self.logged = Some(now);
        let [new, reordered, stale] = std::mem::take(&mut self.unreported);
        let (allowance, max_messages, max_bytes) = refusal.allowance();
        let for_secs = now.saturating_duration_since(began).as_secs();
        let (len, seqno, highest) = (
            refusal.len,
            number_text(refusal.seqno),
            number_text(refusal.highest),
        );
        if number == Number::New {
            warn!(
                scope = "network",
                action = "wait",
                publisher = %publisher,
                topic = %hex::encode(bitmask),
                allowance,
                ignored_new = new,
                for_secs,
                max_messages,
                max_bytes,
                window_secs = PUBLISHER_WINDOW.as_secs(),
                len,
                seqno = %seqno,
                highest = %highest,
                "gossip mesh: ignoring a publisher's new shard submissions over its budget, so its flood neither fills this node's mempool nor is relayed; ignored_new counts them since the previous line, publisher, topic, len, seqno and highest (the highest number seen before it) name the latest. Nothing to do: other publishers' submissions are still taken and relayed. Ends a minute after the last one"
            );
            return;
        }
        info!(
            scope = "network",
            action = "none",
            publisher = %publisher,
            topic = %hex::encode(bitmask),
            allowance,
            ignored_reordered = reordered,
            ignored_stale = stale,
            for_secs,
            max_messages,
            max_bytes,
            window_secs = PUBLISHER_WINDOW.as_secs(),
            len,
            seqno = %seqno,
            highest = %highest,
            "gossip mesh: ignoring a publisher's shard submissions numbered below its newest past their allowance; its new submissions are still taken and relayed. allowance is the last that refused the latest one: reorder (not seen yet, up to 2048 below highest), stale (seqno none, already seen, or further below highest) or restart (further below a highest that has not risen for window_secs, past the stale allowance too). One past the stale or restart allowance is likely a replayed message, or from a sibling process signing with the same identity or one restarted with its clock behind; one larger than max_bytes is refused on its own. ignored_* count them by kind since the previous line, restart ones as stale; publisher, topic, allowance with its caps, len, seqno and highest (the highest number seen before it) name the latest. Nothing to do. Ends a minute after the last one"
        );
    }

    fn taken(&mut self, now: std::time::Instant) {
        let (Some(began), Some(refused)) = (self.began, self.refused) else {
            return;
        };
        if now.saturating_duration_since(refused) < BUDGET_LOG_EVERY {
            return;
        }
        let [new, reordered, stale] = self.total;
        let lasted_secs = refused.saturating_duration_since(began).as_secs();
        // A flood's stretch counts new ones only, the other's none.
        if new > 0 {
            info!(
                ignored_new = new,
                lasted_secs,
                "gossip mesh: taking every publisher's new shard submissions within its budget again"
            );
        } else {
            info!(
                ignored_reordered = reordered,
                ignored_stale = stale,
                lasted_secs,
                "gossip mesh: taking every publisher's shard submissions numbered below its newest within their allowances again"
            );
        }
        *self = Self::default();
    }
}

/// A stretch of submissions taken without a budget because the publisher
/// table is full ([`Taken::Untracked`]): its start, a line a minute while it
/// lasts and its end, once the table has room and none was for a minute.
#[derive(Default)]
struct UntrackedLog {
    /// Those taken since the last line.
    unreported: u64,
    total: u64,
    /// When the stretch began, the last line and the last one taken.
    began: Option<std::time::Instant>,
    logged: Option<std::time::Instant>,
    last: Option<std::time::Instant>,
}

impl UntrackedLog {
    fn taken(&mut self, now: std::time::Instant) {
        self.unreported += 1;
        self.total += 1;
        self.last = Some(now);
        let began = *self.began.get_or_insert(now);
        if self
            .logged
            .is_some_and(|at| now.saturating_duration_since(at) < BUDGET_LOG_EVERY)
        {
            return;
        }
        self.logged = Some(now);
        warn!(
            scope = "network",
            action = "wait",
            unbudgeted = std::mem::take(&mut self.unreported),
            for_secs = now.saturating_duration_since(began).as_secs(),
            tracked = MAX_PUBLISHERS,
            window_secs = PUBLISHER_WINDOW.as_secs(),
            "gossip mesh: the publisher table is full, so shard submissions of publishers not in it are taken and relayed without a budget; unbudgeted counts them since the previous line. Likely a flood signed by many fresh keys. Nothing to do: publishers in the table keep their budgets, and one not seen for window_secs frees its place. Ends once the table has room, at least a minute after the last one"
        );
    }

    /// Notes at `now` that the table has room: the stretch ends if none was
    /// taken without a budget for a minute.
    fn has_room(&mut self, now: std::time::Instant) {
        let (Some(began), Some(last)) = (self.began, self.last) else {
            return;
        };
        if now.saturating_duration_since(last) < BUDGET_LOG_EVERY {
            return;
        }
        info!(
            unbudgeted = self.total,
            lasted_secs = last.saturating_duration_since(began).as_secs(),
            "gossip mesh: the publisher table has room again; every publisher's shard submissions are held to a budget"
        );
        *self = Self::default();
    }
}

/// The kinds of shard topic a node subscribes, by bitmask (`appFilter` is a
/// shard's 32-byte bloom, [`quil_engine::bitmasks::shard_app_filter`]), and
/// what the mesh makes of their messages ([`shard_gossip_verdict`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShardTopic {
    /// `appFilter`: finalized frames, accepted. A frame's check is its full
    /// verification, left to its reader.
    Frame,
    /// `0x00 ‖ appFilter`: the legacy consensus topic, ignored. Engines drop
    /// its messages unread, and no release publishes there.
    Consensus,
    /// `0x00 0x00 ‖ appFilter`: dispatch, accepted when it is a message
    /// bundle a leader can propose ([`shard_submission_well_formed`]); its
    /// operations are left to the shard's engine.
    Dispatch,
    /// `0x00 0x00 0x00 ‖ appFilter`: prover messages and an application's
    /// submissions, checked as dispatch is.
    Prover,
    /// `0x01 ‖ appFilter`: consensus transmissions, accepted when they frame
    /// one of the CW channels.
    Cw,
    /// `[0xFF; len]` ([`ARCHIVE_BULK_LENGTHS`]): an archive's bulk
    /// subscriptions, accepted.
    ArchiveBulk,
}

/// The kind of shard topic `bitmask` is, if it is one.
pub(crate) fn shard_topic(bitmask: &[u8]) -> Option<ShardTopic> {
    const FILTER: usize = 32;
    if ARCHIVE_BULK_LENGTHS.contains(&bitmask.len()) && bitmask.iter().all(|byte| *byte == 0xFF) {
        return Some(ShardTopic::ArchiveBulk);
    }
    match bitmask {
        filter if filter.len() == FILTER => Some(ShardTopic::Frame),
        [0x00, filter @ ..] if filter.len() == FILTER => Some(ShardTopic::Consensus),
        [0x01, filter @ ..] if filter.len() == FILTER => Some(ShardTopic::Cw),
        [0x00, 0x00, filter @ ..] if filter.len() == FILTER => Some(ShardTopic::Dispatch),
        [0x00, 0x00, 0x00, filter @ ..] if filter.len() == FILTER => Some(ShardTopic::Prover),
        _ => None,
    }
}

/// The mesh verdict on a message of a topic without a validator of its own.
/// On a shard CW topic a transmission must split into one of the CW channels
/// with a payload ([`quil_engine::bitmasks::shard_cw_split_payload`]): the
/// receive loop drops anything else unread, so it is not forwarded either.
/// Nothing on the legacy shard consensus topic is forwarded: no release reads
/// it. Both are ignored, not rejected: releases before these checks forward
/// such messages. On a shard dispatch or submission topic a message must be a
/// bundle a leader can propose ([`shard_submission_well_formed`]); anything
/// else is ignored before the strict shard gossip epoch
/// ([`quil_p2p::strict_shard_gossip`]) and rejected from it, but for a bundle
/// within a frame's bound that no leader proposes
/// ([`quil_engine::frame_bound::FrameRefusal::Unproposable`]), which releases
/// before that bound forward: it is ignored. Messages of other topics are
/// accepted, as before.
pub(crate) fn shard_gossip_verdict(bitmask: &[u8], data: &[u8]) -> quil_p2p::ValidationResult {
    shard_gossip_verdict_when(bitmask, data, quil_p2p::strict_shard_gossip())
}

/// Whether a message on a shard's dispatch or submission topic is one a
/// leader can propose: a message bundle that decodes as an application
/// shard's (`decode_app_message_bundle`), the leader's own check. A leader
/// drops anything else unread, so the mesh need not forward it. Its size is
/// bounded by the transport (`quil_p2p::protocol::MAX_MESSAGE_SIZE`, before
/// any check), the bound a frame carrying it must meet too; its operations
/// are left to the shard's engine.
pub(crate) fn shard_submission_well_formed(data: &[u8]) -> bool {
    quil_engine::consensus_wire::decode_app_message_bundle(data).is_ok()
}

/// Whether `data` is a bundle refused only for carrying more requests than a
/// leader proposes ([`quil_engine::frame_bound::FrameRefusal::Unproposable`]).
fn unproposable_submission(data: &[u8]) -> bool {
    matches!(
        quil_engine::frame_bound::check_bundle(data),
        Err(quil_engine::frame_bound::FrameRefusal::Unproposable { .. })
    )
}

/// [`shard_gossip_verdict`] with strict shard gossip `strict`.
pub(crate) fn shard_gossip_verdict_when(
    bitmask: &[u8],
    data: &[u8],
    strict: bool,
) -> quil_p2p::ValidationResult {
    match shard_topic(bitmask) {
        Some(ShardTopic::Cw) => match quil_engine::bitmasks::shard_cw_split_payload(data) {
            Some((channel, cw_bytes))
                if channel <= quil_engine::cw_app_seams::CW_APP_BLOCK_CHANNEL
                    && !cw_bytes.is_empty() =>
            {
                quil_p2p::ValidationResult::Accept
            }
            _ => quil_p2p::ValidationResult::Ignore,
        },
        Some(ShardTopic::Consensus) => quil_p2p::ValidationResult::Ignore,
        Some(ShardTopic::Dispatch | ShardTopic::Prover) => {
            if shard_submission_well_formed(data) {
                quil_p2p::ValidationResult::Accept
            } else if strict && !unproposable_submission(data) {
                quil_p2p::ValidationResult::Reject
            } else {
                quil_p2p::ValidationResult::Ignore
            }
        }
        _ => quil_p2p::ValidationResult::Accept,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quil_p2p::ValidationResult::{Accept, Ignore, Reject};
    use std::time::Duration;

    /// The master's p2p node takes the CLI network and, for a config naming
    /// no listen address, the IPv6 counterpart of the default one; a named
    /// listen address stays as configured.
    #[test]
    fn the_master_node_listens_on_both_families_by_default() {
        let mut p2p = quil_config::P2PConfig::default();
        let (listen, node) = p2p_node_config(&p2p, 2);
        assert_eq!(listen, quil_config::DEFAULT_LISTEN_MULTIADDR);
        assert_eq!(
            node.additional_listen_multiaddrs,
            [quil_config::DEFAULT_IPV6_LISTEN_MULTIADDR],
            "the master node does not listen on IPv6"
        );
        assert_eq!(node.network, 2);

        p2p.listen_multiaddr = "/ip4/0.0.0.0/udp/8337/quic-v1".into();
        let (listen, node) = p2p_node_config(&p2p, 2);
        assert_eq!(listen, p2p.listen_multiaddr);
        assert!(node.additional_listen_multiaddrs.is_empty());
    }

    impl PublisherBudgets {
        /// Whether [`PublisherBudgets::admit`] takes the submission.
        fn taken(
            &mut self,
            now: std::time::Instant,
            publisher: &quil_p2p::PeerId,
            bitmask: &[u8],
            seqno: Option<u64>,
            len: usize,
        ) -> bool {
            self.admit(now, publisher, bitmask, seqno, len).is_ok()
        }
    }

    /// A message bundle of one operation, distinct for each `n`, as a wallet's
    /// node publishes it on an application's submission topic. Its operation
    /// is junk: the mesh checks the bundle, the engine its operations.
    fn submission(n: u32) -> Vec<u8> {
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let mut operation = 0x0512u32.to_be_bytes().to_vec();
        operation.extend_from_slice(&n.to_be_bytes());
        CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest::wrap(operation).unwrap())],
            timestamp: i64::from(n),
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// The bytes of the largest shield seen live: a regular node saw shields
    /// of 173,150 to 177,518 bytes (2026-11-14 to 11-16).
    const LIVE_SHIELD: usize = 177_518;

    /// A [`submission`] of `len` bytes, its operation padded.
    fn submission_of(n: u32, len: usize) -> Vec<u8> {
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let padded = |pad: usize| {
            let mut operation = 0x0512u32.to_be_bytes().to_vec();
            operation.extend_from_slice(&n.to_be_bytes());
            operation.resize(operation.len() + pad, 0);
            CanonicalMessageBundle {
                requests: vec![Some(CanonicalMessageRequest::wrap(operation).unwrap())],
                timestamp: i64::from(n),
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let data = padded(len - padded(0).len());
        assert_eq!(data.len(), len, "a submission of {len} bytes");
        data
    }

    /// Messages on a shard dispatch or submission topic that no leader can
    /// propose, distinct for each `n` but the empty one: none is a bundle
    /// `decode_app_message_bundle` takes (junk, a truncated bundle, a bare
    /// request, a bundle carrying a retired token operation).
    fn undecodable_submissions(n: u32) -> Vec<Vec<u8>> {
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let mut junk = vec![0xEE; 64];
        junk.extend_from_slice(&n.to_be_bytes());
        let bundle = submission(n);
        let mut operation = 0x0512u32.to_be_bytes().to_vec();
        operation.extend_from_slice(&n.to_be_bytes());
        let request = CanonicalMessageRequest::wrap(operation)
            .unwrap()
            .to_canonical_bytes()
            .unwrap();
        let retired = CanonicalMessageBundle {
            requests: vec![Some(
                CanonicalMessageRequest::wrap(0x0509u32.to_be_bytes().to_vec()).unwrap(),
            )],
            timestamp: i64::from(n),
        }
        .to_canonical_bytes()
        .unwrap();
        vec![
            Vec::new(),
            junk,
            bundle[..bundle.len() - 1].to_vec(),
            request,
            retired,
        ]
    }

    /// One publisher's flood of a shard's submissions, relayed to a node by
    /// each of its honest mesh peers (gossip hands over each message once,
    /// from whichever peer delivers it first), leaves room in the shard's
    /// mempool for every one of those peers' honest submissions: the mesh
    /// stops the flood, so honest peers neither take nor relay it.
    #[test]
    fn one_publishers_flood_through_honest_peers_leaves_them_room() {
        let check = ShardMeshCheck::default();
        let mempool = quil_engine::message_collector::MessageCollector::new();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let relays: Vec<quil_p2p::PeerId> = (0..8).map(|_| quil_p2p::PeerId::random()).collect();
        let now = std::time::Instant::now();
        let deliver = |n: u32, publisher: &quil_p2p::PeerId| {
            let data = submission(n);
            let via = relays[n as usize % relays.len()];
            check.verdict_at(now, Some(publisher), Some(u64::from(n)), &topic, &data) == Accept
                && mempool.add_message_newest_by(data, &via.to_bytes())
        };
        let flooder = quil_p2p::PeerId::random();
        let flood = 65_536u32;
        let flooded = (0..flood).filter(|n| deliver(*n, &flooder)).count();
        let honest = quil_p2p::PeerId::random();
        let honest_ones = flood..flood + relays.len() as u32;
        let taken = honest_ones.filter(|n| deliver(*n, &honest)).count();
        assert!(
            flooded > 0 && taken == relays.len(),
            "ONE PUBLISHER FILLED THE RANK THROUGH HONEST PEERS: {flooded} of its {flood} submissions went in, then {taken} of {} honest ones relayed by the same peers",
            relays.len()
        );
    }

    /// A gateway's submissions replayed once the duplicate cache has forgotten
    /// them (300 s) are signed by the gateway and carry their old sequence
    /// numbers. They leave its budget whole: its new submissions are still
    /// all taken and relayed.
    #[test]
    fn a_replayed_submission_leaves_its_publishers_budget_whole() {
        let check = ShardMeshCheck::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let gateway = quil_p2p::PeerId::random();
        let started = 1_700_000_000_000_000_000u64;
        let now = std::time::Instant::now();
        let deliver = |at: std::time::Instant, n: u32| {
            let seqno = started + u64::from(n);
            check.verdict_at(at, Some(&gateway), Some(seqno), &topic, &submission(n)) == Accept
        };
        let sent = PUBLISHER_MESSAGES;
        let first = (0..sent).filter(|n| deliver(now, *n)).count();
        let later = now + Duration::from_secs(301);
        let replayed = (0..sent).filter(|n| deliver(later, *n)).count();
        let fresh = (sent..2 * sent).filter(|n| deliver(later, *n)).count();
        assert!(
            first == sent as usize && fresh == sent as usize,
            "REPLAY SPENT THE PUBLISHER'S BUDGET: {first} of its {sent} submissions taken, then {replayed} replays of them 301 s later, then {fresh} of its {sent} new ones"
        );
    }

    /// The bound the mesh budget sets on one publisher's flood that one honest
    /// peer relays into a rank that does not advance, such as a stalled
    /// shard's: the peer's share of the rank keeps room through seven
    /// windows of the flood and fills in the eighth. The flood uses each
    /// window's whole budget and allowances: numbers far below its highest
    /// while that is quiet, then new, reordered and stale ones.
    #[test]
    fn one_publishers_flood_through_one_peer_fills_its_share_in_eight_windows() {
        let check = ShardMeshCheck::default();
        let mempool = quil_engine::message_collector::MessageCollector::new();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let relay = quil_p2p::PeerId::random().to_bytes();
        let flooder = quil_p2p::PeerId::random();
        let honest = quil_p2p::PeerId::random();
        let started = std::time::Instant::now();
        let mut next = 0u32;
        let mut deliver = |at: std::time::Instant, publisher: &quil_p2p::PeerId, seqno: u64| {
            next += 1;
            let data = submission(next);
            check.verdict_at(at, Some(publisher), Some(seqno), &topic, &data) == Accept
                && mempool.add_message_newest_by(data, &relay)
        };
        let mut room_after = Vec::new();
        for window in 0..8u32 {
            let at = started + PUBLISHER_WINDOW * window;
            let base = (1u64 << 40) + u64::from(window) * 2 * SEEN_SPAN;
            for n in 0..2 * STALE_MESSAGES {
                deliver(at, &flooder, (1 << 30) + u64::from(window * 2048 + n));
            }
            for n in 0..PUBLISHER_MESSAGES + 1 {
                deliver(at, &flooder, base + 2 * u64::from(n));
            }
            for n in 0..PUBLISHER_MESSAGES {
                deliver(at, &flooder, base + 2 * u64::from(n) + 1);
            }
            for n in 0..PUBLISHER_MESSAGES + 1 {
                deliver(at, &flooder, u64::from(window * 2048 + n));
            }
            room_after.push(deliver(at, &honest, u64::from(window) + 1));
        }
        assert!(
            room_after[..7].iter().all(|room| *room),
            "ONE PUBLISHER FILLED A PEER'S SHARE BEFORE EIGHT WINDOWS: room for an honest submission after each window {room_after:?}"
        );
        assert!(
            !room_after[7],
            "the share fills in the eighth window, as the budget's documentation states: {room_after:?}"
        );
    }

    /// One publisher's flood of shields of the largest live size, relayed by
    /// one peer into a rank that does not advance, leaves room in the peer's
    /// share for an honest shield through eight windows, as the flood of
    /// small submissions does by count through seven: a window takes five of
    /// its new, reordered and stale shields, a megabyte of all three kinds.
    /// One that replays old submissions too fills it sooner, as the next
    /// test shows.
    #[test]
    fn one_publishers_flood_of_shields_through_one_peer_leaves_room_for_eight_windows() {
        let check = ShardMeshCheck::default();
        let mempool = quil_engine::message_collector::MessageCollector::new();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let relay = quil_p2p::PeerId::random().to_bytes();
        let flooder = quil_p2p::PeerId::random();
        let honest = quil_p2p::PeerId::random();
        let started = std::time::Instant::now();
        let mut next = 0u32;
        let mut deliver = |at: std::time::Instant, publisher: &quil_p2p::PeerId, seqno: u64| {
            next += 1;
            let data = submission_of(next, LIVE_SHIELD);
            check.verdict_at(at, Some(publisher), Some(seqno), &topic, &data) == Accept
                && mempool.add_message_newest_by(data, &relay)
        };
        let (mut flooded, mut room) = (Vec::new(), Vec::new());
        for window in 0..8u32 {
            let at = started + PUBLISHER_WINDOW * window;
            let base = (1u64 << 40) + u64::from(window) * 2 * SEEN_SPAN;
            let new = (0..8).map(|n| base + 2 * n);
            let reordered = (0..7).map(|n| base + 2 * n + 1);
            let stale = (0..8).map(|n| u64::from(window) * 2048 + n);
            let seqnos = new.chain(reordered).chain(stale);
            flooded.push(seqnos.filter(|s| deliver(at, &flooder, *s)).count());
            if window >= 6 {
                room.push(deliver(at, &honest, u64::from(window)));
            }
        }
        assert!(
            room[0],
            "ONE PUBLISHER'S SHIELDS FILLED A PEER'S SHARE BEFORE EIGHT WINDOWS: no room for an honest shield after seven windows; shields of {LIVE_SHIELD} bytes taken each window {flooded:?}"
        );
        assert!(
            room[1] && flooded.iter().all(|n| *n == 5),
            "a window takes five shields and the share keeps room in the eighth: shields taken each window {flooded:?}, room {room:?}"
        );
    }

    /// The most a window takes of one publisher: its old submissions replayed
    /// before its new ones, once its highest number has not risen for a
    /// window, spend the stale and the restart allowances, then its new ones
    /// the rest of the budget. That is 1408 KiB, so the share of the one peer
    /// relaying them keeps room for an honest submission through five windows
    /// and fills in the sixth, as the budget's documentation states.
    #[test]
    fn the_most_a_window_takes_of_a_publisher_fills_a_peers_share_in_the_sixth() {
        const LEN: usize = 64 << 10;
        let check = ShardMeshCheck::default();
        let mempool = quil_engine::message_collector::MessageCollector::new();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let relay = quil_p2p::PeerId::random().to_bytes();
        let flooder = quil_p2p::PeerId::random();
        let honest = quil_p2p::PeerId::random();
        let started = std::time::Instant::now();
        let highest = 1u64 << 40;
        let first = submission(0);
        assert_eq!(
            check.verdict_at(started, Some(&flooder), Some(highest), &topic, &first),
            Accept
        );
        let mut next = 0u32;
        let mut deliver = |at: std::time::Instant, publisher: &quil_p2p::PeerId, seqno: u64| {
            next += 1;
            let data = submission_of(next, LEN);
            check.verdict_at(at, Some(publisher), Some(seqno), &topic, &data) == Accept
                && mempool.add_message_newest_by(data, &relay)
        };
        let (mut flooded, mut room) = (Vec::new(), Vec::new());
        for window in 1..=6u32 {
            let at = started + PUBLISHER_WINDOW * window;
            let old = (0..32).map(|n| u64::from(window) * 32 + n);
            let new = (0..32).map(|n| highest + u64::from(window) * 32 + n);
            let seqnos = old.chain(new);
            flooded.push(seqnos.filter(|s| deliver(at, &flooder, *s)).count());
            if window >= 5 {
                room.push(deliver(at, &honest, u64::from(window)));
            }
        }
        assert!(
            flooded[..5].iter().all(|n| *n * LEN == 1408 << 10),
            "WINDOW-MOST: a window takes 1408 KiB of a publisher: submissions of {LEN} bytes taken each window {flooded:?}"
        );
        assert_eq!(
            room,
            [true, false],
            "WINDOW-MOST-ROOM: room for an honest submission after the fifth and the sixth window; taken {flooded:?}"
        );
    }

    /// A gateway not seen for a window while a flood of fresh keys, each seen
    /// every few seconds, holds the publisher table full is no longer
    /// tracked. Its submissions replayed then spend no budget, since none
    /// knows which of its numbers were seen, so its new ones are all taken.
    #[test]
    fn a_full_table_never_charges_a_publisher_for_its_replays() {
        let check = ShardMeshCheck::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let gateway = quil_p2p::PeerId::random();
        let started = 1_700_000_000_000_000_000u64;
        let t0 = std::time::Instant::now();
        let sent = PUBLISHER_MESSAGES;
        let gateway_sends = |at: std::time::Instant, n: u32| {
            let seqno = started + u64::from(n);
            check.verdict_at(at, Some(&gateway), Some(seqno), &topic, &submission(n)) == Accept
        };
        let history = (0..2 * sent)
            .filter(|n| gateway_sends(t0 + PUBLISHER_WINDOW * (n / sent), *n))
            .count();
        let flood: Vec<quil_p2p::PeerId> = (1..MAX_PUBLISHERS)
            .map(|_| quil_p2p::PeerId::random())
            .collect();
        let data = submission(0);
        let flood_sends = |at: std::time::Instant, seqno: u64| {
            flood
                .iter()
                .filter(|key| check.verdict_at(at, Some(key), Some(seqno), &topic, &data) == Accept)
                .count()
        };
        let flooded = [
            flood_sends(t0, 1),
            flood_sends(t0 + Duration::from_secs(290), 2),
            flood_sends(t0 + Duration::from_secs(299), 3),
        ];
        assert!(
            history == 2 * sent as usize && flooded.iter().all(|n| *n == flood.len()),
            "the gateway's history and the flood are taken: {history}, {flooded:?}"
        );
        let at = t0 + Duration::from_secs(301);
        let newcomer = quil_p2p::PeerId::random();
        check.verdict_at(at, Some(&newcomer), Some(1), &topic, &data);
        let replayed = (0..sent).filter(|n| gateway_sends(at, *n)).count();
        let fresh = (2 * sent..3 * sent)
            .filter(|n| gateway_sends(at, *n))
            .count();
        assert!(
            fresh == sent as usize,
            "REPLAY SPENT AN UNTRACKED PUBLISHER'S BUDGET: with the table full, {replayed} of {sent} replays taken, then {fresh} of the gateway's {sent} new submissions"
        );
    }

    /// A gateway's entry pruned while the table was full is made again by a
    /// replay of its oldest submission a replayer holds. The gateway's next
    /// submission is then the highest seen of it, and its older ones the
    /// replayer holds lie just below, not seen there yet. Replayed a few
    /// shields at a time ahead of the gateway's new ones, window after
    /// window, they leave those all taken.
    #[test]
    fn replays_into_a_remade_entry_leave_new_submissions_taken() {
        let mut budgets = PublisherBudgets::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let gateway = quil_p2p::PeerId::random();
        let started = 1_700_000_000_000_000_000u64;
        let shield = 210_000;
        let (windows, per_window) = (4u32, 5u32);
        let held = 1 + windows * per_window;
        let t0 = std::time::Instant::now();
        let history = (0..held)
            .filter(|n| {
                let at = t0 + PUBLISHER_WINDOW * *n;
                budgets.taken(at, &gateway, &topic, Some(started + u64::from(*n)), shield)
            })
            .count();
        let last = t0 + PUBLISHER_WINDOW * (held - 1);
        for _ in 1..MAX_PUBLISHERS {
            budgets.taken(last, &quil_p2p::PeerId::random(), &topic, Some(1), 1);
        }
        let full = budgets.windows.len();
        let at = last + Duration::from_secs(301);
        budgets.taken(at, &quil_p2p::PeerId::random(), &topic, Some(1), 1);
        let key = (gateway, topic.clone());
        let pruned = !budgets.windows.contains_key(&key);
        let remade = budgets.taken(at, &gateway, &topic, Some(started), shield)
            && budgets.windows.contains_key(&key);
        assert!(
            history == held as usize && full == MAX_PUBLISHERS && pruned && remade,
            "the gateway's history is taken ({history} of {held}), the table full ({full}), its entry pruned ({pruned}) and made again by a replay ({remade})"
        );
        let next = started + u64::from(held);
        let first_new = at + PUBLISHER_WINDOW;
        let mut taken = vec![budgets.taken(first_new, &gateway, &topic, Some(next), shield)];
        let mut replayed = 0;
        for w in 0..windows {
            let now = at + PUBLISHER_WINDOW * (w + 2);
            for j in 0..per_window {
                let old = started + 1 + u64::from(w * per_window + j);
                replayed += usize::from(budgets.taken(now, &gateway, &topic, Some(old), shield));
            }
            let new = next + 1 + u64::from(w);
            taken.push(budgets.taken(now, &gateway, &topic, Some(new), shield));
        }
        assert!(
            taken.iter().all(|t| *t),
            "REPLAYS INTO A REMADE ENTRY IGNORED NEW SUBMISSIONS: the gateway's new shield taken each window {taken:?}, with {replayed} of {} held replays taken ahead of them",
            windows * per_window
        );
    }

    /// A publisher's submissions that reach a node out of order, through its
    /// application's topic and a shard's, gossip's later hops or IWANT, are
    /// taken apart from its stale allowance: with that spent by replays, a
    /// burst of the reorder allowance and one more on each of two topics,
    /// each delivered shuffled, is all taken.
    #[test]
    fn a_publishers_reordered_submissions_are_all_taken() {
        let check = ShardMeshCheck::default();
        let topics = [
            quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]),
            quil_engine::bitmasks::shard_dispatch_bitmask(&[8u8; 32]),
        ];
        let gateway = quil_p2p::PeerId::random();
        let started = 1_700_000_000_000_000_000u64;
        let t0 = std::time::Instant::now();
        let deliver = |at: std::time::Instant, n: u32| {
            let topic = &topics[n as usize % 2];
            let seqno = started + u64::from(n);
            check.verdict_at(at, Some(&gateway), Some(seqno), topic, &submission(n)) == Accept
        };
        let known = (0..2).filter(|n| deliver(t0, *n)).count();
        let at = t0 + PUBLISHER_WINDOW;
        let replays = (0..2 * STALE_MESSAGES)
            .filter(|n| deliver(at, n % 2))
            .count();
        let per_topic = REORDER_MESSAGES + 1;
        let reversed = (0..per_topic).rev().map(|i| 2 * i + 3);
        let strided = (0..per_topic).map(|i| 2 * ((i * 29) % per_topic) + 2);
        let taken = reversed.chain(strided).filter(|n| deliver(at, *n)).count();
        assert!(
            known == 2 && replays == 2 * STALE_MESSAGES as usize,
            "the first two are taken ({known}) and the replays spend the stale allowance ({replays})"
        );
        assert!(
            taken == 2 * per_topic as usize,
            "REORDERED SUBMISSIONS TAKEN AS STALE: {taken} of a burst of {} taken, one topic's half delivered in reverse and the other's shuffled",
            2 * per_topic
        );
    }

    /// A gateway's bursts of three shields of the largest live size, each
    /// delivered newest first as a faster path brings it ahead of the other
    /// two, are all taken window after window: a window's reorder allowance
    /// holds two such shields.
    #[test]
    fn a_gateways_reordered_shields_are_all_taken() {
        let check = ShardMeshCheck::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let gateway = quil_p2p::PeerId::random();
        let started = 1_700_000_000_000_000_000u64;
        let t0 = std::time::Instant::now();
        let deliver = |at: std::time::Instant, n: u32| {
            let data = submission_of(n, LIVE_SHIELD);
            let seqno = started + u64::from(n);
            check.verdict_at(at, Some(&gateway), Some(seqno), &topic, &data) == Accept
        };
        let known = deliver(t0, 0);
        let (windows, burst) = (4u32, 3u32);
        let mut taken = Vec::new();
        for w in 0..windows {
            let at = t0 + PUBLISHER_WINDOW * (w + 1);
            for i in (0..burst).rev() {
                taken.push(deliver(at, 1 + w * burst + i));
            }
        }
        assert!(known, "the gateway's first shield is taken");
        assert!(
            taken.iter().all(|t| *t),
            "REORDERED SHIELDS IGNORED: of bursts of {burst} shields of {LIVE_SHIELD} bytes, each newest first, taken {taken:?}"
        );
    }

    /// A gateway's burst of five shields of the largest live size in one
    /// window, in order, is taken whole and a sixth is ignored: a window
    /// takes a megabyte of a publisher's submissions ([`PUBLISHER_BYTES`]).
    #[test]
    fn a_gateways_five_shields_in_a_window_are_taken_and_a_sixth_ignored() {
        let check = ShardMeshCheck::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let gateway = quil_p2p::PeerId::random();
        let started = 1_700_000_000_000_000_000u64;
        let at = std::time::Instant::now();
        let taken: Vec<bool> = (0..6u32)
            .map(|n| {
                let data = submission_of(n, LIVE_SHIELD);
                let seqno = Some(started + u64::from(n));
                check.verdict_at(at, Some(&gateway), seqno, &topic, &data) == Accept
            })
            .collect();
        assert!(
            taken[..5].iter().all(|t| *t),
            "GATEWAY'S BURST OF SHIELDS IGNORED: of six shields of {LIVE_SHIELD} bytes in one window, in order, taken {taken:?}"
        );
        assert!(
            !taken[5],
            "a sixth shield is past the window's bytes: {taken:?}"
        );
    }

    /// A publisher's reordered shields held and replayed ahead of its new
    /// ones take at most two shields of a window, so its burst of three new
    /// shields that follows is taken whole.
    #[test]
    fn held_reordered_shields_leave_a_gateways_new_shields_taken() {
        let check = ShardMeshCheck::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let gateway = quil_p2p::PeerId::random();
        let started = 1_700_000_000_000_000_000u64;
        let t0 = std::time::Instant::now();
        let deliver = |at: std::time::Instant, n: u32| {
            let data = submission_of(n, LIVE_SHIELD);
            let seqno = Some(started + u64::from(n));
            check.verdict_at(at, Some(&gateway), seqno, &topic, &data) == Accept
        };
        let known = deliver(t0, 0) && deliver(t0, 10);
        let at = t0 + PUBLISHER_WINDOW;
        let replayed = (1..7).filter(|n| deliver(at, *n)).count();
        let new: Vec<bool> = (11..14).map(|n| deliver(at, n)).collect();
        assert!(known, "the gateway's first two shields are taken");
        assert!(
            new.iter().all(|t| *t) && replayed == 2,
            "HELD REORDERED SHIELDS IGNORED NEW ONES: {replayed} of 6 held shields taken, then the gateway's 3 new ones taken {new:?}"
        );
    }

    /// A window takes one submission over what its allowance has left, the
    /// first of its budget, and none over what gossip carries: a reordered
    /// or stale one over its allowance's bytes is ignored even as the first
    /// of its kind.
    #[test]
    fn a_window_takes_one_submission_over_its_bytes_whatever_its_number() {
        let mut budgets = PublisherBudgets::default();
        let publisher = quil_p2p::PeerId::random();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let now = std::time::Instant::now();
        let big = 2 << 20;
        let new = budgets.taken(now, &publisher, &topic, Some(100), big);
        let after = budgets.taken(now, &publisher, &topic, Some(102), 1);
        let reordered = budgets.taken(now, &publisher, &topic, Some(101), big);
        let stale = budgets.taken(now, &publisher, &topic, None, big);
        let later = now + PUBLISHER_WINDOW;
        let over = quil_p2p::protocol::MAX_MESSAGE_SIZE + 1;
        let over_gossip = budgets.taken(later, &publisher, &topic, Some(200), over);
        assert!(
            new && !after && !reordered && !stale && !over_gossip,
            "MORE THAN ONE SUBMISSION OVER ITS ALLOWANCE IN A WINDOW: of 2 MiB ones, new taken {new}, a byte after it {after}, reordered {reordered}, stale {stale}; one over 16 MiB first in a window taken {over_gossip}"
        );
    }

    /// This node paces its own shields as the mesh takes them: five in a
    /// window and a sixth refused, and those sent free their place at the
    /// span.
    #[test]
    fn own_shields_are_paced_at_five_and_freed_at_the_span() {
        let mut own = OwnSubmissions::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let t0 = std::time::Instant::now();
        let paced: Vec<bool> = (0..6).map(|_| own.admit(t0, &topic, LIVE_SHIELD)).collect();
        let freed = (0..5)
            .filter(|_| own.admit(t0 + OWN_SUBMISSION_SPAN, &topic, LIVE_SHIELD))
            .count();
        assert!(
            paced[..5].iter().all(|t| *t) && !paced[5] && freed == 5,
            "OWN SHIELDS PACED WRONG: of six shields at once taken {paced:?}; {freed} of five taken at the span"
        );
    }

    /// The mesh counts the submissions it ignores by the allowance that
    /// refused them, and the log names that allowance's caps: a window's
    /// flood one past the budget, two past the reorder allowance and three
    /// past the stale one is ignored as one, two and three of each.
    #[test]
    fn ignored_submissions_are_counted_by_the_allowance_that_refused_them() {
        let check = ShardMeshCheck::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let publisher = quil_p2p::PeerId::random();
        let at = std::time::Instant::now();
        let base = 1u64 << 40;
        let mut n = 0u32;
        let mut deliver = |seqno: Option<u64>| {
            n += 1;
            check.verdict_at(at, Some(&publisher), seqno, &topic, &submission(n)) == Accept
        };
        let new = (0..=u64::from(PUBLISHER_MESSAGES))
            .filter(|i| deliver(Some(base + 2 * i)))
            .count();
        let reordered = (0..u64::from(REORDER_MESSAGES) + 2)
            .filter(|i| deliver(Some(base + 2047 - 2 * i)))
            .count();
        let stale = (0..STALE_MESSAGES + 3).filter(|_| deliver(None)).count();
        let caps = [Number::New, Number::Reordered, Number::Stale].map(|k| k.allowance().1);
        assert_eq!(
            [new, reordered, stale],
            caps.map(|c| c as usize),
            "each allowance takes its own count"
        );
        let state = check.state.lock().unwrap();
        let ignored = [0, 1, 2].map(|k| state.flood.total[k] + state.behind.total[k]);
        assert!(
            ignored == [1, 2, 3],
            "IGNORED SUBMISSIONS NOT COUNTED BY ALLOWANCE: new, reordered and stale ignored {ignored:?}, not [1, 2, 3]"
        );
    }

    /// This module's lines at `level` (` WARN `, ` INFO `) holding `text`.
    fn mesh_lines(
        capture: &crate::util::log_capture::Capture,
        level: &str,
        text: &str,
    ) -> Vec<String> {
        let mut lines = capture.lines_with(level);
        lines.retain(|line| line.contains("networking") && line.contains(text));
        lines
    }

    /// A publisher's new submissions past its budget are a flood: the mesh
    /// warns once for the stretch, with the flood text, and logs no stale
    /// refusal for them.
    #[test]
    fn new_submissions_over_the_budget_warn_as_a_flood() {
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        let check = ShardMeshCheck::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let publisher = quil_p2p::PeerId::random();
        let at = std::time::Instant::now();
        let base = 1u64 << 40;
        let taken = (0..=PUBLISHER_MESSAGES + 1)
            .filter(|n| {
                let seqno = Some(base + u64::from(*n));
                check.verdict_at(at, Some(&publisher), seqno, &topic, &submission(*n)) == Accept
            })
            .count();
        let flood = mesh_lines(&capture, " WARN ", "over its budget");
        let behind = mesh_lines(&capture, "", "below its newest");
        let latest = format!("seqno={}", base + u64::from(PUBLISHER_MESSAGES));
        assert!(
            taken == PUBLISHER_MESSAGES as usize
                && flood.len() == 1
                && flood[0].contains(&latest)
                && behind.is_empty(),
            "A FLOOD OF NEW SUBMISSIONS NOT WARNED AS ONE: {taken} taken, flood warns {flood:?}, stale lines {behind:?}"
        );
    }

    /// One stale submission over the stale allowance's bytes is refused on
    /// its own and is no flood: the mesh logs it at info, not warn, with
    /// its bytes, its number and the highest seen, and takes the
    /// publisher's next new one.
    #[test]
    fn one_stale_submission_over_its_bytes_logs_at_info_with_its_number() {
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        let check = ShardMeshCheck::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let publisher = quil_p2p::PeerId::random();
        let at = std::time::Instant::now();
        let base = 1u64 << 40;
        let deliver = |seqno: u64, data: &[u8]| {
            check.verdict_at(at, Some(&publisher), Some(seqno), &topic, data) == Accept
        };
        let first = deliver(base, &submission(0));
        let len = STALE_BYTES + 1;
        let stale = deliver(base, &submission_of(1, len));
        let next = deliver(base + 1, &submission(2));
        let warns = mesh_lines(&capture, " WARN ", "gossip mesh");
        let infos = mesh_lines(&capture, " INFO ", "below its newest");
        let fields = [
            "allowance=\"stale\"".to_owned(),
            "ignored_stale=1".to_owned(),
            format!("len={len}"),
            format!("seqno={base}"),
            format!("highest={base}"),
        ];
        assert!(
            first
                && !stale
                && next
                && warns.is_empty()
                && infos.len() == 1
                && fields.iter().all(|f| infos[0].contains(f.as_str())),
            "ONE STALE SUBMISSION NOT LOGGED AT INFO WITH ITS NUMBER: taken {first}, {stale}, {next}; warns {warns:?}; info lines {infos:?}, wanted {fields:?}"
        );
    }

    /// A flood just after a stale refusal warns at once, and each stretch
    /// ends on its own: the stale one's end, while the flood lasts, does not
    /// read as the flood's.
    #[test]
    fn a_stale_stretch_neither_delays_a_floods_warn_nor_ends_it() {
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        let check = ShardMeshCheck::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let publisher = quil_p2p::PeerId::random();
        let start = std::time::Instant::now();
        let base = 1u64 << 40;
        let deliver = |secs: u64, seqno: u64, data: &[u8]| {
            let at = start + Duration::from_secs(secs);
            check.verdict_at(at, Some(&publisher), Some(seqno), &topic, data) == Accept
        };
        // New submissions at `secs`, one past the budget: how many are taken.
        let mut newest = base;
        let mut flood = |secs: u64| {
            (0..=PUBLISHER_MESSAGES)
                .filter(|n| {
                    newest += 1;
                    deliver(secs, newest, &submission(*n))
                })
                .count()
        };
        let first = deliver(0, base, &submission(0));
        let stale = deliver(0, base, &submission_of(1, STALE_BYTES + 1));
        let stale_lines = mesh_lines(&capture, " INFO ", "below its newest").len();

        let mut taken = vec![flood(30)];
        let warns = mesh_lines(&capture, " WARN ", "over its budget");
        assert!(
            first && !stale && stale_lines == 1 && warns.len() == 1,
            "A STALE REFUSAL DELAYED A FLOOD'S WARN: taken {first}, {stale}; stale lines {stale_lines}; flood warns 30 s later {warns:?}"
        );

        // The flood goes on past the stale stretch's end.
        taken.extend([flood(50), flood(61)]);
        let ends = mesh_lines(&capture, "", " again");
        assert!(
            taken == [PUBLISHER_MESSAGES as usize; 3]
                && ends.len() == 1
                && ends[0].contains("numbered below its newest")
                && ends[0].contains("ignored_stale=1")
                && !ends[0].contains("ignored_new"),
            "A STALE STRETCH'S END NOT ITS OWN DURING A FLOOD: taken {taken:?}, ends {ends:?}"
        );

        let after = deliver(121, base + (1 << 20), &submission(0));
        let ends = mesh_lines(&capture, "", " again");
        assert!(
            after
                && ends.len() == 2
                && ends[1].contains("new shard submissions within its budget")
                && ends[1].contains("ignored_new=3")
                && !ends[1].contains("ignored_stale"),
            "A FLOOD'S END NOT ITS OWN: taken {after}, ends {ends:?}"
        );
    }

    /// The numbers seen of a publisher on a topic sort each number as the set
    /// of all those seen does, after jumps within a word, across words and
    /// past the span.
    #[test]
    fn seen_numbers_sort_each_number_as_the_set_of_those_seen_does() {
        use std::collections::BTreeSet;
        let reference = |seen: &BTreeSet<u64>, seqno: u64| match (seen.first(), seen.last()) {
            (Some(_), Some(highest)) if seqno > *highest => Number::New,
            (Some(first), Some(highest))
                if seqno < *first || highest - seqno > SEEN_SPAN || seen.contains(&seqno) =>
            {
                Number::Stale
            }
            (Some(_), Some(_)) => Number::Reordered,
            _ => Number::New,
        };
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut random = move |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };
        assert_eq!(SEEN_SPAN, 2048, "the jumps straddle a word and the span");
        let jumps = [1, 2, 63, 64, 65, 127, 128, 129, 700, 2047, 2048, 2049, 5000];
        let mut highest = 1u64 << 40;
        let mut probes = vec![highest];
        for round in 0..400 {
            highest += jumps[round % jumps.len()];
            probes.push(highest);
            probes.extend((0..16).map(|_| highest - random(SEEN_SPAN + 3)));
        }
        let mut numbers = SeenNumbers::default();
        let mut seen = BTreeSet::new();
        let mut sorted = [0usize; 3];
        let mut wrong = Vec::new();
        for seqno in probes {
            let expected = reference(&seen, seqno);
            let got = numbers.record(Some(seqno));
            if expected != Number::Stale {
                seen.insert(seqno);
            }
            sorted[got as usize] += 1;
            if got != expected && wrong.len() < 8 {
                wrong.push((seqno, got, expected));
            }
        }
        let unnumbered = numbers.record(None);
        assert!(
            wrong.is_empty() && unnumbered == Number::Stale && sorted.iter().all(|n| *n > 0),
            "SEEN NUMBERS SORT A NUMBER WRONG: (number, sorted, expected) {wrong:?}; unnumbered {unnumbered:?}; new, reordered and stale {sorted:?}"
        );
    }

    /// Two processes signing with one identity on one topic: the one started
    /// later numbers far above the other, so each window the earlier one's
    /// submissions there get only the stale allowance while the later one's
    /// are all taken; on a topic only the earlier one uses, it keeps its
    /// budget.
    #[test]
    fn of_two_processes_of_one_identity_the_earlier_is_stale_on_a_shared_topic() {
        let check = ShardMeshCheck::default();
        let shared = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let alone = quil_engine::bitmasks::shard_dispatch_bitmask(&[8u8; 32]);
        let identity = quil_p2p::PeerId::random();
        let earlier = 1_700_000_000_000_000_000u64;
        let later = earlier + 3_600_000_000_000;
        let t0 = std::time::Instant::now();
        let mut next = 0u32;
        let mut deliver = |at: std::time::Instant, topic: &[u8], seqno: u64| {
            next += 1;
            let data = submission(next);
            usize::from(check.verdict_at(at, Some(&identity), Some(seqno), topic, &data) == Accept)
        };
        let half = PUBLISHER_MESSAGES / 2;
        let mut each_window = Vec::new();
        for window in 0..2u32 {
            let at = t0 + PUBLISHER_WINDOW * window;
            let mut taken = (0, 0, 0);
            for i in 0..half {
                let k = u64::from(window * PUBLISHER_MESSAGES + i);
                taken.0 += deliver(at, &shared, later + k);
                taken.1 += deliver(at, &shared, earlier + 2 * k);
                taken.2 += deliver(at, &alone, earlier + 2 * k + 1);
            }
            each_window.push(taken);
        }
        let expected = (half as usize, STALE_MESSAGES as usize, half as usize);
        assert!(
            each_window.iter().all(|taken| *taken == expected),
            "SIBLING PROCESSES OF ONE IDENTITY NOT AS DOCUMENTED: taken each window (later on the shared topic, earlier there, earlier alone) {each_window:?}, expected {expected:?}"
        );
    }

    /// A publisher whose numbers fall far below its highest, as a process
    /// restarted with its clock stepped back numbers them, has its shields
    /// taken once nothing above that highest came for a window, though it
    /// kept sending meanwhile, and so on in the windows after.
    #[test]
    fn a_publisher_restarted_below_its_numbers_has_its_shields_taken_after_a_window() {
        let check = ShardMeshCheck::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let gateway = quil_p2p::PeerId::random();
        let t0 = std::time::Instant::now();
        let deliver = |secs: u64, seqno: u64, n: u32| {
            let at = t0 + Duration::from_secs(secs);
            let data = submission_of(n, LIVE_SHIELD);
            check.verdict_at(at, Some(&gateway), Some(seqno), &topic, &data) == Accept
        };
        let restarted = 1_000_000_000u64;
        let before = deliver(0, 1_000_000_000_000, 0);
        let within = deliver(5, restarted, 1);
        let window = PUBLISHER_WINDOW.as_secs();
        let after: Vec<bool> = (0..4u32)
            .map(|n| {
                let secs = window + 1 + u64::from(n) * window / 2;
                deliver(secs, restarted + 1 + u64::from(n), 2 + n)
            })
            .collect();
        assert!(
            before && !within,
            "the shield before the restart is taken ({before}), one numbered far below it within a window is not ({within})"
        );
        assert!(
            after.iter().all(|taken| *taken),
            "RESTARTED PUBLISHER HELD TO ITS STALE ALLOWANCE: its shields numbered below its last run's, from a window after that run's last, taken {after:?}"
        );
    }

    /// A quiet publisher's submissions of long ago, numbered far below its
    /// highest and replayed after a window, leave its budget whole: its new
    /// submissions are all taken, and so is a burst of three new shields
    /// after replayed ones.
    #[test]
    fn replays_from_far_below_a_quiet_publishers_highest_leave_its_budget_whole() {
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let old = 1_700_000_000_000_000_000u64;
        let highest = old + 3_600_000_000_000;
        let t0 = std::time::Instant::now();
        let later = t0 + Duration::from_secs(301);
        let run = |replays: u32, fresh: u32, len: usize| {
            let mut budgets = PublisherBudgets::default();
            let gateway = quil_p2p::PeerId::random();
            assert!(budgets.taken(t0, &gateway, &topic, Some(highest), len));
            let mut sent = |base: u64, count: u32| {
                (1..=u64::from(count))
                    .filter(|n| budgets.taken(later, &gateway, &topic, Some(base + n), len))
                    .count()
            };
            (sent(old, replays), sent(highest, fresh))
        };
        let (replayed, small) = run(PUBLISHER_MESSAGES, PUBLISHER_MESSAGES, 1);
        let (replayed_shields, shields) = run(8, 3, LIVE_SHIELD);
        assert!(
            small == PUBLISHER_MESSAGES as usize && shields == 3,
            "REPLAYS FROM FAR BELOW SPENT A QUIET PUBLISHER'S BUDGET: after {replayed} replays taken, {small} of its {PUBLISHER_MESSAGES} new submissions; after {replayed_shields} replayed shields taken, {shields} of its 3 new ones"
        );
    }

    /// Old shields replayed to a publisher quiet for a window take nothing
    /// from its next burst: three new shields delivered newest first are all
    /// taken, and so are five in order.
    #[test]
    fn replays_to_a_quiet_publisher_leave_its_next_burst_of_shields_taken() {
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let old = 1_700_000_000_000_000_000u64;
        let highest = old + 3_600_000_000_000;
        let t0 = std::time::Instant::now();
        let run = |burst: &[u64]| {
            let mut budgets = PublisherBudgets::default();
            let gateway = quil_p2p::PeerId::random();
            let first = budgets.taken(t0, &gateway, &topic, Some(highest), LIVE_SHIELD);
            assert!(first, "the publisher's first shield is taken");
            let at = t0 + PUBLISHER_WINDOW;
            for n in 1..=2 {
                budgets.taken(at, &gateway, &topic, Some(old + n), LIVE_SHIELD);
            }
            let sent = burst.iter().map(|n| highest + n);
            sent.map(|seqno| budgets.taken(at, &gateway, &topic, Some(seqno), LIVE_SHIELD))
                .collect::<Vec<bool>>()
        };
        let newest_first = run(&[3, 2, 1]);
        let in_order = run(&[1, 2, 3, 4, 5]);
        assert!(
            newest_first.iter().all(|taken| *taken),
            "REPLAYS SPENT A PUBLISHER'S REORDER ALLOWANCE: after two replayed shields, its burst of three newest first taken {newest_first:?}"
        );
        assert!(
            in_order.iter().all(|taken| *taken),
            "REPLAYS SPENT A PUBLISHER'S WINDOW: after two replayed shields, its five in order taken {in_order:?}"
        );
    }

    /// An old shield replayed after a publisher restarted far below its
    /// highest, numbered between the two, does not hold the publisher's next
    /// ones back: two are taken in the window after.
    #[test]
    fn a_replay_above_a_restarted_publishers_numbers_leaves_its_shields_taken() {
        let mut budgets = PublisherBudgets::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let gateway = quil_p2p::PeerId::random();
        let t0 = std::time::Instant::now();
        let mut deliver = |secs: u64, seqno: u64| {
            let at = t0 + Duration::from_secs(secs);
            budgets.taken(at, &gateway, &topic, Some(seqno), LIVE_SHIELD)
        };
        let (restarted, highest) = (1_000_000_000u64, 1_000_000_000_000u64);
        let before = deliver(0, highest);
        let first = deliver(11, restarted);
        deliver(16, highest / 2);
        let after = [deliver(21, restarted + 1), deliver(22, restarted + 2)];
        assert!(before, "the shield before the restart is taken");
        assert!(
            first && after == [true; 2],
            "A REPLAY HELD BACK A RESTARTED PUBLISHER: its first shield after the restart taken {first}, then, after a replay numbered above it, its next two {after:?}"
        );
    }

    /// A publisher whose highest rises within every window, its old shields
    /// replayed ahead of each of its bursts, has every new and reordered
    /// shield taken; of the replays only two are, before its highest first
    /// rises again.
    #[test]
    fn replays_to_a_live_publisher_are_stale_and_leave_its_shields_taken() {
        let mut budgets = PublisherBudgets::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let gateway = quil_p2p::PeerId::random();
        let old = 1_700_000_000_000_000_000u64;
        let started = old + 3_600_000_000_000;
        let t0 = std::time::Instant::now();
        let mut deliver = |secs: u64, seqno: u64| {
            let at = t0 + Duration::from_secs(secs);
            budgets.taken(at, &gateway, &topic, Some(seqno), LIVE_SHIELD)
        };
        assert!(deliver(0, started), "the publisher's first shield is taken");
        let (mut own, mut replayed) = (Vec::new(), Vec::new());
        for step in 0..8u64 {
            let secs = 10 + 5 * step;
            let replays = (1..=3).filter(|n| deliver(secs, old + 3 * step + n));
            replayed.push(replays.count());
            own.push([2, 1].map(|n| deliver(secs, started + 2 * step + n)));
        }
        assert!(
            own.iter().all(|taken| *taken == [true; 2]),
            "REPLAYS HELD BACK A LIVE PUBLISHER: its bursts of two shields, each newest first after replays, taken {own:?}"
        );
        assert!(
            replayed[0] <= 2 && replayed[1..].iter().all(|taken| *taken == 0),
            "REPLAYS TAKEN WHILE A PUBLISHER'S HIGHEST ROSE: old shields taken ahead of each burst {replayed:?}"
        );
    }

    /// The log names the allowance that last refused a submission numbered
    /// far below its publisher's highest: the stale one while the highest
    /// rises, the restart one, with its caps, once that is quiet.
    #[test]
    fn a_refused_far_submission_is_logged_by_the_allowance_that_refused_it() {
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let t0 = std::time::Instant::now();
        let refused_after = |secs: u64| {
            let check = ShardMeshCheck::default();
            let publisher = quil_p2p::PeerId::random();
            let deliver = |secs: u64, seqno: u64, n: u32| {
                let at = t0 + Duration::from_secs(secs);
                let data = submission_of(n, LIVE_SHIELD);
                check.verdict_at(at, Some(&publisher), Some(seqno), &topic, &data) == Accept
            };
            assert!(deliver(0, 1 << 40, 0), "the first shield is taken");
            (1..=3)
                .filter(|n| !deliver(secs, u64::from(*n), *n))
                .count()
        };
        let refused = [refused_after(5), refused_after(10)];
        let lines = mesh_lines(&capture, " INFO ", "below its newest");
        assert!(
            refused == [3, 1]
                && lines.len() == 2
                && lines[0].contains("allowance=\"stale\"")
                && lines[1].contains("allowance=\"restart\"")
                && lines[1].contains("max_messages=16 max_bytes=393216"),
            "A FAR SUBMISSION'S REFUSAL MISNAMED: of three far shields refused while the highest rises and once it is quiet {refused:?}, lines {lines:?}"
        );
    }

    /// The end of a stretch of submissions taken without a budget is not
    /// logged while the publisher table is still full, however long none
    /// came; it is once the table has room.
    #[test]
    fn a_full_publisher_table_is_not_reported_to_have_room() {
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        let check = ShardMeshCheck::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let data = submission(0);
        let t0 = std::time::Instant::now();
        let send = |secs: u64, seqno: u64, publisher: &quil_p2p::PeerId| {
            let at = t0 + Duration::from_secs(secs);
            check.verdict_at(at, Some(publisher), Some(seqno), &topic, &data) == Accept
        };
        let table: Vec<quil_p2p::PeerId> = (0..MAX_PUBLISHERS)
            .map(|_| quil_p2p::PeerId::random())
            .collect();
        let newcomer = |secs: u64| send(secs, 1, &quil_p2p::PeerId::random());
        let ends = || mesh_lines(&capture, " INFO ", "has room again").len();
        let taken =
            table.iter().all(|key| send(0, 1, key)) && newcomer(1) && send(70, 2, &table[0]);
        let while_full = ends();
        let taken = taken && newcomer(130);
        assert!(taken, "every submission is taken");
        assert!(
            while_full == 0,
            "ROOM REPORTED WHILE THE PUBLISHER TABLE IS FULL: {while_full} lines"
        );
        assert!(
            ends() == 1,
            "NO END REPORTED ONCE THE PUBLISHER TABLE HAS ROOM: {} lines",
            ends()
        );
    }

    /// While the publisher table is full, submissions taken without a budget
    /// are reported: a line at the start, one a minute with the count since
    /// the last, and one once the table has had room for a minute.
    #[test]
    fn submissions_taken_without_a_budget_are_reported_until_the_table_has_room() {
        #[derive(Clone, Default)]
        struct Lines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let check = ShardMeshCheck::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let data = submission(0);
        let t0 = std::time::Instant::now();
        let send = |secs: u64, seqno: u64, publisher: &quil_p2p::PeerId| {
            let at = t0 + Duration::from_secs(secs);
            check.verdict_at(at, Some(publisher), Some(seqno), &topic, &data) == Accept
        };
        let table: Vec<quil_p2p::PeerId> = (0..MAX_PUBLISHERS)
            .map(|_| quil_p2p::PeerId::random())
            .collect();
        let newcomer = |secs: u64| send(secs, 1, &quil_p2p::PeerId::random());
        let taken = tracing::subscriber::with_default(subscriber, || {
            table.iter().all(|key| send(0, 1, key))
                && (0..3).all(|_| newcomer(1))
                && table.iter().all(|key| send(55, 2, key))
                && newcomer(61)
                && newcomer(130)
        });
        let logged = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
        let reported: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("publisher table"))
            .collect();
        assert!(taken, "every submission is taken");
        assert!(
            reported.len() == 3
                && reported[0].contains("WARN")
                && reported[0].contains(" unbudgeted=1 ")
                && reported[1].contains("WARN")
                && reported[1].contains(" unbudgeted=3 ")
                && reported[2].contains("INFO")
                && reported[2].contains(" unbudgeted=4 "),
            "SUBMISSIONS TAKEN WITHOUT A BUDGET UNREPORTED: three at 1 s, one at 61 s and room from 130 s logged {reported:#?}"
        );
    }

    /// This node's own submissions on a topic are paced by the budget over a
    /// window and a delivery margin: past the budget one is refused until the
    /// span after the first has passed, and one counted but not sent frees
    /// its place at once.
    #[test]
    fn own_submissions_free_their_place_at_the_span_and_when_unsent() {
        let mut own = OwnSubmissions::default();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let t0 = std::time::Instant::now();
        let counted = (0..PUBLISHER_MESSAGES)
            .filter(|_| own.admit(t0, &topic, 1))
            .count();
        let after_a_window = own.admit(t0 + PUBLISHER_WINDOW, &topic, 1);
        let before_span = t0 + OWN_SUBMISSION_SPAN - Duration::from_millis(1);
        let just_before = own.admit(before_span, &topic, 1);
        own.unsent(t0, &topic, 1);
        let after_unsent = own.admit(before_span, &topic, 1);
        let at_span = (0..PUBLISHER_MESSAGES)
            .filter(|_| own.admit(t0 + OWN_SUBMISSION_SPAN, &topic, 1))
            .count();
        assert!(
            counted == PUBLISHER_MESSAGES as usize
                && !after_a_window
                && !just_before
                && after_unsent
                && at_span == PUBLISHER_MESSAGES as usize - 1,
            "OWN SUBMISSION PACE WRONG AT ITS EDGES: {counted} counted; taken a window later {after_a_window}, just before the span {just_before}, after one unsent {after_unsent}; {at_span} taken at the span"
        );
    }

    /// A submission of this node's over what gossip carries is refused not to
    /// retry even while its budget is full, and leaves the budget as it was:
    /// a refusal to retry it would ask for resends no node ever takes.
    #[test]
    fn an_own_submission_over_gossip_at_its_budget_is_too_large_and_uncounted() {
        let topic = quil_engine::bitmasks::app_prover_bitmask(&[0x49u8; 32]);
        let full = own_submission_counted(&topic, PUBLISHER_BYTES);
        let held = || OWN_SUBMISSIONS.lock().unwrap().topics.get(&topic).cloned();
        let before = held();
        let over = own_submission_counted(&topic, quil_p2p::protocol::MAX_MESSAGE_SIZE + 1);
        let after = held();
        assert!(
            full.is_ok()
                && over
                    .as_ref()
                    .is_err_and(|refusal| !refusal.retry && refusal.reason.contains("too large"))
                && before.as_ref().is_some_and(|sent| sent.len() == 1)
                && after == before,
            "OVERSIZED OWN SUBMISSION REFUSED AS OVER BUDGET: a full budget {full:?}, then one over gossip got {over:?}; held before {before:?}, after {after:?}"
        );
    }

    /// This node sends its own submission over the budget's bytes when
    /// nothing else on its topic was sent in the span, as the mesh takes a
    /// window's first whatever its size: 2 MiB on an empty span is taken and
    /// then holds the span alone; after a byte it waits until the span has
    /// passed. Up to what gossip carries is taken, a byte more never.
    #[test]
    fn an_own_submission_over_its_bytes_goes_out_alone_in_a_span() {
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let big = 2 << 20;
        let t0 = std::time::Instant::now();
        let mut own = OwnSubmissions::default();
        let empty = own.admit(t0, &topic, big);
        let byte_after = own.admit(t0, &topic, 1);
        let mut own = OwnSubmissions::default();
        let byte = own.admit(t0, &topic, 1);
        let at_once = own.admit(t0, &topic, big);
        let before_span = t0 + OWN_SUBMISSION_SPAN - Duration::from_millis(1);
        let just_before = own.admit(before_span, &topic, big);
        let at_span = own.admit(t0 + OWN_SUBMISSION_SPAN, &topic, big);
        let max = quil_engine::message_collector::MAX_SUBMISSION_BYTES;
        let gossip = OwnSubmissions::default().admit(t0, &topic, max);
        let over = OwnSubmissions::default().admit(t0, &topic, max + 1);
        assert!(
            empty && !byte_after && byte && !at_once && !just_before && at_span && gossip && !over,
            "OWN SUBMISSION OVER ITS BYTES REFUSED ON A QUIET SPAN: 2 MiB on an empty span taken {empty}, a byte after it {byte_after}; after a byte, 2 MiB at once {at_once}, 1 ms before the span {just_before}, at the span {at_span}; {max} bytes on an empty span {gossip}, a byte more {over}"
        );
    }

    /// A publisher's budget takes its first submission of a window whatever
    /// its size, then bounds what follows by count and bytes, and a new
    /// window renews it.
    #[test]
    fn a_publishers_budget_takes_its_first_submission_whatever_its_size() {
        let mut budgets = PublisherBudgets::default();
        let publisher = quil_p2p::PeerId::random();
        let topic = quil_engine::bitmasks::shard_dispatch_bitmask(&[7u8; 32]);
        let now = std::time::Instant::now();
        let big = 12 << 20;
        let first = budgets.taken(now, &publisher, &topic, Some(1), big);
        let second = budgets.taken(now, &publisher, &topic, Some(2), 1);
        let renewed = budgets.taken(now + PUBLISHER_WINDOW, &publisher, &topic, Some(3), big);
        assert!(
            first && !second && renewed,
            "BIG SUBMISSION REFUSED AT THE MESH: a 12 MiB first submission taken {first}, a byte after it {second}, a 12 MiB one a window later {renewed}"
        );
        let later = now + 2 * PUBLISHER_WINDOW;
        let taken = (0..PUBLISHER_MESSAGES + 1)
            .filter(|n| budgets.taken(later, &publisher, &topic, Some(u64::from(*n) + 10), 1))
            .count();
        assert_eq!(
            taken, PUBLISHER_MESSAGES as usize,
            "a window takes its count"
        );
        let other = quil_p2p::PeerId::random();
        assert!(
            budgets.taken(later, &other, &topic, Some(1), 1),
            "another publisher is taken"
        );
    }

    /// Shard CW transmissions of every framing a release sends are forwarded;
    /// malformed ones and unknown channels are dropped without penalty, and
    /// other topics are unaffected.
    #[test]
    fn shard_cw_transmissions_are_checked_at_the_mesh() {
        let filter = [7u8; 32];
        let topic = quil_engine::bitmasks::shard_cw_bitmask(&filter);
        let vote = b"vote bytes";
        for channel in 0..=quil_engine::cw_app_seams::CW_APP_BLOCK_CHANNEL {
            let framed = quil_engine::bitmasks::shard_cw_frame_payload(channel, vote);
            assert_eq!(shard_gossip_verdict(&topic, &framed), Accept);
            let addressed =
                quil_engine::bitmasks::shard_cw_frame_for(channel, vote, &[vec![1; 897]]);
            assert_eq!(shard_gossip_verdict(&topic, &addressed), Accept);
            let mut legacy = vec![channel as u8];
            legacy.extend_from_slice(vote);
            assert_eq!(shard_gossip_verdict(&topic, &legacy), Accept);
        }
        let unknown = quil_engine::bitmasks::shard_cw_frame_payload(4, vote);
        assert_eq!(shard_gossip_verdict(&topic, &unknown), Ignore);
        assert_eq!(shard_gossip_verdict(&topic, &[]), Ignore);
        assert_eq!(shard_gossip_verdict(&topic, &[0x80, 1, 2]), Ignore);
        assert_eq!(shard_gossip_verdict(&topic, &[0]), Ignore);
        let frame_topic = quil_engine::bitmasks::shard_frame_bitmask(&filter);
        assert_eq!(shard_gossip_verdict(&frame_topic, &[]), Accept);
        assert_eq!(shard_gossip_verdict(&[0x01; 33], b"anything"), Ignore);
    }

    /// The legacy shard consensus topic is dropped at the mesh without
    /// penalty, whatever it carries; the other shard topics are unaffected.
    #[test]
    fn legacy_shard_consensus_gossip_is_ignored_at_the_mesh() {
        let filter = [7u8; 32];
        let consensus = quil_engine::bitmasks::shard_consensus_bitmask(&filter);
        assert_eq!(shard_topic(&consensus), Some(ShardTopic::Consensus));
        for data in [&b""[..], &b"vote"[..], &[0x80u8; 64][..]] {
            assert_eq!(shard_gossip_verdict(&consensus, data), Ignore);
        }
        let frame_topic = quil_engine::bitmasks::shard_frame_bitmask(&filter);
        assert_eq!(shard_gossip_verdict(&frame_topic, b"vote"), Accept);
        for topic in [
            quil_engine::bitmasks::shard_dispatch_bitmask(&filter),
            quil_engine::bitmasks::app_prover_bitmask(&filter),
        ] {
            assert_eq!(shard_gossip_verdict(&topic, &submission(1)), Accept);
        }
    }

    /// On a shard dispatch or submission topic the mesh forwards a message
    /// bundle a leader can propose, and drops anything else: without penalty
    /// before the strict shard gossip epoch, rejected from it. The other shard
    /// topics are unaffected.
    #[test]
    fn shard_submissions_are_checked_at_the_mesh() {
        let filter = [7u8; 32];
        for topic in [
            quil_engine::bitmasks::shard_dispatch_bitmask(&filter),
            quil_engine::bitmasks::app_prover_bitmask(&filter),
        ] {
            for strict in [false, true] {
                assert_eq!(
                    shard_gossip_verdict_when(&topic, &submission(1), strict),
                    Accept
                );
                for junk in undecodable_submissions(1) {
                    assert_eq!(
                        shard_gossip_verdict_when(&topic, &junk, strict),
                        if strict { Reject } else { Ignore },
                        "{} on {}",
                        hex::encode(&junk),
                        hex::encode(&topic)
                    );
                }
            }
        }
        let frame_topic = quil_engine::bitmasks::shard_frame_bitmask(&filter);
        assert_eq!(shard_gossip_verdict_when(&frame_topic, &[], true), Accept);
        let consensus = quil_engine::bitmasks::shard_consensus_bitmask(&filter);
        assert_eq!(
            shard_gossip_verdict_when(&consensus, &submission(1), true),
            Ignore
        );
    }

    /// A bundle of `requests` zero-length requests.
    fn bundle_of(requests: usize) -> Vec<u8> {
        quil_execution::message_envelope::CanonicalMessageBundle {
            requests: vec![None; requests],
            timestamp: 1,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// On a shard dispatch or submission topic the mesh forwards the
    /// largest bundle a leader proposes. One past it but within a frame's
    /// bound, which releases before that bound forward, is dropped without
    /// penalty even under strict shard gossip; one past a frame's bound is
    /// rejected there.
    #[test]
    fn bundles_no_leader_proposes_are_ignored_at_the_mesh() {
        use quil_engine::frame_bound::{MAX_APP_FRAME_ITEMS, MAX_COLLECTED_ITEMS};
        let filter = [7u8; 32];
        for topic in [
            quil_engine::bitmasks::shard_dispatch_bitmask(&filter),
            quil_engine::bitmasks::app_prover_bitmask(&filter),
        ] {
            for strict in [false, true] {
                let verdict =
                    |requests| shard_gossip_verdict_when(&topic, &bundle_of(requests), strict);
                assert_eq!(verdict(MAX_COLLECTED_ITEMS - 1), Accept);
                for requests in [MAX_COLLECTED_ITEMS, MAX_APP_FRAME_ITEMS - 1] {
                    assert_eq!(
                        verdict(requests),
                        Ignore,
                        "OLD-RELEASES-FORWARD: a bundle of {requests} requests, strict {strict}"
                    );
                }
                assert_eq!(
                    verdict(MAX_APP_FRAME_ITEMS),
                    if strict { Reject } else { Ignore }
                );
            }
        }
    }

    /// Class guard: every topic a node subscribes has a mesh check. Each
    /// global topic gets its own ([`global_topics`], registered by
    /// [`register_mesh_checks`]). Every shard topic a master, an archive or a
    /// standalone worker subscribes is of a kind [`shard_topic`] names, for the
    /// fallback, and junk on it is forwarded only for the kinds whose check is
    /// left to their reader: a shard frame (its full verification) and an
    /// archive's bulk subscriptions. A topic of a new kind fails here until it
    /// gets a check.
    #[test]
    fn every_subscribed_topic_has_a_mesh_check() {
        let filter = [7u8; 32];
        let master: Vec<Vec<u8>> = super::super::worker_manager::shard_topics(&filter)
            .into_iter()
            .chain([quil_engine::bitmasks::shard_cw_bitmask(&filter)])
            .collect();
        let archive: Vec<Vec<u8>> = ARCHIVE_BULK_LENGTHS
            .iter()
            .map(|len| vec![0xFFu8; *len])
            .chain([quil_engine::bitmasks::shard_frame_bitmask(&filter)])
            .collect();
        let worker = quil_engine::worker_node::shard_bitmasks(&filter);
        for (role, subscribed) in [
            (MeshRole::Master, master),
            (MeshRole::Archive, archive),
            (MeshRole::Worker, worker),
        ] {
            for (topic, _) in global_topics(role) {
                assert_eq!(
                    shard_topic(topic),
                    None,
                    "{role:?}: the global topic {} is taken for a shard topic",
                    hex::encode(topic)
                );
            }
            for topic in &subscribed {
                let Some(kind) = shard_topic(topic) else {
                    panic!(
                        "{role:?} subscribes {} without a mesh check",
                        hex::encode(topic)
                    );
                };
                let forwarded = [&b""[..], &[0xEEu8; 64][..]]
                    .into_iter()
                    .any(|junk| shard_gossip_verdict(topic, junk) == Accept);
                assert!(
                    !forwarded || matches!(kind, ShardTopic::Frame | ShardTopic::ArchiveBulk),
                    "{role:?}: junk on {} ({kind:?}) is forwarded unchecked",
                    hex::encode(topic)
                );
            }
        }
    }

    type Inbound = tokio::sync::mpsc::Receiver<quil_p2p::node::ReceivedMessage>;

    /// Three nodes on loopback subscribed to the same topics. The source and
    /// the sink connect only to the relay (loopback addresses are not
    /// routable, so neither learns of the other): what the sink receives from
    /// the source, the relay forwarded.
    struct Chain {
        _sup: quil_lifecycle::Supervisor<anyhow::Error>,
        source: quil_p2p::node::P2PHandle,
        source_id: quil_p2p::PeerId,
        relay: quil_p2p::node::P2PHandle,
        relay_id: quil_p2p::PeerId,
        relay_port: u16,
        sink: quil_p2p::node::P2PHandle,
        sink_rx: Inbound,
        _inbound: Vec<Inbound>,
    }

    async fn start_node(
        sup: &mut quil_lifecycle::Supervisor<anyhow::Error>,
        relay: Option<(u16, quil_p2p::PeerId)>,
    ) -> (quil_p2p::node::P2PHandle, quil_p2p::PeerId, u16, Inbound) {
        let config = quil_config::P2PConfig {
            network: 99,
            bootstrap_peers: relay
                .map(|(port, id)| vec![format!("/ip4/127.0.0.1/tcp/{port}/p2p/{id}")])
                .unwrap_or_default(),
            direct_peers: Vec::new(),
            ..Default::default()
        };
        let node = quil_p2p::node::P2PNode::new_with_options(&config, true, None).unwrap();
        let id = node.peer_id;
        let (handle, inbound, port) = node
            .start_on_loopback(
                sup,
                quil_p2p::node::ListenTransport::Tcp,
                quil_p2p::node::ListenFamily::Ip4,
            )
            .await
            .unwrap();
        (handle, id, port, inbound)
    }

    /// The chain, with the relay and the sink set up as nodes of their roles
    /// ([`join`]) and every node also subscribed to `topics`.
    async fn chain(
        topics: &[&[u8]],
        relay_role: Option<MeshRole>,
        sink_role: Option<MeshRole>,
    ) -> Chain {
        let mut sup = quil_lifecycle::Supervisor::<anyhow::Error>::new();
        let (relay, relay_id, relay_port, relay_rx) = start_node(&mut sup, None).await;
        let (source, source_id, _, source_rx) =
            start_node(&mut sup, Some((relay_port, relay_id))).await;
        let (sink, _, _, sink_rx) = start_node(&mut sup, Some((relay_port, relay_id))).await;
        join(&relay, relay_role).await;
        join(&sink, sink_role).await;
        for p2p in [&relay, &source, &sink] {
            for topic in topics {
                p2p.subscribe(topic.to_vec()).await;
            }
        }
        let deadline = tokio::time::Instant::now() + quil_p2p::node::CONNECT_WAIT;
        for topic in topics {
            loop {
                let peers = relay
                    .subscribed_peer_count(topic.to_vec())
                    .await
                    .unwrap_or(0);
                if peers >= 2 {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the chain never formed: the relay sees {peers} of 2 peers on {}",
                    hex::encode(topic)
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        Chain {
            _sup: sup,
            source,
            source_id,
            relay,
            relay_id,
            relay_port,
            sink,
            sink_rx,
            _inbound: vec![relay_rx, source_rx],
        }
    }

    /// A GLOBAL_ALERT of the canonical layout, distinct for each `n`. Its
    /// signature is checked by the receive loop, not at the mesh, so every
    /// node forwards it.
    fn control_alert(n: u32) -> Vec<u8> {
        let message = format!("relay check {n}");
        let mut alert = 0x0911u32.to_be_bytes().to_vec();
        alert.extend_from_slice(&(message.len() as u32).to_be_bytes());
        alert.extend_from_slice(message.as_bytes());
        alert.extend_from_slice(&114u32.to_be_bytes());
        alert.extend_from_slice(&[7; 114]);
        alert
    }

    impl Chain {
        /// Publishes control alerts from the source until the sink receives
        /// one through the relay, then lets a few heartbeats graft the meshes
        /// of the other topics.
        async fn wait_for_meshes(&mut self) {
            let alert = quil_engine::bitmasks::GLOBAL_ALERT.to_vec();
            let deadline = tokio::time::Instant::now() + quil_p2p::node::CONNECT_WAIT;
            let mut n = 0;
            'publish: loop {
                let _ = self.source.publish(alert.clone(), control_alert(n)).await;
                n += 1;
                let turn = tokio::time::Instant::now() + Duration::from_secs(1);
                while let Ok(Some(message)) =
                    tokio::time::timeout_at(turn, self.sink_rx.recv()).await
                {
                    if message.bitmask == alert {
                        break 'publish;
                    }
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the relay never forwarded a control alert to the sink"
                );
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// Sets up `p2p` as a node of `role` does ([`join_global_topics`]), or
    /// leaves it without mesh checks.
    async fn join(p2p: &quil_p2p::node::P2PHandle, role: Option<MeshRole>) {
        if let Some(role) = role {
            join_global_topics(p2p, role).await;
        }
    }

    /// A standalone worker's own p2p must check what it forwards as a master
    /// does. Unchecked, it forwarded an invalid PeerInfo anyone may send, and
    /// the masters it relays to rejected it under strict validation and
    /// lowered the worker's score as an attacker's (repeats graylist it, its
    /// consensus messages with it). Each test runs in its own process under
    /// nextest, so the strict switch stays within this one.
    #[tokio::test]
    async fn reproduces_worker_relay_penalised_for_unchecked_gossip() {
        quil_p2p::set_strict_peer_info_validation(true);
        let peer_info = quil_engine::bitmasks::GLOBAL_PEER_INFO;
        let alert = quil_engine::bitmasks::GLOBAL_ALERT;
        let mut chain = chain(
            &[peer_info, alert],
            Some(MeshRole::Worker),
            Some(MeshRole::Master),
        )
        .await;
        chain.wait_for_meshes().await;

        // Fresh, with junk keys and signatures.
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let invalid = quil_p2p::encode_canonical_peer_info(
            &quil_p2p::CanonicalPeerInfo {
                peer_id: vec![1; 38],
                timestamp: now_ms,
                ..Default::default()
            },
            &[2; 897],
            &[3; 666],
        );
        assert_eq!(
            quil_p2p::peer_info::peer_info_gossip_verdict(&invalid, now_ms),
            quil_p2p::peer_info::PeerInfoVerdict::Invalid
        );
        chain
            .source
            .publish(peer_info.to_vec(), invalid)
            .await
            .expect("publish the invalid PeerInfo");
        let last = control_alert(u32::MAX);
        chain
            .source
            .publish(alert.to_vec(), last.clone())
            .await
            .expect("publish the last control alert");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut arrived = false;
        while !arrived {
            let score = chain.sink.get_peer_score(chain.relay_id).await;
            assert!(
                score >= 0.0,
                "VULNERABLE: the worker's p2p forwarded an invalid PeerInfo it never checked, \
                 and the master it relays to scored it {score}"
            );
            if let Ok(Some(message)) =
                tokio::time::timeout(Duration::from_millis(100), chain.sink_rx.recv()).await
            {
                arrived = message.data == last;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the relay never forwarded the last control alert"
            );
        }
        let score = chain.sink.get_peer_score(chain.relay_id).await;
        assert!(
            score >= 0.0,
            "VULNERABLE: the worker's p2p forwarded an invalid PeerInfo it never checked, \
             and the master it relays to scored it {score}"
        );
        let sender = chain.relay.get_peer_score(chain.source_id).await;
        assert!(
            sender < 0.0,
            "the worker's p2p did not reject the invalid PeerInfo (its sender scores {sender})"
        );
    }

    /// Whether a PeerInfo is stale depends on the receiver's clock, so a
    /// master must drop a stale one without lowering its forwarder's score:
    /// rejecting it graylisted, on every topic, relays and originators whose
    /// clocks run a few minutes slow and releases that forward unchecked.
    #[tokio::test]
    async fn reproduces_stale_peer_info_penalising_its_forwarder() {
        let peer_info = quil_engine::bitmasks::GLOBAL_PEER_INFO;
        let alert = quil_engine::bitmasks::GLOBAL_ALERT;
        let mut chain = chain(&[peer_info, alert], Some(MeshRole::Master), None).await;
        chain.wait_for_meshes().await;

        // Six minutes old, with junk keys and signatures: dropped for its age
        // before anything else is checked.
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let stale = quil_p2p::encode_canonical_peer_info(
            &quil_p2p::CanonicalPeerInfo {
                peer_id: vec![1; 38],
                timestamp: now_ms - 360_000,
                ..Default::default()
            },
            &[2; 897],
            &[3; 666],
        );
        assert_eq!(
            quil_p2p::peer_info::peer_info_gossip_verdict(&stale, now_ms),
            quil_p2p::peer_info::PeerInfoVerdict::Stale
        );
        chain
            .source
            .publish(peer_info.to_vec(), stale.clone())
            .await
            .expect("publish the stale PeerInfo");
        let last = control_alert(u32::MAX);
        chain
            .source
            .publish(alert.to_vec(), last.clone())
            .await
            .expect("publish the last control alert");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut received: Vec<quil_p2p::node::ReceivedMessage> = Vec::new();
        while !received.iter().any(|message| message.data == last) {
            match tokio::time::timeout_at(deadline, chain.sink_rx.recv()).await {
                Ok(Some(message)) => received.push(message),
                Ok(None) => panic!("the sink stopped"),
                Err(_) => panic!("the relay never forwarded the last control alert"),
            }
        }
        let score = chain.relay.get_peer_score(chain.source_id).await;
        assert!(
            score >= 0.0,
            "VULNERABLE: a master rejected a stale PeerInfo, which depends on its own \
             clock, and scored its forwarder {score}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        while let Ok(message) = chain.sink_rx.try_recv() {
            received.push(message);
        }
        assert!(
            !received.iter().any(|message| message.data == stale),
            "the master forwarded the stale PeerInfo"
        );
    }

    /// The legacy shard consensus topic (`0x00 ‖ appFilter`), subscribed for
    /// every shard a node serves, carries nothing any release reads, so a
    /// master must not forward what anyone publishes there: it reached every
    /// mesh peer and their engines' queues, beside the shard's votes.
    #[tokio::test]
    async fn reproduces_legacy_shard_consensus_gossip_relayed() {
        let consensus = quil_engine::bitmasks::shard_consensus_bitmask(&[7u8; 32]);
        let alert = quil_engine::bitmasks::GLOBAL_ALERT;
        let mut chain = chain(&[consensus.as_slice(), alert], Some(MeshRole::Master), None).await;
        chain.wait_for_meshes().await;

        chain
            .source
            .publish(consensus.clone(), b"read by no release".to_vec())
            .await
            .expect("publish on the legacy shard consensus topic");
        let last = control_alert(u32::MAX);
        chain
            .source
            .publish(alert.to_vec(), last.clone())
            .await
            .expect("publish the last control alert");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut received: Vec<quil_p2p::node::ReceivedMessage> = Vec::new();
        while !received.iter().any(|message| message.data == last) {
            match tokio::time::timeout_at(deadline, chain.sink_rx.recv()).await {
                Ok(Some(message)) => received.push(message),
                Ok(None) => panic!("the sink stopped"),
                Err(_) => panic!("the relay never forwarded the last control alert"),
            }
        }
        // Anything the relay forwarded before the last alert has arrived.
        tokio::time::sleep(Duration::from_millis(500)).await;
        while let Ok(message) = chain.sink_rx.try_recv() {
            received.push(message);
        }
        let relayed = received
            .iter()
            .filter(|message| message.bitmask == consensus)
            .count();
        assert_eq!(
            relayed, 0,
            "VULNERABLE: a master forwarded {relayed} message(s) published on the legacy \
             shard consensus topic, which no release reads"
        );
    }

    /// A CW vote names its signer only within its committee, and the receive
    /// loop attributes a shard CW message to its gossip author. With the
    /// content id alone, a copy of a member's vote that another peer
    /// re-published reached a master first, and the master dropped the
    /// member's own copy as its duplicate: the vote was lost, attributed to a
    /// stranger. Here the attacker re-publishes the member's vote before the
    /// member does (the member joins the topic only as it publishes, so it has
    /// not seen the copy, as when the copy reaches the master first), and the
    /// sink must still receive the member's copy, from the member, through the
    /// master. Each test runs in its own process under nextest, so the strict
    /// switch stays within this one.
    #[tokio::test]
    async fn reproduces_re_authored_cw_vote_dropping_the_genuine_copy() {
        quil_p2p::set_strict_shard_gossip(true);
        let cw = quil_engine::bitmasks::shard_cw_bitmask(&[7u8; 32]);
        let alert = quil_engine::bitmasks::GLOBAL_ALERT;
        let mut chain = chain(&[cw.as_slice(), alert], Some(MeshRole::Master), None).await;
        chain.wait_for_meshes().await;
        // The member: connected to the master only, and on the alert topic
        // only until it publishes its vote.
        let (member, member_id, _, member_rx) =
            start_node(&mut chain._sup, Some((chain.relay_port, chain.relay_id))).await;
        chain._inbound.push(member_rx);
        member.subscribe(alert.to_vec()).await;
        let deadline = tokio::time::Instant::now() + quil_p2p::node::CONNECT_WAIT;
        while chain
            .relay
            .subscribed_peer_count(alert.to_vec())
            .await
            .unwrap_or(0)
            < 3
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the member never joined the master's alert topic"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let vote = quil_engine::bitmasks::shard_cw_frame_payload(0, b"the member's vote");
        assert_eq!(shard_gossip_verdict(&cw, &vote), Accept);
        chain
            .source
            .publish(cw.clone(), vote.clone())
            .await
            .expect("publish the re-authored copy");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            match tokio::time::timeout_at(deadline, chain.sink_rx.recv()).await {
                Ok(Some(message)) if message.data == vote => {
                    assert_eq!(message.from, chain.source_id.to_bytes());
                    break;
                }
                Ok(Some(_)) => {}
                Ok(None) => panic!("the sink stopped"),
                Err(_) => panic!("the master never forwarded the re-authored copy"),
            }
        }

        // The member's own copy, published to the master, which has seen the
        // re-authored one. The member joins the topic just before (publishing
        // needs a subscription), so the copy has not reached it.
        member.subscribe(cw.clone()).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let published = loop {
            match member.publish(cw.clone(), vote.clone()).await {
                Ok(()) => break Ok(()),
                Err(error)
                    if error.to_string().contains("InsufficientPeers")
                        && tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Err(error) => break Err(error.to_string()),
            }
        };
        published.expect("the member publishes its vote");
        let last = control_alert(u32::MAX);
        member
            .publish(alert.to_vec(), last.clone())
            .await
            .expect("publish the last control alert");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut received: Vec<quil_p2p::node::ReceivedMessage> = Vec::new();
        while !received.iter().any(|message| message.data == last) {
            match tokio::time::timeout_at(deadline, chain.sink_rx.recv()).await {
                Ok(Some(message)) => received.push(message),
                Ok(None) => panic!("the sink stopped"),
                Err(_) => panic!("the master never forwarded the member's last control alert"),
            }
        }
        // Anything the master forwarded before the last alert has arrived.
        tokio::time::sleep(Duration::from_millis(500)).await;
        while let Ok(message) = chain.sink_rx.try_recv() {
            received.push(message);
        }
        let genuine = received
            .iter()
            .filter(|message| message.data == vote && message.from == member_id.to_bytes())
            .count();
        assert_eq!(
            genuine, 1,
            "VULNERABLE: a master dropped a member's CW vote as the duplicate of a copy \
             another peer re-published first, so the vote reached its committee only \
             attributed to that peer"
        );
    }

    /// A shard's dispatch topic (`0x00 0x00 ‖ appFilter`) and an application's
    /// submission topic (`0x00 0x00 0x00 ‖ appFilter`) carry message bundles,
    /// and a leader drops anything else unread, so a master must not forward
    /// what no leader can propose: unchecked, junk anyone publishes there
    /// reached every mesh peer and their engines' queues, and its sender kept
    /// its score. A well-formed bundle published first shows the path works.
    #[tokio::test]
    async fn reproduces_undecodable_dispatch_gossip_relayed() {
        let filter = [7u8; 32];
        let dispatch = quil_engine::bitmasks::shard_dispatch_bitmask(&filter);
        let submissions = quil_engine::bitmasks::app_prover_bitmask(&filter);
        let alert = quil_engine::bitmasks::GLOBAL_ALERT;
        let mut chain = chain(
            &[dispatch.as_slice(), submissions.as_slice(), alert],
            Some(MeshRole::Master),
            None,
        )
        .await;
        chain.wait_for_meshes().await;

        let bundle = submission(1);
        chain
            .source
            .publish(dispatch.clone(), bundle.clone())
            .await
            .expect("publish a bundle on the dispatch topic");
        // Distinct for each topic: a copy of a message already seen is never
        // forwarded again, whatever the mesh makes of it.
        for (n, topic) in [(2, &dispatch), (3, &submissions)] {
            for data in undecodable_submissions(n) {
                if data.is_empty() {
                    continue;
                }
                chain
                    .source
                    .publish(topic.clone(), data)
                    .await
                    .expect("publish junk on a shard dispatch or submission topic");
            }
        }
        let last = control_alert(u32::MAX);
        chain
            .source
            .publish(alert.to_vec(), last.clone())
            .await
            .expect("publish the last control alert");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut received: Vec<quil_p2p::node::ReceivedMessage> = Vec::new();
        while !received.iter().any(|message| message.data == last) {
            match tokio::time::timeout_at(deadline, chain.sink_rx.recv()).await {
                Ok(Some(message)) => received.push(message),
                Ok(None) => panic!("the sink stopped"),
                Err(_) => panic!("the relay never forwarded the last control alert"),
            }
        }
        // Anything the relay forwarded before the last alert has arrived.
        tokio::time::sleep(Duration::from_millis(500)).await;
        while let Ok(message) = chain.sink_rx.try_recv() {
            received.push(message);
        }
        assert!(
            received
                .iter()
                .any(|message| message.bitmask == dispatch && message.data == bundle),
            "the relay never forwarded the well-formed bundle"
        );
        let relayed = received
            .iter()
            .filter(|message| {
                (message.bitmask == dispatch || message.bitmask == submissions)
                    && message.data != bundle
            })
            .count();
        assert_eq!(
            relayed, 0,
            "VULNERABLE: a master forwarded {relayed} undecodable message(s) published on \
             a shard dispatch or submission topic, which no leader can propose"
        );
        let score = chain.relay.get_peer_score(chain.source_id).await;
        assert!(
            score >= 0.0,
            "a master penalised junk on a shard dispatch topic before the strict epoch \
             (its sender scores {score})"
        );
    }
}
