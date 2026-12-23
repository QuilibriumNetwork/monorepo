//! The swarm's one dial rule: on mainnet, an address a peer supplied is
//! dialed only when every host in it is public.
//!
//! Kademlia dials the addresses its routing table and its queries' answers
//! hold, identify the ones its cache holds, AutoNAT a client's for its
//! dial-back, and a dial by peer id alone (gossipsub's peer exchange and
//! explicit peers, a reconnect) takes whatever addresses those behaviours
//! give for it. A behaviour cannot drop the addresses another one adds,
//! so the rule sits on the transport, which every outbound dial passes.
//! A refused address fails that address only; the dial goes on with the
//! others. The configured bootstrap and direct peers' addresses are the
//! operator's and are dialed as written, names included. Devnets and tests
//! run on loopback and private ranges, so another network dials anything.

use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use libp2p::core::multiaddr::Protocol;
use libp2p::core::muxing::StreamMuxerBox;
use libp2p::core::transport::{Boxed, DialOpts, ListenerId, TransportError, TransportEvent};
use libp2p::core::upgrade::Version;
use libp2p::core::Transport;
use libp2p::identity::Keypair;
use libp2p::{Multiaddr, PeerId};
use tracing::{debug, info};

/// Why an address was refused: the first host in it that is not public.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefusedClass {
    /// A DNS name, which resolves past the rule, to any address.
    Dns,
    Loopback,
    /// RFC 1918 or IPv6 unique local.
    Private,
    LinkLocal,
    /// Any other range that is not globally routable (shared, reserved,
    /// documentation, multicast, unspecified), or no IP host at all.
    Reserved,
}

impl RefusedClass {
    const ALL: [RefusedClass; 5] = [
        RefusedClass::Dns,
        RefusedClass::Loopback,
        RefusedClass::Private,
        RefusedClass::LinkLocal,
        RefusedClass::Reserved,
    ];

    fn name(self) -> &'static str {
        match self {
            RefusedClass::Dns => "dns",
            RefusedClass::Loopback => "loopback",
            RefusedClass::Private => "private",
            RefusedClass::LinkLocal => "link_local",
            RefusedClass::Reserved => "reserved",
        }
    }

    fn of(addr: &Multiaddr) -> RefusedClass {
        for proto in addr.iter() {
            match proto {
                Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) | Protocol::Dnsaddr(_) => {
                    return RefusedClass::Dns
                }
                Protocol::Ip4(ip) if ip.is_loopback() => return RefusedClass::Loopback,
                Protocol::Ip4(ip) if ip.is_private() => return RefusedClass::Private,
                Protocol::Ip4(ip) if ip.is_link_local() => return RefusedClass::LinkLocal,
                Protocol::Ip6(ip) if ip.is_loopback() => return RefusedClass::Loopback,
                // Unique local, fc00::/7.
                Protocol::Ip6(ip) if (ip.segments()[0] & 0xfe00) == 0xfc00 => {
                    return RefusedClass::Private
                }
                // Link-local unicast, fe80::/10.
                Protocol::Ip6(ip) if (ip.segments()[0] & 0xffc0) == 0xfe80 => {
                    return RefusedClass::LinkLocal
                }
                Protocol::Ip4(ip) if crate::node::ipv4_routable(ip) => {}
                Protocol::Ip6(ip) if crate::node::ipv6_routable(ip) => {}
                Protocol::Ip4(_) | Protocol::Ip6(_) => return RefusedClass::Reserved,
                _ => {}
            }
        }
        RefusedClass::Reserved
    }
}

/// Which addresses the swarm may dial.
#[derive(Clone, Debug)]
pub(crate) struct DialPolicy {
    network: u8,
    /// The configured peers' addresses, without a trailing `/p2p/<id>`.
    configured: Arc<std::collections::HashSet<Multiaddr>>,
}

impl DialPolicy {
    /// The rule on `network` (0 is mainnet), with `configured` (the
    /// bootstrap and direct peers' addresses) dialed as written.
    pub(crate) fn new<'a>(
        network: u8,
        configured: impl IntoIterator<Item = &'a Multiaddr>,
    ) -> Self {
        Self {
            network,
            configured: Arc::new(configured.into_iter().map(without_peer_id).collect()),
        }
    }

    /// Why `addr` may not be dialed, or `None` if it may.
    pub(crate) fn refusal(&self, addr: &Multiaddr) -> Option<RefusedClass> {
        if self.network != 0 || crate::node::is_routable(addr) {
            return None;
        }
        if self.configured.contains(&without_peer_id(addr)) {
            return None;
        }
        Some(RefusedClass::of(addr))
    }
}

/// `addr` without a trailing `/p2p/<id>`, which the swarm appends to a
/// dial by peer id.
fn without_peer_id(addr: &Multiaddr) -> Multiaddr {
    let mut addr = addr.clone();
    if matches!(addr.iter().last(), Some(Protocol::P2p(_))) {
        addr.pop();
    }
    addr
}

/// Refused dials by class, since the last [`DialGuardStats::take`].
#[derive(Debug, Default)]
pub(crate) struct DialGuardStats {
    refused: [AtomicU64; RefusedClass::ALL.len()],
}

impl DialGuardStats {
    fn count(&self, class: RefusedClass) {
        let i = RefusedClass::ALL
            .iter()
            .position(|c| *c == class)
            .unwrap_or(0);
        self.refused[i].fetch_add(1, Ordering::Relaxed);
    }

    /// The counts since the last call, by class, zeroed.
    pub(crate) fn take(&self) -> [(&'static str, u64); RefusedClass::ALL.len()] {
        let mut out = [("", 0); RefusedClass::ALL.len()];
        for (i, class) in RefusedClass::ALL.iter().enumerate() {
            out[i] = (class.name(), self.refused[i].swap(0, Ordering::Relaxed));
        }
        out
    }

    /// One info line for the dials refused in the last `interval`, if any.
    pub(crate) fn log_interval(&self, interval: std::time::Duration) {
        let counts = self.take();
        let total: u64 = counts.iter().map(|(_, n)| n).sum();
        if total == 0 {
            return;
        }
        let by_class = counts
            .iter()
            .filter(|(_, n)| *n > 0)
            .map(|(class, n)| format!("{class}={n}"))
            .collect::<Vec<_>>()
            .join(" ");
        info!(
            refused = total,
            by_class = %by_class,
            interval_secs = interval.as_secs(),
            "dials to non-public addresses refused: peers (Kademlia, identify, AutoNAT) \
             supplied addresses on the node's own host or network or DNS names; nothing to \
             do, the peers stay reachable at their public addresses"
        );
    }
}

/// A transport that refuses the dials [`DialPolicy`] refuses and passes
/// everything else to `inner`.
pub(crate) struct DialGuard<T> {
    inner: T,
    policy: DialPolicy,
    stats: Arc<DialGuardStats>,
}

impl<T> DialGuard<T> {
    pub(crate) fn new(inner: T, policy: DialPolicy, stats: Arc<DialGuardStats>) -> Self {
        Self {
            inner,
            policy,
            stats,
        }
    }
}

impl<T> Transport for DialGuard<T>
where
    T: Transport<Error = std::io::Error> + Unpin,
{
    type Output = T::Output;
    type Error = std::io::Error;
    type ListenerUpgrade = T::ListenerUpgrade;
    type Dial = T::Dial;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        self.inner.listen_on(id, addr)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.inner.remove_listener(id)
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        opts: DialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        if let Some(class) = self.policy.refusal(&addr) {
            self.stats.count(class);
            debug!(%addr, class = class.name(), "dial refused: not a public address on mainnet");
            return Err(TransportError::Other(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} address not dialed on mainnet", class.name()),
            )));
        }
        self.inner.dial(addr, opts)
    }

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Pin::new(&mut self.inner).poll(cx)
    }
}

/// The swarm's transport: TCP with PQNoise and yamux, and QUIC, under DNS
/// resolution, as `SwarmBuilder`'s `with_tcp`, `with_quic` and
/// `with_dns_config` build them, under [`DialGuard`]. The guard sits above
/// DNS so it sees the address as named: a name is refused unless
/// configured, and a configured one resolves as before.
pub(crate) fn transport(
    keypair: &Keypair,
    yamux: libp2p::yamux::Config,
    dns: (libp2p::dns::ResolverConfig, libp2p::dns::ResolverOpts),
    policy: DialPolicy,
    stats: Arc<DialGuardStats>,
) -> Result<DialGuard<Boxed<(PeerId, StreamMuxerBox)>>, crate::pqnoise_transport::PqNoiseError> {
    let tcp = libp2p::tcp::tokio::Transport::new(libp2p::tcp::Config::default())
        .upgrade(Version::V1Lazy)
        .authenticate(crate::pqnoise_transport::PqNoiseConfig::new(keypair)?)
        .multiplex(yamux)
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)));
    let quic = libp2p::quic::tokio::Transport::new(libp2p::quic::Config::new(keypair))
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)));
    let (config, opts) = dns;
    let resolved = libp2p::dns::tokio::Transport::custom(
        tcp.or_transport(quic).map(|either, _| either.into_inner()),
        config,
        opts,
    )
    .boxed();
    Ok(DialGuard::new(resolved, policy, stats))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use futures::StreamExt;
    use libp2p::core::transport::{dummy::DummyTransport, PortUse};
    use libp2p::core::Endpoint;
    use libp2p::kad::store::MemoryStore;
    use libp2p::swarm::{DialError, SwarmEvent};
    use libp2p::{Swarm, SwarmBuilder};

    use super::*;

    fn addr(s: &str) -> Multiaddr {
        s.parse().expect("multiaddr")
    }

    fn opts() -> DialOpts {
        DialOpts {
            role: Endpoint::Dialer,
            port_use: PortUse::Reuse,
        }
    }

    /// Whether the guard on `network` refused `at` itself, as opposed to
    /// passing it to the transport under it (which supports no address).
    fn refused(network: u8, configured: &[Multiaddr], at: &str) -> bool {
        let stats = Arc::new(DialGuardStats::default());
        let mut guard = DialGuard::new(
            DummyTransport::<()>::new(),
            DialPolicy::new(network, configured),
            stats,
        );
        match guard.dial(addr(at), opts()) {
            Err(TransportError::Other(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
                true
            }
            Err(TransportError::MultiaddrNotSupported(_)) => false,
            Ok(_) => unreachable!("the dummy transport dials nothing"),
        }
    }

    #[test]
    fn mainnet_refuses_non_public_hosts_and_names() {
        for at in [
            "/ip4/127.0.0.1/tcp/8336",
            "/ip4/10.1.2.3/tcp/8336",
            "/ip4/192.168.1.1/udp/8336/quic-v1",
            "/ip4/169.254.1.1/tcp/8336",
            "/ip4/100.64.0.1/tcp/8336",
            "/ip4/0.0.0.0/tcp/8336",
            "/ip6/::1/tcp/8336",
            "/ip6/fd00::1/tcp/8336",
            "/ip6/fe80::1/tcp/8336",
            "/dns4/localhost/tcp/8336",
            "/dns/example.com/tcp/8336",
            // A public host in front does not hide the one dialed.
            "/ip4/8.8.8.8/tcp/1/ip4/127.0.0.1/tcp/8336",
        ] {
            assert!(refused(0, &[], at), "{at} dialed on mainnet");
        }
    }

    #[test]
    fn mainnet_dials_public_hosts() {
        for at in [
            "/ip4/8.8.8.8/tcp/8336",
            "/ip4/1.1.1.1/udp/8336/quic-v1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA",
            "/ip6/2606:4700:4700::1111/tcp/8336",
        ] {
            assert!(!refused(0, &[], at), "{at} refused on mainnet");
        }
    }

    #[test]
    fn other_networks_dial_any_address() {
        for at in [
            "/ip4/127.0.0.1/tcp/8336",
            "/ip4/10.1.2.3/tcp/8336",
            "/dns4/localhost/tcp/8336",
        ] {
            assert!(!refused(1, &[], at), "{at} refused on a devnet");
        }
    }

    #[test]
    fn configured_addresses_dial_as_written() {
        let id = "/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
        let configured = [
            addr(&format!("/ip4/10.1.2.3/tcp/8336{id}")),
            addr("/dns/bootstrap.example.com/udp/8336/quic-v1"),
        ];
        assert!(!refused(0, &configured, "/ip4/10.1.2.3/tcp/8336"));
        assert!(!refused(
            0,
            &configured,
            &format!("/ip4/10.1.2.3/tcp/8336{id}")
        ));
        assert!(!refused(
            0,
            &configured,
            &format!("/dns/bootstrap.example.com/udp/8336/quic-v1{id}")
        ));
        assert!(refused(0, &configured, "/ip4/10.1.2.3/tcp/8337"));
    }

    #[test]
    fn refusals_are_counted_by_class_and_taken_once() {
        let stats = Arc::new(DialGuardStats::default());
        let mut guard = DialGuard::new(
            DummyTransport::<()>::new(),
            DialPolicy::new(0, []),
            stats.clone(),
        );
        for at in [
            "/ip4/127.0.0.1/tcp/1",
            "/ip4/10.0.0.1/tcp/1",
            "/ip4/10.0.0.2/tcp/1",
            "/dns4/localhost/tcp/1",
            "/ip4/8.8.8.8/tcp/1",
        ] {
            let _ = guard.dial(addr(at), opts());
        }
        let counts = stats.take();
        let count = |class: &str| counts.iter().find(|(c, _)| *c == class).map(|(_, n)| *n);
        assert_eq!(count("loopback"), Some(1));
        assert_eq!(count("private"), Some(2));
        assert_eq!(count("dns"), Some(1));
        assert_eq!(count("link_local"), Some(0));
        assert!(stats.take().iter().all(|(_, n)| *n == 0));
    }

    type Kad = libp2p::kad::Behaviour<MemoryStore>;

    /// A swarm with only Kademlia, on the production transport for
    /// `network`.
    fn kad_swarm(network: u8) -> Swarm<Kad> {
        let stats = Arc::new(DialGuardStats::default());
        SwarmBuilder::with_existing_identity(Keypair::generate_ed448())
            .with_tokio()
            .with_other_transport(|key| {
                transport(
                    key,
                    libp2p::yamux::Config::default(),
                    (
                        libp2p::dns::ResolverConfig::new(),
                        libp2p::dns::ResolverOpts::default(),
                    ),
                    DialPolicy::new(network, []),
                    stats,
                )
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
            })
            .expect("transport")
            .with_behaviour(|key| {
                let id = key.public().to_peer_id();
                Kad::new(id, MemoryStore::new(id))
            })
            .expect("behaviour")
            .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(30)))
            .build()
    }

    /// Whether a Kademlia query on `network` reaches a peer its routing
    /// table holds at a loopback address: `Ok` once connected, `Err` with
    /// the dial's error once it fails.
    async fn kad_dials_loopback_peer(network: u8) -> Result<(), DialError> {
        let mut server = kad_swarm(network);
        let mut client = kad_swarm(network);
        server
            .listen_on(addr("/ip4/127.0.0.1/tcp/0"))
            .expect("listen");
        let at = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = server.select_next_some().await {
                break address;
            }
        };
        let server_id = *server.local_peer_id();
        client.behaviour_mut().add_address(&server_id, at);
        // The query dials the routing table's peers by id, so the address
        // is the one Kademlia supplies.
        client.behaviour_mut().get_closest_peers(PeerId::random());
        loop {
            tokio::select! {
                _ = server.select_next_some() => {}
                event = client.select_next_some() => match event {
                    SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == server_id => {
                        return Ok(());
                    }
                    SwarmEvent::OutgoingConnectionError { peer_id: Some(peer_id), error, .. }
                        if peer_id == server_id =>
                    {
                        return Err(error);
                    }
                    _ => {}
                },
            }
        }
    }

    #[tokio::test]
    async fn kad_dial_to_loopback_is_refused_on_mainnet() {
        let outcome = tokio::time::timeout(Duration::from_secs(60), kad_dials_loopback_peer(0))
            .await
            .expect("the dial neither connected nor failed");
        match outcome {
            Err(DialError::Transport(errors)) => {
                assert!(!errors.is_empty());
                // The swarm's transport boxes the guard's error inside its
                // own; its debug form keeps the guard's.
                for (at, error) in &errors {
                    let error = format!("{error:?}");
                    assert!(
                        error.contains("PermissionDenied")
                            && error.contains("not dialed on mainnet"),
                        "{at}: {error}"
                    );
                }
            }
            other => panic!("Kademlia's loopback dial on mainnet: {other:?}"),
        }
    }

    #[tokio::test]
    async fn kad_dial_to_loopback_connects_on_a_devnet() {
        let outcome = tokio::time::timeout(Duration::from_secs(60), kad_dials_loopback_peer(1))
            .await
            .expect("the dial neither connected nor failed");
        assert!(outcome.is_ok(), "{outcome:?}");
    }
}
