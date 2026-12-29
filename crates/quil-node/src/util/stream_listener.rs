//! The socket of the peer gRPC listener (`p2p.streamListenMultiaddr`).
//!
//! An address binds as written. `::` takes both address families, whatever
//! `net.ipv6.bindv6only` says, so one listener serves a dual-stack host and
//! the announced stream address does not depend on a sysctl; an IPv4 peer
//! arrives under its IPv4-mapped address, which the connection limits count as
//! IPv4. Any other address, specific or `0.0.0.0`, takes its own family only.
//!
//! A config naming no p2p listen address also takes IPv6 on the default
//! `0.0.0.0` stream address: it binds `::` of that port, and a host where that
//! fails keeps the IPv4 listener ([`bind_plan`]).

use std::io;
use std::net::{Ipv6Addr, SocketAddr};

use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::watch;
use tracing::warn;

/// The backlog of the `::` socket.
const BACKLOG: u32 = 1024;

/// Bind the listener.
pub(crate) async fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
    if !takes_both_families(addr) {
        return TcpListener::bind(addr).await;
    }
    let socket = TcpSocket::new_v6()?;
    socket.set_reuseaddr(true)?;
    socket2::SockRef::from(&socket).set_only_v6(false)?;
    socket.bind(addr)?;
    socket.listen(BACKLOG)
}

/// The address the listener at `addr` binds first and the one it falls back
/// to when that fails: `::` of the port for an IPv4 wildcard of a config that
/// listens on both families
/// ([`stream_listens_on_both_families`](quil_config::P2PConfig::stream_listens_on_both_families)),
/// then `addr` itself.
pub(crate) fn bind_plan(
    addr: SocketAddr,
    p2p: &quil_config::P2PConfig,
) -> (SocketAddr, Option<SocketAddr>) {
    if p2p.stream_listens_on_both_families() && addr.is_ipv4() && addr.ip().is_unspecified() {
        (
            SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), addr.port()),
            Some(addr),
        )
    } else {
        (addr, None)
    }
}

/// Bind the first address of a [`bind_plan`], or its fallback when that fails.
pub(crate) async fn bind_planned(
    (first, fallback): (SocketAddr, Option<SocketAddr>),
) -> io::Result<TcpListener> {
    let error = match bind(first).await {
        Ok(listener) => return Ok(listener),
        Err(error) => error,
    };
    let Some(fallback) = fallback else {
        return Err(error);
    };
    warn!(
        addr = %first,
        %error,
        %fallback,
        "the peer gRPC listener failed to take IPv6, so peers reach its port over IPv4 only; \
         IPv4 continues. A host without IPv6 can set p2p.listenMultiaddr to silence this"
    );
    bind(fallback).await
}

/// Whether the listener at `addr` also takes IPv4 peers of an IPv6 address.
pub(crate) fn takes_both_families(addr: SocketAddr) -> bool {
    addr.is_ipv6() && addr.ip().is_unspecified()
}

/// [`bind_planned`], then the multiaddr the listener serves
/// ([`served_multiaddr`]) to `served`, for PeerInfo to announce the families
/// it really took.
pub(crate) async fn bind_served(
    plan: (SocketAddr, Option<SocketAddr>),
    configured: &str,
    served: &watch::Sender<String>,
) -> io::Result<TcpListener> {
    let listener = bind_planned(plan).await?;
    served.send_replace(served_multiaddr(configured, listener.local_addr()?));
    Ok(listener)
}

/// The stream listen multiaddr that names the families a listener bound at
/// `bound` takes: `/ip6/::` for both, which a default config takes though
/// `configured` names IPv4, else `configured`.
pub(crate) fn served_multiaddr(configured: &str, bound: SocketAddr) -> String {
    if takes_both_families(bound) {
        format!("/ip6/::/tcp/{}", bound.port())
    } else {
        configured.to_string()
    }
}

/// Whether the p2p listeners at `listens` take IPv6 while the peer gRPC
/// listener, which binds `first` (see [`bind_plan`]), does not, so PeerInfo
/// carries no IPv6 stream address.
pub(crate) fn leaves_ipv6_unserved(
    listens: &[String],
    first: SocketAddr,
    p2p: &quil_config::P2PConfig,
) -> bool {
    super::multiaddr::ipv6_p2p_without_stream(
        listens,
        &served_multiaddr(&p2p.stream_listen_multiaddr, first),
        &p2p.announce_stream_listen_multiaddr,
    )
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    use tokio::net::TcpStream;

    use super::*;

    /// Whether this host has an IPv6 loopback; says so when it has none.
    fn ipv6_loopback(test: &str) -> bool {
        match std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
            Ok(_) => true,
            Err(e) => {
                eprintln!("SKIP {test}: no IPv6 loopback on this host: {e}");
                false
            }
        }
    }

    /// Whether a connection to `to` reaches `listener`.
    async fn reaches(listener: &TcpListener, to: SocketAddr) -> bool {
        let (connected, accepted) = tokio::join!(
            TcpStream::connect(to),
            tokio::time::timeout(Duration::from_secs(1), listener.accept()),
        );
        connected.is_ok() && matches!(accepted, Ok(Ok(_)))
    }

    fn on(ip: impl Into<IpAddr>, port: u16) -> SocketAddr {
        SocketAddr::new(ip.into(), port)
    }

    /// The default IPv4 wildcard of a config listening on both families
    /// binds `::` first and falls back to itself; any other address, or a
    /// config naming its listen address, binds as written.
    #[test]
    fn the_default_wildcard_binds_both_families_first() {
        let mut both = quil_config::P2PConfig::default();
        both.apply_defaults();
        let mut named = both.clone();
        named.listen_multiaddr = "/ip4/0.0.0.0/udp/8336/quic-v1".into();
        let v4_any = on(Ipv4Addr::UNSPECIFIED, 8340);
        assert_eq!(
            bind_plan(v4_any, &both),
            (on(Ipv6Addr::UNSPECIFIED, 8340), Some(v4_any)),
            "the default wildcard does not bind both families"
        );
        assert_eq!(
            bind_plan(v4_any, &named),
            (v4_any, None),
            "a config naming its listen address binds both families"
        );
        let v4_one = on(Ipv4Addr::new(192, 0, 2, 1), 8340);
        assert_eq!(bind_plan(v4_one, &both), (v4_one, None));
        let v6_any = on(Ipv6Addr::UNSPECIFIED, 8340);
        assert_eq!(bind_plan(v6_any, &both), (v6_any, None));
    }

    /// Whether the start of a node on `p2p` warns that its peer gRPC
    /// listener leaves IPv6 peers unserved.
    fn warns(p2p: &quil_config::P2PConfig) -> bool {
        let (main, additional) = p2p.listen_multiaddrs();
        let listens: Vec<String> = std::iter::once(main).chain(additional).collect();
        let addr = crate::util::multiaddr::stream_listen_host_port(&p2p.stream_listen_multiaddr)
            .unwrap()
            .parse()
            .unwrap();
        leaves_ipv6_unserved(&listens, bind_plan(addr, p2p).0, p2p)
    }

    /// A default config binds `::` for its peer gRPC listener, so nothing is
    /// left unserved.
    #[test]
    fn a_default_config_does_not_warn_of_an_ipv4_only_stream_listener() {
        let mut p2p = quil_config::P2PConfig::default();
        p2p.apply_defaults();
        assert!(
            !warns(&p2p),
            "a default config warns that its stream listener takes IPv4 only"
        );
    }

    /// A config naming an IPv6 p2p address keeps the IPv4 stream listener
    /// and the warning, until it names an IPv6 stream or announce address.
    #[test]
    fn a_named_ipv6_p2p_address_beside_an_ipv4_stream_listener_warns() {
        let mut p2p = quil_config::P2PConfig::default();
        p2p.apply_defaults();
        p2p.listen_multiaddr = "/ip6/::/udp/8336/quic-v1".into();
        assert!(warns(&p2p), "a named IPv6 p2p listener no longer warns");
        let mut announced = p2p.clone();
        announced.announce_stream_listen_multiaddr = "/ip6/2001:db8::7/tcp/8340".into();
        assert!(!warns(&announced));
        p2p.stream_listen_multiaddr = "/ip6/::/tcp/8340".into();
        assert!(!warns(&p2p));
    }

    /// A host where `::` does not bind, here an IPv6 address no host holds,
    /// keeps the IPv4 listener; without a fallback the error stands.
    #[tokio::test]
    async fn an_ipv6_bind_failure_falls_back_to_ipv4() {
        let unbindable = on("2001:db8::1".parse::<Ipv6Addr>().unwrap(), 0);
        let listener = bind_planned((unbindable, Some(on(Ipv4Addr::LOCALHOST, 0))))
            .await
            .expect("no IPv4 fallback after the IPv6 bind failed");
        let bound = listener.local_addr().unwrap();
        assert!(bound.is_ipv4(), "{bound}");
        assert!(reaches(&listener, on(Ipv4Addr::LOCALHOST, bound.port())).await);
        assert!(bind_planned((unbindable, None)).await.is_err());
    }

    /// What the publisher hears is the address that bound: the configured
    /// one after a fallback to IPv4, both families for `::`.
    #[tokio::test]
    async fn the_served_multiaddr_names_the_families_that_bound() {
        const CONFIGURED: &str = "/ip4/0.0.0.0/tcp/8340";
        let v4 = on(Ipv4Addr::LOCALHOST, 0);
        let (served, heard) = watch::channel(String::new());
        // `::` on a port an IPv4 listener holds does not bind, nor does it on
        // a host without IPv6.
        let held = bind(on(Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let taken = on(Ipv6Addr::UNSPECIFIED, held.local_addr().unwrap().port());
        bind_served((taken, Some(v4)), CONFIGURED, &served)
            .await
            .unwrap();
        assert_eq!(
            *heard.borrow(),
            CONFIGURED,
            "the IPv4 fallback is announced as taking IPv6"
        );
        if ipv6_loopback("the_served_multiaddr_names_the_families_that_bound") {
            let both = bind_served(
                (on(Ipv6Addr::UNSPECIFIED, 0), Some(v4)),
                CONFIGURED,
                &served,
            )
            .await
            .unwrap();
            assert_eq!(
                *heard.borrow(),
                format!("/ip6/::/tcp/{}", both.local_addr().unwrap().port())
            );
        }
        bind_served((v4, None), CONFIGURED, &served).await.unwrap();
        assert_eq!(*heard.borrow(), CONFIGURED);
    }

    #[tokio::test]
    async fn ipv6_wildcard_takes_both_families() {
        if !ipv6_loopback("ipv6_wildcard_takes_both_families") {
            return;
        }
        let listener = bind(on(Ipv6Addr::UNSPECIFIED, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(reaches(&listener, on(Ipv6Addr::LOCALHOST, port)).await);
        assert!(reaches(&listener, on(Ipv4Addr::LOCALHOST, port)).await);
    }

    #[tokio::test]
    async fn specific_ipv6_address_takes_ipv6_only() {
        if !ipv6_loopback("specific_ipv6_address_takes_ipv6_only") {
            return;
        }
        let listener = bind(on(Ipv6Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(reaches(&listener, on(Ipv6Addr::LOCALHOST, port)).await);
        assert!(!reaches(&listener, on(Ipv4Addr::LOCALHOST, port)).await);
    }

    /// An IPv4 config binds as it always did.
    #[tokio::test]
    async fn ipv4_wildcard_takes_ipv4_only() {
        let listener = bind(on(Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(reaches(&listener, on(Ipv4Addr::LOCALHOST, port)).await);
        if ipv6_loopback("ipv4_wildcard_takes_ipv4_only, its IPv6 half") {
            assert!(!reaches(&listener, on(Ipv6Addr::LOCALHOST, port)).await);
        }
    }
}
