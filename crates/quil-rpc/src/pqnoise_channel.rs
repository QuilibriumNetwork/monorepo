//! PQNoise channel for the `:8340` tonic/gRPC transport.
//!
//! Reuses the exact sntrup761 PQNoise handshake + Ed448/Falcon identity
//! binding the libp2p transport uses ([`quil_p2p::pq_upgrade`]), adapted to
//! **tokio** I/O so tonic can run gRPC over the secured channel — replacing
//! the classical Ed448-mTLS (rustls) path on `:8340`.
//!
//! The handshake is symmetric: the dialer is the initiator, the accept side
//! the responder. Both authenticate by signing the channel-binding handshake
//! hash with their Ed448 identity key, so the verified [`PeerId`] each side
//! learns is the SAME identity the archive/genesis allowlist already keys on
//! (`quil_p2p::peer_id_from_ed448_pubkey`) — the mTLS SAN + proof-of-possession
//! collapse into one identity-over-hash signature.
//!
//! I/O adaptation: a tokio [`TcpStream`] becomes `futures` I/O via
//! `TokioAsyncReadCompatExt::compat`, the handshake runs, and the resulting
//! `futures`-I/O [`PqOutput`] becomes tokio I/O again via
//! `FuturesAsyncReadCompatExt::compat` for tonic.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use quil_p2p::{pq_upgrade, Keypair, PeerId, PqOutput};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tonic::transport::server::Connected;
use tower::layer::util::{Identity, Stack};

use crate::answer_budget::{AnswerLayer, Closer};
use crate::request_budget::{PeerBudget, StandingCache};

/// A secured `:8340` stream: tokio I/O over the sntrup761 PQNoise AEAD session.
pub type PqTokioStream = Compat<PqOutput<Compat<TcpStream>>>;

/// Connection info tonic inserts into every request's extensions for a PQNoise
/// server connection — the handshake-verified peer identity. The peer-auth
/// interceptor reads this to build an `AuthenticatedPeer`, exactly as it reads
/// `TlsConnectInfo` on the mTLS path.
#[derive(Clone, Debug)]
pub struct PqConnectInfo {
    pub peer_id: PeerId,
    /// The address the connection came from.
    pub source: Option<IpAddr>,
    /// The listener's request bytes; a connection with none charges the
    /// process default, which takes every caller for a stranger.
    pub budget: Option<Arc<PeerBudget>>,
    /// The caller's standing, shared by the connection's requests.
    pub standing: Arc<StandingCache>,
    /// The peer is this node itself: one of its workers or its own client.
    pub own: bool,
    /// Closes the connection when the peer leaves answers unread.
    pub closer: Arc<Closer>,
}

/// Server-side secured stream: the PQNoise tokio stream plus the verified peer
/// identity, so tonic's [`Connected`] machinery can surface the peer to the
/// auth interceptor (the role the TLS client cert played).
pub struct PqServerStream {
    inner: PqTokioStream,
    peer_id: PeerId,
    source: Option<IpAddr>,
    budget: Option<Arc<PeerBudget>>,
    standing: Arc<StandingCache>,
    own: bool,
    closer: Arc<Closer>,
    /// The connection's place under the listener's caps, released with it.
    _slot: Option<crate::connection_limits::ConnectionSlot>,
}

impl PqServerStream {
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Hold `slot` for as long as the connection lives.
    pub fn with_slot(mut self, slot: crate::connection_limits::ConnectionSlot) -> Self {
        self._slot = Some(slot);
        self
    }

    /// Charge the connection's requests to `budget`.
    pub fn with_budget(mut self, budget: Arc<PeerBudget>) -> Self {
        self.budget = Some(budget);
        self
    }
}

impl Connected for PqServerStream {
    type ConnectInfo = PqConnectInfo;
    fn connect_info(&self) -> Self::ConnectInfo {
        PqConnectInfo {
            peer_id: self.peer_id,
            source: self.source,
            budget: self.budget.clone(),
            standing: self.standing.clone(),
            own: self.own,
            closer: self.closer.clone(),
        }
    }
}

// `PqTokioStream` (a `Compat` over the buffered `PqOutput`) is `Unpin`, so the
// wrapper delegates I/O by re-pinning the inner stream — no pin projection.
impl AsyncRead for PqServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.closer.check_read(cx)?;
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PqServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.closer.check_write(cx)?;
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.closer.check_write(cx)?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Build the node's libp2p FALCON keypair from its 1281-byte q-prover-key
/// signing key, so the PQNoise `:8340` identity is the same Falcon network
/// identity the p2p transport and the allowlist use.
fn keypair_from_falcon(falcon_signing_key: &[u8]) -> io::Result<Keypair> {
    Keypair::falcon_from_bytes(falcon_signing_key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("falcon keypair: {e}")))
}

fn pq_to_io(e: quil_p2p::PqNoiseError) -> io::Error {
    io::Error::new(io::ErrorKind::Other, format!("pqnoise: {e}"))
}

/// Client (dialer) side: run the PQNoise handshake as the initiator over an
/// already-connected TCP stream. Returns the verified server [`PeerId`] and
/// the secured tokio stream for gRPC.
pub async fn pq_client_handshake(
    tcp: TcpStream,
    falcon_signing_key: &[u8],
) -> io::Result<(PeerId, PqTokioStream)> {
    let _ = tcp.set_nodelay(true);
    let kp = keypair_from_falcon(falcon_signing_key)?;
    let (peer, pq) = pq_upgrade(kp, tcp.compat(), /* initiator */ true)
        .await
        .map_err(pq_to_io)?;
    Ok((peer, pq.compat()))
}

/// Server (accept) side: run the PQNoise handshake as the responder over an
/// accepted TCP stream. Returns the verified client [`PeerId`] and the secured
/// tokio stream for gRPC. Callers gate the `PeerId` against the archive/genesis
/// allowlist (what the mTLS cert SAN + PoP enforced).
pub async fn pq_server_handshake(
    tcp: TcpStream,
    falcon_signing_key: &[u8],
) -> io::Result<PqServerStream> {
    let _ = tcp.set_nodelay(true);
    let source = tcp.peer_addr().ok().map(|addr| addr.ip());
    let kp = keypair_from_falcon(falcon_signing_key)?;
    let own = kp.public().to_peer_id();
    let (peer_id, pq) = pq_upgrade(kp, tcp.compat(), /* initiator */ false)
        .await
        .map_err(pq_to_io)?;
    Ok(PqServerStream {
        inner: pq.compat(),
        peer_id,
        source,
        budget: None,
        standing: Arc::default(),
        own: peer_id == own,
        closer: Arc::default(),
        _slot: None,
    })
}

/// h2 stream flow-control window of the `:8340` transport, both ends.
///
/// The receiver of a body grants at most this much of it per round trip.
/// hyper's defaults (1 MiB per connection and per stream on a server,
/// 2 MiB per stream on a client) cut a multi-MB GLOBAL block into several
/// round trips while its votes take one, so on a far link the committee
/// finalized from the votes before the body arrived. 8 MiB carries a
/// GLOBAL block or frame response in one flight.
pub const PEER_STREAM_WINDOW: u32 = 8 << 20;

/// h2 connection flow-control window of the `:8340` transport, both ends:
/// two full stream windows, so a block does not wait behind a concurrent
/// sync transfer on the same connection. It also bounds what one connection
/// buffers that its handlers have not read; unary handlers read their
/// requests as they arrive, up to their limits ([`crate::request_limits`]).
pub const PEER_CONNECTION_WINDOW: u32 = 16 << 20;

/// The `:8340` server builder.
pub type PeerServer = tonic::transport::Server<PeerLayers>;
/// What it puts around every service.
pub type PeerLayers = Stack<AnswerLayer, Identity>;

/// The `:8340` server builder, with the transport's flow-control windows and
/// a bound on what its callers leave unread.
pub fn peer_server() -> PeerServer {
    tonic::transport::Server::builder()
        .layer(AnswerLayer)
        .initial_stream_window_size(PEER_STREAM_WINDOW)
        .initial_connection_window_size(PEER_CONNECTION_WINDOW)
}

/// `endpoint` with the `:8340` transport's flow-control windows, which bound
/// how fast a response such as a GLOBAL frame arrives.
pub fn peer_endpoint(endpoint: tonic::transport::Endpoint) -> tonic::transport::Endpoint {
    endpoint
        .initial_stream_window_size(PEER_STREAM_WINDOW)
        .initial_connection_window_size(PEER_CONNECTION_WINDOW)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// End-to-end over a real loopback TCP socket: server binds, client dials,
    /// both complete the sntrup761 PQNoise handshake, learn each other's Ed448
    /// PeerId, and round-trip gRPC-shaped bytes through the encrypted channel.
    #[tokio::test]
    async fn pq_8340_loopback_round_trips_over_tcp() {
        // The `:8340` identity is the node's Falcon q-prover-key (1281-byte
        // signing key), NOT an Ed448 seed — the handshake keys on the same
        // Falcon bytes the p2p transport + allowlist use.
        let server_seed = quil_p2p::generate_falcon_signing_key();
        let client_seed = quil_p2p::generate_falcon_signing_key();

        // Expected identities (same derivation the allowlist uses).
        let server_id = Keypair::falcon_from_bytes(&server_seed)
            .unwrap()
            .public()
            .to_peer_id();
        let client_id = Keypair::falcon_from_bytes(&client_seed)
            .unwrap()
            .public()
            .to_peer_id();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut io = pq_server_handshake(tcp, &server_seed).await.unwrap();
            let peer = io.peer_id();
            // Echo one framed request back.
            let mut buf = [0u8; 8];
            io.read_exact(&mut buf).await.unwrap();
            io.write_all(&buf).await.unwrap();
            io.flush().await.unwrap();
            // The Connected impl surfaces the same verified identity.
            assert_eq!(io.connect_info().peer_id, peer);
            peer
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (got_server_id, mut io) = pq_client_handshake(tcp, &client_seed).await.unwrap();
        io.write_all(b"grpc-req").await.unwrap();
        io.flush().await.unwrap();
        let mut echo = [0u8; 8];
        io.read_exact(&mut echo).await.unwrap();

        assert_eq!(&echo, b"grpc-req", "encrypted round-trip over pqnoise");
        assert_eq!(
            got_server_id, server_id,
            "client authenticated the server's Ed448 id"
        );
        let got_client_id = server.await.unwrap();
        assert_eq!(
            got_client_id, client_id,
            "server authenticated the client's Ed448 id"
        );
    }
}
