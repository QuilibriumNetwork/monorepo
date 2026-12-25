//! Bytes the gRPC calls of this process carried, by method, direction and
//! caller.
//!
//! [`Counted`] wraps a server's or a client channel's service and adds the
//! length of each data frame of a request or response body as it passes, so
//! unary, streamed and aborted calls all count what was moved. A call looks
//! up its counters once, under a short lock; a frame costs one atomic add.
//!
//! The lengths are those of the gRPC messages, their 5-byte prefixes
//! included: before TLS and without HTTP/2's own frames and headers.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{ready, Context, Poll};

use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use parking_lot::Mutex;
use quil_p2p::PeerId;
use tonic::body::BoxBody;
use tonic::transport::server::TcpConnectInfo;
use tower::Service;

use crate::pqnoise_channel::PqConnectInfo;

/// Callers told apart per method between two reads; those past it share one
/// entry.
pub const MAX_CALLERS: usize = 2048;

/// The name of every path no service defines.
pub const OTHER: &str = "other";

/// The wallet listings peers ask for.
const LIST_COINS: &str = "/quilibrium.node.global.pb.AppShardService/ListShardCoins";
const LIST_LEGACY_COINS: &str = "/quilibrium.node.global.pb.AppShardService/ListShardLegacyCoins";

/// The methods this workspace's services define, a set no caller extends.
struct Methods {
    paths: Vec<&'static str>,
    index: HashMap<&'static str, usize>,
}

fn methods() -> &'static Methods {
    static METHODS: OnceLock<Methods> = OnceLock::new();
    METHODS.get_or_init(|| {
        let paths: Vec<&'static str> = quil_types::protojson::rpc_method_paths()
            .into_iter()
            .map(|path| &*path.leak())
            .collect();
        let index = paths.iter().enumerate().map(|(i, path)| (*path, i));
        Methods {
            index: index.collect(),
            paths,
        }
    })
}

/// `path` when a service defines it, else [`OTHER`].
pub fn known_path(path: &str) -> &'static str {
    let methods = methods();
    methods
        .index
        .get(path)
        .map_or(OTHER, |index| methods.paths[*index])
}

/// `Service/Method` of a path, without its package.
fn short_name(path: &'static str) -> &'static str {
    let service = path.find('/').map_or(0, |slash| slash + 1);
    let method = path.rfind('/').unwrap_or(0);
    let package = path[..method].rfind('.').map_or(service, |dot| dot + 1);
    &path[package..]
}

/// Who makes a call: the peer its connection proved, else its address.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum Caller {
    Peer(PeerId),
    Address(IpAddr),
    /// A call of this node's own, or a connection that names no address.
    Unnamed,
}

impl Caller {
    pub(crate) fn of(extensions: &http::Extensions) -> Self {
        if let Some(connection) = extensions.get::<PqConnectInfo>() {
            return Self::Peer(connection.peer_id);
        }
        extensions
            .get::<TcpConnectInfo>()
            .and_then(TcpConnectInfo::remote_addr)
            .map_or(Self::Unnamed, |addr| {
                Self::Address(addr.ip().to_canonical())
            })
    }
}

/// What one caller's calls to one method moved since the last read.
#[derive(Default)]
struct Tally {
    calls: AtomicU64,
    request_bytes: AtomicU64,
    response_bytes: AtomicU64,
}

impl Tally {
    /// Calls, request bytes and response bytes, each reset to 0.
    fn take(&self) -> [u64; 3] {
        [&self.calls, &self.request_bytes, &self.response_bytes]
            .map(|count| count.swap(0, Ordering::Relaxed))
    }
}

#[derive(Default)]
struct Callers {
    each: HashMap<Caller, Arc<Tally>>,
    /// The callers past [`MAX_CALLERS`], together.
    rest: Arc<Tally>,
}

/// What the calls to one method moved between two reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MethodTraffic {
    /// `Service/Method`, or [`OTHER`].
    pub method: &'static str,
    /// Calls begun.
    pub calls: u64,
    pub request_bytes: u64,
    pub response_bytes: u64,
    /// Distinct callers, at most [`MAX_CALLERS`].
    pub callers: u64,
    /// More callers came than are told apart; `callers` misses them.
    pub more_callers: bool,
    /// The most response bytes one caller took, of those told apart.
    pub busiest_response_bytes: u64,
}

impl MethodTraffic {
    fn add(&mut self, [calls, request_bytes, response_bytes]: [u64; 3]) {
        self.calls += calls;
        self.request_bytes += request_bytes;
        self.response_bytes += response_bytes;
    }
}

/// The counters of one listener, or of the calls this node makes.
pub struct Traffic {
    /// One per method, in [`Methods`]' order, then [`OTHER`]'s.
    methods: Vec<Mutex<Callers>>,
}

impl Default for Traffic {
    fn default() -> Self {
        Self::new()
    }
}

impl Traffic {
    pub fn new() -> Self {
        let methods = (0..=methods().paths.len())
            .map(|_| Mutex::default())
            .collect();
        Self { methods }
    }

    /// Count a call to `path` begun, and give the tally its bodies add to.
    fn begin(&self, path: &str, caller: Caller) -> Arc<Tally> {
        let known = methods();
        let index = known.index.get(path).copied();
        let mut callers = self.methods[index.unwrap_or(known.paths.len())].lock();
        let tally = match callers.each.get(&caller) {
            Some(tally) => tally.clone(),
            None if callers.each.len() < MAX_CALLERS => {
                callers.each.entry(caller).or_default().clone()
            }
            None => callers.rest.clone(),
        };
        tally.calls.fetch_add(1, Ordering::Relaxed);
        tally
    }

    /// Of `callers`, how many called ListShardLegacyCoins since the last
    /// read, and how many a method other than it and ListShardCoins.
    pub(crate) fn also_calling(&self, callers: &HashSet<Caller>) -> (usize, usize) {
        let known = methods();
        let (mut legacy, mut others) = (HashSet::new(), HashSet::new());
        for (index, tallies) in self.methods.iter().enumerate() {
            let found = match known.paths.get(index).copied() {
                Some(LIST_COINS) => continue,
                Some(LIST_LEGACY_COINS) => &mut legacy,
                _ => &mut others,
            };
            let tallies = tallies.lock();
            let called = tallies
                .each
                .iter()
                .filter(|(_, tally)| tally.calls.load(Ordering::Relaxed) > 0);
            found.extend(called.filter_map(|(caller, _)| callers.get(caller)));
        }
        (legacy.len(), others.len())
    }

    /// What each used method moved since the last read, which starts every
    /// count anew. A call still running keeps its caller's entry.
    pub fn take(&self) -> Vec<MethodTraffic> {
        let names = methods().paths.iter().map(|path| short_name(path));
        names
            .chain([OTHER])
            .zip(&self.methods)
            .filter_map(|(method, callers)| {
                let mut total = MethodTraffic {
                    method,
                    ..Default::default()
                };
                let mut callers = callers.lock();
                callers.each.retain(|_, tally| {
                    // Unique only once no call holds it: nothing is added
                    // after that, since a new call needs the lock.
                    let running = Arc::get_mut(tally).is_none();
                    let moved = tally.take();
                    if moved != [0; 3] {
                        total.callers += 1;
                    }
                    total.busiest_response_bytes = total.busiest_response_bytes.max(moved[2]);
                    total.add(moved);
                    running
                });
                // A burst of callers leaves no table of its size behind.
                let kept = callers.each.len();
                callers.each.shrink_to(2 * kept);
                let rest = callers.rest.take();
                total.more_callers = rest != [0; 3];
                total.add(rest);
                (total.calls + total.request_bytes + total.response_bytes > 0).then_some(total)
            })
            .collect()
    }
}

/// The calls the peer listener serves.
pub fn peer_listener() -> &'static Arc<Traffic> {
    static TRAFFIC: OnceLock<Arc<Traffic>> = OnceLock::new();
    TRAFFIC.get_or_init(Arc::default)
}

/// The calls the NodeService listener serves.
pub fn node_service() -> &'static Arc<Traffic> {
    static TRAFFIC: OnceLock<Arc<Traffic>> = OnceLock::new();
    TRAFFIC.get_or_init(Arc::default)
}

/// The calls this process makes through [`ArchiveClient`](crate::ArchiveClient)
/// and over its onion links.
pub fn own_calls() -> &'static Arc<Traffic> {
    static TRAFFIC: OnceLock<Arc<Traffic>> = OnceLock::new();
    TRAFFIC.get_or_init(Arc::default)
}

/// A service whose calls count in a [`Traffic`]: a server's, under its
/// listener, or a client's channel.
#[derive(Clone)]
pub struct Counted<S> {
    inner: S,
    traffic: Arc<Traffic>,
}

impl<S> Counted<S> {
    pub fn new(inner: S, traffic: Arc<Traffic>) -> Self {
        Self { inner, traffic }
    }
}

impl<S, B> Service<http::Request<BoxBody>> for Counted<S>
where
    S: Service<http::Request<BoxBody>, Response = http::Response<B>>,
{
    type Response = http::Response<CountedBody<B>>;
    type Error = S::Error;
    type Future = CountedResponse<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: http::Request<BoxBody>) -> Self::Future {
        let caller = Caller::of(request.extensions());
        let tally = self.traffic.begin(request.uri().path(), caller);
        let request = request.map(|inner| {
            tonic::body::boxed(CountedBody {
                inner,
                tally: tally.clone(),
                side: Side::Request,
            })
        });
        CountedResponse {
            inner: Box::pin(self.inner.call(request)),
            tally,
        }
    }
}

/// The response of a [`Counted`] service, its body counted.
pub struct CountedResponse<F> {
    inner: Pin<Box<F>>,
    tally: Arc<Tally>,
}

impl<F, B, E> Future for CountedResponse<F>
where
    F: Future<Output = Result<http::Response<B>, E>>,
{
    type Output = Result<http::Response<CountedBody<B>>, E>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let response = ready!(self.inner.as_mut().poll(cx))?;
        Poll::Ready(Ok(response.map(|inner| CountedBody {
            inner,
            tally: self.tally.clone(),
            side: Side::Response,
        })))
    }
}

#[derive(Clone, Copy)]
enum Side {
    Request,
    Response,
}

/// A body that counts its data frames as they are polled and passes
/// everything through unchanged.
pub struct CountedBody<B> {
    inner: B,
    tally: Arc<Tally>,
    side: Side,
}

impl<B: Body<Data = Bytes> + Unpin> Body for CountedBody<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let this = self.get_mut();
        let frame = ready!(Pin::new(&mut this.inner).poll_frame(cx));
        if let Some(data) = frame
            .as_ref()
            .and_then(|frame| frame.as_ref().ok()?.data_ref())
        {
            let bytes = data.len() as u64;
            match this.side {
                Side::Request => this.tally.request_bytes.fetch_add(bytes, Ordering::Relaxed),
                Side::Response => this
                    .tally
                    .response_bytes
                    .fetch_add(bytes, Ordering::Relaxed),
            };
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests;
