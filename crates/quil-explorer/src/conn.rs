//! The explorer's HTTP/1 connections, within [`ConnLimits`]: at most
//! `max_connections` open, idle ones closed after `header_read_timeout`,
//! and each response written out within `write_deadline` of its request
//! or its connection closed, so a client that never reads holds nothing
//! for longer, whatever it asks for meanwhile. One client source keeps at
//! most `connections_per_source` of them, so it cannot close the explorer
//! to the others.
//!
//! HTTP/1 only: under HTTP/2 a client that grants no flow-control window
//! keeps a response's body without any write pending, so no write
//! deadline would end it.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::Router;
use hyper::body::{Bytes, Frame, Incoming, SizeHint};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

use crate::sources::{ClientSource, SourceLedger};
use crate::{ConnLimits, RefusalLog, Refused};

/// Accept and serve connections until `shutdown`, then let the open ones
/// finish (each response within its deadline).
pub(crate) async fn serve_connections(
    listener: TcpListener,
    router: Router,
    limits: ConnLimits,
    shutdown: impl Future<Output = ()>,
) {
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let sources = SourceLedger::new(limits.connections_per_source);
    let (closing, closing_rx) = watch::channel(false);
    let mut connections = JoinSet::new();
    let mut refusals = RefusalLog::default();
    let mut share_refusals = RefusalLog::default();
    let mut accept_failures = RefusalLog::default();
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let (stream, source) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => (stream, ClientSource::from(peer.ip())),
                Err(e) => {
                    if accept_failed(&e, &mut accept_failures, Instant::now()).is_some() {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        while connections.try_join_next().is_some() {}
        let now = Instant::now();
        if let Some(spell) = accept_failures.served(now) {
            tracing::info!(
                failed = spell.total,
                over_secs = spell.secs,
                "explorer accepts connections again after failed accepts",
            );
        }
        // Returned with the slot, when the connection closes: at the latest
        // at the header read timeout or the write deadline.
        let Some(held) = sources.hold(source, sources.new_item(), 1) else {
            drop(stream);
            log_over_share(&mut share_refusals, now, &sources);
            continue;
        };
        if let Some(spell) = share_refusals.served_after_quiet(now) {
            tracing::info!(
                refused = spell.total,
                over_secs = spell.secs,
                "explorer no longer closes new connections of sources at their share",
            );
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            drop((stream, held));
            log_refusal(&mut refusals, now, &limits, &sources);
            continue;
        };
        if let Some(spell) = refusals.served(now) {
            tracing::info!(
                refused = spell.total,
                over_secs = spell.secs,
                "explorer accepts connections again after closing those beyond its maximum open",
            );
        }
        let router = router.clone();
        let closing = closing_rx.clone();
        connections.spawn(async move {
            serve_connection(stream, source, router, limits, closing).await;
            drop((slot, held));
        });
    }
    drop(listener);
    closing.send_replace(true);
    while connections.join_next().await.is_some() {}
}

/// An accept error: one about a single connection is skipped (`None`);
/// any other (out of file descriptors) is retried after a second and
/// logged through `failures` like refusals: at once when a spell begins,
/// then as a count at most once per [`crate::REFUSAL_LOG_INTERVAL`]
/// (`Some(true)` when this one was logged).
fn accept_failed(e: &io::Error, failures: &mut RefusalLog, now: Instant) -> Option<bool> {
    if matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    ) {
        return None;
    }
    match failures.refused(now) {
        Refused::Began => tracing::warn!(
            error = %e,
            "explorer cannot accept connections; retrying each second (check the node's open \
             file limit)",
        ),
        Refused::Continues {
            refused,
            total,
            secs,
        } => tracing::warn!(
            error = %e,
            failed = refused,
            total,
            over_secs = secs,
            "explorer still cannot accept connections; retrying each second",
        ),
        Refused::Counted => return Some(false),
    }
    Some(true)
}

/// Log a connection closed at the cap: at once when a spell begins, then
/// as a count at most once per [`crate::REFUSAL_LOG_INTERVAL`].
fn log_refusal(
    refusals: &mut RefusalLog,
    now: Instant,
    limits: &ConnLimits,
    sources: &SourceLedger,
) {
    let refused = refusals.refused(now);
    if matches!(refused, Refused::Counted) {
        return;
    }
    let usage = sources.usage();
    match refused {
        Refused::Began => tracing::warn!(
            max_connections = limits.max_connections,
            sources = usage.sources,
            top_source_connections = usage.top,
            header_read_timeout_secs = limits.header_read_timeout.as_secs(),
            write_deadline_secs = limits.write_deadline.as_secs(),
            "explorer closes new connections: it holds its maximum open (many clients at once, \
             or clients keeping connections idle or responses unread; those close at the \
             header read timeout and the write deadline)",
        ),
        Refused::Continues {
            refused,
            total,
            secs,
        } => tracing::warn!(
            refused,
            total,
            over_secs = secs,
            max_connections = limits.max_connections,
            sources = usage.sources,
            top_source_connections = usage.top,
            "explorer still closes new connections: it holds its maximum open",
        ),
        Refused::Counted => {}
    }
}

/// Log a connection closed because its source keeps its share of them open,
/// bounded like [`log_refusal`].
fn log_over_share(refusals: &mut RefusalLog, now: Instant, sources: &SourceLedger) {
    let refused = refusals.refused(now);
    if matches!(refused, Refused::Counted) {
        return;
    }
    let usage = sources.usage();
    match refused {
        Refused::Began => tracing::warn!(
            source_share_connections = sources.share(),
            sources = usage.sources,
            top_source_connections = usage.top,
            "explorer closes new connections of a client source that keeps its share of them \
             open; one is accepted again once one of its own closes (behind a reverse proxy, \
             which makes all clients one source, set explorer.maxSourceSharePercent to 100)",
        ),
        Refused::Continues {
            refused,
            total,
            secs,
        } => tracing::warn!(
            refused,
            total,
            over_secs = secs,
            source_share_connections = sources.share(),
            sources = usage.sources,
            top_source_connections = usage.top,
            "explorer still closes new connections of client sources that keep their share of \
             them open",
        ),
        Refused::Counted => {}
    }
}

/// Serve one connection until it ends or `closing` turns true, then let
/// its response in progress finish.
async fn serve_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    source: ClientSource,
    router: Router,
    limits: ConnLimits,
    mut closing: watch::Receiver<bool>,
) {
    let deadline = Arc::new(WriteDeadline::default());
    let io = TokioIo::new(DeadlineIo {
        io: stream,
        deadline: deadline.clone(),
        timer: None,
    });
    let router = TowerToHyperService::new(router);
    let service = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
        req.extensions_mut().insert(source);
        let answer = deadline.begin(tokio::time::Instant::now() + limits.write_deadline);
        let call = hyper::service::Service::call(&router, req.map(Body::new));
        async move {
            let response = call.await?;
            Ok::<_, std::convert::Infallible>(response.map(|body| AnswerBody {
                body,
                _answer: answer,
            }))
        }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_read_timeout)
        .serve_connection(io, service);
    let mut conn = std::pin::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => return,
        _ = closing.wait_for(|closing| *closing) => conn.as_mut().graceful_shutdown(),
    }
    let _ = conn.await;
}

/// The write deadline of the oldest response a connection has not written
/// out, set when its request arrives. hyper can read a next request while a
/// response it has buffered waits for the client: that request does not
/// move the deadline.
#[derive(Debug, Default)]
struct WriteDeadline(Mutex<Deadlines>);

#[derive(Debug, Default)]
struct Deadlines {
    /// The oldest response not written out.
    oldest: Option<tokio::time::Instant>,
    /// The response whose body hyper has not taken whole; HTTP/1 answers
    /// one request at a time.
    current: Option<tokio::time::Instant>,
    /// The last request's: hyper's own answer to a malformed one begins no
    /// deadline, and is held to this one.
    last: Option<tokio::time::Instant>,
}

impl WriteDeadline {
    /// A request arrived, to be answered in full by `at`.
    fn begin(self: &Arc<Self>, at: tokio::time::Instant) -> Answer {
        let mut deadlines = self.0.lock();
        deadlines.oldest.get_or_insert(at);
        deadlines.current = Some(at);
        deadlines.last = Some(at);
        Answer {
            deadline: self.clone(),
            at,
        }
    }

    /// Everything hyper has taken so far is written out.
    fn flushed(&self) {
        let mut deadlines = self.0.lock();
        deadlines.oldest = deadlines.current;
    }

    fn get(&self) -> Option<tokio::time::Instant> {
        let deadlines = self.0.lock();
        deadlines.oldest.or(deadlines.last)
    }
}

/// A response until hyper has taken its whole body.
struct Answer {
    deadline: Arc<WriteDeadline>,
    at: tokio::time::Instant,
}

impl Drop for Answer {
    fn drop(&mut self) {
        let mut deadlines = self.deadline.0.lock();
        if deadlines.current == Some(self.at) {
            deadlines.current = None;
        }
    }
}

/// A response body that ends its [`Answer`] when hyper drops it.
struct AnswerBody {
    body: Body,
    _answer: Answer,
}

impl hyper::body::Body for AnswerBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.get_mut().body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// A connection's socket whose writes fail once its response's deadline
/// has passed: hyper then ends the connection and drops the response,
/// with what its body held.
struct DeadlineIo<S> {
    io: S,
    deadline: Arc<WriteDeadline>,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> DeadlineIo<S> {
    /// `Ready` with the error once the deadline has passed; else `Pending`,
    /// the task woken at the deadline, so a write the client never lets
    /// through fails then.
    fn passed(&mut self, cx: &mut Context<'_>) -> Poll<io::Error> {
        let Some(at) = self.deadline.get() else {
            return Poll::Pending;
        };
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
        if timer.deadline() != at {
            timer.as_mut().reset(at);
        }
        ready!(timer.as_mut().poll(cx));
        Poll::Ready(io::Error::new(
            io::ErrorKind::TimedOut,
            "a response missed the explorer's write deadline",
        ))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for DeadlineIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DeadlineIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Poll::Ready(e) = this.passed(cx) {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut this.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Poll::Ready(e) = this.passed(cx) {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut this.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // hyper flushes once its own write buffer is empty.
        let this = self.get_mut();
        ready!(Pin::new(&mut this.io).poll_flush(cx))?;
        this.deadline.flushed();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use axum::routing::{any, get};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    /// The most one read of a [`piped`] connection returns.
    const READ: usize = 56;

    /// A client's bytes, at most [`READ`] at a time.
    struct ShortReads<R>(R);

    impl<R: AsyncRead + Unpin> AsyncRead for ShortReads<R> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let mut bytes = [0; READ];
            let mut part = ReadBuf::new(&mut bytes[..READ.min(buf.remaining())]);
            ready!(Pin::new(&mut self.0).poll_read(cx, &mut part))?;
            buf.put_slice(part.filled());
            Poll::Ready(Ok(()))
        }
    }

    /// A connection over an in-memory pipe that holds 63 bytes: any request
    /// here, and less than any response (a 204 takes 64).
    fn piped(
        header_read_timeout: Duration,
    ) -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
        watch::Sender<bool>,
    ) {
        let router = Router::new()
            .route("/large", get(|| async { vec![0x5A; 1 << 20] }))
            .route("/small", get(|| async { vec![0x5A; 4 << 10] }))
            .route("/none", any(|| async { StatusCode::NO_CONTENT }));
        let limits = ConnLimits {
            header_read_timeout,
            write_deadline: Duration::from_secs(60),
            ..ConnLimits::SERVED
        };
        let (client, server) = tokio::io::duplex(63);
        let (read, write) = tokio::io::split(server);
        let server = tokio::io::join(ShortReads(read), write);
        let (closing, closing_rx) = watch::channel(false);
        let source = ClientSource::from(std::net::IpAddr::from([127, 0, 0, 1]));
        let conn = tokio::spawn(serve_connection(server, source, router, limits, closing_rx));
        (client, conn, closing)
    }

    /// When a connection ends whose client sends `requests`, each at its
    /// second, and never reads.
    async fn unread_ends_after(header_read_timeout: Duration, requests: &[(u64, &str)]) -> u64 {
        let t0 = tokio::time::Instant::now();
        let (client, conn, _closing) = piped(header_read_timeout);
        let (_unread, mut client) = tokio::io::split(client);
        let send = async {
            for (at, request) in requests {
                tokio::time::sleep_until(t0 + Duration::from_secs(*at)).await;
                if client.write_all(request.as_bytes()).await.is_err() {
                    break;
                }
            }
            std::future::pending::<()>().await;
        };
        tokio::select! {
            _ = conn => {}
            () = send => {}
            () = tokio::time::sleep(Duration::from_secs(1000)) => {}
        }
        t0.elapsed().as_secs()
    }

    const LARGE: &str = "GET /large HTTP/1.1\r\nhost: e\r\n\r\n";
    const SMALL: &str = "GET /small HTTP/1.1\r\nhost: e\r\n\r\n";
    /// Requests whose body, which no handler reads, ends in the read after
    /// the head's: hyper takes that rest once the response is buffered, and
    /// then reads the next request before the response is written out.
    const SMALL_WITH_BODY: &str =
        "GET /small HTTP/1.1\r\nhost: e\r\ncontent-length: 8\r\n\r\n12345678";
    const NONE_WITH_BODY: &str =
        "OPTIONS /none HTTP/1.1\r\nhost: e\r\ncontent-length: 8\r\n\r\n12345678";

    /// An unread response ends its connection by its own deadline, whatever
    /// the client sends after its request; hyper itself may end it at a
    /// malformed one.
    #[tokio::test(start_paused = true)]
    async fn a_later_request_leaves_an_unread_response_its_deadline() {
        let long = Duration::from_secs(300);
        let cases = [
            ("a large response", vec![(0, LARGE), (30, SMALL)]),
            (
                "a buffered response",
                vec![(0, SMALL_WITH_BODY), (25, SMALL)],
            ),
            (
                "a malformed request",
                vec![(0, SMALL_WITH_BODY), (25, "nonsense\r\n\r\n")],
            ),
        ];
        let mut ends = Vec::new();
        for (what, requests) in &cases {
            ends.push((*what, unread_ends_after(long, requests).await));
        }
        println!("REACH write-deadline later request ends={ends:?}");
        assert!(
            ends.iter().all(|(_, secs)| (25..=60).contains(secs)),
            "a later request moved an unread response's 60 s deadline: {ends:?}",
        );
    }

    /// Requests sent one after another do not keep a connection whose
    /// responses are never read.
    #[tokio::test(start_paused = true)]
    async fn repeated_requests_do_not_keep_an_unread_connection() {
        let requests: Vec<_> = (0..12).map(|i| (i * 25, NONE_WITH_BODY)).collect();
        let secs = unread_ends_after(Duration::from_secs(30), &requests).await;
        println!("REACH write-deadline repeated requests end={secs}");
        assert_eq!(
            secs, 60,
            "repeated requests kept a connection whose first response is unread",
        );
    }

    /// A response written out leaves the next one a deadline of its own.
    #[tokio::test(start_paused = true)]
    async fn a_response_after_a_read_one_has_its_own_deadline() {
        let (mut client, _conn, _closing) = piped(Duration::from_secs(300));
        for round in 0..3 {
            client.write_all(SMALL_WITH_BODY.as_bytes()).await.unwrap();
            // Read late, each within its deadline, all well past the first's.
            tokio::time::sleep(Duration::from_secs(50)).await;
            let mut read = Vec::new();
            while !read.ends_with(&[0x5A; 4 << 10]) {
                let n = client.read_buf(&mut read).await.unwrap();
                assert!(n > 0, "round {round}: closed after {} bytes", read.len());
            }
        }
    }

    /// Accepts failing for two minutes (out of file descriptors; retried
    /// each second) log a bounded number of lines: the first at once, then
    /// a count per interval. A failure about one connection logs nothing.
    #[test]
    fn accept_failures_are_logged_once_per_interval() {
        let mut failures = RefusalLog::default();
        let t0 = Instant::now();
        let reset = io::Error::from(io::ErrorKind::ConnectionReset);
        assert_eq!(accept_failed(&reset, &mut failures, t0), None);
        let out_of_fds = io::Error::from_raw_os_error(24);
        let logged = (0..120u64)
            .filter(|s| {
                accept_failed(&out_of_fds, &mut failures, t0 + Duration::from_secs(*s))
                    == Some(true)
            })
            .count();
        println!("REACH messages-bound accept failures logged={logged} of 120");
        assert_eq!(
            logged, 2,
            "VULNERABLE: 120 accept failures over 2 min logged {logged} lines (want the first \
             and one count)",
        );
    }
}
