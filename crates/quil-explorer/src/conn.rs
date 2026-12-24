//! The explorer's HTTP/1 connections, within [`ConnLimits`]: at most
//! `max_connections` open, idle ones closed after `header_read_timeout`,
//! and each response written out within `write_deadline` of its request
//! or its connection closed, so a client that never reads holds nothing
//! for longer. One client source keeps at most `connections_per_source` of
//! them, so it cannot close the explorer to the others.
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
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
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
async fn serve_connection(
    stream: TcpStream,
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
        deadline.arm(tokio::time::Instant::now() + limits.write_deadline);
        hyper::service::Service::call(&router, req.map(Body::new))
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

/// The write deadline of a connection's current response, set when its
/// request arrives.
#[derive(Debug, Default)]
struct WriteDeadline(Mutex<Option<tokio::time::Instant>>);

impl WriteDeadline {
    fn arm(&self, at: tokio::time::Instant) {
        *self.0.lock() = Some(at);
    }

    fn get(&self) -> Option<tokio::time::Instant> {
        *self.0.lock()
    }
}

/// A connection's socket whose writes fail once its response's deadline
/// has passed: hyper then ends the connection and drops the response,
/// with what its body held.
struct DeadlineIo {
    io: TcpStream,
    deadline: Arc<WriteDeadline>,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl DeadlineIo {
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

impl AsyncRead for DeadlineIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl AsyncWrite for DeadlineIo {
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
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
