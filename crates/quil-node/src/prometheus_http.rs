//! The `--prometheus-server` endpoint: a minimal HTTP/1.1 responder
//! (`Connection: close`) that answers every request with the metrics.
//! Scrape traffic does not justify a web framework.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::AbortHandle;
use tokio::time::{timeout, Instant};
use tracing::{info, warn};

/// How often refused connections are logged.
const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// Connections held at once. Another takes the place of the oldest that
    /// has sent no request, and is closed if each has.
    connections: usize,
    /// How long a request is waited for; without one the connection is
    /// closed.
    head: Duration,
    /// How long the client may take nothing of its answer.
    progress: Duration,
    /// How long the answer may take in all, its connection's shutdown too.
    write: Duration,
}

impl Limits {
    /// A connection returns its slot when it is answered, or 62 s after it
    /// opened at the latest.
    pub(crate) const SERVED: Self = Self {
        connections: 8,
        head: Duration::from_secs(2),
        progress: Duration::from_secs(10),
        write: Duration::from_secs(60),
    };
}

/// The connections that have sent no request yet, the oldest first, each
/// with its slot. Whoever takes one out has the slot.
type Waiting = Arc<Mutex<VecDeque<Waiter>>>;

struct Waiter {
    id: u64,
    slot: OwnedSemaphorePermit,
    task: AbortHandle,
}

/// Takes connection `id` out: its slot, unless another connection has it.
fn take_out(waiting: &Waiting, id: u64) -> Option<OwnedSemaphorePermit> {
    let mut waiting = waiting.lock();
    let at = waiting.iter().position(|waiter| waiter.id == id)?;
    waiting.remove(at).map(|waiter| waiter.slot)
}

/// Answer each connection with what `render` returns.
pub(crate) async fn serve<F>(listener: TcpListener, render: F, limits: Limits)
where
    F: Fn() -> String + Clone + Send + 'static,
{
    let slots = Arc::new(Semaphore::new(limits.connections));
    let waiting = Waiting::default();
    let mut refusals = Refusals::default();
    for id in 0u64.. {
        // The connections accepted before this one see their requests first.
        tokio::task::yield_now().await;
        let Ok((mut stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let slot = slots.clone().try_acquire_owned().ok().or_else(|| {
            let oldest = waiting.lock().pop_front()?;
            oldest.task.abort();
            Some(oldest.slot)
        });
        let Some(slot) = slot else {
            drop(stream);
            if let Some(refused) = refusals.refused(Instant::now()) {
                warn!(
                    refused,
                    max_connections = limits.connections,
                    unread_secs = limits.progress.as_secs(),
                    write_deadline_secs = limits.write.as_secs(),
                    "prometheus endpoint closes new connections: it is answering its maximum \
                     (scrapers that do not read their answer, or slowly; those close once they \
                     take nothing for unread_secs, and at the write deadline)",
                );
            }
            continue;
        };
        if let Some(refused) = refusals.served(Instant::now()) {
            info!(
                refused,
                "prometheus endpoint no longer closes new connections"
            );
        }
        let render = render.clone();
        let others = waiting.clone();
        // Locked until the connection is among them, so that its task finds
        // it there.
        let mut waiting = waiting.lock();
        let task = tokio::spawn(async move {
            let asked = asks(&mut stream, limits).await;
            let slot = take_out(&others, id);
            if asked && slot.is_some() {
                answer(stream, render, limits).await;
            }
        });
        waiting.push_back(Waiter {
            id,
            slot,
            task: task.abort_handle(),
        });
    }
}

/// Whether the client sends a request, whatever it asks for.
async fn asks<S: AsyncRead + Unpin>(stream: &mut S, limits: Limits) -> bool {
    let mut head = [0u8; 2048];
    matches!(timeout(limits.head, stream.read(&mut head)).await, Ok(Ok(n)) if n > 0)
}

/// Answer one connection, while its client takes some of the answer in each
/// [`Limits::progress`].
async fn answer<S>(mut stream: S, render: impl Fn() -> String, limits: Limits)
where
    S: AsyncWrite + Unpin,
{
    let body = render();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len(),
    );
    let response = head + &body;
    drop(body);
    let _ = timeout(limits.write, async {
        let mut rest = response.as_bytes();
        while !rest.is_empty() {
            let written = timeout(limits.progress, stream.write(rest)).await??;
            if written == 0 {
                break;
            }
            rest = &rest[written..];
        }
        timeout(limits.progress, stream.shutdown()).await?
    })
    .await;
}

/// Refused connections, logged at the first and then as a count at most
/// once per [`REFUSAL_LOG_INTERVAL`] until none is refused for as long.
#[derive(Debug, Default)]
struct Refusals {
    spell: Option<Spell>,
}

#[derive(Debug)]
struct Spell {
    total: u64,
    logged: Instant,
    last: Instant,
}

impl Refusals {
    /// Count a refusal; the spell's count so far when it is to be logged.
    fn refused(&mut self, now: Instant) -> Option<u64> {
        let Some(spell) = &mut self.spell else {
            self.spell = Some(Spell {
                total: 1,
                logged: now,
                last: now,
            });
            return Some(1);
        };
        spell.total += 1;
        spell.last = now;
        if now.saturating_duration_since(spell.logged) < REFUSAL_LOG_INTERVAL {
            return None;
        }
        spell.logged = now;
        Some(spell.total)
    }

    /// A connection was served; the ended spell's count, to be logged.
    fn served(&mut self, now: Instant) -> Option<u64> {
        let last = self.spell.as_ref()?.last;
        if now.saturating_duration_since(last) < REFUSAL_LOG_INTERVAL {
            return None;
        }
        self.spell.take().map(|spell| spell.total)
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpStream;

    use super::*;

    /// More than the socket buffers of a connection take.
    fn large() -> String {
        "m".repeat(16 << 20)
    }

    async fn ask(addr: std::net::SocketAddr) -> TcpStream {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        // A refused connection may already be reset.
        let _ = stream.write_all(b"GET /metrics HTTP/1.1\r\n\r\n").await;
        stream
    }

    async fn is_answered(stream: &mut TcpStream) -> bool {
        matches!(stream.read(&mut [0u8; 16]).await, Ok(n) if n > 0)
    }

    /// Eight clients that never read are all the endpoint holds: a ninth is
    /// refused, and one is answered again once their deadline has passed.
    #[tokio::test]
    async fn unread_answers_hold_at_most_the_connection_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let limits = Limits {
            progress: Duration::from_secs(5),
            ..Limits::SERVED
        };
        let server = tokio::spawn(serve(listener, large, limits));
        let mut unread = Vec::new();
        for _ in 0..8 {
            unread.push(ask(addr).await);
        }
        let ninth = is_answered(&mut ask(addr).await).await;
        println!("REACH prometheus connections ninth answered={ninth}");
        assert!(
            !ninth,
            "a ninth connection was answered beside eight unread"
        );
        let again = timeout(Duration::from_secs(60), async {
            while !is_answered(&mut ask(addr).await).await {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        assert!(again.is_ok(), "the unread connections kept their slots");
        for stream in &mut unread {
            assert!(
                is_answered(stream).await,
                "one of the first eight was refused"
            );
        }
        server.abort();
    }

    /// Eight clients that connect, send nothing and connect again when they
    /// are closed: each of a scraper's connections is answered.
    #[tokio::test]
    async fn idle_connections_give_way_to_a_scraper() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let limits = Limits {
            head: Duration::from_secs(600),
            ..Limits::SERVED
        };
        let server = tokio::spawn(serve(listener, || "up 1\n".into(), limits));
        let (opened, mut open) = tokio::sync::mpsc::unbounded_channel();
        let mut idle = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let opened = opened.clone();
            idle.spawn(async move {
                loop {
                    let mut stream = TcpStream::connect(addr).await.unwrap();
                    let _ = opened.send(());
                    let _ = stream.read(&mut [0u8; 16]).await;
                }
            });
        }
        for _ in 0..8 {
            open.recv().await.unwrap();
        }
        let mut answered = 0;
        for _ in 0..20 {
            answered += usize::from(is_answered(&mut ask(addr).await).await);
        }
        println!("REACH prometheus idle answered={answered}");
        assert_eq!(answered, 20, "idle connections kept a scraper out");
        server.abort();
    }

    /// What `client` gets of the answer to it, and the seconds it took,
    /// reading `chunk` bytes every `every`.
    async fn read_slowly(body: usize, chunk: usize, every: Duration) -> (usize, u64) {
        let (mut client, server) = tokio::io::duplex(1024);
        let t0 = Instant::now();
        let server = tokio::spawn(async move {
            answer(server, move || "m".repeat(body), Limits::SERVED).await;
            t0.elapsed().as_secs()
        });
        let mut read = 0;
        while !server.is_finished() {
            tokio::time::sleep(every).await;
            read += client.read(&mut vec![0; chunk]).await.unwrap();
        }
        let mut rest = Vec::new();
        read += client.read_to_end(&mut rest).await.unwrap();
        (read, server.await.unwrap())
    }

    /// An answer still being read is not cut, though it takes longer than a
    /// client may take nothing.
    #[tokio::test(start_paused = true)]
    async fn a_slowly_read_answer_is_sent_whole() {
        let (read, secs) = read_slowly(64 << 10, 1024, Duration::from_millis(500)).await;
        println!("REACH prometheus slow read={read} secs={secs}");
        assert!(secs > 20, "the reader was not slow: {secs} s");
        assert!(
            read > 64 << 10,
            "a steadily read answer was cut at {read} bytes after {secs} s"
        );
    }

    /// A client that takes a byte at a time has a minute in all.
    #[tokio::test(start_paused = true)]
    async fn a_trickling_reader_is_ended_at_the_write_deadline() {
        let (_, secs) = read_slowly(1 << 20, 1, Duration::from_secs(5)).await;
        assert_eq!(secs, 60, "a trickling reader kept its slot for {secs} s");
    }

    /// An answer its client never reads ends at the progress deadline.
    #[tokio::test(start_paused = true)]
    async fn an_unread_answer_ends_at_its_deadline() {
        let (_client, server) = tokio::io::duplex(1024);
        let t0 = Instant::now();
        let answered = timeout(
            Duration::from_secs(600),
            answer(server, large, Limits::SERVED),
        )
        .await;
        let secs = t0.elapsed().as_secs();
        println!(
            "REACH prometheus deadline ended={} secs={secs}",
            answered.is_ok()
        );
        assert_eq!(
            secs, 10,
            "an unread answer did not end at its 10 s deadline"
        );
    }

    #[test]
    fn refusals_are_logged_once_per_interval() {
        let mut refusals = Refusals::default();
        let t0 = Instant::now();
        let at = |secs| t0 + Duration::from_secs(secs);
        let logged: Vec<_> = (0..120).filter_map(|s| refusals.refused(at(s))).collect();
        assert_eq!(logged, [1, 61]);
        assert_eq!(refusals.served(at(178)), None);
        assert_eq!(refusals.served(at(179)), Some(120));
        assert_eq!(refusals.served(at(400)), None);
    }
}
