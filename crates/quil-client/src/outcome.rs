//! Whether an operation the client sent took effect. A node accepts a bundle
//! once it has published it; the provers that execute it decide later, and a
//! refusal (a deploy below the application creation floor, a stale update)
//! is logged on their side and never reported back to the client. So a
//! command reports success only once a read of the network shows the
//! operation's effect, and otherwise fails, naming what it saw last.

use std::future::Future;
use std::time::Duration;

use tonic::transport::Channel;

use quil_types::proto::node::node_service_client::NodeServiceClient;
use quil_types::proto::node::GetVertexDataRequest;

/// How long a command waits for its operation's effect: sixty GLOBAL frames
/// at the slowest frame time, past the frame that carries it and the node's
/// catch-up to that frame.
pub const OUTCOME_WAIT: Duration = Duration::from_secs(600);

/// How often the effect is read while waiting: one GLOBAL frame.
pub const OUTCOME_POLL: Duration = Duration::from_secs(10);

/// Read with `probe` every `poll` until it shows `what` took effect, for at
/// most `wait`, which also bounds a read still unanswered when it ends. A
/// failed read counts as not yet seen; the last one is named in the error the
/// wait ends with. `check` tells the operator how to look again later.
pub async fn await_outcome<F, Fut>(
    what: &str,
    check: &str,
    wait: Duration,
    poll: Duration,
    mut probe: F,
) -> anyhow::Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = anyhow::Result<bool>>,
{
    let start = tokio::time::Instant::now();
    loop {
        let left = wait.saturating_sub(start.elapsed());
        let last = match tokio::time::timeout(left, probe()).await {
            Ok(Ok(true)) => return Ok(()),
            Ok(Ok(false)) => None,
            Ok(Err(error)) => Some(error),
            Err(_) => Some(anyhow::anyhow!("no answer before the wait ended")),
        };
        if start.elapsed() + poll > wait {
            let read = last.map_or(String::new(), |error| {
                format!(" (the last read failed: {error:#})")
            });
            anyhow::bail!(
                "{what} is not on the network after {} s{read}: the network refused it or has \
                 not executed it yet. A refusal is decided by the provers that execute it and \
                 is not reported to this client; their logs name it. {check}",
                start.elapsed().as_secs()
            );
        }
        tokio::time::sleep(poll).await;
    }
}

/// How long and how often an operation's effect is read.
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    pub wait: Duration,
    pub poll: Duration,
}

/// The pace of every command.
pub const OUTCOME_PACE: Pace = Pace {
    wait: OUTCOME_WAIT,
    poll: OUTCOME_POLL,
};

/// What a command prints for a hyperedge it added: a node answers a
/// hyperedge read from its main store alone, so one that holds the
/// application in a worker's store, or not at all, shows none.
pub const HYPEREDGE_UNCONFIRMED: &str =
    "not confirmed: the provers that execute it may still refuse it, and a node serves \
     hyperedges from its main store only, so finding none proves nothing; the log of a node \
     covering the application names a refusal";

/// What a command prints for a removal: a node serves what was added at an
/// address, whether or not it was removed since.
pub const REMOVAL_UNCONFIRMED: &str =
    "not confirmed: the provers that execute it may still refuse it, and a node serves what \
     was added at an address even after its removal; the log of a node covering the \
     application names a refusal";

/// An operation whose effect a read of one vertex shows.
pub struct Effect<'a> {
    /// The operation, as the operator reads it.
    pub what: String,
    /// The 64-byte address of the vertex it changes.
    pub address: &'a [u8],
    /// That vertex as read before the operation.
    pub before: Option<&'a [u8]>,
    /// What to do when no read shows the effect in time.
    pub later: &'a str,
}

/// [`Effect::later`] of an operation the same command never pays for twice.
pub const RUN_AGAIN: &str = "If it lands later, the same command says the network already holds \
                             it and pays nothing.";

/// Submit with `send` the operation of `effect`, which is that `holds` is
/// true of its vertex, and return the line to print once a read shows it.
/// Nothing is sent when the vertex held it already. The test is what the
/// vertex holds, not that it changed: another operation changes it too.
pub async fn confirm_effect(
    client: &NodeServiceClient<Channel>,
    effect: Effect<'_>,
    holds: impl Fn(&[u8]) -> bool,
    send: impl Future<Output = anyhow::Result<()>>,
    pace: Pace,
) -> anyhow::Result<String> {
    let Effect {
        what,
        address,
        before,
        later,
    } = effect;
    if before.is_some_and(&holds) {
        return Ok(format!(
            "Nothing sent or paid: the network already holds the {what}"
        ));
    }
    send.await?;
    await_outcome(&format!("the {what}"), later, pace.wait, pace.poll, || {
        let (mut probe, holds) = (client.clone(), &holds);
        async move {
            Ok(vertex(&mut probe, address)
                .await?
                .is_some_and(|v| holds(&v)))
        }
    })
    .await?;
    Ok(format!("Confirmed, read back from the network: {what}"))
}

/// The vertex at the 64-byte `address` before a write or a deploy that
/// changes it; a failed read refuses the operation before anything is paid,
/// as its effect could not be told from what was there.
pub async fn vertex_before_write(
    client: &mut NodeServiceClient<Channel>,
    address: &[u8],
) -> anyhow::Result<Option<Vec<u8>>> {
    vertex(client, address).await.map_err(|e| {
        anyhow::anyhow!("{e:#}; the effect could not be confirmed without it, so nothing was sent")
    })
}

/// Submit with `send` the deploy of the `kind` application its configuration
/// derives at `domain`, and return once the network holds it. `send` runs only
/// once a read shows no application there: a deploy derives the same domain as
/// an earlier one of the same configuration (of the same keys, for a
/// hypergraph or compute deploy), so the older application would pass for its
/// effect.
pub async fn confirm_deploy(
    client: &NodeServiceClient<Channel>,
    kind: &str,
    domain: &[u8; 32],
    send: impl Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    let shown = hex::encode(domain);
    let mut address = domain.to_vec();
    address.extend_from_slice(&quil_execution::hypergraph_state::HYPERGRAPH_METADATA_ADDRESS);
    let before = vertex_before_write(&mut client.clone(), &address).await?;
    anyhow::ensure!(
        before.is_none(),
        "a {kind} with this configuration is already deployed at {shown}; nothing sent"
    );
    send.await?;
    await_outcome(
        &format!("the {kind} deploy at {shown}"),
        &format!("If it lands later, its metadata vertex shows at {shown}."),
        OUTCOME_WAIT,
        OUTCOME_POLL,
        || {
            let (mut probe, address) = (client.clone(), &address);
            async move { Ok(vertex(&mut probe, address).await?.is_some()) }
        },
    )
    .await
}

/// Return once the vertex at the 64-byte `address` holds data other than
/// `before`, its value when the write was sent: sealed data is encrypted
/// afresh by every write.
pub async fn confirm_vertex_write(
    client: &NodeServiceClient<Channel>,
    address: &[u8],
    before: Option<Vec<u8>>,
) -> anyhow::Result<()> {
    await_change(client, address, before, OUTCOME_PACE).await
}

/// [`confirm_vertex_write`] at `pace`.
pub(crate) async fn await_change(
    client: &NodeServiceClient<Channel>,
    address: &[u8],
    before: Option<Vec<u8>>,
    pace: Pace,
) -> anyhow::Result<()> {
    let shown = hex::encode(address);
    await_outcome(
        &format!("the write of vertex {shown}"),
        "If it lands later, the vertex's data changes.",
        pace.wait,
        pace.poll,
        || {
            let mut probe = client.clone();
            let before = before.clone();
            async move {
                let now = vertex(&mut probe, address).await?;
                Ok(now.is_some() && now != before)
            }
        },
    )
    .await
}

/// The data of the vertex at the 64-byte `address` (application ‖ data
/// address) as the node reads it; `None` when it holds none.
pub async fn vertex(
    client: &mut NodeServiceClient<Channel>,
    address: &[u8],
) -> anyhow::Result<Option<Vec<u8>>> {
    let response = client
        .get_vertex_data(tonic::Request::new(GetVertexDataRequest {
            address: address.to_vec(),
            full_data: true,
        }))
        .await
        .map_err(|e| anyhow::anyhow!("read vertex {}: {e}", hex::encode(address)))?
        .into_inner();
    let present = response.present != Some(false) && !response.raw_data.is_empty();
    Ok(present.then_some(response.raw_data))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    use quil_types::proto::node::GetVertexDataResponse;
    use tonic::codegen::{http, BoxFuture, Service};

    use super::*;

    /// A vertex read's answer: its data, `None` when absent, or a failure.
    type Read = Result<Option<&'static [u8]>, tonic::Code>;

    /// Vertices by 64-byte address, as a test changes them under a [`Node`].
    pub(crate) type Vertices = Arc<Mutex<HashMap<Vec<u8>, Vec<u8>>>>;

    /// The pace of an operation that takes effect: it ends with the read that
    /// shows it, however slow the host.
    pub(crate) const LANDING: Pace = Pace {
        wait: OUTCOME_WAIT,
        poll: Duration::from_millis(20),
    };

    /// The pace of an operation that never takes effect: a few reads.
    pub(crate) const BRIEF: Pace = Pace {
        wait: Duration::from_millis(500),
        poll: Duration::from_millis(20),
    };

    #[derive(Clone)]
    enum Source {
        /// The n-th read is answered with the n-th, the last one from then on.
        Reads(Arc<Vec<Read>>),
        /// Each read is answered with the vertex at its address.
        Vertices(Vertices),
    }

    /// A node that answers vertex reads from its source, and nothing else.
    #[derive(Clone)]
    struct Node {
        source: Source,
        served: Arc<AtomicUsize>,
    }

    impl tonic::server::NamedService for Node {
        const NAME: &'static str = "quilibrium.node.node.pb.NodeService";
    }

    impl tonic::server::UnaryService<GetVertexDataRequest> for Node {
        type Response = GetVertexDataResponse;
        type Future = BoxFuture<tonic::Response<Self::Response>, tonic::Status>;

        fn call(&mut self, request: tonic::Request<GetVertexDataRequest>) -> Self::Future {
            let n = self.served.fetch_add(1, Ordering::SeqCst);
            let read = match &self.source {
                Source::Reads(reads) => {
                    reads[n.min(reads.len() - 1)].map(|data| data.map(<[u8]>::to_vec))
                }
                Source::Vertices(vertices) => Ok(vertices
                    .lock()
                    .unwrap()
                    .get(&request.get_ref().address)
                    .cloned()),
            };
            Box::pin(async move {
                let data = read.map_err(|code| tonic::Status::new(code, "node busy"))?;
                Ok(tonic::Response::new(GetVertexDataResponse {
                    present: Some(data.is_some()),
                    raw_data: data.unwrap_or_default(),
                    ..Default::default()
                }))
            })
        }
    }

    impl Service<http::Request<tonic::body::BoxBody>> for Node {
        type Response = http::Response<tonic::body::BoxBody>;
        type Error = Infallible;
        type Future = BoxFuture<Self::Response, Self::Error>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, request: http::Request<tonic::body::BoxBody>) -> Self::Future {
            let node = self.clone();
            Box::pin(async move {
                if !request.uri().path().ends_with("/GetVertexData") {
                    return Ok(tonic::Status::unimplemented("not a vertex read").into_http());
                }
                let mut grpc = tonic::server::Grpc::new(tonic::codec::ProstCodec::default());
                Ok(grpc.unary(node, request).await)
            })
        }
    }

    /// A client of a [`Node`] serving `reads`, and the count of reads served.
    async fn node(reads: &[Read]) -> (NodeServiceClient<Channel>, Arc<AtomicUsize>) {
        serve(Source::Reads(Arc::new(reads.to_vec()))).await
    }

    /// A client of a [`Node`] that holds `vertices`.
    pub(crate) async fn node_holding(vertices: &Vertices) -> NodeServiceClient<Channel> {
        serve(Source::Vertices(vertices.clone())).await.0
    }

    async fn serve(source: Source) -> (NodeServiceClient<Channel>, Arc<AtomicUsize>) {
        let served = Arc::new(AtomicUsize::new(0));
        let node = Node {
            source,
            served: served.clone(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let incoming = futures::stream::unfold(listener, |listener| async {
            Some((listener.accept().await.map(|(stream, _)| stream), listener))
        });
        // Ends with the test's runtime.
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(node)
                .serve_with_incoming(incoming),
        );
        let endpoint = Channel::from_shared(endpoint).unwrap();
        let channel = endpoint.connect().await.unwrap();
        (NodeServiceClient::new(channel), served)
    }

    /// Deploy at a domain whose metadata vertex the node reads as `reads`:
    /// the outcome, and whether the deploy was sent.
    async fn deploy(reads: &[Read]) -> (Result<(), String>, bool) {
        let (client, _) = node(reads).await;
        let sent = AtomicBool::new(false);
        let outcome = confirm_deploy(&client, "hypergraph", &[7; 32], async {
            sent.store(true, Ordering::SeqCst);
            Ok(())
        })
        .await
        .map_err(|e| format!("{e:#}"));
        (outcome, sent.load(Ordering::SeqCst))
    }

    /// The provers refuse a redeploy under the same keys. Sent after a failed
    /// first read, it would be reported deployed on the older application.
    #[tokio::test]
    async fn a_deploy_whose_first_read_fails_is_refused_before_it_is_sent() {
        let (outcome, sent) = deploy(&[Err(tonic::Code::Unavailable), Ok(Some(b"older"))]).await;
        assert!(
            !sent
                && outcome.as_ref().is_err_and(|e| {
                    e.contains("read vertex 0707")
                        && e.contains("node busy")
                        && e.contains("nothing was sent")
                }),
            "deploy_sent_unread: sent {sent}, {outcome:?}"
        );
    }

    #[tokio::test]
    async fn a_deploy_already_present_is_refused_before_it_is_sent() {
        let (outcome, sent) = deploy(&[Ok(Some(b"older"))]).await;
        assert!(
            !sent
                && outcome
                    .as_ref()
                    .is_err_and(|e| e.contains("already deployed at 0707")),
            "present_deploy_sent: sent {sent}, {outcome:?}"
        );
        // Absent before and present after, it is sent and confirmed.
        let (outcome, sent) = deploy(&[Ok(None), Ok(Some(b"new"))]).await;
        assert!(
            sent && outcome.is_ok(),
            "absent_deploy_refused: sent {sent}, {outcome:?}"
        );
    }

    #[tokio::test]
    async fn a_vertex_write_is_confirmed_only_once_its_data_changes() {
        let (mut client, served) = node(&[
            Ok(Some(b"older")),
            Ok(Some(b"older")),
            Ok(Some(b"older")),
            Ok(Some(b"new")),
        ])
        .await;
        let address = [7; 64];
        let before = vertex_before_write(&mut client, &address).await.unwrap();
        let pace = Pace {
            wait: OUTCOME_WAIT,
            poll: Duration::from_millis(1),
        };
        let outcome = await_change(&client, &address, before, pace).await;
        let reads = served.load(Ordering::SeqCst);
        assert!(
            outcome.is_ok() && reads == 4,
            "unchanged_vertex_confirmed: after {reads} reads, {outcome:?}"
        );
    }

    /// A read may take as long as the channel allows (120 s).
    #[tokio::test(start_paused = true)]
    async fn a_read_unanswered_when_the_wait_ends_does_not_extend_it() {
        let start = tokio::time::Instant::now();
        let error = await_outcome("the op", "", OUTCOME_WAIT, OUTCOME_POLL, || async {
            tokio::time::sleep(Duration::from_secs(120)).await;
            Ok(false)
        })
        .await
        .unwrap_err()
        .to_string();
        assert!(
            start.elapsed() <= OUTCOME_WAIT && error.contains("no answer before the wait ended"),
            "wait_overrun: {:?}: {error}",
            start.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_outcome_seen_late_in_the_wait_is_success() {
        let reads = AtomicUsize::new(0);
        let seen = await_outcome("the op", "", OUTCOME_WAIT, OUTCOME_POLL, || async {
            let n = reads.fetch_add(1, Ordering::SeqCst);
            match n {
                0 => Err(anyhow::anyhow!("node busy")),
                1..=3 => Ok(false),
                _ => Ok(true),
            }
        })
        .await;
        assert!(seen.is_ok(), "outcome_missed: {seen:?}");
        assert_eq!(reads.load(Ordering::SeqCst), 5);
    }

    #[tokio::test(start_paused = true)]
    async fn an_outcome_never_seen_fails_once_the_wait_ends() {
        let reads = AtomicUsize::new(0);
        let start = tokio::time::Instant::now();
        let error = await_outcome("the op", "Check X.", OUTCOME_WAIT, OUTCOME_POLL, || async {
            reads.fetch_add(1, Ordering::SeqCst);
            Err(anyhow::anyhow!("node busy"))
        })
        .await
        .unwrap_err()
        .to_string();
        assert!(start.elapsed() <= OUTCOME_WAIT, "{:?}", start.elapsed());
        // A read at the start and one each poll through the wait.
        assert_eq!(
            reads.load(Ordering::SeqCst) as u64,
            OUTCOME_WAIT.as_secs() / OUTCOME_POLL.as_secs() + 1
        );
        for part in [
            "the op is not on the network",
            "node busy",
            "refused it",
            "Check X.",
        ] {
            assert!(
                error.contains(part),
                "unconfirmed_text: {part:?} missing: {error}"
            );
        }
    }
}
