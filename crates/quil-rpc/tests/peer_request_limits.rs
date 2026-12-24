//! What the peer listener's server takes in for one request: a stranger's
//! oversized one is refused before its body is buffered, and the largest
//! legitimate ones pass.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicIsize, Ordering::SeqCst};
use std::sync::Arc;

use quil_rpc::pqnoise_channel::{
    peer_endpoint, peer_server, pq_server_handshake, PeerLayers, PeerServer,
};
use quil_rpc::{FrameLookup, GlobalRpcServer, QuilPqNoiseConnector};
use quil_types::proto::global::{self, global_service_client::GlobalServiceClient};
use tonic::transport::Channel;
use tonic::Code;

/// Counts what threads of the server's runtime allocate and free.
struct ServerHeap;

static LIVE: AtomicIsize = AtomicIsize::new(0);
static PEAK: AtomicIsize = AtomicIsize::new(0);

thread_local! {
    static SERVER: Cell<bool> = const { Cell::new(false) };
}

fn count(bytes: isize) {
    if SERVER.try_with(Cell::get).unwrap_or(false) {
        let live = LIVE.fetch_add(bytes, SeqCst) + bytes;
        PEAK.fetch_max(live, SeqCst);
    }
}

unsafe impl GlobalAlloc for ServerHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        System.dealloc(at, layout)
    }
    // `realloc` keeps its default, which holds the old and new block at once.
}

#[global_allocator]
static HEAP: ServerHeap = ServerHeap;

/// One test at a time: the count is the process's.
static ALONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct NoFrames;

impl FrameLookup for NoFrames {
    fn get_latest_frame(&self) -> Result<global::GlobalFrame, String> {
        Err("n/a".into())
    }
    fn get_frame(&self, _: u64) -> Result<global::GlobalFrame, String> {
        Err("n/a".into())
    }
}

const MIB: usize = 1 << 20;

/// A channel to a server on the peer listener's transport, its services added
/// by `serve` from the server's own peer id, for a caller that is the node
/// itself (`own`) or a stranger.
async fn channel<F>(own: bool, serve: F) -> Channel
where
    F: FnOnce(PeerServer, Vec<u8>) -> tonic::transport::server::Router<PeerLayers> + Send + 'static,
{
    let node = quil_p2p::generate_falcon_signing_key();
    let caller = if own {
        node.clone()
    } else {
        quil_p2p::generate_falcon_signing_key()
    };
    let (address_tx, address) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .on_thread_start(|| SERVER.set(true))
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            address_tx.send(listener.local_addr().unwrap()).unwrap();
            let (tcp, _) = listener.accept().await.unwrap();
            let stream = pq_server_handshake(tcp, &node).await.unwrap();
            let incoming = futures::StreamExt::chain(
                tokio_stream::iter([Ok::<_, std::io::Error>(stream)]),
                tokio_stream::pending(),
            );
            let me = quil_p2p::Keypair::falcon_from_bytes(&node)
                .unwrap()
                .public()
                .to_peer_id();
            let router = serve(peer_server(), me.to_bytes());
            tokio::spawn(router.serve_with_incoming(incoming))
                .await
                .unwrap()
                .unwrap();
        });
    });
    let address = address.await.unwrap();
    let endpoint = tonic::transport::Endpoint::from_shared(format!("http://{address}")).unwrap();
    peer_endpoint(endpoint)
        .connect_with_connector(QuilPqNoiseConnector::new(caller))
        .await
        .unwrap()
}

/// The node's GlobalService, as its peer listener serves it.
async fn global_service(
    own: bool,
    with: impl FnOnce(GlobalRpcServer) -> GlobalRpcServer + Send + 'static,
) -> GlobalServiceClient<Channel> {
    let channel = channel(own, move |mut server, me| {
        let global = with(GlobalRpcServer::new(Arc::new(NoFrames)).with_self_peer_id(me));
        server.add_service(tonic::service::interceptor::InterceptedService::new(
            global.into_service(),
            quil_rpc::peer_auth_middleware::peer_auth_interceptor,
        ))
    })
    .await;
    GlobalServiceClient::new(channel)
}

/// The most heap the server held above its level when the count started.
fn peak_from(start: isize) -> usize {
    (PEAK.load(SeqCst) - start).max(0) as usize
}

fn start() -> isize {
    let live = LIVE.load(SeqCst);
    PEAK.store(live, SeqCst);
    live
}

/// 60 MiB addressed to a method only the node's own workers may call.
fn opaque_body() -> global::SendShardConsensusDirectRequest {
    global::SendShardConsensusDirectRequest {
        data: vec![0x5a; 60 * MIB],
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_strangers_60_mib_body_is_refused_before_it_is_buffered() {
    let _alone = ALONE.lock().await;
    let mut client = global_service(false, |server| server).await;
    let at = start();
    let refusal = client.send_shard_consensus_direct(opaque_body()).await;
    let peak = peak_from(at);
    println!("MEASURE opaque 60 MiB body: peak {peak} bytes, {refusal:?}");
    assert_eq!(refusal.unwrap_err().code(), Code::PermissionDenied);
    assert!(peak < MIB, "server heap peaked at {peak} bytes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_strangers_64_mib_key_list_is_refused_before_it_is_buffered() {
    let _alone = ALONE.lock().await;
    let mut client = global_service(false, |server| server).await;
    // Two wire bytes an entry: just under 64 MiB.
    let keys = global::GetForestNodesRequest {
        node_keys: vec![Vec::new(); 32 * MIB - 64],
        ..Default::default()
    };
    let at = start();
    let refusal = client.get_forest_nodes(keys).await;
    let peak = peak_from(at);
    println!("MEASURE 64 MiB of empty keys: peak {peak} bytes, {refusal:?}");
    assert!(refusal.is_err());
    assert!(peak < MIB, "server heap peaked at {peak} bytes");
}

/// The sizes a handler was handed.
type Sizes = Arc<std::sync::Mutex<Vec<usize>>>;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stranger_submits_the_largest_message_and_block() {
    let _alone = ALONE.lock().await;
    let sizes = Sizes::default();
    let seen = sizes.clone();
    let mut client = global_service(false, move |server| {
        let blocks = seen.clone();
        server
            .with_submit_handler(Arc::new(move |request| {
                seen.lock().unwrap().push(request.get_ref().data.len());
                Box::pin(async { Ok(()) })
            }))
            .with_consensus_delivery(Arc::new(move |request| {
                blocks.lock().unwrap().push(request.get_ref().data.len());
                Ok(())
            }))
    })
    .await;
    let largest = quil_p2p::protocol::MAX_MESSAGE_SIZE;
    let message = global::SubmitGlobalMessageRequest {
        data: vec![1; largest],
    };
    client
        .submit_global_message(message)
        .await
        .expect("SUBMIT: a 16 MiB message was refused");
    let block = global::SubmitGlobalConsensusRequest {
        bitmask: vec![1; 32],
        data: vec![1; largest],
    };
    client
        .submit_global_consensus(block)
        .await
        .expect("SUBMIT: a 16 MiB block was refused");
    assert_eq!(*sizes.lock().unwrap(), [largest, largest]);
}

/// A submission over the limit ends with `OutOfRange`: no sender, of this
/// release or an older one, sends it again for that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_strangers_oversized_submission_is_out_of_range() {
    let _alone = ALONE.lock().await;
    let mut client = global_service(false, |server| server).await;
    let message = global::SubmitGlobalMessageRequest {
        data: vec![1; 17 * MIB],
    };
    let at = start();
    let refusal = client.submit_global_message(message).await.unwrap_err();
    let peak = peak_from(at);
    assert_eq!(refusal.code(), Code::OutOfRange, "{refusal}");
    assert!(
        !quil_rpc::ArchiveClientError::Rpc(refusal).is_transport_failure(),
        "read as a transport failure, which a proof's sender retries"
    );
    println!("MEASURE 17 MiB submission: peak {peak} bytes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stranger_reads_the_largest_batches() {
    let _alone = ALONE.lock().await;
    let mut client = global_service(false, |server| server).await;
    let keys = quil_rpc::global_service::MAX_FOREST_BATCH_KEYS;
    let nodes = global::GetForestNodesRequest {
        shard_id: vec![1; 35],
        phase: 1,
        // borsh(NodeKey): a version, a nibble count, 32 bytes of nibbles.
        node_keys: vec![vec![1; 8 + 8 + 4 + 32]; keys],
    };
    client
        .get_forest_nodes(nodes)
        .await
        .expect("BATCH: the largest node read was refused");
    let values = global::GetForestValuesRequest {
        shard_id: vec![1; 35],
        phase: 1,
        keys: vec![
            global::ForestValueKey {
                version: u64::MAX,
                key_hash: vec![1; 32],
            };
            keys
        ],
    };
    client
        .get_forest_values(values)
        .await
        .expect("BATCH: the largest value read was refused");
    let blobs = global::GetVertexBlobsRequest {
        shard_key: vec![1; 35],
        phase: 1,
        blobs: vec![
            global::VertexBlobKey {
                id: vec![1; 64],
                version: u64::MAX,
            };
            keys
        ],
    };
    client
        .get_vertex_blobs(blobs)
        .await
        .expect("BATCH: the largest blob read was refused");
}

/// The node's workers and its own client present its identity: their
/// requests pass at any size its service took before, on a method strangers
/// are refused and on one they are held to a small limit on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_nodes_own_large_requests_pass() {
    let _alone = ALONE.lock().await;
    let sizes = Sizes::default();
    let seen = sizes.clone();
    let mut client = global_service(true, move |server| {
        let prover_messages = seen.clone();
        server
            .with_shard_direct_relay(Arc::new(move |_, _, data, _| {
                seen.lock().unwrap().push(data.len());
                Box::pin(async { true })
            }))
            .with_worker_prover_submitter(Arc::new(move |_, request| {
                prover_messages.lock().unwrap().push(request.len());
                Box::pin(async { Ok(true) })
            }))
    })
    .await;
    let body = global::SendShardConsensusDirectRequest {
        recipients: vec![vec![1; 32]],
        ..opaque_body()
    };
    client
        .send_shard_consensus_direct(body)
        .await
        .expect("OWN: the node's own request was refused");
    let message = global::SubmitWorkerProverMessageRequest {
        core_id: 1,
        request: vec![1; 60 * MIB],
    };
    client
        .submit_worker_prover_message(message)
        .await
        .expect("OWN: the node's own request was refused");
    assert_eq!(*sizes.lock().unwrap(), [60 * MIB, 60 * MIB]);
    let shards = global::GetAppShardsRequest {
        shard_key: vec![1; MIB],
        ..Default::default()
    };
    let answer = client.get_app_shards(shards).await;
    if let Err(status) = answer {
        assert_ne!(status.code(), Code::OutOfRange, "{status}");
        assert_ne!(status.code(), Code::PermissionDenied, "{status}");
    }
}

/// Each method for the node's own workers: a stranger gets
/// `PermissionDenied`, the node itself an answer from the handler.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_node_itself_reaches_its_workers_methods() {
    let _alone = ALONE.lock().await;
    for own in [false, true] {
        let mut client = global_service(own, |server| server).await;
        let answers = [
            (
                "GetWorkerInfo",
                client
                    .get_worker_info(global::GlobalGetWorkerInfoRequest::default())
                    .await
                    .err(),
            ),
            (
                "StreamGlobalMessages",
                client
                    .stream_global_messages(global::StreamGlobalMessagesRequest::default())
                    .await
                    .err(),
            ),
            (
                "GetArchiveEndpoints",
                client
                    .get_archive_endpoints(global::GetArchiveEndpointsRequest::default())
                    .await
                    .err(),
            ),
            (
                "SendShardConsensusDirect",
                client
                    .send_shard_consensus_direct(global::SendShardConsensusDirectRequest::default())
                    .await
                    .err(),
            ),
            (
                "SubmitWorkerProverMessage",
                client
                    .submit_worker_prover_message(
                        global::SubmitWorkerProverMessageRequest::default(),
                    )
                    .await
                    .err(),
            ),
            (
                "GetHistoricalCommittees",
                client
                    .get_historical_committees(global::GetHistoricalCommitteesRequest::default())
                    .await
                    .err(),
            ),
        ];
        for (method, refusal) in answers {
            let denied = refusal
                .as_ref()
                .is_some_and(|status| status.code() == Code::PermissionDenied);
            assert_eq!(denied, !own, "{method}, own {own}: {refusal:?}");
        }
    }
}

/// The node's PubSubProxy, as its peer listener serves it, and the sizes it
/// published.
async fn proxy(
    own: bool,
) -> (
    quil_types::proto::proxy::pub_sub_proxy_client::PubSubProxyClient<Channel>,
    Sizes,
) {
    use quil_rpc::pubsub_proxy::{P2pHandleShim, PubSubProxyServer};
    let sizes = Sizes::default();
    let published = sizes.clone();
    let channel = channel(own, move |mut server, me| {
        let shim = P2pHandleShim {
            peer_id_bytes: me,
            publish: Arc::new(move |_, data| published.lock().unwrap().push(data.len())),
            subscribe: Arc::new(|_| {}),
            unsubscribe: Arc::new(|_| {}),
            peer_count: Arc::new(|| 0),
            get_peer_score: Arc::new(|_| Box::pin(async { Ok(0.0) })),
            set_peer_score: Arc::new(|_, _| {}),
            add_peer_score: Arc::new(|_, _| {}),
            reconnect: Arc::new(|_| Box::pin(async { Ok(()) })),
            bootstrap: Arc::new(|| Box::pin(async { Ok(()) })),
            discover_peers: Arc::new(|| Box::pin(async { Ok(()) })),
            is_peer_connected: Arc::new(|_| false),
        };
        let (inbound, _) = tokio::sync::broadcast::channel(4);
        let proxy =
            PubSubProxyServer::new(shim, inbound, Arc::new(Vec::new), Arc::new(Vec::new), 0);
        server.add_service(tonic::service::interceptor::InterceptedService::new(
            proxy.into_service(),
            quil_rpc::peer_auth_middleware::peer_auth_interceptor,
        ))
    })
    .await;
    let client = quil_types::proto::proxy::pub_sub_proxy_client::PubSubProxyClient::new(channel);
    (client, sizes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_proxy_buffers_a_large_publish_from_the_node_alone() {
    let _alone = ALONE.lock().await;
    let publish = || quil_types::proto::proxy::PublishToBitmaskRequest {
        bitmask: vec![0, 0],
        data: vec![0x5a; 60 * MIB],
    };
    let (mut client, sizes) = proxy(false).await;
    let at = start();
    let refusal = client.publish_to_bitmask(publish()).await;
    let peak = peak_from(at);
    println!("MEASURE 60 MiB publish: peak {peak} bytes, {refusal:?}");
    assert_eq!(refusal.unwrap_err().code(), Code::PermissionDenied);
    assert!(peak < MIB, "server heap peaked at {peak} bytes");
    assert!(sizes.lock().unwrap().is_empty());

    let (mut client, sizes) = proxy(true).await;
    client.publish_to_bitmask(publish()).await.unwrap();
    assert_eq!(*sizes.lock().unwrap(), [60 * MIB]);
}
