//! What the peer listener's server takes in for one request: a stranger's
//! oversized one is refused before its body is buffered, and the largest
//! legitimate ones pass.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicIsize, Ordering::SeqCst};
use std::sync::Arc;

use quil_rpc::pqnoise_channel::{peer_endpoint, peer_server, pq_server_handshake};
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
    F: FnOnce(tonic::transport::Server, Vec<u8>) -> tonic::transport::server::Router
        + Send
        + 'static,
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
