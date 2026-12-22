//! What a stranger's unfinished requests hold on the peer listener: the
//! bytes they sent, under a bound for all of them, until a deadline.
//!
//! Each request is a raw h2 stream over the listener's transport, so a
//! test can declare a message and send only part of it.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicIsize, Ordering::SeqCst};
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use h2::client::{ResponseFuture, SendRequest};
use h2::{RecvStream, SendStream};
use quil_rpc::onion_service::OnionTransport;
use quil_rpc::peer_auth_middleware::peer_auth_interceptor;
use quil_rpc::pqnoise_channel::{
    peer_server, pq_client_handshake, pq_server_handshake, PEER_CONNECTION_WINDOW,
    PEER_STREAM_WINDOW,
};
use quil_rpc::request_budget::FLOOR;
use quil_rpc::request_limits::{weight_for, Limited, TONIC_DEFAULT};
use quil_rpc::{FrameLookup, GlobalRpcServer};
use quil_types::proto::global::{self, onion_service_server::OnionServiceServer};
use tonic::service::interceptor::InterceptedService;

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

const KIB: usize = 1 << 10;
const MIB: usize = 1 << 20;

const SUBMIT: &str = "/quilibrium.node.global.pb.GlobalService/SubmitGlobalMessage";
/// Refused to a stranger before its body is read: an answer proves the
/// server read the connection up to it.
const PROBE: &str = "/quilibrium.node.global.pb.GlobalService/GetWorkerInfo";
const CONNECT: &str = "/quilibrium.node.global.pb.OnionService/Connect";

/// The node's GlobalService and OnionService, as its peer listener serves
/// them, on the one connection `listener` accepts.
async fn serve(listener: tokio::net::TcpListener, node: Vec<u8>) {
    let (tcp, _) = listener.accept().await.unwrap();
    let stream = pq_server_handshake(tcp, &node).await.unwrap();
    let incoming = futures::StreamExt::chain(
        tokio_stream::iter([Ok::<_, std::io::Error>(stream)]),
        tokio_stream::pending(),
    );
    let me = quil_p2p::Keypair::falcon_from_bytes(&node)
        .unwrap()
        .public()
        .to_peer_id()
        .to_bytes();
    let global = GlobalRpcServer::new(Arc::new(NoFrames)).with_self_peer_id(me.clone());
    let onion = Limited::new(
        OnionServiceServer::new(OnionTransport::new(me.clone(), Arc::new(|_: &[u8]| None))),
        OnionServiceServer::max_decoding_message_size,
        Some(&me),
        TONIC_DEFAULT,
    );
    let _ = peer_server()
        .add_service(InterceptedService::new(
            global.into_service(),
            peer_auth_interceptor,
        ))
        .add_service(InterceptedService::new(onion, peer_auth_interceptor))
        .serve_with_incoming(incoming)
        .await;
}

/// A server on its own runtime, whose threads' heap is counted.
fn counted_server() -> SocketAddr {
    let node = quil_p2p::generate_falcon_signing_key();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .on_thread_start(|| SERVER.set(true))
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            tokio::spawn(serve(listener, node)).await.unwrap();
        });
    });
    address
}

/// A stranger's h2 connection to `address`, with the transport's windows.
async fn connect(address: SocketAddr) -> SendRequest<Bytes> {
    let caller = quil_p2p::generate_falcon_signing_key();
    let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
    let (_, stream) = pq_client_handshake(tcp, &caller).await.unwrap();
    let (client, connection) = h2::client::Builder::new()
        .initial_window_size(PEER_STREAM_WINDOW)
        .initial_connection_window_size(PEER_CONNECTION_WINDOW)
        .handshake::<_, Bytes>(stream)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client
}

/// A gRPC call to `path`, its body left open.
async fn open(client: &SendRequest<Bytes>, path: &str) -> (ResponseFuture, SendStream<Bytes>) {
    let request = http::Request::post(format!("http://quil{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .unwrap();
    let mut ready = client.clone().ready().await.unwrap();
    ready.send_request(request, false).unwrap()
}

/// The 5-byte gRPC prefix of an uncompressed message of `declared` bytes.
fn prefix(declared: usize) -> Bytes {
    let mut prefix = BytesMut::with_capacity(5);
    prefix.put_u8(0);
    prefix.put_u32(declared as u32);
    prefix.freeze()
}

/// The `grpc-status` of a trailers-only answer.
fn grpc_status(answer: &http::Response<RecvStream>) -> Option<i32> {
    answer
        .headers()
        .get("grpc-status")
        .and_then(|code| code.to_str().ok()?.parse().ok())
}

/// Sends `data` as the server grants window: false if the stream closed
/// first.
async fn send_all(tx: &mut SendStream<Bytes>, mut data: Bytes) -> bool {
    while !data.is_empty() {
        tx.reserve_capacity(data.len());
        match futures::future::poll_fn(|cx| tx.poll_capacity(cx)).await {
            Some(Ok(0)) => continue,
            Some(Ok(granted)) => {
                let chunk = data.split_to(granted.min(data.len()));
                if tx.send_data(chunk, false).is_err() {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

/// Waits for an answer to a call the server refuses unread, so the
/// server has read the connection up to it. The server may answer and
/// close the stream before the body goes out (`InactiveStreamId`): that
/// is the refusal arriving early, and the answer is what counts.
async fn probe(client: &SendRequest<Bytes>) {
    let (answer, mut tx) = open(client, PROBE).await;
    let _ = tx.send_data(prefix(0), true);
    answer.await.unwrap();
}

/// The server's live heap once it stops changing.
async fn settled_heap() -> isize {
    let mut last = LIVE.load(SeqCst);
    let mut unchanged = 0;
    for _ in 0..3000 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let live = LIVE.load(SeqCst);
        if live == last {
            unchanged += 1;
            if unchanged == 20 {
                return live;
            }
        } else {
            (last, unchanged) = (live, 0);
        }
    }
    panic!("HEAP: the server's heap kept changing for 30 s");
}

fn start() -> isize {
    let live = LIVE.load(SeqCst);
    PEAK.store(live, SeqCst);
    live
}

/// The stage-1 bound on what strangers, provers and the committee hold
/// before decode, with room for the server's own state.
const BOUND: usize = 805 * MIB;

/// How a stream left the sending loop.
enum Settled {
    /// The server answered: the `grpc-status`.
    Answered(Option<i32>),
    /// Every byte went out; the call is still open.
    Sent(ResponseFuture, SendStream<Bytes>),
}

/// One stranger opens 56 submissions declaring 16 MiB each and sends all
/// but the last byte of each. On the base each takes its 16 MiB at the
/// prefix and holds it, 896 MiB in all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_unfinished_submissions_hold_no_more_than_the_bound() {
    const STREAMS: usize = 56;
    const DECLARED: usize = 16 * MIB;
    let _alone = ALONE.lock().await;
    let client = connect(counted_server()).await;
    probe(&client).await;
    let at = start();
    let payload = Bytes::from(vec![0x5a; DECLARED - 1]);
    let mut streams = tokio::task::JoinSet::new();
    for _ in 0..STREAMS {
        let (mut answer, mut tx) = open(&client, SUBMIT).await;
        tx.send_data(prefix(DECLARED), false).unwrap();
        let payload = payload.clone();
        streams.spawn(async move {
            tokio::select! {
                answer = &mut answer => Settled::Answered(answer.ok().and_then(|a| grpc_status(&a))),
                _ = send_all(&mut tx, payload) => Settled::Sent(answer, tx),
            }
        });
    }
    let mut refused = 0;
    let mut open_calls = Vec::new();
    while let Some(settled) = streams.join_next().await {
        match settled.unwrap() {
            Settled::Answered(code) => {
                assert_eq!(code, Some(8), "BOUND: a submission was answered {code:?}");
                refused += 1;
            }
            Settled::Sent(answer, tx) => open_calls.push((answer, tx)),
        }
    }
    probe(&client).await;
    settled_heap().await;
    let peak = (PEAK.load(SeqCst) - at).max(0) as usize;
    println!(
        "MEASURE {STREAMS} unfinished 16 MiB submissions: peak {peak} bytes, \
         {refused} refused, {} open",
        open_calls.len()
    );
    assert!(
        peak <= BOUND,
        "BOUND: the server's heap peaked at {peak} bytes, over {BOUND}"
    );
    assert!(refused > 0, "BOUND: no submission was refused");
}

/// Eight submissions declare 16 MiB each and send one byte: the server
/// holds what they sent, not what they declared.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_submissions_hold_what_they_sent() {
    let _alone = ALONE.lock().await;
    let client = connect(counted_server()).await;
    probe(&client).await;
    let before = settled_heap().await;
    let mut held = Vec::new();
    for _ in 0..8 {
        let (answer, mut tx) = open(&client, SUBMIT).await;
        tx.send_data(prefix(16 * MIB), false).unwrap();
        tx.send_data(Bytes::from_static(&[0x5a]), false).unwrap();
        held.push((answer, tx));
    }
    probe(&client).await;
    let growth = settled_heap().await - before;
    println!("MEASURE 8 stalled 16 MiB submissions: the heap grew {growth} bytes");
    let most = 8 * (16 + 64) * KIB;
    assert!(
        growth <= most as isize,
        "HOLD: 8 one-byte submissions grew the heap {growth} bytes, over {most}"
    );
}

/// A submission sent one byte per frame: the server holds no more than
/// the budget charges for it, which the bound counts on. What it held is
/// what the server frees when the call is cancelled, so the h2 buffers
/// the connection keeps are not counted. h2 ends a connection that
/// leaves some hundred tiny frames unread (`too_many_data_frames`), so
/// the frames go in batches far under that, a probe's answer between.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_strangers_one_byte_frames_hold_no_more_than_the_bound() {
    const FRAMES: usize = 20_000;
    const BATCH: usize = 20;
    let _alone = ALONE.lock().await;
    let client = connect(counted_server()).await;
    probe(&client).await;
    let (answer, mut tx) = open(&client, SUBMIT).await;
    tx.send_data(prefix(16 * MIB), false).unwrap();
    for _ in 0..FRAMES / BATCH {
        for _ in 0..BATCH {
            tx.send_data(Bytes::from_static(&[0x5a]), false).unwrap();
        }
        probe(&client).await;
    }
    let holding = settled_heap().await;
    drop((answer, tx));
    probe(&client).await;
    let held = holding - settled_heap().await;
    let charged = FLOOR + weight_for(SUBMIT) * FRAMES;
    println!("MEASURE {FRAMES} one-byte frames: the call held {held} bytes, {charged} charged");
    assert!(
        held <= charged as isize,
        "BOUND: one-byte frames held {held} bytes of heap, over the {charged} charged"
    );
}

/// `call`'s output if it completes within `bound` on the paused clock.
/// The clock jumps whenever the runtime idles, so an answer the server
/// wrote just before the jump gets a few turns to arrive.
async fn within<F: Future>(bound: Duration, call: F) -> Option<F::Output> {
    tokio::pin!(call);
    tokio::select! {
        biased;
        out = &mut call => return Some(out),
        _ = tokio::time::sleep(bound) => {}
    }
    for _ in 0..64 {
        tokio::task::yield_now().await;
        if let Some(out) = futures::FutureExt::now_or_never(&mut call) {
            return Some(out);
        }
    }
    None
}

/// A submission and an onion stream that stop partway through a message
/// end within the longest deadline a sender can be owed, 115 s.
#[tokio::test(flavor = "current_thread")]
async fn stalled_requests_end_at_their_deadline() {
    const BOUND: Duration = Duration::from_secs(600);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, quil_p2p::generate_falcon_signing_key()));
    let client = connect(address).await;
    let (submit, mut submit_tx) = open(&client, SUBMIT).await;
    submit_tx.send_data(prefix(MIB), false).unwrap();
    submit_tx
        .send_data(Bytes::from_static(&[0x0a; 10]), false)
        .unwrap();
    let (onion, mut onion_tx) = open(&client, CONNECT).await;
    onion_tx.send_data(prefix(100), false).unwrap();
    onion_tx
        .send_data(Bytes::from_static(&[0x0a; 10]), false)
        .unwrap();
    probe(&client).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    tokio::time::pause();
    let started = tokio::time::Instant::now();

    let answer = within(BOUND, submit)
        .await
        .expect("DEADLINE: the stalled submission was not answered in 600 s")
        .unwrap();
    assert_eq!(
        grpc_status(&answer),
        Some(4),
        "DEADLINE: the stalled submission was answered {:?}",
        answer.headers()
    );
    println!(
        "MEASURE stalled submission answered after {:?}",
        started.elapsed()
    );

    let left = BOUND.saturating_sub(started.elapsed());
    let ended = within(left, async {
        let mut body = onion.await.unwrap().into_body();
        while let Some(Ok(_)) = body.data().await {}
    })
    .await;
    assert!(
        ended.is_some(),
        "DEADLINE: the stalled onion stream was still open after 600 s"
    );
    println!(
        "MEASURE stalled onion stream ended after {:?}",
        started.elapsed()
    );
    drop((submit_tx, onion_tx));
}
