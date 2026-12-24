//! What the peer listener holds for answers their callers do not read:
//! a part of a shared bound for each holder, until a deadline.
//!
//! Each call is a raw h2 stream over the listener's transport, so a test
//! chooses the window it grants and what it reads. The server runs on its
//! own runtime, whose heap is counted and whose clock the test moves.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicIsize, Ordering::SeqCst};
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use h2::client::{ResponseFuture, SendRequest};
use h2::RecvStream;
use prost::Message;
use quil_rpc::peer_auth_middleware::peer_auth_interceptor;
use quil_rpc::pqnoise_channel::{
    peer_server, pq_client_handshake, pq_server_handshake, PEER_CONNECTION_WINDOW,
    PEER_STREAM_WINDOW,
};
use quil_rpc::request_budget::{BudgetConfig, PeerBudget, Standing, FLOOR};
use quil_rpc::{FrameLookup, GlobalRpcServer};
use quil_types::proto::global;
use tokio::sync::{mpsc, oneshot};
use tonic::service::interceptor::InterceptedService;

/// Counts what threads of the server's runtime allocate and free, and what
/// others free of it.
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

const KIB: usize = 1 << 10;
const MIB: usize = 1 << 20;

const GET_FRAME: &str = "/quilibrium.node.global.pb.GlobalService/GetGlobalFrame";

/// Frame `n` carries `n` KiB.
struct SizedFrames;

impl FrameLookup for SizedFrames {
    fn get_latest_frame(&self) -> Result<global::GlobalFrame, String> {
        Err("n/a".into())
    }
    fn get_frame(&self, kib: u64) -> Result<global::GlobalFrame, String> {
        Ok(global::GlobalFrame {
            header: Some(global::GlobalFrameHeader {
                frame_number: kib,
                output: vec![0x5a; kib as usize * KIB],
                ..Default::default()
            }),
            requests: Vec::new(),
        })
    }
}

/// A server on its own runtime and clock.
struct Server {
    address: SocketAddr,
    clock: mpsc::UnboundedSender<(Duration, oneshot::Sender<()>)>,
    /// Keeps the clock from moving by itself while the server idles.
    _held: std::sync::mpsc::Sender<()>,
}

impl Server {
    /// The node's GlobalService, as its peer listener serves it.
    fn start() -> Self {
        let node = quil_p2p::generate_falcon_signing_key();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let (clock, mut moves) = mpsc::unbounded_channel::<(Duration, oneshot::Sender<()>)>();
        let (held, hold) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            SERVER.set(true);
            let rt = tokio::runtime::Builder::new_current_thread()
                .on_thread_start(|| SERVER.set(true))
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap();
            rt.block_on(async move {
                // Blocking work in progress stops a paused clock's jumps.
                tokio::task::spawn_blocking(move || hold.recv());
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                tokio::spawn(serve(listener, node));
                while let Some((by, done)) = moves.recv().await {
                    tokio::time::advance(by).await;
                    let _ = done.send(());
                }
            });
        });
        Self {
            address,
            clock,
            _held: held,
        }
    }

    /// Moves the server's clock by `seconds`, one at a time, with a moment
    /// for the sockets after each.
    async fn pass(&self, seconds: u64) {
        for _ in 0..seconds {
            let (done, moved) = oneshot::channel();
            self.clock.send((Duration::from_secs(1), done)).unwrap();
            moved.await.unwrap();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

async fn serve(listener: tokio::net::TcpListener, node: Vec<u8>) {
    let budget = Arc::new(PeerBudget::new(
        BudgetConfig::default(),
        Arc::new(|_: &[u8]| Standing::default()),
    ));
    let me = quil_p2p::Keypair::falcon_from_bytes(&node)
        .unwrap()
        .public()
        .to_peer_id()
        .to_bytes();
    let (accepted, incoming) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let stream = pq_server_handshake(tcp, &node).await.unwrap();
            let _ = accepted.send(Ok::<_, std::io::Error>(stream.with_budget(budget.clone())));
        }
    });
    let global = GlobalRpcServer::new(Arc::new(SizedFrames)).with_self_peer_id(me);
    let _ = peer_server()
        .add_service(InterceptedService::new(
            global.into_service(),
            peer_auth_interceptor,
        ))
        .serve_with_incoming(tokio_stream::wrappers::UnboundedReceiverStream::new(
            incoming,
        ))
        .await;
}

/// A stranger's h2 connection from `from`, granting each stream `window`.
async fn connect(address: SocketAddr, from: Ipv4Addr, window: u32) -> SendRequest<Bytes> {
    let caller = quil_p2p::generate_falcon_signing_key();
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind((from, 0).into()).unwrap();
    let tcp = socket.connect(address).await.unwrap();
    let (_, stream) = pq_client_handshake(tcp, &caller).await.unwrap();
    let (client, connection) = h2::client::Builder::new()
        .initial_window_size(window)
        .initial_connection_window_size(PEER_CONNECTION_WINDOW)
        .handshake::<_, Bytes>(stream)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client
}

/// Asks for a frame of `kib` KiB.
async fn ask(client: &SendRequest<Bytes>, kib: u64) -> ResponseFuture {
    let message = global::GetGlobalFrameRequest {
        frame_number: kib,
        ..Default::default()
    }
    .encode_to_vec();
    let mut body = BytesMut::with_capacity(5 + message.len());
    body.put_u8(0);
    body.put_u32(message.len() as u32);
    body.put_slice(&message);
    let request = http::Request::post(format!("http://quil{GET_FRAME}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .unwrap();
    let mut ready = client.clone().ready().await.unwrap();
    let (answer, mut tx) = ready.send_request(request, false).unwrap();
    tx.send_data(body.freeze(), true).unwrap();
    answer
}

fn status(headers: &http::HeaderMap) -> Option<i32> {
    headers.get("grpc-status")?.to_str().ok()?.parse().ok()
}

/// Reads an answer to its end: its bytes and its `grpc-status`.
async fn read(answer: ResponseFuture) -> Result<(usize, Option<i32>), h2::Error> {
    let (head, mut body) = answer.await?.into_parts();
    if let Some(code) = status(&head.headers) {
        return Ok((0, Some(code)));
    }
    let mut bytes = 0;
    while let Some(data) = body.data().await {
        let data = data?;
        bytes += data.len();
        body.flow_control().release_capacity(data.len())?;
    }
    let trailers = body.trailers().await?;
    Ok((bytes, trailers.as_ref().and_then(status)))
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

/// What one holder's unread answers may take: a third of what they leave
/// of 512 MiB.
const HOLDERS_PART: usize = 128 * MIB;

/// One stranger asks for 64 frames of 8 MiB on one connection, granting
/// each stream `window` bytes, and reads nothing. The server holds no more
/// than one holder's part, answers a stranger from another network
/// throughout, and after two deadlines of a minute is rid of it all, the
/// connection too.
async fn unread_answers_are_bounded(window: u32) {
    const STREAMS: usize = 64;
    let _alone = ALONE.lock().await;
    let server = Server::start();
    let other = connect(
        server.address,
        Ipv4Addr::new(127, 0, 2, 1),
        PEER_STREAM_WINDOW,
    )
    .await;
    let silent = connect(server.address, Ipv4Addr::new(127, 0, 1, 1), window).await;
    let served = || async {
        let (bytes, code) = read(ask(&other, 1024).await).await.unwrap();
        assert_eq!(code, Some(0), "OTHER: another network's caller was refused");
        assert!(bytes > MIB, "OTHER: {bytes} bytes of a 1 MiB frame arrived");
    };
    served().await;
    let before = settled_heap().await;
    PEAK.store(LIVE.load(SeqCst), SeqCst);

    let mut asked = Vec::new();
    for _ in 0..STREAMS {
        asked.push(ask(&silent, 8 * KIB as u64).await);
    }
    let mut refused = 0;
    let mut unread: Vec<RecvStream> = Vec::new();
    for answer in futures::future::join_all(asked).await {
        let (head, body) = answer.unwrap().into_parts();
        match status(&head.headers) {
            None => unread.push(body),
            Some(code) => {
                assert_eq!(code, 8, "BOUND: an answer was refused with {code}");
                refused += 1;
            }
        }
    }
    let held = settled_heap().await - before;
    let peak = PEAK.load(SeqCst) - before;
    println!(
        "MEASURE {STREAMS} unread 8 MiB answers, window {window}: the heap grew {held} bytes, \
         peak {peak}, {refused} refused"
    );
    served().await;
    let most = (HOLDERS_PART + STREAMS * FLOOR + 8 * MIB) as isize;
    assert!(
        held <= most,
        "BOUND: unread answers hold {held} bytes of heap, over {most}"
    );

    for _ in 0..5 {
        server.pass(25).await;
        served().await;
    }
    let left = settled_heap().await - before;
    println!("MEASURE window {window}: {left} bytes left after 125 s");
    assert!(
        left <= 4 * MIB as isize,
        "DEADLINE: {left} bytes of unread answers are left after 125 s"
    );
    assert!(
        silent.clone().ready().await.is_err(),
        "CLOSED: the silent caller's connection is up after 125 s"
    );
    drop(unread);
}

/// With no window the server never polls the answers' bodies.
#[tokio::test]
async fn unread_answers_with_no_window_are_bounded() {
    unread_answers_are_bounded(0).await;
}

/// With one byte of window it takes a frame of each and queues it whole.
#[tokio::test]
async fn unread_answers_with_one_byte_of_window_are_bounded() {
    unread_answers_are_bounded(1).await;
}

/// An answer dropped for its caller's silence ends alone: the connection's
/// other calls are served, and still are a minute later if the caller has
/// read what was on its way.
#[tokio::test]
async fn a_dropped_answer_leaves_its_connections_other_calls() {
    let _alone = ALONE.lock().await;
    let server = Server::start();
    let from = Ipv4Addr::new(127, 0, 1, 1);
    let client = connect(server.address, from, 64 * KIB as u32).await;
    let served = || async {
        let (bytes, code) = read(ask(&client, 1024).await).await.unwrap();
        assert!(bytes > MIB && code == Some(0), "{bytes} bytes, {code:?}");
    };
    let silent = ask(&client, 1024).await.await.unwrap();
    server.pass(65).await;
    assert!(
        client.clone().ready().await.is_ok(),
        "OTHERS: the connection closed with the one answer"
    );
    served().await;

    let mut body = silent.into_body();
    let mut bytes = 0;
    while let Some(data) = body.data().await {
        let data = data.unwrap();
        bytes += data.len();
        body.flow_control().release_capacity(data.len()).unwrap();
    }
    let last = body.trailers().await.unwrap().unwrap();
    assert_eq!(status(&last), Some(1), "after {bytes} bytes");
    assert!(bytes < MIB, "the silent caller's answer was sent whole");
    server.pass(65).await;
    served().await;
}
