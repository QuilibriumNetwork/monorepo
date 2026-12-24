//! The layer's future and body polled as hyper polls them: a frame the test
//! keeps is one h2 still holds, and dropping it sends it. The clock is
//! tokio's, paused.
use std::future::Ready;
use std::net::IpAddr;
use std::sync::atomic::AtomicBool;

use futures::future::poll_fn;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use tokio::sync::mpsc;
use tonic::Code;
use tower::{Layer, Service};

use super::*;
use crate::request_budget::{BudgetConfig, BudgetedBody, Standing};

const KIB: usize = 1 << 10;
const MIB: usize = 1 << 20;
const METHOD: &str = "/quilibrium.node.global.pb.GlobalService/GetGlobalFrame";

/// A handler's body: what the test sends, until it drops the sender.
struct Script(mpsc::UnboundedReceiver<Frame<Bytes>>);

type Sender = mpsc::UnboundedSender<Frame<Bytes>>;

impl Body for Script {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
        self.0.poll_recv(cx).map(|frame| frame.map(Ok))
    }
}

/// A handler that answered.
struct Handler<R>(Option<http::Response<R>>);

impl<R> Service<http::Request<()>> for Handler<R> {
    type Response = http::Response<R>;
    type Error = Status;
    type Future = Ready<Result<Self::Response, Status>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Status>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: http::Request<()>) -> Self::Future {
        std::future::ready(Ok(self.0.take().unwrap()))
    }
}

struct Listener {
    budget: Arc<PeerBudget>,
    prover: quil_p2p::PeerId,
}

impl Listener {
    fn new(enforce: bool) -> Self {
        let prover = quil_p2p::PeerId::random();
        let standing = move |peer: &[u8]| Standing {
            member: false,
            prover: peer == prover.to_bytes(),
        };
        let budget = PeerBudget::new(BudgetConfig::default(), Arc::new(standing));
        Self {
            budget: Arc::new(budget.with_answers_enforced(enforce)),
            prover,
        }
    }

    /// A connection of `peer` from a network of its own.
    fn connect_as(&self, peer_id: quil_p2p::PeerId, network: u8) -> PqConnectInfo {
        self.connect_from(peer_id, [10, 0, network, 1].into())
    }

    fn connect_from(&self, peer_id: quil_p2p::PeerId, source: IpAddr) -> PqConnectInfo {
        PqConnectInfo {
            peer_id,
            source: Some(source),
            budget: Some(self.budget.clone()),
            standing: Arc::default(),
            own: false,
            closer: Arc::default(),
        }
    }

    fn stranger(&self, network: u8) -> PqConnectInfo {
        self.connect_as(quil_p2p::PeerId::random(), network)
    }

    /// Bytes charged to Other's and to Prover's pool.
    fn charged(&self) -> [usize; 2] {
        self.budget.answers.charged()
    }

    /// The floor of a request on `connection` whose body ended and whose
    /// handler returned; or its refusal.
    async fn floor(&self, connection: &PqConnectInfo) -> Result<Arc<Floor>, Status> {
        let source = connection.source;
        let standing = Standing::default();
        let ticket = self.budget.admit(standing, METHOD, None, source, 1)?;
        let (_, body) = script();
        let mut body = BudgetedBody::new(body, ticket.clone(), MIB);
        match poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            Some(Err(status)) => Err(status),
            _ => Ok(ticket.floor()),
        }
    }
}

fn script() -> (Sender, BoxBody) {
    let (frames, body) = mpsc::unbounded_channel();
    (frames, tonic::body::boxed(Script(body)))
}

/// An answer of one message of `len` bytes.
fn whole(len: usize) -> BoxBody {
    sent(vec![7; len].into())
}

/// An answer that encodes to `bytes`.
fn sent(bytes: Bytes) -> BoxBody {
    let (frames, body) = script();
    frames.send(Frame::data(bytes)).unwrap();
    let ok = trailers(&Status::new(Code::Ok, ""));
    frames.send(Frame::trailers(ok)).unwrap();
    body
}

/// What the layer makes of a handler's answer `body` to `connection`: the
/// body it sends, or the status it sends instead.
async fn answer(
    connection: &PqConnectInfo,
    floor: Option<Arc<Floor>>,
    body: BoxBody,
) -> Result<BoxBody, Code> {
    let mut response = http::Response::new(body);
    if let Some(floor) = floor {
        response.extensions_mut().insert(floor);
    }
    let mut request = http::Request::new(());
    request.extensions_mut().insert(connection.clone());
    let answered = AnswerLayer.layer(Handler(Some(response))).call(request);
    // tokio lets a task receive only so often in one turn: past that a
    // script would seem silent.
    let answered = tokio::task::unconstrained(answered);
    let response = tokio::time::timeout(Duration::from_millis(100), answered)
        .await
        .expect("HEADERS: the answer's headers waited for its handler")
        .unwrap();
    match Status::from_header_map(response.headers()) {
        Some(status) => Err(status.code()),
        None => Ok(response.into_body()),
    }
}

/// The body's next frame: data to keep or drop, or the status it ends with.
async fn next(body: &mut BoxBody) -> Result<Bytes, Code> {
    match poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await {
        Some(Ok(frame)) => frame.into_data().map_err(|frame| {
            let last = frame.into_trailers().unwrap();
            Status::from_header_map(&last).unwrap().code()
        }),
        Some(Err(status)) => Err(status.code()),
        None => Err(Code::Unknown),
    }
}

/// Reads to the end: the bytes, and the status after them.
async fn read(mut body: BoxBody) -> (usize, Code) {
    let mut bytes = 0;
    loop {
        match next(&mut body).await {
            Ok(data) => bytes += data.len(),
            Err(code) => return (bytes, code),
        }
    }
}

/// The clock moves, the timer looking every second.
async fn pass(seconds: u64) {
    tokio::time::sleep(Duration::from_secs(seconds)).await;
}

/// Answers of `len` bytes, unread, to `connection` until one is refused.
async fn fill(connection: &PqConnectInfo, len: usize, most: usize) -> Vec<BoxBody> {
    let mut unread = Vec::new();
    while unread.len() < most {
        match answer(connection, None, whole(len)).await {
            Ok(body) => unread.push(body),
            Err(code) => {
                assert_eq!(code, Code::ResourceExhausted);
                break;
            }
        }
    }
    unread
}

#[tokio::test(start_paused = true)]
async fn one_holder_takes_a_quarter_of_the_pool() {
    let listener = Listener::new(true);
    let unread = fill(&listener.stranger(1), 4 * MIB, 64).await;
    let [held, _] = listener.charged();
    assert!(
        held <= POOL / 4,
        "PART: one network's answers hold {held} bytes"
    );
    assert_eq!(unread.len(), 32);
    // Another network's caller is served, and the first's others once it
    // has read.
    let other = answer(&listener.stranger(2), None, whole(8 * MIB)).await;
    assert_eq!(read(other.unwrap()).await, (8 * MIB, Code::Ok));
    for body in unread {
        assert_eq!(read(body).await, (4 * MIB, Code::Ok));
    }
    assert_eq!(listener.charged(), [0, 0]);
    assert!(answer(&listener.stranger(1), None, whole(4 * MIB))
        .await
        .is_ok());
}

/// Each network's only answer passes the holder's part, so the pool's size
/// alone stops them.
/// Another layer may wrap a handler's body before this one sees it.
#[tokio::test(start_paused = true)]
async fn a_body_of_another_type_is_charged_and_arrives_whole() {
    let listener = Listener::new(true);
    let (frames, body) = mpsc::unbounded_channel();
    frames.send(Frame::data(vec![7; MIB].into())).unwrap();
    let ok = trailers(&Status::new(Code::Ok, ""));
    frames.send(Frame::trailers(ok)).unwrap();
    let mut request = http::Request::new(());
    request.extensions_mut().insert(listener.stranger(1));
    let handler = Handler(Some(http::Response::new(Script(body))));
    let answered = AnswerLayer.layer(handler).call(request).await.unwrap();
    assert!(listener.charged()[0] >= MIB);
    assert_eq!(read(answered.into_body()).await, (MIB, Code::Ok));
    assert_eq!(listener.charged(), [0, 0]);
}

#[tokio::test(start_paused = true)]
async fn all_holders_together_stay_in_the_pool() {
    let listener = Listener::new(true);
    let mut unread = Vec::new();
    for network in 0..12 {
        let asked = answer(&listener.stranger(network), None, whole(64 * MIB)).await;
        unread.extend(asked.ok());
    }
    let [held, _] = listener.charged();
    assert!(held <= POOL, "POOL: the unread answers hold {held} bytes");
    assert_eq!(unread.len(), 8, "an honest 64 MiB answer was refused");
}

#[tokio::test(start_paused = true)]
async fn an_unread_answer_is_dropped_then_its_connection_closed() {
    let listener = Listener::new(true);
    let caller = listener.stranger(1);
    let mut body = answer(&caller, None, whole(MIB)).await.unwrap();
    let kept = next(&mut body).await.unwrap();
    pass(58).await;
    assert_eq!(listener.charged(), [MIB, 0]);
    pass(5).await;
    assert_eq!(
        listener.charged(),
        [kept.len(), 0],
        "STALLED: the answer outlived its deadline"
    );
    assert_eq!(next(&mut body).await, Err(Code::Cancelled));
    drop(body);
    pass(50).await;
    assert!(!caller.closer.closed.load(Ordering::SeqCst));
    pass(12).await;
    assert!(
        caller.closer.closed.load(Ordering::SeqCst),
        "CLOSE: a piece is left in the connection's queue"
    );
    drop(kept);
    assert_eq!(listener.charged(), [0, 0]);
}

/// An answer is dropped with 64 pieces of it in h2's queue, of which its
/// caller then takes `taken`, one every `every` seconds: how long after the
/// drop its connection closed.
async fn closed_after(taken: usize, every: u64) -> u64 {
    let listener = Listener::new(true);
    let caller = listener.stranger(1);
    let mut body = answer(&caller, None, whole(2 * MIB)).await.unwrap();
    let mut queued = Vec::new();
    for _ in 0..64 {
        queued.push(next(&mut body).await.unwrap());
    }
    while next(&mut body).await.is_ok() {
        pass(61).await;
    }
    drop(body);
    let left = queued.len() - taken;
    for second in 0..1000 {
        if caller.closer.closed.load(Ordering::SeqCst) {
            return second;
        }
        if second > 0 && second % every == 0 && queued.len() > left {
            queued.pop();
        }
        pass(1).await;
    }
    panic!("the connection was never closed");
}

/// A caller that still reads what was on its way keeps its connection until
/// a minute after the last piece it took.
#[tokio::test(start_paused = true)]
async fn a_dropped_answers_connection_closes_a_minute_after_the_last_piece() {
    let closed = closed_after(3, 50).await;
    assert!(
        closed > 150,
        "LAST: the connection closed {closed} s after the drop, its caller reading"
    );
    assert!(closed <= 212, "it closed {closed} s after the drop");
}

#[tokio::test(start_paused = true)]
async fn a_trickling_caller_keeps_a_dropped_answer_five_minutes_at_most() {
    let closed = closed_after(40, 20).await;
    assert!(
        (295..=302).contains(&closed),
        "LEFT: a trickling caller's connection closed {closed} s after the drop"
    );
}

/// All of it went out but its last frame, for which the caller grants no
/// window: the body stays parked with its request's floor.
#[tokio::test(start_paused = true)]
async fn an_answer_whose_end_is_never_taken_is_ended_too() {
    let listener = Listener::new(true);
    let caller = listener.stranger(1);
    let floor = listener.floor(&caller).await.unwrap();
    let mut body = answer(&caller, Some(floor), whole(KIB)).await.unwrap();
    drop(next(&mut body).await.unwrap());
    pass(125).await;
    assert!(caller.closer.closed.load(Ordering::SeqCst), "END: still up");
}

#[tokio::test(start_paused = true)]
async fn a_piece_is_charged_until_h2_drops_it() {
    let listener = Listener::new(true);
    let mut body = answer(&listener.stranger(1), None, whole(MIB))
        .await
        .unwrap();
    let kept = next(&mut body).await.unwrap();
    assert_eq!(kept.len(), PIECE);
    // A reset stream's body goes, and its charge with it, at once.
    drop(body);
    assert_eq!(
        listener.charged(),
        [PIECE, 0],
        "BYTES: what h2 holds is not charged"
    );
    drop(kept);
    assert_eq!(listener.charged(), [0, 0]);
}

#[tokio::test(start_paused = true)]
async fn the_encoded_message_is_gone_before_the_headers() {
    struct Encoded(Vec<u8>, Arc<AtomicBool>);
    impl AsRef<[u8]> for Encoded {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }
    impl Drop for Encoded {
        fn drop(&mut self) {
            self.1.store(true, Ordering::SeqCst);
        }
    }
    let listener = Listener::new(true);
    let gone = Arc::new(AtomicBool::new(false));
    let (frames, body) = script();
    let encoded = Encoded(vec![7; MIB], gone.clone());
    frames
        .send(Frame::data(Bytes::from_owner(encoded)))
        .unwrap();
    let body = answer(&listener.stranger(1), None, body).await.unwrap();
    assert!(
        gone.load(Ordering::SeqCst),
        "COPY: the encoder's buffer is held beside the charged copy"
    );
    assert_eq!(listener.charged(), [MIB, 0]);
    drop((frames, body));
}

/// Fifteen networks fill the pool, each taking a piece per answer every
/// 50 s, which no deadline ends.
#[tokio::test(start_paused = true)]
async fn trickling_readers_give_way_to_a_newcomer() {
    let listener = Listener::new(true);
    let mut trickling = Vec::new();
    for network in 0..15 {
        let unread = fill(&listener.stranger(network), 8 * MIB, 64).await;
        trickling.extend(unread);
    }
    let newcomer = listener.stranger(99);
    let early = answer(&newcomer, None, whole(8 * MIB)).await;
    assert_eq!(early.err(), Some(Code::ResourceExhausted));
    for _ in 0..2 {
        pass(50).await;
        for body in &mut trickling {
            drop(next(body).await.unwrap());
        }
    }
    let [before, _] = listener.charged();
    let served = answer(&newcomer, None, whole(8 * MIB)).await;
    assert!(
        served.is_ok(),
        "PACE: trickling readers keep the pool from a newcomer"
    );
    // One answer's room was enough.
    assert!(listener.charged()[0] >= before - PIECE);
    assert_eq!(read(served.unwrap()).await, (8 * MIB, Code::Ok));
}

/// What hyper queues of one stream, and how many streams it lets one
/// connection have.
const QUEUED: usize = 400 * KIB;
const STREAMS: usize = 200;

fn closed(connection: &PqConnectInfo) -> bool {
    connection.closer.closed.load(Ordering::SeqCst)
}

/// An answer of `len` bytes to `connection`, all of it in h2's queue.
async fn queue(connection: &PqConnectInfo, len: usize) -> Result<Vec<Bytes>, Code> {
    let mut body = answer(connection, None, whole(len)).await?;
    let mut pieces = Vec::new();
    while let Ok(piece) = next(&mut body).await {
        pieces.push(piece);
    }
    Ok(pieces)
}

/// A connection, and the pieces of each of its answers.
type Queue = (PqConnectInfo, Vec<Vec<Bytes>>);

/// The callers that fill the pool, and what sets the runs of a test apart.
#[derive(Debug, Clone, Copy)]
struct Crowd {
    networks: u16,
    v6: bool,
    /// One that holds nothing asks for as much as the newcomer.
    asks_as_newcomer: bool,
    seed: u64,
}

impl Crowd {
    /// An address of its network `n`: an IPv4 /24 or an IPv6 /48.
    fn source(&self, n: u16) -> IpAddr {
        let [high, low] = n.to_be_bytes();
        if self.v6 {
            [0x2001, 0xdb8, n, 0, 0, 0, 0, 1].into()
        } else {
            [10, high, low, 1].into()
        }
    }
}

/// Networks that ask until refused, in any order, on as many connections as
/// that takes, and take a piece of each answer every 50 s. A closed
/// connection's queue goes with it, and its network connects again.
struct Tricklers {
    crowd: Crowd,
    random: StdRng,
    networks: Vec<(IpAddr, Vec<Queue>)>,
}

impl Tricklers {
    fn new(crowd: Crowd) -> Self {
        let networks = 0..crowd.networks;
        Self {
            crowd,
            random: StdRng::seed_from_u64(crowd.seed),
            networks: networks.map(|n| (crowd.source(n), Vec::new())).collect(),
        }
    }

    async fn fill(&mut self, listener: &Listener) {
        self.networks.shuffle(&mut self.random);
        for (source, queues) in &mut self.networks {
            loop {
                let open = queues
                    .iter()
                    .position(|(connection, answers)| {
                        !closed(connection) && answers.len() < STREAMS
                    })
                    .unwrap_or_else(|| {
                        let peer = quil_p2p::PeerId::random();
                        queues.push((listener.connect_from(peer, *source), Vec::new()));
                        queues.len() - 1
                    });
                let none = queues.iter().all(|(_, answers)| answers.is_empty());
                let large = none && self.crowd.asks_as_newcomer;
                let len = if large { 8 * MIB } else { QUEUED };
                let (connection, answers) = &mut queues[open];
                let Ok(pieces) = queue(connection, len).await else {
                    break;
                };
                answers.push(pieces);
            }
        }
    }

    /// Whether there was one.
    fn drop_closed(&mut self) -> bool {
        let mut any = false;
        for (_, queues) in &mut self.networks {
            let before = queues.len();
            queues.retain(|(connection, _)| !closed(connection));
            any |= queues.len() < before;
        }
        any
    }

    fn take(&mut self) {
        for (_, answers) in self.networks.iter_mut().flat_map(|(_, queues)| queues) {
            for pieces in answers.iter_mut() {
                pieces.pop();
            }
            answers.retain(|pieces| !pieces.is_empty());
        }
    }
}

/// How long a newcomer waits that asks for 8 MiB after so many seconds, and
/// again as forest sync asks a busy peer, `crowd` filling the pool; none if
/// it gives up.
async fn newcomers_wait(crowd: Crowd, after: u64) -> Option<Duration> {
    let listener = Listener::new(true);
    let mut tricklers = Tricklers::new(crowd);
    tricklers.fill(&listener).await;
    let phase = tricklers.random.gen_range(0..500);
    let ask = async {
        pass(after).await;
        let used = listener.charged()[0] / MIB;
        let counts = listener.budget.answers.state.lock().lanes[0].counts;
        println!("REACH {crowd:?} after {after} s: {used} MiB unread, {counts:?}");
        let peer = quil_p2p::PeerId::random();
        let newcomer = listener.connect_from(peer, crowd.source(9999));
        let started = Instant::now();
        let mut backoff = Duration::from_millis(200);
        loop {
            if let Ok(body) = answer(&newcomer, None, whole(8 * MIB)).await {
                assert_eq!(read(body).await, (8 * MIB, Code::Ok));
                return Some(started.elapsed());
            }
            if started.elapsed() >= Duration::from_secs(90) {
                return None;
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(5));
        }
    };
    let trickle = async {
        for tenth in 1u64.. {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let room = tricklers.drop_closed();
            if tenth % 500 == phase {
                tricklers.take();
            }
            if room || tenth.is_multiple_of(10) {
                tricklers.fill(&listener).await;
            }
        }
    };
    tokio::select! {
        waited = ask => waited,
        () = trickle => unreachable!(),
    }
}

/// The same with the pieces in h2's queue, where dropping an answer frees
/// nothing.
#[tokio::test(start_paused = true)]
async fn queued_trickling_answers_give_way_to_a_newcomer() {
    let mut waits = Vec::new();
    for after in [20, 48, 51, 101, 151, 251] {
        let crowd = Crowd {
            networks: 40,
            v6: false,
            asks_as_newcomer: false,
            seed: after,
        };
        waits.push((after, newcomers_wait(crowd, after).await));
    }
    println!("REACH the newcomer waited {waits:?}");
    assert!(
        waits.iter().all(|(_, waited)| waited.is_some()),
        "QUEUED: answers in h2's queue keep the pool from a newcomer: {waits:?}"
    );
}

/// Room closed for the newcomer is not left to the many that ask at every
/// moment.
#[tokio::test(start_paused = true)]
async fn a_newcomer_is_served_among_260_slow_networks() {
    for (v6, seed) in [(false, 0), (false, 1), (true, 0), (true, 1)] {
        let crowd = Crowd {
            networks: 260,
            v6,
            asks_as_newcomer: false,
            seed,
        };
        let waited = newcomers_wait(crowd, 20 + 31 * seed).await;
        println!("REACH the newcomer waited {waited:?}");
        assert!(
            waited.is_some(),
            "KEPT: others take the room closed for a newcomer: {crowd:?}"
        );
    }
}

/// As many networks as the pool holds such answers, each of which has room
/// kept too, do not keep it from the newcomer.
#[tokio::test(start_paused = true)]
async fn a_newcomer_is_served_among_64_that_ask_as_it_does() {
    for (v6, seed) in [(false, 0), (false, 1), (true, 0), (true, 1)] {
        let crowd = Crowd {
            networks: 64,
            v6,
            asks_as_newcomer: true,
            seed,
        };
        let waited = newcomers_wait(crowd, 20 + 31 * seed).await;
        println!("REACH the newcomer waited {waited:?}");
        assert!(
            waited.is_some(),
            "CROWD: callers that ask alike keep a newcomer out: {crowd:?}"
        );
    }
}

/// Addresses are given again: the allocator hands a closed connection's to a
/// new one, which must not inherit that it closes.
#[tokio::test(start_paused = true)]
async fn a_connection_in_a_closed_ones_place_gives_way_too() {
    let listener = Listener::new(true);
    let mut stalled = stalled_leftovers(&listener).await;
    let newcomer = listener.stranger(99);
    assert!(asks(&newcomer, 490 * MIB).await.is_err());
    let gone = stalled.iter().position(|(caller, _)| closed(caller));
    let (old, pieces) = stalled.remove(gone.unwrap());
    let address = Arc::as_ptr(&old.closer) as usize;
    drop((old, pieces));
    // Kept until one is there, else the allocator offers one place again.
    let mut others = Vec::new();
    let caller = loop {
        let caller = listener.stranger(50);
        if Arc::as_ptr(&caller.closer) as usize == address {
            break caller;
        }
        others.push(caller);
        assert!(others.len() < 100_000, "no connection got the address");
    };
    println!("REACH the address came back after {} others", others.len());
    // No look at the answers comes between.
    let held = answer(&caller, None, whole(MIB)).await.unwrap();
    pass(20).await;
    drop(stalled);
    let served = asks(&newcomer, POOL).await;
    assert!(
        served.is_ok(),
        "ADDRESS: the new connection counts as the closed one"
    );
    drop(held);
}

/// Asks for `len` bytes of zeros, which cost nothing while refused.
async fn asks(caller: &PqConnectInfo, len: usize) -> Result<BoxBody, Code> {
    answer(caller, None, sent(vec![0; len].into())).await
}

/// Three connections, each of a network of its own, with 10 MiB in h2's
/// queue that no caller took for a minute: they are dropped already.
async fn stalled_leftovers(listener: &Listener) -> Vec<(PqConnectInfo, Vec<Bytes>)> {
    let mut stalled = Vec::new();
    for network in 0..3 {
        let caller = listener.stranger(network);
        let pieces = queue(&caller, 10 * MIB).await.unwrap();
        stalled.push((caller, pieces));
    }
    pass(63).await;
    assert_eq!(listener.charged(), [30 * MIB, 0]);
    assert!(!stalled.iter().any(|(caller, _)| closed(caller)));
    stalled
}

/// `newcomer` is refused `len` bytes, and all that was here is gone.
async fn room_closed_for(newcomer: &PqConnectInfo, listener: &Listener, len: usize) {
    let stalled = stalled_leftovers(listener).await;
    assert!(asks(newcomer, len).await.is_err());
    drop(stalled);
    assert_eq!(listener.charged(), [0, 0]);
}

/// Room is kept from others for the window, and no longer if the caller it is
/// kept for never asks again.
#[tokio::test(start_paused = true)]
async fn room_kept_for_a_caller_that_never_returns_goes_to_others() {
    let listener = Listener::new(true);
    room_closed_for(&listener.stranger(99), &listener, 490 * MIB).await;
    // Its record keeps the timer looking.
    let _timed = queue(&listener.stranger(98), MIB).await.unwrap();
    let other = listener.stranger(97);
    assert!(asks(&other, 100 * MIB).await.is_err());
    pass(12).await;
    assert!(
        asks(&other, 100 * MIB).await.is_ok(),
        "WINDOW: a caller that never came back keeps its room"
    );
}

/// One that asks for more than its room is refused each time.
#[tokio::test(start_paused = true)]
async fn a_caller_always_refused_keeps_no_room_past_the_window() {
    let listener = Listener::new(true);
    let greedy = listener.stranger(99);
    room_closed_for(&greedy, &listener, 490 * MIB).await;
    let _timed = queue(&listener.stranger(98), 15 * MIB).await.unwrap();
    for _ in 0..12 {
        assert!(asks(&greedy, 500 * MIB).await.is_err());
        pass(1).await;
    }
    assert!(
        asks(&listener.stranger(97), 100 * MIB).await.is_ok(),
        "RENEWED: a caller refused each time keeps its room"
    );
}

#[tokio::test(start_paused = true)]
async fn a_caller_served_is_kept_no_more_room() {
    let listener = Listener::new(true);
    let newcomer = listener.stranger(99);
    room_closed_for(&newcomer, &listener, 490 * MIB).await;
    drop(asks(&newcomer, 490 * MIB).await.unwrap());
    assert_eq!(listener.charged(), [0, 0]);
    assert!(
        asks(&listener.stranger(97), 100 * MIB).await.is_ok(),
        "SERVED: room is kept for a caller that was served"
    );
}

/// Were more kept than the pool has, the callers would keep each other out.
#[tokio::test(start_paused = true)]
async fn many_refused_callers_are_kept_no_more_than_the_pool() {
    let listener = Listener::new(true);
    let mut full = Vec::new();
    for network in 0..64 {
        let caller = listener.stranger(network);
        let pieces = queue(&caller, 8 * MIB).await.unwrap();
        full.push((caller, pieces));
    }
    pass(63).await;
    let newcomers: Vec<_> = (100..200).map(|n| listener.stranger(n)).collect();
    for newcomer in &newcomers {
        assert!(asks(newcomer, 8 * MIB).await.is_err());
    }
    drop(full);
    assert_eq!(listener.charged(), [0, 0]);
    let mut served = Vec::new();
    for newcomer in &newcomers {
        served.extend(asks(newcomer, 8 * MIB).await);
    }
    assert_eq!(served.len(), 64, "TOGETHER: more is kept than there is");
}

#[tokio::test(start_paused = true)]
async fn a_caller_that_holds_an_answer_is_kept_no_room() {
    let listener = Listener::new(true);
    let mut stalled = Vec::new();
    for network in 0..3 {
        let caller = listener.stranger(network);
        let pieces = queue(&caller, 40 * MIB).await.unwrap();
        stalled.push((caller, pieces));
    }
    pass(63).await;
    let holder = listener.stranger(99);
    let held = asks(&holder, MIB).await.unwrap();
    assert!(asks(&holder, 100 * MIB).await.is_err());
    stalled.retain(|(caller, _)| !closed(caller));
    assert_eq!(stalled.len(), 2);
    assert!(
        asks(&listener.stranger(98), 400 * MIB).await.is_ok(),
        "HOLDER: room is kept for a caller that holds an answer"
    );
    drop((held, stalled));
}

/// What a stalled answer left in h2's queue is claimed before its own
/// deadline, by as many closed connections as the ask needs.
#[tokio::test(start_paused = true)]
async fn stalled_leftovers_give_way_to_a_newcomer() {
    let listener = Listener::new(true);
    let mut stalled = stalled_leftovers(&listener).await;
    let newcomer = listener.stranger(99);
    // 18 MiB short, then 8.
    for (len, connections) in [(500 * MIB, 2), (490 * MIB, 2)] {
        let early = asks(&newcomer, len).await;
        assert_eq!(early.err(), Some(Code::ResourceExhausted));
        let count = stalled.iter().filter(|(caller, _)| closed(caller)).count();
        assert!(count > 0, "LEFTOVERS: a stalled answer keeps its room");
        assert_eq!(count, connections, "ENOUGH: connections closed");
    }
    stalled.retain(|(caller, _)| !closed(caller));
    assert!(asks(&newcomer, 500 * MIB).await.is_ok());
    let line = listener.budget.answers.minute(600).unwrap();
    assert!(
        line.contains(" connections_closed=2 "),
        "COUNT: the closed connections are not told: {line}"
    );
}

/// What goes with a closed connection is room once, when it is gone.
#[tokio::test(start_paused = true)]
async fn a_closed_connections_bytes_are_room_once_they_are_gone() {
    let listener = Listener::new(true);
    let mut stalled = stalled_leftovers(&listener).await;
    let newcomer = listener.stranger(99);
    for _ in 0..3 {
        assert!(
            asks(&newcomer, 490 * MIB).await.is_err(),
            "CREDIT: room was given before the bytes were gone"
        );
        assert_eq!(listener.charged(), [30 * MIB, 0]);
    }
    let gone = stalled.iter().position(|(caller, _)| closed(caller));
    let (_, mut pieces) = stalled.remove(gone.unwrap());
    drop(pieces.split_off(320));
    assert_eq!(listener.charged(), [25 * MIB, 0]);
    assert!(asks(&newcomer, 490 * MIB).await.is_err());
    drop(pieces);
    assert_eq!(listener.charged(), [20 * MIB, 0]);
    let served = asks(&newcomer, 490 * MIB).await;
    assert_eq!(listener.charged(), [510 * MIB, 0]);
    drop((served.unwrap(), stalled));
    assert_eq!(listener.charged(), [0, 0]);
}

/// A closed connection whose bytes do not go is not waited for.
#[tokio::test(start_paused = true)]
async fn a_closed_connection_that_stays_keeps_nobody_out() {
    let listener = Listener::new(true);
    let stalled = stalled_leftovers(&listener).await;
    let newcomer = listener.stranger(99);
    let count = || stalled.iter().filter(|(caller, _)| closed(caller)).count();
    assert!(asks(&newcomer, 490 * MIB).await.is_err());
    assert_eq!(count(), 1);
    pass(6).await;
    assert!(asks(&newcomer, 490 * MIB).await.is_err());
    assert_eq!(count(), 2, "STAYS: the ask still waits for the first");
}

/// Of one connection's 20 answers in h2's queue an ask 3 MiB short drops
/// three, not each in turn because none frees a byte.
#[tokio::test(start_paused = true)]
async fn an_ask_drops_no_more_answers_than_it_needs() {
    let listener = Listener::new(true);
    let caller = listener.stranger(1);
    let mut queued = Vec::new();
    for _ in 0..20 {
        queued.push(queue(&caller, MIB).await.unwrap());
    }
    pass(20).await;
    let early = asks(&listener.stranger(99), 495 * MIB).await;
    assert_eq!(early.err(), Some(Code::ResourceExhausted));
    let counts = listener.budget.answers.state.lock().lanes[0].counts;
    assert_eq!(counts.pressed, 3, "DROPS: answers dropped for one ask");
    assert_eq!(counts.closed, 1);
    assert!(closed(&caller));
}

/// Of two connections with leftovers the one whose caller reads another
/// answer on pace is closed last, though its holder has more; but it is.
#[tokio::test(start_paused = true)]
async fn a_connection_read_on_pace_is_closed_last_but_is_closed() {
    let listener = Listener::new(true);
    let reading = listener.stranger(1);
    let mut read_on = answer(&reading, None, whole(8 * MIB)).await.unwrap();
    let silent = listener.stranger(2);
    let _left = [
        queue(&reading, 12 * MIB).await.unwrap(),
        queue(&silent, 10 * MIB).await.unwrap(),
    ];
    for _ in 0..63 {
        pass(1).await;
        for _ in 0..4 {
            drop(next(&mut read_on).await.unwrap());
        }
    }
    let [used, _] = listener.charged();
    let newcomer = listener.stranger(99);
    // 4 MiB short: either connection's leftovers would do.
    assert!(asks(&newcomer, POOL - used + 4 * MIB).await.is_err());
    assert!(
        !closed(&reading),
        "ORDER: the connection read on pace was closed first"
    );
    assert!(closed(&silent));
    // 14 MiB short, 10 of them on their way.
    assert!(asks(&newcomer, POOL - used + 14 * MIB).await.is_err());
    assert!(
        closed(&reading),
        "SHIELD: one answer read on pace keeps the connection's leftovers"
    );
}

/// Readers at 64 KiB/s keep their answers though the pool is full.
#[tokio::test(start_paused = true)]
async fn readers_on_pace_are_not_dropped() {
    let listener = Listener::new(true);
    let mut reading = Vec::new();
    for network in 0..8 {
        let connection = listener.stranger(network);
        let body = answer(&connection, None, whole(64 * MIB)).await;
        reading.push(body.unwrap());
    }
    for _ in 0..30 {
        pass(1).await;
        for body in &mut reading {
            for _ in 0..4 {
                drop(next(body).await.unwrap());
            }
        }
    }
    let newcomer = answer(&listener.stranger(99), None, whole(64 * MIB)).await;
    assert_eq!(newcomer.err(), Some(Code::ResourceExhausted));
    for body in &mut reading {
        assert!(next(body).await.is_ok(), "a reader on pace was dropped");
    }
}

/// With the pool not full, a reader of one piece in 20 s finishes.
#[tokio::test(start_paused = true)]
async fn a_slow_reader_is_left_alone() {
    let listener = Listener::new(true);
    let caller = listener.stranger(1);
    let mut body = answer(&caller, None, whole(MIB)).await.unwrap();
    let mut bytes = 0;
    let code = loop {
        pass(20).await;
        match next(&mut body).await {
            Ok(data) => bytes += data.len(),
            Err(code) => break code,
        }
    };
    assert_eq!((bytes, code), (MIB, Code::Ok));
    assert!(!caller.closer.closed.load(Ordering::SeqCst));
}

#[tokio::test(start_paused = true)]
async fn an_unread_small_answer_keeps_its_requests_floor() {
    let listener = Listener::new(true);
    let caller = listener.stranger(1);
    let floor = listener.floor(&caller).await.unwrap();
    let body = answer(&caller, Some(floor), whole(KIB)).await.unwrap();
    assert_eq!(listener.charged(), [0, 0]);
    assert_eq!(
        listener.budget.charged(),
        FLOOR,
        "FLOOR: an unread small answer is charged to nobody"
    );
    assert_eq!(read(body).await, (KIB, Code::Ok));
    assert_eq!(listener.budget.charged(), 0);
}

/// 34 networks leave less than one floor of the small lane by asking for
/// small answers and reading none. 15 s on, a newcomer's request is taken for
/// one of theirs, whose connection closes.
#[tokio::test(start_paused = true)]
async fn unread_small_answers_give_way_to_a_newcomer() {
    let listener = Listener::new(true);
    let mut unread = Vec::new();
    let mut callers = Vec::new();
    for network in 0..40 {
        let caller = listener.stranger(network);
        while let Ok(floor) = listener.floor(&caller).await {
            unread.push(answer(&caller, Some(floor), whole(KIB)).await.unwrap());
        }
        callers.push(caller);
    }
    let newcomer = listener.stranger(99);
    assert!(
        listener.floor(&newcomer).await.is_err(),
        "the lane has room"
    );
    let closed = || {
        let closed = |caller: &&PqConnectInfo| caller.closer.closed.load(Ordering::SeqCst);
        callers.iter().filter(closed).count()
    };
    pass(12).await;
    assert!(listener.floor(&newcomer).await.is_err(), "cut too early");
    assert_eq!(closed(), 0);
    pass(6).await;
    assert!(
        listener.floor(&newcomer).await.is_ok(),
        "NEWCOMER: unread small answers fill the small lane"
    );
    assert_eq!(closed(), 1);
}

/// The same, for a newcomer with two requests at once: the first is still in
/// work when the second's body ends, and unread floors count for neither.
#[tokio::test(start_paused = true)]
async fn unread_small_answers_do_not_refuse_a_newcomers_second_request() {
    let listener = Listener::new(true);
    let mut unread = Vec::new();
    let mut callers = Vec::new();
    for network in 0..40 {
        let caller = listener.stranger(network);
        while let Ok(floor) = listener.floor(&caller).await {
            unread.push(answer(&caller, Some(floor), whole(KIB)).await.unwrap());
        }
        callers.push(caller);
    }
    pass(18).await;
    let newcomer = listener.stranger(99);
    let first = listener.floor(&newcomer).await;
    assert!(first.is_ok(), "the first request was refused");
    let second = listener.floor(&newcomer).await;
    assert!(
        second.is_ok(),
        "SECOND: unread small answers refuse a newcomer's second request"
    );
    let closed = |caller: &&PqConnectInfo| caller.closer.closed.load(Ordering::SeqCst);
    assert!(callers.iter().filter(closed).count() <= 2);
}

/// A floor whose answer is read again is not taken.
#[tokio::test(start_paused = true)]
async fn a_floor_read_again_is_not_offered() {
    let listener = Listener::new(true);
    let caller = listener.stranger(1);
    let (frames, body) = script();
    let floor = listener.floor(&caller).await.unwrap();
    let mut body = answer(&caller, Some(floor), body).await.unwrap();
    frames.send(Frame::data(vec![7; KIB].into())).unwrap();
    let kept = next(&mut body).await.unwrap();
    let offered = || {
        let records = &listener.budget.answers.state.lock().records;
        records.values().any(|record| record.unread)
    };
    pass(20).await;
    assert!(offered());
    drop(kept);
    assert!(!offered());
    let silent = tokio::time::timeout(Duration::from_secs(600), next(&mut body)).await;
    assert!(silent.is_err(), "the stream ended: {silent:?}");
    assert!(!offered(), "an idle stream's floor was offered");
}

/// A stream with nothing to say sends its headers at once, and is not ended
/// for its handler's silence.
#[tokio::test(start_paused = true)]
async fn a_silent_stream_opens_at_once_and_stays() {
    let listener = Listener::new(true);
    let caller = listener.stranger(1);
    let (frames, body) = script();
    let mut body = answer(&caller, None, body).await.unwrap();
    for _ in 0..3 {
        let silent = tokio::time::timeout(Duration::from_secs(600), next(&mut body)).await;
        assert!(silent.is_err(), "the stream ended: {silent:?}");
        frames.send(Frame::data(vec![7; KIB].into())).unwrap();
        assert_eq!(next(&mut body).await.unwrap().len(), KIB);
    }
    assert!(!caller.closer.closed.load(Ordering::SeqCst));
}

/// The listener's runtime stood still for three deadlines: that is not the
/// caller's silence.
#[tokio::test(start_paused = true)]
async fn the_listeners_own_stall_ends_no_answer() {
    let listener = Listener::new(true);
    let caller = listener.stranger(1);
    let mut body = answer(&caller, None, whole(MIB)).await.unwrap();
    drop(next(&mut body).await.unwrap());
    pass(3).await;
    tokio::time::advance(3 * STALLED).await;
    pass(3).await;
    assert_eq!(
        read(body).await,
        (MIB - PIECE, Code::Ok),
        "STALL: a reading caller's answer was dropped"
    );
}

/// A stream's message is charged once hyper asks for it, and refused in the
/// stream's last frame.
#[tokio::test(start_paused = true)]
async fn a_streams_message_is_charged_when_it_is_pulled() {
    let listener = Listener::new(true);
    let caller = listener.stranger(1);
    let (frames, body) = script();
    let mut body = answer(&caller, None, body).await.unwrap();
    let message = || Frame::data(vec![7; MIB].into());
    frames.send(message()).unwrap();
    assert_eq!(listener.charged(), [0, 0]);
    let first = next(&mut body).await.unwrap();
    assert_eq!(
        listener.charged(),
        [MIB, 0],
        "STREAM: a pulled message is not charged"
    );
    drop(first);
    for _ in 1..MIB / PIECE {
        drop(next(&mut body).await.unwrap());
    }
    assert_eq!(listener.charged(), [0, 0]);

    let unread = fill(&caller, 4 * MIB, 64).await;
    assert_eq!(unread.len(), 32);
    frames.send(message()).unwrap();
    assert_eq!(next(&mut body).await, Err(Code::ResourceExhausted));
}

/// A prover's answers are pooled by its identity wherever it calls from, and
/// none is refused; the deadline ends them all the same.
#[tokio::test(start_paused = true)]
async fn a_provers_answers_are_counted_and_not_refused() {
    let listener = Listener::new(true);
    let mut unread = Vec::new();
    for network in 0..40 {
        let caller = listener.connect_as(listener.prover, network);
        let body = answer(&caller, None, whole(4 * MIB)).await;
        unread.push(body.expect("PROVER: a prover's answer was refused"));
    }
    assert_eq!(listener.charged(), [0, 160 * MIB], "PROVER: charged");
    {
        let state = listener.budget.answers.state.lock();
        let lane = &state.lanes[lane_of(Class::Prover)];
        assert_eq!(lane.held.len(), 1, "PROVER: holders");
        assert_eq!(lane.counts.would_refuse, 8, "PROVER: would refuse");
        assert_eq!(lane.counts.refused, 0);
    }
    pass(62).await;
    assert_eq!(listener.charged(), [0, 0]);
}

/// A service that admits no request's floor has its small answers charged.
#[tokio::test(start_paused = true)]
async fn an_answer_without_a_floor_is_charged_in_full() {
    let listener = Listener::new(true);
    let body = answer(&listener.stranger(1), None, whole(100)).await;
    assert_eq!(
        listener.charged(),
        [100, 0],
        "WHOLE: a small answer with no floor is charged to nobody"
    );
    drop(body);
}

/// A handler that took a submission has it answered though its caller's
/// other answers fill its part.
#[tokio::test(start_paused = true)]
async fn a_small_answer_is_never_refused() {
    let listener = Listener::new(true);
    let caller = listener.stranger(1);
    let _unread = fill(&caller, 4 * MIB, 64).await;
    let floor = listener.floor(&caller).await.unwrap();
    let body = answer(&caller, Some(floor), whole(KIB)).await;
    assert_eq!(read(body.unwrap()).await, (KIB, Code::Ok));
}

#[tokio::test(start_paused = true)]
async fn the_nodes_own_answers_are_not_charged() {
    let listener = Listener::new(true);
    let mut own = listener.stranger(1);
    own.own = true;
    let unread = fill(&own, MIB, 256).await;
    assert_eq!(unread.len(), 256, "OWN: the node's own caller was refused");
    assert_eq!(listener.charged(), [0, 0]);
}

#[tokio::test(start_paused = true)]
async fn switched_off_it_counts_and_ends_nothing() {
    let listener = Listener::new(false);
    let caller = listener.stranger(1);
    let floor = listener.floor(&caller).await.unwrap();
    let small = answer(&caller, Some(floor), whole(KIB)).await.unwrap();
    assert_eq!(listener.budget.charged(), 0, "OFF: its floor is held");
    let unread = fill(&caller, 4 * MIB, 40).await;
    assert_eq!(unread.len(), 40);
    assert_eq!(listener.charged(), [160 * MIB, 0]);
    pass(300).await;
    assert!(!caller.closer.closed.load(Ordering::SeqCst));
    let line = listener.budget.answers.minute(600).unwrap();
    assert!(line.contains("other[mode=count_only"), "{line}");
    assert!(line.contains(" refused=0 "), "{line}");
    assert!(line.contains(" would_refuse=8 "), "{line}");
    assert_eq!(read(small).await, (KIB, Code::Ok));
}

/// The line comes in a minute with events and every ten; the episode ends
/// with a quiet minute.
#[tokio::test(start_paused = true)]
async fn the_summary_line_tells_what_happened() {
    let listener = Listener::new(true);
    let answers = listener.budget.answers.clone();
    assert_eq!(answers.minute(0), None);
    let unread = fill(&listener.stranger(1), 4 * MIB, 64).await;
    let line = answers.minute(60).unwrap();
    let expected = format!(
        "other[mode=enforce peak={0}/{POOL} used={0} holders=1 holder_peak={0} top=10.0.1.0/24 \
         refused=1 refused_below_3q=1 would_refuse=0 dropped_no_progress=0 \
         dropped_for_smaller=0 connections_closed=0 slowest_finished_bytes_per_s=none] \
         prover[mode=count_only",
        128 * MIB
    );
    assert!(line.contains(&expected), "{line}");
    let episode = |answers: &Answers| answers.state.lock().lanes[0].episode;
    assert_eq!(episode(&answers).unwrap().refused, 1);
    assert_eq!(answers.minute(120), None);
    assert_eq!(episode(&answers), None);
    pass(62).await;
    let line = answers.minute(180).unwrap();
    assert!(line.contains(" dropped_no_progress=32 "), "{line}");
    assert!(answers.minute(1200).is_some());
    drop(unread);
}

/// `body` as it comes over a link of 24 KiB/s: h2 lets a piece go once the
/// link has carried it.
fn over_a_slow_link(mut body: BoxBody) -> BoxBody {
    let (frames, carried) = script();
    tokio::spawn(async move {
        while let Some(Ok(frame)) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            let frame = match frame.into_data() {
                Ok(piece) => {
                    let secs = piece.len() as f64 / (24 * KIB) as f64;
                    tokio::time::sleep(Duration::from_secs_f64(secs)).await;
                    Frame::data(Bytes::copy_from_slice(&piece))
                }
                Err(last) => last,
            };
            if frames.send(frame).is_err() {
                return;
            }
        }
    });
    carried
}

/// What tonic's own client makes of an answer of `len` bytes to
/// `connection`, which reads it over a slow link.
async fn call(connection: &PqConnectInfo, len: usize) -> Result<Vec<u8>, Status> {
    let link = tower::service_fn(move |_: http::Request<BoxBody>| async move {
        let message = prost::Message::encode_to_vec(&vec![7u8; len]);
        let mut framed = vec![0];
        framed.extend((message.len() as u32).to_be_bytes());
        framed.extend(message);
        let answered = answer(connection, None, sent(framed.into())).await;
        Ok::<_, std::convert::Infallible>(match answered {
            Ok(body) => http::Response::new(over_a_slow_link(body)),
            Err(code) => Status::new(code, "refused").into_http(),
        })
    });
    let mut client = tonic::client::Grpc::new(link).max_decoding_message_size(64 * MIB);
    let codec = tonic::codec::ProstCodec::<(), Vec<u8>>::default();
    let path = http::uri::PathAndQuery::from_static(METHOD);
    let answered = client.unary(tonic::Request::new(()), path, codec).await;
    answered.map(tonic::Response::into_inner)
}

/// Asks each second, for `seconds`, for an answer as large as the pool: each
/// answer behind pace gives way to it.
async fn press(listener: &Listener, seconds: u64) {
    let caller = listener.stranger(99);
    for _ in 0..seconds {
        let _ = answer(&caller, None, sent(vec![0; POOL].into())).await;
        pass(1).await;
    }
}

/// A forest reader on a slow link under steady pressure: its batch is cut,
/// tonic tells it so with the status it halves its batches on, and the
/// smaller ones are read in time.
#[tokio::test(start_paused = true)]
async fn a_forest_reader_whose_batch_is_cut_asks_for_less_and_finishes() {
    let listener = Listener::new(true);
    let caller = listener.stranger(1);
    let asked = Mutex::new(Vec::new());
    let (caller, asked) = (&caller, &asked);
    let fetch = |keys: Vec<usize>| async move {
        let bytes = call(caller, keys.len() * 16 * KIB).await;
        let cut = bytes.as_ref().err().map(Status::code);
        asked.lock().push((keys.len(), cut));
        assert_eq!(bytes?.len(), keys.len() * 16 * KIB);
        Ok(keys)
    };
    let keys: Vec<usize> = (0..512).collect();
    let got = tokio::select! {
        got = crate::forest_sync_reader::fetch_in_batches(keys.clone(), fetch) => got,
        () = press(&listener, 3600) => panic!("the fetch did not end in an hour"),
    };
    let asked = asked.lock();
    println!("REACH forest reader asked={asked:?}");
    assert!(
        asked.contains(&(256, Some(Code::Cancelled))),
        "CUT: no batch was cut: {asked:?}"
    );
    assert_eq!(got.expect("HALVE: the cut fetch failed"), keys);
}

/// Six nodes of one /24, on slow links, whose answers are cut together ask
/// again together: each is served once the pressure ends.
#[tokio::test(start_paused = true)]
async fn nodes_of_one_network_all_finish_after_a_cancel() {
    let listener = Listener::new(true);
    let node = |host: u8| {
        let mut caller = listener.stranger(1);
        caller.source = Some([10, 0, 1, host].into());
        async move {
            let mut cuts = 0;
            for _ in 0..100 {
                match call(&caller, 2 * MIB).await {
                    Ok(bytes) => {
                        assert_eq!(bytes.len(), 2 * MIB);
                        return Some(cuts);
                    }
                    Err(status) if status.code() == Code::Cancelled => cuts += 1,
                    Err(status) => assert_eq!(status.code(), Code::ResourceExhausted),
                }
                pass(1).await;
            }
            None
        }
    };
    let nodes = futures::future::join_all((1..=6).map(node));
    let (cuts, ()) = tokio::join!(nodes, press(&listener, 150));
    println!("REACH one network cuts={cuts:?}");
    assert!(
        cuts.iter().all(|cuts| cuts.is_some_and(|cuts| cuts > 0)),
        "RETRY: a node was not cut, or not served after: {cuts:?}"
    );
    assert_eq!(listener.charged(), [0, 0]);
}
