use super::*;
use crate::global_service::{FrameLookup, GlobalRpcServer};
use prost::Message;
use quil_types::proto::global::{GlobalFrame, SubmitGlobalMessageRequest};
use std::net::Ipv4Addr;

const SUBMIT: &str = "/quilibrium.node.global.pb.GlobalService/SubmitGlobalMessage";
const FRAME: &str = "/quilibrium.node.global.pb.GlobalService/GetGlobalFrame";

fn caller(index: usize) -> Caller {
    Caller::Address(Ipv4Addr::from(index as u32).into())
}

/// One call by `caller` that took `bytes` of response.
fn call(traffic: &Traffic, path: &str, by: usize, bytes: u64) {
    let tally = traffic.begin(path, caller(by));
    tally.response_bytes.fetch_add(bytes, Ordering::Relaxed);
}

#[test]
fn a_method_counts_its_callers_and_the_busiest_ones_bytes() {
    let traffic = Traffic::new();
    call(&traffic, FRAME, 1, 10);
    call(&traffic, FRAME, 2, 300);
    call(&traffic, FRAME, 1, 90);
    call(&traffic, SUBMIT, 3, 5);
    let taken = traffic.take();
    let frames = taken
        .iter()
        .find(|method| method.method == "GlobalService/GetGlobalFrame")
        .unwrap();
    assert_eq!(
        (frames.calls, frames.callers, frames.more_callers),
        (3, 2, false),
        "calls and distinct callers"
    );
    assert_eq!(
        (frames.busiest_response_bytes, frames.response_bytes),
        (300, 400),
        "the busiest caller's bytes of all"
    );
    assert_eq!(taken.len(), 2);
}

#[test]
fn callers_past_the_bound_share_one_entry() {
    let traffic = Traffic::new();
    for by in 0..MAX_CALLERS + 50 {
        call(&traffic, FRAME, by, 1);
    }
    let bound = MAX_CALLERS as u64;
    let taken = traffic.take();
    assert_eq!(
        (taken[0].callers, taken[0].more_callers),
        (bound, true),
        "callers told apart"
    );
    // The entry they share is no caller, so never the busiest.
    assert_eq!(taken[0].busiest_response_bytes, 1);
    assert_eq!(taken[0].response_bytes, bound + 50, "no byte is lost");
}

/// Of the callers asked about, those that also list legacy coins and those
/// that call anything but the two listings, each once.
#[test]
fn callers_are_counted_by_what_else_they_call() {
    assert!(methods().index.contains_key(LIST_COINS));
    assert!(methods().index.contains_key(LIST_LEGACY_COINS));
    let traffic = Traffic::new();
    for by in 1..=4 {
        call(&traffic, LIST_COINS, by, 1);
    }
    call(&traffic, LIST_LEGACY_COINS, 1, 1);
    call(&traffic, FRAME, 1, 1);
    call(&traffic, FRAME, 2, 1);
    call(&traffic, SUBMIT, 2, 1);
    call(&traffic, SUBMIT, 9, 1);
    let scanning: HashSet<Caller> = (1..=4).map(caller).collect();
    assert_eq!(
        traffic.also_calling(&scanning),
        (1, 2),
        "callers listing legacy coins, and of other methods"
    );
    traffic.take();
    assert_eq!(traffic.also_calling(&scanning), (0, 0), "a new interval");
}

/// A read starts every count anew; a call still running goes on counting for
/// its caller.
#[test]
fn a_second_interval_starts_at_zero() {
    let traffic = Traffic::new();
    let running = traffic.begin(FRAME, caller(1));
    running.response_bytes.fetch_add(7, Ordering::Relaxed);
    call(&traffic, FRAME, 2, 3);
    assert_eq!(traffic.take()[0].response_bytes, 10);
    assert_eq!(traffic.take(), [], "the second interval starts at zero");
    running.response_bytes.fetch_add(5, Ordering::Relaxed);
    let taken = traffic.take();
    assert_eq!(
        (taken[0].calls, taken[0].callers, taken[0].response_bytes),
        (0, 1, 5),
        "a call from an earlier interval"
    );
}

struct NoFrames;

impl FrameLookup for NoFrames {
    fn get_latest_frame(&self) -> Result<GlobalFrame, String> {
        Err("no frames".into())
    }
    fn get_frame(&self, _: u64) -> Result<GlobalFrame, String> {
        Err("no frames".into())
    }
}

/// A submission to an archive over the peer transport counts the bytes of
/// its request, and of the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_submission_counts_the_bytes_this_node_sends() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let incoming = async_stream::stream! {
        let (tcp, _) = listener.accept().await.unwrap();
        let key = quil_p2p::generate_falcon_signing_key();
        yield crate::pqnoise_channel::pq_server_handshake(tcp, &key).await;
        std::future::pending::<()>().await;
    };
    tokio::spawn(
        crate::pqnoise_channel::peer_server()
            .add_service(GlobalRpcServer::new(Arc::new(NoFrames)).into_service())
            .serve_with_incoming(incoming),
    );
    let key = quil_p2p::generate_falcon_signing_key();
    let mut client = crate::ArchiveClient::connect_mtls(&address, &key)
        .await
        .unwrap();
    let data = vec![7; 300_000];
    client.submit_global_message(data.clone()).await.unwrap();
    let message = SubmitGlobalMessageRequest { data }.encoded_len() as u64;
    let sent = own_calls()
        .take()
        .into_iter()
        .find(|method| method.method == "GlobalService/SubmitGlobalMessage")
        .map(|method| (method.calls, method.request_bytes, method.response_bytes));
    // Each message carries a 5-byte prefix; the answer is an empty one.
    assert_eq!(sent, Some((1, message + 5, 5)), "the submission's bytes");
}

/// The table a burst of callers grew is given back at the next read.
#[test]
fn a_burst_of_callers_leaves_no_table_behind() {
    let traffic = Traffic::new();
    let running = traffic.begin(FRAME, caller(0));
    for by in 1..MAX_CALLERS {
        call(&traffic, FRAME, by, 1);
    }
    let capacity = |traffic: &Traffic| {
        let methods = traffic.methods.iter();
        methods
            .map(|callers| callers.lock().each.capacity())
            .sum::<usize>()
    };
    assert!(capacity(&traffic) >= MAX_CALLERS);
    traffic.take();
    let kept = capacity(&traffic);
    assert!(kept < 16, "room for {kept} callers kept for one");
    running.response_bytes.fetch_add(5, Ordering::Relaxed);
    assert_eq!(traffic.take()[0].response_bytes, 5, "the running call");
}
