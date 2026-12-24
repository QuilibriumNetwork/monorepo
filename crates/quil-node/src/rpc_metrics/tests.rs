use super::*;
use quil_rpc::rpc_traffic::{MethodTraffic, OTHER};
use quil_types::proto::application::Message;
use quil_types::proto::global::mixnet_service_client::MixnetServiceClient;
use quil_types::proto::global::mixnet_service_server::{MixnetService, MixnetServiceServer};
use quil_types::proto::global::{PutMessageRequest, PutMessageResponse};
use std::pin::Pin;
use tonic::{Request, Response, Status, Streaming};
use tower::{Layer, Service};

/// Reads two messages of a stream and answers three; then ends the stream,
/// or holds it open when the first message has a `hash`.
struct Mixnet;

#[tonic::async_trait]
impl MixnetService for Mixnet {
    async fn put_message(
        &self,
        _: Request<PutMessageRequest>,
    ) -> Result<Response<PutMessageResponse>, Status> {
        Ok(Response::new(PutMessageResponse {}))
    }

    type RoundStreamStream =
        Pin<Box<dyn futures::Stream<Item = Result<Message, Status>> + Send + 'static>>;

    async fn round_stream(
        &self,
        request: Request<Streaming<Message>>,
    ) -> Result<Response<Self::RoundStreamStream>, Status> {
        let mut inbound = request.into_inner();
        let answers = async_stream::stream! {
            let first = inbound.message().await.unwrap().expect("a first message");
            inbound.message().await.unwrap().expect("a second message");
            for _ in 0..3 {
                yield Ok(answer());
            }
            if !first.hash.is_empty() {
                std::future::pending::<()>().await;
            }
        };
        Ok(Response::new(Box::pin(answers)))
    }
}

fn answer() -> Message {
    Message {
        payload: vec![3; 70_000],
        ..Default::default()
    }
}

/// The bytes of a body that carries `message`: a 5-byte prefix, then it.
fn framed(message: &impl prost::Message) -> u64 {
    message.encoded_len() as u64 + 5
}

/// A client of a real server under a layer that counts into the traffic
/// returned.
async fn served() -> (Arc<Traffic>, MixnetServiceClient<tonic::transport::Channel>) {
    let traffic = Arc::new(Traffic::new());
    let layer = RpcMetricsLayer {
        traffic: traffic.clone(),
        peer_requests: true,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let incoming =
        tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
    tokio::spawn(
        tonic::transport::Server::builder()
            .layer(layer)
            .add_service(MixnetServiceServer::new(Mixnet))
            .serve_with_incoming(incoming),
    );
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    (traffic, MixnetServiceClient::new(channel))
}

/// What one call by one caller moved.
fn one_call(method: &'static str, request_bytes: u64, response_bytes: u64) -> MethodTraffic {
    MethodTraffic {
        method,
        calls: 1,
        request_bytes,
        response_bytes,
        callers: 1,
        more_callers: false,
        busiest_response_bytes: response_bytes,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_unary_call_counts_its_bytes_both_ways() {
    let (traffic, mut client) = served().await;
    let request = PutMessageRequest {
        message: vec![1; 100_000],
        ..Default::default()
    };
    let bytes = framed(&request);
    client.put_message(request).await.unwrap();
    assert_eq!(
        traffic.take(),
        [one_call("MixnetService/PutMessage", bytes, 5)],
        "the unary call's bytes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_streamed_call_counts_its_bytes_both_ways() {
    let (traffic, mut client) = served().await;
    let request = Message {
        payload: vec![2; 40_000],
        ..Default::default()
    };
    let bytes = 2 * framed(&request);
    let mut answers = client
        .round_stream(futures::stream::iter([request.clone(), request]))
        .await
        .unwrap()
        .into_inner();
    let mut answered = 0;
    while let Some(answer) = answers.message().await.unwrap() {
        answered += framed(&answer);
    }
    assert_eq!(answered, 3 * framed(&answer()));
    assert_eq!(
        traffic.take(),
        [one_call("MixnetService/RoundStream", bytes, answered)],
        "the streamed call's bytes"
    );
}

/// The caller drops a stream neither side ended: what passed is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_aborted_stream_counts_the_bytes_that_passed() {
    let (traffic, mut client) = served().await;
    let request = Message {
        hash: vec![1],
        payload: vec![2; 40_000],
        ..Default::default()
    };
    let bytes = 2 * framed(&request);
    let requests = async_stream::stream! {
        yield request.clone();
        yield request;
        std::future::pending::<()>().await;
    };
    let mut answers = client.round_stream(requests).await.unwrap().into_inner();
    let mut answered = 0;
    for _ in 0..3 {
        answered += framed(&answers.message().await.unwrap().unwrap());
    }
    drop(answers);
    assert_eq!(
        traffic.take(),
        [one_call("MixnetService/RoundStream", bytes, answered)],
        "the aborted stream's bytes"
    );
}

/// Paths a caller makes up add neither a counter nor a metric label.
#[test]
fn a_thousand_unknown_paths_make_one_entry_and_one_label() {
    let traffic = Arc::new(Traffic::new());
    let layer = RpcMetricsLayer {
        traffic: traffic.clone(),
        peer_requests: true,
    };
    let mut service = layer.layer(tower::service_fn(|_: http::Request<BoxBody>| async {
        Ok::<_, std::convert::Infallible>(http::Response::new(tonic::body::empty_body()))
    }));
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    metrics::with_local_recorder(&recorder, || {
        for index in 0..1000 {
            let request = http::Request::builder()
                .uri(format!("/made.up.Service/Method{index}"))
                .body(tonic::body::empty_body())
                .unwrap();
            assert!(futures::executor::block_on(service.call(request)).is_ok());
        }
    });
    let taken = traffic.take();
    assert_eq!(taken.len(), 1, "entries");
    assert_eq!((taken[0].method, taken[0].calls), (OTHER, 1000));
    let rendered = recorder.handle().render();
    let labels: Vec<_> = rendered
        .lines()
        .filter(|line| line.starts_with("rpc_requests_total{"))
        .collect();
    assert_eq!(
        labels,
        ["rpc_requests_total{path=\"other\"} 1000"],
        "metric labels"
    );
}
