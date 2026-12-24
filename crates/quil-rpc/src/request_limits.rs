//! How large a request the peer listener takes, by method and caller.
//!
//! tonic gathers a request's body and decodes it before the handler runs, so
//! a limit the handler applies, or its check of who calls, comes after the
//! memory is spent: an empty key costs 2 bytes on the wire and 24 decoded.
//! [`Limited`] picks the limit once the path and the caller's proven identity
//! are known and the body is still unread. tonic then refuses a longer
//! message at its length prefix, with `OutOfRange`, which senders treat as
//! final.
//!
//! The node's own identity, which its workers and its own client present,
//! keeps the service's own limit.

use std::future::{ready, Future, Ready};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures::future::Either;
use tonic::body::BoxBody;
use tonic::codegen::{http, Service};
use tonic::server::NamedService;
use tonic::Status;

use crate::peer_auth_middleware::AuthenticatedPeer;
use crate::request_budget::{self, BudgetedBody, Floor, Held};

/// A request of fixed fields, keys, cursors or filters. The largest is a
/// batch of [`MAX_FOREST_BATCH_KEYS`](crate::global_service::MAX_FOREST_BATCH_KEYS)
/// vertex blobs, about 40 KiB; clients send half as many.
const SMALL: usize = 64 << 10;
/// A request carrying one message of up to 64 KiB: an inbox message or an
/// onion cell.
pub(crate) const ONE_MESSAGE: usize = 128 << 10;
/// A submission of the largest gossip message or GLOBAL block, 16 MiB each,
/// and its bitmask.
pub(crate) const SUBMISSION: usize = quil_p2p::protocol::MAX_MESSAGE_SIZE + (64 << 10);

// Decode weights: the most a method's request holds, its wire bytes and its
// decoded form together, per wire byte. tonic's buffer is one; prost's
// decoded copy the rest. A repeated field grows its `Vec` by doubling, and
// holds the old and the new array while it moves: 1.5 times twice the
// element per entry, whose least wire form is 2 bytes (1 for a packed
// number). Measured by `every_methods_weight_covers_what_its_requests_take_in_decode`.
/// No repeated field: the buffer and, at decode's peak, two copies of a
/// `bytes` field (measured: 3.0 per byte at 16 MiB).
const PLAIN: usize = 3;
/// `repeated uint32`, packed: 4-byte elements at 1 wire byte each.
const PACKED_U32: usize = 13;
/// `repeated bytes` or `string`: 24-byte elements at 2 wire bytes each.
const REPEATED_BYTES: usize = 37;
/// A repeated message of 32 bytes (bytes and a number) at 2 wire bytes.
const REPEATED_KEY: usize = 49;
/// The weight of a method the table misses: at least every listed one.
pub const UNLISTED_WEIGHT: usize = REPEATED_KEY;

/// tonic's limit for a service that sets none.
pub const TONIC_DEFAULT: usize = 4 << 20;

pub(crate) const NOT_A_WORKER: &str =
    "worker-privileged RPC: caller is not this node's own identity";
pub(crate) const NOT_THE_PROXY_OWNER: &str =
    "privileged pubsub-proxy RPC: caller is not this node's own cluster identity";
pub(crate) const NOT_OWN_CONSENSUS: &str =
    "SendShardConsensusDirect: caller is not this node's own identity";
pub(crate) const NOT_OWN_COMMITTEES: &str =
    "GetHistoricalCommittees: caller is not this node's own identity";
pub(crate) const NOT_OWN_PROVER_MESSAGE: &str =
    "SubmitWorkerProverMessage: caller is not this node's own identity";

/// What a caller other than the node itself may send to a method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Strangers {
    /// A message of at most this many bytes, charged at this decode weight.
    UpTo(usize, usize),
    /// Nothing: refused with this text, as the handler refuses them.
    Refused(&'static str),
}

use Strangers::{Refused, UpTo};

/// Every method of the services behind [`Limited`]. One missing here takes
/// [`SMALL`] at [`UNLISTED_WEIGHT`], and fails a test.
const METHODS: &[(&str, &[(&str, Strangers)])] = &[
    (
        "quilibrium.node.global.pb.GlobalService",
        &[
            ("GetGlobalFrame", UpTo(SMALL, PLAIN)),
            ("GetGlobalProposal", UpTo(SMALL, PLAIN)),
            ("GetAppShards", UpTo(SMALL, PACKED_U32)),
            ("GetGlobalShards", UpTo(SMALL, PLAIN)),
            ("GetLockedAddresses", UpTo(SMALL, PLAIN)),
            ("GetWorkerInfo", Refused(NOT_A_WORKER)),
            ("StreamGlobalMessages", Refused(NOT_A_WORKER)),
            ("SubmitGlobalMessage", UpTo(SUBMISSION, PLAIN)),
            ("SubmitGlobalConsensus", UpTo(SUBMISSION, PLAIN)),
            ("GetForestNode", UpTo(SMALL, PLAIN)),
            ("GetForestValue", UpTo(SMALL, PLAIN)),
            ("GetForestHead", UpTo(SMALL, PLAIN)),
            ("GetForestPreimage", UpTo(SMALL, PLAIN)),
            ("GetVertexBlob", UpTo(SMALL, PLAIN)),
            ("GetForestNodes", UpTo(SMALL, REPEATED_BYTES)),
            ("GetForestValues", UpTo(SMALL, REPEATED_KEY)),
            ("GetVertexBlobs", UpTo(SMALL, REPEATED_KEY)),
            ("GetForestLeaves", UpTo(SMALL, PLAIN)),
            ("GetGlobalVertexProof", UpTo(SMALL, PLAIN)),
            ("GetArchiveEndpoints", Refused(NOT_A_WORKER)),
            ("ResolveRoot", UpTo(SMALL, PLAIN)),
            ("GetAppManifest", UpTo(SMALL, PLAIN)),
            ("SendShardConsensusDirect", Refused(NOT_OWN_CONSENSUS)),
            ("SubmitWorkerProverMessage", Refused(NOT_OWN_PROVER_MESSAGE)),
            ("GetHistoricalCommittees", Refused(NOT_OWN_COMMITTEES)),
        ],
    ),
    (
        "quilibrium.node.global.pb.AppShardService",
        &[
            ("GetAppShardFrame", UpTo(SMALL, PLAIN)),
            ("GetAppShardProposal", UpTo(SMALL, PLAIN)),
            ("ListShardCoins", UpTo(SMALL, PLAIN)),
            // A cursor of up to 64 KiB, `MAX_COIN_CHANGE_CURSOR_BYTES`.
            ("ListShardCoinChanges", UpTo(ONE_MESSAGE, PLAIN)),
            ("ListShardLegacyCoins", UpTo(SMALL, PLAIN)),
            ("GetShardCoinWitnesses", UpTo(SMALL, REPEATED_BYTES)),
            ("ListShardEscrows", UpTo(SMALL, PLAIN)),
            ("GetShardVertex", UpTo(SMALL, PLAIN)),
            ("GetShardOutgoingHistory", UpTo(SMALL, PLAIN)),
        ],
    ),
    (
        "quilibrium.node.global.pb.OnionService",
        &[("Connect", UpTo(ONE_MESSAGE, PLAIN))],
    ),
    (
        // Not implemented: every call is refused whatever it carries.
        "quilibrium.node.global.pb.MixnetService",
        &[
            ("PutMessage", UpTo(SMALL, REPEATED_KEY)),
            ("RoundStream", UpTo(SMALL, PLAIN)),
        ],
    ),
    (
        "quilibrium.node.global.pb.KeyRegistryService",
        &[
            ("GetKeyRegistry", UpTo(SMALL, PLAIN)),
            ("GetKeyRegistryByProver", UpTo(SMALL, PLAIN)),
            ("PutIdentityKey", UpTo(SMALL, PLAIN)),
            ("PutProvingKey", UpTo(SMALL, PLAIN)),
            ("PutCrossSignature", UpTo(SMALL, PLAIN)),
            ("PutSignedKey", UpTo(SMALL, PLAIN)),
            ("GetIdentityKey", UpTo(SMALL, PLAIN)),
            ("GetProvingKey", UpTo(SMALL, PLAIN)),
            ("GetSignedKey", UpTo(SMALL, PLAIN)),
            ("GetSignedKeysByParent", UpTo(SMALL, PLAIN)),
            ("RangeProvingKeys", UpTo(SMALL, PLAIN)),
            ("RangeIdentityKeys", UpTo(SMALL, PLAIN)),
            ("RangeSignedKeys", UpTo(SMALL, PLAIN)),
        ],
    ),
    (
        "quilibrium.node.global.pb.DispatchService",
        &[
            ("PutInboxMessage", UpTo(ONE_MESSAGE, PLAIN)),
            ("GetInboxMessages", UpTo(SMALL, PLAIN)),
            ("PutHub", UpTo(SMALL, PLAIN)),
            ("GetHub", UpTo(SMALL, PLAIN)),
            ("Sync", UpTo(SMALL, REPEATED_BYTES)),
        ],
    ),
    (
        "quilibrium.node.node.pb.ConnectivityService",
        &[("TestConnectivity", UpTo(SMALL, REPEATED_BYTES))],
    ),
    (
        "quilibrium.node.proxy.pb.PubSubProxy",
        &[
            ("PublishToBitmask", Refused(NOT_THE_PROXY_OWNER)),
            ("Publish", UpTo(SMALL, PLAIN)),
            ("Subscribe", Refused(NOT_THE_PROXY_OWNER)),
            ("Unsubscribe", Refused(NOT_THE_PROXY_OWNER)),
            ("ValidatorStream", Refused(NOT_THE_PROXY_OWNER)),
            ("GetPeerID", UpTo(SMALL, PLAIN)),
            ("GetPeerstoreCount", UpTo(SMALL, PLAIN)),
            ("GetNetworkPeersCount", UpTo(SMALL, PLAIN)),
            ("GetRandomPeer", UpTo(SMALL, PLAIN)),
            ("GetMultiaddrOfPeer", UpTo(SMALL, PLAIN)),
            ("GetMultiaddrOfPeerStream", UpTo(SMALL, PLAIN)),
            ("GetOwnMultiaddrs", UpTo(SMALL, PLAIN)),
            ("GetNetworkInfo", UpTo(SMALL, PLAIN)),
            ("GetPeerScore", UpTo(SMALL, PLAIN)),
            ("SetPeerScore", Refused(NOT_THE_PROXY_OWNER)),
            ("AddPeerScore", Refused(NOT_THE_PROXY_OWNER)),
            ("Reconnect", Refused(NOT_THE_PROXY_OWNER)),
            ("Bootstrap", Refused(NOT_THE_PROXY_OWNER)),
            ("DiscoverPeers", Refused(NOT_THE_PROXY_OWNER)),
            ("IsPeerConnected", UpTo(SMALL, PLAIN)),
            ("GetNetwork", UpTo(SMALL, PLAIN)),
            ("Reachability", UpTo(SMALL, PLAIN)),
            ("SignMessage", Refused(NOT_THE_PROXY_OWNER)),
            ("GetPublicKey", UpTo(SMALL, PLAIN)),
        ],
    ),
];

/// The table's entry for a request path, `/service/Method`.
fn listed(path: &str) -> Option<Strangers> {
    let (service, method) = path.strip_prefix('/')?.split_once('/')?;
    let (_, methods) = METHODS.iter().find(|(name, _)| *name == service)?;
    let (_, strangers) = methods.iter().find(|(name, _)| *name == method)?;
    Some(*strangers)
}

/// The limit for a request to `path`, `own` when the node itself sends it, or
/// the reason it is refused.
fn limit_for(path: &str, own: bool, own_limit: usize) -> Result<usize, &'static str> {
    if own {
        return Ok(own_limit);
    }
    match listed(path).unwrap_or(UpTo(SMALL, UNLISTED_WEIGHT)) {
        UpTo(limit, _) => Ok(limit),
        Refused(reason) => Err(reason),
    }
}

/// The decode weight a stranger's request to `path` is charged at.
pub fn weight_for(path: &str) -> usize {
    match listed(path) {
        Some(UpTo(_, weight)) => weight,
        Some(Refused(_)) | None => UNLISTED_WEIGHT,
    }
}

/// `/service/Method`, its limit and its weight, of every method a stranger
/// may send.
pub fn stranger_limits() -> impl Iterator<Item = (String, usize, usize)> {
    METHODS.iter().flat_map(|(service, methods)| {
        methods
            .iter()
            .filter_map(move |(method, strangers)| match strangers {
                UpTo(limit, weight) => Some((format!("/{service}/{method}"), *limit, *weight)),
                Refused(_) => None,
            })
    })
}

/// A short hash of every limit and weight, which the start line names.
pub fn weights_digest() -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for (path, limit, weight) in stranger_limits() {
        hash.update(format!("{path} {limit} {weight}\n"));
    }
    hash.update(format!("unlisted {SMALL} {UNLISTED_WEIGHT}\n"));
    hex::encode(&hash.finalize()[..6])
}

/// A generated gRPC server whose limit on each request follows its method and
/// caller (see the module docs). It goes inside the service that puts the
/// caller's [`AuthenticatedPeer`] on the request.
#[derive(Clone)]
pub struct Limited<S> {
    inner: S,
    with_limit: fn(S, usize) -> S,
    own_peer_id: Option<Arc<[u8]>>,
    own_limit: usize,
}

impl<S> Limited<S> {
    /// `inner`, whose `max_decoding_message_size` is `with_limit`, taking
    /// requests of `own_limit` bytes from the node `own_peer_id` names. A
    /// server told of no identity (`None`) has nothing to tell callers apart
    /// by: it gives every caller `own_limit`, and leaves refusals to its
    /// handlers.
    pub fn new(
        inner: S,
        with_limit: fn(S, usize) -> S,
        own_peer_id: Option<&[u8]>,
        own_limit: usize,
    ) -> Self {
        Self {
            inner,
            with_limit,
            own_peer_id: own_peer_id.map(Arc::from),
            own_limit,
        }
    }

    fn is_own(&self, extensions: &http::Extensions) -> bool {
        let Some(own) = &self.own_peer_id else {
            return true;
        };
        extensions
            .get::<AuthenticatedPeer>()
            .is_some_and(|peer| peer.peer_id.to_bytes() == own[..])
    }
}

impl<S> Service<http::Request<BoxBody>> for Limited<S>
where
    S: Service<http::Request<BoxBody>, Response = http::Response<BoxBody>> + Clone,
    S::Future: Unpin,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Either<Ready<Result<S::Response, S::Error>>, Answered<S::Future>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    /// A stranger's request is charged to the listener's request bytes
    /// as its body arrives (see [`crate::request_budget`]).
    fn call(&mut self, request: http::Request<BoxBody>) -> Self::Future {
        let own = self.is_own(request.extensions());
        let path = request.uri().path().to_owned();
        let limit = match limit_for(&path, own, self.own_limit) {
            Ok(limit) => limit,
            Err(reason) => {
                let refusal = Status::permission_denied(reason);
                return Either::Left(ready(Ok(refusal.into_http())));
            }
        };
        let mut service = (self.with_limit)(self.inner.clone(), limit);
        if own {
            return Either::Right(Answered {
                held: Held::new(service.call(request), None),
                floor: None,
            });
        }
        match request_budget::admit(&request, &path, weight_for(&path)) {
            Ok(ticket) => {
                let held = ticket.clone();
                let request =
                    request.map(|body| tonic::body::boxed(BudgetedBody::new(body, held, limit)));
                Either::Right(Answered {
                    floor: Some(ticket.floor()),
                    held: Held::new(service.call(request), Some(ticket)),
                })
            }
            Err(refusal) => Either::Left(ready(Ok(refusal.into_http()))),
        }
    }
}

/// A response future that puts its request's floor on the response, for
/// [`crate::answer_budget::AnswerLayer`] to keep until the answer is read.
pub struct Answered<F> {
    held: Held<F>,
    floor: Option<Arc<Floor>>,
}

impl<F, E> Future for Answered<F>
where
    F: Future<Output = Result<http::Response<BoxBody>, E>> + Unpin,
{
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let mut answer = std::task::ready!(Pin::new(&mut self.held).poll(cx));
        if let (Ok(response), Some(floor)) = (&mut answer, self.floor.take()) {
            response.extensions_mut().insert(floor);
        }
        Poll::Ready(answer)
    }
}

impl<S: NamedService> NamedService for Limited<S> {
    const NAME: &'static str = S::NAME;
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;
    use quil_types::proto::{channel, global};
    use std::collections::BTreeSet;

    /// `service/Method` of every service in `proto`, but for those that set
    /// one small limit of their own or are served elsewhere.
    fn methods(proto: &str) -> BTreeSet<String> {
        const ELSEWHERE: [&str; 2] = ["NodeService", "DataIPCService"];
        let package = proto
            .lines()
            .find_map(|line| line.strip_prefix("package "))
            .unwrap()
            .trim_end_matches(';');
        let mut service = None;
        let mut found = BTreeSet::new();
        for line in proto.lines() {
            if let Some(name) = line.strip_prefix("service ") {
                let name = name.split_whitespace().next().unwrap();
                service = (!ELSEWHERE.contains(&name)).then_some(name);
            } else if line.starts_with('}') {
                service = None;
            } else if let (Some(service), Some(rpc)) =
                (service, line.trim_start().strip_prefix("rpc "))
            {
                let method = rpc.split('(').next().unwrap().trim();
                found.insert(format!("{package}.{service}/{method}"));
            }
        }
        found
    }

    #[test]
    fn the_table_names_every_method_of_the_services_it_covers() {
        let served: BTreeSet<String> = [
            include_str!("../../../protobufs/global.proto"),
            include_str!("../../../protobufs/node.proto"),
            include_str!("../../../protobufs/proxy.proto"),
        ]
        .into_iter()
        .flat_map(methods)
        .collect();
        assert!(served.len() >= 80, "{} methods read", served.len());
        let unlisted: Vec<_> = served
            .iter()
            .filter(|method| listed(&format!("/{method}")).is_none())
            .collect();
        assert!(unlisted.is_empty(), "methods with no limit: {unlisted:?}");
        let gone: Vec<_> = METHODS
            .iter()
            .flat_map(|(service, methods)| {
                methods
                    .iter()
                    .map(move |(method, _)| format!("{service}/{method}"))
            })
            .filter(|method| !served.contains(method))
            .collect();
        assert!(gone.is_empty(), "limits of no method: {gone:?}");
    }

    #[test]
    fn a_method_the_table_misses_takes_the_small_limit_from_a_stranger() {
        for path in ["/quilibrium.node.global.pb.GlobalService/New", "/x/y", "/"] {
            let limit = limit_for(path, false, 64 << 20).unwrap();
            assert_eq!(limit, SMALL, "UNLISTED: {path}");
            assert_eq!(limit_for(path, true, 64 << 20).unwrap(), 64 << 20);
            assert_eq!(weight_for(path), UNLISTED_WEIGHT, "UNLISTED weight: {path}");
        }
    }

    /// A method the table misses is charged no less than any listed one,
    /// whatever its fields.
    #[test]
    fn the_unlisted_weight_is_the_heaviest() {
        let heaviest = stranger_limits()
            .map(|(_, _, weight)| weight)
            .max()
            .unwrap();
        assert!(
            UNLISTED_WEIGHT >= heaviest,
            "UNLISTED weight {UNLISTED_WEIGHT} under the listed {heaviest}"
        );
        assert!(stranger_limits().all(|(_, _, weight)| weight >= PLAIN));
    }

    /// The largest request each kind of method is sent, at field sizes no
    /// shorter than the handlers admit, against the limit it gets.
    #[test]
    fn the_largest_legitimate_requests_fit_their_limits() {
        let keys = crate::global_service::MAX_FOREST_BATCH_KEYS;
        let shard_id = vec![1; 256];
        let largest = [
            (
                "GlobalService/GetForestNodes",
                global::GetForestNodesRequest {
                    shard_id: shard_id.clone(),
                    phase: u32::MAX,
                    // borsh(NodeKey): a version, a nibble count, 32 bytes.
                    node_keys: vec![vec![1; 8 + 8 + 4 + 32]; keys],
                }
                .encoded_len(),
            ),
            (
                "GlobalService/GetForestValues",
                global::GetForestValuesRequest {
                    shard_id: shard_id.clone(),
                    phase: u32::MAX,
                    keys: vec![
                        global::ForestValueKey {
                            version: u64::MAX,
                            key_hash: vec![1; 32],
                        };
                        keys
                    ],
                }
                .encoded_len(),
            ),
            (
                "GlobalService/GetVertexBlobs",
                global::GetVertexBlobsRequest {
                    shard_key: shard_id.clone(),
                    phase: u32::MAX,
                    blobs: vec![
                        global::VertexBlobKey {
                            id: vec![1; 64],
                            version: u64::MAX,
                        };
                        keys
                    ],
                }
                .encoded_len(),
            ),
            (
                "GlobalService/GetAppShards",
                global::GetAppShardsRequest {
                    shard_key: vec![1; crate::global_service::MAX_SHARD_KEY_BYTES],
                    prefix: vec![u32::MAX; crate::global_service::MAX_SHARD_PREFIX_LEVELS],
                }
                .encoded_len(),
            ),
            (
                "AppShardService/GetShardCoinWitnesses",
                global::GetShardCoinWitnessesRequest {
                    domain: vec![1; 32],
                    addresses: vec![vec![1; 32]; 4],
                }
                .encoded_len(),
            ),
            (
                "AppShardService/ListShardCoinChanges",
                global::ListShardCoinChangesRequest {
                    domain: vec![1; 32],
                    cursor: vec![1; quil_types::store::MAX_COIN_CHANGE_CURSOR_BYTES],
                    max_coins: u32::MAX,
                }
                .encoded_len(),
            ),
            (
                "DispatchService/PutInboxMessage",
                crate::dispatch_service::InboxLimits::default().max_message_bytes + 16,
            ),
            (
                "DispatchService/Sync",
                channel::DispatchSyncRequest {
                    filters: vec![vec![1; 3]; 64],
                }
                .encoded_len(),
            ),
            (
                "OnionService/Connect",
                global::SendMessage {
                    peer_id: vec![1; 64],
                    circ_id: u32::MAX,
                    cell: vec![1; 65_536],
                }
                .encoded_len(),
            ),
            (
                "GlobalService/SubmitGlobalMessage",
                quil_engine::message_collector::MAX_SUBMISSION_BYTES + 16,
            ),
            (
                "GlobalService/SubmitGlobalConsensus",
                quil_engine::frame_materializer::MAX_GLOBAL_FRAME_BYTES + 256,
            ),
        ];
        for (method, bytes) in largest {
            let path = format!("/quilibrium.node.global.pb.{method}");
            let limit = limit_for(&path, false, 0).unwrap();
            println!("LIMIT {method}: {bytes} bytes at most, limit {limit}");
            assert!(bytes < limit, "{method}: {bytes} bytes, limit {limit}");
        }
    }
}
