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

use std::future::{ready, Ready};
use std::sync::Arc;
use std::task::{Context, Poll};

use futures::future::Either;
use tonic::body::BoxBody;
use tonic::codegen::{http, Service};
use tonic::server::NamedService;
use tonic::Status;

use crate::peer_auth_middleware::AuthenticatedPeer;

/// A request of fixed fields, keys, cursors or filters. The largest is a
/// batch of [`MAX_FOREST_BATCH_KEYS`](crate::global_service::MAX_FOREST_BATCH_KEYS)
/// vertex blobs, about 40 KiB; clients send half as many.
const SMALL: usize = 64 << 10;
/// A request carrying one message of up to 64 KiB: an inbox message or an
/// onion cell.
const ONE_MESSAGE: usize = 128 << 10;
/// A submission of the largest gossip message or GLOBAL block, 16 MiB each,
/// and its bitmask.
const SUBMISSION: usize = quil_p2p::protocol::MAX_MESSAGE_SIZE + (64 << 10);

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
    /// A message of at most this many bytes.
    UpTo(usize),
    /// Nothing: refused with this text, as the handler refuses them.
    Refused(&'static str),
}

use Strangers::{Refused, UpTo};

/// Every method of the services behind [`Limited`]. One missing here takes
/// [`SMALL`], and fails a test.
const METHODS: &[(&str, &[(&str, Strangers)])] = &[
    (
        "quilibrium.node.global.pb.GlobalService",
        &[
            ("GetGlobalFrame", UpTo(SMALL)),
            ("GetGlobalProposal", UpTo(SMALL)),
            ("GetAppShards", UpTo(SMALL)),
            ("GetGlobalShards", UpTo(SMALL)),
            ("GetLockedAddresses", UpTo(SMALL)),
            ("GetWorkerInfo", Refused(NOT_A_WORKER)),
            ("StreamGlobalMessages", Refused(NOT_A_WORKER)),
            ("SubmitGlobalMessage", UpTo(SUBMISSION)),
            ("SubmitGlobalConsensus", UpTo(SUBMISSION)),
            ("GetForestNode", UpTo(SMALL)),
            ("GetForestValue", UpTo(SMALL)),
            ("GetForestHead", UpTo(SMALL)),
            ("GetForestPreimage", UpTo(SMALL)),
            ("GetVertexBlob", UpTo(SMALL)),
            ("GetForestNodes", UpTo(SMALL)),
            ("GetForestValues", UpTo(SMALL)),
            ("GetVertexBlobs", UpTo(SMALL)),
            ("GetForestLeaves", UpTo(SMALL)),
            ("GetGlobalVertexProof", UpTo(SMALL)),
            ("GetArchiveEndpoints", Refused(NOT_A_WORKER)),
            ("ResolveRoot", UpTo(SMALL)),
            ("GetAppManifest", UpTo(SMALL)),
            ("SendShardConsensusDirect", Refused(NOT_OWN_CONSENSUS)),
            ("SubmitWorkerProverMessage", Refused(NOT_OWN_PROVER_MESSAGE)),
            ("GetHistoricalCommittees", Refused(NOT_OWN_COMMITTEES)),
        ],
    ),
    (
        "quilibrium.node.global.pb.AppShardService",
        &[
            ("GetAppShardFrame", UpTo(SMALL)),
            ("GetAppShardProposal", UpTo(SMALL)),
            ("ListShardCoins", UpTo(SMALL)),
            ("ListShardCoinChanges", UpTo(SMALL)),
            ("ListShardLegacyCoins", UpTo(SMALL)),
            ("GetShardCoinWitnesses", UpTo(SMALL)),
            ("ListShardEscrows", UpTo(SMALL)),
            ("GetShardVertex", UpTo(SMALL)),
            ("GetShardOutgoingHistory", UpTo(SMALL)),
        ],
    ),
    (
        "quilibrium.node.global.pb.OnionService",
        &[("Connect", UpTo(ONE_MESSAGE))],
    ),
    (
        // Not implemented: every call is refused whatever it carries.
        "quilibrium.node.global.pb.MixnetService",
        &[("PutMessage", UpTo(SMALL)), ("RoundStream", UpTo(SMALL))],
    ),
    (
        "quilibrium.node.global.pb.KeyRegistryService",
        &[
            ("GetKeyRegistry", UpTo(SMALL)),
            ("GetKeyRegistryByProver", UpTo(SMALL)),
            ("PutIdentityKey", UpTo(SMALL)),
            ("PutProvingKey", UpTo(SMALL)),
            ("PutCrossSignature", UpTo(SMALL)),
            ("PutSignedKey", UpTo(SMALL)),
            ("GetIdentityKey", UpTo(SMALL)),
            ("GetProvingKey", UpTo(SMALL)),
            ("GetSignedKey", UpTo(SMALL)),
            ("GetSignedKeysByParent", UpTo(SMALL)),
            ("RangeProvingKeys", UpTo(SMALL)),
            ("RangeIdentityKeys", UpTo(SMALL)),
            ("RangeSignedKeys", UpTo(SMALL)),
        ],
    ),
    (
        "quilibrium.node.global.pb.DispatchService",
        &[
            ("PutInboxMessage", UpTo(ONE_MESSAGE)),
            ("GetInboxMessages", UpTo(SMALL)),
            ("PutHub", UpTo(SMALL)),
            ("GetHub", UpTo(SMALL)),
            ("Sync", UpTo(SMALL)),
        ],
    ),
    (
        "quilibrium.node.node.pb.ConnectivityService",
        &[("TestConnectivity", UpTo(SMALL))],
    ),
    (
        "quilibrium.node.proxy.pb.PubSubProxy",
        &[
            ("PublishToBitmask", Refused(NOT_THE_PROXY_OWNER)),
            ("Publish", UpTo(SMALL)),
            ("Subscribe", Refused(NOT_THE_PROXY_OWNER)),
            ("Unsubscribe", Refused(NOT_THE_PROXY_OWNER)),
            ("ValidatorStream", Refused(NOT_THE_PROXY_OWNER)),
            ("GetPeerID", UpTo(SMALL)),
            ("GetPeerstoreCount", UpTo(SMALL)),
            ("GetNetworkPeersCount", UpTo(SMALL)),
            ("GetRandomPeer", UpTo(SMALL)),
            ("GetMultiaddrOfPeer", UpTo(SMALL)),
            ("GetMultiaddrOfPeerStream", UpTo(SMALL)),
            ("GetOwnMultiaddrs", UpTo(SMALL)),
            ("GetNetworkInfo", UpTo(SMALL)),
            ("GetPeerScore", UpTo(SMALL)),
            ("SetPeerScore", Refused(NOT_THE_PROXY_OWNER)),
            ("AddPeerScore", Refused(NOT_THE_PROXY_OWNER)),
            ("Reconnect", Refused(NOT_THE_PROXY_OWNER)),
            ("Bootstrap", Refused(NOT_THE_PROXY_OWNER)),
            ("DiscoverPeers", Refused(NOT_THE_PROXY_OWNER)),
            ("IsPeerConnected", UpTo(SMALL)),
            ("GetNetwork", UpTo(SMALL)),
            ("Reachability", UpTo(SMALL)),
            ("SignMessage", Refused(NOT_THE_PROXY_OWNER)),
            ("GetPublicKey", UpTo(SMALL)),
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
    match listed(path).unwrap_or(UpTo(SMALL)) {
        UpTo(limit) => Ok(limit),
        Refused(reason) => Err(reason),
    }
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

impl<S, B> Service<http::Request<B>> for Limited<S>
where
    S: Service<http::Request<B>, Response = http::Response<BoxBody>> + Clone,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Either<Ready<Result<S::Response, S::Error>>, S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: http::Request<B>) -> Self::Future {
        let own = self.is_own(request.extensions());
        match limit_for(request.uri().path(), own, self.own_limit) {
            Ok(limit) => Either::Right((self.with_limit)(self.inner.clone(), limit).call(request)),
            Err(reason) => {
                let refusal = Status::permission_denied(reason);
                Either::Left(ready(Ok(refusal.into_http())))
            }
        }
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
        }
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
                "AppShardService/GetShardCoinWitnesses",
                global::GetShardCoinWitnessesRequest {
                    domain: vec![1; 32],
                    addresses: vec![vec![1; 32]; 4],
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
