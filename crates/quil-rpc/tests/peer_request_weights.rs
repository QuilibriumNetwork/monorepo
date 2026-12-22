//! Each method's decode weight against what decoding its request type
//! allocates: the heap a message of `bytes` takes from its arrival to its
//! decoded form, tonic's buffer included, stays under `weight * bytes`.
//!
//! The shapes are those that cost most decoded per wire byte: empty
//! entries of a repeated field, zero varints, packed runs, one long
//! payload, and nested empty entries, on every field number up to 16, at
//! sizes one over each power of two, where a doubling `Vec` holds most
//! slack.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use prost::Message;
use quil_rpc::request_limits::{stranger_limits, UNLISTED_WEIGHT};
use quil_types::proto::{application, channel, global, node, proxy};

/// Counts what the measuring thread allocates and frees.
struct ThreadHeap;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn count(bytes: isize) {
    if COUNTING.try_with(Cell::get).unwrap_or(false) {
        let live = LIVE.get() + bytes;
        LIVE.set(live);
        PEAK.set(PEAK.get().max(live));
    }
}

unsafe impl GlobalAlloc for ThreadHeap {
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
static HEAP: ThreadHeap = ThreadHeap;

/// The most decoding `wire` allocates at once, its result included.
fn decode_peak(decode: fn(&[u8]), wire: &[u8]) -> usize {
    LIVE.set(0);
    PEAK.set(0);
    COUNTING.set(true);
    decode(wire);
    COUNTING.set(false);
    PEAK.get().max(0) as usize
}

fn decode<M: Message + Default>(wire: &[u8]) {
    let decoded = M::decode(wire);
    std::hint::black_box(&decoded);
}

/// The request type of every method a stranger may call.
fn decoder(path: &str) -> Option<fn(&[u8])> {
    let (service, method) = path.trim_start_matches('/').split_once('/')?;
    let service = service.rsplit('.').next()?;
    Some(match (service, method) {
        ("GlobalService", "GetGlobalFrame") => decode::<global::GetGlobalFrameRequest>,
        ("GlobalService", "GetGlobalProposal") => decode::<global::GetGlobalProposalRequest>,
        ("GlobalService", "GetAppShards") => decode::<global::GetAppShardsRequest>,
        ("GlobalService", "GetGlobalShards") => decode::<global::GetGlobalShardsRequest>,
        ("GlobalService", "GetLockedAddresses") => decode::<global::GetLockedAddressesRequest>,
        ("GlobalService", "SubmitGlobalMessage") => decode::<global::SubmitGlobalMessageRequest>,
        ("GlobalService", "SubmitGlobalConsensus") => {
            decode::<global::SubmitGlobalConsensusRequest>
        }
        ("GlobalService", "GetForestNode") => decode::<global::GetForestNodeRequest>,
        ("GlobalService", "GetForestValue") => decode::<global::GetForestValueRequest>,
        ("GlobalService", "GetForestHead") => decode::<global::GetForestHeadRequest>,
        ("GlobalService", "GetForestPreimage") => decode::<global::GetForestPreimageRequest>,
        ("GlobalService", "GetVertexBlob") => decode::<global::GetVertexBlobRequest>,
        ("GlobalService", "GetForestNodes") => decode::<global::GetForestNodesRequest>,
        ("GlobalService", "GetForestValues") => decode::<global::GetForestValuesRequest>,
        ("GlobalService", "GetVertexBlobs") => decode::<global::GetVertexBlobsRequest>,
        ("GlobalService", "GetForestLeaves") => decode::<global::GetForestLeavesRequest>,
        ("GlobalService", "GetGlobalVertexProof") => decode::<global::GetGlobalVertexProofRequest>,
        ("GlobalService", "ResolveRoot") => decode::<global::ResolveRootRequest>,
        ("GlobalService", "GetAppManifest") => decode::<global::GetAppManifestRequest>,
        ("AppShardService", "GetAppShardFrame") => decode::<global::GetAppShardFrameRequest>,
        ("AppShardService", "GetAppShardProposal") => decode::<global::GetAppShardProposalRequest>,
        ("AppShardService", "ListShardCoins" | "ListShardEscrows") => {
            decode::<global::ListShardCoinsRequest>
        }
        ("AppShardService", "ListShardCoinChanges") => {
            decode::<global::ListShardCoinChangesRequest>
        }
        ("AppShardService", "ListShardLegacyCoins") => decode::<global::ListLegacyCoinsRequest>,
        ("AppShardService", "GetShardCoinWitnesses") => {
            decode::<global::GetShardCoinWitnessesRequest>
        }
        ("AppShardService", "GetShardVertex") => decode::<global::GetShardVertexRequest>,
        ("AppShardService", "GetShardOutgoingHistory") => {
            decode::<global::GetShardOutgoingHistoryRequest>
        }
        ("OnionService", "Connect") => decode::<global::SendMessage>,
        ("MixnetService", "PutMessage") => decode::<global::PutMessageRequest>,
        ("MixnetService", "RoundStream") => decode::<application::Message>,
        ("KeyRegistryService", "GetKeyRegistry") => decode::<global::GetKeyRegistryRequest>,
        ("KeyRegistryService", "GetKeyRegistryByProver") => {
            decode::<global::GetKeyRegistryByProverRequest>
        }
        ("KeyRegistryService", "PutIdentityKey") => decode::<global::PutIdentityKeyRequest>,
        ("KeyRegistryService", "PutProvingKey") => decode::<global::PutProvingKeyRequest>,
        ("KeyRegistryService", "PutCrossSignature") => decode::<global::PutCrossSignatureRequest>,
        ("KeyRegistryService", "PutSignedKey") => decode::<global::PutSignedKeyRequest>,
        ("KeyRegistryService", "GetIdentityKey") => decode::<global::GetIdentityKeyRequest>,
        ("KeyRegistryService", "GetProvingKey") => decode::<global::GetProvingKeyRequest>,
        ("KeyRegistryService", "GetSignedKey") => decode::<global::GetSignedKeyRequest>,
        ("KeyRegistryService", "GetSignedKeysByParent") => {
            decode::<global::GetSignedKeysByParentRequest>
        }
        ("KeyRegistryService", "RangeProvingKeys") => decode::<global::RangeProvingKeysRequest>,
        ("KeyRegistryService", "RangeIdentityKeys") => decode::<global::RangeIdentityKeysRequest>,
        ("KeyRegistryService", "RangeSignedKeys") => decode::<global::RangeSignedKeysRequest>,
        ("DispatchService", "PutInboxMessage") => decode::<channel::InboxMessagePut>,
        ("DispatchService", "GetInboxMessages") => decode::<channel::InboxMessageRequest>,
        ("DispatchService", "PutHub") => decode::<channel::HubPut>,
        ("DispatchService", "GetHub") => decode::<channel::HubRequest>,
        ("DispatchService", "Sync") => decode::<channel::DispatchSyncRequest>,
        ("ConnectivityService", "TestConnectivity") => decode::<node::ConnectivityTestRequest>,
        ("PubSubProxy", "Publish") => decode::<proxy::PublishRequest>,
        ("PubSubProxy", "GetRandomPeer") => decode::<proxy::GetRandomPeerRequest>,
        ("PubSubProxy", "GetMultiaddrOfPeer" | "GetMultiaddrOfPeerStream") => {
            decode::<proxy::GetMultiaddrOfPeerRequest>
        }
        ("PubSubProxy", "GetPeerScore") => decode::<proxy::GetPeerScoreRequest>,
        ("PubSubProxy", "IsPeerConnected") => decode::<proxy::IsPeerConnectedRequest>,
        (
            "PubSubProxy",
            "GetPeerID"
            | "GetPeerstoreCount"
            | "GetNetworkPeersCount"
            | "GetOwnMultiaddrs"
            | "GetNetworkInfo"
            | "GetNetwork"
            | "Reachability"
            | "GetPublicKey",
        ) => decode::<()>,
        _ => return None,
    })
}

fn varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn key(out: &mut Vec<u8>, field: u64, wire_type: u64) {
    varint(out, field << 3 | wire_type);
}

/// Field `field` as one length-delimited value of `inner`.
fn wrapped(field: u64, inner: &[u8]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(inner.len() + 8);
    key(&mut wire, field, 2);
    varint(&mut wire, inner.len() as u64);
    wire.extend_from_slice(inner);
    wire
}

/// The least entry of field `field` of wire type `wire_type`: a key and
/// an empty or zero value.
fn unit(field: u64, wire_type: u64) -> Vec<u8> {
    let mut unit = Vec::new();
    key(&mut unit, field, wire_type);
    unit.push(0);
    unit
}

/// The shapes of a message on one field: entries of one field, a packed
/// run, one payload, then one value of entries on its fields 1 to 4.
const SHAPES: usize = 8;

/// Shape `kind` of a message on field `field`, of `entries` entries.
fn shape(field: u64, kind: usize, entries: usize) -> (String, Vec<u8>) {
    match kind {
        0 => (
            format!("{field}:empty entries"),
            unit(field, 2).repeat(entries),
        ),
        1 => (
            format!("{field}:zero varints"),
            unit(field, 0).repeat(entries),
        ),
        2 => (
            format!("{field}:packed run"),
            wrapped(field, &vec![0; entries]),
        ),
        3 => (
            format!("{field}:one payload"),
            wrapped(field, &vec![0x41; entries]),
        ),
        _ => {
            let inner = (kind - 3) as u64;
            (
                format!("{field}.{inner}:nested empty entries"),
                wrapped(field, &unit(inner, 2).repeat(entries)),
            )
        }
    }
}

/// What a message of `wire.len()` bytes costs before and in decode, per
/// wire byte: tonic's buffer of the message, and decode's peak.
struct Worst {
    ratio: f64,
    shape: String,
    bytes: usize,
    peak: usize,
}

fn worst(decode: fn(&[u8]), limit: usize) -> Worst {
    let mut worst = Worst {
        ratio: 0.0,
        shape: String::new(),
        bytes: 0,
        peak: 0,
    };
    // One entry over a power of two: a doubling `Vec` has just grown, and
    // its old and new blocks were held at once.
    let mut entries = 9;
    while entries <= limit {
        for (field, kind) in (1..=16u64).flat_map(|field| (0..SHAPES).map(move |k| (field, k))) {
            let (name, wire) = shape(field, kind, entries);
            if wire.len() > limit {
                continue;
            }
            let peak = wire.len() + decode_peak(decode, &wire);
            let ratio = peak.saturating_sub(4096) as f64 / wire.len() as f64;
            if ratio > worst.ratio {
                worst = Worst {
                    ratio,
                    shape: name,
                    bytes: wire.len(),
                    peak,
                };
            }
        }
        entries = (entries - 1) * 2 + 1;
    }
    worst
}

/// Every method a stranger may call is charged at least what decoding its
/// costliest request of each size up to its limit takes.
#[test]
fn every_methods_weight_covers_what_its_requests_take_in_decode() {
    let mut under = Vec::new();
    let mut methods = 0;
    for (path, limit, weight) in stranger_limits() {
        let decode = decoder(&path).unwrap_or_else(|| panic!("WEIGHT: no request type for {path}"));
        methods += 1;
        let worst = worst(decode, limit);
        println!(
            "MEASURE {path} weight {weight}: worst {:.2} per byte, {} bytes of {} took {}",
            worst.ratio, worst.bytes, worst.shape, worst.peak
        );
        if worst.peak > weight * worst.bytes + 4096 {
            under.push(format!(
                "{path}: weight {weight}, {} bytes of {} took {}",
                worst.bytes, worst.shape, worst.peak
            ));
        }
    }
    assert!(methods >= 60, "WEIGHT: {methods} methods read");
    assert!(under.is_empty(), "WEIGHT: under-weighted: {under:#?}");
}

/// A method the table misses is charged the unlisted weight up to the
/// small limit: no request type there takes more.
#[test]
fn the_unlisted_weight_covers_every_request_type() {
    const SMALL: usize = 64 << 10;
    let mut under = Vec::new();
    for (path, _, _) in stranger_limits() {
        let decode = decoder(&path).unwrap_or_else(|| panic!("WEIGHT: no request type for {path}"));
        let worst = worst(decode, SMALL);
        if worst.peak > UNLISTED_WEIGHT * worst.bytes + 4096 {
            under.push(format!(
                "{path}: {} bytes of {} took {}",
                worst.bytes, worst.shape, worst.peak
            ));
        }
    }
    assert!(
        under.is_empty(),
        "UNLISTED: over the unlisted weight: {under:#?}"
    );
}
