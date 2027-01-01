//! Wallet and peer RPCs must share coverage, pagination and worker-store reads.
use std::sync::Arc;

use num_bigint::BigInt;
use quil_rpc::node_service::NodeRpcServer;
use quil_rpc::stub_services::{AppShardFrameProvider, AppShardRpcServer};
use quil_store::{RocksDb, RocksHypergraphStore};
use quil_types::proto::global::app_shard_service_server::AppShardService;
use quil_types::proto::node::node_service_server::NodeService;
use quil_types::proto::{global, node};
use quil_types::store::{
    CoinData, CoinPageData, CoinWitnessProvider, EscrowPageData, HypergraphStore, ShardKey,
};
use tonic::{Code, Request, Status};

const DOMAIN: [u8; 32] = [7; 32];

struct NoFrames;

#[tonic::async_trait]
impl AppShardFrameProvider for NoFrames {
    async fn get_app_shard_frame(
        &self,
        _: Vec<u8>,
        _: u64,
    ) -> Result<Option<global::AppShardFrame>, Status> {
        panic!("wallet reads must not request frames")
    }
}

struct Escrows;

impl CoinWitnessProvider for Escrows {
    fn escrow_page(
        &self,
        domain: &[u8; 32],
        id: Option<&[u8; 32]>,
        after: Option<&[u8; 32]>,
    ) -> quil_types::error::Result<Option<EscrowPageData>> {
        assert_eq!(domain, &DOMAIN);
        assert!(id.is_none() || id == Some(&[8; 32]));
        Ok(Some(EscrowPageData {
            network: [11; 32],
            snapshot_id: [8; 32],
            escrows: if after.is_none() {
                vec![([9; 32], vec![42; 64])]
            } else {
                vec![]
            },
            cursor: Some([9; 32]),
            has_more: after.is_none(),
        }))
    }
}

/// The sizes the wallet-facing scan checks a coin page against.
const ROOT_RECORD_BYTES: usize = 8 + 32 + 1 + 8 + 4 * 1216;
const IDENTITY_BYTES: usize = 3648;

fn coin_address(i: u8) -> [u8; 32] {
    let mut address = [0; 32];
    address[31] = i;
    address
}

/// Coins at addresses 1..=100, eight a page, as a node's store answers.
struct Coins;

impl CoinWitnessProvider for Coins {
    fn coin_page(
        &self,
        domain: &[u8; 32],
        id: Option<&[u8; 32]>,
        after: Option<&[u8; 32]>,
    ) -> quil_types::error::Result<Option<CoinPageData>> {
        assert_eq!(domain, &DOMAIN);
        assert!(id.is_none() || id == Some(&[8; 32]));
        let next = after.map_or(1, |address| address[31] + 1);
        let listed: Vec<u8> = (next..=100).take(8).collect();
        let mut root_record = vec![0; ROOT_RECORD_BYTES];
        root_record[..8].copy_from_slice(b"QCT3RT\0\x02");
        root_record[40] = 1;
        Ok(Some(CoinPageData {
            change_cursor: vec![1, 7],
            network: [11; 32],
            snapshot_id: [8; 32],
            root_record,
            coins: listed
                .iter()
                .map(|&i| CoinData {
                    address: coin_address(i),
                    frame_number: 1,
                    position: 0,
                    owner: vec![0; IDENTITY_BYTES],
                    commitment: vec![0; 10368],
                    memo: vec![0; 1115],
                })
                .collect(),
            cursor: listed.last().map(|&i| coin_address(i)).or(after.copied()),
            has_more: listed.last().is_some_and(|&i| i < 100),
        }))
    }
}

fn peer(covers: bool) -> AppShardRpcServer {
    AppShardRpcServer::with_provider(Arc::new(NoFrames)).with_coin_scan(
        Arc::new(Escrows),
        Arc::new(move |app| covers && app == DOMAIN),
    )
}

#[tokio::test]
async fn partial_peer_refuses_every_wallet_read() {
    let peer = peer(false);
    let request = || {
        Request::new(global::ListShardCoinsRequest {
            domain: DOMAIN.to_vec(),
            ..Default::default()
        })
    };
    assert_eq!(
        peer.list_shard_coins(request()).await.unwrap_err().code(),
        Code::Unavailable
    );
    assert_eq!(
        peer.list_shard_escrows(request()).await.unwrap_err().code(),
        Code::Unavailable
    );
    assert_eq!(
        peer.get_shard_coin_witnesses(Request::new(global::GetShardCoinWitnessesRequest {
            domain: DOMAIN.to_vec(),
            addresses: vec![vec![1; 32]],
        }))
        .await
        .unwrap_err()
        .code(),
        Code::Unavailable
    );
    assert_eq!(
        peer.get_shard_vertex(Request::new(global::GetShardVertexRequest {
            address: [DOMAIN.to_vec(), vec![1; 32]].concat(),
        }))
        .await
        .unwrap_err()
        .code(),
        Code::Unavailable
    );
    let own = NodeRpcServer::new()
        .with_coin_witness_provider(Arc::new(Escrows))
        .with_application_coverage(Arc::new(|_| false));
    assert_eq!(
        own.list_escrows(Request::new(node::ListCoinsRequest {
            domain: DOMAIN.to_vec(),
            ..Default::default()
        }))
        .await
        .unwrap_err()
        .code(),
        Code::Unavailable
    );
}

#[tokio::test]
async fn forwarded_escrow_scan_preserves_pages_and_rejects_changed_snapshot() {
    let peer = Arc::new(peer(true));
    let wallet = NodeRpcServer::new()
        .with_application_coverage(Arc::new(|_| false))
        .with_remote_escrow_page(Arc::new(move |domain, id, after, max_coins| {
            let peer = peer.clone();
            Box::pin(async move {
                let page = peer
                    .list_shard_escrows(Request::new(global::ListShardCoinsRequest {
                        domain: domain.to_vec(),
                        snapshot_id: id.map(Vec::from).unwrap_or_default(),
                        after: after.map(Vec::from).unwrap_or_default(),
                        max_coins,
                        omit_bodies: false,
                    }))
                    .await
                    .ok()?
                    .into_inner();
                Some(EscrowPageData {
                    network: page.network.try_into().ok()?,
                    snapshot_id: page.snapshot_id.try_into().ok()?,
                    escrows: page
                        .escrows
                        .into_iter()
                        .map(|e| Some((e.address.try_into().ok()?, e.raw_data)))
                        .collect::<Option<_>>()?,
                    cursor: Some(page.cursor.try_into().ok()?),
                    has_more: page.has_more,
                })
            })
        }));
    let first = wallet
        .list_escrows(Request::new(node::ListCoinsRequest {
            domain: DOMAIN.to_vec(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(first.network, vec![11; 32]);
    assert_eq!(first.escrows[0].raw_data, vec![42; 64]);
    assert!(first.has_more);
    let last = wallet
        .list_escrows(Request::new(node::ListCoinsRequest {
            domain: DOMAIN.to_vec(),
            snapshot_id: first.snapshot_id,
            after: first.cursor,
            max_coins: 0,
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(!last.has_more);
    assert!(last.escrows.is_empty());

    let changed = NodeRpcServer::new()
        .with_application_coverage(Arc::new(|_| false))
        .with_remote_escrow_page(Arc::new(|_, _, after, _| {
            Box::pin(async move {
                Some(EscrowPageData {
                    network: [11; 32],
                    snapshot_id: [99; 32],
                    escrows: vec![],
                    cursor: after,
                    has_more: false,
                })
            })
        }));
    assert_eq!(
        changed
            .list_escrows(Request::new(node::ListCoinsRequest {
                domain: DOMAIN.to_vec(),
                snapshot_id: vec![8; 32],
                after: vec![9; 32],
                max_coins: 0,
            }))
            .await
            .unwrap_err()
            .code(),
        Code::Internal
    );
}

#[tokio::test]
async fn forwarded_vertex_reads_find_worker_data_and_preserve_tree_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let stores: Vec<Arc<RocksHypergraphStore>> = (0..3)
        .map(|i| {
            let db = RocksDb::open(&tmp.path().join(i.to_string())).unwrap();
            Arc::new(RocksHypergraphStore::new(Arc::new(db).inner()))
        })
        .collect();
    let shard = ShardKey {
        l1: quil_hypergraph::addressing::get_bloom_filter_indices(&DOMAIN, 256, 3),
        l2: DOMAIN,
    };
    let address = [DOMAIN.to_vec(), vec![1; 32]].concat();
    let mut tree = quil_tries::VectorCommitmentTree::new();
    tree.insert(&[0], b"worker marker", &[0; 32], &BigInt::from(256))
        .unwrap();
    tree.commit(&quil_tries::ShaInclusionProver);
    let blob = quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap();
    stores[2]
        .save_vertex_underlying("vertex", "adds", &shard, &address, &blob)
        .unwrap();
    let workers: Vec<Arc<dyn HypergraphStore>> = stores[1..]
        .iter()
        .map(|store| store.clone() as Arc<dyn HypergraphStore>)
        .collect();
    let peer = Arc::new(
        peer(true).with_vertex_stores(stores[0].clone(), Arc::new(move |_| Ok(workers.clone()))),
    );
    let wallet = NodeRpcServer::new()
        .with_application_coverage(Arc::new(|_| false))
        .with_remote_vertex({
            let peer = peer.clone();
            Arc::new(move |domain, data_address| {
                let peer = peer.clone();
                Box::pin(async move {
                    let vertex = peer
                        .get_shard_vertex(Request::new(global::GetShardVertexRequest {
                            address: [domain.to_vec(), data_address].concat(),
                        }))
                        .await
                        .ok()?
                        .into_inner();
                    Some((vertex.found, vertex.blob))
                })
            })
        });
    for full_data in [true, false] {
        let result = wallet
            .get_vertex_data(Request::new(node::GetVertexDataRequest {
                address: address.clone(),
                full_data,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(result.present, Some(true));
        assert_eq!(result.shard_l2, DOMAIN);
        if full_data {
            assert_eq!(result.raw_data, blob);
        } else {
            assert_eq!(result.entries.len(), 1);
            assert_eq!(result.entries[0].value, b"worker marker");
        }
    }
    let missing = wallet
        .get_vertex_data(Request::new(node::GetVertexDataRequest {
            address: [DOMAIN.to_vec(), vec![2; 32]].concat(),
            full_data: true,
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(missing.present, Some(false));

    // Disagreement during handoff cannot become arbitrary marker data or a
    // false absence, even when the first worker is the stale one.
    stores[1]
        .save_vertex_underlying("vertex", "adds", &shard, &address, b"stale")
        .unwrap();
    assert_eq!(
        peer.get_shard_vertex(Request::new(global::GetShardVertexRequest { address }))
            .await
            .unwrap_err()
            .code(),
        Code::Unavailable
    );
}

/// A wallet's page size reaches the peer that serves its forwarded scan, so
/// the peer gathers the larger page beside its store; a wallet that does not
/// ask gets the page of eight it always got, and a larger ask is clamped
/// before it is passed on.
#[tokio::test]
async fn a_forwarded_coin_scan_asks_the_peer_for_the_wallets_page_size() {
    let peer = Arc::new(
        AppShardRpcServer::with_provider(Arc::new(NoFrames))
            .with_coin_scan(Arc::new(Coins), Arc::new(|app| app == DOMAIN)),
    );
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let wallet = NodeRpcServer::new()
        .with_application_coverage(Arc::new(|_| false))
        .with_remote_coin_page({
            let asked = asked.clone();
            Arc::new(move |domain, id, after, max_coins| {
                asked.lock().unwrap().push(max_coins);
                let peer = peer.clone();
                Box::pin(async move {
                    let page = peer
                        .list_shard_coins(Request::new(global::ListShardCoinsRequest {
                            domain: domain.to_vec(),
                            snapshot_id: id.map(Vec::from).unwrap_or_default(),
                            after: after.map(Vec::from).unwrap_or_default(),
                            max_coins,
                            omit_bodies: false,
                        }))
                        .await
                        .map_err(|status| status.message().to_string())?
                        .into_inner();
                    Ok::<_, String>(CoinPageData {
                        change_cursor: Vec::new(),
                        network: page.network.try_into().unwrap(),
                        snapshot_id: page.snapshot_id.try_into().unwrap(),
                        root_record: page.root_record,
                        coins: page
                            .coins
                            .into_iter()
                            .map(|coin| CoinData {
                                address: coin.address.try_into().unwrap(),
                                frame_number: coin.frame_number,
                                position: coin.position,
                                owner: coin.owner,
                                commitment: coin.commitment,
                                memo: coin.memo,
                            })
                            .collect(),
                        cursor: page.cursor.try_into().ok(),
                        has_more: page.has_more,
                    })
                })
            })
        });
    let request = |max_coins, snapshot_id: Vec<u8>, after: Vec<u8>| {
        Request::new(node::ListCoinsRequest {
            domain: DOMAIN.to_vec(),
            snapshot_id,
            after,
            max_coins,
        })
    };
    let first = wallet
        .list_coins(request(64, vec![], vec![]))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(first.coins.len(), 64);
    assert!(first.has_more);
    let rest = wallet
        .list_coins(request(64, first.snapshot_id, first.cursor))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(rest.coins.len(), 36);
    assert!(!rest.has_more);
    assert_eq!(rest.coins[35].address, coin_address(100).to_vec());
    let old = wallet
        .list_coins(request(0, vec![], vec![]))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(old.coins.len(), 8);
    let capped = wallet
        .list_coins(request(1_000, vec![], vec![]))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(capped.coins.len(), 64);
    assert_eq!(*asked.lock().unwrap(), vec![64, 64, 8, 64]);
}

#[tokio::test]
async fn snapshot_bootstrap_cursor_survives_gathering_and_peer_mapping() {
    let node = NodeRpcServer::new().with_coin_witness_provider(Arc::new(Coins));
    let page = node
        .list_coins(Request::new(node::ListCoinsRequest {
            domain: DOMAIN.to_vec(),
            max_coins: 64,
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.coins.len(), 64);
    assert_eq!(page.change_cursor, vec![1, 7]);
    let peer = AppShardRpcServer::with_provider(Arc::new(NoFrames))
        .with_coin_scan(Arc::new(Coins), Arc::new(|_| true));
    let forwarded = peer
        .list_shard_coins(Request::new(global::ListShardCoinsRequest {
            domain: DOMAIN.to_vec(),
            max_coins: 64,
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(forwarded.coins.len(), 64);
    assert_eq!(forwarded.change_cursor, page.change_cursor);
}

/// The page after coin `after` (0: the first), through the handler peers ask.
async fn coin_page_of(after: u8, omit_bodies: bool) -> global::ListShardCoinsResponse {
    let archive = AppShardRpcServer::with_provider(Arc::new(NoFrames))
        .with_coin_scan(Arc::new(Coins), Arc::new(|_| true));
    let (snapshot_id, after) = match after {
        0 => Default::default(),
        after => (vec![8; 32], coin_address(after).to_vec()),
    };
    archive
        .list_shard_coins(Request::new(global::ListShardCoinsRequest {
            domain: DOMAIN.to_vec(),
            snapshot_id,
            after,
            max_coins: 64,
            omit_bodies,
        }))
        .await
        .unwrap()
        .into_inner()
}

/// A list names what the full page holds, in under 64 bytes a coin beside
/// the page's root record.
#[tokio::test]
async fn a_list_page_is_the_full_page_without_bodies() {
    use prost::Message;
    for (after, coins) in [(0, 64), (64, 36)] {
        let list = coin_page_of(after, true).await;
        let mut full = coin_page_of(after, false).await;
        assert_eq!(list.coins.len(), coins);
        for coin in &mut full.coins {
            coin.owner.clear();
            coin.commitment.clear();
            coin.memo.clear();
        }
        full.bodies_omitted = true;
        assert!(list == full, "a list that is not its full page's");
        assert_eq!(list.root_record.len(), ROOT_RECORD_BYTES);
        let bytes = list.encoded_len();
        println!("a list page of {coins} coins: {bytes} bytes");
        assert!(bytes < 9_000, "a list page of {bytes} bytes");
        let entry = list.coins.iter().map(|coin| coin.encoded_len() + 2).max();
        assert!(entry < Some(64), "a listed coin of {entry:?} bytes");
    }
}

/// A request of an older node, which has no such field, gets the answer an
/// archive gave before there were lists.
#[tokio::test]
async fn a_request_without_the_list_field_gets_the_full_page_unchanged() {
    use prost::Message;
    let mut coins = Vec::new();
    let mut last = None;
    while coins.len() < 64 {
        let page = Coins.coin_page(&DOMAIN, None, last.as_ref()).unwrap();
        let page = page.unwrap();
        last = page.cursor;
        coins.extend(page.coins.into_iter().map(|coin| global::ShardCoin {
            address: coin.address.to_vec(),
            frame_number: coin.frame_number,
            position: coin.position,
            owner: coin.owner,
            commitment: coin.commitment,
            memo: coin.memo,
        }));
    }
    let first = Coins.coin_page(&DOMAIN, None, None).unwrap().unwrap();
    let before = global::ListShardCoinsResponse {
        network: first.network.to_vec(),
        snapshot_id: first.snapshot_id.to_vec(),
        root_record: first.root_record,
        coins,
        cursor: last.unwrap().to_vec(),
        has_more: true,
        change_cursor: first.change_cursor,
        ..Default::default()
    };
    let answer = coin_page_of(0, false).await;
    assert!(
        answer.encode_to_vec() == before.encode_to_vec(),
        "other bytes than before"
    );
}
