//! A prover-tree pull pinned to the roots a header commits, from a served
//! archive.
use super::*;

type Crdt = Arc<quil_hypergraph::HypergraphCrdt>;

struct NoFrames;

impl quil_rpc::global_service::FrameLookup for NoFrames {
    fn get_latest_frame(
        &self,
    ) -> std::result::Result<quil_types::proto::global::GlobalFrame, String> {
        Err("no frames".into())
    }
    fn get_frame(
        &self,
        _: u64,
    ) -> std::result::Result<quil_types::proto::global::GlobalFrame, String> {
        Err("no frames".into())
    }
}

/// An empty tree over its own store.
fn tree() -> (tempfile::TempDir, Crdt) {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(quil_store::RocksDb::open(dir.path()).unwrap());
    let crdt = crate::master_node::worker_manager::build_thread_worker_hypergraph(
        &db,
        Arc::new(quil_tries::ShaInclusionProver),
        false,
    );
    (dir, crdt)
}

fn at(byte: u8) -> quil_hypergraph::Location {
    quil_hypergraph::Location {
        app_address: PROVER_SHARD,
        data_address: [byte; 32],
    }
}

/// Commit `vertices` records and one hyperedge, and with `removes` the
/// removal of the first vertex and of another hyperedge.
fn fill(crdt: &Crdt, vertices: u8, removes: bool) {
    for byte in 1..=vertices {
        crdt.add_vertex(&at(byte), &[byte; 48]).unwrap();
    }
    crdt.add_hyperedge(&at(0x81), &[0x81; 48]).unwrap();
    if removes {
        crdt.add_hyperedge(&at(0x82), &[0x82; 48]).unwrap();
        crdt.remove_vertex(&at(1)).unwrap();
        crdt.remove_hyperedge(&at(0x82)).unwrap();
    }
    crdt.commit(9).unwrap();
}

fn roots(crdt: &Crdt) -> [[u8; 32]; 4] {
    [0, 1, 2, 3].map(|phase| {
        crdt.current_forest_phase_root(&PROVER_SHARD, phase)
            .unwrap()
    })
}

/// The auxiliary roots a header commits for `crdt`'s tree. The hyperedge adds
/// are not among them: their entry never pins.
fn aux(crdt: &Crdt) -> Vec<Vec<u8>> {
    let roots = roots(crdt);
    vec![roots[1].to_vec(), vec![0xee; 32], roots[3].to_vec()]
}

/// A client of an archive serving `crdt`.
async fn served(crdt: &Crdt) -> ArchiveClient {
    let server = quil_rpc::GlobalRpcServer::new(Arc::new(NoFrames)).with_forest_server(Arc::new(
        crate::master_node::grpc::CrdtForestServer(crdt.clone()),
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let incoming =
        tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                quil_types::proto::global::global_service_server::GlobalServiceServer::new(server),
            )
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });
    ArchiveClient::connect_plaintext(&addr).await.unwrap()
}

/// Pull `into`'s prover tree from `client`, pinned to `root` and `aux`.
async fn pull(client: &mut ArchiveClient, into: &Crdt, root: &[u8], aux: &[Vec<u8>]) -> bool {
    sync_shard_phases_on(
        client,
        into.clone(),
        &PROVER_SHARD,
        prover_tree_pins(root, aux),
        false,
        false,
        None,
        None,
    )
    .await
    .unwrap()
    .is_ok()
}

#[test]
fn a_header_pins_the_phases_it_commits() {
    let none: &[u8] = &[];
    let root = [1u8; 32];
    let aux = vec![vec![2u8; 32], vec![3u8; 32], vec![4u8; 32]];
    assert_eq!(
        prover_tree_pins(&root, &aux),
        [&root[..], &aux[0][..], none, &aux[2][..]]
    );
    assert_eq!(
        prover_tree_pins(&root, &[]),
        [&root[..], none, none, none],
        "NO_AUX: a header without auxiliary roots pins phase 0 alone"
    );
    assert_eq!(
        prover_tree_pins(&root, &[vec![2; 74], Vec::new(), Vec::new()]),
        [&root[..], none, none, none],
        "a commitment that is no tree root pins nothing"
    );
    assert_eq!(prover_tree_pins(&[], &aux), [none; 4], "an unpinned pull");
}

/// An archive whose phase 1 or phase 3 is not the one the header commits is
/// refused before any phase installs; the committed ones are pulled whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phase_the_header_does_not_commit_is_refused() {
    let (_archive_dir, archive) = tree();
    fill(&archive, 3, true);
    let expected = roots(&archive);
    assert!(
        expected.iter().all(|root| *root != [0; 32]),
        "SETUP: every phase holds data"
    );
    let mut client = served(&archive).await;
    let committed = aux(&archive);
    for index in [0, 2] {
        let (_dir, local) = tree();
        let mut other = committed.clone();
        other[index] = vec![0x5a; 32];
        assert!(
            !pull(&mut client, &local, &expected[0], &other).await,
            "TRUSTS_PEER: phase {} is not what the header commits",
            index + 1
        );
        assert_eq!(
            roots(&local),
            [[0; 32]; 4],
            "HALF_INSTALLED: a refused pull changed the tree"
        );
    }
    let (_dir, local) = tree();
    assert!(pull(&mut client, &local, &expected[0], &committed).await);
    assert_eq!(roots(&local), expected);
}

/// A header without auxiliary roots leaves phases 1 to 3 to the archive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_header_without_auxiliary_roots_pulls_every_phase() {
    let (_archive_dir, archive) = tree();
    fill(&archive, 3, true);
    let expected = roots(&archive);
    let mut client = served(&archive).await;
    let (_dir, local) = tree();
    assert!(pull(&mut client, &local, &expected[0], &[]).await);
    assert_eq!(roots(&local), expected);
}

/// An archive holding neither pinned auxiliary phase serves a node that has
/// them already, and is passed over by one that does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_archive_without_a_pinned_phase_serves_a_node_that_holds_it() {
    let (_archive_dir, archive) = tree();
    fill(&archive, 3, true);
    let committed = aux(&archive);
    let (_dir, local) = tree();
    let root = roots(&archive)[0];
    assert!(pull(&mut served(&archive).await, &local, &root, &committed).await);

    let (_lacking_dir, lacking) = tree();
    fill(&lacking, 4, false);
    let root = roots(&lacking)[0];
    assert_ne!(root, roots(&local)[0], "SETUP: another phase 0");
    let mut client = served(&lacking).await;
    assert!(
        pull(&mut client, &local, &root, &committed).await,
        "STUCK: the node holds the phases this archive lacks"
    );
    assert_eq!(roots(&local)[0], root);
    assert_eq!(aux(&local), committed, "the held phases stay");

    let (_dir, empty) = tree();
    assert!(!pull(&mut client, &empty, &root, &committed).await);
    assert_eq!(roots(&empty), [[0; 32]; 4]);
}

/// A header that commits an empty prover tree pulls nothing into a node whose
/// tree is not empty: that is the node's own tree, and no error of the pull,
/// which would read as an application shard's leaves to remove.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_empty_committed_tree_is_refused_as_the_nodes_own() {
    let (_archive_dir, archive) = tree();
    let (_dir, local) = tree();
    fill(&local, 3, false);
    let held = roots(&local);
    let empty = [0u8; 32];
    let refused = sync_shard_phases_on(
        &mut served(&archive).await,
        local.clone(),
        &PROVER_SHARD,
        prover_tree_pins(&empty, &[]),
        false,
        false,
        None,
        None,
    )
    .await;
    assert!(
        matches!(refused, Ok(Err(Failure::OwnTree))),
        "READ_AS_A_SHARD: {refused:?}"
    );
    assert_eq!(roots(&local), held);
}
