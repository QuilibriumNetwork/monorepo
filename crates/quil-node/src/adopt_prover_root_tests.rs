//! `--adopt-prover-root` against an archive served over its real transport.
use std::path::Path;
use std::sync::Arc;

use super::{adopt, AdoptArgs};

/// Serve `service` on this host as an archive does; its address.
async fn listening(service: quil_rpc::GlobalRpcServer) -> String {
    let node = quil_p2p::generate_falcon_signing_key();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let (accepted, streams) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            if let Ok(stream) = quil_rpc::pqnoise_channel::pq_server_handshake(tcp, &node).await {
                let _ = accepted.send(stream);
            }
        }
    });
    let incoming = futures::stream::unfold(streams, |mut streams| async move {
        let stream = streams.recv().await?;
        Some((Ok::<_, std::io::Error>(stream), streams))
    });
    tokio::spawn(
        quil_rpc::pqnoise_channel::peer_server()
            .add_service(service.into_service())
            .serve_with_incoming(incoming),
    );
    address
}

/// Run the command in `db` to adopt `root` from an archive that serves
/// `service`, writing with `commit`.
pub(crate) async fn adopts(
    db: &Arc<quil_store::RocksDb>,
    service: quil_rpc::GlobalRpcServer,
    root: [u8; 32],
    commit: bool,
) -> anyhow::Result<()> {
    let from = listening(service).await;
    let args = AdoptArgs {
        store: Path::new("opened by the test"),
        from: &from,
        root: &hex::encode(root),
        commit,
        any_frame: false,
    };
    adopt(args, db, &quil_p2p::generate_falcon_signing_key(), 1).await
}
