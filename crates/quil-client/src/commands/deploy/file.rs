//! `qclient deploy file <file> -d <domain>`.
//!
//! Port of `client/cmd/deploy/deploy.go` `DeployFileCmd`. Files < 4 MB deploy
//! as a single vertex (`deploy_file_single`); files ≥ 4 MB are split into 4 MB
//! chunks — each deployed as its own vertex keyed by `sha3_256(chunk)` — plus a
//! `FILEINDX` index vertex that lists the chunk addresses in order
//! (`deploy_file_chunked`, mirror of Go `deployFileChunked`).
//!
//! Each vertex's bytes are sealed to the CLI's sntrup761 read key, or with
//! `--public` to the published public file key (`crate::public_file_key`) so
//! anyone can read them, and Falcon-signed with the write key (via
//! `build_vertex_add`). Both seal the same vertex form at the same fee.
//!
//! Every vertex is paid for on its own, so a run that stops leaves the earlier
//! ones stored. A vertex's address is the hash of what it holds, so the next
//! run finds them: it reads each address first and pays only when what it
//! reads does not open, with the key it seals to, to the same bytes.

use sha3::{Digest, Sha3_256};
use tonic::transport::Channel;

use quil_keys::FileKeyManager;
use quil_types::proto::global::{message_request::Request, MessageRequest};
use quil_types::proto::node::node_service_client::NodeServiceClient;

use super::file_index::build_file_index;
use super::DeployCtx;
use crate::outcome::Pace;
use crate::public_file_key;
use crate::vertex_write::{build_vertex_add, own_read_key};

/// Chunk threshold (`chunkThreshold = 4*1024*1024`).
const CHUNK_THRESHOLD: usize = 4 * 1024 * 1024;

pub async fn run(dc: &DeployCtx, domain_arg: &str, file: &str, public: bool) -> anyhow::Result<()> {
    let domain = dc.resolve_address(domain_arg, 32)?;
    let raw_data = std::fs::read(file).map_err(|e| anyhow::anyhow!("read file {file:?}: {e}"))?;
    let mut upload = Upload {
        payer: dc,
        key_manager: &dc.key_manager,
        domain,
        read_pk: read_key(dc, public)?,
        read_sk: read_secret(dc, public)?,
        client: dc.connect().await?,
        chunk_size: CHUNK_THRESHOLD,
        pace: crate::outcome::OUTCOME_PACE,
    };
    println!("{}", upload.file(&raw_data).await?);
    if public {
        println!("{PUBLIC_LINE}");
    }
    Ok(())
}

/// The line `--public` adds after the address.
const PUBLIC_LINE: &str = "Readable by: anyone (sealed to the public file key)";

/// The key every vertex of the file is sealed to: the public file key with
/// `--public`, else the CLI's own read key.
fn read_key(dc: &DeployCtx, public: bool) -> anyhow::Result<Vec<u8>> {
    if public {
        public_file_key::public_key()
    } else {
        own_read_key(&dc.key_manager)
    }
}

/// The secret of [`read_key`]: it opens what an earlier run sealed.
fn read_secret(dc: &DeployCtx, public: bool) -> anyhow::Result<Vec<u8>> {
    if public {
        return public_file_key::secret_key();
    }
    dc.key_manager
        .get_secret_key_bytes_by_id("q-onion-key")
        .map_err(|e| anyhow::anyhow!("read key: {e}"))
}

/// Pays for and submits one vertex write.
trait Payer {
    async fn pay(
        &self,
        client: &mut NodeServiceClient<Channel>,
        domain: &[u8],
        request: MessageRequest,
    ) -> anyhow::Result<()>;
}

impl Payer for DeployCtx {
    async fn pay(
        &self,
        client: &mut NodeServiceClient<Channel>,
        domain: &[u8],
        request: MessageRequest,
    ) -> anyhow::Result<()> {
        self.send_paid(client, domain, request).await
    }
}

/// One run of the command: where a file goes, the key pair it is sealed to
/// and what pays for it.
struct Upload<'a, P> {
    payer: &'a P,
    key_manager: &'a FileKeyManager,
    domain: Vec<u8>,
    read_pk: Vec<u8>,
    read_sk: Vec<u8>,
    client: NodeServiceClient<Channel>,
    chunk_size: usize,
    pace: Pace,
}

/// A vertex the network holds, as read back.
struct Stored {
    data_address: [u8; 32],
    /// Whether this run paid for it.
    paid: bool,
}

/// Why the vertex an address holds is not `data` sealed to `read_sk`'s key;
/// `None` when it is, so writing it again would buy nothing.
fn differs(held: &[u8], read_sk: &[u8], data: &[u8]) -> Option<&'static str> {
    match quil_execution::hypergraph_intrinsic::vertex_tree_to_plaintext(held, read_sk) {
        Ok(opened) if opened == data => None,
        Ok(_) => Some("holds other data"),
        Err(_) => Some("does not open with the key this file is sealed to"),
    }
}

fn megabytes(bytes: usize) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

impl<P: Payer> Upload<'_, P> {
    /// Store `raw_data` and return the lines to print.
    async fn file(&mut self, raw_data: &[u8]) -> anyhow::Result<String> {
        if raw_data.len() >= self.chunk_size {
            return self.chunked(raw_data).await;
        }
        let stored = self.vertex("the file", raw_data).await?;
        let outcome = if stored.paid {
            "File deployed successfully"
        } else {
            "File already stored and read back: nothing sent or paid"
        };
        Ok(format!(
            "{outcome}\nAddress: {}",
            hex::encode(stored.data_address)
        ))
    }

    /// Store `data`, named `what` to the operator, at `sha3_256(data)`, unless
    /// a read shows it there already.
    async fn vertex(&mut self, what: &str, data: &[u8]) -> anyhow::Result<Stored> {
        let data_address: [u8; 32] = Sha3_256::digest(data).into();
        let address = [self.domain.as_slice(), &data_address].concat();
        let before = crate::outcome::vertex_before_write(&mut self.client, &address).await?;
        if let Some(held) = &before {
            let Some(reason) = differs(held, &self.read_sk, data) else {
                return Ok(Stored {
                    data_address,
                    paid: false,
                });
            };
            println!(
                "Writing {what} again: the vertex at {} {reason}",
                hex::encode(&address)
            );
        }
        let op = build_vertex_add(
            self.key_manager,
            &self.domain,
            &data_address,
            data,
            &self.read_pk,
        )?;
        let request = MessageRequest {
            request: Some(Request::VertexAdd(op)),
            timestamp: 0,
        };
        let reader = self.client.clone();
        let effect = crate::outcome::Effect {
            what: format!("write of {what} at {}", hex::encode(&address)),
            address: &address,
            before: before.as_deref(),
            later: "If it lands later, the same command reads it back and does not pay for it \
                    again.",
        };
        let read_sk = &self.read_sk;
        crate::outcome::confirm_effect(
            &reader,
            effect,
            |held| differs(held, read_sk, data).is_none(),
            self.payer.pay(&mut self.client, &self.domain, request),
            self.pace,
        )
        .await?;
        Ok(Stored {
            data_address,
            paid: true,
        })
    }

    /// Split a large file into chunks (each its own vertex) and store a
    /// `FILEINDX` index vertex listing the chunk addresses. Mirror of Go
    /// `deployFileChunked`.
    async fn chunked(&mut self, raw_data: &[u8]) -> anyhow::Result<String> {
        let count = raw_data.len().div_ceil(self.chunk_size);
        let mut addresses: Vec<[u8; 32]> = Vec::with_capacity(count);
        let (mut stored_bytes, mut found, mut found_bytes) = (0, 0, 0);
        for (i, chunk) in raw_data.chunks(self.chunk_size).enumerate() {
            let name = format!("chunk {}/{count}", i + 1);
            println!("Uploading {name} ({:.1} MB)...", megabytes(chunk.len()));
            let stored = self
                .vertex(&name, chunk)
                .await
                .map_err(|e| stopped(&name, &e, i, count, stored_bytes))?;
            let address = hex::encode(stored.data_address);
            if stored.paid {
                println!("Stored {name} at {address}");
            } else {
                println!("Already stored, not paid again: {name} at {address}");
                found += 1;
                found_bytes += chunk.len();
            }
            stored_bytes += chunk.len();
            addresses.push(stored.data_address);
        }

        // Index vertex ties the chunks together; deployed like any other vertex,
        // sealed to the same key as the chunks (`deploy get` reads it back with the
        // key that opens it, so there is no separate "nil key" public-index path).
        let index = build_file_index(raw_data.len() as u64, self.chunk_size as u32, &addresses);
        println!("Uploading file index...");
        let index = self
            .vertex("the file index", &index)
            .await
            .map_err(|e| stopped("the file index", &e, count, count, stored_bytes))?;

        let outcome = if found == 0 {
            format!("File deployed successfully ({count} chunks)")
        } else {
            format!(
                "File deployed successfully ({count} chunks): {found} already stored and read \
                 back, {:.1} MB not paid again",
                megabytes(found_bytes)
            )
        };
        let full_address = [self.domain.as_slice(), &index.data_address].concat();
        Ok(format!(
            "{outcome}\nFull address: {}",
            hex::encode(full_address)
        ))
    }
}

/// The error of a run that stopped at `name` with the first `stored` of
/// `count` chunks, `bytes` long, on the network.
fn stopped(
    name: &str,
    error: &anyhow::Error,
    stored: usize,
    count: usize,
    bytes: usize,
) -> anyhow::Error {
    anyhow::anyhow!(
        "stopped at {name}: {error:#}\n{stored} of {count} chunks ({:.1} MB) are stored. Run the \
         same command again once the wallet shows no pending operation, as a write still on its \
         way would be paid for twice: it reads each chunk back and pays only for what the network \
         does not hold",
        megabytes(bytes)
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use clap::Parser;
    use quil_execution::hypergraph_intrinsic::conversions::split_vertex_add_proof_chunks;
    use quil_execution::hypergraph_intrinsic::vertex_ops::encrypted_to_vertex_tree;

    use super::super::tests::offline_ctx;
    use super::super::DeployCommand;
    use super::*;
    use crate::outcome::tests::{node_holding, Vertices, LANDING};
    use crate::public_file_key::tests::sealed_tree;

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        command: DeployCommand,
    }

    fn parsed_public(extra: &[&str]) -> bool {
        let domain = hex::encode([7u8; 32]);
        let mut args = vec!["deploy", "file", "-d", domain.as_str()];
        args.extend_from_slice(extra);
        args.push("image.png");
        match Cli::try_parse_from(args).unwrap().command {
            DeployCommand::File { public, .. } => public,
            other => panic!("parsed as {other:?}"),
        }
    }

    /// `--public` seals to the public file key, at the same vertex form and
    /// fee; without it the file stays sealed to the uploader's key.
    #[test]
    fn deploy_file_public_seals_to_the_public_file_key() {
        assert!(parsed_public(&["--public"]));
        assert!(!parsed_public(&[]));
        let dc = offline_ctx("file-public");
        let sealed_to = read_key(&dc, true).ok();
        assert_eq!(
            sealed_to,
            Some(public_file_key::public_key().unwrap()),
            "deploy file --public did not seal to the public file key"
        );
        assert_ne!(
            read_key(&dc, false).ok(),
            sealed_to,
            "deploy file without --public sealed to the public file key"
        );
        assert_eq!(
            PUBLIC_LINE,
            "Readable by: anyone (sealed to the public file key)"
        );
    }

    const DOMAIN: [u8; 32] = [7; 32];
    /// The chunk size of the tests: five chunks a file.
    const CHUNK: usize = 1024;

    /// Pays by storing the write in the node's `vertices`, as the provers do;
    /// the write numbered `lost` is paid for and never lands.
    struct Provers {
        vertices: Vertices,
        paid: Mutex<Vec<Vec<u8>>>,
        lost: Option<usize>,
    }

    impl Payer for Provers {
        async fn pay(
            &self,
            _: &mut NodeServiceClient<Channel>,
            domain: &[u8],
            request: MessageRequest,
        ) -> anyhow::Result<()> {
            let Some(Request::VertexAdd(add)) = request.request else {
                panic!("paid for {request:?}");
            };
            let mut paid = self.paid.lock().unwrap();
            paid.push(add.data_address.clone());
            if self.lost == Some(paid.len()) {
                return Ok(());
            }
            let sealed = split_vertex_add_proof_chunks(&add.data).unwrap();
            let tree = encrypted_to_vertex_tree(&sealed).unwrap();
            let raw = quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap();
            let address = [domain, &add.data_address].concat();
            self.vertices.lock().unwrap().insert(address, raw);
            Ok(())
        }
    }

    /// Run the command for `data` against a node holding `vertices`: the
    /// addresses paid for, and what the operator reads at the end.
    async fn deploy(
        dc: &DeployCtx,
        vertices: &Vertices,
        data: &[u8],
        public: bool,
        lost: Option<usize>,
    ) -> (Vec<Vec<u8>>, Result<String, String>) {
        let provers = Provers {
            vertices: vertices.clone(),
            paid: Mutex::default(),
            lost,
        };
        let mut upload = Upload {
            payer: &provers,
            key_manager: &dc.key_manager,
            domain: DOMAIN.to_vec(),
            read_pk: read_key(dc, public).unwrap(),
            read_sk: read_secret(dc, public).unwrap(),
            client: node_holding(vertices).await,
            chunk_size: CHUNK,
            // The writes before the lost one must be seen within its wait.
            pace: Pace {
                wait: lost.map_or(LANDING.wait, |_| Duration::from_secs(5)),
                ..LANDING
            },
        };
        let outcome = upload.file(data).await.map_err(|e| format!("{e:#}"));
        (provers.paid.into_inner().unwrap(), outcome)
    }

    fn keyed_ctx(name: &str) -> DeployCtx {
        let dc = offline_ctx(name);
        dc.key_manager.ensure_standard_keys().unwrap();
        dc
    }

    /// Five chunks, no two alike.
    fn five_chunks() -> Vec<u8> {
        (0..5 * CHUNK).map(|i| (i / CHUNK * 31 + i) as u8).collect()
    }

    fn address(data: &[u8]) -> Vec<u8> {
        Sha3_256::digest(data).to_vec()
    }

    #[tokio::test]
    async fn a_run_after_a_stop_pays_only_for_what_is_not_stored() {
        let dc = keyed_ctx("file-resume");
        let vertices = Vertices::default();
        let data = five_chunks();
        let chunks: Vec<Vec<u8>> = data.chunks(CHUNK).map(address).collect();

        let (paid, outcome) = deploy(&dc, &vertices, &data, false, Some(3)).await;
        assert_eq!(paid, chunks[..3], "first run paid for other chunks");
        let error = outcome.unwrap_err();
        for part in [
            "stopped at chunk 3/5",
            "2 of 5 chunks",
            "Run the same command again",
            "pays only for what the network does not hold",
        ] {
            assert!(error.contains(part), "stop_text: {part:?} missing: {error}");
        }

        let (paid, outcome) = deploy(&dc, &vertices, &data, false, None).await;
        assert!(
            paid.len() == 4 && paid[..3] == chunks[2..],
            "stored_chunk_paid_again: {} payments, wanted three chunks and the index",
            paid.len()
        );
        let text = outcome.unwrap();
        assert!(
            text.contains("(5 chunks): 2 already stored and read back"),
            "skips_not_counted: {text}"
        );

        // A third run finds the index too.
        let (paid, outcome) = deploy(&dc, &vertices, &data, false, None).await;
        assert!(
            paid.is_empty() && outcome.is_ok(),
            "stored_file_paid_again: {} payments, {outcome:?}",
            paid.len()
        );
    }

    /// Only a vertex that opens with this run's key to the same bytes spares
    /// a payment.
    #[tokio::test]
    async fn a_chunk_not_read_back_the_same_is_paid_for() {
        let dc = keyed_ctx("file-altered");
        let own = read_key(&dc, false).unwrap();
        let other = public_file_key::public_key().unwrap();
        let data = five_chunks();
        let second = &data[CHUNK..2 * CHUNK];
        let mut altered = second.to_vec();
        altered[0] ^= 1;
        for (case, held) in [
            ("absent", None),
            ("altered", Some(sealed_tree(&own, &[&altered]))),
            (
                "cut short",
                Some(sealed_tree(&own, &[&second[..CHUNK / 2]])),
            ),
            (
                "sealed to another key",
                Some(sealed_tree(&other, &[second])),
            ),
            ("not a tree", Some(vec![0xff; 40])),
        ] {
            let vertices = Vertices::default();
            deploy(&dc, &vertices, &data, false, None).await.1.unwrap();
            let at = [DOMAIN.as_slice(), &address(second)].concat();
            match held {
                Some(held) => vertices.lock().unwrap().insert(at, held),
                None => vertices.lock().unwrap().remove(&at),
            };
            let (paid, outcome) = deploy(&dc, &vertices, &data, false, None).await;
            assert!(
                paid == [address(second)] && outcome.is_ok(),
                "unread_chunk_skipped: {case}: {} payments, {outcome:?}",
                paid.len()
            );
        }
    }

    /// The same file with `--public` is sealed to another key, so nothing of
    /// a private run stands in for it; its own chunks do.
    #[tokio::test]
    async fn a_public_run_pays_for_what_a_private_run_stored() {
        let dc = keyed_ctx("file-public-after-private");
        let vertices = Vertices::default();
        let data = five_chunks();
        deploy(&dc, &vertices, &data, false, None).await.1.unwrap();
        let (paid, _) = deploy(&dc, &vertices, &data, true, None).await;
        assert_eq!(paid.len(), 6, "private_chunk_taken_for_public");
        let (paid, _) = deploy(&dc, &vertices, &data, true, None).await;
        assert_eq!(paid.len(), 0, "public_chunk_paid_again");
    }

    #[tokio::test]
    async fn a_small_file_already_stored_is_not_paid_for_again() {
        let dc = keyed_ctx("file-small");
        let vertices = Vertices::default();
        let (paid, outcome) = deploy(&dc, &vertices, b"small", false, None).await;
        assert!(paid.len() == 1 && outcome.is_ok(), "{outcome:?}");
        let (paid, outcome) = deploy(&dc, &vertices, b"small", false, None).await;
        assert!(
            paid.is_empty()
                && outcome
                    .as_ref()
                    .is_ok_and(|text| text.contains("nothing sent or paid")),
            "stored_file_paid_again: {} payments, {outcome:?}",
            paid.len()
        );
    }
}
