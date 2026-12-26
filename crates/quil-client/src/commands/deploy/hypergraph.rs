//! `qclient deploy hypergraph [key=value...] <schema.rdf>`.
//!
//! Port of `client/cmd/deploy/deploy.go` `DeployHypergraphCmd`. Builds a
//! `HypergraphConfiguration` from the CLI's PQ keys and submits it. The
//! Rust node's `HypergraphDeploy::from_proto` rejects an empty RDF schema,
//! so a `.rdf` file argument is required (unlike Go, where it was optional).

use quil_types::proto::global::{message_request::Request, MessageRequest};
use quil_types::proto::hypergraph::{HypergraphConfiguration, HypergraphDeploy};

use super::{DeployCtx, DeployKeys};

/// The deploy of `keys`, naming the owner only if `names_owner`, and the
/// domain it creates.
pub(crate) fn build_hypergraph_deploy(
    keys: DeployKeys,
    rdf_schema: Vec<u8>,
    names_owner: bool,
) -> anyhow::Result<(HypergraphDeploy, [u8; 32])> {
    let config = HypergraphConfiguration {
        read_public_key: keys.read,
        write_public_key: keys.write,
        owner_public_key: if names_owner { keys.owner } else { Vec::new() },
    };
    let canonical =
        quil_execution::hypergraph_intrinsic::HypergraphConfiguration::from_proto(Some(&config))
            .ok_or_else(|| anyhow::anyhow!("hypergraph configuration missing"))?;
    let (_, domain) =
        quil_execution::hypergraph_intrinsic::hypergraph_deployment(&canonical, names_owner)
            .map_err(|e| anyhow::anyhow!("deploy domain: {e}"))?;
    let deploy = HypergraphDeploy {
        config: Some(config),
        rdf_schema,
    };
    Ok((deploy, domain))
}

pub async fn run(dc: &DeployCtx, args: &[String]) -> anyhow::Result<()> {
    let rdf_file = args
        .iter()
        .find(|a| a.ends_with(".rdf"))
        .ok_or_else(|| anyhow::anyhow!("a <schema>.rdf file argument is required"))?;
    let rdf_schema =
        std::fs::read(rdf_file).map_err(|e| anyhow::anyhow!("read RDF file {rdf_file:?}: {e}"))?;
    if rdf_schema.is_empty() {
        anyhow::bail!("RDF schema file {rdf_file:?} is empty");
    }
    // The deploy is paid before the network validates it, and a rejected
    // deploy leaves its settlement unconsumed: apply the node's schema check
    // first.
    quil_execution::hypergraph_intrinsic::dispatch::validate_rdf_schema_bytes(&rdf_schema)
        .map_err(|e| anyhow::anyhow!("RDF schema {rdf_file:?} would be rejected: {e}"))?;

    let keys = dc.deploy_keys()?;
    let mut client = dc.connect().await?;
    let names_owner = dc.deploy_names_owner(&mut client).await?;
    let (deploy, domain) = build_hypergraph_deploy(keys, rdf_schema, names_owner)?;
    let request = MessageRequest {
        request: Some(Request::HypergraphDeploy(deploy)),
        timestamp: 0,
    };
    dc.deploy_and_confirm(&mut client, request, "hypergraph", &domain)
        .await?;

    println!("Hypergraph schema deployed successfully");
    println!("Domain: {}", hex::encode(domain));
    // The deploy is confirmed: a failed read here must not fail it.
    let vertex = super::metadata_vertex(&mut client, &domain).await;
    if let Some(note) = super::owner_key_note("hypergraph", &vertex.unwrap_or_default()) {
        println!("{note}");
    }
    Ok(())
}
