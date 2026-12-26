//! `qclient deploy compute <QCLFile> [RDFFile] [-d <domain>]`.
//!
//! Port of `client/cmd/deploy/deploy.go` `DeployComputeCmd`. Two modes:
//!
//! - **No `--domain`**: deploy a *new* compute intrinsic. Builds a
//!   `ComputeDeploy` from the CLI's deploy keys and an RDF schema, without
//!   which the network refuses it, and sends it on the zero domain — same
//!   shape as `deploy hypergraph`/`token` (the node materializes
//!   read/write/owner from the config; no inner sig).
//! - **`--domain <addr>`**: deploy QCL *code* to an existing compute domain.
//!   The circuit is the **raw QCL file bytes** (the client does not compile QCL
//!   — compilation happens node-side), wrapped in a `CodeDeployment`.
//!
//! If no RDF file is given and the QCL path ends in `.qcl`, an adjacent
//! `<name>.rdf` is used when present (mirrors Go's inference).

use tonic::transport::Channel;

use quil_execution::compute_intrinsic::intrinsic::code_deployment_address;
use quil_types::proto::compute::{CodeDeployment, ComputeConfiguration, ComputeDeploy};
use quil_types::proto::global::{message_request::Request, MessageRequest};
use quil_types::proto::node::node_service_client::NodeServiceClient;

use super::{DeployCtx, DeployKeys};

pub async fn run(
    dc: &DeployCtx,
    domain_arg: &str,
    qcl_file: &str,
    rdf_file: Option<&str>,
) -> anyhow::Result<()> {
    if !domain_arg.is_empty() {
        return deploy_code_to_existing_domain(dc, domain_arg, qcl_file).await;
    }
    deploy_new_compute_intrinsic(dc, qcl_file, rdf_file).await
}

/// The deploy of `keys`, naming the owner only if `names_owner`, and the
/// domain it creates.
pub(crate) fn build_compute_deploy(
    keys: DeployKeys,
    rdf_schema: Vec<u8>,
    names_owner: bool,
) -> anyhow::Result<(ComputeDeploy, [u8; 32])> {
    let config = ComputeConfiguration {
        read_public_key: keys.read,
        write_public_key: keys.write,
        owner_public_key: if names_owner { keys.owner } else { Vec::new() },
    };
    let canonical =
        quil_execution::compute_intrinsic::conversions::compute_config_from_proto(&config);
    let (_, domain) =
        quil_execution::compute_intrinsic::materialize::compute_deployment(&canonical, names_owner)
            .map_err(|e| anyhow::anyhow!("deploy domain: {e}"))?;
    let deploy = ComputeDeploy {
        config: Some(config),
        rdf_schema,
    };
    Ok((deploy, domain))
}

/// Deploy a new compute intrinsic (no domain) — `ComputeDeploy` on zero domain.
async fn deploy_new_compute_intrinsic(
    dc: &DeployCtx,
    qcl_file: &str,
    rdf_file: Option<&str>,
) -> anyhow::Result<()> {
    // Resolve the RDF schema: explicit arg, else an inferred `.qcl`→`.rdf`
    // sibling if it exists.
    let rdf_path = match rdf_file {
        Some(p) => Some(p.to_string()),
        None => {
            if let Some(stem) = qcl_file.strip_suffix(".qcl") {
                let inferred = format!("{stem}.rdf");
                if std::path::Path::new(&inferred).exists() {
                    println!("Inferred RDF file: {inferred}");
                    Some(inferred)
                } else {
                    None
                }
            } else {
                None
            }
        }
    };
    let rdf_path = rdf_path.ok_or_else(|| {
        anyhow::anyhow!(
            "an RDF schema file is required: the network refuses a compute deploy without one"
        )
    })?;
    let rdf_schema =
        std::fs::read(&rdf_path).map_err(|e| anyhow::anyhow!("read RDF file {rdf_path:?}: {e}"))?;
    // The deploy is paid before the network validates it: apply the node's
    // schema check first.
    quil_execution::hypergraph_intrinsic::dispatch::validate_rdf_schema_bytes(&rdf_schema)
        .map_err(|e| anyhow::anyhow!("RDF schema {rdf_path:?} would be rejected: {e}"))?;

    let keys = dc.deploy_keys()?;
    let mut client = dc.connect().await?;
    let names_owner = dc.deploy_names_owner(&mut client).await?;
    let (deploy, domain) = build_compute_deploy(keys, rdf_schema, names_owner)?;
    let request = MessageRequest {
        request: Some(Request::ComputeDeploy(deploy)),
        timestamp: 0,
    };
    dc.deploy_and_confirm(&mut client, request, "compute intrinsic", &domain)
        .await?;

    println!("Compute intrinsic deployed successfully");
    println!("Domain: {}", hex::encode(domain));
    // The deploy is confirmed: a failed read here must not fail it.
    let vertex = super::metadata_vertex(&mut client, &domain).await;
    if let Some(note) = super::owner_key_note("compute", &vertex.unwrap_or_default()) {
        println!("{note}");
    }
    Ok(())
}

/// Deploy QCL code to an existing compute domain — `CodeDeployment` with the
/// raw QCL bytes as the circuit.
async fn deploy_code_to_existing_domain(
    dc: &DeployCtx,
    domain_arg: &str,
    qcl_file: &str,
) -> anyhow::Result<()> {
    let circuit =
        std::fs::read(qcl_file).map_err(|e| anyhow::anyhow!("read QCL file {qcl_file:?}: {e}"))?;
    let domain = dc.resolve_address(domain_arg, 32)?;

    let mut client = dc.connect().await?;
    let mut reader = client.clone();
    let request = MessageRequest {
        request: Some(Request::CodeDeploy(CodeDeployment {
            circuit: circuit.clone(),
            input_types: Vec::new(),
            output_types: Vec::new(),
            domain: domain.clone(),
        })),
        timestamp: 0,
    };
    let send = dc.send_paid(&mut client, &domain, request);
    let pace = crate::outcome::OUTCOME_PACE;
    println!(
        "{}",
        confirm_code(&mut reader, &domain, &circuit, send, pace).await?
    );
    Ok(())
}

/// Submit with `send` the deployment of `circuit` to `domain` and return the
/// line to print once the network holds it, at the address its bytes derive.
async fn confirm_code(
    client: &mut NodeServiceClient<Channel>,
    domain: &[u8],
    circuit: &[u8],
    send: impl std::future::Future<Output = anyhow::Result<()>>,
    pace: crate::outcome::Pace,
) -> anyhow::Result<String> {
    let code = code_deployment_address(domain, circuit)
        .map_err(|e| anyhow::anyhow!("code address: {e}"))?;
    let address = [domain, code.as_slice()].concat();
    let before = crate::outcome::vertex_before_write(client, &address).await?;
    let effect = crate::outcome::Effect {
        what: format!("code deployment at {}", hex::encode(&address)),
        address: &address,
        before: before.as_deref(),
        later: crate::outcome::RUN_AGAIN,
    };
    let holds = |held: &[u8]| super::tree(held).is_some_and(|code| code.get(&[0]) == Some(circuit));
    crate::outcome::confirm_effect(client, effect, holds, send, pace).await
}

#[cfg(test)]
mod tests {
    use quil_execution::compute_intrinsic::materialize::materialize_code_deploy;

    use super::super::tests::{held, network, offline_ctx};
    use super::*;
    use crate::outcome::tests::{node_holding, Vertices, BRIEF, LANDING};

    /// A/B reproducer: a compute deploy without a valid RDF schema was paid
    /// for and then refused by the network. It is refused before the command
    /// reads its keys or connects; a valid one goes on to the keys.
    #[tokio::test]
    async fn a_compute_deploy_without_a_valid_rdf_schema_is_refused_before_payment() {
        let dc = offline_ctx("compute-schema");
        let dir = tempfile::tempdir().unwrap();
        let qcl = dir.path().join("circuit.qcl").display().to_string();
        let rdf = dir.path().join("circuit.rdf");
        let deploy = async || {
            let outcome = run(&dc, "", &qcl, None).await;
            format!("{:#}", outcome.unwrap_err())
        };
        let missing = deploy().await;
        eprintln!("REACH compute-schema missing: {missing}");
        assert!(
            missing.contains("an RDF schema file is required"),
            "UNPAYABLE-SCHEMA-ACCEPTED: {missing}"
        );
        for invalid in ["", "not a schema"] {
            std::fs::write(&rdf, invalid).unwrap();
            let refusal = deploy().await;
            assert!(
                refusal.contains("would be rejected"),
                "UNPAYABLE-SCHEMA-ACCEPTED: {invalid:?}: {refusal}"
            );
        }
        let valid = "@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n\
            @prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n\
            @prefix qcl: <https://types.quilibrium.com/qcl/> .\n\
            :Note a rdfs:Class .\n\
            :Field a rdfs:Property ;\n  rdfs:domain qcl:Uint ;\n  qcl:size 8 ;\n  \
            qcl:order 0 ;\n  rdfs:range :Note .\n";
        std::fs::write(&rdf, valid).unwrap();
        let accepted = deploy().await;
        assert!(accepted.contains("q-onion-key"), "{accepted}");
    }

    #[tokio::test]
    async fn a_code_deployment_is_confirmed_by_the_code_read_back() {
        const DOMAIN: [u8; 32] = [7; 32];
        let circuit = b"func main() {}";
        let vertices = Vertices::default();
        let mut client = node_holding(&vertices).await;

        let refused = confirm_code(&mut client, &DOMAIN, circuit, async { Ok(()) }, BRIEF).await;
        assert!(refused.is_err(), "absent_code_confirmed: {refused:?}");

        let land = async {
            let state = network();
            let deployment = quil_execution::compute_intrinsic::ops::CodeDeployment {
                circuit: circuit.to_vec(),
                input_types: Vec::new(),
                output_types: Vec::new(),
                domain: DOMAIN,
            };
            let code = materialize_code_deploy(&state, &deployment, 1).unwrap();
            let address = [DOMAIN, code].concat();
            let raw = held(&state, &DOMAIN, &code);
            vertices.lock().unwrap().insert(address, raw);
            Ok(())
        };
        let landed = confirm_code(&mut client, &DOMAIN, circuit, land, LANDING).await;
        assert!(
            landed.as_ref().is_ok_and(|t| t.starts_with("Confirmed")),
            "landed_code_unconfirmed: {landed:?}"
        );

        let again = async { panic!("stored_code_paid_again") };
        let again = confirm_code(&mut client, &DOMAIN, circuit, again, BRIEF).await;
        assert!(again.unwrap().starts_with("Nothing sent or paid"));
    }
}
