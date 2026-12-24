//! `qclient deploy token [key=value...]`.
//!
//! Port of `client/cmd/deploy/deploy.go` `DeployTokenCmd`. No inner
//! signature; the node materializes the owner from the config's
//! `owner_public_key` (Falcon-512 here, not the Go BLS key).

use std::collections::HashMap;

use num_bigint::{BigInt, Sign};

use quil_types::proto::global::{message_request::Request, MessageRequest};
use quil_types::proto::token::{
    ProofBasisType, TokenConfiguration, TokenDeploy, TokenMintBehavior, TokenMintStrategy,
};

use super::{check_key_args, DeployCtx};

// Behavior bit flags (token_intrinsic/constants.rs).
const MINTABLE: u32 = 1 << 0;
const BURNABLE: u32 = 1 << 1;
const DIVISIBLE: u32 = 1 << 2;
const ACCEPTABLE: u32 = 1 << 3;
const EXPIRABLE: u32 = 1 << 4;
const TENDERABLE: u32 = 1 << 5;

/// The keys a deploy takes.
const DEPLOY_KEYS: [&str; 12] = [
    "name",
    "symbol",
    "behavior",
    "mintstrategy",
    "authoritykey",
    "canburn",
    "paymentaddress",
    "price",
    "entitlementroot",
    "units",
    "supply",
    "additionalreference",
];

/// The configuration the `key=value` args describe, without its owner key.
pub(super) fn deploy_config(dc: &DeployCtx, args: &[String]) -> anyhow::Result<TokenConfiguration> {
    check_key_args(args, &DEPLOY_KEYS)?;
    let mut config: HashMap<String, String> = HashMap::new();
    for arg in args {
        if let Some((k, v)) = arg.split_once('=') {
            config.insert(k.to_lowercase(), v.to_string());
        }
    }

    let mut cfg = TokenConfiguration::default();
    if let Some(v) = config.get("name") {
        cfg.name = v.clone();
    }
    if let Some(v) = config.get("symbol") {
        cfg.symbol = v.clone();
    }
    if let Some(v) = config.get("behavior") {
        let mut behavior = 0u32;
        for flag in v.split(',') {
            behavior |= match flag.trim().to_lowercase().as_str() {
                "mintable" => MINTABLE,
                "burnable" => BURNABLE,
                "divisible" => DIVISIBLE,
                "acceptable" => ACCEPTABLE,
                "expirable" => EXPIRABLE,
                "tenderable" => TENDERABLE,
                other => anyhow::bail!("unknown behavior flag: {other}"),
            };
        }
        cfg.behavior = behavior;
    }
    if let Some(v) = config.get("mintstrategy") {
        let mut strat = TokenMintStrategy::default();
        match v.to_lowercase().as_str() {
            // Custom tokens never mint by proof of meaningful work: the proof
            // basis is a Merkle root of mint entitlements in this config
            // (`token entitlements` builds it and prints each proof).
            "proof" => {
                strat.mint_behavior = TokenMintBehavior::MintWithProof as i32;
                strat.proof_basis = ProofBasisType::MerkleEntitlementWithSignature as i32;
            }
            "authority" => strat.mint_behavior = TokenMintBehavior::MintWithAuthority as i32,
            "signature" => strat.mint_behavior = TokenMintBehavior::MintWithSignature as i32,
            "payment" => strat.mint_behavior = TokenMintBehavior::MintWithPayment as i32,
            other => anyhow::bail!(
                "unknown mint strategy: {other} (valid: proof, authority, signature, payment)"
            ),
        }
        // The mint authority: a keystore key id, resolved to its public key.
        // Application authority keys are post-quantum only (Falcon-512).
        if let Some(id) = config.get("authoritykey") {
            let signer = dc
                .key_manager
                .get_signer_by_id(id)
                .map_err(|e| anyhow::anyhow!("mint authority key {id}: {e}"))?;
            anyhow::ensure!(
                quil_execution::token_intrinsic::signature::is_post_quantum_authority(
                    signer.key_type() as u32
                ),
                "mint authority keys must be post-quantum (Falcon-512): {id} is not"
            );
            strat.authority = Some(quil_types::proto::token::Authority {
                key_type: signer.key_type() as u32,
                public_key: signer.public_key().to_vec(),
                can_burn: config.get("canburn").is_some_and(|v| v == "true"),
            });
        }
        // A paid mint: the price per unit, paid to this payment address (the
        // payee's `token payment-address`).
        if let Some(v) = config.get("paymentaddress") {
            let address = hex::decode(v.strip_prefix("0x").unwrap_or(v))
                .map_err(|_| anyhow::anyhow!("payment address is not hex: {v}"))?;
            anyhow::ensure!(address.len() == 32, "a payment address is 32 bytes");
            strat.payment_address = address;
        }
        if let Some(v) = config.get("price") {
            let baseline: u128 = v
                .parse()
                .map_err(|_| anyhow::anyhow!("price is not a number: {v}"))?;
            strat.fee_basis = Some(quil_types::proto::token::FeeBasis {
                r#type: quil_types::proto::token::FeeBasisType::PerUnit as i32,
                baseline: BigInt::from(baseline).to_bytes_be().1,
            });
        }
        // The entitlement root of a proof-basis token (`token entitlements`).
        if let Some(v) = config.get("entitlementroot") {
            let root = hex::decode(v.strip_prefix("0x").unwrap_or(v))
                .map_err(|_| anyhow::anyhow!("entitlement root is not hex: {v}"))?;
            anyhow::ensure!(root.len() == 32, "an entitlement root is 32 bytes");
            strat.verkle_root = root;
        }
        cfg.mint_strategy = Some(strat);
    }
    if let Some(v) = config.get("units") {
        cfg.units = parse_bigint_be(v).map_err(|_| anyhow::anyhow!("invalid units value: {v}"))?;
    }
    if let Some(v) = config.get("supply") {
        cfg.supply =
            parse_bigint_be(v).map_err(|_| anyhow::anyhow!("invalid supply value: {v}"))?;
    }
    if let Some(reference) = additional_reference(dc, args)? {
        cfg.additional_reference = vec![reference];
    }
    Ok(cfg)
}

pub async fn run(dc: &DeployCtx, args: &[String]) -> anyhow::Result<()> {
    let mut cfg = deploy_config(dc, args)?;
    let keys = dc.deploy_keys()?;
    cfg.owner_public_key = keys.owner;

    let domain = deploy_domain(&cfg)?;
    let mut client = dc.connect().await?;
    dc.deploy_and_confirm(&mut client, deploy_request(&cfg), "token", &domain)
        .await?;

    println!("Token deployed successfully");
    println!("Domain: {}", hex::encode(domain));
    if !cfg.name.is_empty() {
        println!("  Name: {}", cfg.name);
    }
    if !cfg.symbol.is_empty() {
        println!("  Symbol: {}", cfg.symbol);
    }
    for reference in &cfg.additional_reference {
        println!("  Additional reference: {}", hex::encode(reference));
    }
    for note in unenforced_notes(&cfg) {
        eprintln!("{note}");
    }
    Ok(())
}

/// The domain `cfg` derives, so the deployer can address the token it
/// created (the node derives the same value).
fn deploy_domain(cfg: &TokenConfiguration) -> anyhow::Result<[u8; 32]> {
    quil_execution::token_intrinsic::materialize::token_deploy_domain(
        &quil_execution::token_intrinsic::conversions::token_config_from_proto(cfg)
            .map_err(|e| anyhow::anyhow!("token configuration: {e}"))?,
    )
    .map_err(|e| anyhow::anyhow!("deploy domain: {e}"))
}

/// The request deploying `cfg`.
fn deploy_request(cfg: &TokenConfiguration) -> MessageRequest {
    MessageRequest {
        request: Some(Request::TokenDeploy(TokenDeploy {
            config: Some(cfg.clone()),
            rdf_schema: Vec::new(),
        })),
        timestamp: 0,
    }
}

/// The note for a token the configuration marks burnable, or whose mint
/// authority it lets burn: no node has a burn operation yet.
pub(super) const BURN_NOTE: &str = "Note: \"burnable\" and \"canburn\" are recorded but nothing can burn this token yet: the network has no burn operation, so supply only grows.";

/// The note for a token the configuration marks tenderable: no node checks
/// the flag yet.
pub(super) const TENDER_NOTE: &str =
    "Note: \"tenderable\" is recorded but no node enforces it yet.";

/// A note for each setting in `cfg` that the chain records but no node acts
/// on yet, printed after a deploy or an update so the deployer does not
/// rely on it.
pub(super) fn unenforced_notes(cfg: &TokenConfiguration) -> Vec<&'static str> {
    let can_burn = cfg
        .mint_strategy
        .as_ref()
        .and_then(|strategy| strategy.authority.as_ref())
        .is_some_and(|authority| authority.can_burn);
    let mut notes = Vec::new();
    if cfg.behavior & BURNABLE != 0 || can_burn {
        notes.push(BURN_NOTE);
    }
    if cfg.behavior & TENDERABLE != 0 {
        notes.push(TENDER_NOTE);
    }
    notes
}

/// The `additionalreference=<address>` arg: the 64-byte address (hex or
/// alias) of the data the token points at, such as a file `deploy file`
/// stored. The node stores several references as one concatenated field and
/// reads them back as one value, so a token takes exactly one.
pub(super) fn additional_reference(
    dc: &DeployCtx,
    args: &[String],
) -> anyhow::Result<Option<Vec<u8>>> {
    let values: Vec<&str> = args
        .iter()
        .filter_map(|arg| arg.split_once('='))
        .filter(|(key, _)| key.eq_ignore_ascii_case("additionalreference"))
        .map(|(_, value)| value)
        .collect();
    let value = match values.as_slice() {
        [] => return Ok(None),
        [value] => *value,
        _ => anyhow::bail!(
            "additionalreference is given {} times; a token takes one reference",
            values.len()
        ),
    };
    anyhow::ensure!(
        !value.contains(','),
        "additionalreference takes one 64-byte address, not a list: {value}"
    );
    dc.resolve_address(value, 64)
        .map(Some)
        .map_err(|e| anyhow::anyhow!("additional reference {value}: {e}"))
}

/// Parse a base-10 big integer to big-endian bytes (`big.Int.Bytes()`).
fn parse_bigint_be(s: &str) -> anyhow::Result<Vec<u8>> {
    let n: BigInt = s.parse().map_err(|_| anyhow::anyhow!("not an integer"))?;
    let (_, bytes) = n.to_bytes_be();
    // big.Int.Bytes() drops the sign and returns [] for zero.
    if n == BigInt::from(0) {
        Ok(Vec::new())
    } else if n.sign() == Sign::Minus {
        anyhow::bail!("negative value")
    } else {
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use quil_types::proto::token::Authority;

    use super::*;

    fn with_behavior(behavior: u32) -> TokenConfiguration {
        TokenConfiguration {
            behavior,
            ..Default::default()
        }
    }

    #[test]
    fn deploy_notes_a_burn_setting_no_node_executes() {
        assert_eq!(
            unenforced_notes(&with_behavior(MINTABLE | BURNABLE)),
            vec![BURN_NOTE],
            "deploy: burnable token note"
        );

        let mut can_burn = with_behavior(MINTABLE);
        can_burn.mint_strategy = Some(TokenMintStrategy {
            mint_behavior: TokenMintBehavior::MintWithAuthority as i32,
            authority: Some(Authority {
                key_type: 0,
                public_key: vec![0x22; 897],
                can_burn: true,
            }),
            ..Default::default()
        });
        assert_eq!(
            unenforced_notes(&can_burn),
            vec![BURN_NOTE],
            "deploy: canburn authority note"
        );
    }

    #[test]
    fn deploy_notes_a_tenderable_token() {
        assert_eq!(
            unenforced_notes(&with_behavior(TENDERABLE)),
            vec![TENDER_NOTE],
            "deploy: tenderable token note"
        );
    }

    /// A token deploy as `deploy token` builds it, judged by the payment
    /// check the GLOBAL provers run once the application creation floor is
    /// active. Below the floor it is refused, the network never shows the
    /// token, and the command's wait fails. At the floor it is admitted, the
    /// deploy writes the token at the domain the command prints, and the
    /// wait succeeds.
    #[cfg(feature = "native-proof")]
    #[tokio::test(start_paused = true)]
    async fn a_deploy_refused_below_the_creation_floor_is_not_reported_deployed() {
        use std::sync::Arc;

        use quil_execution::hypergraph_state::{
            vertex_adds_discriminator, HypergraphState, HYPERGRAPH_METADATA_ADDRESS,
        };
        use quil_execution::message_envelope::CanonicalMessageRequest;
        use quil_execution::token_intrinsic::settlement_claim::{
            admit_bundle, bundle_context, set_app_creation_floor_frame_for_thread, PaymentContext,
            SettlementClaim, TYPE_SETTLEMENT_CLAIM,
        };
        use quil_types::crypto::Signer;

        use crate::outcome::{await_outcome, OUTCOME_POLL, OUTCOME_WAIT};

        // The GLOBAL anchor the deploy is judged at, past the floor frame,
        // and a PoMW basis whose floor dwarfs the deploy's growth charge.
        const ANCHOR: u64 = 10;
        const BASIS: u128 = 4_000_000;
        const FLOOR: u128 = BASIS / 4;
        set_app_creation_floor_frame_for_thread(Some(ANCHOR));

        let dc = super::super::tests::offline_ctx("deploy-floor");
        let mut cfg = deploy_config(&dc, &["name=Floor".into(), "symbol=FLR".into()]).unwrap();
        cfg.owner_public_key = quil_crypto::FalconSigner::generate().public_key().to_vec();
        let domain = deploy_domain(&cfg).unwrap();
        let rest = crate::send::paid_rest(&deploy_request(&cfg)).unwrap();
        let base = quil_execution::token_intrinsic::constants::token_base_domain();
        let judge = |settlement: u128| {
            let mut bundle = rest.clone();
            let claim = SettlementClaim {
                network: [1; 32],
                application: base,
                cited_global_frame: ANCHOR,
                global_root: [0; 32],
                receipt: [0x50; 32],
                settlement,
                context: bundle_context(&rest).unwrap(),
                payment_address: [0; 32],
                payment: 0,
                claimant_key_type: 0,
                claimant_public_key: Vec::new(),
                claimant_signature: Vec::new(),
                forest_proof: vec![6; 40],
            };
            bundle.requests[0] = Some(CanonicalMessageRequest {
                inner_type_prefix: TYPE_SETTLEMENT_CLAIM,
                inner_bytes: claim.encode().unwrap(),
            });
            admit_bundle(
                &PaymentContext {
                    state: None,
                    clock: None,
                    network: &[1; 32],
                    global_bound: Some(ANCHOR),
                    frame_number: ANCHOR + 1,
                    multiplier: &BigInt::from(2),
                    basis: Some(BASIS),
                    shard: quil_types::execution::ShardPath::WHOLE,
                },
                &base,
                &bundle,
                0,
            )
            .map(|_| ())
        };

        // What the network holds: the store the deploy writes to.
        let state = HypergraphState::new(Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_hypergraph::testing::MemStore::new()),
            Arc::new(quil_types::crypto::NoopInclusionProver),
        )));
        let adds = vertex_adds_discriminator().unwrap();
        let listed = || {
            let seen = state
                .get(&domain, &HYPERGRAPH_METADATA_ADDRESS, &adds)
                .map(|vertex| vertex.is_some())
                .map_err(|e| anyhow::anyhow!("{e}"));
            async move { seen }
        };
        let wait = || await_outcome("the token deploy", "", OUTCOME_WAIT, OUTCOME_POLL, listed);

        let below = judge(FLOOR - 1);
        assert!(
            below
                .as_ref()
                .is_err_and(|e| e.to_string().contains("creation floor")),
            "floor_unenforced: a deploy paying {} under the floor {FLOOR}: {below:?}",
            FLOOR - 1
        );
        let refused = wait().await;
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.to_string().contains("is not on the network")),
            "deploy_refusal_reported_deployed: {refused:?}"
        );

        // At the floor only the missing state stops the check.
        let at = judge(FLOOR).unwrap_err();
        assert!(
            at.is_execution_unavailable() && at.to_string().contains("record consumption"),
            "FLOOR SETUP: a deploy paying the floor: {at}"
        );
        let written = quil_execution::token_intrinsic::materialize::materialize_token_deploy_init(
            &state,
            &quil_execution::token_intrinsic::conversions::token_config_from_proto(&cfg).unwrap(),
            ANCHOR + 1,
            &quil_types::crypto::NoopInclusionProver,
        )
        .unwrap();
        assert_eq!(
            written, domain,
            "the printed domain is not the deployed one"
        );
        let admitted = wait().await;
        assert!(admitted.is_ok(), "deploy_outcome_missed: {admitted:?}");
        set_app_creation_floor_frame_for_thread(None);
    }

    #[test]
    fn deploy_notes_nothing_without_those_settings() {
        let mut cfg = with_behavior(MINTABLE | DIVISIBLE | ACCEPTABLE | EXPIRABLE);
        cfg.mint_strategy = Some(TokenMintStrategy {
            mint_behavior: TokenMintBehavior::MintWithAuthority as i32,
            authority: Some(Authority {
                key_type: 0,
                public_key: vec![0x22; 897],
                can_burn: false,
            }),
            ..Default::default()
        });
        assert_eq!(
            unenforced_notes(&cfg),
            Vec::<&str>::new(),
            "deploy: a note without burnable, canburn or tenderable"
        );
    }
}
