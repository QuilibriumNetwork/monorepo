//! What [`ExecutionEngineManager::accepted_proofs`] counts as one: whatever
//! one statement can be written as without another statement being proved.
//! The worker is a stand-in accepting every proof, and as the real one it
//! judges no signature, so any signature bytes do here. Nothing here is newer
//! than the count itself, so the same file shows the copies counted apart
//! before the fix.
use super::prework_tests::{
    bundle, claim_signed, output, policy, proof, settlement, shield, token_manager, transfer,
    APPLICATION, NETWORK,
};
use super::*;
use quil_lattice_ct::confidential::{
    relation::{
        backend::worker_client::WorkerVerifier,
        membership::{Node, IDENTITY_BYTES, NODE_BYTES},
    },
    transfer::MEMO_BYTES,
};

/// A deployed token of its own.
const CUSTOM: [u8; 32] = [0x42; 32];

/// An operation: its statement told apart by the first argument, its
/// signature, if its type has one, filled with the second.
type Build = fn(u8, u8) -> Vec<u8>;

/// Every operation type a worker verifies: its name, its application and
/// whether it carries a signature
/// ([`every_confidential_type_is_in_the_table_of_types`]).
const TYPES: [(&str, [u8; 32], bool, Build); 8] = [
    ("transfer", APPLICATION, false, |seed, _| {
        transfer(3, 4, seed)
    }),
    ("pending creation", APPLICATION, false, pending_create),
    ("settlement", APPLICATION, false, |seed, _| {
        let falcon = quil_types::crypto::KeyType::Falcon512 as u32;
        settlement(3, 4, seed, falcon)
    }),
    ("shield", APPLICATION, true, single_shield),
    ("batch shield", APPLICATION, true, batch_shield),
    ("pending claim", APPLICATION, true, pending_claim),
    ("reward mint", APPLICATION, true, reward_mint),
    ("custom mint", CUSTOM, true, custom_mint),
];

fn pending_create(seed: u8, _: u8) -> Vec<u8> {
    use quil_lattice_ct::confidential::{
        memo::EscrowRecoveryMemo,
        pending_claim::EscrowPolicy,
        pending_create::{PendingCreate, PendingCreateStatement},
        transfer::TransferStatement,
    };
    PendingCreate {
        statement: PendingCreateStatement {
            funding: TransferStatement {
                network: NETWORK,
                application: APPLICATION,
                depth: 1,
                root: Node::from_bytes(&[3; NODE_BYTES]).unwrap(),
                images: vec![[4; IDENTITY_BYTES]],
                outputs: vec![output(seed)],
                fee: 2,
            },
            policy: EscrowPolicy {
                recipient: [7; 897],
                refund: [8; 897],
                refund_after_global_frame: 100,
            },
            refund_recovery: EscrowRecoveryMemo {
                owner: [9; IDENTITY_BYTES],
                ciphertext: [10; MEMO_BYTES],
            },
        },
        proof: proof(),
    }
    .encode()
    .unwrap()
}

fn single_shield(seed: u8, signing: u8) -> Vec<u8> {
    use quil_lattice_ct::confidential::shield::Shield;
    let unsigned = shield(4, [5; 32], seed, false);
    let mut tx = Shield::decode(&unsigned, &NETWORK, &APPLICATION).unwrap();
    tx.signature = [signing; 114];
    tx.encode().unwrap()
}

fn batch_shield(seed: u8, signing: u8) -> Vec<u8> {
    use quil_lattice_ct::confidential::shield::{BatchShield, BatchShieldStatement, ShieldSource};
    let owner_public_key = quil_crypto::Ed448Signer::derive_public(&[4; 57]).unwrap();
    BatchShield {
        statement: BatchShieldStatement {
            network: NETWORK,
            application: APPLICATION,
            owner_public_key: owner_public_key.try_into().unwrap(),
            sources: vec![ShieldSource {
                address: [5; 32],
                amount: 12,
            }],
            fee: 2,
            outputs: vec![output(seed)],
        },
        signature: [signing; 114],
        proof: proof(),
    }
    .encode()
    .unwrap()
}

fn pending_claim(seed: u8, signing: u8) -> Vec<u8> {
    use quil_lattice_ct::confidential::pending_claim::PendingClaim;
    let unsigned = claim_signed(6, seed, false, 100, false);
    let mut tx = PendingClaim::decode(&unsigned, &NETWORK, &APPLICATION).unwrap();
    tx.signature.fill(signing);
    tx.encode().unwrap()
}

fn reward_mint(seed: u8, signing: u8) -> Vec<u8> {
    use quil_lattice_ct::confidential::mint::{Mint, MintStatement, RewardClaim};
    let public_key = [7; 897];
    Mint {
        statement: MintStatement {
            network: NETWORK,
            application: APPLICATION,
            cited_frame: 1,
            reward_root: [6; 32],
            fee: 2,
            claims: vec![RewardClaim {
                owner: quil_crypto::poseidon::hash_bytes_to_32(&public_key).unwrap(),
                value: 12,
                public_key,
                forest_proof: vec![1],
            }],
            outputs: vec![output(seed)],
        },
        signatures: vec![[signing; 666]],
        proof: proof(),
    }
    .encode()
    .unwrap()
}

fn custom_mint(seed: u8, signing: u8) -> Vec<u8> {
    use quil_lattice_ct::confidential::custom_mint::{CustomMint, CustomMintStatement};
    CustomMint {
        statement: CustomMintStatement {
            network: NETWORK,
            application: CUSTOM,
            authority_key_type: quil_types::crypto::KeyType::Falcon512 as u32,
            authority_public_key: vec![7; 897],
            nonce: [8; 32],
            amount: 10,
            outputs: vec![output(seed)],
            entitlement_proof: Vec::new(),
        },
        // Its length is the signer's too.
        signature: vec![signing; 600 + usize::from(signing)],
        proof: proof(),
    }
    .encode()
    .unwrap()
}

/// `operation` with another proof of its statement: every encoding ends with
/// the proof.
fn proved_again(operation: &[u8]) -> Vec<u8> {
    let mut again = operation.to_vec();
    *again.last_mut().unwrap() ^= 0xff;
    again
}

/// Record [`CUSTOM`] as a deployed token in the manager's store.
fn deploy_custom(manager: &ExecutionEngineManager) {
    use quil_tries::VectorCommitmentTree as Tree;
    let state = crate::hypergraph_state::HypergraphState::new(manager.crdt());
    let mut config = Tree::new();
    config
        .insert(&[0x40], b"cfg", &[], &num_bigint::BigInt::from(3))
        .unwrap();
    let mut additional: Vec<Option<Tree>> = (0..14).map(|_| None).collect();
    additional[13] = Some(config);
    state
        .init_metadata_vertex(
            &CUSTOM,
            &mut Tree::new(),
            &mut Tree::new(),
            "schema",
            &mut additional,
            &crate::token_intrinsic::constants::token_base_domain(),
            1,
            &quil_types::crypto::NoopInclusionProver,
        )
        .unwrap();
    state.commit().unwrap();
    state.abort();
}

/// A worker accepting every proof.
fn accepting_worker(directory: &std::path::Path) -> WorkerVerifier {
    use std::os::unix::fs::PermissionsExt;
    let script = directory.join("accepting-worker");
    std::fs::write(&script, "#!/bin/sh\ncat > /dev/null\nexit 80\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    WorkerVerifier::new(script, 5, std::time::Duration::from_secs(30)).unwrap()
}

/// Whoever may sign a statement signs it any number of times, whoever may
/// prove it proves it any number of times, and one statement executes once:
/// all of these count as one proof, for every type a worker verifies, and
/// two statements as two.
#[test]
fn copies_of_one_statement_count_as_one_accepted_proof() {
    let directory = tempfile::tempdir().unwrap();
    let manager = token_manager(directory.path());
    deploy_custom(&manager);
    let worker = accepting_worker(directory.path());
    let digest = |name: &str, application: &[u8; 32], operation: Vec<u8>| -> [u8; 32] {
        let tp = u32::from_be_bytes(operation[..4].try_into().unwrap());
        let verified = policy().preverify(&worker, application, &operation, tp);
        assert_eq!(
            verified,
            crate::token_intrinsic::dispatch::Preverified::Verified,
            "setup: the {name}'s proof is accepted"
        );
        let digests = manager.accepted_proofs(application, &bundle(operation));
        assert_eq!(digests.len(), 1, "setup: the {name} ranks by its proof");
        digests[0]
    };
    let mut apart = Vec::new();
    let mut statements = std::collections::HashSet::new();
    for (name, application, signed, build) in TYPES {
        let once = digest(name, &application, build(1, 1));
        if signed && digest(name, &application, build(1, 2)) != once {
            apart.push(format!("{name} signed again"));
        }
        if digest(name, &application, proved_again(&build(1, 1))) != once {
            apart.push(format!("{name} proved again"));
        }
        statements.insert(once);
        statements.insert(digest(name, &application, build(2, 1)));
    }
    assert!(
        apart.is_empty(),
        "ONE STATEMENT COUNTED AS TWO PROOFS: {}",
        apart.join(", ")
    );
    assert_eq!(
        statements.len(),
        2 * TYPES.len(),
        "TWO STATEMENTS COUNTED AS ONE PROOF"
    );
}

/// [`TYPES`] is kept by hand: a confidential type is in it, or is known to
/// carry no proof for a worker, so a new one cannot miss the test above.
#[test]
fn every_confidential_type_is_in_the_table_of_types() {
    use crate::token_intrinsic::{constants::TYPE_LATTICE_MINT_CLAIM, dispatch};
    let in_table: std::collections::HashSet<u32> = TYPES
        .iter()
        .map(|(_, _, _, build)| u32::from_be_bytes(build(1, 1)[..4].try_into().unwrap()))
        .collect();
    let missing: Vec<String> = (0..=u16::MAX as u32)
        .filter(|&tp| dispatch::is_confidential_type(tp) && !in_table.contains(&tp))
        .filter(|&tp| tp != TYPE_LATTICE_MINT_CLAIM)
        .map(|tp| format!("{tp:#06x}"))
        .collect();
    assert!(
        missing.is_empty(),
        "CONFIDENTIAL TYPE NOT IN THE TABLE: {missing:?}"
    );
    for application in [APPLICATION, CUSTOM] {
        assert!(
            policy()
                .worker_request_shape(&application, TYPE_LATTICE_MINT_CLAIM)
                .is_none(),
            "a mint claim carries a worker proof: it belongs in the table"
        );
    }
}
