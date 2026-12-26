//! The prover's own check of a finished proof: `prove` makes it,
//! `prove_unverified` leaves it to the caller.
#![cfg(feature = "native-proof")]
use quil_lattice_ct::confidential::{
    relation::{
        backend::native::{self, NativeBudget, NativeError},
        membership::IDENTITY_BYTES,
        CompiledAmountRelation, PublicAmountRelation,
    },
    shield::ShieldStatement,
    transfer::{parameter_context, Output, MEMO_BYTES},
    AmountOpening, CommitmentKey,
};
use quil_lattice_proof_sys::ffi::quil_fixture_test_corrupt_next_proof;

const BUDGET: NativeBudget = NativeBudget {
    max_native_bytes: 1024 * 1024 * 1024,
};

/// One shield's private relation, and the public one a node rebuilds.
fn shield() -> (CompiledAmountRelation, PublicAmountRelation) {
    let (network, application) = ([21; 32], [22; 32]);
    let key = CommitmentKey::derive(&parameter_context(&network, &application));
    let opening = AmountOpening::from_seed(&[41; 32], &[0; 32]);
    let statement = ShieldStatement {
        network,
        application,
        transparent_address: [24; 32],
        owner_public_key: [23; 57],
        amount: 100,
        fee: 2,
        outputs: vec![Output {
            commitment: key.commit(98, &opening),
            owner: [0; IDENTITY_BYTES],
            memo: [0; MEMO_BYTES],
        }],
    };
    (
        statement.private_relation(&[(98, &opening)], 1).unwrap(),
        statement.public_relation(1).unwrap(),
    )
}

#[test]
#[ignore = "complete native proof, minutes in the test profile; run explicitly"]
fn prove_refuses_its_own_corrupted_proof() {
    let (private, _) = shield();
    unsafe { quil_fixture_test_corrupt_next_proof() };
    assert_eq!(
        native::prove(&private, BUDGET),
        Err(NativeError::NativeFailure(3)),
        "prove returned a proof it did not check"
    );
}

#[test]
#[ignore = "complete native proof, minutes in the test profile; run explicitly"]
fn the_verifier_refuses_a_corrupted_unverified_proof() {
    let (private, public) = shield();
    unsafe { quil_fixture_test_corrupt_next_proof() };
    let proof = native::prove_unverified(&private, BUDGET).unwrap();
    assert!(
        !native::verify_owned(public, &proof, BUDGET).unwrap(),
        "the verifier accepted a corrupted proof"
    );
}

/// `verify_owned` is the check a node makes of a transaction's proof.
#[test]
#[ignore = "two complete native proofs, minutes in the test profile; run explicitly"]
fn proofs_of_both_paths_verify() {
    type Prove = fn(&CompiledAmountRelation, NativeBudget) -> Result<Vec<u8>, NativeError>;
    for (path, prove) in [
        ("prove", native::prove as Prove),
        ("prove_unverified", native::prove_unverified as Prove),
    ] {
        let (private, public) = shield();
        let proof = prove(&private, BUDGET).unwrap();
        assert!(
            native::verify_owned(public, &proof, BUDGET).unwrap(),
            "the proof of {path} does not verify"
        );
    }
}
