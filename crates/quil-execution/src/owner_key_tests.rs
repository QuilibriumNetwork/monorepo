//! What a stored owner key allows and refuses, for hypergraph and compute
//! applications alike ([`crate::owner_key`]).

use super::owner_update_tests::*;
use super::*;
use crate::owner_key::set_owner_key_frame_for_thread;
use quil_crypto::FalconSigner;
use quil_types::crypto::Signer;

fn signer() -> FalconSigner {
    FalconSigner::generate()
}

/// Apply an update to `keys` signed by `signer` over the committed vertex.
fn update(
    chain: &Chain,
    frame: u64,
    domain: &[u8; 32],
    keys: Option<&Keys>,
    rdf_schema: Vec<u8>,
    signer: &FalconSigner,
) -> Result<()> {
    let op = chain
        .kind
        .update(keys, rdf_schema, signer, &chain.separator(domain));
    chain.apply(frame, domain, op)
}

fn write_key(chain: &Chain, domain: &[u8; 32]) -> Vec<u8> {
    chain.config(domain, 1).expect("write key")
}

#[test]
fn only_the_owner_key_signs_an_update() {
    for kind in KINDS {
        let (owner, write, stranger) = (signer(), signer(), signer());
        let chain = Chain::new(kind);
        let domain = chain.deployed(&keys(&owner, &write));
        let next = keys(&owner, &signer());
        for (name, signer) in [("write key", &write), ("stranger", &stranger)] {
            let result = update(&chain, 11, &domain, Some(&next), Vec::new(), signer);
            assert!(
                result.is_err() && write_key(&chain, &domain) == write.public_key(),
                "NOT-THE-OWNER ({kind:?}): an update the {name} signed applied: {result:?}"
            );
        }
    }
}

#[test]
fn a_deploy_before_the_frame_stores_no_owner_and_one_at_it_does() {
    set_owner_key_frame_for_thread(Some(100));
    for kind in KINDS {
        let named = keys(&signer(), &signer());
        for (anchor, owned) in [(99, false), (100, true)] {
            let chain = Chain::new(kind);
            chain
                .run(
                    at(500, Some(anchor)),
                    &kind.base(),
                    &[kind.deploy(&named, schema(1))],
                )
                .expect("harness: the deploy applies");
            let created =
                [false, true].map(|owned| chain.vertex(&kind.domain(&named, owned)).is_some());
            assert!(
                created == [!owned, owned]
                    && chain.config(&kind.domain(&named, owned), 2)
                        == owned.then(|| named.owner.clone()),
                "FRAME-EDGE ({kind:?}): a deploy judged at {anchor} created the domains \
                 [without, with owner] {created:?}"
            );
        }
    }
    set_owner_key_frame_for_thread(None);
}

/// GLOBAL frame N executes in a context naming the frame before it, so it
/// stores the owner from the frame after the owner key frame.
#[test]
fn a_global_frame_is_judged_by_the_frame_before_it() {
    set_owner_key_frame_for_thread(Some(100));
    let kind = Kind::Compute;
    for (frame, owned) in [(100u64, false), (101, true)] {
        let named = keys(&signer(), &signer());
        let chain = Chain::new(kind);
        chain
            .run(
                at(frame, frame.checked_sub(1)),
                &kind.base(),
                &[kind.deploy(&named, schema(1))],
            )
            .expect("harness: the deploy applies");
        assert!(
            chain.vertex(&kind.domain(&named, owned)).is_some(),
            "GLOBAL-EDGE: GLOBAL frame {frame} did not store the deploy with (owner {owned})"
        );
    }
    set_owner_key_frame_for_thread(None);
}

#[test]
fn an_application_deployed_before_the_frame_stays_without_updates() {
    for kind in KINDS {
        let (owner, write) = (signer(), signer());
        let chain = Chain::new(kind);
        set_owner_key_frame_for_thread(Some(u64::MAX));
        let domain = chain.deployed(&keys(&owner, &write));
        set_owner_key_frame_for_thread(Some(0));
        let next = keys(&owner, &signer());
        for (name, signer) in [("owner", &owner), ("write key", &write)] {
            let result = update(&chain, 11, &domain, Some(&next), Vec::new(), signer);
            let text = format!("{result:?}");
            assert!(
                result.is_err() && write_key(&chain, &domain) == write.public_key(),
                "EXISTING-UPDATED ({kind:?}): an update the {name} signed applied to an \
                 application without an owner key"
            );
            assert!(
                text.contains("holds no owner key") && text.contains("fresh read key"),
                "EXISTING-TEXT ({kind:?}): {text}"
            );
        }
        let op = kind.update(Some(&next), Vec::new(), &owner, b"unbound");
        let missing = chain.apply(12, &[5; 32], op);
        assert!(
            format!("{missing:?}").contains("application is deployed there"),
            "MISSING-TEXT ({kind:?}): {missing:?}"
        );
    }
    set_owner_key_frame_for_thread(None);
}

#[test]
fn two_owners_of_the_same_keys_get_two_applications() {
    for kind in KINDS {
        let (first, second, write) = (signer(), signer(), signer());
        let chain = Chain::new(kind);
        for owner in [&first, &second] {
            let named = keys(owner, &write);
            let result = chain.apply(10, &kind.base(), kind.deploy(&named, schema(1)));
            assert!(
                result.is_ok()
                    && chain.config(&kind.domain(&named, true), 2) == Some(named.owner.clone()),
                "OWNER-NOT-IN-DOMAIN ({kind:?}): a deploy of the same read and write keys \
                 did not create its owner's own application: {result:?}"
            );
        }
    }
}

#[test]
fn a_deploy_naming_no_owner_is_stored_as_before_and_stays_immutable() {
    for kind in KINDS {
        let write = signer();
        let named = Keys {
            owner: Vec::new(),
            ..keys(&write, &write)
        };
        let domain = kind.domain(&named, false);
        let [before, from] = [u64::MAX, 0].map(|frame| {
            set_owner_key_frame_for_thread(Some(frame));
            let chain = Chain::new(kind);
            chain
                .apply(10, &kind.base(), kind.deploy(&named, schema(1)))
                .expect("harness: the deploy applies");
            chain
        });
        assert!(
            before.vertex(&domain).is_some() && before.vertex(&domain) == from.vertex(&domain),
            "OWNERLESS-CHANGED ({kind:?}): a deploy naming no owner is stored otherwise from \
             the frame"
        );
        let next = keys(&write, &signer());
        let result = update(&from, 11, &domain, Some(&next), Vec::new(), &write);
        assert!(
            result.is_err(),
            "OWNERLESS-UPDATED ({kind:?}): an application without an owner was updated"
        );
    }
    set_owner_key_frame_for_thread(None);
}

/// What an update following `first` in one bundle signs under: the metadata
/// vertex as `first` leaves it, seen on a copy of the chain.
fn separator_after(named: &Keys, kind: Kind, first: &[u8]) -> Vec<u8> {
    let copy = Chain::new(kind);
    let domain = copy.deployed(named);
    copy.apply(11, &domain, first.to_vec())
        .expect("harness: the first update applies");
    copy.separator(&domain)
}

#[test]
fn a_replaced_owner_signs_nothing_later_in_the_same_bundle() {
    for kind in KINDS {
        let (a, b, write) = (signer(), signer(), signer());
        let named = keys(&a, &write);
        for (name, second, applies) in [("replaced", &a, false), ("new", &b, true)] {
            let chain = Chain::new(kind);
            let domain = chain.deployed(&named);
            let rotate = kind.update(
                Some(&keys(&b, &write)),
                Vec::new(),
                &a,
                &chain.separator(&domain),
            );
            let last = keys(&b, &signer());
            let then = kind.update(
                Some(&last),
                Vec::new(),
                second,
                &separator_after(&named, kind, &rotate),
            );
            let result = chain.run(at(11, None), &domain, &[rotate, then]);
            assert!(
                result.is_ok() == applies && (write_key(&chain, &domain) == last.write) == applies,
                "ROTATED-OWNER ({kind:?}): an update the {name} owner signed after the rotation \
                 in one bundle: {result:?}"
            );
        }
    }
}

#[test]
fn a_replaced_write_key_signs_nothing_later_in_the_same_bundle() {
    let (owner, old, new) = (signer(), signer(), signer());
    let kind = Kind::Hypergraph;
    for (name, write, applies) in [("replaced", &old, false), ("new", &new, true)] {
        let chain = Chain::new(kind);
        let domain = chain.deployed(&keys(&owner, &old));
        let rotate = kind.update(
            Some(&keys(&owner, &new)),
            Vec::new(),
            &owner,
            &chain.separator(&domain),
        );
        let write = vertex_op(write, &domain, &[0xBB; 32], false);
        let result = chain.run(at(11, None), &domain, &[rotate, write]);
        assert_eq!(
            result.is_ok(),
            applies,
            "ROTATED-WRITE-KEY: a write the {name} write key signed after the rotation in one \
             bundle: {result:?}"
        );
    }
}

#[test]
fn each_update_leaves_an_owner_that_can_update_again() {
    for kind in KINDS {
        let (owner, write) = (signer(), signer());
        let chain = Chain::new(kind);
        let named = keys(&owner, &write);
        let domain = chain.deployed(&named);
        for (step, config, rdf_schema) in [
            ("configuration", Some(&named), Vec::new()),
            ("schema", None, schema(2)),
            ("last", Some(&named), schema(3)),
        ] {
            let result = update(&chain, 11, &domain, config, rdf_schema, &owner);
            assert!(
                result.is_ok() && chain.config(&domain, 2) == Some(named.owner.clone()),
                "OWNER-LOST ({kind:?}): at the {step} update: {result:?}"
            );
        }
    }
}

#[test]
fn an_update_to_a_configuration_without_an_owner_is_refused() {
    for kind in KINDS {
        let (owner, write) = (signer(), signer());
        let chain = Chain::new(kind);
        let named = keys(&owner, &write);
        let domain = chain.deployed(&named);
        let ownerless = Keys {
            owner: Vec::new(),
            ..named
        };
        let result = update(&chain, 11, &domain, Some(&ownerless), Vec::new(), &owner);
        assert!(
            format!("{result:?}").contains("names no owner key"),
            "OWNER-DROPPED ({kind:?}): {result:?}"
        );
    }
}

/// The configuration returns to the one the first update was signed over, so
/// only the update sequence tells the two vertices apart.
#[test]
fn a_superseded_update_does_not_apply_again() {
    for kind in KINDS {
        let owner = signer();
        let chain = Chain::new(kind);
        let (original, other) = (keys(&owner, &signer()), keys(&owner, &signer()));
        let domain = chain.deployed(&original);
        let first = kind.update(Some(&other), Vec::new(), &owner, &chain.separator(&domain));
        chain
            .apply(11, &domain, first.clone())
            .expect("harness: the first update applies");
        update(&chain, 12, &domain, Some(&original), Vec::new(), &owner)
            .expect("harness: the update back applies");
        let replay = chain.apply(13, &domain, first);
        assert!(
            replay.is_err() && write_key(&chain, &domain) == original.write,
            "UPDATE-REPLAYED ({kind:?}): {replay:?}"
        );
    }
}

/// A deploy carries no signature, so anyone can send a known one again; after
/// a rotation it must not restore the keys the owner replaced.
#[test]
fn a_deploy_sent_again_after_a_rotation_is_refused() {
    for kind in KINDS {
        let owner = signer();
        let chain = Chain::new(kind);
        let named = keys(&owner, &signer());
        let domain = chain.deployed(&named);
        let rotated = keys(&signer(), &signer());
        update(&chain, 11, &domain, Some(&rotated), Vec::new(), &owner)
            .expect("harness: the rotation applies");
        let replay = chain.apply(12, &kind.base(), kind.deploy(&named, schema(1)));
        assert!(
            replay.is_err() && chain.config(&domain, 2) == Some(rotated.owner.clone()),
            "DEPLOY-REPLAYED ({kind:?}): {replay:?}"
        );
    }
}

#[test]
fn a_compute_configuration_naming_an_owner_needs_keys_of_their_lengths() {
    set_owner_key_frame_for_thread(Some(100));
    let kind = Kind::Compute;
    let good = keys(&signer(), &signer());
    let deploy = |frame: u64, named: &Keys| {
        Chain::new(kind).apply(frame, &kind.base(), kind.deploy(named, schema(1)))
    };
    assert!(deploy(100, &good).is_ok(), "harness: good keys deploy");
    for field in 0..3 {
        let mut named = good.clone();
        match field {
            0 => named.read.pop(),
            1 => named.write.pop(),
            _ => named.owner.pop(),
        };
        let (before, from) = (deploy(99, &named), deploy(100, &named));
        assert!(
            before.is_ok() && from.is_err(),
            "KEY-LENGTH: key {field} of a wrong length: before the frame {before:?}, from it \
             {from:?}"
        );
        named.owner = Vec::new();
        assert!(
            deploy(100, &named).is_ok(),
            "KEY-LENGTH-OWNERLESS: a deploy naming no owner is checked from the frame"
        );
    }
    set_owner_key_frame_for_thread(None);

    let (owner, chain) = (signer(), Chain::new(kind));
    let mut named = keys(&owner, &signer());
    let domain = chain.deployed(&named);
    named.write.pop();
    let result = update(&chain, 11, &domain, Some(&named), Vec::new(), &owner);
    assert!(result.is_err(), "KEY-LENGTH-UPDATE: {result:?}");
}

#[test]
fn a_later_schema_keeps_what_an_earlier_update_added() {
    for kind in KINDS {
        let owner = signer();
        let chain = Chain::new(kind);
        let domain = chain.deployed(&keys(&owner, &signer()));
        update(&chain, 11, &domain, None, schema(3), &owner)
            .expect("harness: a schema adding fields applies");
        let result = update(&chain, 12, &domain, None, schema(2), &owner);
        assert!(
            result.is_err() && chain.metadata(&domain, 3) == Some(schema(3)),
            "SCHEMA-SHRUNK ({kind:?}): an update dropped a field an earlier one added: \
             {result:?}"
        );
    }
}

/// An owner key counts only in an application of the engine's own kind.
#[test]
fn an_application_of_another_kind_is_no_source_of_an_owner() {
    for (kind, other) in [
        (Kind::Hypergraph, Kind::Compute),
        (Kind::Compute, Kind::Hypergraph),
    ] {
        let (owner, write) = (signer(), signer());
        let holder = Chain::new(other);
        let domain = holder.deployed(&keys(&owner, &write));
        let chain = Chain::over(kind, holder.crdt.clone());
        let next = keys(&owner, &signer());
        let result = update(&chain, 11, &domain, Some(&next), Vec::new(), &owner);
        assert!(
            result.is_err() && write_key(&chain, &domain) == write.public_key(),
            "OTHER-KIND: a {kind:?} update applied to a {other:?} application: {result:?}"
        );
    }
}

/// Admission knows no frame: it takes an owner's update bound to the stored
/// vertex or, as before the config replay frame, unbound, and no other's.
#[test]
fn admission_checks_the_owner_signature() {
    for kind in KINDS {
        let (owner, write) = (signer(), signer());
        let chain = Chain::new(kind);
        let domain = chain.deployed(&keys(&owner, &write));
        let next = keys(&owner, &signer());
        let bound = chain.separator(&domain);
        let unbound = [&domain[..], kind.tag()].concat();
        let admit = |signer: &FalconSigner, separator: &[u8]| {
            let op = kind.update(Some(&next), Vec::new(), signer, separator);
            chain.engine.validate_message(11, &domain, &bundle(&[op]))
        };
        assert!(
            admit(&owner, &bound).is_ok() && admit(&owner, &unbound).is_ok(),
            "ADMISSION-REFUSED-OWNER ({kind:?})"
        );
        assert!(
            admit(&write, &bound).is_err() && admit(&write, &unbound).is_err(),
            "ADMISSION-TOOK-FORGED ({kind:?})"
        );
    }
}

/// A code finalize of `domain` signed by `signer`.
fn code_finalize(signer: &FalconSigner, domain: &[u8; 32]) -> Vec<u8> {
    use crate::compute_intrinsic::{intrinsic, CodeFinalize, ExecutionResult, StateTransition};
    let result = ExecutionResult {
        operation_id: vec![1],
        success: true,
        ..Default::default()
    };
    let change = StateTransition {
        domain: *domain,
        address: vec![4; 32],
        new_value: vec![5],
        ..Default::default()
    };
    let mut finalize = CodeFinalize {
        rendezvous: RENDEZVOUS,
        results: vec![result.to_canonical_bytes().unwrap()],
        state_changes: vec![change.to_canonical_bytes().unwrap()],
        ..Default::default()
    };
    finalize.proof_of_execution = signer
        .sign_with_domain(
            &intrinsic::code_finalize_signing_message(&finalize).unwrap(),
            &intrinsic::code_finalize_domain(domain),
        )
        .unwrap();
    finalize.to_canonical_bytes().unwrap()
}

const RENDEZVOUS: [u8; 32] = [3; 32];

/// Whether `domain` holds the committed [results, state changes] of a
/// [`code_finalize`].
fn finalized(chain: &Chain, domain: &[u8; 32]) -> [bool; 2] {
    use crate::compute_intrinsic::materialize::{results_address, state_changes_address};
    let state = crate::hypergraph_state::HypergraphState::new(chain.crdt.clone());
    let adds = crate::hypergraph_state::vertex_adds_discriminator().unwrap();
    [
        results_address(&RENDEZVOUS).unwrap(),
        state_changes_address(&RENDEZVOUS).unwrap(),
    ]
    .map(|address| {
        state
            .get(domain, &address, &adds)
            .unwrap()
            .is_some_and(|vertex| !vertex.is_empty())
    })
}

/// The refusals of builds without the owner key frame, word for word.
#[test]
fn before_the_owner_key_frame_a_code_finalize_is_refused_as_by_older_builds() {
    let (owner, write) = (signer(), signer());
    let named = keys(&owner, &write);
    // The frame, the anchor the deploy is judged by, and the finalize's.
    for (frame, deployed_at, judged_at) in [(u64::MAX, 99, 100), (100, 99, 99), (100, 100, 99)] {
        set_owner_key_frame_for_thread(Some(frame));
        let kind = Kind::Compute;
        let chain = Chain::new(kind);
        chain
            .run(
                at(500, Some(deployed_at)),
                &kind.base(),
                &[kind.deploy(&named, schema(1))],
            )
            .expect("harness: the deploy applies");
        let domain = kind.domain(&named, deployed_at >= frame);
        let vertex = chain.vertex(&domain);
        assert!(vertex.is_some(), "harness: the deploy wrote its vertex");
        for (address, refusal) in [
            (domain, "ComputeConfiguration: bad type"),
            ([5; 32], "compute config metadata vertex not found"),
        ] {
            let op = code_finalize(&write, &address);
            let result = chain.run(at(501, Some(judged_at)), &address, &[op]);
            assert!(
                format!("{result:?}").contains(refusal)
                    && finalized(&chain, &address) == [false, false]
                    && chain.vertex(&domain) == vertex,
                "FINALIZE-BEFORE-FRAME (frame {frame}, deployed at {deployed_at}, judged at \
                 {judged_at}): {result:?}"
            );
        }
    }
    set_owner_key_frame_for_thread(None);
}

#[test]
fn from_the_owner_key_frame_a_code_finalize_the_write_key_signed_applies() {
    set_owner_key_frame_for_thread(Some(100));
    let write = signer();
    let named = keys(&signer(), &write);
    let kind = Kind::Compute;
    let chain = Chain::new(kind);
    chain
        .run(
            at(500, Some(100)),
            &kind.base(),
            &[kind.deploy(&named, schema(1))],
        )
        .expect("harness: the deploy applies");
    let domain = kind.domain(&named, true);
    let op = code_finalize(&write, &domain);
    let result = chain.run(at(501, Some(100)), &domain, &[op]);
    assert!(
        result.is_ok() && finalized(&chain, &domain) == [true, true],
        "FINALIZE-REFUSED: a finalize the write key signed, judged at the frame: {result:?}"
    );
    set_owner_key_frame_for_thread(None);
}

#[test]
fn a_code_finalize_another_key_signed_is_refused() {
    set_owner_key_frame_for_thread(Some(0));
    let (owner, write) = (signer(), signer());
    let chain = Chain::new(Kind::Compute);
    let domain = chain.deployed(&keys(&owner, &write));
    for (name, signer) in [("owner", &owner), ("stranger", &signer())] {
        let result = chain.apply(11, &domain, code_finalize(signer, &domain));
        assert!(
            format!("{result:?}").contains("invalid code finalize: invalid signature")
                && finalized(&chain, &domain) == [false, false],
            "FINALIZE-FOREIGN: a finalize the {name} signed: {result:?}"
        );
    }
    set_owner_key_frame_for_thread(None);
}

#[test]
fn a_code_finalize_needs_a_compute_application_holding_an_owner_key() {
    let (owner, write) = (signer(), signer());
    let named = keys(&owner, &write);
    let ownerless = Keys {
        owner: Vec::new(),
        ..named.clone()
    };
    let (compute, hypergraph) = (Chain::new(Kind::Compute), Chain::new(Kind::Hypergraph));
    set_owner_key_frame_for_thread(Some(u64::MAX));
    let earlier = compute.deployed(&named);
    set_owner_key_frame_for_thread(Some(0));
    // In its own store: `earlier` already holds the domain of these keys.
    let fresh = Chain::new(Kind::Compute);
    let unowned = fresh.deployed(&ownerless);
    let other = hypergraph.deployed(&named);
    let other_kind = Chain::over(Kind::Compute, hypergraph.crdt.clone());
    for (name, chain, domain, refusal) in [
        (
            "earlier",
            &compute,
            earlier,
            "deployed before the owner key",
        ),
        ("ownerless", &fresh, unowned, "holds no owner key"),
        ("missing", &compute, [5; 32], "no compute application is"),
        (
            "hypergraph",
            &other_kind,
            other,
            "no compute application is",
        ),
    ] {
        let result = chain.apply(11, &domain, code_finalize(&write, &domain));
        assert!(
            format!("{result:?}").contains(refusal) && finalized(chain, &domain) == [false, false],
            "FINALIZE-UNFIT ({name}): {result:?}"
        );
    }
    set_owner_key_frame_for_thread(None);
}

#[test]
fn a_replaced_write_key_finalizes_nothing_later_in_the_same_bundle() {
    set_owner_key_frame_for_thread(Some(0));
    let (owner, old, new) = (signer(), signer(), signer());
    let kind = Kind::Compute;
    for (name, write, applies) in [("replaced", &old, false), ("new", &new, true)] {
        let chain = Chain::new(kind);
        let domain = chain.deployed(&keys(&owner, &old));
        let rotate = kind.update(
            Some(&keys(&owner, &new)),
            Vec::new(),
            &owner,
            &chain.separator(&domain),
        );
        let finalize = code_finalize(write, &domain);
        let result = chain.run(at(11, None), &domain, &[rotate, finalize]);
        assert!(
            result.is_ok() == applies && finalized(&chain, &domain) == [applies; 2],
            "FINALIZE-ROTATED: a finalize the {name} write key signed after the rotation in one \
             bundle: {result:?}"
        );
    }
    set_owner_key_frame_for_thread(None);
}
