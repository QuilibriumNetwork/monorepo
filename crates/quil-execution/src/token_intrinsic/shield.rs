//! Shield admission: the checks a legacy transparent coin's move into the
//! confidential accumulator needs, which verification runs and the global
//! commit then decides.
use super::{legacy_migration, materialize};
#[cfg(test)]
use super::{
    roots, spent_check,
    state::{self, SnapshotLimits},
};
use crate::hypergraph_state::{vertex_adds_discriminator, HypergraphState};
#[cfg(test)]
use quil_lattice_ct::confidential::relation::membership::IDENTITY_BYTES;
use quil_lattice_ct::confidential::shield::AnyShield;
#[cfg(test)]
use quil_lattice_ct::confidential::shield::{Shield, ShieldStatement};
#[cfg(test)]
use quil_lattice_ct::confidential::{
    relation::backend::native::{self, NativeBudget},
    transfer::parameter_context,
};
use quil_types::error::{QuilError, Result};

fn invalid(message: &str) -> QuilError {
    QuilError::InvalidArgument(format!("shield: {message}"))
}

/// The legacy source coin exists, is a well-formed transparent coin, holds
/// exactly the shielded amount, and belongs to the signing key. Legacy coins
/// never change once written, so this holds wherever it is checked; whether
/// the source was already shielded is a consume-once decision made elsewhere.
#[cfg(test)]
fn check_source(state: &HypergraphState, s: &ShieldStatement) -> Result<()> {
    check_coin(
        state,
        &s.application,
        &s.transparent_address,
        s.amount,
        &owner_addresses(&s.owner_public_key, false)?,
        None,
    )
}

/// Every source of `shield` lies in the executing shard's range and passes
/// `check_source`'s checks. A shard reads only its own store, so a source
/// elsewhere is refused for its range, identically on every member and on an
/// archive replaying the frame (which holds every shard), at any anchor:
/// judged by the store instead, a member would refuse a coin an archive
/// holds. Before the batch shield frame (`active`), a batch is refused
/// outright. From the migrated owner frame (`migrated_owners`), each source's
/// owner is matched in the form the migration wrote it
/// ([`legacy_migration::migrated_owner`]).
pub(crate) fn check_sources(
    state: &HypergraphState,
    shard: quil_types::execution::ShardPath,
    active: bool,
    migrated_owners: bool,
    application: &[u8; 32],
    shield: &AnyShield,
) -> Result<()> {
    if shield.is_batch() && !active {
        return Err(QuilError::InvalidArgument(
            super::BATCH_SHIELDS_INACTIVE.into(),
        ));
    }
    // One key signs every source, so its owner forms are hashed once per
    // shield, not once per source.
    let owners = owner_addresses(shield.owner_public_key(), migrated_owners)?;
    // Before the migrated owner frame, a coin holding them in their migrated
    // form is refused only for now: from it, that coin matches.
    let migrated =
        (!migrated_owners).then(|| owners.map(|owner| legacy_migration::migrated_owner(&owner)));
    for source in shield.sources() {
        if !shard.covers(&source.address) {
            return Err(invalid("source outside this shard"));
        }
        check_coin(
            state,
            application,
            &source.address,
            source.amount,
            &owners,
            migrated.as_ref(),
        )?;
    }
    Ok(())
}

/// The owner fields a legacy coin of `owner_public_key` may carry:
/// `poseidon(owner_public_key)` and `poseidon(peer-id multihash)`, each in the
/// form the migration wrote it when `migrated_owners`.
fn owner_addresses(owner_public_key: &[u8; 57], migrated_owners: bool) -> Result<[[u8; 32]; 2]> {
    let peer = quil_crypto::peer_id_multihash_from_ed448_pubkey(owner_public_key);
    let addresses = [
        quil_crypto::poseidon::hash_bytes_to_32(owner_public_key)?,
        quil_crypto::poseidon::hash_bytes_to_32(&peer)?,
    ];
    Ok(if migrated_owners {
        addresses.map(|address| legacy_migration::migrated_owner(&address))
    } else {
        addresses
    })
}

fn check_coin(
    state: &HypergraphState,
    application: &[u8; 32],
    address: &[u8; 32],
    expected_amount: u128,
    owners: &[[u8; 32]; 2],
    migrated: Option<&[[u8; 32]; 2]>,
) -> Result<()> {
    let disc = vertex_adds_discriminator()?;
    let blob = state
        .get(application, address, &disc)?
        .ok_or_else(|| invalid("source coin not found"))?;
    check_coin_blob(
        &blob,
        application,
        address,
        expected_amount,
        owners,
        migrated,
    )
}

/// [`check_coin`] of the coin's stored `blob`. A coin whose owner is not in
/// `owners` but in `migrated` (the same owners in their migrated form, before
/// the migrated owner frame) is refused with
/// [`super::SOURCE_OWNER_BEFORE_MIGRATION`].
fn check_coin_blob(
    blob: &[u8],
    application: &[u8; 32],
    address: &[u8; 32],
    expected_amount: u128,
    owners: &[[u8; 32]; 2],
    migrated: Option<&[[u8; 32]; 2]>,
) -> Result<()> {
    let tree = quil_tries::VectorCommitmentTree {
        root: quil_tries::deserialize_go_tree(blob).map_err(|_| invalid("invalid source coin"))?,
    };
    let expected_type = legacy_migration::transparent_type_hash(application)?;
    if tree.leaves().len() != 4
        || tree.get(&[0xff; 32]) != Some(expected_type.as_slice())
        || tree.get(&[8]).map(|v| v.len()) != Some(32)
        || materialize::coin_content_address(&tree)? != *address
    {
        return Err(invalid("invalid transparent source"));
    }
    let owner: [u8; 32] = tree
        .get(&[0])
        .ok_or_else(|| invalid("missing source owner"))?
        .try_into()
        .map_err(|_| invalid("invalid source owner"))?;
    let amount = u128::from_le_bytes(
        tree.get(&[4])
            .ok_or_else(|| invalid("missing source amount"))?
            .try_into()
            .map_err(|_| invalid("invalid source amount"))?,
    );
    if amount != expected_amount {
        return Err(invalid("source amount mismatch"));
    }
    if !owners.contains(&owner) {
        if migrated.is_some_and(|migrated| migrated.contains(&owner)) {
            return Err(QuilError::InvalidArgument(
                super::SOURCE_OWNER_BEFORE_MIGRATION.into(),
            ));
        }
        return Err(invalid("source owner mismatch"));
    }
    Ok(())
}

/// Where a shield stands before its proof, as [`check_sources`] and
/// [`check_authorization`] find it in `state` under either owner form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SourceStanding {
    /// Every source is a coin of the shield's key holding its amount, and
    /// the key signed the shield.
    Owned,
    /// A source `state` holds is not a coin of the shield's key holding its
    /// amount, under either owner form. Legacy coins never change: it never
    /// will be.
    Unowned,
    /// The key did not sign the shield's statement.
    Unsigned,
    /// Every source `state` holds is the key's, which signed the shield, but
    /// `state` does not hold one of them: a shard that is not the source's,
    /// or a store still syncing it.
    Missing,
}

/// Where `shield` of `application` stands in `state` (a store holding the
/// shard of its sources) before any proof work: what execution refuses
/// before verifying its proof ([`check_sources`], [`check_authorization`]),
/// judged under both owner forms so it never refuses what either accepts,
/// and whatever the batch shield frame. `None` when `state` cannot be read.
pub(crate) fn source_standing(
    state: &HypergraphState,
    application: &[u8; 32],
    shield: &AnyShield,
) -> Option<SourceStanding> {
    let disc = vertex_adds_discriminator().ok()?;
    let forms = [
        owner_addresses(shield.owner_public_key(), false).ok()?,
        owner_addresses(shield.owner_public_key(), true).ok()?,
    ];
    let mut missing = false;
    for source in shield.sources() {
        let Some(blob) = state.get(application, &source.address, &disc).ok()? else {
            missing = true;
            continue;
        };
        let owned = forms.iter().any(|owners| {
            check_coin_blob(
                &blob,
                application,
                &source.address,
                source.amount,
                owners,
                None,
            )
            .is_ok()
        });
        if !owned {
            return Some(SourceStanding::Unowned);
        }
    }
    if check_authorization(shield).is_err() {
        return Some(SourceStanding::Unsigned);
    }
    Some(if missing {
        SourceStanding::Missing
    } else {
        SourceStanding::Owned
    })
}

/// The legacy owner signed the shield's statement bytes, which bind every
/// source, amount, fee and output.
pub(crate) fn check_authorization(shield: &AnyShield) -> Result<()> {
    let context = shield
        .context_bytes()
        .map_err(|_| invalid("invalid statement"))?;
    if !quil_crypto::ed448_verify(shield.owner_public_key(), &context, shield.signature()) {
        return Err(invalid("invalid source authorization"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use quil_lattice_ct::confidential::{
        transfer::{Output, MEMO_BYTES},
        AmountOpening, CommitmentKey,
    };
    use quil_types::crypto::{NoopInclusionProver, Signer};
    use std::sync::Arc;

    fn disk_state(path: &std::path::Path) -> HypergraphState {
        let db = quil_store::RocksDb::open(path).unwrap();
        HypergraphState::new(Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(NoopInclusionProver),
        )))
    }

    #[test]
    #[ignore = "complete native shield proof and RocksDB admission"]
    fn complete_shield_authorizes_proves_and_reopens() {
        run_complete_shield(false, None);
    }

    #[test]
    #[ignore = "complete native shield through the token engine and RocksDB"]
    fn complete_shield_through_token_engine() {
        run_complete_shield(true, None);
    }

    #[test]
    #[ignore = "requires native worker; complete shield through the engine and RocksDB recovery"]
    fn complete_shield_with_worker() {
        use quil_lattice_ct::confidential::relation::backend::worker_client::WorkerVerifier;
        let path = std::env::var("QUIL_AMOUNT_WORKER_PATH").expect("native worker path");
        let worker = WorkerVerifier::from_test_env(path.into()).unwrap();
        run_complete_shield(true, Some(worker));
    }

    fn run_complete_shield(
        engine_route: bool,
        worker: Option<
            quil_lattice_ct::confidential::relation::backend::worker_client::WorkerVerifier,
        >,
    ) {
        use pqcrypto_ntruprime::sntrup761;
        use pqcrypto_traits::kem::{PublicKey as _, SecretKey as _};
        use quil_lattice_ct::confidential::{
            address::RecipientAddress,
            memo::{create_output, open_output},
            relation::membership::RecipientSecret,
            transfer::TARGET_TRANSACTION_BYTES,
        };
        let started = std::time::Instant::now();
        let directory = tempfile::tempdir().unwrap();
        let state = disk_state(directory.path());
        let network = [21; 32];
        let application = if engine_route {
            crate::domains::QUIL_TOKEN
        } else {
            [22; 32]
        };
        let context = parameter_context(&network, &application);
        let public = quil_crypto::Ed448Signer::derive_public(&[23; 57]).unwrap();
        let signer = quil_crypto::Ed448Signer::from_bytes(&[23; 57], &public).unwrap();
        let tree = legacy_migration::create_transparent_coin_tree(
            &legacy_migration::TransparentCoin {
                owner_address: quil_crypto::poseidon::hash_bytes_to_32(&public).unwrap(),
                amount: u128::MAX,
            },
            &legacy_migration::transparent_type_hash(&application).unwrap(),
            &[24; 32],
        )
        .unwrap();
        let source = materialize::coin_content_address(&tree).unwrap();
        let disc = vertex_adds_discriminator().unwrap();
        state
            .set(
                &application,
                &source,
                &disc,
                1,
                quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap(),
            )
            .unwrap();
        state.commit().unwrap();
        state.abort();
        state.crdt().commit(1).unwrap();
        let amounts = [u128::MAX - 258, 256];
        let mut recipients = Vec::new();
        let mut created = Vec::new();
        for (i, amount) in amounts.iter().enumerate() {
            let recipient = RecipientSecret::from_seed(&context, &[25 + i as u8; 32]);
            let (public, secret) = sntrup761::keypair();
            let address = RecipientAddress::new(&context, &recipient, public.as_bytes()).unwrap();
            created.push(create_output(&context, &address, *amount).unwrap());
            recipients.push((recipient, secret));
        }
        let statement = ShieldStatement {
            network,
            application,
            transparent_address: source,
            owner_public_key: public.try_into().unwrap(),
            amount: u128::MAX,
            fee: 2,
            outputs: created.iter().map(|o| o.output.clone()).collect(),
        };
        let openings: Vec<_> = amounts
            .iter()
            .zip(&created)
            .map(|(&a, o)| (a, &o.opening))
            .collect();
        let relation = statement.private_relation(&openings, 2).unwrap();
        let signature = signer
            .sign(&statement.context_bytes().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let budget = NativeBudget {
            max_native_bytes: 1024 * 1024 * 1024,
        };
        let proof = native::prove(&relation, budget).unwrap();
        drop(relation);
        let proof_bytes = proof.len();
        let encoded = Shield {
            statement,
            signature,
            proof,
        }
        .encode()
        .unwrap();
        assert!(encoded.len() < TARGET_TRANSACTION_BYTES);
        let limits = SnapshotLimits {
            max_coins: 8,
            max_depth: 3,
            max_nodes: 24,
        };
        let consumed = |state: &HypergraphState| {
            crate::token_intrinsic::global_commit::is_consumed(
                state,
                &application,
                &spent_check::key_image_spent_address(&source).unwrap(),
            )
            .unwrap()
        };
        let tp = crate::token_engine::TYPE_LATTICE_SHIELD;
        let output_addresses: Vec<[u8; 32]> = if engine_route {
            use crate::{
                engines::{ExecutionMode, TokenExecutionEngine},
                message_envelope::CanonicalMessageRequest,
                token_intrinsic::dispatch::TokenPolicy,
            };
            use quil_lattice_ct::confidential::transfer::CompileLimits;
            use quil_types::execution::ShardExecutionEngine;
            let stubs = crate::testing::NoopExecutionCrypto::new();
            let make_engine = |native_budget| {
                let engine = TokenExecutionEngine::new_with_state(
                    ExecutionMode::Global,
                    Arc::new(NoopInclusionProver),
                    state.crdt().clone(),
                    stubs.key_manager.clone(),
                    stubs.clock_store.clone(),
                )
                .with_token_proofs(TokenPolicy {
                    network,
                    limits: CompileLimits {
                        max_inputs: 2,
                        max_outputs: 2,
                        max_depth: 3,
                    },
                    snapshots: limits,
                    native_budget,
                })
                .unwrap();
                match &worker {
                    Some(worker) => engine.with_token_worker(worker.clone()).unwrap(),
                    None => engine,
                }
            };
            let message = CanonicalMessageRequest {
                inner_type_prefix: crate::token_engine::TYPE_LATTICE_SHIELD,
                inner_bytes: encoded.clone(),
            }
            .to_canonical_bytes()
            .unwrap();
            let unavailable = make_engine(NativeBudget {
                max_native_bytes: 0,
            });
            assert!(matches!(
                unavailable.process_message(
                    2,
                    &num_bigint::BigInt::from(0),
                    &application,
                    &message
                ),
                Err(QuilError::ExecutionUnavailable(_))
            ));
            assert!(roots::read_current(&state, &network, &application)
                .unwrap()
                .is_none());
            assert!(!consumed(&state));
            let engine = make_engine(budget);
            assert!(engine.validate_message(2, &[99; 32], &message).is_err());
            engine.validate_message(2, &application, &message).unwrap();
            engine
                .process_message(2, &num_bigint::BigInt::from(0), &application, &message)
                .unwrap();
            let root = roots::read_current(&state, &network, &application)
                .unwrap()
                .unwrap();
            // Engine-level replay is a deterministic rejected operation, with no
            // changed root or newly materialized output.
            engine
                .process_message(2, &num_bigint::BigInt::from(0), &application, &message)
                .unwrap_err();
            assert_eq!(
                roots::read_current(&state, &network, &application).unwrap(),
                Some(root.clone())
            );
            let _ = root;
            created
                .iter()
                .map(|o| state::coin_identity(&context, 2, &o.output).unwrap().0)
                .collect()
        } else {
            let clock = crate::testing::NoopClockStore;
            let at = |frame: u64| quil_types::execution::FrameExecutionContext {
                frame_number: frame,
                finalized_global_frame: Some(frame - 1),
                shard: quil_types::execution::ShardPath::WHOLE,
                venue: None,
                pomw_basis: None,
            };
            let compile = quil_lattice_ct::confidential::transfer::CompileLimits {
                max_inputs: 1,
                max_outputs: 2,
                max_depth: 1,
            };
            let verify = |budget| {
                crate::token_intrinsic::commit_verify::verify_for_commit(
                    &state,
                    &clock,
                    at(2),
                    &network,
                    &application,
                    tp,
                    &encoded,
                    compile,
                    budget,
                    worker.as_ref(),
                )
            };
            // Verification writes nothing and decides nothing.
            let checkpoint = state.changeset_len();
            verify(budget).unwrap();
            assert_eq!(state.changeset_len(), checkpoint);
            assert!(!consumed(&state));
            // A snapshot budget too small to place the outputs fails the
            // commit; the caller rolls its changeset back, as the engine does.
            let too_small = SnapshotLimits {
                max_coins: 1,
                ..limits
            };
            assert!(crate::token_intrinsic::commit_apply::commit_and_place(
                &state,
                2,
                &network,
                &application,
                tp,
                &encoded,
                too_small
            )
            .is_err());
            state.rollback_to(checkpoint);
            assert!(!consumed(&state));
            crate::token_intrinsic::commit_apply::commit_and_place(
                &state,
                2,
                &network,
                &application,
                tp,
                &encoded,
                limits,
            )
            .unwrap()
        };
        assert_eq!(output_addresses.len(), 2);
        let root = roots::read_current(&state, &network, &application)
            .unwrap()
            .unwrap();
        // The legacy source is consumed once, in GLOBAL, so the same coin
        // cannot be shielded again — by this operation or another.
        assert!(consumed(&state));
        assert!(crate::token_intrinsic::commit_apply::commit_and_place(
            &state,
            3,
            &network,
            &application,
            tp,
            &encoded,
            limits
        )
        .is_err());
        state.commit().unwrap();
        state.abort();
        state.crdt().commit(2).unwrap();
        drop(state);
        let state = disk_state(directory.path());
        assert_eq!(
            roots::read_current(&state, &network, &application).unwrap(),
            Some(root)
        );
        assert!(crate::token_intrinsic::commit_apply::commit_and_place(
            &state,
            4,
            &network,
            &application,
            tp,
            &encoded,
            limits
        )
        .is_err());
        assert!(consumed(&state));
        for (i, address) in output_addresses.iter().enumerate() {
            let blob = state.get(&application, address, &disc).unwrap().unwrap();
            let tree = quil_tries::VectorCommitmentTree {
                root: quil_tries::deserialize_go_tree(&blob).unwrap(),
            };
            let coin = state::read_coin(&tree, &context).unwrap().unwrap();
            let (recipient, secret) = &recipients[i];
            assert_eq!(
                open_output(&context, secret.as_bytes(), recipient, &coin.output)
                    .unwrap()
                    .amount,
                amounts[i]
            );
        }
        if let Ok(path) = std::env::var("QUIL_TEST_TRANSACTION_PATH") {
            std::fs::write(path, &encoded).unwrap();
        }
        eprintln!("shield_complete native_verified=true authorized=true rocksdb_reopened=true recipients_recovered=2 legacy_replay_rejected=true engine_route={} bytes={} proof_bytes={} seconds={:.3}",
            engine_route, encoded.len(), proof_bytes, started.elapsed().as_secs_f64());
    }

    #[test]
    fn shield_authorization_checks_source_value_owner_context_and_shared_spend() {
        let state = HypergraphState::new(Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_hypergraph::testing::MemStore::new()),
            Arc::new(NoopInclusionProver),
        )));
        let network = [1; 32];
        let application = [2; 32];
        let public = quil_crypto::Ed448Signer::derive_public(&[3; 57]).unwrap();
        let signer = quil_crypto::Ed448Signer::from_bytes(&[3; 57], &public).unwrap();
        let owner = quil_crypto::poseidon::hash_bytes_to_32(&public).unwrap();
        let tree = legacy_migration::create_transparent_coin_tree(
            &legacy_migration::TransparentCoin {
                owner_address: owner,
                amount: 12,
            },
            &legacy_migration::transparent_type_hash(&application).unwrap(),
            &[4; 32],
        )
        .unwrap();
        let address = materialize::coin_content_address(&tree).unwrap();
        let disc = vertex_adds_discriminator().unwrap();
        state
            .set(
                &application,
                &address,
                &disc,
                1,
                quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap(),
            )
            .unwrap();
        let context = parameter_context(&network, &application);
        let key = CommitmentKey::derive(&context);
        let opening = AmountOpening::from_seed(&context, &[5; 32]);
        let statement = ShieldStatement {
            network,
            application,
            transparent_address: address,
            owner_public_key: public.try_into().unwrap(),
            amount: 12,
            fee: 1,
            outputs: vec![Output {
                commitment: key.commit(11, &opening),
                owner: [6; IDENTITY_BYTES],
                memo: [7; MEMO_BYTES],
            }],
        };
        let signature = signer
            .sign(&statement.context_bytes().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        // Authorization-only fixture; no valid native proof or opaque verified value.
        let shield = Shield {
            statement,
            signature,
            proof: Vec::new(),
        };
        assert!(check_source(&state, &shield.statement).is_ok());
        assert!(check_authorization(&AnyShield::Single(shield.clone())).is_ok());
        // A validly authorized statement with a local zero submission budget
        // is unavailable verification, not an invalid transaction verdict.
        let mut submitted = shield.clone();
        submitted.proof = vec![0; 40];
        submitted.proof[..8].copy_from_slice(b"QPF6\0\0\0\0");
        let encoded = submitted.encode().unwrap();
        let clock = crate::testing::NoopClockStore;
        let at = quil_types::execution::FrameExecutionContext {
            frame_number: 2,
            finalized_global_frame: Some(1),
            shard: quil_types::execution::ShardPath::WHOLE,
            venue: None,
            pomw_basis: None,
        };
        let tp = crate::token_engine::TYPE_LATTICE_SHIELD;
        let compile = quil_lattice_ct::confidential::transfer::CompileLimits {
            max_inputs: 1,
            max_outputs: 1,
            max_depth: 1,
        };
        let exhausted = NativeBudget {
            max_native_bytes: 0,
        };
        let verify = |bytes: &[u8]| {
            crate::token_intrinsic::commit_verify::verify_for_commit(
                &state,
                &clock,
                at,
                &network,
                &application,
                tp,
                bytes,
                compile,
                exhausted,
                None,
            )
        };
        assert!(matches!(
            verify(&encoded),
            Err(QuilError::ExecutionUnavailable(_))
        ));
        submitted.signature[0] ^= 1;
        assert!(matches!(
            verify(&submitted.encode().unwrap()),
            Err(QuilError::InvalidArgument(_))
        ));
        let before = state.changeset_len();
        let mut changed = shield.clone();
        changed.statement.amount += 1;
        assert!(check_source(&state, &changed.statement).is_err());
        assert!(check_authorization(&AnyShield::Single(changed.clone())).is_err());
        changed = shield.clone();
        changed.statement.owner_public_key[0] ^= 1;
        assert!(check_source(&state, &changed.statement).is_err());
        changed = shield.clone();
        changed.statement.outputs[0].memo[0] ^= 1;
        assert!(check_authorization(&AnyShield::Single(changed.clone())).is_err());
        changed = shield.clone();
        changed.statement.network[0] ^= 1;
        assert!(check_authorization(&AnyShield::Single(changed.clone())).is_err());
        assert_eq!(state.changeset_len(), before);
        // Spending the legacy coin is decided once, by the global commit:
        // the source stays valid to check, and the second shield of it is
        // refused there rather than by a marker this shard wrote.
        assert_eq!(state.changeset_len(), before);
        let entry = crate::token_intrinsic::spend_entries::spend_entry(
            &network,
            &application,
            tp,
            &encoded,
            2,
        )
        .unwrap();
        assert_eq!(
            entry.consumptions,
            vec![spent_check::key_image_spent_address(&address).unwrap()]
        );
        assert!(matches!(
            crate::token_intrinsic::global_commit::commit_entry(
                &state,
                2,
                &application,
                &entry,
                quil_types::execution::ShardPath::WHOLE
            )
            .unwrap(),
            crate::token_intrinsic::global_commit::Outcome::Committed { .. }
        ));
        assert!(check_source(&state, &shield.statement).is_ok());
        let mut other = shield.clone();
        other.proof = vec![0; 40];
        other.proof[..8].copy_from_slice(b"QPF6\0\0\0\0");
        other.statement.outputs[0].memo[0] ^= 1;
        let entry = crate::token_intrinsic::spend_entries::spend_entry(
            &network,
            &application,
            tp,
            &other.encode().unwrap(),
            3,
        )
        .unwrap();
        assert_eq!(
            crate::token_intrinsic::global_commit::commit_entry(
                &state,
                3,
                &application,
                &entry,
                quil_types::execution::ShardPath::WHOLE
            )
            .unwrap(),
            crate::token_intrinsic::global_commit::Outcome::Rejected("already consumed")
        );
    }

    /// A batch's sources: each a transparent coin of the signing key (either
    /// owner form), at its listed amount, inside the executing shard; and
    /// before activation a batch is refused while a single shield is checked
    /// as it always was, and held to the shard's range.
    #[test]
    fn batch_sources_are_checked_coin_by_coin_against_the_shard_and_activation() {
        use quil_lattice_ct::confidential::shield::{
            BatchShield, BatchShieldStatement, ShieldSource,
        };
        use quil_types::execution::ShardPath;
        let state = HypergraphState::new(Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_hypergraph::testing::MemStore::new()),
            Arc::new(NoopInclusionProver),
        )));
        let (network, application) = ([1; 32], [2; 32]);
        let public = quil_crypto::Ed448Signer::derive_public(&[3; 57]).unwrap();
        let signer = quil_crypto::Ed448Signer::from_bytes(&[3; 57], &public).unwrap();
        let by_key = quil_crypto::poseidon::hash_bytes_to_32(&public).unwrap();
        let by_peer = quil_crypto::poseidon::hash_bytes_to_32(
            &quil_crypto::peer_id_multihash_from_ed448_pubkey(&public),
        )
        .unwrap();
        let disc = vertex_adds_discriminator().unwrap();
        let place = |owner: [u8; 32], amount: u128, origin: u8| {
            let tree = legacy_migration::create_transparent_coin_tree(
                &legacy_migration::TransparentCoin {
                    owner_address: owner,
                    amount,
                },
                &legacy_migration::transparent_type_hash(&application).unwrap(),
                &[origin; 32],
            )
            .unwrap();
            let address = materialize::coin_content_address(&tree).unwrap();
            state
                .set(
                    &application,
                    &address,
                    &disc,
                    1,
                    quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap(),
                )
                .unwrap();
            ShieldSource { address, amount }
        };
        let mut sources = vec![
            place(by_key, 10, 1),
            place(by_peer, 20, 2),
            place(by_key, 30, 3),
        ];
        sources.sort_by_key(|source| source.address);
        let stranger = place([9; 32], 40, 4);
        let context = parameter_context(&network, &application);
        let opening = AmountOpening::from_seed(&context, &[5; 32]);
        let statement = |sources: Vec<ShieldSource>| BatchShieldStatement {
            network,
            application,
            owner_public_key: public.clone().try_into().unwrap(),
            sources,
            fee: 1,
            outputs: vec![Output {
                commitment: CommitmentKey::derive(&context).commit(59, &opening),
                owner: [6; IDENTITY_BYTES],
                memo: [7; MEMO_BYTES],
            }],
        };
        let shield = |statement: BatchShieldStatement| {
            let signature = signer
                .sign(&statement.context_bytes().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            AnyShield::Batch(BatchShield {
                statement,
                signature,
                proof: Vec::new(),
            })
        };
        let batch = shield(statement(sources.clone()));
        assert!(
            check_sources(&state, ShardPath::WHOLE, true, false, &application, &batch).is_ok(),
            "both owner forms of one key"
        );
        assert!(check_authorization(&batch).is_ok());
        let error = check_sources(&state, ShardPath::WHOLE, false, false, &application, &batch)
            .unwrap_err();
        assert!(error.to_string().contains("not active"), "{error}");
        // A later anchor, past the batch shield frame, takes it.
        assert!(
            super::super::is_refused_only_at_this_anchor(&error),
            "INACTIVE BATCH CONSUMED: {error}"
        );

        // From activation every source must be in the executing shard.
        let first_bit = sources[0].address[0] & 0x80 != 0;
        let one = shield(statement(vec![sources[0]]));
        assert!(check_sources(
            &state,
            ShardPath::from_bits(&[first_bit]),
            true,
            false,
            &application,
            &one
        )
        .is_ok());
        let error = check_sources(
            &state,
            ShardPath::from_bits(&[!first_bit]),
            true,
            false,
            &application,
            &one,
        )
        .unwrap_err();
        assert!(error.to_string().contains("outside this shard"), "{error}");

        // Each source is the signer's, at its listed amount.
        let mut wrong_amount = sources.clone();
        wrong_amount[1].amount += 1;
        assert!(check_sources(
            &state,
            ShardPath::WHOLE,
            true,
            false,
            &application,
            &shield(statement(wrong_amount))
        )
        .is_err());
        let mut foreign = sources.clone();
        foreign.push(stranger);
        foreign.sort_by_key(|source| source.address);
        let error = check_sources(
            &state,
            ShardPath::WHOLE,
            true,
            false,
            &application,
            &shield(statement(foreign)),
        )
        .unwrap_err();
        assert!(error.to_string().contains("owner mismatch"), "{error}");
        let mut missing = sources.clone();
        missing[2].address[31] ^= 1;
        missing.sort_by_key(|source| source.address);
        assert!(check_sources(
            &state,
            ShardPath::WHOLE,
            true,
            false,
            &application,
            &shield(statement(missing))
        )
        .is_err());

        // A signature over another statement does not authorize this one.
        let AnyShield::Batch(mut forged) = batch.clone() else {
            unreachable!()
        };
        forged.statement.fee = 2;
        assert!(check_authorization(&AnyShield::Batch(forged)).is_err());

        // A single shield before activation is held to the shard's range too.
        let single = AnyShield::Single(Shield {
            statement: ShieldStatement {
                network,
                application,
                transparent_address: sources[0].address,
                owner_public_key: public.clone().try_into().unwrap(),
                amount: sources[0].amount,
                fee: 1,
                outputs: statement(Vec::new()).outputs,
            },
            signature: [0; 114],
            proof: Vec::new(),
        });
        assert!(check_sources(
            &state,
            ShardPath::from_bits(&[first_bit]),
            false,
            false,
            &application,
            &single
        )
        .is_ok());
        let error = check_sources(
            &state,
            ShardPath::from_bits(&[!first_bit]),
            false,
            false,
            &application,
            &single,
        )
        .unwrap_err();
        assert!(error.to_string().contains("outside this shard"), "{error}");
    }

    /// A single shield of its key's legacy coin, judged by [`check_sources`]
    /// at GLOBAL anchor `anchor` under mainnet's batch shield frame, in a
    /// shard whose range does not hold the coin: on an archive, whose store
    /// holds every shard and so the coin, and on a member, whose store holds
    /// only its own shard. Both must decide alike, refusing it for its range.
    fn assert_out_of_shard_source_judged_alike(anchor: u64) {
        use super::super::global_commit::{
            batch_shields_active, set_batch_shield_frame_for_thread, MAINNET_BATCH_SHIELD_FRAME,
        };
        use quil_types::execution::ShardPath;
        set_batch_shield_frame_for_thread(Some(MAINNET_BATCH_SHIELD_FRAME));
        let active = batch_shields_active(Some(anchor));
        set_batch_shield_frame_for_thread(None);
        assert_eq!(
            active,
            anchor >= 864_000,
            "batch shields active at {anchor}"
        );
        let store = || {
            HypergraphState::new(Arc::new(quil_hypergraph::HypergraphCrdt::new(
                Arc::new(quil_hypergraph::testing::MemStore::new()),
                Arc::new(NoopInclusionProver),
            )))
        };
        let (archive, member) = (store(), store());
        let (network, application) = ([1; 32], [2; 32]);
        let public = quil_crypto::Ed448Signer::derive_public(&[3; 57]).unwrap();
        let tree = legacy_migration::create_transparent_coin_tree(
            &legacy_migration::TransparentCoin {
                owner_address: quil_crypto::poseidon::hash_bytes_to_32(&public).unwrap(),
                amount: 10,
            },
            &legacy_migration::transparent_type_hash(&application).unwrap(),
            &[1; 32],
        )
        .unwrap();
        let address = materialize::coin_content_address(&tree).unwrap();
        archive
            .set(
                &application,
                &address,
                &vertex_adds_discriminator().unwrap(),
                1,
                quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap(),
            )
            .unwrap();
        let shield = AnyShield::Single(Shield {
            statement: ShieldStatement {
                network,
                application,
                transparent_address: address,
                owner_public_key: public.try_into().unwrap(),
                amount: 10,
                fee: 1,
                outputs: Vec::new(),
            },
            signature: [0; 114],
            proof: Vec::new(),
        });
        let elsewhere = address[0] & 0x80 == 0;
        let judge = |state: &HypergraphState| {
            check_sources(
                state,
                ShardPath::from_bits(&[elsewhere]),
                active,
                false,
                &application,
                &shield,
            )
            .map_err(|error| error.to_string())
        };
        let (on_archive, on_member) = (judge(&archive), judge(&member));
        assert_eq!(
            on_archive, on_member,
            "ARCHIVE AND MEMBER DIVERGE at anchor {anchor}: an archive holding the coin \
             decides {on_archive:?}, a member holding only its shard {on_member:?}"
        );
        let error = on_archive.unwrap_err();
        assert!(error.contains("outside this shard"), "{error}");
    }

    /// Below the batch shield frame, a source outside the executing shard is
    /// refused alike on an archive and a member.
    #[test]
    fn an_out_of_shard_source_is_judged_alike_at_anchor_863999() {
        assert_out_of_shard_source_judged_alike(863_999);
    }

    /// From the batch shield frame, likewise.
    #[test]
    fn an_out_of_shard_source_is_judged_alike_at_anchor_864000() {
        assert_out_of_shard_source_judged_alike(864_000);
    }

    /// A migrated coin's owner leaf is its holder's address shifted one byte
    /// (`legacy_migration::migrated_owner`). Before the migrated owner frame
    /// a source is matched against the signing key's addresses themselves, so
    /// such a coin is refused; from it, against their migrated form, for both
    /// owner forms, while another key's coin is still refused.
    #[test]
    fn migrated_owners_are_matched_in_their_stored_form_from_activation() {
        use quil_types::execution::ShardPath;
        let state = HypergraphState::new(Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_hypergraph::testing::MemStore::new()),
            Arc::new(NoopInclusionProver),
        )));
        let (network, application) = ([1; 32], [2; 32]);
        let public = quil_crypto::Ed448Signer::derive_public(&[3; 57]).unwrap();
        let by_key = quil_crypto::poseidon::hash_bytes_to_32(&public).unwrap();
        let by_peer = quil_crypto::poseidon::hash_bytes_to_32(
            &quil_crypto::peer_id_multihash_from_ed448_pubkey(&public),
        )
        .unwrap();
        let disc = vertex_adds_discriminator().unwrap();
        let place = |owner: [u8; 32], amount: u128, origin: u8| {
            let tree = legacy_migration::create_transparent_coin_tree(
                &legacy_migration::TransparentCoin {
                    owner_address: owner,
                    amount,
                },
                &legacy_migration::transparent_type_hash(&application).unwrap(),
                &[origin; 32],
            )
            .unwrap();
            let address = materialize::coin_content_address(&tree).unwrap();
            state
                .set(
                    &application,
                    &address,
                    &disc,
                    1,
                    quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap(),
                )
                .unwrap();
            address
        };
        let check = |address: [u8; 32], amount: u128, migrated_owners: bool| {
            let shield = AnyShield::Single(Shield {
                statement: ShieldStatement {
                    network,
                    application,
                    transparent_address: address,
                    owner_public_key: public.clone().try_into().unwrap(),
                    amount,
                    fee: 1,
                    outputs: Vec::new(),
                },
                signature: [0; 114],
                proof: Vec::new(),
            });
            check_sources(
                &state,
                ShardPath::WHOLE,
                false,
                migrated_owners,
                &application,
                &shield,
            )
        };
        let mismatch = |result: Result<()>| {
            let error = result.unwrap_err();
            assert!(error.to_string().contains("owner mismatch"), "{error}");
            assert!(
                !super::super::is_refused_only_at_this_anchor(&error),
                "FOREIGN OWNER KEPT: {error}"
            );
        };

        let by_key_coin = place(legacy_migration::migrated_owner(&by_key), 10, 1);
        let by_peer_coin = place(legacy_migration::migrated_owner(&by_peer), 20, 2);
        for (address, amount) in [(by_key_coin, 10), (by_peer_coin, 20)] {
            // Refused only before the migrated owner frame: a later anchor
            // takes it.
            let early = check(address, amount, false).unwrap_err();
            assert!(
                super::super::is_refused_only_at_this_anchor(&early),
                "MIGRATED OWNER CONSUMED: {early}"
            );
            assert!(check(address, amount, true).is_ok());
        }
        let unshifted = place(by_key, 30, 3);
        assert!(
            check(unshifted, 30, false).is_ok(),
            "before the frame, as it always was"
        );
        mismatch(check(unshifted, 30, true));
        let stranger = place(legacy_migration::migrated_owner(&[9; 32]), 40, 4);
        mismatch(check(stranger, 40, true));
        mismatch(check(stranger, 40, false));
    }

    /// A real batch: three legacy coins of one key (both owner forms) proven
    /// as one issuance, refused before the batch shield frame, verified after
    /// it, relayed as one entry of three consumptions and committed whole.
    #[test]
    #[ignore = "native batch shield proof"]
    fn complete_batch_shield_verifies_relays_and_commits() {
        use crate::token_intrinsic::global_commit;
        use pqcrypto_ntruprime::sntrup761;
        use pqcrypto_traits::kem::{PublicKey as _, SecretKey as _};
        use quil_lattice_ct::confidential::{
            address::RecipientAddress,
            memo::{create_output, open_output},
            relation::membership::RecipientSecret,
            shield::{BatchShield, BatchShieldStatement, ShieldSource},
        };
        let directory = tempfile::tempdir().unwrap();
        let state = disk_state(directory.path());
        let (network, application) = ([31; 32], [32; 32]);
        let context = parameter_context(&network, &application);
        let public = quil_crypto::Ed448Signer::derive_public(&[33; 57]).unwrap();
        let signer = quil_crypto::Ed448Signer::from_bytes(&[33; 57], &public).unwrap();
        let by_key = quil_crypto::poseidon::hash_bytes_to_32(&public).unwrap();
        let by_peer = quil_crypto::poseidon::hash_bytes_to_32(
            &quil_crypto::peer_id_multihash_from_ed448_pubkey(&public),
        )
        .unwrap();
        let disc = vertex_adds_discriminator().unwrap();
        let mut sources = Vec::new();
        for (i, (owner, amount)) in [(by_key, 1_000u128), (by_peer, 2_000), (by_key, 3_000)]
            .into_iter()
            .enumerate()
        {
            let tree = legacy_migration::create_transparent_coin_tree(
                &legacy_migration::TransparentCoin {
                    owner_address: owner,
                    amount,
                },
                &legacy_migration::transparent_type_hash(&application).unwrap(),
                &[34 + i as u8; 32],
            )
            .unwrap();
            let address = materialize::coin_content_address(&tree).unwrap();
            state
                .set(
                    &application,
                    &address,
                    &disc,
                    1,
                    quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap(),
                )
                .unwrap();
            sources.push(ShieldSource { address, amount });
        }
        sources.sort_by_key(|source| source.address);
        state.commit().unwrap();
        state.abort();
        state.crdt().commit(1).unwrap();

        let recipient = RecipientSecret::from_seed(&context, &[40; 32]);
        let (kem_public, kem_secret) = sntrup761::keypair();
        let address = RecipientAddress::new(&context, &recipient, kem_public.as_bytes()).unwrap();
        let fee = 6;
        let created = create_output(&context, &address, 6_000 - fee).unwrap();
        let statement = BatchShieldStatement {
            network,
            application,
            owner_public_key: public.clone().try_into().unwrap(),
            sources: sources.clone(),
            fee,
            outputs: vec![created.output.clone()],
        };
        let relation = statement
            .private_relation(&[(6_000 - fee, &created.opening)], 1)
            .unwrap();
        let signature = signer
            .sign(&statement.context_bytes().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let budget = NativeBudget {
            max_native_bytes: 1024 * 1024 * 1024,
        };
        let started = std::time::Instant::now();
        let proof = native::prove(&relation, budget).unwrap();
        let proving = started.elapsed();
        drop(relation);
        let encoded = BatchShield {
            statement,
            signature,
            proof,
        }
        .encode()
        .unwrap();

        global_commit::set_batch_shield_frame_for_thread(Some(10));
        let clock = crate::testing::NoopClockStore;
        let tp = crate::token_engine::TYPE_LATTICE_SHIELD;
        let compile = quil_lattice_ct::confidential::transfer::CompileLimits {
            max_inputs: 1,
            max_outputs: 1,
            max_depth: 1,
        };
        let at = |anchor: u64| quil_types::execution::FrameExecutionContext {
            frame_number: 2,
            finalized_global_frame: Some(anchor),
            shard: quil_types::execution::ShardPath::WHOLE,
            venue: None,
            pomw_basis: None,
        };
        let verify = |anchor| {
            crate::token_intrinsic::commit_verify::verify_for_commit(
                &state,
                &clock,
                at(anchor),
                &network,
                &application,
                tp,
                &encoded,
                compile,
                budget,
                None,
            )
        };
        let error = verify(9).unwrap_err();
        assert!(error.to_string().contains("not active"), "{error}");
        let started = std::time::Instant::now();
        verify(10).unwrap();
        let verifying = started.elapsed();

        let entry = crate::token_intrinsic::spend_entries::spend_entry(
            &network,
            &application,
            tp,
            &encoded,
            2,
        )
        .unwrap();
        assert_eq!(entry.consumptions.len(), 3);
        let relayed = global_commit::SpendEntry::decode_at(&entry.encode().unwrap(), 11).unwrap();
        assert!(matches!(
            global_commit::commit_entry(
                &state,
                11,
                &application,
                &relayed,
                quil_types::execution::ShardPath::WHOLE
            )
            .unwrap(),
            global_commit::Outcome::Committed { .. }
        ));
        for source in &sources {
            let marker = spent_check::key_image_spent_address(&source.address).unwrap();
            assert!(global_commit::is_consumed(&state, &application, &marker).unwrap());
        }
        let opened =
            open_output(&context, kem_secret.as_bytes(), &recipient, &created.output).unwrap();
        assert_eq!(opened.amount, 6_000 - fee);
        global_commit::set_batch_shield_frame_for_thread(None);
        eprintln!(
            "batch shield of 3: {} bytes, proving {:.1}s, verifying {:.1}s",
            encoded.len(),
            proving.as_secs_f64(),
            verifying.as_secs_f64()
        );
    }
}
