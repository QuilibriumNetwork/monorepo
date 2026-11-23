//! A receive address must not name the node whose keystore prints it.
use super::*;
use std::sync::Arc;

/// A keystore of its own in `directory`, under a test encryption key.
fn keystore(directory: &std::path::Path) -> Arc<quil_keys::FileKeyManager> {
    Arc::new(
        quil_keys::FileKeyManager::new(
            directory.join("keys.yml"),
            &hex::encode([9; 32]),
            "q-prover-key".into(),
            Box::new(quil_crypto::FalconKeyConstructor),
        )
        .unwrap(),
    )
}

/// A qclient context on `key_manager`, whose config names an Ed448 peer key.
fn context(directory: &std::path::Path, key_manager: Arc<quil_keys::FileKeyManager>) -> TokenCtx {
    let seed = [7; 57];
    let mut peer_key = seed.to_vec();
    peer_key.extend_from_slice(&quil_p2p::ed448_identity::derive_public_key(&seed));
    let mut node_config = quil_config::Config::default();
    node_config.p2p.peer_priv_key = hex::encode(peer_key);
    let opts = crate::rpc::ConnectOpts::default();
    TokenCtx {
        node_config,
        config_dir: directory.to_path_buf(),
        key_manager: key_manager.clone(),
        connect_opts: opts.clone(),
        submit_opts: opts,
        submit_key_manager: key_manager,
        submit_config_dir: directory.to_path_buf(),
        submit_identity: Default::default(),
        peer_id_bytes: Vec::new(),
        read_flags: Vec::new(),
        max_fee: u128::MAX,
    }
}

/// Every key the node on `tc`'s keystore publishes about itself, as its
/// peers read them: the onion key of the routing capability in its signed
/// PeerInfo (`routing_capability`, which `peer_info_publisher` publishes,
/// read back as a circuit builder reads it), the Falcon `q-prover-key` that
/// is its peer id, and the Ed448 peer key its KeyRegistry binds to it. A
/// key the keystore lacks is published by no node and left out.
fn published_keys(tc: &TokenCtx) -> Vec<(&'static str, Vec<u8>)> {
    let info = quil_p2p::CanonicalPeerInfo {
        capabilities: vec![quil_rpc::onion_service::routing_capability(&tc.key_manager)],
        ..Default::default()
    };
    let onion = quil_rpc::onion_service::onion_public_key_from_peer_info(&info)
        .unwrap_or_default()
        .to_vec();
    let prover = tc
        .key_manager
        .public_key_by_id("q-prover-key")
        .unwrap()
        .unwrap_or_default();
    let peer_key = hex::decode(&tc.node_config.p2p.peer_priv_key).unwrap();
    let peer = quil_p2p::ed448_identity::derive_public_key(&peer_key[..57].try_into().unwrap());
    [
        ("onion key", onion),
        ("prover key", prover),
        ("peer key", peer),
    ]
    .into_iter()
    .filter(|(_, key)| !key.is_empty())
    .collect()
}

/// The address `token address` prints for `tc`'s wallet, as its holder
/// decodes it: the network and application are public.
fn printed_address(tc: &TokenCtx) -> [u8; quil_lattice_ct::confidential::address::ADDRESS_BYTES] {
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let application = quil_execution::domains::QUIL_TOKEN;
    let wallet = RecipientWallet::load(tc, &network, &application).unwrap();
    let printed = format!("0x{}", hex::encode(wallet.address().encode()));
    parse_recipient(&printed, &parameter_context(&network, &application))
        .unwrap()
        .encode()
}

/// Fails with VULNERABLE when `address` carries any of `published`.
fn assert_names_no_node(address: &[u8], published: &[(&'static str, Vec<u8>)]) {
    println!(
        "REACH wallet-onion-link address={} published={}",
        address.len(),
        published.len()
    );
    for (name, key) in published {
        assert!(
            !address.windows(key.len()).any(|bytes| bytes == &key[..]),
            "VULNERABLE: a receive address carries the {name} its node publishes, so its \
             holder finds the node that holds the wallet"
        );
    }
}

/// A wallet's printed receive address, held by anyone it is given to, must
/// carry no key its node publishes (onion, prover or peer key): matching
/// one names the node (its peer id and addresses) that holds the wallet.
#[test]
fn a_receive_address_does_not_carry_its_nodes_onion_key() {
    let directory = tempfile::tempdir().unwrap();
    let key_manager = keystore(directory.path());
    // The keys a node creates at startup, its onion key among them.
    key_manager.ensure_standard_keys().unwrap();
    let tc = context(directory.path(), key_manager);
    let address = printed_address(&tc);
    let published = published_keys(&tc);
    let names: Vec<_> = published.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names,
        ["onion key", "prover key", "peer key"],
        "premise: the node publishes its three keys"
    );
    assert_eq!(
        published[0].1.len(),
        sntrup761::SNTRUP761_PUBLIC_KEY_LEN,
        "premise: the routing capability carries the onion key"
    );
    assert_names_no_node(&address, &published);
}

/// A keystore holding only `q-onion-key` (an earlier qclient created it,
/// or a node of an earlier release runs on it) gets an address naming no
/// node too, never one from the onion key.
#[test]
fn a_keystore_holding_only_its_onion_key_prints_an_address_naming_no_node() {
    let directory = tempfile::tempdir().unwrap();
    let key_manager = keystore(directory.path());
    key_manager.create_agreement_key("q-onion-key", 9).unwrap();
    for id in ["q-prover-key", "q-wallet-key"] {
        assert!(
            key_manager.public_key_by_id(id).unwrap().is_none(),
            "premise: the keystore holds no {id}"
        );
    }
    let tc = context(directory.path(), key_manager);
    let address = printed_address(&tc);
    let published = published_keys(&tc);
    assert_eq!(
        published[0].1.len(),
        sntrup761::SNTRUP761_PUBLIC_KEY_LEN,
        "premise: the routing capability carries the onion key"
    );
    assert_names_no_node(&address, &published);
}
