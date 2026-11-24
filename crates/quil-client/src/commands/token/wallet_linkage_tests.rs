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

/// A wallet that printed its `q-onion-key` address (every earlier release
/// did) moves to an address of its own, and the coins paid to the earlier
/// address still list, spend and recover from escrow: none is lost.
#[test]
fn a_coin_paid_to_the_earlier_address_lists_and_spends_after_the_move() {
    use quil_lattice_ct::confidential::{
        coin_tree::{CoinRecord, CoinTree},
        memo::{create_output, EscrowRecoveryMemo},
        transfer::CompileLimits,
    };
    let directory = tempfile::tempdir().unwrap();
    let key_manager = keystore(directory.path());
    key_manager.create_agreement_key("q-onion-key", 9).unwrap();
    let tc = context(directory.path(), key_manager.clone());
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let application = quil_execution::domains::QUIL_TOKEN;
    // The wallet as an earlier release loaded it: from q-onion-key.
    let earlier = RecipientWallet::from_keys(
        &network,
        &application,
        &key_manager
            .get_public_key_bytes_by_id("q-onion-key")
            .unwrap(),
        Zeroizing::new(
            key_manager
                .get_secret_key_bytes_by_id("q-onion-key")
                .unwrap(),
        ),
    )
    .unwrap();
    let wallet = RecipientWallet::load(&tc, &network, &application).unwrap();
    assert_ne!(
        wallet.address(),
        earlier.address(),
        "premise: the wallet moved to an address of its own"
    );
    let payee = {
        let keys = sntrup761::Sntrup761KeyPair::generate();
        RecipientWallet::from_keys(
            &network,
            &application,
            &keys.public,
            Zeroizing::new(keys.secret),
        )
        .unwrap()
    };
    // One coin paid to the earlier address, one to the new.
    let outputs: Vec<_> = [(earlier.address(), 7u128), (wallet.address(), 5)]
        .iter()
        .map(|(address, amount)| {
            create_output(&wallet.context, address, *amount)
                .unwrap()
                .output
        })
        .collect();
    let records: Vec<_> = outputs
        .iter()
        .enumerate()
        .map(|(i, output)| CoinRecord {
            address: [i as u8 + 1; 32],
            owner: output.owner,
            commitment: output.commitment.clone(),
            position: i as u64,
        })
        .collect();
    let page: Vec<_> = records
        .iter()
        .zip(&outputs)
        .map(|(record, output)| (record.address, output.clone()))
        .collect();
    println!("REACH wallet-onion-link earlier-coin");
    // Listed: the scan behind balance, spend and merge opens both.
    let (listed, mismatched) = wallet.recover_page(page).unwrap();
    assert!(mismatched.is_empty());
    let amounts: Vec<u128> = listed.iter().map(|coin| *coin.amount).collect();
    assert_eq!(
        amounts,
        [7, 5],
        "LOST: the scan lists {amounts:?}, not the coin paid to the earlier address"
    );
    assert!(
        wallet.owns(&outputs[0]),
        "LOST: the earlier coin is not owned"
    );
    // Spent: both coins fund one transfer, its change to the new address.
    let tree = CoinTree::build(&wallet.context, &records, 1, 8).unwrap();
    let root = tree.root_at_depth(1).unwrap();
    let paths: Vec<_> = records
        .iter()
        .map(|record| tree.auth_path(&record.address, 1).unwrap())
        .collect();
    let coins: Vec<_> = records
        .iter()
        .zip(&outputs)
        .map(|(record, output)| (record.address, output))
        .collect();
    let limits = CompileLimits {
        max_inputs: 2,
        max_outputs: 2,
        max_depth: 1,
    };
    let (statement, relation) = wallet
        .prepare_transfer(
            &coins,
            &root,
            &paths,
            &[(payee.address(), 9), (wallet.address(), 2)],
            1,
            limits,
        )
        .unwrap_or_else(|e| panic!("LOST: the earlier coin does not spend: {e:#}"));
    assert!(relation.validate_local_witness());
    assert_eq!(payee.open(&statement.outputs[0]).unwrap().amount, 9);
    assert_eq!(wallet.open(&statement.outputs[1]).unwrap().amount, 2);
    assert!(
        earlier.open(&statement.outputs[1]).is_err(),
        "the change goes to the new address"
    );
    // Recovered from escrow: a memo sealed to the earlier address opens.
    let escrowed = wallet
        .open_escrow(
            &outputs[0].commitment,
            &EscrowRecoveryMemo {
                owner: outputs[0].owner,
                ciphertext: outputs[0].memo,
            },
        )
        .unwrap_or_else(|e| panic!("LOST: an escrow to the earlier address: {e:?}"));
    assert_eq!(escrowed.amount(), 7);
    // The move is kept: the next run loads the same wallet.
    let again = RecipientWallet::load(&tc, &network, &application).unwrap();
    assert_eq!(again.address(), wallet.address());
}

/// A keystore holding the `q-onion-key` of earlier releases, where
/// qclient cannot create `q-wallet-key` (it cannot write the keystore:
/// here a directory stands where its lock goes, as a read-only mount
/// refuses the write), still lists and spends the coins of that key, as
/// earlier releases did; it prints no address, since the only one it has
/// names the node, and says why; the keystore is left as it was.
#[test]
fn a_keystore_it_cannot_write_still_lists_and_spends_its_earlier_coins() {
    use quil_lattice_ct::confidential::{
        coin_tree::{CoinRecord, CoinTree},
        memo::create_output,
        transfer::CompileLimits,
    };
    let directory = tempfile::tempdir().unwrap();
    let key_manager = keystore(directory.path());
    key_manager.create_agreement_key("q-onion-key", 9).unwrap();
    std::fs::remove_file(directory.path().join("keys.yml.lock")).unwrap();
    std::fs::create_dir(directory.path().join("keys.yml.lock")).unwrap();
    assert!(
        key_manager.create_agreement_key("q-probe-key", 4).is_err(),
        "premise: the keystore cannot be written"
    );
    let before = std::fs::read(directory.path().join("keys.yml")).unwrap();
    let tc = context(directory.path(), key_manager.clone());
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let application = quil_execution::domains::QUIL_TOKEN;
    let earlier = RecipientWallet::from_keys(
        &network,
        &application,
        &key_manager
            .get_public_key_bytes_by_id("q-onion-key")
            .unwrap(),
        Zeroizing::new(
            key_manager
                .get_secret_key_bytes_by_id("q-onion-key")
                .unwrap(),
        ),
    )
    .unwrap();
    let wallet = RecipientWallet::load(&tc, &network, &application).unwrap_or_else(|e| {
        panic!(
            "REFUSED: a keystore qclient cannot write refuses the wallet of its earlier \
             key, whose coins earlier releases listed and spent: {e:#}"
        )
    });
    println!("REACH wallet-onion-link unwritable");
    // Listed: a coin paid to the earlier address opens.
    let output = create_output(&wallet.context, earlier.address(), 7)
        .unwrap()
        .output;
    let record = CoinRecord {
        address: [1; 32],
        owner: output.owner,
        commitment: output.commitment.clone(),
        position: 0,
    };
    let (listed, _) = wallet
        .recover_page(vec![(record.address, output.clone())])
        .unwrap();
    let amounts: Vec<u128> = listed.iter().map(|coin| *coin.amount).collect();
    assert_eq!(amounts, [7], "REFUSED: the earlier coin does not list");
    // Spent: it funds a transfer, its change back to the earlier key.
    let payee = {
        let keys = sntrup761::Sntrup761KeyPair::generate();
        RecipientWallet::from_keys(
            &network,
            &application,
            &keys.public,
            Zeroizing::new(keys.secret),
        )
        .unwrap()
    };
    let tree = CoinTree::build(&wallet.context, std::slice::from_ref(&record), 1, 8).unwrap();
    let root = tree.root_at_depth(1).unwrap();
    let path = tree.auth_path(&record.address, 1).unwrap();
    let (statement, relation) = wallet
        .prepare_transfer(
            &[(record.address, &output)],
            &root,
            &[path],
            &[(payee.address(), 5), (wallet.address(), 1)],
            1,
            CompileLimits {
                max_inputs: 1,
                max_outputs: 2,
                max_depth: 1,
            },
        )
        .unwrap_or_else(|e| panic!("REFUSED: the earlier coin does not spend: {e:#}"));
    assert!(relation.validate_local_witness());
    assert_eq!(payee.open(&statement.outputs[0]).unwrap().amount, 5);
    assert_eq!(earlier.open(&statement.outputs[1]).unwrap().amount, 1);
    // No address is printed: the one it has names the node.
    let refusal = super::run(&tc, &hex::encode(application), false)
        .expect_err("an address naming the node was printed")
        .to_string();
    for named in ["q-wallet-key", "q-onion-key", "names the node"] {
        assert!(refusal.contains(named), "{named} not in: {refusal}");
    }
    assert_eq!(
        std::fs::read(directory.path().join("keys.yml")).unwrap(),
        before,
        "the keystore is left as it was"
    );
}

/// Fails each write of a regular file past `bytes` in this process (EFBIG),
/// as a full disk fails a write, until dropped. Process-wide: nextest runs
/// each test in a process of its own.
#[cfg(unix)]
struct FileSizeLimit(libc::rlimit);

#[cfg(unix)]
impl FileSizeLimit {
    fn set(bytes: u64) -> Self {
        let mut old = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: plain libc calls with valid pointers; a write past the
        // limit then fails with EFBIG instead of raising SIGXFSZ.
        unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            assert_eq!(libc::getrlimit(libc::RLIMIT_FSIZE, &mut old), 0);
            let limit = libc::rlimit {
                rlim_cur: bytes.min(old.rlim_max),
                rlim_max: old.rlim_max,
            };
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
        }
        Self(old)
    }
}

#[cfg(unix)]
impl Drop for FileSizeLimit {
    fn drop(&mut self) {
        // SAFETY: restores the limit read in `set`.
        unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &self.0) };
    }
}

/// qclient takes the keystore lock and makes q-wallet-key, but the save
/// fails (here a file size limit; a full disk alike). The wallet falls
/// back to the earlier key, and no unsaved wallet key stays in the
/// process: a second load on the same keystore (a mint plans, then
/// submits) falls back again and prints no address, never the address of
/// a key lost when the process exits.
#[cfg(unix)]
#[test]
fn a_wallet_key_whose_save_failed_is_never_used() {
    let directory = tempfile::tempdir().unwrap();
    let key_manager = keystore(directory.path());
    key_manager.create_agreement_key("q-onion-key", 9).unwrap();
    let keys_yml = directory.path().join("keys.yml");
    let before = std::fs::read(&keys_yml).unwrap();
    let tc = context(directory.path(), key_manager.clone());
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let application = quil_execution::domains::QUIL_TOKEN;
    let limit = FileSizeLimit::set(before.len() as u64);
    let first = RecipientWallet::load(&tc, &network, &application);
    let second = RecipientWallet::load(&tc, &network, &application);
    drop(limit);
    let first = first.unwrap_or_else(|e| panic!("premise: the first load falls back: {e:#}"));
    assert!(
        first.printable_address().is_err(),
        "premise: the first load could not save q-wallet-key"
    );
    assert_eq!(
        std::fs::read(&keys_yml).unwrap(),
        before,
        "premise: the keystore was not written"
    );
    let second = second.unwrap_or_else(|e| panic!("REFUSED: the second load: {e:#}"));
    if let Ok(address) = second.printable_address() {
        panic!(
            "UNSAVED: a second load printed address {}, of a q-wallet-key the keystore does not \
             hold",
            address_fingerprint(address)
        );
    }
    assert!(
        key_manager
            .public_key_by_id("q-wallet-key")
            .unwrap()
            .is_none(),
        "UNSAVED: the process holds a q-wallet-key the keystore does not"
    );
}

/// A wallet that prints no address (its keystore cannot be written) is
/// named by its fingerprint where it pays itself: a mint's preview and
/// its action-log record never show the address naming its node.
#[cfg(feature = "native-proof")]
#[test]
fn a_wallet_without_an_address_names_itself_by_fingerprint_only() {
    let directory = tempfile::tempdir().unwrap();
    let key_manager = keystore(directory.path());
    key_manager.create_agreement_key("q-onion-key", 9).unwrap();
    std::fs::remove_file(directory.path().join("keys.yml.lock")).unwrap();
    std::fs::create_dir(directory.path().join("keys.yml.lock")).unwrap();
    let tc = context(directory.path(), key_manager);
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet =
        RecipientWallet::load(&tc, &network, &quil_execution::domains::QUIL_TOKEN).unwrap();
    assert!(
        wallet.printable_address().is_err(),
        "premise: this wallet prints no address"
    );
    let named = wallet.own_payee();
    let address = hex::encode(wallet.address().encode());
    assert!(
        !named.contains(&address),
        "PRINTED: a wallet that prints no address showed it as its own payee"
    );
    assert!(
        named.contains(&address_fingerprint(wallet.address())),
        "its fingerprint names it: {named}"
    );
}
