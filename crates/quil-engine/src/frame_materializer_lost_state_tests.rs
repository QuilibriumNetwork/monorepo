//! What an archive does once its frames, cursors and prover shard are whole
//! and its application state is gone: the state a store is in when its
//! hypergraph and forest rows were lost and the prover shard, the only one
//! reconciliation repairs, was fetched again.
use super::*;
use quil_execution::hypergraph_state::{vertex_adds_discriminator, HypergraphState};
use quil_execution::token_engine::TYPE_LATTICE_TRANSACTION;
use quil_execution::token_intrinsic::{
    coin_blocks, global_commit,
    scan::{scan_wallet_page, WalletPage},
    spend_entries,
};

const SHIELDED: u8 = 0x70;
const UNSPENT: u8 = 0x71;
/// One draw in 64 at worst falls in a used block: this many all miss it less
/// than once in 10^13 runs.
const DRAWS: usize = 2000;

/// Two archives of one network after the same frame 1, which shields a coin.
/// The second one then loses the application's rows and trees.
struct Archives {
    whole: Rig,
    lost: Rig,
    /// Frame 1's shield: each one made has its own outputs, so its own root.
    shield: Vec<u8>,
    first: GlobalFrame,
    _dirs: [tempfile::TempDir; 2],
}

impl Archives {
    fn new() -> Self {
        let signer = Arc::new(quil_crypto::FalconSigner::generate());
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let [whole, lost] = [&dirs[0], &dirs[1]].map(|dir| {
            std::fs::write(dir.path().join("release"), b"").unwrap();
            let worker = Some(held_worker(dir.path()));
            let fixture = token_fixture_seeded(signer.public_key(), worker, |crdt| {
                legacy_coin_of(SHIELDED, Some(crdt));
                legacy_coin_of(UNSPENT, Some(crdt));
            });
            Rig::over(signer.clone(), fixture)
        });
        let shield = raw(shield_of(SHIELDED));
        let mut first = ancestor_of(&whole, std::slice::from_ref(&shield));
        certify(&mut first, &signer, 0);
        let archives = Self {
            whole,
            lost,
            shield,
            first,
            _dirs: dirs,
        };
        assert_eq!(archives.execute(&archives.first), [(1, 0); 2]);
        archives.lose();
        archives
    }

    /// Executes `frame` on both archives: what each processed and skipped.
    fn execute(&self, frame: &GlobalFrame) -> [(usize, usize); 2] {
        [&self.whole, &self.lost].map(|rig| {
            let outcome = rig.source.materialize(frame).unwrap();
            save(rig.clock.as_ref(), frame);
            (outcome.processed, outcome.skipped)
        })
    }

    fn lose(&self) {
        let crdt = &self.lost.source.hypergraph;
        let store = quil_store::RocksHypergraphStore::new(self.lost.db.inner());
        let shard = quil_hypergraph::shard_key_for_location(&quil_hypergraph::Location {
            app_address: APPLICATION,
            data_address: [0; 32],
        });
        assert!(store.state_shard_keys().unwrap().contains(&shard));
        store.clear_shard_underlying(&shard).unwrap();
        crdt.reset_shard_forest_trees(&APPLICATION).unwrap();
        assert!(!store.state_shard_keys().unwrap().contains(&shard));
        let coin = HypergraphState::new(crdt.clone())
            .get(
                &APPLICATION,
                &legacy_coin_of(UNSPENT, None),
                &vertex_adds_discriminator().unwrap(),
            )
            .unwrap();
        assert!(coin.is_none_or(|blob| blob.is_empty()), "the coin is gone");
        assert_eq!(self.roots()[0], self.roots()[1], "prover shards agree");
    }

    fn roots(&self) -> [[u8; 32]; 2] {
        [&self.whole, &self.lost].map(|rig| {
            rig.source
                .hypergraph
                .current_forest_phase_root(&[0xff; 32], 0)
                .unwrap()
        })
    }

    /// Frame 2 carrying `operation`, as the whole archive proposes it.
    fn second(&self, operation: Vec<u8>) -> GlobalFrame {
        self.after(&self.first, operation)
    }

    /// The same for the frame that follows `parent`.
    fn after(&self, parent: &GlobalFrame, operation: Vec<u8>) -> GlobalFrame {
        let header = parent.header.as_ref().unwrap();
        let (number, rank) = (header.frame_number + 1, header.rank + 1);
        let mut frame = state_frame(&self.whole.source, number, rank, id(parent));
        frame.requests.push(
            crate::consensus_wire::decode_message_bundle_at(&raw(operation), Some(number)).unwrap(),
        );
        body_root(&mut frame);
        certify(&mut frame, &self.whole.signer, 0);
        frame
    }

    /// A transfer for the frame that follows `parent`, its every output in a
    /// block that holds coins by then (`used`), or its every output in one
    /// that holds none.
    fn transfer(&self, parent: &GlobalFrame, used: bool) -> Vec<u8> {
        let number = parent.header.as_ref().unwrap().frame_number + 1;
        let root = root_after(&self.shield);
        let state = HypergraphState::new(self.whole.source.hypergraph.clone());
        let width = global_commit::placement_width(&state, &APPLICATION).unwrap();
        let holds_coins = |address: &[u8; 32]| {
            let block = coin_blocks::block_for_address(width, address).unwrap();
            global_commit::block_sequence(&state, &APPLICATION, block).unwrap() > 0
        };
        for _ in 0..DRAWS {
            let transfer = transfer_on(&root);
            let entry = spend_entries::spend_entry(
                &network(),
                &APPLICATION,
                TYPE_LATTICE_TRANSACTION,
                &transfer,
                number,
            )
            .unwrap();
            assert!(!entry.outputs.is_empty(), "the transfer creates coins");
            if entry.outputs.iter().all(|to| holds_coins(to) == used) {
                return transfer;
            }
        }
        panic!("no transfer in {DRAWS} draws has every output where used={used}");
    }

    /// Why each archive skipped what it skipped of `frame`.
    fn refusals(&self, frame: &GlobalFrame) -> [Vec<String>; 2] {
        let number = frame.header.as_ref().unwrap().frame_number;
        [&self.whole, &self.lost].map(|rig| {
            let outcomes = rig.clock.get_global_clock_frame_outcomes(number).unwrap();
            let errors = outcomes.into_iter().map(|outcome| outcome.error);
            errors.filter(|error| !error.is_empty()).collect()
        })
    }

    /// Each archive's vote on the whole archive's frame 3 over `second`.
    fn votes(&self, second: &GlobalFrame) -> [bool; 2] {
        let context = self.whole.context(second);
        let third = state_frame(&self.whole.source, 3, context.view, context.parent);
        let encoded = crate::consensus_wire::encode_global_frame(&third).unwrap();
        [&self.whole, &self.lost].map(|rig| {
            rig.seam(second)
                .verify_with_context(context, id(&third), Some(encoded.clone()))
        })
    }
}

#[test]
fn a_shield_after_a_lost_state_parts_the_archive_from_the_others() {
    let archives = Archives::new();
    let second = archives.second(shield_of(UNSPENT));
    let executed = archives.execute(&second);
    let [whole, lost] = archives.roots();
    let votes = archives.votes(&second);
    assert_eq!(
        executed,
        [(1, 0), (0, 1)],
        "the lost archive skips the shield; votes {votes:?}"
    );
    assert_ne!(whole, lost, "the prover roots; votes {votes:?}");
    assert_eq!(votes, [true, false]);
}

/// The published roots and the spent coins are in the prover shard, but the
/// next free place of a block is counted from the application's own coins. In
/// blocks that held none, the archive executes the spend, and refuses it a
/// second time, as the others do.
#[test]
fn a_spend_into_free_blocks_after_a_lost_state_executes_as_on_the_others() {
    let archives = Archives::new();
    let second = archives.second(archives.transfer(&archives.first, false));
    let executed = archives.execute(&second);
    let refusals = archives.refusals(&second);
    let [whole, lost] = archives.roots();
    let votes = archives.votes(&second);
    assert_eq!(
        executed,
        [(1, 0); 2],
        "SPEND-FREE-BLOCK: both execute it; votes {votes:?}, refusals {refusals:?}"
    );
    assert_eq!(whole, lost, "the prover roots; votes {votes:?}");
    assert_eq!(votes, [true, true]);

    archives.lose();
    let third = archives.after(&second, archives.transfer(&second, false));
    assert_eq!(archives.execute(&third), [(0, 1); 2], "the same coin again");
    let [whole, lost] = archives.refusals(&third);
    assert_eq!(whole, lost, "the reasons for refusing the second spend");
    let [whole, lost] = archives.roots();
    assert_eq!(whole, lost, "the prover roots after the second spend");
}

/// In a block that held coins, the prover shard places the spend's output
/// after them, and the archive that lost them counts none: it skips the spend.
#[test]
fn a_spend_into_a_used_block_after_a_lost_state_parts_the_archive_from_the_others() {
    let archives = Archives::new();
    let second = archives.second(archives.transfer(&archives.first, true));
    let executed = archives.execute(&second);
    let refusals = archives.refusals(&second);
    let [whole, lost] = archives.roots();
    let votes = archives.votes(&second);
    assert_eq!(
        executed,
        [(1, 0), (0, 1)],
        "SPEND-USED-BLOCK: the lost archive skips it; votes {votes:?}, refusals {refusals:?}"
    );
    assert!(
        matches!(&refusals, [none, one] if none.is_empty() && one.len() == 1
            && one[0].contains("out of sequence") && one[0].contains("local count 0")),
        "the lost archive counts no coin in the block: {refusals:?}"
    );
    assert_ne!(whole, lost, "the prover roots; votes {votes:?}");
    assert_eq!(votes, [true, false]);
}

#[test]
fn a_wallet_read_after_a_lost_state_answers_without_the_coins() {
    let archives = Archives::new();
    let limits = quil_types::store::VertexPageLimits {
        max_entries: 64,
        max_bytes: 1 << 24,
    };
    let [whole, lost] = [&archives.whole, &archives.lost].map(|rig| {
        let store = quil_store::RocksHypergraphStore::new(rig.db.inner());
        let snapshot = store.capture_snapshot().unwrap();
        match scan_wallet_page(snapshot.as_ref(), &network(), &APPLICATION, None, limits) {
            Ok(WalletPage::Page(page)) => {
                format!("coins={} more={}", page.coins.len(), page.has_more)
            }
            Ok(WalletPage::NoRoot { has_more, .. }) => format!("no root, more={has_more}"),
            Ok(WalletPage::UnrootedCoins) => "coins without a root".to_string(),
            Err(error) => format!("refused: {error}"),
        }
    });
    assert_eq!(whole, "coins=2 more=false");
    assert_eq!(lost, "coins=0 more=false", "a complete answer with no coin");
}
