//! What a stall does to a verified shield, and what ends the wait: a shard
//! whose leader turns collect and finalize nothing must keep what it alone
//! can propose, and stop keeping it once frames had their chance or hours
//! passed. Only interfaces of the release base, so the same file shows the
//! lost shield there. The worker is a stand-in accepting every proof: a real
//! proof takes minutes of CPU and reaches the same cache.
use super::shield_hold_tests::{
    bundle, formed_shield_of, formed_shield_with, half, rig, turn, Proofs, Rig,
};
use super::*;

/// Two hours of 10 s ranks.
const STALL_RANKS: u64 = 720;

/// A shield of the rig's coin, told apart from other tests' by `tail` (its
/// verdict is cached for the process), collected and verified to execute.
fn verified_shield(rig: &mut Rig, tail: &[u8]) -> Vec<u8> {
    verified_shield_by(rig, tail, &[])
}

/// [`verified_shield`] relayed by the connected peer `via`.
fn verified_shield_by(rig: &mut Rig, tail: &[u8], via: &[u8]) -> Vec<u8> {
    let data = bundle(vec![formed_shield_with(rig, 2, tail)]);
    rig.engine.handle_prover_message_by(&data, via);
    assert_eq!(
        rig.collector.total_pending(),
        1,
        "setup: the shield is collected"
    );
    let exec = rig.engine.execution_engine.clone().unwrap();
    let pair = vec![(quil_execution::domains::QUIL_TOKEN.to_vec(), data.clone())];
    exec.preverify_bundles(&pair);
    assert!(
        exec.unverified_confidential_operations(&pair).is_empty(),
        "setup: the shield's proof has its verdict here"
    );
    data
}

/// Whether the mempool takes another shield of the coin now.
fn takes_another_shield(rig: &mut Rig) -> bool {
    let before = rig.collector.total_pending();
    let another = bundle(vec![formed_shield_with(rig, 3, b"ANOTHER")]);
    rig.engine.handle_prover_message(&another);
    rig.collector.total_pending() > before
}

/// Move every arrival stamp `by` into the past.
fn backdate(rig: &Rig, by: std::time::Duration) {
    let earlier = std::time::Instant::now().checked_sub(by).unwrap();
    for entry in rig.leader.routing_seen.lock().unwrap().values_mut() {
        entry.arrived = earlier;
    }
}

fn hours(h: u64) -> std::time::Duration {
    std::time::Duration::from_secs(h * 3600)
}

/// A verified shield on the only shard that can propose it, through two hours
/// of ranks whose turns collect it and finalize nothing.
#[tokio::test]
async fn a_verified_shield_survives_a_stall_of_turns_that_collect() {
    let mut rig = rig(half(false), Proofs::Accepting);
    verified_shield(&mut rig, b"SURVIVES");
    for rank in 1..=STALL_RANKS {
        turn(&rig.leader, rank);
        assert_eq!(
            rig.collector.total_pending(),
            1,
            "a verified shield was lost in a stall: it left the only shard that can propose it \
             at rank {rank}, after {rank} leader turns that collected it and finalized nothing"
        );
    }
    assert_eq!(rig.collector.collect_for_rank(STALL_RANKS + 1).len(), 1);
}

/// Frames ran and did not take it: ten materialized frames end the carry, and
/// the coin takes a shield again.
#[tokio::test]
async fn finalized_frames_end_the_carry() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut rig = rig(half(false), Proofs::Accepting);
    verified_shield(&mut rig, b"FRAMES");
    turn(&rig.leader, 1);
    rig.leader.shard_mat_frame.store(9, SeqCst);
    for rank in 2..=21 {
        turn(&rig.leader, rank);
    }
    assert_eq!(
        rig.collector.total_pending(),
        1,
        "nine frames do not end it"
    );
    rig.leader.shard_mat_frame.store(10, SeqCst);
    for rank in 22..=33 {
        turn(&rig.leader, rank);
    }
    assert_eq!(
        rig.collector.total_pending(),
        0,
        "ten frames did not end the carry"
    );
    assert!(
        takes_another_shield(&mut rig),
        "the coin takes a shield again"
    );
}

/// With no frame at all, six hours since arrival end the carry, and the coin
/// takes a shield again.
#[tokio::test]
async fn the_time_bound_ends_the_carry_without_any_frame() {
    let mut rig = rig(half(false), Proofs::Accepting);
    verified_shield(&mut rig, b"HOURS");
    backdate(&rig, hours(5));
    for rank in 1..=20 {
        turn(&rig.leader, rank);
    }
    assert_eq!(rig.collector.total_pending(), 1, "five hours do not end it");
    backdate(&rig, hours(6));
    for rank in 21..=32 {
        turn(&rig.leader, rank);
    }
    assert_eq!(
        rig.collector.total_pending(),
        0,
        "six hours did not end the carry"
    );
    assert!(
        takes_another_shield(&mut rig),
        "the coin takes a shield again"
    );
}

/// The engine's cleanup timer expires arrival stamps after an hour; a carried
/// shield's must stay, or its next turn stamps it anew and its bounds restart.
#[tokio::test]
async fn the_time_bound_holds_through_the_cleanup_timer() {
    let mut rig = rig(half(false), Proofs::Accepting);
    verified_shield(&mut rig, b"CLEANUP");
    turn(&rig.leader, 1);
    backdate(&rig, hours(6) + std::time::Duration::from_secs(60));
    rig.engine.cleanup_tick(std::time::Instant::now()).await;
    for rank in 2..=14 {
        turn(&rig.leader, rank);
    }
    assert_eq!(
        rig.collector.total_pending(),
        0,
        "the cleanup timer restarted a carried shield's time bound"
    );
}

fn aged_lines(logs: &crate::outage::test_logs::CapturedLogs) -> Vec<String> {
    logs.lines_with("left this shard's mempool by age")
}

/// A verified bundle that leaves by age is a warning naming it, so a lost
/// shield can be traced from the logs.
#[tokio::test]
async fn a_verified_bundle_leaving_by_age_is_a_warning_naming_it() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut rig = rig(half(false), Proofs::Accepting);
    let data = verified_shield(&mut rig, b"NAMED");
    turn(&rig.leader, 1);
    rig.leader.shard_mat_frame.store(10, SeqCst);
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _guard = logs.install();
    for rank in 2..=20 {
        turn(&rig.leader, rank);
    }
    assert_eq!(rig.collector.total_pending(), 0, "setup: the carry ended");
    let hash = routing_key(&canonical_app_message(&data));
    let lines = aged_lines(&logs);
    assert_eq!(
        lines.len(),
        1,
        "a verified shield left by age without its line: {lines:?}"
    );
    assert!(lines[0].contains("WARN"), "{}", lines[0]);
    assert!(lines[0].contains("verified=1"), "{}", lines[0]);
    assert!(lines[0].contains(&hex::encode(&hash[..4])), "{}", lines[0]);
}

/// What holds no confidential operation leaving is routine: counted at info,
/// named nowhere.
#[tokio::test]
async fn an_unverified_message_leaving_by_age_is_only_counted() {
    let mut rig = rig(half(false), Proofs::Accepting);
    rig.engine.handle_prover_message(&[0xa5; 4096]);
    assert_eq!(rig.collector.total_pending(), 1, "setup: it is collected");
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _guard = logs.install();
    for rank in 1..=12 {
        turn(&rig.leader, rank);
    }
    assert_eq!(rig.collector.total_pending(), 0);
    let lines = aged_lines(&logs);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("INFO"), "{}", lines[0]);
    assert!(lines[0].contains("messages=1"), "{}", lines[0]);
    assert!(lines[0].contains("verified=0"), "{}", lines[0]);
}

/// A jump past retention prunes what the same turn files again: that one has
/// not left, and no line says so.
#[tokio::test]
async fn a_bundle_filed_again_by_the_same_turn_is_not_reported() {
    let mut rig = rig(half(false), Proofs::Accepting);
    verified_shield(&mut rig, b"REFILED");
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _guard = logs.install();
    turn(&rig.leader, 1000);
    assert_eq!(rig.collector.total_pending(), 1, "filed again");
    assert!(aged_lines(&logs).is_empty(), "{:?}", aged_lines(&logs));
}

/// A root [`two_shard_rig`] publishes as GLOBAL does, and one nobody did.
pub(super) const KNOWN_ROOT: u8 = 3;
const UNKNOWN_ROOT: u8 = 9;

fn token_network() -> [u8; 32] {
    quil_execution::token_intrinsic::dispatch::TokenPolicy::for_network(0).network
}

/// A rig of the QUIL token's lower half with the upper half live beside it,
/// so about half of all transfers are routed to the other one, and
/// [`KNOWN_ROOT`] published.
pub(super) fn two_shard_rig() -> Rig {
    use quil_lattice_ct::confidential::{
        coin_tree::RootRecord,
        relation::membership::{Node, NODE_BYTES},
        transfer::parameter_context,
    };
    let rig = rig(half(false), Proofs::Accepting);
    rig.registry.set_summaries(
        [half(false), half(true)]
            .into_iter()
            .map(|filter| quil_types::consensus::ProverShardSummary {
                filter,
                status_counts: [(quil_types::consensus::ProverStatus::Active, 1)].into(),
                total_size: 0,
            })
            .collect(),
    );
    let application = quil_execution::domains::QUIL_TOKEN;
    let crdt = rig.engine.execution_engine.as_ref().unwrap().crdt();
    let state = quil_execution::hypergraph_state::HypergraphState::new(crdt);
    quil_execution::token_intrinsic::global_accumulator::publish_root_for_tests(
        &state,
        1,
        &application,
        RootRecord {
            context: parameter_context(&token_network(), &application),
            depth: 1,
            coins: 1,
            root: Node::from_bytes(&[KNOWN_ROOT; NODE_BYTES]).unwrap(),
        },
    )
    .unwrap();
    state.commit().unwrap();
    state.abort();
    rig
}

/// A transfer anyone can write: well formed, naming `root` and an arbitrary
/// key image told apart by `n`, with `proof_len` bytes that prove nothing.
fn junk_transfer(root: u8, n: u32, proof_len: usize) -> Vec<u8> {
    use quil_lattice_ct::confidential::{
        relation::membership::{Node, IDENTITY_BYTES, NODE_BYTES},
        transfer::{parameter_context, Output, Transfer, TransferStatement, MEMO_BYTES},
        AmountOpening, CommitmentKey,
    };
    static OUTPUT: std::sync::OnceLock<Output> = std::sync::OnceLock::new();
    let (network, application) = (token_network(), quil_execution::domains::QUIL_TOKEN);
    let output = OUTPUT.get_or_init(|| {
        let context = parameter_context(&network, &application);
        Output {
            commitment: CommitmentKey::derive(&context)
                .commit(10, &AmountOpening::from_seed(&context, &[4; 32])),
            owner: [4; IDENTITY_BYTES],
            memo: [6; MEMO_BYTES],
        }
    });
    let mut proof = vec![0; proof_len];
    proof[..8].copy_from_slice(b"QPF6\0\0\0\0");
    let mut image = [1; IDENTITY_BYTES];
    image[..4].copy_from_slice(&n.to_le_bytes());
    Transfer {
        statement: TransferStatement {
            network,
            application,
            depth: 1,
            root: Node::from_bytes(&[root; NODE_BYTES]).unwrap(),
            images: vec![image],
            outputs: vec![output.clone()],
            fee: 2,
        },
        proof,
    }
    .encode()
    .unwrap()
}

/// Whether the rig's shard leaves this bundle to the other one.
fn routed_away(data: &[u8]) -> bool {
    let hash = routing_key(&canonical_app_message(data));
    routing_offset(&half(false), &[half(false), half(true)], &hash) == Some(1)
}

/// The next `count` bundles of one junk transfer that the rig's shard leaves
/// to the other one, numbered from `*n` on.
pub(super) fn routed_junk(n: &mut u32, root: u8, proof_len: usize, count: usize) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    while found.len() < count {
        *n += 1;
        let data = bundle(vec![junk_transfer(root, *n, proof_len)]);
        if routed_away(&data) {
            found.push(data);
        }
    }
    found
}

/// Deliver `bundles` through the connected peer `via`, each collected.
fn deliver(rig: &mut Rig, bundles: &[Vec<u8>], via: &[u8]) {
    for (i, data) in bundles.iter().enumerate() {
        let before = rig.collector.total_pending();
        rig.engine.handle_prover_message_by(data, via);
        assert_eq!(
            rig.collector.total_pending(),
            before + 1,
            "setup: bundle {i} of {} is collected",
            bundles.len()
        );
    }
}

fn holds(rig: &Rig, data: &[u8]) -> bool {
    rig.collector.holds(&canonical_app_message(data))
}

/// Verify every proof of `bundles` here; the background queue may hold the
/// worker's one slot meanwhile.
pub(super) fn verify_all(rig: &Rig, bundles: &[Vec<u8>]) {
    let exec = rig.engine.execution_engine.clone().unwrap();
    let pairs: Vec<_> = bundles
        .iter()
        .map(|data| (quil_execution::domains::QUIL_TOKEN.to_vec(), data.clone()))
        .collect();
    while !exec.unverified_confidential_operations(&pairs).is_empty() {
        exec.preverify_bundles(&pairs);
    }
}

/// What an outsider's junk reaches: a well-formed transfer whose proof is
/// worthless passes every arrival check, and once it names a published root
/// and an unspent image, the shard it is not routed to carries it past the
/// retention window. One naming a root nobody published is collected, not
/// carried, and ages out.
#[tokio::test]
async fn well_formed_junk_transfers_are_collected_and_carried() {
    let mut rig = two_shard_rig();
    let mut n = 0;
    let known = routed_junk(&mut n, KNOWN_ROOT, 40, 1);
    let unknown = routed_junk(&mut n, UNKNOWN_ROOT, 40, 1);
    deliver(&mut rig, &known, b"relay");
    deliver(&mut rig, &unknown, b"relay");
    for rank in 1..=20 {
        turn(&rig.leader, rank);
    }
    assert!(
        holds(&rig, &known[0]),
        "junk naming a known root is carried"
    );
    assert!(
        !holds(&rig, &unknown[0]),
        "junk naming an unknown root is not carried"
    );
}

/// A relay's unverified traffic does not cost a verified shield it
/// delivered: past the relay's carried share its junk leaves, not the shield
/// that only this shard can propose.
#[tokio::test]
async fn a_relays_junk_does_not_evict_its_verified_shield() {
    let mut rig = two_shard_rig();
    let shield = verified_shield_by(&mut rig, b"RELAYJUNK", b"relay");
    turn(&rig.leader, 1);
    assert!(holds(&rig, &shield), "setup: the shield is carried");
    let junk = routed_junk(&mut 0, KNOWN_ROOT, 40, 512);
    // Over two ranks: one takes 8 MiB of a relay's arrivals, about 350.
    for (rank, sent) in (2..).zip(junk.chunks(256)) {
        deliver(&mut rig, sent, b"relay");
        turn(&rig.leader, rank);
    }
    turn(&rig.leader, 4);
    assert!(
        holds(&rig, &shield),
        "VERIFIED SHIELD EVICTED by 512 unverified bundles of its relay"
    );
    assert_eq!(
        rig.collector.total_pending(),
        512,
        "the relay's carried share stays 512"
    );
}

/// Nor does other relays' unverified traffic, each relay within its own
/// carried share, past the rank's carried total.
#[tokio::test]
async fn other_relays_junk_does_not_evict_a_verified_shield() {
    let mut rig = two_shard_rig();
    let shield = verified_shield_by(&mut rig, b"TOTALJUNK", b"relay");
    turn(&rig.leader, 1);
    assert!(holds(&rig, &shield), "setup: the shield is carried");
    let mut n = 0;
    for relay in 0..5u8 {
        let junk = routed_junk(&mut n, KNOWN_ROOT, 1_000_000, 7);
        deliver(&mut rig, &junk, &[b'j', relay]);
    }
    for rank in 2..=4 {
        turn(&rig.leader, rank);
    }
    let (held, bytes) = rig.collector.pending_totals();
    assert!(
        held < 36 && bytes <= 32 << 20,
        "setup: the rank's carried total evicted: {held} held, {bytes} bytes"
    );
    assert!(
        holds(&rig, &shield),
        "VERIFIED SHIELD EVICTED by five relays' unverified bundles"
    );
}

/// Verified bundles past a relay's carried share still leave, the oldest
/// first, and the eviction line names them.
#[tokio::test]
async fn an_evicted_verified_bundle_is_named() {
    let mut rig = two_shard_rig();
    let shield = verified_shield_by(&mut rig, b"EVICTNAMED", b"relay");
    turn(&rig.leader, 1);
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _guard = logs.install();
    let mut n = 0;
    let mut sent = Vec::new();
    // Past 16 MiB in all, within 8 MiB of arrivals a rank.
    for (rank, count) in [(2, 8), (3, 8), (4, 1)] {
        let proven = routed_junk(&mut n, KNOWN_ROOT, 1_000_000, count);
        deliver(&mut rig, &proven, b"relay");
        verify_all(&rig, &proven);
        turn(&rig.leader, rank);
        sent.extend(proven);
    }
    assert!(
        !holds(&rig, &shield) && holds(&rig, sent.last().unwrap()),
        "the oldest verified bundle leaves first"
    );
    let lines = logs.lines_with("left the mempool");
    assert_eq!(lines.len(), 1, "{lines:?}");
    let name = hex::encode(&routing_key(&canonical_app_message(&shield))[..4]);
    assert!(
        lines[0].contains("WARN") && lines[0].contains(&name),
        "EVICTED VERIFIED BUNDLE UNNAMED: {name} not in {}",
        lines[0]
    );
}

/// Proofs are public once sent and verdicts are cached per operation, so
/// eleven proven transfers make over a hundred distinct bundles for free.
/// Each proof ranks one bundle as verified, so they evict no shield.
#[tokio::test]
async fn replayed_proofs_do_not_evict_a_verified_shield() {
    let mut rig = two_shard_rig();
    let shield = verified_shield_by(&mut rig, b"REPLAYED", b"relay");
    turn(&rig.leader, 1);
    let proven: Vec<Vec<u8>> = (0..11)
        .map(|n| junk_transfer(KNOWN_ROOT, n, 100_000))
        .collect();
    let singles: Vec<Vec<u8>> = proven.iter().map(|op| bundle(vec![op.clone()])).collect();
    verify_all(&rig, &singles);
    // Triples of about 340 kB: 54 pass the relay's 16 MiB, 18 a rank stay
    // within its 8 MiB of arrivals.
    let replays: Vec<Vec<u8>> = (0..1u32 << proven.len())
        .filter(|set| set.count_ones() == 3)
        .map(|set| {
            let chosen = (0..proven.len()).filter(|i| set >> i & 1 == 1);
            bundle(chosen.map(|i| proven[i].clone()).collect())
        })
        .filter(|data| routed_away(data))
        .take(54)
        .collect();
    assert_eq!(replays.len(), 54, "setup: enough replays are routed away");
    for (rank, sent) in (2..).zip(replays.chunks(18)) {
        deliver(&mut rig, sent, b"relay");
        turn(&rig.leader, rank);
    }
    assert!(
        rig.collector.total_pending() < 55,
        "setup: the relay's carried share evicted"
    );
    assert!(
        holds(&rig, &shield),
        "VERIFIED SHIELD EVICTED by bundles of eleven replayed proofs"
    );
}

/// Only a worker's accepted verdict ranks a bundle as verified. A mint claim
/// carries no worker proof, so anyone writes any number that count as verified
/// to execute.
#[tokio::test]
async fn a_claim_without_a_worker_proof_ranks_no_bundle_as_verified() {
    use quil_lattice_ct::confidential::{mint_claim::MintClaim, transfer::Transfer};
    let rig = rig(half(false), Proofs::Accepting);
    let exec = rig.engine.execution_engine.clone().unwrap();
    let quil = quil_execution::domains::QUIL_TOKEN;
    let transfer = junk_transfer(KNOWN_ROOT, 0, 48);
    let claim = MintClaim {
        network: token_network(),
        application: quil,
        cited_global_frame: 1,
        global_root: [6; 32],
        receipt: [7; 32],
        fee: 123,
        outputs: Transfer::decode(&transfer, &token_network(), &quil)
            .unwrap()
            .statement
            .outputs,
        forest_proof: vec![1],
    }
    .encode()
    .unwrap();
    let proven = bundle(vec![transfer.clone()]);
    assert!(
        exec.accepted_proofs(&quil, &proven).is_empty(),
        "a proof without its verdict"
    );
    verify_all(&rig, std::slice::from_ref(&proven));
    assert_eq!(exec.accepted_proofs(&quil, &proven).len(), 1);
    let claimed = bundle(vec![claim.clone()]);
    assert!(
        exec.verified_to_execute(&quil, &claimed),
        "setup: a claim has nothing to verify"
    );
    for requests in [vec![claim.clone()], vec![transfer, claim]] {
        assert!(
            exec.accepted_proofs(&quil, &bundle(requests)).is_empty(),
            "PROOFLESS CLAIM RANKED AS VERIFIED"
        );
    }
}

/// The stall bound runs from the arrival for as long as the mempool holds
/// the shield: a turn at 5.9 h, the cleanup timer past 7 h and a turn after
/// it do not restart it.
#[tokio::test]
async fn the_time_bound_outlasts_the_carried_stamps_expiry() {
    let mut rig = rig(half(false), Proofs::Accepting);
    verified_shield(&mut rig, b"MISSEDTURN");
    backdate(&rig, hours(6) - std::time::Duration::from_secs(360));
    turn(&rig.leader, 1);
    assert_eq!(rig.collector.total_pending(), 1, "setup: carried at 5.9 h");
    backdate(&rig, hours(7) + std::time::Duration::from_secs(60));
    rig.engine.cleanup_tick(std::time::Instant::now()).await;
    for rank in 2..=14 {
        turn(&rig.leader, rank);
    }
    assert_eq!(
        rig.collector.total_pending(),
        0,
        "TIME BOUND RESTARTED by a cleanup past the carried stamp's expiry"
    );
}

/// Nor does the cleanup restart it for a shield no turn has carried yet.
#[tokio::test]
async fn the_time_bound_counts_from_arrival_without_a_turn() {
    let mut rig = rig(half(false), Proofs::Accepting);
    verified_shield(&mut rig, b"NOTURN");
    backdate(&rig, hours(6) + std::time::Duration::from_secs(60));
    rig.engine.cleanup_tick(std::time::Instant::now()).await;
    for rank in 1..=14 {
        turn(&rig.leader, rank);
    }
    assert_eq!(
        rig.collector.total_pending(),
        0,
        "TIME BOUND RESTARTED by a cleanup before the first turn"
    );
}

/// Nor does a turn unstamp a bundle it holds but leaves out, as one naming a
/// root this node does not hold yet.
#[tokio::test]
async fn a_turn_keeps_the_stamp_of_a_bundle_it_leaves_out() {
    let mut rig = two_shard_rig();
    let waiting = routed_junk(&mut 0, UNKNOWN_ROOT, 40, 1);
    deliver(&mut rig, &waiting, b"relay");
    let known = routed_junk(&mut 0, KNOWN_ROOT, 40, 1);
    deliver(&mut rig, &known, b"relay");
    backdate(&rig, hours(2));
    turn(&rig.leader, 1);
    assert!(holds(&rig, &waiting[0]), "setup: still held");
    let key = routing_key(&canonical_app_message(&waiting[0]));
    assert!(
        rig.leader.routing_seen.lock().unwrap().contains_key(&key),
        "HELD BUNDLE UNSTAMPED by a turn that left it out"
    );
}

/// A token deploy as anyone writes it, which the QUIL token's own shard
/// refuses: it runs on the token base domain only.
fn token_deploy() -> Vec<u8> {
    use quil_execution::token_intrinsic::{TokenConfiguration, TokenDeploy};
    use quil_types::crypto::Signer;
    let config = TokenConfiguration {
        behavior: 1,
        units: vec![1],
        name: b"stall".to_vec(),
        symbol: b"STL".to_vec(),
        owner_public_key: quil_crypto::FalconSigner::generate().public_key().to_vec(),
        ..Default::default()
    };
    TokenDeploy {
        config: config.to_canonical_bytes().unwrap(),
        rdf_schema: Vec::new(),
    }
    .to_canonical_bytes()
    .unwrap()
}

/// Deliver `older` then `newer` through one relay, both verified and
/// carried, then a full carried share of newer unverified bundles, so that
/// two of the 514 leave.
fn overfill_share_after(rig: &mut Rig, older: &[u8], newer: &[u8]) {
    let held = [older.to_vec(), newer.to_vec()];
    deliver(rig, &held, b"relay");
    verify_all(rig, &held);
    turn(&rig.leader, 1);
    assert!(
        holds(rig, older) && holds(rig, newer),
        "setup: both are carried"
    );
    let junk = routed_junk(&mut 1000, KNOWN_ROOT, 40, 512);
    // Over two ranks: one takes 8 MiB of a relay's arrivals, about 350.
    for (rank, sent) in (2..).zip(junk.chunks(256)) {
        deliver(rig, sent, b"relay");
        turn(&rig.leader, rank);
    }
    turn(&rig.leader, 4);
    assert_eq!(
        rig.collector.total_pending(),
        512,
        "setup: the relay's carried share evicted"
    );
}

/// A shield's proof is public once sent, so anyone puts it in a bundle with
/// a request that makes the bundle refused. Sent first, that bundle does not
/// take the shield's place.
#[tokio::test]
async fn a_bundle_that_cannot_execute_does_not_evict_the_shield_it_copies() {
    let mut rig = two_shard_rig();
    let shield = formed_shield_with(&rig, 2, b"COPIED");
    let copy = bundle(vec![shield.clone(), token_deploy()]);
    let honest = bundle(vec![shield]);
    overfill_share_after(&mut rig, &copy, &honest);
    assert!(
        holds(&rig, &honest),
        "VERIFIED SHIELD EVICTED after an older bundle that cannot execute took its rank"
    );
}

/// Only a bundle whose every request slot is an operation with an accepted
/// proof earns a rank by its proofs.
#[tokio::test]
async fn a_slot_without_an_accepted_proof_ranks_no_bundle_as_verified() {
    use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
    let rig = rig(half(false), Proofs::Accepting);
    let exec = rig.engine.execution_engine.clone().unwrap();
    let quil = quil_execution::domains::QUIL_TOKEN;
    let transfer = junk_transfer(KNOWN_ROOT, 77, 48);
    let proven = bundle(vec![transfer.clone()]);
    verify_all(&rig, std::slice::from_ref(&proven));
    assert_eq!(
        exec.accepted_proofs(&quil, &proven).len(),
        1,
        "setup: the proof is accepted"
    );
    let request = CanonicalMessageRequest::wrap(transfer.clone()).unwrap();
    let empty_slot = CanonicalMessageBundle {
        requests: vec![Some(request), None],
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap();
    for (what, data) in [
        ("a deploy", bundle(vec![transfer, token_deploy()])),
        ("an empty slot", empty_slot),
    ] {
        assert!(
            exec.accepted_proofs(&quil, &data).is_empty(),
            "UNPROVEN SLOT RANKED AS VERIFIED: {what} beside an accepted proof"
        );
    }
}

/// An operation sent alone as well does not cost the bundle that holds it
/// with another its rank: the bundle still has a proof of its own.
#[tokio::test]
async fn a_lone_copy_of_one_operation_does_not_evict_its_bundle() {
    let mut rig = two_shard_rig();
    // The first pair whose bundle and lone copy are both routed away.
    let (pair, lone) = (0..)
        .map(|n| {
            let [a, b] = [2 * n, 2 * n + 1].map(|n| junk_transfer(KNOWN_ROOT, n, 56));
            (bundle(vec![a.clone(), b]), bundle(vec![a]))
        })
        .find(|(pair, lone)| routed_away(pair) && routed_away(lone))
        .unwrap();
    overfill_share_after(&mut rig, &pair, &lone);
    assert!(holds(&rig, &lone), "the lone copy ranks");
    assert!(
        holds(&rig, &pair),
        "VERIFIED PAIR EVICTED after a lone copy of one of its operations"
    );
}

/// A signature of `message` by the Ed448 key of `private` made with the
/// signer's own choice of nonce, where RFC 8032 derives it from the
/// message: as valid as the derived one, and another for every `nonce`.
/// The nonce is the scalar of a key of its own, so that key's public half
/// is the commitment.
fn signed_with_nonce(private: [u8; 57], message: &[u8], nonce: u8) -> [u8; 114] {
    use num_bigint::{BigInt, Sign};
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    let shake = |parts: &[&[u8]]| {
        let mut hasher = sha3::Shake256::default();
        for part in parts {
            hasher.update(part);
        }
        let mut digest = [0; 114];
        hasher.finalize_xof().read(&mut digest);
        digest
    };
    // The order of the base point (RFC 8032, 5.2).
    let order: BigInt = (BigInt::from(1) << 446_u32)
        - "13818066809895115352007386748515426880336692474882178609894547503885"
            .parse::<BigInt>()
            .unwrap();
    let scalar = |key: &[u8; 57]| {
        let mut scalar = shake(&[key]);
        scalar[0] &= 0xfc;
        scalar[55] |= 0x80;
        BigInt::from_bytes_le(Sign::Plus, &scalar[..56])
    };
    let nonce_key = [nonce; 57];
    let public = quil_crypto::Ed448Signer::derive_public(&private).unwrap();
    let commitment = quil_crypto::Ed448Signer::derive_public(&nonce_key).unwrap();
    let challenge = shake(&[b"SigEd448\0\0", &commitment, &public, message]);
    let challenge = BigInt::from_bytes_le(Sign::Plus, &challenge);
    let response: BigInt = (challenge * scalar(&private) + scalar(&nonce_key)) % order;
    let response = response.to_bytes_le().1;
    let mut signature = [0; 114];
    signature[..57].copy_from_slice(&commitment);
    signature[57..57 + response.len()].copy_from_slice(&response);
    assert!(
        quil_crypto::ed448_verify(&public, message, &signature),
        "setup: the signature of nonce {nonce} is valid"
    );
    signature
}

/// An owner signs one shield any number of times, and each signing is a
/// bundle of its own with an accepted proof. They execute once, so they
/// count as one: 17 of them, past the relay's 16 MiB, take out each other,
/// not an older shield of another owner.
#[tokio::test]
async fn one_shield_signed_again_does_not_evict_an_older_shield() {
    use quil_lattice_ct::confidential::shield::Shield;
    let mut rig = two_shard_rig();
    let honest = verified_shield_by(&mut rig, b"SIGNEDONCE", b"relay");
    turn(&rig.leader, 1);
    assert!(holds(&rig, &honest), "setup: the shield is carried");
    let private = [29; 57];
    let quil = quil_execution::domains::QUIL_TOKEN;
    let once = formed_shield_of(&rig, private, 2, b"SIGNEDAGAIN");
    let mut shield = Shield::decode(&once, &token_network(), &quil).unwrap();
    shield.proof.resize(1_000_000, 0);
    let message = shield.statement.context_bytes().unwrap();
    let signings: Vec<Vec<u8>> = (1..=17)
        .map(|nonce| {
            shield.signature = signed_with_nonce(private, &message, nonce);
            bundle(vec![shield.encode().unwrap()])
        })
        .collect();
    // Within 8 MiB of arrivals a rank.
    for (rank, sent) in (2..).zip(signings.chunks(8)) {
        deliver(&mut rig, sent, b"relay");
        verify_all(&rig, sent);
        turn(&rig.leader, rank);
    }
    assert!(
        rig.collector.total_pending() < 18,
        "setup: the relay's carried share evicted"
    );
    let exec = rig.engine.execution_engine.clone().unwrap();
    let records: std::collections::HashSet<Vec<[u8; 32]>> = signings
        .iter()
        .map(|data| exec.accepted_proofs(&quil, data))
        .collect();
    assert!(
        records.iter().all(|proofs| proofs.len() == 1),
        "setup: every signing has an accepted proof"
    );
    assert!(
        holds(&rig, &honest),
        "VERIFIED SHIELD EVICTED by 17 signings of one newer shield, which count as {} proofs",
        records.len()
    );
    assert_eq!(records.len(), 1, "ONE SHIELD SIGNED AGAIN RANKS AS SEVERAL");
}

/// Two shields with a proof each keep a rank each, alike as they are but for
/// the coin and its owner.
#[tokio::test]
async fn two_shields_with_a_proof_each_rank_two_records() {
    let mut rig = two_shard_rig();
    let [older, newer] = [[23; 57], [29; 57]]
        .map(|private| bundle(vec![formed_shield_of(&rig, private, 2, b"TWOSHIELDS")]));
    overfill_share_after(&mut rig, &older, &newer);
    assert!(
        holds(&rig, &older) && holds(&rig, &newer),
        "VERIFIED SHIELD EVICTED after another shield took its rank"
    );
}
