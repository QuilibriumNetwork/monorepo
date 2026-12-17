// Included in prover_registry::tests: the seniority penalty pass (#976) on
// real registry record fixtures.

const PENALTY_EPOCH: u64 = 2_000;
const ALLOC_CLS: &str = "allocation:ProverAllocation";

/// Seed a Leaving allocation of `prover_byte` on `filter`, keyed
/// `make_vertex_key(alloc_byte)`: proposed at `leave_frame`, confirmed at
/// `confirm_frame` (0: unconfirmed), renewed for `epoch`.
#[allow(clippy::too_many_arguments)]
fn seed_leaving(
    store: &RocksHypergraphStore,
    shard: &ShardKey,
    prover_byte: u8,
    alloc_byte: u8,
    filter: &[u8],
    leave_frame: u64,
    confirm_frame: u64,
    epoch: u64,
) {
    let alloc = build_sub_tree(vec![
        type_hash_leaf(ALLOC_CLS),
        field_leaf(ALLOC_CLS, "Prover", vec![prover_byte; 32]),
        field_leaf(ALLOC_CLS, "Status", vec![3u8]),
        field_leaf(ALLOC_CLS, "ConfirmationFilter", filter.to_vec()),
        field_leaf(ALLOC_CLS, "LeaveFrameNumber", leave_frame.to_be_bytes().to_vec()),
        field_leaf(ALLOC_CLS, "LeaveConfirmFrameNumber", confirm_frame.to_be_bytes().to_vec()),
        field_leaf(ALLOC_CLS, "LastActiveFrameNumber", confirm_frame.to_be_bytes().to_vec()),
        field_leaf(ALLOC_CLS, "Epoch", epoch.to_be_bytes().to_vec()),
    ]);
    store
        .save_vertex_underlying("vertex", "adds", shard, &make_vertex_key(alloc_byte), &alloc)
        .unwrap();
}

/// An Active allocation of `prover_byte` on `filter`, current at `frame`,
/// that missed `missed` consecutive frames of its committee.
fn seed_missed(
    store: &RocksHypergraphStore,
    shard: &ShardKey,
    prover_byte: u8,
    alloc_byte: u8,
    filter: &[u8],
    frame: u64,
    missed: u64,
) {
    let alloc = build_sub_tree(vec![
        type_hash_leaf(ALLOC_CLS),
        field_leaf(ALLOC_CLS, "Prover", vec![prover_byte; 32]),
        field_leaf(ALLOC_CLS, "Status", vec![1u8]),
        field_leaf(ALLOC_CLS, "ConfirmationFilter", filter.to_vec()),
        field_leaf(ALLOC_CLS, "LastActiveFrameNumber", frame.to_be_bytes().to_vec()),
        field_leaf(ALLOC_CLS, "Epoch", quil_types::consensus::epoch_for_frame(frame).to_be_bytes().to_vec()),
        field_leaf(ALLOC_CLS, "AbsentFrameCount", missed.to_be_bytes().to_vec()),
    ]);
    store
        .save_vertex_underlying("vertex", "adds", shard, &make_vertex_key(alloc_byte), &alloc)
        .unwrap();
}

fn u64_field(tree: &VectorCommitmentTree, cls: &str, field: &str) -> u64 {
    crate::global_schema::read_field(tree, cls, field)
        .map(|b| u64::from_be_bytes(b[..8].try_into().unwrap()))
        .unwrap_or(0)
}

/// Run the pass at `frame` with penalties from `epoch` on this thread.
fn penalty_pass(
    shared: &SharedProverRegistry,
    state: &crate::hypergraph_state::HypergraphState,
    store: &RocksHypergraphStore,
    frame: u64,
    epoch: Option<u64>,
) -> SeniorityPenaltyPass {
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(epoch);
    let pass = shared.apply_seniority_penalties(frame, state, Some(store)).unwrap();
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    pass
}

/// A shard with `others` fresh members at the boundary of `PENALTY_EPOCH`,
/// and prover 0x57 (seniority `seniority`) whose confirmed leave departs at
/// that boundary, renewed for its leave's epoch.
fn departure_fixture(others: u64, seniority: u64) -> (tempfile::TempDir, Arc<RocksHypergraphStore>, SharedProverRegistry, u64, u64) {
    departure_fixture_confirmed(others, seniority, true)
}

/// [`departure_fixture`], the leave confirmed or never confirmed (it then
/// expires at the same boundary).
fn departure_fixture_confirmed(
    others: u64,
    seniority: u64,
    confirmed: bool,
) -> (tempfile::TempDir, Arc<RocksHypergraphStore>, SharedProverRegistry, u64, u64) {
    let departure = quil_types::consensus::epoch_start_frame(PENALTY_EPOCH);
    let leave = quil_types::consensus::epoch_start_frame(PENALTY_EPOCH - 2) + 10;
    let confirm = if confirmed { quil_types::consensus::epoch_start_frame(PENALTY_EPOCH - 1) + 5 } else { 0 };
    let filter = vec![0x71u8; 64];
    let (tmp, store) = temp_store();
    let shard = ShardKey { l1: [0; 3], l2: [0xFF; 32] };
    seed_prover(&store, &shard, 0x57, seniority);
    seed_leaving(&store, &shard, 0x57, 0xA7, &filter, leave, confirm, PENALTY_EPOCH - 2);
    for i in 0..others {
        seed_active_filler(&store, &shard, &filter, departure, 0xE0 + i as u8);
    }
    let shared = SharedProverRegistry::new();
    shared.refresh_from_store(store.as_ref()).unwrap();
    (tmp, store, shared, departure, leave)
}

#[test]
fn halt_risk_departure_costs_one_epoch_of_seniority_once() {
    let (_tmp, store, shared, departure, leave) = departure_fixture(3, 10_000);
    let shard = ShardKey { l1: [0; 3], l2: [0xFF; 32] };
    let state = empty_state();
    let pass = penalty_pass(&shared, &state, &store, departure, Some(PENALTY_EPOCH));
    assert_eq!(pass.departures.len(), 1);
    assert_eq!(pass.penalties, vec![SeniorityPenalty {
        prover_address: vec![0x57; 32],
        confirmation_filter: vec![0x71; 64],
        amount: 7_200,
        leave_frame: leave,
        remaining: 3,
    }]);
    assert!(pass.evicted.is_empty());
    let prover = read_global_vertex(&state, &store, &shard, 0x57);
    assert_eq!(u64_field(&prover, "prover:Prover", "Seniority"), 2_800);
    assert_eq!(u64_field(&prover, "prover:Prover", "SeniorityPenalty"), 7_200);
    let alloc = read_global_vertex(&state, &store, &shard, 0xA7);
    assert_eq!(u64_field(&alloc, ALLOC_CLS, "LeavePenaltyFrameNumber"), leave);
    assert_eq!(shared.get_prover_info(&[0x57u8; 32]).unwrap().unwrap().seniority, 2_800);

    // A later pass in the same epoch (a node restarted mid-epoch)
    // decides nothing again.
    let again = penalty_pass(&shared, &state, &store, departure + 5, Some(PENALTY_EPOCH));
    assert_eq!(again, SeniorityPenaltyPass::default());
    let prover = read_global_vertex(&state, &store, &shard, 0x57);
    assert_eq!(u64_field(&prover, "prover:Prover", "Seniority"), 2_800);
}

/// A leave never confirmed expires and departs at the same boundary a
/// confirmed one would: it costs the same, once, and nothing before the
/// penalty epoch.
#[test]
fn an_expired_unconfirmed_leave_costs_like_a_confirmed_one() {
    for (epoch, charged) in [(None, 10_000u64), (Some(PENALTY_EPOCH), 2_800)] {
        let (_tmp, store, shared, departure, leave) = departure_fixture_confirmed(3, 10_000, false);
        let shard = ShardKey { l1: [0; 3], l2: [0xFF; 32] };
        let state = empty_state();
        let pass = penalty_pass(&shared, &state, &store, departure, epoch);
        let again = penalty_pass(&shared, &state, &store, departure + 5, epoch);
        assert_eq!(pass.penalties.len(), usize::from(epoch.is_some()), "epoch {epoch:?}");
        assert!(again.is_empty(), "decided once; epoch {epoch:?}");
        let prover = read_global_vertex(&state, &store, &shard, 0x57);
        assert_eq!(u64_field(&prover, "prover:Prover", "Seniority"), charged, "epoch {epoch:?}");
        if epoch.is_some() {
            assert_eq!((pass.penalties[0].leave_frame, pass.penalties[0].remaining), (leave, 3));
        }
    }
}

#[test]
fn a_departure_that_keeps_four_provers_is_decided_without_a_charge() {
    let (_tmp, store, shared, departure, leave) = departure_fixture(4, 10_000);
    let shard = ShardKey { l1: [0; 3], l2: [0xFF; 32] };
    let state = empty_state();
    let pass = penalty_pass(&shared, &state, &store, departure, Some(PENALTY_EPOCH));
    assert_eq!(pass.departures.len(), 1);
    assert_eq!(pass.departures[0].remaining, 4);
    assert!(pass.penalties.is_empty());
    let prover = read_global_vertex(&state, &store, &shard, 0x57);
    assert_eq!(u64_field(&prover, "prover:Prover", "Seniority"), 10_000);
    let alloc = read_global_vertex(&state, &store, &shard, 0xA7);
    assert_eq!(u64_field(&alloc, ALLOC_CLS, "LeavePenaltyFrameNumber"), leave);
}

#[test]
fn leaving_a_halted_shard_still_costs_and_saturates_at_zero() {
    let (_tmp, store, shared, departure, leave) = departure_fixture(0, 100);
    let shard = ShardKey { l1: [0; 3], l2: [0xFF; 32] };
    let state = empty_state();
    let pass = penalty_pass(&shared, &state, &store, departure, Some(PENALTY_EPOCH));
    assert_eq!(pass.penalties.len(), 1);
    assert_eq!(pass.penalties[0].amount, 100);
    assert_eq!((pass.penalties[0].leave_frame, pass.penalties[0].remaining), (leave, 0));
    let prover = read_global_vertex(&state, &store, &shard, 0x57);
    assert_eq!(u64_field(&prover, "prover:Prover", "Seniority"), 0);
    assert_eq!(u64_field(&prover, "prover:Prover", "SeniorityPenalty"), 100, "what it took, not the penalty");
}

/// Only a leave departing at this boundary, of a seat that counted toward
/// its shard, of a prover not kicked, is decided.
#[test]
fn departures_that_took_no_prover_or_are_not_due_are_not_decided() {
    let departure = quil_types::consensus::epoch_start_frame(PENALTY_EPOCH);
    let leave = quil_types::consensus::epoch_start_frame(PENALTY_EPOCH - 2) + 10;
    let confirm = quil_types::consensus::epoch_start_frame(PENALTY_EPOCH - 1) + 5;
    let filter = vec![0x72u8; 64];
    let (_tmp, store) = temp_store();
    let shard = ShardKey { l1: [0; 3], l2: [0xFF; 32] };
    // Lapsed: renewed only up to the epoch before its leave.
    seed_prover(&store, &shard, 0x51, 10_000);
    seed_leaving(&store, &shard, 0x51, 0xA1, &filter, leave, confirm, PENALTY_EPOCH - 3);
    // Unconfirmed, proposed an epoch later: expires at the next boundary.
    seed_prover(&store, &shard, 0x52, 10_000);
    seed_leaving(&store, &shard, 0x52, 0xA2, &filter, departure - 700, 0, PENALTY_EPOCH - 1);
    // Confirmed in this epoch: departs at the next boundary.
    seed_prover(&store, &shard, 0x53, 10_000);
    seed_leaving(&store, &shard, 0x53, 0xA3, &filter, departure - 700, departure + 3, PENALTY_EPOCH);
    // Kicked prover: its seniority is already gone.
    let kicked = build_sub_tree(vec![
        type_hash_leaf("prover:Prover"),
        field_leaf("prover:Prover", "PublicKey", vec![0xCD; 57]),
        field_leaf("prover:Prover", "Status", vec![1u8]),
        field_leaf("prover:Prover", "Seniority", 0u64.to_be_bytes().to_vec()),
        field_leaf("prover:Prover", "KickFrameNumber", 7u64.to_be_bytes().to_vec()),
    ]);
    store.save_vertex_underlying("vertex", "adds", &shard, &make_vertex_key(0x54), &kicked).unwrap();
    seed_leaving(&store, &shard, 0x54, 0xA4, &filter, leave, confirm, PENALTY_EPOCH - 2);
    let shared = SharedProverRegistry::new();
    shared.refresh_from_store(store.as_ref()).unwrap();
    let state = empty_state();
    let pass = penalty_pass(&shared, &state, &store, departure, Some(PENALTY_EPOCH));
    assert_eq!(pass, SeniorityPenaltyPass::default());
    assert_eq!(state.changeset_len(), 0);
}

/// Inert before activation: with the epoch unset, or set later than the
/// pass, the pass reads and writes nothing, so committed state is byte for
/// byte what it was without it, though a departure and an allocation past
/// the eviction count are due. With the epoch reached, the same inputs
/// charge and evict (the check can fail).
#[test]
fn penalties_write_nothing_before_their_epoch() {
    for (epoch, writes) in [(None, false), (Some(PENALTY_EPOCH + 1), false), (Some(PENALTY_EPOCH), true)] {
        let (_tmp, store, shared, departure, _) = departure_fixture(3, 10_000);
        let shard = ShardKey { l1: [0; 3], l2: [0xFF; 32] };
        let other = vec![0x75u8; 64];
        seed_shard_floor(&store, &shard, &other, departure, 0xD0);
        seed_prover(&store, &shard, 0x58, 10_000);
        seed_missed(&store, &shard, 0x58, 0xA8, &other, departure, 5_000);
        shared.refresh_from_store(store.as_ref()).unwrap();
        let state = empty_state();
        let pass = penalty_pass(&shared, &state, &store, departure, epoch);
        assert_eq!(!pass.is_empty(), writes, "epoch {epoch:?}");
        assert_eq!(pass.evicted.len(), usize::from(writes), "epoch {epoch:?}");
        assert_eq!(state.changeset_len() > 0, writes, "epoch {epoch:?}");
        if !writes {
            assert_eq!(shared.get_prover_info(&[0x57u8; 32]).unwrap().unwrap().seniority, 10_000);
        }
    }
}

/// The pass evicts allocations that missed 2,160 consecutive committee
/// frames, most absent first, keeping each shard's floor, and resets their
/// count; one short of it stays. Absence itself is charged by GLOBAL
/// execution, not here.
#[test]
fn allocations_that_missed_2160_committee_frames_are_evicted_within_the_floor() {
    let frame = quil_types::consensus::epoch_start_frame(PENALTY_EPOCH);
    let filter = vec![0x76u8; 64];
    let (_tmp, store) = temp_store();
    let shard = ShardKey { l1: [0; 3], l2: [0xFF; 32] };
    seed_active_filler(&store, &shard, &filter, frame, 0xE0);
    seed_active_filler(&store, &shard, &filter, frame, 0xE1);
    // Five active: the floor of four spares one, the most absent.
    for (i, missed) in [(0u8, 2_160u64), (1, 2_159), (2, 3_000)] {
        seed_prover(&store, &shard, 0x40 + i, 10_000);
        seed_missed(&store, &shard, 0x40 + i, 0xC0 + i, &filter, frame, missed);
    }
    let shared = SharedProverRegistry::new();
    shared.refresh_from_store(store.as_ref()).unwrap();
    let state = empty_state();
    let pass = penalty_pass(&shared, &state, &store, frame, Some(PENALTY_EPOCH));
    let evicted: Vec<(Vec<u8>, u64)> =
        pass.evicted.iter().map(|c| (c.prover_address.clone(), c.effective_inactive)).collect();
    assert_eq!(evicted, vec![(vec![0x42u8; 32], 3_000)]);
    let alloc = read_global_vertex(&state, &store, &shard, 0xC2);
    assert_eq!(crate::global_schema::read_field(&alloc, ALLOC_CLS, "Status").unwrap(), vec![4u8]);
    assert_eq!(u64_field(&alloc, ALLOC_CLS, "AbsentFrameCount"), 0);
    // 0x40 reached the count but the floor keeps it; 0x41 is one short.
    for byte in [0xC0u8, 0xC1] {
        let kept = read_global_vertex(&state, &store, &shard, byte);
        assert_eq!(crate::global_schema::read_field(&kept, ALLOC_CLS, "Status").unwrap(), vec![1u8]);
    }
    // With the floor spared, the next pass takes 0x40, not 0x41: the same
    // committed state (0xC2 evicted, its count reset) on a node that had not
    // run this boundary's pass.
    seed_missed(&store, &shard, 0x42, 0xC2, &filter, frame, 0);
    seed_active_filler(&store, &shard, &filter, frame, 0xE2);
    seed_active_filler(&store, &shard, &filter, frame, 0xE3);
    shared.refresh_from_store(store.as_ref()).unwrap();
    let state = empty_state();
    let again = penalty_pass(&shared, &state, &store, frame, Some(PENALTY_EPOCH));
    let evicted: Vec<Vec<u8>> = again.evicted.iter().map(|c| c.prover_address.clone()).collect();
    assert_eq!(evicted, vec![vec![0x40u8; 32]]);
    // Seniority is untouched by the pass: absence was charged frame by frame.
    let prover = read_global_vertex(&state, &store, &shard, 0x40);
    assert_eq!(u64_field(&prover, "prover:Prover", "Seniority"), 10_000);
}

/// An epoch's absence evictions do not depend on the frame its pass runs
/// at. The materializer runs the pass at the first frame of each epoch and
/// also at the first frame after a boot or a failed refresh
/// (`last_eviction_pass_epoch` starts at, and is reset to, `u64::MAX`). A
/// node that ran it at the boundary, with the member one frame short of
/// the count, evicts nothing this epoch; a node running it 30 frames later,
/// after GLOBAL execution counted the member past it, must decide the same.
#[test]
fn a_pass_later_in_its_epoch_decides_what_the_boundary_pass_decided() {
    let boundary = quil_types::consensus::epoch_start_frame(PENALTY_EPOCH);
    let filter = vec![0x77u8; 64];
    let evicted_at = |frame: u64, missed: u64| -> Vec<Vec<u8>> {
        let (_tmp, store) = temp_store();
        let shard = ShardKey { l1: [0; 3], l2: [0xFF; 32] };
        for i in 0..5u8 {
            seed_active_filler(&store, &shard, &filter, boundary, 0xE0 + i);
        }
        seed_prover(&store, &shard, 0x40, 10_000);
        seed_missed(&store, &shard, 0x40, 0xC0, &filter, boundary, missed);
        let shared = SharedProverRegistry::new();
        shared.refresh_from_store(store.as_ref()).unwrap();
        let state = empty_state();
        penalty_pass(&shared, &state, &store, frame, Some(PENALTY_EPOCH))
            .evicted
            .iter()
            .map(|c| c.prover_address.clone())
            .collect()
    };
    let short = quil_types::consensus::ABSENCE_EVICTION_FRAMES - 1;
    let at_boundary = evicted_at(boundary, short);
    assert!(at_boundary.is_empty(), "one frame short at the boundary");
    let restarted = evicted_at(boundary + 30, short + 30);
    assert_eq!(
        restarted, at_boundary,
        "DIVERGES: a pass run 30 frames into the epoch (a restart or a retry) evicts an allocation the boundary pass kept"
    );
}

/// A boundary's pass decides once. Run again at the same boundary over the
/// state holding its writes (a node restarted after the pass landed, or a
/// retry), it evicts nothing more, though an allocation past the count that
/// the per-pass cap left is still there and the floor now allows it; that
/// one waits for the next epoch's boundary, as on every other node.
#[test]
fn a_boundary_pass_run_again_at_its_boundary_decides_nothing_more() {
    let frame = quil_types::consensus::epoch_start_frame(PENALTY_EPOCH);
    let filter = vec![0x78u8; 64];
    let (_tmp, store) = temp_store();
    let shard = ShardKey { l1: [0; 3], l2: [0xFF; 32] };
    for i in 0..5u8 {
        seed_active_filler(&store, &shard, &filter, frame, 0xE0 + i);
    }
    let absent = EVICTION_MAX_PER_PASS as u8 + 1;
    for i in 0..absent {
        seed_prover(&store, &shard, 0x40 + i, 10_000);
        seed_missed(&store, &shard, 0x40 + i, 0xC0 + i, &filter, frame, 3_000 + u64::from(i));
    }
    let shared = SharedProverRegistry::new();
    shared.refresh_from_store(store.as_ref()).unwrap();
    let state = empty_state();
    let first = penalty_pass(&shared, &state, &store, frame, Some(PENALTY_EPOCH));
    assert_eq!(first.evicted.len(), EVICTION_MAX_PER_PASS, "the cap leaves the least absent");
    let stages = crate::prover_registry::boundary_pass_stages(&state, PENALTY_EPOCH).unwrap();
    assert_eq!(stages, crate::prover_registry::BOUNDARY_PASS_PENALTIES, "recorded beside its writes");
    let again = penalty_pass(&shared, &state, &store, frame, Some(PENALTY_EPOCH));
    assert_eq!(
        again,
        SeniorityPenaltyPass::default(),
        "DIVERGES: a second pass at the same boundary evicted again"
    );
}

/// The pass decides into its state alone: a try whose state is discarded
/// (the boundary pass tried again after a fault) leaves the registry and the
/// penalty log as they were, and the charge reaches the cache once, when the
/// pass that landed is noted. The penalty log is read through this process's
/// own prover, the departing one here (nextest runs each test in its own
/// process).
#[test]
fn a_decided_pass_reaches_the_registry_once_noted() {
    use crate::global_intrinsic::prover_shard_update::LOCAL_PROVER_ADDRESS;
    let _ = LOCAL_PROVER_ADDRESS.set(vec![0x57; 32]);
    assert_eq!(LOCAL_PROVER_ADDRESS.get(), Some(&vec![0x57u8; 32]), "the departing prover is this process's own");
    let (_tmp, store, shared, departure, _) = departure_fixture(3, 10_000);
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(PENALTY_EPOCH));
    let discarded = shared.decide_seniority_penalties(departure, &empty_state(), Some(store.as_ref())).unwrap();
    let landed = shared.decide_seniority_penalties(departure, &empty_state(), Some(store.as_ref())).unwrap();
    let decided = shared.get_prover_info(&[0x57u8; 32]).unwrap().unwrap().seniority;
    let logged_before = crate::seniority_penalty_log::own_charged_at();
    shared.note_seniority_penalties(departure, &landed).unwrap();
    let noted = shared.get_prover_info(&[0x57u8; 32]).unwrap().unwrap().seniority;
    let logged = crate::seniority_penalty_log::own_charged_at();
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    assert_eq!(decided, 10_000, "DIVERGES: a discarded try of the pass changed the registry");
    assert_eq!(logged_before, 0, "LOGGED_PER_TRY: a try of the pass was logged before it landed");
    assert_eq!(discarded, landed, "DIVERGES: a retried pass decided differently");
    assert_eq!(landed.penalties.len(), 1);
    assert_eq!(noted, 2_800);
    assert_eq!(logged, departure, "the pass that landed is logged");
}

/// An eviction decides into its state alone: a try whose state is discarded
/// (the boundary pass retried after a local fault, its commit failed)
/// leaves the registry as it was, so the retry kicks what the first try
/// did, as on every node whose first try landed. Were the try to mark its
/// kicks in the cache, the retry would skip them and the shard floors would
/// shift: it would kick another, smaller set and record the stage done.
/// The kicks reach the cache once noted.
#[test]
fn a_retried_eviction_try_kicks_what_its_first_try_kicked() {
    // Inactivity evictions: 40 stale allocations, the per-pass cap takes 25.
    let frame = quil_types::consensus::EVICTION_INACTIVITY_START_FRAME + 900;
    let filter_a = vec![0x61u8; 64];
    let filter_b = vec![0x62u8; 64];
    let (_tmp, store) = temp_store();
    let shard = ShardKey { l1: [0; 3], l2: [0xFF; 32] };
    for i in 0u8..20 {
        seed_prover(&store, &shard, i, 0);
        seed_allocation(&store, &shard, i, 0x20 + i, &filter_a, 100, frame);
        seed_allocation(&store, &shard, i, 0xA0 + i, &filter_b, 100, frame);
    }
    let filters = [filter_a.as_slice(), filter_b.as_slice()];
    seed_fresh_members(&store, &shard, &filters, frame, 40, 0x5A);
    let shared = SharedProverRegistry::new();
    shared.refresh_from_store(store.as_ref()).unwrap();
    let halts: HashMap<Vec<u8>, u64> = HashMap::new();
    let kick = || {
        shared
            .evict_inactive_provers(frame, 500, &halts, &empty_state(), Some(store.as_ref()))
            .unwrap()
    };
    let discarded = kick();
    let landed = kick();
    assert_eq!(
        landed, discarded,
        "DIVERGES: a retried eviction try kicked another set than its first try"
    );
    assert_eq!(landed.len(), 25);
    assert_eq!(shared.find_eviction_candidates(frame, 500, &halts).len(), 40);
    shared.note_evictions(frame, &landed).unwrap();
    assert_eq!(
        shared.find_eviction_candidates(frame, 500, &halts).len(),
        15,
        "the kicks reach the registry once noted"
    );

    // Absence evictions in the penalty pass: six active, two past the count;
    // the floor of four lets both go.
    let boundary = quil_types::consensus::epoch_start_frame(PENALTY_EPOCH);
    let filter = vec![0x79u8; 64];
    let (_tmp, store) = temp_store();
    for i in 0..4u8 {
        seed_active_filler(&store, &shard, &filter, boundary, 0xE0 + i);
    }
    for i in 0..2u8 {
        seed_prover(&store, &shard, 0x40 + i, 10_000);
        seed_missed(&store, &shard, 0x40 + i, 0xC0 + i, &filter, boundary, 3_000 + u64::from(i));
    }
    let shared = SharedProverRegistry::new();
    shared.refresh_from_store(store.as_ref()).unwrap();
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(PENALTY_EPOCH));
    let discarded = shared.decide_seniority_penalties(boundary, &empty_state(), Some(store.as_ref())).unwrap();
    let landed = shared.decide_seniority_penalties(boundary, &empty_state(), Some(store.as_ref())).unwrap();
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    assert_eq!(
        landed, discarded,
        "DIVERGES: a retried penalty pass evicted another set than its first try"
    );
    assert_eq!(landed.evicted.len(), 2);
    shared.note_seniority_penalties(boundary, &landed).unwrap();
    let still_active = |prover: u8| {
        shared.get_prover_info(&[prover; 32]).unwrap().unwrap().allocations[0].status
            == ProverStatus::Active
    };
    assert!(!still_active(0x40) && !still_active(0x41), "the kicks reach the registry once noted");
}

/// Save an allocation vertex of `leaves`, keyed `make_vertex_key(alloc_byte)`,
/// holding two keys under its `KickFrameNumber` as well: one byte longer
/// than the field's own key, so that key ends inside the prefix of the
/// branch they share and a kick cannot write the field.
fn seed_unkickable(store: &RocksHypergraphStore, shard: &ShardKey, alloc_byte: u8, mut leaves: Vec<LeafNode>) {
    let key = field_key(ALLOC_CLS, "KickFrameNumber").unwrap();
    for tail in [0x00u8, 0x04] {
        let mut under = key.clone();
        under.push(tail);
        leaves.push(LeafNode {
            key: under,
            value: vec![1],
            hash_target: Vec::new(),
            commitment: vec![0u8; 64],
            size: BigInt::from(0u64),
        });
    }
    store
        .save_vertex_underlying("vertex", "adds", shard, &make_vertex_key(alloc_byte), &build_sub_tree(leaves))
        .unwrap();
}

/// A kick the allocation vertex cannot take (keys under the field it writes)
/// is the committed state's own refusal, alike on every node holding it, in
/// the eviction stage and in the penalty pass's absence evictions both: the
/// materializer records the stage refused and the frame goes on. Returned
/// as any other error it would be a local fault, and every node would hold
/// its frame at that boundary for good. A refused kick reaches no registry.
#[test]
fn a_kick_the_allocation_vertex_cannot_take_is_refused_by_the_state() {
    let refused = |what: &str, result: QuilResult<String>| match result {
        Err(error) if error.is_state_refused() => {}
        other => panic!(
            "DIVERGES: a kick the allocation vertex cannot take ({what}) was not the state's refusal: {other:?}"
        ),
    };

    // Inactivity evictions: 40 stale allocations, every one unkickable.
    let frame = quil_types::consensus::EVICTION_INACTIVITY_START_FRAME + 900;
    let filter_a = vec![0x63u8; 64];
    let filter_b = vec![0x64u8; 64];
    let (_tmp, store) = temp_store();
    let shard = ShardKey { l1: [0; 3], l2: [0xFF; 32] };
    let epoch = quil_types::consensus::epoch_for_frame(frame).to_be_bytes().to_vec();
    for i in 0u8..20 {
        seed_prover(&store, &shard, i, 0);
        for (alloc_byte, filter) in [(0x20 + i, &filter_a), (0xA0 + i, &filter_b)] {
            seed_unkickable(
                &store,
                &shard,
                alloc_byte,
                vec![
                    type_hash_leaf(ALLOC_CLS),
                    field_leaf(ALLOC_CLS, "Prover", vec![i; 32]),
                    field_leaf(ALLOC_CLS, "Status", vec![1u8]),
                    field_leaf(ALLOC_CLS, "ConfirmationFilter", filter.clone()),
                    field_leaf(ALLOC_CLS, "LastActiveFrameNumber", 100u64.to_be_bytes().to_vec()),
                    field_leaf(ALLOC_CLS, "Epoch", epoch.clone()),
                ],
            );
        }
    }
    let filters = [filter_a.as_slice(), filter_b.as_slice()];
    seed_fresh_members(&store, &shard, &filters, frame, 40, 0x5A);
    let shared = SharedProverRegistry::new();
    shared.refresh_from_store(store.as_ref()).unwrap();
    let halts: HashMap<Vec<u8>, u64> = HashMap::new();
    assert_eq!(shared.find_eviction_candidates(frame, 500, &halts).len(), 40, "SETUP: 40 candidates");
    let kicked = shared.evict_inactive_provers(frame, 500, &halts, &empty_state(), Some(store.as_ref()));
    refused("eviction stage", kicked.map(|kicked| format!("kicked {}", kicked.len())));
    assert_eq!(
        shared.find_eviction_candidates(frame, 500, &halts).len(),
        40,
        "a refused kick reaches no registry"
    );

    // Absence evictions in the penalty pass: six active, two past the count
    // and unkickable; the floor of four lets both go.
    let boundary = quil_types::consensus::epoch_start_frame(PENALTY_EPOCH);
    let filter = vec![0x7Au8; 64];
    let (_tmp, store) = temp_store();
    for i in 0..4u8 {
        seed_active_filler(&store, &shard, &filter, boundary, 0xE0 + i);
    }
    let epoch = quil_types::consensus::epoch_for_frame(boundary).to_be_bytes().to_vec();
    for i in 0..2u8 {
        seed_prover(&store, &shard, 0x40 + i, 10_000);
        let missed = 3_000 + u64::from(i);
        seed_unkickable(
            &store,
            &shard,
            0xC0 + i,
            vec![
                type_hash_leaf(ALLOC_CLS),
                field_leaf(ALLOC_CLS, "Prover", vec![0x40 + i; 32]),
                field_leaf(ALLOC_CLS, "Status", vec![1u8]),
                field_leaf(ALLOC_CLS, "ConfirmationFilter", filter.clone()),
                field_leaf(ALLOC_CLS, "LastActiveFrameNumber", boundary.to_be_bytes().to_vec()),
                field_leaf(ALLOC_CLS, "Epoch", epoch.clone()),
                field_leaf(ALLOC_CLS, "AbsentFrameCount", missed.to_be_bytes().to_vec()),
            ],
        );
    }
    let shared = SharedProverRegistry::new();
    shared.refresh_from_store(store.as_ref()).unwrap();
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(PENALTY_EPOCH));
    let pass = shared.decide_seniority_penalties(boundary, &empty_state(), Some(store.as_ref()));
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    refused("absence evictions", pass.map(|pass| format!("{pass:?}")));
    let still_active = |prover: u8| {
        shared.get_prover_info(&[prover; 32]).unwrap().unwrap().allocations[0].status
            == ProverStatus::Active
    };
    assert!(still_active(0x40) && still_active(0x41), "a refused kick reaches no registry");
}
