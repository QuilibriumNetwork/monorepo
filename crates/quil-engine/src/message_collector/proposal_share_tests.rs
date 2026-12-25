//! What each class of message keeps of a full GLOBAL proposal: active
//! provers' storage epoch proofs 4 MiB (2.75 MiB, or the length of the one
//! due soonest, while active provers' committee handoffs wait too), prover
//! lifecycle operations 1 MiB, the sender holding the least of it first, both
//! only as far as they need it; and a message over 1 MiB goes behind the
//! smaller ones. Before, the first to arrive took the room of all. And what a
//! full rank holds of the operations, the sender holding the most messages or
//! bytes, whichever ran out, giving way, and of committee handoffs. The sizes
//! are written out, not read from the constants, so the tests also run on a
//! build without them.

use super::seal_starvation_tests::{archive, settlement};
use super::*;
use crate::frame_bound::{check_global_block, check_global_frame};
use quil_execution::global_intrinsic::frame_header::{
    FrameHeader, GlobalFrameHeader, TYPE_FRAME_HEADER,
};
use quil_execution::global_intrinsic::handoff::TYPE_COMMITTEE_HANDOFF;
use quil_execution::global_intrinsic::storage_seat::settlement_window;
use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};

/// A GLOBAL proposal's message bytes.
const PROPOSAL: usize = 12 << 20;
/// A type GLOBAL does not execute: any user's bundle.
const USER: u32 = 0x7f00_0001;
const JOIN: u32 = 0x0301;
const LEAVE: u32 = 0x0302;
const CONFIRM: u32 = 0x0305;
/// Every prover lifecycle operation: join, leave, pause, resume, confirm,
/// reject, kick, update and seniority merge.
const LIFECYCLE: [u32; 9] = [
    JOIN, LEAVE, 0x0303, 0x0304, CONFIRM, 0x0306, 0x0307, 0x0308, 0x031A,
];

/// A bundle of `requests` requests of type `kind` with `len` bytes each,
/// distinct for each `id`.
fn bundle_of(kind: u32, id: u32, len: usize, requests: usize) -> Vec<u8> {
    let mut inner_bytes = kind.to_be_bytes().to_vec();
    inner_bytes.extend_from_slice(&id.to_be_bytes());
    inner_bytes.resize(len.max(8), 0);
    let request = CanonicalMessageRequest {
        inner_type_prefix: kind,
        inner_bytes,
    };
    CanonicalMessageBundle {
        requests: vec![Some(request); requests],
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap()
}

/// [`bundle_of`] one request.
fn message(kind: u32, id: u32, len: usize) -> Vec<u8> {
    bundle_of(kind, id, len, 1)
}

/// The frame [`archive`]'s next proposal makes.
fn next_frame() -> u64 {
    settlement_window(1478).0 + 1
}

/// Shard `shard`'s frame header, about 256 KiB, which [`next_frame`] may
/// carry.
fn header(shard: u8) -> Vec<u8> {
    header_of(shard, 1)
}

/// [`header`] of the shard's frame `frame_number`.
fn header_of(shard: u8, frame_number: u64) -> Vec<u8> {
    header_sized(shard, frame_number, 256 << 10)
}

/// [`header_of`] with an output of `len` bytes.
fn header_sized(shard: u8, frame_number: u64, len: usize) -> Vec<u8> {
    let header = FrameHeader {
        address: vec![shard; 32],
        frame_number,
        global_frame_number: next_frame() - 1,
        output: vec![shard; len],
        ..Default::default()
    };
    CanonicalMessageBundle {
        requests: vec![Some(CanonicalMessageRequest {
            inner_type_prefix: TYPE_FRAME_HEADER,
            inner_bytes: header.to_canonical_bytes().unwrap(),
        })],
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap()
}

/// Hold `message` at `rank` as the active prover `peer` sent it.
fn hold(mc: &MessageCollector, rank: u64, message: &[u8], peer: u32) {
    assert_eq!(
        mc.add_message_outcome_by(
            rank,
            message.to_vec(),
            Provenance::Prover,
            &peer.to_be_bytes()
        ),
        SubmitOutcome::Accepted,
        "premise: the message is held"
    );
}

/// Hold shard proofs of 2 MiB, each from a peer of its own.
fn hold_headers(mc: &MessageCollector) -> Vec<Vec<u8>> {
    let headers: Vec<Vec<u8>> = (1..=8).map(header).collect();
    for (peer, header) in (1000..).zip(&headers) {
        hold(mc, 1, header, peer);
    }
    headers
}

/// Hold active provers' storage epoch proofs `ids` of `len` bytes.
fn hold_seals(mc: &MessageCollector, ids: std::ops::Range<u32>, len: usize) -> Vec<Vec<u8>> {
    ids.map(|id| {
        let seal = settlement(id, len);
        hold(mc, 1, &seal, 2000 + id);
        seal
    })
    .collect()
}

/// Hold one peer's bundles at `rank`, more than a proposal carries: 5,000
/// of 3 KB, then small ones for the room the last of those misses.
fn flood(mc: &MessageCollector, rank: u64) -> Vec<Vec<u8>> {
    let first = rank as u32 * 10_000;
    let bundles: Vec<Vec<u8>> = (0..5200)
        .map(|n| message(USER, first + n, if n < 5000 { 3072 } else { 8 }))
        .collect();
    for bundle in &bundles {
        hold(mc, rank, bundle, 1);
    }
    bundles
}

/// What a GLOBAL proposal of [`next_frame`] at `rank` copies from `mc`.
fn proposed(mc: &MessageCollector, rank: u64) -> Vec<Vec<u8>> {
    mc.snapshot_for_proposal(rank, PROPOSAL, 100_000, Some(next_frame()), &[])
        .unwrap()
        .into_iter()
        .map(|(data, _)| data)
        .collect()
}

fn bytes(messages: &[Vec<u8>]) -> usize {
    messages.iter().map(Vec::len).sum()
}

/// How many of `of` are in `taken`.
fn carried(taken: &[Vec<u8>], of: &[Vec<u8>]) -> usize {
    let taken: HashSet<&Vec<u8>> = taken.iter().collect();
    of.iter().filter(|m| taken.contains(m)).count()
}

/// The lines containing `text` that `act` logs.
fn lines(text: &str, act: impl FnOnce()) -> Vec<String> {
    #[derive(Clone, Default)]
    struct Lines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, act);
    let logged = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    let found = logged.lines().filter(|line| line.contains(text));
    found.map(str::to_owned).collect()
}

/// A prover operation rides beside more bundles of one peer than a proposal
/// carries, all held before it, and again at the next two ranks as the peer
/// fills each.
#[test]
fn a_prover_operation_rides_beside_one_peers_many_bundles() {
    let mc = archive();
    for rank in 1..=3 {
        let bundles = flood(&mc, rank);
        assert!(bytes(&bundles) > PROPOSAL, "premise: they fill a proposal");
        let confirm = message(CONFIRM, rank as u32, 200);
        hold(&mc, rank, &confirm, 2);
        let taken = proposed(&mc, rank);
        assert!(
            taken.contains(&confirm),
            "MANY-TOOK-OPERATION: at rank {rank} one peer's bundles left a prover operation no room"
        );
        mc.mark_finalized(&taken);
    }
}

/// It rides beside one message that fits the whole room shard proofs leave.
#[test]
fn a_prover_operation_rides_beside_one_message_of_all_the_room() {
    let mc = archive();
    let headers = hold_headers(&mc);
    let one = message(USER, 1, PROPOSAL / 3 * 2);
    let rest = PROPOSAL - bytes(&headers) - one.len();
    let other = message(USER, 2, rest - 100);
    hold(&mc, 1, &one, 1);
    hold(&mc, 1, &other, 1);
    let confirm = message(CONFIRM, 1, 200);
    hold(&mc, 1, &confirm, 2);
    assert!(
        proposed(&mc, 1).contains(&confirm),
        "LARGE-TOOK-OPERATION: large messages left a prover operation no room"
    );
}

/// Four active provers' storage epoch proofs of 1 MiB ride beside 2 MiB of
/// shard proofs and a message of 8 MiB held before them, which rides once
/// they have.
#[test]
fn storage_epoch_proofs_ride_beside_one_large_message() {
    let mc = archive();
    let large = message(USER, 1, 8 << 20);
    hold(&mc, 1, &large, 1);
    let headers = hold_headers(&mc);
    let seals = hold_seals(&mc, 1..5, 1 << 20);
    let confirm = message(CONFIRM, 1, 200);
    hold(&mc, 1, &confirm, 2);
    let taken = proposed(&mc, 1);
    let count = carried(&taken, &seals);
    assert_eq!(
        count, 4,
        "LARGE-TOOK-SEALS: one message left {count} of 4 storage epoch proofs room"
    );
    assert_eq!(carried(&taken, &headers), 8, "the shard proofs ride too");
    assert!(taken.contains(&confirm), "the prover operation rides too");
    mc.mark_finalized(&taken);
    assert!(
        proposed(&mc, 1) == [large],
        "LARGE-NEVER-RODE: the large message did not ride once it fit"
    );
}

/// Every prover lifecycle operation keeps its room, and by what it is: one
/// from a sender that is no active prover, as one still joining, rides too.
#[test]
fn every_lifecycle_operation_rides_whoever_delivered_it() {
    let mc = archive();
    flood(&mc, 1);
    let mut operations = Vec::new();
    for (peer, kind) in (10..).zip(LIFECYCLE) {
        for (id, provenance) in [(1, Provenance::Prover), (2, Provenance::Other)] {
            let operation = message(kind, id, 200);
            let outcome = mc.add_message_outcome_by(
                1,
                operation.clone(),
                provenance,
                &(id * 100 + peer).to_be_bytes(),
            );
            assert_eq!(outcome, SubmitOutcome::Accepted, "premise: held");
            operations.push(operation);
        }
    }
    let count = carried(&proposed(&mc, 1), &operations);
    assert_eq!(
        count, 18,
        "OPERATION-BY-RELAY: {count} of 18 prover operations rode, 9 of them from no active prover"
    );
}

/// Of the prover operations' room no sender of four takes more than a
/// quarter while the others' wait, and one alone takes all of it.
#[test]
fn a_sender_takes_a_quarter_of_the_operations_room_while_others_wait() {
    // About 8 KB each: 31 fit a quarter of 1 MiB, 127 all of it.
    let operations = |sender: u32, count: u32| -> Vec<Vec<u8>> {
        let ids = sender * 1000..sender * 1000 + count;
        ids.map(|id| message(LEAVE, id, 8192)).collect()
    };
    let mc = archive();
    flood(&mc, 1);
    let first = operations(2, 200);
    for operation in &first {
        hold(&mc, 1, operation, 2);
    }
    let alone = carried(&proposed(&mc, 1), &first);
    assert_eq!(
        alone, 127,
        "OPERATIONS-ROOM: one sender's operations alone took {alone} places, not all the room"
    );
    let mut others = Vec::new();
    for sender in 3..=5 {
        for operation in operations(sender, 31) {
            hold(&mc, 1, &operation, sender);
            others.push(operation);
        }
    }
    let taken = proposed(&mc, 1);
    let count = carried(&taken, &others);
    assert_eq!(
        count, 93,
        "SENDER-TOOK-OPERATIONS: one sender's operations left {count} of 93 others room"
    );
    let count = carried(&taken, &first);
    assert!(
        (31..40).contains(&count),
        "the first sender keeps its quarter and what is left: {count}"
    );
}

/// A message over 1 MiB rides after every smaller one, and in the next
/// proposal with room: smaller ones do not keep it out for good.
#[test]
fn a_large_message_rides_after_the_smaller_ones() {
    let mc = archive();
    let large = message(USER, 0, 8 << 20);
    hold(&mc, 1, &large, 1);
    let smaller: Vec<Vec<u8>> = (1..=90).map(|n| message(USER, n, 64 << 10)).collect();
    for bundle in &smaller {
        hold(&mc, 1, bundle, 2);
    }
    let taken = proposed(&mc, 1);
    let count = carried(&taken, &smaller);
    assert_eq!(
        count, 90,
        "LARGE-RODE-FIRST: one large message left {count} of 90 smaller ones room"
    );
    mc.mark_finalized(&taken);
    let next = message(USER, 100, 64 << 10);
    hold(&mc, 2, &next, 2);
    let taken = proposed(&mc, 2);
    assert_eq!(
        carried(&taken, &[large, next]),
        2,
        "LARGE-NEVER-RODE: the large message did not ride once it fit"
    );
}

/// The room storage epoch proofs and prover operations do not need goes to
/// the other messages: a proposal with one of each is full.
#[test]
fn the_room_a_class_does_not_need_goes_to_the_others() {
    let mc = archive();
    flood(&mc, 1);
    let seals = hold_seals(&mc, 1..2, 650_000);
    hold(&mc, 1, &message(CONFIRM, 1, 200), 2);
    let taken = proposed(&mc, 1);
    assert_eq!(carried(&taken, &seals), 1, "the storage epoch proof rides");
    let left = PROPOSAL - bytes(&taken);
    assert!(
        left < 4096,
        "FLOOR-WASTED: a proposal left {left} bytes empty while messages waited"
    );
}

/// A proposal with room for everything carries it in the order it always
/// had: by rank and arrival, whatever its class or size, bundles of many
/// requests last.
#[test]
fn a_proposal_below_the_budget_keeps_its_order() {
    let mc = archive();
    let many = bundle_of(USER, 9, 100, 17);
    let first = [
        message(USER, 1, 2 << 20),
        settlement(1, 650_000),
        message(USER, 2, 3072),
        header(1),
        message(CONFIRM, 1, 200),
        message(TYPE_COMMITTEE_HANDOFF, 1, 58_000),
        message(LEAVE, 1, 300 << 10),
    ];
    let second = [message(USER, 3, 100), message(JOIN, 1, 4096)];
    hold(&mc, 1, &many, 1);
    for (peer, message) in (2..).zip(&first) {
        hold(&mc, 1, message, peer);
    }
    for (peer, message) in (20..).zip(&second) {
        hold(&mc, 2, message, peer);
    }
    let mut expected: Vec<Vec<u8>> = first.into_iter().chain(second).collect();
    expected.push(many);
    assert!(
        proposed(&mc, 2) == expected,
        "ORDER-CHANGED: a proposal below the budget is not in its rank and arrival order"
    );
}

/// The canonical GLOBAL block carrying `bundles`.
fn block(bundles: &[Vec<u8>]) -> Vec<u8> {
    let header = GlobalFrameHeader::default().to_canonical_bytes().unwrap();
    let mut block = crate::consensus_wire::GLOBAL_FRAME_TYPE
        .to_be_bytes()
        .to_vec();
    block.extend_from_slice(&(header.len() as u32).to_be_bytes());
    block.extend_from_slice(&header);
    block.extend_from_slice(&(bundles.len() as u32).to_be_bytes());
    for bundle in bundles {
        block.extend_from_slice(&(bundle.len() as u32).to_be_bytes());
        block.extend_from_slice(bundle);
    }
    block
}

/// What rides is the leader's choice: a member admits a full proposal's
/// block, and one filled in arrival order, by the same bounds; and leaders
/// of both kinds in turn carry every message once.
#[test]
fn members_admit_a_proposal_whichever_order_its_leader_took() {
    let mc = archive();
    let mut held = flood(&mc, 1);
    let large = message(USER, 1, 7 << 20);
    hold(&mc, 1, &large, 1);
    held.push(large);
    held.extend(hold_headers(&mc));
    held.extend(hold_seals(&mc, 1..5, 1 << 20));
    for id in 0..50 {
        let operation = message(CONFIRM, id, 200);
        hold(&mc, 1, &operation, 100 + id);
        held.push(operation);
    }
    let limits = crate::frame_materializer::GlobalParentLimits::default();
    assert_eq!(limits.max_proposal_message_bytes, PROPOSAL, "premise");
    let mut waiting = held.clone();
    for turn in 0..12 {
        if waiting.is_empty() {
            break;
        }
        let taken = if turn % 2 == 0 {
            proposed(&mc, 1)
        } else {
            let mut room = PROPOSAL;
            let fits = |message: &&Vec<u8>| {
                let fits = message.len() <= room;
                room -= if fits { message.len() } else { 0 };
                fits
            };
            waiting.iter().filter(fits).cloned().collect()
        };
        assert!(
            bytes(&taken) <= PROPOSAL,
            "PROPOSAL-PAST-BYTES: a proposal of {} bytes",
            bytes(&taken)
        );
        let block = block(&taken);
        for admitted in [check_global_block(&block), check_global_frame(&block)] {
            assert_eq!(
                admitted.map(|items| items.bundles).ok(),
                Some(taken.len()),
                "a member refuses the block of turn {turn}"
            );
        }
        mc.mark_finalized(&taken);
        let taken: HashSet<Vec<u8>> = taken.into_iter().collect();
        let before = waiting.len();
        waiting.retain(|message| !taken.contains(message));
        assert_eq!(before - waiting.len(), taken.len(), "each rides once");
    }
    assert!(waiting.is_empty(), "{} messages never rode", waiting.len());
}

/// Fill `rank`'s room for other messages to the last bytes, with peer 1's
/// bundles numbered from `first`.
fn fill_rank(mc: &MessageCollector, rank: u64, first: u32) {
    let full = SubmitOutcome::Filtered(Refusal::ShareFull(Share::Unreserved));
    let mut id = first;
    let mut len = 1 << 20;
    while len >= 8 {
        id += 1;
        if submit(mc, rank, &message(USER, id, len), 1) == full {
            len /= 2;
        }
    }
    assert_eq!(
        submit(mc, rank, &message(USER, first, 200), 1),
        full,
        "premise: full"
    );
}

/// What becomes of `message` sent by the active prover `peer` at `rank`.
fn submit(mc: &MessageCollector, rank: u64, message: &[u8], peer: u32) -> SubmitOutcome {
    let peer = peer.to_be_bytes();
    mc.add_message_outcome_by(rank, message.to_vec(), Provenance::Prover, &peer)
}

/// A prover operation of `kind` whose bundle has exactly `len` bytes.
fn operation_of(kind: u32, id: u32, len: usize) -> Vec<u8> {
    let around = message(kind, id, 1000).len() - 1000;
    let operation = message(kind, id, len - around);
    assert_eq!(operation.len(), len, "premise: its size");
    operation
}

/// Four senders' operations of 256 KiB, which together fill the
/// operations' room to the byte, from peers 11 to 14.
fn four_large(rank: u64) -> Vec<Vec<u8>> {
    let first = rank as u32 * 100;
    (first..first + 4)
        .map(|id| operation_of(JOIN, id, 256 << 10))
        .collect()
}

/// How many of `of` `rank` holds.
fn held(mc: &MessageCollector, rank: u64, of: &[Vec<u8>]) -> usize {
    let buffers = mc.buffers.read().unwrap();
    of.iter()
        .filter(|m| buffers[&rank].contains(&message_key(m)))
        .count()
}

/// A small prover operation rides beside four senders' that fill the
/// operations' room and other bundles that fill the rest, at three ranks in
/// a row: the sender that would hold the least of the room goes first.
#[test]
fn a_small_operation_rides_beside_four_large_ones() {
    let mc = archive();
    for rank in 1..=3 {
        flood(&mc, rank);
        let large = four_large(rank);
        for (peer, operation) in (11..).zip(&large) {
            hold(&mc, rank, operation, peer);
        }
        let confirm = message(CONFIRM, rank as u32, 200);
        hold(&mc, rank, &confirm, 2);
        let taken = proposed(&mc, rank);
        assert!(
            taken.contains(&confirm),
            "FOUR-TOOK-OPERATION: at rank {rank} four senders' operations left a fifth's no room"
        );
        assert_eq!(
            carried(&taken, &large),
            3,
            "the large ones take what the small one left"
        );
        mc.mark_finalized(&taken);
    }
}

/// With a rank's room for operations full, one is held whose sender would
/// then hold less of it than the sender holding the most, whose newest
/// leaves for it, at three ranks in a row; one whose sender would hold as
/// much is refused and takes nothing.
#[test]
fn a_full_operations_room_holds_a_smaller_senders_operation() {
    let mc = archive();
    for rank in 1..=3 {
        fill_rank(&mc, rank, rank as u32 * 10_000);
        let large = four_large(rank);
        for (peer, operation) in (11..).zip(&large) {
            hold(&mc, rank, operation, peer);
        }
        let confirm = message(CONFIRM, rank as u32, 200);
        assert_eq!(
            submit(&mc, rank, &confirm, 2),
            SubmitOutcome::Accepted,
            "FOUR-REFUSED-OPERATION: at rank {rank} four senders' operations kept a fifth's out"
        );
        assert_eq!(held(&mc, rank, &large), 3, "one large operation left");
        let as_large = operation_of(JOIN, rank as u32 * 100 + 50, 256 << 10);
        assert_eq!(
            submit(&mc, rank, &as_large, 15),
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Unreserved)),
            "LARGE-DISPLACED: an operation took the room of a sender holding no more"
        );
        assert_eq!(held(&mc, rank, &large), 3, "a refused one takes nothing");
        let taken = proposed(&mc, rank);
        assert!(taken.contains(&confirm), "it rides");
        mc.mark_finalized(&taken);
    }
}

/// The operations that leave for a larger one are the newest of the sender
/// holding the most, and no more than it needs.
#[test]
fn the_newest_operations_of_the_largest_holder_leave() {
    let mc = archive();
    fill_rank(&mc, 1, 0);
    // 128 of 8 KiB fill the room: 28 from one sender, then 100 from another.
    let few: Vec<Vec<u8>> = (0..28).map(|id| operation_of(LEAVE, id, 8192)).collect();
    let many: Vec<Vec<u8>> = (100..200).map(|id| operation_of(LEAVE, id, 8192)).collect();
    for operation in &many {
        hold(&mc, 1, operation, 3);
    }
    for operation in &few {
        hold(&mc, 1, operation, 4);
    }
    let join = operation_of(JOIN, 1, 80 << 10);
    assert_eq!(
        submit(&mc, 1, &join, 5),
        SubmitOutcome::Accepted,
        "HOLDER-KEPT-ROOM: a sender holding 800 KiB kept one of 80 KiB out"
    );
    assert_eq!(held(&mc, 1, &few), 28, "the smaller holder keeps its own");
    assert_eq!(
        (held(&mc, 1, &many[..90]), held(&mc, 1, &many[90..])),
        (90, 0),
        "HOLDER-OLDEST-LEFT: not its newest ten operations left"
    );
}

/// A rank whose room for other messages is full still holds prover
/// operations, all their part for one sender alone, another sender's in
/// place of its newest, and shard proofs and storage epoch proofs beside
/// them.
#[test]
fn a_rank_full_of_other_messages_holds_prover_operations() {
    let mc = archive();
    fill_rank(&mc, 1, 0);
    let submit = |message: Vec<u8>, peer: u32| submit(&mc, 1, &message, peer);
    assert_eq!(
        submit(message(CONFIRM, 1, 200), 2),
        SubmitOutcome::Accepted,
        "RANK-REFUSED-OPERATION: a rank full of other messages refused a prover operation"
    );
    let held = (0..200)
        .take_while(|id| submit(message(LEAVE, *id, 8192), 3) == SubmitOutcome::Accepted)
        .count();
    assert_eq!(held, 127, "one sender alone holds what is left of 1 MiB");
    assert_eq!(
        submit(message(LEAVE, 1000, 8192), 4),
        SubmitOutcome::Accepted,
        "another sender's operation is held in place of one"
    );
    hold_headers(&mc);
    hold_seals(&mc, 1..5, 1 << 20);
}

/// The line of a full proposal names, for each kind it left, how many
/// messages, their bytes and the oldest's age in ranks.
#[test]
fn a_full_proposal_logs_what_it_left_of_each_kind() {
    let mc = archive();
    let bundles = flood(&mc, 1);
    hold(&mc, 3, &message(CONFIRM, 1, 200), 2);
    let mut taken = Vec::new();
    let found = lines("GLOBAL proposal budget full", || taken = proposed(&mc, 3));
    assert_eq!(found.len(), 1, "one line: {found:?}");
    let count = bundles.len() - carried(&taken, &bundles);
    let left = bytes(&bundles) + bytes(&[message(CONFIRM, 1, 200)]) - bytes(&taken);
    let expected = format!(" left=other={count}/{left}/2 ");
    assert!(
        count > 0 && found[0].contains(&expected),
        "LEFT-UNNAMED: the line does not say{expected}: {}",
        found[0]
    );
}

/// The messages that age out with no frame having carried them are counted
/// by kind, in one line for the finalized rank that drops them.
#[test]
fn messages_that_age_out_are_counted_by_kind() {
    let mc = archive();
    let leaves = [message(LEAVE, 1, 200), message(LEAVE, 2, 200)];
    let user = message(USER, 1, 3072);
    let rode = message(CONFIRM, 1, 200);
    for (peer, message) in (1..).zip(leaves.iter().chain([&user, &rode])) {
        hold(&mc, 1, message, peer);
    }
    mc.mark_finalized(&[rode]);
    let found = lines("aged out", || {
        for rank in 2..=20 {
            mc.prune_after_finalization(rank);
        }
    });
    let expected = format!(
        "aged=other=1/{},prover_leave=2/{}",
        user.len(),
        bytes(&leaves)
    );
    assert!(
        found.len() == 1 && found[0].contains(&expected),
        "AGED-UNNAMED: not one line saying {expected}: {found:?}"
    );
}

/// The operations that left a full rank for another sender's are counted by
/// kind on one line a minute, the last of them logged by the node's timer
/// though no frame finalizes, and those that leave as ranks are filed
/// together too.
#[test]
fn operations_that_gave_their_place_are_counted_by_kind() {
    let mc = archive();
    fill_rank(&mc, 1, 0);
    for (peer, operation) in (11..).zip(&four_large(1)) {
        hold(&mc, 1, operation, peer);
    }
    let started = Instant::now();
    let after = |secs| started + Duration::from_secs(secs);
    let found = lines("gave their place", || {
        for id in 1..=2 {
            // The second needs more than the first left of the room.
            let large = operation_of(CONFIRM, id, 200 << 10);
            assert_eq!(
                submit(&mc, 1, &large, 20 + id),
                SubmitOutcome::Accepted,
                "premise: it takes the place of one"
            );
        }
        mc.report_counts_left_at(after(30));
        mc.report_counts_left_at(after(120));
        mc.report_counts_left_at(after(240));
    });
    let one = "displaced=prover_join=1/262144";
    assert!(
        found.len() == 2 && found.iter().all(|line| line.contains(one)),
        "DISPLACED-UNNAMED: not two lines saying {one}: {found:?}"
    );

    let mc = archive();
    fill_rank(&mc, 1, 10_000);
    for (peer, operation) in (11..).zip(&four_large(1)) {
        hold(&mc, 1, operation, peer);
    }
    fill_rank(&mc, 2, 20_000);
    hold(&mc, 3, &message(CONFIRM, 1, 200), 2);
    let found = lines("gave their place", || {
        mc.rebase_ranks();
        mc.report_counts_left_at(after(240));
    });
    assert!(
        found.len() == 1 && found[0].contains(one),
        "REBASE-DISPLACED-UNNAMED: not one line saying {one}: {found:?}"
    );
}

/// An epoch boundary's 646 committee handoffs, 37.7 MB, ride within four
/// proposals, and the prover operations, shard proofs and storage epoch
/// proofs that arrive after them in the first.
#[test]
fn a_burst_of_handoffs_rides_beside_operations_and_seals() {
    let mc = archive();
    let handoffs: Vec<Vec<u8>> = (0..646)
        .map(|id| message(TYPE_COMMITTEE_HANDOFF, id, 58_340))
        .collect();
    let submit = |rank: u64, handoff: &Vec<u8>, peer: u32| {
        let peer = peer.to_be_bytes();
        mc.add_message_outcome_by(rank, handoff.clone(), Provenance::Prover, &peer)
            == SubmitOutcome::Accepted
    };
    // A refused one is sent again at the next rank.
    let mut again = Vec::new();
    for (peer, handoff) in (3000..).zip(&handoffs) {
        if !submit(1, handoff, peer) {
            again.push((peer, handoff));
        }
    }
    let mut duties = hold_headers(&mc);
    duties.extend(hold_seals(&mc, 1..5, 650_000));
    for id in 0..20 {
        let operation = message(CONFIRM, id, 200);
        hold(&mc, 1, &operation, 100 + id);
        duties.push(operation);
    }
    let taken = proposed(&mc, 1);
    let count = carried(&taken, &duties);
    assert_eq!(
        count,
        duties.len(),
        "HANDOFFS-TOOK-DUTIES: a burst of handoffs left {count} of {} other duties room",
        duties.len()
    );
    let mut rode = carried(&taken, &handoffs);
    mc.mark_finalized(&taken);
    for rank in 2..=4 {
        again.retain(|(peer, handoff)| !submit(rank, handoff, *peer));
        let taken = proposed(&mc, rank);
        rode += carried(&taken, &handoffs);
        mc.mark_finalized(&taken);
    }
    assert_eq!(rode, 646, "every handoff rides within four proposals");
}

/// An epoch boundary's 646 handoffs of about 58 KB, 37.7 MB together.
fn burst() -> Vec<Vec<u8>> {
    let handoffs: Vec<Vec<u8>> = (0..646)
        .map(|id| message(TYPE_COMMITTEE_HANDOFF, id, 58_300))
        .collect();
    let total = bytes(&handoffs);
    assert!(
        (37_600_000..37_800_000).contains(&total),
        "premise: the burst's {total} bytes"
    );
    handoffs
}

/// A rank holds the whole burst while no prover operation uses the room kept
/// for them; an operation takes its room back, the newest handoffs leaving
/// for it, and operations then take all of theirs, no more. A handoff that
/// left is no copy of a held one when it comes again.
#[test]
fn handoffs_use_the_operations_room_until_operations_need_it() {
    let mc = archive();
    let handoffs = burst();
    let full = SubmitOutcome::Filtered(Refusal::ShareFull(Share::Handoff));
    let refused = (3000..)
        .zip(&handoffs)
        .filter(|(peer, handoff)| submit(&mc, 1, handoff, *peer) != SubmitOutcome::Accepted)
        .count();
    assert_eq!(
        refused, 0,
        "BURST-REFUSED: {refused} of 646 handoffs refused with the operations' room idle"
    );
    // What the handoffs left of the room for other messages, an operation's.
    fill_rank(&mc, 1, 0);
    let operations: Vec<Vec<u8>> = (0..200).map(|id| operation_of(LEAVE, id, 8192)).collect();
    let taken = operations
        .iter()
        .take_while(|operation| submit(&mc, 1, operation, 2) == SubmitOutcome::Accepted)
        .count();
    assert_eq!(
        taken, 128,
        "LENT-ROOM-KEPT: beside handoffs a rank held {taken} of the 128 operations it has room for"
    );
    let kept = held(&mc, 1, &handoffs);
    assert_eq!(
        held(&mc, 1, &handoffs[..kept]),
        kept,
        "the newest handoffs left"
    );
    assert!(
        (625..646).contains(&kept),
        "handoffs keep their own part of the reserve: {kept} held"
    );
    assert_eq!(
        submit(&mc, 1, &handoffs[645], 3645),
        full,
        "one that left is refused for room, not as a copy"
    );
}

/// The burst rides within seven ranks, three before the last that holds it,
/// while more shard proofs and active provers' storage epoch proofs than
/// their floors wait at every one, and each proposal carries the shard
/// proofs' floor.
#[test]
fn a_burst_of_handoffs_rides_within_seven_ranks_of_full_duties() {
    let mc = archive();
    let handoffs = burst();
    let mut again: Vec<(u32, &Vec<u8>)> = (3000..).zip(&handoffs).collect();
    let mut seals: Vec<Vec<u8>> = Vec::new();
    let mut next_seal = 1;
    let mut rode = Vec::new();
    for rank in 1..=7 {
        // A refused one is sent again at the next rank.
        again
            .retain(|(peer, handoff)| submit(&mc, rank, handoff, *peer) != SubmitOutcome::Accepted);
        let headers: Vec<Vec<u8>> = (1..=17).map(|shard| header_of(shard, rank)).collect();
        for header in &headers {
            assert!(
                mc.add_verified_message(rank, header.clone()),
                "premise: the shard proof is held"
            );
        }
        while seals.len() < 7 {
            let seal = settlement(next_seal, 650_000);
            hold(&mc, rank, &seal, 2000 + next_seal);
            seals.push(seal);
            next_seal += 1;
        }
        assert!(
            bytes(&seals) > 4 << 20 && bytes(&headers) > 4 << 20,
            "premise: more than 4 MiB of each wait"
        );
        let taken = proposed(&mc, rank);
        rode.push(carried(&taken, &handoffs));
        // Whole headers, so up to one short of the floor.
        assert!(
            carried(&taken, &headers) >= 15,
            "HANDOFFS-TOOK-SHARDS: {} of 17 shard proofs rode at rank {rank}",
            carried(&taken, &headers)
        );
        assert!(
            carried(&taken, &seals) >= 4,
            "HANDOFFS-TOOK-SEALS: {} storage epoch proofs rode at rank {rank}",
            carried(&taken, &seals)
        );
        mc.mark_finalized(&taken);
        mc.prune_after_finalization(rank);
        seals.retain(|seal| !taken.contains(seal));
    }
    assert_eq!(
        rode.iter().sum::<usize>(),
        646,
        "BURST-LATE: of 646 handoffs those that rode at each of seven ranks: {rode:?}"
    );
}

/// Ranks filed together keep the same order: with no room left, an
/// operation of a sender holding less takes the newest of the one holding
/// the most.
#[test]
fn ranks_filed_together_keep_the_smaller_senders_operation() {
    let mc = archive();
    fill_rank(&mc, 1, 10_000);
    let large = four_large(1);
    for (peer, operation) in (11..).zip(&large) {
        hold(&mc, 1, operation, peer);
    }
    fill_rank(&mc, 2, 20_000);
    let confirm = message(CONFIRM, 1, 200);
    hold(&mc, 3, &confirm, 2);
    mc.rebase_ranks();
    assert_eq!(
        held(&mc, 0, std::slice::from_ref(&confirm)),
        1,
        "REBASE-DROPPED-OPERATION: a fifth sender's operation left for four senders'"
    );
    assert_eq!(held(&mc, 0, &large), 3, "one large operation left");
}

/// The storage epoch proof due soonest rides beside more bundles than a
/// proposal carries, whatever its size up to the largest a member sends,
/// with and without active provers' committee handoffs waiting.
#[test]
fn a_large_proof_due_soonest_rides_beside_a_flood() {
    for (handoffs, len) in [(0, 3 << 20), (60, 3 << 20), (0, 4_190_000), (60, 4_190_000)] {
        let mc = archive();
        let large = settlement(1, len);
        hold(&mc, 1, &large, 2001);
        hold_seals(&mc, 2..6, 650_000);
        flood(&mc, 1);
        for id in 0..handoffs {
            let handoff = message(TYPE_COMMITTEE_HANDOFF, id, 58_300);
            hold(&mc, 1, &handoff, 3000 + id);
        }
        assert!(
            proposed(&mc, 1).contains(&large),
            "SOONEST-SKIPPED: a storage epoch proof of {len} bytes, due soonest, did not ride beside {handoffs} handoffs"
        );
    }
}

/// Storage epoch proofs keep 4 MiB of a full proposal, and 2.75 MiB only
/// while an active prover's committee handoff waits for it.
#[test]
fn only_active_provers_handoffs_lower_the_proofs_room() {
    let handoff = message(TYPE_COMMITTEE_HANDOFF, 1, 58_300);
    let rode = [None, Some(Provenance::Other), Some(Provenance::Prover)].map(|provenance| {
        let mc = archive();
        flood(&mc, 1);
        let seals = hold_seals(&mc, 1..8, 650_000);
        if let Some(provenance) = provenance {
            let peer = 3000u32.to_be_bytes();
            assert_eq!(
                mc.add_message_outcome_by(1, handoff.clone(), provenance, &peer),
                SubmitOutcome::Accepted,
                "premise: the handoff is held"
            );
        }
        carried(&proposed(&mc, 1), &seals)
    });
    assert_eq!(
        rode,
        [6, 6, 4],
        "PROOFS-ROOM: of 7 proofs of 650 KB, those that rode with no handoff, another sender's and an active prover's"
    );
}

/// With a rank's room for operations full by their count, one is held in
/// place of the newest of the sender with the most of them, though it weighs
/// more than all that sender's; and that one, sent again, takes none back.
#[test]
fn a_full_operations_count_holds_a_smaller_senders_operation() {
    let mc = archive();
    fill_rank(&mc, 1, 0);
    let mut small = Vec::new();
    for (id, peer) in (0..1024).zip((100..123).cycle()) {
        let operation = operation_of(LEAVE, id, 200);
        hold(&mc, 1, &operation, peer);
        small.push((peer, operation));
    }
    let join = operation_of(JOIN, 1, 9_100);
    assert_eq!(
        submit(&mc, 1, &join, 5),
        SubmitOutcome::Accepted,
        "COUNT-REFUSED-OPERATION: 23 senders' 1,024 small operations kept a larger one out"
    );
    let gone: Vec<&(u32, Vec<u8>)> = small
        .iter()
        .filter(|(_, operation)| held(&mc, 1, std::slice::from_ref(operation)) == 0)
        .collect();
    assert_eq!(gone.len(), 1, "one leaves for it");
    let (peer, operation) = gone[0];
    let sent = |peer: &u32| small.iter().filter(|(by, _)| by == peer).count();
    let most = small.iter().map(|(by, _)| sent(by)).max();
    assert_eq!(Some(sent(peer)), most, "of a sender with the most");
    assert_eq!(
        submit(&mc, 1, operation, *peer),
        SubmitOutcome::Filtered(Refusal::ShareFull(Share::Unreserved)),
        "COUNT-TURNS: the operation that left took a place back"
    );
    assert_eq!(held(&mc, 1, std::slice::from_ref(&join)), 1, "it stays");
    assert!(proposed(&mc, 1).contains(&join), "and rides");
}

/// Senders that send again every operation a full rank refused or displaced,
/// in any order and of any sizes, come to rest: no two take turns displacing
/// each other. Run over random mixes that fill the room by count, by bytes
/// and by both, and two where three senders' equal operations cannot share it
/// evenly.
#[test]
fn senders_never_displace_each_other_in_turns() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut below = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    // The least and the most bytes of a sender's operations.
    let sizes = [
        (150, 400),
        (150, 2_000),
        (900, 1_200),
        (4_000, 9_000),
        (30_000, 120_000),
    ];
    // Each of three senders' operations, as their bytes and count.
    let uneven = [(200, 400), (4_096, 100)];
    let (mut by_count, mut by_bytes) = (0, 0);
    for mix in 0..12 {
        let mc = archive();
        fill_rank(&mc, 1, 0);
        let mut operations = Vec::new();
        let equal = uneven.get(mix).copied();
        let senders = if equal.is_some() { 3 } else { 2 + below(4) };
        for sender in 0..senders as u32 {
            let (mut least, mut most) = sizes[below(sizes.len())];
            let (mut count, mut room) = (100 + below(900), (200 << 10) + below(900 << 10));
            if let Some((len, sent)) = equal {
                (least, most, count, room) = (len, len + 1, sent, len * sent);
            }
            let mut sent = 0;
            for id in 0..count as u32 {
                let len = least + below(most - least);
                sent += len;
                if sent > room {
                    break;
                }
                operations.push((sender, operation_of(LEAVE, sender * 10_000 + id, len)));
            }
        }
        let mut rounds = 0;
        loop {
            for at in (1..operations.len()).rev() {
                operations.swap(at, below(at + 1));
            }
            let mut accepted = 0;
            for (sender, operation) in &operations {
                let outcome = submit(&mc, 1, operation, 100 + sender);
                accepted += usize::from(outcome == SubmitOutcome::Accepted);
            }
            if accepted == 0 {
                break;
            }
            rounds += 1;
            assert!(
                rounds < 100,
                "DISPLACED-IN-TURNS: in mix {mix} operations sent again still displace others after {rounds} rounds"
            );
        }
        let kept: Vec<Vec<u8>> = operations
            .iter()
            .map(|(_, operation)| operation.clone())
            .filter(|operation| held(&mc, 1, std::slice::from_ref(operation)) == 1)
            .collect();
        assert!(
            kept.len() <= 1024 && bytes(&kept) <= 1 << 20,
            "within the room"
        );
        by_count += usize::from(kept.len() == 1024);
        by_bytes += usize::from(kept.len() < 1024 && kept.len() < operations.len());
    }
    assert!(
        by_count > 0 && by_bytes > 0,
        "premise: {by_count} mixes filled the room by count, {by_bytes} by bytes"
    );
}

/// With the whole rank full and handoffs over their own part of the reserve,
/// an arriving operation takes back room lent to them, and nothing else
/// leaves: with no operation held it is not refused, and with a sender's held
/// that one keeps them all.
#[test]
fn an_operation_takes_back_lent_room_before_anothers_place() {
    for others in [0, 64] {
        let mc = archive();
        fill_rank(&mc, 1, 0);
        let operations: Vec<Vec<u8>> = (0..others)
            .map(|id| operation_of(LEAVE, id, 8192))
            .collect();
        for operation in &operations {
            hold(&mc, 1, operation, 2);
        }
        let handoffs: Vec<Vec<u8>> = (0..60)
            .map(|id| message(TYPE_COMMITTEE_HANDOFF, id, 58_300))
            .zip(3000..)
            .filter(|(handoff, peer)| submit(&mc, 1, handoff, *peer) == SubmitOutcome::Accepted)
            .map(|(handoff, _)| handoff)
            .collect();
        assert!(bytes(&handoffs) > 2 << 20, "premise: over their own part");
        // Shard proofs fill the rest of the rank.
        let (mut headers, mut shard, mut len) = (Vec::new(), 0, 256 << 10);
        while len >= 8 {
            shard += 1;
            let header = header_sized(shard, 1, len);
            if mc.add_verified_message(1, header.clone()) {
                headers.push(header);
            } else {
                len /= 2;
            }
        }
        let confirm = operation_of(CONFIRM, 1000, 4096);
        let filled = mc.buffers.read().unwrap()[&1].bytes;
        assert!(filled + 4096 > 64 << 20, "premise: a full rank: {filled}");
        assert_eq!(
            submit(&mc, 1, &confirm, 3),
            SubmitOutcome::Accepted,
            "LENT-ROOM-REFUSED: an operation was refused while handoffs held room lent to them"
        );
        assert_eq!(
            held(&mc, 1, &operations),
            operations.len(),
            "LENT-ROOM-SPARED: another sender's operation left while handoffs held room lent to them"
        );
        assert_eq!(
            held(&mc, 1, &handoffs),
            handoffs.len() - 1,
            "one handoff left"
        );
        assert_eq!(held(&mc, 1, &headers), headers.len(), "no shard proof left");
    }
}
