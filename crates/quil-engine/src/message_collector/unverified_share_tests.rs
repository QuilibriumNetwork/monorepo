//! A rank's share of shard frame carriers held unverified
//! ([`UNVERIFIED_PER_RANK`]) and one sender's ([`UNVERIFIED_PER_SENDER`]):
//! each bound refuses at its edge, and every way a counted carrier leaves
//! frees its place.

use super::*;
use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};

/// Frame `frame` of the shard whose address repeats `id`, anchored to
/// GLOBAL frame 99, its output `pad` bytes long.
fn carrier(id: u32, frame: u64, pad: usize) -> Vec<u8> {
    let header = FrameHeader {
        address: id.to_be_bytes().repeat(8),
        frame_number: frame,
        global_frame_number: 99,
        output: vec![0x5a; pad],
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

/// [`carrier`] of `len` bytes.
fn sized(id: u32, frame: u64, len: usize) -> Vec<u8> {
    let data = carrier(id, frame, len - carrier(id, frame, 0).len());
    assert_eq!(data.len(), len, "premise: a carrier of {len} bytes");
    data
}

/// A GLOBAL collector with no verifier: it holds every carrier unverified.
fn collector() -> MessageCollector {
    let mc = MessageCollector::new();
    mc.set_class_shares();
    mc
}

/// `data` as active prover `peer` delivers it.
fn send(mc: &MessageCollector, rank: u64, data: Vec<u8>, peer: u32) -> SubmitOutcome {
    mc.add_message_outcome_by(rank, data, Provenance::Prover, &peer.to_be_bytes())
}

/// The sender of the carriers past a full rank.
const LATE: u32 = 0xffff;

/// A carrier of [`LATE`]'s, `n`.
fn late(n: u32) -> Vec<u8> {
    carrier(0xffff_0000 + n, 6, 0)
}

/// Fills `rank` to its count of unverified carriers, a sender's count from
/// each of as many senders as that takes. Returns the carriers held.
fn fill_count(mc: &MessageCollector, rank: u64) -> Vec<Vec<u8>> {
    let mut held = Vec::new();
    for sender in 0..(UNVERIFIED_PER_RANK / UNVERIFIED_PER_SENDER) as u32 {
        for n in 0..UNVERIFIED_PER_SENDER as u32 {
            let data = carrier(sender << 16 | n, 6, 0);
            assert_eq!(
                send(mc, rank, data.clone(), sender),
                SubmitOutcome::Accepted,
                "premise: rank {rank} holds carrier {n} of sender {sender}"
            );
            held.push(data);
        }
    }
    let (count, bytes) = unverified(mc, rank);
    assert!(
        count == UNVERIFIED_PER_RANK && bytes < UNVERIFIED_BYTES_PER_RANK,
        "premise: rank {rank} is at its count of unverified carriers, within their bytes \
         ({count}, {bytes} bytes)"
    );
    assert_eq!(
        send(mc, rank, late(0), LATE),
        SubmitOutcome::Filtered(Refusal::ShareFull(Share::Unverified)),
        "UNVERIFIED-RANK-COUNT: rank {rank}, at its count, held another sender's carrier"
    );
    held
}

/// The unverified carriers `rank` holds, as (messages, bytes).
fn unverified(mc: &MessageCollector, rank: u64) -> (usize, usize) {
    mc.buffers
        .read()
        .unwrap()
        .get(&rank)
        .map(|b| b.shares.unverified)
        .unwrap_or_default()
}

/// Each buffer's counts of unverified carriers, in all and by sender, are
/// those of the carriers it holds.
fn assert_counts_exact(mc: &MessageCollector, tag: &str) {
    for (rank, buffer) in mc.buffers.read().unwrap().iter() {
        let mut all = (0, 0);
        let mut by: HashMap<[u8; 32], (usize, usize)> = HashMap::new();
        let mut why = UnverifiedWhy::default();
        let mut shards: HashMap<Vec<u8>, usize> = HashMap::new();
        for m in buffer.messages.values().filter(|m| m.unverified_reserved()) {
            all.0 += 1;
            all.1 += m.data.len();
            *why.count(m.unverified_why) += 1;
            if let Some(shard) = &m.shard {
                *shards.entry(shard.address.clone()).or_default() += 1;
            }
            if let Some(sender) = m.sender {
                let held = by.entry(sender).or_default();
                held.0 += 1;
                held.1 += m.data.len();
            }
        }
        assert_eq!(
            buffer.shares.unverified, all,
            "{tag}: rank {rank} counts unverified carriers it does not hold"
        );
        assert_eq!(
            buffer.shares.unverified_senders, by,
            "{tag}: rank {rank} counts senders' unverified carriers it does not hold"
        );
        why.shards = shards.len();
        assert_eq!(
            (
                buffer.shares.unverified_why,
                &buffer.shares.unverified_shards
            ),
            (why, &shards),
            "{tag}: rank {rank} counts reasons or shards of unverified carriers it does not hold"
        );
    }
}

/// After an exit freed one place at a full rank: one more carrier is held,
/// the next refused, and the counts are exact.
fn assert_one_place_freed(mc: &MessageCollector, rank: u64, tag: &str) {
    let first = send(mc, rank, late(1), LATE);
    let second = send(mc, rank, late(2), LATE);
    assert_eq!(
        (first, second),
        (
            SubmitOutcome::Accepted,
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Unverified))
        ),
        "{tag}: a carrier left a full rank, and its place was not freed exactly once"
    );
    assert_counts_exact(mc, tag);
}

/// The refusal line says why the rank's unverified carriers are held, and
/// from how many shards.
#[test]
fn a_refusal_counts_the_held_carriers_by_reason_and_shard() {
    use std::sync::atomic::Ordering::SeqCst;
    let mc = collector();
    let hold = |id: u32, frame: u64| {
        let outcome = send(&mc, 1, carrier(id, frame, 0), 1);
        assert_eq!(outcome, SubmitOutcome::Accepted, "premise: held");
    };
    // Without a verifier: three, of two shards.
    hold(1, 6);
    hold(1, 7);
    hold(2, 6);
    // It cannot judge them yet: two, one of them of a shard held above.
    mc.set_shard_frame_verifier(std::sync::Arc::new(|_: &[u8]| {
        ShardFrameVerdict::Unavailable("not executed yet".into())
    }));
    hold(2, 7);
    hold(3, 6);
    // Every slot taken: a sender's whole share, each of its own shard.
    mc.verifications.store(MAX_CONCURRENT_VERIFICATIONS, SeqCst);
    let mut busy = 0;
    let line = crate::frame_materializer::tests::logged(|| {
        while send(&mc, 1, late(busy), LATE) == SubmitOutcome::Accepted {
            busy += 1;
        }
    });
    assert_eq!(
        busy as usize, UNVERIFIED_PER_SENDER,
        "premise: over its share"
    );
    for (field, count) in [
        ("unverified_no_verifier", 3),
        ("unverified_unjudged", 2),
        ("unverified_busy", busy),
        ("unverified_shards", 3 + busy),
        ("unverified_pending", 5 + busy),
    ] {
        assert!(
            line.contains(&format!(" {field}={count} ")),
            "HELD-WHY {field}: not {count} in {line}"
        );
    }
    assert_counts_exact(&mc, "held for each reason");
}

/// A rank holds its count of unverified carriers and refuses one more, as
/// a full rank; a verified header still fits in the room left.
#[test]
fn a_ranks_count_bounds_its_unverified_carriers() {
    let mc = collector();
    fill_count(&mc, 1);
    let outcome = send(&mc, 1, late(1), LATE);
    assert_eq!(
        outcome,
        SubmitOutcome::Filtered(Refusal::ShareFull(Share::Unverified)),
        "UNVERIFIED-RANK-COUNT: a rank holding {UNVERIFIED_PER_RANK} unverified carriers held \
         one more"
    );
    assert!(
        mc.add_verified_message(1, carrier(0xfffe_0000, 6, 0)),
        "UNVERIFIED-RANK-COUNT: a verified header was refused at a rank full of unverified ones"
    );
    assert_counts_exact(&mc, "UNVERIFIED-RANK-COUNT");
}

/// A rank holds unverified carriers up to their bytes, from senders each
/// within its own share, and refuses the one that would pass them.
#[test]
fn a_ranks_bytes_bound_its_unverified_carriers() {
    let mc = collector();
    let len = 30_000;
    let per = UNVERIFIED_BYTES_PER_SENDER / len;
    let mut refused = None;
    'senders: for sender in 0..64u32 {
        for n in 0..per as u32 {
            let held = unverified(&mc, 1);
            if send(&mc, 1, sized(sender << 16 | n, 6, len), sender) != SubmitOutcome::Accepted {
                refused = Some((sender, n, held));
                break 'senders;
            }
        }
    }
    let Some((sender, n, (count, bytes))) = refused else {
        panic!("UNVERIFIED-RANK-BYTES: 64 senders' carriers of {len} bytes were all held");
    };
    assert!(
        bytes <= UNVERIFIED_BYTES_PER_RANK && bytes + len > UNVERIFIED_BYTES_PER_RANK,
        "UNVERIFIED-RANK-BYTES: sender {sender}'s carrier {n} was refused at {bytes} bytes held \
         unverified ({count} carriers), not at the edge of {UNVERIFIED_BYTES_PER_RANK}"
    );
    assert_counts_exact(&mc, "UNVERIFIED-RANK-BYTES");
}

/// One sender's unverified carriers stop at its count, while another
/// sender's are held; this node's own count toward no sender, and every
/// sender a node cannot name toward one.
#[test]
fn one_senders_count_bounds_its_unverified_carriers() {
    let mc = collector();
    let per = UNVERIFIED_PER_SENDER as u32;
    let held = (0..=per)
        .filter(|n| send(&mc, 1, carrier(*n, 6, 0), 7) == SubmitOutcome::Accepted)
        .count();
    assert_eq!(
        held, UNVERIFIED_PER_SENDER,
        "UNVERIFIED-SENDER-COUNT: one sender held {held} unverified carriers, not its count"
    );
    assert_eq!(
        send(&mc, 1, carrier(1 << 16, 6, 0), 8),
        SubmitOutcome::Accepted,
        "UNVERIFIED-SENDER-COUNT: one sender's full share refused another sender's carrier"
    );
    let own = (0..=per)
        .filter(|n| {
            mc.add_message_outcome(1, carrier(2 << 16 | n, 6, 0)) == SubmitOutcome::Accepted
        })
        .count();
    assert_eq!(
        own,
        UNVERIFIED_PER_SENDER + 1,
        "UNVERIFIED-SENDER-COUNT: this node's own carriers were bounded as a sender's"
    );
    let unnamed = (0..=per)
        .filter(|n| {
            mc.add_message_outcome_from(1, carrier(3 << 16 | n, 6, 0), Provenance::Other)
                == SubmitOutcome::Accepted
        })
        .count();
    assert_eq!(
        unnamed, UNVERIFIED_PER_SENDER,
        "UNVERIFIED-SENDER-COUNT: senders this node cannot name were not bounded as one"
    );
    assert_counts_exact(&mc, "UNVERIFIED-SENDER-COUNT");
}

/// One sender's unverified carriers stop at its bytes, while another
/// sender's are held.
#[test]
fn one_senders_bytes_bound_its_unverified_carriers() {
    let mc = collector();
    let len = 30_000;
    let per = UNVERIFIED_BYTES_PER_SENDER / len;
    let held = (0..=per as u32)
        .filter(|n| send(&mc, 1, sized(*n, 6, len), 7) == SubmitOutcome::Accepted)
        .count();
    assert_eq!(
        held, per,
        "UNVERIFIED-SENDER-BYTES: one sender held {held} unverified carriers of {len} bytes, \
         not the {per} its bytes hold"
    );
    assert_eq!(
        send(&mc, 1, sized(1 << 16, 6, len), 8),
        SubmitOutcome::Accepted,
        "UNVERIFIED-SENDER-BYTES: one sender's full share refused another sender's carrier"
    );
    assert_counts_exact(&mc, "UNVERIFIED-SENDER-BYTES");
}

/// A rank full of unverified carriers leaves the next rank its whole count.
#[test]
fn a_full_rank_leaves_the_next_rank_a_fresh_count() {
    let mc = collector();
    fill_count(&mc, 1);
    let outcome = send(&mc, 2, late(1), LATE);
    assert_eq!(
        outcome,
        SubmitOutcome::Accepted,
        "UNVERIFIED-EXIT-RANK: rank 1 full of unverified carriers refused one at rank 2"
    );
    assert_counts_exact(&mc, "UNVERIFIED-EXIT-RANK");
}

/// A carrier a finalized frame carries frees its place.
#[test]
fn a_finalized_carrier_frees_its_unverified_place() {
    let mc = collector();
    let held = fill_count(&mc, 1);
    mc.mark_finalized(&held[..1]);
    assert_one_place_freed(&mc, 1, "UNVERIFIED-EXIT-FINALIZED");
}

/// A carrier a proposal refused frees its place.
#[test]
fn a_refused_carrier_frees_its_unverified_place() {
    let mc = collector();
    let held = fill_count(&mc, 1);
    assert_eq!(
        mc.remove_refused(&held[..1], u64::MAX),
        1,
        "premise: one carrier left"
    );
    assert_one_place_freed(&mc, 1, "UNVERIFIED-EXIT-REFUSED");
}

/// A carrier a verified frame of its shard supersedes frees its place.
#[test]
fn a_superseded_carrier_frees_its_unverified_place() {
    let mc = collector();
    fill_count(&mc, 1);
    assert!(
        mc.add_verified_message(1, carrier(0, 7, 0)),
        "premise: a verified frame of the first carrier's shard is held"
    );
    assert_one_place_freed(&mc, 1, "UNVERIFIED-EXIT-SUPERSEDED");
}

/// A rank aging out takes its unverified carriers' count with it.
#[test]
fn an_aged_rank_takes_its_unverified_carriers_along() {
    let mc = collector();
    fill_count(&mc, 1);
    for rank in 2..=RETENTION_WINDOW + 2 {
        mc.prune_after_finalization(rank);
    }
    let left: usize = mc
        .buffers
        .read()
        .unwrap()
        .values()
        .map(|b| b.shares.unverified.0)
        .sum();
    assert_eq!(
        left, 0,
        "UNVERIFIED-EXIT-PRUNED: {left} unverified carriers outlived their aged rank"
    );
    assert_eq!(
        send(&mc, 1, late(1), LATE),
        SubmitOutcome::Accepted,
        "UNVERIFIED-EXIT-PRUNED: after rank 1 aged out, a carrier was refused"
    );
    assert_counts_exact(&mc, "UNVERIFIED-EXIT-PRUNED");
}

/// Without a verifier, a rank holds one header of median mainnet size
/// (21.1 KB, 2026-11-23) from each of the most shards seen producing (164),
/// and one sender's share holds 24 of them.
#[test]
fn a_collector_without_a_verifier_holds_a_ranks_honest_headers() {
    let mc = collector();
    let len = 21_108;
    let mut refused = Vec::new();
    for n in 0..24u32 {
        if send(&mc, 1, sized(n, 6, len), 0) != SubmitOutcome::Accepted {
            refused.push((0, n));
        }
    }
    for shard in 24..164u32 {
        if send(&mc, 1, sized(shard, 6, len), shard) != SubmitOutcome::Accepted {
            refused.push((shard, shard));
        }
    }
    assert!(
        refused.is_empty(),
        "UNVERIFIED-HONEST: a rank refused honest headers (sender, shard): {refused:?}"
    );
}
