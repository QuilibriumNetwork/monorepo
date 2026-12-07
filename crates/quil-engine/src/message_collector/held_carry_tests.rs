//! The line a GLOBAL proposal logs of the held storage epoch proofs it
//! found: how many and their bytes, those it carried, and why it left each
//! other one. Built from APIs the release tip has, so the test runs, and
//! fails, on a collector without the line.

use super::seal_starvation_tests::{archive, settlement};
use super::*;
use quil_execution::global_intrinsic::storage_epoch_proof::{
    SeatProof, StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
};
use quil_execution::global_intrinsic::storage_seat::settlement_window;
use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};

/// The epoch [`settlement`] settles.
const EPOCH: u64 = 1478;
/// About a settlement proof's size on mainnet: twelve fit a proposal's
/// share of 8 MiB, thirteen do not.
const LEN: usize = 650_000;
/// A GLOBAL proposal's storage epoch proofs' share, here its whole budget.
const SHARE: usize = 8 << 20;
/// The proposals of this node that pass over a held proof before it yields
/// its room to one due with it (`SEAL_PASSES_TO_YIELD`).
const PASSES: u64 = 12;
/// The line's text.
const LINE: &str = "GLOBAL proposal: held storage epoch proofs carried and left";

/// Member `id`.
fn member(id: u32) -> [u8; 32] {
    let mut member = [0u8; 32];
    member[..4].copy_from_slice(&id.to_be_bytes());
    member
}

/// Member `id`'s settlement of one seat of `epoch`, with [`LEN`] proof
/// bytes.
fn settles(id: u32, epoch: u64) -> Vec<u8> {
    let member = member(id);
    let mut bytes = vec![0u8; LEN];
    bytes[..4].copy_from_slice(&id.to_be_bytes());
    let proof = StorageEpochProof {
        member,
        seats: vec![SeatProof {
            shard_filter: member.to_vec(),
            epoch,
            settles: true,
            ..Default::default()
        }],
        proof: bytes,
    };
    CanonicalMessageBundle {
        requests: vec![Some(CanonicalMessageRequest {
            inner_type_prefix: TYPE_STORAGE_EPOCH_PROOF,
            inner_bytes: proof.to_canonical_bytes(),
        })],
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap()
}

/// The fields of each held-proof line `act` logs, by name.
fn lines(act: impl FnOnce()) -> Vec<HashMap<String, String>> {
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
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    text.lines()
        .filter(|line| line.contains(LINE))
        .map(|line| {
            line.split_whitespace()
                .filter_map(|word| word.split_once('='))
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect()
        })
        .collect()
}

/// Field `name` of `line` as a number.
fn field(line: &HashMap<String, String>, name: &str) -> usize {
    line.get(name)
        .unwrap_or_else(|| panic!("held-line field: no {name} in {line:?}"))
        .parse()
        .unwrap_or_else(|_| panic!("held-line field: {name} is no number in {line:?}"))
}

/// The settlement [`settles`] proves, applied by an executed ancestor.
fn settled(id: u32, epoch: u64) -> SeatPartChange {
    SeatPartChange {
        member: member(id),
        shard: member(id).to_vec(),
        kind: SeatPartKind::Settled,
        epoch,
        frame: 0,
    }
}

/// A GLOBAL proposal of `frame` at rank 1 copies from `mc`, built on
/// executed ancestors that carried `consumed` and applied `parts`, with
/// `max_bytes` of room.
fn propose_into(
    mc: &MessageCollector,
    frame: u64,
    max_bytes: usize,
    consumed: &[Vec<u8>],
    parts: &[SeatPartChange],
) {
    mc.proposal_copy(1, max_bytes, 100_000, frame, consumed, parts)
        .unwrap();
}

/// The one held-proof line [`propose_into`] logs.
fn propose(
    mc: &MessageCollector,
    frame: u64,
    max_bytes: usize,
    consumed: &[Vec<u8>],
    parts: &[SeatPartChange],
) -> HashMap<String, String> {
    let mut found = lines(|| propose_into(mc, frame, max_bytes, consumed, parts));
    eprintln!("REACH held-line frame={frame} lines={found:?}");
    assert_eq!(found.len(), 1, "held-line one: frame {frame}: {found:?}");
    found.pop().unwrap()
}

/// One line per GLOBAL proposal that finds held storage epoch proofs, none
/// for one that finds none: it counts the proofs held and their bytes,
/// those carried, and each other one by the first reason it was left, so
/// `held` is `carried` plus every reason; and the proofs passed over often
/// enough to yield their room, and for how long.
#[test]
fn a_global_proposal_logs_the_held_storage_epoch_proofs_it_carried_and_left() {
    let mc = archive();
    let start = settlement_window(EPOCH).0 + 1;
    let quiet = lines(|| propose_into(&mc, start, SHARE, &[], &[]));
    assert!(quiet.is_empty(), "held-line quiet: {quiet:?}");

    // Due this epoch, closed at the proposed frame below.
    let closing: Vec<Vec<u8>> = (1..=4).map(|id| settlement(id, LEN)).collect();
    // Due next epoch: twelve ride, two are left past the share.
    let due: Vec<Vec<u8>> = (101..=114).map(|id| settles(id, EPOCH + 1)).collect();
    let ancestor = settles(200, EPOCH + 1);
    let above = settles(300, EPOCH + 1);
    for proof in closing.iter().chain(&due).chain([&ancestor]) {
        assert_eq!(
            mc.add_message_outcome(1, proof.clone()),
            SubmitOutcome::Accepted,
            "premise: rank 1 holds the proof"
        );
    }
    assert_eq!(
        mc.add_message_outcome(5, above.clone()),
        SubmitOutcome::Accepted,
        "premise: rank 5 holds the proof"
    );
    assert!(mc.add_message(1, b"other".to_vec()), "premise: other held");
    let held_bytes: usize = closing
        .iter()
        .chain(&due)
        .chain([&ancestor, &above])
        .map(Vec::len)
        .sum();

    // Proposals with no room pass over every held proof at rank 1.
    for frame in start..start + PASSES - 1 {
        propose_into(&mc, frame, 0, &[], &[]);
    }
    let last_pass = propose(&mc, start + PASSES - 1, 0, &[], &[]);
    assert_eq!(
        (
            field(&last_pass, "carried"),
            field(&last_pass, "left_proposal_full"),
            field(&last_pass, "left_seal_budget"),
        ),
        (0, 19, 0),
        "held-line size: a proposal with no room"
    );
    assert_eq!(
        (
            field(&last_pass, "yield_ready"),
            field(&last_pass, "passed_max")
        ),
        (0, 11),
        "held-line yield: passed over one time fewer"
    );

    // Held after the passes: one carrying a settlement an ancestor applied,
    // one whose frame finalized as it was submitted, before it was dropped.
    let applied = settles(400, EPOCH + 1);
    let finalized = settles(500, EPOCH + 1);
    for proof in [&applied, &finalized] {
        assert_eq!(
            mc.add_message_outcome(1, proof.clone()),
            SubmitOutcome::Accepted,
            "premise: rank 1 holds the proof"
        );
    }
    mc.finalized
        .write()
        .unwrap()
        .insert(message_key(&finalized));
    let frame = settlement_window(EPOCH).1;
    let line = propose(
        &mc,
        frame,
        SHARE,
        std::slice::from_ref(&ancestor),
        &[settled(400, EPOCH + 1)],
    );
    assert_eq!(
        (field(&line, "frame"), field(&line, "rank")),
        (frame as usize, 1),
        "held-line frame"
    );
    assert_eq!(
        (field(&line, "carried"), field(&line, "carried_bytes")),
        (12, 12 * due[0].len()),
        "held-line carried"
    );
    assert_eq!(
        (
            field(&line, "left_seal_budget"),
            field(&line, "left_proposal_full")
        ),
        (2, 0),
        "held-line size: past the share"
    );
    assert_eq!(field(&line, "left_closed"), 4, "held-line closed");
    assert_eq!(field(&line, "left_ancestor"), 1, "held-line ancestor");
    assert_eq!(field(&line, "left_finalized"), 1, "held-line finalized");
    assert_eq!(field(&line, "left_applied"), 1, "held-line applied");
    assert_eq!(field(&line, "left_above_rank"), 1, "held-line above-rank");
    assert_eq!(
        (
            field(&line, "yield_ready"),
            field(&line, "passed_max"),
            field(&line, "yield_passes"),
        ),
        (19, 12, 12),
        "held-line yield: passed over by every proposal"
    );
    assert_eq!(
        field(&line, "passed_frames"),
        (frame - start) as usize,
        "held-line passed-frames: since the first pass"
    );
    assert_eq!(
        (field(&line, "held"), field(&line, "held_bytes")),
        (22, held_bytes + applied.len() + finalized.len()),
        "held-line held"
    );
    let reasons: usize = [
        "left_seal_budget",
        "left_proposal_full",
        "left_above_rank",
        "left_closed",
        "left_ancestor",
        "left_finalized",
        "left_applied",
    ]
    .iter()
    .map(|name| field(&line, name))
    .sum();
    assert_eq!(
        field(&line, "carried") + reasons,
        field(&line, "held"),
        "held-line sum"
    );
}
