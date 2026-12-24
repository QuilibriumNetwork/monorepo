//! Who may hold a rank's share of persistent-sector capacity messages, and
//! whose a proposal takes first: one sender's share whatever members its
//! messages name ([`capacity_share`]), the half senders that are no known
//! active prover hold, and the order a proposal takes them in.

use super::seat_density_tests::encoded;
use super::*;
use quil_crypto::persistent_storage::{Certificate, Profile};
use quil_execution::global_intrinsic::persistent_storage::CapacityMessage;
use quil_execution::global_intrinsic::storage_epoch_proof::TYPE_STORAGE_EPOCH_PROOF;
use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};

/// The proof bytes of a certificate as members send them, two to a
/// proposal and about 20 to a rank's share.
const CERTIFICATE: usize = 800_000;

/// Member `member`'s capacity message for sector `sector`: a certificate
/// with `proof_len` proof bytes, or with 0 a precommit.
fn capacity(member: u32, sector: u8, proof_len: usize) -> Vec<u8> {
    let message = CapacityMessage {
        member: std::array::from_fn(|i| member.to_be_bytes()[i % 4]),
        epoch: 1500,
        certificate: Certificate {
            profile: Profile::Eleven,
            sector: [sector; 32],
            n: 32,
            columns: [0; 32],
            labels: [0; 32],
        },
        signed_at: 100,
        signature: if proof_len == 0 {
            vec![1; 72]
        } else {
            Vec::new()
        },
        proof: vec![sector; proof_len],
    };
    CanonicalMessageBundle {
        requests: vec![Some(CanonicalMessageRequest {
            inner_type_prefix: TYPE_STORAGE_EPOCH_PROOF,
            inner_bytes: encoded(&message.envelope()),
        })],
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap()
}

/// One member's certificate.
pub(super) fn certificate() -> Vec<u8> {
    capacity(1, 1, CERTIFICATE)
}

/// A collector keeping class shares, as the GLOBAL one does.
fn collector() -> MessageCollector {
    let mc = MessageCollector::new();
    mc.set_class_shares();
    mc
}

/// `data` at rank 1 from the active prover `peer`.
fn prover(mc: &MessageCollector, peer: u32, data: Vec<u8>) -> SubmitOutcome {
    mc.add_message_outcome_by(1, data, Provenance::Prover, &peer.to_be_bytes())
}

/// `data` at rank 1 from `peer`, no active prover this node knows.
fn other(mc: &MessageCollector, peer: u32, data: Vec<u8>) -> SubmitOutcome {
    mc.add_message_outcome_by(1, data, Provenance::Other, &peer.to_be_bytes())
}

/// How many of `outcomes` were accepted.
fn accepted(outcomes: impl Iterator<Item = SubmitOutcome>) -> usize {
    outcomes.filter(|o| *o == SubmitOutcome::Accepted).count()
}

/// Which of `messages` a proposal at `rank` takes, in its order.
fn taken(mc: &MessageCollector, rank: u64, messages: &[Vec<u8>]) -> Vec<usize> {
    let taken: Vec<usize> = mc
        .snapshot_for_proposal(rank, 12 << 20, 1000, None, &[])
        .unwrap()
        .into_iter()
        .filter_map(|(data, _)| messages.iter().position(|m| *m == data))
        .collect();
    eprintln!("REACH capacity-order rank={rank} taken={taken:?}");
    taken
}

/// One sender's precommits naming many members leave another member's room
/// in the rank's count, though the sender is an active prover.
#[test]
fn one_sender_naming_many_members_leaves_room_by_count() {
    let mc = collector();
    let sent = CAPACITY_MESSAGES_PER_RANK as u32 + 64;
    let held = accepted((0..sent).map(|n| prover(&mc, 1, capacity(1000 + n / 64, n as u8, 0))));
    eprintln!("REACH sender-total count held={held} of {sent}");
    assert_eq!(
        prover(&mc, 2, capacity(2, 1, 0)),
        SubmitOutcome::Accepted,
        "CAPACITY-SENDER-COUNT: one sender's {held} precommits naming other members refused a member's own"
    );
    assert_eq!(held, CAPACITY_MESSAGES_PER_MEMBER);
}

/// One sender's certificates naming many members leave another member's
/// room in the rank's bytes, though the sender is an active prover.
#[test]
fn one_sender_naming_many_members_leaves_room_by_bytes() {
    let mc = collector();
    let held = accepted((0..25).map(|n| prover(&mc, 1, capacity(1000 + n, 1, CERTIFICATE))));
    eprintln!("REACH sender-total bytes held={held}");
    assert_eq!(
        prover(&mc, 2, capacity(2, 1, CERTIFICATE)),
        SubmitOutcome::Accepted,
        "CAPACITY-SENDER-BYTES: one sender's {held} certificates naming other members refused a member's own"
    );
    assert_eq!(held, CAPACITY_BYTES_PER_MEMBER / CERTIFICATE);
}

/// Precommits from many identities that are no prover, each within its own
/// share, leave active provers half the rank's count.
#[test]
fn many_identities_leave_provers_room_by_count() {
    let mc = collector();
    let sent = CAPACITY_MESSAGES_PER_RANK as u32 + 64;
    let held = accepted((0..sent).map(|n| {
        let identity = 1000 + n / 64;
        other(&mc, identity, capacity(identity, n as u8, 0))
    }));
    eprintln!("REACH others-half count held={held} of {sent}");
    assert_eq!(
        prover(&mc, 2, capacity(2, 1, 0)),
        SubmitOutcome::Accepted,
        "CAPACITY-OTHERS-COUNT: {held} precommits from identities that are no prover refused a prover's"
    );
    assert_eq!(held, CAPACITY_MESSAGES_PER_RANK / 2);
}

/// Certificates from many identities that are no prover leave active
/// provers half the rank's bytes, and the refusal names that limit.
#[test]
fn many_identities_leave_provers_room_by_bytes() {
    let mc = collector();
    let outcomes: Vec<SubmitOutcome> = (0..25)
        .map(|n| other(&mc, 1000 + n, capacity(1000 + n, 1, CERTIFICATE)))
        .collect();
    let refused = format!("{:?}", outcomes.last());
    let held = accepted(outcomes.into_iter());
    eprintln!("REACH others-half bytes held={held}");
    assert_eq!(
        prover(&mc, 2, capacity(2, 1, CERTIFICATE)),
        SubmitOutcome::Accepted,
        "CAPACITY-OTHERS-BYTES: {held} certificates from identities that are no prover refused a prover's"
    );
    assert_eq!(held, CAPACITY_BYTES_PER_RANK / 2 / CERTIFICATE);
    assert!(
        refused.contains("ShareFull(OtherCapacity)"),
        "CAPACITY-OTHERS-CAUSE: refused as {refused}"
    );
}

/// Senders the node cannot name share one sender's room, whatever members
/// they name; this node's own messages, a proposal copy's too, do not.
#[test]
fn unnamed_senders_have_one_share_and_the_node_itself_none() {
    let mc = collector();
    let members = CAPACITY_MESSAGES_PER_MEMBER as u32 + 16;
    let unnamed =
        accepted((0..members).map(|member| {
            mc.add_message_outcome_from(1, capacity(member, 1, 0), Provenance::Other)
        }));
    eprintln!("REACH unnamed-total held={unnamed} of {members}");
    assert_eq!(
        unnamed, CAPACITY_MESSAGES_PER_MEMBER,
        "CAPACITY-UNNAMED-TOTAL: senders the node cannot name hold a share per member they name"
    );
    let own = accepted((0..members).map(|m| mc.add_message_outcome(1, capacity(m, 2, 0))));
    assert_eq!(
        own, members as usize,
        "CAPACITY-LOCAL-EXEMPT: this node's own messages were held to one sender's share"
    );
}

/// Older certificates from identities that are no prover leave a proposal's
/// room to active provers' later ones.
#[test]
fn a_proposal_takes_provers_capacity_messages_first() {
    let mc = collector();
    let messages: Vec<Vec<u8>> = (0..6).map(|n| capacity(n, 1, CERTIFICATE)).collect();
    for (n, message) in (0..).zip(&messages) {
        let outcome = if n < 4 {
            other(&mc, n, message.clone())
        } else {
            prover(&mc, n, message.clone())
        };
        assert_eq!(outcome, SubmitOutcome::Accepted);
    }
    assert_eq!(
        taken(&mc, 1, &messages),
        [4, 5],
        "CAPACITY-PROVERS-FIRST: older messages from no prover took a proposal's room"
    );
}

/// A member still joining, or one whose registration this node has not
/// seen, is no known active prover: its precommit and certificate go in
/// while provers' fill proposals, and both ride one proposal in four, which
/// still carries a prover's.
#[test]
fn a_member_still_joining_gets_its_messages_in() {
    let mc = collector();
    let mut messages: Vec<Vec<u8>> = (0..10).map(|n| capacity(n, 1, CERTIFICATE)).collect();
    for (n, message) in (0..).zip(&messages) {
        assert_eq!(prover(&mc, n, message.clone()), SubmitOutcome::Accepted);
    }
    for joining in [capacity(50, 1, 0), capacity(50, 2, CERTIFICATE)] {
        assert_eq!(
            other(&mc, 50, joining.clone()),
            SubmitOutcome::Accepted,
            "CAPACITY-JOINING-HELD: a joining member's message was refused"
        );
        messages.push(joining);
    }
    let rode: Vec<Vec<usize>> = (1..=4).map(|rank| taken(&mc, rank, &messages)).collect();
    assert!(
        rode.iter().any(|t| t.contains(&10) && t.contains(&11)),
        "CAPACITY-OTHERS-TURN: no proposal of four took a joining member's messages: {rode:?}"
    );
    assert!(
        rode.iter().all(|t| t.contains(&0)),
        "CAPACITY-PROVERS-KEEP: a proposal took no prover's message: {rode:?}"
    );
}

/// The proposal that takes other senders' messages first takes at most half
/// its count of them: the rest stays with provers.
#[test]
fn others_turn_takes_at_most_half_of_a_proposal() {
    let mc = collector();
    let count = CAPACITY_MESSAGES_PER_PROPOSAL as u32;
    let messages: Vec<Vec<u8>> = (0..2 * count)
        .map(|n| capacity(n / 64, n as u8, 0))
        .collect();
    for (n, message) in (0..).zip(&messages) {
        let outcome = if n < count {
            other(&mc, n / 64, message.clone())
        } else {
            prover(&mc, n / 64, message.clone())
        };
        assert_eq!(outcome, SubmitOutcome::Accepted);
    }
    let rode = taken(&mc, 4, &messages);
    let provers = rode.iter().filter(|n| **n >= count as usize).count();
    assert_eq!(
        (rode.len(), provers),
        (
            CAPACITY_MESSAGES_PER_PROPOSAL,
            CAPACITY_MESSAGES_PER_PROPOSAL / 2
        ),
        "CAPACITY-TURN-HALF: others' turn took provers' half of a proposal"
    );
}

/// The same by bytes: two certificates fill a proposal, so one of them is
/// a prover's though others' arrived earlier.
#[test]
fn others_turn_takes_at_most_half_of_a_proposals_bytes() {
    let mc = collector();
    let messages: Vec<Vec<u8>> = (0..4).map(|n| capacity(n, 1, CERTIFICATE)).collect();
    for (n, message) in (0..).zip(&messages) {
        let outcome = if n < 3 {
            other(&mc, n, message.clone())
        } else {
            prover(&mc, n, message.clone())
        };
        assert_eq!(outcome, SubmitOutcome::Accepted);
    }
    assert_eq!(
        taken(&mc, 4, &messages),
        [0, 3],
        "CAPACITY-TURN-HALF-BYTES: others' turn took provers' half of a proposal's bytes"
    );
}

/// A proposal lists the capacity messages it took in the order it took
/// them, provers' first though others' arrived earlier: a leader validates
/// them in that order, and may not reach the last.
#[test]
fn a_proposal_lists_capacity_messages_in_the_order_taken() {
    let mc = collector();
    let messages: Vec<Vec<u8>> = (0..4).map(|n| capacity(n, 1, 0)).collect();
    for (n, message) in (0..).zip(&messages) {
        let outcome = if n < 2 {
            other(&mc, n, message.clone())
        } else {
            prover(&mc, n, message.clone())
        };
        assert_eq!(outcome, SubmitOutcome::Accepted);
    }
    assert_eq!(
        taken(&mc, 1, &messages),
        [2, 3, 0, 1],
        "CAPACITY-ORDER-KEPT: a proposal lists messages from no prover ahead of provers'"
    );
}

/// A prover's certificate that an identity that is no prover delivered
/// first counts as the prover's once the prover's own copy arrives, and
/// toward the prover's share, unless that is full.
#[test]
fn a_provers_copy_takes_over_one_held_from_another_sender() {
    let mc = collector();
    let messages: Vec<Vec<u8>> = (0..4).map(|n| capacity(n, 1, CERTIFICATE)).collect();
    for message in &messages {
        assert_eq!(other(&mc, 90, message.clone()), SubmitOutcome::Accepted);
    }
    assert_eq!(
        prover(&mc, 3, messages[3].clone()),
        SubmitOutcome::Duplicate
    );
    assert_eq!(
        taken(&mc, 1, &messages).first(),
        Some(&3),
        "CAPACITY-COPY-PROMOTED: a copy sent first kept a prover's certificate behind others"
    );
    let more = accepted((10..20).map(|sector| prover(&mc, 3, capacity(3, sector, CERTIFICATE))));
    assert_eq!(
        more,
        CAPACITY_BYTES_PER_MEMBER / CERTIFICATE - 1,
        "CAPACITY-COPY-CHARGED: a copy taken over is not charged to the prover's share"
    );
    // Its share is full: the copy stays the other sender's.
    assert_eq!(
        prover(&mc, 3, messages[2].clone()),
        SubmitOutcome::Duplicate
    );
    let room = accepted((10..20).map(|sector| other(&mc, 90, capacity(5, sector, CERTIFICATE))));
    assert_eq!(
        room,
        CAPACITY_BYTES_PER_MEMBER / CERTIFICATE - 3,
        "CAPACITY-COPY-BOUND: a prover past its share took over another sender's copy"
    );
}
