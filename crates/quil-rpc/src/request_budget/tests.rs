use super::*;

use std::collections::VecDeque;

const SUBMIT_MESSAGE: &str = "/quilibrium.node.global.pb.GlobalService/SubmitGlobalMessage";
const READ: &str = "/quilibrium.node.global.pb.GlobalService/GetForestNode";

fn budget(config: BudgetConfig) -> Arc<PeerBudget> {
    Arc::new(PeerBudget::new(
        config,
        Arc::new(|identity: &[u8]| Standing {
            member: identity.starts_with(b"member"),
            prover: identity.starts_with(b"prover"),
        }),
    ))
}

fn enforced() -> BudgetConfig {
    BudgetConfig {
        enforce_committee: true,
        enforce_prover: true,
    }
}

/// A stranger's request from the network `a.b.c.0/24`.
fn stranger(budget: &Arc<PeerBudget>, net: [u8; 3], weight: usize) -> Result<Arc<Ticket>, Status> {
    let [a, b, c] = net;
    let source = IpAddr::from([a, b, c, 9]);
    budget.admit(Standing::default(), READ, None, Some(source), weight)
}

/// A request of the peer `identity` to `path`.
fn peer(budget: &Arc<PeerBudget>, identity: &[u8], path: &str) -> Result<Arc<Ticket>, Status> {
    let source = IpAddr::from([10, 0, 0, 1]);
    let standing = budget.standing(identity);
    budget.admit(standing, path, Some(identity), Some(source), 2)
}

/// Each committee member has its own share: one member's full share
/// refuses only that member.
#[test]
fn a_members_consensus_deliveries_take_its_own_share() {
    let budget = budget(enforced());
    let half = 5 * SUBMISSION / 2;
    let a = peer(&budget, b"member-a", SUBMIT_GLOBAL_CONSENSUS).unwrap();
    a.charge(SUBMISSION, half).unwrap();
    let b = peer(&budget, b"member-b", SUBMIT_GLOBAL_CONSENSUS).unwrap();
    assert!(
        b.charge(SUBMISSION, half).is_ok(),
        "COMMITTEE: member B was refused while member A filled its own share"
    );
    let more = peer(&budget, b"member-a", SUBMIT_GLOBAL_CONSENSUS).unwrap();
    let refused = more.charge(SUBMISSION, SUBMISSION).unwrap_err();
    assert_eq!(
        refused.code(),
        tonic::Code::ResourceExhausted,
        "COMMITTEE: member A went over its share"
    );
    let vote = peer(&budget, b"member-b", SUBMIT_GLOBAL_CONSENSUS).unwrap();
    assert!(
        vote.charge(1000, 1000).is_ok(),
        "COMMITTEE: member B's vote was refused for member A's share"
    );
    assert!(
        !a.preempted() && !b.preempted(),
        "COMMITTEE: a delivery was cut"
    );
}

/// One identity's votes are Committee and its proofs Prover.
#[test]
fn one_identitys_votes_and_proofs_take_separate_classes() {
    let budget = budget(BudgetConfig::default());
    let vote = peer(&budget, b"member-p", SUBMIT_GLOBAL_CONSENSUS).unwrap();
    vote.charge(1000, 1000).unwrap();
    let proof = peer(&budget, b"member-p", SUBMIT_MESSAGE).unwrap();
    proof.charge(SUBMISSION, 1000).unwrap();
    assert_eq!(
        budget.charged_in(Class::Committee),
        [FLOOR + 2000, 0],
        "CLASS: the vote is not Committee's alone"
    );
    assert_eq!(
        budget.charged_in(Class::Prover),
        [FLOOR, 2000],
        "CLASS: the proof is not Prover's"
    );
    assert_eq!(budget.charged_in(Class::Other), [0, 0]);
    drop((vote, proof));
    assert_eq!(budget.charged(), 0);
}

/// The small lane full of floors: a newcomer cuts a request of the group
/// holding most, never one of a group holding less, and a group holding
/// most is refused rather than cut another's.
#[test]
fn a_full_lane_cuts_the_largest_holder_first() {
    let budget = budget(BudgetConfig::default());
    let floors = POOL[SMALL] / FLOOR;
    let large: Vec<_> = (0..floors - floors / 3)
        .map(|_| stranger(&budget, [1, 1, 1], 2).unwrap())
        .collect();
    let small: Vec<_> = (0..floors / 3)
        .map(|_| stranger(&budget, [2, 2, 2], 2).unwrap())
        .collect();
    assert_eq!(
        budget.charged_in(Class::Other),
        [POOL[SMALL], 0],
        "FLOOR: the floors do not fill the small lane"
    );
    let newcomer = stranger(&budget, [3, 3, 3], 2);
    assert!(newcomer.is_ok(), "PREEMPT: the newcomer was refused");
    let cut = |tickets: &[Arc<Ticket>]| tickets.iter().filter(|t| t.preempted()).count();
    assert_eq!(
        cut(&large),
        1,
        "PREEMPT: the largest group lost {} requests",
        cut(&large)
    );
    assert_eq!(cut(&small), 0, "PREEMPT: a smaller group was cut");
    let again = stranger(&budget, [1, 1, 1], 2).unwrap_err();
    assert_eq!(
        again.code(),
        tonic::Code::ResourceExhausted,
        "PREEMPT: the largest group took another's room"
    );
    assert_eq!(cut(&small), 0, "PREEMPT: a smaller group was cut");
    drop((large, small, newcomer));
    assert_eq!(budget.charged(), 0);
}

/// One network's streams each hand over a whole message and stay open
/// (an onion `Connect` may idle for its life) until they fill Other's
/// small lane: another network's stranger is still admitted, and the
/// network's first stream is not cut.
#[test]
fn one_network_holding_whole_messages_does_not_refuse_other_strangers() {
    let budget = budget(BudgetConfig::default());
    let mut held = Vec::new();
    for _ in 0..=POOL[SMALL] / FLOOR {
        let Ok(stream) = stranger(&budget, [1, 1, 1], 3) else {
            break;
        };
        if stream.charge(100, 100).is_err() {
            break;
        }
        stream.message_complete();
        held.push(stream);
    }
    assert!(
        budget.charged_in(Class::Other)[SMALL] + FLOOR > POOL[SMALL],
        "PIN: the network's streams did not fill the small lane"
    );
    let other = stranger(&budget, [2, 2, 2], 3);
    assert!(
        other.is_ok(),
        "PIN: one network's whole messages refused another network's stranger"
    );
    let other = other.unwrap();
    assert!(
        other.charge(100, 100).is_ok(),
        "PIN: the other network's message was refused"
    );
    assert!(
        !held[0].preempted(),
        "PIN: the network's first stream was cut"
    );
    drop((held, other));
    assert_eq!(budget.charged(), 0);
}

/// Observed classes take what they would be refused, and count it.
#[test]
fn observed_classes_count_what_they_would_refuse() {
    let budget = budget(BudgetConfig::default());
    let proof = peer(&budget, b"prover-1", SUBMIT_MESSAGE).unwrap();
    assert!(
        proof.charge(SUBMISSION, POOL[LARGE] / 2 + 1).is_ok(),
        "OBSERVE: an observed Prover request was refused"
    );
    let vote = peer(&budget, b"member-1", SUBMIT_GLOBAL_CONSENSUS).unwrap();
    assert!(
        vote.charge(SUBMISSION, SHARE[LARGE] / 2 + 1).is_ok(),
        "OBSERVE: an observed Committee delivery was refused"
    );
    // A stranger's read larger than the lane, refused while it is empty.
    let read = stranger(&budget, [5, 5, 5], 2).unwrap();
    assert!(read.charge(ONE_MESSAGE, POOL[SMALL] + POOL[LARGE]).is_err());
    let line = budget.tick(1_800_000_000).expect("a line for the events");
    println!("{line}");
    assert!(
        line.contains("window=2027-01-15T08:00:00Z"),
        "SUMMARY: no window: {line}"
    );
    let part = |class: &str| {
        let start = line.find(&format!("{class}[")).unwrap();
        line[start..].split(']').next().unwrap().to_string()
    };
    for class in ["prover", "committee"] {
        let part = part(class);
        assert!(part.contains("mode=observe"), "OBSERVE: {part}");
        assert!(part.contains(" would_refuse=1"), "OBSERVE: {part}");
        assert!(part.contains(" refused=0"), "OBSERVE: {part}");
    }
    let other = part("other");
    assert!(other.contains(" refused=1"), "KPI: {other}");
    assert!(other.contains(" refused_below_3q=1"), "KPI: {other}");
    assert!(part("prover").contains("holder_p99="), "SUMMARY: {line}");
    assert_eq!(budget.tick(1_800_000_060), None, "a quiet minute logged");
}

/// Threads admit, charge, complete and drop requests that overfill the
/// lanes, with cuts and refusals: every byte charged is released.
#[test]
fn every_byte_charged_is_released() {
    let budget = budget(enforced());
    let threads: Vec<_> = (0..8u64)
        .map(|thread| {
            let budget = budget.clone();
            std::thread::spawn(move || {
                let mut seed = 0x9e37_79b9_7f4a_7c15 ^ (thread + 1);
                let mut next = move |below: usize| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    (seed % below as u64) as usize
                };
                let mut live: Vec<Arc<Ticket>> = Vec::new();
                for _ in 0..125 {
                    let identity: &[u8] = match next(4) {
                        0 => b"member-x",
                        1 => b"prover-y",
                        _ => b"stranger",
                    };
                    let path = [SUBMIT_GLOBAL_CONSENSUS, SUBMIT_MESSAGE, READ][next(3)];
                    let standing = budget.standing(identity);
                    let net = IpAddr::from([10, next(4) as u8, 0, 1]);
                    let weight = [2, 37, 49][next(3)];
                    if let Ok(ticket) =
                        budget.admit(standing, path, Some(identity), Some(net), weight)
                    {
                        live.push(ticket);
                    }
                    if live.is_empty() {
                        continue;
                    }
                    let at = next(live.len());
                    let declared = [1000, ONE_MESSAGE, SUBMISSION][next(3)];
                    let _ = live[at].charge(declared, next(declared.min(4 << 20)) + 1);
                    if next(3) == 0 {
                        live[at].message_complete();
                    }
                    if next(4) == 0 {
                        live.swap_remove(next(live.len()));
                    }
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(budget.charged(), 0, "RELEASE: bytes stayed charged");
    let state = budget.state.lock();
    assert!(state.requests.is_empty(), "RELEASE: requests stayed");
    assert!(
        state.classes.iter().all(|class| class.holders.is_empty()),
        "RELEASE: holders stayed"
    );
}

/// A body of the given data frames.
struct Frames(VecDeque<Bytes>);

impl Body for Frames {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
        Poll::Ready(
            self.get_mut()
                .0
                .pop_front()
                .map(|data| Ok(Frame::data(data))),
        )
    }
}

fn message(declared: usize, payload: &[u8]) -> Vec<u8> {
    let mut message = vec![0];
    message.extend_from_slice(&(declared as u32).to_be_bytes());
    message.extend_from_slice(payload);
    message
}

async fn frames_of(mut body: BudgetedBody) -> Vec<Bytes> {
    let mut frames = Vec::new();
    while let Some(frame) = futures::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await
    {
        frames.push(frame.unwrap().into_data().unwrap());
    }
    frames
}

/// A message reaches tonic once whole: its prefix in a frame of its own,
/// then blocks of at most 64 KiB, its prefix read across frames.
#[tokio::test]
async fn a_message_reaches_tonic_whole_with_its_prefix_alone() {
    let budget = budget(BudgetConfig::default());
    let payload: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
    let wire = message(payload.len(), &payload);
    let sent = VecDeque::from([
        Bytes::copy_from_slice(&wire[..1]),
        Bytes::copy_from_slice(&wire[1..1005]),
        Bytes::copy_from_slice(&wire[1005..]),
    ]);
    let ticket = stranger(&budget, [7, 7, 7], 2).unwrap();
    let body = BudgetedBody::new(tonic::body::boxed(Frames(sent)), ticket.clone(), SUBMISSION);
    let frames = frames_of(body).await;
    assert_eq!(frames[0], wire[..5], "FRAMES: the prefix is not alone");
    assert!(frames[1..].iter().all(|block| block.len() <= BLOCK));
    assert_eq!(frames[1..].concat(), payload, "FRAMES: the payload changed");
    assert_eq!(
        budget.charged_in(Class::Other),
        [FLOOR, 2 * payload.len()],
        "the message over one message's size is not charged at its weight in the large lane"
    );
    drop(ticket);
    assert_eq!(budget.charged(), 0);
}

/// A message over the method's limit passes to tonic unread and
/// uncharged: tonic refuses it at the prefix.
#[tokio::test]
async fn a_message_over_its_limit_passes_uncharged() {
    let budget = budget(BudgetConfig::default());
    let wire = message(1000, &[1; 1000]);
    let ticket = stranger(&budget, [7, 7, 7], 2).unwrap();
    let sent = VecDeque::from([Bytes::from(wire.clone())]);
    let body = BudgetedBody::new(tonic::body::boxed(Frames(sent)), ticket.clone(), 100);
    let frames = frames_of(body).await;
    assert_eq!(frames.concat(), wire);
    assert_eq!(budget.charged_in(Class::Other), [FLOOR, 0]);
}

#[test]
fn window_names_utc() {
    assert_eq!(window_start(0), "1970-01-01T00:00:00Z");
    assert_eq!(window_start(951_782_400), "2000-02-29T00:00:00Z");
    assert_eq!(window_start(1_800_000_000), "2027-01-15T08:00:00Z");
}

#[test]
fn source_groups() {
    let v6: IpAddr = "2001:db8:1:2::1".parse().unwrap();
    assert_eq!(show(Class::Other, &group(Some(v6))), "2001:db8:1::/48");
    let v4: IpAddr = "192.0.2.7".parse().unwrap();
    assert_eq!(show(Class::Other, &group(Some(v4))), "192.0.2.0/24");
    let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
    assert_eq!(group(Some(mapped)), group(Some(v4)));
    assert_eq!(show(Class::Other, &group(None)), "unknown");
}
