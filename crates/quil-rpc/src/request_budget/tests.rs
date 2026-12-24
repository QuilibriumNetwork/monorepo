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

/// A stream of `net` that handed over an empty message and stays open.
fn idle(budget: &Arc<PeerBudget>, net: [u8; 3]) -> Arc<Ticket> {
    let stream = stranger(budget, net, 3).expect("room for an idle stream");
    stream.message_complete();
    stream
}

/// Fills Other's small lane with networks that each hold one floor, no
/// more than a newcomer would, so none of them is cut for it.
fn fill_small_lane(budget: &Arc<PeerBudget>) -> Vec<Arc<Ticket>> {
    let free = POOL[SMALL] - budget.charged_in(Class::Other)[SMALL];
    (0..free / FLOOR)
        .map(|i| {
            let net = [100, (i >> 8) as u8, i as u8];
            stranger(budget, net, 3).unwrap()
        })
        .collect()
}

fn cut_among(tickets: &[Arc<Ticket>]) -> usize {
    tickets.iter().filter(|ticket| ticket.preempted()).count()
}

/// Eight networks' idle streams, each network at the most it may pin, fill
/// Other's small lane: a ninth network's stranger is still admitted.
#[test]
fn eight_networks_holding_whole_messages_do_not_refuse_another_stranger() {
    let budget = budget(BudgetConfig::default());
    let mut held = Vec::new();
    for net in 1..=8 {
        for _ in 0..PINNED[SMALL] / FLOOR {
            held.push(idle(&budget, [net, net, net]));
        }
    }
    assert_eq!(
        budget.charged_in(Class::Other),
        [POOL[SMALL], 0],
        "PIN: the eight networks do not fill the small lane"
    );
    let ninth = stranger(&budget, [9, 9, 9], 3);
    assert!(
        ninth.is_ok(),
        "PIN: eight networks' whole messages refused a ninth network's stranger"
    );
    assert_eq!(cut_among(&held), 1, "PIN: not one stream was cut");
    drop((held, ninth));
    assert_eq!(budget.charged(), 0);
}

/// One network's idle streams hold more than it may pin, and all idle
/// streams less than half the lane: a newcomer to the full lane cuts one.
#[test]
fn a_network_over_its_share_is_cut_while_all_pin_under_half_the_lane() {
    let budget = budget(BudgetConfig::default());
    let held: Vec<_> = (0..POOL[SMALL] / 4 / FLOOR)
        .map(|_| idle(&budget, [1, 1, 1]))
        .collect();
    let others = fill_small_lane(&budget);
    let newcomer = stranger(&budget, [3, 3, 3], 3);
    assert!(
        newcomer.is_ok(),
        "SHARE: a network over its share refused a newcomer"
    );
    assert_eq!(cut_among(&held), 1, "SHARE: not one of its streams was cut");
    assert_eq!(cut_among(&others), 0, "SHARE: a smaller network was cut");
}

/// A network whose idle streams went over what it may pin, and back under
/// as some ended, is not cut.
#[test]
fn a_network_back_under_its_share_is_not_cut() {
    let budget = budget(BudgetConfig::default());
    let mut held: Vec<_> = (0..PINNED[SMALL] / FLOOR + 10)
        .map(|_| idle(&budget, [1, 1, 1]))
        .collect();
    held.drain(..20);
    let _others = fill_small_lane(&budget);
    let newcomer = stranger(&budget, [3, 3, 3], 3);
    assert_eq!(
        cut_among(&held),
        0,
        "SHARE: a network back under its share was cut"
    );
    assert!(newcomer.is_err(), "SHARE: the lane was not full");
}

/// One network's requests past what it may pin, their bodies read to the
/// end or dropped: their handlers keep the messages, so none is cut for a
/// newcomer, who is admitted once one of them ends. They hold a quarter of
/// the lane, the most one network's may; the newcomer is refused for the
/// 12,288 networks that fill the rest and hold no more than it asks.
#[tokio::test]
async fn a_request_whose_body_ended_keeps_its_charge() {
    let budget = budget(BudgetConfig::default());
    let (mut read, mut dropped, mut bodies) = (Vec::new(), Vec::new(), Vec::new());
    for i in 0..POOL[SMALL] / 4 / FLOOR {
        let ticket = stranger(&budget, [1, 1, 1], 3).unwrap();
        let sent = VecDeque::from([Bytes::from(message(0, &[]))]);
        let inner = tonic::body::boxed(Frames(sent));
        let mut body = BudgetedBody::new(inner, ticket.clone(), SUBMISSION);
        let prefix = next_frame(&mut body).await;
        assert!(matches!(prefix, Some(Ok(_))), "ENDED: no message");
        if i % 2 == 0 {
            assert!(next_frame(&mut body).await.is_none(), "ENDED: no end");
            bodies.push(body);
            read.push(ticket);
        } else {
            dropped.push(ticket);
        }
    }
    let _others = fill_small_lane(&budget);
    let newcomer = stranger(&budget, [3, 3, 3], 3);
    assert_eq!(
        cut_among(&read),
        0,
        "ENDED: a request read to its end was cut"
    );
    assert_eq!(
        cut_among(&dropped),
        0,
        "ENDED: a request whose body was dropped was cut"
    );
    assert!(newcomer.is_err(), "ENDED: the lane was not full");
    assert_eq!(
        budget.charged_in(Class::Other),
        [POOL[SMALL], 0],
        "ENDED: a charge was freed while its handler ran"
    );
    dropped.pop();
    assert!(
        stranger(&budget, [3, 3, 3], 3).is_ok(),
        "ENDED: a request's end freed no room"
    );
}

/// The request `ticket` with a message of `bytes` read to its body's end,
/// so its handler runs while the ticket lives; or why it was refused.
async fn read_to_end(ticket: Arc<Ticket>, bytes: usize) -> Result<Arc<Ticket>, Status> {
    ticket.charge(bytes, bytes)?;
    ticket.message_complete();
    let inner = tonic::body::boxed(Frames(VecDeque::new()));
    let mut body = BudgetedBody::new(inner, ticket.clone(), SUBMISSION);
    match next_frame(&mut body).await {
        Some(Err(status)) => Err(status),
        _ => Ok(ticket),
    }
}

async fn ended(
    budget: &Arc<PeerBudget>,
    net: [u8; 3],
    weight: usize,
    bytes: usize,
) -> Result<Arc<Ticket>, Status> {
    read_to_end(stranger(budget, net, weight)?, bytes).await
}

/// All the requests of `net` that are taken, until one is refused.
async fn ended_until_refused(
    budget: &Arc<PeerBudget>,
    net: [u8; 3],
    weight: usize,
    bytes: usize,
) -> Vec<Arc<Ticket>> {
    let mut held = Vec::new();
    while let Ok(ticket) = ended(budget, net, weight, bytes).await {
        held.push(ticket);
    }
    held
}

/// A join as a new prover sends it.
const JOIN: usize = 32 * KIB;

/// One network sends all it can of requests whose handlers wait with their
/// messages, large ones and then the least: another network's join is taken.
#[tokio::test]
async fn one_networks_waiting_reads_do_not_refuse_another_networks_join() {
    let budget = budget(BudgetConfig::default());
    let reads = ended_until_refused(&budget, [1, 1, 1], 37, 62 * KIB).await;
    let floors = ended_until_refused(&budget, [1, 1, 1], 3, 0).await;
    let join = ended(&budget, [2, 2, 2], 3, JOIN).await;
    assert!(
        join.is_ok(),
        "CLOSED: one network's waiting reads refused another network's join"
    );
    assert_eq!(
        cut_among(&reads) + cut_among(&floors),
        0,
        "CLOSED: a request with a handler was cut"
    );
    drop((reads, floors, join));
    assert_eq!(budget.charged(), 0);
}

/// The same in the large lane, of submissions waiting for their check.
#[tokio::test]
async fn one_networks_waiting_submissions_do_not_refuse_another_networks() {
    let budget = budget(BudgetConfig::default());
    let held = ended_until_refused(&budget, [1, 1, 1], 3, SUBMISSION).await;
    let other = ended(&budget, [2, 2, 2], 3, SUBMISSION).await;
    assert!(
        other.is_ok(),
        "CLOSED: one network's waiting submissions refused another network's"
    );
    drop((held, other));
    assert_eq!(budget.charged(), 0);
}

/// A lockout by requests with handlers takes at least fifteen networks in
/// the small lane, with the heaviest reads and then the least requests. In
/// the large one it takes eight with full submissions alone, and seven with
/// the sizes of [`six_networks_mixed_submissions_do_not_refuse_anothers`].
#[tokio::test]
async fn a_lockout_by_waiting_requests_takes_many_networks() {
    let budget = budget(BudgetConfig::default());
    let mut held = Vec::new();
    for net in 1..=14 {
        held.push(ended_until_refused(&budget, [net, 0, 0], 49, 64 * KIB).await);
        held.push(ended_until_refused(&budget, [net, 0, 0], 3, 0).await);
    }
    assert!(
        ended(&budget, [99, 0, 0], 3, JOIN).await.is_ok(),
        "LOCKOUT: fourteen networks' waiting reads refused another's join"
    );
    drop(held);
    let mut held = Vec::new();
    for net in 1..=7 {
        held.push(ended_until_refused(&budget, [net, 0, 0], 3, SUBMISSION).await);
    }
    assert!(
        ended(&budget, [99, 0, 0], 3, SUBMISSION).await.is_ok(),
        "LOCKOUT: seven networks' waiting submissions refused another's"
    );
}

/// The sizes that fill the large lane with the fewest networks: each network
/// fills its part to the byte with what a full submission leaves of it. Six
/// leave room for another network's full submission; a seventh network's
/// leaves too little for the next.
#[tokio::test]
async fn six_networks_mixed_submissions_do_not_refuse_anothers() {
    let budget = budget(BudgetConfig::default());
    let full = SUBMISSION;
    // Of the lane's 32 submissions they take 8, 6, 4.5, 3.375, 3 and 3: a
    // submission is charged three times its length.
    let mix: [&[usize]; 6] = [
        &[full, full, 2 * full / 3],
        &[full, full],
        &[full, full / 2],
        &[full, full / 8],
        &[full],
        &[full],
    ];
    let mut held = Vec::new();
    for (net, sizes) in mix.into_iter().enumerate() {
        for &bytes in sizes {
            let taken = ended(&budget, [net as u8 + 1, 0, 0], 3, bytes).await;
            held.push(taken.expect("LOCKOUT: the mix is over a network's part"));
        }
    }
    let seventh = ended(&budget, [99, 0, 0], 3, full).await;
    assert!(
        seventh.is_ok(),
        "LOCKOUT: six networks' mixed submissions refused another's"
    );
    assert!(
        ended(&budget, [98, 0, 0], 3, full).await.is_err(),
        "LOCKOUT: seven networks' mixed submissions left room for an eighth's"
    );
}

/// An honest caller's two largest submissions at once are both taken while
/// two other networks' are being checked; a third waits for one of them.
#[tokio::test]
async fn an_honest_callers_two_submissions_at_once_are_taken() {
    let budget = budget(BudgetConfig::default());
    let mut others = Vec::new();
    for net in 1..=2 {
        others.push(ended(&budget, [net, 0, 0], 3, SUBMISSION).await.unwrap());
    }
    let first = ended(&budget, [3, 3, 3], 3, SUBMISSION).await;
    let second = ended(&budget, [3, 3, 3], 3, SUBMISSION).await;
    assert!(
        first.is_ok() && second.is_ok(),
        "HONEST: one of two submissions at once was refused"
    );
    let third = ended(&budget, [3, 3, 3], 3, SUBMISSION).await;
    assert!(
        matches!(&third, Err(status) if status.code() == tonic::Code::ResourceExhausted),
        "HONEST: a third submission at once was taken"
    );
    drop(second);
    assert!(
        ended(&budget, [3, 3, 3], 3, SUBMISSION).await.is_ok(),
        "HONEST: a submission was refused after another ended"
    );
}

/// Requests still arriving fill the lane, and give way to a caller holding
/// less: they take nothing from its share, so its joins are all taken.
#[tokio::test]
async fn arriving_requests_do_not_shrink_an_honest_callers_share() {
    let budget = budget(BudgetConfig::default());
    let arriving: Vec<_> = (0..POOL[SMALL] / FLOOR)
        .map(|_| stranger(&budget, [1, 1, 1], 3).unwrap())
        .collect();
    let mut joins = Vec::new();
    for _ in 0..8 {
        let join = ended(&budget, [2, 2, 2], 3, JOIN).await;
        assert!(
            join.is_ok(),
            "ARRIVING: a network's arriving requests refused another's joins"
        );
        joins.push(join);
    }
    assert!(cut_among(&arriving) > 0, "ARRIVING: the lane was not full");
}

/// Prover is only observed: a prover's submissions past its share are
/// taken, and counted once each.
#[tokio::test]
async fn an_observed_provers_waiting_submissions_are_counted() {
    let budget = budget(BudgetConfig::default());
    let mut held = Vec::new();
    for _ in 0..4 {
        let proof = peer(&budget, b"prover-1", SUBMIT_MESSAGE).unwrap();
        let proof = read_to_end(proof, 3 * SUBMISSION / 2).await;
        assert!(
            proof.is_ok(),
            "OBSERVE: an observed prover's waiting submission was refused"
        );
        held.push(proof);
    }
    let line = budget.tick(1_800_000_000).expect("a line for the events");
    let start = line.find("prover[").unwrap();
    let part = line[start..].split(']').next().unwrap();
    assert!(
        part.contains(" would_refuse=2") && part.contains(" refused=0"),
        "OBSERVE: {part}"
    );
}

/// A body that ends just after its request was cut.
struct CutAtEnd(Arc<Ticket>);

impl Body for CutAtEnd {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
        self.0.budget.state.lock().cut(self.0.id);
        Poll::Ready(None)
    }
}

/// A cut frees the charge, so tonic must not take the body's end that
/// raced it for a whole request and keep the message.
#[tokio::test]
async fn a_cut_just_before_the_bodys_end_fails_the_request() {
    let budget = budget(BudgetConfig::default());
    let ticket = idle(&budget, [1, 1, 1]);
    let inner = tonic::body::boxed(CutAtEnd(ticket.clone()));
    let mut body = BudgetedBody::new(inner, ticket, SUBMISSION);
    let end = next_frame(&mut body).await;
    assert!(
        matches!(&end, Some(Err(status)) if status.code() == tonic::Code::ResourceExhausted),
        "RACE: a cut request's body ended as whole"
    );
}

/// A refusal begins a class's refusing, logged once; a minute without one
/// ends it.
#[test]
fn refusing_begins_at_a_refusal_and_ends_after_a_quiet_minute() {
    let budget = budget(BudgetConfig::default());
    let refusing = || budget.state.lock().classes[Class::Other.index()].refusing;
    let read = stranger(&budget, [5, 5, 5], 2).unwrap();
    assert!(read.charge(ONE_MESSAGE, POOL[SMALL] + POOL[LARGE]).is_err());
    assert!(refusing(), "REFUSING: a refusal did not begin it");
    budget.tick(1_800_000_000).expect("a line for the refusal");
    assert!(refusing(), "REFUSING: it ended in the minute it refused");
    assert_eq!(budget.tick(1_800_000_060), None, "a quiet minute logged");
    assert!(!refusing(), "REFUSING: it did not end after a quiet minute");
}

/// The cut index as a scan of the requests rebuilds it: the requests that
/// can be cut, arriving, idle and unread answers' floors, and per holder and
/// in all what the others and the idle hold, and what the others alone do.
type Index = ([Cuttable; 3], Totals, Totals);
type Totals = (HashMap<Key, [usize; 2]>, [usize; 2]);

fn scanned_index(state: &State, class: Class) -> Index {
    let (mut cuttable, mut unread) = (<[Cuttable; 2]>::default(), Cuttable::default());
    let (mut pinned, mut closed) = (Totals::default(), Totals::default());
    let holders = &state.classes[class.index()].holders;
    for (&id, request) in &state.requests {
        if request.class != class || request.ended {
            continue;
        }
        let key = &request.key;
        for lane in [SMALL, LARGE] {
            let charged = request.in_lane(lane);
            if charged == 0 {
                continue;
            }
            if request.unread.is_some() && request.held == [0, 0] {
                let sets = unread.requests.entry(key.clone()).or_default();
                sets[lane].insert((charged, id));
                unread.by_holding[lane].insert((holders[key][lane], key.clone()));
                continue;
            }
            if request.handed || request.closed {
                pinned.0.entry(key.clone()).or_default()[lane] += charged;
                pinned.1[lane] += charged;
            }
            if request.closed {
                closed.0.entry(key.clone()).or_default()[lane] += charged;
                closed.1[lane] += charged;
            } else {
                let kind = if request.handed { IDLE } else { ARRIVING };
                let index = &mut cuttable[kind];
                index.requests.entry(key.clone()).or_default()[lane].insert((charged, id));
                index.by_holding[lane].insert((holders[key][lane], key.clone()));
            }
        }
    }
    let [arriving, idle] = cuttable;
    ([arriving, idle, unread], pinned, closed)
}

/// The victim's holder's holding and the victim's charge, by a scan of
/// every request: whether each can be cut is worked out here from what is
/// held now. An unread answer's floor always can.
fn victim_by_scan(
    state: &State,
    class: Class,
    lane: usize,
    key: &Key,
    amount: usize,
    (pinned, pinned_all): (&HashMap<Key, [usize; 2]>, [usize; 2]),
) -> Option<(usize, usize)> {
    let mine = state.holding(class, key, lane) + amount;
    state
        .requests
        .values()
        .filter(|request| request.class == class && !request.ended)
        .filter(|request| request.key != *key && request.in_lane(lane) > 0)
        .map(|request| (request, request.unread.is_some() && request.held == [0, 0]))
        .filter(|(request, unread)| *unread || !request.closed)
        .filter(|(request, unread)| {
            *unread
                || !request.handed
                || pinned[&request.key][lane] > POOL[lane] / 8
                || pinned_all[lane] > POOL[lane] / 2
        })
        .map(|(request, _)| {
            let holding = state.holding(class, &request.key, lane);
            (holding, &request.key, request.in_lane(lane))
        })
        .filter(|&(holding, _, _)| holding > mine)
        .max()
        .map(|(holding, _, charged)| (holding, charged))
}

/// Requests of four networks and two provers are admitted, charged,
/// handed over, their bodies closed, their answers left unread and read
/// again, and dropped at random, overfilling the lanes: after each step the cut index equals a scan, and the victim
/// it picks is the one a scan of every request picks.
#[test]
fn the_cut_index_matches_a_scan() {
    let budget = budget(enforced());
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = move |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % below as u64) as usize
    };
    let mut live: Vec<Arc<Ticket>> = Vec::new();
    let mut cuts = 0;
    let (mut past_one, mut past_all) = (false, false);
    let (mut offered, connection) = (0, Arc::new(Closer::default()));
    for step in 0..3000 {
        let identity: &[u8] = [b"prover-a", b"prover-b", b"stranger"][next(3)];
        let standing = budget.standing(identity);
        let net = IpAddr::from([10, next(4) as u8, 0, 1]);
        if let Ok(ticket) = budget.admit(
            standing,
            READ,
            Some(identity),
            Some(net),
            [2, 3, 37][next(3)],
        ) {
            live.push(ticket);
        }
        if !live.is_empty() {
            let at = next(live.len());
            let declared = [100, ONE_MESSAGE, SUBMISSION][next(3)];
            let _ = live[at].charge(declared, next(declared.min(1 << 20)) + 1);
            if next(2) == 0 {
                live[at].message_complete();
            }
            if next(4) == 0 {
                live[at].body_closed();
            }
            if next(4) == 0 {
                let _ = live[at].body_ended();
            }
            if next(3) == 0 {
                // The first ends its request's work, as a returned handler.
                budget.answered(live[at].id);
                budget.offer(live[at].id, Some(connection.clone()));
            }
            if next(6) == 0 {
                budget.offer(live[next(live.len())].id, None);
            }
            if next(5) == 0 {
                live.swap_remove(next(live.len()));
            }
        }
        cuts = live
            .iter()
            .filter(|ticket| ticket.preempted())
            .count()
            .max(cuts);
        let state = budget.state.lock();
        for class in [Class::Other, Class::Prover] {
            let class_state = &state.classes[class.index()];
            let (cuttable, (pinned, pinned_all), closed) = scanned_index(&state, class);
            offered += cuttable[2].requests.len();
            let [arriving, idle] = &class_state.cuttable;
            for (index, scan) in [arriving, idle, &class_state.unread]
                .into_iter()
                .zip(&cuttable)
            {
                assert_eq!(
                    index.by_holding, scan.by_holding,
                    "INDEX: step {step}: the holders' order differs from a scan"
                );
                assert_eq!(
                    index.requests, scan.requests,
                    "INDEX: step {step}: the requests that can be cut differ from a scan"
                );
            }
            assert_eq!(
                (&class_state.pinned, class_state.pinned_all),
                (&pinned, pinned_all),
                "INDEX: step {step}: what is pinned differs from a scan"
            );
            assert_eq!(
                (&class_state.closed, class_state.closed_all),
                (&closed.0, closed.1),
                "INDEX: step {step}: what closed requests hold differs from a scan"
            );
            for lane in [SMALL, LARGE] {
                let all_over = pinned_all[lane] > PINNED_ALL[lane];
                let one_over = pinned.values().any(|held| held[lane] > PINNED[lane]);
                past_all |= all_over;
                past_one |= one_over && !all_over;
            }
            for key in class_state.holders.keys() {
                for lane in [SMALL, LARGE] {
                    let amount = FLOOR << next(8);
                    let indexed = state.victim(class, lane, key, amount).map(|id| {
                        let request = &state.requests[&id];
                        let holding = state.holding(class, &request.key, lane);
                        (holding, request.in_lane(lane))
                    });
                    assert_eq!(
                        indexed,
                        victim_by_scan(&state, class, lane, key, amount, (&pinned, pinned_all)),
                        "INDEX: step {step}: the victim differs from a scan's"
                    );
                }
            }
        }
    }
    assert!(
        cuts > 0,
        "INDEX: no request was cut, so the lanes never filled"
    );
    assert!(offered > 0, "INDEX: no unread answer's floor was offered");
    assert!(past_one, "INDEX: no holder alone went past its share");
    assert!(past_all, "INDEX: the holders never went past half a lane");
    drop(live);
    assert_eq!(budget.charged(), 0, "RELEASE: bytes stayed charged");
    let state = budget.state.lock();
    let refused = state.classes.iter().map(|class| class.stats.refused_ended);
    assert!(refused.sum::<u64>() > 0, "INDEX: no ended body was refused");
    for class in &state.classes {
        assert!(
            class.cuttable == <[Cuttable; 2]>::default()
                && class.unread == Cuttable::default()
                && class.pinned.is_empty()
                && class.pinned_all == [0, 0]
                && class.closed.is_empty()
                && class.closed_all == [0, 0],
            "INDEX: entries stayed after every request ended"
        );
    }
}

/// A network's requests are answered and their answers go unread, so it may
/// have as many more in work; then it reads the first ones again. What
/// nothing can cut stays its part of the lane.
#[tokio::test]
async fn floors_read_again_stay_in_their_holders_part() {
    let budget = budget(BudgetConfig::default());
    let unread = ended_until_refused(&budget, [1, 1, 1], 3, 0).await;
    let connection = Arc::new(Closer::default());
    for ticket in &unread {
        budget.offer(ticket.id, Some(connection.clone()));
    }
    let more = ended_until_refused(&budget, [1, 1, 1], 3, 0).await;
    assert_eq!(
        more.len(),
        unread.len(),
        "AGAIN: unread answers' floors count as requests in work"
    );
    for ticket in &unread {
        budget.offer(ticket.id, None);
    }
    let fixed = || budget.state.lock().classes[Class::Other.index()].closed_all[SMALL];
    assert!(
        fixed() <= POOL[SMALL] / 4,
        "AGAIN: nothing can cut {} bytes of a network that read again",
        fixed()
    );
    drop(more);
    budget.offer(unread[0].id, None);
    assert_eq!(fixed(), FLOOR, "AGAIN: a floor read again stays on offer");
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

async fn next_frame(body: &mut BudgetedBody) -> Option<Result<Frame<Bytes>, Status>> {
    futures::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await
}

async fn frames_of(mut body: BudgetedBody) -> Vec<Bytes> {
    let mut frames = Vec::new();
    while let Some(frame) = next_frame(&mut body).await {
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

/// Waits until nothing is charged to `budget`.
async fn settled(budget: &PeerBudget) -> bool {
    let settled = async {
        while budget.charged() != 0 {
            tokio::task::yield_now().await;
        }
    };
    let limit = Duration::from_secs(60);
    tokio::time::timeout(limit, settled).await.is_ok()
}

/// The response future of a request from a stranger, whose handler is `work`.
fn handled<F: Future + Send + 'static>(
    budget: &Arc<PeerBudget>,
    work: F,
) -> Held<futures::future::BoxFuture<'static, F::Output>> {
    let ticket = stranger(budget, [1, 0, 0], 2).unwrap();
    Held::new(Box::pin(work), Some(ticket))
}

/// Work that a cancelled handler leaves behind keeps the charge until it
/// ends: a blocking read, a task, and a read which that task starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn work_left_by_a_cancelled_handler_keeps_the_charge() {
    for what in ["read", "task", "read of a task"] {
        let budget = budget(BudgetConfig::default());
        let (started, mut running) = tokio::sync::mpsc::unbounded_channel::<()>();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (end, ended) = tokio::sync::oneshot::channel::<()>();
        let read = move |started: tokio::sync::mpsc::UnboundedSender<()>| {
            let _ = started.send(());
            let _ = held.recv();
        };
        let over = started.clone();
        let mut call = handled(&budget, async move {
            match what {
                "read" => {
                    let _ = spawn_blocking(move || read(started)).await;
                }
                "task" => {
                    let task = async move {
                        let _ = started.send(());
                        let _ = ended.await;
                    };
                    let _ = spawn(task).await;
                }
                _ => {
                    // Detached: only the read is left once the task ends.
                    let task = async move { drop(spawn_blocking(move || read(started))) };
                    let _ = spawn(task).await;
                    let _ = over.send(());
                    std::future::pending::<()>().await;
                }
            }
        });
        for _ in 0..if what == "read of a task" { 2 } else { 1 } {
            tokio::select! {
                _ = &mut call => panic!("the handler ended"),
                _ = running.recv() => {}
            }
        }
        let before = budget.charged();
        assert!(before > 0);
        drop(call);
        assert_eq!(
            budget.charged(),
            before,
            "LEFT_BEHIND: the charge went before the {what}"
        );
        drop((release, end));
        assert!(
            settled(&budget).await,
            "LEFT_BEHIND: the charge outlived the {what}"
        );
    }
}

/// Work that panics or is aborted releases its request's charge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn work_that_panics_or_is_aborted_releases_the_charge() {
    use futures::future::lazy;
    fn panics() {
        panic!("expected")
    }
    let budget = budget(BudgetConfig::default());
    let read = handled(&budget, lazy(|_| spawn_blocking(panics))).await;
    assert!(read.await.unwrap_err().is_panic());
    assert_eq!(budget.charged(), 0, "RELEASED: a read's panic kept it");

    let task = handled(&budget, lazy(|_| spawn(async { panics() }))).await;
    assert!(task.await.unwrap_err().is_panic());
    assert_eq!(budget.charged(), 0, "RELEASED: a task's panic kept it");

    let task = handled(&budget, lazy(|_| spawn(std::future::pending::<()>()))).await;
    assert!(budget.charged() > 0, "RELEASED: the task held no charge");
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(budget.charged(), 0, "RELEASED: an abort kept it");
}

/// Every task or thread that a service of the peer listener starts holds its
/// request's charge, or is marked as holding no request message.
#[test]
fn the_peer_services_start_no_uncharged_work() {
    let services = [
        ("global", include_str!("../global_service.rs")),
        ("node", include_str!("../node_service.rs")),
        ("stub", include_str!("../stub_services.rs")),
        ("dispatch", include_str!("../dispatch_service.rs")),
        ("onion", include_str!("../onion_service.rs")),
        ("mixnet", include_str!("../mixnet_service.rs")),
        ("pubsub", include_str!("../pubsub_proxy.rs")),
    ];
    let mut marked = 0;
    for (service, source) in services {
        let (mut before, mut test) = ("", false);
        for line in source.lines() {
            // A test item at the top level, up to its closing line.
            test |= line == "#[cfg(test)]";
            if test {
                let top = !line.starts_with(' ');
                test = !(top && (line.starts_with('}') || line.ends_with(';')));
                continue;
            }
            let line = line.trim();
            let bare = ["tokio::spawn(", "task::spawn", "thread::spawn("]
                .iter()
                .any(|call| line.contains(call));
            if bare && !line.starts_with("//") {
                assert_eq!(
                    before, "// Holds no request message.",
                    "UNCHARGED: {service}: {line}"
                );
                marked += 1;
            }
            before = line;
        }
    }
    assert_eq!(marked, 2, "UNCHARGED: the marked calls");
}
