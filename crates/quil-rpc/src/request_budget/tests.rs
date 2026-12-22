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
/// newcomer, who is admitted once one of them ends.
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

/// The cut index as a scan of the requests rebuilds it: per lane the
/// holders with a request that can be cut, each holder's such requests,
/// and what its others hold.
type Index = (
    [BTreeSet<(usize, Key)>; 2],
    HashMap<Key, [BTreeSet<(usize, u64)>; 2]>,
    HashMap<Key, [usize; 2]>,
);

fn scanned_index(state: &State, class: Class) -> Index {
    let mut cuttable: HashMap<Key, [BTreeSet<(usize, u64)>; 2]> = HashMap::new();
    let mut pinned: HashMap<Key, [usize; 2]> = HashMap::new();
    for (&id, request) in &state.requests {
        if request.class != class || request.ended {
            continue;
        }
        for lane in [SMALL, LARGE] {
            let charged = request.in_lane(lane);
            if charged == 0 {
                continue;
            }
            if request.preemptible {
                cuttable.entry(request.key.clone()).or_default()[lane].insert((charged, id));
            } else {
                pinned.entry(request.key.clone()).or_default()[lane] += charged;
            }
        }
    }
    let holders = &state.classes[class.index()].holders;
    let mut by_holding: [BTreeSet<(usize, Key)>; 2] = Default::default();
    for (key, sets) in &cuttable {
        for lane in [SMALL, LARGE] {
            if !sets[lane].is_empty() {
                by_holding[lane].insert((holders[key][lane], key.clone()));
            }
        }
    }
    (by_holding, cuttable, pinned)
}

/// The old victim: a scan of every request.
fn victim_by_scan(
    state: &State,
    class: Class,
    lane: usize,
    key: &Key,
    amount: usize,
) -> Option<u64> {
    let mine = state.holding(class, key, lane) + amount;
    let mut largest: HashMap<&Key, (u64, usize)> = HashMap::new();
    for (&id, request) in &state.requests {
        let charged = request.in_lane(lane);
        if request.class != class
            || request.ended
            || !request.preemptible
            || charged == 0
            || request.key == *key
        {
            continue;
        }
        let entry = largest.entry(&request.key).or_insert((id, 0));
        if charged > entry.1 {
            *entry = (id, charged);
        }
    }
    largest
        .into_iter()
        .map(|(holder, (id, _))| (state.holding(class, holder, lane), id))
        .filter(|&(holding, _)| holding > mine)
        .max()
        .map(|(_, id)| id)
}

/// Requests of four networks and two provers are admitted, charged,
/// handed over and dropped at random, overfilling the lanes: after each
/// step the cut index equals a scan, no holder pins more than its share,
/// and the victim it picks is one a scan of every request would pick.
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
            let (by_holding, cuttable, pinned) = scanned_index(&state, class);
            assert_eq!(
                class_state.by_holding, by_holding,
                "INDEX: step {step}: the holders' order differs from a scan"
            );
            assert_eq!(
                class_state.cuttable, cuttable,
                "INDEX: step {step}: the requests that can be cut differ from a scan"
            );
            assert_eq!(
                class_state.pinned, pinned,
                "INDEX: step {step}: what cannot be cut differs from a scan"
            );
            assert!(
                pinned
                    .values()
                    .all(|held| held[SMALL] <= PINNED[SMALL] && held[LARGE] <= PINNED[LARGE]),
                "PIN: step {step}: a holder pins more than its share"
            );
            for key in class_state.holders.keys() {
                for lane in [SMALL, LARGE] {
                    let amount = FLOOR << next(8);
                    let picked = |id: Option<u64>| {
                        id.map(|id| {
                            let request = &state.requests[&id];
                            (
                                state.holding(class, &request.key, lane),
                                request.in_lane(lane),
                            )
                        })
                    };
                    let indexed = state.victim(class, lane, key, amount);
                    assert_eq!(
                        picked(indexed).map(|(holding, _)| holding),
                        picked(victim_by_scan(&state, class, lane, key, amount))
                            .map(|(holding, _)| holding),
                        "INDEX: step {step}: the victim's holder differs from a scan's"
                    );
                    if let Some(id) = indexed {
                        let holder = &state.requests[&id].key;
                        assert_eq!(
                            picked(indexed).map(|(_, charged)| charged),
                            cuttable[holder][lane].last().map(|&(charged, _)| charged),
                            "INDEX: step {step}: the victim is not its holder's largest"
                        );
                    }
                }
            }
        }
    }
    assert!(
        cuts > 0,
        "INDEX: no request was cut, so the lanes never filled"
    );
    drop(live);
    assert_eq!(budget.charged(), 0, "RELEASE: bytes stayed charged");
    let state = budget.state.lock();
    for class in &state.classes {
        assert!(
            class.by_holding.iter().all(BTreeSet::is_empty)
                && class.cuttable.is_empty()
                && class.pinned.is_empty(),
            "INDEX: entries stayed after every request ended"
        );
    }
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
