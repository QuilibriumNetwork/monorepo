use quil_execution::global_intrinsic::materialize::{
    create_allocation_vertex_tree, materialize_prover_confirm, materialize_prover_leave,
    materialize_prover_reject,
};
use quil_execution::prover_registry::decode_allocation_tree;
use quil_types::consensus::{epoch_for_frame, EffectiveStatus};

// Leaves against seat renewals over the real lifecycle. Each seat is the
// allocation the global intrinsic writes, and what an evaluation plans is
// materialized one frame later, so a seat is current, lapsed or leaving only
// as the chain would have it. No status is set by hand.

const EPOCH: u64 = 720;
/// Frames into an epoch at which renewals land, unless a test says otherwise.
const LANDS: u64 = 400;

const LEFT: u8 = 0xA1;
const KEPT: u8 = 0xA2;
const THIRD: u8 = 0xA3;
const OPEN: u8 = 0xC1;

/// A shard with `others` seats that always renew. `size` is what the
/// archives report for it, `None` when they do not list it.
struct Shard {
    filter: Vec<u8>,
    others: u8,
    size: Option<u64>,
}

fn shard(byte: u8, others: u8, megabytes: u64) -> Shard {
    Shard {
        filter: filter_bytes(byte),
        others,
        size: Some(megabytes * 1_000_000),
    }
}

struct SeatTree {
    prover: [u8; 32],
    filter: Vec<u8>,
    tree: quil_tries::VectorCommitmentTree,
}

impl SeatTree {
    fn joining(prover: [u8; 32], filter: Vec<u8>, frame: u64) -> Self {
        let tree = create_allocation_vertex_tree(&prover, &filter, frame).unwrap();
        SeatTree {
            prover,
            filter,
            tree,
        }
    }

    /// Confirmed in epoch 0 and renewed since, so registered through epoch
    /// `through`.
    fn seated(prover: [u8; 32], filter: Vec<u8>, through: u64) -> Self {
        let mut seat = Self::joining(prover, filter, 1);
        for epoch in 0..through {
            seat.confirm(epoch * EPOCH + 1);
        }
        assert_eq!(seat.read().epoch, through, "the seat's registration");
        seat
    }

    fn confirm(&mut self, frame: u64) {
        materialize_prover_confirm(&mut self.tree, frame, None).unwrap();
    }

    fn read(&self) -> ProverAllocationInfo {
        decode_allocation_tree(&self.prover, &self.tree).unwrap().1
    }
}

struct Planner {
    address: [u8; 32],
    workers: Arc<ConfigurableWorkerManager>,
    lifecycle: Arc<ProverLifecycle>,
}

/// A leave as it landed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sent {
    /// The frame of the evaluation that sent it.
    frame: u64,
    filter: Vec<u8>,
    /// Whether the seat was then registered for the next epoch.
    renewed: bool,
}

struct Rig {
    registry: Arc<ConfigurableRegistry>,
    shards: Vec<Shard>,
    planners: Vec<Planner>,
    seats: Vec<SeatTree>,
    lands: Option<u64>,
    /// Renewals planned and not landed: prover, filter, epoch.
    planned: std::collections::HashSet<([u8; 32], Vec<u8>, u64)>,
    sent: Vec<Sent>,
    logged: String,
    /// The most seats joining, serving or departing at once.
    most_seats: usize,
}

impl Rig {
    fn new(shards: Vec<Shard>) -> Self {
        Rig {
            registry: Arc::new(ConfigurableRegistry::new()),
            shards,
            planners: Vec::new(),
            seats: Vec::new(),
            lands: Some(LANDS),
            planned: Default::default(),
            sent: Vec::new(),
            logged: String::new(),
            most_seats: 0,
        }
    }

    /// One planner whose `seats` are registered through the epochs given.
    fn of(shards: Vec<Shard>, workers: Vec<WorkerInfo>, seats: &[(u8, u64)]) -> Self {
        let seats: Vec<(Vec<u8>, u64)> = seats
            .iter()
            .map(|(byte, through)| (filter_bytes(*byte), *through))
            .collect();
        let mut rig = Self::new(shards);
        rig.planner([0xCD; 32], workers, &seats);
        rig
    }

    fn planner(&mut self, address: [u8; 32], workers: Vec<WorkerInfo>, seats: &[(Vec<u8>, u64)]) {
        for (filter, through) in seats {
            self.seats
                .push(SeatTree::seated(address, filter.clone(), *through));
        }
        let manager = Arc::new(ConfigurableWorkerManager::new());
        for worker in workers {
            manager.add(worker);
        }
        self.publish(1);
        let lifecycle = make_lifecycle(address.to_vec(), manager.clone(), self.registry.clone());
        self.planners.push(Planner {
            address,
            workers: manager,
            lifecycle,
        });
    }

    fn capacity(self, capacity: usize) -> Self {
        self.planners[0].workers.set_allocation_capacity(capacity);
        self
    }

    /// Show the chain's seats in the registry, as of `frame`.
    fn publish(&self, frame: u64) {
        let most = self.shards.iter().map(|s| s.others).max().unwrap_or(0);
        let mut provers: Vec<ProverInfo> = (0..most)
            .map(|i| {
                let seats = self.shards.iter().filter(|s| i < s.others);
                let seats = seats.map(|s| alloc(s.filter.clone(), ProverStatus::Active, 10));
                prover(vec![i; 32], seats.collect())
            })
            .collect();
        let mut addresses: Vec<[u8; 32]> = self.seats.iter().map(|s| s.prover).collect();
        addresses.sort();
        addresses.dedup();
        for address in addresses {
            let own = self.seats.iter().filter(|s| s.prover == address);
            provers.push(prover(
                address.to_vec(),
                own.map(SeatTree::read).collect(),
            ));
        }
        self.registry.set_provers(provers);
        let summaries = self.shards.iter().map(|shard| {
            let mut counts = HashMap::from([(ProverStatus::Active, u32::from(shard.others))]);
            for seat in self.seats.iter().filter(|s| s.filter == shard.filter) {
                let status = match seat.read().effective_status(frame) {
                    EffectiveStatus::Active => ProverStatus::Active,
                    EffectiveStatus::Joining => ProverStatus::Joining,
                    EffectiveStatus::Leaving => ProverStatus::Leaving,
                    _ => continue,
                };
                *counts.entry(status).or_default() += 1;
            }
            counts.retain(|_, count| *count > 0);
            ProverShardSummary {
                filter: shard.filter.clone(),
                status_counts: counts,
                total_size: shard.size.unwrap_or(1_000_000),
            }
        });
        self.registry.set_summaries(summaries.collect());
    }

    /// The members `filter`'s committee counts at `frame`.
    fn members(&self, filter: &[u8], frame: u64) -> usize {
        self.publish(frame);
        self.registry
            .get_active_provers(filter, frame)
            .unwrap()
            .len()
    }

    fn seat(&mut self, prover: [u8; 32], filter: &[u8]) -> &mut SeatTree {
        self.seats
            .iter_mut()
            .find(|s| s.prover == prover && s.filter == filter)
            .unwrap()
    }

    /// Land the renewals due by `frame`, then evaluate every planner and
    /// materialize what each planned.
    fn tick(&mut self, frame: u64) {
        let epoch = epoch_for_frame(frame);
        if self.lands.is_some_and(|lands| frame % EPOCH >= lands) {
            for (prover, filter, planned) in std::mem::take(&mut self.planned) {
                let seat = self.seat(prover, &filter);
                if planned == epoch && seat.read().status == ProverStatus::Active {
                    seat.confirm(frame);
                }
            }
        }
        self.publish(frame);
        let sizes: HashMap<Vec<u8>, u64> = self
            .shards
            .iter()
            .filter_map(|s| Some((s.filter.clone(), s.size?)))
            .collect();
        let mut plans = Vec::new();
        for (index, planner) in self.planners.iter().enumerate() {
            planner.lifecycle.set_remote_shard_sizes(sizes.clone());
            planner.lifecycle.set_prover_root_verified_frame(frame);
            let (actions, logged) = evaluate_logged(
                &planner.lifecycle,
                frame,
                self.registry.as_ref(),
                planner.workers.as_ref(),
            );
            self.logged.push_str(&logged);
            plans.push((index, actions));
        }
        for (index, actions) in plans {
            for action in actions {
                self.materialize(index, action, frame);
            }
        }
        let held = self.seats.iter().filter(|s| {
            use EffectiveStatus::{Active, Joining, Leaving};
            matches!(
                s.read().effective_status(frame + 1),
                Active | Joining | Leaving
            )
        });
        self.most_seats = self.most_seats.max(held.count());
    }

    fn materialize(&mut self, index: usize, action: LifecycleAction, frame: u64) {
        let at = frame + 1;
        let address = self.planners[index].address;
        match action {
            LifecycleAction::ProposeLeave { filters, .. } => {
                for filter in filters {
                    let seat = self.seat(address, &filter);
                    let renewed = seat.read().epoch > epoch_for_frame(frame);
                    materialize_prover_leave(&mut seat.tree, at).unwrap();
                    self.sent.push(Sent {
                        frame,
                        filter,
                        renewed,
                    });
                }
            }
            LifecycleAction::ReconfirmEpoch { filters, .. } => {
                for filter in filters {
                    let epoch = epoch_for_frame(frame);
                    if self.seat(address, &filter).read().epoch <= epoch {
                        self.planned.insert((address, filter, epoch));
                    }
                }
            }
            LifecycleAction::ConfirmLeaves { filters, .. } => {
                for filter in filters {
                    self.seat(address, &filter).confirm(at);
                }
            }
            LifecycleAction::RejectLeaves { filters, .. }
            | LifecycleAction::RejectJoins { filters, .. } => {
                for filter in filters {
                    let seat = self.seat(address, &filter);
                    materialize_prover_reject(&mut seat.tree, at).unwrap();
                }
            }
            LifecycleAction::ConfirmJoins { filters, .. } => {
                for filter in filters {
                    self.seat(address, &filter).confirm(at);
                    let workers = &self.planners[index].workers;
                    let bound = workers.range_workers().unwrap();
                    if let Some(worker) = bound.iter().find(|w| w.filter == filter) {
                        workers.add(allocated_worker(worker.core_id, filter));
                    }
                }
            }
            LifecycleAction::ProposeJoin {
                filters,
                worker_ids,
                ..
            } => {
                for (filter, core) in filters.into_iter().zip(worker_ids) {
                    let seat = SeatTree::joining(address, filter.clone(), at);
                    self.seats
                        .retain(|s| s.prover != address || s.filter != filter);
                    self.seats.push(seat);
                    self.planners[index]
                        .workers
                        .add(pending_worker(core, filter));
                }
            }
            LifecycleAction::Noop | LifecycleAction::ProposeSeniorityMerge { .. } => {}
        }
    }

    fn run(&mut self, frames: impl IntoIterator<Item = u64>) {
        for frame in frames {
            self.tick(frame);
        }
    }

    /// The frames that sent `filter`'s leaves.
    fn left(&self, filter: &[u8]) -> Vec<u64> {
        let of = self.sent.iter().filter(|s| s.filter == filter);
        of.map(|s| s.frame).collect()
    }

    /// The logged lines that hold every one of `texts`.
    fn lines(&self, texts: &[&str]) -> Vec<&str> {
        self.logged
            .lines()
            .filter(|line| texts.iter().all(|text| line.contains(text)))
            .collect()
    }
}

/// Every fourth frame of the epochs from `first` up to `end`.
fn epochs(first: u64, end: u64) -> impl Iterator<Item = u64> {
    (first * EPOCH..end * EPOCH).step_by(4)
}

/// Two planners each hold a surplus seat on the same shard of five members.
/// Both leave it in one epoch and the next rejects both, as the shard would
/// be left at the halt-risk count. A leave sent before its seat renews gets
/// back a seat that lapsed at the boundary, and the shard is at that count
/// though every leave was rejected.
#[test]
fn two_planners_leaving_one_shard_keep_its_members() {
    let _epoch = super::super::buckets_tests::epoch_length_guard();
    let shared = filter_bytes(LEFT);
    let mut rig = Rig::new(vec![
        shard(LEFT, 3, 1),
        shard(0xB1, 10, 50),
        shard(0xB2, 10, 50),
    ]);
    rig.lands = Some(80);
    for own in [0xB1, 0xB2u8] {
        let own = filter_bytes(own);
        rig.planner(
            [own[0]; 32],
            vec![
                allocated_worker(1, shared.clone()),
                allocated_worker(2, own.clone()),
            ],
            &[(shared.clone(), 1), (own, 1)],
        );
    }
    for planner in &rig.planners {
        planner.workers.set_allocation_capacity(1);
    }
    rig.run((720..=1448).step_by(4));
    let sent: Vec<(u64, bool)> = rig.sent.iter().map(|s| (s.frame, s.renewed)).collect();
    let rejected = rig.lines(&["lifecycle: rejecting a leave", "halt_risk"]);
    assert_eq!(rejected.len(), 2, "the input: both rejected; sent {sent:?}");
    assert_eq!(
        (
            sent.iter().filter(|(_, renewed)| !renewed).count(),
            rig.members(&shared, 1450)
        ),
        (0, 5),
        "LEAVE-ORDER: (leaves sent before their seat renewed, members of the shard left after \
         both rejections); (frame, renewed) of each leave: {sent:?}"
    );
}

/// The planner's own address in the swap row: a member both shards release.
fn releasable(filters: &[Vec<u8>], others: u8) -> [u8; 32] {
    let peers: Vec<Vec<u8>> = (0..others).map(|b| vec![b; 32]).collect();
    (0x40u8..=0xFF)
        .map(|b| [b; 32])
        .find(|me| {
            filters.iter().all(|filter| {
                let mut members = peers.clone();
                members.push(me.to_vec());
                proposer::releasable_member(me, filter, &members)
            })
        })
        .unwrap()
}

/// Each leave the planner may put off waits until its seat's renewal lands
/// and goes in the same epoch, and says when it began and stopped waiting.
#[test]
fn a_leave_waits_for_its_seats_renewal_and_goes_in_the_same_epoch() {
    let _epoch = super::super::buckets_tests::epoch_length_guard();
    let bound = |core, byte| allocated_worker(core, filter_bytes(byte));
    let mut rows: Vec<(&str, &str, u8, Rig)> = Vec::new();
    rows.push((
        "surplus",
        "surplus",
        LEFT,
        Rig::of(
            vec![shard(LEFT, 10, 1), shard(KEPT, 10, 50)],
            vec![bound(1, LEFT), bound(2, KEPT)],
            &[(LEFT, 1), (KEPT, 1)],
        )
        .capacity(1),
    ));
    let draining = Rig::of(
        vec![shard(LEFT, 10, 50), shard(KEPT, 10, 1)],
        vec![bound(1, KEPT), bound(2, LEFT)],
        &[(LEFT, 1), (KEPT, 1)],
    );
    draining.planners[0].workers.set_configured_count(1);
    rows.push(("draining", "surplus", LEFT, draining));
    let lent = Rig::of(
        vec![shard(KEPT, 10, 1), shard(LEFT, 10, 1), shard(OPEN, 10, 1)],
        vec![bound(1, KEPT), idle_worker(2), bound(3, LEFT)],
        &[(KEPT, 1), (LEFT, 1)],
    );
    lent.planners[0].workers.set_configured_count(2);
    rows.push(("due lend", "surplus", LEFT, lent));
    rows.push((
        "overcapacity",
        "overcapacity",
        LEFT,
        Rig::of(
            vec![shard(LEFT, 10, 1), shard(KEPT, 10, 5), shard(THIRD, 10, 9)],
            vec![bound(1, LEFT), bound(2, KEPT)],
            &[(LEFT, 1), (KEPT, 2), (THIRD, 2)],
        )
        .capacity(3),
    ));
    for strategy in [Strategy::RewardGreedy, Strategy::DataGreedy] {
        let mut rig = Rig::of(
            vec![shard(LEFT, 63, 1), shard(OPEN, 8, 100)],
            vec![bound(1, LEFT)],
            &[(LEFT, 1)],
        );
        let lifecycle = &mut rig.planners[0].lifecycle;
        Arc::get_mut(lifecycle).unwrap().strategy = strategy;
        rows.push(("score", "score", LEFT, rig));
    }
    let halted = [filter_bytes(LEFT), filter_bytes(KEPT)];
    let mut swap = Rig::new(vec![
        shard(LEFT, 9, 1),
        shard(KEPT, 9, 2),
        shard(OPEN, 0, 1),
    ]);
    swap.planner(
        releasable(&halted, 9),
        vec![bound(1, LEFT), bound(2, KEPT)],
        &[(halted[0].clone(), 1), (halted[1].clone(), 1)],
    );
    rows.push(("halt-risk swap", "halt_risk_swap", LEFT, swap));

    for (name, cause, byte, mut rig) in rows {
        rig.run(epochs(1, 3));
        let filter = filter_bytes(byte);
        let first = rig.sent.iter().find(|s| s.filter == filter).cloned();
        let (hexed, cause) = (hex::encode(&filter), format!("cause=\"{cause}\""));
        let begun = rig.lines(&["a leave waits for its seat's renewal", &hexed, &cause]);
        let ended = rig.lines(&["a leave no longer waits", &hexed, "the renewal landed"]);
        let sent = first.unwrap_or_else(|| panic!("LEAVE-WAITS {name}: no leave was sent"));
        assert!(
            sent.renewed && sent.frame % EPOCH >= LANDS,
            "LEAVE-WAITS {name}: the leave went before its seat renewed: {sent:?}"
        );
        let same_epoch = |line: &&str| {
            let since = line.split("first_held_frame=").nth(1).unwrap();
            let since: u64 = since.split(' ').next().unwrap().parse().unwrap();
            epoch_for_frame(since) == epoch_for_frame(sent.frame)
        };
        assert!(
            begun.iter().any(same_epoch) && ended.iter().any(same_epoch),
            "LEAVE-WAITS {name}: a line at its start this epoch and one at its end; began \
             {begun:?}, ended {ended:?}, {sent:?}"
        );
    }
}

/// A leave goes at once, its seat unrenewed, when no renewal can come or the
/// seat has no work left to protect.
#[test]
fn a_leave_goes_at_once_when_no_renewal_can_land() {
    use crate::provers::session_hosting::{epoch_ms, Hosting, Instance, Seat};
    let _epoch = super::super::buckets_tests::epoch_length_guard();
    let bound = |core, byte| allocated_worker(core, filter_bytes(byte));
    let surplus = |epoch: u64| {
        Rig::of(
            vec![shard(LEFT, 10, 1), shard(KEPT, 10, 50)],
            vec![bound(1, LEFT), bound(2, KEPT)],
            &[(LEFT, epoch), (KEPT, epoch)],
        )
        .capacity(1)
    };
    let mut rows: Vec<(&str, u64, Vec<u8>, Rig)> = Vec::new();
    rows.push((
        "empty shard",
        1,
        filter_bytes(LEFT),
        Rig::of(
            vec![shard(LEFT, 10, 0), shard(KEPT, 10, 50)],
            vec![bound(1, LEFT), bound(2, KEPT)],
            &[(LEFT, 1), (KEPT, 1)],
        ),
    ));
    rows.push((
        "lapsed with no worker",
        3,
        filter_bytes(LEFT),
        Rig::of(
            vec![shard(LEFT, 10, 1), shard(KEPT, 10, 50)],
            vec![bound(1, KEPT)],
            &[(LEFT, 1), (KEPT, 3)],
        )
        .capacity(2),
    ));
    rows.push((
        "no worker",
        1,
        filter_bytes(LEFT),
        Rig::of(
            vec![shard(LEFT, 10, 1), shard(KEPT, 10, 50)],
            vec![bound(1, KEPT)],
            &[(LEFT, 1), (KEPT, 1)],
        )
        .capacity(1),
    ));
    let filter = filter_bytes(LEFT);
    let absent = surplus(1);
    {
        let mut hosting = absent.planners[0].lifecycle.session_hosting.lock().unwrap();
        for frame in [0, EPOCH] {
            let blocker = Hosting::Absent {
                state: "blocked".into(),
                blocker: "committee admission unavailable".into(),
            };
            hosting.observe(frame, EPOCH, &filter, 1, Seat::Member, blocker);
        }
        assert!(hosting.withhold(&filter, EPOCH, EPOCH, None).is_some());
    }
    rows.push(("renewal withheld", 1, filter.clone(), absent));
    let silent = surplus(1);
    {
        let mut hosting = silent.planners[0].lifecycle.session_hosting.lock().unwrap();
        let silence = Hosting::Silent {
            peer_votes: 7,
            silent_ms: epoch_ms(EPOCH),
        };
        for frame in (0..=EPOCH).step_by(60) {
            let instance = Instance::default();
            hosting.observe_votes(frame, EPOCH, &filter, 1, Seat::Member, &silence, instance);
        }
        assert!(hosting.withhold(&filter, EPOCH, EPOCH, None).is_some());
    }
    rows.push(("withheld for silence", 1, filter, silent));

    let app = [0x1Cu8; 32];
    let parent = quil_forest::encode_shard_bit_path(&app, &[false]);
    let mut shards = vec![Shard {
        filter: parent.clone(),
        others: 7,
        size: None,
    }];
    for bit in [false, true] {
        shards.push(Shard {
            filter: quil_forest::encode_shard_bit_path(&app, &[false, bit]),
            others: 7,
            size: Some(1_000_000),
        });
    }
    let mut split = Rig::new(shards);
    let worker = allocated_worker(1, parent.clone());
    split.planner([0xCD; 32], vec![worker], &[(parent.clone(), 1)]);
    let grid = put_grid(&app, &[&[false, false], &[false, true]], None);
    split.planners[0].lifecycle.set_shards_store(grid);
    rows.push(("split parent", 1, parent, split));

    let merged = quil_forest::encode_shard_bit_path(&app, &[true]);
    let gone = quil_forest::encode_shard_bit_path(&app, &[true, false]);
    let mut retired = Rig::new(vec![
        Shard {
            filter: merged,
            others: 7,
            size: Some(1_000_000),
        },
        Shard {
            filter: gone.clone(),
            others: 7,
            size: None,
        },
    ]);
    let worker = allocated_worker(1, gone.clone());
    retired.planner([0xCD; 32], vec![worker], &[(gone.clone(), 1)]);
    let lifecycle = &retired.planners[0].lifecycle;
    lifecycle.set_shards_store(put_grid(&app, &[&[true]], None));
    lifecycle.remote_reported_at.lock().unwrap().clear();
    rows.push(("retired child", 1, gone, retired));

    let mut late = Vec::new();
    for (name, epoch, filter, mut rig) in rows {
        rig.lands = None;
        let first = epoch * EPOCH;
        rig.run((first..first + 100).step_by(4));
        let sent = rig.sent.iter().find(|s| s.filter == filter);
        if !sent.is_some_and(|s| !s.renewed && s.frame < first + 40) {
            late.push((name, sent.cloned()));
        }
    }
    assert!(
        late.is_empty(),
        "NO-RENEWAL-TO-WAIT-FOR: these leaves waited: {late:?}"
    );
}

/// While a pick waits, the planner sends no score, swap or overcapacity
/// leave of another seat: alone it would hold off the first one's
/// replacement until it departs.
#[test]
fn no_other_seat_leaves_while_a_pick_waits() {
    let _epoch = super::super::buckets_tests::epoch_length_guard();
    let bound = |core, byte| allocated_worker(core, filter_bytes(byte));
    let rows = [
        (
            "surplus waits",
            Rig::of(
                vec![
                    shard(LEFT, 10, 1),
                    shard(KEPT, 63, 20),
                    shard(OPEN, 8, 100),
                ],
                vec![bound(1, LEFT), bound(2, KEPT)],
                &[(LEFT, 1), (KEPT, 2)],
            )
            .capacity(1),
        ),
        (
            "score waits",
            Rig::of(
                vec![
                    shard(LEFT, 63, 1),
                    shard(KEPT, 63, 1),
                    shard(OPEN, 8, 100),
                    shard(0xC2, 8, 100),
                ],
                vec![bound(1, LEFT), bound(2, KEPT)],
                &[(LEFT, 1), (KEPT, 2)],
            ),
        ),
    ];
    for (name, mut rig) in rows {
        rig.run(epochs(1, 2));
        let early: Vec<&Sent> = rig
            .sent
            .iter()
            .filter(|s| s.frame < EPOCH + LANDS)
            .collect();
        assert!(
            early.is_empty(),
            "ONE-WAITS-ALL-WAIT {name}: another seat left while a pick waited: {early:?}"
        );
        assert!(
            !rig.left(&filter_bytes(LEFT)).is_empty(),
            "{name}: the pick that waited goes once its seat renews: {:?}",
            rig.sent
        );
    }
}

/// A seat with no work left is left while a surplus seat waits for its
/// renewal, no later than when no leave waits.
#[test]
fn a_seat_with_no_work_left_leaves_while_a_surplus_seat_waits() {
    let _epoch = super::super::buckets_tests::epoch_length_guard();
    let bound = |core, byte| allocated_worker(core, filter_bytes(byte));
    let gone = filter_bytes(THIRD);
    for (name, epoch, size, worker, through) in [
        ("empty shard", 1, 0, true, 1),
        ("lapsed with no worker", 3, 9, false, 1),
    ] {
        let run = |waits: bool| {
            let mut workers = vec![bound(1, LEFT), bound(2, KEPT)];
            if worker {
                workers.push(bound(3, THIRD));
            }
            let serving = if waits { epoch } else { epoch + 1 };
            let mut rig = Rig::of(
                vec![
                    shard(LEFT, 10, 1),
                    shard(KEPT, 10, 50),
                    shard(THIRD, 10, size),
                ],
                workers,
                &[(LEFT, serving), (KEPT, serving), (THIRD, through)],
            )
            .capacity(1);
            rig.run(epochs(epoch, epoch + 1));
            let first = |filter: &[u8]| rig.left(filter).first().copied();
            let waits = rig.lines(&["a leave waits for its seat's renewal", &hex::encode(&gone)]);
            assert!(waits.is_empty(), "{name}: it never waits: {waits:?}");
            (first(&filter_bytes(LEFT)), first(&gone))
        };
        let (free, waiting) = (run(false), run(true));
        let lands = epoch * EPOCH + LANDS;
        assert!(
            waiting.0.is_some_and(|frame| frame >= lands),
            "the input, {name}: the surplus seat waits; (surplus seat, seat with no work) left at \
             {waiting:?}, and {free:?} when nothing waits"
        );
        assert!(
            waiting.1.is_some() && waiting.1 <= free.1,
            "NO-WORK-LEFT {name}: (surplus seat, seat with no work) left at {waiting:?}, and \
             {free:?} when nothing waits"
        );
    }
}

/// A seat whose leave waits still holds its worker and its place under the
/// capacity: joins never take the node past the most seats it reaches when
/// no leave waits.
#[test]
fn joins_during_a_wait_reach_no_more_seats() {
    let _epoch = super::super::buckets_tests::epoch_length_guard();
    let bound = |core, byte| allocated_worker(core, filter_bytes(byte));
    let row = |name: &str, waits: bool| {
        let left = if waits { 1 } else { 2 };
        let shards = || {
            vec![
                shard(LEFT, 63, 1),
                shard(KEPT, 10, 50),
                shard(OPEN, 8, 100),
                shard(0xC2, 8, 100),
            ]
        };
        match name {
            "an idle core past the capacity" => Rig::of(
                shards(),
                vec![bound(1, LEFT), idle_worker(2), idle_worker(3)],
                &[(LEFT, left)],
            )
            .capacity(2),
            "a full node" => Rig::of(
                shards(),
                vec![bound(1, LEFT), bound(2, KEPT), idle_worker(3)],
                &[(LEFT, left), (KEPT, 2)],
            )
            .capacity(2),
            "an unbound seat" => Rig::of(
                shards(),
                vec![bound(1, LEFT), idle_worker(2)],
                &[(LEFT, left), (KEPT, 2)],
            )
            .capacity(2),
            _ => {
                let rig = Rig::of(
                    shards(),
                    vec![bound(1, KEPT), idle_worker(2), bound(3, LEFT)],
                    &[(LEFT, left), (KEPT, 2)],
                );
                rig.planners[0].workers.set_configured_count(2);
                rig
            }
        }
    };
    let mut most = Vec::new();
    for name in [
        "an idle core past the capacity",
        "a full node",
        "an unbound seat",
        "a draining seat that lends",
    ] {
        let reach = |waits: bool| {
            let mut rig = row(name, waits);
            rig.run(epochs(1, 4));
            rig.most_seats
        };
        most.push((name, reach(false), reach(true)));
    }
    assert!(
        most.iter().all(|(_, free, waiting)| waiting <= free),
        "SEATS-DURING-WAIT: (nothing waits, a leave waits): {most:?}"
    );
}

/// A renewal that never lands ends the wait at the boundary, where the seat
/// lapses: no leave has gone, and the line names why.
#[test]
fn a_wait_ends_when_its_seat_lapses() {
    let _epoch = super::super::buckets_tests::epoch_length_guard();
    let bound = |core, byte| allocated_worker(core, filter_bytes(byte));
    let mut rig = Rig::of(
        vec![shard(LEFT, 10, 1), shard(KEPT, 10, 50)],
        vec![bound(1, LEFT), bound(2, KEPT)],
        &[(LEFT, 1), (KEPT, 1)],
    )
    .capacity(1);
    rig.lands = None;
    rig.run((720..=1448).step_by(4));
    let ended = rig.lines(&["a leave no longer waits", "the seat lapsed", "sent=false"]);
    assert_eq!(
        (rig.left(&filter_bytes(LEFT)), ended.len()),
        (Vec::<u64>::new(), 1),
        "WAIT-ENDS-LAPSED: (frames the seat was left at, lines that end the wait): {ended:?}"
    );
}

/// A leave first picked in an epoch's last frames could land after the
/// boundary, before the next epoch's renewal: it waits for that renewal.
#[test]
fn a_leave_picked_in_an_epochs_last_frames_waits_for_the_next_renewal() {
    let _epoch = super::super::buckets_tests::epoch_length_guard();
    let bound = |core, byte| allocated_worker(core, filter_bytes(byte));
    let mut left = Vec::new();
    for picked in [1431, 1432] {
        let mut rig = Rig::of(
            vec![shard(LEFT, 10, 1), shard(KEPT, 10, 50)],
            vec![bound(1, LEFT), bound(2, KEPT)],
            &[(LEFT, 2), (KEPT, 2)],
        );
        rig.run(1425..picked);
        rig.planners[0].workers.set_allocation_capacity(1);
        rig.run((picked..1445).chain((1445..2100).step_by(5)));
        left.push(rig.left(&filter_bytes(LEFT)));
    }
    let next = 2 * EPOCH + LANDS;
    assert!(
        left[0] == [1431] && left[1].len() == 1 && (next..next + 10).contains(&left[1][0]),
        "LAST-FRAMES: picked at 1431 and at 1432, left at {left:?}"
    );
}

/// The wait changes when a seat leaves, never which: over every small node,
/// the seats left in the epoch are those left when all had renewed.
#[test]
fn a_wait_changes_no_choice_of_seat() {
    let _epoch = super::super::buckets_tests::epoch_length_guard();
    let seats = [LEFT, KEPT, THIRD];
    let mut cases = 0;
    let mut differ = Vec::new();
    for others in [3u8, 9] {
        for count in 1..=seats.len() {
            for capacity in 1..=count {
                for slots in 0..1u8 << count {
                    for open in [false, true] {
                        let run = |unrenewed: u8| {
                            let mut shards: Vec<Shard> = seats[..count]
                                .iter()
                                .zip([1, 5, 9])
                                .map(|(byte, size)| shard(*byte, others, size))
                                .collect();
                            if open {
                                shards.push(shard(OPEN, 8, 100));
                            }
                            let workers = (1..).zip(&seats[..count]);
                            let held: Vec<(u8, u64)> = seats[..count]
                                .iter()
                                .enumerate()
                                .map(|(i, byte)| (*byte, 2 - u64::from(unrenewed >> i & 1)))
                                .collect();
                            let mut rig = Rig::of(
                                shards,
                                workers
                                    .map(|(core, byte)| allocated_worker(core, filter_bytes(*byte)))
                                    .collect(),
                                &held,
                            )
                            .capacity(capacity);
                            for (i, byte) in seats[..count].iter().enumerate() {
                                for epoch in 1..=2 {
                                    if slots >> i & 1 == 1 {
                                        rig.registry.set_storage_seat_slot(
                                            &[0xCD; 32],
                                            &filter_bytes(*byte),
                                            seat_slot(epoch, true),
                                        );
                                    }
                                }
                            }
                            rig.lands = Some(80);
                            rig.run((720..1430).step_by(40));
                            let mut left: Vec<Vec<u8>> =
                                rig.sent.into_iter().map(|s| s.filter).collect();
                            left.sort();
                            left
                        };
                        let renewed = run(0);
                        for unrenewed in 1..1u8 << count {
                            cases += 1;
                            let left = run(unrenewed);
                            if left != renewed {
                                differ.push(format!(
                                    "{count} seats, {others} others, capacity {capacity}, slots \
                                     {slots:b}, open {open}, unrenewed {unrenewed:b}: left \
                                     {left:?}, {renewed:?} when all had renewed"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    println!("{cases} cases, {} differ", differ.len());
    assert!(
        differ.is_empty(),
        "SAME-CHOICE: {} of {cases} cases differ: {:#?}",
        differ.len(),
        &differ[..differ.len().min(12)]
    );
}

/// A node whose seat on LEFT, registered through epoch 1, is worth leaving
/// for a better shard: its score leave is held at frame 800 and a coverage
/// halt then keeps the planner from looking at leaves until frame `resumed`.
/// The node runs on to the end of epoch 3.
fn halted_until(resumed: u64) -> Rig {
    let mut rig = Rig::of(
        vec![shard(LEFT, 63, 1), shard(OPEN, 8, 100)],
        vec![allocated_worker(1, filter_bytes(LEFT))],
        &[(LEFT, 1)],
    );
    let elsewhere = filter_bytes(0xB5);
    let halt = rig.planners[0].lifecycle.halt_state().clone();
    rig.run([800]);
    let held = rig.lines(&["a leave waits for its seat's renewal", "cause=\"score\""]);
    assert_eq!(held.len(), 1, "the input: the score leave is held at 800");
    halt.mark_halted(elsewhere.clone());
    rig.run((804..resumed).step_by(4));
    assert!(rig.sent.is_empty(), "the input: the halt sends no leave");
    halt.mark_resumed(&elsewhere);
    rig.run((resumed..4 * EPOCH).step_by(4));
    rig
}

/// The seat renews on time through a coverage halt that spans two epoch
/// boundaries, so its renewal for the next epoch is due when the planner
/// looks again: the leave waits for that renewal.
#[test]
fn a_leave_held_over_a_halt_waits_for_the_renewal_due_after_it() {
    let _epoch = super::super::buckets_tests::epoch_length_guard();
    let rig = halted_until(2164);
    let lands = 3 * EPOCH + LANDS;
    assert!(
        matches!(&rig.sent[..], [s] if s.renewed && (lands..lands + 8).contains(&s.frame)),
        "HALT-DUE: the leave goes once, after the renewal of epoch 3 lands at {lands}: {:?}",
        rig.sent
    );
}

/// The halt ends in an epoch's last frames with the seat renewed. The epochs
/// it spanned are no wait the planner saw: the leave waits for the next
/// epoch's renewal, as one first picked there does.
#[test]
fn a_halt_that_ends_in_an_epochs_last_frames_uses_up_no_wait() {
    let _epoch = super::super::buckets_tests::epoch_length_guard();
    let rig = halted_until(2152);
    let lands = 3 * EPOCH + LANDS;
    assert!(
        matches!(&rig.sent[..], [s] if s.renewed && (lands..lands + 8).contains(&s.frame)),
        "HALT-LATE: the leave goes once, after the renewal of epoch 3 lands at {lands}: {:?}",
        rig.sent
    );
}

/// A seat with no storage slot is spared while its renewal's storage encodes
/// and picked at the grace frame, before the renewal lands. Runs `rig`, whose
/// LEFT seat is that one and whose `credited` seats hold slots, over epoch 1;
/// the leaves sent must be LEFT's alone, once its renewal has landed.
fn the_spared_seat_leaves_once_renewed(name: &str, cause: &str, mut rig: Rig, credited: &[u8]) {
    quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(0));
    let grace_frame = quil_types::consensus::storage_snapshot_frame(2)
        + crate::app_shard_metadata::storage_snapshot_grace();
    let left = filter_bytes(LEFT);
    let address = rig.planners[0].address;
    for byte in credited {
        let filter = filter_bytes(*byte);
        rig.registry
            .set_storage_seat_slot(&address, &filter, seat_slot(1, true));
    }
    let lifecycle = rig.planners[0].lifecycle.clone();
    note_storage(&lifecycle, 790, &left, RenewalStorage::Encoding);
    rig.run((800..2 * EPOCH).step_by(4));
    quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    let cause = format!("cause=\"{cause}\"");
    let picked = format!("first_held_frame={grace_frame} ");
    let held = rig.lines(&["a leave waits for its seat's renewal", &cause, &picked]);
    assert_eq!(
        held.len(),
        1,
        "the input, {name}: spared until the grace frame {grace_frame}, then picked and held; \
         sent {:?}",
        rig.sent
    );
    let lands = EPOCH + LANDS;
    let sent = |s: &Sent| s.filter == left && s.renewed && (lands..lands + 8).contains(&s.frame);
    assert!(
        matches!(&rig.sent[..], [s] if sent(s)),
        "{name}: the spared seat alone leaves, once its renewal lands at {lands}: {:?}",
        rig.sent
    );
}

#[test]
fn the_capacity_shed_leaves_a_spared_seat_once_its_renewal_lands() {
    let _epoch = super::super::buckets_tests::epoch_length_guard();
    let bound = |core, byte| allocated_worker(core, filter_bytes(byte));
    let rig = Rig::of(
        vec![shard(LEFT, 10, 1), shard(KEPT, 10, 5), shard(THIRD, 10, 9)],
        vec![bound(1, KEPT), bound(2, THIRD), bound(3, LEFT)],
        &[(LEFT, 1), (KEPT, 2), (THIRD, 2)],
    );
    rig.planners[0].workers.set_configured_count(2);
    the_spared_seat_leaves_once_renewed("SHED-SENT", "surplus", rig, &[KEPT, THIRD]);
}

#[test]
fn a_score_replacement_leaves_a_spared_seat_once_its_renewal_lands() {
    let _epoch = super::super::buckets_tests::epoch_length_guard();
    let bound = |core, byte| allocated_worker(core, filter_bytes(byte));
    let (left, kept) = (filter_bytes(LEFT), filter_bytes(KEPT));
    let mut rig = Rig::new(vec![
        shard(KEPT, 9, 1),
        shard(LEFT, 9, 2),
        shard(OPEN, 10, 100),
    ]);
    rig.planner(
        releasable(&[left.clone(), kept.clone()], 9),
        vec![bound(1, KEPT), bound(2, LEFT)],
        &[(left, 1), (kept, 2)],
    );
    the_spared_seat_leaves_once_renewed("REPLACE-SENT", "score", rig, &[KEPT]);
}
