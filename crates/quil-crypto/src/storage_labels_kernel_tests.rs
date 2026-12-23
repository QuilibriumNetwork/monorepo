//! Labels computed with the AVX2 kernel against the generic ones.

use super::tests::push;
use super::*;
use crate::storage_kernel::tests::{unchecked, wrong};
use crate::storage_kernel::Sampled;
use crate::storage_proof::{MerkleCap, Tree, CAP_HEIGHT};

const LAYERS: usize = 3;
const DISK: u64 = 0;
const MEMORY: u64 = 1 << 24;

/// Every layer and the column digests.
type Labels = (Vec<Vec<Digest>>, Vec<Digest>);

fn key(lane: usize) -> Digest {
    hash::key_digest(&[lane as u8 + 1; 32])
}

/// Unequal, within an eighth of each other, the longest in no edge lane;
/// each one block and an odd tail.
fn nodes(lane: usize) -> usize {
    1025 + lane * 5 % 8 * 9
}

/// Labels for `lanes` members computed as one batch.
fn batch(kernel: Kernel, lanes: std::ops::Range<usize>, memory_budget: u64) -> Vec<Labels> {
    static QUEUE: Mutex<Vec<Request>> = Mutex::new(Vec::new());
    let (requests, receivers): (Vec<_>, Vec<_>) = lanes
        .map(|lane| {
            let (sender, receiver) = mpsc::sync_channel(0);
            let request = Request {
                kernel,
                batch: Some(BatchId::default()),
                memory_budget,
                layers: LAYERS,
                n: nodes(lane),
                key: key(lane),
                sender,
                attempt: Default::default(),
                cancelled: Default::default(),
                released: Default::default(),
            };
            let attempt = request.attempt.clone();
            (request, (nodes(lane), receiver, attempt))
        })
        .unzip();
    std::thread::scope(|scope| {
        let members: Vec<_> = receivers
            .into_iter()
            .map(|(n, receiver, attempt)| {
                scope.spawn(move || {
                    let mut layers = Vec::new();
                    let (last, columns) = receive(
                        n,
                        LAYERS,
                        receiver,
                        &attempt,
                        &mut |step| push(step, &mut layers),
                        &|| false,
                    )
                    .expect("labels");
                    assert!(layers.last() == Some(&last));
                    (layers, columns)
                })
            })
            .collect();
        run(&QUEUE, requests);
        members.into_iter().map(|m| m.join().unwrap()).collect()
    })
}

fn generic(lane: usize) -> Labels {
    batch(Kernel::Generic, lane..lane + 1, MEMORY).remove(0)
}

#[test]
fn kernel_labels_equal_generic_at_every_batch_size() {
    let Some(kernel) = unchecked() else {
        return;
    };
    let expected: Vec<_> = (0..8).map(generic).collect();
    for (lanes, budget) in (2..=8)
        .map(|lanes| (lanes, MEMORY))
        .chain([(3, DISK), (8, DISK)])
    {
        let labels = batch(kernel, 0..lanes, budget);
        assert!(
            matches!(kernel.live(), Kernel::Avx2(_)),
            "a wrong label in a batch of {lanes}"
        );
        for (lane, ((layers, columns), expected)) in labels.iter().zip(&expected).enumerate() {
            assert_eq!(layers.len(), LAYERS);
            for (index, (layer, expected)) in layers.iter().zip(&expected.0).enumerate() {
                assert!(layer == expected, "layer {index} of lane {lane} of {lanes}");
            }
            assert!(*columns == expected.1, "columns of lane {lane} of {lanes}");
            for (tree, nodes, expected) in [
                (Tree::Column, columns, &expected.1),
                (Tree::Replica, &layers[LAYERS - 1], &expected.0[LAYERS - 1]),
            ] {
                assert_eq!(
                    MerkleCap::from_digests_with(kernel, nodes, CAP_HEIGHT).commitment(tree),
                    MerkleCap::from_digests(expected, CAP_HEIGHT).commitment(tree),
                );
            }
        }
    }
}

#[test]
fn labels_resumed_with_the_kernel_equal_generic() {
    let Some(kernel) = unchecked() else {
        return;
    };
    let expected = generic(0);
    for kept in 1..=LAYERS {
        for budget in [MEMORY, DISK] {
            let mut layers = expected.0[..kept].to_vec();
            let (last, columns) = with_memory_budget(budget, || {
                label_resume(
                    &Labeller::alone(kernel),
                    nodes(0),
                    key(0),
                    LAYERS,
                    kept,
                    &mut |layer, buffer| {
                        buffer.copy_from_slice(&expected.0[layer]);
                        true
                    },
                    &mut |step| push(step, &mut layers),
                    &|| false,
                )
            })
            .unwrap();
            assert!(layers == expected.0 && last == expected.0[LAYERS - 1]);
            assert!(columns == expected.1, "columns resumed from {kept}");
        }
    }
}

#[test]
fn a_wrong_label_turns_the_kernel_off_and_the_batch_is_labelled_generically() {
    let (Some(all_wrong), Some(labels_wrong)) = (wrong(), unchecked()) else {
        return;
    };
    // Its folds are right: only the check of the labels finds it.
    labels_wrong.plant_fault(Sampled::Label, 0);
    for kernel in [all_wrong, labels_wrong] {
        let labels = batch(kernel, 0..3, MEMORY);
        assert!(matches!(kernel.live(), Kernel::Generic), "BLOCK-CHECK");
        for (lane, labels) in labels.iter().enumerate() {
            assert!(*labels == generic(lane), "lane {lane} labelled again");
        }
        // A batch formed before the kernel went off still completes.
        let labels = batch(kernel, 0..2, MEMORY);
        assert!(labels[1] == generic(1));
    }
}

/// What `receive` hands over of the messages `(attempt, index)` of a leaf of
/// three layers, a restart as `None`. An attempt starts once the layers of
/// the one before are handed over, the last one `raised_to`.
fn steps(sent: &[(u64, usize)], raised_to: u64) -> Vec<Option<usize>> {
    let attempt = Arc::new(AtomicU64::new(0));
    let (sender, receiver) = mpsc::sync_channel(0);
    let steps = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        let (raised, steps) = (attempt.clone(), &steps);
        let raise = move |of: u64, after: usize| {
            while raised.load(Ordering::Acquire) < of && steps.lock().unwrap().len() < after {
                std::thread::sleep(Duration::from_millis(1));
            }
            raised.fetch_max(of, Ordering::AcqRel);
        };
        scope.spawn(move || {
            for (at, &(of, index)) in sent.iter().enumerate() {
                raise(of, at);
                let message = Message {
                    attempt: of,
                    index,
                    nodes: Arc::new(vec![hash::ZERO; 2]),
                };
                if sender.send(message).is_err() {
                    return;
                }
            }
            raise(raised_to, sent.len());
        });
        let labels = receive(
            2,
            3,
            receiver,
            &attempt,
            &mut |step| {
                steps.lock().unwrap().push(match step {
                    Step::Layer(index, _) => Some(index),
                    Step::Restart => None,
                })
            },
            &|| false,
        );
        assert_eq!(labels.is_some(), sent.last() == Some(&(raised_to, 3)));
    });
    steps.into_inner().unwrap()
}

#[test]
fn a_restart_is_told_once_and_before_the_layers_that_come_again() {
    let again = [(0, 0), (0, 1), (1, 0), (1, 1), (1, 2), (1, 3)];
    assert_eq!(
        steps(&again, 1),
        [Some(0), Some(1), None, Some(0), Some(1), Some(2)],
        "RESTART-TOLD"
    );
    // Wrong before its first layer: nothing to forget.
    let first = [(1, 0), (1, 1), (1, 2), (1, 3)];
    assert_eq!(steps(&first, 1), [Some(0), Some(1), Some(2)]);
    // No layer comes again: what was handed over is wrong all the same.
    assert_eq!(steps(&[(0, 0), (0, 1)], 1), [Some(0), Some(1), None]);
}

/// A labelling told to stop while its labels are found wrong says so first:
/// its caller keeps whole layers past a stop.
#[test]
fn a_restart_is_told_before_a_stop() {
    let attempt = AtomicU64::new(0);
    let (sender, receiver) = mpsc::sync_channel(1);
    let nodes = Arc::new(vec![hash::ZERO; 2]);
    let message = Message {
        attempt: 0,
        index: 0,
        nodes,
    };
    sender.send(message).unwrap();
    let (layers, restarts) = (Cell::new(0), Cell::new(0));
    let labels = receive(
        2,
        3,
        receiver,
        &attempt,
        &mut |step| match step {
            Step::Layer(..) => layers.set(layers.get() + 1),
            Step::Restart => restarts.set(restarts.get() + 1),
        },
        &|| {
            let stop = layers.get() == 1;
            if stop {
                attempt.store(1, Ordering::Release);
            }
            stop
        },
    );
    assert!(labels.is_none());
    assert_eq!((layers.get(), restarts.get()), (1, 1), "RESTART-FIRST");
}

/// Labels of `lanes` members that ask for them together.
fn together(labeller: &Labeller, lanes: usize) -> Vec<Labels> {
    let barrier = std::sync::Barrier::new(lanes);
    std::thread::scope(|scope| {
        let members: Vec<_> = (0..lanes)
            .map(|lane| {
                let barrier = &barrier;
                scope.spawn(move || {
                    let mut layers = Vec::new();
                    barrier.wait();
                    let (_, columns) = label(
                        labeller,
                        nodes(lane),
                        key(lane),
                        LAYERS,
                        &mut |step| push(step, &mut layers),
                        &|| false,
                    )
                    .unwrap();
                    (layers, columns)
                })
            })
            .collect();
        members.into_iter().map(|m| m.join().unwrap()).collect()
    })
}

/// Labels due now are computed one by one, whatever else is ready.
#[test]
fn storage_kernel_schedule_never_batches_a_label_due_now() {
    let Some(kernel) = unchecked() else {
        return;
    };
    let before = metrics();
    let labels = together(&Labeller::alone(kernel), 8);
    let after = metrics();
    assert_eq!(
        (
            after.packed_batches - before.packed_batches,
            after.scalar_batches - before.scalar_batches
        ),
        (0, 8),
        "DUE-ALONE"
    );
    for (lane, labels) in labels.iter().enumerate() {
        assert!(*labels == generic(lane), "lane {lane}");
    }
}

/// Replays batches of every width with a lane that pauses at a layer and one
/// cancelled there: the others' labels are whole and generic, the cancelled
/// lane leaves the batch alone, and a due label started while the batch is
/// paused ends before it goes on.
#[test]
fn storage_kernel_schedule_replays_every_width() {
    let Some(kernel) = unchecked() else {
        return;
    };
    // Small, for many runs: what a batch computes has its own tests.
    let nodes = |lane: usize| 129 + lane;
    let alone = |kernel, lane| {
        let mut layers = Vec::new();
        let (_, columns) = label(
            &Labeller::alone(kernel),
            nodes(lane),
            key(lane),
            LAYERS,
            &mut |step| push(step, &mut layers),
            &|| false,
        )
        .expect("labels");
        (layers, columns)
    };
    let expected: Vec<Labels> = (0..8).map(|lane| alone(Kernel::Generic, lane)).collect();
    for width in 1..=8usize {
        let batches: Vec<BatchId> = (0..width).map(|_| BatchId::default()).collect();
        let cancelled = (width > 1).then_some(width - 1);
        let due_ended = AtomicBool::new(false);
        static QUEUE: Mutex<Vec<Request>> = Mutex::new(Vec::new());
        let (requests, members): (Vec<_>, Vec<_>) = (batches.iter().enumerate())
            .map(|(lane, batch)| {
                let (sender, receiver) = mpsc::sync_channel(0);
                let request = Request {
                    kernel,
                    batch: Some(batch.clone()),
                    memory_budget: MEMORY,
                    layers: LAYERS,
                    n: nodes(lane),
                    key: key(lane),
                    sender,
                    attempt: Default::default(),
                    cancelled: Default::default(),
                    released: Default::default(),
                };
                let of = (request.attempt.clone(), request.cancelled.clone());
                (request, (lane, receiver, of))
            })
            .unzip();
        std::thread::scope(|scope| {
            for (lane, receiver, (attempt, cancel)) in members {
                let (batches, due_ended, expected) = (&batches, &due_ended, &expected);
                scope.spawn(move || {
                    let mut layers = Vec::new();
                    let seen = Cell::new(0);
                    let labels = receive(
                        nodes(lane),
                        LAYERS,
                        receiver,
                        &attempt,
                        &mut |step| {
                            assert_eq!(batches[lane].get().is_some(), width > 1, "JOINED");
                            push(step, &mut layers);
                            seen.set(layers.len());
                        },
                        &|| {
                            // Paused whole at the first layer, as admission
                            // pauses a batch, until the due label ended.
                            while seen.get() == 1 && !due_ended.load(Ordering::Acquire) {
                                std::thread::sleep(Duration::from_millis(1));
                            }
                            seen.get() == 1 && Some(lane) == cancelled
                        },
                    );
                    if Some(lane) == cancelled {
                        cancel.store(true, Ordering::Relaxed);
                        assert!(labels.is_none() && layers == expected[lane].0[..1]);
                        return;
                    }
                    let (last, columns) = labels.expect("a lane is cancelled alone");
                    assert!(
                        last == expected[lane].0[LAYERS - 1],
                        "lane {lane} of {width}"
                    );
                    assert!(layers == expected[lane].0 && columns == expected[lane].1);
                });
            }
            scope.spawn(|| run(&QUEUE, requests));
            assert!(alone(kernel, 0) == expected[0], "the due label");
            due_ended.store(true, Ordering::Release);
        });
        assert!(batches.iter().all(|batch| batch.get().is_none()), "LEFT");
    }
}

/// Folds that go wrong in a batch or in a leaf alone, from the first digest
/// or in the middle layer: the kernel goes off and every lane's layers and
/// columns are the generic ones.
#[test]
fn a_wrong_fold_turns_the_kernel_off_and_the_leaf_is_folded_again() {
    for lanes in [1, 3] {
        for budget in [MEMORY, DISK] {
            for after in [0, 1500 * lanes] {
                let Some(kernel) = unchecked() else {
                    return;
                };
                kernel.plant_fault(Sampled::Fold, after);
                let labels = batch(kernel, 0..lanes, budget);
                assert!(kernel.is_off(), "FOLD-CHECK: {lanes} lanes, after {after}");
                for (lane, labels) in labels.iter().enumerate() {
                    assert!(
                        *labels == generic(lane),
                        "FOLD-AGAIN: lane {lane} of {lanes}, after {after}"
                    );
                }
            }
        }
    }
}

/// A leaf resumed from its first `kept` layers, `on_read` run before each is
/// read back: its labels, and the layers handed over.
fn resumed(
    kernel: Kernel,
    kept: usize,
    budget: u64,
    expected: &Labels,
    on_read: &dyn Fn(usize),
) -> Labels {
    let mut layers = expected.0[..kept].to_vec();
    let (last, columns) = with_memory_budget(budget, || {
        label_resume(
            &Labeller::alone(kernel),
            nodes(0),
            key(0),
            LAYERS,
            kept,
            &mut |layer, buffer| {
                on_read(layer);
                buffer.copy_from_slice(&expected.0[layer]);
                true
            },
            // Fails at a layer handed over twice.
            &mut |step| push(step, &mut layers),
            &|| false,
        )
    })
    .expect("labels");
    assert!(layers.last() == Some(&last));
    (layers, columns)
}

#[test]
fn a_wrong_fold_of_a_resumed_leaf_is_folded_again_from_its_first_layer() {
    let expected = generic(0);
    for kept in 1..=LAYERS {
        for budget in [MEMORY, DISK] {
            for after in [0, 1500] {
                // Samples are the thread's: a new one checks its first fold.
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        let Some(kernel) = unchecked() else {
                            return;
                        };
                        kernel.plant_fault(Sampled::Fold, after);
                        let labels = resumed(kernel, kept, budget, &expected, &|_| {});
                        assert!(kernel.is_off(), "kept {kept}, after {after}");
                        assert!(
                            labels == expected,
                            "RESUME-AGAIN: kept {kept}, after {after}"
                        );
                    });
                });
            }
        }
    }
}

/// Another batch turns the kernel off between two layers of a leaf whose
/// first folds were wrong and missed by the sample: no digest folded with the
/// kernel is gone on from.
#[test]
fn a_kernel_turned_off_by_another_batch_leaves_no_mixed_columns() {
    let expected = generic(0);
    for kept in [2, 3] {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let Some(kernel @ Kernel::Avx2(token)) = unchecked() else {
                    return;
                };
                kernel.plant_fault(Sampled::Fold, 500);
                let first = Cell::new(true);
                let labels = resumed(kernel, kept, MEMORY, &expected, &|layer| {
                    if layer == 1 && first.replace(false) {
                        assert!(!kernel.is_off(), "the sample found the fault");
                        token.turn_off("another batch");
                    }
                });
                assert!(!first.get(), "layer 1 was not read");
                assert!(labels == expected, "RESUME-MIXED: kept {kept}");
            });
        });
    }
    for lanes in [1, 2] {
        let Some(kernel @ Kernel::Avx2(token)) = unchecked() else {
            return;
        };
        // Wrong in the last lane's first layer, past its checked digest.
        kernel.plant_fault(Sampled::Fold, (0..lanes).map(nodes).sum::<usize>() - 525);
        static QUEUE: Mutex<Vec<Request>> = Mutex::new(Vec::new());
        let (requests, members) = requests(kernel, 0..lanes);
        std::thread::scope(|scope| {
            for (lane, (request, receiver)) in members.into_iter().enumerate() {
                scope.spawn(move || {
                    let mut layers = Vec::new();
                    let (_, columns) = receive(
                        nodes(lane),
                        LAYERS,
                        receiver,
                        &request.attempt,
                        &mut |step| {
                            token.turn_off("another batch");
                            push(step, &mut layers);
                        },
                        &|| false,
                    )
                    .expect("labels");
                    assert!(
                        (layers, columns) == generic(lane),
                        "MIXED: lane {lane} of {lanes}"
                    );
                });
            }
            run(&QUEUE, requests);
        });
    }
}

/// What a member keeps of its request.
struct Held {
    attempt: Arc<AtomicU64>,
    cancelled: Arc<AtomicBool>,
    released: Arc<AtomicBool>,
}

/// A request for each of `lanes`, with what its member holds.
fn requests(
    kernel: Kernel,
    lanes: std::ops::Range<usize>,
) -> (Vec<Request>, Vec<(Held, Receiver<Message>)>) {
    lanes
        .map(|lane| {
            let (sender, receiver) = mpsc::sync_channel(0);
            let request = Request {
                kernel,
                batch: Some(BatchId::default()),
                memory_budget: MEMORY,
                layers: LAYERS,
                n: nodes(lane),
                key: key(lane),
                sender,
                attempt: Default::default(),
                cancelled: Default::default(),
                released: Default::default(),
            };
            let held = Held {
                attempt: request.attempt.clone(),
                cancelled: request.cancelled.clone(),
                released: request.released.clone(),
            };
            (request, (held, receiver))
        })
        .unzip()
}

/// Lane 0's caller is still at its last layer, so the batch waits to hand it
/// its columns. Lane 1, cancelled meanwhile, gives its memory back at once: a
/// due leaf waiting for that memory is labelled before lane 0 goes on.
#[test]
fn a_cancelled_lane_gives_its_memory_back_while_another_ones_last_send_waits() {
    static QUEUE: Mutex<Vec<Request>> = Mutex::new(Vec::new());
    // A build of one lane batches only with the kernel.
    let kernel = match Kernel::Generic.lanes() {
        1 => unchecked(),
        _ => Some(Kernel::Generic),
    };
    let Some(kernel) = kernel else {
        return;
    };
    let (requests, members) = requests(kernel, 0..2);
    let [first, second] = members.try_into().ok().expect("two lanes");
    let due_ended = AtomicBool::new(false);
    let ended_in_time = std::thread::scope(|scope| {
        let due_ended = &due_ended;
        let waits = scope.spawn(move || {
            let (held, receiver) = first;
            let mut in_time = true;
            let labels = receive(
                nodes(0),
                LAYERS,
                receiver,
                &held.attempt,
                &mut |step| {
                    if matches!(step, Step::Layer(index, _) if index + 1 == LAYERS) {
                        let started = std::time::Instant::now();
                        while in_time && !due_ended.load(Ordering::Acquire) {
                            std::thread::sleep(Duration::from_millis(1));
                            // Only a batch that never lets lane 1 go gets here.
                            in_time = started.elapsed() < Duration::from_secs(60);
                        }
                    }
                },
                &|| false,
            );
            assert!(labels.is_some());
            in_time
        });
        scope.spawn(move || {
            let (held, receiver) = second;
            let seen = Cell::new(0);
            let labels = receive(
                nodes(1),
                LAYERS,
                receiver,
                &held.attempt,
                &mut |_| seen.set(seen.get() + 1),
                &|| seen.get() == LAYERS,
            );
            assert!(labels.is_none());
            // The batch goes on to lane 0's last send before this.
            std::thread::sleep(Duration::from_millis(50));
            held.cancelled.store(true, Ordering::Relaxed);
            while !held.released.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(generic(2).0.len() == LAYERS, "the due leaf");
            due_ended.store(true, Ordering::Release);
        });
        run(&QUEUE, requests);
        waits.join().unwrap()
    });
    assert!(
        ended_in_time,
        "LAST-SEND: a cancelled lane's memory waited for another lane's caller"
    );
}

/// Hold a caller in its callback until `released`, at most a minute: true
/// when `released` came first.
fn held_until(released: &AtomicBool) -> bool {
    let started = std::time::Instant::now();
    while !released.load(Ordering::Acquire) {
        if started.elapsed() > Duration::from_secs(60) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    true
}

/// The AVX2 kernel for a batch of two whose lanes, labelled again, go
/// alone: `None` where the CPU or the build has no such batch.
fn kernel_alone_again() -> Option<(Kernel, crate::storage_kernel::Token)> {
    if Kernel::Generic.lanes() != 1 {
        eprintln!("SKIPPED: the generic kernel batches lanes in this build");
        return None;
    }
    match unchecked()? {
        kernel @ Kernel::Avx2(token) => Some((kernel, token)),
        Kernel::Generic => None,
    }
}

/// Lane 1's caller is long with its first layer, so the batch waits to hand
/// it the second. The kernel goes off meanwhile, in another batch: nothing
/// the batch holds is trusted, and lane 0 is labelled again at once, not
/// once lane 1's caller is back.
#[test]
fn a_batch_waiting_on_a_caller_stops_once_the_kernel_goes_off() {
    static QUEUE: Mutex<Vec<Request>> = Mutex::new(Vec::new());
    let Some((kernel, token)) = kernel_alone_again() else {
        return;
    };
    let (requests, members) = requests(kernel, 0..2);
    let [first, second] = members.try_into().ok().expect("two lanes");
    let lane_0_ended = AtomicBool::new(false);
    let in_time = std::thread::scope(|scope| {
        let lane_0_ended = &lane_0_ended;
        scope.spawn(move || {
            let (held, receiver) = first;
            let (mut layers, off) = (Vec::new(), Cell::new(false));
            let labels = receive(
                nodes(0),
                LAYERS,
                receiver,
                &held.attempt,
                &mut |step| {
                    if matches!(step, Step::Layer(1, _)) && !off.replace(true) {
                        token.turn_off("another batch");
                    }
                    push(step, &mut layers);
                },
                &|| false,
            );
            let (_, columns) = labels.expect("labels");
            assert!((layers, columns) == generic(0), "lane 0's labels");
            lane_0_ended.store(true, Ordering::Release);
        });
        let waits = scope.spawn(move || {
            let (held, receiver) = second;
            let (mut layers, mut in_time) = (Vec::new(), None);
            let labels = receive(
                nodes(1),
                LAYERS,
                receiver,
                &held.attempt,
                &mut |step| {
                    if matches!(step, Step::Layer(0, _)) && in_time.is_none() {
                        in_time = Some(held_until(lane_0_ended));
                    }
                    push(step, &mut layers);
                },
                &|| false,
            );
            let (_, columns) = labels.expect("labels");
            assert!((layers, columns) == generic(1), "lane 1's labels");
            in_time == Some(true)
        });
        run(&QUEUE, requests);
        waits.join().unwrap()
    });
    assert!(
        in_time,
        "OFF-WAIT: a batch whose kernel went off waited for a caller to take its labels"
    );
}

/// Lane 1's caller is long with its last layer, so the batch waits to hand
/// it its column digests, lane 0 having its own. The kernel goes off then:
/// lane 1 is labelled again, told to restart, while lane 0, released, is not.
#[test]
fn columns_not_taken_when_the_kernel_goes_off_are_computed_again() {
    static QUEUE: Mutex<Vec<Request>> = Mutex::new(Vec::new());
    let Some((kernel, token)) = kernel_alone_again() else {
        return;
    };
    let (requests, members) = requests(kernel, 0..2);
    let [first, second] = members.try_into().ok().expect("two lanes");
    let lane_0_off = AtomicBool::new(false);
    let (attempts, restarts) = std::thread::scope(|scope| {
        let lane_0_off = &lane_0_off;
        let ended = scope.spawn(move || {
            let (held, receiver) = first;
            let mut layers = Vec::new();
            let labels = receive(
                nodes(0),
                LAYERS,
                receiver,
                &held.attempt,
                &mut |step| push(step, &mut layers),
                &|| false,
            );
            let (_, columns) = labels.expect("labels");
            assert!((layers, columns) == generic(0), "lane 0's labels");
            token.turn_off("another batch");
            // The batch's wait sees it before lane 1's caller is back.
            std::thread::sleep(Duration::from_millis(50));
            lane_0_off.store(true, Ordering::Release);
            held.attempt.load(Ordering::Acquire)
        });
        let waits = scope.spawn(move || {
            let (held, receiver) = second;
            let (mut layers, held_once, restarts) = (Vec::new(), Cell::new(false), Cell::new(0));
            let labels = receive(
                nodes(1),
                LAYERS,
                receiver,
                &held.attempt,
                &mut |step| {
                    match step {
                        Step::Layer(index, _)
                            if index + 1 == LAYERS && !held_once.replace(true) =>
                        {
                            assert!(held_until(lane_0_off), "lane 0 turned the kernel off");
                        }
                        Step::Restart => restarts.set(restarts.get() + 1),
                        Step::Layer(..) => {}
                    }
                    push(step, &mut layers);
                },
                &|| false,
            );
            let (_, columns) = labels.expect("labels");
            assert!((layers, columns) == generic(1), "lane 1's labels");
            restarts.get()
        });
        run(&QUEUE, requests);
        (ended.join().unwrap(), waits.join().unwrap())
    });
    assert!(
        restarts == 1,
        "OFF-COLUMNS: column digests made before the kernel went off were handed over \
         (restarts {restarts})"
    );
    assert!(
        attempts == 0,
        "RELEASED-AGAIN: a lane that had its column digests was labelled again"
    );
}

/// A leaf alone has its last layer taken, its caller long with it, so the
/// worker waits to hand over its column digests. The kernel goes off then:
/// they were folded with it, so the leaf is labelled again, told to restart.
#[cfg(target_os = "linux")]
#[test]
fn a_leaf_alone_whose_kernel_goes_off_before_its_columns_are_taken_is_labelled_again() {
    static QUEUE: Mutex<Vec<Request>> = Mutex::new(Vec::new());
    const WORKER: &str = "leaf-alone";
    let Some(kernel @ Kernel::Avx2(token)) = unchecked() else {
        return;
    };
    let expected = generic(0);
    let (requests, members) = requests(kernel, 0..1);
    let [(held, receiver)] = members.try_into().ok().expect("one lane");
    let (restarts, waited) = std::thread::scope(|scope| {
        let worker = std::thread::Builder::new()
            .name(WORKER.into())
            .spawn_scoped(scope, || run(&QUEUE, requests))
            .expect("worker");
        let (mut layers, restarts, waited) = (Vec::new(), Cell::new(0), Cell::new(None));
        let labels = receive(
            nodes(0),
            LAYERS,
            receiver,
            &held.attempt,
            &mut |step| {
                match step {
                    Step::Layer(index, _) if index + 1 == LAYERS && waited.get().is_none() => {
                        waited.set(Some(waiting(WORKER)));
                        token.turn_off("another batch");
                    }
                    Step::Restart => restarts.set(restarts.get() + 1),
                    Step::Layer(..) => {}
                }
                push(step, &mut layers);
            },
            &|| false,
        );
        let (_, columns) = labels.expect("labels");
        assert!((layers, columns) == expected, "the leaf's labels");
        worker.join().unwrap();
        (restarts.get(), waited.get())
    });
    assert!(waited == Some(true), "the worker never waited to send");
    assert!(
        restarts == 1,
        "OFF-ALONE: column digests folded before the kernel went off were handed over \
         (restarts {restarts})"
    );
}

/// The kernel is off before the leaves start, so all their work is generic:
/// a leaf alone, and a batch where the build has generic ones, is labelled
/// once and no caller told to restart.
#[test]
fn leaves_started_after_the_kernel_went_off_are_labelled_once() {
    static QUEUE: Mutex<Vec<Request>> = Mutex::new(Vec::new());
    for lanes in [1, 2] {
        if lanes > Kernel::Generic.lanes() {
            eprintln!("SKIPPED: the generic kernel batches no lanes in this build");
            return;
        }
        let Some(kernel @ Kernel::Avx2(token)) = unchecked() else {
            return;
        };
        token.turn_off("another batch");
        let (requests, members) = requests(kernel, 0..lanes);
        std::thread::scope(|scope| {
            for (lane, (held, receiver)) in members.into_iter().enumerate() {
                scope.spawn(move || {
                    let (mut layers, mut restarts) = (Vec::new(), 0);
                    let labels = receive(
                        nodes(lane),
                        LAYERS,
                        receiver,
                        &held.attempt,
                        &mut |step| {
                            restarts += usize::from(matches!(step, Step::Restart));
                            push(step, &mut layers);
                        },
                        &|| false,
                    );
                    let (_, columns) = labels.expect("labels");
                    assert!((layers, columns) == generic(lane), "lane {lane} of {lanes}");
                    assert_eq!(
                        (restarts, held.attempt.load(Ordering::Acquire)),
                        (0, 0),
                        "OFF-BEFORE: restarts and attempt of lane {lane} of {lanes}, \
                         labelled generically from the start"
                    );
                });
            }
            run(&QUEUE, requests);
        });
    }
}

/// Whether the thread named `name` is seen asleep twice running, at most a
/// minute on: a worker past its last fold sleeps only to hand over.
#[cfg(target_os = "linux")]
fn waiting(name: &str) -> bool {
    let asleep = || {
        let Ok(tasks) = std::fs::read_dir("/proc/self/task") else {
            return false;
        };
        tasks.flatten().any(|task| {
            let path = task.path();
            let named = std::fs::read_to_string(path.join("comm"))
                .is_ok_and(|comm| comm.trim_end() == name);
            named
                && std::fs::read_to_string(path.join("stat")).is_ok_and(|stat| {
                    stat.rsplit_once(") ")
                        .is_some_and(|(_, rest)| rest.starts_with('S'))
                })
        })
    };
    let started = std::time::Instant::now();
    let mut seen = 0;
    while started.elapsed() < Duration::from_secs(60) {
        seen = if asleep() { seen + 1 } else { 0 };
        if seen == 2 {
            return true;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    false
}
