//! Labels computed with the AVX2 kernel against the generic ones.

use super::tests::push;
use super::*;
use crate::storage_kernel::tests::{unchecked, wrong};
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
    let Some(kernel) = wrong() else {
        return;
    };
    let labels = batch(kernel, 0..3, MEMORY);
    assert!(matches!(kernel.live(), Kernel::Generic), "BLOCK-CHECK");
    for (lane, labels) in labels.iter().enumerate() {
        assert!(*labels == generic(lane), "lane {lane} labelled again");
    }
    // A batch formed before the kernel went off still completes.
    let labels = batch(kernel, 0..2, MEMORY);
    assert!(labels[1] == generic(1));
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
