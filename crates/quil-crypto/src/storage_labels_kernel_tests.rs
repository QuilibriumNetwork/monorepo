//! Labels computed with the AVX2 kernel against the generic ones.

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
                memory_budget,
                layers: LAYERS,
                n: nodes(lane),
                key: key(lane),
                sender,
                cancelled: Default::default(),
                released: Default::default(),
            };
            (request, (nodes(lane), receiver))
        })
        .unzip();
    std::thread::scope(|scope| {
        let members: Vec<_> = receivers
            .into_iter()
            .map(|(n, receiver)| {
                scope.spawn(move || {
                    let mut layers = Vec::new();
                    let (last, columns) = receive(
                        n,
                        LAYERS,
                        receiver,
                        &mut |layer, nodes| {
                            layers.truncate(layer);
                            layers.push(nodes.to_vec());
                        },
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
                    kernel,
                    nodes(0),
                    key(0),
                    LAYERS,
                    kept,
                    &mut |layer, buffer| {
                        buffer.copy_from_slice(&expected.0[layer]);
                        true
                    },
                    &mut |_, nodes| layers.push(nodes.to_vec()),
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
    assert!(matches!(kernel.live(), Kernel::Generic));
    for (lane, labels) in labels.iter().enumerate() {
        assert!(*labels == generic(lane), "lane {lane} labelled again");
    }
    // A batch formed before the kernel went off still completes.
    let labels = batch(kernel, 0..2, MEMORY);
    assert!(labels[1] == generic(1));
}

#[test]
fn layers_delivered_again_replace_the_first_ones() {
    let layer = |value| Arc::new(vec![[hash::felt(value); 8]; 2]);
    let (sender, receiver) = mpsc::sync_channel(8);
    // Two layers, then the whole batch again.
    for (index, value) in [(0, 1), (1, 2), (0, 3), (1, 4), (2, 5), (3, 6)] {
        sender.send((index, layer(value))).unwrap();
    }
    let mut seen = Vec::new();
    let (last, columns) =
        receive(2, 3, receiver, &mut |index, _| seen.push(index), &|| false).unwrap();
    assert_eq!(seen, [0, 1, 0, 1, 2]);
    assert!(last == *layer(5) && columns == *layer(6));
}
