use super::*;
use crate::global_service::PROVER_TREE;

fn keys(ids: std::ops::Range<u64>, version: u64) -> Vec<VertexBlobKey> {
    ids.map(|id| VertexBlobKey {
        id: id.to_be_bytes().to_vec(),
        version,
    })
    .collect()
}

fn answers(count: usize, len: usize) -> Vec<ForestReadResult> {
    vec![
        ForestReadResult {
            found: true,
            data: vec![7; len],
        };
        count
    ]
}

fn shard_key(app: [u8; 32]) -> Vec<u8> {
    [1, 2, 3].into_iter().chain(app).collect()
}

/// `peer` reads the blobs `ids` of the prover tree, 100 bytes each.
fn read_blobs(readers: &ForestReaders, peer: &[u8], ids: std::ops::Range<u64>, version: u64) {
    let keys = keys(ids, version);
    let asked = readers.asked_blobs(&shard_key(PROVER_TREE), 0, &keys);
    readers.served_blobs(Some(peer), &asked, &answers(keys.len(), 100));
}

/// Two readers, the busier asking for its keys twice: the report gives its
/// share and its repeats. One that asks for new keys only has none.
#[test]
fn the_busiest_readers_share_and_repeats_are_counted() {
    let readers = ForestReaders::default();
    for _ in 0..2 {
        read_blobs(&readers, b"repeats", 0..300, 5);
    }
    read_blobs(&readers, b"moves on", 0..200, 5);
    let busiest = readers.take().unwrap();
    assert_eq!(
        (busiest.readers, busiest.percent_of_bytes),
        (2, 75),
        "the busiest reader's share of the bytes"
    );
    assert_eq!(
        (busiest.blob_keys, busiest.blob_bytes),
        (600, 60_000),
        "its blob keys and bytes"
    );
    assert_eq!(
        busiest.repeated_blob_keys,
        Some(300),
        "the keys it asked for again"
    );
    assert_eq!(busiest.same_as_before, None);

    // The next interval: the other one reads on, at a new version, and is
    // now the busiest.
    read_blobs(&readers, b"moves on", 200..900, 5);
    read_blobs(&readers, b"moves on", 0..100, 6);
    let busiest = readers.take().unwrap();
    assert_eq!(
        (busiest.blob_keys, busiest.repeated_blob_keys),
        (800, Some(0)),
        "an incremental reader repeats no key"
    );
    assert_eq!(busiest.same_as_before, Some(false));
    assert_eq!(busiest.versions, 2);

    // A key of the interval before counts as asked again.
    read_blobs(&readers, b"moves on", 850..910, 5);
    let busiest = readers.take().unwrap();
    assert_eq!(busiest.repeated_blob_keys, Some(50), "across intervals");
    assert_eq!(busiest.same_as_before, Some(true));
    assert_eq!(readers.take(), None, "an interval without reads");
}

/// Only the keys answered count: asking on for the rest repeats nothing.
#[test]
fn keys_left_unanswered_are_not_asked_again() {
    let readers = ForestReaders::default();
    let all = keys(0..100, 5);
    let app = shard_key([4; 32]);
    let asked = readers.asked_blobs(&app, 0, &all);
    readers.served_blobs(Some(b"peer"), &asked, &answers(40, 10));
    let asked = readers.asked_blobs(&app, 0, &all[40..]);
    readers.served_blobs(Some(b"peer"), &asked, &answers(60, 10));
    let busiest = readers.take().unwrap();
    assert_eq!(
        (busiest.blob_keys, busiest.repeated_blob_keys),
        (100, Some(0)),
        "a key left unanswered was not asked for"
    );
}

/// However many readers, trees, versions and keys come, what is kept stays
/// within its bounds.
#[test]
fn what_is_kept_stays_within_its_bounds() {
    let readers = ForestReaders::default();
    for peer in 0..3 * MAX_READERS as u64 {
        read_blobs(&readers, &peer.to_be_bytes(), 0..2, 5);
    }
    {
        let state = readers.state.lock();
        assert!(
            state.readers.len() <= MAX_READERS,
            "reader map past its bound: {}",
            state.readers.len()
        );
        assert!(
            state.asked.len() <= SKETCHES,
            "sketches past their bound: {}",
            state.asked.len()
        );
    }
    let first = 0u64.to_be_bytes();
    for tree in 0..2 * MAX_DISTINCT as u64 {
        let app: Vec<u8> = tree.to_be_bytes().repeat(4);
        let tree_read = readers.tree(&app);
        readers.served_leaves(Some(&first), tree_read, tree, true, 1, 1_000);
    }
    let busiest = readers.take().unwrap();
    assert_eq!(
        (busiest.readers, busiest.more_readers),
        (MAX_READERS as u64, true)
    );
    // Of the bytes of all, those not told apart included.
    let all = 3 * MAX_READERS as u64 * 200 + 2 * MAX_DISTINCT as u64 * 1_000;
    let its = 200 + 2 * MAX_DISTINCT as u64 * 1_000;
    assert_eq!(busiest.percent_of_bytes, its * 100 / all);
    assert!(busiest.shards <= MAX_DISTINCT as u64 + 1);
    assert_eq!(busiest.versions, MAX_DISTINCT as u64);
    assert_eq!(readers.state.lock().readers.capacity(), 0);

    let mut sketch = Sketch::new();
    let hasher = RandomState::new();
    let hash = |key: usize| hasher.hash_one(key);
    for key in 0..SKETCH_KEYS + 1_000 {
        sketch.add(hash(key));
    }
    assert_eq!(sketch.keys, SKETCH_KEYS);
    assert_eq!(sketch.words.len() * 64, SKETCH_BITS);
    assert!((0..1_000).all(|key| sketch.holds(hash(key))));
    // 2.1% of new keys at its fullest.
    let taken_for_held = (2 * SKETCH_KEYS..2 * SKETCH_KEYS + 100_000)
        .filter(|key| sketch.holds(hash(*key)))
        .count();
    assert!(
        taken_for_held < 3_000,
        "{taken_for_held} of 100000 new keys"
    );
}

/// Shards are counted once, whether read by listing, nodes or blobs.
#[test]
fn shards_and_global_bytes_are_told_apart() {
    let readers = ForestReaders::default();
    let peer: Option<&[u8]> = Some(b"peer");
    let global = readers.tree(&PROVER_TREE);
    readers.served_leaves(peer, global, 9, true, 3, 300);
    readers.served_leaves(peer, global, 9, false, 3, 300);
    let sub_shard: Vec<u8> = [[6; 32].as_slice(), &[1]].concat();
    readers.served_nodes(peer, readers.tree(&sub_shard), &answers(4, 50));
    // The blobs of both trees, and of an application read by blobs alone.
    for (app, len) in [(PROVER_TREE, 60), ([6; 32], 20), ([8; 32], 20)] {
        let asked = readers.asked_blobs(&shard_key(app), 0, &keys(0..2, 9));
        readers.served_blobs(peer, &asked, &answers(2, len));
    }
    let busiest = readers.take().unwrap();
    assert_eq!(busiest.shards, 3);
    assert_eq!(busiest.global_percent, 72, "720 of 1000 bytes");
    assert_eq!(
        (busiest.leaves, busiest.listings_from_start),
        (6, 1),
        "leaves, and listings from the first leaf"
    );
    assert_eq!((busiest.node_keys, busiest.blob_keys), (4, 6));
}
