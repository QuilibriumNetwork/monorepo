//! [`RocksIterator`] over a range several column families hold, and over a
//! store whose table file cannot be read.
use std::sync::{Arc, Mutex};

use super::*;
use quil_types::store::KvDb;

/// The keys of `iter` from its first, or (`backward`) its last, on.
fn walk(iter: &mut dyn store::Iterator, backward: bool) -> Vec<Vec<u8>> {
    let mut keys = Vec::new();
    let mut valid = if backward { iter.last() } else { iter.first() };
    while valid {
        keys.push(iter.key().to_vec());
        valid = if backward { iter.prev() } else { iter.next() };
    }
    keys
}

/// A worker's store keeps the replica chunks' keys in a column family of
/// their own; a range over them and the keys on both sides reads in key
/// order in both directions, and its seeks cross from one family's part
/// into the next.
#[test]
fn a_range_across_the_chunk_family_reads_in_key_order() {
    let dir = tempfile::tempdir().unwrap();
    let rocks = RocksDb::open_counted(dir.path(), crate::write_stats::StoreClass::Workers).unwrap();
    let db: &dyn KvDb = &rocks;
    let (start, end) = crate::replica_store::CHUNK_KEYS;
    let tag = start[start.len() - 1];
    let at = |tag: u8, rest: &[u8]| [&start[..start.len() - 1], &[tag], rest].concat();
    let keys = [
        at(tag - 1, b"x"),
        at(tag - 1, b"y"),
        at(tag, b"a"),
        at(tag, b"b"),
        at(tag + 1, b"c"),
        at(tag + 2, b""),
    ];
    for (i, key) in keys.iter().enumerate().rev() {
        db.set(key, &[i as u8; 64]).unwrap();
    }
    let inner = rocks.inner();
    let family = chunk_family(&inner).expect("a worker's store keeps its chunks apart");
    assert!(inner.get_cf(family, &keys[2]).unwrap().is_some());
    assert!(inner.get(&keys[2]).unwrap().is_none());

    let (lower, upper) = (at(tag - 1, b""), at(tag + 3, b""));
    let mut iter = db.new_iter(&lower, &upper).unwrap();
    assert_eq!(
        walk(iter.as_mut(), false),
        keys.to_vec(),
        "PART-ORDER: forward, the parts' keys come out in key order"
    );
    let mut backward = keys.to_vec();
    backward.reverse();
    assert_eq!(
        walk(iter.as_mut(), true),
        backward,
        "PART-ORDER: backward, the parts' keys come out in reverse key order"
    );
    assert!(iter.seek_ge(start));
    assert_eq!(iter.key(), keys[2], "PART-ORDER: a seek to the chunks");
    assert_eq!(iter.value(), [2; 64]);
    assert!(iter.seek_ge(&at(tag, b"c")));
    assert_eq!(
        iter.key(),
        keys[4],
        "a seek past the chunks lands after them"
    );
    assert!(iter.seek_lt(end));
    assert_eq!(iter.key(), keys[3], "a seek below the chunks' end");
    assert!(iter.seek_lt(start));
    assert_eq!(
        iter.key(),
        keys[1],
        "a seek below the chunks lands before them"
    );
    assert!(iter.prev() && iter.key() == keys[0]);
    assert!(iter.next() && iter.next() && iter.key() == keys[2]);
    assert!(!iter.seek_ge(&upper));
    assert!(iter.prev(), "a step back from past the end is the last key");
    assert_eq!(iter.key(), keys[5]);
    assert!(!iter.seek_lt(&lower));
    assert!(
        iter.next(),
        "a step on from before the start is the first key"
    );
    assert_eq!(iter.key(), keys[0]);
    iter.close().unwrap();
    assert!(
        !iter.first() && !iter.valid(),
        "a closed iterator reads nothing"
    );

    let mut fresh = db.new_iter(&lower, &upper).unwrap();
    assert!(fresh.next(), "a new iterator's first step is its first key");
    assert_eq!(fresh.key(), keys[0]);
    let mut empty = db.new_iter(&upper, &lower).unwrap();
    assert!(!empty.first() && !empty.last() && !empty.next());
}

/// The warn lines this module logs.
#[derive(Clone, Default)]
struct Warnings(Arc<Mutex<Vec<String>>>);

#[derive(Default)]
struct Message(String);

impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl tracing::Subscriber for Warnings {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.is_event()
            && metadata.target() == "quil_store::rocksdb_store"
            && *metadata.level() == tracing::Level::WARN
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut message = Message::default();
        event.record(&mut message);
        self.0.lock().unwrap().push(message.0);
    }
}

/// Bytes no compression shrinks, so the table file is mostly data blocks.
fn noise(seed: usize, len: usize) -> Vec<u8> {
    let mut state = (seed as u64)
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(1);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// Overwrite 4 KiB a third into the largest table file of the closed store
/// at `dir`: a data block there fails its checksum when read.
fn corrupt_largest_table(dir: &Path) {
    let table = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "sst"))
        .max_by_key(|path| std::fs::metadata(path).unwrap().len())
        .expect("the flush wrote a table file");
    let mut bytes = std::fs::read(&table).unwrap();
    let at = bytes.len() / 3;
    bytes[at..at + 4096].fill(0x5a);
    std::fs::write(&table, bytes).unwrap();
}

/// A table file whose data cannot be read ends the range with a warn line,
/// and the iterator reads nothing after: a caller is not handed the entries
/// before the error as the whole range without a word.
#[test]
fn a_read_error_ends_the_range_loudly() {
    const ENTRIES: usize = 512;
    let dir = tempfile::tempdir().unwrap();
    let key = |i: usize| format!("e557/{i:04}").into_bytes();
    {
        let rocks = RocksDb::open(dir.path()).unwrap();
        let db: &dyn KvDb = &rocks;
        for i in 0..ENTRIES {
            db.set(&key(i), &noise(i, 4096)).unwrap();
        }
        rocks.inner().flush().unwrap();
    }
    corrupt_largest_table(dir.path());

    let rocks = RocksDb::open(dir.path()).unwrap();
    let db: &dyn KvDb = &rocks;
    let warnings = Warnings::default();
    let (read, again, closed) = tracing::subscriber::with_default(warnings.clone(), || {
        let mut iter = db.new_iter(b"e557/", b"e5570").unwrap();
        let read = walk(iter.as_mut(), false).len();
        let again = iter.first() || iter.last() || iter.seek_ge(b"e557/");
        (read, again, (iter.close(), iter.close()))
    });
    assert!(
        read < ENTRIES,
        "the corrupted block was read past: {read} of {ENTRIES} entries"
    );
    let warnings = warnings.0.lock().unwrap();
    assert!(
        warnings.iter().any(|w| w.contains("range read failed")),
        "SWALLOW: a read error after {read} of {ENTRIES} entries ended the range silently: {warnings:?}"
    );
    assert!(!again, "a failed iterator does not start over");
    assert!(
        closed.0.is_err() && closed.1.is_err(),
        "CLOSE-OK: closing an iterator whose read failed reports a complete range: {closed:?}"
    );
}

/// An owner's coins on a table file that cannot be read are an error, not
/// the coins before the bad block.
#[test]
fn an_owners_coins_past_a_read_error_are_an_error() {
    use prost::Message;
    use quil_types::proto::node::{account_ref, AccountRef, Coin, ImplicitAccount};
    use quil_types::store::TokenStore;

    const COINS: usize = 512;
    let dir = tempfile::tempdir().unwrap();
    let owner = [0xaa; 32];
    let mut opts = rocksdb::Options::default();
    opts.create_if_missing(true);
    {
        let db = rocksdb::DB::open(&opts, dir.path()).unwrap();
        for i in 0..COINS {
            let coin = Coin {
                amount: noise(i, 4096),
                intersection: vec![],
                owner: Some(AccountRef {
                    account: Some(account_ref::Account::ImplicitAccount(ImplicitAccount {
                        implicit_type: 0,
                        address: owner.to_vec(),
                        domain: vec![],
                    })),
                }),
            };
            let mut address = [0; 32];
            address[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let key = crate::encoding::coin_by_owner_key(&owner, &address);
            let value = [7u64.to_be_bytes().to_vec(), coin.encode_to_vec()].concat();
            db.put(key, value).unwrap();
        }
        db.flush().unwrap();
    }
    corrupt_largest_table(dir.path());

    let db = rocksdb::DB::open(&opts, dir.path()).unwrap();
    let tokens = crate::RocksTokenStore::new(quil_forest::CoordinatedDb::new(db));
    let coins = tokens
        .get_coins_for_owner(&owner)
        .map(|(_, _, coins)| coins.len());
    assert!(
        coins.is_err(),
        "SWALLOW-TOKEN: a read error ended an owner's coins silently: {coins:?} of {COINS}"
    );
}
