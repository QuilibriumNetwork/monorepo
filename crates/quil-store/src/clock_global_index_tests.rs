//! The indexes of the stored GLOBAL frames and the GLOBAL materialization
//! cursor where they do not read: a failed read is an error, a damaged index
//! is answered from the stored frames and rewritten by the next one.

use super::*;
use crate::testing::{damage_value, UnreadableValue};
use quil_types::store::ClockStore as _;

fn store() -> RocksClockStore {
    let dir = tempfile::TempDir::new().unwrap();
    let mut options = rocksdb::Options::default();
    options.create_if_missing(true);
    let db = rocksdb::DB::open(&options, dir.path()).unwrap();
    // Leaked to keep the directory.
    std::mem::forget(dir);
    RocksClockStore::new(quil_forest::CoordinatedDb::new(db))
}

fn frame(number: u64) -> global::GlobalFrame {
    global::GlobalFrame {
        header: Some(global::GlobalFrameHeader {
            frame_number: number,
            ..Default::default()
        }),
        requests: vec![global::MessageBundle::default()],
    }
}

fn store_with(numbers: &[u64]) -> RocksClockStore {
    let s = store();
    for number in numbers {
        s.put_global_frame(&frame(*number), None).unwrap();
    }
    s
}

type Put = fn(&RocksClockStore, u64) -> std::result::Result<(), StoreFrameError>;

/// Every way a canonical GLOBAL frame is stored.
const WRITERS: [(&str, Put); 3] = [
    ("alone", |s, number| {
        s.put_global_frame(&frame(number), None)
    }),
    ("in a transaction", |s, number| {
        let txn = s.new_transaction(false).unwrap();
        s.put_global_frame(&frame(number), Some(txn.as_ref()))?;
        txn.commit()?;
        Ok(())
    }),
    ("replaced", |s, number| {
        Ok(s.replace_global_frame(&frame(number))?)
    }),
];

fn stored_index(s: &RocksClockStore, end: GlobalEnd) -> Option<u64> {
    RocksClockStore::decode_u64_index(s.db.get(end.index()).unwrap())
}

fn latest_header(s: &RocksClockStore) -> Result<u64> {
    s.get_latest_global_frame_header()
        .map(|header| header.frame_number)
}

/// A failed read of the latest-frame index is no fresh store.
#[test]
fn a_failed_read_of_the_latest_global_frame_is_not_a_fresh_store() {
    let s = store_with(&[4, 9]);
    let unreadable = UnreadableValue::new(&s.db, &GlobalEnd::Latest.index());
    let read = s.latest_frame_number();
    assert!(
        matches!(read, Err(QuilError::Store(_))),
        "AS-FRESH: {read:?}"
    );
    unreadable.repair();
    assert_eq!(s.latest_frame_number().unwrap(), Some(9));
}

/// Where the latest index is no number, the highest stored frame answers.
#[test]
fn a_latest_global_index_that_is_no_number_gives_the_highest_stored_frame() {
    let s = store_with(&[4, 9]);
    s.db.put(GlobalEnd::Latest.index(), [0; 7]).unwrap();
    let read = latest_header(&s);
    assert!(matches!(read, Ok(9)), "NO-NUMBER: {read:?}");
}

/// A lower frame stored next, by any writer, puts the highest one back in an
/// index that is no number: that lower frame took its place.
#[test]
fn a_lower_frame_does_not_become_the_latest_over_an_index_that_is_no_number() {
    for (writer, put) in WRITERS {
        let s = store_with(&[4, 9]);
        s.db.put(GlobalEnd::Latest.index(), [0; 7]).unwrap();
        for (number, latest) in [(5, 9), (10, 10)] {
            put(&s, number).unwrap();
            assert_eq!(
                stored_index(&s, GlobalEnd::Latest),
                Some(latest),
                "LOWERED-HEAD: frame {number} stored {writer}"
            );
        }
        assert_eq!(latest_header(&s).unwrap(), 10);
    }
}

/// A damaged block of the latest index, which no retry reads, refused every
/// GLOBAL frame for good. The highest stored frame answers for it and the
/// next frame stored writes it anew.
#[test]
fn a_damaged_block_of_the_latest_global_index_is_healed_by_the_next_frame() {
    for (writer, put) in WRITERS {
        let s = store_with(&[4, 9]);
        damage_value(&s.db, &GlobalEnd::Latest.index());
        let stored = put(&s, 5);
        assert!(stored.is_ok(), "REFUSED-FRAME {writer}: {stored:?}");
        let healed = s.db.get(GlobalEnd::Latest.index());
        assert!(
            matches!(&healed, Ok(Some(value)) if value == &9u64.to_be_bytes()),
            "UNHEALED-LATEST {writer}: {healed:?}"
        );
        let read = latest_header(&s);
        assert!(matches!(read, Ok(9)), "DAMAGED-LATEST {writer}: {read:?}");
    }
}

/// A damaged block that holds the keys right after a new frame's request
/// rows, as the indexes' does, is met by the scan for those rows too: the
/// frame is stored all the same.
#[test]
fn a_new_frame_beside_a_damaged_block_is_stored() {
    let s = store();
    let key = encoding::clock_global_requests_retained_index();
    s.db.put(&key, 3u64.to_be_bytes()).unwrap();
    damage_value(&s.db, &key);
    let stored = s.put_global_frame(&frame(7), None);
    assert!(stored.is_ok(), "REFUSED-BESIDE: {stored:?}");
    assert_eq!(s.latest_frame_number().unwrap(), Some(7));
    assert!(s
        .db
        .get(encoding::clock_global_frame_request_key(7, 0))
        .unwrap()
        .is_some());
}

/// The earliest index, damaged, is answered and healed like the latest.
#[test]
fn a_damaged_block_of_the_earliest_global_index_is_healed_by_the_next_frame() {
    for (writer, put) in WRITERS {
        let s = store_with(&[4, 9]);
        // The damaged value must sort last while its table is written.
        s.db.delete(GlobalEnd::Latest.index()).unwrap();
        damage_value(&s.db, &GlobalEnd::Earliest.index());
        s.db.put(GlobalEnd::Latest.index(), 9u64.to_be_bytes())
            .unwrap();
        let stored = put(&s, 5);
        assert!(stored.is_ok(), "REFUSED-FRAME {writer}: {stored:?}");
        let healed = s.db.get(GlobalEnd::Earliest.index());
        assert!(
            matches!(&healed, Ok(Some(value)) if value == &4u64.to_be_bytes()),
            "UNHEALED-EARLIEST {writer}: {healed:?}"
        );
        let read = s
            .get_earliest_global_frame()
            .map(|frame| frame.header.unwrap().frame_number);
        assert!(matches!(read, Ok(4)), "DAMAGED-EARLIEST {writer}: {read:?}");
    }
}

/// A cursor that does not read, or is no number, is an error: taken for
/// none, this node executed every frame again.
#[test]
fn a_materialized_cursor_that_does_not_read_is_not_an_absent_one() {
    let s = store();
    s.put_global_materialized_cursor(9).unwrap();
    let key = encoding::global_materialized_cursor_key();
    let unreadable = UnreadableValue::new(&s.db, &key);
    let read = s.global_materialized_cursor();
    assert!(read.is_err(), "CURSOR-ABSENT: {read:?}");
    unreadable.repair();
    assert_eq!(s.global_materialized_cursor().unwrap(), Some(9));
    s.db.put(&key, [0; 7]).unwrap();
    let read = s.global_materialized_cursor();
    assert!(read.is_err(), "CURSOR-ABSENT: {read:?}");
}

/// Neither writer of the cursor lowers one it could not read.
#[test]
fn a_failed_read_of_the_materialized_cursor_does_not_lower_it() {
    let writers: [fn(&RocksClockStore, u64) -> Result<()>; 2] = [
        RocksClockStore::put_global_materialized_cursor,
        RocksClockStore::put_state_jump_cursor,
    ];
    for put in writers {
        let s = store();
        s.put_global_materialized_cursor(9).unwrap();
        let key = encoding::global_materialized_cursor_key();
        let unreadable = UnreadableValue::new(&s.db, &key);
        let written = put(&s, 4);
        unreadable.repair();
        assert_eq!(
            s.get_global_materialized_cursor(),
            Some(9),
            "LOWERED-CURSOR: {written:?}"
        );
        assert!(written.is_err());
        put(&s, 12).unwrap();
        assert_eq!(s.get_global_materialized_cursor(), Some(12));
    }
}

/// A damaged cursor is replaced by the frame of a state just put in place
/// whole: a refusal would have ended only with the store.
#[test]
fn a_damaged_materialized_cursor_is_replaced_with_a_synced_state() {
    let s = store_with(&[4]);
    let key = encoding::global_materialized_cursor_key();
    s.put_global_materialized_cursor(9).unwrap();
    damage_value(&s.db, &key);
    assert!(s.global_materialized_cursor().is_err());
    let written = s.put_state_jump_cursor(12);
    assert!(written.is_ok(), "DAMAGED-CURSOR: {written:?}");
    assert_eq!(s.global_materialized_cursor().unwrap(), Some(12));
}

/// A store whose cursor does not read is not taken for one that executes no
/// GLOBAL frame: its request bodies stay.
#[test]
fn a_failed_read_of_the_materialized_cursor_deletes_no_request_body() {
    let s = store_with(&[4]);
    s.put_global_materialized_cursor(4).unwrap();
    let key = encoding::global_materialized_cursor_key();
    let unreadable = UnreadableValue::new(&s.db, &key);
    let marked = s.keep_global_headers_only();
    unreadable.repair();
    let row = encoding::clock_global_frame_request_key(4, 0);
    assert!(
        s.db.get(row).unwrap().is_some(),
        "BODIES-DELETED: {marked:?}"
    );
    assert!(marked.is_err());
}

/// A prune pass that cannot read the request-retention boundary leaves it:
/// one below it took its place, and headers read as whole frames.
#[test]
fn a_failed_read_of_the_request_boundary_does_not_lower_it() {
    let s = store_with(&[1, 10]);
    let key = encoding::clock_global_requests_retained_index();
    s.db.put(&key, 8u64.to_be_bytes()).unwrap();
    let unreadable = UnreadableValue::new(&s.db, &key);
    let pruned = s.prune_global_frame_requests(5).map(|_| ());
    unreadable.repair();
    assert_eq!(
        s.global_requests_retained_from(),
        Some(8),
        "LOWERED-BOUNDARY: {pruned:?}"
    );
    assert!(pruned.is_err());
}

/// A damaged boundary is written anew by the next pass, which no later one
/// would read otherwise.
#[test]
fn a_damaged_request_boundary_is_rewritten_by_the_next_prune_pass() {
    let s = store_with(&[1, 10]);
    let key = encoding::clock_global_requests_retained_index();
    s.db.put(&key, 3u64.to_be_bytes()).unwrap();
    // The damaged value must sort last while its table is written.
    s.db.delete(GlobalEnd::Latest.index()).unwrap();
    damage_value(&s.db, &key);
    s.db.put(GlobalEnd::Latest.index(), 10u64.to_be_bytes())
        .unwrap();
    let pruned = s.prune_global_frame_requests(5).map(|_| ());
    assert!(pruned.is_ok(), "DAMAGED-BOUNDARY: {pruned:?}");
    assert_eq!(s.global_requests_retained_from(), Some(5));
}

/// Nothing stored is still nothing stored, and the first frame, 0 included,
/// sets both indexes.
#[test]
fn a_fresh_store_has_no_global_frame_and_no_cursor() {
    for (writer, put) in WRITERS {
        let s = store();
        assert_eq!(s.latest_frame_number().unwrap(), None);
        assert_eq!(s.get_earliest_frame_number(), None);
        assert!(matches!(latest_header(&s), Err(QuilError::NotFound(_))));
        assert_eq!(s.global_materialized_cursor().unwrap(), None);
        put(&s, 0).unwrap();
        assert_eq!(s.latest_frame_number().unwrap(), Some(0), "{writer}");
        assert_eq!(s.get_earliest_frame_number(), Some(0), "{writer}");
        s.put_global_materialized_cursor(0).unwrap();
        assert_eq!(s.global_materialized_cursor().unwrap(), Some(0));
    }
}

/// A damaged index of a store without a frame record is of a fresh store.
#[test]
fn a_damaged_global_index_without_a_stored_frame_is_a_fresh_store() {
    let s = store();
    s.db.put(GlobalEnd::Latest.index(), [0; 7]).unwrap();
    assert_eq!(s.latest_frame_number().unwrap(), None);
    s.put_global_frame(&frame(3), None).unwrap();
    assert_eq!(stored_index(&s, GlobalEnd::Latest), Some(3));
}
