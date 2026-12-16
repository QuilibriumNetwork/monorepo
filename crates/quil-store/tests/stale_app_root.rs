//! Application shards number their own frames and GLOBAL commits use the same
//! numbers. A commit must not bring back the roots an earlier commit of its
//! number recorded.
use std::sync::Arc;

use quil_hypergraph::{shard_key_for_location, HypergraphCrdt, Location};

const APP: [u8; 32] = [0x11; 32];
const OTHER: [u8; 32] = [0x22; 32];
const PROVERS: [u8; 32] = [0xff; 32];

fn crdt_over(db: &quil_store::RocksDb) -> HypergraphCrdt {
    let crdt = HypergraphCrdt::new(
        Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
        Arc::new(quil_types::crypto::NoopInclusionProver),
    );
    crdt.set_forest(quil_forest::Forest::with_namespace(
        db.inner(),
        quil_store::FOREST_NAMESPACE,
    ));
    crdt
}

fn crdt() -> HypergraphCrdt {
    crdt_over(&quil_store::RocksDb::open_in_memory().unwrap())
}

fn at(app: [u8; 32], data: u8) -> Location {
    Location {
        app_address: app,
        data_address: [data; 32],
    }
}

/// Commit one more vertex of `app` as `frame`.
fn write(crdt: &HypergraphCrdt, app: [u8; 32], data: u8, frame: u64) {
    crdt.add_vertex(&at(app, data), &[data; 4096]).unwrap();
    crdt.commit(frame).unwrap();
}

fn header_bucket(crdt: &HypergraphCrdt) -> Vec<u8> {
    crdt.global_commitments()[APP[0] as usize].clone()
}

#[test]
fn an_empty_commit_of_a_used_number_keeps_the_header_root() {
    let crdt = crdt();
    write(&crdt, APP, 1, 500);
    write(&crdt, APP, 2, 501);
    let current = header_bucket(&crdt);
    crdt.commit(500).unwrap();
    assert_eq!(header_bucket(&crdt), current, "stale_header_root");
}

/// A node commits number 0 at each start, the number genesis was recorded at.
#[test]
fn the_startup_commit_keeps_the_header_root() {
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let crdt = crdt_over(&db);
    write(&crdt, APP, 1, 0);
    write(&crdt, APP, 2, 1);
    let current = header_bucket(&crdt);
    drop(crdt);
    let restarted = crdt_over(&db);
    restarted.commit(0).unwrap();
    assert_eq!(header_bucket(&restarted), current, "stale_header_root");
}

#[test]
fn a_commit_of_one_phase_reads_the_others_as_they_are() {
    let crdt = crdt();
    write(&crdt, APP, 1, 500);
    write(&crdt, APP, 2, 501);
    let adds = crdt.current_forest_phase_root(&APP, 0).unwrap();
    crdt.remove_vertex(&at(APP, 1)).unwrap();
    let roots = crdt.commit(500).unwrap();
    let shard = shard_key_for_location(&at(APP, 1));
    assert_eq!(roots[&shard][0], adds, "stale_phase_root");
}

#[test]
fn an_untouched_application_is_no_part_of_a_commit() {
    let crdt = crdt();
    write(&crdt, APP, 1, 500);
    crdt.add_vertex(&at(OTHER, 1), b"other").unwrap();
    let roots = crdt.commit(500).unwrap();
    let mut apps: Vec<_> = roots.keys().map(|shard| shard.l2).collect();
    apps.sort();
    assert_eq!(apps, [OTHER], "untouched_application_committed");
}

#[test]
fn a_repeated_commit_reports_the_prover_root() {
    let crdt = crdt();
    write(&crdt, PROVERS, 1, 500);
    let root = crdt.current_forest_phase_root(&PROVERS, 0).unwrap();
    let roots = crdt.commit(500).unwrap();
    let reported = roots.get(&shard_key_for_location(&at(PROVERS, 1)));
    assert_eq!(
        reported.map(|phases| phases[0].as_slice()),
        Some(&root[..]),
        "prover_root_not_reported"
    );
}

#[test]
fn a_repeated_commit_reports_the_current_prover_root() {
    let crdt = crdt();
    write(&crdt, PROVERS, 1, 500);
    write(&crdt, PROVERS, 2, 501);
    let root = crdt.current_forest_phase_root(&PROVERS, 0).unwrap();
    let roots = crdt.commit(500).unwrap();
    let shard = shard_key_for_location(&at(PROVERS, 1));
    let reported = roots.get(&shard).map(|phases| phases[0].as_slice());
    assert_eq!(reported, Some(&root[..]), "stale_prover_root");
}
