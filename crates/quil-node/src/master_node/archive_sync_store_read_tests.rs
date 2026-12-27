//! What an archive's start does where its own GLOBAL head or cursor does not
//! read: it waits for the read, and takes neither for a fresh store's.

use std::sync::Arc;
use std::time::Duration;

use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
use tokio_util::sync::CancellationToken;

use super::{
    committed_consensus_anchor, committed_global_head, record_state_jump_cursor,
    startup_execution_range, state_jump_local_head, STATE_JUMP_MAX_FRAME,
};

/// Between the fork the frozen-era recovery seeds to and any later head.
const HEAD: u64 = 700_000;

struct Rig {
    _dir: tempfile::TempDir,
    db: quil_forest::CoordinatedDb,
    clock: Arc<quil_store::RocksClockStore>,
}

fn rig(frames: &[u64]) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let db = quil_store::RocksDb::open(dir.path()).unwrap().inner();
    let clock = Arc::new(quil_store::RocksClockStore::new(db.clone()));
    for number in frames {
        let frame = GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: *number,
                output: vec![7; 516],
                ..Default::default()
            }),
            ..Default::default()
        };
        clock.put_global_frame(&frame, None).unwrap();
    }
    Rig {
        _dir: dir,
        db,
        clock,
    }
}

/// `work` started while `key` does not read, which passes a moment later.
async fn over_a_failed_read<T: Send + 'static>(
    db: &quil_forest::CoordinatedDb,
    key: &[u8],
    work: impl std::future::Future<Output = T> + Send + 'static,
) -> T {
    db.fail_reads_of(Some(key));
    let work = tokio::spawn(work);
    tokio::time::sleep(Duration::from_millis(50)).await;
    db.fail_reads_of(None);
    work.await.unwrap()
}

/// An archive whose cursor does not read at its start resumes at that cursor
/// once it reads: taken for one never written, its frames ran again from the
/// fork.
#[tokio::test]
async fn an_unreadable_cursor_at_startup_replays_nothing() {
    let rig = rig(&[HEAD]);
    rig.clock.put_global_materialized_cursor(HEAD - 1).unwrap();
    let key = quil_store::encoding::global_materialized_cursor_key();
    for migrated_mainnet in [true, false] {
        let clock = rig.clock.clone();
        let range = over_a_failed_read(&rig.db, &key, async move {
            startup_execution_range(&clock, migrated_mainnet, &CancellationToken::new()).await
        })
        .await;
        assert_eq!(range, Some((HEAD - 1, HEAD)), "REPLAYED-FROM-FORK");
        assert_eq!(rig.clock.get_global_materialized_cursor(), Some(HEAD - 1));
    }
}

/// While the cursor does not read, a shutdown ends the wait and no cursor is
/// given or written.
#[tokio::test]
async fn a_shutdown_ends_the_wait_for_a_cursor_that_never_reads() {
    let rig = rig(&[HEAD]);
    let key = quil_store::encoding::global_materialized_cursor_key();
    rig.db.put(&key, [0; 7]).unwrap();
    let cancel = CancellationToken::new();
    let wait = tokio::spawn({
        let (clock, cancel) = (rig.clock.clone(), cancel.clone());
        async move { startup_execution_range(&clock, true, &cancel).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!wait.is_finished(), "GUESSED-CURSOR");
    cancel.cancel();
    assert_eq!(wait.await.unwrap(), None);
    assert_eq!(rig.db.get(&key).unwrap(), Some(vec![0; 7]));
}

/// A migrated mainnet archive without a cursor is still seeded to the fork,
/// and a fresh store still starts at 0.
#[tokio::test]
async fn an_absent_cursor_at_startup_is_seeded_as_before() {
    let cancel = CancellationToken::new();
    let migrated = rig(&[HEAD]);
    let range = startup_execution_range(&migrated.clock, true, &cancel).await;
    assert_eq!(range, Some((669_975, HEAD)));
    assert_eq!(
        migrated.clock.get_global_materialized_cursor(),
        Some(669_975)
    );
    let fresh = rig(&[]);
    let range = startup_execution_range(&fresh.clock, true, &cancel).await;
    assert_eq!(range, Some((0, 0)));
}

/// Consensus is anchored on the stored head once it reads, never on the
/// embedded genesis of a store that has frames.
#[tokio::test]
async fn an_unreadable_head_does_not_anchor_consensus_on_the_genesis() {
    let rig = rig(&[HEAD]);
    let clock = rig.clock.clone();
    let index = quil_store::encoding::clock_global_latest_index();
    let anchor = over_a_failed_read(&rig.db, &index, async move {
        let head = committed_global_head(&clock, &CancellationToken::new()).await?;
        Some(committed_consensus_anchor(&clock, head))
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(anchor.header.unwrap().frame_number, HEAD, "GENESIS-ANCHOR");
}

/// A stored head whose frame does not read is an error, not the genesis.
#[tokio::test]
async fn an_unreadable_head_frame_does_not_anchor_consensus_on_the_genesis() {
    let rig = rig(&[HEAD]);
    let key = quil_store::encoding::clock_global_frame_key(HEAD);
    let header = rig.db.get(&key).unwrap().unwrap();
    // No header decodes from it.
    rig.db.put(&key, [0xff]).unwrap();
    let anchor = committed_consensus_anchor(&rig.clock, Some(HEAD));
    assert!(anchor.is_err(), "GENESIS-ANCHOR");
    rig.db.put(&key, header).unwrap();
    committed_consensus_anchor(&rig.clock, Some(HEAD)).unwrap();
}

/// A store without frames is still anchored on the embedded genesis.
#[tokio::test]
async fn a_fresh_store_anchors_consensus_on_the_genesis() {
    let rig = rig(&[]);
    let head = committed_global_head(&rig.clock, &CancellationToken::new()).await;
    assert_eq!(head, Some(None));
    let anchor = committed_consensus_anchor(&rig.clock, None).unwrap();
    let genesis = quil_engine::genesis::load_mainnet_genesis().unwrap();
    assert_eq!(anchor, genesis);
}

/// An archive past the state jump's ceiling whose head does not read takes no
/// peer's state: as 0, its head was below the ceiling.
#[tokio::test]
async fn an_unreadable_head_does_not_let_an_archive_state_jump() {
    let rig = rig(&[HEAD]);
    const { assert!(HEAD >= STATE_JUMP_MAX_FRAME) };
    let index = quil_store::encoding::clock_global_latest_index();
    let clock = rig.clock.clone();
    let head = over_a_failed_read(&rig.db, &index, async move {
        state_jump_local_head(&clock, true, &CancellationToken::new()).await
    })
    .await;
    assert_eq!(head, Some(HEAD), "JUMP-FROM-ZERO");

    // The one pass of a running node's jump ends instead.
    rig.db.fail_reads_of(Some(&index));
    let head = state_jump_local_head(&rig.clock, false, &CancellationToken::new()).await;
    assert_eq!(head, None, "JUMP-FROM-ZERO");
    rig.db.fail_reads_of(None);
    let head = state_jump_local_head(&rig.clock, false, &CancellationToken::new()).await;
    assert_eq!(head, Some(HEAD));
}

/// The cursor of a synced state is recorded once the store takes it: without
/// it, the frames up to that state would run over it at the next start.
#[tokio::test]
async fn a_state_jump_waits_until_its_cursor_is_recorded() {
    let rig = rig(&[HEAD]);
    rig.clock.put_global_materialized_cursor(5).unwrap();
    let key = quil_store::encoding::global_materialized_cursor_key();
    let clock = rig.clock.clone();
    let recorded = over_a_failed_read(&rig.db, &key, async move {
        record_state_jump_cursor(&clock, HEAD, &CancellationToken::new()).await
    })
    .await;
    assert!(recorded);
    assert_eq!(
        rig.clock.get_global_materialized_cursor(),
        Some(HEAD),
        "JUMP-CURSOR-LOST"
    );
}
