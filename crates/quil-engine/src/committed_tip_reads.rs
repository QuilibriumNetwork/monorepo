//! Reads of the frames GLOBAL committed for shards, reported when they fail.
//!
//! Each reader does without a tip it cannot read, so a corrupt or unreadable
//! GLOBAL record would show only as a duty quietly not done. A [`TipReadLog`]
//! logs its reader's failed reads as one episode: a warning when it begins,
//! a repeat at most every [`OUTAGE_LOG_EVERY`] and a line when it ends.
//! GLOBAL state this node does not hold yet, or that a state sync withholds,
//! is an expected wait other lines report, and stays at debug.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quil_execution::global_intrinsic::handoff::{global_state_not_ready, CommittedView};
use quil_hypergraph::HypergraphCrdt;
use quil_types::error::{QuilError, Result};
use tracing::{debug, info, warn};

use crate::app_handoff::{committed_tip_record_in, CommittedTip};
use crate::outage::{Outage, OutageEvent, OUTAGE_LOG_EVERY};

/// How long after its last failed read a shard nothing reads any more keeps
/// an episode open.
const UNREAD_KEPT: Duration = OUTAGE_LOG_EVERY.saturating_mul(2);

/// One reader's failed reads of committed GLOBAL tips; see the module docs.
#[derive(Debug)]
pub struct TipReadLog {
    /// Who reads.
    reader: &'static str,
    /// What the reader does without a tip it cannot read.
    effect: &'static str,
    failed: Mutex<Failed>,
}

#[derive(Debug, Default)]
struct Failed {
    outage: Outage,
    /// The shards whose last read failed, and when. Successive reads may ask
    /// for different shards: one that succeeds for others ends nothing.
    unread: HashMap<Vec<u8>, Instant>,
}

impl TipReadLog {
    pub fn new(reader: &'static str, effect: &'static str) -> Self {
        Self {
            reader,
            effect,
            failed: Mutex::default(),
        }
    }

    /// [`crate::app_handoff::committed_tip`] of each of `filters` that has a
    /// session, read from one committed view; a shard whose records cannot be
    /// read is left out. `None` when `global` has no readable committed view.
    pub fn read(
        &self,
        global: &Arc<HypergraphCrdt>,
        filters: &[Vec<u8>],
    ) -> Option<Vec<(Vec<u8>, u64)>> {
        self.read_at(global, filters, Instant::now())
    }

    fn read_at(
        &self,
        global: &Arc<HypergraphCrdt>,
        filters: &[Vec<u8>],
        now: Instant,
    ) -> Option<Vec<(Vec<u8>, u64)>> {
        self.read_tips(global, filters, now).map(frames)
    }

    /// [`Self::read`] at `now`, with each tip's session and digest.
    pub(crate) fn read_tips(
        &self,
        global: &Arc<HypergraphCrdt>,
        filters: &[Vec<u8>],
        now: Instant,
    ) -> Option<Vec<(Vec<u8>, CommittedTip)>> {
        match CommittedView::capture(global) {
            Ok(view) => Some(self.read_tips_in(&view, filters, now)),
            Err(error) if global_state_not_ready(&error) => {
                debug!(reader = self.reader, %error, "committed GLOBAL tips of shards not available yet");
                None
            }
            Err(error) => {
                self.observe(filters, filters.first(), Some(&error), now);
                None
            }
        }
    }

    /// [`Self::read`] of a captured `view`, at `now`.
    pub(crate) fn read_in(
        &self,
        view: &CommittedView,
        filters: &[Vec<u8>],
        now: Instant,
    ) -> Vec<(Vec<u8>, u64)> {
        frames(self.read_tips_in(view, filters, now))
    }

    fn read_tips_in(
        &self,
        view: &CommittedView,
        filters: &[Vec<u8>],
        now: Instant,
    ) -> Vec<(Vec<u8>, CommittedTip)> {
        let mut tips = Vec::new();
        let mut unread = Vec::new();
        let mut first = None;
        for filter in filters {
            let tip: Result<Option<CommittedTip>> = committed_tip_record_in(view, filter);
            match tip {
                Ok(tip) => tips.extend(tip.map(|tip| (filter.clone(), tip))),
                Err(error) => {
                    unread.push(filter.clone());
                    first.get_or_insert(error);
                }
            }
        }
        {
            let mut failed = self.failed.lock().unwrap_or_else(|e| e.into_inner());
            failed
                .unread
                .retain(|filter, _| unread.contains(filter) || !filters.contains(filter));
        }
        self.observe(&unread, unread.first(), first.as_ref(), now);
        tips
    }

    /// Log the transition a read makes at `now` that failed for `unread`,
    /// of which `example` failed with `error`; without one it succeeded.
    fn observe(
        &self,
        unread: &[Vec<u8>],
        example: Option<&Vec<u8>>,
        error: Option<&QuilError>,
        now: Instant,
    ) {
        let mut failed = self.failed.lock().unwrap_or_else(|e| e.into_inner());
        failed
            .unread
            .retain(|_, at| now.saturating_duration_since(*at) < UNREAD_KEPT);
        failed
            .unread
            .extend(unread.iter().map(|filter| (filter.clone(), now)));
        if error.is_none() && !failed.unread.is_empty() {
            return;
        }
        let Some(event) = failed.outage.observe(now, error.is_none()) else {
            return;
        };
        let shards = failed.unread.len();
        drop(failed);
        let (reader, effect) = (self.reader, self.effect);
        let filter = example.map(hex::encode).unwrap_or_default();
        let error = error.map(ToString::to_string).unwrap_or_default();
        match event {
            OutageEvent::Began => {
                warn!(reader, effect, shards, filter = %filter, error = %error, scope = "local", action = "report",
                "committed GLOBAL tips of shards unreadable")
            }
            OutageEvent::Continues { secs, failures } => {
                warn!(reader, effect, shards, filter = %filter, error = %error, secs, failures,
                scope = "local", action = "report", "committed GLOBAL tips of shards still unreadable")
            }
            OutageEvent::Ended { secs, failures } => {
                info!(
                    reader,
                    secs, failures, "committed GLOBAL tips of shards readable again"
                )
            }
        }
    }
}

/// The frame number of each tip.
fn frames(tips: Vec<(Vec<u8>, CommittedTip)>) -> Vec<(Vec<u8>, u64)> {
    tips.into_iter()
        .map(|(filter, tip)| (filter, tip.frame))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outage::test_logs::CapturedLogs;
    use crate::test_support::write_session_tip;
    use quil_types::store::KvDb as _;

    const UNREADABLE: &str = "committed GLOBAL tips of shards unreadable";
    const STILL: &str = "committed GLOBAL tips of shards still unreadable";
    const AGAIN: &str = "committed GLOBAL tips of shards readable again";

    /// GLOBAL state, not committed yet.
    fn empty() -> (quil_store::RocksDb, Arc<HypergraphCrdt>) {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let global = Arc::new(HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        global.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        (db, global)
    }

    /// GLOBAL state with a session on each of `filters`, from frame 7.
    fn with_sessions(filters: &[Vec<u8>]) -> (quil_store::RocksDb, Arc<HypergraphCrdt>) {
        use quil_execution::global_intrinsic::handoff;
        use quil_types::crypto::Signer as _;
        let (db, global) = empty();
        let cursor = quil_store::encoding::global_materialized_cursor_key();
        let state = quil_execution::hypergraph_state::HypergraphState::new(global.clone());
        global.commit_with_global_cursor(1, &cursor).unwrap();
        for filter in filters {
            let session = quil_cw_consensus::handoff::Session {
                chain_id: [7; 32],
                filter: filter.clone(),
                generation: 1,
                genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
                base_frame: 7,
                authorization: [0; 32],
                members: vec![quil_crypto::FalconSigner::generate().public_key().to_vec()],
            };
            handoff::initialize(&state, 2, &session).unwrap();
        }
        state.commit().unwrap();
        state.abort();
        global.commit_with_global_cursor(2, &cursor).unwrap();
        (db, global)
    }

    fn set_cursor(db: &quil_store::RocksDb, value: &[u8]) {
        let batch = db.new_batch(false).unwrap();
        batch
            .set(
                &quil_store::encoding::global_materialized_cursor_key(),
                value,
            )
            .unwrap();
        batch.commit().unwrap();
    }

    fn log() -> TipReadLog {
        TipReadLog::new("a test", "nothing is done")
    }

    /// A view that cannot be read is one episode: its start, a repeat per
    /// interval and its end.
    #[test]
    fn an_unreadable_view_is_logged_once_per_interval_until_it_reads_again() {
        let filters = [vec![1; 32]];
        let (db, global) = with_sessions(&filters);
        let (logs, reads, start) = (CapturedLogs::default(), log(), Instant::now());
        let _installed = logs.install();
        let read = |secs| reads.read_at(&global, &filters, start + Duration::from_secs(secs));
        set_cursor(&db, &[0; 7]);
        for secs in [0, 60, 599, 600, 660] {
            assert_eq!(read(secs), None);
        }
        let began = logs.lines_with(UNREADABLE);
        assert_eq!(began.len(), 1, "one start: {began:?}");
        for part in [
            "a test",
            "nothing is done",
            "corrupt global handoff snapshot cursor",
            &hex::encode(&filters[0]),
            "scope=\"local\"",
            "action=\"report\"",
        ] {
            assert!(began[0].contains(part), "{part} in {began:?}");
        }
        let still = logs.lines_with(STILL);
        assert_eq!(still.len(), 1, "one repeat: {still:?}");
        assert!(still[0].contains("secs=600 failures=4"), "{still:?}");

        set_cursor(&db, &2u64.to_be_bytes());
        assert_eq!(read(700), Some(vec![(filters[0].clone(), 7)]));
        read(760);
        let ended = logs.lines_with(AGAIN);
        assert_eq!(ended.len(), 1, "one end: {ended:?}");
        assert!(ended[0].contains("secs=700 failures=5"), "{ended:?}");
    }

    /// One shard's unreadable record is reported and leaves out that shard
    /// alone. Reads of other shards neither end the episode nor repeat it;
    /// a readable tip of that shard ends it.
    #[test]
    fn one_unreadable_shard_is_reported_until_that_shard_reads_again() {
        let (bad, good) = (vec![1; 32], vec![2; 32]);
        let both = [bad.clone(), good.clone()];
        let (_db, global) = with_sessions(&both);
        write_session_tip(&global, &bad, None);
        let (logs, reads, start) = (CapturedLogs::default(), log(), Instant::now());
        let _installed = logs.install();
        let at = |secs| start + Duration::from_secs(secs);
        for secs in [0, 20, 40] {
            assert_eq!(
                reads.read_at(&global, &both, at(secs)),
                Some(vec![(good.clone(), 7)])
            );
            reads.read_at(&global, std::slice::from_ref(&good), at(secs + 10));
        }
        let began = logs.lines_with(UNREADABLE);
        assert_eq!(began.len(), 1, "one start: {began:?}");
        assert!(began[0].contains(&hex::encode(&bad)), "{began:?}");
        assert!(began[0].contains("shards=1"), "{began:?}");
        assert!(logs.lines_with(AGAIN).is_empty(), "the shard still fails");

        write_session_tip(&global, &bad, Some(9));
        assert_eq!(
            reads.read_at(&global, &both, at(60)),
            Some(vec![(bad, 9), (good, 7)])
        );
        assert_eq!(logs.lines_with(AGAIN).len(), 1);
    }

    /// A failing shard nothing asks for any more does not hold the episode
    /// open for good.
    #[test]
    fn a_shard_no_longer_read_ends_the_episode() {
        let (bad, good) = (vec![1; 32], vec![2; 32]);
        let (_db, global) = with_sessions(&[bad.clone(), good.clone()]);
        write_session_tip(&global, &bad, None);
        let (logs, reads, start) = (CapturedLogs::default(), log(), Instant::now());
        let _installed = logs.install();
        reads.read_at(&global, &[bad], start);
        let good = [good];
        reads.read_at(&global, &good, start + UNREAD_KEPT - Duration::from_secs(1));
        assert!(logs.lines_with(AGAIN).is_empty());
        reads.read_at(&global, &good, start + UNREAD_KEPT);
        assert_eq!(logs.lines_with(AGAIN).len(), 1, "the episode goes on");
    }

    /// GLOBAL state this node does not hold yet, or that a state sync
    /// withholds, is an expected wait: no line above debug.
    #[test]
    fn a_wait_for_global_state_is_not_reported() {
        let filters = [vec![1; 32]];
        let (_db, before) = empty();
        let (_synced, syncing) = with_sessions(&filters);
        crate::test_support::begin_global_sync(&syncing);
        let logs = CapturedLogs::default();
        let _installed = logs.install();
        let reads = log();
        assert_eq!(reads.read(&before, &filters), None);
        assert_eq!(reads.read(&syncing, &filters), None);
        let lines = logs.lines_with("committed GLOBAL tips");
        assert!(lines.is_empty(), "an expected wait is no fault: {lines:?}");
    }
}
