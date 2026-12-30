//! What a leader and a voter count of a chain held far above the cursor:
//! only one that links down to the frame there, at every distance.

use super::*;

/// The cursor these archives stand at, whose frame GLOBAL committed.
const CURSOR: u64 = 2;

/// Far past the copies remembered one by one above the cursor.
const FAR: u64 = 3000;

/// The first distance above the cursor at which a chain's lowest copy is no
/// longer remembered by itself.
const PAST: u64 = (MAX_BUFFERED_FRAMES_PER_SHARD + MAX_HELD_COPIES_PER_SHARD) as u64 + 1;

type Counts = (Option<u64>, Option<u64>, Option<HeldMismatch>);

struct Held {
    filter: Vec<u8>,
    global: Arc<quil_hypergraph::HypergraphCrdt>,
    clock: Arc<quil_store::testing::InMemoryClockStore>,
    ingest: ArchiveAppShardIngest,
    /// Frames `1..` of the shard's chain, by index one less.
    frames: Vec<AppShardFrame>,
}

impl Held {
    /// An archive at [`CURSOR`] over GLOBAL state in which a session sealed
    /// there and at each of `seals`, and the shard's chain through `top`.
    fn at_cursor(top: u64, seals: &[u64]) -> Self {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let mut frames: Vec<AppShardFrame> = Vec::new();
        for number in 1..=top {
            let mut frame = frame_with_output(&filter, number);
            let header = frame.header.as_mut().unwrap();
            header.rank = number * 2;
            if let Some(parent) = frames.last() {
                header.parent_selector = identity_of(parent).to_vec();
            }
            frames.push(frame);
        }
        let seals = [&[CURSOR][..], seals].concat();
        let digests: Vec<_> = seals
            .iter()
            .map(|&at| (at, identity_of(&frames[at as usize - 1])))
            .collect();
        let (global, successors) = sealed_sessions(&filter, &digests);
        for (&at, successor) in seals.iter().zip(&successors) {
            named_parent(&mut frames[at as usize], &successor.genesis);
        }
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global.clone(), Some(clock.clone())).sequenced();
        for frame in &frames[..CURSOR as usize] {
            ingest.admit(&filter, frame.clone(), true);
        }
        assert!(
            ingest.materialize_through(&filter, CURSOR).unwrap(),
            "premise: the cursor"
        );
        Self {
            filter,
            global,
            clock,
            ingest,
            frames,
        }
    }

    fn frame(&self, number: u64) -> &AppShardFrame {
        &self.frames[number as usize - 1]
    }

    fn admit(&mut self, number: u64) {
        let frame = self.frame(number).clone();
        self.ingest.admit(&self.filter, frame, true);
    }

    /// Admit the chain above the cursor.
    fn admit_all(&mut self) {
        for number in CURSOR + 1..=self.frames.len() as u64 {
            self.admit(number);
        }
    }

    /// The same archive as its next process builds it, holding no body yet.
    fn restart(&mut self) {
        let clock = self.clock.clone();
        self.ingest = fixture_over(self.global.clone(), Some(clock)).sequenced();
    }

    /// Whether leader and voter count frame `number`'s header, and what the
    /// voter finds it to differ from.
    fn counts(&self, number: u64) -> Counts {
        counts(&self.ingest, self.frame(number))
    }

    fn top(&self) -> u64 {
        self.frames.len() as u64
    }
}

fn named_parent(frame: &mut AppShardFrame, parent: &[u8]) {
    frame.header.as_mut().unwrap().parent_selector = parent.to_vec();
}

fn counts(ingest: &ArchiveAppShardIngest, frame: &AppShardFrame) -> Counts {
    let header = frame.header.as_ref().unwrap();
    let held = ingest.held_bodies();
    let voter = header_need(header, true);
    (
        held.frames_held_for(&header_need(header, false)),
        held.held_for_vote(&voter),
        held.other_copy(&voter),
    )
}

fn counted(above: u64) -> Counts {
    (Some(above), Some(above), None)
}

fn differs(at: u64) -> Counts {
    (None, None, Some(HeldMismatch::Other(at)))
}

/// Frames of the chain above the cursor, admitted one by one: each one's
/// header is counted at once, however far above the cursor.
#[tokio::test(flavor = "multi_thread")]
async fn a_chain_linked_to_the_cursor_is_counted_at_every_distance() {
    let mut held = Held::at_cursor(CURSOR + FAR, &[]);
    for number in CURSOR + 1..=held.top() {
        held.admit(number);
        assert_eq!(
            held.counts(number),
            counted(number - CURSOR),
            "linked_chain_uncounted: {} frames above the cursor",
            number - CURSOR
        );
    }
}

/// The same above a frame GLOBAL committed, over another frame than that
/// one: no header of the chain is counted or voted for, near or far.
#[tokio::test(flavor = "multi_thread")]
async fn a_chain_over_another_cursor_frame_is_counted_at_no_distance() {
    let mut held = Held::at_cursor(CURSOR + FAR, &[]);
    named_parent(&mut held.frames[CURSOR as usize], &[0x57; 32]);
    for number in CURSOR + 1..=held.top() {
        held.admit(number);
        assert_eq!(
            held.counts(number),
            differs(CURSOR + 1),
            "unlinked_chain_counted: {} frames above the cursor",
            number - CURSOR
        );
    }
}

/// [`a_chain_over_another_cursor_frame_is_counted_at_no_distance`] for an
/// archive that held the chain only since its restart.
#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_archive_counts_no_chain_over_another_cursor_frame() {
    let mut held = Held::at_cursor(CURSOR + PAST, &[]);
    named_parent(&mut held.frames[CURSOR as usize], &[0x57; 32]);
    held.restart();
    held.admit_all();
    assert_eq!(
        held.counts(held.top()),
        differs(CURSOR + 1),
        "restarted_unlinked_chain_counted"
    );
}

/// After a restart nothing is admitted yet and the header right above the
/// cursor, its body empty, is asked for: it is checked against the frame
/// materialized there, and not counted while that one cannot be read.
#[tokio::test(flavor = "multi_thread")]
async fn a_header_on_the_cursor_is_checked_before_any_frame_is_admitted() {
    let mut held = Held::at_cursor(CURSOR + 1, &[]);
    let next = CURSOR + 1;
    let child = held.frame(next).clone();
    let mut forged = child.clone();
    named_parent(&mut forged, &[0x57; 32]);
    let mut asked = Vec::new();
    for unread in [true, false] {
        held.restart();
        held.clock.fail_header_reads(unread);
        held.ingest
            .holds_bodies_through(&held.filter, next, true)
            .unwrap();
        asked.push(counted_at_cursor(&held.ingest, &child));
        asked.push(counted_at_cursor(&held.ingest, &forged));
    }
    let unknown = (None, None, Some(HeldMismatch::Unknown(next)));
    assert_eq!(
        asked,
        [unknown, unknown, counted(1), differs(next)],
        "cursor_unchecked: unread, then read, each for its child and a forged one"
    );
    // The archive that could not read it does once it can.
    held.restart();
    held.clock.fail_header_reads(true);
    for unread in [true, false] {
        held.clock.fail_header_reads(unread);
        held.ingest
            .holds_bodies_through(&held.filter, next, true)
            .unwrap();
    }
    assert_eq!(counted_at_cursor(&held.ingest, &child), counted(1));
}

/// Another certified frame takes the place of a copy far below the shard's
/// head, after the head's header was counted: the header is declined there,
/// and counted again once the chain's own frame is back.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_replaced_far_below_the_header_is_seen() {
    let at = 200;
    let mut held = Held::at_cursor(CURSOR + 2 * PAST, &[]);
    held.admit_all();
    let top = held.top();
    let before = held.counts(top);
    let sibling = sibling_of(held.frame(at), 0xA0);
    held.ingest.admit(&held.filter, sibling, true);
    let replaced = held.counts(top);
    held.admit(at);
    let restored = held.counts(top);
    assert_eq!(
        [before, replaced, restored],
        [counted(top - CURSOR), differs(at), counted(top - CURSOR)],
        "replaced_copy_unseen: before, with another frame at {at}, with its own again"
    );
}

/// A sealed session's last frame, held as another frame far below the
/// shard's head: the header is not counted until the frame GLOBAL committed,
/// held without a certificate, takes that copy's place.
#[tokio::test(flavor = "multi_thread")]
async fn the_committed_frame_takes_a_copys_place_far_below_the_header() {
    let at = 200;
    let mut held = Held::at_cursor(CURSOR + 2 * PAST, &[at]);
    let sealed = held.frame(at).clone();
    held.frames[at as usize - 1] = sibling_of(&sealed, 0xA0);
    held.admit_all();
    let top = held.top();
    let (leader, voter, other) = held.counts(top);
    assert_eq!(
        (leader, voter, other.is_some()),
        (None, None, true),
        "uncommitted_copy_counted: another frame than the committed one is held at {at}"
    );
    held.ingest.admit(&held.filter, sealed, false);
    assert_eq!(
        held.counts(top),
        counted(top - CURSOR),
        "committed_copy_uncounted: GLOBAL's frame is held at {at}"
    );
}

/// A session boundary far below the shard's head: the successor's first
/// frame names its genesis, and the headers above are counted.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_opening_far_below_the_header_is_followed() {
    let at = 200;
    let mut held = Held::at_cursor(CURSOR + 2 * PAST, &[at]);
    for number in CURSOR + 1..=held.top() {
        held.admit(number);
        assert_eq!(
            held.counts(number),
            counted(number - CURSOR),
            "boundary_declined: the header of {number} over a session sealed at {at}"
        );
    }
}

/// The same frame naming another one than the sealed one as its parent: the
/// headers above are declined there, however far above.
#[tokio::test(flavor = "multi_thread")]
async fn a_sibling_far_below_the_header_is_declined() {
    let at = 200;
    let mut held = Held::at_cursor(CURSOR + 2 * PAST, &[at]);
    named_parent(&mut held.frames[at as usize], &[0x57; 32]);
    for number in CURSOR + 1..=held.top() {
        held.admit(number);
        let expected = if number > at {
            differs(at)
        } else {
            counted(number - CURSOR)
        };
        assert_eq!(
            held.counts(number),
            expected,
            "sibling_counted: the header of {number} over another frame at {at}"
        );
    }
}

/// A held frame that names no parent links to nothing below it, near the
/// cursor or far: the headers above it are not counted.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_frame_naming_no_parent_links_to_nothing() {
    let at = 100;
    let mut held = Held::at_cursor(CURSOR + 2 * PAST, &[]);
    named_parent(&mut held.frames[at as usize - 1], &[]);
    for number in CURSOR + 1..=held.top() {
        held.admit(number);
        if number > at {
            assert_eq!(
                held.counts(number),
                (None, None, Some(HeldMismatch::Unknown(at))),
                "parentless_copy_counted: the header of {number} over frame {at}"
            );
        }
    }
}

/// A frame of the chain this archive does not hold: the header is not
/// counted, and nothing is held against it, until the frame arrives.
#[tokio::test(flavor = "multi_thread")]
async fn a_chain_with_a_missing_frame_is_counted_once_it_arrives() {
    let missing = 100;
    let mut held = Held::at_cursor(CURSOR + 2 * PAST, &[]);
    for number in (CURSOR + 1..=held.top()).filter(|&number| number != missing) {
        held.admit(number);
    }
    let top = held.top();
    let without = held.counts(top);
    held.admit(missing);
    assert_eq!(
        [without, held.counts(top)],
        [(None, None, None), counted(top - CURSOR)],
        "hole_misread: without frame {missing}, then with it"
    );
}

/// What a voter remembers of a shard is bounded however its frames arrive,
/// here with every other one missing; once they are all held, or the record
/// is lost, each publish reads back a bounded number of copies until the
/// header is counted.
#[tokio::test(flavor = "multi_thread")]
async fn the_record_of_a_shard_far_above_its_cursor_is_bounded() {
    let top = CURSOR + FAR;
    let mut held = Held::at_cursor(top, &[]);
    let record = |held: &Held| {
        let bodies = held.ingest.held_bodies();
        let inner = bodies.lock();
        (
            inner.copies.get(&held.filter).map_or(0, BTreeMap::len),
            inner.folded.get(&held.filter).map_or(0, FoldedRuns::len),
        )
    };
    let copies = MAX_BUFFERED_FRAMES_PER_SHARD + MAX_HELD_COPIES_PER_SHARD;
    for number in (CURSOR + 1..=top).filter(|number| number % 2 == 0) {
        held.admit(number);
    }
    assert_eq!(
        record(&held),
        (copies, MAX_FOLDED_RUNS_PER_SHARD),
        "record_unbounded: copies and runs with every other frame missing"
    );
    for number in (CURSOR + 1..=top).filter(|number| number % 2 == 1) {
        held.admit(number);
    }
    let lost = top - CURSOR - copies as u64;
    let publishes = lost.div_ceil(MAX_COPIES_READ_PER_PUBLISH as u64);
    for forgotten in [false, true] {
        if forgotten {
            held.ingest.held_bodies().lock().folded.clear();
            assert_eq!(
                held.ingest
                    .held_bodies()
                    .unrecorded(&held.filter, CURSOR, top)
                    .len(),
                MAX_COPIES_READ_PER_PUBLISH,
                "reads_unbounded: copies read back by one publish"
            );
            assert_eq!(held.counts(top).1, None, "a chain off the record");
        }
        let taken = (0..=publishes).find(|_| {
            let rides = held.counts(top) == counted(top - CURSOR);
            if !rides {
                held.ingest
                    .holds_bodies_through(&held.filter, top, false)
                    .unwrap();
            }
            rides
        });
        assert!(
            taken.is_some(),
            "record_not_rebuilt: {:?} after {publishes} publishes, lost {forgotten}",
            held.counts(top)
        );
        assert_eq!(record(&held), (copies, 1), "one run links the chain");
    }
}

/// While a check reads GLOBAL's records for the link its header names,
/// ingest moves the cursor and publishes: the voter counts the frames from
/// the cursor its answer was found over, not from the one before.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_answers_over_the_run_it_read_last() {
    use quil_types::consensus::{self, CommitteeHandoffPolicy, LegacyHistory};
    struct NoPolicy;
    impl Drop for NoPolicy {
        fn drop(&mut self) {
            consensus::set_committee_handoff_policy(None);
        }
    }
    let _restore = NoPolicy;
    consensus::set_committee_handoff_policy(Some(CommitteeHandoffPolicy {
        activation_frame: 0,
        chain_id: [7; 32],
        legacy_history: LegacyHistory::Migrate,
        membership_boundary_frame: 0,
        first_session_boundary_frame: 0,
    }));
    let (moved, top) = (10, 20);
    let mut held = Held::at_cursor(top + 1, &[moved, top]);
    for number in CURSOR + 1..=top {
        held.admit(number);
    }
    // A session's first header, empty: nobody holds a body naming its link.
    let need = ShardBodyNeed {
        empty: true,
        ..header_need(held.frame(top + 1).header.as_ref().unwrap(), true)
    };
    let bodies = held.ingest.held_bodies();
    assert_eq!(
        bodies.held_for_vote(&need),
        Some(top + 1 - CURSOR),
        "premise: counted from the first cursor"
    );
    let publish = {
        let (bodies, filter) = (bodies.clone(), held.filter.clone());
        let global = held.global.clone();
        let cursor = (moved, CursorId::Known(identity_of(held.frame(moved))));
        move || {
            // The records were read again, so the opening at the new cursor
            // is not published yet, and the check asks the records for it.
            bodies.note_sequencing(&global, 1, true);
            bodies.publish(&filter, cursor, top, None, Vec::new());
        }
    };
    bodies.lock().before_reread = Some(Box::new(publish));
    let voted = bodies.held_for_vote(&need);
    assert!(
        bodies.lock().before_reread.is_none(),
        "premise: the record was read twice"
    );
    assert_eq!(
        voted,
        Some(top + 1 - moved),
        "stale_run_counted: frames above the cursor published during the check"
    );
}

/// Certified headers of frames held far below the shard's head, inside a
/// folded run: a voter does not know them until it asks, then counts each,
/// several of one shard at once, and still the head. Another frame's header
/// there is told apart, and a replaced copy is seen.
#[tokio::test(flavor = "multi_thread")]
async fn a_header_inside_a_folded_run_is_counted_once_a_vote_asks() {
    let inside = [CURSOR + PAST, CURSOR + 2 * PAST];
    let mut held = Held::at_cursor(CURSOR + FAR, &[]);
    held.admit_all();
    let top = held.top();
    let runs = |held: &Held| held.ingest.held_bodies().lock().folded[&held.filter].len();
    for at in inside {
        assert_eq!(
            held.counts(at),
            (None, None, Some(HeldMismatch::Unknown(at))),
            "premise: inside a run"
        );
        let asked = held.ingest.ask_for_vote(&held.filter, at, false).unwrap();
        assert_eq!(asked, 0, "every body is held");
    }
    for at in [inside[0], inside[1], top] {
        assert_eq!(
            held.counts(at),
            counted(at - CURSOR),
            "asked_header_unknown: the header of {at}, held inside a folded run"
        );
    }
    assert_eq!(runs(&held), 1, "the run stays whole");
    let at = inside[0];
    let sibling = sibling_of(held.frame(at), 0xA0);
    assert_eq!(
        counts(&held.ingest, &sibling),
        differs(at),
        "another_frame_counted: the header of another frame {at}"
    );
    held.ingest.admit(&held.filter, sibling, true);
    assert_eq!(
        [held.counts(at), held.counts(inside[1]), held.counts(top)],
        [differs(at); 3],
        "replaced_copy_unseen: another frame is held at {at}"
    );
}

/// The same over another frame than the one GLOBAL committed at the cursor:
/// asked for or not, no header of the chain is counted.
#[tokio::test(flavor = "multi_thread")]
async fn a_header_inside_a_run_over_another_cursor_frame_is_declined() {
    let at = CURSOR + PAST;
    let mut held = Held::at_cursor(CURSOR + FAR, &[]);
    named_parent(&mut held.frames[CURSOR as usize], &[0x57; 32]);
    held.admit_all();
    held.ingest.ask_for_vote(&held.filter, at, false).unwrap();
    assert_eq!(
        held.counts(at),
        differs(CURSOR + 1),
        "unlinked_chain_counted: the header of {at}, asked for inside a run"
    );
}

/// No frame arrives for the shard and no vote asks: a header the leader
/// could not tell of is looked into on the retry pass, and proposed once
/// the record is whole.
#[tokio::test(flavor = "multi_thread")]
async fn an_idle_shard_a_leader_cannot_tell_of_is_looked_into() {
    let mut held = Held::at_cursor(CURSOR + PAST + 10, &[]);
    held.admit_all();
    let (top, filter) = (held.top(), held.filter.clone());
    held.ingest.held_bodies().lock().folded.clear();
    let bodies = held.ingest.held_bodies();
    let need = header_need(held.frame(top).header.as_ref().unwrap(), false);
    assert_eq!(
        bodies.frames_held_for(&need),
        None,
        "premise: off the record"
    );
    held.ingest.look_into_wanted();
    assert_eq!(
        bodies.frames_held_for(&need),
        Some(top - CURSOR),
        "idle_shard_unwanted: the header stays held back"
    );
    assert!(
        !bodies.lock().wanted.contains_key(&filter),
        "a header that can be proposed is wanted no more"
    );
}

/// No vote asks and no newer frame arrives: a header the leader wants whose
/// frame lies inside a folded run is settled by the next look into the
/// headers it wants, several of one shard one look after the other.
#[tokio::test(flavor = "multi_thread")]
async fn a_leaders_header_inside_a_folded_run_is_counted_once_looked_into() {
    let inside = [CURSOR + PAST, CURSOR + 2 * PAST];
    let mut held = Held::at_cursor(CURSOR + FAR, &[]);
    held.admit_all();
    let bodies = held.ingest.held_bodies();
    for at in inside {
        let need = header_need(held.frame(at).header.as_ref().unwrap(), false);
        assert_eq!(
            bodies.other_copy(&need),
            Some(HeldMismatch::Unknown(at)),
            "premise: inside a run"
        );
        assert_eq!(bodies.frames_held_for(&need), None, "premise: not counted");
        held.ingest.look_into_wanted();
        assert_eq!(
            bodies.frames_held_for(&need),
            Some(at - CURSOR),
            "wanted_header_unknown: the header of {at}, looked into inside a folded run"
        );
        assert!(
            !bodies.lock().wanted.contains_key(&held.filter),
            "a header that can be proposed is wanted no more"
        );
    }
    assert_eq!(
        bodies.lock().folded[&held.filter].len(),
        1,
        "the run stays whole"
    );
}

/// At the bound of folded runs nothing is read back, as that would only
/// forget another run. Once the cursor passes runs it is, and the header
/// above them is counted.
#[tokio::test(flavor = "multi_thread")]
async fn reading_back_resumes_once_the_cursor_passes_runs() {
    let first = CURSOR + MAX_BUFFERED_FRAMES_PER_SHARD as u64 + 1;
    // Frames that link to nothing, a run each, more than are remembered;
    // the shard's chain goes on above them.
    let apart = first + MAX_FOLDED_RUNS_PER_SHARD as u64 + 10;
    let top = apart + (MAX_HELD_COPIES_PER_SHARD + MAX_COPIES_READ_PER_PUBLISH) as u64 + 40;
    let mut held = Held::at_cursor(top, &[]);
    for number in CURSOR + 1..=apart {
        named_parent(&mut held.frames[number as usize - 1], &[0x57; 32]);
    }
    for number in CURSOR + 1..=top {
        let frame = held.frame(number).clone();
        held.ingest.admit_frames(&held.filter, frame, true);
    }
    let (bodies, filter) = (held.ingest.held_bodies(), held.filter.clone());
    let publish = |held: &mut Held| {
        held.ingest
            .holds_bodies_through(&held.filter, top, false)
            .unwrap()
    };
    let lowest_lost = first + MAX_FOLDED_RUNS_PER_SHARD as u64;
    let on_record = |number| {
        let inner = bodies.lock();
        inner.held_copies(&filter).at(number).is_some()
    };
    for _ in 0..3 {
        assert!(publish(&mut held), "premise: every body is held");
    }
    assert!(
        on_record(lowest_lost - 1) && !on_record(lowest_lost),
        "premise: at the bound, the farthest runs are forgotten and not read back"
    );
    // Past one run: one more fits.
    assert!(held
        .ingest
        .materialize_through(&held.filter, first)
        .unwrap());
    publish(&mut held);
    assert!(
        on_record(lowest_lost),
        "reads_not_resumed: frame {lowest_lost} after the cursor passed a run"
    );
    assert!(held
        .ingest
        .materialize_through(&held.filter, apart)
        .unwrap());
    let lost = top - apart - MAX_HELD_COPIES_PER_SHARD as u64;
    let publishes = lost.div_ceil(MAX_COPIES_READ_PER_PUBLISH as u64) + 1;
    for _ in 0..publishes {
        publish(&mut held);
    }
    assert_eq!(
        held.counts(top),
        counted(top - apart),
        "reads_not_resumed: the head's header after the cursor passed every run, {publishes} publishes"
    );
}

/// The cursor moves into a folded run: what is left of it still links the
/// head to the cursor, at once, and no copy is read back for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_cursor_inside_a_folded_run_keeps_the_run_above_it() {
    let mut held = Held::at_cursor(CURSOR + FAR, &[]);
    held.admit_all();
    let (top, filter) = (held.top(), held.filter.clone());
    let cursor = CURSOR + PAST;
    let bodies = held.ingest.held_bodies();
    let run = |number| bodies.lock().folded[&filter].holding(number);
    let last = top - MAX_HELD_COPIES_PER_SHARD as u64;
    assert_eq!(
        run(cursor).map(|(last, run)| (run.first < cursor, last)),
        Some((true, last)),
        "premise: the cursor's next place is inside the run"
    );
    assert!(held.ingest.materialize_through(&filter, cursor).unwrap());
    assert_eq!(
        held.counts(top),
        counted(top - cursor),
        "cut_run_lost: the head's header right after the cursor moved into the run"
    );
    assert_eq!(
        run(cursor + 1).map(|(last, run)| (run.first, last)),
        Some((cursor + 1, last))
    );
    assert!(run(cursor).is_none());
    assert_eq!(
        bodies.unrecorded(&filter, cursor, top),
        Vec::<u64>::new(),
        "every copy above the cursor is on record"
    );
}
