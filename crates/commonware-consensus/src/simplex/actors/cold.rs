//! QUILIBRIUM: the cold-start gate.
//!
//! A seat whose journal may lack votes it signed (it moved hosts, or its
//! journal was lost or rolled back; the host decides) does not know which
//! views its key already signed in. Signing again there can sign a second
//! proposal, or a finalize beside a nullify, for one view. A cold seat therefore signs
//! nothing (no proposal, notarize, nullify or finalize) until it fixes a
//! bound `M` its previous host cannot have voted above, then nullifies only
//! from `M` and votes normally only above it.
//!
//! The evidence is votes: a verified vote names its signer's current view.
//! The batcher taps every verified vote before its future-view filter
//! ([`Tap`]), so a seat that lags still hears them. A vote claiming view `x`
//! counts only if `x <= C + 1`, where `C` is the highest view this seat holds
//! a certificate of: a real view `x` needs a certificate of `x - 1`, so one
//! faulty member cannot raise `M` or mute the seat. After the window `W`
//! (every running member re-sends its current vote within it) the seat
//! releases at `M = max(highest counted claim, C)`, unless at least `f + 1`
//! members claim views above `C + 1`: one of them is correct and holds
//! certificates this seat has not fetched yet, so it holds until `C` rises.
//!
//! A seat that counted no claim at all (every member started cold, or none
//! was heard) has no bound from the other members; it releases at `C` and
//! warns once, naming what to check.
//!
//! The window runs on the process's monotonic clock alone: setting the wall
//! clock forward or back neither shortens nor lengthens it. (A host that
//! reads a previous host's record as recent must age it on a clock no one
//! sets, as the vote ledger does on the boot clock.) Once released, the gate
//! settles when the seat's journal durably holds a nullification or
//! finalization above `M` ([`ColdStart::on_settle`]), and the host keeps
//! `M`. A restart from that journal resumes above `M`, but the views at or
//! below it the journal holds (certificates the gate took, without the
//! seat's vote) are still live until finalization moves past them: the host
//! starts it with the same refusal at `M` and no window ([`Gate::settled`]).

use crate::types::{Participant, View};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, PoisonError,
    },
    time::{Duration, Instant, SystemTime},
};
use tracing::{info, warn};

/// The most claimed views kept per signer; past it the lowest goes. A
/// correct member's views only rise, so its countable claim stays; a faulty
/// one can only crowd out its own.
const CLAIMS_PER_SIGNER: usize = 64;

/// How often a held gate checks again when no message arrives.
const HOLD_POLL: Duration = Duration::from_secs(1);

/// The views each member was heard voting in, from verified votes, shared
/// by the batcher (writer) and the voter (reader) while a gate is closed.
#[derive(Default)]
pub struct Tap {
    open: AtomicBool,
    claims: Mutex<BTreeMap<u32, BTreeSet<u64>>>,
}

impl Tap {
    /// A tap that records from the start (the gate decides after replay
    /// whether it is needed).
    pub(crate) fn opened() -> Self {
        Self {
            open: AtomicBool::new(true),
            claims: Mutex::default(),
        }
    }

    fn claims(&self) -> std::sync::MutexGuard<'_, BTreeMap<u32, BTreeSet<u64>>> {
        self.claims.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the batcher still records votes.
    pub(crate) fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }

    /// Stops recording and drops what was recorded.
    pub(crate) fn close(&self) {
        self.open.store(false, Ordering::Release);
        self.claims().clear();
    }

    /// Whether `signer`'s vote in `view` is already recorded, so the batcher
    /// need not verify it again.
    pub(crate) fn has(&self, signer: Participant, view: View) -> bool {
        self.claims()
            .get(&signer.get())
            .is_some_and(|views| views.contains(&view.get()))
    }

    /// Records a verified vote of `signer` in `view`.
    pub(crate) fn record(&self, signer: Participant, view: View) {
        if !self.is_open() {
            return;
        }
        let mut claims = self.claims();
        let views = claims.entry(signer.get()).or_default();
        views.insert(view.get());
        while views.len() > CLAIMS_PER_SIGNER {
            views.pop_first();
        }
    }

    /// Per signer: its highest claim, and its highest claim at or below `cap`.
    fn read(&self, cap: u64) -> Vec<(u64, Option<u64>)> {
        self.claims()
            .values()
            .filter_map(|views| {
                let highest = *views.last()?;
                Some((highest, views.range(..=cap).next_back().copied()))
            })
            .collect()
    }
}

/// Where a cold seat's gate released, reported once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    /// `M`: the seat nullifies from this view and votes normally above it.
    pub bound: View,
    /// The highest view any member's vote claimed, counted or not.
    pub claimed: View,
    /// `C`: the highest view the seat held a certificate of.
    pub certified: View,
    /// The seat's last finalized view when it started.
    pub floor: View,
    /// Members whose claim at or below `C + 1` counted.
    pub counted: usize,
    /// From the start to the release.
    pub waited: Duration,
    /// How long `f + 1` members' higher claims held it past the window.
    pub held: Option<Duration>,
    /// No member's claim counted: the seat has no bound from the others and
    /// warned (every member may have started cold).
    pub uncounted: bool,
}

/// Observes a gate's release (tests and operator views).
pub type OnRelease = Arc<dyn Fn(&Release) + Send + Sync>;

/// Called once when a released gate settles, with the view of the durable
/// certificate above the release bound and that bound `M`, which the host
/// keeps for later starts of the seat from this journal (see the module
/// docs).
pub type OnSettle = Arc<dyn Fn(View, View) + Send + Sync>;

/// What the engine asks of a seat whose journal may lack votes it signed.
#[derive(Clone)]
pub struct ColdStart {
    /// `W`: how long a cold seat signs nothing, so that every running member
    /// sends its current vote at least once (certification timeout plus
    /// timeout retry plus fetch timeout).
    pub window: Duration,
    pub on_release: Option<OnRelease>,
    /// The host's record that the seat started cold may go: its journal
    /// durably holds a certificate above the release bound.
    pub on_settle: Option<OnSettle>,
}

/// One cold seat's gate (see the module docs).
pub(crate) struct Gate {
    tap: Arc<Tap>,
    /// Monotonic: setting the wall clock cannot move the window's end.
    since: Instant,
    window: Duration,
    floor: View,
    /// `f + 1`: that many members claiming above `C + 1` hold the release.
    hold_at: usize,
    partition: String,
    held_from: Option<Instant>,
    release: Option<Release>,
    on_release: Option<OnRelease>,
    on_settle: Option<OnSettle>,
    /// A nullification or finalization above the bound, appended to the
    /// journal and settled once the journal syncs.
    settle_at: Option<View>,
    settled: bool,
}

impl Gate {
    /// A gate that starts closed now.
    pub(crate) fn new(
        cold: &ColdStart,
        tap: Arc<Tap>,
        floor: View,
        members: usize,
        partition: String,
    ) -> Self {
        let hold_at = members.saturating_sub(1) / 3 + 1;
        info!(
            partition,
            floor = floor.get(),
            window_ms = cold.window.as_millis() as u64,
            hold_at,
            "cold start: this seat's journal may lack votes it signed, so it signs no vote for \
             the window and then only above the views other members' votes show; expected \
             wait: the window"
        );
        Self {
            tap,
            since: Instant::now(),
            window: cold.window,
            floor,
            hold_at,
            partition,
            held_from: None,
            release: None,
            on_release: cold.on_release.clone(),
            on_settle: cold.on_settle.clone(),
            settle_at: None,
            settled: false,
        }
    }

    /// The gate of a start from a journal whose cold start settled at
    /// `bound` (the host kept it): released and settled there, with no
    /// window. Views at or below `bound` stay refused (a nullify only at
    /// it), as when it released: the journal may hold their certificates
    /// without the vote a previous host signed there. They stop mattering
    /// once finalization moves past them.
    pub(crate) fn settled(tap: Arc<Tap>, bound: View, floor: View, partition: String) -> Self {
        tap.close();
        info!(
            partition,
            bound = bound.get(),
            floor = floor.get(),
            "cold start kept: this seat's journal holds a settled cold start, so it votes at \
             once, but signs nothing at or below its release bound (a nullify only at it), \
             where a host before it may have voted; ends as finalization passes the bound"
        );
        Self {
            tap,
            since: Instant::now(),
            window: Duration::ZERO,
            floor,
            hold_at: 0,
            partition,
            held_from: None,
            release: Some(Release {
                bound,
                claimed: bound,
                certified: bound,
                floor,
                counted: 0,
                waited: Duration::ZERO,
                held: None,
                uncounted: false,
            }),
            on_release: None,
            on_settle: None,
            settle_at: None,
            settled: true,
        }
    }

    /// The journal received a nullification or finalization of `view`
    /// (durable once the iteration's sync completes; see [`Self::settle`]).
    pub(crate) fn durable_certificate(&mut self, view: View) {
        let above = self
            .release
            .as_ref()
            .is_some_and(|release| view > release.bound);
        if above && !self.settled && self.settle_at.is_none() {
            self.settle_at = Some(view);
        }
    }

    /// Settles the gate after the journal synced a certificate above the
    /// bound ([`Self::durable_certificate`]); once.
    pub(crate) fn settle(&mut self) {
        let Some(view) = self.settle_at.take() else {
            return;
        };
        if self.settled {
            return;
        }
        self.settled = true;
        let Some(bound) = self.release.as_ref().map(|release| release.bound) else {
            return;
        };
        info!(
            partition = self.partition,
            view = view.get(),
            bound = bound.get(),
            "cold start settled: this seat's journal holds a certificate above its release \
             bound, so a restart from it resumes above it and refuses the views up to it"
        );
        if let Some(on_settle) = &self.on_settle {
            on_settle(view, bound);
        }
    }

    /// When the voter should check the gate again instead of timing out
    /// `view`, or `None` once the gate lets `view` time out (a nullify is
    /// allowed there). A view below the bound only waits for certificates
    /// to move the seat on, so it polls rather than spin on a past deadline.
    pub(crate) fn next_check(
        &mut self,
        now: SystemTime,
        certified: View,
        view: View,
    ) -> Option<SystemTime> {
        match self.evaluate(certified) {
            Some(bound) if view >= bound => None,
            Some(_) => Some(now + HOLD_POLL),
            None => {
                let left = self.window_left();
                Some(now + if left.is_zero() { HOLD_POLL } else { left })
            }
        }
    }

    /// Whether the seat may sign a vote in `view` (`nullify`: a nullify,
    /// else a proposal, notarize or finalize).
    pub(crate) fn allows(&mut self, certified: View, view: View, nullify: bool) -> bool {
        self.evaluate(certified)
            .is_some_and(|bound| view > bound || (nullify && view == bound))
    }

    /// What is left of the window, on the monotonic clock.
    fn window_left(&self) -> Duration {
        self.window.saturating_sub(self.since.elapsed())
    }

    /// `M` once released; releases if the window passed and no hold
    /// applies.
    fn evaluate(&mut self, certified: View) -> Option<View> {
        if let Some(release) = &self.release {
            return Some(release.bound);
        }
        let waited = self.since.elapsed();
        if waited < self.window {
            return None;
        }
        let cap = certified.get().saturating_add(1);
        let claims = self.tap.read(cap);
        let above = claims.iter().filter(|(highest, _)| *highest > cap).count();
        if above >= self.hold_at {
            if self.held_from.is_none() {
                self.held_from = Some(Instant::now());
                warn!(
                    partition = self.partition,
                    certified = certified.get(),
                    members_above = above,
                    hold_at = self.hold_at,
                    "cold start held: members claim views above this seat's certificates, so \
                     it is still fetching them; it votes once it holds them (resolver fetch)"
                );
            }
            return None;
        }
        let counted: Vec<u64> = claims.iter().filter_map(|(_, counted)| *counted).collect();
        let claimed = claims
            .iter()
            .map(|(highest, _)| *highest)
            .max()
            .unwrap_or(0);
        let bound = counted
            .iter()
            .copied()
            .max()
            .unwrap_or(0)
            .max(certified.get());
        let release = Release {
            bound: View::new(bound),
            claimed: View::new(claimed),
            certified,
            floor: self.floor,
            counted: counted.len(),
            waited,
            held: self.held_from.map(|from| from.elapsed()),
            uncounted: counted.is_empty(),
        };
        if release.uncounted {
            warn!(
                partition = self.partition,
                release_view = bound,
                cap,
                floor = self.floor.get(),
                certified = certified.get(),
                "cold start released with no member's vote heard at or below the cap: every \
                 member may have started cold, and a finalize this seat's previous host signed \
                 above the floor may conflict with its nullify here; check the other members' \
                 finalized views above the floor"
            );
        } else {
            info!(
                partition = self.partition,
                bound,
                claimed,
                certified = certified.get(),
                counted = release.counted,
                waited_ms = release.waited.as_millis() as u64,
                held_ms = release.held.map(|held| held.as_millis() as u64),
                "cold start released: this seat nullifies from the bound and votes above it"
            );
        }
        self.tap.close();
        if let Some(on_release) = &self.on_release {
            on_release(&release);
        }
        self.release = Some(release);
        Some(View::new(bound))
    }
}
