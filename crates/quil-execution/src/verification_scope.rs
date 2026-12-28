//! What a private execution of unfinalized frames allows its proof
//! verifications.
//!
//! Its proofs are verified before it captures a view, so no snapshot is held
//! for their hours. Only an operation whose source an earlier frame of the
//! chain creates is still unverified when the chain executes. Such a
//! verification must hold the captured view until its own deadline
//! ([`ExecutionView::hold`]), and one that does not fit the view's window is
//! never run under it: it is left to the owner, which drops the view,
//! verifies it ([`VerificationScope::verify_residual`]) and executes again.
//!
//! The scope is thread state: a pre-pass copies it to its lanes. Without one
//! (canonical and GLOBAL execution) nothing here applies.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use quil_forest::{execution_clock, ExecutionView, HoldDenied, ViewHold};
use quil_types::error::{QuilError, Result};
use tracing::{info, warn};

use crate::token_intrinsic::proof_unanswered;

type VerdictKey = [u8; 32];

/// Verdicts some pin keeps, and how many pins do.
static PINNED: Mutex<Option<HashMap<VerdictKey, (bool, usize)>>> = Mutex::new(None);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

/// Keeps the verdicts of one chain while it is prepared. The process-wide
/// verdict cache is bounded and shared by every shard, so it may evict the
/// first frame's verdicts, hours of work, before the chain executes.
#[derive(Default)]
pub struct VerdictPin {
    keys: Mutex<HashSet<VerdictKey>>,
}

impl VerdictPin {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Verdicts kept.
    pub fn len(&self) -> usize {
        lock(&self.keys).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn keep(&self, key: VerdictKey, accepted: bool) {
        if lock(&self.keys).insert(key) {
            lock(&PINNED)
                .get_or_insert_default()
                .entry(key)
                .or_insert((accepted, 0))
                .1 += 1;
        }
    }
}

impl Drop for VerdictPin {
    fn drop(&mut self) {
        let mut pinned = lock(&PINNED);
        let Some(pinned) = pinned.as_mut() else {
            return;
        };
        for key in lock(&self.keys).drain() {
            if let Some((_, pins)) = pinned.get_mut(&key) {
                *pins -= 1;
                if *pins == 0 {
                    pinned.remove(&key);
                }
            }
        }
    }
}

/// The verdict a pin keeps for `key`.
pub(crate) fn pinned_verdict(key: &VerdictKey) -> Option<bool> {
    lock(&PINNED)
        .as_ref()?
        .get(key)
        .map(|(accepted, _)| *accepted)
}

/// A verification that did not fit under the view.
pub(crate) struct ResidualOperation {
    pub(crate) key: VerdictKey,
    /// The worker's admission slots.
    pub(crate) lanes: usize,
    /// Verify it now; the error says why that gave no verdict.
    pub(crate) verify: Box<dyn Fn() -> Result<()> + Send + Sync>,
}

#[derive(Default)]
struct Residual {
    keys: HashSet<VerdictKey>,
    operations: Vec<ResidualOperation>,
    denied: Option<HoldDenied>,
}

struct UnderView {
    view: ExecutionView,
    window: Duration,
    residual: Mutex<Residual>,
}

/// A pre-pass reports its progress at most this often, and warns once past
/// [`PREPASS_OVERRUN`].
const PREPASS_REPORT: Duration = Duration::from_secs(60);
const PREPASS_OVERRUN: Duration = Duration::from_secs(1_800);

struct Reported {
    last: Instant,
    warned: bool,
}

/// The verifications of one chain, before its view or under it.
pub struct VerificationScope {
    pin: Arc<VerdictPin>,
    under: Option<UnderView>,
    started: Instant,
    reported: Mutex<Reported>,
    verified: AtomicUsize,
}

thread_local! {
    static CURRENT: RefCell<Option<Arc<VerificationScope>>> = const { RefCell::new(None) };
}

/// Restores the thread's outer scope.
pub struct EnteredScope(Option<Arc<VerificationScope>>);

impl Drop for EnteredScope {
    fn drop(&mut self) {
        CURRENT.set(self.0.take());
    }
}

/// What verifying a chain's residual operations came to.
#[derive(Debug, Default)]
pub struct ResidualVerified {
    pub operations: usize,
    pub verified: usize,
    /// Why one gave no verdict: the first that merely got no answer
    /// ([`proof_unanswered`]), else the first error.
    pub failure: Option<QuilError>,
}

impl VerificationScope {
    fn new(pin: &Arc<VerdictPin>, under: Option<UnderView>) -> Arc<Self> {
        let started = execution_clock();
        Arc::new(Self {
            pin: pin.clone(),
            under,
            started,
            reported: Mutex::new(Reported {
                last: started,
                warned: false,
            }),
            verified: AtomicUsize::new(0),
        })
    }

    /// Verifications before the chain's view is captured: unbounded, their
    /// verdicts kept by `pin`.
    pub fn before_view(pin: &Arc<VerdictPin>) -> Arc<Self> {
        Self::new(pin, None)
    }

    /// Verifications under `view`, which they may hold for `window` in all.
    pub fn under_view(pin: &Arc<VerdictPin>, view: ExecutionView, window: Duration) -> Arc<Self> {
        Self::new(
            pin,
            Some(UnderView {
                view,
                window,
                residual: Mutex::default(),
            }),
        )
    }

    /// Make this the calling thread's scope until the guard ends.
    pub fn enter(self: &Arc<Self>) -> EnteredScope {
        EnteredScope(CURRENT.replace(Some(self.clone())))
    }

    pub(crate) fn current() -> Option<Arc<Self>> {
        CURRENT.with_borrow(Clone::clone)
    }

    /// Verdicts computed by worker verifications in this scope.
    pub fn verified(&self) -> usize {
        self.verified.load(Ordering::Relaxed)
    }

    /// Whether these verifications hold a captured view.
    pub(crate) fn is_under_view(&self) -> bool {
        self.under.is_some()
    }

    /// The single admission of a verification under the view: hold the view
    /// until `deadline`, or refuse. No hold is needed before the view.
    pub(crate) fn hold(
        &self,
        deadline: Instant,
    ) -> std::result::Result<Option<ViewHold>, HoldDenied> {
        self.under
            .as_ref()
            .map(|under| under.view.hold(deadline, under.window))
            .transpose()
    }

    /// Whether `operations` verifications, `lanes` at once and each at most
    /// `longest`, all fit in what is left of the view's window.
    pub(crate) fn fits(&self, operations: usize, lanes: usize, longest: Duration) -> bool {
        let Some(under) = &self.under else {
            return true;
        };
        let rounds = operations.div_ceil(lanes.max(1)) as u32;
        let left = under.view.hold_window_left(under.window);
        longest.saturating_mul(rounds) <= left
    }

    /// Leave `operation` to the owner. Never one this chain has a verdict of.
    pub(crate) fn leave(&self, operation: ResidualOperation, denied: HoldDenied) {
        if let Some(under) = &self.under {
            let mut residual = lock(&under.residual);
            residual.denied.get_or_insert(denied);
            if residual.keys.insert(operation.key) {
                residual.operations.push(operation);
            }
        }
    }

    pub(crate) fn keep(&self, key: VerdictKey, accepted: bool, computed: bool) {
        self.pin.keep(key, accepted);
        if !computed {
            return;
        }
        let verified = self.verified.fetch_add(1, Ordering::Relaxed) + 1;
        if self.under.is_some() {
            return;
        }
        let now = execution_clock();
        let mut reported = lock(&self.reported);
        if now.saturating_duration_since(reported.last) < PREPASS_REPORT {
            return;
        }
        reported.last = now;
        let secs = now.saturating_duration_since(self.started).as_secs();
        if secs >= PREPASS_OVERRUN.as_secs() && !reported.warned {
            reported.warned = true;
            warn!(
                verified,
                pinned = self.pin.len(),
                secs,
                action = "the next proposal over this chain waits for it; if this repeats, check \
                          this node's CPU and proofWorker settings",
                "verifying an unfinalized chain's proofs runs long"
            );
        } else {
            info!(
                verified,
                pinned = self.pin.len(),
                secs,
                "verifying an unfinalized chain's proofs"
            );
        }
    }

    /// Operations left to the owner so far.
    pub fn residual(&self) -> usize {
        self.under
            .as_ref()
            .map_or(0, |under| lock(&under.residual).operations.len())
    }

    /// Verify the operations left, with no view held, keeping their verdicts.
    /// None is started once `stop` returns true.
    pub fn verify_residual(&self, stop: &(dyn Fn() -> bool + Sync)) -> ResidualVerified {
        let operations = self.under.as_ref().map_or_else(Vec::new, |under| {
            std::mem::take(&mut lock(&under.residual).operations)
        });
        let lanes = operations.iter().map(|o| o.lanes).max().unwrap_or(0);
        let scope = Self::before_view(&self.pin);
        let (next, verified) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let failure = Mutex::new(None);
        std::thread::scope(|threads| {
            for lane in 0..lanes.clamp(0, operations.len()) {
                std::thread::Builder::new()
                    .name(format!("residual-{lane}"))
                    .spawn_scoped(threads, || {
                        let _entered = scope.enter();
                        while !stop() {
                            let index = next.fetch_add(1, Ordering::Relaxed);
                            let Some(operation) = operations.get(index) else {
                                break;
                            };
                            let Err(error) = (operation.verify)() else {
                                verified.fetch_add(1, Ordering::Relaxed);
                                continue;
                            };
                            let mut failure = lock(&failure);
                            let known = failure.as_ref().map(proof_unanswered);
                            if known.is_none_or(|known| !known && proof_unanswered(&error)) {
                                *failure = Some(error);
                            }
                        }
                    })
                    .expect("spawn a residual verification thread");
            }
        });
        ResidualVerified {
            operations: operations.len(),
            verified: verified.into_inner(),
            failure: failure.into_inner().unwrap_or_else(|p| p.into_inner()),
        }
    }
}

/// Fails once the calling thread's private execution has left a verification
/// to its owner: executing on would only repeat state work.
pub fn ensure_no_residual() -> Result<()> {
    let Some(scope) = VerificationScope::current() else {
        return Ok(());
    };
    match scope.residual() {
        0 => Ok(()),
        left => Err(residual_error(left)),
    }
}

pub(crate) fn residual_error(left: usize) -> QuilError {
    QuilError::ExecutionUnavailable(format!(
        "residual verification beyond the hold budget: {left} operations"
    ))
}
