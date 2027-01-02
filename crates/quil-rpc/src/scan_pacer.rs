//! Counts the wallet coin scans peers page here, and spreads out those of a
//! caller past its byte budget.
//!
//! Every page a caller takes advances one clock by the time its bytes take at
//! the refill rate. While that clock is no further ahead than the burst takes
//! to refill, pages are answered at once; past it, each waits. All of a
//! caller's scans advance the same clock, so parallel scans share one rate as
//! far as the next paragraph lets their pages wait.
//!
//! A page is never refused. A scan reads one snapshot that is released at a
//! fixed age, so a page waits at most its even share of what is left of that
//! age after the time the scan's own pages take: a scan slowed past the age
//! would start over and send everything twice. So scans too large to share the
//! rate within that age exceed it: at the default refill, one scan of the QUIL
//! shard's 36,669 coins takes about the hour a snapshot lives, and four at
//! once send about four times the refill. A page the pacer knows too little
//! about, or has no room for, is answered at once and counted.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use quil_config::{ScanPacing, DEFAULT_SCAN_BURST_BYTES, DEFAULT_SCAN_BYTES_PER_HOUR};
use quil_hypergraph::snapshot::SCAN_IDLE;
use quil_p2p::PeerId;
use quil_types::proto::{global, node};
use quil_types::store::scan_page_entries;
use tokio::time::Instant;
use tonic::{Response, Status};

use crate::archive_client::REQUEST_TIMEOUT;
use crate::node_service::COIN_READ_WAIT;
use crate::pqnoise_channel::PqConnectInfo;
use crate::rpc_traffic::{Caller, Traffic, MAX_CALLERS};

/// What a page's read is left of the time a forwarding node gives the page:
/// four times what a scan page is reported as slow for.
const READ_RESERVE: Duration = Duration::from_secs(4);

/// The longest wait before a page. A forwarding node gives a page
/// [`REQUEST_TIMEOUT`] from its request to the answer's headers, which also
/// holds the wait for a scan slot, and the read.
const MAX_PAUSE: Duration = Duration::from_secs(
    REQUEST_TIMEOUT.as_secs() - COIN_READ_WAIT.as_secs() - READ_RESERVE.as_secs(),
);

/// Of a snapshot's age, what no wait uses, so that one late slow page does
/// not cost the scan.
const AGE_RESERVE: Duration = Duration::from_secs(120);

/// Unfinished scans told apart per caller.
const MAX_SCANS: usize = 16;

/// A scan not paged for this long no longer counts as running.
const RUNNING: Duration = Duration::from_secs(60);

/// Ended scans kept for their body fetches, of all callers.
const MAX_ENDED: usize = MAX_CALLERS;

/// Finished scans whose durations are kept between two reads.
const MAX_DURATIONS: usize = 4096;

/// Offset of the coin count, a little-endian u64, in a coin root record.
const ROOT_COINS: std::ops::Range<usize> = 41..49;

type Id = [u8; 32];

/// A peer whose pages are counted.
#[derive(Clone)]
pub(crate) struct Visitor {
    caller: Caller,
    source: Option<IpAddr>,
}

impl Visitor {
    /// `None` for this node's own calls: its own wallet is never paced.
    pub(crate) fn of(extensions: &http::Extensions) -> Option<Self> {
        let connection = extensions.get::<PqConnectInfo>();
        if connection.is_some_and(|connection| connection.own) {
            return None;
        }
        let caller = Caller::of(extensions);
        let source = match caller {
            Caller::Unnamed => return None,
            Caller::Address(address) => Some(address),
            Caller::Peer(_) => connection
                .and_then(|connection| connection.source)
                .map(|source| source.to_canonical()),
        };
        Some(Self { caller, source })
    }
}

/// An unfinished scan. Times are since [`ScanPacer::epoch`].
struct Scan {
    serial: u64,
    snapshot: Id,
    /// The cursor of the last page asked for, and the one its answer gave.
    asked: Option<Id>,
    next: Option<Id>,
    /// Coins asked for in its last page, when that was a list without bodies.
    listed: Option<usize>,
    /// The cursor of the last page counted below: asked again, it is not
    /// counted twice.
    counted: Option<Id>,
    in_flight: usize,
    started: Duration,
    /// When the last page's wait ended.
    began: Duration,
    /// When it was last asked for or answered.
    used: Duration,
    /// When its snapshot is released, once known.
    ends: Option<Duration>,
    /// Coins of the snapshot, once known.
    total: Option<u64>,
    pages: u64,
    coins: u64,
    /// What its pages waited.
    waited: Duration,
    /// What they would have waited when nothing waits, on top of what the
    /// caller's earlier scans would have.
    owed: Duration,
    owed_before: Duration,
}

impl Scan {
    /// Nobody pages it any more: a page that would continue it is of a scan
    /// not known.
    fn forgotten(&self, now: Duration) -> bool {
        self.in_flight == 0 && now.saturating_sub(self.used) >= SCAN_IDLE
    }

    /// Whether a page of `entries` whole coins after `after` is of coins that
    /// the last list named, not the scan's next page.
    fn fetches(&self, after: Option<Id>, entries: usize, now: Duration) -> bool {
        self.listed.is_some_and(|listed| entries < listed)
            && self.next != after
            && !self.forgotten(now)
    }
}

/// A scan whose last page was a list, kept for the fetches of the bodies that
/// list named. It is none of its caller's open scans, so it takes no room
/// there and no wait follows it.
struct Ended {
    /// Coins asked for in that list.
    listed: usize,
    /// When it ended, or a body was last fetched for it.
    used: Duration,
}

impl Ended {
    fn forgotten(&self, now: Duration) -> bool {
        now.saturating_sub(self.used) >= SCAN_IDLE
    }
}

/// One caller.
struct Account {
    /// When the refill has paid for everything the caller took.
    clock: Duration,
    /// How much later the caller would have been at `used` had its pages
    /// waited; see [`Self::late`].
    owed: Duration,
    /// When a page was last asked for or answered.
    used: Duration,
    scans: Vec<Scan>,
    source: Option<IpAddr>,
    /// Since the last read: pages answered and their bytes, scans started,
    /// and whether a page was delayed.
    pages: u64,
    bytes: u64,
    started: u64,
    delayed: bool,
}

impl Account {
    /// How much later the caller would be at `now`: the time since its last
    /// page would have gone into the waits first.
    fn late(&self, now: Duration) -> Duration {
        self.owed.saturating_sub(now.saturating_sub(self.used))
    }

    /// The scan a page after `after` continues: one whose last answer ended
    /// there, else one that asked for this page before.
    fn find(&mut self, snapshot: &Id, after: Option<Id>, now: Duration) -> Option<&mut Scan> {
        let rank = |scan: &Scan| {
            if scan.snapshot != *snapshot || scan.forgotten(now) {
                None
            } else if scan.next == after && scan.in_flight == 0 {
                Some(0)
            } else if scan.asked == after {
                Some(1)
            } else {
                (scan.next == after).then_some(2)
            }
        };
        let best = (self.scans.iter().enumerate())
            .filter_map(|(index, scan)| Some((rank(scan)?, index)))
            .min()?;
        self.scans.get_mut(best.1)
    }

    fn running(&self, now: Duration) -> usize {
        self.scans
            .iter()
            .filter(|scan| scan.in_flight > 0 || now.saturating_sub(scan.used) < RUNNING)
            .count()
    }
}

/// What is counted between two reads, beside each [`Account`].
#[derive(Default)]
struct Counts {
    finished: u64,
    expired: u64,
    running_max: usize,
    durations: Vec<Duration>,
    duration_max: Duration,
    page_entries_max: usize,
    delayed_pages: u64,
    delayed_bytes: u64,
    delay: Duration,
    delay_max: Duration,
    unpaced_pages: u64,
    unfinished_pages: u64,
    one_page_scans: u64,
    body_pages: u64,
    omitted_bytes: u64,
}

impl Counts {
    /// `scan` ended before its last page.
    fn unfinished(&mut self, scan: &Scan) {
        self.unfinished_pages += scan.pages;
        self.one_page_scans += u64::from(scan.pages == 1);
    }
}

#[derive(Default)]
struct State {
    accounts: HashMap<Caller, Account>,
    /// By caller and snapshot.
    ended: HashMap<(Caller, Id), Ended>,
    serial: u64,
    counts: Counts,
}

impl State {
    /// Whether `turn`'s page is of coins that the last list of a scan that
    /// ended named.
    fn fetches_for_ended(&mut self, turn: &Turn, snapshot: &Id, now: Duration) -> bool {
        if turn.lists {
            return false;
        }
        let key = (turn.visitor.caller.clone(), *snapshot);
        let Some(ended) = (self.ended.get_mut(&key))
            .filter(|ended| turn.entries <= ended.listed && !ended.forgotten(now))
        else {
            return false;
        };
        ended.used = now;
        true
    }

    /// Forget scans nobody pages and callers with nothing left to remember.
    fn prune(&mut self, now: Duration) {
        self.ended.retain(|_, ended| !ended.forgotten(now));
        let counts = &mut self.counts;
        self.accounts.retain(|_, account| {
            account.scans.retain(|scan| {
                let forgotten = scan.forgotten(now);
                if forgotten {
                    counts.unfinished(scan);
                }
                !forgotten
            });
            account.pages > 0
                || !account.scans.is_empty()
                || account.clock > now + account.late(now)
        });
    }

    /// `visitor`'s account, opened if there is room.
    fn account(&mut self, visitor: &Visitor, now: Duration) -> Option<&mut Account> {
        if !self.accounts.contains_key(&visitor.caller) {
            if self.accounts.len() >= MAX_CALLERS {
                self.prune(now);
            }
            if self.accounts.len() >= MAX_CALLERS {
                return None;
            }
        }
        let account = self
            .accounts
            .entry(visitor.caller.clone())
            .or_insert(Account {
                clock: now,
                owed: Duration::ZERO,
                used: now,
                scans: Vec::new(),
                source: None,
                pages: 0,
                bytes: 0,
                started: 0,
                delayed: false,
            });
        account.source = visitor.source;
        Some(account)
    }
}

/// See the module documentation. One per peer listener.
pub struct ScanPacer {
    /// Pages wait; otherwise what they would have waited is only counted.
    waits: bool,
    /// How long the burst takes to refill.
    burst: Duration,
    bytes_per_sec: f64,
    epoch: Instant,
    state: Mutex<State>,
    /// Pages answered at once because the pacer itself failed.
    faults: AtomicU64,
}

impl ScanPacer {
    /// `None` when `mode` is off. A burst or refill of 0 is the default.
    pub fn new(mode: ScanPacing, burst_bytes: u64, bytes_per_hour: u64) -> Option<Arc<Self>> {
        let or_default = |bytes, default| if bytes == 0 { default } else { bytes };
        let burst_bytes = or_default(burst_bytes, DEFAULT_SCAN_BURST_BYTES);
        let bytes_per_hour = or_default(bytes_per_hour, DEFAULT_SCAN_BYTES_PER_HOUR);
        let waits = match mode {
            ScanPacing::Off => return None,
            ScanPacing::Count => false,
            ScanPacing::On => true,
        };
        let bytes_per_sec = bytes_per_hour as f64 / 3600.0;
        Some(Arc::new(Self {
            waits,
            burst: seconds(burst_bytes as f64 / bytes_per_sec),
            bytes_per_sec,
            epoch: Instant::now(),
            state: Mutex::default(),
            faults: AtomicU64::new(0),
        }))
    }

    /// Run a step of the pacer; its failure never fails the page.
    fn guarded<T>(&self, step: impl FnOnce() -> T) -> Option<T> {
        catch_unwind(AssertUnwindSafe(step))
            .inspect_err(|_| {
                self.faults.fetch_add(1, Ordering::Relaxed);
            })
            .ok()
    }

    /// Wait for the turn of the page `request` asks for. Call before the page
    /// takes a scan slot, and give the answer to [`Turn::answered`].
    pub(crate) async fn turn(
        self: &Arc<Self>,
        visitor: Visitor,
        request: &global::ListShardCoinsRequest,
    ) -> Turn {
        let mut turn = Turn {
            pacer: self.clone(),
            visitor,
            first: request.snapshot_id.is_empty(),
            after: request.after.as_slice().try_into().ok(),
            entries: scan_page_entries(request.max_coins),
            lists: request.omit_bodies,
            fetches: false,
            asked: self.epoch.elapsed(),
            scan: None,
            ends_known: false,
            pause: Duration::ZERO,
        };
        if let Ok(snapshot) = request.snapshot_id.as_slice().try_into() {
            self.guarded(|| self.admit(&mut turn, &snapshot));
        }
        if self.waits && !turn.pause.is_zero() {
            tokio::time::sleep(turn.pause).await;
            self.guarded(|| self.waited(&turn));
        }
        turn
    }

    /// Find the scan a page continues and set the page's wait.
    fn admit(&self, turn: &mut Turn, snapshot: &Id) {
        let now = turn.asked;
        let mut state = self.state.lock();
        let state = &mut *state;
        let pause = state
            .accounts
            .get_mut(&turn.visitor.caller)
            .and_then(|account| {
                let clock = account.clock;
                let late = account.late(now);
                account.used = now;
                let fetched = (account.scans.iter_mut()).find(|scan| {
                    !turn.lists
                        && scan.snapshot == *snapshot
                        && scan.fetches(turn.after, turn.entries, now)
                });
                if let Some(scan) = fetched {
                    // Counted apart and never held back; its bytes are charged.
                    scan.used = now;
                    turn.fetches = true;
                    account.owed = late;
                    return Some(Duration::ZERO);
                }
                let Some(scan) = account.find(snapshot, turn.after, now) else {
                    account.owed = late;
                    return None;
                };
                turn.scan = Some(scan.serial);
                turn.ends_known = scan.ends.is_some();
                let pause = self.pause(clock, scan, turn.entries, now);
                scan.in_flight += 1;
                scan.asked = turn.after;
                scan.began = now;
                scan.used = now;
                if let (false, Some(pause)) = (self.waits, pause) {
                    scan.owed += pause;
                }
                account.owed = late.max(scan.owed);
                pause
            });
        match pause {
            Some(pause) => turn.pause = pause,
            // An open scan's page is that scan's, whatever ended before.
            None if turn.scan.is_none() && state.fetches_for_ended(turn, snapshot, now) => {
                turn.fetches = true;
            }
            None => state.counts.unpaced_pages += 1,
        }
    }

    /// The wait before `scan`'s next page of up to `entries` coins, or `None`
    /// when the caller is past its budget but nothing tells how long the scan
    /// can wait.
    fn pause(
        &self,
        clock: Duration,
        scan: &Scan,
        entries: usize,
        now: Duration,
    ) -> Option<Duration> {
        let paid = clock.saturating_sub(self.burst);
        let wait = paid.saturating_sub(now + scan.owed);
        if wait.is_zero() {
            return Some(wait);
        }
        let ends = scan.ends?;
        let coins_left = scan
            .total?
            .checked_sub(scan.coins)
            .filter(|left| *left > 0)?;
        if scan.coins == 0 {
            return None;
        }
        let page = (scan.coins as f64 / scan.pages as f64).min(entries as f64);
        let pages_left = (coins_left as f64 / page).ceil();
        // The time a page takes from one request to the next without the wait.
        let mean = now
            .saturating_sub(scan.started + scan.waited)
            .div_f64(scan.pages as f64);
        let cycle = mean.max(now.saturating_sub(scan.began));
        let left = ends
            .saturating_sub(now + (scan.owed - scan.owed_before))
            .saturating_sub(AGE_RESERVE);
        let share = left.div_f64(pages_left).saturating_sub(cycle);
        Some(wait.min(share).min(MAX_PAUSE))
    }

    /// Record that `turn`'s page waited.
    fn waited(&self, turn: &Turn) {
        let now = self.epoch.elapsed();
        let mut state = self.state.lock();
        if let Some(scan) = turn.scan_in(&mut state) {
            scan.waited += now.saturating_sub(turn.asked);
            scan.began = now;
            scan.used = now;
        }
    }

    /// Advance `account`'s clock by `bytes` taken by a scan `owed` later than
    /// now. Debt past what any page would wait for, also one as late as the
    /// caller, is dropped.
    fn charge(&self, account: &mut Account, bytes: u64, now: Duration, owed: Duration) {
        let cost = seconds(bytes as f64 / self.bytes_per_sec);
        account.clock =
            (account.clock.max(now + owed) + cost).min(now + account.owed + self.burst + MAX_PAUSE);
    }

    /// Charge a legacy coin listing, which never waits, to the same budget.
    pub(crate) fn listed_legacy(&self, visitor: &Visitor, page: &global::ListLegacyCoinsResponse) {
        self.guarded(|| {
            let now = self.epoch.elapsed();
            let bytes = prost::Message::encoded_len(page) as u64;
            if let Some(account) = self.state.lock().account(visitor, now) {
                account.owed = account.late(now);
                account.used = now;
                let owed = account.owed;
                self.charge(account, bytes, now, owed);
            }
        });
    }

    /// What was counted since the last read, which starts every count anew,
    /// with what `traffic` saw the same callers do; `None` when nothing was
    /// counted. Read before `traffic` is.
    pub fn take(&self, traffic: &Traffic) -> Option<ScanReport> {
        let now = self.epoch.elapsed();
        let faults = self.faults.swap(0, Ordering::Relaxed);
        let mut state = self.state.lock();
        let mut callers = HashSet::new();
        let mut sources: HashMap<IpAddr, usize> = HashMap::new();
        let mut started = Vec::new();
        let mut bytes = Vec::new();
        let mut callers_delayed = 0;
        let mut most_started = (0, None);
        for (caller, account) in &mut state.accounts {
            if std::mem::take(&mut account.pages) == 0 {
                continue;
            }
            callers.insert(caller.clone());
            let starts = std::mem::take(&mut account.started);
            if let (true, Caller::Peer(peer)) = (starts > most_started.0, caller) {
                most_started = (starts, Some(*peer));
            }
            started.push(starts);
            bytes.push(std::mem::take(&mut account.bytes));
            callers_delayed += usize::from(std::mem::take(&mut account.delayed));
            if let Some(source) = account.source {
                *sources.entry(source).or_default() += 1;
            }
        }
        state.prune(now);
        let counts = std::mem::take(&mut state.counts);
        drop(state);
        let unpaced_pages = counts.unpaced_pages + faults;
        if callers.is_empty()
            && unpaced_pages == 0
            && counts.expired == 0
            && counts.unfinished_pages == 0
        {
            return None;
        }
        let (listing_legacy_coins, calling_other_methods) = traffic.also_calling(&callers);
        let mut durations = counts.durations;
        durations.sort_unstable();
        started.sort_unstable();
        bytes.sort_unstable();
        Some(ScanReport {
            pages_wait: self.waits,
            callers: callers.len(),
            scans_started: started.iter().sum(),
            scans_finished: counts.finished,
            scans_expired: counts.expired,
            scans_per_caller_p50: percentile(&started, 50),
            scans_per_caller_max: started.last().copied().unwrap_or_default(),
            scans_at_once_max: counts.running_max,
            bytes_per_caller_p50: percentile(&bytes, 50),
            bytes_per_caller_p90: percentile(&bytes, 90),
            bytes_per_caller_max: bytes.last().copied().unwrap_or_default(),
            scan_p50: percentile(&durations, 50),
            scan_p95: percentile(&durations, 95),
            scan_max: counts.duration_max,
            page_entries_max: counts.page_entries_max,
            callers_listing_legacy_coins: listing_legacy_coins,
            callers_of_other_methods: calling_other_methods,
            callers_sharing_an_address: sources.values().filter(|callers| **callers > 1).sum(),
            delayed_pages: counts.delayed_pages,
            delayed_bytes: counts.delayed_bytes,
            delay: counts.delay,
            delay_max: counts.delay_max,
            callers_delayed,
            unpaced_pages,
            unfinished_pages: counts.unfinished_pages,
            one_page_scans: counts.one_page_scans,
            body_pages: counts.body_pages,
            omitted_bytes: counts.omitted_bytes,
            busiest_starter: most_started.1,
        })
    }
}

/// A page's place with the pacer, from its request to its answer.
pub(crate) struct Turn {
    pacer: Arc<ScanPacer>,
    visitor: Visitor,
    /// The page starts a scan.
    first: bool,
    after: Option<Id>,
    entries: usize,
    /// The page leaves the bodies out.
    lists: bool,
    /// The page is of bodies for a list, of an open scan or an ended one: not
    /// a page of the scan.
    fetches: bool,
    asked: Duration,
    /// The [`Scan::serial`] it continues; `None` when it starts one or its
    /// scan is not known.
    scan: Option<u64>,
    ends_known: bool,
    pause: Duration,
}

impl Turn {
    fn scan_in<'a>(&self, state: &'a mut State) -> Option<&'a mut Scan> {
        let account = state.accounts.get_mut(&self.visitor.caller)?;
        let serial = self.scan?;
        (account.scans.iter_mut()).find(|scan| scan.serial == serial)
    }

    /// Count the page's answer, as sent: `omitted` bytes of it were left out.
    /// `remaining` is how long the snapshot it names can still be paged.
    pub(crate) fn answered(
        self,
        answer: &Result<Response<node::ListCoinsResponse>, Status>,
        omitted: u64,
        remaining: impl FnOnce(&Id) -> Option<Duration>,
    ) {
        let pacer = &self.pacer;
        let Ok(answer) = answer else {
            pacer.guarded(|| self.failed());
            return;
        };
        let answer = answer.get_ref();
        let Ok(snapshot) = answer.snapshot_id.as_slice().try_into() else {
            return;
        };
        let page = Page {
            snapshot,
            cursor: answer.cursor.as_slice().try_into().ok(),
            coins: answer.coins.len() as u64,
            total: (answer.root_record.get(ROOT_COINS))
                .and_then(|count| Some(u64::from_le_bytes(count.try_into().ok()?))),
            bytes: prost::Message::encoded_len(answer) as u64,
            omitted,
            has_more: answer.has_more,
        };
        self.served(page, remaining);
    }

    fn served(&self, page: Page, remaining: impl FnOnce(&Id) -> Option<Duration>) {
        let pacer = &self.pacer;
        let now = pacer.epoch.elapsed();
        let remaining = (page.has_more && !self.ends_known)
            .then(|| pacer.guarded(|| remaining(&page.snapshot)).flatten())
            .flatten();
        pacer.guarded(|| self.count(&page, remaining.map(|left| now + left), now));
    }

    /// A page of a scan whose snapshot is past its age failed for that.
    fn failed(&self) {
        let now = self.pacer.epoch.elapsed();
        let mut state = self.pacer.state.lock();
        let expired = self
            .scan_in(&mut state)
            .is_some_and(|scan| scan.ends.is_some_and(|ends| ends <= now));
        if expired {
            let State {
                accounts, counts, ..
            } = &mut *state;
            counts.expired += 1;
            if let Some(account) = accounts.get_mut(&self.visitor.caller) {
                account.scans.retain(|scan| {
                    let expired = Some(scan.serial) == self.scan;
                    if expired {
                        counts.unfinished(scan);
                    }
                    !expired
                });
            }
        }
    }

    fn count(&self, page: &Page, ends: Option<Duration>, now: Duration) {
        let mut state = self.pacer.state.lock();
        let state = &mut *state;
        state.serial += 1;
        let serial = state.serial;
        if state.account(&self.visitor, now).is_none() {
            // A scan's later page was counted when it was asked for.
            state.counts.unpaced_pages += u64::from(self.first || self.fetches);
            return;
        }
        let State {
            accounts,
            ended,
            counts,
            ..
        } = state;
        let Some(account) = accounts.get_mut(&self.visitor.caller) else {
            return;
        };
        account.pages += 1;
        account.bytes += page.bytes;
        let late = account.late(now);
        account.owed = if self.first {
            account.late(self.asked)
        } else {
            late
        };
        account.used = now;
        counts.omitted_bytes += page.omitted;
        if self.fetches {
            counts.body_pages += 1;
            let owed = account.owed;
            self.pacer.charge(account, page.bytes, now, owed);
            return;
        }
        counts.page_entries_max = counts.page_entries_max.max(self.entries);
        if !self.pause.is_zero() {
            counts.delayed_pages += 1;
            counts.delayed_bytes += page.bytes;
            counts.delay += self.pause;
            counts.delay_max = counts.delay_max.max(self.pause);
            account.delayed = true;
        }
        let mut current = self.scan;
        if self.first {
            account.started += 1;
            if account.scans.len() >= MAX_SCANS {
                let idle = (account.scans.iter().enumerate())
                    .filter(|(_, scan)| {
                        scan.in_flight == 0 && now.saturating_sub(scan.used) >= RUNNING
                    })
                    .min_by_key(|(_, scan)| scan.used)
                    .map(|(index, _)| index);
                if let Some(idle) = idle {
                    counts.unfinished(&account.scans.swap_remove(idle));
                }
            }
            if account.scans.len() < MAX_SCANS {
                current = Some(serial);
                account.scans.push(Scan {
                    serial,
                    snapshot: page.snapshot,
                    asked: None,
                    next: None,
                    listed: None,
                    counted: None,
                    in_flight: 0,
                    started: self.asked,
                    began: self.asked,
                    used: now,
                    ends: None,
                    total: None,
                    pages: 0,
                    coins: 0,
                    waited: Duration::ZERO,
                    owed: account.owed,
                    owed_before: account.owed,
                });
            } else {
                counts.unpaced_pages += 1;
            }
        }
        counts.running_max = counts.running_max.max(account.running(now));
        let mut owed = account.owed;
        let index = (account.scans.iter()).position(|scan| Some(scan.serial) == current);
        if let Some(index) = index {
            let scan = &mut account.scans[index];
            owed = scan.owed;
            account.owed = late.max(owed);
            scan.used = now;
            scan.ends = scan.ends.or(ends);
            scan.total = page.total.or(scan.total);
            scan.listed = self.lists.then_some(self.entries);
            if scan.pages == 0 || scan.counted != self.after {
                scan.counted = self.after;
                scan.next = page.cursor;
                scan.pages += 1;
                scan.coins += page.coins;
            }
            if !page.has_more {
                let took = now.saturating_sub(scan.started);
                counts.finished += 1;
                counts.duration_max = counts.duration_max.max(took);
                if counts.durations.len() < MAX_DURATIONS {
                    counts.durations.push(took);
                }
                if let Some(listed) = scan.listed {
                    let key = (self.visitor.caller.clone(), page.snapshot);
                    keep_ended(ended, key, listed, now);
                }
                account.scans.swap_remove(index);
            }
        }
        self.pacer.charge(account, page.bytes, now, owed);
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        if let Some(scan) = self.scan_in(&mut self.pacer.state.lock()) {
            scan.in_flight = scan.in_flight.saturating_sub(1);
        }
    }
}

/// What an answered page says of its scan.
struct Page {
    snapshot: Id,
    cursor: Option<Id>,
    coins: u64,
    /// Coins of the whole snapshot.
    total: Option<u64>,
    /// Bytes sent, and those of the bodies left out.
    bytes: u64,
    omitted: u64,
    has_more: bool,
}

/// The coin scans peers paged between two reads. It names no caller but the
/// busiest starter, whose build the log line gives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanReport {
    /// Pages past a budget waited; otherwise the delays estimate what they
    /// would have waited.
    pub pages_wait: bool,
    /// Callers that took a page, at most [`MAX_CALLERS`].
    pub callers: usize,
    pub scans_started: u64,
    pub scans_finished: u64,
    /// Scans cut because their snapshot reached its maximum age.
    pub scans_expired: u64,
    /// Scans started, by caller.
    pub scans_per_caller_p50: u64,
    pub scans_per_caller_max: u64,
    /// The most scans one caller had running at once.
    pub scans_at_once_max: usize,
    /// Bytes of the coin pages a caller took, by caller.
    pub bytes_per_caller_p50: u64,
    pub bytes_per_caller_p90: u64,
    pub bytes_per_caller_max: u64,
    /// How long the finished scans took.
    pub scan_p50: Duration,
    pub scan_p95: Duration,
    pub scan_max: Duration,
    /// The largest page asked for, in coins.
    pub page_entries_max: usize,
    pub callers_listing_legacy_coins: usize,
    /// Callers of a method other than the two listings.
    pub callers_of_other_methods: usize,
    pub callers_sharing_an_address: usize,
    pub delayed_pages: u64,
    pub delayed_bytes: u64,
    pub delay: Duration,
    /// The longest delay of one page.
    pub delay_max: Duration,
    /// Callers with at least one delayed page.
    pub callers_delayed: usize,
    /// Pages answered at once because the pacer lacked room or knowledge to
    /// set a wait, or failed.
    pub unpaced_pages: u64,
    /// Pages of scans that ended before their last page, and how many of
    /// those scans ended after the first.
    pub unfinished_pages: u64,
    pub one_page_scans: u64,
    /// Pages of the bodies a list named, not counted as a scan's pages.
    pub body_pages: u64,
    /// Bytes of the bodies left out of lists.
    pub omitted_bytes: u64,
    /// The peer that started the most scans.
    pub busiest_starter: Option<PeerId>,
}

/// Keep a scan that ended with a list of `listed` coins for its body fetches.
/// Without room they are counted as pages of a scan not known.
fn keep_ended(
    ended: &mut HashMap<(Caller, Id), Ended>,
    key: (Caller, Id),
    listed: usize,
    now: Duration,
) {
    if ended.len() >= MAX_ENDED {
        ended.retain(|_, ended| !ended.forgotten(now));
    }
    if ended.len() < MAX_ENDED || ended.contains_key(&key) {
        let ended = ended.entry(key).or_insert(Ended { listed, used: now });
        ended.listed = ended.listed.max(listed);
        ended.used = now;
    }
}

fn seconds(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds).unwrap_or(Duration::MAX / 4)
}

/// The nearest-rank percentile of sorted values, the default when empty.
fn percentile<T: Copy + Default>(sorted: &[T], percent: usize) -> T {
    let rank = (sorted.len() * percent).div_ceil(100);
    sorted
        .get(rank.saturating_sub(1))
        .copied()
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
