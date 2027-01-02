//! Coin bodies a node that forwards wallet scans keeps between them, so that
//! the next scan asks an archive for lists and for the coins it lacks.
//!
//! A coin's address covers its frame, owner, commitment and memo, so a body
//! never changes under its address. The caller checks a body against its
//! address before keeping it and again after loading it: nothing here is
//! trusted, and a lost or damaged body is only fetched again. Membership and
//! position are never kept; they come from the list of the scan's snapshot.
//!
//! The store is its own RocksDB, apart from the node's. It holds a fixed
//! number of bodies. At that limit, and when the disk is nearly full, it
//! drops first what its application's last finished scan did not list: a peer
//! can list coins that do not exist, and those must not keep real ones out.
//! What the last finished scan did list is not dropped for that application's
//! next scan, or a set larger than the limit would be written anew each time.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rocksdb::{BlockBasedOptions, Cache, Direction, IteratorMode, Options, WriteBatch, DB};
use tracing::{info, warn};

type Id = [u8; 32];

/// A body: owner, commitment and memo, in this order.
pub const COIN_OWNER_BYTES: usize = 3648;
pub const COIN_COMMITMENT_BYTES: usize = 10368;
pub const COIN_MEMO_BYTES: usize = 1115;
pub const COIN_BODY_BYTES: usize = COIN_OWNER_BYTES + COIN_COMMITMENT_BYTES + COIN_MEMO_BYTES;

/// What a body takes of the limit, with its keys and its listing.
pub const COIN_BODY_ENTRY_BYTES: u64 = COIN_BODY_BYTES as u64 + 169;

/// The free disk space below which nothing is added: well above where the
/// node's own store stops writing.
const FREE_DISK_FLOOR: u64 = 10 << 30;

/// An application not scanned for this long loses its bodies.
const IDLE: Duration = Duration::from_secs(7 * 24 * 3600);

/// An application not scanned for this long makes room for others.
const YIELDS: Duration = Duration::from_secs(24 * 3600);

/// A failed store is opened again after this long.
const REOPEN: Duration = Duration::from_secs(600);

const BLOCK_CACHE_BYTES: usize = 8 << 20;
const WRITE_BUFFER_BYTES: usize = 8 << 20;
const MAX_OPEN_FILES: i32 = 64;
const DELETES_PER_BATCH: usize = 1024;

const BODY: u8 = b'b';
const LISTING: u8 = b'l';
const APPLICATION: u8 = b'd';
const LAST_SCAN: &[u8] = b"s";

/// A scan's use of the cache, carried from page to page.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BodyScan {
    id: u64,
    /// Ask for lists: the last finished scan left all its bodies here.
    pub lists: bool,
    /// Bodies are kept; otherwise the cache takes no part in the scan.
    pub keeps: bool,
    /// Every body of the scan so far is here.
    whole: bool,
}

impl BodyScan {
    /// A scan the cache takes no part in.
    pub const OFF: Self = Self {
        id: 0,
        lists: false,
        keeps: false,
        whole: false,
    };
}

/// Which scans listed a coin.
#[derive(Clone, Copy, Default)]
struct Listing {
    last: u64,
    /// The finished scan that listed it before `last` did.
    finished: u64,
}

impl Listing {
    fn of(scan: u64) -> Self {
        Self {
            last: scan,
            finished: 0,
        }
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let (last, finished) = bytes.split_at_checked(8)?;
        Some(Self {
            last: u64::from_le_bytes(last.try_into().ok()?),
            finished: u64::from_le_bytes(finished.try_into().ok()?),
        })
    }

    fn encode(self) -> [u8; 16] {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&self.last.to_le_bytes());
        bytes[8..].copy_from_slice(&self.finished.to_le_bytes());
        bytes
    }

    /// Listed by `scan` too, where `finished` is the last finished one.
    fn add(self, scan: u64, finished: u64) -> Self {
        Self {
            last: scan,
            finished: if self.last == finished {
                finished
            } else {
                self.finished
            },
        }
    }

    fn by(self, scan: u64) -> bool {
        scan != 0 && (self.last == scan || self.finished == scan)
    }
}

/// An application's last scans.
#[derive(Clone, Copy, Default)]
struct Application {
    /// The last finished scan, 0 before the first.
    finished: u64,
    /// That scan left all its bodies here.
    whole: bool,
    /// Unix seconds of the last scan's start or end.
    used: u64,
}

impl Application {
    fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; 17] = bytes.try_into().ok()?;
        Some(Self {
            finished: u64::from_le_bytes(bytes[..8].try_into().ok()?),
            whole: bytes[8] == 1,
            used: u64::from_le_bytes(bytes[9..].try_into().ok()?),
        })
    }

    fn encode(self) -> [u8; 17] {
        let mut bytes = [0; 17];
        bytes[..8].copy_from_slice(&self.finished.to_le_bytes());
        bytes[8] = u8::from(self.whole);
        bytes[9..].copy_from_slice(&self.used.to_le_bytes());
        bytes
    }

    fn unused_for(&self, now: u64, time: Duration) -> bool {
        now.saturating_sub(self.used) >= time.as_secs()
    }
}

/// Why bodies are not being kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trouble {
    Limit,
    Floor,
    Store,
}

#[derive(Default)]
struct State {
    db: Option<DB>,
    /// Bodies here.
    bodies: u64,
    trouble: Option<Trouble>,
    /// The store failed: not opened again before this.
    reopen: Option<Instant>,
    /// The scan for which dropping bodies last made too little room.
    swept_for: u64,
}

/// See the module documentation. Every call may block on the disk.
pub struct CoinBodyCache {
    dir: PathBuf,
    max_bodies: u64,
    floor: u64,
    idle: Duration,
    state: Mutex<State>,
    #[cfg(any(test, feature = "test-utils"))]
    refuse_writes: std::sync::atomic::AtomicBool,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn application_key(domain: &Id) -> [u8; 33] {
    let mut key = [APPLICATION; 33];
    key[1..].copy_from_slice(domain);
    key
}

fn coin_key(kind: u8, domain: &Id, address: &Id) -> [u8; 65] {
    let mut key = [kind; 65];
    key[1..33].copy_from_slice(domain);
    key[33..].copy_from_slice(address);
    key
}

/// The application and address of a listing's key.
fn listed_coin(key: &[u8]) -> Option<(Id, Id)> {
    let key: &[u8; 65] = key.try_into().ok()?;
    Some((key[1..33].try_into().ok()?, key[33..].try_into().ok()?))
}

type Stored<T> = Result<T, rocksdb::Error>;
type Record = (Box<[u8]>, Box<[u8]>);

/// Every record whose key starts with `kind`.
fn records(db: &DB, kind: u8) -> impl Iterator<Item = Stored<Record>> + '_ {
    let start = [kind];
    db.iterator(IteratorMode::From(&start, Direction::Forward))
        .take_while(move |record| match record {
            Ok((key, _)) => key.first() == Some(&kind),
            Err(_) => true,
        })
}

fn application(db: &DB, domain: &Id) -> Stored<Application> {
    let record = db.get_pinned(application_key(domain))?;
    Ok(record
        .and_then(|record| Application::decode(&record))
        .unwrap_or_default())
}

fn applications(db: &DB) -> Stored<HashMap<Id, Application>> {
    let mut applications = HashMap::new();
    for record in records(db, APPLICATION) {
        let (key, record) = record?;
        if let Ok(domain) = key[1..].try_into() {
            applications.insert(domain, Application::decode(&record).unwrap_or_default());
        }
    }
    Ok(applications)
}

fn options() -> Options {
    let mut table = BlockBasedOptions::default();
    table.set_block_cache(&Cache::new_lru_cache(BLOCK_CACHE_BYTES));
    let mut options = Options::default();
    options.create_if_missing(true);
    options.set_block_based_table_factory(&table);
    options.set_write_buffer_size(WRITE_BUFFER_BYTES);
    options.set_max_open_files(MAX_OPEN_FILES);
    options.set_level_compaction_dynamic_level_bytes(true);
    options.set_keep_log_file_num(2);
    // Bodies are random bytes.
    options.set_compression_type(rocksdb::DBCompressionType::None);
    options
}

impl CoinBodyCache {
    /// A cache in `dir`, which it alone uses, of up to `limit_bytes`. When
    /// that is less than one body, `None`, and what an earlier cache left in
    /// `dir` is deleted. The store opens with the first scan.
    pub fn new(dir: PathBuf, limit_bytes: u64) -> Option<Self> {
        let max_bodies = limit_bytes / COIN_BODY_ENTRY_BYTES;
        if max_bodies == 0 && dir.exists() {
            remove_store(&dir, "db.coinBodyCacheMiB turns it off");
        }
        (max_bodies > 0).then(|| Self {
            dir,
            max_bodies,
            floor: FREE_DISK_FLOOR,
            idle: IDLE,
            state: Mutex::default(),
            #[cfg(any(test, feature = "test-utils"))]
            refuse_writes: Default::default(),
        })
    }

    /// Add nothing while the disk has less than `bytes` free.
    pub fn with_free_disk_floor(mut self, bytes: u64) -> Self {
        self.floor = bytes;
        self
    }

    /// Drop an application's bodies once it was not scanned for `idle`.
    pub fn with_idle(mut self, idle: Duration) -> Self {
        self.idle = idle;
        self
    }

    /// Every change is whole before the next step, so a panic elsewhere
    /// under the lock leaves a state that can be used.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Start a scan of `domain`.
    pub fn begin_scan(&self, domain: &Id) -> BodyScan {
        let mut state = self.state();
        let begun = self.using(&mut state, |state| {
            let at_floor = self.at_floor();
            let db = state.db.as_ref().expect("opened by using");
            let last = db.get_pinned(LAST_SCAN)?;
            let id = last
                .and_then(|last| Some(u64::from_le_bytes(last[..].try_into().ok()?)))
                .unwrap_or_default()
                + 1;
            let mut application = application(db, domain)?;
            let lists = application.whole && !application.unused_for(now(), self.idle);
            application.used = now();
            let mut batch = WriteBatch::default();
            batch.put(LAST_SCAN, id.to_le_bytes());
            batch.put(application_key(domain), application.encode());
            self.write(db, batch)?;
            if at_floor {
                self.make_room(state, domain, id, None)?;
            }
            let keeps = !at_floor || !self.at_floor();
            if !keeps {
                self.trouble(state, Some(Trouble::Floor));
            } else if state.trouble == Some(Trouble::Floor) {
                self.trouble(state, None);
            }
            Ok(BodyScan {
                id,
                lists: lists && keeps,
                keeps,
                whole: true,
            })
        });
        begun.unwrap_or(BodyScan::OFF)
    }

    /// The bodies of `addresses`, as kept: check each against its address.
    pub fn load(&self, domain: &Id, addresses: &[Id]) -> Vec<Option<Vec<u8>>> {
        let state = self.state();
        let Some(db) = &state.db else {
            return vec![None; addresses.len()];
        };
        // A block that cannot be read is a missing body: it is fetched again
        // and written over.
        addresses
            .iter()
            .map(|address| db.get(coin_key(BODY, domain, address)).ok().flatten())
            .map(|body| body.filter(|body| body.len() == COIN_BODY_BYTES))
            .collect()
    }

    /// Record that `scan` listed `coins`, and keep the bodies given with them;
    /// each must have been checked against its address. A body already here
    /// is written again only when `replace` is set. Nothing is kept of a page
    /// whose addresses do not ascend: a wallet is refused it, and a coin in it
    /// twice would be counted twice.
    pub fn keep(
        &self,
        domain: &Id,
        scan: &mut BodyScan,
        coins: &[(Id, Option<Vec<u8>>)],
        replace: bool,
    ) {
        if !scan.keeps || coins.is_empty() {
            return;
        }
        if !coins.windows(2).all(|pair| pair[0].0 < pair[1].0) {
            scan.whole = false;
            return;
        }
        let mut state = self.state();
        let whole = self.using(&mut state, |state| {
            self.keep_in(state, domain, scan.id, coins, replace)
        });
        match whole {
            Some(whole) => scan.whole &= whole,
            None => *scan = BodyScan::OFF,
        }
    }

    /// Whether every coin's body is here now.
    fn keep_in(
        &self,
        state: &mut State,
        domain: &Id,
        scan: u64,
        coins: &[(Id, Option<Vec<u8>>)],
        replace: bool,
    ) -> Stored<bool> {
        let db = state.db.as_ref().expect("opened by using");
        let finished = application(db, domain)?.finished;
        let mut listings = Vec::with_capacity(coins.len());
        for (address, _) in coins {
            let listing = db.get_pinned(coin_key(LISTING, domain, address))?;
            listings.push(listing.and_then(|listing| Listing::decode(&listing)));
        }
        let added = |(coin, listing): &(&(Id, Option<Vec<u8>>), &Option<Listing>)| {
            coin.1.is_some() && listing.is_none()
        };
        let adding = coins.iter().zip(&listings).filter(added).count() as u64;
        // The listings first, so that no coin of this page is dropped to make
        // room for another.
        let mut batch = WriteBatch::default();
        for ((address, _), listing) in coins.iter().zip(&listings) {
            if let Some(listing) = listing {
                let listing = listing.add(scan, finished);
                batch.put(coin_key(LISTING, domain, address), listing.encode());
            }
        }
        self.write(db, batch)?;
        let mut room = true;
        if adding > 0 {
            if self.at_floor() {
                self.make_room(state, domain, scan, None)?;
                if self.at_floor() {
                    self.trouble(state, Some(Trouble::Floor));
                    room = false;
                }
            } else if state.bodies + adding > self.max_bodies {
                self.make_room(state, domain, scan, Some(adding))?;
            }
        }
        let mut free = if room {
            self.max_bodies.saturating_sub(state.bodies)
        } else {
            0
        };
        let (mut whole, mut wrote) = (true, 0);
        let mut batch = WriteBatch::default();
        for ((address, body), listing) in coins.iter().zip(&listings) {
            let Some(body) = body else {
                whole &= listing.is_some();
                continue;
            };
            match listing {
                Some(_) if !replace => continue,
                Some(_) => {}
                None if free == 0 => {
                    whole = false;
                    continue;
                }
                None => {
                    free -= 1;
                    wrote += 1;
                    let listing = Listing::of(scan).encode();
                    batch.put(coin_key(LISTING, domain, address), listing);
                }
            }
            batch.put(coin_key(BODY, domain, address), body);
        }
        let db = state.db.as_ref().expect("opened by using");
        self.write(db, batch)?;
        state.bodies += wrote;
        if !whole && room {
            self.trouble(state, Some(Trouble::Limit));
        }
        Ok(whole)
    }

    /// End a scan whose first and last page went through here.
    pub fn finish_scan(&self, domain: &Id, scan: &BodyScan) {
        if !scan.keeps {
            return;
        }
        let mut state = self.state();
        self.using(&mut state, |state| {
            let db = state.db.as_ref().expect("opened by using");
            let mut application = application(db, domain)?;
            if scan.id > application.finished {
                application.finished = scan.id;
                application.whole = scan.whole;
            }
            application.used = now();
            let mut batch = WriteBatch::default();
            batch.put(application_key(domain), application.encode());
            self.write(db, batch)?;
            if scan.whole && state.trouble == Some(Trouble::Limit) {
                self.trouble(state, None);
            }
            Ok(())
        });
    }

    /// Drop the bodies of applications not scanned lately, and the store with
    /// the last of them.
    pub fn expire(&self) {
        let mut state = self.state();
        if state.db.is_none() && !self.dir.exists() {
            return;
        }
        let empty = self.using(&mut state, |state| {
            let db = state.db.as_ref().expect("opened by using");
            let (now, mut left, mut dropped) = (now(), 0, 0);
            for (domain, application) in applications(db)? {
                if !application.unused_for(now, self.idle) {
                    left += 1;
                    continue;
                }
                dropped += 1;
                let mut batch = WriteBatch::default();
                for kind in [BODY, LISTING] {
                    let mut end = coin_key(kind, &domain, &[0xff; 32]).to_vec();
                    end.push(0);
                    batch.delete_range(coin_key(kind, &domain, &[0; 32]).to_vec(), end);
                }
                batch.delete(application_key(&domain));
                self.write(db, batch)?;
            }
            if dropped > 0 && left > 0 {
                let before = state.bodies;
                state.bodies = count_bodies(db)?;
                db.compact_range::<&[u8], &[u8]>(None, None);
                info!(
                    applications = dropped,
                    bodies = before.saturating_sub(state.bodies),
                    "coin body cache: dropped applications no wallet scanned for its idle time"
                );
            }
            Ok(left == 0)
        });
        if empty == Some(true) {
            *state = State::default();
            remove_store(&self.dir, "no wallet scanned for its idle time");
        }
    }

    /// Run `step` on the open store. `None` when the store cannot be used:
    /// scans then go on as without a cache.
    fn using<T>(&self, state: &mut State, step: impl FnOnce(&mut State) -> Stored<T>) -> Option<T> {
        if state.reopen.is_some_and(|at| Instant::now() < at) {
            return None;
        }
        let done = self.open(state).and_then(|()| step(state));
        match done {
            Ok(done) => {
                state.reopen = None;
                if state.trouble == Some(Trouble::Store) {
                    self.trouble(state, None);
                }
                Some(done)
            }
            Err(error) => {
                // A store that failed once refuses every later write until
                // it is opened again.
                state.db = None;
                state.reopen = Some(Instant::now() + REOPEN);
                if state.trouble != Some(Trouble::Store) {
                    warn!(
                        %error, retry_s = REOPEN.as_secs(),
                        "coin body cache: its store failed; wallet scans ask for full pages until \
                         it works again. Check the disk of the node's store"
                    );
                }
                state.trouble = Some(Trouble::Store);
                None
            }
        }
    }

    fn open(&self, state: &mut State) -> Stored<()> {
        if state.db.is_some() {
            return Ok(());
        }
        let options = options();
        let (db, bodies) = match open_counted(&options, &self.dir) {
            Ok(opened) => opened,
            Err(error) => {
                // Only a cache: one that is damaged starts empty.
                info!(%error, "coin body cache: not readable, starting an empty one");
                DB::destroy(&options, &self.dir)?;
                open_counted(&options, &self.dir)?
            }
        };
        state.db = Some(db);
        state.bodies = bodies;
        self.trim(state)
    }

    /// Drop what is over the limit, which was higher when the store was last
    /// open: first what no last finished scan listed, then applications not
    /// scanned for [`YIELDS`], then any.
    fn trim(&self, state: &mut State) -> Stored<()> {
        let before = state.bodies;
        let over = before.saturating_sub(self.max_bodies);
        if over == 0 {
            return Ok(());
        }
        let db = state.db.as_ref().expect("opened by open");
        let applications = applications(db)?;
        let now = now();
        let (mut unlisted, mut yielding, mut listed) = (Vec::new(), Vec::new(), Vec::new());
        for record in records(db, LISTING) {
            let (key, listing) = record?;
            let Some((owner, address)) = listed_coin(&key) else {
                continue;
            };
            let listing = Listing::decode(&listing).unwrap_or_default();
            let application = applications.get(&owner).copied().unwrap_or_default();
            if !listing.by(application.finished) {
                unlisted.push((owner, address));
            } else if application.unused_for(now, YIELDS) {
                yielding.push((owner, address));
            } else {
                listed.push((owner, address));
            }
        }
        yielding.append(&mut listed);
        let over = usize::try_from(over).unwrap_or(usize::MAX);
        unlisted.truncate(over);
        yielding.truncate(over - unlisted.len());
        self.drop_coins(state, applications, unlisted, yielding)?;
        let db = state.db.as_ref().expect("opened by open");
        db.compact_range::<&[u8], &[u8]>(None, None);
        info!(
            dropped = before.saturating_sub(state.bodies),
            bodies = state.bodies,
            max_bodies = self.max_bodies,
            "coin body cache: trimmed to a lower db.coinBodyCacheMiB"
        );
        Ok(())
    }

    fn write(&self, db: &DB, batch: WriteBatch) -> Stored<()> {
        #[cfg(any(test, feature = "test-utils"))]
        if self
            .refuse_writes
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            // An error only RocksDB can make: a merge without an operator.
            return Err(db
                .merge(LAST_SCAN, b"refused")
                .expect_err("no merge operator is set"));
        }
        db.write(batch)
    }

    fn at_floor(&self) -> bool {
        quil_forest::storage_health::fs_usage(&self.dir)
            .is_some_and(|usage| usage.free_bytes < self.floor)
    }

    /// Drop what no last finished scan listed, nor `scan` of `domain`; then
    /// applications not scanned for [`YIELDS`]. As much as `adding` bodies and
    /// a sixteenth of the limit need; everything such when `None`, for the
    /// disk. Tried once a scan when it does not make that room.
    fn make_room(
        &self,
        state: &mut State,
        domain: &Id,
        scan: u64,
        adding: Option<u64>,
    ) -> Stored<()> {
        if state.swept_for == scan {
            return Ok(());
        }
        let db = state.db.as_ref().expect("opened by using");
        let wanted = match adding {
            Some(adding) => {
                let spare = self.max_bodies / 16;
                (state.bodies + adding + spare).saturating_sub(self.max_bodies)
            }
            None => u64::MAX,
        };
        let applications = applications(db)?;
        let now = now();
        let (mut unlisted, mut yielding) = (Vec::new(), Vec::new());
        for record in records(db, LISTING) {
            if unlisted.len() as u64 >= wanted {
                break;
            }
            let (key, listing) = record?;
            let Some((owner, address)) = listed_coin(&key) else {
                continue;
            };
            let listing = Listing::decode(&listing).unwrap_or_default();
            let application = applications.get(&owner).copied().unwrap_or_default();
            if owner == *domain && listing.last == scan {
                continue;
            }
            if !listing.by(application.finished) {
                unlisted.push((owner, address));
            } else if owner != *domain && application.unused_for(now, YIELDS) {
                yielding.push((owner, address));
            }
        }
        let more = wanted.saturating_sub(unlisted.len() as u64);
        yielding.truncate(usize::try_from(more).unwrap_or(usize::MAX));
        let dropped = self.drop_coins(state, applications, unlisted, yielding)?;
        if adding.is_none() && dropped > 0 {
            let db = state.db.as_ref().expect("opened by using");
            db.compact_range::<&[u8], &[u8]>(None, None);
        }
        if dropped < wanted {
            state.swept_for = scan;
        }
        Ok(())
    }

    /// Drop `unlisted` coins and `listed` ones, whose applications then lack
    /// bodies of their last finished scan; how many that were.
    fn drop_coins(
        &self,
        state: &mut State,
        mut applications: HashMap<Id, Application>,
        unlisted: Vec<(Id, Id)>,
        listed: Vec<(Id, Id)>,
    ) -> Stored<u64> {
        let db = state.db.as_ref().expect("an open store");
        let mut batch = WriteBatch::default();
        for (owner, _) in &listed {
            if let Some(mut application) = applications.remove(owner) {
                application.whole = false;
                batch.put(application_key(owner), application.encode());
            }
        }
        self.write(db, batch)?;
        let coins = [unlisted, listed].concat();
        for coins in coins.chunks(DELETES_PER_BATCH) {
            let mut batch = WriteBatch::default();
            for (owner, address) in coins {
                batch.delete(coin_key(BODY, owner, address));
                batch.delete(coin_key(LISTING, owner, address));
            }
            self.write(db, batch)?;
            state.bodies = state.bodies.saturating_sub(coins.len() as u64);
        }
        Ok(coins.len() as u64)
    }

    /// Log where a trouble starts and where it ends.
    fn trouble(&self, state: &mut State, trouble: Option<Trouble>) {
        if state.trouble == trouble {
            return;
        }
        let (bodies, max_bodies) = (state.bodies, self.max_bodies);
        match trouble {
            Some(Trouble::Limit) => info!(
                bodies,
                max_bodies,
                "coin body cache: at its limit; wallet scans ask for full pages until their coins \
                 fit. Raise db.coinBodyCacheMiB to keep more"
            ),
            Some(Trouble::Floor) => info!(
                bodies,
                floor_mb = self.floor >> 20,
                "coin body cache: the disk has too little free space to keep more; wallet scans \
                 ask for full pages until it has"
            ),
            Some(Trouble::Store) => {}
            None => info!(bodies, max_bodies, "coin body cache: keeps bodies again"),
        }
        state.trouble = trouble;
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn refuse_writes(&self, refuse: bool) {
        self.refuse_writes
            .store(refuse, std::sync::atomic::Ordering::Relaxed);
    }

    /// Bodies here.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn bodies(&self) -> u64 {
        self.state().bodies
    }

    /// Put `body` under `address` whatever it is.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn damage(&self, domain: &Id, address: &Id, body: &[u8]) {
        let state = self.state();
        let db = state.db.as_ref().expect("a cache in use");
        db.put(coin_key(BODY, domain, address), body).unwrap();
    }
}

/// Delete the store in `dir`, and `dir` unless something else is in it.
fn remove_store(dir: &Path, reason: &str) {
    match DB::destroy(&options(), dir) {
        Ok(()) => {
            // Fails on anything the store did not put there.
            let _ = std::fs::remove_dir(dir);
            info!(reason, "coin body cache: removed");
        }
        Err(error) => warn!(%error, reason, "coin body cache: removing it failed"),
    }
}

fn count_bodies(db: &DB) -> Stored<u64> {
    let mut bodies = 0;
    for record in records(db, LISTING) {
        record?;
        bodies += 1;
    }
    Ok(bodies)
}

fn open_counted(options: &Options, dir: &Path) -> Stored<(DB, u64)> {
    let db = DB::open(options, dir)?;
    let bodies = count_bodies(&db)?;
    Ok((db, bodies))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: Id = [3; 32];

    fn cache(dir: &tempfile::TempDir, bodies: u64) -> CoinBodyCache {
        let dir = dir.path().join("coin-bodies");
        CoinBodyCache::new(dir, bodies * COIN_BODY_ENTRY_BYTES)
            .unwrap()
            .with_free_disk_floor(0)
    }

    fn coins(ids: std::ops::Range<u8>) -> Vec<(Id, Option<Vec<u8>>)> {
        ids.map(|id| ([id; 32], Some(vec![id; COIN_BODY_BYTES])))
            .collect()
    }

    /// A whole scan of `ids` that got every body; whether it asked for lists.
    fn scan(cache: &CoinBodyCache, domain: &Id, ids: std::ops::Range<u8>) -> bool {
        let mut scan = cache.begin_scan(domain);
        for page in coins(ids).chunks(8) {
            cache.keep(domain, &mut scan, page, false);
        }
        cache.finish_scan(domain, &scan);
        scan.lists
    }

    fn here(cache: &CoinBodyCache, domain: &Id, ids: std::ops::Range<u8>) -> usize {
        let addresses: Vec<Id> = ids.map(|id| [id; 32]).collect();
        let bodies = cache.load(domain, &addresses);
        for (address, body) in addresses.iter().zip(&bodies) {
            if let Some(body) = body {
                assert_eq!(body, &vec![address[0]; COIN_BODY_BYTES], "another body");
            }
        }
        bodies.iter().flatten().count()
    }

    /// Lists are asked for once a finished scan left every body, also after a
    /// restart.
    #[test]
    fn a_finished_scan_makes_the_next_ask_for_lists() {
        let dir = tempfile::tempdir().unwrap();
        let held = cache(&dir, 100);
        let mut cut = held.begin_scan(&DOMAIN);
        held.keep(&DOMAIN, &mut cut, &coins(0..8), false);
        assert!(!scan(&held, &DOMAIN, 0..20), "an unfinished scan counted");
        assert!(scan(&held, &DOMAIN, 0..20), "a finished scan did not count");
        assert!(!scan(&held, &[4; 32], 0..8), "another application's scan");
        drop(held);
        let held = cache(&dir, 100);
        assert!(scan(&held, &DOMAIN, 0..20), "lost with a restart");
        assert_eq!((here(&held, &DOMAIN, 0..20), held.bodies()), (20, 28));
    }

    /// At the limit the coins of the last finished scan stay, a spent one
    /// goes, and a set that does not fit asks for full pages.
    #[test]
    fn the_limit_drops_first_what_the_last_finished_scan_did_not_list() {
        let dir = tempfile::tempdir().unwrap();
        let held = cache(&dir, 32);
        scan(&held, &DOMAIN, 0..32);
        // Eight coins were spent: known once this scan ends.
        let mut next = held.begin_scan(&DOMAIN);
        held.keep(&DOMAIN, &mut next, &coins(8..32), false);
        held.keep(&DOMAIN, &mut next, &coins(32..36), false);
        assert_eq!(here(&held, &DOMAIN, 0..32), 32, "a listed body was dropped");
        held.finish_scan(&DOMAIN, &next);
        assert!(!scan(&held, &DOMAIN, 8..36), "a scan that did not fit");
        assert_eq!(here(&held, &DOMAIN, 8..36), 28, "stopped adding for good");
        assert!(scan(&held, &DOMAIN, 8..36));
        assert!(held.bodies() <= 32);
        // A set over the limit keeps what it has instead of turning over.
        scan(&held, &DOMAIN, 8..60);
        scan(&held, &DOMAIN, 8..60);
        let kept = here(&held, &DOMAIN, 8..60);
        assert!(!scan(&held, &DOMAIN, 8..60), "a set over the limit");
        assert_eq!(here(&held, &DOMAIN, 8..60), kept);
    }

    /// Nothing is added at the floor, and what was listed stays.
    #[test]
    fn the_disk_floor_drops_the_unlisted_and_keeps_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let held = cache(&dir, 100);
        scan(&held, &DOMAIN, 0..16);
        let mut cut = held.begin_scan(&DOMAIN);
        held.keep(&DOMAIN, &mut cut, &coins(40..48), false);
        drop(held);
        let held = cache(&dir, 100).with_free_disk_floor(u64::MAX);
        let begun = held.begin_scan(&DOMAIN);
        assert!(!begun.lists && !begun.keeps, "{begun:?}");
        assert_eq!(here(&held, &DOMAIN, 40..48), 0, "unlisted bodies stayed");
        assert_eq!(here(&held, &DOMAIN, 0..16), 16, "listed bodies went");
        drop(held);
        assert!(scan(&cache(&dir, 100), &DOMAIN, 0..16), "not used again");
    }

    /// A store that fails takes no part, and works again once reopened.
    #[test]
    fn a_failing_store_takes_no_part() {
        let dir = tempfile::tempdir().unwrap();
        let held = cache(&dir, 100);
        scan(&held, &DOMAIN, 0..16);
        held.refuse_writes(true);
        assert_eq!(held.begin_scan(&DOMAIN), BodyScan::OFF);
        held.refuse_writes(false);
        assert_eq!(held.begin_scan(&DOMAIN), BodyScan::OFF, "before its time");
        held.state().reopen = None;
        assert!(held.begin_scan(&DOMAIN).lists, "not used again");
    }

    /// Bodies go once no scan used them for the idle time, and the store's
    /// directory with the last.
    #[test]
    fn unused_bodies_expire() {
        let dir = tempfile::tempdir().unwrap();
        let held = cache(&dir, 100);
        held.expire();
        assert!(!dir.path().join("coin-bodies").exists(), "made by expiry");
        for domain in [DOMAIN, [0xff; 32]] {
            scan(&held, &domain, 0..16);
        }
        held.expire();
        assert_eq!(held.bodies(), 32, "premise: both were just scanned");
        // One of them was last scanned at the epoch.
        let old = Application {
            finished: 1,
            whole: true,
            used: 0,
        };
        let state = held.state();
        let db = state.db.as_ref().unwrap();
        db.put(application_key(&[0xff; 32]), old.encode()).unwrap();
        drop(state);
        held.expire();
        assert_eq!(held.bodies(), 16);
        assert_eq!(here(&held, &[0xff; 32], 0..16), 0);
        assert_eq!(here(&held, &DOMAIN, 0..16), 16);
        drop(held);
        cache(&dir, 100).with_idle(Duration::ZERO).expire();
        assert!(!dir.path().join("coin-bodies").exists(), "the store stayed");
    }

    /// A page that names a coin twice is not kept, so nothing counts twice.
    #[test]
    fn a_page_repeating_a_coin_leaves_the_count() {
        let dir = tempfile::tempdir().unwrap();
        let held = cache(&dir, 100);
        scan(&held, &DOMAIN, 0..16);
        let mut next = held.begin_scan(&DOMAIN);
        let mut page = coins(16..20);
        page.extend(coins(19..20));
        held.keep(&DOMAIN, &mut next, &page, false);
        assert_eq!(held.bodies(), 16, "bodies counted with a repeating page");
        held.finish_scan(&DOMAIN, &next);
        assert!(!scan(&held, &DOMAIN, 0..20), "that scan left every body");
        assert_eq!((here(&held, &DOMAIN, 0..20), held.bodies()), (20, 20));
    }

    /// A lower limit takes hold when the store opens: unlisted coins go
    /// first, and a scan that lost bodies asks for full pages.
    #[test]
    fn a_lower_limit_trims_the_store_at_open() {
        let dir = tempfile::tempdir().unwrap();
        let held = cache(&dir, 100);
        scan(&held, &DOMAIN, 8..40);
        let mut cut = held.begin_scan(&DOMAIN);
        held.keep(&DOMAIN, &mut cut, &coins(0..8), false);
        assert_eq!(held.bodies(), 40, "premise");
        drop(held);
        let held = cache(&dir, 32);
        assert!(held.begin_scan(&DOMAIN).lists, "a listed body went first");
        assert_eq!(held.bodies(), 32, "bodies over the lower limit");
        assert_eq!(here(&held, &DOMAIN, 8..40), 32);
        drop(held);
        let held = cache(&dir, 20);
        assert!(!held.begin_scan(&DOMAIN).lists, "lists without every body");
        assert_eq!((here(&held, &DOMAIN, 0..40), held.bodies()), (20, 20));
    }

    #[test]
    fn a_limit_of_0_deletes_the_store() {
        let dir = tempfile::tempdir().unwrap();
        scan(&cache(&dir, 100), &DOMAIN, 0..16);
        let store = dir.path().join("coin-bodies");
        assert!(store.exists(), "premise");
        assert!(CoinBodyCache::new(store.clone(), 0).is_none());
        assert!(!store.exists(), "the store stayed at a limit of 0");
    }
}
