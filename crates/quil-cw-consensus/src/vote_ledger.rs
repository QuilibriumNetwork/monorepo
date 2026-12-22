//! Whether a seat may sign at once when its host starts it (Fresh), or must
//! first pass the engine's cold-start gate (Cold,
//! [`GlobalEngineParams::with_cold_start`](crate::engine_host::GlobalEngineParams::with_cold_start)).
//!
//! The per-machine ledger keeps, per shard filter, the session generations
//! the seat opened, the generations that started Cold and whose gate has not
//! settled yet (the cold mark), the identity of the ledger file (machine id,
//! device, inode) and, per generation, when its host last synced it, on the
//! machine's boot clock (the boot id and the time since that boot, suspend
//! included: [`BootTime`]); a running seat syncs it when it opens a
//! generation and at least every half window.
//!
//! A start is Fresh only if the identity holds, the generation carries no
//! cold mark, a lower generation was opened, none at or above the one
//! starting, the highest generation opened here never started Cold here, and
//! it synced within the window before now, in this boot. Another
//! generation's syncs count for nothing: the host of a lower one still
//! running here says nothing of when the highest one stopped. The wall clock
//! is read nowhere: setting it forward or back changes no decision. A ledger
//! synced in another boot (or on a machine without a boot clock) reads Cold,
//! as its age is unknown: a reboot costs the seat one cold window, whatever
//! the clock read across it.
//!
//! Why the window: another host of the seat that started after this one's
//! last sync began Cold and signed nothing before its window passed on its
//! monotonic clock, which counts no more than real time (it stops in a
//! suspend). This machine's boot clock counts real time, suspend included,
//! and no one sets it within a boot: it is read from the kernel, never from
//! `/proc/uptime` (lxcfs serves a container's own uptime there, restarting
//! with the container), and a process whose time namespace offsets it has
//! none. So a start that reads the ledger as synced within the window, in
//! this boot, began before any such host signed. The age bound turns a
//! restored snapshot Cold unless
//! it was taken within the window before the stop; such a snapshot can miss
//! at most the generation that opened after it, signed in for less than the
//! window, and reads Fresh: closing that needs the certificate signer-set
//! check.
//!
//! Why a Cold start below keeps a new generation Cold: the seat may have
//! signed on another store in that generation and in later ones before it
//! moved here. This node opens the session its own committed GLOBAL view
//! shows, so while that view trails it opens a superseded generation first,
//! then the next: new to this ledger, not to the seat. That the superseded
//! one settled here changes nothing: a certificate carries its own proof, so
//! a member still running that session, or one that held certificates back,
//! can complete the settling one after the next generation began elsewhere.
//! The ledger cannot tell how far the view trailed, so the rule holds for
//! every generation above, and as the first start on a store is always Cold,
//! each new generation there costs the seat one window. That wait is
//! bounded: the window counts from the host's own start, whatever the ledger
//! holds, and GLOBAL opens a successor only once the session's own quorum
//! sealed it (so its gates had released) or a fence ended it.
//!
//! Every Cold start marks its generation cold, and every start of a marked
//! generation reads Cold, until the seat's gate settles (its journal durably
//! holds a certificate above the release bound,
//! [`commonware_consensus::simplex::ColdStart::on_settle`]): a restart before
//! that point cannot launder a Cold start into a Fresh one. Settling keeps the
//! gate's release bound with the generation, and a later Fresh start of that
//! generation keeps refusing votes at or below it ([`LedgerFile::kept`]): its
//! journal may hold certificates of those views without the vote a previous
//! host signed there.
//!
//! Hosts keep one ledger file per shard filter beside its journals
//! ([`LedgerFile`]); the identity is that file's. Two hosts of one filter
//! (a session overlap) share the file: each write locks it, reads it and
//! changes only its own entries, so neither overwrites the other's.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How a seat starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// Its journal holds every vote it signed: it signs at once.
    Fresh,
    /// It may have signed votes its journal lacks: it passes the gate.
    Cold,
}

/// The identity of the ledger file: a copy or a move changes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub machine: u64,
    pub device: u64,
    pub inode: u64,
}

/// A reading of the machine's boot clock: which boot, and how long since it
/// began, suspend included (Linux `CLOCK_BOOTTIME`). Unlike the wall clock,
/// nothing sets it within a boot, except a time namespace's offset: a
/// process under one has no reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootTime {
    /// The kernel's random id of this boot.
    pub boot: u128,
    /// Since the boot began.
    pub since_boot: Duration,
}

/// What an age adds, so a reading never makes a sync look newer than it
/// was: the resolution of `/proc/uptime` (hundredths), which ledgers read
/// before; the kernel's clock reads in nanoseconds.
pub const BOOT_CLOCK_RESOLUTION: Duration = Duration::from_millis(10);

impl BootTime {
    /// This machine's boot clock now, or `None` where it has none (not
    /// Linux, `/proc` unreadable, or a time namespace offsets the clock):
    /// every start there reads Cold.
    pub fn now() -> Option<Self> {
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
        let since_boot = boot_clock()?;
        match std::fs::read_to_string("/proc/self/timens_offsets") {
            Ok(offsets) => Self::read(&boot, since_boot, &offsets),
            // A kernel without time namespaces: nothing offsets the clock.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(Self {
                boot: parse_boot_id(&boot)?,
                since_boot,
            }),
            Err(_) => None,
        }
    }

    /// A reading from its sources: the boot id's text
    /// (`/proc/sys/kernel/random/boot_id`), the boot clock, and this
    /// process's time namespace offsets (`/proc/self/timens_offsets`).
    /// `None` if the boot id or an offset does not parse, the offsets name no
    /// boot clock (the kernel always does: the file is masked), or the
    /// namespace offsets the boot clock: such a clock can read
    /// anything within one boot id (a container restarted in a new
    /// namespace, or restored from a checkpoint), so its age is unknown.
    pub fn read(boot_id: &str, since_boot: Duration, timens_offsets: &str) -> Option<Self> {
        if boot_clock_offset(timens_offsets)? {
            return None;
        }
        Some(Self {
            boot: parse_boot_id(boot_id)?,
            since_boot,
        })
    }

    /// How long before `now` this reading was, rounded up by the clock's
    /// resolution: `None` if `now` is in another boot or before it.
    pub fn age(&self, now: Self) -> Option<Duration> {
        if now.boot != self.boot {
            return None;
        }
        let age = now.since_boot.checked_sub(self.since_boot)?;
        Some(age + BOOT_CLOCK_RESOLUTION)
    }
}

/// The boot id (`/proc/sys/kernel/random/boot_id`, a UUID).
fn parse_boot_id(text: &str) -> Option<u128> {
    let hex: String = text.trim().chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    u128::from_str_radix(&hex, 16).ok()
}

/// `CLOCK_BOOTTIME`, from the kernel: a file server such as lxcfs, which
/// serves a container's own uptime as `/proc/uptime`, cannot change it.
#[cfg(target_os = "linux")]
fn boot_clock() -> Option<Duration> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid timespec the call writes and nothing else
    // holds.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut now) } != 0 {
        return None;
    }
    Some(Duration::new(
        u64::try_from(now.tv_sec).ok()?,
        u32::try_from(now.tv_nsec).ok()?,
    ))
}

#[cfg(not(target_os = "linux"))]
fn boot_clock() -> Option<Duration> {
    None
}

/// Whether the time namespace offsets (lines `<clock> <secs> <nanos>`)
/// move the boot clock: `None` if a line does not parse or none names it.
fn boot_clock_offset(offsets: &str) -> Option<bool> {
    let mut offset = None;
    for line in offsets.lines().filter(|line| !line.trim().is_empty()) {
        let mut fields = line.split_whitespace();
        let clock = fields.next()?;
        let secs: i64 = fields.next()?.parse().ok()?;
        let nanos: i64 = fields.next()?.parse().ok()?;
        if fields.next().is_some() {
            return None;
        }
        if clock == "boottime" {
            offset = Some(offset == Some(true) || (secs, nanos) != (0, 0));
        }
    }
    offset
}

/// `<secs>.<fraction>` as a duration (the fraction at most nanoseconds).
fn parse_seconds(text: &str) -> Option<Duration> {
    let (secs, fraction) = text.split_once('.')?;
    if fraction.is_empty() || fraction.len() > 9 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let nanos: u32 = format!("{fraction:0<9}").parse().ok()?;
    Some(Duration::new(secs.parse().ok()?, nanos))
}

/// One shard filter's ledger record.
#[derive(Clone, Debug)]
pub struct Ledger {
    pub identity: Identity,
    /// The session generations this seat opened here.
    pub opened: BTreeSet<u64>,
    /// The generations that started Cold here and whose gate has not
    /// settled: a start in one of them reads Cold.
    pub cold: BTreeSet<u64>,
    /// Per generation whose Cold start settled here: the gate's release
    /// bound, refused again on its later Fresh starts.
    pub kept: BTreeMap<u64, u64>,
    /// Per generation opened here: when its host last synced this record,
    /// on the boot clock (none: it synced without one).
    pub synced: BTreeMap<u64, BootTime>,
}

impl Ledger {
    /// When the highest generation opened here last synced: the only sync a
    /// start reads (see the module docs).
    pub fn last_sync(&self) -> Option<BootTime> {
        let highest = self.opened.last()?;
        self.synced.get(highest).copied()
    }

    /// How long ago, at `now`, the highest generation opened here last
    /// synced: `None` if unknown (another boot, no boot clock, or `now`
    /// before the sync).
    pub fn age(&self, now: Option<BootTime>) -> Option<Duration> {
        self.last_sync()?.age(now?)
    }

    /// Records that `generation`'s host synced at `now` (if it is still
    /// kept here).
    fn synced_at(&mut self, generation: u64, now: Option<BootTime>) {
        match now {
            Some(now) if self.opened.contains(&generation) => {
                self.synced.insert(generation, now);
            }
            _ => {
                self.synced.remove(&generation);
            }
        }
    }

    /// Whether this seat may sign at once in `generation`, starting at
    /// `now` on a host whose ledger file is `identity` (see the module docs).
    pub fn start(
        &self,
        identity: Identity,
        generation: u64,
        now: Option<BootTime>,
        window: Duration,
    ) -> Start {
        let recent = self.age(now).is_some_and(|age| age <= window);
        let fresh = recent
            && self.identity == identity
            && !self.cold.contains(&generation)
            && self.opened.range(generation..).next().is_none()
            && self.opened.last().is_some_and(|highest| {
                // Neither unsettled nor settled since: it never started Cold.
                !self.cold.contains(highest) && !self.kept.contains_key(highest)
            });
        if fresh {
            Start::Fresh
        } else {
            Start::Cold
        }
    }

    /// Reads the ledger file at `path` without changing it: `None` if it is
    /// absent or cannot be parsed (a start reads either Cold).
    pub fn read(path: &Path) -> Option<Self> {
        Self::parse(&std::fs::read_to_string(path).ok()?)
    }

    /// [`Self::start`], or Warm (read as Fresh) for a restart into the
    /// generation its journal holds (see [`LedgerFile`]), with the reason.
    fn decide(
        &self,
        identity: Identity,
        generation: u64,
        journal: &Path,
        now: Option<BootTime>,
        window: Duration,
    ) -> (Start, Reason) {
        if self.start(identity, generation, now, window) == Start::Fresh {
            return (Start::Fresh, Reason::NewGeneration);
        }
        let same_boot = matches!((self.last_sync(), now),
            (Some(synced), Some(now)) if synced.boot == now.boot);
        let reason = if self.identity != identity {
            Reason::Copied
        } else if !same_boot {
            Reason::OtherBoot
        } else if self.age(now).is_none_or(|age| age > window) {
            Reason::Aged
        } else if self
            .opened
            .range(generation.saturating_add(1)..)
            .next()
            .is_some()
        {
            Reason::Older
        } else if self.cold.contains(&generation) {
            Reason::Unsettled
        } else if !self.opened.contains(&generation) {
            // Above every one opened here, yet start() read it Cold.
            Reason::AfterCold
        } else if !holds_records(journal) {
            Reason::NoJournal
        } else {
            return (Start::Fresh, Reason::Restart);
        };
        (Start::Cold, reason)
    }

    /// Records `generation` as opened (cold if `start` is), keeping the
    /// highest [`OPENED_KEPT`] generations.
    fn open(&mut self, generation: u64, start: Start) {
        self.opened.insert(generation);
        if start == Start::Cold {
            self.cold.insert(generation);
        }
        while self.opened.len() > OPENED_KEPT {
            self.opened.pop_first();
        }
        // A generation below every one kept reads Cold (Older) anyway.
        if let Some(lowest) = self.opened.first().copied() {
            self.cold.retain(|cold| *cold >= lowest);
            self.kept.retain(|kept, _| *kept >= lowest);
            self.synced.retain(|synced, _| *synced >= lowest);
        }
    }

    fn render(&self) -> String {
        let list =
            |set: &BTreeSet<u64>| set.iter().map(u64::to_string).collect::<Vec<_>>().join(" ");
        let kept = self
            .kept
            .iter()
            .map(|(generation, bound)| format!("{generation}:{bound}"))
            .collect::<Vec<_>>()
            .join(" ");
        let boot = self
            .synced
            .iter()
            .map(|(generation, synced)| {
                format!(
                    "{generation}:{:032x}:{}.{:09}",
                    synced.boot,
                    synced.since_boot.as_secs(),
                    synced.since_boot.subsec_nanos()
                )
            })
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            "vote-ledger 5\nmachine {}\ndevice {}\ninode {}\nboot {boot}\nopened {}\ncold {}\n\
             kept {}\n",
            self.identity.machine,
            self.identity.device,
            self.identity.inode,
            list(&self.opened),
            list(&self.cold),
            kept,
        )
    }

    /// Parses version 5. Earlier versions read as unparsable (Cold): 1 to 3
    /// aged on the wall clock and never ran outside tests; 4 kept one sync
    /// for every generation, so another generation's host could keep it
    /// recent.
    fn parse(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        if lines.next()? != "vote-ledger 5" {
            return None;
        }
        let mut field = |name: &str| {
            let line = lines.next()?;
            line.strip_prefix(name)?
                .strip_prefix(' ')
                .map(str::to_owned)
        };
        let list = |text: String| {
            text.split_whitespace()
                .map(|g| g.parse().ok())
                .collect::<Option<BTreeSet<u64>>>()
        };
        let machine = field("machine")?.parse().ok()?;
        let device = field("device")?.parse().ok()?;
        let inode = field("inode")?.parse().ok()?;
        let synced = field("boot")?
            .split_whitespace()
            .map(|entry| {
                let mut parts = entry.split(':');
                let generation = parts.next()?.parse().ok()?;
                let id = parts.next()?;
                let since_boot = parse_seconds(parts.next()?)?;
                if id.len() != 32 || parts.next().is_some() {
                    return None;
                }
                let boot = u128::from_str_radix(id, 16).ok()?;
                Some((generation, BootTime { boot, since_boot }))
            })
            .collect::<Option<BTreeMap<u64, BootTime>>>()?;
        let opened = list(field("opened")?)?;
        let cold = list(field("cold")?)?;
        let kept = field("kept")?
            .split_whitespace()
            .map(|pair| {
                let (generation, bound) = pair.split_once(':')?;
                Some((generation.parse().ok()?, bound.parse().ok()?))
            })
            .collect::<Option<BTreeMap<u64, u64>>>()?;
        if lines.next().is_some() {
            return None;
        }
        Some(Self {
            identity: Identity {
                machine,
                device,
                inode,
            },
            opened,
            cold,
            kept,
            synced,
        })
    }
}

/// A seat's ledger file, kept beside the journals of one shard filter on one
/// store (`<journal>.vote-ledger`), so a seat moved to another core, worker
/// or machine finds none there and starts Cold.
///
/// A plain restart opens the generation its journal already holds: it votes
/// at once (Warm, read as Fresh) when the journal directory holds records and
/// the ledger otherwise reads as for Fresh (same identity, no cold mark,
/// this generation synced within the window in this boot, no higher
/// generation). Another host of the seat started after this one stopped
/// began Cold, so it signs
/// nothing before this one's last sync plus the window (see the module
/// docs): a restart within that window cannot conflict with it (both
/// running at once stays a residual, as for Fresh).
pub struct LedgerFile {
    path: PathBuf,
    file: File,
    generation: u64,
    kept: Option<u64>,
    synced: Option<BootTime>,
    beat: Duration,
}

/// How [`LedgerFile::open`] decided, for the operator log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// A generation above every one opened here.
    NewGeneration,
    /// The generation its journal holds, restarted on the same store.
    Restart,
    /// No ledger here: a first start on this store, or a moved seat.
    NoLedger,
    /// The ledger could not be read or written (torn write, other format).
    Unreadable,
    /// The ledger file is a copy or was restored (machine, device or inode).
    Copied,
    /// This generation started Cold here and its gate has not settled.
    Unsettled,
    /// A new generation, but the one below it started Cold here: the seat
    /// may have run both on another store.
    AfterCold,
    /// Last synced in this boot, but longer than the window ago: a long
    /// stop or a restored copy.
    Aged,
    /// Last synced in another boot of this machine, or the machine has no
    /// boot clock (or a time namespace offsets it): how long ago is unknown.
    OtherBoot,
    /// This generation was opened here, but its journal holds no record.
    NoJournal,
    /// A higher generation was opened here.
    Older,
}

impl Reason {
    /// What the operator log says about it.
    pub fn text(self) -> &'static str {
        match self {
            Self::NewGeneration => "a new generation",
            Self::Restart => "a restart with its journal",
            Self::NoLedger => "no vote ledger here: a first start on this store, or a moved seat",
            Self::Unreadable => "the vote ledger cannot be read or written",
            Self::Copied => "the vote ledger was copied or restored (its identity changed)",
            Self::Unsettled => {
                "this generation started cold here and its gate has not settled (no durable \
                 certificate above its release bound yet)"
            }
            Self::AfterCold => {
                "a new generation, but the one before it started cold here, so another store may \
                 hold votes of both; expect votes after one cold window"
            }
            Self::Aged => {
                "the vote ledger was last synced longer than the window ago (a long stop or a \
                 restored copy)"
            }
            Self::OtherBoot => {
                "the vote ledger was last synced before this machine's last boot (or the \
                 machine has no boot clock, or the node's time namespace offsets it), so its \
                 age is unknown"
            }
            Self::NoJournal => "this generation was opened here but its journal holds no record",
            Self::Older => "a higher generation was opened here",
        }
    }
}

/// The most generations a ledger keeps: [`Ledger::start`] reads only the
/// highest ones.
const OPENED_KEPT: usize = 8;

impl LedgerFile {
    /// Reads the ledger at `path` (creating it), decides how the seat starts
    /// in `generation` with its journal in `journal`, then records the
    /// generation as opened, and as cold unless it starts Fresh, synced at
    /// `now` ([`BootTime::now`]). A ledger it cannot write leaves the seat
    /// Cold.
    pub fn open(
        path: &Path,
        journal: &Path,
        generation: u64,
        now: Option<BootTime>,
        window: Duration,
    ) -> (Start, Reason, Option<Self>) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let existed = path.exists();
        let opened = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path);
        let Ok(file) = opened else {
            return (Start::Cold, Reason::Unreadable, None);
        };
        let Ok(metadata) = file.metadata() else {
            return (Start::Cold, Reason::Unreadable, None);
        };
        let identity = identity_of(&metadata);
        let mut decided = (Start::Cold, Reason::Unreadable);
        let mut kept = None;
        let written = locked(&file, |file| {
            let read = read_ledger(file)?;
            decided = match (&read, existed) {
                (None, false) => (Start::Cold, Reason::NoLedger),
                (None, true) => (Start::Cold, Reason::Unreadable),
                (Some(ledger), _) => ledger.decide(identity, generation, journal, now, window),
            };
            let mut ledger = read.unwrap_or(Ledger {
                identity,
                opened: BTreeSet::new(),
                cold: BTreeSet::new(),
                kept: BTreeMap::new(),
                synced: BTreeMap::new(),
            });
            if decided.0 == Start::Fresh {
                kept = ledger.kept.get(&generation).copied();
            }
            ledger.identity = identity;
            ledger.open(generation, decided.0);
            ledger.synced_at(generation, now);
            write_ledger(file, &ledger)
        });
        if written.is_err() {
            return (Start::Cold, Reason::Unreadable, None);
        }
        if !existed {
            if let Some(parent) = path.parent().and_then(|dir| File::open(dir).ok()) {
                let _ = parent.sync_all();
            }
        }
        let (start, reason) = decided;
        let opened = Self {
            path: path.to_path_buf(),
            file,
            generation,
            kept,
            synced: now,
            beat: window / 2,
        };
        (start, reason, Some(opened))
    }

    /// For a Fresh start of a generation whose Cold start settled here: the
    /// gate's release bound, which the seat refuses votes at or below again
    /// (the engine's `with_kept_cold_start`).
    pub fn kept(&self) -> Option<u64> {
        self.kept
    }

    /// Where the ledger is.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Records that the seat runs at `now`, durably.
    pub fn sync(&mut self, now: Option<BootTime>) -> std::io::Result<()> {
        self.update(now, |_| {})
    }

    /// [`Self::sync`] once half a window passed since the last one, so a
    /// restart of a seat that ran until now reads it as running. Without a
    /// boot clock nothing is due: a restart reads such a ledger Cold
    /// whatever it holds, so a write every beat would only cost the disk.
    pub fn beat(&mut self, now: Option<BootTime>) -> std::io::Result<()> {
        let age = self
            .synced
            .zip(now)
            .and_then(|(synced, now)| synced.age(now));
        let due = now.is_some() && age.is_none_or(|age| age >= self.beat);
        if due {
            self.sync(now)?;
        }
        Ok(())
    }

    /// The seat's cold gate settled at release bound `bound`: clears its
    /// generation's cold mark, so a restart from its journal reads Fresh
    /// again, and keeps `bound` for it ([`Self::kept`]); synced at `now`.
    pub fn settle(&mut self, now: Option<BootTime>, bound: u64) -> std::io::Result<()> {
        let generation = self.generation;
        self.update(now, |ledger| {
            ledger.cold.remove(&generation);
            let kept = ledger.kept.entry(generation).or_default();
            *kept = (*kept).max(bound);
        })
    }

    /// Under the file's lock, reads the ledger as it is now (another host of
    /// this filter may have written it), applies `change`, sets this
    /// generation's sync time and writes it. A ledger that cannot be read is
    /// left as it is (a start reads it Cold) and fails the write.
    fn update(
        &mut self,
        now: Option<BootTime>,
        change: impl FnOnce(&mut Ledger),
    ) -> std::io::Result<()> {
        let generation = self.generation;
        locked(&self.file, |file| {
            let mut ledger = read_ledger(file)?.ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "vote ledger unreadable")
            })?;
            change(&mut ledger);
            ledger.synced_at(generation, now);
            write_ledger(file, &ledger)
        })?;
        self.synced = now;
        Ok(())
    }
}

/// Runs `work` on `file` holding its exclusive lock (across processes and
/// across this process's other handles of the same file).
fn locked<T>(file: &File, work: impl FnOnce(&File) -> std::io::Result<T>) -> std::io::Result<T> {
    file.lock()?;
    let done = work(file);
    let unlocked = file.unlock();
    let done = done?;
    unlocked?;
    Ok(done)
}

/// The ledger in `file` from its start: `None` if empty or unparsable.
fn read_ledger(mut file: &File) -> std::io::Result<Option<Ledger>> {
    file.seek(SeekFrom::Start(0))?;
    let mut text = String::new();
    if file.read_to_string(&mut text).is_err() {
        return Ok(None);
    }
    Ok(Ledger::parse(&text))
}

/// Replaces `file`'s contents with `ledger`, durably.
fn write_ledger(mut file: &File, ledger: &Ledger) -> std::io::Result<()> {
    let text = ledger.render();
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

/// Whether a journal directory holds any file.
fn holds_records(journal: &Path) -> bool {
    std::fs::read_dir(journal).is_ok_and(|mut entries| entries.next().is_some())
}

/// This machine's id (the first 64 bits of `/etc/machine-id`), or 0.
fn machine_id() -> u64 {
    ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .find_map(|path| {
            let text = std::fs::read_to_string(path).ok()?;
            u64::from_str_radix(text.trim().get(..16)?, 16).ok()
        })
        .unwrap_or(0)
}

#[cfg(unix)]
fn identity_of(metadata: &std::fs::Metadata) -> Identity {
    use std::os::unix::fs::MetadataExt as _;
    Identity {
        machine: machine_id(),
        device: metadata.dev(),
        inode: metadata.ino(),
    }
}

#[cfg(not(unix))]
fn identity_of(_: &std::fs::Metadata) -> Identity {
    Identity {
        machine: machine_id(),
        device: 0,
        inode: 0,
    }
}
