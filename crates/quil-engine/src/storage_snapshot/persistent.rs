//! Local, durable sector pool. Fixed capacities and IDs survive changes to
//! logical shard ownership. Leases prevent two concurrent leaves selecting the
//! same physical sector; GLOBAL independently enforces that invariant.
use super::seat_leaves::SeatLeaves;
use super::*;
use crate::storage_labels::{committed_cap, LabelStore, Labelling, Refusal, Stage, SECTORS_DIR};
use quil_crypto::{
    persistent_storage as sector,
    storage_hash::{self as hash, Kernel},
    storage_proof::{self as proof, LabelSource, MerkleCap, Node, Step, Tree},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

/// An expected wait of a leaf's encode: on GLOBAL certifying its sector
/// ([`UNCERTIFIED`]), or on a sector initialization slot; or of a sector's
/// set-up or repair on the labelling holding its count
/// ([`Refusal::Busy`]). Its storage job
/// logs it as one, never as a failure at each retry (2026-11-19: on a
/// 9-seat node the two were 55 failure warns in 12 hours).
fn waiting(what: &str) -> QuilError {
    QuilError::StorageWaiting(what.into())
}

fn io(error: std::io::Error) -> QuilError {
    unavailable(format!("persistent sector: {error}"))
}
fn digest(bytes: &[u8]) -> [u8; 32] {
    use sha3::Digest as _;
    sha3::Sha3_256::digest(bytes).into()
}
fn atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = path.with_extension(format!(
        "{}-{}.tmp",
        std::process::id(),
        SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(io)?;
    // Failed, it removes its own file: a write retried at every poll left
    // one more at each (2026-11-20).
    if let Err(error) = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&tmp, path))
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(io(error));
    }
    File::open(path.parent().unwrap())
        .and_then(|f| f.sync_all())
        .map_err(io)
}
/// [`atomic`], unless `path` holds `bytes` already. A leaf reserves its
/// sector again at every GLOBAL frame ([`prewarm_sectors`]), and its lease
/// and mapping seldom change: written again each time, a node holding 60
/// sectors synced files and directories 240 times a frame or more, a third
/// or more of its filesystem's journal commits, each about 40 KB on disk
/// (2026-11-11). Nothing is lost: [`atomic`] is these files' only writer,
/// and it synced the bytes read back before renaming them into place.
fn atomic_unless_held(path: &Path, bytes: &[u8]) -> Result<()> {
    if fs::read(path).is_ok_and(|held| held == bytes) {
        return Ok(());
    }
    atomic(path, bytes)
}
fn home(store: &LabelStore, member: &[u8]) -> PathBuf {
    store
        .directory()
        .join(SECTORS_DIR)
        .join(hex::encode(member))
}

fn sector_directory(path: &Path) -> bool {
    path.is_dir()
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The file a sector's [`Relabel`] is kept in, with the certificate it is
/// for.
const RELABEL: &str = "relabel";

/// A sector's certificate proof made without labels kept failed, as a
/// certificate whose columns differ from its labels fails it (2026-11-20:
/// below the labels' disk floor such a sector labelled itself again at
/// every poll to fail the same proof), or one opened from labels kept
/// failed the check GLOBAL applies, as labels wrong when made fail it. It
/// is labelled again once, as kept labels found damaged are, and takes the
/// certificate its labels give; one whose next proof fails too, before any
/// was made, is given up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Relabel {
    /// Labelled again ([`initialize`]) before any other proof.
    Asked = 0,
    /// Labelled again, to the same certificate or another: one more
    /// failed proof gives it up.
    Done = 1,
    /// Not labelled again in a failed proof's turn, and no proof is made
    /// for it without labels kept: it is set up again ([`setup_due`]), so
    /// its labels are kept once there is room for them, and it is proven
    /// from them. Kept labels that fail it are discarded, so it is
    /// labelled at most once an epoch until they are made right.
    GivenUp = 2,
}

/// What moves a sector's [`Relabel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelabelEvent {
    /// Its certificate proof failed: made without labels kept, or opened
    /// from labels kept that are not the sector's.
    ProofFailed,
    /// It was labelled again, to the same certificate or another.
    Relabelled,
    /// A certificate proof for it was made, with labels kept or not.
    Proven,
}

/// What a poll does for a sector with no labels kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnkeptStep {
    /// Prove it, labelled where the proof needs it.
    Prove,
    /// Label it again first ([`initialize`]).
    Relabel,
    /// Set it up again, so its labels are kept once there is room for
    /// them; no proof is made before they are.
    KeepLabels,
}

impl Relabel {
    /// Where a sector stands after `event`, from `state`: the one owner of
    /// every move, each state with its exit. A proof made ends every state.
    fn after(state: Option<Relabel>, event: RelabelEvent) -> Option<Relabel> {
        match (state, event) {
            (_, RelabelEvent::Proven) => None,
            (None, RelabelEvent::ProofFailed) => Some(Relabel::Asked),
            (Some(Relabel::Done), RelabelEvent::ProofFailed) => Some(Relabel::GivenUp),
            (Some(Relabel::Asked), RelabelEvent::Relabelled) => Some(Relabel::Done),
            // A failed proof leaves an asked or given up sector so, and
            // only an asked one is labelled again for its state.
            (state, _) => state,
        }
    }
    /// What a poll does for a sector in `state` with no labels kept.
    fn unkept_step(state: Option<Relabel>) -> UnkeptStep {
        match state {
            None | Some(Relabel::Done) => UnkeptStep::Prove,
            Some(Relabel::Asked) => UnkeptStep::Relabel,
            Some(Relabel::GivenUp) => UnkeptStep::KeepLabels,
        }
    }
}

/// Sectors whose [`Relabel`] could not be written, as a full disk refuses
/// it, by directory: the certificate and the state they were to take. No
/// proof is made for them without labels kept, nor are they labelled
/// again, until that state is written (2026-11-20: unwritten, each poll
/// labelled the sector in memory to fail the same proof).
static UNMARKED: Mutex<std::collections::BTreeMap<PathBuf, (Vec<u8>, Relabel)>> =
    Mutex::new(std::collections::BTreeMap::new());

/// Why a sector is set up ([`setup_turn`]).
#[derive(Clone, Copy)]
enum SetupFor<'a> {
    /// Its first setup: no certificate is on disk yet.
    First,
    /// Labelled again for its certificate on disk: its proof made without
    /// labels kept failed ([`UnkeptStep::Relabel`]), or its last layer or
    /// kept labels are damaged.
    Again(&'a Sector),
    /// To keep its labels, while refused room ([`UnkeptStep::KeepLabels`]).
    KeepLabels(&'a Sector),
    /// Its certificate proof: made without labels kept, it labels it in
    /// full as a setup does ([`proof::prove_seal`]), or, its last layer
    /// damaged or its proof failed, hands its turn to [`SetupFor::Again`];
    /// made from labels kept, it reserves the labelling peak and reads and
    /// hashes its whole last layer.
    Prove(&'a Sector),
}

/// A sector's last setup ([`setup_due`]).
struct SetupTried {
    /// The certificate it was set up for; `None` for its first.
    cert: Option<Vec<u8>>,
    /// The epoch it began in.
    began: u64,
    /// Its [`Turn`] spent: `Some(None)` until a gate reads it, then the
    /// epoch that gate ran in.
    fruitless: Option<Option<u64>>,
}

/// Each sector's [`SetupTried`], by directory.
static SETUP_TRIED: Mutex<std::collections::BTreeMap<PathBuf, SetupTried>> =
    Mutex::new(std::collections::BTreeMap::new());

/// Whether the sector in `dir` is set up now, in `epoch`: the one gate of
/// every way into a setup, and of its certificate proof ([`setup_turn`]).
/// Each reserves its memory and labels the sector, or, refused room or
/// damaged, reads and hashes its whole last layer (up to 2 GiB). One whose
/// turn was spent ([`Turn`]) runs again, as does any other of the same
/// certificate, only in an epoch after the one a gate first read that end
/// in (2026-11-20: a first setup whose last layer could not be written, a
/// relabel whose record could not, a run ending past its epoch, and a
/// proof whose cache could not each labelled in full again at the next
/// poll). One to keep its
/// labels also runs once an epoch unless the free space read fits them,
/// as room an admission makes ([`LabelStore::admit_or_refusal`]) is not
/// read here.
fn setup_due(store: &LabelStore, dir: &Path, setup: SetupFor, epoch: u64) -> bool {
    let (cert, fits) = match setup {
        SetupFor::First => (None, None),
        SetupFor::Again(sector) | SetupFor::Prove(sector) => (Some(sector.cert.to_bytes()), None),
        SetupFor::KeepLabels(sector) => (
            Some(sector.cert.to_bytes()),
            Some(
                store
                    .for_profile(sector.cert.profile)
                    .sector_labels_fit(sector.cert.n),
            ),
        ),
    };
    let mut tried = SETUP_TRIED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(last) = tried.get_mut(dir).filter(|last| last.cert == cert) {
        if let Some(ended) = &mut last.fruitless {
            if epoch <= *ended.get_or_insert(epoch) {
                return false;
            }
        }
        if fits == Some(false) && last.began == epoch {
            return false;
        }
    }
    let now = SetupTried {
        cert,
        began: epoch,
        fruitless: None,
    };
    tried.insert(dir.to_owned(), now);
    true
}

/// A sector's turn to be set up or proven, that [`setup_turn`] gave: it
/// holds the sector's `resuming` lock. Dropped, it is spent: the next of
/// the same certificate runs only in an epoch after the one a gate first
/// reads that in ([`setup_due`]), unless [`Turn::end`] refunded it first.
/// Each way out of its work, an error or one not named here, so costs at
/// most an epoch, never a full labelling or a last layer read at every
/// poll (2026-11-21: a turn stayed free unless its way out recorded its
/// end, and each way out that did not repeated that work at every poll).
struct Turn {
    dir: PathBuf,
    /// The certificate set up again or proven; `None` for a first setup.
    cert: Option<sector::Certificate>,
    refunded: std::sync::atomic::AtomicBool,
    _lock: File,
}

impl Turn {
    /// End the turn on `result`, the one classifier of how its work ended:
    /// refunded, so the next is due at once, for a wait or a stop, which
    /// goes on from the whole layers it kept, or its goal reached (`goal`
    /// of what it made); spent otherwise.
    fn end<T>(&self, result: &Result<T>, goal: impl FnOnce(&T) -> bool) {
        let refunded = match result {
            Ok(made) => goal(made),
            Err(QuilError::StorageWaiting(_) | QuilError::StorageWorkStopped(_)) => true,
            Err(_) => false,
        };
        self.refunded
            .store(refunded, std::sync::atomic::Ordering::SeqCst);
    }

    /// End a setup's turn. Its goal: the sector set up the first time, or,
    /// set up again, another certificate or its labels kept (`kept`). One
    /// refused room before it labelled (`labelled` false) waits for room,
    /// as the gate paces it by its room probe ([`setup_due`]).
    fn set_up(&self, result: &Result<Sector>, labelled: bool, kept: impl FnOnce(&Sector) -> bool) {
        self.end(result, |sector| match &self.cert {
            None => true,
            Some(old) => sector.cert != *old || !labelled || kept(sector),
        });
    }

    /// End a proof's turn: its goal is the proof made and cached.
    fn proven(&self, result: &Result<Vec<u8>>) {
        self.end(result, |_| true);
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        if self.refunded.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        if let Some(tried) = SETUP_TRIED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(&self.dir)
        {
            tried.fruitless = Some(None);
        }
    }
}

/// The turn of the sector in `dir` to be set up or proven, `None` while
/// another holds it or none is due ([`setup_due`]).
fn setup_turn(store: &LabelStore, dir: &Path, setup: SetupFor, epoch: u64) -> Result<Option<Turn>> {
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("resuming"))
        .map_err(io)?;
    if lock.try_lock().is_err() || !setup_due(store, dir, setup, epoch) {
        return Ok(None);
    }
    #[cfg(test)]
    if !matches!(setup, SetupFor::Prove(_)) {
        tests::count_resume(dir);
    }
    let cert = match setup {
        SetupFor::First => None,
        SetupFor::Again(sector) | SetupFor::KeepLabels(sector) | SetupFor::Prove(sector) => {
            Some(sector.cert)
        }
    };
    Ok(Some(Turn {
        dir: dir.to_owned(),
        cert,
        refunded: std::sync::atomic::AtomicBool::new(false),
        _lock: lock,
    }))
}

#[derive(Clone)]
struct Sector {
    dir: PathBuf,
    cert: sector::Certificate,
    certified: bool,
}
impl Sector {
    fn load(dir: PathBuf) -> Result<Option<Self>> {
        let bytes = match fs::read(dir.join("certificate")) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        if bytes.len() != sector::Certificate::BYTES + 1
            && bytes.len() != sector::Certificate::PROFILED_BYTES + 1
        {
            return Err(unavailable("sector metadata length".into()));
        }
        let cert = sector::Certificate::parse(&bytes[..bytes.len() - 1])
            .ok_or_else(|| unavailable("sector metadata is invalid".into()))?;
        if bytes[bytes.len() - 1] > 1 {
            return Err(unavailable("sector certification flag".into()));
        }
        Ok(Some(Self {
            dir,
            cert,
            certified: bytes[bytes.len() - 1] == 1,
        }))
    }
    fn save(&self) -> Result<()> {
        let mut bytes = self.cert.to_bytes();
        bytes.push(u8::from(self.certified));
        atomic(&self.dir.join("certificate"), &bytes)
    }
    fn cap(&self) -> Result<MerkleCap> {
        let cap = MerkleCap::from_bytes(&fs::read(self.dir.join("cap")).map_err(io)?)
            .ok_or_else(|| unavailable("sector cap is invalid".into()))?;
        if cap.n != self.cert.n || cap.commitment(Tree::Replica) != self.cert.labels {
            return Err(unavailable("sector cap differs from certificate".into()));
        }
        Ok(cap)
    }
    fn last(&self) -> Result<Vec<hash::Digest>> {
        #[cfg(test)]
        tests::count_last_read(&self.dir);
        let mut file = File::open(self.dir.join("last")).map_err(io)?;
        if file.metadata().map_err(io)?.len() != self.cert.n * 32 {
            return Err(unavailable("sector last layer is short".into()));
        }
        let mut out = Vec::with_capacity(self.cert.n as usize);
        let mut bytes = vec![0; 1024 * 32];
        for at in (0..self.cert.n).step_by(1024) {
            let bytes = &mut bytes[..(self.cert.n - at).min(1024) as usize * 32];
            file.read_exact(bytes).map_err(io)?;
            out.extend(
                hash::digests_from_bytes(bytes)
                    .ok_or_else(|| unavailable("noncanonical sector label".into()))?,
            );
        }
        Ok(out)
    }
    /// Whether the last layer on disk commits to the certificate.
    fn last_matches(&self) -> bool {
        #[cfg(test)]
        tests::count_last_check(&self.dir);
        self.last()
            .is_ok_and(|last| last_commits(&last, &self.cert))
    }
    /// Where its proof made without labels kept stands, for its certificate
    /// on disk ([`Relabel`]): `None` when its proof never failed so.
    fn relabel(&self) -> Option<Relabel> {
        let bytes = fs::read(self.dir.join(RELABEL)).ok()?;
        let (state, cert) = bytes.split_last()?;
        if *cert != self.cert.to_bytes()[..] {
            return None;
        }
        [Relabel::Asked, Relabel::Done, Relabel::GivenUp]
            .into_iter()
            .find(|relabel| *relabel as u8 == *state)
    }
    /// Record where its proof made without labels kept stands, for its
    /// certificate on disk.
    fn mark_relabel(&self, relabel: Relabel) -> Result<()> {
        let mut bytes = self.cert.to_bytes();
        bytes.push(relabel as u8);
        atomic(&self.dir.join(RELABEL), &bytes)
    }
    /// Record `relabel`, or with `None` remove its record.
    fn set_relabel(&self, relabel: Option<Relabel>) -> Result<()> {
        match relabel {
            Some(relabel) => self.mark_relabel(relabel),
            None => match fs::remove_file(self.dir.join(RELABEL)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io(e)),
                _ => Ok(()),
            },
        }
    }
    /// Move its [`Relabel`] on `event`, written, and an unwritten one
    /// forgotten once a proof is made.
    fn relabel_event(&self, event: RelabelEvent) -> Result<Option<Relabel>> {
        let relabel = Relabel::after(self.relabel(), event);
        self.set_relabel(relabel)?;
        if event == RelabelEvent::Proven {
            self.unmarked_written();
        }
        Ok(relabel)
    }
    /// The [`Relabel`] it was to take when that could not be written
    /// ([`UNMARKED`]), for its certificate on disk.
    fn unmarked(&self) -> Option<Relabel> {
        let unmarked = UNMARKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (cert, relabel) = unmarked.get(&self.dir)?;
        (*cert == self.cert.to_bytes()).then_some(*relabel)
    }
    fn hold_unmarked(&self, relabel: Relabel) {
        UNMARKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(self.dir.clone(), (self.cert.to_bytes(), relabel));
    }
    fn unmarked_written(&self) {
        UNMARKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.dir);
    }
    /// Whether a repair found the sector's labels, made again, to differ
    /// from its certificate: it is not labelled again, and no leaf is
    /// reserved in it, until its certificate is set up anew.
    fn given_up(&self) -> bool {
        fs::read(self.dir.join("repair-failed")).is_ok_and(|bytes| bytes == self.cert.to_bytes())
    }
}

fn reserve(
    store: &LabelStore,
    member: &[u8],
    leaf: &[u8],
    epoch: u64,
    exact: u64,
) -> Result<(PathBuf, [u8; 32], u64)> {
    try_reserve(store, member, leaf, epoch, exact)?.ok_or_else(|| waiting(SLOTS_OCCUPIED))
}

/// The refusal of a reservation while every sector initialization slot is
/// held; the seal report classifies by it
/// (`crate::seal_report::Reason::classify`).
pub(crate) const SLOTS_OCCUPIED: &str = "sector initialization slots are occupied";

/// The refusal of a sector's set-up while another task initializes it; the
/// seal report classifies by it (`crate::seal_report::Reason::classify`).
pub(crate) const INITIALIZING: &str = "sector initialization already runs";

fn sector_lane(member: &[u8], id: &[u8; 32]) -> Vec<u8> {
    [b"persistent sector/".as_slice(), member, id].concat()
}

/// The capacity to label for `exact` nodes: 25% growth headroom, rounded to a
/// power of two, no less than GLOBAL certifies.
fn sector_nodes(exact: u64) -> Option<u64> {
    let floor = sector_floor();
    sector::capacity(exact.saturating_add(exact.div_ceil(4)).max(floor))
}

#[cfg(not(test))]
fn sector_floor() -> u64 {
    quil_types::consensus::min_sector_nodes()
}

/// Unit tests label small sectors on every thread, spawned ones included,
/// unless the labelling thread sets its own floor.
#[cfg(test)]
fn sector_floor() -> u64 {
    use quil_types::consensus::min_sector_nodes_thread_override;
    min_sector_nodes_thread_override().unwrap_or(2)
}

fn try_reserve(
    store: &LabelStore,
    member: &[u8],
    leaf: &[u8],
    epoch: u64,
    exact: u64,
) -> Result<Option<(PathBuf, [u8; 32], u64)>> {
    let profile = quil_types::consensus::storage_seal_profile(epoch);
    let root = home(store, member);
    fs::create_dir_all(&root).map_err(io)?;
    let lock = File::open(&root).map_err(io)?;
    lock.lock().map_err(io)?;
    // A creator holds this lock through publication. Hidden staging directories
    // found here are interrupted reservations, never initialized sector data.
    for entry in fs::read_dir(&root).map_err(io)?.flatten() {
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(".new-sector-"))
            && entry.path().is_dir()
        {
            fs::remove_dir_all(entry.path()).map_err(io)?;
        }
    }
    let leaf_hash = digest(leaf);
    let mapping = root.join(format!("leaf-{}", hex::encode(leaf_hash)));
    let mapped = fs::read(&mapping)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok());
    if let Some(id) = mapped {
        let dir = root.join(hex::encode(id));
        if matches!(Sector::load(dir.clone()), Ok(None)) {
            if let Ok(bytes) = fs::read(dir.join("reservation")) {
                if (bytes.len() == 48 || bytes.len() == 52) && bytes[16..48] == leaf_hash {
                    let n = u64::from_be_bytes(bytes[..8].try_into().unwrap());
                    if sector::padded_nodes_allowed(exact, n) {
                        atomic_unless_held(&dir.join(format!("lease-{epoch}")), &leaf_hash)?;
                        return Ok(Some((dir, id, n)));
                    }
                }
            }
        }
    }
    let mut candidates = Vec::new();
    for entry in fs::read_dir(&root).map_err(io)?.flatten() {
        if !sector_directory(&entry.path()) {
            continue;
        }
        // A sector that cannot be read is skipped here: the certificate
        // poll reports it, and it holds back no other leaf. A sector given
        // up is skipped too: its leaves go to another.
        if let Ok(Some(sector)) = Sector::load(entry.path()) {
            if sector.cert.n >= exact && !sector.given_up() {
                candidates.push(sector);
            }
        }
    }
    candidates.sort_by_key(|s| (Some(s.cert.sector) != mapped, s.cert.n, s.cert.sector));
    for candidate in candidates {
        for entry in fs::read_dir(&candidate.dir).map_err(io)?.flatten() {
            let old = entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_prefix("lease-")?.parse::<u64>().ok());
            if old.is_some_and(|old| old.saturating_add(4) < epoch) {
                let _ = fs::remove_file(entry.path());
            }
        }
        let lease = candidate.dir.join(format!("lease-{epoch}"));
        match fs::read(&lease) {
            Ok(owner) if owner != leaf_hash => continue,
            Ok(_) => {}
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(e)),
            Err(_) => atomic(&lease, &leaf_hash)?,
        }
        if mapped != Some(candidate.cert.sector) {
            atomic(&mapping, &candidate.cert.sector)?;
        }
        return Ok(Some((
            candidate.dir,
            candidate.cert.sector,
            candidate.cert.n,
        )));
    }
    // A crash during initialization reuses its reservation and kept layers.
    let pending = root.join(format!("pending-{epoch}-{}", hex::encode(leaf_hash)));
    if let Ok(bytes) = fs::read(&pending) {
        if bytes.len() == 40 {
            let id: [u8; 32] = bytes[..32].try_into().unwrap();
            let n = u64::from_be_bytes(bytes[32..].try_into().unwrap());
            if sector::padded_nodes_allowed(exact, n) {
                return Ok(Some((root.join(hex::encode(id)), id, n)));
            }
        }
    }
    // Bound retained uncertified caches by CPU slots, not one global sector.
    // LabelStore admission separately reserves their disk bytes and RAM.
    let mut pending_count = 0usize;
    for entry in fs::read_dir(&root).map_err(io)?.flatten() {
        if !sector_directory(&entry.path()) {
            continue;
        }
        if Sector::load(entry.path()).is_ok_and(|s| !s.is_some_and(|s| s.certified)) {
            pending_count += 1;
        }
    }
    if pending_count >= crate::storage_jobs::job_slots() {
        return Ok(None);
    }
    let n = sector_nodes(exact)
        .ok_or_else(|| unavailable("snapshot exceeds maximum sector size".into()))?;
    let mut seed = b"quil/local-sector-id/v1".to_vec();
    seed.extend_from_slice(member);
    seed.extend_from_slice(leaf);
    seed.extend_from_slice(&epoch.to_be_bytes());
    seed.extend_from_slice(&n.to_be_bytes());
    if profile != sector::Profile::Eleven {
        seed.extend_from_slice(profile.tag());
    }
    let id = digest(&seed);
    let dir = root.join(hex::encode(id));
    // Publish the directory only after its recovery metadata is durable.
    // A crash between mkdir and reservation must not block the entire pool.
    let staged = root.join(format!(
        ".new-sector-{}-{}",
        hex::encode(id),
        std::process::id()
    ));
    fs::create_dir_all(&staged).map_err(io)?;
    atomic(
        &staged.join("reservation"),
        &[
            n.to_be_bytes().as_slice(),
            &epoch.to_be_bytes(),
            &leaf_hash,
            if profile == sector::Profile::Eleven {
                &[]
            } else {
                profile.tag().as_slice()
            },
        ]
        .concat(),
    )?;
    fs::rename(&staged, &dir).map_err(io)?;
    File::open(&root).and_then(|f| f.sync_all()).map_err(io)?;
    atomic(&dir.join(format!("lease-{epoch}")), &leaf_hash)?;
    atomic(&mapping, &id)?;
    atomic(&pending, &[id.as_slice(), &n.to_be_bytes()].concat())?;
    Ok(Some((dir, id, n)))
}

#[cfg(test)]
fn initialize(
    store: &LabelStore,
    member: &[u8],
    epoch: u64,
    dir: PathBuf,
    id: [u8; 32],
    n: u64,
    stop: &(dyn Fn() -> bool + Sync),
) -> Result<Sector> {
    initialize_with_progress(store, member, epoch, dir, id, n, stop, &|_| {})
}

fn initialize_with_progress(
    store: &LabelStore,
    member: &[u8],
    epoch: u64,
    dir: PathBuf,
    id: [u8; 32],
    n: u64,
    stop: &(dyn Fn() -> bool + Sync),
    layers: &dyn Fn(usize),
) -> Result<Sector> {
    let reservation = fs::read(dir.join("reservation")).map_err(io)?;
    let profile = match reservation.len() {
        48 => sector::Profile::Eleven,
        52 => sector::Profile::from_tag(&reservation[48..])
            .ok_or_else(|| unavailable("sector reservation profile".into()))?,
        _ => return Err(unavailable("sector reservation length".into())),
    };
    let view = store.for_profile(profile);
    let store = &view;
    let params = store.params();
    let guard = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("initializing"))
        .map_err(io)?;
    if guard.try_lock().is_err() {
        return Err(unavailable(INITIALIZING.into()));
    }
    let previous = Sector::load(dir.clone())?;
    if let Some(sector) = &previous {
        if sector.certified || store.find(epoch, member, &id, |count| count == n).is_some() {
            return Ok(sector.clone());
        }
    }
    // Kept labels that are not whole are labelled again rather than set up
    // from: a certificate committing to them could never be proven.
    let kept = store
        .find(epoch, member, &id, |count| count == n)
        .and_then(|kept| match kept.wholly_verified_last_layer() {
            Some(last) => Some((last, kept.comm_c)),
            None => {
                warn!(epoch, sector = %hex::encode(id), nodes = n, scope = "local",
                    action = "check this node's disk and its kernel log for I/O errors if \
                              this recurs",
                    "storage labels kept for a sector do not match their column commitment, \
                     as a torn or damaged file on this node's disk leaves them; they are \
                     removed and the sector is labelled again before its certificate");
                drop(kept);
                store.discard_damaged(epoch, member, &id, n);
                None
            }
        });
    let (last, columns) = match kept {
        Some(pair) => pair,
        None => {
            let labelled = match store.admit_or_refusal(epoch, member, &id, n, Stage::Snapshot) {
                Ok(admitted) => match admitted.label_kept(params, stop, layers)? {
                    // Kept, or labelled to its end past room that ran out
                    // on the way and so not kept: the sector is set up
                    // from them either way.
                    Labelling::Labelled(labelled) => Some((labelled.last, labelled.comm_c)),
                    // Told to stop: it gave its memory back to more urgent
                    // work, or its caller stops. Not a failure: the next
                    // attempt goes on from the whole layers kept.
                    Labelling::Stopped { layers: kept } => {
                        return Err(QuilError::StorageWorkStopped(format!(
                            "initial labelling of sector {}, {kept} of {} whole layers kept \
                             to go on from",
                            hex::encode(id),
                            params.layers
                        )))
                    }
                    Labelling::Refused => None,
                },
                // The labelling that holds the count sets the sector up:
                // an expected wait, logged as one by its job, not a failure.
                Err(busy @ Refusal::Busy { .. }) => {
                    return Err(waiting(&format!(
                        "a new sector's labels not admitted to certify it: {busy}; it is set \
                         up once that labelling ends"
                    )))
                }
                // Below the disk floor, logged by the store once a sector
                // and epoch: labelled where it is needed instead, as by a
                // process that keeps no labels, its last layer kept as
                // every sector's is. One set up so already is not labelled
                // again: its proof labels it ([`poll_sector_certificates`]),
                // unless that proof failed ([`Relabel::Asked`]).
                Err(Refusal::Floor { .. }) => {
                    if let Some(sector) = previous
                        .as_ref()
                        .filter(|s| s.relabel() != Some(Relabel::Asked) && s.last_matches())
                    {
                        return Ok(sector.clone());
                    }
                    None
                }
            };
            #[cfg(test)]
            let labelled = tests::label_fault(&dir, n, labelled);
            match labelled {
                Some(pair) => pair,
                None => label_unkept(member, epoch, &id, n, store, stop, layers)?,
            }
        }
    };
    let kernel = store.labeller().kernel();
    let cap = MerkleCap::from_digests_with(kernel, &last, proof::seal_cap_height(n));
    let cert = sector::Certificate {
        profile,
        sector: id,
        n,
        columns,
        labels: cap.commitment(Tree::Replica),
    };
    if let Some(old) = previous.as_ref().filter(|old| old.cert != cert) {
        if old.certified {
            return Err(unavailable(
                "regenerated sector differs from committed labels".into(),
            ));
        }
        // Uncertified, its certificate is GLOBAL's only as a pending
        // precommit: the one its own labels give replaces it, rather than
        // the sector being labelled again at every poll.
        warn!(epoch, sector = %hex::encode(id), nodes = n, scope = "local",
            action = "check this node's disk and its kernel log for I/O errors if this recurs",
            "an uncertified sector's certificate on disk differs from the one its labels, \
             made again, give, as labels damaged before it was written leave it; it takes \
             theirs, and its precommit target and cached proofs are dropped");
        let _ = fs::remove_file(dir.join("capacity-target"));
        for entry in fs::read_dir(&dir).map_err(io)?.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("proof-"))
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    write_last(&dir, &last)?;
    atomic(&dir.join("cap"), &cap.to_bytes())?;
    let sector = Sector {
        dir,
        cert: sector::Certificate {
            profile,
            sector: id,
            n,
            columns,
            labels: cap.commitment(Tree::Replica),
        },
        certified: false,
    };
    #[cfg(test)]
    tests::before_save(&sector.dir);
    sector.save()?;
    // Labelled again after a proof that failed: its state goes on with the
    // certificate its labels give, until a proof is made. Left with the old
    // one, labels wrong another way each time would never give it up, and
    // given up it would be labelled more than once an epoch.
    if let Some(state) = previous.and_then(|old| old.relabel()) {
        sector.set_relabel(Relabel::after(Some(state), RelabelEvent::Relabelled))?;
    }
    Ok(sector)
}

/// Label sector `id` at `n` nodes where it is needed, as by a process that
/// keeps no labels: its last layer and column commitment, nothing on disk.
/// Told to stop, it is a stop with nothing kept to go on from.
fn label_unkept(
    member: &[u8],
    epoch: u64,
    id: &[u8; 32],
    n: u64,
    store: &LabelStore,
    stop: &dyn Fn() -> bool,
    layers: &dyn Fn(usize),
) -> Result<(Vec<hash::Digest>, Node)> {
    let (params, labeller) = (store.params(), store.labeller());
    let key = quil_crypto::sdr::replica_key(member, id, epoch);
    let labelled = proof::with_label_memory_budget(
        crate::storage_jobs::label_scratch_bytes(n, params),
        || {
            let on_step = &mut |step: Step| match step {
                Step::Layer(index, _) => layers(index + 1),
                Step::Restart => layers(0),
            };
            proof::label_leaf_until_with(&labeller, n, &key, params, on_step, stop)
        },
    );
    let Some((last, columns)) = labelled else {
        return Err(QuilError::StorageWorkStopped(format!(
            "initial labelling of sector {} without labels kept, nothing kept to go on from",
            hex::encode(id)
        )));
    };
    let cap = MerkleCap::from_digests_with(labeller.kernel(), &columns, proof::CAP_HEIGHT);
    Ok((last, cap.commitment(Tree::Column)))
}

/// Why a sector's failed proof turns the AVX2 kernel off.
const FAILED_PROOF: &str = "an uncertified sector's labels failed the check of its proof, and the \
     kernel may have made them";

/// A sector's certificate proof made without labels kept failed with
/// `error`: the sector is labelled again once before another proof, and
/// given up when one fails after that ([`Relabel`]). Should that not be
/// written, neither is done until it is ([`UNMARKED`]). The error, as the
/// proof's caller reports it.
fn unkept_proof_failed(sector: &Sector, target: u64, error: String) -> String {
    Kernel::distrust(FAILED_PROOF);
    let id = hex::encode(sector.cert.sector);
    let relabel = match sector.relabel_event(RelabelEvent::ProofFailed) {
        Ok(relabel) => relabel,
        Err(marked) => {
            let relabel = Relabel::after(sector.relabel(), RelabelEvent::ProofFailed);
            if let Some(relabel) = relabel {
                sector.hold_unmarked(relabel);
            }
            warn!(epoch = target, sector = %id, nodes = sector.cert.n, %error, %marked,
                scope = "local",
                action = "free disk space in this node's storage directory and check its disk; \
                          the sector goes on once this is written or its labels are kept",
                "an uncertified sector's certificate proof made without labels kept failed, \
                 and that could not be written; until it is, the sector is neither proven nor \
                 labelled again without labels kept");
            return format!("{error}; not marked to be labelled again: {marked}");
        }
    };
    if relabel == Some(Relabel::GivenUp) {
        warn!(epoch = target, sector = %id, nodes = sector.cert.n, %error, scope = "local",
            action = "free disk space above the labels' floor so its labels are kept, and \
                      check this node's disk and memory if this recurs",
            "an uncertified sector labelled again failed its certificate proof made without \
             labels kept once more; no proof is made for it until its labels are kept, which \
             is tried at each poll");
    } else {
        warn!(epoch = target, sector = %id, nodes = sector.cert.n, %error, scope = "local",
            action = "check this node's disk and its kernel log for I/O errors if this recurs",
            "an uncertified sector's certificate proof made without labels kept failed, as a \
             certificate written from damaged labels fails it; the sector is labelled again \
             once and takes the certificate its labels give");
    }
    error
}

/// The labels kept for a sector fail, with `error`, the check GLOBAL
/// applies to the seal opened from them, though they match its certificate:
/// they were wrong when made. What its caller does with them, by the state
/// this leaves ([`Relabel`]): asked, they are discarded and the sector is
/// labelled again in the proof's turn; given up, they are discarded and the
/// turn is spent, so it is labelled again ([`UnkeptStep::KeepLabels`]) in a
/// later epoch. `None` when that could not be written: they are left, so no
/// relabel goes uncounted, and checked again next epoch.
fn kept_labels_wrong(sector: &Sector, target: u64, error: &str) -> Option<Relabel> {
    Kernel::distrust(FAILED_PROOF);
    let marked = sector.relabel_event(RelabelEvent::ProofFailed);
    let next = match &marked {
        Ok(Some(Relabel::GivenUp)) => "labelled again already, it is given up: they are \
             discarded, and it is labelled again at most once an epoch, once there is room to \
             keep its labels, until they pass"
            .to_owned(),
        Ok(_) => "they are discarded and the sector is labelled again once, then proven with \
                  the certificate its new labels give"
            .to_owned(),
        Err(marked) => format!(
            "that could not be written ({marked}), so it is not labelled again yet and its \
             labels are checked again next epoch"
        ),
    };
    warn!(epoch = target, sector = %hex::encode(sector.cert.sector), nodes = sector.cert.n,
        %error, %next, scope = "local",
        action = "check this node's memory and disk if this recurs: the sector is certified \
                  once its labels are made right",
        "an uncertified sector's kept labels fail the check GLOBAL applies to its proof, as \
         labels wrong when made do; no proof is sent from them");
    marked.ok().flatten()
}

/// Write a sector's last layer whole, or leave the one there. Up to 2 GiB:
/// paced as the labels are, so the stores' synced commits never wait behind
/// all of it, on a repair as at setup.
fn write_last(dir: &Path, last: &[hash::Digest]) -> Result<()> {
    let path = dir.join("last.tmp");
    crate::storage_labels::write_digests_paced(&path, last).map_err(io)?;
    fs::rename(&path, dir.join("last")).map_err(io)
}

/// The sectors whose repair is queued or running, by directory: one repair
/// a sector at most, so a repair running longer than an epoch queues none
/// behind it.
static REPAIRING: Mutex<std::collections::BTreeSet<PathBuf>> =
    Mutex::new(std::collections::BTreeSet::new());

/// A sector's place in [`REPAIRING`], left as its repair ends or is dropped.
struct Repairing(PathBuf);
impl Drop for Repairing {
    fn drop(&mut self) {
        REPAIRING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.0);
    }
}

/// Whether a repair of the sector in `dir` is queued now: false when one
/// is queued or running already.
fn queue_repair(dir: &Path) -> bool {
    REPAIRING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(dir.to_owned())
}

/// Label a certified sector again on its lane, and rewrite its last layer
/// and cap from the labels when they match its certificate: the labels are
/// the sector's own, so a last layer damaged on disk is repaired. A sector
/// queues one repair at most; one whose labels, made again, differ from its
/// certificate is given up ([`Sector::given_up`]) and never labelled again.
fn repair_last(store: &LabelStore, member: &[u8], epoch: u64, sector: &Sector) {
    if sector.given_up() || !queue_repair(&sector.dir) {
        return;
    }
    let repairing = Repairing(sector.dir.clone());
    let store = store.for_profile(sector.cert.profile);
    let (member, sector) = (member.to_vec(), sector.clone());
    crate::storage_jobs::spawn(
        &sector_lane(&member, &sector.cert.sector),
        "sector repair",
        move || {
            let _repairing = repairing;
            let (id, n) = (sector.cert.sector, sector.cert.n);
            let order = crate::storage_jobs::AheadOrder {
                deferrable: false,
                seat_leaves: 1,
                seat: crate::storage_jobs::ahead_place(),
                leaf: 0,
            };
            let memory = crate::storage_jobs::reserve_ahead(
                crate::storage_labels::label_ahead_bytes(n),
                order,
                epoch,
                &crate::storage_jobs::stopping,
            )
            .ok_or_else(|| unavailable("sector repair stopped".into()))?;
            // A last layer made whole since the repair was queued, or a
            // sector given up, is labelled no more.
            if sector.given_up() || sector.last_matches() {
                return Ok(());
            }
            let stop = || {
                memory.wait_while_paused(&crate::storage_jobs::stopping);
                crate::storage_jobs::stopping() || memory.yield_requested()
            };
            let (last, comm_c) =
                match store.admit_or_refusal(epoch, &member, &id, n, Stage::Snapshot) {
                    Ok(admitted) => match admitted.label_kept(store.params(), &stop, &|_| {})? {
                        Labelling::Labelled(labelled) => (labelled.last, labelled.comm_c),
                        _ => return Err(unavailable("sector repair stopped".into())),
                    },
                    // An expected wait, as at its set-up: repaired once
                    // the labelling holding the count ends.
                    Err(busy @ Refusal::Busy { .. }) => {
                        return Err(waiting(&format!(
                            "a sector's labels not admitted to repair it: {busy}"
                        )))
                    }
                    // Below the disk floor, logged by the store: labelled
                    // where it is needed instead, nothing kept; stopped as
                    // the kept labelling stops.
                    Err(Refusal::Floor { .. }) => {
                        match label_unkept(&member, epoch, &id, n, &store, &stop, &|_| {}) {
                            Err(QuilError::StorageWorkStopped(_)) => {
                                return Err(unavailable("sector repair stopped".into()))
                            }
                            labelled => labelled?,
                        }
                    }
                };
            store.release_certified_sector(epoch, &member, &id);
            let height = proof::seal_cap_height(n);
            let cap = committed_cap(&last, height, Tree::Replica, &sector.cert.labels);
            let Some(cap) = cap.filter(|_| comm_c == sector.cert.columns) else {
                atomic(&sector.dir.join("repair-failed"), &sector.cert.to_bytes())?;
                warn!(epoch, sector = %hex::encode(id), nodes = n, scope = "local",
                    action = "check this node's disk and its kernel log for I/O errors",
                    "a certified sector labelled again does not match its certificate, as a \
                     damaged certificate file, or labels damaged before it was certified, \
                     leave it; it is given up: it is not labelled again, its last layer on \
                     disk is left as it is, and its leaves go to another sector");
                return Err(unavailable(
                    "relabelled sector differs from its certificate".into(),
                ));
            };
            write_last(&sector.dir, &last)?;
            atomic(&sector.dir.join("cap"), &cap.to_bytes())?;
            info!(epoch, sector = %hex::encode(id), nodes = n,
                "a certified sector was labelled again and its last layer rewritten");
            Ok(())
        },
    );
}

/// After a failed seal: when the sector's last layer on disk is missing or
/// differs from its certificate, label the sector again, warning once an
/// epoch. A leaf whose snapshot is unchanged is never encoded again, so a
/// registered replica's damaged last layer shows only in its seal. The mark
/// is checked before the layer, which each failing leaf would read again.
fn repair_if_torn(store: &LabelStore, member: &[u8], epoch: u64, sector: &Sector) {
    if repair_due(sector, epoch) && !sector.last_matches() {
        start_repair(store, member, epoch, sector);
    }
}

/// Whether a failing seal may start a repair of the sector this epoch: it
/// is not given up, and no repair is marked this epoch.
fn repair_due(sector: &Sector, epoch: u64) -> bool {
    !sector.given_up() && !sector.dir.join(format!("repair-{epoch}")).exists()
}

/// Mark the sector's repair this epoch and start it, warning once: a
/// failing seal found its last layer missing or differing from its
/// certificate.
fn start_repair(store: &LabelStore, member: &[u8], epoch: u64, sector: &Sector) {
    if atomic(&sector.dir.join(format!("repair-{epoch}")), &[]).is_err() {
        return;
    }
    warn!(epoch, sector = %hex::encode(sector.cert.sector), nodes = sector.cert.n,
        scope = "local", action = "check this node's disk and its kernel log for I/O errors",
        "a registered sector's last layer on disk is missing or does not match its \
         certificate, as a damaged or lost file leaves it; its seals fail until it is \
         labelled again, which starts now");
    repair_last(store, member, epoch, sector);
}

/// A registered sector's cap, rewritten from its last layer when the file is
/// damaged or missing and the layer matches the certificate, as the cap is
/// made from it; otherwise the layer is repaired as after a failed seal. A
/// cap that cannot be read fails every seal before one is made. The layer,
/// up to 2 GiB, is read once an epoch at most, under a reservation of its
/// size, and never for a sector given up: each failing leaf would read it
/// again. The reservation waits until the window of the seal of `epoch`
/// closes at most; the layer, not read then, is not known to be damaged, so
/// no repair starts, and the error names the cap's, then why there is no
/// memory: the wait gave up (`crate::storage_epoch_batch::memory_gave_up`)
/// or the node is stopping.
fn cap_or_repair(
    store: &LabelStore,
    member: &[u8],
    epoch: u64,
    sector: &Sector,
) -> Result<MerkleCap> {
    let error = match sector.cap() {
        Ok(cap) => return Ok(cap),
        Err(error) => error,
    };
    if !repair_due(sector, epoch) {
        return Err(error);
    }
    let whole = {
        // The seal of `epoch` is of the part two epochs before it.
        let bytes = sector.cert.n.saturating_mul(32);
        let _memory = super::seal_memory(bytes, epoch.saturating_sub(2))
            .map_err(|no_memory| unavailable(format!("{error}; {no_memory}")))?;
        sector
            .last()
            .ok()
            .and_then(|last| last_cap(&last, &sector.cert))
    };
    if let Some(cap) = whole {
        atomic(&sector.dir.join("cap"), &cap.to_bytes())?;
        warn!(epoch, sector = %hex::encode(sector.cert.sector), nodes = sector.cert.n,
            scope = "local",
            action = "check this node's disk and its kernel log for I/O errors",
            "a registered sector's cap on disk is damaged or missing; it was rewritten \
             from the sector's last layer, which matches its certificate");
        return Ok(cap);
    }
    start_repair(store, member, epoch, sector);
    Err(error)
}

/// Whether the files a sector's certificate proof would be made from are
/// its own: its last layer on disk commits to its certificate, and the
/// labels kept for it, checked as a snapshot checks them, hold that layer
/// under its column commitment.
fn proof_inputs_whole(
    kept: &crate::storage_labels::Kept,
    last: &[u8],
    cert: &sector::Certificate,
) -> bool {
    whole_last(last, cert)
        .is_some_and(|last| kept.comm_c == cert.columns && kept.verified_last_layer() == Some(last))
}

/// A sector's last layer, from its bytes on disk, when it commits to its
/// certificate.
fn whole_last(last: &[u8], cert: &sector::Certificate) -> Option<Vec<hash::Digest>> {
    let last = hash::digests_from_bytes(last)?;
    (last.len() as u64 == cert.n && last_commits(&last, cert)).then_some(last)
}

/// Whether a sector's last layer commits to its certificate's labels.
fn last_commits(last: &[hash::Digest], cert: &sector::Certificate) -> bool {
    last_cap(last, cert).is_some()
}

/// A last layer's cap, when it commits to its certificate's labels.
fn last_cap(last: &[hash::Digest], cert: &sector::Certificate) -> Option<MerkleCap> {
    let height = proof::seal_cap_height(cert.n);
    committed_cap(last, height, Tree::Replica, &cert.labels)
}

/// Whether a sector's cached certificate proof verifies as GLOBAL verifies
/// it, before it is sent again.
fn proof_verifies(
    member: &[u8; 32],
    cert: &sector::Certificate,
    epoch: u64,
    beacon: &[u8],
    bytes: &[u8],
) -> bool {
    use quil_execution::global_intrinsic::persistent_storage as protocol;
    let message = protocol::CapacityMessage {
        member: *member,
        epoch,
        certificate: *cert,
        signed_at: 0,
        signature: Vec::new(),
        proof: Vec::new(),
    };
    let root = message.root();
    protocol::verify_certificate(member, &cert.sector, epoch, cert.n, &root, beacon, bytes).is_ok()
}

/// The refusal of a leaf's encode while its sector is not certified; the
/// seal report classifies by it (`crate::seal_report::Reason::classify`).
pub(crate) const UNCERTIFIED: &str = "sector certification must finish before data registration";

/// Fail unless every one of `seat`'s leaves has a certified sector to be
/// encoded into ([`reserve`]), before any leaf asks for memory. The leaves
/// of a seat encode side by side, and one without such a sector fails the
/// seat's encode: a sibling waiting for memory meanwhile would make sector
/// labelling ahead, that of the very sector it lacks perhaps, give its
/// memory back for nothing (2026-11-18: on a 9-seat node, encodes held
/// memory for up to 2928 s and then failed on a sibling's uncertified
/// sector, while sector labelling stopped 25 times to give memory back).
///
/// A refusal is noted for the certificate poll, which reports where each
/// sector of the seat stands ([`seat_waits_report`]).
pub(super) fn sectors_certified(
    seat: &SeatLeaves,
    member: &[u8],
    store: Option<&LabelStore>,
) -> Result<()> {
    let store = store
        .ok_or_else(|| unavailable("persistent storage requires a sector directory".into()))?;
    let certified = leaves_certified(seat, member, store);
    note_seat_wait(seat, member, store, certified.as_ref().err());
    certified
}

/// [`sectors_certified`], unnoted.
fn leaves_certified(seat: &SeatLeaves, member: &[u8], store: &LabelStore) -> Result<()> {
    for (leaf, exact) in &seat.leaves {
        let (dir, _, _) = reserve(store, member, leaf, seat.epoch, *exact)?;
        if !Sector::load(dir)?.is_some_and(|sector| sector.certified) {
            return Err(waiting(UNCERTIFIED));
        }
    }
    Ok(())
}

/// How [`encode_leaf`] stored a leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LeafStored {
    /// Stored whole from the same source this epoch already: nothing
    /// written.
    Kept,
    /// Aliased to an earlier epoch's replica of the same data and sector.
    Aliased,
    /// Encoded and written.
    Written,
}

/// One persistent encode's leaves by how they were stored, and their
/// replica bytes, for its summary line ([`Tally::log`]).
#[derive(Default)]
pub(super) struct Tally {
    kept: AtomicU64,
    kept_bytes: AtomicU64,
    aliased: AtomicU64,
    written: AtomicU64,
    written_bytes: AtomicU64,
}
impl Tally {
    pub(super) fn count(&self, n: u64, stored: LeafStored) {
        let bytes = n.saturating_mul(proof::NODE_BYTES as u64);
        let (leaves, total) = match stored {
            LeafStored::Kept => (&self.kept, Some(&self.kept_bytes)),
            LeafStored::Aliased => (&self.aliased, None),
            LeafStored::Written => (&self.written, Some(&self.written_bytes)),
        };
        leaves.fetch_add(1, Ordering::Relaxed);
        if let Some(total) = total {
            total.fetch_add(bytes, Ordering::Relaxed);
        }
    }
    /// One line per encode, completed or not: a retry after a failure
    /// shows the leaves it kept rather than wrote again.
    pub(super) fn log(&self, captured: &Captured, completed: bool, seconds: u64) {
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let (kept, aliased, written) = (get(&self.kept), get(&self.aliased), get(&self.written));
        info!(epoch = captured.epoch, filter = %hex::encode(&captured.filter),
            leaves = captured.prefixes.len(), completed,
            leaves_not_reached = (captured.prefixes.len() as u64)
                .saturating_sub(kept + aliased + written),
            leaves_kept = kept, kept_bytes = get(&self.kept_bytes), leaves_aliased = aliased,
            leaves_written = written, written_bytes = get(&self.written_bytes), seconds,
            scope = "local",
            "persistent storage encode: leaves this epoch already stored whole from the same \
             data and sector are kept and not written again; `written_bytes` counts each \
             written leaf's whole replica");
    }
}

/// What `member`'s replica of a leaf encoded into the sector `cert`
/// certifies is encoded from, recorded beside it
/// ([`ReplicaStore::put_hash_source`]): the leaf's snapshot data and the
/// sector, whose certificate commits to the labels it is encoded with.
fn sector_leaf_source(
    captured: &Captured,
    member: &[u8],
    prefix: &[u32],
    cert: &sector::Certificate,
) -> [u8; 32] {
    use sha2::Digest as _;
    let plan = quil_execution::global_intrinsic::storage_snapshot::encode_plan(&[(
        captured.filter.clone(),
        captured.plan.clone(),
    )]);
    let mut hash = sha2::Sha256::new();
    hash.update(b"quil/storage-snapshot/persistent-leaf-source/v1");
    hash.update(captured.epoch.to_be_bytes());
    hash.update(captured.fingerprint(member, prefix));
    hash.update(cert.to_bytes());
    hash.update(plan);
    hash.finalize().into()
}

pub(super) fn encode_leaf(
    captured: &Captured,
    member: &[u8],
    prefix: &[u32],
    replicas: &ReplicaStore,
    store: Option<&LabelStore>,
    stop: &(dyn Fn() -> bool + Sync),
) -> Result<(u64, LeafStored)> {
    let store = store
        .ok_or_else(|| unavailable("persistent storage requires a sector directory".into()))?;
    if stop() {
        return Err(unavailable("persistent snapshot stopped".into()));
    }
    let leaf = quil_execution::global_intrinsic::leaf_id_bytes(&captured.filter, prefix);
    let exact = captured.node_count(prefix)?;
    let (dir, id, n) = reserve(store, member, &leaf, captured.epoch, exact)?;
    let sector = Sector::load(dir)?
        .filter(|sector| sector.certified)
        .ok_or_else(|| waiting(UNCERTIFIED))?;
    let fingerprint = captured.fingerprint(member, prefix);
    // A leaf stored whole into this sector this epoch, before a failure
    // later in the encode or a restart, would encode to the same replica:
    // it is kept, unless a node of it no longer hashes up to its
    // registration (2026-11-20: each retry of a seat's encode wrote every
    // leaf stored before the failure again whole, 512 MB each, as an
    // alias of the epoch's own leaf is refused).
    let source = sector_leaf_source(captured, member, prefix, &sector.cert);
    // Never late: nothing is labelled here, so it keeps its place in the
    // memory queue until the grace frame.
    let lookups = super::encode_lookup_memory(replicas, captured.epoch, stop, &|| false)?;
    match replicas.stored_from(captured.epoch, &leaf, &source, stop) {
        Ok(StoredFrom::Whole(_)) => {
            replicas.note_snapshot(captured.epoch, &leaf, &fingerprint)?;
            return Ok((n, LeafStored::Kept));
        }
        Ok(StoredFrom::Stopped) => return Err(unavailable("persistent snapshot stopped".into())),
        Ok(StoredFrom::Damaged(why)) => damaged_leaf(captured, &leaf, &why),
        Err(error) => damaged_leaf(captured, &leaf, &error.to_string()),
        Ok(StoredFrom::Unrecorded | StoredFrom::Other) => {}
    }
    if let Some(from) = replicas.snapshot_match(&leaf, &fingerprint)? {
        if let Some(old) = replicas.get_hash_leaf(from, &leaf)? {
            if sector::Registration::parse(&old.registration_root)
                .is_some_and(|r| r.certificate(old.n) == sector.cert)
                && replicas.alias_hash(captured.epoch, &leaf, from)?
            {
                replicas.put_hash_source(captured.epoch, &leaf, &source)?;
                replicas.note_snapshot(captured.epoch, &leaf, &fingerprint)?;
                return Ok((n, LeafStored::Aliased));
            }
        }
    }
    // Not held while the encode waits for its own.
    drop(lookups);
    if stop() {
        return Err(unavailable("persistent snapshot stopped".into()));
    }
    // Storing the replica looks up the records beside it.
    let storing = super::storing_bytes(n, replicas.records_beside_whole()?);
    let _memory = crate::storage_jobs::reserve_until_near(
        proof::encoding_owned_with_labels_bytes(n).max(storing),
        stop,
        &|| super::near_grace(captured.epoch),
        super::near_grace_from(captured.epoch),
    )
    .ok_or_else(|| unavailable("persistent encoding stopped waiting for memory".into()))?;
    let data = captured.leaf_data(prefix)?;
    if proof::data_node_count(data.len() as u64) != exact {
        return Err(unavailable(
            "snapshot layout metadata differs from data".into(),
        ));
    }
    let found = sector.last();
    // A last layer damaged or lost on disk since its sector was certified
    // would encode a replica whose proofs can never open it: check it against
    // the certificate first, as its encoding reads every node anyway.
    let whole = found
        .as_ref()
        .is_ok_and(|last| last_commits(last, &sector.cert));
    if !whole {
        // Once an epoch: the sector is labelled again, its labels being its
        // own, and its last layer rewritten when they match its certificate.
        let marker = sector.dir.join(format!("repair-{}", captured.epoch));
        if !marker.exists() && atomic(&marker, &[]).is_ok() {
            warn!(epoch = captured.epoch, sector = %hex::encode(id), nodes = n, scope = "local",
                action = "check this node's disk and its kernel log for I/O errors",
                "a certified sector's last layer on disk is missing or does not match its \
                 certificate, as a torn, damaged or lost file on this node's disk leaves it; \
                 the sector is labelled again, and its leaves are encoded once that ends");
            repair_last(store, member, captured.epoch, &sector);
        }
        return Err(unavailable(
            "sector last layer differs from its certificate; it is labelled again".into(),
        ));
    }
    let last = found?;
    let kernel = Kernel::detect();
    let encoded = proof::encode_owned_with_labels_with(kernel, data, n, &last, sector.cert.labels)
        .map_err(QuilError::InvalidArgument)?;
    let root = sector::Registration {
        profile: sector.cert.profile,
        data: encoded.comm_d,
        labels: sector.cert.labels,
        replica: encoded.comm_r,
        sector: id,
        columns: sector.cert.columns,
    };
    replicas.put_hash(
        captured.epoch,
        &leaf,
        &encoded.replica,
        &encoded.replica_cap.to_bytes(),
        &root.to_bytes(),
    )?;
    replicas.put_data_cap(captured.epoch, &leaf, &encoded.data_cap)?;
    replicas.put_hash_source(captured.epoch, &leaf, &source)?;
    replicas.note_snapshot(captured.epoch, &leaf, &fingerprint)?;
    Ok((n, LeafStored::Written))
}

fn damaged_leaf(captured: &Captured, leaf: &[u8], why: &str) {
    warn!(epoch = captured.epoch, filter = %hex::encode(&captured.filter),
        leaf = %hex::encode(leaf), reason = %why, scope = "local",
        action = "check this node's disk and store for errors; the leaf is encoded again",
        "persistent storage encode found a leaf it stored this epoch damaged");
}

struct Source {
    sector: Sector,
    last: Mutex<File>,
    cap: MerkleCap,
    data: MerkleCap,
    replicas: ReplicaStore,
    epoch: u64,
    leaf: Vec<u8>,
    stored: Arc<quil_store::replica_store::HashLeaf>,
}
impl Source {
    fn new(
        store: &LabelStore,
        replicas: &ReplicaStore,
        member: &[u8],
        epoch: u64,
        leaf: Vec<u8>,
    ) -> Result<Self> {
        let stored = replicas
            .get_hash_leaf(epoch, &leaf)?
            .ok_or_else(|| unavailable("persistent replica is absent".into()))?;
        let root = sector::Registration::parse(&stored.registration_root)
            .ok_or_else(|| unavailable("not a persistent registration".into()))?;
        let sector = Sector::load(home(store, member).join(hex::encode(root.sector)))?
            .ok_or_else(|| unavailable("sector final labels are absent".into()))?;
        if sector.cert != root.certificate(stored.n) {
            return Err(unavailable(
                "sector differs from registered certificate".into(),
            ));
        }
        let cap = cap_or_repair(store, member, epoch, &sector)?;
        let data = replicas
            .get_data_cap(epoch, &leaf)?
            .ok_or_else(|| unavailable("persistent data cap is absent".into()))?;
        if data.n != stored.n || data.commitment(Tree::Data) != root.data {
            return Err(unavailable(
                "persistent data cap differs from registration".into(),
            ));
        }
        // A last layer gone from disk fails every seal: it is labelled again.
        let last = match File::open(sector.dir.join("last")) {
            Ok(file) => Mutex::new(file),
            Err(error) => {
                repair_if_torn(store, member, epoch, &sector);
                return Err(io(error));
            }
        };
        Ok(Self {
            sector,
            last,
            cap,
            data,
            replicas: replicas.clone(),
            epoch,
            leaf,
            stored,
        })
    }
    fn labels(&self, range: std::ops::Range<u64>) -> Option<Vec<u8>> {
        if range.start > range.end || range.end > self.stored.n {
            return None;
        }
        let mut file = self.last.lock().ok()?;
        file.seek(SeekFrom::Start(range.start * 32)).ok()?;
        let mut bytes = vec![0; (range.end - range.start) as usize * 32];
        file.read_exact(&mut bytes).ok()?;
        Some(bytes)
    }
    fn open(&self, tree: Tree, index: u64) -> Option<(Node, Vec<Node>)> {
        let cap = match tree {
            Tree::Data => &self.data,
            Tree::Column => &self.cap,
            Tree::Replica => &self.stored.cap,
        };
        let range = cap.subtree(index)?;
        let bytes = self.nodes(tree, range.clone())?;
        let path = cap.subtree_path(&bytes, index)?;
        let at = (index - range.start) as usize * 32;
        Some((bytes[at..at + 32].try_into().ok()?, path))
    }
}
impl LabelSource for Source {
    fn cap(&self, tree: Tree) -> Option<MerkleCap> {
        Some(match tree {
            Tree::Data => self.data.clone(),
            Tree::Column => self.cap.clone(),
            Tree::Replica => self.stored.cap.clone(),
        })
    }
    fn nodes(&self, tree: Tree, range: std::ops::Range<u64>) -> Option<Vec<u8>> {
        if tree == Tree::Column {
            return self.labels(range);
        }
        let mut bytes = self
            .replicas
            .read_nodes(self.epoch, &self.leaf, &self.stored, range.clone())
            .ok()?;
        if tree == Tree::Data {
            let last = hash::digests_from_bytes(&self.labels(range)?)?;
            let mut data = hash::digests_from_bytes(&bytes)?;
            for (value, label) in data.iter_mut().zip(last) {
                *value = hash::sub(value, &label);
            }
            bytes = hash::digests_to_bytes(&data);
        }
        Some(bytes)
    }
    fn label(&self, _layer: usize, _v: u64) -> Option<Node> {
        None
    }
    fn columns(&self) -> Option<Vec<hash::Digest>> {
        None
    }
    fn last_layer(&self) -> Option<Vec<hash::Digest>> {
        self.sector.last().ok()
    }
}

pub(super) fn observe_sealed(
    replicas: &ReplicaStore,
    member: &[u8],
    filter: &[u8],
    slot: &quil_types::consensus::StorageSeatSlot,
) -> Result<()> {
    let Some(store) = crate::storage_labels::installed() else {
        return Ok(());
    };
    for prefix in &slot.leaves {
        let leaf = quil_execution::global_intrinsic::leaf_id_bytes(filter, prefix);
        let Some(stored) = replicas.get_hash_leaf(slot.epoch, &leaf)? else {
            continue;
        };
        let Some(root) = sector::Registration::parse(&stored.registration_root) else {
            continue;
        };
        if let Some(mut sector) = Sector::load(home(store, member).join(hex::encode(root.sector)))?
        {
            if sector.cert != root.certificate(stored.n) {
                return Err(unavailable(
                    "observed sector differs from certificate".into(),
                ));
            }
            sector.certified = true;
            sector.save()?;
        }
    }
    Ok(())
}

pub(super) fn prepare(
    replicas: &ReplicaStore,
    member: &[u8; 32],
    filter: &[u8],
    epoch: u64,
    slot: &quil_types::consensus::StorageSeatSlot,
    output: &[u8],
    captured: &Captured,
) -> Result<crate::storage_epoch_batch::PreparedSeat> {
    use quil_execution::global_intrinsic::storage_epoch_proof::{
        SealedLeaf, SeatClaim, SeatProof, SeatWitness,
    };
    let store = crate::storage_labels::installed()
        .ok_or_else(|| unavailable("persistent sector store is absent".into()))?;
    let target = epoch + 2;
    if captured.epoch != target || captured.filter != filter || slot.epoch != target {
        return Err(unavailable(
            "persistent snapshot epoch or shard mismatch".into(),
        ));
    }
    let beacon = quil_crypto::porep::derive_storage_beacon(slot.registered_at + 1, output);
    let mut claim = SeatClaim {
        seal_epoch: target,
        settle_epoch: epoch,
        ..Default::default()
    };
    let mut witness = SeatWitness {
        certificates: Vec::new(),
        seals: Vec::new(),
        opened: Vec::new(),
    };
    let mut bindings = Vec::new();
    let prepared = crate::storage_jobs::for_each_parallel(&slot.leaves, |prefix| {
        let leaf = quil_execution::global_intrinsic::leaf_id_bytes(filter, prefix);
        let lookups =
            super::beside_whole_memory(replicas, &|bytes| super::seal_memory(bytes, epoch))?;
        let source = Source::new(store, replicas, member, target, leaf.clone())?;
        drop(lookups);
        let n = source.stored.n;
        if !source.sector.certified {
            return Err(unavailable(
                "sector certificate acknowledgment is pending".into(),
            ));
        }
        let _memory = super::seal_memory(64 << 20, epoch)?;
        let root = sector::Registration::parse(&source.stored.registration_root).unwrap();
        let leaf_claim = captured.claim(prefix, &leaf, member, &beacon, root.data, n)?;
        let binding = captured
            .prove_binding_sparse(&leaf_claim, &source)
            .inspect_err(|_| repair_if_torn(store, member, target, &source.sector))?;
        let seal = sector::prove(member, &leaf, target, n, &root, &beacon, &|tree, index| {
            source.open(tree, index)
        })
        .map_err(|error| {
            repair_if_torn(store, member, target, &source.sector);
            QuilError::InvalidArgument(error)
        })?;
        let leaf = SealedLeaf {
            persistent: Some(root),
            n,
            registered: root.registered(),
            beacon: beacon.clone(),
            leaf_id: leaf,
        };
        Ok((binding, seal, leaf))
    })?;
    let mut bytes = 0;
    for (binding, seal, leaf) in prepared {
        let n = leaf.n;
        bindings.push(binding);
        witness.seals.push(seal);
        witness.certificates.push(Vec::new());
        let proof_bytes = witness
            .seals
            .iter()
            .enumerate()
            .try_fold(0usize, |total, (i, proof)| {
                sector::encode_proof(proof, claim.seals.get(i).map_or(n, |leaf| leaf.n))
                    .map(|bytes| total + bytes.len() + 8)
            })
            .map_err(QuilError::InvalidArgument)?;
        bytes = proof_bytes
            + bindings
                .iter()
                .map(|binding| binding.to_bytes().len() + 4)
                .sum::<usize>();
        let reached = claim.seals.len() + 1;
        if let Some(refusal) = super::leaves::over_budget(bytes, reached, slot.leaves.len()) {
            return Err(refusal);
        }
        claim.seals.push(leaf);
    }
    super::leaves::note_seal_bytes(member, bytes, claim.seals.len());
    Ok(crate::storage_epoch_batch::PreparedSeat {
        member: *member,
        part: SeatProof {
            shard_filter: filter.to_vec(),
            epoch,
            seals: true,
            settles: false,
            frames: Vec::new(),
            bindings,
        },
        claim,
        witness,
        solo: false,
    })
}

/// Warm sectors side by side, bounded globally by CPU, memory and disk admission.
pub(crate) fn prewarm_sectors(
    captured: &Captured,
    store: &LabelStore,
    member: &[u8],
) -> Result<()> {
    let sizes = captured
        .prefixes
        .iter()
        .map(|p| captured.leaf_size(p))
        .collect::<Result<Vec<_>>>()?;
    let orders = crate::storage_labels::ahead_orders(
        captured.epoch,
        crate::storage_jobs::ahead_place(),
        &sizes,
    );
    // Each sector's setup in its turn ([`setup_turn`]), at the epoch of
    // the newest GLOBAL frame seen, or else the epoch warmed.
    let current = crate::storage_snapshot::global_frame()
        .map_or(captured.epoch, quil_types::consensus::epoch_for_frame);
    let mut tasks = Vec::new();
    for (prefix, order) in captured.prefixes.iter().zip(orders) {
        let leaf = quil_execution::global_intrinsic::leaf_id_bytes(&captured.filter, prefix);
        let Some((dir, id, n)) = try_reserve(
            store,
            member,
            &leaf,
            captured.epoch,
            captured.node_count(prefix)?,
        )?
        else {
            break;
        };
        if Sector::load(dir.clone())?.is_some() {
            continue;
        }
        let Some(turn) = setup_turn(store, &dir, SetupFor::First, current)? else {
            continue;
        };
        tasks.push((dir, id, n, order, turn));
    }
    crate::storage_jobs::for_each_parallel(&tasks, |(dir, id, n, order, turn)| {
        let gone = || crate::storage_jobs::stopping();
        let memory = crate::storage_jobs::reserve_ahead(
            crate::storage_labels::label_ahead_bytes(*n),
            *order,
            captured.epoch,
            &gone,
        )
        .ok_or_else(|| unavailable("sector warmup stopped".into()))?;
        let labelled = std::sync::atomic::AtomicBool::new(false);
        let ended = initialize_with_progress(
            &store.labelled_by(memory.labeller()),
            member,
            captured.epoch,
            dir.clone(),
            *id,
            *n,
            &|| {
                memory.wait_while_paused(&gone);
                gone() || memory.yield_requested()
            },
            &|_| labelled.store(true, std::sync::atomic::Ordering::Relaxed),
        );
        turn.set_up(&ended, labelled.into_inner(), |sector| {
            store.holds(captured.epoch, member, &sector.cert.sector)
        });
        ended.map_err(|error| memory.named_stop(error))?;
        Ok(())
    })?;
    Ok(())
}

/// GLOBAL refuses a precommit signed more than 10 frames before the frame
/// that takes it: a signed precommit is resent unchanged for this many
/// frames from its signing, which leaves its last copy time to land.
const PRECOMMIT_REUSE_FRAMES: u64 = 6;
/// Frames between two sends of the same precommit.
const PRECOMMIT_RESEND_FRAMES: u64 = 3;
/// Frames before a certificate GLOBAL has not taken is sent again: archives
/// keep a message for 10 finalized frames, so an earlier copy is only a
/// duplicate. The wait doubles at each resend, up to
/// [`CERTIFICATE_RESEND_MAX_FRAMES`].
const CERTIFICATE_RESEND_FRAMES: u64 = 15;
const CERTIFICATE_RESEND_MAX_FRAMES: u64 = 120;
/// How far the frame the sector pool was last polled at may lie ahead of a
/// poll's frame, or of the newest GLOBAL frame this node holds: an hour at
/// 10 s frames, far more than application engines' GLOBAL frames differ
/// by. One further ahead is a damaged file, not a poll of this node's.
const POLL_AHEAD_FRAMES: u64 = 360;
/// Frames between two capacity traffic summary lines.
const POLL_SUMMARY_FRAMES: u64 = 60;

/// Capacity traffic since the last summary line.
struct Pacing {
    polls: std::sync::atomic::AtomicU64,
    precommits_signed: std::sync::atomic::AtomicU64,
    precommits_resent: std::sync::atomic::AtomicU64,
    precommits_held: std::sync::atomic::AtomicU64,
    certificates_sent: std::sync::atomic::AtomicU64,
    certificates_held: std::sync::atomic::AtomicU64,
    summary_at: Mutex<Option<u64>>,
}
static PACING: Pacing = Pacing {
    polls: std::sync::atomic::AtomicU64::new(0),
    precommits_signed: std::sync::atomic::AtomicU64::new(0),
    precommits_resent: std::sync::atomic::AtomicU64::new(0),
    precommits_held: std::sync::atomic::AtomicU64::new(0),
    certificates_sent: std::sync::atomic::AtomicU64::new(0),
    certificates_held: std::sync::atomic::AtomicU64::new(0),
    summary_at: Mutex::new(None),
};
fn tally(counter: &std::sync::atomic::AtomicU64) {
    counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Count a poll at `frame`, and log one summary line of capacity traffic
/// every [`POLL_SUMMARY_FRAMES`] frames that sent any.
fn poll_summary(frame: u64) {
    tally(&PACING.polls);
    let mut at = PACING
        .summary_at
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let since = *at.get_or_insert(frame);
    if since <= frame && frame < since.saturating_add(POLL_SUMMARY_FRAMES) {
        return;
    }
    *at = Some(frame);
    let take = |c: &std::sync::atomic::AtomicU64| c.swap(0, std::sync::atomic::Ordering::Relaxed);
    let polls = take(&PACING.polls);
    let (signed, resent, held) = (
        take(&PACING.precommits_signed),
        take(&PACING.precommits_resent),
        take(&PACING.precommits_held),
    );
    let (sent, backed_off) = (
        take(&PACING.certificates_sent),
        take(&PACING.certificates_held),
    );
    if signed + resent + sent > 0 {
        info!(
            frame,
            frames = frame.saturating_sub(since),
            polls,
            precommits_signed = signed,
            precommits_resent = resent,
            precommits_held = held,
            certificates_sent = sent,
            certificates_backed_off = backed_off,
            "sector capacity traffic: the pool is polled once per new GLOBAL frame, a \
             precommit is resent unchanged while GLOBAL takes it, and a certificate \
             GLOBAL has not taken is resent at a widening interval"
        );
    }
}

/// Whether the sector pool polls at `frame`, recorded in `path`: once per
/// new GLOBAL frame. Each application engine polls with the GLOBAL frame it
/// has seen, and those differ: a poll from a frame at or below the last one
/// polled would sign and send its sectors' messages again. `head` is the
/// newest GLOBAL frame this node holds: a poll from a frame behind it is
/// skipped too, as it would retarget sectors to an epoch already past.
fn poll_due(path: &Path, frame: u64, head: u64) -> Result<bool> {
    let last = fs::read(path)
        .ok()
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(u64::from_be_bytes);
    let ahead = frame.max(head).saturating_add(POLL_AHEAD_FRAMES);
    if last.is_some_and(|last| frame <= last && last <= ahead) {
        return Ok(false);
    }
    atomic(path, &frame.to_be_bytes())?;
    Ok(true)
}

/// The precommit `sector` sends for `target` at `frame`, if one is due. It
/// is signed once and resent unchanged every [`PRECOMMIT_RESEND_FRAMES`],
/// so archives and the GLOBAL leader hold and check one copy; it is signed
/// again for a new target, or [`PRECOMMIT_REUSE_FRAMES`] after its signing,
/// before GLOBAL would find it stale.
fn precommit_due(
    sector: &Sector,
    member: &[u8; 32],
    target: u64,
    frame: u64,
    signer: &dyn quil_types::crypto::Signer,
) -> Result<Option<Vec<u8>>> {
    use quil_execution::global_intrinsic::persistent_storage as protocol;
    let path = sector.dir.join("precommit");
    let key = digest(&[target.to_be_bytes().as_slice(), &sector.cert.to_bytes()].concat());
    let held = fs::read(&path)
        .ok()
        .filter(|b| b.len() > 48 && b[..32] == key);
    if let Some(mut held) = held {
        let signed_at = u64::from_be_bytes(held[32..40].try_into().unwrap());
        let sent_at = u64::from_be_bytes(held[40..48].try_into().unwrap());
        if signed_at <= sent_at && sent_at <= frame && frame - signed_at < PRECOMMIT_REUSE_FRAMES {
            if frame - sent_at < PRECOMMIT_RESEND_FRAMES {
                tally(&PACING.precommits_held);
                return Ok(None);
            }
            held[40..48].copy_from_slice(&frame.to_be_bytes());
            atomic(&path, &held)?;
            tally(&PACING.precommits_resent);
            return Ok(Some(held.split_off(48)));
        }
    }
    let mut message = protocol::CapacityMessage {
        member: *member,
        epoch: target,
        certificate: sector.cert,
        signed_at: frame,
        signature: Vec::new(),
        proof: Vec::new(),
    };
    message.signature =
        signer.sign_with_domain(&message.signing_message(), &protocol::capacity_domain()?)?;
    let bytes = message.envelope().to_canonical_bytes();
    let at = frame.to_be_bytes();
    atomic(&path, &[key.as_slice(), &at, &at, &bytes].concat())?;
    tally(&PACING.precommits_signed);
    Ok(Some(bytes))
}

/// When a sector's certificate for `target` and `beacon_frame` was last
/// sent, and how many times.
fn certificate_sends(dir: &Path, target: u64, beacon_frame: u64) -> Option<(u64, u64)> {
    let [sent_for, sent_beacon, at, sends] = certificate_sent_record(dir)?;
    (sent_for == target && sent_beacon == beacon_frame).then_some((at, sends))
}

/// The epoch the sector in `dir` precommits for, as last written.
fn stored_target(dir: &Path) -> Option<u64> {
    fs::read(dir.join("capacity-target"))
        .ok()
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(u64::from_be_bytes)
}

/// The sector's last certificate send ([`certificate_sent`]): its target,
/// beacon frame, frame and count of sends.
fn certificate_sent_record(dir: &Path) -> Option<[u64; 4]> {
    let bytes = <[u8; 32]>::try_from(fs::read(dir.join("certificate-sent")).ok()?).ok()?;
    Some(std::array::from_fn(|i| {
        u64::from_be_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap())
    }))
}

/// Whether a sector's certificate is sent at `frame`: at once the first
/// time, then, while GLOBAL has not taken it, again after
/// [`CERTIFICATE_RESEND_FRAMES`], doubled at each resend.
fn certificate_due(dir: &Path, target: u64, beacon_frame: u64, frame: u64) -> bool {
    let Some((sent_at, sends)) = certificate_sends(dir, target, beacon_frame) else {
        return true;
    };
    let wait = CERTIFICATE_RESEND_FRAMES
        .saturating_mul(1 << sends.saturating_sub(1).min(8))
        .min(CERTIFICATE_RESEND_MAX_FRAMES);
    frame < sent_at || frame >= sent_at.saturating_add(wait)
}

/// Record that a sector's certificate was sent at `frame`.
fn certificate_sent(dir: &Path, target: u64, beacon_frame: u64, frame: u64) -> Result<()> {
    let sends = certificate_sends(dir, target, beacon_frame).map_or(0, |(_, sends)| sends);
    tally(&PACING.certificates_sent);
    atomic(
        &dir.join("certificate-sent"),
        &[target, beacon_frame, frame, sends.saturating_add(1)]
            .map(u64::to_be_bytes)
            .concat(),
    )
}

/// Label the sector in `dir` again in its proof's `turn`, which the
/// relabel takes over ([`SetupFor::Again`]): it runs at once, not an epoch
/// later at the gate's next turn, and its end, not the proof's, spends or
/// refunds that turn. The one way a proof hands its turn to a relabel: a
/// damaged last layer without labels kept, damaged kept labels, and a
/// failed proof without labels kept asked to be labelled again.
fn relabel_in_turn(
    store: &'static LabelStore,
    member: &[u8; 32],
    dir: PathBuf,
    turn: Turn,
) -> Result<()> {
    #[cfg(test)]
    tests::count_resume(&dir);
    resume_reserved_sector(store, member, dir, turn)
}

// A lost shard or a restart must not strand the pool behind an unfinished
// reservation. Capacity is independent of that shard's data; finish it here,
// in the `turn` given ([`setup_turn`]): any way out before its end spends it.
fn resume_reserved_sector(
    store: &'static LabelStore,
    member: &[u8; 32],
    dir: PathBuf,
    turn: Turn,
) -> Result<()> {
    let bytes = fs::read(dir.join("reservation")).map_err(io)?;
    if bytes.len() != 48 && bytes.len() != 52 {
        return Err(unavailable("sector reservation length".into()));
    }
    let n = u64::from_be_bytes(bytes[..8].try_into().unwrap());
    let epoch = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
    if !sector::padded_nodes_allowed(n, n) || !quil_types::consensus::persistent_storage_at(epoch) {
        return Err(unavailable("sector reservation capacity or epoch".into()));
    }
    let id: [u8; 32] = hex::decode(dir.file_name().and_then(|s| s.to_str()).unwrap_or(""))
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| unavailable("sector directory identity".into()))?;
    let member = *member;
    crate::storage_jobs::spawn(
        &sector_lane(&member, &id),
        "sector initialization",
        move || {
            let order = crate::storage_jobs::AheadOrder {
                deferrable: false,
                seat_leaves: 1,
                seat: crate::storage_jobs::ahead_place(),
                leaf: 0,
            };
            let memory = crate::storage_jobs::reserve_ahead(
                crate::storage_labels::label_ahead_bytes(n),
                order,
                epoch,
                &crate::storage_jobs::stopping,
            )
            .ok_or_else(|| unavailable("sector initialization stopped".into()))?;
            let labelled = std::sync::atomic::AtomicBool::new(false);
            let ended = initialize_with_progress(
                &store.labelled_by(memory.labeller()),
                &member,
                epoch,
                dir.clone(),
                id,
                n,
                &|| {
                    memory.wait_while_paused(&crate::storage_jobs::stopping);
                    crate::storage_jobs::stopping() || memory.yield_requested()
                },
                &|_| labelled.store(true, std::sync::atomic::Ordering::Relaxed),
            );
            turn.set_up(&ended, labelled.into_inner(), |sector| {
                store.holds(epoch, &member, &sector.cert.sector)
            });
            ended.map_err(|error| memory.named_stop(error))?;
            Ok(())
        },
    );
    Ok(())
}

/// Whether a sector's damaged precommit target is reported now: once an
/// epoch a sector, as polls from engines whose frames lie far apart may each
/// find the other's target past their next epoch.
fn target_warn_due(dir: &Path, epoch: u64) -> bool {
    static WARNED: Mutex<std::collections::BTreeMap<PathBuf, u64>> =
        Mutex::new(std::collections::BTreeMap::new());
    let mut warned = WARNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    warned.insert(dir.to_owned(), epoch) != Some(epoch)
}

/// The precommit holding a sector's GLOBAL slot: its sector id and epoch.
type SlotHolder = ([u8; 32], u64);

/// A sector's wait for its GLOBAL precommit slot: its sector, the epoch the
/// wait began, the last epoch of the term of the precommit it waits behind,
/// the precommit last found holding the slot, the one past the term last
/// reported, and the poll frame that last found the slot held.
struct SlotWait {
    sector: [u8; 32],
    since: u64,
    term: u64,
    holder: SlotHolder,
    warned: Option<SlotHolder>,
    seen: u64,
}

/// The sectors whose precommit waits for its slot, by directory.
static SLOT_WAITS: Mutex<std::collections::BTreeMap<PathBuf, SlotWait>> =
    Mutex::new(std::collections::BTreeMap::new());

/// Note that a sector's precommit waits for its slot, held by `holder`.
/// A precommit holds its slot through the two epochs after its own, which
/// in the capacity warmup is the first persistent epoch, so a wait lasts
/// that term, or until the epoch reaches the sector's own target, which
/// then moves to the next epoch's slot: it is noted as it begins, with the
/// epoch it ends by, and again as a precommit that took the slot within the
/// term extends it. Polled each epoch, a wait never outlasts the term, as
/// the target moves first; one found past it, after this node polled
/// none of its sectors for that long, is warned once for each precommit
/// then found holding its new target's slot.
fn slot_wait(
    sector: &Sector,
    frame: u64,
    current: u64,
    target: u64,
    holder: &quil_execution::global_intrinsic::persistent_storage::PendingCertificate,
) {
    use quil_execution::global_intrinsic::persistent_storage::CERTIFICATE_LATE_EPOCHS;
    let mut waits = SLOT_WAITS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let held = (holder.certificate.sector, holder.epoch);
    let mut begun = false;
    let wait = waits.entry(sector.dir.clone()).or_insert_with(|| {
        begun = true;
        SlotWait {
            sector: sector.cert.sector,
            since: current,
            term: holder.epoch.saturating_add(CERTIFICATE_LATE_EPOCHS),
            holder: held,
            warned: None,
            seen: frame,
        }
    });
    wait.seen = frame;
    let (id, held_by) = (
        hex::encode(sector.cert.sector),
        hex::encode(holder.certificate.sector),
    );
    if current > wait.term {
        wait.holder = held;
        if wait.warned != Some(held) {
            wait.warned = Some(held);
            warn!(frame, sector = %id, target, waited = current.saturating_sub(wait.since),
                held_by = %held_by, held_for = holder.epoch, term_ended = wait.term,
                scope = "local",
                action = "check why this node polled none of its sectors for epochs, as a \
                          stalled node or one behind GLOBAL leaves it; the wait ends by the \
                          target epoch, when the target moves to the next epoch's slot",
                "a sector's precommit has waited for its GLOBAL slot past the term of the \
                 precommit it waited behind, as only a gap of epochs in this node's sector \
                 polls leaves it: another of this member's precommits holds its new \
                 target's slot");
        }
        return;
    }
    if begun || wait.holder != held {
        wait.holder = held;
        wait.term = wait
            .term
            .max(holder.epoch.saturating_add(CERTIFICATE_LATE_EPOCHS));
        info!(frame, sector = %id, target, held_by = %held_by, held_for = holder.epoch,
            ends_by = wait.term.saturating_add(1).min(target),
            "a sector's precommit waits: another precommit of this member holds its GLOBAL \
             slot, which refuses this one until that one's epoch has passed by two or its \
             sector is certified; nothing is sent before then, and the wait ends by epoch \
             ends_by, when the slot frees or the target moves to the next epoch's slot");
    }
}

/// End the wait of each sector in `root` that the poll at `frame` did not
/// find waiting for its slot, however its poll ended: the slot freed, the
/// sector was certified, its member's sector cap held it back, it could
/// not be polled, or it is gone.
fn slot_waits_ended(root: &Path, frame: u64, current: u64) {
    SLOT_WAITS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|dir, wait| {
            if dir.parent() != Some(root) || wait.seen == frame {
                return true;
            }
            info!(frame, sector = %hex::encode(wait.sector),
                waited = current.saturating_sub(wait.since),
                "a sector's precommit no longer waits for its GLOBAL slot: the slot is free, \
                 or the sector was certified, held back by its member's sector cap, not \
                 polled or removed");
            false
        });
}

/// Where a sector's certification stands after a poll
/// ([`poll_sector_certificates`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CertStage {
    Setup,
    Certified,
    CapFull,
    SlotHeld,
    Precommit,
    Beacon,
    Proving,
    Relabel,
    KeepLabels,
    Sent,
    Proof,
    Failed,
}

impl CertStage {
    fn name(self) -> &'static str {
        match self {
            Self::Setup => "setup",
            Self::Certified => "certified",
            Self::CapFull => "cap_full",
            Self::SlotHeld => "slot_held",
            Self::Precommit => "precommit",
            Self::Beacon => "beacon",
            Self::Proving => "proving",
            Self::Relabel => "relabel",
            Self::KeepLabels => "keep_labels",
            Self::Sent => "sent",
            Self::Proof => "proof",
            Self::Failed => "failed",
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::Setup => "its labels are made in a sector initialization turn",
            Self::Certified => "it is certified",
            Self::CapFull => "this member holds its sector cap in GLOBAL; a new seat opens room",
            Self::SlotHeld => {
                "its precommit waits for its GLOBAL slot, which another precommit of this \
                 member holds"
            }
            Self::Precommit => "its precommit is sent; GLOBAL has not committed it",
            Self::Beacon => "its precommit is committed; its proof waits for the beacon frame",
            Self::Proving => "its certificate proof is queued or being made",
            Self::Relabel => "it is labelled again before its proof",
            Self::KeepLabels => "it is set up again, its labels kept, before its proof",
            Self::Sent => {
                "its certificate is sent; GLOBAL has not taken it, and it is resent at a \
                 widening interval"
            }
            Self::Proof => "its certificate proof was started at this poll",
            Self::Failed => "its poll fails; the hourly warn names why",
        }
    }
}

/// A seat whose encode the gate refused ([`sectors_certified`]): its
/// leaves' sectors as the pool maps them (none for a leaf with none
/// reserved), why, and the poll frames that first saw it and last logged it.
struct SeatWait {
    sectors: Vec<Option<[u8; 32]>>,
    why: String,
    since: Option<u64>,
    logged: Option<u64>,
    /// The grace warn was given: the wait is told once, and a later refusal
    /// of the same seat and epoch neither re-arms nor repeats it.
    warned: bool,
}

/// The seats waiting on their sectors, by pool, shard and epoch.
type SeatWaits = std::collections::BTreeMap<(PathBuf, Vec<u8>, u64), SeatWait>;

static SEAT_WAITS: Mutex<SeatWaits> = Mutex::new(std::collections::BTreeMap::new());

/// Each polled sector's stage and the poll frame it entered it, by
/// directory.
static SECTOR_STAGES: Mutex<std::collections::BTreeMap<PathBuf, (CertStage, u64)>> =
    Mutex::new(std::collections::BTreeMap::new());

/// How often a seat's continuing wait on its sectors is logged again: about
/// ten minutes at 10 s frames.
const SEAT_WAIT_LOG_FRAMES: u64 = 60;

/// Note the gate's verdict on `seat`: a wait (`refused`) with its
/// leaves' sectors, or its end.
fn note_seat_wait(
    seat: &SeatLeaves,
    member: &[u8],
    store: &LabelStore,
    refused: Option<&QuilError>,
) {
    let root = home(store, member);
    let key = (root.clone(), seat.filter.clone(), seat.epoch);
    let mut waits = SEAT_WAITS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(QuilError::StorageWaiting(why)) = refused else {
        if refused.is_none() {
            waits.remove(&key);
        }
        return;
    };
    if waits.get(&key).is_some_and(|wait| wait.warned) {
        return;
    }
    // Read only: the gate reserved what it reached, and a leaf past it
    // keeps no sector until its turn.
    let sectors = seat
        .leaves
        .iter()
        .map(|(leaf, _)| {
            fs::read(root.join(format!("leaf-{}", hex::encode(digest(leaf)))))
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        })
        .collect();
    let wait = waits.entry(key).or_insert_with(|| SeatWait {
        sectors: Vec::new(),
        why: String::new(),
        since: None,
        logged: None,
        warned: false,
    });
    wait.sectors = sectors;
    wait.why.clone_from(why);
}

/// A seat's sectors by stage, for its wait line.
#[derive(Debug, PartialEq, Eq)]
struct SeatSectors {
    /// Stage names with counts, as `precommit 2, unreserved 1`.
    stages: String,
    /// The sector longest in a stage short of certified: its id, stage and
    /// the poll frame it entered it.
    oldest: Option<([u8; 32], CertStage, u64)>,
}

fn seat_sectors(
    root: &Path,
    sectors: &[Option<[u8; 32]>],
    known: &std::collections::BTreeMap<PathBuf, (CertStage, u64)>,
) -> SeatSectors {
    let mut counts = std::collections::BTreeMap::<&str, usize>::new();
    let mut oldest: Option<([u8; 32], CertStage, u64)> = None;
    for sector in sectors {
        let name = match sector {
            None => "unreserved",
            Some(id) => match known.get(&root.join(hex::encode(id))) {
                None => "unpolled",
                Some(&(stage, since)) => {
                    if stage != CertStage::Certified
                        && oldest.is_none_or(|(_, _, first)| since < first)
                    {
                        oldest = Some((*id, stage, since));
                    }
                    stage.name()
                }
            },
        };
        *counts.entry(name).or_default() += 1;
    }
    let stages = counts
        .iter()
        .map(|(name, n)| format!("{name} {n}"))
        .collect::<Vec<_>>()
        .join(", ");
    SeatSectors { stages, oldest }
}

/// Record the stage of each sector of `root` the poll at `frame` reached,
/// and report each seat waiting on them: once as the poll first sees it,
/// then every [`SEAT_WAIT_LOG_FRAMES`] while it waits, and a warn, ending
/// its report, once the wait reaches the renewal's grace frame, past which
/// the seat registers no storage that epoch.
fn seat_waits_report(root: &Path, frame: u64, stages: Vec<(PathBuf, CertStage)>) {
    let mut known = SECTOR_STAGES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    known.retain(|dir, _| dir.parent() != Some(root) || stages.iter().any(|(d, _)| d == dir));
    for (dir, stage) in stages {
        let entry = known.entry(dir).or_insert((stage, frame));
        if entry.0 != stage {
            *entry = (stage, frame);
        }
    }
    let mut waits = SEAT_WAITS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    waits.retain(|(pool, filter, epoch), wait| {
        if pool != root {
            return true;
        }
        // The registration's epoch is over: its wait goes with it.
        if frame >= epoch.saturating_mul(quil_types::consensus::epoch_length_frames()) {
            return false;
        }
        let since = *wait.since.get_or_insert(frame);
        let grace_frame = crate::app_shard_metadata::renewal_grace_frame(*epoch);
        let seat = seat_sectors(root, &wait.sectors, &known);
        let (oldest_sector, oldest_stage, oldest_frames, reason) = match seat.oldest {
            Some((id, stage, entered)) => (
                hex::encode(id),
                stage.name(),
                frame.saturating_sub(entered),
                stage.reason(),
            ),
            None => (
                String::new(),
                "none",
                0,
                "no sector of its leaves is polled yet",
            ),
        };
        if wait.warned {
            return true;
        }
        if frame >= grace_frame {
            warn!(frame, filter = %hex::encode(filter), epoch, grace_frame,
                waited_frames = frame.saturating_sub(since), leaves = wait.sectors.len(),
                stages = %seat.stages, oldest_sector = %oldest_sector, oldest_stage = %oldest_stage,
                oldest_stage_frames = oldest_frames, reason, why = %wait.why, scope = "local",
                action = "read the oldest sector's stage: a precommit or certificate GLOBAL \
                          has not taken is GLOBAL's, a setup or proof this node's",
                "a seat's storage encode waited for sector certification past the renewal's \
                 grace frame: the seat renews without a storage registration this epoch, and \
                 the next epoch's encode waits on the same sectors unless they certify");
            wait.warned = true;
            return true;
        }
        if wait
            .logged
            .is_some_and(|at| frame < at.saturating_add(SEAT_WAIT_LOG_FRAMES))
        {
            return true;
        }
        wait.logged = Some(frame);
        info!(frame, filter = %hex::encode(filter), epoch,
            waited_frames = frame.saturating_sub(since), leaves = wait.sectors.len(),
            stages = %seat.stages, oldest_sector = %oldest_sector, oldest_stage = %oldest_stage,
            oldest_stage_frames = oldest_frames, reason, why = %wait.why,
            frames_left = grace_frame.saturating_sub(frame), scope = "local", action = "wait",
            "a seat's storage encode waits for sector certification: its leaves' sectors by \
             stage, and the one longest in its stage with why (logged as first seen, then \
             every 60 frames while it waits; a warn if it outlasts the renewal's grace frame)");
        true
    });
}

/// Poll committed GLOBAL records, never execution's speculative overlay.
/// Proof generation has a separate lane and durable retry files; a restart
/// neither relabels certified capacity nor changes an accepted precommit.
/// Returns the GLOBAL frames whose headers its certificates need and
/// `anchors` lacks: the caller fetches them ([`crate::sector_poll::Anchors`])
/// and a later poll goes on.
pub(crate) fn poll_sector_certificates(
    frame: u64,
    member: &[u8; 32],
    global: &Arc<HypergraphCrdt>,
    anchors: Arc<dyn ClockStore>,
    signer: &dyn quil_types::crypto::Signer,
    publish: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
) -> Result<Vec<u64>> {
    use quil_execution::global_intrinsic::persistent_storage as protocol;
    let first = quil_types::consensus::persistent_storage_epoch();
    let current = quil_types::consensus::epoch_for_frame(frame);
    if !quil_types::consensus::persistent_storage_warmup_at(current) {
        return Ok(Vec::new());
    }
    let Some(store) = crate::storage_labels::installed() else {
        return Ok(Vec::new());
    };
    let root = home(store, member);
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let lock = File::open(&root).map_err(io)?;
    if lock.try_lock().is_err() {
        return Ok(Vec::new());
    }
    // All application engines share this pool. Poll it once per GLOBAL
    // frame, and never from a frame older than one polled: a materialized
    // frame behind the head would retarget its sectors and sign precommits
    // GLOBAL refuses as stale.
    let poll = root.join("last-poll");
    let head = anchors
        .get_latest_global_clock_frame()
        .ok()
        .and_then(|latest| latest.header)
        .map_or(0, |header| header.frame_number);
    if !poll_due(&poll, frame, head)? {
        return Ok(Vec::new());
    }
    poll_summary(frame);
    let snapshot = global.capture_committed_snapshot()?;
    let missing = std::cell::RefCell::new(std::collections::BTreeSet::new());
    // One sector at a time: a sector that cannot be read, or that differs
    // from GLOBAL, is skipped and never holds back the others.
    let poll_one = |entry: fs::DirEntry| -> Result<CertStage> {
        let Some(mut sector) = Sector::load(entry.path())? else {
            if let Some(turn) = setup_turn(store, &entry.path(), SetupFor::First, current)? {
                resume_reserved_sector(store, member, entry.path(), turn)?;
            }
            return Ok(CertStage::Setup);
        };
        let initialized = fs::read(sector.dir.join("reservation")).map_err(io)?;
        let cache_epoch = u64::from_be_bytes(
            initialized
                .get(8..16)
                .ok_or_else(|| unavailable("bad sector reservation".into()))?
                .try_into()
                .unwrap(),
        );
        if let Some(known) =
            protocol::committed_certificate(snapshot.as_ref(), member, &sector.cert.sector)?
        {
            if known != sector.cert {
                return Err(unavailable(
                    "GLOBAL sector certificate differs from disk".into(),
                ));
            }
            if !sector.certified {
                sector.certified = true;
                sector.save()?;
                // Sends of the certificate for the target on disk, not of an
                // earlier one.
                let target = stored_target(&sector.dir);
                let sends = certificate_sent_record(&sector.dir)
                    .filter(|[sent_for, ..]| Some(*sent_for) == target)
                    .map(|[.., sends]| sends);
                info!(frame, sector = %hex::encode(sector.cert.sector), nodes = sector.cert.n,
                    sends = %sends.map_or_else(|| "unknown".to_string(), |n| n.to_string()),
                    "sector certificate committed: GLOBAL holds this sector's capacity \
                     certificate; it is sent no more");
            }
            store
                .for_profile(sector.cert.profile)
                .release_certified_sector(cache_epoch, member, &sector.cert.sector);
            return Ok(CertStage::Certified);
        }
        // A disk flag is only a hint. Authority always comes from GLOBAL.
        if sector.certified {
            return Err(unavailable(
                "certified sector absent from committed GLOBAL state".into(),
            ));
        }
        // GLOBAL would refuse it: wait, labelled, until a seat opens room.
        // Certified sectors go on serving every leaf they fit.
        let room = protocol::committed_sector_room(snapshot.as_ref(), member)?;
        if room.full() {
            // Bounded to one line an hour at 10 s frames.
            if frame.is_multiple_of(360) {
                warn!(frame, sector = %hex::encode(sector.cert.sector), held = room.held,
                    cap = room.cap(), seats = room.seats, scope = "local",
                    "sector certification waits: this member holds its sector cap; a new \
                     seat opens room, and certified sectors keep serving leaves they fit");
            }
            return Ok(CertStage::CapFull);
        }
        let target_path = sector.dir.join("capacity-target");
        let previous = stored_target(&sector.dir);
        // A target is written as the next epoch, or the first, and kept
        // two epochs past it at most: one past both is damage.
        let next = first.max(current.saturating_add(1));
        if previous.is_some_and(|e| e > next) && target_warn_due(&sector.dir, current) {
            warn!(frame, sector = %hex::encode(sector.cert.sector), stored = ?previous, next,
                scope = "local", action = "check this node's disk if this recurs",
                "a sector's precommit target on disk is past the next epoch, as a damaged \
                 file leaves it; it precommits for the next epoch instead");
        }
        let kept = previous.filter(|e| {
            current <= e.saturating_add(protocol::CERTIFICATE_LATE_EPOCHS) && *e <= next
        });
        // A target the epoch has reached keeps its window only with a
        // committed precommit, whose certificate GLOBAL takes until two
        // epochs past it. GLOBAL refuses an uncommitted one as soon as it
        // is past: it moves to the next epoch, not signed again for one
        // GLOBAL refuses at every frame.
        let kept = match kept {
            Some(e) if e <= current => {
                protocol::committed_pending(snapshot.as_ref(), member, &sector.cert, e)?
                    .filter(|p| p.epoch == e && p.certificate == sector.cert)
                    .map(|_| e)
            }
            other => other,
        };
        let target = kept.unwrap_or(next);
        atomic(&target_path, &target.to_be_bytes())?;
        let pending = protocol::committed_pending(snapshot.as_ref(), member, &sector.cert, target)?;
        let (pending, holder) = match pending {
            Some(p) if p.epoch == target && p.certificate == sector.cert => (Some(p), None),
            other => (None, other),
        };
        // GLOBAL refuses a precommit while its slot (this member, the
        // sector id's first byte mod 16 and the target mod 4) holds another
        // whose epoch has not passed by two and whose sector is not
        // certified (`persistent_storage::check_capacity`): a sector given
        // a new certificate, or another sharing its slot, waits rather than
        // sending one GLOBAL refuses at every frame.
        if let Some(holder) =
            holder.filter(|h| h.epoch >= current.saturating_sub(protocol::CERTIFICATE_LATE_EPOCHS))
        {
            let certified = protocol::committed_certificate(
                snapshot.as_ref(),
                member,
                &holder.certificate.sector,
            )?;
            if certified.is_none() {
                slot_wait(&sector, frame, current, target, &holder);
                return Ok(CertStage::SlotHeld);
            }
        }
        let Some(pending) = pending else {
            if let Some(precommit) = precommit_due(&sector, member, target, frame, signer)? {
                publish(precommit);
            }
            return Ok(CertStage::Precommit);
        };
        let beacon_frame = pending.committed_at.saturating_add(1);
        if frame <= beacon_frame {
            return Ok(CertStage::Beacon);
        }
        let header = match anchors.get_global_clock_frame_header(beacon_frame) {
            Ok(header) => header,
            Err(QuilError::NotFound(_)) => {
                missing.borrow_mut().insert(beacon_frame);
                return Ok(CertStage::Beacon);
            }
            Err(error) => return Err(error),
        };
        let beacon = quil_crypto::porep::derive_storage_beacon(beacon_frame, &header.output);
        let proving = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(sector.dir.join("proving"))
            .map_err(io)?;
        if proving.try_lock().is_err() {
            return Ok(CertStage::Proving);
        }
        let cache = sector.dir.join(format!("proof-{target}-{beacon_frame}"));
        // Refresh temporary layers while needed, but a durable proof can be
        // retransmitted after pressure eviction without regenerating them.
        let kept_epoch = cache_epoch.max(current.saturating_add(1));
        let kept = store.for_profile(sector.cert.profile).find(
            kept_epoch,
            member,
            &sector.cert.sector,
            |n| n == sector.cert.n,
        );
        // Labels not kept (refused room, or released for free space): the
        // proof labels the sector where it is needed instead, as by a
        // process that keeps no labels, from its last layer on disk. One
        // whose proof so failed is labelled again first, once ([`Relabel`]).
        if kept.is_none() {
            let step = match sector.unmarked() {
                // Its state could not be written: neither proven nor
                // labelled again until it is, or its labels are kept.
                Some(relabel) => match sector.mark_relabel(relabel) {
                    Err(_) => UnkeptStep::KeepLabels,
                    Ok(()) => {
                        sector.unmarked_written();
                        info!(frame, sector = %hex::encode(sector.cert.sector), ?relabel,
                            "a sector's state after its failed certificate proof made without \
                             labels kept is now written; it goes on from it");
                        Relabel::unkept_step(Some(relabel))
                    }
                },
                None => Relabel::unkept_step(sector.relabel()),
            };
            match step {
                UnkeptStep::Prove => {}
                // Labelled again past the disk floor while asked.
                UnkeptStep::Relabel => {
                    let again = SetupFor::Again(&sector);
                    if let Some(turn) = setup_turn(store, &sector.dir, again, current)? {
                        resume_reserved_sector(store, member, sector.dir.clone(), turn)?;
                    }
                    return Ok(CertStage::Relabel);
                }
                // Set up again, paced, while refused room, and its labels
                // kept once admitted, after which they prove it.
                UnkeptStep::KeepLabels => {
                    let keep = SetupFor::KeepLabels(&sector);
                    if let Some(turn) = setup_turn(store, &sector.dir, keep, current)? {
                        resume_reserved_sector(store, member, sector.dir.clone(), turn)?;
                    }
                    return Ok(CertStage::KeepLabels);
                }
            }
        }
        if !certificate_due(&sector.dir, target, beacon_frame, frame) {
            tally(&PACING.certificates_held);
            return Ok(CertStage::Sent);
        }
        let member = *member;
        let publish = publish.clone();
        crate::storage_jobs::spawn(
            &sector_lane(&member, &sector.cert.sector),
            "sector certificate",
            move || {
                let _guard = proving;
                let verifies =
                    |bytes: &[u8]| proof_verifies(&member, &sector.cert, target, &beacon, bytes);
                let bytes = match fs::read(&cache) {
                    Ok(bytes) if verifies(&bytes) => bytes,
                    Ok(_) => {
                        warn!(epoch = target, sector = %hex::encode(sector.cert.sector),
                            scope = "local", action = "check this node's disk if this recurs",
                            "a sector's cached certificate proof does not verify, as a damaged \
                             file leaves it; it is removed and made again");
                        let _ = fs::remove_file(&cache);
                        return Err(unavailable(
                            "cached sector certificate proof does not verify".into(),
                        ));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        // In the sector's turn, with labels kept or not: it
                        // reserves the labelling peak and hashes the last
                        // layer, or labels the sector in full, as a setup
                        // does ([`setup_due`]).
                        let prove = SetupFor::Prove(&sector);
                        let Some(turn) = setup_turn(store, &sector.dir, prove, current)? else {
                            return Ok(());
                        };
                        // A relabel ahead of this job in the lane may have
                        // saved another certificate since the poll: the last
                        // layer and kept labels are that one's now, not
                        // damaged. The next poll goes on from it.
                        let saved = Sector::load(sector.dir.clone())?;
                        if saved.is_none_or(|saved| saved.cert != sector.cert) {
                            turn.end(&Ok(()), |_| true);
                            return Ok(());
                        }
                        // GLOBAL takes the proof from the frame after its
                        // beacon's until its target is too long past
                        // (`protocol::CapacityMessage::refused_from`).
                        let refused_from = quil_types::consensus::epoch_start_frame(
                            target.saturating_add(protocol::CERTIFICATE_LATE_EPOCHS + 1),
                        );
                        let Some(_memory) = crate::storage_jobs::admission().reserve_in_window(
                            proof::labelling_peak_bytes(sector.cert.n, &sector.cert.params())
                                .saturating_add(400 << 20),
                            target,
                            beacon_frame.saturating_add(1)..refused_from,
                        ) else {
                            // Nothing was read or made: the sector's next
                            // target is due at once.
                            turn.end(&Ok(()), |_| true);
                            return Ok(());
                        };
                        let message = protocol::CapacityMessage {
                            member,
                            epoch: target,
                            certificate: sector.cert,
                            signed_at: 0,
                            signature: Vec::new(),
                            proof: Vec::new(),
                        };
                        let root = message.root();
                        #[cfg(test)]
                        tests::proof_last_read(&sector.dir)?;
                        let last = fs::read(sector.dir.join("last")).map_err(io)?;
                        let whole = match &kept {
                            Some(kept) => proof_inputs_whole(kept, &last, &sector.cert),
                            None => whole_last(&last, &sector.cert).is_some(),
                        };
                        // Damaged labels or a damaged last layer fail the
                        // proof at every poll: they are removed instead, and
                        // the sector is labelled again, the relabel taking
                        // the turn over, before its proof.
                        if !whole {
                            let Some(kept) = kept else {
                                warn!(epoch = target, sector = %hex::encode(sector.cert.sector),
                                    scope = "local",
                                    action = "check this node's disk and kernel log for I/O errors",
                                    "an uncertified sector's last layer on disk does not match \
                                     its certificate, as a damaged file leaves it, and no labels \
                                     are kept for it; it is labelled again before its proof");
                                // The relabel takes the turn over: its end
                                // paces this check too.
                                let dir = sector.dir.clone();
                                relabel_in_turn(store, &member, dir, turn)?;
                                return Err(unavailable(
                                    "an uncertified sector's last layer differs from its \
                                     certificate; it is labelled again before its proof"
                                        .into(),
                                ));
                            };
                            warn!(epoch = target, sector = %hex::encode(sector.cert.sector),
                                scope = "local",
                                action = "check this node's disk and kernel log for I/O errors",
                                "a sector's kept labels or last layer on disk do not match its \
                                 certificate, as a damaged file leaves them; they are removed \
                                 and the sector is labelled again before its proof");
                            drop(kept);
                            let labels = store.for_profile(sector.cert.profile);
                            labels.discard_damaged(
                                kept_epoch,
                                &member,
                                &sector.cert.sector,
                                sector.cert.n,
                            );
                            let dir = sector.dir.clone();
                            relabel_in_turn(store, &member, dir, turn)?;
                            return Err(unavailable(
                                "sector proof files differ from its certificate".into(),
                            ));
                        }
                        let challenge = sector::certificate_beacon(
                            &member,
                            &sector.cert.sector,
                            target,
                            sector.cert.n,
                            &root,
                            &beacon,
                        );
                        let statement = proof::SealStatement {
                            member: &member,
                            leaf_id: &sector.cert.sector,
                            epoch: target,
                            n: sector.cert.n,
                            registered: sector.cert.registered().unwrap(),
                            beacon: &challenge,
                        };
                        let params = sector.cert.params();
                        let plain = match &kept {
                            Some(kept) => {
                                #[cfg(test)]
                                tests::count_kept_proof(&sector.dir);
                                proof::prove_seal_with_labels(
                                    &last,
                                    &statement,
                                    &params,
                                    sector::CHALLENGES,
                                    kept,
                                )
                            }
                            None => {
                                #[cfg(test)]
                                tests::count_unkept_proof(&sector.dir);
                                proof::prove_seal(&last, &statement, &params, sector::CHALLENGES)
                                    .map_err(|error| unkept_proof_failed(&sector, target, error))
                            }
                        }
                        .map_err(QuilError::InvalidArgument);
                        // Failed without labels kept and asked to be
                        // labelled again ([`Relabel::Asked`]): the relabel
                        // takes the turn over.
                        let plain = match plain {
                            Err(error)
                                if kept.is_none() && sector.relabel() == Some(Relabel::Asked) =>
                            {
                                let dir = sector.dir.clone();
                                relabel_in_turn(store, &member, dir, turn)?;
                                return Err(error);
                            }
                            plain => plain?,
                        };
                        // Kept labels are checked above only against their
                        // own commitment. What GLOBAL checks is checked here,
                        // by hashing alone, before the costly proof: labels
                        // wrong when made give one it refuses at every send.
                        if let Some(kept) = kept {
                            if let Err(error) =
                                proof::verify_seal(&statement, &plain, &params, sector::CHALLENGES)
                            {
                                let state = kept_labels_wrong(&sector, target, &error);
                                if state.is_some() {
                                    drop(kept);
                                    store.for_profile(sector.cert.profile).discard_damaged(
                                        kept_epoch,
                                        &member,
                                        &sector.cert.sector,
                                        sector.cert.n,
                                    );
                                }
                                // The relabel takes the turn over. Given up,
                                // the turn is spent: labelled next epoch.
                                if state == Some(Relabel::Asked) {
                                    let dir = sector.dir.clone();
                                    relabel_in_turn(store, &member, dir, turn)?;
                                }
                                return Err(QuilError::InvalidArgument(error));
                            }
                        }
                        let made =
                        quil_execution::global_intrinsic::persistent_storage::prove_certificate(
                            &member,
                            &sector.cert.sector,
                            target,
                            sector.cert.n,
                            &root,
                            &beacon,
                            &plain,
                        )
                        .map_err(QuilError::InvalidArgument)
                        .and_then(|bytes| {
                            #[cfg(test)]
                            tests::cache_write_fault(&sector.dir)?;
                            atomic(&cache, &bytes).map(|()| bytes)
                        });
                        // Not kept, as a full disk refuses its cache, it
                        // labelled the sector or hashed its last layer for
                        // nothing: its turn is spent.
                        turn.proven(&made);
                        drop(turn);
                        let bytes = made?;
                        // A proof made ends where a failed one left it, so
                        // a later failure is labelled again before given up.
                        let _ = sector.relabel_event(RelabelEvent::Proven);
                        bytes
                    }
                    Err(e) => return Err(io(e)),
                };
                certificate_sent(&sector.dir, target, beacon_frame, frame)?;
                publish(
                    protocol::CapacityMessage {
                        member,
                        epoch: target,
                        certificate: sector.cert,
                        signed_at: 0,
                        signature: Vec::new(),
                        proof: bytes,
                    }
                    .envelope()
                    .to_canonical_bytes(),
                );
                Ok(())
            },
        );
        Ok(CertStage::Proof)
    };
    let mut stages = Vec::new();
    for entry in fs::read_dir(&root).map_err(io)?.flatten() {
        if !sector_directory(&entry.path()) {
            continue;
        }
        let (name, path) = (entry.file_name(), entry.path());
        let polled = poll_one(entry);
        let stage = *polled.as_ref().unwrap_or(&CertStage::Failed);
        stages.push((path.clone(), stage));
        if let Err(error) = polled {
            // Bounded to one line an hour at 10 s frames.
            if frame.is_multiple_of(360) {
                let action = if Sector::load(path).is_err() {
                    "check this node's disk and its kernel log for I/O errors"
                } else {
                    "none if it clears as this node follows GLOBAL; it is retried each frame"
                };
                warn!(frame, sector = %name.to_string_lossy(), %error, scope = "local", action,
                    "a sector could not be polled for certification and is skipped; \
                     the other sectors are polled as usual");
            }
        }
    }
    slot_waits_ended(&root, frame, current);
    seat_waits_report(&root, frame, stages);
    Ok(missing.into_inner().into_iter().collect())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    pub(crate) fn gates(on: bool) {
        quil_types::consensus::set_persistent_storage_epoch_for_thread(on.then_some(1500));
        quil_types::consensus::set_stable_replica_key_epoch_for_thread(on.then_some(1393));
        // These fixtures intentionally cover existing eleven-layer sectors.
        quil_types::consensus::set_storage_seal_profile_for_thread(
            on.then_some(quil_types::consensus::StorageSealProfile::Eleven),
        );
    }
    /// A sector's initial labelling told to stop, as when it gives its
    /// memory back to more urgent work, is a stop, not a failure: it keeps
    /// its whole layers and the next attempt goes on from them to the
    /// sector (2026-11-08: each stop was logged as a failed job).
    #[test]
    fn a_sector_labelling_told_to_stop_is_a_stop_and_goes_on_after() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let member = [0xC7; 32];
        let (path, id, n) = reserve(&store, &member, b"stopped leaf", 1500, 100).unwrap();
        let labelled = std::sync::atomic::AtomicBool::new(false);
        let stopped = initialize_with_progress(
            &store,
            &member,
            1500,
            path.clone(),
            id,
            n,
            &|| labelled.load(std::sync::atomic::Ordering::Relaxed),
            &|_| labelled.store(true, std::sync::atomic::Ordering::Relaxed),
        )
        .err();
        let Some(QuilError::StorageWorkStopped(text)) = &stopped else {
            panic!("typed-stop: a sector labelling told to stop failed instead: {stopped:?}");
        };
        assert!(text.contains("whole layers kept"), "{text}");
        let sector = initialize(&store, &member, 1500, path, id, n, &|| false)
            .unwrap_or_else(|error| panic!("the next attempt goes on: {error}"));
        assert_eq!(sector.cert.n, n);
    }

    /// A labels' filesystem with no free bytes: every leaf's labels are
    /// refused room at the disk floor.
    fn full_disk() -> crate::storage_labels::SpaceSource {
        Box::new(|_| {
            Some(quil_forest::storage_health::FsUsage {
                total_bytes: 1 << 40,
                ..Default::default()
            })
        })
    }

    /// A new sector refused room for its labels at its certification is
    /// counted, per attempt, with the free bytes its labels needed, for the
    /// health report.
    #[test]
    fn a_sector_refused_disk_space_is_counted_for_the_health_report() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let full: crate::storage_labels::SpaceSource = Box::new(|_| {
            Some(quil_forest::storage_health::FsUsage {
                total_bytes: 1 << 40,
                ..Default::default()
            })
        });
        let store = LabelStore::with_space(dir.path().to_owned(), full);
        let member = [0xC8; 32];
        let (path, id, n) = reserve(&store, &member, b"full disk leaf", 1500, 100).unwrap();
        for _ in 0..2 {
            initialize(&store, &member, 1500, path.clone(), id, n, &|| false)
                .unwrap_or_else(|error| panic!("set up without labels kept: {error}"));
        }
        let space = store.space();
        assert_eq!(
            space.snapshot_refusals, 2,
            "CERTIFY-COUNT: each refused attempt counts"
        );
        let (_, needed) = space.last_refusal.expect("the room it needed");
        assert!(needed > 0);
    }

    /// A new sector whose count is being labelled already, in this process
    /// or another worker process, is not admitted, but is no refusal of disk
    /// space: the health report counts none for it.
    #[test]
    fn a_sector_labelled_already_is_no_disk_refusal() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let ample = crate::storage_labels::ample_space;
        let store = LabelStore::with_space(dir.path().to_owned(), ample());
        let other = LabelStore::with_space(dir.path().to_owned(), ample());
        let member = [0xC9; 32];
        let (path, id, n) = reserve(&store, &member, b"labelled leaf", 1500, 100).unwrap();
        let counted: Vec<_> = [("busy", &store), ("claimed", &other)]
            .into_iter()
            .map(|(kind, holder)| {
                let held = holder
                    .admit(1500, &member, &id, n, Stage::Snapshot)
                    .expect("room for the sector's labels");
                let error = initialize(&store, &member, 1500, path.clone(), id, n, &|| false)
                    .err()
                    .expect("the sector's count is labelled already");
                assert!(error.to_string().contains("not admitted"), "{error}");
                drop(held);
                let space = store.space();
                (kind, space.snapshot_refusals, space.last_refusal.is_some())
            })
            .collect();
        assert_eq!(
            counted,
            [("busy", 0, false), ("claimed", 0, false)],
            "BUSY-UNCOUNTED: a count labelled already is no disk refusal"
        );
    }

    /// A new sector refused room for its labels at the disk floor is set
    /// up without labels kept, labelled as by a process that keeps none,
    /// to the certificate labels kept give (2026-11-19: below the floor,
    /// every attempt failed, so no sector was set up and none certified).
    #[test]
    fn a_sector_refused_room_at_the_floor_is_set_up_without_labels_kept() {
        gates(true);
        let member = [0xCA; 32];
        let ample_dir = tempfile::tempdir().unwrap();
        let ample = LabelStore::with_space(
            ample_dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let (path, id, n) = reserve(&ample, &member, b"floor leaf", 1500, 100).unwrap();
        let kept = initialize(&ample, &member, 1500, path, id, n, &|| false).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = LabelStore::with_space(dir.path().to_owned(), full_disk());
        let (path, id, n) = reserve(&store, &member, b"floor leaf", 1500, 100).unwrap();
        let layers = std::sync::atomic::AtomicUsize::new(0);
        let sector =
            initialize_with_progress(&store, &member, 1500, path, id, n, &|| false, &|done| {
                layers.store(done, std::sync::atomic::Ordering::Relaxed)
            });
        println!("REACH sector-floor");
        let sector = sector.unwrap_or_else(|error| {
            panic!("FLOOR-SETUP: a sector refused room at the floor was not set up: {error}")
        });
        assert_eq!(
            sector.cert, kept.cert,
            "FLOOR-CERT: labelled without labels kept, it differs from labels kept"
        );
        assert!(
            sector.last_matches(),
            "FLOOR-LAST: its last layer is not whole"
        );
        assert_eq!(
            layers.load(std::sync::atomic::Ordering::Relaxed),
            sector.cert.params().layers,
            "FLOOR-PROGRESS: each layer's end is heard"
        );
        assert!(
            store.find(1500, &member, &id, |count| count == n).is_none()
                && !store.holds(1500, &member, &id),
            "FLOOR-UNKEPT: labels were kept below the floor"
        );
    }

    /// The line or error refusing a sector's labels names its cause and
    /// its evidence: the disk floor with the free, floor and needed bytes,
    /// or the labelling holding the count, with its writer file and how
    /// long it has held it (2026-11-19: one text named both causes, so an
    /// operator below the floor could not tell it from a busy holder).
    #[test]
    fn a_sector_refusal_names_the_floor_or_the_busy_holder() {
        gates(true);
        let logs = crate::storage_snapshot::tests::capture_logs();
        let member = [0xCB; 32];
        let dir = tempfile::tempdir().unwrap();
        let full = LabelStore::with_space(dir.path().to_owned(), full_disk());
        let (path, id, n) = reserve(&full, &member, b"refused leaf", 1500, 100).unwrap();
        let _ = initialize(&full, &member, 1500, path, id, n, &|| false);
        println!("REACH sector-floor");
        let text = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let floor: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("storage labels not kept"))
            .collect();
        assert!(
            floor.len() == 1
                && [
                    "cause=\"disk floor\"",
                    "free_bytes=0",
                    "floor_bytes=",
                    "needed_bytes="
                ]
                .iter()
                .all(|field| floor[0].contains(field)),
            "FLOOR-LINE: the floor refusal does not name its cause and bytes once: {floor:?}"
        );
        let dir = tempfile::tempdir().unwrap();
        let ample = crate::storage_labels::ample_space;
        let store = LabelStore::with_space(dir.path().to_owned(), ample());
        let other = LabelStore::with_space(dir.path().to_owned(), ample());
        let (path, id, n) = reserve(&store, &member, b"busy leaf", 1500, 100).unwrap();
        for (holder, who) in [
            (&store, "another task of this process"),
            (&other, "another worker process of this node"),
            (&other, "another worker process of this node"),
        ] {
            let held = holder
                .admit(1500, &member, &id, n, Stage::Snapshot)
                .expect("room for the sector's labels");
            let error = initialize(&store, &member, 1500, path.clone(), id, n, &|| false)
                .err()
                .expect("the sector's count is labelled already")
                .to_string();
            drop(held);
            assert!(
                error.contains(&format!(
                    "busy: the count is being labelled already by {who}"
                )) && error.contains(&format!("{n}.writer"))
                    && error.contains(" s;")
                    && !error.contains("free disk"),
                "BUSY-TEXT: a busy refusal does not name its holder alone: {error}"
            );
        }
        // Each holder gone, the sector is set up.
        initialize(&store, &member, 1500, path, id, n, &|| false)
            .unwrap_or_else(|error| panic!("BUSY-END: not set up once the holders ended: {error}"));
        let text = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let busy: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("storage labels not computed here"))
            .collect();
        assert!(
            busy.len() == 1
                && ["cause=\"busy\"", "holder=", "held_secs="]
                    .iter()
                    .all(|field| busy[0].contains(field)),
            "BUSY-LINE: the other process's hold is not named once: {busy:?}"
        );
    }

    /// A new sector whose count another labelling holds, in this process
    /// or another worker process, waits for it: an expected wait its job
    /// logs as one, bounded, and the seal report files as occupied slots,
    /// never a failure (2026-11-20: a failure warn at each retry).
    #[test]
    fn a_sector_set_up_behind_a_busy_count_waits_for_it() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let ample = crate::storage_labels::ample_space;
        let store = LabelStore::with_space(dir.path().to_owned(), ample());
        let other = LabelStore::with_space(dir.path().to_owned(), ample());
        let member = [0xCE; 32];
        let (path, id, n) = reserve(&store, &member, b"busy wait leaf", 1500, 100).unwrap();
        for holder in [&store, &other] {
            let held = holder
                .admit(1500, &member, &id, n, Stage::Snapshot)
                .expect("room for the sector's labels");
            let error = initialize(&store, &member, 1500, path.clone(), id, n, &|| false)
                .err()
                .expect("the sector's count is labelled already");
            drop(held);
            println!("REACH sector-floor");
            assert!(
                matches!(&error, QuilError::StorageWaiting(what)
                    if what.contains(crate::storage_labels::BUSY)),
                "BUSY-WAIT: a busy refusal of a sector's set-up is no wait: {error:?}"
            );
            assert_eq!(
                crate::seal_report::Reason::classify(&error.to_string()),
                crate::seal_report::Reason::SlotsOccupied,
                "BUSY-SLOTS: the seal report does not file a busy refusal as occupied \
                 slots: {error}"
            );
        }
        gates(false);
    }

    /// A certified sector's repair whose count another worker process's
    /// labelling holds waits for it, logged as a wait and not a failure,
    /// and is repaired once that labelling ends.
    #[test]
    fn a_sector_repair_behind_a_busy_count_waits_for_it() {
        gates(true);
        let logs = crate::storage_snapshot::tests::capture_logs();
        let dir = tempfile::tempdir().unwrap();
        let store = LabelStore::with_space(dir.path().to_owned(), full_disk());
        let ample = crate::storage_labels::ample_space;
        let other = LabelStore::with_space(dir.path().to_owned(), ample());
        let (member, app) = ([66; 32], [67; 32]);
        let (_crdt, _prefix, path, id, n) = certified_leaf(&store, &member, app);
        let whole = tear_last(&path, n);
        let lane = sector_lane(&member, &id);
        let repair = || {
            let sector = Sector::load(path.clone()).unwrap().unwrap();
            repair_last(&store, &member, 1500, &sector);
            super::super::tests::lanes_end(&[&lane]);
        };
        let held = other
            .admit(1500, &member, &id, n, Stage::Snapshot)
            .expect("room for the sector's labels");
        repair();
        println!("REACH sector-floor");
        let text = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let lines = |what: &str| {
            text.lines()
                .filter(|line| line.contains(what) && line.contains("not admitted to repair it"))
                .count()
        };
        assert!(
            lines("storage job waits") == 1
                && lines("storage snapshot job failed") == 0
                && fs::read(path.join("last")).unwrap() != whole,
            "BUSY-REPAIR-WAIT: a busy refusal of a sector's repair is not logged as one wait: \
             {text}"
        );
        drop(held);
        repair();
        assert!(
            fs::read(path.join("last")).unwrap() == whole,
            "BUSY-REPAIR-END: not repaired once the labelling holding its count ended"
        );
        gates(false);
    }

    /// A sector set up without labels kept is proven where its proof is
    /// needed, labelled again as by a process that keeps none, and GLOBAL
    /// takes the proof.
    #[test]
    fn a_sector_set_up_without_labels_kept_is_proven_where_needed() {
        use quil_execution::global_intrinsic::storage_epoch_proof::StorageEpochProof;
        use quil_execution::global_intrinsic::{materialize, persistent_storage as protocol};
        use quil_execution::{
            global_schema::GLOBAL_INTRINSIC_ADDRESS,
            hypergraph_state::{vertex_adds_discriminator, HypergraphState},
        };
        use quil_types::crypto::Signer;
        use std::time::Duration;
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(dir.path().to_owned(), full_disk());
        let store = crate::storage_labels::installed().unwrap();
        let member = materialize::prover_address_from_pubkey(TestIdentity.public_key()).unwrap();
        let global = super::super::tests::test_crdt();
        let frame = 1499 * quil_types::consensus::epoch_length_frames() + 20;
        let state = HypergraphState::new(global.clone());
        let tree = materialize::create_prover_vertex_tree(TestIdentity.public_key(), 1).unwrap();
        state
            .set(
                &GLOBAL_INTRINSIC_ADDRESS,
                &member,
                &vertex_adds_discriminator().unwrap(),
                frame,
                quil_execution::prover_registry::vertex_tree_to_blob(&tree),
            )
            .unwrap();
        state.commit().unwrap();
        global.commit(frame).unwrap();
        let (path, id, n) = reserve(store, &member, b"unkept proof", 1500, 100).unwrap();
        let sector = initialize(store, &member, 1500, path.clone(), id, n, &|| false);
        println!("REACH sector-floor");
        sector.unwrap_or_else(|error| {
            panic!("UNKEPT-SETUP: a sector refused room at the floor was not set up: {error}")
        });
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (send, recv) = std::sync::mpsc::channel();
        let publish: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |bytes| {
            send.send(bytes).unwrap();
        });
        poll_sector_certificates(
            frame + 1,
            &member,
            &global,
            clock.clone(),
            &TestIdentity,
            publish.clone(),
        )
        .unwrap();
        let precommit = StorageEpochProof::from_canonical_bytes(
            &recv.recv_timeout(Duration::from_secs(5)).unwrap(),
        )
        .unwrap();
        let state = HypergraphState::new(global.clone());
        let records =
            protocol::check_capacity(frame + 1, &precommit, &state, &TestIdentity, &|_| {
                Err(unavailable("not known".into()))
            })
            .unwrap();
        protocol::apply(&state, frame + 1, &records).unwrap();
        state.commit().unwrap();
        global.commit(frame + 1).unwrap();
        let output = vec![9; 516];
        let txn = clock.new_transaction(false).unwrap();
        clock
            .put_global_clock_frame(
                &quil_types::proto::global::GlobalFrame {
                    header: Some(quil_types::proto::global::GlobalFrameHeader {
                        frame_number: frame + 2,
                        output: output.clone(),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                txn.as_ref(),
            )
            .unwrap();
        txn.commit().unwrap();
        let mut at = frame + 3;
        let mut sent = None;
        while sent.is_none() && at < frame + 600 {
            poll_sector_certificates(
                at,
                &member,
                &global,
                clock.clone(),
                &TestIdentity,
                publish.clone(),
            )
            .unwrap();
            sent = recv.recv_timeout(Duration::from_millis(200)).ok();
            at += 1;
        }
        let sent = sent.map(|bytes| StorageEpochProof::from_canonical_bytes(&bytes).unwrap());
        let state = HypergraphState::new(global.clone());
        let proven = sent.is_some_and(|certificate| {
            protocol::check_capacity(frame + 4, &certificate, &state, &TestIdentity, &|at| {
                assert_eq!(at, frame + 2);
                Ok(output.clone())
            })
            .is_ok()
        });
        assert!(
            proven,
            "UNKEPT-PROOF: no certificate proof GLOBAL takes was made without labels kept"
        );
        assert!(
            !store.holds(1500, &member, &id),
            "UNKEPT-PROOF-KEPT: labels were kept below the floor"
        );
        gates(false);
    }

    /// A sector labelled without labels kept, told to stop, as when it
    /// gives its memory back to more urgent work, is a stop with nothing
    /// kept to go on from, not a failure, and leaves no sector set up: the
    /// next attempt labels it from the start and sets it up.
    #[test]
    fn an_unkept_sector_labelling_told_to_stop_starts_again_after() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store = LabelStore::with_space(dir.path().to_owned(), full_disk());
        let member = [0xCC; 32];
        let (path, id, n) = reserve(&store, &member, b"unkept stopped leaf", 1500, 100).unwrap();
        let labelled = std::sync::atomic::AtomicBool::new(false);
        let stopped = initialize_with_progress(
            &store,
            &member,
            1500,
            path.clone(),
            id,
            n,
            &|| labelled.load(std::sync::atomic::Ordering::Relaxed),
            &|_| labelled.store(true, std::sync::atomic::Ordering::Relaxed),
        )
        .err();
        println!("REACH sector-floor");
        let Some(QuilError::StorageWorkStopped(text)) = &stopped else {
            panic!(
                "UNKEPT-STOP: an unkept sector labelling told to stop failed instead: {stopped:?}"
            );
        };
        assert!(
            text.contains("nothing kept to go on from")
                && Sector::load(path.clone()).unwrap().is_none(),
            "UNKEPT-STOP: the stop claims work kept, or set a sector up: {text}"
        );
        let sector =
            initialize(&store, &member, 1500, path, id, n, &|| false).unwrap_or_else(|error| {
                panic!("UNKEPT-STOP-AFTER: the next attempt did not set it up: {error}")
            });
        assert_eq!(sector.cert.n, n);
    }

    /// A new sector whose labels run out of room midway, labelled to their
    /// end but not kept, is set up from them, not labelled again.
    #[test]
    fn a_sector_whose_labels_run_out_of_room_midway_is_set_up_from_them() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        gates(true);
        let full = Arc::new(AtomicBool::new(false));
        let space: crate::storage_labels::SpaceSource = {
            let full = full.clone();
            Box::new(move |_| {
                let free = if full.load(Ordering::SeqCst) {
                    0
                } else {
                    1 << 40
                };
                Some(quil_forest::storage_health::FsUsage {
                    total_bytes: 1 << 40,
                    free_bytes: free,
                    ..Default::default()
                })
            })
        };
        let dir = tempfile::tempdir().unwrap();
        let store = LabelStore::with_space(dir.path().to_owned(), space);
        let member = [0xCD; 32];
        let (path, id, n) = reserve(&store, &member, b"room ran out leaf", 1500, 100).unwrap();
        // The room runs out once its first layer ends.
        let heard = AtomicUsize::new(0);
        let sector =
            initialize_with_progress(&store, &member, 1500, path, id, n, &|| false, &|_| {
                heard.fetch_add(1, Ordering::SeqCst);
                full.store(true, Ordering::SeqCst);
            });
        println!("REACH sector-floor");
        let sector = sector.unwrap_or_else(|error| {
            panic!("ROOM-RAN-OUT: a sector whose labels ran out of room was not set up: {error}")
        });
        assert_eq!(
            heard.load(Ordering::SeqCst),
            sector.cert.params().layers,
            "ROOM-RAN-OUT: a sector whose labels ran out of room was labelled again"
        );
        assert!(
            sector.last_matches() && store.find(1500, &member, &id, |count| count == n).is_none(),
            "ROOM-RAN-OUT-UNKEPT: its labels were kept, or its last layer is not whole"
        );
    }

    /// A sector set up below the disk floor is not labelled again by a
    /// later initialization, unless its proof made without labels kept
    /// failed ([`Relabel::Asked`]): then it is labelled again once.
    #[test]
    fn a_sector_set_up_below_the_floor_is_labelled_again_only_for_a_failed_proof() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store = LabelStore::with_space(dir.path().to_owned(), full_disk());
        let member = [0xCE; 32];
        let (path, id, n) = reserve(&store, &member, b"set up leaf", 1500, 100).unwrap();
        let first = initialize(&store, &member, 1500, path.clone(), id, n, &|| false).unwrap();
        let heard = AtomicUsize::new(0);
        let again = || {
            heard.store(0, Ordering::SeqCst);
            let sector = initialize_with_progress(
                &store,
                &member,
                1500,
                path.clone(),
                id,
                n,
                &|| false,
                &|_| {
                    heard.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();
            (sector, heard.load(Ordering::SeqCst))
        };
        let (sector, layers) = again();
        println!("REACH sector-floor");
        assert!(
            layers == 0 && sector.cert == first.cert,
            "FLOOR-AGAIN: a sector set up below the floor was labelled again ({layers} layers)"
        );
        first.mark_relabel(Relabel::Asked).unwrap();
        let (sector, layers) = again();
        assert!(
            layers == first.cert.params().layers
                && sector.cert == first.cert
                && sector.relabel() == Some(Relabel::Done),
            "FLOOR-ASKED: a sector whose proof failed was not labelled again once ({layers} \
             layers, {:?})",
            sector.relabel()
        );
    }

    /// A certified sector's torn last layer is repaired below the disk
    /// floor, labelled as by a process that keeps no labels.
    #[test]
    fn a_certified_sector_below_the_floor_is_repaired_without_labels_kept() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store = LabelStore::with_space(dir.path().to_owned(), full_disk());
        let (member, app) = ([63; 32], [65; 32]);
        let (crdt, prefix, path, id, n) = certified_leaf(&store, &member, app);
        let whole = tear_last(&path, n);
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let snap = capture_at(&crdt, &app, 1500, &[current_source(&crdt, &app, 1500)]).unwrap();
        let _ = encode_leaf(&snap, &member, &prefix, &replicas, Some(&store), &|| false);
        println!("REACH sector-floor");
        super::super::tests::lanes_end(&[&sector_lane(&member, &id)]);
        assert!(
            fs::read(path.join("last")).unwrap() == whole && !path.join("repair-failed").exists(),
            "FLOOR-REPAIR: a certified sector's torn last layer was not repaired below the floor"
        );
        assert!(
            !store.holds(1500, &member, &id),
            "FLOOR-REPAIR-KEPT: labels were kept below the floor"
        );
        gates(false);
    }

    /// The sector a [`unkept_pending`] test proves: its directory, set
    /// up below the floor, the GLOBAL and clock its poll reads, and the
    /// frame its proof is first made at.
    struct UnkeptPending {
        sector: Sector,
        member: [u8; 32],
        global: Arc<HypergraphCrdt>,
        clock: Arc<quil_store::testing::InMemoryClockStore>,
        at: u64,
        /// The frame its precommit was committed one after.
        frame: u64,
        publish: Publish,
        sent: std::sync::mpsc::Receiver<Vec<u8>>,
        /// Whether the last [`Self::proven_within`] saw a proof sent.
        last_sent: bool,
    }
    impl UnkeptPending {
        /// Poll from the next frame, `polls` times, each poll's jobs run
        /// to their end.
        fn poll(&mut self, polls: u64) {
            for _ in 0..polls {
                self.poll_only();
                self.jobs_end();
            }
        }
        /// Poll from the next frame, its jobs left to run.
        fn poll_only(&mut self) {
            poll_sector_certificates(
                self.at,
                &self.member,
                &self.global,
                self.clock.clone(),
                &TestIdentity,
                self.publish.clone(),
            )
            .unwrap();
            self.at += 1;
        }
        fn jobs_end(&self) {
            let lane = sector_lane(&self.member, &self.sector.cert.sector);
            super::super::tests::lanes_end(&[&lane]);
        }
        /// Poll, and once the relabel its proof hands its turn to is about
        /// to save the sector's certificate, poll again, so that a
        /// certificate job with the old one is queued behind it; then let
        /// every job run to its end.
        fn poll_before_relabel_saves(&mut self) {
            let wait = std::time::Duration::from_secs(120);
            let (reached, at_save) = std::sync::mpsc::channel();
            let (release, released) = std::sync::mpsc::channel();
            let dir = self.sector.dir.clone();
            SAVE_HELD
                .lock()
                .unwrap()
                .insert(dir.clone(), (reached, released));
            self.poll_only();
            at_save
                .recv_timeout(wait)
                .expect("the relabel reaches its save");
            let old = self.now().cert;
            self.poll_only();
            let proving = File::open(dir.join("proving")).unwrap();
            assert!(
                proving.try_lock().is_err() && self.now().cert == old,
                "premise: a certificate job is queued before the new certificate is saved"
            );
            drop(proving);
            release.send(()).unwrap();
            self.jobs_end();
            assert!(
                self.now().cert != old,
                "premise: the relabel saved another certificate"
            );
        }
        /// The sector as its directory holds it now.
        fn now(&self) -> Sector {
            Sector::load(self.sector.dir.clone()).unwrap().unwrap()
        }
        /// Poll until something is sent, at most `polls` times: whether
        /// GLOBAL takes it as the sector's certificate proof.
        fn proven_within(&mut self, polls: u64) -> bool {
            use quil_execution::global_intrinsic::persistent_storage as protocol;
            use quil_execution::global_intrinsic::storage_epoch_proof::StorageEpochProof;
            use quil_execution::hypergraph_state::HypergraphState;
            self.last_sent = false;
            for _ in 0..polls {
                self.poll(1);
                if let Ok(bytes) = self.sent.try_recv() {
                    self.last_sent = true;
                    let sent = StorageEpochProof::from_canonical_bytes(&bytes).unwrap();
                    let state = HypergraphState::new(self.global.clone());
                    let beacon = self.frame + 2;
                    return protocol::check_capacity(
                        self.frame + 4,
                        &sent,
                        &state,
                        &TestIdentity,
                        &|at| {
                            assert_eq!(at, beacon);
                            Ok(vec![9; 516])
                        },
                    )
                    .is_ok();
                }
            }
            false
        }
    }
    /// A sector of the installed store set up below the disk floor, turned
    /// by `damage`, whose certificate's precommit then GLOBAL takes, with
    /// the beacon frame its proof needs.
    fn unkept_pending(label: &[u8], damage: impl FnOnce(&mut Sector)) -> UnkeptPending {
        let (global, member, sector, frame) = unprecommitted_sector(label);
        let mut damaged = sector.clone();
        damage(&mut damaged);
        damaged.save().unwrap();
        commit_precommit(&global, &member, damaged.cert, 1500, frame + 1);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        put_beacon(&clock, frame + 2);
        let (publish, sent) = published();
        UnkeptPending {
            sector,
            member,
            global,
            clock,
            at: frame + 3,
            frame,
            publish,
            sent,
            last_sent: false,
        }
    }
    /// The prover address of the identity these tests seal for.
    fn member_address() -> [u8; 32] {
        use quil_types::crypto::Signer;
        quil_execution::global_intrinsic::materialize::prover_address_from_pubkey(
            TestIdentity.public_key(),
        )
        .unwrap()
    }
    /// Store the GLOBAL frame `at`, whose output is a proof's beacon.
    fn put_beacon(clock: &quil_store::testing::InMemoryClockStore, at: u64) {
        let txn = clock.new_transaction(false).unwrap();
        clock
            .put_global_clock_frame(
                &quil_types::proto::global::GlobalFrame {
                    header: Some(quil_types::proto::global::GlobalFrameHeader {
                        frame_number: at,
                        output: vec![9; 516],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                txn.as_ref(),
            )
            .unwrap();
        txn.commit().unwrap();
    }

    /// A sector set up below the disk floor whose certificate's columns
    /// differ from its labels, as a certificate written from damaged labels
    /// leaves it, fails its proof made without labels kept once, is
    /// labelled again, and takes the certificate its labels give
    /// (2026-11-20: it labelled itself again at every poll to fail the same
    /// proof, about an hour a GiB each).
    #[test]
    fn a_sector_failing_its_proof_without_labels_kept_is_labelled_again_once() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(dir.path().to_owned(), full_disk());
        let mut pending = unkept_pending(b"damaged columns", |s| s.cert.columns[0] ^= 1);
        pending.poll(4);
        println!("REACH sector-floor");
        let (now, whole) = (pending.now(), &pending.sector);
        assert!(
            now.cert == whole.cert && now.relabel() == Some(Relabel::Done),
            "UNKEPT-RELABEL: a sector failing its proof without labels kept did not take the \
             certificate its labels give (RELABEL-IN-TURN)"
        );
        assert_eq!(
            unkept_proofs(&whole.dir),
            1,
            "UNKEPT-RELABEL-ONCE: its proof was made other than once"
        );
        assert!(
            matches!(Kernel::detect(), Kernel::Generic),
            "UNKEPT-KERNEL: the kernel that may have made wrong labels still runs"
        );
        gates(false);
    }

    /// A sector whose proof made without labels kept fails again after it
    /// was labelled again is given up: neither labelled nor proven again
    /// while no labels are kept for it.
    #[test]
    fn a_sector_failing_its_proof_again_after_labelled_again_is_given_up() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(dir.path().to_owned(), full_disk());
        let mut pending = unkept_pending(b"given up columns", |s| {
            s.cert.columns[0] ^= 1;
            s.mark_relabel(Relabel::Done).unwrap();
        });
        pending.poll(4);
        println!("REACH sector-floor");
        let now = pending.now();
        let proofs = unkept_proofs(&now.dir);
        assert!(
            now.cert != pending.sector.cert
                && now.relabel() == Some(Relabel::GivenUp)
                && proofs == 1,
            "UNKEPT-GIVEN-UP: a sector failing its proof again was labelled or proven again \
             ({proofs} proofs, {:?})",
            now.relabel()
        );
        gates(false);
    }

    /// A filesystem of 1 PiB with `free` bytes of it free.
    fn free_space(free: &Arc<std::sync::atomic::AtomicU64>) -> crate::storage_labels::SpaceSource {
        let free = free.clone();
        Box::new(move |_| {
            Some(quil_forest::storage_health::FsUsage {
                total_bytes: 1 << 50,
                free_bytes: free.load(std::sync::atomic::Ordering::SeqCst),
                ..Default::default()
            })
        })
    }

    /// A sector given up on its proof made without labels kept is set up
    /// again at each poll: once there is room, its labels are kept, it is
    /// proven from them, and GLOBAL takes the proof (2026-11-20: nothing
    /// kept its labels once given up, so it waited on its certificate for
    /// good).
    #[test]
    fn a_sector_given_up_without_labels_kept_is_proven_once_they_are() {
        use std::sync::atomic::{AtomicU64, Ordering};
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let free = Arc::new(AtomicU64::new(0));
        crate::storage_labels::install_with_space(dir.path().to_owned(), free_space(&free));
        let store = crate::storage_labels::installed().unwrap();
        let mut pending = unkept_pending(b"given up then kept", |s| {
            s.mark_relabel(Relabel::GivenUp).unwrap();
        });
        let (member, id) = (pending.member, pending.sector.cert.sector);
        pending.poll(2);
        assert!(
            pending.sent.try_recv().is_err()
                && unkept_proofs(&pending.sector.dir) == 0
                && !store.holds(1500, &member, &id),
            "below the floor a given-up sector is neither proven nor kept"
        );
        free.store(1 << 50, Ordering::SeqCst);
        let proven = pending.proven_within(8);
        println!("REACH sector-floor");
        assert!(
            proven && store.holds(1500, &member, &id) && unkept_proofs(&pending.sector.dir) == 0,
            "GIVEN-UP-KEPT: a given-up sector was not proven from labels kept once there was room \
             (proven: {proven})"
        );
        assert_eq!(
            pending.now().relabel(),
            None,
            "its proof ends its given-up state"
        );
        gates(false);
    }

    /// A sector proven without labels kept after it was labelled again
    /// leaves that state: a later failed proof labels it again before it
    /// is given up (2026-11-20: the state outlived the proof, and a later
    /// failure gave it up at once).
    #[test]
    fn a_sector_proven_after_labelled_again_leaves_that_state() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(dir.path().to_owned(), full_disk());
        let mut pending = unkept_pending(b"labelled again then proven", |s| {
            s.mark_relabel(Relabel::Done).unwrap();
        });
        let proven = pending.proven_within(8);
        println!("REACH sector-floor");
        let now = pending.now();
        assert!(
            proven && now.relabel().is_none() && !now.dir.join(RELABEL).exists(),
            "DONE-CLEARED: a sector proven after labelled again kept that state (proven: \
             {proven}, {:?})",
            now.relabel()
        );
        gates(false);
    }

    /// A sector whose failed proof made without labels kept cannot be
    /// recorded, as a full disk refuses it, is neither proven nor labelled
    /// again, with a line naming what to do, until it is recorded; then it
    /// goes on from the next epoch, as its failed proof was that epoch's
    /// turn: labelled again, it takes the certificate its labels give.
    #[test]
    fn a_sector_whose_failed_proof_is_not_recorded_is_not_proven_again() {
        let logs = super::super::tests::capture_logs();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(dir.path().to_owned(), full_disk());
        let mut pending = unkept_pending(b"unrecorded columns", |s| {
            s.cert.columns[0] ^= 1;
            // A directory where its record goes: it cannot be written.
            fs::create_dir_all(s.dir.join(RELABEL).join("held")).unwrap();
        });
        pending.poll(4);
        println!("REACH sector-floor");
        let proofs = unkept_proofs(&pending.sector.dir);
        let text = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let warned = text
            .lines()
            .any(|line| line.contains("that could not be written") && line.contains("action="));
        assert!(
            proofs == 1 && pending.now().cert != pending.sector.cert && warned,
            "UNMARKED-ONCE: a sector whose failed proof was not recorded was proven or labelled \
             again, or without a line ({proofs} proofs, warned: {warned})"
        );
        fs::remove_dir_all(pending.sector.dir.join(RELABEL)).unwrap();
        pending.at = next_epoch(pending.at);
        pending.poll(4);
        let now = pending.now();
        assert!(
            now.cert == pending.sector.cert && unkept_proofs(&now.dir) == 1,
            "UNMARKED-WRITTEN: recorded at last, in the next epoch it was not labelled again to \
             the certificate its labels give"
        );
        gates(false);
    }

    /// A given-up sector below the floor is set up again once an epoch
    /// however often it is polled: each setup reserves its memory and,
    /// refused room, reads its whole last layer (2026-11-20: both at every
    /// poll, up to 2 GiB each).
    #[test]
    fn a_given_up_sector_below_the_floor_is_set_up_again_once_an_epoch() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(dir.path().to_owned(), full_disk());
        let mut pending = unkept_pending(b"given up below the floor", |s| {
            s.mark_relabel(Relabel::GivenUp).unwrap();
        });
        let at = pending.sector.dir.clone();
        let (resumed, read) = (resumes(&at), last_reads(&at).len());
        pending.poll(6);
        println!("REACH sector-floor");
        let (resumed, read) = (resumes(&at) - resumed, last_reads(&at).len() - read);
        assert!(
            resumed == 1 && read <= 1,
            "GATE-ONCE: a given-up sector below the floor was set up {resumed} times and its last \
             layer read {read} times in six polls of one epoch"
        );
        assert!(pending.sent.try_recv().is_err() && unkept_proofs(&at) == 0);
        gates(false);
    }

    /// A sector whose failed proof made without labels kept cannot be
    /// recorded is set up again once an epoch while that record fails,
    /// however often it is polled: from the next, as its proof, which
    /// labelled it in full, was that epoch's turn.
    #[test]
    fn an_unrecorded_sector_below_the_floor_is_set_up_again_once_an_epoch() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(dir.path().to_owned(), full_disk());
        let mut pending = unkept_pending(b"unrecorded below the floor", |s| {
            s.cert.columns[0] ^= 1;
            // A directory where its record goes: it cannot be written.
            fs::create_dir_all(s.dir.join(RELABEL).join("held")).unwrap();
        });
        let at = pending.sector.dir.clone();
        pending.poll(1);
        assert!(
            unkept_proofs(&at) == 1 && pending.now().unmarked() == Some(Relabel::Asked),
            "premise: its proof failed and its state is held unwritten"
        );
        let (resumed, read) = (resumes(&at), last_reads(&at).len());
        pending.poll(3);
        let early = resumes(&at) - resumed;
        assert!(
            early == 0 && unkept_proofs(&at) == 1,
            "GATE-UNMARKED-PROOF: an unrecorded sector below the floor was set up {early} times \
             in the epoch its proof was made in"
        );
        pending.at = next_epoch(pending.at);
        pending.poll(6);
        println!("REACH sector-floor");
        let (resumed, read) = (resumes(&at) - resumed, last_reads(&at).len() - read);
        assert!(
            resumed == 1 && read <= 1 && unkept_proofs(&at) == 1,
            "GATE-UNMARKED: an unrecorded sector below the floor was set up {resumed} times and \
             its last layer read {read} times in six polls of one epoch"
        );
        gates(false);
    }

    /// Whether a layer of any leaf's labels under `root` is on disk.
    fn layer_written(root: &Path) -> bool {
        let mut dirs = vec![root.to_owned()];
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|ext| ext == "layers")
                    && entry.metadata().is_ok_and(|meta| meta.len() > 0)
                {
                    return true;
                }
            }
        }
        false
    }

    /// A given-up sector whose labels, admitted, run out of room midway is
    /// set up from them and not labelled again that epoch, however much
    /// room the free space read shows after (2026-11-20: each poll
    /// labelled it in full again, about an hour a GiB).
    #[test]
    fn a_given_up_sector_whose_labels_run_out_of_room_is_not_labelled_again_that_epoch() {
        use std::sync::atomic::{AtomicBool, Ordering};
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_owned();
        // No room until `midway`; then room until a layer is on disk.
        let midway = Arc::new(AtomicBool::new(false));
        let space: crate::storage_labels::SpaceSource = {
            let (root, midway) = (root.clone(), midway.clone());
            Box::new(move |_| {
                let room = midway.load(Ordering::SeqCst) && !layer_written(&root);
                Some(quil_forest::storage_health::FsUsage {
                    total_bytes: 1 << 40,
                    free_bytes: if room { 1 << 40 } else { 0 },
                    ..Default::default()
                })
            })
        };
        crate::storage_labels::install_with_space(root.clone(), space);
        let store = crate::storage_labels::installed().unwrap();
        let mut pending = unkept_pending(b"given up, room ran out", |s| {
            s.mark_relabel(Relabel::GivenUp).unwrap();
        });
        let (member, id, at) = (
            pending.member,
            pending.sector.cert.sector,
            pending.sector.dir.clone(),
        );
        let resumed = resumes(&at);
        midway.store(true, Ordering::SeqCst);
        pending.poll(1);
        assert!(
            resumes(&at) - resumed == 1
                && !store.holds(1500, &member, &id)
                && !layer_written(&root)
                && pending.now().relabel() == Some(Relabel::GivenUp),
            "premise: admitted, its labels ran out of room midway and it was set up from them"
        );
        pending.poll(4);
        println!("REACH sector-floor");
        let resumed = resumes(&at) - resumed;
        assert_eq!(
            resumed, 1,
            "GATE-UNKEPT: a given-up sector labelled without its labels kept was set up again \
             in the same epoch"
        );
        gates(false);
    }

    /// [`setup_due`] at its edges: a given-up sector is set up again
    /// with free space exactly what its labels need, not one byte below,
    /// and below that once in a new epoch.
    #[test]
    fn a_given_up_sector_is_set_up_again_at_room_for_its_labels_or_a_new_epoch() {
        use std::sync::atomic::{AtomicU64, Ordering};
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let free = Arc::new(AtomicU64::new(0));
        crate::storage_labels::install_with_space(dir.path().to_owned(), free_space(&free));
        let store = crate::storage_labels::installed().unwrap();
        let mut pending = unkept_pending(b"given up at the edges", |s| {
            s.mark_relabel(Relabel::GivenUp).unwrap();
        });
        let (member, id, at) = (
            pending.member,
            pending.sector.cert.sector,
            pending.sector.dir.clone(),
        );
        let needed = crate::storage_labels::disk_floor(1 << 50)
            + crate::storage_labels::DISK_MARGIN
                * crate::storage_labels::label_bytes(pending.sector.cert.n);
        let base = resumes(&at);
        // The epoch's one setup, refused room.
        pending.poll(1);
        free.store(needed - 1, Ordering::SeqCst);
        pending.poll(2);
        assert_eq!(
            resumes(&at) - base,
            1,
            "GATE-EDGE-BELOW: one byte short of the room its labels need, it was set up again \
             within the epoch"
        );
        pending.at = 1500 * quil_types::consensus::epoch_length_frames() + 1;
        pending.poll(3);
        assert_eq!(
            resumes(&at) - base,
            2,
            "GATE-EPOCH: short of room, it was not set up exactly once in a new epoch"
        );
        free.store(needed, Ordering::SeqCst);
        pending.poll(1);
        println!("REACH sector-floor");
        assert!(
            resumes(&at) - base == 3 && store.holds(1500, &member, &id),
            "GATE-EDGE-AT: with exactly the room its labels need it was not set up again with \
             them kept"
        );
        gates(false);
    }

    /// A directory where a sector's last layer is written: it cannot be
    /// written, as a full disk or an I/O error refuses it.
    fn hold_last(dir: &Path) {
        fs::create_dir_all(dir.join("last.tmp").join("held")).unwrap();
    }

    /// The first frame of the epoch after the one `frame` lies in.
    fn next_epoch(frame: u64) -> u64 {
        let length = quil_types::consensus::epoch_length_frames();
        (frame / length + 1) * length + 1
    }

    /// A first setup below the floor whose last layer cannot be written
    /// runs once an epoch however often it is polled: each labels the
    /// sector in full where the floor refused it cheaply before
    /// (2026-11-20: at every poll).
    #[test]
    fn a_first_setup_whose_last_layer_is_not_written_runs_once_an_epoch() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(dir.path().to_owned(), full_disk());
        let mut pending = unkept_pending(b"first setup, last layer held", |_| {});
        let at = pending.sector.dir.clone();
        fs::remove_file(at.join("certificate")).unwrap();
        hold_last(&at);
        let base = resumes(&at);
        pending.poll(1);
        assert!(
            resumes(&at) - base == 1 && Sector::load(at.clone()).unwrap().is_none(),
            "premise: its first setup ran and failed"
        );
        pending.poll(4);
        println!("REACH sector-floor");
        let resumed = resumes(&at) - base;
        assert_eq!(
            resumed, 1,
            "SETUP-FIRST: a first setup that could not write its last layer ran {resumed} times \
             in five polls of one epoch"
        );
        pending.at = next_epoch(pending.at);
        pending.poll(3);
        assert_eq!(
            resumes(&at) - base,
            2,
            "SETUP-FIRST-EPOCH: in the next epoch it did not run exactly once more"
        );
        gates(false);
    }

    /// A sector asked to be labelled again ([`Relabel::Asked`]) below the
    /// floor whose last layer cannot be written is labelled again once an
    /// epoch however often it is polled (2026-11-20: at every poll, as
    /// that relabel was not paced).
    #[test]
    fn an_asked_relabel_whose_last_layer_is_not_written_runs_once_an_epoch() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(dir.path().to_owned(), full_disk());
        let mut pending = unkept_pending(b"asked relabel, last layer held", |s| {
            s.mark_relabel(Relabel::Asked).unwrap();
            hold_last(&s.dir);
        });
        let at = pending.sector.dir.clone();
        let base = resumes(&at);
        pending.poll(1);
        assert!(
            resumes(&at) - base == 1
                && pending.now().relabel() == Some(Relabel::Asked)
                && unkept_proofs(&at) == 0,
            "premise: it was labelled again, failed, and is still asked"
        );
        pending.poll(4);
        println!("REACH sector-floor");
        let resumed = resumes(&at) - base;
        assert_eq!(
            resumed, 1,
            "SETUP-AGAIN: an asked relabel that could not write its last layer ran {resumed} \
             times in five polls of one epoch"
        );
        pending.at = next_epoch(pending.at);
        pending.poll(3);
        assert_eq!(
            resumes(&at) - base,
            2,
            "SETUP-AGAIN-EPOCH: in the next epoch it did not run exactly once more"
        );
        gates(false);
    }

    /// A setup labelled without its labels kept whose next poll lies in a
    /// later epoch, as a run longer than an epoch leaves it, does not run
    /// again in that epoch: its pace counts from the epoch it ended in,
    /// not the one it began in (2026-11-20: a 2 GiB sector, labelled about
    /// two hours, an epoch, ran back to back).
    #[test]
    fn a_setup_ending_in_a_later_epoch_does_not_run_again_in_it() {
        use std::sync::atomic::{AtomicBool, Ordering};
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_owned();
        // No room until `midway`; then room until a layer is on disk.
        let midway = Arc::new(AtomicBool::new(false));
        let space: crate::storage_labels::SpaceSource = {
            let (root, midway) = (root.clone(), midway.clone());
            Box::new(move |_| {
                let room = midway.load(Ordering::SeqCst) && !layer_written(&root);
                Some(quil_forest::storage_health::FsUsage {
                    total_bytes: 1 << 40,
                    free_bytes: if room { 1 << 40 } else { 0 },
                    ..Default::default()
                })
            })
        };
        crate::storage_labels::install_with_space(root.clone(), space);
        let store = crate::storage_labels::installed().unwrap();
        let mut pending = unkept_pending(b"given up, ends an epoch on", |s| {
            s.mark_relabel(Relabel::GivenUp).unwrap();
        });
        let (member, id, at) = (
            pending.member,
            pending.sector.cert.sector,
            pending.sector.dir.clone(),
        );
        let base = resumes(&at);
        midway.store(true, Ordering::SeqCst);
        pending.poll(1);
        assert!(
            resumes(&at) - base == 1
                && !store.holds(1500, &member, &id)
                && pending.now().relabel() == Some(Relabel::GivenUp),
            "premise: admitted, its labels ran out of room midway and were not kept"
        );
        pending.at = next_epoch(pending.at);
        pending.poll(3);
        println!("REACH sector-floor");
        let resumed = resumes(&at) - base;
        assert_eq!(
            resumed, 1,
            "SETUP-END-EPOCH: a setup labelled without its labels kept ran again in the epoch \
             it was first found ended in ({resumed} setups)"
        );
        pending.at = next_epoch(pending.at);
        pending.poll(1);
        assert_eq!(
            resumes(&at) - base,
            2,
            "SETUP-END-NEXT: in the epoch after that it did not run again"
        );
        gates(false);
    }

    /// A sector warmup below the floor whose last layer cannot be written
    /// runs once an epoch however often GLOBAL frames warm it: each labels
    /// the sector in full (2026-11-20: at every frame).
    #[test]
    fn a_warmup_whose_last_layer_is_not_written_runs_once_an_epoch() {
        gates(true);
        quil_types::consensus::set_min_sector_nodes_for_thread(Some(64));
        crate::storage_jobs::set_available_for_test(Some(64 << 30));
        let graph = super::super::tests::test_crdt();
        let filter = [0xB5; 32];
        graph
            .add_vertex(
                &quil_hypergraph::Location {
                    app_address: filter,
                    data_address: [1; 32],
                },
                &[7; 100],
            )
            .unwrap();
        graph.commit(1).unwrap();
        let captured = capture_at(
            &graph,
            &filter,
            1500,
            &[current_source(&graph, &filter, 1500)],
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = LabelStore::with_space(dir.path().to_owned(), full_disk());
        let member = [0xC5; 32];
        prewarm_sectors(&captured, &store, &member).unwrap();
        let sector = fs::read_dir(home(&store, &member))
            .unwrap()
            .flatten()
            .filter(|entry| sector_directory(&entry.path()))
            .find_map(|entry| Sector::load(entry.path()).unwrap())
            .expect("premise: warmed below the floor, its sector is set up");
        fs::remove_file(sector.dir.join("certificate")).unwrap();
        hold_last(&sector.dir);
        let failed = (0..5)
            .filter(|_| prewarm_sectors(&captured, &store, &member).is_err())
            .count();
        println!("REACH sector-floor");
        assert!(
            failed == 1 && Sector::load(sector.dir.clone()).unwrap().is_none(),
            "SETUP-WARMUP: a warmup that could not write its last layer failed {failed} times \
             in five warmups of one epoch"
        );
        crate::storage_snapshot::note_global_frame(quil_types::consensus::epoch_start_frame(1501));
        let failed = (0..3)
            .filter(|_| prewarm_sectors(&captured, &store, &member).is_err())
            .count();
        assert_eq!(
            failed, 1,
            "SETUP-WARMUP-EPOCH: once GLOBAL reached the next epoch, it did not run exactly once \
             more in three warmups"
        );
        quil_types::consensus::set_min_sector_nodes_for_thread(None);
        crate::storage_jobs::set_available_for_test(None);
        gates(false);
    }

    /// Sectors whose certificate proof cannot be cached, by directory: its
    /// write fails as a full disk refuses it ([`cache_write_fault`]).
    static CACHE_HELD: Mutex<std::collections::BTreeSet<PathBuf>> =
        Mutex::new(std::collections::BTreeSet::new());
    pub(super) fn cache_write_fault(dir: &Path) -> Result<()> {
        if CACHE_HELD.lock().unwrap().contains(dir) {
            return Err(io(std::io::Error::other("no space left on device")));
        }
        Ok(())
    }

    /// A sector's proof made without labels kept whose cache cannot be
    /// written, as a full disk refuses it, is made again once an epoch
    /// however often it is polled: each labels the sector in full
    /// (2026-11-21: at every poll, as nothing recorded that it ended
    /// without effect).
    #[test]
    fn an_unkept_proof_whose_cache_is_not_written_runs_once_an_epoch() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(dir.path().to_owned(), full_disk());
        let mut pending = unkept_pending(b"unkept proof, cache held", |_| {});
        let at = pending.sector.dir.clone();
        CACHE_HELD.lock().unwrap().insert(at.clone());
        pending.poll(1);
        assert!(
            unkept_proofs(&at) == 1
                && pending.sent.try_recv().is_err()
                && pending.now().relabel().is_none(),
            "premise: its proof was made once and not cached, and nothing was sent"
        );
        pending.poll(4);
        println!("REACH sector-floor");
        let proofs = unkept_proofs(&at);
        assert_eq!(
            proofs, 1,
            "PROOF-CACHE: a proof without labels kept whose cache could not be written was made \
             {proofs} times in five polls of one epoch"
        );
        CACHE_HELD.lock().unwrap().remove(&at);
        pending.at = next_epoch(pending.at);
        pending.poll(3);
        assert!(
            unkept_proofs(&at) == 2 && pending.sent.try_recv().is_ok(),
            "PROOF-CACHE-EPOCH: in the next epoch, its cache written, it was not made exactly \
             once more and sent"
        );
        gates(false);
    }

    /// A sector without labels kept whose last layer is damaged and whose
    /// relabel cannot write it reads, hashes and reports that layer once an
    /// epoch however often it is polled (2026-11-21: up to 2 GiB read and
    /// hashed, and two warns, at every poll, though its relabel was paced).
    #[test]
    fn an_unkept_damaged_last_layer_whose_relabel_fails_is_checked_once_an_epoch() {
        let logs = super::super::tests::capture_logs();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(dir.path().to_owned(), full_disk());
        let mut pending = unkept_pending(b"torn unkept, relabel held", |s| {
            tear_last(&s.dir, s.cert.n);
            hold_last(&s.dir);
        });
        let at = pending.sector.dir.clone();
        let id = hex::encode(pending.sector.cert.sector);
        let checked = || {
            String::from_utf8(logs.lock().unwrap().clone())
                .unwrap()
                .lines()
                .filter(|line| line.contains("no labels are kept for it") && line.contains(&id))
                .count()
        };
        let base = resumes(&at);
        pending.poll(1);
        assert!(
            checked() == 1 && resumes(&at) - base == 1 && unkept_proofs(&at) == 0,
            "premise: its damage was reported once, and its relabel ran"
        );
        pending.poll(4);
        println!("REACH sector-floor");
        let (reported, resumed) = (checked(), resumes(&at) - base);
        assert!(
            reported == 1 && resumed == 1,
            "UNKEPT-DAMAGED: a damaged last layer without labels kept was checked {reported} \
             times and labelled again {resumed} times in five polls of one epoch"
        );
        pending.at = next_epoch(pending.at);
        pending.poll(3);
        let (reported, resumed) = (checked(), resumes(&at) - base);
        assert!(
            reported == 2 && resumed == 2,
            "UNKEPT-DAMAGED-EPOCH: in the next epoch it was checked {reported} and labelled \
             again {resumed} times in all, not exactly once more"
        );
        gates(false);
    }

    /// Sectors whose last layer cannot be read for their certificate
    /// proof, as an I/O error on a damaged disk refuses it, and each such
    /// read tried, by directory ([`proof_last_read`]).
    static PROOF_LAST: Mutex<std::collections::BTreeMap<PathBuf, (bool, usize)>> =
        Mutex::new(std::collections::BTreeMap::new());
    pub(super) fn proof_last_read(dir: &Path) -> Result<()> {
        let mut reads = PROOF_LAST.lock().unwrap();
        let (held, tried) = reads.entry(dir.to_owned()).or_default();
        *tried += 1;
        if *held {
            return Err(io(std::io::Error::from_raw_os_error(5)));
        }
        Ok(())
    }
    fn hold_proof_last(dir: &Path, held: bool) {
        PROOF_LAST
            .lock()
            .unwrap()
            .entry(dir.to_owned())
            .or_default()
            .0 = held;
    }
    fn proof_last_reads(dir: &Path) -> usize {
        PROOF_LAST
            .lock()
            .unwrap()
            .get(dir)
            .map_or(0, |(_, tried)| *tried)
    }

    /// A sector's certificate proof whose last layer cannot be read, as an
    /// I/O error on a damaged disk refuses it, is tried once an epoch
    /// however often it is polled: each reserves the labelling peak and
    /// reads up to 2 GiB (2026-11-21: at every poll, as that way out of
    /// its turn recorded no end).
    #[test]
    fn a_proof_whose_last_layer_cannot_be_read_runs_once_an_epoch() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(dir.path().to_owned(), full_disk());
        let mut pending = unkept_pending(b"unkept proof, last unread", |_| {});
        let at = pending.sector.dir.clone();
        hold_proof_last(&at, true);
        pending.poll(1);
        assert!(
            proof_last_reads(&at) == 1
                && unkept_proofs(&at) == 0
                && pending.sent.try_recv().is_err(),
            "premise: its last layer was read once, failing, and nothing was proven or sent"
        );
        pending.poll(4);
        println!("REACH sector-floor");
        let reads = proof_last_reads(&at);
        assert_eq!(
            reads, 1,
            "PROOF-LAST-EIO: a proof whose last layer could not be read read it {reads} times in \
             five polls of one epoch"
        );
        hold_proof_last(&at, false);
        pending.at = next_epoch(pending.at);
        pending.poll(3);
        assert!(
            proof_last_reads(&at) == 2 && pending.sent.try_recv().is_ok(),
            "PROOF-LAST-EIO-EPOCH: in the next epoch, readable, it was not read exactly once more \
             and sent"
        );
        gates(false);
    }

    /// A sector without labels kept whose last layer is damaged and whose
    /// relabel cannot start, its reservation damaged too, reads, hashes
    /// and reports that layer once an epoch however often it is polled
    /// (2026-11-21: the relabel failed before it took the turn over, which
    /// stayed free, so up to 2 GiB was read and hashed at every poll).
    #[test]
    fn an_unkept_damaged_last_layer_whose_relabel_cannot_start_is_checked_once_an_epoch() {
        let logs = super::super::tests::capture_logs();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(dir.path().to_owned(), full_disk());
        let mut pending = unkept_pending(b"torn unkept, reservation torn", |s| {
            tear_last(&s.dir, s.cert.n);
            let reservation = fs::read(s.dir.join("reservation")).unwrap();
            fs::write(s.dir.join("reservation"), &reservation[..16]).unwrap();
        });
        let at = pending.sector.dir.clone();
        let id = hex::encode(pending.sector.cert.sector);
        let checked = || {
            String::from_utf8(logs.lock().unwrap().clone())
                .unwrap()
                .lines()
                .filter(|line| line.contains("no labels are kept for it") && line.contains(&id))
                .count()
        };
        pending.poll(1);
        assert!(
            checked() == 1
                && fs::read(at.join("reservation")).unwrap().len() == 16
                && unkept_proofs(&at) == 0,
            "premise: its damage was reported once, its reservation is torn, nothing was proven"
        );
        pending.poll(4);
        println!("REACH sector-floor");
        let reported = checked();
        assert_eq!(
            reported, 1,
            "UNKEPT-HANDOFF: a damaged last layer whose relabel could not start was checked \
             {reported} times in five polls of one epoch"
        );
        pending.at = next_epoch(pending.at);
        pending.poll(3);
        assert_eq!(
            checked(),
            2,
            "UNKEPT-HANDOFF-EPOCH: in the next epoch it was not checked exactly once more"
        );
        gates(false);
    }

    /// Zero one node in the middle of the kept last layer of the sector
    /// `pending` set up in the store at `store_dir`, as a damaged disk
    /// leaves it.
    fn damage_kept(store_dir: &Path, pending: &UnkeptPending) {
        use std::os::unix::fs::FileExt;
        let n = pending.sector.cert.n;
        let layers = kept_layers(store_dir, n);
        let at = fs::metadata(&layers).unwrap().len() - (n - n / 2 - 1) * 32;
        let file = OpenOptions::new().write(true).open(&layers).unwrap();
        file.write_all_at(&[0u8; 32], at).unwrap();
    }

    /// Lines of the captured `logs` reporting damaged kept labels of the
    /// sector `id`.
    fn kept_damage_reports(logs: &Mutex<Vec<u8>>, id: &str) -> usize {
        String::from_utf8(logs.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter(|line| line.contains("kept labels or last layer") && line.contains(id))
            .count()
    }

    /// A sector whose kept labels are damaged is labelled again in its
    /// proof's turn, which the relabel takes over: it keeps its labels
    /// again and is proven from them in the same epoch, not an epoch later
    /// at the gate's next turn (2026-11-21: this handover had no test).
    #[test]
    fn a_sector_with_damaged_kept_labels_is_labelled_again_in_its_proofs_turn() {
        let logs = super::super::tests::capture_logs();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let mut pending = unkept_pending(b"kept labels damaged", |_| {});
        damage_kept(dir.path(), &pending);
        let at = pending.sector.dir.clone();
        let id = hex::encode(pending.sector.cert.sector);
        let base = resumes(&at);
        let proven = pending.proven_within(5);
        println!("REACH sector-floor");
        let held = store.holds(1500, &pending.member, &pending.sector.cert.sector);
        let (reported, relabelled) = (kept_damage_reports(&logs, &id), resumes(&at) - base);
        let (kept, unkept) = (kept_proofs(&at), unkept_proofs(&at));
        assert!(
            proven && held && reported == 1 && relabelled == 1 && kept == 1 && unkept == 0,
            "KEPT-DAMAGED (RELABEL-IN-TURN): damaged kept labels were not labelled again and \
             proven from the labels kept in five polls of one epoch (proven {proven}, held \
             {held}, reported {reported}, relabelled {relabelled}, proofs kept {kept} unkept \
             {unkept})"
        );
        gates(false);
    }

    /// A sector whose kept labels fail their check on a host whose AVX2
    /// kernel folds wrongly is labelled again once, without that kernel, and
    /// proven from those labels: labelled with it, its columns would fail the
    /// same check at every poll.
    #[test]
    fn a_sector_labelled_again_where_the_kernel_is_wrong_is_labelled_once_and_proven() {
        use hash::{Kernel, Sampled};
        let Kernel::Avx2(_) = Kernel::detect() else {
            eprintln!("SKIPPED: {}", Kernel::reason());
            return;
        };
        let logs = super::super::tests::capture_logs();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let mut pending = unkept_pending(b"kept labels, wrong kernel", |_| {});
        damage_kept(dir.path(), &pending);
        Kernel::detect().plant_fault(Sampled::Fold, 0);
        let at = pending.sector.dir.clone();
        let id = hex::encode(pending.sector.cert.sector);
        let base = resumes(&at);
        let proven = pending.proven_within(5);
        let (reported, relabelled) = (kept_damage_reports(&logs, &id), resumes(&at) - base);
        assert!(
            proven && reported == 1 && relabelled == 1 && kept_proofs(&at) == 1,
            "KERNEL-RELABEL: the sector was not labelled again once and proven from its labels \
             (proven {proven}, reported {reported}, relabelled {relabelled})"
        );
        assert!(Kernel::reason().starts_with("switched off"));
        gates(false);
    }

    /// A sector whose kept labels are damaged and whose relabel cannot
    /// start, its reservation torn, reports that damage once, and its proof,
    /// made then without labels kept, which labels the sector in full, runs
    /// once an epoch however often it is polled: the relabel that failed
    /// before it began still ended the proof's turn it took over
    /// (2026-11-21: this handover had no test).
    #[test]
    fn damaged_kept_labels_whose_relabel_cannot_start_are_proven_once_an_epoch() {
        let logs = super::super::tests::capture_logs();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let mut pending = unkept_pending(b"kept labels damaged, reservation torn", |s| {
            let reservation = fs::read(s.dir.join("reservation")).unwrap();
            fs::write(s.dir.join("reservation"), &reservation[..16]).unwrap();
        });
        damage_kept(dir.path(), &pending);
        let at = pending.sector.dir.clone();
        let id = hex::encode(pending.sector.cert.sector);
        pending.poll(5);
        println!("REACH sector-floor");
        let reported = kept_damage_reports(&logs, &id);
        let proofs = kept_proofs(&at) + unkept_proofs(&at);
        assert!(
            reported == 1 && proofs == 0 && pending.sent.try_recv().is_err(),
            "KEPT-HANDOFF: damaged kept labels whose relabel could not start were reported \
             {reported} times and the sector proven {proofs} times in five polls of one epoch"
        );
        pending.at = next_epoch(pending.at);
        pending.poll(3);
        let (unkept, proofs) = (unkept_proofs(&at), kept_proofs(&at) + unkept_proofs(&at));
        assert!(
            unkept == 1 && proofs == 1 && pending.sent.try_recv().is_ok(),
            "KEPT-HANDOFF-EPOCH: in the next epoch it was not proven exactly once, without \
             labels kept, and sent ({proofs} proofs, {unkept} without labels kept)"
        );
        gates(false);
    }

    /// Each sector's certificate proofs made from labels kept, by
    /// directory.
    static KEPT_PROOFS: Mutex<std::collections::BTreeMap<PathBuf, usize>> =
        Mutex::new(std::collections::BTreeMap::new());
    pub(super) fn count_kept_proof(dir: &Path) {
        *KEPT_PROOFS
            .lock()
            .unwrap()
            .entry(dir.to_owned())
            .or_default() += 1;
    }
    fn kept_proofs(dir: &Path) -> usize {
        KEPT_PROOFS.lock().unwrap().get(dir).copied().unwrap_or(0)
    }

    /// Sectors whose relabel is held before it saves its certificate, by
    /// directory: told as it gets there, and released ([`before_save`]).
    static SAVE_HELD: Mutex<std::collections::BTreeMap<PathBuf, SaveHeld>> =
        Mutex::new(std::collections::BTreeMap::new());
    type SaveHeld = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);
    pub(super) fn before_save(dir: &Path) {
        let held = SAVE_HELD.lock().unwrap().remove(dir);
        if let Some((reached, released)) = held {
            reached.send(()).unwrap();
            // An error is the test gone: nothing holds the save then.
            let _ = released.recv();
        }
    }

    /// Sectors labelled on faulty memory, by directory, with the directory
    /// of their label store: each labelling kept for one is wrong as made
    /// ([`label_fault`]).
    static LABEL_FAULT: Mutex<std::collections::BTreeMap<PathBuf, PathBuf>> =
        Mutex::new(std::collections::BTreeMap::new());
    pub(super) fn label_fault(
        dir: &Path,
        n: u64,
        labelled: Option<(Vec<hash::Digest>, Node)>,
    ) -> Option<(Vec<hash::Digest>, Node)> {
        let store_dir = LABEL_FAULT.lock().unwrap().get(dir).cloned();
        match (labelled, store_dir) {
            (Some(_), Some(store_dir)) => Some(wrong_labels(&store_dir, n)),
            (labelled, _) => labelled,
        }
    }

    /// Rewrite the labels kept at `n` nodes in the store at `store_dir` as
    /// wrong when made, not damaged since: the last layer moved by one node,
    /// with the column digests and the column commitment of those labels.
    /// That last layer and commitment.
    fn wrong_labels(store_dir: &Path, n: u64) -> (Vec<hash::Digest>, Node) {
        let layers = kept_layers(store_dir, n);
        let size = n as usize * 32;
        let mut bytes = fs::read(&layers).unwrap();
        let last = bytes.len() - size;
        bytes[last..].rotate_left(32);
        let columns: Vec<u8> = (0..n as usize)
            .flat_map(|v| {
                let labels: Vec<Node> = bytes
                    .chunks(size)
                    .map(|layer| layer[v * 32..v * 32 + 32].try_into().unwrap())
                    .collect();
                proof::column_digest(&labels).unwrap()
            })
            .collect();
        let cap = MerkleCap::from_digests(
            &hash::digests_from_bytes(&columns).unwrap(),
            proof::seal_cap_height(n),
        );
        let comm_c = cap.commitment(Tree::Column);
        fs::write(&layers, &bytes).unwrap();
        fs::write(layers.with_extension("columns"), &columns).unwrap();
        fs::write(layers.with_extension("cap"), cap.to_bytes()).unwrap();
        fs::write(layers.with_extension("ready"), comm_c).unwrap();
        (hash::digests_from_bytes(&bytes[last..]).unwrap(), comm_c)
    }

    /// Make the labels kept for the sector `set` wrong as made
    /// ([`wrong_labels`]), and set the sector up from them, so its
    /// certificate commits to them and every check of the files against
    /// each other passes.
    fn labels_made_wrong(store_dir: &Path, member: &[u8], set: &mut Sector) {
        let (_, comm_c) = wrong_labels(store_dir, set.cert.n);
        fs::remove_file(set.dir.join("certificate")).unwrap();
        let (dir, id, n) = (set.dir.clone(), set.cert.sector, set.cert.n);
        let store = crate::storage_labels::installed().unwrap();
        let whole = set.cert;
        *set = initialize(store, member, 1500, dir, id, n, &|| false).unwrap();
        assert!(
            set.cert.columns == comm_c && set.cert != whole,
            "premise: the sector's certificate commits to the wrong labels"
        );
    }

    /// Poll `pending` at each resend of its certificate, `sends` times, in
    /// one epoch, and count what was sent: the proofs GLOBAL takes, and
    /// those it refuses.
    fn sent_and_refused(pending: &mut UnkeptPending, sends: u64) -> (usize, usize) {
        let (mut taken, mut refused) = (0, 0);
        for _ in 0..sends {
            // A poll that finds the cached proof bad removes it; the next
            // makes it again.
            for _ in 0..2 {
                if pending.proven_within(1) {
                    taken += 1;
                } else if pending.last_sent {
                    refused += 1;
                }
            }
            pending.at += CERTIFICATE_RESEND_MAX_FRAMES;
        }
        (taken, refused)
    }

    /// Lines of the captured `logs` reporting wrong kept labels of the
    /// sector `id` that say `next`.
    fn wrong_label_reports(logs: &Mutex<Vec<u8>>, id: &str, next: &str) -> usize {
        String::from_utf8(logs.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter(|line| line.contains("kept labels fail") && line.contains(id))
            .filter(|line| line.contains(next))
            .count()
    }

    /// A sector whose kept labels were wrong when made, its certificate
    /// committing to them, sends no proof GLOBAL refuses: its labels are
    /// discarded, it is labelled again once, takes the certificate its own
    /// labels give, and GLOBAL takes its proof for that one.
    #[test]
    fn a_sector_whose_kept_labels_were_made_wrong_is_labelled_again_and_certified() {
        let logs = super::super::tests::capture_logs();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let mut whole = None;
        let mut pending = unkept_pending(b"kept labels made wrong", |s| {
            whole = Some(s.cert);
            let member = member_address();
            labels_made_wrong(dir.path(), &member, s);
        });
        let at = pending.sector.dir.clone();
        let id = hex::encode(pending.sector.cert.sector);
        let base = resumes(&at);
        let (taken, refused) = sent_and_refused(&mut pending, 3);
        println!("REACH sector-floor");
        let now = pending.now();
        let relabelled = resumes(&at) - base;
        assert!(
            refused == 0 && taken == 0 && Some(now.cert) == whole && relabelled == 1,
            "KEPT-WRONG: a sector whose kept labels were made wrong sent {refused} proofs GLOBAL \
             refuses in one epoch and was labelled again {relabelled} times (its own \
             certificate: {})",
            Some(now.cert) == whole
        );
        assert!(
            matches!(Kernel::detect(), Kernel::Generic),
            "KEPT-WRONG-KERNEL: the kernel that may have made wrong labels still runs"
        );
        assert!(
            store.holds(1500, &pending.member, &pending.sector.cert.sector)
                && wrong_label_reports(&logs, &id, "labelled again once") == 1,
            "KEPT-WRONG-LOG: its new labels are not kept, or no one line said what comes next"
        );
        assert_eq!(
            now.relabel(),
            Some(Relabel::Done),
            "KEPT-WRONG-ONCE: labelled again to another certificate, it would be labelled again \
             at each failure, never given up"
        );
        // Its old certificate's precommit holds its slot for two epochs;
        // then the new one's is committed and it is proven.
        let frame = 1503 * quil_types::consensus::epoch_length_frames() + 20;
        commit_precommit(&pending.global, &pending.member, now.cert, 1504, frame + 1);
        put_beacon(&pending.clock, frame + 2);
        (pending.frame, pending.at) = (frame, frame + 3);
        assert!(
            pending.proven_within(3) && now.relabel().is_none(),
            "KEPT-WRONG-PROVEN: labelled again, it was not proven from its own labels"
        );
        gates(false);
    }

    /// A sector labelled again whose kept labels fail the check once more,
    /// as on faulty memory, is given up and its labels discarded: while its
    /// labels are made wrong it is labelled at most once an epoch, however
    /// often it is polled, and sends nothing. Once they are made right it
    /// is proven from them.
    #[test]
    fn a_sector_whose_kept_labels_are_wrong_again_recovers_once_they_are_made_right() {
        let logs = super::super::tests::capture_logs();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let (mut whole, mut wrong) = (None, None);
        let mut pending = unkept_pending(b"kept labels wrong again", |s| {
            whole = Some(s.cert);
            labels_made_wrong(dir.path(), &member_address(), s);
            wrong = Some(s.cert);
        });
        let at = pending.sector.dir.clone();
        let id = hex::encode(pending.sector.cert.sector);
        LABEL_FAULT
            .lock()
            .unwrap()
            .insert(at.clone(), dir.path().to_owned());
        let base = resumes(&at);
        let (taken, refused) = sent_and_refused(&mut pending, 3);
        println!("REACH sector-floor");
        let now = pending.now();
        let (checks, relabelled) = (kept_proofs(&at), resumes(&at) - base);
        assert!(
            now.relabel() == Some(Relabel::GivenUp)
                && Some(now.cert) == wrong
                && (taken, refused, checks, relabelled) == (0, 0, 2, 1),
            "KEPT-GIVEN-UP: a sector whose kept labels are wrong again was not given up ({:?}, \
             {refused} refused proofs sent, {checks} checks, {relabelled} relabels in one epoch)",
            now.relabel()
        );
        // Still faulty in the next epoch: labelled and checked once in it.
        pending.at = next_epoch(pending.at);
        pending.poll(6);
        let (checks, relabelled) = (kept_proofs(&at), resumes(&at) - base);
        assert!(
            (checks, relabelled) == (3, 2)
                && pending.now().relabel() == Some(Relabel::GivenUp)
                && pending.sent.try_recv().is_err(),
            "KEPT-GIVEN-UP-EPOCH: in the next epoch it was not labelled and checked exactly once \
             more ({checks} checks, {relabelled} relabels in all)"
        );
        assert!(
            wrong_label_reports(&logs, &id, "labelled again once") == 1
                && wrong_label_reports(&logs, &id, "given up") == 2,
            "KEPT-GIVEN-UP-LOG: its failed checks were not each reported once with what comes next"
        );
        // The faulty memory replaced, its labels are right the next time.
        LABEL_FAULT.lock().unwrap().remove(&at);
        pending.at = next_epoch(pending.at);
        pending.poll(6);
        let (now, relabelled) = (pending.now(), resumes(&at) - base);
        assert!(
            Some(now.cert) == whole
                && relabelled == 3
                && store.holds(1500, &pending.member, &now.cert.sector),
            "KEPT-RECOVERED: its labels made right, it did not take their certificate and keep \
             them ({relabelled} relabels in all)"
        );
        assert_eq!(
            now.relabel(),
            Some(Relabel::GivenUp),
            "KEPT-GIVEN-UP-CARRIED: given up, it left that state with another certificate and no \
             proof made: labels wrong another way each time are then made twice an epoch"
        );
        // It precommitted its new certificate for the next epoch, in a slot
        // the old one's precommit does not hold; GLOBAL takes it.
        let frame = pending.at;
        let precommits: Vec<_> = pending.sent.try_iter().collect();
        assert!(!precommits.is_empty(), "premise: it precommitted");
        commit_precommit(&pending.global, &pending.member, now.cert, 1502, frame + 1);
        put_beacon(&pending.clock, frame + 2);
        (pending.frame, pending.at) = (frame, frame + 3);
        assert!(
            pending.proven_within(3) && pending.now().relabel().is_none(),
            "KEPT-RECOVERED-PROVEN: its labels made right, it was not proven from them"
        );
        gates(false);
    }

    /// A certificate job queued while a relabel was about to save another
    /// certificate leaves the labels that relabel kept: they are not its
    /// old certificate's, and are neither reported damaged, discarded nor
    /// made again.
    #[test]
    fn a_certificate_job_queued_before_a_relabel_saved_leaves_the_new_labels() {
        let logs = super::super::tests::capture_logs();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let mut pending = unkept_pending(b"queued before the save", |s| s.cert.columns[0] ^= 1);
        let at = pending.sector.dir.clone();
        let id = hex::encode(pending.sector.cert.sector);
        let base = resumes(&at);
        pending.poll_before_relabel_saves();
        println!("REACH sector-floor");
        let (reported, relabelled) = (kept_damage_reports(&logs, &id), resumes(&at) - base);
        assert!(
            reported == 1
                && relabelled == 1
                && pending.now().cert == pending.sector.cert
                && store.holds(1500, &pending.member, &pending.sector.cert.sector),
            "STALE-KEPT: a job queued with the old certificate did not leave the new labels \
             ({reported} damage reports, {relabelled} relabels)"
        );
        gates(false);
    }

    /// The same without labels kept: a certificate job with the old
    /// certificate neither proves the sector, which labels it in full, nor
    /// has it labelled again.
    #[test]
    fn a_certificate_job_queued_before_an_unkept_relabel_saved_does_nothing() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(dir.path().to_owned(), full_disk());
        let mut pending = unkept_pending(b"queued before an unkept save", |s| {
            s.cert.columns[0] ^= 1;
            tear_last(&s.dir, s.cert.n);
        });
        let at = pending.sector.dir.clone();
        let base = resumes(&at);
        pending.poll_before_relabel_saves();
        println!("REACH sector-floor");
        let (proofs, relabelled) = (unkept_proofs(&at), resumes(&at) - base);
        assert!(
            proofs == 0 && relabelled == 1 && pending.now().cert == pending.sector.cert,
            "STALE-UNKEPT: a job queued with the old certificate did not leave the sector \
             ({proofs} proofs, {relabelled} relabels)"
        );
        gates(false);
    }

    /// A sector's proof made from labels kept whose cache cannot be
    /// written, as a full disk refuses it, is made again once an epoch
    /// however often it is polled: each reserves the labelling peak and
    /// hashes the whole last layer (2026-11-21: at every poll).
    #[test]
    fn a_kept_proof_whose_cache_is_not_written_runs_once_an_epoch() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let mut pending = unkept_pending(b"kept proof, cache held", |_| {});
        let at = pending.sector.dir.clone();
        CACHE_HELD.lock().unwrap().insert(at.clone());
        pending.poll(1);
        assert!(
            store.holds(1500, &pending.member, &pending.sector.cert.sector)
                && kept_proofs(&at) == 1
                && unkept_proofs(&at) == 0
                && pending.sent.try_recv().is_err(),
            "premise: its labels are kept, its proof was made from them once and not cached"
        );
        pending.poll(4);
        println!("REACH sector-floor");
        let proofs = kept_proofs(&at);
        assert_eq!(
            proofs, 1,
            "PROOF-KEPT-CACHE: a proof from labels kept whose cache could not be written was \
             made {proofs} times in five polls of one epoch"
        );
        CACHE_HELD.lock().unwrap().remove(&at);
        pending.at = next_epoch(pending.at);
        pending.poll(3);
        let proofs = kept_proofs(&at) + unkept_proofs(&at);
        assert!(
            proofs == 2 && pending.sent.try_recv().is_ok(),
            "PROOF-KEPT-CACHE-EPOCH: in the next epoch, its cache written, it was not made \
             exactly once more and sent ({proofs} proofs)"
        );
        gates(false);
    }

    /// A sector's first setup refused while another labelling holds its
    /// count waits for it: its turn is refunded, so it is tried again at
    /// the next poll, not paced to the next epoch, and set up once that
    /// labelling ends.
    #[test]
    fn a_busy_first_setup_is_tried_again_at_the_next_poll() {
        use std::sync::atomic::{AtomicU64, Ordering};
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let free = Arc::new(AtomicU64::new(0));
        crate::storage_labels::install_with_space(dir.path().to_owned(), free_space(&free));
        let store = crate::storage_labels::installed().unwrap();
        let mut pending = unkept_pending(b"busy first setup", |_| {});
        let at = pending.sector.dir.clone();
        fs::remove_file(at.join("certificate")).unwrap();
        free.store(1 << 50, Ordering::SeqCst);
        let (member, cert) = (pending.member, pending.sector.cert);
        let held = store
            .admit(1500, &member, &cert.sector, cert.n, Stage::Snapshot)
            .expect("room for the sector's labels");
        let base = resumes(&at);
        pending.poll(3);
        println!("REACH sector-floor");
        let resumed = resumes(&at) - base;
        assert!(
            resumed == 3 && Sector::load(at.clone()).unwrap().is_none(),
            "BUSY-NEXT-POLL: a first setup refused while its count was busy ran {resumed} times \
             in three polls of one epoch, not at each"
        );
        drop(held);
        pending.poll(1);
        assert!(
            resumes(&at) - base == 4 && Sector::load(at.clone()).unwrap().is_some(),
            "BUSY-ENDED: once that labelling ended, it was not set up at the next poll"
        );
        gates(false);
    }

    /// A write that fails, here renamed onto a directory, leaves no file
    /// of its own (2026-11-20: a record retried at every poll left one
    /// more at each).
    #[test]
    fn a_failed_write_leaves_no_file_of_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("record");
        fs::create_dir_all(path.join("held")).unwrap();
        assert!(
            atomic(&path, b"bytes").is_err(),
            "premise: a write onto a directory fails"
        );
        let left: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name())
            .filter(|name| name != "record")
            .collect();
        assert!(left.is_empty(), "ATOMIC-TMP: a failed write left {left:?}");
    }

    /// Each [`Relabel`] state moves on each event as this table says, and
    /// a poll without labels kept takes its step, so every state has an
    /// exit: a proof made, or labels kept for one.
    #[test]
    fn a_relabel_state_moves_as_its_table_says() {
        use Relabel::{Asked, Done, GivenUp};
        use RelabelEvent::{ProofFailed, Proven, Relabelled};
        let moves = [
            (None, ProofFailed, Some(Asked)),
            (None, Relabelled, None),
            (None, Proven, None),
            (Some(Asked), ProofFailed, Some(Asked)),
            (Some(Asked), Relabelled, Some(Done)),
            (Some(Asked), Proven, None),
            (Some(Done), ProofFailed, Some(GivenUp)),
            (Some(Done), Relabelled, Some(Done)),
            (Some(Done), Proven, None),
            (Some(GivenUp), ProofFailed, Some(GivenUp)),
            (Some(GivenUp), Relabelled, Some(GivenUp)),
            (Some(GivenUp), Proven, None),
        ];
        for (state, event, after) in moves {
            assert_eq!(
                Relabel::after(state, event),
                after,
                "RELABEL-TABLE: {state:?} on {event:?}"
            );
        }
        let steps = [
            (None, UnkeptStep::Prove),
            (Some(Asked), UnkeptStep::Relabel),
            (Some(Done), UnkeptStep::Prove),
            (Some(GivenUp), UnkeptStep::KeepLabels),
        ];
        for (state, step) in steps {
            assert_eq!(
                Relabel::unkept_step(state),
                step,
                "RELABEL-TABLE: {state:?}"
            );
        }
    }

    /// An uncertified sector set up below the disk floor whose last layer
    /// is torn before its proof is labelled again, with a line naming what
    /// to check, as its sibling with labels kept is.
    #[test]
    fn an_unkept_sector_with_a_torn_last_layer_is_labelled_again_before_its_proof() {
        let logs = super::super::tests::capture_logs();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(dir.path().to_owned(), full_disk());
        let mut whole = Vec::new();
        let mut pending = unkept_pending(b"torn unkept", |s| whole = tear_last(&s.dir, s.cert.n));
        pending.poll(2);
        println!("REACH sector-floor");
        let text = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let warned = text
            .lines()
            .any(|line| line.contains("no labels are kept for it") && line.contains("action="));
        assert!(
            fs::read(pending.sector.dir.join("last")).unwrap() == whole && warned,
            "UNKEPT-TORN: a torn last layer without labels kept was not labelled again with a \
             line naming what to check (warned: {warned}) (RELABEL-IN-TURN)"
        );
        gates(false);
    }

    #[test]
    fn scheduled_mainnet_warmup_builds_three_layer_sectors_for_the_first_epoch() {
        gates(false);
        let first = quil_types::consensus::MAINNET_PERSISTENT_STORAGE_EPOCH.unwrap();
        quil_types::consensus::set_min_sector_nodes_for_thread(Some(64));
        crate::storage_jobs::set_available_for_test(Some(64 << 30));
        let graph = super::super::tests::test_crdt();
        let filter = [0xB4; 32];
        graph
            .add_vertex(
                &quil_hypergraph::Location {
                    app_address: filter,
                    data_address: [1; 32],
                },
                &[7; 100],
            )
            .unwrap();
        graph.commit(1).unwrap();
        let captured = capture_at(
            &graph,
            &filter,
            first,
            &[current_source(&graph, &filter, first)],
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let member = [0xC4; 32];
        prewarm_sectors(&captured, &store, &member).unwrap();
        let sector = fs::read_dir(home(&store, &member))
            .unwrap()
            .flatten()
            .filter(|entry| sector_directory(&entry.path()))
            .find_map(|entry| Sector::load(entry.path()).unwrap())
            .unwrap();
        assert_eq!(sector.cert.profile, sector::Profile::Three);
        assert!(
            !sector.certified,
            "only committed GLOBAL acknowledgment certifies capacity"
        );
        assert_eq!(fs::read(sector.dir.join("reservation")).unwrap().len(), 52);
        assert!(store
            .for_profile(sector::Profile::Three)
            .find(first, &member, &sector.cert.sector, |n| n == sector.cert.n)
            .is_some());
        assert!(store
            .find(first, &member, &sector.cert.sector, |_| true)
            .is_none());
        quil_types::consensus::set_min_sector_nodes_for_thread(None);
        crate::storage_jobs::set_available_for_test(None);
    }

    #[test]
    fn sectors_are_labelled_at_no_less_than_the_certified_floor() {
        use quil_types::consensus::{set_min_sector_nodes_for_thread, MIN_SECTOR_NODES};
        gates(true);
        set_min_sector_nodes_for_thread(Some(MIN_SECTOR_NODES));
        assert_eq!(sector_nodes(100), Some(MIN_SECTOR_NODES));
        assert_eq!(sector_nodes(MIN_SECTOR_NODES), Some(MIN_SECTOR_NODES * 2));
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let (_, _, n) = reserve(&store, &[18; 32], b"small", 1500, 100).unwrap();
        assert_eq!(n, MIN_SECTOR_NODES);
        set_min_sector_nodes_for_thread(None);
        gates(false);
    }
    #[test]
    fn sectors_are_small_in_tests_unless_the_thread_sets_the_floor() {
        use quil_types::consensus::{set_min_sector_nodes_for_thread, MIN_SECTOR_NODES};
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        // A thread a test spawns carries no scoped epoch and no floor.
        let spawned = || reserve(&store, &[19; 32], b"spawned", 1500, 100).unwrap();
        let (_, _, n) = std::thread::scope(|scope| scope.spawn(spawned).join().unwrap());
        assert_eq!(n, 128, "a test labels a small sector by default");
        set_min_sector_nodes_for_thread(Some(MIN_SECTOR_NODES));
        assert_eq!(sector_nodes(100), Some(MIN_SECTOR_NODES), "a test opts in");
        set_min_sector_nodes_for_thread(None);
        assert_eq!(sector_nodes(100), Some(128));
    }
    #[test]
    fn a_member_at_its_sector_cap_publishes_nothing_until_a_seat_opens_room() {
        use quil_execution::global_intrinsic::{materialize, persistent_storage as protocol};
        use quil_execution::{
            global_schema::GLOBAL_INTRINSIC_ADDRESS,
            hypergraph_state::{
                hyperedge_adds_discriminator, vertex_adds_discriminator, HypergraphState,
            },
        };
        use quil_types::crypto::Signer;
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let key = TestIdentity.public_key();
        let member = materialize::prover_address_from_pubkey(key).unwrap();
        let global = super::super::tests::test_crdt();
        let frame = 1499 * quil_types::consensus::epoch_length_frames() + 20;
        let state = HypergraphState::new(global.clone());
        let adds = vertex_adds_discriminator().unwrap();
        let prover = materialize::create_prover_vertex_tree(key, 1).unwrap();
        state
            .set(
                &GLOBAL_INTRINSIC_ADDRESS,
                &member,
                &adds,
                frame,
                quil_execution::prover_registry::vertex_tree_to_blob(&prover),
            )
            .unwrap();
        let held = quil_types::consensus::max_certified_sectors(0);
        protocol::apply(
            &state,
            frame,
            &[protocol::sector_count_record(&member, held)],
        )
        .unwrap();
        state.commit().unwrap();
        global.commit(frame).unwrap();
        let (path, id, n) = reserve(store, &member, b"new leaf", 1500, 100).unwrap();
        initialize(store, &member, 1500, path, id, n, &|| false).unwrap();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (send, recv) = std::sync::mpsc::channel();
        let publish: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |bytes| {
            send.send(bytes).unwrap();
        });
        poll_sector_certificates(
            frame,
            &member,
            &global,
            clock.clone(),
            &TestIdentity,
            publish.clone(),
        )
        .unwrap();
        assert!(
            recv.try_recv().is_err(),
            "GLOBAL would refuse this precommit"
        );
        let state = HypergraphState::new(global.clone());
        let filter = [4u8; 32];
        let address = materialize::allocation_address(key, &filter).unwrap();
        let seat = materialize::create_allocation_vertex_tree(&member, &filter, frame).unwrap();
        state
            .set(
                &GLOBAL_INTRINSIC_ADDRESS,
                &address,
                &adds,
                frame + 1,
                quil_execution::prover_registry::vertex_tree_to_blob(&seat),
            )
            .unwrap();
        state
            .set(
                &GLOBAL_INTRINSIC_ADDRESS,
                &member,
                &hyperedge_adds_discriminator().unwrap(),
                frame + 1,
                materialize::build_prover_allocation_hyperedge_blob(&member, &[(address, &seat)])
                    .unwrap(),
            )
            .unwrap();
        state.commit().unwrap();
        global.commit(frame + 1).unwrap();
        poll_sector_certificates(frame + 1, &member, &global, clock, &TestIdentity, publish)
            .unwrap();
        let precommit =
            quil_execution::global_intrinsic::storage_epoch_proof::StorageEpochProof::from_canonical_bytes(
                &recv.try_recv().expect("a seat opened room"),
            )
            .unwrap();
        let state = HypergraphState::new(global.clone());
        let records =
            protocol::check_capacity(frame + 1, &precommit, &state, &TestIdentity, &|_| {
                Err(unavailable("not known".into()))
            })
            .unwrap();
        assert_eq!(records.len(), 1, "GLOBAL takes it now");
        gates(false);
    }
    #[test]
    fn pool_bounds_cold_work_and_reuses_certified_capacity_after_restart() {
        crate::storage_jobs::set_job_slots_for_test(1);
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let member = [17; 32];
        let abandoned = home(&store, &member).join(".new-sector-interrupted");
        fs::create_dir_all(&abandoned).unwrap();
        fs::write(abandoned.join("reservation.tmp"), b"partial").unwrap();
        let (path, id, n) = reserve(&store, &member, b"first", 1500, 100).unwrap();
        assert!(!abandoned.exists());
        assert_eq!(fs::read(path.join("reservation")).unwrap().len(), 48);
        assert!(n >= 125, "reserve growth headroom");
        let first = initialize(&store, &member, 1500, path.clone(), id, n, &|| false).unwrap();
        assert!(!first.certified);
        assert!(store.find(1500, &member, &id, |count| count == n).is_some());
        assert_eq!(reserve(&store, &member, b"first", 1500, 100).unwrap().1, id);
        assert!(
            reserve(&store, &member, b"second", 1500, 100).is_err(),
            "one uncertified sector per available CPU slot"
        );
        let mut first = Sector::load(path).unwrap().unwrap();
        first.certified = true;
        first.save().unwrap();
        store.release_certified_sector(1500, &member, &id);
        assert!(store.find(1500, &member, &id, |count| count == n).is_none());
        assert!(first.cap().is_ok());
        assert_eq!(first.last().unwrap().len(), n as usize);
        // Another shard/leaf in a later epoch uses the same identity-bound L.
        let reopened =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        assert_eq!(
            reserve(&reopened, &member, b"different shard", 1501, 110)
                .unwrap()
                .1,
            id
        );
        let (other, other_id, _) = reserve(&reopened, &member, b"second", 1501, 100).unwrap();
        assert_ne!(
            other_id, id,
            "same-epoch leases cannot count one sector twice"
        );
        assert!(Sector::load(other).unwrap().is_none());
        gates(false);
    }
    /// A seat's encode with one leaf in a sector still being labelled, the
    /// others in certified sectors, asks for no memory: it would fail at that
    /// leaf anyway, and its ask would make the labelling, holding what the
    /// memory share has room for, give its memory back. It fails on that
    /// leaf's certification. The labelling then completes, and once its
    /// sector is certified too, the same encode succeeds: the check refuses
    /// only until each leaf's sector is certified. Every leaf is checked
    /// before any asks for memory, so the leaf not certified is not the
    /// first.
    #[test]
    fn an_encode_with_a_leaf_not_certified_takes_no_labelling_memory() {
        crate::storage_jobs::set_job_slots_for_test(1);
        const GIB: u64 = 1 << 30;
        crate::storage_jobs::set_available_for_test(Some(
            GIB * 100 / crate::storage_jobs::MEMORY_SHARE_PERCENT,
        ));
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let (member, app) = ([24; 32], [25; 32]);
        let crdt = super::super::tests::shard_of_leaves(app);
        let snap = super::super::tests::split(
            capture_at(&crdt, &app, 1500, &[current_source(&crdt, &app, 1500)]).unwrap(),
        );
        assert!(snap.prefixes.len() >= 2, "a seat of several leaves");
        let leaf =
            |i: usize| quil_execution::global_intrinsic::leaf_id_bytes(&app, &snap.prefixes[i]);
        let exact = |i: usize| snap.node_count(&snap.prefixes[i]).unwrap();
        let certify = |dir: PathBuf, id: &[u8; 32]| {
            let mut sector = Sector::load(dir).unwrap().unwrap();
            sector.certified = true;
            sector.save().unwrap();
            store.release_certified_sector(1500, &member, id);
        };
        for i in (0..snap.prefixes.len()).filter(|&i| i != 1) {
            let (dir, id, n) = reserve(&store, &member, &leaf(i), 1500, exact(i)).unwrap();
            initialize(&store, &member, 1500, dir.clone(), id, n, &|| false).unwrap();
            certify(dir, &id);
        }
        let (labelling, id, n) = reserve(&store, &member, &leaf(1), 1500, exact(1)).unwrap();
        assert!(Sector::load(labelling.clone()).unwrap().is_none());
        // The labelling holds all the share but a MiB; the encode needs more.
        let held = GIB - (1 << 20);
        assert!(proof::encoding_owned_with_labels_bytes(n) > GIB - held);
        let memory = crate::storage_jobs::reserve_ahead(
            held,
            crate::storage_jobs::AheadOrder {
                deferrable: false,
                seat_leaves: 1,
                seat: 0,
                leaf: 0,
            },
            1500,
            &|| false,
        )
        .expect("the labelling fits the share alone");
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        println!("REACH pending-slots");
        let encoded =
            super::super::encode_member_until(&snap, &member, &replicas, Some(&store), &|| {
                memory.yield_requested()
            });
        let error = encoded.expect_err("a leaf without a certified sector fails the encode");
        assert!(
            !memory.yield_requested(),
            "PENDING-ENCODE-ASK: an encode that fails for a leaf not certified asked the \
             sector's labelling for its memory ({error})"
        );
        assert!(
            matches!(&error, QuilError::StorageWaiting(what) if what == UNCERTIFIED),
            "the encode fails on the leaf not certified: {error}"
        );
        initialize(&store, &member, 1500, labelling.clone(), id, n, &|| {
            memory.yield_requested()
        })
        .expect("the labelling completes");
        certify(labelling, &id);
        drop(memory);
        crate::storage_jobs::set_available_for_test(None);
        if let Err(error) =
            super::super::encode_member_until(&snap, &member, &replicas, Some(&store), &|| false)
        {
            panic!(
                "SECOND-ENCODE-REFUSED: an encode with each leaf's sector certified \
                 failed ({error})"
            );
        }
        gates(false);
    }
    /// The encode gate's refusals, a leaf whose sector GLOBAL has not
    /// certified and a leaf finding every sector initialization slot
    /// occupied, are expected waits ([`QuilError::StorageWaiting`]): its
    /// storage job logs them as such, not as a failure warn at each retry
    /// (2026-11-19: 55 such warns in 12 hours on a 9-seat node).
    #[test]
    fn the_encode_gate_refuses_with_an_expected_wait() {
        crate::storage_jobs::set_job_slots_for_test(1);
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let (member, app) = ([26; 32], [27; 32]);
        let crdt = super::super::tests::shard_of_leaves(app);
        let snap = capture_at(&crdt, &app, 1500, &[current_source(&crdt, &app, 1500)]).unwrap();
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let error =
            super::super::encode_member_until(&snap, &member, &replicas, Some(&store), &|| false)
                .expect_err("the leaf's sector is reserved, not labelled or certified");
        assert!(
            matches!(&error, QuilError::StorageWaiting(what) if what == UNCERTIFIED),
            "GATE-NOT-A-WAIT: a leaf whose sector is not certified fails its encode \
             otherwise than with an expected wait: {error:?}"
        );
        // The one slot holds that leaf's sector.
        let error = reserve(&store, &member, b"another leaf", 1500, 100)
            .expect_err("every sector initialization slot is occupied");
        assert!(
            matches!(&error, QuilError::StorageWaiting(_)),
            "SLOTS-NOT-A-WAIT: a leaf finding every slot occupied fails otherwise than with \
             an expected wait: {error:?}"
        );
        gates(false);
    }
    /// A seat's encode waiting on its sector's certification logs only
    /// its wait, through its storage job, at info: neither an encode start
    /// nor an encode end, at each retry (2026-11-19: up to 1,080 such lines
    /// an hour on a 9-seat node).
    #[test]
    fn a_waiting_seat_encode_logs_only_its_wait() {
        let logs = super::super::tests::capture_logs();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let (member, app) = ([0x2E; 32], [0x2F; 32]);
        let crdt = super::super::tests::shard_of_leaves(app);
        let source = current_source(&crdt, &app, 1500);
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        super::super::request_member(
            crdt,
            replicas,
            member.to_vec(),
            &app,
            app.to_vec(),
            1500,
            vec![source],
        );
        super::super::tests::lanes_end(&[&app]);
        gates(false);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let lane = format!("lane={}", hex::encode(app));
        assert!(
            !logs.contains("storage snapshot taken") && !logs.contains("encode ended"),
            "ENCODE-START-LOGGED: a seat waiting on its sector logged an encode start or end:\n{logs}"
        );
        let waits: Vec<_> = logs
            .lines()
            .filter(|line| line.contains("storage job waits for what") && line.contains(&lane))
            .collect();
        assert!(
            waits.len() == 1 && waits[0].contains(UNCERTIFIED) && waits[0].contains(" INFO "),
            "WAIT-NOT-LOGGED: the seat's wait was not logged once at info by its job:\n{logs}"
        );
        assert!(!logs.contains("WARN"), "{logs}");
    }
    /// A seat of several leaves whose first leaf's sector is labelled, not
    /// certified, its encode refused once, and the certificate poll over it.
    struct SeatRig {
        logs: Arc<std::sync::Mutex<Vec<u8>>>,
        _dir: tempfile::TempDir,
        store: &'static LabelStore,
        member: [u8; 32],
        global: Arc<HypergraphCrdt>,
        snap: Captured,
        replicas: ReplicaStore,
        clock: Arc<quil_store::testing::InMemoryClockStore>,
        publish: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
        shown: String,
        frame: u64,
        id: [u8; 32],
    }
    impl SeatRig {
        fn new() -> Self {
            use quil_execution::global_intrinsic::materialize;
            use quil_execution::{
                global_schema::GLOBAL_INTRINSIC_ADDRESS,
                hypergraph_state::{vertex_adds_discriminator, HypergraphState},
            };
            use quil_types::crypto::Signer;
            let logs = super::super::tests::capture_logs();
            gates(true);
            let dir = tempfile::tempdir().unwrap();
            crate::storage_labels::install_with_space(
                dir.path().to_owned(),
                crate::storage_labels::ample_space(),
            );
            let store = crate::storage_labels::installed().unwrap();
            let member =
                materialize::prover_address_from_pubkey(TestIdentity.public_key()).unwrap();
            let global = super::super::tests::test_crdt();
            let frame = 1499 * quil_types::consensus::epoch_length_frames() + 20;
            let state = HypergraphState::new(global.clone());
            let tree =
                materialize::create_prover_vertex_tree(TestIdentity.public_key(), 1).unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS,
                    &member,
                    &vertex_adds_discriminator().unwrap(),
                    frame,
                    quil_execution::prover_registry::vertex_tree_to_blob(&tree),
                )
                .unwrap();
            state.commit().unwrap();
            global.commit(frame).unwrap();
            let app = [0x3A; 32];
            let crdt = super::super::tests::shard_of_leaves(app);
            let snap = super::super::tests::split(
                capture_at(&crdt, &app, 1500, &[current_source(&crdt, &app, 1500)]).unwrap(),
            );
            assert!(snap.prefixes.len() >= 2, "a seat of several leaves");
            // Its first leaf's sector is labelled, not certified; no other
            // leaf has one yet.
            let first = quil_execution::global_intrinsic::leaf_id_bytes(&app, &snap.prefixes[0]);
            let exact = snap.node_count(&snap.prefixes[0]).unwrap();
            let (path, id, n) = reserve(store, &member, &first, 1500, exact).unwrap();
            initialize(store, &member, 1500, path, id, n, &|| false).unwrap();
            let rig = Self {
                logs,
                _dir: dir,
                store,
                member,
                global,
                snap,
                replicas: ReplicaStore::new(Arc::new(
                    quil_store::RocksDb::open_in_memory().unwrap(),
                )),
                clock: Arc::new(quil_store::testing::InMemoryClockStore::new()),
                publish: Arc::new(|_| {}),
                shown: format!("filter={}", hex::encode(app)),
                frame,
                id,
            };
            rig.refuse();
            rig
        }
        /// The gate's refusal of the seat's encode, noted as the encode does.
        fn refuse(&self) {
            let error = super::super::encode_member_until(
                &self.snap,
                &self.member,
                &self.replicas,
                Some(self.store),
                &|| false,
            )
            .expect_err("its first leaf's sector is not certified");
            assert!(
                matches!(&error, QuilError::StorageWaiting(what) if what == UNCERTIFIED),
                "{error:?}"
            );
        }
        /// The seat's lines from the certificate poll at `at`.
        fn poll(&self, at: u64) -> Vec<String> {
            let before = self.logs.lock().unwrap().len();
            println!("REACH seat-wait-poll");
            poll_sector_certificates(
                at,
                &self.member,
                &self.global,
                self.clock.clone(),
                &TestIdentity,
                self.publish.clone(),
            )
            .unwrap();
            let bytes = self.logs.lock().unwrap()[before..].to_vec();
            String::from_utf8(bytes)
                .unwrap()
                .lines()
                .filter(|line| line.contains("sector certification") && line.contains(&self.shown))
                .map(str::to_owned)
                .collect()
        }
    }
    /// A seat whose encode waits on its sectors' certification is reported by
    /// the certificate poll: its leaves' sectors by stage and the one longest
    /// in its stage with why, as the poll first sees it and then every 60
    /// polls, and warned once when the wait reaches the renewal's grace
    /// frame (2026-11-29: on a regular node three of four seats waited 1.8 to
    /// 5.5 ks an epoch on certification, and no line said at which stage).
    #[test]
    fn a_seat_waiting_on_its_sectors_is_reported_by_stage_on_a_bound() {
        let rig = SeatRig::new();
        let (frame, id, leaves) = (rig.frame, rig.id, rig.snap.prefixes.len());
        let poll = |at: u64| rig.poll(at);
        let seen = poll(frame + 1);
        assert!(
            seen.len() == 1 && seen[0].contains(" INFO "),
            "SEAT-WAIT-UNREPORTED: the poll did not report the waiting seat once: {seen:?}"
        );
        let stages = format!("stages=precommit 1, unreserved {}", leaves - 1);
        assert!(
            seen[0].contains(&stages)
                && seen[0].contains(&format!("oldest_sector={}", hex::encode(id)))
                && seen[0].contains("oldest_stage=precommit")
                && seen[0].contains("GLOBAL has not committed it"),
            "SEAT-STAGE-UNNAMED: the line does not give the seat's sectors by stage and its \
             oldest's reason ({stages}): {}",
            seen[0]
        );
        let repeated: Vec<String> = (frame + 2..frame + 61).flat_map(poll).collect();
        assert!(
            repeated.is_empty(),
            "SEAT-WAIT-REPEATED: reported again inside the 60 polls: {repeated:?}"
        );
        let again = poll(frame + 61);
        assert!(
            again.len() == 1
                && again[0].contains("waited_frames=60")
                && again[0].contains("oldest_stage_frames=60"),
            "SEAT-WAIT-NOT-REPEATED: no report with its wait after 60 polls: {again:?}"
        );
        let grace_frame = crate::app_shard_metadata::renewal_grace_frame(1500);
        assert!(grace_frame > frame + 61);
        let late = poll(grace_frame);
        assert!(
            late.len() == 1 && late[0].contains(" WARN ") && late[0].contains("grace frame"),
            "SEAT-GRACE-UNWARNED: a wait at the renewal's grace frame was not warned once: \
             {late:?}"
        );
        let after = poll(grace_frame + 1);
        assert!(
            after.is_empty(),
            "SEAT-GRACE-REPEATED: reported after the warn: {after:?}"
        );
        // The gate refuses the seat again: the warn was given for the epoch.
        rig.refuse();
        let refused = poll(grace_frame + 2);
        assert!(
            refused.is_empty(),
            "SEAT-WARN-REARMED: a refusal after the warn reported again: {refused:?}"
        );
        gates(false);
    }
    /// A seat whose encode the gate then passes is no longer waiting: its
    /// wait is cleared, so the poll neither reports it again nor warns at
    /// the grace.
    #[test]
    fn a_seat_whose_gate_passed_is_not_reported_as_waiting() {
        let rig = SeatRig::new();
        let first = rig.poll(rig.frame + 1);
        assert!(
            first.len() == 1,
            "SEAT-WAIT-UNREPORTED: the wait is reported first: {first:?}"
        );
        certify_all(rig.store, &rig.member, &rig.snap);
        super::super::encode_member_until(
            &rig.snap,
            &rig.member,
            &rig.replicas,
            Some(rig.store),
            &|| false,
        )
        .expect("every leaf's sector is certified");
        let grace_frame = crate::app_shard_metadata::renewal_grace_frame(1500);
        let late = rig.poll(grace_frame + 1);
        assert!(
            late.is_empty(),
            "SEAT-WAIT-NOT-CLEARED: a seat the gate passed was reported waiting: {late:?}"
        );
        gates(false);
    }
    /// Each leaf of `captured` gets a certified sector of `member`'s.
    fn certify_all(store: &LabelStore, member: &[u8], captured: &Captured) {
        for prefix in &captured.prefixes {
            let leaf = quil_execution::global_intrinsic::leaf_id_bytes(&captured.filter, prefix);
            let exact = captured.node_count(prefix).unwrap();
            let (dir, id, n) = reserve(store, member, &leaf, captured.epoch, exact).unwrap();
            initialize(store, member, captured.epoch, dir.clone(), id, n, &|| false).unwrap();
            let mut sector = Sector::load(dir).unwrap().unwrap();
            sector.certified = true;
            sector.save().unwrap();
            store.release_certified_sector(captured.epoch, member, &id);
        }
    }
    /// A seat of several leaves, each with its certified sector, in a
    /// store of its own: the snapshot, its sectors and each leaf's id.
    fn certified_seat(
        member: &[u8; 32],
        app: [u8; 32],
    ) -> (tempfile::TempDir, LabelStore, Captured, Vec<Vec<u8>>) {
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let crdt = super::super::tests::shard_of_leaves(app);
        let snap = super::super::tests::split(
            capture_at(&crdt, &app, 1500, &[current_source(&crdt, &app, 1500)]).unwrap(),
        );
        assert!(snap.prefixes.len() >= 2, "a seat of several leaves");
        certify_all(&store, member, &snap);
        let leaves = snap
            .prefixes
            .iter()
            .map(|prefix| quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix))
            .collect();
        (dir, store, snap, leaves)
    }
    /// A retry of a seat's encode after a later leaf failed it keeps each
    /// leaf the failed try stored whole: it writes only the leaf that
    /// failed (2026-11-20: each retry wrote every leaf stored before the
    /// failure again whole, 512 MB each, up to 34 times a leaf).
    #[test]
    fn a_retry_after_a_later_leaf_fails_writes_no_leaf_stored_before() {
        use quil_store::replica_store::replica_bytes_written;
        use std::os::unix::fs::FileExt;
        crate::storage_jobs::set_job_slots_for_test(1);
        let logs = super::super::tests::capture_logs();
        let text = || String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        gates(true);
        let member = [0x5A; 32];
        let (_dir, store, snap, leaves) = certified_seat(&member, [0x5B; 32]);
        let torn = leaves.len() - 1;
        let exact = snap.node_count(&snap.prefixes[torn]).unwrap();
        let (path, _, n) = reserve(&store, &member, &leaves[torn], 1500, exact).unwrap();
        // The last leaf's sector's last layer torn, its repair this epoch
        // begun already: that leaf fails the encode, after the others.
        atomic(&path.join("repair-1500"), &[]).unwrap();
        let last = path.join("last");
        let whole = fs::read(&last).unwrap();
        let file = OpenOptions::new().write(true).open(&last).unwrap();
        file.write_all_at(&vec![0u8; (n - n / 2) as usize * 32], n / 2 * 32)
            .unwrap();
        drop(file);
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let encode = || {
            super::super::encode_member_until(&snap, &member, &replicas, Some(&store), &|| false)
        };
        assert!(encode().is_err(), "the torn leaf fails the encode");
        let stored: Vec<_> = leaves
            .iter()
            .map(|leaf| replicas.get_hash(1500, leaf).unwrap())
            .collect();
        assert!(
            stored[..torn].iter().all(Option::is_some) && stored[torn].is_none(),
            "the premise: the failed try stored each leaf but the torn one"
        );
        fs::write(&last, &whole).unwrap();
        let before = replica_bytes_written();
        encode().expect("the retry completes");
        println!("REACH persistent-keep");
        let written = replica_bytes_written() - before;
        let failed = replicas.get_hash(1500, &leaves[torn]).unwrap().unwrap();
        let rest: u64 = stored[..torn]
            .iter()
            .flatten()
            .map(|leaf| leaf.replica.len() as u64)
            .sum();
        assert_eq!(
            written,
            failed.replica.len() as u64,
            "RETRY-REWRITES-STORED: the retry wrote {written} replica bytes for the one leaf \
             of {} the failed try did not store; the {rest} bytes of the {torn} it stored are \
             to be kept",
            failed.replica.len()
        );
        for (leaf, kept) in leaves.iter().zip(&stored).take(torn) {
            assert_eq!(
                &replicas.get_hash(1500, leaf).unwrap(),
                kept,
                "each kept as stored"
            );
        }
        let all = text();
        let summary = |completed: bool| {
            all.lines()
                .find(|line| {
                    line.contains("persistent storage encode:")
                        && line.contains(&format!("completed={completed}"))
                })
                .unwrap_or_else(|| panic!("an encode summary, completed={completed}:\n{all}"))
                .to_owned()
        };
        let (first, retry) = (summary(false), summary(true));
        assert!(
            first.contains(&format!("leaves_written={torn} "))
                && first.contains("leaves_not_reached=1 ")
                && retry.contains(&format!("leaves_kept={torn} "))
                && retry.contains(&format!("kept_bytes={rest} "))
                && retry.contains("leaves_written=1 ")
                && retry.contains(&format!("written_bytes={written} ")),
            "SUMMARY-COUNTS: each encode's line counts its leaves kept and written:\n{first}\n{retry}"
        );
        gates(false);
    }
    /// A leaf stored this epoch whose nodes no longer hash up to its
    /// registration is encoded again at the next try, not kept, and only
    /// it: the others stored whole are kept.
    #[test]
    fn a_damaged_leaf_stored_this_epoch_is_encoded_again() {
        use quil_store::replica_store::replica_bytes_written;
        crate::storage_jobs::set_job_slots_for_test(1);
        let logs = super::super::tests::capture_logs();
        gates(true);
        let member = [0x5C; 32];
        let (_dir, store, snap, leaves) = certified_seat(&member, [0x5D; 32]);
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let encode = || {
            super::super::encode_member_until(&snap, &member, &replicas, Some(&store), &|| false)
        };
        encode().expect("the first encode completes");
        let stored = replicas.get_hash(1500, &leaves[0]).unwrap().unwrap();
        let node = proof::NODE_BYTES;
        let mut changed = stored.replica.to_vec();
        changed[..2 * node].rotate_left(node);
        assert_ne!(&changed[..], &stored.replica[..]);
        replicas
            .put_hash(
                1500,
                &leaves[0],
                &changed,
                &stored.cap,
                &stored.registration_root,
            )
            .unwrap();
        let exact = snap.node_count(&snap.prefixes[0]).unwrap();
        let (dir, _, _) = reserve(&store, &member, &leaves[0], 1500, exact).unwrap();
        let cert = Sector::load(dir).unwrap().unwrap().cert;
        let source = sector_leaf_source(&snap, &member, &snap.prefixes[0], &cert);
        replicas.put_hash_source(1500, &leaves[0], &source).unwrap();
        assert!(
            matches!(
                replicas.stored_from(1500, &leaves[0], &source, &|| false),
                Ok(StoredFrom::Damaged(_))
            ),
            "the premise: a damaged leaf recorded as stored from its source"
        );
        let before = replica_bytes_written();
        encode().expect("the next encode completes");
        println!("REACH persistent-keep");
        let written = replica_bytes_written() - before;
        assert_eq!(
            written,
            stored.replica.len() as u64,
            "DAMAGED-KEPT: a damaged leaf of {} replica bytes is to be written again, and \
             only it; {written} were",
            stored.replica.len()
        );
        assert_eq!(
            replicas.get_hash(1500, &leaves[0]).unwrap().unwrap(),
            stored,
            "encoded again to its replica"
        );
        let all = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(
            all.contains("found a leaf it stored this epoch damaged"),
            "the damage is warned:\n{all}"
        );
        gates(false);
    }
    /// A leaf stored this epoch is kept only for the sector it was encoded
    /// into: encoded again into another sector of the same member, as one
    /// reserved and certified afresh, every leaf is written again, each
    /// registering its new sector, none kept naming the old one.
    #[test]
    fn an_encode_into_another_sector_writes_every_leaf_again() {
        use quil_store::replica_store::replica_bytes_written;
        crate::storage_jobs::set_job_slots_for_test(1);
        gates(true);
        let member = [0x5E; 32];
        let (_dir, first, snap, leaves) = certified_seat(&member, [0x5F; 32]);
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let encode = |store: &LabelStore| {
            super::super::encode_member_until(&snap, &member, &replicas, Some(store), &|| false)
        };
        encode(&first).expect("the first encode completes");
        // The same member's sectors reserved afresh, at an earlier epoch:
        // each leaf's sector and its certificate differ.
        let other = tempfile::tempdir().unwrap();
        let store = LabelStore::with_space(
            other.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let mut sectors = Vec::new();
        for (prefix, leaf) in snap.prefixes.iter().zip(&leaves) {
            let exact = snap.node_count(prefix).unwrap();
            let (dir, id, n) = reserve(&store, &member, leaf, 1499, exact).unwrap();
            initialize(&store, &member, 1499, dir.clone(), id, n, &|| false).unwrap();
            let mut sector = Sector::load(dir).unwrap().unwrap();
            sector.certified = true;
            sector.save().unwrap();
            store.release_certified_sector(1499, &member, &id);
            sectors.push(id);
        }
        let stored: Vec<_> = leaves
            .iter()
            .map(|leaf| replicas.get_hash(1500, leaf).unwrap().unwrap())
            .collect();
        let registered = |leaf: &quil_store::replica_store::HashReplica| {
            sector::Registration::parse(&leaf.registration_root)
                .unwrap()
                .sector
        };
        assert!(
            stored
                .iter()
                .zip(&sectors)
                .all(|(leaf, id)| registered(leaf) != *id),
            "the premise: each leaf stored into a sector other than its new one"
        );
        let before = replica_bytes_written();
        encode(&store).expect("the encode into the other sectors completes");
        println!("REACH persistent-keep");
        let written = replica_bytes_written() - before;
        let again: Vec<_> = leaves
            .iter()
            .map(|leaf| replicas.get_hash(1500, leaf).unwrap().unwrap())
            .collect();
        let all: u64 = again.iter().map(|leaf| leaf.replica.len() as u64).sum();
        let named: Vec<_> = again.iter().map(registered).collect();
        assert!(
            written == all && named == sectors,
            "SOURCE-CHANGE-KEPT: each of {} leaves is to be written again into its new \
             sector, {all} replica bytes; {written} were, and {} of them register it",
            leaves.len(),
            named.iter().zip(&sectors).filter(|(a, b)| a == b).count()
        );
        gates(false);
    }
    /// A joiner's seat: its shard's snapshot, held by another node only and
    /// synced from it, each sync counted.
    struct JoinerSeat {
        _dir: tempfile::TempDir,
        store: &'static LabelStore,
        member: [u8; 32],
        app: [u8; 32],
        holder: Arc<HypergraphCrdt>,
        joiner: Arc<HypergraphCrdt>,
        replicas: ReplicaStore,
        syncs: Arc<AtomicU64>,
    }
    impl JoinerSeat {
        const EPOCH: u64 = 1500;
        fn new(member: [u8; 32], app: [u8; 32]) -> Self {
            gates(true);
            let dir = tempfile::tempdir().unwrap();
            crate::storage_labels::install_with_space(
                dir.path().to_owned(),
                crate::storage_labels::ample_space(),
            );
            let holder = super::super::tests::shard_of_leaves(app);
            let syncs = Arc::new(AtomicU64::new(0));
            let (held, counted) = (holder.clone(), syncs.clone());
            super::super::install_remote(Arc::new(
                move |_: &[u8], _: &[u8; 32], _: &[bool], _: &[[u8; 32]; 4], _: &Arc<_>| {
                    counted.fetch_add(1, Ordering::SeqCst);
                    Ok(super::super::Synced {
                        crdt: held.clone(),
                        keep: Box::new(()),
                    })
                },
            ));
            Self {
                _dir: dir,
                store: crate::storage_labels::installed().unwrap(),
                member,
                app,
                holder,
                joiner: super::super::tests::test_crdt(),
                replicas: ReplicaStore::new(Arc::new(
                    quil_store::RocksDb::open_in_memory().unwrap(),
                )),
                syncs,
            }
        }
        /// The shard's snapshot at the holder's current roots.
        fn source(&self) -> super::super::Source {
            current_source(&self.holder, &self.app, Self::EPOCH)
        }
        fn captured(&self) -> Captured {
            capture_at(&self.holder, &self.app, Self::EPOCH, &[self.source()]).unwrap()
        }
        /// One try of the seat's encode from `sources`, to its end.
        fn try_once(&self, sources: Vec<super::super::Source>) {
            super::super::tests::retry_at_once();
            super::super::request_member(
                self.joiner.clone(),
                self.replicas.clone(),
                self.member.to_vec(),
                &self.app,
                self.app.to_vec(),
                Self::EPOCH,
                sources,
            );
            super::super::tests::lanes_end(&[&self.app]);
        }
        fn syncs(&self) -> u64 {
            self.syncs.load(Ordering::SeqCst)
        }
        fn encoded(&self) -> bool {
            super::super::snapshot_encoded(&self.app, Self::EPOCH)
        }
    }
    /// A seat whose snapshot is synced from another node syncs it once
    /// however often it retries while its sectors wait on certification:
    /// each retry, once a minute, synced its whole shard again.
    #[test]
    fn a_seat_waiting_on_its_sectors_syncs_its_snapshot_once() {
        let logs = super::super::tests::capture_logs();
        let seat = JoinerSeat::new([0x61; 32], [0x62; 32]);
        for _ in 0..4 {
            seat.try_once(vec![seat.source()]);
        }
        let syncs = seat.syncs();
        assert!(!seat.encoded(), "a seat without certified sectors encoded");
        // Its wait's end counts the tries: each waited, none was skipped.
        crate::storage_jobs::wait_over(&seat.app, "member", JoinerSeat::EPOCH);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(
            logs.lines()
                .any(|line| line.contains("waits no more") && line.contains("tries=4")),
            "each try waits on its sectors:\n{logs}"
        );
        assert_eq!(
            syncs, 1,
            "SYNCED-AT-EACH-RETRY: a seat waiting on its sectors synced its snapshot again"
        );
        assert_eq!(
            logs.matches("storage job waits for what").count(),
            1,
            "its wait is logged once:\n{logs}"
        );
        assert!(!logs.contains("WARN"), "{logs}");
        gates(false);
    }
    /// Once its sectors are certified, a seat that waited syncs its snapshot
    /// again and stores the replicas one that never waited does.
    #[test]
    fn a_seat_that_waited_encodes_once_certified_as_one_that_never_did() {
        let seat = JoinerSeat::new([0x63; 32], [0x64; 32]);
        for _ in 0..3 {
            seat.try_once(vec![seat.source()]);
        }
        let captured = seat.captured();
        certify_all(seat.store, &seat.member, &captured);
        seat.try_once(vec![seat.source()]);
        assert!(
            seat.encoded(),
            "CERTIFIED-SEAT-WAITS: a seat whose sectors are certified did not encode"
        );
        assert_eq!(seat.syncs(), 2, "one sync to wait, one to encode");
        let expected = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        super::super::encode_member_until(
            &captured,
            &seat.member,
            &expected,
            Some(seat.store),
            &|| false,
        )
        .unwrap();
        super::super::tests::same_replicas(&captured, &seat.replicas, &expected);
        gates(false);
    }
    /// A waiting seat whose snapshot is recorded at other roots captures it
    /// again, and so does one whose sources a merge changed.
    #[test]
    fn a_waiting_seat_captures_a_snapshot_of_other_sources_again() {
        let seat = JoinerSeat::new([0x65; 32], [0x66; 32]);
        seat.try_once(vec![seat.source()]);
        seat.try_once(vec![seat.source()]);
        assert_eq!(seat.syncs(), 1);
        seat.holder
            .add_vertex(
                &quil_hypergraph::Location {
                    app_address: seat.app,
                    data_address: [0x77; 32],
                },
                &vec![7; 900],
            )
            .unwrap();
        seat.holder.commit(2).unwrap();
        for _ in 0..2 {
            seat.try_once(vec![seat.source()]);
        }
        assert_eq!(
            seat.syncs(),
            2,
            "OTHER-ROOTS-NOT-CAPTURED: a snapshot at other roots is synced once"
        );
        let halves: Vec<_> = [false, true]
            .iter()
            .map(|bit| {
                let half = quil_forest::encode_shard_bit_path(&seat.app, &[*bit]);
                current_source(&seat.holder, &half, JoinerSeat::EPOCH)
            })
            .collect();
        for _ in 0..2 {
            seat.try_once(halves.clone());
        }
        assert_eq!(seat.syncs(), 4, "each of the merged shards is synced once");
        gates(false);
    }
    /// What a waiting seat keeps of its snapshot is dropped at its renewal's
    /// grace frame, once its snapshot is given up and as its epoch begins,
    /// and a capture that ends after any of them keeps nothing.
    #[test]
    fn a_waiting_seat_keeps_its_leaves_no_longer_than_it_waits() {
        use super::super::seat_leaves::{keep, kept};
        let seat = JoinerSeat::new([0x67; 32], [0x68; 32]);
        let epoch = JoinerSeat::EPOCH;
        let source = [seat.source()];
        let leaves = SeatLeaves::of(&seat.captured()).unwrap();
        let held = |member: &[u8]| kept(&seat.joiner, member, &seat.app, epoch, &source).is_some();
        let hold = |member: &[u8]| keep(&seat.joiner, member, &source, leaves.clone());
        let (graced, given_up, waiting) = ([1; 32], [2; 32], [3; 32]);
        for member in [&graced, &given_up, &waiting] {
            hold(member);
            assert!(held(member), "a waiting seat's leaves are kept");
        }
        super::super::note_grace_passed(&graced, epoch);
        assert!(!held(&graced), "KEPT-PAST-GRACE");
        assert!(super::super::give_up_snapshot(&given_up, &seat.app, epoch));
        assert!(!held(&given_up), "KEPT-ONCE-GIVEN-UP");
        assert!(held(&waiting), "another member's leaves stay");
        super::super::note_global_frame(quil_types::consensus::epoch_start_frame(epoch) - 1);
        assert!(held(&waiting), "the epoch before keeps them");
        super::super::note_global_frame(quil_types::consensus::epoch_start_frame(epoch));
        assert!(!held(&waiting), "KEPT-PAST-ITS-EPOCH");
        for member in [&graced, &given_up, &waiting] {
            hold(member);
            assert!(!held(member), "KEPT-LATE: a wait that ended keeps leaves");
        }
        gates(false);
    }
    /// A seat's wait ends once its encode's gate opens: its end is logged
    /// before the encode starts, and its renewal reads no wait while the
    /// encode still runs (2026-11-19: it ended only with its job, so a
    /// seat still encoding at the grace was told it waited on GLOBAL, and
    /// the wait's seconds counted the encode).
    #[test]
    fn a_seat_wait_ends_when_its_gate_opens() {
        let logs = super::super::tests::capture_logs();
        let text = || String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let (member, app, epoch) = ([0x3C; 32], [0x3D; 32], 1500);
        let crdt = super::super::tests::shard_of_leaves(app);
        let source = current_source(&crdt, &app, epoch);
        let captured = capture_at(&crdt, &app, epoch, std::slice::from_ref(&source)).unwrap();
        certify_all(store, &member, &captured);
        // The seat's last try waited, in its lane.
        crate::storage_jobs::spawn_in_epoch(&app, "member", Some(epoch), || {
            Err(waiting(UNCERTIFIED))
        });
        super::super::tests::lanes_end(&[&app]);
        let lane = format!("lane={}", hex::encode(app));
        let lines = |what: &str| {
            text()
                .lines()
                .filter(|line| line.contains(what) && line.contains(&lane))
                .count()
        };
        assert_eq!(lines("storage job waits for what"), 1, "{}", text());
        // Its next encode, past the gate, waits for memory held here.
        let held = crate::storage_jobs::reserve(u64::MAX / 4);
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        super::super::request_member(
            crdt,
            replicas,
            member.to_vec(),
            &app,
            app.to_vec(),
            epoch,
            vec![source],
        );
        let started = || lines("storage snapshot taken") > 0;
        if let Err(state) = super::super::tests::lanes_until(&[&app], &started) {
            panic!("the encode did not start: {state}\n{}", text());
        }
        let ended = lines("waits no more");
        let renewal = crate::storage_jobs::take_wait(&app, epoch);
        drop(held);
        super::super::tests::lanes_end(&[&app]);
        let all = text();
        assert!(
            ended == 1 && renewal.is_none(),
            "WAIT-END-AT-JOB-END: the seat's wait outlived its gate opening while its encode \
             ran (ends logged: {ended}, the renewal read: {renewal:?}):\n{all}"
        );
        let at = |what: &str| all.find(what).unwrap_or(usize::MAX);
        assert!(
            at("waits no more") < at("storage snapshot taken"),
            "the wait's end comes before the encode starts:\n{all}"
        );
        assert_eq!(lines("waits no more"), 1, "its end is logged once:\n{all}");
        gates(false);
    }
    /// A seat waiting for its sector's certificate as GLOBAL reaches its
    /// renewal's grace frame is not tried again, whether its leaves are kept
    /// or captured anew, though its member notes no grace.
    #[test]
    fn a_seat_waiting_for_its_certificate_is_not_tried_past_the_grace_frame() {
        use super::super::tests::a_job_is_retried;
        let first = JoinerSeat::new([0x69; 32], [0x6a; 32]);
        let grace_frame = crate::app_shard_metadata::renewal_grace_frame(JoinerSeat::EPOCH);
        super::super::note_global_frame(grace_frame - 1);
        first.try_once(vec![first.source()]);
        assert!(a_job_is_retried(), "premise: it waits before the grace");
        super::super::note_global_frame(grace_frame);
        first.try_once(vec![first.source()]);
        assert!(!a_job_is_retried(), "KEPT-LEAVES-WAIT-ON");
        let member = [0x6b; 32];
        let second = JoinerSeat { member, ..first };
        second.try_once(vec![second.source()]);
        assert!(!a_job_is_retried(), "CAPTURED-LEAVES-WAIT-ON");
        gates(false);
    }
    /// A seat still waiting when its renewal's grace frame passes keeps
    /// its wait for that renewal to read, though a try of it queued before
    /// the grace ends after it (2026-11-19: that try's end dropped the
    /// wait, and the renewal named the node's load).
    #[test]
    fn a_wait_at_the_grace_is_left_for_its_renewal() {
        let logs = super::super::tests::capture_logs();
        gates(true);
        let (member, app, epoch) = ([0x3E; 32], [0x3F; 32], 1500);
        let crdt = super::super::tests::shard_of_leaves(app);
        let source = current_source(&crdt, &app, epoch);
        crate::storage_jobs::spawn_in_epoch(&app, "member", Some(epoch), || {
            Err(waiting(UNCERTIFIED))
        });
        super::super::tests::lanes_end(&[&app]);
        super::super::note_grace_passed(&member, epoch);
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        super::super::request_member(
            crdt,
            replicas,
            member.to_vec(),
            &app,
            app.to_vec(),
            epoch,
            vec![source],
        );
        super::super::tests::lanes_end(&[&app]);
        let all = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(
            all.contains("the renewal's grace frame passed"),
            "the try ends at the grace:\n{all}"
        );
        let renewal = crate::storage_jobs::take_wait(&app, epoch);
        assert!(
            renewal.as_deref() == Some(UNCERTIFIED) && !all.contains("waits no more"),
            "WAIT-LOST-AT-GRACE: a try ending at the grace ended the seat's wait before its \
             renewal read it (read: {renewal:?}):\n{all}"
        );
        gates(false);
    }
    /// A leaf reserving its certified sector again, as it does at every
    /// GLOBAL frame, leaves its lease and mapping as they are: rewritten,
    /// each took a sync of its file and of its directory (2026-11-11). A
    /// lease of a new epoch is still written, and a mapping to another
    /// sector still moves to the one reserved.
    #[test]
    fn reserving_a_held_sector_again_rewrites_nothing() {
        use std::os::unix::fs::MetadataExt;
        crate::storage_jobs::set_job_slots_for_test(1);
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let member = [23; 32];
        let (path, id, n) = reserve(&store, &member, b"held", 1500, 100).unwrap();
        initialize(&store, &member, 1500, path.clone(), id, n, &|| false).unwrap();
        let mut sector = Sector::load(path.clone()).unwrap().unwrap();
        sector.certified = true;
        sector.save().unwrap();
        store.release_certified_sector(1500, &member, &id);
        let leaf = hex::encode(digest(b"held"));
        let mapping = home(&store, &member).join(format!("leaf-{leaf}"));
        let lease = path.join("lease-1500");
        let inodes = || {
            (
                fs::metadata(&lease).unwrap().ino(),
                fs::metadata(&mapping).unwrap().ino(),
            )
        };
        assert_eq!(reserve(&store, &member, b"held", 1500, 100).unwrap().1, id);
        let held = inodes();
        for _ in 0..3 {
            assert_eq!(reserve(&store, &member, b"held", 1500, 100).unwrap().1, id);
            assert_eq!(inodes(), held, "held_lease_or_mapping_rewritten");
        }
        assert_eq!(reserve(&store, &member, b"held", 1501, 100).unwrap().1, id);
        let new_lease = fs::read(path.join("lease-1501")).unwrap();
        assert_eq!(new_lease, digest(b"held"), "new_epoch_lease_unwritten");
        // A mapping to a sector the leaf cannot use moves to the one it gets.
        fs::write(&mapping, [9u8; 32]).unwrap();
        assert_eq!(reserve(&store, &member, b"held", 1502, 100).unwrap().1, id);
        assert_eq!(fs::read(&mapping).unwrap(), id, "mapping_not_moved");
        gates(false);
    }
    /// A sector's last layer, up to 2 GiB, goes to disk as its labels do: a
    /// chunk at a time through the flush gate, paced, then synced. Written
    /// whole, then synced, it held the stores' synced commits behind all of
    /// it (2026-11-07). Its bytes are as before.
    #[test]
    fn a_sectors_last_layer_goes_to_disk_a_gated_chunk_at_a_time() {
        use crate::storage_labels::{set_chunk_bytes_for_test, take_gated_pushes};
        const CHUNK: u64 = 1024;
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let member = [0xD4; 32];
        let (path, id, n) = reserve(&store, &member, b"paced", 1500, 100).unwrap();
        set_chunk_bytes_for_test(Some(CHUNK as usize));
        let first = initialize(&store, &member, 1500, path.clone(), id, n, &|| false).unwrap();
        let written = fs::read(path.join("last")).unwrap();
        // Labelled already, as warmup labels ahead: only the last layer is
        // written now.
        fs::remove_file(path.join("certificate")).unwrap();
        fs::remove_file(path.join("last")).unwrap();
        take_gated_pushes();
        let again = initialize(&store, &member, 1500, path.clone(), id, n, &|| false).unwrap();
        let (chunks, bytes) = take_gated_pushes();
        set_chunk_bytes_for_test(None);
        let last = n * 32;
        assert!(
            bytes == last && chunks == last.div_ceil(CHUNK),
            "PACE-LABELS-LAST: a sector's last layer of {last} bytes went to disk as {chunks} \
             gated chunks of {bytes} bytes in all, not a {CHUNK}-byte chunk at a time \
             through the flush gate"
        );
        assert_eq!(fs::read(path.join("last")).unwrap(), written);
        assert_eq!(again.cert, first.cert);
        assert_eq!(again.last().unwrap().len(), n as usize);
        gates(false);
    }
    /// The one kept layers file of `n` nodes under the label store at `dir`.
    fn kept_layers(dir: &Path, n: u64) -> PathBuf {
        let name = format!("{n}.layers");
        let (mut found, mut stack) = (Vec::new(), vec![dir.to_owned()]);
        while let Some(at) = stack.pop() {
            for entry in fs::read_dir(&at).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.file_name().and_then(|f| f.to_str()) == Some(name.as_str()) {
                    found.push(path);
                }
            }
        }
        assert_eq!(found.len(), 1, "one kept layers file: {found:?}");
        found.pop().unwrap()
    }
    /// A sector is set up from its kept labels only when they are whole
    /// (`Kept::verified_last_layer`), as a snapshot encodes from them: labels
    /// torn over their last layer, as a damaged disk leaves them, are
    /// labelled again, and the sector commits to the labels it makes, never
    /// to the torn layer, which its certificate proof could not open.
    #[test]
    fn a_sector_is_not_set_up_from_kept_labels_torn_over_their_last_layer() {
        use std::os::unix::fs::FileExt;
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let member = [29; 32];
        let (path, id, n) = reserve(&store, &member, b"torn", 1500, 100).unwrap();
        let whole = initialize(&store, &member, 1500, path.clone(), id, n, &|| false).unwrap();
        let whole_last = whole.last().unwrap();
        // Set up again from the kept labels, as after a crash before the
        // sector's certificate was written, the second half of their last
        // layer zeroed and the file's length unchanged.
        fs::remove_file(path.join("certificate")).unwrap();
        let layers = kept_layers(dir.path(), n);
        let torn = (n - n / 2) * 32;
        let at = fs::metadata(&layers).unwrap().len() - torn;
        let file = OpenOptions::new().write(true).open(&layers).unwrap();
        file.write_all_at(&vec![0u8; torn as usize], at).unwrap();
        drop(file);
        let again = initialize(&store, &member, 1500, path.clone(), id, n, &|| false)
            .expect("LAST-LAYER-RELABEL: a sector whose kept labels are torn is labelled again");
        assert!(
            again.cert == whole.cert && again.last().unwrap() == whole_last,
            "LAST-LAYER-CERT: a sector was set up from kept labels torn over their last layer"
        );
        gates(false);
    }
    /// A certified sector encodes data only from a last layer that matches
    /// its certificate: one torn on disk since, its length unchanged, would
    /// give a replica its proofs could never open. The leaf is refused and
    /// nothing is stored for it, and it is encoded once the layer is whole.
    #[test]
    fn a_leaf_is_not_encoded_into_a_sector_whose_last_layer_is_torn() {
        use std::os::unix::fs::FileExt;
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let member = [31; 32];
        let app = [33; 32];
        let crdt = super::super::tests::test_crdt();
        let location = quil_hypergraph::Location {
            app_address: app,
            data_address: [1; 32],
        };
        crdt.add_vertex(&location, b"torn payload").unwrap();
        crdt.commit(1).unwrap();
        let capture =
            |epoch| capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        let snap = capture(1500);
        let prefix = &snap.prefixes[0];
        prewarm_sectors(&snap, &store, &member).unwrap();
        let leaf = quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix);
        let exact = snap.node_count(prefix).unwrap();
        let (path, id, n) = reserve(&store, &member, &leaf, 1500, exact).unwrap();
        let mut sector = Sector::load(path.clone()).unwrap().unwrap();
        sector.certified = true;
        sector.save().unwrap();
        store.release_certified_sector(1500, &member, &id);
        // The second half of the certified last layer zeroed, its length
        // unchanged, as a damaged disk leaves it.
        let last = path.join("last");
        let whole = fs::read(&last).unwrap();
        let file = OpenOptions::new().write(true).open(&last).unwrap();
        let torn = (n - n / 2) as usize * 32;
        file.write_all_at(&vec![0u8; torn], n / 2 * 32).unwrap();
        drop(file);
        assert_ne!(fs::read(&last).unwrap(), whole);
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let encoded = encode_leaf(&snap, &member, prefix, &replicas, Some(&store), &|| false);
        assert!(
            encoded.is_err() && replicas.get_hash_leaf(1500, &leaf).unwrap().is_none(),
            "LAST-LAYER-ENCODE: a leaf was encoded into a sector whose last layer is torn"
        );
        fs::write(&last, &whole).unwrap();
        encode_leaf(&snap, &member, prefix, &replicas, Some(&store), &|| false).unwrap();
        assert!(replicas.get_hash_leaf(1500, &leaf).unwrap().is_some());
        gates(false);
    }
    /// A sector precommits for the next epoch whatever target its disk
    /// holds: a target past the next epoch, as a damaged file leaves it,
    /// would pin each precommit to an epoch it is never taken for.
    #[test]
    fn a_sector_precommits_for_the_next_epoch_past_a_damaged_target() {
        use quil_execution::global_intrinsic::storage_epoch_proof::StorageEpochProof;
        use quil_execution::global_intrinsic::{materialize, persistent_storage as protocol};
        use quil_execution::{
            global_schema::GLOBAL_INTRINSIC_ADDRESS,
            hypergraph_state::{vertex_adds_discriminator, HypergraphState},
        };
        use quil_types::crypto::Signer;
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let member = materialize::prover_address_from_pubkey(TestIdentity.public_key()).unwrap();
        let global = super::super::tests::test_crdt();
        let frame = 1499 * quil_types::consensus::epoch_length_frames() + 20;
        let state = HypergraphState::new(global.clone());
        let tree = materialize::create_prover_vertex_tree(TestIdentity.public_key(), 1).unwrap();
        state
            .set(
                &GLOBAL_INTRINSIC_ADDRESS,
                &member,
                &vertex_adds_discriminator().unwrap(),
                frame,
                quil_execution::prover_registry::vertex_tree_to_blob(&tree),
            )
            .unwrap();
        state.commit().unwrap();
        global.commit(frame).unwrap();
        let (path, id, n) = reserve(store, &member, b"damaged target", 1500, 100).unwrap();
        initialize(store, &member, 1500, path.clone(), id, n, &|| false).unwrap();
        // A target far past the next epoch, as a damaged disk leaves it.
        let target = path.join("capacity-target");
        fs::write(&target, 1_000_000u64.to_be_bytes()).unwrap();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (send, recv) = std::sync::mpsc::channel();
        let publish: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |bytes| {
            send.send(bytes).unwrap();
        });
        let polled =
            poll_sector_certificates(frame + 1, &member, &global, clock, &TestIdentity, publish);
        let next = 1500u64.max(quil_types::consensus::epoch_for_frame(frame + 1) + 1);
        assert_eq!(
            fs::read(&target).unwrap(),
            next.to_be_bytes(),
            "LAST-LAYER-TARGET: a sector kept a precommit target past the next epoch"
        );
        polled.unwrap();
        let sent = recv.try_recv().unwrap();
        let precommit = StorageEpochProof::from_canonical_bytes(&sent).unwrap();
        let state = HypergraphState::new(global.clone());
        let records =
            protocol::check_capacity(frame + 1, &precommit, &state, &TestIdentity, &|_| {
                Err(unavailable("not known".into()))
            })
            .unwrap();
        assert_eq!(records.len(), 1, "GLOBAL takes it");
        gates(false);
    }
    /// A sector that cannot be read is skipped by a poll, never ending it:
    /// the other sectors still precommit.
    #[test]
    fn a_damaged_sector_does_not_hold_back_the_others_certification() {
        use quil_execution::global_intrinsic::materialize;
        use quil_execution::{
            global_schema::GLOBAL_INTRINSIC_ADDRESS,
            hypergraph_state::{vertex_adds_discriminator, HypergraphState},
        };
        use quil_types::crypto::Signer;
        crate::storage_jobs::set_job_slots_for_test(2);
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let member = materialize::prover_address_from_pubkey(TestIdentity.public_key()).unwrap();
        let global = super::super::tests::test_crdt();
        let frame = 1499 * quil_types::consensus::epoch_length_frames() + 20;
        let state = HypergraphState::new(global.clone());
        let tree = materialize::create_prover_vertex_tree(TestIdentity.public_key(), 1).unwrap();
        state
            .set(
                &GLOBAL_INTRINSIC_ADDRESS,
                &member,
                &vertex_adds_discriminator().unwrap(),
                frame,
                quil_execution::prover_registry::vertex_tree_to_blob(&tree),
            )
            .unwrap();
        state.commit().unwrap();
        global.commit(frame).unwrap();
        let (whole, id, n) = reserve(store, &member, b"whole", 1500, 100).unwrap();
        initialize(store, &member, 1500, whole, id, n, &|| false).unwrap();
        let (torn, id, n) = reserve(store, &member, b"torn", 1500, 100).unwrap();
        initialize(store, &member, 1500, torn.clone(), id, n, &|| false).unwrap();
        // Its certificate torn, as a damaged disk leaves it.
        fs::write(torn.join("certificate"), b"torn").unwrap();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (send, recv) = std::sync::mpsc::channel();
        let publish: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |bytes| {
            send.send(bytes).unwrap();
        });
        let polled =
            poll_sector_certificates(frame + 1, &member, &global, clock, &TestIdentity, publish);
        assert!(
            polled.is_ok(),
            "LAST-LAYER-POLL: a damaged sector ended the poll of every other sector"
        );
        assert!(recv.try_recv().is_ok(), "the whole sector precommits");
        assert!(recv.try_recv().is_err(), "the damaged sector does not");
        gates(false);
    }
    /// A sector is set up from kept labels only when every node of their
    /// last layer chains to its column digest: one damaged node, which a
    /// sample of the leaf's nodes would most likely miss, is labelled again.
    #[test]
    fn a_sector_is_not_set_up_from_kept_labels_with_one_damaged_node() {
        use std::os::unix::fs::FileExt;
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let member = [39; 32];
        let (path, id, n) = reserve(&store, &member, b"one node", 1500, 400).unwrap();
        assert!(n > 256, "more nodes than a sample checks");
        let whole = initialize(&store, &member, 1500, path.clone(), id, n, &|| false).unwrap();
        let whole_last = whole.last().unwrap();
        // Set up again, as after a crash before the certificate was written,
        // one node in the middle of the kept last layer zeroed.
        fs::remove_file(path.join("certificate")).unwrap();
        let layers = kept_layers(dir.path(), n);
        let at = fs::metadata(&layers).unwrap().len() - (n - n / 2 - 1) * 32;
        let file = OpenOptions::new().write(true).open(&layers).unwrap();
        file.write_all_at(&[0u8; 32], at).unwrap();
        drop(file);
        let again = initialize(&store, &member, 1500, path.clone(), id, n, &|| false)
            .expect("LAST-LAYER-NODE: kept labels with a damaged node are labelled again");
        assert!(
            again.cert == whole.cert && again.last().unwrap() == whole_last,
            "LAST-LAYER-NODE: a sector was set up from kept labels with a damaged node"
        );
        gates(false);
    }
    /// A certified sector whose last layer is torn on disk is labelled
    /// again, and its last layer rewritten from labels that match its
    /// certificate: the leaf it refused is then encoded.
    #[test]
    fn a_certified_sector_with_a_torn_last_layer_is_labelled_again() {
        use std::os::unix::fs::FileExt;
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let member = [41; 32];
        let app = [43; 32];
        let crdt = super::super::tests::test_crdt();
        let location = quil_hypergraph::Location {
            app_address: app,
            data_address: [1; 32],
        };
        crdt.add_vertex(&location, b"torn payload").unwrap();
        crdt.commit(1).unwrap();
        let capture =
            |epoch| capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        let snap = capture(1500);
        let prefix = &snap.prefixes[0];
        prewarm_sectors(&snap, &store, &member).unwrap();
        let leaf = quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix);
        let exact = snap.node_count(prefix).unwrap();
        let (path, id, n) = reserve(&store, &member, &leaf, 1500, exact).unwrap();
        let mut sector = Sector::load(path.clone()).unwrap().unwrap();
        sector.certified = true;
        sector.save().unwrap();
        store.release_certified_sector(1500, &member, &id);
        let last = path.join("last");
        let whole = fs::read(&last).unwrap();
        let file = OpenOptions::new().write(true).open(&last).unwrap();
        let torn = (n - n / 2) as usize * 32;
        file.write_all_at(&vec![0u8; torn], n / 2 * 32).unwrap();
        drop(file);
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let encoded = once_repaired(&member, &path, || {
            encode_leaf(&snap, &member, prefix, &replicas, Some(&store), &|| false)
        });
        assert!(
            encoded.is_ok() && fs::read(&last).unwrap() == whole,
            "LAST-LAYER-REPAIR: a certified sector's torn last layer was not labelled again"
        );
        gates(false);
    }
    /// The certificate poll never goes back in frames: a poll from a frame
    /// older than one polled, as a materialized frame behind the head brings,
    /// neither retargets a sector nor sends a stale precommit.
    #[test]
    fn a_poll_from_an_older_frame_changes_nothing() {
        use quil_execution::global_intrinsic::materialize;
        use quil_execution::{
            global_schema::GLOBAL_INTRINSIC_ADDRESS,
            hypergraph_state::{vertex_adds_discriminator, HypergraphState},
        };
        use quil_types::crypto::Signer;
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let member = materialize::prover_address_from_pubkey(TestIdentity.public_key()).unwrap();
        let global = super::super::tests::test_crdt();
        let frame = 1499 * quil_types::consensus::epoch_length_frames() + 20;
        let state = HypergraphState::new(global.clone());
        let tree = materialize::create_prover_vertex_tree(TestIdentity.public_key(), 1).unwrap();
        state
            .set(
                &GLOBAL_INTRINSIC_ADDRESS,
                &member,
                &vertex_adds_discriminator().unwrap(),
                frame,
                quil_execution::prover_registry::vertex_tree_to_blob(&tree),
            )
            .unwrap();
        state.commit().unwrap();
        global.commit(frame).unwrap();
        let (path, id, n) = reserve(store, &member, b"older frame", 1500, 100).unwrap();
        initialize(store, &member, 1500, path.clone(), id, n, &|| false).unwrap();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (send, recv) = std::sync::mpsc::channel();
        let publish: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |bytes| {
            send.send(bytes).unwrap();
        });
        let head = 1500 * quil_types::consensus::epoch_length_frames() + 5;
        poll_sector_certificates(
            head,
            &member,
            &global,
            clock.clone(),
            &TestIdentity,
            publish.clone(),
        )
        .unwrap();
        assert!(recv.try_recv().is_ok(), "the head's poll precommits");
        let target = fs::read(path.join("capacity-target")).unwrap();
        poll_sector_certificates(head - 10, &member, &global, clock, &TestIdentity, publish)
            .unwrap();
        assert!(
            recv.try_recv().is_err() && fs::read(path.join("capacity-target")).unwrap() == target,
            "LAST-LAYER-BACKWARDS: a poll from an older frame retargeted or precommitted again"
        );
        gates(false);
    }
    /// One sector whose certificate cannot be read holds back no other
    /// leaf's reservation.
    #[test]
    fn a_damaged_sector_does_not_hold_back_reservations() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let member = [45; 32];
        let (torn, id, n) = reserve(&store, &member, b"torn", 1500, 100).unwrap();
        initialize(&store, &member, 1500, torn.clone(), id, n, &|| false).unwrap();
        fs::write(torn.join("certificate"), b"torn").unwrap();
        let other = reserve(&store, &member, b"other", 1500, 100);
        assert!(
            other.is_ok(),
            "LAST-LAYER-RESERVE: a damaged sector held back another leaf's reservation"
        );
        gates(false);
    }
    /// A sector's certificate proof is made only from files that match its
    /// certificate, and a cached proof is sent again only when it verifies:
    /// a last layer torn before the proof is labelled again, and a torn
    /// cached proof is removed rather than sent.
    #[test]
    fn a_sector_proof_is_made_and_sent_only_from_whole_files() {
        use quil_execution::global_intrinsic::storage_epoch_proof::StorageEpochProof;
        use quil_execution::global_intrinsic::{materialize, persistent_storage as protocol};
        use quil_execution::{
            global_schema::GLOBAL_INTRINSIC_ADDRESS,
            hypergraph_state::{vertex_adds_discriminator, HypergraphState},
        };
        use quil_types::crypto::Signer;
        use std::time::Duration;
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let member = materialize::prover_address_from_pubkey(TestIdentity.public_key()).unwrap();
        let global = super::super::tests::test_crdt();
        let frame = 1499 * quil_types::consensus::epoch_length_frames() + 20;
        let state = HypergraphState::new(global.clone());
        let tree = materialize::create_prover_vertex_tree(TestIdentity.public_key(), 1).unwrap();
        state
            .set(
                &GLOBAL_INTRINSIC_ADDRESS,
                &member,
                &vertex_adds_discriminator().unwrap(),
                frame,
                quil_execution::prover_registry::vertex_tree_to_blob(&tree),
            )
            .unwrap();
        state.commit().unwrap();
        global.commit(frame).unwrap();
        let (path, id, n) = reserve(store, &member, b"proof files", 1500, 100).unwrap();
        initialize(store, &member, 1500, path.clone(), id, n, &|| false).unwrap();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (send, recv) = std::sync::mpsc::channel();
        let publish: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |bytes| {
            send.send(bytes).unwrap();
        });
        poll_sector_certificates(
            frame + 1,
            &member,
            &global,
            clock.clone(),
            &TestIdentity,
            publish.clone(),
        )
        .unwrap();
        let precommit = StorageEpochProof::from_canonical_bytes(
            &recv.recv_timeout(Duration::from_secs(5)).unwrap(),
        )
        .unwrap();
        let state = HypergraphState::new(global.clone());
        let records =
            protocol::check_capacity(frame + 1, &precommit, &state, &TestIdentity, &|_| {
                Err(unavailable("not known".into()))
            })
            .unwrap();
        protocol::apply(&state, frame + 1, &records).unwrap();
        state.commit().unwrap();
        global.commit(frame + 1).unwrap();
        let output = vec![9; 516];
        let txn = clock.new_transaction(false).unwrap();
        clock
            .put_global_clock_frame(
                &quil_types::proto::global::GlobalFrame {
                    header: Some(quil_types::proto::global::GlobalFrameHeader {
                        frame_number: frame + 2,
                        output: output.clone(),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                txn.as_ref(),
            )
            .unwrap();
        txn.commit().unwrap();
        // The last layer torn before the sector's proof is made.
        let last = path.join("last");
        let whole = fs::read(&last).unwrap();
        let mut torn = whole.clone();
        torn[whole.len() / 2..].fill(0);
        fs::write(&last, &torn).unwrap();
        let mut at = frame + 3;
        let mut sent = None;
        while sent.is_none() && at < frame + 600 {
            poll_sector_certificates(
                at,
                &member,
                &global,
                clock.clone(),
                &TestIdentity,
                publish.clone(),
            )
            .unwrap();
            sent = recv.recv_timeout(Duration::from_millis(200)).ok();
            at += 1;
        }
        let sent = sent.map(|bytes| StorageEpochProof::from_canonical_bytes(&bytes).unwrap());
        let state = HypergraphState::new(global.clone());
        let proven = sent.is_some_and(|certificate| {
            protocol::check_capacity(frame + 4, &certificate, &state, &TestIdentity, &|at| {
                assert_eq!(at, frame + 2);
                Ok(output.clone())
            })
            .is_ok()
        });
        assert!(
            proven && fs::read(&last).unwrap() == whole,
            "LAST-LAYER-PROVE: no certificate proof was made from the sector's whole files"
        );
        // A cached proof torn, then sent again while GLOBAL has not taken it.
        let proving = File::open(path.join("proving")).unwrap();
        for _ in 0..1000 {
            if proving.try_lock().is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(proving);
        // A later poll of the loop above may have sent the cached proof
        // again before the first send was received.
        while recv.try_recv().is_ok() {}
        let mut cache = None;
        for entry in fs::read_dir(&path).unwrap().flatten() {
            if entry.file_name().to_string_lossy().starts_with("proof-") {
                cache = Some(entry.path());
            }
        }
        let cache = cache.expect("a cached certificate proof");
        let proof = fs::read(&cache).unwrap();
        fs::write(&cache, &proof[..proof.len() / 2]).unwrap();
        // GLOBAL has not taken the proof: it is sent again once its resend
        // wait has passed. A poll of the loop above may have sent it again,
        // doubling the wait, so this poll lies past the longest wait.
        let at = at + CERTIFICATE_RESEND_MAX_FRAMES;
        poll_sector_certificates(at, &member, &global, clock, &TestIdentity, publish).unwrap();
        let proving = File::open(path.join("proving")).unwrap();
        for _ in 0..1000 {
            if proving.try_lock().is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            recv.try_recv().is_err(),
            "LAST-LAYER-CACHE: a cached certificate proof that does not verify was sent"
        );
        assert!(
            !cache.exists(),
            "LAST-LAYER-CACHE-KEPT: a cached certificate proof that does not verify was kept"
        );
        gates(false);
    }
    /// A registered replica's sector whose last layer is torn on disk is
    /// labelled again when its seal fails: with its snapshot unchanged, the
    /// leaf is never encoded again, so the seal is where the damage shows.
    #[test]
    fn a_registered_sector_with_a_torn_last_layer_is_labelled_again() {
        use std::os::unix::fs::FileExt;
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let member = [47; 32];
        let app = [49; 32];
        let crdt = super::super::tests::test_crdt();
        let location = quil_hypergraph::Location {
            app_address: app,
            data_address: [1; 32],
        };
        crdt.add_vertex(&location, b"served payload").unwrap();
        crdt.commit(1).unwrap();
        let capture =
            |epoch| capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        let snap = capture(1502);
        let prefix = &snap.prefixes[0];
        prewarm_sectors(&snap, store, &member).unwrap();
        let leaf = quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix);
        let exact = snap.node_count(prefix).unwrap();
        let (path, id, n) = reserve(store, &member, &leaf, 1502, exact).unwrap();
        let mut sector = Sector::load(path.clone()).unwrap().unwrap();
        sector.certified = true;
        sector.save().unwrap();
        store.release_certified_sector(1502, &member, &id);
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        encode_leaf(&snap, &member, prefix, &replicas, Some(store), &|| false).unwrap();
        // The registered sector's last layer torn, its length unchanged.
        let last = path.join("last");
        let whole = fs::read(&last).unwrap();
        let file = OpenOptions::new().write(true).open(&last).unwrap();
        let torn = (n - n / 2) as usize * 32;
        file.write_all_at(&vec![0u8; torn], n / 2 * 32).unwrap();
        drop(file);
        let slot = quil_types::consensus::StorageSeatSlot {
            epoch: 1502,
            leaves: vec![prefix.clone()],
            registered_at: 1502 * quil_types::consensus::epoch_length_frames(),
            sealed_at: None,
            frames: 0,
            accumulator: [0; 32],
            chained: Vec::new(),
            open: true,
        };
        let output = vec![9; 516];
        let prepared = once_repaired(&member, &path, || {
            prepare(&replicas, &member, &app, 1500, &slot, &output, &snap)
        });
        assert!(
            prepared.is_ok() && fs::read(&last).unwrap() == whole,
            "LAST-LAYER-SERVE: a registered sector's torn last layer was not labelled again"
        );
        gates(false);
    }
    /// A certified sector holding the one leaf of `app`'s data, set up at
    /// epoch 1500: the data, the leaf's prefix, and the sector's directory,
    /// id and nodes.
    fn certified_leaf(
        store: &LabelStore,
        member: &[u8; 32],
        app: [u8; 32],
    ) -> (
        Arc<quil_hypergraph::HypergraphCrdt>,
        Vec<u32>,
        PathBuf,
        [u8; 32],
        u64,
    ) {
        let crdt = super::super::tests::test_crdt();
        let location = quil_hypergraph::Location {
            app_address: app,
            data_address: [1; 32],
        };
        crdt.add_vertex(&location, b"repaired payload").unwrap();
        crdt.commit(1).unwrap();
        let snap = capture_at(&crdt, &app, 1500, &[current_source(&crdt, &app, 1500)]).unwrap();
        let prefix = snap.prefixes[0].clone();
        prewarm_sectors(&snap, store, member).unwrap();
        let leaf = quil_execution::global_intrinsic::leaf_id_bytes(&app, &prefix);
        let exact = snap.node_count(&prefix).unwrap();
        let (path, id, n) = reserve(store, member, &leaf, 1500, exact).unwrap();
        let mut sector = Sector::load(path.clone()).unwrap().unwrap();
        sector.certified = true;
        sector.save().unwrap();
        store.release_certified_sector(1500, member, &id);
        (crdt, prefix, path, id, n)
    }
    /// `attempt`, and again once the repair its failure starts of the sector
    /// in `dir` ended. A sector is repaired once an epoch at most, so what
    /// the second one gives is the repair's result.
    fn once_repaired<T>(member: &[u8], dir: &Path, attempt: impl Fn() -> Result<T>) -> Result<T> {
        attempt().or_else(|_| {
            let sector = Sector::load(dir.to_owned()).unwrap().unwrap().cert.sector;
            super::super::tests::lanes_end(&[&sector_lane(member, &sector)]);
            attempt()
        })
    }
    /// The second half of a sector's last layer zeroed, its length
    /// unchanged, as a damaged disk leaves it: the whole layer's bytes.
    fn tear_last(path: &Path, n: u64) -> Vec<u8> {
        use std::os::unix::fs::FileExt;
        let last = path.join("last");
        let whole = fs::read(&last).unwrap();
        let file = OpenOptions::new().write(true).open(&last).unwrap();
        let torn = (n - n / 2) as usize * 32;
        file.write_all_at(&vec![0u8; torn], n / 2 * 32).unwrap();
        whole
    }
    /// A sector whose labels, made again, do not match its certificate, as
    /// a damaged certificate file leaves it, is labelled again once and
    /// then given up: no later epoch labels it again, and its leaf goes to
    /// another sector.
    #[test]
    fn a_sector_whose_repair_cannot_match_its_certificate_is_given_up() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let (member, app) = ([51; 32], [57; 32]);
        let (crdt, prefix, path, id, _) = certified_leaf(&store, &member, app);
        // The certificate's labels damaged, the file still read whole.
        let mut sector = Sector::load(path.clone()).unwrap().unwrap();
        sector.cert.labels = sector.cert.columns;
        sector.save().unwrap();
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let lane = sector_lane(&member, &id);
        let encode = |epoch| {
            let snap =
                capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
            let encoded = encode_leaf(&snap, &member, &prefix, &replicas, Some(&store), &|| false);
            super::super::tests::lanes_end(&[&lane]);
            encoded
        };
        let _ = encode(1500);
        let _ = encode(1501);
        let leaf = quil_execution::global_intrinsic::leaf_id_bytes(&app, &prefix);
        let snap = capture_at(&crdt, &app, 1501, &[current_source(&crdt, &app, 1501)]).unwrap();
        let exact = snap.node_count(&prefix).unwrap();
        let (_, again, _) = reserve(&store, &member, &leaf, 1501, exact).unwrap();
        assert!(
            again != id && !path.join("repair-1501").exists(),
            "LAST-LAYER-GIVE-UP: a sector whose repair cannot match its certificate was \
             labelled again or kept its leaf"
        );
        gates(false);
    }
    /// A sector queues at most one repair: a repair running longer than an
    /// epoch queues none behind it each epoch.
    #[test]
    fn a_sector_queues_at_most_one_repair() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let (member, app) = ([53; 32], [59; 32]);
        let (crdt, prefix, path, id, n) = certified_leaf(&store, &member, app);
        let whole = tear_last(&path, n);
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        // A job running on the sector's lane through three epochs, as a long
        // repair runs.
        let lane = sector_lane(&member, &id);
        let (release, running) = std::sync::mpsc::channel::<()>();
        crate::storage_jobs::spawn(&lane, "long repair", move || {
            let _ = running.recv();
            Ok(())
        });
        for epoch in 1500..1503 {
            let snap =
                capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
            let _ = encode_leaf(&snap, &member, &prefix, &replicas, Some(&store), &|| false);
        }
        let queued = crate::storage_jobs::queued_in_lane(&lane);
        release.send(()).unwrap();
        super::super::tests::lanes_end(&[&lane]);
        assert_eq!(
            queued, 1,
            "LAST-LAYER-QUEUE: a sector queued other than one repair over three epochs"
        );
        assert_eq!(fs::read(path.join("last")).unwrap(), whole);
        gates(false);
    }
    /// A repair that finds its sector's last layer whole when it starts, as
    /// a repair before it leaves it, labels nothing again.
    #[test]
    fn a_repair_of_a_whole_last_layer_labels_nothing() {
        use std::os::unix::fs::MetadataExt;
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let (member, app) = ([55; 32], [61; 32]);
        let (crdt, prefix, path, id, n) = certified_leaf(&store, &member, app);
        let whole = tear_last(&path, n);
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let lane = sector_lane(&member, &id);
        let (release, running) = std::sync::mpsc::channel::<()>();
        crate::storage_jobs::spawn(&lane, "earlier repair", move || {
            let _ = running.recv();
            Ok(())
        });
        let snap = capture_at(&crdt, &app, 1500, &[current_source(&crdt, &app, 1500)]).unwrap();
        let _ = encode_leaf(&snap, &member, &prefix, &replicas, Some(&store), &|| false);
        let queued = crate::storage_jobs::queued_in_lane(&lane);
        // The layer made whole while the repair waits, as the repair before
        // it leaves it.
        let last = path.join("last");
        fs::write(&last, whole).unwrap();
        let inode = fs::metadata(&last).unwrap().ino();
        release.send(()).unwrap();
        super::super::tests::lanes_end(&[&lane]);
        assert_eq!(
            queued, 1,
            "LAST-LAYER-REPAIR: a torn last layer queued no repair"
        );
        assert_eq!(
            fs::metadata(&last).unwrap().ino(),
            inode,
            "LAST-LAYER-AGAIN: a repair labelled a sector whose last layer was whole again"
        );
        gates(false);
    }
    /// A poll is not skipped for a last-polled frame past every frame known,
    /// as a damaged file leaves it: the sector still precommits.
    #[test]
    fn a_sector_precommits_past_a_damaged_last_poll() {
        use quil_execution::global_intrinsic::materialize;
        use quil_execution::{
            global_schema::GLOBAL_INTRINSIC_ADDRESS,
            hypergraph_state::{vertex_adds_discriminator, HypergraphState},
        };
        use quil_types::crypto::Signer;
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let member = materialize::prover_address_from_pubkey(TestIdentity.public_key()).unwrap();
        let global = super::super::tests::test_crdt();
        let frame = 1499 * quil_types::consensus::epoch_length_frames() + 20;
        let state = HypergraphState::new(global.clone());
        let tree = materialize::create_prover_vertex_tree(TestIdentity.public_key(), 1).unwrap();
        state
            .set(
                &GLOBAL_INTRINSIC_ADDRESS,
                &member,
                &vertex_adds_discriminator().unwrap(),
                frame,
                quil_execution::prover_registry::vertex_tree_to_blob(&tree),
            )
            .unwrap();
        state.commit().unwrap();
        global.commit(frame).unwrap();
        let (path, id, n) = reserve(store, &member, b"damaged last poll", 1500, 100).unwrap();
        initialize(store, &member, 1500, path, id, n, &|| false).unwrap();
        // A last-polled frame far past every frame, as a damaged file
        // leaves it.
        fs::write(
            home(store, &member).join("last-poll"),
            u64::MAX.to_be_bytes(),
        )
        .unwrap();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (send, recv) = std::sync::mpsc::channel();
        let publish: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |bytes| {
            send.send(bytes).unwrap();
        });
        poll_sector_certificates(frame + 1, &member, &global, clock, &TestIdentity, publish)
            .unwrap();
        assert!(
            recv.try_recv().is_ok(),
            "LAST-LAYER-FUTURE: a damaged last-polled frame stopped the sector's precommit"
        );
        gates(false);
    }
    /// Each sector's checks of its last layer against its certificate
    /// (`Sector::last_matches`), by directory.
    static LAST_CHECKS: Mutex<std::collections::BTreeMap<PathBuf, usize>> =
        Mutex::new(std::collections::BTreeMap::new());
    pub(super) fn count_last_check(dir: &Path) {
        *LAST_CHECKS
            .lock()
            .unwrap()
            .entry(dir.to_owned())
            .or_default() += 1;
    }
    fn last_checks(dir: &Path) -> usize {
        LAST_CHECKS.lock().unwrap().get(dir).copied().unwrap_or(0)
    }
    /// Each sector's certificate proofs made without labels kept, by
    /// directory.
    static UNKEPT_PROOFS: Mutex<std::collections::BTreeMap<PathBuf, usize>> =
        Mutex::new(std::collections::BTreeMap::new());
    pub(super) fn count_unkept_proof(dir: &Path) {
        *UNKEPT_PROOFS
            .lock()
            .unwrap()
            .entry(dir.to_owned())
            .or_default() += 1;
    }
    fn unkept_proofs(dir: &Path) -> usize {
        UNKEPT_PROOFS.lock().unwrap().get(dir).copied().unwrap_or(0)
    }
    /// Each reserved sector's setups begun ([`resume_reserved_sector`]), by
    /// directory.
    static RESUMES: Mutex<std::collections::BTreeMap<PathBuf, usize>> =
        Mutex::new(std::collections::BTreeMap::new());
    pub(super) fn count_resume(dir: &Path) {
        *RESUMES.lock().unwrap().entry(dir.to_owned()).or_default() += 1;
    }
    fn resumes(dir: &Path) -> usize {
        RESUMES.lock().unwrap().get(dir).copied().unwrap_or(0)
    }
    /// Each read of a sector's last layer (`Sector::last`), by directory:
    /// the bytes this process held reserved as it began.
    static LAST_READS: Mutex<std::collections::BTreeMap<PathBuf, Vec<u64>>> =
        Mutex::new(std::collections::BTreeMap::new());
    pub(super) fn count_last_read(dir: &Path) {
        LAST_READS
            .lock()
            .unwrap()
            .entry(dir.to_owned())
            .or_default()
            .push(crate::storage_jobs::held_bytes());
    }
    fn last_reads(dir: &Path) -> Vec<u64> {
        LAST_READS
            .lock()
            .unwrap()
            .get(dir)
            .cloned()
            .unwrap_or_default()
    }
    /// A certified sector set up at epoch 1502, the one leaf of `app`'s data
    /// encoded into it, and the seat slot that seals the leaf: the
    /// snapshot, the slot, the replicas, and the sector's directory and
    /// nodes.
    fn registered_leaf(
        store: &LabelStore,
        member: &[u8; 32],
        app: [u8; 32],
    ) -> (
        Captured,
        quil_types::consensus::StorageSeatSlot,
        ReplicaStore,
        PathBuf,
        u64,
    ) {
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let (snap, slot, path, n) = registered_leaf_in(&replicas, store, member, app);
        (snap, slot, replicas, path, n)
    }
    /// A seat of `member` on `app` registered for epoch 1502 in a label
    /// store installed at `dir`, its snapshot kept for its seal and its
    /// sector's cap on disk damaged: its replicas' store, its slot, and the
    /// sector's directory.
    pub(crate) fn damaged_cap_seat(
        dir: &Path,
        member: &[u8; 32],
        app: [u8; 32],
    ) -> (
        Arc<quil_store::RocksDb>,
        quil_types::consensus::StorageSeatSlot,
        PathBuf,
    ) {
        crate::storage_labels::install_with_space(
            dir.to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let replicas = ReplicaStore::new(db.clone());
        let (snap, slot, path, _) = registered_leaf_in(&replicas, store, member, app);
        super::super::keep(Arc::new(snap));
        fs::write(path.join("cap"), b"torn").unwrap();
        (db, slot, path)
    }
    /// [`registered_leaf`], its replicas stored in `replicas`.
    fn registered_leaf_in(
        replicas: &ReplicaStore,
        store: &LabelStore,
        member: &[u8; 32],
        app: [u8; 32],
    ) -> (
        Captured,
        quil_types::consensus::StorageSeatSlot,
        PathBuf,
        u64,
    ) {
        let crdt = super::super::tests::test_crdt();
        let location = quil_hypergraph::Location {
            app_address: app,
            data_address: [1; 32],
        };
        crdt.add_vertex(&location, b"served payload").unwrap();
        crdt.commit(1).unwrap();
        let snap = capture_at(&crdt, &app, 1502, &[current_source(&crdt, &app, 1502)]).unwrap();
        let prefix = snap.prefixes[0].clone();
        prewarm_sectors(&snap, store, member).unwrap();
        let leaf = quil_execution::global_intrinsic::leaf_id_bytes(&app, &prefix);
        let exact = snap.node_count(&prefix).unwrap();
        let (path, id, n) = reserve(store, member, &leaf, 1502, exact).unwrap();
        let mut sector = Sector::load(path.clone()).unwrap().unwrap();
        sector.certified = true;
        sector.save().unwrap();
        store.release_certified_sector(1502, member, &id);
        encode_leaf(&snap, member, &prefix, replicas, Some(store), &|| false).unwrap();
        let slot = quil_types::consensus::StorageSeatSlot {
            epoch: 1502,
            leaves: vec![prefix],
            registered_at: 1502 * quil_types::consensus::epoch_length_frames(),
            sealed_at: None,
            frames: 0,
            accumulator: [0; 32],
            chained: Vec::new(),
            open: true,
        };
        (snap, slot, path, n)
    }
    /// A registered replica whose sector's repair was given up
    /// (`Sector::given_up`) marks no repair when its seal fails, nor warns
    /// that one starts: the sector is never labelled again, and its leaves
    /// go to another.
    #[test]
    fn a_failing_seal_of_a_given_up_sector_marks_no_repair() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let (member, app) = ([65; 32], [67; 32]);
        let (snap, slot, replicas, path, n) = registered_leaf(store, &member, app);
        tear_last(&path, n);
        // Given up, as a repair whose labels differ from the certificate
        // leaves it.
        let sector = Sector::load(path.clone()).unwrap().unwrap();
        fs::write(path.join("repair-failed"), sector.cert.to_bytes()).unwrap();
        let prepared = prepare(&replicas, &member, &app, 1500, &slot, &[9u8; 516], &snap);
        assert!(prepared.is_err(), "a torn last layer fails the seal");
        assert!(
            !path.join("repair-1502").exists(),
            "LAST-LAYER-SEAL-GIVE-UP: a failing seal of a given-up sector marked a repair"
        );
        gates(false);
    }
    /// A failing seal checks its sector's last layer against the
    /// certificate only while no repair is marked this epoch: each failing
    /// leaf of the sector would read the layer again, 32 bytes a node,
    /// outside any reservation.
    #[test]
    fn a_failing_seal_reads_no_last_layer_once_a_repair_is_marked() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let (member, app) = ([69; 32], [71; 32]);
        let (snap, slot, replicas, path, n) = registered_leaf(store, &member, app);
        tear_last(&path, n);
        // A repair marked this epoch, as an earlier failing seal leaves it.
        fs::write(path.join("repair-1502"), b"").unwrap();
        let prepared = prepare(&replicas, &member, &app, 1500, &slot, &[9u8; 516], &snap);
        assert!(prepared.is_err(), "a torn last layer fails the seal");
        assert_eq!(
            last_checks(&path),
            0,
            "LAST-LAYER-MARKED-READ: a failing seal read its sector's last layer though its \
             repair was marked this epoch"
        );
        gates(false);
    }
    /// A failing seal reads no last layer to rewrite its sector's damaged
    /// cap from once a repair is marked this epoch, nor for a sector given
    /// up: each failing leaf would read the layer again, up to 2 GiB.
    #[test]
    fn a_damaged_cap_reads_no_last_layer_once_a_repair_is_marked_or_given_up() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let (member, app) = ([83; 32], [85; 32]);
        let (snap, slot, replicas, path, n) = registered_leaf(store, &member, app);
        tear_last(&path, n);
        fs::write(path.join("cap"), b"torn").unwrap();
        let before = last_reads(&path).len();
        // A repair marked this epoch, as an earlier failing seal leaves it.
        fs::write(path.join("repair-1502"), b"").unwrap();
        let marked = prepare(&replicas, &member, &app, 1500, &slot, &[9u8; 516], &snap);
        let read_marked = last_reads(&path).len() - before;
        // Given up, as a repair whose labels differ from the certificate
        // leaves it.
        fs::remove_file(path.join("repair-1502")).unwrap();
        let sector = Sector::load(path.clone()).unwrap().unwrap();
        fs::write(path.join("repair-failed"), sector.cert.to_bytes()).unwrap();
        let given_up = prepare(&replicas, &member, &app, 1500, &slot, &[9u8; 516], &snap);
        let read_given_up = last_reads(&path).len() - before - read_marked;
        assert_eq!(
            (read_marked, read_given_up),
            (0, 0),
            "LAST-LAYER-CAP-READ: a failing seal read its sector's last layer for a damaged cap \
             though its repair was marked, or the sector given up"
        );
        assert!(
            marked.is_err() && given_up.is_err(),
            "a damaged cap over a torn last layer fails the seal"
        );
        gates(false);
    }
    /// A damaged cap is rewritten from a last layer read under a
    /// reservation of its size: up to 2 GiB, read outside any, it would
    /// take memory every other storage job waits for.
    #[test]
    fn a_damaged_cap_reads_its_last_layer_under_a_reservation() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let (member, app) = ([87; 32], [89; 32]);
        let (_, _, _, path, n) = registered_leaf(store, &member, app);
        let cap = fs::read(path.join("cap")).unwrap();
        fs::write(path.join("cap"), b"torn").unwrap();
        let sector = Sector::load(path.clone()).unwrap().unwrap();
        let (before, held) = (last_reads(&path).len(), crate::storage_jobs::held_bytes());
        let rewritten = cap_or_repair(store, &member, 1502, &sector);
        let reads = last_reads(&path)[before..].to_vec();
        assert!(
            reads.len() == 1 && reads[0] >= held + n * 32,
            "LAST-LAYER-CAP-RESERVED: a damaged cap's last layer was read holding {reads:?} \
             bytes reserved, not {held} and its {} bytes",
            n * 32
        );
        assert!(
            rewritten.is_ok() && fs::read(path.join("cap")).unwrap() == cap,
            "a whole last layer rewrites a damaged cap"
        );
        gates(false);
    }
    /// Hold the node's storage memory, none of it available, so that work
    /// due now waits for it.
    fn hold_memory() -> crate::storage_jobs::Reservation {
        crate::storage_jobs::set_available_for_test(Some(1 << 20));
        crate::storage_jobs::reserve(u64::MAX / 4)
    }
    /// The first frame of epoch `epoch`.
    fn starts(epoch: u64) -> u64 {
        epoch * quil_types::consensus::epoch_length_frames()
    }
    /// The leaves of a seal's part, waiting for memory side by side, stop at
    /// the first frame GLOBAL refuses the seal, not one before, and warn
    /// once for their job: they held the seat's lane until memory was free.
    #[test]
    fn a_seals_leaves_give_up_memory_as_its_window_closes() {
        gates(true);
        crate::storage_jobs::set_job_slots_for_test(4);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let (member, app) = ([91; 32], [93; 32]);
        let (snap, mut slot, replicas, _, _) = registered_leaf(store, &member, app);
        // Two leaves.
        slot.leaves.push(slot.leaves[0].clone());
        let logs = crate::outage::test_logs::CapturedLogs::default();
        logs.install_for_process();
        crate::storage_snapshot::note_global_frame(starts(1501) + 20);
        let held = hold_memory();
        let (send, prepared) = std::sync::mpsc::channel();
        let lane = b"seal leaves lane";
        crate::storage_jobs::spawn(lane, "epoch proof part", move || {
            let part = prepare(&replicas, &member, &app, 1500, &slot, &[9u8; 516], &snap);
            let _ = send.send(part.map(|_| ()).map_err(|error| error.to_string()));
            Ok(())
        });
        let admission = crate::storage_jobs::admission();
        // The memory's holder and both leaves.
        assert!(admission.waits_of_for_tests(3), "setup: the leaves wait");
        let waits =
            || admission.still_waits_for_tests(&|| crate::storage_jobs::lane_state(lane).is_none());
        crate::storage_snapshot::note_global_frame(starts(1502) - 1);
        assert!(
            waits(),
            "SEAL-LEAF-EARLY: a seal's leaves do not wait for memory at its window's last frame"
        );
        crate::storage_snapshot::note_global_frame(starts(1502));
        assert!(
            !waits(),
            "SEAL-LEAF-KEPT: a seal's leaf still waits for memory after its window closed"
        );
        let error = prepared.recv().unwrap().expect_err("it had no memory");
        assert!(
            crate::storage_epoch_batch::names_window_closed(&error),
            "{error}"
        );
        let lines = logs.lines_with(super::super::tests::WAIT_ENDED);
        assert!(
            lines.len() == 1
                && lines[0].contains(&format!(" lane=\"{}\"", hex::encode(lane)))
                && lines[0].contains(" label=\"epoch proof part\""),
            "SEAL-LEAF-WARNED: two leaves of one job, a line each, or no job named: {lines:?}"
        );
        drop(held);
        gates(false);
    }
    /// Reading a damaged cap's last layer stops waiting for memory at the
    /// first frame GLOBAL refuses the seal, not one before, and starts no
    /// repair: the layer was not read, so it is not known to be damaged.
    #[test]
    fn a_damaged_cap_gives_up_memory_as_its_seals_window_closes_and_starts_no_repair() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let (member, app) = ([95; 32], [97; 32]);
        let (_, _, _, path, _) = registered_leaf(store, &member, app);
        fs::write(path.join("cap"), b"torn").unwrap();
        let sector = Sector::load(path.clone()).unwrap().unwrap();
        crate::storage_snapshot::note_global_frame(starts(1501) + 20);
        let held = hold_memory();
        let cap = std::thread::spawn(move || {
            gates(true);
            cap_or_repair(store, &member, 1502, &sector).is_ok()
        });
        let waits =
            || crate::storage_jobs::admission().still_waits_for_tests(&|| cap.is_finished());
        crate::storage_snapshot::note_global_frame(starts(1502) - 1);
        assert!(
            waits(),
            "CAP-EARLY: a cap's rebuild does not wait for memory at its seal's last frame"
        );
        crate::storage_snapshot::note_global_frame(starts(1502));
        assert!(
            !waits(),
            "CAP-KEPT: a cap's rebuild still waits for memory after its seal's window closed"
        );
        assert!(!cap.join().unwrap(), "the damaged cap is an error");
        assert!(
            !path.join("repair-1502").exists(),
            "CAP-REPAIR: a rebuild that gave up waiting for memory started a repair of its sector"
        );
        drop(held);
        gates(false);
    }
    /// A sector's certificate proof stops waiting for memory at the first
    /// frame GLOBAL refuses it, not one before, and leaves its lane, its
    /// `proving` lock and the sector's turn free: held, no later poll could
    /// prove the sector for its next target.
    #[test]
    fn a_certificate_proof_gives_up_memory_as_global_refuses_it() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(dir.path().to_owned(), full_disk());
        let mut pending = unkept_pending(b"certificate without memory", |_| {});
        let at = pending.sector.dir.clone();
        let lane = sector_lane(&pending.member, &pending.sector.cert.sector);
        let logs = crate::outage::test_logs::CapturedLogs::default();
        logs.install_for_process();
        crate::storage_snapshot::note_global_frame(pending.at);
        let held = hold_memory();
        pending.poll_only();
        let waits = || {
            crate::storage_jobs::admission()
                .still_waits_for_tests(&|| crate::storage_jobs::lane_state(&lane).is_none())
        };
        assert!(waits(), "setup: the proof waits for memory");
        let proving = || File::open(at.join("proving")).unwrap().try_lock().is_ok();
        assert!(!proving(), "setup: the waiting proof holds its lock");
        // Its target is epoch 1500, taken until two epochs past it end.
        crate::storage_snapshot::note_global_frame(starts(1503) - 1);
        assert!(
            waits(),
            "CERTIFICATE-EARLY: a certificate proof does not wait for memory at the last frame \
             GLOBAL takes it"
        );
        crate::storage_snapshot::note_global_frame(starts(1503));
        assert!(
            !waits(),
            "CERTIFICATE-KEPT: a certificate proof still waits for memory after GLOBAL refuses it"
        );
        assert!(
            proving(),
            "a proof that gave up waiting for memory left its lock held"
        );
        let store = crate::storage_labels::installed().unwrap();
        let prove = SetupFor::Prove(&pending.sector);
        assert!(
            setup_turn(store, &at, prove, 1499).unwrap().is_some(),
            "CERTIFICATE-TURN: a proof that gave up waiting for memory spent its sector's turn"
        );
        assert!(pending.sent.try_recv().is_err(), "nothing was proven");
        let lines = logs.lines_with(super::super::tests::WAIT_ENDED);
        assert!(
            lines.len() == 1
                && lines[0].contains(&format!(" epoch=1500 window_end={} ", starts(1503)))
                && lines[0].contains(" label=\"sector certificate\""),
            "{lines:?}"
        );
        drop(held);
        gates(false);
    }
    /// An uncertified sector whose certificate on disk differs from the one
    /// its labels, made again, give, as a sector set up from torn kept
    /// labels leaves it, takes the certificate they give: GLOBAL holds the
    /// old one only as a pending precommit, so its target and cached proof
    /// are dropped and it precommits anew. Refused, it was labelled again at
    /// every poll, with no end.
    #[test]
    fn an_uncertified_sector_takes_the_certificate_its_labels_give() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let member = [73; 32];
        let (path, id, n) = reserve(&store, &member, b"certified anew", 1500, 100).unwrap();
        let whole = initialize(&store, &member, 1500, path.clone(), id, n, &|| false).unwrap();
        // Its certificate committed to other labels, its target and a proof
        // made for them on disk.
        let mut torn = Sector::load(path.clone()).unwrap().unwrap();
        torn.cert.labels = torn.cert.columns;
        torn.save().unwrap();
        fs::write(path.join("capacity-target"), 1501u64.to_be_bytes()).unwrap();
        fs::write(path.join("proof-1501-7"), b"proof").unwrap();
        // Its kept labels removed, as a proof's check of them removes them.
        store.discard_damaged(1500, &member, &id, n);
        let again = initialize(&store, &member, 1500, path.clone(), id, n, &|| false);
        let saved = Sector::load(path.clone()).unwrap().unwrap();
        assert!(
            again.is_ok_and(|sector| sector.cert == whole.cert)
                && saved.cert == whole.cert
                && !saved.certified
                && !path.join("capacity-target").exists()
                && !path.join("proof-1501-7").exists(),
            "LAST-LAYER-RECERTIFY: an uncertified sector kept a certificate its labels do not \
             give"
        );
        gates(false);
    }
    /// A damaged precommit target is reported once an epoch a sector,
    /// however many polls find it: engines whose frames lie far apart may
    /// each find the other's target past their next epoch.
    #[test]
    fn a_damaged_precommit_target_is_reported_once_an_epoch() {
        use quil_execution::global_intrinsic::materialize;
        use quil_execution::{
            global_schema::GLOBAL_INTRINSIC_ADDRESS,
            hypergraph_state::{vertex_adds_discriminator, HypergraphState},
        };
        use quil_types::crypto::Signer;
        let logs = super::super::tests::capture_logs();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let member = materialize::prover_address_from_pubkey(TestIdentity.public_key()).unwrap();
        let global = super::super::tests::test_crdt();
        let frame = 1499 * quil_types::consensus::epoch_length_frames() + 20;
        let state = HypergraphState::new(global.clone());
        let tree = materialize::create_prover_vertex_tree(TestIdentity.public_key(), 1).unwrap();
        state
            .set(
                &GLOBAL_INTRINSIC_ADDRESS,
                &member,
                &vertex_adds_discriminator().unwrap(),
                frame,
                quil_execution::prover_registry::vertex_tree_to_blob(&tree),
            )
            .unwrap();
        state.commit().unwrap();
        global.commit(frame).unwrap();
        let (path, id, n) = reserve(store, &member, b"reported target", 1500, 100).unwrap();
        initialize(store, &member, 1500, path.clone(), id, n, &|| false).unwrap();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let publish: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(|_| {});
        // A target far past the next epoch at each of two polls in one
        // epoch.
        for at in [frame + 1, frame + 2] {
            fs::write(path.join("capacity-target"), 1_000_000u64.to_be_bytes()).unwrap();
            poll_sector_certificates(
                at,
                &member,
                &global,
                clock.clone(),
                &TestIdentity,
                publish.clone(),
            )
            .unwrap();
        }
        let logged = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
        let reports = logged
            .matches("precommit target on disk is past the next epoch")
            .count();
        assert_eq!(
            reports, 1,
            "LAST-LAYER-TARGET-WARN: a damaged precommit target was reported {reports} times \
             in an epoch, not once"
        );
        gates(false);
    }
    /// A GLOBAL where this member is registered at a frame in epoch 1499:
    /// the GLOBAL, the member and the frame.
    fn registered_member() -> (Arc<HypergraphCrdt>, [u8; 32], u64) {
        use quil_execution::global_intrinsic::materialize;
        use quil_execution::{
            global_schema::GLOBAL_INTRINSIC_ADDRESS,
            hypergraph_state::{vertex_adds_discriminator, HypergraphState},
        };
        use quil_types::crypto::Signer;
        let member = member_address();
        let global = super::super::tests::test_crdt();
        let frame = 1499 * quil_types::consensus::epoch_length_frames() + 20;
        let state = HypergraphState::new(global.clone());
        let tree = materialize::create_prover_vertex_tree(TestIdentity.public_key(), 1).unwrap();
        state
            .set(
                &GLOBAL_INTRINSIC_ADDRESS,
                &member,
                &vertex_adds_discriminator().unwrap(),
                frame,
                quil_execution::prover_registry::vertex_tree_to_blob(&tree),
            )
            .unwrap();
        state.commit().unwrap();
        global.commit(frame).unwrap();
        (global, member, frame)
    }
    /// A GLOBAL where this member is registered at `frame`, in epoch 1499,
    /// and a sector of the installed store set up for epoch 1500 that has
    /// not precommitted: the GLOBAL, the member, the sector and `frame`.
    fn unprecommitted_sector(label: &[u8]) -> (Arc<HypergraphCrdt>, [u8; 32], Sector, u64) {
        let store = crate::storage_labels::installed().unwrap();
        let (global, member, frame) = registered_member();
        let (path, id, n) = reserve(store, &member, label, 1500, 100).unwrap();
        let sector = initialize(store, &member, 1500, path, id, n, &|| false).unwrap();
        (global, member, sector, frame)
    }
    /// Commit at `frame` this member's precommit of `certificate` for
    /// `epoch`, as GLOBAL takes it.
    fn commit_precommit(
        global: &Arc<HypergraphCrdt>,
        member: &[u8; 32],
        certificate: sector::Certificate,
        epoch: u64,
        frame: u64,
    ) {
        use quil_execution::global_intrinsic::persistent_storage as protocol;
        use quil_execution::hypergraph_state::HypergraphState;
        use quil_types::crypto::Signer;
        let mut message = protocol::CapacityMessage {
            member: *member,
            epoch,
            certificate,
            signed_at: frame,
            signature: Vec::new(),
            proof: Vec::new(),
        };
        message.signature = TestIdentity
            .sign_with_domain(
                &message.signing_message(),
                &protocol::capacity_domain().unwrap(),
            )
            .unwrap();
        let state = HypergraphState::new(global.clone());
        let records =
            protocol::check_capacity(frame, &message.envelope(), &state, &TestIdentity, &|_| {
                Err(unavailable("not known".into()))
            })
            .unwrap();
        assert_eq!(records.len(), 1, "GLOBAL takes the precommit");
        protocol::apply(&state, frame, &records).unwrap();
        state.commit().unwrap();
        global.commit(frame).unwrap();
    }
    /// How many of the precommits `sent` GLOBAL takes at `frame`.
    fn precommits_taken(global: &Arc<HypergraphCrdt>, frame: u64, sent: &[Vec<u8>]) -> usize {
        use quil_execution::global_intrinsic::persistent_storage as protocol;
        use quil_execution::global_intrinsic::storage_epoch_proof::StorageEpochProof;
        use quil_execution::hypergraph_state::HypergraphState;
        let state = HypergraphState::new(global.clone());
        sent.iter()
            .filter(|bytes| {
                let precommit = StorageEpochProof::from_canonical_bytes(bytes).unwrap();
                protocol::check_capacity(frame, &precommit, &state, &TestIdentity, &|_| {
                    Err(unavailable("not known".into()))
                })
                .is_ok_and(|records| records.len() == 1)
            })
            .count()
    }
    /// The node's publish callback, as the poll takes it.
    type Publish = Arc<dyn Fn(Vec<u8>) + Send + Sync>;
    /// A publish that sends each message to the receiver.
    fn published() -> (Publish, std::sync::mpsc::Receiver<Vec<u8>>) {
        let (send, recv) = std::sync::mpsc::channel();
        let publish: Publish = Arc::new(move |bytes| {
            send.send(bytes).unwrap();
        });
        (publish, recv)
    }
    /// An uncertified sector given the certificate its labels give, while
    /// its old certificate's precommit holds its GLOBAL slot, waits and
    /// sends nothing: GLOBAL refuses another precommit in the slot until
    /// that one's epoch has passed by two. Then it precommits, and GLOBAL
    /// takes it. It signed and sent a precommit GLOBAL refused at every
    /// frame, for two or three epochs.
    #[test]
    fn a_sector_given_a_new_certificate_waits_for_its_precommit_slot() {
        let logs = super::super::tests::capture_logs();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let (global, member, sector, frame) = unprecommitted_sector(b"certified anew");
        // Its old certificate's precommit, for the next epoch, holds the
        // slot, as a sector set up from torn kept labels leaves it.
        let mut old = sector.cert;
        old.labels = old.columns;
        commit_precommit(&global, &member, old, 1500, frame + 1);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (publish, recv) = published();
        for at in [frame + 2, frame + 3] {
            poll_sector_certificates(
                at,
                &member,
                &global,
                clock.clone(),
                &TestIdentity,
                publish.clone(),
            )
            .unwrap();
        }
        let sent: Vec<_> = recv.try_iter().collect();
        assert!(
            sent.is_empty(),
            "LAST-LAYER-SLOT-SENT: a sector sent {} precommits while another held its GLOBAL \
             slot; GLOBAL takes {} of them",
            sent.len(),
            precommits_taken(&global, frame + 3, &sent)
        );
        let logged = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
        let notes = logged.matches("a sector's precommit waits").count();
        assert_eq!(
            notes, 1,
            "LAST-LAYER-SLOT-NOTE: a sector's wait for its precommit slot was noted {notes} \
             times, not once"
        );
        let after = 1503 * quil_types::consensus::epoch_length_frames() + 2;
        poll_sector_certificates(after, &member, &global, clock, &TestIdentity, publish).unwrap();
        let sent: Vec<_> = recv.try_iter().collect();
        assert!(
            sent.len() == 1 && precommits_taken(&global, after, &sent) == 1,
            "a sector whose precommit slot freed did not precommit, or GLOBAL refused it"
        );
        gates(false);
    }
    /// A sector whose GLOBAL precommit slot another of this member's
    /// sectors holds, their ids sharing their first byte mod 16, waits and
    /// sends nothing until that precommit's epoch has passed by two, or the
    /// epoch reaches its own target, which moves to the next epoch's slot.
    /// A wait found past that term, as only a gap of epochs in the polls
    /// leaves it, with the other's precommit in its new target's slot, is
    /// reported once for that precommit.
    #[test]
    fn a_sector_waits_for_a_precommit_slot_another_sector_holds() {
        let logs = super::super::tests::capture_logs();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let (global, member, sector, frame) = unprecommitted_sector(b"shared slot");
        let mut other = sector.cert;
        other.sector[31] ^= 1;
        commit_precommit(&global, &member, other, 1500, frame + 1);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (publish, recv) = published();
        let poll = |at: u64| {
            poll_sector_certificates(
                at,
                &member,
                &global,
                clock.clone(),
                &TestIdentity,
                publish.clone(),
            )
            .unwrap();
            recv.try_iter().collect::<Vec<_>>()
        };
        let sent = poll(frame + 2);
        assert!(
            sent.is_empty(),
            "LAST-LAYER-SLOT-SHARED: a sector sent {} precommits while another sector held its \
             GLOBAL slot; GLOBAL takes {} of them",
            sent.len(),
            precommits_taken(&global, frame + 2, &sent)
        );
        // Polled again only after the holder's term and its own target
        // have passed, it finds the other, never certified, holding its
        // new target's slot.
        let length = quil_types::consensus::epoch_length_frames();
        commit_precommit(&global, &member, other, 1504, 1503 * length + 1);
        let sent = poll(1503 * length + 2);
        assert!(
            sent.is_empty(),
            "LAST-LAYER-SLOT-SHARED: a sector sent {} precommits while another sector held its \
             GLOBAL slot again",
            sent.len()
        );
        let logged = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
        let overruns = logged.matches("has waited for its GLOBAL slot").count();
        assert_eq!(
            overruns, 1,
            "LAST-LAYER-SLOT-OVERRUN: a wait for a precommit slot past its holder's term was \
             reported {overruns} times, not once"
        );
        // Its target reached, it moves to the next epoch's free slot.
        let after = 1504 * length + 2;
        let sent = poll(after);
        assert!(
            sent.len() == 1 && precommits_taken(&global, after, &sent) == 1,
            "a sector whose precommit slot freed did not precommit, or GLOBAL refused it"
        );
        gates(false);
    }
    /// Commit at `frame` this member's certificate of a sector, as GLOBAL
    /// records it once it takes the sector's proof.
    fn commit_certificate(
        global: &Arc<HypergraphCrdt>,
        member: &[u8; 32],
        certificate: sector::Certificate,
        frame: u64,
    ) {
        use quil_execution::global_intrinsic::persistent_storage as protocol;
        use quil_execution::global_schema::{write_field, write_type, GLOBAL_INTRINSIC_ADDRESS};
        use quil_execution::hypergraph_state::{vertex_adds_discriminator, HypergraphState};
        use sha3::{Digest as _, Sha3_256};
        const CLASS: &str = "storage:PersistentSector";
        let mut tree = quil_tries::VectorCommitmentTree::new();
        write_type(&mut tree, CLASS).unwrap();
        let bytes = certificate.to_bytes();
        for (name, value) in [
            ("Member", member.as_slice()),
            ("Sector", certificate.sector.as_slice()),
            ("Certificate", bytes.as_slice()),
            ("Usage", b"".as_slice()),
        ] {
            write_field(&mut tree, CLASS, name, value).unwrap();
        }
        let address: [u8; 32] = Sha3_256::new()
            .chain_update(b"quil/sector-certificate/v1")
            .chain_update(member)
            .chain_update(certificate.sector)
            .finalize()
            .into();
        let state = HypergraphState::new(global.clone());
        state
            .set(
                &GLOBAL_INTRINSIC_ADDRESS,
                &address,
                &vertex_adds_discriminator().unwrap(),
                frame,
                quil_execution::prover_registry::vertex_tree_to_blob(&tree),
            )
            .unwrap();
        state.commit().unwrap();
        global.commit(frame).unwrap();
        let snapshot = global.capture_committed_snapshot().unwrap();
        let held = protocol::committed_certificate(snapshot.as_ref(), member, &certificate.sector);
        assert!(
            held.unwrap() == Some(certificate),
            "GLOBAL holds the certificate"
        );
    }
    /// In the capacity warmup every precommit targets the first persistent
    /// epoch, so one holding a sector's GLOBAL slot holds it until two
    /// epochs past that. A sector waiting behind it, as one given a new
    /// certificate does, notes the epoch its wait ends by, the first
    /// persistent epoch its own target moves on at, and reports no overrun
    /// within that term; then it precommits, and GLOBAL takes it.
    /// It warned at every epoch from the fifth, naming a cause that did not
    /// apply.
    #[test]
    fn a_sector_waits_out_its_precommit_slots_warmup_term_unreported() {
        let logs = super::super::tests::capture_logs();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let (global, member, sector, frame) = unprecommitted_sector(b"warmup slot");
        // Epoch 1499 lies in the warmup of a first persistent epoch 1510.
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1510));
        let mut old = sector.cert;
        old.labels = old.columns;
        commit_precommit(&global, &member, old, 1510, frame + 1);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (publish, recv) = published();
        let length = quil_types::consensus::epoch_length_frames();
        let mut sent = Vec::new();
        for at in std::iter::once(frame + 2).chain((1500..=1509).map(|epoch| epoch * length + 2)) {
            poll_sector_certificates(
                at,
                &member,
                &global,
                clock.clone(),
                &TestIdentity,
                publish.clone(),
            )
            .unwrap();
            sent.extend(recv.try_iter());
        }
        assert!(
            sent.is_empty(),
            "LAST-LAYER-SLOT-WARMUP: a sector sent {} precommits while another held its GLOBAL \
             slot",
            sent.len()
        );
        let logged = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
        let overruns = logged.matches("has waited for its GLOBAL slot").count();
        assert_eq!(
            overruns, 0,
            "LAST-LAYER-SLOT-TERM: a wait for a precommit slot within its holder's warmup term \
             was reported as overrun {overruns} times"
        );
        assert!(
            logged.contains("ends_by=1510"),
            "LAST-LAYER-SLOT-EXPECTED: a sector's wait for its precommit slot was not noted \
             with the epoch it ends by"
        );
        let after = 1510 * length + 2;
        poll_sector_certificates(after, &member, &global, clock, &TestIdentity, publish).unwrap();
        let sent: Vec<_> = recv.try_iter().collect();
        assert!(
            sent.len() == 1 && precommits_taken(&global, after, &sent) == 1,
            "a sector whose precommit slot freed did not precommit, or GLOBAL refused it"
        );
        gates(false);
    }
    /// A sector whose GLOBAL precommit slot holds the precommit of another
    /// of this member's sectors, one GLOBAL has certified, precommits at
    /// once, and GLOBAL takes it: a certified sector's precommit holds no
    /// slot.
    #[test]
    fn a_sector_precommits_into_a_slot_a_certified_sector_holds() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let (global, member, sector, frame) = unprecommitted_sector(b"certified holder");
        let mut other = sector.cert;
        other.sector[31] ^= 1;
        commit_precommit(&global, &member, other, 1500, frame + 1);
        commit_certificate(&global, &member, other, frame + 2);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (publish, recv) = published();
        poll_sector_certificates(frame + 3, &member, &global, clock, &TestIdentity, publish)
            .unwrap();
        let sent: Vec<_> = recv.try_iter().collect();
        assert!(
            sent.len() == 1 && precommits_taken(&global, frame + 3, &sent) == 1,
            "LAST-LAYER-SLOT-CERTIFIED: a sector sent {} precommits into a slot a certified \
             sector holds; GLOBAL takes {} of them",
            sent.len(),
            precommits_taken(&global, frame + 3, &sent)
        );
        gates(false);
    }
    /// A sector's wait for its GLOBAL precommit slot that ends other than
    /// by the slot freeing, here as the sector is certified, logs its end
    /// once and is dropped. It was kept with no end line, and a later wait
    /// took its start.
    #[test]
    fn a_slot_wait_ended_by_certification_logs_its_end_once() {
        let logs = super::super::tests::capture_logs();
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let (global, member, sector, frame) = unprecommitted_sector(b"certified waiter");
        let mut other = sector.cert;
        other.sector[31] ^= 1;
        commit_precommit(&global, &member, other, 1500, frame + 1);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (publish, recv) = published();
        let poll = |at: u64| {
            poll_sector_certificates(
                at,
                &member,
                &global,
                clock.clone(),
                &TestIdentity,
                publish.clone(),
            )
            .unwrap();
            recv.try_iter().collect::<Vec<_>>()
        };
        let sent = poll(frame + 2);
        assert!(
            sent.is_empty(),
            "LAST-LAYER-SLOT-WAITED: a sector sent {} precommits while another sector held its \
             GLOBAL slot",
            sent.len()
        );
        commit_certificate(&global, &member, sector.cert, frame + 3);
        let sent: Vec<_> = [frame + 4, frame + 5].into_iter().flat_map(&poll).collect();
        assert!(sent.is_empty(), "a certified sector sent a precommit");
        let logged = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
        let ends = logged
            .matches("no longer waits for its GLOBAL slot")
            .count();
        assert_eq!(
            ends, 1,
            "LAST-LAYER-SLOT-ENDED: a sector's wait for its precommit slot, ended as it was \
             certified, logged its end {ends} times, not once"
        );
        gates(false);
    }
    /// A registered replica seals again once its sector's cap file, damaged
    /// on disk, is rewritten from a last layer that matches the
    /// certificate, and once a last layer gone from disk is labelled again:
    /// either failed its seals for good, before any repair could start.
    #[test]
    fn a_registered_sector_seals_again_past_a_damaged_cap_or_a_lost_last_layer() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let (member, app) = ([75; 32], [77; 32]);
        let (snap, slot, replicas, path, _) = registered_leaf(store, &member, app);
        let output = vec![9; 516];
        let cap = fs::read(path.join("cap")).unwrap();
        fs::write(path.join("cap"), b"torn").unwrap();
        let prepared = prepare(&replicas, &member, &app, 1500, &slot, &output, &snap);
        assert!(
            prepared.is_ok() && fs::read(path.join("cap")).unwrap() == cap,
            "LAST-LAYER-CAP: a registered sector's damaged cap was not rewritten from its \
             whole last layer"
        );
        let last = path.join("last");
        let whole = fs::read(&last).unwrap();
        fs::remove_file(&last).unwrap();
        let prepared = once_repaired(&member, &path, || {
            prepare(&replicas, &member, &app, 1500, &slot, &output, &snap)
        });
        assert!(
            prepared.is_ok() && fs::read(&last).is_ok_and(|bytes| bytes == whole),
            "LAST-LAYER-SERVE-MISSING: a registered sector whose last layer is gone was not \
             labelled again"
        );
        gates(false);
    }
    /// A registered replica seals again once its sector's cap and last
    /// layer, both damaged on disk, are made again: the cap cannot be
    /// rewritten from the layer, so the sector is labelled again, else its
    /// seals fail for good.
    #[test]
    fn a_registered_sector_seals_again_past_a_damaged_cap_and_last_layer() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let (member, app) = ([93; 32], [95; 32]);
        let (snap, slot, replicas, path, n) = registered_leaf(store, &member, app);
        let output = vec![9; 516];
        let cap = fs::read(path.join("cap")).unwrap();
        let whole = tear_last(&path, n);
        fs::write(path.join("cap"), b"torn").unwrap();
        let prepared = once_repaired(&member, &path, || {
            prepare(&replicas, &member, &app, 1500, &slot, &output, &snap)
        });
        assert!(
            prepared.is_ok()
                && fs::read(path.join("cap")).unwrap() == cap
                && fs::read(path.join("last")).unwrap() == whole,
            "LAST-LAYER-CAP-FALLBACK: a registered sector whose cap and last layer are both \
             damaged was not labelled again"
        );
        gates(false);
    }
    /// A certified sector whose last layer is gone from disk is labelled
    /// again, as one torn is, and the leaf it refused is then encoded.
    #[test]
    fn a_certified_sector_whose_last_layer_is_lost_is_labelled_again() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let (member, app) = ([79; 32], [81; 32]);
        let (crdt, prefix, path, _, _) = certified_leaf(&store, &member, app);
        let last = path.join("last");
        let whole = fs::read(&last).unwrap();
        fs::remove_file(&last).unwrap();
        let snap = capture_at(&crdt, &app, 1500, &[current_source(&crdt, &app, 1500)]).unwrap();
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let encoded = once_repaired(&member, &path, || {
            encode_leaf(&snap, &member, &prefix, &replicas, Some(&store), &|| false)
        });
        assert!(
            encoded.is_ok() && fs::read(&last).is_ok_and(|bytes| bytes == whole),
            "LAST-LAYER-MISSING: a certified sector whose last layer is gone was not labelled \
             again"
        );
        gates(false);
    }
    #[test]
    fn concurrent_pool_reservations_are_unique_and_bounded_by_cpu_slots() {
        crate::storage_jobs::set_job_slots_for_test(3);
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let member = [91; 32];
        let results = std::thread::scope(|scope| {
            let jobs: Vec<_> = (0u8..9)
                .map(|i| {
                    let store = &store;
                    scope.spawn(move || try_reserve(store, &member, &[i], 1500, 100).unwrap())
                })
                .collect();
            jobs.into_iter()
                .filter_map(|job| job.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(results.len(), 3);
        assert_eq!(
            results
                .iter()
                .map(|(_, id, _)| *id)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            3
        );
        assert!(try_reserve(&store, &member, b"extra", 1500, 100)
            .unwrap()
            .is_none());
        let (path, id, n) = results[0].clone();
        let mut sector = initialize(&store, &member, 1500, path, id, n, &|| false).unwrap();
        sector.certified = true;
        sector.save().unwrap();
        store.release_certified_sector(1500, &member, &id);
        assert!(try_reserve(&store, &member, b"extra", 1500, 100)
            .unwrap()
            .is_some());
        gates(false);
    }

    #[test]
    fn independent_sector_jobs_overlap_while_one_sectors_retries_stay_ordered() {
        use std::sync::mpsc;
        let member = [92; 32];
        let first = sector_lane(&member, &[1; 32]);
        let second = sector_lane(&member, &[2; 32]);
        let (started, recv) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let tx = started.clone();
        crate::storage_jobs::spawn(&first, "first sector", move || {
            tx.send(1).unwrap();
            wait.recv().unwrap();
            Ok(())
        });
        assert_eq!(
            recv.recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
            1
        );
        let tx = started.clone();
        crate::storage_jobs::spawn(&first, "same sector retry", move || {
            tx.send(3).unwrap();
            Ok(())
        });
        crate::storage_jobs::spawn(&second, "second sector", move || {
            started.send(2).unwrap();
            Ok(())
        });
        assert_eq!(
            recv.recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
            2
        );
        release.send(()).unwrap();
        assert_eq!(
            recv.recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
            3
        );
    }

    /// An encode into a certified sector, and a seal of a leaf that is not
    /// stored, look nothing up beside a replica stored whole without a full
    /// leaf's memory: such a lookup may read that replica.
    #[test]
    fn a_sector_encode_looks_nothing_up_beside_a_whole_replica_without_memory() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let (member, app, epoch) = ([19; 32], [0x74; 32], 1500);
        let captured = super::super::tests::small_snapshot(&app, epoch);
        let prefix = &captured.prefixes[0];
        prewarm_sectors(&captured, &store, &member).unwrap();
        let leaf = quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix);
        let nodes = captured.node_count(prefix).unwrap();
        let (path, id, _) = reserve(&store, &member, &leaf, epoch, nodes).unwrap();
        let mut capacity = Sector::load(path).unwrap().unwrap();
        capacity.certified = true;
        capacity.save().unwrap();
        store.release_certified_sector(epoch, &member, &id);
        let (db, replicas) = super::super::tests::BesideWhole::open();
        encode_leaf(&captured, &member, prefix, &replicas, Some(&store), &|| {
            false
        })
        .unwrap();
        let unreserved = db.unreserved();
        assert!(
            unreserved.is_empty(),
            "SECTOR-UNRESERVED: an encode looked up {unreserved:?}"
        );
    }

    #[test]
    fn a_seal_looks_nothing_up_beside_a_whole_replica_without_memory() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install(dir.path().join("labels"));
        let (app, epoch) = ([0x75; 32], 1500);
        let captured = super::super::tests::small_snapshot(&app, epoch + 2);
        let (db, replicas) = super::super::tests::BesideWhole::open();
        let slot = quil_types::consensus::StorageSeatSlot {
            epoch: epoch + 2,
            leaves: captured.prefixes.clone(),
            registered_at: 1,
            sealed_at: None,
            frames: 0,
            accumulator: [0; 32],
            chained: Vec::new(),
            open: true,
        };
        let sealed = prepare(
            &replicas,
            &[20; 32],
            &app,
            epoch,
            &slot,
            &[0x77; 516],
            &captured,
        );
        let Err(error) = sealed else {
            panic!("a leaf that is not stored was sealed");
        };
        assert!(
            error.to_string().contains("persistent replica is absent"),
            "SEAL-REACHED: {error}"
        );
        let unreserved = db.unreserved();
        assert!(
            unreserved.is_empty(),
            "SEAL-UNRESERVED: a seal looked up {unreserved:?}"
        );
    }

    /// A seal's lookup beside a replica stored whole stops waiting for
    /// memory at the first frame GLOBAL refuses the seal, not one before: it
    /// held the seat's lane until memory was free.
    #[test]
    fn a_seals_lookup_gives_up_memory_as_its_window_closes() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install(dir.path().join("labels"));
        let (app, epoch) = ([0x78; 32], 1500);
        let captured = super::super::tests::small_snapshot(&app, epoch + 2);
        let (_db, replicas) = super::super::tests::BesideWhole::open();
        let slot = quil_types::consensus::StorageSeatSlot {
            epoch: epoch + 2,
            leaves: captured.prefixes.clone(),
            registered_at: 1,
            sealed_at: None,
            frames: 0,
            accumulator: [0; 32],
            chained: Vec::new(),
            open: true,
        };
        crate::storage_snapshot::note_global_frame(starts(epoch + 1) + 20);
        let held = hold_memory();
        let seal = std::thread::spawn(move || {
            gates(true);
            let output = [0x77; 516];
            prepare(&replicas, &[20; 32], &app, epoch, &slot, &output, &captured)
                .map(|_| ())
                .map_err(|error| error.to_string())
        });
        let admission = crate::storage_jobs::admission();
        // The memory's holder and the leaf's lookup.
        assert!(admission.waits_of_for_tests(2), "setup: the lookup waits");
        let waits = || admission.still_waits_for_tests(&|| seal.is_finished());
        crate::storage_snapshot::note_global_frame(starts(epoch + 2) - 1);
        assert!(
            waits(),
            "SEAL-LOOKUP-EARLY: a seal's lookup does not wait for memory at its window's last frame"
        );
        crate::storage_snapshot::note_global_frame(starts(epoch + 2));
        assert!(
            !waits(),
            "SEAL-LOOKUP-KEPT: a seal's lookup still waits for memory after its window closed"
        );
        let error = seal.join().unwrap().expect_err("it had no memory");
        assert!(
            crate::storage_epoch_batch::names_window_closed(&error),
            "{error}"
        );
        drop(held);
        gates(false);
    }

    #[test]
    fn warm_data_updates_keep_labels_and_refuse_uncertified_admission() {
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        let store =
            LabelStore::with_space(dir.path().to_owned(), crate::storage_labels::ample_space());
        let member = [18; 32];
        let app = [21; 32];
        let crdt = super::super::tests::test_crdt();
        let location = quil_hypergraph::Location {
            app_address: app,
            data_address: [1; 32],
        };
        crdt.add_vertex(&location, b"first payload").unwrap();
        crdt.commit(1).unwrap();
        let capture =
            |epoch| capture_at(&crdt, &app, epoch, &[current_source(&crdt, &app, epoch)]).unwrap();
        let captured = capture(1500);
        let prefix = &captured.prefixes[0];
        prewarm_sectors(&captured, &store, &member).unwrap();
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        assert!(
            encode_leaf(&captured, &member, prefix, &replicas, Some(&store), &|| {
                false
            })
            .is_err()
        );
        let leaf = quil_execution::global_intrinsic::leaf_id_bytes(&app, prefix);
        let (path, id, n) = reserve(
            &store,
            &member,
            &leaf,
            1500,
            captured.node_count(prefix).unwrap(),
        )
        .unwrap();
        let mut capacity = Sector::load(path).unwrap().unwrap();
        capacity.certified = true;
        capacity.save().unwrap();
        store.release_certified_sector(1500, &member, &id);
        encode_leaf(&captured, &member, prefix, &replicas, Some(&store), &|| {
            false
        })
        .unwrap();
        let before = replicas.get_hash_leaf(1500, &leaf).unwrap().unwrap();
        let next = capture(1501);
        encode_leaf(&next, &member, prefix, &replicas, Some(&store), &|| false).unwrap();
        assert_eq!(
            replicas
                .get_hash_leaf(1501, &leaf)
                .unwrap()
                .unwrap()
                .registration_root,
            before.registration_root
        );
        // A changed snapshot uses a new R but never regenerates eleven layers.
        crdt.add_vertex(
            &quil_hypergraph::Location {
                app_address: app,
                data_address: [2; 32],
            },
            b"new value",
        )
        .unwrap();
        crdt.commit(2).unwrap();
        let changed = capture(1502);
        encode_leaf(
            &changed,
            &member,
            &changed.prefixes[0],
            &replicas,
            Some(&store),
            &|| false,
        )
        .unwrap();
        let after = replicas.get_hash_leaf(1502, &leaf).unwrap().unwrap();
        let old = sector::Registration::parse(&before.registration_root).unwrap();
        let new = sector::Registration::parse(&after.registration_root).unwrap();
        assert_eq!(old.certificate(n), new.certificate(n));
        assert_ne!(old.data, new.data);
        assert_ne!(old.replica, new.replica);
        assert!(store.find(1502, &member, &id, |count| count == n).is_none());
        let source = Source::new(&store, &replicas, &member, 1502, leaf.clone()).unwrap();
        let claim = changed
            .claim(
                &changed.prefixes[0],
                &leaf,
                &member,
                b"new beacon",
                new.data,
                n,
            )
            .unwrap();
        let binding = changed.prove_binding_sparse(&claim, &source).unwrap();
        binding::verify(&claim, &binding).unwrap();
        let fresh = sector::prove(&member, &leaf, 1502, n, &new, b"new beacon", &|t, i| {
            source.open(t, i)
        })
        .unwrap();
        sector::verify(&member, &leaf, 1502, n, &new, b"new beacon", &fresh).unwrap();

        use crate::storage_epoch_batch::PreparedSeat;
        use quil_execution::global_intrinsic::storage_epoch_proof::{
            HeldLeaf, SealedLeaf, SeatClaim, SeatProof, SeatWitness,
        };
        let prepared = PreparedSeat {
            member,
            part: SeatProof {
                shard_filter: app.to_vec(),
                epoch: 1500,
                seals: true,
                bindings: vec![binding],
                ..Default::default()
            },
            claim: SeatClaim {
                seal_epoch: 1502,
                settle_epoch: 1500,
                seals: vec![SealedLeaf {
                    leaf_id: leaf.clone(),
                    n,
                    registered: new.registered(),
                    beacon: b"new beacon".to_vec(),
                    persistent: Some(new),
                }],
                ..Default::default()
            },
            witness: SeatWitness {
                certificates: vec![Vec::new()],
                seals: vec![fresh],
                opened: Vec::new(),
            },
            solo: false,
        };
        let bytes = prepared.to_bytes();
        assert_eq!(PreparedSeat::from_bytes(&bytes).unwrap().to_bytes(), bytes);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(PreparedSeat::from_bytes(&trailing).is_err());
        let mut combined = prepared.clone();
        combined.part.settles = true;
        combined.claim.held.push(HeldLeaf {
            leaf_id: leaf,
            n,
            comm_r: new.replica,
        });
        let expected = combined.to_bytes();
        let (seal, settle) = combined.halves();
        assert_eq!(
            PreparedSeat::join(seal, settle).unwrap().to_bytes(),
            expected
        );
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1503));
        assert!(PreparedSeat::from_bytes(&bytes).is_err());
        gates(false);
    }
    struct TestIdentity;
    impl quil_types::crypto::Signer for TestIdentity {
        fn key_type(&self) -> quil_types::crypto::KeyType {
            quil_types::crypto::KeyType::Falcon512
        }
        fn public_key(&self) -> &[u8] {
            &[7; 897]
        }
        fn private_key(&self) -> &[u8] {
            &[]
        }
        fn sign(&self, _: &[u8]) -> Result<Vec<u8>> {
            Ok(vec![3; 666])
        }
        fn sign_with_domain(&self, message: &[u8], _: &[u8]) -> Result<Vec<u8>> {
            self.sign(message)
        }
    }
    impl quil_types::crypto::KeyManager for TestIdentity {
        fn validate_signature(
            &self,
            key: quil_types::crypto::KeyType,
            pk: &[u8],
            _: &[u8],
            sig: &[u8],
            _: &[u8],
        ) -> Result<bool> {
            Ok(key == quil_types::crypto::KeyType::Falcon512 && pk == [7; 897] && sig == [3; 666])
        }
    }
    #[test]
    fn controller_resumes_orphaned_capacity_and_releases_layers_only_after_global_ack() {
        capacity_lifecycle(100, std::time::Duration::from_secs(120), false);
    }
    #[test]
    fn a_cached_capacity_certificate_retries_without_its_evicted_layers() {
        capacity_lifecycle(100, std::time::Duration::from_secs(120), true);
    }
    #[test]
    #[ignore = "512 MiB sector lifecycle; run explicitly on representative hardware"]
    fn full_size_sector_lifecycle() {
        let n = std::env::var("QUIL_STORAGE_SCALE_NODES")
            .ok()
            .map(|s| s.parse::<u64>().expect("node count"))
            .unwrap_or(WORKER_SECTOR_NODES);
        assert!(n >= 128 && n <= WORKER_SECTOR_NODES && n.is_power_of_two());
        capacity_lifecycle(n * 3 / 4, std::time::Duration::from_secs(6 * 3600), false);
    }
    fn capacity_lifecycle(exact: u64, deadline: std::time::Duration, evict_pending: bool) {
        use quil_execution::global_intrinsic::storage_epoch_proof::StorageEpochProof;
        use quil_execution::global_intrinsic::{materialize, persistent_storage as protocol};
        use quil_execution::{
            global_schema::GLOBAL_INTRINSIC_ADDRESS,
            hypergraph_state::{vertex_adds_discriminator, HypergraphState},
        };
        use quil_types::crypto::Signer;
        use std::time::Duration;
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let member = materialize::prover_address_from_pubkey(TestIdentity.public_key()).unwrap();
        let global = super::super::tests::test_crdt();
        let frame = 1499 * quil_types::consensus::epoch_length_frames() + 20;
        let state = HypergraphState::new(global.clone());
        let tree = materialize::create_prover_vertex_tree(TestIdentity.public_key(), 1).unwrap();
        state
            .set(
                &GLOBAL_INTRINSIC_ADDRESS,
                &member,
                &vertex_adds_discriminator().unwrap(),
                frame,
                quil_execution::prover_registry::vertex_tree_to_blob(&tree),
            )
            .unwrap();
        state.commit().unwrap();
        global.commit(frame).unwrap();
        // No shard engine remains for this unfinished reservation.
        let (path, id, n) = reserve(store, &member, b"lost shard", 1500, exact).unwrap();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (send, recv) = std::sync::mpsc::channel();
        let publish: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |bytes| {
            send.send(bytes).unwrap();
        });
        let started = std::time::Instant::now();
        poll_sector_certificates(
            frame,
            &member,
            &global,
            clock.clone(),
            &TestIdentity,
            publish.clone(),
        )
        .unwrap();
        while started.elapsed() < deadline {
            if Sector::load(path.clone()).unwrap().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let labelled = started.elapsed();
        let local = Sector::load(path.clone())
            .unwrap()
            .expect("orphan reservation resumes without shard data");
        assert!(!local.certified);
        assert!(store.find(1500, &member, &id, |count| count == n).is_some());
        poll_sector_certificates(
            frame + 1,
            &member,
            &global,
            clock.clone(),
            &TestIdentity,
            publish.clone(),
        )
        .unwrap();
        let precommit = StorageEpochProof::from_canonical_bytes(
            &recv.recv_timeout(Duration::from_secs(5)).unwrap(),
        )
        .unwrap();
        let state = HypergraphState::new(global.clone());
        let records =
            protocol::check_capacity(frame + 1, &precommit, &state, &TestIdentity, &|_| {
                Err(unavailable("not known".into()))
            })
            .unwrap();
        protocol::apply(&state, frame + 1, &records).unwrap();
        state.commit().unwrap();
        global.commit(frame + 1).unwrap();
        let output = vec![9; 516];
        let txn = clock.new_transaction(false).unwrap();
        clock
            .put_global_clock_frame(
                &quil_types::proto::global::GlobalFrame {
                    header: Some(quil_types::proto::global::GlobalFrameHeader {
                        frame_number: frame + 2,
                        output: output.clone(),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                txn.as_ref(),
            )
            .unwrap();
        txn.commit().unwrap();
        poll_sector_certificates(
            frame + 3,
            &member,
            &global,
            clock.clone(),
            &TestIdentity,
            publish.clone(),
        )
        .unwrap();
        let certificate =
            StorageEpochProof::from_canonical_bytes(&recv.recv_timeout(deadline).unwrap()).unwrap();
        assert!(
            !Sector::load(path.clone()).unwrap().unwrap().certified,
            "publishing is not acknowledgment"
        );
        assert!(store.find(1500, &member, &id, |count| count == n).is_some());
        if evict_pending {
            for _ in 0..500 {
                store.release_certified_sector(1500, &member, &id);
                if store.find(1500, &member, &id, |count| count == n).is_none() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(store.find(1500, &member, &id, |count| count == n).is_none());
            let proving = File::open(path.join("proving")).unwrap();
            let mut idle = false;
            for _ in 0..500 {
                if proving.try_lock().is_ok() {
                    idle = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(idle);
            drop(proving);
            // A certificate GLOBAL has not taken is sent again once the
            // archives have let the last copy go.
            poll_sector_certificates(
                frame + 3 + 15,
                &member,
                &global,
                clock.clone(),
                &TestIdentity,
                publish.clone(),
            )
            .unwrap();
            let retry = StorageEpochProof::from_canonical_bytes(
                &recv.recv_timeout(Duration::from_secs(5)).unwrap(),
            )
            .unwrap();
            assert_eq!(retry, certificate, "retry neither relabels nor reproves");
        }
        let state = HypergraphState::new(global.clone());
        let records =
            protocol::check_capacity(frame + 4, &certificate, &state, &TestIdentity, &|at| {
                assert_eq!(at, frame + 2);
                Ok(output.clone())
            })
            .unwrap();
        protocol::apply(&state, frame + 4, &records).unwrap();
        state.commit().unwrap();
        global.commit(frame + 4).unwrap();
        for i in 0..20 {
            poll_sector_certificates(
                frame + 19 + i,
                &member,
                &global,
                clock.clone(),
                &TestIdentity,
                publish.clone(),
            )
            .unwrap();
            if store.find(1500, &member, &id, |count| count == n).is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let acknowledged = Sector::load(path).unwrap().unwrap();
        assert!(acknowledged.certified);
        assert!(store.find(1500, &member, &id, |count| count == n).is_none());
        assert!(acknowledged.cap().is_ok());
        assert_eq!(acknowledged.last().unwrap().len(), n as usize);
        let certified = started.elapsed();
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        for round in 0..2 {
            let begin = std::time::Instant::now();
            let epoch = 1501 + round;
            let data = vec![round as u8 + 3; (n * 30 * 3 / 4) as usize];
            let last = acknowledged.last().unwrap();
            let encoded =
                proof::encode_with_labels(&data, n, &last, acknowledged.cert.labels).unwrap();
            drop(last);
            drop(data);
            let root = sector::Registration {
                profile: quil_types::consensus::StorageSealProfile::Eleven,
                data: encoded.comm_d,
                labels: acknowledged.cert.labels,
                replica: encoded.comm_r,
                columns: acknowledged.cert.columns,
                sector: id,
            };
            replicas
                .put_hash(
                    epoch,
                    b"scale data",
                    &encoded.replica,
                    &encoded.replica_cap.to_bytes(),
                    &root.to_bytes(),
                )
                .unwrap();
            replicas
                .put_data_cap(epoch, b"scale data", &encoded.data_cap)
                .unwrap();
            drop(encoded);
            let encoded_time = begin.elapsed();
            let source =
                Source::new(store, &replicas, &member, epoch, b"scale data".to_vec()).unwrap();
            let fresh = sector::prove(
                &member,
                b"scale data",
                epoch,
                n,
                &root,
                b"new GLOBAL beacon",
                &|tree, i| source.open(tree, i),
            )
            .unwrap();
            sector::verify(
                &member,
                b"scale data",
                epoch,
                n,
                &root,
                b"new GLOBAL beacon",
                &fresh,
            )
            .unwrap();
            assert!(store
                .find(epoch, &member, &id, |count| count == n)
                .is_none());
            eprintln!("sector_nodes={n} replica_mib={} cold_labels_seconds={:.3} certified_seconds={:.3} round={round} changed_encode_seconds={:.3} fresh_proof_seconds={:.3} fresh_proof_bytes={}",
                n*32>>20,labelled.as_secs_f64(),certified.as_secs_f64(),encoded_time.as_secs_f64(),begin.elapsed().saturating_sub(encoded_time).as_secs_f64(),fresh.to_bytes().len());
        }
        gates(false);
    }
    /// A registered member with one labelled, uncertified sector, and the
    /// messages its polls send.
    struct Pool {
        _dir: tempfile::TempDir,
        member: [u8; 32],
        global: Arc<HypergraphCrdt>,
        clock: Arc<quil_store::testing::InMemoryClockStore>,
        frame: u64,
        path: PathBuf,
        recv: std::sync::mpsc::Receiver<Vec<u8>>,
        publish: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
    }
    impl Pool {
        fn new() -> Self {
            use quil_execution::global_intrinsic::materialize;
            use quil_execution::{
                global_schema::GLOBAL_INTRINSIC_ADDRESS,
                hypergraph_state::{vertex_adds_discriminator, HypergraphState},
            };
            use quil_types::crypto::Signer;
            gates(true);
            let dir = tempfile::tempdir().unwrap();
            crate::storage_labels::install_with_space(
                dir.path().to_owned(),
                crate::storage_labels::ample_space(),
            );
            let store = crate::storage_labels::installed().unwrap();
            let key = TestIdentity.public_key();
            let member = materialize::prover_address_from_pubkey(key).unwrap();
            let global = super::super::tests::test_crdt();
            let frame = 1499 * quil_types::consensus::epoch_length_frames() + 20;
            let state = HypergraphState::new(global.clone());
            let prover = materialize::create_prover_vertex_tree(key, 1).unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS,
                    &member,
                    &vertex_adds_discriminator().unwrap(),
                    frame,
                    quil_execution::prover_registry::vertex_tree_to_blob(&prover),
                )
                .unwrap();
            state.commit().unwrap();
            global.commit(frame).unwrap();
            let (path, id, n) = reserve(store, &member, b"paced leaf", 1500, 100).unwrap();
            initialize(store, &member, 1500, path.clone(), id, n, &|| false).unwrap();
            let (send, recv) = std::sync::mpsc::channel::<Vec<u8>>();
            Self {
                _dir: dir,
                member,
                global,
                clock: Arc::new(quil_store::testing::InMemoryClockStore::new()),
                frame,
                path,
                recv,
                publish: Arc::new(move |bytes: Vec<u8>| send.send(bytes).unwrap()),
            }
        }
        /// Poll at `frame`, wait for the sector's proof job to end, and
        /// return what was sent.
        fn poll(&self, frame: u64) -> Vec<Vec<u8>> {
            poll_sector_certificates(
                frame,
                &self.member,
                &self.global,
                self.clock.clone(),
                &TestIdentity,
                self.publish.clone(),
            )
            .unwrap();
            let started = std::time::Instant::now();
            while File::open(self.path.join("proving")).is_ok_and(|f| f.try_lock().is_err()) {
                assert!(
                    started.elapsed() < std::time::Duration::from_secs(600),
                    "the sector's proof job never ended"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            self.recv.try_iter().collect()
        }
    }
    fn decoded(
        bytes: &[u8],
    ) -> quil_execution::global_intrinsic::storage_epoch_proof::StorageEpochProof {
        quil_execution::global_intrinsic::storage_epoch_proof::StorageEpochProof::from_canonical_bytes(
            bytes,
        )
        .unwrap()
    }
    /// The master's worker manager of `member`, on the GLOBAL, clock and
    /// publish given, and the allocator that hands it GLOBAL frames.
    fn master(
        member: &[u8; 32],
        registry: Arc<crate::test_support::TestProverRegistry>,
        global: &Arc<HypergraphCrdt>,
        clock: &Arc<quil_store::testing::InMemoryClockStore>,
        source: Option<crate::global_anchor::GlobalAnchorSource>,
        publish: &Publish,
    ) -> (
        Arc<crate::thread_worker::ThreadWorkerManager>,
        crate::worker_allocator::WorkerAllocator,
    ) {
        let manager = Arc::new(crate::thread_worker::ThreadWorkerManager::new_with_count(1));
        manager.set_consensus_deps(crate::thread_worker::WorkerConsensusDeps {
            prover_registry: registry.clone(),
            frame_prover: Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            message_collector: Arc::new(crate::message_collector::MessageCollector::new()),
            clock_store: clock.clone(),
            global_anchor_source: source,
            fee_manager: Arc::new(crate::InMemoryDynamicFeeManager::new(32)),
            local_prover_address: member.to_vec(),
            local_bls_pubkey: Vec::new(),
            bls_signer_factory: Arc::new(|| Box::new(TestIdentity)),
            reward_greedy: false,
            min_active_provers_for_propose: 1,
            db_config: quil_config::DbConfig::default(),
            coverage_publish: Some(publish.clone()),
            hypergraph: Some(global.clone()),
            topology: None,
            execution_engine: None,
            inclusion_prover: None,
            worker_init: None,
            worker_state_builder: None,
            kv_db: None,
        });
        let allocator = crate::worker_allocator::WorkerAllocator::new(
            manager.clone(),
            registry,
            member.to_vec(),
        );
        (manager, allocator)
    }
    /// `member` with one seat on `filter` of `status`, proposed at `join`.
    fn seated(
        member: &[u8; 32],
        filter: &[u8],
        status: quil_types::consensus::ProverStatus,
        join: u64,
    ) -> quil_types::consensus::ProverInfo {
        use quil_types::crypto::Signer;
        quil_types::consensus::ProverInfo {
            public_key: TestIdentity.public_key().to_vec(),
            address: member.to_vec(),
            status: quil_types::consensus::ProverStatus::Active,
            kick_frame_number: 0,
            allocations: vec![quil_types::consensus::ProverAllocationInfo {
                status,
                confirmation_filter: filter.to_vec(),
                rejection_filter: vec![],
                join_frame_number: join,
                leave_frame_number: 0,
                pause_frame_number: 0,
                resume_frame_number: 0,
                kick_frame_number: 0,
                join_confirm_frame_number: 0,
                join_reject_frame_number: 0,
                leave_confirm_frame_number: 0,
                leave_reject_frame_number: 0,
                last_active_frame_number: 0,
                last_signed_frame_number: 0,
                epoch: 0,
                ring: 0,
                vertex_address: vec![],
            }],
            available_storage: 0,
            seniority: 100,
            delegate_address: vec![],
        }
    }
    /// Wait until `done`, at most as long as a stalled job is given: nothing
    /// that works comes near it.
    fn wait_for(what: &str, done: impl Fn() -> bool) {
        let started = std::time::Instant::now();
        while !done() {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(120),
                "{what}"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    /// A member whose only seat is still joining runs no engine. GLOBAL
    /// certifies its seat's sector from the GLOBAL frames its master takes,
    /// and the seat encodes for the epoch it joins.
    #[test]
    fn a_member_with_only_a_joining_seat_encodes_once_certified() {
        use quil_execution::global_intrinsic::persistent_storage as protocol;
        use quil_execution::hypergraph_state::HypergraphState;
        gates(true);
        let dir = tempfile::tempdir().unwrap();
        crate::storage_labels::install_with_space(
            dir.path().to_owned(),
            crate::storage_labels::ample_space(),
        );
        let store = crate::storage_labels::installed().unwrap();
        let (global, member, frame) = registered_member();
        let app = [0x4D; 32];
        let crdt = super::super::tests::shard_of_leaves(app);
        let snap = capture_at(&crdt, &app, 1500, &[current_source(&crdt, &app, 1500)]).unwrap();
        let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        let encode =
            || super::super::encode_member_until(&snap, &member, &replicas, Some(store), &|| false);
        let waits = |encoded: Result<()>| matches!(encoded, Err(QuilError::StorageWaiting(what)) if what == UNCERTIFIED);
        assert!(waits(encode()), "the seat's encode waits for its sector");
        let sectors = || {
            fs::read_dir(home(store, &member))
                .unwrap()
                .flatten()
                .filter(|entry| sector_directory(&entry.path()))
                .filter_map(|entry| Sector::load(entry.path()).unwrap())
                .collect::<Vec<_>>()
        };
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (publish, recv) = published();
        let joined = 1498 * quil_types::consensus::epoch_length_frames() + 5;
        let joining = seated(
            &member,
            &app,
            quil_types::consensus::ProverStatus::Joining,
            joined,
        );
        let registry = Arc::new(crate::test_support::TestProverRegistry::with_prover(
            joining,
        ));
        let (_manager, allocator) = master(&member, registry, &global, &clock, None, &publish);
        let sent = |what: &str| {
            recv.recv_timeout(std::time::Duration::from_secs(120))
                .unwrap_or_else(|_| panic!("JOINING-SEAT-UNCERTIFIED: no {what} was sent"))
        };
        let output = vec![9; 516];
        let take = |at: u64, bytes: &[u8]| {
            let state = HypergraphState::new(global.clone());
            let records =
                protocol::check_capacity(at, &decoded(bytes), &state, &TestIdentity, &|_| {
                    Ok(output.clone())
                })
                .unwrap();
            protocol::apply(&state, at, &records).unwrap();
            state.commit().unwrap();
            global.commit(at).unwrap();
        };
        allocator.on_new_frame(frame + 1).unwrap();
        wait_for(
            "JOINING-SEAT-UNCERTIFIED: the seat's sector was never set up",
            || !sectors().is_empty(),
        );
        allocator.on_new_frame(frame + 2).unwrap();
        take(frame + 3, &sent("precommit"));
        let txn = clock.new_transaction(false).unwrap();
        let beacon = quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: frame + 4,
                output: output.clone(),
                ..Default::default()
            }),
            ..Default::default()
        };
        clock.put_global_clock_frame(&beacon, txn.as_ref()).unwrap();
        txn.commit().unwrap();
        allocator.on_new_frame(frame + 5).unwrap();
        take(frame + 6, &sent("certificate"));
        assert!(
            waits(encode()),
            "GLOBAL holds the certificate, the node has not read it yet"
        );
        allocator.on_new_frame(frame + 7).unwrap();
        wait_for(
            "JOINING-SEAT-UNCERTIFIED: the seat's sector was never marked certified",
            || sectors().iter().any(|sector| sector.certified),
        );
        if let Err(error) = encode() {
            panic!("JOINING-SEAT-UNENCODED: its sector is certified, yet the seat failed: {error}");
        }
        gates(false);
    }
    /// GLOBAL frame `number`, its header alone.
    fn global_frame(number: u64) -> quil_types::proto::global::GlobalFrame {
        quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: number,
                output: vec![9; 516],
                ..Default::default()
            }),
            ..Default::default()
        }
    }
    /// A worker that is a process of its own, whose only seat joins.
    struct JoiningWorker {
        worker: crate::worker_node::WorkerOnlyNode,
        filter: Vec<u8>,
        /// Its tasks run only while a test drives them, in [`Self::receive`].
        runtime: tokio::runtime::Runtime,
    }
    impl JoiningWorker {
        /// On the pool, clock and publish of `pool`, asking `source` for the
        /// GLOBAL frames it lacks.
        fn new(pool: &Pool, source: Option<crate::global_anchor::GlobalAnchorSource>) -> Self {
            let filter = vec![0x50; 32];
            let joining = seated(
                &pool.member,
                &filter,
                quil_types::consensus::ProverStatus::Joining,
                1498 * quil_types::consensus::epoch_length_frames() + 5,
            );
            let runtime = paused_runtime();
            let in_runtime = runtime.enter();
            let mut worker = crate::worker_node::WorkerOnlyNode::new(
                crate::worker_node::WorkerNodeConfig {
                    core_id: 1,
                    master_endpoint: String::new(),
                    listen_addr: "127.0.0.1:0".into(),
                    channel_tls_ca_pem: None,
                    channel_tls_leaf_pem: None,
                    channel_tls_key_pem: None,
                    parent_pid: None,
                    data_dir: None,
                    channel_factory: None,
                },
                pool.clock.clone(),
                Arc::new(crate::test_support::TestProverRegistry::with_prover(
                    joining,
                )),
                Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
                Arc::new(crate::message_collector::MessageCollector::new()),
                Arc::new(crate::InMemoryDynamicFeeManager::new(32)),
                pool.member.to_vec(),
                vec![7; 897],
                Arc::new(|| Box::new(TestIdentity)),
                false,
                1,
            )
            .with_global_state(pool.global.clone());
            if let Some(source) = source {
                worker = worker.with_global_anchor_source(source);
            }
            drop(in_runtime);
            Self {
                worker,
                filter,
                runtime,
            }
        }
        /// Take GLOBAL frame `number` as its master sends it, wait for the
        /// poll it asks for, and run the tasks started as far as they go.
        fn receive(&self, number: u64) {
            let message =
                crate::consensus_wire::encode_global_frame(&global_frame(number)).unwrap();
            self.runtime.block_on(
                self.worker
                    .receive_from_master(&message, crate::bitmasks::GLOBAL_FRAME),
            );
            wait_for("the worker's poll never ended", || {
                self.worker.sector_polls_idle()
            });
            run_tasks(&self.runtime);
        }
    }
    /// A runtime whose tasks run only while a test drives them, and whose
    /// time stands still, so a loaded host times no fetch out.
    fn paused_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
    }
    /// Run the tasks of `runtime`, a [`paused_runtime`], until each ends or
    /// waits for the test.
    fn run_tasks(runtime: &tokio::runtime::Runtime) {
        runtime.block_on(async {
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }
        });
    }
    /// A worker that is a process of its own holds its seat's sectors. While
    /// the seat joins it runs no engine, so the worker polls them itself at
    /// each GLOBAL frame its master sends, once per frame, and keeps the
    /// header whose output the certificate needs. Beside an engine, which
    /// polls them, it polls nothing.
    #[test]
    fn a_separate_worker_polls_for_its_joining_seat() {
        let pool = Pool::new();
        let f = pool.frame;
        let joining = JoiningWorker::new(&pool, None);
        let receive = |frame: u64| joining.receive(frame);
        let polls = || PACING.polls.load(Ordering::Relaxed);
        receive(f + 1);
        assert_eq!(
            (polls(), PACING.precommits_signed.load(Ordering::Relaxed)),
            (1, 1),
            "JOINING-SEAT-UNPOLLED: polls and precommits of a separate worker's joining seat"
        );
        receive(f + 1);
        assert_eq!(
            (pool.poll(f + 1).len(), polls()),
            (0, 1),
            "POLLED-TWICE: one frame, taken twice and polled by an engine too"
        );
        let sector = Sector::load(pool.path.clone()).unwrap().unwrap();
        commit_precommit(&pool.global, &pool.member, sector.cert, 1500, f + 2);
        // The beacon, whose header only the worker can have stored.
        receive(f + 3);
        assert!(
            pool.clock.get_global_clock_frame_header(f + 3).is_ok(),
            "BEACON-UNSTORED: the worker kept no header of the frame its certificate needs"
        );
        receive(f + 4);
        wait_for("CERTIFICATE-UNSENT: no certificate was made", || {
            PACING.certificates_sent.load(Ordering::Relaxed) == 1
        });
        let polled = polls();
        let (handle, _engine) =
            crate::app_engine::AppEngineHandle::for_test(joining.filter.clone());
        joining.worker.bind_engine(handle);
        receive(f + 5);
        assert_eq!(
            polls(),
            polled,
            "POLLED-BESIDE-ENGINE: the worker polled a frame its engine polls"
        );
        gates(false);
    }
    /// The storage work of a worker process goes by the newest GLOBAL frame
    /// the process noted. While it runs no engine, the worker notes each
    /// frame its master sends, those before any sector is polled included.
    #[test]
    fn a_separate_worker_without_an_engine_notes_each_global_frame() {
        let pool = Pool::new();
        let joining = JoiningWorker::new(&pool, None);
        let early = quil_types::consensus::epoch_start_frame(1400);
        assert!(!crate::sector_poll::due(early) && crate::sector_poll::due(pool.frame));
        for frame in [early, pool.frame + 1, pool.frame + 2] {
            joining.receive(frame);
            assert_eq!(
                super::super::global_frame(),
                Some(frame),
                "GLOBAL-FRAME-STALE: the newest GLOBAL frame a worker without an engine noted"
            );
        }
        gates(false);
    }
    /// The GLOBAL frame after a joining seat's precommit, whose output its
    /// certificate needs, may never reach a worker that is a process of its
    /// own, as while its master's stream was down. The worker fetches it
    /// from its master, and a later poll sends the certificate.
    #[test]
    fn a_beacon_header_a_worker_never_received_is_fetched_for_its_certificate() {
        let pool = Pool::new();
        let f = pool.frame;
        let joining = JoiningWorker::new(
            &pool,
            Some(Arc::new(|number| {
                Box::pin(async move { Ok(global_frame(number)) })
            })),
        );
        joining.receive(f + 1);
        let sector = Sector::load(pool.path.clone()).unwrap().unwrap();
        commit_precommit(&pool.global, &pool.member, sector.cert, 1500, f + 2);
        joining.receive(f + 4);
        assert!(
            pool.clock.get_global_clock_frame_header(f + 3).is_ok(),
            "BEACON-UNFETCHED: the worker did not fetch the header its certificate needs"
        );
        joining.receive(f + 5);
        wait_for("CERTIFICATE-UNSENT: no certificate was made", || {
            PACING.certificates_sent.load(Ordering::Relaxed) == 1
        });
        gates(false);
    }
    /// A header a poll lacks is asked for once at a time: the polls of the
    /// frames that come while its fetch runs start no other.
    #[test]
    fn a_missing_beacon_header_is_fetched_once_at_a_time() {
        let pool = Pool::new();
        let f = pool.frame;
        let asked = Arc::new(AtomicU64::new(0));
        let answer = Arc::new(tokio::sync::Semaphore::new(0));
        let (asks, answered) = (asked.clone(), answer.clone());
        let joining = JoiningWorker::new(
            &pool,
            Some(Arc::new(move |number| {
                asks.fetch_add(1, Ordering::Relaxed);
                let answered = answered.clone();
                Box::pin(async move {
                    let _answered = answered.acquire().await;
                    Ok(global_frame(number))
                })
            })),
        );
        joining.receive(f + 1);
        let sector = Sector::load(pool.path.clone()).unwrap().unwrap();
        commit_precommit(&pool.global, &pool.member, sector.cert, 1500, f + 2);
        for frame in f + 4..f + 7 {
            joining.receive(frame);
        }
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "FETCHED-TWICE: fetches of one header started while the first ran"
        );
        answer.add_permits(1);
        run_tasks(&joining.runtime);
        assert!(pool.clock.get_global_clock_frame_header(f + 3).is_ok());
        gates(false);
    }
    /// A header no source serves is asked for again at each poll and warned
    /// of once, with what fetches it and what ends the wait. Once a source
    /// serves it, the wait's end is logged and the certificate is sent.
    #[test]
    fn a_beacon_header_no_source_has_warns_once_and_is_asked_for_again() {
        let logs = super::super::tests::capture_logs();
        let lines = |text: &str| -> Vec<String> {
            String::from_utf8_lossy(&logs.lock().unwrap())
                .lines()
                .filter(|line| line.contains(text))
                .map(str::to_owned)
                .collect()
        };
        let pool = Pool::new();
        let f = pool.frame;
        let served = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let serves = served.clone();
        let joining = JoiningWorker::new(
            &pool,
            Some(Arc::new(move |number| {
                let serves = serves.load(Ordering::Relaxed);
                Box::pin(async move {
                    if serves {
                        Ok(global_frame(number))
                    } else {
                        Err(unavailable("no archive has it".into()))
                    }
                })
            })),
        );
        joining.receive(f + 1);
        let sector = Sector::load(pool.path.clone()).unwrap().unwrap();
        commit_precommit(&pool.global, &pool.member, sector.cert, 1500, f + 2);
        for frame in f + 4..f + 7 {
            joining.receive(frame);
        }
        let warned = lines("waits for a GLOBAL header this process lacks");
        assert_eq!(
            warned.len(),
            1,
            "BEACON-WAIT-UNBOUNDED: warnings of one header over three polls: {warned:?}"
        );
        let beacon = format!("beacon_frame={}", f + 3);
        for part in [
            "WARN",
            &beacon,
            "no archive has it",
            "fetched_by=",
            "until=",
        ] {
            assert!(warned[0].contains(part), "no {part} in {}", warned[0]);
        }
        served.store(true, Ordering::Relaxed);
        joining.receive(f + 7);
        let ended = lines("fetched after failures");
        assert!(
            ended.len() == 1 && ended[0].contains(&beacon) && ended[0].contains("attempts=3"),
            "BEACON-WAIT-END-SILENT: the end of the wait: {ended:?}"
        );
        joining.receive(f + 8);
        wait_for("CERTIFICATE-UNSENT: no certificate was made", || {
            PACING.certificates_sent.load(Ordering::Relaxed) == 1
        });
        gates(false);
    }
    /// The master and an app engine fetch a header their poll lacks too: the
    /// master's own store may have a gap, and an engine's worker may have
    /// started after the frame.
    #[test]
    fn the_master_and_an_engine_fetch_a_missing_beacon_header() {
        let pool = Pool::new();
        let f = pool.frame;
        let source: crate::global_anchor::GlobalAnchorSource =
            Arc::new(|number| Box::pin(async move { Ok(global_frame(number)) }));
        let mut active = seated(
            &pool.member,
            &[0x4E; 32],
            quil_types::consensus::ProverStatus::Active,
            1,
        );
        active.allocations[0].epoch = quil_types::consensus::epoch_for_frame(f);
        // Each polls from a store of its own, so neither finds the header
        // the other fetched.
        let clock = |head: u64| {
            let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
            clock
                .put_global_clock_frame_header(global_frame(head).header.as_ref().unwrap())
                .unwrap();
            clock
        };
        pool.poll(f + 1);
        let sector = Sector::load(pool.path.clone()).unwrap().unwrap();
        commit_precommit(&pool.global, &pool.member, sector.cert, 1500, f + 2);
        let runtime = paused_runtime();
        let in_runtime = runtime.enter();

        let masters = clock(f + 4);
        let (manager, allocator) = master(
            &pool.member,
            Arc::new(crate::test_support::TestProverRegistry::with_prover(active)),
            &pool.global,
            &masters,
            Some(source.clone()),
            &pool.publish,
        );
        allocator.on_new_frame(f + 4).unwrap();
        wait_for("the master's poll never ended", || {
            manager.sector_polls_idle()
        });
        drop(in_runtime);
        run_tasks(&runtime);
        assert!(
            masters.get_global_clock_frame_header(f + 3).is_ok(),
            "MASTER-BEACON-UNFETCHED: the master's poll did not fetch the header it lacked"
        );

        let engines = clock(f + 5);
        let in_runtime = runtime.enter();
        crate::app_engine::check_storage_epoch(
            f + 5,
            &pool.member,
            engines.clone(),
            source,
            &pool.global,
            &pool.publish,
            Arc::new(TestIdentity),
        );
        drop(in_runtime);
        run_tasks(&runtime);
        assert!(
            engines.get_global_clock_frame_header(f + 3).is_ok(),
            "ENGINE-BEACON-UNFETCHED: an engine's poll did not fetch the header it lacked"
        );
        gates(false);
    }
    /// The master of an active member polls each GLOBAL frame. It and an engine
    /// poll one frame once between them, whichever comes first, and send its
    /// messages once.
    #[test]
    fn the_master_and_an_engine_poll_a_frame_once() {
        let pool = Pool::new();
        let f = pool.frame;
        let mut active = seated(
            &pool.member,
            &[0x4E; 32],
            quil_types::consensus::ProverStatus::Active,
            1,
        );
        // Renewed for the epoch polled in: a lapsed seat is polled for by no
        // master.
        active.allocations[0].epoch = quil_types::consensus::epoch_for_frame(f);
        let registry = crate::test_support::TestProverRegistry::with_prover(active);
        let (manager, allocator) = master(
            &pool.member,
            Arc::new(registry),
            &pool.global,
            &pool.clock,
            None,
            &pool.publish,
        );
        let by_master = |frame: u64| {
            allocator.on_new_frame(frame).unwrap();
            wait_for("the master's poll never ended", || {
                manager.sector_polls_idle()
            });
            pool.recv.try_iter().count()
        };
        let polls = || PACING.polls.load(Ordering::Relaxed);
        let sent = by_master(f + 1);
        assert_eq!(
            (polls(), sent),
            (1, 1),
            "MASTER-UNPOLLED: polls and precommits sent by the master alone at the first frame"
        );
        let sent = sent + pool.poll(f + 1).len();
        assert!(
            polls() == 1 && sent == 1,
            "POLLED-TWICE: one frame, the master's first, was polled {} times, {sent} \
             precommits sent",
            polls()
        );
        let sent = pool.poll(f + 4).len();
        assert_eq!(
            (polls(), sent),
            (2, 1),
            "polls and precommits sent once an engine alone polled the second frame"
        );
        let sent = sent + by_master(f + 4);
        assert!(
            polls() == 2 && sent == 1,
            "POLLED-TWICE: two frames, the second an engine's first, were polled {} times, \
             {sent} precommits sent at the second",
            polls()
        );
        // The master still polls: at the second frame it found it polled.
        by_master(f + 5);
        assert_eq!(
            polls(),
            3,
            "MASTER-UNPOLLED: polls once the master alone took a third frame"
        );
        gates(false);
    }
    /// A member holding no seat, whatever sectors an earlier one left it,
    /// polls nothing from its master and sends nothing.
    #[test]
    fn a_member_without_seats_polls_no_sector() {
        use quil_types::consensus::ProverStatus;
        let pool = Pool::new();
        let registry = Arc::new(crate::test_support::TestProverRegistry::new());
        let (manager, allocator) = master(
            &pool.member,
            registry.clone(),
            &pool.global,
            &pool.clock,
            None,
            &pool.publish,
        );
        let filter = [0x4F; 32];
        // No longer a prover, refused, and a join that ran out unconfirmed.
        let expired = 1490 * quil_types::consensus::epoch_length_frames();
        let seatless = [
            None,
            Some(seated(&pool.member, &filter, ProverStatus::Rejected, 1)),
            Some(seated(
                &pool.member,
                &filter,
                ProverStatus::Joining,
                expired,
            )),
        ];
        let mut frame = pool.frame;
        let mut poll = |info: Option<quil_types::consensus::ProverInfo>| {
            registry.set_provers(info.into_iter().collect());
            frame += 1;
            allocator.on_new_frame(frame).unwrap();
            wait_for("the master's poll never ended", || {
                manager.sector_polls_idle()
            });
            (
                PACING.polls.load(Ordering::Relaxed),
                pool.recv.try_iter().count(),
            )
        };
        for info in seatless {
            let status = info.as_ref().map(|info| info.allocations[0].status);
            let polled = poll(info);
            assert_eq!(
                polled,
                (0, 0),
                "SEATLESS-POLLED: a member without a seat ({status:?}) polled or sent"
            );
        }
        let joining = seated(&pool.member, &filter, ProverStatus::Joining, 0);
        assert_eq!(poll(Some(joining)), (1, 1), "the same member, joining");
        gates(false);
    }
    #[test]
    fn engines_at_different_frames_poll_the_sector_pool_once_per_new_frame() {
        let pool = Pool::new();
        let f = pool.frame;
        // Application engines poll with the GLOBAL frame each has seen,
        // which lie a frame or more apart and arrive in any order. Only the
        // first poll of a new frame sends; a precommit sent at f + 1 is not
        // due again at f + 2.
        let sent: usize = [f + 1, f, f + 1, f, f + 2, f + 1, f + 2]
            .into_iter()
            .map(|frame| pool.poll(frame).len())
            .sum();
        assert_eq!(
            sent, 1,
            "flood: {sent} precommits from polls of two new frames, one wanted (polled-again)"
        );
        gates(false);
    }
    #[test]
    fn a_sectors_precommit_is_signed_once_and_resent_unchanged_while_global_takes_it() {
        use quil_execution::global_intrinsic::persistent_storage as protocol;
        use quil_execution::hypergraph_state::HypergraphState;
        let pool = Pool::new();
        let mut sends = Vec::new();
        for frame in pool.frame + 1..=pool.frame + 13 {
            sends.extend(pool.poll(frame).into_iter().map(|bytes| (frame, bytes)));
        }
        let state = HypergraphState::new(pool.global.clone());
        for (frame, bytes) in &sends {
            // Each copy still lands if GLOBAL takes it four frames later.
            protocol::check_capacity(frame + 4, &decoded(bytes), &state, &TestIdentity, &|_| {
                Err(unavailable("not known".into()))
            })
            .unwrap_or_else(|e| {
                panic!("stale: GLOBAL refuses the precommit sent at frame {frame}: {e}")
            });
        }
        for pair in sends.windows(2) {
            assert!(
                pair[1].0 >= pair[0].0 + 3,
                "flood: precommits went out at frames {} and {} (resent-sooner)",
                pair[0].0,
                pair[1].0
            );
        }
        let distinct: std::collections::BTreeSet<&Vec<u8>> =
            sends.iter().map(|(_, bytes)| bytes).collect();
        assert!(
            distinct.len() <= 3,
            "flood: {} distinct precommits signed in 13 frames (re-signed)",
            distinct.len()
        );
        assert!(
            sends.len() >= 4,
            "a precommit GLOBAL has not taken is still resent: {} sends",
            sends.len()
        );
        gates(false);
    }
    #[test]
    fn a_certificate_global_has_not_taken_is_resent_at_a_widening_interval() {
        use quil_execution::global_intrinsic::persistent_storage as protocol;
        use quil_execution::hypergraph_state::HypergraphState;
        let pool = Pool::new();
        let f = pool.frame;
        let precommit = pool.poll(f + 1).pop().expect("a precommit");
        let state = HypergraphState::new(pool.global.clone());
        let records =
            protocol::check_capacity(f + 1, &decoded(&precommit), &state, &TestIdentity, &|_| {
                Err(unavailable("not known".into()))
            })
            .unwrap();
        protocol::apply(&state, f + 1, &records).unwrap();
        state.commit().unwrap();
        pool.global.commit(f + 1).unwrap();
        let txn = pool.clock.new_transaction(false).unwrap();
        pool.clock
            .put_global_clock_frame(
                &quil_types::proto::global::GlobalFrame {
                    header: Some(quil_types::proto::global::GlobalFrameHeader {
                        frame_number: f + 2,
                        output: vec![9; 516],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                txn.as_ref(),
            )
            .unwrap();
        txn.commit().unwrap();
        let mut sends = Vec::new();
        for frame in f + 3..f + 64 {
            for bytes in pool.poll(frame) {
                let magic = decoded(&bytes).proof[..4].to_vec();
                assert!(magic == b"PSC2" || magic == b"PSC4", "only certificates");
                sends.push(frame);
            }
        }
        assert_eq!(
            sends.first(),
            Some(&(f + 3)),
            "the first certificate goes at once"
        );
        for pair in sends.windows(2) {
            assert!(
                pair[1] >= pair[0] + 15,
                "flood: certificates went out at frames {} and {} (resent-sooner)",
                pair[0],
                pair[1]
            );
        }
        assert!(
            sends.len() >= 3,
            "a certificate GLOBAL has not taken is still resent: {sends:?}"
        );
        gates(false);
    }
    /// A sector whose precommit GLOBAL has not committed when the epoch
    /// reaches its target moves to the next epoch, and GLOBAL takes that
    /// precommit: in the target's own epoch, which GLOBAL would still take
    /// it in, once that epoch has passed, and after a poll gap of an epoch,
    /// as a node down for one leaves it. It signed the passed epoch's
    /// precommit again, which GLOBAL refuses at every frame, for two
    /// epochs.
    #[test]
    fn a_sector_whose_precommit_target_passed_uncommitted_moves_to_the_next_epoch() {
        let pool = Pool::new();
        assert_eq!(pool.poll(pool.frame + 1).len(), 1, "a precommit for 1500");
        let length = quil_types::consensus::epoch_length_frames();
        let mut stored = 1500u64;
        for epoch in [1500u64, 1501, 1503] {
            let at = epoch * length + 2;
            let sent = pool.poll(at);
            let taken = precommits_taken(&pool.global, at, &sent);
            let target = fs::read(pool.path.join("capacity-target")).unwrap();
            let next = epoch + 1;
            assert!(
                sent.len() == 1 && taken == 1 && target == next.to_be_bytes(),
                "PAST_TARGET: in epoch {epoch} a sector whose precommit for {stored} GLOBAL \
                 never committed sent {} precommits, {taken} of which GLOBAL takes, targeting \
                 {target:?}, not one for {next}",
                sent.len()
            );
            stored = next;
        }
        gates(false);
    }
    /// A pool whose sector's precommit for 1500 GLOBAL committed, with the
    /// GLOBAL frame its certificate's beacon comes from.
    fn committed_precommit_pool() -> Pool {
        use quil_execution::global_intrinsic::persistent_storage as protocol;
        use quil_execution::hypergraph_state::HypergraphState;
        let pool = Pool::new();
        let f = pool.frame;
        let precommit = pool.poll(f + 1).pop().expect("a precommit");
        let state = HypergraphState::new(pool.global.clone());
        let records =
            protocol::check_capacity(f + 1, &decoded(&precommit), &state, &TestIdentity, &|_| {
                Err(unavailable("not known".into()))
            })
            .unwrap();
        protocol::apply(&state, f + 1, &records).unwrap();
        state.commit().unwrap();
        pool.global.commit(f + 1).unwrap();
        let txn = pool.clock.new_transaction(false).unwrap();
        pool.clock
            .put_global_clock_frame(
                &quil_types::proto::global::GlobalFrame {
                    header: Some(quil_types::proto::global::GlobalFrameHeader {
                        frame_number: f + 2,
                        output: vec![9; 516],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                txn.as_ref(),
            )
            .unwrap();
        txn.commit().unwrap();
        pool
    }

    /// A sector whose precommit GLOBAL committed keeps its target as the
    /// epoch reaches and passes it, through the two epochs GLOBAL takes its
    /// certificate in, and sends that certificate there, never a precommit
    /// for another epoch.
    #[test]
    fn a_sector_with_a_committed_precommit_keeps_its_target_for_the_certificate() {
        let pool = committed_precommit_pool();
        let f = pool.frame;
        let length = quil_types::consensus::epoch_length_frames();
        for at in [
            f + 3,
            1500 * length + 2,
            1501 * length + 2,
            1502 * length + 2,
        ] {
            let magics: Vec<Vec<u8>> = pool
                .poll(at)
                .iter()
                .map(|bytes| decoded(bytes).proof[..4].to_vec())
                .collect();
            let target = fs::read(pool.path.join("capacity-target")).unwrap();
            assert!(
                !magics.is_empty()
                    && magics.iter().all(|m| m == b"PSC2" || m == b"PSC4")
                    && target == 1500u64.to_be_bytes(),
                "COMMITTED_KEPT: at frame {at} a sector whose precommit for 1500 GLOBAL \
                 committed sent {magics:?}, targeting {target:?}, not its certificate for 1500"
            );
        }
        gates(false);
    }
    /// A sector's committed target ends where GLOBAL refuses its
    /// certificate (`CapacityMessage::refused_from`): from that frame's
    /// epoch on it sends no certificate and targets a later epoch.
    #[test]
    fn a_committed_targets_certificate_stops_where_global_refuses_it() {
        use quil_execution::global_intrinsic::persistent_storage as protocol;
        let pool = committed_precommit_pool();
        let certificate = pool.poll(1500 * quil_types::consensus::epoch_length_frames() + 2);
        let certificate = decoded(certificate.first().expect("premise: a certificate"));
        assert!(!certificate.proof.is_empty(), "premise: a certificate");
        let refused_from = protocol::CapacityMessage::decode(&certificate)
            .unwrap()
            .refused_from();
        let late = quil_types::consensus::epoch_for_frame(refused_from);
        let at = quil_types::consensus::epoch_start_frame(late) + 2;
        let sent: Vec<(u64, bool)> = pool
            .poll(at)
            .iter()
            .map(|bytes| {
                let message = protocol::CapacityMessage::decode(&decoded(bytes)).unwrap();
                (message.epoch, !message.proof.is_empty())
            })
            .collect();
        let certificates = sent.iter().filter(|sent| **sent == (1500, true)).count();
        let target = fs::read(pool.path.join("capacity-target")).unwrap();
        eprintln!("REACH late-target epoch={late} sent={sent:?} target={target:?}");
        assert!(
            certificates == 0 && target != 1500u64.to_be_bytes(),
            "LATE_TARGET: in epoch {late}, from whose start GLOBAL refuses a certificate for \
             1500 ({} late epochs), the sector sent {certificates} certificates, targeting \
             {target:?}",
            protocol::CERTIFICATE_LATE_EPOCHS
        );
        gates(false);
    }
    /// GLOBAL's refusal of a precommit for an epoch already passed names
    /// that epoch, the current one and the frame it was signed at, which
    /// tell a sender signing for a passed epoch from a late copy.
    #[test]
    fn global_names_the_epochs_of_a_precommit_it_refuses_as_passed() {
        use quil_execution::global_intrinsic::persistent_storage as protocol;
        use quil_execution::hypergraph_state::HypergraphState;
        let pool = Pool::new();
        let f = pool.frame;
        let precommit = pool.poll(f + 1).pop().expect("a precommit");
        let at = 1501 * quil_types::consensus::epoch_length_frames() + 2;
        let state = HypergraphState::new(pool.global.clone());
        let refused =
            protocol::check_capacity(at, &decoded(&precommit), &state, &TestIdentity, &|_| {
                Err(unavailable("not known".into()))
            })
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        let named = format!("epoch 1500, current 1501, signed_at {}", f + 1);
        assert!(
            refused.contains(&named),
            "PAST_REASON: GLOBAL refused a precommit for a passed epoch with {refused:?}, not \
             naming {named:?}"
        );
        gates(false);
    }
}

pub(super) mod readiness;
