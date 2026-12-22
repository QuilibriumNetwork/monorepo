//! CPU batching and bounded-memory graph/column storage for SDR labelling.
//! Callbacks stay on the requesting thread; independent replicas occupy SIMD
//! lanes. A cancelled lane never cancels another member's work.

use crate::storage_kernel::Lane;
use crate::{sdr, storage_hash as hash};
use hash::{Digest, Domain, Kernel, Packed, PackedDigest};
use p3_field::{PackedValue, PrimeCharacteristicRing};
use std::{
    cell::Cell,
    collections::HashMap,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender},
        Arc, Mutex, OnceLock, TryLockError, Weak,
    },
    time::Duration,
};

static COMPUTE_COUNTS: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];
pub(crate) fn metrics() -> crate::storage_proof::LabelComputeMetrics {
    let counts = COMPUTE_COUNTS.each_ref().map(|n| n.load(Ordering::Relaxed));
    crate::storage_proof::LabelComputeMetrics {
        packing_width: hash::packing_width(),
        graphs_built: counts[0],
        resident_graphs_built: counts[1],
        graph_cache_hits: counts[2],
        resident_columns_created: counts[3],
        scalar_batches: counts[4],
        packed_batches: counts[5],
    }
}

const BLOCK: usize = 1024;
thread_local! {
    // Unadmitted crypto callers retain bounded scratch storage. Node callers
    // opt into resident buffers only under their matching RAM reservation.
    static MEMORY_BUDGET: Cell<u64> = const { Cell::new(16 << 20) };
}
pub(crate) fn with_memory_budget<R>(bytes: u64, work: impl FnOnce() -> R) -> R {
    struct Restore(u64);
    impl Drop for Restore {
        fn drop(&mut self) {
            MEMORY_BUDGET.set(self.0);
        }
    }
    let _restore = Restore(MEMORY_BUDGET.replace(bytes));
    work()
}
fn memory_budget() -> u64 {
    MEMORY_BUDGET.get()
}
fn resident_columns(n: usize, budget: u64) -> bool {
    (n as u64).saturating_mul(hash::DIGEST_BYTES as u64) <= budget
}
fn resident_graph(key: GraphKey, budget: u64) -> bool {
    let columns = if resident_columns(key.n, budget) {
        (key.n as u64).saturating_mul(hash::DIGEST_BYTES as u64)
    } else {
        0
    };
    (key.n as u64)
        .saturating_mul((key.drg + key.expander) as u64)
        .saturating_mul(4)
        <= budget.saturating_sub(columns)
}
const BATCH_WAIT: Duration = Duration::from_millis(2);

static SCRATCH_DIRECTORY: OnceLock<std::path::PathBuf> = OnceLock::new();
pub(crate) fn set_scratch_directory(path: std::path::PathBuf) {
    if std::fs::create_dir_all(&path).is_ok() {
        let _ = SCRATCH_DIRECTORY.set(path);
    }
}
fn scratch_file() -> std::io::Result<File> {
    match SCRATCH_DIRECTORY.get() {
        Some(dir) => tempfile::tempfile_in(dir),
        None => tempfile::tempfile(),
    }
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct GraphKey {
    n: usize,
    drg: usize,
    expander: usize,
}

struct Graph {
    key: GraphKey,
    storage: GraphStorage,
}
enum GraphStorage {
    Memory(Vec<u32>),
    Disk(Mutex<File>),
    Derived,
}

#[cfg(test)]
fn graph(key: GraphKey) -> Arc<Graph> {
    graph_until(key, memory_budget(), &|| false)
}
fn graph_until(key: GraphKey, budget: u64, stop: &dyn Fn() -> bool) -> Arc<Graph> {
    // Each geometry/backend has its own construction lock. Unrelated graphs
    // build concurrently, but followers never derive another copy of this one.
    type Slot = Arc<Mutex<Weak<Graph>>>;
    type Cache = HashMap<(GraphKey, bool), Slot>;
    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
    let resident = resident_graph(key, budget);
    let slot = {
        let mut cache = CACHE
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.retain(|_, slot| {
            Arc::strong_count(slot) > 1
                || match slot.try_lock() {
                    Ok(graph) => graph.strong_count() > 0,
                    Err(_) => true,
                }
        });
        cache.entry((key, resident)).or_default().clone()
    };
    let mut cached = loop {
        if stop() {
            return Arc::new(Graph {
                key,
                storage: GraphStorage::Derived,
            });
        }
        match slot.try_lock() {
            Ok(guard) => break guard,
            Err(TryLockError::Poisoned(error)) => break error.into_inner(),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(10)),
        }
    };
    if let Some(graph) = cached.upgrade() {
        COMPUTE_COUNTS[2].fetch_add(1, Ordering::Relaxed);
        return graph;
    }
    let bytes = key
        .n
        .saturating_mul(key.drg + key.expander)
        .saturating_mul(4);
    COMPUTE_COUNTS[0].fetch_add(1, Ordering::Relaxed);
    let storage = if resident {
        COMPUTE_COUNTS[1].fetch_add(1, Ordering::Relaxed);
        let mut rows = Vec::with_capacity(bytes / 4);
        for at in (0..key.n).step_by(BLOCK) {
            if stop() {
                return Arc::new(Graph {
                    key,
                    storage: GraphStorage::Derived,
                });
            }
            rows.extend(derive_rows(key, at, BLOCK.min(key.n - at)));
        }
        GraphStorage::Memory(rows)
    } else {
        // The graph is deterministic and contains no key or replica data.
        // Failure to create scratch storage falls back to bounded derivation.
        match scratch_file().and_then(|mut file| {
            for at in (0..key.n).step_by(BLOCK) {
                if stop() {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                let rows = derive_rows(key, at, BLOCK.min(key.n - at));
                let bytes: Vec<u8> = rows.iter().flat_map(|v| v.to_le_bytes()).collect();
                file.write_all(&bytes)?;
            }
            Ok(file)
        }) {
            Ok(file) => GraphStorage::Disk(Mutex::new(file)),
            Err(_) => GraphStorage::Derived,
        }
    };
    let result = Arc::new(Graph { key, storage });
    if !stop() {
        *cached = Arc::downgrade(&result);
    }
    result
}

pub(crate) fn with_prepared_graph<R>(n: usize, work: impl FnOnce() -> R) -> (R, bool) {
    let graph = graph_until(
        GraphKey {
            n,
            drg: 6,
            expander: 8,
        },
        memory_budget(),
        &|| false,
    );
    let prepared = !matches!(graph.storage, GraphStorage::Derived);
    let result = work();
    drop(graph);
    (result, prepared)
}

fn derive_rows(key: GraphKey, at: usize, count: usize) -> Vec<u32> {
    let width = key.drg + key.expander;
    let mut rows = vec![0; count * width];
    let (mut drg, mut expander) = (Vec::new(), Vec::new());
    for (i, row) in rows.chunks_exact_mut(width).enumerate() {
        sdr::drg_parents((at + i) as u64, key.drg, &mut drg);
        sdr::expander_parents((at + i) as u64, key.expander, key.n as u64, &mut expander);
        for (slot, &parent) in row[..key.drg].iter_mut().zip(&drg) {
            *slot = parent as u32;
        }
        for (slot, &parent) in row[key.drg..].iter_mut().zip(&expander) {
            *slot = parent as u32;
        }
    }
    rows
}

impl Graph {
    fn rows(&self, at: usize, count: usize) -> std::io::Result<Vec<u32>> {
        let width = self.key.drg + self.key.expander;
        match &self.storage {
            GraphStorage::Memory(table) => Ok(table[at * width..(at + count) * width].to_vec()),
            GraphStorage::Derived => Ok(derive_rows(self.key, at, count)),
            GraphStorage::Disk(file) => {
                let mut bytes = vec![0; count * width * 4];
                let mut file = file.lock().unwrap_or_else(|e| e.into_inner());
                file.seek(SeekFrom::Start((at * width * 4) as u64))?;
                file.read_exact(&mut bytes)?;
                Ok(bytes
                    .chunks_exact(4)
                    .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                    .collect())
            }
        }
    }
}

enum Columns {
    Memory(Vec<Digest>),
    Disk { file: File, n: usize },
}
impl Columns {
    fn new(n: usize, budget: u64) -> std::io::Result<Self> {
        Self::new_with(n, budget, scratch_file)
    }

    fn new_with(
        n: usize,
        budget: u64,
        create: impl FnOnce() -> std::io::Result<File>,
    ) -> std::io::Result<Self> {
        if !resident_columns(n, budget) {
            let file = create()?;
            file.set_len((n * hash::DIGEST_BYTES) as u64)?;
            return Ok(Self::Disk { file, n });
        }
        COMPUTE_COUNTS[3].fetch_add(1, Ordering::Relaxed);
        Ok(Self::Memory(vec![hash::ZERO; n]))
    }
    fn update(&mut self, kernel: Kernel, layer: &[Digest]) -> std::io::Result<()> {
        match self {
            Self::Memory(columns) => hash::fold_with(kernel, columns, layer),
            Self::Disk { file, n } => {
                if layer.len() != *n {
                    return Err(std::io::ErrorKind::InvalidData.into());
                }
                for (block, labels) in layer.chunks(BLOCK).enumerate() {
                    let offset = (block * BLOCK * hash::DIGEST_BYTES) as u64;
                    let mut bytes = vec![0; labels.len() * hash::DIGEST_BYTES];
                    file.seek(SeekFrom::Start(offset))?;
                    file.read_exact(&mut bytes)?;
                    let mut columns =
                        hash::digests_from_bytes(&bytes).ok_or(std::io::ErrorKind::InvalidData)?;
                    hash::fold_with(kernel, &mut columns, labels);
                    file.seek(SeekFrom::Start(offset))?;
                    file.write_all(&hash::digests_to_bytes(&columns))?;
                }
            }
        }
        Ok(())
    }
    fn finish(self) -> std::io::Result<Vec<Digest>> {
        match self {
            Self::Memory(columns) => Ok(columns),
            Self::Disk { mut file, n } => {
                file.seek(SeekFrom::Start(0))?;
                // Decode in bounded chunks: do not retain a second full byte copy.
                let mut columns = Vec::with_capacity(n);
                for at in (0..n).step_by(BLOCK) {
                    let mut bytes = vec![0; BLOCK.min(n - at) * hash::DIGEST_BYTES];
                    file.read_exact(&mut bytes)?;
                    columns.extend(
                        hash::digests_from_bytes(&bytes).ok_or(std::io::ErrorKind::InvalidData)?,
                    );
                }
                Ok(columns)
            }
        }
    }
}

/// The batch a leaf's labels are computed in now, which the leaf's admission
/// reads too: leaves in one batch start, pause and end each layer together.
#[derive(Debug, Clone, Default)]
pub struct BatchId(Arc<AtomicU64>);

impl BatchId {
    /// The batch, of two leaves or more; `None` while the leaf is in none.
    pub fn get(&self) -> Option<u64> {
        Some(self.0.load(Ordering::Acquire)).filter(|&id| id != 0)
    }

    fn set(&self, id: u64) {
        self.0.store(id, Ordering::Release);
    }

    /// Put `leaves` in a batch of their own, as computing them together does.
    pub fn join(leaves: &[&BatchId]) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        leaves.iter().for_each(|leaf| leaf.set(id));
    }

    /// Take the leaf out of its batch.
    pub fn leave(&self) {
        self.set(0);
    }
}

/// What a producer labels a leaf with.
#[derive(Debug, Clone)]
pub struct Labeller {
    kernel: Kernel,
    batch: Option<BatchId>,
}

impl Labeller {
    /// For a label due now: computed alone, waiting for no other leaf.
    pub fn alone(kernel: Kernel) -> Self {
        Self {
            kernel,
            batch: None,
        }
    }

    /// For a leaf labelled ahead: computed with others ready at the same
    /// time, `batch` saying with which.
    pub fn batched(kernel: Kernel, batch: &BatchId) -> Self {
        Self {
            kernel,
            batch: Some(batch.clone()),
        }
    }

    /// Its kernel, the generic one once that gave a wrong result.
    pub fn kernel(&self) -> Kernel {
        self.kernel.live()
    }
}

/// What a leaf's labelling hands its caller.
pub enum Step<'a> {
    /// The layer of this index, whole.
    Layer(usize, &'a [Digest]),
    /// Every layer handed over so far may be wrong: forget them. The layers
    /// come again from the first, unless the labelling is stopped.
    Restart,
}

/// A layer, or after the last the column digests, of a request's `attempt`.
struct Message {
    attempt: u64,
    index: usize,
    nodes: Arc<Vec<Digest>>,
}

struct Request {
    kernel: Kernel,
    batch: Option<BatchId>,
    memory_budget: u64,
    layers: usize,
    n: usize,
    key: Digest,
    sender: SyncSender<Message>,
    /// Raised when the labels handed over so far may be wrong.
    attempt: Arc<AtomicU64>,
    cancelled: Arc<AtomicBool>,
    released: Arc<AtomicBool>,
}
impl Request {
    fn message(&self, index: usize, nodes: Arc<Vec<Digest>>) -> Message {
        Message {
            attempt: self.attempt.load(Ordering::Acquire),
            index,
            nodes,
        }
    }

    /// Its buffers are gone and it is in no batch any more.
    fn release(&self) {
        // Once: the caller may label its next leaf with the same batch id.
        if self.released.load(Ordering::Acquire) {
            return;
        }
        if let Some(batch) = &self.batch {
            batch.leave();
        }
        self.released.store(true, Ordering::Release);
    }
}
impl Drop for Request {
    fn drop(&mut self) {
        self.release();
    }
}

/// The caller owns its callback and cancellation check; no borrowed callback
/// crosses a thread boundary. A zero-capacity channel bounds layer copies.
///
/// Labels that may batch do with others of the same kernel. After a wrong
/// label the batch is computed again without it, `on_step` told to restart.
pub(crate) fn label(
    labeller: &Labeller,
    n: usize,
    key: Digest,
    layers: usize,
    on_step: &mut dyn FnMut(Step),
    stop: &dyn Fn() -> bool,
) -> Option<(Vec<Digest>, Vec<Digest>)> {
    if stop() {
        return None;
    }
    let (sender, receiver) = mpsc::sync_channel(0);
    let cancelled = Arc::new(AtomicBool::new(false));
    struct Cancel {
        cancelled: Arc<AtomicBool>,
        released: Arc<AtomicBool>,
    }
    impl Drop for Cancel {
        fn drop(&mut self) {
            self.cancelled.store(true, Ordering::Relaxed);
            // Admission remains held until the worker actually releases this
            // lane's arrays. Cancellation cannot lend the same RAM twice.
            while !self.released.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    let released = Arc::new(AtomicBool::new(false));
    let _cancel = Cancel {
        cancelled: cancelled.clone(),
        released: released.clone(),
    };
    let attempt = Arc::new(AtomicU64::new(0));
    static QUEUE: Mutex<Vec<Request>> = Mutex::new(Vec::new());
    let request = Request {
        kernel: labeller.kernel,
        batch: labeller.batch.clone(),
        memory_budget: memory_budget(),
        layers,
        n,
        key,
        sender,
        attempt: attempt.clone(),
        cancelled,
        released,
    };
    submit(&QUEUE, request);
    receive(n, layers, receiver, &attempt, on_step, stop)
}

/// Resume verified whole layers using the same bounded graph and columns as
/// fresh workers. Kept layers are never handed to the writer again. Should the
/// kernel go off, every layer is folded again, `kept` ones read again and the
/// others labelled again: they are generic, so none is handed over twice.
#[allow(clippy::too_many_arguments)] // label's, and the kept layers with their reader
pub(crate) fn label_resume(
    labeller: &Labeller,
    n: usize,
    key: Digest,
    layers: usize,
    kept: usize,
    read_layer: &mut dyn FnMut(usize, &mut [Digest]) -> bool,
    on_step: &mut dyn FnMut(Step),
    stop: &dyn Fn() -> bool,
) -> Option<(Vec<Digest>, Vec<Digest>)> {
    if kept == 0 {
        return label(labeller, n, key, layers, on_step, stop);
    }
    // It may wait for long, and is asked no more once it said so.
    let stopped = Cell::new(false);
    let stop = || {
        if !stopped.get() {
            stopped.set(stop());
        }
        stopped.get()
    };
    let mut handed = kept;
    labeller.kernel().trusted(|kernel| {
        let from = kept..layers;
        resume_once(
            kernel,
            n,
            key,
            from,
            &mut handed,
            read_layer,
            on_step,
            &stop,
        )
    })
}

/// [`label_resume`] from the layers below `labelled`, handing over those from
/// `handed` on. `None` too when `kernel` went off.
#[allow(clippy::too_many_arguments)] // label_resume's
fn resume_once(
    kernel: Kernel,
    n: usize,
    key: Digest,
    labelled: std::ops::Range<usize>,
    handed: &mut usize,
    read_layer: &mut dyn FnMut(usize, &mut [Digest]) -> bool,
    on_step: &mut dyn FnMut(Step),
    stop: &dyn Fn() -> bool,
) -> Option<(Vec<Digest>, Vec<Digest>)> {
    let (kept, layers) = (labelled.start, labelled.end);
    if stop() {
        return None;
    }
    let mut columns = match Columns::new(n, memory_budget()) {
        Ok(columns) => columns,
        Err(error) => {
            tracing::warn!(%error, "storage label scratch I/O failed; no unreserved column buffer allocated");
            return None;
        }
    };
    let mut prev = vec![hash::ZERO; n];
    for layer in 0..kept {
        if stop() || !read_layer(layer, &mut prev) {
            return None;
        }
        columns.update(kernel, &prev).ok()?;
        if kernel.is_off() {
            return None;
        }
    }
    if kept == layers {
        return Some((prev, columns.finish().ok()?));
    }
    let graph = graph_until(
        GraphKey {
            n,
            drg: 6,
            expander: 8,
        },
        memory_budget(),
        stop,
    );
    let mut cur = vec![hash::ZERO; n];
    for layer in labelled {
        for at in (0..n).step_by(BLOCK) {
            if stop() {
                return None;
            }
            let count = BLOCK.min(n - at);
            let rows = graph.rows(at, count).ok()?;
            for v in at..at + count {
                let row = &rows[(v - at) * 14..(v - at + 1) * 14];
                cur[v] = crate::storage_proof::label(
                    &key,
                    layer,
                    v as u64,
                    &mut row[..6].iter().map(|&p| cur[p as usize]),
                    &mut row[6..].iter().map(|&p| prev[p as usize]),
                    &sdr::SdrParams {
                        layers,
                        ..sdr::SdrParams::default()
                    },
                );
            }
        }
        columns.update(kernel, &cur).ok()?;
        if kernel.is_off() {
            return None;
        }
        if layer >= *handed {
            on_step(Step::Layer(layer, &cur));
            *handed = layer + 1;
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    drop(cur);
    drop(graph);
    Some((prev, columns.finish().ok()?))
}

/// Compute a label due now alone at once; queue one that may batch.
fn submit(queue: &'static Mutex<Vec<Request>>, request: Request) {
    if request.batch.is_some() {
        return enqueue(queue, request);
    }
    // Should the thread not start, the request drops: its caller gets none.
    let _ = std::thread::Builder::new()
        .name("storage-labels".into())
        .spawn(move || run(queue, vec![request]));
}

/// Queue `request` for the worker, started unless one is already due.
fn enqueue(queue: &'static Mutex<Vec<Request>>, request: Request) {
    let mut waiting = queue.lock().unwrap_or_else(|e| e.into_inner());
    let launch = waiting.is_empty();
    waiting.push(request);
    drop(waiting);
    if launch {
        launch_worker(queue);
    }
}

fn launch_worker(queue: &'static Mutex<Vec<Request>>) {
    let spawned = std::thread::Builder::new()
        .name("storage-labels".into())
        .spawn(move || {
            std::thread::sleep(BATCH_WAIT);
            let mut waiting = queue.lock().unwrap_or_else(|e| e.into_inner());
            if waiting.is_empty() {
                return;
            }
            let first = waiting.remove(0);
            let mut requests = vec![first];
            let n = requests[0].n;
            let kernel = requests[0].kernel;
            let lanes = kernel.lanes();
            let mut index = 0;
            while index < waiting.len() && requests.len() < lanes {
                let other = waiting[index].n;
                if waiting[index].kernel.same(kernel)
                    && waiting[index].layers == requests[0].layers
                    && n.max(other) - n.min(other) <= n.min(other) / 8
                {
                    requests.push(waiting.remove(index));
                } else {
                    index += 1;
                }
            }
            let more = !waiting.is_empty();
            drop(waiting);
            // Queued work must not wait for this batch to finish: callers already
            // hold their memory/core admission reservations.
            if more {
                launch_worker(queue);
            }
            run(queue, requests);
        });
    if spawned.is_err() {
        queue.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

/// Compute a batch; should its kernel go off, queue it again without it.
fn run(queue: &'static Mutex<Vec<Request>>, mut requests: Vec<Request>) {
    match compute(&requests) {
        Ok(Ended::Done) => {}
        Ok(Ended::KernelOff) => {
            // A lane released had its column digests before the kernel went
            // off, and its batch id may be its caller's next leaf's.
            requests.retain(|request| {
                !request.cancelled.load(Ordering::Relaxed)
                    && !request.released.load(Ordering::Acquire)
            });
            for request in &mut requests {
                request.attempt.fetch_add(1, Ordering::AcqRel);
                request.kernel = Kernel::Generic;
                if let Some(batch) = &request.batch {
                    batch.leave();
                }
            }
            requests
                .into_iter()
                .for_each(|request| submit(queue, request));
        }
        Err(error) => {
            tracing::warn!(%error, "storage label scratch I/O failed; no incomplete labels accepted");
        }
    }
}

/// How a batch ended.
enum Ended {
    /// Every lane is delivered or cancelled.
    Done,
    /// The kernel is off, here or in another batch, so no label or column
    /// digest of it is trusted. Every lane's request not yet released is
    /// still open, its buffers released.
    KernelOff,
}

/// Hand a request's layers to `on_step` until its column digests come.
///
/// A restart is told before anything else is done: `on_step` may keep its
/// layers past a stop, and wrong ones must not be among them.
fn receive(
    n: usize,
    layers: usize,
    receiver: Receiver<Message>,
    attempt: &AtomicU64,
    on_step: &mut dyn FnMut(Step),
    stop: &dyn Fn() -> bool,
) -> Option<(Vec<Digest>, Vec<Digest>)> {
    let mut last = None;
    let (mut seen, mut delivered) = (attempt.load(Ordering::Acquire), false);
    loop {
        // `stop` may wait for long.
        let stopped = stop();
        let received = match stopped {
            true => Err(mpsc::RecvTimeoutError::Timeout),
            false => receiver.recv_timeout(Duration::from_millis(10)),
        };
        let now = attempt.load(Ordering::Acquire);
        if now != seen {
            seen = now;
            last = None;
            if std::mem::take(&mut delivered) {
                on_step(Step::Restart);
            }
        }
        if stopped {
            return None;
        }
        let message = match received {
            Ok(message) if message.attempt != seen => continue,
            Ok(message) if message.nodes.len() == n => message,
            Ok(_) | Err(mpsc::RecvTimeoutError::Disconnected) => return None,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
        };
        let Message { index, nodes, .. } = message;
        if index < layers {
            on_step(Step::Layer(index, &nodes));
            delivered = true;
            if index + 1 == layers {
                last = Some(nodes);
            }
        } else {
            let last = Arc::try_unwrap(last?).unwrap_or_else(|nodes| (*nodes).clone());
            let columns = Arc::try_unwrap(nodes).unwrap_or_else(|nodes| (*nodes).clone());
            return Some((last, columns));
        }
    }
}

fn compute(requests: &[Request]) -> std::io::Result<Ended> {
    let layers = requests[0].layers;
    debug_assert!(requests.iter().all(|request| request.layers == layers));
    let n = requests.iter().map(|r| r.n).max().unwrap_or(0);
    if requests.iter().all(|r| r.cancelled.load(Ordering::Relaxed)) {
        return Ok(Ended::Done);
    }
    if requests.len() == 1 {
        return compute_scalar(&requests[0]);
    }
    let kernel = requests[0].kernel.live();
    if requests.len() > kernel.lanes() {
        // Another batch turned the kernel off since this one was formed.
        return Ok(Ended::KernelOff);
    }
    COMPUTE_COUNTS[5].fetch_add(1, Ordering::Relaxed);
    let batch: Vec<&BatchId> = (requests.iter())
        .filter(|r| !r.cancelled.load(Ordering::Relaxed))
        .filter_map(|r| r.batch.as_ref())
        .collect();
    BatchId::join(&batch);
    let mut graphs: Vec<_> = requests
        .iter()
        .map(|r| {
            if r.cancelled.load(Ordering::Relaxed) {
                None
            } else {
                Some(graph_until(
                    GraphKey {
                        n: r.n,
                        drg: 6,
                        expander: 8,
                    },
                    r.memory_budget,
                    &|| r.cancelled.load(Ordering::Relaxed),
                ))
            }
        })
        .collect();
    let mut columns: Vec<_> = requests
        .iter()
        .map(|r| Columns::new(r.n, r.memory_budget))
        .collect::<std::io::Result<Vec<_>>>()?;
    let zero = [Packed::ZERO; 8];
    let key: PackedDigest = std::array::from_fn(|j| {
        Packed::from_fn(|lane| requests.get(lane).map_or(hash::ZERO[j], |r| r.key[j]))
    });
    // Store only real scalar lanes. SIMD packing happens at the hash, so
    // partial batches never allocate phantom replicas or pad short leaves.
    let mut prev: Vec<Arc<Vec<Digest>>> = requests
        .iter()
        .map(|r| Arc::new(vec![hash::ZERO; r.n]))
        .collect();
    let mut cur: Vec<Vec<Digest>> = requests.iter().map(|r| vec![hash::ZERO; r.n]).collect();
    for layer in 0..layers {
        for at in (0..n).step_by(BLOCK) {
            release_cancelled(
                requests,
                &mut prev,
                &mut cur,
                &mut columns,
                &mut graphs,
                None,
            );
            if requests.iter().all(|r| r.cancelled.load(Ordering::Relaxed)) {
                return Ok(Ended::Done);
            }
            let rows: Vec<_> = graphs
                .iter()
                .map(|g| match g {
                    Some(g) => g.rows(at.min(g.key.n), BLOCK.min(g.key.n.saturating_sub(at))),
                    None => Ok(Vec::new()),
                })
                .collect::<std::io::Result<_>>()?;
            if let Kernel::Avx2(token) = kernel {
                let mut lanes: Vec<Lane> = (requests.iter().zip(&rows).zip(&prev).zip(&mut cur))
                    .map(|(((request, rows), below), layer)| Lane {
                        key: &request.key,
                        rows,
                        below,
                        layer,
                    })
                    .collect();
                token.label_block(&mut lanes, layer, at);
                if !labels_agree(&lanes, layer, at) {
                    token.turn_off(WRONG_LABEL);
                }
                // Off in this batch or another: none of its labels is trusted.
                if kernel.is_off() {
                    return Ok(Ended::KernelOff);
                }
                continue;
            }
            for v in at..(at + BLOCK).min(n) {
                let mut absorber = hash::PackedAbsorber::new(Domain::Label, 128);
                absorber.absorb_digest(&key);
                let mut header = zero;
                header[0] = Packed::from(hash::felt(layer as u32));
                header[1] = Packed::from(hash::felt(v as u32));
                absorber.absorb_digest(&header);
                for parent in 0..14 {
                    let digest = std::array::from_fn(|j| {
                        Packed::from_fn(|lane| {
                            let Some(request) = requests.get(lane) else {
                                return hash::ZERO[j];
                            };
                            if v >= request.n
                                || request.cancelled.load(Ordering::Relaxed)
                                || (parent < 6 && v == 0)
                                || (parent >= 6 && layer == 0)
                            {
                                return hash::ZERO[j];
                            }
                            let p = rows[lane][(v - at) * 14 + parent] as usize;
                            if parent < 6 {
                                cur[lane][p][j]
                            } else {
                                prev[lane][p][j]
                            }
                        })
                    });
                    absorber.absorb_digest(&digest);
                }
                let result = absorber.finish();
                for (lane, request) in requests.iter().enumerate() {
                    if v < request.n && !request.cancelled.load(Ordering::Relaxed) {
                        cur[lane][v] = std::array::from_fn(|j| result[j].as_slice()[lane]);
                    }
                }
            }
        }
        for (lane, request) in requests.iter().enumerate() {
            if request.cancelled.load(Ordering::Relaxed) {
                continue;
            }
            columns[lane].update(kernel, &cur[lane])?;
            let nodes = Arc::new(std::mem::take(&mut cur[lane]));
            let message = request.message(layer, nodes.clone());
            let delivered = deliver(kernel, request, message, &mut || {
                release_cancelled(
                    requests,
                    &mut prev,
                    &mut cur,
                    &mut columns,
                    &mut graphs,
                    Some(lane),
                );
            });
            if delivered == Delivered::KernelOff {
                return Ok(Ended::KernelOff);
            }
            if delivered == Delivered::Gone {
                request.cancelled.store(true, Ordering::Relaxed);
                drop(nodes);
                release_cancelled(
                    requests,
                    &mut prev,
                    &mut cur,
                    &mut columns,
                    &mut graphs,
                    None,
                );
                continue;
            }
            // The synchronous delivery waits until the preceding layer's
            // callback ended. Its buffer can be reused without a full copy.
            let old = std::mem::replace(&mut prev[lane], nodes);
            cur[lane] = Arc::try_unwrap(old).unwrap_or_else(|nodes| (*nodes).clone());
        }
    }
    if kernel.is_off() {
        return Ok(Ended::KernelOff);
    }
    prev.fill_with(Default::default);
    cur.fill_with(Default::default);
    graphs.fill_with(|| None);
    for (lane, request) in requests.iter().enumerate() {
        let own = std::mem::replace(&mut columns[lane], Columns::Memory(Vec::new()));
        if !request.cancelled.load(Ordering::Relaxed) {
            let nodes = Arc::new(own.finish()?);
            // Its caller may be long with the last layer: the others' memory
            // does not wait for it.
            let message = request.message(layers, nodes);
            let delivered = deliver(kernel, request, message, &mut || {
                release_cancelled(
                    requests,
                    &mut prev,
                    &mut cur,
                    &mut columns,
                    &mut graphs,
                    Some(lane),
                );
            });
            // The lanes before have their columns, and are released.
            if delivered == Delivered::KernelOff {
                return Ok(Ended::KernelOff);
            }
        } else {
            drop(own);
        }
        request.release();
    }
    Ok(Ended::Done)
}

/// How [`deliver`] ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Delivered {
    Taken,
    /// The request is cancelled or its caller gone.
    Gone,
    /// The kernel went off, here or in another batch, while the caller had
    /// not taken it: nothing of it is trusted, so the batch waits no more.
    KernelOff,
}

/// Hand `message` to its caller, `waiting` run again and again until the
/// caller takes it. `kernel` is the one that computed it, the generic one
/// when the request's own was off before the work began.
fn deliver(
    kernel: Kernel,
    request: &Request,
    mut message: Message,
    waiting: &mut dyn FnMut(),
) -> Delivered {
    loop {
        if request.cancelled.load(Ordering::Relaxed) {
            return Delivered::Gone;
        }
        if kernel.is_off() {
            return Delivered::KernelOff;
        }
        match request.sender.try_send(message) {
            Ok(()) => return Delivered::Taken,
            Err(mpsc::TrySendError::Disconnected(_)) => return Delivered::Gone,
            Err(mpsc::TrySendError::Full(returned)) => {
                message = returned;
                waiting();
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

/// What turns the kernel off when [`labels_agree`] says no.
const WRONG_LABEL: &str = "a label differs from the generic one; one node in 1,024 is checked, \
     which finds a kernel or CPU that computes wrongly, not a single wrong label";

/// Whether one node of each lane in the block starting at `at` has the label
/// the generic hash gives it. Which node varies with the block, layer and
/// lane. This finds a kernel that computes wrongly, not a single bad label.
fn labels_agree(lanes: &[Lane], layer: usize, at: usize) -> bool {
    lanes.iter().enumerate().all(|(index, lane)| {
        let count = lane.rows.len() / 14;
        if count == 0 {
            return true;
        }
        let offset = (at / BLOCK * 509 + layer * 67 + index * 131) % count;
        let (drg, expander) = lane.rows[offset * 14..(offset + 1) * 14].split_at(6);
        let label = crate::storage_proof::label(
            lane.key,
            layer,
            (at + offset) as u64,
            &mut drg.iter().map(|&p| lane.layer[p as usize]),
            &mut expander.iter().map(|&p| lane.below[p as usize]),
            &sdr::SdrParams::default(),
        );
        label == lane.layer[at + offset]
    })
}

fn release_cancelled(
    requests: &[Request],
    prev: &mut [Arc<Vec<Digest>>],
    cur: &mut [Vec<Digest>],
    columns: &mut [Columns],
    graphs: &mut [Option<Arc<Graph>>],
    except: Option<usize>,
) {
    for (lane, request) in requests.iter().enumerate() {
        if Some(lane) != except && request.cancelled.load(Ordering::Relaxed) {
            prev[lane] = Arc::new(Vec::new());
            cur[lane] = Vec::new();
            columns[lane] = Columns::Memory(Vec::new());
            graphs[lane] = None;
            request.release();
        }
    }
}

/// One lane's labels, from the generic hash, folded with its kernel. Its
/// sends may block: no other lane's memory waits for them.
fn compute_scalar(request: &Request) -> std::io::Result<Ended> {
    let kernel = request.kernel.live();
    COMPUTE_COUNTS[4].fetch_add(1, Ordering::Relaxed);
    let layers = request.layers;
    let graph = graph_until(
        GraphKey {
            n: request.n,
            drg: 6,
            expander: 8,
        },
        request.memory_budget,
        &|| request.cancelled.load(Ordering::Relaxed),
    );
    if request.cancelled.load(Ordering::Relaxed) {
        return Ok(Ended::Done);
    }
    let mut columns = Columns::new(request.n, request.memory_budget)?;
    let mut prev = Arc::new(vec![hash::ZERO; request.n]);
    let mut cur = vec![hash::ZERO; request.n];
    for layer in 0..layers {
        for at in (0..request.n).step_by(BLOCK) {
            if request.cancelled.load(Ordering::Relaxed) {
                return Ok(Ended::Done);
            }
            let count = BLOCK.min(request.n - at);
            let rows = graph.rows(at, count)?;
            for v in at..at + count {
                let row = &rows[(v - at) * 14..(v - at + 1) * 14];
                cur[v] = crate::storage_proof::label(
                    &request.key,
                    layer,
                    v as u64,
                    &mut row[..6].iter().map(|&p| cur[p as usize]),
                    &mut row[6..].iter().map(|&p| prev[p as usize]),
                    &sdr::SdrParams {
                        layers,
                        ..sdr::SdrParams::default()
                    },
                );
            }
        }
        columns.update(kernel, &cur)?;
        // The layers already folded are gone: the leaf starts again.
        if kernel.is_off() {
            return Ok(Ended::KernelOff);
        }
        let nodes = Arc::new(cur);
        let message = request.message(layer, nodes.clone());
        if request.sender.send(message).is_err() {
            return Ok(Ended::Done);
        }
        let old = std::mem::replace(&mut prev, nodes);
        cur = Arc::try_unwrap(old).unwrap_or_else(|nodes| (*nodes).clone());
    }
    if kernel.is_off() {
        return Ok(Ended::KernelOff);
    }
    drop(prev);
    drop(cur);
    let columns = Arc::new(columns.finish()?);
    // The kernel may go off while the columns are read back or the caller is
    // long with the last layer: none folded with it is handed over then.
    let message = request.message(layers, columns);
    match deliver(kernel, request, message, &mut || {}) {
        Delivered::KernelOff => Ok(Ended::KernelOff),
        Delivered::Taken | Delivered::Gone => Ok(Ended::Done),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keep a labelling's layers as a producer does.
    pub(super) fn push(step: Step, layers: &mut Vec<Vec<Digest>>) {
        match step {
            Step::Layer(index, nodes) => {
                assert_eq!(index, layers.len(), "layers come in order");
                layers.push(nodes.to_vec());
            }
            Step::Restart => layers.clear(),
        }
    }

    #[test]
    fn failed_column_scratch_never_falls_back_to_unreserved_memory() {
        let result = Columns::new_with(73, 0, || Err(std::io::ErrorKind::PermissionDenied.into()));
        assert!(matches!(result, Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied));
        let resident =
            Columns::new_with(73, 73 * 32, || panic!("resident columns need no file")).unwrap();
        assert!(matches!(resident, Columns::Memory(_)));
    }
    #[test]
    fn concurrent_builders_share_one_resident_graph_and_cancellation_does_not_poison_it() {
        let key = GraphKey {
            n: 4096,
            drg: 6,
            expander: 8,
        };
        let barrier = std::sync::Barrier::new(9);
        let graphs = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..9)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        graph_until(key, 1 << 20, &|| false)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert!(graphs.iter().all(|g| Arc::ptr_eq(g, &graphs[0])));
        assert!(matches!(graphs[0].storage, GraphStorage::Memory(_)));
        let key = GraphKey { n: 8193, ..key };
        let polls = std::sync::atomic::AtomicUsize::new(0);
        let cancelled = graph_until(key, 1 << 20, &|| polls.fetch_add(1, Ordering::Relaxed) >= 3);
        assert!(matches!(cancelled.storage, GraphStorage::Derived));
        let complete = graph_until(key, 1 << 20, &|| false);
        assert_eq!(complete.rows(0, key.n).unwrap(), derive_rows(key, 0, key.n));
    }

    #[test]
    fn resident_disk_and_resumed_labels_match_for_every_profile() {
        let key = hash::key_digest(&[73; 32]);
        for layers in [2, 3, 11] {
            let mut disk_layers = Vec::new();
            let disk = with_memory_budget(0, || {
                label(
                    &Labeller::alone(Kernel::Generic),
                    73,
                    key,
                    layers,
                    &mut |step| push(step, &mut disk_layers),
                    &|| false,
                )
            })
            .unwrap();
            let mut resident_layers = Vec::new();
            let resident = with_memory_budget(1 << 20, || {
                label(
                    &Labeller::alone(Kernel::Generic),
                    73,
                    key,
                    layers,
                    &mut |step| push(step, &mut resident_layers),
                    &|| false,
                )
            })
            .unwrap();
            assert_eq!(disk, resident);
            assert_eq!(disk_layers, resident_layers);
            let resumed = with_memory_budget(1 << 20, || {
                label_resume(
                    &Labeller::alone(Kernel::Generic),
                    73,
                    key,
                    layers,
                    1,
                    &mut |layer, buffer| {
                        buffer.copy_from_slice(&disk_layers[layer]);
                        true
                    },
                    &mut |_| {},
                    &|| false,
                )
            })
            .unwrap();
            assert_eq!(disk, resumed);
        }
    }

    #[test]
    fn memory_policy_requires_its_full_reservation_and_restores_after_unwind() {
        let key = GraphKey {
            n: 1 << 24,
            drg: 6,
            expander: 8,
        };
        let columns = (key.n * hash::DIGEST_BYTES) as u64;
        assert!(!resident_columns(key.n, columns - 1));
        assert!(resident_columns(key.n, columns));
        assert!(!resident_graph(key, columns));
        let scratch = columns + (key.n * 14 * 4) as u64;
        assert!(resident_graph(key, scratch));
        let params = sdr::SdrParams::default();
        assert!(
            crate::storage_proof::label_leaf_peak_bytes(key.n as u64, &params)
                >= scratch + (2 * key.n * hash::DIGEST_BYTES) as u64
        );
        let before = memory_budget();
        let _ = std::panic::catch_unwind(|| with_memory_budget(123, || panic!("restore")));
        assert_eq!(memory_budget(), before);
    }

    #[test]
    fn disk_graph_and_columns_equal_their_memory_backends() {
        let key = GraphKey {
            n: 73,
            drg: 6,
            expander: 8,
        };
        let expected = derive_rows(key, 0, key.n);
        let mut file = tempfile::tempfile().unwrap();
        for value in &expected {
            file.write_all(&value.to_le_bytes()).unwrap();
        }
        let disk = Graph {
            key,
            storage: GraphStorage::Disk(Mutex::new(file)),
        };
        assert_eq!(disk.rows(0, 73).unwrap(), expected);
        assert_eq!(disk.rows(17, 21).unwrap(), expected[17 * 14..38 * 14]);
        let shared = graph(key);
        assert!(Arc::ptr_eq(&shared, &graph(key)));
        let file = tempfile::tempfile().unwrap();
        file.set_len(73 * 32).unwrap();
        let mut disk = Columns::Disk { file, n: 73 };
        let mut memory = Columns::Memory(vec![hash::ZERO; 73]);
        for layer in 0..11 {
            let labels = vec![hash::key_digest(&[layer; 32]); 73];
            disk.update(Kernel::Generic, &labels).unwrap();
            memory.update(Kernel::Generic, &labels).unwrap();
        }
        assert_eq!(disk.finish().unwrap(), memory.finish().unwrap());
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
#[path = "storage_labels_kernel_tests.rs"]
mod kernel_tests;
