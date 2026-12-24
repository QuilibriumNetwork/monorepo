//! The metadata maps of a captured state, and what a branch changed of them.
use super::*;
use std::time::{Duration, Instant};

/// Live entries from which a capture reports their growth.
const REPORTED_ENTRIES: usize = 1 << 12;
/// A capture this long holds a proposal or a vote up.
const SLOW_CAPTURE: Duration = Duration::from_millis(500);
/// A capture that stays slow is reported this often.
const SLOW_EVERY: Duration = Duration::from_secs(600);

/// A coherent copy of a CRDT's metadata maps. Those that grow with the state
/// share their entries with the source, so holding one costs what is written
/// after it, not what lives.
pub(in crate::crdt) struct CapturedMaps {
    pub(super) roots: BTreeMap<u64, Vec<u8>>,
    pub(super) world_sizes: BTreeMap<u64, u64>,
    pub(super) phase_versions: SharedMap<(Vec<u8>, usize), u64>,
    pub(super) global_versions: HashMap<u8, u64>,
    pub(super) prefixes: SharedMap<[u8; 32], Vec<Vec<u32>>>,
    pub(super) bit_paths: SharedMap<[u8; 32], Vec<Vec<bool>>>,
    pub(super) shard_metadata: SharedMap<ShardKey, ShardMetadata>,
    pub(super) sizes: SharedMap<Vec<u8>, (u64, i128)>,
}

/// Maps whose every head a capture found in the store, and a point the store
/// was at no later than that capture.
pub(in crate::crdt) struct CapturedHeads {
    pub(super) point: quil_forest::HeadPoint,
    pub(super) maps: Arc<CapturedMaps>,
}

impl CapturedMaps {
    /// Refuse a cached head that `store`, the captured view, does not hold
    /// with its root, so that no stale version cache is ever captured. Of
    /// `seen`, maps found right before, only the heads written or cached
    /// since are read again.
    pub(super) fn check_heads(
        &self,
        store: &quil_forest::Forest,
        seen: Option<(&Self, &quil_forest::WrittenHeads)>,
    ) -> Result<()> {
        let Some((seen, written)) = seen else {
            for ((shard, phase), version) in self.phase_versions.iter() {
                check_phase_head(store, shard, *phase, *version)?;
            }
            for (bucket, version) in &self.global_versions {
                check_global_head(store, *bucket, *version)?;
            }
            return Ok(());
        };
        let rewritten = written
            .phases
            .iter()
            .filter_map(|head| Some((head, self.phase_versions.get(head)?)));
        for ((shard, phase), version) in self
            .phase_versions
            .changed_since(&seen.phase_versions)
            .chain(rewritten)
        {
            check_phase_head(store, shard, *phase, *version)?;
        }
        for (bucket, version) in &self.global_versions {
            if written.globals.contains(bucket) || seen.global_versions.get(bucket) != Some(version)
            {
                check_global_head(store, *bucket, *version)?;
            }
        }
        Ok(())
    }

    /// Call under the execution capture barrier.
    pub(super) fn of(source: &HypergraphCrdt) -> Result<Self> {
        let roots = read(&source.prover_root_by_frame)?;
        let world_sizes = read(&source.world_size_by_frame)?;
        let phase_versions = read(&source.phase_versions)?;
        let global_versions = read(&source.global_versions)?;
        let prefixes = read(&source.app_shard_prefixes)?;
        let bit_paths = read(&source.app_shard_bit_paths)?;
        let shard_metadata = read(&source.shard_metadata)?;
        let sizes = read(&source.sub_meta)?;
        Ok(Self {
            roots: roots.clone(),
            world_sizes: world_sizes.clone(),
            phase_versions: phase_versions.clone(),
            global_versions: global_versions.clone(),
            prefixes: prefixes.clone(),
            bit_paths: bit_paths.clone(),
            shard_metadata: shard_metadata.clone(),
            sizes: sizes.clone(),
        })
    }

    /// Charge `budget` for the entries added or changed since `base`. What
    /// `base` already held is shared, whatever it amounts to, and is free. Of
    /// an application whose shards changed, the whole list is new memory, but
    /// only the paths `base` lacks count as entries.
    pub(super) fn charge_since(&self, base: &Self, budget: &mut MetadataBudget) -> Result<()> {
        for (frame, root) in &self.roots {
            if base.roots.get(frame) != Some(root) {
                budget.entry()?;
                budget.vector(root.len(), 1)?;
            }
        }
        for (frame, size) in &self.world_sizes {
            if base.world_sizes.get(frame) != Some(size) {
                budget.entry()?;
            }
        }
        for ((key, _), _) in self.phase_versions.changed_since(&base.phase_versions) {
            budget.entry()?;
            budget.vector(key.len(), 1)?;
        }
        for (bucket, version) in &self.global_versions {
            if base.global_versions.get(bucket) != Some(version) {
                budget.entry()?;
            }
        }
        for (app, paths) in self.prefixes.changed_since(&base.prefixes) {
            charge_paths(paths, base.prefixes.get(app), budget)?;
        }
        for (app, paths) in self.bit_paths.changed_since(&base.bit_paths) {
            charge_paths(paths, base.bit_paths.get(app), budget)?;
        }
        for (_, meta) in self.shard_metadata.changed_since(&base.shard_metadata) {
            budget.entry()?;
            budget.vector(meta.commitment.len(), std::mem::size_of::<Vec<u8>>())?;
            for root in &meta.commitment {
                budget.vector(root.len(), 1)?;
            }
            let bytes = usize::try_from(meta.size.bits().div_ceil(8)).map_err(|_| {
                QuilError::ExecutionUnavailable("execution metadata size overflow".into())
            })?;
            budget.vector(bytes, 1)?;
        }
        for (key, _) in self.sizes.changed_since(&base.sizes) {
            budget.entry()?;
            budget.vector(key.len(), 1)?;
        }
        Ok(())
    }

    /// Explicit bit paths index the same shards as the prefixes.
    pub(super) fn check_alignment(&self) -> Result<()> {
        for (app, paths) in self.bit_paths.iter() {
            if paths.len() != self.prefixes.get(app).map_or(1, Vec::len) {
                return Err(QuilError::ExecutionUnavailable(
                    "execution capture has misaligned bit paths".into(),
                ));
            }
        }
        Ok(())
    }

    /// Entries held in all, one per key.
    fn live_entries(&self) -> usize {
        self.roots.len()
            + self.world_sizes.len()
            + self.phase_versions.len()
            + self.global_versions.len()
            + self.prefixes.len()
            + self.bit_paths.len()
            + self.shard_metadata.len()
            + self.sizes.len()
    }

    fn empty() -> Self {
        Self {
            roots: Default::default(),
            world_sizes: Default::default(),
            phase_versions: Default::default(),
            global_versions: Default::default(),
            prefixes: Default::default(),
            bit_paths: Default::default(),
            shard_metadata: Default::default(),
            sizes: Default::default(),
        }
    }

    /// Say what the capture that began at `started` holds, when `reports`
    /// finds it due. The held bytes and applications are counted only then.
    pub(super) fn report(
        &self,
        reports: &CaptureReports,
        started: Instant,
        added: ExecutionMetadataUsage,
    ) {
        let entries = self.live_entries();
        let elapsed = started.elapsed();
        if !reports.due(entries, elapsed, Instant::now()) {
            return;
        }
        let mut held = MetadataBudget::unlimited();
        // Unlimited, so only an overflow stops it, at the most it can count.
        let _ = self.charge_since(&Self::empty(), &mut held);
        let applications: std::collections::HashSet<&[u8]> =
            self.sizes.keys().filter_map(|key| key.get(..32)).collect();
        tracing::info!(
            entries,
            bytes = held.usage.bytes,
            applications = applications.len(),
            added_entries = added.entries,
            added_bytes = added.bytes,
            elapsed_ms = elapsed.as_millis() as u64,
            "execution state captured: held entries doubled or the capture was slow"
        );
    }
}

/// Charge an application's shard `paths`, `before` in the base.
fn charge_paths<T: Eq + std::hash::Hash>(
    paths: &[Vec<T>],
    before: Option<&Vec<Vec<T>>>,
    budget: &mut MetadataBudget,
) -> Result<()> {
    let held: std::collections::HashSet<&Vec<T>> = before.into_iter().flatten().collect();
    budget.entry()?;
    budget.vector(paths.len(), std::mem::size_of::<Vec<T>>())?;
    for path in paths {
        let entries = usize::from(!held.contains(path));
        budget.vector_of(entries, path.len(), std::mem::size_of::<T>())?;
    }
    Ok(())
}

fn check_phase_head(
    store: &quil_forest::Forest,
    shard: &[u8],
    phase: usize,
    version: u64,
) -> Result<()> {
    let head = PHASES.get(phase).map_or(Ok(None), |phase| {
        store
            .read_head_version(shard, *phase)
            .map_err(|e| QuilError::ExecutionUnavailable(format!("captured phase head: {e}")))
    })?;
    if head != Some(version) {
        return Err(QuilError::ExecutionUnavailable(
            "execution capture phase version mismatch".into(),
        ));
    }
    store
        .shard_phase_root(shard, PHASES[phase], version)
        .map_err(|e| QuilError::ExecutionUnavailable(format!("captured phase root: {e}")))?
        .map(|_| ())
        .ok_or_else(|| {
            QuilError::ExecutionUnavailable("execution capture phase head has no root".into())
        })
}

fn check_global_head(store: &quil_forest::Forest, bucket: u8, version: u64) -> Result<()> {
    let head = store
        .read_global_head_version(bucket)
        .map_err(|e| QuilError::ExecutionUnavailable(format!("captured global head: {e}")))?;
    if head != Some(version) {
        return Err(QuilError::ExecutionUnavailable(
            "execution capture global version mismatch".into(),
        ));
    }
    store
        .global_root(bucket, version)
        .map_err(|e| QuilError::ExecutionUnavailable(format!("captured global root: {e}")))?
        .map(|_| ())
        .ok_or_else(|| {
            QuilError::ExecutionUnavailable("execution capture global head has no root".into())
        })
}

/// When a state's captures were last reported; its branches share it.
#[derive(Default)]
pub(in crate::crdt) struct CaptureReports(std::sync::Mutex<Reported>);

#[derive(Default)]
struct Reported {
    /// Power of two the held entries last passed.
    step: u32,
    slow_at: Option<Instant>,
}

impl CaptureReports {
    /// Whether a capture of `entries` that took `elapsed` is reported: the
    /// first past each power of two, and a slow one once per [`SLOW_EVERY`].
    fn due(&self, entries: usize, elapsed: Duration, now: Instant) -> bool {
        let mut reported = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let step = entries.checked_ilog2().unwrap_or(0);
        let grown = entries >= REPORTED_ENTRIES && step > reported.step;
        if grown {
            reported.step = step;
        }
        let slow = elapsed >= SLOW_CAPTURE
            && reported
                .slow_at
                .is_none_or(|at| now.saturating_duration_since(at) >= SLOW_EVERY);
        if slow {
            reported.slow_at = Some(now);
        }
        grown || slow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_capture_is_reported_once_per_doubling_and_once_per_slow_interval() {
        let reports = CaptureReports::default();
        let now = Instant::now();
        let fast = Duration::from_millis(1);
        for (entries, elapsed, after, due) in [
            (REPORTED_ENTRIES - 1, fast, 0, false),
            (REPORTED_ENTRIES, fast, 0, true),
            (REPORTED_ENTRIES * 2 - 1, fast, 0, false),
            (REPORTED_ENTRIES * 2, fast, 0, true),
            (REPORTED_ENTRIES, fast, 0, false),
            (REPORTED_ENTRIES, SLOW_CAPTURE, 0, true),
            (REPORTED_ENTRIES, SLOW_CAPTURE, 599, false),
            (REPORTED_ENTRIES, SLOW_CAPTURE, 600, true),
            (REPORTED_ENTRIES * 4, SLOW_CAPTURE, 601, true),
        ] {
            let at = now + Duration::from_secs(after);
            assert_eq!(
                reports.due(entries, elapsed, at),
                due,
                "CAPTURE-REPORT: {entries} entries in {elapsed:?} after {after} s"
            );
        }
    }
}
