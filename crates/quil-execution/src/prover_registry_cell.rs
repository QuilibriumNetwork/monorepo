//! The lock of a [`SharedProverRegistry`](super::SharedProverRegistry).
//!
//! Two locks, because readers on async threads must never wait for a store
//! read or a disk sync. A writer takes `writer` first and may hold it for as
//! long as its work takes; it takes the cache's lock only to change what
//! readers see. The cache is private to this module, so no write can leave
//! out the first lock or, but for [`RegistryWriter::install`], the count.
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{
    LockResult, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
    TryLockError, TryLockResult,
};

use quil_types::lock_patience::Patience;
use quil_types::thread_probe::{self, Section};

use super::InMemoryProverRegistry;

pub(super) struct RegistryCell {
    cache: RwLock<InMemoryProverRegistry>,
    writer: Mutex<()>,
    /// Counts the writes other than a refresh's own, so that a refresh one
    /// overlapped reads the store again. Raised under the cache's lock: who
    /// reads the count and then the cache sees the write, or an older count.
    edits: AtomicU64,
}

/// A panicking writer left the registry half changed.
#[derive(Debug)]
pub(super) struct Poisoned;

impl<T> From<PoisonError<T>> for Poisoned {
    fn from(_: PoisonError<T>) -> Self {
        Self
    }
}

impl RegistryCell {
    pub(super) fn new(cache: InMemoryProverRegistry) -> Self {
        Self {
            cache: RwLock::new(cache),
            writer: Mutex::new(()),
            edits: AtomicU64::new(0),
        }
    }

    pub(super) fn read(&self) -> LockResult<RwLockReadGuard<'_, InMemoryProverRegistry>> {
        if let Ok(cache) = self.cache.try_read() {
            return Ok(cache);
        }
        let _wait = thread_probe::section(Section::ProverRegistryWait);
        self.cache.read()
    }

    pub(super) fn try_read(&self) -> TryLockResult<RwLockReadGuard<'_, InMemoryProverRegistry>> {
        self.cache.try_read()
    }

    pub(super) fn edits(&self) -> u64 {
        self.edits.load(Ordering::Acquire)
    }

    /// Wait for the other writers. Readers go on.
    pub(super) fn writer(&self) -> Result<RegistryWriter<'_>, Poisoned> {
        let guard = match self.writer.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(_)) => return Err(Poisoned),
            Err(TryLockError::WouldBlock) => {
                #[cfg(test)]
                writer_wait::signal();
                self.writer.lock()?
            }
        };
        Ok(RegistryWriter {
            cell: self,
            _guard: guard,
        })
    }

    /// [`Self::writer`] within `patience`. `None` also when either lock is
    /// poisoned, so that a publication refuses before it commits.
    pub(super) fn writer_within(&self, patience: &Patience) -> Option<RegistryWriter<'_>> {
        let guard = patience.lock("prover registry writer", &self.writer)?;
        (!self.cache.is_poisoned()).then_some(RegistryWriter {
            cell: self,
            _guard: guard,
        })
    }

    /// Take both locks to change the cache, and count the edit.
    pub(super) fn edit(&self) -> Result<RegistryEdit<'_>, Poisoned> {
        let writer = self.writer()?;
        let cache = self.cache.write()?;
        Ok(RegistryEdit::count(writer, cache))
    }

    /// [`Self::edit`] within `patience`. `None` also when poisoned.
    pub(super) fn edit_within(&self, patience: &Patience) -> Option<RegistryEdit<'_>> {
        let writer = self.writer_within(patience)?;
        let cache = patience.write("prover registry", &self.cache)?;
        Some(RegistryEdit::count(writer, cache))
    }

    /// Undo what a panicking writer did to the locks.
    #[cfg(any(test, feature = "testing-stubs"))]
    pub(super) fn clear_poison(&self) {
        self.writer.clear_poison();
        self.cache.clear_poison();
    }

    /// Whether nobody reads or changes the cache now.
    #[cfg(test)]
    pub(super) fn is_free(&self) -> bool {
        self.cache.try_write().is_ok()
    }
}

/// The right to write one registry, without stopping its readers.
pub(super) struct RegistryWriter<'a> {
    cell: &'a RegistryCell,
    _guard: MutexGuard<'a, ()>,
}

impl RegistryWriter<'_> {
    /// The count cannot change while this writer lives.
    pub(super) fn edits(&self) -> u64 {
        self.cell.edits()
    }

    /// Stop the readers to install what a refresh read. No edit: the refresh
    /// checked the count itself.
    pub(super) fn install(&self) -> Result<RwLockWriteGuard<'_, InMemoryProverRegistry>, Poisoned> {
        Ok(self.cell.cache.write()?)
    }

    /// Exchange the cache for `incoming`, whose rows are committed, and count
    /// the edit: a refresh that read the store before the commit must read it
    /// again. Never fails, and waits for as long as a reader reads.
    pub(super) fn publish(&self, incoming: &mut InMemoryProverRegistry) {
        let mut cache = quil_types::lock_wait::write("prover registry", &self.cell.cache)
            .unwrap_or_else(PoisonError::into_inner);
        std::mem::swap(&mut *cache, incoming);
        // Nothing of the poisoned value is left.
        self.cell.cache.clear_poison();
        self.cell.edits.fetch_add(1, Ordering::AcqRel);
    }
}

/// A counted edit under way. The cache's lock is released first.
pub(super) struct RegistryEdit<'a> {
    cache: RwLockWriteGuard<'a, InMemoryProverRegistry>,
    _writer: RegistryWriter<'a>,
}

impl<'a> RegistryEdit<'a> {
    fn count(
        writer: RegistryWriter<'a>,
        cache: RwLockWriteGuard<'a, InMemoryProverRegistry>,
    ) -> Self {
        writer.cell.edits.fetch_add(1, Ordering::AcqRel);
        Self {
            cache,
            _writer: writer,
        }
    }
}

impl Deref for RegistryEdit<'_> {
    type Target = InMemoryProverRegistry;
    fn deref(&self) -> &Self::Target {
        &self.cache
    }
}

impl DerefMut for RegistryEdit<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.cache
    }
}

/// Tells a test that its thread is about to wait for another writer.
#[cfg(test)]
pub(crate) mod writer_wait {
    use std::cell::RefCell;
    use std::sync::mpsc::Sender;

    thread_local! {
        static SENDER: RefCell<Option<Sender<()>>> = const { RefCell::new(None) };
    }

    /// Signal `sender` whenever this thread has to wait. It is dropped with
    /// the thread, so a thread that never waited closes the channel.
    pub(crate) fn notify(sender: Sender<()>) {
        SENDER.with(|slot| *slot.borrow_mut() = Some(sender));
    }

    pub(super) fn signal() {
        SENDER.with(|slot| {
            if let Some(sender) = &*slot.borrow() {
                let _ = sender.send(());
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_committed_registry_replaces_a_poisoned_one() {
        let cell = RegistryCell::new(InMemoryProverRegistry::new());
        let writer = cell.writer().unwrap();
        std::thread::scope(|scope| {
            let poisoned = scope.spawn(|| {
                let _cache = cell.cache.write().unwrap();
                panic!("a writer failed");
            });
            assert!(poisoned.join().is_err());
        });
        assert!(cell.read().is_err());
        let edits = cell.edits();
        writer.publish(&mut InMemoryProverRegistry::new());
        assert!(cell.read().is_ok(), "readers can go on");
        assert_eq!(cell.edits(), edits + 1);
    }

    #[test]
    fn a_publication_refuses_a_poisoned_registry_before_it_commits() {
        let cell = RegistryCell::new(InMemoryProverRegistry::new());
        std::thread::scope(|scope| {
            let poisoned = scope.spawn(|| {
                let _edit = cell.edit().unwrap();
                panic!("a writer failed");
            });
            assert!(poisoned.join().is_err());
        });
        assert!(cell.writer_within(&Patience::new()).is_none());
        assert!(cell.edit().is_err());
    }
}
