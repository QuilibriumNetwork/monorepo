//! Where the message loop hands an authenticated gossiped GLOBAL frame to be
//! stored and, once it is, counted as accepted.

use quil_types::proto::global::GlobalFrame;

/// Stores a frame; whether it is stored.
type Store = Box<dyn Fn(&GlobalFrame) -> bool + Send + Sync>;
/// The node's bookkeeping for a stored frame, by its number.
type Accepted = Box<dyn Fn(u64) + Send + Sync>;

pub(super) struct GossipFrameStore {
    store: Store,
    accepted: Accepted,
}

impl GossipFrameStore {
    /// An archive's: nothing of the loop follows a stored frame.
    pub(super) fn archive(
        store: impl Fn(&GlobalFrame) -> bool + Send + Sync + 'static,
        accepted: impl Fn(u64) + Send + Sync + 'static,
    ) -> Self {
        Self::regular(store, accepted)
    }

    /// A regular node's: the loop goes on with the stored frame.
    pub(super) fn regular(
        store: impl Fn(&GlobalFrame) -> bool + Send + Sync + 'static,
        accepted: impl Fn(u64) + Send + Sync + 'static,
    ) -> Self {
        Self {
            store: Box::new(store),
            accepted: Box::new(accepted),
        }
    }

    /// Take `frame` to be stored; returns it when it is stored and the caller
    /// goes on with it.
    pub(super) fn submit(&self, frame: GlobalFrame) -> Option<GlobalFrame> {
        if !(self.store)(&frame) {
            return None;
        }
        (self.accepted)(number(&frame));
        Some(frame)
    }
}

fn number(frame: &GlobalFrame) -> u64 {
    frame.header.as_ref().map_or(0, |h| h.frame_number)
}

#[cfg(test)]
#[path = "gossip_frame_store_tests.rs"]
mod tests;
