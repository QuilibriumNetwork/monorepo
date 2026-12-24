//! The frames without a certificate an archive holds until a certified
//! descendant links to them.
//!
//! Such a frame needs no signature, so any peer asked for a frame can serve
//! one, as large as a frame may be. They are bounded per shard by count and by
//! what they take decoded, and over all shards by what they take decoded.

use std::collections::{BTreeMap, HashMap};

use quil_types::proto::global::AppShardFrame;

use super::MAX_HELD_FRAMES_PER_SHARD;
use crate::frame_bound::{decoded_within, MAX_APP_FRAME_DECODED};
use crate::frame_validator::MAX_REPLAY_CHAIN_BYTES;

/// What one shard's held frames may take decoded: one frame of any size and
/// the run a gap fetch hands over with it.
pub(super) const MAX_HELD_BYTES_PER_SHARD: u64 =
    MAX_APP_FRAME_DECODED + MAX_REPLAY_CHAIN_BYTES as u64;
/// What the held frames of all shards may take decoded.
pub(super) const MAX_HELD_BYTES: u64 = 256 << 20;

/// A frame's number and identity. Keyed by identity too, so a well-formed
/// impostor cannot displace the real frame at the same height.
type Key = (u64, [u8; 32]);

/// The frames held of one shard.
#[derive(Default)]
pub(super) struct Shard {
    /// Each frame with what it takes decoded.
    frames: BTreeMap<Key, (AppShardFrame, u64)>,
    bytes: u64,
}

impl Shard {
    pub(super) fn get(&self, key: &Key) -> Option<&AppShardFrame> {
        self.frames.get(key).map(|(frame, _)| frame)
    }
}

#[derive(Default)]
pub(super) struct HeldFrames {
    /// By shard address; none is empty.
    shards: HashMap<Vec<u8>, Shard>,
    /// What every shard's frames take together.
    bytes: u64,
}

impl HeldFrames {
    /// Hold `frame`, then let go of the farthest frames of its shard until
    /// that is within its bounds, and of the shard holding the most until all
    /// are. Returns the frames let go, `frame` itself among them when it is
    /// the farthest: each is asked for again, and buffered rather than held
    /// once the frame above it is.
    pub(super) fn insert(
        &mut self,
        address: &[u8],
        key: Key,
        frame: AppShardFrame,
    ) -> Vec<(Vec<u8>, u64)> {
        let mut evicted = Vec::new();
        let Some(size) = decoded_within(&frame, MAX_APP_FRAME_DECODED) else {
            return vec![(address.to_vec(), key.0)];
        };
        self.remove(address, &key);
        let shard = self.shards.entry(address.to_vec()).or_default();
        shard.frames.insert(key, (frame, size));
        shard.bytes += size;
        self.bytes += size;
        while self.shards.get(address).is_some_and(|shard| {
            shard.frames.len() > MAX_HELD_FRAMES_PER_SHARD || shard.bytes > MAX_HELD_BYTES_PER_SHARD
        }) {
            evicted.extend(self.evict_farthest(address));
        }
        while self.bytes > MAX_HELD_BYTES {
            let Some(largest) = self
                .shards
                .iter()
                .max_by_key(|(_, shard)| shard.bytes)
                .map(|(address, _)| address.clone())
            else {
                break;
            };
            evicted.extend(self.evict_farthest(&largest));
        }
        evicted
    }

    fn evict_farthest(&mut self, address: &[u8]) -> Option<(Vec<u8>, u64)> {
        let key = *self.shards.get(address)?.frames.keys().next_back()?;
        self.remove(address, &key);
        Some((address.to_vec(), key.0))
    }

    pub(super) fn remove(&mut self, address: &[u8], key: &Key) -> Option<AppShardFrame> {
        let shard = self.shards.get_mut(address)?;
        let (frame, size) = shard.frames.remove(key)?;
        shard.bytes -= size;
        self.bytes -= size;
        if shard.frames.is_empty() {
            self.shards.remove(address);
        }
        Some(frame)
    }

    /// Let go of the frames of `address` through `cursor`.
    pub(super) fn remove_through(&mut self, address: &[u8], cursor: u64) {
        while let Some(key) = self
            .shards
            .get(address)
            .and_then(|shard| shard.frames.keys().next().copied())
            .filter(|&(number, _)| number <= cursor)
        {
            self.remove(address, &key);
        }
    }

    /// Let go of every copy held of frame `number` of `address`.
    pub(super) fn remove_at(&mut self, address: &[u8], number: u64) {
        let keys: Vec<Key> = self.at(address, number).map(|(key, _)| *key).collect();
        for key in keys {
            self.remove(address, &key);
        }
    }

    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    pub(super) fn addresses(&self) -> Vec<Vec<u8>> {
        self.shards.keys().cloned().collect()
    }

    pub(super) fn holds_any_of(&self, address: &[u8]) -> bool {
        self.shards.contains_key(address)
    }

    pub(super) fn get(&self, address: &[u8]) -> Option<&Shard> {
        self.shards.get(address)
    }

    /// The copies held of frame `number` of `address`.
    pub(super) fn at(
        &self,
        address: &[u8],
        number: u64,
    ) -> impl Iterator<Item = (&Key, &AppShardFrame)> {
        self.shards
            .get(address)
            .into_iter()
            .flat_map(move |shard| shard.frames.range((number, [0; 32])..=(number, [0xff; 32])))
            .map(|(key, (frame, _))| (key, frame))
    }

    /// The numbers held of `address`, ascending, each once.
    pub(super) fn numbers(&self, address: &[u8]) -> Vec<u64> {
        let mut numbers: Vec<u64> = self
            .shards
            .get(address)
            .map(|shard| shard.frames.keys().map(|&(number, _)| number).collect())
            .unwrap_or_default();
        numbers.dedup();
        numbers
    }
}
