//! The shard states GLOBAL sealed that an archive has still to index, as one
//! store record.

/// The state GLOBAL sealed a shard session at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedShard {
    pub filter: Vec<u8>,
    /// The sealed session's generation.
    pub generation: u64,
    /// The shard frame whose state `roots` names.
    pub sealed_frame: u64,
    /// The GLOBAL frame that carried the seal.
    pub recorded_at: u64,
    /// The phase roots of the state.
    pub roots: [[u8; 32]; 4],
}

impl SealedShard {
    /// Whether `other` is the same seal, whichever GLOBAL frame carried it.
    pub fn same_seal(&self, other: &Self) -> bool {
        self.sealed_frame == other.sealed_frame
            && self.generation == other.generation
            && self.filter == other.filter
    }
}

/// The record's bytes: per shard its filter's length (2-byte BE) and bytes,
/// then generation, sealed frame and GLOBAL frame (8-byte BE each) and the
/// four phase roots.
pub(crate) fn encode(shards: &[SealedShard]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for shard in shards {
        bytes.extend_from_slice(&(shard.filter.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&shard.filter);
        for number in [shard.generation, shard.sealed_frame, shard.recorded_at] {
            bytes.extend_from_slice(&number.to_be_bytes());
        }
        bytes.extend(shard.roots.iter().flatten());
    }
    bytes
}

/// The shards [`encode`] wrote; `None` for other bytes.
pub(crate) fn decode(mut bytes: &[u8]) -> Option<Vec<SealedShard>> {
    fn take<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
        let (head, rest) = bytes.split_first_chunk::<N>()?;
        *bytes = rest;
        Some(*head)
    }
    let mut shards = Vec::new();
    while !bytes.is_empty() {
        let length = u16::from_be_bytes(take(&mut bytes)?) as usize;
        let filter = bytes.get(..length)?.to_vec();
        bytes = &bytes[length..];
        shards.push(SealedShard {
            filter,
            generation: u64::from_be_bytes(take(&mut bytes)?),
            sealed_frame: u64::from_be_bytes(take(&mut bytes)?),
            recorded_at: u64::from_be_bytes(take(&mut bytes)?),
            roots: [
                take(&mut bytes)?,
                take(&mut bytes)?,
                take(&mut bytes)?,
                take(&mut bytes)?,
            ],
        });
    }
    Some(shards)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_record_reads_back_and_cut_bytes_are_refused() {
        let shard = |byte: u8, length: usize| SealedShard {
            filter: vec![byte; length],
            generation: 3,
            sealed_frame: 9,
            recorded_at: 12,
            roots: [[byte; 32], [0; 32], [1; 32], [2; 32]],
        };
        let shards = vec![shard(7, 35), shard(8, 40)];
        let bytes = encode(&shards);
        assert_eq!(decode(&bytes), Some(shards));
        assert_eq!(decode(&[]), Some(Vec::new()));
        for cut in [1, 20, 100] {
            assert_eq!(decode(&bytes[..bytes.len() - cut]), None, "{cut}");
        }
    }
}
