//! Copies of one precommit that differ in when they were signed, or in their
//! signature. GLOBAL records one per certificate, so the collector holds one
//! ([`precommit_identity`]), and which precommit a message is leaves out its
//! signature, which nothing checks before a proposal. A held copy therefore
//! keeps another out only while it is known to be signed and not too old:
//! otherwise a signed newcomer takes its place.
use super::*;

/// The precommit a bundle of one carries.
#[derive(Clone)]
pub(super) struct Precommit {
    /// Which precommit it is ([`precommit_identity`]).
    pub(super) identity: [u8; 32],
    /// The frame it says it was signed at.
    signed_at: u64,
    /// The GLOBAL frame from which it is refused as late.
    refused_from: u64,
    /// Whether its member signed it, once checked: every clone of the message
    /// shares the verdict, so a held copy is checked once.
    signed: std::sync::Arc<std::sync::OnceLock<bool>>,
}

impl Precommit {
    pub(super) fn new(identity: [u8; 32], signed_at: u64, refused_from: u64) -> Self {
        Self {
            identity,
            signed_at,
            refused_from,
            signed: Default::default(),
        }
    }

    /// Known to be signed by its member.
    fn signed(&self) -> bool {
        self.signed.get() == Some(&true)
    }

    /// `held` keeps this copy out: it is known to be signed and not too old
    /// at `next`, the next GLOBAL frame to finalize. A node behind the
    /// chain, or that saw no frame finalize yet (0), counts from the frame
    /// this copy was signed at.
    fn kept_out_by(&self, held: &Self, next: u64) -> bool {
        held.signed() && held.refused_from > next.max(self.signed_at)
    }
}

/// Whether the member a message's precommit names signed it, by its key in
/// committed state ([`MessageCollector::set_precommit_signed`]).
pub(super) type PrecommitSigned = Box<dyn Fn(&[u8]) -> bool + Send + Sync>;

/// Newcomers of one sender found unsigned, or being checked, until the next
/// frame finalizes. A sender past it has its copies refused unchecked.
const UNSIGNED_PER_SENDER: usize = 32;

/// Senders counted at once. Past it only the member a copy names, by its
/// authenticated identity, has one checked.
const UNSIGNED_SENDERS: usize = 64;

/// Precommit copies found unsigned or being checked, by sender
/// ([`sender_share`]), since `frame` became the next to finalize. They bound
/// the checks a sender causes: each is of a held copy, checked once, or of a
/// newcomer counted here.
#[derive(Default)]
pub(super) struct UnsignedCopies {
    frame: u64,
    senders: HashMap<[u8; 32], usize>,
}

impl UnsignedCopies {
    /// Count a check for `sender`, if it has one left.
    fn take(&mut self, frame: u64, sender: [u8; 32], is_member: bool) -> bool {
        if frame > self.frame {
            *self = Self {
                frame,
                senders: HashMap::new(),
            };
        }
        let full = self.senders.len() >= UNSIGNED_SENDERS && !is_member;
        match self.senders.get_mut(&sender) {
            Some(count) if *count >= UNSIGNED_PER_SENDER => false,
            Some(count) => {
                *count += 1;
                true
            }
            None if full => false,
            None => {
                self.senders.insert(sender, 1);
                true
            }
        }
    }

    /// The check last counted for `sender` at `frame` found no unsigned
    /// newcomer.
    fn give_back(&mut self, frame: u64, sender: &[u8; 32]) {
        if frame != self.frame {
            return;
        }
        if let Some(count) = self.senders.get_mut(sender) {
            *count -= 1;
            if *count == 0 {
                self.senders.remove(sender);
            }
        }
    }
}

/// A held copy taken out for a newcomer, to put back if that is refused.
pub(super) struct Displaced {
    rank: u64,
    arrival: u64,
    message: CollectedMessage,
}

impl Displaced {
    /// Hold it again as it was.
    pub(super) fn put_back(self, buffers: &mut HashMap<u64, RankBuffer>) {
        buffers
            .entry(self.rank)
            .or_insert_with(RankBuffer::new)
            .file(self.arrival, self.message);
    }
}

/// The precommit of `message`, if a bundle of one.
fn precommit_of(message: &CollectedMessage) -> Option<&Precommit> {
    message.capacity.as_ref()?.precommit.as_ref()
}

/// The held copy of the precommit `identity`, with its rank.
fn held_copy<'a>(
    buffers: &'a HashMap<u64, RankBuffer>,
    identity: &[u8; 32],
) -> Option<(u64, &'a CollectedMessage)> {
    buffers.iter().find_map(|(rank, buffer)| {
        let key = buffer.shares.precommits.get(identity)?.first()?;
        Some((*rank, buffer.held(key)?))
    })
}

impl MessageCollector {
    /// Check the signatures that decide between `message`, from `sender`, and
    /// the copy of its precommit held, if any, for [`Self::displace_copy`].
    /// Run outside the buffers' lock.
    pub(super) fn check_copies(&self, message: &CollectedMessage, sender: Sender<'_>) {
        let (Some(signed), Some(new)) = (self.precommit_signed.get(), precommit_of(message)) else {
            return;
        };
        let next = self.next_seal_frame();
        let (held, unchecked) = {
            let buffers = self.buffers.read().unwrap();
            let Some((_, copy)) = held_copy(&buffers, &new.identity) else {
                return;
            };
            let Some(held) = precommit_of(copy).cloned() else {
                return;
            };
            if new.refused_from <= next || new.kept_out_by(&held, next) {
                return;
            }
            let unchecked = held.signed.get().is_none().then(|| copy.data.clone());
            (held, unchecked)
        };
        // This node's own copies are not counted.
        let counted = sender_share(sender);
        if let Some(counted) = counted {
            let names = message.capacity.as_ref().map(|parts| parts.member);
            let is_member = match sender {
                Sender::Peer(peer) => {
                    names.is_some() && self.sender_member.get().and_then(|of| of(peer)) == names
                }
                _ => false,
            };
            let mut unsigned = self.unsigned_copies.lock().unwrap();
            if !unsigned.take(next, counted, is_member) {
                return;
            }
        }
        if let Some(data) = unchecked {
            held.signed.get_or_init(|| signed(&data));
        }
        let unsigned =
            !new.kept_out_by(&held, next) && !*new.signed.get_or_init(|| signed(&message.data));
        if let Some(counted) = counted.filter(|_| !unsigned) {
            self.unsigned_copies
                .lock()
                .unwrap()
                .give_back(next, &counted);
        }
    }

    /// Take out the held copy of `message`'s precommit for `message`, if
    /// [`Self::check_copies`] found it signed: `Err` if the held one stays,
    /// `Ok(None)` if none is held. Run under the buffers' lock, where another
    /// copy may have come since that check.
    pub(super) fn displace_copy(
        &self,
        buffers: &mut HashMap<u64, RankBuffer>,
        message: &CollectedMessage,
    ) -> Result<Option<Displaced>, SubmitOutcome> {
        let Some(new) = precommit_of(message) else {
            return Ok(None);
        };
        let Some((rank, copy)) = held_copy(buffers, &new.identity) else {
            return Ok(None);
        };
        let next = self.next_seal_frame();
        let stays = precommit_of(copy).is_none_or(|held| new.kept_out_by(held, next));
        if !new.signed() || new.refused_from <= next || stays {
            return Err(SubmitOutcome::Duplicate);
        }
        let key = copy.hash;
        Ok(buffers.get_mut(&rank).and_then(|buffer| {
            let arrival = *buffer.seen.get(&key)?;
            let message = buffer.take(&key)?;
            Some(Displaced {
                rank,
                arrival,
                message,
            })
        }))
    }
}
