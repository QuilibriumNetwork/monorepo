//! Copies of one precommit that differ in when they were signed, or in their
//! signature. GLOBAL records one per certificate, so the collector holds one
//! ([`precommit_identity`]), and which precommit a message is leaves out its
//! signature, which nothing checks before a proposal. A held copy therefore
//! keeps another out only while it is known to be signed and not too old:
//! otherwise a signed newcomer takes its place. One that stays moves to the
//! share of an active prover that sends another copy, so who sent a precommit
//! first does not decide whose share it is in.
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

    /// No frame from `next` on takes it: each is too late for it, or before
    /// the frame it says it was signed at. One signed at or past its window's
    /// end is late from the start.
    fn late(&self, next: u64) -> bool {
        self.refused_from <= next.max(self.signed_at)
    }

    /// `held` keeps this copy out: it is known to be signed and not too old
    /// at `next`, the next GLOBAL frame to finalize. A node behind the
    /// chain, or that saw no frame finalize yet (0), counts from the frame
    /// this copy was signed at.
    fn kept_out_by(&self, held: &Self, next: u64) -> bool {
        held.signed() && !held.late(next.max(self.signed_at))
    }
}

/// Whether the member a message's precommit names signed it, by its key in
/// committed state ([`MessageCollector::set_precommit_signed`]).
pub(super) type PrecommitSigned = Box<dyn Fn(&[u8]) -> bool + Send + Sync>;

/// Signature checks one sender's copies cause until the next frame finalizes,
/// whatever they find. A sender past it has its copies refused unchecked. A
/// member sends each of its precommits every third frame at most, and one
/// replacing a forged copy costs two checks, the held copy's and its own.
const CHECKS_PER_SENDER: usize = 32;

/// Senders with checks counted at once, those whose copies name the member
/// their authenticated identity is aside: these always have their own.
const OTHER_SENDERS: usize = 64;

/// What one sender's copies cost since the last frame finalized.
#[derive(Default)]
struct Spent {
    checks: usize,
    /// It is one of the [`OTHER_SENDERS`].
    other: bool,
}

/// Signature checks by the sender that caused them ([`sender_share`]), since
/// `frame` became the next to finalize. Each is counted before it runs and
/// none is given back.
#[derive(Default)]
pub(super) struct CopyChecks {
    frame: u64,
    senders: HashMap<[u8; 32], Spent>,
    others: usize,
}

impl CopyChecks {
    /// `sender` has a check left at `frame`.
    fn left(&self, frame: u64, sender: &[u8; 32], is_member: bool) -> bool {
        if frame > self.frame {
            return true;
        }
        let spent = self.senders.get(sender);
        spent.is_none_or(|spent| spent.checks < CHECKS_PER_SENDER)
            && (is_member || spent.is_some_and(|spent| spent.other) || self.others < OTHER_SENDERS)
    }

    /// Count a check for `sender`, if it has one left.
    fn take(&mut self, frame: u64, sender: [u8; 32], is_member: bool) -> bool {
        if !self.left(frame, &sender, is_member) {
            return false;
        }
        if frame > self.frame {
            *self = Self {
                frame,
                ..Default::default()
            };
        }
        let spent = self.senders.entry(sender).or_default();
        spent.checks += 1;
        if !is_member && !spent.other {
            spent.other = true;
            self.others += 1;
        }
        true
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
    /// Admitting `data` from `peer` would check a precommit's signature: a
    /// caller on an async runtime admits it off the runtime, as it does a
    /// message that [`Self::requires_verification`]. A copy filed since this
    /// look can still have one checked, within its sender's checks.
    pub(super) fn requires_copy_check(&self, data: &[u8], peer: &[u8]) -> bool {
        if self.precommit_signed.get().is_none() {
            return false;
        }
        let Some((member, new)) = lone_precommit(data) else {
            return false;
        };
        let next = self.next_seal_frame();
        let sender = Sender::Peer(peer);
        admission_key(data).is_some_and(|key| self.copies_to_check(&new, &key, next).is_some())
            && sender_share(sender).is_none_or(|share| {
                let is_member = self.is_member(sender, &member);
                let checks = self.copy_checks.lock().unwrap();
                checks.left(next, &share, is_member)
            })
    }

    /// `sender`'s authenticated identity is `member`.
    fn is_member(&self, sender: Sender<'_>, member: &[u8; 32]) -> bool {
        match sender {
            Sender::Peer(peer) => self.sender_member.get().and_then(|of| of(peer)) == Some(*member),
            _ => false,
        }
    }

    /// The held copy of the precommit `new`, sent as the message `key`, if
    /// signatures decide between the two, with its bytes if it was not
    /// checked yet.
    fn copies_to_check(
        &self,
        new: &Precommit,
        key: &[u8; 32],
        next: u64,
    ) -> Option<(Precommit, Option<Vec<u8>>)> {
        let buffers = self.buffers.read().unwrap();
        let (_, copy) = held_copy(&buffers, &new.identity)?;
        let held = precommit_of(copy)?;
        if copy.hash == *key || new.late(next) || new.kept_out_by(held, next) {
            return None;
        }
        let unchecked = held.signed.get().is_none().then(|| copy.data.clone());
        Some((held.clone(), unchecked))
    }

    /// Check the signatures that decide between `message`, from `sender`, and
    /// the copy of its precommit held, if any, for [`Self::displace_copy`];
    /// `Err` if `sender` has no check left for one of them. Run outside the
    /// buffers' lock.
    pub(super) fn check_copies(
        &self,
        message: &CollectedMessage,
        sender: Sender<'_>,
    ) -> Result<(), Refusal> {
        let (Some(signed), Some(parts)) = (self.precommit_signed.get(), &message.capacity) else {
            return Ok(());
        };
        let Some(new) = &parts.precommit else {
            return Ok(());
        };
        let next = self.next_seal_frame();
        let Some((held, unchecked)) = self.copies_to_check(new, &message.hash, next) else {
            return Ok(());
        };
        // This node's own copies are not counted.
        let counted =
            sender_share(sender).map(|share| (share, self.is_member(sender, &parts.member)));
        let count = || {
            let left = counted.is_none_or(|(share, is_member)| {
                let mut checks = self.copy_checks.lock().unwrap();
                checks.take(next, share, is_member)
            });
            left.then_some(()).ok_or(Refusal::PrecommitUnchecked)
        };
        if let Some(data) = unchecked {
            count()?;
            held.signed.get_or_init(|| signed(&data));
        }
        if !new.kept_out_by(&held, next) {
            count()?;
            new.signed.get_or_init(|| signed(&message.data));
        }
        Ok(())
    }

    /// Take out the held copy of `message`'s precommit for `message`, if
    /// [`Self::check_copies`] found it signed: `Err` if the held one stays,
    /// `Ok(None)` if none is held. A held one known to be signed and not too
    /// old stays, and goes to `message`'s sender if that is an active prover
    /// ([`Self::promote_capacity`]).
    /// Run under the buffers' lock, where another copy may have come since
    /// that check.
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
        let (key, next) = (copy.hash, self.next_seal_frame());
        if precommit_of(copy).is_some_and(|held| new.kept_out_by(held, next)) {
            self.promote_capacity(buffers, &key, message);
            return Err(SubmitOutcome::Duplicate);
        }
        if !new.signed() || new.late(next) {
            return Err(SubmitOutcome::Duplicate);
        }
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
