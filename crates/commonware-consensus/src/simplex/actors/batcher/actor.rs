use super::{Config, Mailbox, Message, Round};
use crate::{
    simplex::{
        actors::voter,
        config::ForwardingPolicy,
        interesting,
        metrics::{Inbound, Peer, TimeoutReason},
        scheme::Scheme,
        types::{
            encoded_certificate_round, Activity, Attributable as _, Certificate, Proposal, Vote,
        },
        Plan,
    },
    types::{Epoch, Participant, Round as Rnd, View, ViewDelta},
    Epochable, Relay, Reporter, Viewable,
};
use commonware_actor::mailbox;
use commonware_codec::Decode as _;
use commonware_cryptography::Digest;
use commonware_macros::select_loop;
use commonware_p2p::{utils::codec::WrappedReceiver, Blocker, Receiver, Recipients};
use commonware_parallel::Strategy;
use commonware_runtime::{
    spawn_cell,
    telemetry::{
        metrics::{
            histogram::{self, Buckets},
            Counter, CounterFamily, GaugeExt, GaugeFamily, Histogram, MetricsExt as _,
        },
        traces::TracedExt as _,
    },
    Clock, ContextCell, Handle, Metrics, Spawner,
};
use commonware_utils::ordered::Quorum;
use rand_core::CryptoRng;
use std::{collections::BTreeMap, sync::Arc};
use tracing::{debug, info_span, trace, Instrument as _, Span};

/// Tracks the current view, its leader, and whether the voter has
/// already been told to timeout this view.
struct Current {
    view: View,
    leader: Option<Participant>,
    timed_out: bool,
}

pub struct Actor<E, S, B, D, Re, Rl, T>
where
    E: Spawner + Metrics + Clock + CryptoRng,
    S: Scheme<D>,
    B: Blocker<PublicKey = S::PublicKey>,
    D: Digest,
    Re: Reporter<Activity = Activity<S, D>>,
    Rl: Relay,
    T: Strategy,
{
    context: ContextCell<E>,

    scheme: Arc<S>,

    blocker: B,
    reporter: Re,
    relay: Rl,
    strategy: T,

    activity_timeout: ViewDelta,
    skip_timeout: ViewDelta,
    forwarding: ForwardingPolicy,
    epoch: Epoch,
    // QUILIBRIUM: discarded peer messages awaiting their summary line.
    discards: super::discards::Discards<S::PublicKey>,
    // QUILIBRIUM: repeated and conflicting votes per signer (repeats.rs).
    repeats: super::repeats::Repeats<S::PublicKey>,
    // QUILIBRIUM: where this member's finalize votes stood (race.rs).
    races: super::race::Races,
    // QUILIBRIUM: senders of each held certificate, read by the voter
    // (fanout.rs); `None` outside an engine.
    copies: Option<Arc<crate::simplex::actors::fanout::Copies>>,
    // QUILIBRIUM: while a cold seat's gate is closed, the views each member
    // was heard voting in (cold.rs).
    tap: Option<Arc<crate::simplex::actors::cold::Tap>>,
    // QUILIBRIUM: by participant, whether the tap found a vote of theirs
    // forged; it verifies none of theirs again.
    forged: Vec<bool>,

    mailbox_receiver: mailbox::Receiver<Message<S, D>>,

    added: Counter,
    verified: Counter,
    inbound_messages: CounterFamily<Inbound>,
    latest_vote: GaugeFamily<Peer<S::PublicKey>>,
    latest_seen: Vec<View>,
    batch_size: Histogram,
    verify_latency: histogram::Timed,
    recover_latency: histogram::Timed,
}

impl<E, S, B, D, Re, Rl, T> Actor<E, S, B, D, Re, Rl, T>
where
    E: Spawner + Metrics + Clock + CryptoRng,
    S: Scheme<D>,
    B: Blocker<PublicKey = S::PublicKey>,
    D: Digest,
    Re: Reporter<Activity = Activity<S, D>>,
    Rl: Relay<Digest = D, PublicKey = S::PublicKey, Plan = Plan<S::PublicKey>>,
    T: Strategy,
{
    pub fn new(context: E, cfg: Config<S, B, Re, Rl, T>) -> (Self, Mailbox<S, D>) {
        let scheme = Arc::new(cfg.scheme);
        let participants = scheme.participants();
        let participant_count = participants.len();
        let added = context.counter("added", "number of messages added to the verifier");
        let verified = context.counter("verified", "number of messages verified");
        let inbound_messages = context.family("inbound_messages", "number of inbound messages");
        let latest_vote: GaugeFamily<Peer<S::PublicKey>> =
            context.family("latest_vote", "view of latest vote received per peer");
        for participant in participants.iter() {
            latest_vote.get_or_create_by(participant).set(0);
        }
        let batch_size = context.histogram(
            "batch_size",
            "number of messages in a signature verification batch",
            [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 512.0],
        );
        let verify_latency = context.histogram(
            "verify_latency",
            "latency of signature verification",
            Buckets::CRYPTOGRAPHY,
        );
        let recover_latency = context.histogram(
            "recover_latency",
            "certificate recover latency",
            Buckets::CRYPTOGRAPHY,
        );
        let (sender, receiver) = mailbox::new(context.child("mailbox"), cfg.mailbox_size);
        (
            Self {
                context: ContextCell::new(context),

                scheme,

                blocker: cfg.blocker,
                reporter: cfg.reporter,
                relay: cfg.relay,
                strategy: cfg.strategy,

                activity_timeout: cfg.activity_timeout,
                skip_timeout: cfg.skip_timeout,
                forwarding: cfg.forwarding,
                epoch: cfg.epoch,
                discards: Default::default(),
                repeats: Default::default(),
                races: Default::default(),

                mailbox_receiver: receiver,

                added,
                verified,
                inbound_messages,
                latest_vote,
                latest_seen: vec![View::zero(); participant_count],
                batch_size,
                verify_latency: histogram::Timed::new(verify_latency),
                recover_latency: histogram::Timed::new(recover_latency),
                copies: None,
                tap: None,
                forged: vec![false; participant_count],
            },
            Mailbox::new(sender),
        )
    }

    /// QUILIBRIUM: name the engine's journal partition in discard summaries
    /// (discards.rs) and repeated-vote summaries (repeats.rs), so a line
    /// identifies its session.
    pub fn name_discards(&mut self, partition: &str) {
        self.discards.partition = partition.to_string();
        self.repeats.partition = partition.to_string();
        self.races.partition = partition.to_string();
    }

    /// QUILIBRIUM: record verified votes into `tap` while a cold seat's
    /// gate is closed (cold.rs).
    pub(crate) fn set_tap(&mut self, tap: Arc<crate::simplex::actors::cold::Tap>) {
        self.tap = Some(tap);
    }

    /// QUILIBRIUM: records a vote's signer and view for the cold gate while
    /// it is closed, whatever the view: a lagging seat must hear views far
    /// ahead of its own (cold.rs). Each `(signer, view)` is verified once,
    /// and only from its signer (the round blocks any other sender). Returns
    /// false for a vote whose signature fails: its sender, the signer, is
    /// blocked, and the tap verifies no vote of that member again (each
    /// later one goes on to the round as if the gate were closed), so a
    /// forger costs one verification, not one per copy.
    fn tap_vote(&mut self, sender: &S::PublicKey, vote: &Vote<S, D>) -> bool {
        let Some(tap) = self.tap.clone() else {
            return true;
        };
        if !tap.is_open() {
            return true;
        }
        let (signer, view) = match vote {
            Vote::Notarize(vote) => (vote.signer(), vote.view()),
            Vote::Nullify(vote) => (vote.signer(), vote.view()),
            Vote::Finalize(vote) => (vote.signer(), vote.view()),
        };
        let member = usize::from(signer);
        if self.scheme.participants().index(sender) != Some(signer)
            || self.forged.get(member).is_none_or(|forged| *forged)
            || tap.has(signer, view)
        {
            return true;
        }
        let rng = self.context.as_mut();
        let verified = match vote {
            Vote::Notarize(vote) => vote.verify(rng, &*self.scheme, &self.strategy),
            Vote::Nullify(vote) => vote.verify::<_, D>(rng, &*self.scheme, &self.strategy),
            Vote::Finalize(vote) => vote.verify(rng, &*self.scheme, &self.strategy),
        };
        if verified {
            tap.record(signer, view);
        } else {
            self.forged[member] = true;
        }
        verified
    }

    /// QUILIBRIUM: record the sender of every certificate copy this member
    /// verified or already holds into `copies` (fanout.rs).
    pub fn set_copies(&mut self, copies: Arc<crate::simplex::actors::fanout::Copies>) {
        self.copies = Some(copies);
    }

    /// QUILIBRIUM: counts a copy of a certificate this member holds (fanout.rs).
    /// A copy from this member itself never counts.
    fn record_copy(
        &self,
        view: View,
        kind: crate::simplex::actors::fanout::Kind,
        sender: &S::PublicKey,
    ) {
        let Some(copies) = self.copies.as_ref() else {
            return;
        };
        let participant = self.scheme.participants().index(sender);
        if participant.is_some() && participant == self.scheme.me() {
            return;
        }
        copies.record(view, kind, participant);
    }

    /// QUILIBRIUM: counts the sender of a vote as heard voting (fanout.rs).
    fn record_vote(&self, view: View, sender: &S::PublicKey) {
        let Some(copies) = self.copies.as_ref() else {
            return;
        };
        if let Some(participant) = self.scheme.participants().index(sender) {
            copies.record_vote(view, participant);
        }
    }

    fn new_round(&self, view: View) -> Round<S, B, D, Re> {
        Round::new(
            Rnd::new(self.epoch, view),
            Arc::clone(&self.scheme),
            self.blocker.clone(),
            self.reporter.clone(),
        )
    }

    /// Records the latest view message received from a participant.
    ///
    /// This mechanism is not resistant to malicious validators (nor is
    /// it meant to be). If a peer sends us a certificate very far in the future,
    /// we will record that as their latest activity (and not attempt to skip them).
    fn record_activity(&mut self, sender: &S::PublicKey, view: View) {
        let Some(participant) = self.scheme.participants().index(sender) else {
            return;
        };
        let seen_view = &mut self.latest_seen[usize::from(participant)];
        if *seen_view < view {
            *seen_view = view;
        }
    }

    /// Returns true if the participant has sent a recent message.
    fn is_active(
        &self,
        work: &BTreeMap<View, Round<S, B, D, Re>>,
        view: View,
        participant: Participant,
    ) -> bool {
        // Until we have tracked `skip_timeout` views, everyone stays active so startup does not
        // immediately skip leaders whose `latest_seen` entry is still at the default view. This is
        // a work-entry heuristic: skipped or coalesced updates can make `work.len()` smaller than
        // the elapsed view span.
        if work.len() < self.skip_timeout.get() as usize {
            return true;
        }
        let seen_view = self.latest_seen[usize::from(participant)];
        view.get().saturating_sub(seen_view.get()) < self.skip_timeout.get()
    }

    /// Maps `missing` participants to targeted forward recipients, excluding self.
    fn forward_recipients(&self, missing: &[Participant]) -> Vec<S::PublicKey> {
        let me = self.scheme.me();
        missing
            .iter()
            .filter(|&&p| Some(p) != me)
            .filter_map(|&p| self.scheme.participants().key(p).cloned())
            .collect()
    }

    /// Selects forwarding targets for a certified proposal under the active policy.
    fn forward_targets(
        &self,
        round: &Round<S, B, D, Re>,
        proposal: &Proposal<D>,
        next_leader: Participant,
    ) -> Vec<Participant> {
        match self.forwarding {
            ForwardingPolicy::Disabled => Vec::new(),
            ForwardingPolicy::SilentVoters => round.missing_voters(proposal),
            ForwardingPolicy::SilentLeader => round
                .is_missing_voter(proposal, next_leader)
                .then_some(next_leader)
                .into_iter()
                .collect(),
        }
    }

    /// Forwards a proposal to the requested peers.
    fn forward_proposal(&mut self, proposal: Proposal<D>, missing: Vec<Participant>) {
        let peers = self.forward_recipients(&missing);
        if peers.is_empty() {
            return;
        }
        let _ = self.relay.broadcast(
            proposal.payload,
            Plan::Forward {
                round: proposal.round,
                recipients: Recipients::Some(peers),
            },
        );
    }

    /// Returns true if the leader has nullified the current view
    /// and we have not yet notified the voter.
    fn leader_nullified(current: &Current, work: &BTreeMap<View, Round<S, B, D, Re>>) -> bool {
        if current.timed_out {
            return false;
        }
        let Some(leader) = current.leader else {
            return false;
        };
        work.get(&current.view)
            .is_some_and(|round| round.has_nullify(leader))
    }

    pub fn start(
        mut self,
        voter: voter::Mailbox<S, D>,
        vote_receiver: impl Receiver<PublicKey = S::PublicKey>,
        certificate_receiver: impl Receiver<PublicKey = S::PublicKey>,
    ) -> Handle<()> {
        spawn_cell!(
            self.context,
            self.run(voter, vote_receiver, certificate_receiver)
        )
    }

    pub async fn run(
        mut self,
        mut voter: voter::Mailbox<S, D>,
        vote_receiver: impl Receiver<PublicKey = S::PublicKey>,
        mut certificate_receiver: impl Receiver<PublicKey = S::PublicKey>,
    ) {
        // Wrap channels
        let mut vote_receiver: WrappedReceiver<_, Vote<S, D>> =
            WrappedReceiver::new((), vote_receiver);
        // QUILIBRIUM: certificates are decoded below, where the bytes can
        // still name the epoch of one that does not decode.
        let certificate_codec = self.scheme.certificate_codec_config();

        // Initialize view data structures
        let mut current = Current {
            view: View::zero(),
            leader: None,
            timed_out: false,
        };
        let mut finalized = View::zero();
        let mut work: BTreeMap<View, Round<S, B, D, Re>> = BTreeMap::new();
        select_loop! {
            self.context,
            on_start => {
                // Track which view was modified (if any) for certificate construction
                let updated_view;
            },
            on_stopped => {
                debug!("context shutdown, stopping batcher");
            },
            Some(message) = self.mailbox_receiver.recv() else break => {
                let view = message.view();
                let operation = message.name();
                let epoch = self.epoch;
                let process_span = |parent: Span| {
                    info_span!(
                        parent: parent,
                        "simplex.batcher.process",
                        operation,
                        epoch = epoch.traced(),
                        view = view.traced()
                    )
                };
                match message {
                    Message::Update {
                        span,
                        current: new_current,
                        leader,
                        finalized: new_finalized,
                        forwardable_proposal,
                    } => {
                        let process = process_span(span.clone());
                        let _guard = process.entered();
                        let am_leader = self.scheme.me().is_some_and(|me| me == leader);
                        current = Current {
                            view: new_current,
                            leader: Some(leader),
                            timed_out: false,
                        };
                        finalized = new_finalized;

                        // Close the root span of any view the chain has now decided
                        for (_, round) in work.range_mut(..=finalized) {
                            round.close_span();
                        }

                        // Track the new current view, adopting the voter's view
                        // span so all of its work shares one trace
                        let round = work
                            .entry(current.view)
                            .or_insert_with(|| self.new_round(current.view));
                        round.set_span(span);
                        round.set_leader(leader);

                        // If the leader nullified this view or has not been active
                        // recently, tell the voter to reduce the leader timeout to now
                        #[allow(clippy::collapsible_else_if)]
                        let timeout_reason = if Self::leader_nullified(&current, &work) {
                            // Leader already buffered a nullify for this now-current view
                            // (allowed because we accept votes up to `current+1`)
                            Some(TimeoutReason::LeaderNullify)
                        } else {
                            if am_leader {
                                // If we are the leader, we should not timeout
                                None
                            } else {
                                // If we are not the leader and the leader isn't active, we should timeout
                                (!self.is_active(&work, current.view, leader))
                                    .then_some(TimeoutReason::Inactivity)
                            }
                        };
                        if let Some(timeout_reason) = timeout_reason {
                            current.timed_out = true;
                            voter.timeout(Rnd::new(self.epoch, current.view), timeout_reason);
                        }

                        // Forward the proposal, if enabled and we have something to forward
                        if let Some((proposal, round)) = forwardable_proposal
                            .filter(|_| self.forwarding.is_enabled())
                            .and_then(|proposal| {
                                work.get(&proposal.view()).map(|round| (proposal, round))
                            })
                        {
                            let participants = self.forward_targets(round, &proposal, leader);
                            self.forward_proposal(proposal, participants);
                        }

                        // Setting leader may enable batch verification
                        updated_view = current.view;
                    }
                    Message::Constructed(message) => {
                        // If the view isn't interesting, we can skip
                        if !interesting(self.activity_timeout, finalized, current.view, view, false)
                        {
                            continue;
                        }

                        // Add the message to the verifier
                        let round = work.entry(view).or_insert_with(|| self.new_round(view));
                        let process = process_span(round.span());
                        let _guard = process.entered();
                        round.add_constructed(message);
                        self.added.inc();
                        updated_view = view;
                    }
                }
            },
            // Handle certificates from the network
            Ok((sender, bytes)) = certificate_receiver.recv() else break => {
                // If there is a decoding error, block
                let Ok(message) = Certificate::<S, D>::decode_cfg(bytes.as_ref(), &certificate_codec) else {
                    // QUILIBRIUM: summarized instead of a warning per message (discards.rs).
                    // Signers are bounded by this epoch's committee, so a certificate of an
                    // earlier, larger committee lands here: count it as what it is.
                    let now = self.context.as_ref().current();
                    let summary = match encoded_certificate_round(bytes.as_ref()) {
                        Some(round) if round.epoch() != self.epoch => self.discards.epoch(
                            now,
                            &sender,
                            round.epoch().get(),
                            round.view().get(),
                            self.epoch.get(),
                        ),
                        _ => self.discards.undecodable(now, &sender),
                    };
                    if let Some(summary) = summary {
                        summary.log(&self.discards.partition, self.epoch.get());
                    }
                    #[allow(clippy::disallowed_methods)]
                    self.blocker.block(sender);
                    continue;
                };

                // Update metrics
                let label = match &message {
                    Certificate::Notarization(_) => Inbound::notarization(&sender),
                    Certificate::Nullification(_) => Inbound::nullification(&sender),
                    Certificate::Finalization(_) => Inbound::finalization(&sender),
                };
                self.inbound_messages.get_or_create(&label).inc();

                // If the epoch is not the current epoch, block
                if message.epoch() != self.epoch {
                    // QUILIBRIUM: summarized instead of a warning per message (discards.rs).
                    let now = self.context.as_ref().current();
                    if let Some(summary) = self.discards.epoch(now, &sender, message.epoch().get(), message.view().get(), self.epoch.get()) {
                        summary.log(&self.discards.partition, self.epoch.get());
                    }
                    #[allow(clippy::disallowed_methods)]
                    self.blocker.block(sender);
                    continue;
                }

                // Allow future certificates (they advance our view)
                let view = message.view();
                if !interesting(
                    self.activity_timeout,
                    finalized,
                    current.view,
                    view,
                    true, // allow future
                ) {
                    continue;
                }
                self.record_activity(&sender, view);

                // Skip certificates we already have for the view
                let kind = message.kind();
                let copy_kind = crate::simplex::actors::fanout::Kind::of(&message);
                let round = work.get(&view);
                let duplicate = round.is_some_and(|round| match &message {
                    Certificate::Notarization(_) => round.has_notarization(),
                    Certificate::Nullification(_) => round.has_nullification(),
                    Certificate::Finalization(_) => round.has_finalization(),
                });
                if duplicate {
                    trace!(%view, kind, "skipping duplicate certificate");
                    // QUILIBRIUM: a copy of a held certificate still counts
                    // its sender (fanout.rs); a faulty sender counts once.
                    self.record_copy(view, copy_kind, &sender);
                    continue;
                }

                // Parent under the view's span if we already track the view (we avoid
                // creating per-view state for certificates that fail verification)
                let parent = round.map(|round| round.span()).unwrap_or_else(Span::none);
                let span = info_span!(
                    parent: parent,
                    "simplex.batcher.verify_certificate",
                    kind,
                    epoch = self.epoch.traced(),
                    view = view.traced()
                );
                let _guard = span.entered();

                match message {
                    Certificate::Notarization(notarization) => {
                        // Verify the certificate
                        if !notarization.verify(
                            self.context.as_mut(),
                            self.scheme.as_ref(),
                            &self.strategy,
                        ) {
                            commonware_p2p::block!(self.blocker, sender, %view, "invalid notarization");
                            continue;
                        }

                        // Store and forward to voter
                        work.entry(view)
                            .or_insert_with(|| self.new_round(view))
                            .mark_notarized();
                        voter.recovered(Certificate::Notarization(notarization));
                    }
                    Certificate::Nullification(nullification) => {
                        // Verify the certificate
                        if !nullification.verify::<_, D>(
                            self.context.as_mut(),
                            self.scheme.as_ref(),
                            &self.strategy,
                        ) {
                            commonware_p2p::block!(self.blocker, sender, %view, "invalid nullification");
                            continue;
                        }

                        // Store and forward to voter
                        work.entry(view)
                            .or_insert_with(|| self.new_round(view))
                            .mark_nullified();
                        voter.recovered(Certificate::Nullification(nullification));
                    }
                    Certificate::Finalization(finalization) => {
                        // Verify the certificate
                        if !finalization.verify(
                            self.context.as_mut(),
                            self.scheme.as_ref(),
                            &self.strategy,
                        ) {
                            commonware_p2p::block!(self.blocker, sender, %view, "invalid finalization");
                            continue;
                        }

                        // Store and forward to voter
                        let round = work.entry(view).or_insert_with(|| self.new_round(view));
                        let race = round.peer_copy_race();
                        round.mark_finalized();
                        if let Some(sample) = race {
                            if let Some(summary) = self.races.record(self.context.as_ref().current(), sample) {
                                summary.log(&self.races.partition, self.epoch.get());
                            }
                        }
                        voter.recovered(Certificate::Finalization(finalization));
                    }
                }

                // QUILIBRIUM: a verified copy counts its sender (fanout.rs).
                self.record_copy(view, copy_kind, &sender);

                // Certificates are already forwarded to voter, no need for construction
                continue;
            },
            // Handle votes from the network
            Ok((sender, message)) = vote_receiver.recv() else break => {
                // If there is a decoding error, block
                let Ok(message) = message else {
                    // QUILIBRIUM: summarized instead of a warning per message (discards.rs).
                    if let Some(summary) = self.discards.undecodable(self.context.as_ref().current(), &sender) {
                        summary.log(&self.discards.partition, self.epoch.get());
                    }
                    #[allow(clippy::disallowed_methods)]
                    self.blocker.block(sender);
                    continue;
                };

                // Update metrics
                let label = match &message {
                    Vote::Notarize(_) => Inbound::notarize(&sender),
                    Vote::Nullify(_) => Inbound::nullify(&sender),
                    Vote::Finalize(_) => Inbound::finalize(&sender),
                };
                self.inbound_messages.get_or_create(&label).inc();

                // If the epoch is not the current epoch, block
                if message.epoch() != self.epoch {
                    // QUILIBRIUM: summarized instead of a warning per message (discards.rs).
                    let now = self.context.as_ref().current();
                    if let Some(summary) = self.discards.epoch(now, &sender, message.epoch().get(), message.view().get(), self.epoch.get()) {
                        summary.log(&self.discards.partition, self.epoch.get());
                    }
                    #[allow(clippy::disallowed_methods)]
                    self.blocker.block(sender);
                    continue;
                }

                // QUILIBRIUM: the cold gate hears every view (cold.rs); a
                // vote it found forged blocks its signer.
                if !self.tap_vote(&sender, &message) {
                    let view = message.view();
                    commonware_p2p::block!(self.blocker, sender, %view, "invalid vote signature");
                    continue;
                }

                // If the view isn't interesting, we can skip
                let view = message.view();
                if !interesting(self.activity_timeout, finalized, current.view, view, false) {
                    continue;
                }
                self.record_activity(&sender, view);

                // QUILIBRIUM: end the episodes of signers whose repeated or
                // conflicting votes stopped, then summarize this vote's
                // (repeats.rs).
                let now = self.context.as_ref().current();
                for line in self.repeats.expire(now) {
                    line.log(&self.repeats.partition, self.epoch.get());
                }
                let added = match work
                    .entry(view)
                    .or_insert_with(|| self.new_round(view))
                    .add_network(sender.clone(), message)
                {
                    Ok(added) => added,
                    Err((repeat, index)) => {
                        for line in self.repeats.record(now, &sender, index, repeat, view.get()) {
                            line.log(&self.repeats.partition, self.epoch.get());
                        }
                        false
                    }
                };

                // Add the vote to the verifier
                if added {
                    self.added.inc();

                    // Update per-peer latest vote metric (only if higher than current)
                    let _ = self
                        .latest_vote
                        .get_or_create_by(&sender)
                        .try_set_max(view.get());
                    // QUILIBRIUM: certificate broadcasters are picked among
                    // members heard voting (fanout.rs).
                    self.record_vote(view, &sender);

                    // If the current leader explicitly nullifies the current view, signal
                    // the voter so it can fast-path timeout without waiting for its local
                    // timer. We check after adding because duplicate votes are rejected.
                    if Self::leader_nullified(&current, &work) {
                        current.timed_out = true;
                        let round = Rnd::new(self.epoch, current.view);
                        let _guard = work
                            .get(&current.view)
                            .map(|round| round.span())
                            .unwrap_or_else(Span::none)
                            .entered();
                        voter.timeout(round, TimeoutReason::LeaderNullify);
                    }
                }
                updated_view = view;
            },
            on_end => {
                assert!(
                    updated_view != View::zero(),
                    "updated view must be greater than zero"
                );

                // Forward leader's proposal to voter (if we're not the leader and haven't already)
                if let Some(round) = work.get_mut(&current.view) {
                    if let Some(me) = self.scheme.me() {
                        if let Some(proposal) = round.forward_proposal(me) {
                            round.span().in_scope(|| voter.proposal(proposal));
                        }
                    }
                }

                // Skip verification and construction for views at or below finalized.
                //
                // We still use interesting() for filtering votes because we want to
                // notify the reporter of all votes within the activity timeout (even
                // if we don't need them in the voter).
                if updated_view <= finalized {
                    continue;
                }

                // Process the updated view (if any)
                let Some(round) = work.get_mut(&updated_view) else {
                    continue;
                };
                let span = round.span();
                async {
                    // Batch verify votes if ready
                    let timer = self.verify_latency.timer(self.context.as_ref());
                    let verified = if round.ready_notarizes() {
                        Some(round.verify_notarizes(self.context.as_mut(), &self.strategy).await)
                    } else if round.ready_nullifies() {
                        Some(round.verify_nullifies(self.context.as_mut(), &self.strategy).await)
                    } else if round.ready_finalizes() {
                        Some(round.verify_finalizes(self.context.as_mut(), &self.strategy).await)
                    } else {
                        None
                    };

                    // Process batch verification results
                    if let Some((batch, failed)) = verified {
                        timer.observe(self.context.as_ref());

                        // Process verified votes.
                        trace!(%updated_view, batch, "batch verified votes");
                        self.verified.inc_by(batch as u64);
                        self.batch_size.observe(batch as f64);

                        // Block invalid signers
                        for invalid in failed {
                            if let Some(signer) = self.scheme.participants().key(invalid) {
                                commonware_p2p::block!(
                                    self.blocker,
                                    signer.clone(),
                                    "invalid signature"
                                );
                            }
                        }
                    } else {
                        trace!(
                            current = %current.view,
                            %finalized,
                            "no verifier ready"
                        );
                    }

                    // Try to construct and forward certificates
                    if let Some(notarization) = self
                        .recover_latency
                        .time_some(
                            self.context.as_ref(),
                            round.try_construct_notarization(&self.strategy),
                        )
                        .await
                    {
                        debug!(%updated_view, "constructed notarization, forwarding to voter");

                        // Forward notarization to voter
                        voter.recovered(Certificate::Notarization(notarization));
                    }
                    if let Some(nullification) = self
                        .recover_latency
                        .time_some(
                            self.context.as_ref(),
                            round.try_construct_nullification(&self.strategy),
                        )
                        .await
                    {
                        debug!(%updated_view, "constructed nullification, forwarding to voter");
                        voter.recovered(Certificate::Nullification(nullification));
                    }
                    if let Some(finalization) = self
                        .recover_latency
                        .time_some(
                            self.context.as_ref(),
                            round.try_construct_finalization(&self.strategy),
                        )
                        .await
                    {
                        debug!(%updated_view, "constructed finalization, forwarding to voter");
                        if let Some(sample) = round.take_race() {
                            if let Some(summary) = self.races.record(self.context.as_ref().current(), sample) {
                                summary.log(&self.races.partition, self.epoch.get());
                            }
                        }
                        voter.recovered(Certificate::Finalization(finalization));
                    }
                }
                .instrument(span)
                .await;

                // Drop any rounds that are no longer interesting
                while work.first_key_value().is_some_and(|(&view, _)| {
                    !interesting(self.activity_timeout, finalized, current.view, view, false)
                }) {
                    work.pop_first();
                }
            },
        }
    }
}
