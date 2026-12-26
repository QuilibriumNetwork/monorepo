//! Exercise the production host's bounded journal runtime, including joining
//! it before reopening a journal. The shared bodies are a consensus fixture;
//! this does not test crash atomicity of application execution.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_consensus::simplex::types::{
    encoded_certificate_round, Certificate, Finalize, Notarization, Notarize, Nullification,
    Nullify, Proposal, Vote,
};
use commonware_consensus::simplex::{ColdRelease, OnColdRelease};
use commonware_consensus::types::{Epoch, Round, View};
use commonware_consensus::Viewable as _;
use commonware_cryptography::certificate::Scheme as _;
use commonware_cryptography::{sha256::Digest, Hasher as _, Sha256, Signer as _};
use commonware_math::algebra::Random;
use commonware_p2p::{Message, Recipients};
use commonware_parallel::Sequential;
use commonware_utils::ordered::Set;
use quil_cw_consensus::adapters::{
    BlockStore, FrameFinalizer, FrameSink, GlobalProposer, Liveness,
};
use quil_cw_consensus::app_cert::{verify_finalization_details, AppFinalization};
use quil_cw_consensus::engine_host::{
    round_robin_leader, spawn_global_host, GlobalEngineParams, GlobalHostHandle, TEST_HANG,
};
use quil_cw_consensus::falcon_base::{FalconPrivateKey, FalconPublicKey};
use quil_cw_consensus::falcon_simplex::SimplexFalconScheme;
use quil_cw_consensus::p2p_bridge::{inbound_message, Outbound};
use quil_cw_consensus::vote_ledger::{
    BootTime, Ledger, LedgerFile, Reason, Start, BOOT_CLOCK_RESOLUTION,
};
use tokio::sync::mpsc;

const NAMESPACE: &[u8] = b"bounded-journal-host";

struct Directory(std::path::PathBuf);
impl Directory {
    fn new() -> Self {
        // Tests run in parallel and the clock can be coarser than a
        // nanosecond (microseconds on macOS), so two directories created at
        // once got the same name and one test failed creating it.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let suffix = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "quil-host-{}-{suffix}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Directory {
    /// Where a production host keeps this journal's vote ledger.
    fn ledger(&self) -> std::path::PathBuf {
        self.0.with_extension("vote-ledger")
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
        let _ = std::fs::remove_file(self.ledger());
    }
}

/// The boot the ledger tests run their clock in.
const BOOT: u128 = 0x5eed_0b00_7000_0000_0000_0000_0000_0001;

/// A boot clock reading `since` into [`BOOT`].
fn boot_at(since: Duration) -> Option<BootTime> {
    Some(BootTime {
        boot: BOOT,
        since_boot: since,
    })
}

struct Proposer;
impl GlobalProposer for Proposer {
    fn propose(&self, view: u64, parent: Digest) -> Option<(Digest, Vec<u8>)> {
        let mut hash = Sha256::default();
        hash.update(&view.to_be_bytes());
        hash.update(parent.as_ref());
        let digest = hash.finalize();
        Some((digest, digest.as_ref().to_vec()))
    }

    fn verify(&self, view: u64, parent: Digest, digest: Digest, bytes: Option<Vec<u8>>) -> bool {
        let (expected, body) = self.propose(view, parent).unwrap();
        digest == expected && bytes.as_deref() == Some(body.as_slice())
    }
}

struct Sink;
impl FrameSink for Sink {
    fn broadcast(&self, _: Digest, _: Vec<u8>, _: Recipients<FalconPublicKey>) {}
}

struct Finalizer {
    member: usize,
    tx: mpsc::UnboundedSender<(usize, Digest, Vec<u8>)>,
}
impl FrameFinalizer for Finalizer {
    fn on_notarized(&self, _: u64, _: Digest, _: Option<Vec<u8>>) {}
    fn on_finalized(
        &self,
        _: u64,
        digest: Digest,
        _: Option<Vec<u8>>,
        certificate: Option<Vec<u8>>,
        _: bool,
    ) {
        let _ = self.tx.send((self.member, digest, certificate.unwrap()));
    }
}

struct Committee {
    peers: Arc<[FalconPublicKey]>,
    schemes: Vec<SimplexFalconScheme>,
}
impl Committee {
    fn new(n: usize) -> Self {
        let keys: Vec<_> = (0..n)
            .map(|_| FalconPrivateKey::random(commonware_utils::test_rng()))
            .collect();
        let peers: Vec<_> = keys.iter().map(|key| key.public_key()).collect();
        let set: Set<_> = peers.clone().try_into().unwrap();
        let schemes = keys
            .into_iter()
            .map(|key| SimplexFalconScheme::signer(NAMESPACE, set.clone(), key).unwrap())
            .collect();
        Self {
            peers: peers.into(),
            schemes,
        }
    }
}

// A failed lifecycle must fail the test instead of hanging on JoinHandle::join.
async fn join_hosts(threads: Vec<std::thread::JoinHandle<()>>) {
    let deadline = Instant::now() + TEST_HANG;
    while threads.iter().any(|thread| !thread.is_finished()) {
        assert!(
            Instant::now() < deadline,
            "consensus host did not release its runtime"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for thread in threads {
        thread
            .join()
            .expect("host must drop its runtime on the owning thread");
    }
}

async fn phase(
    dir: &Directory,
    committee: &Committee,
    store: &BlockStore,
    certificates: &mut BTreeMap<u64, AppFinalization>,
    target: u64,
) {
    let shutdown = Arc::new(AtomicBool::new(false));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut inbound = HashMap::new();
    let mut outbound = Vec::new();
    let mut threads = Vec::new();
    let floor = certificates.values().next().cloned();
    for (member, peer) in committee.peers.iter().enumerate() {
        let directory = dir.0.join(member.to_string());
        // Votes in flight when every member stops are lost, so a reopened
        // committee may have to time out the view it resumes in. At the
        // standard 30 s leader timeout two such views take a minute; what is
        // tested here is the reopened journal, not that timeout.
        let mut params = GlobalEngineParams::new("journal", 17, Digest([0; 32]))
            .with_leader_timeout_secs(2)
            .without_vote_ledger();
        if let Some(floor) = &floor {
            params = params.with_finalized_floor(floor.clone()).unwrap();
        }
        let GlobalHostHandle {
            inbound: inputs,
            outbound: outputs,
            thread,
        } = spawn_global_host(
            committee.schemes[member].clone(),
            committee.peers.clone(),
            Arc::new(Proposer),
            Arc::new(Sink),
            Arc::new(Finalizer {
                member,
                tx: tx.clone(),
            }),
            store.clone(),
            params,
            Some(directory),
            Some(shutdown.clone()),
        );
        inbound.insert(peer.clone(), inputs);
        outbound.push((peer.clone(), outputs));
        threads.push(thread);
    }
    let inbound = Arc::new(inbound);
    let routers: Vec<_> = outbound
        .into_iter()
        .map(|(sender, mut rx)| {
            let inbound = inbound.clone();
            tokio::spawn(async move {
                while let Some(message) = rx.recv().await {
                    for recipient in message.recipients {
                        if recipient != sender {
                            if let Some(inputs) = inbound.get(&recipient) {
                                let _ = inputs[message.channel as usize]
                                    .send(inbound_message(sender.clone(), message.bytes.clone()));
                            }
                        }
                    }
                }
            })
        })
        .collect();
    let keys: Vec<Vec<u8>> = committee
        .peers
        .iter()
        .map(|key| key.as_ref().to_vec())
        .collect();
    let mut tips = vec![0; committee.peers.len()];
    // The loop ends once the slowest member reaches the target, so only its
    // tip rising is progress: a member that stops finalizing fails the test
    // while the others still report.
    let mut slowest = (0, Instant::now());
    let result = async {
        while slowest.0 < target {
            let left = TEST_HANG.saturating_sub(slowest.1.elapsed());
            let (member, digest, bytes) = tokio::time::timeout(left, rx.recv())
                .await?
                .expect("finalization report");
            let cert = verify_finalization_details(&bytes, &keys, NAMESPACE, digest.0)
                .unwrap()
                .finalization;
            let view = cert.proposal.round.view().get();
            if let Some(previous) = certificates.get(&view) {
                assert_eq!(
                    previous.proposal, cert.proposal,
                    "restart changed finalized history"
                );
            }
            certificates.insert(view, cert);
            tips[member] = tips[member].max(view);
            let lowest = *tips.iter().min().unwrap();
            if lowest > slowest.0 {
                slowest = (lowest, Instant::now());
            }
        }
        Ok::<_, tokio::time::error::Elapsed>(())
    }
    .await;
    shutdown.store(true, Ordering::Release);
    join_hosts(threads).await;
    for router in routers {
        router.await.unwrap();
    }
    assert!(
        result.is_ok(),
        "all committee members must finalize: tips {tips:?} toward {target}, \
         the lowest still for {TEST_HANG:?}"
    );
}

#[test]
fn production_hosts_stop_join_and_reopen_the_same_journals() {
    let directory = Directory::new();
    let committee = Committee::new(4);
    let store = BlockStore::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut certificates = BTreeMap::new();
        phase(&directory, &committee, &store, &mut certificates, 5).await;
        for member in 0..committee.peers.len() {
            let journal = directory.0.join(member.to_string()).join("journal");
            assert!(std::fs::read_dir(journal).unwrap().next().is_some());
        }
        let next_target = certificates.keys().next_back().unwrap() + 5;
        phase(
            &directory,
            &committee,
            &store,
            &mut certificates,
            next_target,
        )
        .await;
    });
}

#[test]
fn production_host_joins_after_transport_closes_without_shutdown_flag() {
    let directory = Directory::new();
    let committee = Committee::new(1);
    let (tx, _rx) = mpsc::unbounded_channel();
    let host = spawn_global_host(
        committee.schemes[0].clone(),
        committee.peers,
        Arc::new(Proposer),
        Arc::new(Sink),
        Arc::new(Finalizer { member: 0, tx }),
        BlockStore::new(),
        GlobalEngineParams::new("journal", 17, Digest([0; 32])).without_vote_ledger(),
        Some(directory.0.clone()),
        None,
    );
    drop(host.inbound);
    drop(host.outbound);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(join_hosts(vec![host.thread]));
}

/// A host given a journal directory keeps the seat's vote ledger beside it
/// unless told otherwise: a caller that names none still starts the seat
/// through the cold-start gate.
#[test]
fn a_host_given_a_journal_keeps_a_vote_ledger_beside_it_by_default() {
    let directory = Directory::new();
    let committee = Committee::new(1);
    let (tx, _rx) = mpsc::unbounded_channel();
    let host = spawn_global_host(
        committee.schemes[0].clone(),
        committee.peers,
        Arc::new(Proposer),
        Arc::new(Sink),
        Arc::new(Finalizer { member: 0, tx }),
        BlockStore::new(),
        GlobalEngineParams::new("journal", 17, Digest([0; 32])),
        Some(directory.0.clone()),
        None,
    );
    let ledger = Ledger::read(&directory.ledger());
    drop(host.inbound);
    drop(host.outbound);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(join_hosts(vec![host.thread]));
    assert!(
        ledger.is_some(),
        "a host given a journal kept no vote ledger beside it"
    );
}

#[test]
fn production_host_drains_after_voter_panics_on_corrupt_journal() {
    let directory = Directory::new();
    let partition = directory.0.join("journal");
    std::fs::create_dir(&partition).unwrap();
    let path = partition.join("0000000000000001");
    // Longer than the record-less torn-header case: corruption must remain
    // on disk for diagnosis, and the journal must refuse to vote over it.
    let corrupt = [0u8; 64];
    std::fs::write(&path, corrupt).unwrap();
    let committee = Committee::new(1);
    let (tx, _rx) = mpsc::unbounded_channel();
    let host = spawn_global_host(
        committee.schemes[0].clone(),
        committee.peers,
        Arc::new(Proposer),
        Arc::new(Sink),
        Arc::new(Finalizer { member: 0, tx }),
        BlockStore::new(),
        GlobalEngineParams::new("journal", 17, Digest([0; 32])).without_vote_ledger(),
        Some(directory.0.clone()),
        None,
    );
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(join_hosts(vec![host.thread]));
    assert!(host.inbound.iter().all(|sender| sender.is_closed()));
    assert_eq!(std::fs::read(path).unwrap(), corrupt);
}

/// A present member of a committee that cannot reach quorum still votes:
/// with two of four members running, no view gets a certificate, so the
/// view times out (30 s at the production leader timeout) whether or not its
/// leader runs, and each running member sends its nullify vote on the vote
/// channel, which `quil-engine` counts as this member's votes. A node lets
/// the seat of a member that sends none lapse, so a stalled committee's
/// present members must not look silent. Each member's votes are counted
/// before the timeout and after it: the timeout must bring a vote of its
/// own, besides any notarize vote a running leader's proposal drew.
#[test]
fn present_members_of_a_stalled_committee_send_votes_when_the_view_times_out() {
    let directory = Directory::new();
    let committee = Committee::new(4);
    let store = BlockStore::new();
    let running = [0usize, 1];
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, _finalized) = mpsc::unbounded_channel();
        let mut inbound = HashMap::new();
        let mut outbound = Vec::new();
        let mut threads = Vec::new();
        for member in running {
            let GlobalHostHandle {
                inbound: inputs,
                outbound: outputs,
                thread,
            } = spawn_global_host(
                committee.schemes[member].clone(),
                committee.peers.clone(),
                Arc::new(Proposer),
                Arc::new(Sink),
                Arc::new(Finalizer {
                    member,
                    tx: tx.clone(),
                }),
                store.clone(),
                GlobalEngineParams::new("journal", 17, Digest([0; 32])).without_vote_ledger(),
                Some(directory.0.join(member.to_string())),
                Some(shutdown.clone()),
            );
            inbound.insert(committee.peers[member].clone(), inputs);
            outbound.push((member, committee.peers[member].clone(), outputs));
            threads.push(thread);
        }
        let inbound = Arc::new(inbound);
        let votes: Arc<Vec<AtomicU64>> =
            Arc::new(running.iter().map(|_| AtomicU64::new(0)).collect());
        let routers: Vec<_> = outbound
            .into_iter()
            .map(|(member, sender, mut rx)| {
                let inbound = inbound.clone();
                let votes = votes.clone();
                tokio::spawn(async move {
                    while let Some(message) = rx.recv().await {
                        if message.channel == 0 {
                            votes[member].fetch_add(1, Ordering::Relaxed);
                        }
                        for recipient in message.recipients {
                            if recipient != sender {
                                if let Some(inputs) = inbound.get(&recipient) {
                                    let _ = inputs[message.channel as usize].send(inbound_message(
                                        sender.clone(),
                                        message.bytes.clone(),
                                    ));
                                }
                            }
                        }
                    }
                })
            })
            .collect();
        let counts = || {
            votes
                .iter()
                .map(|count| count.load(Ordering::Relaxed))
                .collect::<Vec<u64>>()
        };
        // No view starts before its host, so none times out in the first
        // 30 s; a count taken later only waits for the timeout's retry.
        tokio::time::sleep(Duration::from_secs(25)).await;
        let before_timeout = counts();
        let silent = |sent: &[u64]| {
            sent.iter()
                .zip(&before_timeout)
                .any(|(now, then)| now <= then)
        };
        let waiting = Instant::now();
        while silent(&counts()) && waiting.elapsed() < TEST_HANG {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let sent = counts();
        shutdown.store(true, Ordering::Release);
        join_hosts(threads).await;
        for router in routers {
            router.await.unwrap();
        }
        assert!(
            !silent(&sent),
            "each running member sends a vote when the view times out: \
             {before_timeout:?} after 25 s, {sent:?} {:?} later",
            waiting.elapsed()
        );
    });
}

/// Every member loses its journal and restarts from the last finalized view.
/// No member can wait here for a certificate of a later view before it votes:
/// the committee's own votes are what makes one. The first phase is the same
/// for a new session, whose members all start without a journal.
#[test]
fn a_committee_that_lost_every_journal_finalizes_again() {
    let directory = Directory::new();
    let emptied = Directory::new();
    let committee = Committee::new(4);
    let store = BlockStore::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut certificates = BTreeMap::new();
        phase(&directory, &committee, &store, &mut certificates, 5).await;
        let last = *certificates.keys().next_back().unwrap();
        let mut certificates = certificates.split_off(&last);
        phase(&emptied, &committee, &store, &mut certificates, last + 5).await;
    });
}

const EPOCH: u64 = 17;
const GENESIS: Digest = Digest([0; 32]);

/// Two salts are two proposals for one view and parent, as a production
/// leader that builds a view's frame again stamps it with another time.
struct Salted(u8);
impl GlobalProposer for Salted {
    fn propose(&self, view: u64, parent: Digest) -> Option<(Digest, Vec<u8>)> {
        let mut hash = Sha256::default();
        hash.update(&view.to_be_bytes());
        hash.update(parent.as_ref());
        hash.update(&[self.0]);
        let digest = hash.finalize();
        Some((digest, digest.as_ref().to_vec()))
    }

    fn verify(&self, _: u64, _: Digest, _: Digest, _: Option<Vec<u8>>) -> bool {
        true
    }
}

/// Reports the views the host holds a notarization of.
struct NotarizedViews(mpsc::UnboundedSender<u64>);
impl FrameFinalizer for NotarizedViews {
    fn on_notarized(&self, view: u64, _: Digest, _: Option<Vec<u8>>) {
        let _ = self.0.send(view);
    }
    fn on_finalized(&self, _: u64, _: Digest, _: Option<Vec<u8>>, _: Option<Vec<u8>>, _: bool) {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Cast {
    Notarize(Digest),
    Nullify,
    Finalize(Digest),
}

/// The votes a seat signed, by view; a vote sent again counts once.
type Votes = BTreeSet<(u64, Cast)>;

fn record(votes: &mut Votes, message: &Outbound<FalconPublicKey>) {
    if message.channel != 0 {
        return;
    }
    let vote = Vote::<SimplexFalconScheme, Digest>::decode(message.bytes.as_slice()).unwrap();
    let cast = match &vote {
        Vote::Notarize(vote) => Cast::Notarize(vote.proposal.payload),
        Vote::Nullify(_) => Cast::Nullify,
        Vote::Finalize(vote) => Cast::Finalize(vote.proposal.payload),
    };
    votes.insert((vote.view().get(), cast));
}

/// Fails on a pair of votes no honest member signs.
fn assert_no_conflict(votes: &Votes) {
    println!("the seat's votes over both starts: {votes:?}");
    let conflicts = conflicts(votes);
    assert!(
        conflicts.is_empty(),
        "the seat signed conflicting votes: {}",
        conflicts.join(", ")
    );
}

/// The pairs of votes no honest member signs.
fn conflicts(votes: &Votes) -> Vec<String> {
    let mut conflicts = Vec::new();
    for (view, vote) in votes {
        for (_, other) in votes.iter().filter(|(of, _)| of == view) {
            match (vote, other) {
                (Cast::Nullify, Cast::Finalize(_)) => {
                    conflicts.push(format!("nullify and finalize of view {view}"));
                }
                (Cast::Notarize(one), Cast::Notarize(two)) if one < two => {
                    conflicts.push(format!("two proposals notarized in view {view}"));
                }
                _ => {}
            }
        }
    }
    conflicts
}

/// One member's running host. The test plays the other members.
struct Seat<'a> {
    committee: &'a Committee,
    member: usize,
    inbound: [mpsc::UnboundedSender<Message<FalconPublicKey>>; 3],
    outbound: mpsc::UnboundedReceiver<Outbound<FalconPublicKey>>,
    notarized: mpsc::UnboundedReceiver<u64>,
    /// The host's block store: a leader's proposal puts its block here.
    store: BlockStore,
    thread: std::thread::JoinHandle<()>,
    shutdown: Arc<AtomicBool>,
    votes: Votes,
}

/// How a test starts a seat.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Gate {
    /// No gate: it votes at once.
    Off,
    /// Through the cold-start gate.
    Cold,
    /// As production hosts do: its vote ledger beside the journal decides.
    Ledger,
}

impl<'a> Seat<'a> {
    fn start(
        committee: &'a Committee,
        member: usize,
        directory: &Directory,
        salt: u8,
        leader_timeout_secs: u64,
        gate: Gate,
    ) -> Self {
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, notarized) = mpsc::unbounded_channel();
        let mut params = GlobalEngineParams::new("journal", EPOCH, GENESIS)
            .with_leader_timeout_secs(leader_timeout_secs);
        match gate {
            Gate::Off => params = params.without_vote_ledger(),
            Gate::Cold => params = params.without_vote_ledger().with_cold_start(None),
            Gate::Ledger => params = params.with_vote_ledger(directory.ledger()),
        }
        let store = BlockStore::new();
        let host = spawn_global_host(
            committee.schemes[member].clone(),
            committee.peers.clone(),
            Arc::new(Salted(salt)),
            Arc::new(Sink),
            Arc::new(NotarizedViews(tx)),
            store.clone(),
            params,
            Some(directory.0.clone()),
            Some(shutdown.clone()),
        );
        Self {
            committee,
            member,
            inbound: host.inbound,
            outbound: host.outbound,
            notarized,
            store,
            thread: host.thread,
            shutdown,
            votes: Votes::new(),
        }
    }

    /// Hand the host the nullify votes of `view` of two other members.
    fn nullifies_of_others(&self, view: u64) {
        let others = (0..self.committee.peers.len()).filter(|other| *other != self.member);
        for other in others.take(2) {
            let vote = nullify_vote(&self.committee.schemes[other], view);
            let sender = self.committee.peers[other].clone();
            self.inbound[0].send(inbound_message(sender, vote)).unwrap();
        }
    }

    async fn until_voted(&mut self, wanted: (u64, Cast)) {
        let deadline = tokio::time::Instant::now() + TEST_HANG;
        while !self.votes.contains(&wanted) {
            let Ok(message) = tokio::time::timeout_at(deadline, self.outbound.recv()).await else {
                panic!("no vote {wanted:?}, only {:?}", self.votes);
            };
            record(&mut self.votes, &message.expect("the host runs"));
        }
    }

    /// Hand the host the other members' notarization of `digest`, and wait
    /// until it holds it.
    async fn notarize(&mut self, view: u64, digest: Digest) {
        self.send_notarization(view, digest);
        let deadline = tokio::time::Instant::now() + TEST_HANG;
        loop {
            let held = tokio::time::timeout_at(deadline, self.notarized.recv())
                .await
                .unwrap_or_else(|_| panic!("the host did not take the notarization of {view}"));
            if held.expect("the host runs") == view {
                return;
            }
        }
    }

    /// Hand the host the other members' notarization of `digest`.
    fn send_notarization(&self, view: u64, digest: Digest) {
        let round = Round::new(Epoch::new(EPOCH), View::new(view));
        let proposal = Proposal::new(round, View::new(view - 1), digest);
        let others: Vec<_> = (0..self.committee.peers.len())
            .filter(|other| *other != self.member)
            .collect();
        let votes: Vec<_> = others
            .iter()
            .map(|other| Notarize::sign(&self.committee.schemes[*other], proposal.clone()).unwrap())
            .collect();
        let scheme = &self.committee.schemes[self.member];
        let certificate = Notarization::from_notarizes(scheme, &votes, &Sequential).unwrap();
        let bytes = Certificate::Notarization(certificate).encode().to_vec();
        let sender = self.committee.peers[others[0]].clone();
        self.inbound[1]
            .send(inbound_message(sender, bytes))
            .unwrap();
    }

    /// Hand the host the proposal of `digest` in `view` from the view's
    /// leader: its block, then the leader's notarize vote.
    fn propose(&self, view: u64, digest: Digest) {
        let leader = leader_of(self.committee, view);
        let sender = self.committee.peers[leader].clone();
        self.store.put_from(
            digest,
            digest.as_ref().to_vec(),
            AsRef::<[u8]>::as_ref(&sender),
        );
        let round = Round::new(Epoch::new(EPOCH), View::new(view));
        let proposal = Proposal::new(round, View::new(view - 1), digest);
        let vote = Notarize::sign(&self.committee.schemes[leader], proposal).unwrap();
        let bytes = Vote::Notarize(vote).encode().to_vec();
        self.inbound[0]
            .send(inbound_message(sender, bytes))
            .unwrap();
    }

    /// Stop the host, join it and return every vote it sent.
    async fn stop(self) -> Votes {
        let Self {
            mut outbound,
            thread,
            shutdown,
            mut votes,
            ..
        } = self;
        shutdown.store(true, Ordering::Release);
        join_hosts(vec![thread]).await;
        while let Some(message) = outbound.recv().await {
            record(&mut votes, &message);
        }
        votes
    }
}

/// Leaves beside `directory`'s journal the ledger of a cold start in [`EPOCH`]
/// whose gate settled now at release bound `bound`.
fn settle_ledger(directory: &Directory, window: Duration, bound: u64) {
    let (_, _, file) = LedgerFile::open(
        &directory.ledger(),
        &directory.0,
        EPOCH,
        BootTime::now(),
        window,
    );
    let mut file = file.expect("the ledger was written");
    file.settle(BootTime::now(), bound).unwrap();
}

/// The member that leads `view` in a committee of four.
fn leader_of(committee: &Committee, view: u64) -> usize {
    let place = round_robin_leader(EPOCH, view, 4).unwrap() as usize;
    committee
        .schemes
        .iter()
        .position(|scheme| scheme.me().map(usize::from) == Some(place))
        .unwrap()
}

/// A seat nullifies view 1 and stops. It starts again for the same session,
/// on an empty directory if `moved` (started as `moved` says), and gets the
/// notarizations the others made of view 1 and the views after it. Returns
/// the votes of both starts. The wait ends with the vote for the last of
/// those views, so a seat that holds its votes back until it sees a later
/// view still passes. A moved seat starts with a 2 s leader timeout (a 17 s
/// cold window); two other members' nullifies of the next view show where
/// the committee is, and the wait ends with its own.
fn nullify_then_notarization(moved: Option<Gate>) -> Votes {
    const LAST: u64 = 6;
    let (first, empty) = (Directory::new(), Directory::new());
    let committee = Committee::new(4);
    // Any member but the leader of view 1, which would propose in it.
    let member = leader_of(&committee, 2);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut seat = Seat::start(&committee, member, &first, 0, 2, Gate::Off);
        seat.until_voted((1, Cast::Nullify)).await;
        let mut votes = seat.stop().await;

        let mut seat = match moved {
            Some(gate) => Seat::start(&committee, member, &empty, 0, 2, gate),
            None => Seat::start(&committee, member, &first, 0, 30, Gate::Off),
        };
        let moved = moved.is_some();
        let mut digest = GENESIS;
        for view in 1..=LAST {
            digest = Salted(0).propose(view, digest).unwrap().0;
            seat.notarize(view, digest).await;
        }
        if moved {
            seat.nullifies_of_others(LAST + 1);
            seat.until_voted((LAST + 1, Cast::Nullify)).await;
        } else {
            seat.until_voted((LAST, Cast::Finalize(digest))).await;
        }
        votes.append(&mut seat.stop().await);
        votes
    })
}

/// The leader of view 1 proposes and stops. It starts again for the same
/// session, on an empty directory if `moved`, and would now build another
/// proposal. Returns the votes of both starts. A voter proposes as it starts
/// and nullifies at its 2 s leader timeout, so that nullify ends the wait; a
/// seat that holds its votes back sends neither, and ends it after 20 s. A
/// moved seat starts through the cold-start gate (a 17 s window) and hears
/// two other members' nullifies of view 1; its own ends the wait.
fn propose_then_propose(moved: bool) -> Votes {
    let (first, empty) = (Directory::new(), Directory::new());
    let committee = Committee::new(4);
    let member = leader_of(&committee, 1);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut seat = Seat::start(&committee, member, &first, 1, 30, Gate::Off);
        let proposal = Salted(1).propose(1, GENESIS).unwrap().0;
        seat.until_voted((1, Cast::Notarize(proposal))).await;
        let mut votes = seat.stop().await;

        if moved {
            let mut seat = Seat::start(&committee, member, &empty, 2, 2, Gate::Cold);
            seat.nullifies_of_others(1);
            seat.until_voted((1, Cast::Nullify)).await;
            votes.append(&mut seat.stop().await);
            return votes;
        }
        let mut seat = Seat::start(&committee, member, &first, 2, 2, Gate::Off);
        let nullified = seat.until_voted((1, Cast::Nullify));
        let _ = tokio::time::timeout(Duration::from_secs(20), nullified).await;
        votes.append(&mut seat.stop().await);
        votes
    })
}

#[test]
fn a_seat_that_keeps_its_journal_does_not_finalize_a_view_it_nullified() {
    assert_no_conflict(&nullify_then_notarization(None));
}

#[test]
fn a_leader_that_keeps_its_journal_does_not_propose_twice_in_a_view() {
    let votes = propose_then_propose(false);
    assert_no_conflict(&votes);
    // The second start did vote: it took up the view it had proposed in.
    assert!(votes.contains(&(1, Cast::Nullify)), "{votes:?}");
}

/// A host with no journal for its session starts through the cold-start
/// gate: it does not finalize the view it nullified before it moved.
#[test]
fn a_seat_moved_to_an_empty_journal_does_not_finalize_a_view_it_nullified() {
    assert_no_conflict(&nullify_then_notarization(Some(Gate::Cold)));
}

/// Nor does a moved leader sign a second proposal for its view.
#[test]
fn a_leader_moved_to_an_empty_journal_does_not_propose_twice_in_a_view() {
    assert_no_conflict(&propose_then_propose(true));
}

/// A production host started on another store (another core's, worker's or
/// machine's) finds no vote ledger there, so it starts cold by itself.
#[test]
fn a_production_seat_moved_to_another_store_does_not_finalize_a_view_it_nullified() {
    assert_no_conflict(&nullify_then_notarization(Some(Gate::Ledger)));
}

/// A production host started again on its own store, its journal and vote
/// ledger in place, votes at once: it finalizes the notarized views it did
/// not nullify sooner than a cold seat's window. Its first start's gate had
/// settled.
#[test]
fn a_production_seat_restarted_on_its_store_votes_at_once() {
    const LAST: u64 = 6;
    let directory = Directory::new();
    let committee = Committee::new(4);
    let member = leader_of(&committee, 2);
    let window = GlobalEngineParams::new("journal", EPOCH, GENESIS)
        .with_leader_timeout_secs(30)
        .cold_window();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let votes = runtime.block_on(async {
        let mut seat = Seat::start(&committee, member, &directory, 0, 2, Gate::Off);
        seat.until_voted((1, Cast::Nullify)).await;
        let mut votes = seat.stop().await;
        settle_ledger(&directory, window, 0);

        let started = Instant::now();
        let mut seat = Seat::start(&committee, member, &directory, 0, 30, Gate::Ledger);
        let mut digest = GENESIS;
        for view in 1..=LAST {
            digest = Salted(0).propose(view, digest).unwrap().0;
            seat.notarize(view, digest).await;
        }
        let voted = tokio::time::timeout(window, seat.until_voted((LAST, Cast::Finalize(digest))));
        let waited = voted.await.map(|()| started.elapsed());
        votes.append(&mut seat.stop().await);
        let waited = waited.unwrap_or_else(|_| {
            panic!("the restarted seat waited the cold window ({window:?}) for its finalize of {LAST}: {votes:?}")
        });
        println!("measured: restarted seat finalized view {LAST} {waited:?} after its start");
        votes
    });
    assert_no_conflict(&votes);
}

/// The vote ledger beside a journal reads each kind of start.
#[test]
fn a_vote_ledger_beside_its_journal_reads_each_start() {
    let window = Duration::from_secs(55);
    let directory = Directory::new();
    let journal = directory.0.join("journal");
    let empty = directory.0.join("empty");
    std::fs::create_dir_all(&journal).unwrap();
    std::fs::create_dir_all(&empty).unwrap();
    std::fs::write(journal.join("blob"), [7u8; 16]).unwrap();
    let ledger = directory.0.join("app-00.vote-ledger");
    let t0 = Duration::from_secs(1_000);
    let second = Duration::from_secs(1);
    let read = |path: &std::path::Path, journal: &std::path::Path, generation, now| {
        let (start, reason, file) = LedgerFile::open(path, journal, generation, now, window);
        assert!(file.is_some(), "the ledger was written");
        (start, reason)
    };
    // A first start is Cold, and so is every restart until its gate settles
    // (a_cold_start_reads_cold_until_its_gate_settles).
    let (start, reason, file) = LedgerFile::open(&ledger, &journal, 5, boot_at(t0), window);
    assert_eq!(
        (start, reason),
        (Start::Cold, Reason::NoLedger),
        "a first start"
    );
    let mut file = file.expect("the ledger was written");
    file.settle(boot_at(t0), 0).unwrap();
    drop(file);
    let another_boot = Some(BootTime {
        boot: BOOT + 1,
        since_boot: t0 + 7 * second,
    });
    let cases = [
        (
            "a restart after the gate settled",
            &ledger,
            &journal,
            5,
            boot_at(t0 + second),
            Start::Fresh,
            Reason::Restart,
        ),
        (
            "an empty journal",
            &ledger,
            &empty,
            5,
            boot_at(t0 + 2 * second),
            Start::Cold,
            Reason::NoJournal,
        ),
        (
            "a new generation",
            &ledger,
            &journal,
            6,
            boot_at(t0 + 3 * second),
            Start::Cold,
            Reason::NewGeneration,
        ),
        (
            "an older generation",
            &ledger,
            &journal,
            5,
            boot_at(t0 + 4 * second),
            Start::Cold,
            Reason::Older,
        ),
        (
            "a long stop",
            &ledger,
            &journal,
            6,
            boot_at(t0 + 5 * second + window),
            Start::Cold,
            Reason::Aged,
        ),
        (
            "a boot clock behind the last sync",
            &ledger,
            &journal,
            6,
            boot_at(t0),
            Start::Cold,
            Reason::Aged,
        ),
        (
            "another boot, a moment after the last sync's reading",
            &ledger,
            &journal,
            6,
            another_boot,
            Start::Cold,
            Reason::OtherBoot,
        ),
        (
            "a machine without a boot clock",
            &ledger,
            &journal,
            6,
            None,
            Start::Cold,
            Reason::OtherBoot,
        ),
        (
            "a ledger synced without a boot clock",
            &ledger,
            &journal,
            6,
            boot_at(t0 + 2 * second),
            Start::Cold,
            Reason::OtherBoot,
        ),
    ];
    for (case, path, journal, generation, now, start, reason) in cases {
        assert_eq!(
            read(path, journal, generation, now),
            (start, reason),
            "{case}"
        );
    }
    // A copy of the ledger (a restored or copied store) has another inode.
    let copy = directory.0.join("app-01.vote-ledger");
    std::fs::copy(&ledger, &copy).unwrap();
    assert_eq!(
        read(&copy, &journal, 6, boot_at(t0 + second)),
        (Start::Cold, Reason::Copied),
        "a copy"
    );
    std::fs::write(&ledger, b"vote-ledger 5\ntorn").unwrap();
    assert_eq!(
        read(&ledger, &journal, 6, boot_at(t0)),
        (Start::Cold, Reason::Unreadable),
        "a torn ledger"
    );
    // A running seat syncs every half window, so it restarts warm however
    // long it ran.
    let (_, _, file) = LedgerFile::open(&ledger, &journal, 7, boot_at(t0), window);
    let mut file = file.unwrap();
    file.settle(boot_at(t0), 0).unwrap();
    let mut now = t0;
    for _ in 0..4 {
        now += window / 2;
        file.beat(boot_at(now)).unwrap();
    }
    drop(file);
    assert_eq!(
        read(&ledger, &journal, 7, boot_at(now + window - second)),
        (Start::Fresh, Reason::Restart),
        "a restart of a seat that ran two windows"
    );
}

/// Without a boot clock a running seat's ledger is never due: a restart
/// reads it Cold whatever it holds, so a beat writes nothing (a write and
/// sync every 250 ms otherwise).
#[test]
fn a_seat_without_a_boot_clock_does_not_write_its_ledger_each_beat() {
    let window = Duration::from_secs(55);
    let directory = Directory::new();
    let journal = directory.0.join("journal");
    std::fs::create_dir_all(&journal).unwrap();
    let ledger = directory.0.join("app-00.vote-ledger");
    let (_, _, file) = LedgerFile::open(&ledger, &journal, 5, None, window);
    let mut file = file.expect("the ledger was written");
    // A write reads the ledger first and fails on this, so any write shows.
    let marker = b"vote-ledger 5\nnot written since";
    std::fs::write(&ledger, marker).unwrap();
    for beat in 0..2 {
        assert!(
            file.beat(None).is_ok(),
            "beat {beat} without a boot clock wrote the ledger"
        );
    }
    assert_eq!(std::fs::read(&ledger).unwrap(), marker);
}

/// `/proc/self/timens_offsets` as the kernel prints it, with the boot clock
/// offset by `boottime` seconds.
fn timens_offsets(boottime: i64) -> String {
    format!("monotonic           0         0\nboottime  {boottime:>10}         0\n")
}

/// A container restarted within one boot of its host, in a new time
/// namespace that sets its boot clock back (a checkpoint restore does so):
/// its clock reads just past the ledger's last sync though the seat stopped
/// an hour ago. That ledger's age is unknown, so the seat starts Cold.
/// (lxcfs, which serves a container's own uptime as `/proc/uptime`, restarts
/// that file the same way; the boot clock is read by `clock_gettime`, which
/// lxcfs does not serve.)
#[test]
fn a_boot_clock_that_restarted_within_one_boot_id_reads_cold() {
    let window = Duration::from_secs(55);
    let directory = Directory::new();
    let journal = directory.0.join("journal");
    std::fs::create_dir_all(&journal).unwrap();
    std::fs::write(journal.join("blob"), [7u8; 16]).unwrap();
    let ledger = directory.0.join("app-00.vote-ledger");
    let boot_id = "5eed0b00-7000-0000-0000-000000000001\n";
    let t0 = Duration::from_secs(1_000);
    let second = Duration::from_secs(1);
    let host = |since_boot| BootTime::read(boot_id, since_boot, &timens_offsets(0));
    assert_eq!(host(t0), boot_at(t0), "a reading without a time offset");
    let (_, _, file) = LedgerFile::open(&ledger, &journal, 5, host(t0), window);
    file.expect("the ledger was written")
        .settle(host(t0), 0)
        .unwrap();
    let (start, reason, _) = LedgerFile::open(&ledger, &journal, 5, host(t0 + second), window);
    assert_eq!(
        (start, reason),
        (Start::Fresh, Reason::Restart),
        "a restart a second after the last sync"
    );
    // An hour later, the namespace's clock reads two seconds past that sync.
    let hour = 3_600;
    let restarted = BootTime::read(boot_id, t0 + 2 * second, &timens_offsets(2 - hour));
    let (start, reason, _) = LedgerFile::open(&ledger, &journal, 5, restarted, window);
    assert_eq!(
        start,
        Start::Cold,
        "a boot clock restarted within one boot id read the ledger as synced a second ago, \
         not an hour ({reason:?})"
    );
}

/// A time namespace offsets file that exists but names no boot clock (one
/// masked by a container runtime reads empty) does not say that nothing
/// offsets it: the reading is unknown, and every start reads Cold. The kernel
/// always prints the line.
#[test]
fn an_offsets_file_without_a_boottime_line_reads_no_clock() {
    let boot_id = "5eed0b00-7000-0000-0000-000000000001\n";
    let t0 = Duration::from_secs(1_000);
    assert_eq!(
        BootTime::read(boot_id, t0, &timens_offsets(0)),
        boot_at(t0),
        "the kernel's file, no offset"
    );
    for offsets in ["", "\n", "monotonic           0         0\n"] {
        assert_eq!(
            BootTime::read(boot_id, t0, offsets),
            None,
            "an offsets file without a boottime line ({offsets:?}) read as no offset"
        );
    }
}

/// A seat signed in generations 4 and 5 on another store and moves here,
/// where the GLOBAL view still shows 4 as the current session. It opens 4
/// (Cold: no ledger here), then 5 a second later, once that view catches up.
/// 5 is new to this ledger, not to the seat: it reads Cold.
#[test]
fn a_new_generation_reads_cold_while_the_one_below_started_cold_here() {
    let window = Duration::from_secs(55);
    let directory = Directory::new();
    let empty = directory.0.join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let ledger = directory.0.join("app-00.vote-ledger");
    let t0 = Duration::from_secs(1_000);
    let second = Duration::from_secs(1);
    let (start, reason, _) = LedgerFile::open(&ledger, &empty, 4, boot_at(t0), window);
    assert_eq!(
        (start, reason),
        (Start::Cold, Reason::NoLedger),
        "the superseded generation, the first opened here"
    );
    let (start, reason, _) = LedgerFile::open(&ledger, &empty, 5, boot_at(t0 + second), window);
    assert_eq!(
        start,
        Start::Cold,
        "generation 5 signs at once above a generation whose cold start here has not settled \
         ({reason:?})"
    );
}

/// As above, but each superseded generation settles here first: its other
/// members' certificates carry their own proof, so its gate can settle long
/// after the seat signed in the next one elsewhere. However many settle, the
/// next reads Cold; it still restarts warm from its own journal once its own
/// gate settles.
#[test]
fn a_new_generation_reads_cold_after_the_one_below_settled_its_cold_start_here() {
    let window = Duration::from_secs(55);
    let directory = Directory::new();
    let journal = directory.0.join("journal");
    std::fs::create_dir_all(&journal).unwrap();
    std::fs::write(journal.join("blob"), [7u8; 16]).unwrap();
    let ledger = directory.0.join("app-00.vote-ledger");
    let second = Duration::from_secs(1);
    let mut now = Duration::from_secs(1_000);
    for generation in 4..=6 {
        let (start, reason, file) =
            LedgerFile::open(&ledger, &journal, generation, boot_at(now), window);
        assert_eq!(
            start,
            Start::Cold,
            "generation {generation} signs at once above one that settled its cold start here \
             ({reason:?})"
        );
        now += second;
        file.expect("the ledger was written")
            .settle(boot_at(now), 7)
            .unwrap();
        now += second;
        let (start, reason, file) =
            LedgerFile::open(&ledger, &journal, generation, boot_at(now), window);
        assert_eq!(
            (start, reason, file.and_then(|file| file.kept())),
            (Start::Fresh, Reason::Restart, Some(7)),
            "a restart of generation {generation} once its gate settled"
        );
        now += second;
    }
}

/// Generations that roll before their gates settle cost a seat one window
/// each, not its votes: the window counts from the host's own start,
/// whatever the ledger holds. Three generations open here and none settles;
/// the seat starts in the next one, signs nothing inside its window, then
/// votes before a second window would end.
#[test]
fn a_seat_whose_generations_roll_before_their_gates_settle_votes_after_one_window() {
    let directory = Directory::new();
    let committee = Committee::new(4);
    // Any member but the leader of view 1, which would propose in it.
    let member = leader_of(&committee, 2);
    let window = GlobalEngineParams::new("journal", EPOCH, GENESIS)
        .with_leader_timeout_secs(2)
        .cold_window();
    for generation in EPOCH - 3..EPOCH {
        let (_, _, file) = LedgerFile::open(
            &directory.ledger(),
            &directory.0,
            generation,
            BootTime::now(),
            window,
        );
        file.expect("the ledger was written");
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let started = Instant::now();
        let mut seat = Seat::start(&committee, member, &directory, 0, 2, Gate::Ledger);
        seat.nullifies_of_others(1);
        seat.until_voted((1, Cast::Nullify)).await;
        let waited = started.elapsed();
        seat.stop().await;
        println!("measured: the seat voted {waited:?} after its start, its window {window:?}");
        assert!(
            waited >= window,
            "the seat voted {waited:?} after its start, inside its {window:?} window"
        );
        assert!(
            waited < 2 * window,
            "the seat voted only {waited:?} after its start, more than one {window:?} window"
        );
    });
}

/// The app ledger is one file per shard filter across sessions, so the host
/// of a lower generation still running here syncs the file a higher
/// generation stopped long ago left. Those syncs say nothing of the higher
/// one: a restart of it reads its own last sync, too old.
#[test]
fn a_restart_reads_cold_when_only_another_generation_kept_the_ledger_synced() {
    let window = Duration::from_secs(55);
    let directory = Directory::new();
    let journal = directory.0.join("journal");
    std::fs::create_dir_all(&journal).unwrap();
    std::fs::write(journal.join("blob"), [7u8; 16]).unwrap();
    let ledger = directory.0.join("app-00.vote-ledger");
    let t0 = Duration::from_secs(1_000);
    let second = Duration::from_secs(1);
    let (_, _, old) = LedgerFile::open(&ledger, &journal, 4, boot_at(t0), window);
    let mut old = old.expect("the ledger was written");
    let (_, _, new) = LedgerFile::open(&ledger, &journal, 5, boot_at(t0 + second), window);
    // Generation 5's gate settles, so only its age can make a restart Cold.
    // It stops; generation 4 runs here ten windows longer.
    new.expect("the ledger was written")
        .settle(boot_at(t0 + second), 0)
        .unwrap();
    let mut now = t0 + second;
    while now < t0 + 10 * window {
        now += window / 2;
        old.beat(boot_at(now)).unwrap();
    }
    let (start, reason, _) = LedgerFile::open(&ledger, &journal, 5, boot_at(now + second), window);
    assert_eq!(
        (start, reason),
        (Start::Cold, Reason::Aged),
        "generation 5 restarted ten windows after it stopped, its ledger kept synced only by \
         generation 4"
    );
}

/// A seat nullifies view 1 and moves to another store. There it starts
/// cold, takes the others' notarization of view 1 into its journal, signing
/// nothing, and stops well inside the cold window; it starts there again for
/// the same session and gets the notarizations the others made of view 1
/// and the views after it. Its gate never released, so the restart is still
/// cold: it does not finalize the view it nullified on its first store. A
/// restart that read its journal as proof of every vote it signed would
/// finalize it: that journal holds the notarization, not the nullify.
#[test]
fn a_moved_seat_restarted_within_its_window_does_not_finalize_a_view_it_nullified() {
    const LAST: u64 = 6;
    let (first, moved) = (Directory::new(), Directory::new());
    let committee = Committee::new(4);
    // Any member but the leader of view 1, which would propose in it.
    let member = leader_of(&committee, 2);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let votes = runtime.block_on(async {
        let mut seat = Seat::start(&committee, member, &first, 0, 2, Gate::Off);
        seat.until_voted((1, Cast::Nullify)).await;
        let mut votes = seat.stop().await;

        let window = GlobalEngineParams::new("journal", EPOCH, GENESIS)
            .with_leader_timeout_secs(2)
            .cold_window();
        let started = Instant::now();
        let mut seat = Seat::start(&committee, member, &moved, 0, 2, Gate::Ledger);
        let digest = Salted(0).propose(1, GENESIS).unwrap().0;
        seat.notarize(1, digest).await;
        let mut moved_votes = seat.stop().await;
        let stopped = started.elapsed();
        assert!(
            stopped < window / 2,
            "the moved seat stopped {stopped:?} after its start, not well inside its {window:?} \
             window"
        );
        assert!(
            moved_votes.is_empty(),
            "the moved seat signed inside its window: {moved_votes:?}"
        );
        assert!(
            std::fs::read_dir(&moved.0).is_ok_and(|mut entries| entries.next().is_some()),
            "the moved seat's journal holds no record of the notarization"
        );
        votes.append(&mut moved_votes);

        let mut seat = Seat::start(&committee, member, &moved, 0, 2, Gate::Ledger);
        let mut digest = GENESIS;
        for view in 1..=LAST {
            digest = Salted(0).propose(view, digest).unwrap().0;
            seat.notarize(view, digest).await;
        }
        seat.nullifies_of_others(LAST + 1);
        seat.until_voted((LAST + 1, Cast::Nullify)).await;
        votes.append(&mut seat.stop().await);
        votes
    });
    assert_no_conflict(&votes);
}

/// Two hosts of one filter (a session overlap) share its vote ledger. The
/// old session's host syncs after the next session's host opened its
/// generation: the entry stays, so a later start of that generation whose
/// journal is gone reads Cold.
#[test]
fn two_hosts_of_one_filter_keep_each_others_vote_ledger_entries() {
    let window = Duration::from_secs(55);
    let directory = Directory::new();
    let journal = directory.0.join("journal");
    let empty = directory.0.join("empty");
    std::fs::create_dir_all(&journal).unwrap();
    std::fs::create_dir_all(&empty).unwrap();
    std::fs::write(journal.join("blob"), [7u8; 16]).unwrap();
    let ledger = directory.0.join("app-00.vote-ledger");
    let t0 = Duration::from_secs(1_000);
    let second = Duration::from_secs(1);
    let (_, _, old) = LedgerFile::open(&ledger, &journal, 5, boot_at(t0), window);
    let mut old = old.expect("the ledger was written");
    let (_, _, new) = LedgerFile::open(&ledger, &journal, 6, boot_at(t0 + second), window);
    // Its gate settles, so only its missing journal can make a start Cold.
    new.expect("the ledger was written")
        .settle(boot_at(t0 + second), 0)
        .unwrap();
    old.beat(boot_at(t0 + window / 2 + second)).unwrap();
    drop(old);
    let (start, reason, _) = LedgerFile::open(
        &ledger,
        &empty,
        6,
        boot_at(t0 + window / 2 + 2 * second),
        window,
    );
    assert_eq!(
        (start, reason),
        (Start::Cold, Reason::NoJournal),
        "a start of the next session without its journal, after the old host synced"
    );
}

/// A cold seat's gate hears votes of every view, however far ahead, and
/// checks each signature itself. A member's forged vote costs it one check:
/// the seat blocks that member once and checks none of its votes again,
/// however many copies come.
#[test]
fn a_cold_seat_checks_one_forged_vote_of_a_member_and_blocks_it_once() {
    const FAR: u64 = 1_000;
    const COPIES: usize = 5;
    let directory = Directory::new();
    let committee = Committee::new(4);
    let liveness = Arc::new(Liveness::default());
    let shutdown = Arc::new(AtomicBool::new(false));
    let (tx, _notarized) = mpsc::unbounded_channel();
    let mut params = GlobalEngineParams::new("journal", EPOCH, GENESIS)
        .with_leader_timeout_secs(30)
        .without_vote_ledger()
        .with_cold_start(None);
    params.liveness = Some(liveness.clone());
    let host = spawn_global_host(
        committee.schemes[0].clone(),
        committee.peers.clone(),
        Arc::new(Salted(0)),
        Arc::new(Sink),
        Arc::new(NotarizedViews(tx)),
        BlockStore::new(),
        params,
        Some(directory.0.clone()),
        Some(shutdown.clone()),
    );
    // A member's nullify of the view after FAR, relabelled FAR: it decodes,
    // names its signer and fails the check.
    let forged = |member: usize| {
        let after = Round::new(Epoch::new(EPOCH), View::new(FAR + 1));
        let mut nullify = Nullify::sign::<Digest>(&committee.schemes[member], after).unwrap();
        nullify.round = Round::new(Epoch::new(EPOCH), View::new(FAR));
        let vote: Vote<SimplexFalconScheme, Digest> = Vote::Nullify(nullify);
        inbound_message(committee.peers[member].clone(), vote.encode().to_vec())
    };
    for _ in 0..COPIES {
        host.inbound[0].send(forged(1)).unwrap();
    }
    // The seat takes votes in order: once member 2 is blocked, it handled
    // every copy of member 1's.
    host.inbound[0].send(forged(2)).unwrap();
    let deadline = Instant::now() + TEST_HANG;
    let seen = loop {
        let seen = liveness.snapshot();
        if seen.blocked_peers >= 2 {
            break seen;
        }
        assert!(
            Instant::now() < deadline,
            "the forged votes blocked {} of 2 members ({} blocks)",
            seen.blocked_peers,
            seen.blocked
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    shutdown.store(true, Ordering::Release);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(join_hosts(vec![host.thread]));
    drop(host.outbound);
    println!(
        "measured: {COPIES} copies of one member's forged vote and one of another's: {} blocks",
        seen.blocked
    );
    assert_eq!(
        seen.blocked, 2,
        "a forged vote was checked and blocked once per copy, not once per member"
    );
}

/// Every Cold start marks its generation, so a restart a second later reads
/// Cold too, whatever made the first Cold; once the gate settles, a restart
/// from the journal reads Fresh again. Ledgers of earlier versions (aged on
/// the wall clock) read Cold.
#[test]
fn a_cold_start_reads_cold_until_its_gate_settles() {
    let window = Duration::from_secs(55);
    let t0 = Duration::from_secs(1_000);
    let second = Duration::from_secs(1);
    let open = |path: &std::path::Path, journal: &std::path::Path, generation, now| {
        let (start, reason, file) = LedgerFile::open(path, journal, generation, now, window);
        (start, reason, file.expect("the ledger was written"))
    };
    // A ledger that started `generation` at `t0` and settled there.
    let settled = |path: &std::path::Path, journal: &std::path::Path, generation| {
        open(path, journal, generation, boot_at(t0))
            .2
            .settle(boot_at(t0), 0)
            .unwrap();
    };
    // Each reason, at the boot, generation and time of its first start
    // (with the empty journal for NoJournal), and the reason a restart reads
    // after it.
    let cases = [
        (Reason::NoLedger, BOOT, t0, Reason::Unsettled),
        (Reason::Unreadable, BOOT, t0, Reason::Unsettled),
        (Reason::Copied, BOOT, t0 + second, Reason::Unsettled),
        (Reason::OtherBoot, BOOT + 1, t0 + second, Reason::Unsettled),
        (Reason::Aged, BOOT, t0 + window + second, Reason::Unsettled),
        (Reason::NoJournal, BOOT, t0 + second, Reason::Unsettled),
        (Reason::Older, BOOT, t0 + second, Reason::Older),
    ];
    for (first, boot, now, again) in cases {
        let at = |since_boot| Some(BootTime { boot, since_boot });
        let directory = Directory::new();
        let journal = directory.0.join("journal");
        let empty = directory.0.join("empty");
        std::fs::create_dir_all(&journal).unwrap();
        std::fs::create_dir_all(&empty).unwrap();
        std::fs::write(journal.join("blob"), [7u8; 16]).unwrap();
        let ledger = directory.0.join("app-00.vote-ledger");
        match first {
            Reason::NoLedger => {}
            Reason::Unreadable => std::fs::write(&ledger, b"vote-ledger 5\ntorn").unwrap(),
            Reason::Copied => {
                let original = directory.0.join("original.vote-ledger");
                settled(&original, &journal, 5);
                std::fs::copy(&original, &ledger).unwrap();
            }
            Reason::Older => settled(&ledger, &journal, 6),
            _ => settled(&ledger, &journal, 5),
        }
        let at_start = if first == Reason::NoJournal {
            &empty
        } else {
            &journal
        };
        let (start, reason, file) = open(&ledger, at_start, 5, at(now));
        assert_eq!(
            (start, reason),
            (Start::Cold, first),
            "{first:?}: the first start"
        );
        drop(file);
        let (start, reason, mut file) = open(&ledger, &journal, 5, at(now + second));
        assert_eq!(
            (start, reason),
            (Start::Cold, again),
            "{first:?}: a restart a second later, before the gate settled"
        );
        file.settle(at(now + second), 7).unwrap();
        drop(file);
        if first != Reason::Older {
            let (start, reason, file) = open(&ledger, &journal, 5, at(now + 2 * second));
            assert_eq!(
                (start, reason, file.kept()),
                (Start::Fresh, Reason::Restart, Some(7)),
                "{first:?}: a restart once the gate settled keeps its release bound"
            );
        }
    }
    // Earlier versions aged on the wall clock: each reads Cold, even one
    // that would otherwise restart warm.
    let directory = Directory::new();
    let journal = directory.0.join("journal");
    std::fs::create_dir_all(&journal).unwrap();
    std::fs::write(journal.join("blob"), [7u8; 16]).unwrap();
    let ledger = directory.0.join("app-00.vote-ledger");
    settled(&ledger, &journal, 5);
    let identity = Ledger::read(&ledger).expect("a version 5 ledger").identity;
    // Version 4 kept one boot clock sync for every generation.
    let earlier = [
        "vote-ledger 1\nmachine {m}\ndevice {d}\ninode {i}\naway 0\nsynced {s}\nopened 5\n",
        "vote-ledger 2\nmachine {m}\ndevice {d}\ninode {i}\nsynced {s}\nopened 5\ncold \n",
        "vote-ledger 3\nmachine {m}\ndevice {d}\ninode {i}\nsynced {s}\nopened 5\ncold \nkept \n",
        "vote-ledger 4\nmachine {m}\ndevice {d}\ninode {i}\nboot {b}\nopened 5\ncold \nkept \n",
    ];
    for (version, text) in earlier.into_iter().enumerate() {
        let wall = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap();
        let text = text
            .replace("{m}", &identity.machine.to_string())
            .replace("{d}", &identity.device.to_string())
            .replace("{i}", &identity.inode.to_string())
            .replace(
                "{s}",
                &format!("{}.{:09}", wall.as_secs(), wall.subsec_nanos()),
            )
            .replace("{b}", &format!("{BOOT:032x} {}.000000000", t0.as_secs()));
        std::fs::write(&ledger, text).unwrap();
        let (start, reason, _) = open(&ledger, &journal, 5, boot_at(t0 + second));
        assert_eq!(
            (start, reason),
            (Start::Cold, Reason::Unreadable),
            "a version {} ledger",
            version + 1
        );
    }
}

/// A seat moved to an empty store starts cold, releases at the window's end
/// and votes above the bound; once its journal holds a nullification above
/// the bound, the gate settles and the ledger drops its cold mark, so a
/// restart from that journal votes at once.
#[test]
fn a_moved_seat_votes_at_once_once_its_cold_start_settled() {
    const LAST: u64 = 6;
    let moved = Directory::new();
    let committee = Committee::new(4);
    let member = leader_of(&committee, 2);
    let window = GlobalEngineParams::new("journal", EPOCH, GENESIS)
        .with_leader_timeout_secs(2)
        .cold_window();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let votes = runtime.block_on(async {
        let mut seat = Seat::start(&committee, member, &moved, 0, 2, Gate::Ledger);
        let mut digest = GENESIS;
        for view in 1..=LAST {
            digest = Salted(0).propose(view, digest).unwrap().0;
            seat.notarize(view, digest).await;
        }
        seat.nullifies_of_others(LAST + 1);
        seat.until_voted((LAST + 1, Cast::Nullify)).await;
        seat.nullifies_of_others(LAST + 2);
        seat.until_voted((LAST + 2, Cast::Nullify)).await;
        let deadline = Instant::now() + TEST_HANG;
        while !Ledger::read(&moved.ledger()).is_some_and(|ledger| ledger.cold.is_empty()) {
            assert!(
                Instant::now() < deadline,
                "the ledger kept its cold mark: {:?}",
                Ledger::read(&moved.ledger())
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        seat.stop().await
    });
    assert_no_conflict(&votes);
    let (start, reason, _) =
        LedgerFile::open(&moved.ledger(), &moved.0, EPOCH, BootTime::now(), window);
    assert_eq!(
        (start, reason),
        (Start::Fresh, Reason::Restart),
        "a restart once the cold start settled"
    );
}

/// A seat's old host nullifies view 1 and stops. The seat moves: it starts
/// cold, takes the notarizations of views 1 to 6 inside its window (its
/// journal holds them, not the old host's nullify), releases at view 7 and
/// settles on the nullification of view 8. Restarted from that journal it
/// starts warm and gets the notarization of view 1 again: it must not
/// finalize the view its old host nullified. Then it still votes above
/// the release bound.
#[test]
fn a_settled_cold_seat_restarted_warm_does_not_finalize_a_view_its_old_host_nullified() {
    const LAST: u64 = 6;
    let (first, moved) = (Directory::new(), Directory::new());
    let committee = Committee::new(4);
    // Any member but the leader of view 1, which would propose in it.
    let member = leader_of(&committee, 2);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let votes = runtime.block_on(async {
        let mut seat = Seat::start(&committee, member, &first, 0, 2, Gate::Off);
        seat.until_voted((1, Cast::Nullify)).await;
        let mut votes = seat.stop().await;

        let mut seat = Seat::start(&committee, member, &moved, 0, 2, Gate::Ledger);
        let mut digests = vec![GENESIS];
        for view in 1..=LAST {
            let digest = Salted(0)
                .propose(view, digests[view as usize - 1])
                .unwrap()
                .0;
            seat.notarize(view, digest).await;
            digests.push(digest);
        }
        seat.nullifies_of_others(LAST + 1);
        seat.until_voted((LAST + 1, Cast::Nullify)).await;
        seat.nullifies_of_others(LAST + 2);
        seat.until_voted((LAST + 2, Cast::Nullify)).await;
        let deadline = Instant::now() + TEST_HANG;
        while !Ledger::read(&moved.ledger()).is_some_and(|ledger| ledger.cold.is_empty()) {
            assert!(
                Instant::now() < deadline,
                "the ledger kept its cold mark: {:?}",
                Ledger::read(&moved.ledger())
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        votes.append(&mut seat.stop().await);

        let mut seat = Seat::start(&committee, member, &moved, 0, 2, Gate::Ledger);
        // It starts warm, with the kept bound: a Cold start would also not
        // finalize view 1 and would prove nothing about the bound.
        let ledger = Ledger::read(&moved.ledger()).expect("the ledger reads");
        assert!(
            !ledger.cold.contains(&EPOCH) && ledger.kept.contains_key(&EPOCH),
            "the restart from the settled journal did not start warm with its kept bound: \
             {ledger:?}"
        );
        // The certificate channel is taken in order: once the host holds
        // the notarization of view 9, it handled the copy of view 1's.
        seat.send_notarization(1, digests[1]);
        let digest = Salted(0)
            .propose(LAST + 3, digests[LAST as usize])
            .unwrap()
            .0;
        seat.notarize(LAST + 3, digest).await;
        seat.nullifies_of_others(LAST + 4);
        seat.until_voted((LAST + 4, Cast::Nullify)).await;
        votes.append(&mut seat.stop().await);
        votes
    });
    assert_no_conflict(&votes);
}

/// The kept bound of a settled cold start in the tests below.
const KEPT: u64 = 3;

/// A seat that holds the notarizations of the views below [`KEPT`] in
/// `directory`'s journal and is in view [`KEPT`], with a ledger whose cold
/// start settled at that bound: its next start is warm and keeps it.
/// Returns the digests of views 0 (genesis) to `KEPT - 1`.
async fn kept_at_bound(committee: &Committee, member: usize, directory: &Directory) -> Vec<Digest> {
    let mut seat = Seat::start(committee, member, directory, 0, 30, Gate::Off);
    let mut digests = vec![GENESIS];
    for view in 1..KEPT {
        let digest = Salted(0)
            .propose(view, digests[view as usize - 1])
            .unwrap()
            .0;
        seat.notarize(view, digest).await;
        digests.push(digest);
    }
    let votes = seat.stop().await;
    assert!(
        votes.iter().all(|(view, _)| *view < KEPT),
        "the seat voted at the bound before it was kept: {votes:?}"
    );
    let window = GlobalEngineParams::new("journal", EPOCH, GENESIS)
        .with_leader_timeout_secs(2)
        .cold_window();
    settle_ledger(directory, window, KEPT);
    let (start, reason, file) = LedgerFile::open(
        &directory.ledger(),
        &directory.0,
        EPOCH,
        BootTime::now(),
        window,
    );
    assert_eq!(
        (start, reason, file.and_then(|file| file.kept())),
        (Start::Fresh, Reason::Restart, Some(KEPT)),
        "the ledger does not keep the bound"
    );
    digests
}

/// Any member but the leaders of the kept bound and the view above it, so
/// that it proposes in neither.
fn member_off_the_bound(committee: &Committee) -> usize {
    let leaders = [leader_of(committee, KEPT), leader_of(committee, KEPT + 1)];
    (0..committee.peers.len())
        .find(|member| !leaders.contains(member))
        .unwrap()
}

/// A seat restarted warm with a kept bound `M` signs no notarize or
/// finalize in `M`, even given its proposal and notarization, but notarizes
/// and finalizes in `M + 1`; it nullifies in `M` and in `M + 1` once they
/// time out. A floor one below `M` in the gate, or a bound one below it as
/// the host hands it on, signs in `M`.
#[test]
fn a_seat_restarted_with_a_kept_bound_signs_only_a_nullify_at_it_and_every_vote_above() {
    let committee = Committee::new(4);
    let member = member_off_the_bound(&committee);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (given, timed_out) = runtime.block_on(async {
        // Given the proposal and the notarization of M, then of M + 1.
        let directory = Directory::new();
        let mut digests = kept_at_bound(&committee, member, &directory).await;
        let mut seat = Seat::start(&committee, member, &directory, 0, 30, Gate::Ledger);
        for view in KEPT..=KEPT + 1 {
            let digest = Salted(0)
                .propose(view, digests[view as usize - 1])
                .unwrap()
                .0;
            digests.push(digest);
            seat.propose(view, digest);
            if view > KEPT {
                seat.until_voted((view, Cast::Notarize(digest))).await;
            }
            seat.notarize(view, digest).await;
        }
        let digest = digests[KEPT as usize + 1];
        seat.until_voted((KEPT + 1, Cast::Finalize(digest))).await;
        let given = seat.stop().await;

        // Given nothing: M times out, then M + 1 once M is nullified.
        let directory = Directory::new();
        kept_at_bound(&committee, member, &directory).await;
        let mut seat = Seat::start(&committee, member, &directory, 0, 2, Gate::Ledger);
        seat.until_voted((KEPT, Cast::Nullify)).await;
        seat.nullifies_of_others(KEPT);
        seat.until_voted((KEPT + 1, Cast::Nullify)).await;
        (given, seat.stop().await)
    });
    println!("given proposals and notarizations: {given:?}; given nothing: {timed_out:?}");
    for votes in [&given, &timed_out] {
        let refused: Vec<_> = votes
            .iter()
            .filter(|(view, cast)| *view <= KEPT && *cast != Cast::Nullify)
            .collect();
        assert!(
            refused.is_empty(),
            "the seat signed a notarize or finalize at or below its kept bound {KEPT}: \
             {refused:?}"
        );
    }
    assert_no_conflict(&given);
    assert_no_conflict(&timed_out);
}

/// The machine's wall clock was set back by `back` after the vote ledger at
/// `path` last synced: every wall time the ledger recorded reads `back`
/// later than the clock now. A ledger that records none is left as it is.
fn wall_clock_set_back(path: &std::path::Path, back: Duration) {
    let text = std::fs::read_to_string(path).unwrap();
    let mut shifted = String::new();
    for line in text.lines() {
        match line.strip_prefix("synced ") {
            Some(time) => {
                let (secs, nanos) = time.split_once('.').unwrap();
                let then = SystemTime::UNIX_EPOCH
                    + Duration::new(secs.parse().unwrap(), nanos.parse().unwrap())
                    + back;
                let then = then.duration_since(SystemTime::UNIX_EPOCH).unwrap();
                shifted.push_str(&format!(
                    "synced {}.{:09}\n",
                    then.as_secs(),
                    then.subsec_nanos()
                ));
            }
            None => {
                shifted.push_str(line);
                shifted.push('\n');
            }
        }
    }
    std::fs::write(path, shifted).unwrap();
}

/// A seat nullifies view 1 on its store and stops. The machine's wall clock
/// is set back. The seat moves: it starts cold on another store, takes the
/// notarizations of views 1 to 6, releases after its window and nullifies
/// view 7. It returns to its first store more than a window after it
/// stopped there, but its ledger reads only half a window old on the set
/// back clock: it must start cold, and not finalize view 7 when it gets its
/// notarization (the only one it gets there).
#[test]
fn a_seat_back_on_its_store_after_a_clock_set_back_does_not_finalize_a_view_it_nullified_elsewhere()
{
    const LAST: u64 = 6;
    let (first, moved) = (Directory::new(), Directory::new());
    let committee = Committee::new(4);
    // Any member but the leader of views 1, 7 and 8.
    let member = leader_of(&committee, 2);
    let window = GlobalEngineParams::new("journal", EPOCH, GENESIS)
        .with_leader_timeout_secs(2)
        .cold_window();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let votes = runtime.block_on(async {
        // Its cold start on the first store settled there, so only the
        // ledger's age can make its return Cold.
        let mut seat = Seat::start(&committee, member, &first, 0, 2, Gate::Off);
        seat.until_voted((1, Cast::Nullify)).await;
        let mut votes = seat.stop().await;
        settle_ledger(&first, window, 0);
        let stopped = Instant::now();

        let mut seat = Seat::start(&committee, member, &moved, 0, 2, Gate::Ledger);
        let mut digests = vec![GENESIS];
        for view in 1..=LAST {
            let digest = Salted(0)
                .propose(view, digests[view as usize - 1])
                .unwrap()
                .0;
            seat.notarize(view, digest).await;
            digests.push(digest);
        }
        seat.nullifies_of_others(LAST + 1);
        seat.until_voted((LAST + 1, Cast::Nullify)).await;
        votes.append(&mut seat.stop().await);

        let since = stopped.elapsed();
        assert!(
            since > window,
            "the moved seat voted {since:?} after the first store's last sync, inside its \
             {window:?} window"
        );
        wall_clock_set_back(&first.ledger(), since - window / 2);
        let mut seat = Seat::start(&committee, member, &first, 0, 2, Gate::Ledger);
        // Only view 7's notarization: certifying it moves the seat from view
        // 1 to 8 at once. Taken after views 1 to 6, it races the skip of an
        // idle leader: view 7's leader cast no vote in those five views, so
        // the seat can nullify view 7 on entering it, before it certifies
        // the notarization, and a warm start would pass without the finalize
        // this test looks for.
        let digest = Salted(0)
            .propose(LAST + 1, digests[LAST as usize])
            .unwrap()
            .0;
        seat.notarize(LAST + 1, digest).await;
        seat.nullifies_of_others(LAST + 2);
        seat.until_voted((LAST + 2, Cast::Nullify)).await;
        votes.append(&mut seat.stop().await);
        votes
    });
    assert_no_conflict(&votes);
}

// Measurements for a seat's vote record. Each prints its numbers on
// one line starting with "measured:"; the asserts only check that it measured.

/// Reports every view a host holds a notarization or a finalization of.
struct Heights {
    member: usize,
    tx: mpsc::UnboundedSender<(usize, u64)>,
}
impl FrameFinalizer for Heights {
    fn on_notarized(&self, view: u64, _: Digest, _: Option<Vec<u8>>) {
        let _ = self.tx.send((self.member, view));
    }
    fn on_finalized(&self, view: u64, _: Digest, _: Option<Vec<u8>>, _: Option<Vec<u8>>, _: bool) {
        let _ = self.tx.send((self.member, view));
    }
}

/// The first send of each (member, kind): milliseconds after start, and view.
type Firsts = BTreeMap<(usize, &'static str), (u64, u64)>;

/// A certificate a host sent: milliseconds after start, member, kind, view
/// and its bytes.
type CertificateSend = (u64, usize, &'static str, u64, Vec<u8>);

/// The kind and view of a vote or certificate a host sent.
fn kind_and_view(message: &Outbound<FalconPublicKey>) -> Option<(&'static str, u64)> {
    match message.channel {
        0 => {
            let vote =
                Vote::<SimplexFalconScheme, Digest>::decode(message.bytes.as_slice()).ok()?;
            let kind = match &vote {
                Vote::Notarize(_) => "notarize",
                Vote::Nullify(_) => "nullify",
                Vote::Finalize(_) => "finalize",
            };
            Some((kind, vote.view().get()))
        }
        1 => {
            let view = encoded_certificate_round(message.bytes.as_slice())?
                .view()
                .get();
            let kind = match message.bytes.first()? {
                0 => "notarization",
                1 => "nullification",
                _ => "finalization",
            };
            Some((kind, view))
        }
        _ => None,
    }
}

/// Two members start without a journal, one on an older finalized floor than
/// the other, at production timeouts, and without the quorum to make a
/// certificate. Measures when each first sends a vote and a certificate (with
/// its view), and when the lower host first holds the higher floor: how long
/// a host that only listens needs to hear a quiet peer's view.
#[test]
fn two_cold_hosts_at_different_heights_spread_their_certificates() {
    let directory = Directory::new();
    let cold = Directory::new();
    let committee = Committee::new(4);
    let store = BlockStore::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut certificates = BTreeMap::new();
        phase(&directory, &committee, &store, &mut certificates, 5).await;
        let floors = [
            certificates.values().next().unwrap().clone(),
            certificates.values().next_back().unwrap().clone(),
        ];
        let heights = [
            floors[0].proposal.round.view().get(),
            floors[1].proposal.round.view().get(),
        ];
        assert!(heights[0] < heights[1], "floors {heights:?}");
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, mut held) = mpsc::unbounded_channel();
        let started = Instant::now();
        let mut inbound = HashMap::new();
        let mut outbound = Vec::new();
        let mut threads = Vec::new();
        for (member, floor) in floors.iter().enumerate() {
            let params = GlobalEngineParams::new("journal", EPOCH, GENESIS)
                .without_vote_ledger()
                .with_finalized_floor(floor.clone())
                .unwrap();
            let host = spawn_global_host(
                committee.schemes[member].clone(),
                committee.peers.clone(),
                Arc::new(Proposer),
                Arc::new(Sink),
                Arc::new(Heights {
                    member,
                    tx: tx.clone(),
                }),
                store.clone(),
                params,
                Some(cold.0.join(member.to_string())),
                Some(shutdown.clone()),
            );
            inbound.insert(committee.peers[member].clone(), host.inbound);
            outbound.push((member, committee.peers[member].clone(), host.outbound));
            threads.push(host.thread);
        }
        let inbound = Arc::new(inbound);
        let firsts: Arc<std::sync::Mutex<Firsts>> = Arc::default();
        let certificates_sent: Arc<std::sync::Mutex<Vec<CertificateSend>>> = Arc::default();
        let routers: Vec<_> = outbound
            .into_iter()
            .map(|(member, sender, mut rx)| {
                let inbound = inbound.clone();
                let firsts = firsts.clone();
                let certificates_sent = certificates_sent.clone();
                tokio::spawn(async move {
                    while let Some(message) = rx.recv().await {
                        if let Some((kind, view)) = kind_and_view(&message) {
                            let at = started.elapsed().as_millis() as u64;
                            firsts
                                .lock()
                                .unwrap()
                                .entry((member, kind))
                                .or_insert((at, view));
                            if message.channel == 1 {
                                certificates_sent.lock().unwrap().push((
                                    at,
                                    member,
                                    kind,
                                    view,
                                    message.bytes.clone(),
                                ));
                            }
                        }
                        for recipient in message.recipients {
                            if recipient != sender {
                                if let Some(inputs) = inbound.get(&recipient) {
                                    let _ = inputs[message.channel as usize].send(inbound_message(
                                        sender.clone(),
                                        message.bytes.clone(),
                                    ));
                                }
                            }
                        }
                    }
                })
            })
            .collect();
        let deadline = tokio::time::Instant::now() + TEST_HANG;
        let mut learned = None;
        while learned.is_none() {
            match tokio::time::timeout_at(deadline, held.recv()).await {
                Ok(Some((0, view))) if view >= heights[1] => learned = Some(started.elapsed()),
                Ok(Some(_)) => {}
                _ => break,
            }
        }
        shutdown.store(true, Ordering::Release);
        join_hosts(threads).await;
        for router in routers {
            router.await.unwrap();
        }
        let firsts = firsts.lock().unwrap();
        println!(
            "measured: floors {heights:?}; first sends (member, kind) -> (ms, view): {firsts:?}; \
             the lower host held view {} after {:?}",
            heights[1], learned
        );
        // Whether a host made a certificate it sent or passed on one another
        // member sent first with the same bytes.
        let sent = certificates_sent.lock().unwrap();
        let traced: Vec<_> = sent
            .iter()
            .take(8)
            .map(|(at, member, kind, view, bytes)| {
                let (first_at, first_member) = sent
                    .iter()
                    .find(|(_, _, _, _, earlier)| earlier == bytes)
                    .map(|(first_at, first_member, ..)| (*first_at, *first_member))
                    .unwrap();
                (*at, *member, *kind, *view, first_member, first_at)
            })
            .collect();
        println!(
            "measured: certificate sends (ms, member, kind, view, first sender of these bytes, \
             its ms): {traced:?}"
        );
        assert!(
            learned.is_some(),
            "the lower host never held the higher floor in {TEST_HANG:?}: {firsts:?}"
        );
    });
}

/// The filesystem holding `path`, from the longest mount point above it.
fn filesystem_of(path: &std::path::Path) -> String {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    mounts
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let _device = fields.next()?;
            let at = fields.next()?;
            let kind = fields.next()?;
            Some((at.to_string(), kind.to_string()))
        })
        .filter(|(at, _)| path.starts_with(at))
        .max_by_key(|(at, _)| at.len())
        .map(|(at, kind)| format!("{kind} at {at}"))
        .unwrap_or_else(|| "unknown".to_string())
}

/// Measures the size of each own vote kind and what appending one to a file
/// and syncing it costs, on the build's disk (not the RAM temp dir).
#[test]
fn syncing_one_own_vote_to_a_file_costs() {
    const SAMPLES: usize = 400;
    let committee = Committee::new(4);
    let scheme = &committee.schemes[0];
    let round = Round::new(Epoch::new(EPOCH), View::new(1));
    let proposal = Proposal::new(round, View::new(0), GENESIS);
    let votes: [Vote<SimplexFalconScheme, Digest>; 3] = [
        Vote::Notarize(Notarize::sign(scheme, proposal.clone()).unwrap()),
        Vote::Nullify(Nullify::sign::<Digest>(scheme, round).unwrap()),
        Vote::Finalize(Finalize::sign(scheme, proposal).unwrap()),
    ];
    let sizes = votes.each_ref().map(|vote| vote.encode().len());
    let record = votes[0].encode().to_vec();
    let directory = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "vote-sync-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("ledger");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .unwrap();
    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        std::io::Write::write_all(&mut file, &record).unwrap();
        file.sync_data().unwrap();
        samples.push(start.elapsed());
    }
    drop(file);
    let written = std::fs::metadata(&path).unwrap().len();
    let filesystem = filesystem_of(&directory);
    std::fs::remove_dir_all(&directory).unwrap();
    samples.sort();
    let at = |quantile: f64| samples[((samples.len() - 1) as f64 * quantile) as usize];
    println!(
        "measured: vote bytes notarize/nullify/finalize {sizes:?}; {SAMPLES} appends of \
         {} B with sync_data on {filesystem}: p50 {:?} p90 {:?} p99 {:?} max {:?} total {:?}",
        record.len(),
        at(0.5),
        at(0.9),
        at(0.99),
        samples[SAMPLES - 1],
        samples.iter().sum::<Duration>()
    );
    assert_eq!(written, (SAMPLES * record.len()) as u64);
}

/// Measures how long a running host takes from its stop flag until its
/// thread is joined and its outbound channel closed, over several starts:
/// the wait a second host for the same seat would have behind a lock the
/// first releases on that join.
#[test]
fn a_stopped_host_releases_its_seat_once_joined() {
    const STARTS: usize = 5;
    let committee = Committee::new(4);
    let member = leader_of(&committee, 2);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut samples = Vec::with_capacity(STARTS);
        for _ in 0..STARTS {
            let directory = Directory::new();
            let mut seat = Seat::start(&committee, member, &directory, 0, 2, Gate::Off);
            seat.until_voted((1, Cast::Nullify)).await;
            let stopping = Instant::now();
            let votes = seat.stop().await;
            samples.push(stopping.elapsed());
            assert!(votes.contains(&(1, Cast::Nullify)), "{votes:?}");
        }
        samples.sort();
        println!(
            "measured: stop flag to joined host over {STARTS} starts: min {:?} median {:?} max {:?}",
            samples[0],
            samples[STARTS / 2],
            samples[STARTS - 1]
        );
    });
}

fn bytes_under(path: &std::path::Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries
        .map(|entry| {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                bytes_under(&entry.path())
            } else {
                entry.metadata().unwrap().len()
            }
        })
        .sum()
}

/// Measures what a session's journal holds on disk after a few finalized
/// views and after many more: what a session that ends leaves behind, and
/// whether it grows with the views it finalized.
#[test]
fn a_session_journal_left_behind_measures() {
    let directory = Directory::new();
    let committee = Committee::new(4);
    let store = BlockStore::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let sizes = |directory: &Directory| -> Vec<u64> {
            (0..committee.peers.len())
                .map(|member| bytes_under(&directory.0.join(member.to_string())))
                .collect()
        };
        let mut certificates = BTreeMap::new();
        phase(&directory, &committee, &store, &mut certificates, 5).await;
        let early = (*certificates.keys().next_back().unwrap(), sizes(&directory));
        let next_target = early.0 + 40;
        phase(
            &directory,
            &committee,
            &store,
            &mut certificates,
            next_target,
        )
        .await;
        let late = (*certificates.keys().next_back().unwrap(), sizes(&directory));
        println!(
            "measured: journal bytes per member at finalized view {}: {:?}; at view {}: {:?}",
            early.0, early.1, late.0, late.1
        );
        assert!(early.1.iter().chain(&late.1).all(|bytes| *bytes > 0));
    });
}

/// The smallest number of nullify votes that forms a nullification, for
/// committees of one to four members, and that one member alone signs a vote
/// at any view: a claimed view is justified only by a certificate below it,
/// which takes that many signers.
#[test]
fn quorum_by_committee_size_and_what_one_member_signs_alone() {
    let round = Round::new(Epoch::new(EPOCH), View::new(FAR));
    let mut quorums = Vec::new();
    for size in 1..=4usize {
        let committee = Committee::new(size);
        let nullifies: Vec<_> = committee
            .schemes
            .iter()
            .map(|scheme| Nullify::sign::<Digest>(scheme, round).unwrap())
            .collect();
        let quorum = (1..=size).find(|signers| {
            Nullification::from_nullifies(
                &committee.schemes[0],
                &nullifies[..*signers],
                &Sequential,
            )
            .is_some()
        });
        quorums.push((size, quorum));
    }
    println!(
        "measured: committee size -> fewest nullify signers forming a nullification: \
         {quorums:?}; each member alone signed a nullify at view {FAR}"
    );
    assert_eq!(quorums.last(), Some(&(4, Some(3))));
}

// A seat started without the votes it signed (cold), through the
// engine's cold-start gate (`GlobalEngineParams::with_cold_start`): the
// voter signs nothing for the window, holds while f + 1 members claim views
// above C + 1 (C: the highest view it holds a certificate of), then fixes
// M = the highest claim at most C + 1, or C if higher, nullifies from M and
// votes above it, and warns once if no claim counted. The transport here
// delivers every message as sent; it records what each host sent and, for
// a cold host, when the certificates delivered to it rose, and the test
// takes each release from the gate's observer.

/// A view no committee reaches in a test, as a faulty member could sign.
const FAR: u64 = 1_000_000_000;

type Inputs = [mpsc::UnboundedSender<Message<FalconPublicKey>>; 3];

/// A message a scenario's host sent.
struct Sent {
    at: Instant,
    member: usize,
    cold: bool,
    vote: Option<(u64, Cast)>,
    /// A notarize the nullify-only committee did not deliver.
    dropped: bool,
}

/// Where a cold host's gate released, as its observer saw it.
type Released = Arc<std::sync::Mutex<Option<(Instant, ColdRelease)>>>;

/// What a cold host received since it started, and its gate's release.
struct Watch {
    certified: u64,
    /// When the certificates delivered to it rose, and to which view.
    certified_at: Vec<(Instant, u64)>,
    released: Released,
    /// Certificates and resolver replies reach it only from then on, as a
    /// host still fetching.
    fetch_from: Option<Instant>,
    resolver_out: usize,
    resolver_in: usize,
}

impl Watch {
    fn certify(&mut self, now: Instant, view: u64) {
        if view > self.certified {
            self.certified = view;
            self.certified_at.push((now, view));
        }
    }

    fn fetching(&self, now: Instant) -> bool {
        self.fetch_from.is_some_and(|from| now < from)
    }

    fn release(&self) -> Option<(Instant, ColdRelease)> {
        self.released.lock().unwrap().clone()
    }
}

struct Net {
    /// Notarize votes reach nobody, so every view ends in a nullification.
    nullify_only: bool,
    peers: Arc<[FalconPublicKey]>,
    index: HashMap<FalconPublicKey, usize>,
    inbound: HashMap<usize, Inputs>,
    watches: HashMap<usize, Watch>,
    log: Vec<Sent>,
    /// Certificates and resolver messages for a cold host still fetching:
    /// (recipient, channel, sender, bytes).
    queued: Vec<(usize, u64, FalconPublicKey, Vec<u8>)>,
}

/// Hands `to` one message, recording a certificate or resolver message a
/// cold host receives.
fn deliver(
    state: &mut Net,
    now: Instant,
    to: usize,
    channel: u64,
    sender: FalconPublicKey,
    bytes: Vec<u8>,
) {
    if let Some(watch) = state.watches.get_mut(&to) {
        match channel {
            1 => {
                if let Some(round) = encoded_certificate_round(&bytes) {
                    watch.certify(now, round.view().get());
                }
            }
            2 => watch.resolver_in += 1,
            _ => {}
        }
    }
    if let Some(inputs) = state.inbound.get(&to) {
        let _ = inputs[channel as usize].send(inbound_message(sender, bytes));
    }
}

/// Delivers the queued messages of each cold host that stopped fetching.
fn flush(state: &mut Net, now: Instant) {
    for (to, channel, sender, bytes) in std::mem::take(&mut state.queued) {
        if state
            .watches
            .get(&to)
            .is_some_and(|watch| watch.fetching(now))
        {
            state.queued.push((to, channel, sender, bytes));
        } else {
            deliver(state, now, to, channel, sender, bytes);
        }
    }
}

fn vote_of(message: &Outbound<FalconPublicKey>) -> Option<(u64, Cast)> {
    if message.channel != 0 {
        return None;
    }
    let vote = Vote::<SimplexFalconScheme, Digest>::decode(message.bytes.as_slice()).ok()?;
    let cast = match &vote {
        Vote::Notarize(vote) => Cast::Notarize(vote.proposal.payload),
        Vote::Nullify(_) => Cast::Nullify,
        Vote::Finalize(vote) => Cast::Finalize(vote.proposal.payload),
    };
    Some((vote.view().get(), cast))
}

/// Delivers one host's messages and records them.
fn route(
    net: Arc<std::sync::Mutex<Net>>,
    member: usize,
    cold: bool,
    mut outbound: mpsc::UnboundedReceiver<Outbound<FalconPublicKey>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(message) = outbound.recv().await {
            let now = Instant::now();
            let mut guard = net.lock().unwrap();
            let state = &mut *guard;
            flush(state, now);
            let vote = vote_of(&message);
            if let (true, Some(watch)) = (cold, state.watches.get_mut(&member)) {
                if message.channel == 2 {
                    watch.resolver_out += 1;
                }
                // A voter at view x holds a certificate of x - 1.
                if let Some((view, _)) = vote {
                    watch.certify(now, view.saturating_sub(1));
                }
            }
            let dropped = state.nullify_only && matches!(vote, Some((_, Cast::Notarize(_))));
            state.log.push(Sent {
                at: now,
                member,
                cold,
                vote,
                dropped,
            });
            if dropped {
                continue;
            }
            let sender = state.peers[member].clone();
            for recipient in &message.recipients {
                let Some(&to) = state.index.get(recipient) else {
                    continue;
                };
                if to == member {
                    continue;
                }
                let fetching = state
                    .watches
                    .get(&to)
                    .is_some_and(|watch| watch.fetching(now));
                if message.channel != 0 && fetching {
                    state
                        .queued
                        .push((to, message.channel, sender.clone(), message.bytes.clone()));
                    continue;
                }
                deliver(
                    state,
                    now,
                    to,
                    message.channel,
                    sender.clone(),
                    message.bytes.clone(),
                );
            }
        }
    })
}

struct Running {
    shutdown: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
    router: tokio::task::JoinHandle<()>,
}

/// Stops the hosts together, then joins each and drains its router.
async fn stop_all(hosts: Vec<Running>) {
    for host in &hosts {
        host.shutdown.store(true, Ordering::Release);
    }
    for host in hosts {
        join_hosts(vec![host.thread]).await;
        host.router.await.unwrap();
    }
}

struct Lab<'a> {
    committee: &'a Committee,
    store: BlockStore,
    finalized: mpsc::UnboundedSender<(usize, Digest, Vec<u8>)>,
    net: Arc<std::sync::Mutex<Net>>,
    /// Cold hosts start through the gate; else as a host without it.
    gated: bool,
    /// The gate's window; the engine's if `None`.
    window: Option<Duration>,
}

impl Lab<'_> {
    /// The engine parameters of every host.
    fn params(&self) -> GlobalEngineParams {
        let params = GlobalEngineParams::new("journal", EPOCH, GENESIS)
            .with_leader_timeout_secs(2)
            .without_vote_ledger();
        match self.window {
            Some(window) => params.with_cold_window(window),
            None => params,
        }
    }

    /// Starts `member`'s host; a cold one starts through the gate (if
    /// gated), and takes certificates only from `fetch_from` if set.
    /// Finalizations report as `member`, or `member + n` from a cold host.
    fn start(
        &self,
        member: usize,
        cold: bool,
        directory: std::path::PathBuf,
        floor: Option<AppFinalization>,
        fetch_from: Option<Instant>,
    ) -> Running {
        let size = self.committee.peers.len();
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut params = self.params();
        let floor_view = floor
            .as_ref()
            .map_or(0, |floor| floor.proposal.round.view().get());
        if let Some(floor) = floor {
            params = params.with_finalized_floor(floor).unwrap();
        }
        let released = Released::default();
        if cold && self.gated {
            let observed = released.clone();
            let on_release: OnColdRelease = Arc::new(move |release: &ColdRelease| {
                *observed.lock().unwrap() = Some((Instant::now(), release.clone()));
            });
            params = params.with_cold_start(Some(on_release));
        }
        let host = spawn_global_host(
            self.committee.schemes[member].clone(),
            self.committee.peers.clone(),
            Arc::new(Salted(u8::from(cold))),
            Arc::new(Sink),
            Arc::new(Finalizer {
                member: member + if cold { size } else { 0 },
                tx: self.finalized.clone(),
            }),
            self.store.clone(),
            params,
            Some(directory),
            Some(shutdown.clone()),
        );
        {
            let mut state = self.net.lock().unwrap();
            state.inbound.insert(member, host.inbound);
            if cold {
                state.watches.insert(
                    member,
                    Watch {
                        certified: floor_view,
                        certified_at: Vec::new(),
                        released,
                        fetch_from,
                        resolver_out: 0,
                        resolver_in: 0,
                    },
                );
            }
        }
        let router = route(self.net.clone(), member, cold, host.outbound);
        Running {
            shutdown,
            thread: host.thread,
            router,
        }
    }
}

/// One cold seat's outcome.
#[derive(Debug)]
struct SeatOutcome {
    member: usize,
    floor: u64,
    old_last_vote: Option<(u64, Cast)>,
    /// Views above the floor where its old host signed a finalize.
    old_finalizes_above_floor: Vec<u64>,
    /// The gate's release.
    release: Option<ColdRelease>,
    /// From the restart to the release.
    released_after: Option<Duration>,
    /// From the restart until it held a certificate at or above its old
    /// host's last vote view.
    caught_up_after: Option<Duration>,
    /// From the restart until it held a finalization above that view.
    finalized_past_old_after: Option<Duration>,
    first_vote_sent: Option<(Duration, (u64, Cast))>,
    votes_at_or_below_old_last_view: usize,
    /// Of these, notarize and finalize votes.
    binding_votes_at_or_below_old_last_view: usize,
    conflicts: Vec<String>,
    /// Resolver messages it sent and received.
    resolver: (usize, usize),
}

impl SeatOutcome {
    /// The gate released with no counted claim, so it warned once.
    fn warned(&self) -> bool {
        self.release
            .as_ref()
            .is_some_and(|release| release.uncounted)
    }
}

struct Outcome {
    seats: Vec<SeatOutcome>,
    rejoined: Option<Duration>,
    /// From the restart until the committee stopped nullifying.
    resumed: Option<Duration>,
    /// The highest view the members that kept running voted in at the
    /// restart, and when the committee resumed (or at the end).
    committee_views: (u64, u64),
    history_changes: Vec<u64>,
    /// Each host's finalized tip at the stop (old hosts, then new ones)
    /// and each member's highest view per vote kind after the restart.
    progress: String,
}

/// How a cold restart goes.
struct Scenario {
    size: usize,
    cold: Vec<usize>,
    gated: bool,
    /// The gate's window; the engine's (17 s at a 2 s leader timeout) if
    /// `None`.
    window: Option<Duration>,
    /// Views the first cold seat's old host votes in past its finalized
    /// tip before the stop, the committee nullifying every one.
    nullified: u64,
    /// Nullifications of this many further views handed to every host
    /// before the stop, as from a committee that nullified them.
    synthetic: u64,
    /// The committee nullifies after the restart until every cold seat
    /// released; else it resumes at the restart.
    nullify_after: bool,
    /// Certificates and resolver messages reach a cold host only this long
    /// after its window.
    fetch_delay: Option<Duration>,
}

/// A nullification of `view` signed by every member.
fn nullification(schemes: &[SimplexFalconScheme], view: u64) -> Vec<u8> {
    let round = Round::new(Epoch::new(EPOCH), View::new(view));
    let nullifies: Vec<_> = schemes
        .iter()
        .map(|scheme| Nullify::sign::<Digest>(scheme, round).unwrap())
        .collect();
    let certificate = Nullification::from_nullifies(&schemes[0], &nullifies, &Sequential).unwrap();
    Certificate::<SimplexFalconScheme, Digest>::Nullification(certificate)
        .encode()
        .to_vec()
}

/// `scheme`'s nullify vote of `view`, encoded.
fn nullify_vote(scheme: &SimplexFalconScheme, view: u64) -> Vec<u8> {
    let round = Round::new(Epoch::new(EPOCH), View::new(view));
    let vote: Vote<SimplexFalconScheme, Digest> =
        Vote::Nullify(Nullify::sign::<Digest>(scheme, round).unwrap());
    vote.encode().to_vec()
}

/// The highest view `member`'s first host voted in.
fn highest_old_vote(net: &std::sync::Mutex<Net>, member: usize) -> u64 {
    net.lock()
        .unwrap()
        .log
        .iter()
        .filter(|sent| sent.member == member && !sent.cold)
        .filter_map(|sent| sent.vote)
        .map(|(view, _)| view)
        .max()
        .unwrap_or(0)
}

impl Scenario {
    fn new(size: usize, cold: &[usize], gated: bool) -> Self {
        Self {
            size,
            cold: cold.to_vec(),
            gated,
            window: None,
            nullified: 0,
            synthetic: 0,
            nullify_after: false,
            fetch_delay: None,
        }
    }

    /// A committee of `size` finalizes past view 5, then nullifies if the
    /// scenario says so; the hosts of `cold` stop together and start again
    /// at once on empty directories, each from its own last finalized view,
    /// through the gate (or not). Every cold host of a committee that
    /// tolerates a faulty member also receives a nullify of view [`FAR`]
    /// from another member. Ends when each cold seat sent a vote and holds a
    /// finalization at or above it, three views past the old hosts' highest
    /// finalized view and above its old host's last vote view.
    fn run(&self) -> Outcome {
        let (size, cold) = (self.size, self.cold.as_slice());
        let committee = Committee::new(size);
        let (old, fresh) = (Directory::new(), Directory::new());
        let keys: Vec<Vec<u8>> = committee
            .peers
            .iter()
            .map(|key| key.as_ref().to_vec())
            .collect();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (tx, mut finalized) = mpsc::unbounded_channel();
            let lab = Lab {
                committee: &committee,
                store: BlockStore::new(),
                finalized: tx,
                net: Arc::new(std::sync::Mutex::new(Net {
                    nullify_only: false,
                    peers: committee.peers.clone(),
                    index: committee
                        .peers
                        .iter()
                        .cloned()
                        .enumerate()
                        .map(|(member, key)| (key, member))
                        .collect(),
                    inbound: HashMap::new(),
                    watches: HashMap::new(),
                    log: Vec::new(),
                    queued: Vec::new(),
                })),
                gated: self.gated,
                window: self.window,
            };
            let window = lab.params().cold_window();
            let mut running: HashMap<usize, Running> = (0..size)
                .map(|member| {
                    let directory = old.0.join(member.to_string());
                    (member, lab.start(member, false, directory, None, None))
                })
                .collect();
            let mut certificates: BTreeMap<u64, AppFinalization> = BTreeMap::new();
            let mut history_changes = Vec::new();
            let mut tips = vec![0u64; 2 * size];
            let mut finalized_at: Vec<(Instant, usize, u64)> = Vec::new();
            let mut take =
                |report: (usize, Digest, Vec<u8>),
                 tips: &mut Vec<u64>,
                 certificates: &mut BTreeMap<u64, AppFinalization>,
                 finalized_at: &mut Vec<(Instant, usize, u64)>| {
                    let (host, digest, bytes) = report;
                    let cert = verify_finalization_details(&bytes, &keys, NAMESPACE, digest.0)
                        .unwrap()
                        .finalization;
                    let view = cert.proposal.round.view().get();
                    if let Some(previous) = certificates.get(&view) {
                        if previous.proposal != cert.proposal {
                            history_changes.push(view);
                        }
                    }
                    certificates.insert(view, cert);
                    tips[host] = tips[host].max(view);
                    finalized_at.push((Instant::now(), host, view));
                };
            let deadline = tokio::time::Instant::now() + TEST_HANG;
            while tips[..size].iter().min().copied() < Some(5) {
                let Ok(Some(report)) = tokio::time::timeout_at(deadline, finalized.recv()).await
                else {
                    panic!("the committee did not finalize view 5: {tips:?}");
                };
                take(report, &mut tips, &mut certificates, &mut finalized_at);
            }

            let nullifying = self.nullified > 0 || self.synthetic > 0;
            if nullifying {
                let first = cold[0];
                lab.net.lock().unwrap().nullify_only = true;
                let deadline = Instant::now() + TEST_HANG;
                loop {
                    while let Ok(report) = finalized.try_recv() {
                        take(report, &mut tips, &mut certificates, &mut finalized_at);
                    }
                    let highest = highest_old_vote(&lab.net, first);
                    if highest >= tips[first] + self.nullified {
                        break;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "member {first} voted up to view {highest}, tip {}",
                        tips[first]
                    );
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                if self.synthetic > 0 {
                    // From the view the member is in: one that skipped
                    // it would leave every member without its certificate,
                    // and no leader could find a parent above it again.
                    let from = highest_old_vote(&lab.net, first);
                    let until = from + 1 + self.synthetic;
                    let schemes = committee.schemes.clone();
                    let signed = tokio::task::spawn_blocking(move || {
                        (from..until)
                            .map(|view| nullification(&schemes, view))
                            .collect::<Vec<_>>()
                    })
                    .await
                    .unwrap();
                    {
                        let state = lab.net.lock().unwrap();
                        let sender = committee.peers[(first + 1) % size].clone();
                        for bytes in signed {
                            for inputs in state.inbound.values() {
                                let _ =
                                    inputs[1].send(inbound_message(sender.clone(), bytes.clone()));
                            }
                        }
                    }
                    let deadline = Instant::now() + TEST_HANG;
                    while highest_old_vote(&lab.net, first) < until {
                        assert!(
                            Instant::now() < deadline,
                            "member {first} did not vote past the nullified views {from}..{until}"
                        );
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }

            let stopping: Vec<Running> = cold
                .iter()
                .map(|member| running.remove(member).unwrap())
                .collect();
            stop_all(stopping).await;
            // Finalizations the stopped hosts reported while stopping.
            while let Ok(report) = finalized.try_recv() {
                take(report, &mut tips, &mut certificates, &mut finalized_at);
            }
            {
                let mut state = lab.net.lock().unwrap();
                for member in cold {
                    state.inbound.remove(member);
                }
            }
            let floors: Vec<u64> = tips[..size].to_vec();
            let base = *floors.iter().max().unwrap();
            let old_last: HashMap<usize, u64> = cold
                .iter()
                .map(|&member| (member, highest_old_vote(&lab.net, member)))
                .collect();

            let restarted = Instant::now();
            let fetch_from = self.fetch_delay.map(|delay| restarted + window + delay);
            for &member in cold {
                let floor = certificates[&floors[member]].clone();
                let directory = fresh.0.join(member.to_string());
                running.insert(
                    member,
                    lab.start(member, true, directory, Some(floor), fetch_from),
                );
                // Only a committee that tolerates a faulty member (f >= 1)
                // can outvote one; below four members f + 1 is one member.
                if size >= 4 {
                    let signer = (member + 1) % size;
                    let vote = nullify_vote(&committee.schemes[signer], FAR);
                    let state = lab.net.lock().unwrap();
                    let _ = state.inbound[&member][0]
                        .send(inbound_message(committee.peers[signer].clone(), vote));
                }
            }
            let mut resumed = None;
            if nullifying && !self.nullify_after {
                lab.net.lock().unwrap().nullify_only = false;
                resumed = Some(restarted.elapsed());
            }

            let deadline = Instant::now() + window + TEST_HANG;
            let mut rejoined = None;
            while rejoined.is_none() && Instant::now() < deadline {
                match tokio::time::timeout(Duration::from_millis(100), finalized.recv()).await {
                    Ok(Some(report)) => {
                        take(report, &mut tips, &mut certificates, &mut finalized_at);
                    }
                    Ok(None) => break,
                    Err(_) => {}
                }
                let mut state = lab.net.lock().unwrap();
                if state.nullify_only
                    && cold
                        .iter()
                        .all(|member| state.watches[member].release().is_some())
                {
                    state.nullify_only = false;
                    resumed = Some(restarted.elapsed());
                }
                let done = cold.iter().all(|&member| {
                    let first = state
                        .log
                        .iter()
                        .find(|sent| sent.member == member && sent.cold && sent.vote.is_some())
                        .and_then(|sent| sent.vote);
                    first.is_some_and(|(view, _)| {
                        tips[size + member] >= view.max(base + 3).max(old_last[&member] + 1)
                    })
                });
                if done {
                    rejoined = Some(restarted.elapsed());
                }
            }
            stop_all(running.into_values().collect()).await;

            let state = lab.net.lock().unwrap();
            let since = |at: Instant| at.duration_since(restarted);
            let seats = cold
                .iter()
                .map(|&member| {
                    let watch = &state.watches[&member];
                    let old_votes: Votes = state
                        .log
                        .iter()
                        .filter(|sent| sent.member == member && !sent.cold)
                        .filter_map(|sent| sent.vote)
                        .collect();
                    let new_votes: Vec<&Sent> = state
                        .log
                        .iter()
                        .filter(|sent| sent.member == member && sent.cold)
                        .filter(|sent| sent.vote.is_some())
                        .collect();
                    let old_last_vote = old_votes.iter().max_by_key(|(view, _)| *view).copied();
                    let old_last_view = old_last_vote.map_or(0, |(view, _)| view);
                    let mut both = old_votes.clone();
                    both.extend(new_votes.iter().filter_map(|sent| sent.vote));
                    let release = watch.release();
                    SeatOutcome {
                        member,
                        floor: floors[member],
                        old_last_vote,
                        old_finalizes_above_floor: old_votes
                            .iter()
                            .filter(|(view, cast)| {
                                *view > floors[member] && matches!(cast, Cast::Finalize(_))
                            })
                            .map(|(view, _)| *view)
                            .collect(),
                        released_after: release.as_ref().map(|(at, _)| since(*at)),
                        release: release.map(|(_, release)| release),
                        caught_up_after: watch
                            .certified_at
                            .iter()
                            .find(|(_, view)| *view >= old_last_view)
                            .map(|(at, _)| since(*at)),
                        finalized_past_old_after: finalized_at
                            .iter()
                            .find(|(_, host, view)| *host == size + member && *view > old_last_view)
                            .map(|(at, _, _)| since(*at)),
                        first_vote_sent: new_votes
                            .first()
                            .map(|sent| (since(sent.at), sent.vote.unwrap())),
                        votes_at_or_below_old_last_view: new_votes
                            .iter()
                            .filter(|sent| sent.vote.is_some_and(|(view, _)| view <= old_last_view))
                            .count(),
                        binding_votes_at_or_below_old_last_view: new_votes
                            .iter()
                            .filter(|sent| {
                                sent.vote.is_some_and(|(view, cast)| {
                                    view <= old_last_view && cast != Cast::Nullify
                                })
                            })
                            .count(),
                        conflicts: conflicts(&both),
                        resolver: (watch.resolver_out, watch.resolver_in),
                    }
                })
                .collect();
            let highest = |member: usize, kind: fn(&Cast) -> bool| {
                state
                    .log
                    .iter()
                    .filter(|sent| sent.member == member && sent.at >= restarted)
                    .filter_map(|sent| sent.vote)
                    .filter(|(_, cast)| kind(cast))
                    .map(|(view, _)| view)
                    .max()
            };
            let votes: Vec<String> = (0..size)
                .map(|member| {
                    format!(
                        "{member}: notarize {:?} nullify {:?} finalize {:?}",
                        highest(member, |cast| matches!(cast, Cast::Notarize(_))),
                        highest(member, |cast| matches!(cast, Cast::Nullify)),
                        highest(member, |cast| matches!(cast, Cast::Finalize(_))),
                    )
                })
                .collect();
            // Delivered binding votes above the floor, by view: where a
            // notarization or finalization could have formed.
            let mut binding: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
            for sent in state.log.iter().filter(|sent| !sent.dropped) {
                match sent.vote {
                    Some((view, Cast::Notarize(_))) if view > base => {
                        binding.entry(view).or_default().0 += 1;
                    }
                    Some((view, Cast::Finalize(_))) if view > base => {
                        binding.entry(view).or_default().1 += 1;
                    }
                    _ => {}
                }
            }
            // The highest view the members that kept running voted in
            // before the restart, and until the committee resumed.
            let resumed_at = resumed.map(|after| restarted + after);
            let warm_highest = |until: Option<Instant>| {
                state
                    .log
                    .iter()
                    .filter(|sent| !cold.contains(&sent.member))
                    .filter(|sent| until.is_none_or(|until| sent.at <= until))
                    .filter_map(|sent| sent.vote)
                    .map(|(view, _)| view)
                    .max()
                    .unwrap_or(0)
            };
            let committee_views = (warm_highest(Some(restarted)), warm_highest(resumed_at));
            Outcome {
                seats,
                rejoined,
                resumed,
                committee_views,
                history_changes,
                progress: format!(
                    "tips {tips:?}; votes since the restart {votes:?}; delivered \
                     (notarize, finalize) votes above view {base} {binding:?}"
                ),
            }
        })
    }
}

impl Outcome {
    fn print(&self, label: &str) {
        println!(
            "measured: {label}: rejoined after {:?}; resumed after {:?}; running members' \
             highest vote view at the restart and at the resume {:?}; finalized history \
             changed at {:?}; {}; seats {:?}",
            self.rejoined,
            self.resumed,
            self.committee_views,
            self.history_changes,
            self.progress,
            self.seats
        );
        for seat in &self.seats {
            let (old_view, new_view) = (
                seat.old_last_vote.map(|(view, _)| view),
                seat.first_vote_sent.map(|(_, (view, _))| view),
            );
            let release = seat.release.as_ref().map(|release| {
                (
                    release.bound.get(),
                    release.claimed.get(),
                    release.certified.get(),
                    release.counted,
                )
            });
            println!(
                "measured: {label}: member {} floor {} old last vote view {old_view:?} \
                 release (M, claimed, certified, counted) {release:?} after {:?}, held {:?}; \
                 first vote view {new_view:?} after {:?}; votes at or below the old view {} \
                 (binding {}); warned {}",
                seat.member,
                seat.floor,
                seat.released_after,
                seat.release.as_ref().and_then(|release| release.held),
                seat.first_vote_sent.map(|(after, _)| after),
                seat.votes_at_or_below_old_last_view,
                seat.binding_votes_at_or_below_old_last_view,
                seat.warned(),
            );
        }
    }

    /// The gate's safety claims for a committee with a warm member besides
    /// the cold seats: each seat's release is at or above its old host's
    /// last vote, it notarizes and finalizes only above it, signs no
    /// conflict, ignores the far vote, and does not warn.
    fn assert_safe(&self) {
        assert!(
            self.history_changes.is_empty(),
            "the finalized history changed"
        );
        for seat in &self.seats {
            let release = seat.release.as_ref().expect("the gate released");
            let bound = release.bound.get();
            let old_last_view = seat.old_last_vote.map_or(0, |(view, _)| view);
            assert!(bound < FAR, "the far vote raised the bound: {seat:?}");
            assert!(
                bound >= old_last_view,
                "the bound is below the old host's last vote: {seat:?}"
            );
            assert_eq!(
                seat.binding_votes_at_or_below_old_last_view, 0,
                "binding votes at or below the old host's last vote: {seat:?}"
            );
            assert!(seat.conflicts.is_empty(), "conflicting votes: {seat:?}");
            assert!(!seat.warned(), "the gate warned: {seat:?}");
        }
    }

    /// [`Self::assert_safe`], and the committee finalizes again.
    fn assert_released_safely(&self) {
        self.assert_safe();
        assert!(self.rejoined.is_some(), "the cold seats did not rejoin");
    }
}

/// One seat restarts cold while the other three keep finalizing.
#[test]
fn a_cold_seat_in_a_live_committee_votes_only_above_its_old_host() {
    let outcome = Scenario::new(4, &[0], true).run();
    outcome.print("n=4 cold [0] gated");
    outcome.assert_released_safely();
}

/// Seats 0, 1 and 2 of four stop after the committee nullified two views
/// past their finalized tip, so the first one's old host voted above the
/// view it restarts from. Stopped at a finalization instead, a seat's old
/// last vote can be its floor, leaving no old view to vote in again.
fn three_cold_and_one_warm(gated: bool) -> Scenario {
    let mut scenario = Scenario::new(4, &[0, 1, 2], gated);
    scenario.nullified = 2;
    scenario
}

/// Three seats restart cold and one stays warm: no quorum without the cold
/// seats, and each hears only the warm one's votes.
#[test]
fn three_cold_seats_and_one_warm_finalize_again_through_the_gate() {
    let outcome = three_cold_and_one_warm(true).run();
    outcome.print("n=4 cold [0, 1, 2] gated");
    outcome.assert_released_safely();
}

/// Every seat restarts cold: no member remembers the old
/// views, so no claim bounds a finalize an old host signed above its floor.
/// A seat whose gate counted no claim releases at its certificate and warns
/// once, naming its floor. The votes they send in old views are printed,
/// not asserted.
#[test]
fn all_cold_with_old_finalize_above_floor_warns_once() {
    let outcome = Scenario::new(4, &[0, 1, 2, 3], true).run();
    outcome.print("n=4 cold [0, 1, 2, 3] gated");
    for seat in &outcome.seats {
        println!(
            "measured: all cold: member {} floor {} old finalizes above the floor {:?} \
             release {:?}",
            seat.member, seat.floor, seat.old_finalizes_above_floor, seat.release
        );
    }
    assert!(
        outcome.rejoined.is_some(),
        "the committee did not finalize again"
    );
    assert!(
        outcome.history_changes.is_empty(),
        "the finalized history changed"
    );
    assert!(
        outcome.seats.iter().any(SeatOutcome::warned),
        "no seat warned"
    );
    for seat in outcome.seats.iter().filter(|seat| seat.warned()) {
        let release = seat.release.as_ref().unwrap();
        assert_eq!(release.floor.get(), seat.floor, "warned floor: {seat:?}");
        assert_eq!(release.bound, release.certified, "warned bound: {seat:?}");
    }
}

/// Control: the same three cold seats without the gate vote again in views
/// their old hosts voted in.
#[test]
fn without_the_gate_cold_seats_vote_where_their_old_hosts_did() {
    let outcome = three_cold_and_one_warm(false).run();
    outcome.print("n=4 cold [0, 1, 2] ungated");
    let overlap: usize = outcome
        .seats
        .iter()
        .map(|seat| seat.votes_at_or_below_old_last_view)
        .sum();
    assert!(overlap > 0, "the scenario never reached an old view");
}

/// Committees of one to three members, one seat cold.
/// With one member nobody else holds the old views: the gate releases at
/// its certificate and warns; liveness only.
#[test]
fn committees_below_four_members_through_the_gate() {
    for size in 1..=3 {
        let outcome = Scenario::new(size, &[0], true).run();
        outcome.print(&format!("n={size} cold [0] gated"));
        if size == 1 {
            assert!(outcome.rejoined.is_some(), "a lone member did not rejoin");
            assert!(outcome.seats[0].warned(), "a lone member did not warn");
        } else {
            outcome.assert_released_safely();
        }
    }
}

/// A committee nullifies four views past the cold seat's finalized tip, so
/// its old host voted well above its floor, and it resumes at the restart.
/// The cold host hears votes at once but holds no certificate until 10 s
/// past its window: f + 1 members claim views above its
/// certificates, so the gate holds until it caught up.
#[test]
fn a_cold_seat_still_fetching_at_the_window_end_holds_until_it_caught_up() {
    let mut scenario = Scenario::new(4, &[0], true);
    scenario.nullified = 4;
    scenario.fetch_delay = Some(Duration::from_secs(10));
    let outcome = scenario.run();
    outcome.print("n=4 cold [0] fetching 10 s past the window");
    for seat in &outcome.seats {
        let held = seat.release.as_ref().and_then(|release| release.held);
        assert!(held.is_some(), "the gate never held: {seat:?}");
    }
    outcome.assert_released_safely();
}

/// A cold seat `synthetic` + 2 views behind a committee that only
/// nullifies, through the production window of 55 s. The
/// committee resumes once the seat released; the seat must fetch every
/// nullification between its floor and the first new proposal to finalize.
fn behind_a_nullify_only_committee(synthetic: u64) -> Outcome {
    let mut scenario = Scenario::new(4, &[0], true);
    scenario.window = Some(Duration::from_secs(55));
    scenario.nullified = 2;
    scenario.synthetic = synthetic;
    scenario.nullify_after = true;
    let outcome = scenario.run();
    let label = format!("n=4 cold [0] behind a nullify-only committee by {synthetic} + 2");
    outcome.print(&label);
    // The seat catches up with a committee that kept nullifying through
    // its window, not one that stood still.
    let (at_restart, at_resume) = outcome.committee_views;
    assert!(
        at_resume > at_restart,
        "the running members voted in no view above {at_restart} through the window"
    );
    // The catch-up these cases measure is the resolver's, inside the window:
    // the seat fetches the nullifications from its floor up to its old
    // host's last vote while gated. The committee only moves a few views
    // through the window (each nullify-only view waits out its leader
    // timeout and timeout retry), so the time from the resume to the next
    // finalization measures the committee, not the seat's catch-up.
    for seat in &outcome.seats {
        let behind = seat
            .old_last_vote
            .map_or(0, |(view, _)| view)
            .saturating_sub(seat.floor);
        let rate = seat
            .caught_up_after
            .filter(|after| !after.is_zero())
            .map(|after| behind as f64 / after.as_secs_f64());
        println!(
            "measured: {label}: member {} {behind} views behind its old host's last vote; \
             certificate at or above it after {:?} ({rate:?} views per second from the \
             restart); released after {:?}; committee moved from view {at_restart} to \
             {at_resume} through the window and resumed after {:?}; finalized past it after \
             {:?}; resolver sent {} received {}",
            seat.member,
            seat.caught_up_after,
            seat.released_after,
            outcome.resumed,
            seat.finalized_past_old_after,
            seat.resolver.0,
            seat.resolver.1,
        );
        assert!(
            behind > synthetic,
            "member {} was {behind} views behind its old host's last vote, not more than the \
             {synthetic} nullified views handed to it",
            seat.member
        );
        // A gate that never released fails in `assert_safe`.
        let Some(released) = seat.released_after else {
            continue;
        };
        let caught_up = seat.caught_up_after.unwrap_or_else(|| {
            panic!(
                "member {} released without a certificate at its old host's last vote: {seat:?}",
                seat.member
            )
        });
        assert!(
            caught_up < released,
            "member {} caught up with its old host's last vote after {caught_up:?}, not inside \
             its window (released after {released:?})",
            seat.member
        );
    }
    outcome
}

#[test]
fn cold_seat_twelve_views_behind_a_nullify_only_committee_signs_nothing_binding_below_its_old_host()
{
    let outcome = behind_a_nullify_only_committee(10);
    outcome.assert_safe();
    assert!(outcome.rejoined.is_some(), "the cold seat did not rejoin");
}

#[test]
fn cold_seat_a_hundred_views_behind_a_nullify_only_committee_signs_nothing_binding_below_its_old_host(
) {
    let outcome = behind_a_nullify_only_committee(100);
    outcome.assert_safe();
    assert!(outcome.rejoined.is_some(), "the cold seat did not rejoin");
}

/// A ledger file put back in place (same machine, device and inode) as it
/// was earlier: once that is longer ago than the window, no start from it
/// signs at once. Decided residual: within the window a restart of the
/// generation it holds reads Fresh (it can miss only votes signed for less
/// than the window); a moment older reads Cold. A new generation is Cold
/// either way.
#[test]
fn rolled_back_ledger_is_cold() {
    let window = Duration::from_secs(55);
    // A clean restart measured 0.23 s.
    let restart = Duration::from_millis(230);
    let t0 = Duration::from_secs(1_000);
    let directory = Directory::new();
    let journal = directory.0.join("journal");
    std::fs::create_dir_all(&journal).unwrap();
    std::fs::write(journal.join("blob"), [7u8; 16]).unwrap();
    let ledger = directory.0.join("app-00.vote-ledger");
    let settled = |generation, now| {
        let (_, _, file) = LedgerFile::open(&ledger, &journal, generation, now, window);
        let mut file = file.expect("the ledger was written");
        file.settle(now, 0).unwrap();
        file
    };
    // A snapshot of the ledger with generation 6 settled, synced at t0.
    drop(settled(6, boot_at(t0)));
    let snapshot = std::fs::read(&ledger).unwrap();
    // The seat then ran generation 7 for ten minutes and signed in it.
    let stopped = t0 + Duration::from_secs(600);
    settled(7, boot_at(t0 + restart))
        .sync(boot_at(stopped))
        .unwrap();
    let (start, reason, _) =
        LedgerFile::open(&ledger, &journal, 7, boot_at(stopped + restart), window);
    assert_eq!(
        (start, reason),
        (Start::Fresh, Reason::Restart),
        "a clean restart"
    );
    // An age reads a resolution step longer than the clock shows.
    let edge = t0 + window - BOOT_CLOCK_RESOLUTION;
    let past = edge + Duration::from_millis(1);
    let cases = [
        (6, stopped + restart, Start::Cold, Reason::Aged),
        (7, stopped + restart, Start::Cold, Reason::Aged),
        (6, edge, Start::Fresh, Reason::Restart),
        (6, past, Start::Cold, Reason::Aged),
        (7, edge, Start::Cold, Reason::NewGeneration),
    ];
    for (generation, now, start, reason) in cases {
        std::fs::write(&ledger, &snapshot).unwrap();
        let read = LedgerFile::open(&ledger, &journal, generation, boot_at(now), window);
        assert_eq!(
            (read.0, read.1),
            (start, reason),
            "generation {generation} from a snapshot {:?} old",
            now - t0
        );
    }
}

/// A new generation reads Cold whatever the ledger says of the one below:
/// here a ledger that shows no cold start at all, synced a second ago.
#[test]
fn a_new_generation_reads_cold_above_one_with_no_cold_start_on_record() {
    let window = Duration::from_secs(55);
    let directory = Directory::new();
    let journal = directory.0.join("journal");
    std::fs::create_dir_all(&journal).unwrap();
    std::fs::write(journal.join("blob"), [7u8; 16]).unwrap();
    let ledger = directory.0.join("app-00.vote-ledger");
    let t0 = Duration::from_secs(1_000);
    let second = Duration::from_secs(1);
    let (_, _, file) = LedgerFile::open(&ledger, &journal, 6, boot_at(t0), window);
    file.expect("the ledger was written")
        .settle(boot_at(t0), 3)
        .unwrap();
    let text = std::fs::read_to_string(&ledger).unwrap();
    assert!(text.contains("\nkept 6:3\n"), "{text}");
    std::fs::write(&ledger, text.replace("\nkept 6:3\n", "\nkept \n")).unwrap();
    let below = Ledger::read(&ledger).expect("a readable ledger");
    assert!(
        below.opened.contains(&6) && below.cold.is_empty() && below.kept.is_empty(),
        "{below:?}"
    );
    let (start, reason, _) = LedgerFile::open(&ledger, &journal, 7, boot_at(t0 + second), window);
    assert_eq!(
        start,
        Start::Cold,
        "generation 7 signs at once, though the seat may have run it on another store ({reason:?})"
    );
}
