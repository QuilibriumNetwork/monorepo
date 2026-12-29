//! Presence exclusion ([`crate::global_intrinsic::handoff::exclusion`]) and
//! the early fence it leads to ([`schedule::fence_absent`]).

use super::*;
use crate::global_intrinsic::handoff::exclusion::{self, Exclusion};
use crate::global_intrinsic::handoff::presence;
use crate::global_intrinsic::intrinsic::GlobalIntrinsic;
use crate::prover_registry::CommittedProverScan;
use quil_types::consensus::{ProverAllocationInfo, ProverStatus};

/// Presence reports, records, exclusion and fenced successors from current
/// eligibility active for the test's thread, and inactive again after.
struct Gates;

impl Gates {
    fn on() -> Self {
        set_presence_report_frame_for_thread(Some(0));
        set_presence_credit_frame_for_thread(Some(0));
        set_presence_exclusion_frame_for_thread(Some(0));
        set_fenced_successor_eligibility_frame_for_thread(Some(0));
        Self
    }
}

impl Drop for Gates {
    fn drop(&mut self) {
        set_presence_report_frame_for_thread(None);
        set_presence_credit_frame_for_thread(None);
        set_presence_exclusion_frame_for_thread(None);
        set_fenced_successor_eligibility_frame_for_thread(None);
    }
}

fn epoch_start(epoch: u64) -> u64 {
    epoch * quil_types::consensus::epoch_length_frames()
}

/// The epoch a shard's first session starts in.
const FIRST: u64 = 10;

/// The first frame of the epoch after [`FIRST`], whose first pass judges the
/// session's presence in [`FIRST`].
fn boundary() -> u64 {
    epoch_start(FIRST + 1)
}

fn private_keys(signers: &[quil_crypto::FalconSigner]) -> Vec<FalconPrivateKey> {
    signers
        .iter()
        .map(|signer| {
            FalconPrivateKey::from_bytes(signer.private_key(), signer.public_key()).unwrap()
        })
        .collect()
}

fn refused_for<T: std::fmt::Debug>(result: Result<T>, reason: &str) {
    match result {
        Err(QuilError::InvalidArgument(message)) => assert!(message.contains(reason), "{message}"),
        other => panic!("expected refusal for {reason}, got {other:?}"),
    }
}

/// A shard whose first session of `size` members starts at the first frame
/// of epoch [`FIRST`] and never advances its tip.
struct Shard {
    _db: quil_store::RocksDb,
    state: HypergraphState,
    filter: Vec<u8>,
    signers: Vec<quil_crypto::FalconSigner>,
    session: Session,
}

impl Shard {
    fn new(size: usize) -> Self {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let (_, state) = make_state(&db);
        commit(&state, 1);
        let filter = vec![0x7e; 32];
        let signers: Vec<_> = (0..size)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let start = epoch_start(FIRST);
        let keys = private_keys(&signers);
        let scan = scan_of(&[(filter.as_slice(), keys.as_slice())]);
        assert_eq!(
            schedule::reconcile_membership(&state, start, &policy(), &[filter.clone()], &scan)
                .unwrap(),
            1
        );
        commit(&state, start);
        let session = head(&state, &filter).unwrap().unwrap();
        Self {
            _db: db,
            state,
            filter,
            signers,
            session,
        }
    }

    fn id(&self) -> [u8; 32] {
        self.session.id().unwrap()
    }

    /// The session's members at `indexes`.
    fn members(&self, indexes: std::ops::Range<usize>) -> Vec<Vec<u8>> {
        indexes
            .map(|index| self.session.members[index].clone())
            .collect()
    }

    fn signer_of(&self, member: &[u8]) -> &quil_crypto::FalconSigner {
        self.signers
            .iter()
            .find(|signer| signer.public_key() == member)
            .unwrap()
    }

    /// Record the session's members at `present` (member indexes) present
    /// in `epoch`, as accepted reports of their notarizes would.
    fn mark(&self, epoch: u64, present: &[usize]) {
        self.record(b"presence", epoch, present);
    }

    /// Record the session's members at `protected` (member indexes)
    /// protected in `epoch`, as accepted reports of their nullifies would.
    fn protect(&self, epoch: u64, protected: &[usize]) {
        self.record(b"protected", epoch, protected);
    }

    fn record(&self, kind: &[u8], epoch: u64, indexes: &[usize]) {
        let mut marks = vec![false; self.session.members.len()];
        for &index in indexes {
            marks[index] = true;
        }
        presence::set_marks(
            &self.state,
            epoch_start(epoch) + 1,
            kind,
            &self.session,
            epoch,
            &marks,
        )
        .unwrap();
    }

    /// Member `index`'s nullify of round (`epoch`, `view`), signed under
    /// `signing`'s namespace: this session's, or another's for a forgery.
    fn nullify_by(
        &self,
        signing: &Session,
        epoch: u64,
        view: u64,
        index: usize,
    ) -> presence::NullifyVote {
        let keys = private_keys(&self.signers);
        let participants: Set<_> = keys
            .iter()
            .map(|key| key.public_key())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let member = &self.session.members[index];
        let key = keys
            .iter()
            .find(|key| key.public_key().as_ref() == member.as_slice())
            .unwrap()
            .clone();
        let scheme: Generic<Namespace> =
            Generic::signer(&signing.namespace().unwrap(), participants, key).unwrap();
        let round = Round::new(Epoch::new(epoch), View::new(view));
        let vote = scheme
            .sign::<SimplexFalconScheme, Digest>(Subject::Nullify { round })
            .unwrap();
        assert_eq!(vote.signer.get() as usize, index);
        presence::NullifyVote {
            view,
            signer: vote.signer.get(),
            signature: vote.signature.get().unwrap().to_vec(),
        }
    }

    /// A report of nullify votes alone.
    fn nullify_report(
        &self,
        mut nullifies: Vec<presence::NullifyVote>,
    ) -> presence::PresenceReport {
        nullifies.sort_by_key(|vote| vote.signer);
        presence::PresenceReport {
            session: self.id(),
            filter: self.filter.clone(),
            proposals: Vec::new(),
            nullifies,
        }
    }

    /// A scan with an Active allocation of each of `members` on the filter,
    /// current for good.
    fn scan(&self, members: &[Vec<u8>]) -> CommittedProverScan {
        let keys: Vec<_> = members
            .iter()
            .map(|member| {
                FalconPrivateKey::from_bytes(self.signer_of(member).private_key(), member).unwrap()
            })
            .collect();
        scan_of(&[(self.filter.as_slice(), keys.as_slice())])
    }

    /// Change member `index`'s allocation in `scan`.
    fn set(
        &self,
        scan: &mut CommittedProverScan,
        index: usize,
        change: impl Fn(&mut ProverAllocationInfo),
    ) {
        let address =
            quil_crypto::poseidon::hash_bytes_to_32(&self.session.members[index]).unwrap();
        let (_, alloc) = scan
            .allocations
            .iter_mut()
            .find(|(prover, _)| prover.as_slice() == &address[..])
            .unwrap();
        change(alloc);
    }

    /// The exclusion pass alone at `frame`, over `scan`.
    fn judge(&self, frame: u64, scan: &CommittedProverScan) -> Vec<exclusion::Decision> {
        let mut eligible = |filter: &[u8]| -> Result<Vec<Vec<u8>>> {
            Ok(schedule::desired_members(scan, filter, frame))
        };
        let filters = [self.filter.clone()];
        exclusion::evaluate(&self.state, frame, &filters, scan, &mut eligible).unwrap()
    }

    /// [`Self::judge`] with only `eligible` allocated.
    fn evaluate(&self, frame: u64, eligible: &[Vec<u8>]) -> Vec<exclusion::Decision> {
        self.judge(frame, &self.scan(eligible))
    }

    /// The first maintenance pass of an epoch at `frame`, as GLOBAL runs it
    /// (`GlobalIntrinsic::reconcile_committee_sessions`) with `eligible`
    /// allocated: the exclusion pass and its early fences, then due fences
    /// and the membership pass seating eligibility less exclusions. Returns
    /// the decisions and how many sessions were fenced early.
    fn pass(
        &self,
        frame: u64,
        eligible: &[quil_crypto::FalconSigner],
    ) -> (Vec<exclusion::Decision>, usize) {
        let keys = private_keys(eligible);
        let scan = scan_of(&[(self.filter.as_slice(), keys.as_slice())]);
        let filters = vec![self.filter.clone()];
        let mut desired = |filter: &[u8]| -> Result<Vec<Vec<u8>>> {
            Ok(schedule::desired_members(&scan, filter, frame))
        };
        let decisions =
            exclusion::evaluate(&self.state, frame, &filters, &scan, &mut desired).unwrap();
        let fenced = schedule::fence_absent(&self.state, frame, &decisions).unwrap();
        let mut seated = |filter: &[u8]| -> Result<Vec<Vec<u8>>> {
            exclusion::seated(
                &self.state,
                frame,
                filter,
                schedule::desired_members(&scan, filter, frame),
            )
        };
        schedule::fence_stalled_sources(&self.state, frame, &filters, Some(&mut seated)).unwrap();
        schedule::reconcile_membership(&self.state, frame, &policy(), &filters, &scan).unwrap();
        commit(&self.state, frame);
        (decisions, fenced)
    }

    fn excluded(&self, member: &[u8]) -> Option<Exclusion> {
        exclusion::exclusion(&self.state, &self.filter, member).unwrap()
    }
}

/// Exclusion is GLOBAL consensus and not scheduled on mainnet; a process
/// that never fixed its network reads no setting.
#[test]
fn presence_exclusion_is_not_scheduled_by_default() {
    assert_eq!(MAINNET_PRESENCE_EXCLUSION_FRAME, None);
    assert_eq!(presence_exclusion_frame_for(0, None), u64::MAX);
    assert_eq!(presence_exclusion_frame_for(0, Some("7")), u64::MAX);
    assert_eq!(presence_exclusion_frame_for(1, Some("7")), 7);
    assert_eq!(presence_exclusion_frame_for(1, Some("soon")), u64::MAX);
    assert_eq!(presence_exclusion_frame_for(1, None), u64::MAX);
    set_presence_exclusion_frame_for_thread(None);
    assert_eq!(
        presence_exclusion_frame(),
        u64::MAX,
        "without init, the mainnet value"
    );
    assert!(!exclusion::evaluates(epoch_start(FIRST)));
    assert!(exclusion::require_claims_active(u64::MAX - 1).is_err());
}

/// Following the executed tip changes what archives store and is not scheduled
/// on mainnet; a process that never fixed its network reads no setting.
#[test]
fn following_the_executed_tip_is_not_scheduled_by_default() {
    assert_eq!(MAINNET_FOLLOW_EXECUTED_TIP_FRAME, None);
    assert_eq!(follow_executed_tip_frame_for(0, None, 5), u64::MAX);
    assert_eq!(follow_executed_tip_frame_for(0, Some("7"), 5), u64::MAX);
    assert_eq!(follow_executed_tip_frame_for(1, Some("7"), 5), 7);
    assert_eq!(
        follow_executed_tip_frame_for(1, Some("7"), 9),
        9,
        "never before the tip frames it reads are recorded"
    );
    assert_eq!(follow_executed_tip_frame_for(1, Some("soon"), 5), u64::MAX);
    assert_eq!(follow_executed_tip_frame_for(1, None, 5), u64::MAX);
    set_follow_executed_tip_frame_for_thread(None);
    assert_eq!(
        follow_executed_tip_frame(),
        u64::MAX,
        "a process that never names its network does not start following"
    );
}

/// Simplex quorum and the back-off: 1, 2, 4, 8, then 16 epochs for strikes
/// in a row; a strike long after the last exclusion starts again at one.
#[test]
fn exclusions_back_off_and_reset_after_a_clean_spell() {
    assert_eq!(
        [0, 1, 2, 3, 4, 5, 6, 7, 24].map(exclusion::quorum),
        [1, 1, 2, 3, 3, 4, 5, 5, 17]
    );
    assert_eq!(
        (1..=6).map(exclusion::exclusion_epochs).collect::<Vec<_>>(),
        vec![1, 2, 4, 8, 16, 16]
    );
    let first = exclusion::strike(None, 20);
    assert_eq!(
        first,
        Exclusion {
            strikes: 1,
            from: 20,
            until: 21
        }
    );
    assert!(first.covers(20) && !first.covers(19) && !first.covers(21));
    let second = exclusion::strike(Some(first), 22);
    assert_eq!(
        second,
        Exclusion {
            strikes: 2,
            from: 22,
            until: 24
        }
    );
    let third = exclusion::strike(Some(second), second.until + exclusion::RELAPSE_EPOCHS - 1);
    assert_eq!(
        (third.strikes, third.until - third.from),
        (3, 4),
        "a relapse within the window doubles"
    );
    let fresh = exclusion::strike(Some(third), third.until + exclusion::RELAPSE_EPOCHS);
    assert_eq!(fresh.strikes, 1, "a clean spell starts again");
    let mut last = exclusion::strike(None, 0);
    for _ in 0..8 {
        last = exclusion::strike(Some(last), last.until);
    }
    assert_eq!(last.until - last.from, exclusion::MAX_EXCLUSION_EPOCHS);
}

/// A session that stalled through an epoch below its quorum, whose present
/// members reach quorum without its absent ones, has those excluded and is
/// fenced early at the next epoch's first pass; its successor seats the
/// present members, and the excluded are seated again once the exclusion
/// ends. Not before the exclusion frame, nor at a later pass of the epoch.
#[test]
fn absent_members_of_a_stalled_session_are_excluded_and_it_is_fenced_early() {
    let _gates = Gates::on();
    let shard = Shard::new(7);
    let b = boundary();
    shard.mark(FIRST, &[0, 1, 2, 3]);
    set_presence_exclusion_frame_for_thread(Some(b + 1));
    assert!(
        shard.evaluate(b, &shard.session.members).is_empty(),
        "not before the exclusion frame"
    );
    set_presence_exclusion_frame_for_thread(Some(0));
    assert!(
        shard
            .evaluate(b + schedule::SESSION_PASS_FRAMES, &shard.session.members)
            .is_empty(),
        "only at the epoch's first pass"
    );
    let (present, absent) = (shard.members(0..4), shard.members(4..7));
    let (decisions, fenced) = shard.pass(b, &shard.signers);
    let first = Exclusion {
        strikes: 1,
        from: FIRST + 1,
        until: FIRST + 2,
    };
    assert_eq!(
        decisions,
        vec![exclusion::Decision {
            filter: shard.filter.clone(),
            session: shard.id(),
            committee: present.clone(),
            excluded: absent.clone(),
            strikes: vec![first; 3],
        }]
    );
    assert_eq!(fenced, 1);
    for member in &absent {
        assert_eq!(
            shard.excluded(member),
            Some(Exclusion {
                strikes: 1,
                from: FIRST + 1,
                until: FIRST + 2
            })
        );
    }
    for member in &present {
        assert_eq!(shard.excluded(member), None);
    }
    assert!(is_fenced(&shard.state, &shard.id()).unwrap());
    assert_eq!(
        schedule::fence_frame(&shard.state, &shard.id()).unwrap(),
        Some(b),
        "dated at the early fence"
    );
    let successor = head(&shard.state, &shard.filter).unwrap().unwrap();
    assert_eq!(
        (successor.generation, successor.members.clone()),
        (2, present.clone())
    );
    assert_eq!(
        status(&shard.state, &successor.id().unwrap()).unwrap(),
        Status::Active
    );
    let everyone = shard.session.members.clone();
    assert_eq!(
        exclusion::seated(&shard.state, b + 8, &shard.filter, everyone.clone()).unwrap(),
        present
    );
    assert_eq!(
        exclusion::seated(
            &shard.state,
            epoch_start(FIRST + 2),
            &shard.filter,
            everyone.clone()
        )
        .unwrap(),
        everyone,
        "seated again once the exclusion ends"
    );
    set_presence_exclusion_frame_for_thread(Some(u64::MAX));
    assert_eq!(
        exclusion::seated(&shard.state, b + 8, &shard.filter, everyone.clone()).unwrap(),
        everyone,
        "nothing is left out before the exclusion frame"
    );
}

/// A session closing for a membership change it cannot seal is fenced early
/// too; its successor seats the eligible provers less the excluded, not the
/// committee its request named. An eligible prover that was not a member is
/// seated but not counted present.
#[test]
fn a_closing_session_is_fenced_early_with_its_present_members_and_new_eligibility() {
    let _gates = Gates::on();
    let shard = Shard::new(7);
    let joiner = quil_crypto::FalconSigner::generate();
    let mut eligible = shard
        .signers
        .iter()
        .map(|signer| {
            quil_crypto::FalconSigner::from_bytes(signer.private_key(), signer.public_key())
        })
        .collect::<Vec<_>>();
    eligible.push(quil_crypto::FalconSigner::from_bytes(
        joiner.private_key(),
        joiner.public_key(),
    ));
    shard.mark(FIRST, &[0, 1, 2, 3]);
    let requested = epoch_start(FIRST) + schedule::SESSION_PASS_FRAMES;
    let keys = private_keys(&eligible);
    let scan = scan_of(&[(shard.filter.as_slice(), keys.as_slice())]);
    assert_eq!(
        schedule::reconcile_membership(
            &shard.state,
            requested,
            &policy(),
            &[shard.filter.clone()],
            &scan
        )
        .unwrap(),
        1
    );
    commit(&shard.state, requested);
    assert!(matches!(
        status(&shard.state, &shard.id()).unwrap(),
        Status::Sealing(_)
    ));
    let (decisions, fenced) = shard.pass(boundary(), &eligible);
    let mut committee = shard.members(0..4);
    committee.push(joiner.public_key().to_vec());
    committee.sort();
    assert_eq!(decisions.len(), 1);
    assert_eq!(
        (
            decisions[0].committee.clone(),
            decisions[0].excluded.clone()
        ),
        (committee.clone(), shard.members(4..7))
    );
    assert_eq!(fenced, 1);
    let successor = head(&shard.state, &shard.filter).unwrap().unwrap();
    assert_eq!((successor.generation, successor.members), (2, committee));
}

/// Below quorum of the committee without the absent members, or below the
/// consensus minimum, nothing is excluded and nothing is fenced early: the
/// session waits for its timeout, as without presence records.
#[test]
fn nothing_changes_when_exclusion_would_not_unlock_quorum() {
    let _gates = Gates::on();
    // Four present of seven, but three new eligible provers would make the
    // committee seven again, whose quorum (5) the four do not reach.
    let shard = Shard::new(7);
    shard.mark(FIRST, &[0, 1, 2, 3]);
    let mut eligible = shard
        .signers
        .iter()
        .map(|signer| {
            quil_crypto::FalconSigner::from_bytes(signer.private_key(), signer.public_key())
        })
        .collect::<Vec<_>>();
    eligible.extend((0..3).map(|_| quil_crypto::FalconSigner::generate()));
    let (decisions, fenced) = shard.pass(boundary(), &eligible);
    assert!(decisions.is_empty());
    assert_eq!(fenced, 0);
    for member in &shard.session.members {
        assert_eq!(shard.excluded(member), None);
    }
    assert_eq!(
        head(&shard.state, &shard.filter).unwrap().unwrap(),
        shard.session,
        "no early fence"
    );
    assert!(
        matches!(
            status(&shard.state, &shard.id()).unwrap(),
            Status::Sealing(_)
        ),
        "the ordinary successor request"
    );
    assert_eq!(
        schedule::fence_frame(&shard.state, &shard.id()).unwrap(),
        Some(schedule::fence_due_frame(boundary())),
        "fenced at its timeout"
    );
    // Three present of five: without the two absent, three members, below
    // the consensus minimum.
    let small = Shard::new(5);
    small.mark(FIRST, &[0, 1, 2]);
    let (decisions, fenced) = small.pass(boundary(), &small.signers);
    assert!(decisions.is_empty());
    assert_eq!(fenced, 0);
    assert_eq!(small.excluded(&small.session.members[4]), None);
    assert_eq!(
        status(&small.state, &small.id()).unwrap(),
        Status::Active,
        "the committee is unchanged"
    );
}

/// Only a session whose stall absence explains is judged: one with a
/// presence record, a tip that stood still through the epoch, present
/// members below its quorum, eligible provers, and not closing for a split
/// or merge.
#[test]
fn only_a_session_stalled_by_absence_is_judged() {
    let _gates = Gates::on();
    let b = boundary();
    // No presence record: missing reports exclude no one.
    let unreported = Shard::new(7);
    assert!(unreported
        .evaluate(b, &unreported.session.members)
        .is_empty());
    // Present members exceed the session's quorum (5 of 7).
    let quorate = Shard::new(7);
    quorate.mark(FIRST, &[0, 1, 2, 3]);
    quorate.protect(FIRST, &[3, 4, 5]);
    assert!(quorate.evaluate(b, &quorate.session.members).is_empty());
    // The tip advanced during the epoch.
    let advanced = Shard::new(7);
    advanced.mark(FIRST, &[0, 1, 2, 3]);
    record_session_tip(
        &advanced.state,
        epoch_start(FIRST) + 20,
        &advanced.id(),
        &tip(3, 4, [0x33; 32]),
    )
    .unwrap();
    commit(&advanced.state, epoch_start(FIRST) + 20);
    assert!(advanced.evaluate(b, &advanced.session.members).is_empty());
    // Nobody is eligible.
    let deserted = Shard::new(7);
    deserted.mark(FIRST, &[0, 1, 2, 3]);
    assert!(deserted.evaluate(b, &[]).is_empty());
    // Closing for a split.
    let split = Shard::new(7);
    split.mark(FIRST, &[0, 1, 2, 3]);
    let (left, right) = (
        [split.filter.clone(), vec![0, 1, 0]].concat(),
        [split.filter.clone(), vec![0, 1, 128]].concat(),
    );
    schedule(
        &split.state,
        epoch_start(FIRST) + 8,
        vec![split.filter.clone()],
        vec![
            DesiredCommittee {
                filter: left,
                members: split.members(0..4),
            },
            DesiredCommittee {
                filter: right,
                members: split.members(4..7),
            },
        ],
    )
    .unwrap();
    commit(&split.state, epoch_start(FIRST) + 8);
    assert!(split.evaluate(b, &split.session.members).is_empty());
    for shard in [&unreported, &quorate, &advanced, &deserted, &split] {
        for member in &shard.session.members {
            assert_eq!(shard.excluded(member), None);
        }
    }
    // The same stall that absence explains is judged.
    let stalled = Shard::new(7);
    stalled.mark(FIRST, &[0, 1, 2, 3]);
    assert_eq!(stalled.evaluate(b, &stalled.session.members).len(), 1);
}

/// A member struck again within the relapse window gets twice the previous
/// exclusion; one already excluded is not struck twice.
#[test]
fn a_relapse_doubles_the_exclusion() {
    let _gates = Gates::on();
    let shard = Shard::new(7);
    let b = boundary();
    shard.mark(FIRST, &[0, 1, 2, 3]);
    let (relapsed, excluded) = (
        shard.session.members[4].clone(),
        shard.session.members[5].clone(),
    );
    exclusion::set_exclusion(
        &shard.state,
        b,
        &shard.filter,
        &relapsed,
        &Exclusion {
            strikes: 1,
            from: FIRST - 1,
            until: FIRST,
        },
    )
    .unwrap();
    exclusion::set_exclusion(
        &shard.state,
        b,
        &shard.filter,
        &excluded,
        &Exclusion {
            strikes: 2,
            from: FIRST,
            until: FIRST + 2,
        },
    )
    .unwrap();
    commit(&shard.state, b);
    let decisions = shard.evaluate(b, &shard.session.members);
    assert_eq!(decisions.len(), 1);
    assert_eq!(
        decisions[0].excluded,
        vec![relapsed.clone(), shard.session.members[6].clone()]
    );
    assert_eq!(
        decisions[0].strikes,
        vec![
            Exclusion {
                strikes: 2,
                from: FIRST + 1,
                until: FIRST + 3
            },
            Exclusion {
                strikes: 1,
                from: FIRST + 1,
                until: FIRST + 2
            },
        ]
    );
    assert_eq!(
        schedule::fence_absent(&shard.state, b, &decisions).unwrap(),
        1
    );
    assert_eq!(
        shard.excluded(&relapsed),
        Some(Exclusion {
            strikes: 2,
            from: FIRST + 1,
            until: FIRST + 3
        })
    );
    assert_eq!(
        shard.excluded(&excluded),
        Some(Exclusion {
            strikes: 2,
            from: FIRST,
            until: FIRST + 2
        }),
        "unchanged"
    );
    assert_eq!(
        shard.excluded(&shard.session.members[6]),
        Some(Exclusion {
            strikes: 1,
            from: FIRST + 1,
            until: FIRST + 2
        })
    );
}

/// Exclusions that would leave fewer than the consensus minimum are
/// suspended rather than seat too small a committee.
#[test]
fn exclusions_never_seat_fewer_than_the_consensus_minimum() {
    let _gates = Gates::on();
    let shard = Shard::new(5);
    let everyone = shard.session.members.clone();
    let frame = epoch_start(FIRST) + 8;
    let exclude = |index: usize| {
        exclusion::set_exclusion(
            &shard.state,
            frame,
            &shard.filter,
            &everyone[index],
            &Exclusion {
                strikes: 1,
                from: FIRST,
                until: FIRST + 1,
            },
        )
        .unwrap();
    };
    exclude(4);
    assert_eq!(
        exclusion::seated(&shard.state, frame, &shard.filter, everyone.clone()).unwrap(),
        everyone[..4].to_vec()
    );
    exclude(3);
    assert_eq!(
        exclusion::seated(&shard.state, frame, &shard.filter, everyone.clone()).unwrap(),
        everyone,
        "three would remain: suspended"
    );
}

/// The way back: a claim signed by an excluded member's key over a recent
/// GLOBAL frame's beacon ends its exclusion at the next boundary and keeps
/// its strikes, so a relapse doubles the next exclusion. Claims are refused
/// before the exclusion frame, for a member with no exclusion to end, with
/// an anchor outside the inclusion epoch, or under another key.
#[test]
fn a_presence_claim_ends_an_exclusion_at_the_next_boundary() {
    let _gates = Gates::on();
    let shard = Shard::new(7);
    let epoch = FIRST + 1;
    let frame = epoch_start(epoch) + 30;
    let anchor = frame - 10;
    let output = vec![0x5a; 516];
    let outputs = |_: u64| -> Result<Vec<u8>> { Ok(output.clone()) };
    let member = shard.session.members[4].clone();
    let claim = |signer: &quil_crypto::FalconSigner, anchor: u64| exclusion::PresenceClaim {
        filter: shard.filter.clone(),
        member: member.clone(),
        anchor,
        signature: signer
            .sign_with_domain(
                &exclusion::claim_message(&shard.filter, anchor, &output).unwrap(),
                exclusion::CLAIM_DOMAIN,
            )
            .unwrap(),
    };
    let valid = claim(shard.signer_of(&member), anchor);
    let bytes = valid.to_canonical_bytes().unwrap();
    assert_eq!(&bytes[..4], &TYPE_PRESENCE_REPORT.to_be_bytes());
    assert_eq!(
        exclusion::PresenceClaim::from_canonical_bytes(&bytes).unwrap(),
        valid
    );
    assert_eq!(
        presence::PresenceOp::from_canonical_bytes(&bytes).unwrap(),
        presence::PresenceOp::Claim(valid.clone())
    );
    for n in 0..bytes.len() {
        assert!(presence::check_encoding(&bytes[..n], None).is_err());
    }
    assert!(
        presence::PresenceReport::from_canonical_bytes(&bytes).is_err(),
        "not a report"
    );
    refused_for(
        exclusion::verify_claim(&shard.state, frame, &valid, outputs),
        "no exclusion",
    );
    exclusion::set_exclusion(
        &shard.state,
        frame,
        &shard.filter,
        &member,
        &Exclusion {
            strikes: 1,
            from: epoch,
            until: epoch + 1,
        },
    )
    .unwrap();
    refused_for(
        exclusion::verify_claim(&shard.state, frame, &valid, outputs),
        "no exclusion",
    );
    exclusion::set_exclusion(
        &shard.state,
        frame,
        &shard.filter,
        &member,
        &Exclusion {
            strikes: 3,
            from: epoch,
            until: epoch + 4,
        },
    )
    .unwrap();
    commit(&shard.state, frame);
    let bare = crate::global_intrinsic::intrinsic::GlobalIntrinsic::new(Arc::new(
        crate::testing::NoopKeyManager,
    ));
    set_presence_exclusion_frame_for_thread(Some(frame + 1));
    refused_for(
        exclusion::verify_claim(&shard.state, frame, &valid, outputs),
        "presence exclusion frame",
    );
    assert!(
        matches!(
            bare.validate(frame, &bytes, None, None),
            Err(QuilError::InvalidArgument(_))
        ),
        "refused before any state is read, as an older build refuses it"
    );
    set_presence_exclusion_frame_for_thread(Some(0));
    assert!(matches!(
        bare.validate(frame, &bytes, None, None),
        Err(QuilError::ExecutionUnavailable(_))
    ));
    refused_for(
        exclusion::verify_claim(
            &shard.state,
            frame,
            &claim(shard.signer_of(&member), epoch_start(epoch) - 1),
            outputs,
        ),
        "inclusion epoch",
    );
    refused_for(
        exclusion::verify_claim(
            &shard.state,
            frame,
            &claim(shard.signer_of(&member), frame),
            outputs,
        ),
        "inclusion epoch",
    );
    let other = shard.signer_of(&shard.session.members[0]);
    refused_for(
        exclusion::verify_claim(&shard.state, frame, &claim(other, anchor), outputs),
        "signature",
    );
    let elsewhere = |_: u64| -> Result<Vec<u8>> { Ok(vec![0x5b; 516]) };
    refused_for(
        exclusion::verify_claim(&shard.state, frame, &valid, elsewhere),
        "signature",
    );
    exclusion::apply_claim(&shard.state, frame, &valid, outputs).unwrap();
    assert_eq!(
        shard.excluded(&member),
        Some(Exclusion {
            strikes: 3,
            from: epoch,
            until: epoch + 1
        })
    );
    refused_for(
        exclusion::apply_claim(&shard.state, frame + 1, &valid, outputs),
        "no exclusion",
    );
    let everyone = shard.session.members.clone();
    assert!(
        !exclusion::seated(&shard.state, frame, &shard.filter, everyone.clone())
            .unwrap()
            .contains(&member)
    );
    assert_eq!(
        exclusion::seated(
            &shard.state,
            epoch_start(epoch + 1),
            &shard.filter,
            everyone.clone()
        )
        .unwrap(),
        everyone
    );
    assert_eq!(
        exclusion::strike(shard.excluded(&member), epoch + 1),
        Exclusion {
            strikes: 4,
            from: epoch + 1,
            until: epoch + 9
        },
        "a relapse doubles the next exclusion"
    );
}

/// The stalls seen on mainnet: no member notarizes (no proposal they accept
/// reaches them), present members only nullify, and the absent send
/// nothing. Sixteen of 23 nullify, seven are silent: their nullifies are
/// reported and recorded as protection (no credit), and the next epoch's
/// first pass excludes the seven and fences the session early, its
/// successor seating the sixteen. Nullify reports are refused before the
/// exclusion frame, as an older build refuses them, and they keep their own
/// codec version.
#[test]
fn a_stall_of_nullifies_alone_excludes_the_silent_members_and_fences_early() {
    let _gates = Gates::on();
    let shard = Shard::new(23);
    let frame = epoch_start(FIRST) + 40;
    let report = shard.nullify_report(
        (0..16)
            .map(|index| shard.nullify_by(&shard.session, 1, 1, index))
            .collect(),
    );
    let bytes = report.to_canonical_bytes().unwrap();
    assert_eq!(bytes[4], presence::VERSION_NULLIFY);
    assert_eq!(
        presence::PresenceReport::from_canonical_bytes(&bytes).unwrap(),
        report
    );
    for n in 0..bytes.len() {
        assert!(presence::PresenceReport::from_canonical_bytes(&bytes[..n]).is_err());
    }
    let mut empty =
        bytes[..bytes.len() - 16 * (8 + 4 + quil_crypto::FALCON_SIGNATURE_LEN) - 4].to_vec();
    empty.extend_from_slice(&0u32.to_be_bytes());
    assert!(
        presence::PresenceReport::from_canonical_bytes(&empty).is_err(),
        "version 3 carries a nullify"
    );
    let outputs = |_: u64| -> Result<Vec<u8>> { panic!("a nullify report reads no anchor") };
    set_presence_exclusion_frame_for_thread(Some(frame + 1));
    refused_for(
        presence::verify(&shard.state, frame, &report, outputs),
        "presence exclusion frame",
    );
    let bare = crate::global_intrinsic::intrinsic::GlobalIntrinsic::new(Arc::new(
        crate::testing::NoopKeyManager,
    ));
    assert!(matches!(
        bare.validate(frame, &bytes, None, None),
        Err(QuilError::InvalidArgument(_))
    ));
    set_presence_exclusion_frame_for_thread(Some(0));
    let applied = presence::apply(&shard.state, frame, &report, outputs).unwrap();
    assert_eq!(
        (applied.marked, applied.credited, applied.protected),
        (0, 0, 16),
        "protection, never credit"
    );
    let epoch = quil_types::consensus::epoch_for_frame(frame);
    assert_eq!(
        presence::present(&shard.state, &shard.session, epoch).unwrap(),
        None
    );
    let protected = presence::protected(&shard.state, &shard.session, epoch)
        .unwrap()
        .unwrap();
    assert_eq!(protected.iter().filter(|&&mark| mark).count(), 16);
    refused_for(
        presence::apply(&shard.state, frame + 1, &report, outputs),
        "marks no member",
    );
    commit(&shard.state, frame);
    let (silent, nullifying) = (shard.members(16..23), shard.members(0..16));
    let (decisions, fenced) = shard.pass(boundary(), &shard.signers);
    assert_eq!(decisions.len(), 1);
    assert_eq!(
        (
            decisions[0].committee.clone(),
            decisions[0].excluded.clone()
        ),
        (nullifying.clone(), silent.clone())
    );
    assert_eq!(fenced, 1);
    let successor = head(&shard.state, &shard.filter).unwrap().unwrap();
    assert_eq!((successor.generation, successor.members), (2, nullifying));
    for member in &silent {
        assert_eq!(
            shard.excluded(member).map(|excluded| excluded.strikes),
            Some(1)
        );
    }
}

/// A nullify signed under another session's namespace, or for a round of
/// another generation (one signed ahead for a successor), proves nothing of
/// this session: its report is refused, and its signer stays absent.
#[test]
fn a_foreign_or_presigned_nullify_does_not_protect() {
    let _gates = Gates::on();
    let shard = Shard::new(7);
    let frame = epoch_start(FIRST) + 40;
    let outputs = |_: u64| -> Result<Vec<u8>> { panic!("a nullify report reads no anchor") };
    let foreign = Session {
        filter: vec![0x7f; 32],
        ..shard.session.clone()
    };
    let generation = shard.session.generation;
    refused_for(
        presence::apply(
            &shard.state,
            frame,
            &shard.nullify_report(vec![shard.nullify_by(&foreign, generation, 1, 4)]),
            outputs,
        ),
        "nullify",
    );
    refused_for(
        presence::apply(
            &shard.state,
            frame,
            &shard.nullify_report(vec![shard.nullify_by(&shard.session, generation + 1, 1, 5)]),
            outputs,
        ),
        "nullify",
    );
    let mut forged = shard.nullify_by(&shard.session, generation, 1, 6);
    forged.signature[20] ^= 1;
    refused_for(
        presence::apply(
            &shard.state,
            frame,
            &shard.nullify_report(vec![forged]),
            outputs,
        ),
        "nullify",
    );
    let epoch = quil_types::consensus::epoch_for_frame(frame);
    assert_eq!(
        presence::protected(&shard.state, &shard.session, epoch).unwrap(),
        None
    );
    let honest = shard.nullify_report(
        (0..4)
            .map(|index| shard.nullify_by(&shard.session, generation, 2, index))
            .collect(),
    );
    presence::apply(&shard.state, frame, &honest, outputs).unwrap();
    commit(&shard.state, frame);
    let (decisions, _) = shard.pass(boundary(), &shard.signers);
    assert_eq!(decisions.len(), 1);
    assert_eq!(
        decisions[0].excluded,
        shard.members(4..7),
        "the refused signers stay absent"
    );
}

/// One reporter's partial view decides nothing: the present members must be
/// a strict majority of the session's. Four of 23 reported present (a
/// submitter carrying only its friends', or seeing only them) exclude
/// nobody; fifteen of 23, one short of the quorum of 16, exclude the eight
/// others.
#[test]
fn only_a_majority_of_present_members_excludes_the_rest() {
    let _gates = Gates::on();
    let minority = Shard::new(23);
    minority.protect(FIRST, &[0, 1, 2, 3]);
    assert!(minority
        .evaluate(boundary(), &minority.session.members)
        .is_empty());
    let (decisions, fenced) = minority.pass(boundary(), &minority.signers);
    assert!(decisions.is_empty());
    assert_eq!(fenced, 0);
    assert!(minority
        .session
        .members
        .iter()
        .all(|member| minority.excluded(member).is_none()));
    let short = Shard::new(23);
    short.protect(FIRST, &(0..15).collect::<Vec<_>>());
    let (decisions, fenced) = short.pass(boundary(), &short.signers);
    assert_eq!(fenced, 1);
    assert_eq!(
        (
            decisions[0].committee.clone(),
            decisions[0].excluded.clone()
        ),
        (short.members(0..15), short.members(15..23))
    );
    assert_eq!(
        head(&short.state, &short.filter).unwrap().unwrap().members,
        short.members(0..15)
    );
}

/// No early fence without an exclusion: a stalled session whose only
/// missing member left before the epoch is left to the membership pass; one
/// that left during the epoch owed it duty, and is struck with a fence.
#[test]
fn a_missing_member_is_struck_only_if_it_left_during_the_epoch() {
    let _gates = Gates::on();
    let shard = Shard::new(5);
    shard.mark(FIRST, &[0, 1, 2, 3]);
    let left = |leave: u64, confirm: u64| {
        let mut scan = shard.scan(&shard.session.members);
        shard.set(&mut scan, 4, |alloc| {
            alloc.status = ProverStatus::Leaving;
            alloc.leave_frame_number = leave;
            alloc.leave_confirm_frame_number = confirm;
        });
        scan
    };
    let p = epoch_start(FIRST);
    let before = left(p - 900, p - 500);
    let during = left(p - 100, p + 400);
    for scan in [&before, &during] {
        assert_eq!(
            schedule::desired_members(scan, &shard.filter, boundary()),
            shard.members(0..4),
            "gone at the boundary either way"
        );
    }
    assert!(shard.judge(boundary(), &before).is_empty());
    let eligible: Vec<quil_crypto::FalconSigner> = shard
        .members(0..4)
        .iter()
        .map(|member| {
            let signer = shard.signer_of(member);
            quil_crypto::FalconSigner::from_bytes(signer.private_key(), signer.public_key())
        })
        .collect();
    // Struck only if its seat ended during the epoch.
    let decisions = shard.judge(boundary(), &during);
    assert_eq!(decisions.len(), 1, "it left during the epoch");
    assert_eq!(
        (&decisions[0].excluded, &decisions[0].committee),
        (&shard.members(4..5), &shard.members(0..4))
    );
    let (decisions, fenced) = shard.pass(boundary(), &eligible);
    assert!(decisions.is_empty());
    assert_eq!(fenced, 0);
    assert_eq!(
        head(&shard.state, &shard.filter).unwrap().unwrap(),
        shard.session,
        "not fenced early"
    );
    assert!(
        matches!(
            status(&shard.state, &shard.id()).unwrap(),
            Status::Sealing(_)
        ),
        "the ordinary successor request"
    );
}

/// Strikes are written only with the early fence: evaluating writes
/// nothing, and a decision whose fence fails, or whose session has moved
/// on, leaves no exclusion and no request behind.
#[test]
fn strikes_are_written_only_with_the_early_fence() {
    let _gates = Gates::on();
    let shard = Shard::new(7);
    shard.mark(FIRST, &[0, 1, 2, 3]);
    let decisions = shard.evaluate(boundary(), &shard.session.members);
    assert_eq!(decisions.len(), 1);
    assert!(
        shard
            .session
            .members
            .iter()
            .all(|member| shard.excluded(member).is_none()),
        "evaluation writes nothing"
    );
    // A committee no session can seat: the fence is undone whole.
    let mut broken = decisions[0].clone();
    broken.committee = vec![vec![7; 5]];
    let before = shard.state.changeset_len();
    assert_eq!(
        schedule::fence_absent(&shard.state, boundary(), &[broken]).unwrap(),
        0
    );
    assert_eq!(shard.state.changeset_len(), before);
    assert_eq!(status(&shard.state, &shard.id()).unwrap(), Status::Active);
    assert!(shard
        .session
        .members
        .iter()
        .all(|member| shard.excluded(member).is_none()));
    // Fenced: the strikes are written with it.
    assert_eq!(
        schedule::fence_absent(&shard.state, boundary(), &decisions).unwrap(),
        1
    );
    let struck = Exclusion {
        strikes: 1,
        from: FIRST + 1,
        until: FIRST + 2,
    };
    for member in &shard.members(4..7) {
        assert_eq!(shard.excluded(member), Some(struck));
    }
    // A decision for a session that has moved on writes nothing.
    let mut stale = decisions[0].clone();
    stale.strikes = vec![
        Exclusion {
            strikes: 5,
            from: FIRST + 1,
            until: FIRST + 17
        };
        3
    ];
    assert_eq!(
        schedule::fence_absent(&shard.state, boundary(), &[stale]).unwrap(),
        0
    );
    for member in &shard.members(4..7) {
        assert_eq!(shard.excluded(member), Some(struck));
    }
}

/// A nullify stays valid for its session's life, so one recorded in an
/// earlier epoch cannot protect anyone again: a later epoch's nullifies
/// must name a higher view than any recorded before it.
#[test]
fn a_replayed_nullify_does_not_protect_in_a_later_epoch() {
    let _gates = Gates::on();
    let shard = Shard::new(7);
    let generation = shard.session.generation;
    let outputs = |_: u64| -> Result<Vec<u8>> { panic!("a nullify report reads no anchor") };
    let first = epoch_start(FIRST) + 40;
    let report = shard.nullify_report(
        (0..4)
            .map(|index| shard.nullify_by(&shard.session, generation, 1, index))
            .collect(),
    );
    presence::apply(&shard.state, first, &report, outputs).unwrap();
    assert_eq!(
        presence::nullify_floor(&shard.state, &shard.session, FIRST).unwrap(),
        0
    );
    commit(&shard.state, first);
    let later = epoch_start(FIRST + 1) + 40;
    assert_eq!(
        presence::nullify_floor(&shard.state, &shard.session, FIRST + 1).unwrap(),
        1
    );
    refused_for(
        presence::apply(&shard.state, later, &report, outputs),
        "earlier epochs",
    );
    let unseen = shard.nullify_report(vec![shard.nullify_by(&shard.session, generation, 1, 5)]);
    refused_for(
        presence::apply(&shard.state, later, &unseen, outputs),
        "earlier epochs",
    );
    let fresh = shard.nullify_report(
        (0..4)
            .map(|index| shard.nullify_by(&shard.session, generation, 2, index))
            .collect(),
    );
    assert_eq!(
        presence::apply(&shard.state, later, &fresh, outputs)
            .unwrap()
            .protected,
        4
    );
    assert_eq!(
        presence::nullify_floor(&shard.state, &shard.session, FIRST + 1).unwrap(),
        1,
        "the floor holds within the epoch"
    );
    assert_eq!(
        presence::nullify_floor(&shard.state, &shard.session, FIRST + 2).unwrap(),
        2
    );
}

/// A shard that a pending split or merge reserves as a target is not
/// fenced early: another session there would make that change's activation
/// fail for good. Nobody is excluded.
#[test]
fn a_shard_reserved_by_a_pending_split_or_merge_is_not_fenced_early() {
    let _gates = Gates::on();
    let shard = Shard::new(7);
    shard.mark(FIRST, &[0, 1, 2, 3]);
    let pending = DesiredCommittee {
        filter: shard.filter.clone(),
        members: shard.session.members.clone(),
    };
    schedule::reserve(
        &shard.state,
        epoch_start(FIRST) + 8,
        &[pending],
        &[0x55; 32],
    )
    .unwrap();
    let decisions = shard.evaluate(boundary(), &shard.session.members);
    assert_eq!(decisions.len(), 1);
    assert_eq!(
        schedule::fence_absent(&shard.state, boundary(), &decisions).unwrap(),
        0
    );
    assert_eq!(status(&shard.state, &shard.id()).unwrap(), Status::Active);
    assert!(shard
        .session
        .members
        .iter()
        .all(|member| shard.excluded(member).is_none()));
}

/// The exclusion rule's quorum is commonware's own N3f1 quorum.
#[test]
fn the_exclusion_quorum_is_n3f1() {
    use quil_cw_consensus::_utils::Faults as _;
    for members in 1..=64u32 {
        assert_eq!(
            exclusion::quorum(members as usize),
            N3f1::quorum(members) as usize,
            "{members} members"
        );
    }
}

/// A gate that opens inside an epoch: until then nullifies or all reports
/// were refused, or none was recorded, so the first boundary judges no one; the first
/// epoch reported in full is judged.
#[test]
fn an_epoch_the_gate_opened_in_is_not_judged() {
    let _gates = Gates::on();
    let shard = Shard::new(7);
    shard.mark(FIRST, &[0, 1, 2, 3]);
    set_presence_exclusion_frame_for_thread(Some(epoch_start(FIRST) + 300));
    assert!(
        shard
            .evaluate(boundary(), &shard.session.members)
            .is_empty(),
        "an epoch reported in part was judged"
    );
    set_presence_exclusion_frame_for_thread(Some(epoch_start(FIRST)));
    assert_eq!(
        shard
            .evaluate(boundary(), &shard.session.members)
            .iter()
            .map(|decision| decision.excluded.clone())
            .collect::<Vec<_>>(),
        vec![shard.members(4..7)],
        "open from the epoch's first frame, the epoch is judged"
    );
    set_presence_credit_frame_for_thread(Some(epoch_start(FIRST) + 300));
    assert!(
        shard
            .evaluate(boundary(), &shard.session.members)
            .is_empty(),
        "an epoch recorded in part was judged"
    );
    set_presence_credit_frame_for_thread(Some(0));
    set_presence_report_frame_for_thread(Some(epoch_start(FIRST) + 300));
    assert!(
        shard
            .evaluate(boundary(), &shard.session.members)
            .is_empty(),
        "an epoch whose reports were refused in part was judged"
    );
    set_presence_report_frame_for_thread(Some(epoch_start(FIRST)));
    assert_eq!(
        shard.evaluate(boundary(), &shard.session.members).len(),
        1,
        "reported from the epoch's first frame, the epoch is judged"
    );
}

/// An honest boundary is left alone: every member voted, or those without a
/// mark owed the epoch nothing.
#[test]
fn an_honest_boundary_is_not_judged() {
    let _gates = Gates::on();
    let full = Shard::new(7);
    full.mark(FIRST, &[0, 1, 2, 3, 4, 5, 6]);
    let (decisions, fenced) = full.pass(boundary(), &full.signers);
    assert!(decisions.is_empty());
    assert_eq!(fenced, 0);
    assert_eq!(
        head(&full.state, &full.filter).unwrap().unwrap(),
        full.session
    );
    assert_eq!(status(&full.state, &full.id()).unwrap(), Status::Active);
    // One paused before the epoch, one gone before it; five of seven voted.
    let exits = Shard::new(7);
    exits.mark(FIRST, &[0, 1, 2, 3, 4]);
    let first = epoch_start(FIRST);
    let mut scan = exits.scan(&exits.session.members);
    exits.set(&mut scan, 5, |alloc| {
        alloc.status = ProverStatus::Paused;
        alloc.pause_frame_number = first - 50;
    });
    exits.set(&mut scan, 6, |alloc| {
        alloc.status = ProverStatus::Leaving;
        alloc.leave_frame_number = first - 900;
        alloc.leave_confirm_frame_number = first - 500;
    });
    assert!(
        exits.judge(boundary(), &scan).is_empty(),
        "members that owed nothing were judged"
    );
}

/// Who a stalled session's unmarked member is held liable by: its committed
/// allocation. Beside member 5, an ordinary absentee, member 6's allocation
/// takes each state in turn: liable, it is struck and left out, whether or
/// not it is still eligible; else it is not struck, and is seated if it is
/// eligible again. Judged again with the leaver currency frame inside the
/// epoch: at its first frame every leaver still on notice was seated, lapsed
/// or not, but no lapsed member that left only later.
#[test]
fn an_unmarked_member_is_judged_by_the_duty_it_owed() {
    use crate::prover_registry::set_leaver_currency_frame_for_thread;
    struct Currency;
    impl Drop for Currency {
        fn drop(&mut self) {
            set_leaver_currency_frame_for_thread(None);
        }
    }
    let _gates = Gates::on();
    let _currency = Currency;
    set_leaver_currency_frame_for_thread(Some(0));
    let shard = Shard::new(7);
    shard.mark(FIRST, &[0, 1, 2, 3, 4]);
    let p = epoch_start(FIRST);
    type Row = (
        &'static str,
        bool,
        bool,
        Box<dyn Fn(&mut ProverAllocationInfo)>,
    );
    let row = |name, liable, seated, change: Box<dyn Fn(&mut ProverAllocationInfo)>| -> Row {
        (name, liable, seated, change)
    };
    let rows: Vec<Row> = vec![
        row(
            "active and current",
            true,
            false,
            Box::new(|a| a.epoch = FIRST + 1),
        ),
        row(
            "current for the epoch, lapsed after it",
            true,
            false,
            Box::new(|a| a.epoch = FIRST),
        ),
        row(
            "lapsed before the epoch",
            false,
            false,
            Box::new(|a| a.epoch = FIRST - 1),
        ),
        row(
            "paused before the epoch",
            false,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Paused;
                a.pause_frame_number = p - 1;
            }),
        ),
        row(
            "paused at its first frame",
            true,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Paused;
                a.pause_frame_number = p;
            }),
        ),
        row(
            "paused before the epoch, resumed in it",
            true,
            false,
            Box::new(move |a| {
                a.pause_frame_number = p - 10;
                a.resume_frame_number = p + 100;
            }),
        ),
        row(
            "paused before the epoch, resumed at its first frame",
            true,
            false,
            Box::new(move |a| {
                a.pause_frame_number = p - 10;
                a.resume_frame_number = p;
            }),
        ),
        row(
            "paused before the epoch, leaving in it",
            true,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Leaving;
                a.pause_frame_number = p - 10;
                a.leave_frame_number = p + 10;
                a.epoch = FIRST;
            }),
        ),
        row(
            "paused in the epoch",
            true,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Paused;
                a.pause_frame_number = p + 1;
            }),
        ),
        row(
            "serving its notice's last epoch",
            true,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Leaving;
                a.leave_frame_number = p - 100;
                a.leave_confirm_frame_number = p + 400;
                a.epoch = FIRST - 1;
            }),
        ),
        row(
            "leaving in the epoch",
            true,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Leaving;
                a.leave_frame_number = p + 10;
                a.epoch = FIRST;
            }),
        ),
        row(
            "leaving at its first frame",
            true,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Leaving;
                a.leave_frame_number = p;
                a.epoch = FIRST;
            }),
        ),
        row(
            "its leave refused in the epoch",
            true,
            false,
            Box::new(move |a| {
                a.leave_frame_number = p - 100;
                a.leave_reject_frame_number = p + 100;
                a.epoch = FIRST - 1;
            }),
        ),
        row(
            "its leave refused in the epoch, leaving again",
            true,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Leaving;
                a.leave_frame_number = p + 200;
                a.leave_reject_frame_number = p + 100;
                a.epoch = FIRST - 1;
            }),
        ),
        row(
            "lapsed when it left, refused in the epoch",
            false,
            false,
            Box::new(move |a| {
                a.leave_frame_number = p - 100;
                a.leave_reject_frame_number = p + 100;
                a.epoch = FIRST - 2;
            }),
        ),
        row(
            "lapsed before the epoch, left and refused in one frame of it",
            false,
            false,
            Box::new(move |a| {
                a.leave_frame_number = p + 100;
                a.leave_reject_frame_number = p + 100;
                a.epoch = FIRST - 1;
            }),
        ),
        row(
            "lapsed before the epoch, left and refused in one frame, then paused",
            false,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Paused;
                a.leave_frame_number = p + 100;
                a.leave_reject_frame_number = p + 100;
                a.pause_frame_number = p + 200;
                a.epoch = FIRST - 1;
            }),
        ),
        row(
            "current, left and refused in one frame of the epoch",
            true,
            false,
            Box::new(move |a| {
                a.leave_frame_number = p + 100;
                a.leave_reject_frame_number = p + 100;
                a.epoch = FIRST;
            }),
        ),
        row(
            "an earlier leave confirmed and refused in one frame, leaving in the epoch",
            true,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Leaving;
                a.leave_confirm_frame_number = p - 500;
                a.leave_reject_frame_number = p - 500;
                a.leave_frame_number = p + 10;
                a.epoch = FIRST;
            }),
        ),
        row(
            "departed by the epoch",
            false,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Leaving;
                a.leave_frame_number = p - 900;
                a.leave_confirm_frame_number = p - 500;
            }),
        ),
        row(
            "lapsed before the epoch, leaving in it",
            false,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Leaving;
                a.leave_frame_number = p + 10;
                a.epoch = FIRST - 1;
            }),
        ),
        row(
            "rejoined at its first frame",
            true,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Joining;
                a.join_frame_number = p;
                a.epoch = 0;
            }),
        ),
        // A member that departed before the epoch leaves this same record:
        // the rejoin overwrites the one that would tell them apart.
        row(
            "rejoined in the epoch",
            true,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Joining;
                a.join_frame_number = p + 5;
                a.epoch = 0;
            }),
        ),
        row(
            "rejoined before the epoch, seated after it",
            false,
            true,
            Box::new(move |a| {
                a.join_frame_number = p - 300;
                a.join_confirm_frame_number = p + 100;
                a.epoch = FIRST + 1;
            }),
        ),
        row(
            "rejoined before the epoch, confirmed and leaving in it",
            false,
            true,
            Box::new(move |a| {
                a.status = ProverStatus::Leaving;
                a.join_frame_number = p - 300;
                a.join_confirm_frame_number = p + 100;
                a.leave_frame_number = p + 200;
                a.epoch = FIRST + 1;
            }),
        ),
        row(
            "rejoined before the epoch, confirmed, left and refused, leaving again",
            false,
            true,
            Box::new(move |a| {
                a.status = ProverStatus::Leaving;
                a.join_frame_number = p - 300;
                a.join_confirm_frame_number = p + 100;
                a.leave_reject_frame_number = p + 100;
                a.leave_frame_number = p + 300;
                a.epoch = FIRST + 1;
            }),
        ),
        row(
            "rejoined before the epoch, confirmed at its first frame and paused",
            false,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Paused;
                a.join_frame_number = p - 300;
                a.join_confirm_frame_number = p;
                a.pause_frame_number = p + 200;
                a.epoch = FIRST + 1;
            }),
        ),
        row(
            "rejoined before the epoch, never confirmed",
            false,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Joining;
                a.join_frame_number = p - 300;
                a.epoch = 0;
            }),
        ),
        row(
            "confirmed in the epoch before, leaving in it",
            true,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Leaving;
                a.join_frame_number = p - 900;
                a.join_confirm_frame_number = p - 1;
                a.leave_frame_number = p + 200;
                a.epoch = FIRST;
            }),
        ),
        row(
            "refused a join made in the epoch",
            true,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Rejected;
                a.join_frame_number = p + 5;
                a.join_reject_frame_number = p + 400;
            }),
        ),
        row(
            "refused a join made before the epoch",
            false,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Rejected;
                a.join_frame_number = p - 300;
                a.join_reject_frame_number = p + 100;
            }),
        ),
        row(
            "kicked",
            false,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Rejected;
                a.join_frame_number = p + 5;
                a.kick_frame_number = p + 200;
            }),
        ),
        row(
            "moved to another shard",
            false,
            false,
            Box::new(move |a| {
                a.status = ProverStatus::Historic;
                a.join_frame_number = p + 5;
            }),
        ),
    ];
    let expect = |name: &str, liable: bool, seated: bool, scan: &CommittedProverScan| {
        let decisions = shard.judge(boundary(), scan);
        assert_eq!(decisions.len(), 1, "{name}: member 5 is absent");
        let absent = if liable { 5..7 } else { 5..6 };
        assert_eq!(
            decisions[0].excluded,
            shard.members(absent),
            "{name}: wrong members struck"
        );
        let mut committee = shard.members(0..5);
        committee.extend(seated.then(|| shard.session.members[6].clone()));
        assert_eq!(
            decisions[0].committee, committee,
            "{name}: wrong successor committee"
        );
    };
    for (name, liable, seated, change) in &rows {
        let mut scan = shard.scan(&shard.session.members);
        shard.set(&mut scan, 6, change);
        expect(name, *liable, *seated, &scan);
    }
    set_leaver_currency_frame_for_thread(Some(p + 1));
    for (name, liable, seated, change) in &rows {
        let mut scan = shard.scan(&shard.session.members);
        shard.set(&mut scan, 6, change);
        let liable = *liable || *name == "lapsed when it left, refused in the epoch";
        let name = format!("before the leaver currency frame, {name}");
        expect(&name, liable, *seated, &scan);
    }
    expect(
        "no allocation",
        false,
        false,
        &shard.scan(&shard.members(0..6)),
    );
}

/// GLOBAL's own maintenance pass over committed prover records and the local
/// shard grid ([`GlobalIntrinsic::apply_due_shard_changes`]).
struct Chain {
    _db: Arc<quil_store::RocksDb>,
    crdt: Arc<HypergraphCrdt>,
    intrinsic: GlobalIntrinsic,
    policy: Option<quil_types::consensus::CommitteeHandoffPolicy>,
}

impl Drop for Chain {
    fn drop(&mut self) {
        quil_types::consensus::set_committee_handoff_policy(self.policy);
    }
}

struct AcceptAll;
impl quil_types::crypto::KeyManager for AcceptAll {
    fn validate_signature(
        &self,
        _: quil_types::crypto::KeyType,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &[u8],
    ) -> Result<bool> {
        Ok(true)
    }
}

/// Prover `n`'s key. No test of a [`Chain`] signs with it, and a fixed key
/// gives a fixed state root.
fn chain_key(n: u8) -> Vec<u8> {
    vec![n; quil_crypto::FALCON_PUBLIC_KEY_LEN]
}

impl Chain {
    /// An empty GLOBAL state under `policy` after its flag day, whose shard
    /// grid has the root shards of `grid`.
    fn new(policy: quil_types::consensus::CommitteeHandoffPolicy, grid: &[[u8; 32]]) -> Self {
        let previous = quil_types::consensus::committee_handoff_policy();
        quil_types::consensus::set_committee_handoff_policy(Some(policy));
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let (_, state) = make_state(&db);
        let crdt = state.crdt().clone();
        let shards: Arc<dyn quil_types::store::ShardsStore> =
            Arc::new(quil_store::RocksShardsStore::new(db.inner()));
        let txn = quil_types::store::KvDb::new_batch(db.as_ref(), false).unwrap();
        for app in grid {
            let mut shard_key =
                quil_hypergraph::addressing::get_bloom_filter_indices(app, 256, 3).to_vec();
            shard_key.extend_from_slice(app);
            shards
                .put_app_shard(
                    txn.as_ref(),
                    &quil_types::store::ShardInfo {
                        shard_key,
                        prefix: vec![],
                        size: vec![],
                        data_shards: 0,
                        commitment: vec![],
                    },
                )
                .unwrap();
        }
        txn.commit().unwrap();
        let intrinsic = GlobalIntrinsic::new(Arc::new(AcceptAll))
            .with_shards_store(shards)
            .with_shards_db(db.clone())
            .with_hypergraph(crdt.clone());
        let chain = Self {
            _db: db,
            crdt,
            intrinsic,
            policy: previous,
        };
        let state = chain.state();
        super::super::record_flag_day(&state, 1).unwrap();
        chain.commit(&state, 1);
        chain
    }

    fn state(&self) -> HypergraphState {
        HypergraphState::new(self.crdt.clone())
    }

    /// Commit `state` as GLOBAL frame `frame`.
    fn commit(&self, state: &HypergraphState, frame: u64) {
        state.commit().unwrap();
        state.abort();
        self.crdt.commit(frame).unwrap();
    }

    /// The prover tree's committed phase roots. Read from the tree: a commit
    /// returns the roots of the shards it wrote, so none for a pass that
    /// wrote nothing.
    fn roots(&self) -> Vec<[u8; 32]> {
        (0..4)
            .map(|phase| {
                self.crdt
                    .current_forest_phase_root(&[0xff; 32], phase)
                    .unwrap()
            })
            .collect()
    }

    /// Write prover `n` with an Active allocation on `filter`, current for
    /// good, with `fields` set besides.
    fn seat(
        &self,
        state: &HypergraphState,
        frame: u64,
        n: u8,
        filter: &[u8],
        fields: &[(&str, u64)],
    ) {
        use super::super::super::materialize;
        use crate::global_schema::write_field;
        use crate::hypergraph_state::hyperedge_adds_discriminator;
        use crate::prover_registry::vertex_tree_to_blob;
        let class = "allocation:ProverAllocation";
        let adds = vertex_adds_discriminator().unwrap();
        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
        let key = chain_key(n);
        let address = materialize::prover_address_from_pubkey(&key).unwrap();
        let mut prover = materialize::create_prover_vertex_tree(&key, 5).unwrap();
        write_field(&mut prover, "prover:Prover", "Status", &[1]).unwrap();
        state
            .set(domain, &address, &adds, frame, vertex_tree_to_blob(&prover))
            .unwrap();
        let mut allocation =
            materialize::create_allocation_vertex_tree(&address, filter, 1).unwrap();
        write_field(&mut allocation, class, "Status", &[1]).unwrap();
        write_field(&mut allocation, class, "Epoch", &1_000_000u64.to_be_bytes()).unwrap();
        for (name, value) in fields {
            if *name == "Status" {
                write_field(&mut allocation, class, name, &[*value as u8]).unwrap();
            } else {
                write_field(&mut allocation, class, name, &value.to_be_bytes()).unwrap();
            }
        }
        let at = materialize::allocation_address(&key, filter).unwrap();
        state
            .set(domain, &at, &adds, frame, vertex_tree_to_blob(&allocation))
            .unwrap();
        let edge =
            materialize::build_prover_allocation_hyperedge_blob(&address, &[(at, &allocation)])
                .unwrap();
        state
            .set(
                domain,
                &address,
                &hyperedge_adds_discriminator().unwrap(),
                frame,
                edge,
            )
            .unwrap();
    }

    /// Seat provers `members` on `filter`, form its first session in the
    /// first frame of `epoch`, and mark those at `present` (member indexes)
    /// in it.
    fn stall(
        &self,
        epoch: u64,
        filter: &[u8],
        members: std::ops::RangeInclusive<u8>,
        present: &[usize],
    ) {
        let start = epoch_start(epoch);
        let state = self.state();
        for n in members {
            self.seat(&state, start - 1, n, filter, &[]);
        }
        self.commit(&state, start - 1);
        let state = self.state();
        let scan = CommittedProverScan::scan(&self.crdt);
        let policy = quil_types::consensus::committee_handoff_policy().unwrap();
        let filters = [filter.to_vec()];
        assert_eq!(
            schedule::reconcile_membership(&state, start, &policy, &filters, &scan).unwrap(),
            1
        );
        self.commit(&state, start);
        let state = self.state();
        let session = self.head(filter);
        let mut marks = vec![false; session.members.len()];
        for &index in present {
            marks[index] = true;
        }
        presence::set_marks(&state, start + 1, b"presence", &session, epoch, &marks).unwrap();
        self.commit(&state, start + 1);
    }

    /// GLOBAL's maintenance pass at `frame`, committed; the prover tree's
    /// roots after it.
    fn pass(&self, frame: u64) -> Vec<[u8; 32]> {
        let state = self.state();
        self.intrinsic
            .apply_due_shard_changes(frame, &state)
            .unwrap();
        self.commit(&state, frame);
        self.roots()
    }

    /// Apply prover operations in GLOBAL frame `frame`, as its messages are:
    /// staged before the frame's maintenance pass, stored only with it.
    fn include(&self, frame: u64, operations: &[Vec<u8>]) {
        for operation in operations {
            let state = self.state();
            self.intrinsic
                .invoke_step(frame, operation, &state)
                .unwrap();
            state.commit().unwrap();
            state.abort();
        }
    }

    /// Apply one message's `operations` in GLOBAL frame `frame`, as a node
    /// does: each is validated against the state before the message, then all
    /// are applied in order.
    fn bundle(&self, frame: u64, n: u8, operations: &[Vec<u8>]) {
        let address =
            crate::global_intrinsic::materialize::prover_address_from_pubkey(&chain_key(n))
                .unwrap();
        let prover = self
            .state()
            .get(
                &GLOBAL_INTRINSIC_ADDRESS[..],
                &address,
                &vertex_adds_discriminator().unwrap(),
            )
            .unwrap()
            .unwrap();
        let prover = crate::prover_registry::rebuild_vertex_tree_from_blob(&prover);
        for operation in operations {
            assert!(
                self.intrinsic
                    .validate(frame, operation, Some(&prover), None)
                    .unwrap(),
                "the chain refused an operation"
            );
        }
        self.include(frame, operations);
        self.crdt.commit(frame).unwrap();
    }

    /// Prover `n`'s committed allocation on `filter`.
    fn allocation(&self, filter: &[u8], n: u8) -> ProverAllocationInfo {
        let address =
            crate::global_intrinsic::materialize::prover_address_from_pubkey(&chain_key(n))
                .unwrap();
        let scan = CommittedProverScan::scan(&self.crdt);
        let found = scan.allocations.iter().find(|(prover, alloc)| {
            prover.as_slice() == address && alloc.confirmation_filter == filter
        });
        found.unwrap().1.clone()
    }

    fn head(&self, filter: &[u8]) -> Session {
        head(&self.state(), filter).unwrap().unwrap()
    }

    /// Those of `provers` excluded from the filter's sessions.
    fn struck(&self, filter: &[u8], provers: std::ops::RangeInclusive<u8>) -> Vec<u8> {
        provers
            .filter(|&n| self.excluded(filter, n).is_some())
            .collect()
    }

    /// Mark the session's members at `present` (member indexes) in `epoch`.
    fn mark(&self, epoch: u64, filter: &[u8], present: &[usize]) {
        let frame = epoch_start(epoch) + 600;
        let session = self.head(filter);
        let marks: Vec<bool> = (0..session.members.len())
            .map(|index| present.contains(&index))
            .collect();
        let state = self.state();
        presence::set_marks(&state, frame, b"presence", &session, epoch, &marks).unwrap();
        self.commit(&state, frame);
    }

    fn excluded(&self, filter: &[u8], n: u8) -> Option<Exclusion> {
        exclusion::exclusion(&self.state(), filter, &chain_key(n)).unwrap()
    }
}

/// Prover `n`'s signature on an operation, which [`AcceptAll`] accepts.
fn signed_by(n: u8) -> Option<crate::global_intrinsic::addressed_signature::AddressedSignature> {
    let address =
        crate::global_intrinsic::materialize::prover_address_from_pubkey(&chain_key(n)).unwrap();
    Some(
        crate::global_intrinsic::addressed_signature::AddressedSignature {
            signature: vec![0xab; 666],
            address: address.to_vec(),
        },
    )
}

fn join(n: u8, filter: &[u8], frame: u64) -> Vec<u8> {
    crate::global_intrinsic::prover_join::ProverJoin {
        filters: vec![filter.to_vec()],
        frame_number: frame,
        public_key_signature_bls48581: Some(
            crate::global_intrinsic::sig_with_pop::SignatureWithPop {
                signature: vec![0xab; 666],
                public_key: Some(chain_key(n)),
                pop_signature: vec![0xab; 666],
            },
        ),
        delegate_address: Vec::new(),
        merge_targets: Vec::new(),
        proof: Vec::new(),
    }
    .to_canonical_bytes()
    .unwrap()
}

fn confirm(n: u8, filter: &[u8], frame: u64) -> Vec<u8> {
    crate::global_intrinsic::prover_ops::ProverConfirm {
        filter: Vec::new(),
        frame_number: frame,
        public_key_signature_bls48581: signed_by(n),
        filters: vec![filter.to_vec()],
        leaf_roots: Vec::new(),
        release: None,
    }
    .to_canonical_bytes()
    .unwrap()
}

fn leave(n: u8, filter: &[u8], frame: u64) -> Vec<u8> {
    crate::global_intrinsic::prover_filter_ops::ProverLeave {
        filters: vec![filter.to_vec()],
        frame_number: frame,
        public_key_signature_bls48581: signed_by(n),
    }
    .to_canonical_bytes()
    .unwrap()
}

fn reject(n: u8, filter: &[u8], frame: u64) -> Vec<u8> {
    crate::global_intrinsic::prover_ops::ProverReject {
        filter: Vec::new(),
        frame_number: frame,
        public_key_signature_bls48581: signed_by(n),
        filters: vec![filter.to_vec()],
    }
    .to_canonical_bytes()
    .unwrap()
}

fn pause(n: u8, filter: &[u8], frame: u64) -> Vec<u8> {
    crate::global_intrinsic::prover_filter_ops::ProverPause {
        filter: filter.to_vec(),
        frame_number: frame,
        public_key_signature_bls48581: signed_by(n),
    }
    .to_canonical_bytes()
    .unwrap()
}

fn resume(n: u8, filter: &[u8], frame: u64) -> Vec<u8> {
    crate::global_intrinsic::prover_filter_ops::ProverResume {
        filter: filter.to_vec(),
        frame_number: frame,
        public_key_signature_bls48581: signed_by(n),
    }
    .to_canonical_bytes()
    .unwrap()
}

fn chain_keys(provers: impl IntoIterator<Item = u8>) -> Vec<Vec<u8>> {
    provers.into_iter().map(chain_key).collect()
}

/// Sessions and membership from the first frame on, the flag day behind.
fn chain_policy() -> quil_types::consensus::CommitteeHandoffPolicy {
    quil_types::consensus::CommitteeHandoffPolicy {
        legacy_history: quil_types::consensus::LegacyHistory::Discard,
        membership_boundary_frame: 0,
        first_session_boundary_frame: 0,
        ..policy()
    }
}

/// The epoch's first pass seats the committee stored through the frame
/// before: a member that pauses, rejoins or leaves in that first frame is
/// seated for the epoch, so it owes it, and one that resumes in it is not.
#[test]
fn a_member_that_exits_in_the_epochs_first_frame_is_seated_and_owes_it() {
    let _gates = Gates::on();
    let filter = [0x31; 32];
    let chain = Chain::new(chain_policy(), &[filter]);
    let p = epoch_start(FIRST);
    let state = chain.state();
    for n in 1..=8 {
        chain.seat(&state, p - 1, n, &filter, &[]);
    }
    let paused = [("Status", 2), ("PauseFrameNumber", p - 1)];
    chain.seat(&state, p - 1, 9, &filter, &paused);
    chain.commit(&state, p - 1);
    chain.include(
        p,
        &[
            pause(2, &filter, p),
            join(3, &filter, p),
            leave(4, &filter, p),
            resume(9, &filter, p),
        ],
    );
    chain.pass(p);
    assert_eq!(
        chain.head(&filter).members,
        chain_keys(1..=8),
        "the session formed in the epoch's first frame"
    );
    let eligible = schedule::desired_members(&CommittedProverScan::scan(&chain.crdt), &filter, p);
    assert_eq!(
        eligible,
        chain_keys([1, 4, 5, 6, 7, 8, 9]),
        "the operations took effect in that frame"
    );
    // Provers 2, 3 and 4 are absent.
    chain.mark(FIRST, &filter, &[0, 4, 5, 6, 7]);
    chain.pass(boundary());
    assert_eq!(
        chain.struck(&filter, 1..=9),
        vec![2, 3, 4],
        "wrong members struck"
    );
}

/// The chain admits a leave of a prover whose join is confirmed but not yet
/// active. Such a prover, a member by a seat it held before it rejoined,
/// had no seat in the epoch and owed it nothing.
#[test]
fn a_member_that_leaves_before_its_rejoin_is_active_owes_nothing() {
    let _gates = Gates::on();
    let (filter, other) = ([0x31; 32], [0x32; 32]);
    // Once by a leave alone, once after a leave refused in the message that
    // confirmed the join, which its seat on another shard allows.
    for refused in [false, true] {
        let chain = Chain::new(chain_policy(), &[filter]);
        chain.stall(FIRST, &filter, 1..=7, &[]);
        let apply = |frame: u64, operation: Vec<u8>| {
            chain.include(frame, &[operation]);
            chain.crdt.commit(frame).unwrap();
        };
        let rejoined = epoch_start(FIRST) + 100;
        apply(rejoined, join(7, &filter, rejoined));
        let p = boundary();
        chain.pass(p);
        if refused {
            let state = chain.state();
            chain.seat(&state, p + 1, 7, &other, &[]);
            chain.commit(&state, p + 1);
            let leave = crate::global_intrinsic::prover_filter_ops::ProverLeave {
                filters: vec![filter.to_vec(), other.to_vec()],
                frame_number: p + 10,
                public_key_signature_bls48581: signed_by(7),
            };
            chain.bundle(
                p + 10,
                7,
                &[
                    confirm(7, &filter, p + 10),
                    leave.to_canonical_bytes().unwrap(),
                    reject(7, &filter, p + 10),
                ],
            );
        } else {
            apply(p + 10, confirm(7, &filter, p + 10));
        }
        apply(p + 30, leave(7, &filter, p + 30));
        let alloc = chain.allocation(&filter, 7);
        assert_eq!(
            (
                alloc.status,
                alloc.join_frame_number,
                alloc.join_confirm_frame_number,
                alloc.leave_reject_frame_number,
                alloc.leave_frame_number
            ),
            (
                ProverStatus::Leaving,
                rejoined,
                p + 10,
                if refused { p + 10 } else { 0 },
                p + 30
            ),
            "the chain refused an operation"
        );
        // Provers 6 and 7 are absent; 6 owed the epoch.
        chain.mark(FIRST + 1, &filter, &[0, 1, 2, 3, 4]);
        chain.pass(epoch_start(FIRST + 2));
        assert_eq!(
            chain.struck(&filter, 1..=7),
            vec![6],
            "wrong members struck"
        );
    }
}

/// One message can carry a leave and its refusal: the refusal is validated
/// against the state before the message, where it reads as a re-confirm. A
/// member that had lapsed before the epoch gains no seat in it that way, so
/// owes it nothing.
#[test]
fn a_lapsed_member_that_leaves_and_refuses_in_one_message_owes_nothing() {
    let _gates = Gates::on();
    let filter = [0x31; 32];
    let chain = Chain::new(chain_policy(), &[filter]);
    chain.stall(FIRST, &filter, 1..=7, &[]);
    let state = chain.state();
    let lapses = [("Epoch", FIRST)];
    chain.seat(&state, epoch_start(FIRST) + 2, 7, &filter, &lapses);
    chain.commit(&state, epoch_start(FIRST) + 2);
    let p = boundary();
    chain.pass(p);
    let frame = p + 10;
    chain.bundle(
        frame,
        7,
        &[leave(7, &filter, frame), reject(7, &filter, frame)],
    );
    let alloc = chain.allocation(&filter, 7);
    assert_eq!(
        (
            alloc.status,
            alloc.leave_frame_number,
            alloc.leave_reject_frame_number,
            alloc.epoch
        ),
        (ProverStatus::Active, frame, frame, FIRST),
        "the message did not apply in full"
    );
    // Provers 6 and 7 are absent; 6 owed the epoch.
    chain.mark(FIRST + 1, &filter, &[0, 1, 2, 3, 4]);
    chain.pass(epoch_start(FIRST + 2));
    assert_eq!(
        chain.struck(&filter, 1..=7),
        vec![6],
        "wrong members struck"
    );
}

/// One message can confirm a leave and refuse it, which leaves the confirm
/// frame on an active allocation. A member that leaves again during a later
/// epoch held its seat at that epoch's start, so owes it.
#[test]
fn a_member_whose_refused_leave_was_confirmed_owes_its_next_epoch() {
    let _gates = Gates::on();
    let filter = [0x31; 32];
    let chain = Chain::new(chain_policy(), &[filter]);
    chain.stall(FIRST, &filter, 1..=7, &[0, 1, 2, 3, 4, 5, 6]);
    let left = epoch_start(FIRST) + 100;
    chain.bundle(left, 7, &[leave(7, &filter, left)]);
    chain.pass(boundary());
    let refused = boundary() + 10;
    chain.bundle(
        refused,
        7,
        &[confirm(7, &filter, refused), reject(7, &filter, refused)],
    );
    chain.mark(FIRST + 1, &filter, &[0, 1, 2, 3, 4, 5, 6]);
    let p = epoch_start(FIRST + 2);
    chain.pass(p);
    let again = p + 10;
    chain.bundle(again, 7, &[leave(7, &filter, again)]);
    let alloc = chain.allocation(&filter, 7);
    assert_eq!(
        (
            alloc.status,
            alloc.leave_confirm_frame_number,
            alloc.leave_reject_frame_number,
            alloc.leave_frame_number
        ),
        (ProverStatus::Leaving, refused, refused, again),
        "the messages did not apply in full"
    );
    // Provers 6 and 7 are absent, and both owed the epoch.
    chain.mark(FIRST + 2, &filter, &[0, 1, 2, 3, 4]);
    chain.pass(epoch_start(FIRST + 3));
    assert_eq!(
        chain.struck(&filter, 1..=7),
        vec![6, 7],
        "wrong members struck"
    );
}

/// The staged-state recheck epoch opens between an allocation's confirmed
/// leave and its next one: that one starts without a confirm frame, and
/// departs by its own. Before the epoch the earlier confirm frame stays.
#[test]
fn a_leave_clears_an_earlier_leaves_confirm_frame() {
    use quil_types::consensus::set_staged_state_recheck_epoch_for_thread;
    let filter = [0x31; 32];
    let left = epoch_start(FIRST) + 100;
    let refused = epoch_start(FIRST + 1) + 10;
    let again = epoch_start(FIRST + 2) + 10;
    let run = |recheck: u64| {
        set_staged_state_recheck_epoch_for_thread(Some(recheck));
        let chain = Chain::new(chain_policy(), &[filter]);
        let state = chain.state();
        chain.seat(&state, left - 1, 7, &filter, &[]);
        chain.commit(&state, left - 1);
        chain.bundle(left, 7, &[leave(7, &filter, left)]);
        chain.bundle(
            refused,
            7,
            &[confirm(7, &filter, refused), reject(7, &filter, refused)],
        );
        chain.bundle(again, 7, &[leave(7, &filter, again)]);
        let alloc = chain.allocation(&filter, 7);
        set_staged_state_recheck_epoch_for_thread(None);
        (
            alloc.status,
            alloc.leave_frame_number,
            alloc.leave_confirm_frame_number,
            alloc.departure_epoch(),
        )
    };
    assert_eq!(
        run(FIRST + 2),
        (ProverStatus::Leaving, again, 0, Some(FIRST + 4)),
        "from the recheck epoch a leave carries no earlier confirm frame"
    );
    for recheck in [FIRST + 3, u64::MAX] {
        assert_eq!(
            run(recheck),
            (ProverStatus::Leaving, again, refused, Some(FIRST + 2)),
            "before the recheck epoch a leave keeps the recorded confirm frame"
        );
    }
}

/// The recheck changes what applying does, never what validation answers.
#[test]
fn the_staged_state_recheck_leaves_validation_alone() {
    use quil_types::consensus::set_staged_state_recheck_epoch_for_thread;
    let filter = [0x31; 32];
    let frame = epoch_start(FIRST) + 10;
    let left = ("LeaveFrameNumber", epoch_start(FIRST - 1) + 10);
    let confirmed = ("LeaveConfirmFrameNumber", frame - 1);
    let seats: [&[(&str, u64)]; 4] = [
        &[("Status", 3), left],
        &[("Status", 3), left, confirmed],
        &[("Epoch", FIRST)],
        &[("Epoch", FIRST), left, confirmed],
    ];
    let verdicts = |recheck: u64| -> Vec<[bool; 3]> {
        set_staged_state_recheck_epoch_for_thread(Some(recheck));
        let verdicts = seats
            .iter()
            .map(|fields| {
                let chain = Chain::new(chain_policy(), &[filter]);
                let state = chain.state();
                chain.seat(&state, frame - 1, 7, &filter, fields);
                chain.commit(&state, frame - 1);
                let address =
                    crate::global_intrinsic::materialize::prover_address_from_pubkey(&chain_key(7))
                        .unwrap();
                let prover = chain
                    .state()
                    .get(
                        &GLOBAL_INTRINSIC_ADDRESS[..],
                        &address,
                        &vertex_adds_discriminator().unwrap(),
                    )
                    .unwrap()
                    .unwrap();
                let prover = crate::prover_registry::rebuild_vertex_tree_from_blob(&prover);
                [confirm, reject, leave].map(|operation| {
                    matches!(
                        chain.intrinsic.validate(
                            frame,
                            &operation(7, &filter, frame),
                            Some(&prover),
                            None
                        ),
                        Ok(true)
                    )
                })
            })
            .collect();
        set_staged_state_recheck_epoch_for_thread(None);
        verdicts
    };
    let today = verdicts(u64::MAX);
    assert_eq!(
        today,
        [
            [true, true, false],
            [false, false, false],
            [true, true, true],
            [true, true, true],
        ],
        "the published allocation decides a confirm, a reject and a leave"
    );
    assert_eq!(verdicts(0), today, "the recheck changed a validation");
}

/// A prover left out of the shard as silent is not seated again by the
/// presence exclusion's early fence.
#[test]
fn a_silently_excluded_prover_is_not_seated_by_an_early_fence() {
    use crate::global_intrinsic::handoff::silence::{self, Settings};
    struct Silence;
    impl Drop for Silence {
        fn drop(&mut self) {
            silence::set_settings_for_thread(None);
            quil_types::consensus::set_signed_frame_activation_frame_for_thread(None);
        }
    }
    let _gates = Gates::on();
    let _silence = Silence;
    quil_types::consensus::set_signed_frame_activation_frame_for_thread(Some(0));
    silence::set_settings_for_thread(Some(Settings {
        frame: 0,
        window: silence::WINDOW_FRAMES,
        evidence: silence::EVIDENCE_SHARDS,
    }));
    let filter = [0x31; 32];
    let chain = Chain::new(chain_policy(), &[filter]);
    chain.stall(FIRST, &filter, 1..=5, &[0, 1, 2, 3]);
    // Prover 6 is eligible, and excluded as silent since before the epoch.
    let state = chain.state();
    let frame = epoch_start(FIRST) + 2;
    chain.seat(&state, frame, 6, &filter, &[]);
    let mut key = Vec::new();
    quil_cw_consensus::handoff::put_bytes(&mut key, &filter).unwrap();
    key.extend_from_slice(&chain_key(6));
    let mut record = vec![1u8];
    record.extend_from_slice(&(epoch_start(FIRST) - 8).to_be_bytes());
    record.extend_from_slice(&0u64.to_be_bytes());
    write(&state, frame, b"silent-exclusion", &key, &record).unwrap();
    chain.commit(&state, frame);
    assert!(silence::exclusion(&chain.state(), &filter, &chain_key(6))
        .unwrap()
        .is_some_and(|excluded| excluded.in_effect(0)));
    chain.pass(boundary());
    assert!(chain.excluded(&filter, 5).is_some(), "the absent is struck");
    let successor = chain.head(&filter);
    assert_eq!(successor.generation, 2);
    assert_eq!(
        successor.members,
        chain_keys(1..=4),
        "the silently excluded prover was seated"
    );
}

/// The exclusion pass takes its shards from committed allocations: a node
/// whose local grid misses a shard decides as the others, to the same root.
/// An allocation on a filter no session can have does not stop the pass.
#[test]
fn equal_state_decides_alike_whatever_the_local_grid() {
    let _gates = Gates::on();
    let filter = [0x31; 32];
    let run = |grid: &[[u8; 32]]| {
        let chain = Chain::new(chain_policy(), grid);
        chain.stall(FIRST, &filter, 1..=7, &[0, 1, 2, 3]);
        let state = chain.state();
        let frame = epoch_start(FIRST) + 2;
        let overlong = vec![0x32; quil_cw_consensus::handoff::MAX_FILTER_BYTES + 4];
        chain.seat(&state, frame, 8, &overlong, &[]);
        chain.commit(&state, frame);
        let scan = CommittedProverScan::scan(&chain.crdt);
        assert!(
            exclusion::allocated_filters(&scan).contains(&overlong),
            "the pass does not visit the overlong filter"
        );
        let root = chain.pass(boundary());
        let struck: Vec<u8> = (1..=7)
            .filter(|&n| chain.excluded(&filter, n).is_some())
            .collect();
        (struck, chain.head(&filter).members, root)
    };
    let (complete, missing) = (run(&[filter]), run(&[]));
    assert_eq!(
        (complete.0.clone(), complete.1.clone()),
        (vec![5, 6, 7], chain_keys(1..=4)),
        "the pass excluded nobody"
    );
    assert_eq!(
        missing, complete,
        "the store missing the grid row decided otherwise"
    );
}

/// Nothing changes on mainnet, whose exclusion frame is not set: its passes
/// through a boundary at which a session stalled by absence, with a member
/// that paused and one that joined in the epoch, and a stalled shard outside
/// the local grid, commit the roots they did before the exclusion judged
/// duty, recorded here from that build.
#[test]
fn a_mainnet_boundary_commits_what_it_did() {
    const ROOT: &str = "2f6d8f97ecf3f29e1f6b601a7ab7aa30bf68729414f54e848a1b4f22225014d5";
    let previous = quil_types::consensus::committee_handoff_policy();
    quil_types::consensus::init_committee_handoff_for_network(0);
    let mainnet = quil_types::consensus::committee_handoff_policy().unwrap();
    quil_types::consensus::set_committee_handoff_policy(previous);
    let epoch = 1_700;
    let run = || {
        let (filter, off_grid) = ([0x31; 32], [0x33; 32]);
        let chain = Chain::new(mainnet, &[filter]);
        chain.stall(epoch, &filter, 1..=7, &[0, 1, 2, 3]);
        chain.stall(epoch, &off_grid, 11..=17, &[0, 1, 2, 3]);
        let state = chain.state();
        let frame = epoch_start(epoch) + 100;
        chain.seat(
            &state,
            frame,
            7,
            &filter,
            &[("Status", 2), ("PauseFrameNumber", frame)],
        );
        chain.seat(&state, frame, 8, &filter, &[]);
        chain.commit(&state, frame);
        let boundary = epoch_start(epoch + 1);
        let before = chain.roots();
        let mut passes = Vec::new();
        for frame in [
            boundary,
            boundary + schedule::SESSION_PASS_FRAMES,
            epoch_start(epoch + 2),
            epoch_start(epoch + 3),
        ] {
            passes.push(chain.pass(frame));
        }
        assert_ne!(passes[0], before, "the boundary pass wrote nothing");
        let roots = passes.concat().concat();
        let struck = (1..=17).filter(|&n| {
            chain.excluded(&filter, n).is_some() || chain.excluded(&off_grid, n).is_some()
        });
        (
            struck.count(),
            hex::encode(quil_crypto::poseidon::hash_bytes_to_32(&roots).unwrap()),
        )
    };
    let (struck, root) = run();
    assert_eq!(struck, 0, "mainnet excludes nobody");
    assert_eq!(root, ROOT, "the boundary's committed roots changed");
    // The same boundary with the exclusion on: the roots can tell.
    let _gates = Gates::on();
    let (struck, judged) = run();
    assert!(struck > 0);
    assert_ne!(judged, ROOT);
}
