//! What a leader leaves out of a proposal on a parent it has not published,
//! and what it says while it waits for one to publish or settle
//! ([`crate::reader_rule`]).

use super::*;
use crate::outage::test_logs::CapturedLogs;
use crate::poller_poke::PollerPoke;
use quil_types::proto::global::message_request::Request;
use quil_types::proto::global::{MessageBundle, MessageRequest};

/// `bundle` as the mempool holds it.
fn raw(bundle: &MessageBundle) -> Vec<u8> {
    carried(std::slice::from_ref(bundle)).remove(0)
}

/// The rewarded shard's header of its frame `number`, certified.
fn shard_header(network: &Network, number: u64) -> MessageBundle {
    with_shard_header_of(network.ancestor.clone(), &network.shard, number)
        .requests
        .remove(0)
}

/// A header of the shard `filter` names. No committee certified it.
fn header_of(network: &Network, filter: &[u8]) -> MessageBundle {
    let mut bundle = shard_header(network, 2);
    let Some(Request::Shard(header)) = &mut bundle.requests[0].request else {
        panic!("setup: a shard header");
    };
    header.address = filter.to_vec();
    bundle
}

/// A split of the rewarded shard that the GLOBAL prover signed.
fn split(network: &Network) -> MessageBundle {
    use quil_execution::global_intrinsic::addressed_signature::AddressedSignature;
    use quil_execution::global_intrinsic::prover_ops::ShardSplit;
    use quil_execution::global_intrinsic::verify::{shard_op_signing_payload, ShardOpKind};
    use quil_types::crypto::Signer as _;
    let children =
        if 2 >= quil_execution::global_intrinsic::materialize::unified_tree_cutover_frame() {
            vec![packed(&[false]), packed(&[true])]
        } else {
            [0x00, 0x80]
                .map(|byte| [&REWARDED_APP[..], &[byte]].concat())
                .to_vec()
        };
    let (message, domain) =
        shard_op_signing_payload(ShardOpKind::Split, 2, 2, &REWARDED_APP, &children).unwrap();
    let split = ShardSplit {
        shard_address: REWARDED_APP.to_vec(),
        proposed_shards: children,
        frame_number: 2,
        public_key_signature_bls48581: Some(AddressedSignature {
            signature: network.global.sign_with_domain(&message, &domain).unwrap(),
            address: quil_crypto::poseidon::hash_bytes_to_32(network.global.public_key())
                .unwrap()
                .to_vec(),
        }),
    };
    MessageBundle {
        requests: vec![MessageRequest {
            request: Some(Request::ShardSplit(
                quil_execution::global_intrinsic::conversions::shard_split_to_proto(&split),
            )),
            ..Default::default()
        }],
        timestamp: 7,
    }
}

fn packed(bits: &[bool]) -> Vec<u8> {
    quil_forest::encode_shard_bit_path(&REWARDED_APP, bits)
}

/// A network whose certified frame 1 carries `requests`.
fn network_carrying(requests: impl FnOnce(&Network) -> Vec<MessageBundle>) -> Network {
    let mut network = Network::new();
    network.ancestor.requests = requests(&network);
    body_root(&mut network.ancestor);
    certify(&mut network.ancestor, &network.global, 0);
    network
}

/// What a proposal on `parent` carries, and how many readers it leaves out.
fn proposal(
    archive: &Archive,
    parent: &GlobalFrame,
) -> std::result::Result<(Vec<Vec<u8>>, usize), String> {
    let rig = &archive.rig;
    rig.put(parent);
    let number = parent.header.as_ref().unwrap().frame_number;
    let lease = rig
        .executor
        .prepare(
            rig.context(parent),
            number,
            &rig.blocks,
            &rig.verifier,
            true,
        )
        .map_err(|error| error.to_string())?;
    let state = lease.prove(&[]).map_err(|error| error.to_string())?;
    Ok((carried(&state.state.messages), lease.held_readers()))
}

/// One operation that reads application state, over a frame 1 that moves it.
struct Row {
    name: &'static str,
    network: Network,
    reader: Vec<u8>,
    /// Whether a leader that owns frame 1 proposes it. The others are refused
    /// there, since no committee certified the header or this fixture's key
    /// manager accepts no signature; only their being judged is shown.
    valid: bool,
}

impl Row {
    fn new(
        name: &'static str,
        network: Network,
        valid: bool,
        reader: impl FnOnce(&Network) -> MessageBundle,
    ) -> Self {
        let reader = raw(&reader(&network));
        Self {
            name,
            network,
            reader,
            valid,
        }
    }
}

fn rows() -> Vec<Row> {
    let legacy: Vec<u8> = [&REWARDED_APP[..], &[0x80]].concat();
    vec![
        Row::new("shard header", certified_network(), true, |network| {
            shard_header(network, 2)
        }),
        Row::new("split", certified_network(), false, split),
        Row::new("uncovered bundle", certified_network(), true, |_| {
            crate::consensus_wire::decode_message_bundle(&token_deploy_bundle(b"read token"))
                .unwrap()
        }),
        // A packed child does not extend its packed parent's bytes.
        Row::new(
            "packed child filter",
            network_carrying(|network| vec![header_of(network, &packed(&[true]))]),
            false,
            |network| header_of(network, &packed(&[true, false])),
        ),
        Row::new(
            "packed parent filter",
            network_carrying(|network| vec![header_of(network, &packed(&[true, false]))]),
            false,
            |network| header_of(network, &packed(&[true])),
        ),
        Row::new(
            "33-byte filter",
            network_carrying(|network| vec![header_of(network, &packed(&[true]))]),
            false,
            move |network| header_of(network, &legacy),
        ),
        // A frame that applies a topology change resizes shards that none of
        // its headers name; this one carries none.
        Row::new(
            "applied topology change",
            network_carrying(|_| Vec::new()),
            true,
            |network| shard_header(network, 1),
        ),
        // Issuance reads the size of the whole world.
        Row::new(
            "header of another shard",
            network_carrying(|network| vec![header_of(network, &[0x77; 32])]),
            true,
            |network| shard_header(network, 1),
        ),
    ]
}

/// A leader that has not published frame 1 proposes on it at once without the
/// operation, which stays pending. Once frame 1 published and settled there,
/// the leader judges the operation and proposes it.
#[test]
fn a_reader_stays_out_until_its_leader_published_the_parent() {
    let _follow = FollowTip::from(1);
    let (mut kept, mut lost, mut withheld) = (vec![], vec![], vec![]);
    for row in rows() {
        let archive = Archive::of(&row.network);
        let parent = &row.network.ancestor;
        assert!(archive.rig.collector.add_message(1, row.reader.clone()));
        let (carries, held) = proposal(&archive, parent).expect("it proposes at once");
        if carries.contains(&row.reader) || held != 1 {
            kept.push(row.name);
            continue;
        }
        if archive.rig.collector.total_pending() != 1 {
            lost.push(row.name);
        }
        archive.publish(parent);
        archive.settle(1);
        let (carries, held) = proposal(&archive, parent).expect("it proposes");
        if held != 0 || carries.contains(&row.reader) != row.valid {
            withheld.push(row.name);
        }
    }
    assert!(
        kept.is_empty(),
        "PROPOSED ON A PARENT NOT PUBLISHED HERE: [{}]",
        kept.join(", ")
    );
    assert!(lost.is_empty(), "LEFT THE MEMPOOL: {lost:?}");
    assert!(
        withheld.is_empty(),
        "NOT JUDGED ON A PUBLISHED PARENT: {withheld:?}"
    );
}

/// The frame proposed without a header becomes final, and the header rides
/// the frame after it. The leader's line counts what it left out.
#[test]
fn a_header_left_out_lands_in_a_later_frame() {
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let _follow = FollowTip::from(1);
    let network = Network::new();
    let header = raw(&shard_header(&network, 2));
    // The archive knows no certificate of frame 1 yet: from one on it waits.
    let archive = Archive::of(&network);
    let mut first = network.ancestor.clone();
    certify(&mut first, &network.global, 0);
    assert!(archive.rig.collector.add_message(1, header.clone()));
    let mut second = archive
        .propose_on(&network.ancestor)
        .expect("it proposes at once");
    assert!(second.requests.is_empty(), "KEPT: {:?}", second.requests);
    let rank = first.header.as_ref().unwrap().rank;
    certify_parent(&mut second, &network.global, 0, rank);

    archive.publish(&first);
    archive.settle(1);
    archive.publish(&second);
    archive.settle(2);
    archive.rig.put(&second);
    let context = ProposalContext {
        view: 74,
        ..archive.rig.context(&second)
    };
    let third = proposed(archive.rig.seam(&second).propose_with_context(context))
        .expect("it proposes on a frame it published");
    assert_eq!(
        carried(&third.requests),
        [header],
        "NEVER LANDED: the header left out of frame 2 is not in frame 3"
    );
    let lines = logs.lines_with("proposed GLOBAL frame as leader");
    assert!(
        lines.len() == 2
            && lines[0].contains("held_readers=1")
            && lines[1].contains("held_readers=0"),
        "HELD READERS NOT COUNTED: {lines:#?}"
    );
    let lines = logs.lines_with("shard headers left out of this GLOBAL proposal");
    assert!(
        lines.len() == 1 && lines[0].contains("1× parent not published here"),
        "HEADER NOT LISTED: {lines:#?}"
    );
}

/// The same for a split, which its signer's key has to verify: the leader puts
/// it in the frame after the one it was left out of.
#[test]
fn a_split_left_out_lands_in_a_later_frame() {
    let _follow = FollowTip::from(1);
    let network = Network::new();
    let split = raw(&split(&network));
    let fixture = rewarding_fixture_checking(
        &network.global,
        &network.shard,
        false,
        Arc::new(quil_crypto::DefaultKeyManager::new()),
    );
    let rig = Rig::over(network.global.clone(), fixture);
    hold(&rig, &network.ancestor);
    let archive = Archive::over(rig, None);
    let mut first = network.ancestor.clone();
    certify(&mut first, &network.global, 0);
    assert!(archive.rig.collector.add_message(1, split.clone()));
    let mut second = archive
        .propose_on(&network.ancestor)
        .expect("it proposes at once");
    assert!(second.requests.is_empty(), "KEPT: {:?}", second.requests);
    let rank = first.header.as_ref().unwrap().rank;
    certify_parent(&mut second, &network.global, 0, rank);

    archive.publish(&first);
    archive.settle(1);
    archive.publish(&second);
    archive.settle(2);
    archive.rig.put(&second);
    let context = ProposalContext {
        view: 74,
        ..archive.rig.context(&second)
    };
    let third = proposed(archive.rig.seam(&second).propose_with_context(context))
        .expect("it proposes on a frame it published");
    assert_eq!(
        carried(&third.requests),
        [split],
        "NEVER LANDED: the split left out of frame 2 is not in frame 3"
    );
}

/// Asks for `context`'s proposal as consensus does, for up to the 20 s it
/// would: how often the leader said to ask again, and its frame. `during`
/// runs before each.
fn asked(
    seam: &GlobalSeamProposer,
    context: ProposalContext,
    during: impl Fn(u32),
) -> (u32, Option<GlobalFrame>) {
    let mut waited = Duration::ZERO;
    let mut asked = 0;
    while waited < Duration::from_secs(20) {
        during(asked);
        match seam.propose_or_defer(context) {
            Ok(proposal) => return (asked, proposed(proposal)),
            Err(deferral) => waited += deferral.delay,
        }
        asked += 1;
    }
    (asked, None)
}

/// The leader is asked for its proposal before its parent is final. That
/// comes within the wait, and the frame carries the header.
#[test]
fn a_leader_waits_for_its_parent_to_become_final() {
    let _follow = FollowTip::from(1);
    let network = Network::new();
    let header = raw(&shard_header(&network, 2));
    let archive = Archive::of(&network);
    let mut first = network.ancestor.clone();
    certify(&mut first, &network.global, 0);
    assert!(archive.rig.collector.add_message(1, header.clone()));
    let parent = &network.ancestor;
    archive.rig.put(parent);
    let context = archive.rig.context(parent);
    let (asked, frame) = asked(&archive.rig.seam(parent), context, |asked| {
        if asked == 3 {
            archive.publish(&first);
            archive.settle(1);
        }
    });
    let frame = frame.expect("it proposes");
    assert_eq!(
        (asked, carried(&frame.requests)),
        (3, vec![header]),
        "DID NOT WAIT: the header is left out of a frame whose parent was about to be final"
    );
}

/// The parent never becomes final: the leader proposes without the header once
/// the wait is over, long before its view is, and waits once in that view.
#[test]
fn a_leader_stops_waiting_for_a_parent_that_is_never_final() {
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let _follow = FollowTip::from(1);
    let network = Network::new();
    let archive = Archive::of(&network);
    let header = raw(&shard_header(&network, 2));
    assert!(archive.rig.collector.add_message(1, header));
    let parent = &network.ancestor;
    archive.rig.put(parent);
    let (context, seam) = (archive.rig.context(parent), archive.rig.seam(parent));
    let (first, frame) = asked(&seam, context, |_| ());
    let frame = frame.expect("WAITED THE VIEW OUT: no proposal within the 20 s it may take");
    assert_eq!(first, 12, "3 s, asked every 250 ms");
    assert!(frame.requests.is_empty(), "{:?}", frame.requests);
    assert_eq!(archive.rig.collector.total_pending(), 1, "it stays");
    let lines = logs.lines_with("proposed GLOBAL frame as leader");
    assert!(
        lines.len() == 1
            && lines[0].contains("held_readers=1")
            && lines[0].contains("finality_wait_ms=3000"),
        "{lines:#?}"
    );
    let (again, frame) = asked(&seam, context, |_| ());
    assert_eq!((again, frame.is_some()), (0, true), "once a view");
    let next = ProposalContext {
        view: context.view + 1,
        ..context
    };
    assert_eq!(asked(&seam, next, |_| ()).0, 12, "the next view waits");
}

/// With an empty mempool, or one that holds only what the parent carries,
/// there is nothing to leave out and nothing to wait for.
#[test]
fn a_leader_with_no_reader_to_leave_out_does_not_wait() {
    let _follow = FollowTip::from(1);
    let network = Network::new();
    let parent = &network.ancestor;
    for pending in [vec![], carried(&parent.requests)] {
        let archive = Archive::of(&network);
        for message in &pending {
            assert!(archive.rig.collector.add_message(1, message.clone()));
        }
        archive.rig.put(parent);
        let context = archive.rig.context(parent);
        let (asked, frame) = asked(&archive.rig.seam(parent), context, |_| ());
        assert!(frame.is_some(), "it proposes");
        assert_eq!(
            asked,
            0,
            "WAITED FOR NOTHING: {} messages pending, all in the parent",
            pending.len()
        );
    }
}

const HELD_RUN: &str = "GLOBAL leader keeps proposing without shard headers";
const HELD_RUN_ENDED: &str = "GLOBAL leader's run of proposals without shard headers ended";

/// Proposal after proposal leaves the header out: the third says so, then
/// every tenth, and the one that carries it says it is over.
#[test]
fn a_run_of_proposals_without_headers_is_logged() {
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let _follow = FollowTip::from(1);
    let network = Network::new();
    let archive = Archive::of(&network);
    let header = raw(&shard_header(&network, 2));
    assert!(archive.rig.collector.add_message(1, header.clone()));
    let mut first = network.ancestor.clone();
    certify(&mut first, &network.global, 0);
    let parent = &network.ancestor;
    archive.rig.put(parent);
    let seam = archive.rig.seam(parent);
    let propose = |turn: u64| {
        let context = archive.rig.context(parent);
        let view = context.view + turn;
        proposed(seam.propose_with_context(ProposalContext { view, ..context }))
            .expect("it proposes")
    };
    for turn in 1..=14 {
        assert!(propose(turn).requests.is_empty(), "setup: left out");
        let due = match turn {
            0..=2 => 0,
            3..=12 => 1,
            _ => 2,
        };
        let lines = logs.lines_with(HELD_RUN);
        assert_eq!(lines.len(), due, "RUN NOT LOGGED at {turn}: {lines:#?}");
    }
    let lines = logs.lines_with(HELD_RUN);
    assert!(
        lines[1].contains("proposals=13")
            && lines[1].contains("longest_run=13")
            && lines[1].contains("held_readers=1")
            && lines[1].contains("check="),
        "{lines:#?}"
    );
    archive.publish(&first);
    archive.settle(1);
    assert_eq!(carried(&propose(15).requests), [header], "it lands");
    let ended = logs.lines_with(HELD_RUN_ENDED);
    assert!(
        ended.len() == 1
            && ended[0].contains("proposals=14")
            && ended[0].contains("longest_run=14"),
        "END NOT LOGGED: {ended:#?}"
    );
}

/// With no follow executed tip frame no published frame settles and none has
/// the mark. A leader that published the parent proposes every header.
#[test]
fn without_the_follow_executed_tip_frame_every_header_is_proposed() {
    let network = certified_network();
    let header = raw(&shard_header(&network, 2));
    let archive = Archive::of(&network);
    archive.publish(&network.ancestor);
    assert!(archive.rig.collector.add_message(1, header.clone()));
    assert_eq!(
        proposal(&archive, &network.ancestor),
        Ok((vec![header], 0)),
        "WITHHELD FOR A MARK NO FRAME HAS"
    );
}

/// Frame 1 published here and its header has yet to move its shard: no
/// proposal on it carries another header.
#[test]
fn no_header_is_proposed_on_a_parent_that_has_not_settled() {
    let _follow = FollowTip::from(1);
    let network = certified_network();
    let header = raw(&shard_header(&network, 2));
    let archive = Archive::of(&network);
    archive.publish(&network.ancestor);
    assert!(archive.rig.collector.add_message(1, header.clone()));
    let carries = proposal(&archive, &network.ancestor)
        .map(|(carries, _)| carries)
        .unwrap_or_default();
    assert!(
        !carries.contains(&header),
        "PROPOSED BEFORE THE PARENT SETTLED"
    );
    archive.settle(1);
    assert_eq!(
        proposal(&archive, &network.ancestor),
        Ok((vec![header], 0)),
        "then it is proposed"
    );
}

/// A restarted archive knows frame 1 final from its store and has not
/// published it. Knowing that is not owning it.
#[test]
fn a_parent_only_known_final_is_not_owned() {
    let _follow = FollowTip::from(1);
    let network = certified_network();
    let header = raw(&shard_header(&network, 2));
    let archive = Archive::of(&network).restarted();
    assert_eq!(archive.rig.executor.finalized_frame(), 1, "setup: final");
    assert_eq!(archive.rig.source.last_materialized_frame(), 0, "setup");
    assert!(archive.rig.collector.add_message(1, header.clone()));
    let carries = proposal(&archive, &network.ancestor)
        .map(|(carries, _)| carries)
        .unwrap_or_default();
    assert!(
        !carries.contains(&header),
        "OWNED BY MEMORY: proposed on a final frame not published here"
    );
}

const WAIT_TO_PUBLISH: &str = "wait for this archive's finalized frames to publish";
const WAIT_TO_SETTLE: &str = "wait for this archive's published frame to settle";
const WAIT_ENDED: &str = "GLOBAL proposals and votes no longer wait";

/// A voter that is late with a final frame asks its poller for it, votes once
/// it published, and logs one start and one end.
#[test]
fn a_late_voter_pokes_its_poller_and_votes_once_the_frame_published() {
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let _follow = FollowTip::from(1);
    let network = certified_network();
    let after = canonical(&network, &[&network.ancestor]);
    let poke = Arc::new(PollerPoke::default());
    let archive = Archive::of(&network).restarted_with(Some(poke.clone()));
    let parent = &network.ancestor;
    archive.rig.put(parent);
    let context = archive.rig.context(parent);
    let seam = archive.rig.seam(parent);
    let child = child_of(&after.source, parent, context);
    assert!(!poke.is_set(), "setup: nothing waits yet");
    for _ in 0..3 {
        assert!(vote_on(&seam, context, &child).is_err(), "setup: it waits");
    }
    // The poller's part: the poke brings the frame.
    if poke.take() {
        archive.publish(parent);
    }
    assert_eq!(
        vote_on(&seam, context, &child),
        Ok(true),
        "NOT POKED: nothing fetched the frame the vote waits for"
    );
    assert!(!poke.is_set(), "a vote that does not wait pokes nothing");

    let (began, ended) = (
        logs.lines_with(WAIT_TO_PUBLISH),
        logs.lines_with(WAIT_ENDED),
    );
    assert_eq!((began.len(), ended.len()), (1, 1), "{began:?} {ended:?}");
    assert!(
        ended[0].contains("cause=\"publication\"") && ended[0].contains("longest_view_wait_ms="),
        "NO CAUSE: {}",
        ended[0]
    );
}

/// A proposal that waits for its published parent to settle says so, and does
/// not ask the poller, which has nothing for it.
#[test]
fn a_leader_waiting_for_its_parent_to_settle_says_so() {
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let _follow = FollowTip::from(1);
    let network = certified_network();
    let poke = Arc::new(PollerPoke::default());
    let archive = Archive::of(&network).restarted_with(Some(poke.clone()));
    let parent = &network.ancestor;
    archive.publish(parent);
    archive.rig.put(parent);
    let context = archive.rig.context(parent);
    let seam = archive.rig.seam(parent);
    for _ in 0..2 {
        assert!(seam.propose_with_context(context).is_none(), "setup: waits");
    }
    assert!(!poke.is_set(), "no poll brings application records");
    archive.settle(1);
    assert!(seam.propose_with_context(context).is_some());

    assert_eq!(
        (
            logs.lines_with(WAIT_TO_SETTLE).len(),
            logs.lines_with(WAIT_TO_PUBLISH).len()
        ),
        (1, 0),
        "SETTLING NOT NAMED: the wait's first line names another"
    );
    let ended = logs.lines_with(WAIT_ENDED);
    assert!(
        ended.len() == 1 && ended[0].contains("cause=\"settling\""),
        "NO CAUSE: {ended:?}"
    );
}

/// Frame 2 is final here while frame 1's own headers have yet to move their
/// shard: what a proposal on frame 2 waits for is still the settling, which
/// no poll helps. The poller is asked once frame 2's publication is the wait.
#[test]
fn a_settling_wait_below_a_final_frame_is_not_publication() {
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let _follow = FollowTip::from(1);
    let network = certified_network();
    let (second, ..) = second_frame(&network);
    let poke = Arc::new(PollerPoke::default());
    let archive = Archive::of(&network).restarted_with(Some(poke.clone()));
    archive.publish(&network.ancestor);
    archive.rig.put(&second);
    archive.rig.executor.note_finalized(2);
    let (context, seam) = (archive.rig.context(&second), archive.rig.seam(&second));
    assert!(seam.propose_with_context(context).is_none(), "setup: waits");
    assert!(!poke.is_set(), "SETTLING POKES: no poll brings its records");
    assert_eq!(
        (
            logs.lines_with(WAIT_TO_SETTLE).len(),
            logs.lines_with(WAIT_TO_PUBLISH).len()
        ),
        (1, 0),
        "SETTLING NOT NAMED: the wait's first line names another"
    );
    archive.settle(1);
    assert!(seam.propose_with_context(context).is_none(), "setup: waits");
    assert!(poke.is_set(), "frame 2 has yet to publish");
}
