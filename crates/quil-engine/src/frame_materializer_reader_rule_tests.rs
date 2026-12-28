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
