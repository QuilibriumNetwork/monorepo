use super::*;

use std::collections::HashMap;

use quil_execution::token_intrinsic::constants::TYPE_LATTICE_TRANSACTION;
use quil_execution::token_intrinsic::global_commit::SpendEntry;
use quil_execution::token_intrinsic::spend_relay;
use quil_lattice_ct::confidential::mint::{
    Mint, MintStatement, RewardClaim, FALCON_PUBLIC_BYTES, FALCON_SIGNATURE_BYTES,
};
use quil_lattice_ct::confidential::relation::membership::IDENTITY_BYTES;
use quil_lattice_ct::confidential::transfer::{Output, MEMO_BYTES};
use quil_lattice_ct::confidential::{AmountCommitment, COMMITMENT_BYTES};
use quil_types::proto::global::{
    FrameHeader as ShardHeader, GlobalFrameHeader, MessageBundle, MessageRequest,
};
use quil_types::proto::token::TokenOperation;
use quil_types::store::RequestStatus::{Failed, Succeeded};

/// The GLOBAL frame of the fixture.
const N: u64 = 100;
/// The app frame its shard headers carry, relaying entries of frame 39.
const HEADER_FRAME: u64 = 40;
const CUSTOM_APP: [u8; 32] = [0x77; 32];

/// A QUIL reward mint paying `fee` from claims of `values`.
fn reward_mint(values: &[u128], fee: u128) -> Vec<u8> {
    let commitment = AmountCommitment::from_bytes(&[0; COMMITMENT_BYTES]).unwrap();
    let mint = Mint {
        statement: MintStatement {
            network: [0; 32],
            application: QUIL_TOKEN,
            cited_frame: 90,
            reward_root: [3; 32],
            fee,
            claims: values
                .iter()
                .enumerate()
                .map(|(i, value)| RewardClaim {
                    owner: [i as u8 + 1; 32],
                    value: *value,
                    public_key: [0; FALCON_PUBLIC_BYTES],
                    forest_proof: vec![1],
                })
                .collect(),
            outputs: vec![Output {
                commitment,
                owner: [0; IDENTITY_BYTES],
                memo: [0; MEMO_BYTES],
            }],
        },
        signatures: vec![[0; FALCON_SIGNATURE_BYTES]; values.len()],
        proof: [b"QPF6\0\0\0\0".as_slice(), &[0; 32]].concat(),
    };
    mint.encode().unwrap()
}

fn bundle(requests: Vec<Request>) -> MessageBundle {
    MessageBundle {
        requests: requests
            .into_iter()
            .map(|request| MessageRequest {
                request: Some(request),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
}

fn mint_bundle(values: &[u128], fee: u128) -> MessageBundle {
    bundle(vec![Request::TokenOperation(TokenOperation {
        canonical_bytes: reward_mint(values, fee),
    })])
}

/// A relayed entry of `kind` with `consumptions` markers and `fee`.
fn entry(kind: u32, tx: u8, consumptions: u8, fee: u128) -> SpendEntry {
    SpendEntry {
        kind,
        tx_id: [tx; 32],
        source_frame: HEADER_FRAME - 1,
        context: [0; 32],
        root_digest: None,
        consumptions: (0..consumptions)
            .map(|i| [tx ^ 0x80, i, 0, 0].repeat(8).try_into().unwrap())
            .collect(),
        outputs: Vec::new(),
        escrow_create: None,
        escrow_claim: None,
        fee,
        settlement: None,
    }
}

fn relay(entries: &[SpendEntry]) -> Vec<u8> {
    let encoded = entries.iter().map(|e| e.encode().unwrap()).collect();
    spend_relay::encode_relay(&[(HEADER_FRAME - 1, encoded)]).unwrap()
}

fn shard(app: [u8; 32], entries: &[SpendEntry]) -> MessageBundle {
    let mut address = app.to_vec();
    address.push(0);
    bundle(vec![Request::Shard(ShardHeader {
        address,
        frame_number: HEADER_FRAME,
        // Settlement payments credited to provers: not a fee paid.
        fee_total: 777u128.to_be_bytes().to_vec(),
        spends: relay(entries),
        ..Default::default()
    })])
}

/// A fake `committee_handoff` payload: one drain header, as
/// `address(32) ‖ frame(8) ‖ spends`.
fn handoff(app: [u8; 32], entries: &[SpendEntry]) -> MessageBundle {
    let payload = [app.as_slice(), &HEADER_FRAME.to_be_bytes(), &relay(entries)].concat();
    bundle(vec![Request::CommitteeHandoff(payload)])
}

fn fake_drains(payload: &[u8]) -> Vec<FrameHeader> {
    if payload.len() < 40 {
        return Vec::new();
    }
    vec![FrameHeader {
        address: payload[..32].to_vec(),
        frame_number: u64::from_be_bytes(payload[32..40].try_into().unwrap()),
        spends: payload[40..].to_vec(),
        ..Default::default()
    }]
}

#[derive(Default)]
struct FakeDecisions(HashMap<([u8; 32], [u8; 32]), u64>);

impl FakeDecisions {
    fn committed(mut self, app: [u8; 32], tx: u8, frame: u64) -> Self {
        self.0.insert((app, [tx; 32]), frame);
        self
    }
}

impl Decisions for FakeDecisions {
    fn committed_frame(&self, application: &[u8; 32], tx_id: &[u8; 32]) -> Result<Option<u64>> {
        Ok(self.0.get(&(*application, *tx_id)).copied())
    }
}

fn global_frame(n: u64, requests: Vec<MessageBundle>) -> GlobalFrame {
    GlobalFrame {
        header: Some(GlobalFrameHeader {
            frame_number: n,
            timestamp: n as i64 * 10_000,
            ..Default::default()
        }),
        requests,
    }
}

fn outcome(status: RequestStatus) -> RequestOutcome {
    RequestOutcome {
        status,
        error: String::new(),
    }
}

/// A frame with a claim, fees, a shield and the cases that must not count,
/// its outcomes, and the decisions GLOBAL recorded for it at `n`.
fn fixture(n: u64) -> (GlobalFrame, Vec<RequestOutcome>, FakeDecisions) {
    let transfer = entry(TYPE_LATTICE_TRANSACTION, 1, 1, 10);
    let shield = entry(TYPE_LATTICE_SHIELD, 2, 3, 4);
    let mint_claim = entry(TYPE_LATTICE_MINT_CLAIM, 3, 1, 25);
    let rejected = entry(TYPE_LATTICE_TRANSACTION, 4, 1, 1_000);
    let recarried = entry(TYPE_LATTICE_SHIELD, 5, 2, 2_000);
    let drained = entry(TYPE_LATTICE_TRANSACTION, 6, 1, 7);
    let custom = entry(TYPE_LATTICE_TRANSACTION, 7, 1, 3_000);
    let frame = global_frame(
        n,
        vec![
            mint_bundle(&[700, 300], 25),
            // A failed mint debits nothing.
            mint_bundle(&[5_000], 50),
            shard(
                QUIL_TOKEN,
                &[transfer.clone(), shield, mint_claim, rejected, recarried],
            ),
            // The same operation relayed again by another header.
            shard(QUIL_TOKEN, &[transfer]),
            // Another token's fee is in its own units.
            shard(CUSTOM_APP, std::slice::from_ref(&custom)),
            handoff(QUIL_TOKEN, &[drained]),
        ],
    );
    let outcomes = vec![
        outcome(Succeeded),
        outcome(Failed),
        outcome(Succeeded),
        outcome(Succeeded),
        outcome(Succeeded),
        outcome(Succeeded),
    ];
    let decisions = FakeDecisions::default()
        .committed(QUIL_TOKEN, 1, n)
        .committed(QUIL_TOKEN, 2, n)
        .committed(QUIL_TOKEN, 3, n)
        .committed(QUIL_TOKEN, 5, n - 5)
        .committed(QUIL_TOKEN, 6, n)
        .committed(CUSTOM_APP, 7, n);
    (frame, outcomes, decisions)
}

fn expected() -> Counts {
    Counts {
        claims: 2,
        claimed_subunits: 1_000,
        // Mint fee 25 + transfer 10 + shield 4 + drained transfer 7.
        fees_paid_subunits: 46,
        shielded_legacy_coins: 3,
        unknown_frames: 0,
    }
}

#[test]
fn a_frame_counts_succeeded_mints_and_committed_quil_relays() {
    let (frame, outcomes, decisions) = fixture(N);
    let counts = frame_ops(&frame, Some(&outcomes), &decisions, fake_drains).unwrap();
    println!("TOKEN-OPS-REACH frame_ops {counts:?}");
    assert_eq!(counts.claims, 2, "claims of the succeeded mint");
    assert_eq!(counts.claimed_subunits, 1_000, "700 + 300 claimed");
    assert_eq!(
        counts.fees_paid_subunits, 46,
        "mint fee and committed QUIL fees, a mint claim's relayed fee once"
    );
    assert_eq!(
        counts.shielded_legacy_coins, 3,
        "the committed shield's sources"
    );
    assert_eq!(counts, expected());
}

#[test]
fn a_frame_without_outcomes_is_unknown_only_with_a_reward_mint() {
    let (frame, _, decisions) = fixture(N);
    let counts = frame_ops(&frame, None, &decisions, fake_drains).unwrap();
    println!("TOKEN-OPS-REACH frame_ops without outcomes {counts:?}");
    assert_eq!(
        counts,
        Counts {
            claims: 0,
            claimed_subunits: 0,
            unknown_frames: 1,
            fees_paid_subunits: 21,
            ..expected()
        },
        "relays count from their decisions; the mints' result is unknown",
    );
    let relays_only = global_frame(N, frame.requests[2..].to_vec());
    let counts = frame_ops(&relays_only, None, &decisions, fake_drains).unwrap();
    assert_eq!(counts.unknown_frames, 0);
    assert_eq!(counts.shielded_legacy_coins, 3);
}

#[derive(Default)]
struct MemSource {
    frames: HashMap<u64, (GlobalFrame, Vec<RequestOutcome>)>,
}

impl MemSource {
    fn with(mut self, frame: GlobalFrame, outcomes: Vec<RequestOutcome>) -> Self {
        let n = frame.header.as_ref().unwrap().frame_number;
        self.frames.insert(n, (frame, outcomes));
        self
    }

    fn empty(mut self, frames: std::ops::RangeInclusive<u64>) -> Self {
        for n in frames {
            self.frames
                .insert(n, (global_frame(n, Vec::new()), Vec::new()));
        }
        self
    }
}

impl FrameSource for MemSource {
    fn frame(&self, n: u64) -> quil_types::error::Result<Option<GlobalFrame>> {
        Ok(self.frames.get(&n).map(|(f, _)| f.clone()))
    }

    fn outcomes(&self, n: u64) -> Vec<RequestOutcome> {
        self.frames
            .get(&n)
            .map(|(_, o)| o.clone())
            .unwrap_or_default()
    }
}

fn far() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

fn advance(ledger: &mut Ledger, source: &MemSource, d: &FakeDecisions, m: u64, floor: u64) -> Step {
    let reads = Reads {
        source,
        decisions: d,
        drains: fake_drains,
    };
    ledger.advance(&reads, m, floor, u64::MAX, far())
}

#[test]
fn the_ledger_counts_by_epoch_and_waits_for_a_missing_frame() {
    let (frame, outcomes, decisions) = fixture(N);
    let source = MemSource::default()
        .empty(80..=99)
        .with(frame, outcomes)
        .empty(101..=104)
        .empty(106..=200);
    let mut ledger = Ledger::new(80, 80);
    let step = advance(&mut ledger, &source, &decisions, 120, 0);
    println!("TOKEN-OPS-REACH advance {step:?}");
    assert_eq!(step.waiting, Some(105), "missing within the grace: waits");
    assert_eq!(ledger.through_frame, Some(104));
    assert_eq!(ledger.totals, expected());
    assert_eq!(ledger.epochs.len(), 1, "one epoch row with operations");
    assert_eq!(ledger.epochs[&(N / ledger.epoch_frames)], expected());
    assert!(ledger.complete(), "every frame since activation read");

    let step = advance(&mut ledger, &source, &decisions, 105 + OUTCOME_GRACE, 0);
    assert_eq!(step.unknown, vec![105], "past the grace: unknown");
    assert_eq!(ledger.through_frame, Some(105 + OUTCOME_GRACE));
    assert_eq!(ledger.totals.unknown_frames, 1);
    assert!(!ledger.complete(), "an unknown frame leaves it partial");
    assert_eq!(
        ledger.anchor,
        Some(Anchor {
            frame: 105 + OUTCOME_GRACE,
            timestamp: (105 + OUTCOME_GRACE) as i64 * 10_000,
        })
    );
}

#[test]
fn a_ledger_starting_after_activation_or_past_pruned_frames_is_partial() {
    let source = MemSource::default().empty(0..=200);
    let decisions = FakeDecisions::default();
    let mut late = Ledger::new(80, 90);
    let step = advance(&mut late, &source, &decisions, 120, 90);
    println!("TOKEN-OPS-REACH advance from a late start {step:?}");
    assert_eq!(
        late.through_frame,
        Some(120),
        "a late start reads through the materialized frame"
    );
    assert_eq!(late.totals.unknown_frames, 0);
    assert!(!late.complete(), "frames 80..=89 were never read");

    let mut ledger = Ledger::new(80, 80);
    advance(&mut ledger, &source, &decisions, 120, 0);
    assert!(ledger.complete());
    let step = advance(&mut ledger, &source, &decisions, 200, 150);
    assert_eq!(step.pruned, Some((121, 149)));
    assert_eq!(ledger.totals.unknown_frames, 29);
    assert_eq!(ledger.through_frame, Some(200));
    let rows: u64 = ledger.epochs.values().map(|c| c.unknown_frames).sum();
    assert_eq!(rows, 29, "the epoch rows hold the pruned frames");
    assert!(!ledger.complete());
}

#[test]
fn an_outcome_less_frame_with_a_mint_waits_then_counts_unknown() {
    let (frame, _, decisions) = fixture(N);
    let source = MemSource::default()
        .empty(80..=99)
        .with(frame, Vec::new())
        .empty(101..=200);
    let mut ledger = Ledger::new(80, 80);
    let step = advance(&mut ledger, &source, &decisions, N + OUTCOME_GRACE - 1, 0);
    println!("TOKEN-OPS-REACH advance to an outcome-less mint {step:?}");
    assert_eq!(
        step.waiting,
        Some(N),
        "a mint without outcomes waits for the grace"
    );
    let step = advance(&mut ledger, &source, &decisions, N + OUTCOME_GRACE, 0);
    assert_eq!(step.unknown, vec![N]);
    assert_eq!(ledger.totals.claims, 0);
    assert_eq!(ledger.totals.shielded_legacy_coins, 3);
    assert_eq!(ledger.totals.unknown_frames, 1);
}

fn temp_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("token-ops-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("ledger.json")
}

#[test]
fn the_ledger_file_restores_only_on_its_chain() {
    let (frame, outcomes, decisions) = fixture(N);
    let source = MemSource::default()
        .empty(80..=99)
        .with(frame, outcomes)
        .empty(101..=130);
    let mut ledger = Ledger::new(80, 80);
    advance(&mut ledger, &source, &decisions, 130, 0);
    let file = LedgerFile::new(temp_path("restore"), 0);
    file.write(&file.encode(&ledger).unwrap()).unwrap();

    let restored = file.load(&source, 80, Some(0));
    println!(
        "TOKEN-OPS-REACH load {}",
        matches!(restored, Loaded::Ledger(_))
    );
    assert_eq!(
        restored,
        Loaded::Ledger(Box::new(ledger.clone())),
        "the file restores the ledger it saved"
    );
    // Another chain stamps its frame 130 otherwise.
    let mut moved = global_frame(130, Vec::new());
    moved.header.as_mut().unwrap().timestamp += 1;
    let other = MemSource::default().with(moved, Vec::new());
    assert!(
        matches!(file.load(&other, 80, Some(0)), Loaded::Invalid(_)),
        "a file from another chain is refused"
    );
    // A store that no longer holds the frame cannot disprove it.
    assert_eq!(
        file.load(&MemSource::default(), 80, Some(131)),
        Loaded::Ledger(Box::new(ledger.clone()))
    );
    assert!(matches!(
        file.load(&source, 81, Some(0)),
        Loaded::Outdated(_)
    ));
    assert!(matches!(
        LedgerFile::new(file.path.clone(), 1).load(&source, 80, Some(0)),
        Loaded::Outdated(_)
    ));

    let mut tampered = ledger.clone();
    tampered.totals.claims += 1;
    file.write(&file.encode(&tampered).unwrap()).unwrap();
    assert!(matches!(
        file.load(&source, 80, Some(0)),
        Loaded::Invalid(_)
    ));
    std::fs::remove_dir_all(file.path.parent().unwrap()).unwrap();
}

#[test]
fn decisions_are_read_from_global_records() {
    use quil_hypergraph::{HypergraphCrdt, Location};
    use quil_types::store::HypergraphStore;
    let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
    let raw = db.inner();
    let store: Arc<dyn HypergraphStore> =
        Arc::new(quil_store::RocksHypergraphStore::new(raw.clone()));
    let crdt = HypergraphCrdt::new(store, Arc::new(quil_tries::ShaInclusionProver));
    crdt.set_forest(quil_forest::Forest::with_namespace(
        raw.clone(),
        quil_store::FOREST_NAMESPACE,
    ));
    let record = |tx: u8, decision: Decision| {
        crdt.add_vertex(
            &Location {
                app_address: GLOBAL,
                data_address: global_commit::decision_address(&QUIL_TOKEN, &[tx; 32]).unwrap(),
            },
            &global_commit::encode_decision_record(&decision).unwrap(),
        )
        .unwrap();
    };
    record(1, Decision::Committed { frame: 42 });
    record(
        2,
        Decision::Rejected {
            frame: 43,
            reason: "spent".into(),
        },
    );
    crdt.commit(1).unwrap();
    let committed = crdt.committed_frame(&QUIL_TOKEN, &[1; 32]).unwrap();
    println!("TOKEN-OPS-REACH committed_frame {committed:?}");
    assert_eq!(committed, Some(42), "a committed decision reads its frame");
    assert_eq!(crdt.committed_frame(&QUIL_TOKEN, &[2; 32]).unwrap(), None);
    assert_eq!(crdt.committed_frame(&QUIL_TOKEN, &[3; 32]).unwrap(), None);
}
