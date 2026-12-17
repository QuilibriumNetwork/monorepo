//! A settlement's consumption marker at an address that already carries a
//! removal record, through the application engine: the store hides such a
//! vertex from ordinary reads, and the claim check must still find it.

use super::*;
use crate::hypergraph_intrinsic as hg;
use crate::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
use crate::token_intrinsic::{settlement_claim::*, settlement_record::*};
use quil_crypto::FalconSigner;
use quil_types::crypto::{NoopInclusionProver, Signer};
use quil_types::execution::{FrameExecutionContext, ShardExecutionEngine, ShardPath};
use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};

const APP: [u8; 32] = [0xAA; 32];
const NETWORK: [u8; 32] = [1; 32];
const RECEIPT: [u8; 32] = [0x5E; 32];
/// The finalized anchor of the executing frame, where the record is certified.
const ANCHOR: u64 = 9;
const PRICE: u64 = 3;

struct Resolver(Vec<u8>);
impl hg::HypergraphConfigResolver for Resolver {
    fn write_public_key(&self, _domain: &[u8]) -> Option<Vec<u8>> {
        Some(self.0.clone())
    }
}

/// An application engine, the application's write key and one paid bundle.
struct Fixture {
    engine: HypergraphExecutionEngine,
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    clock: Arc<quil_store::testing::InMemoryClockStore>,
    signer: FalconSigner,
    marker: [u8; 32],
    paid: Vec<u8>,
}

fn memory_crdt() -> Arc<quil_hypergraph::HypergraphCrdt> {
    Arc::new(quil_hypergraph::HypergraphCrdt::new(
        Arc::new(quil_hypergraph::testing::MemStore::new()),
        Arc::new(NoopInclusionProver),
    ))
}

fn durable_crdt(dir: &std::path::Path) -> Arc<quil_hypergraph::HypergraphCrdt> {
    let db = quil_store::RocksDb::open(dir).unwrap().inner();
    let crdt = quil_hypergraph::HypergraphCrdt::new(
        Arc::new(quil_store::RocksHypergraphStore::new(db.clone())),
        Arc::new(NoopInclusionProver),
    );
    crdt.set_forest(quil_forest::Forest::new(db));
    Arc::new(crdt)
}

fn engine(
    crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
    clock: &Arc<quil_store::testing::InMemoryClockStore>,
    signer: &FalconSigner,
) -> HypergraphExecutionEngine {
    let mut engine = HypergraphExecutionEngine::new_with_state(
        ExecutionMode::Application,
        crdt.clone(),
        Arc::new(Resolver(signer.public_key().to_vec())),
    );
    engine.set_global_clock_store(clock.clone());
    // A test network: its claims may cite frames from 0.
    engine.set_network(1);
    engine
}

impl Fixture {
    fn new() -> Self {
        Self::paying_for(memory_crdt(), |signer, _| vertex_add(signer, &[0xBB; 32]))
    }

    /// One over `crdt` whose bundle pays for the request `paid_for` makes of
    /// the application's key and the marker's address.
    fn paying_for(
        crdt: Arc<quil_hypergraph::HypergraphCrdt>,
        paid_for: impl FnOnce(&FalconSigner, &[u8; 32]) -> CanonicalMessageRequest,
    ) -> Self {
        let signer = FalconSigner::generate();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let engine = engine(&crdt, &clock, &signer);
        let marker = consumption_marker(&APP, &RECEIPT).unwrap();

        let mut bundle = CanonicalMessageBundle {
            requests: vec![None, Some(paid_for(&signer, &marker))],
            timestamp: 7,
        };
        let cost = request_cost(bundle.requests[1].as_ref().unwrap()).unwrap()
            + marker_record().unwrap().len() as u64;
        let entry = SettlementEntry {
            receipt: RECEIPT,
            parameter_context: quil_lattice_ct::confidential::transfer::parameter_context(
                &NETWORK,
                &crate::domains::QUIL_TOKEN,
            ),
            destination: APP,
            context: bundle_context(&bundle).unwrap(),
            settlement: u128::from(cost * PRICE),
            payment_address: [0; 32],
            payment: 0,
            claimant: [0; 32],
        };
        let blob = create_record(&entry).unwrap();
        let forest = quil_forest::Forest::in_memory();
        let root = forest
            .commit_shard_phase_raw(
                b"settlement-marker",
                quil_forest::Phase::VertexAdds,
                0,
                [(
                    RECEIPT.to_vec(),
                    quil_tries::vertex_leaf_value(&blob).unwrap(),
                )],
            )
            .unwrap();
        let membership = forest
            .build_vertex_membership_proof(
                b"settlement-marker",
                quil_forest::Phase::VertexAdds,
                0,
                &[crate::domains::GLOBAL, RECEIPT].concat(),
                &blob,
            )
            .unwrap();
        clock.seed_frame(GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: ANCHOR,
                prover_tree_commitment: root.to_vec(),
                ..Default::default()
            }),
            ..Default::default()
        });
        let claim = SettlementClaim {
            network: NETWORK,
            application: APP,
            cited_global_frame: ANCHOR,
            global_root: root,
            receipt: RECEIPT,
            settlement: entry.settlement,
            context: entry.context,
            payment_address: [0; 32],
            payment: 0,
            forest_proof: quil_forest::MembershipProof {
                inputs: vec![membership],
            }
            .to_bytes(),
            claimant_key_type: 0,
            claimant_public_key: Vec::new(),
            claimant_signature: Vec::new(),
        };
        bundle.requests[0] = Some(CanonicalMessageRequest::wrap(claim.encode().unwrap()).unwrap());
        Fixture {
            engine,
            crdt,
            clock,
            signer,
            marker,
            paid: bundle.to_canonical_bytes().unwrap(),
        }
    }

    fn process(&self, price: u64, message: &[u8]) -> Result<()> {
        let context = FrameExecutionContext {
            frame_number: ANCHOR + 1,
            finalized_global_frame: Some(ANCHOR),
            venue: None,
            shard: ShardPath::WHOLE,
            pomw_basis: None,
        };
        self.engine
            .process_message_with_context(context, &BigInt::from(price), &APP, message)
            .map(|_| ())
    }

    /// Leave a removal record at the marker's address before any claim.
    fn remove_marker_address(&self) {
        let remove = vertex_remove(&self.signer, &self.marker);
        self.process(0, &remove.to_canonical_bytes().unwrap())
            .unwrap();
    }

    /// Whether an ordinary read finds the marker.
    fn marker_visible(&self) -> bool {
        let view = crate::hypergraph_state::HypergraphState::new(self.crdt.clone());
        let disc = crate::hypergraph_state::vertex_adds_discriminator().unwrap();
        view.get(&APP, &self.marker, &disc).unwrap().is_some()
    }
}

fn sign(signer: &FalconSigner, separator: Vec<u8>, message: Vec<u8>) -> Vec<u8> {
    signer
        .sign_with_domain(&[separator, message].concat(), &[])
        .unwrap()
}

fn vertex_remove(signer: &FalconSigner, address: &[u8; 32]) -> CanonicalMessageRequest {
    let remove = hg::VertexRemove {
        domain: APP.to_vec(),
        data_address: address.to_vec(),
        signature: sign(
            signer,
            hg::vertex_remove_domain_separator(&APP).unwrap(),
            hg::vertex_remove_signing_message(&APP, address).unwrap(),
        ),
    };
    CanonicalMessageRequest::wrap(remove.to_canonical_bytes().unwrap()).unwrap()
}

fn vertex_add(signer: &FalconSigner, address: &[u8; 32]) -> CanonicalMessageRequest {
    let reader = quil_crypto::sntrup761::Sntrup761KeyPair::generate();
    let field = hg::confidential::seal(b"paid", &reader.public, &[0x11; 32], &[0x22; 12]).unwrap();
    let chunks = vec![hg::confidential::encode(&field)];
    let add = hg::VertexAdd {
        domain: APP.to_vec(),
        data_address: address.to_vec(),
        data: hg::conversions::pack_vertex_add_proof_chunks(&chunks).unwrap(),
        signature: sign(
            signer,
            hg::vertex_add_domain_separator(&APP).unwrap(),
            hg::vertex_add_signing_message(&APP, address, &chunks).unwrap(),
        ),
    };
    CanonicalMessageRequest::wrap(add.to_canonical_bytes().unwrap()).unwrap()
}

fn assert_consumed(result: Result<()>) {
    assert!(
        result
            .as_ref()
            .is_err_and(|e| e.to_string().contains("already consumed")),
        "marker_unread: {result:?}"
    );
}

/// The first claim is honest and lands; its marker then refuses the next.
#[test]
fn a_marker_at_a_removed_address_still_refuses_the_next_claim() {
    set_marker_read_frame_for_thread(Some(ANCHOR));
    let fixture = Fixture::new();
    fixture.remove_marker_address();
    fixture.process(PRICE, &fixture.paid).unwrap();
    assert!(!fixture.marker_visible(), "the removal record is gone");
    assert_consumed(fixture.process(PRICE, &fixture.paid));

    // Nor does a later write or removal at that address change the answer.
    let write = vertex_add(&fixture.signer, &fixture.marker);
    fixture
        .process(0, &write.to_canonical_bytes().unwrap())
        .unwrap();
    assert_consumed(fixture.process(PRICE, &fixture.paid));
    fixture.remove_marker_address();
    assert_consumed(fixture.process(PRICE, &fixture.paid));
}

/// Without a removal record both reads agree.
#[test]
fn a_marker_at_an_untouched_address_refuses_the_next_claim() {
    for from in [ANCHOR, ANCHOR + 1] {
        set_marker_read_frame_for_thread(Some(from));
        let fixture = Fixture::new();
        fixture.process(PRICE, &fixture.paid).unwrap();
        assert!(fixture.marker_visible());
        assert_consumed(fixture.process(PRICE, &fixture.paid));
    }
}

/// Frames before the marker read frame keep the outcome they committed.
#[test]
fn a_claim_before_the_marker_read_frame_is_judged_as_before() {
    set_marker_read_frame_for_thread(Some(ANCHOR + 1));
    let fixture = Fixture::new();
    fixture.remove_marker_address();
    fixture.process(PRICE, &fixture.paid).unwrap();
    fixture.process(PRICE, &fixture.paid).unwrap();
}

/// A bundle that writes or removes at its own claim's marker is refused and
/// leaves nothing. Where a removal record hides the marker it lands, and
/// the settlement is consumed all the same.
#[test]
fn a_bundle_that_writes_or_removes_its_own_marker_is_paid_once() {
    set_marker_read_frame_for_thread(Some(ANCHOR));
    for paid_for in [vertex_add, vertex_remove] {
        let fixture = Fixture::paying_for(memory_crdt(), paid_for);
        for _ in 0..2 {
            let refused = fixture.process(PRICE, &fixture.paid);
            assert!(
                refused.as_ref().is_err_and(|e| e
                    .to_string()
                    .contains("holds a settlement consumption marker")),
                "OWN-MARKER: {refused:?}"
            );
            assert!(
                !fixture.marker_visible(),
                "a refused bundle left its marker"
            );
        }

        let fixture = Fixture::paying_for(memory_crdt(), paid_for);
        fixture.remove_marker_address();
        fixture.process(PRICE, &fixture.paid).unwrap();
        assert_consumed(fixture.process(PRICE, &fixture.paid));
    }
}

/// A marker hidden by a removal record is still read once the store that
/// holds it is closed and opened again.
#[test]
fn a_marker_refuses_the_next_claim_after_the_store_is_reopened() {
    set_marker_read_frame_for_thread(Some(ANCHOR));
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::paying_for(durable_crdt(dir.path()), |signer, _| {
        vertex_add(signer, &[0xBB; 32])
    });
    fixture.remove_marker_address();
    fixture.process(PRICE, &fixture.paid).unwrap();
    fixture.crdt.commit(ANCHOR + 1).unwrap();

    // Every handle on the store goes before it is opened again.
    let closed = Arc::downgrade(&fixture.crdt);
    fixture.crdt = memory_crdt();
    fixture.engine = engine(&fixture.crdt, &fixture.clock, &fixture.signer);
    assert!(closed.upgrade().is_none(), "setup: the store is still open");
    fixture.crdt = durable_crdt(dir.path());
    fixture.engine = engine(&fixture.crdt, &fixture.clock, &fixture.signer);

    assert!(!fixture.marker_visible(), "the removal record is gone");
    assert_consumed(fixture.process(PRICE, &fixture.paid));
}
