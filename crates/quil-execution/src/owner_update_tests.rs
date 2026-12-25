//! An owner's update of a hypergraph or compute application must apply, and
//! the application's write key must not reach the vertex holding the owner.

use super::*;
use crate::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
use quil_crypto::FalconSigner;
use quil_types::crypto::{NoopInclusionProver, Signer};
use quil_types::execution::{FrameExecutionContext, ShardExecutionEngine};

/// The keys a configuration names.
#[derive(Clone)]
pub(super) struct Keys {
    pub read: Vec<u8>,
    pub write: Vec<u8>,
    pub owner: Vec<u8>,
}

pub(super) fn keys(owner: &FalconSigner, write: &FalconSigner) -> Keys {
    Keys {
        read: vec![7; quil_crypto::SNTRUP761_PUBLIC_KEY_LEN],
        write: write.public_key().to_vec(),
        owner: owner.public_key().to_vec(),
    }
}

/// A schema of one class with `fields` numeric fields.
pub(super) fn schema(fields: usize) -> Vec<u8> {
    let mut text = "@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n\
         @prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n\
         @prefix qcl: <https://types.quilibrium.com/qcl/> .\n\
         :Note a rdfs:Class .\n"
        .to_string();
    for order in 0..fields {
        text.push_str(&format!(
            ":Field{order} a rdfs:Property ;\n  rdfs:domain qcl:Uint ;\n  qcl:size 8 ;\n  \
             qcl:order {order} ;\n  rdfs:range :Note .\n"
        ));
    }
    text.into_bytes()
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Kind {
    Hypergraph,
    Compute,
}

pub(super) const KINDS: [Kind; 2] = [Kind::Hypergraph, Kind::Compute];

impl Kind {
    pub fn base(self) -> [u8; 32] {
        match self {
            Kind::Hypergraph => crate::hypergraph_intrinsic::hypergraph_base_domain(),
            Kind::Compute => crate::domains::COMPUTE,
        }
    }

    pub fn tag(self) -> &'static [u8] {
        match self {
            Kind::Hypergraph => b"HYPERGRAPH_UPDATE",
            Kind::Compute => b"COMPUTE_UPDATE",
        }
    }

    /// The domain a deploy of `keys` derives, computed here rather than by
    /// the code under test; `owned`: with the owner key as third entry.
    pub fn domain(self, keys: &Keys, owned: bool) -> [u8; 32] {
        let mut tree = quil_tries::VectorCommitmentTree::new();
        let entries = [&keys.read, &keys.write, &keys.owner];
        for (index, key) in entries.iter().take(if owned { 3 } else { 2 }).enumerate() {
            let size = if index == 1 { 57 } else { key.len() };
            tree.insert(
                &[(index as u8) << 2],
                key,
                &[],
                &num_bigint::BigInt::from(size),
            )
            .unwrap();
        }
        let prefix = match self {
            Kind::Hypergraph => b"q_hypergraph".to_vec(),
            Kind::Compute => crate::domains::COMPUTE.to_vec(),
        };
        let digest = crate::hypergraph_state::tree_content_digest(&tree);
        quil_crypto::poseidon::hash_bytes_to_32(&[prefix, digest].concat()).unwrap()
    }

    pub fn deploy(self, keys: &Keys, rdf_schema: Vec<u8>) -> Vec<u8> {
        match self {
            Kind::Hypergraph => crate::hypergraph_intrinsic::HypergraphDeploy {
                config: Some(hypergraph_config(keys)),
                rdf_schema,
            }
            .to_canonical_bytes(),
            Kind::Compute => crate::compute_intrinsic::config::ComputeDeploy {
                config: compute_config(keys),
                rdf_schema,
            }
            .to_canonical_bytes(),
        }
        .unwrap()
    }

    /// An update to `keys` (if any) and `rdf_schema` (if not empty) signed by
    /// `signer` under `separator`.
    pub fn update(
        self,
        keys: Option<&Keys>,
        rdf_schema: Vec<u8>,
        signer: &FalconSigner,
        separator: &[u8],
    ) -> Vec<u8> {
        match self {
            Kind::Hypergraph => {
                let mut update = crate::hypergraph_intrinsic::HypergraphUpdate {
                    config: keys.map(hypergraph_config),
                    rdf_schema,
                    public_key_signature_bls48581: None,
                };
                let message = update.to_canonical_bytes_without_signature().unwrap();
                update.public_key_signature_bls48581 =
                    Some(crate::hypergraph_intrinsic::AggregateSignature {
                        signature: signer.sign_with_domain(&message, separator).unwrap(),
                        public_key: None,
                        bitmask: Vec::new(),
                    });
                update.to_canonical_bytes().unwrap()
            }
            Kind::Compute => {
                let mut update = crate::compute_intrinsic::config::ComputeUpdate {
                    config: keys.map(compute_config).unwrap_or_default(),
                    rdf_schema,
                    public_key_signature_bls48581: Vec::new(),
                };
                update.public_key_signature_bls48581 = signer
                    .sign_with_domain(&update.to_canonical_bytes().unwrap(), separator)
                    .unwrap();
                update.to_canonical_bytes().unwrap()
            }
        }
    }
}

fn hypergraph_config(keys: &Keys) -> crate::hypergraph_intrinsic::HypergraphConfiguration {
    crate::hypergraph_intrinsic::HypergraphConfiguration {
        read_public_key: keys.read.clone(),
        write_public_key: keys.write.clone(),
        owner_public_key: keys.owner.clone(),
    }
}

fn compute_config(keys: &Keys) -> Vec<u8> {
    crate::compute_intrinsic::config::ComputeConfiguration {
        read_public_key: keys.read.clone(),
        write_public_key: keys.write.clone(),
        owner_public_key: keys.owner.clone(),
    }
    .to_canonical_bytes()
    .unwrap()
}

/// One engine of `kind` over its own store, or over another's.
pub(super) struct Chain {
    pub kind: Kind,
    pub crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    pub engine: Box<dyn ShardExecutionEngine>,
}

impl Chain {
    pub fn new(kind: Kind) -> Self {
        Self::over(
            kind,
            Arc::new(quil_hypergraph::HypergraphCrdt::new(
                Arc::new(quil_hypergraph::testing::MemStore::new()),
                Arc::new(NoopInclusionProver),
            )),
        )
    }

    pub fn over(kind: Kind, crdt: Arc<quil_hypergraph::HypergraphCrdt>) -> Self {
        let key_manager = Arc::new(quil_crypto::DefaultKeyManager::new());
        let engine: Box<dyn ShardExecutionEngine> = match kind {
            Kind::Hypergraph => Box::new(
                HypergraphExecutionEngine::new_with_state(
                    ExecutionMode::Application,
                    crdt.clone(),
                    Arc::new(
                        crate::hypergraph_intrinsic::CrdtHypergraphConfigResolver::new(
                            crdt.clone(),
                        ),
                    ),
                )
                .with_key_manager(key_manager),
            ),
            Kind::Compute => Box::new(ComputeExecutionEngine::new_with_state(
                ExecutionMode::Application,
                crdt.clone(),
                key_manager,
                crate::testing::NoopExecutionCrypto::new().circuit_compiler,
            )),
        };
        Self { kind, crdt, engine }
    }

    /// Run `ops` as one bundle in the frame `context` names (fee
    /// multiplier 0).
    pub fn run(
        &self,
        context: FrameExecutionContext,
        address: &[u8; 32],
        ops: &[Vec<u8>],
    ) -> Result<()> {
        self.engine
            .process_message_with_context(
                context,
                &num_bigint::BigInt::from(0),
                address,
                &bundle(ops),
            )
            .map(|_| ())
    }

    /// Run `op` in frame `frame`, judged by its own number.
    pub fn apply(&self, frame: u64, address: &[u8; 32], op: Vec<u8>) -> Result<()> {
        self.run(at(frame, None), address, &[op])
    }

    fn state(&self) -> crate::hypergraph_state::HypergraphState {
        crate::hypergraph_state::HypergraphState::new(self.crdt.clone())
    }

    /// The committed metadata vertex of `domain`.
    pub fn vertex(&self, domain: &[u8; 32]) -> Option<Vec<u8>> {
        self.state()
            .get(
                domain,
                &crate::hypergraph_state::HYPERGRAPH_METADATA_ADDRESS,
                &crate::hypergraph_state::vertex_adds_discriminator().unwrap(),
            )
            .unwrap()
            .filter(|vertex| !vertex.is_empty())
    }

    /// Entry `index` of the committed metadata vertex.
    pub fn metadata(&self, domain: &[u8; 32], index: u8) -> Option<Vec<u8>> {
        tree(&self.vertex(domain)?)
            .get(&[index << 2])
            .map(<[u8]>::to_vec)
    }

    /// Entry `index` of the committed configuration.
    pub fn config(&self, domain: &[u8; 32], index: u8) -> Option<Vec<u8>> {
        tree(&self.metadata(domain, 16)?)
            .get(&[index << 2])
            .map(<[u8]>::to_vec)
    }

    /// The separator an owner signs an update of `domain` under: bound to
    /// the committed metadata vertex.
    pub fn separator(&self, domain: &[u8; 32]) -> Vec<u8> {
        let binding = crate::config_replay::stored_binding(&self.state(), domain).unwrap();
        crate::config_replay::update_signing_domain(domain, self.kind.tag(), binding.as_deref())
    }

    /// Deploy `keys` in frame 10 and return the domain it created.
    pub fn deployed(&self, keys: &Keys) -> [u8; 32] {
        let deploy = self.kind.deploy(keys, schema(1));
        self.apply(10, &self.kind.base(), deploy)
            .expect("harness: the deploy applies");
        [true, false]
            .map(|owned| self.kind.domain(keys, owned))
            .into_iter()
            .find(|domain| self.vertex(domain).is_some())
            .expect("harness: the deploy wrote its metadata vertex")
    }
}

fn tree(bytes: &[u8]) -> quil_tries::VectorCommitmentTree {
    quil_tries::VectorCommitmentTree {
        root: quil_tries::deserialize_go_tree(bytes).unwrap(),
    }
}

pub(super) fn bundle(ops: &[Vec<u8>]) -> Vec<u8> {
    CanonicalMessageBundle {
        requests: ops
            .iter()
            .map(|op| Some(CanonicalMessageRequest::wrap(op.clone()).unwrap()))
            .collect(),
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap()
}

pub(super) fn at(frame_number: u64, finalized_global_frame: Option<u64>) -> FrameExecutionContext {
    FrameExecutionContext {
        frame_number,
        finalized_global_frame,
        shard: quil_types::execution::ShardPath::WHOLE,
        venue: None,
        pomw_basis: None,
    }
}

/// A vertex write of one sealed field, or a removal, at `address` of
/// `domain`, signed by `write` as a client signs it.
pub(super) fn vertex_op(
    write: &FalconSigner,
    domain: &[u8; 32],
    address: &[u8; 32],
    remove: bool,
) -> Vec<u8> {
    use crate::hypergraph_intrinsic as hg;
    if remove {
        let message = [
            hg::vertex_remove_domain_separator(domain).unwrap(),
            hg::vertex_remove_signing_message(domain, address).unwrap(),
        ]
        .concat();
        return hg::VertexRemove {
            domain: domain.to_vec(),
            data_address: address.to_vec(),
            signature: write.sign_with_domain(&message, &[]).unwrap(),
        }
        .to_canonical_bytes()
        .unwrap();
    }
    let reader = quil_crypto::sntrup761::Sntrup761KeyPair::generate();
    let field = hg::confidential::seal(b"note", &reader.public, &[0x11; 32], &[0x22; 12]).unwrap();
    let chunks = vec![hg::confidential::encode(&field)];
    let message = [
        hg::vertex_add_domain_separator(domain).unwrap(),
        hg::vertex_add_signing_message(domain, address, &chunks).unwrap(),
    ]
    .concat();
    hg::VertexAdd {
        domain: domain.to_vec(),
        data_address: address.to_vec(),
        data: hg::conversions::pack_vertex_add_proof_chunks(&chunks).unwrap(),
        signature: write.sign_with_domain(&message, &[]).unwrap(),
    }
    .to_canonical_bytes()
    .unwrap()
}

fn owner_rotates_the_write_key(kind: Kind) {
    let owner = FalconSigner::generate();
    let (old, new) = (FalconSigner::generate(), FalconSigner::generate());
    let chain = Chain::new(kind);
    let domain = chain.deployed(&keys(&owner, &old));
    let update = kind.update(
        Some(&keys(&owner, &new)),
        Vec::new(),
        &owner,
        &chain.separator(&domain),
    );
    let result = chain.apply(11, &domain, update);
    assert!(
        result.is_ok() && chain.config(&domain, 1) == Some(new.public_key().to_vec()),
        "OWNER-UPDATE-REFUSED ({kind:?}): the owner a deploy names could not replace its \
         write key: {result:?}"
    );
}

#[test]
fn a_hypergraph_owner_updates_what_it_deployed() {
    owner_rotates_the_write_key(Kind::Hypergraph);
}

#[test]
fn a_compute_owner_updates_what_it_deployed() {
    owner_rotates_the_write_key(Kind::Compute);
}

/// The metadata vertex holds the owner key, so no vertex op the write key
/// signs may replace or remove it, whether or not the strict validation epoch
/// is set.
#[test]
fn the_write_key_never_reaches_the_vertex_holding_the_owner() {
    quil_types::consensus::set_strict_validation_epoch_for_thread(Some(u64::MAX));
    for remove in [false, true] {
        let (owner, write) = (FalconSigner::generate(), FalconSigner::generate());
        let chain = Chain::new(Kind::Hypergraph);
        let domain = chain.deployed(&keys(&owner, &write));
        for (frame, data_removal) in [(11, false), (12, true)] {
            chain
                .apply(
                    frame,
                    &domain,
                    vertex_op(&write, &domain, &[0xBB; 32], data_removal),
                )
                .expect("harness: a data op signed by the write key applies");
        }
        let before = chain.vertex(&domain);
        let metadata = crate::hypergraph_state::HYPERGRAPH_METADATA_ADDRESS;
        let result = chain.apply(13, &domain, vertex_op(&write, &domain, &metadata, remove));
        assert!(
            result.is_err() && chain.vertex(&domain) == before,
            "OWNER-VERTEX-WRITABLE: the write key's op at the metadata address (remove \
             {remove}) applied: {result:?}"
        );
    }
    quil_types::consensus::set_strict_validation_epoch_for_thread(None);
}

/// With the owner key frame not reached a deploy stores the vertex, at the
/// domain, that builds without the owner key store: these values are theirs.
#[test]
fn an_unscheduled_owner_key_frame_changes_nothing() {
    use sha2::Digest;
    std::env::set_var("QUIL_OWNER_KEY_FRAME", u64::MAX.to_string());
    let named = Keys {
        read: vec![7; 1158],
        write: vec![8; 897],
        owner: vec![9; 897],
    };
    let ownerless = Keys {
        owner: Vec::new(),
        ..named.clone()
    };
    let mut seen = Vec::new();
    for kind in KINDS {
        for keys in [&named, &ownerless] {
            let chain = Chain::new(kind);
            let domain = chain.deployed(keys);
            let vertex = sha2::Sha256::digest(chain.vertex(&domain).unwrap());
            seen.push(format!("{} {}", hex::encode(domain), hex::encode(vertex)));
            let signer = FalconSigner::generate();
            let update = kind.update(Some(keys), schema(2), &signer, &chain.separator(&domain));
            assert!(
                chain.apply(11, &domain, update).is_err(),
                "BASE-VERDICT ({kind:?}): an update applied"
            );
        }
    }
    // Domain and SHA-256 of the vertex; the owner a deploy names is in neither.
    let hypergraph = "01e53ea08b5d2bb6e5719561980771117ad8bc8e311fc91fc942c320177ce191 \
                      f9e225dd5c47885262ce5c1bfc28713c0213a6a9a8100984903281168c6989d8";
    let compute = "0dbc24d2fc8a0ed005f4d49edb1747ca9cf95b0421f4d3898aa39bcc12d3ceda \
                   28476eec0ff04b9588031adbd866bf771e4647cd9b1ce089cbecc5704e19bc49";
    assert_eq!(
        seen,
        [hypergraph, hypergraph, compute, compute],
        "BASE-VERTEX: a deploy's domain or metadata vertex changed"
    );
}
