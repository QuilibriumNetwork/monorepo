//! Consensus wire format — canonical bytes serialization matching Go's
//! protobuf types on GLOBAL_CONSENSUS and GLOBAL_FRAME bitmasks.
//!
//! Type prefixes from `protobufs/canonical_types.go`:
//! 0x030C = ProposalVote
//! 0x030D = QuorumCertificate
//! 0x030E = GlobalFrame (header + requests)
//! 0x0317 = GlobalProposal
//! 0x031C = TimeoutState
//! 0x031D = TimeoutCertificate

use std::sync::Arc;

use quil_execution::global_intrinsic::handoff::presence::EncodingGate;
use quil_types::error::{QuilError, Result};

// Type prefixes matching Go's canonical_types.go
pub const PROPOSAL_VOTE_TYPE: u32 = 0x030C;
pub const QUORUM_CERTIFICATE_TYPE: u32 = 0x030D;
pub const GLOBAL_FRAME_TYPE: u32 = 0x030E;
pub const GLOBAL_PROPOSAL_TYPE: u32 = 0x0317;
pub const TIMEOUT_STATE_TYPE: u32 = 0x031C;
pub const TIMEOUT_CERTIFICATE_TYPE: u32 = 0x031D;

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_bytes(out: &mut Vec<u8>, data: &[u8]) {
    put_u32(out, data.len() as u32);
    out.extend_from_slice(data);
}

fn read_u32(data: &[u8], cursor: &mut usize) -> Result<u32> {
    if *cursor + 4 > data.len() {
        return Err(QuilError::InvalidArgument("short read u32".into()));
    }
    let v = u32::from_be_bytes(data[*cursor..*cursor + 4].try_into().unwrap());
    *cursor += 4;
    Ok(v)
}
fn read_u64(data: &[u8], cursor: &mut usize) -> Result<u64> {
    if *cursor + 8 > data.len() {
        return Err(QuilError::InvalidArgument("short read u64".into()));
    }
    let v = u64::from_be_bytes(data[*cursor..*cursor + 8].try_into().unwrap());
    *cursor += 8;
    Ok(v)
}
fn read_i64(data: &[u8], cursor: &mut usize) -> Result<i64> {
    Ok(read_u64(data, cursor)? as i64)
}
fn read_bytes(data: &[u8], cursor: &mut usize) -> Result<Vec<u8>> {
    let len = read_u32(data, cursor)? as usize;
    if *cursor + len > data.len() {
        return Err(QuilError::InvalidArgument(format!(
            "short read bytes: need {} at offset {}, have {}",
            len,
            *cursor,
            data.len()
        )));
    }
    let v = data[*cursor..*cursor + len].to_vec();
    *cursor += len;
    Ok(v)
}

// =====================================================================
// BLS48581AggregateSignature (nested in QC/TC)
// =====================================================================

/// BLS48-581 aggregate signature with public key and bitmask.
#[derive(Debug, Clone, Default)]
pub struct AggregateSignature {
    pub public_key: Vec<u8>, // 585 bytes
    pub signature: Vec<u8>,  // 74 bytes
    pub bitmask: Vec<u8>,    // 32 bytes
}

impl AggregateSignature {
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        // Go writes: type_prefix, signature(LP), public_key(LP), bitmask(LP)
        put_u32(&mut out, 0x011C); // BLS48581AggregateSignatureType
                                   // Signature
        put_bytes(&mut out, &self.signature);
        // BLS48581G2PublicKey: [type=0x0117][key]
        let mut pk = Vec::new();
        put_u32(&mut pk, 0x0117);
        pk.extend_from_slice(&self.public_key);
        put_bytes(&mut out, &pk);
        // Bitmask
        put_bytes(&mut out, &self.bitmask);
        out
    }

    pub fn from_canonical_bytes(data: &[u8], cursor: &mut usize) -> Result<Self> {
        // Go writes: type_prefix(u32), signature(LP), public_key(LP), bitmask(LP)
        let _type_prefix = read_u32(data, cursor)?; // BLS48581AggregateSignatureType
        let signature = read_bytes(data, cursor)?;
        let pk_bytes = read_bytes(data, cursor)?;
        // pk_bytes contains the canonical encoding of BLS48581G2PublicKey
        // which has its own type prefix (4 bytes) + key_value
        let public_key = if pk_bytes.len() > 4 {
            pk_bytes[4..].to_vec() // skip BLS48581G2PublicKeyType prefix
        } else {
            pk_bytes
        };
        let bitmask = read_bytes(data, cursor)?;
        Ok(Self {
            public_key,
            signature,
            bitmask,
        })
    }

    /// Empty aggregate signature for genesis QC.
    pub fn empty() -> Self {
        Self {
            public_key: vec![0u8; 897],
            signature: vec![0u8; 666],
            bitmask: vec![0xffu8; 32],
        }
    }
}

// =====================================================================
// ProposalVote (0x030C) — sent on GLOBAL_CONSENSUS
// =====================================================================

/// A vote for a proposal. Mirrors `protobufs.ProposalVote`.
#[derive(Debug, Clone)]
pub struct ProposalVote {
    pub filter: Vec<u8>,
    pub rank: u64,
    pub frame_number: u64,
    pub selector: Vec<u8>, // 32 bytes — frame identity
    pub timestamp: u64,
    pub signature: Vec<u8>, // BLS48581AddressedSignature bytes
    pub address: Vec<u8>,   // 32 bytes — prover address
    /// PoRep storage openings this voter attaches to its app-shard vote
    /// (a serialized `global::StorageAttestation`). The vote-aggregator
    /// collects these and assembles the frame's `StorageAttestation` +
    /// 74-byte aggregate `storage_attestation_root` when the QC forms.
    /// Empty for global / timeout votes and pre-activation app votes — and
    /// when empty it is NOT written, so the encoding is byte-identical to
    /// the legacy `ProposalVote`. Trailing + tolerant-decoded; safe because
    /// the only embedded use (`TimeoutState.vote`) is length-prefixed.
    pub openings: Vec<u8>,
}

impl ProposalVote {
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        put_u32(&mut out, PROPOSAL_VOTE_TYPE);
        put_bytes(&mut out, &self.filter);
        put_u64(&mut out, self.rank);
        put_u64(&mut out, self.frame_number);
        put_bytes(&mut out, &self.selector);
        put_u64(&mut out, self.timestamp);
        // Go writes u32(0) for nil PublicKeySignatureBls48581 (see
        // protobufs/global.go:ProposalVote.ToCanonicalBytes line ~3795).
        // We treat an empty signature + empty address as "absent"
        // to preserve byte-identical round-tripping.
        if self.signature.is_empty() && self.address.is_empty() {
            put_u32(&mut out, 0);
        } else {
            // BLS48581AddressedSignature: [type=0x011B][len sig][sig][len addr][addr]
            let mut sig = Vec::new();
            put_u32(&mut sig, 0x011B);
            put_bytes(&mut sig, &self.signature);
            put_bytes(&mut sig, &self.address);
            put_bytes(&mut out, &sig);
        }
        // PoRep openings — appended ONLY when present, so an empty-openings
        // vote serializes byte-identically to the legacy wire form.
        if !self.openings.is_empty() {
            put_bytes(&mut out, &self.openings);
        }
        Ok(out)
    }

    pub fn from_canonical_bytes(data: &[u8]) -> Result<Self> {
        let mut c = 0usize;
        let tp = read_u32(data, &mut c)?;
        if tp != PROPOSAL_VOTE_TYPE {
            return Err(QuilError::InvalidArgument(format!(
                "bad vote type 0x{:08x}",
                tp
            )));
        }
        let filter = read_bytes(data, &mut c)?;
        let rank = read_u64(data, &mut c)?;
        let frame_number = read_u64(data, &mut c)?;
        let selector = read_bytes(data, &mut c)?;
        let timestamp = read_u64(data, &mut c)?;
        let sig_bytes = read_bytes(data, &mut c)?;
        // Absent signature on the wire: u32(0) → empty inner bytes.
        // Matches Go's nil-pointer serialization.
        let (signature, address) = if sig_bytes.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            let mut sc = 0usize;
            let _sig_type = read_u32(&sig_bytes, &mut sc)?;
            let signature = read_bytes(&sig_bytes, &mut sc)?;
            let address = read_bytes(&sig_bytes, &mut sc)?;
            (signature, address)
        };
        // Tolerant trailing field: PoRep openings, present only on post-
        // activation app-shard votes. Absent on legacy / global / timeout
        // votes — the cursor is already at the end, so this reads nothing.
        let openings = if c < data.len() {
            read_bytes(data, &mut c)?
        } else {
            Vec::new()
        };
        Ok(Self {
            filter,
            rank,
            frame_number,
            selector,
            timestamp,
            signature,
            address,
            openings,
        })
    }

    /// Build a wire `ProposalVote` from the proto representation (as returned by
    /// `GlobalService.GetGlobalProposal`). Inverse of the proto produced by the
    /// engine; lets the catch-up sync client reconstruct a `SignedProposal`.
    pub fn from_proto(v: &quil_types::proto::global::ProposalVote) -> Self {
        let (signature, address) = match v.public_key_signature_bls48581.as_ref() {
            Some(s) => (s.signature.clone(), s.address.clone()),
            None => (Vec::new(), Vec::new()),
        };
        Self {
            filter: v.filter.clone(),
            rank: v.rank,
            frame_number: v.frame_number,
            selector: v.selector.clone(),
            timestamp: v.timestamp,
            signature,
            address,
            // The proto ProposalVote has no openings field; reconstructed
            // votes (catch-up sync) carry none.
            openings: Vec::new(),
        }
    }

    /// Convert to the proto representation for persistence
    /// (`ClockStore::put_proposal_vote`), so it can later be served by
    /// `GetGlobalProposal`. Inverse of [`Self::from_proto`].
    pub fn to_proto(&self) -> quil_types::proto::global::ProposalVote {
        let public_key_signature_bls48581 = if self.signature.is_empty() && self.address.is_empty()
        {
            None
        } else {
            Some(quil_types::proto::keys::Bls48581AddressedSignature {
                signature: self.signature.clone(),
                address: self.address.clone(),
            })
        };
        quil_types::proto::global::ProposalVote {
            filter: self.filter.clone(),
            rank: self.rank,
            frame_number: self.frame_number,
            selector: self.selector.clone(),
            timestamp: self.timestamp,
            public_key_signature_bls48581,
        }
    }
}

// =====================================================================
// QuorumCertificate (0x030D) — nested in proposals/timeouts
// =====================================================================

/// Quorum certificate. Mirrors `protobufs.QuorumCertificate`.
#[derive(Debug, Clone)]
pub struct QuorumCertificate {
    pub filter: Vec<u8>,
    pub rank: u64,
    pub frame_number: u64,
    pub selector: Vec<u8>, // 32 bytes
    pub timestamp: u64,
    pub aggregate_signature: AggregateSignature,
}

impl QuorumCertificate {
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        put_u32(&mut out, QUORUM_CERTIFICATE_TYPE);
        put_bytes(&mut out, &self.filter);
        put_u64(&mut out, self.rank);
        put_u64(&mut out, self.frame_number);
        put_bytes(&mut out, &self.selector);
        put_u64(&mut out, self.timestamp);
        let agg = self.aggregate_signature.to_canonical_bytes();
        put_bytes(&mut out, &agg);
        Ok(out)
    }

    pub fn from_canonical_bytes(data: &[u8]) -> Result<Self> {
        let mut c = 0usize;
        let tp = read_u32(data, &mut c)?;
        if tp != QUORUM_CERTIFICATE_TYPE {
            return Err(QuilError::InvalidArgument(format!(
                "bad QC type 0x{:08x}",
                tp
            )));
        }
        let filter = read_bytes(data, &mut c)?;
        let rank = read_u64(data, &mut c)?;
        let frame_number = read_u64(data, &mut c)?;
        let selector = read_bytes(data, &mut c)?;
        let timestamp = read_u64(data, &mut c)?;
        let agg_bytes = read_bytes(data, &mut c)?;
        let mut ac = 0usize;
        let aggregate_signature = AggregateSignature::from_canonical_bytes(&agg_bytes, &mut ac)?;
        Ok(Self {
            filter,
            rank,
            frame_number,
            selector,
            timestamp,
            aggregate_signature,
        })
    }

    /// Genesis QC for bootstrapping the consensus loop.
    pub fn genesis(frame_number: u64, frame_identity: Vec<u8>) -> Self {
        Self {
            filter: Vec::new(),
            rank: 0,
            frame_number,
            selector: frame_identity,
            timestamp: 0,
            aggregate_signature: AggregateSignature::empty(),
        }
    }

    /// Build a wire `QuorumCertificate` from the proto representation
    /// stored in the clock store (the form produced by
    /// `RocksClockStore::get_quorum_certificate`). Used by the
    /// activation path to feed a real BLS-aggregated QC into the
    /// pacemaker on restart so the loop boots with a verifiable
    /// previous-round QC rather than a zero-signature stub.
    pub fn from_proto(qc: &quil_types::proto::global::QuorumCertificate) -> Self {
        let (public_key, signature, bitmask) = match qc.aggregate_signature.as_ref() {
            Some(agg) => (
                agg.public_key
                    .as_ref()
                    .map(|pk| pk.key_value.clone())
                    .unwrap_or_default(),
                agg.signature.clone(),
                agg.bitmask.clone(),
            ),
            None => (Vec::new(), Vec::new(), Vec::new()),
        };
        Self {
            filter: qc.filter.clone(),
            rank: qc.rank,
            frame_number: qc.frame_number,
            selector: qc.selector.clone(),
            timestamp: qc.timestamp,
            aggregate_signature: AggregateSignature {
                public_key,
                signature,
                bitmask,
            },
        }
    }

    /// Build a wire `QuorumCertificate` from a `dyn quil_consensus::models::
    /// QuorumCertificate` trait object. Used by producer paths that need to
    /// embed a previously-aggregated QC (e.g. the latest QC inside a
    /// `TimeoutState`) into wire bytes.
    pub fn from_trait_object(qc: &dyn quil_consensus::models::QuorumCertificate) -> Self {
        let agg = qc.aggregated_signature();
        Self {
            filter: qc.filter().to_vec(),
            rank: qc.rank(),
            frame_number: qc.frame_number(),
            selector: qc.identity().clone(),
            timestamp: qc.timestamp(),
            aggregate_signature: AggregateSignature {
                public_key: agg.public_key().to_vec(),
                signature: agg.signature().to_vec(),
                bitmask: agg.bitmask().to_vec(),
            },
        }
    }
}

// =====================================================================
// TimeoutCertificate (0x031D) — nested in proposals/timeouts
// =====================================================================

/// Timeout certificate. Mirrors `protobufs.TimeoutCertificate`.
#[derive(Debug, Clone)]
pub struct TimeoutCertificate {
    pub filter: Vec<u8>,
    pub rank: u64,
    pub latest_ranks: Vec<u64>,
    pub latest_quorum_certificate: Option<QuorumCertificate>,
    pub timestamp: u64,
    pub aggregate_signature: AggregateSignature,
}

impl TimeoutCertificate {
    /// Build a wire `TimeoutCertificate` from the proto representation (as
    /// returned by `GlobalService.GetGlobalProposal` in a proposal's
    /// `prior_rank_timeout_certificate`). Lets the catch-up sync client
    /// reconstruct a `SignedProposal`.
    pub fn from_proto(tc: &quil_types::proto::global::TimeoutCertificate) -> Self {
        let (public_key, signature, bitmask) = match tc.aggregate_signature.as_ref() {
            Some(agg) => (
                agg.public_key
                    .as_ref()
                    .map(|pk| pk.key_value.clone())
                    .unwrap_or_default(),
                agg.signature.clone(),
                agg.bitmask.clone(),
            ),
            None => (Vec::new(), Vec::new(), Vec::new()),
        };
        Self {
            filter: tc.filter.clone(),
            rank: tc.rank,
            latest_ranks: tc.latest_ranks.clone(),
            latest_quorum_certificate: tc
                .latest_quorum_certificate
                .as_ref()
                .map(QuorumCertificate::from_proto),
            timestamp: tc.timestamp,
            aggregate_signature: AggregateSignature {
                public_key,
                signature,
                bitmask,
            },
        }
    }

    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        put_u32(&mut out, TIMEOUT_CERTIFICATE_TYPE);
        put_bytes(&mut out, &self.filter);
        put_u64(&mut out, self.rank);
        put_u32(&mut out, self.latest_ranks.len() as u32);
        for &r in &self.latest_ranks {
            put_u64(&mut out, r);
        }
        match &self.latest_quorum_certificate {
            Some(qc) => {
                let qc_bytes = qc.to_canonical_bytes()?;
                put_bytes(&mut out, &qc_bytes);
            }
            None => put_u32(&mut out, 0),
        }
        put_u64(&mut out, self.timestamp);
        let agg = self.aggregate_signature.to_canonical_bytes();
        put_bytes(&mut out, &agg);
        Ok(out)
    }

    pub fn from_canonical_bytes(data: &[u8]) -> Result<Self> {
        let mut c = 0usize;
        let tp = read_u32(data, &mut c)?;
        if tp != TIMEOUT_CERTIFICATE_TYPE {
            return Err(QuilError::InvalidArgument(format!(
                "bad TC type 0x{:08x}",
                tp
            )));
        }
        let filter = read_bytes(data, &mut c)?;
        let rank = read_u64(data, &mut c)?;
        let count = read_u32(data, &mut c)? as usize;
        // Allocation-bomb guard: each entry is a u64 (8 bytes), so a count above
        // `remaining / 8` is impossible — reject before `Vec::with_capacity`.
        if count > data.len().saturating_sub(c) / 8 {
            return Err(QuilError::InvalidArgument(format!(
                "TimeoutCertificate: latest_ranks count {} exceeds remaining bytes",
                count
            )));
        }
        let mut latest_ranks = Vec::with_capacity(count);
        for _ in 0..count {
            latest_ranks.push(read_u64(data, &mut c)?);
        }
        let qc_bytes = read_bytes(data, &mut c)?;
        let latest_quorum_certificate = if qc_bytes.is_empty() {
            None
        } else {
            Some(QuorumCertificate::from_canonical_bytes(&qc_bytes)?)
        };
        let timestamp = read_u64(data, &mut c)?;
        let agg_bytes = read_bytes(data, &mut c)?;
        let mut ac = 0usize;
        let aggregate_signature = AggregateSignature::from_canonical_bytes(&agg_bytes, &mut ac)?;
        Ok(Self {
            filter,
            rank,
            latest_ranks,
            latest_quorum_certificate,
            timestamp,
            aggregate_signature,
        })
    }

    /// Build a wire `TimeoutCertificate` from a `dyn quil_consensus::models::
    /// TimeoutCertificate` trait object. The embedded QC is converted via
    /// [`QuorumCertificate::from_trait_object`].
    pub fn from_trait_object(tc: &dyn quil_consensus::models::TimeoutCertificate) -> Self {
        let agg = tc.aggregated_signature();
        let latest_quorum_certificate = Some(QuorumCertificate::from_trait_object(
            tc.latest_quorum_cert(),
        ));
        Self {
            filter: tc.filter().to_vec(),
            rank: tc.rank(),
            latest_ranks: tc.latest_ranks().to_vec(),
            latest_quorum_certificate,
            // Go's TC embeds no separate timestamp on the trait surface;
            // wire field defaults to 0 (matches Go behavior — the per-replica
            // timestamps live inside the embedded QC and signers).
            timestamp: 0,
            aggregate_signature: AggregateSignature {
                public_key: agg.public_key().to_vec(),
                signature: agg.signature().to_vec(),
                bitmask: agg.bitmask().to_vec(),
            },
        }
    }
}

// =====================================================================
// Trait bridge — wire types → quil_consensus trait objects
// =====================================================================

/// Bridge aggregate signature for wire types.
#[derive(Debug)]
struct WireAggregateSignature {
    public_key: Vec<u8>,
    signature: Vec<u8>,
    bitmask: Vec<u8>,
}

impl quil_consensus::models::AggregatedSignature for WireAggregateSignature {
    fn signature(&self) -> &[u8] {
        &self.signature
    }
    fn public_key(&self) -> &[u8] {
        &self.public_key
    }
    fn bitmask(&self) -> &[u8] {
        &self.bitmask
    }
}

impl QuorumCertificate {
    /// Convert this wire QC into a `dyn quil_consensus::models::QuorumCertificate`
    /// trait object suitable for submission to the event loop handle.
    pub fn into_trait_object(self) -> Arc<dyn quil_consensus::models::QuorumCertificate> {
        Arc::new(WireQcAdapter {
            filter: self.filter,
            rank: self.rank,
            frame_number: self.frame_number,
            identity: self.selector.clone(),
            timestamp: self.timestamp,
            agg_sig: Arc::new(WireAggregateSignature {
                public_key: self.aggregate_signature.public_key,
                signature: self.aggregate_signature.signature,
                bitmask: self.aggregate_signature.bitmask,
            }),
        })
    }
}

impl TimeoutCertificate {
    /// Convert this wire TC into a `dyn quil_consensus::models::TimeoutCertificate`
    /// trait object suitable for submission to the event loop handle.
    pub fn into_trait_object(self) -> Arc<dyn quil_consensus::models::TimeoutCertificate> {
        let latest_qc: Arc<dyn quil_consensus::models::QuorumCertificate> =
            match self.latest_quorum_certificate {
                Some(qc) => qc.into_trait_object(),
                None => QuorumCertificate::genesis(0, Vec::new()).into_trait_object(),
            };
        Arc::new(WireTcAdapter {
            filter: self.filter,
            rank: self.rank,
            latest_ranks: self.latest_ranks,
            latest_qc,
            agg_sig: Arc::new(WireAggregateSignature {
                public_key: self.aggregate_signature.public_key,
                signature: self.aggregate_signature.signature,
                bitmask: self.aggregate_signature.bitmask,
            }),
        })
    }
}

#[derive(Debug)]
struct WireQcAdapter {
    filter: Vec<u8>,
    rank: u64,
    frame_number: u64,
    identity: quil_consensus::models::Identity,
    timestamp: u64,
    agg_sig: Arc<dyn quil_consensus::models::AggregatedSignature>,
}

impl quil_consensus::models::QuorumCertificate for WireQcAdapter {
    fn filter(&self) -> &[u8] {
        &self.filter
    }
    fn rank(&self) -> u64 {
        self.rank
    }
    fn frame_number(&self) -> u64 {
        self.frame_number
    }
    fn identity(&self) -> &quil_consensus::models::Identity {
        &self.identity
    }
    fn timestamp(&self) -> u64 {
        self.timestamp
    }
    fn aggregated_signature(&self) -> &dyn quil_consensus::models::AggregatedSignature {
        self.agg_sig.as_ref()
    }
    fn equals(&self, other: &dyn quil_consensus::models::QuorumCertificate) -> bool {
        self.rank == other.rank() && self.identity == *other.identity()
    }
}

#[derive(Debug)]
struct WireTcAdapter {
    filter: Vec<u8>,
    rank: u64,
    latest_ranks: Vec<u64>,
    latest_qc: Arc<dyn quil_consensus::models::QuorumCertificate>,
    agg_sig: Arc<dyn quil_consensus::models::AggregatedSignature>,
}

impl quil_consensus::models::TimeoutCertificate for WireTcAdapter {
    fn filter(&self) -> &[u8] {
        &self.filter
    }
    fn rank(&self) -> u64 {
        self.rank
    }
    fn latest_ranks(&self) -> &[u64] {
        &self.latest_ranks
    }
    fn latest_quorum_cert(&self) -> &dyn quil_consensus::models::QuorumCertificate {
        self.latest_qc.as_ref()
    }
    fn aggregated_signature(&self) -> &dyn quil_consensus::models::AggregatedSignature {
        self.agg_sig.as_ref()
    }
    fn equals(&self, other: &dyn quil_consensus::models::TimeoutCertificate) -> bool {
        self.rank == other.rank()
    }
}

// =====================================================================
// GlobalProposal (0x0317) — sent on GLOBAL_CONSENSUS
// =====================================================================

/// A global frame proposal. Mirrors `protobufs.GlobalProposal`.
#[derive(Debug, Clone)]
pub struct GlobalProposal {
    /// The proposed frame (serialized GlobalFrame canonical bytes).
    pub state: Vec<u8>,
    pub parent_quorum_certificate: QuorumCertificate,
    pub prior_rank_timeout_certificate: Option<TimeoutCertificate>,
    pub vote: ProposalVote,
}

impl GlobalProposal {
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        put_u32(&mut out, GLOBAL_PROPOSAL_TYPE);
        put_bytes(&mut out, &self.state);
        let qc = self.parent_quorum_certificate.to_canonical_bytes()?;
        put_bytes(&mut out, &qc);
        match &self.prior_rank_timeout_certificate {
            Some(tc) => {
                let tc_bytes = tc.to_canonical_bytes()?;
                put_bytes(&mut out, &tc_bytes);
            }
            None => put_u32(&mut out, 0),
        }
        let vote = self.vote.to_canonical_bytes()?;
        put_bytes(&mut out, &vote);
        Ok(out)
    }

    pub fn from_canonical_bytes(data: &[u8]) -> Result<Self> {
        let mut c = 0usize;
        let tp = read_u32(data, &mut c)?;
        if tp != GLOBAL_PROPOSAL_TYPE {
            return Err(QuilError::InvalidArgument(format!(
                "bad proposal type 0x{:08x}",
                tp
            )));
        }
        let state = read_bytes(data, &mut c)?;
        let qc_bytes = read_bytes(data, &mut c)?;
        let parent_quorum_certificate = QuorumCertificate::from_canonical_bytes(&qc_bytes)?;
        let tc_bytes = read_bytes(data, &mut c)?;
        let prior_rank_timeout_certificate = if tc_bytes.is_empty() {
            None
        } else {
            Some(TimeoutCertificate::from_canonical_bytes(&tc_bytes)?)
        };
        let vote_bytes = read_bytes(data, &mut c)?;
        let vote = ProposalVote::from_canonical_bytes(&vote_bytes)?;
        Ok(Self {
            state,
            parent_quorum_certificate,
            prior_rank_timeout_certificate,
            vote,
        })
    }
}

// =====================================================================
// TimeoutState (0x031C) — sent on GLOBAL_CONSENSUS
// =====================================================================

/// Timeout vote state. Mirrors `protobufs.TimeoutState`.
#[derive(Debug, Clone)]
pub struct TimeoutState {
    pub latest_quorum_certificate: QuorumCertificate,
    pub prior_rank_timeout_certificate: Option<TimeoutCertificate>,
    pub vote: ProposalVote,
    pub timeout_tick: u64,
    pub timestamp: u64,
}

impl TimeoutState {
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        put_u32(&mut out, TIMEOUT_STATE_TYPE);
        let qc = self.latest_quorum_certificate.to_canonical_bytes()?;
        put_bytes(&mut out, &qc);
        match &self.prior_rank_timeout_certificate {
            Some(tc) => {
                let tc_bytes = tc.to_canonical_bytes()?;
                put_bytes(&mut out, &tc_bytes);
            }
            None => put_u32(&mut out, 0),
        }
        let vote = self.vote.to_canonical_bytes()?;
        put_bytes(&mut out, &vote);
        put_u64(&mut out, self.timeout_tick);
        put_u64(&mut out, self.timestamp);
        Ok(out)
    }

    pub fn from_canonical_bytes(data: &[u8]) -> Result<Self> {
        let mut c = 0usize;
        let tp = read_u32(data, &mut c)?;
        if tp != TIMEOUT_STATE_TYPE {
            return Err(QuilError::InvalidArgument(format!(
                "bad timeout type 0x{:08x}",
                tp
            )));
        }
        let qc_bytes = read_bytes(data, &mut c)?;
        let latest_quorum_certificate = QuorumCertificate::from_canonical_bytes(&qc_bytes)?;
        let tc_bytes = read_bytes(data, &mut c)?;
        let prior_rank_timeout_certificate = if tc_bytes.is_empty() {
            None
        } else {
            Some(TimeoutCertificate::from_canonical_bytes(&tc_bytes)?)
        };
        let vote_bytes = read_bytes(data, &mut c)?;
        let vote = ProposalVote::from_canonical_bytes(&vote_bytes)?;
        let timeout_tick = read_u64(data, &mut c)?;
        let timestamp = read_u64(data, &mut c)?;
        Ok(Self {
            latest_quorum_certificate,
            prior_rank_timeout_certificate,
            vote,
            timeout_tick,
            timestamp,
        })
    }
}

// =====================================================================
// GlobalFrame canonical bytes decode (0x030E)
// =====================================================================

/// Decode a GlobalFrame from canonical bytes into the prost protobuf type.
///
/// Wire format:
/// [u32 type=0x030E][u32 header_len][header_bytes][u32 requests_count]
/// [for each: u32 request_len, request_bytes (MessageBundle canonical)]
///
/// Header format (0x0309):
/// [u32 type=0x0309][u64 frame_number][u64 rank][i64 timestamp][u32 difficulty]
/// [u32 output_len][output][u32 parent_selector_len][parent_selector]
/// [u32 commitments_count][for each: u32 len, commitment]
/// [u32 prover_tree_commitment_len][prover_tree_commitment]
/// [u32 requests_root_len][requests_root]
/// [u32 prover_len][prover]
/// [u32 signature_len][signature]
/// Encode a `GlobalFrame` proto into Quilibrium canonical bytes.
/// Mirror of `decode_global_frame` — the wire format is documented
/// in the doc-comment of `decode_global_frame`. Used by
/// `GlobalConsumer::on_own_proposal` to produce the proposal's
/// embedded frame bytes that go into `GlobalProposal.state`.
pub fn encode_global_frame(frame: &quil_types::proto::global::GlobalFrame) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    put_u32(&mut out, GLOBAL_FRAME_TYPE);
    let header = frame
        .header
        .as_ref()
        .ok_or_else(|| QuilError::InvalidArgument("GlobalFrame: missing header".into()))?;
    let header_bytes = encode_frame_header(header)?;
    put_bytes(&mut out, &header_bytes);
    // For now we publish a frame with no inline requests — the
    // bundle list grows in `make_state_proposal` once the message
    // collector → leader provider hand-off is fully wired. Receivers
    // tolerate `req_count = 0`.
    put_u32(&mut out, frame.requests.len() as u32);
    for bundle in &frame.requests {
        let bundle_bytes =
            proto_message_bundle_to_canonical_bytes_at(bundle, Some(header.frame_number))?;
        put_bytes(&mut out, &bundle_bytes);
    }
    Ok(out)
}

/// Encode a `GlobalFrameHeader` proto into Quilibrium canonical bytes
/// (type prefix `0x0309`). Mirror of `decode_frame_header`.
fn encode_frame_header(header: &quil_types::proto::global::GlobalFrameHeader) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    put_u32(&mut out, GLOBAL_FRAME_HEADER_TYPE);
    put_u64(&mut out, header.frame_number);
    put_u64(&mut out, header.rank);
    out.extend_from_slice(&header.timestamp.to_be_bytes());
    put_u32(&mut out, header.difficulty);
    put_bytes(&mut out, &header.output);
    put_bytes(&mut out, &header.parent_selector);
    put_u32(&mut out, header.global_commitments.len() as u32);
    for c in &header.global_commitments {
        put_bytes(&mut out, c);
    }
    put_bytes(&mut out, &header.prover_tree_commitment);
    put_bytes(&mut out, &header.requests_root);
    // Prover shard phase 1/2/3 roots. Count-prefixed like
    // global_commitments; decode mirrors this position.
    put_u32(&mut out, header.prover_tree_aux_roots.len() as u32);
    for r in &header.prover_tree_aux_roots {
        put_bytes(&mut out, r);
    }
    put_bytes(&mut out, &header.prover);
    let sig_bytes: Vec<u8> = match header.public_key_signature_bls48581.as_ref() {
        None => Vec::new(),
        Some(sig) => {
            let agg = AggregateSignature {
                signature: sig.signature.clone(),
                public_key: sig
                    .public_key
                    .as_ref()
                    .map(|p| p.key_value.clone())
                    .unwrap_or_default(),
                bitmask: sig.bitmask.clone(),
            };
            agg.to_canonical_bytes()
        }
    };
    put_bytes(&mut out, &sig_bytes);
    // Certified world-state size: trailing, written only when non-zero so
    // frames produced before the field existed keep their exact bytes.
    if header.world_state_size != 0 {
        put_u64(&mut out, header.world_state_size);
    }
    Ok(out)
}

pub fn decode_global_frame(data: &[u8]) -> Result<quil_types::proto::global::GlobalFrame> {
    read_global_frame_head(data)?.decode_body()
}

/// A GLOBAL frame's decoded header and the bytes it was read from, its
/// requests unread: a caller that checks the header's certificate first
/// decodes the body ([`GlobalFrameHead::decode_body`]) only for a frame
/// that passes. The body decodes only against the header its own bytes
/// carry.
#[derive(Debug)]
pub struct GlobalFrameHead<'a> {
    header: quil_types::proto::global::GlobalFrameHeader,
    data: &'a [u8],
    /// Offset of the request count in `data`.
    body_at: usize,
}

impl GlobalFrameHead<'_> {
    pub fn header(&self) -> &quil_types::proto::global::GlobalFrameHeader {
        &self.header
    }

    /// The whole frame: its requests decoded, its header this one.
    pub fn decode_body(self) -> Result<quil_types::proto::global::GlobalFrame> {
        decode_global_frame_body(self.data, self.body_at, self.header)
    }

    /// Refuses exactly the bodies [`Self::decode_body`] refuses, walking
    /// their lengths and type tags without building a request. Only a
    /// request of a type whose decode itself checks its payload (a seal
    /// submission, presence report or storage epoch proof) is parsed, by the
    /// parser the decode uses, keeping none of its parts.
    pub fn check_body(&self) -> Result<()> {
        check_global_frame_body(self.data, self.body_at, self.header.frame_number)
    }
}

/// Reads GLOBAL frame `data`'s type prefix, checked, and its header.
pub fn read_global_frame_head(data: &[u8]) -> Result<GlobalFrameHead<'_>> {
    let mut c = 0usize;
    let tp = read_u32(data, &mut c)?;
    if tp != GLOBAL_FRAME_TYPE {
        return Err(QuilError::InvalidArgument(format!(
            "GlobalFrame: bad type prefix 0x{:08x}",
            tp
        )));
    }
    let header = decode_frame_header(read_slice(data, &mut c)?)?;
    Ok(GlobalFrameHead {
        header,
        data,
        body_at: c,
    })
}

/// The requests of GLOBAL frame `data` from offset `c`, the request
/// count, framed with `header`, the header read from the same `data`.
fn decode_global_frame_body(
    data: &[u8],
    mut c: usize,
    header: quil_types::proto::global::GlobalFrameHeader,
) -> Result<quil_types::proto::global::GlobalFrame> {
    // Requests: each entry is a length-prefixed MessageBundle in canonical
    // bytes form (see Go: protobufs/global.go GlobalFrame.FromCanonicalBytes).
    let req_count = read_u32(data, &mut c)? as usize;
    // No fixed per-frame request cap: a global frame carries every pending
    // request (a coverage proof from every shard), delivered over the
    // direct :8340 transport which has no gossip size ceiling. Guard only
    // against an allocation bomb — each request is length-prefixed (>= 4
    // bytes), so a valid count can't exceed the remaining bytes / 4. The
    // read loop below still validates each entry against the actual data.
    let remaining = data.len().saturating_sub(c);
    if req_count > remaining / 4 {
        return Err(QuilError::InvalidArgument(format!(
            "GlobalFrame: requests count {} exceeds what {} remaining bytes can hold",
            req_count, remaining
        )));
    }
    // Presence encodings of the exclusion frame are judged at this frame's
    // number, so a frame below it that carries one is rejected here as by a
    // build without them.
    let frame_number = header.frame_number;
    let mut requests = Vec::with_capacity(req_count);
    for _ in 0..req_count {
        let bundle_bytes = read_bytes(data, &mut c)?;
        requests.push(decode_message_bundle_at(&bundle_bytes, Some(frame_number))?);
    }

    Ok(quil_types::proto::global::GlobalFrame {
        header: Some(header),
        requests,
    })
}

/// [`decode_global_frame_body`]'s refusals for the body of `data` from
/// offset `c`, in a frame numbered `frame_number`, without its allocations.
fn check_global_frame_body(data: &[u8], mut c: usize, frame_number: u64) -> Result<()> {
    let req_count = read_u32(data, &mut c)? as usize;
    let remaining = data.len().saturating_sub(c);
    if req_count > remaining / 4 {
        return Err(QuilError::InvalidArgument(format!(
            "GlobalFrame: requests count {} exceeds what {} remaining bytes can hold",
            req_count, remaining
        )));
    }
    for _ in 0..req_count {
        let bundle = read_slice(data, &mut c)?;
        check_message_bundle(bundle, EncodingGate::Global(frame_number))?;
    }
    Ok(())
}

/// The `u32`-length-prefixed bytes at `cursor` in `data`, borrowed: what
/// [`read_bytes`] copies.
fn read_slice<'a>(data: &'a [u8], cursor: &mut usize) -> Result<&'a [u8]> {
    let len = read_u32(data, cursor)? as usize;
    take(data, cursor, len)
}

/// The `len` bytes at `cursor` in `data`, borrowed.
fn take<'a>(data: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8]> {
    let start = *cursor;
    let end = start
        .checked_add(len)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| {
            QuilError::InvalidArgument(format!(
                "short read bytes: need {len} at offset {start}, have {}",
                data.len()
            ))
        })?;
    *cursor = end;
    Ok(&data[start..end])
}

/// Refuses what [`decode_message_bundle_gated`] refuses of canonical
/// message bundle `data` under `gate` (other than an application's
/// bundle past its frame bound), copying nothing: the envelope as
/// `CanonicalMessageBundle::from_canonical_bytes` reads it, then each
/// request's payload ([`check_request_payload`]).
fn check_message_bundle(data: &[u8], gate: EncodingGate) -> Result<()> {
    use quil_execution::message_envelope::TYPE_MESSAGE_BUNDLE;
    let mut c = 0;
    let tp = read_u32(data, &mut c)?;
    if tp != TYPE_MESSAGE_BUNDLE {
        return Err(QuilError::InvalidArgument(format!(
            "MessageBundle: bad type 0x{tp:08x}"
        )));
    }
    let count = read_u32(data, &mut c)?;
    let requests_at = c;
    // Each non-empty request's payload, in order, to `check`; the offset
    // past the requests.
    let walk = |check: &mut dyn FnMut(&[u8]) -> Result<()>| -> Result<usize> {
        let mut c = requests_at;
        for _ in 0..count {
            let len = read_u32(data, &mut c)? as usize;
            if len > 0 {
                check(message_request_payload(take(data, &mut c, len)?)?)?;
            }
        }
        Ok(c)
    };
    // The envelope whole first, as the decode reads it before any payload.
    let end = walk(&mut |_| Ok(()))?;
    if end + 8 > data.len() {
        return Err(QuilError::InvalidArgument(
            "MessageBundle: truncated timestamp".into(),
        ));
    }
    walk(&mut |payload| check_request_payload(payload, gate)).map(drop)
}

/// The inner payload of canonical message request `data`, borrowed, where
/// `CanonicalMessageRequest::from_canonical_bytes` reads one.
fn message_request_payload(data: &[u8]) -> Result<&[u8]> {
    use quil_execution::message_envelope::TYPE_MESSAGE_REQUEST;
    let mut c = 0;
    let tp = read_u32(data, &mut c)?;
    if tp != TYPE_MESSAGE_REQUEST {
        return Err(QuilError::InvalidArgument(format!(
            "MessageRequest: bad type 0x{tp:08x}"
        )));
    }
    let payload = read_slice(data, &mut c)?;
    if payload.len() < 4 {
        return Err(QuilError::InvalidArgument(
            "MessageRequest: inner payload too short for type discriminator".into(),
        ));
    }
    Ok(payload)
}

/// Refuses a request payload, at least four bytes, its type first, that a
/// bundle's decode under `gate` refuses: a retired token carrier, or a
/// type whose decoder checks its payload (seal submission, presence
/// report, storage epoch proof) and refuses this one. It runs before the
/// frame's certificate is checked: it keeps no part of the payload, and its
/// time is linear in the payload's size.
fn check_request_payload(payload: &[u8], gate: EncodingGate) -> Result<()> {
    use quil_execution::global_intrinsic::{handoff, storage_epoch_proof};
    let tp = u32::from_be_bytes(payload[..4].try_into().unwrap());
    if matches!(tp, 0x0509 | 0x050c | 0x050f) {
        return Err(QuilError::InvalidArgument("retired token carrier".into()));
    }
    if tp == handoff::TYPE_COMMITTEE_HANDOFF {
        // Known authorization messages must survive byte-for-byte.
        // A malformed one must not become a default/empty request.
        handoff::SealSubmission::check_canonical_bytes(payload)?;
    }
    if tp == handoff::TYPE_PRESENCE_REPORT {
        handoff::presence::check_encoding_in(payload, gate)?;
    }
    if tp == storage_epoch_proof::TYPE_STORAGE_EPOCH_PROOF {
        storage_epoch_proof::StorageEpochProof::check_canonical_bytes(payload)?;
    }
    Ok(())
}

/// Decode canonical-bytes MessageBundle into the prost proto type.
///
/// Inner request payloads are routed by their type discriminator and
/// converted to proto via existing canonical→proto converters in
/// `quil_execution::global_intrinsic`. Variants without converters
/// (token, hypergraph, compute, frame_header, kick, seniority_merge,
/// alt_shard_update, shard_split, shard_merge) are preserved as
/// length-correct `MessageRequest::default()` entries so downstream
/// consumers see the right bundle structure even when the inner oneof
/// cannot yet be reconstructed. The bundle `timestamp` is always
/// populated.
pub fn decode_message_bundle(data: &[u8]) -> Result<quil_types::proto::global::MessageBundle> {
    decode_message_bundle_gated(data, EncodingGate::Admission)
}

/// [`decode_message_bundle`] for an application shard's messages, which
/// never carry a claim or a nullify report (`EncodingGate::App`).
pub fn decode_app_message_bundle(data: &[u8]) -> Result<quil_types::proto::global::MessageBundle> {
    decode_message_bundle_gated(data, EncodingGate::App)
}

/// [`decode_message_bundle`] for the body of GLOBAL frame `frame`, whose
/// number decides which presence encodings it may carry
/// (`handoff::presence::check_encoding`). `None` off consensus paths.
pub fn decode_message_bundle_at(
    data: &[u8],
    frame: Option<u64>,
) -> Result<quil_types::proto::global::MessageBundle> {
    decode_message_bundle_gated(
        data,
        frame.map_or(EncodingGate::Admission, EncodingGate::Global),
    )
}

fn decode_message_bundle_gated(
    data: &[u8],
    gate: EncodingGate,
) -> Result<quil_types::proto::global::MessageBundle> {
    use quil_execution::message_envelope::CanonicalMessageBundle;
    use quil_types::proto::global as pb;

    // An application's bundle must fit a frame (`frame_bound`): one that
    // does not is refused before any request is built.
    if matches!(gate, EncodingGate::App) {
        crate::frame_bound::admit_bundle(data)
            .map_err(|refusal| QuilError::InvalidArgument(format!("MessageBundle: {refusal}")))?;
    }
    let canonical = CanonicalMessageBundle::from_canonical_bytes(data)?;
    let mut requests = Vec::with_capacity(canonical.requests.len());
    for entry in &canonical.requests {
        match entry {
            None => requests.push(pb::MessageRequest::default()),
            Some(req) => {
                check_request_payload(&req.inner_bytes, gate)?;
                requests.push(canonical_request_to_proto(req, gate));
            }
        }
    }
    Ok(pb::MessageBundle {
        requests,
        timestamp: canonical.timestamp,
    })
}

/// Route a CanonicalMessageRequest's inner bytes to the appropriate
/// proto variant via inner_type_prefix. Returns a default (`request:
/// None`) `MessageRequest` for variants whose canonical→proto
/// converters are not yet ported.
fn canonical_request_to_proto(
    req: &quil_execution::message_envelope::CanonicalMessageRequest,
    gate: EncodingGate,
) -> quil_types::proto::global::MessageRequest {
    use quil_execution::compute_intrinsic::config::{
        ComputeDeploy, ComputeUpdate, TYPE_COMPUTE_DEPLOY, TYPE_COMPUTE_UPDATE,
    };
    use quil_execution::compute_intrinsic::conversions as compute_conv;
    use quil_execution::compute_intrinsic::ops::{
        CodeDeployment, CodeExecute, CodeFinalize, TYPE_CODE_DEPLOYMENT, TYPE_CODE_EXECUTE,
        TYPE_CODE_FINALIZE,
    };
    use quil_execution::global_intrinsic::consensus_types::{
        AltShardUpdate, TYPE_ALT_SHARD_UPDATE,
    };
    use quil_execution::global_intrinsic::{
        conversions, prover_filter_ops, prover_join, prover_ops,
    };
    use quil_execution::hypergraph_intrinsic::canonical::{
        TYPE_HYPEREDGE_ADD, TYPE_HYPEREDGE_REMOVE, TYPE_HYPERGRAPH_DEPLOYMENT,
        TYPE_HYPERGRAPH_UPDATE, TYPE_VERTEX_ADD, TYPE_VERTEX_REMOVE,
    };
    use quil_execution::hypergraph_intrinsic::types as hg_types;
    use quil_execution::token_intrinsic::{
        conversions as token_conv, TokenDeploy, TokenUpdate, TYPE_TOKEN_DEPLOY, TYPE_TOKEN_UPDATE,
    };
    use quil_types::proto::global::{message_request::Request, MessageRequest};

    let inner = &req.inner_bytes;
    let request: Option<Request> = match req.inner_type_prefix {
        0x0512 | 0x0513 | 0x0514 | 0x0515 | 0x0516 | 0x0517 | 0x0518 | 0x0519 | 0x051A => {
            quil_execution::token_intrinsic::wire::domain(inner).ok()
                .map(|_| Request::TokenOperation(quil_types::proto::token::TokenOperation {
                    canonical_bytes: inner.clone(),
                }))
        }
        prover_join::TYPE_PROVER_JOIN => prover_join::ProverJoin::from_canonical_bytes(inner)
            .ok()
            .map(|j| Request::Join(conversions::prover_join_to_proto(&j))),
        prover_filter_ops::TYPE_PROVER_LEAVE => prover_filter_ops::ProverLeave::from_canonical_bytes(inner)
            .ok()
            .map(|l| Request::Leave(conversions::prover_leave_to_proto(&l))),
        prover_filter_ops::TYPE_PROVER_PAUSE => prover_filter_ops::ProverPause::from_canonical_bytes(inner)
            .ok()
            .map(|p| Request::Pause(conversions::prover_pause_to_proto(&p))),
        prover_filter_ops::TYPE_PROVER_RESUME => prover_filter_ops::ProverResume::from_canonical_bytes(inner)
            .ok()
            .map(|r| Request::Resume(conversions::prover_resume_to_proto(&r))),
        prover_ops::TYPE_PROVER_CONFIRM => prover_ops::ProverConfirm::from_canonical_bytes(inner)
            .ok()
            .map(|c| Request::Confirm(conversions::prover_confirm_to_proto(&c))),
        prover_ops::TYPE_PROVER_REJECT => prover_ops::ProverReject::from_canonical_bytes(inner)
            .ok()
            .map(|r| Request::Reject(conversions::prover_reject_to_proto(&r))),
        prover_ops::TYPE_PROVER_UPDATE => prover_ops::ProverUpdate::from_canonical_bytes(inner)
            .ok()
            .filter(|u| update_frame_admitted(u.frame_number, gate))
            .map(|u| Request::Update(conversions::prover_update_to_proto(&u))),
        // Global lifecycle ops (kick / shard split / shard merge). Previously
        // `_ => None` dropped these: a global frame carrying one showed an empty
        // request in the explorer AND was skipped by the materializer (the
        // re-encode below produced nothing), diverging the prover-registry /
        // shard-lifecycle state consensus depends on.
        prover_ops::TYPE_PROVER_KICK => prover_ops::ProverKick::from_canonical_bytes(inner)
            .ok()
            .map(|k| Request::Kick(conversions::prover_kick_to_proto(&k))),
        quil_execution::global_intrinsic::handoff::TYPE_COMMITTEE_HANDOFF =>
            quil_execution::global_intrinsic::handoff::SealSubmission::check_canonical_bytes(inner)
                .ok().map(|_| Request::CommitteeHandoff(inner.to_vec())),
        quil_execution::global_intrinsic::handoff::TYPE_PRESENCE_REPORT =>
            quil_execution::global_intrinsic::handoff::presence::check_encoding_in(inner, gate)
                .ok().map(|_| Request::PresenceReport(inner.to_vec())),
        quil_execution::global_intrinsic::storage_epoch_proof::TYPE_STORAGE_EPOCH_PROOF =>
            quil_execution::global_intrinsic::storage_epoch_proof::StorageEpochProof::check_canonical_bytes(inner)
                .ok().map(|_| Request::StorageEpochProof(inner.to_vec())),
        prover_ops::TYPE_SHARD_SPLIT => prover_ops::ShardSplit::from_canonical_bytes(inner)
            .ok()
            .map(|s| Request::ShardSplit(conversions::shard_split_to_proto(&s))),
        prover_ops::TYPE_SHARD_MERGE => prover_ops::ShardMerge::from_canonical_bytes(inner)
            .ok()
            .map(|s| Request::ShardMerge(conversions::shard_merge_to_proto(&s))),
        prover_ops::TYPE_PROVER_SENIORITY_MERGE => {
            prover_ops::ProverSeniorityMerge::from_canonical_bytes(inner)
                .ok()
                .map(|s| Request::SeniorityMerge(conversions::prover_seniority_merge_to_proto(&s)))
        }
        quil_execution::global_intrinsic::TYPE_FRAME_HEADER => {
            quil_execution::global_intrinsic::FrameHeader::from_canonical_bytes(inner)
                .ok()
                .map(|h| Request::Shard(conversions::frame_header_to_proto(&h)))
        }
        // Hypergraph ops — decode canonical → proto so an app-shard frame's
        // `requests` carry them (and `materialize_app_shard_requests` can then
        // re-encode via `proto_message_request_to_canonical` below). Without
        // this, a VertexAdd/Hyperedge dispatch rides `requests_root` but is
        // dropped from `frame.requests` and never materializes.
        TYPE_HYPERGRAPH_DEPLOYMENT => hg_types::HypergraphDeploy::from_canonical_bytes(inner)
            .ok()
            .map(|d| Request::HypergraphDeploy(d.to_proto())),
        TYPE_HYPERGRAPH_UPDATE => hg_types::HypergraphUpdate::from_canonical_bytes(inner)
            .ok()
            .map(|u| Request::HypergraphUpdate(u.to_proto())),
        TYPE_VERTEX_ADD => hg_types::VertexAdd::from_canonical_bytes(inner)
            .ok()
            .map(|v| Request::VertexAdd(v.to_proto())),
        TYPE_VERTEX_REMOVE => hg_types::VertexRemove::from_canonical_bytes(inner)
            .ok()
            .map(|v| Request::VertexRemove(v.to_proto())),
        TYPE_HYPEREDGE_ADD => hg_types::HyperedgeAdd::from_canonical_bytes(inner)
            .ok()
            .map(|h| Request::HyperedgeAdd(h.to_proto())),
        TYPE_HYPEREDGE_REMOVE => hg_types::HyperedgeRemove::from_canonical_bytes(inner)
            .ok()
            .map(|h| Request::HyperedgeRemove(h.to_proto())),
        // Token ops — decode canonical → proto so an app-shard frame's
        // `requests` carry them and `materialize_app_shard_requests` can
        // re-encode via `proto_message_request_to_canonical`. Without this
        // they rode `requests_root` but were dropped from `frame.requests`.
        TYPE_TOKEN_DEPLOY => TokenDeploy::from_canonical_bytes(inner)
            .ok()
            .and_then(|d| token_conv::token_deploy_to_proto(&d).ok())
            .map(Request::TokenDeploy),
        TYPE_TOKEN_UPDATE => TokenUpdate::from_canonical_bytes(inner)
            .ok()
            .and_then(|u| token_conv::token_update_to_proto(&u).ok())
            .map(Request::TokenUpdate),
        // Compute ops — same rationale as the token ops above.
        TYPE_COMPUTE_DEPLOY => ComputeDeploy::from_canonical_bytes(inner)
            .ok()
            .and_then(|d| compute_conv::compute_deploy_to_proto(&d).ok())
            .map(Request::ComputeDeploy),
        TYPE_COMPUTE_UPDATE => ComputeUpdate::from_canonical_bytes(inner)
            .ok()
            .and_then(|u| compute_conv::compute_update_to_proto(&u).ok())
            .map(Request::ComputeUpdate),
        TYPE_CODE_DEPLOYMENT => CodeDeployment::from_canonical_bytes(inner)
            .ok()
            .map(|d| Request::CodeDeploy(compute_conv::code_deployment_to_proto(&d))),
        TYPE_CODE_EXECUTE => CodeExecute::from_canonical_bytes(inner)
            .ok()
            .and_then(|e| compute_conv::code_execute_to_proto(&e).ok())
            .map(Request::CodeExecute),
        TYPE_CODE_FINALIZE => CodeFinalize::from_canonical_bytes(inner)
            .ok()
            .and_then(|f| compute_conv::code_finalize_to_proto(&f).ok())
            .map(Request::CodeFinalize),
        // AltShardUpdate — non-consensus application address space (the
        // network only holds the roots); still surfaced + round-tripped for
        // completeness.
        TYPE_ALT_SHARD_UPDATE => AltShardUpdate::from_canonical_bytes(inner)
            .ok()
            .map(|a| Request::AltShardUpdate(conversions::alt_shard_update_to_proto(&a))),
        // Any genuinely unported variant preserves the bundle structure
        // (count + timestamp) with a `None` inner oneof.
        _ => None,
    };
    MessageRequest {
        timestamp: 0,
        request,
    }
}

// =====================================================================
// Proto MessageBundle → canonical bytes
// =====================================================================
//
// The `decode_global_frame` path turns canonical-bytes bundles into prost
// proto types (losing the original wire bytes). When a downstream consumer
// — most importantly the frame materializer — needs to feed bundles to the
// execution engines (which expect canonical bytes per Go's
// `req.ToCanonicalBytes()`), we re-serialize from proto.
//
// Only the variants whose canonical→proto and proto→canonical converters
// are both ported survive the round-trip. Unsupported variants in a bundle
// are skipped with a `None` slot so the bundle structure (count +
// timestamp) is preserved.

/// Whether the body of a GLOBAL frame may carry a `ProverUpdate` signed at
/// `signed_frame`: not after the frame. An update carries its signed frame
/// only from the prover operation replay guard epoch
/// (`ProverUpdate::signed_frame`), so before it a body whose update claims a
/// later frame is refused, as a build that reads no signed frame refuses it
/// (the body no longer matches its requests root there), rather than
/// accepted by this build alone. Off GLOBAL bodies nothing is refused here.
fn update_frame_admitted(signed_frame: u64, gate: EncodingGate) -> bool {
    match gate {
        EncodingGate::Global(frame) => signed_frame <= frame,
        EncodingGate::Admission | EncodingGate::App => true,
    }
}

/// Re-encode a proto `MessageBundle` as canonical bytes (type prefix
/// `0x0312`). Used by the frame materializer to feed bundles to the
/// execution engines, which expect canonical-bytes input matching Go's
/// `req.ToCanonicalBytes()`.
///
/// Variants without a `_to_canonical_bytes` ↔ `_from_proto` round-trip
/// are emitted as empty (`None`) slots.
pub fn proto_message_bundle_to_canonical_bytes(
    bundle: &quil_types::proto::global::MessageBundle,
) -> Result<Vec<u8>> {
    proto_message_bundle_to_canonical_gated(bundle, EncodingGate::Admission)
}

/// [`proto_message_bundle_to_canonical_bytes`] for a bundle of an
/// application shard's frame or messages: every application path (proposal,
/// validation, body roots, replay, materialization, archive ingest) refuses
/// a claim or a nullify report alike, at every frame (`EncodingGate::App`).
pub fn app_bundle_to_canonical_bytes(
    bundle: &quil_types::proto::global::MessageBundle,
) -> Result<Vec<u8>> {
    proto_message_bundle_to_canonical_gated(bundle, EncodingGate::App)
}

/// [`proto_message_bundle_to_canonical_bytes`] for a bundle of GLOBAL
/// frame `frame`, whose number decides which presence encodings it may
/// carry (`handoff::presence::check_encoding`). Every consensus path
/// passes its frame; `None` is for gossip and admission only.
pub fn proto_message_bundle_to_canonical_bytes_at(
    bundle: &quil_types::proto::global::MessageBundle,
    frame: Option<u64>,
) -> Result<Vec<u8>> {
    proto_message_bundle_to_canonical_gated(
        bundle,
        frame.map_or(EncodingGate::Admission, EncodingGate::Global),
    )
}

fn proto_message_bundle_to_canonical_gated(
    bundle: &quil_types::proto::global::MessageBundle,
    gate: EncodingGate,
) -> Result<Vec<u8>> {
    use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};

    let mut requests: Vec<Option<CanonicalMessageRequest>> =
        Vec::with_capacity(bundle.requests.len());
    for req in &bundle.requests {
        if let Some(quil_types::proto::global::message_request::Request::CommitteeHandoff(bytes)) =
            &req.request
        {
            quil_execution::global_intrinsic::handoff::SealSubmission::check_canonical_bytes(
                bytes,
            )?;
        }
        if let Some(quil_types::proto::global::message_request::Request::PresenceReport(bytes)) =
            &req.request
        {
            quil_execution::global_intrinsic::handoff::presence::check_encoding_in(bytes, gate)?;
        }
        if let Some(quil_types::proto::global::message_request::Request::StorageEpochProof(bytes)) =
            &req.request
        {
            quil_execution::global_intrinsic::storage_epoch_proof::StorageEpochProof::check_canonical_bytes(bytes)?;
        }
        match proto_message_request_to_canonical(req, gate) {
            Some(canon_req) => requests.push(Some(canon_req)),
            None => requests.push(None),
        }
    }

    CanonicalMessageBundle {
        requests,
        timestamp: bundle.timestamp,
    }
    .to_canonical_bytes()
}

/// Build a `CanonicalMessageRequest` from a proto `MessageRequest`.
/// Returns `None` if the proto's oneof variant has no inverse converter
/// yet (alongside the other 22 variants the canonical→proto path drops).
fn proto_message_request_to_canonical(
    req: &quil_types::proto::global::MessageRequest,
    gate: EncodingGate,
) -> Option<quil_execution::message_envelope::CanonicalMessageRequest> {
    use quil_execution::compute_intrinsic::conversions as compute_conv;
    use quil_execution::global_intrinsic::conversions;
    use quil_execution::message_envelope::CanonicalMessageRequest;
    use quil_execution::token_intrinsic::conversions as token_conv;
    use quil_types::proto::global::message_request::Request;

    let inner = req.request.as_ref()?;
    let inner_bytes = match inner {
        Request::Join(p) => conversions::prover_join_from_proto(p)
            .to_canonical_bytes()
            .ok()?,
        Request::Leave(p) => conversions::prover_leave_from_proto(p)
            .to_canonical_bytes()
            .ok()?,
        Request::Pause(p) => conversions::prover_pause_from_proto(p)
            .to_canonical_bytes()
            .ok()?,
        Request::Resume(p) => conversions::prover_resume_from_proto(p)
            .to_canonical_bytes()
            .ok()?,
        Request::Confirm(p) => conversions::prover_confirm_from_proto(p)
            .to_canonical_bytes()
            .ok()?,
        Request::Reject(p) => conversions::prover_reject_from_proto(p)
            .to_canonical_bytes()
            .ok()?,
        Request::Update(p) => {
            let update = conversions::prover_update_from_proto(p);
            if !update_frame_admitted(update.frame_number, gate) {
                return None;
            }
            update.to_canonical_bytes().ok()?
        }
        Request::Shard(p) => conversions::frame_header_from_proto(p)
            .to_canonical_bytes()
            .ok()?,
        // Global lifecycle ops — symmetric with `canonical_request_to_proto` so
        // the materializer re-encodes them into `process_message` instead of
        // silently dropping them.
        Request::Kick(p) => conversions::prover_kick_from_proto(p)
            .to_canonical_bytes()
            .ok()?,
        Request::CommitteeHandoff(bytes) => {
            quil_execution::global_intrinsic::handoff::SealSubmission::check_canonical_bytes(bytes)
                .ok()?;
            bytes.clone()
        }
        Request::PresenceReport(bytes) => {
            quil_execution::global_intrinsic::handoff::presence::check_encoding_in(bytes, gate)
                .ok()?;
            bytes.clone()
        }
        Request::StorageEpochProof(bytes) => {
            quil_execution::global_intrinsic::storage_epoch_proof::StorageEpochProof::check_canonical_bytes(bytes).ok()?;
            bytes.clone()
        }
        Request::ShardSplit(p) => conversions::shard_split_from_proto(p)
            .to_canonical_bytes()
            .ok()?,
        Request::ShardMerge(p) => conversions::shard_merge_from_proto(p)
            .to_canonical_bytes()
            .ok()?,
        Request::SeniorityMerge(p) => conversions::prover_seniority_merge_from_proto(p)
            .to_canonical_bytes()
            .ok()?,
        // Hypergraph ops (deploy/update, vertex add/remove, hyperedge
        // add/remove): `request_to_payload` handles all six proto→canonical.
        // This is what lets `materialize_app_shard_requests` carry a hypergraph
        // write from `frame.requests` into `process_message`.
        Request::HypergraphDeploy(_)
        | Request::HypergraphUpdate(_)
        | Request::VertexAdd(_)
        | Request::VertexRemove(_)
        | Request::HyperedgeAdd(_)
        | Request::HyperedgeRemove(_) => {
            quil_execution::hypergraph_engine::request_to_payload(req).ok()?
        }
        // Token ops — symmetric with `canonical_request_to_proto` so the
        // materializer re-encodes them into `process_message` rather than
        // dropping them.
        Request::TokenOperation(p) => {
            quil_execution::token_intrinsic::wire::domain(&p.canonical_bytes).ok()?;
            p.canonical_bytes.clone()
        }
        Request::TokenDeploy(p) => token_conv::token_deploy_from_proto(p)
            .ok()?
            .to_canonical_bytes()
            .ok()?,
        Request::TokenUpdate(p) => token_conv::token_update_from_proto(p)
            .ok()?
            .to_canonical_bytes()
            .ok()?,
        // Compute ops — same rationale.
        Request::ComputeDeploy(p) => compute_conv::compute_deploy_from_proto(p)
            .ok()?
            .to_canonical_bytes()
            .ok()?,
        Request::ComputeUpdate(p) => compute_conv::compute_update_from_proto(p)
            .ok()?
            .to_canonical_bytes()
            .ok()?,
        Request::CodeDeploy(p) => compute_conv::code_deployment_from_proto(p)
            .to_canonical_bytes()
            .ok()?,
        Request::CodeExecute(p) => compute_conv::code_execute_from_proto(p)
            .ok()?
            .to_canonical_bytes()
            .ok()?,
        Request::CodeFinalize(p) => compute_conv::code_finalize_from_proto(p)
            .ok()?
            .to_canonical_bytes()
            .ok()?,
        Request::AltShardUpdate(p) => conversions::alt_shard_update_from_proto(p)
            .to_canonical_bytes()
            .ok()?,
        // Any genuinely unported variant is dropped (symmetric with the
        // `_ => None` in `canonical_request_to_proto`). Every variant is
        // ported right now, so this arm is unreachable — it is kept so that
        // regenerating the protos adds a variant without breaking the build.
        #[allow(unreachable_patterns)]
        _ => return None,
    };

    CanonicalMessageRequest::wrap(inner_bytes).ok()
}

const GLOBAL_FRAME_HEADER_TYPE: u32 = 0x0309;

fn decode_frame_header(data: &[u8]) -> Result<quil_types::proto::global::GlobalFrameHeader> {
    let mut c = 0usize;
    let total = data.len();
    let tp = read_u32(data, &mut c).map_err(|e| {
        QuilError::InvalidArgument(format!("header type_prefix at 0/{}: {}", total, e))
    })?;
    if tp != GLOBAL_FRAME_HEADER_TYPE {
        return Err(QuilError::InvalidArgument(format!(
            "GlobalFrameHeader: bad type prefix 0x{:08x}",
            tp
        )));
    }

    let frame_number = read_u64(data, &mut c).map_err(|e| {
        QuilError::InvalidArgument(format!("frame_number at {}/{}: {}", c, total, e))
    })?;
    let rank = read_u64(data, &mut c)
        .map_err(|e| QuilError::InvalidArgument(format!("rank at {}/{}: {}", c, total, e)))?;
    let timestamp = read_i64(data, &mut c)
        .map_err(|e| QuilError::InvalidArgument(format!("timestamp at {}/{}: {}", c, total, e)))?;
    let difficulty = read_u32(data, &mut c)
        .map_err(|e| QuilError::InvalidArgument(format!("difficulty at {}/{}: {}", c, total, e)))?;
    let output = read_bytes(data, &mut c)
        .map_err(|e| QuilError::InvalidArgument(format!("output at {}/{}: {}", c, total, e)))?;
    let parent_selector = read_bytes(data, &mut c).map_err(|e| {
        QuilError::InvalidArgument(format!("parent_selector at {}/{}: {}", c, total, e))
    })?;

    let commit_count = read_u32(data, &mut c).map_err(|e| {
        QuilError::InvalidArgument(format!("commit_count at {}/{}: {}", c, total, e))
    })? as usize;
    // Bound the count against remaining bytes BEFORE pre-allocating: each entry
    // is a length-prefixed blob (>= 4 bytes), so a claimed count larger than
    // `remaining / 4` is impossible — reject it instead of letting an
    // attacker-chosen u32 drive a huge `Vec::with_capacity` (a ~100GB alloc =
    // OOM/abort from a tiny frame, reachable pre-auth on the gossip path).
    if commit_count > data.len().saturating_sub(c) / 4 {
        return Err(QuilError::InvalidArgument(format!(
            "GlobalFrame: commit_count {} exceeds what remaining bytes can hold",
            commit_count
        )));
    }
    let mut global_commitments = Vec::with_capacity(commit_count);
    for i in 0..commit_count {
        global_commitments.push(read_bytes(data, &mut c).map_err(|e| {
            QuilError::InvalidArgument(format!("commitment[{}] at {}/{}: {}", i, c, total, e))
        })?);
    }

    let prover_tree_commitment = read_bytes(data, &mut c).map_err(|e| {
        QuilError::InvalidArgument(format!("prover_tree_commit at {}/{}: {}", c, total, e))
    })?;
    let requests_root = read_bytes(data, &mut c).map_err(|e| {
        QuilError::InvalidArgument(format!("requests_root at {}/{}: {}", c, total, e))
    })?;
    let aux_count = read_u32(data, &mut c).map_err(|e| {
        QuilError::InvalidArgument(format!("aux_root_count at {}/{}: {}", c, total, e))
    })? as usize;
    // Same allocation-bomb guard as commit_count (entries are length-prefixed).
    if aux_count > data.len().saturating_sub(c) / 4 {
        return Err(QuilError::InvalidArgument(format!(
            "GlobalFrame: aux_count {} exceeds what remaining bytes can hold",
            aux_count
        )));
    }
    let mut prover_tree_aux_roots = Vec::with_capacity(aux_count);
    for i in 0..aux_count {
        prover_tree_aux_roots.push(read_bytes(data, &mut c).map_err(|e| {
            QuilError::InvalidArgument(format!("aux_root[{}] at {}/{}: {}", i, c, total, e))
        })?);
    }
    let prover = read_bytes(data, &mut c)
        .map_err(|e| QuilError::InvalidArgument(format!("prover at {}/{}: {}", c, total, e)))?;

    // Signature (BLS48581AggregateSignature — variable length)
    let sig_bytes = read_slice(data, &mut c)
        .map_err(|e| QuilError::InvalidArgument(format!("signature at {}/{}: {}", c, total, e)))?;
    let public_key_signature_bls48581 = if sig_bytes.is_empty() {
        None
    } else {
        let mut sc = 0usize;
        let agg = AggregateSignature::from_canonical_bytes(sig_bytes, &mut sc)?;
        Some(quil_types::proto::keys::Bls48581AggregateSignature {
            signature: agg.signature,
            public_key: Some(quil_types::proto::keys::Bls48581g2PublicKey {
                key_value: agg.public_key,
            }),
            bitmask: agg.bitmask,
        })
    };

    let world_state_size = if c < data.len() {
        read_u64(data, &mut c).map_err(|e| {
            QuilError::InvalidArgument(format!("world_state_size at {}/{}: {}", c, total, e))
        })?
    } else {
        0
    };

    Ok(quil_types::proto::global::GlobalFrameHeader {
        frame_number,
        rank,
        timestamp,
        difficulty,
        output,
        parent_selector,
        global_commitments,
        prover_tree_commitment,
        prover_tree_aux_roots,
        requests_root,
        prover,
        public_key_signature_bls48581,
        world_state_size,
    })
}

// =====================================================================
// Inbound message type detection
// =====================================================================

/// Peek at the type prefix of a GLOBAL_CONSENSUS message.
pub fn peek_consensus_type(data: &[u8]) -> Option<u32> {
    if data.len() < 4 {
        return None;
    }
    Some(u32::from_be_bytes(data[..4].try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn replacement_carrier_preserves_canonical_bytes_through_protobuf() {
        use prost::Message;
        use quil_execution::message_envelope::CanonicalMessageRequest;
        for (prefix, version) in [
            (0x0512u32, b"QCT3TX\0\x02"),
            (0x0513, b"QCT3MT\0\x02"),
            (0x0513, b"QCT3CM\0\x02"),
            (0x0514, b"QCT3PE\0\x02"),
            (0x0515, b"QCT3PC\0\x02"),
            (0x0516, b"QCT3SH\0\x02"),
            (0x0516, b"QCT3SH\0\x03"),
            (0x0517, b"QCT3MC\0\x02"),
            (0x0518, b"QCT3ST\0\x02"),
            (0x0519, b"QCT3SC\0\x02"),
        ] {
            // Transport-only fixture: payload validity belongs to execution.
            let mut bytes = vec![19; 200_000];
            bytes[..4].copy_from_slice(&prefix.to_be_bytes());
            bytes[4..12].copy_from_slice(version);
            bytes[44..76].copy_from_slice(&quil_execution::domains::QUIL_TOKEN);
            let canonical = CanonicalMessageRequest::wrap(bytes.clone()).unwrap();
            let pb = super::canonical_request_to_proto(&canonical, EncodingGate::Admission);
            assert!(matches!(
                pb.request,
                Some(quil_types::proto::global::message_request::Request::TokenOperation(_))
            ));
            let wire = pb.encode_to_vec();
            assert!(wire.len() < 256 * 1024);
            let decoded =
                quil_types::proto::global::MessageRequest::decode(wire.as_slice()).unwrap();
            assert_eq!(
                super::proto_message_request_to_canonical(&decoded, EncodingGate::Admission)
                    .unwrap()
                    .inner_bytes,
                bytes
            );
            assert_eq!(
                quil_execution::message_envelope::proto_message_request_to_canonical_inner_bytes(
                    &decoded
                )
                .unwrap(),
                bytes
            );
            bytes[4] ^= 1;
            assert!(super::canonical_request_to_proto(
                &CanonicalMessageRequest::wrap(bytes.clone()).unwrap(),
                EncodingGate::Admission
            )
            .request
            .is_none());
            let invalid = quil_types::proto::global::MessageRequest {
                request: Some(
                    quil_types::proto::global::message_request::Request::TokenOperation(
                        quil_types::proto::token::TokenOperation {
                            canonical_bytes: bytes,
                        },
                    ),
                ),
                ..Default::default()
            };
            assert!(
                super::proto_message_request_to_canonical(&invalid, EncodingGate::Admission)
                    .is_none()
            );
            assert!(
                quil_execution::message_envelope::proto_message_request_to_canonical_inner_bytes(
                    &invalid
                )
                .is_err()
            );
        }
    }
    use super::*;

    /// The certified world-state size rides as a trailing field: a non-zero
    /// value round-trips, and a zero value leaves the bytes identical to the
    /// layout before the field existed (so older frames decode to zero).
    #[test]
    fn global_header_world_state_size_round_trips_and_keeps_legacy_bytes() {
        let header = |size: u64| quil_types::proto::global::GlobalFrameHeader {
            frame_number: 9,
            rank: 2,
            timestamp: 3,
            difficulty: 4,
            output: vec![5; 516],
            parent_selector: vec![6; 32],
            global_commitments: vec![vec![7; 32]],
            prover_tree_commitment: vec![8; 32],
            prover_tree_aux_roots: vec![vec![9; 32]; 3],
            requests_root: vec![10; 32],
            prover: vec![11; 32],
            public_key_signature_bls48581: None,
            world_state_size: size,
        };
        let frame = |size: u64| quil_types::proto::global::GlobalFrame {
            header: Some(header(size)),
            requests: vec![],
        };
        let zero = encode_global_frame(&frame(0)).unwrap();
        let sized = encode_global_frame(&frame(0x0102_0304_0506_0708)).unwrap();
        assert_eq!(sized.len(), zero.len() + 8);
        assert_eq!(
            decode_global_frame(&zero)
                .unwrap()
                .header
                .unwrap()
                .world_state_size,
            0
        );
        assert_eq!(
            decode_global_frame(&sized).unwrap().header.unwrap(),
            header(0x0102_0304_0506_0708)
        );
    }

    #[test]
    fn header_decode_rejects_alloc_bomb_counts() {
        // A tiny header claiming a huge commit_count/aux_count must be REJECTED
        // by the remaining-bytes bound, not drive a ~100GB `Vec::with_capacity`
        // (OOM/abort). Reachable pre-auth on the gossip decode path.
        let build = |commit_count: u32, aux_count: u32| {
            let mut b = Vec::new();
            put_u32(&mut b, GLOBAL_FRAME_HEADER_TYPE);
            b.extend_from_slice(&0u64.to_be_bytes()); // frame_number
            b.extend_from_slice(&0u64.to_be_bytes()); // rank
            b.extend_from_slice(&0i64.to_be_bytes()); // timestamp
            put_u32(&mut b, 0); // difficulty
            put_u32(&mut b, 0); // output (empty LP)
            put_u32(&mut b, 0); // parent_selector (empty LP)
            put_u32(&mut b, commit_count);
            // For the aux-count case we need a valid (empty) commitments list +
            // the intervening fields so the cursor reaches aux_count.
            if commit_count == 0 {
                put_u32(&mut b, 0); // prover_tree_commitment (empty LP)
                put_u32(&mut b, 0); // requests_root (empty LP)
                put_u32(&mut b, aux_count);
            }
            b
        };
        let r = decode_frame_header(&build(u32::MAX, 0));
        assert!(r.is_err(), "huge commit_count must be rejected");
        assert!(r.unwrap_err().to_string().contains("commit_count"));

        let r = decode_frame_header(&build(0, u32::MAX));
        assert!(r.is_err(), "huge aux_count must be rejected");
        assert!(r.unwrap_err().to_string().contains("aux_count"));
    }

    #[test]
    fn proposal_vote_roundtrip() {
        let vote = ProposalVote {
            filter: vec![0xFF; 32],
            rank: 42,
            frame_number: 1000,
            selector: vec![0xAA; 32],
            timestamp: 1700000000,
            signature: vec![0xBB; 74],
            address: vec![0xCC; 32],
            openings: Vec::new(),
        };
        let bytes = vote.to_canonical_bytes().unwrap();
        assert_eq!(&bytes[..4], &PROPOSAL_VOTE_TYPE.to_be_bytes());
        let decoded = ProposalVote::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(decoded.rank, 42);
        assert_eq!(decoded.frame_number, 1000);
        assert_eq!(decoded.filter, vec![0xFF; 32]);
    }

    #[test]
    fn proposal_vote_openings_roundtrip_and_backcompat() {
        let base = ProposalVote {
            filter: vec![0xFF; 32],
            rank: 7,
            frame_number: 9,
            selector: vec![0xAA; 32],
            timestamp: 5,
            signature: vec![0xBB; 74],
            address: vec![0xCC; 32],
            openings: Vec::new(),
        };
        // Empty openings → nothing appended → decodes back to empty.
        let empty_bytes = base.to_canonical_bytes().unwrap();
        assert!(ProposalVote::from_canonical_bytes(&empty_bytes)
            .unwrap()
            .openings
            .is_empty());

        // Non-empty openings → appended (longer) and round-trips, with the
        // legacy fields intact.
        let with = ProposalVote {
            openings: vec![0x11, 0x22, 0x33, 0x44],
            ..base.clone()
        };
        let with_bytes = with.to_canonical_bytes().unwrap();
        assert!(
            with_bytes.len() > empty_bytes.len(),
            "openings must be appended after the legacy fields"
        );
        let d = ProposalVote::from_canonical_bytes(&with_bytes).unwrap();
        assert_eq!(d.openings, vec![0x11, 0x22, 0x33, 0x44]);
        assert_eq!(d.rank, 7);
        assert_eq!(d.signature, vec![0xBB; 74]);
        assert_eq!(d.address, vec![0xCC; 32]);
    }

    #[test]
    fn quorum_certificate_roundtrip() {
        let qc = QuorumCertificate {
            filter: vec![],
            rank: 5,
            frame_number: 500,
            selector: vec![0xDD; 32],
            timestamp: 1234,
            aggregate_signature: AggregateSignature::empty(),
        };
        let bytes = qc.to_canonical_bytes().unwrap();
        let decoded = QuorumCertificate::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(decoded.rank, 5);
        assert_eq!(decoded.frame_number, 500);
    }

    #[test]
    fn genesis_qc_has_correct_structure() {
        let qc = QuorumCertificate::genesis(0, vec![0xAA; 32]);
        assert_eq!(qc.rank, 0);
        assert_eq!(qc.frame_number, 0);
        assert_eq!(qc.aggregate_signature.public_key.len(), 897);
        assert_eq!(qc.aggregate_signature.signature.len(), 666);
        assert_eq!(qc.aggregate_signature.bitmask.len(), 32);
        assert!(qc.aggregate_signature.bitmask.iter().all(|&b| b == 0xFF));
    }

    #[test]
    fn timeout_state_roundtrip() {
        let ts = TimeoutState {
            latest_quorum_certificate: QuorumCertificate::genesis(0, vec![0; 32]),
            prior_rank_timeout_certificate: None,
            vote: ProposalVote {
                filter: vec![],
                rank: 1,
                frame_number: 1,
                selector: vec![0; 32],
                timestamp: 0,
                signature: vec![0; 74],
                address: vec![0; 32],
                openings: Vec::new(),
            },
            timeout_tick: 10,
            timestamp: 5000,
        };
        let bytes = ts.to_canonical_bytes().unwrap();
        let decoded = TimeoutState::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(decoded.timeout_tick, 10);
        assert_eq!(decoded.timestamp, 5000);
    }

    #[test]
    fn peek_type_prefix() {
        let mut data = Vec::new();
        put_u32(&mut data, GLOBAL_PROPOSAL_TYPE);
        data.extend_from_slice(&[0; 100]);
        assert_eq!(peek_consensus_type(&data), Some(GLOBAL_PROPOSAL_TYPE));
    }

    #[test]
    fn handoff_certificate_roundtrips_global_bundle_and_rejects_malformed_payloads() {
        use prost::Message as _;
        use quil_cw_consensus::handoff::{Checkpoint, Seal};
        use quil_execution::{
            global_intrinsic::handoff::CertificateSubmission,
            message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest},
        };
        use quil_types::proto::global::message_request::Request;
        let submission = CertificateSubmission {
            seal: Seal {
                request: [1; 32],
                session: [2; 32],
                view: 5,
                checkpoint: Checkpoint {
                    frame: 3,
                    view: 4,
                    digest: [3; 32],
                    state_roots: [[4; 32]; 4],
                    history_root: [5; 32],
                },
            },
            certificate: vec![7; 1200],
        };
        // Wire conversion preserves the bytes; authenticated global execution
        // separately verifies the certificate and its authorized source session.
        let inner = submission.to_canonical_bytes().unwrap();
        let bundle = CanonicalMessageBundle {
            timestamp: 17,
            requests: vec![Some(CanonicalMessageRequest::wrap(inner.clone()).unwrap())],
        };
        let canonical = bundle.to_canonical_bytes().unwrap();
        let decoded = decode_message_bundle(&canonical).unwrap();
        assert!(
            matches!(decoded.requests[0].request.as_ref(), Some(Request::CommitteeHandoff(bytes)) if *bytes == inner)
        );
        assert!(quil_execution::global_engine::request_is_global_op(
            &decoded.requests[0]
        ));
        assert_eq!(
            quil_execution::global_engine::global_kind_for_request(&decoded.requests[0]),
            Some(quil_execution::global_engine::MessageKindGlobal::CommitteeHandoff)
        );
        let protobuf =
            quil_types::proto::global::MessageBundle::decode(decoded.encode_to_vec().as_slice())
                .unwrap();
        assert_eq!(
            proto_message_bundle_to_canonical_bytes(&protobuf).unwrap(),
            canonical
        );
        assert_eq!(
            quil_execution::message_envelope::proto_message_bundle_to_canonical_bytes(&protobuf)
                .unwrap(),
            canonical
        );
        let mut malformed = inner;
        malformed.push(0);
        let bad = CanonicalMessageBundle {
            timestamp: 17,
            requests: vec![Some(
                CanonicalMessageRequest::wrap(malformed.clone()).unwrap(),
            )],
        }
        .to_canonical_bytes()
        .unwrap();
        assert!(decode_message_bundle(&bad).is_err());
        let mut bad_proto = protobuf;
        bad_proto.requests[0].request = Some(Request::CommitteeHandoff(malformed));
        assert!(proto_message_bundle_to_canonical_bytes(&bad_proto).is_err());
        assert!(
            quil_execution::message_envelope::proto_message_bundle_to_canonical_bytes(&bad_proto)
                .is_err()
        );
    }

    #[test]
    fn presence_report_roundtrips_global_bundle_and_rejects_malformed_payloads() {
        use prost::Message as _;
        use quil_execution::{
            global_intrinsic::{
                handoff::presence::{NotarizeVote, PresenceProposal, PresenceReport},
                FrameHeader,
            },
            message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest},
        };
        use quil_types::proto::global::message_request::Request;
        let filter = vec![0x21; 32];
        let header = FrameHeader {
            address: filter.clone(),
            frame_number: 9,
            rank: 6,
            difficulty: 100,
            output: vec![3; 516],
            parent_selector: vec![4; 32],
            global_frame_number: 1_441,
            ..Default::default()
        };
        let vote = |signer| NotarizeVote {
            signer,
            signature: vec![7; quil_crypto::FALCON_SIGNATURE_LEN],
        };
        let report = PresenceReport {
            session: [2; 32],
            filter,
            proposals: vec![PresenceProposal {
                header,
                epoch: 3,
                view: 6,
                parent: 5,
                payload: [5; 32],
                votes: vec![vote(0), vote(2)],
            }],
            nullifies: Vec::new(),
        };
        // Wire conversion preserves the bytes; authenticated global execution
        // separately verifies the votes against the session and its anchors.
        let inner = report.to_canonical_bytes().unwrap();
        assert_eq!(
            PresenceReport::from_canonical_bytes(&inner).unwrap(),
            report
        );
        let bundle = CanonicalMessageBundle {
            timestamp: 17,
            requests: vec![Some(CanonicalMessageRequest::wrap(inner.clone()).unwrap())],
        };
        let canonical = bundle.to_canonical_bytes().unwrap();
        let decoded = decode_message_bundle(&canonical).unwrap();
        assert!(
            matches!(decoded.requests[0].request.as_ref(), Some(Request::PresenceReport(bytes)) if *bytes == inner)
        );
        assert!(quil_execution::global_engine::request_is_global_op(
            &decoded.requests[0]
        ));
        assert_eq!(
            quil_execution::global_engine::global_kind_for_request(&decoded.requests[0]),
            Some(quil_execution::global_engine::MessageKindGlobal::PresenceReport)
        );
        let protobuf =
            quil_types::proto::global::MessageBundle::decode(decoded.encode_to_vec().as_slice())
                .unwrap();
        assert_eq!(
            proto_message_bundle_to_canonical_bytes(&protobuf).unwrap(),
            canonical
        );
        assert_eq!(
            quil_execution::message_envelope::proto_message_bundle_to_canonical_bytes(&protobuf)
                .unwrap(),
            canonical
        );
        let mut malformed = inner;
        malformed.push(0);
        let bad = CanonicalMessageBundle {
            timestamp: 17,
            requests: vec![Some(
                CanonicalMessageRequest::wrap(malformed.clone()).unwrap(),
            )],
        }
        .to_canonical_bytes()
        .unwrap();
        assert!(decode_message_bundle(&bad).is_err());
        let mut bad_proto = protobuf;
        bad_proto.requests[0].request = Some(Request::PresenceReport(malformed));
        assert!(proto_message_bundle_to_canonical_bytes(&bad_proto).is_err());
        assert!(
            quil_execution::message_envelope::proto_message_bundle_to_canonical_bytes(&bad_proto)
                .is_err()
        );
    }

    #[test]
    fn decode_global_frame_round_trips_two_bundles() {
        use quil_execution::global_intrinsic::frame_header::GlobalFrameHeader as CanonicalGlobalHeader;
        use quil_execution::global_intrinsic::prover_filter_ops::ProverPause;
        use quil_execution::global_intrinsic::AddressedSignature;
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};

        // Build two MessageBundles in canonical-bytes form. One bundle
        // carries a routable ProverPause (we expect a populated oneof
        // after decode), the other has an opaque inner type to exercise
        // the fallback `request: None` path.
        let pause_bytes = ProverPause {
            filter: vec![0xAAu8; 32],
            frame_number: 7,
            public_key_signature_bls48581: Some(AddressedSignature {
                signature: vec![0xBBu8; 666],
                address: vec![0xCCu8; 32],
            }),
        }
        .to_canonical_bytes()
        .unwrap();

        let bundle1 = CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest::wrap(pause_bytes).unwrap())],
            timestamp: 1_700_000_000,
        };
        // Opaque inner type 0xDEAD with non-empty payload — routes via
        // the unknown-variant fallback (request stays None).
        let mut opaque_inner = Vec::new();
        put_u32(&mut opaque_inner, 0xDEAD);
        opaque_inner.extend_from_slice(&[0xEEu8; 16]);
        let bundle2 = CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest::wrap(opaque_inner).unwrap())],
            timestamp: -42,
        };

        let bundle1_bytes = bundle1.to_canonical_bytes().unwrap();
        let bundle2_bytes = bundle2.to_canonical_bytes().unwrap();

        // Build a GlobalFrameHeader in canonical bytes form.
        let header = CanonicalGlobalHeader {
            frame_number: 12345,
            rank: 1,
            timestamp: 1_700_000_001,
            difficulty: 100_000,
            output: vec![0x01; 32],
            parent_selector: vec![0x02; 32],
            global_commitments: vec![vec![0x03; 32]],
            prover_tree_commitment: vec![0x04; 32],
            prover_tree_aux_roots: vec![vec![0x07; 32], vec![0x08; 32], vec![0x09; 32]],
            world_state_size: 0,
            requests_root: vec![0x05; 32],
            prover: vec![0x06; 32],
            public_key_signature_bls48581: Vec::new(),
        };
        let header_bytes = header.to_canonical_bytes().unwrap();

        // Frame wire format: [u32 type][u32 hdr_len][hdr][u32 req_count]
        //   [for each req: u32 len, bytes].
        let mut frame = Vec::new();
        put_u32(&mut frame, GLOBAL_FRAME_TYPE);
        put_bytes(&mut frame, &header_bytes);
        put_u32(&mut frame, 2);
        put_bytes(&mut frame, &bundle1_bytes);
        put_bytes(&mut frame, &bundle2_bytes);

        let decoded = decode_global_frame(&frame).expect("decode");
        let h = decoded.header.as_ref().expect("header");
        assert_eq!(h.frame_number, 12345);
        assert_eq!(h.rank, 1);
        // Prover shard aux roots survive the canonical round-trip.
        assert_eq!(
            h.prover_tree_aux_roots,
            vec![vec![0x07; 32], vec![0x08; 32], vec![0x09; 32]]
        );

        assert_eq!(decoded.requests.len(), 2);
        assert_eq!(decoded.requests[0].timestamp, 1_700_000_000);
        assert_eq!(decoded.requests[1].timestamp, -42);

        // Bundle 1 has a single request that should decode into a
        // populated `Pause` variant.
        assert_eq!(decoded.requests[0].requests.len(), 1);
        let req0 = &decoded.requests[0].requests[0];
        match &req0.request {
            Some(quil_types::proto::global::message_request::Request::Pause(p)) => {
                assert_eq!(p.frame_number, 7);
                assert_eq!(p.filter, vec![0xAAu8; 32]);
            }
            other => panic!("expected Pause variant, got {:?}", other.is_some()),
        }

        // Bundle 2 has a single request whose inner type is unknown to
        // the router — it should be a default-shaped MessageRequest
        // (request: None) so the bundle structure is preserved.
        assert_eq!(decoded.requests[1].requests.len(), 1);
        let req1 = &decoded.requests[1].requests[0];
        assert!(req1.request.is_none());
    }

    /// Reading a GLOBAL frame's header copies each of its fields once, not
    /// the header whole as well.
    #[test]
    fn a_global_frames_header_is_read_without_a_copy_of_it() {
        use quil_execution::global_intrinsic::frame_header::GlobalFrameHeader as CanonicalGlobalHeader;
        let size = 4 << 20;
        let header = CanonicalGlobalHeader {
            output: vec![1; size],
            ..Default::default()
        }
        .to_canonical_bytes()
        .unwrap();
        let mut frame = Vec::new();
        put_u32(&mut frame, GLOBAL_FRAME_TYPE);
        put_bytes(&mut frame, &header);
        put_u32(&mut frame, 0);
        let (head, held) = crate::test_alloc::peak_by(|| read_global_frame_head(&frame));
        assert_eq!(head.unwrap().header().output.len(), size);
        assert!(
            held < (size + size / 2) as isize,
            "HEADER-COPIED: reading a header of {size} bytes held {held}"
        );
    }

    /// GLOBAL frame `number`, its body one bundle of one request, `inner`.
    fn frame_of(number: u64, inner: Vec<u8>) -> Vec<u8> {
        use quil_execution::global_intrinsic::frame_header::GlobalFrameHeader as CanonicalGlobalHeader;
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let header = CanonicalGlobalHeader {
            frame_number: number,
            ..Default::default()
        }
        .to_canonical_bytes()
        .unwrap();
        let bundle = CanonicalMessageBundle {
            timestamp: 1,
            requests: vec![Some(CanonicalMessageRequest::wrap(inner).unwrap())],
        }
        .to_canonical_bytes()
        .unwrap();
        let mut frame = Vec::new();
        put_u32(&mut frame, GLOBAL_FRAME_TYPE);
        put_bytes(&mut frame, &header);
        put_u32(&mut frame, 1);
        put_bytes(&mut frame, &bundle);
        frame
    }

    /// The body check accepts a frame carrying `inner` and holds at its peak
    /// under a quarter of `inner`'s own size.
    fn assert_body_check_keeps_nothing(inner: Vec<u8>) {
        let size = inner.len();
        let frame = frame_of(7, inner);
        let head = read_global_frame_head(&frame).unwrap();
        let (checked, held) = crate::test_alloc::peak_by(|| head.check_body());
        checked.expect("premise: the body check accepts the request");
        assert!(
            held * 4 < size as isize,
            "BODY-CHECK-KEPT: checking a request of {size} bytes held {held}"
        );
    }

    /// The check runs before the frame's certificate, so a peer needs no key
    /// to have it run: it keeps no frame or binding of a storage epoch
    /// proof. An empty binding takes 12 bytes there and about 15 times that
    /// decoded.
    #[test]
    fn a_body_check_keeps_no_part_of_a_storage_epoch_proof() {
        use quil_execution::global_intrinsic::storage_epoch_proof::{
            CommittedFrame, SeatProof, StorageEpochProof,
        };
        let frame = CommittedFrame {
            frame_number: 9,
            rho_n: [2; 32],
            root: [3; 32],
        };
        let proof = |frames: usize, bindings: usize| {
            StorageEpochProof {
                member: [7; 32],
                seats: (0..8u8)
                    .map(|shard| SeatProof {
                        shard_filter: vec![shard; 35],
                        epoch: 1262,
                        seals: bindings > 0,
                        settles: frames > 0,
                        frames: vec![frame.clone(); frames],
                        bindings: vec![Default::default(); bindings],
                    })
                    .collect(),
                proof: vec![9; 100],
            }
            .to_canonical_bytes()
        };
        assert_body_check_keeps_nothing(proof(0, 512));
        assert_body_check_keeps_nothing(proof(128, 0));
    }

    /// Nor the state roots of a presence report's headers: an empty one
    /// takes 4 bytes there and 24 decoded.
    #[test]
    fn a_body_check_keeps_no_state_root_of_a_presence_report() {
        use quil_execution::global_intrinsic::handoff::presence::{
            NotarizeVote, PresenceProposal, PresenceReport,
        };
        use quil_execution::global_intrinsic::FrameHeader;
        let report = PresenceReport {
            session: [2; 32],
            filter: vec![0x21; 32],
            proposals: vec![PresenceProposal {
                header: FrameHeader {
                    address: vec![0x21; 32],
                    state_roots: vec![Vec::new(); 16_384],
                    ..Default::default()
                },
                epoch: 3,
                view: 6,
                parent: 5,
                payload: [5; 32],
                votes: vec![NotarizeVote {
                    signer: 0,
                    signature: vec![7; quil_crypto::FALCON_SIGNATURE_LEN],
                }],
            }],
            nullifies: Vec::new(),
        };
        assert_body_check_keeps_nothing(report.to_canonical_bytes().unwrap());
    }

    /// Nor the certificate and drain headers of a seal submission.
    #[test]
    fn a_body_check_keeps_no_part_of_a_seal_submission() {
        use quil_cw_consensus::handoff::{Checkpoint, Seal};
        use quil_execution::global_intrinsic::handoff::{CertificateSubmission, SealSubmission};
        let sealed = SealSubmission {
            submission: CertificateSubmission {
                seal: Seal {
                    request: [1; 32],
                    session: [2; 32],
                    view: 6,
                    checkpoint: Checkpoint {
                        frame: 9,
                        view: 5,
                        digest: [3; 32],
                        state_roots: [[4; 32]; 4],
                        history_root: [5; 32],
                    },
                },
                certificate: vec![6; 32 << 10],
            },
            drain: vec![vec![7; 16 << 10]; 2],
        };
        assert_body_check_keeps_nothing(sealed.to_canonical_bytes().unwrap());
    }

    /// Claims and nullify reports are encodings of the presence exclusion
    /// frame: a GLOBAL frame below it that carries one is rejected, as a
    /// build without them rejects it, and one at or past it is accepted;
    /// the frame's number decides, not the decoding node's progress.
    #[test]
    fn presence_encodings_of_the_exclusion_frame_decode_only_from_it() {
        use quil_execution::global_intrinsic::handoff::{
            self,
            exclusion::PresenceClaim,
            presence::{self, NullifyVote, PresenceReport},
        };
        let report = PresenceReport {
            session: [2; 32],
            filter: vec![0x21; 32],
            proposals: Vec::new(),
            nullifies: vec![NullifyVote {
                view: 1,
                signer: 0,
                signature: vec![7; quil_crypto::FALCON_SIGNATURE_LEN],
            }],
        };
        let claim = PresenceClaim {
            filter: vec![0x21; 32],
            member: vec![9; quil_crypto::FALCON_PUBLIC_KEY_LEN],
            anchor: 5,
            signature: vec![7; quil_crypto::FALCON_SIGNATURE_LEN],
        };
        let check_body =
            |frame: &[u8]| read_global_frame_head(frame).and_then(|head| head.check_body());
        handoff::set_presence_exclusion_frame_for_thread(Some(100));
        for inner in [
            report.to_canonical_bytes().unwrap(),
            claim.to_canonical_bytes().unwrap(),
        ] {
            assert!(
                decode_global_frame(&frame_of(99, inner.clone())).is_err(),
                "below the frame"
            );
            let decoded = decode_global_frame(&frame_of(100, inner.clone())).unwrap();
            assert!(matches!(
                &decoded.requests[0].requests[0].request,
                Some(quil_types::proto::global::message_request::Request::PresenceReport(bytes)) if *bytes == inner
            ));
            // Still rejected below the frame after this node decoded one past it.
            assert!(
                decode_global_frame(&frame_of(99, inner.clone())).is_err(),
                "the frame's number decides"
            );
            assert!(
                check_body(&frame_of(99, inner.clone())).is_err(),
                "BODY-CHECK-GATE: accepted below the frame"
            );
            assert!(
                check_body(&frame_of(100, inner.clone())).is_ok(),
                "BODY-CHECK-GATE: refused at the frame"
            );
            assert!(presence::check_encoding(&inner, Some(99)).is_err());
            assert!(presence::check_encoding(&inner, Some(100)).is_ok());
            assert!(
                presence::check_encoding(&inner, None).is_ok(),
                "gossip: the frame is scheduled"
            );
            // The body binding judges proto requests at the header's frame.
            let header = |frame_number| quil_types::proto::global::GlobalFrameHeader {
                frame_number,
                ..Default::default()
            };
            let converted = |frame_number| {
                proto_message_bundle_to_canonical_bytes_at(&decoded.requests[0], Some(frame_number))
            };
            assert!(converted(99).is_err() && converted(100).is_ok());
            assert!(
                !crate::frame_validator::global_frame_body_matches_requests_root(
                    &header(99),
                    &decoded.requests
                )
            );
        }
        handoff::set_presence_exclusion_frame_for_thread(None);
    }

    /// A bundle submitted to an application shard that no leader proposes
    /// is refused before its requests are built, and a cut one without
    /// panic; the largest a leader proposes, or one with a zero-length
    /// request, decodes. GLOBAL's admission keeps its own rules.
    #[test]
    fn app_bundles_past_the_frame_bound_are_refused() {
        use crate::frame_bound::{refused_here, MAX_COLLECTED_ITEMS};
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let operation = |n: u32| {
            let mut inner = 0x0512u32.to_be_bytes().to_vec();
            inner.extend_from_slice(&n.to_be_bytes());
            Some(CanonicalMessageRequest::wrap(inner).unwrap())
        };
        let bundle = |requests: Vec<Option<CanonicalMessageRequest>>| {
            CanonicalMessageBundle {
                requests,
                timestamp: 1,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let limit = MAX_COLLECTED_ITEMS as u32;
        let at = bundle((0..limit - 1).map(operation).collect());
        assert_eq!(
            decode_app_message_bundle(&at).unwrap().requests.len(),
            MAX_COLLECTED_ITEMS - 1
        );
        let before = refused_here();
        let over = bundle((0..limit).map(operation).collect());
        assert!(decode_app_message_bundle(&over).is_err());
        let empty = bundle(vec![operation(1), None]);
        let zero = "ZERO-LENGTH: a bundle with a zero-length request was refused";
        let decoded = decode_app_message_bundle(&empty).expect(zero);
        assert_eq!(decoded.requests.len(), 2);
        assert_eq!(refused_here(), before + 1);
        assert_eq!(decode_message_bundle(&empty).unwrap().requests.len(), 2);
        let two = bundle(vec![operation(1), operation(2)]);
        for end in 0..two.len() {
            assert!(decode_app_message_bundle(&two[..end]).is_err(), "{end}");
        }
        assert_eq!(decode_app_message_bundle(&two).unwrap().requests.len(), 2);
    }

    /// The smallest bundle the network carries: one request of a type no
    /// converter reads. Its proto form is an empty request, which re-encodes
    /// as a zero-length entry (20 bytes in all); nodes decode that form
    /// again (the collector consumes it, a leader proposes it), so the
    /// application decode takes it, as it did before the frame bound.
    #[test]
    fn app_bundles_of_unconverted_requests_decode_after_re_encoding() {
        use crate::frame_bound::refused_here;
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let mut inner = 0x0000_0201u32.to_be_bytes().to_vec();
        inner.extend_from_slice(&[0xAA; 32]);
        let submitted = CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest::wrap(inner).unwrap())],
            timestamp: 1,
        }
        .to_canonical_bytes()
        .unwrap();
        let before = refused_here();
        let decoded = decode_app_message_bundle(&submitted).unwrap();
        assert_eq!(decoded.requests, vec![Default::default()]);
        let re_encoded = app_bundle_to_canonical_bytes(&decoded).unwrap();
        assert_eq!(re_encoded.len(), 20);
        assert_eq!(re_encoded[8..12], [0, 0, 0, 0]);
        let zero = "ZERO-LENGTH: a bundle with a zero-length request was refused";
        let again = decode_app_message_bundle(&re_encoded).expect(zero);
        assert_eq!(again, decoded);
        assert_eq!(refused_here(), before);
    }

    /// Claims and nullify reports are GLOBAL operations: every application
    /// path (proposal, validation, body roots, replay, materialization and
    /// archive ingest share `app_bundle_to_canonical_bytes` and
    /// `decode_app_message_bundle`) refuses a bundle carrying one at every
    /// frame, as a build without them refuses it, while GLOBAL accepts it
    /// from the exclusion frame. A version 1 report keeps its treatment.
    #[test]
    fn application_bundles_never_carry_claims_or_nullify_reports() {
        use quil_execution::global_intrinsic::handoff::{
            self,
            exclusion::PresenceClaim,
            presence::{NotarizeVote, NullifyVote, PresenceProposal, PresenceReport},
        };
        use quil_execution::global_intrinsic::FrameHeader;
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        use quil_types::proto::global::{message_request::Request, MessageBundle, MessageRequest};
        let signature = vec![7; quil_crypto::FALCON_SIGNATURE_LEN];
        let nullify = PresenceReport {
            session: [2; 32],
            filter: vec![0x21; 32],
            proposals: Vec::new(),
            nullifies: vec![NullifyVote {
                view: 1,
                signer: 0,
                signature: signature.clone(),
            }],
        };
        let claim = PresenceClaim {
            filter: vec![0x21; 32],
            member: vec![9; quil_crypto::FALCON_PUBLIC_KEY_LEN],
            anchor: 5,
            signature: signature.clone(),
        };
        let header = FrameHeader {
            address: vec![0x21; 32],
            frame_number: 9,
            rank: 6,
            difficulty: 100,
            output: vec![3; 516],
            parent_selector: vec![4; 32],
            global_frame_number: 1_441,
            ..Default::default()
        };
        let notarize = PresenceReport {
            session: [2; 32],
            filter: vec![0x21; 32],
            proposals: vec![PresenceProposal {
                header,
                epoch: 3,
                view: 6,
                parent: 5,
                payload: [5; 32],
                votes: vec![NotarizeVote {
                    signer: 0,
                    signature,
                }],
            }],
            nullifies: Vec::new(),
        };
        let proto = |inner: Vec<u8>| MessageBundle {
            requests: vec![MessageRequest {
                request: Some(Request::PresenceReport(inner)),
                ..Default::default()
            }],
            timestamp: 1,
        };
        let canonical = |inner: Vec<u8>| {
            CanonicalMessageBundle {
                timestamp: 1,
                requests: vec![Some(CanonicalMessageRequest::wrap(inner).unwrap())],
            }
            .to_canonical_bytes()
            .unwrap()
        };
        handoff::set_presence_exclusion_frame_for_thread(Some(0));
        for inner in [
            nullify.to_canonical_bytes().unwrap(),
            claim.to_canonical_bytes().unwrap(),
        ] {
            assert!(
                app_bundle_to_canonical_bytes(&proto(inner.clone())).is_err(),
                "an application frame refuses it"
            );
            assert!(
                decode_app_message_bundle(&canonical(inner.clone())).is_err(),
                "an application message too"
            );
            assert!(
                proto_message_bundle_to_canonical_bytes_at(&proto(inner.clone()), Some(5)).is_ok(),
                "GLOBAL takes it"
            );
            assert!(decode_message_bundle_at(&canonical(inner), Some(5)).is_ok());
        }
        let inner = notarize.to_canonical_bytes().unwrap();
        assert_eq!(
            app_bundle_to_canonical_bytes(&proto(inner.clone())).unwrap(),
            canonical(inner.clone())
        );
        assert!(decode_app_message_bundle(&canonical(inner)).is_ok());
        handoff::set_presence_exclusion_frame_for_thread(None);
    }

    /// A GLOBAL frame's header decodes without its body, so a caller can
    /// check the header's certificate before paying for the body; the body
    /// then decodes against that header as the whole frame does.
    #[test]
    fn a_global_frames_header_decodes_without_its_body() {
        use quil_execution::global_intrinsic::frame_header::GlobalFrameHeader as CanonicalGlobalHeader;
        let header = CanonicalGlobalHeader {
            frame_number: 7,
            ..Default::default()
        };
        let frame_of = |bundle: Option<&[u8]>| {
            let mut frame = Vec::new();
            put_u32(&mut frame, GLOBAL_FRAME_TYPE);
            put_bytes(&mut frame, &header.to_canonical_bytes().unwrap());
            put_u32(&mut frame, bundle.is_some() as u32);
            if let Some(bundle) = bundle {
                put_bytes(&mut frame, bundle);
            }
            frame
        };
        // A bundle of an unknown type, no requests and a timestamp.
        let mut unknown_bundle = Vec::new();
        put_u32(&mut unknown_bundle, u32::MAX);
        put_u32(&mut unknown_bundle, 0);
        unknown_bundle.extend_from_slice(&1i64.to_be_bytes());
        let undecodable = frame_of(Some(&unknown_bundle));
        assert!(decode_global_frame(&undecodable).is_err());
        let read = read_global_frame_head(&undecodable);
        assert!(
            read.as_ref()
                .is_ok_and(|read| read.header().frame_number == 7),
            "GLOBAL-FRAME-HEADER-READ-BODY: the header of a frame whose body does not \
             decode was read as {read:?}"
        );
        assert!(read.unwrap().decode_body().is_err());

        let empty = frame_of(None);
        let whole = decode_global_frame(&empty).unwrap();
        let read = read_global_frame_head(&empty).unwrap();
        assert_eq!(Some(read.header()), whole.header.as_ref());
        assert_eq!(read.decode_body().unwrap(), whole);

        let mut wrong_type = empty.clone();
        wrong_type[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(read_global_frame_head(&wrong_type).is_err());
        // Without its request count the header still reads; the body does not.
        let countless = &empty[..empty.len() - 4];
        assert!(read_global_frame_head(countless).is_ok());
        assert!(decode_global_frame(countless).is_err());
        assert!(read_global_frame_head(&empty[..10]).is_err());
    }

    /// A GLOBAL frame's body check refuses exactly the bodies its decode
    /// refuses: every truncation and every one-byte change of a frame
    /// whose bundles hold empty, unconverted and unknown requests, and a
    /// request of each type whose decoder checks its payload, junk.
    #[test]
    fn a_global_frames_body_check_refuses_what_its_decode_refuses() {
        use quil_execution::global_intrinsic::frame_header::GlobalFrameHeader as CanonicalGlobalHeader;
        use quil_execution::global_intrinsic::{handoff, storage_epoch_proof};
        use quil_execution::message_envelope::{TYPE_MESSAGE_BUNDLE, TYPE_MESSAGE_REQUEST};
        let header = CanonicalGlobalHeader {
            frame_number: 7,
            ..Default::default()
        }
        .to_canonical_bytes()
        .unwrap();
        let request = |payload: &[u8]| {
            let mut request = Vec::new();
            put_u32(&mut request, TYPE_MESSAGE_REQUEST);
            put_bytes(&mut request, payload);
            request
        };
        let bundle = |requests: &[Vec<u8>]| {
            let mut bundle = Vec::new();
            put_u32(&mut bundle, TYPE_MESSAGE_BUNDLE);
            put_u32(&mut bundle, requests.len() as u32);
            for request in requests {
                put_bytes(&mut bundle, request);
            }
            bundle.extend_from_slice(&1i64.to_be_bytes());
            bundle
        };
        let frame = |bundles: &[Vec<u8>]| {
            let mut frame = Vec::new();
            put_u32(&mut frame, GLOBAL_FRAME_TYPE);
            put_bytes(&mut frame, &header);
            put_u32(&mut frame, bundles.len() as u32);
            for bundle in bundles {
                put_bytes(&mut frame, bundle);
            }
            frame
        };
        let checked = |data: &[u8]| read_global_frame_head(data).and_then(|head| head.check_body());
        let agree = |data: &[u8], what: &str| {
            let decoded = decode_global_frame(data).map(drop);
            assert_eq!(
                checked(data).is_ok(),
                decoded.is_ok(),
                "{what}: the body check answered {:?}, the decode {decoded:?}",
                checked(data)
            );
        };

        // An unknown type and an unconverted one (a prover join that does
        // not decode) become empty requests; neither is refused.
        let mut unknown = 0x0000_1234u32.to_be_bytes().to_vec();
        unknown.extend_from_slice(&[9; 8]);
        let mut unconverted = 0x0301u32.to_be_bytes().to_vec();
        unconverted.extend_from_slice(&[1; 3]);
        let valid = frame(&[
            bundle(&[Vec::new(), request(&unknown), request(&unconverted)]),
            bundle(&[]),
        ]);
        assert!(decode_global_frame(&valid).is_ok());
        assert!(checked(&valid).is_ok());
        for len in 0..valid.len() {
            agree(&valid[..len], &format!("truncated to {len}"));
        }
        for at in 0..valid.len() {
            for byte in [0, 1, 0xff, valid[at].wrapping_add(1), valid[at] ^ 0x80] {
                let mut changed = valid.clone();
                changed[at] = byte;
                agree(&changed, &format!("byte {at} set to {byte:#04x}"));
            }
        }
        let mut trailing = valid.clone();
        trailing.extend_from_slice(&[0; 5]);
        agree(&trailing, "trailing bytes");

        for tp in [
            0x0509,
            0x050c,
            0x050f,
            handoff::TYPE_COMMITTEE_HANDOFF,
            handoff::TYPE_PRESENCE_REPORT,
            storage_epoch_proof::TYPE_STORAGE_EPOCH_PROOF,
        ] {
            let mut junk = tp.to_be_bytes().to_vec();
            junk.extend_from_slice(&[7; 12]);
            let data = frame(&[bundle(&[request(&unknown), request(&junk)])]);
            assert!(
                decode_global_frame(&data).is_err(),
                "{tp:#06x} junk decodes"
            );
            agree(&data, &format!("a junk {tp:#06x} request"));
        }
    }

    #[test]
    fn decode_global_frame_rejects_too_many_requests() {
        // The header is parsed before the request count is checked, so use a
        // minimal valid header.
        use quil_execution::global_intrinsic::frame_header::GlobalFrameHeader as CanonicalGlobalHeader;
        let header = CanonicalGlobalHeader::default();
        let header_bytes = header.to_canonical_bytes().unwrap();

        let mut frame = Vec::new();
        put_u32(&mut frame, GLOBAL_FRAME_TYPE);
        put_bytes(&mut frame, &header_bytes);
        put_u32(&mut frame, 101); // exceeds the 100 cap mirror'd from Go
        assert!(decode_global_frame(&frame).is_err());
    }

    /// A hypergraph VertexAdd must survive the app-shard frame's request
    /// round-trip: canonical → proto (`decode_message_bundle`, which builds
    /// `frame.requests`) → canonical (`proto_message_bundle_to_canonical_bytes`,
    /// used by `materialize_app_shard_requests`). Before both conversions learned
    /// the hypergraph ops, the VertexAdd was dropped to `None` in each direction —
    /// so a real write rode `requests_root` but never reached materialize.
    #[test]
    fn hypergraph_vertex_add_survives_bundle_round_trip() {
        use quil_execution::hypergraph_intrinsic::types::VertexAdd;
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        use quil_types::proto::global::message_request::Request;

        let vadd = VertexAdd {
            domain: vec![0x11u8; 32],
            data_address: vec![0x22u8; 32],
            data: vec![0u8; 8],
            signature: vec![0xCCu8; 114],
        };
        let vadd_canon = vadd.to_canonical_bytes().unwrap();
        let canon_bundle = CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest::wrap(vadd_canon).unwrap())],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap();

        // canonical → proto: the VertexAdd must be PRESERVED (not dropped to None).
        let proto_bundle = decode_message_bundle(&canon_bundle).unwrap();
        assert_eq!(proto_bundle.requests.len(), 1);
        assert!(
            matches!(
                proto_bundle.requests[0].request,
                Some(Request::VertexAdd(_))
            ),
            "canonical→proto must preserve the VertexAdd, got {:?}",
            proto_bundle.requests[0].request
        );

        // proto → canonical: byte-exact round-trip back to the original bundle.
        let re_canon = proto_message_bundle_to_canonical_bytes(&proto_bundle).unwrap();
        assert_eq!(
            re_canon, canon_bundle,
            "proto→canonical round-trip must reproduce the original canonical bundle"
        );
    }

    /// A GLOBAL body carries a `ProverUpdate` signed no later than its
    /// frame. Before the replay guard epoch an update can carry only a frame
    /// later than its body's, which a build without the signed frame drops
    /// (the body then misses its requests root), so this build refuses that
    /// body too instead of accepting it alone.
    #[test]
    fn a_global_body_refuses_an_update_signed_after_its_frame() {
        use quil_execution::global_intrinsic::addressed_signature::AddressedSignature;
        use quil_execution::global_intrinsic::prover_ops::ProverUpdate;
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        use quil_types::proto::global::message_request::Request;

        let epoch = quil_types::consensus::epoch_length_frames();
        quil_types::consensus::set_prover_op_replay_guard_epoch_for_thread(Some(2));
        let signed = 2 * epoch + 5;
        let update = ProverUpdate {
            delegate_address: vec![0x12u8; 32],
            public_key_signature_bls48581: Some(AddressedSignature {
                signature: vec![0xBBu8; 666],
                address: vec![0xCCu8; 32],
            }),
            frame_number: signed,
        };
        let bundle = CanonicalMessageBundle {
            requests: vec![Some(
                CanonicalMessageRequest::wrap(update.to_canonical_bytes().unwrap()).unwrap(),
            )],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap();
        for (frame, admitted) in [
            (Some(signed), true),
            (Some(signed - 1), false),
            (None, true),
        ] {
            let proto = decode_message_bundle_at(&bundle, frame).unwrap();
            assert_eq!(
                matches!(proto.requests[0].request, Some(Request::Update(_))),
                admitted,
                "frame {frame:?}"
            );
            assert_eq!(
                proto_message_bundle_to_canonical_bytes_at(&proto, frame).unwrap() == bundle,
                admitted,
                "frame {frame:?}"
            );
        }
        quil_types::consensus::set_prover_op_replay_guard_epoch_for_thread(None);
    }

    #[test]
    fn global_lifecycle_ops_survive_bundle_round_trip() {
        use quil_execution::global_intrinsic::addressed_signature::AddressedSignature;
        use quil_execution::global_intrinsic::prover_ops::{
            ProverKick, ProverSeniorityMerge, ShardMerge, ShardSplit,
        };
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        use quil_types::proto::global::message_request::Request;

        let sig = || AddressedSignature {
            signature: vec![0x66u8; AddressedSignature::SIG_LEN_SINGLE],
            address: vec![0x77u8; 32],
        };
        let kick = ProverKick {
            frame_number: 100,
            kicked_prover_public_key: vec![0xCCu8; 585],
            conflicting_frame_1: vec![1u8; 100],
            conflicting_frame_2: vec![2u8; 100],
            commitment: vec![3u8; 74],
            proof: vec![4u8; 64],
            // Empty → None; a populated TraversalProof round-trips via prost.
            traversal_proof: Vec::new(),
        };
        let split = ShardSplit {
            shard_address: vec![0x33u8; 32],
            proposed_shards: vec![vec![0x44u8; 32], vec![0x55u8; 32]],
            frame_number: 101,
            public_key_signature_bls48581: Some(sig()),
        };
        let merge = ShardMerge {
            shard_addresses: vec![vec![0x88u8; 32]],
            parent_address: vec![0x99u8; 32],
            frame_number: 102,
            public_key_signature_bls48581: Some(sig()),
        };
        let seniority = ProverSeniorityMerge {
            frame_number: 103,
            public_key_signature_bls48581: Some(sig()),
            merge_targets: Vec::new(),
        };

        let cases: Vec<(Vec<u8>, &str)> = vec![
            (kick.to_canonical_bytes().unwrap(), "kick"),
            (split.to_canonical_bytes().unwrap(), "split"),
            (merge.to_canonical_bytes().unwrap(), "merge"),
            (seniority.to_canonical_bytes().unwrap(), "seniority"),
        ];
        for (canon, want) in cases {
            let bundle = CanonicalMessageBundle {
                requests: vec![Some(CanonicalMessageRequest::wrap(canon).unwrap())],
                timestamp: 0,
            }
            .to_canonical_bytes()
            .unwrap();

            // canonical → proto: the op must be PRESERVED (not dropped to None).
            let proto = decode_message_bundle(&bundle).unwrap();
            assert_eq!(proto.requests.len(), 1);
            let ok = matches!(
                (&proto.requests[0].request, want),
                (Some(Request::Kick(_)), "kick")
                    | (Some(Request::ShardSplit(_)), "split")
                    | (Some(Request::ShardMerge(_)), "merge")
                    | (Some(Request::SeniorityMerge(_)), "seniority")
            );
            assert!(
                ok,
                "canonical→proto must preserve {want}, got {:?}",
                proto.requests[0].request
            );

            // proto → canonical: byte-exact round-trip.
            let re = proto_message_bundle_to_canonical_bytes(&proto).unwrap();
            assert_eq!(re, bundle, "byte-exact round-trip for {want}");
        }
    }

    #[test]
    fn canonical_bundle_rejects_retired_token_carriers() {
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        for prefix in [0x0509u32, 0x050c, 0x050f] {
            let request = CanonicalMessageRequest::wrap(prefix.to_be_bytes().to_vec()).unwrap();
            let bundle = CanonicalMessageBundle {
                requests: vec![Some(request)],
                timestamp: 0,
            };
            let bytes = bundle.to_canonical_bytes().unwrap();
            assert!(decode_message_bundle(&bytes).is_err());
        }
    }

    #[test]
    fn token_compute_altshard_ops_survive_bundle_round_trip() {
        use quil_execution::compute_intrinsic::config::{ComputeDeploy, ComputeUpdate};
        use quil_execution::compute_intrinsic::ops::{
            CodeDeployment, CodeExecute, CodeFinalize, ExecuteOperation, ExecutionResult,
            StateTransition,
        };
        use quil_execution::global_intrinsic::consensus_types::AltShardUpdate;
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        use quil_execution::token_intrinsic::deploy::{TokenDeploy, TokenUpdate};
        use quil_types::proto::global::message_request::Request;

        // --- token ---
        let token_deploy = TokenDeploy {
            config: Vec::new(),
            rdf_schema: b"schema".to_vec(),
        };
        let token_update = TokenUpdate {
            config: Vec::new(),
            rdf_schema: b"schema".to_vec(),
            public_key_signature_bls48581: vec![0x66u8; 74],
        };
        // --- compute ---
        let compute_deploy = ComputeDeploy {
            config: Vec::new(),
            rdf_schema: b"schema".to_vec(),
        };
        let compute_update = ComputeUpdate {
            config: Vec::new(),
            rdf_schema: b"schema".to_vec(),
            public_key_signature_bls48581: vec![0x66u8; 74],
        };
        // input/output types round-trip through String → must be valid UTF-8.
        let code_deploy = CodeDeployment {
            circuit: vec![0xAAu8; 40],
            input_types: vec![b"uint64".to_vec()],
            output_types: vec![b"bool".to_vec()],
            domain: [0x11u8; 32],
        };
        let code_execute = CodeExecute {
            proof_of_payment: vec![vec![1u8; 2]],
            domain: [0x22u8; 32],
            rendezvous: [0x33u8; 32],
            execute_operations: vec![ExecuteOperation {
                application: Vec::new(),
                identifier: vec![9u8; 16],
                dependencies: vec![vec![0xAu8; 16]],
            }
            .to_canonical_bytes()
            .unwrap()],
        };
        let code_finalize = CodeFinalize {
            rendezvous: [0x44u8; 32],
            results: vec![ExecutionResult {
                operation_id: vec![9u8; 16],
                success: true,
                output: vec![1u8; 8],
                error: Vec::new(),
            }
            .to_canonical_bytes()
            .unwrap()],
            state_changes: vec![StateTransition {
                domain: [0x55u8; 32],
                address: vec![2u8; 32],
                old_value: vec![3u8; 8],
                new_value: vec![4u8; 8],
                proof: vec![5u8; 32],
            }
            .to_canonical_bytes()
            .unwrap()],
            proof_of_execution: vec![6u8; 32],
            message_output: vec![7u8; 8],
        };

        // --- altshard ---
        let alt = AltShardUpdate {
            public_key: vec![0xCCu8; 585],
            frame_number: 200,
            vertex_adds_root: vec![1u8; 74],
            vertex_removes_root: vec![2u8; 74],
            hyperedge_adds_root: vec![3u8; 74],
            hyperedge_removes_root: vec![4u8; 74],
            signature: vec![5u8; 74],
        };

        let cases: Vec<(Vec<u8>, &str)> = vec![
            (token_deploy.to_canonical_bytes().unwrap(), "token_deploy"),
            (token_update.to_canonical_bytes().unwrap(), "token_update"),
            (
                compute_deploy.to_canonical_bytes().unwrap(),
                "compute_deploy",
            ),
            (
                compute_update.to_canonical_bytes().unwrap(),
                "compute_update",
            ),
            (code_deploy.to_canonical_bytes().unwrap(), "code_deploy"),
            (code_execute.to_canonical_bytes().unwrap(), "code_execute"),
            (code_finalize.to_canonical_bytes().unwrap(), "code_finalize"),
            (alt.to_canonical_bytes().unwrap(), "alt_shard_update"),
        ];
        for (canon, want) in cases {
            let bundle = CanonicalMessageBundle {
                requests: vec![Some(CanonicalMessageRequest::wrap(canon).unwrap())],
                timestamp: 0,
            }
            .to_canonical_bytes()
            .unwrap();

            // canonical → proto: the op must be PRESERVED (not dropped to None).
            let proto = decode_message_bundle(&bundle).unwrap();
            assert_eq!(proto.requests.len(), 1);
            let ok = matches!(
                (&proto.requests[0].request, want),
                (Some(Request::TokenDeploy(_)), "token_deploy")
                    | (Some(Request::TokenUpdate(_)), "token_update")
                    | (Some(Request::ComputeDeploy(_)), "compute_deploy")
                    | (Some(Request::ComputeUpdate(_)), "compute_update")
                    | (Some(Request::CodeDeploy(_)), "code_deploy")
                    | (Some(Request::CodeExecute(_)), "code_execute")
                    | (Some(Request::CodeFinalize(_)), "code_finalize")
                    | (Some(Request::AltShardUpdate(_)), "alt_shard_update")
            );
            assert!(
                ok,
                "canonical→proto must preserve {want}, got {:?}",
                proto.requests[0].request
            );

            // proto → canonical: byte-exact round-trip.
            let re = proto_message_bundle_to_canonical_bytes(&proto).unwrap();
            assert_eq!(re, bundle, "byte-exact round-trip for {want}");
        }
    }
}
