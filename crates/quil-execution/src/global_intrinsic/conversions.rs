//! Conversions between prost-generated global proto types and the
//! canonical-bytes types in this module. Same pattern as
//! `hypergraph_intrinsic/conversions.rs`.

use quil_types::proto::global as pb;
use quil_types::proto::keys as keys_pb;

use super::addressed_signature::AddressedSignature;
use super::consensus_types::AltShardUpdate;
use super::frame_header::FrameHeader;
use super::prover_filter_ops::{ProverLeave, ProverPause, ProverResume};
use super::prover_join::ProverJoin;
use super::prover_ops::{
    ProverConfirm, ProverKick, ProverReject, ProverSeniorityMerge, ProverUpdate, ShardMerge,
    ShardSplit,
};
use super::seniority_merge::SeniorityMerge;
use super::sig_with_pop::SignatureWithPop;
use crate::hypergraph_intrinsic::canonical::{
    AggregateSignature as CanonicalAggregateSignature, Bls48581G2PublicKey,
};

// =====================================================================
// AddressedSignature ↔ Bls48581AddressedSignature
// =====================================================================

pub fn addressed_sig_from_proto(pb: &keys_pb::Bls48581AddressedSignature) -> AddressedSignature {
    AddressedSignature {
        signature: pb.signature.clone(),
        address: pb.address.clone(),
    }
}

pub fn addressed_sig_to_proto(s: &AddressedSignature) -> keys_pb::Bls48581AddressedSignature {
    keys_pb::Bls48581AddressedSignature {
        signature: s.signature.clone(),
        address: s.address.clone(),
    }
}

// =====================================================================
// SignatureWithPop ↔ Bls48581SignatureWithProofOfPossession
// =====================================================================

pub fn sig_with_pop_from_proto(
    pb: &keys_pb::Bls48581SignatureWithProofOfPossession,
) -> SignatureWithPop {
    SignatureWithPop {
        signature: pb.signature.clone(),
        public_key: pb.public_key.as_ref().map(|pk| pk.key_value.clone()),
        pop_signature: pb.pop_signature.clone(),
    }
}

pub fn sig_with_pop_to_proto(
    s: &SignatureWithPop,
) -> keys_pb::Bls48581SignatureWithProofOfPossession {
    keys_pb::Bls48581SignatureWithProofOfPossession {
        signature: s.signature.clone(),
        public_key: s
            .public_key
            .as_ref()
            .map(|kv| keys_pb::Bls48581g2PublicKey {
                key_value: kv.clone(),
            }),
        pop_signature: s.pop_signature.clone(),
    }
}

// =====================================================================
// SeniorityMerge ↔ proto::SeniorityMerge
// =====================================================================

pub fn seniority_merge_from_proto(pb: &pb::SeniorityMerge) -> SeniorityMerge {
    SeniorityMerge {
        signature: pb.signature.clone(),
        key_type: pb.key_type,
        prover_public_key: pb.prover_public_key.clone(),
    }
}

pub fn seniority_merge_to_proto(s: &SeniorityMerge) -> pb::SeniorityMerge {
    pb::SeniorityMerge {
        signature: s.signature.clone(),
        key_type: s.key_type,
        prover_public_key: s.prover_public_key.clone(),
    }
}

// =====================================================================
// ProverSeniorityMerge ↔ proto::ProverSeniorityMerge (the OUTER request,
// 0x031A; its `merge_targets` are the inner SeniorityMerge records above).
// =====================================================================

pub fn prover_seniority_merge_from_proto(pb: &pb::ProverSeniorityMerge) -> ProverSeniorityMerge {
    ProverSeniorityMerge {
        frame_number: pb.frame_number,
        public_key_signature_bls48581: pb
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_from_proto),
        merge_targets: pb
            .merge_targets
            .iter()
            .map(seniority_merge_from_proto)
            .collect(),
    }
}

pub fn prover_seniority_merge_to_proto(s: &ProverSeniorityMerge) -> pb::ProverSeniorityMerge {
    pb::ProverSeniorityMerge {
        frame_number: s.frame_number,
        public_key_signature_bls48581: s
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_to_proto),
        merge_targets: s
            .merge_targets
            .iter()
            .map(seniority_merge_to_proto)
            .collect(),
    }
}

// =====================================================================
// ProverKick ↔ proto::ProverKick (traversal_proof is a nested proto,
// stored raw-prost in the canonical form).
// =====================================================================

pub fn prover_kick_from_proto(pb: &pb::ProverKick) -> ProverKick {
    ProverKick {
        frame_number: pb.frame_number,
        kicked_prover_public_key: pb.kicked_prover_public_key.clone(),
        conflicting_frame_1: pb.conflicting_frame_1.clone(),
        conflicting_frame_2: pb.conflicting_frame_2.clone(),
        commitment: pb.commitment.clone(),
        proof: pb.proof.clone(),
        traversal_proof: pb
            .traversal_proof
            .as_ref()
            .map(prost::Message::encode_to_vec)
            .unwrap_or_default(),
    }
}

pub fn prover_kick_to_proto(k: &ProverKick) -> pb::ProverKick {
    pb::ProverKick {
        frame_number: k.frame_number,
        kicked_prover_public_key: k.kicked_prover_public_key.clone(),
        conflicting_frame_1: k.conflicting_frame_1.clone(),
        conflicting_frame_2: k.conflicting_frame_2.clone(),
        commitment: k.commitment.clone(),
        proof: k.proof.clone(),
        traversal_proof: if k.traversal_proof.is_empty() {
            None
        } else {
            prost::Message::decode(k.traversal_proof.as_slice()).ok()
        },
    }
}

// =====================================================================
// ShardSplit ↔ proto::ShardSplit
// =====================================================================

pub fn shard_split_from_proto(pb: &pb::ShardSplit) -> ShardSplit {
    ShardSplit {
        shard_address: pb.shard_address.clone(),
        proposed_shards: pb.proposed_shards.clone(),
        frame_number: pb.frame_number,
        public_key_signature_bls48581: pb
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_from_proto),
    }
}

pub fn shard_split_to_proto(s: &ShardSplit) -> pb::ShardSplit {
    pb::ShardSplit {
        shard_address: s.shard_address.clone(),
        proposed_shards: s.proposed_shards.clone(),
        frame_number: s.frame_number,
        public_key_signature_bls48581: s
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_to_proto),
    }
}

// =====================================================================
// ShardMerge ↔ proto::ShardMerge
// =====================================================================

pub fn shard_merge_from_proto(pb: &pb::ShardMerge) -> ShardMerge {
    ShardMerge {
        shard_addresses: pb.shard_addresses.clone(),
        parent_address: pb.parent_address.clone(),
        frame_number: pb.frame_number,
        public_key_signature_bls48581: pb
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_from_proto),
    }
}

pub fn shard_merge_to_proto(s: &ShardMerge) -> pb::ShardMerge {
    pb::ShardMerge {
        shard_addresses: s.shard_addresses.clone(),
        parent_address: s.parent_address.clone(),
        frame_number: s.frame_number,
        public_key_signature_bls48581: s
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_to_proto),
    }
}

// =====================================================================
// AltShardUpdate ↔ proto::AltShardUpdate (flat 1:1 field copy)
// =====================================================================

pub fn alt_shard_update_from_proto(p: &pb::AltShardUpdate) -> AltShardUpdate {
    AltShardUpdate {
        public_key: p.public_key.clone(),
        frame_number: p.frame_number,
        vertex_adds_root: p.vertex_adds_root.clone(),
        vertex_removes_root: p.vertex_removes_root.clone(),
        hyperedge_adds_root: p.hyperedge_adds_root.clone(),
        hyperedge_removes_root: p.hyperedge_removes_root.clone(),
        signature: p.signature.clone(),
    }
}

pub fn alt_shard_update_to_proto(a: &AltShardUpdate) -> pb::AltShardUpdate {
    pb::AltShardUpdate {
        public_key: a.public_key.clone(),
        frame_number: a.frame_number,
        vertex_adds_root: a.vertex_adds_root.clone(),
        vertex_removes_root: a.vertex_removes_root.clone(),
        hyperedge_adds_root: a.hyperedge_adds_root.clone(),
        hyperedge_removes_root: a.hyperedge_removes_root.clone(),
        signature: a.signature.clone(),
    }
}

// =====================================================================
// ProverJoin ↔ proto::ProverJoin
// =====================================================================

pub fn prover_join_from_proto(pb: &pb::ProverJoin) -> ProverJoin {
    ProverJoin {
        filters: pb.filters.clone(),
        frame_number: pb.frame_number,
        public_key_signature_bls48581: pb
            .public_key_signature_bls48581
            .as_ref()
            .map(sig_with_pop_from_proto),
        delegate_address: pb.delegate_address.clone(),
        merge_targets: pb
            .merge_targets
            .iter()
            .map(seniority_merge_from_proto)
            .collect(),
        proof: pb.proof.clone(),
    }
}

pub fn prover_join_to_proto(j: &ProverJoin) -> pb::ProverJoin {
    pb::ProverJoin {
        filters: j.filters.clone(),
        frame_number: j.frame_number,
        public_key_signature_bls48581: j
            .public_key_signature_bls48581
            .as_ref()
            .map(sig_with_pop_to_proto),
        delegate_address: j.delegate_address.clone(),
        merge_targets: j
            .merge_targets
            .iter()
            .map(seniority_merge_to_proto)
            .collect(),
        proof: j.proof.clone(),
    }
}

// =====================================================================
// ProverLeave/Pause/Resume ↔ proto variants
// =====================================================================

pub fn prover_leave_from_proto(pb: &pb::ProverLeave) -> ProverLeave {
    ProverLeave {
        filters: pb.filters.clone(),
        frame_number: pb.frame_number,
        public_key_signature_bls48581: pb
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_from_proto),
    }
}

pub fn prover_leave_to_proto(l: &ProverLeave) -> pb::ProverLeave {
    pb::ProverLeave {
        filters: l.filters.clone(),
        frame_number: l.frame_number,
        public_key_signature_bls48581: l
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_to_proto),
    }
}

pub fn prover_pause_from_proto(pb: &pb::ProverPause) -> ProverPause {
    ProverPause {
        filter: pb.filter.clone(),
        frame_number: pb.frame_number,
        public_key_signature_bls48581: pb
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_from_proto),
    }
}

pub fn prover_pause_to_proto(p: &ProverPause) -> pb::ProverPause {
    pb::ProverPause {
        filter: p.filter.clone(),
        frame_number: p.frame_number,
        public_key_signature_bls48581: p
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_to_proto),
    }
}

pub fn prover_resume_from_proto(pb: &pb::ProverResume) -> ProverResume {
    ProverResume {
        filter: pb.filter.clone(),
        frame_number: pb.frame_number,
        public_key_signature_bls48581: pb
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_from_proto),
    }
}

pub fn prover_resume_to_proto(r: &ProverResume) -> pb::ProverResume {
    pb::ProverResume {
        filter: r.filter.clone(),
        frame_number: r.frame_number,
        public_key_signature_bls48581: r
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_to_proto),
    }
}

// =====================================================================
// ProverConfirm/Reject ↔ proto
// =====================================================================

// `filter` is deprecated in global.proto in favour of the repeated `filters`,
// but it is still on the wire: peers that predate the change send it, and
// dropping it here would change the encoded bytes. Carried through verbatim
// until the field is retired from the proto.
#[allow(deprecated)]
pub fn prover_confirm_from_proto(pb: &pb::ProverConfirm) -> ProverConfirm {
    ProverConfirm {
        filter: pb.filter.clone(),
        frame_number: pb.frame_number,
        public_key_signature_bls48581: pb
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_from_proto),
        filters: pb.filters.clone(),
        leaf_roots: pb
            .leaf_roots
            .iter()
            .map(confirm_leaf_roots_from_proto)
            .collect(),
        // As in the canonical decoder: ignored before the release frame.
        release: pb
            .release
            .as_ref()
            .filter(|_| pb.frame_number >= super::prover_release::confirm_release_frame())
            .and_then(release_from_proto),
    }
}

/// A release outside the canonical ranges (a version other than three
/// bytes, a patch above `u8`, a subpatch above `u16`) is none.
pub fn release_from_proto(pb: &pb::ReleaseInfo) -> Option<super::prover_release::Release> {
    Some(super::prover_release::Release {
        version: <[u8; 3]>::try_from(pb.version.as_slice()).ok()?,
        patch: u8::try_from(pb.patch_number).ok()?,
        subpatch: u16::try_from(pb.subpatch).ok()?,
    })
}

pub fn release_to_proto(release: &super::prover_release::Release) -> pb::ReleaseInfo {
    pb::ReleaseInfo {
        version: release.version.to_vec(),
        patch_number: u32::from(release.patch),
        subpatch: u32::from(release.subpatch),
    }
}

#[allow(deprecated)] // see `prover_confirm_from_proto`
pub fn prover_confirm_to_proto(c: &ProverConfirm) -> pb::ProverConfirm {
    pb::ProverConfirm {
        filter: c.filter.clone(),
        frame_number: c.frame_number,
        public_key_signature_bls48581: c
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_to_proto),
        filters: c.filters.clone(),
        leaf_roots: c
            .leaf_roots
            .iter()
            .map(confirm_leaf_roots_to_proto)
            .collect(),
        release: c.release.as_ref().map(release_to_proto),
    }
}

pub fn confirm_leaf_roots_from_proto(
    pb: &pb::ConfirmLeafRoots,
) -> super::leaf_root_registration::ConfirmLeafRoots {
    super::leaf_root_registration::ConfirmLeafRoots {
        filter: pb.filter.clone(),
        entries: pb
            .entries
            .iter()
            .map(|e| super::leaf_root_registration::LeafRootEntry {
                prefix: e.prefix.clone(),
                leaf_root: e.leaf_root.clone(),
                num_blocks: e.num_blocks,
            })
            .collect(),
    }
}

pub fn confirm_leaf_roots_to_proto(
    c: &super::leaf_root_registration::ConfirmLeafRoots,
) -> pb::ConfirmLeafRoots {
    pb::ConfirmLeafRoots {
        filter: c.filter.clone(),
        entries: c
            .entries
            .iter()
            .map(|e| pb::LeafRootEntry {
                prefix: e.prefix.clone(),
                leaf_root: e.leaf_root.clone(),
                num_blocks: e.num_blocks,
            })
            .collect(),
    }
}

#[allow(deprecated)] // see `prover_confirm_from_proto`
pub fn prover_reject_from_proto(pb: &pb::ProverReject) -> ProverReject {
    ProverReject {
        filter: pb.filter.clone(),
        frame_number: pb.frame_number,
        public_key_signature_bls48581: pb
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_from_proto),
        filters: pb.filters.clone(),
    }
}

#[allow(deprecated)] // see `prover_confirm_from_proto`
pub fn prover_reject_to_proto(r: &ProverReject) -> pb::ProverReject {
    pb::ProverReject {
        filter: r.filter.clone(),
        frame_number: r.frame_number,
        public_key_signature_bls48581: r
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_to_proto),
        filters: r.filters.clone(),
    }
}

// =====================================================================
// ProverUpdate ↔ proto
// =====================================================================

pub fn prover_update_from_proto(pb: &pb::ProverUpdate) -> ProverUpdate {
    ProverUpdate {
        delegate_address: pb.delegate_address.clone(),
        public_key_signature_bls48581: pb
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_from_proto),
        frame_number: ProverUpdate::signed_frame(pb.frame_number),
    }
}

pub fn prover_update_to_proto(u: &ProverUpdate) -> pb::ProverUpdate {
    pb::ProverUpdate {
        delegate_address: u.delegate_address.clone(),
        public_key_signature_bls48581: u
            .public_key_signature_bls48581
            .as_ref()
            .map(addressed_sig_to_proto),
        frame_number: u.frame_number,
    }
}

// =====================================================================
// FrameHeader ↔ proto FrameHeader (Shard variant of MessageRequest)
// =====================================================================

/// What the canonical bytes of a shard frame header hold of its certificate.
/// Fields of the proto certificate that are in no form are not written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShardCertificateForm<'a> {
    /// Nothing: no certificate, or an aggregate whose key cannot be written.
    Empty,
    /// A finalization certificate, verbatim. A simplex-finalized shard frame
    /// carries it, behind its magic, in the proto `signature` field: it is
    /// not a BLS aggregate and must not be wrapped as one.
    Finalization(&'a [u8]),
    /// An aggregate signature envelope.
    Aggregate {
        signature: &'a [u8],
        public_key: Option<&'a [u8]>,
        bitmask: &'a [u8],
    },
}

impl<'a> ShardCertificateForm<'a> {
    /// The form [`frame_header_from_proto`] writes.
    pub fn of(certificate: Option<&'a keys_pb::Bls48581AggregateSignature>) -> Self {
        let Some(certificate) = certificate else {
            return Self::Empty;
        };
        if certificate.public_key.is_none()
            && certificate
                .signature
                .starts_with(quil_cw_consensus::app_cert::CW_CERT_MAGIC)
        {
            return Self::Finalization(&certificate.signature);
        }
        let public_key = certificate
            .public_key
            .as_ref()
            .map(|key| key.key_value.as_slice())
            .filter(|key| !key.is_empty());
        if public_key.is_some_and(|key| !Bls48581G2PublicKey::valid_len(key.len())) {
            return Self::Empty;
        }
        Self::Aggregate {
            signature: &certificate.signature,
            public_key,
            bitmask: &certificate.bitmask,
        }
    }

    /// The length of [`Self::to_canonical_bytes`], without writing them.
    pub fn canonical_len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Finalization(certificate) => certificate.len(),
            // The type and three length-prefixed fields; a key is written
            // behind its own type.
            Self::Aggregate {
                signature,
                public_key,
                bitmask,
            } => {
                4 * 4 + signature.len() + public_key.map_or(0, |key| 4 + key.len()) + bitmask.len()
            }
        }
    }

    fn to_canonical_bytes(self) -> Vec<u8> {
        match self {
            Self::Empty => Vec::new(),
            Self::Finalization(certificate) => certificate.to_vec(),
            Self::Aggregate {
                signature,
                public_key,
                bitmask,
            } => CanonicalAggregateSignature {
                signature: signature.to_vec(),
                public_key: public_key.map(|key| Bls48581G2PublicKey {
                    key_value: key.to_vec(),
                }),
                bitmask: bitmask.to_vec(),
            }
            .to_canonical_bytes()
            .unwrap_or_default(),
        }
    }
}

/// Convert a proto FrameHeader (`Request::Shard` variant) to its
/// canonical-bytes counterpart. Used by the materializer when
/// re-serializing a bundle that contains shard-coverage proofs.
pub fn frame_header_from_proto(pb: &pb::FrameHeader) -> FrameHeader {
    let agg_bytes =
        ShardCertificateForm::of(pb.public_key_signature_bls48581.as_ref()).to_canonical_bytes();

    FrameHeader {
        address: pb.address.clone(),
        frame_number: pb.frame_number,
        rank: pb.rank,
        timestamp: pb.timestamp,
        difficulty: pb.difficulty,
        output: pb.output.clone(),
        parent_selector: pb.parent_selector.clone(),
        requests_root: pb.requests_root.clone(),
        state_roots: pb.state_roots.clone(),
        prover: pb.prover.clone(),
        fee_multiplier_vote: pb.fee_multiplier_vote as i64,
        public_key_signature_bls48581: agg_bytes,
        storage_attestation_root: pb.storage_attestation_root.clone(),
        global_frame_number: pb.global_frame_number,
        storage_attestation: pb.storage_attestation.clone(),
        fee_total: pb.fee_total.clone(),
        settlements: pb.settlements.clone(),
        accumulator: pb.accumulator.clone(),
        spends: pb.spends.clone(),
    }
}

/// Convert a canonical FrameHeader to its proto representation. Used
/// by `consensus_wire::canonical_request_to_proto` when surfacing a
/// bundle's Shard variant for downstream materialization.
pub fn frame_header_to_proto(h: &FrameHeader) -> pb::FrameHeader {
    let sig_pb = if h.public_key_signature_bls48581.is_empty() {
        None
    } else if h
        .public_key_signature_bls48581
        .starts_with(quil_cw_consensus::app_cert::CW_CERT_MAGIC)
    {
        // CW finalization cert: opaque blob, not a BLS aggregate.
        // Carry it raw in the proto `signature` field; pk/bitmask stay empty so
        // `frame_header_from_proto` recognizes and passes it through untouched.
        Some(keys_pb::Bls48581AggregateSignature {
            signature: h.public_key_signature_bls48581.clone(),
            public_key: None,
            bitmask: Vec::new(),
        })
    } else {
        // Canonical sig bytes decode → split into signature/pubkey/bitmask
        // for the proto. If decoding fails, treat as no signature.
        match CanonicalAggregateSignature::from_canonical_bytes(&h.public_key_signature_bls48581) {
            Ok(canon) => Some(keys_pb::Bls48581AggregateSignature {
                signature: canon.signature,
                public_key: canon.public_key.map(|pk| keys_pb::Bls48581g2PublicKey {
                    key_value: pk.key_value,
                }),
                bitmask: canon.bitmask,
            }),
            Err(_) => None,
        }
    };
    pb::FrameHeader {
        address: h.address.clone(),
        frame_number: h.frame_number,
        rank: h.rank,
        timestamp: h.timestamp,
        difficulty: h.difficulty,
        output: h.output.clone(),
        parent_selector: h.parent_selector.clone(),
        requests_root: h.requests_root.clone(),
        state_roots: h.state_roots.clone(),
        prover: h.prover.clone(),
        fee_multiplier_vote: h.fee_multiplier_vote as u64,
        public_key_signature_bls48581: sig_pb,
        storage_attestation_root: h.storage_attestation_root.clone(),
        global_frame_number: h.global_frame_number,
        storage_attestation: h.storage_attestation.clone(),
        fee_total: h.fee_total.clone(),
        settlements: h.settlements.clone(),
        accumulator: h.accumulator.clone(),
        spends: h.spends.clone(),
    }
}

// =====================================================================
// Tests
// =====================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shard_certificates_form_has_the_length_it_is_written_in() {
        let magic = quil_cw_consensus::app_cert::CW_CERT_MAGIC;
        let mut written = std::collections::BTreeSet::new();
        for signature in [vec![], vec![1; 666], [magic, &[2; 90]].concat()] {
            for key in [None, Some(0), Some(5), Some(897), Some(898), Some(1794)] {
                for bitmask in [0, 32, 5_000] {
                    let certificate = keys_pb::Bls48581AggregateSignature {
                        signature: signature.clone(),
                        public_key: key.map(|len| keys_pb::Bls48581g2PublicKey {
                            key_value: vec![3; len],
                        }),
                        bitmask: vec![4; bitmask],
                    };
                    let form = ShardCertificateForm::of(Some(&certificate));
                    let bytes = form.to_canonical_bytes();
                    assert_eq!(bytes.len(), form.canonical_len(), "{key:?} {bitmask}");
                    written.insert(match form {
                        ShardCertificateForm::Empty => "empty",
                        ShardCertificateForm::Finalization(_) => "finalization",
                        ShardCertificateForm::Aggregate { .. } => "aggregate",
                    });
                }
            }
        }
        assert_eq!(written.len(), 3);
        assert_eq!(ShardCertificateForm::of(None), ShardCertificateForm::Empty);
    }

    fn sample_pb_addr_sig() -> keys_pb::Bls48581AddressedSignature {
        keys_pb::Bls48581AddressedSignature {
            signature: vec![0xAAu8; 666],
            address: vec![0xBBu8; 32],
        }
    }

    #[test]
    fn addressed_sig_round_trip() {
        let pb = sample_pb_addr_sig();
        let s = addressed_sig_from_proto(&pb);
        let back = addressed_sig_to_proto(&s);
        assert_eq!(back, pb);
    }

    #[test]
    fn prover_join_round_trip() {
        let pb = pb::ProverJoin {
            filters: vec![vec![0x11u8; 32]],
            frame_number: 42,
            public_key_signature_bls48581: Some(keys_pb::Bls48581SignatureWithProofOfPossession {
                signature: vec![0xAAu8; 666],
                public_key: Some(keys_pb::Bls48581g2PublicKey {
                    key_value: vec![0xBBu8; 897],
                }),
                pop_signature: vec![0xCCu8; 666],
            }),
            delegate_address: vec![0xDDu8; 32],
            merge_targets: vec![pb::SeniorityMerge {
                signature: vec![0x11u8; 74],
                key_type: 2,
                prover_public_key: vec![0x22u8; 585],
            }],
            proof: vec![0xEEu8; 128],
        };
        let j = prover_join_from_proto(&pb);
        let back = prover_join_to_proto(&j);
        assert_eq!(back, pb);
    }

    #[test]
    fn prover_leave_round_trip() {
        let pb = pb::ProverLeave {
            filters: vec![vec![0x11u8; 32]],
            frame_number: 7,
            public_key_signature_bls48581: Some(sample_pb_addr_sig()),
        };
        let l = prover_leave_from_proto(&pb);
        let back = prover_leave_to_proto(&l);
        assert_eq!(back, pb);
    }

    #[test]
    fn prover_pause_round_trip() {
        let pb = pb::ProverPause {
            filter: vec![0x22u8; 16],
            frame_number: 100,
            public_key_signature_bls48581: Some(sample_pb_addr_sig()),
        };
        let p = prover_pause_from_proto(&pb);
        let back = prover_pause_to_proto(&p);
        assert_eq!(back, pb);
    }

    #[test]
    fn prover_resume_round_trip() {
        let pb = pb::ProverResume {
            filter: vec![0x33u8; 8],
            frame_number: 200,
            public_key_signature_bls48581: None,
        };
        let r = prover_resume_from_proto(&pb);
        let back = prover_resume_to_proto(&r);
        assert_eq!(back, pb);
    }

    #[test]
    #[allow(deprecated)] // deprecated `filter` is part of what round-trips
    fn prover_confirm_round_trip() {
        let pb = pb::ProverConfirm {
            filter: vec![0x44u8; 32],
            frame_number: 50,
            public_key_signature_bls48581: Some(sample_pb_addr_sig()),
            filters: vec![vec![0x55u8; 16], vec![0x66u8; 24]],
            leaf_roots: vec![],
            release: None,
        };
        let c = prover_confirm_from_proto(&pb);
        let back = prover_confirm_to_proto(&c);
        assert_eq!(back, pb);
    }

    #[test]
    #[allow(deprecated)] // deprecated `filter` is part of what round-trips
    fn prover_confirm_release_round_trips_and_an_invalid_one_is_none() {
        use super::super::prover_release::set_confirm_release_frame_for_thread;
        let release = pb::ReleaseInfo {
            version: vec![2, 1, 0],
            patch_number: 25,
            subpatch: 92,
        };
        let pb = pb::ProverConfirm {
            filter: vec![],
            frame_number: 50,
            public_key_signature_bls48581: Some(sample_pb_addr_sig()),
            filters: vec![vec![0x55u8; 16]],
            leaf_roots: vec![],
            release: Some(release.clone()),
        };
        for frame in [None, Some(51)] {
            set_confirm_release_frame_for_thread(frame);
            assert_eq!(
                prover_confirm_from_proto(&pb).release,
                None,
                "ignored before the release frame"
            );
        }
        set_confirm_release_frame_for_thread(Some(50));
        let c = prover_confirm_from_proto(&pb);
        set_confirm_release_frame_for_thread(None);
        assert_eq!(
            c.release,
            Some(super::super::prover_release::Release {
                version: [2, 1, 0],
                patch: 25,
                subpatch: 92
            })
        );
        assert_eq!(prover_confirm_to_proto(&c), pb);
        for invalid in [
            pb::ReleaseInfo {
                version: vec![2, 1],
                ..release.clone()
            },
            pb::ReleaseInfo {
                patch_number: 256,
                ..release.clone()
            },
            pb::ReleaseInfo {
                subpatch: 65_536,
                ..release.clone()
            },
        ] {
            assert_eq!(release_from_proto(&invalid), None);
        }
    }

    #[test]
    #[allow(deprecated)] // deprecated `filter` is part of what round-trips
    fn prover_reject_round_trip() {
        let pb = pb::ProverReject {
            filter: vec![],
            frame_number: 999,
            public_key_signature_bls48581: None,
            filters: vec![vec![0x77u8; 32]],
        };
        let r = prover_reject_from_proto(&pb);
        let back = prover_reject_to_proto(&r);
        assert_eq!(back, pb);
    }

    #[test]
    fn prover_update_round_trip() {
        let pb = pb::ProverUpdate {
            delegate_address: vec![0xAAu8; 32],
            public_key_signature_bls48581: Some(sample_pb_addr_sig()),
            frame_number: 0,
        };
        let u = prover_update_from_proto(&pb);
        let back = prover_update_to_proto(&u);
        assert_eq!(back, pb);
    }

    #[test]
    fn prover_join_full_pipeline_proto_to_canonical_to_proto() {
        let pb = pb::ProverJoin {
            filters: vec![vec![0x01u8; 32], vec![0x02u8; 48]],
            frame_number: 0xCAFE,
            public_key_signature_bls48581: Some(keys_pb::Bls48581SignatureWithProofOfPossession {
                signature: vec![0xAAu8; 666],
                public_key: None,
                pop_signature: vec![0xBBu8; 666],
            }),
            delegate_address: vec![0xDDu8; 32],
            merge_targets: vec![],
            proof: vec![0xEEu8; 64],
        };
        let j = prover_join_from_proto(&pb);
        let cb = j.to_canonical_bytes().unwrap();
        let j2 = ProverJoin::from_canonical_bytes(&cb).unwrap();
        let pb2 = prover_join_to_proto(&j2);
        assert_eq!(pb2, pb);
    }
}
