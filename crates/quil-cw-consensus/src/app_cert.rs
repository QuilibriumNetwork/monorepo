//! Serialize + verify simplex FINALIZATION certificates for reward attribution.
//! A commonware‑simplex‑finalized app‑shard frame carries no BLS
//! aggregate signature in its header — its authenticity is the simplex quorum
//! certificate (`Finalization` = the finalized proposal + a Falcon
//! [`Certificate`](crate::falcon_scheme::Certificate) over it). To credit the
//! shard's work at the GLOBAL level, the archive re‑verifies that certificate
//! against the shard committee (the active provers' Falcon keys) and reads the
//! signer set from the cert's `Signers` bitmap.
//!
//! - [`encode_finalization`] serializes the `Finalization` for the coverage
//!   bundle (called on the finalize path, via the seam finalizer).
//! - [`verify_finalization`] rebuilds the committee verifier, decodes + verifies
//!   the cert, binds it to the frame identity digest, and returns the signing
//!   members' public keys (for reward distribution).

use commonware_codec::{types::lazy::Lazy, Encode, Read};
use commonware_consensus::simplex::{
    scheme::Namespace as SimplexNamespace,
    types::{Finalization, Proposal, Subject},
};
use commonware_cryptography::{
    certificate::{Attestation, Scheme as _, Signers},
    sha256::Digest as Sha256Digest,
};
use commonware_utils::{
    ordered::{Quorum as _, Set},
    Participant,
};

use crate::falcon_base::{FalconPublicKey, FalconSignature};
use crate::falcon_scheme::{Certificate, Generic};
use crate::falcon_simplex::SimplexFalconScheme;

/// The concrete finalization certificate type for Quilibrium consensus.
pub type AppFinalization = Finalization<SimplexFalconScheme, Sha256Digest>;

/// A verified certificate, retaining the consensus coordinates needed for
/// restart. An application frame number is not a Simplex view.
pub struct VerifiedFinalization {
    pub finalization: AppFinalization,
    pub signers: Vec<Vec<u8>>,
}

/// Discriminator prefixing a CW finalization cert when it rides in a frame
/// header's `public_key_signature_bls48581` field (which legacy frames used for
/// a BLS aggregate). Lets the global reward path tell a CW cert from a BLS agg.
pub const CW_CERT_MAGIC: &[u8] = b"CWCT";

/// Wrap a serialized finalization cert with [`CW_CERT_MAGIC`] for the header sig field.
pub fn wrap_cert_for_header(cert: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(CW_CERT_MAGIC.len() + cert.len());
    v.extend_from_slice(CW_CERT_MAGIC);
    v.extend_from_slice(cert);
    v
}

/// If `sig_field` carries a CW cert (magic prefix), return the raw cert bytes.
pub fn unwrap_cert_from_header(sig_field: &[u8]) -> Option<&[u8]> {
    sig_field.strip_prefix(CW_CERT_MAGIC)
}

/// Serialize a finalization certificate (proposal + Falcon cert) to bytes for
/// carrying in the coverage bundle.
pub fn encode_finalization(f: &AppFinalization) -> Vec<u8> {
    f.encode().to_vec()
}

/// The most bytes a header's certificate field ([`wrap_cert_for_header`])
/// takes when all of a committee of `members` signed: a certificate starts
/// from a quorum and late votes extend it to every member
/// ([`extend_finalization`]). The coordinates count at their longest.
pub fn header_certificate_bytes(members: usize) -> usize {
    use commonware_codec::{EncodeSize as _, FixedSize as _};
    use commonware_consensus::types::{Epoch, Round, View};
    let proposal = Proposal::new(
        Round::new(Epoch::new(u64::MAX), View::new(u64::MAX)),
        View::new(u64::MAX),
        Sha256Digest([0; 32]),
    );
    CW_CERT_MAGIC.len()
        + proposal.encode_size()
        + Signers::from(members, std::iter::empty()).encode_size()
        + members.encode_size()
        + members * FalconSignature::SIZE
}

/// What [`extend_finalization`] made of the finalize votes it was given.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Extension {
    /// Valid votes for the finalized proposal from members the certificate
    /// lacked: each now signs it.
    pub added: usize,
    /// Votes whose signature does not verify, or from no member.
    pub invalid: usize,
    /// Votes for another proposal of the same view.
    pub other_proposal: usize,
    /// Votes of members the certificate, or an earlier vote, already counts.
    pub duplicate: usize,
}

/// `finalization` signed also by the members whose finalize votes in
/// `votes` are valid for its proposal and who did not sign it yet.
///
/// Simplex builds a certificate from the first quorum of votes this node
/// verified and verifies no later finalize vote, so a member whose vote came
/// later is left out of it, and GLOBAL pays only a certificate's signers. The
/// result is still a certificate of the same proposal: every verifier accepts
/// any signer set of at least a quorum ([`check_finalization`]), so no rule
/// changes. A vote for another proposal, an invalid signature, a repeated or
/// already counted member, or a signer outside `scheme`'s committee is left
/// out and counted. `scheme` must be the committee that certified
/// `finalization`.
pub fn extend_finalization(
    scheme: &SimplexFalconScheme,
    finalization: &AppFinalization,
    votes: impl IntoIterator<
        Item = commonware_consensus::simplex::types::Finalize<SimplexFalconScheme, Sha256Digest>,
    >,
) -> (AppFinalization, Extension) {
    use commonware_cryptography::certificate::{Attestation, Scheme as _};
    use commonware_utils::{N3f1, Participant};
    let mut extension = Extension::default();
    let mut counted: std::collections::BTreeSet<Participant> =
        finalization.certificate.signers.iter().collect();
    let mut late = Vec::new();
    for vote in votes {
        if vote.proposal != finalization.proposal {
            extension.other_proposal += 1;
        } else if counted.contains(&vote.attestation.signer) {
            extension.duplicate += 1;
        } else if scheme.verify_finalize(&finalization.proposal, &vote.attestation) {
            counted.insert(vote.attestation.signer);
            late.push(vote.attestation);
        } else {
            extension.invalid += 1;
        }
    }
    if late.is_empty() {
        return (finalization.clone(), extension);
    }
    let held = finalization
        .certificate
        .signers
        .iter()
        .zip(finalization.certificate.signatures.iter())
        .map(|(signer, signature)| Attestation::<SimplexFalconScheme> {
            signer,
            signature: signature.clone(),
        });
    let added = late.len();
    match scheme.assemble::<_, N3f1>(held.chain(late), &commonware_parallel::Sequential) {
        Some(certificate) => {
            extension.added = added;
            (
                AppFinalization {
                    proposal: finalization.proposal.clone(),
                    certificate,
                },
                extension,
            )
        }
        // Not reached for a certificate of this committee: its signers and the
        // verified votes are distinct members of it.
        None => (finalization.clone(), extension),
    }
}

/// Read only the bounded proposal prefix to select a historical committee.
/// This is an UNAUTHENTICATED lookup hint. The caller must subsequently verify
/// the complete certificate with that committee, namespace, epoch and digest.
pub fn unverified_finalization_epoch(bytes: &[u8]) -> Option<u64> {
    if bytes.len() > crate::handoff::MAX_RECORD_BYTES {
        return None;
    }
    let proposal = Proposal::<Sha256Digest>::read_cfg(&mut &bytes[..], &()).ok()?;
    Some(proposal.round.epoch().get())
}

/// The size of the committee a certificate was signed under and how many of
/// its members signed, read from its `Signers` bitmap. UNAUTHENTICATED, for
/// diagnostics only: decoding against a rebuilt committee is bounded by that
/// committee's size, so a certificate signed under a larger committee fails as
/// [`CertError::Encoding`] without saying how large the signing committee was.
pub fn unverified_signers(bytes: &[u8]) -> Option<(usize, usize)> {
    if bytes.len() > crate::handoff::MAX_RECORD_BYTES {
        return None;
    }
    let mut cursor = bytes;
    let f = <AppFinalization as Read>::read_cfg(&mut cursor, &crate::handoff::MAX_MEMBERS).ok()?;
    cursor
        .is_empty()
        .then(|| (f.certificate.signers.len(), f.certificate.signers.count()))
}

/// The signers a copy of a held certificate adds to it, with their signatures
/// ([`added_signers`]). Not verified until [`AddedSigners::verify`] says so.
#[derive(Clone, Debug)]
pub struct AddedSigners {
    proposal: Proposal<Sha256Digest>,
    committee: usize,
    added: Vec<(Participant, Lazy<FalconSignature>)>,
}

/// Decode a certificate bounded by the largest committee, for a caller that
/// holds no committee yet.
fn decode_unbound(bytes: &[u8]) -> Option<AppFinalization> {
    if bytes.len() > crate::handoff::MAX_RECORD_BYTES {
        return None;
    }
    let mut cursor = bytes;
    let f = <AppFinalization as Read>::read_cfg(&mut cursor, &crate::handoff::MAX_MEMBERS).ok()?;
    cursor.is_empty().then_some(f)
}

/// What `copy` adds to `held`: its signers `held` does not name. `None` unless
/// both are finalizations of one proposal under one committee size. Neither is
/// verified here; a signature of a signer `held` already names is not read.
pub fn added_signers(held: &[u8], copy: &[u8]) -> Option<AddedSigners> {
    let (held, copy) = (decode_unbound(held)?, decode_unbound(copy)?);
    if held.proposal != copy.proposal
        || held.certificate.signers.len() != copy.certificate.signers.len()
    {
        return None;
    }
    let named: std::collections::BTreeSet<Participant> = held.certificate.signers.iter().collect();
    let added = copy
        .certificate
        .signers
        .iter()
        .zip(copy.certificate.signatures.iter())
        .filter(|(signer, _)| !named.contains(signer))
        .map(|(signer, signature)| (signer, signature.clone()))
        .collect();
    Some(AddedSigners {
        committee: copy.certificate.signers.len(),
        proposal: copy.proposal,
        added,
    })
}

impl AddedSigners {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
    }

    pub fn len(&self) -> usize {
        self.added.len()
    }

    /// The proposal's epoch: the generation of the session that signed it.
    pub fn generation(&self) -> u64 {
        self.proposal.round.epoch().get()
    }

    /// Every added signature is a member's finalize vote for the proposal,
    /// indexed as [`check_finalization`] indexes the committee. Ends at the
    /// first that is not.
    pub fn verify(&self, committee_pubkeys: &[Vec<u8>], namespace: &[u8]) -> bool {
        let Some(keys) = committee_pubkeys
            .iter()
            .map(|key| FalconPublicKey::from_bytes(key))
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        let Ok(set) = Set::<FalconPublicKey>::try_from(keys) else {
            return false;
        };
        if set.len() != self.committee {
            return false;
        }
        let scheme = Generic::<SimplexNamespace>::verifier(namespace, set);
        self.added.iter().all(|(signer, signature)| {
            scheme.verify_attestation::<SimplexFalconScheme, Sha256Digest>(
                Subject::Finalize {
                    proposal: &self.proposal,
                },
                &Attestation {
                    signer: *signer,
                    signature: signature.clone(),
                },
            )
        })
    }

    /// `held` signed also by the added signers it does not name by now, sorted
    /// as every certificate is. `None` when that adds nothing, or `held` is not
    /// a finalization of the same proposal.
    pub fn extend(&self, held: &[u8]) -> Option<Vec<u8>> {
        let held = decode_unbound(held)?;
        if held.proposal != self.proposal || held.certificate.signers.len() != self.committee {
            return None;
        }
        let mut signatures: std::collections::BTreeMap<Participant, Lazy<FalconSignature>> = held
            .certificate
            .signers
            .iter()
            .zip(held.certificate.signatures.iter().cloned())
            .collect();
        let before = signatures.len();
        for (signer, signature) in &self.added {
            signatures
                .entry(*signer)
                .or_insert_with(|| signature.clone());
        }
        if signatures.len() == before {
            return None;
        }
        let certificate = Certificate {
            signers: Signers::from(self.committee, signatures.keys().copied()),
            signatures: signatures.into_values().collect::<Vec<_>>().into(),
        };
        Some(encode_finalization(&AppFinalization {
            proposal: self.proposal.clone(),
            certificate,
        }))
    }
}

/// What a certificate says of one member of its committee, read from its
/// proposal and `Signers` bitmap ([`unverified_member`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificateMember {
    /// The proposal's epoch: the generation of the committee session that
    /// signed it.
    pub generation: u64,
    /// The size of the committee it was signed under.
    pub committee: usize,
    /// Whether the member at `index` of that committee signed it.
    pub signed: bool,
}

/// Whether the committee member at `index` signed the certificate, with the
/// certificate's generation and committee size. UNAUTHENTICATED: for
/// counting a member's certificates in frames whose own authentication
/// covers them (a GLOBAL frame including a shard header), never for
/// accepting one.
pub fn unverified_member(bytes: &[u8], index: usize) -> Option<CertificateMember> {
    unverified_member_signers(bytes, index).map(|(member, _)| member)
}

/// [`unverified_member`] with the indexes of every member that signed the
/// certificate, ascending. UNAUTHENTICATED, as it is.
pub fn unverified_member_signers(
    bytes: &[u8],
    index: usize,
) -> Option<(CertificateMember, Vec<u32>)> {
    if bytes.len() > crate::handoff::MAX_RECORD_BYTES {
        return None;
    }
    let mut cursor = bytes;
    let f = <AppFinalization as Read>::read_cfg(&mut cursor, &crate::handoff::MAX_MEMBERS).ok()?;
    if !cursor.is_empty() {
        return None;
    }
    let signers: Vec<u32> = f
        .certificate
        .signers
        .iter()
        .map(|signer| signer.get())
        .collect();
    let signed = signers.iter().any(|&signer| signer as usize == index);
    Some((
        CertificateMember {
            generation: f.proposal.round.epoch().get(),
            committee: f.certificate.signers.len(),
            signed,
        },
        signers,
    ))
}

/// The signers a certificate of a `committee`-member committee needs, and
/// the most a batcher that stops at quorum puts in one: simplex's quorum,
/// `committee - floor((committee - 1) / 3)`.
pub fn certificate_quorum(committee: usize) -> usize {
    <commonware_utils::N3f1 as commonware_utils::Faults>::quorum(committee) as usize
}

/// Which of `candidates` produced the certificate's signatures: each
/// `(signer index in the signing committee, public key)` found. UNAUTHENTICATED,
/// for diagnostics: it names who signed a certificate whose committee cannot be
/// rebuilt, by checking every candidate key against every signature.
pub fn identify_signers(
    bytes: &[u8],
    namespace: &[u8],
    candidates: &[Vec<u8>],
) -> Option<Vec<(u32, Vec<u8>)>> {
    use commonware_consensus::simplex::{scheme::Namespace as SimplexNamespace, types::Subject};
    use commonware_cryptography::certificate::{Namespace as _, Subject as _};
    use commonware_cryptography::Verifier as _;
    if bytes.len() > crate::handoff::MAX_RECORD_BYTES {
        return None;
    }
    let mut cursor = bytes;
    let f = <AppFinalization as Read>::read_cfg(&mut cursor, &crate::handoff::MAX_MEMBERS).ok()?;
    if !cursor.is_empty() {
        return None;
    }
    let base = SimplexNamespace::derive(namespace);
    let subject = Subject::Finalize {
        proposal: &f.proposal,
    };
    let (namespace, message) = (subject.namespace(&base), subject.message());
    let keys: Vec<(FalconPublicKey, &Vec<u8>)> = candidates
        .iter()
        .filter_map(|bytes| FalconPublicKey::from_bytes(bytes).map(|key| (key, bytes)))
        .collect();
    let mut found = Vec::new();
    for (signer, signature) in f
        .certificate
        .signers
        .iter()
        .zip(f.certificate.signatures.iter())
    {
        let Some(signature) = signature.get() else {
            continue;
        };
        if let Some((_, bytes)) = keys
            .iter()
            .find(|(key, _)| key.verify(namespace, &message, signature))
        {
            found.push((signer.get(), (*bytes).clone()));
        }
    }
    Some(found)
}

/// Verify a serialized [`AppFinalization`] against a shard committee.
///
/// - `bytes`: the serialized finalization certificate.
/// - `committee_pubkeys`: the shard's committee members' Falcon public keys
///   (the active provers under the filter; any order — the `Set` sorts).
/// - `namespace`: the consensus domain, `b"appshard" ++ app_address`.
/// - `expected_digest`: `Poseidon(header.output)` — the frame identity the cert
///   must bind to.
///
/// Returns the public keys of the committee members that signed (a quorum, for
/// reward attribution), or `None` if the cert is malformed, below quorum, has a
/// bad signature, or does not bind to `expected_digest`.
pub fn verify_finalization(
    bytes: &[u8],
    committee_pubkeys: &[Vec<u8>],
    namespace: &[u8],
    expected_digest: [u8; 32],
) -> Option<Vec<Vec<u8>>> {
    verify_finalization_details(bytes, committee_pubkeys, namespace, expected_digest)
        .map(|verified| verified.signers)
}

/// Why a finalization certificate was not accepted. Every variant is a
/// rejection; they differ only in what an operator should look at. "Wrong
/// committee" and "bad signature" are indistinguishable to the verifier (both
/// fail the quorum check) and are reported together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertError {
    /// A committee key is not a Falcon public key, or the set is empty or has
    /// duplicates: the caller reconstructed the committee wrongly.
    Committee,
    /// The bytes do not decode as a certificate for a committee of this size,
    /// or carry trailing data.
    Encoding,
    /// The implicit-genesis view, or a parent at or after its own view.
    Coordinates,
    /// The certificate is for a different frame identity.
    Digest,
    /// Below quorum, signed by other keys, or signed in another namespace.
    Quorum,
}

impl std::fmt::Display for CertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Committee => "malformed committee",
            Self::Encoding => "undecodable certificate",
            Self::Coordinates => "invalid view or parent",
            Self::Digest => "certificate is for another frame",
            Self::Quorum => "no valid quorum under this committee and namespace",
        })
    }
}

/// Verify a certificate and preserve its authenticated epoch, view and parent.
/// Callers installing a restart floor must also require the configured epoch.
pub fn verify_finalization_details(
    bytes: &[u8],
    committee_pubkeys: &[Vec<u8>],
    namespace: &[u8],
    expected_digest: [u8; 32],
) -> Option<VerifiedFinalization> {
    check_finalization(bytes, committee_pubkeys, namespace, expected_digest).ok()
}

/// [`verify_finalization_details`], saying which check refused the certificate.
pub fn check_finalization(
    bytes: &[u8],
    committee_pubkeys: &[Vec<u8>],
    namespace: &[u8],
    expected_digest: [u8; 32],
) -> Result<VerifiedFinalization, CertError> {
    // Rebuild the committee verifier (same Set every node builds — it sorts).
    let pks: Vec<FalconPublicKey> = committee_pubkeys
        .iter()
        .map(|b| FalconPublicKey::from_bytes(b))
        .collect::<Option<_>>()
        .ok_or(CertError::Committee)?;
    if pks.is_empty() {
        return Err(CertError::Committee);
    }
    let set: Set<FalconPublicKey> = pks.try_into().map_err(|_| CertError::Committee)?;
    let n = set.len();
    let scheme = SimplexFalconScheme::verifier(namespace, set);

    // Decode the finalization (cfg = committee size, bounds the Signers bitmap).
    let mut cursor: &[u8] = bytes;
    let f =
        <AppFinalization as Read>::read_cfg(&mut cursor, &n).map_err(|_| CertError::Encoding)?;
    if !cursor.is_empty() {
        return Err(CertError::Encoding);
    }
    if f.proposal.round.view().is_zero() || f.proposal.parent >= f.proposal.round.view() {
        return Err(CertError::Coordinates);
    }
    // Bind the certificate to the frame identity we are crediting.
    if f.proposal.payload != Sha256Digest(expected_digest) {
        return Err(CertError::Digest);
    }

    // Verify quorum + every Falcon signature over the finalize subject.
    if !scheme.verify_finalization_cert(&f.proposal, &f.certificate) {
        return Err(CertError::Quorum);
    }

    // Read the signing members off the cert's `Signers` bitmap.
    let mut signers = Vec::with_capacity(f.certificate.signers.count());
    for idx in f.certificate.signers.iter() {
        if let Some(pk) = scheme.participants().key(idx) {
            signers.push(pk.as_ref().to_vec());
        }
    }
    Ok(VerifiedFinalization {
        finalization: f,
        signers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::falcon_base::FalconPrivateKey;
    use commonware_consensus::{
        simplex::types::{Proposal, Subject},
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::Signer as _;
    use commonware_math::algebra::Random;
    use commonware_parallel::Sequential;
    use commonware_utils::N3f1;

    /// The size counted for a certificate is that of a real one which every
    /// member signed, at the longest coordinates.
    #[test]
    fn a_certificates_counted_bytes_are_those_of_its_encoding() {
        let keys: Vec<_> = (0..4)
            .map(|_| FalconPrivateKey::random(commonware_utils::test_rng()))
            .collect();
        let set: Set<_> = keys
            .iter()
            .map(|key| key.public_key())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let scheme = SimplexFalconScheme::signer(b"appshard/size", set, keys[0].clone()).unwrap();
        let last = u64::MAX;
        let proposal = Proposal::new(
            Round::new(Epoch::new(last), View::new(last)),
            View::new(last),
            Sha256Digest([9; 32]),
        );
        let signature = scheme
            .sign(Subject::Finalize {
                proposal: &proposal,
            })
            .unwrap()
            .signature;
        let encoded = |members: usize| {
            let signers = (0..members as u32).map(Participant::new);
            wrap_cert_for_header(&encode_finalization(&AppFinalization {
                proposal: proposal.clone(),
                certificate: Certificate {
                    signers: Signers::from(members, signers),
                    signatures: vec![signature.clone(); members].into(),
                },
            }))
            .len()
        };
        let committees = [4, 32, 96, crate::handoff::MAX_MEMBERS];
        let measured = committees.map(encoded);
        assert_eq!(
            measured,
            [2_740, 21_391, 64_023, 2_728_524],
            "bytes of the certificates of {committees:?} members"
        );
        assert_eq!(committees.map(header_certificate_bytes), measured);
    }

    /// The certificate parsers over arbitrary bytes: a wrapped header field,
    /// the unverified epoch hint and the full check must return, never panic.
    #[test]
    fn certificate_parsers_survive_arbitrary_bytes() {
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        let mut next = || {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            x.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        };
        let member = FalconPrivateKey::random(commonware_utils::test_rng())
            .public_key()
            .as_ref()
            .to_vec();
        for i in 0..5_000u64 {
            let len = (next() % 700) as usize;
            let mut bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if i % 2 == 0 {
                bytes = wrap_cert_for_header(&bytes);
            }
            let outcome = std::panic::catch_unwind(|| {
                let cert = unwrap_cert_from_header(&bytes).unwrap_or(&bytes);
                let _ = unverified_finalization_epoch(cert);
                let _ =
                    check_finalization(cert, std::slice::from_ref(&member), b"appshard", [7; 32]);
                let _ = unverified_signers(cert);
                let _ = identify_signers(cert, b"appshard", std::slice::from_ref(&member));
            });
            assert!(
                outcome.is_ok(),
                "certificate parser panicked on {}",
                hex::encode(&bytes)
            );
        }
    }

    #[test]
    fn verified_restart_certificate_retains_coordinates_and_rejects_ambiguous_inputs() {
        let keys: Vec<_> = (0..4)
            .map(|_| FalconPrivateKey::random(commonware_utils::test_rng()))
            .collect();
        let members: Vec<_> = keys.iter().map(|key| key.public_key()).collect();
        let set: Set<_> = members.clone().try_into().unwrap();
        let namespace = b"appshard/checkpoint-test";
        let schemes: Vec<_> = keys
            .into_iter()
            .map(|key| SimplexFalconScheme::signer(namespace, set.clone(), key).unwrap())
            .collect();
        let proposal = Proposal::new(
            Round::new(Epoch::new(7), View::new(43)),
            View::new(40),
            Sha256Digest([9; 32]),
        );
        let attestations: Vec<_> = schemes[..3]
            .iter()
            .map(|scheme| {
                scheme
                    .sign(Subject::Finalize {
                        proposal: &proposal,
                    })
                    .unwrap()
            })
            .collect();
        let finalization = AppFinalization {
            proposal,
            certificate: schemes[0]
                .assemble::<_, N3f1>(attestations, &Sequential)
                .unwrap(),
        };
        let member_bytes: Vec<Vec<u8>> = members.iter().map(|key| key.as_ref().to_vec()).collect();
        let bytes = encode_finalization(&finalization);
        assert_eq!(unverified_finalization_epoch(&bytes), Some(7));
        assert_eq!(unverified_finalization_epoch(&bytes[..2]), None);
        let prefix = finalization.proposal.encode().to_vec();
        assert_eq!(unverified_finalization_epoch(&prefix), Some(7));
        assert!(
            verify_finalization_details(&prefix, &member_bytes, namespace, [9; 32]).is_none(),
            "an epoch lookup hint is not a verified certificate"
        );
        let verified =
            verify_finalization_details(&bytes, &member_bytes, namespace, [9; 32]).unwrap();
        assert_eq!(
            verified.finalization.proposal.round,
            finalization.proposal.round
        );
        assert_eq!(verified.finalization.proposal.parent, View::new(40));
        assert_eq!(verified.signers.len(), 3);
        assert_eq!(unverified_signers(&bytes), Some((4, 3)));
        assert_eq!(
            check_finalization(&bytes, &member_bytes[..3], namespace, [9; 32]).err(),
            Some(CertError::Encoding),
            "a smaller rebuilt committee cannot decode it"
        );
        assert_eq!(unverified_signers(&prefix), None);
        let mut pool = member_bytes.clone();
        pool.push(
            FalconPrivateKey::random(commonware_utils::test_rng())
                .public_key()
                .as_ref()
                .to_vec(),
        );
        let named = identify_signers(&bytes, namespace, &pool).unwrap();
        let signed: Vec<u32> = finalization
            .certificate
            .signers
            .iter()
            .map(|signer| signer.get())
            .collect();
        assert_eq!(
            named.iter().map(|(index, _)| *index).collect::<Vec<_>>(),
            signed,
            "every signer, by its index"
        );
        for (index, key) in &named {
            assert_eq!(
                key,
                &set.key(commonware_utils::Participant::new(*index))
                    .unwrap()
                    .as_ref()
                    .to_vec(),
                "signer {index}"
            );
        }
        assert!(
            identify_signers(&bytes, b"other shard", &pool)
                .unwrap()
                .is_empty(),
            "the namespace binds each signature"
        );
        let absent = (0..4).find(|index| !signed.contains(index)).unwrap() as usize;
        for index in 0..4 {
            assert_eq!(
                unverified_member(&bytes, index),
                Some(CertificateMember {
                    generation: 7,
                    committee: 4,
                    signed: index != absent,
                }),
                "member {index}"
            );
        }
        assert_eq!(
            unverified_member(&bytes, 9).map(|member| member.signed),
            Some(false),
            "an index past the committee signed nothing"
        );
        assert_eq!(unverified_member(&prefix, 0), None);
        assert_eq!(unverified_member(&bytes[..bytes.len() - 1], 0), None);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(unverified_member(&trailing, 0), None);
        assert_eq!(
            [1, 2, 3, 4, 7, 10, 16, 24, 30].map(certificate_quorum),
            [1, 2, 3, 3, 5, 7, 11, 17, 21]
        );
        assert!(
            crate::engine_host::GlobalEngineParams::new("test", 7, Sha256Digest([0; 32]))
                .with_finalized_floor(verified.finalization)
                .is_ok()
        );
        assert!(
            crate::engine_host::GlobalEngineParams::new("test", 8, Sha256Digest([0; 32]))
                .with_finalized_floor(finalization.clone())
                .is_err()
        );
        assert!(
            verify_finalization_details(&bytes, &member_bytes, b"other shard", [9; 32]).is_none()
        );
        assert!(verify_finalization_details(&bytes, &member_bytes, namespace, [8; 32]).is_none());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(
            verify_finalization_details(&trailing, &member_bytes, namespace, [9; 32]).is_none()
        );
        let mut malformed = member_bytes.clone();
        malformed.push(vec![1]);
        assert!(
            verify_finalization_details(&bytes, &malformed, namespace, [9; 32]).is_none(),
            "a malformed committee entry must not be silently removed"
        );
        let mut noncausal = finalization.clone();
        noncausal.proposal.parent = View::new(43);
        let votes: Vec<_> = schemes[..3]
            .iter()
            .map(|scheme| {
                scheme
                    .sign(Subject::Finalize {
                        proposal: &noncausal.proposal,
                    })
                    .unwrap()
            })
            .collect();
        noncausal.certificate = schemes[0].assemble::<_, N3f1>(votes, &Sequential).unwrap();
        assert!(
            verify_finalization_details(
                &encode_finalization(&noncausal),
                &member_bytes,
                namespace,
                [9; 32]
            )
            .is_none(),
            "even a signed quorum cannot name its own view as parent"
        );
        let mut changed = finalization;
        changed.proposal.round = Round::new(Epoch::new(8), View::new(43));
        assert!(verify_finalization_details(
            &encode_finalization(&changed),
            &member_bytes,
            namespace,
            [9; 32]
        )
        .is_none());
    }
}
