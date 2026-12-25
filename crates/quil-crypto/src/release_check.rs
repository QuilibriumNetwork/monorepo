//! Verify the running binary against the published release digest and
//! signatures: the startup self-check of the node and of qclient. Mirrors the
//! Go path at `node/main.go:309-378`.
//!
//! On startup the binary:
//! 1. Computes SHA3-256 of its own executable.
//! 2. Reads `<exe>.dgst` (an `sha3sum`-style line of the form
//! `SHA3-256(<filename>)= <hex>`) and checks that the parsed
//! hex digest equals the computed checksum.
//! 3. For each present `<exe>.dgst.sig.N` (N=1..len(SIGNATORIES)),
//! verifies the Ed448 signature over the **full bytes of the
//! `.dgst` file** (not the parsed digest) against the (N-1)th
//! hardcoded signatory public key.
//! 4. Refuses to start if fewer than `quorum_required(N_TOTAL)`
//! signatures verified.
//! 5. Refuses to start unless the signed `SHA3-256(<filename>)=` label
//!    names the executable's own file name, so a release signed for
//!    another version, type or platform does not pass under this name. The
//!    node also accepts the label of its own release, named from its
//!    compiled version and platform ([`release_file_name`]), so a release
//!    installed under another name (`quilibrium-node`) starts.
//!
//! Quorum follows the Go formula `((N-4)/2) + ((N-4) % 2)`. With
//! N=17, that's `(13/2)+(13%2) = 6 + 1 = 7`.
//!
//! A binary the signatories do not verify passes when it is installed as
//! a release, `<root>/bin/<type>/<version>/<file>`, and verifies under the
//! release source qclient stored in that install root
//! (`<root>/release-source.yaml`, root's file or one of the account that
//! owns the binary, [`load_release_source_to_start`]): the keys listed there
//! sign `.dgst.sig.1..N` in their order, and its quorum of them must verify.

use ed448_rust::PublicKey;
use quil_config::release_source::{
    load_release_source_to_start, owner_and_mode, StartCheck, Stat, RELEASE_SOURCE_FILE,
};
use quil_config::{SIGNATORIES, VERSION_STRING};
use sha3::{Digest, Sha3_256};
use std::path::{Path, PathBuf};

/// What to do about a failed [`self_check`], for its error message.
pub const SELF_CHECK_HINT: &str = "are you running this from source? (use \
     --signature-check=false or QUILIBRIUM_SIGNATURE_CHECK=false)";

/// What to do about a signed release whose label names another release
/// ([`ReleaseCheckError::is_name_mismatch`]), for its error message.
pub const NAME_MISMATCH_HINT: &str = "its signer published this binary under the name \
     its label gives: install it under that file name, its .dgst and .dgst.sig.N files \
     renamed alike, or install the release published for this version and platform";

/// What [`self_check`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum SelfCheck {
    /// The binary verified, with this many valid signatures.
    Verified(usize),
    /// The signatories did not verify the binary, but `valid` signatures of
    /// the release source stored in `file`, its install root's, did.
    VerifiedBySource { valid: usize, file: PathBuf },
    /// `--signature-check=false` or `QUILIBRIUM_SIGNATURE_CHECK=false`.
    Disabled,
    /// No signature check on this platform (Windows).
    Unavailable,
}

/// The release self-check of a starting binary: verify the running executable
/// ([`verify_release`]) unless `enabled` is false or the platform has no
/// check. An error means the binary must not run.
pub fn self_check(enabled: bool) -> Result<SelfCheck, ReleaseCheckError> {
    self_check_named(enabled, None)
}

/// [`self_check`] for a binary built as `release`, the published file name
/// of its release ([`release_file_name`]): a label naming it passes under
/// any file name ([`verify_release_as`]).
pub fn self_check_as(enabled: bool, release: &str) -> Result<SelfCheck, ReleaseCheckError> {
    self_check_named(enabled, Some(release))
}

fn self_check_named(enabled: bool, release: Option<&str>) -> Result<SelfCheck, ReleaseCheckError> {
    if !enabled {
        return Ok(SelfCheck::Disabled);
    }
    if cfg!(target_os = "windows") {
        return Ok(SelfCheck::Unavailable);
    }
    let exe = std::env::current_exe().map_err(|source| ReleaseCheckError::ExePath { source })?;
    let check = StartCheck::host(&owner_and_mode);
    verify_release_named(&exe, &SIGNATORIES, check, release)
}

/// Verify the release at `exe_path` under the `official` signatories, else,
/// when it is installed as a release, under the release source stored in
/// its install root ([`install_source_file`]), whose files `stat` reads as
/// `(owner uid, mode)`. A source file that breaks the trust rules fails the
/// check.
pub fn verify_release(
    exe_path: &Path,
    official: &[&str],
    stat: Stat,
) -> Result<SelfCheck, ReleaseCheckError> {
    verify_release_to_start(exe_path, official, StartCheck::host(stat))
}

/// [`verify_release`] for the start that `check` describes, of this process
/// or of another.
pub fn verify_release_to_start(
    exe_path: &Path,
    official: &[&str],
    check: StartCheck,
) -> Result<SelfCheck, ReleaseCheckError> {
    verify_release_named(exe_path, official, check, None)
}

/// [`verify_release`] for a binary built as `release`, the published file
/// name of its release ([`release_file_name`]): its signed label may name
/// `release` instead of the executable's file name.
pub fn verify_release_as(
    exe_path: &Path,
    official: &[&str],
    stat: Stat,
    release: &str,
) -> Result<SelfCheck, ReleaseCheckError> {
    verify_release_named(exe_path, official, StartCheck::host(stat), Some(release))
}

fn verify_release_named(
    exe_path: &Path,
    official: &[&str],
    check: StartCheck,
    release: Option<&str>,
) -> Result<SelfCheck, ReleaseCheckError> {
    let official_err =
        match verify_named(exe_path, official, quorum_required(official.len()), release) {
            Ok(valid) => return Ok(SelfCheck::Verified(valid)),
            Err(e) => e,
        };
    let installed = std::fs::canonicalize(exe_path)
        .ok()
        .and_then(|exe| install_source_file(&exe).map(|file| (exe, file)));
    let Some((exe, file)) = installed else {
        return Err(official_err);
    };
    let source = match load_release_source_to_start(&file, &exe, check) {
        Ok(Some(source)) => source,
        Ok(None) => return Err(official_err),
        Err(detail) => {
            return Err(ReleaseCheckError::SourceRefused {
                official: Box::new(official_err),
                detail,
            })
        }
    };
    let keys: Vec<&str> = source.keys.iter().map(String::as_str).collect();
    match verify_named(exe_path, &keys, source.quorum, release) {
        Ok(valid) => Ok(SelfCheck::VerifiedBySource { valid, file }),
        Err(under) => Err(ReleaseCheckError::NotUnderSource {
            official: Box::new(official_err),
            file,
            under: Box::new(under),
        }),
    }
}

/// The published file name of this build's `kind` release (`node`,
/// `qclient`): `<kind>-<VERSION_STRING>-<os>-<arch>`, the platform spelled
/// as Go spells it.
pub fn release_file_name(kind: &str) -> String {
    let os = go_os(std::env::consts::OS);
    let arch = go_arch(std::env::consts::ARCH);
    format!("{kind}-{VERSION_STRING}-{os}-{arch}")
}

/// Rust's name of an OS (`std::env::consts::OS`) as Go's `runtime.GOOS`
/// spells it in release names: `macos` is `darwin`.
pub fn go_os(os: &str) -> &str {
    match os {
        "macos" => "darwin",
        other => other,
    }
}

/// Rust's name of an architecture (`std::env::consts::ARCH`) as Go's
/// `runtime.GOARCH` spells it in release names: `x86_64` is `amd64`,
/// `aarch64` is `arm64`.
pub fn go_arch(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// The release source file of the install root holding `exe`, a release
/// installed as `<root>/bin/<type>/<version>/<file>` (no links), or `None`
/// for a binary outside such a tree.
pub fn install_source_file(exe: &Path) -> Option<PathBuf> {
    let bin = exe.parent()?.parent()?.parent()?;
    if bin.file_name()? != "bin" {
        return None;
    }
    Some(bin.parent()?.join(RELEASE_SOURCE_FILE))
}

/// Minimum number of valid signatures required to accept the release.
/// Matches Go's `((N-4)/2) + ((N-4) % 2)` formula.
pub fn quorum_required(total_signatories: usize) -> usize {
    let n = total_signatories.saturating_sub(4);
    n / 2 + n % 2
}

#[derive(Debug, thiserror::Error)]
pub enum ReleaseCheckError {
    #[error("could not determine the executable path: {source}")]
    ExePath {
        #[source]
        source: std::io::Error,
    },
    #[error("io reading {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("digest file {path} is not valid utf-8: {source}")]
    DgstNotUtf8 {
        path: PathBuf,
        #[source]
        source: std::str::Utf8Error,
    },
    #[error("digest file {path} format invalid: {detail}")]
    DgstFormat { path: PathBuf, detail: String },
    #[error("digest mismatch: binary SHA3-256={computed}, dgst file={claimed}")]
    DigestMismatch { claimed: String, computed: String },
    #[error("signatory {idx} pubkey decode failed: {detail}")]
    SignatoryDecode { idx: usize, detail: String },
    #[error("signature {idx} ({path}) failed Ed448 verification")]
    BadSignature { idx: usize, path: PathBuf },
    #[error(
        "quorum not met: {valid} valid signatures, need at least {required} (out of {total} signatories)"
    )]
    QuorumNotMet {
        valid: usize,
        required: usize,
        total: usize,
    },
    #[error(
        "digest file {path} is signed for another release: label {label:?}, expected {}",
        expected_labels(.expected, .file)
    )]
    NameMismatch {
        path: PathBuf,
        label: String,
        /// The executable's file name.
        file: String,
        /// The label this binary passes under.
        expected: String,
    },
    #[error("{official}; nor under the stored release source: {detail}")]
    SourceRefused {
        official: Box<ReleaseCheckError>,
        detail: String,
    },
    #[error("{official}; nor under the release source in {file}: {under}")]
    NotUnderSource {
        official: Box<ReleaseCheckError>,
        file: PathBuf,
        under: Box<ReleaseCheckError>,
    },
}

impl ReleaseCheckError {
    /// Whether the official signatories or the stored release source
    /// verified the binary and only its signed label refused it: a signed
    /// release of another file, never a build from source.
    pub fn is_name_mismatch(&self) -> bool {
        match self {
            Self::NameMismatch { .. } => true,
            Self::SourceRefused { official, .. } => official.is_name_mismatch(),
            Self::NotUnderSource {
                official, under, ..
            } => official.is_name_mismatch() || under.is_name_mismatch(),
            _ => false,
        }
    }

    /// What the operator does about this failed self-check:
    /// [`NAME_MISMATCH_HINT`] for a label refusal, else [`SELF_CHECK_HINT`].
    pub fn hint(&self) -> &'static str {
        if self.is_name_mismatch() {
            NAME_MISMATCH_HINT
        } else {
            SELF_CHECK_HINT
        }
    }
}

/// The labels a [`ReleaseCheckError::NameMismatch`] binary passes under:
/// `expected`, and the label naming its own `file` when that differs.
fn expected_labels(expected: &str, file: &str) -> String {
    let own = format!("SHA3-256({file})=");
    if expected == own {
        format!("{expected:?}")
    } else {
        format!("{expected:?} or {own:?}")
    }
}

/// Verify `<exe_path>`, `<exe_path>.dgst`, and `<exe_path>.dgst.sig.*`.
/// Returns the number of valid signatures observed on success.
pub fn verify_release_signatures(exe_path: &Path) -> Result<usize, ReleaseCheckError> {
    verify_release_signatures_with(exe_path, &SIGNATORIES)
}

/// Same as [`verify_release_signatures`] but with a caller-supplied
/// signatory list. Exposed so the unit test can swap in a fixture set.
pub fn verify_release_signatures_with(
    exe_path: &Path,
    signatories_hex: &[&str],
) -> Result<usize, ReleaseCheckError> {
    verify_release_signatures_quorum(
        exe_path,
        signatories_hex,
        quorum_required(signatories_hex.len()),
    )
}

/// [`verify_release_signatures_with`] needing `required` valid signatures
/// of `signatories_hex`, the i-th of which verifies `.dgst.sig.<i+1>`.
pub fn verify_release_signatures_quorum(
    exe_path: &Path,
    signatories_hex: &[&str],
    required: usize,
) -> Result<usize, ReleaseCheckError> {
    verify_named(exe_path, signatories_hex, required, None)
}

/// [`verify_release_signatures_quorum`] whose signed label may also name
/// `release` instead of the executable's file name.
fn verify_named(
    exe_path: &Path,
    signatories_hex: &[&str],
    required: usize,
    release: Option<&str>,
) -> Result<usize, ReleaseCheckError> {
    // A release runs through its symlink (/usr/local/bin/qclient); on macOS
    // `current_exe` returns the link. The release files sit beside, and the
    // signed label names, the file it links.
    let exe_path = &std::fs::canonicalize(exe_path).map_err(|e| ReleaseCheckError::Io {
        path: exe_path.to_path_buf(),
        source: e,
    })?;

    let dgst_path = append_suffix(exe_path, ".dgst");
    let dgst_contents = std::fs::read(&dgst_path).map_err(|e| ReleaseCheckError::Io {
        path: dgst_path.clone(),
        source: e,
    })?;
    let dgst_str =
        std::str::from_utf8(&dgst_contents).map_err(|e| ReleaseCheckError::DgstNotUtf8 {
            path: dgst_path.clone(),
            source: e,
        })?;

    // Format produced by Go releases: `SHA3-256(<file>)= <hex>\n`.
    // Match Go's parser: split on ' ', second token is the hex digest,
    // take the first 64 chars (32 bytes).
    let mut parts = dgst_str.split(' ');
    let label = parts.next().unwrap_or_default();
    let hex_part = parts.next().ok_or_else(|| ReleaseCheckError::DgstFormat {
        path: dgst_path.clone(),
        detail: "missing space-separated hex".into(),
    })?;
    if hex_part.len() < 64 {
        return Err(ReleaseCheckError::DgstFormat {
            path: dgst_path.clone(),
            detail: format!("hex token too short ({} bytes)", hex_part.len()),
        });
    }
    let claimed = hex::decode(&hex_part[..64]).map_err(|e| ReleaseCheckError::DgstFormat {
        path: dgst_path.clone(),
        detail: format!("invalid hex: {}", e),
    })?;
    // Hashed last and in pieces: a build without a digest file fails at once,
    // and a check does not hold the whole binary in memory.
    let computed = file_sha3(exe_path)?;
    if claimed != computed {
        return Err(ReleaseCheckError::DigestMismatch {
            claimed: hex::encode(claimed),
            computed: hex::encode(computed),
        });
    }

    let mut valid = 0usize;
    let total = signatories_hex.len();
    for (zero_idx, pk_hex) in signatories_hex.iter().enumerate() {
        let one_idx = zero_idx + 1;
        let sig_path = append_suffix(exe_path, &format!(".dgst.sig.{}", one_idx));
        let sig = match std::fs::read(&sig_path) {
            Ok(b) => b,
            Err(_) => continue, // missing is fine; only present-but-bad fails
        };
        let pk_bytes = hex::decode(pk_hex).map_err(|e| ReleaseCheckError::SignatoryDecode {
            idx: one_idx,
            detail: format!("hex decode: {}", e),
        })?;
        let pubkey = PublicKey::try_from(pk_bytes.as_slice()).map_err(|e| {
            ReleaseCheckError::SignatoryDecode {
                idx: one_idx,
                detail: format!("ed448 key parse: {:?}", e),
            }
        })?;
        // Go does `ed448.Verify(pubkey, digest, sig, "")` — the message
        // is the *full digest file contents* (incl. label + trailing
        // newline), context is empty.
        if pubkey.verify(&dgst_contents, &sig, None).is_err() {
            return Err(ReleaseCheckError::BadSignature {
                idx: one_idx,
                path: sig_path,
            });
        }
        valid += 1;
    }

    if valid < required {
        return Err(ReleaseCheckError::QuorumNotMet {
            valid,
            required,
            total,
        });
    }

    let file = exe_path.file_name().unwrap_or_default().to_string_lossy();
    if !label_names(label, &file) && !release.is_some_and(|r| label_names(label, r)) {
        return Err(ReleaseCheckError::NameMismatch {
            path: dgst_path,
            label: label.chars().take(120).collect(),
            expected: format!("SHA3-256({})=", release.unwrap_or(&*file)),
            file: file.into_owned(),
        });
    }
    Ok(valid)
}

/// Whether a `.dgst` label, `SHA3-256(<filename>)=` as `openssl sha3-256`
/// writes it, names `file`.
fn label_names(label: &str, file: &str) -> bool {
    label == format!("SHA3-256({file})=")
}

/// The SHA3-256 of a file.
fn file_sha3(path: &Path) -> Result<[u8; 32], ReleaseCheckError> {
    let io = |source| ReleaseCheckError::Io {
        path: path.to_path_buf(),
        source,
    };
    let mut file = std::fs::File::open(path).map_err(io)?;
    let mut hasher = Sha3_256::new();
    std::io::copy(&mut file, &mut hasher).map_err(io)?;
    Ok(hasher.finalize().into())
}

fn append_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut name = p.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    p.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Round-trip with a synthetic binary + deterministic test
    /// signatories. Exercises the full code path (digest computation,
    /// .dgst parsing, signature verify, quorum check) without
    /// touching production keys or the network. Uses fixed seeds so
    /// the test is fully reproducible.
    #[test]
    fn synthetic_round_trip() {
        use ed448_rust::{PrivateKey, KEY_LENGTH};
        let tmp = tempfile::TempDir::new().unwrap();
        let exe = tmp.path().join("fake-node");
        let exe_bytes = b"pretend this is a binary";
        std::fs::write(&exe, exe_bytes).unwrap();
        let digest: [u8; 32] = Sha3_256::digest(exe_bytes).into();

        // Build the .dgst file in the same shape Go releases use.
        let dgst_path = append_suffix(&exe, ".dgst");
        let dgst_line = format!("SHA3-256(fake-node)= {}\n", hex::encode(digest));
        std::fs::write(&dgst_path, dgst_line.as_bytes()).unwrap();

        // Five test signatories with fixed 57-byte seeds. With N=5,
        // `quorum_required` = (1/2)+(1%2) = 1, so any single valid
        // signature satisfies quorum.
        let sks: Vec<PrivateKey> = (0u8..5)
            .map(|i| {
                let mut seed = [0u8; KEY_LENGTH];
                seed[0] = 0xA0 + i; // distinct seeds per signatory
                PrivateKey::from(seed)
            })
            .collect();
        let pks_hex: Vec<String> = sks
            .iter()
            .map(|sk| hex::encode(PublicKey::from(sk).as_byte()))
            .collect();

        // Sign for indices 1, 3, 5 — three valid out of five, well
        // above the quorum of 1.
        let dgst_bytes = std::fs::read(&dgst_path).unwrap();
        for &one_idx in &[1usize, 3, 5] {
            let sig = sks[one_idx - 1].sign(&dgst_bytes, None).unwrap();
            let sig_path = append_suffix(&exe, &format!(".dgst.sig.{}", one_idx));
            std::fs::File::create(&sig_path)
                .unwrap()
                .write_all(&sig)
                .unwrap();
        }

        let pks_refs: Vec<&str> = pks_hex.iter().map(|s| s.as_str()).collect();
        let count = verify_release_signatures_with(&exe, &pks_refs).expect("verify ok");
        assert_eq!(count, 3);
    }

    /// A signature present in the file system but invalid (signed by
    /// the wrong key) must fail the whole check, not silently skip.
    #[test]
    fn present_but_invalid_signature_rejected() {
        use ed448_rust::{PrivateKey, KEY_LENGTH};
        let tmp = tempfile::TempDir::new().unwrap();
        let exe = tmp.path().join("fake-node");
        let exe_bytes = b"binary";
        std::fs::write(&exe, exe_bytes).unwrap();
        let digest: [u8; 32] = Sha3_256::digest(exe_bytes).into();
        let dgst_path = append_suffix(&exe, ".dgst");
        std::fs::write(
            &dgst_path,
            format!("SHA3-256(fake-node)= {}\n", hex::encode(digest)).as_bytes(),
        )
        .unwrap();

        let real_seed = [0xAAu8; KEY_LENGTH];
        let real_sk = PrivateKey::from(real_seed);
        let real_pk_hex = hex::encode(PublicKey::from(&real_sk).as_byte());

        // Sign the .dgst with an ATTACKER key, then place under sig.1.
        let attacker_seed = [0xFFu8; KEY_LENGTH];
        let attacker_sk = PrivateKey::from(attacker_seed);
        let dgst_bytes = std::fs::read(&dgst_path).unwrap();
        let bad_sig = attacker_sk.sign(&dgst_bytes, None).unwrap();
        std::fs::write(append_suffix(&exe, ".dgst.sig.1"), &bad_sig).unwrap();

        let err = verify_release_signatures_with(&exe, &[real_pk_hex.as_str()]).unwrap_err();
        match err {
            ReleaseCheckError::BadSignature { idx, .. } => assert_eq!(idx, 1),
            other => panic!("expected BadSignature, got {:?}", other),
        }
    }

    /// A release run through a symlink verifies as the file it links, and
    /// that name is the one the label must carry: a copy under another name
    /// beside the same release files stays refused.
    #[cfg(unix)]
    #[test]
    fn a_symlink_to_a_release_verifies_under_the_release_name() {
        use ed448_rust::{PrivateKey, KEY_LENGTH};
        let tmp = tempfile::TempDir::new().unwrap();
        let name = "qclient-2.1.0.25-linux-amd64";
        let exe = tmp.path().join(name);
        std::fs::write(&exe, b"release").unwrap();
        let digest: [u8; 32] = Sha3_256::digest(b"release").into();
        let dgst = format!("SHA3-256({name})= {}\n", hex::encode(digest));
        std::fs::write(append_suffix(&exe, ".dgst"), &dgst).unwrap();
        let sk = PrivateKey::from([0xC3u8; KEY_LENGTH]);
        let sig = sk.sign(dgst.as_bytes(), None).unwrap();
        std::fs::write(append_suffix(&exe, ".dgst.sig.1"), &sig).unwrap();
        let pk_hex = hex::encode(PublicKey::from(&sk).as_byte());

        let link = tmp.path().join("qclient");
        std::os::unix::fs::symlink(&exe, &link).unwrap();
        let count = verify_release_signatures_with(&link, &[pk_hex.as_str()]).unwrap();
        assert_eq!(count, 1);

        let copy = tmp.path().join("renamed");
        std::fs::copy(&exe, &copy).unwrap();
        std::fs::write(append_suffix(&copy, ".dgst"), &dgst).unwrap();
        std::fs::write(append_suffix(&copy, ".dgst.sig.1"), &sig).unwrap();
        let err = verify_release_signatures_with(&copy, &[pk_hex.as_str()]).unwrap_err();
        assert!(
            matches!(err, ReleaseCheckError::NameMismatch { .. }),
            "{err:?}"
        );
    }

    /// Enabled, the check fails closed on a binary without release files (a
    /// test binary is one); disabled, it reads nothing.
    #[cfg(unix)]
    #[test]
    fn self_check_fails_closed_without_release_files_unless_disabled() {
        assert_eq!(self_check(false).unwrap(), SelfCheck::Disabled);
        match self_check(true).unwrap_err() {
            ReleaseCheckError::Io { path, .. } => {
                assert!(path.to_string_lossy().ends_with(".dgst"), "{path:?}")
            }
            other => panic!("expected the missing digest file, got {other:?}"),
        }
    }

    /// Tampered binary — digest in .dgst no longer matches.
    #[test]
    fn tampered_binary_rejected() {
        let tmp = tempfile::TempDir::new().unwrap();
        let exe = tmp.path().join("fake-node");
        std::fs::write(&exe, b"original").unwrap();
        let bad_digest = [0u8; 32];
        let dgst_path = append_suffix(&exe, ".dgst");
        std::fs::write(
            &dgst_path,
            format!("SHA3-256(fake-node)= {}\n", hex::encode(bad_digest)),
        )
        .unwrap();
        let err = verify_release_signatures_with(&exe, &[]).unwrap_err();
        match err {
            ReleaseCheckError::DigestMismatch { .. } => {}
            other => panic!("expected DigestMismatch, got {:?}", other),
        }
    }

    /// A quorum-signed release whose label names another release (an older
    /// version here) is refused when run under this release's file name.
    #[test]
    fn release_signed_for_another_file_rejected() {
        use ed448_rust::{PrivateKey, KEY_LENGTH};
        let tmp = tempfile::TempDir::new().unwrap();
        let exe = tmp.path().join("node-2.1.0.25-linux-amd64");
        std::fs::write(&exe, b"old release").unwrap();
        let digest: [u8; 32] = Sha3_256::digest(b"old release").into();
        let sk = PrivateKey::from([0xA1u8; KEY_LENGTH]);
        let pk_hex = hex::encode(PublicKey::from(&sk).as_byte());
        for signed_as in [
            "node-2.1.0.24-linux-amd64",
            "node-2.1.0.25-linux-arm64",
            "qclient-2.1.0.25-linux-amd64",
        ] {
            let dgst = format!("SHA3-256({signed_as})= {}\n", hex::encode(digest));
            std::fs::write(append_suffix(&exe, ".dgst"), &dgst).unwrap();
            let sig = sk.sign(dgst.as_bytes(), None).unwrap();
            std::fs::write(append_suffix(&exe, ".dgst.sig.1"), &sig).unwrap();
            let err = verify_release_signatures_with(&exe, &[pk_hex.as_str()]).unwrap_err();
            match err {
                ReleaseCheckError::NameMismatch { label, file, .. } => {
                    assert_eq!(label, format!("SHA3-256({signed_as})="));
                    assert_eq!(file, "node-2.1.0.25-linux-amd64");
                }
                other => panic!("expected NameMismatch, got {:?}", other),
            }
        }
    }

    /// The signed label names the release file: a quorum-signed release
    /// renamed to a short command name, with its release files renamed beside
    /// it, is refused, and the same files pass under the release name. A
    /// release image must keep that name and link it.
    #[test]
    fn a_release_renamed_to_a_command_name_is_refused() {
        use ed448_rust::{PrivateKey, KEY_LENGTH};
        let tmp = tempfile::TempDir::new().unwrap();
        let name = "node-2.1.0.25-linux-amd64";
        let digest: [u8; 32] = Sha3_256::digest(b"release").into();
        let dgst = format!("SHA3-256({name})= {}\n", hex::encode(digest));
        let sk = PrivateKey::from([0xD4u8; KEY_LENGTH]);
        let sig = sk.sign(dgst.as_bytes(), None).unwrap();
        let pk_hex = hex::encode(PublicKey::from(&sk).as_byte());
        let place = |file: &str| {
            let exe = tmp.path().join(file);
            std::fs::write(&exe, b"release").unwrap();
            std::fs::write(append_suffix(&exe, ".dgst"), &dgst).unwrap();
            std::fs::write(append_suffix(&exe, ".dgst.sig.1"), sig).unwrap();
            exe
        };

        let released = place(name);
        assert_eq!(
            verify_release_signatures_with(&released, &[pk_hex.as_str()]).unwrap(),
            1
        );
        let renamed = place("node");
        match verify_release_signatures_with(&renamed, &[pk_hex.as_str()]).unwrap_err() {
            ReleaseCheckError::NameMismatch { label, file, .. } => {
                assert_eq!(label, format!("SHA3-256({name})="));
                assert_eq!(file, "node");
            }
            other => panic!("expected NameMismatch, got {other:?}"),
        }
    }

    /// The committed published `.dgst` names its own file, and only it.
    #[test]
    fn published_label_names_its_file() {
        const DGST: &[u8] =
            include_bytes!("../../quil-node/tests/fixtures/release/node-2.1.0.22-linux-amd64.dgst");
        let label = std::str::from_utf8(DGST)
            .unwrap()
            .split(' ')
            .next()
            .unwrap();
        assert!(label_names(label, "node-2.1.0.22-linux-amd64"));
        assert!(!label_names(label, "node-2.1.0.23-linux-amd64"));
        assert!(!label_names(label, "node-2.1.0.22-linux-arm64"));
        assert!(!label_names(label, "qclient-2.1.0.22-linux-amd64"));
        assert!(!label_names(label, "node"));
    }

    /// Quorum math test mirroring Go's formula.
    #[test]
    fn quorum_math() {
        // N=17 (production): (13/2)+(13%2) = 6+1 = 7
        assert_eq!(quorum_required(17), 7);
        // N=16: (12/2)+(12%2) = 6+0 = 6
        assert_eq!(quorum_required(16), 6);
        // N=5: (1/2)+(1%2) = 0+1 = 1
        assert_eq!(quorum_required(5), 1);
        // N=4: 0
        assert_eq!(quorum_required(4), 0);
        // N=0: 0 (saturating)
        assert_eq!(quorum_required(0), 0);
        assert_eq!(
            quorum_required(SIGNATORIES.len()),
            quil_config::signatory_quorum()
        );
    }

    /// Offline check against fixtures pulled from
    /// `https://releases.quilibrium.com/` and committed under
    /// `quil-node/tests/fixtures/release/`. Asserts every published signature
    /// for `node-2.1.0.22-linux-amd64` validates against the
    /// production [`SIGNATORIES`] using the same Ed448 verify call
    /// the live path uses, and that quorum is met.
    ///
    /// Refreshing fixtures: re-download the `.dgst` and `.dgst.sig.*`
    /// files for a new release into the same directory and bump
    /// `REL_PREFIX` below.
    #[test]
    fn production_signatories_offline() {
        const DGST: &[u8] =
            include_bytes!("../../quil-node/tests/fixtures/release/node-2.1.0.22-linux-amd64.dgst");
        // (one-based signatory index, signature bytes) pairs for
        // every `.dgst.sig.N` present in the release. Quorum on N=17
        // is 7; the published set has exactly 7 here.
        let sigs: &[(usize, &[u8])] = &[
            (
                1,
                include_bytes!(
                    "../../quil-node/tests/fixtures/release/node-2.1.0.22-linux-amd64.dgst.sig.1"
                ),
            ),
            (
                2,
                include_bytes!(
                    "../../quil-node/tests/fixtures/release/node-2.1.0.22-linux-amd64.dgst.sig.2"
                ),
            ),
            (
                10,
                include_bytes!(
                    "../../quil-node/tests/fixtures/release/node-2.1.0.22-linux-amd64.dgst.sig.10"
                ),
            ),
            (
                13,
                include_bytes!(
                    "../../quil-node/tests/fixtures/release/node-2.1.0.22-linux-amd64.dgst.sig.13"
                ),
            ),
            (
                14,
                include_bytes!(
                    "../../quil-node/tests/fixtures/release/node-2.1.0.22-linux-amd64.dgst.sig.14"
                ),
            ),
            (
                16,
                include_bytes!(
                    "../../quil-node/tests/fixtures/release/node-2.1.0.22-linux-amd64.dgst.sig.16"
                ),
            ),
            (
                17,
                include_bytes!(
                    "../../quil-node/tests/fixtures/release/node-2.1.0.22-linux-amd64.dgst.sig.17"
                ),
            ),
        ];

        let mut valid = 0;
        for (one_idx, sig) in sigs {
            let pk_hex = SIGNATORIES[one_idx - 1];
            let pk_bytes = hex::decode(pk_hex).expect("signatory hex");
            let pubkey = PublicKey::try_from(pk_bytes.as_slice()).expect("ed448 key parse");
            assert!(
                pubkey.verify(DGST, sig, None).is_ok(),
                "signatory #{} ({}…) failed to verify against committed .dgst fixture",
                one_idx,
                &pk_hex[..16]
            );
            valid += 1;
        }
        let required = quorum_required(SIGNATORIES.len());
        assert!(
            valid >= required,
            "fixture set under quorum: {} valid, need {}",
            valid,
            required
        );
    }

    /// Network-gated test against an actual published release.
    /// Downloads only `.dgst` and `.dgst.sig.N` (small files), then:
    /// - Asserts every present signature validates against the
    /// production [`SIGNATORIES`] using the same Ed448 verify call
    /// the live `verify_release_signatures` path uses.
    /// - Asserts quorum is met by the present signatures.
    ///
    /// We deliberately do **not** download the binary itself (hundreds
    /// of megabytes); the `synthetic_round_trip` and
    /// `tampered_binary_rejected` tests cover the digest-vs-binary
    /// path. This test specifically guards the signatory list and
    /// Ed448 verify implementation against published wire data.
    ///
    /// **Run manually**: `cargo test -p quil-crypto \
    /// release_check::tests::production_release_signatures \
    /// -- --ignored --nocapture`
    #[test]
    #[ignore = "fetches files from releases.quilibrium.com — run on demand"]
    fn production_release_signatures() {
        // Pinned to a published version. Bump as releases ship.
        const REL: &str = "2.1.0.21";
        const PLATFORM: &str = "linux-amd64";
        let base = format!("https://releases.quilibrium.com/node-{}-{}", REL, PLATFORM);

        let dgst = http_get(&format!("{}.dgst", base)).expect("download .dgst");
        let dgst_str = std::str::from_utf8(&dgst).expect(".dgst utf-8");
        eprintln!("dgst: {}", dgst_str.trim());

        let mut valid = 0usize;
        let mut present = 0usize;
        for (zero_idx, pk_hex) in SIGNATORIES.iter().enumerate() {
            let one_idx = zero_idx + 1;
            let sig = match http_get(&format!("{}.dgst.sig.{}", base, one_idx)) {
                Ok(b) => b,
                Err(_) => continue,
            };
            present += 1;
            let pk_bytes = hex::decode(pk_hex).expect("signatory hex");
            let pubkey = PublicKey::try_from(pk_bytes.as_slice()).expect("signatory ed448 key");
            assert!(
                pubkey.verify(&dgst, &sig, None).is_ok(),
                "signatory #{} ({}…) failed to verify against published .dgst",
                one_idx,
                &pk_hex[..16]
            );
            valid += 1;
        }
        let required = quorum_required(SIGNATORIES.len());
        eprintln!(
            "release {} {}: present={} valid={} required={} total={}",
            REL,
            PLATFORM,
            present,
            valid,
            required,
            SIGNATORIES.len()
        );
        assert!(
            valid >= required,
            "quorum not met for release {}: {} valid, need {}",
            REL,
            valid,
            required
        );
    }

    fn http_get(url: &str) -> Result<Vec<u8>, String> {
        // Minimal blocking HTTP — uses `ureq` if available, otherwise
        // falls back to `curl`. Avoids pulling reqwest into the crate
        // dep graph just for one ignored test.
        match std::process::Command::new("curl")
            .args(["-fsSL", url])
            .output()
        {
            Ok(out) if out.status.success() => Ok(out.stdout),
            Ok(out) => Err(format!("curl {}: exit {}", url, out.status)),
            Err(e) => Err(format!("spawn curl: {}", e)),
        }
    }

    /// A release-origin attacker serves an older quorum-signed release under
    /// the newer release's file name.
    #[test]
    fn reproduces_relabelled_release_passes_self_check() {
        use ed448_rust::{PrivateKey, KEY_LENGTH};
        let tmp = tempfile::TempDir::new().unwrap();
        let exe = tmp.path().join("node-2.1.0.25-linux-amd64");
        std::fs::write(&exe, b"older release").unwrap();
        let digest: [u8; 32] = Sha3_256::digest(b"older release").into();
        let dgst = format!(
            "SHA3-256(node-2.1.0.24-linux-amd64)= {}\n",
            hex::encode(digest)
        );
        std::fs::write(append_suffix(&exe, ".dgst"), &dgst).unwrap();
        let sk = PrivateKey::from([0xB2u8; KEY_LENGTH]);
        let sig = sk.sign(dgst.as_bytes(), None).unwrap();
        std::fs::write(append_suffix(&exe, ".dgst.sig.1"), sig).unwrap();
        let pk_hex = hex::encode(PublicKey::from(&sk).as_byte());
        let result = verify_release_signatures_with(&exe, &[pk_hex.as_str()]);
        assert!(
            result.is_err(),
            "release signed for node-2.1.0.24 passed the self-check as \
             node-2.1.0.25-linux-amd64: {result:?}"
        );
    }

    /// A test signer with a fixed seed, and its public key (hex).
    fn test_signer(seed: u8) -> (ed448_rust::PrivateKey, String) {
        let sk = ed448_rust::PrivateKey::from([seed; ed448_rust::KEY_LENGTH]);
        let pk = hex::encode(PublicKey::from(&sk).as_byte());
        (sk, pk)
    }

    /// A node release installed under `root` as
    /// `<root>/bin/node/1.2.3/node-1.2.3-linux-amd64`, its `.dgst` signed
    /// by `signers` as `.dgst.sig.1..`.
    fn installed_release(root: &Path, signers: &[&ed448_rust::PrivateKey]) -> PathBuf {
        let file = "node-1.2.3-linux-amd64";
        let dir = root.join("bin").join("node").join("1.2.3");
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(file);
        let exe_bytes = b"a node release";
        std::fs::write(&exe, exe_bytes).unwrap();
        let digest: [u8; 32] = Sha3_256::digest(exe_bytes).into();
        let dgst = format!("SHA3-256({file})= {}\n", hex::encode(digest));
        std::fs::write(append_suffix(&exe, ".dgst"), &dgst).unwrap();
        for (i, sk) in signers.iter().enumerate() {
            let sig = sk.sign(dgst.as_bytes(), None).unwrap();
            std::fs::write(append_suffix(&exe, &format!(".dgst.sig.{}", i + 1)), sig).unwrap();
        }
        exe
    }

    /// Store a release source trusting `key` in the install root `root`.
    fn store_source(root: &Path, key: &str) {
        std::fs::write(
            root.join(RELEASE_SOURCE_FILE),
            format!("url: https://releases.example.org\nkeys:\n- {key}\nquorum: 1\n"),
        )
        .unwrap();
    }

    /// Every path root-owned and writable only by root.
    fn root_only(_: &Path) -> std::io::Result<(u32, u32)> {
        Ok((0, 0o755))
    }

    /// A release file `file` in `dir`, its `.dgst` labelled `label` and
    /// signed by `signers` as `.dgst.sig.1..`.
    fn signed_as(
        dir: &Path,
        file: &str,
        label: &str,
        signers: &[ed448_rust::PrivateKey],
    ) -> PathBuf {
        let exe = dir.join(file);
        std::fs::write(&exe, b"a node release").unwrap();
        let digest: [u8; 32] = Sha3_256::digest(b"a node release").into();
        let dgst = format!("SHA3-256({label})= {}\n", hex::encode(digest));
        std::fs::write(append_suffix(&exe, ".dgst"), &dgst).unwrap();
        for (i, sk) in signers.iter().enumerate() {
            let sig = sk.sign(dgst.as_bytes(), None).unwrap();
            std::fs::write(append_suffix(&exe, &format!(".dgst.sig.{}", i + 1)), sig).unwrap();
        }
        exe
    }

    /// A signed node release installed under another name, as an installer
    /// that names it `quilibrium-node` does, passes the node's self-check:
    /// its label names this build's release.
    #[test]
    fn a_signed_node_release_renamed_passes_the_node_self_check() {
        let tmp = tempfile::TempDir::new().unwrap();
        let release = release_file_name("node");
        let (signers, keys) = official_signers();
        let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
        let exe = signed_as(tmp.path(), "quilibrium-node", &release, &signers);
        let by_name = verify_release(&exe, &keys, &root_only);
        assert!(
            matches!(by_name, Err(ReleaseCheckError::NameMismatch { .. })),
            "premise: the file-name binding refuses the renamed release: {by_name:?}"
        );
        let checked = verify_release_as(&exe, &keys, &root_only, &release);
        println!("REACH release label check: {release} as quilibrium-node: {checked:?}");
        assert_eq!(
            checked.as_ref().ok(),
            Some(&SelfCheck::Verified(5)),
            "renamed_refused: {checked:?}"
        );
    }

    /// A signed release labelled `signed_for`, installed as
    /// `quilibrium-node`, is refused by the node's self-check on its label,
    /// and the error names the label this build expects.
    fn node_self_check_refuses(signed_for: &str, tag: &str) {
        let tmp = tempfile::TempDir::new().unwrap();
        let release = release_file_name("node");
        assert_ne!(signed_for, release, "premise: another release");
        let (signers, keys) = official_signers();
        let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
        let exe = signed_as(tmp.path(), "quilibrium-node", signed_for, &signers);
        let checked = verify_release_as(&exe, &keys, &root_only, &release);
        println!("REACH release label check: {signed_for} as quilibrium-node: {checked:?}");
        let Err(err) = checked else {
            panic!("{tag}: {signed_for} passed as {release}");
        };
        assert!(err.is_name_mismatch(), "{err:?}");
        match &err {
            ReleaseCheckError::NameMismatch {
                label, expected, ..
            } => {
                assert_eq!(label, &format!("SHA3-256({signed_for})="));
                assert_eq!(expected, &format!("SHA3-256({release})="));
            }
            other => panic!("expected NameMismatch, got {other:?}"),
        }
        assert!(
            err.to_string().contains(&format!("SHA3-256({release})=")),
            "{err}"
        );
    }

    /// This build's release name split as `(kind, version, os, arch)`.
    fn node_release_parts() -> (String, String, String, String) {
        let release = release_file_name("node");
        let parts: Vec<&str> = release.split('-').collect();
        assert_eq!(parts.len(), 4, "{release}");
        assert_eq!(parts[1], VERSION_STRING);
        (
            parts[0].into(),
            parts[1].into(),
            parts[2].into(),
            parts[3].into(),
        )
    }

    /// A release signed for another version stays refused.
    #[test]
    fn the_node_self_check_refuses_another_versions_label() {
        let (kind, _, os, arch) = node_release_parts();
        node_self_check_refuses(
            &format!("{kind}-1.0.0.0-{os}-{arch}"),
            "other_version_passed",
        );
    }

    /// A release signed for another platform stays refused.
    #[test]
    fn the_node_self_check_refuses_another_platforms_label() {
        let (kind, version, os, arch) = node_release_parts();
        let other = if arch == "amd64" { "arm64" } else { "amd64" };
        node_self_check_refuses(
            &format!("{kind}-{version}-{os}-{other}"),
            "other_arch_passed",
        );
        let other = if os == "linux" { "darwin" } else { "linux" };
        node_self_check_refuses(
            &format!("{kind}-{version}-{other}-{arch}"),
            "other_os_passed",
        );
    }

    /// A qclient release stays refused by the node.
    #[test]
    fn the_node_self_check_refuses_a_qclient_label() {
        let (_, version, os, arch) = node_release_parts();
        node_self_check_refuses(&format!("qclient-{version}-{os}-{arch}"), "qclient_passed");
    }

    /// A release the stored release source signed, installed under another
    /// name, passes the node's self-check on its release label too.
    #[test]
    fn a_source_signed_node_release_renamed_passes_the_node_self_check() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let release = release_file_name("node");
        let dir = root.join("bin").join("node").join(VERSION_STRING);
        std::fs::create_dir_all(&dir).unwrap();
        let (sk, pk) = test_signer(0xC7);
        let exe = signed_as(&dir, "quilibrium-node", &release, &[sk]);
        store_source(&root, &pk);
        let (_, official) = official_signers();
        let official: Vec<&str> = official.iter().map(String::as_str).collect();
        let checked = verify_release_as(&exe, &official, &root_only, &release);
        println!("REACH release label check: {release} under the source: {checked:?}");
        assert_eq!(
            checked.as_ref().ok(),
            Some(&SelfCheck::VerifiedBySource {
                valid: 1,
                file: root.join(RELEASE_SOURCE_FILE),
            }),
            "source_renamed_refused: {checked:?}"
        );
    }

    /// A label refusal under the stored source still reads as a signed
    /// release of another file, not a build from source.
    #[test]
    fn a_label_refusal_is_a_name_mismatch_through_the_source() {
        let mismatch = || ReleaseCheckError::NameMismatch {
            path: PathBuf::from("x.dgst"),
            label: "SHA3-256(y)=".into(),
            file: "x".into(),
            expected: "SHA3-256(x)=".into(),
        };
        let quorum = ReleaseCheckError::QuorumNotMet {
            valid: 0,
            required: 1,
            total: 1,
        };
        assert!(mismatch().is_name_mismatch());
        assert!(!quorum.is_name_mismatch());
        let refused = ReleaseCheckError::SourceRefused {
            official: Box::new(mismatch()),
            detail: String::new(),
        };
        let not_under = ReleaseCheckError::NotUnderSource {
            official: Box::new(mismatch()),
            file: PathBuf::new(),
            under: Box::new(quorum),
        };
        println!("REACH release label check: {refused}; {not_under}");
        assert!(
            refused.is_name_mismatch(),
            "source_mismatch_lost: {refused}"
        );
        assert!(
            not_under.is_name_mismatch(),
            "source_mismatch_lost: {not_under}"
        );
    }

    /// A label refusal names every label that passes, the compiled
    /// release's and the file's own, and the operator's action; any other
    /// refusal asks whether the binary is a build from source.
    #[test]
    fn a_label_refusal_names_the_labels_that_pass_and_the_action() {
        let mismatch = |expected: &str| ReleaseCheckError::NameMismatch {
            path: PathBuf::from("quilibrium-node.dgst"),
            label: "SHA3-256(node-0.0.1-linux-amd64)=".into(),
            file: "quilibrium-node".into(),
            expected: expected.into(),
        };
        let renamed = mismatch("SHA3-256(node-2.1.0.25-linux-amd64)=").to_string();
        assert!(
            renamed.ends_with(
                "expected \"SHA3-256(node-2.1.0.25-linux-amd64)=\" or \
                 \"SHA3-256(quilibrium-node)=\""
            ),
            "{renamed}"
        );
        let own = mismatch("SHA3-256(quilibrium-node)=").to_string();
        assert!(
            own.ends_with("expected \"SHA3-256(quilibrium-node)=\""),
            "{own}"
        );
        assert_eq!(mismatch("x").hint(), NAME_MISMATCH_HINT);
        let quorum = ReleaseCheckError::QuorumNotMet {
            valid: 0,
            required: 1,
            total: 1,
        };
        assert_eq!(quorum.hint(), SELF_CHECK_HINT);
    }

    /// A renamed release the stored release source signed for another
    /// release is a signed release of another file, never a build from
    /// source: the official signatories refuse it, and the source's
    /// signature verifies but its label names another release.
    #[test]
    fn a_source_signed_release_of_another_file_is_a_name_mismatch() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let release = release_file_name("node");
        let (kind, _, os, arch) = node_release_parts();
        let other = format!("{kind}-1.0.0.0-{os}-{arch}");
        let dir = root.join("bin").join("node").join(VERSION_STRING);
        std::fs::create_dir_all(&dir).unwrap();
        let (sk, pk) = test_signer(0xC9);
        let exe = signed_as(&dir, "quilibrium-node", &other, &[sk]);
        store_source(&root, &pk);
        let (_, official) = official_signers();
        let official: Vec<&str> = official.iter().map(String::as_str).collect();
        let checked = verify_release_as(&exe, &official, &root_only, &release);
        println!("REACH release label check: {other} under the source: {checked:?}");
        let Err(err) = checked else {
            panic!("premise: {other} passed as {release}");
        };
        assert!(
            matches!(
                &err,
                ReleaseCheckError::NotUnderSource { official, under, .. }
                    if !official.is_name_mismatch()
                        && matches!(**under, ReleaseCheckError::NameMismatch { .. })
            ),
            "premise: refused on the source's label: {err:?}"
        );
        assert!(err.is_name_mismatch(), "source_label_lost: {err}");
    }

    /// Go's spelling of each release platform, on every host: the CI host
    /// checks only its own.
    #[test]
    fn release_platforms_are_spelled_as_go_spells_them() {
        let spelled = [
            go_os("linux"),
            go_os("macos"),
            go_arch("x86_64"),
            go_arch("aarch64"),
        ];
        println!("REACH release label check: platforms {spelled:?}");
        assert_eq!(
            spelled,
            ["linux", "darwin", "amd64", "arm64"],
            "go_spelling_wrong"
        );
        assert_eq!(
            release_file_name("node"),
            format!(
                "node-{VERSION_STRING}-{}-{}",
                go_os(std::env::consts::OS),
                go_arch(std::env::consts::ARCH)
            )
        );
    }

    /// Official signatories for the fixtures below.
    fn official_signers() -> (Vec<ed448_rust::PrivateKey>, Vec<String>) {
        (0xB0u8..0xB5).map(test_signer).unzip()
    }

    /// A node release signed by the release source stored in its install
    /// root starts with the check on, under that source's key.
    #[test]
    fn a_release_signed_by_its_install_source_starts() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let (sk, pk) = test_signer(0xC1);
        let exe = installed_release(&root, &[&sk]);
        store_source(&root, &pk);
        let (_, official) = official_signers();
        let official: Vec<&str> = official.iter().map(String::as_str).collect();
        assert!(verify_release_signatures_with(&exe, &official).is_err());
        let checked = verify_release(&exe, &official, &root_only);
        assert_eq!(
            checked.as_ref().ok(),
            Some(&SelfCheck::VerifiedBySource {
                valid: 1,
                file: root.join(RELEASE_SOURCE_FILE),
            }),
            "custom_refused: {checked:?}"
        );
    }

    /// The release source is refused, and the release with it, when the
    /// file or a directory above it is not root's or others can write it.
    #[test]
    fn an_install_source_others_can_write_is_refused() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let (sk, pk) = test_signer(0xC1);
        let exe = installed_release(&root, &[&sk]);
        store_source(&root, &pk);
        let (_, official) = official_signers();
        let official: Vec<&str> = official.iter().map(String::as_str).collect();
        let source = root.join(RELEASE_SOURCE_FILE);
        for (what, at, owner_mode) in [
            ("file writable by others", source.clone(), (0, 0o666)),
            ("file owned by uid 1000", source.clone(), (1000, 0o644)),
            ("install root group-writable", root.clone(), (0, 0o775)),
        ] {
            let stat = move |p: &Path| -> std::io::Result<(u32, u32)> {
                Ok(if p == at.as_path() {
                    owner_mode
                } else {
                    (0, 0o755)
                })
            };
            match verify_release(&exe, &official, &stat) {
                Ok(checked) => panic!("writable_source_started: {what}: {checked:?}"),
                Err(e) => assert!(
                    e.to_string().contains("writable only by root"),
                    "writable_source_unnamed: {what}: {e}"
                ),
            }
        }
    }

    /// The account whose install tree a test starts from.
    const X: u32 = 1000;
    /// Any other account.
    const Z: u32 = 2000;
    /// The uid the test host shows for an owner it cannot name.
    const UNMAPPED: u32 = 65534;

    /// `owner`'s install tree under root's directories: a release signed by
    /// a custom key and the source trusting it, their owners and modes as a
    /// host would show them.
    struct Tree {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        exe: PathBuf,
        source: PathBuf,
        owner: u32,
        /// `(path, owner uid, mode)` of the paths that differ.
        other: Vec<(PathBuf, u32, u32)>,
        /// Whether root starts the release.
        is_root: bool,
        /// Whether the host's unmapped uid can be read.
        unmapped_known: bool,
    }

    impl Tree {
        fn new(owner: u32) -> Self {
            let tmp = tempfile::TempDir::new().unwrap();
            let root = std::fs::canonicalize(tmp.path()).unwrap().join("q");
            let (sk, pk) = test_signer(0xC1);
            let exe = installed_release(&root, &[&sk]);
            store_source(&root, &pk);
            Self {
                _tmp: tmp,
                source: root.join(RELEASE_SOURCE_FILE),
                root,
                exe,
                owner,
                other: Vec::new(),
                is_root: false,
                unmapped_known: true,
            }
        }

        /// The tree with `path` owned by `uid` with `mode`.
        fn with(mut self, path: &Path, uid: u32, mode: u32) -> Self {
            self.other.push((path.to_path_buf(), uid, mode));
            self
        }

        fn stat(&self, path: &Path) -> std::io::Result<(u32, u32)> {
            if let Some((_, uid, mode)) = self.other.iter().find(|(p, ..)| p == path) {
                return Ok((*uid, *mode));
            }
            let uid = if path.starts_with(&self.root) {
                self.owner
            } else {
                0
            };
            Ok((uid, 0o755))
        }

        /// Start the release, `during` running as the check reads the open
        /// source file.
        fn start_while(&self, during: &dyn Fn()) -> Result<SelfCheck, ReleaseCheckError> {
            self.start_with(StartCheck {
                stat: &|path| self.stat(path),
                open_stat: &|path, _| {
                    during();
                    self.stat(path)
                },
                is_root: self.is_root,
                unmapped_uids: &|| {
                    if self.unmapped_known {
                        Ok(vec![UNMAPPED])
                    } else {
                        Err("read overflowuid: denied".into())
                    }
                },
            })
        }

        fn start_with(&self, check: StartCheck) -> Result<SelfCheck, ReleaseCheckError> {
            let (_, official) = official_signers();
            let official: Vec<&str> = official.iter().map(String::as_str).collect();
            verify_release_to_start(&self.exe, &official, check)
        }

        fn start(&self) -> Result<SelfCheck, ReleaseCheckError> {
            self.start_while(&|| {})
        }

        /// Fail with `tag` unless the start is refused, saying each of
        /// `says`.
        #[track_caller]
        fn refused(&self, tag: &str, says: &[&str]) {
            match self.start() {
                Ok(checked) => panic!("{tag}: {checked:?}"),
                Err(e) => {
                    let e = e.to_string();
                    for part in says {
                        assert!(e.contains(part), "{tag}_unnamed: {part:?} not in {e}");
                    }
                }
            }
        }

        #[track_caller]
        fn starts(&self, tag: &str) {
            let checked = self.start();
            assert!(
                matches!(checked, Ok(SelfCheck::VerifiedBySource { valid: 1, .. })),
                "{tag}: {checked:?}"
            );
        }
    }

    /// Whoever runs it, a release starts under the source of the account
    /// that owns the whole tree: run by another account, copied by one
    /// (the copy is its own) or copied by root with the owners kept.
    #[test]
    fn a_release_starts_under_its_owners_source() {
        for (what, owner) in [
            ("another account runs it", X),
            ("another account's copy", Z),
            ("root's copy, owners kept", X),
        ] {
            println!("{what}");
            Tree::new(owner).starts("owners_source_refused");
        }
    }

    /// Root's source starts a release of any owner, as before: for root, and
    /// where the unmapped uid cannot be read.
    #[test]
    fn a_users_release_starts_under_roots_source() {
        let mut tree = Tree::new(0);
        let exe = tree.exe.clone();
        tree = tree.with(&exe, X, 0o775);
        tree.unmapped_known = false;
        for is_root in [false, true] {
            tree.is_root = is_root;
            tree.starts("roots_source_refused");
        }
    }

    /// A source another account planted is refused.
    #[test]
    fn a_source_of_a_third_account_is_refused() {
        let tree = Tree::new(X);
        let source = tree.source.clone();
        let path = source.display().to_string();
        tree.with(&source, Z, 0o644).refused(
            "third_accounts_source_started",
            &[&path, "owner uid 2000", "sudo chown 1000"],
        );
    }

    /// A user's source does not decide whether root's binary starts.
    #[test]
    fn a_users_source_beside_roots_binary_is_refused() {
        let tree = Tree::new(X);
        let exe = tree.exe.clone();
        tree.with(&exe, 0, 0o755).refused(
            "users_source_started_roots_binary",
            &["must be owned by root", "owner uid 1000"],
        );
    }

    /// One directory of another account, above the source or above the
    /// binary alone, is enough to replace what is in it.
    #[test]
    fn a_parent_of_a_third_account_is_refused() {
        for above_binary_only in [false, true] {
            let tree = Tree::new(X);
            let parent = if above_binary_only {
                tree.exe.parent().unwrap().to_path_buf()
            } else {
                tree.root.clone()
            };
            let path = parent.display().to_string();
            let tag = if above_binary_only {
                "third_accounts_binary_dir_started"
            } else {
                "third_accounts_source_dir_started"
            };
            tree.with(&parent, Z, 0o755)
                .refused(tag, &[&path, "owner uid 2000"]);
        }
    }

    /// A directory made under umask 002 is refused with the command that
    /// closes it.
    #[test]
    fn a_parent_others_can_write_is_refused_with_its_fix() {
        for (mode, who) in [(0o775, "g"), (0o777, "go"), (0o757, "o")] {
            let tree = Tree::new(X);
            let root = tree.root.clone();
            let fix = format!("run 'chmod {who}-w {}'", root.display());
            tree.with(&root, X, mode)
                .refused("writable_parent_started", &[&fix, "owner uid 1000"]);
        }
    }

    /// In a sticky directory such as /tmp anyone may create the next name;
    /// it is not one to change the mode of.
    #[test]
    fn a_sticky_parent_is_refused() {
        let tree = Tree::new(X);
        let tmp = tree.root.parent().unwrap().to_path_buf();
        tree.with(&tmp, 0, 0o1777).refused(
            "sticky_parent_started",
            &["mode 1777", "install in another directory"],
        );
    }

    /// The write access a POSIX access list gives shows in the group bits.
    #[test]
    fn a_source_an_access_list_opens_is_refused() {
        let tree = Tree::new(X);
        let source = tree.source.clone();
        let fix = format!("run 'chmod g-w {}'", source.display());
        tree.with(&source, X, 0o664)
            .refused("access_list_started", &[&fix]);
    }

    /// Neither a source that is a link nor one in a directory that is a
    /// link into another account's is taken.
    #[cfg(unix)]
    #[test]
    fn a_linked_source_is_refused() {
        use quil_config::release_source::load_release_source_to_start;
        let tree = Tree::new(X);
        let kept = tree.root.join("kept.yaml");
        std::fs::rename(&tree.source, &kept).unwrap();
        std::os::unix::fs::symlink(&kept, &tree.source).unwrap();
        tree.refused("linked_source_started", &["is not a regular file"]);

        let theirs = tree.root.parent().unwrap().join("theirs");
        std::fs::create_dir(&theirs).unwrap();
        std::fs::rename(&kept, theirs.join(RELEASE_SOURCE_FILE)).unwrap();
        let link = tree.root.join("link");
        std::os::unix::fs::symlink(&theirs, &link).unwrap();
        let (path, exe) = (link.join(RELEASE_SOURCE_FILE), tree.exe.clone());
        let tree = tree.with(&theirs, Z, 0o755);
        let check = StartCheck {
            stat: &|path| tree.stat(path),
            open_stat: &|_, _| Ok((X, 0o644)),
            is_root: false,
            unmapped_uids: &|| Ok(vec![UNMAPPED]),
        };
        match load_release_source_to_start(&path, &exe, check) {
            Ok(source) => panic!("linked_parent_started: {source:?}"),
            Err(e) => assert!(e.contains("owner uid 2000"), "{e}"),
        }
    }

    /// A source swapped for a link after its path was checked is not
    /// followed.
    #[cfg(unix)]
    #[test]
    fn a_source_swapped_for_a_link_is_not_followed() {
        let tree = Tree::new(X);
        let kept = tree.root.join("kept.yaml");
        std::fs::copy(&tree.source, &kept).unwrap();
        let check = StartCheck {
            stat: &|path| {
                if path == tree.exe && !tree.source.is_symlink() {
                    std::fs::remove_file(&tree.source)?;
                    std::os::unix::fs::symlink(&kept, &tree.source)?;
                }
                tree.stat(path)
            },
            open_stat: &|path, _| tree.stat(path),
            is_root: false,
            unmapped_uids: &|| Ok(vec![UNMAPPED]),
        };
        let checked = tree.start_with(check);
        assert!(tree.source.is_symlink(), "premise: the source was swapped");
        match checked {
            Ok(checked) => panic!("swapped_link_followed: {checked:?}"),
            Err(e) => assert!(e.to_string().contains("open "), "{e}"),
        }
    }

    /// The text comes from the file whose owner was checked, not from the
    /// one that took its name since.
    #[test]
    fn a_source_swapped_after_its_check_is_not_read() {
        let tree = Tree::new(X);
        let (_, other) = test_signer(0xC2);
        let checked = tree.start_while(&|| {
            std::fs::remove_file(&tree.source).unwrap();
            store_source(&tree.root, &other);
        });
        let now = std::fs::read_to_string(&tree.source).unwrap();
        assert!(now.contains(&other), "premise: the source was swapped");
        assert!(
            matches!(checked, Ok(SelfCheck::VerifiedBySource { valid: 1, .. })),
            "swapped_source_read: {checked:?}"
        );
    }

    /// The owner checked is the open file's, whatever its path shows.
    #[test]
    fn the_open_source_files_owner_counts() {
        let tree = Tree::new(X);
        let check = StartCheck {
            stat: &|path| tree.stat(path),
            open_stat: &|_, _| Ok((Z, 0o644)),
            is_root: false,
            unmapped_uids: &|| Ok(vec![UNMAPPED]),
        };
        match tree.start_with(check) {
            Ok(checked) => panic!("open_owner_ignored: {checked:?}"),
            Err(e) => assert!(e.to_string().contains("owner uid 2000"), "{e}"),
        }
    }

    /// A hard link to another account's binary, put beside the linker's own
    /// source, does not start under that source.
    #[test]
    fn a_binary_linked_into_another_accounts_tree_is_refused() {
        let tree = Tree::new(Z);
        let exe = tree.exe.clone();
        tree.with(&exe, X, 0o755)
            .refused("hard_linked_binary_started", &["owner uid 2000"]);
    }

    /// Root takes no user's source, though that user owns the binary too.
    #[test]
    fn root_does_not_start_under_a_users_source() {
        let mut tree = Tree::new(X);
        tree.is_root = true;
        tree.refused(
            "root_started_users_source",
            &["must be owned by root", "run without sudo"],
        );
    }

    /// Two files whose owners the system cannot name may be two accounts'.
    #[test]
    fn unmapped_owners_are_refused() {
        Tree::new(UNMAPPED).refused("unmapped_owner_started", &["shows as uid 65534"]);
    }

    /// Not knowing which uid stands for unmapped owners refuses the source.
    #[test]
    fn an_unreadable_unmapped_uid_is_refused() {
        let mut tree = Tree::new(X);
        tree.unmapped_known = false;
        tree.refused("unknown_unmapped_uid_started", &["read overflowuid"]);
    }

    /// With no release source stored, a release the signatories do not
    /// sign is refused as before.
    #[test]
    fn a_custom_release_without_an_install_source_is_refused() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let (sk, _) = test_signer(0xC1);
        let exe = installed_release(&root, &[&sk]);
        let (_, official) = official_signers();
        let official: Vec<&str> = official.iter().map(String::as_str).collect();
        let checked = verify_release(&exe, &official, &root_only);
        assert!(
            matches!(checked, Err(ReleaseCheckError::BadSignature { idx: 1, .. })),
            "missing_source_accepted: {checked:?}"
        );
    }

    /// An official release still starts under the signatories when a
    /// release source naming other keys is stored beside it.
    #[test]
    fn an_official_release_starts_beside_an_install_source() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let (official_sks, official) = official_signers();
        let signers: Vec<&ed448_rust::PrivateKey> = official_sks.iter().collect();
        let exe = installed_release(&root, &signers);
        let (_, other) = test_signer(0xC1);
        store_source(&root, &other);
        let official: Vec<&str> = official.iter().map(String::as_str).collect();
        let checked = verify_release(&exe, &official, &root_only);
        assert_eq!(
            checked.as_ref().ok(),
            Some(&SelfCheck::Verified(5)),
            "official_refused: {checked:?}"
        );
    }
}
