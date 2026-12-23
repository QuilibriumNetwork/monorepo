//! What a proposal's execution of an unfinalized ancestor missed is what the
//! queue verifies: as that execution routed it, the missed proof first, and
//! no more of the ancestor's than finalized frames' jobs can wait for.
use super::*;
use quil_execution::manager::PreverifyCounts;

/// An unfinalized ancestor pauses the only prover of QUIL's shard; the next
/// carries a shield. The published registry routes the shield to that shard,
/// the ancestry's own executes it as a token operation: its proof is queued
/// all the same.
#[test]
fn a_proof_an_ancestor_uncovers_is_queued() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("release"), b"").unwrap();
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let member = quil_crypto::FalconSigner::generate();
    let fixture = || {
        token_fixture_judged(
            signer.public_key(),
            Some(held_worker(dir.path())),
            Arc::new(crate::test_support::AcceptAllKeyManager),
            |crdt| {
                legacy_coin(Some(crdt));
                let key = member.public_key();
                crate::genesis::seed_active_prover_on_filter(crdt, key, 1000, 0, &APPLICATION)
                    .unwrap();
            },
        )
    };
    let ahead = fixture();
    let rig = Rig::over(signer.clone(), fixture());
    let pause = MessageBundle {
        requests: vec![MessageRequest {
            timestamp: 0,
            request: Some(Request::Pause(quil_types::proto::global::ProverPause {
                filter: APPLICATION.to_vec(),
                frame_number: 1,
                public_key_signature_bls48581: Some(
                    quil_types::proto::keys::Bls48581AddressedSignature {
                        signature: vec![1; 666],
                        address: quil_crypto::poseidon::hash_bytes_to_32(member.public_key())
                            .unwrap()
                            .to_vec(),
                    },
                ),
            })),
        }],
        timestamp: 0,
    };
    let first = ancestor_of(&rig, &[canonical(&pause)]);
    assert_eq!(ahead.source.materialize(&first).unwrap().processed, 1);
    let mut second = state_frame(&ahead.source, 2, 42, id(&first));
    second
        .requests
        .push(crate::consensus_wire::decode_message_bundle_at(&raw(shield()), Some(2)).unwrap());
    body_root(&mut second);
    let route = |source: &FrameMaterializer| {
        let routed = source.routed_global_bundles(&second).unwrap();
        hex::encode(&routed[0].0)
    };
    assert_eq!(
        route(&ahead.source),
        hex::encode(APPLICATION),
        "setup: the pause uncovers the shard"
    );
    assert_ne!(
        route(&rig.source),
        hex::encode(APPLICATION),
        "setup: the published registry covers it"
    );
    rig.put(&first);
    rig.put(&second);
    let executor = executor(&rig);
    misses(&rig, &executor, &second);
    queue_ran();
    let next = attempt(&rig, &executor, &second);
    assert!(
        next.is_ok(),
        "UNCOVERED PROOF NOT QUEUED: the queue ran and the next proposal ended as {next:?}"
    );
    assert!(dir.path().join("started").exists(), "the worker judged it");
}

/// The line of a finalized frame's job in [`Crowded::order`].
const FRAME_JOB: &str = "frame";
/// Shields of coins this node does not hold, first in the ancestor:
/// execution refuses them before their proof.
const NOT_HELD: std::ops::Range<u8> = 0x01..0x19;
/// Shields that execute, few: each costs a debug build seconds, and an
/// attempt has a deadline. With the others, more than one attempt queues.
const HELD: std::ops::Range<u8> = 0x70..0x74;

/// A proposal over an ancestor its leader filled with unverified proofs
/// missed one, and a finalized frame's job was queued after it.
struct Crowded {
    dir: tempfile::TempDir,
    rig: Rig,
    executor: GlobalParentExecutor,
    ancestor: GlobalFrame,
}

impl Crowded {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let signer = Arc::new(quil_crypto::FalconSigner::generate());
        let worker = ordered_worker(dir.path());
        let fixture = token_fixture_seeded(signer.public_key(), Some(worker), |crdt| {
            for salt in HELD {
                legacy_coin_of(salt, Some(crdt));
            }
        });
        let rig = Rig::over(signer, fixture);
        let messages: Vec<_> = NOT_HELD.chain(HELD).map(|s| raw(shield_of(s))).collect();
        let ancestor = ancestor_of(&rig, &messages);
        rig.put(&ancestor);
        let executor = executor(&rig);
        misses(&rig, &executor, &ancestor);
        let order = dir.path().join("order");
        let job = Arc::new(move || {
            use std::io::Write as _;
            let mut order = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&order)
                .unwrap();
            writeln!(order, "{FRAME_JOB}").unwrap();
            PreverifyCounts {
                operations: 1,
                verified: 1,
                ..Default::default()
            }
        });
        assert!(
            crate::admission_verify::global().offer_for_frame([7; 32], 1, 1, job),
            "a finalized frame's job is always queued"
        );
        std::fs::write(dir.path().join("release"), b"").unwrap();
        queue_ran();
        Self {
            dir,
            rig,
            executor,
            ancestor,
        }
    }

    /// What the queue ran, in order: [`FRAME_JOB`], or the file holding the
    /// worker's request.
    fn order(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("order"))
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }
}

/// A worker that keeps each request in a file it names in `order`, holds
/// until `release` exists and accepts it.
fn ordered_worker(dir: &Path) -> WorkerVerifier {
    let script = dir.join("ordered.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncat > '{dir}/request.'$$\necho '{dir}/request.'$$ >> '{dir}/order'\n\
             while [ ! -e '{dir}/release' ]; do sleep 0.05; done\nexit 80\n",
            dir = dir.display(),
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    WorkerVerifier::new(script, 600, Duration::from_secs(600))
        .and_then(|w| w.with_concurrency(2))
        .unwrap()
}

/// The proof the proposal stopped at is verified first, whatever the
/// ancestor's leader put before it, and proposals get past all the others
/// within a few attempts.
#[test]
fn the_missed_proof_is_verified_before_the_ancestors_others() {
    let crowded = Crowded::new();
    let needed = legacy_coin_of(HELD.start, None);
    let verified: Vec<_> = crowded.order();
    let place = verified
        .iter()
        .filter(|line| *line != FRAME_JOB)
        .position(|request| {
            let request = std::fs::read(request).unwrap();
            request.windows(needed.len()).any(|part| part == needed)
        });
    assert_eq!(
        place,
        Some(0),
        "NEEDED PROOF BEHIND OTHERS: of {} verifications",
        verified.len()
    );
    // One attempt per queued set: 28 proofs in sets of 16.
    let (rig, executor, ancestor) = (&crowded.rig, &crowded.executor, &crowded.ancestor);
    let mut attempts = 1;
    while let Err(error) = attempt(rig, executor, ancestor) {
        attempts += 1;
        assert!(attempts <= 2, "NO PROGRESS: attempt {attempts}: {error:#}");
        queue_ran();
    }
}

/// A finalized frame's job queued behind an ancestor's many proofs waits for
/// the one running at most.
#[test]
fn an_ancestors_proofs_do_not_delay_a_finalized_frames_job() {
    let order = Crowded::new().order();
    let place = order.iter().position(|line| line == FRAME_JOB);
    assert!(
        place.is_some_and(|place| place <= 1),
        "FRAME JOB DELAYED: it ran at place {place:?} of {}",
        order.len()
    );
}
