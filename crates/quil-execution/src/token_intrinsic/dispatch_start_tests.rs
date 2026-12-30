//! What a node logs of a proof worker that does not start.
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

const SHARD: [u8; 40] = [0xa7; 40];

fn verify(worker: &WorkerVerifier) -> std::result::Result<bool, ClientError> {
    let policy = TokenPolicy::for_network(1);
    let mut operation = TYPE_LATTICE_SHIELD.to_be_bytes().to_vec();
    operation.resize(4_096, 1);
    worker_verdict(
        &VerdictRequest {
            worker,
            network: &policy.network,
            application: &domains::QUIL_TOKEN,
            bytes: &operation,
            limits: policy.limits,
            budget: policy.native_budget,
        },
        Duration::from_secs(600),
    )
}

/// A program that accepts every proof.
fn accepting(path: &Path) {
    std::fs::write(path, "#!/bin/sh\ncat > /dev/null\nexit 80\n").unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn a_worker_that_does_not_start_is_logged_once_until_it_starts_again() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("worker");
    let worker = WorkerVerifier::new(path.clone(), 5, Duration::from_secs(600))
        .unwrap()
        .for_lane(3);
    // Named through one clone, read through another.
    worker.clone().starts().name_shard(&SHARD);
    let lines = tests::logged(|| {
        for _ in 0..3 {
            let failed = verify(&worker.for_frame(Default::default()));
            assert!(
                matches!(failed, Err(ClientError::Process(WorkerError::Start(_)))),
                "harness: a missing program gave {failed:?}"
            );
        }
    });
    assert_eq!(lines.len(), 1, "START-REPEATS: {lines:#?}");
    for part in [
        "WARN".to_owned(),
        format!("path={}", path.display()),
        format!("shard={}", hex::encode(SHARD)),
        "reason=No such file".to_owned(),
        "correct proofWorker.path".to_owned(),
    ] {
        assert!(
            lines[0].contains(&part),
            "START-LINE lacks {part}: {lines:#?}"
        );
    }

    accepting(&path);
    let lines = tests::logged(|| {
        for _ in 0..2 {
            assert!(matches!(verify(&worker), Ok(true)));
        }
    });
    let recovered: Vec<_> = lines
        .iter()
        .filter(|line| line.contains("starts again"))
        .collect();
    assert_eq!(recovered.len(), 1, "START-RECOVERY: {lines:#?}");
    assert!(recovered[0].starts_with("INFO") && recovered[0].contains("failed_starts=3"));
}

/// Another manager's worker is another shard's: its failures are its own.
#[test]
fn each_managers_worker_reports_its_own_starts() {
    let directory = tempfile::tempdir().unwrap();
    let node =
        WorkerVerifier::new(directory.path().join("worker"), 5, Duration::from_secs(600)).unwrap();
    let (shard, global) = (node.for_lane(1), node.for_lane(2));
    shard.starts().name_shard(&SHARD);
    let lines = tests::logged(|| {
        assert!(verify(&shard).is_err());
        assert!(verify(&global).is_err());
    });
    assert_eq!(lines.len(), 2, "{lines:#?}");
    assert!(lines[0].contains(&hex::encode(SHARD)), "{lines:#?}");
    assert!(lines[1].contains("shard=GLOBAL"), "{lines:#?}");
}

#[test]
fn the_action_names_the_file_only_when_the_file_is_at_fault() {
    let action = |own, code| start_action(own, &std::io::Error::from_raw_os_error(code));
    // ENOENT, EACCES, ENOEXEC, ETXTBSY
    for file_error in [2, 13, 8, 26] {
        assert!(action(false, file_error).contains("proofWorker.path"));
        assert!(action(true, file_error).contains("/proc"));
    }
    // ENOMEM, EAGAIN, EMFILE
    for limit in [12, 11, 24] {
        assert!(action(true, limit).contains("limits"));
        assert_eq!(action(true, limit), action(false, limit));
    }
}
