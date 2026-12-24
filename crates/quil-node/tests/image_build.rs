//! The source commit an image build names: node/build.sh reads it from the
//! few `.git` files the build context holds (docker/*.dockerignore).

use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

const SHA1: &str = "0123456789abcdef0123456789abcdef01234567";

/// Runs git in `dir`, with an author and no signing; its output.
fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@t", "-c"])
        .args(["commit.gpgsign=false", "-C"])
        .arg(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn head_of(dir: &Path) -> String {
    git(dir, &["rev-parse", "HEAD"]).trim().to_string()
}

/// A checkout with one commit, and its HEAD.
fn checkout(dir: &Path) -> String {
    git(dir, &["init", "-q"]);
    git(dir, &["commit", "-q", "--allow-empty", "-m", "a"]);
    head_of(dir)
}

/// Runs node/build.sh with a stub cargo that saves the commit it was given,
/// as an image build runs it: `git_dir` is the context's `.git`, `argument`
/// the build argument, empty when not passed. Returns that commit and the
/// script's output.
fn image_build(git_dir: &Path, argument: &str) -> (String, Output) {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let cargo = root.join("bin/cargo");
    fs::create_dir(root.join("bin")).unwrap();
    fs::write(
        &cargo,
        "#!/bin/sh\nset -e\nprintf %s \"$QUIL_BUILD_COMMIT\" > commit\n\
         mkdir -p target/stub/release\necho node > target/stub/release/quil-node\n",
    )
    .unwrap();
    fs::set_permissions(&cargo, fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::var("PATH").unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../node/build.sh");
    let out = Command::new("bash")
        .arg(script)
        .env("PATH", format!("{}:{path}", root.join("bin").display()))
        .env("ROOT_DIR", root)
        .env("TARGET_TRIPLE", "stub")
        .env("QUIL_PLATFORM", "stub")
        .env("CARGO_PROFILE", "release")
        .env("QUIL_SOURCE_GIT", git_dir)
        .env("QUIL_BUILD_COMMIT", argument)
        .env_remove("CARGO_FEATURES")
        .env_remove("CRATE_NAME")
        .env_remove("BIN_NAME")
        .env_remove("OUT_BIN_NAME")
        .env_remove("OUT_BASE_DIR")
        .output()
        .expect("run node/build.sh");
    eprintln!("{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "BUILD-FAILED {:?}", out.status);
    assert!(root.join("node/build/stub/node").is_file(), "no node built");
    (fs::read_to_string(root.join("commit")).unwrap(), out)
}

/// The commit an image build without the argument passes to cargo.
fn image_commit(git_dir: &Path) -> String {
    image_build(git_dir, "").0
}

#[test]
fn an_image_build_reads_the_branch() {
    let dir = tempfile::tempdir().unwrap();
    let head = checkout(dir.path());
    git(dir.path(), &["checkout", "-q", "-b", "fix/a"]);
    let git_dir = dir.path().join(".git");
    assert_eq!(
        image_commit(&git_dir),
        format!("{head}+unchecked"),
        "IMAGE-BRANCH"
    );
}

#[test]
fn an_image_build_reads_a_packed_branch() {
    let dir = tempfile::tempdir().unwrap();
    let head = checkout(dir.path());
    // A branch whose name ends in the other's, listed first.
    git(dir.path(), &["checkout", "-q", "-b", "a/refs/heads/b"]);
    git(
        dir.path(),
        &["commit", "-q", "--allow-empty", "-m", "other"],
    );
    git(dir.path(), &["checkout", "-q", "-b", "b", &head]);
    git(dir.path(), &["pack-refs", "--all"]);
    let git_dir = dir.path().join(".git");
    assert!(!git_dir.join("refs/heads/b").exists(), "not packed");
    assert_eq!(
        image_commit(&git_dir),
        format!("{head}+unchecked"),
        "IMAGE-PACKED"
    );
    // A later commit writes a loose ref; the packed one is then stale.
    git(dir.path(), &["commit", "-q", "--allow-empty", "-m", "next"]);
    let next = head_of(dir.path());
    assert_ne!(next, head);
    assert_eq!(
        image_commit(&git_dir),
        format!("{next}+unchecked"),
        "IMAGE-STALE-PACKED"
    );
}

#[test]
fn an_image_build_reads_a_detached_head() {
    let dir = tempfile::tempdir().unwrap();
    let head = checkout(dir.path());
    git(dir.path(), &["checkout", "-q", "--detach"]);
    assert_eq!(
        image_commit(&dir.path().join(".git")),
        format!("{head}+unchecked"),
        "IMAGE-DETACHED"
    );
}

/// The build argument wins over the checkout and is passed on as given.
#[test]
fn an_image_build_keeps_the_argument() {
    let dir = tempfile::tempdir().unwrap();
    checkout(dir.path());
    let named = format!("{SHA1}+dirty");
    let (commit, _) = image_build(&dir.path().join(".git"), &named);
    assert_eq!(commit, named, "IMAGE-ARGUMENT");
}

/// Asserts that a build from `git_dir` succeeds without a commit and ends
/// its output by saying so, and why.
fn ends_unknown(git_dir: &Path, why: &str, label: &str) {
    let (commit, out) = image_build(git_dir, "");
    assert_eq!(commit, "", "{label}");
    let stderr = String::from_utf8(out.stderr).unwrap();
    let last: Vec<&str> = stderr.lines().rev().take(3).collect();
    assert!(
        last.len() == 3
            && last[2].starts_with("WARNING: SOURCE COMMIT UNKNOWN: ")
            && last[2].contains(why)
            && last[0].contains("--build-arg QUIL_BUILD_COMMIT=$(git rev-parse HEAD)"),
        "{label} {last:?}"
    );
}

/// A worktree's `.git` is a file naming a directory the context lacks.
#[test]
fn an_image_build_from_a_worktree_ends_with_the_reason() {
    let dir = tempfile::tempdir().unwrap();
    let main = dir.path().join("main");
    fs::create_dir(&main).unwrap();
    checkout(&main);
    git(&main, &["worktree", "add", "-q", "-b", "w", "../tree"]);
    ends_unknown(
        &dir.path().join("tree/.git"),
        "git worktree",
        "IMAGE-WORKTREE",
    );
}

#[test]
fn an_image_build_without_a_commit_ends_with_the_reason() {
    let dir = tempfile::tempdir().unwrap();
    ends_unknown(
        &dir.path().join(".git"),
        "no .git/HEAD",
        "IMAGE-MISSING checkout",
    );
    // A branch without a commit.
    git(dir.path(), &["init", "-q"]);
    ends_unknown(
        &dir.path().join(".git"),
        "has no commit",
        "IMAGE-MISSING branch",
    );
}
