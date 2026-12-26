//! `install-qclient.sh`: its release platform names and its macOS
//! signature links, run through bash with the script's functions only
//! (`INSTALL_QCLIENT_LIB=1` skips its `main`).
#![cfg(unix)]

use std::path::Path;
use std::process::{Command, Output};

/// Run `body` in bash after sourcing the script, with the variables `env`.
fn run(body: &str, env: &[(&str, &Path)]) -> Output {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../install-qclient.sh");
    let mut cmd = Command::new("bash");
    cmd.arg("-c")
        .arg(format!("source \"$0\"; {body}"))
        .arg(script)
        .env("INSTALL_QCLIENT_LIB", "1");
    for (name, value) in env {
        cmd.env(name, value);
    }
    cmd.output().expect("run bash")
}

/// Each supported `uname -s`/`uname -m` pair names the platform as the
/// release files on the server do (`qclient-2.1.0.23-darwin-arm64`); an
/// unsupported one is refused.
#[test]
fn the_script_names_release_platforms_as_the_server_does() {
    for (kernel, machine, platform) in [
        ("Linux", "x86_64", "linux-amd64"),
        ("Linux", "aarch64", "linux-arm64"),
        ("Darwin", "arm64", "darwin-arm64"),
        ("Darwin", "x86_64", "darwin-amd64"),
    ] {
        let out = run(&format!("os_arch_of {kernel} {machine}"), &[]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{kernel} {machine}: {stderr}");
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), platform);
    }
    for (kernel, machine) in [("FreeBSD", "x86_64"), ("Linux", "riscv64")] {
        let out = run(&format!("os_arch_of {kernel} {machine}"), &[]);
        assert!(!out.status.success(), "{kernel} {machine} was accepted");
    }
}

/// On macOS the link gets the release's digest and signatures beside it,
/// where released clients look for them; links to signatures the release
/// lacks go, and an operator's own file stays.
#[test]
fn the_link_gets_the_release_files_beside_it() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir = tmp.path().join("2.1.0.23");
    let bin = tmp.path().join("bin");
    std::fs::create_dir(&dir).unwrap();
    std::fs::create_dir(&bin).unwrap();
    let base = "qclient-2.1.0.23-darwin-arm64";
    let file = |suffix: &str| dir.join(format!("{base}{suffix}"));
    for suffix in ["", ".dgst", ".dgst.sig.1", ".dgst.sig.2", ".dgst.sig.8"] {
        std::fs::write(file(suffix), suffix).unwrap();
    }
    let at = |suffix: &str| bin.join(format!("qclient{suffix}"));
    std::os::unix::fs::symlink(file(".dgst.sig.5"), at(".dgst.sig.5")).unwrap();
    std::fs::write(at(".dgst.sig.9"), "own").unwrap();

    let out = run(
        &format!("SYMLINK=\"$LINK\"; link_release_files \"$DIR\" {base}"),
        &[("DIR", dir.as_path()), ("LINK", at("").as_path())],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for suffix in [".dgst", ".dgst.sig.1", ".dgst.sig.2", ".dgst.sig.8"] {
        assert_eq!(
            std::fs::read_link(at(suffix)).ok(),
            Some(file(suffix)),
            "{suffix}"
        );
    }
    for suffix in [".dgst.sig.3", ".dgst.sig.5", ".dgst.sig.17"] {
        assert!(std::fs::symlink_metadata(at(suffix)).is_err(), "{suffix}");
    }
    assert_eq!(std::fs::read_to_string(at(".dgst.sig.9")).unwrap(), "own");
}

/// The link root's cron entry runs points at the release, and on macOS
/// has the signature files beside it that an older client looks for
/// there; on Linux the client resolves the link and it needs none.
#[test]
fn root_cron_link_has_what_the_self_check_reads() {
    let base = "qclient-2.1.0.23-darwin-arm64";
    for (os_arch, signed) in [("darwin-arm64", true), ("linux-amd64", false)] {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("2.1.0.23");
        std::fs::create_dir(&dir).unwrap();
        let file = |suffix: &str| dir.join(format!("{base}{suffix}"));
        for suffix in ["", ".dgst", ".dgst.sig.1"] {
            std::fs::write(file(suffix), suffix).unwrap();
        }

        let out = run(
            &format!("INSTALL_ROOT=\"$ROOT_DIR\"; link_root_current \"$DIR\" {base} {os_arch}"),
            &[("DIR", dir.as_path()), ("ROOT_DIR", tmp.path())],
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let at = |suffix: &str| tmp.path().join(format!("current{suffix}"));
        assert_eq!(std::fs::read_link(at("")).ok(), Some(file("")));
        for suffix in [".dgst", ".dgst.sig.1"] {
            let want = signed.then(|| file(suffix));
            assert_eq!(
                std::fs::read_link(at(suffix)).ok(),
                want,
                "{os_arch} {suffix}"
            );
        }
    }
}

/// Write an executable shell stub `name` into `dir` running `body`.
fn stub(dir: &Path, name: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// On a Linux host with apt-get, the script installs the node's runtime
/// packages the host lacks, and only those; a dry run installs nothing.
#[test]
fn the_script_installs_the_node_runtime_packages_the_host_lacks() {
    let tmp = tempfile::TempDir::new().unwrap();
    let bin = tmp.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let log = tmp.path().join("apt.log");
    // `dpkg-query -W -f=${Status} <package>`: all but libmpfr6 installed.
    stub(
        &bin,
        "dpkg-query",
        r#"[ "$3" = libmpfr6 ] || printf 'install ok installed'"#,
    );
    stub(&bin, "apt-get", r#"echo "$*" >> "$APT_LOG""#);
    let path = std::ffi::OsString::from(format!("{}:/usr/bin:/bin", bin.display()));
    let cases: [(bool, &[&str]); 2] = [
        (true, &[]),
        (
            false,
            &[
                "update -qq",
                "install -y -qq --no-install-recommends libmpfr6",
            ],
        ),
    ];
    for (dry_run, installs) in cases {
        std::fs::write(&log, "").unwrap();
        let out = run(
            &format!("ACCOUNT_HOME=; install_runtime_packages {dry_run}"),
            &[("PATH", Path::new(&path)), ("APT_LOG", &log)],
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let logged = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            logged.lines().collect::<Vec<_>>(),
            installs,
            "runtime_packages_wrong: dry run {dry_run}: {stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("runtime packages: libmpfr6\n"),
            "runtime_packages_wrong: {stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// The script picks the install qclient itself would: root the host's; an
/// account its own, unless the host has one and the account none and does
/// not ask for it.
#[test]
fn the_script_chooses_the_install_as_qclient_does() {
    for (uid, host, own, user, mine) in [
        (0, false, true, "false", false),
        (1000, false, false, "false", true),
        (1000, true, false, "false", false),
        (1000, true, true, "false", true),
        (1000, true, false, "true", true),
    ] {
        let tmp = tempfile::TempDir::new().unwrap();
        let host_root = tmp.path().join("host");
        let home = tmp.path().join("home");
        let own_root = home.join(".local/share/quilibrium");
        for (path, there) in [(&host_root, host), (&own_root, own)] {
            if there {
                std::fs::create_dir_all(path).unwrap();
            }
        }
        let out = run(
            &format!(
                "install_root() {{ echo \"$HOST\"; }}; choose_install {uid} Linux \"$OWN\" {user}; \
                 echo \"$ROOT $SYMLINK\""
            ),
            &[("HOST", host_root.as_path()), ("OWN", home.as_path())],
        );
        let want = if mine {
            format!(
                "{} {}/.local/bin/qclient",
                own_root.display(),
                home.display()
            )
        } else {
            format!("{} /usr/local/bin/qclient", host_root.display())
        };
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            want,
            "script_chose_other_install: uid {uid}, host {host}, own {own}, --user {user}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    for home in ["", "/"] {
        let out = run(
            &format!(
                "install_root() {{ echo /none/host; }}; choose_install 1000 Linux '{home}' true; \
                 echo \"$ROOT $SYMLINK $ACCOUNT_HOME\""
            ),
            &[],
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "/none/host /usr/local/bin/qclient",
            "home {home:?}"
        );
    }
}

/// Without root the script changes no package: it names the one command
/// that installs what the node lacks.
#[test]
fn without_root_the_script_names_the_package_command() {
    let tmp = tempfile::TempDir::new().unwrap();
    let log = tmp.path().join("apt.log");
    stub(tmp.path(), "dpkg-query", "exit 1");
    stub(tmp.path(), "apt-get", r#"echo "$*" >> "$APT_LOG""#);
    let path = std::ffi::OsString::from(format!("{}:/usr/bin:/bin", tmp.path().display()));
    let out = run(
        "ACCOUNT_HOME=/home/op; install_runtime_packages false",
        &[("PATH", Path::new(&path)), ("APT_LOG", &log)],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!log.exists(), "rootless_ran_apt: {stdout}");
    assert!(
        stdout.contains("sudo apt-get install libmpfr6 libgmp10 libstdc++6 libgcc-s1\n"),
        "rootless_ran_apt: {stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The source the script stores is one qclient and the node read back: its
/// URL, keys in order and quorum. A quorum over the keys, a repeated or
/// short key and a plain http:// URL are refused, and another stored source
/// is not replaced.
#[test]
fn the_script_stores_the_source_qclient_reads() {
    let key = |byte: &str| byte.repeat(57);
    let (a, b) = (key("ab"), key("cd"));
    let url = "https://releases.example.org";
    let tmp = tempfile::TempDir::new().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let store = |args: &str| {
        run(
            &format!(
                "ROOT=\"$TREE\"; STAGE=\"$TREE/stage\"; mkdir -p \"$STAGE\"; \
                 use_release_source {args}; \
                 check_stored_source; store_release_source"
            ),
            &[("TREE", root.as_path())],
        )
    };
    for bad in [
        format!("http://releases.example.org '' {a}"),
        format!("{url} 2 {a}"),
        format!("{url} 2 {a} {}", a.to_uppercase()),
        format!("{url} '' abcd"),
        format!("{url} ''"),
    ] {
        assert!(!store(&bad).status.success(), "bad_source_taken: {bad}");
    }
    let file = root.join(quil_config::release_source::RELEASE_SOURCE_FILE);
    assert!(!file.exists());
    let stored = || {
        quil_config::release_source::load_release_source_at(&file, &|_| Ok((0, 0o644)))
            .unwrap()
            .expect("a stored source")
    };
    for _ in 0..2 {
        let out = store(&format!("{url} 2 {a} {b}"));
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let source = stored();
        assert_eq!(source.url, url);
        assert_eq!(source.keys, [a.clone(), b.clone()]);
        assert_eq!(source.quorum, 2);
    }
    let out = store(&format!("{url} 1 {a}"));
    assert!(!out.status.success(), "stored_source_replaced");
    assert_eq!(stored().quorum, 2, "stored_source_replaced");
}
