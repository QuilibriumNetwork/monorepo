//! The dynamic loader's check of a verified release binary before qclient
//! links it (`node install`, `node update` and its auto-update job, `node
//! link`, `qclient update`). A release needing a shared library the host
//! lacks does not start: linked, its service restarts forever on the
//! loader's error. Refused, the link keeps the release it had, and the
//! error names each missing library and the package that provides it.
//!
//! The check runs `ldd`, which may run a binary's own loader, so it runs
//! only on releases whose signatures verified. Linux only.
#![cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "the loader check runs on Linux only")
)]

use std::path::Path;

/// What the loader could not find for a binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Missing {
    /// A shared library found nowhere (`libmpfr.so.6 => not found`).
    Library(String),
    /// A symbol version a found library lacks, so the binary needs a newer
    /// one (`libc.so.6: version 'GLIBC_2.34' not found`).
    Version { library: String, version: String },
}

impl std::fmt::Display for Missing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Library(name) => write!(f, "{name}"),
            Self::Version { library, version } => write!(f, "{version} of {library}"),
        }
    }
}

/// Parse `ldd`'s output for one binary (its stdout, then its stderr) into
/// what the loader could not find: empty when every library resolves or
/// the binary is not dynamically linked. Errs on output it does not know,
/// so a misread report never passes as complete.
pub fn parse_ldd(output: &str) -> anyhow::Result<Vec<Missing>> {
    let mut missing = Vec::new();
    let mut reported = false;
    for line in output.lines().map(str::trim).filter(|l| !l.is_empty()) {
        // A binary without the execute bit, which the loader still reads.
        if line.starts_with("ldd: warning: you do not have execution permission") {
            continue;
        }
        if line == "not a dynamic executable" || line == "statically linked" {
            reported = true;
            continue;
        }
        if let Some((name, target)) = line.split_once(" => ") {
            let target = target.trim();
            if target == "not found" {
                missing.push(Missing::Library(name.trim().to_string()));
                reported = true;
                continue;
            }
            if target.starts_with('/') || is_load_address(target) {
                reported = true;
                continue;
            }
        } else if let Some(version) = version_not_found(line) {
            missing.push(version);
            reported = true;
            continue;
        } else if line
            .rsplit_once(' ')
            .is_some_and(|(_, address)| is_load_address(address))
        {
            // The loader itself or the vDSO, which no file provides.
            reported = true;
            continue;
        }
        anyhow::bail!("unexpected loader output: {line:?}");
    }
    if !reported {
        anyhow::bail!("the loader reported nothing");
    }
    Ok(missing)
}

/// Whether `text` is a load address: `(0x7f...)`.
fn is_load_address(text: &str) -> bool {
    text.strip_prefix("(0x")
        .and_then(|t| t.strip_suffix(')'))
        .is_some_and(|hex| !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit()))
}

/// A line `<binary>: <library path>: version `<V>' not found (required by
/// <object>)` as what it names.
fn version_not_found(line: &str) -> Option<Missing> {
    let (head, rest) = line.split_once(": version `")?;
    let (version, tail) = rest.split_once('\'')?;
    if !tail.starts_with(" not found") || version.is_empty() {
        return None;
    }
    let path = head.rsplit(": ").next()?;
    let library = Path::new(path).file_name()?.to_str()?;
    Some(Missing::Version {
        library: library.to_string(),
        version: version.to_string(),
    })
}

/// A package manager whose package names [`PACKAGES`] lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageManager {
    Apt,
    Dnf,
    Pacman,
}

impl PackageManager {
    /// The one this host has, if any.
    fn detect() -> Option<Self> {
        [
            ("/usr/bin/apt-get", Self::Apt),
            ("/usr/bin/dnf", Self::Dnf),
            ("/usr/bin/pacman", Self::Pacman),
        ]
        .into_iter()
        .find(|(path, _)| Path::new(path).exists())
        .map(|(_, manager)| manager)
    }

    fn install_command(self) -> &'static str {
        match self {
            Self::Apt => "sudo apt-get install",
            Self::Dnf => "sudo dnf install",
            Self::Pacman => "sudo pacman -S",
        }
    }
}

/// The package that provides each shared library a release links beyond
/// the C library, under apt, dnf and pacman. install-qclient.sh installs
/// the same ones.
const PACKAGES: &[(&str, [&str; 3])] = &[
    ("libmpfr.so.6", ["libmpfr6", "mpfr", "mpfr"]),
    ("libgmp.so.10", ["libgmp10", "gmp", "gmp"]),
    ("libstdc++.so.6", ["libstdc++6", "libstdc++", "gcc-libs"]),
    ("libgcc_s.so.1", ["libgcc-s1", "libgcc", "gcc-libs"]),
];

/// The package providing `library` under `manager`.
fn package_of(library: &str, manager: PackageManager) -> Option<&'static str> {
    let (_, names) = PACKAGES.iter().find(|(name, _)| *name == library)?;
    Some(names[manager as usize])
}

/// Fail naming each of `missing` for `bin`, with the package providing it
/// under `manager` and the command installing them; pass when none is.
pub fn refuse_missing(
    bin: &Path,
    missing: &[Missing],
    manager: Option<PackageManager>,
) -> anyhow::Result<()> {
    if missing.is_empty() {
        return Ok(());
    }
    let mut packages: Vec<&str> = Vec::new();
    let named: Vec<String> = missing
        .iter()
        .map(|m| match m {
            Missing::Library(name) => match manager.and_then(|pm| package_of(name, pm)) {
                Some(package) => {
                    if !packages.contains(&package) {
                        packages.push(package);
                    }
                    format!("{name} (package {package})")
                }
                None => format!("{name} (install the package that provides it)"),
            },
            Missing::Version { .. } => format!("{m} (this system's is older: upgrade the system)"),
        })
        .collect();
    let file = bin.file_name().unwrap_or_default().to_string_lossy();
    let mut error = format!(
        "refusing {file}: this system lacks shared libraries it needs to start: {}",
        named.join(", ")
    );
    if let (Some(manager), false) = (manager, packages.is_empty()) {
        error.push_str(&format!(
            "; install them with '{} {}' and retry",
            manager.install_command(),
            packages.join(" ")
        ));
    }
    Err(anyhow::anyhow!(error))
}

/// Fail, naming what is missing ([`refuse_missing`]), unless the loader
/// finds every shared library the verified release binary `bin` needs.
/// Without `ldd` on the host the check is skipped with a warning, as
/// releases linked before it.
#[cfg(target_os = "linux")]
pub fn check(bin: &Path) -> anyhow::Result<()> {
    let output = match std::process::Command::new("ldd")
        .arg(bin)
        .env("LC_ALL", "C")
        .output()
    {
        Ok(output) => output,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!(
                "warning: ldd not found: the shared libraries of {} are not checked",
                bin.display()
            );
            return Ok(());
        }
        Err(e) => anyhow::bail!("run ldd on {}: {e}", bin.display()),
    };
    let report = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let missing = parse_ldd(&report)
        .map_err(|e| anyhow::anyhow!("check the shared libraries of {}: {e}", bin.display()))?;
    refuse_missing(bin, &missing, PackageManager::detect())
}

/// The loader check: Linux only.
#[cfg(not(target_os = "linux"))]
pub fn check(_bin: &Path) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/ldd")
            .join(name);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    fn libraries(names: &[&str]) -> Vec<Missing> {
        names
            .iter()
            .map(|n| Missing::Library(n.to_string()))
            .collect()
    }

    /// The node release on a host with every library: nothing missing,
    /// the loader, vDSO and an execute-bit warning read as such.
    #[test]
    fn a_release_whose_libraries_all_resolve_misses_none() {
        let missing = parse_ldd(&fixture("none-missing.txt")).unwrap();
        assert!(missing.is_empty(), "ldd_misread_resolved: {missing:?}");
    }

    /// The node release on a host lacking MPFR, as on a minimal Ubuntu
    /// 24.04: the one library named.
    #[test]
    fn a_release_missing_one_library_names_it() {
        let missing = parse_ldd(&fixture("one-missing.txt")).unwrap();
        assert_eq!(missing, libraries(&["libmpfr.so.6"]), "ldd_missing_unread");
    }

    /// The node release on a host lacking MPFR and the C++ runtime: each
    /// named, in the loader's order.
    #[test]
    fn a_release_missing_several_libraries_names_each() {
        let missing = parse_ldd(&fixture("several-missing.txt")).unwrap();
        assert_eq!(
            missing,
            libraries(&["libstdc++.so.6", "libmpfr.so.6", "libgcc_s.so.1"]),
            "ldd_missing_unread"
        );
    }

    /// The node release on a C library older than its symbol versions:
    /// the version and its library named, though every file resolves.
    #[test]
    fn a_release_needing_a_newer_c_library_names_the_version() {
        let missing = parse_ldd(&fixture("old-glibc.txt")).unwrap();
        let version = Missing::Version {
            library: "libc.so.6".to_string(),
            version: "GLIBC_2.99".to_string(),
        };
        assert_eq!(missing, vec![version], "ldd_version_unread");
    }

    /// A static-pie binary and a file the loader does not take: nothing
    /// missing, so the check passes them.
    #[test]
    fn a_binary_not_dynamically_linked_misses_none() {
        for name in ["static-pie.txt", "not-dynamic.txt"] {
            let missing = parse_ldd(&fixture(name));
            assert!(
                missing.as_ref().is_ok_and(Vec::is_empty),
                "ldd_static_refused: {name}: {missing:?}"
            );
        }
    }

    /// Output the parser does not know is an error, never a pass: an
    /// unknown line among known ones, an ldd error, and nothing at all.
    #[test]
    fn unexpected_loader_output_is_an_error() {
        let known = fixture("none-missing.txt");
        for output in [
            format!("{known}\tlibfoo.so.1 => maybe later\n"),
            "ldd: ./node: No such file or directory\n".to_string(),
            "Segmentation fault\n".to_string(),
            "\tlibc.so.6 (0xzz)\n".to_string(),
            "\n".to_string(),
            String::new(),
        ] {
            let parsed = parse_ldd(&output);
            assert!(
                parsed.is_err(),
                "ldd_malformed_passed: {output:?}: {parsed:?}"
            );
        }
    }

    /// A loader whose `ldd` prints a line qclient does not know: the
    /// release is linked. Refused, no install, update or auto-update
    /// passed on that host.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_release_with_an_unknown_ldd_report_is_not_refused() {
        let report = "echo '\tlibc.so.6 => /lib/libc.so.6 (0x7f00)'; echo 'loader: prelinked'";
        let checked = crate::test_binaries::with_command("ldd", report, || {
            check(Path::new("/opt/node-2.1.0.25-linux-amd64"))
        });
        assert!(checked.is_ok(), "unknown_ldd_refused: {checked:?}");
    }

    /// An `ldd` that never ends, its child holding its output open: the
    /// check gives up on it and the release is linked. Waited on, it held
    /// the update lock, so every later update was refused.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_hung_ldd_does_not_hold_the_check() {
        let (ended, end) = std::sync::mpsc::channel();
        let checked = crate::test_binaries::with_command("ldd", crate::test_binaries::HUNG, || {
            std::thread::spawn(move || {
                ended.send(check(Path::new("/opt/node-2.1.0.25-linux-amd64")))
            });
            end.recv_timeout(std::time::Duration::from_secs(60))
        });
        let checked = checked.expect("hung_ldd_waited_on");
        assert!(checked.is_ok(), "hung_ldd_refused: {checked:?}");
    }

    /// The refusal names each missing library with its package under the
    /// host's package manager and the command installing them once each;
    /// a library no package lists and a version still named; nothing
    /// missing passes.
    #[test]
    fn a_refusal_names_each_library_and_its_package() {
        let bin = Path::new("/opt/node-2.1.0.25-linux-amd64");
        let mut missing = libraries(&["libmpfr.so.6", "libstdc++.so.6", "libgcc_s.so.1"]);
        let err = refuse_missing(bin, &missing, Some(PackageManager::Pacman))
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("refusing node-2.1.0.25-linux-amd64:"),
            "{err}"
        );
        for named in [
            "libmpfr.so.6 (package mpfr)",
            "'sudo pacman -S mpfr gcc-libs'",
        ] {
            assert!(err.contains(named), "refusal_unnamed: {named}: {err}");
        }

        missing.push(Missing::Library("libQ.so.6".to_string()));
        missing.push(Missing::Version {
            library: "libc.so.6".to_string(),
            version: "GLIBC_2.34".to_string(),
        });
        let err = refuse_missing(bin, &missing, Some(PackageManager::Apt))
            .unwrap_err()
            .to_string();
        for named in [
            "libmpfr.so.6 (package libmpfr6)",
            "libstdc++.so.6 (package libstdc++6)",
            "libgcc_s.so.1 (package libgcc-s1)",
            "libQ.so.6 (install the package that provides it)",
            "GLIBC_2.34 of libc.so.6",
            "'sudo apt-get install libmpfr6 libstdc++6 libgcc-s1'",
        ] {
            assert!(err.contains(named), "refusal_unnamed: {named}: {err}");
        }
        let err = refuse_missing(bin, &missing[..1], Some(PackageManager::Dnf))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("'sudo dnf install mpfr'"),
            "refusal_unnamed: dnf: {err}"
        );
        let err = refuse_missing(bin, &missing[..1], None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("libmpfr.so.6 (install the package"), "{err}");
        assert!(refuse_missing(bin, &[], Some(PackageManager::Apt)).is_ok());
    }

    /// install-qclient.sh installs, under each package manager, the
    /// packages a refusal names, so a host it set up passes the check.
    #[test]
    fn the_install_script_installs_the_packages_a_refusal_names() {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../install-qclient.sh");
        for (manager, command) in [
            (PackageManager::Apt, "apt-get"),
            (PackageManager::Dnf, "dnf"),
            (PackageManager::Pacman, "pacman"),
        ] {
            let out = std::process::Command::new("bash")
                .arg("-c")
                .arg(format!("source \"$0\"; runtime_packages {command}"))
                .arg(&script)
                .env("INSTALL_QCLIENT_LIB", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "{command}: {out:?}");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let listed: Vec<&str> = stdout.split_whitespace().collect();
            let mut named: Vec<&str> = PACKAGES
                .iter()
                .filter_map(|(library, _)| package_of(library, manager))
                .collect();
            named.dedup();
            assert_eq!(
                listed,
                named,
                "script_packages_differ: {command}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
