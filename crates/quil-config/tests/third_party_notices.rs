//! `THIRD-PARTY-NOTICES` names every native library in the node and the
//! client. Two sources say what they link: the `rustc-link-lib` lines of our
//! build scripts, and the packages in `Cargo.lock` that depend on `cc` or
//! `cmake`, so compile C, C++ or assembly. Both are read for all targets and
//! features, so a package that never reaches a binary is named there too.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const NOTICES: &str = "THIRD-PARTY-NOTICES";

fn repo_file(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// The comma-separated entries of every `field:` in the list of libraries. A
/// value continues on the lines indented deeper than its field.
fn field_entries(notices: &str, field: &str) -> BTreeSet<String> {
    let mut values = String::new();
    let mut inside = false;
    for line in notices.lines() {
        if let Some(value) = line.strip_prefix(&format!("  {field}: ")) {
            inside = true;
            values.push(',');
            values.push_str(value);
        } else if inside && line.starts_with("    ") {
            values.push(' ');
            values.push_str(line.trim());
        } else {
            inside = false;
        }
    }
    values
        .split(',')
        .map(|entry| entry.split(" (").next().unwrap_or(entry).trim())
        .filter(|entry| !entry.is_empty())
        .map(str::to_string)
        .collect()
}

struct Package {
    name: String,
    version: String,
    /// Ours: a path dependency, which the lock file gives no source.
    local: bool,
    /// `name`, or `name version` where the lock file has several.
    dependencies: Vec<String>,
}

fn lock_packages(lock: &str) -> Vec<Package> {
    let value = |block: &str, key: &str| {
        block
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key} = \"")))
            .and_then(|v| v.strip_suffix('"'))
            .map(str::to_string)
    };
    lock.split("[[package]]")
        .skip(1)
        .map(|block| Package {
            name: value(block, "name").expect("a package name"),
            version: value(block, "version").expect("a package version"),
            local: value(block, "source").is_none(),
            dependencies: block
                .lines()
                .filter_map(|l| l.strip_prefix(" \"")?.strip_suffix("\","))
                .map(str::to_string)
                .collect(),
        })
        .collect()
}

/// The packages the node and the client can pull in.
fn shipped(packages: &[Package]) -> Vec<&Package> {
    let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, package) in packages.iter().enumerate() {
        by_name.entry(&package.name).or_default().push(i);
    }
    let find = |dependency: &str| {
        let mut words = dependency.split(' ');
        let name = words.next().unwrap_or_default();
        let version = words.next();
        by_name
            .get(name)
            .into_iter()
            .flatten()
            .copied()
            .find(|&i| version.is_none_or(|v| packages[i].version == v))
            .unwrap_or_else(|| panic!("Cargo.lock has no package {dependency}"))
    };
    let mut seen = BTreeSet::new();
    let mut todo = vec![find("quil-node"), find("quil-client")];
    while let Some(i) = todo.pop() {
        if seen.insert(i) {
            todo.extend(packages[i].dependencies.iter().map(|d| find(d)));
        }
    }
    seen.into_iter().map(|i| &packages[i]).collect()
}

/// The libraries a build script's `rustc-link-lib=[KIND[:MODIFIERS]=]NAME`
/// lines link.
fn link_names(script: &str) -> BTreeSet<String> {
    script
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .flat_map(|l| l.split("rustc-link-lib=").skip(1))
        .map(|rest| rest.split('"').next().unwrap_or(rest))
        .map(|spec| spec.rsplit('=').next().unwrap_or(spec).to_string())
        .collect()
}

/// The directories of our crates, by package name.
fn crate_dirs() -> BTreeMap<String, PathBuf> {
    let mut dirs = BTreeMap::new();
    for entry in std::fs::read_dir(repo_file("crates")).expect("read crates/") {
        let dir = entry.expect("read crates/").path();
        let Ok(manifest) = std::fs::read_to_string(dir.join("Cargo.toml")) else {
            continue;
        };
        let name = manifest
            .lines()
            .find_map(|l| l.strip_prefix("name = \"")?.strip_suffix('"'))
            .unwrap_or_else(|| panic!("no package name in {}", dir.display()));
        dirs.insert(name.to_string(), dir);
    }
    dirs
}

#[test]
fn notices_name_every_linked_native_library() {
    let notices = read(&repo_file(NOTICES));
    let packages = lock_packages(&read(&repo_file("Cargo.lock")));
    let shipped = shipped(&packages);
    let dirs = crate_dirs();

    let mut linked = BTreeSet::new();
    for package in shipped.iter().filter(|p| p.local) {
        let dir = dirs
            .get(&package.name)
            .unwrap_or_else(|| panic!("{} is not in crates/", package.name));
        let script = dir.join("build.rs");
        if script.exists() {
            linked.extend(link_names(&read(&script)));
        }
    }
    let compiled: BTreeSet<String> = shipped
        .iter()
        // The build tool itself, which depends on `cc`.
        .filter(|p| p.name != "cmake")
        .filter(|p| {
            p.dependencies
                .iter()
                .any(|d| matches!(d.split(' ').next(), Some("cc" | "cmake")))
        })
        .map(|p| format!("{} {}", p.name, p.version))
        .collect();
    // An empty side would pass whatever the notices say.
    assert!(linked.contains("gmp"), "no gmp in {linked:?}");
    assert!(!compiled.is_empty(), "no native package in Cargo.lock");

    let named = field_entries(&notices, "Link names");
    let unnamed: Vec<_> = linked.difference(&named).collect();
    assert!(
        unnamed.is_empty(),
        "build scripts link {unnamed:?}; add each to a `Link names:` in {NOTICES}, with its licence"
    );
    let named = field_entries(&notices, "Packages");
    let unnamed: Vec<_> = compiled.difference(&named).collect();
    assert!(
        unnamed.is_empty(),
        "native packages {unnamed:?} are new or have a new version; update a `Packages:` in \
         {NOTICES}, and the licence text if it changed"
    );
    let gone: Vec<_> = named.difference(&compiled).collect();
    assert!(
        gone.is_empty(),
        "{NOTICES} names {gone:?}, which the node and the client no longer use"
    );
}
