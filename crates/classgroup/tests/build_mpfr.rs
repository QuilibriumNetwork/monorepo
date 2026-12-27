#[path = "../build_support/mpfr.rs"]
mod mpfr;

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime},
};

/// An empty directory of this test's own.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn an_archive_found_is_the_only_path_watched() {
    let root = scratch("mpfr-found");
    let archive = root.join("libmpfr.a");
    fs::write(&archive, "!<arch>\n").unwrap();
    assert_eq!(
        mpfr::directives(&["/nonexistent", root.to_str().unwrap()]),
        [
            format!("cargo:rerun-if-changed={}", archive.display()),
            "cargo:rustc-link-lib=static=mpfr".to_string(),
        ]
    );
}

/// Cargo walks a watched directory to its leaves on every build.
#[test]
fn a_directory_inside_another_is_not_watched_twice() {
    let root = scratch("mpfr-nested");
    let outer = format!("{}/lib/", root.display());
    let inner = format!("{outer}multiarch/");
    fs::create_dir_all(&inner).unwrap();
    let watched: Vec<String> = mpfr::directives(&[&inner, &outer])
        .into_iter()
        .filter(|line| line.starts_with("cargo:rerun-if-changed="))
        .collect();
    assert_eq!(
        watched,
        [format!("cargo:rerun-if-changed={outer}")],
        "nested directory watched"
    );
}

/// A package whose build script links MPFR as this crate's does and appends its
/// link directive to `runs`.
struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let root = scratch(name);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("lib")).unwrap();
        fs::write(root.join("src/lib.rs"), "").unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = 'fixture'\nversion = '0.1.0'\nedition = '2021'\n\n[workspace]\n",
        )
        .unwrap();
        let script = format!(
            r#"#[path = {module:?}]
mod mpfr;
use std::io::Write;
fn main() {{
    let lib = {lib:?};
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-link-search=native={{lib}}");
    let mut runs = std::fs::File::options().create(true).append(true).open({runs:?}).unwrap();
    for line in mpfr::directives(&[lib, {absent:?}]) {{
        println!("{{line}}");
        if let Some(library) = line.strip_prefix("cargo:rustc-link-lib=") {{
            writeln!(runs, "{{library}}").unwrap();
        }}
    }}
}}
"#,
            module = Path::new(env!("CARGO_MANIFEST_DIR")).join("build_support/mpfr.rs"),
            lib = root.join("lib"),
            absent = root.join("absent"),
            runs = root.join("runs"),
        );
        fs::write(root.join("build.rs"), script).unwrap();
        Self { root }
    }

    /// Build, then list what each run of the build script so far linked.
    fn build(&self) -> Vec<String> {
        let out = Command::new(env!("CARGO"))
            .args(["build", "--offline", "-vv", "--target-dir", "target"])
            .current_dir(&self.root)
            .output()
            .expect("run cargo");
        let log = String::from_utf8_lossy(&out.stderr);
        println!("{}{log}", String::from_utf8_lossy(&out.stdout));
        assert!(out.status.success(), "the fixture does not build");
        fs::read_to_string(self.root.join("runs"))
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }
}

#[test]
fn an_archive_installed_later_is_linked_by_the_next_build() {
    let fixture = Fixture::new("mpfr-later");
    assert_eq!(fixture.build(), ["mpfr"]);
    assert_eq!(fixture.build(), ["mpfr"], "rerun with nothing changed");

    let archive = fixture.root.join("lib/libmpfr.a");
    fs::write(&archive, "!<arch>\n").unwrap();
    // A package manager keeps the packaged file's own, older time.
    let packaged = SystemTime::now() - Duration::from_secs(365 * 24 * 3600);
    fs::File::options()
        .write(true)
        .open(&archive)
        .unwrap()
        .set_modified(packaged)
        .unwrap();
    assert_eq!(
        fixture.build(),
        ["mpfr", "static=mpfr"],
        "the installed archive is not linked"
    );
    assert_eq!(
        fixture.build(),
        ["mpfr", "static=mpfr"],
        "rerun once linked"
    );
}
