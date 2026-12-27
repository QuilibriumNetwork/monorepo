//! How the Linux build links MPFR.

use std::path::Path;

/// The cargo directives that link MPFR statically when one of `lib_dirs`, the
/// search directories given to rustc, holds `libmpfr.a`; else dynamically, with
/// a warning.
pub fn directives(lib_dirs: &[&str]) -> Vec<String> {
    let archive = lib_dirs
        .iter()
        .map(|dir| Path::new(dir).join("libmpfr.a"))
        .find(|path| path.exists());
    if let Some(archive) = archive {
        return vec![
            format!("cargo:rerun-if-changed={}", archive.display()),
            "cargo:rustc-link-lib=static=mpfr".to_string(),
        ];
    }
    let mut lines: Vec<String> = watched(lib_dirs)
        .iter()
        .map(|dir| format!("cargo:rerun-if-changed={dir}"))
        .collect();
    lines.push(format!(
        "cargo:warning=no libmpfr.a in {}: linking MPFR dynamically, so \
         the binary needs libmpfr.so.6 at runtime",
        lib_dirs.join(", ")
    ));
    lines.push("cargo:rustc-link-lib=mpfr".to_string());
    lines
}

/// The directories where a later `libmpfr.a` must rerun the build script.
/// Cargo reruns it on every build for a path that does not exist, so neither
/// the absent archive nor an absent directory is named. It reads a directory
/// with all below it, so one inside another is not named again.
fn watched<'a>(lib_dirs: &[&'a str]) -> Vec<&'a str> {
    let nested = |dir: &str| {
        lib_dirs
            .iter()
            .any(|other| Path::new(dir) != Path::new(other) && Path::new(dir).starts_with(other))
    };
    lib_dirs
        .iter()
        .copied()
        .filter(|dir| Path::new(dir).is_dir() && !nested(dir))
        .collect()
}
