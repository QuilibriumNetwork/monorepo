//! The shared libraries the node binary needs at runtime.
#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::{path::Path, process::Command};

/// Where `crates/classgroup/build.rs` looks for `libmpfr.a`.
const LIB_DIRS: [&str; 3] = [
    "/usr/local/lib",
    if cfg!(target_arch = "aarch64") {
        "/usr/lib/aarch64-linux-gnu"
    } else {
        "/usr/lib/x86_64-linux-gnu"
    },
    "/usr/lib",
];

/// A stock Debian has no MPFR package, so a node that needs its shared library
/// does not start there. A build host with only the shared library links it.
#[test]
fn the_node_loads_no_shared_mpfr_or_gmp() {
    if !LIB_DIRS
        .iter()
        .any(|dir| Path::new(dir).join("libmpfr.a").exists())
    {
        eprintln!("skipped: no libmpfr.a, so the node links the shared library");
        return;
    }
    // The dynamic loader lists what it would load and runs nothing.
    let out = Command::new(env!("CARGO_BIN_EXE_quil-node"))
        .env("LD_TRACE_LOADED_OBJECTS", "1")
        .output()
        .expect("run the node under the loader's trace");
    let listed = String::from_utf8(out.stdout).unwrap();
    println!("the node loads:\n{listed}");
    assert!(listed.contains("libc.so.6"), "no trace: {listed}");
    let unwanted: Vec<&str> = listed
        .lines()
        .filter(|line| line.contains("libmpfr") || line.contains("libgmp"))
        .collect();
    assert!(
        unwanted.is_empty(),
        "the node needs shared libraries: {unwanted:?}"
    );
}
