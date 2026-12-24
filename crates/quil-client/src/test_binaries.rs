//! Release binaries for tests that need the system's dynamic loader to
//! judge them, and system commands stubbed on PATH.

/// A dynamically linked system binary (`true`) whose `libc.so.6` entry
/// names `libQ.so.6`, a library no system has: run, it fails as a release
/// does on a host lacking one of its libraries, with only the loader's
/// error.
pub(crate) fn elf_missing_a_library() -> Vec<u8> {
    let bin = ["/usr/bin/true", "/bin/true"]
        .iter()
        .find_map(|path| std::fs::read(path).ok())
        .expect("fixture: no system `true` binary");
    let (from, to) = (b"libc.so.6\0", b"libQ.so.6\0");
    let mut patched = Vec::with_capacity(bin.len());
    let mut rest = bin.as_slice();
    let mut renamed = 0;
    while let Some(at) = rest.windows(from.len()).position(|w| w == from) {
        patched.extend_from_slice(&rest[..at]);
        patched.extend_from_slice(to);
        rest = &rest[at + from.len()..];
        renamed += 1;
    }
    patched.extend_from_slice(rest);
    assert!(renamed > 0, "fixture: `true` does not link libc.so.6");
    patched
}

/// Run `step` with `dir` first on PATH.
#[cfg(unix)]
pub(crate) fn with_path<T>(dir: &std::path::Path, step: impl FnOnce() -> T) -> T {
    static PATH: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = PATH.lock().unwrap_or_else(|e| e.into_inner());
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs = vec![dir.to_path_buf()];
    dirs.extend(std::env::split_paths(&path));
    std::env::set_var("PATH", std::env::join_paths(dirs).unwrap());
    let done = step();
    std::env::set_var("PATH", path);
    done
}

/// Run `step` with the command `name` stubbed by the shell script `body`.
#[cfg(all(test, unix))]
pub(crate) fn with_command<T>(name: &str, body: &str, step: impl FnOnce() -> T) -> T {
    use std::os::unix::fs::PermissionsExt;
    // Beside the test binary, which runs from there: a temporary directory
    // may be mounted without exec.
    let exe = std::env::current_exe().unwrap();
    let tmp = tempfile::TempDir::new_in(exe.parent().unwrap()).unwrap();
    let path = tmp.path().join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    with_path(tmp.path(), step)
}

/// A stub that never ends, nor does its child, which holds its output open.
#[cfg(unix)]
pub(crate) const HUNG: &str = "sleep 120 &\nwait";
