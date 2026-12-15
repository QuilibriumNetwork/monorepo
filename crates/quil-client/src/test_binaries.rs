//! Release binaries for tests that need the system's dynamic loader to
//! judge them.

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
