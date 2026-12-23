//! Builds `src/table_read.cc` against the RocksDB source the `rocksdb`
//! crate links, whose internal headers it includes: with the defines that
//! change what they declare, as `librocksdb-sys` builds them.

use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=src/table_read.cc");
    let source = std::env::var("DEP_ROCKSDB_CARGO_MANIFEST_DIR")
        .expect("the source directory of the linked RocksDB");
    let rocksdb = Path::new(&source).join("rocksdb");
    let mut build = cc::Build::new();
    build
        .cpp(true)
        .std("c++17")
        .include(rocksdb.join("include"))
        .include(&rocksdb)
        .define("NDEBUG", "1")
        .define("ROCKSDB_SUPPORT_THREAD_LOCAL", None)
        .warnings(false)
        .file("src/table_read.cc");
    match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
        Ok("windows") => {
            for name in ["OS_WIN", "WIN64", "NOMINMAX"] {
                build.define(name, None);
            }
        }
        os => {
            let system = match os {
                Ok("macos" | "ios") => "OS_MACOSX",
                Ok("android") => "OS_ANDROID",
                Ok("freebsd") => "OS_FREEBSD",
                _ => "OS_LINUX",
            };
            for name in [system, "ROCKSDB_PLATFORM_POSIX", "ROCKSDB_LIB_IO_POSIX"] {
                build.define(name, None);
            }
        }
    }
    build.compile("quil_table_read");
}
