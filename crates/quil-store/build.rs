fn main() {
    println!("cargo:rerun-if-changed=src/archive_compaction.cc");
    if std::env::var_os("CARGO_FEATURE_ARCHIVE_RECLAIM").is_none() {
        return;
    }
    // Use the headers of the very same RocksDB that rust-rocksdb links. Its
    // C API lacks CompactFiles; the bridge opens its own offline DB instead
    // of depending on private Rust/C wrapper layouts.
    let source = std::env::var("DEP_ROCKSDB_CARGO_MANIFEST_DIR")
        .expect("archive-reclaim needs the linked RocksDB source directory");
    cc::Build::new()
        .cpp(true)
        .std("c++17")
        .include(std::path::Path::new(&source).join("rocksdb/include"))
        .file("src/archive_compaction.cc")
        .compile("quil_archive_compaction");
}
