//! Validating storage never takes the AVX2 kernel: a verdict that consensus
//! depends on is computed by the one generic path on every CPU.
use std::{fs, path::Path};

/// What names the kernel, or a form of the storage functions that takes one.
const NAMES: [&str; 11] = [
    "Kernel",
    "Labeller",
    "storage_kernel",
    "storage_labels_compute",
    "compress_many_with(",
    "from_digests_with(",
    "from_reader_with(",
    "label_leaf_until_with(",
    "label_leaf_resume_with(",
    "encode_with_labels_with(",
    "encode_owned_with_labels_with(",
];

fn assert_generic(what: &str, source: &str) {
    for (at, line) in source.lines().enumerate() {
        let code = line.split("//").next().unwrap_or_default();
        for name in NAMES {
            assert!(
                !code.contains(name),
                "VALIDATOR-KERNEL: {what} line {} names {name}: {line}",
                at + 1
            );
        }
    }
}

/// Check every source file under `dir` but those named in `but`.
fn assert_files_generic(dir: &Path, but: &[&str]) -> usize {
    let mut files = 0;
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        if path.is_dir() {
            files += assert_files_generic(&path, but);
        } else if name.ends_with(".rs") && !but.contains(&name) {
            assert_generic(
                &path.display().to_string(),
                &fs::read_to_string(&path).unwrap(),
            );
            files += 1;
        }
    }
    files
}

/// The source of the top-level function `name`.
fn function<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source.find(&format!("\npub fn {name}(")).unwrap() + 1;
    let end = start + source[start..].find("\n}\n").unwrap();
    &source[start..end]
}

#[test]
fn storage_validators_never_name_the_avx2_kernel() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    assert!(assert_files_generic(&crates.join("quil-execution/src"), &[]) > 40);
    // `build_costs.rs` measures what a producer spends.
    let producers = ["build_costs.rs"];
    assert!(assert_files_generic(&crates.join("quil-storage-stark/src"), &producers) > 4);
    for (file, names) in [
        (
            "storage_proof.rs",
            &[
                "verify_path",
                "verify_zero_padding",
                "verify_seal",
                "verify_opening",
            ][..],
        ),
        ("persistent_storage.rs", &["verify"]),
    ] {
        let source = fs::read_to_string(crates.join("quil-crypto/src").join(file)).unwrap();
        for name in names {
            assert_generic(name, function(&source, name));
        }
    }
}

#[test]
#[should_panic(expected = "VALIDATOR-KERNEL")]
fn a_validator_that_names_the_kernel_is_found() {
    assert_generic(
        "planted",
        "let cap = MerkleCap::from_digests_with(kernel, &columns, height);",
    );
}
