//! Every text that tells an operator to restore a store from another
//! archive ends with [`quil_forest::restore_keeps`]: one that does not
//! advises copying the other archive's consensus journal and keys too.

use std::path::{Path, PathBuf};

/// What such a text does to the store.
const VERBS: [&str; 4] = ["restore", "replace", "sync", "copy"];
/// What it takes the store from.
const SOURCES: [&str; 5] = [
    "from a healthy archive",
    "from another archive",
    "from an archive that",
    "from another node",
    "with a synced one",
];
/// Advice to sync a store again that names no source.
const BARE: [&str; 2] = ["resync the store", "resync its global state"];
/// How far before a source its verb stands, and how far after it the shared
/// text.
const REACH: usize = 260;

fn sources(dir: &Path, into: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name.contains("test") {
            continue;
        }
        if path.is_dir() {
            sources(&path, into);
        } else if name.ends_with(".rs") {
            into.push(path);
        }
    }
}

/// `source` in lower case without its comment lines, each string literal
/// that spans lines joined.
fn joined(source: &str) -> String {
    let mut text = String::with_capacity(source.len());
    for line in source.lines().map(str::trim) {
        if line.starts_with("//") {
            continue;
        }
        match line.strip_suffix('\\') {
            Some(part) => text.push_str(part),
            None => {
                text.push_str(line);
                text.push('\n');
            }
        }
    }
    text.to_ascii_lowercase()
}

/// The part of `text` of [`REACH`] bytes that ends or starts at `at`.
fn before(text: &str, at: usize) -> &str {
    let from = (at.saturating_sub(REACH)..=at).find(|&i| text.is_char_boundary(i));
    &text[from.unwrap()..at]
}

fn after(text: &str, at: usize) -> &str {
    let to = (at..=text.len().min(at + REACH))
        .rev()
        .find(|&i| text.is_char_boundary(i));
    &text[at..to.unwrap()]
}

/// Where `text` advises a restore, and whether the shared text follows.
fn advice(text: &str) -> Vec<(String, bool)> {
    let mut found = std::collections::BTreeMap::new();
    for source in SOURCES {
        for (at, _) in text.match_indices(source) {
            // Its verb stands in the same literal.
            let lead = before(text, at).rsplit('"').next().unwrap();
            if VERBS.iter().any(|verb| lead.contains(verb)) {
                found.insert(at + source.len(), ());
            }
        }
    }
    for bare in BARE {
        for (at, _) in text.match_indices(bare) {
            found.insert(at + bare.len(), ());
        }
    }
    found
        .into_keys()
        .map(|end| {
            let told = format!("{}...", before(text, end));
            (told, after(text, end).contains("restore_keeps!()"))
        })
        .collect()
}

#[test]
fn every_text_advising_a_restore_from_an_archive_keeps_the_journal() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&crates).unwrap() {
        let src = entry.unwrap().path().join("src");
        if src.is_dir() {
            sources(&src, &mut files);
        }
    }
    let (mut keeping, mut whole) = (0, Vec::new());
    for file in files {
        let text = joined(&std::fs::read_to_string(&file).unwrap());
        for (told, keeps) in advice(&text) {
            if keeps {
                keeping += 1;
            } else {
                whole.push(format!("{}: {told}", file.display()));
            }
        }
    }
    assert!(
        whole.is_empty(),
        "WHOLE-COPY: {} texts advise a restore without restore_keeps!(): {whole:#?}",
        whole.len()
    );
    // The texts there are today: fewer means that this census reads less.
    assert!(keeping >= 14, "CENSUS-BLIND: {keeping} texts found");
}

/// The census finds the wordings it is for.
#[test]
fn the_census_finds_a_text_without_the_shared_one() {
    for old in [
        "\"restore this store from an archive that \\\n    executed past the frame\"",
        "\"replace this node's store with a synced one\"",
        "\"check the disk and resync the store if it persists\"",
    ] {
        let found = advice(&joined(old));
        assert!(matches!(&found[..], [(_, false)]), "{old}: {found:?}");
    }
    let new = "concat!(\"restore it from a healthy archive: \", quil_forest::restore_keeps!())";
    let found = advice(&joined(new));
    assert!(matches!(&found[..], [(_, true)]), "{found:?}");
    assert!(advice(&joined("// restore it from a healthy archive")).is_empty());
}
