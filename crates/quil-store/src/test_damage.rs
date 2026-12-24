//! Test support: damaged blocks and values of a store's files, and an
//! option it runs with.

/// The blob garbage collection age cutoff in force in the column family
/// `family` of the store at `dir`: RocksDB writes its options to a new file
/// at each change.
pub(crate) fn blob_age_cutoff(dir: &std::path::Path, family: &str) -> f64 {
    *blob_age_cutoffs(dir, family)
        .last()
        .expect("an options file")
}

/// That cutoff in each of the option files still there, the newest last.
pub(crate) fn blob_age_cutoffs(dir: &std::path::Path, family: &str) -> Vec<f64> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            let name = path.file_name().unwrap().to_string_lossy();
            name.starts_with("OPTIONS-") && !name.ends_with(".dbtmp")
        })
        .collect();
    files.sort();
    files.iter().map(|file| cutoff_in(file, family)).collect()
}

fn cutoff_in(options: &std::path::Path, family: &str) -> f64 {
    let text = std::fs::read_to_string(options).unwrap();
    let section = format!("[CFOptions \"{family}\"]");
    text.lines()
        .skip_while(|line| line.trim() != section)
        .skip(1)
        .take_while(|line| !line.trim().starts_with('['))
        .find_map(|line| {
            line.trim()
                .strip_prefix("blob_garbage_collection_age_cutoff=")
        })
        .expect("the family's cutoff")
        .parse()
        .unwrap()
}

/// Flip a byte of `needle`, stored once in the table files of the store at
/// `dir`, so reads of its block fail their checksum; again repairs it.
pub(crate) fn flip_in_table(dir: &std::path::Path, needle: &[u8]) {
    // The byte flipped is the last, so the search for the rest still
    // finds it damaged.
    let rest = &needle[..needle.len() - 1];
    damage_after(dir, "sst", rest, |bytes| bytes[0] ^= 0xff);
}

/// Flip a byte of the value `needle`, stored once in the blob files of the
/// store at `dir`, so reads of it fail their checksum.
pub(crate) fn flip_in_blob_file(dir: &std::path::Path, needle: &[u8]) {
    let rest = &needle[..needle.len() - 1];
    damage_after(dir, "blob", rest, |bytes| bytes[0] ^= 0xff);
}

/// Make the block `needle` ends in the table files under `dir` unreadable
/// even to a scan that verifies no checksum: its count of restart points,
/// which follows the block's one restart point, exceeds the block.
pub(crate) fn break_block_of(dir: &std::path::Path, needle: &[u8]) {
    damage_after(dir, "sst", needle, |bytes| bytes[4..7].fill(0xff));
}

/// Apply `damage` to the bytes following `needle`, which one file under
/// `dir` with the extension `kind` holds once.
fn damage_after(dir: &std::path::Path, kind: &str, needle: &[u8], damage: impl Fn(&mut [u8])) {
    let mut flipped = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != kind) {
            continue;
        }
        let mut bytes = std::fs::read(&path).unwrap();
        let found: Vec<usize> = bytes
            .windows(needle.len())
            .enumerate()
            .filter_map(|(at, window)| (window == needle).then_some(at + needle.len()))
            .collect();
        for at in &found {
            damage(&mut bytes[*at..]);
        }
        if !found.is_empty() {
            flipped += found.len();
            // In place: the store holds the file open.
            let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            std::io::Write::write_all(&mut file, &bytes).unwrap();
        }
    }
    assert_eq!(flipped, 1, "the value is in one {kind} file, once");
}

/// `len` bytes that do not compress.
pub(crate) fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}
