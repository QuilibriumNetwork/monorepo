//! Test support: damaged blocks of a store's table files.

/// Flip a byte of `needle`, stored once in the table files of the store at
/// `dir`, so reads of its block fail their checksum; again repairs it.
pub(crate) fn flip_in_table(dir: &std::path::Path, needle: &[u8]) {
    // The byte flipped is the last, so the search for the rest still
    // finds it damaged.
    let rest = &needle[..needle.len() - 1];
    damage_after(dir, rest, |bytes| bytes[0] ^= 0xff);
}

/// Make the block `needle` ends in the table files under `dir` unreadable
/// even to a scan that verifies no checksum: its count of restart points,
/// which follows the block's one restart point, exceeds the block.
pub(crate) fn break_block_of(dir: &std::path::Path, needle: &[u8]) {
    damage_after(dir, needle, |bytes| bytes[4..7].fill(0xff));
}

/// Apply `damage` to the bytes following `needle`, which one table file
/// under `dir` holds once.
fn damage_after(dir: &std::path::Path, needle: &[u8], damage: impl Fn(&mut [u8])) {
    let mut flipped = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "sst") {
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
    assert_eq!(flipped, 1, "the value is in one table file, once");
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
