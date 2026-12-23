//! The walk down the levels ([`Pass`]) over levels given by hand: it takes
//! every file RocksDB may, also where its view of a level, by user keys,
//! is wider than RocksDB's, by internal keys.

use std::collections::{BTreeSet, HashMap};

use super::compaction_read::{Halt, Pass, Span, TableFile, Tables};
use crate::table_damage::key;

/// Table files known by their numbers, not on disk.
struct Listed {
    files: Vec<TableFile>,
    /// The files whose last key is only the end of a range tombstone.
    open_ended: Vec<&'static str>,
    tombstones: HashMap<&'static str, (u32, u32)>,
    max_compaction_bytes: u64,
    read: BTreeSet<String>,
}

impl Listed {
    /// `files`: number, level, size, first and last key of each.
    fn new(
        files: &[(&'static str, usize, u64, u32, u32)],
        open_ended: &[&'static str],
        tombstones: &[(&'static str, (u32, u32))],
        max_compaction_bytes: u64,
    ) -> Self {
        let files = files
            .iter()
            .map(|(name, level, size, first, last)| TableFile {
                name: (*name).to_string(),
                level: *level,
                size: *size,
                span: Span {
                    lower: Some(key(*first)),
                    upper: Some(key(*last)),
                },
            })
            .collect();
        Self {
            files,
            open_ended: open_ended.to_vec(),
            tombstones: tombstones.iter().copied().collect(),
            max_compaction_bytes,
            read: BTreeSet::new(),
        }
    }

    /// The files read before a compaction of `[start, end]`, those of level
    /// 0 going to the level `base`.
    fn read_for(mut self, start: u32, end: u32, base: usize) -> BTreeSet<String> {
        let files = self.files.clone();
        let range = Span {
            lower: Some(key(start)),
            upper: Some(key(end)),
        };
        assert!(Pass::new(&files, &mut self).run(&range, Some(base)).is_ok());
        self.read
    }
}

impl Tables for Listed {
    fn read(&mut self, file: &TableFile) -> Result<Vec<(Vec<u8>, Vec<u8>)>, Halt> {
        self.read.insert(file.name.clone());
        let tombstone = self.tombstones.get(file.name.as_str());
        Ok(tombstone
            .map(|(start, end)| (key(*start), key(*end)))
            .into_iter()
            .collect())
    }

    fn holds(&mut self, _: &TableFile, _: &[u8], _: &[u8]) -> bool {
        true
    }

    fn ends_at(&mut self, file: &TableFile, _: &[u8]) -> bool {
        !self.open_ended.contains(&file.name.as_str())
    }

    fn max_compaction_bytes(&mut self) -> u64 {
        self.max_compaction_bytes
    }
}

fn names(files: &[&str]) -> BTreeSet<String> {
    files.iter().map(|name| (*name).to_string()).collect()
}

/// The levels of a store whose compaction rewrote file 264, unread. Its
/// step from level 4 grows by 264, which needs no more of level 5: file
/// 191 ends where 192 starts, but only with the end of a range tombstone,
/// so to RocksDB it lies before the files taken.
#[test]
fn a_file_the_step_grows_by_is_read_beside_one_ending_at_a_tombstone() {
    let read = Listed::new(
        &[
            ("272", 0, 1_066, 14_189, 18_130),
            ("259", 4, 1_248, 25, 1_522),
            ("260", 4, 1_357, 2_021, 4_516),
            ("262", 4, 2_683, 9_007, 17_490),
            ("263", 4, 1_313, 17_490, 19_486),
            ("264", 4, 1_200, 19_486, 21_115),
            ("190", 5, 21_611, 8_712, 8_893),
            ("191", 5, 11_983, 8_893, 8_989),
            ("192", 5, 8_170, 8_989, 9_182),
            ("223", 5, 1_354, 9_255, 9_754),
            ("168", 5, 1_145, 17_239, 17_345),
            ("169", 5, 2_009, 17_465, 19_031),
            ("238", 5, 1_135, 19_162, 19_235),
            ("239", 5, 1_621, 19_461, 19_999),
        ],
        &["191", "262", "263"],
        &[("272", (14_189, 18_130))],
        32 << 10,
    )
    .read_for(14_000, 15_001, 4);
    let taken = names(&[
        "272", "262", "263", "264", "192", "223", "168", "169", "238", "239",
    ]);
    assert_eq!(read, taken, "a step's growth is read, and no more");
}

/// File 2 starts where file 1 ends with a range tombstone's end, so the
/// first step leaves it in place and the second takes it whole, with all
/// under it: more than an output file of the first, which
/// `max_compaction_bytes` bounds, can reach.
#[test]
fn a_file_a_step_may_leave_in_place_is_followed_over_its_whole_width() {
    let mut files = vec![("1", 1, 100, 100, 200), ("2", 2, 100, 200, 900)];
    let below = ["3", "4", "5", "6", "7", "8", "9", "10"];
    for (name, at) in below.into_iter().zip((100..).step_by(100)) {
        files.push((name, 3, 100, at + 1, at + 99));
    }
    files.push(("11", 3, 100, 1_000, 1_100));
    let read = Listed::new(&files, &["1"], &[("1", (100, 200))], 150).read_for(100, 300, 1);
    let mut taken = names(&["1", "2"]);
    taken.extend(names(&below));
    assert_eq!(read, taken, "a file left in place is followed, and no more");
}
