use super::*;
use quil_forest::{CoordinatedDb, Forest, Phase};
use rocksdb::CompactOptions;

fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let mut opts = options(false);
    opts.create_if_missing(true);
    let db = CoordinatedDb::new(DB::open(&opts, dir.path()).unwrap());
    let forest = Forest::with_namespace(db.clone(), vec![0xf7]);
    let flush_range = |start: &[u8], end: &[u8]| {
        db.flush().unwrap();
        let mut compact = CompactOptions::default();
        compact.set_change_level(true);
        compact.set_target_level(6);
        db.compact_range_opt(Some(start), Some(end), &compact)
            .unwrap();
    };
    for app in [QUIL, GLOBAL] {
        forest
            .commit_shard_phase_raw(&app, Phase::VertexAdds, 0, [(vec![1; 32], vec![7; 64])])
            .unwrap();
        let prefix = tree_prefix(&app, 0);
        flush_range(&prefix, &prefix_end(&prefix));
        forest
            .write_head_version(&app, Phase::VertexAdds, 0)
            .unwrap();
        let head = head_key(&app, 0);
        flush_range(&head, &head);
    }
    db.put(CONSOLIDATED, [1]).unwrap();
    db.put(
        quil_store::encoding::clock_global_latest_index(),
        1_200_000u64.to_be_bytes(),
    )
    .unwrap();
    flush_range(&[0], &[1]);
    drop(forest);
    drop(db);
    dir
}

fn legacy_key(index: u32, tail: u8) -> Vec<u8> {
    let mut shard = QUIL.to_vec();
    shard.extend_from_slice(&index.to_be_bytes());
    let mut key = tree_prefix(&shard, 0);
    key.extend_from_slice(&[b'n', tail]);
    key
}

#[test]
fn legacy_reclaim_removes_whole_ssts_and_masks_mixed_and_l0_remnants_after_reopen() {
    assert_eq!(QUIL, quil_execution::domains::QUIL_TOKEN);
    let dir = fixture();
    let db = open(dir.path(), true, false).unwrap();
    let saved = guard(|k| Ok(db.get(k)?)).unwrap();
    let whole_key = legacy_key(0, 1);
    db.put(&whole_key, vec![8; 64 * 1024]).unwrap();
    db.flush().unwrap();
    let mut compact = CompactOptions::default();
    compact.set_change_level(true);
    compact.set_target_level(6);
    db.compact_range_opt(Some(&whole_key), Some(&whole_key), &compact);
    assert!(!whole_legacy_files(&db.live_files().unwrap()).is_empty());
    let l0_key = legacy_key(1, 1);
    db.put(&l0_key, b"uncompacted legacy").unwrap();
    db.flush().unwrap();
    let mixed_key = legacy_key(2, 1);
    let outside = legacy_key(64, 1);
    let mut batch = WriteBatch::default();
    batch.put(&mixed_key, b"mixed legacy");
    batch.put(&outside, b"outside the 64 legacy trees");
    db.write(batch).unwrap();
    db.flush().unwrap();
    let before = db.live_files().unwrap();
    let removed: Vec<_> = whole_legacy_files(&before)
        .iter()
        .map(|f| f.name.clone())
        .collect();
    legacy(&db).unwrap();
    let after = db.live_files().unwrap();
    assert!(removed
        .iter()
        .all(|name| !after.iter().any(|f| &f.name == name)));
    check_guard(&saved, |k| Ok(db.get(k)?)).unwrap();
    drop(db);
    let db = open(dir.path(), true, false).unwrap();
    for key in [&whole_key, &l0_key, &mixed_key] {
        assert_eq!(db.get(key).unwrap(), None);
    }
    assert_eq!(
        db.get(&outside).unwrap(),
        Some(b"outside the 64 legacy trees".to_vec())
    );
    legacy(&db).unwrap(); // interrupted/completed work is safe to repeat
    check_guard(&saved, |k| Ok(db.get(k)?)).unwrap();
}

#[test]
fn missing_consolidation_pre_cutover_and_broken_current_roots_refuse_before_deletion() {
    for broken in 0..3 {
        let dir = fixture();
        let db = open(dir.path(), true, false).unwrap();
        let saved = guard(|k| Ok(db.get(k)?)).unwrap();
        match broken {
            0 => db.delete(CONSOLIDATED).unwrap(),
            1 => db
                .put(
                    quil_store::encoding::clock_global_latest_index(),
                    100u64.to_be_bytes(),
                )
                .unwrap(),
            _ => db.delete(&saved[3].0).unwrap(),
        }
        let key = legacy_key(0, 1);
        db.put(&key, b"legacy").unwrap();
        let sequence = db.latest_sequence_number();
        assert!(legacy(&db).is_err());
        assert_eq!(db.latest_sequence_number(), sequence);
        assert_eq!(db.get(&key).unwrap(), Some(b"legacy".to_vec()));
    }
}

#[test]
fn preview_keeps_database_files_and_records_unchanged_and_open_requires_exclusive_writer() {
    let dir = fixture();
    let files = || {
        let mut files: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), std::fs::read(entry.path()).unwrap())
            })
            .collect();
        files.sort();
        files
    };
    let before = files();
    run(vec!["inspect".into(), dir.path().as_os_str().into()]).unwrap();
    run(vec!["drain-l0".into(), dir.path().as_os_str().into()]).unwrap();
    run(vec!["compact-global".into(), dir.path().as_os_str().into()]).unwrap();
    run(vec![
        "prune-global".into(),
        dir.path().as_os_str().into(),
        "--blobs-only".into(),
    ])
    .unwrap();
    run(vec!["full".into(), dir.path().as_os_str().into()]).unwrap();
    assert_eq!(
        before,
        files(),
        "read-only preview must not create logs/options/manifest files"
    );
    let db = open(dir.path(), true, false).unwrap();
    assert!(open(dir.path(), true, false).is_err());
    let saved = guard(|k| Ok(db.get(k)?)).unwrap();
    assert!(drain_l0(dir.path(), &saved, 256 * MIB, RESERVE).is_err());
    assert!(require_free(dir.path(), u64::MAX).is_err());
    drop(db);
}

fn drain_fixture() -> tempfile::TempDir {
    let dir = fixture();
    let mut opts = options(false);
    // Ingest overlapping files to fill L6 through L1 independently of the
    // CompactFiles implementation being tested. Dynamic levels skip L1-L5
    // on tiny fixtures, so disable that optimization during fixture creation.
    opts.set_level_compaction_dynamic_level_bytes(false);
    let db = DB::open(&opts, dir.path()).unwrap();
    let external = tempfile::tempdir().unwrap();
    for level in (1..=6).rev() {
        let path = external.path().join(format!("seed-{level}.sst"));
        let mut writer = rocksdb::SstFileWriter::create(&opts);
        writer.open(&path).unwrap();
        writer.put(b"a-kept", b"old value").unwrap();
        writer.put(b"range/dead", b"old lower-level value").unwrap();
        writer.put(b"z-delete", b"older value").unwrap();
        writer
            .put(b"z-kept", b"keep this lower-level value")
            .unwrap();
        writer.finish().unwrap();
        db.ingest_external_file(vec![path]).unwrap();
        assert!(db.live_files().unwrap().iter().any(|f| f.level == level));
    }
    db.put(b"a-kept", b"first L0 value").unwrap();
    db.put(b"app/version/1", b"retain application history")
        .unwrap();
    let mut batch = WriteBatch::default();
    batch.delete(b"z-delete");
    batch.delete_range(b"range/", b"range0");
    db.write(batch).unwrap();
    db.flush().unwrap();
    db.put(b"a-kept", b"newest L0 value").unwrap();
    db.put(b"app/version/2", b"retain newer application history too")
        .unwrap();
    db.flush().unwrap();
    let files = db.live_files().unwrap();
    assert_eq!(files.iter().filter(|f| f.level == 0).count(), 2);
    for level in 1..=6 {
        assert!(files.iter().any(|f| f.level == level));
    }
    drop(db);
    dir
}

fn lower_membership(db: &DB) -> std::collections::BTreeMap<String, (i32, usize)> {
    db.live_files()
        .unwrap()
        .into_iter()
        .filter(|f| f.level >= 2)
        .map(|f| (f.name, (f.level, f.size)))
        .collect()
}

fn visible_rows(db: &DB) -> Vec<(Box<[u8]>, Box<[u8]>)> {
    db.iterator(rocksdb::IteratorMode::Start)
        .map(Result::unwrap)
        .collect()
}

#[test]
fn native_l0_drain_preserves_every_visible_row_and_does_not_touch_l2_through_l6() {
    let dir = drain_fixture();
    let db = open(dir.path(), false, false).unwrap();
    let saved = guard(|k| Ok(db.get(k)?)).unwrap();
    let rows = visible_rows(&db);
    let lower = lower_membership(&db);
    let before = drain_plan(&db.live_files().unwrap());
    drop(db);
    run(vec![
        "drain-l0".into(),
        dir.path().as_os_str().into(),
        "--apply".into(),
    ])
    .unwrap();
    let db = open(dir.path(), false, false).unwrap();
    assert_eq!(visible_rows(&db), rows);
    assert_eq!(lower_membership(&db), lower);
    check_guard(&saved, |k| Ok(db.get(k)?)).unwrap();
    assert_eq!(drain_plan(&db.live_files().unwrap()).l0_before, 0);
    assert_eq!(db.get(b"z-delete").unwrap(), None);
    assert_eq!(db.get(b"range/dead").unwrap(), None);
    assert_eq!(
        db.get(b"a-kept").unwrap(),
        Some(b"newest L0 value".to_vec())
    );
    assert!(before.input_bytes > 0);
    drop(db);
    // Idempotent, and the second run does not start a compaction.
    let result = drain_l0(dir.path(), &saved, 256 * MIB, RESERVE).unwrap();
    assert_eq!((result.l0_before, result.l0_after), (0, 0));
    assert_eq!((result.input_files, result.input_bytes), (0, 0));
}

#[test]
fn native_drain_rechecks_input_size_headroom_and_protected_records_under_writer_lock() {
    for mode in 0..3 {
        let dir = drain_fixture();
        let db = open(dir.path(), false, false).unwrap();
        let mut saved = guard(|k| Ok(db.get(k)?)).unwrap();
        let rows = visible_rows(&db);
        let files: Vec<_> = db
            .live_files()
            .unwrap()
            .into_iter()
            .map(|f| (f.name, f.level))
            .collect();
        drop(db);
        let (limit, reserve) = match mode {
            0 => (1, RESERVE),
            1 => (256 * MIB, u64::MAX),
            _ => {
                saved[0].1.push(0xff);
                (256 * MIB, RESERVE)
            }
        };
        assert!(drain_l0(dir.path(), &saved, limit, reserve).is_err());
        let db = open(dir.path(), false, false).unwrap();
        assert_eq!(visible_rows(&db), rows);
        assert_eq!(
            db.live_files()
                .unwrap()
                .into_iter()
                .map(|f| (f.name, f.level))
                .collect::<Vec<_>>(),
            files
        );
    }
}

#[test]
fn drain_budget_counts_all_l0_and_l1_but_excludes_large_lower_levels() {
    let files = vec![
        table(1, 9, 0, 30),
        table(2, 3, 0, 40),
        table(1, 20, 1, 80),
        table(0, 255, 6, 10_000_000),
    ];
    let plan = drain_plan(&files);
    assert_eq!(
        (plan.l0_before, plan.input_files, plan.input_bytes),
        (2, 3, 150)
    );
    assert!(preview_drain(&files, 149).is_err());
    assert!(preview_drain(&files, 150).is_ok());
}

fn table(low: u8, high: u8, level: i32, size: usize) -> LiveFile {
    let prefix = tree_prefix(&GLOBAL, 0);
    LiveFile {
        column_family_name: "default".into(),
        name: format!("L{level}-{low}-{high}"),
        size,
        level,
        start_key: Some([prefix.clone(), vec![low]].concat()),
        end_key: Some([prefix, vec![high]].concat()),
        num_entries: 1,
        num_deletions: 0,
    }
}

#[test]
fn compaction_counts_directional_overlap_without_chaining_across_all_levels() {
    let files = vec![
        table(3, 4, 1, 20),
        table(8, 9, 1, 25),
        table(0, 10, 2, 40),
        table(0, 255, 3, 1_000_000),
    ];
    let blocked = compaction_plan(&files, 59).unwrap();
    assert!(blocked.job.is_none());
    assert_eq!(blocked.smallest_blocked.unwrap().bytes, 60);
    let job = compaction_plan(&files, 60).unwrap().job.unwrap();
    assert_eq!((job.inputs.len(), job.bytes, job.output_level), (2, 60, 2));
    assert_eq!(job.inputs[0].name, files[0].name);
    assert_eq!(job.inputs[1].name, files[2].name);
    let mut l0 = files.clone();
    l0[1].level = 0;
    assert!(compaction_plan(&l0, u64::MAX).is_err());
    let mut mixed = files;
    mixed[2].start_key = Some(vec![0]);
    let job = compaction_plan(&mixed, 60).unwrap().job.unwrap();
    assert_eq!((job.bytes, job.mixed_files), (60, 1));
}

#[test]
fn compaction_includes_shared_boundary_keys_and_does_not_repeat_bottommost_files() {
    let files = vec![
        table(3, 4, 1, 20),
        table(4, 5, 1, 25),
        table(0, 3, 2, 40),
        table(3, 10, 2, 50),
    ];
    let job = compaction_plan(&files, 135).unwrap().job.unwrap();
    assert_eq!((job.inputs.len(), job.bytes), (4, 135));
    let files = vec![table(1, 2, 6, 30), table(4, 5, 6, 30)];
    let plan = compaction_plan(&files, u64::MAX).unwrap();
    assert!(plan.job.is_none());
    assert_eq!(plan.candidates, 0);
}

#[test]
fn cli_does_not_accept_implicit_writes_or_unbounded_delete_budgets() {
    let args = |tail: &[&str]| {
        std::iter::once("legacy")
            .chain(["store"])
            .chain(tail.iter().copied())
            .map(Into::into)
            .collect()
    };
    assert!(!parse(args(&[])).unwrap().apply);
    assert!(parse(args(&["--max-deletes", "100001"])).is_err());
    assert!(parse(args(&["--steps", "0"])).is_err());
    assert!(parse(args(&["--max-input-mib", "18446744073709551615"])).is_err());
    assert!(parse(args(&["--after", "ff"])).is_err());
    assert!(parse(vec!["inspect".into(), "store".into(), "--apply".into()]).is_err());
    assert!(parse(args(&["--blobs-only"])).is_err());
    assert!(
        parse(vec![
            "prune-global".into(),
            "store".into(),
            "--blobs-only".into()
        ])
        .unwrap()
        .blobs_only
    );
}

fn compact_fixture() -> tempfile::TempDir {
    let dir = fixture();
    let mut opts = options(false);
    opts.set_level_compaction_dynamic_level_bytes(false);
    let db = DB::open(&opts, dir.path()).unwrap();
    let prefix = global_ranges()[0].start.clone();
    let key = |tail: &[u8]| [prefix.as_slice(), tail].concat();
    let external = tempfile::tempdir().unwrap();
    for level in (1..=6).rev() {
        let path = external.path().join(format!("seed-{level}.sst"));
        let mut writer = rocksdb::SstFileWriter::create(&opts);
        writer.open(&path).unwrap();
        writer
            .put(b"\x30/app/version/1", b"retain old application history")
            .unwrap();
        writer
            .put(b"\x30/app/version/2", b"retain new application history")
            .unwrap();
        writer
            .put(key(b"point-dead"), b"superseded GLOBAL blob")
            .unwrap();
        writer
            .put(key(b"range/dead"), b"superseded GLOBAL range value")
            .unwrap();
        writer.put(key(b"z-kept"), b"current GLOBAL value").unwrap();
        writer.finish().unwrap();
        db.ingest_external_file(vec![path]).unwrap();
        assert!(db.live_files().unwrap().iter().any(|f| f.level == level));
    }
    db.put(
        quil_store::encoding::clock_global_frame_key(1_000_000),
        b"archived global frame",
    )
    .unwrap();
    db.put(
        quil_store::encoding::clock_global_frame_request_key(1_000_000, 0),
        b"archived request body",
    )
    .unwrap();
    let mut deletions = WriteBatch::default();
    deletions.delete(key(b"point-dead"));
    deletions.delete_range(key(b"range/"), key(b"range0"));
    db.write(deletions).unwrap();
    db.flush().unwrap();
    let saved = guard(|k| Ok(db.get(k)?)).unwrap();
    drop(db);
    drain_l0(dir.path(), &saved, 256 * MIB, RESERVE).unwrap();
    dir
}

#[test]
fn two_level_compaction_preserves_mixed_records_and_tombstones_through_l6() {
    let dir = compact_fixture();
    let db = open(dir.path(), false, false).unwrap();
    let saved = guard(|k| Ok(db.get(k)?)).unwrap();
    let expected = visible_rows(&db);
    drop(db);
    for output_level in 2..=6 {
        let db = open(dir.path(), false, false).unwrap();
        let files = db.live_files().unwrap();
        let job = compaction_plan(&files, 256 * MIB).unwrap().job.unwrap();
        assert_eq!(job.output_level, output_level);
        assert!(job.mixed_files > 0);
        let unchanged: Vec<_> = files
            .iter()
            .filter(|f| !job.inputs.iter().any(|i| i.name == f.name))
            .map(|f| (f.name.clone(), f.level, f.size))
            .collect();
        drop(db);
        let result = compact_files(dir.path(), &saved, &job, 256 * MIB, RESERVE).unwrap();
        assert_eq!(result.input_bytes, job.bytes);
        let db = open(dir.path(), false, false).unwrap();
        assert_eq!(visible_rows(&db), expected);
        check_guard(&saved, |k| Ok(db.get(k)?)).unwrap();
        let after = db.live_files().unwrap();
        assert!(job
            .inputs
            .iter()
            .all(|i| !after.iter().any(|f| f.name == i.name)));
        assert!(unchanged.iter().all(|(name, level, size)| after
            .iter()
            .any(|f| f.name == *name && f.level == *level && f.size == *size)));
        if output_level == 6 {
            assert!(compaction_plan(&after, 256 * MIB).unwrap().job.is_none());
            assert!(result.output_bytes < result.input_bytes);
        }
    }
}

#[test]
fn native_file_compaction_refuses_incomplete_stale_or_oversized_plans_and_writer_conflicts() {
    let dir = compact_fixture();
    for mode in 0..6 {
        let db = open(dir.path(), false, false).unwrap();
        let saved = guard(|k| Ok(db.get(k)?)).unwrap();
        let files = db.live_files().unwrap();
        let expected = visible_rows(&db);
        let mut job = compaction_plan(&files, 256 * MIB).unwrap().job.unwrap();
        drop(db);
        let (limit, reserve) = match mode {
            0 => {
                job.inputs.pop();
                (256 * MIB, RESERVE)
            }
            1 => {
                job.inputs[0].size += 1;
                (256 * MIB, RESERVE)
            }
            2 => (1, RESERVE),
            3 => (256 * MIB, u64::MAX),
            4 => {
                job.output_level += 1;
                (256 * MIB, RESERVE)
            }
            _ => (256 * MIB, RESERVE),
        };
        let writer = if mode == 5 {
            Some(open(dir.path(), true, false).unwrap())
        } else {
            None
        };
        assert!(compact_files(dir.path(), &saved, &job, limit, reserve).is_err());
        drop(writer);
        let db = open(dir.path(), false, false).unwrap();
        assert_eq!(visible_rows(&db), expected);
        let after = db.live_files().unwrap();
        assert_eq!(
            files
                .iter()
                .map(|f| (&f.name, f.level, f.size))
                .collect::<Vec<_>>(),
            after
                .iter()
                .map(|f| (&f.name, f.level, f.size))
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn wider_target_does_not_pull_neighbor_source_files_or_deeper_levels_into_native_job() {
    let dir = fixture();
    let mut opts = options(false);
    opts.set_level_compaction_dynamic_level_bytes(false);
    let db = DB::open(&opts, dir.path()).unwrap();
    let prefix = global_ranges()[0].start.clone();
    let external = tempfile::tempdir().unwrap();
    let ingest = |name: &str, keys: &[u8]| {
        let path = external.path().join(name);
        let mut writer = rocksdb::SstFileWriter::create(&opts);
        writer.open(&path).unwrap();
        for key in keys {
            writer
                .put([prefix.as_slice(), &[*key]].concat(), b"keep this value")
                .unwrap();
        }
        writer.finish().unwrap();
        db.ingest_external_file(vec![path]).unwrap();
    };
    for level in (2..=6).rev() {
        ingest(&format!("wide-{level}.sst"), &[0, 255]);
    }
    ingest("left.sst", &[10, 20]);
    ingest("right.sst", &[200, 210]);
    let saved = guard(|k| Ok(db.get(k)?)).unwrap();
    let rows = visible_rows(&db);
    let files = db.live_files().unwrap();
    assert_eq!(files.iter().filter(|f| f.level == 1).count(), 2);
    let job = compaction_plan(&files, 256 * MIB).unwrap().job.unwrap();
    assert_eq!((job.output_level, job.inputs.len()), (2, 2));
    let unselected: Vec<_> = files
        .iter()
        .filter(|f| !job.inputs.iter().any(|i| i.name == f.name))
        .map(|f| (f.name.clone(), f.level, f.size))
        .collect();
    drop(db);
    compact_files(dir.path(), &saved, &job, 256 * MIB, RESERVE).unwrap();
    let db = open(dir.path(), false, false).unwrap();
    assert_eq!(visible_rows(&db), rows);
    let files = db.live_files().unwrap();
    assert!(unselected.iter().all(|(name, level, size)| files
        .iter()
        .any(|f| f.name == *name && f.level == *level && f.size == *size)));
    assert_eq!(files.iter().filter(|f| f.level == 1).count(), 1);
}

#[test]
fn compaction_cli_preview_does_not_write_and_steps_resume_from_live_levels() {
    let dir = compact_fixture();
    let files = || {
        let mut entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (e.file_name(), std::fs::read(e.path()).unwrap())
            })
            .collect();
        entries.sort();
        entries
    };
    let before = files();
    run(vec!["compact-global".into(), dir.path().as_os_str().into()]).unwrap();
    assert_eq!(files(), before);
    for steps in [2, 3] {
        run(vec![
            "compact-global".into(),
            dir.path().as_os_str().into(),
            "--apply".into(),
            "--steps".into(),
            steps.to_string().into(),
        ])
        .unwrap();
    }
    let db = open(dir.path(), false, false).unwrap();
    assert!(compaction_plan(&db.live_files().unwrap(), 256 * MIB)
        .unwrap()
        .job
        .is_none());
}

#[test]
fn marker_preview_reads_real_properties_without_writes_and_apply_caches_them_across_jobs() {
    let dir = compact_fixture();
    let db = open(dir.path(), false, false).unwrap();
    let saved = guard(|k| Ok(db.get(k)?)).unwrap();
    let rows = visible_rows(&db);
    let upper_files = db
        .live_files()
        .unwrap()
        .iter()
        .filter(|f| f.level < 6)
        .count();
    drop(db);
    let contents = || {
        let mut files: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), std::fs::read(entry.path()).unwrap())
            })
            .collect();
        files.sort();
        files
    };
    let before = contents();
    let preview = compact_pruned(dir.path(), &saved, 256 * MIB, RESERVE, 20, false).unwrap();
    assert!(preview.initial_markers >= 2);
    assert_eq!(preview.selected_level, 1);
    assert_eq!(preview.jobs, 0);
    assert!(preview.selected_markers >= 2);
    assert_eq!(contents(), before);
    let result = compact_pruned(dir.path(), &saved, 256 * MIB, RESERVE, 20, true).unwrap();
    assert_eq!((result.jobs, result.stop_reason), (5, 1));
    // The fixture produces one output SST per job; existing properties must
    // not be reread on every pass through the planner.
    assert!(result.property_files <= upper_files as u64 + result.jobs);
    let db = open(dir.path(), false, false).unwrap();
    assert_eq!(visible_rows(&db), rows);
    check_guard(&saved, |k| Ok(db.get(k)?)).unwrap();
}

#[test]
fn marker_selection_prioritizes_dense_l0_l1_and_l3_over_sparse_or_blocked_l5() {
    for (newer_level, limit) in [(0, 256 * MIB), (1, 256 * MIB), (3, 64 * 1024)] {
        let dir = fixture();
        let mut opts = options(false);
        opts.set_level_compaction_dynamic_level_bytes(false);
        let db = DB::open(&opts, dir.path()).unwrap();
        let prefix = global_ranges()[0].start.clone();
        let key = |tail: &[u8]| [prefix.as_slice(), tail].concat();
        let payload = incompressible_payload(MIB as usize);
        let external = tempfile::tempdir().unwrap();
        let path = external.path().join("base.sst");
        let mut writer = rocksdb::SstFileWriter::create(&opts);
        writer.open(&path).unwrap();
        writer.put(key(&[0]), &payload).unwrap();
        writer.put(key(&[255]), &payload).unwrap();
        writer.finish().unwrap();
        db.ingest_external_file(vec![path]).unwrap();
        let path = external.path().join("sparse.sst");
        let mut writer = rocksdb::SstFileWriter::create(&opts);
        writer.open(&path).unwrap();
        for id in 1..=7 {
            writer.delete(key(&[id])).unwrap();
        }
        writer.put(key(&[8]), &payload).unwrap();
        writer.finish().unwrap();
        db.ingest_external_file(vec![path]).unwrap();
        let sparse = db
            .live_files()
            .unwrap()
            .into_iter()
            .find(|f| f.level == 5 && f.size > MIB as usize)
            .unwrap();
        for level in (newer_level + 1..=5).rev() {
            let path = external.path().join(format!("overlap-{level}.sst"));
            let mut writer = rocksdb::SstFileWriter::create(&opts);
            writer.open(&path).unwrap();
            writer.put(key(&[128, 0, 0]), b"keep").unwrap();
            writer.put(key(&[128, 255, 255]), b"keep").unwrap();
            writer.finish().unwrap();
            db.ingest_external_file(vec![path]).unwrap();
        }
        let path = external.path().join("dense.sst");
        let mut writer = rocksdb::SstFileWriter::create(&opts);
        writer.open(&path).unwrap();
        for id in 1..=2000u16 {
            let k = key(&[&[128][..], &id.to_be_bytes()].concat());
            if newer_level == 0 {
                db.delete(k).unwrap();
            } else {
                writer.delete(k).unwrap();
            }
        }
        if newer_level == 0 {
            db.flush().unwrap();
        } else {
            writer.finish().unwrap();
            db.ingest_external_file(vec![path]).unwrap();
        }
        let saved = guard(|k| Ok(db.get(k)?)).unwrap();
        let rows = visible_rows(&db);
        drop(db);
        let preview = compact_pruned(dir.path(), &saved, limit, RESERVE, 1, false).unwrap();
        assert_eq!(preview.selected_level, newer_level);
        assert_eq!(preview.selected_markers, 2000);
        assert!(preview.selected_bytes <= limit);
        let result = compact_pruned(dir.path(), &saved, limit, RESERVE, 1, true).unwrap();
        assert_eq!((result.jobs, result.selected_level), (1, newer_level));
        let db = open(dir.path(), false, false).unwrap();
        assert_eq!(visible_rows(&db), rows);
        check_guard(&saved, |k| Ok(db.get(k)?)).unwrap();
        assert!(db
            .live_files()
            .unwrap()
            .iter()
            .any(|f| f.name == sparse.name && f.level == sparse.level && f.size == sparse.size));
    }
}

// A dense L1 tombstone file competes with 32 cheap L3 moves. Its next
// overlap contains live data, so a greedy density score abandons it before
// reaching the physically large deleted records in L6.
fn descent_fixture(split_output: bool) -> tempfile::TempDir {
    let dir = fixture();
    let mut opts = options(false);
    opts.set_level_compaction_dynamic_level_bytes(false);
    let db = DB::open(&opts, dir.path()).unwrap();
    let prefix = global_ranges()[0].start.clone();
    let key = |group: u8, id: u16| [prefix.as_slice(), &[group], &id.to_be_bytes()].concat();
    let external = tempfile::tempdir().unwrap();
    let old = incompressible_payload(32 * 1024);
    let intermediate = incompressible_payload(if split_output { 512 * 1024 } else { 128 * 1024 });
    for level in (3..=6).rev() {
        let path = external.path().join(format!("descent-{level}.sst"));
        let mut writer = rocksdb::SstFileWriter::create(&opts);
        writer.open(&path).unwrap();
        writer.put(key(1, 0), &intermediate).unwrap();
        if level == 6 {
            for id in (1..2000).step_by(2) {
                writer.put(key(1, id), &old).unwrap();
            }
        } else if level == 3 && split_output {
            for id in (50..2000).step_by(50) {
                writer.put(key(1, id), &intermediate).unwrap();
            }
        }
        writer.put(key(1, u16::MAX), &intermediate).unwrap();
        writer.finish().unwrap();
        db.ingest_external_file(vec![path]).unwrap();
    }
    for level in (4..=6).rev() {
        let path = external.path().join(format!("competitor-base-{level}.sst"));
        let mut writer = rocksdb::SstFileWriter::create(&opts);
        writer.open(&path).unwrap();
        writer.put(key(2, 0), b"keep").unwrap();
        writer.put(key(254, u16::MAX), b"keep").unwrap();
        writer.finish().unwrap();
        db.ingest_external_file(vec![path]).unwrap();
    }
    for group in 2..34 {
        let path = external.path().join(format!("competitor-{group}.sst"));
        let mut writer = rocksdb::SstFileWriter::create(&opts);
        writer.open(&path).unwrap();
        for id in 1..129 {
            writer.delete(key(group, id)).unwrap();
        }
        writer.finish().unwrap();
        db.ingest_external_file(vec![path]).unwrap();
    }
    for id in 1..2000 {
        if id % 50 != 0 {
            db.delete(key(1, id)).unwrap();
        }
    }
    db.flush().unwrap();
    let saved = guard(|k| Ok(db.get(k)?)).unwrap();
    drop(db);
    drain_l0(dir.path(), &saved, 256 * MIB, RESERVE).unwrap();
    dir
}

fn competing_files(db: &DB) -> Vec<(String, i32, usize)> {
    let prefix = global_ranges()[0].start.clone();
    let start = [prefix.as_slice(), &[2]].concat();
    let end = [prefix.as_slice(), &[34]].concat();
    db.live_files()
        .unwrap()
        .into_iter()
        .filter(|f| {
            f.level == 3
                && f.start_key
                    .as_deref()
                    .is_some_and(|key| key >= start.as_slice())
                && f.end_key.as_deref().is_some_and(|key| key < end.as_slice())
        })
        .map(|f| (f.name, f.level, f.size))
        .collect()
}

#[test]
fn marked_descent_reclaims_l6_bytes_before_competing_cheap_moves() {
    let dir = descent_fixture(false);
    let db = open(dir.path(), false, false).unwrap();
    let saved = guard(|k| Ok(db.get(k)?)).unwrap();
    let rows = visible_rows(&db);
    let competitors = competing_files(&db);
    assert_eq!(competitors.len(), 32);
    let before_bytes: usize = db.live_files().unwrap().iter().map(|f| f.size).sum();
    drop(db);
    let preview = compact_pruned(dir.path(), &saved, 256 * MIB, RESERVE, 5, false).unwrap();
    assert_eq!(preview.selected_level, 1);
    let result = compact_pruned(dir.path(), &saved, 256 * MIB, RESERVE, 5, true).unwrap();
    assert_eq!(
        (
            result.jobs,
            result.bottom_level_jobs,
            result.pending_output_files
        ),
        (5, 1, 0)
    );
    assert!(result.input_bytes - result.output_bytes > 16 * MIB);
    let db = open(dir.path(), false, false).unwrap();
    let after_bytes: usize = db.live_files().unwrap().iter().map(|f| f.size).sum();
    assert!(before_bytes - after_bytes > 16 * MIB as usize);
    assert_eq!(visible_rows(&db), rows);
    assert_eq!(competing_files(&db), competitors);
    check_guard(&saved, |k| Ok(db.get(k)?)).unwrap();
}

#[test]
fn marked_descent_follows_all_split_outputs_without_touching_competing_sources() {
    let dir = descent_fixture(true);
    let db = open(dir.path(), false, false).unwrap();
    let saved = guard(|k| Ok(db.get(k)?)).unwrap();
    let rows = visible_rows(&db);
    let competitors = competing_files(&db);
    let source = db
        .live_files()
        .unwrap()
        .into_iter()
        .find(|f| f.level == 1)
        .unwrap();
    let source_name = source.name.rsplit('/').next().unwrap();
    drop(db);
    let result = compact_pruned_from(
        dir.path(),
        &saved,
        256 * MIB,
        RESERVE,
        30,
        true,
        Some(source_name),
    )
    .unwrap();
    assert_eq!(result.stop_reason, 4);
    assert_eq!(result.pending_output_files, 0);
    assert!(
        result.bottom_level_jobs >= 2,
        "expected multiple marked output branches: {result:?}"
    );
    assert!(result.input_bytes - result.output_bytes > 16 * MIB);
    assert!(
        result.property_files < competitors.len() as u64,
        "must not scan competing files: {result:?}"
    );
    let db = open(dir.path(), false, false).unwrap();
    assert_eq!(visible_rows(&db), rows);
    assert_eq!(competing_files(&db), competitors);
    check_guard(&saved, |k| Ok(db.get(k)?)).unwrap();
}

#[test]
fn marked_descent_stops_at_blocked_overlap_and_can_resume_that_source() {
    let dir = descent_fixture(false);
    let db = open(dir.path(), false, false).unwrap();
    let saved = guard(|k| Ok(db.get(k)?)).unwrap();
    let rows = visible_rows(&db);
    let competitors = competing_files(&db);
    drop(db);
    let result = compact_pruned(dir.path(), &saved, 64 * 1024, RESERVE, 20, true).unwrap();
    assert_eq!(
        (result.jobs, result.stop_reason, result.pending_output_files),
        (1, 2, 1)
    );
    assert!(result.minimum_input_bytes > 64 * 1024);
    let db = open(dir.path(), false, false).unwrap();
    assert_eq!(visible_rows(&db), rows);
    assert_eq!(competing_files(&db), competitors);
    let source = db
        .live_files()
        .unwrap()
        .into_iter()
        .find(|f| f.level == 2)
        .unwrap();
    let source_name = source.name.rsplit('/').next().unwrap();
    let sequence = db.latest_sequence_number();
    drop(db);
    let preview = compact_pruned_from(
        dir.path(),
        &saved,
        256 * MIB,
        RESERVE,
        20,
        false,
        Some(source_name),
    )
    .unwrap();
    assert_eq!(preview.selected_level, 2);
    assert_eq!(preview.property_files, 2); // Requested source and its one target overlap only.
    assert!(compact_pruned_from(
        dir.path(),
        &saved,
        256 * MIB,
        RESERVE,
        20,
        false,
        Some("999999999.sst")
    )
    .is_err());
    let db = open(dir.path(), false, false).unwrap();
    assert_eq!(db.latest_sequence_number(), sequence);
    drop(db);
    let result = compact_pruned_from(
        dir.path(),
        &saved,
        256 * MIB,
        RESERVE,
        20,
        true,
        Some(source_name),
    )
    .unwrap();
    assert_eq!(
        (result.jobs, result.bottom_level_jobs, result.stop_reason),
        (4, 1, 4)
    );
    let db = open(dir.path(), false, false).unwrap();
    assert_eq!(visible_rows(&db), rows);
    assert_eq!(competing_files(&db), competitors);
    check_guard(&saved, |k| Ok(db.get(k)?)).unwrap();
}

#[test]
fn marker_selection_finishes_deeper_deletions_without_rewriting_live_l0_data() {
    let dir = compact_fixture();
    for _ in 0..4 {
        let db = open(dir.path(), false, false).unwrap();
        let saved = guard(|k| Ok(db.get(k)?)).unwrap();
        let job = compaction_plan(&db.live_files().unwrap(), 256 * MIB)
            .unwrap()
            .job
            .unwrap();
        drop(db);
        compact_files(dir.path(), &saved, &job, 256 * MIB, RESERVE).unwrap();
    }
    let db = open(dir.path(), true, false).unwrap();
    let key = [global_ranges()[0].start.as_slice(), b"new-live-data"].concat();
    db.put(key, b"leave this L0 file alone").unwrap();
    db.flush().unwrap();
    let saved = guard(|k| Ok(db.get(k)?)).unwrap();
    let rows = visible_rows(&db);
    let l0: Vec<_> = db
        .live_files()
        .unwrap()
        .into_iter()
        .filter(|f| f.level == 0)
        .map(|f| (f.name, f.size))
        .collect();
    assert_eq!(l0.len(), 1);
    drop(db);
    let result = compact_pruned(dir.path(), &saved, 256 * MIB, RESERVE, 20, true).unwrap();
    assert_eq!(
        (result.jobs, result.selected_level, result.stop_reason),
        (1, 5, 1)
    );
    let db = open(dir.path(), false, false).unwrap();
    assert_eq!(visible_rows(&db), rows);
    assert_eq!(
        db.live_files()
            .unwrap()
            .into_iter()
            .filter(|f| f.level == 0)
            .map(|f| (f.name, f.size))
            .collect::<Vec<_>>(),
        l0
    );
}

#[test]
fn marker_compaction_drains_only_required_l0_then_propagates_to_l6() {
    let dir = fixture();
    let mut opts = options(false);
    opts.set_level_compaction_dynamic_level_bytes(false);
    let db = DB::open(&opts, dir.path()).unwrap();
    let prefix = global_ranges()[0].start.clone();
    let key = |tail: &[u8]| [prefix.as_slice(), tail].concat();
    let external = tempfile::tempdir().unwrap();
    let path = external.path().join("data.sst");
    let mut writer = rocksdb::SstFileWriter::create(&opts);
    writer.open(&path).unwrap();
    writer.put(key(b"a-deleted"), b"old version").unwrap();
    writer.put(key(b"z-kept"), b"live version").unwrap();
    writer.finish().unwrap();
    db.ingest_external_file(vec![path]).unwrap();
    db.delete(key(b"a-deleted")).unwrap();
    db.flush().unwrap();
    let saved = guard(|k| Ok(db.get(k)?)).unwrap();
    let rows = visible_rows(&db);
    drop(db);
    let preview = compact_pruned(dir.path(), &saved, 256 * MIB, RESERVE, 20, false).unwrap();
    assert_eq!(preview.selected_level, 0);
    let result = compact_pruned(dir.path(), &saved, 256 * MIB, RESERVE, 20, true).unwrap();
    assert_eq!((result.jobs, result.stop_reason), (6, 1));
    let db = open(dir.path(), false, false).unwrap();
    assert_eq!(visible_rows(&db), rows);
    assert!(db.live_files().unwrap().iter().all(|f| f.level != 0));
}

#[test]
fn marker_compaction_reports_a_blocked_budget_and_refuses_writer_conflicts() {
    let dir = compact_fixture();
    let db = open(dir.path(), false, false).unwrap();
    let saved = guard(|k| Ok(db.get(k)?)).unwrap();
    let rows = visible_rows(&db);
    let files = db.live_files().unwrap();
    drop(db);
    let result = compact_pruned(dir.path(), &saved, 1, RESERVE, 10, true).unwrap();
    assert_eq!((result.jobs, result.stop_reason), (0, 2));
    assert!(result.minimum_input_bytes > 1);
    let db = open(dir.path(), true, false).unwrap();
    assert_eq!(visible_rows(&db), rows);
    assert_eq!(
        db.live_files()
            .unwrap()
            .iter()
            .map(|f| (&f.name, f.size, f.level))
            .collect::<Vec<_>>(),
        files
            .iter()
            .map(|f| (&f.name, f.size, f.level))
            .collect::<Vec<_>>()
    );
    assert!(compact_pruned(dir.path(), &saved, 256 * MIB, RESERVE, 10, true).is_err());
}

fn incompressible_payload(size: usize) -> Vec<u8> {
    let mut state = 0x1234_5678u64;
    (0..size)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

#[test]
fn marker_compaction_stops_after_two_unproductive_bottom_level_jobs() {
    let dir = fixture();
    let mut opts = options(false);
    opts.set_level_compaction_dynamic_level_bytes(false);
    let db = DB::open(&opts, dir.path()).unwrap();
    let prefix = global_ranges()[0].start.clone();
    let key = |tail: u8| [prefix.as_slice(), &[tail]].concat();
    let payload = incompressible_payload(MIB as usize);
    let external = tempfile::tempdir().unwrap();
    let path = external.path().join("wide.sst");
    let mut writer = rocksdb::SstFileWriter::create(&opts);
    writer.open(&path).unwrap();
    writer.put(key(0), &payload).unwrap();
    writer.put(key(255), &payload).unwrap();
    writer.finish().unwrap();
    db.ingest_external_file(vec![path]).unwrap();
    for tail in [10, 20, 30] {
        let path = external.path().join(format!("marked-{tail}.sst"));
        let mut writer = rocksdb::SstFileWriter::create(&opts);
        writer.open(&path).unwrap();
        writer.delete(key(tail)).unwrap(); // A deletion with no older value to reclaim.
        writer.put(key(tail + 1), &payload).unwrap();
        writer.finish().unwrap();
        db.ingest_external_file(vec![path]).unwrap();
    }
    assert_eq!(
        db.live_files()
            .unwrap()
            .iter()
            .filter(|f| f.level == 5)
            .count(),
        3
    );
    let saved = guard(|k| Ok(db.get(k)?)).unwrap();
    let rows = visible_rows(&db);
    drop(db);
    let result = compact_pruned(dir.path(), &saved, 256 * MIB, RESERVE, 100, true).unwrap();
    assert_eq!((result.jobs, result.stop_reason), (2, 3));
    let db = open(dir.path(), false, false).unwrap();
    assert_eq!(visible_rows(&db), rows);
    assert_eq!(
        db.live_files()
            .unwrap()
            .iter()
            .filter(|f| f.level == 5)
            .count(),
        1
    );
}

#[test]
fn offline_global_pruning_preserves_app_checkpoint_and_archived_frames_after_reopen() {
    offline_retention_case(false);
}

#[test]
fn full_run_resumes_and_exhausts_all_three_phases_preserving_retained_proofs_and_app_history() {
    offline_retention_case(true);
}

fn offline_retention_case(full: bool) {
    use quil_hypergraph::{HypergraphCrdt, Location};
    use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader, MessageBundle};
    let dir = tempfile::tempdir().unwrap();
    let mut opts = options(false);
    opts.create_if_missing(true);
    let db = CoordinatedDb::new(DB::open(&opts, dir.path()).unwrap());
    let make_crdt = |db: CoordinatedDb| {
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.clone()));
        let crdt = HypergraphCrdt::new(store, Arc::new(quil_tries::ShaInclusionProver));
        crdt.set_forest(Forest::with_namespace(db, quil_store::FOREST_NAMESPACE));
        crdt.set_unified_tree(true);
        crdt.set_app_shard_prefixes(QUIL, vec![vec![]]);
        crdt
    };
    let crdt = make_crdt(db.clone());
    let clock = quil_store::RocksClockStore::new(db.clone());
    let mut frames = Vec::new();
    let mut roots = Vec::new();
    for frame in [1_200_000u64, 1_200_200, 1_202_000] {
        for app in [QUIL, GLOBAL] {
            if frame == 1_200_000 {
                crdt.add_vertex(
                    &Location {
                        app_address: app,
                        data_address: [2; 32],
                    },
                    b"stable old leaf",
                )
                .unwrap();
            }
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: [1; 32],
                },
                &frame.to_be_bytes(),
            )
            .unwrap();
        }
        roots.push(crdt.commit(frame).unwrap());
        let global = GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: frame,
                ..Default::default()
            }),
            requests: vec![MessageBundle {
                timestamp: frame as i64,
                ..Default::default()
            }],
        };
        clock.put_global_frame(&global, None).unwrap();
        frames.push(global);
    }
    db.put(CONSOLIDATED, [1]).unwrap();
    drop(clock);
    drop(crdt);
    drop(db);
    let db = open(dir.path(), false, false).unwrap();
    let before = visible_rows(&db);
    let saved = guard(|key| Ok(db.get(key)?)).unwrap();
    drop(db);
    if full {
        let mut args = parse(vec![
            "full".into(),
            dir.path().as_os_str().into(),
            "--apply".into(),
            "--max-deletes".into(),
            "1".into(),
            "--steps".into(),
            "1".into(),
            "--stage-input-mib".into(),
            "128".into(),
            "--max-input-mib".into(),
            "256".into(),
            "--max-cycles".into(),
            "1".into(),
        ])
        .unwrap();
        let first = full_run(&args, &saved).unwrap();
        assert_eq!((first.cycles, first.phases_exhausted), (1, 0));
        assert!(first.blobs > 0);
        assert_eq!((first.nodes, first.values), (0, 0));
        args.max_cycles = None;
        let finished = full_run(&args, &saved).unwrap();
        assert_eq!(finished.phases_exhausted, 3);
        assert!(finished.nodes > 0 && finished.values > 0, "{finished:?}");
        let again = full_run(&args, &saved).unwrap();
        assert_eq!(
            (again.nodes, again.blobs, again.values, again.roots),
            (0, 0, 0, 0)
        );
    } else {
        run(vec![
            "prune-global".into(),
            dir.path().as_os_str().into(),
            "--apply".into(),
            "--steps".into(),
            "3".into(),
            "--max-deletes".into(),
            "2".into(),
        ])
        .unwrap();
    }
    let db = CoordinatedDb::new(open(dir.path(), true, false).unwrap());
    check_guard(&saved, |key| Ok(db.get(key)?)).unwrap();
    let mut allowed = global_ranges();
    for set in 0..2 {
        for phase in 0..2 {
            let mut start = vec![0x35, set, phase];
            start.extend_from_slice(&GLOBAL);
            allowed.push(KeyRange {
                end: prefix_end(&start),
                start,
            });
        }
    }
    for (key, value) in before {
        if !allowed.iter().any(|range| {
            key.as_ref() >= range.start.as_slice() && key.as_ref() < range.end.as_slice()
        }) {
            assert_eq!(
                db.get(&key).unwrap().as_deref(),
                Some(value.as_ref()),
                "{}",
                hex::encode(key)
            );
        }
    }
    let crdt = make_crdt(db.clone());
    for app in [QUIL, GLOBAL] {
        let location = Location {
            app_address: app,
            data_address: [1; 32],
        };
        let shard = quil_hypergraph::shard_key_for_location(&location);
        let oldest = roots[0][&shard][0].as_slice().try_into().unwrap();
        assert_eq!(crdt.resolve_root(&app, 0, oldest).is_some(), app == QUIL);
        assert_eq!(
            crdt.get_vertex_data_checked(&location).unwrap(),
            Some(1_202_000u64.to_be_bytes().to_vec())
        );
        if app == GLOBAL {
            let forest = Forest::with_namespace(db.clone(), quil_store::FOREST_NAMESPACE);
            let store = quil_store::RocksHypergraphStore::new(db.clone());
            for (kept, frame) in roots[1..].iter().zip([1_200_200u64, 1_202_000]) {
                let root: [u8; 32] = kept[&shard][0].as_slice().try_into().unwrap();
                let (version, _) = crdt.resolve_root(&app, 0, root).unwrap();
                for address in [[1; 32], [2; 32]] {
                    let bytes = if address == [1; 32] {
                        frame.to_be_bytes().to_vec()
                    } else {
                        b"stable old leaf".to_vec()
                    };
                    let expected = quil_tries::vertex_leaf_value(&bytes).unwrap();
                    let (value, proof) = forest
                        .shard_phase_get_with_proof_raw(&app, Phase::VertexAdds, version, &address)
                        .unwrap();
                    assert_eq!(value, Some(expected.clone()));
                    // Fixtures use raw blobs, not serialized reward vertices:
                    // verify the JMT proof and the exact historical blob.
                    proof
                        .verify_existence(
                            jmt::RootHash(root),
                            quil_forest::shard_path_key_hash(&address),
                            &expected,
                        )
                        .unwrap();
                    let location = Location {
                        app_address: app,
                        data_address: address,
                    };
                    assert_eq!(
                        quil_types::store::HypergraphStore::load_vertex_underlying_at(
                            &store,
                            "vertex",
                            "adds",
                            &shard,
                            &location.to_id(),
                            version
                        )
                        .unwrap(),
                        Some(bytes)
                    );
                }
            }
        }
    }
    let clock = quil_store::RocksClockStore::new(db);
    for frame in frames {
        assert_eq!(
            clock
                .get_global_frame(frame.header.as_ref().unwrap().frame_number)
                .unwrap(),
            frame
        );
    }
}

#[test]
fn blob_staging_retains_floor_forest_app_and_frames_and_drains_over_36_l0_files() {
    use quil_hypergraph::{HypergraphCrdt, Location};
    use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader, MessageBundle};
    let dir = tempfile::tempdir().unwrap();
    let mut opts = options(false);
    opts.create_if_missing(true);
    let db = CoordinatedDb::new(DB::open(&opts, dir.path()).unwrap());
    let store = Arc::new(quil_store::RocksHypergraphStore::new(db.clone()));
    let crdt = HypergraphCrdt::new(store, Arc::new(quil_tries::ShaInclusionProver));
    crdt.set_forest(Forest::with_namespace(
        db.clone(),
        quil_store::FOREST_NAMESPACE,
    ));
    crdt.set_unified_tree(true);
    crdt.set_app_shard_prefixes(QUIL, vec![vec![]]);
    let clock = quil_store::RocksClockStore::new(db.clone());
    let frames = (1_200_000u64..1_200_080).chain([1_200_200, 1_202_000]);
    for frame in frames {
        for app in [QUIL, GLOBAL] {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: [1; 32],
                },
                &frame.to_be_bytes(),
            )
            .unwrap();
        }
        crdt.commit(frame).unwrap();
        clock
            .put_global_frame(
                &GlobalFrame {
                    header: Some(GlobalFrameHeader {
                        frame_number: frame,
                        ..Default::default()
                    }),
                    requests: vec![MessageBundle {
                        timestamp: frame as i64,
                        ..Default::default()
                    }],
                },
                None,
            )
            .unwrap();
    }
    db.put(CONSOLIDATED, [1]).unwrap();
    db.flush().unwrap();
    let mut compact = CompactOptions::default();
    compact.set_change_level(true);
    compact.set_target_level(6);
    db.compact_range_opt(None::<&[u8]>, None::<&[u8]>, &compact)
        .unwrap();
    drop(clock);
    drop(crdt);
    drop(db);

    let db = open(dir.path(), false, false).unwrap();
    let before = visible_rows(&db);
    let saved = guard(|k| Ok(db.get(k)?)).unwrap();
    let lower = lower_membership(&db);
    let source_files = db.live_files().unwrap();
    drop(db);
    let command = |steps: &str, limit: &str| {
        vec![
            "prune-global".into(),
            dir.path().as_os_str().into(),
            "--apply".into(),
            "--blobs-only".into(),
            "--steps".into(),
            steps.into(),
            "--max-deletes".into(),
            "1".into(),
            "--max-input-mib".into(),
            limit.into(),
        ]
    };
    // Refuse an undersized staging budget before any logical deletion.
    run(command("40", "1")).unwrap();
    let db = open(dir.path(), false, false).unwrap();
    assert_eq!(visible_rows(&db), before);
    drop(db);
    run(command("40", "128")).unwrap();

    let db = open(dir.path(), false, false).unwrap();
    check_guard(&saved, |k| Ok(db.get(k)?)).unwrap();
    let blob_prefix = quil_store::encoding::hypergraph_vertex_data_v2_shard_prefix(
        "vertex",
        "adds",
        &quil_store::encoding::prover_registry_shard(),
    );
    let mut root_prefix = vec![quil_store::encoding::HG_ROOT_VERSION, 0, 0];
    root_prefix.extend_from_slice(&GLOBAL);
    let mut removed_blobs = 0;
    let mut retained_blobs = 0;
    let mut removed_roots = 0;
    for (key, value) in &before {
        let after = db.get(key).unwrap();
        if key.starts_with(&blob_prefix) {
            let frame = u64::from_be_bytes(value.as_ref().try_into().unwrap());
            if frame < 1_200_040 {
                assert_eq!(after, None);
                removed_blobs += 1;
            } else {
                // Includes the floor (1,200,200) and current (1,202,000).
                assert_eq!(after.as_deref(), Some(value.as_ref()));
                retained_blobs += 1;
            }
        } else if key.starts_with(&root_prefix) && after.is_none() {
            removed_roots += 1;
        } else {
            // Every forest record, all APP records, and every archived frame
            // and request body are byte-for-byte identical.
            assert_eq!(
                after.as_deref(),
                Some(value.as_ref()),
                "{}",
                hex::encode(key)
            );
        }
    }
    assert_eq!((removed_blobs, retained_blobs), (40, 42));
    assert!(removed_roots > 0);
    let files = db.live_files().unwrap();
    assert!(files.iter().filter(|f| f.level == 0).count() >= 40);
    for original in &source_files {
        assert!(files.iter().any(|f| f.name == original.name
            && f.level == original.level
            && f.size == original.size));
    }
    let rows = visible_rows(&db);
    let plan = drain_plan(&files);
    assert!(plan.input_bytes < 128 * MIB);
    drop(db);
    let drained = drain_l0(dir.path(), &saved, 128 * MIB, RESERVE).unwrap();
    assert_eq!(drained.l0_after, 0);
    let db = open(dir.path(), false, false).unwrap();
    assert_eq!(visible_rows(&db), rows);
    assert_eq!(lower_membership(&db), lower);
    drop(db);

    // A new staging invocation resumes logically deleted versions, then stops
    // at the floor instead of erasing the last old value needed for retention.
    run(command("100", "128")).unwrap();
    let db = open(dir.path(), false, false).unwrap();
    let blobs: Vec<_> = db
        .prefix_iterator(&blob_prefix)
        .map(Result::unwrap)
        .take_while(|(key, _)| key.starts_with(&blob_prefix))
        .map(|(_, value)| u64::from_be_bytes(value.as_ref().try_into().unwrap()))
        .collect();
    assert_eq!(blobs, vec![1_200_200, 1_202_000]);
    check_guard(&saved, |k| Ok(db.get(k)?)).unwrap();
}

#[test]
fn blob_staging_checks_next_pass_space_and_preserves_the_later_drain_reserve() {
    let stage = BlobStage {
        original: Vec::new(),
        initial_total: 0,
        initial_input: 0,
        pass_allowance: 8 * MIB,
    };
    let staged = 16 * MIB;
    let next_staged = 24 * MIB;
    let allowance_for_wal_and_ssts = 16 * MIB;
    let needed = RESERVE + 2 * next_staged + allowance_for_wal_and_ssts;
    assert!(stage.stop_reason(staged, 40, needed, 24 * MIB).is_none());
    assert!(stage
        .stop_reason(staged, 40, needed - 1, 24 * MIB)
        .unwrap()
        .contains("free bytes"));
    assert!(stage
        .stop_reason(staged, 40, needed, 24 * MIB - 1)
        .unwrap()
        .contains("staging limit"));
    assert!(stage
        .stop_reason(staged, MAX_STAGED_L0_FILES, needed, 24 * MIB)
        .unwrap()
        .contains("L0 file count"));
}

#[test]
fn full_run_defers_a_blocked_descent_and_continues_other_sources() {
    let dir = descent_fixture(false);
    let db = open(dir.path(), false, false).unwrap();
    let rows = visible_rows(&db);
    let saved = guard(|key| Ok(db.get(key)?)).unwrap();
    drop(db);
    let result = compact_pruned_scoped(
        dir.path(),
        &saved,
        64 * 1024,
        RESERVE,
        1000,
        true,
        None,
        Some(ReclaimPhase::Blobs),
    )
    .unwrap();
    assert!(
        result.jobs > 1 && result.bottom_level_jobs > 0,
        "{result:?}"
    );
    assert_eq!(result.stop_reason, 5);
    assert!(result.deferred_files > 0);
    let db = open(dir.path(), false, false).unwrap();
    assert_eq!(visible_rows(&db), rows);
    check_guard(&saved, |key| Ok(db.get(key)?)).unwrap();
}

#[test]
fn full_run_defers_sparse_sources_after_measured_low_yield_but_keeps_dense_work() {
    let dir = fixture();
    let mut opts = options(false);
    opts.set_level_compaction_dynamic_level_bytes(false);
    let db = DB::open(&opts, dir.path()).unwrap();
    let prefix = global_ranges()[0].start.clone();
    let key = |group: u8, id: u16| [prefix.as_slice(), &[group], &id.to_be_bytes()].concat();
    let external = tempfile::tempdir().unwrap();
    let payload = incompressible_payload(MIB as usize);
    let path = external.path().join("bottom.sst");
    let mut writer = rocksdb::SstFileWriter::create(&opts);
    writer.open(&path).unwrap();
    writer.put(key(0, 0), b"keep").unwrap();
    writer.put(key(50, 1), &payload).unwrap();
    writer.put(key(255, 0), b"keep").unwrap();
    writer.finish().unwrap();
    db.ingest_external_file(vec![path]).unwrap();
    for group in [10, 20, 30, 50] {
        let path = external.path().join(format!("source-{group}.sst"));
        let mut writer = rocksdb::SstFileWriter::create(&opts);
        writer.open(&path).unwrap();
        let deletes = if group == 50 { 1000 } else { 1 };
        for id in 1..=deletes {
            writer.delete(key(group, id)).unwrap();
        }
        writer.put(key(group, 2000), &payload).unwrap();
        writer.finish().unwrap();
        db.ingest_external_file(vec![path]).unwrap();
    }
    // Follow a sparse source first, then let full mode consider the remaining
    // sources. Dense records must still reach L6; sparse sources can remain.
    let rows = visible_rows(&db);
    let saved = guard(|key| Ok(db.get(key)?)).unwrap();
    drop(db);
    let result = compact_pruned_scoped(
        dir.path(),
        &saved,
        256 * MIB,
        RESERVE,
        100,
        true,
        None,
        Some(ReclaimPhase::Blobs),
    )
    .unwrap();
    assert!(result.input_bytes - result.output_bytes > MIB);
    assert!(result.bottom_level_jobs >= 3, "{result:?}");
    assert!(result.deferred_files > 0, "{result:?}");
    let db = open(dir.path(), false, false).unwrap();
    assert_eq!(visible_rows(&db), rows);
    check_guard(&saved, |key| Ok(db.get(key)?)).unwrap();
}

#[test]
fn full_run_stops_without_looping_when_staging_cannot_fit_and_compaction_cannot_help() {
    let dir = fixture();
    let db = open(dir.path(), false, false).unwrap();
    let rows = visible_rows(&db);
    drop(db);
    let error = run(vec![
        "full".into(),
        dir.path().as_os_str().into(),
        "--apply".into(),
        "--stage-input-mib".into(),
        "1".into(),
    ])
    .unwrap_err();
    assert!(error.to_string().contains("no progress"), "{error:#}");
    let db = open(dir.path(), false, false).unwrap();
    assert_eq!(visible_rows(&db), rows);
    let defaults = parse(vec!["full".into(), "store".into()]).unwrap();
    assert!(!defaults.apply);
    assert_eq!(
        (
            defaults.steps,
            defaults.deletes,
            defaults.stage_input,
            defaults.max_input
        ),
        (500, 100_000, 1024 * MIB, 4096 * MIB)
    );
    assert!(parse(vec![
        "full".into(),
        "store".into(),
        "--stage-input-mib".into(),
        "4097".into()
    ])
    .is_err());
    assert!(parse(vec![
        "full".into(),
        "store".into(),
        "--max-cycles".into(),
        "0".into()
    ])
    .is_err());
}

/// `status` counts what retention would delete from a store nobody prunes,
/// through a read-only handle, and reports none once it has been pruned.
#[test]
fn status_reports_a_backlog_before_pruning_and_none_after() {
    use quil_hypergraph::{HypergraphCrdt, Location};
    let dir = tempfile::tempdir().unwrap();
    let mut opts = options(false);
    opts.create_if_missing(true);
    let db = CoordinatedDb::new(DB::open(&opts, dir.path()).unwrap());
    let store = Arc::new(quil_store::RocksHypergraphStore::new(db.clone()));
    let crdt = HypergraphCrdt::new(store, Arc::new(quil_tries::ShaInclusionProver));
    crdt.set_forest(Forest::with_namespace(
        db.clone(),
        quil_store::FOREST_NAMESPACE,
    ));
    crdt.set_unified_tree(true);
    crdt.set_app_shard_prefixes(QUIL, vec![vec![]]);
    for frame in [1_200_000u64, 1_200_100, 1_200_200, 1_202_000] {
        for app in [QUIL, GLOBAL] {
            crdt.add_vertex(
                &Location {
                    app_address: app,
                    data_address: [1; 32],
                },
                &frame.to_be_bytes(),
            )
            .unwrap();
        }
        crdt.commit(frame).unwrap();
    }
    db.put(CONSOLIDATED, [1]).unwrap();
    db.put(
        quil_store::encoding::clock_global_latest_index(),
        1_202_000u64.to_be_bytes(),
    )
    .unwrap();
    drop(crdt);
    drop(db);

    let sample = |limit| status(open(dir.path(), false, false).unwrap(), limit, true).unwrap();
    let before = sample(1_000_000);
    assert_eq!(before.frame, 1_202_000);
    let adds = before
        .trees
        .iter()
        .find(|t| (t.set, t.phase) == (0, 0))
        .unwrap();
    assert_eq!(adds.shard_id, GLOBAL);
    assert_eq!(adds.index_entries, 4);
    assert_eq!(adds.frames, (1_200_000, 1_202_000));
    assert_eq!(adds.head, Some(adds.versions.1));
    // The cull frame is 1,200,560: the root of frame 1,200,200 is the floor,
    // and the two before it are overdue.
    assert_eq!(adds.overdue_roots, 2);
    assert!(adds.eligible_nodes > 0 && !adds.nodes_capped, "{adds:?}");
    assert!(adds.oldest_stale.unwrap() <= adds.watermark.unwrap());
    assert!(
        before.blobs.iter().any(|b| b.eligible == 2 && !b.capped),
        "{before:?}"
    );
    assert!(before.blocked_blobs.is_empty());
    assert!(before.lag() > 0);
    assert!(before
        .verdicts()
        .iter()
        .any(|line| line.starts_with("BACKLOG")));
    // A limit bounds the counts and says so.
    let capped = sample(1);
    assert!(capped
        .trees
        .iter()
        .any(|t| t.nodes_capped && t.eligible_nodes == 1));
    assert!(capped
        .verdicts()
        .iter()
        .any(|line| line.contains("at least")));
    // Only GLOBAL trees are reported.
    assert!(before.trees.iter().all(|t| t.shard_id.starts_with(&GLOBAL)));

    run(vec![
        "prune-global".into(),
        dir.path().as_os_str().into(),
        "--apply".into(),
        "--steps".into(),
        "20".into(),
    ])
    .unwrap();
    let after = sample(1_000_000);
    assert!(
        after
            .trees
            .iter()
            .all(|t| t.overdue_roots == 0 && t.eligible_nodes == 0),
        "{after:?}"
    );
    assert!(after.blobs.iter().all(|b| b.eligible == 0));
    assert_eq!(after.lag(), 0);
    assert_eq!(after.verdicts().len(), 1);
    assert!(after.verdicts()[0].starts_with("CURRENT"));
    // The command itself, with a second sample, leaves the files alone.
    let files = |dir: &std::path::Path| {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let listed = files(dir.path());
    run(vec![
        "status".into(),
        dir.path().as_os_str().into(),
        "--watch".into(),
        "1".into(),
        "--limit".into(),
        "10".into(),
    ])
    .unwrap();
    assert_eq!(files(dir.path()), listed);
    assert!(parse(vec!["status".into(), "store".into(), "--apply".into()]).is_err());
    assert!(parse(vec![
        "inspect".into(),
        "store".into(),
        "--watch".into(),
        "5".into()
    ])
    .is_err());
}
