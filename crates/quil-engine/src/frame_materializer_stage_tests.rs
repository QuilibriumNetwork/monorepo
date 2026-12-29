//! What a slow GLOBAL frame's execution logs of its stages.

use super::*;
use crate::frame_stages::{
    tests::{delay_running, slowed},
    Stage,
};
use std::time::Duration;

/// Longer than the bound of the slow-step lines.
const OVER: Duration = Duration::from_secs(11);

/// The slow-execution lines of a frame whose `stage` runs `by` longer.
fn slow_lines(stage: Stage, by: Duration) -> Vec<String> {
    let fixture = Fixture::new(None);
    let root = fixture
        .source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    let input = frame(1, root);
    let (result, log) = slowed(stage, by, || materialize_logged(&fixture, &input));
    result.unwrap();
    assert_eq!(fixture.source.last_materialized_frame(), 1);
    slow_lines_of(&log)
}

/// The slow-execution lines in `log`.
fn slow_lines_of(log: &str) -> Vec<String> {
    log.lines()
        .filter(|line| line.contains("slow GLOBAL frame execution"))
        .map(str::to_owned)
        .collect()
}

/// A frame that failed after a slow stage does not read like a completed one:
/// the line names the stage it ended in beside the longest.
#[test]
fn a_slow_frame_that_failed_says_in_which_stage_it_ended() {
    println!("REACH ended early");
    let fault = quil_types::error::QuilError::ExecutionUnavailable("planted fault".into());
    let (fixture, input, _) = refused_deploy(b"slow stage then a fault token", vec![fault]);
    let (result, log) = slowed(Stage::HeaderChecks, OVER, || {
        materialize_logged(&fixture, &input)
    });
    let Err(error) = result else {
        panic!("the planted fault did not fail the frame");
    };
    assert!(error.to_string().contains("planted fault"), "{error}");
    let lines = slow_lines_of(&log);
    assert_eq!(lines.len(), 1, "STAGE-LINE: one line: {lines:?}");
    for part in [
        " outcome=\"ended early in messages\" ",
        " longest_stage=\"shard header checks\" ",
    ] {
        assert!(
            lines[0].contains(part),
            "STAGE-OUTCOME: no {part:?} in {}",
            lines[0]
        );
    }

    let lines = slow_lines(Stage::HeaderChecks, OVER);
    assert!(
        lines[0].contains(" outcome=\"completed\" "),
        "STAGE-OUTCOME: not completed: {}",
        lines[0]
    );
}

/// The cutover's callbacks rebuild whole trees: no small store write.
#[test]
fn a_slow_legacy_maintenance_is_named_maintenance() {
    println!("REACH legacy maintenance");
    let mut fixture = Fixture::new(None);
    fixture.source = fixture
        .source
        .with_unified_cutover_consolidate(Arc::new(|_| {
            delay_running(OVER);
            true
        }));
    fixture.source.hypergraph.set_unified_tree(false);
    let cutover = quil_execution::global_intrinsic::materialize::unified_tree_cutover_frame();
    fixture.source.seed_cursor(cutover - 1);
    let root = fixture
        .source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    // Only its maintenance matters here, not how the rest of it goes.
    let (_, log) = materialize_logged(&fixture, &frame(cutover, root));
    assert!(fixture.source.hypergraph.unified_tree(), "the callback ran");
    let lines = slow_lines_of(&log);
    assert_eq!(lines.len(), 1, "STAGE-LINE: one line: {lines:?}");
    assert!(
        lines[0].contains(" longest_stage=\"maintenance and registry catch-up\" ")
            && !lines[0].contains("small store write"),
        "STAGE-MAINTENANCE: {}",
        lines[0]
    );
}

/// The recovery of a frame whose state landed before the process stopped
/// names its slow stage too, from the epoch pass on.
#[test]
fn a_slow_recovery_names_its_slow_stage() {
    println!("REACH slow recovery");
    for stage in [Stage::EpochPass, Stage::RootCommit] {
        let fixture = Fixture::new(None);
        let root = || {
            fixture
                .source
                .hypergraph
                .current_forest_phase_root(&[0xff; 32], 0)
                .unwrap()
        };
        fixture.source.materialize(&frame(1, root())).unwrap();
        let second = frame(2, root());
        fixture.source.begin_execution_checkpoint(&second).unwrap();
        fixture
            .source
            .execution_manager
            .commit_frame_with_global_cursor(2)
            .unwrap();
        let mut recovered = None;
        let log = slowed(stage, OVER, || {
            crate::frame_materializer::tests::logged(|| {
                recovered = Some(fixture.source.recover_unfinished_execution());
            })
        });
        assert_eq!(
            recovered.unwrap().unwrap(),
            Some(UnfinishedExecution::Applied(2))
        );
        let lines = slow_lines_of(&log);
        let name = stage.name();
        assert_eq!(
            lines.len(),
            1,
            "STAGE-RECOVERY: one line for {name}: {lines:?}"
        );
        for part in [
            " frame=2 ",
            " role=\"recovery\" ",
            " outcome=\"completed\" ",
            &format!(" longest_stage=\"{name}\" "),
        ] {
            assert!(
                lines[0].contains(part),
                "STAGE-RECOVERY: no {part:?} in {}",
                lines[0]
            );
        }
    }
}

/// The number that follows `name=` first in `line`.
fn number(line: &str, name: &str) -> u64 {
    let after = line.split(&format!(" {name}=")).nth(1).expect(name);
    let digits = after.split(|c: char| !c.is_ascii_digit()).next();
    digits.unwrap().parse().expect(name)
}

#[test]
fn a_slow_frame_logs_one_line_that_names_the_slow_stage() {
    println!("REACH slow stage");
    for stage in Stage::ALL {
        let lines = slow_lines(stage, OVER);
        let name = stage.name();
        assert_eq!(lines.len(), 1, "STAGE-LINE: one line for {name}: {lines:?}");
        let line = &lines[0];
        assert!(
            line.contains(&format!("longest_stage=\"{name}\"")),
            "STAGE-NAME: {name} was slow: {line}"
        );
        for part in [
            " frame=1 ",
            " role=\"in place\" ",
            " commit_parts=commits=1 ",
            " root_commit_parts=commits=1 ",
            " prover_rows_read_ms=",
            " check=\"",
        ] {
            assert!(line.contains(part), "STAGE-PART: no {part:?} in {line}");
        }
        assert!(number(line, "longest_ms") >= 11_000, "{line}");
    }
}

#[test]
fn a_fast_frame_logs_no_stage_line() {
    println!("REACH fast frame");
    let lines = slow_lines(Stage::Commit, Duration::ZERO);
    assert!(
        lines.is_empty(),
        "STAGE-FAST: a fast frame logged {lines:?}"
    );
}

/// Each printed stage lost less than a millisecond to rounding, and nothing
/// else is missing: every moment of the execution is some stage's.
#[test]
fn the_stage_times_sum_to_the_total() {
    println!("REACH stage sum");
    let lines = slow_lines(Stage::Commit, OVER);
    let line = lines.first().expect("the slow frame's line");
    let stages = line.split(" stages=[").nth(1).unwrap();
    let stages = stages.split(']').next().unwrap();
    let times: Vec<u64> = stages
        .split("(\"")
        .skip(1)
        .map(|stage| {
            let took = stage.split("\", ").nth(1).unwrap();
            took.split(')').next().unwrap().parse().unwrap()
        })
        .collect();
    assert_eq!(times.len(), Stage::ALL.len(), "every stage ran: {line}");
    let (total, sum) = (number(line, "total_ms"), times.iter().sum::<u64>());
    assert!(
        sum <= total && total - sum <= times.len() as u64,
        "STAGE-SUM: the stages sum to {sum} of {total} ms: {line}"
    );
}
