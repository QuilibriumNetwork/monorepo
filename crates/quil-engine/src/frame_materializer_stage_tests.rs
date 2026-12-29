//! What a slow GLOBAL frame's execution logs of its stages.

use super::*;
use crate::frame_stages::{tests::slowed, Stage};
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
    log.lines()
        .filter(|line| line.contains("slow GLOBAL frame execution"))
        .map(str::to_owned)
        .collect()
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
