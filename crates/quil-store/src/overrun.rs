//! A warning while long work is still running, not only once it ends.
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::time::Duration;

/// Run `work`, and `overrun` once, on the thread `name`, if it is still
/// running after `budget`. Nothing cuts the work short.
pub(crate) fn watched<T>(
    name: &str,
    budget: Duration,
    overrun: impl FnOnce() + Send,
    work: impl FnOnce() -> T,
) -> T {
    let (finished, finishing) = channel::<()>();
    std::thread::scope(|scope| {
        // Without the thread the work only goes unwatched.
        let _ = std::thread::Builder::new()
            .name(name.into())
            .spawn_scoped(scope, move || {
                if finishing.recv_timeout(budget) == Err(RecvTimeoutError::Timeout) {
                    overrun();
                }
            });
        // Dropped after a panic of `work` too, which ends the thread.
        let _finished = finished;
        work()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Work past its budget is told while it runs, and work within it is
    /// not.
    #[test]
    fn only_work_past_its_budget_is_told_and_while_it_runs() {
        let (tell, told) = channel::<()>();
        let seen = watched(
            "overrun-test",
            Duration::from_millis(1),
            move || tell.send(()).unwrap(),
            || told.recv_timeout(Duration::from_secs(60)),
        );
        assert_eq!(seen, Ok(()), "OVERRUN-UNTOLD");
        let (tell, told) = channel::<()>();
        let done = watched(
            "overrun-test",
            Duration::from_secs(3600),
            move || tell.send(()).unwrap(),
            || 7,
        );
        assert_eq!(done, 7);
        assert!(
            told.recv().is_err(),
            "OVERRUN-FALSE: told within the budget"
        );
    }
}
