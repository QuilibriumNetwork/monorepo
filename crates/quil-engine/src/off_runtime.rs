//! Slow checks off the async runtime's threads.
//!
//! A frame's VDF, certificate or storage proof takes a millisecond to tens of
//! them, during which no other task of its thread runs: an application worker
//! has one thread for all of its own.

/// `work`'s result, from a blocking thread: the caller waits for it, the
/// other tasks of its runtime thread do not. A panic of `work` goes on here.
/// Once started, `work` runs to its end even if this is dropped.
pub async fn on_blocking_thread<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(work).await {
        Ok(done) => done,
        Err(error) => match error.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            // Never started: the runtime is shutting down, and this task ends
            // with it.
            Err(_) => std::future::pending().await,
        },
    }
}

/// `subject`, handed back with `check`'s answer about it, from a blocking
/// thread ([`on_blocking_thread`]).
pub async fn checked<S: Send + 'static, T: Send + 'static>(
    subject: S,
    check: impl FnOnce(&S) -> T + Send + 'static,
) -> (S, T) {
    on_blocking_thread(move || {
        let answer = check(&subject);
        (subject, answer)
    })
    .await
}

/// The thread of each check this test process ran, for the tests of the
/// callers that move theirs off the runtime.
#[cfg(test)]
pub(crate) mod checks {
    use std::sync::Mutex;
    use std::thread::ThreadId;

    static RAN_ON: Mutex<Vec<ThreadId>> = Mutex::new(Vec::new());

    /// A check begins on this thread.
    pub(crate) fn note() {
        RAN_ON.lock().unwrap().push(std::thread::current().id());
    }

    /// Forget the checks a test's setup ran itself.
    pub(crate) fn forget() {
        RAN_ON.lock().unwrap().clear();
    }

    /// At least `least` checks ran since the last call here or to
    /// [`forget`], none on this thread, which is a test's runtime.
    pub(crate) fn assert_off_the_runtime(least: usize) {
        let ran = std::mem::take(&mut *RAN_ON.lock().unwrap());
        assert!(
            ran.len() >= least,
            "premise: {least} checks ran, not {}",
            ran.len()
        );
        assert!(
            !ran.contains(&std::thread::current().id()),
            "CHECKED-ON-THE-RUNTIME: {ran:?}"
        );
    }
}
