//! How long each step of a paid write took, for the one line printed when the
//! write ends.

use std::time::Duration;

/// A step of a paid write, in the order the steps run.
#[derive(Clone, Copy)]
pub(crate) enum Step {
    /// Building and sending the settlement that pays for the write.
    Pay,
    /// Claiming a settlement paid earlier, in place of [`Step::Pay`] and
    /// [`Step::Certify`].
    Reuse,
    /// Waiting for the settlement to be certified.
    Certify,
    /// Sending the write itself.
    Send,
}

impl Step {
    fn label(self) -> &'static str {
        match self {
            Self::Pay => "building and sending the payment",
            Self::Reuse => "claiming a reused pre-funded settlement (nothing paid now)",
            Self::Certify => "waiting for its certification",
            Self::Send => "sending the request",
        }
    }
}

/// The steps a paid write has taken, each with its elapsed time.
pub(crate) struct StepTimes {
    /// Time since a fixed instant.
    clock: Box<dyn Fn() -> Duration + Send + Sync>,
    done: Vec<(Step, Duration)>,
    /// The step under way and when it began.
    running: Option<(Step, Duration)>,
}

impl StepTimes {
    /// Start timing with [`Step::Pay`], the first step of every paid write.
    pub(crate) fn start() -> Self {
        let started = std::time::Instant::now();
        Self::with_clock(move || started.elapsed())
    }

    /// [`Self::start`] reading the time from `clock`.
    pub(crate) fn with_clock(clock: impl Fn() -> Duration + Send + Sync + 'static) -> Self {
        let now = clock();
        Self {
            clock: Box::new(clock),
            done: Vec::new(),
            running: Some((Step::Pay, now)),
        }
    }

    /// End the step under way and begin `step`.
    pub(crate) fn begin(&mut self, step: Step) {
        self.finish();
        self.running = Some((step, (self.clock)()));
    }

    /// The step under way claims a settlement paid earlier; nothing is paid.
    pub(crate) fn reusing_settlement(&mut self) {
        if let Some((step, _)) = &mut self.running {
            *step = Step::Reuse;
        }
    }

    /// End the step under way.
    pub(crate) fn finish(&mut self) {
        if let Some((step, began)) = self.running.take() {
            self.done.push((step, (self.clock)().saturating_sub(began)));
        }
    }

    /// One line naming each step taken and its elapsed time. A step still
    /// under way, where the write failed or gave up, is marked so.
    pub(crate) fn line(&self) -> String {
        let mut steps: Vec<String> = self
            .done
            .iter()
            .map(|(step, took)| format!("{} {:.1} s", step.label(), took.as_secs_f64()))
            .collect();
        if let Some((step, began)) = self.running {
            let took = (self.clock)().saturating_sub(began);
            steps.push(format!(
                "{} {:.1} s (not finished)",
                step.label(),
                took.as_secs_f64()
            ));
        }
        format!("Time taken: {}.", steps.join(", "))
    }
}
