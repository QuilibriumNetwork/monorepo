//! Why no archive gave this node what it read: the answers by class, so an
//! error names more than the last archive's. No archive is named; each has a
//! line of its own where it fails.

use quil_engine::worker_execution::{NO_CONNECTION_AT_ALL, NO_CONNECTION_OR_ANSWER};
use quil_rpc::archive_client::past_decoding_limit;
use quil_rpc::ArchiveClientError;
use quil_types::error::QuilError;

/// Why a read from one archive failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    NoConnection,
    NoAnswer,
    /// The archive answered that it does not hold what was read.
    NotHeld,
    /// The archive answered with an error of its own.
    Refused,
    /// The tree download failed, on either side.
    SyncFailed,
    /// What the archive served did not pass this node's checks.
    Invalid,
    /// The committed tree is empty and this node's is not; the archive was
    /// not asked.
    OwnTree,
    /// This node's scratch store failed; the archive was not asked.
    Scratch,
}

impl Failure {
    const ALL: [Self; 8] = [
        Self::NoConnection,
        Self::NoAnswer,
        Self::NotHeld,
        Self::Refused,
        Self::SyncFailed,
        Self::Invalid,
        Self::OwnTree,
        Self::Scratch,
    ];

    fn text(self) -> &'static str {
        match self {
            Self::NoConnection => "no connection",
            Self::NoAnswer => "no answer",
            Self::NotHeld => "not held",
            Self::Refused => "refused",
            Self::SyncFailed => "tree download failed",
            Self::Invalid => "failed this node's checks",
            Self::OwnTree => "this node's tree not empty",
            Self::Scratch => "this node's scratch store failed",
        }
    }
}

/// A request over an open connection that `error` ended.
impl From<&ArchiveClientError> for Failure {
    fn from(error: &ArchiveClientError) -> Self {
        match error {
            error if crate::prover_message_transport_prod::transient(error) => Self::NoAnswer,
            ArchiveClientError::Rpc(status) if status.code() == tonic::Code::NotFound => {
                Self::NotHeld
            }
            ArchiveClientError::Rpc(status) if !past_decoding_limit(status) => Self::Refused,
            // What remains is this node's refusal of the answer.
            _ => Self::Invalid,
        }
    }
}

/// How many archives failed one read, by class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ArchiveFailures([usize; Failure::ALL.len()]);

impl ArchiveFailures {
    pub(crate) fn note(&mut self, failure: Failure) {
        self.0[failure as usize] += 1;
    }

    /// Why no archive gave this node `what`. An answer several archives gave,
    /// and no other, is called network-wide; a failure that may be this
    /// node's is not.
    pub(crate) fn text(&self, what: &str) -> String {
        let asked: usize = self.0.iter().sum();
        let classes: Vec<(Failure, usize)> = Failure::ALL
            .into_iter()
            .zip(self.0)
            .filter(|(_, count)| *count > 0)
            .collect();
        match classes.as_slice() {
            [] => format!("no archive is known to read {what} from"),
            [(Failure::NoConnection, _)] => {
                format!("no archive gave {what}: {NO_CONNECTION_AT_ALL} {asked} tried")
            }
            [(Failure::NoConnection, unconnected), (Failure::NoAnswer, unanswered)] => format!(
                "no archive gave {what}: {NO_CONNECTION_OR_ANSWER} {asked} tried \
                 ({unconnected} {}, {unanswered} {})",
                Failure::NoConnection.text(),
                Failure::NoAnswer.text()
            ),
            [(failure, _)] => {
                let network_wide =
                    asked > 1 && matches!(failure, Failure::NotHeld | Failure::Refused);
                format!(
                    "no archive gave {what}: {} at all {asked} tried{}",
                    failure.text(),
                    if network_wide { " (network-wide)" } else { "" }
                )
            }
            _ => {
                let counts: Vec<String> = classes
                    .iter()
                    .map(|(failure, count)| format!("{count} {}", failure.text()))
                    .collect();
                format!(
                    "no archive gave {what}: of {asked} tried, {}",
                    counts.join(", ")
                )
            }
        }
    }

    /// `last`, the last archive's error, telling every archive's failure
    /// instead of its own. It keeps its kind, on which callers decide; a kind
    /// no archive read returns keeps its text too.
    pub(crate) fn explain(&self, last: QuilError, what: &str) -> QuilError {
        let text = self.text(what);
        match last {
            QuilError::Store(_) => QuilError::Store(text),
            QuilError::Crypto(_) => QuilError::Crypto(text),
            QuilError::P2p(_) => QuilError::P2p(text),
            QuilError::Execution(_) => QuilError::Execution(text),
            QuilError::ExecutionUnavailable(_) => QuilError::ExecutionUnavailable(text),
            QuilError::Serialization(_) => QuilError::Serialization(text),
            QuilError::InvalidArgument(_) => QuilError::InvalidArgument(text),
            QuilError::NotFound(_) => QuilError::NotFound(text),
            QuilError::Internal(_) => QuilError::Internal(text),
            QuilError::Io(error) => QuilError::Io(std::io::Error::new(error.kind(), text)),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failures(of: &[Failure]) -> ArchiveFailures {
        let mut failures = ArchiveFailures::default();
        for failure in of {
            failures.note(*failure);
        }
        failures
    }

    #[test]
    fn only_one_answer_from_every_archive_is_network_wide() {
        use Failure::*;
        for (of, text) in [
            (
                vec![NotHeld; 3],
                "no archive gave the tree: not held at all 3 tried (network-wide)",
            ),
            (
                vec![NotHeld, NoAnswer, NotHeld],
                "no archive gave the tree: of 3 tried, 1 no answer, 2 not held",
            ),
            // This node's link may be why.
            (
                vec![NoConnection; 2],
                "no archive gave the tree: no connection at all 2 tried",
            ),
            // One archive does not speak for the network.
            (
                vec![Refused],
                "no archive gave the tree: refused at all 1 tried",
            ),
            (vec![], "no archive is known to read the tree from"),
        ] {
            assert_eq!(failures(&of).text("the tree"), text);
        }
    }

    /// The class of a recovery that `of` failed.
    fn class(of: &[Failure]) -> &'static str {
        let last = QuilError::ExecutionUnavailable("last".into());
        let error = failures(of).explain(last, "the GLOBAL headers");
        quil_engine::worker_execution::failure_class(&error.to_string())
    }

    /// A recovery that read no archive as none connected is classed so, not
    /// "other"; one an archive answered is not.
    #[test]
    fn no_connection_at_all_is_classed_as_a_connection_failure() {
        let unconnected = class(&[Failure::NoConnection; 3]);
        assert_eq!(unconnected, "connect", "unconnected: its class");
        assert_eq!(class(&[Failure::NoConnection]), "connect");
        assert_eq!(class(&[Failure::NoConnection, Failure::NotHeld]), "other");
    }

    /// Archives that failed only by no connection and no answer point at this
    /// node's link, whichever failed last.
    #[test]
    fn a_mix_of_no_connection_and_no_answer_is_a_connection_failure() {
        use Failure::*;
        for of in [
            vec![NoConnection, NoAnswer],
            vec![NoAnswer, NoConnection, NoAnswer],
        ] {
            assert_eq!(class(&of), "connect", "unreached mix: its class");
        }
        assert_eq!(
            failures(&[NoAnswer, NoConnection, NoAnswer]).text("the tree"),
            "no archive gave the tree: no connection or no answer at all 3 tried \
             (1 no connection, 2 no answer)"
        );
    }

    /// One archive that did answer shows this node's link works. Archives
    /// that all connected and gave no answer are no connection failure.
    #[test]
    fn a_mix_with_an_answer_is_no_connection_failure() {
        use Failure::*;
        for of in [
            vec![NoConnection, NoAnswer, Refused],
            vec![NoConnection, Refused],
            vec![NoAnswer, Refused],
            vec![NoConnection, NoAnswer, NotHeld],
            vec![NoAnswer; 2],
        ] {
            assert_eq!(class(&of), "other", "answered mix: its class, {of:?}");
        }
    }

    /// An answer this node refused is not called the archives' refusal, nor
    /// network-wide; a refusal of the archives is.
    #[test]
    fn an_answer_this_node_refused_is_not_the_archives_refusal() {
        let told = |error: ArchiveClientError| failures(&[(&error).into(); 2]).text("the tree");
        for error in [
            ArchiveClientError::FrameRefused("too large".into()),
            ArchiveClientError::MissingField("frame"),
            // This node's limit on an answer, as its gRPC client words it.
            ArchiveClientError::Rpc(tonic::Status::out_of_range(
                "Error, decoded message length too large: found 9 bytes, the limit is: 8 bytes",
            )),
        ] {
            let cause = error.to_string();
            assert_eq!(
                told(error),
                "no archive gave the tree: failed this node's checks at all 2 tried",
                "own_check: {cause}"
            );
        }
        assert_eq!(
            told(tonic::Status::permission_denied("no").into()),
            "no archive gave the tree: refused at all 2 tried (network-wide)"
        );
    }

    #[test]
    fn an_explained_error_keeps_its_kind() {
        let failures = failures(&[Failure::NotHeld, Failure::Invalid]);
        let told = |last| failures.explain(last, "the tree");
        let unavailable = told(QuilError::ExecutionUnavailable("192.0.2.1: gone".into()));
        assert!(matches!(&unavailable, QuilError::ExecutionUnavailable(text)
            if text.contains("1 not held") && !text.contains("192.0.2.1")));
        assert!(matches!(
            told(QuilError::InvalidArgument("root".into())),
            QuilError::InvalidArgument(_)
        ));
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert!(matches!(told(refused.into()), QuilError::Io(error)
            if error.kind() == std::io::ErrorKind::ConnectionRefused));
    }
}
