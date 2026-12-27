//! What a confidential submission prints so its sender can find it again,
//! and `--wait`: the operation's GLOBAL commit decision, then its coins.
//!
//! The global commit decides every relayed operation (transfers, splits,
//! merges, escrows, shields, mint claims, custom-token mints, settlements)
//! once and records the decision in GLOBAL state, keyed by the application
//! and the operation id (SHA3-256 of the operation bytes): committed or
//! rejected, and the deciding GLOBAL frame. Any node reads that record like a
//! spend marker. An operation a shard refuses (a bad proof, a short fee) is
//! never decided, so an absent record means pending or refused.
//!
//! A coin's address covers the frame of the shard that executed the
//! operation, so it does not exist at submission. After the commit the wallet
//! finds the operation's coins in a coin scan by their one-time owner keys.
use super::{RecipientWallet, TokenCtx};

// Lines go through the output sink in scope (the node manager's notices),
// else to stdout/stderr, as the other wallet commands do.
macro_rules! say {
    ($($arg:tt)*) => {
        crate::commands::token::output::line(format!($($arg)*))
    };
}
macro_rules! say_err {
    ($($arg:tt)*) => {
        crate::commands::token::output::err_line(format!($($arg)*))
    };
}

use quil_execution::token_intrinsic::global_commit::{self, Decision};
use quil_lattice_ct::confidential::transfer::Output;
use quil_types::consensus::{ALERT_HALTED_SHARDS, HALTED_SUBMISSION_HOURS};

type Client =
    quil_types::proto::node::node_service_client::NodeServiceClient<tonic::transport::Channel>;

/// Pause between decision reads, and between coin scans, while waiting.
const POLL: std::time::Duration = std::time::Duration::from_secs(5);

/// The `--wait` a printed check command suggests.
const SUGGESTED_WAIT_SECS: u64 = 600;

/// How long a submitting command follows its operation.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Follow {
    /// `--wait`: zero prints the identifiers and returns.
    pub(crate) wait: std::time::Duration,
    /// Page cap of a coin scan for the operation's coins: `--max-pages`, else
    /// none.
    pub(crate) max_pages: usize,
}

/// Which shard executes a submitted operation, as far as the wallet knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Route {
    /// Any live shard of the application: the one its bundle hash
    /// designates, or another once that one has held it too long.
    Designated,
    /// A shield: the live shard holding its legacy sources.
    SourceShard,
    /// That shard path (a shield whose source shard the wallet looked up).
    Shard(Vec<bool>),
    /// GLOBAL, for an application no shard covers.
    Global,
}

/// One submitted operation, as its sender can find it again.
pub(in crate::commands::token) struct Submitted {
    pub(super) application: [u8; 32],
    /// The global commit's key for it: SHA3-256 of the operation bytes.
    pub(super) operation: [u8; 32],
    /// SHA3-256 of the signed bundle; node logs name it by its first 4 bytes.
    pub(super) bundle: [u8; 32],
    pub(super) route: Route,
    /// The coins it creates, in its spend entry's order.
    pub(super) outputs: Vec<Output>,
    /// Whether it also funds an escrow (a pending transfer).
    pub(super) escrow: bool,
}

impl Submitted {
    /// `None` for an operation the global commit does not decide: the QUIL
    /// reward mint, whose authorization GLOBAL itself executes.
    pub(super) fn of(network: &[u8; 32], application: [u8; 32], bytes: &[u8]) -> Option<Self> {
        use quil_execution::token_engine::{TYPE_LATTICE_PENDING, TYPE_LATTICE_SHIELD};
        use quil_execution::token_intrinsic::spend_entries;
        let kind = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?);
        if !spend_entries::commits_globally(&application, kind) {
            return None;
        }
        Some(Self {
            application,
            operation: global_commit::tx_id(bytes),
            bundle: [0; 32],
            route: if kind == TYPE_LATTICE_SHIELD {
                Route::SourceShard
            } else {
                Route::Designated
            },
            outputs: spend_entries::operation_outputs(network, &application, kind, bytes)
                .unwrap_or_default(),
            escrow: kind == TYPE_LATTICE_PENDING,
        })
    }
}

/// `0x`-prefixed hex.
fn hex32(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// An argument as a POSIX shell reads it back unchanged.
pub(super) fn shell_word(word: &str) -> String {
    if !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._:=,+@%-".contains(&b))
    {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// The command that reads the operation's decision later, through the same
/// node and wallet configuration as the command that submitted it.
pub(super) fn check_command(
    program: &str,
    read_flags: &[String],
    application: &[u8; 32],
    operation: &[u8; 32],
) -> String {
    let mut words = vec![program.to_string(), "token".into(), "inclusion".into()];
    words.push(hex32(operation));
    if application != &quil_execution::domains::QUIL_TOKEN {
        words.push("--application".into());
        words.push(hex::encode(application));
    }
    words.extend(read_flags.iter().cloned());
    words.push("--wait".into());
    words.push(SUGGESTED_WAIT_SECS.to_string());
    words
        .iter()
        .map(|word| shell_word(word))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The program name this process was started as, for commands it prints.
pub(super) fn program() -> String {
    std::env::args()
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "qclient".into())
}

fn coins(n: usize) -> String {
    match n {
        0 => "no coins".into(),
        1 => "1 coin".into(),
        n => format!("{n} coins"),
    }
}

/// The lines a submission prints: what was sent, where it goes, and what is
/// not known yet.
pub(super) fn submitted_lines(what: &str, s: &Submitted, head: Option<u64>) -> Vec<String> {
    let mut lines = vec![match head {
        Some(head) => {
            format!("Confidential {what} submitted; the node's GLOBAL head was frame {head}.")
        }
        None => format!("Confidential {what} submitted."),
    }];
    lines.push(format!("  operation:   {}", hex32(&s.operation)));
    lines.push(format!(
        "  application: {}{}",
        hex32(&s.application),
        if s.application == quil_execution::domains::QUIL_TOKEN {
            " (QUIL)"
        } else {
            ""
        }
    ));
    let logs = format!("node logs: bundle={}", hex::encode(&s.bundle[..4]));
    lines.push(match &s.route {
        Route::Designated => format!(
            "  shard:       chosen as it executes: the live shard its bundle hash designates, \
             any shard if that one holds it too long ({logs})"
        ),
        Route::SourceShard => {
            format!("  shard:       the live shard holding its legacy source coins ({logs})")
        }
        Route::Shard(path) => format!(
            "  shard:       {} (holds its legacy source coins; {logs})",
            hex::encode(quil_forest::encode_shard_bit_path(&s.application, path))
        ),
        Route::Global => {
            "  shard:       none: GLOBAL executes it, as no shard covers the application".into()
        }
    });
    lines.push(format!(
        "  creates:     {}{}; a coin's address exists once the operation executes",
        coins(s.outputs.len()),
        if s.escrow {
            " and an escrow (the recipient's `token escrows` lists it)"
        } else {
            ""
        }
    ));
    lines
}

/// Why waiting has not settled the operation, and what to run later.
pub(super) fn pending_message(
    what: &str,
    waited_secs: u64,
    node: NodeStatus,
    check: &str,
) -> String {
    format!(
        "the {what} is not committed after {waited_secs} s{}: a shard has not executed it yet, \
         or refused it (a refused operation leaves no record and spends nothing). {}Check again \
         with: {check}",
        node.head
            .map(|head| format!(" (GLOBAL head {head})"))
            .unwrap_or_default(),
        node.halt_note(what)
            .map(|note| format!("{note} "))
            .unwrap_or_default()
    )
}

/// The decision line, or the error a rejection is.
pub(super) fn decision_outcome(what: &str, decision: &Decision) -> anyhow::Result<String> {
    match decision {
        Decision::Committed { frame } => {
            Ok(format!("The {what} committed in GLOBAL frame {frame}."))
        }
        Decision::Rejected { frame, reason } => Err(anyhow::anyhow!(
            "the {what} was rejected by the global commit in GLOBAL frame {frame}: {reason}; \
             it spent and created nothing"
        )),
    }
}

/// Read the global commit's decision on `operation` of `application`.
pub(super) async fn read_decision(
    client: &Client,
    application: &[u8; 32],
    operation: &[u8; 32],
) -> anyhow::Result<Option<Decision>> {
    let mut address = quil_execution::global_schema::GLOBAL_INTRINSIC_ADDRESS.to_vec();
    address.extend_from_slice(&global_commit::decision_address(application, operation)?);
    let response = client
        .clone()
        .max_decoding_message_size(66_560)
        .get_vertex_data(quil_types::proto::node::GetVertexDataRequest {
            address,
            full_data: true,
        })
        .await?
        .into_inner();
    let (present, blob) = RecipientWallet::decode_global_record(response)?;
    if !present {
        return Ok(None);
    }
    global_commit::decode_decision(&blob).map_err(|e| anyhow::anyhow!("{UNDECODABLE}: {e}"))
}

/// Prefix of a decision record that will not decode on a retry either.
const UNDECODABLE: &str = "malformed decision record";

/// What the node says of itself, each part `None` when it does not answer.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct NodeStatus {
    /// Its GLOBAL head.
    pub(super) head: Option<u64>,
    /// How many shards it sees halted for too few provers, or
    /// [`ALERT_HALTED_SHARDS`] after a GLOBAL alert; `None` from an older
    /// node too.
    pub(super) halted: Option<u32>,
}

impl NodeStatus {
    /// Ask the node behind `client`, for at most [`STATUS_WAIT`].
    pub(super) async fn read(client: &Client) -> Self {
        let mut client = client.clone();
        let request = quil_types::proto::node::GetNodeInfoRequest::default();
        match tokio::time::timeout(STATUS_WAIT, client.get_node_info(request)).await {
            Ok(Ok(info)) => {
                let info = info.into_inner();
                Self {
                    head: Some(info.last_global_head_frame),
                    halted: info.halted_shards,
                }
            }
            _ => Self::default(),
        }
    }

    /// While shards are halted: what that means for the submitted `what`, and
    /// when nodes drop or forget it.
    pub(super) fn halt_note(self, what: &str) -> Option<String> {
        let halted = self.halted.filter(|halted| *halted > 0)?;
        if halted == ALERT_HALTED_SHARDS {
            return Some(format!(
                "A GLOBAL alert stopped this node's shards, and none of them executes anything \
                 until the node is restarted. A restarted node forgets the {what}; it may still \
                 execute if another node holds it."
            ));
        }
        let shards = if halted == 1 {
            "1 shard".to_string()
        } else {
            format!("{halted} shards")
        };
        Some(format!(
            "The node sees {shards} halted for too few provers, and none of its shards executes \
             anything until they recover; the {what} may still execute after that. If the halt \
             lasts more than {HALTED_SUBMISSION_HOURS} hours, nodes drop the {what}; a node \
             restarted meanwhile forgets it."
        ))
    }
}

/// How long a wait or its error is held up for the node's status.
const STATUS_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

async fn node_status(tc: &TokenCtx) -> NodeStatus {
    match tc.connect().await {
        Ok(client) => NodeStatus::read(&client).await,
        Err(_) => NodeStatus::default(),
    }
}

/// Poll the decision on `operation` (`what`) until it exists or `deadline`
/// passes. Read failures retry until the deadline; the last one is returned
/// with `None`. An operation this wallet submitted whose input another
/// operation consumed is refused on arrival and never decided: once a poll
/// reads that, the wait ends with the error ([`input_spent`]).
async fn await_decision(
    tc: &TokenCtx,
    what: &str,
    application: &[u8; 32],
    operation: &[u8; 32],
    deadline: std::time::Instant,
) -> anyhow::Result<(Option<Decision>, Option<String>)> {
    #[cfg(feature = "native-proof")]
    let mut inputs = super::pending::InputWatch::operation(tc, what, application, operation);
    #[cfg(not(feature = "native-proof"))]
    let _ = what;
    loop {
        let read = match tc.connect().await {
            Ok(client) => {
                let read = read_decision(&client, application, operation).await;
                #[cfg(feature = "native-proof")]
                if matches!(read, Ok(None)) {
                    inputs.poll(&client, deadline, POLL).await?;
                }
                read
            }
            Err(error) => Err(error),
        };
        let failure = match read {
            Ok(Some(decision)) => {
                #[cfg(feature = "native-proof")]
                inputs.decided(&decision);
                return Ok((Some(decision), None));
            }
            Ok(None) => None,
            Err(error) if error.to_string().starts_with(UNDECODABLE) => return Err(error),
            Err(error) => Some(error.to_string()),
        };
        if std::time::Instant::now() + POLL > deadline {
            return Ok((None, failure));
        }
        tokio::time::sleep(POLL).await;
    }
}

impl RecipientWallet {
    /// The addresses of `wanted` coins, by one-time owner key and content,
    /// from complete coin scans repeated until all are found or `deadline`
    /// passes. A scan reads every coin of the application, as `token coins`
    /// does, without opening any memo.
    pub(super) async fn find_coins(
        &self,
        client: &Client,
        wanted: &[Output],
        max_pages: usize,
        deadline: std::time::Instant,
    ) -> anyhow::Result<Vec<Option<[u8; 32]>>> {
        let mut found = vec![None; wanted.len()];
        loop {
            let started = std::time::Instant::now();
            let mut scan = super::CoinScan::new(max_pages)?;
            let mut pages = 0usize;
            while !scan.finished() && std::time::Instant::now() < deadline {
                for record in self.scan_next_records(client, &mut scan).await? {
                    if let Some(index) = wanted.iter().position(|coin| coin == &record.output) {
                        found[index] = Some(record.address);
                    }
                }
                pages += 1;
                if let Some(line) = scan.progress("coins") {
                    say_err!("{line}");
                }
            }
            say_err!(
                "coin scan: {pages} pages in {:.1} s{}",
                started.elapsed().as_secs_f64(),
                if scan.finished() {
                    ""
                } else {
                    " (stopped when the wait ended)"
                }
            );
            if found.iter().all(Option::is_some) || std::time::Instant::now() + POLL > deadline {
                return Ok(found);
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// Whether this wallet can open `output`: the coin is its own.
    pub(super) fn owns(&self, output: &Output) -> bool {
        self.open_memo(output).is_ok()
    }
}

/// Print what identifies a submitted operation, and the command that checks
/// it later unless the caller waits for it.
pub(in crate::commands::token) async fn announce(
    tc: &TokenCtx,
    what: &str,
    submitted: &Submitted,
    waits: bool,
) {
    for line in submitted_lines(what, submitted, node_status(tc).await.head) {
        say!("{line}");
    }
    if !waits {
        say!(
            "Not committed yet. Check with: {}",
            check_command(
                &program(),
                &tc.read_flags,
                &submitted.application,
                &submitted.operation
            )
        );
    }
}

/// Wait until `deadline` for the GLOBAL commit decision on each submitted
/// operation, then for the coins the committed ones created. A rejection, or
/// no decision by the deadline, is an error that says what to run later.
pub(in crate::commands::token) async fn settle(
    tc: &TokenCtx,
    wallet: &RecipientWallet,
    what: &str,
    submitted: &[Submitted],
    follow: Follow,
    deadline: std::time::Instant,
) -> anyhow::Result<()> {
    say!(
        "Waiting up to {} s for the global commit to decide it...",
        follow.wait.as_secs()
    );
    if let Some(note) = node_status(tc).await.halt_note(what) {
        say!("{note}");
    }
    let mut failures = Vec::new();
    let mut committed = Vec::new();
    for s in submitted {
        let (decision, failure) =
            match await_decision(tc, what, &s.application, &s.operation, deadline).await {
                Ok(read) => read,
                Err(error) if input_spent(&error) => {
                    failures.push(format!("{error:#}"));
                    continue;
                }
                Err(error) => return Err(error),
            };
        match decision {
            Some(decision) => match decision_outcome(what, &decision) {
                Ok(line) => {
                    say!("{line}");
                    committed.extend(s.outputs.iter().cloned());
                }
                Err(error) => failures.push(error.to_string()),
            },
            None => {
                let check = check_command(&program(), &tc.read_flags, &s.application, &s.operation);
                let node = node_status(tc).await;
                let mut message = pending_message(what, follow.wait.as_secs(), node, &check);
                if let Some(failure) = failure {
                    message.push_str(&format!("; the last read failed: {failure}"));
                }
                failures.push(message);
            }
        }
    }
    if !committed.is_empty() {
        say!(
            "Looking for its {} in coin scans until the wait ends...",
            coins(committed.len())
        );
        // The commit is settled; a scan that fails only leaves the addresses
        // unknown.
        let found = match tc.connect().await {
            Ok(client) => {
                wallet
                    .find_coins(&client, &committed, follow.max_pages, deadline)
                    .await
            }
            Err(error) => Err(error),
        }
        .unwrap_or_else(|error| {
            say!("The coin scan failed: {error}.");
            vec![None; committed.len()]
        });
        for (index, (output, address)) in committed.iter().zip(&found).enumerate() {
            let own = wallet.owns(output);
            let owner = if own {
                "this wallet's"
            } else {
                "the recipient's"
            };
            match address {
                Some(address) => say!("  coin {}: {} ({owner})", index + 1, hex32(address)),
                None => say!(
                    "  coin {}: not in the scan yet ({owner}); the shard owning its block \
                     delivers it after the commit{}",
                    index + 1,
                    if own {
                        ", and `token coins` lists it then"
                    } else {
                        ""
                    }
                ),
            }
        }
    }
    match failures.as_slice() {
        [] => Ok(()),
        [one] => anyhow::bail!("{one}"),
        several => anyhow::bail!("{}", several.join("\n")),
    }
}

/// Whether `error` is a wait ended by an input another operation consumed.
fn input_spent(error: &anyhow::Error) -> bool {
    #[cfg(feature = "native-proof")]
    return error.is::<super::pending::InputSpent>();
    #[cfg(not(feature = "native-proof"))]
    {
        let _ = error;
        false
    }
}

/// [`announce`] one submitted operation, then [`settle`] it with `--wait`.
pub(in crate::commands::token) async fn follow(
    tc: &TokenCtx,
    wallet: &RecipientWallet,
    what: &str,
    submitted: Option<Submitted>,
    follow: Follow,
) -> anyhow::Result<()> {
    let deadline = std::time::Instant::now() + follow.wait;
    let Some(submitted) = submitted else {
        say!("Confidential {what} submitted.");
        return Ok(());
    };
    announce(tc, what, &submitted, !follow.wait.is_zero()).await;
    if follow.wait.is_zero() {
        return Ok(());
    }
    settle(
        tc,
        wallet,
        what,
        std::slice::from_ref(&submitted),
        follow,
        deadline,
    )
    .await
}

/// `token inclusion <operation>`: the global commit's decision on an
/// operation, waiting up to `wait` for one.
pub(in crate::commands::token) async fn run_inclusion(
    tc: &TokenCtx,
    application: &str,
    operation: &str,
    wait: std::time::Duration,
) -> anyhow::Result<()> {
    let application = super::identifier(application)?;
    let operation = super::identifier(operation)?;
    let deadline = std::time::Instant::now() + wait;
    let (decision, failure) =
        await_decision(tc, "operation", &application, &operation, deadline).await?;
    if let Some(decision) = decision {
        say!("{}", decision_outcome("operation", &decision)?);
        return Ok(());
    }
    if let Some(failure) = failure {
        anyhow::bail!("the node did not answer for the decision: {failure}");
    }
    let message = pending_message(
        "operation",
        wait.as_secs(),
        node_status(tc).await,
        &check_command(&program(), &tc.read_flags, &application, &operation),
    );
    anyhow::ensure!(wait.is_zero(), "{message}");
    say!("Not decided yet: {message}");
    Ok(())
}

/// A mint authorization's claim readiness, as the node reports it.
fn mint_state_label(state: quil_types::proto::node::MintAuthorizationState) -> &'static str {
    use quil_types::proto::node::MintAuthorizationState as State;
    match state {
        State::Claimable => "claimable",
        State::AwaitingCitableRoot => "included, awaiting a root a claim can cite",
        State::NotIncluded => "not included",
        State::NoCitableRoot => "included, but no retained root a claim can cite",
        State::NoRetainedRoot => "no retained root",
        State::Unspecified => "unknown",
    }
}

/// The command that claims the mint authorization saved at `saved`.
pub(super) fn claim_command(
    program: &str,
    read_flags: &[String],
    saved: &std::path::Path,
) -> String {
    let mut words = vec![
        program.to_string(),
        "token".into(),
        "mint".into(),
        "--claim".into(),
        saved.display().to_string(),
    ];
    words.extend(read_flags.iter().cloned());
    words.push("--wait".into());
    words.push(SUGGESTED_WAIT_SECS.to_string());
    words
        .iter()
        .map(|word| shell_word(word))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Why one mint authorization status read got no answer, when another read
/// may get one: the node or the path to it, not the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unanswered {
    /// No connection to the node.
    Connect,
    /// A per-request deadline, this client's or the node's, passed.
    Deadline,
    /// The connection failed during the read.
    Transport,
    /// The node's status readers were all busy.
    Busy,
}

impl Unanswered {
    /// The class of a failed read worth repeating, or `None` for an answer
    /// from the node itself. A status this client made from a transport
    /// failure or its own deadline carries that failure as its source; one
    /// the node sent carries none. The node's own Unavailable means it does
    /// not report authorization status.
    fn of(status: &tonic::Status) -> Option<Self> {
        let local = std::error::Error::source(status).is_some();
        match status.code() {
            tonic::Code::Cancelled | tonic::Code::DeadlineExceeded => Some(Self::Deadline),
            _ if local => Some(Self::Transport),
            tonic::Code::ResourceExhausted | tonic::Code::Aborted => Some(Self::Busy),
            _ => None,
        }
    }

    fn what(self) -> &'static str {
        match self {
            Self::Connect => "cannot reach the node",
            Self::Deadline => "no answer before the request's deadline",
            Self::Transport => "the connection failed",
            Self::Busy => "the node's status readers are busy",
        }
    }
}

/// One status read: the node's answer, or why there was none.
enum StatusRead {
    Answer(Result<quil_types::proto::node::GetMintAuthorizationStatusResponse, tonic::Status>),
    Unanswered(Unanswered, String),
}

async fn read_mint_status(tc: &TokenCtx, receipt: &[u8; 32]) -> StatusRead {
    let mut client = match tc.connect().await {
        Ok(client) => client,
        Err(error) => return StatusRead::Unanswered(Unanswered::Connect, format!("{error:#}")),
    };
    let status = client
        .get_mint_authorization_status(quil_types::proto::node::GetMintAuthorizationStatusRequest {
            receipt: receipt.to_vec(),
        })
        .await;
    match status {
        Ok(response) => StatusRead::Answer(Ok(response.into_inner())),
        Err(status) => match Unanswered::of(&status) {
            Some(class) => StatusRead::Unanswered(class, status.to_string()),
            None => StatusRead::Answer(Err(status)),
        },
    }
}

/// Wait until `deadline` for the node to report the reward mint authorization
/// `mint` claimable, polling at least once. A read the node does not answer
/// (a deadline, a lost connection, busy readers) is read again until the
/// deadline, said once per class; every read after the first ends with the
/// wait. A node that does not report authorization status (an older release,
/// or one without a coin provider) leaves the claim to find out: `Ok(false)`.
pub(in crate::commands::token) async fn await_claimable(
    tc: &TokenCtx,
    mint: &quil_lattice_ct::confidential::mint::MintStatement,
    saved: &std::path::Path,
    deadline: std::time::Instant,
) -> anyhow::Result<bool> {
    use quil_types::proto::node::MintAuthorizationState as State;
    let receipt = quil_execution::token_intrinsic::mint_authorization::receipt_address(mint)?;
    let mut noticed: Vec<Unanswered> = Vec::new();
    let mut first = true;
    loop {
        // The first read keeps the channel's own deadline, so `--wait 0`
        // still reads once; a later one ends with the wait.
        let read = if first {
            read_mint_status(tc, &receipt).await
        } else {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            tokio::time::timeout(left, read_mint_status(tc, &receipt))
                .await
                .unwrap_or_else(|_| {
                    StatusRead::Unanswered(
                        Unanswered::Deadline,
                        "no answer before the wait ended".into(),
                    )
                })
        };
        first = false;
        let pending = match read {
            StatusRead::Answer(Ok(status)) => {
                if status.state() == State::Claimable {
                    say!(
                        "The mint authorization is claimable: {}.",
                        crate::util::remote_text(&status.reason)
                    );
                    return Ok(true);
                }
                format!(
                    "{}: {}",
                    mint_state_label(status.state()),
                    crate::util::remote_text(&status.reason)
                )
            }
            StatusRead::Answer(Err(status))
                if matches!(
                    status.code(),
                    tonic::Code::Unimplemented | tonic::Code::Unavailable
                ) =>
            {
                say!(
                    "The node does not report mint authorization status ({}); the claim \
                     finds out.",
                    crate::util::status_text(&status)
                );
                return Ok(false);
            }
            StatusRead::Answer(Err(status)) => {
                anyhow::bail!("mint authorization status: {status}")
            }
            StatusRead::Unanswered(class, detail) => {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if !noticed.contains(&class) && left >= POLL {
                    noticed.push(class);
                    say!(
                        "Mint authorization status: {} ({detail}); reading again every {} s \
                         for the {} s left of the wait.",
                        class.what(),
                        POLL.as_secs(),
                        left.as_secs()
                    );
                }
                format!("the last status read failed: {}: {detail}", class.what())
            }
        };
        if std::time::Instant::now() + POLL > deadline {
            anyhow::bail!(
                "the mint authorization is not claimable yet ({pending}). Run again: {}",
                claim_command(&program(), &tc.read_flags, saved)
            );
        }
        tokio::time::sleep(POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn submitted(application: [u8; 32], outputs: usize, escrow: bool) -> Submitted {
        use quil_lattice_ct::confidential::{AmountOpening, CommitmentKey};
        let context = [1; 32];
        let output = Output {
            commitment: CommitmentKey::derive(&context)
                .commit(5, &AmountOpening::from_seed(&context, &[2; 32])),
            owner: [3; quil_lattice_ct::confidential::relation::membership::IDENTITY_BYTES],
            memo: [4; quil_lattice_ct::confidential::transfer::MEMO_BYTES],
        };
        let mut bundle = [0; 32];
        bundle[..4].copy_from_slice(&[0x1a, 0x2b, 0x3c, 0x4d]);
        Submitted {
            application,
            operation: [0xab; 32],
            bundle,
            route: Route::Designated,
            outputs: vec![output; outputs],
            escrow,
        }
    }

    #[test]
    fn a_submission_names_its_operation_application_shard_and_coins() {
        let quil = quil_execution::domains::QUIL_TOKEN;
        let lines = submitted_lines("transfer", &submitted(quil, 2, false), Some(965_678));
        assert_eq!(
            lines[0],
            "Confidential transfer submitted; the node's GLOBAL head was frame 965678."
        );
        assert_eq!(lines[1], format!("  operation:   0x{}", "ab".repeat(32)));
        assert_eq!(
            lines[2],
            format!("  application: 0x{} (QUIL)", hex::encode(quil))
        );
        assert!(
            lines[3].starts_with("  shard:       chosen as it executes: ")
                && lines[3].ends_with("(node logs: bundle=1a2b3c4d)"),
            "{}",
            lines[3]
        );
        assert!(
            lines[4].starts_with("  creates:     2 coins; "),
            "{}",
            lines[4]
        );
        // A shield names the shard holding its sources, as a full filter.
        let mut shield = submitted([9; 32], 1, false);
        shield.route = Route::Shard(vec![true, false, true]);
        let lines = submitted_lines("shield", &shield, None);
        assert_eq!(lines[0], "Confidential shield submitted.");
        assert_eq!(lines[2], format!("  application: 0x{}", "09".repeat(32)));
        assert_eq!(
            lines[3],
            format!(
                "  shard:       {}0003a0 (holds its legacy source coins; node logs: bundle=1a2b3c4d)",
                "09".repeat(32)
            )
        );
        assert!(
            lines[4].starts_with("  creates:     1 coin; "),
            "{}",
            lines[4]
        );
        let mut global = submitted([9; 32], 0, true);
        global.route = Route::Global;
        let lines = submitted_lines("escrow funding", &global, None);
        assert!(lines[3].contains("GLOBAL executes it"), "{}", lines[3]);
        assert!(
            lines[4].starts_with("  creates:     no coins and an escrow "),
            "{}",
            lines[4]
        );
    }

    /// The id a submission prints is the one the executing shard relays to
    /// the global commit, and its coins are the operation's outputs.
    #[test]
    fn a_transfer_is_identified_as_the_shard_relays_it() {
        use quil_lattice_ct::confidential::{
            relation::membership::{Node, IDENTITY_BYTES, NODE_BYTES},
            transfer::{Transfer, TransferStatement},
        };
        let (network, application) = ([1u8; 32], quil_execution::domains::QUIL_TOKEN);
        let mut outputs = submitted(application, 2, false).outputs;
        outputs[1].owner = [8; IDENTITY_BYTES];
        let mut proof = vec![0; 40];
        proof[..8].copy_from_slice(b"QPF6\0\0\0\0");
        let bytes = Transfer {
            statement: TransferStatement {
                network,
                application,
                depth: 32,
                root: Node::from_bytes(&[3u8; NODE_BYTES]).unwrap(),
                images: vec![[4; IDENTITY_BYTES], [5; IDENTITY_BYTES]],
                outputs: outputs.clone(),
                fee: 9,
            },
            proof,
        }
        .encode()
        .unwrap();
        let relayed = quil_execution::token_intrinsic::spend_entries::spend_entry(
            &network,
            &application,
            quil_execution::token_engine::TYPE_LATTICE_TRANSACTION,
            &bytes,
            55,
        )
        .unwrap();
        let s = Submitted::of(&network, application, &bytes).unwrap();
        assert_eq!(s.operation, relayed.tx_id);
        assert_eq!(s.outputs, outputs);
        assert_eq!((s.route, s.escrow), (Route::Designated, false));
        // The QUIL reward mint is GLOBAL's own: no commit decision to follow.
        let mut mint = bytes.clone();
        mint[..4].copy_from_slice(&quil_execution::token_engine::TYPE_LATTICE_MINT.to_be_bytes());
        assert!(Submitted::of(&network, application, &mint).is_none());
    }

    #[test]
    fn the_check_command_reads_through_the_same_node_and_config() {
        let quil = quil_execution::domains::QUIL_TOKEN;
        assert_eq!(
            check_command("qclient", &[], &quil, &[0xab; 32]),
            format!("qclient token inclusion 0x{} --wait 600", "ab".repeat(32))
        );
        let flags = ["--config".to_string(), "/a dir/it's".to_string()];
        assert_eq!(
            check_command("./qclient", &flags, &[9; 32], &[1; 32]),
            format!(
                "./qclient token inclusion 0x{} --application {} --config '/a dir/it'\\''s' --wait 600",
                "01".repeat(32),
                "09".repeat(32)
            )
        );
    }

    #[test]
    fn the_claim_command_names_the_saved_authorization() {
        assert_eq!(
            claim_command(
                "qclient",
                &["--read-rpc".into(), "/ip4/127.0.0.1/tcp/8337".into()],
                std::path::Path::new("/cfg/mint-965667.bin")
            ),
            "qclient token mint --claim /cfg/mint-965667.bin --read-rpc /ip4/127.0.0.1/tcp/8337 \
             --wait 600"
        );
    }

    #[test]
    fn a_decision_reports_its_frame_and_a_rejection_fails() {
        assert_eq!(
            decision_outcome("transfer", &Decision::Committed { frame: 42 }).unwrap(),
            "The transfer committed in GLOBAL frame 42."
        );
        let rejected = decision_outcome(
            "merge",
            &Decision::Rejected {
                frame: 43,
                reason: "already consumed".into(),
            },
        )
        .unwrap_err()
        .to_string();
        assert_eq!(
            rejected,
            "the merge was rejected by the global commit in GLOBAL frame 43: already consumed; \
             it spent and created nothing"
        );
        let node = NodeStatus {
            head: Some(7),
            halted: None,
        };
        let pending = pending_message("split", 30, node, "qclient token inclusion 0x01");
        assert!(
            pending.starts_with("the split is not committed after 30 s (GLOBAL head 7): "),
            "{pending}"
        );
        assert!(pending.ends_with("Check again with: qclient token inclusion 0x01"));
    }

    /// A node that reports no halted shard, or is too old to say, leaves the
    /// text as it was; one that reports some has it say what that means, and
    /// where to look. No text asks for the operation to be sent again.
    #[test]
    fn a_halt_the_node_reports_is_named_in_the_wait_and_its_error() {
        let check = "qclient token inclusion 0x01";
        let node = |halted| NodeStatus {
            head: Some(7),
            halted,
        };
        let before = "the split is not committed after 30 s (GLOBAL head 7): a shard has not \
                      executed it yet, or refused it (a refused operation leaves no record and \
                      spends nothing). Check again with: qclient token inclusion 0x01";
        for unhalted in [None, Some(0)] {
            let note = node(unhalted).halt_note("split");
            assert_eq!(note, None, "NO HALT, YET NAMED: {unhalted:?}");
            assert_eq!(pending_message("split", 30, node(unhalted), check), before);
        }
        let dropped = format!(
            "If the halt lasts more than {HALTED_SUBMISSION_HOURS} hours, nodes drop the split; a \
             node restarted meanwhile forgets it."
        );
        let count = |shards: &str| [format!("{shards} for too few provers"), dropped.clone()];
        let alert = [
            "A GLOBAL alert stopped this node's shards".to_string(),
            "A restarted node forgets the split".to_string(),
        ];
        for (halted, says) in [
            (1, count("1 shard halted")),
            (3, count("3 shards halted")),
            (ALERT_HALTED_SHARDS, alert),
        ] {
            let note = node(Some(halted)).halt_note("split").expect("HALT UNNAMED");
            assert!(note.contains("may still execute"), "HALT TEXT: {note}");
            for says in says {
                assert!(note.contains(&says), "HALT TEXT WITHOUT {says:?}: {note}");
            }
            let pending = pending_message("split", 30, node(Some(halted)), check);
            assert!(
                pending.contains(&note) && pending.ends_with(&format!("Check again with: {check}")),
                "HALT TEXT: {pending}"
            );
            let lower = pending.to_lowercase();
            for advice in [
                "resend",
                "resubmit",
                "send it again",
                "submit it again",
                "retry",
            ] {
                assert!(!lower.contains(advice), "RESEND ADVICE: {pending}");
            }
        }
    }

    /// A node whose status reads answer `script` in turn, each after its
    /// delay; the last entry repeats.
    struct ScriptedStatus {
        script: Vec<(
            std::time::Duration,
            quil_types::proto::node::MintAuthorizationState,
        )>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl quil_types::store::CoinWitnessProvider for ScriptedStatus {
        fn mint_authorization_status(
            &self,
            _receipt: &[u8; 32],
        ) -> quil_types::error::Result<quil_types::store::MintAuthorizationStatusData> {
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (delay, state) = self.script[call.min(self.script.len() - 1)];
            std::thread::sleep(delay);
            Ok(quil_types::store::MintAuthorizationStatusData {
                state,
                reason: format!("read {call}"),
                ..Default::default()
            })
        }
    }

    /// The node's own per-request deadline, which a slow status read
    /// passes: the node answers it with `Cancelled: Timeout expired`.
    const NODE_DEADLINE: std::time::Duration = std::time::Duration::from_millis(300);
    const SLOW: std::time::Duration = std::time::Duration::from_millis(1500);

    /// A node config whose listener serves `provider`, and a wallet
    /// context on it. The directory and the server's stop live as long as
    /// the returned values.
    async fn status_node(
        provider: std::sync::Arc<ScriptedStatus>,
    ) -> (
        tempfile::TempDir,
        TokenCtx,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        use crate::commands::token::test_nodes;
        let directory = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen = format!(
            "/ip4/127.0.0.1/tcp/{}",
            listener.local_addr().unwrap().port()
        );
        let node = test_nodes::write(&directory.path().join("node"), 41, &listen);
        let tc = TokenCtx::from_context(
            &test_nodes::context(false),
            &test_nodes::common(&node.dir, None, false),
        )
        .unwrap();
        let server =
            quil_rpc::node_service::NodeRpcServer::new().with_coin_witness_provider(provider);
        let incoming = futures::stream::unfold(listener, |listener| async {
            Some((listener.accept().await.map(|(stream, _)| stream), listener))
        });
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let serving = tokio::spawn(async {
            tonic::transport::Server::builder()
                .timeout(NODE_DEADLINE)
                .add_service(
                    quil_types::proto::node::node_service_server::NodeServiceServer::new(server),
                )
                .serve_with_incoming_shutdown(incoming, async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        (directory, tc, stop, serving)
    }

    fn mint_statement(network: [u8; 32]) -> quil_lattice_ct::confidential::mint::MintStatement {
        use quil_lattice_ct::confidential::mint::{MintStatement, RewardClaim};
        MintStatement {
            network,
            application: quil_execution::domains::QUIL_TOKEN,
            cited_frame: 1,
            reward_root: [3; 32],
            fee: 1,
            outputs: submitted([0; 32], 1, false).outputs,
            claims: vec![RewardClaim {
                owner: [4; 32],
                value: 8,
                public_key: [0; 897],
                forest_proof: vec![1],
            }],
        }
    }

    /// Lines the code under `work` sent to the output, in order.
    async fn lines_of<F: std::future::Future>(work: F) -> (F::Output, Vec<String>) {
        let (sink, mut lines) = tokio::sync::mpsc::unbounded_channel();
        let output = crate::commands::token::output::capture(sink, work).await;
        let mut all = Vec::new();
        while let Ok(line) = lines.try_recv() {
            all.push(line);
        }
        (output, all)
    }

    /// While GLOBAL finalization is busy a status read can pass its deadline;
    /// the wait reads again, says so once, and ends when it is claimable.
    #[tokio::test]
    async fn a_status_read_past_its_deadline_is_read_again_within_the_wait() {
        use quil_types::proto::node::MintAuthorizationState as State;
        let provider = std::sync::Arc::new(ScriptedStatus {
            script: vec![
                (SLOW, State::NotIncluded),
                (SLOW, State::NotIncluded),
                (std::time::Duration::ZERO, State::AwaitingCitableRoot),
                (std::time::Duration::ZERO, State::Claimable),
            ],
            calls: Default::default(),
        });
        let (directory, tc, stop, serving) = status_node(provider.clone()).await;
        let network =
            quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
        let saved = directory.path().join("mint-1.bin");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        let (result, lines) = lines_of(await_claimable(
            &tc,
            &mint_statement(network),
            &saved,
            deadline,
        ))
        .await;
        let claimable = result.expect("read_not_retried: one unanswered read ended the wait");
        assert!(claimable, "{lines:?}");
        assert_eq!(
            provider.calls.load(std::sync::atomic::Ordering::SeqCst),
            4,
            "{lines:?}"
        );
        let notices = lines
            .iter()
            .filter(|line| line.contains("reading again every 5 s"))
            .count();
        assert_eq!(notices, 1, "said once per class: {lines:?}");
        stop.send(()).unwrap();
        serving.await.unwrap();
    }

    /// Unanswered until the wait ends: the error says the read failed and
    /// names the saved authorization's `--claim` command.
    #[tokio::test]
    async fn an_unanswered_status_wait_ends_naming_the_claim_command() {
        use quil_types::proto::node::MintAuthorizationState as State;
        let provider = std::sync::Arc::new(ScriptedStatus {
            script: vec![(SLOW, State::NotIncluded)],
            calls: Default::default(),
        });
        let (directory, tc, stop, serving) = status_node(provider).await;
        let network =
            quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
        let saved = directory.path().join("mint-1.bin");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
        let started = std::time::Instant::now();
        let (result, _) = lines_of(await_claimable(
            &tc,
            &mint_statement(network),
            &saved,
            deadline,
        ))
        .await;
        let error = result.unwrap_err().to_string();
        assert!(
            error.contains("the last status read failed")
                && error.contains(&format!("token mint --claim {}", saved.display())),
            "no_claim_command: {error}"
        );
        // It read again before the wait ended, and stopped with it.
        assert!(
            started.elapsed() >= std::time::Duration::from_secs(5),
            "{error}"
        );
        assert!(std::time::Instant::now() < deadline + SLOW, "{error}");
        stop.send(()).unwrap();
        serving.await.unwrap();
    }

    /// A deadline or transport failure this client made carries its source;
    /// the node's own answers carry none, and its Unavailable is final.
    #[test]
    fn unanswered_reads_are_told_from_the_nodes_answers() {
        let own_deadline = tonic::Status::from_error(Box::new(tonic::TimeoutExpired(())));
        assert_eq!(own_deadline.code(), tonic::Code::Cancelled);
        assert_eq!(Unanswered::of(&own_deadline), Some(Unanswered::Deadline));
        let refused = tonic::Status::from_error(Box::new(tonic::ConnectError(Box::new(
            std::io::Error::other("connection refused"),
        ))));
        assert_eq!(refused.code(), tonic::Code::Unavailable);
        assert_eq!(
            Unanswered::of(&refused),
            Some(Unanswered::Transport),
            "local_failure_taken_for_an_answer"
        );
        for (status, class) in [
            (
                tonic::Status::cancelled("Timeout expired"),
                Some(Unanswered::Deadline),
            ),
            (
                tonic::Status::deadline_exceeded("late"),
                Some(Unanswered::Deadline),
            ),
            (
                tonic::Status::resource_exhausted("busy"),
                Some(Unanswered::Busy),
            ),
            (tonic::Status::aborted("again"), Some(Unanswered::Busy)),
            (
                tonic::Status::unavailable("coin witness provider not available"),
                None,
            ),
            (tonic::Status::unimplemented("old node"), None),
            (tonic::Status::internal("broken"), None),
            (tonic::Status::invalid_argument("bad receipt"), None),
        ] {
            assert_eq!(Unanswered::of(&status), class, "{status}");
        }
    }
}
