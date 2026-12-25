//! The Coins tab's transfers: the shielded row of Balances shows this
//! wallet's confidential coins, and the Shielded panel under it lists the
//! pending transfers (escrows) it can act on, then the coins. One read on
//! `E` fills both: full scans of the coins and of the escrows, matched on
//! this machine, never on a timer, and never a coin or escrow looked up by
//! its address anywhere but this node. ‹space› marks coins; `T` transfers
//! and `J` merges, spending the marked coins or, with none marked, coins
//! they pick; `X` splits a coin, `P` makes a pending transfer, `A` accepts
//! an incoming one and `R` refunds an outgoing one once its refund frame
//! passes, each behind a confirmation and run through `qclient token`'s own
//! functions. One action at a time, shields and mints included; `--render`
//! reads and quotes but never runs.
//!
//! An action logs one operator line when it starts and one with its
//! outcome (target [`LOG_TARGET`]): the action, frames, the duration and an
//! error class; never amounts, recipients, escrow or coin addresses. The
//! private action log ([`crate::commands::token::action_log`]) keeps the
//! details.

use std::time::{Duration, Instant, SystemTime};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::coins::Notice;
use super::model::{Model, NoticeSeverity};
use super::shield::{error_class, LOG_TARGET};
use super::update::Cmd;
use crate::commands::token::legacy::SUBMITTED_EXCLUSION_SECS;

/// Base units per Q.
const UNITS_PER_Q: u128 = crate::util::UNITS_PER_QUIL as u128;

/// A pending transfer this wallet can act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Escrow {
    pub address: [u8; 32],
    pub amount: u128,
    /// This wallet funded it (refund branch); otherwise it is incoming.
    pub outgoing: bool,
    pub refund_after: u64,
}

/// The most coins one spend takes: the network's input limit.
pub const MAX_MARKS: usize = 4;

/// An unspent confidential coin of this wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coin {
    pub address: [u8; 32],
    pub amount: u128,
    /// This wallet spent it lately and the node still lists it unspent.
    pub held: bool,
}

/// `coins`' total.
fn total(coins: &[Coin]) -> u128 {
    coins
        .iter()
        .fold(0, |sum, coin| sum.saturating_add(coin.amount))
}

/// One read of this wallet's shielded side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// Unspent confidential coins and their total; `None` while the
    /// application holds no confidential coin at all.
    pub coins: Option<(usize, u128)>,
    /// Those coins, the largest first, then by address.
    pub list: Vec<Coin>,
    /// Coins the read left out of the count and total.
    pub skipped: Skipped,
    pub escrows: Vec<Escrow>,
    /// Why the pending transfers could not be read; the coins still were.
    pub escrows_failed: Option<ReadFailure>,
}

/// Why a read of the coins or the pending transfers failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadFailure {
    /// The node released the scan's snapshot `minutes` after the scan
    /// started, before it read every record: a read again stops the same
    /// way.
    #[cfg(feature = "confidential-tokens")]
    Outlived { minutes: u64 },
    /// Any other failure, in its own words: a read again may pass.
    Failed(String),
}

impl ReadFailure {
    /// The notice of `what` (the coins or the pending transfers) whose
    /// read failed so; it offers ‹E› only where a read again may pass.
    fn notice(&self, what: &str) -> String {
        match self {
            #[cfg(feature = "confidential-tokens")]
            Self::Outlived { minutes } => format!(
                "{what}: the network is too large for this node to scan within its \
                 {minutes}-min snapshot."
            ),
            Self::Failed(error) => format!("{what}: read failed ({error}); ‹E› reads them again."),
        }
    }
}

/// Coins a read of the shielded side left out, by kind; anyone can send
/// such a coin to this wallet.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Skipped {
    /// Their memo opens for this wallet but does not match the coin: never
    /// counted or spent.
    pub mismatched: usize,
    /// They share a spend image with a counted coin: only one coin per
    /// image can be spent.
    pub duplicates: usize,
    /// Coins past the read's limit, the smallest: not counted.
    pub limited: usize,
    /// Pending transfers past the read's limit, the last ranked (those this
    /// wallet can act on first, then the largest): not listed.
    pub escrows: usize,
    /// Pending transfers whose memo opens for this wallet but does not
    /// match: they can be neither accepted nor refunded.
    pub escrows_mismatched: usize,
}

/// What an action does, with its exact inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Transfer {
        recipient: String,
        amount: u128,
        /// The coins it spends, all of them; empty: it picks its own.
        coins: Vec<Coin>,
    },
    Pending {
        recipient: String,
        amount: u128,
        /// `None`: the node's GLOBAL head plus about a day.
        refund_after: Option<u64>,
    },
    Accept {
        escrow: [u8; 32],
        amount: u128,
    },
    Refund {
        escrow: [u8; 32],
        amount: u128,
    },
    Merge {
        /// The coins it merges; empty: the largest [`MAX_MARKS`].
        coins: Vec<Coin>,
    },
    /// `coin` into one of `amount` and one of the rest less the fee.
    Split {
        coin: Coin,
        amount: u128,
    },
}

impl Kind {
    /// The coins the action names; none when it picks its own.
    pub fn named(&self) -> &[Coin] {
        match self {
            Self::Transfer { coins, .. } | Self::Merge { coins } => coins,
            Self::Split { coin, .. } => std::slice::from_ref(coin),
            Self::Pending { .. } | Self::Accept { .. } | Self::Refund { .. } => &[],
        }
    }

    /// Whether the action spends coins it does not name.
    fn picks_coins(&self) -> bool {
        self.named().is_empty() && !matches!(self, Self::Accept { .. } | Self::Refund { .. })
    }

    /// The count and total of the coins the action names, if any.
    pub fn named_total(&self) -> Option<(usize, u128)> {
        let coins = self.named();
        (!coins.is_empty()).then(|| (coins.len(), total(coins)))
    }

    /// What the named coins leave this wallet after the amount and `fee`:
    /// a transfer's change, the merged coin or a split's remainder. `None`
    /// when they do not cover them, or the action names none.
    pub fn left(&self, fee: u128) -> Option<u128> {
        let (_, total) = self.named_total()?;
        let amount = match self {
            Self::Transfer { amount, .. } | Self::Split { amount, .. } => *amount,
            _ => 0,
        };
        total.checked_sub(amount)?.checked_sub(fee)
    }

    /// Why the named coins cannot pay the action and `fee`; an action that
    /// names none passes.
    pub fn check_named(&self, fee: u128) -> Result<(), String> {
        if self.named().is_empty() {
            return Ok(());
        }
        match (self, self.left(fee)) {
            (Self::Transfer { .. }, None) => {
                Err("the marked coins do not cover the amount and the fee".into())
            }
            (Self::Split { .. }, None | Some(0)) => {
                Err("the amount and the fee leave no second coin".into())
            }
            (Self::Merge { .. }, None | Some(0)) => {
                Err("the coins to merge do not cover the fee".into())
            }
            _ => Ok(()),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Transfer { .. } => "Transfer",
            Self::Pending { .. } => "Pending transfer",
            Self::Accept { .. } => "Accept",
            Self::Refund { .. } => "Refund",
            Self::Merge { .. } => "Merge",
            Self::Split { .. } => "Split",
        }
    }

    /// The operator log's name of the action.
    pub fn log_name(&self) -> &'static str {
        match self {
            Self::Transfer { .. } => "transfer",
            Self::Pending { .. } => "pending_transfer",
            Self::Accept { .. } => "accept",
            Self::Refund { .. } => "refund",
            Self::Merge { .. } => "merge",
            Self::Split { .. } => "split",
        }
    }
}

/// The confirmation: the action, its quoted fee and, for a merge, the
/// coins it takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    pub kind: Kind,
    pub fee: u128,
    pub max_fee: u128,
    /// Merge: coins and their total.
    pub merge: Option<(usize, u128)>,
}

/// The action a [`Form`] fills in, with the coins marked for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormKind {
    /// Spends these coins, or with none its own pick.
    Transfer(Vec<Coin>),
    Pending,
    Split(Coin),
}

/// An action's form being filled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    pub kind: FormKind,
    /// Recipient, amount in Q and (pending) refund frame; for a split the
    /// amount only.
    pub fields: Vec<String>,
    pub field: usize,
    pub error: Option<String>,
}

impl Form {
    pub fn labels(&self) -> &'static [&'static str] {
        match self.kind {
            FormKind::Pending => &[
                "Recipient escrow address",
                "Amount [Q]",
                "Refund after frame",
            ],
            FormKind::Transfer(_) => &["Recipient address", "Amount [Q]"],
            FormKind::Split(_) => &["Amount [Q]"],
        }
    }

    /// The action as filled in, or what is wrong with it.
    fn action(&self) -> Result<Kind, String> {
        if let FormKind::Split(coin) = &self.kind {
            return Ok(Kind::Split {
                coin: coin.clone(),
                amount: parse_q(&self.fields[0])?,
            });
        }
        let recipient = self.fields[0].trim().to_string();
        if recipient.is_empty() {
            return Err("the recipient is missing".into());
        }
        let amount = parse_q(&self.fields[1])?;
        if let FormKind::Transfer(coins) = &self.kind {
            return Ok(Kind::Transfer {
                recipient,
                amount,
                coins: coins.clone(),
            });
        }
        let refund = self.fields[2].trim().trim_start_matches('f');
        let refund_after = match refund {
            "" => None,
            refund => Some(
                refund
                    .parse()
                    .map_err(|_| format!("refund frame {refund:?} is not a frame"))?,
            ),
        };
        Ok(Kind::Pending {
            recipient,
            amount,
            refund_after,
        })
    }
}

#[derive(Debug)]
pub enum Dialog {
    Form(Form),
    Preparing(Instant),
    Confirm(Preview),
}

/// What a running action reports.
#[cfg_attr(
    not(feature = "native-proof"),
    allow(
        dead_code,
        reason = "only native-proof runs report these; the panel handles them in every build"
    )
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    /// A line the CLI would print.
    Note(String),
    /// The private action log could not be written: why.
    LogFailed(String),
    Done(Result<(), String>),
}

#[derive(Debug)]
pub struct Run {
    pub preview: Preview,
    pub started: Instant,
    /// The GLOBAL head the manager last received when the run started.
    pub start_frame: u64,
    /// The CLI's last progress line.
    pub note: Option<String>,
    pub done: Option<Result<(), String>>,
}

#[derive(Debug, Default)]
pub struct Transfers {
    /// The last read: what it found and when, or why it failed.
    pub read: Option<Result<(Read, SystemTime), ReadFailure>>,
    pub reading: Option<Instant>,
    /// The Shielded panel's row under the cursor: a pending transfer, or
    /// past them a coin.
    pub cursor: usize,
    /// The coins marked for the next action, by address.
    pub marks: Vec<[u8; 32]>,
    /// The list is older than the last submitted action: that one picked its
    /// own coins, or the read began before it. The listed coins may be spent.
    pub stale: bool,
    /// An action was submitted while the read under way ran, so that read
    /// may list what it spent as free: the coins it named.
    overtaken: Option<Vec<[u8; 32]>>,
    pub dialog: Option<Dialog>,
    pub run: Option<Run>,
    pub refused: Option<(String, SystemTime)>,
    /// The last run's private action log could not be written: why.
    pub log_failed: Option<String>,
}

/// The pending transfers of the last read.
pub fn escrows(m: &Model) -> &[Escrow] {
    match &m.coins.transfer.read {
        Some(Ok((read, _))) => &read.escrows,
        _ => &[],
    }
}

/// The coins of the last read.
pub fn coins(m: &Model) -> &[Coin] {
    match &m.coins.transfer.read {
        Some(Ok((read, _))) => &read.list,
        _ => &[],
    }
}

/// Rows of the Shielded panel: the pending transfers, then the coins.
pub fn rows(m: &Model) -> usize {
    escrows(m).len() + coins(m).len()
}

/// The marked coins, as the panel lists them.
pub fn marked(m: &Model) -> Vec<Coin> {
    coins(m)
        .iter()
        .filter(|coin| m.coins.transfer.marks.contains(&coin.address))
        .cloned()
        .collect()
}

/// The marked coins' count and total; `None` with none marked.
pub fn marked_total(m: &Model) -> Option<(usize, u128)> {
    let marked = marked(m);
    (!marked.is_empty()).then(|| (marked.len(), total(&marked)))
}

/// The coin under the panel's cursor.
fn cursor_coin(m: &Model) -> Option<&Coin> {
    let at = m.coins.transfer.cursor.checked_sub(escrows(m).len())?;
    coins(m).get(at)
}

/// The address of the row under the panel's cursor.
pub fn cursor_address(m: &Model) -> Option<&[u8; 32]> {
    let row = escrows(m).get(m.coins.transfer.cursor);
    row.map(|escrow| &escrow.address)
        .or_else(|| cursor_coin(m).map(|coin| &coin.address))
}

/// The coin `X` splits: the one marked, else the one under the cursor
/// while the panel is in focus; or why there is none.
fn split_coin(m: &Model) -> Result<Coin, String> {
    let mut marked = marked(m);
    let coin = match marked.len() {
        0 if m.coins.focus == super::coins::CoinsFocus::Middle => cursor_coin(m).cloned(),
        0 => None,
        1 => marked.pop(),
        count => return Err(format!("it splits one coin; {count} are marked.")),
    };
    let coin = coin.ok_or("select a coin in the Shielded panel.")?;
    spendable(m, &coin)?;
    Ok(coin)
}

/// Why an action may not name `coin`.
fn spendable(m: &Model, coin: &Coin) -> Result<(), String> {
    if coin.held {
        return Err(format!(
            "this coin has a pending spend: free again if that is refused, else {} h after it \
             was sent.",
            SUBMITTED_EXCLUSION_SECS / 3_600
        ));
    }
    if m.coins.transfer.stale {
        return Err(
            "the list is older than the last action; ‹E› reads which coins are left.".into(),
        );
    }
    Ok(())
}

/// The operator log's start line.
fn log_start(run: &Run) {
    tracing::info!(
        target: LOG_TARGET,
        kind = run.preview.kind.log_name(),
        phase = "start",
        coins = run
            .preview
            .merge
            .or(run.preview.kind.named_total())
            .map_or(0, |(coins, _)| coins),
        frame = run.start_frame,
        "transfer action started"
    );
}

/// The operator log's outcome line, at GLOBAL `frame`.
fn log_outcome(run: &Run, frame: u64) {
    let Some(done) = &run.done else {
        return;
    };
    let (outcome, (class, reason)) = match done {
        Ok(()) => ("ok", ("none", "")),
        Err(error) => ("failed", error_class(error)),
    };
    tracing::info!(
        target: LOG_TARGET,
        kind = run.preview.kind.log_name(),
        phase = "outcome",
        outcome,
        error_class = class,
        reason,
        fee_cap_hit = class == "fee_cap",
        duration_s = run.started.elapsed().as_secs(),
        start_frame = run.start_frame,
        frame,
        "transfer action finished"
    );
}

/// A transfer action is proving or submitting.
pub fn running(m: &Model) -> bool {
    m.coins
        .transfer
        .run
        .as_ref()
        .is_some_and(|run| run.done.is_none())
}

/// Some action is under way or awaiting its confirmation.
pub fn busy(m: &Model) -> bool {
    running(m)
        || super::shield::running(m)
        || super::mint::running(m)
        || m.coins.transfer.dialog.is_some()
        || m.coins.mint.dialog.is_some()
        || m.coins.shield.dialog.is_some()
}

/// Why ‹space› cannot mark or unmark the row under the cursor.
fn mark_refusal(m: &Model) -> Option<String> {
    let marks = &m.coins.transfer.marks;
    match cursor_coin(m) {
        None if rows(m) == 0 => Some("no coin listed; ‹E› reads them.".into()),
        None => Some("only coins are marked; this row is a pending transfer.".into()),
        Some(coin) if marks.contains(&coin.address) => None,
        Some(_) if running(m) => Some("another action is in progress.".into()),
        Some(coin) => match spendable(m, coin) {
            Err(why) => Some(why),
            Ok(()) if marks.len() >= MAX_MARKS => Some(format!(
                "{MAX_MARKS} coins are marked, the most one action spends."
            )),
            Ok(()) => None,
        },
    }
}

/// Why `key` (`E`, ‹space›, `T`, `P`, `A`, `R`, `J` or `X`) cannot act
/// now, as the line pressing it shows; `None` when it can. Which panel it
/// needs is the Coins tab's check.
pub fn refusal(m: &Model, key: char) -> Option<String> {
    let marked = m.coins.transfer.marks.len();
    let why = match key {
        'E' if m.coins.transfer.reading.is_some() => "a read is already in progress.".to_string(),
        'E' => return None,
        ' ' => return mark_refusal(m).map(|why| format!("Mark: {why}")),
        _ if busy(m) => "another action is in progress; one action at a time.".to_string(),
        'X' => return split_coin(m).err().map(|why| format!("Split: {why}")),
        'J' if marked == 1 => {
            "one coin is marked; a merge takes two or more, or none for the largest.".to_string()
        }
        'P' if marked > 0 => {
            "a pending transfer picks its own coins; unmark the marked first.".to_string()
        }
        'A' | 'R' => match selected(m) {
            None => "no pending transfer selected; ‹E› reads them.".to_string(),
            Some(escrow) => match (key, escrow.outgoing) {
                ('A', false) => return None,
                ('R', true) if m.last_global_head >= escrow.refund_after => return None,
                ('R', true) => format!(
                    "its refund opens at f{}, in {} frames.",
                    escrow.refund_after,
                    escrow.refund_after - m.last_global_head
                ),
                ('A', true) => "an outgoing transfer is not accepted; ‹R› refunds it.".to_string(),
                _ => "an incoming transfer is accepted with ‹A›.".to_string(),
            },
        },
        _ => return None,
    };
    Some(format!("Transfers: {why}"))
}

/// Show `refusal`'s line for `key`; whether there was one.
fn refused(m: &mut Model, key: char) -> bool {
    match refusal(m, key) {
        Some(why) => {
            m.status_msg = why;
            m.status_is_error = false;
            true
        }
        None => false,
    }
}

/// The escrow under the cursor.
fn selected(m: &Model) -> Option<Escrow> {
    escrows(m).get(m.coins.transfer.cursor).cloned()
}

/// `E`: read the shielded coins and the pending transfers.
pub fn request_read(m: &mut Model) -> Vec<Cmd> {
    if refused(m, 'E') {
        return vec![];
    }
    m.coins.transfer.reading = Some(Instant::now());
    vec![Cmd::FetchShielded]
}

/// A finished read. A failed one leaves no figures: the row and the panel
/// say it failed rather than show older ones as current. A mark stays only
/// on a coin the read lists and no spend holds. A read an action overtook
/// frees none of the coins it named, and leaves the list stale.
pub fn apply_read(m: &mut Model, read: Result<Read, ReadFailure>) {
    let transfers = &mut m.coins.transfer;
    transfers.reading = None;
    let overtaken = transfers.overtaken.take();
    transfers.stale = overtaken.is_some();
    transfers.read = Some(read.map(|read| (read, SystemTime::now())));
    hold(transfers, &overtaken.unwrap_or_default());
    let kept = marked(m)
        .into_iter()
        .filter(|coin| !coin.held)
        .map(|coin| coin.address)
        .collect();
    m.coins.transfer.marks = kept;
    let rows = rows(m);
    m.coins.transfer.cursor = m.coins.transfer.cursor.min(rows.saturating_sub(1));
}

/// ‹space›: mark or unmark the coin under the cursor.
pub fn toggle_mark(m: &mut Model) {
    if refused(m, ' ') {
        return;
    }
    let Some(address) = cursor_coin(m).map(|coin| coin.address) else {
        return;
    };
    let marks = &mut m.coins.transfer.marks;
    match marks.iter().position(|mark| *mark == address) {
        Some(at) => {
            marks.remove(at);
        }
        None => marks.push(address),
    }
}

/// `T` / `P` / `X`: open the action's form, for the marked coins.
pub fn request_form(m: &mut Model, key: char) -> Vec<Cmd> {
    if refused(m, key) {
        return vec![];
    }
    let kind = match key {
        'P' => FormKind::Pending,
        'X' => match split_coin(m) {
            Ok(coin) => FormKind::Split(coin),
            Err(_) => return vec![],
        },
        _ => FormKind::Transfer(marked(m)),
    };
    let mut form = Form {
        kind,
        fields: Vec::new(),
        field: 0,
        error: None,
    };
    form.fields = vec![String::new(); form.labels().len()];
    m.coins.transfer.refused = None;
    m.coins.transfer.dialog = Some(Dialog::Form(form));
    vec![]
}

/// A paste into the open form's field in focus, as if typed: whitespace and
/// control characters are dropped, and anything left clears the error.
pub fn form_paste(m: &mut Model, text: &str) {
    let Some(Dialog::Form(form)) = m.coins.transfer.dialog.as_mut() else {
        return;
    };
    let kept: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    if !kept.is_empty() {
        form.fields[form.field].push_str(&kept);
        form.error = None;
    }
}

/// `A` / `R` / `J`: prepare a confirmation.
pub fn request(m: &mut Model, key: char) -> Vec<Cmd> {
    if refused(m, key) {
        return vec![];
    }
    let kind = match (key, selected(m)) {
        ('J', _) => Kind::Merge { coins: marked(m) },
        ('A', Some(escrow)) => Kind::Accept {
            escrow: escrow.address,
            amount: escrow.amount,
        },
        ('R', Some(escrow)) => Kind::Refund {
            escrow: escrow.address,
            amount: escrow.amount,
        },
        _ => return vec![],
    };
    m.coins.transfer.refused = None;
    m.coins.transfer.dialog = Some(Dialog::Preparing(Instant::now()));
    vec![Cmd::TransferPrepare(kind)]
}

/// `1.5` Q as base units, exactly; at most the precision a base unit has.
pub fn parse_q(text: &str) -> Result<u128, String> {
    let text = text.trim();
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let digits = |part: &str| part.chars().all(|c| c.is_ascii_digit());
    if whole.is_empty() && fraction.is_empty() || !digits(whole) || !digits(fraction) {
        return Err(format!("amount {text:?} is not a number of Q"));
    }
    let whole: u128 = if whole.is_empty() {
        0
    } else {
        whole
            .parse()
            .map_err(|_| format!("amount {text:?} is too large"))?
    };
    let scale = 10u128
        .checked_pow(fraction.len() as u32)
        .ok_or_else(|| format!("amount {text:?} has too many decimals"))?;
    let fraction: u128 = if fraction.is_empty() {
        0
    } else {
        fraction
            .parse()
            .map_err(|_| format!("amount {text:?} has too many decimals"))?
    };
    let scaled = fraction
        .checked_mul(UNITS_PER_Q)
        .ok_or_else(|| format!("amount {text:?} has too many decimals"))?;
    if scaled % scale != 0 {
        return Err(format!(
            "amount {text:?} is not a whole number of base units (1 Q is {UNITS_PER_Q})"
        ));
    }
    let units = whole
        .checked_mul(UNITS_PER_Q)
        .and_then(|units| units.checked_add(scaled / scale))
        .ok_or_else(|| format!("amount {text:?} is too large"))?;
    if units == 0 {
        return Err("the amount must be positive".into());
    }
    Ok(units)
}

/// A key while the form is open: text goes to the field, ‹tab› moves,
/// ‹enter› checks and prepares the confirmation, ‹esc› cancels.
pub fn form_key(m: &mut Model, ev: KeyEvent) -> Vec<Cmd> {
    let Some(Dialog::Form(form)) = m.coins.transfer.dialog.as_mut() else {
        return vec![];
    };
    match ev.code {
        KeyCode::Esc => {
            m.coins.transfer.dialog = None;
            m.status_msg = "Transfers: cancelled; nothing was submitted.".into();
            m.status_is_error = false;
            return vec![];
        }
        KeyCode::Tab | KeyCode::Down => form.field = (form.field + 1) % form.fields.len(),
        KeyCode::BackTab | KeyCode::Up => {
            form.field = (form.field + form.fields.len() - 1) % form.fields.len();
        }
        KeyCode::Backspace => {
            form.fields[form.field].pop();
        }
        KeyCode::Char(c) if !ev.modifiers.contains(KeyModifiers::CONTROL) && !c.is_whitespace() => {
            form.fields[form.field].push(c);
            form.error = None;
        }
        KeyCode::Enter => {
            // The fee is quoted next; without it the coins must cover the
            // amount already.
            let kind = match form
                .action()
                .and_then(|kind| kind.check_named(0).map(|()| kind))
            {
                Ok(kind) => kind,
                Err(error) => {
                    form.error = Some(error);
                    return vec![];
                }
            };
            m.coins.transfer.dialog = Some(Dialog::Preparing(Instant::now()));
            return vec![Cmd::TransferPrepare(kind)];
        }
        _ => {}
    }
    vec![]
}

/// The preparation's answer: a confirmation, or why there is none.
pub fn apply_preview(m: &mut Model, preview: Result<Preview, String>) {
    if !matches!(m.coins.transfer.dialog, Some(Dialog::Preparing(_))) {
        return;
    }
    match preview {
        Ok(preview) => m.coins.transfer.dialog = Some(Dialog::Confirm(preview)),
        Err(error) => {
            m.coins.transfer.dialog = None;
            m.coins.transfer.refused = Some((error, SystemTime::now()));
        }
    }
}

/// A key while the confirmation is open: `y` starts; any other cancels.
pub fn dialog_key(m: &mut Model, ev: KeyEvent) -> Vec<Cmd> {
    let confirmed = ev.code == KeyCode::Char('y') && ev.modifiers.is_empty();
    match m.coins.transfer.dialog.take() {
        Some(Dialog::Confirm(preview)) if confirmed => {
            let run = Run {
                preview: preview.clone(),
                started: Instant::now(),
                start_frame: m.last_global_head,
                note: None,
                done: None,
            };
            log_start(&run);
            m.coins.transfer.run = Some(run);
            m.coins.transfer.log_failed = None;
            m.status_msg.clear();
            vec![Cmd::TransferRun(preview)]
        }
        _ => {
            m.status_msg = "Transfers: cancelled; nothing was submitted.".into();
            m.status_is_error = false;
            vec![]
        }
    }
}

/// List the coins in `spent` with a pending spend.
fn hold(transfers: &mut Transfers, spent: &[[u8; 32]]) {
    if let Some(Ok((read, _))) = &mut transfers.read {
        for coin in &mut read.list {
            coin.held |= spent.contains(&coin.address);
        }
    }
}

/// The coins a submitted `kind` spends: unmarked, and listed with their
/// pending spend until a read begun from now on; the listed ones are out of
/// date when it picked its own.
fn note_spent(transfers: &mut Transfers, kind: &Kind) {
    let spent: Vec<[u8; 32]> = kind.named().iter().map(|coin| coin.address).collect();
    transfers.stale |= kind.picks_coins();
    transfers.marks.retain(|mark| !spent.contains(mark));
    hold(transfers, &spent);
    if transfers.reading.is_some() && (kind.picks_coins() || !spent.is_empty()) {
        transfers.overtaken.get_or_insert_default().extend(spent);
    }
}

/// A running action's report.
pub fn apply_progress(m: &mut Model, progress: Progress) {
    let Some(run) = m.coins.transfer.run.as_mut() else {
        return;
    };
    match progress {
        Progress::Note(note) => run.note = Some(note),
        Progress::LogFailed(why) => m.coins.transfer.log_failed = Some(why),
        Progress::Done(done) => {
            let submitted = done.is_ok().then(|| run.preview.kind.clone());
            run.done = Some(done);
            log_outcome(run, m.last_global_head);
            if let Some(kind) = submitted {
                note_spent(&mut m.coins.transfer, &kind);
            }
        }
    }
}

fn bucket(since: Instant) -> &'static str {
    if since.elapsed() < Duration::from_secs(60) {
        "<60s"
    } else {
        ">60s"
    }
}

/// The transfers' notices, in display order.
pub fn notices(m: &Model) -> Vec<Notice> {
    let mut out = Vec::new();
    let mut push = |key, severity, attention, progress, text: String| {
        out.push(Notice {
            key,
            severity,
            attention,
            progress,
            success: false,
            text,
        })
    };
    let transfers = &m.coins.transfer;
    if let Some(since) = transfers.reading {
        push(
            "transfers-reading",
            NoticeSeverity::Info,
            false,
            true,
            format!(
                "Shielded coins: reading the coins and pending transfers {}.",
                bucket(since)
            ),
        );
    }
    if let Some(Dialog::Preparing(since)) = &transfers.dialog {
        push(
            "transfers-preparing",
            NoticeSeverity::Info,
            false,
            true,
            format!("Transfers: reading and quoting the fee {}.", bucket(*since)),
        );
    }
    if let Some((error, _)) = &transfers.refused {
        push(
            "transfers-refused",
            NoticeSeverity::Error,
            false,
            false,
            format!("Transfers: not started ({error}); nothing was submitted."),
        );
    }
    if let Some(run) = &transfers.run {
        let what = run.preview.kind.name();
        match &run.done {
            None => push(
                "transfers-running",
                NoticeSeverity::Info,
                false,
                true,
                format!("{what}: proving and submitting {}.", bucket(run.started)),
            ),
            Some(Ok(())) => push(
                "transfers-submitted",
                NoticeSeverity::Info,
                false,
                true,
                format!("{what}: submitted; finalized inclusion is not yet confirmed."),
            ),
            Some(Err(error)) => push(
                "transfers-failed",
                NoticeSeverity::Error,
                false,
                false,
                format!("{what} failed: {error}."),
            ),
        }
    }
    if let Some(why) = &transfers.log_failed {
        let what = transfers
            .run
            .as_ref()
            .map_or("action", |run| run.preview.kind.log_name());
        push(
            "transfers-log-failed",
            NoticeSeverity::Warning,
            false,
            false,
            format!(
                "Action log: not written ({why}); the {} is unaffected.",
                what.replace('_', " ")
            ),
        );
    }
    match &transfers.read {
        Some(Err(error)) => push(
            "transfers-read-failed",
            NoticeSeverity::Warning,
            false,
            false,
            error.notice("Shielded coins"),
        ),
        Some(Ok((read, _))) => {
            // Coins the read left out, of all it found unspent for this
            // wallet; the balance cells show the counted ones.
            let skipped = read.skipped;
            let found = read.coins.map_or(0, |(count, _)| count)
                + skipped.mismatched
                + skipped.duplicates
                + skipped.limited;
            if skipped.mismatched > 0 {
                push(
                    "transfers-skipped-mismatched",
                    NoticeSeverity::Warning,
                    false,
                    false,
                    format!(
                        "Shielded coins: {} of {found} received left out: their memo does not \
                         match the coin, so they are never counted or spent.",
                        skipped.mismatched
                    ),
                );
            }
            if skipped.duplicates > 0 {
                push(
                    "transfers-skipped-duplicates",
                    NoticeSeverity::Warning,
                    false,
                    false,
                    format!(
                        "Shielded coins: {} of {found} received left out: each shares a spend \
                         image with a counted coin, and only one per image can be spent.",
                        skipped.duplicates
                    ),
                );
            }
            if skipped.limited > 0 {
                push(
                    "transfers-skipped-limited",
                    NoticeSeverity::Warning,
                    false,
                    false,
                    format!(
                        "Shielded coins: {} of {found} received left out past the read's limit; \
                         ‹J› merges coins, bringing more into the count, and `qclient token \
                         coins --max-coins <n>` lists them all.",
                        skipped.limited
                    ),
                );
            }
            if skipped.escrows > 0 {
                push(
                    "transfers-skipped-escrows",
                    NoticeSeverity::Warning,
                    false,
                    false,
                    format!(
                        "Pending transfers: {} of {} left out past the read's limit; those you \
                         can act on, then the largest, are listed, and `qclient token escrows \
                         --max-escrows <n>` lists them all.",
                        skipped.escrows,
                        read.escrows.len() + skipped.escrows
                    ),
                );
            }
            if skipped.escrows_mismatched > 0 {
                push(
                    "transfers-skipped-escrows-mismatched",
                    NoticeSeverity::Warning,
                    false,
                    false,
                    format!(
                        "Pending transfers: {} naming this node left out: their memo does not \
                         match the transfer, so they can be neither accepted nor refunded.",
                        skipped.escrows_mismatched
                    ),
                );
            }
            if let Some(error) = &read.escrows_failed {
                push(
                    "transfers-escrows-read-failed",
                    NoticeSeverity::Warning,
                    false,
                    false,
                    error.notice("Pending transfers"),
                );
            }
            // The transfers, their amounts and refund frames are the
            // Shielded panel's: these notices name the condition and key.
            let rows = &read.escrows;
            if rows.iter().any(|e| !e.outgoing) {
                push(
                    "transfers-incoming",
                    NoticeSeverity::Info,
                    true,
                    false,
                    "Pending transfers incoming: ‹A› accepts the one under the Shielded cursor."
                        .into(),
                );
            }
            if rows
                .iter()
                .any(|e| e.outgoing && m.last_global_head >= e.refund_after)
            {
                push(
                    "transfers-refundable",
                    NoticeSeverity::Info,
                    true,
                    false,
                    "Pending transfers of yours unclaimed past their refund frame: ‹R› refunds \
                     the one under the cursor."
                        .into(),
                );
            }
        }
        None => {}
    }
    out
}

#[cfg(test)]
mod transfer_tests {
    use super::super::coins::CoinsFocus;
    use super::super::update::handle_paste;
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn type_text(m: &mut Model, text: &str) {
        for c in text.chars() {
            form_key(m, key(KeyCode::Char(c)));
        }
    }

    #[test]
    fn amounts_in_q_convert_to_base_units_exactly() {
        assert_eq!(parse_q("1"), Ok(UNITS_PER_Q));
        assert_eq!(parse_q("1.5"), Ok(UNITS_PER_Q * 3 / 2));
        assert_eq!(parse_q("0.000000000125"), Ok(1));
        assert_eq!(parse_q(".000000125"), Ok(1000));
        assert!(parse_q("0.0000000001").is_err(), "below one base unit");
        assert!(
            parse_q("1.0000000001").is_err(),
            "not a whole number of base units"
        );
        assert!(parse_q("0").is_err());
        assert!(parse_q("1,5").is_err());
        assert!(parse_q("").is_err());
    }

    fn pasting_form() -> Model {
        let mut m = Model::new();
        m.tab = super::super::model::Tab::Coins;
        request_form(&mut m, 'P');
        m
    }

    fn form(m: &Model) -> &Form {
        match &m.coins.transfer.dialog {
            Some(Dialog::Form(form)) => form,
            _ => panic!("no form"),
        }
    }

    /// An address longer than a terminal's input buffer lands whole in the
    /// field in focus and clears its error; Tab then moves on and the form
    /// prepares what was pasted.
    #[test]
    fn a_long_address_pastes_whole_and_tab_moves_on() {
        let mut m = pasting_form();
        if let Some(Dialog::Form(form)) = m.coins.transfer.dialog.as_mut() {
            form.error = Some("the recipient is missing".into());
        }
        let address = format!("0x{}", "5143".repeat(2872));
        handle_paste(&mut m, &address);
        assert_eq!(form(&m).fields[0], address);
        assert_eq!(form(&m).field, 0);
        assert_eq!(form(&m).error, None);
        form_key(&mut m, key(KeyCode::Tab));
        assert_eq!(form(&m).field, 1);
        handle_paste(&mut m, "2.5");
        assert_eq!(form(&m).fields[1], "2.5");
        assert!(matches!(
            form_key(&mut m, key(KeyCode::Enter)).as_slice(),
            [Cmd::TransferPrepare(Kind::Pending { recipient, .. })] if *recipient == address
        ));
    }

    /// A paste holding line breaks, spaces or control characters keeps only
    /// its text, as typing it would: it presses no Enter or Tab, and with
    /// nothing left it leaves the error alone.
    #[test]
    fn a_paste_with_line_breaks_presses_no_key() {
        let mut m = pasting_form();
        handle_paste(&mut m, "  0xab\r\ncd\t\x1b\x7f\n");
        assert_eq!(form(&m).fields[0], "0xabcd");
        assert_eq!(form(&m).field, 0);
        if let Some(Dialog::Form(form)) = m.coins.transfer.dialog.as_mut() {
            form.error = Some("the recipient is missing".into());
        }
        handle_paste(&mut m, " \r\n");
        assert_eq!(form(&m).fields[0], "0xabcd");
        assert!(form(&m).error.is_some());
    }

    #[test]
    fn the_form_takes_text_and_prepares_on_enter() {
        let mut m = Model::new();
        request_form(&mut m, 'P');
        // Letters that are keys elsewhere are text here.
        type_text(&mut m, "0xabq");
        form_key(&mut m, key(KeyCode::Backspace));
        form_key(&mut m, key(KeyCode::Tab));
        type_text(&mut m, "2.5");
        form_key(&mut m, key(KeyCode::Tab));
        type_text(&mut m, "f1200");
        let cmds = form_key(&mut m, key(KeyCode::Enter));
        assert!(matches!(
            cmds.as_slice(),
            [Cmd::TransferPrepare(Kind::Pending { recipient, amount, refund_after: Some(1200) })]
                if recipient == "0xab" && *amount == UNITS_PER_Q * 5 / 2
        ));
        // A bad amount stays in the form with the reason.
        request_form(&mut m, 'T');
        m.coins.transfer.dialog = None;
        request_form(&mut m, 'T');
        type_text(&mut m, "0xcd");
        form_key(&mut m, key(KeyCode::Tab));
        type_text(&mut m, "x");
        assert!(form_key(&mut m, key(KeyCode::Enter)).is_empty());
        assert!(matches!(&m.coins.transfer.dialog, Some(Dialog::Form(f)) if f.error.is_some()));
    }

    /// A read the node's snapshot hour stopped stops the same way when read
    /// again: its notice names that in one row and offers no ‹E›, for the
    /// coins and for the pending transfers.
    #[cfg(feature = "confidential-tokens")]
    #[test]
    fn a_read_its_snapshot_hour_stopped_offers_no_read_again() {
        let mut m = Model::new();
        let outlived = ReadFailure::Outlived { minutes: 60 };
        let text = |m: &Model, key: &str| {
            notices(m)
                .into_iter()
                .find(|notice| notice.key == key)
                .map(|notice| notice.text)
        };
        apply_read(&mut m, Err(outlived.clone()));
        assert_eq!(
            text(&m, "transfers-read-failed").as_deref(),
            Some(
                "Shielded coins: the network is too large for this node to scan within its \
                 60-min snapshot."
            ),
            "the coins' notice offers a read that stops the same way"
        );
        let read = Read {
            coins: Some((1, 5)),
            list: Vec::new(),
            skipped: Skipped::default(),
            escrows: Vec::new(),
            escrows_failed: Some(outlived),
        };
        apply_read(&mut m, Ok(read));
        assert_eq!(
            text(&m, "transfers-escrows-read-failed").as_deref(),
            Some(
                "Pending transfers: the network is too large for this node to scan within its \
                 60-min snapshot."
            ),
            "the pending transfers' notice offers a read that stops the same way"
        );
    }

    /// A read that left coins or pending transfers out says so, one notice
    /// per kind naming what to do, counting coins against every coin it
    /// found unspent for this wallet; a read that left none out says
    /// nothing. A failed read of the pending transfers keeps the coins and
    /// says so.
    #[test]
    fn a_shielded_read_names_the_coins_it_left_out() {
        let mut m = Model::new();
        let read = |skipped, escrows_failed| Read {
            coins: Some((3, 35)),
            list: Vec::new(),
            skipped,
            escrows: vec![Escrow {
                address: [1; 32],
                amount: 5,
                outgoing: false,
                refund_after: 100,
            }],
            escrows_failed,
        };
        let shown = |m: &Model| {
            notices(m)
                .into_iter()
                .filter(|notice| {
                    notice.key.starts_with("transfers-skipped")
                        || notice.key == "transfers-escrows-read-failed"
                })
                .map(|notice| (notice.severity, notice.text))
                .collect::<Vec<_>>()
        };
        apply_read(&mut m, Ok(read(Skipped::default(), None)));
        assert!(shown(&m).is_empty());
        let cap = ReadFailure::Failed("escrow scan reached its --max-pages cap".into());
        apply_read(&mut m, Ok(read(Skipped::default(), Some(cap))));
        assert_eq!(
            shown(&m),
            [(
                NoticeSeverity::Warning,
                "Pending transfers: read failed (escrow scan reached its --max-pages cap); ‹E› \
                 reads them again."
                    .to_string()
            )],
            "skipped coins: a failed read of the pending transfers keeps the coins"
        );
        apply_read(
            &mut m,
            Ok(read(
                Skipped {
                    mismatched: 2,
                    duplicates: 1,
                    limited: 1,
                    escrows: 2,
                    escrows_mismatched: 1,
                },
                None,
            )),
        );
        assert_eq!(
            shown(&m),
            [
                (
                    NoticeSeverity::Warning,
                    "Shielded coins: 2 of 7 received left out: their memo does not match the \
                     coin, so they are never counted or spent."
                        .to_string()
                ),
                (
                    NoticeSeverity::Warning,
                    "Shielded coins: 1 of 7 received left out: each shares a spend image with a \
                     counted coin, and only one per image can be spent."
                        .to_string()
                ),
                (
                    NoticeSeverity::Warning,
                    "Shielded coins: 1 of 7 received left out past the read's limit; ‹J› merges \
                     coins, bringing more into the count, and `qclient token coins --max-coins \
                     <n>` lists them all."
                        .to_string()
                ),
                (
                    NoticeSeverity::Warning,
                    "Pending transfers: 2 of 3 left out past the read's limit; those you can act \
                     on, then the largest, are listed, and `qclient token escrows --max-escrows \
                     <n>` lists them all."
                        .to_string()
                ),
                (
                    NoticeSeverity::Warning,
                    "Pending transfers: 1 naming this node left out: their memo does not match \
                     the transfer, so they can be neither accepted nor refunded."
                        .to_string()
                ),
            ],
            "skipped coins: the manager shows each kind the read left out"
        );
    }

    #[test]
    fn accept_and_refund_act_on_the_selected_escrow_only_when_they_can() {
        let mut m = Model::new();
        m.last_global_head = 1000;
        assert!(request(&mut m, 'A').is_empty());
        let read = |escrows| Read {
            coins: Some((2, 300)),
            list: Vec::new(),
            skipped: Default::default(),
            escrows_failed: None,
            escrows,
        };
        apply_read(
            &mut m,
            Ok(read(vec![
                Escrow {
                    address: [1; 32],
                    amount: 50,
                    outgoing: false,
                    refund_after: 2000,
                },
                Escrow {
                    address: [2; 32],
                    amount: 70,
                    outgoing: true,
                    refund_after: 1500,
                },
            ])),
        );
        m.coins.focus = CoinsFocus::Middle;
        m.coins.cursor = 2;
        assert!(matches!(
            request(&mut m, 'A').as_slice(),
            [Cmd::TransferPrepare(Kind::Accept {
                escrow: [1, ..],
                amount: 50
            })]
        ));
        m.coins.transfer.dialog = None;
        m.coins.transfer.cursor = 1;
        assert!(request(&mut m, 'R').is_empty());
        assert!(m
            .status_msg
            .contains("refund opens at f1500, in 500 frames"));
        m.last_global_head = 1500;
        assert!(matches!(
            request(&mut m, 'R').as_slice(),
            [Cmd::TransferPrepare(Kind::Refund { amount: 70, .. })]
        ));
        let texts: Vec<String> = notices(&m).into_iter().map(|n| n.text).collect();
        // The notices name the condition and key; the count, amounts and
        // refund frame are the Shielded panel's.
        assert_eq!(
            texts
                .iter()
                .filter(|text| text.starts_with("Pending transfers"))
                .collect::<Vec<_>>(),
            [
                "Pending transfers incoming: ‹A› accepts the one under the Shielded cursor.",
                "Pending transfers of yours unclaimed past their refund frame: ‹R› refunds the \
                 one under the cursor.",
            ]
        );
        for text in &texts {
            for figure in ["50", "70", "1500", "1 incoming"] {
                assert!(!text.contains(figure), "{figure} in {text}");
            }
        }
        // A failed read leaves no rows.
        apply_read(&mut m, Err(ReadFailure::Failed("unavailable".into())));
        assert!(escrows(&m).is_empty() && m.coins.transfer.cursor == 0);
        assert!(request(&mut m, 'R').is_empty());
    }

    /// Coin `n`, of `amount` Q.
    fn coin(n: u8, amount: u128) -> Coin {
        Coin {
            address: [n; 32],
            amount: amount * UNITS_PER_Q,
            held: false,
        }
    }

    fn read_of(list: Vec<Coin>) -> Read {
        Read {
            coins: Some((list.len(), total(&list))),
            list,
            skipped: Skipped::default(),
            escrows: vec![Escrow {
                address: [0xee; 32],
                amount: UNITS_PER_Q,
                outgoing: false,
                refund_after: 100,
            }],
            escrows_failed: None,
        }
    }

    /// The Shielded panel in focus: an incoming transfer in row 0, then
    /// coins 1 to 6 of 60 to 10 Q, coin 6 with a pending spend.
    fn with_coins() -> Model {
        let mut m = Model::new();
        m.coins.focus = CoinsFocus::Middle;
        m.coins.cursor = 2;
        let mut list: Vec<Coin> = (1u8..=6)
            .map(|n| coin(n, 70 - 10 * u128::from(n)))
            .collect();
        list[5].held = true;
        apply_read(&mut m, Ok(read_of(list)));
        m
    }

    fn mark(m: &mut Model, rows: &[usize]) {
        for row in rows {
            m.coins.transfer.cursor = *row;
            toggle_mark(m);
        }
    }

    fn numbers(coins: &[Coin]) -> Vec<u8> {
        coins.iter().map(|coin| coin.address[0]).collect()
    }

    /// Runs `kind` from its confirmation to its submission.
    fn submit(m: &mut Model, kind: Kind) {
        m.coins.transfer.dialog = Some(Dialog::Confirm(Preview {
            merge: None,
            kind,
            fee: 1,
            max_fee: 1,
        }));
        assert!(matches!(
            dialog_key(m, key(KeyCode::Char('y'))).as_slice(),
            [Cmd::TransferRun(_)]
        ));
        apply_progress(m, Progress::Done(Ok(())));
    }

    /// ‹space› marks and unmarks a free coin, at most the four one spend
    /// takes; a fifth, a coin with a pending spend and a pending transfer
    /// are refused with the reason.
    #[test]
    fn at_most_one_spends_coins_are_marked() {
        let mut m = with_coins();
        mark(&mut m, &[0]);
        assert_eq!(
            m.status_msg,
            "Mark: only coins are marked; this row is a pending transfer."
        );
        mark(&mut m, &[6]);
        assert_eq!(
            m.status_msg,
            "Mark: this coin has a pending spend: free again if that is refused, else 2 h after it \
             was sent."
        );
        assert!(m.coins.transfer.marks.is_empty());
        mark(&mut m, &[4, 1, 2, 3]);
        assert_eq!(numbers(&marked(&m)), [1, 2, 3, 4]);
        mark(&mut m, &[5]);
        assert_eq!(
            numbers(&marked(&m)),
            [1, 2, 3, 4],
            "mark_limit: a fifth coin was marked"
        );
        assert_eq!(
            m.status_msg,
            "Mark: 4 coins are marked, the most one action spends."
        );
        assert_eq!(marked_total(&m), Some((4, 180 * UNITS_PER_Q)));
        mark(&mut m, &[2, 5]);
        assert_eq!(numbers(&marked(&m)), [1, 3, 4, 5]);
    }

    /// A mark follows its coin's address through a new read, and goes with
    /// a coin the read no longer lists or that has a pending spend.
    #[test]
    fn a_new_read_drops_the_marks_of_coins_no_longer_free() {
        let mut m = with_coins();
        mark(&mut m, &[1, 2, 3]);
        let mut held = coin(2, 50);
        held.held = true;
        apply_read(&mut m, Ok(read_of(vec![coin(9, 90), held, coin(3, 40)])));
        assert_eq!(
            m.coins.transfer.marks,
            [[3; 32]],
            "stale_mark: a mark outlived its coin"
        );
        apply_read(&mut m, Err(ReadFailure::Failed("unavailable".into())));
        assert!(m.coins.transfer.marks.is_empty());
    }

    /// Once an action is submitted, the coins it named are unmarked and
    /// listed with a pending spend until the next read; after one that
    /// picked its own coins, no listed coin is marked before that read. A
    /// failed action changes neither.
    #[test]
    fn a_submitted_action_clears_the_marks_it_spent() {
        let mut m = with_coins();
        mark(&mut m, &[1, 2]);
        let named = marked(&m);
        m.coins.transfer.dialog = Some(Dialog::Confirm(Preview {
            kind: Kind::Merge {
                coins: named.clone(),
            },
            fee: 1,
            max_fee: 1,
            merge: None,
        }));
        dialog_key(&mut m, key(KeyCode::Char('y')));
        apply_progress(&mut m, Progress::Done(Err("no route".into())));
        assert_eq!(numbers(&marked(&m)), [1, 2]);
        submit(&mut m, Kind::Merge { coins: named });
        assert!(
            m.coins.transfer.marks.is_empty(),
            "marks_kept: the spent coins stay marked"
        );
        let held: Vec<bool> = coins(&m).iter().map(|coin| coin.held).collect();
        assert_eq!(held, [true, true, false, false, false, true]);
        assert!(!m.coins.transfer.stale);
        mark(&mut m, &[3]);
        assert_eq!(numbers(&marked(&m)), [3]);
        mark(&mut m, &[3]);
        submit(&mut m, Kind::Merge { coins: Vec::new() });
        mark(&mut m, &[4]);
        assert!(m.coins.transfer.marks.is_empty());
        assert_eq!(
            m.status_msg,
            "Mark: the list is older than the last action; ‹E› reads which coins are left."
        );
        apply_read(&mut m, Ok(read_of(vec![coin(4, 30)])));
        mark(&mut m, &[1]);
        assert_eq!(numbers(&marked(&m)), [4]);
    }

    /// A read under way when an action is submitted began before it, so what
    /// it lists as free may be spent: the action's coins stay held, nothing
    /// is marked, and only a read begun after the action frees the list.
    #[test]
    fn a_read_begun_before_an_action_frees_none_of_its_coins() {
        let late = || read_of(vec![coin(1, 60), coin(2, 50), coin(3, 40)]);
        for named in [true, false] {
            let mut m = with_coins();
            assert!(matches!(
                request_read(&mut m).as_slice(),
                [Cmd::FetchShielded]
            ));
            let merged = if named {
                vec![coin(1, 60), coin(2, 50)]
            } else {
                Vec::new()
            };
            submit(&mut m, Kind::Merge { coins: merged });
            apply_read(&mut m, Ok(late()));
            let held: Vec<bool> = coins(&m).iter().map(|coin| coin.held).collect();
            assert_eq!(
                held,
                [named, named, false],
                "late_free: a read begun before the action freed its coins"
            );
            mark(&mut m, &[3]);
            assert!(
                m.coins.transfer.stale && m.coins.transfer.marks.is_empty(),
                "late_fresh: a read begun before the action passed for a new one"
            );
            request_read(&mut m);
            apply_read(&mut m, Ok(late()));
            mark(&mut m, &[1, 3]);
            assert_eq!(numbers(&marked(&m)), [1, 3], "named {named}");
        }
        // An accepted pending transfer spends none of the listed coins.
        let mut m = with_coins();
        request_read(&mut m);
        submit(
            &mut m,
            Kind::Accept {
                escrow: [0xee; 32],
                amount: UNITS_PER_Q,
            },
        );
        apply_read(&mut m, Ok(late()));
        assert!(!m.coins.transfer.stale);
    }

    /// `J`, `T` and `X` name exactly the marked coins; without marks `J`
    /// and `T` name none and `X` takes the coin under the cursor. One mark
    /// is no merge, more than one no split, and a pending transfer, which
    /// picks its own coins, takes none.
    #[test]
    fn actions_name_exactly_the_marked_coins() {
        let mut m = with_coins();
        let merge = |m: &mut Model| match request(m, 'J').as_slice() {
            [Cmd::TransferPrepare(Kind::Merge { coins })] => {
                m.coins.transfer.dialog = None;
                Some(numbers(coins))
            }
            _ => None,
        };
        assert_eq!(merge(&mut m), Some(vec![]));
        mark(&mut m, &[2]);
        assert_eq!(merge(&mut m), None);
        assert_eq!(
            m.status_msg,
            "Transfers: one coin is marked; a merge takes two or more, or none for the largest."
        );
        mark(&mut m, &[4]);
        assert_eq!(merge(&mut m), Some(vec![2, 4]), "merge_named");
        assert!(request_form(&mut m, 'P').is_empty());
        assert!(m.coins.transfer.dialog.is_none());
        assert!(m.status_msg.contains("picks its own coins"));
        assert!(request_form(&mut m, 'X').is_empty());
        assert_eq!(m.status_msg, "Split: it splits one coin; 2 are marked.");
        // A transfer of more than the marked coins hold stays in its form.
        request_form(&mut m, 'T');
        type_text(&mut m, "0xab");
        form_key(&mut m, key(KeyCode::Tab));
        type_text(&mut m, "80.5");
        assert!(form_key(&mut m, key(KeyCode::Enter)).is_empty());
        assert_eq!(
            form(&m).error.as_deref(),
            Some("the marked coins do not cover the amount and the fee")
        );
        for _ in 0..2 {
            form_key(&mut m, key(KeyCode::Backspace));
        }
        assert!(matches!(
            form_key(&mut m, key(KeyCode::Enter)).as_slice(),
            [Cmd::TransferPrepare(Kind::Transfer { amount, coins, .. })]
                if *amount == 80 * UNITS_PER_Q && numbers(coins) == [2, 4]
        ));
        m.coins.transfer.dialog = None;
        // The one marked coin, wherever the cursor is; else the cursor's.
        mark(&mut m, &[4]);
        for (unmark, split) in [(false, 2), (true, 5)] {
            if unmark {
                mark(&mut m, &[2]);
            }
            m.coins.transfer.cursor = 5;
            request_form(&mut m, 'X');
            assert_eq!(form(&m).labels(), ["Amount [Q]"]);
            type_text(&mut m, "1.5");
            assert!(
                matches!(
                    form_key(&mut m, key(KeyCode::Enter)).as_slice(),
                    [Cmd::TransferPrepare(Kind::Split { coin, amount })]
                        if coin.address == [split; 32] && *amount == UNITS_PER_Q * 3 / 2
                ),
                "coin {split}"
            );
            m.coins.transfer.dialog = None;
        }
        m.coins.transfer.cursor = 0;
        request_form(&mut m, 'X');
        assert!(m.coins.transfer.dialog.is_none());
        assert_eq!(m.status_msg, "Split: select a coin in the Shielded panel.");
    }

    /// The named coins must cover the amount and the fee, to the base unit;
    /// what is left is the change, the merged coin or a split's second
    /// coin, and only a transfer may leave nothing.
    #[test]
    fn named_coins_cover_the_amount_and_the_fee() {
        let of = |amount| Coin {
            address: [1; 32],
            amount,
            held: false,
        };
        let transfer = |amount| Kind::Transfer {
            recipient: "0xab".into(),
            amount,
            coins: vec![of(60), of(40)],
        };
        assert_eq!(transfer(89).left(10), Some(1));
        assert_eq!(transfer(90).left(10), Some(0));
        assert_eq!(transfer(90).check_named(10), Ok(()));
        assert!(
            transfer(91).check_named(10).is_err(),
            "named_short: a transfer past its coins passed"
        );
        assert!(transfer(u128::MAX).check_named(10).is_err());
        let split = |amount| Kind::Split {
            coin: of(100),
            amount,
        };
        assert_eq!(split(30).left(10), Some(60), "split_remainder");
        assert_eq!(split(89).check_named(10), Ok(()));
        assert!(split(90).check_named(10).is_err());
        let merge = Kind::Merge {
            coins: vec![of(5), of(5)],
        };
        assert_eq!(merge.check_named(9), Ok(()));
        assert!(merge.check_named(10).is_err());
        // An action that names no coins leaves the check to its own pick.
        assert_eq!(Kind::Merge { coins: Vec::new() }.check_named(10), Ok(()));
    }

    #[test]
    fn y_runs_one_action_at_a_time() {
        let mut m = Model::new();
        m.coins.transfer.dialog = Some(Dialog::Preparing(Instant::now()));
        let preview = Preview {
            kind: Kind::Merge { coins: Vec::new() },
            fee: 9,
            max_fee: 10,
            merge: Some((3, 300)),
        };
        apply_preview(&mut m, Ok(preview.clone()));
        // Any other key cancels and sends nothing.
        assert!(dialog_key(&mut m, key(KeyCode::Char('n'))).is_empty());
        assert!(m.coins.transfer.dialog.is_none() && !running(&m));
        assert!(m.status_msg.contains("cancelled; nothing was submitted"));
        m.coins.transfer.dialog = Some(Dialog::Preparing(Instant::now()));
        apply_preview(&mut m, Ok(preview.clone()));
        assert!(matches!(
            dialog_key(&mut m, key(KeyCode::Char('y'))).as_slice(),
            [Cmd::TransferRun(p)] if *p == preview
        ));
        assert!(running(&m));
        assert!(request(&mut m, 'J').is_empty());
        assert!(super::super::shield::request(&mut m).is_empty());
        m.claimable_reward = Some((5, 1));
        assert!(super::super::mint::request_mint(&mut m).is_empty());
        // A refused action-log write is a warning; the merge goes on.
        apply_progress(&mut m, Progress::LogFailed("wallet has mode 755".into()));
        assert!(running(&m));
        let notice = notices(&m)
            .into_iter()
            .find(|n| n.key == "transfers-log-failed")
            .unwrap();
        assert_eq!(notice.severity, NoticeSeverity::Warning);
        assert_eq!(
            notice.text,
            "Action log: not written (wallet has mode 755); the merge is unaffected."
        );
        apply_progress(&mut m, Progress::Done(Err("fee changed".into())));
        assert!(!running(&m));
    }

    /// Every action logs one operator line at the start and one at the
    /// outcome, with frames and an error class; no amount, recipient,
    /// escrow, node address or path reaches it, though the error carries
    /// some of them.
    #[test]
    fn operator_log_lines_carry_the_action_and_no_private_field() {
        let recipient = format!("0x{}", "c3".repeat(60));
        let kinds = [
            Kind::Transfer {
                recipient: recipient.clone(),
                amount: 123_456_789,
                coins: Vec::new(),
            },
            Kind::Split {
                coin: Coin {
                    address: [0xab; 32],
                    amount: 123_456_789,
                    held: false,
                },
                amount: 123_456_789,
            },
            Kind::Pending {
                recipient: recipient.clone(),
                amount: 123_456_789,
                refund_after: Some(4321),
            },
            Kind::Accept {
                escrow: [0xab; 32],
                amount: 123_456_789,
            },
            Kind::Refund {
                escrow: [0xab; 32],
                amount: 123_456_789,
            },
            Kind::Merge { coins: Vec::new() },
        ];
        for kind in kinds {
            let name = kind.log_name();
            let mut m = Model::new();
            m.last_global_head = 777;
            m.coins.transfer.dialog = Some(Dialog::Confirm(Preview {
                kind,
                fee: 98_765,
                max_fee: 43_210,
                merge: (name == "merge").then_some((3, 123_456_789)),
            }));
            let text = super::super::shield::shield_tests::operator_log(|| {
                dialog_key(&mut m, key(KeyCode::Char('y')));
                apply_progress(
                    &mut m,
                    Progress::Note(format!("escrow 0x{} funded", "ab".repeat(32))),
                );
                m.last_global_head = 790;
                apply_progress(
                    &mut m,
                    Progress::Done(Err(format!(
                        "the estimated fee of 98765 base units exceeds the automatic fee limit \
                         of 43210 base units for {recipient} at 10.1.2.3:8337 \
                         (/home/operator/.config); raise --max-fee"
                    ))),
                );
            });
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.len(), 2, "{name}: {text}");
            let kind = format!("kind=\"{name}\"");
            let coins = match name {
                "merge" => "coins=3",
                "split" => "coins=1",
                _ => "coins=0",
            };
            for part in [
                "qclient::action",
                &kind,
                r#"phase="start""#,
                coins,
                "frame=777",
            ] {
                assert!(lines[0].contains(part), "{part}: {}", lines[0]);
            }
            for part in [
                &kind,
                r#"phase="outcome""#,
                r#"outcome="failed""#,
                r#"error_class="fee_cap""#,
                "fee_cap_hit=true",
                "start_frame=777",
                "frame=790",
                "duration_s=",
            ] {
                assert!(lines[1].contains(part), "{part}: {}", lines[1]);
            }
            for private in [
                "c3c3",
                "abab",
                "123456789",
                "98765",
                "43210",
                "4321",
                "10.1.2.3",
                "/home/",
            ] {
                assert!(
                    !text.contains(private),
                    "{name}: {private} reached the log:\n{text}"
                );
            }
        }
    }
}
