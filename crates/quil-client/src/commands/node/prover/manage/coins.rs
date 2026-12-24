//! The Coins tab: this node's claimable rewards, legacy coins and
//! shielded coins. Claimable rewards come with each Provers refresh;
//! legacy coins are read in the background once when the manager starts,
//! so the tab bar counts their conditions from either tab, then every
//! [`LEGACY_REFRESH`] while the Coins tab is open, and on `r`. A read
//! lists both owner forms through `token legacy`'s own functions, so the
//! figures match `qclient token legacy`. Shielded coins are read on `E`
//! only ([`super::transfer`]). `H` shows the wallet's History, read from
//! the private action log ([`crate::commands::token::history`]).

use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::commands::token::action_log::ActionLog;
use crate::commands::token::history;
use crate::commands::token::legacy::Snapshot;

use super::model::{Model, NoticeSeverity, Tab};
use super::update::Cmd;

/// How often an open Coins tab reads legacy coins again (5–9 s per read of
/// 3,000 coins on a regular node, about 250 s of 180,000).
pub const LEGACY_REFRESH: Duration = Duration::from_secs(600);

/// Rows of the Balances panel, top to bottom: claimable, legacy,
/// shielded.
pub const BALANCE_ROWS: usize = 3;

/// Panels of the tab, top to bottom: Balances, the panel of the Balances
/// row under the cursor ([`Middle`]), Notifications. `[`/`]` and `{`/`}`
/// move the focused panel's upper and lower edge.
pub const PANELS: usize = 3;
/// The edges between the panels; edge `i` lies under panel `i`.
pub const EDGES: usize = PANELS - 1;
/// The fewest rows a panel keeps when an edge moves: borders and a line.
pub const PANEL_MIN: u16 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CoinsFocus {
    #[default]
    Balances,
    /// The middle panel, whichever [`Middle`] it shows.
    Middle,
    Notifications,
}

/// What the middle panel shows: it follows the Balances row under the
/// cursor, and an action's form, preparation or confirmation while it is
/// open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Middle {
    /// The claimable reward: its amount, frame and mint, and the
    /// authorizations saved for a claim.
    Claim,
    /// `token shield-all`'s batches of the legacy coins.
    ShieldPlan,
    /// The pending transfers and the shielded coins, and the transfer
    /// actions.
    Transfers,
    /// The wallet actions the private action log recorded, on `H`.
    History,
}

impl Middle {
    /// The panel's title, naming what it shows.
    pub fn title(self) -> &'static str {
        match self {
            Self::Claim => "Claim status",
            Self::ShieldPlan => "Shield plan",
            Self::Transfers => "Shielded",
            Self::History => "History",
        }
    }
}

/// The middle panel's mode.
pub fn middle(m: &Model) -> Middle {
    if m.coins.shield.dialog.is_some() {
        return Middle::ShieldPlan;
    }
    if m.coins.mint.dialog.is_some() {
        return Middle::Claim;
    }
    if m.coins.transfer.dialog.is_some() {
        return Middle::Transfers;
    }
    if m.coins.history.open {
        return Middle::History;
    }
    match m.coins.cursor {
        0 => Middle::Claim,
        1 => Middle::ShieldPlan,
        _ => Middle::Transfers,
    }
}

/// What the Coins tab's cursor is on. An action key acts only on the
/// selection it applies to; for any other its hint is dimmed and pressing
/// it shows why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    /// The claimable-reward row of Balances.
    Claimable,
    /// The legacy-coins row of Balances.
    Legacy,
    /// The shielded-coins row of Balances.
    Shielded,
    /// A batch of the Shield plan: legacy coins too.
    Plan,
    /// The Claim status panel: the claimable reward and the saved
    /// authorizations.
    Claim,
    /// The Shielded panel: the pending transfers and the shielded coins.
    Transfers,
    /// The History panel: the wallet actions recorded.
    History,
    Notifications,
}

/// The current [`Selection`].
pub fn selection(m: &Model) -> Selection {
    match m.coins.focus {
        CoinsFocus::Balances => match m.coins.cursor {
            0 => Selection::Claimable,
            1 => Selection::Legacy,
            _ => Selection::Shielded,
        },
        CoinsFocus::Middle => match middle(m) {
            Middle::Claim => Selection::Claim,
            Middle::ShieldPlan => Selection::Plan,
            Middle::Transfers => Selection::Transfers,
            Middle::History => Selection::History,
        },
        CoinsFocus::Notifications => Selection::Notifications,
    }
}

/// The focused panel's place, top to bottom.
fn panel_index(m: &Model) -> usize {
    match m.coins.focus {
        CoinsFocus::Balances => 0,
        CoinsFocus::Middle => 1,
        CoinsFocus::Notifications => PANELS - 1,
    }
}

/// The edge `key` (`[`, `]`, `{` or `}`) moves and by how much, or why it
/// cannot: the focused panel has no such edge, or the panel it would shrink
/// keeps only [`PANEL_MIN`] rows.
fn edge_move(m: &Model, key: char) -> Result<(usize, i16), String> {
    let panel = panel_index(m);
    let name = cursor_rows(m).2;
    let upper = matches!(key, '[' | ']');
    let down = matches!(key, ']' | '}');
    let edge = if upper {
        panel.checked_sub(1)
    } else {
        (panel < EDGES).then_some(panel)
    };
    let side = if upper { "upper" } else { "lower" };
    let Some(edge) = edge else {
        return Err(format!("{name}: it has no {side} edge to move."));
    };
    let donor = if down { edge + 1 } else { edge };
    if m.coins.heights[donor] <= PANEL_MIN {
        return Err(format!(
            "{name}: its {side} edge is at its limit; every panel keeps {PANEL_MIN} rows."
        ));
    }
    Ok((edge, if down { 1 } else { -1 }))
}

/// Move an edge, or say why it cannot move.
fn move_edge(m: &mut Model, key: char) {
    match edge_move(m, key) {
        Ok((edge, step)) => {
            m.coins.edges[edge] = (m.coins.edges[edge] + step).clamp(-500, 500);
            // Bound repeated keys before the next draw.
            m.coins.heights[edge] = m.coins.heights[edge].saturating_add_signed(step);
            m.coins.heights[edge + 1] = m.coins.heights[edge + 1].saturating_add_signed(-step);
        }
        Err(why) => {
            m.status_msg = why;
            m.status_is_error = false;
        }
    }
}

/// Place the panels in `rest` lines: Balances' default `balances` lines
/// moved by its edge first, then `split` gives Notifications' default
/// height from the lines Balances leaves, the middle panel the rest, and
/// their edge moves. The split so follows the height Balances is drawn
/// with. Kept and stored as [`place_edges`] keeps and stores them.
pub fn place_panels(
    m: &mut Model,
    rest: u16,
    balances: u16,
    split: impl Fn(u16) -> u16,
) -> [u16; PANELS] {
    let min = PANEL_MIN;
    let upper = if balances >= min && rest >= balances + 2 * min {
        i32::from(m.coins.edges[0]).clamp(
            i32::from(min) - i32::from(balances),
            i32::from(rest - balances - 2 * min),
        )
    } else {
        0
    };
    let drawn = (i32::from(balances) + upper) as u16;
    let left = rest.saturating_sub(drawn);
    let notices = split(left);
    let heights = [drawn, left.saturating_sub(notices), notices];
    // Balances' edge is in `drawn`: place_edges moves only the lower one,
    // and a terminal too small for it keeps the edge for a larger one.
    let moved = m.coins.edges[0];
    let placed = heights.iter().all(|&h| h >= min);
    m.coins.edges[0] = 0;
    let heights = place_edges(m, heights);
    m.coins.edges[0] = if placed { upper as i16 } else { moved };
    heights
}

/// Apply the moved edges to the panels' default `heights`, each kept to
/// [`PANEL_MIN`], and store the result and the edges as drawn, so the next
/// key moves the visible edge.
pub fn place_edges(m: &mut Model, mut heights: [u16; PANELS]) -> [u16; PANELS] {
    let base = heights;
    if heights.iter().all(|&h| h >= PANEL_MIN) {
        let min = i32::from(PANEL_MIN);
        for i in 0..EDGES {
            let step = i32::from(m.coins.edges[i])
                .clamp(min - i32::from(heights[i]), i32::from(heights[i + 1]) - min);
            heights[i] = (i32::from(heights[i]) + step) as u16;
            heights[i + 1] = (i32::from(heights[i + 1]) - step) as u16;
        }
        let mut moved = 0i32;
        for i in 0..EDGES {
            moved += i32::from(heights[i]) - i32::from(base[i]);
            m.coins.edges[i] = moved as i16;
        }
    }
    m.coins.heights = heights;
    heights
}

/// The focused panel's cursor and row count, and its name.
fn cursor_rows(m: &Model) -> (usize, usize, &'static str) {
    match m.coins.focus {
        CoinsFocus::Balances => (m.coins.cursor, BALANCE_ROWS, "Balances"),
        CoinsFocus::Middle => match middle(m) {
            Middle::Claim => (
                m.coins.mint.cursor,
                m.coins.mint.saved.len().max(1),
                Middle::Claim.title(),
            ),
            Middle::ShieldPlan => (m.coins.plan_cursor, plan_rows(m), "Shield plan"),
            Middle::Transfers => (
                m.coins.transfer.cursor,
                super::transfer::rows(m).max(1),
                Middle::Transfers.title(),
            ),
            Middle::History => (
                m.coins.history.cursor,
                history_rows(m).max(1),
                Middle::History.title(),
            ),
        },
        CoinsFocus::Notifications => (
            m.notice_offset,
            m.notice_lines.saturating_sub(m.notice_visible) + 1,
            "Notifications",
        ),
    }
}

/// Rows of the History panel: one per action read.
pub fn history_rows(m: &Model) -> usize {
    match &m.coins.history.read {
        Some(HistoryRead::Read(history)) => history.actions.len(),
        _ => 0,
    }
}

/// Rows of the Shield plan: one per batch.
fn plan_rows(m: &Model) -> usize {
    match &m.coins.legacy.answer {
        Some((Some(snapshot), _, _)) => snapshot.batches.len(),
        _ => 0,
    }
}

/// Why the key its hint names (`S`, `↑/k`, …) does nothing for the
/// current selection, as the one line pressing it shows; `None` when it
/// acts. The key row dims exactly these keys; view keys always act.
pub fn key_refusal(m: &Model, key: &str) -> Option<String> {
    let legacy = matches!(selection(m), Selection::Legacy | Selection::Plan);
    match key {
        "↑/k" | "↓/j" => {
            let (at, rows, panel) = cursor_rows(m);
            let up = key == "↑/k";
            let moves = if up { at > 0 } else { at + 1 < rows };
            (!moves).then(|| {
                format!(
                    "{panel}: already at the {} row.",
                    if up { "first" } else { "last" }
                )
            })
        }
        "r" if !legacy => Some(
            "Legacy coins: ‹r› reads legacy coins; select the legacy row or the Shield plan."
                .into(),
        ),
        "r" => m
            .coins
            .legacy
            .reading
            .is_some()
            .then(|| "Legacy coins: a read is already in progress.".into()),
        "S" if !legacy => Some(
            "Shield: ‹S› shields legacy coins; select the legacy row or the Shield plan.".into(),
        ),
        "S" => super::shield::refusal(m),
        "M" if !matches!(selection(m), Selection::Claimable | Selection::Claim) => Some(
            "Mint: ‹M› mints the claimable reward; select the reward row or its Claim status."
                .into(),
        ),
        "M" => super::mint::mint_refusal(m),
        "C" if selection(m) != Selection::Claim => {
            Some("Mint: ‹C› claims a saved authorization; select it in the Claim status.".into())
        }
        "C" => super::mint::claim_refusal(m),
        "esc"
            if m.coins.shield.dialog.is_some()
                || m.coins.mint.dialog.is_some()
                || m.coins.transfer.dialog.is_some() =>
        {
            None
        }
        "esc" => match m
            .coins
            .shield
            .run
            .as_ref()
            .filter(|_| super::shield::running(m))
        {
            None => Some("Shield: ‹esc› stops a running shield; none is running.".into()),
            Some(run) if run.stopping => {
                Some("Shield: already stopping; nothing more is submitted.".into())
            }
            Some(_) => None,
        },
        "E" | "T" | "P" | "J" | "X"
            if !matches!(selection(m), Selection::Shielded | Selection::Transfers) =>
        {
            Some(format!(
                "Transfers: ‹{key}› acts on shielded coins; select the shielded row or {}.",
                transfers_panel(m)
            ))
        }
        "space" if selection(m) != Selection::Transfers => Some(format!(
            "Mark: ‹space› marks the coin under the cursor; select it in {}.",
            transfers_panel(m)
        )),
        "space" => super::transfer::refusal(m, ' '),
        "A" | "R" if selection(m) != Selection::Transfers => Some(format!(
            "Transfers: ‹{key}› acts on the pending transfer under the cursor; select it in {}.",
            transfers_panel(m)
        )),
        "E" | "T" | "P" | "A" | "R" | "J" | "X" => {
            super::transfer::refusal(m, key.chars().next().unwrap_or(' '))
        }
        "H" if m.coins.shield.dialog.is_some()
            || m.coins.mint.dialog.is_some()
            || m.coins.transfer.dialog.is_some() =>
        {
            Some("History: ‹H› shows once the action open in the middle panel closes.".into())
        }
        "[/] {/}" => ['[', ']', '{', '}']
            .iter()
            .all(|&key| edge_move(m, key).is_err())
            .then(|| format!("{}: its edges are at their limits.", cursor_rows(m).2)),
        _ => None,
    }
}

/// The Shielded panel as a refusal names it: History, while open, holds
/// its place until ‹H› closes it.
fn transfers_panel(m: &Model) -> &'static str {
    if m.coins.history.open {
        "the Shielded panel, once ‹H› closes History"
    } else {
        "the Shielded panel"
    }
}

/// What a read of the private action log found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryRead {
    /// The log is off: `--no-action-log`, `noActionLog: true` in the
    /// qclient config, or a render, which never reads it.
    Off,
    /// The read failed: why (no path; the log's own errors name none).
    Failed(String),
    Read(history::History),
}

/// The History panel's state.
#[derive(Debug, Default)]
pub struct History {
    /// The panel replaces the Balances row's in the middle panel.
    pub open: bool,
    /// The row under the cursor: 0 is the newest action.
    pub cursor: usize,
    /// A read is in flight, started at this time.
    pub reading: Option<Instant>,
    /// A read was asked for while one was in flight: it starts when that
    /// one ends, as the log may have changed after it began.
    pub again: bool,
    pub read: Option<HistoryRead>,
}

/// Read `log` for the History panel: [`HistoryRead::Off`] with none.
pub fn read_history_log(log: Option<&ActionLog>) -> HistoryRead {
    let Some(log) = log else {
        return HistoryRead::Off;
    };
    match log.read() {
        Ok(text) => HistoryRead::Read(history::parse(&text.unwrap_or_default())),
        Err(error) => HistoryRead::Failed(format!("{error:#}")),
    }
}

/// Start a read of the action log, or, while one is in flight, another
/// once it ends.
fn read_history(m: &mut Model) -> Vec<Cmd> {
    if m.coins.history.reading.is_some() {
        m.coins.history.again = true;
        return vec![];
    }
    m.coins.history.reading = Some(Instant::now());
    vec![Cmd::ReadHistory]
}

/// ‹H›: show the History panel, focused on its newest row, with a fresh
/// read; again, give the middle panel back to the Balances row.
fn toggle_history(m: &mut Model) -> Vec<Cmd> {
    let history = &mut m.coins.history;
    history.open = !history.open;
    if !history.open {
        return vec![];
    }
    history.cursor = 0;
    m.coins.focus = CoinsFocus::Middle;
    read_history(m)
}

/// A finished read of the action log. The cursor keeps its action when
/// newer ones arrive above it; on the newest row it stays on the newest.
/// The read asked for while this one was in flight starts now, if the
/// panel is still open.
pub fn apply_history(m: &mut Model, read: HistoryRead) -> Vec<Cmd> {
    let history = &mut m.coins.history;
    history.reading = None;
    if let (Some(HistoryRead::Read(old)), HistoryRead::Read(new)) = (&history.read, &read) {
        let held = old
            .actions
            .get(history.cursor)
            .filter(|_| history.cursor > 0);
        let row = held.and_then(|held| {
            new.actions
                .iter()
                .position(|a| a.at == held.at && a.kind == held.kind && a.source == held.source)
        });
        if let Some(row) = row {
            history.cursor = row;
        }
    }
    history.read = Some(read);
    let last = history_rows(m).saturating_sub(1);
    m.coins.history.cursor = m.coins.history.cursor.min(last);
    if std::mem::take(&mut m.coins.history.again) && m.coins.history.open {
        read_history(m)
    } else {
        vec![]
    }
}

/// A shield, mint or transfer action ended, its outcome recorded: the
/// History panel, when open, reads the log again.
pub fn action_ended(m: &mut Model) -> Vec<Cmd> {
    if m.coins.history.open {
        read_history(m)
    } else {
        vec![]
    }
}

/// One legacy read's answer: `None` when the node config has no Ed448
/// key, which owns no legacy coins.
pub type LegacyAnswer = Result<Option<Snapshot>, String>;

#[derive(Debug, Default)]
pub struct Legacy {
    /// A read is in flight, started at this time.
    pub reading: Option<Instant>,
    /// The read in flight's pages read and coins listed so far.
    pub progress: Option<(usize, usize)>,
    /// When the last read started; the next one is due [`LEGACY_REFRESH`]
    /// later.
    pub last_start: Option<Instant>,
    /// The last successful answer, when it arrived and how long it took.
    pub answer: Option<(Option<Snapshot>, SystemTime, Duration)>,
    /// The last read failed with this reason.
    pub error: Option<String>,
    /// Consecutive failed reads, and when the first of them failed.
    pub failures: u32,
    pub failing_since: Option<SystemTime>,
    /// A read due at this time on either tab: one looking for a submitted
    /// shield's inclusion.
    pub refresh_at: Option<Instant>,
}

#[derive(Debug, Default)]
pub struct Coins {
    pub focus: CoinsFocus,
    /// The Balances row under the cursor: 0 claimable, 1 legacy, 2
    /// shielded.
    pub cursor: usize,
    pub legacy: Legacy,
    /// The Shield plan row under the cursor, and its first row on screen.
    pub plan_cursor: usize,
    pub plan_offset: usize,
    /// The shield action.
    pub shield: super::shield::Shield,
    /// The reward mint and its saved authorizations.
    pub mint: super::mint::Mint,
    /// The shielded coins, their pending transfers and the transfer
    /// actions.
    pub transfer: super::transfer::Transfers,
    /// The wallet actions recorded in the private action log.
    pub history: History,
    /// When each current notice was first shown, by its key.
    pub notice_since: HashMap<&'static str, SystemTime>,
    /// How far each edge is moved from its default, in rows (kept between
    /// runs apart from the Provers tab's), and each panel's height as last
    /// drawn, which bounds the next move.
    pub edges: [i16; EDGES],
    pub heights: [u16; PANELS],
}

/// Start a legacy read unless one is in flight.
fn start_legacy(m: &mut Model, now: Instant) -> Vec<Cmd> {
    if m.coins.legacy.reading.is_some() {
        return vec![];
    }
    m.coins.legacy.reading = Some(now);
    m.coins.legacy.progress = None;
    m.coins.legacy.last_start = Some(now);
    m.coins.legacy.refresh_at = None;
    vec![Cmd::FetchLegacy]
}

/// The legacy read that is due: the first one at start on either tab,
/// then one every [`LEGACY_REFRESH`] while the Coins tab is open.
pub fn due(m: &mut Model, now: Instant) -> Vec<Cmd> {
    let last = m.coins.legacy.last_start;
    let stale = last.is_none_or(|start| now.saturating_duration_since(start) >= LEGACY_REFRESH);
    let asked = m.coins.legacy.refresh_at.is_some_and(|at| now >= at);
    if last.is_none() || asked || (m.tab == Tab::Coins && stale) {
        start_legacy(m, now)
    } else {
        vec![]
    }
}

/// Show the Coins tab, with its read when one is due.
pub fn open(m: &mut Model) -> Vec<Cmd> {
    m.tab = Tab::Coins;
    m.notice_offset = 0;
    due(m, Instant::now())
}

/// A legacy read's progress, while it is in flight.
pub fn apply_legacy_progress(m: &mut Model, pages: usize, coins: usize) {
    let legacy = &mut m.coins.legacy;
    if legacy.reading.is_some() {
        legacy.progress = Some((pages, coins));
    }
}

/// A finished legacy read.
pub fn apply_legacy(m: &mut Model, answer: LegacyAnswer, took: Duration) {
    let legacy = &mut m.coins.legacy;
    legacy.reading = None;
    legacy.progress = None;
    match answer {
        Ok(snapshot) => {
            legacy.answer = Some((snapshot, SystemTime::now(), took));
            legacy.error = None;
            legacy.failures = 0;
            legacy.failing_since = None;
            super::shield::observe_inclusion(m);
        }
        Err(error) => {
            legacy.error = Some(error);
            legacy.failures += 1;
            legacy.failing_since.get_or_insert_with(SystemTime::now);
        }
    }
}

/// Keys while the Coins tab is on screen. Allocation actions and the
/// Provers panels' keys do nothing here.
pub fn handle_key(m: &mut Model, ev: KeyEvent) -> Vec<Cmd> {
    if ev.modifiers.contains(KeyModifiers::CONTROL) {
        return vec![];
    }
    let notices = m.coins.focus == CoinsFocus::Notifications;
    let plan = selection(m) == Selection::Plan;
    let claim = selection(m) == Selection::Claim;
    let transfers = selection(m) == Selection::Transfers;
    let history = selection(m) == Selection::History;
    let plan_rows = plan_rows(m);
    let hint = match ev.code {
        KeyCode::Up | KeyCode::Char('k') => Some("↑/k"),
        KeyCode::Down | KeyCode::Char('j') => Some("↓/j"),
        KeyCode::Char('r') => Some("r"),
        KeyCode::Char('S') => Some("S"),
        KeyCode::Char('M') => Some("M"),
        KeyCode::Char('C') => Some("C"),
        KeyCode::Esc => Some("esc"),
        KeyCode::Char('E') => Some("E"),
        KeyCode::Char('T') => Some("T"),
        KeyCode::Char('P') => Some("P"),
        KeyCode::Char('A') => Some("A"),
        KeyCode::Char('R') => Some("R"),
        KeyCode::Char('J') => Some("J"),
        KeyCode::Char('X') => Some("X"),
        KeyCode::Char(' ') => Some("space"),
        KeyCode::Char('H') => Some("H"),
        _ => None,
    };
    if let Some(why) = hint.and_then(|key| key_refusal(m, key)) {
        m.status_msg = why;
        m.status_is_error = false;
        return vec![];
    }
    match ev.code {
        KeyCode::Char(key @ ('[' | ']' | '{' | '}')) => move_edge(m, key),
        KeyCode::Char('1') => {
            m.tab = Tab::Provers;
            m.notice_offset = 0;
            m.coins.shield.dialog = None;
            m.coins.mint.dialog = None;
            m.coins.transfer.dialog = None;
        }
        KeyCode::Char('H') => return toggle_history(m),
        KeyCode::Char('S') => return super::shield::request(m),
        KeyCode::Char('E') => return super::transfer::request_read(m),
        KeyCode::Char(' ') => super::transfer::toggle_mark(m),
        KeyCode::Char(key @ ('T' | 'P' | 'X')) => return super::transfer::request_form(m, key),
        KeyCode::Char(key @ ('A' | 'R' | 'J')) => return super::transfer::request(m, key),
        KeyCode::Esc if m.coins.transfer.dialog.is_some() => {
            m.coins.transfer.dialog = None;
            m.status_msg = "Transfers: cancelled; nothing was submitted.".into();
            m.status_is_error = false;
        }
        KeyCode::Char('M') => return super::mint::request_mint(m),
        KeyCode::Char('C') => return super::mint::request_claim(m),
        KeyCode::Esc if m.coins.mint.dialog.is_some() => {
            m.coins.mint.dialog = None;
            m.status_msg = "Mint: cancelled; nothing was submitted.".into();
            m.status_is_error = false;
        }
        KeyCode::Esc if m.coins.shield.dialog.is_some() => {
            m.coins.shield.dialog = None;
            m.status_msg = "Shield: cancelled; nothing was submitted.".into();
            m.status_is_error = false;
        }
        KeyCode::Esc => return super::shield::stop_request(m),
        KeyCode::Char('r') => return start_legacy(m, Instant::now()),
        KeyCode::Tab => {
            m.coins.focus = match m.coins.focus {
                CoinsFocus::Balances => CoinsFocus::Middle,
                CoinsFocus::Middle => CoinsFocus::Notifications,
                CoinsFocus::Notifications => CoinsFocus::Balances,
            };
        }
        KeyCode::BackTab => {
            m.coins.focus = match m.coins.focus {
                CoinsFocus::Balances => CoinsFocus::Notifications,
                CoinsFocus::Middle => CoinsFocus::Balances,
                CoinsFocus::Notifications => CoinsFocus::Middle,
            };
        }
        KeyCode::Up | KeyCode::Char('k') if claim => {
            m.coins.mint.cursor = m.coins.mint.cursor.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') if claim => {
            m.coins.mint.cursor =
                (m.coins.mint.cursor + 1).min(m.coins.mint.saved.len().saturating_sub(1));
        }
        KeyCode::Up | KeyCode::Char('k') if transfers => {
            m.coins.transfer.cursor = m.coins.transfer.cursor.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') if transfers => {
            let rows = super::transfer::rows(m);
            m.coins.transfer.cursor = (m.coins.transfer.cursor + 1).min(rows.saturating_sub(1));
        }
        KeyCode::Up | KeyCode::Char('k') if history => {
            m.coins.history.cursor = m.coins.history.cursor.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') if history => {
            let last = history_rows(m).saturating_sub(1);
            m.coins.history.cursor = (m.coins.history.cursor + 1).min(last);
        }
        KeyCode::Up | KeyCode::Char('k') if plan => {
            m.coins.plan_cursor = m.coins.plan_cursor.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') if plan => {
            m.coins.plan_cursor = (m.coins.plan_cursor + 1).min(plan_rows.saturating_sub(1));
        }
        KeyCode::Up | KeyCode::Char('k') if notices => {
            m.notice_offset = m.notice_offset.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') if notices => {
            m.notice_offset =
                (m.notice_offset + 1).min(m.notice_lines.saturating_sub(m.notice_visible));
        }
        KeyCode::Up | KeyCode::Char('k') => m.coins.cursor = m.coins.cursor.saturating_sub(1),
        KeyCode::Down | KeyCode::Char('j') => {
            m.coins.cursor = (m.coins.cursor + 1).min(BALANCE_ROWS - 1);
        }
        KeyCode::PageUp => {
            m.notice_offset = m.notice_offset.saturating_sub(m.notice_visible.max(1));
        }
        KeyCode::PageDown => {
            m.notice_offset = (m.notice_offset + m.notice_visible.max(1))
                .min(m.notice_lines.saturating_sub(m.notice_visible));
        }
        KeyCode::Home => m.notice_offset = 0,
        KeyCode::End => m.notice_offset = m.notice_lines.saturating_sub(m.notice_visible),
        _ => {}
    }
    vec![]
}

/// `HH:MM UTC` of a wall-clock time.
pub fn utc_hm(time: SystemTime) -> String {
    let seconds = time
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{:02}:{:02} UTC", seconds / 3600 % 24, seconds / 60 % 60)
}

/// A Coins notice. `attention` marks an item waiting for the user's
/// action: it is drawn in the info color with the `◆` marker, and shows
/// from the default (warnings+) level.
/// `progress` marks an action under way, which also shows from the
/// default level, without the marker; `success` draws it green.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub key: &'static str,
    pub severity: NoticeSeverity,
    pub attention: bool,
    pub progress: bool,
    pub success: bool,
    pub text: String,
}

impl Notice {
    /// The level from which the notice shows.
    pub fn rank(&self) -> NoticeSeverity {
        if self.attention || self.progress {
            NoticeSeverity::Warning
        } else {
            self.severity
        }
    }
}

/// The attention marker, so meaning never rests on color alone.
pub const ATTENTION: &str = "◆";

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// Shields of legacy coins (`shield-all`'s batches) open at this GLOBAL
/// frame, and the frames left, while this node's health conditions say
/// admission refuses them.
pub fn shields_open_at(m: &Model) -> Option<(u64, u64)> {
    let (from, head) = crate::commands::token::legacy::shields_closed(m.health_conditions(), true)?;
    Some((from, from - head))
}

/// This node's health conditions at GLOBAL `head` with shields admitted
/// from frame 900 and batches from 1000, as its registry judges them.
#[cfg(test)]
pub(crate) fn node_reports_shields_at(m: &mut Model, head: u64) {
    let mut registry = quil_rpc::health_conditions::HealthRegistry::default();
    let now_ms = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    registry.refresh_waits(
        quil_rpc::health_conditions::GlobalObservation {
            head_frame: head,
            epoch_length: 720,
            shields_from: Some((900, 1000)),
            sync_installing: None,
        },
        now_ms,
    );
    m.health = super::model::HealthAnswer::Reported(registry.snapshot());
    m.health_received = Some(Instant::now());
}

/// Every current Coins condition, in display order.
pub fn notices(m: &Model, fmt_amount: impl Fn(u128) -> String) -> Vec<Notice> {
    let mut out = super::shield::notices(m, &fmt_amount);
    out.extend(super::mint::notices(m, &fmt_amount));
    out.extend(super::transfer::notices(m));
    let busy = m.coins.shield.dialog.is_some() || super::shield::running(m);
    let mut push = |key, severity, attention, text: String| {
        out.push(Notice {
            key,
            severity,
            attention,
            progress: false,
            success: false,
            text,
        })
    };
    match (&m.claimable_reward, &m.reward_error) {
        // The amount and its frame are the claimable row's; the notice,
        // counted from the Provers tab too, names the condition and key.
        (Some((units, _)), _) if *units > 0 => push(
            "coins-claimable",
            NoticeSeverity::Info,
            true,
            "Reward claimable: ‹M› authorizes a mint.".into(),
        ),
        (None, Some(error)) => push(
            "coins-claimable-failed",
            NoticeSeverity::Warning,
            false,
            format!("Reward: read failed ({error})."),
        ),
        _ => {}
    }
    let legacy = &m.coins.legacy;
    // A long listing's progress: its count is the read's own, not a row's.
    if let (Some(since), Some((pages, coins))) = (legacy.reading, legacy.progress) {
        out.push(Notice {
            key: "coins-legacy-reading",
            severity: NoticeSeverity::Info,
            attention: false,
            progress: true,
            success: false,
            text: format!(
                "Legacy coins: reading, {} listed in {} so far {}.",
                plural(coins, "coin", "coins"),
                plural(pages, "page", "pages"),
                if since.elapsed() < Duration::from_secs(60) {
                    "<60s"
                } else {
                    ">60s"
                }
            ),
        });
    }
    let mut push = |key, severity, attention, text: String| {
        out.push(Notice {
            key,
            severity,
            attention,
            progress: false,
            success: false,
            text,
        })
    };
    // The legacy row's `As of` marks how old its figures are.
    if let (Some(error), Some(since)) = (&legacy.error, legacy.failing_since) {
        push(
            "coins-legacy-failed",
            NoticeSeverity::Warning,
            false,
            format!(
                "Legacy coins: read failed {} since {} ({error}); \
                 qclient token legacy --summary lists them.",
                plural(legacy.failures as usize, "time", "times"),
                utc_hm(since)
            ),
        );
    }
    let Some((Some(snapshot), _, _)) = &legacy.answer else {
        return out;
    };
    let unshielded = snapshot.tally.unshielded;
    if unshielded == 0 {
        return out;
    }
    // Counts are the legacy row's, the batches and the frame shields open
    // at the Shield plan's: these notices name the condition and the key.
    match (shields_open_at(m), snapshot.plan) {
        (Some(_), _) => push(
            "coins-shield-gate",
            NoticeSeverity::Info,
            false,
            "Legacy coins: shields are not open yet; the Shield plan gives the frame.".into(),
        ),
        (None, Some(_)) if !busy => push(
            "coins-unshielded",
            NoticeSeverity::Info,
            true,
            "Legacy coins unshielded: ‹S› shields them.".into(),
        ),
        (None, _) => {}
    }
    if let Some(plan) = snapshot.plan {
        if plan.outside > 0 {
            push(
                "coins-outside",
                NoticeSeverity::Info,
                false,
                "Legacy coins on no live shard wait for a later run.".into(),
            );
        }
        if !plan.exact {
            push(
                "coins-plan-inexact",
                NoticeSeverity::Warning,
                false,
                "Shield plan: shard list unavailable; the batch count is a lower bound.".into(),
            );
        }
    }
    out
}

/// The notices that show at the current level.
pub fn shown_notices(m: &Model, fmt_amount: impl Fn(u128) -> String) -> Vec<Notice> {
    notices(m, fmt_amount)
        .into_iter()
        .filter(|notice| notice.rank() >= m.notice_minimum)
        .collect()
}

#[cfg(test)]
mod coins_tests {
    use super::*;
    use crate::commands::token::legacy::{ShieldPlan, ShieldRule, Tally};

    fn key(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)
    }

    fn snapshot(unshielded: usize, head: u64, outside: usize, exact: bool) -> Snapshot {
        Snapshot {
            tally: Tally {
                units: 5 * unshielded as u128,
                unshielded,
                shielded: 2,
            },
            plan: (unshielded > 0).then_some(ShieldPlan {
                batches: 3,
                exact,
                outside,
            }),
            batch_max: Some(96),
            head: Ok(head),
            rule: Some(ShieldRule {
                shield_from: 900,
                shield_all_from: 1000,
            }),
            pages: 4,
            batches: Vec::new(),
            pending: 0,
            shielded: Default::default(),
        }
    }

    #[test]
    fn legacy_reads_on_open_every_ten_minutes_and_on_r() {
        let mut m = Model::new();
        let now = Instant::now();
        // At start, on Provers: one read; later, Provers reads no more.
        assert!(matches!(due(&mut m, now).as_slice(), [Cmd::FetchLegacy]));
        apply_legacy(&mut m, Ok(None), Duration::from_secs(6));
        assert!(due(&mut m, now + LEGACY_REFRESH * 2).is_empty());
        // Opening Coins within 10 minutes of the last read reuses it.
        assert!(open(&mut m).is_empty());
        assert!(matches!(
            due(&mut m, now + LEGACY_REFRESH).as_slice(),
            [Cmd::FetchLegacy]
        ));
        // In flight: neither the cadence nor `r` starts another.
        m.coins.cursor = 1;
        assert!(due(&mut m, now + LEGACY_REFRESH * 2).is_empty());
        assert!(handle_key(&mut m, key('r')).is_empty());
        assert!(m.status_msg.contains("already in progress"));
        apply_legacy(&mut m, Ok(None), Duration::from_secs(6));
        let start = m.coins.legacy.last_start.unwrap();
        assert!(due(&mut m, start + LEGACY_REFRESH - Duration::from_secs(1)).is_empty());
        assert!(matches!(
            due(&mut m, start + LEGACY_REFRESH).as_slice(),
            [Cmd::FetchLegacy]
        ));
        apply_legacy(&mut m, Err("x".into()), Duration::from_secs(1));
        assert!(matches!(
            handle_key(&mut m, key('r')).as_slice(),
            [Cmd::FetchLegacy]
        ));
        // Back on Provers the cadence stops.
        apply_legacy(&mut m, Ok(None), Duration::from_secs(1));
        handle_key(&mut m, key('1'));
        assert_eq!(m.tab, Tab::Provers);
        assert!(due(&mut m, Instant::now() + LEGACY_REFRESH * 3).is_empty());
    }

    /// `S` and `r` act on legacy coins only, the legacy row or the Shield
    /// plan; with the claimable reward, its Claim status or Notifications
    /// selected they do nothing but say why.
    #[test]
    fn s_and_r_act_only_with_legacy_coins_selected() {
        let mut m = Model::new();
        open(&mut m);
        let coins = || Ok(Some(snapshot(3, 2000, 0, true)));
        apply_legacy(&mut m, coins(), Duration::from_secs(6));
        for focus in [
            CoinsFocus::Balances,
            CoinsFocus::Middle,
            CoinsFocus::Notifications,
        ] {
            m.coins.focus = focus;
            m.coins.cursor = 0;
            for c in ['S', 'r'] {
                m.status_msg.clear();
                assert!(handle_key(&mut m, key(c)).is_empty(), "{c}");
                assert!(
                    m.status_msg
                        .contains("; select the legacy row or the Shield plan."),
                    "{c}: {}",
                    m.status_msg
                );
            }
            assert!(m.coins.shield.dialog.is_none());
            assert!(m.coins.legacy.reading.is_none());
        }
        assert_eq!(
            key_refusal(&m, "S").unwrap(),
            "Shield: ‹S› shields legacy coins; select the legacy row or the Shield plan."
        );
        for focus in [CoinsFocus::Balances, CoinsFocus::Middle] {
            m.coins.focus = focus;
            m.coins.cursor = 1;
            assert!(matches!(
                handle_key(&mut m, key('S')).as_slice(),
                [Cmd::ShieldPrepare]
            ));
            m.coins.shield.dialog = None;
            assert!(matches!(
                handle_key(&mut m, key('r')).as_slice(),
                [Cmd::FetchLegacy]
            ));
            apply_legacy(&mut m, coins(), Duration::from_secs(6));
        }
        // Legacy coins selected but none left to shield: the reason.
        apply_legacy(
            &mut m,
            Ok(Some(snapshot(0, 2000, 0, true))),
            Duration::from_secs(6),
        );
        m.coins.focus = CoinsFocus::Balances;
        m.coins.cursor = 1;
        assert!(handle_key(&mut m, key('S')).is_empty());
        assert_eq!(
            m.status_msg,
            "Shield: no unshielded legacy coins to shield."
        );
    }

    /// The middle panel follows the Balances row under the cursor: the
    /// claimable reward's Claim status, the legacy coins' Shield plan, and
    /// the Shield plan while a shield is prepared. Its cursor keys act on
    /// the panel it shows.
    #[test]
    fn the_middle_panel_follows_the_balances_selection() {
        let mut m = Model::new();
        open(&mut m);
        apply_legacy(
            &mut m,
            Ok(Some(snapshot(3, 2000, 0, true))),
            Duration::from_secs(6),
        );
        if let Some((Some(snapshot), _, _)) = m.coins.legacy.answer.as_mut() {
            let batch = crate::commands::token::legacy::PlanBatch {
                filter: vec![1; 35],
                coins: 1,
                units: 5,
            };
            snapshot.batches = vec![batch; 3];
        }
        assert_eq!(
            (middle(&m), selection(&m)),
            (Middle::Claim, Selection::Claimable)
        );
        handle_key(&mut m, KeyEvent::from(KeyCode::Tab));
        assert_eq!(
            (middle(&m), selection(&m)),
            (Middle::Claim, Selection::Claim)
        );
        assert!(handle_key(&mut m, key('j')).is_empty());
        assert_eq!(m.status_msg, "Claim status: already at the last row.");
        assert_eq!((m.coins.cursor, m.coins.plan_cursor), (0, 0));
        handle_key(&mut m, KeyEvent::from(KeyCode::BackTab));
        handle_key(&mut m, key('j'));
        assert_eq!(
            (middle(&m), selection(&m)),
            (Middle::ShieldPlan, Selection::Legacy)
        );
        handle_key(&mut m, KeyEvent::from(KeyCode::Tab));
        assert_eq!(selection(&m), Selection::Plan);
        handle_key(&mut m, key('j'));
        assert_eq!((m.coins.cursor, m.coins.plan_cursor), (1, 1));
        // A shield being prepared keeps the Shield plan on screen.
        m.coins.focus = CoinsFocus::Balances;
        m.coins.shield.dialog = Some(super::super::shield::Dialog::Preparing(Instant::now()));
        handle_key(&mut m, key('k'));
        assert_eq!((m.coins.cursor, middle(&m)), (0, Middle::ShieldPlan));
        m.coins.shield.dialog = None;
        assert_eq!(middle(&m), Middle::Claim);
        // A mint being prepared keeps its Claim status on screen.
        m.coins.mint.dialog = Some(super::super::mint::Dialog::Preparing(Instant::now(), false));
        handle_key(&mut m, key('j'));
        assert_eq!((m.coins.cursor, middle(&m)), (1, Middle::Claim));
        m.coins.mint.dialog = None;
        assert_eq!(middle(&m), Middle::ShieldPlan);
        // The shielded row shows the Shielded panel, and so does an open
        // transfer form whichever row is selected.
        handle_key(&mut m, key('j'));
        assert_eq!(
            (middle(&m), selection(&m)),
            (Middle::Transfers, Selection::Shielded)
        );
        handle_key(&mut m, key('k'));
        m.coins.transfer.dialog = Some(super::super::transfer::Dialog::Preparing(Instant::now()));
        assert_eq!((m.coins.cursor, middle(&m)), (1, Middle::Transfers));
        m.coins.transfer.dialog = None;
    }

    /// `M` acts with the claimable row or its Claim status selected, `C` in
    /// the Claim status only, on the saved authorization under its cursor;
    /// elsewhere both do nothing but say why.
    #[test]
    fn m_and_c_act_only_on_the_claimable_reward() {
        let mut m = Model::new();
        open(&mut m);
        apply_legacy(
            &mut m,
            Ok(Some(snapshot(3, 2000, 0, true))),
            Duration::from_secs(6),
        );
        m.claimable_reward = Some((5_000, 1200));
        m.coins.mint.saved = [1300, 1200]
            .map(|frame| super::super::mint::Saved {
                path: format!("/x/mint-{frame}.bin").into(),
                cited_frame: frame,
                amounts: Some((900, 9)),
                status: super::super::mint::Status::NotReported,
            })
            .to_vec();
        for (focus, cursor) in [
            (CoinsFocus::Balances, 1),
            (CoinsFocus::Middle, 1),
            (CoinsFocus::Notifications, 0),
        ] {
            m.coins.focus = focus;
            m.coins.cursor = cursor;
            assert!(handle_key(&mut m, key('M')).is_empty());
            assert_eq!(
                m.status_msg,
                "Mint: ‹M› mints the claimable reward; select the reward row or its Claim status."
            );
            assert!(handle_key(&mut m, key('C')).is_empty());
            assert_eq!(
                m.status_msg,
                "Mint: ‹C› claims a saved authorization; select it in the Claim status."
            );
            assert!(m.coins.mint.dialog.is_none());
        }
        m.coins.focus = CoinsFocus::Balances;
        m.coins.cursor = 0;
        assert!(handle_key(&mut m, key('C')).is_empty());
        assert!(m.status_msg.contains("select it in the Claim status"));
        assert!(matches!(
            handle_key(&mut m, key('M')).as_slice(),
            [Cmd::MintPrepare]
        ));
        m.coins.mint.dialog = None;
        m.coins.focus = CoinsFocus::Middle;
        assert_eq!(selection(&m), Selection::Claim);
        assert!(matches!(
            handle_key(&mut m, key('M')).as_slice(),
            [Cmd::MintPrepare]
        ));
        m.coins.mint.dialog = None;
        // The Claim status cursor moves over the saved authorizations.
        handle_key(&mut m, key('j'));
        assert_eq!((m.coins.cursor, m.coins.mint.cursor), (0, 1));
        assert!(handle_key(&mut m, key('j')).is_empty());
        assert_eq!(m.status_msg, "Claim status: already at the last row.");
        assert!(matches!(
            handle_key(&mut m, key('C')).as_slice(),
            [Cmd::ClaimPrepare(_, 1200)]
        ));
        // ‹esc› cancels the preparation, and the Claim status stays.
        handle_key(&mut m, KeyEvent::from(KeyCode::Esc));
        assert!(m.coins.mint.dialog.is_none());
        assert_eq!(m.status_msg, "Mint: cancelled; nothing was submitted.");
    }

    /// `[`/`]` and `{`/`}` move the focused panel's upper and lower edge
    /// one row at a time until the panel they shrink keeps three rows; an
    /// edge that cannot move says why.
    #[test]
    fn panel_edges_move_within_their_bounds() {
        let mut m = Model::new();
        open(&mut m);
        m.coins.heights = [5, 10, 5];
        assert_eq!(key_refusal(&m, "[/] {/}"), None);
        assert!(handle_key(&mut m, key('[')).is_empty());
        assert_eq!(m.status_msg, "Balances: it has no upper edge to move.");
        handle_key(&mut m, key('}'));
        assert_eq!((m.coins.edges, m.coins.heights), ([1, 0], [6, 9, 5]));
        for _ in 0..4 {
            handle_key(&mut m, key('{'));
        }
        assert_eq!((m.coins.edges, m.coins.heights), ([-2, 0], [3, 12, 5]));
        assert_eq!(
            m.status_msg,
            "Balances: its lower edge is at its limit; every panel keeps 3 rows."
        );
        m.coins.focus = CoinsFocus::Notifications;
        handle_key(&mut m, key('}'));
        assert_eq!(m.status_msg, "Notifications: it has no lower edge to move.");
        handle_key(&mut m, key('['));
        assert_eq!((m.coins.edges, m.coins.heights), ([-2, -1], [3, 11, 6]));
        // No edge of a panel can move: the key hint goes.
        m.coins.heights = [3, 3, 3];
        assert_eq!(
            key_refusal(&m, "[/] {/}").unwrap(),
            "Notifications: its edges are at their limits."
        );
    }

    /// Drawing clamps moved edges to the terminal and keeps what it drew, so
    /// the next key moves the edge on screen.
    #[test]
    fn drawing_clamps_the_edges_and_keeps_them() {
        let mut m = Model::new();
        m.coins.edges = [2, -1];
        assert_eq!(place_edges(&mut m, [5, 10, 5]), [7, 7, 6]);
        assert_eq!(m.coins.edges, [2, -1]);
        m.coins.edges = [100, 0];
        assert_eq!(place_edges(&mut m, [5, 10, 5]), [12, 3, 5]);
        assert_eq!(m.coins.edges, [7, 0]);
        // Too small for every panel's three rows: left as laid out.
        m.coins.edges = [1, 1];
        assert_eq!(place_edges(&mut m, [2, 2, 2]), [2, 2, 2]);
    }

    /// `E`, `T`, `P`, `J` and `X` act with the shielded row or the Shielded
    /// panel selected, `A` and `R` in the panel on the row under its
    /// cursor: `A` an incoming transfer, `R` an outgoing one past its refund
    /// frame; ‹space› marks in the panel. Elsewhere each does nothing but
    /// say why.
    #[test]
    fn transfer_keys_act_only_on_shielded_coins() {
        use super::super::transfer::{Escrow, Read};
        let mut m = Model::new();
        open(&mut m);
        apply_legacy(&mut m, Ok(None), Duration::from_secs(6));
        m.last_global_head = 500;
        let escrow = |outgoing, refund_after| Escrow {
            address: [7; 32],
            amount: 9,
            outgoing,
            refund_after,
        };
        super::super::transfer::apply_read(
            &mut m,
            Ok(Read {
                coins: Some((2, 90)),
                list: Vec::new(),
                skipped: Default::default(),
                escrows_failed: None,
                escrows: vec![escrow(false, 0), escrow(true, 400), escrow(true, 900)],
            }),
        );
        for c in ['E', 'T', 'P', 'A', 'R', 'J', 'X', ' '] {
            for (focus, cursor) in [
                (CoinsFocus::Balances, 0),
                (CoinsFocus::Balances, 1),
                (CoinsFocus::Middle, 0),
                (CoinsFocus::Middle, 1),
                (CoinsFocus::Notifications, 2),
            ] {
                m.coins.focus = focus;
                m.coins.cursor = cursor;
                assert!(handle_key(&mut m, key(c)).is_empty(), "{c}");
                let why = if matches!(c, 'A' | 'R') {
                    format!(
                        "Transfers: ‹{c}› acts on the pending transfer under the cursor; select \
                         it in the Shielded panel."
                    )
                } else if c == ' ' {
                    "Mark: ‹space› marks the coin under the cursor; select it in the Shielded \
                     panel."
                        .to_string()
                } else {
                    format!(
                        "Transfers: ‹{c}› acts on shielded coins; select the shielded row or \
                         the Shielded panel."
                    )
                };
                assert_eq!(m.status_msg, why, "{c} {focus:?} {cursor}");
                assert!(m.coins.transfer.dialog.is_none() && m.coins.transfer.reading.is_none());
            }
        }
        // The shielded row: `A` and `R` still want the panel.
        m.coins.focus = CoinsFocus::Balances;
        m.coins.cursor = 2;
        assert!(handle_key(&mut m, key('A')).is_empty());
        assert!(m.status_msg.contains("select it in the Shielded panel"));
        assert!(matches!(
            handle_key(&mut m, key('J')).as_slice(),
            [Cmd::TransferPrepare(_)]
        ));
        m.coins.transfer.dialog = None;
        m.coins.focus = CoinsFocus::Middle;
        assert_eq!(selection(&m), Selection::Transfers);
        let row = |m: &mut Model, cursor, c| {
            m.coins.transfer.cursor = cursor;
            m.coins.transfer.dialog = None;
            m.status_msg.clear();
            handle_key(m, key(c))
        };
        assert!(matches!(
            row(&mut m, 0, 'A').as_slice(),
            [Cmd::TransferPrepare(_)]
        ));
        assert!(row(&mut m, 0, 'R').is_empty());
        assert_eq!(
            m.status_msg,
            "Transfers: an incoming transfer is accepted with ‹A›."
        );
        assert!(row(&mut m, 1, 'A').is_empty());
        assert!(m.status_msg.contains("‹R› refunds it"));
        assert!(matches!(
            row(&mut m, 1, 'R').as_slice(),
            [Cmd::TransferPrepare(_)]
        ));
        assert!(row(&mut m, 2, 'R').is_empty());
        assert_eq!(
            m.status_msg,
            "Transfers: its refund opens at f900, in 400 frames."
        );
        // The cursor keys move over the pending transfers.
        m.coins.transfer.cursor = 0;
        handle_key(&mut m, key('j'));
        handle_key(&mut m, key('j'));
        assert_eq!((m.coins.cursor, m.coins.transfer.cursor), (2, 2));
        assert!(handle_key(&mut m, key('j')).is_empty());
        assert_eq!(m.status_msg, "Shielded: already at the last row.");
        assert!(row(&mut m, 2, 'T').is_empty());
        assert!(matches!(
            m.coins.transfer.dialog,
            Some(super::super::transfer::Dialog::Form(_))
        ));
        m.coins.transfer.dialog = None;
        assert!(matches!(
            row(&mut m, 2, 'E').as_slice(),
            [Cmd::FetchShielded]
        ));
        assert!(row(&mut m, 2, 'E').is_empty());
        assert_eq!(m.status_msg, "Transfers: a read is already in progress.");
    }

    /// ‹esc› cancels a transfer action being prepared; it is not refused as
    /// a stop with no shield running.
    #[test]
    fn esc_cancels_a_transfer_action_being_prepared() {
        let mut m = Model::new();
        open(&mut m);
        m.coins.transfer.dialog = Some(super::super::transfer::Dialog::Preparing(Instant::now()));
        assert_eq!(key_refusal(&m, "esc"), None);
        assert!(handle_key(&mut m, KeyEvent::from(KeyCode::Esc)).is_empty());
        assert!(m.coins.transfer.dialog.is_none());
        assert_eq!(m.status_msg, "Transfers: cancelled; nothing was submitted.");
    }

    /// At a panel's first or last row the cursor keys say so.
    #[test]
    fn cursor_keys_at_a_panel_edge_say_so() {
        let mut m = Model::new();
        open(&mut m);
        assert!(handle_key(&mut m, key('k')).is_empty());
        assert_eq!(m.status_msg, "Balances: already at the first row.");
        handle_key(&mut m, key('j'));
        assert_eq!(m.coins.cursor, 1);
        handle_key(&mut m, key('j'));
        assert_eq!(m.coins.cursor, 2);
        handle_key(&mut m, key('j'));
        assert_eq!(m.coins.cursor, 2);
        assert_eq!(m.status_msg, "Balances: already at the last row.");
    }

    #[test]
    fn allocation_actions_do_nothing_on_coins() {
        let mut m = Model::new();
        open(&mut m);
        apply_legacy(&mut m, Ok(None), Duration::from_secs(6));
        // On the legacy row, where a plain `r` would read.
        m.coins.cursor = 1;
        for c in ['g', 'l', 'y', 'r', 'p', 'u', 'o'] {
            let chord = KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL);
            // Neither the Coins keys nor the manager's dispatch act on it.
            assert!(handle_key(&mut m, chord).is_empty(), "Ctrl+{c}");
            assert!(
                super::super::update::handle_key(&mut m, chord).is_empty(),
                "Ctrl+{c}"
            );
        }
        assert!(m.coins.legacy.reading.is_none());
        assert_eq!(m.tab, Tab::Coins);
    }

    #[test]
    fn attention_items_are_marked_and_show_by_default() {
        let fmt = |units: u128| units.to_string();
        let mut m = Model::new();
        m.claimable_reward = Some((7, 120));
        apply_legacy(
            &mut m,
            Ok(Some(snapshot(4, 1200, 1, true))),
            Duration::from_secs(6),
        );
        let shown = shown_notices(&m, fmt);
        let texts: Vec<&str> = shown.iter().map(|n| n.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "Reward claimable: ‹M› authorizes a mint.",
                "Legacy coins unshielded: ‹S› shields them.",
            ],
            "the outside-shard note is info and hides at the default level"
        );
        assert!(shown
            .iter()
            .all(|n| n.attention && n.severity == NoticeSeverity::Info));
        m.notice_minimum = NoticeSeverity::Info;
        assert_eq!(shown_notices(&m, fmt).len(), 3);
        // Before the gate, as the node reports it: an expected wait, no
        // attention item.
        node_reports_shields_at(&mut m, 990);
        apply_legacy(
            &mut m,
            Ok(Some(snapshot(4, 990, 0, false))),
            Duration::from_secs(6),
        );
        let texts: Vec<String> = notices(&m, fmt)
            .into_iter()
            .filter(|n| n.key != "coins-claimable")
            .map(|n| n.text)
            .collect();
        assert_eq!(
            texts,
            [
                "Legacy coins: shields are not open yet; the Shield plan gives the frame.",
                "Shield plan: shard list unavailable; the batch count is a lower bound.",
            ]
        );
        // A failing read keeps the last figures; their row says how old.
        apply_legacy(&mut m, Err("unavailable".into()), Duration::from_secs(1));
        apply_legacy(&mut m, Err("unavailable".into()), Duration::from_secs(1));
        let failed = notices(&m, fmt)
            .into_iter()
            .find(|n| n.key == "coins-legacy-failed")
            .unwrap();
        assert_eq!(failed.severity, NoticeSeverity::Warning);
        assert!(failed.text.contains("read failed 2 times since "));
        assert!(!failed.text.contains("figures as of"), "{}", failed.text);
    }

    /// A long legacy read shows how far it got, from either tab, until it
    /// ends; a failed one names how far it got and the command that lists
    /// the coins instead, and ‹S› still prepares a shield, which reads the
    /// coins itself.
    #[test]
    fn a_long_legacy_read_shows_its_progress_and_a_failure_its_remedy() {
        let mut m = Model::new();
        let fmt = |units: u128| units.to_string();
        let reading = |m: &Model| {
            notices(m, fmt)
                .into_iter()
                .find(|n| n.key == "coins-legacy-reading")
        };
        assert!(matches!(
            due(&mut m, Instant::now()).as_slice(),
            [Cmd::FetchLegacy]
        ));
        assert!(reading(&m).is_none(), "no page yet, nothing to count");
        apply_legacy_progress(&mut m, 166, 84_992);
        let shown = reading(&m).unwrap();
        assert!(shown.progress, "{shown:?}");
        assert_eq!(
            shown.text,
            "Legacy coins: reading, 84992 coins listed in 166 pages so far <60s."
        );
        assert!(shown.rank() >= m.notice_minimum, "shows by default");
        // ‹S› on the legacy row prepares a shield before any answer.
        m.tab = Tab::Coins;
        m.coins.cursor = 1;
        assert_eq!(key_refusal(&m, "S"), None);
        apply_legacy(
            &mut m,
            Err("no answer for 120s after 166 pages (84992 coins)".into()),
            Duration::from_secs(300),
        );
        assert!(reading(&m).is_none(), "the read ended");
        let failed = notices(&m, fmt)
            .into_iter()
            .find(|n| n.key == "coins-legacy-failed")
            .unwrap();
        assert!(
            failed.text.contains("after 166 pages (84992 coins)")
                && failed
                    .text
                    .ends_with("; qclient token legacy --summary lists them."),
            "{}",
            failed.text
        );
        assert_eq!(key_refusal(&m, "S"), None, "a failed read keeps ‹S›");
        // Progress of a read no longer in flight is stale.
        apply_legacy_progress(&mut m, 1, 512);
        assert!(reading(&m).is_none());
    }

    /// Three recorded actions, newest first.
    fn three_actions() -> HistoryRead {
        actions_and(&[])
    }

    /// The three actions and `newer` records after them.
    fn actions_and(newer: &[String]) -> HistoryRead {
        use crate::commands::token::history::record_line as rec;
        let ok = r#"{"outcome":"ok"}"#;
        let mut log = vec![
            rec(100, "merge", "start", "cli", r#"{"fee":"8"}"#),
            rec(101, "merge", "outcome", "cli", ok),
            rec(200, "transfer", "start", "manager", r#"{"amount":"5"}"#),
            rec(201, "transfer", "outcome", "manager", ok),
            rec(300, "shield", "start", "cli", r#"{"batches":1}"#),
        ];
        log.extend_from_slice(newer);
        HistoryRead::Read(history::parse(&log.join("\n")))
    }

    /// An action that ends while a read is in flight gets a read once that
    /// one ends, as the first may predate its outcome record: one read
    /// however many were asked, and none once History has closed.
    #[test]
    fn a_read_asked_during_a_read_starts_when_it_ends() {
        use super::super::msg::Msg;
        use super::super::update::apply_msg;
        let mut m = Model::new();
        open(&mut m);
        assert!(matches!(
            handle_key(&mut m, key('H')).as_slice(),
            [Cmd::ReadHistory]
        ));
        assert!(action_ended(&mut m).is_empty(), "in flight");
        assert!(action_ended(&mut m).is_empty(), "in flight");
        assert!(
            matches!(
                apply_msg(&mut m, Msg::History(three_actions())).as_slice(),
                [Cmd::ReadHistory]
            ),
            "reread_dropped"
        );
        assert!(m.coins.history.reading.is_some());
        assert!(apply_msg(&mut m, Msg::History(three_actions())).is_empty());
        assert_eq!(m.coins.history.reading, None);
        // Closed before the read ends: no read follows.
        assert!(matches!(
            action_ended(&mut m).as_slice(),
            [Cmd::ReadHistory]
        ));
        assert!(action_ended(&mut m).is_empty());
        assert!(handle_key(&mut m, key('H')).is_empty());
        assert!(
            apply_msg(&mut m, Msg::History(three_actions())).is_empty(),
            "closed: no read"
        );
        assert!(!m.coins.history.again);
    }

    /// A read with newer actions keeps the cursor on the action it was on;
    /// on the newest row it stays on the newest; an action gone from the
    /// log leaves it on a row.
    #[test]
    fn a_new_read_keeps_the_cursor_on_its_action() {
        use crate::commands::token::history::record_line as rec;
        let mut m = Model::new();
        open(&mut m);
        handle_key(&mut m, key('H'));
        apply_history(&mut m, three_actions());
        handle_key(&mut m, KeyEvent::from(KeyCode::Down));
        assert_eq!(m.coins.history.cursor, 1);
        let mint = rec(400, "mint", "start", "manager", "{}");
        apply_history(&mut m, actions_and(std::slice::from_ref(&mint)));
        assert_eq!(m.coins.history.cursor, 2, "cursor_left_its_action");
        let Some(HistoryRead::Read(read)) = &m.coins.history.read else {
            panic!("not read");
        };
        assert_eq!(read.actions[2].kind, "transfer");
        // The newest row follows the newest action.
        m.coins.history.cursor = 0;
        let ok = rec(401, "mint", "outcome", "manager", r#"{"outcome":"ok"}"#);
        let merge = rec(500, "merge", "start", "cli", "{}");
        apply_history(&mut m, actions_and(&[mint.clone(), ok, merge]));
        assert_eq!(m.coins.history.cursor, 0);
        // Its action gone, the cursor keeps to the rows there are.
        m.coins.history.cursor = 4;
        apply_history(&mut m, HistoryRead::Read(history::parse(&mint)));
        assert_eq!(m.coins.history.cursor, 0);
    }

    /// While History holds the middle panel, a transfer key's refusal says
    /// ‹H› closes it, as the Shielded panel shows only then.
    #[test]
    fn transfer_refusals_under_history_name_its_key() {
        let mut m = Model::new();
        open(&mut m);
        handle_key(&mut m, key('H'));
        for c in ["E", "T", "P", "J", "A", "R"] {
            let why = key_refusal(&m, c).unwrap();
            assert!(
                why.ends_with("the Shielded panel, once ‹H› closes History."),
                "h_unnamed: {why}"
            );
        }
        handle_key(&mut m, key('H'));
        let why = key_refusal(&m, "A").unwrap();
        assert!(why.ends_with("select it in the Shielded panel."), "{why}");
    }

    /// ‹H› opens History in the middle panel, focused on its newest row,
    /// and reads the log; its cursor keeps to its rows; ‹H› again gives
    /// the panel back to the Balances row. While an action holds the
    /// middle panel, ‹H› only says why.
    #[test]
    fn h_toggles_the_history_panel_and_reads_the_log() {
        let mut m = Model::new();
        open(&mut m);
        assert_eq!(middle(&m), Middle::Claim);
        assert!(matches!(
            handle_key(&mut m, key('H')).as_slice(),
            [Cmd::ReadHistory]
        ));
        assert_eq!(
            (middle(&m), selection(&m)),
            (Middle::History, Selection::History)
        );
        apply_history(&mut m, three_actions());
        assert_eq!(m.coins.history.reading, None);
        assert_eq!(history_rows(&m), 3);
        let down = KeyEvent::from(KeyCode::Down);
        for _ in 0..5 {
            handle_key(&mut m, down);
        }
        assert_eq!(m.coins.history.cursor, 2);
        assert!(key_refusal(&m, "↓/j").is_some());
        handle_key(&mut m, KeyEvent::from(KeyCode::Up));
        assert_eq!(m.coins.history.cursor, 1);
        // A shorter read keeps the cursor on a row.
        apply_history(&mut m, HistoryRead::Read(Default::default()));
        assert_eq!(m.coins.history.cursor, 0);
        // An action ended: the open panel reads again.
        assert!(matches!(
            action_ended(&mut m).as_slice(),
            [Cmd::ReadHistory]
        ));
        apply_history(&mut m, HistoryRead::Off);
        assert!(handle_key(&mut m, key('H')).is_empty());
        assert_eq!(middle(&m), Middle::Claim);
        assert!(action_ended(&mut m).is_empty(), "closed: no read");
        // An action's preparation holds the middle panel.
        m.coins.transfer.dialog = Some(super::super::transfer::Dialog::Preparing(Instant::now()));
        let why = key_refusal(&m, "H").unwrap();
        assert!(why.starts_with("History: ‹H›"), "{why}");
        assert!(handle_key(&mut m, key('H')).is_empty());
        assert!(!m.coins.history.open);
        assert_eq!(m.status_msg, why);
    }

    /// The panel's read: off without a log, nothing yet before the first
    /// record, the records once there, the log's own refusal otherwise.
    #[cfg(unix)]
    #[test]
    fn the_history_read_is_off_empty_read_or_refused() {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(read_history_log(None), HistoryRead::Off);
        let config = tempfile::tempdir().unwrap();
        let log = ActionLog::new(config.path());
        assert_eq!(
            read_history_log(Some(&log)),
            HistoryRead::Read(Default::default())
        );
        log.append("merge", "start", serde_json::json!({ "fee": "2" }))
            .unwrap();
        let HistoryRead::Read(read) = read_history_log(Some(&log)) else {
            panic!("not read");
        };
        assert_eq!(read.actions.len(), 1);
        assert_eq!(read.actions[0].fee, Some(2));
        std::fs::set_permissions(log.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            read_history_log(Some(&log)),
            HistoryRead::Failed(
                "wallet/actions.jsonl has mode 644; the action log needs 600 (owner only)".into()
            )
        );
    }
}
