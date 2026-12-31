//! Recipient wallet using its own encrypted `q-wallet-key`, which no node
//! publishes; coins paid to the `q-onion-key` address of earlier releases
//! still list and spend.
//! No plaintext spend-key file or legacy spend-base derivation is used here.
use super::TokenCtx;
#[cfg(feature = "native-proof")]
use crate::paid_steps::{Step, StepTimes};
use quil_crypto::sntrup761;
use quil_lattice_ct::confidential::relation::membership::IDENTITY_BYTES;
use quil_lattice_ct::confidential::{
    address::RecipientAddress,
    memo::{open_output_with_keys, MemoError, OpenedOutput, OpeningKeys},
    relation::membership::RecipientSecret,
    transfer::{parameter_context, Output},
};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use zeroize::Zeroizing;

#[cfg(all(test, feature = "native-proof"))]
#[path = "wallet_native_tests.rs"]
mod native_tests;

#[cfg(test)]
#[path = "wallet_linkage_tests.rs"]
mod linkage_tests;

#[cfg(test)]
#[path = "wallet_submission_tests.rs"]
mod submission_tests;
#[cfg(all(test, feature = "native-proof"))]
pub(crate) use submission_tests::{
    serve_left_out, serve_left_out_expiring, serve_left_out_with, spend_elsewhere,
};

#[cfg(feature = "native-proof")]
#[path = "wallet_mint_status.rs"]
mod mint_status;
#[cfg(feature = "native-proof")]
pub(super) use mint_status::run_mint_status;
#[cfg(all(test, feature = "native-proof"))]
pub(crate) use mint_status::tests::{consumed_store, saved_mint};
#[cfg(feature = "native-proof")]
pub(crate) use mint_status::{receipt_status, ReceiptStatus};
#[cfg(feature = "native-proof")]
#[path = "wallet_paid_bundle.rs"]
mod paid_bundle;
#[cfg(feature = "native-proof")]
#[path = "wallet_pending.rs"]
mod pending;
#[cfg(feature = "native-proof")]
pub(super) use paid_bundle::run_custom_mint_resume;
#[cfg(feature = "native-proof")]
pub(crate) use pending::NamedPending;
#[path = "wallet_inclusion.rs"]
pub(super) mod inclusion;
#[cfg(feature = "native-proof")]
use inclusion::{Follow, Submitted};

// Shared by mint, shield and transfer preparation as well as native work. A permit
// stays in the blocking worker when its async caller is cancelled.
#[cfg(feature = "native-proof")]
static PROVING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

pub(super) struct RecipientWallet {
    context: [u8; 32],
    network: [u8; 32],
    application: [u8; 32],
    kem_secret: Zeroizing<Vec<u8>>,
    recipient: RecipientSecret,
    address: RecipientAddress,
    /// Keys that no longer receive (the `q-onion-key` of earlier releases):
    /// the coins paid to their addresses still open, so they list and spend.
    older: Vec<OlderKey>,
    /// Why this wallet prints no address, when it has only the key of
    /// earlier releases because `q-wallet-key` could not be created
    /// ([`RecipientWallet::load`]).
    no_address: Option<String>,
    /// Page cap of the full scan a spend's witness rebuild makes: the last
    /// balance scan's, else none.
    scan_pages: std::sync::atomic::AtomicUsize,
    /// What the last spend scan kept for its witnesses; the next witness
    /// rebuild takes it, so a spend lists the coins once.
    prepared: std::sync::Mutex<Option<SpendScan>>,
    /// The keys that open this wallet's coins, derived on first use: a scan
    /// opens every coin of the application with them.
    opening: std::sync::OnceLock<OpeningKeys>,
    /// Whether this run said a cited root's age is unknown
    /// ([`RecipientWallet::check_cited_root`]); a run loads its wallet once.
    #[cfg(feature = "native-proof")]
    root_age_unknown_said: std::sync::atomic::AtomicBool,
    /// This wallet's recent spends ([`pending`]); none for a wallet built
    /// from bare keys.
    #[cfg(feature = "native-proof")]
    spends: Option<pending::PendingSpends>,
    /// The coins of the spends this run built, by spend marker, so a spend's
    /// journal entry names them.
    #[cfg(feature = "native-proof")]
    input_coins: std::sync::Mutex<std::collections::HashMap<[u8; 32], [u8; 32]>>,
}

/// The proof of `what`'s private relation, not yet checked: the caller
/// verifies the finished transaction's proof against its public relation
/// before it returns any bytes. That check covers the prover's own, which is
/// therefore left out ([`native::prove_unverified`]).
///
/// [`native::prove_unverified`]: quil_lattice_ct::confidential::relation::backend::native::prove_unverified
#[cfg(feature = "native-proof")]
fn prove_to_verify(
    what: &str,
    relation: &quil_lattice_ct::confidential::relation::CompiledAmountRelation,
    budget: quil_lattice_ct::confidential::relation::backend::native::NativeBudget,
) -> anyhow::Result<Vec<u8>> {
    use quil_lattice_ct::confidential::relation::backend::native;
    #[cfg(test)]
    if let Some(proof) = native_tests::forged_proof() {
        return Ok(proof);
    }
    let proof = native::prove_unverified(relation, budget)
        .map_err(|e| anyhow::anyhow!("{what} proving: {e:?}"))?;
    #[cfg(test)]
    let proof = native_tests::corrupted(proof);
    Ok(proof)
}

/// A wallet key that no longer receives: no address is printed for it, and
/// the coins paid to its address open with it.
struct OlderKey {
    kem_secret: Zeroizing<Vec<u8>>,
    recipient: RecipientSecret,
    /// Derived on first use, as [`RecipientWallet::opening_keys`].
    opening: std::sync::OnceLock<OpeningKeys>,
}

impl OlderKey {
    fn new(context: &[u8; 32], public: &[u8], secret: Zeroizing<Vec<u8>>) -> anyhow::Result<Self> {
        Ok(Self {
            recipient: wallet_recipient(context, public, &secret)?,
            kem_secret: secret,
            opening: std::sync::OnceLock::new(),
        })
    }
}

#[cfg(test)]
thread_local! {
    /// Derivations of a wallet's opening keys on this thread.
    static KEY_DERIVATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What a settlement binds: the bundle it funds, or — when the payer does not
/// yet know that bundle — the claimant key that will later name one.
#[cfg(feature = "native-proof")]
#[derive(Clone)]
pub(super) enum SettlementBinding {
    Bundle([u8; 32]),
    Claimant(quil_lattice_ct::confidential::settlement::Claimant),
}

#[cfg(feature = "native-proof")]
impl SettlementBinding {
    fn context(&self) -> [u8; 32] {
        match self {
            Self::Bundle(context) => *context,
            Self::Claimant(_) => [0; 32],
        }
    }
    fn claimant(&self) -> Option<quil_lattice_ct::confidential::settlement::Claimant> {
        match self {
            Self::Bundle(_) => None,
            Self::Claimant(claimant) => Some(claimant.clone()),
        }
    }
    /// The claimant key of `key_id` in the local keystore.
    fn of_key(key_manager: &quil_keys::FileKeyManager, key_id: &str) -> anyhow::Result<Self> {
        let signer = key_manager
            .get_signer_by_id(key_id)
            .map_err(|e| anyhow::anyhow!("claimant key {key_id}: {e}"))?;
        // Claimants are application authority keys: post-quantum only. The
        // node refuses any other, so refuse before paying for the settlement.
        anyhow::ensure!(
            quil_execution::token_intrinsic::signature::is_post_quantum_authority(signer.key_type() as u32),
            "claimant key {key_id} is not a Falcon-512 key; settlement claimants are post-quantum only"
        );
        Ok(Self::Claimant(
            quil_lattice_ct::confidential::settlement::Claimant {
                key_type: signer.key_type() as u32,
                public_key: signer.public_key().to_vec(),
            },
        ))
    }
}

/// How a claim proves it may spend its settlement: the bundle context the
/// record names, or the claimant key and its signature over that bundle.
#[cfg(feature = "native-proof")]
pub(super) enum ClaimBinding {
    Bundle([u8; 32]),
    Claimant {
        key_type: u32,
        public_key: Vec<u8>,
        signature: Vec<u8>,
    },
}

pub(super) struct EscrowDestination {
    pub(super) recipient: RecipientAddress,
    pub(super) refund: RecipientAddress,
    pub(super) amount: u128,
    pub(super) policy: quil_lattice_ct::confidential::pending_claim::EscrowPolicy,
}

pub(super) struct OwnedCoin {
    pub(super) address: [u8; 32],
    pub(super) output: Output,
    pub(super) amount: Zeroizing<u128>,
    image: [u8; IDENTITY_BYTES],
}

/// A spend's inputs with their membership paths against one root.
#[cfg(feature = "native-proof")]
pub(super) struct Spend {
    pub(super) coins: Vec<([u8; 32], Output)>,
    pub(super) root: quil_lattice_ct::confidential::coin_tree::RootRecord,
    pub(super) paths: Vec<quil_lattice_ct::confidential::coin_tree::AuthPath>,
}

/// Of two unspent coins of this wallet sharing a spend image, each with its
/// creation frame, whether `coin` is the one to keep over `kept`: the larger
/// amount, then the older frame, then the lower address. Only one of them can
/// be spent, so the choice must not depend on the order a node lists coins
/// in; and an older coin is the likelier to sit where a spend's witness can
/// already be built.
fn keeps_over(coin: (&OwnedCoin, u64), kept: (&OwnedCoin, u64)) -> bool {
    coin_rank(coin.0, coin.1) < coin_rank(kept.0, kept.1)
}

/// The order a scan keeps coins in: the larger amount, then the older
/// frame, then the lower address.
fn coin_rank(coin: &OwnedCoin, frame: u64) -> (std::cmp::Reverse<u128>, u64, [u8; 32]) {
    (std::cmp::Reverse(*coin.amount), frame, coin.address)
}

/// Keeps the `max` coins of `coins` (each with its creation frame) that
/// rank first, in address order, names the rest in `report`, and indexes
/// the kept ones' images in `by_image`. Anyone can send a wallet coins, so
/// past its limit a scan goes on: hiding a coin takes more than `max`
/// larger ones.
fn keep_largest_coins(
    coins: &mut Vec<(OwnedCoin, u64)>,
    by_image: &mut std::collections::HashMap<[u8; IDENTITY_BYTES], usize>,
    max: usize,
    report: &mut ScanReport,
) {
    if coins.len() <= max {
        return;
    }
    coins.sort_by_key(|(coin, frame)| coin_rank(coin, *frame));
    for (coin, _) in coins.drain(max..) {
        report.skip_limited(coin.address);
    }
    coins.sort_by_key(|(coin, _)| coin.address);
    by_image.clear();
    for (index, (coin, _)) in coins.iter().enumerate() {
        by_image.insert(coin.image, index);
    }
}

/// Count `coin` (with its creation frame) among a scan's kept coins. A
/// sender can give two coins one spend image (a reused nonce, or one output
/// again in a later frame). Spending either consumes the image, so one coin
/// per image counts.
fn admit_coin(
    unspent: &mut Vec<(OwnedCoin, u64)>,
    by_image: &mut std::collections::HashMap<[u8; IDENTITY_BYTES], usize>,
    (coin, frame): (OwnedCoin, u64),
    max_owned: usize,
    report: &mut ScanReport,
) {
    match by_image.get(&coin.image).copied() {
        Some(kept) if keeps_over((&coin, frame), (&unspent[kept].0, unspent[kept].1)) => {
            let (dropped, _) = std::mem::replace(&mut unspent[kept], (coin, frame));
            report.skip_duplicate(dropped.address);
        }
        Some(_) => report.skip_duplicate(coin.address),
        None => {
            by_image.insert(coin.image, unspent.len());
            unspent.push((coin, frame));
            // Bounded memory: trim once twice the limit is held.
            if unspent.len() >= max_owned.saturating_mul(2) {
                keep_largest_coins(unspent, by_image, max_owned, report);
            }
        }
    }
}

/// A listed coin of ours, checked against GLOBAL's accumulator or not:
/// counted ([`admit_coin`]) or left out, named in the scan's warning.
fn settle_coin(
    awaiting: &mut std::collections::HashMap<[u8; 32], (OwnedCoin, u64)>,
    unspent: &mut Vec<(OwnedCoin, u64)>,
    by_image: &mut std::collections::HashMap<[u8; IDENTITY_BYTES], usize>,
    (address, verdict): ([u8; 32], Result<(), &'static str>),
    max_owned: usize,
    report: &mut ScanReport,
) {
    let Some(coin) = awaiting.remove(&address) else {
        return;
    };
    match verdict {
        Ok(()) => admit_coin(unspent, by_image, coin, max_owned, report),
        Err(why) => report.skip_unchecked(address, why),
    }
}

fn select_coins(
    mut coins: Vec<OwnedCoin>,
    amount: u128,
    fee: u128,
    max_inputs: usize,
) -> anyhow::Result<(Vec<OwnedCoin>, Zeroizing<u128>)> {
    anyhow::ensure!(
        amount > 0 && max_inputs > 0,
        "amount and input limit must be positive"
    );
    // Largest first avoids exhausting the witness limit on small coins while
    // a larger coin later in the scan could fund the transfer.
    coins.sort_by(|a, b| (*b.amount).cmp(&*a.amount).then(a.address.cmp(&b.address)));
    let mut remaining = Zeroizing::new([fee, amount]);
    let mut selected = Vec::new();
    let mut addresses = std::collections::BTreeSet::new();
    let mut images = std::collections::BTreeSet::new();
    for coin in coins {
        if *coin.amount == 0 {
            continue;
        }
        anyhow::ensure!(
            selected.len() < max_inputs,
            "cannot fund transfer within the input limit"
        );
        anyhow::ensure!(
            addresses.insert(coin.address) && images.insert(coin.image),
            "duplicate selected coin or spend image"
        );
        let mut available = Zeroizing::new(*coin.amount);
        for owed in remaining.iter_mut() {
            let paid = (*available).min(*owed);
            *available -= paid;
            *owed -= paid;
        }
        selected.push(coin);
        if remaining.iter().all(|owed| *owed == 0) {
            return Ok((selected, available));
        }
    }
    anyhow::bail!("insufficient node-reported unspent funds")
}

/// All the `named` coins, in their order, and the change they leave after
/// `amount` and `fee`; an error when they do not cover both.
#[cfg(feature = "native-proof")]
fn take_named(
    mut coins: Vec<OwnedCoin>,
    named: &[[u8; 32]],
    amount: u128,
    fee: u128,
    max_inputs: usize,
) -> anyhow::Result<(Vec<OwnedCoin>, Zeroizing<u128>)> {
    anyhow::ensure!(
        named.len() <= max_inputs,
        "a transfer spends at most {max_inputs} coins"
    );
    let selected = named
        .iter()
        .map(|address| {
            coins
                .iter()
                .position(|coin| coin.address == *address)
                .map(|index| coins.swap_remove(index))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "coin 0x{} is not an unspent coin of this wallet",
                        hex::encode(address)
                    )
                })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let change = selected
        .iter()
        .try_fold(0u128, |sum, coin| sum.checked_add(*coin.amount))
        .zip(amount.checked_add(fee))
        .and_then(|(total, spent)| total.checked_sub(spent))
        .ok_or_else(|| anyhow::anyhow!("the named coins do not cover the amount and the fee"))?;
    Ok((selected, Zeroizing::new(change)))
}

/// Coins or escrows a scan page asks for: the most a node serves, so a
/// scan takes an eighth of the pages it did. A node without `max_coins`
/// answers pages of eight, which the page checks accept too.
const SCAN_PAGE_ENTRIES: usize = quil_types::store::MAX_SCAN_PAGE_ENTRIES;

#[cfg(test)]
thread_local! {
    /// How long before its start a scan on this thread counts as begun:
    /// the expiry tests run a scan as if it had already lasted that long.
    static SCAN_STARTED_AGO: std::cell::Cell<std::time::Duration> =
        const { std::cell::Cell::new(std::time::Duration::ZERO) };
}

/// Makes this thread's later scans count as begun `ago` before they start.
#[cfg(all(test, feature = "native-proof"))]
pub(crate) fn scans_begin_ago(ago: std::time::Duration) {
    SCAN_STARTED_AGO.with(|started| started.set(ago));
}

/// Times a scan's read is asked again after the node could not deliver it,
/// and the wait before each. A failed page leaves the scan where it was, so
/// asking again costs one page, where failing costs the whole scan. A call
/// ends at the channel's deadline (120 s), which bounds the page at 8.5 min.
const SCAN_READ_RETRIES: usize = 3;
#[cfg(not(test))]
const SCAN_READ_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(10);
#[cfg(test)]
const SCAN_READ_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(5);

/// Whether a scan's read can succeed if asked again. A snapshot that expired
/// or a pin that is gone says "restart": only a new scan can read it.
fn scan_read_is_transient(status: &tonic::Status) -> bool {
    use tonic::Code;
    matches!(
        status.code(),
        Code::Unavailable
            | Code::Unknown
            | Code::Cancelled
            | Code::DeadlineExceeded
            | Code::ResourceExhausted
            | Code::Aborted
    ) && !status.message().contains("restart")
}

/// `read`, asked again while it fails in a way that can pass.
async fn retry_scan_read<T, F, Fut>(what: &str, mut read: F) -> Result<T, tonic::Status>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, tonic::Status>>,
{
    let mut retries = 0;
    loop {
        let status = match read().await {
            Ok(value) => return Ok(value),
            Err(status) => status,
        };
        if retries >= SCAN_READ_RETRIES || !scan_read_is_transient(&status) {
            return Err(status);
        }
        retries += 1;
        super::output::err_detail(format!(
            "confidential scan: {what} failed ({}); asking again in {} s ({retries}/{SCAN_READ_RETRIES})",
            crate::util::status_text(&status),
            SCAN_READ_RETRY_DELAY.as_secs()
        ));
        tokio::time::sleep(SCAN_READ_RETRY_DELAY).await;
    }
}

/// Most record reads a scan keeps in flight: the spent check of each coin
/// a page holds for this wallet, or the state of each escrow naming it.
/// One at a time, a wallet owning 33,500 coins waited 33,500 round trips;
/// each read is one store lookup on the node, and a page holds at most
/// [`SCAN_PAGE_ENTRIES`]. Both are GLOBAL records, which a node answers
/// from its own store, never by asking a peer.
const SCAN_RECORD_READS: usize = 16;

/// `read` of each of `items`, the results in the items' order, with at
/// most `reads` in flight.
async fn read_each<T, R, F, Fut>(
    items: impl IntoIterator<Item = T>,
    reads: usize,
    read: F,
) -> anyhow::Result<Vec<R>>
where
    F: FnMut(T) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<R>>,
{
    use futures::{StreamExt, TryStreamExt};
    futures::stream::iter(items)
        .map(read)
        .buffered(reads)
        .try_collect()
        .await
}

/// Page cap of a witness rebuild's scan until a balance scan sets one: none,
/// as `--max-pages` sets none by default.
const DEFAULT_SCAN_PAGES: usize = super::SCAN_PAGES_UNCAPPED;
/// What one witness pass sizes a batch to: it adds a batch's merges while the
/// subtrees their coins' addresses can sit in report at most this many coins
/// together ([`segment_groups`]), and a selection scan keeps at most this
/// many for the spend after it. One full block holds 65,536, and a shard's
/// subtree holds every block of the shard, so a lone spend may need more:
/// it is served up to [`MAX_SPEND_SUBTREE_COINS`].
const MAX_WITNESS_SUBTREE_COINS: usize = 1 << 16;
/// Most coins a rebuild keeps for one spend, only to bound its memory: about
/// 5 KB a coin, so 2.6 GB. Subtrees grow with everyone's coins, so a bound
/// that a scan can reach would make every coin under a wide one unspendable.
/// This one is past the about 320,000 coins a scan of a regular node reads
/// before its snapshot expires ([`CoinScan`]).
const MAX_SPEND_SUBTREE_COINS: usize = 1 << 19;
/// Rebuilds a spend tries while the scanned snapshot and the accumulator
/// records it reads are out of step, and the wait between them.
const WITNESS_ATTEMPTS: usize = 3;
#[cfg(not(test))]
const WITNESS_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(5);
#[cfg(test)]
const WITNESS_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(20);

/// A witness rebuild that a later scan or accumulator read may complete.
#[derive(Debug)]
struct StaleWitness(String);

impl std::fmt::Display for StaleWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StaleWitness {}

/// One subtree GLOBAL recorded from a shard's report, at its tree position.
struct ReportedSubtree {
    level: usize,
    index: u64,
    coins: u64,
    root: quil_lattice_ct::confidential::relation::membership::Node,
}

impl ReportedSubtree {
    /// Whether a coin at `address` can sit under this subtree. A shard's
    /// subtree holds only blocks on its own bit path, and a block's path is
    /// its coins' leading address bits, so the subtree's coins all start with
    /// the shard path its sentinel-encoded index carries.
    fn may_hold(&self, address: &[u8; 32]) -> bool {
        if self.index == 0 {
            return true;
        }
        let depth = 63 - self.index.leading_zeros();
        let path = self.index ^ (1u64 << depth);
        let leading = u64::from_be_bytes(address[..8].try_into().expect("eight bytes"));
        depth == 0 || leading >> (64 - depth) == path
    }
}

/// The reported subtrees (indices into `subtrees`) a coin at any of
/// `addresses` can sit under: those a witness rebuild keeps the coins of.
fn candidate_subtrees<'a>(
    subtrees: &[ReportedSubtree],
    addresses: impl IntoIterator<Item = &'a [u8; 32]>,
) -> std::collections::BTreeSet<usize> {
    addresses
        .into_iter()
        .flat_map(|address| {
            subtrees
                .iter()
                .enumerate()
                .filter(move |(_, subtree)| subtree.may_hold(address))
                .map(|(i, _)| i)
        })
        .collect()
}

/// A witness rebuild's refusal: one spend's subtrees hold more than `cap`
/// coins, more than it keeps.
fn witness_cap_exceeded(cap: usize) -> anyhow::Error {
    anyhow::anyhow!("the selected coins' subtrees hold more than {cap} coins")
}

/// The canonical accumulator as GLOBAL records it: every reported subtree
/// and the root they fold to, which is the root history's current entry.
struct Accumulator {
    subtrees: Vec<ReportedSubtree>,
    root: quil_lattice_ct::confidential::coin_tree::RootRecord,
}

impl Accumulator {
    fn lookup(&self) -> SubtreeLookup {
        let mut by_level: std::collections::BTreeMap<usize, std::collections::HashMap<u64, usize>> =
            Default::default();
        for (i, subtree) in self.subtrees.iter().enumerate() {
            by_level
                .entry(subtree.level)
                .or_default()
                .insert(subtree.index, i);
        }
        SubtreeLookup {
            by_level: by_level.into_iter().collect(),
        }
    }
}

/// Which reported subtree a position sits under. Reports are prefix-free, so
/// at most one level matches.
struct SubtreeLookup {
    by_level: Vec<(usize, std::collections::HashMap<u64, usize>)>,
}

impl SubtreeLookup {
    fn find(&self, position: u64) -> Option<usize> {
        self.by_level
            .iter()
            .find_map(|(level, at)| at.get(&(position >> level)).copied())
    }
}

/// A scanned coin under a subtree a witness rebuild needs: its packed leaf
/// and what places it. The leaf (4,864 bytes) is boxed, so ordering and
/// regrouping the coins moves no leaf.
struct KeptCoin {
    subtree: usize,
    position: u64,
    frame: u64,
    leaf: Box<[u8; quil_lattice_ct::confidential::relation::membership::NODE_BYTES]>,
}

/// The coins a subtree's report covers, from the scanned coins under it.
/// Positions only append, and a report covers every coin its shard held at
/// the frame it reported, so the covered coins are the earliest `count` by
/// creation frame. Too few coins, or a cut inside one frame, means the scan
/// and the report disagree: retry rather than guess. The rebuilt root is
/// checked against the report either way.
fn covered_coins(coins: Vec<KeptCoin>, count: u64) -> anyhow::Result<Vec<KeptCoin>> {
    covered(coins, count, |coin| (coin.frame, coin.position))
}

/// [`covered_coins`] over any form of kept coin, `at` giving its creation
/// frame and position.
fn covered<T>(
    mut coins: Vec<T>,
    count: u64,
    at: impl Fn(&T) -> (u64, u64),
) -> anyhow::Result<Vec<T>> {
    let count =
        usize::try_from(count).map_err(|_| anyhow::anyhow!("subtree coin count overflow"))?;
    if coins.len() < count {
        return Err(StaleWitness(
            "the scanned snapshot holds fewer coins than a subtree's report".into(),
        )
        .into());
    }
    if coins.len() > count {
        coins.sort_by_key(&at);
        if count > 0 && at(&coins[count - 1]).0 == at(&coins[count]).0 {
            return Err(StaleWitness(
                "a subtree's report ends inside one frame of scanned coins".into(),
            )
            .into());
        }
        coins.truncate(count);
    }
    coins.sort_by_key(|coin| at(coin).1);
    Ok(coins)
}

/// Why a scan could not check a coin of this wallet against GLOBAL's
/// accumulator, as its warning names it.
const UNCHECKED_NO_REPORT: &str = "no shard has reported its subtree to GLOBAL yet";
const UNCHECKED_NEWER: &str = "it is newer than GLOBAL's last report of its subtree";
const UNCHECKED_MISMATCH: &str = "the listing of its subtree does not match GLOBAL's report of it";
const UNCHECKED_OVERSIZED: &str = "its subtree holds more coins than a scan checks";
const UNCHECKED_LISTED_APART: &str = "the listing returned one subtree's coins apart";
const UNCHECKED_STALE: &str = "GLOBAL's accumulator kept changing while it was read";

/// Whether the coins listed under one reported subtree rebuild GLOBAL's
/// report of it (`level`, `count` coins, `root`): the positions of the
/// covered coins when they do, else why not. The leaves come back as given.
fn check_subtree(
    context: &[u8; 32],
    level: usize,
    count: u64,
    root: &quil_lattice_ct::confidential::relation::membership::Node,
    leaves: Vec<KeptCoin>,
) -> (
    Vec<KeptCoin>,
    Result<std::collections::HashSet<u64>, &'static str>,
) {
    use quil_lattice_ct::confidential::{
        coin_tree::TreeError, relation::membership::Node, sharded_tree,
    };
    let verdict = match covered(leaves.iter().collect(), count, |coin: &&KeptCoin| {
        (coin.frame, coin.position)
    }) {
        Err(_) => Err(UNCHECKED_MISMATCH),
        Ok(covered) => {
            let mask = (1u64 << level) - 1;
            let placed: Vec<_> = covered
                .iter()
                .map(|coin| (coin.position & mask, &coin.leaf))
                .collect();
            match sharded_tree::subtree_paths_from(
                context,
                level,
                &placed,
                |leaf| Node::from_bytes(&leaf[..]).map_err(|_| TreeError::Encoding),
                &[],
            ) {
                Ok((rebuilt, _)) if &rebuilt == root => {
                    Ok(covered.iter().map(|coin| coin.position).collect())
                }
                _ => Err(UNCHECKED_MISMATCH),
            }
        }
    };
    (leaves, verdict)
}

/// A scanned coin with the accumulator position and creation frame its page
/// carried.
struct ScannedCoin {
    address: [u8; 32],
    output: Output,
    position: u64,
    frame: u64,
}

/// Most coins (about 11 KB each) a spend scan holds unhashed in a subtree
/// where it has met no coin of this wallet yet. Past it the subtree's coins
/// are hashed as they come, and dropped with it if it holds none of ours.
#[cfg(not(test))]
const SPEND_SCAN_PENDING_COINS: usize = 1024;
#[cfg(test)]
const SPEND_SCAN_PENDING_COINS: usize = 1;

/// What a spend's own coin scan keeps so that its witnesses need no second
/// scan: GLOBAL's accumulator, read before the scan, each unspent coin of
/// this wallet's position, and the leaf of every coin under a subtree that
/// holds one of them. It names no coin to the node: the scan is the one the
/// balance already makes.
struct SpendScan {
    accumulator: Option<Accumulator>,
    lookup: Option<SubtreeLookup>,
    root: Option<quil_lattice_ct::confidential::coin_tree::RootRecord>,
    owned: std::collections::HashMap<[u8; 32], u64>,
    kept: Vec<KeptCoin>,
}

/// The subtree a spend scan is listing: whether it holds a coin of ours,
/// whether its coins spilled past the pending bound, and those not yet hashed.
struct OpenSubtree {
    at: usize,
    needed: bool,
    spilled: bool,
    pending: Vec<ScannedCoin>,
    /// Its coins hashed so far, and whether they passed what a check keeps.
    hashed: usize,
    oversized: bool,
}

/// Builds a [`SpendScan`] page by page. Coins under one subtree share its
/// shard's leading address bits, so a scan in address order lists them
/// together: the open subtree's coins wait, unhashed, until a coin of this
/// wallet shows the subtree is needed, and are dropped if the scan leaves it
/// first. A subtree listed in two runs, or more kept coins than a rebuild
/// takes, leaves the spend to rescan instead.
///
/// Under GLOBAL's accumulator index it also checks each coin of this wallet
/// (`check`): once its subtree's coins are all listed, they must rebuild the
/// subtree's report, and the coin must be among those the report covers.
/// Only a checked coin counts in a balance or takes a place in a scan's
/// limit; a listing can carry any coin a serving peer adds. Without `keep`
/// (a balance) each subtree's leaves go once it is checked.
struct SpendScanCollector {
    scan: SpendScan,
    key: std::sync::Arc<quil_lattice_ct::confidential::relation::membership::MembershipKey>,
    context: [u8; 32],
    open: Option<OpenSubtree>,
    listed: std::collections::HashSet<usize>,
    unusable: Option<&'static str>,
    keep: bool,
    check: bool,
    /// Subtrees holding a coin of ours whose coins are all listed, to check
    /// once their leaves are hashed.
    closed: Vec<usize>,
    /// Our coins under each subtree not yet checked.
    owned_at: std::collections::HashMap<usize, Vec<[u8; 32]>>,
    /// Our coins' verdicts not yet taken.
    verdicts: Vec<([u8; 32], Result<(), &'static str>)>,
    /// Why no further coin can be checked.
    check_failed: Option<&'static str>,
}

impl SpendScanCollector {
    fn new(accumulator: Option<Accumulator>, context: &[u8; 32], keep: bool) -> Self {
        Self {
            check: accumulator.is_some(),
            keep,
            context: *context,
            closed: Vec::new(),
            owned_at: Default::default(),
            verdicts: Vec::new(),
            check_failed: None,
            scan: SpendScan {
                lookup: accumulator.as_ref().map(Accumulator::lookup),
                accumulator,
                root: None,
                owned: Default::default(),
                kept: Vec::new(),
            },
            key: std::sync::Arc::new(
                quil_lattice_ct::confidential::relation::membership::MembershipKey::derive(context),
            ),
            open: None,
            listed: Default::default(),
            unusable: None,
        }
    }

    /// Take one scanned page; `ours` names the coins in it this wallet owns
    /// unspent. Returns the coins to hash now, with their subtrees.
    fn take_page(
        &mut self,
        page: Vec<ScannedCoin>,
        ours: &std::collections::HashSet<[u8; 32]>,
    ) -> Vec<(usize, ScannedCoin)> {
        let mut hash = Vec::new();
        for coin in page {
            let mine = ours.contains(&coin.address);
            if self.unusable.is_some() && !self.check {
                return hash;
            }
            if let Some(reason) = self.check_failed {
                if mine {
                    self.verdicts.push((coin.address, Err(reason)));
                }
                continue;
            }
            if mine {
                self.scan.owned.insert(coin.address, coin.position);
            }
            let subtree = match &self.scan.lookup {
                Some(lookup) => match lookup.find(coin.position) {
                    Some(subtree) => subtree,
                    // Under no report: no path can be built for it yet.
                    None => {
                        if mine {
                            self.verdicts.push((coin.address, Err(UNCHECKED_NO_REPORT)));
                        }
                        continue;
                    }
                },
                // No index: the whole application is one tree.
                None => 0,
            };
            if self.open.as_ref().map(|open| open.at) != Some(subtree) {
                self.close(&mut hash);
                if !self.listed.insert(subtree) {
                    self.abandon("the scan listed one subtree's coins apart");
                    if !self.check {
                        return Vec::new();
                    }
                    hash.clear();
                    self.fail_checks(UNCHECKED_LISTED_APART);
                    if mine {
                        self.verdicts
                            .push((coin.address, Err(UNCHECKED_LISTED_APART)));
                    }
                    continue;
                }
                self.open = Some(OpenSubtree {
                    at: subtree,
                    needed: false,
                    spilled: false,
                    pending: Vec::new(),
                    hashed: 0,
                    oversized: false,
                });
            }
            if mine && self.check {
                self.owned_at.entry(subtree).or_default().push(coin.address);
            }
            let open = self.open.as_mut().expect("opened above");
            if open.oversized {
                continue;
            }
            open.needed |= mine;
            open.pending.push(coin);
            if open.needed || open.pending.len() > SPEND_SCAN_PENDING_COINS {
                open.spilled |= !open.needed;
                open.hashed += open.pending.len();
                let at = open.at;
                if self.check && open.hashed > MAX_SPEND_SUBTREE_COINS {
                    // Past what a check keeps: its coins stay unchecked.
                    open.oversized = true;
                    open.pending = Vec::new();
                    hash.retain(|(subtree, _)| *subtree != at);
                    self.scan.kept.retain(|coin| coin.subtree != at);
                    continue;
                }
                hash.extend(open.pending.drain(..).map(|coin| (at, coin)));
            }
        }
        if self.keep
            && self.unusable.is_none()
            && self.scan.kept.len() + hash.len() > MAX_WITNESS_SUBTREE_COINS
        {
            let reason = "the wallet's subtrees hold too many coins to keep";
            if !self.check {
                self.abandon(reason);
                return Vec::new();
            }
            // The checks go on; only the leaves of checked subtrees go.
            self.unusable = Some(reason);
            let open = self.open.as_ref().map(|open| open.at);
            let unchecked: std::collections::HashSet<usize> =
                self.closed.iter().copied().chain(open).collect();
            self.scan
                .kept
                .retain(|coin| unchecked.contains(&coin.subtree));
        }
        hash
    }

    /// Leave the open subtree: hash its coins if one of ours is among them,
    /// else drop them, with any already hashed.
    fn close(&mut self, hash: &mut Vec<(usize, ScannedCoin)>) {
        let Some(open) = self.open.take() else {
            return;
        };
        let at = open.at;
        if open.oversized {
            for address in self.owned_at.remove(&at).unwrap_or_default() {
                self.verdicts.push((address, Err(UNCHECKED_OVERSIZED)));
            }
        } else if open.needed {
            hash.extend(open.pending.into_iter().map(|coin| (at, coin)));
            if self.check {
                self.closed.push(at);
            }
        } else if open.spilled {
            self.scan.kept.retain(|coin| coin.subtree != at);
            hash.retain(|(subtree, _)| *subtree != at);
        }
    }

    fn abandon(&mut self, reason: &'static str) {
        self.unusable = Some(reason);
        self.open = None;
        self.scan.kept = Vec::new();
    }

    /// No further coin can be checked: every one not yet checked is left
    /// out for `reason`.
    fn fail_checks(&mut self, reason: &'static str) {
        self.check_failed = Some(reason);
        self.closed.clear();
        for (_, addresses) in self.owned_at.drain() {
            for address in addresses {
                self.verdicts.push((address, Err(reason)));
            }
        }
    }

    /// The scan ended: the last subtree's coins to hash.
    fn finish(&mut self) -> Vec<(usize, ScannedCoin)> {
        let mut hash = Vec::new();
        if self.check_failed.is_none() && (self.check || self.unusable.is_none()) {
            self.close(&mut hash);
        }
        hash
    }

    /// Check the subtrees left since the last call, their leaves hashed, and
    /// take every verdict reached: each coin of ours, checked or why not.
    async fn verdicts(&mut self) -> anyhow::Result<Vec<([u8; 32], Result<(), &'static str>)>> {
        let keeping = self.keep && self.unusable.is_none();
        for at in std::mem::take(&mut self.closed) {
            let owned = self.owned_at.remove(&at).unwrap_or_default();
            let report = &self
                .scan
                .accumulator
                .as_ref()
                .expect("checks run under an index")
                .subtrees[at];
            let (level, count, root) = (report.level, report.coins, report.root.clone());
            let (leaves, rest): (Vec<KeptCoin>, Vec<KeptCoin>) =
                std::mem::take(&mut self.scan.kept)
                    .into_iter()
                    .partition(|coin| coin.subtree == at);
            self.scan.kept = rest;
            let context = self.context;
            let (leaves, covered) = tokio::task::spawn_blocking(move || {
                check_subtree(&context, level, count, &root, leaves)
            })
            .await?;
            if keeping {
                self.scan.kept.extend(leaves);
            }
            for address in owned {
                let verdict = match &covered {
                    Err(reason) => Err(*reason),
                    Ok(covered) => match self.scan.owned.get(&address) {
                        Some(position) if covered.contains(position) => Ok(()),
                        _ => Err(UNCHECKED_NEWER),
                    },
                };
                self.verdicts.push((address, verdict));
            }
        }
        Ok(std::mem::take(&mut self.verdicts))
    }
}

/// Each coin's leaf, off the async runtime: the hash a witness rebuild
/// places it by, the one the chain committed. A coin whose owner is not a
/// canonical identity is burned (`coin_tree::committed_leaf`): it takes the
/// empty leaf, and the coins beside it stay spendable.
async fn hash_kept(
    key: std::sync::Arc<quil_lattice_ct::confidential::relation::membership::MembershipKey>,
    batch: Vec<(usize, ScannedCoin)>,
) -> anyhow::Result<Vec<KeptCoin>> {
    use quil_lattice_ct::confidential::coin_tree::committed_leaf;
    if batch.is_empty() {
        return Ok(Vec::new());
    }
    Ok(tokio::task::spawn_blocking(move || {
        batch
            .into_iter()
            .map(|(subtree, coin)| KeptCoin {
                subtree,
                position: coin.position,
                frame: coin.frame,
                leaf: Box::new(
                    committed_leaf(&key, &coin.output.owner, &coin.output.commitment).to_bytes(),
                ),
            })
            .collect()
    })
    .await?)
}

/// Scan state. A failed page leaves it unchanged; an expired snapshot
/// requires a fresh scan, never an implicit jump to a new database generation.
/// Every page must move the cursor forward under one snapshot, so a scan
/// ends with the snapshot; nothing counts the pages of other users' records.
///
/// The snapshot is the one bound other users' records still reach: the node
/// releases it [`SCAN_SNAPSHOT_MAX_AGE`] after the scan starts, so a scan
/// that cannot read the whole application in that hour (about 320,000 coins
/// at the ~90 coins/s a regular node served) fails each time it runs, and
/// its error says so ([`scan_stopped`]).
pub(super) struct CoinScan {
    snapshot_id: Option<[u8; 32]>,
    root: Option<quil_lattice_ct::confidential::coin_tree::RootRecord>,
    after: Option<[u8; 32]>,
    /// Pages left under the caller's cap: `--max-pages`, none by default
    /// ([`super::SCAN_PAGES_UNCAPPED`]).
    remaining_pages: usize,
    finished: bool,
    /// The node answered that the application has no coin root yet.
    rootless: bool,
    /// Pages and records read so far, for the progress lines.
    pages: usize,
    records: usize,
    /// When the scan started, against [`SCAN_SNAPSHOT_MAX_AGE`].
    started: std::time::Instant,
}

/// How long a node keeps a scan's snapshot after the scan starts, however
/// often it is paged.
const SCAN_SNAPSHOT_MAX_AGE: std::time::Duration = quil_hypergraph::snapshot::SCAN_MAX_AGE;

/// Pages between a scan's progress lines. A full page holds 64 coins, which
/// a regular node serves in about 0.7 s (~90 coins/s), so a line comes about
/// every 45 s: inside the minute after which a silent command looks hung,
/// and about 80 lines in the hour a scan can last. A scan of fewer than
/// 4,096 coins prints none.
const SCAN_PROGRESS_PAGES: usize = 64;

/// Whether a scan read failed with `error` because the node released the
/// scan's snapshot at its maximum age: the scan ran that long, so at the
/// same pace every new scan stops the same way. A snapshot released sooner
/// (left idle, a node restart) or a lost pin does not repeat.
fn outlived_snapshot(error: &anyhow::Error, elapsed: std::time::Duration) -> bool {
    elapsed >= SCAN_SNAPSHOT_MAX_AGE
        && error
            .downcast_ref::<tonic::Status>()
            .is_some_and(|status| status.message().contains("expired"))
}

/// A scan that could not read a page: where it stopped, the node's own
/// reason, and whether the node had released the scan's snapshot at its
/// maximum age ([`outlived_snapshot`]). A scan only reads, so nothing was
/// lost.
#[derive(Debug)]
pub(crate) struct ScanStopped {
    /// What the scan reads: coins or escrows.
    what: &'static str,
    /// The page it could not read.
    page: usize,
    /// Records and pages read before it.
    read: usize,
    pages: usize,
    /// The node's own reason.
    reason: String,
    /// Whole minutes the scan ran.
    minutes: u64,
    outlived: bool,
}

impl ScanStopped {
    /// The minutes the node keeps a scan's snapshot, where their end
    /// stopped this scan: a new scan on that node stops the same way, so
    /// reading again cannot help.
    pub(crate) fn outlived(&self) -> Option<u64> {
        self.outlived
            .then_some(SCAN_SNAPSHOT_MAX_AGE.as_secs() / 60)
    }

    /// Where the scan stopped and the node's reason, without what to do.
    pub(crate) fn cause(&self) -> String {
        format!("{}: {}", self.at(), self.reason)
    }

    fn at(&self) -> String {
        let (page, read, what, pages) = (self.page, self.read, self.what, self.pages);
        format!("scan stopped at page {page} after {read} {what} in {pages} pages")
    }
}

/// The command line's error: the cause, then what to do. Where the node
/// released the snapshot at its maximum age it says so, and that the scan
/// fails the same way when run again on that node; otherwise, to run it
/// again.
impl std::fmt::Display for ScanStopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (stopped, reason, what) = (self.at(), &self.reason, self.what);
        if self.outlived {
            let minutes = self.minutes;
            let kept = SCAN_SNAPSHOT_MAX_AGE.as_secs() / 60;
            write!(
                f,
                "{stopped} and {minutes} min: {reason}; the node releases a scan's snapshot \
                 {kept} min after the scan starts, and the application holds more {what} than \
                 this scan read in that time, so running the scan again here fails the same \
                 way; nothing is lost, and your own node on faster hardware may finish it"
            )
        } else {
            write!(
                f,
                "{stopped}: {reason}; a scan only reads, so nothing is lost: run it again"
            )
        }
    }
}

impl std::error::Error for ScanStopped {}

/// The error ending a scan that could not read page `page` after `read`
/// `what` in `pages` pages and `elapsed`, with the node's own reason: a
/// [`ScanStopped`].
fn scan_stopped(
    what: &'static str,
    page: usize,
    read: usize,
    pages: usize,
    error: anyhow::Error,
    elapsed: std::time::Duration,
) -> anyhow::Error {
    let outlived = outlived_snapshot(&error, elapsed);
    let reason = match error.downcast_ref::<tonic::Status>() {
        Some(status) => crate::util::status_text(status),
        None => crate::util::remote_text(&format!("{error:#}")),
    };
    anyhow::Error::new(ScanStopped {
        what,
        page,
        read,
        pages,
        reason,
        minutes: elapsed.as_secs() / 60,
        outlived,
    })
}

/// What a balance scan read, for the line `token balance` ends it with.
#[derive(Default)]
pub(super) struct ScanReport {
    pages: usize,
    coins: usize,
    /// Coins whose memo the wallet tried to open.
    opened: usize,
    /// Spent-marker reads for coins that opened as ours.
    spent_checks: usize,
    /// Coins whose memo opened for this wallet but does not match the coin's
    /// commitment or owner: skipped, never counted or spent.
    mismatched: SkipList,
    /// Coins sharing a spend image with another unspent coin of this wallet:
    /// only one coin per image can be spent, so the scan keeps the largest.
    duplicates: SkipList,
    /// Coins past the scan's coin limit: the smallest, left out.
    limited: SkipList,
    /// Coins of this wallet the listing carries that the scan could not
    /// check against GLOBAL's accumulator, and why.
    unchecked: SkipList,
    unchecked_why: std::collections::BTreeSet<&'static str>,
    /// Coins a command names, each with the kind of skip it met, if any.
    wanted: Vec<([u8; 32], Option<SkipKind>)>,
}

/// Why a scan left a coin out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SkipKind {
    Mismatched,
    Duplicate,
    Limited,
    Unchecked,
}

/// Coins a scan's warning names per kind; it counts all of them.
const SKIPPED_NAMED: usize = 4;

/// Coins of one kind a scan skipped: how many, and the first
/// [`SKIPPED_NAMED`] addresses.
#[derive(Default)]
struct SkipList {
    count: usize,
    named: Vec<[u8; 32]>,
}

impl SkipList {
    fn add(&mut self, address: [u8; 32]) {
        self.count += 1;
        if self.named.len() < SKIPPED_NAMED {
            self.named.push(address);
        }
    }

    /// The named addresses, then `...` if it skipped more.
    fn list(&self) -> String {
        let named: Vec<String> = self
            .named
            .iter()
            .map(|address| format!("0x{}", hex::encode(address)))
            .collect();
        let more = if self.count > self.named.len() {
            ", ..."
        } else {
            ""
        };
        format!("{}{more}", named.join(", "))
    }
}

/// An unconsumed escrow a scan recovered: its address, amount, whether this
/// wallet holds its refund branch (else its recipient branch), and the GLOBAL
/// frame from which a refund is admitted.
type RecoveredEscrow = ([u8; 32], Zeroizing<u128>, bool, u64);

/// The order an escrow scan keeps escrows in at GLOBAL frame `head`: first
/// those this wallet can act on now (its recipient branch, or its refund
/// branch from the refund frame), then the larger amount, then the lower
/// address and the recipient branch. Anyone can name a wallet's key as an
/// escrow's refund, set a far refund frame and claim the escrow back at
/// will, so ranking by amount alone would let such escrows push the
/// wallet's incoming transfers out for little more than fees.
fn escrow_rank(
    escrow: &RecoveredEscrow,
    head: u64,
) -> (bool, std::cmp::Reverse<u128>, [u8; 32], bool) {
    let actionable = !escrow.2 || head >= escrow.3;
    (
        !actionable,
        std::cmp::Reverse(*escrow.1),
        escrow.0,
        escrow.2,
    )
}

/// Keeps the `max` escrows of `escrows` that rank first at GLOBAL frame
/// `head` ([`escrow_rank`]), in their scan order, and returns how many it
/// dropped.
fn keep_first_escrows(escrows: &mut Vec<RecoveredEscrow>, max: usize, head: u64) -> usize {
    if escrows.len() <= max {
        return 0;
    }
    escrows.sort_by_key(|escrow| escrow_rank(escrow, head));
    let dropped = escrows.len() - max;
    escrows.truncate(max);
    escrows.sort_by(|a, b| a.0.cmp(&b.0).then(a.2.cmp(&b.2)));
    dropped
}

/// Unconsumed escrows naming this wallet that an escrow scan left out, by
/// kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SkippedEscrows {
    /// Past the scan's limit: those ranked last ([`escrow_rank`]).
    pub(crate) limited: usize,
    /// Their memo opens for this wallet but does not match the escrow, so
    /// this wallet can neither accept nor refund them.
    pub(crate) mismatched: usize,
}

/// GLOBAL record reads a listing check keeps in flight at once: the node
/// serves each inline, so the check never adds more than this to its load.
const LISTING_CHECK_READS: usize = 4;

/// Listed pages waiting for their check: a scan further ahead of it waits,
/// so the listing held in memory stays bounded.
const LISTING_CHECK_PAGES: usize = 4;

/// How a scan's listing compares with GLOBAL's delivery records, which
/// bind each committed `(block, seq)` to one coin's (escrow's) address. A
/// block's deliveries land in seq order and stay listed once spent, so an
/// honest listing holds every seq of a block below its highest listed one.
#[derive(Debug, Default)]
pub(crate) struct ListingTally {
    /// Per block, of the listed entries GLOBAL holds there: how many, and
    /// the highest seq.
    held: std::collections::HashMap<u64, (u64, u64)>,
    /// Blocks a record read failed in: what the listing omits there is
    /// unknown, never taken as none.
    unknown: std::collections::BTreeSet<u64>,
    /// The first failed read, for the line naming them.
    error: Option<String>,
    /// Listed entries GLOBAL holds no record of at their place.
    contradicts: u64,
    /// Listed entries newer than the own node's records: unchecked.
    behind: u64,
}

impl ListingTally {
    fn held(&mut self, block: u64, seq: u64) {
        let (count, highest) = self.held.entry(block).or_insert((0, 0));
        *count += 1;
        *highest = (*highest).max(seq);
    }

    fn failed(&mut self, block: u64, error: &str) {
        self.unknown.insert(block);
        self.error.get_or_insert_with(|| error.to_owned());
    }

    /// Entries GLOBAL delivered below a listed one that the listing left
    /// out, over the blocks whose reads all succeeded.
    fn omitted(&self) -> u64 {
        self.held
            .iter()
            .filter(|(block, _)| !self.unknown.contains(block))
            .map(|(_, (count, highest))| (highest + 1).saturating_sub(*count))
            .sum()
    }

    /// The scan's lines for `kind` entries ("coin", "escrow"): a warning
    /// when the listing omits or contradicts, a note for what went
    /// unchecked.
    fn lines(&self, kind: &str) -> Vec<String> {
        let mut lines = Vec::new();
        let omitted = self.omitted();
        if omitted > 0 || self.contradicts > 0 {
            lines.push(format!(
                "warning: the {kind} listing omits at least {omitted} {kind}(s) and lists {} \
                 {kind}(s) GLOBAL does not hold: the serving node is behind, incomplete or \
                 withholding them; retry, or use a node that covers this application",
                self.contradicts
            ));
        }
        if self.behind > 0 {
            lines.push(format!(
                "unchecked: {} listed {kind}(s) newer than this node's GLOBAL records: this \
                 node is behind, or the serving node invented them",
                self.behind
            ));
        }
        if !self.unknown.is_empty() {
            lines.push(format!(
                "unchecked: GLOBAL's {kind} delivery records could not be read for {} block(s), \
                 so what the listing omits there is unknown: {}",
                self.unknown.len(),
                self.error.as_deref().unwrap_or("read failed")
            ));
        }
        lines
    }
}

/// An escrow listing's check state: the placement width and each block's
/// escrows by address, read once per scan.
#[derive(Debug, Default)]
struct EscrowListingCheck {
    width: Option<Result<u8, String>>,
    blocks:
        std::collections::HashMap<u64, Result<std::collections::HashMap<[u8; 32], u64>, String>>,
    tally: ListingTally,
}

/// Coins a scan left out of the balance, by kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SkippedCoins {
    /// Their memo opens for this wallet but does not match the coin.
    pub(crate) mismatched: usize,
    /// They share a spend image with a coin the scan kept.
    pub(crate) duplicates: usize,
    /// They are past the scan's coin limit, the smallest.
    pub(crate) limited: usize,
}

impl ScanReport {
    pub(super) fn line(&self, elapsed: std::time::Duration) -> String {
        format!(
            "confidential scan: {} pages (≈{:.1} coins/page, asked {}) in {:.1} s; {} opened, {} spent checks, {} skipped",
            self.pages,
            self.coins as f64 / self.pages.max(1) as f64,
            SCAN_PAGE_ENTRIES,
            elapsed.as_secs_f64(),
            self.opened,
            self.spent_checks,
            self.mismatched.count
                + self.duplicates.count
                + self.limited.count
                + self.unchecked.count
        )
    }

    fn skip_mismatched(&mut self, address: [u8; 32]) {
        self.mismatched.add(address);
        self.mark(address, SkipKind::Mismatched);
    }

    fn skip_duplicate(&mut self, address: [u8; 32]) {
        self.duplicates.add(address);
        self.mark(address, SkipKind::Duplicate);
    }

    fn skip_limited(&mut self, address: [u8; 32]) {
        self.limited.add(address);
        self.mark(address, SkipKind::Limited);
    }

    fn skip_unchecked(&mut self, address: [u8; 32], why: &'static str) {
        self.unchecked.add(address);
        self.unchecked_why.insert(why);
        self.mark(address, SkipKind::Unchecked);
    }

    /// Records why a coin a command names was left out.
    fn mark(&mut self, address: [u8; 32], kind: SkipKind) {
        for (wanted, why) in &mut self.wanted {
            if *wanted == address {
                *why = Some(kind);
            }
        }
    }

    /// The error for a coin a command names that the scan did not keep: why
    /// the scan left it out, and what to do, else that it is not an unspent
    /// coin of this wallet.
    fn not_kept(&self, address: &[u8; 32]) -> anyhow::Error {
        let coin = format!("coin 0x{}", hex::encode(address));
        let why = self
            .wanted
            .iter()
            .find(|(wanted, _)| wanted == address)
            .and_then(|(_, why)| *why);
        match why {
            Some(SkipKind::Limited) => anyhow::anyhow!(
                "{coin} is past this scan's coin limit, which keeps the largest coins; run \
                 again with a larger --max-coins"
            ),
            Some(SkipKind::Duplicate) => anyhow::anyhow!(
                "{coin} shares a spend image with another coin of this wallet, which the scan \
                 kept and `token coins` lists; only one coin per image can be spent"
            ),
            Some(SkipKind::Mismatched) => anyhow::anyhow!(
                "{coin} has a memo that opens for this wallet but does not match the coin; it \
                 can never be spent"
            ),
            Some(SkipKind::Unchecked) => anyhow::anyhow!(
                "{coin} could not be checked against GLOBAL's coin accumulator ({}); it is not \
                 spent until a later scan checks it",
                self.unchecked_why
                    .iter()
                    .copied()
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            None => anyhow::anyhow!("{coin} is not an unspent coin of this wallet"),
        }
    }

    fn skipped(&self) -> SkippedCoins {
        SkippedCoins {
            mismatched: self.mismatched.count,
            duplicates: self.duplicates.count,
            limited: self.limited.count,
        }
    }

    /// The warnings a scan that skipped coins ends with, one per kind: how
    /// many and which, so the wallet's owner can tell what the balance
    /// leaves out.
    fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.mismatched.count > 0 {
            out.push(format!(
                "warning: skipped {} coin(s) whose memo opens for this wallet but does not match \
                 the coin's amount or owner; they are not in the balance and are never spent: {}",
                self.mismatched.count,
                self.mismatched.list()
            ));
        }
        if self.duplicates.count > 0 {
            out.push(format!(
                "warning: skipped {} coin(s) sharing a spend image with another coin of this \
                 wallet; only one coin per image can be spent, so the balance counts the \
                 largest: {}",
                self.duplicates.count,
                self.duplicates.list()
            ));
        }
        if self.limited.count > 0 {
            out.push(format!(
                "warning: left out {} coin(s) past the scan's coin limit; the balance counts the \
                 largest; a larger --max-coins counts more, and merging coins brings more into \
                 the count: {}",
                self.limited.count,
                self.limited.list()
            ));
        }
        if self.unchecked.count > 0 {
            out.push(format!(
                "warning: left out {} coin(s) of this wallet that could not be checked against \
                 GLOBAL's coin accumulator ({}); they are not in the balance and are not spent \
                 until a later scan checks them; if this persists, the node's peers serving \
                 this application are behind GLOBAL or list coins it never recorded: {}",
                self.unchecked.count,
                self.unchecked_why
                    .iter()
                    .copied()
                    .collect::<Vec<_>>()
                    .join("; "),
                self.unchecked.list()
            ));
        }
        out
    }

    /// The error ending a scan `elapsed` after it started: which page it
    /// could not read and how far it got, with the node's own reason
    /// ([`scan_stopped`]). The next scan starts over because it needs a
    /// fresh snapshot.
    fn stopped(&self, error: anyhow::Error, elapsed: std::time::Duration) -> anyhow::Error {
        scan_stopped(
            "coins",
            self.pages + 1,
            self.coins,
            self.pages,
            error,
            elapsed,
        )
    }
}

impl CoinScan {
    pub(super) fn new(max_pages: usize) -> anyhow::Result<Self> {
        anyhow::ensure!(max_pages > 0, "scan page cap must be positive");
        let started = std::time::Instant::now();
        #[cfg(test)]
        let started = started
            .checked_sub(SCAN_STARTED_AGO.with(std::cell::Cell::get))
            .expect("a test's scan start within the clock's range");
        Ok(Self {
            snapshot_id: None,
            root: None,
            after: None,
            remaining_pages: max_pages,
            finished: false,
            rootless: false,
            pages: 0,
            records: 0,
            started,
        })
    }
    pub(super) fn finished(&self) -> bool {
        self.finished
    }

    /// How long ago the scan started.
    fn elapsed(&self) -> std::time::Duration {
        self.started.elapsed()
    }

    /// A page read: `records` more coins or escrows.
    fn count_page(&mut self, records: usize) {
        self.pages += 1;
        self.records += records;
    }

    /// The line a scan that goes on prints every [`SCAN_PROGRESS_PAGES`]
    /// pages: how far it got, in `what` (coins or escrows), and how long it
    /// took, so a scan that can now run up to an hour is not silent.
    fn progress(&self, what: &str) -> Option<String> {
        if self.finished || self.pages == 0 || !self.pages.is_multiple_of(SCAN_PROGRESS_PAGES) {
            return None;
        }
        Some(format!(
            "confidential scan: {} pages, {} {what} in {} s; still reading",
            self.pages,
            self.records,
            self.elapsed().as_secs()
        ))
    }
}

impl RecipientWallet {
    /// Check the complete framing/context before choosing a transport domain.
    /// This is not proof verification; receiving execution verifies the proof.
    fn prepare_submission(
        &self,
        bytes: Vec<u8>,
    ) -> anyhow::Result<(Vec<u8>, quil_types::proto::global::MessageRequest)> {
        use quil_execution::token_engine::{
            TYPE_LATTICE_MINT, TYPE_LATTICE_MINT_CLAIM, TYPE_LATTICE_PENDING,
            TYPE_LATTICE_PENDING_CLAIM, TYPE_LATTICE_SHIELD, TYPE_LATTICE_TRANSACTION,
        };
        use quil_lattice_ct::confidential::{
            custom_mint::{self, CustomMint},
            mint::Mint,
            mint_claim::MintClaim,
            pending_claim::PendingClaim,
            pending_create::PendingCreate,
            transfer::Transfer,
        };
        let domain = quil_execution::token_intrinsic::wire::domain(&bytes)?;
        anyhow::ensure!(
            domain == self.application,
            "operation belongs to another application"
        );
        let kind = u32::from_be_bytes(bytes[..4].try_into().unwrap());
        // Custom-token issuance shares the mint prefix but is application state,
        // so it is delivered to its application rather than GLOBAL.
        let custom_mint =
            kind == TYPE_LATTICE_MINT && bytes.get(4..12) == Some(custom_mint::VERSION.as_slice());
        let decoded = match kind {
            TYPE_LATTICE_MINT if custom_mint => {
                anyhow::ensure!(
                    domain != quil_execution::domains::QUIL_TOKEN,
                    "QUIL issuance uses the reward mint"
                );
                CustomMint::decode(&bytes, &self.network, &domain).map(|_| ())
            }
            TYPE_LATTICE_MINT => {
                anyhow::ensure!(
                    domain == quil_execution::domains::QUIL_TOKEN,
                    "custom-token mint uses the custom issuance encoding"
                );
                Mint::decode(&bytes, &self.network, &domain).map(|_| ())
            }
            TYPE_LATTICE_MINT_CLAIM => {
                anyhow::ensure!(
                    domain == quil_execution::domains::QUIL_TOKEN,
                    "custom-token mint claim is not supported"
                );
                MintClaim::decode(&bytes, &self.network, &domain).map(|_| ())
            }
            TYPE_LATTICE_SHIELD => quil_lattice_ct::confidential::shield::AnyShield::decode(
                &bytes,
                &self.network,
                &domain,
            )
            .map(|_| ()),
            TYPE_LATTICE_TRANSACTION => {
                Transfer::decode(&bytes, &self.network, &domain).map(|_| ())
            }
            TYPE_LATTICE_PENDING => {
                PendingCreate::decode(&bytes, &self.network, &domain).map(|_| ())
            }
            TYPE_LATTICE_PENDING_CLAIM => {
                PendingClaim::decode(&bytes, &self.network, &domain).map(|_| ())
            }
            // A settlement spends QUIL on the QUIL shard like a transfer.
            quil_execution::token_intrinsic::constants::TYPE_LATTICE_SETTLEMENT => {
                anyhow::ensure!(
                    domain == quil_execution::domains::QUIL_TOKEN,
                    "settlements spend QUIL"
                );
                quil_lattice_ct::confidential::settlement::Settlement::decode(
                    &bytes,
                    &self.network,
                    &domain,
                )
                .map(|_| ())
            }
            _ => anyhow::bail!("unsupported token operation"),
        };
        decoded.map_err(|e| anyhow::anyhow!("invalid token operation: {e:?}"))?;
        let destination = if kind == TYPE_LATTICE_MINT && !custom_mint {
            quil_execution::domains::GLOBAL
        } else {
            domain
        };
        Ok((
            destination.to_vec(),
            quil_types::proto::global::MessageRequest {
                request: Some(
                    quil_types::proto::global::message_request::Request::TokenOperation(
                        quil_types::proto::token::TokenOperation {
                            canonical_bytes: bytes,
                        },
                    ),
                ),
                ..Default::default()
            },
        ))
    }

    /// Submit one already-built operation, its cited root checked
    /// ([`RootChecked`]), using the node's authenticated Send transport,
    /// returning the signed bundle's id ([`bundle_id`]). Successful delivery
    /// does not establish transaction finality.
    #[cfg(feature = "native-proof")]
    pub(super) async fn submit(
        &self,
        client: &mut quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        key_manager: &quil_keys::FileKeyManager,
        operation: RootChecked,
    ) -> anyhow::Result<[u8; 32]> {
        let bytes = operation.into_bytes();
        let (domain, request) = self.prepare_submission(bytes.clone())?;
        let bundle = quil_types::proto::global::MessageBundle {
            requests: vec![request],
            timestamp: crate::send::now_millis(),
        };
        let id = bundle_id(&bundle)?;
        crate::send::send_message_bundle(client, key_manager, domain, bundle).await?;
        self.note_submitted(&bytes);
        Ok(id)
    }

    /// Fetch one known escrow, requesting the complete typed record rather
    /// than the legacy field projection. Content identity is checked locally;
    /// inclusion, consumption and refund eligibility remain admission checks.
    pub(super) async fn fetch_escrow(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        address: [u8; 32],
    ) -> anyhow::Result<quil_execution::token_intrinsic::escrow::StoredEscrow> {
        let mut vertex = self.application.to_vec();
        vertex.extend_from_slice(&address);
        let response = client
            .clone()
            .max_decoding_message_size(
                quil_execution::token_intrinsic::escrow::MAX_ESCROW_BLOB_BYTES + 1024,
            )
            .get_vertex_data(quil_types::proto::node::GetVertexDataRequest {
                address: vertex,
                full_data: true,
            })
            .await?
            .into_inner();
        self.decode_escrow_response(address, response)
    }

    fn decode_escrow_response(
        &self,
        address: [u8; 32],
        response: quil_types::proto::node::GetVertexDataResponse,
    ) -> anyhow::Result<quil_execution::token_intrinsic::escrow::StoredEscrow> {
        anyhow::ensure!(
            response.set_type == "vertex"
                && response.phase_type == "adds"
                && response.shard_l2 == self.application
                && response.shard_l1
                    == quil_hypergraph::addressing::get_bloom_filter_indices(
                        &self.application,
                        256,
                        3
                    )
                && response.entries.is_empty(),
            "escrow response has wrong shard, phase or representation"
        );
        anyhow::ensure!(
            !response.raw_data.is_empty(),
            "escrow record is unavailable"
        );
        quil_execution::token_intrinsic::escrow::decode_escrow_blob(
            &response.raw_data,
            &self.context,
            &address,
        )
        .map_err(|e| anyhow::anyhow!("escrow response: {e}"))
    }

    /// Node-local selection hint only; the global commit decides. A spend is
    /// consumed once it commits through the global frame, so the hint reads the
    /// GLOBAL consumption record. Querying reveals that record's address to the
    /// RPC provider.
    pub(super) async fn is_unspent_hint(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        image: &[u8; IDENTITY_BYTES],
    ) -> anyhow::Result<bool> {
        let marker = quil_execution::token_intrinsic::spent::marker_address(
            &self.network,
            &self.application,
            image,
        )?;
        let record = quil_execution::token_intrinsic::global_commit::consumed_address(
            &self.application,
            &marker,
        )?;
        let (present, _) = self.global_record(client, &record).await?;
        // Any occupied record, including malformed or empty contents, is spent.
        Ok(!present)
    }

    /// Read one GLOBAL record: `(present, blob)`.
    async fn global_record(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        record: &[u8; 32],
    ) -> anyhow::Result<(bool, Vec<u8>)> {
        let mut address = quil_execution::global_schema::GLOBAL_INTRINSIC_ADDRESS.to_vec();
        address.extend_from_slice(record);
        let response = retry_scan_read("a record read", || {
            let mut client = client.clone().max_decoding_message_size(66_560);
            let address = address.clone();
            async move {
                client
                    .get_vertex_data(quil_types::proto::node::GetVertexDataRequest {
                        address,
                        full_data: true,
                    })
                    .await
            }
        })
        .await?
        .into_inner();
        Self::decode_global_record(response)
    }

    /// The delivery record of `(block, seq)` (its escrow delivery record
    /// with `escrow`): `None` when absent, `Some(None)` when it names a
    /// re-placed output, which is delivered from its new block.
    async fn delivery_record(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        escrow: bool,
        block: u64,
        seq: u64,
    ) -> anyhow::Result<Option<Option<quil_execution::token_intrinsic::global_commit::Delivery>>>
    {
        use quil_execution::token_intrinsic::global_commit;
        let address = if escrow {
            global_commit::escrow_delivery_address(&self.application, block, seq)?
        } else {
            global_commit::delivery_address(&self.application, block, seq)?
        };
        let (present, blob) = self.global_record(client, &address).await?;
        if !present || blob.is_empty() {
            return Ok(None);
        }
        global_commit::parse_delivery_record(&blob, escrow)
            .map(Some)
            .map_err(|e| anyhow::anyhow!("delivery record of block {block} seq {seq}: {e}"))
    }

    /// The next delivery sequence of `block` (of its escrows with
    /// `escrow`) on the own node: 0 when it holds no record.
    async fn sequence_record(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        escrow: bool,
        block: u64,
    ) -> anyhow::Result<u64> {
        use quil_execution::token_intrinsic::global_commit;
        let address = if escrow {
            global_commit::escrow_sequence_address(&self.application, block)?
        } else {
            global_commit::block_sequence_address(&self.application, block)?
        };
        let (present, blob) = self.global_record(client, &address).await?;
        if !present || blob.is_empty() {
            return Ok(0);
        }
        global_commit::parse_sequence_record(&blob, escrow)
            .map_err(|e| anyhow::anyhow!("sequence record of block {block}: {e}"))
    }

    /// Step 1 of a listing's check, beside the scan that sends `pages`, to
    /// their end: each listed coin `(address, position, frame)` against
    /// GLOBAL's delivery record of its place. A coin the record names counts
    /// toward its block's holes; one it does not, or a re-placed one,
    /// contradicts GLOBAL; one with no record contradicts it below the own
    /// node's sequence of the block and is unchecked at or above it (the own
    /// node is behind). A failed read makes its block's holes unknown. Each
    /// block's sequence is read once.
    async fn check_listed_coins(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        pages: tokio::sync::mpsc::Receiver<Vec<([u8; 32], u64, u64)>>,
    ) -> ListingTally {
        use futures::StreamExt;
        use quil_execution::token_intrinsic::coin_blocks;
        use std::collections::hash_map::Entry;
        let mut tally = ListingTally::default();
        let mut sequences = std::collections::HashMap::<u64, Result<u64, String>>::new();
        let coins = futures::stream::unfold(pages, |mut pages| async move {
            pages.recv().await.map(|page| (page, pages))
        })
        .flat_map(futures::stream::iter);
        let reads = coins
            .map(|(address, position, frame)| async move {
                let (block, seq) = coin_blocks::locate(position);
                let record = self.delivery_record(client, false, block, seq).await;
                (address, frame, block, seq, record)
            })
            .buffered(LISTING_CHECK_READS);
        let mut reads = std::pin::pin!(reads);
        while let Some((address, frame, block, seq, record)) = reads.next().await {
            match record {
                Err(error) => tally.failed(block, &format!("{error:#}")),
                Ok(Some(Some(delivery)))
                    if delivery.address == address && delivery.source_frame == frame =>
                {
                    tally.held(block, seq)
                }
                Ok(Some(_)) => tally.contradicts += 1,
                Ok(None) => {
                    if let Entry::Vacant(entry) = sequences.entry(block) {
                        let next = self
                            .sequence_record(client, false, block)
                            .await
                            .map_err(|error| format!("{error:#}"));
                        entry.insert(next);
                    }
                    match &sequences[&block] {
                        Err(error) => tally.failed(block, error),
                        Ok(next) if seq >= *next => tally.behind += 1,
                        Ok(_) => tally.contradicts += 1,
                    }
                }
            }
        }
        tally
    }

    /// The escrows GLOBAL committed into `block`, by address, with their
    /// seqs.
    async fn committed_escrows(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        block: u64,
    ) -> anyhow::Result<std::collections::HashMap<[u8; 32], u64>> {
        use futures::StreamExt;
        let next = self.sequence_record(client, true, block).await?;
        let reads: Vec<_> =
            futures::stream::iter((0..next).map(|seq| async move {
                (seq, self.delivery_record(client, true, block, seq).await)
            }))
            .buffered(LISTING_CHECK_READS)
            .collect()
            .await;
        let mut escrows = std::collections::HashMap::new();
        for (seq, record) in reads {
            if let Some(Some(delivery)) = record? {
                escrows.insert(delivery.address, seq);
            }
        }
        Ok(escrows)
    }

    /// Step 1 of a page's escrow listing check. A listed escrow carries no
    /// place, so each is looked up in the blocks its address falls in at
    /// every width up to the placement width. One GLOBAL holds counts
    /// toward its block's holes. One it does not: a contradiction when the
    /// own node holds the escrow's record (its record and delivery commit
    /// together), else unchecked, as invented or committed past the own
    /// node. A failed read makes the blocks it was looked up in unknown.
    async fn check_listed_escrows(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        addresses: &[[u8; 32]],
        check: &mut EscrowListingCheck,
    ) -> anyhow::Result<()> {
        use quil_execution::token_intrinsic::{coin_blocks, global_commit};
        use std::collections::hash_map::Entry;
        if check.width.is_none() {
            let address = global_commit::placement_width_address(&self.application)?;
            let width = match self.global_record(client, &address).await {
                Ok((false, _)) => Ok(coin_blocks::INITIAL_BLOCK_BITS),
                Ok((true, blob)) => global_commit::parse_placement_width_record(&blob)
                    .map_err(|e| format!("placement width record: {e}")),
                Err(error) => Err(format!("{error:#}")),
            };
            check.width = Some(width);
        }
        for address in addresses {
            let first = coin_blocks::block_for_address(coin_blocks::INITIAL_BLOCK_BITS, address)?;
            let width = match check.width.clone().expect("read above") {
                Ok(width) => width,
                Err(error) => {
                    check.tally.failed(first, &error);
                    continue;
                }
            };
            let mut found = None;
            let mut failed = false;
            for bits in coin_blocks::INITIAL_BLOCK_BITS..=width {
                let block = coin_blocks::block_for_address(bits, address)?;
                if let Entry::Vacant(entry) = check.blocks.entry(block) {
                    let escrows = self
                        .committed_escrows(client, block)
                        .await
                        .map_err(|error| format!("{error:#}"));
                    entry.insert(escrows);
                }
                match &check.blocks[&block] {
                    Ok(escrows) => {
                        if let Some(seq) = escrows.get(address) {
                            found = Some((block, *seq));
                            break;
                        }
                    }
                    Err(error) => {
                        check.tally.failed(block, error);
                        failed = true;
                    }
                }
            }
            match (found, failed) {
                (Some((block, seq)), _) => check.tally.held(block, seq),
                (None, true) => {}
                (None, false) => {
                    let record = global_commit::escrow_address(&self.application, address)?;
                    match self.global_record(client, &record).await {
                        Ok((true, blob)) if !blob.is_empty() => check.tally.contradicts += 1,
                        Ok(_) => check.tally.behind += 1,
                        Err(error) => check.tally.failed(first, &format!("{error:#}")),
                    }
                }
            }
        }
        Ok(())
    }

    fn decode_global_record(
        response: quil_types::proto::node::GetVertexDataResponse,
    ) -> anyhow::Result<(bool, Vec<u8>)> {
        let global = quil_execution::global_schema::GLOBAL_INTRINSIC_ADDRESS;
        anyhow::ensure!(
            response.set_type == "vertex"
                && response.phase_type == "adds"
                && response.shard_l2 == global
                && response.shard_l1
                    == quil_hypergraph::addressing::get_bloom_filter_indices(&global, 256, 3)
                && response.entries.is_empty(),
            "global record response has wrong shard, phase or representation"
        );
        let present = response
            .present
            .ok_or_else(|| anyhow::anyhow!("RPC does not report vertex presence"))?;
        anyhow::ensure!(
            present || response.raw_data.is_empty(),
            "absent record response contains data"
        );
        Ok((present, response.raw_data))
    }

    /// Recover and authorize a claim from a content-addressed escrow record.
    /// The supplied global frame is only a preparation hint; consensus checks
    /// its own authenticated anchor and current consumption at admission.
    pub(super) fn prepare_pending_claim(
        &self,
        escrow_address: [u8; 32],
        escrow: &quil_execution::token_intrinsic::escrow::StoredEscrow,
        branch: quil_lattice_ct::confidential::pending_claim::ClaimBranch,
        global_frame: Option<u64>,
        signer: &dyn quil_types::crypto::Signer,
        recipients: &[(&RecipientAddress, u128)],
        fee: u128,
        max_outputs: usize,
    ) -> anyhow::Result<(
        quil_lattice_ct::confidential::pending_claim::PendingClaimStatement,
        [u8; 666],
        quil_lattice_ct::confidential::relation::CompiledAmountRelation,
    )> {
        use quil_lattice_ct::confidential::{
            memo::{create_output, EscrowRecoveryMemo},
            pending_claim::{ClaimBranch, PendingClaimStatement},
            MAX_PRIVATE_COINS,
        };
        anyhow::ensure!(
            !recipients.is_empty() && recipients.len() <= max_outputs.min(MAX_PRIVATE_COINS - 1),
            "claim outputs exceed configured limits"
        );
        anyhow::ensure!(
            recipients
                .iter()
                .all(|(address, _)| address.context() == &self.context),
            "recipient belongs to another network or application"
        );
        anyhow::ensure!(
            self.application == quil_execution::domains::QUIL_TOKEN || fee == 0,
            "custom-token outflow cannot pay a QUIL fee"
        );
        let (expected_address, _) = quil_execution::token_intrinsic::escrow::create_escrow(
            &self.context,
            escrow.frame_number,
            &escrow.output,
            &escrow.policy,
            &escrow.refund_recovery,
        )?;
        anyhow::ensure!(
            expected_address == escrow_address,
            "escrow content address mismatch"
        );
        let authority = match branch {
            ClaimBranch::Recipient => &escrow.policy.recipient,
            // Shards execute the refund at a GLOBAL anchor at least
            // `GLOBAL_ANCHOR_SAFETY_MARGIN` behind the head `global_frame`
            // came from, and skip it until that anchor reaches the deadline.
            // Judge the deadline there, so the wallet proves and submits it
            // only once the shards can admit it.
            ClaimBranch::Refund => escrow
                .policy
                .key_for_branch(
                    branch,
                    global_frame
                        .ok_or_else(|| {
                            anyhow::anyhow!("refund preparation requires a global frame reference")
                        })?
                        .saturating_sub(
                            quil_execution::token_intrinsic::constants::GLOBAL_ANCHOR_SAFETY_MARGIN,
                        ),
                )
                .ok_or_else(|| {
                    anyhow::anyhow!("refund deadline has not been reached at the shards' anchor")
                })?,
        };
        anyhow::ensure!(
            signer.key_type() == quil_types::crypto::KeyType::Falcon512
                && signer.public_key() == authority.as_slice(),
            "signer does not match selected escrow authority"
        );
        let recipient_recovery = EscrowRecoveryMemo {
            owner: escrow.output.owner,
            ciphertext: escrow.output.memo,
        };
        let recovery = match branch {
            ClaimBranch::Recipient => &recipient_recovery,
            ClaimBranch::Refund => &escrow.refund_recovery,
        };
        let opened = self
            .open_escrow(&escrow.output.commitment, recovery)
            .map_err(|e| anyhow::anyhow!("escrow recovery: {e:?}"))?;
        anyhow::ensure!(
            recipients
                .iter()
                .try_fold(fee, |sum, (_, amount)| sum.checked_add(*amount))
                == Some(opened.amount()),
            "escrow amount must equal outputs plus fee"
        );
        let created = recipients
            .iter()
            .map(|(address, amount)| create_output(&self.context, address, *amount))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow::anyhow!("claim output: {e:?}"))?;
        let statement = PendingClaimStatement {
            network: self.network,
            application: self.application,
            escrow_address,
            source: escrow.output.commitment.clone(),
            policy: escrow.policy.clone(),
            branch,
            fee,
            outputs: created.iter().map(|output| output.output.clone()).collect(),
        };
        let canonical = statement
            .context_bytes()
            .map_err(|e| anyhow::anyhow!("claim context: {e:?}"))?;
        let signature: [u8; 666] = signer
            .sign_with_domain(&canonical, &self.context)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid claim signature length"))?;
        anyhow::ensure!(
            quil_crypto::falcon_verify(authority, &signature, &canonical, &self.context),
            "claim signature did not verify"
        );
        let openings: Vec<_> = recipients
            .iter()
            .zip(&created)
            .map(|((_, amount), output)| (*amount, &output.opening))
            .collect();
        let relation = statement
            .private_relation((opened.amount(), opened.opening()), &openings, max_outputs)
            .map_err(|e| anyhow::anyhow!("claim relation: {e:?}"))?;
        Ok((statement, signature, relation))
    }

    /// Prove off the async runtime and verify the finalized public statement.
    /// Source discovery, consensus eligibility and broadcast remain external.
    #[cfg(feature = "native-proof")]
    pub(super) async fn create_pending_claim(
        self: std::sync::Arc<Self>,
        escrow_address: [u8; 32],
        escrow: quil_execution::token_intrinsic::escrow::StoredEscrow,
        branch: quil_lattice_ct::confidential::pending_claim::ClaimBranch,
        global_frame: Option<u64>,
        signer: std::sync::Arc<dyn quil_types::crypto::Signer>,
        recipients: Vec<(RecipientAddress, u128)>,
        fee: u128,
        max_outputs: usize,
        budget: quil_lattice_ct::confidential::relation::backend::native::NativeBudget,
    ) -> anyhow::Result<Vec<u8>> {
        use quil_lattice_ct::confidential::{
            pending_claim::PendingClaim, relation::backend::native,
        };
        let permit = PROVING.acquire().await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let destinations: Vec<_> = recipients
                .iter()
                .map(|(address, amount)| (address, *amount))
                .collect();
            let (statement, signature, relation) = self.prepare_pending_claim(
                escrow_address,
                &escrow,
                branch,
                global_frame,
                signer.as_ref(),
                &destinations,
                fee,
                max_outputs,
            )?;
            let proof = prove_to_verify("claim", &relation, budget)?;
            drop(relation);
            let claim = PendingClaim {
                statement,
                signature,
                proof,
            };
            let bytes = claim
                .encode()
                .map_err(|e| anyhow::anyhow!("claim encoding: {e:?}"))?;
            let public = claim
                .statement
                .public_relation(max_outputs)
                .map_err(|e| anyhow::anyhow!("claim public relation: {e:?}"))?;
            anyhow::ensure!(
                native::verify_owned(public, &claim.proof, budget)
                    .map_err(|e| anyhow::anyhow!("claim verification: {e:?}"))?,
                "generated claim failed public verification"
            );
            Ok(bytes)
        })
        .await?
    }

    /// Fetch a historical authorization for the original mint and check its
    /// exact outputs before constructing the app-side claim. This neither
    /// broadcasts the claim nor establishes independent global finality.
    pub(super) async fn create_mint_claim(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        mint_bytes: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        use quil_execution::token_intrinsic::mint_authorization::{
            claim_from_witness, receipt_address,
        };
        let mint = quil_lattice_ct::confidential::mint::Mint::decode(
            mint_bytes,
            &self.network,
            &self.application,
        )
        .map_err(|e| anyhow::anyhow!("invalid original mint: {e:?}"))?;
        // The saved authorization carries the claimed rewards and the fee in
        // the clear: the amount being claimed needs no decryption.
        if let Ok(reward) = mint.statement.total() {
            super::output::line(mint_amounts_line(
                "Claiming",
                reward,
                mint.statement.fee,
                crate::verbosity::on(),
            ));
        }
        let receipt = receipt_address(&mint.statement)?;
        #[cfg(feature = "native-proof")]
        mint_status::note_consumed(client, &self.application, &receipt).await;
        let response = client
            .clone()
            .max_decoding_message_size(64 * 1024)
            .get_mint_authorization_witness(
                quil_types::proto::node::GetMintAuthorizationWitnessRequest {
                    receipt: receipt.to_vec(),
                },
            )
            .await?
            .into_inner();
        if response.found {
            super::output::detail(format!(
                "Mint claim cites global frame {}.",
                response.cited_frame
            ));
        }
        let claim = claim_from_witness(
            &mint.statement,
            quil_types::store::MintAuthorizationWitnessData {
                found: response.found,
                forest_proof: response.forest_proof,
                cited_frame: response.cited_frame,
                global_root: response.global_root,
            },
        )?;
        claim
            .encode()
            .map_err(|e| anyhow::anyhow!("mint claim encoding: {e:?}"))
    }

    /// Discover one QUIL reward claim through bounded RPC data and verify its
    /// fields against the returned root before signing. The node supplies this
    /// root; consensus admission independently resolves the cited global frame.
    pub(super) async fn reward_claim(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        signer: &dyn quil_types::crypto::Signer,
    ) -> anyhow::Result<(
        u64,
        [u8; 32],
        quil_lattice_ct::confidential::mint::RewardClaim,
    )> {
        anyhow::ensure!(
            self.application == quil_execution::domains::QUIL_TOKEN,
            "reward discovery requires QUIL"
        );
        anyhow::ensure!(
            signer.key_type() == quil_types::crypto::KeyType::Falcon512,
            "reward discovery requires a Falcon signer"
        );
        let public_key: [u8; 897] = signer
            .public_key()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid claimant key length"))?;
        let owner = quil_crypto::poseidon::hash_bytes_to_32(&public_key)?;
        let response = client
            .clone()
            .max_decoding_message_size(64 * 1024)
            .get_prover_reward_witness(quil_types::proto::node::GetProverRewardWitnessRequest {
                domain: self.application.to_vec(),
                owner_prover_address: owner.to_vec(),
            })
            .await?
            .into_inner();
        Self::decode_reward_claim(public_key, response)
    }

    pub(super) fn decode_reward_claim(
        public_key: [u8; 897],
        response: quil_types::proto::node::GetProverRewardWitnessResponse,
    ) -> anyhow::Result<(
        u64,
        [u8; 32],
        quil_lattice_ct::confidential::mint::RewardClaim,
    )> {
        anyhow::ensure!(response.found, "no claimable prover reward found");
        let root: [u8; 32] = response
            .reward_root
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("reward witness lacks a checked root"))?;
        let value = u128::from_le_bytes(
            response
                .value
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid reward amount width"))?,
        );
        let owner = quil_crypto::poseidon::hash_bytes_to_32(&public_key)?;
        quil_execution::token_intrinsic::reward_witness::verify_reward_membership(
            &owner,
            value,
            &root,
            &response.forest_proof,
        )?;
        Ok((
            response.cited_frame,
            root,
            quil_lattice_ct::confidential::mint::RewardClaim {
                owner,
                value,
                public_key,
                forest_proof: response.forest_proof,
            },
        ))
    }

    /// Build a QUIL reward mint from explicit claims and their Falcon signers.
    /// Admission authenticates membership and current balances independently.
    /// Destinations plus fee must exhaust the claimed total; change is explicit.
    pub(super) fn prepare_mint(
        &self,
        cited_frame: u64,
        reward_root: [u8; 32],
        claims: &[quil_lattice_ct::confidential::mint::RewardClaim],
        signers: &[std::sync::Arc<dyn quil_types::crypto::Signer>],
        recipients: &[(RecipientAddress, u128)],
        fee: u128,
        max_claims: usize,
        max_outputs: usize,
    ) -> anyhow::Result<(
        quil_lattice_ct::confidential::mint::MintStatement,
        Vec<[u8; 666]>,
        quil_lattice_ct::confidential::relation::CompiledAmountRelation,
    )> {
        use quil_lattice_ct::confidential::{
            memo::create_output, mint::MintStatement, MAX_PRIVATE_COINS,
        };
        anyhow::ensure!(
            self.application == quil_execution::domains::QUIL_TOKEN,
            "custom-token mint policy is not integrated"
        );
        anyhow::ensure!(
            !claims.is_empty()
                && claims.len() <= max_claims.min(MAX_PRIVATE_COINS)
                && signers.len() == claims.len(),
            "mint claims or signers exceed configured limits"
        );
        anyhow::ensure!(
            !recipients.is_empty() && recipients.len() <= max_outputs.min(MAX_PRIVATE_COINS),
            "mint outputs exceed configured limits"
        );
        anyhow::ensure!(
            recipients.iter().all(|(a, _)| a.context() == &self.context),
            "recipient belongs to a different network or application"
        );
        for (claim, signer) in claims.iter().zip(signers) {
            anyhow::ensure!(
                signer.key_type() == quil_types::crypto::KeyType::Falcon512
                    && signer.public_key() == claim.public_key
                    && quil_crypto::poseidon::hash_bytes_to_32(&claim.public_key)? == claim.owner,
                "reward claimant does not match Falcon signer"
            );
        }
        let mut statement = MintStatement {
            network: self.network,
            application: self.application,
            cited_frame,
            reward_root,
            fee,
            claims: claims.to_vec(),
            outputs: Vec::new(),
        };
        let total = statement
            .total()
            .map_err(|e| anyhow::anyhow!("mint total: {e:?}"))?;
        anyhow::ensure!(
            recipients
                .iter()
                .try_fold(fee, |sum, (_, a)| sum.checked_add(*a))
                == Some(total),
            "reward claims must equal outputs plus fee"
        );
        let created = recipients
            .iter()
            .map(|(a, amount)| create_output(&self.context, a, *amount))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow::anyhow!("mint output: {e:?}"))?;
        statement.outputs = created.iter().map(|o| o.output.clone()).collect();
        let context = statement
            .context_bytes()
            .map_err(|e| anyhow::anyhow!("mint context: {e:?}"))?;
        let signatures = signers
            .iter()
            .zip(claims)
            .map(|(signer, claim)| {
                let signature: [u8; 666] = signer
                    .sign_with_domain(&context, &self.context)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid claimant signature length"))?;
                anyhow::ensure!(
                    quil_crypto::falcon_verify(
                        &claim.public_key,
                        &signature,
                        &context,
                        &self.context
                    ),
                    "claimant signature did not verify"
                );
                Ok(signature)
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let openings: Vec<_> = recipients
            .iter()
            .zip(&created)
            .map(|((_, a), o)| (*a, &o.opening))
            .collect();
        let relation = statement
            .private_relation(&openings, max_claims, max_outputs)
            .map_err(|e| anyhow::anyhow!("mint relation: {e:?}"))?;
        Ok((statement, signatures, relation))
    }

    /// Prove and independently verify a reward mint away from the async runtime.
    /// Claim discovery, authoritative admission and broadcast remain external.
    #[cfg(feature = "native-proof")]
    pub(super) async fn create_mint(
        self: std::sync::Arc<Self>,
        cited_frame: u64,
        reward_root: [u8; 32],
        claims: Vec<quil_lattice_ct::confidential::mint::RewardClaim>,
        signers: Vec<std::sync::Arc<dyn quil_types::crypto::Signer>>,
        recipients: Vec<(RecipientAddress, u128)>,
        fee: u128,
        max_claims: usize,
        max_outputs: usize,
        budget: quil_lattice_ct::confidential::relation::backend::native::NativeBudget,
    ) -> anyhow::Result<Vec<u8>> {
        use quil_lattice_ct::confidential::{mint::Mint, relation::backend::native};
        let permit = PROVING.acquire().await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let (statement, signatures, relation) = self.prepare_mint(
                cited_frame,
                reward_root,
                &claims,
                &signers,
                &recipients,
                fee,
                max_claims,
                max_outputs,
            )?;
            let proof = prove_to_verify("mint", &relation, budget)?;
            drop(relation);
            let mint = Mint {
                statement,
                signatures,
                proof,
            };
            let bytes = mint
                .encode()
                .map_err(|e| anyhow::anyhow!("mint encoding: {e:?}"))?;
            let public = mint
                .statement
                .public_relation(max_claims, max_outputs)
                .map_err(|e| anyhow::anyhow!("public mint relation: {e:?}"))?;
            anyhow::ensure!(
                native::verify_owned(public, &mint.proof, budget)
                    .map_err(|e| anyhow::anyhow!("mint verification: {e:?}"))?,
                "generated mint failed public verification"
            );
            Ok(bytes)
        })
        .await?
    }

    /// Build a custom-token (non-QUIL) issuance under the token's deployed mint
    /// policy. `authority` must be the configured authority for authority- or
    /// signature-policy tokens; `None` builds a permissionless statement for a
    /// free payment policy. Admission decides against the deployed configuration.
    #[cfg(feature = "native-proof")]
    pub(super) fn prepare_custom_mint(
        &self,
        authority: Option<&std::sync::Arc<dyn quil_types::crypto::Signer>>,
        recipients: &[(RecipientAddress, u128)],
        entitlement_proof: Vec<u8>,
        max_outputs: usize,
    ) -> anyhow::Result<(
        quil_lattice_ct::confidential::custom_mint::CustomMintStatement,
        Vec<u8>,
        quil_lattice_ct::confidential::relation::CompiledAmountRelation,
    )> {
        use quil_lattice_ct::confidential::{
            custom_mint::CustomMintStatement, memo::create_output, MAX_PRIVATE_COINS,
        };
        use rand::RngCore;
        anyhow::ensure!(
            self.application != quil_execution::domains::QUIL_TOKEN,
            "QUIL issuance uses the reward mint"
        );
        // Mint authorities are post-quantum only, so a classical key cannot
        // sign a mint the network would admit; say so before proving it.
        if let Some(authority) = authority {
            anyhow::ensure!(
                quil_execution::token_intrinsic::signature::is_post_quantum_authority(
                    authority.key_type() as u32
                ),
                "mint authority keys must be post-quantum (Falcon-512)"
            );
        }
        anyhow::ensure!(
            !recipients.is_empty() && recipients.len() <= max_outputs.min(MAX_PRIVATE_COINS),
            "mint outputs exceed configured limits"
        );
        anyhow::ensure!(
            recipients.iter().all(|(a, _)| a.context() == &self.context),
            "recipient belongs to a different network or application"
        );
        let amount = recipients
            .iter()
            .try_fold(0u128, |sum, (_, a)| sum.checked_add(*a))
            .ok_or_else(|| anyhow::anyhow!("mint total overflows"))?;
        anyhow::ensure!(
            amount > 0 && recipients.iter().all(|(_, a)| *a > 0),
            "mint amounts must be positive"
        );
        let mut nonce = [0u8; 32];
        rand::rngs::OsRng.try_fill_bytes(&mut nonce)?;
        let (authority_key_type, authority_public_key) = match authority {
            Some(signer) => (signer.key_type() as u32, signer.public_key().to_vec()),
            None => (0, Vec::new()),
        };
        let created = recipients
            .iter()
            .map(|(a, amount)| create_output(&self.context, a, *amount))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow::anyhow!("mint output: {e:?}"))?;
        let statement = CustomMintStatement {
            network: self.network,
            application: self.application,
            authority_key_type,
            authority_public_key,
            nonce,
            amount,
            entitlement_proof,
            outputs: created.iter().map(|o| o.output.clone()).collect(),
        };
        let context = statement
            .context_bytes()
            .map_err(|e| anyhow::anyhow!("mint context: {e:?}"))?;
        let signature = match authority {
            Some(signer) => {
                let signature = signer.sign_with_domain(&context, &self.context)?;
                quil_execution::token_intrinsic::custom_mint::verify_authority_signature(
                    authority_key_type,
                    &statement.authority_public_key,
                    &context,
                    &self.context,
                    &signature,
                )
                .map_err(|e| anyhow::anyhow!("authority signature did not verify: {e}"))?;
                signature
            }
            None => Vec::new(),
        };
        let openings: Vec<_> = recipients
            .iter()
            .zip(&created)
            .map(|((_, a), o)| (*a, &o.opening))
            .collect();
        let relation = statement
            .private_relation(&openings, max_outputs)
            .map_err(|e| anyhow::anyhow!("mint relation: {e:?}"))?;
        Ok((statement, signature, relation))
    }

    /// Prove and independently verify a custom-token mint away from the async
    /// runtime. Policy lookup, authoritative admission and broadcast remain external.
    #[cfg(feature = "native-proof")]
    pub(super) async fn create_custom_mint(
        self: std::sync::Arc<Self>,
        authority: Option<std::sync::Arc<dyn quil_types::crypto::Signer>>,
        recipients: Vec<(RecipientAddress, u128)>,
        entitlement_proof: Vec<u8>,
        max_outputs: usize,
        budget: quil_lattice_ct::confidential::relation::backend::native::NativeBudget,
    ) -> anyhow::Result<Vec<u8>> {
        use quil_lattice_ct::confidential::{custom_mint::CustomMint, relation::backend::native};
        let permit = PROVING.acquire().await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let (statement, signature, relation) = self.prepare_custom_mint(
                authority.as_ref(),
                &recipients,
                entitlement_proof,
                max_outputs,
            )?;
            let proof = prove_to_verify("custom mint", &relation, budget)?;
            drop(relation);
            let mint = CustomMint {
                statement,
                signature,
                proof,
            };
            let bytes = mint
                .encode()
                .map_err(|e| anyhow::anyhow!("custom mint encoding: {e:?}"))?;
            let public = mint
                .statement
                .public_relation(max_outputs)
                .map_err(|e| anyhow::anyhow!("public custom mint relation: {e:?}"))?;
            anyhow::ensure!(
                native::verify_owned(public, &mint.proof, budget)
                    .map_err(|e| anyhow::anyhow!("custom mint verification: {e:?}"))?,
                "generated custom mint failed public verification"
            );
            Ok(bytes)
        })
        .await?
    }

    /// Construct and sign a shield from an explicitly selected transparent
    /// source. Admission must independently authenticate its value and owner.
    /// No implicit change output is created: destinations plus fee must match.
    pub(super) fn prepare_shield(
        &self,
        source: [u8; 32],
        amount: u128,
        signer: &dyn quil_types::crypto::Signer,
        recipients: &[(RecipientAddress, u128)],
        fee: u128,
        max_outputs: usize,
    ) -> anyhow::Result<(
        quil_lattice_ct::confidential::shield::ShieldStatement,
        [u8; 114],
        quil_lattice_ct::confidential::relation::CompiledAmountRelation,
    )> {
        use quil_lattice_ct::confidential::{
            memo::create_output, shield::ShieldStatement, MAX_PRIVATE_COINS,
        };
        anyhow::ensure!(
            signer.key_type() == quil_types::crypto::KeyType::Ed448,
            "transparent source requires an Ed448 owner"
        );
        let public = signer
            .public_key()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid source owner public key length"))?;
        anyhow::ensure!(
            !recipients.is_empty() && recipients.len() <= max_outputs.min(MAX_PRIVATE_COINS),
            "shield outputs exceed configured limits"
        );
        anyhow::ensure!(
            recipients.iter().all(|(a, _)| a.context() == &self.context),
            "recipient belongs to a different network or application"
        );
        // A single public source cannot fund a sum above u128::MAX.
        let total = recipients
            .iter()
            .try_fold(fee, |sum, (_, a)| sum.checked_add(*a));
        anyhow::ensure!(total == Some(amount), "source must equal outputs plus fee");
        let created = recipients
            .iter()
            .map(|(a, amount)| create_output(&self.context, a, *amount))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow::anyhow!("shield output: {e:?}"))?;
        let statement = ShieldStatement {
            network: self.network,
            application: self.application,
            transparent_address: source,
            owner_public_key: public,
            amount,
            fee,
            outputs: created.iter().map(|o| o.output.clone()).collect(),
        };
        let context = statement
            .context_bytes()
            .map_err(|e| anyhow::anyhow!("shield context: {e:?}"))?;
        let signature: [u8; 114] = signer
            .sign(&context)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid source owner signature length"))?;
        anyhow::ensure!(
            quil_crypto::ed448_verify(&public, &context, &signature),
            "source owner signature did not verify"
        );
        let openings: Vec<_> = recipients
            .iter()
            .zip(&created)
            .map(|((_, a), o)| (*a, &o.opening))
            .collect();
        let relation = statement
            .private_relation(&openings, max_outputs)
            .map_err(|e| anyhow::anyhow!("shield relation: {e:?}"))?;
        Ok((statement, signature, relation))
    }

    /// Prove off the async runtime and independently verify the public statement.
    /// Returns bounded wire bytes; source admission and broadcast are external.
    #[cfg(feature = "native-proof")]
    pub(super) async fn create_shield(
        self: std::sync::Arc<Self>,
        source: [u8; 32],
        amount: u128,
        signer: std::sync::Arc<dyn quil_types::crypto::Signer>,
        recipients: Vec<(RecipientAddress, u128)>,
        fee: u128,
        max_outputs: usize,
        budget: quil_lattice_ct::confidential::relation::backend::native::NativeBudget,
    ) -> anyhow::Result<Vec<u8>> {
        use quil_lattice_ct::confidential::{relation::backend::native, shield::Shield};
        let permit = PROVING.acquire().await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let (statement, signature, relation) = self.prepare_shield(
                source,
                amount,
                signer.as_ref(),
                &recipients,
                fee,
                max_outputs,
            )?;
            let proof = prove_to_verify("shield", &relation, budget)?;
            drop(relation);
            let shield = Shield {
                statement,
                signature,
                proof,
            };
            let bytes = shield
                .encode()
                .map_err(|e| anyhow::anyhow!("shield encoding: {e:?}"))?;
            let public = shield
                .statement
                .public_relation(max_outputs)
                .map_err(|e| anyhow::anyhow!("public shield relation: {e:?}"))?;
            anyhow::ensure!(
                native::verify_owned(public, &shield.proof, budget)
                    .map_err(|e| anyhow::anyhow!("shield verification: {e:?}"))?,
                "generated shield failed public verification"
            );
            Ok(bytes)
        })
        .await?
    }

    /// A batch shield's statement, the owner's signature over it and the
    /// private relation: many legacy coins of one owner, one proof over their
    /// total. `sources` must ascend by address.
    pub(super) fn prepare_batch_shield(
        &self,
        sources: Vec<quil_lattice_ct::confidential::shield::ShieldSource>,
        signer: &dyn quil_types::crypto::Signer,
        recipients: &[(RecipientAddress, u128)],
        fee: u128,
        max_outputs: usize,
    ) -> anyhow::Result<(
        quil_lattice_ct::confidential::shield::BatchShieldStatement,
        [u8; 114],
        quil_lattice_ct::confidential::relation::CompiledAmountRelation,
    )> {
        use quil_lattice_ct::confidential::{
            memo::create_output, shield::BatchShieldStatement, MAX_PRIVATE_COINS,
        };
        anyhow::ensure!(
            signer.key_type() == quil_types::crypto::KeyType::Ed448,
            "transparent sources require an Ed448 owner"
        );
        let public = signer
            .public_key()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid source owner public key length"))?;
        anyhow::ensure!(
            !recipients.is_empty() && recipients.len() <= max_outputs.min(MAX_PRIVATE_COINS),
            "shield outputs exceed configured limits"
        );
        anyhow::ensure!(
            recipients.iter().all(|(a, _)| a.context() == &self.context),
            "recipient belongs to a different network or application"
        );
        let total = sources
            .iter()
            .try_fold(0u128, |sum, source| sum.checked_add(source.amount))
            .ok_or_else(|| anyhow::anyhow!("legacy sources overflow u128"))?;
        let spent = recipients
            .iter()
            .try_fold(fee, |sum, (_, a)| sum.checked_add(*a));
        anyhow::ensure!(spent == Some(total), "sources must equal outputs plus fee");
        let created = recipients
            .iter()
            .map(|(a, amount)| create_output(&self.context, a, *amount))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow::anyhow!("shield output: {e:?}"))?;
        let statement = BatchShieldStatement {
            network: self.network,
            application: self.application,
            owner_public_key: public,
            sources,
            fee,
            outputs: created.iter().map(|o| o.output.clone()).collect(),
        };
        let context = statement
            .context_bytes()
            .map_err(|e| anyhow::anyhow!("batch shield context: {e:?}"))?;
        let signature: [u8; 114] = signer
            .sign(&context)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid source owner signature length"))?;
        anyhow::ensure!(
            quil_crypto::ed448_verify(&public, &context, &signature),
            "source owner signature did not verify"
        );
        let openings: Vec<_> = recipients
            .iter()
            .zip(&created)
            .map(|((_, a), o)| (*a, &o.opening))
            .collect();
        let relation = statement
            .private_relation(&openings, max_outputs)
            .map_err(|e| anyhow::anyhow!("batch shield relation: {e:?}"))?;
        Ok((statement, signature, relation))
    }

    /// [`Self::create_shield`] for a batch: prove off the async runtime and
    /// verify the public statement before returning wire bytes.
    #[cfg(feature = "native-proof")]
    pub(super) async fn create_batch_shield(
        self: std::sync::Arc<Self>,
        sources: Vec<quil_lattice_ct::confidential::shield::ShieldSource>,
        signer: std::sync::Arc<dyn quil_types::crypto::Signer>,
        recipients: Vec<(RecipientAddress, u128)>,
        fee: u128,
        max_outputs: usize,
        budget: quil_lattice_ct::confidential::relation::backend::native::NativeBudget,
    ) -> anyhow::Result<Vec<u8>> {
        use quil_lattice_ct::confidential::{relation::backend::native, shield::BatchShield};
        let permit = PROVING.acquire().await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let (statement, signature, relation) =
                self.prepare_batch_shield(sources, signer.as_ref(), &recipients, fee, max_outputs)?;
            let proof = prove_to_verify("batch shield", &relation, budget)?;
            drop(relation);
            let shield = BatchShield {
                statement,
                signature,
                proof,
            };
            let bytes = shield
                .encode()
                .map_err(|e| anyhow::anyhow!("batch shield encoding: {e:?}"))?;
            let public = shield
                .statement
                .public_relation(max_outputs)
                .map_err(|e| anyhow::anyhow!("public batch shield relation: {e:?}"))?;
            anyhow::ensure!(
                native::verify_owned(public, &shield.proof, budget)
                    .map_err(|e| anyhow::anyhow!("batch shield verification: {e:?}"))?,
                "generated batch shield failed public verification"
            );
            Ok(bytes)
        })
        .await?
    }

    /// Build through authenticated RPC paths, prepare and prove off the async runtime,
    /// and verify from the finalized public statement before returning wire bytes.
    /// The caller still needs network admission; this does not broadcast.
    #[cfg(feature = "native-proof")]
    pub(super) async fn create_transfer(
        self: std::sync::Arc<Self>,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        coins: Vec<([u8; 32], Output)>,
        recipients: Vec<(RecipientAddress, u128)>,
        fee: u128,
        limits: quil_lattice_ct::confidential::transfer::CompileLimits,
        budget: quil_lattice_ct::confidential::relation::backend::native::NativeBudget,
    ) -> anyhow::Result<Vec<u8>> {
        // Native calls serialize internally, but waiting after compilation would
        // let concurrent requests retain multiple large private relations. Hold
        // this permit through the worker, even if its async caller is cancelled.
        let permit = PROVING.acquire().await?;
        let selected: Vec<_> = coins
            .iter()
            .map(|(address, output)| (*address, output))
            .collect();
        let (root, paths) = self.witnesses(client, &selected).await?;
        drop(selected);
        let spend = Spend { coins, root, paths };
        self.prove_transfer(permit, spend, recipients, fee, limits, budget)
            .await
    }

    /// [`Self::create_transfer`]'s proving half, for coins whose witnesses
    /// the caller already holds: prepare, prove and verify off the async
    /// runtime while holding `permit`.
    #[cfg(feature = "native-proof")]
    async fn prove_transfer(
        self: std::sync::Arc<Self>,
        permit: tokio::sync::SemaphorePermit<'static>,
        spend: Spend,
        recipients: Vec<(RecipientAddress, u128)>,
        fee: u128,
        limits: quil_lattice_ct::confidential::transfer::CompileLimits,
        budget: quil_lattice_ct::confidential::relation::backend::native::NativeBudget,
    ) -> anyhow::Result<Vec<u8>> {
        use quil_lattice_ct::confidential::{relation::backend::native, transfer::Transfer};
        let Spend { coins, root, paths } = spend;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let selected: Vec<_> = coins
                .iter()
                .map(|(address, output)| (*address, output))
                .collect();
            let destinations: Vec<_> = recipients
                .iter()
                .map(|(address, amount)| (address, *amount))
                .collect();
            #[cfg(test)]
            let phase = std::time::Instant::now();
            let (statement, relation) =
                self.prepare_transfer(&selected, &root, &paths, &destinations, fee, limits)?;
            #[cfg(test)]
            eprintln!(
                "wallet_transfer_phase phase=private_relation seconds={:.6}",
                phase.elapsed().as_secs_f64()
            );
            #[cfg(test)]
            let phase = std::time::Instant::now();
            let proof = prove_to_verify("transfer", &relation, budget)?;
            #[cfg(test)]
            eprintln!(
                "wallet_transfer_phase phase=native_prove_including_submission seconds={:.6}",
                phase.elapsed().as_secs_f64()
            );
            // Free the private compiler witness before allocating public verification state.
            drop(relation);
            let transfer = Transfer { statement, proof };
            let bytes = transfer
                .encode()
                .map_err(|e| anyhow::anyhow!("transfer encoding: {e:?}"))?;
            #[cfg(test)]
            let phase = std::time::Instant::now();
            let public = transfer
                .statement
                .public_relation(limits)
                .map_err(|e| anyhow::anyhow!("public transfer relation: {e:?}"))?;
            #[cfg(test)]
            eprintln!(
                "wallet_transfer_phase phase=public_relation seconds={:.6}",
                phase.elapsed().as_secs_f64()
            );
            #[cfg(test)]
            let phase = std::time::Instant::now();
            let valid = native::verify_owned(public, &transfer.proof, budget)
                .map_err(|e| anyhow::anyhow!("transfer verification: {e:?}"))?;
            #[cfg(test)]
            eprintln!(
                "wallet_transfer_phase phase=native_verify_including_submission seconds={:.6}",
                phase.elapsed().as_secs_f64()
            );
            anyhow::ensure!(valid, "generated transfer failed public verification");
            Ok(bytes)
        })
        .await?
    }

    /// Recover selected notes and construct the finalized statement and private
    /// relation. Root retention, spent images and fee policy remain admission
    /// decisions; callers must obtain paths through the authenticated witness API.
    pub(super) fn prepare_transfer(
        &self,
        coins: &[([u8; 32], &Output)],
        root: &quil_lattice_ct::confidential::coin_tree::RootRecord,
        paths: &[quil_lattice_ct::confidential::coin_tree::AuthPath],
        recipients: &[(&RecipientAddress, u128)],
        fee: u128,
        limits: quil_lattice_ct::confidential::transfer::CompileLimits,
    ) -> anyhow::Result<(
        quil_lattice_ct::confidential::transfer::TransferStatement,
        quil_lattice_ct::confidential::relation::CompiledAmountRelation,
    )> {
        self.prepare_funding(coins, root, paths, recipients, fee, limits, None, None)
            .map(|(statement, relation, _)| (statement, relation))
    }

    /// Reuse transfer ownership/membership and conservation, with one escrow
    /// output followed by change. Bind policy and both recovery records before
    /// proving; the escrow output must never become an ordinary stored coin.
    pub(super) fn prepare_pending_create(
        &self,
        coins: &[([u8; 32], &Output)],
        root: &quil_lattice_ct::confidential::coin_tree::RootRecord,
        paths: &[quil_lattice_ct::confidential::coin_tree::AuthPath],
        escrow: &EscrowDestination,
        change: &[(&RecipientAddress, u128)],
        fee: u128,
        limits: quil_lattice_ct::confidential::transfer::CompileLimits,
    ) -> anyhow::Result<(
        quil_lattice_ct::confidential::pending_create::PendingCreateStatement,
        quil_lattice_ct::confidential::relation::CompiledAmountRelation,
    )> {
        anyhow::ensure!(
            escrow.refund.context() == &self.context,
            "refund address belongs to another network or application"
        );
        anyhow::ensure!(
            self.application == quil_execution::domains::QUIL_TOKEN || fee == 0,
            "custom-token outflow cannot pay a QUIL fee"
        );
        anyhow::ensure!(
            change.len()
                < limits
                    .max_outputs
                    .min(quil_lattice_ct::confidential::MAX_PRIVATE_COINS),
            "pending outputs exceed configured limits"
        );
        let mut recipients = Vec::with_capacity(change.len().saturating_add(1));
        recipients.push((&escrow.recipient, escrow.amount));
        recipients.extend_from_slice(change);
        let (funding, relation, recovery) = self.prepare_funding(
            coins,
            root,
            paths,
            &recipients,
            fee,
            limits,
            Some(&escrow.refund),
            None,
        )?;
        let statement = quil_lattice_ct::confidential::pending_create::PendingCreateStatement {
            funding,
            policy: escrow.policy.clone(),
            refund_recovery: recovery.ok_or_else(|| anyhow::anyhow!("missing refund recovery"))?,
        };
        let context = statement
            .context_bytes()
            .map_err(|e| anyhow::anyhow!("pending funding context: {e:?}"))?;
        Ok((statement, relation.with_transaction_context(&context)))
    }

    #[cfg(feature = "native-proof")]
    pub(super) async fn create_pending(
        self: std::sync::Arc<Self>,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        coins: Vec<([u8; 32], Output)>,
        escrow: EscrowDestination,
        change: Vec<(RecipientAddress, u128)>,
        fee: u128,
        limits: quil_lattice_ct::confidential::transfer::CompileLimits,
        budget: quil_lattice_ct::confidential::relation::backend::native::NativeBudget,
    ) -> anyhow::Result<Vec<u8>> {
        use quil_lattice_ct::confidential::{
            pending_create::PendingCreate, relation::backend::native,
        };
        let permit = PROVING.acquire().await?;
        let selected: Vec<_> = coins
            .iter()
            .map(|(address, output)| (*address, output))
            .collect();
        let (root, paths) = self.witnesses(client, &selected).await?;
        drop(selected);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let selected: Vec<_> = coins
                .iter()
                .map(|(address, output)| (*address, output))
                .collect();
            let change: Vec<_> = change
                .iter()
                .map(|(address, amount)| (address, *amount))
                .collect();
            let (statement, relation) = self
                .prepare_pending_create(&selected, &root, &paths, &escrow, &change, fee, limits)?;
            let proof = prove_to_verify("pending funding", &relation, budget)?;
            drop(relation);
            let tx = PendingCreate { statement, proof };
            let bytes = tx
                .encode()
                .map_err(|e| anyhow::anyhow!("pending funding encoding: {e:?}"))?;
            let public = tx
                .statement
                .public_relation(limits)
                .map_err(|e| anyhow::anyhow!("pending funding public relation: {e:?}"))?;
            anyhow::ensure!(
                native::verify_owned(public, &tx.proof, budget)
                    .map_err(|e| anyhow::anyhow!("pending funding verification: {e:?}"))?,
                "generated pending funding failed public verification"
            );
            Ok(bytes)
        })
        .await?
    }

    /// Spend selected QUIL coins into a cross-domain settlement: the public
    /// outflow is this operation's fee plus `settlement`, which only
    /// `destination` may consume, once, in the bundle `binding` names — the
    /// bundle's own SHA3, or the claimant key that names one later.
    /// Change (possibly zero) returns to this wallet.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn prepare_settlement(
        &self,
        coins: &[([u8; 32], &Output)],
        root: &quil_lattice_ct::confidential::coin_tree::RootRecord,
        paths: &[quil_lattice_ct::confidential::coin_tree::AuthPath],
        change: u128,
        fee: u128,
        settlement: u128,
        destination: [u8; 32],
        binding: &SettlementBinding,
        payment: Option<(RecipientAddress, [u8; 32], u128)>,
        limits: quil_lattice_ct::confidential::transfer::CompileLimits,
    ) -> anyhow::Result<(
        quil_lattice_ct::confidential::settlement::SettlementStatement,
        quil_lattice_ct::confidential::relation::CompiledAmountRelation,
    )> {
        anyhow::ensure!(
            self.application == quil_execution::domains::QUIL_TOKEN,
            "settlements spend QUIL"
        );
        let outflow = fee
            .checked_add(settlement)
            .ok_or_else(|| anyhow::anyhow!("settlement exceeds the token amount range"))?;
        let own = self.address().clone();
        let mut recipients: Vec<(&RecipientAddress, u128)> = Vec::with_capacity(2);
        if let Some((payee, _, value)) = &payment {
            recipients.push((payee, *value));
        }
        recipients.push((&own, change));
        let (funding, relation, _) = self.prepare_funding(
            coins,
            root,
            paths,
            &recipients,
            outflow,
            limits,
            None,
            payment.as_ref().map(|(_, nonce, _)| *nonce),
        )?;
        let statement = quil_lattice_ct::confidential::settlement::SettlementStatement {
            funding,
            fee,
            settlement,
            destination,
            context: binding.context(),
            claimant: binding.claimant(),
            payment: payment.map(|(payee, nonce, value)| {
                quil_lattice_ct::confidential::settlement::Payment {
                    payee,
                    nonce,
                    value,
                }
            }),
        };
        statement
            .check_payment()
            .map_err(|e| anyhow::anyhow!("payment coin: {e:?}"))?;
        let bound = statement
            .context_bytes()
            .map_err(|e| anyhow::anyhow!("settlement context: {e:?}"))?;
        Ok((statement, relation.with_transaction_context(&bound)))
    }

    #[cfg(feature = "native-proof")]
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn create_settlement(
        self: std::sync::Arc<Self>,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        coins: Vec<([u8; 32], Output)>,
        change: u128,
        fee: u128,
        settlement: u128,
        destination: [u8; 32],
        binding: SettlementBinding,
        payment: Option<(RecipientAddress, [u8; 32], u128)>,
        limits: quil_lattice_ct::confidential::transfer::CompileLimits,
        budget: quil_lattice_ct::confidential::relation::backend::native::NativeBudget,
    ) -> anyhow::Result<Vec<u8>> {
        use quil_lattice_ct::confidential::{relation::backend::native, settlement::Settlement};
        let permit = PROVING.acquire().await?;
        let selected: Vec<_> = coins
            .iter()
            .map(|(address, output)| (*address, output))
            .collect();
        let (root, paths) = self.witnesses(client, &selected).await?;
        drop(selected);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let selected: Vec<_> = coins
                .iter()
                .map(|(address, output)| (*address, output))
                .collect();
            let (statement, relation) = self.prepare_settlement(
                &selected,
                &root,
                &paths,
                change,
                fee,
                settlement,
                destination,
                &binding,
                payment,
                limits,
            )?;
            let proof = prove_to_verify("settlement", &relation, budget)?;
            drop(relation);
            let tx = Settlement { statement, proof };
            let bytes = tx
                .encode()
                .map_err(|e| anyhow::anyhow!("settlement encoding: {e:?}"))?;
            let public = tx
                .statement
                .public_relation(limits)
                .map_err(|e| anyhow::anyhow!("settlement public relation: {e:?}"))?;
            anyhow::ensure!(
                native::verify_owned(public, &tx.proof, budget)
                    .map_err(|e| anyhow::anyhow!("settlement verification: {e:?}"))?,
                "generated settlement failed public verification"
            );
            Ok(bytes)
        })
        .await?
    }

    fn prepare_funding(
        &self,
        coins: &[([u8; 32], &Output)],
        root: &quil_lattice_ct::confidential::coin_tree::RootRecord,
        paths: &[quil_lattice_ct::confidential::coin_tree::AuthPath],
        recipients: &[(&RecipientAddress, u128)],
        fee: u128,
        limits: quil_lattice_ct::confidential::transfer::CompileLimits,
        escrow_refund: Option<&RecipientAddress>,
        payment_nonce: Option<[u8; 32]>,
    ) -> anyhow::Result<(
        quil_lattice_ct::confidential::transfer::TransferStatement,
        quil_lattice_ct::confidential::relation::CompiledAmountRelation,
        Option<quil_lattice_ct::confidential::memo::EscrowRecoveryMemo>,
    )> {
        use quil_lattice_ct::confidential::{
            memo::create_output,
            relation::membership::{InputPath, MembershipKey, MAX_DEPTH},
            transfer::TransferStatement,
            MAX_PRIVATE_COINS,
        };
        anyhow::ensure!(root.context == self.context, "root context mismatch");
        anyhow::ensure!(
            !coins.is_empty()
                && coins.len() <= limits.max_inputs
                && coins.len() <= MAX_PRIVATE_COINS
                && paths.len() == coins.len()
                && !recipients.is_empty()
                && recipients.len() <= limits.max_outputs
                && recipients.len() <= MAX_PRIVATE_COINS
                && root.depth > 0
                && usize::from(root.depth) <= limits.max_depth.min(MAX_DEPTH),
            "transfer dimensions exceed configured limits"
        );
        anyhow::ensure!(
            coins
                .iter()
                .map(|(address, _)| address)
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == coins.len(),
            "duplicate selected coins"
        );
        anyhow::ensure!(
            recipients
                .iter()
                .all(|(address, _)| address.context() == &self.context),
            "recipient belongs to a different network or application"
        );
        // Each memo authenticates both the commitment and recipient owner before
        // returning the secret witness. No sender-supplied spend secret is used.
        let opened = coins
            .iter()
            .map(|(_, output)| self.open(output))
            .collect::<anyhow::Result<Vec<_>>>()?;
        // Totals may exceed u128 even though each individual amount cannot.
        // The bounded number of notes fits in two u128 limbs. Clear aggregate
        // amounts on drop instead of allocating secret BigUint temporaries.
        fn total(amounts: impl Iterator<Item = u128>) -> Zeroizing<[u128; 2]> {
            let mut sum = Zeroizing::new([0u128; 2]);
            for amount in amounts {
                let (low, carry) = sum[0].overflowing_add(amount);
                sum[0] = low;
                sum[1] += u128::from(carry);
            }
            sum
        }
        let input_total = total(opened.iter().map(|coin| coin.amount));
        let output_total = total(
            recipients
                .iter()
                .map(|(_, amount)| *amount)
                .chain(std::iter::once(fee)),
        );
        anyhow::ensure!(
            input_total == output_total,
            "inputs must equal outputs plus fee"
        );
        let key = MembershipKey::derive(&self.context);
        let images = opened
            .iter()
            .map(|coin| {
                key.key_image(&coin.secrets.owner)
                    .identity_bytes()
                    .map_err(|e| anyhow::anyhow!("input image: {e:?}"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        #[cfg(feature = "native-proof")]
        self.note_inputs(
            coins
                .iter()
                .zip(&images)
                .map(|((address, _), image)| {
                    quil_execution::token_intrinsic::spent::marker_address(
                        &self.network,
                        &self.application,
                        image,
                    )
                    .map(|marker| (marker, *address))
                })
                .collect::<Result<Vec<_>, _>>()?,
        );
        let mut refund_recovery = None;
        let created = recipients
            .iter()
            .enumerate()
            .map(|(index, (address, amount))| {
                if let Some(refund) = escrow_refund.filter(|_| index == 0) {
                    use quil_lattice_ct::confidential::memo::{
                        create_escrow_recovery, CreatedOutput,
                    };
                    let escrow = create_escrow_recovery(&self.context, address, refund, *amount)
                        .map_err(|e| anyhow::anyhow!("escrow recovery creation: {e:?}"))?;
                    refund_recovery = Some(escrow.refund);
                    return Ok(CreatedOutput {
                        opening: escrow.opening,
                        output: Output {
                            commitment: escrow.commitment,
                            owner: escrow.recipient.owner,
                            memo: escrow.recipient.ciphertext,
                        },
                    });
                }
                if let Some(nonce) = payment_nonce.filter(|_| index == 0) {
                    // A public payment coin: its nonce is published with the
                    // settlement so the payee's coin can be checked by anyone.
                    return quil_lattice_ct::confidential::memo::create_output_with_nonce(
                        &self.context,
                        address,
                        *amount,
                        &nonce,
                    )
                    .map_err(|e| anyhow::anyhow!("payment output: {e:?}"));
                }
                create_output(&self.context, address, *amount)
                    .map_err(|e| anyhow::anyhow!("recipient output: {e:?}"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let statement = TransferStatement {
            network: self.network,
            application: self.application,
            depth: root.depth,
            root: root.root.clone(),
            images,
            outputs: created.iter().map(|coin| coin.output.clone()).collect(),
            fee,
        };
        let input_witness: Vec<_> = opened
            .iter()
            .zip(coins)
            .map(|(coin, (_, output))| (coin.amount, &coin.secrets.opening, &output.commitment))
            .collect();
        let output_witness: Vec<_> = recipients
            .iter()
            .zip(&created)
            .map(|((_, amount), coin)| (*amount, &coin.opening))
            .collect();
        let input_paths: Vec<_> = opened
            .iter()
            .zip(paths)
            .map(|(coin, path)| InputPath {
                owner: &coin.secrets.owner,
                siblings: &path.siblings,
                right: &path.right,
            })
            .collect();
        let relation = statement
            .private_relation(&input_witness, &output_witness, &input_paths, limits)
            .map_err(|e| anyhow::anyhow!("transfer witness: {e:?}"))?;
        Ok((statement, relation, refund_recovery))
    }

    /// The scan's next page, each coin with the position and creation frame
    /// a private witness rebuild places it by.
    async fn scan_next_records(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        scan: &mut CoinScan,
    ) -> anyhow::Result<Vec<ScannedCoin>> {
        let response = self.list_coins_page(client, scan).await?;
        self.decode_scan_records(scan, response)
    }

    async fn list_coins_page(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        scan: &CoinScan,
    ) -> anyhow::Result<quil_types::proto::node::ListCoinsResponse> {
        anyhow::ensure!(
            !scan.finished && scan.remaining_pages > 0,
            "scan ended or reached its --max-pages cap"
        );
        let response = retry_scan_read("a page", || {
            let mut client = client
                .clone()
                .max_decoding_message_size(quil_types::store::scan_page_bytes(SCAN_PAGE_ENTRIES));
            let request = quil_types::proto::node::ListCoinsRequest {
                domain: self.application.to_vec(),
                snapshot_id: scan.snapshot_id.map(|id| id.to_vec()).unwrap_or_default(),
                after: scan.after.map(|id| id.to_vec()).unwrap_or_default(),
                max_coins: SCAN_PAGE_ENTRIES as u32,
            };
            async move { client.list_coins(request).await }
        })
        .await?;
        Ok(response.into_inner())
    }

    /// The page's coins this wallet owns, and the addresses of those whose
    /// memo opens for it but does not match the coin's commitment or owner.
    /// A sender chooses a memo's content and no verifier can open it, so such
    /// a coin is skipped, never spent, and does not stop the scan.
    fn recover_page(
        &self,
        page: Vec<([u8; 32], Output)>,
    ) -> anyhow::Result<(Vec<OwnedCoin>, Vec<[u8; 32]>)> {
        use quil_lattice_ct::confidential::relation::membership::MembershipKey;
        // A page holding no coin needs no key.
        if page.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let keys = self.opening_keys();
        let key: &MembershipKey = keys.membership();
        let mut owned = Vec::new();
        let mut mismatched = Vec::new();
        for (address, output) in page {
            let opened = match self.open_memo(&output) {
                Ok(opened) => opened,
                Err(MemoError::Authentication) => continue,
                Err(MemoError::InconsistentOutput) => {
                    mismatched.push(address);
                    continue;
                }
                Err(error) => anyhow::bail!("coin recovery: {error:?}"),
            };
            let image = key
                .key_image(&opened.secrets.owner)
                .identity_bytes()
                .map_err(|e| anyhow::anyhow!("coin image: {e:?}"))?;
            owned.push(OwnedCoin {
                address,
                output,
                amount: Zeroizing::new(opened.amount),
                image,
            });
        }
        Ok((owned, mismatched))
    }

    /// Complete bounded scan. Errors discard partial results. The RPC provider
    /// observes queried markers; these are node-local, current-state hints.
    /// An application without a coin root holds no coin to list.
    pub(super) async fn scan_unspent(
        self: std::sync::Arc<Self>,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        max_pages: usize,
        max_owned: usize,
    ) -> anyhow::Result<Vec<OwnedCoin>> {
        Ok(self
            .scan_unspent_or_rootless(client, max_pages, max_owned, &mut ScanReport::default())
            .await?
            .unwrap_or_default())
    }

    /// [`Self::scan_unspent`], or `None` when the node answers that the
    /// application has no coin root: no confidential coin exists in it yet.
    pub(super) async fn scan_unspent_or_rootless(
        self: std::sync::Arc<Self>,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        max_pages: usize,
        max_owned: usize,
        report: &mut ScanReport,
    ) -> anyhow::Result<Option<Vec<OwnedCoin>>> {
        self.scan_owned(client, max_pages, max_owned, report, false)
            .await
    }

    /// [`Self::scan_unspent`] for a spend: the same single scan also keeps
    /// what the spend's witnesses need ([`SpendScan`]), so they take no
    /// second scan.
    pub(super) async fn scan_spendable(
        self: std::sync::Arc<Self>,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        max_pages: usize,
        max_owned: usize,
    ) -> anyhow::Result<Vec<OwnedCoin>> {
        let coins = self
            .clone()
            .scan_spendable_with(client, max_pages, max_owned, &mut ScanReport::default())
            .await?;
        // Named coins go by the action's `NamedPending` instead.
        #[cfg(feature = "native-proof")]
        let coins = self.hold_pending(coins)?;
        Ok(coins)
    }

    /// [`Self::scan_spendable`] for a command that names its coins: each
    /// must be among the coins the scan keeps, and one it left out is
    /// refused with the reason (past the limit, a second coin of a spend
    /// image, a memo that does not match) instead of as unknown.
    pub(super) async fn scan_spendable_named(
        self: std::sync::Arc<Self>,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        max_pages: usize,
        max_owned: usize,
        named: &[[u8; 32]],
    ) -> anyhow::Result<Vec<OwnedCoin>> {
        for (index, address) in named.iter().enumerate() {
            anyhow::ensure!(
                !named[..index].contains(address),
                "coin 0x{} is named twice",
                hex::encode(address)
            );
        }
        let mut report = ScanReport {
            wanted: named.iter().map(|address| (*address, None)).collect(),
            ..Default::default()
        };
        let coins = self
            .scan_spendable_with(client, max_pages, max_owned, &mut report)
            .await?;
        match named
            .iter()
            .find(|address| !coins.iter().any(|coin| coin.address == **address))
        {
            Some(missing) => Err(report.not_kept(missing)),
            None => Ok(coins),
        }
    }

    /// [`Self::scan_spendable_named`] for an action that submits from this
    /// scan: `pending` says what it does with a named coin whose spend is
    /// pending.
    #[cfg(feature = "native-proof")]
    async fn scan_named(
        self: std::sync::Arc<Self>,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        max_pages: usize,
        max_owned: usize,
        named: &[[u8; 32]],
        pending: NamedPending,
    ) -> anyhow::Result<Vec<OwnedCoin>> {
        let coins = self
            .clone()
            .scan_spendable_named(client, max_pages, max_owned, named)
            .await?;
        if pending == NamedPending::Refuse {
            self.refuse_pending(&coins, named)?;
        }
        Ok(coins)
    }

    /// The coins a merge that names none takes, and their total: the largest
    /// without a pending spend, for the merge and its preview alike.
    #[cfg(feature = "native-proof")]
    async fn scan_unnamed_merge(
        self: std::sync::Arc<Self>,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        max_pages: usize,
        max_owned: usize,
        max_inputs: usize,
    ) -> anyhow::Result<(Vec<OwnedCoin>, u128)> {
        let coins = self
            .clone()
            .scan_spendable_with(client, max_pages, max_owned, &mut ScanReport::default())
            .await?;
        let (free, left) = self.split_pending(coins)?;
        let until = left
            .iter()
            .map(|(_, at)| at + pending::HOLD.as_secs())
            .max();
        if let Some(until) = until {
            anyhow::ensure!(
                free.iter().filter(|coin| *coin.amount > 0).count() >= 2,
                "merging requires at least two unspent coins without a pending spend; {} more \
                 of this wallet's have one and are free again if it is refused, else after {}",
                left.len(),
                super::shield_pacing::utc(until)
            );
        }
        merge_selection(free, &[], max_inputs)
    }

    async fn scan_spendable_with(
        self: std::sync::Arc<Self>,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        max_pages: usize,
        max_owned: usize,
        report: &mut ScanReport,
    ) -> anyhow::Result<Vec<OwnedCoin>> {
        *self.prepared.lock().expect("spend scan lock") = None;
        Ok(self
            .scan_owned(client, max_pages, max_owned, report, true)
            .await?
            .unwrap_or_default())
    }

    /// [`Self::read_accumulator`], asked again while its records change
    /// between reads, as a witness rebuild does.
    async fn settled_accumulator(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
    ) -> anyhow::Result<Option<Accumulator>> {
        let mut attempt = 1;
        loop {
            match self.read_accumulator(client).await {
                Err(error)
                    if attempt < WITNESS_ATTEMPTS
                        && error.downcast_ref::<StaleWitness>().is_some() =>
                {
                    super::output::detail(format!(
                        "GLOBAL's coin accumulator changed while read ({error}); reading again, \
                         attempt {} of {WITNESS_ATTEMPTS}.",
                        attempt + 1
                    ));
                    tokio::time::sleep(WITNESS_RETRY_DELAY).await;
                    attempt += 1;
                }
                read => return read,
            }
        }
    }

    /// Compare a finished scan's root with GLOBAL's root history, one read.
    /// A listing without a root while GLOBAL has published one lacks the
    /// coins: refused, so a missing answer never reads as no coin. A root
    /// GLOBAL has since replaced is said to be behind. A root the history
    /// lacks is newer than GLOBAL's last report or one GLOBAL never
    /// published; the coins were checked against the reports either way.
    async fn check_listing_root(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        scan: &CoinScan,
    ) -> anyhow::Result<()> {
        use quil_execution::token_intrinsic::global_accumulator as records;
        let (present, blob) = self
            .global_record(client, &records::root_history_address(&self.application)?)
            .await?;
        let Some(current) = present
            .then(|| records::decode_root_history_record(&blob, &self.context))
            .transpose()?
            .flatten()
        else {
            return Ok(());
        };
        let application = hex::encode(self.application);
        let Some(root) = scan.root.as_ref().filter(|_| !scan.rootless) else {
            anyhow::bail!(
                "the coin listing for application {application} has no coin root, but GLOBAL has \
                 published one over {} coins: the peer that served the listing lacks the \
                 application's coins, so this wallet's coins are unknown, not none; try again \
                 later, and if this persists, the node's peers serving this application are \
                 behind GLOBAL",
                current.coins
            );
        };
        match records::decode_root_history_age(&blob, &self.context, root.depth, &root.root)? {
            Some(0) => {}
            Some(age) => super::output::err_line(format!(
                "warning: the coin listing for application {application} is at a root {age} \
                 root(s) behind GLOBAL's current one: the peer that served it is behind, so \
                 coins received since are missing from it; try again later"
            )),
            None => super::output::detail(format!(
                "The coin listing's root for application {application} is not in GLOBAL's root \
                 history (newer than GLOBAL's last report, or not one it published); each coin \
                 was checked against GLOBAL's subtree reports."
            )),
        }
        Ok(())
    }

    async fn scan_owned(
        self: std::sync::Arc<Self>,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        max_pages: usize,
        max_owned: usize,
        report: &mut ScanReport,
        keep: bool,
    ) -> anyhow::Result<Option<Vec<OwnedCoin>>> {
        anyhow::ensure!(max_owned > 0, "owned coin limit must be positive");
        // GLOBAL's reports, read before the scan so that its snapshot holds
        // every coin they cover: what each listed coin of ours is checked
        // against before it counts. An application no shard reports for
        // has none, and its listing is taken as served. One that kept
        // changing while read, past every retry, checks nothing: the listing
        // goes on with our coins left out as unchecked, while a spend scan
        // keeps them for a witness rebuild, whose own read checks each coin
        // it spends.
        let (accumulator, stale) = match self.settled_accumulator(client).await {
            Ok(accumulator) => (accumulator, false),
            Err(error) if error.downcast_ref::<StaleWitness>().is_some() => {
                if keep {
                    super::output::detail(format!(
                        "Spend witnesses will need a second coin scan: {error}."
                    ));
                }
                (None, true)
            }
            Err(error) => anyhow::bail!(
                "cannot read GLOBAL's coin accumulator for application {} to check the coin \
                 listing against: {error:#}",
                hex::encode(self.application)
            ),
        };
        let checking = accumulator.is_some();
        let mut collector = (checking || (keep && !stale))
            .then(|| SpendScanCollector::new(accumulator, &self.context, keep));
        // Our coins listed, each with its creation frame, until checked.
        let mut awaiting = std::collections::HashMap::<[u8; 32], (OwnedCoin, u64)>::new();
        let mut scan = CoinScan::new(max_pages)?;
        // A spend's witness rebuild that must rescan uses the same page cap.
        self.scan_pages
            .store(max_pages, std::sync::atomic::Ordering::Relaxed);
        // The kept coins, each with its creation frame, and each image's
        // kept coin by its index there.
        let mut unspent: Vec<(OwnedCoin, u64)> = Vec::new();
        let mut by_image = std::collections::HashMap::<[u8; IDENTITY_BYTES], usize>::new();
        // Every listed coin, not only ours, against GLOBAL's delivery
        // records: a listing that leaves coins out of a block shows as a
        // hole below a coin it lists. The check runs beside the whole scan: a
        // page that waited for its own reads would add them to its time.
        let (to_check, to_be_checked) = tokio::sync::mpsc::channel(LISTING_CHECK_PAGES);
        let check = async { anyhow::Ok(self.check_listed_coins(client, to_be_checked).await) };
        let mut next = Some(
            self.scan_next_records(client, &mut scan)
                .await
                .map_err(|error| report.stopped(error, scan.elapsed()))?,
        );
        let pages = async {
            // Dropped with the last page sent, which ends the check.
            let to_check = to_check;
            while let Some(records) = next.take() {
                if checking && !records.is_empty() {
                    let listed = records
                        .iter()
                        .map(|coin| (coin.address, coin.position, coin.frame))
                        .collect();
                    to_check
                        .send(listed)
                        .await
                        .map_err(|_| anyhow::anyhow!("the listing check ended before the scan"))?;
                }
                report.pages += 1;
                report.coins += records.len();
                report.opened += records.len();
                if let Some(line) = scan.progress("coins") {
                    super::output::err_line(line);
                }
                let frames: std::collections::HashMap<[u8; 32], u64> = records
                    .iter()
                    .map(|coin| (coin.address, coin.frame))
                    .collect();
                let (page, records): (Vec<_>, _) = if collector.is_some() {
                    let page = records
                        .iter()
                        .map(|coin| (coin.address, coin.output.clone()))
                        .collect();
                    (page, Some(records))
                } else {
                    let page = records
                        .into_iter()
                        .map(|coin| (coin.address, coin.output))
                        .collect();
                    (page, None)
                };
                let wallet = self.clone();
                // Checks that ended, failed or not: when one fails, those still
                // in flight are dropped, and the report counts none of them.
                let ended = std::sync::atomic::AtomicUsize::new(0);
                let checked = async {
                    let (owned, mismatched) =
                        tokio::task::spawn_blocking(move || wallet.recover_page(page)).await??;
                    // Owned keys, not borrows: a stream of futures over
                    // borrowed items is not provably Send to a spawning caller.
                    let images: Vec<_> = owned.iter().map(|coin| coin.image).collect();
                    let (this, ended): (&Self, _) = (&self, &ended);
                    let hints = read_each(images, SCAN_RECORD_READS, |image| async move {
                        let hint = this.is_unspent_hint(client, &image).await;
                        ended.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        hint
                    })
                    .await;
                    anyhow::Ok((owned, mismatched, hints))
                };
                // The node's cursor orders the pages, so only their reads stay
                // serial: the next page is read while this one is opened and its
                // coins checked.
                let read_ahead = async {
                    if scan.finished() {
                        return None;
                    }
                    Some(self.scan_next_records(client, &mut scan).await)
                };
                let (checked, read_ahead) = tokio::join!(checked, read_ahead);
                let (owned, mismatched, hints) = checked?;
                for address in mismatched {
                    report.skip_mismatched(address);
                }
                report.spent_checks += ended.load(std::sync::atomic::Ordering::Relaxed);
                let hints = hints.map_err(|error| report.stopped(error, scan.elapsed()))?;
                let mut ours = std::collections::HashSet::new();
                for (coin, unspent_hint) in owned.into_iter().zip(hints) {
                    if !unspent_hint {
                        continue;
                    }
                    let frame = frames.get(&coin.address).copied().unwrap_or(u64::MAX);
                    ours.insert(coin.address);
                    if checking {
                        awaiting.insert(coin.address, (coin, frame));
                    } else if stale && !keep {
                        report.skip_unchecked(coin.address, UNCHECKED_STALE);
                    } else {
                        admit_coin(
                            &mut unspent,
                            &mut by_image,
                            (coin, frame),
                            max_owned,
                            report,
                        );
                    }
                }
                if let (Some(collector), Some(records)) = (collector.as_mut(), records) {
                    let batch = collector.take_page(records, &ours);
                    let leaves = hash_kept(collector.key.clone(), batch).await?;
                    collector.scan.kept.extend(leaves);
                    for (address, verdict) in collector.verdicts().await? {
                        settle_coin(
                            &mut awaiting,
                            &mut unspent,
                            &mut by_image,
                            (address, verdict),
                            max_owned,
                            report,
                        );
                    }
                }
                next = read_ahead
                    .transpose()
                    .map_err(|error| report.stopped(error, scan.elapsed()))?;
            }
            anyhow::Ok(())
        };
        // A failed scan drops the check's reads still in flight.
        let ((), tally) = tokio::try_join!(pages, check)?;
        if let Some(collector) = collector.as_mut().filter(|_| !scan.rootless) {
            let batch = collector.finish();
            let leaves = hash_kept(collector.key.clone(), batch).await?;
            collector.scan.kept.extend(leaves);
            for (address, verdict) in collector.verdicts().await? {
                settle_coin(
                    &mut awaiting,
                    &mut unspent,
                    &mut by_image,
                    (address, verdict),
                    max_owned,
                    report,
                );
            }
        }
        // Every listed coin of ours under a subtree has a verdict by now.
        for (address, _) in awaiting.drain() {
            report.skip_unchecked(address, UNCHECKED_NO_REPORT);
        }
        keep_largest_coins(&mut unspent, &mut by_image, max_owned, report);
        self.check_listing_root(client, &scan).await?;
        for warning in report.warnings() {
            super::output::err_line(warning);
        }
        for line in tally.lines("coin") {
            super::output::err_line(line);
        }
        if let Some(mut collector) = collector.filter(|collector| collector.keep && !scan.rootless)
        {
            match collector.unusable {
                Some(reason) => super::output::detail(format!(
                    "Spend witnesses will need a second coin scan: {reason}."
                )),
                None => {
                    collector.scan.root = scan.root.clone();
                    *self.prepared.lock().expect("spend scan lock") = Some(collector.scan);
                }
            }
        }
        Ok((!scan.rootless).then(|| unspent.into_iter().map(|(coin, _)| coin).collect()))
    }

    fn decode_escrow_page(
        &self,
        scan: &mut CoinScan,
        response: quil_types::proto::node::ListEscrowsResponse,
    ) -> anyhow::Result<
        Vec<(
            [u8; 32],
            quil_execution::token_intrinsic::escrow::StoredEscrow,
        )>,
    > {
        anyhow::ensure!(
            !scan.finished && scan.remaining_pages > 0,
            "scan ended or reached its --max-pages cap"
        );
        anyhow::ensure!(
            prost::Message::encoded_len(&response)
                <= quil_types::store::scan_page_bytes(SCAN_PAGE_ENTRIES),
            "escrow page exceeds size limit"
        );
        anyhow::ensure!(
            response.network.as_slice() == self.network,
            "scan network mismatch"
        );
        let id: [u8; 32] = response
            .snapshot_id
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid scan identity"))?;
        anyhow::ensure!(
            scan.snapshot_id.is_none_or(|old| old == id),
            "scan snapshot changed"
        );
        let cursor = if response.cursor.is_empty() {
            None
        } else {
            Some(
                <[u8; 32]>::try_from(response.cursor)
                    .map_err(|_| anyhow::anyhow!("invalid scan cursor"))?,
            )
        };
        anyhow::ensure!(
            response.escrows.len() <= SCAN_PAGE_ENTRIES
                && cursor >= scan.after
                && (!response.has_more || (cursor.is_some() && cursor > scan.after)),
            "invalid scan progress"
        );
        let mut previous = scan.after;
        let mut escrows = Vec::new();
        for escrow in response.escrows {
            let address: [u8; 32] = escrow
                .address
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid escrow address"))?;
            anyhow::ensure!(
                previous.is_none_or(|old| address > old)
                    && cursor.is_some_and(|end| address <= end),
                "invalid escrow order"
            );
            let stored = quil_execution::token_intrinsic::escrow::decode_escrow_blob(
                &escrow.raw_data,
                &self.context,
                &address,
            )?;
            escrows.push((address, stored));
            previous = Some(address);
        }
        // Commit continuation only after every record has passed validation.
        scan.snapshot_id = Some(id);
        scan.after = cursor;
        scan.remaining_pages -= 1;
        scan.finished = !response.has_more;
        scan.count_page(escrows.len());
        Ok(escrows)
    }

    /// The unconsumed escrows naming `authority` whose memo opens for this
    /// wallet, at most `max_owned` of them, and those the scan left out.
    /// Anyone can name a wallet in an escrow, so past the limit the scan keeps
    /// those the wallet can act on now, then the largest ([`escrow_rank`]),
    /// warns, and goes on; an escrow whose memo opens but does not match is
    /// counted and warned about, as a coin is.
    pub(super) async fn scan_escrows(
        self: std::sync::Arc<Self>,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        authority: Vec<u8>,
        max_pages: usize,
        max_owned: usize,
    ) -> anyhow::Result<(Vec<RecoveredEscrow>, SkippedEscrows)> {
        use quil_lattice_ct::confidential::memo::EscrowRecoveryMemo;
        anyhow::ensure!(max_owned > 0, "owned escrow limit must be positive");
        let mut scan = CoinScan::new(max_pages)?;
        let mut owned = Vec::new();
        let mut skipped = SkippedEscrows::default();
        // The GLOBAL head the ranking compares refund frames with, read when
        // the limit first trims.
        let mut head = None;
        // Every listed escrow, not only this wallet's, against GLOBAL's
        // escrow delivery records.
        let mut check = EscrowListingCheck::default();
        while !scan.finished() {
            anyhow::ensure!(
                scan.remaining_pages > 0,
                "escrow scan reached its --max-pages cap"
            );
            // A page the node could not deliver is asked again, as a coin
            // page is: a scan can last an hour, and failing costs all of it.
            let response = retry_scan_read("an escrow page", || {
                let bytes = quil_types::store::scan_page_bytes(SCAN_PAGE_ENTRIES);
                let mut client = client.clone().max_decoding_message_size(bytes);
                let request = quil_types::proto::node::ListCoinsRequest {
                    domain: self.application.to_vec(),
                    snapshot_id: scan.snapshot_id.map(|id| id.to_vec()).unwrap_or_default(),
                    after: scan.after.map(|id| id.to_vec()).unwrap_or_default(),
                    max_coins: SCAN_PAGE_ENTRIES as u32,
                };
                async move { client.list_escrows(request).await }
            })
            .await
            .map_err(|status| {
                scan_stopped(
                    "escrows",
                    scan.pages + 1,
                    scan.records,
                    scan.pages,
                    status.into(),
                    scan.elapsed(),
                )
            })?
            .into_inner();
            let wallet = self.clone();
            let authority = authority.clone();
            let (next_scan, listed, recovered, mismatched) =
                tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                    let page = wallet.decode_escrow_page(&mut scan, response)?;
                    let listed: Vec<[u8; 32]> = page.iter().map(|(address, _)| *address).collect();
                    let mut recovered = Vec::new();
                    let mut mismatched = Vec::new();
                    for (address, escrow) in page {
                        for refund in [false, true] {
                            let key = if refund {
                                &escrow.policy.refund
                            } else {
                                &escrow.policy.recipient
                            };
                            if key.as_slice() != authority {
                                continue;
                            }
                            let recipient = EscrowRecoveryMemo {
                                owner: escrow.output.owner,
                                ciphertext: escrow.output.memo,
                            };
                            let memo = if refund {
                                &escrow.refund_recovery
                            } else {
                                &recipient
                            };
                            match wallet.open_escrow(&escrow.output.commitment, memo) {
                                Ok(opened) => recovered.push((
                                    address,
                                    Zeroizing::new(opened.amount()),
                                    refund,
                                    escrow.policy.refund_after_global_frame,
                                )),
                                // Its creator chose a memo this wallet opens
                                // but whose amount or owner does not match.
                                Err(MemoError::InconsistentOutput) => mismatched.push(address),
                                Err(_) => {}
                            }
                        }
                    }
                    Ok((scan, listed, recovered, mismatched))
                })
                .await??;
            scan = next_scan;
            self.check_listed_escrows(client, &listed, &mut check)
                .await?;
            if let Some(line) = scan.progress("escrows") {
                super::output::err_line(line);
            }
            // Owned keys, not borrows: a stream of futures over borrowed
            // items is not provably Send to a spawning caller.
            let this: &Self = &self;
            let open = read_each(mismatched, SCAN_RECORD_READS, |address| async move {
                this.escrow_unconsumed(client, &address).await
            })
            .await?;
            skipped.mismatched += open.iter().filter(|open| **open).count();
            let addresses: Vec<_> = recovered.iter().map(|escrow| escrow.0).collect();
            let open = read_each(addresses, SCAN_RECORD_READS, |address| async move {
                this.escrow_unconsumed(client, &address).await
            })
            .await?;
            for (escrow, open) in recovered.into_iter().zip(open) {
                if open {
                    owned.push(escrow);
                    // Bounded memory: trim once twice the limit is held.
                    if owned.len() >= max_owned.saturating_mul(2) {
                        let now = match head {
                            Some(now) => now,
                            None => *head.insert(self.ranking_head(client).await),
                        };
                        skipped.limited += keep_first_escrows(&mut owned, max_owned, now);
                    }
                }
            }
        }
        if owned.len() > max_owned {
            let now = match head {
                Some(now) => now,
                None => self.ranking_head(client).await,
            };
            skipped.limited += keep_first_escrows(&mut owned, max_owned, now);
        }
        if skipped.limited > 0 {
            super::output::err_line(format!(
                "warning: left out {} of {} unconsumed escrow(s) naming this wallet: past the \
                 limit of {max_owned} the scan keeps those this wallet can act on now, then the \
                 largest; a larger --max-escrows lists more",
                skipped.limited,
                owned.len() + skipped.limited
            ));
        }
        if skipped.mismatched > 0 {
            super::output::err_line(format!(
                "warning: skipped {} unconsumed escrow(s) naming this wallet whose memo opens for \
                 it but does not match the escrow; this wallet can neither accept nor refund them",
                skipped.mismatched
            ));
        }
        for line in check.tally.lines("escrow") {
            super::output::err_line(line);
        }
        Ok((owned, skipped))
    }

    /// Whether the global commit holds the escrow at `address` unconsumed:
    /// an escrow whose creation never committed has no record at all.
    async fn escrow_unconsumed(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        address: &[u8; 32],
    ) -> anyhow::Result<bool> {
        let record = quil_execution::token_intrinsic::global_commit::escrow_address(
            &self.application,
            address,
        )?;
        let (present, blob) = self.global_record(client, &record).await?;
        Ok(present
            && !quil_execution::token_intrinsic::global_commit::parse_escrow_record(&blob)
                .map_err(|e| anyhow::anyhow!("escrow record: {e}"))?
                .2)
    }

    /// The GLOBAL head the node reports, for the escrow ranking. Without
    /// one, no refund branch ranks as actionable: the ranking then keeps the
    /// wallet's incoming transfers first.
    async fn ranking_head(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
    ) -> u64 {
        match client
            .clone()
            .get_node_info(quil_types::proto::node::GetNodeInfoRequest::default())
            .await
        {
            Ok(info) => info.into_inner().last_global_head_frame,
            Err(status) => {
                super::output::detail(format!(
                    "Escrows past their refund frame rank as pending: no GLOBAL head ({}).",
                    crate::util::status_text(&status)
                ));
                0
            }
        }
    }

    /// A page's coins without their placement, as the scan tests check them.
    #[cfg(test)]
    fn decode_scan_page(
        &self,
        scan: &mut CoinScan,
        response: quil_types::proto::node::ListCoinsResponse,
    ) -> anyhow::Result<Vec<([u8; 32], Output)>> {
        Ok(self
            .decode_scan_records(scan, response)?
            .into_iter()
            .map(|coin| (coin.address, coin.output))
            .collect())
    }

    fn decode_scan_records(
        &self,
        scan: &mut CoinScan,
        response: quil_types::proto::node::ListCoinsResponse,
    ) -> anyhow::Result<Vec<ScannedCoin>> {
        use quil_lattice_ct::confidential::{coin_tree::RootRecord, AmountCommitment};
        anyhow::ensure!(
            !scan.finished && scan.remaining_pages > 0,
            "scan ended or reached its --max-pages cap"
        );
        anyhow::ensure!(
            prost::Message::encoded_len(&response)
                <= quil_types::store::scan_page_bytes(SCAN_PAGE_ENTRIES),
            "scan response exceeds size limit"
        );
        anyhow::ensure!(
            response.network.as_slice() == self.network,
            "scan network mismatch"
        );
        let id: [u8; 32] = response
            .snapshot_id
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid scan identity"))?;
        anyhow::ensure!(
            scan.snapshot_id.is_none_or(|old| old == id),
            "scan snapshot changed"
        );
        let cursor: Option<[u8; 32]> = if response.cursor.is_empty() {
            None
        } else {
            Some(
                response
                    .cursor
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid scan cursor"))?,
            )
        };
        // No root yet: continue through non-coin records on the same pinned
        // snapshot. A rootless page may never contain a Coin.
        if response.root_record.is_empty() {
            anyhow::ensure!(
                scan.root.is_none()
                    && response.coins.is_empty()
                    && cursor >= scan.after
                    && (!response.has_more || (cursor.is_some() && cursor > scan.after)),
                "invalid rootless scan progress"
            );
            scan.snapshot_id = Some(id);
            scan.after = cursor;
            scan.remaining_pages -= 1;
            scan.finished = !response.has_more;
            scan.rootless = true;
            scan.count_page(0);
            return Ok(Vec::new());
        }
        anyhow::ensure!(!scan.rootless, "scan root appeared after rootless page");
        let root = RootRecord::decode(&response.root_record, &self.context)
            .map_err(|e| anyhow::anyhow!("scan root: {e:?}"))?;
        anyhow::ensure!(
            scan.root.as_ref().is_none_or(|old| old == &root),
            "scan root changed"
        );
        anyhow::ensure!(
            response.coins.len() <= SCAN_PAGE_ENTRIES
                && cursor >= scan.after
                && (!response.has_more || (cursor.is_some() && cursor > scan.after)),
            "invalid scan progress"
        );
        let mut previous = scan.after;
        let mut coins = Vec::with_capacity(response.coins.len());
        for coin in response.coins {
            let address: [u8; 32] = coin
                .address
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid scanned address"))?;
            anyhow::ensure!(
                previous.is_none_or(|old| address > old)
                    && cursor.is_some_and(|end| address <= end),
                "invalid scanned coin order"
            );
            let output = Output {
                owner: coin
                    .owner
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid scanned owner"))?,
                commitment: AmountCommitment::from_bytes(&coin.commitment)
                    .map_err(|e| anyhow::anyhow!("scanned commitment: {e:?}"))?,
                memo: coin
                    .memo
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid scanned memo"))?,
            };
            let (actual_address, _) = quil_execution::token_intrinsic::state::create_coin(
                &self.context,
                coin.frame_number,
                &output,
                coin.position,
            )?;
            anyhow::ensure!(
                actual_address == address,
                "scanned coin content address mismatch"
            );
            // A coin's address decides its block, so a position outside that
            // block is a malformed record. The identity no longer covers the
            // position (it is what picks it), so this is the check that keeps
            // a serving peer from inventing one.
            {
                use quil_execution::token_intrinsic::coin_blocks;
                let (block, _) = coin_blocks::locate(coin.position);
                anyhow::ensure!(
                    coin_blocks::block_for_address(coin_blocks::creation_width(block), &address)
                        .map(|expected| expected == block)
                        .unwrap_or(false),
                    "scanned coin position does not belong to its address"
                );
            }
            coins.push(ScannedCoin {
                address,
                output,
                position: coin.position,
                frame: coin.frame_number,
            });
            previous = Some(address);
        }
        scan.snapshot_id = Some(id);
        scan.root = Some(root);
        scan.after = cursor;
        scan.remaining_pages -= 1;
        scan.finished = !response.has_more;
        scan.count_page(coins.len());
        Ok(coins)
    }

    /// This config's wallet: the `q-wallet-key` of its keystore, which only
    /// qclient creates (on first use, [`ensure_wallet_key`]) and no node
    /// publishes, so its address names no node. Coins paid to the address
    /// of the keystore's `q-onion-key`, which earlier releases printed and
    /// every node publishes in its PeerInfo, still list and spend. Every
    /// key is read before one is created, so a keystore whose keys do not
    /// decrypt is named and left as it was. A keystore that holds that
    /// earlier key but where `q-wallet-key` cannot be created (it cannot be
    /// written) gets a wallet of the earlier key alone, as earlier releases
    /// loaded it: its coins list and spend, but it prints no address
    /// ([`Self::printable_address`]) and says why.
    pub(super) fn load(
        tc: &TokenCtx,
        network: &[u8; 32],
        application: &[u8; 32],
    ) -> anyhow::Result<Self> {
        let keystore = || crate::keys::describe_keystore(&tc.node_config, &tc.config_dir);
        let read = |id: &str| -> anyhow::Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
            let secret = Zeroizing::new(
                tc.key_manager
                    .get_secret_key_bytes_by_id(id)
                    .map_err(|e| anyhow::anyhow!("{id} secret in keystore {}: {e}", keystore()))?,
            );
            let public = tc
                .key_manager
                .get_public_key_bytes_by_id(id)
                .map_err(|e| anyhow::anyhow!("{id} public in keystore {}: {e}", keystore()))?;
            Ok((public, secret))
        };
        let older = match tc
            .key_manager
            .public_key_by_id(OLDER_WALLET_KEY)
            .map_err(|e| anyhow::anyhow!("{e}"))?
        {
            Some(_) => Some(read(OLDER_WALLET_KEY)?),
            None => None,
        };
        let (public, secret, older, no_address) = match ensure_wallet_key(tc, older.is_some()) {
            Ok(()) => {
                let (public, secret) = read(WALLET_KEY)?;
                (public, secret, older, None)
            }
            Err(e) => {
                let Some((public, secret)) = older else {
                    return Err(e);
                };
                let reason = format!(
                    "{e:#}. Until it is created, this wallet has only {OLDER_WALLET_KEY}, the \
                     wallet key of earlier releases, whose address names the node that \
                     publishes it: its coins list and spend, but no address is printed. Let \
                     this user write keystore {} and its directory, then rerun",
                    keystore()
                );
                eprintln!("{reason}.");
                (public, secret, None, Some(reason))
            }
        };
        let mut wallet = Self::from_keys(network, application, &public, secret)?;
        wallet.no_address = no_address;
        if let Some((public, secret)) = older {
            let older = OlderKey::new(&wallet.context, &public, secret)?;
            wallet.older.push(older);
        }
        #[cfg(feature = "native-proof")]
        {
            wallet.spends = Some(pending::PendingSpends::at(&tc.config_dir));
        }
        Ok(wallet)
    }
    fn from_keys(
        network: &[u8; 32],
        application: &[u8; 32],
        public: &[u8],
        secret: Zeroizing<Vec<u8>>,
    ) -> anyhow::Result<Self> {
        let context = parameter_context(network, application);
        let recipient = wallet_recipient(&context, public, &secret)?;
        let address = RecipientAddress::new(&context, &recipient, public)
            .map_err(|e| anyhow::anyhow!("confidential address: {e:?}"))?;
        Ok(Self {
            context,
            network: *network,
            application: *application,
            kem_secret: secret,
            recipient,
            address,
            older: Vec::new(),
            no_address: None,
            scan_pages: std::sync::atomic::AtomicUsize::new(DEFAULT_SCAN_PAGES),
            prepared: std::sync::Mutex::new(None),
            opening: std::sync::OnceLock::new(),
            #[cfg(feature = "native-proof")]
            root_age_unknown_said: std::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "native-proof")]
            spends: None,
            #[cfg(feature = "native-proof")]
            input_coins: Default::default(),
        })
    }

    fn unix_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Membership paths for the selected coins against the application's
    /// canonical root, rebuilt here from public data that names none of them:
    /// GLOBAL's accumulator records (every reported subtree, read whole) and a
    /// full coin scan. A node that forwards reads therefore never learns which
    /// coins a spend consumes. The paths are checked against the root before
    /// they are returned; admission still decides whether the network retains
    /// that root.
    pub(super) async fn witnesses(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        coins: &[([u8; 32], &Output)],
    ) -> anyhow::Result<(
        quil_lattice_ct::confidential::coin_tree::RootRecord,
        Vec<quil_lattice_ct::confidential::coin_tree::AuthPath>,
    )> {
        anyhow::ensure!(
            !coins.is_empty() && coins.len() <= 4,
            "select one to four coins per witness request"
        );
        let (_, root, paths) = self
            .witness_pass(client, &[coins], MAX_WITNESS_SUBTREE_COINS)
            .await?;
        Ok((root, paths))
    }

    /// One witness pass: the paths of the leading `groups` it serves, all
    /// against one root, with how many groups it took. It takes the most
    /// whose coins' candidate subtrees report at most `cap` coins together
    /// ([`segment_groups`]), counted on the accumulator the paths are built
    /// from: the selection scan's when that scan kept the coins, else each
    /// rebuild attempt's own read. The first group is taken past `cap` too:
    /// no narrower pass would serve it. Only one past
    /// [`MAX_SPEND_SUBTREE_COINS`] is refused there; nothing later refuses
    /// what that count took. `token merge --batch` builds a segment of planned
    /// merges this way; each spend still cites at most the circuit's inputs.
    async fn witness_pass(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        groups: &[&[([u8; 32], &Output)]],
        cap: usize,
    ) -> anyhow::Result<(
        usize,
        quil_lattice_ct::confidential::coin_tree::RootRecord,
        Vec<quil_lattice_ct::confidential::coin_tree::AuthPath>,
    )> {
        anyhow::ensure!(
            !groups.is_empty() && groups.iter().all(|group| !group.is_empty()),
            "select at least one coin"
        );
        anyhow::ensure!(
            groups
                .iter()
                .flat_map(|group| group.iter().map(|(address, _)| address))
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == groups.iter().map(|group| group.len()).sum::<usize>(),
            "duplicate selected coins"
        );
        let prepared = self.prepared.lock().expect("spend scan lock").take();
        if let Some(prepared) = prepared {
            let taken = segment_of(prepared.accumulator.as_ref(), groups, cap)?;
            let coins = groups[..taken].concat();
            let positions: Vec<Option<u64>> = coins
                .iter()
                .map(|(address, _)| prepared.owned.get(address).copied())
                .collect();
            if positions.iter().all(Option::is_some) {
                let (started, kept) = (std::time::Instant::now(), prepared.kept.len());
                match self
                    .paths_from_scan(
                        &coins,
                        positions,
                        prepared.accumulator,
                        prepared.lookup,
                        prepared.root,
                        prepared.kept,
                    )
                    .await
                {
                    Ok((root, paths)) => {
                        self.verify_paths(&coins, &root, &paths)?;
                        super::output::detail(format!(
                            "Spend witnesses rebuilt from the selection scan ({kept} coins under the wallet's subtrees, {:.1} s); the node was not told which coins this spends.",
                            started.elapsed().as_secs_f64()
                        ));
                        return Ok((taken, root, paths));
                    }
                    Err(error) if error.downcast_ref::<StaleWitness>().is_some() => {
                        super::output::detail(format!(
                            "Spend witnesses from the selection scan not ready ({error})."
                        ));
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        super::output::detail(
            "Rebuilding spend witnesses from a full coin scan; the node is not told which coins this spends."
                .into(),
        );
        let mut attempt = 1;
        loop {
            match self.rebuild_attempt(client, groups, cap).await {
                Ok(built) => return Ok(built),
                Err(error)
                    if attempt < WITNESS_ATTEMPTS
                        && error.downcast_ref::<StaleWitness>().is_some() =>
                {
                    super::output::detail(format!(
                        "Spend witnesses not ready ({error}); rescanning, attempt {} of {WITNESS_ATTEMPTS}.",
                        attempt + 1
                    ));
                    tokio::time::sleep(WITNESS_RETRY_DELAY).await;
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// One rebuild of [`Self::witness_pass`]: read the accumulator once,
    /// take the groups it serves under `cap`, and rebuild their paths from a
    /// scan placed by that same read. A stale read or scan is retried whole,
    /// so a retry sizes again on its own read.
    async fn rebuild_attempt(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        groups: &[&[([u8; 32], &Output)]],
        cap: usize,
    ) -> anyhow::Result<(
        usize,
        quil_lattice_ct::confidential::coin_tree::RootRecord,
        Vec<quil_lattice_ct::confidential::coin_tree::AuthPath>,
    )> {
        // Read before the scan, so the scanned snapshot holds every coin these
        // reports cover; a scan answered from an older snapshot is retried.
        let accumulator = self.read_accumulator(client).await?;
        let taken = segment_of(accumulator.as_ref(), groups, cap)?;
        let coins = groups[..taken].concat();
        let (root, paths) = self
            .rebuild_witnesses(client, &coins, accumulator, MAX_SPEND_SUBTREE_COINS)
            .await?;
        self.verify_paths(&coins, &root, &paths)?;
        Ok((taken, root, paths))
    }

    /// GLOBAL's accumulator: every reported subtree at its tree position and
    /// the canonical root they fold to, read by address without naming a coin.
    /// `None` when the application has no index (it has never reported, e.g.
    /// one executed in the global venue).
    async fn read_accumulator(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
    ) -> anyhow::Result<Option<Accumulator>> {
        use quil_execution::token_intrinsic::{
            coin_blocks, global_accumulator as records, shard_accumulator,
        };
        use quil_lattice_ct::confidential::coin_tree::RootRecord;
        let (present, blob) = self
            .global_record(client, &records::index_address(&self.application)?)
            .await?;
        let Some((context, index)) = present
            .then(|| records::decode_index_record(&blob))
            .transpose()?
            .flatten()
        else {
            return Ok(None);
        };
        anyhow::ensure!(
            context == self.context,
            "accumulator index context mismatch"
        );
        let mut subtrees = Vec::with_capacity(index.len());
        let mut placed = Vec::with_capacity(index.len());
        for (width, shard) in index {
            let (present, blob) = self
                .global_record(
                    client,
                    &records::subtree_address(&self.application, width, &shard)?,
                )
                .await?;
            let Some((coins, root)) = present
                .then(|| records::decode_subtree_record(&blob))
                .transpose()?
                .flatten()
            else {
                return Err(
                    StaleWitness("an indexed accumulator subtree has no record".into()).into(),
                );
            };
            let (level, index) = shard_accumulator::subtree_position(width, &shard)?;
            placed.push((width, shard, root.clone()));
            subtrees.push(ReportedSubtree {
                level,
                index,
                coins,
                root,
            });
        }
        let (present, blob) = self
            .global_record(client, &records::root_history_address(&self.application)?)
            .await?;
        let current = present
            .then(|| records::decode_root_history_record(&blob, &self.context))
            .transpose()?
            .flatten()
            .ok_or_else(|| StaleWitness("the accumulator has no published root yet".into()))?;
        let coins = subtrees
            .iter()
            .try_fold(0u64, |total, subtree| total.checked_add(subtree.coins))
            .ok_or_else(|| anyhow::anyhow!("accumulator coin count overflow"))?;
        let root = RootRecord {
            context: self.context,
            depth: coin_blocks::DEPTH,
            coins,
            root: shard_accumulator::fold_application_root(&self.context, &placed)?,
        };
        // The records were read one at a time; a report materialized between
        // reads shows here as a fold that is not the published root.
        if root != current {
            return Err(
                StaleWitness("the accumulator records changed while being read".into()).into(),
            );
        }
        Ok(Some(Accumulator { subtrees, root }))
    }

    /// How many roots GLOBAL's canonical history published after `root`
    /// ([`RootAge`]). Admission takes a spend citing `root` only while the
    /// history retains it.
    #[cfg(feature = "native-proof")]
    pub(super) async fn root_age(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        root: &quil_lattice_ct::confidential::coin_tree::RootRecord,
    ) -> anyhow::Result<RootAge> {
        use quil_execution::token_intrinsic::global_accumulator as records;
        let (present, blob) = self
            .global_record(client, &records::root_history_address(&self.application)?)
            .await?;
        if !present || records::decode_root_history_record(&blob, &self.context)?.is_none() {
            return Ok(RootAge::Unknown);
        }
        Ok(
            match records::decode_root_history_age(&blob, &self.context, root.depth, &root.root)? {
                Some(age) => RootAge::Retained(age),
                None => RootAge::Evicted,
            },
        )
    }

    /// Refuse to submit `bytes` when the coin root it cites is past `limit`
    /// ([`StaleRoot`]): the root dates from the scan before minutes of
    /// proving. Read after proving, right before any journal write or
    /// submission. An operation citing no root passes, as does one whose
    /// root's age the node cannot tell (no root history record): admission
    /// decides, and the run says so once on stderr.
    #[cfg(feature = "native-proof")]
    pub(super) async fn check_cited_root(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        bytes: &[u8],
        limit: RootLimit,
    ) -> anyhow::Result<()> {
        let Some(root) = cited_root(bytes, &self.network, &self.application, &self.context)? else {
            return Ok(());
        };
        let age = self.root_age(client, &root).await?;
        if age == RootAge::Unknown
            && !self
                .root_age_unknown_said
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            super::output::err_line(format!(
                "The node serves no root history for application {}, so the age of the coin root this operation cites is unknown; submitting unchecked, the network's admission checks it.",
                hex::encode(self.application)
            ));
        }
        match stale_root(age, limit) {
            Some(stale) => Err(anyhow::Error::new(stale)),
            None => Ok(()),
        }
    }

    /// Scan every coin, keeping only those under a subtree some selected
    /// coin's address could sit in, and rebuild each selected coin's subtree
    /// from the coins its report in `accumulator` covers.
    ///
    /// Under an index the scan keeps, per candidate subtree, its earliest
    /// coins by creation frame and position, one more than its report
    /// covers: all [`covered_coins`] reads (the covered coins, and the next,
    /// which shows a report ending inside a frame). Coins newer than the
    /// reports therefore take no memory, and the keep is at most the
    /// candidates' reported coins plus one per candidate, which the sizing
    /// on this `accumulator` bounded: no keep-time refusal. With no index
    /// one tree holds every coin, and over `most` of them is refused.
    async fn rebuild_witnesses(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        coins: &[([u8; 32], &Output)],
        accumulator: Option<Accumulator>,
        most: usize,
    ) -> anyhow::Result<(
        quil_lattice_ct::confidential::coin_tree::RootRecord,
        Vec<quil_lattice_ct::confidential::coin_tree::AuthPath>,
    )> {
        use quil_lattice_ct::confidential::relation::membership::MembershipKey;
        let started = std::time::Instant::now();
        let lookup = accumulator.as_ref().map(Accumulator::lookup);
        let candidates: std::collections::BTreeSet<usize> = accumulator
            .as_ref()
            .map(|accumulator| {
                candidate_subtrees(
                    &accumulator.subtrees,
                    coins.iter().map(|(address, _)| address),
                )
            })
            .unwrap_or_default();
        // How many coins each candidate subtree keeps; with no index, all.
        let keeps: std::collections::BTreeMap<usize, usize> = accumulator
            .as_ref()
            .map(|accumulator| {
                candidates
                    .iter()
                    .map(|&i| {
                        let coins = usize::try_from(accumulator.subtrees[i].coins);
                        (i, coins.map_or(usize::MAX, |coins| coins.saturating_add(1)))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let key = std::sync::Arc::new(MembershipKey::derive(&self.context));
        let mut scan = CoinScan::new(self.scan_pages.load(std::sync::atomic::Ordering::Relaxed))?;
        let mut found: Vec<Option<(u64, u64)>> = vec![None; coins.len()];
        // Kept coins per subtree, by creation frame and position.
        let mut kept: std::collections::BTreeMap<
            usize,
            std::collections::BTreeMap<(u64, u64), KeptCoin>,
        > = Default::default();
        let mut whole = 0usize;
        let (mut pages, mut scanned) = (0usize, 0usize);
        while !scan.finished() {
            let page = self.scan_next_records(client, &mut scan).await?;
            pages += 1;
            scanned += page.len();
            if let Some(line) = scan.progress("coins") {
                super::output::err_line(line);
            }
            let mut batch = Vec::new();
            for coin in page {
                if let Some(i) = coins
                    .iter()
                    .position(|(address, _)| *address == coin.address)
                {
                    let output = coins[i].1;
                    anyhow::ensure!(
                        coin.output.owner == output.owner
                            && coin.output.commitment == output.commitment,
                        "the scan's record of a selected coin differs from the wallet's"
                    );
                    found[i] = Some((coin.position, coin.frame));
                }
                let subtree = match &lookup {
                    Some(lookup) => match lookup.find(coin.position) {
                        Some(subtree) if candidates.contains(&subtree) => subtree,
                        _ => continue,
                    },
                    // No index: the whole application is one tree.
                    None => 0,
                };
                batch.push((subtree, coin));
            }
            if lookup.is_none() {
                whole += batch.len();
                if whole > most {
                    return Err(witness_cap_exceeded(most));
                }
            } else {
                // A coin later than a full subtree's last kept one is not
                // hashed at all.
                batch.retain(|(subtree, coin)| {
                    kept.get(subtree).is_none_or(|held| {
                        held.len() < keeps.get(subtree).copied().unwrap_or(usize::MAX)
                            || held
                                .last_key_value()
                                .is_some_and(|(last, _)| (coin.frame, coin.position) < *last)
                    })
                });
            }
            for coin in hash_kept(key.clone(), batch).await? {
                let limit = keeps.get(&coin.subtree).copied().unwrap_or(usize::MAX);
                let held = kept.entry(coin.subtree).or_default();
                held.insert((coin.frame, coin.position), coin);
                if held.len() > limit {
                    held.pop_last();
                }
            }
        }
        anyhow::ensure!(!scan.rootless, "the application holds no confidential coin");
        let kept: Vec<KeptCoin> = kept
            .into_values()
            .flat_map(std::collections::BTreeMap::into_values)
            .collect();
        let kept_coins = kept.len();
        let (root, paths) = self
            .paths_from_scan(
                coins,
                found
                    .into_iter()
                    .map(|found| found.map(|(position, _)| position))
                    .collect(),
                accumulator,
                lookup,
                scan.root.clone(),
                kept,
            )
            .await?;
        super::output::err_detail(format!(
            "spend witnesses: {pages} scan pages, {scanned} coins, {kept_coins} under the inputs' subtrees, {:.1} s",
            started.elapsed().as_secs_f64()
        ));
        Ok((root, paths))
    }

    /// The selected coins' paths from a scan's kept coins: rebuild each
    /// selected coin's subtree from the coins its report covers, check it
    /// against the report, and append the fold over the other reports.
    /// `positions` holds each selected coin's scanned position; without an
    /// accumulator the scan's root covers one tree of every kept coin.
    async fn paths_from_scan(
        &self,
        coins: &[([u8; 32], &Output)],
        positions: Vec<Option<u64>>,
        accumulator: Option<Accumulator>,
        lookup: Option<SubtreeLookup>,
        scan_root: Option<quil_lattice_ct::confidential::coin_tree::RootRecord>,
        kept: Vec<KeptCoin>,
    ) -> anyhow::Result<(
        quil_lattice_ct::confidential::coin_tree::RootRecord,
        Vec<quil_lattice_ct::confidential::coin_tree::AuthPath>,
    )> {
        use quil_execution::token_intrinsic::coin_blocks;
        use quil_lattice_ct::confidential::{
            coin_tree::{AuthPath, TreeError},
            relation::membership::Node,
            sharded_tree,
        };
        let mut placed = Vec::with_capacity(coins.len());
        for (i, found) in positions.into_iter().enumerate() {
            let Some(position) = found else {
                return Err(StaleWitness(format!(
                    "selected coin {} is not in the scanned snapshot",
                    hex::encode(coins[i].0)
                ))
                .into());
            };
            let subtree = match &lookup {
                Some(lookup) => lookup.find(position).ok_or_else(|| {
                    StaleWitness("no shard has reported the subtree a selected coin is in".into())
                })?,
                None => 0,
            };
            placed.push((subtree, position));
        }
        let whole_tree = accumulator.is_none();
        let (root, subtrees) = match accumulator {
            Some(accumulator) => (accumulator.root, accumulator.subtrees),
            None => {
                let root = scan_root.ok_or_else(|| anyhow::anyhow!("the scan carried no root"))?;
                let whole = ReportedSubtree {
                    level: usize::from(root.depth),
                    index: 0,
                    coins: root.coins,
                    root: root.root.clone(),
                };
                (root, vec![whole])
            }
        };
        let context = self.context;
        let paths = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<AuthPath>> {
            let fold_nodes: Vec<_> = subtrees
                .iter()
                .map(|subtree| (subtree.level, subtree.index, subtree.root.clone()))
                .collect();
            let mut paths: Vec<Option<AuthPath>> = placed.iter().map(|_| None).collect();
            let wanted: std::collections::BTreeSet<usize> =
                placed.iter().map(|(subtree, _)| *subtree).collect();
            // The leaves are most of a rebuild's memory: each subtree takes
            // its own out of the scan's, and the fold unpacks them one by one.
            let mut members: std::collections::BTreeMap<usize, Vec<KeptCoin>> = Default::default();
            for coin in kept {
                if wanted.contains(&coin.subtree) {
                    members.entry(coin.subtree).or_default().push(coin);
                }
            }
            for subtree_at in wanted {
                let subtree = &subtrees[subtree_at];
                let mask = (1u64 << subtree.level) - 1;
                let members = members.remove(&subtree_at).unwrap_or_default();
                let leaves: Vec<_> = covered_coins(members, subtree.coins)?
                    .into_iter()
                    .map(|coin| (coin.position & mask, coin.leaf))
                    .collect();
                let targets: Vec<(usize, u64)> = placed
                    .iter()
                    .enumerate()
                    .filter(|(_, (at, _))| *at == subtree_at)
                    .map(|(i, (_, position))| (i, position & mask))
                    .collect();
                if targets
                    .iter()
                    .any(|(_, local)| leaves.binary_search_by_key(local, |(at, _)| *at).is_err())
                {
                    return Err(StaleWitness(
                        "a selected coin is newer than its subtree's report".into(),
                    )
                    .into());
                }
                let locals: Vec<u64> = targets.iter().map(|(_, local)| *local).collect();
                let (rebuilt, inner) = sharded_tree::subtree_paths_from(
                    &context,
                    subtree.level,
                    &leaves,
                    |leaf| Node::from_bytes(&leaf[..]).map_err(|_| TreeError::Encoding),
                    &locals,
                )
                .map_err(|e| anyhow::anyhow!("subtree rebuild: {e:?}"))?;
                if rebuilt != subtree.root {
                    return Err(StaleWitness(
                        "the scanned coins do not rebuild their subtree's reported root".into(),
                    )
                    .into());
                }
                // The whole application rebuilt as one tree needs no fold.
                let fold = if whole_tree {
                    AuthPath {
                        siblings: Vec::new(),
                        right: Vec::new(),
                    }
                } else {
                    sharded_tree::fold_sparse_auth_path(
                        &context,
                        usize::from(coin_blocks::DEPTH),
                        &fold_nodes,
                        (subtree.level, subtree.index),
                    )
                    .map_err(|e| anyhow::anyhow!("fold path: {e:?}"))?
                };
                for ((i, _), mut path) in targets.into_iter().zip(inner) {
                    path.siblings.extend(fold.siblings.iter().cloned());
                    path.right.extend(fold.right.iter().copied());
                    paths[i] = Some(path);
                }
            }
            paths
                .into_iter()
                .map(|path| {
                    path.ok_or_else(|| anyhow::anyhow!("selected coin left without a path"))
                })
                .collect()
        })
        .await??;
        Ok((root, paths))
    }

    /// Check each selected coin's path leads from its committed leaf to `root`
    /// at the root's depth.
    fn verify_paths(
        &self,
        coins: &[([u8; 32], &Output)],
        root: &quil_lattice_ct::confidential::coin_tree::RootRecord,
        paths: &[quil_lattice_ct::confidential::coin_tree::AuthPath],
    ) -> anyhow::Result<()> {
        use quil_lattice_ct::confidential::relation::membership::{MembershipKey, Node};
        anyhow::ensure!(
            root.context == self.context,
            "witness root context mismatch"
        );
        anyhow::ensure!(paths.len() == coins.len(), "witness count mismatch");
        let key = MembershipKey::derive(&self.context);
        for ((_, output), path) in coins.iter().zip(paths) {
            anyhow::ensure!(
                path.siblings.len() == usize::from(root.depth)
                    && path.right.len() == usize::from(root.depth),
                "witness depth mismatch"
            );
            let owner = Node::from_identity_bytes(&output.owner)
                .map_err(|e| anyhow::anyhow!("coin owner: {e:?}"))?;
            let mut node = key.leaf(&owner, &output.commitment);
            for (sibling, &right) in path.siblings.iter().zip(&path.right) {
                node = if right {
                    key.parent(sibling, &node)
                } else {
                    key.parent(&node, sibling)
                };
            }
            anyhow::ensure!(
                node == root.root,
                "witness does not authenticate selected coin"
            );
        }
        Ok(())
    }

    pub(super) fn address(&self) -> &RecipientAddress {
        &self.address
    }

    /// The address to give payers, refused with the reason for a wallet
    /// that has only the key of earlier releases, whose address names its
    /// node.
    pub(super) fn printable_address(&self) -> anyhow::Result<&RecipientAddress> {
        match &self.no_address {
            Some(reason) => Err(anyhow::anyhow!("no address to print: {reason}")),
            None => Ok(&self.address),
        }
    }

    /// How output names this wallet as the payee of its own payments (a
    /// mint's preview and its action-log record): its printable address in
    /// hex, or for a wallet that prints none, its fingerprint alone.
    #[cfg(feature = "native-proof")]
    fn own_payee(&self) -> String {
        match self.printable_address() {
            Ok(address) => format!("0x{}", hex::encode(address.encode())),
            Err(_) => format!(
                "fingerprint {} (its address names this node, so none is printed; `qclient \
                 token confidential-address` says why)",
                address_fingerprint(&self.address)
            ),
        }
    }

    pub(super) fn open(&self, output: &Output) -> anyhow::Result<OpenedOutput> {
        self.open_memo(output)
            .map_err(|e| anyhow::anyhow!("memo: {e:?}"))
    }

    /// Open `output` with each key of this wallet, its own first: a coin
    /// paid to the address of an older key opens too. Another key fails
    /// only at authentication, so any other error is the coin's.
    fn open_memo(&self, output: &Output) -> Result<OpenedOutput, MemoError> {
        let mut opened = open_output_with_keys(
            self.opening_keys(),
            &self.kem_secret,
            &self.recipient,
            output,
        );
        for older in &self.older {
            if !matches!(opened, Err(MemoError::Authentication)) {
                break;
            }
            let keys = older
                .opening
                .get_or_init(|| OpeningKeys::derive(&self.context, &older.recipient));
            opened = open_output_with_keys(keys, &older.kem_secret, &older.recipient, output);
        }
        opened
    }

    /// Open an escrow's recovery memo with each key of this wallet, its own
    /// first, as [`Self::open_memo`] opens a coin.
    fn open_escrow(
        &self,
        commitment: &quil_lattice_ct::confidential::AmountCommitment,
        recovery: &quil_lattice_ct::confidential::memo::EscrowRecoveryMemo,
    ) -> Result<quil_lattice_ct::confidential::memo::OpenedEscrow, MemoError> {
        use quil_lattice_ct::confidential::memo::open_escrow_recovery;
        let mut opened = open_escrow_recovery(
            &self.context,
            &self.kem_secret,
            &self.recipient,
            commitment,
            recovery,
        );
        for older in &self.older {
            if !matches!(opened, Err(MemoError::Authentication)) {
                break;
            }
            opened = open_escrow_recovery(
                &self.context,
                &older.kem_secret,
                &older.recipient,
                commitment,
                recovery,
            );
        }
        opened
    }

    fn opening_keys(&self) -> &OpeningKeys {
        self.opening.get_or_init(|| {
            #[cfg(test)]
            KEY_DERIVATIONS.with(|n| n.set(n.get() + 1));
            OpeningKeys::derive(&self.context, &self.recipient)
        })
    }
}

fn identifier(value: &str) -> anyhow::Result<[u8; 32]> {
    let bytes = hex::decode(value.strip_prefix("0x").unwrap_or(value))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("identifier must contain exactly 32 bytes"))
}

/// Wallet-side circuit dimensions: the compiled network policy the node
/// enforces, so wallet and node cannot drift.
#[cfg(feature = "native-proof")]
fn compile_limits() -> quil_lattice_ct::confidential::transfer::CompileLimits {
    // Limits are identical across networks; network 0 is the canonical source.
    quil_execution::token_intrinsic::dispatch::TokenPolicy::for_network(0).limits
}

/// The network's minimum proof-bound QUIL fee, used when a command omits `--fee`.
#[cfg(feature = "native-proof")]
/// Reserve a proof-bound fee before proving. The charge is the shared
/// world-state-growth price applied to the bytes the operation's admission
/// will stage (`token_intrinsic::cost`); the wallet prices the operation's
/// shape exactly, so no payload budget or compiled minimum is involved.
/// Explicit fees bypass estimation. A missing quote never becomes a default:
/// that would prepare a transaction known to be underpriced.
#[cfg(feature = "native-proof")]
pub(super) async fn quoted_quil_fee(
    tc: &TokenCtx,
    explicit: Option<u128>,
    shape: quil_execution::token_intrinsic::cost::Shape,
    global_venue: bool,
) -> anyhow::Result<u128> {
    if let Some(fee) = explicit {
        return Ok(fee);
    }
    let policy = quil_execution::token_intrinsic::dispatch::TokenPolicy::for_network(
        tc.node_config.p2p.network,
    );
    let context = quil_lattice_ct::confidential::transfer::parameter_context(
        &policy.network,
        &quil_execution::domains::QUIL_TOKEN,
    );
    let cost = quil_execution::token_intrinsic::cost::shape_growth(&context, shape)?;
    quoted_quil_fee_for_cost(tc, None, cost, global_venue).await
}

/// [`quoted_quil_fee`] for an operation whose state growth is already known.
/// The quote comes from the configured node, which also takes the submission,
/// never from a `--read-rpc` node, and is bounded by `--max-fee`.
#[cfg(feature = "native-proof")]
pub(super) async fn quoted_quil_fee_for_cost(
    tc: &TokenCtx,
    explicit: Option<u128>,
    cost: u64,
    global_venue: bool,
) -> anyhow::Result<u128> {
    if let Some(fee) = explicit {
        return Ok(fee);
    }
    let policy = quil_execution::token_intrinsic::dispatch::TokenPolicy::for_network(
        tc.node_config.p2p.network,
    );
    let quote = crate::retry::quote(
        &tc.connect_submit().await?,
        quil_types::proto::node::GetTokenFeeQuoteRequest {
            application: quil_execution::domains::QUIL_TOKEN.to_vec(),
            max_payload_bytes: cost,
            global_venue,
        },
    )
    .await
    .map_err(|e| {
        anyhow::anyhow!(
            "fee estimate unavailable from the configured node: {e}; provide an explicit --fee"
        )
    })?
    .into_inner();
    anyhow::ensure!(
        !global_venue || quote.global_execution,
        "global venue fee quote was not priced for global execution"
    );
    let charge = checked_quil_fee_quote(&quote, &policy.network, cost)?;
    let fee = with_fee_headroom(charge)?;
    super::output::line(fee_line(
        fee,
        cost,
        charge,
        quote.observed_frame,
        crate::verbosity::on(),
    ));
    check_automatic_fee("estimated fee", fee, tc.max_fee)?;
    Ok(fee)
}

/// The quoted fee in QUIL; `verbose` adds base units and how the quote was
/// derived: state growth, snapshot frame, charge and headroom.
#[cfg(feature = "native-proof")]
fn fee_line(fee: u128, cost: u64, charge: u128, frame: u64, verbose: bool) -> String {
    if !verbose {
        return format!("Estimated fee: {} QUIL", super::balance::quil_brief(fee));
    }
    format!(
        "Estimated fee: {} QUIL ({fee} base units for {cost} bytes of state growth; snapshot frame {frame}; {charge} at the snapshot plus {AUTOMATIC_FEE_HEADROOM_PERCENT}% for fee-vote movement before inclusion)",
        super::balance::quil_amount(fee)
    )
}

/// Refuse a quoted amount above the automatic fee limit. A quote's pricing
/// inputs are the serving node's word; the limit bounds what a wrong quote can
/// take from the wallet without the operator's explicit approval.
#[cfg(feature = "native-proof")]
fn check_automatic_fee(what: &str, amount: u128, max_fee: u128) -> anyhow::Result<()> {
    anyhow::ensure!(
        amount <= max_fee,
        "the {what} of {amount} base units exceeds the automatic fee limit of {max_fee} \
         base units; check the quote against a node you trust, then raise the limit with \
         --max-fee or QUILIBRIUM_MAX_FEE"
    );
    Ok(())
}

/// Headroom an automatic fee carries over the quoted charge. The fee
/// multiplier vote is a moving average that can rise between quoting, proving
/// and inclusion; paying the exact snapshot charge makes a transaction fail its
/// post-proving refresh (or admission) whenever the vote ticks up. The excess is
/// paid to the shard's provers like the rest of the fee. Explicit fees are exact.
pub(super) const AUTOMATIC_FEE_HEADROOM_PERCENT: u128 = 10;

pub(super) fn with_fee_headroom(charge: u128) -> anyhow::Result<u128> {
    let headroom = charge
        .checked_mul(AUTOMATIC_FEE_HEADROOM_PERCENT)
        .map(|scaled| scaled.div_ceil(100))
        .ok_or_else(|| anyhow::anyhow!("fee exceeds the token amount range"))?;
    charge
        .checked_add(headroom)
        .ok_or_else(|| anyhow::anyhow!("fee exceeds the token amount range"))
}

/// Validate a quote against its own pricing inputs and return the exact
/// charge for `cost` bytes of state growth at that snapshot.
#[cfg(feature = "native-proof")]
fn checked_quil_fee_quote(
    quote: &quil_types::proto::node::GetTokenFeeQuoteResponse,
    network: &[u8; 32],
    cost: u64,
) -> anyhow::Result<u128> {
    anyhow::ensure!(
        quote.network.as_slice() == network.as_slice()
            && quote.application.as_slice() == quil_execution::domains::QUIL_TOKEN.as_slice()
            && quote.max_payload_bytes == cost
            && cost > 0
            && cost < 1 << 20,
        "fee quote context does not match request"
    );
    let budget = u128::from_be_bytes(
        quote
            .fee_budget
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("fee quote amount must be exactly 16 bytes"))?,
    );
    let selector = quil_execution::pricing::network_selector(network)
        .ok_or_else(|| anyhow::anyhow!("invalid network identifier"))?;
    let expected = quil_execution::pricing::fee_budget_for_payload_limit(
        selector,
        quote.difficulty,
        quote.world_state_bytes,
        cost,
        quote.fee_multiplier_vote,
    )?;
    anyhow::ensure!(
        num_bigint::BigInt::from(budget) == expected,
        "fee quote arithmetic does not match pricing inputs"
    );
    // Every priced QUIL operation is charged at the global venue's vote of one;
    // a quote with an application-shard vote prices something else.
    anyhow::ensure!(
        quote.global_execution && quote.fee_multiplier_vote == 1,
        "QUIL fee quote is not priced at the global venue's vote of one"
    );
    let cost = num_bigint::BigInt::from(cost);
    let required = quil_execution::pricing::fee_multiplier_for_cost(
        selector,
        quote.difficulty,
        quote.world_state_bytes,
        &cost,
        quote.fee_multiplier_vote,
    )? * &cost;
    anyhow::ensure!(
        required <= expected,
        "fee quote budget does not cover the exact charge"
    );
    required
        .to_string()
        .parse::<u128>()
        .map_err(|_| anyhow::anyhow!("fee exceeds the token amount range"))
}

/// Refresh an available venue quote after proving. A finished proof is never
/// thrown away for a quote the node cannot give now: busy (retried first),
/// unavailable, unsupported, slow or interrupted leave submission possible
/// with the supplied fee, which the node validates; they do not certify
/// affordability. The node's refusals of the request (invalid, failed
/// precondition, internal, unauthenticated) and a quote that shows the fee
/// moved ([`FeeMoved`]) fail.
#[cfg(feature = "native-proof")]
async fn refresh_submission_fee(
    tc: &TokenCtx,
    client: &mut quil_types::proto::node::node_service_client::NodeServiceClient<
        tonic::transport::Channel,
    >,
    bytes: &[u8],
) -> anyhow::Result<()> {
    use quil_execution::token_intrinsic::{cost, wire};
    let application = wire::domain(bytes)?;
    let tp = u32::from_be_bytes(bytes[..4].try_into().unwrap());
    if application != quil_execution::domains::QUIL_TOKEN
        || !matches!(tp, 0x0512 | 0x0513 | 0x0514 | 0x0515 | 0x0516 | 0x0518)
    {
        return Ok(());
    }
    let cost = cost::state_growth(bytes)?;
    let policy = quil_execution::token_intrinsic::dispatch::TokenPolicy::for_network(
        tc.node_config.p2p.network,
    );
    refresh_fee_quote(
        client,
        &policy.network,
        application,
        cost,
        // Reward mint authorizations execute in the global venue.
        tp == quil_execution::token_intrinsic::constants::TYPE_LATTICE_MINT,
        wire::fee(bytes)?,
    )
    .await
}

/// Quote `cost` bytes of growth for `application` and check that `paid`
/// still covers it.
#[cfg(feature = "native-proof")]
async fn refresh_fee_quote(
    client: &mut quil_types::proto::node::node_service_client::NodeServiceClient<
        tonic::transport::Channel,
    >,
    network: &[u8; 32],
    application: [u8; 32],
    cost: u64,
    global_venue: bool,
    paid: u128,
) -> anyhow::Result<()> {
    let quote = match crate::retry::quote(
        client,
        quil_types::proto::node::GetTokenFeeQuoteRequest {
            application: application.to_vec(),
            max_payload_bytes: cost,
            global_venue,
        },
    )
    .await
    {
        Ok(response) => response.into_inner(),
        Err(error) if crate::retry::cannot_quote(error.code()) => {
            super::output::detail(format!(
                "Fee refresh unavailable ({}); submitting the supplied fee for node validation.",
                error.code()
            ));
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    check_submission_fee_quote(&quote, network, cost, paid)
}

/// The fee a finished proof carries no longer covers a fresh quote. Only this
/// failure is answered by quoting again and proving again.
#[cfg(feature = "native-proof")]
#[derive(Debug)]
struct FeeMoved(String);

#[cfg(feature = "native-proof")]
impl std::fmt::Display for FeeMoved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(feature = "native-proof")]
impl std::error::Error for FeeMoved {}

/// Rebuilds (and re-proofs) a command makes after the fee moved.
#[cfg(feature = "native-proof")]
const FEE_REBUILDS: usize = 3;

/// Whether to prove again after `error` on the `attempt`th build: only when an
/// automatic fee was quoted and a fresh quote shows it moved. A failed or
/// refused quote never costs a second proof.
#[cfg(feature = "native-proof")]
fn fee_moved_rebuild(requested_fee: Option<u128>, attempt: usize, error: &anyhow::Error) -> bool {
    requested_fee.is_none() && attempt < FEE_REBUILDS && error.is::<FeeMoved>()
}

/// The line a rebuild after a fee move prints; `verbose` adds the amounts.
#[cfg(feature = "native-proof")]
fn fee_moved_line(error: &anyhow::Error, verbose: bool) -> String {
    let line = "The fee rose while proving; re-quoting and proving again.";
    if verbose {
        format!("{line} ({error})")
    } else {
        line.into()
    }
}

#[cfg(feature = "native-proof")]
fn check_submission_fee_quote(
    quote: &quil_types::proto::node::GetTokenFeeQuoteResponse,
    network: &[u8; 32],
    cost: u64,
    paid: u128,
) -> anyhow::Result<()> {
    let required = checked_quil_fee_quote(quote, network, cost)?;
    if paid < required {
        return Err(anyhow::Error::new(FeeMoved(format!(
            "fee changed while preparing transaction: supplied {paid}, snapshot requires {required} for {cost} bytes of state growth; rebuild with an adequate --fee"
        ))));
    }
    Ok(())
}

/// Native submission-accounting budget for wallet proving; not an RSS cap.
#[cfg(feature = "native-proof")]
fn native_budget() -> quil_lattice_ct::confidential::relation::backend::native::NativeBudget {
    quil_execution::token_intrinsic::dispatch::TokenPolicy::for_network(0).native_budget
}

/// Default escrow lifetime when no refund frame is given: ~1 day at 10 s/frame
/// from the node's current global head (same default as the legacy command).
const DEFAULT_REFUND_FRAMES: u64 = 8640;

/// Confidential escrow (pending) address: the recipient's confidential address
/// followed by its Falcon claim authority key.
pub(super) fn encode_escrow_address(
    address: &RecipientAddress,
    falcon_public: &[u8],
) -> anyhow::Result<String> {
    anyhow::ensure!(
        falcon_public.len() == quil_crypto::FALCON_PUBLIC_KEY_LEN,
        "invalid escrow authority key length"
    );
    let mut bytes = address.encode().to_vec();
    bytes.extend_from_slice(falcon_public);
    Ok(format!("0x{}", hex::encode(bytes)))
}

pub(super) fn parse_escrow_address(
    value: &str,
    context: &[u8; 32],
) -> anyhow::Result<(RecipientAddress, [u8; quil_crypto::FALCON_PUBLIC_KEY_LEN])> {
    use quil_lattice_ct::confidential::address::ADDRESS_BYTES;
    let bytes = hex::decode(value.strip_prefix("0x").unwrap_or(value))?;
    anyhow::ensure!(
        bytes.len() == ADDRESS_BYTES + quil_crypto::FALCON_PUBLIC_KEY_LEN,
        "escrow address must be a confidential address followed by a Falcon public key"
    );
    let address = RecipientAddress::decode(&bytes[..ADDRESS_BYTES], context)
        .map_err(|e| anyhow::anyhow!("escrow recipient address: {e:?}"))?;
    let authority = bytes[ADDRESS_BYTES..]
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid escrow authority key"))?;
    Ok((address, authority))
}

fn parse_recipient(value: &str, context: &[u8; 32]) -> anyhow::Result<RecipientAddress> {
    RecipientAddress::decode(
        &hex::decode(value.strip_prefix("0x").unwrap_or(value))?,
        context,
    )
    .map_err(|e| anyhow::anyhow!("recipient address: {e:?}"))
}

/// The keystore entry holding a config's wallet key (sntrup761): created by
/// qclient on first use ([`ensure_wallet_key`]), never by a node, and
/// published by none, so the address it seeds names no node.
const WALLET_KEY: &str = "q-wallet-key";

/// The wallet key of earlier releases: the node's onion key, which every
/// node publishes in its PeerInfo. Its coins still open; no address is
/// ever printed for it again.
const OLDER_WALLET_KEY: &str = "q-onion-key";

/// The recipient secret a wallet's sntrup761 key seeds, once its public
/// and secret halves are shown to match.
fn wallet_recipient(
    context: &[u8; 32],
    public: &[u8],
    secret: &[u8],
) -> anyhow::Result<RecipientSecret> {
    anyhow::ensure!(
        public.len() == sntrup761::SNTRUP761_PUBLIC_KEY_LEN
            && secret.len() == sntrup761::SNTRUP761_SECRET_KEY_LEN,
        "invalid wallet NTRU key lengths"
    );
    // Refuse to print an address whose memo key cannot be opened by this
    // wallet. This is a local key-consistency check, not address authentication.
    let (expected, ciphertext) = sntrup761::encapsulate(public)?;
    let expected = Zeroizing::new(expected);
    let recovered = Zeroizing::new(sntrup761::decapsulate(&ciphertext, secret)?);
    anyhow::ensure!(
        *expected == *recovered,
        "wallet NTRU public and secret keys do not match"
    );
    let mut hash = Shake256::default();
    hash.update(b"quil/coin/wallet-recipient/v3\0");
    hash.update(&(secret.len() as u64).to_le_bytes());
    hash.update(secret);
    let mut seed = Zeroizing::new([0u8; 32]);
    hash.finalize_xof().read(seed.as_mut());
    Ok(RecipientSecret::from_seed(context, &seed))
}

/// Create the wallet key in a keystore that has none. Only a keystore with
/// a key that decrypts with the config's `encryptionKey` receives it: a
/// missing or empty file most likely means a wrong `keyManagerFile.path`,
/// and a key there would start a wallet nobody backs up. An existing key is
/// never replaced, even one that does not decrypt, and two runs sharing the
/// keystore never both create one. `older`: the keystore holds the wallet
/// key of earlier releases, whose address named the node.
fn ensure_wallet_key(tc: &TokenCtx, older: bool) -> anyhow::Result<()> {
    if tc
        .key_manager
        .public_key_by_id(WALLET_KEY)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .is_some()
    {
        return Ok(());
    }
    let keystore = crate::keys::describe_keystore(&tc.node_config, &tc.config_dir);
    anyhow::ensure!(
        crate::keys::keystore_access(&tc.key_manager) == crate::keys::KeystoreAccess::Readable,
        "keystore {keystore} holds no {WALLET_KEY} wallet key, and no key that decrypts with \
         key.keyManagerFile.encryptionKey of this config to show it is this config's \
         keystore; qclient creates a wallet key only there: check key.keyManagerFile.path"
    );
    let created = tc
        .key_manager
        .create_agreement_key_once(WALLET_KEY, 9)
        .map_err(|e| {
            anyhow::anyhow!("create the {WALLET_KEY} wallet key in keystore {keystore}: {e}")
        })?;
    if created {
        eprintln!(
            "Created {WALLET_KEY}, the wallet key of this config, in keystore {keystore}. Coins \
             shielded or sent to this wallet can be spent only with this keys.yml and that \
             config's encryptionKey: back up both."
        );
    }
    if created && older {
        eprintln!(
            "`token address` now prints the address of {WALLET_KEY}, which names no node. The \
             earlier address carried this keystore's {OLDER_WALLET_KEY}, which the node \
             publishes to every peer: give out only the new one. Coins sent to the earlier \
             address still list and spend."
        );
    }
    Ok(())
}

/// Short public fingerprint of a confidential address: 12 hex digits of a
/// domain-separated hash. Names a recipient in output without printing the
/// full address.
pub(super) fn address_fingerprint(address: &RecipientAddress) -> String {
    let mut hash = Shake256::default();
    hash.update(b"quil/client/address-fingerprint/v1\0");
    hash.update(&address.encode());
    let mut out = [0u8; 6];
    hash.finalize_xof().read(&mut out);
    hex::encode(out)
}

#[cfg(all(test, feature = "native-proof"))]
impl TokenCtx {
    /// A new wallet's QUIL address on this network, as `--recipient` takes it.
    pub(crate) fn another_quil_address(&self) -> String {
        let network = quil_lattice_ct::confidential::transfer::network_identifier(
            self.node_config.p2p.network,
        );
        let keys = sntrup761::Sntrup761KeyPair::generate();
        let wallet = RecipientWallet::from_keys(
            &network,
            &quil_execution::domains::QUIL_TOKEN,
            &keys.public,
            Zeroizing::new(keys.secret),
        )
        .unwrap();
        format!("0x{}", hex::encode(wallet.address().encode()))
    }
}

/// Who a shield pays: the `--recipient` address, or this wallet.
pub(super) struct ShieldRecipient {
    pub(super) address: RecipientAddress,
    /// Output label: names the recipient by fingerprint only.
    pub(super) label: String,
}

/// Resolve `--recipient` for a shield. The address must decode under this
/// node's network and token context; any failure is returned before a proof
/// is made. `None` pays `wallet`. The error never echoes the input.
pub(super) fn shield_recipient(
    wallet: &RecipientWallet,
    value: Option<&str>,
) -> anyhow::Result<ShieldRecipient> {
    use quil_lattice_ct::confidential::address::AddressError;
    let Some(value) = value else {
        let address = wallet.address().clone();
        let label = format!("this wallet ({})", address_fingerprint(&address));
        return Ok(ShieldRecipient { address, label });
    };
    let value = value.trim();
    let bytes = hex::decode(value.strip_prefix("0x").unwrap_or(value)).map_err(|_| {
        anyhow::anyhow!(
            "--recipient must be the hexadecimal address printed by `token confidential-address`"
        )
    })?;
    let address = RecipientAddress::decode(&bytes, &wallet.context).map_err(|e| match e {
        AddressError::Context => anyhow::anyhow!(
            "--recipient is an address for a different network or token than this node"
        ),
        AddressError::Version => anyhow::anyhow!("--recipient is not a confidential address"),
        AddressError::Length => {
            anyhow::anyhow!("--recipient has the wrong length for a confidential address")
        }
    })?;
    let label = format!("recipient {}", address_fingerprint(&address));
    Ok(ShieldRecipient { address, label })
}

/// The keystore Falcon key used as escrow and reward authority.
fn falcon_signer(tc: &TokenCtx) -> anyhow::Result<std::sync::Arc<quil_crypto::FalconSigner>> {
    let secret = Zeroizing::new(tc.key_manager.get_secret_key_bytes_by_id("q-prover-key")?);
    let public = tc.key_manager.get_public_key_bytes_by_id("q-prover-key")?;
    anyhow::ensure!(
        secret.len() == quil_crypto::FALCON_SIGNING_KEY_LEN
            && public.len() == quil_crypto::FALCON_PUBLIC_KEY_LEN,
        "invalid Falcon authority key encoding"
    );
    anyhow::ensure!(
        quil_crypto::falcon_public_from_signing_key(&secret).as_deref() == Some(public.as_slice()),
        "Falcon authority keypair does not match"
    );
    Ok(std::sync::Arc::new(quil_crypto::FalconSigner::from_bytes(
        &secret, &public,
    )))
}

/// The legacy Ed448 peer identity that owns transparent (legacy) coins.
fn legacy_owner_signer(
    tc: &TokenCtx,
) -> anyhow::Result<std::sync::Arc<dyn quil_types::crypto::Signer>> {
    let raw = Zeroizing::new(hex::decode(&tc.node_config.p2p.peer_priv_key)?);
    anyhow::ensure!(
        raw.len() == 114,
        "peer key must be 57-byte seed plus 57-byte public key"
    );
    Ok(std::sync::Arc::new(quil_crypto::Ed448Signer::from_bytes(
        &raw[..57],
        &raw[57..],
    )?))
}

/// Output amounts for splitting one coin: the requested pieces plus any
/// remainder, bounded by the circuit's output limit. Overflow-safe.
pub(super) fn split_amounts(
    coin: u128,
    pieces: &[u128],
    fee: u128,
    max_outputs: usize,
) -> anyhow::Result<Vec<u128>> {
    anyhow::ensure!(
        !pieces.is_empty() && pieces.iter().all(|piece| *piece > 0),
        "split pieces must be positive"
    );
    let spent = pieces
        .iter()
        .try_fold(fee, |sum, piece| sum.checked_add(*piece))
        .ok_or_else(|| anyhow::anyhow!("split total overflows"))?;
    let remainder = coin
        .checked_sub(spent)
        .ok_or_else(|| anyhow::anyhow!("split pieces plus fee exceed the coin"))?;
    let mut amounts = pieces.to_vec();
    if remainder > 0 {
        amounts.push(remainder);
    }
    anyhow::ensure!(amounts.len() <= max_outputs,
        "one split produces at most {max_outputs} coins including the remainder; split again from a resulting coin");
    Ok(amounts)
}

/// Coins to merge: the requested addresses, or the largest coins when none are
/// named, bounded by the circuit's input limit. Returns the checked total.
pub(super) fn merge_selection(
    mut coins: Vec<OwnedCoin>,
    requested: &[[u8; 32]],
    max_inputs: usize,
) -> anyhow::Result<(Vec<OwnedCoin>, u128)> {
    coins.retain(|coin| *coin.amount > 0);
    let selected: Vec<OwnedCoin> = if requested.is_empty() {
        coins.sort_by(|a, b| (*b.amount).cmp(&*a.amount).then(a.address.cmp(&b.address)));
        coins.into_iter().take(max_inputs).collect()
    } else {
        let mut selected = Vec::with_capacity(requested.len());
        for address in requested {
            let index = coins
                .iter()
                .position(|coin| coin.address == *address)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "coin 0x{} is not an unspent coin of this wallet",
                        hex::encode(address)
                    )
                })?;
            selected.push(coins.swap_remove(index));
        }
        selected
    };
    anyhow::ensure!(
        selected.len() >= 2,
        "merging requires at least two unspent coins"
    );
    anyhow::ensure!(
        selected.len() <= max_inputs,
        "merge at most {max_inputs} coins per transaction"
    );
    let total = selected
        .iter()
        .try_fold(0u128, |sum, coin| sum.checked_add(*coin.amount))
        .ok_or_else(|| anyhow::anyhow!("merged total overflows"))?;
    Ok((selected, total))
}

/// `token merge --batch`'s journal in the config directory: one
/// `<unix seconds> <address hex>` line per coin of each submitted merge.
/// Later runs leave a coin it lists for two hours
/// (`legacy::SUBMITTED_EXCLUSION_SECS`).
#[cfg(feature = "native-proof")]
pub(super) const MERGE_JOURNAL: &str = "token-merge-journal.txt";

/// Roots GLOBAL may publish after the coin root a batch merge cites before
/// the wallet refuses to submit it ([`RootLimit::HalfHistory`]): half the
/// history admission checks a spend's root against, the other half left for
/// that spend's inclusion. Only a batch merge after its scan's first
/// submitted merge keeps this margin. GLOBAL may
/// publish more than one root per frame: each certified shard header in a
/// frame materializes its shard's report (`materialize_report` per header
/// op, quil-execution global_intrinsic/intrinsic.rs:3509; a globally
/// executed application's at token_intrinsic/commit_apply.rs:165) and each
/// changed report publishes a root, so the rate per proof is not bounded by
/// the frame rate. A single
/// operation therefore refuses only an evicted root ([`RootLimit::Retained`]):
/// a margin would refuse a finished spend admission may still take. So does
/// a batch's first merge from a fresh scan, which a rescan cannot make
/// younger; a later merge of the batch rescans on a refusal, so its margin
/// costs a reproof, never a refused spend.
#[cfg(feature = "native-proof")]
pub(super) const SUBMIT_ROOT_MAX_AGE: usize =
    quil_execution::token_intrinsic::roots::HISTORY_LIMIT / 2;

/// `token merge --batch`'s plan over one scan's coins: `coins` largest
/// first (address breaks ties), cut into disjoint groups of at most the
/// circuit's inputs.
#[cfg(feature = "native-proof")]
#[derive(Default)]
pub(super) struct MergePlan {
    pub(super) coins: Vec<OwnedCoin>,
    /// Each merge's coins (a range of `coins`) and their total.
    pub(super) groups: Vec<(std::ops::Range<usize>, u128)>,
    /// Coins left out as submitted earlier (the journal, this run).
    pub(super) excluded: usize,
    /// Groups whose total does not exceed the fee, left unmerged.
    pub(super) below_fee: usize,
    /// A last coin with no other to merge with.
    pub(super) lone: usize,
}

/// Plan merges of `coins` but those in `exclude`: largest first, each group
/// the next `max_inputs` coins; a last group of one coin is left, as is any
/// group whose total does not exceed `fee`.
#[cfg(feature = "native-proof")]
pub(super) fn merge_plan(
    mut coins: Vec<OwnedCoin>,
    exclude: &std::collections::BTreeSet<[u8; 32]>,
    max_inputs: usize,
    fee: u128,
) -> anyhow::Result<MergePlan> {
    anyhow::ensure!(max_inputs >= 2, "a merge needs at least two inputs");
    coins.retain(|coin| *coin.amount > 0);
    let listed = coins.len();
    coins.retain(|coin| !exclude.contains(&coin.address));
    let excluded = listed - coins.len();
    coins.sort_by(|a, b| (*b.amount).cmp(&*a.amount).then(a.address.cmp(&b.address)));
    let mut plan = MergePlan {
        excluded,
        ..MergePlan::default()
    };
    let mut start = 0;
    while start < coins.len() {
        let end = start.saturating_add(max_inputs).min(coins.len());
        let group = start..end;
        start = end;
        if group.len() < 2 {
            plan.lone += group.len();
            continue;
        }
        let total = coins[group.clone()]
            .iter()
            .try_fold(0u128, |sum, coin| sum.checked_add(*coin.amount))
            .ok_or_else(|| anyhow::anyhow!("merged total overflows"))?;
        if total <= fee {
            plan.below_fee += 1;
            continue;
        }
        plan.groups.push((group, total));
    }
    plan.coins = coins;
    Ok(plan)
}

/// How many of `groups` (each a spend's coin addresses), in order, one
/// witness pass serves: the most whose coins' candidate subtrees
/// ([`candidate_subtrees`]) report at most `cap` coins together, each
/// subtree once ([`RecipientWallet::witness_pass`]). The first group is
/// taken whatever its subtrees report, as is a later one that adds no coin
/// to those already held. The only refusal by coin count: a first group
/// over [`MAX_SPEND_SUBTREE_COINS`], a single spend's as a batch's. With no
/// index (`None`) one tree holds every coin, whichever are spent: all
/// groups, and the rebuild bounds the whole tree.
fn segment_groups<'a, G>(
    subtrees: Option<&[ReportedSubtree]>,
    groups: impl IntoIterator<Item = G>,
    cap: usize,
) -> anyhow::Result<usize>
where
    G: IntoIterator<Item = &'a [u8; 32]>,
{
    let Some(subtrees) = subtrees else {
        return Ok(groups.into_iter().count());
    };
    let count = |cap: usize| u64::try_from(cap).unwrap_or(u64::MAX);
    let mut held = std::collections::BTreeSet::new();
    let mut coins = 0u64;
    let mut taken = 0;
    for group in groups {
        let before = coins;
        for i in candidate_subtrees(subtrees, group) {
            if held.insert(i) {
                coins = coins.saturating_add(subtrees[i].coins);
            }
        }
        if taken == 0 && coins > count(MAX_SPEND_SUBTREE_COINS) {
            return Err(witness_cap_exceeded(MAX_SPEND_SUBTREE_COINS));
        }
        if taken > 0 && coins > before && coins > count(cap) {
            break;
        }
        taken += 1;
    }
    Ok(taken)
}

/// [`segment_groups`] of a witness pass's `groups` on `accumulator`.
fn segment_of(
    accumulator: Option<&Accumulator>,
    groups: &[&[([u8; 32], &Output)]],
    cap: usize,
) -> anyhow::Result<usize> {
    segment_groups(
        accumulator.map(|accumulator| accumulator.subtrees.as_slice()),
        groups
            .iter()
            .map(|group| group.iter().map(|(address, _)| address)),
        cap,
    )
}

/// What GLOBAL's root history says of a cited coin root.
#[cfg(feature = "native-proof")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RootAge {
    /// No root history record: the node serves none, or the application
    /// never reported. Only admission can tell.
    Unknown,
    /// Retained; the roots published after it (0 while current).
    Retained(usize),
    /// No longer in the history.
    Evicted,
}

/// How old a cited root a submission takes ([`SUBMIT_ROOT_MAX_AGE`] says
/// why the two differ).
#[cfg(feature = "native-proof")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RootLimit {
    /// Any root GLOBAL's history retains: a single operation, or a batch's
    /// first merge from a fresh scan.
    Retained,
    /// At most [`SUBMIT_ROOT_MAX_AGE`] roots old: a batch merge after its
    /// scan's first submitted one, which rescans when refused.
    HalfHistory,
}

/// The refusal of an operation citing a root of `age` under `limit`: evicted,
/// or for [`RootLimit::HalfHistory`] over [`SUBMIT_ROOT_MAX_AGE`]. An unknown
/// age is admission's call.
#[cfg(feature = "native-proof")]
pub(super) fn stale_root(age: RootAge, limit: RootLimit) -> Option<StaleRoot> {
    match age {
        RootAge::Retained(age) if limit == RootLimit::HalfHistory && age > SUBMIT_ROOT_MAX_AGE => {
            Some(StaleRoot(Some(age)))
        }
        RootAge::Evicted => Some(StaleRoot(None)),
        RootAge::Unknown | RootAge::Retained(_) => None,
    }
}

/// The one form of a proved operation the wallet delivers
/// ([`RecipientWallet::submit`], [`deliver_operation`],
/// [`paid_bundle::submit_paid`]): only its constructors make one, and each
/// checks the coin root the operation cites, so no submission path skips
/// the check. A saved custom-mint bundle `--resume` sends cites no root.
#[cfg(feature = "native-proof")]
mod root_checked {
    use super::{RecipientWallet, RootLimit};

    pub(in crate::commands::token) struct RootChecked(Vec<u8>);

    impl RootChecked {
        /// `bytes` once its cited root passed `limit`
        /// ([`RecipientWallet::check_cited_root`]).
        pub(in crate::commands::token) async fn check(
            wallet: &RecipientWallet,
            client: &quil_types::proto::node::node_service_client::NodeServiceClient<
                tonic::transport::Channel,
            >,
            bytes: Vec<u8>,
            limit: RootLimit,
        ) -> anyhow::Result<Self> {
            wallet.check_cited_root(client, &bytes, limit).await?;
            Ok(Self(bytes))
        }

        /// `bytes` of an operation that cites no coin root (a mint, say),
        /// refused when it cites one.
        pub(in crate::commands::token) fn citing_none(
            wallet: &RecipientWallet,
            bytes: Vec<u8>,
        ) -> anyhow::Result<Self> {
            anyhow::ensure!(
                super::cited_root(
                    &bytes,
                    &wallet.network,
                    &wallet.application,
                    &wallet.context
                )?
                .is_none(),
                "this operation cites a coin root, which must be checked before submitting"
            );
            Ok(Self(bytes))
        }

        pub(in crate::commands::token) fn bytes(&self) -> &[u8] {
            &self.0
        }

        pub(in crate::commands::token) fn into_bytes(self) -> Vec<u8> {
            self.0
        }
    }
}
#[cfg(feature = "native-proof")]
pub(super) use root_checked::RootChecked;

/// A proved operation cites a coin root too old to submit ([`None`]: no
/// longer retained). Nothing was journaled or submitted.
#[cfg(feature = "native-proof")]
#[derive(Debug)]
pub(super) struct StaleRoot(pub(super) Option<usize>);

#[cfg(feature = "native-proof")]
impl std::fmt::Display for StaleRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(age) => write!(
                f,
                "the coin root this operation cites is {age} roots old, over the {SUBMIT_ROOT_MAX_AGE} a submission may cite (the rest of GLOBAL's history is left for inclusion); nothing was submitted; rerun to read a fresh root"
            ),
            None => f.write_str(
                "the coin root this operation cites is no longer in GLOBAL's history; nothing was submitted; rerun to read a fresh root",
            ),
        }
    }
}

#[cfg(feature = "native-proof")]
impl std::error::Error for StaleRoot {}

/// The coin root a proved operation cites: transfers and merges, escrow
/// funding and settlements spend coins against one; other operations cite
/// none.
#[cfg(feature = "native-proof")]
pub(super) fn cited_root(
    bytes: &[u8],
    network: &[u8; 32],
    application: &[u8; 32],
    context: &[u8; 32],
) -> anyhow::Result<Option<quil_lattice_ct::confidential::coin_tree::RootRecord>> {
    use quil_lattice_ct::confidential::{
        pending_create::PendingCreate, settlement::Settlement, transfer::Transfer,
    };
    anyhow::ensure!(bytes.len() >= 4, "operation too short");
    let decoded = |e| anyhow::anyhow!("decode the operation's cited root: {e:?}");
    let statement = match u32::from_be_bytes(bytes[..4].try_into()?) {
        0x0512 => {
            Transfer::decode(bytes, network, application)
                .map_err(decoded)?
                .statement
        }
        0x0514 => {
            PendingCreate::decode(bytes, network, application)
                .map_err(decoded)?
                .statement
                .funding
        }
        0x0518 => {
            Settlement::decode(bytes, network, application)
                .map_err(decoded)?
                .statement
                .funding
        }
        _ => return Ok(None),
    };
    Ok(Some(quil_lattice_ct::confidential::coin_tree::RootRecord {
        context: *context,
        depth: statement.depth,
        coins: 0,
        root: statement.root,
    }))
}

/// A [`MergePlan`] with every planned coin's path against one root, from
/// one scan: what a segment of `token merge --batch` spends.
#[cfg(feature = "native-proof")]
pub(super) struct MergeSegment {
    pub(super) plan: MergePlan,
    pub(super) root: quil_lattice_ct::confidential::coin_tree::RootRecord,
    /// The path of each of `plan.coins` a group holds.
    paths: Vec<Option<quil_lattice_ct::confidential::coin_tree::AuthPath>>,
}

#[cfg(feature = "native-proof")]
impl MergeSegment {
    /// The `index`th planned merge's inputs, paths and total; its paths are
    /// taken, so each serves one spend.
    pub(super) fn take_spend(&mut self, index: usize) -> anyhow::Result<(Spend, u128)> {
        let (group, total) = self
            .plan
            .groups
            .get(index)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no planned merge {index}"))?;
        let coins = self.plan.coins[group.clone()]
            .iter()
            .map(|coin| (coin.address, coin.output.clone()))
            .collect();
        let paths = group
            .map(|i| {
                self.paths[i]
                    .take()
                    .ok_or_else(|| anyhow::anyhow!("a planned coin's path was already spent"))
            })
            .collect::<anyhow::Result<_>>()?;
        let spend = Spend {
            coins,
            root: self.root.clone(),
            paths,
        };
        Ok((spend, total))
    }
}

#[cfg(feature = "native-proof")]
impl RecipientWallet {
    /// The leading groups of `plan` one witness pass serves under `cap`
    /// ([`Self::witness_pass`]), each coin with its path against one root,
    /// and how many groups are left for the next scan. The pass builds from
    /// the kept coins of this wallet's last scan (the one `plan` came from)
    /// when it kept them, else from a rescan, sizing on the accumulator it
    /// builds from.
    pub(super) async fn merge_segment(
        &self,
        client: &quil_types::proto::node::node_service_client::NodeServiceClient<
            tonic::transport::Channel,
        >,
        mut plan: MergePlan,
        cap: usize,
    ) -> anyhow::Result<(MergeSegment, usize)> {
        anyhow::ensure!(!plan.groups.is_empty(), "no planned merge");
        let selected: Vec<Vec<_>> = plan
            .groups
            .iter()
            .map(|(group, _)| {
                plan.coins[group.clone()]
                    .iter()
                    .map(|coin| (coin.address, &coin.output))
                    .collect()
            })
            .collect();
        let groups: Vec<&[_]> = selected.iter().map(Vec::as_slice).collect();
        let (taken, root, found) = self.witness_pass(client, &groups, cap).await?;
        drop(groups);
        drop(selected);
        let left = plan.groups.len() - taken;
        plan.groups.truncate(taken);
        let mut paths: Vec<_> = plan.coins.iter().map(|_| None).collect();
        let planned = plan.groups.iter().flat_map(|(group, _)| group.clone());
        for (i, path) in planned.zip(found) {
            paths[i] = Some(path);
        }
        Ok((MergeSegment { plan, root, paths }, left))
    }
}

/// What `token confidential-address` prints on stderr before each address
/// line; stdout keeps the bare hex lines for scripts.
fn address_label(escrow: bool) -> &'static str {
    if escrow {
        "Escrow address (token pending-transfer: the recipient accepts; after expiry the sender \
         may reject to refund):"
    } else {
        "Receiving address (token transfer):"
    }
}

pub(super) fn run(tc: &TokenCtx, application: &str, escrow: bool) -> anyhow::Result<()> {
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = RecipientWallet::load(tc, &network, &identifier(application)?)?;
    let address = wallet.printable_address()?;
    let line = if escrow {
        let authority = tc.key_manager.get_public_key_bytes_by_id("q-prover-key")?;
        encode_escrow_address(address, &authority)?
    } else {
        format!("0x{}", hex::encode(address.encode()))
    };
    // The label only once the address exists: a failure prints neither.
    super::output::err_line(address_label(escrow).into());
    println!("{line}");
    Ok(())
}

/// `token balance`: claimable rewards and legacy coins (QUIL only), then
/// confidential coins, each on its own line so that one failed read does not
/// hide the others. A failed read's line says "unavailable"; the command
/// then fails with each distinct reason once (`balance::incomplete`).
pub(super) async fn run_balance(
    tc: &TokenCtx,
    application: &str,
    max_pages: usize,
    max_coins: usize,
) -> anyhow::Result<()> {
    use super::balance::{format_confidential_coins, format_legacy_coins, reason};
    use super::output::{err_detail, slow_phase};
    let verbose = crate::verbosity::on();
    let application_id = identifier(application)?;
    let quil = application_id == quil_execution::domains::QUIL_TOKEN;
    let mut failed: Vec<(&str, String)> = Vec::new();
    if quil {
        let (line, error) = slow_phase(
            "Reading claimable rewards",
            super::balance::claimable_rewards(tc, verbose),
        )
        .await;
        println!("{line}");
        if let Some(error) = error {
            failed.push(("claimable rewards", error));
        }
    }
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    // An unreachable node or an unusable wallet key fails only the lines that
    // need them; the unreachable node's own error, which names it and the
    // fix, ends the output.
    let client = tc.connect().await;
    let unreachable = |error: &anyhow::Error| anyhow::anyhow!("{error:#}");
    // Each phase's cost goes to stderr under -v: where a slow balance went.
    if quil {
        let (started, mut pages) = (std::time::Instant::now(), 0);
        let legacy = match &client {
            Ok(client) => super::legacy::unshielded(tc, client, &application_id, &mut pages).await,
            Err(error) => Err(unreachable(error)),
        };
        if pages > 0 {
            err_detail(format!(
                "legacy listing: {pages} pages in {:.1} s",
                started.elapsed().as_secs_f64()
            ));
        }
        if let Err(error) = &legacy {
            failed.push(("legacy coins", reason(error)));
        }
        println!("{}", format_legacy_coins(&legacy, verbose));
    }
    let (started, mut report) = (std::time::Instant::now(), ScanReport::default());
    let confidential = match &client {
        Err(error) => Err(unreachable(error)),
        Ok(client) => match RecipientWallet::load(tc, &network, &application_id) {
            Err(error) => Err(error),
            Ok(wallet) => match slow_phase(
                "Scanning confidential coins",
                std::sync::Arc::new(wallet).scan_unspent_or_rootless(
                    client,
                    max_pages,
                    max_coins,
                    &mut report,
                ),
            )
            .await
            {
                Ok(Some(coins)) => coins
                    .iter()
                    .try_fold(0u128, |sum, coin| sum.checked_add(*coin.amount))
                    .map(|total| Some((total, coins.len())))
                    .ok_or_else(|| anyhow::anyhow!("balance overflows u128")),
                Ok(None) => Ok(None),
                Err(error) => Err(error),
            },
        },
    };
    if report.pages > 0 {
        err_detail(report.line(started.elapsed()));
    }
    if let Err(error) = &confidential {
        failed.push(("confidential coins", reason(error)));
    }
    println!(
        "{}",
        format_confidential_coins(&confidential, quil, verbose)
    );
    anyhow::ensure!(failed.is_empty(), "{}", super::balance::incomplete(&failed));
    Ok(())
}

/// Check `recipient` as `token transfer` (`escrow` false) or `token
/// pending-transfer` (`escrow` true) parses it, without building anything.
pub(crate) fn check_recipient(tc: &TokenCtx, recipient: &str, escrow: bool) -> anyhow::Result<()> {
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = RecipientWallet::load(tc, &network, &quil_execution::domains::QUIL_TOKEN)?;
    if escrow {
        parse_escrow_address(recipient, &wallet.context).map(|_| ())
    } else {
        parse_recipient(recipient, &wallet.context).map(|_| ())
    }
}

/// The coins `token merge all` would merge and their total, picked by the
/// same scan with `token`'s default bounds.
#[cfg(feature = "native-proof")]
pub(crate) async fn merge_preview(tc: &TokenCtx) -> anyhow::Result<(usize, u128)> {
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = std::sync::Arc::new(RecipientWallet::load(
        tc,
        &network,
        &quil_execution::domains::QUIL_TOKEN,
    )?);
    let client = tc.connect().await?;
    let (selected, total) = wallet
        .scan_unnamed_merge(
            &client,
            super::SCAN_PAGES_UNCAPPED,
            super::SCAN_MAX_COINS,
            compile_limits().max_inputs,
        )
        .await?;
    Ok((selected.len(), total))
}

/// A pending transfer this wallet can act on, as `token escrows` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Escrow {
    pub address: [u8; 32],
    pub amount: u128,
    /// This wallet funded it and holds the refund branch; otherwise it is
    /// the recipient.
    pub refund: bool,
    /// The GLOBAL frame from which the refund branch is admitted.
    pub refund_after: u64,
}

impl Escrow {
    /// Its line in `token escrows`.
    pub(crate) fn cli_line(&self) -> String {
        format!(
            "0x{} {} branch={} refund_after_global_frame={}",
            hex::encode(self.address),
            self.amount,
            if self.refund { "refund" } else { "recipient" },
            self.refund_after
        )
    }
}

/// The unconsumed escrows whose recipient or refund authority is this
/// wallet's prover key: a scan of every escrow, with trial decryption. Past
/// `max_escrows` those this wallet can act on now, then the largest; with
/// the escrows the scan left out.
pub(crate) async fn list_escrows(
    tc: &TokenCtx,
    application: &str,
    max_pages: usize,
    max_escrows: usize,
) -> anyhow::Result<(Vec<Escrow>, SkippedEscrows)> {
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = std::sync::Arc::new(RecipientWallet::load(
        tc,
        &network,
        &identifier(application)?,
    )?);
    let authority = tc.key_manager.get_public_key_bytes_by_id("q-prover-key")?;
    let client = tc.connect().await?;
    let (escrows, skipped) = wallet
        .scan_escrows(&client, authority, max_pages, max_escrows)
        .await?;
    let escrows = escrows
        .into_iter()
        .map(|(address, amount, refund, refund_after)| Escrow {
            address,
            amount: *amount,
            refund,
            refund_after,
        })
        .collect();
    Ok((escrows, skipped))
}

/// A coin of [`ConfidentialBalance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BalanceCoin {
    pub address: [u8; 32],
    pub amount: u128,
    /// This wallet spent it lately and the node still lists it unspent: a
    /// command that picks its own coins leaves it out.
    pub held: bool,
}

/// What [`confidential_balance`] read.
pub(crate) struct ConfidentialBalance {
    /// The unspent coins' count and total; `None` while the application
    /// holds no coin at all.
    pub coins: Option<(usize, u128)>,
    /// Those coins, in scan order.
    pub list: Vec<BalanceCoin>,
    /// The coins the scan left out of the balance.
    pub skipped: SkippedCoins,
}

/// This wallet's unspent confidential QUIL coins and their total, as
/// `token balance` counts them: a full scan of the coins, recovered here,
/// each recovered coin's spent marker read from the configured node's
/// GLOBAL state. A held coin is counted, and listed as held.
pub(crate) async fn confidential_balance(
    tc: &TokenCtx,
    max_pages: usize,
    max_coins: usize,
) -> anyhow::Result<ConfidentialBalance> {
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = std::sync::Arc::new(RecipientWallet::load(
        tc,
        &network,
        &quil_execution::domains::QUIL_TOKEN,
    )?);
    let client = tc.connect().await?;
    let mut report = ScanReport::default();
    let scanned = wallet
        .clone()
        .scan_unspent_or_rootless(&client, max_pages, max_coins, &mut report)
        .await?;
    let coins = scanned
        .as_ref()
        .map(|coins| {
            let total = coins
                .iter()
                .try_fold(0u128, |sum, coin| sum.checked_add(*coin.amount))
                .ok_or_else(|| anyhow::anyhow!("balance overflows u128"))?;
            anyhow::Ok((coins.len(), total))
        })
        .transpose()?;
    let scanned = scanned.unwrap_or_default();
    #[cfg(feature = "native-proof")]
    let held = wallet.held_since(&scanned)?;
    #[cfg(not(feature = "native-proof"))]
    let held = vec![None::<u64>; scanned.len()];
    let list = scanned
        .iter()
        .zip(held)
        .map(|(coin, held)| BalanceCoin {
            address: coin.address,
            amount: *coin.amount,
            held: held.is_some(),
        })
        .collect();
    Ok(ConfidentialBalance {
        coins,
        list,
        skipped: report.skipped(),
    })
}

pub(super) async fn run_escrows(
    tc: &TokenCtx,
    application: &str,
    max_pages: usize,
    max_escrows: usize,
) -> anyhow::Result<()> {
    let (escrows, _) = list_escrows(tc, application, max_pages, max_escrows).await?;
    println!(
        "{} recovered escrow authorities reported unconsumed by the configured node:",
        escrows.len()
    );
    for escrow in escrows {
        println!("{}", escrow.cli_line());
    }
    Ok(())
}

pub(super) async fn run_coins(
    tc: &TokenCtx,
    application: &str,
    max_pages: usize,
    max_coins: usize,
) -> anyhow::Result<()> {
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = std::sync::Arc::new(RecipientWallet::load(
        tc,
        &network,
        &identifier(application)?,
    )?);
    let client = tc.connect().await?;
    let coins = super::output::slow_phase(
        "Scanning confidential coins",
        wallet.scan_unspent(&client, max_pages, max_coins),
    )
    .await?;
    let quil = identifier(application)? == quil_execution::domains::QUIL_TOKEN;
    let amounts: Vec<u128> = coins.iter().map(|coin| *coin.amount).collect();
    println!("{}", coins_header(&amounts, quil, crate::verbosity::on())?);
    for coin in coins {
        println!("0x{} {}", hex::encode(coin.address), *coin.amount);
    }
    Ok(())
}

/// The line before `token coins` lists one `0x<address> <base units>` line
/// per coin (that listing is unchanged, for scripts): the count and, for
/// QUIL, the total; `verbose` adds where the count comes from.
fn coins_header(amounts: &[u128], quil: bool, verbose: bool) -> anyhow::Result<String> {
    let total = amounts
        .iter()
        .try_fold(0u128, |sum, amount| sum.checked_add(*amount))
        .ok_or_else(|| anyhow::anyhow!("balance overflows u128"))?;
    let count = amounts.len();
    let total = match (quil, verbose) {
        (true, false) => format!("{} QUIL", super::balance::quil_brief(total)),
        (true, true) => format!(
            "{} QUIL ({total} base units)",
            super::balance::quil_amount(total)
        ),
        (false, _) => format!("{total} base units"),
    };
    let source = if verbose {
        ", reported unspent by the configured node"
    } else {
        ""
    };
    Ok(format!(
        "{count} unspent coin{}, {total}{source}{}",
        if count == 1 { "" } else { "s" },
        if count == 0 { "" } else { ":" }
    ))
}

#[cfg(feature = "native-proof")]
/// `fee` is the caller's explicit fee, or `None` to quote one. The fee is
/// bound into the proof, so it is chosen before proving — and the per-byte
/// price can move while the wallet waits for witnesses and builds the proof,
/// which is minutes now that a spend proves against the canonical root. The
/// headroom covers a small move; a larger one is answered with the price the
/// refresh just reported, by re-quoting and rebuilding rather than making the
/// caller retry by hand. An explicit fee is exact by contract, never re-quoted.
///
/// `named` coins are all spent, the rest of them returned as change, and
/// `pending` says whether one with a pending spend is; with none named the
/// transfer picks its own.
#[allow(clippy::too_many_arguments)] // the transfer's parts, as its callers name them
pub(crate) async fn run_transfer(
    tc: &TokenCtx,
    application: &str,
    named: &[[u8; 32]],
    pending: NamedPending,
    recipient: &str,
    amount: u128,
    requested_fee: Option<u128>,
    max_pages: usize,
    max_coins: usize,
    wait: std::time::Duration,
) -> anyhow::Result<()> {
    let application = identifier(application)?;
    anyhow::ensure!(amount > 0, "transfer amount must be positive");
    anyhow::ensure!(
        application == quil_execution::domains::QUIL_TOKEN || requested_fee.unwrap_or(0) == 0,
        "custom-token outflow cannot pay a QUIL fee",
    );
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = std::sync::Arc::new(RecipientWallet::load(tc, &network, &application)?);
    let recipient = parse_recipient(recipient, &wallet.context)?;
    let limits = compile_limits();
    let mut client = tc.connect().await?;
    let mut attempt = 0usize;
    let bytes = super::output::slow_phase("Scanning coins and proving the transfer", async {
        loop {
            attempt += 1;
            let fee = transfer_fee(tc, &application, requested_fee, limits.max_inputs).await?;
            let scan = wallet.clone();
            let (selected, change) = if named.is_empty() {
                let coins = scan.scan_spendable(&client, max_pages, max_coins).await?;
                select_coins(coins, amount, fee, limits.max_inputs)?
            } else {
                let coins = scan
                    .scan_named(&client, max_pages, max_coins, named, pending)
                    .await?;
                take_named(coins, named, amount, fee, limits.max_inputs)?
            };
            let mut destinations = vec![(recipient.clone(), amount)];
            if *change != 0 {
                destinations.push((wallet.address().clone(), *change));
            }
            let bytes = wallet
                .clone()
                .create_transfer(
                    &client,
                    selected
                        .into_iter()
                        .map(|coin| (coin.address, coin.output))
                        .collect(),
                    destinations,
                    fee,
                    limits,
                    native_budget(),
                )
                .await?;
            match refresh_submission_fee(tc, &mut client, &bytes).await {
                Ok(()) => break Ok::<_, anyhow::Error>(bytes),
                Err(error) if fee_moved_rebuild(requested_fee, attempt, &error) => {
                    super::output::line(fee_moved_line(&error, crate::verbosity::on()));
                }
                Err(error) => return Err(error),
            }
        }
    })
    .await?;
    let submitted = submit_refreshed_operation(tc, &wallet, &client, bytes).await?;
    let follow = Follow { wait, max_pages };
    inclusion::follow(tc, &wallet, "transfer", submitted, follow).await
}

/// The fee a transfer pays: the caller's, or a quote for two coins and the
/// input limit's markers. Custom-token outflow carries no QUIL fee.
#[cfg(feature = "native-proof")]
pub(crate) async fn transfer_fee(
    tc: &TokenCtx,
    application: &[u8; 32],
    explicit: Option<u128>,
    max_inputs: usize,
) -> anyhow::Result<u128> {
    if application != &quil_execution::domains::QUIL_TOKEN {
        return Ok(explicit.unwrap_or(0));
    }
    let shape = quil_execution::token_intrinsic::cost::Shape {
        coins: 2,
        markers: max_inputs,
        escrow: false,
    };
    quoted_quil_fee(tc, explicit, shape, false).await
}

/// Pay `amount` QUIL to `destination` for the bundle `binding` names — its
/// SHA3-256 (`settlement_claim::bundle_context`), or, for a pre-funded
/// settlement, the claimant key that names one later. Returns the receipt the
/// destination bundle's claim spends once the settlement's GLOBAL record is
/// certified. `before_submit` gets the receipt once the settlement is built,
/// before it is sent; its error stops the payment.
#[cfg(feature = "native-proof")]
#[allow(clippy::too_many_arguments)] // the settlement's parts, as its callers name them
pub(super) async fn run_pay(
    tc: &TokenCtx,
    destination: [u8; 32],
    amount: u128,
    binding: SettlementBinding,
    fee: Option<u128>,
    payment: Option<(RecipientAddress, u128)>,
    max_pages: usize,
    max_coins: usize,
    before_submit: Option<&paid_bundle::BeforeSubmit<'_>>,
) -> anyhow::Result<[u8; 32]> {
    use quil_lattice_ct::confidential::settlement::Settlement;
    anyhow::ensure!(amount > 0, "settlement amount must be positive");
    anyhow::ensure!(
        destination != quil_execution::domains::QUIL_TOKEN
            && destination != quil_execution::domains::GLOBAL,
        "settlements pay another application"
    );
    let application = quil_execution::domains::QUIL_TOKEN;
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = std::sync::Arc::new(RecipientWallet::load(tc, &network, &application)?);
    let limits = compile_limits();
    // One change output and up to the input limit of spent markers, plus the
    // GLOBAL record.
    let cost = quil_execution::token_intrinsic::cost::settlement_growth(
        &wallet.context,
        quil_execution::token_intrinsic::cost::Shape {
            coins: 1 + usize::from(payment.is_some()),
            markers: limits.max_inputs,
            escrow: false,
        },
    )?;
    let requested_fee = fee;
    let mut client = tc.connect().await?;
    // The fee is bound into the proof, so it must be chosen before proving —
    // and the per-byte price can move while the proof is built (world state
    // grows, the multiplier vote drifts). The headroom covers a small move; a
    // larger one is answered with the price the refresh just reported, by
    // re-quoting and rebuilding rather than making the caller retry by hand.
    // An explicit fee is exact by contract and is never re-quoted.
    let (bytes, fee) = {
        let mut attempt = 0usize;
        loop {
            attempt += 1;
            let fee = quoted_quil_fee_for_cost(tc, requested_fee, cost, false).await?;
            let payment = match payment.clone() {
                Some((payee, value)) => {
                    anyhow::ensure!(
                        value > 0 && payee.context() == &wallet.context,
                        "payment must be a positive QUIL amount to a QUIL address"
                    );
                    let mut nonce = [0u8; 32];
                    rand::RngCore::try_fill_bytes(&mut rand::rngs::OsRng, &mut nonce)?;
                    Some((payee, nonce, value))
                }
                None => None,
            };
            // The payment coin is funded from the same inputs as the settlement.
            let fee_and_payment = fee
                .checked_add(payment.as_ref().map_or(0, |(_, _, value)| *value))
                .ok_or_else(|| anyhow::anyhow!("payment exceeds the token amount range"))?;
            let coins = wallet
                .clone()
                .scan_spendable(&client, max_pages, max_coins)
                .await?;
            let (selected, change) =
                select_coins(coins, amount, fee_and_payment, limits.max_inputs)?;
            if let Some((_, _, value)) = &payment {
                println!("Paying {value} base units to the payee in the same transaction.");
            }
            let bytes = wallet
                .clone()
                .create_settlement(
                    &client,
                    selected
                        .into_iter()
                        .map(|coin| (coin.address, coin.output))
                        .collect(),
                    *change,
                    fee,
                    amount,
                    destination,
                    binding.clone(),
                    payment,
                    limits,
                    native_budget(),
                )
                .await?;
            match refresh_submission_fee(tc, &mut client, &bytes).await {
                Ok(()) => break (bytes, fee),
                Err(error) if fee_moved_rebuild(requested_fee, attempt, &error) => {
                    println!("{}", fee_moved_line(&error, crate::verbosity::on()));
                }
                Err(error) => return Err(error),
            }
        }
    };
    let receipt = quil_execution::token_intrinsic::settlement_record::receipt_address(
        &Settlement::decode(&bytes, &network, &application)
            .map_err(|e| anyhow::anyhow!("settlement decode: {e:?}"))?
            .statement,
    )?;
    let submitted = Submitted::of(&network, application, &bytes);
    let settlement = RootChecked::check(&wallet, &client, bytes, RootLimit::Retained).await?;
    if let Some(before_submit) = before_submit {
        before_submit(&receipt)?;
    }
    let mut submit = crate::retry::connect(|| tc.connect_submit()).await?;
    let check = submitted.map(|submitted| {
        inclusion::check_command(
            &inclusion::program(),
            &tc.read_flags,
            &submitted.application,
            &submitted.operation,
        )
    });
    send_settlement(&receipt, check, async {
        wallet
            .submit(&mut submit, &tc.submit_key_manager, settlement)
            .await
            .map(drop)
    })
    .await?;
    super::output::line(format!(
        "Settlement submitted: {amount} base units to {} (fee {fee}).",
        hex::encode(destination)
    ));
    Ok(receipt)
}

/// Send a settlement with `send`, first showing its `receipt` and `check`,
/// the command that tells whether it committed: a send whose answer is lost,
/// or a run stopped during it, may still have paid, and nothing else shows
/// what its claim needs. A failed send says so.
#[cfg(feature = "native-proof")]
pub(super) async fn send_settlement(
    receipt: &[u8; 32],
    check: Option<String>,
    send: impl std::future::Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    let receipt = hex::encode(receipt);
    super::output::line(format!(
        "Receipt: {receipt} (not yet confirmed: the settlement is being sent; keep it for the claim)"
    ));
    if let Some(check) = &check {
        super::output::line(format!("Whether it committed: {check}"));
    }
    send.await.map_err(|error| {
        let check = check.map_or(String::new(), |check| format!(": {check}"));
        error.context(format!(
            "sending the settlement with receipt {receipt} failed, but it may still have paid; \
             before paying again, check whether it committed{check}"
        ))
    })
}

/// A settlement this wallet paid before its destination bundle existed, held
/// in a local journal until a bundle claims it. The journal is a convenience:
/// the settlement itself lives in global state, and its receipt plus the
/// claimant key are all a claim needs.
#[cfg(feature = "native-proof")]
#[derive(Clone)]
pub(super) struct PrefundedSettlement {
    pub(super) receipt: [u8; 32],
    pub(super) destination: [u8; 32],
    pub(super) amount: u128,
    /// Keystore id of the claimant key that authorizes the funded bundle.
    pub(super) key_id: String,
    pub(super) created: u64,
    /// When a claim was last built against it, zero if never. A claimed entry
    /// is never auto-reused again: reusing one whose bundle did land wastes
    /// the next bundle, and one whose bundle did not land is still claimable
    /// by hand with `token settlement-claim`.
    pub(super) used: u64,
}

#[cfg(feature = "native-proof")]
fn prefund_journal(tc: &TokenCtx) -> std::path::PathBuf {
    tc.config_dir.join("wallet-prefunded-settlements.txt")
}

/// The journal's entries; a missing journal holds none. One that cannot be
/// read is an error, never an empty journal: a listing would say there is
/// none, a payment would pay anew, and a rewrite would drop the other
/// entries.
#[cfg(feature = "native-proof")]
fn read_prefunded_checked(tc: &TokenCtx) -> anyhow::Result<Vec<PrefundedSettlement>> {
    read_prefunded_at(&prefund_journal(tc))
}

#[cfg(feature = "native-proof")]
fn read_prefunded_at(journal: &std::path::Path) -> anyhow::Result<Vec<PrefundedSettlement>> {
    let parse = |line: &str| -> Option<PrefundedSettlement> {
        let field: Vec<&str> = line.split_whitespace().collect();
        if field.len() != 6 {
            return None;
        }
        Some(PrefundedSettlement {
            receipt: hex::decode(field[0]).ok()?.try_into().ok()?,
            destination: hex::decode(field[1]).ok()?.try_into().ok()?,
            amount: field[2].parse().ok()?,
            key_id: field[3].to_string(),
            created: field[4].parse().ok()?,
            used: field[5].parse().ok()?,
        })
    };
    let text = match std::fs::read_to_string(journal) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(anyhow::anyhow!("pre-funded settlement journal: {e}")),
    };
    Ok(text.lines().filter_map(parse).collect())
}

/// The one way the journal at `journal` changes: under its lock
/// ([`lock_beside`](crate::file_lock::lock_beside), which waits `wait`), read
/// it, let `change` change the entries, and write them back if it says it
/// did. No other qclient's change falls between the
/// read and the write, so none is lost. Returns what `change` said.
#[cfg(feature = "native-proof")]
fn update_prefunded(
    journal: &std::path::Path,
    wait: std::time::Duration,
    change: impl FnOnce(&mut Vec<PrefundedSettlement>) -> bool,
) -> anyhow::Result<bool> {
    let _lock = crate::file_lock::lock_beside(journal, wait)?;
    let mut entries = read_prefunded_at(journal)?;
    let changed = change(&mut entries);
    if changed {
        write_prefunded(journal, &entries)?;
    }
    Ok(changed)
}

/// Replace the journal at `journal` with `entries`, through
/// [`quil_config::atomic_write`], so a crash mid-write never leaves a torn
/// journal that reads as fewer entries. Only [`update_prefunded`] calls it,
/// holding the journal's lock.
#[cfg(feature = "native-proof")]
fn write_prefunded(
    journal: &std::path::Path,
    entries: &[PrefundedSettlement],
) -> anyhow::Result<()> {
    let body: String = entries
        .iter()
        .map(|e| {
            format!(
                "{} {} {} {} {} {}\n",
                hex::encode(e.receipt),
                hex::encode(e.destination),
                e.amount,
                e.key_id,
                e.created,
                e.used
            )
        })
        .collect();
    quil_config::atomic_write(journal, body.as_bytes(), 0o644)
        .map_err(|e| anyhow::anyhow!("pre-funded settlement journal: {e}"))
}

/// Replace (or add) one entry, keyed by receipt; its settlement is paid, so
/// this waits [`RECORD_WAIT`](crate::file_lock::RECORD_WAIT).
#[cfg(feature = "native-proof")]
fn record_prefunded(tc: &TokenCtx, entry: PrefundedSettlement) -> anyhow::Result<()> {
    let wait = crate::file_lock::RECORD_WAIT;
    update_prefunded(&prefund_journal(tc), wait, |entries| {
        entries.retain(|e| e.receipt != entry.receipt);
        entries.push(entry);
        true
    })
    .map(drop)
}

#[cfg(feature = "native-proof")]
fn forget_prefunded(tc: &TokenCtx, receipt: &[u8; 32]) -> anyhow::Result<()> {
    let wait = crate::file_lock::LOCK_WAIT;
    update_prefunded(&prefund_journal(tc), wait, |entries| {
        let before = entries.len();
        entries.retain(|e| &e.receipt != receipt);
        entries.len() != before
    })
    .map(drop)
}

/// What the destination application's tree says of a settlement.
#[cfg(feature = "native-proof")]
#[derive(Debug, PartialEq, Eq)]
enum Consumption {
    Consumed,
    NotConsumed,
    /// The read failed or the node did not say; why.
    Unknown(String),
    /// A vertex is written at the marker's address, but nodes may still
    /// judge a claim by the visible read, which a removed vertex escapes, and
    /// the read does not say whether it was removed; why they may.
    Written(String),
}

/// Whether `destination` has already consumed `receipt`, read from the
/// destination application's own tree, by the rule the network's nodes judge
/// a claim by now ([`marker_read_now`]).
#[cfg(feature = "native-proof")]
async fn settlement_consumption(
    tc: &TokenCtx,
    destination: &[u8; 32],
    receipt: &[u8; 32],
) -> Consumption {
    match settlement_marker(tc, destination, receipt).await {
        Consumption::Consumed => match marker_read_now(tc).await {
            Ok(true) => Consumption::Consumed,
            Ok(false) => {
                Consumption::Written("this network's nodes still read only visible markers".into())
            }
            Err(reason) => Consumption::Written(format!(
                "whether this network's nodes read removed markers is unknown ({reason})"
            )),
        },
        read => read,
    }
}

/// Whether a claim the network's nodes judge now looks its consumption
/// marker up among the written vertices, a removed one included: from
/// [`settlement_claim::marker_read_frame`] on. Mainnet sets no such frame
/// yet, so it asks the node nothing; a test network that names one
/// (`QUIL_MARKER_READ_FRAME`, as its nodes do) costs one `GetNodeInfo`.
///
/// [`settlement_claim::marker_read_frame`]: quil_execution::token_intrinsic::settlement_claim::marker_read_frame
#[cfg(feature = "native-proof")]
async fn marker_read_now(tc: &TokenCtx) -> Result<bool, String> {
    use quil_execution::token_intrinsic::settlement_claim;
    settlement_claim::init_marker_read_frame(tc.node_config.p2p.network);
    match settlement_claim::marker_read_frame() {
        u64::MAX => Ok(false),
        0 => Ok(true),
        from => {
            let mut client = tc.connect().await.map_err(|e| format!("{e:#}"))?;
            let head = client
                .get_node_info(quil_types::proto::node::GetNodeInfoRequest::default())
                .await
                .map_err(|status| status.message().to_string())?
                .into_inner()
                .last_global_head_frame;
            Ok(head >= from)
        }
    }
}

/// Whether a vertex is written at `receipt`'s consumption marker in
/// `destination`, read from that application's own tree: the node's raw read
/// finds one even if it was removed.
#[cfg(feature = "native-proof")]
async fn settlement_marker(
    tc: &TokenCtx,
    destination: &[u8; 32],
    receipt: &[u8; 32],
) -> Consumption {
    let read = async {
        let marker = quil_execution::token_intrinsic::settlement_claim::consumption_marker(
            destination,
            receipt,
        )
        .map_err(|e| format!("consumption marker: {e}"))?;
        let mut client = tc.connect().await.map_err(|e| format!("{e:#}"))?;
        client
            .get_vertex_data(quil_types::proto::node::GetVertexDataRequest {
                address: [destination.as_slice(), marker.as_slice()].concat(),
                ..Default::default()
            })
            .await
            .map(tonic::Response::into_inner)
            .map_err(|status| status.message().to_string())
    };
    consumption_of(read.await)
}

/// [`settlement_consumption`] from the node's answer. The marker's only field
/// sits at key `[0xff; 32]`, which is not a hypergraph field index, so it is
/// never decoded into `entries`; the vertex's `present` flag is what says the
/// marker is there, and a node that leaves it unset has not said.
#[cfg(feature = "native-proof")]
fn consumption_of(
    read: Result<quil_types::proto::node::GetVertexDataResponse, String>,
) -> Consumption {
    match read {
        Ok(response) if response.present == Some(true) || !response.entries.is_empty() => {
            Consumption::Consumed
        }
        Ok(response) if response.present == Some(false) => Consumption::NotConsumed,
        Ok(_) => Consumption::Unknown("the node did not say whether the marker is present".into()),
        Err(reason) => Consumption::Unknown(reason),
    }
}

/// Mark the journal's entry for `receipt` claimed at `now`; whether this did.
/// An entry no longer there, or claimed by another qclient since it was read,
/// is left as it is.
#[cfg(feature = "native-proof")]
fn mark_prefunded_used(
    journal: &std::path::Path,
    receipt: &[u8; 32],
    now: u64,
) -> anyhow::Result<bool> {
    mark_prefunded_used_within(journal, receipt, now, crate::file_lock::LOCK_WAIT)
}

/// [`mark_prefunded_used`], waiting at most `wait` for another qclient.
#[cfg(feature = "native-proof")]
fn mark_prefunded_used_within(
    journal: &std::path::Path,
    receipt: &[u8; 32],
    now: u64,
    wait: std::time::Duration,
) -> anyhow::Result<bool> {
    update_prefunded(journal, wait, |entries| {
        let unclaimed = entries
            .iter_mut()
            .find(|e| &e.receipt == receipt && e.used == 0);
        match unclaimed {
            Some(entry) => {
                entry.used = now;
                true
            }
            None => false,
        }
    })
}

/// A pre-funded settlement claimed while whether it was consumed was unknown:
/// its entry is marked claimed only once a node accepts the bundle claiming
/// it ([`Self::accepted`]), so a bundle never sent leaves it unclaimed. Until
/// this drops, no other payment takes the entry ([`hold_prefunded`]).
#[cfg(feature = "native-proof")]
#[must_use]
#[derive(Debug)]
pub(crate) struct PendingPrefund {
    journal: std::path::PathBuf,
    receipt: [u8; 32],
    _claim: crate::file_lock::FileLock,
}

#[cfg(feature = "native-proof")]
impl PendingPrefund {
    /// The bundle claiming it was accepted: mark its entry claimed.
    pub(crate) fn accepted(self) {
        let (now, wait) = (RecipientWallet::unix_now(), crate::file_lock::RECORD_WAIT);
        if let Err(e) = mark_prefunded_used_within(&self.journal, &self.receipt, now, wait) {
            eprintln!(
                "warning: the bundle claiming pre-funded settlement {} was accepted, but its \
                 journal entry was not marked claimed ({e:#}); a later bundle may claim it \
                 again and be refused. Check that {} is writable.",
                hex::encode(self.receipt),
                self.journal.display()
            );
        }
    }
}

/// Hold the settlement `receipt` of `journal` for one payment, from before
/// its consumption is read until its entry is marked claimed or its bundle
/// is given up; `None` while another payment holds it, or once its entry is
/// claimed or gone. The hold is a lock of its own: kept while the bundle is
/// sent, it keeps no other change of the journal waiting, and it ends with
/// its process, so a payment that dies strands nothing.
#[cfg(feature = "native-proof")]
fn hold_prefunded(
    journal: &std::path::Path,
    receipt: &[u8; 32],
) -> anyhow::Result<Option<crate::file_lock::FileLock>> {
    let mut claim = quil_config::write_target(journal)?.into_os_string();
    claim.push(format!(".{}.claim", hex::encode(receipt)));
    let claim = std::path::PathBuf::from(claim);
    let Some(held) = crate::file_lock::hold_beside(&claim)? else {
        return Ok(None);
    };
    let unclaimed = read_prefunded_at(journal)?
        .iter()
        .any(|e| &e.receipt == receipt && e.used == 0);
    Ok(unclaimed.then_some(held))
}

/// Take the smallest never-claimed pre-funded settlement of `destination` that
/// covers `required` and is not already consumed, marking it claimed. `None`
/// when there is none to reuse.
///
/// One whose consumption cannot be read is taken but left unclaimed (`used`
/// stays zero): paying anew instead would pay twice, and marking it before
/// a node accepts the bundle would strand it if the bundle never went out.
/// The caller marks it with [`PendingPrefund::accepted`], returned with it.
/// One another payment holds is left to that payment.
#[cfg(feature = "native-proof")]
async fn take_prefunded(
    tc: &TokenCtx,
    destination: [u8; 32],
    required: u128,
) -> anyhow::Result<Option<(PrefundedSettlement, Option<PendingPrefund>)>> {
    let journal = prefund_journal(tc);
    let now = RecipientWallet::unix_now();
    let mut entries = read_prefunded_checked(tc)?;
    entries.sort_by_key(|e| (e.amount, e.receipt));
    let usable: Vec<PrefundedSettlement> = entries
        .into_iter()
        .filter(|e| e.destination == destination && e.amount >= required && e.used == 0)
        .collect();
    for entry in usable {
        let Some(claim) = hold_prefunded(&journal, &entry.receipt)? else {
            println!(
                "Pre-funded settlement {} not reused: another payment is claiming it.",
                hex::encode(entry.receipt)
            );
            continue;
        };
        match settlement_consumption(tc, &destination, &entry.receipt).await {
            Consumption::Consumed => forget_prefunded(tc, &entry.receipt)?,
            Consumption::NotConsumed => {
                if mark_prefunded_used(&journal, &entry.receipt, now)? {
                    return Ok(Some((PrefundedSettlement { used: now, ..entry }, None)));
                }
            }
            Consumption::Written(reason) => println!(
                "Pre-funded settlement {} not reused: a vertex is written at its consumption \
                 marker in {}, and a node accepts its claim only if that vertex was removed \
                 ({reason}).",
                hex::encode(entry.receipt),
                hex::encode(destination)
            ),
            Consumption::Unknown(reason) => {
                println!(
                    "Whether {} already consumed pre-funded settlement {} is unknown ({reason}); \
                     claiming it anyway, since a new payment would pay twice. It is marked \
                     claimed once the node accepts the bundle.",
                    hex::encode(destination),
                    hex::encode(entry.receipt)
                );
                let pending = PendingPrefund {
                    journal,
                    receipt: entry.receipt,
                    _claim: claim,
                };
                return Ok(Some((entry, Some(pending))));
            }
        }
    }
    Ok(None)
}

/// Pay `amount` QUIL to `destination` now, for a bundle chosen later: the
/// settlement names the claimant key `key_id` instead of a bundle, and any
/// bundle that key signs may spend it, once. Records it in the local journal,
/// where paid submissions to `destination` pick it up automatically.
#[cfg(feature = "native-proof")]
pub(super) async fn run_prefund(
    tc: &TokenCtx,
    destination: [u8; 32],
    amount: u128,
    fee: Option<u128>,
    key_id: &str,
    max_pages: usize,
    max_coins: usize,
) -> anyhow::Result<()> {
    let binding = SettlementBinding::of_key(&tc.key_manager, key_id)?;
    let pay = async |before_submit: &paid_bundle::BeforeSubmit<'_>| {
        run_pay(
            tc,
            destination,
            amount,
            binding,
            fee,
            None,
            max_pages,
            max_coins,
            Some(before_submit),
        )
        .await
    };
    prefund_with(tc, destination, amount, key_id, pay).await
}

/// [`run_prefund`] with its payment made by `pay` (the wallet's [`run_pay`]
/// outside tests), given what to run just before it sends the settlement.
/// While another qclient holds the settlement journal nothing is paid:
/// checked before the proof, which takes minutes, and again before the send.
#[cfg(feature = "native-proof")]
async fn prefund_with(
    tc: &TokenCtx,
    destination: [u8; 32],
    amount: u128,
    key_id: &str,
    pay: impl AsyncFnOnce(&paid_bundle::BeforeSubmit<'_>) -> anyhow::Result<[u8; 32]>,
) -> anyhow::Result<()> {
    let journal = prefund_journal(tc);
    let recordable = || {
        crate::file_lock::check_beside(&journal).map_err(|e| {
            e.context("nothing was paid, as the settlement could not be recorded: try again")
        })
    };
    recordable()?;
    let receipt = pay(&|_: &[u8; 32]| recordable()).await?;
    record_prefunded(
        tc,
        PrefundedSettlement {
            receipt,
            destination,
            amount,
            key_id: key_id.to_string(),
            created: RecipientWallet::unix_now(),
            used: 0,
        },
    )
    .map_err(|e| {
        e.context(format!(
            "settlement {} is paid but was not recorded, so no payment reuses it; claim it by \
             hand with `token settlement-claim`",
            hex::encode(receipt)
        ))
    })?;
    println!(
        "Pre-funded {amount} base units for {}; any bundle signed by {key_id} may claim it once.",
        hex::encode(destination)
    );
    Ok(())
}

/// List this wallet's pre-funded settlements, dropping those the destination
/// has already consumed.
///
/// Consumption is read from the configured node, which only answers for
/// applications whose state it holds: a regular node serves the shards it
/// covers, so read through an archive (`--read-rpc`, plaintext and so also
/// `--insecure-read-rpc`) to see an application executed in the global venue.
/// A settlement this node cannot speak for is listed as unknown, never
/// dropped.
///
/// Each consumed entry is dropped on its own, from a fresh read of the
/// journal: another qclient may record or mark an entry during the node
/// reads, and writing back the list read before them would lose it.
#[cfg(feature = "native-proof")]
pub(super) async fn run_prefunded(tc: &TokenCtx) -> anyhow::Result<()> {
    let entries = read_prefunded_checked(tc)?;
    if entries.is_empty() {
        println!("No pre-funded settlements.");
        return Ok(());
    }
    for entry in entries {
        let consumption = settlement_consumption(tc, &entry.destination, &entry.receipt).await;
        println!("{}", prefunded_line(&entry, &consumption));
        if consumption == Consumption::Consumed {
            forget_prefunded(tc, &entry.receipt)?;
        }
    }
    Ok(())
}

/// [`run_prefunded`]'s line for `entry`.
#[cfg(feature = "native-proof")]
fn prefunded_line(entry: &PrefundedSettlement, consumption: &Consumption) -> String {
    let destination = hex::encode(entry.destination);
    if *consumption == Consumption::Consumed {
        return format!("{} consumed by {destination}", hex::encode(entry.receipt));
    }
    let claimed = if entry.used == 0 {
        "unclaimed"
    } else {
        "claimed by a bundle; claim it by hand if that bundle never landed"
    };
    let state = match consumption {
        Consumption::Unknown(reason) => format!(
            "{claimed}, but whether {destination} consumed it is unknown ({reason}): read through \
             a node serving that application, or an archive (--read-rpc), and list again"
        ),
        Consumption::Written(reason) => format!(
            "{claimed}; a vertex is written at its consumption marker, so payments do not \
             reuse it, but it is kept: a node accepts its claim if that vertex was removed \
             ({reason}). Claim it by hand with `token settlement-claim` to try"
        ),
        _ => claimed.to_string(),
    };
    format!(
        "{} {} base units for {destination} (claimant key {}) — {state}",
        hex::encode(entry.receipt),
        entry.amount,
        entry.key_id
    )
}

/// Page cap and owned-coin limit of a bundle payment's coin scan: those of
/// `qclient token` by default, so a payment reads every coin a balance does.
/// A cap of 128 pages ended every payment once the network held more than
/// 8,192 coins, which anyone can send for fees.
#[cfg(feature = "native-proof")]
const PAY_SCAN_BUDGET: (usize, usize) = (super::SCAN_PAGES_UNCAPPED, super::SCAN_MAX_COINS);

/// What a destination bundle's settlement is: the amount to pay, the context
/// it binds, and whether the bundle executes in the global venue.
#[cfg(feature = "native-proof")]
struct BundleQuote {
    amount: u128,
    context: [u8; 32],
    global_execution: bool,
}

/// Frames before the application creation floor frame from which a deploy
/// already pays the floor: its settlement is certified and the deploy executes
/// up to [`crate::send::PAID_SUBMISSION_WAIT`] after the quote. Twice the wait
/// at the fastest frame time (10 s) covers that and the quote's snapshot lag
/// (180 frames).
#[cfg(feature = "native-proof")]
const CREATION_FLOOR_MARGIN_FRAMES: u64 = 2 * crate::send::PAID_SUBMISSION_WAIT.as_secs() / 10;

/// The settlement `quote` prices `rest` (`cost` bytes of growth) at, before
/// headroom: the charge the admitting engine requires
/// (`settlement_claim::required_settlement`), with the application creation
/// floor from [`CREATION_FLOOR_MARGIN_FRAMES`] before `floor_from`, so a deploy
/// quoted just before that frame still covers it when it executes. Also
/// whether the floor raised the charge.
#[cfg(feature = "native-proof")]
fn bundle_charge(
    selector: u8,
    quote: &quil_types::proto::node::GetTokenFeeQuoteResponse,
    rest: &quil_execution::message_envelope::CanonicalMessageBundle,
    cost: u64,
    floor_from: u64,
) -> anyhow::Result<(u128, bool)> {
    use quil_execution::token_intrinsic::settlement_claim::{
        application_creations, required_settlement,
    };
    let multiplier = quil_execution::pricing::fee_multiplier_for_cost(
        selector,
        quote.difficulty,
        quote.world_state_bytes,
        &num_bigint::BigInt::from(cost),
        quote.fee_multiplier_vote,
    )?;
    let floored = floor_from != u64::MAX
        && quote
            .observed_frame
            .saturating_add(CREATION_FLOOR_MARGIN_FRAMES)
            >= floor_from;
    let basis = if floored {
        Some(num_bigint::BigInt::from(
            quil_execution::pricing::frame_pomw_basis(quote.difficulty, quote.world_state_bytes)?,
        ))
    } else {
        None
    };
    let charge = required_settlement(
        &multiplier,
        cost,
        application_creations(rest),
        basis.as_ref(),
    );
    let raised = charge > &multiplier * num_bigint::BigInt::from(cost);
    let charge: u128 = charge
        .to_string()
        .parse()
        .map_err(|_| anyhow::anyhow!("charge exceeds the token amount range"))?;
    Ok((charge, raised))
}

/// What a quote at the application creation floor tells the operator: why
/// the amount is what it is and, above the automatic fee limit, the
/// `--max-fee` that pays it.
#[cfg(feature = "native-proof")]
fn floor_notice(amount: u128, max_fee: u128) -> String {
    let mut notice = "That is the application creation floor: a deploy pays at least a \
                      quarter of the PoMW basis per application it creates."
        .to_string();
    if amount > max_fee {
        notice.push_str(&format!(
            " It exceeds the automatic fee limit of {max_fee} base units; to pay it, \
             rerun with --max-fee {amount} (or QUILIBRIUM_MAX_FEE={amount})."
        ));
    }
    notice
}

/// Quote the settlement of `rest`, the destination bundle with its first
/// request left empty: the destination venue's quoted charge for the bundle's
/// state growth (plus the claim's marker) with the automatic headroom.
#[cfg(feature = "native-proof")]
async fn quote_bundle(
    tc: &TokenCtx,
    destination: [u8; 32],
    rest: &quil_execution::message_envelope::CanonicalMessageBundle,
) -> anyhow::Result<BundleQuote> {
    use quil_execution::token_intrinsic::settlement_claim::{
        bundle_context, marker_record, request_cost,
    };
    let cost = rest.requests.iter().skip(1).flatten().try_fold(
        marker_record()?.len() as u64,
        |total, request| -> anyhow::Result<u64> {
            let token = if quil_execution::token_intrinsic::dispatch::is_confidential_type(
                request.inner_type_prefix,
            ) {
                quil_execution::token_intrinsic::cost::state_growth(&request.inner_bytes)?
            } else {
                0
            };
            total
                .checked_add(request_cost(request)?)
                .and_then(|t| t.checked_add(token))
                .ok_or_else(|| anyhow::anyhow!("bundle cost overflow"))
        },
    )?;
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let request = |global_venue| quil_types::proto::node::GetTokenFeeQuoteRequest {
        application: destination.to_vec(),
        max_payload_bytes: cost,
        global_venue,
    };
    // An application no shard covers (and a deploy's base domain) executes in
    // the global venue; a node that does not quote that venue for the
    // application still quotes global pricing directly.
    let quote = match crate::retry::quote(&tc.connect().await?, request(false)).await {
        Ok(quote) => quote.into_inner(),
        Err(status) if status.code() == tonic::Code::Unavailable => {
            crate::retry::quote(&tc.connect().await?, request(true))
                .await
                .map_err(|e| anyhow::anyhow!("destination fee quote unavailable: {e}"))?
                .into_inner()
        }
        Err(status) => anyhow::bail!("destination fee quote unavailable: {status}"),
    };
    anyhow::ensure!(
        quote.network.as_slice() == network.as_slice()
            && quote.application.as_slice() == destination.as_slice(),
        "destination fee quote context does not match request"
    );
    let selector = quil_execution::pricing::network_selector(&network)
        .ok_or_else(|| anyhow::anyhow!("invalid network identifier"))?;
    let floor_from =
        quil_execution::token_intrinsic::settlement_claim::init_app_creation_floor_frame(selector);
    let (charge, floored) = bundle_charge(selector, &quote, rest, cost, floor_from)?;
    let amount = with_fee_headroom(charge)?.max(1);
    let context = bundle_context(rest)?;
    println!("This bundle needs {amount} base units for {cost} bytes of state growth on {} (snapshot frame {}).",
        hex::encode(destination), quote.observed_frame);
    if floored {
        println!("{}", floor_notice(amount, tc.max_fee));
    }
    check_automatic_fee("bundle settlement", amount, tc.max_fee)?;
    Ok(BundleQuote {
        amount,
        context,
        global_execution: quote.global_execution,
    })
}

/// The claim of the smallest unused pre-funded settlement of `destination`
/// covering `quote`, for the bundle it quotes; `None` when there is none.
/// Also the entry to mark claimed once a node accepts that bundle, when
/// [`take_prefunded`] left it unclaimed. Waits up to `wait` for the
/// settlement's GLOBAL record to be certified. `steps`, when given, records
/// that an earlier settlement is reused.
#[cfg(feature = "native-proof")]
async fn claim_prefunded(
    tc: &TokenCtx,
    destination: [u8; 32],
    quote: &BundleQuote,
    wait: std::time::Duration,
    steps: Option<&mut StepTimes>,
) -> anyhow::Result<Option<(Vec<u8>, Option<PendingPrefund>)>> {
    let Some((prefunded, pending)) = take_prefunded(tc, destination, quote.amount).await? else {
        return Ok(None);
    };
    if let Some(steps) = steps {
        steps.reusing_settlement();
    }
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let signer = tc
        .key_manager
        .get_signer_by_id(&prefunded.key_id)
        .map_err(|e| anyhow::anyhow!("claimant key {}: {e}", prefunded.key_id))?;
    let signature = signer
        .sign_with_domain(
            &quil_execution::token_intrinsic::settlement_claim::claimant_message(
                &network,
                &destination,
                &prefunded.receipt,
                &quote.context,
            ),
            &quil_lattice_ct::confidential::transfer::parameter_context(&network, &destination),
        )
        .map_err(|e| anyhow::anyhow!("claimant signature: {e}"))?;
    let binding = ClaimBinding::Claimant {
        key_type: signer.key_type() as u32,
        public_key: signer.public_key().to_vec(),
        signature,
    };
    println!(
        "Claiming pre-funded settlement {} ({} base units).",
        hex::encode(prefunded.receipt),
        prefunded.amount
    );
    settlement_claim(
        tc,
        destination,
        prefunded.receipt,
        prefunded.amount,
        &binding,
        None,
        wait,
    )
    .await
    .map(|claim| Some((claim, pending)))
}

/// Pay, from this wallet's QUIL, for a bundle of operations on another
/// application and return the claim to place first in that bundle.
///
/// `rest` is the destination bundle with its first request left empty. The
/// settlement covers [`quote_bundle`]'s amount and goes to the destination
/// venue's provers. `payment`, when given, also pays `value` QUIL to the
/// payee in the same transaction (a paid mint's price). Waits up to `wait` for
/// the settlement's GLOBAL record to be certified. Also whether the bundle
/// executes in the global venue, and the pre-funded settlement to mark
/// claimed once a node accepts the bundle ([`PendingPrefund::accepted`]).
/// Times the payment and the wait in `steps`.
#[cfg(feature = "native-proof")]
pub(super) async fn pay_for_bundle(
    tc: &TokenCtx,
    destination: [u8; 32],
    rest: &quil_execution::message_envelope::CanonicalMessageBundle,
    payment: Option<(RecipientAddress, u128)>,
    wait: std::time::Duration,
    steps: &mut StepTimes,
) -> anyhow::Result<(Vec<u8>, bool, Option<PendingPrefund>)> {
    // Boxed: the payment makes this future large in a debug build.
    Box::pin(pay_for_bundle_with(
        tc,
        destination,
        rest,
        payment,
        wait,
        steps,
        async |amount, binding, payment| {
            run_pay(
                tc,
                destination,
                amount,
                binding,
                None,
                payment,
                PAY_SCAN_BUDGET.0,
                PAY_SCAN_BUDGET.1,
                None,
            )
            .await
        },
    ))
    .await
}

/// [`pay_for_bundle`] with its payment made by `pay` (the wallet's [`run_pay`]
/// outside tests), given the amount, the binding and the payment coin.
#[cfg(feature = "native-proof")]
async fn pay_for_bundle_with<Pay>(
    tc: &TokenCtx,
    destination: [u8; 32],
    rest: &quil_execution::message_envelope::CanonicalMessageBundle,
    payment: Option<(RecipientAddress, u128)>,
    wait: std::time::Duration,
    steps: &mut StepTimes,
    pay: Pay,
) -> anyhow::Result<(Vec<u8>, bool, Option<PendingPrefund>)>
where
    Pay: AsyncFnOnce(
        u128,
        SettlementBinding,
        Option<(RecipientAddress, u128)>,
    ) -> anyhow::Result<[u8; 32]>,
{
    let quote = quote_bundle(tc, destination, rest).await?;
    let claimed_payment = paid_bundle::claimed_payment(&payment)?;
    // A pre-funded settlement of this destination pays for the bundle without
    // a new transaction. One that also carries a payment coin is not reused:
    // the payment is part of the settlement, chosen when it was paid.
    if payment.is_none() {
        if let Some((claim, pending)) =
            claim_prefunded(tc, destination, &quote, wait, Some(&mut *steps)).await?
        {
            return Ok((claim, quote.global_execution, pending));
        }
    }
    let receipt = pay(
        quote.amount,
        SettlementBinding::Bundle(quote.context),
        payment,
    )
    .await?;
    steps.begin(Step::Certify);
    println!("Waiting for the settlement to be certified in global state...");
    let claim = settlement_claim(
        tc,
        destination,
        receipt,
        quote.amount,
        &ClaimBinding::Bundle(quote.context),
        claimed_payment,
        wait,
    )
    .await?;
    Ok((claim, quote.global_execution, None))
}

/// SHA3-256 of a bundle's canonical bytes: what a shard routes it by, and what
/// node logs name it by (`bundle=` and its first 4 bytes).
fn bundle_id(bundle: &quil_types::proto::global::MessageBundle) -> anyhow::Result<[u8; 32]> {
    use sha3::Digest;
    let canonical =
        quil_execution::message_envelope::proto_message_bundle_to_canonical_bytes(bundle)
            .map_err(|e| anyhow::anyhow!("canonicalize bundle: {e}"))?;
    Ok(sha3::Sha3_256::digest(canonical).into())
}

/// How long a custom-token operation waits for its QUIL settlement to be
/// certified before giving up.
#[cfg(feature = "native-proof")]
const SETTLEMENT_WAIT: std::time::Duration = std::time::Duration::from_secs(900);

/// Submit a wallet operation. QUIL operations pay their own fee; every other
/// application's operations carry a QUIL fee through a settlement claim.
/// Returns what identifies the submission, for an operation the global commit
/// decides.
#[cfg(feature = "native-proof")]
async fn submit_operation(
    tc: &TokenCtx,
    wallet: &RecipientWallet,
    client: &mut quil_types::proto::node::node_service_client::NodeServiceClient<
        tonic::transport::Channel,
    >,
    bytes: Vec<u8>,
) -> anyhow::Result<Option<Submitted>> {
    if wallet.application == quil_execution::domains::QUIL_TOKEN {
        refresh_submission_fee(tc, client, &bytes).await?;
    }
    submit_refreshed_operation(tc, wallet, client, bytes).await
}

/// [`submit_operation`] for a caller that has just refreshed the fee itself
/// and rebuilt if it had moved — the price is not quoted twice. The coin root
/// the operation cites is checked first ([`RecipientWallet::check_cited_root`]).
#[cfg(feature = "native-proof")]
async fn submit_refreshed_operation(
    tc: &TokenCtx,
    wallet: &RecipientWallet,
    client: &quil_types::proto::node::node_service_client::NodeServiceClient<
        tonic::transport::Channel,
    >,
    bytes: Vec<u8>,
) -> anyhow::Result<Option<Submitted>> {
    let operation = RootChecked::check(wallet, client, bytes, RootLimit::Retained).await?;
    deliver_operation(tc, wallet, operation).await
}

/// Deliver an operation whose fee and cited root were checked: QUIL
/// operations to the node, others in a paid bundle.
#[cfg(feature = "native-proof")]
async fn deliver_operation(
    tc: &TokenCtx,
    wallet: &RecipientWallet,
    operation: RootChecked,
) -> anyhow::Result<Option<Submitted>> {
    if wallet.application == quil_execution::domains::QUIL_TOKEN {
        let mut submitted = Submitted::of(&wallet.network, wallet.application, operation.bytes());
        let bundle = wallet
            .submit(
                &mut crate::retry::connect(|| tc.connect_submit()).await?,
                &tc.submit_key_manager,
                operation,
            )
            .await?;
        if let Some(submitted) = &mut submitted {
            submitted.bundle = bundle;
        }
        return Ok(submitted);
    }
    paid_bundle::submit_paid(tc, wallet, operation, None, SETTLEMENT_WAIT, false).await
}

/// Build a token's mint-entitlement tree from a file of
/// `<key type> <public key hex> <amount>` lines: prints the root to put in the
/// token's configuration and each entitlement's proof.
#[cfg(feature = "native-proof")]
pub(super) fn run_entitlements(tc: &TokenCtx, file: &std::path::Path) -> anyhow::Result<()> {
    use quil_execution::token_intrinsic::entitlement;
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let text = std::fs::read_to_string(file)?;
    // Entitled keys are Falcon-512: application authority is post-quantum only.
    let key_type = quil_types::crypto::KeyType::Falcon512 as u32;
    let entries = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split_whitespace();
            let (key, amount) = (fields.next(), fields.next());
            let (Some(key), Some(amount), None) = (key, amount, fields.next()) else {
                anyhow::bail!("each line is `<Falcon-512 public key hex> <amount>`: {line:?}");
            };
            let key = hex::decode(key.strip_prefix("0x").unwrap_or(key))?;
            anyhow::ensure!(
                key.len() == quil_crypto::FALCON_PUBLIC_KEY_LEN,
                "entitled keys must be {}-byte Falcon-512 public keys: {line:?}",
                quil_crypto::FALCON_PUBLIC_KEY_LEN
            );
            Ok((key, amount.parse::<u128>()?))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    anyhow::ensure!(!entries.is_empty(), "no entitlements in {}", file.display());
    let leaves: Vec<[u8; 32]> = entries
        .iter()
        .map(|(key, amount)| entitlement::leaf(&network, key_type, key, *amount))
        .collect();
    let (root, proofs) = entitlement::build(&leaves)?;
    println!("Entitlement root: {}", hex::encode(root));
    for ((key, amount), proof) in entries.iter().zip(&proofs) {
        println!("{} {amount} proof {}", hex::encode(key), hex::encode(proof));
    }
    Ok(())
}

/// Print this wallet's QUIL payee address and its payment address.
#[cfg(feature = "native-proof")]
pub(super) fn run_payment_address(tc: &TokenCtx) -> anyhow::Result<()> {
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = RecipientWallet::load(tc, &network, &quil_execution::domains::QUIL_TOKEN)?;
    let encoded = wallet.printable_address()?.encode();
    println!("Payee address: {}", hex::encode(encoded));
    println!(
        "Payment address: {}",
        hex::encode(quil_execution::token_intrinsic::settlement_record::payment_address(&encoded)?)
    );
    Ok(())
}

/// A certified settlement record whose fields are not the requested claim's.
#[cfg(feature = "native-proof")]
#[derive(Debug)]
struct RecordMismatch(String);

#[cfg(feature = "native-proof")]
impl std::fmt::Display for RecordMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "settlement record does not match the requested claim: {}",
            self.0
        )
    }
}

#[cfg(feature = "native-proof")]
impl std::error::Error for RecordMismatch {}

/// `token settlement-claim`: the claim spending `receipt` in the bundle whose
/// context is `context`. The witness carries only a proof, so a paid
/// settlement's payment comes from the caller; a claim without it never
/// matches the record, and the error says which options supply it.
#[cfg(feature = "native-proof")]
pub(super) async fn run_settlement_claim(
    tc: &TokenCtx,
    destination: [u8; 32],
    receipt: [u8; 32],
    amount: u128,
    context: [u8; 32],
    payment: Option<([u8; 32], u128)>,
    wait: std::time::Duration,
) -> anyhow::Result<Vec<u8>> {
    settlement_claim(
        tc,
        destination,
        receipt,
        amount,
        &ClaimBinding::Bundle(context),
        payment,
        wait,
    )
    .await
    .map_err(|error| {
        if payment.is_none() && error.is::<RecordMismatch>() {
            anyhow::anyhow!("{error:#}; a paid settlement needs --payment-address and --payment")
        } else {
            error
        }
    })
}

/// Pause between a settlement claim's witness reads while waiting.
#[cfg(feature = "native-proof")]
const WITNESS_POLL: std::time::Duration = std::time::Duration::from_secs(5);

/// Build the claim spending settlement `receipt` in `destination`'s bundle,
/// from a global membership witness. Waits up to `wait` for the settlement's
/// GLOBAL record to reach a certified root this node retains.
#[cfg(feature = "native-proof")]
pub(super) async fn settlement_claim(
    tc: &TokenCtx,
    destination: [u8; 32],
    receipt: [u8; 32],
    amount: u128,
    binding: &ClaimBinding,
    payment: Option<([u8; 32], u128)>,
    wait: std::time::Duration,
) -> anyhow::Result<Vec<u8>> {
    use quil_execution::token_intrinsic::{settlement_claim::SettlementClaim, settlement_record};
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let deadline = std::time::Instant::now() + wait;
    // A settlement another operation's spend of its inputs beat is refused
    // on arrival and never certified; the wait reads its inputs each poll.
    let mut inputs = pending::InputWatch::settlement(tc, &receipt);
    let mut told = false;
    loop {
        // The settlement is paid and the wait has its own deadline, so a
        // failed connection is as transient here as an unavailable node.
        let connected = tc.connect().await;
        let response = match &connected {
            Ok(client) => {
                client
                    .clone()
                    .get_mint_authorization_witness(
                        quil_types::proto::node::GetMintAuthorizationWitnessRequest {
                            receipt: receipt.to_vec(),
                        },
                    )
                    .await
            }
            Err(error) => Err(tonic::Status::unavailable(format!("{error:#}"))),
        };
        match response {
            Ok(witness) => {
                let witness = witness.into_inner();
                if witness.found {
                    let global_root: [u8; 32] = witness
                        .global_root
                        .as_slice()
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("witness global root must be 32 bytes"))?;
                    let claim = SettlementClaim {
                        network,
                        application: destination,
                        cited_global_frame: witness.cited_frame,
                        global_root,
                        receipt,
                        settlement: amount,
                        context: match binding {
                            ClaimBinding::Bundle(context) => *context,
                            ClaimBinding::Claimant { .. } => [0; 32],
                        },
                        payment_address: payment.map_or([0; 32], |(address, _)| address),
                        payment: payment.map_or(0, |(_, value)| value),
                        claimant_key_type: match binding {
                            ClaimBinding::Bundle(_) => 0,
                            ClaimBinding::Claimant { key_type, .. } => *key_type,
                        },
                        claimant_public_key: match binding {
                            ClaimBinding::Bundle(_) => Vec::new(),
                            ClaimBinding::Claimant { public_key, .. } => public_key.clone(),
                        },
                        claimant_signature: match binding {
                            ClaimBinding::Bundle(_) => Vec::new(),
                            ClaimBinding::Claimant { signature, .. } => signature.clone(),
                        },
                        forest_proof: witness.forest_proof,
                    };
                    // The record must carry exactly this destination, context
                    // and amount; a mismatch will never admit.
                    settlement_record::verify_membership(
                        &network,
                        &claim.entry()?,
                        &global_root,
                        &claim.forest_proof,
                    )
                    .map_err(|e| RecordMismatch(e.to_string()))?;
                    return Ok(claim.encode()?);
                }
            }
            Err(status) if crate::retry::transient(status.code()) => {}
            Err(status) => return Err(anyhow::anyhow!("settlement witness: {status}")),
        }
        if let Ok(client) = &connected {
            inputs.poll(client, deadline, WITNESS_POLL).await?;
        }
        let expired = std::time::Instant::now() >= deadline;
        let mut halt = None;
        // Asked as the wait begins, for the operator, and for its error.
        if let Some(client) = connected.as_ref().ok().filter(|_| expired || !told) {
            halt = inclusion::NodeStatus::read(client)
                .await
                .halt_note("settlement");
            if let Some(note) = halt.as_ref().filter(|_| !expired) {
                eprintln!("{note}");
            }
            told = true;
        }
        anyhow::ensure!(
            !expired,
            "settlement {} not yet certified in a retained global root after {} s; the node's \
             GetMintAuthorizationStatus RPC for this receipt says what is missing, and its log \
             line \"mint claim: no citable authorization yet\" names the frame it searched{}",
            hex::encode(receipt),
            wait.as_secs(),
            halt.map(|note| format!(
                ". {note} The `token inclusion` command printed as it was submitted shows whether \
                 it committed"
            ))
            .unwrap_or_default()
        );
        tokio::time::sleep(WITNESS_POLL).await;
    }
}

/// Split one unspent coin into the requested pieces plus remainder, all owned
/// by this wallet. One transaction yields at most the circuit's output count.
#[cfg(feature = "native-proof")]
#[allow(clippy::too_many_arguments)] // the split's parts, as its callers name them
pub(crate) async fn run_split(
    tc: &TokenCtx,
    application: &str,
    coin: &str,
    pending: NamedPending,
    pieces: &[u128],
    fee: u128,
    max_pages: usize,
    max_coins: usize,
    wait: std::time::Duration,
) -> anyhow::Result<()> {
    let application = identifier(application)?;
    let coin_address = identifier(coin)?;
    anyhow::ensure!(
        application == quil_execution::domains::QUIL_TOKEN || fee == 0,
        "custom-token outflow cannot pay a QUIL fee"
    );
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = std::sync::Arc::new(RecipientWallet::load(tc, &network, &application)?);
    let limits = compile_limits();
    let mut client = tc.connect().await?;
    let coins = wallet
        .clone()
        .scan_named(&client, max_pages, max_coins, &[coin_address], pending)
        .await?;
    let source = coins
        .into_iter()
        .find(|owned| owned.address == coin_address)
        .ok_or_else(|| anyhow::anyhow!("coin is not an unspent coin of this wallet"))?;
    let amounts = split_amounts(*source.amount, pieces, fee, limits.max_outputs)?;
    let destinations = amounts
        .into_iter()
        .map(|amount| (wallet.address().clone(), amount))
        .collect();
    let bytes = wallet
        .clone()
        .create_transfer(
            &client,
            vec![(source.address, source.output)],
            destinations,
            fee,
            limits,
            native_budget(),
        )
        .await?;
    let submitted = submit_operation(tc, &wallet, &mut client, bytes).await?;
    let follow = Follow { wait, max_pages };
    inclusion::follow(tc, &wallet, "split", submitted, follow).await
}

/// Merge the named coins (or the largest unspent coins without a pending
/// spend) into one coin owned by this wallet. One transaction consumes at most
/// the circuit's input count.
#[cfg(feature = "native-proof")]
#[allow(clippy::too_many_arguments)] // the merge's parts, as its callers name them
pub(crate) async fn run_merge(
    tc: &TokenCtx,
    application: &str,
    coins: &[String],
    pending: NamedPending,
    fee: u128,
    max_pages: usize,
    max_coins: usize,
    wait: std::time::Duration,
) -> anyhow::Result<()> {
    let application = identifier(application)?;
    anyhow::ensure!(
        application == quil_execution::domains::QUIL_TOKEN || fee == 0,
        "custom-token outflow cannot pay a QUIL fee"
    );
    let requested = coins
        .iter()
        .filter(|value| value.as_str() != "all")
        .map(|value| identifier(value))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = std::sync::Arc::new(RecipientWallet::load(tc, &network, &application)?);
    let limits = compile_limits();
    let mut client = tc.connect().await?;
    let scan = wallet.clone();
    let (selected, total) = if requested.is_empty() {
        // Boxed: polled inline it overflows a 2 MiB thread stack in a debug
        // build.
        Box::pin(scan.scan_unnamed_merge(&client, max_pages, max_coins, limits.max_inputs)).await?
    } else {
        let owned = scan
            .scan_named(&client, max_pages, max_coins, &requested, pending)
            .await?;
        merge_selection(owned, &requested, limits.max_inputs)?
    };
    let merged = total
        .checked_sub(fee)
        .filter(|merged| *merged > 0)
        .ok_or_else(|| anyhow::anyhow!("merged coins must exceed the fee"))?;
    let bytes = wallet
        .clone()
        .create_transfer(
            &client,
            selected
                .into_iter()
                .map(|coin| (coin.address, coin.output))
                .collect(),
            vec![(wallet.address().clone(), merged)],
            fee,
            limits,
            native_budget(),
        )
        .await?;
    let submitted = submit_operation(tc, &wallet, &mut client, bytes).await?;
    let follow = Follow { wait, max_pages };
    inclusion::follow(tc, &wallet, "merge", submitted, follow).await
}

/// `token merge --batch`'s run lock in the config directory: one batch at a
/// time per wallet, so two runs never plan the same coins. GLOBAL consumes a
/// coin once and rejects a second merge of it whole, its fee included, so on
/// QUIL two runs at once waste proving time but lose no coin. A custom
/// token's merge is paid by a settlement bound to it, sent before the merge:
/// the rejected merge's is lost.
#[cfg(feature = "native-proof")]
pub(super) const MERGE_BATCH_LOCK: &str = "token-merge-batch.lock";

/// Hold [`MERGE_BATCH_LOCK`] for a batch run over the coins of
/// `application`; refused while another run holds it. Where none can be had
/// a QUIL batch runs without it, with a warning, and a custom token's, which
/// could lose QUIL, is refused. The lock ends with what this returns. A link
/// in its place is refused, so a root run creates no file where another user
/// points it.
#[cfg(feature = "native-proof")]
pub(super) fn lock_merge_batch(
    dir: &std::path::Path,
    application: &[u8; 32],
) -> anyhow::Result<crate::file_lock::FileLock> {
    let lock = dir.join(MERGE_BATCH_LOCK);
    let held = crate::file_lock::hold_beside_or(&lock.with_extension(""), |error| {
        let none = format!("no lock can be had at {} ({error})", lock.display());
        anyhow::ensure!(
            application == &quil_execution::domains::QUIL_TOKEN,
            "{none}, and a custom token's batch merge does not run without one: of two at once \
             that merge the same coins, one loses the QUIL settlement it paid. Nothing done; run \
             it as the owner of the config directory, on a file system that takes locks, or \
             merge without --batch"
        );
        Ok(format!(
            "warning: `token merge --batch` runs without a lock, since {none}: two at once may \
             merge the same coins, and the network then rejects one merge, which wastes its \
             proving time but loses no coins. Run one qclient command at a time."
        ))
    })?;
    held.ok_or_else(|| {
        anyhow::anyhow!(
            "another `token merge --batch` is running for this wallet (it holds {}); nothing done",
            lock.display()
        )
    })
}

/// Journal, then deliver, one proved batch merge: refresh the fee and check
/// the cited root under `limit` first, so a refusal leaves nothing
/// journaled. Its coins are journaled before delivery ([`MERGE_JOURNAL`]): a
/// rerun must never spend a coin whose merge may already be on its way, so a
/// failed delivery leaves them out for two hours, and its error says so.
#[cfg(feature = "native-proof")]
async fn submit_batch_merge(
    tc: &TokenCtx,
    wallet: &RecipientWallet,
    client: &mut quil_types::proto::node::node_service_client::NodeServiceClient<
        tonic::transport::Channel,
    >,
    addresses: &[[u8; 32]],
    bytes: Vec<u8>,
    limit: RootLimit,
) -> anyhow::Result<Option<Submitted>> {
    refresh_submission_fee(tc, client, &bytes).await?;
    let merge = RootChecked::check(wallet, client, bytes, limit).await?;
    super::legacy::record_journaled(
        &tc.config_dir,
        MERGE_JOURNAL,
        RecipientWallet::unix_now(),
        addresses.iter().copied(),
    )?;
    deliver_operation(tc, wallet, merge).await.map_err(|error| {
        error.context(format!(
            "this merge's {} coins were journaled before its delivery failed; later runs leave them out for two hours",
            addresses.len()
        ))
    })
}

/// `token merge --batch`: merge the wallet's unspent coins in disjoint groups
/// of at most the circuit's inputs, largest first, in segments: each the
/// groups one witness pass serves ([`segment_groups`]), their paths from one
/// coin scan; the next scan plans the groups left. One run at a time
/// ([`lock_merge_batch`]). Each merge's coins are journaled before it is
/// submitted ([`MERGE_JOURNAL`], reread before each merge), and later merges
/// and later runs leave them for two hours, so no coin is spent twice. Every
/// merge cites its scan's root. Until a merge
/// from the scan is submitted, the scan is fresh: its merge is refused only
/// once GLOBAL has evicted that root, as a single operation's, and the run
/// stops, as scanning again cannot cure it. After that, a proved merge whose
/// root has aged past [`SUBMIT_ROOT_MAX_AGE`] is dropped unjournaled and the
/// run rescans. A rescan plans the coins left, merged outputs among them, so
/// how many merges a run makes depends on how fast GLOBAL publishes roots.
/// The first error stops the run; merges submitted before it stand, and a
/// rerun merges the rest.
#[cfg(feature = "native-proof")]
pub(crate) async fn run_merge_batch(
    tc: &TokenCtx,
    application: &str,
    fee: u128,
    max_pages: usize,
    max_coins: usize,
    wait: std::time::Duration,
) -> anyhow::Result<()> {
    let prove = |wallet: std::sync::Arc<RecipientWallet>, spend, recipients, limits| async move {
        let permit = PROVING.acquire().await?;
        wallet
            .prove_transfer(permit, spend, recipients, fee, limits, native_budget())
            .await
    };
    run_merge_batch_proving(
        tc,
        application,
        fee,
        (max_pages, max_coins),
        wait,
        MAX_WITNESS_SUBTREE_COINS,
        prove,
    )
    .await
}

/// [`run_merge_batch`] with its scan's page and coin caps in `scan`, each
/// merge's operation from `prove` (its spend, outputs and limits; the fee
/// is the run's) and each segment sized to `witness_cap` coins under its
/// subtrees.
#[cfg(feature = "native-proof")]
async fn run_merge_batch_proving<P, F>(
    tc: &TokenCtx,
    application: &str,
    fee: u128,
    (max_pages, max_coins): (usize, usize),
    wait: std::time::Duration,
    witness_cap: usize,
    prove: P,
) -> anyhow::Result<()>
where
    P: Fn(
        std::sync::Arc<RecipientWallet>,
        Spend,
        Vec<(RecipientAddress, u128)>,
        quil_lattice_ct::confidential::transfer::CompileLimits,
    ) -> F,
    F: std::future::Future<Output = anyhow::Result<Vec<u8>>>,
{
    let application = identifier(application)?;
    anyhow::ensure!(
        application == quil_execution::domains::QUIL_TOKEN || fee == 0,
        "custom-token outflow cannot pay a QUIL fee"
    );
    let _lock = lock_merge_batch(&tc.config_dir, &application)?;
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = std::sync::Arc::new(RecipientWallet::load(tc, &network, &application)?);
    let limits = compile_limits();
    let mut client = tc.connect().await?;
    let waits = !wait.is_zero();
    let started = std::time::Instant::now();
    let mut exclude = super::legacy::recently_journaled(&tc.config_dir, MERGE_JOURNAL);
    let mut submitted = Vec::new();
    let mut merges = 0usize;
    let outcome = async {
        loop {
            let owned = wallet
                .clone()
                .scan_spendable(&client, max_pages, max_coins)
                .await?;
            let plan = merge_plan(owned, &exclude, limits.max_inputs, fee)?;
            let say = |plan: &MergePlan, taken: usize, left: usize| {
                let deferred = match left {
                    0 => String::new(),
                    left => format!(
                        ", {taken} from this scan and {left} after a rescan (one witness pass adds merges up to {witness_cap} coins under their subtrees)"
                    ),
                };
                super::output::line(format!(
                    "Merge plan: {} merges{deferred}; left out: {} coins submitted in the last two hours, {} groups not above the fee, {} lone coins.",
                    taken + left,
                    plan.excluded,
                    plan.below_fee,
                    plan.lone
                ));
            };
            if plan.groups.is_empty() {
                say(&plan, 0, 0);
                return anyhow::Ok(());
            }
            let (mut segment, left) = wallet.merge_segment(&client, plan, witness_cap).await?;
            let planned = segment.plan.groups.len();
            say(&segment.plan, planned, left);
            let mut rescan = false;
            // Whether a merge from this scan was submitted: until one is, a
            // stale root is not cured by scanning again.
            let mut fresh = true;
            for index in 0..planned {
                exclude.extend(super::legacy::recently_journaled(
                    &tc.config_dir,
                    MERGE_JOURNAL,
                ));
                let (group, total) = segment.plan.groups[index].clone();
                if segment.plan.coins[group]
                    .iter()
                    .any(|coin| exclude.contains(&coin.address))
                {
                    super::output::line(format!(
                        "Merge {} of {planned}: a coin was journaled since the plan; skipped.",
                        index + 1
                    ));
                    continue;
                }
                let (spend, _) = segment.take_spend(index)?;
                let merged = total
                    .checked_sub(fee)
                    .filter(|merged| *merged > 0)
                    .ok_or_else(|| anyhow::anyhow!("merged coins must exceed the fee"))?;
                let addresses: Vec<[u8; 32]> =
                    spend.coins.iter().map(|(address, _)| *address).collect();
                super::output::line(format!(
                    "Merge {} of {planned}: proving {} coins ({total} base units); {merges} submitted, {}s elapsed.",
                    index + 1,
                    addresses.len(),
                    started.elapsed().as_secs()
                ));
                let bytes = prove(
                    wallet.clone(),
                    spend,
                    vec![(wallet.address().clone(), merged)],
                    limits,
                )
                .await?;
                let limit = if fresh {
                    RootLimit::Retained
                } else {
                    RootLimit::HalfHistory
                };
                let result =
                    submit_batch_merge(tc, &wallet, &mut client, &addresses, bytes, limit).await;
                let sent = match result {
                    Err(error) if !fresh && error.is::<StaleRoot>() => {
                        super::output::line(format!(
                            "Merge {} of {planned}: {error}. Rescanning for the remaining merges.",
                            index + 1
                        ));
                        rescan = true;
                        break;
                    }
                    result => result?,
                };
                exclude.extend(addresses);
                merges += 1;
                fresh = false;
                match sent {
                    Some(sent) => {
                        inclusion::announce(tc, "merge", &sent, waits).await;
                        submitted.push(sent);
                    }
                    None => super::output::line("Confidential merge submitted.".into()),
                }
            }
            if !rescan && left == 0 {
                return Ok(());
            }
        }
    }
    .await;
    if let Err(error) = outcome {
        return Err(if merges == 0 {
            error
        } else {
            error.context(format!(
                "{merges} merges submitted before this failure stand; rerun to merge the rest"
            ))
        });
    }
    super::output::line(format!(
        "{merges} merges submitted in {}s.",
        started.elapsed().as_secs()
    ));
    if !waits || submitted.is_empty() {
        return Ok(());
    }
    let deadline = std::time::Instant::now() + wait;
    inclusion::settle(
        tc,
        &wallet,
        "merge",
        &submitted,
        Follow { wait, max_pages },
        deadline,
    )
    .await
}

/// Fund a escrow for a recipient's escrow address. This wallet's
/// Falcon key is the refund authority; the refund frame defaults to the node's
/// current global head plus about one day. Delivery is not finality.
#[cfg(feature = "native-proof")]
pub(crate) async fn run_pending_create(
    tc: &TokenCtx,
    application: &str,
    recipient: &str,
    amount: u128,
    fee: u128,
    refund_after: Option<u64>,
    max_pages: usize,
    max_coins: usize,
    wait: std::time::Duration,
) -> anyhow::Result<()> {
    use quil_lattice_ct::confidential::pending_claim::EscrowPolicy;
    use quil_types::crypto::Signer;
    let application = identifier(application)?;
    anyhow::ensure!(amount > 0, "escrow amount must be positive");
    anyhow::ensure!(
        application == quil_execution::domains::QUIL_TOKEN || fee == 0,
        "custom-token outflow cannot pay a QUIL fee"
    );
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = std::sync::Arc::new(RecipientWallet::load(tc, &network, &application)?);
    let (recipient_address, recipient_authority) =
        parse_escrow_address(recipient, &wallet.context)?;
    let refund_signer = falcon_signer(tc)?;
    let limits = compile_limits();
    let mut client = tc.connect().await?;
    let refund_after_global_frame = match refund_after {
        Some(frame) => frame,
        None => client
            .get_node_info(quil_types::proto::node::GetNodeInfoRequest::default())
            .await?
            .into_inner()
            .last_global_head_frame
            .checked_add(DEFAULT_REFUND_FRAMES)
            .ok_or_else(|| anyhow::anyhow!("refund frame overflows"))?,
    };
    let coins = wallet
        .clone()
        .scan_spendable(&client, max_pages, max_coins)
        .await?;
    let (selected, change) = select_coins(coins, amount, fee, limits.max_inputs)?;
    let escrow = EscrowDestination {
        recipient: recipient_address,
        refund: wallet.address().clone(),
        amount,
        policy: EscrowPolicy {
            recipient: recipient_authority,
            refund: refund_signer
                .public_key()
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid refund authority key"))?,
            refund_after_global_frame,
        },
    };
    let mut change_outputs = Vec::new();
    if *change != 0 {
        change_outputs.push((wallet.address().clone(), *change));
    }
    let bytes = wallet
        .clone()
        .create_pending(
            &client,
            selected
                .into_iter()
                .map(|coin| (coin.address, coin.output))
                .collect(),
            escrow,
            change_outputs,
            fee,
            limits,
            native_budget(),
        )
        .await?;
    let submitted = submit_operation(tc, &wallet, &mut client, bytes).await?;
    super::output::line(format!(
        "Its refund authority becomes eligible at GLOBAL frame {refund_after_global_frame}."
    ));
    let follow = Follow { wait, max_pages };
    inclusion::follow(tc, &wallet, "escrow funding", submitted, follow).await
}

/// The net amount of a reward mint, in QUIL: `verb` is "Minting" when
/// authorizing and "Claiming" when claiming. `verbose` adds the reward and
/// fee it is the difference of, exactly.
fn mint_amounts_line(verb: &str, reward: u128, fee: u128, verbose: bool) -> String {
    use super::balance::{quil_amount, quil_brief};
    let net = reward.saturating_sub(fee);
    if !verbose {
        return format!("{verb} {} QUIL", quil_brief(net));
    }
    format!(
        "{verb} {} QUIL (reward {} QUIL less fee {} QUIL; {net} base units).",
        quil_amount(net),
        quil_amount(reward),
        quil_amount(fee)
    )
}

/// What a reward mint reports as it goes. The CLI prints
/// [`MintEvent::cli_line`]; the node manager shows the events itself.
#[cfg(feature = "native-proof")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MintEvent {
    /// The authorization's reward and fee.
    Amounts { reward: u128, fee: u128 },
    /// Proving the authorization.
    Proving,
    /// The authorization was delivered and its bytes saved for the claim.
    Submitted {
        cited_frame: u64,
        saved: std::path::PathBuf,
    },
    /// A claim was delivered.
    Claimed,
}

#[cfg(feature = "native-proof")]
impl MintEvent {
    /// The line `token mint` prints for the event, if any.
    pub(crate) fn cli_line(&self) -> Option<String> {
        self.cli_line_with(crate::verbosity::on())
    }

    /// [`Self::cli_line`], with `verbose` adding exact amounts and frames.
    fn cli_line_with(&self, verbose: bool) -> Option<String> {
        Some(match self {
            Self::Amounts { reward, fee } => mint_amounts_line("Minting", *reward, *fee, verbose),
            // `token mint` prints a claim's identifiers after its event.
            Self::Proving | Self::Claimed => return None,
            Self::Submitted { cited_frame, saved } => format!(
                "Reward mint authorization submitted to GLOBAL and saved to {}.{}",
                saved.display(),
                if verbose {
                    format!(
                        " It cites the reward root of GLOBAL frame {cited_frame}, which is \
                         not its inclusion frame."
                    )
                } else {
                    String::new()
                }
            ),
        })
    }
}

/// The fee a reward mint pays out of the minted amount: `explicit`, or the
/// global venue's quote for one coin and the receipt marker.
#[cfg(feature = "native-proof")]
pub(crate) async fn reward_mint_fee(tc: &TokenCtx, explicit: Option<u128>) -> anyhow::Result<u128> {
    // Reward mints execute in the global venue: quote its pricing.
    quoted_quil_fee(
        tc,
        explicit,
        quil_execution::token_intrinsic::cost::Shape {
            coins: 1,
            markers: 1,
            escrow: false,
        },
        true,
    )
    .await
}

/// This prover's reward, read and checked against its GLOBAL root, ready
/// to authorize as one mint less `fee`.
#[cfg(feature = "native-proof")]
pub(crate) struct MintPlan {
    pub cited_frame: u64,
    pub reward: u128,
    pub fee: u128,
    reward_root: [u8; 32],
    claim: quil_lattice_ct::confidential::mint::RewardClaim,
    signer: std::sync::Arc<quil_crypto::FalconSigner>,
    wallet: std::sync::Arc<RecipientWallet>,
    client:
        quil_types::proto::node::node_service_client::NodeServiceClient<tonic::transport::Channel>,
}

#[cfg(feature = "native-proof")]
impl MintPlan {
    /// The wallet the mint pays by default, as output names it
    /// ([`RecipientWallet::own_payee`]).
    pub(crate) fn own_address(&self) -> String {
        self.wallet.own_payee()
    }
}

/// Read this prover's claimable reward for a mint paying `fee`.
#[cfg(feature = "native-proof")]
pub(crate) async fn plan_mint(tc: &TokenCtx, fee: u128) -> anyhow::Result<MintPlan> {
    let application = quil_execution::domains::QUIL_TOKEN;
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = std::sync::Arc::new(RecipientWallet::load(tc, &network, &application)?);
    let client = tc.connect().await?;
    let signer = falcon_signer(tc)?;
    let (cited_frame, reward_root, claim) = wallet.reward_claim(&client, signer.as_ref()).await?;
    claim
        .value
        .checked_sub(fee)
        .filter(|value| *value > 0)
        .ok_or_else(|| anyhow::anyhow!("claimable reward must exceed the fee"))?;
    Ok(MintPlan {
        cited_frame,
        reward: claim.value,
        fee,
        reward_root,
        claim,
        signer,
        wallet,
        client,
    })
}

/// Prove and submit `plan`'s authorization to `recipient` (default: this
/// wallet), saving its bytes for the claim stage as
/// `mint-<cited frame>.bin` in the config directory.
#[cfg(feature = "native-proof")]
pub(crate) async fn execute_mint(
    tc: &TokenCtx,
    plan: MintPlan,
    recipient: Option<&str>,
    on_event: impl FnMut(MintEvent),
) -> anyhow::Result<()> {
    submit_mint(tc, plan, recipient, on_event).await.map(|_| ())
}

/// [`execute_mint`], returning the saved file and the authorization's
/// statement, for a wait until it is claimable.
#[cfg(feature = "native-proof")]
async fn submit_mint(
    tc: &TokenCtx,
    plan: MintPlan,
    recipient: Option<&str>,
    mut on_event: impl FnMut(MintEvent),
) -> anyhow::Result<(
    std::path::PathBuf,
    quil_lattice_ct::confidential::mint::MintStatement,
)> {
    use quil_types::crypto::Signer;
    let MintPlan {
        cited_frame,
        reward,
        fee,
        reward_root,
        claim,
        signer,
        wallet,
        mut client,
    } = plan;
    on_event(MintEvent::Amounts { reward, fee });
    let recipient = match recipient {
        Some(recipient) => parse_recipient(recipient, &wallet.context)?,
        None => wallet.address().clone(),
    };
    let signer: std::sync::Arc<dyn Signer> = signer;
    on_event(MintEvent::Proving);
    let bytes = wallet
        .clone()
        .create_mint(
            cited_frame,
            reward_root,
            vec![claim],
            vec![signer],
            vec![(recipient, reward - fee)],
            fee,
            1,
            1,
            native_budget(),
        )
        .await?;
    let saved = tc.config_dir.join(format!("mint-{cited_frame}.bin"));
    quil_config::atomic_write(&saved, &bytes, 0o644)?;
    let statement = quil_lattice_ct::confidential::mint::Mint::decode(
        &bytes,
        &wallet.network,
        &wallet.application,
    )
    .map_err(|e| anyhow::anyhow!("invalid mint: {e:?}"))?
    .statement;
    submit_operation(tc, &wallet, &mut client, bytes).await?;
    on_event(MintEvent::Submitted {
        cited_frame,
        saved: saved.clone(),
    });
    Ok((saved, statement))
}

/// Build the claim of the authorization saved at `path` from its
/// finalized GLOBAL witness and submit it.
#[cfg(feature = "native-proof")]
pub(crate) async fn execute_mint_claim(
    tc: &TokenCtx,
    path: &std::path::Path,
    on_event: impl FnMut(MintEvent),
) -> anyhow::Result<()> {
    submit_mint_claim(tc, path, on_event).await.map(|_| ())
}

/// [`execute_mint_claim`], returning the wallet and what identifies the
/// submission, for a wait on its commit.
#[cfg(feature = "native-proof")]
async fn submit_mint_claim(
    tc: &TokenCtx,
    path: &std::path::Path,
    mut on_event: impl FnMut(MintEvent),
) -> anyhow::Result<(std::sync::Arc<RecipientWallet>, Option<Submitted>)> {
    let application = quil_execution::domains::QUIL_TOKEN;
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = std::sync::Arc::new(RecipientWallet::load(tc, &network, &application)?);
    let mut client = tc.connect().await?;
    let mint_bytes = std::fs::read(path)?;
    let bytes = wallet.create_mint_claim(&client, &mint_bytes).await?;
    let submitted = submit_operation(tc, &wallet, &mut client, bytes).await?;
    on_event(MintEvent::Claimed);
    Ok((wallet, submitted))
}

/// A saved reward-mint authorization in the config directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SavedMint {
    pub path: std::path::PathBuf,
    /// The GLOBAL frame the authorization cites (its file name).
    pub cited_frame: u64,
    /// Its reward and fee in base units; `None` when the file does not
    /// decode as a mint of this network.
    pub amounts: Option<(u128, u128)>,
    /// The receipt GLOBAL keeps of it; `None` as for `amounts`.
    pub receipt: Option<[u8; 32]>,
}

/// The `mint-<frame>.bin` authorizations `token mint` saved in `dir`,
/// newest first.
pub(crate) fn saved_mints(dir: &std::path::Path, network: u8) -> Vec<SavedMint> {
    let network = quil_lattice_ct::confidential::transfer::network_identifier(network);
    let mut saved: Vec<SavedMint> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let cited_frame = name
                .strip_prefix("mint-")?
                .strip_suffix(".bin")?
                .parse()
                .ok()?;
            let mint = std::fs::read(entry.path()).ok().and_then(|bytes| {
                quil_lattice_ct::confidential::mint::Mint::decode(
                    &bytes,
                    &network,
                    &quil_execution::domains::QUIL_TOKEN,
                )
                .ok()
            });
            let amounts = mint
                .as_ref()
                .and_then(|mint| Some((mint.statement.total().ok()?, mint.statement.fee)));
            let receipt = mint.and_then(|mint| {
                quil_execution::token_intrinsic::mint_authorization::receipt_address(
                    &mint.statement,
                )
                .ok()
            });
            Some(SavedMint {
                path: entry.path(),
                cited_frame,
                amounts,
                receipt,
            })
        })
        .collect();
    saved.sort_by(|a, b| b.cited_frame.cmp(&a.cited_frame));
    saved
}

/// Whether GLOBAL has finalized the saved authorization `mint_bytes`: the
/// frame its witness cites, or `None` while no witness exists yet. The
/// claim needs that witness.
#[cfg(feature = "native-proof")]
pub(crate) async fn mint_claim_witness(
    tc: &TokenCtx,
    mint_bytes: &[u8],
) -> anyhow::Result<Option<u64>> {
    use quil_execution::token_intrinsic::mint_authorization::receipt_address;
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let mint = quil_lattice_ct::confidential::mint::Mint::decode(
        mint_bytes,
        &network,
        &quil_execution::domains::QUIL_TOKEN,
    )
    .map_err(|e| anyhow::anyhow!("invalid original mint: {e:?}"))?;
    let response = tc
        .connect()
        .await?
        .max_decoding_message_size(64 * 1024)
        .get_mint_authorization_witness(
            quil_types::proto::node::GetMintAuthorizationWitnessRequest {
                receipt: receipt_address(&mint.statement)?.to_vec(),
            },
        )
        .await?
        .into_inner();
    Ok(response.found.then_some(response.cited_frame))
}

/// Two-stage QUIL reward mint. Without `--claim`, discover this prover's reward,
/// prove and submit the global authorization, and save its bytes for the claim
/// stage. With `--claim <file>`, build the application claim from the finalized
/// authorization and submit it. Delivery is not finality at either stage.
/// `record` keeps the amounts and the submission in the private action log.
/// `follow` bounds the wait for the authorization to become claimable and,
/// with `--claim`, then for the claim's commit and its coins.
#[cfg(feature = "native-proof")]
pub(super) async fn run_mint(
    tc: &TokenCtx,
    recipient: Option<&str>,
    fee: u128,
    claim: Option<&std::path::Path>,
    mut record: Option<&mut super::action_log::CliAction>,
    follow: Follow,
) -> anyhow::Result<()> {
    let print = move |event: MintEvent| {
        if let Some(record) = record.as_deref_mut() {
            match &event {
                MintEvent::Amounts { reward, fee } => record.step(
                    "amounts",
                    serde_json::json!({
                        "reward": reward.to_string(),
                        "fee": fee.to_string(),
                        "minted": reward.saturating_sub(*fee).to_string(),
                    }),
                ),
                MintEvent::Submitted { cited_frame, saved } => record.step(
                    "submitted",
                    serde_json::json!({
                        "cited_frame": cited_frame,
                        "file": saved.file_name().map(|n| n.to_string_lossy().into_owned()),
                    }),
                ),
                MintEvent::Claimed => record.step("claimed", serde_json::json!({})),
                MintEvent::Proving => {}
            }
        }
        if let Some(line) = event.cli_line() {
            println!("{line}");
        }
    };
    use super::output::slow_phase;
    let deadline = std::time::Instant::now() + follow.wait;
    if let Some(path) = claim {
        let network =
            quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
        let mint = quil_lattice_ct::confidential::mint::Mint::decode(
            &std::fs::read(path)?,
            &network,
            &quil_execution::domains::QUIL_TOKEN,
        )
        .map_err(|e| anyhow::anyhow!("invalid original mint: {e:?}"))?;
        // Before the witness: a claim the node would not build says why, and
        // what ends the wait, rather than only that it is not ready.
        inclusion::await_claimable(tc, &mint.statement, path, deadline).await?;
        let (wallet, submitted) = slow_phase(
            "Building the mint claim",
            submit_mint_claim(tc, path, print),
        )
        .await?;
        let follow = Follow {
            wait: deadline.saturating_duration_since(std::time::Instant::now()),
            ..follow
        };
        return inclusion::follow(tc, &wallet, "mint claim", submitted, follow).await;
    }
    let plan = slow_phase("Reading claimable rewards", plan_mint(tc, fee)).await?;
    let (saved, statement) = slow_phase(
        "Proving the mint authorization",
        submit_mint(tc, plan, recipient, print),
    )
    .await?;
    let claim = format!("`token mint --claim {}`", saved.display());
    if follow.wait.is_zero() {
        println!(
            "Once GLOBAL includes it, {claim} creates the coins; until then that command says \
             what it waits for."
        );
        return Ok(());
    }
    if inclusion::await_claimable(tc, &statement, &saved, deadline).await? {
        println!("Run {claim} to create the coins.");
    } else {
        println!("Once GLOBAL includes it, {claim} creates the coins.");
    }
    Ok(())
}

/// Shield one transparent (legacy-owned) coin into a confidential coin owned by
/// `recipient` (default: this wallet). Admission authenticates the source's value and owner.
#[cfg(feature = "native-proof")]
pub(super) async fn run_shield(
    tc: &TokenCtx,
    application: &str,
    source: &str,
    amount: u128,
    fee: u128,
    recipient: Option<&str>,
    follow: Follow,
) -> anyhow::Result<()> {
    let application = identifier(application)?;
    let source = identifier(source)?;
    anyhow::ensure!(
        application == quil_execution::domains::QUIL_TOKEN || fee == 0,
        "custom-token outflow cannot pay a QUIL fee"
    );
    let shielded = amount
        .checked_sub(fee)
        .filter(|shielded| *shielded > 0)
        .ok_or_else(|| anyhow::anyhow!("source amount must exceed the fee"))?;
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = std::sync::Arc::new(RecipientWallet::load(tc, &network, &application)?);
    let payee = shield_recipient(&wallet, recipient)?;
    let owner = legacy_owner_signer(tc)?;
    let mut client = tc.connect().await?;
    super::legacy::ensure_shields_active(tc, false).await?;
    let bytes = super::output::slow_phase(
        "Proving the shield",
        wallet.clone().create_shield(
            source,
            amount,
            owner,
            vec![(payee.address, shielded)],
            fee,
            1,
            native_budget(),
        ),
    )
    .await?;
    // Which shard admits it: the one holding its source, as far as this
    // node's shard list says.
    let shard = super::legacy::live_shard_paths(&client, &application)
        .await
        .ok()
        .and_then(|shards| super::legacy::deepest_shard(&shards, &source).cloned());
    let mut submitted = submit_operation(tc, &wallet, &mut client, bytes).await?;
    if let (Some(submitted), Some(shard)) = (&mut submitted, shard) {
        submitted.route = inclusion::Route::Shard(shard);
    }
    let what = shield_what(shielded, &payee.label, crate::verbosity::on());
    inclusion::follow(tc, &wallet, &what, submitted, follow).await
}

/// What a shield's submission lines call it: the recipient and, under
/// `verbose`, the base units it shields.
#[cfg(feature = "native-proof")]
fn shield_what(shielded: u128, recipient: &str, verbose: bool) -> String {
    if verbose {
        format!("shield of {shielded} base units to {recipient}")
    } else {
        format!("shield to {recipient}")
    }
}

/// Groups of at most `max` legacy coins, each group inside one shard of
/// `shards` (bit paths): a shard verifies only sources in its own range, so a
/// batch never spans two. A coin goes to the deepest shard covering it. Coins
/// no shard covers are returned apart. Groups ascend by address.
pub(super) fn shield_batches(
    mut coins: Vec<([u8; 32], u128)>,
    shards: &[Vec<bool>],
    max: usize,
) -> (
    Vec<Vec<quil_lattice_ct::confidential::shield::ShieldSource>>,
    Vec<[u8; 32]>,
) {
    use quil_lattice_ct::confidential::shield::ShieldSource;
    coins.sort();
    coins.dedup_by_key(|(address, _)| *address);
    let mut groups: std::collections::BTreeMap<Vec<bool>, Vec<ShieldSource>> =
        std::collections::BTreeMap::new();
    let mut uncovered = Vec::new();
    for (address, amount) in coins {
        match super::legacy::deepest_shard(shards, &address) {
            Some(path) => groups
                .entry(path.clone())
                .or_default()
                .push(ShieldSource { address, amount }),
            None => uncovered.push(address),
        }
    }
    let batches = groups
        .into_values()
        .flat_map(|group| {
            group
                .chunks(max.max(1))
                .map(<[ShieldSource]>::to_vec)
                .collect::<Vec<_>>()
        })
        .collect();
    (batches, uncovered)
}

/// Shards [`uncovered_by_shard`] names, the most coins first.
const UNCOVERED_LISTED_SHARDS: usize = 8;

/// `<filter> <n> coins, <k> active provers` for the shards of `shards`
/// (filter, bit path, active provers) holding the most `uncovered` coins,
/// each coin counted under the deepest listed shard covering it, or under
/// `no listed shard`; and how many shards are past the listed few.
pub(super) fn uncovered_by_shard(
    uncovered: &[[u8; 32]],
    shards: &[(Vec<u8>, Vec<bool>, u32)],
) -> (String, usize) {
    let paths: Vec<Vec<bool>> = shards.iter().map(|(_, path, _)| path.clone()).collect();
    let mut counts: std::collections::BTreeMap<Option<(Vec<u8>, u32)>, usize> =
        std::collections::BTreeMap::new();
    for address in uncovered {
        let shard = super::legacy::deepest_shard(&paths, address).and_then(|path| {
            shards
                .iter()
                .find(|(_, listed, _)| listed == path)
                .map(|(filter, _, active)| (filter.clone(), *active))
        });
        *counts.entry(shard).or_default() += 1;
    }
    let mut ranked: Vec<_> = counts.into_iter().collect();
    ranked.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.0.is_none().cmp(&b.0.is_none()))
            .then_with(|| a.0.cmp(&b.0))
    });
    let unlisted = ranked.len().saturating_sub(UNCOVERED_LISTED_SHARDS);
    let line = ranked
        .into_iter()
        .take(UNCOVERED_LISTED_SHARDS)
        .map(|(shard, coins)| match shard {
            Some((filter, active)) => {
                format!(
                    "{} {coins} coins, {active} active provers",
                    hex::encode(filter)
                )
            }
            None => format!("no listed shard {coins} coins"),
        })
        .collect::<Vec<_>>()
        .join("; ");
    (line, unlisted)
}

/// Legacy coins this wallet submitted in a batch shield within the last two
/// hours (`shield_pacing::SUBMITTED_EXCLUSION_SECS`): a resumed run leaves
/// them for their batch to commit.
#[cfg(feature = "native-proof")]
fn recently_shielded(tc: &TokenCtx) -> std::collections::BTreeSet<[u8; 32]> {
    super::legacy::recently_shielded(&tc.config_dir)
}

#[cfg(feature = "native-proof")]
fn record_shielded(
    tc: &TokenCtx,
    sources: &[quil_lattice_ct::confidential::shield::ShieldSource],
) -> anyhow::Result<()> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    super::legacy::record_shielded(
        &tc.config_dir,
        now,
        sources.iter().map(|source| source.address),
    )
}

/// What `token shield-all` reports as it goes. The CLI prints
/// [`ShieldEvent::cli_line`] and its paced batches' own lines
/// (`shield_pacing::ShieldEvent::line`); the node manager shows the events
/// itself.
#[cfg(feature = "native-proof")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ShieldEvent {
    /// Nothing to shield; `pending`: some coins submitted within the last
    /// two hours await their batch.
    Nothing { pending: bool },
    /// Coins no live shard covers, left for a later run.
    Uncovered(usize),
    /// Batch `index` (from 1) of `count` is being proved.
    Proving {
        index: usize,
        count: usize,
        coins: usize,
    },
    /// The batch is proved; it is submitted once the pacing allows.
    Proved { index: usize, count: usize },
    /// The batch's coins do not cover its fee.
    Skipped {
        index: usize,
        count: usize,
        coins: usize,
        total: u128,
        fee: u128,
    },
    /// The batch was delivered; inclusion is not yet confirmed.
    Submitted {
        index: usize,
        count: usize,
        addresses: Vec<[u8; 32]>,
        shielded: u128,
        fee: u128,
    },
}

#[cfg(feature = "native-proof")]
impl ShieldEvent {
    /// The line `token shield-all` prints for the event, if any. Batch
    /// events print none: the paced run prints its own line for each.
    pub(crate) fn cli_line(&self) -> Option<String> {
        Some(match self {
            Self::Nothing { pending } => format!(
                "No unshielded legacy coins to shield{}.",
                if *pending {
                    " (some submitted within the last two hours are awaiting their batch)"
                } else {
                    ""
                }
            ),
            Self::Uncovered(count) => {
                format!("{count} legacy coins lie in no live shard and are left for a later run.")
            }
            Self::Proving { .. }
            | Self::Proved { .. }
            | Self::Skipped { .. }
            | Self::Submitted { .. } => return None,
        })
    }
}

/// `token shield-all`'s batches for this identity, read from its node and
/// ready to prove: the coins it would shield, the coins it leaves, and what
/// it signs with.
#[cfg(feature = "native-proof")]
pub(crate) struct ShieldAllPlan {
    pub batches: Vec<Vec<quil_lattice_ct::confidential::shield::ShieldSource>>,
    pub uncovered: usize,
    /// Unshielded coins submitted within the last two hours, left out until
    /// their batch commits.
    pub pending: usize,
    /// Some coin was submitted within the last two hours (the CLI says so
    /// when nothing is left to shield).
    pub journaled: bool,
    /// Every listed legacy coin, those already shielded, and listings of
    /// one address under both owner forms beyond the first: with the
    /// batched, uncovered and pending coins they account for every coin.
    pub listed: usize,
    pub shielded: usize,
    pub duplicates: usize,
    /// Each batch's shard, short form (`shield_pacing::shard_label`).
    shards: Vec<String>,
    /// Each batch's shard filter, when the plan found it among the live
    /// shards: the run reads whether it still has an active prover.
    filters: Vec<Option<Vec<u8>>>,
    /// Who the batches pay. Boxed: an address is over a kilobyte, and the
    /// plan lives in the node manager's futures.
    payee: Box<ShieldRecipient>,
    /// The live shards' bit paths: each batch's route.
    paths: Vec<Vec<bool>>,
    wallet: std::sync::Arc<RecipientWallet>,
    owner: std::sync::Arc<dyn quil_types::crypto::Signer>,
    client:
        quil_types::proto::node::node_service_client::NodeServiceClient<tonic::transport::Channel>,
}

#[cfg(feature = "native-proof")]
impl ShieldAllPlan {
    /// The address the batches shield into, in hex.
    pub(crate) fn recipient(&self) -> String {
        format!("0x{}", hex::encode(self.payee.address.encode()))
    }

    /// Coins in all batches and their total in base units.
    pub(crate) fn totals(&self) -> anyhow::Result<(usize, u128)> {
        let mut coins = 0;
        let mut units = 0u128;
        for source in self.batches.iter().flatten() {
            coins += 1;
            units = units
                .checked_add(source.amount)
                .ok_or_else(|| anyhow::anyhow!("legacy sources overflow u128"))?;
        }
        Ok((coins, units))
    }
}

/// The quoted fee of one batch of `coins` legacy coins.
#[cfg(feature = "native-proof")]
pub(crate) async fn shield_batch_fee(tc: &TokenCtx, coins: usize) -> anyhow::Result<u128> {
    quoted_quil_fee(
        tc,
        None,
        quil_execution::token_intrinsic::cost::Shape {
            coins: 1,
            markers: coins,
            escrow: false,
        },
        false,
    )
    .await
}

/// Read this identity's unshielded legacy coins and cut them into
/// `token shield-all`'s batches of at most `max_per_batch`, one shard each,
/// paying `recipient` (`--recipient`; default: this wallet). Fails before
/// any proving when shields are not yet admitted, and before any read when
/// the recipient does not decode.
#[cfg(feature = "native-proof")]
pub(crate) async fn plan_shield_all(
    tc: &TokenCtx,
    application: &str,
    max_per_batch: usize,
    recipient: Option<&str>,
) -> anyhow::Result<ShieldAllPlan> {
    use quil_lattice_ct::confidential::shield::MAX_SHIELD_SOURCES;
    anyhow::ensure!(
        (1..=MAX_SHIELD_SOURCES).contains(&max_per_batch),
        "a batch holds 1 to {MAX_SHIELD_SOURCES} legacy coins"
    );
    let application = identifier(application)?;
    anyhow::ensure!(
        application == quil_execution::domains::QUIL_TOKEN,
        "only QUIL has legacy coins"
    );
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = std::sync::Arc::new(RecipientWallet::load(tc, &network, &application)?);
    let payee = Box::new(shield_recipient(&wallet, recipient)?);
    let owner = legacy_owner_signer(tc)?;
    let client = tc.connect().await?;
    let pending = recently_shielded(tc);
    let listed = super::legacy::list(tc, &client, &application).await?;
    let shielded = listed.iter().filter(|coin| coin.shielded).count();
    let waiting = listed
        .iter()
        .filter(|coin| !coin.shielded && pending.contains(&coin.address))
        .count();
    let coins: Vec<([u8; 32], u128)> = listed
        .iter()
        .filter(|coin| !coin.shielded && !pending.contains(&coin.address))
        .map(|coin| (coin.address, coin.amount))
        .collect();
    let mut plan = ShieldAllPlan {
        batches: Vec::new(),
        uncovered: 0,
        pending: waiting,
        journaled: !pending.is_empty(),
        listed: listed.len(),
        shielded,
        duplicates: 0,
        shards: Vec::new(),
        filters: Vec::new(),
        payee,
        paths: Vec::new(),
        wallet,
        owner,
        client,
    };
    if coins.is_empty() {
        return Ok(plan);
    }
    super::legacy::ensure_shields_active(tc, true).await?;
    let listed_shards = super::legacy::app_shards(&plan.client, &application).await?;
    let live = super::legacy::live_of(&listed_shards);
    let paths: Vec<Vec<bool>> = live.iter().map(|(_, path)| path.clone()).collect();
    let candidates = coins.len();
    let (batches, uncovered) = shield_batches(coins, &paths, max_per_batch);
    if !uncovered.is_empty() {
        let (shards, unlisted_shards) = uncovered_by_shard(&uncovered, &listed_shards);
        tracing::info!(
            uncovered = uncovered.len(),
            shards = %shards,
            unlisted_shards,
            scope = "network: no active prover verifies a shield in these shards; not this wallet",
            action = "the coins stay unshielded; run shield-all again once their shard has \
                active provers (the node's shard list shows the count)",
            "shield-all left legacy coins in no live shard: their shards and active provers",
        );
    }
    plan.duplicates = candidates - batches.iter().map(Vec::len).sum::<usize>() - uncovered.len();
    plan.filters = batches
        .iter()
        .map(|batch| {
            batch
                .first()
                .and_then(|source| super::legacy::deepest_shard(&paths, &source.address))
                .and_then(|path| live.iter().find(|(_, live_path)| live_path == path))
                .map(|(filter, _)| filter.clone())
        })
        .collect();
    plan.shards = plan
        .filters
        .iter()
        .map(|filter| {
            filter
                .as_deref()
                .map_or_else(|| "unknown".to_owned(), super::shield_pacing::shard_label)
        })
        .collect();
    plan.batches = batches;
    plan.uncovered = uncovered.len();
    plan.paths = paths;
    Ok(plan)
}

/// What a paced shield-all run ([`execute_shield_all`]) tells its caller.
#[cfg(feature = "native-proof")]
pub(crate) enum ShieldReport<'a> {
    /// A batch is being proved, was skipped or was submitted; skipped and
    /// submitted batches are in the private action log.
    Batch(&'a ShieldEvent),
    /// The pacing's report; the CLI prints its
    /// [`line`](super::shield_pacing::ShieldEvent::line).
    Paced(&'a super::shield_pacing::ShieldEvent),
    /// The private action log refused a write: why. Said once; the run
    /// goes on.
    LogFailed(String),
}

/// The reads, proofs and submissions of one paced `shield-all` run.
#[cfg(feature = "native-proof")]
struct ShieldAllIo<'a> {
    tc: &'a TokenCtx,
    payee: Box<ShieldRecipient>,
    wallet: std::sync::Arc<RecipientWallet>,
    owner: std::sync::Arc<dyn quil_types::crypto::Signer>,
    client:
        quil_types::proto::node::node_service_client::NodeServiceClient<tonic::transport::Channel>,
    batches: Vec<Vec<quil_lattice_ct::confidential::shield::ShieldSource>>,
    /// Each batch's shard, short form.
    shards: Vec<String>,
    /// Each batch's shard filter, if known.
    filters: Vec<Option<Vec<u8>>>,
    /// The live shards' bit paths: each batch's route.
    paths: Vec<Vec<bool>>,
    /// `Some(waits)`: print what identifies each submitted batch, and keep
    /// it for `--wait`; `waits` is whether the caller then waits for it.
    announce: Option<bool>,
    /// The batches announced so far.
    submissions: Vec<Submitted>,
    /// Where the node's GLOBAL judgement is read, or why it is not.
    health: Result<crate::commands::node::diagnostics::HealthSource, String>,
    /// The last proved batch's total and fee, for its submission record.
    proved: Option<(u128, u128)>,
    started: std::time::Instant,
    record: &'a mut super::action_log::ShieldRecorder,
    stop: Option<&'a std::sync::atomic::AtomicBool>,
    sink: &'a mut (dyn FnMut(ShieldReport<'_>) + Send),
}

#[cfg(feature = "native-proof")]
impl ShieldAllIo<'_> {
    fn log_failed(&mut self, why: Option<String>) {
        if let Some(why) = why {
            (self.sink)(ShieldReport::LogFailed(why));
        }
    }
}

#[cfg(feature = "native-proof")]
impl super::shield_pacing::ShieldIo for ShieldAllIo<'_> {
    type Proof = Vec<u8>;

    fn now(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    fn unix(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    async fn sleep(&mut self, secs: u64) {
        tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
    }

    async fn global(&mut self) -> anyhow::Result<super::shield_pacing::GlobalRead> {
        let head = self
            .client
            .get_node_info(quil_types::proto::node::GetNodeInfoRequest::default())
            .await?
            .into_inner()
            .last_global_head_frame;
        let source = self
            .health
            .as_ref()
            .map_err(|why| anyhow::anyhow!("{why}"))?;
        let health = source.read().await.map_err(|why| anyhow::anyhow!(why))?;
        let health = health
            .ok_or_else(|| anyhow::anyhow!("the node predates health conditions; update it"))?;
        Ok(super::shield_pacing::GlobalRead {
            head,
            degraded: quil_rpc::health_conditions::global_progress_notice(&health),
        })
    }

    fn coins(&self, index: usize) -> usize {
        self.batches[index].len()
    }

    fn shard(&self, index: usize) -> String {
        self.shards[index].clone()
    }

    fn stop_requested(&self) -> bool {
        self.stop
            .is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Relaxed))
    }

    async fn prove(&mut self, index: usize) -> anyhow::Result<Option<Vec<u8>>> {
        let count = self.batches.len();
        let coins = self.batches[index].len();
        let total = self.batches[index]
            .iter()
            .try_fold(0u128, |sum, source| sum.checked_add(source.amount))
            .ok_or_else(|| anyhow::anyhow!("legacy sources overflow u128"))?;
        let fee = shield_batch_fee(self.tc, coins).await?;
        if fee >= total {
            (self.sink)(ShieldReport::Paced(
                &super::shield_pacing::ShieldEvent::Skipped {
                    index,
                    total: count,
                    coins,
                    total_units: total,
                    fee,
                },
            ));
            let skipped = ShieldEvent::Skipped {
                index: index + 1,
                count,
                coins,
                total,
                fee,
            };
            let why = self.record.event(&skipped);
            self.log_failed(why);
            (self.sink)(ShieldReport::Batch(&skipped));
            return Ok(None);
        }
        (self.sink)(ShieldReport::Batch(&ShieldEvent::Proving {
            index: index + 1,
            count,
            coins,
        }));
        let bytes = self
            .wallet
            .clone()
            .create_batch_shield(
                self.batches[index].clone(),
                self.owner.clone(),
                vec![(self.payee.address.clone(), total - fee)],
                fee,
                1,
                native_budget(),
            )
            .await?;
        self.proved = Some((total, fee));
        (self.sink)(ShieldReport::Batch(&ShieldEvent::Proved {
            index: index + 1,
            count,
        }));
        Ok(Some(bytes))
    }

    async fn submit(&mut self, index: usize, bytes: Vec<u8>) -> anyhow::Result<()> {
        let shard =
            super::legacy::deepest_shard(&self.paths, &self.batches[index][0].address).cloned();
        crate::file_lock::check_beside(&self.tc.config_dir.join(super::legacy::SHIELD_JOURNAL))
            .map_err(|e| {
                e.context(format!(
                    "batch {} was not sent, as its coins could not be recorded: try again",
                    index + 1
                ))
            })?;
        let delivered = submit_operation(self.tc, &self.wallet, &mut self.client, bytes).await?;
        record_shielded(self.tc, &self.batches[index]).map_err(|e| {
            e.context(format!(
                "batch {} is submitted but its coins were not recorded, so a new run would \
                 submit them again: wait for its inclusion first",
                index + 1
            ))
        })?;
        let (total, fee) = self.proved.take().unwrap_or_default();
        let submitted = ShieldEvent::Submitted {
            index: index + 1,
            count: self.batches.len(),
            addresses: self.batches[index]
                .iter()
                .map(|source| source.address)
                .collect(),
            shielded: total - fee,
            fee,
        };
        let why = self.record.event(&submitted);
        self.log_failed(why);
        (self.sink)(ShieldReport::Batch(&submitted));
        if let (Some(waits), Some(mut delivered)) = (self.announce, delivered) {
            if let Some(shard) = shard {
                delivered.route = inclusion::Route::Shard(shard);
            }
            inclusion::announce(self.tc, "batch shield", &delivered, waits).await;
            self.submissions.push(delivered);
        }
        Ok(())
    }

    async fn included(&mut self, index: usize) -> anyhow::Result<bool> {
        let batch = &self.batches[index];
        let coins =
            super::legacy::list(self.tc, &self.client, &quil_execution::domains::QUIL_TOKEN)
                .await?;
        Ok(!coins.iter().any(|coin| {
            !coin.shielded && batch.iter().any(|source| source.address == coin.address)
        }))
    }

    async fn shard_live(&mut self, index: usize) -> anyhow::Result<bool> {
        let filter = self.filters[index]
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("batch {}'s shard is not known", index + 1))?;
        let shards =
            super::legacy::app_shards(&self.client, &quil_execution::domains::QUIL_TOKEN).await?;
        // An empty list is no evidence about this shard.
        anyhow::ensure!(
            !shards.is_empty(),
            "the node's shard list has no shard of the application"
        );
        Ok(super::legacy::live_of(&shards)
            .iter()
            .any(|(live, _)| live.as_slice() == filter))
    }

    fn event(&mut self, event: &super::shield_pacing::ShieldEvent) {
        (self.sink)(ShieldReport::Paced(event));
    }
}

/// Prove and submit `plan`'s batches paced by `pacing` (`shield_pacing`):
/// one at a time, each proved after the previous one's inclusion, each
/// into one coin of its recipient less its quoted fee. `record` gets the
/// plan, each batch and the outcome; `sink` every report. Once `stop` is
/// set the run submits nothing more and ends. Stops at the first error;
/// batches submitted before it stay submitted. Returns the batches
/// submitted. `token shield-all` and the node manager both run this.
#[cfg(feature = "native-proof")]
pub(crate) async fn execute_shield_all(
    tc: &TokenCtx,
    plan: ShieldAllPlan,
    pacing: super::shield_pacing::Pacing,
    record: &mut super::action_log::ShieldRecorder,
    stop: Option<&std::sync::atomic::AtomicBool>,
    sink: &mut (dyn FnMut(ShieldReport<'_>) + Send),
) -> anyhow::Result<usize> {
    submit_shield_all(tc, plan, pacing, record, stop, None, sink)
        .await
        .map(|(submitted, ..)| submitted)
}

/// [`execute_shield_all`], also printing what identifies each submitted
/// batch when `announce` is set (`Some(waits)`: whether the caller waits for
/// the commit decisions). Returns the batches submitted, the wallet and the
/// announced submissions, for that wait.
#[cfg(feature = "native-proof")]
async fn submit_shield_all(
    tc: &TokenCtx,
    plan: ShieldAllPlan,
    pacing: super::shield_pacing::Pacing,
    record: &mut super::action_log::ShieldRecorder,
    stop: Option<&std::sync::atomic::AtomicBool>,
    announce: Option<bool>,
    sink: &mut (dyn FnMut(ShieldReport<'_>) + Send),
) -> anyhow::Result<(usize, std::sync::Arc<RecipientWallet>, Vec<Submitted>)> {
    if let Some(why) = record.start(&plan, tc.max_fee) {
        sink(ShieldReport::LogFailed(why));
    }
    let count = plan.batches.len();
    let ShieldAllPlan {
        batches,
        shards,
        filters,
        payee,
        paths,
        wallet,
        owner,
        client,
        ..
    } = plan;
    let mut io = ShieldAllIo {
        tc,
        payee,
        wallet,
        owner,
        client,
        batches,
        shards,
        filters,
        paths,
        announce,
        submissions: Vec::new(),
        health: tc.health_source(),
        proved: None,
        started: std::time::Instant::now(),
        record,
        stop,
        sink,
    };
    // Boxed, as the mint's stages are: a shield runs on a 2 MiB worker in the node manager.
    let result = Box::pin(super::shield_pacing::run(&mut io, count, pacing)).await;
    let outcome = result.as_ref().map(|_| ()).map_err(|e| format!("{e:#}"));
    let why = io.record.outcome(&outcome);
    io.log_failed(why);
    Ok((result?, io.wallet, io.submissions))
}

/// The line `token shield-all` prints for a paced report; a submitted batch's
/// also names who it pays ([`ShieldRecipient::label`]).
#[cfg(feature = "native-proof")]
fn paced_cli_line(event: &super::shield_pacing::ShieldEvent, recipient: &str) -> String {
    let line = event.line();
    match event {
        super::shield_pacing::ShieldEvent::Submitted { .. } => {
            format!("{line} Pays {recipient}.")
        }
        _ => line,
    }
}

/// Shield every unshielded legacy coin of this identity in batches of at most
/// `max_per_batch`, one shard per batch, each into one coin of the recipient
/// (default: this wallet). Batches are paced (see `shield_pacing`) and
/// printed as they progress.
#[cfg(feature = "native-proof")]
pub(super) async fn run_shield_all(
    tc: &TokenCtx,
    application: &str,
    max_per_batch: usize,
    pacing: super::shield_pacing::Pacing,
    recipient: Option<&str>,
    follow: Follow,
) -> anyhow::Result<()> {
    use super::action_log::{ActionLog, ShieldRecorder};
    let print = |event: ShieldEvent| {
        if let Some(line) = event.cli_line() {
            println!("{line}");
        }
    };
    let plan = plan_shield_all(tc, application, max_per_batch, recipient).await?;
    let label = plan.payee.label.clone();
    if plan.batches.is_empty() && plan.uncovered == 0 {
        print(ShieldEvent::Nothing {
            pending: plan.journaled,
        });
        return Ok(());
    }
    if plan.uncovered > 0 {
        print(ShieldEvent::Uncovered(plan.uncovered));
    }
    println!(
        "Plan: {} legacy coins in {} batches, paid to {label}.",
        plan.batches.iter().map(Vec::len).sum::<usize>(),
        plan.batches.len()
    );
    let mut record = ShieldRecorder::new(ActionLog::enabled(&tc.config_dir, false), "cli");
    let count = plan.batches.len();
    let (submitted, wallet, submissions) = submit_shield_all(
        tc,
        plan,
        pacing,
        &mut record,
        None,
        Some(!follow.wait.is_zero()),
        &mut |report| match report {
            ShieldReport::Paced(event) => println!("{}", paced_cli_line(event, &label)),
            ShieldReport::LogFailed(why) => {
                eprintln!("Action log: not written ({why}); the shield is unaffected.")
            }
            ShieldReport::Batch(_) => {}
        },
    )
    .await?;
    println!("Done: {submitted} of {count} batches submitted and included.");
    if follow.wait.is_zero() || submissions.is_empty() {
        return Ok(());
    }
    let deadline = std::time::Instant::now() + follow.wait;
    inclusion::settle(tc, &wallet, "batch shield", &submissions, follow, deadline).await
}

/// Explicit CLI submission; a successful RPC response is delivery, not finality.
#[cfg(feature = "native-proof")]
pub(crate) async fn run_claim(
    tc: &TokenCtx,
    application: &str,
    escrow: &str,
    fee: u128,
    refund: bool,
    follow: Follow,
) -> anyhow::Result<()> {
    use quil_lattice_ct::confidential::{
        memo::EscrowRecoveryMemo, pending_claim::ClaimBranch,
        relation::backend::native::NativeBudget,
    };
    let application = identifier(application)?;
    let escrow_address = identifier(escrow)?;
    anyhow::ensure!(
        application == quil_execution::domains::QUIL_TOKEN || fee == 0,
        "custom-token outflow cannot pay a QUIL fee"
    );
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = std::sync::Arc::new(RecipientWallet::load(tc, &network, &application)?);
    let signer = falcon_signer(tc)?;
    let mut client = tc.connect().await?;
    let stored = wallet.fetch_escrow(&client, escrow_address).await?;
    let (branch, recovery) = if refund {
        (ClaimBranch::Refund, stored.refund_recovery.clone())
    } else {
        (
            ClaimBranch::Recipient,
            EscrowRecoveryMemo {
                owner: stored.output.owner,
                ciphertext: stored.output.memo,
            },
        )
    };
    let opened = wallet
        .open_escrow(&stored.output.commitment, &recovery)
        .map_err(|e| anyhow::anyhow!("escrow recovery: {e:?}"))?;
    let amount = opened
        .amount()
        .checked_sub(fee)
        .filter(|amount| *amount > 0)
        .ok_or_else(|| anyhow::anyhow!("escrow amount must exceed the fee"))?;
    drop(opened);
    let global = if refund {
        Some(
            client
                .get_node_info(quil_types::proto::node::GetNodeInfoRequest::default())
                .await?
                .into_inner()
                .last_global_head_frame,
        )
    } else {
        None
    };
    let bytes = wallet
        .clone()
        .create_pending_claim(
            escrow_address,
            stored,
            branch,
            global,
            signer,
            vec![(wallet.address().clone(), amount)],
            fee,
            1,
            NativeBudget {
                max_native_bytes: 1 << 30,
            },
        )
        .await?;
    let submitted = submit_operation(tc, &wallet, &mut client, bytes).await?;
    inclusion::follow(tc, &wallet, "escrow claim", submitted, follow).await
}

/// Whether a custom mint's statement is signed, decided from the token's
/// deployed mint policy before anything is paid; an unusable combination is
/// refused here, since the node refuses it only after the settlement that
/// funds it has been paid. A payment policy mints unsigned statements, and a
/// paid one needs its price paid to the token's payment address; authority,
/// signature and entitlement policies sign. `paid` is the settlement's
/// payment address and value.
#[cfg(feature = "native-proof")]
pub(super) fn custom_mint_signs(
    policy: &quil_execution::token_intrinsic::custom_mint::MintPolicy,
    permissionless: bool,
    amount: u128,
    paid: Option<([u8; 32], u128)>,
    entitlement: bool,
) -> anyhow::Result<bool> {
    use quil_execution::token_intrinsic::config_resolver::MintVariant;
    anyhow::ensure!(
        policy.behavior & quil_execution::token_intrinsic::constants::MINTABLE != 0,
        "this token is not mintable"
    );
    let entry = &policy.entry;
    let signs = match entry.variant {
        MintVariant::Payment => {
            anyhow::ensure!(!entitlement, "a payment-policy mint takes no --entitlement");
            match &entry.payment_fee_baseline {
                Some(baseline) => {
                    let price = baseline * num_bigint::BigInt::from(amount);
                    let Some((address, payment)) = paid else {
                        anyhow::bail!(
                            "this token's mints are paid: pass --payee (its payee) and \
                             --price {price}"
                        );
                    };
                    anyhow::ensure!(
                        entry.payment_address.as_deref() == Some(&address[..]),
                        "--payee does not pay this token's payment address {}",
                        hex::encode(entry.payment_address.as_deref().unwrap_or_default())
                    );
                    anyhow::ensure!(
                        payment > 0 && num_bigint::BigInt::from(payment) >= price,
                        "--price {payment} is below this mint's price {price}"
                    );
                }
                None => anyhow::ensure!(
                    paid.is_none(),
                    "this token mints free: drop --payee and --price"
                ),
            }
            false
        }
        MintVariant::Authority | MintVariant::Signature => true,
        MintVariant::MerkleEntitlementWithSignature => {
            anyhow::ensure!(
                entitlement,
                "this token mints by entitlement: pass --entitlement"
            );
            true
        }
        _ => anyhow::bail!("this token's mint policy does not permit a custom mint"),
    };
    if signs {
        anyhow::ensure!(
            !permissionless,
            "this token mints only under a signing key: drop --permissionless"
        );
        anyhow::ensure!(
            paid.is_none(),
            "this token does not mint by payment: drop --payee and --price"
        );
    }
    Ok(signs)
}

/// The token's deployed mint policy, read from its metadata vertex.
#[cfg(feature = "native-proof")]
async fn fetch_mint_policy(
    client: &quil_types::proto::node::node_service_client::NodeServiceClient<
        tonic::transport::Channel,
    >,
    application: &[u8; 32],
) -> anyhow::Result<quil_execution::token_intrinsic::custom_mint::MintPolicy> {
    let mut address = application.to_vec();
    address.extend_from_slice(&quil_execution::hypergraph_state::HYPERGRAPH_METADATA_ADDRESS);
    let response = client
        .clone()
        .max_decoding_message_size(64 << 20)
        .get_vertex_data(quil_types::proto::node::GetVertexDataRequest {
            address,
            full_data: true,
        })
        .await
        .map_err(|e| anyhow::anyhow!("token configuration: {e}"))?
        .into_inner();
    anyhow::ensure!(
        !response.raw_data.is_empty(),
        "token {} has no deployed configuration",
        hex::encode(application)
    );
    quil_execution::token_intrinsic::custom_mint::policy_from_metadata(&response.raw_data)
        .map_err(|e| anyhow::anyhow!("token configuration: {e}"))
}

/// Custom-token issuance under the token's deployed policy, read first: an
/// authority or signature policy signs with the keystore authority, an
/// entitlement policy with the entitled key, and a payment policy mints an
/// unsigned statement. Delivery is not finality.
#[cfg(feature = "native-proof")]
pub(super) async fn run_custom_mint(
    tc: &TokenCtx,
    application: &str,
    amount: u128,
    recipient: Option<&str>,
    authority_key: &str,
    permissionless: bool,
    paid: Option<(&str, u128, std::time::Duration)>,
    entitlement: Vec<u8>,
    follow: Follow,
) -> anyhow::Result<()> {
    use quil_lattice_ct::confidential::relation::backend::native::NativeBudget;
    let application = identifier(application)?;
    anyhow::ensure!(amount > 0, "mint amount must be positive");
    anyhow::ensure!(
        application != quil_execution::domains::QUIL_TOKEN,
        "QUIL issuance uses the reward mint"
    );
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(tc.node_config.p2p.network);
    let wallet = std::sync::Arc::new(RecipientWallet::load(tc, &network, &application)?);
    let recipient = match recipient {
        Some(recipient) => RecipientAddress::decode(
            &hex::decode(recipient.strip_prefix("0x").unwrap_or(recipient))?,
            &wallet.context,
        )
        .map_err(|e| anyhow::anyhow!("recipient address: {e:?}"))?,
        None => wallet.address().clone(),
    };
    // Paid mint: the claim's settlement pays the provers; its payment coin
    // pays the price to the token's payee.
    let paid = match paid {
        Some((payee, price, wait)) => {
            let quil_context = quil_lattice_ct::confidential::transfer::parameter_context(
                &network,
                &quil_execution::domains::QUIL_TOKEN,
            );
            let payee = RecipientAddress::decode(
                &hex::decode(payee.strip_prefix("0x").unwrap_or(payee))?,
                &quil_context,
            )
            .map_err(|e| anyhow::anyhow!("payee address: {e:?}"))?;
            Some((payee, price, wait))
        }
        None => None,
    };
    let paid_to = match &paid {
        Some((payee, price, _)) => Some((
            quil_execution::token_intrinsic::settlement_record::payment_address(&payee.encode())?,
            *price,
        )),
        None => None,
    };
    let client = tc.connect().await?;
    let policy = fetch_mint_policy(&client, &application).await?;
    let signs = custom_mint_signs(
        &policy,
        permissionless,
        amount,
        paid_to,
        !entitlement.is_empty(),
    )?;
    let authority: Option<std::sync::Arc<dyn quil_types::crypto::Signer>> = if signs {
        let signer: std::sync::Arc<dyn quil_types::crypto::Signer> = std::sync::Arc::from(
            tc.key_manager
                .get_signer_by_id(authority_key)
                .map_err(|e| anyhow::anyhow!("mint authority key {authority_key}: {e}"))?,
        );
        if let Some(configured) = &policy.entry.authority_public_key {
            anyhow::ensure!(
                configured.as_slice() == signer.public_key(),
                "key {authority_key} is not this token's mint authority"
            );
        }
        Some(signer)
    } else {
        None
    };
    let bytes = wallet
        .clone()
        .create_custom_mint(
            authority,
            vec![(recipient, amount)],
            entitlement,
            1,
            NativeBudget {
                max_native_bytes: 24 << 30,
            },
        )
        .await?;
    // The settlement pays for this one bundle, so the bundle is saved before
    // the settlement is sent: a wait that runs out is finished by `--resume`,
    // never by paying again.
    let (what, payment, wait) = match paid {
        Some((payee, price, wait)) => ("paid custom-token mint", Some((payee, price)), wait),
        None => ("custom-token mint", None, SETTLEMENT_WAIT),
    };
    let mint = RootChecked::citing_none(&wallet, bytes)?;
    let submitted = paid_bundle::submit_paid(tc, &wallet, mint, payment, wait, true).await?;
    inclusion::follow(tc, &wallet, what, submitted, follow).await
}

#[cfg(test)]
mod tests {
    /// A value frozen from the pre-seam backend; see `quil-sntrup761/tests/kat.rs`.
    fn frozen(name: &str) -> Vec<u8> {
        const TABLE: &str = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../quil-sntrup761/tests/data/continuity.hex"
        ));
        let line = TABLE
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
            .unwrap();
        (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The recipient seed hashes the raw secret key: a stored wallet key must
    /// keep its address and open its coins, or the funds are unreachable.
    #[test]
    fn frozen_wallet_key_keeps_its_address_and_opens_its_coin() {
        let wallet = super::RecipientWallet::from_keys(
            &[63; 32],
            &[64; 32],
            &frozen("key_public"),
            super::Zeroizing::new(frozen("key_secret")),
        )
        .unwrap();
        assert_eq!(
            wallet.address().encode()[..],
            frozen("wallet_address")[..],
            "wallet address changed"
        );
        let coin = super::Output {
            commitment: quil_lattice_ct::confidential::AmountCommitment::from_bytes(&frozen(
                "wallet_coin_commitment",
            ))
            .unwrap(),
            owner: frozen("wallet_coin_owner").try_into().unwrap(),
            memo: frozen("wallet_coin_memo").try_into().unwrap(),
        };
        assert_eq!(wallet.open(&coin).unwrap().amount, 1_234_567_890);
    }

    #[cfg(feature = "native-proof")]
    #[test]
    fn automatic_fee_headroom_rounds_up_and_checks_range() {
        assert_eq!(super::with_fee_headroom(0).unwrap(), 0);
        assert_eq!(super::with_fee_headroom(1).unwrap(), 2);
        assert_eq!(super::with_fee_headroom(3_199_680).unwrap(), 3_519_648);
        // The observed vote drift (99 → 100, ~1%) stays covered.
        assert!(super::with_fee_headroom(3_199_680).unwrap() >= 3_199_900);
        assert!(super::with_fee_headroom(u128::MAX).is_err());
    }

    /// A/B reproducer: every priced QUIL operation is charged at the global
    /// venue's vote of one, so a self-consistent quote priced at an
    /// application-shard vote, or claiming shard execution, must not set or
    /// refresh a QUIL fee.
    #[cfg(feature = "native-proof")]
    #[test]
    fn reproduces_quil_fee_quote_priced_at_a_shard_vote() {
        let global = quil_types::proto::node::GetTokenFeeQuoteResponse {
            application: quil_execution::domains::QUIL_TOKEN.to_vec(),
            network: vec![0; 32],
            observed_frame: 42,
            global_execution: true,
            difficulty: 50_000,
            world_state_bytes: 0,
            fee_multiplier_vote: 1,
            max_payload_bytes: 64,
            fee_budget: 127u128.to_be_bytes().to_vec(),
        };
        assert_eq!(
            super::checked_quil_fee_quote(&global, &[0; 32], 64).unwrap(),
            64
        );
        for (global_execution, vote) in [(false, 1_000_000), (false, 1), (true, 3)] {
            let shard = quil_types::proto::node::GetTokenFeeQuoteResponse {
                global_execution,
                fee_multiplier_vote: vote,
                fee_budget: (127u128 * u128::from(vote)).to_be_bytes().to_vec(),
                ..global.clone()
            };
            if let Ok(charge) = super::checked_quil_fee_quote(&shard, &[0; 32], 64) {
                panic!(
                    "QUIL fee quote with global_execution={global_execution} and vote {vote} \
                     was accepted: {charge} base units for 64 bytes (64 at the global vote)"
                );
            }
            assert!(
                super::check_submission_fee_quote(&shard, &[0; 32], 64, 1 << 20).is_err(),
                "QUIL fee refresh with global_execution={global_execution} and vote {vote} \
                 was accepted"
            );
        }
    }

    #[cfg(feature = "native-proof")]
    #[test]
    fn quoted_quil_fee_checks_context_amount_and_recomputes_budget() {
        let quote = quil_types::proto::node::GetTokenFeeQuoteResponse {
            application: quil_execution::domains::QUIL_TOKEN.to_vec(),
            network: vec![0; 32],
            observed_frame: 42,
            global_execution: true,
            difficulty: 50_000,
            world_state_bytes: 0,
            fee_multiplier_vote: 1,
            max_payload_bytes: 64,
            fee_budget: 127u128.to_be_bytes().to_vec(),
        };
        // The exact charge for 64 bytes of growth is multiplier (1) × 64, not
        // the conservative budget of 127 the quote carries.
        assert_eq!(
            super::checked_quil_fee_quote(&quote, &[0; 32], 64).unwrap(),
            64
        );
        assert!(super::check_submission_fee_quote(&quote, &[0; 32], 64, 64).is_ok());
        assert!(super::check_submission_fee_quote(&quote, &[0; 32], 64, 63).is_err());
        for case in 0..7 {
            let mut bad = quote.clone();
            match case {
                0 => bad.network[0] ^= 1,
                1 => bad.application[0] ^= 1,
                2 => bad.max_payload_bytes += 1,
                3 => {
                    bad.fee_budget.pop();
                }
                4 => bad.fee_budget = 126u128.to_be_bytes().to_vec(),
                5 => bad.world_state_bytes = u64::MAX,
                _ => {
                    bad.fee_multiplier_vote = 2;
                    bad.fee_budget = 254u128.to_be_bytes().to_vec();
                }
            }
            assert!(
                super::checked_quil_fee_quote(&bad, &[0; 32], 64).is_err(),
                "case {case}"
            );
        }
        // A non-mainnet network prices growth at the fixed rate whatever the
        // world size: 64 bytes at vote 1 cost 64 units even in a 1-byte world.
        let mut testnet = [0u8; 32];
        testnet[31] = 1;
        let small_world = quil_types::proto::node::GetTokenFeeQuoteResponse {
            network: testnet.to_vec(),
            world_state_bytes: 1,
            difficulty: 5_000,
            fee_budget: 64u128.to_be_bytes().to_vec(),
            ..quote.clone()
        };
        assert_eq!(
            super::checked_quil_fee_quote(&small_world, &testnet, 64).unwrap(),
            64
        );
        // A malformed network identifier cannot be priced.
        assert!(super::checked_quil_fee_quote(&quote, &[7; 32], 64).is_err());
    }

    /// A deploy's quoted settlement is exactly what the admitting engine
    /// requires of it, the application creation floor included: one unit less
    /// is refused.
    #[cfg(feature = "native-proof")]
    #[test]
    fn a_deploy_quote_pays_what_the_engine_requires() {
        use num_bigint::BigInt;
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        use quil_execution::token_intrinsic::settlement_claim::{
            admit_bundle, bundle_context, marker_record, request_cost,
            set_app_creation_floor_frame_for_thread, PaymentContext, SettlementClaim,
            TYPE_SETTLEMENT_CLAIM,
        };
        let deploy = quil_execution::compute_intrinsic::config::TYPE_COMPUTE_DEPLOY;
        let mut inner = deploy.to_be_bytes().to_vec();
        inner.resize(300, 0xAB);
        let rest = CanonicalMessageBundle {
            requests: vec![
                None,
                Some(CanonicalMessageRequest {
                    inner_type_prefix: deploy,
                    inner_bytes: inner,
                }),
            ],
            timestamp: 9,
        };
        let cost = marker_record().unwrap().len() as u64
            + request_cost(rest.requests[1].as_ref().unwrap()).unwrap();
        let (difficulty, world) = (50_000u64, 1u64 << 30);
        let floor_from = 1_000;
        let quote = |observed_frame| quil_types::proto::node::GetTokenFeeQuoteResponse {
            application: [2; 32].to_vec(),
            network: vec![0; 32],
            observed_frame,
            global_execution: true,
            difficulty,
            world_state_bytes: world,
            fee_multiplier_vote: 1,
            max_payload_bytes: cost,
            fee_budget: Vec::new(),
        };
        // What the engine admits at GLOBAL anchor `anchor` for `settlement`:
        // past the amount check, the missing state refuses it.
        let engine_admits = |settlement: u128, anchor: u64| {
            set_app_creation_floor_frame_for_thread(Some(floor_from));
            let mut bundle = rest.clone();
            bundle.requests[0] = Some(CanonicalMessageRequest {
                inner_type_prefix: TYPE_SETTLEMENT_CLAIM,
                inner_bytes: SettlementClaim {
                    network: [0; 32],
                    application: [2; 32],
                    cited_global_frame: anchor,
                    global_root: [3; 32],
                    receipt: [4; 32],
                    settlement,
                    context: bundle_context(&rest).unwrap(),
                    payment_address: [0; 32],
                    payment: 0,
                    claimant_key_type: 0,
                    claimant_public_key: Vec::new(),
                    claimant_signature: Vec::new(),
                    forest_proof: vec![6; 40],
                }
                .encode()
                .unwrap(),
            });
            let multiplier = quil_execution::pricing::fee_multiplier_for_cost(
                0,
                difficulty,
                world,
                &BigInt::from(cost),
                1,
            )
            .unwrap();
            let error = admit_bundle(
                &PaymentContext {
                    state: None,
                    clock: None,
                    network: &[0; 32],
                    global_bound: Some(anchor),
                    frame_number: anchor + 1,
                    multiplier: &multiplier,
                    basis: Some(
                        quil_execution::pricing::frame_pomw_basis(difficulty, world).unwrap(),
                    ),
                    shard: quil_types::execution::ShardPath::WHOLE,
                },
                &[2; 32],
                &bundle,
                0,
            )
            .unwrap_err();
            println!("REACH creation-floor admit");
            error.is_execution_unavailable()
        };
        let basis = quil_execution::pricing::frame_pomw_basis(difficulty, world).unwrap();
        // After the floor frame the floor sets the charge.
        let (charge, floored) =
            super::bundle_charge(0, &quote(floor_from), &rest, cost, floor_from).unwrap();
        assert!(
            engine_admits(charge, floor_from),
            "client_fee_mismatch: {charge} refused"
        );
        assert!(
            !engine_admits(charge - 1, floor_from),
            "client_fee_mismatch: {charge} not exact"
        );
        assert!(
            floored && charge == basis / 4,
            "client_fee_mismatch: {charge} of basis {basis}"
        );
        // Well before it, the growth alone.
        let early = floor_from - super::CREATION_FLOOR_MARGIN_FRAMES - 1;
        let (charge, floored) =
            super::bundle_charge(0, &quote(early), &rest, cost, floor_from).unwrap();
        assert!(
            !floored && charge < basis / 4,
            "client_fee_mismatch: {charge} early"
        );
        assert!(
            engine_admits(charge, early),
            "client_fee_mismatch: {charge} refused early"
        );
        assert!(
            !engine_admits(charge - 1, early),
            "client_fee_mismatch: {charge} not exact early"
        );
        // Within the margin before it, already the floor.
        let (charge, floored) =
            super::bundle_charge(0, &quote(early + 1), &rest, cost, floor_from).unwrap();
        assert!(
            floored && charge == basis / 4,
            "client_fee_mismatch: {charge} in margin"
        );
    }

    /// A floored quote above the automatic fee limit names the `--max-fee`
    /// that pays it; one within the limit only explains the floor.
    #[cfg(feature = "native-proof")]
    #[test]
    fn a_floored_quote_above_the_limit_names_the_max_fee() {
        println!("REACH creation-floor notice");
        let over = super::floor_notice(2_000_000_000, 800_000_000);
        assert!(
            over.contains("creation floor") && over.contains("--max-fee 2000000000"),
            "floor_notice_no_max_fee: {over}"
        );
        let within = super::floor_notice(800_000_000, 800_000_000);
        assert!(
            within.contains("creation floor") && !within.contains("--max-fee"),
            "floor_notice_no_max_fee: {within}"
        );
    }

    #[cfg(feature = "native-proof")]
    #[test]
    fn automatic_fees_above_the_limit_are_refused() {
        assert!(super::check_automatic_fee("estimated fee", 0, 0).is_ok());
        assert!(super::check_automatic_fee("estimated fee", 500, 500).is_ok());
        let error = super::check_automatic_fee("bundle settlement", 501, 500)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("bundle settlement of 501") && error.contains("--max-fee"),
            "{error}"
        );
    }

    use super::*;
    use quil_lattice_ct::confidential::{
        memo::{create_output, open_output},
        relation::membership::MembershipKey,
    };

    /// `token confidential-address` labels its two lines on stderr: which
    /// address is which, and what the escrow one is for.
    #[test]
    fn confidential_address_labels_each_address() {
        assert_eq!(address_label(false), "Receiving address (token transfer):");
        assert_eq!(
            address_label(true),
            "Escrow address (token pending-transfer: the recipient accepts; after expiry the \
             sender may reject to refund):"
        );
    }

    /// The net amount by default; under `-v` (next test) the reward and fee
    /// it is the difference of, exactly and in base units.
    #[test]
    fn mint_lines_show_the_net_amount_by_default() {
        // 12.5 QUIL less 0.25 QUIL (8e9 base units per QUIL).
        assert_eq!(
            mint_amounts_line("Minting", 100_000_000_000, 2_000_000_000, false),
            "Minting 12.25 QUIL"
        );
        assert_eq!(
            mint_amounts_line("Claiming", 8, 0, false),
            "Claiming 0.000000001 QUIL"
        );
    }

    #[test]
    fn mint_lines_keep_reward_and_fee_under_verbose() {
        assert_eq!(
            mint_amounts_line("Minting", 100_000_000_000, 2_000_000_000, true),
            "Minting 12.250000000000 QUIL (reward 12.500000000000 QUIL less fee 0.250000000000 QUIL; 98000000000 base units)."
        );
    }

    /// The fee in QUIL by default; under `-v` its base units and the quote
    /// it came from.
    #[cfg(feature = "native-proof")]
    #[test]
    fn fee_line_is_the_fee_alone_by_default() {
        assert_eq!(
            fee_line(17_659, 16_053, 16_053, 991_548, false),
            "Estimated fee: 0.000002 QUIL"
        );
    }

    #[cfg(feature = "native-proof")]
    #[test]
    fn fee_line_keeps_the_quote_under_verbose() {
        assert_eq!(
            fee_line(17_659, 16_053, 16_053, 991_548, true),
            "Estimated fee: 0.000002207375 QUIL (17659 base units for 16053 bytes of state growth; \
             snapshot frame 991548; 16053 at the snapshot plus 10% for fee-vote movement before \
             inclusion)"
        );
    }

    /// `token coins`: the header counts and totals the coins; the coin
    /// lines below it are unchanged for scripts. `-v` adds base units and
    /// where the count comes from.
    #[test]
    fn coins_header_counts_and_totals_and_keeps_its_source_under_verbose() {
        let coins = [100_000_000_000, 2_000_000_000];
        assert_eq!(
            coins_header(&coins, true, false).unwrap(),
            "2 unspent coins, 12.75 QUIL:"
        );
        assert_eq!(
            coins_header(&coins[..1], false, false).unwrap(),
            "1 unspent coin, 100000000000 base units:"
        );
        assert_eq!(
            coins_header(&[], true, false).unwrap(),
            "0 unspent coins, 0 QUIL"
        );
        assert_eq!(
            coins_header(&coins, true, true).unwrap(),
            "2 unspent coins, 12.750000000000 QUIL (102000000000 base units), reported unspent \
             by the configured node:"
        );
    }

    /// A/B reproducer: a payment-policy token mints unsigned statements. A
    /// wallet that signed them by default paid the settlement, then saw the
    /// mint refused ("permissionless mint carries no authority"). The form
    /// comes from the deployed policy, and an unusable combination is refused
    /// before anything is paid.
    #[cfg(feature = "native-proof")]
    #[test]
    fn custom_mint_form_follows_the_deployed_policy_before_paying() {
        use super::custom_mint_signs as signs;
        use quil_execution::token_intrinsic::{
            config_resolver::{MintVariant, StaticTokenEntry},
            custom_mint::MintPolicy,
        };
        const MSG: &str = "mint form ignores the deployed policy";
        let policy = |variant, baseline: Option<i64>| MintPolicy {
            behavior: 1,
            entry: StaticTokenEntry {
                variant,
                authority_key_type: None,
                authority_public_key: None,
                entitlement_root: None,
                payment_fee_baseline: baseline.map(num_bigint::BigInt::from),
                payment_address: Some(vec![9; 32]),
            },
        };
        let paid = policy(MintVariant::Payment, Some(7));
        let free = policy(MintVariant::Payment, None);
        // Payment policies mint unsigned without --permissionless; on mainnet
        // both the paid and the free form were refused after the fee.
        assert_eq!(
            signs(&paid, false, 3, Some(([9; 32], 21)), false).ok(),
            Some(false),
            "{MSG}: a paid mint was signed"
        );
        assert_eq!(
            signs(&free, false, 3, None, false).ok(),
            Some(false),
            "{MSG}: a free payment mint was signed"
        );
        // A paid mint without its price, below it, or to another payee.
        assert!(signs(&paid, true, 3, None, false).is_err(), "{MSG}: unpaid");
        assert!(
            signs(&paid, true, 3, Some(([9; 32], 20)), false).is_err(),
            "{MSG}: underpaid"
        );
        assert!(
            signs(&paid, true, 3, Some(([8; 32], 21)), false).is_err(),
            "{MSG}: another payee"
        );
        // A price paid under a free or an authority policy buys nothing.
        assert!(
            signs(&free, true, 3, Some(([9; 32], 21)), false).is_err(),
            "{MSG}: a free mint paid a price"
        );
        let authority = policy(MintVariant::Authority, None);
        assert_eq!(
            signs(&authority, false, 3, None, false).ok(),
            Some(true),
            "{MSG}: an authority mint was unsigned"
        );
        assert!(
            signs(&authority, true, 3, None, false).is_err(),
            "{MSG}: an authority mint built unsigned"
        );
        assert!(
            signs(&authority, false, 3, Some(([9; 32], 21)), false).is_err(),
            "{MSG}: an authority mint paid a price"
        );
        let entitled = policy(MintVariant::MerkleEntitlementWithSignature, None);
        assert_eq!(
            signs(&entitled, false, 3, None, true).ok(),
            Some(true),
            "{MSG}: an entitlement mint was unsigned"
        );
        assert!(
            signs(&entitled, false, 3, None, false).is_err(),
            "{MSG}: an entitlement mint without its proof"
        );
        assert!(
            signs(&policy(MintVariant::NoMint, None), false, 3, None, false).is_err(),
            "{MSG}: a non-minting policy"
        );
        let mut unmintable = policy(MintVariant::Authority, None);
        unmintable.behavior = 0;
        assert!(
            signs(&unmintable, false, 3, None, false).is_err(),
            "{MSG}: an unmintable token"
        );
    }

    #[test]
    fn wallet_prepares_custom_mints_under_a_configured_or_permissionless_authority() {
        use quil_execution::token_intrinsic::custom_mint::verify_authority_signature;
        use quil_types::crypto::{KeyType, Signer};
        let network = [63; 32];
        let application = [64; 32];
        let keys = sntrup761::Sntrup761KeyPair::generate();
        let wallet = RecipientWallet::from_keys(
            &network,
            &application,
            &keys.public,
            Zeroizing::new(keys.secret.clone()),
        )
        .unwrap();
        // Mint authorities are post-quantum only.
        let falcon = quil_crypto::FalconSigner::generate();
        let public = falcon.public_key().to_vec();
        let signer: std::sync::Arc<dyn Signer> = std::sync::Arc::new(falcon);
        let recipients = vec![
            (wallet.address().clone(), u128::MAX - 5),
            (wallet.address().clone(), 5),
        ];
        let (statement, signature, relation) = wallet
            .prepare_custom_mint(Some(&signer), &recipients, Vec::new(), 2)
            .unwrap();
        assert!(relation.validate_local_witness());
        assert_eq!(statement.amount, u128::MAX);
        assert_eq!(statement.authority_key_type, KeyType::Falcon512 as u32);
        assert_eq!(statement.authority_public_key, public);
        assert!(!statement.is_permissionless());
        let context = statement.context_bytes().unwrap();
        verify_authority_signature(
            statement.authority_key_type,
            &statement.authority_public_key,
            &context,
            &wallet.context,
            &signature,
        )
        .unwrap();
        assert!(verify_authority_signature(
            statement.authority_key_type,
            &statement.authority_public_key,
            &context,
            &[0; 32],
            &signature
        )
        .is_err());
        // A classical authority is refused as a key type, never verified.
        let seed = [65u8; 57];
        let classical = quil_crypto::Ed448Signer::derive_public(&seed).unwrap();
        let classical = quil_crypto::Ed448Signer::from_bytes(&seed, &classical).unwrap();
        let classical: std::sync::Arc<dyn Signer> = std::sync::Arc::new(classical);
        let error = match wallet.prepare_custom_mint(Some(&classical), &recipients, Vec::new(), 2) {
            Ok(_) => panic!("a classical mint authority was accepted"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("post-quantum"), "{error}");
        // Fresh nonces separate otherwise identical issuances.
        let (again, _, _) = wallet
            .prepare_custom_mint(Some(&signer), &recipients, Vec::new(), 2)
            .unwrap();
        assert_ne!(again.nonce, statement.nonce);
        // Recipients recover their outputs like any confidential coin.
        for ((_, amount), output) in recipients.iter().zip(&statement.outputs) {
            assert_eq!(
                open_output(
                    &wallet.context,
                    &wallet.kem_secret,
                    &wallet.recipient,
                    output
                )
                .unwrap()
                .amount,
                *amount
            );
        }
        // Permissionless statements carry no authority and no signature.
        let (open, empty, open_relation) = wallet
            .prepare_custom_mint(None, &recipients[..1], Vec::new(), 1)
            .unwrap();
        assert!(
            open.is_permissionless() && empty.is_empty() && open_relation.validate_local_witness()
        );
        assert!(wallet
            .prepare_custom_mint(Some(&signer), &recipients, Vec::new(), 1)
            .is_err());
        assert!(wallet
            .prepare_custom_mint(
                Some(&signer),
                &[(wallet.address().clone(), 0)],
                Vec::new(),
                2
            )
            .is_err());
        assert!(wallet
            .prepare_custom_mint(
                Some(&signer),
                &[
                    (wallet.address().clone(), u128::MAX),
                    (wallet.address().clone(), 1)
                ],
                Vec::new(),
                2
            )
            .is_err());
        let foreign = RecipientWallet::from_keys(
            &network,
            &[66; 32],
            &keys.public,
            Zeroizing::new(keys.secret.clone()),
        )
        .unwrap();
        assert!(wallet
            .prepare_custom_mint(
                Some(&signer),
                &[(foreign.address().clone(), 1)],
                Vec::new(),
                2
            )
            .is_err());
        let quil = RecipientWallet::from_keys(
            &network,
            &quil_execution::domains::QUIL_TOKEN,
            &keys.public,
            Zeroizing::new(keys.secret),
        )
        .unwrap();
        assert!(quil
            .prepare_custom_mint(Some(&signer), &[(quil.address().clone(), 1)], Vec::new(), 2)
            .is_err());
    }

    #[test]
    fn escrow_addresses_bind_recipient_and_falcon_authority() {
        use quil_types::crypto::Signer;
        let keys = sntrup761::Sntrup761KeyPair::generate();
        let wallet = RecipientWallet::from_keys(
            &[67; 32],
            &[68; 32],
            &keys.public,
            Zeroizing::new(keys.secret),
        )
        .unwrap();
        let authority = quil_crypto::FalconSigner::generate();
        let encoded = encode_escrow_address(wallet.address(), authority.public_key()).unwrap();
        let (address, key) = parse_escrow_address(&encoded, &wallet.context).unwrap();
        assert_eq!(address.encode(), wallet.address().encode());
        assert_eq!(key.as_slice(), authority.public_key());
        assert!(encode_escrow_address(wallet.address(), &[0; 10]).is_err());
        assert!(parse_escrow_address(&encoded[..encoded.len() - 2], &wallet.context).is_err());
        assert!(parse_escrow_address(&encoded, &[69; 32]).is_err());
        assert!(parse_escrow_address(
            &format!("0x{}", hex::encode(wallet.address().encode())),
            &wallet.context
        )
        .is_err());
    }

    #[test]
    fn split_and_merge_selection_respect_circuit_bounds_and_overflow() {
        assert_eq!(split_amounts(10, &[3], 2, 2).unwrap(), vec![3, 5]);
        assert_eq!(split_amounts(10, &[3, 5], 2, 2).unwrap(), vec![3, 5]);
        assert_eq!(
            split_amounts(u128::MAX, &[u128::MAX - 1], 0, 2).unwrap(),
            vec![u128::MAX - 1, 1]
        );
        assert!(split_amounts(10, &[3, 4], 2, 2).is_err()); // remainder needs a third output
        assert!(split_amounts(10, &[9], 2, 2).is_err());
        assert!(split_amounts(10, &[], 0, 2).is_err());
        assert!(split_amounts(10, &[0], 0, 2).is_err());
        assert!(split_amounts(u128::MAX, &[u128::MAX], 1, 2).is_err());
        let keys = sntrup761::Sntrup761KeyPair::generate();
        let wallet = RecipientWallet::from_keys(
            &[70; 32],
            &[71; 32],
            &keys.public,
            Zeroizing::new(keys.secret),
        )
        .unwrap();
        let coins = |amounts: &[u128]| {
            wallet
                .recover_page(
                    amounts
                        .iter()
                        .enumerate()
                        .map(|(i, amount)| {
                            (
                                [i as u8 + 1; 32],
                                create_output(&wallet.context, wallet.address(), *amount)
                                    .unwrap()
                                    .output,
                            )
                        })
                        .collect(),
                )
                .unwrap()
                .0
        };
        let (selected, total) = merge_selection(coins(&[5, 0, 9, 7, 1, 2]), &[], 4).unwrap();
        assert_eq!(
            selected.iter().map(|coin| *coin.amount).collect::<Vec<_>>(),
            vec![9, 7, 5, 2]
        );
        assert_eq!(total, 23);
        let (selected, total) = merge_selection(coins(&[5, 9, 7]), &[[1; 32], [3; 32]], 4).unwrap();
        assert_eq!(
            selected.iter().map(|coin| *coin.amount).collect::<Vec<_>>(),
            vec![5, 7]
        );
        assert_eq!(total, 12);
        assert!(merge_selection(coins(&[5, 9]), &[[1; 32], [9; 32]], 4).is_err());
        assert!(merge_selection(coins(&[5]), &[], 4).is_err());
        assert!(merge_selection(coins(&[1, 2, 3]), &[[1; 32], [2; 32], [3; 32]], 2).is_err());
        assert!(merge_selection(coins(&[u128::MAX, 1]), &[], 4).is_err());
    }

    #[test]
    fn coin_selection_handles_wide_totals_change_and_input_limits() {
        let keys = sntrup761::Sntrup761KeyPair::generate();
        let wallet = RecipientWallet::from_keys(
            &[61; 32],
            &[62; 32],
            &keys.public,
            Zeroizing::new(keys.secret),
        )
        .unwrap();
        let coins = |amounts: &[u128]| {
            wallet
                .recover_page(
                    amounts
                        .iter()
                        .enumerate()
                        .map(|(i, amount)| {
                            (
                                [i as u8 + 1; 32],
                                create_output(&wallet.context, wallet.address(), *amount)
                                    .unwrap()
                                    .output,
                            )
                        })
                        .collect(),
                )
                .unwrap()
                .0
        };
        let (selected, change) = select_coins(coins(&[1, 20, 3]), 11, 2, 1).unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(*selected[0].amount, 20);
        assert_eq!(*change, 7);
        let (selected, change) =
            select_coins(coins(&[u128::MAX, u128::MAX]), u128::MAX, u128::MAX, 2).unwrap();
        assert_eq!(selected.len(), 2);
        assert_eq!(*change, 0);
        let (selected, change) = select_coins(coins(&[u128::MAX, 8]), u128::MAX, 2, 2).unwrap();
        assert_eq!(selected.len(), 2);
        assert_eq!(*change, 6);
        assert!(select_coins(coins(&[6, 6]), 10, 0, 1).is_err());
        assert!(select_coins(coins(&[7]), 8, 0, 4).is_err());
        assert!(select_coins(Vec::new(), 0, 0, 4).is_err());
        let output = create_output(&wallet.context, wallet.address(), 7)
            .unwrap()
            .output;
        let duplicate = wallet
            .recover_page(vec![([1; 32], output.clone()), ([2; 32], output)])
            .unwrap()
            .0;
        assert!(select_coins(duplicate, 10, 0, 2).is_err());
    }

    /// A transfer that names its coins spends all of them and no other: the
    /// change is what they leave, and a larger coin never stands in.
    #[cfg(feature = "native-proof")]
    #[test]
    fn a_transfer_takes_exactly_its_named_coins() {
        let keys = sntrup761::Sntrup761KeyPair::generate();
        let wallet = RecipientWallet::from_keys(
            &[61; 32],
            &[62; 32],
            &keys.public,
            Zeroizing::new(keys.secret),
        )
        .unwrap();
        let coins = |amounts: &[u128]| {
            let outputs = amounts
                .iter()
                .enumerate()
                .map(|(i, amount)| {
                    let created =
                        create_output(&wallet.context, wallet.address(), *amount).unwrap();
                    ([i as u8 + 1; 32], created.output)
                })
                .collect();
            wallet.recover_page(outputs).unwrap().0
        };
        let named = |addresses: &[[u8; 32]], amount| {
            take_named(coins(&[1, 20, 3, 4]), addresses, amount, 2, 3).map(|(selected, change)| {
                let selected: Vec<u8> = selected.iter().map(|coin| coin.address[0]).collect();
                (selected, *change)
            })
        };
        assert_eq!(
            named(&[[4; 32], [1; 32], [3; 32]], 1).unwrap(),
            (vec![4, 1, 3], 5),
            "named_taken: other coins than the named were taken"
        );
        assert_eq!(named(&[[4; 32]], 2).unwrap(), (vec![4], 0));
        let short = named(&[[4; 32], [1; 32]], 4).unwrap_err().to_string();
        assert_eq!(short, "the named coins do not cover the amount and the fee");
        assert!(named(&[[2; 32]], u128::MAX).is_err());
        assert!(named(&[[9; 32]], 1)
            .unwrap_err()
            .to_string()
            .contains(&hex::encode([9; 32])));
        assert!(named(&[[1; 32], [2; 32], [3; 32], [4; 32]], 1).is_err());
    }

    #[test]
    fn wallet_prepares_pending_claims_from_authenticated_recovery_and_selected_authority() {
        use quil_execution::token_intrinsic::escrow::{create_escrow, StoredEscrow};
        use quil_lattice_ct::confidential::{
            memo::create_escrow_recovery,
            pending_claim::{ClaimBranch, EscrowPolicy, PendingClaim},
        };
        use quil_types::crypto::Signer;
        let network = [71; 32];
        let application = quil_execution::domains::QUIL_TOKEN;
        let wallets: Vec<_> = (0..2)
            .map(|_| {
                let keys = sntrup761::Sntrup761KeyPair::generate();
                RecipientWallet::from_keys(
                    &network,
                    &application,
                    &keys.public,
                    Zeroizing::new(keys.secret),
                )
                .unwrap()
            })
            .collect();
        let signers = [
            quil_crypto::FalconSigner::generate(),
            quil_crypto::FalconSigner::generate(),
        ];
        let recovery = create_escrow_recovery(
            &wallets[0].context,
            wallets[0].address(),
            wallets[1].address(),
            u128::MAX,
        )
        .unwrap();
        let record = StoredEscrow {
            frame_number: 1,
            output: Output {
                commitment: recovery.commitment,
                owner: recovery.recipient.owner,
                memo: recovery.recipient.ciphertext,
            },
            policy: EscrowPolicy {
                recipient: signers[0].public_key().try_into().unwrap(),
                refund: signers[1].public_key().try_into().unwrap(),
                refund_after_global_frame: 100,
            },
            refund_recovery: recovery.refund,
        };
        let address = create_escrow(
            &wallets[0].context,
            record.frame_number,
            &record.output,
            &record.policy,
            &record.refund_recovery,
        )
        .unwrap()
        .0;
        let response = quil_types::proto::node::GetVertexDataResponse {
            present: Some(true),
            raw_data: record.encode(&wallets[0].context).unwrap().1,
            entries: Vec::new(),
            set_type: "vertex".into(),
            phase_type: "adds".into(),
            shard_l2: application.to_vec(),
            shard_l1: quil_hypergraph::addressing::get_bloom_filter_indices(&application, 256, 3)
                .to_vec(),
        };
        let scan_page = quil_types::proto::node::ListEscrowsResponse {
            network: network.to_vec(),
            snapshot_id: vec![3; 32],
            escrows: vec![quil_types::proto::node::Escrow {
                address: address.to_vec(),
                raw_data: record.encode(&wallets[0].context).unwrap().1,
            }],
            cursor: address.to_vec(),
            has_more: true,
        };
        let mut scan = CoinScan::new(2).unwrap();
        for mode in 0..3 {
            let mut bad = scan_page.clone();
            match mode {
                0 => bad.network[0] ^= 1,
                1 => bad.escrows[0].raw_data.push(0),
                _ => bad.escrows[0].address[0] ^= 1,
            }
            assert!(wallets[0].decode_escrow_page(&mut scan, bad).is_err());
            assert!(scan.snapshot_id.is_none());
            assert_eq!(scan.remaining_pages, 2);
        }
        assert_eq!(
            wallets[0]
                .decode_escrow_page(&mut scan, scan_page.clone())
                .unwrap()[0]
                .0,
            address
        );
        let mut changed = scan_page.clone();
        changed.snapshot_id[0] ^= 1;
        assert!(wallets[0].decode_escrow_page(&mut scan, changed).is_err());
        assert_eq!(scan.remaining_pages, 1);
        assert!(wallets[0].decode_escrow_page(&mut scan, scan_page).is_err());
        assert_eq!(
            wallets[0]
                .decode_escrow_response(address, response.clone())
                .unwrap(),
            record
        );
        // GLOBAL commit records: presence decides, the shard must be GLOBAL.
        let global = quil_execution::global_schema::GLOBAL_INTRINSIC_ADDRESS;
        let mut record_response = response.clone();
        record_response.shard_l2 = global.to_vec();
        record_response.shard_l1 =
            quil_hypergraph::addressing::get_bloom_filter_indices(&global, 256, 3).to_vec();
        assert!(
            RecipientWallet::decode_global_record(record_response.clone())
                .unwrap()
                .0
        );
        let mut missing = record_response.clone();
        missing.present = Some(false);
        missing.raw_data.clear();
        assert_eq!(
            RecipientWallet::decode_global_record(missing.clone()).unwrap(),
            (false, Vec::new())
        );
        missing.present = None;
        assert!(RecipientWallet::decode_global_record(missing).is_err());
        let mut inconsistent = record_response.clone();
        inconsistent.present = Some(false);
        assert!(RecipientWallet::decode_global_record(inconsistent).is_err());
        // An application-shard answer is not a GLOBAL record.
        assert!(RecipientWallet::decode_global_record(response.clone()).is_err());
        assert!(wallets[0]
            .decode_escrow_response([0; 32], response.clone())
            .is_err());
        let mut altered = response.clone();
        altered.raw_data.push(0);
        assert!(wallets[0].decode_escrow_response(address, altered).is_err());
        let mut altered = response.clone();
        altered.raw_data.clear();
        assert!(wallets[0].decode_escrow_response(address, altered).is_err());
        let mut altered = response.clone();
        altered.raw_data.resize(
            quil_execution::token_intrinsic::escrow::MAX_ESCROW_BLOB_BYTES + 1,
            0,
        );
        assert!(wallets[0].decode_escrow_response(address, altered).is_err());
        let mut altered = response.clone();
        altered.shard_l2[0] ^= 1;
        assert!(wallets[0].decode_escrow_response(address, altered).is_err());
        let mut altered = response.clone();
        altered.shard_l1[0] ^= 1;
        assert!(wallets[0].decode_escrow_response(address, altered).is_err());
        let mut altered = response.clone();
        altered.phase_type = "removes".into();
        assert!(wallets[0].decode_escrow_response(address, altered).is_err());
        let mut altered = response.clone();
        altered.set_type = "hyperedge".into();
        assert!(wallets[0].decode_escrow_response(address, altered).is_err());
        let mut altered = response;
        altered
            .entries
            .push(quil_types::proto::node::VertexDataEntry {
                key: vec![0],
                value: vec![0],
            });
        assert!(wallets[0].decode_escrow_response(address, altered).is_err());
        let outputs = [
            (wallets[0].address(), u128::MAX - 258),
            (wallets[1].address(), 256),
        ];
        // The refund deadline (100) is judged at the anchor shards execute
        // at, GLOBAL_ANCHOR_SAFETY_MARGIN behind the head.
        let margin = quil_execution::token_intrinsic::constants::GLOBAL_ANCHOR_SAFETY_MARGIN;
        for (index, branch) in [ClaimBranch::Recipient, ClaimBranch::Refund]
            .into_iter()
            .enumerate()
        {
            let global = if index == 0 { None } else { Some(100 + margin) };
            let (statement, signature, relation) = wallets[index]
                .prepare_pending_claim(
                    address,
                    &record,
                    branch,
                    global,
                    &signers[index],
                    &outputs,
                    2,
                    2,
                )
                .unwrap();
            assert!(relation.validate_local_witness());
            assert!(quil_crypto::falcon_verify(
                &signers[index].public_key(),
                &signature,
                &statement.context_bytes().unwrap(),
                &wallets[index].context
            ));
            for (i, output) in statement.outputs.iter().enumerate() {
                assert_eq!(wallets[i].open(output).unwrap().amount, outputs[i].1);
            }
            assert!(wallets[index]
                .prepare_pending_claim(
                    address,
                    &record,
                    branch,
                    global,
                    &signers[1 - index],
                    &outputs,
                    2,
                    2
                )
                .is_err());
            assert!(wallets[index]
                .prepare_pending_claim(
                    [0; 32],
                    &record,
                    branch,
                    global,
                    &signers[index],
                    &outputs,
                    2,
                    2
                )
                .is_err());
            assert!(wallets[index]
                .prepare_pending_claim(
                    address,
                    &record,
                    branch,
                    global,
                    &signers[index],
                    &outputs,
                    1,
                    2
                )
                .is_err());
            assert!(wallets[index]
                .prepare_pending_claim(
                    address,
                    &record,
                    branch,
                    global,
                    &signers[index],
                    &outputs,
                    2,
                    1
                )
                .is_err());
            // Submission checks framing/domain, not this placeholder proof.
            let mut proof = vec![0; 40];
            proof[..8].copy_from_slice(b"QPF6\0\0\0\0");
            let bytes = PendingClaim {
                statement,
                signature,
                proof,
            }
            .encode()
            .unwrap();
            let (destination, request) = wallets[index].prepare_submission(bytes.clone()).unwrap();
            assert_eq!(destination, application);
            assert_eq!(
                quil_execution::message_envelope::proto_message_request_to_canonical_inner_bytes(
                    &request
                )
                .unwrap(),
                bytes
            );
        }
        for global in [None, Some(99), Some(100), Some(99 + margin)] {
            assert!(wallets[1]
                .prepare_pending_claim(
                    address,
                    &record,
                    ClaimBranch::Refund,
                    global,
                    &signers[1],
                    &outputs,
                    2,
                    2
                )
                .is_err());
        }
        assert!(wallets[0]
            .prepare_pending_claim(
                address,
                &record,
                ClaimBranch::Refund,
                Some(100 + margin),
                &signers[1],
                &outputs,
                2,
                2
            )
            .is_err());
        let overflow = [(wallets[0].address(), u128::MAX), (wallets[1].address(), 1)];
        assert!(wallets[0]
            .prepare_pending_claim(
                address,
                &record,
                ClaimBranch::Recipient,
                None,
                &signers[0],
                &overflow,
                2,
                2
            )
            .is_err());
    }
    #[test]
    fn wallet_rejects_unchecked_or_malformed_reward_responses() {
        use quil_types::{crypto::Signer, proto::node::GetProverRewardWitnessResponse};
        let signer = quil_crypto::FalconSigner::generate();
        let public: [u8; 897] = signer.public_key().try_into().unwrap();
        let response = GetProverRewardWitnessResponse {
            found: true,
            value: 1u128.to_le_bytes().to_vec(),
            cited_frame: 7,
            reward_root: vec![8; 32],
            forest_proof: vec![1; 8],
        };
        assert!(RecipientWallet::decode_reward_claim(public, response.clone()).is_err());
        let mut missing = response.clone();
        missing.reward_root.clear();
        assert!(RecipientWallet::decode_reward_claim(public, missing)
            .unwrap_err()
            .to_string()
            .contains("checked root"));
        let mut width = response.clone();
        width.value.push(0);
        assert!(RecipientWallet::decode_reward_claim(public, width)
            .unwrap_err()
            .to_string()
            .contains("width"));
        let mut absent = response.clone();
        absent.found = false;
        assert!(RecipientWallet::decode_reward_claim(public, absent)
            .unwrap_err()
            .to_string()
            .contains("no claimable"));
        let mut oversized = response;
        oversized.forest_proof = vec![0; 32 * 1024 + 1];
        assert!(RecipientWallet::decode_reward_claim(public, oversized).is_err());
    }

    #[test]
    fn wallet_prepares_mint_with_bound_claimants_and_exact_balance() {
        use quil_lattice_ct::confidential::mint::{RewardClaim, MAX_REWARD_PROOF_BYTES};
        use std::sync::Arc;
        let keys = sntrup761::Sntrup761KeyPair::generate();
        let wallet = RecipientWallet::from_keys(
            &[1; 32],
            &quil_execution::domains::QUIL_TOKEN,
            &keys.public,
            Zeroizing::new(keys.secret),
        )
        .unwrap();
        let signers: Vec<Arc<dyn quil_types::crypto::Signer>> = (0..2)
            .map(|_| {
                Arc::new(quil_crypto::FalconSigner::generate())
                    as Arc<dyn quil_types::crypto::Signer>
            })
            .collect();
        let claims: Vec<_> = signers
            .iter()
            .zip([u128::MAX - 257, 257])
            .map(|(signer, value)| {
                let public_key: [u8; 897] = signer.public_key().try_into().unwrap();
                RewardClaim {
                    owner: quil_crypto::poseidon::hash_bytes_to_32(&public_key).unwrap(),
                    value,
                    public_key,
                    forest_proof: vec![1; 8],
                } // Structural fixture, not membership evidence.
            })
            .collect();
        let recipients = vec![
            (wallet.address().clone(), u128::MAX - 258),
            (wallet.address().clone(), 256),
        ];
        let prepare = |claims: &[RewardClaim], fee, max_claims, max_outputs| {
            wallet.prepare_mint(
                7,
                [8; 32],
                claims,
                &signers,
                &recipients,
                fee,
                max_claims,
                max_outputs,
            )
        };
        let (s, signatures, relation) = prepare(&claims, 2, 2, 2).unwrap();
        assert!(relation.validate_local_witness());
        // Transport fixture: signatures are real, the native proof is only a
        // framing placeholder. Submission construction must not claim admission.
        let mut placeholder = vec![0; 40];
        placeholder[..8].copy_from_slice(b"QPF6\0\0\0\0");
        let mint_bytes = quil_lattice_ct::confidential::mint::Mint {
            statement: s.clone(),
            signatures: signatures.clone(),
            proof: placeholder,
        }
        .encode()
        .unwrap();
        let (destination, request) = wallet.prepare_submission(mint_bytes.clone()).unwrap();
        assert_eq!(destination, quil_execution::domains::GLOBAL);
        assert_eq!(
            quil_execution::message_envelope::proto_message_request_to_canonical_inner_bytes(
                &request
            )
            .unwrap(),
            mint_bytes
        );
        let mut malformed = mint_bytes.clone();
        malformed.push(0);
        assert!(wallet.prepare_submission(malformed).is_err());
        let mut other_network = mint_bytes.clone();
        other_network[12] ^= 1;
        assert!(wallet.prepare_submission(other_network).is_err());
        let mut other_app = mint_bytes;
        other_app[44] ^= 1;
        assert!(wallet.prepare_submission(other_app).is_err());
        let claim_bytes = quil_lattice_ct::confidential::mint_claim::MintClaim {
            network: wallet.network,
            application: wallet.application,
            cited_global_frame: 9,
            global_root: [8; 32],
            receipt: [7; 32],
            fee: s.fee,
            outputs: s.outputs.clone(),
            forest_proof: vec![1],
        }
        .encode()
        .unwrap();
        let (destination, request) = wallet.prepare_submission(claim_bytes.clone()).unwrap();
        assert_eq!(destination, wallet.application);
        assert_eq!(
            quil_execution::message_envelope::proto_message_request_to_canonical_inner_bytes(
                &request
            )
            .unwrap(),
            claim_bytes
        );
        for (claim, signature) in claims.iter().zip(&signatures) {
            assert!(quil_crypto::falcon_verify(
                &claim.public_key,
                signature,
                &s.context_bytes().unwrap(),
                &wallet.context
            ));
            let mut changed = s.clone();
            changed.cited_frame += 1;
            assert!(!quil_crypto::falcon_verify(
                &claim.public_key,
                signature,
                &changed.context_bytes().unwrap(),
                &wallet.context
            ));
        }
        assert_eq!(wallet.open(&s.outputs[0]).unwrap().amount, u128::MAX - 258);
        assert_eq!(wallet.open(&s.outputs[1]).unwrap().amount, 256);
        for (fee, ci, co) in [(1, 2, 2), (3, 2, 2), (2, 1, 2), (2, 2, 1)] {
            assert!(prepare(&claims, fee, ci, co).is_err());
        }
        let mut changed = claims.clone();
        changed[0].owner = [99; 32];
        assert!(prepare(&changed, 2, 2, 2).is_err());
        let mut changed = claims.clone();
        changed[1].value += 1;
        assert!(prepare(&changed, 2, 2, 2).is_err());
        let mut changed = claims.clone();
        changed[0].forest_proof = vec![1; MAX_REWARD_PROOF_BYTES + 1];
        assert!(prepare(&changed, 2, 2, 2).is_err());
        let mut reversed = signers.clone();
        reversed.reverse();
        assert!(wallet
            .prepare_mint(7, [8; 32], &claims, &reversed, &recipients, 2, 2, 2)
            .is_err());
        assert!(wallet
            .prepare_mint(7, [8; 32], &claims, &[], &recipients, 2, 2, 2)
            .is_err());
    }

    #[test]
    fn wallet_prepares_shield_with_exact_balance_and_authorization() {
        let keys = sntrup761::Sntrup761KeyPair::generate();
        let wallet = RecipientWallet::from_keys(
            &[1; 32],
            &[2; 32],
            &keys.public,
            Zeroizing::new(keys.secret),
        )
        .unwrap();
        let keys = sntrup761::Sntrup761KeyPair::generate();
        let recipient = RecipientWallet::from_keys(
            &[1; 32],
            &[2; 32],
            &keys.public,
            Zeroizing::new(keys.secret),
        )
        .unwrap();
        let public = quil_crypto::Ed448Signer::derive_public(&[3; 57]).unwrap();
        let signer = quil_crypto::Ed448Signer::from_bytes(&[3; 57], &public).unwrap();
        let recipients = vec![
            (recipient.address().clone(), u128::MAX - 258),
            (wallet.address().clone(), 256),
        ];
        let (statement, signature, relation) = wallet
            .prepare_shield([4; 32], u128::MAX, &signer, &recipients, 2, 2)
            .unwrap();
        assert!(relation.validate_local_witness());
        assert!(quil_crypto::ed448_verify(
            &public,
            &statement.context_bytes().unwrap(),
            &signature
        ));
        assert_eq!(
            recipient.open(&statement.outputs[0]).unwrap().amount,
            u128::MAX - 258
        );
        assert_eq!(wallet.open(&statement.outputs[1]).unwrap().amount, 256);
        assert!(wallet.open(&statement.outputs[0]).is_err());
        assert!(wallet
            .prepare_shield([4; 32], u128::MAX, &signer, &recipients, 3, 2)
            .is_err());
        assert!(wallet
            .prepare_shield([4; 32], u128::MAX, &signer, &recipients, 1, 2)
            .is_err());
        assert!(wallet
            .prepare_shield([4; 32], u128::MAX, &signer, &recipients, 2, 1)
            .is_err());
        assert!(wallet
            .prepare_shield([4; 32], 0, &signer, &[], 0, 2)
            .is_err());
        let overflow = vec![
            (recipient.address().clone(), u128::MAX),
            (wallet.address().clone(), 1),
        ];
        assert!(wallet
            .prepare_shield([4; 32], 0, &signer, &overflow, 0, 2)
            .is_err());
        let keys = sntrup761::Sntrup761KeyPair::generate();
        let other = RecipientWallet::from_keys(
            &[9; 32],
            &[2; 32],
            &keys.public,
            Zeroizing::new(keys.secret),
        )
        .unwrap();
        assert!(wallet
            .prepare_shield([4; 32], 1, &signer, &[(other.address().clone(), 1)], 0, 1)
            .is_err());
        let mut changed = statement;
        changed.transparent_address[0] ^= 1;
        assert!(!quil_crypto::ed448_verify(
            &public,
            &changed.context_bytes().unwrap(),
            &signature
        ));
    }

    fn shield_test_wallet(network: [u8; 32]) -> RecipientWallet {
        let keys = sntrup761::Sntrup761KeyPair::generate();
        RecipientWallet::from_keys(
            &network,
            &[2; 32],
            &keys.public,
            Zeroizing::new(keys.secret),
        )
        .unwrap()
    }

    fn address_hex(wallet: &RecipientWallet) -> String {
        format!("0x{}", hex::encode(wallet.address().encode()))
    }

    /// `--recipient` pays the named wallet: the shielded coin opens with the
    /// recipient's keys and not with the sender's.
    #[test]
    fn shield_recipient_coin_opens_for_the_recipient_only() {
        let sender = shield_test_wallet([1; 32]);
        let recipient = shield_test_wallet([1; 32]);
        let payee = shield_recipient(&sender, Some(&address_hex(&recipient))).unwrap();
        assert_eq!(&payee.address, recipient.address());
        assert_ne!(&payee.address, sender.address());
        let public = quil_crypto::Ed448Signer::derive_public(&[3; 57]).unwrap();
        let signer = quil_crypto::Ed448Signer::from_bytes(&[3; 57], &public).unwrap();
        let (statement, _, relation) = sender
            .prepare_shield([4; 32], 102, &signer, &[(payee.address, 100)], 2, 1)
            .unwrap();
        assert!(relation.validate_local_witness());
        assert_eq!(recipient.open(&statement.outputs[0]).unwrap().amount, 100);
        assert!(sender.open(&statement.outputs[0]).is_err());
    }

    /// Output names the recipient by a short fingerprint, never the address.
    #[test]
    fn shield_recipient_is_named_by_a_short_fingerprint() {
        let sender = shield_test_wallet([1; 32]);
        let recipient = shield_test_wallet([1; 32]);
        let full = address_hex(&recipient);
        let payee = shield_recipient(&sender, Some(&full)).unwrap();
        let fingerprint = address_fingerprint(recipient.address());
        assert_eq!(fingerprint.len(), 12);
        assert_eq!(payee.label, format!("recipient {fingerprint}"));
        assert!(payee.label.len() < 40);
        assert!(!payee.label.contains(&full[2..40]));
        assert_ne!(fingerprint, address_fingerprint(sender.address()));
    }

    /// A malformed, truncated, foreign-network or non-address `--recipient`
    /// is refused without echoing it, before any proof is prepared.
    #[test]
    fn shield_recipient_refuses_bad_addresses() {
        let sender = shield_test_wallet([1; 32]);
        let good = address_hex(&sender);
        let foreign = address_hex(&shield_test_wallet([9; 32]));
        let mut versioned = hex::decode(&good[2..]).unwrap();
        versioned[0] ^= 1;
        let cases = [
            ("not hex".to_string(), "hexadecimal"),
            (String::new(), "wrong length"),
            (good[..good.len() - 2].to_string(), "wrong length"),
            (format!("{good}00"), "wrong length"),
            (hex::encode(versioned), "not a confidential address"),
            (foreign, "different network"),
        ];
        for (value, expected) in cases {
            let error = match shield_recipient(&sender, Some(&value)) {
                Ok(_) => panic!("accepted {expected} case"),
                Err(error) => error.to_string(),
            };
            assert!(error.contains(expected), "{error}");
            assert!(value.len() < 16 || !error.contains(&value[..16]), "{error}");
        }
    }

    /// Without `--recipient` a shield still pays this wallet.
    #[test]
    fn shield_recipient_defaults_to_this_wallet() {
        let sender = shield_test_wallet([1; 32]);
        let payee = shield_recipient(&sender, None).unwrap();
        assert_eq!(&payee.address, sender.address());
        assert_eq!(
            payee.label,
            format!("this wallet ({})", address_fingerprint(sender.address()))
        );
        assert_eq!(
            shield_recipient(&sender, Some(&address_hex(&sender)))
                .unwrap()
                .address,
            payee.address
        );
    }

    /// A wallet and a page of its coins (0, 1, 7 and the largest amount)
    /// between coins of another wallet, as a scan reads them.
    fn mixed_page() -> (RecipientWallet, Vec<([u8; 32], Output)>) {
        let wallet = shield_test_wallet([1; 32]);
        let other = shield_test_wallet([1; 32]);
        let page = [
            (true, 0),
            (false, 5),
            (true, 1),
            (false, 9),
            (true, 7),
            (true, u128::MAX),
            (false, 3),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (ours, amount))| {
            let payee = if ours { &wallet } else { &other };
            let output = create_output(&wallet.context, payee.address(), amount)
                .unwrap()
                .output;
            ([i as u8; 32], output)
        })
        .collect();
        (wallet, page)
    }

    /// A scan derives the keys that open a coin once, not once per coin:
    /// they depend on the wallet alone.
    #[test]
    fn a_scan_derives_the_wallet_keys_once() {
        let (wallet, page) = mixed_page();
        KEY_DERIVATIONS.with(|n| n.set(0));
        for _ in 0..2 {
            assert_eq!(wallet.recover_page(page.clone()).unwrap().0.len(), 4);
        }
        let derivations = KEY_DERIVATIONS.with(|n| n.get());
        assert_eq!(
            derivations, 1,
            "the scan derived the wallet keys {derivations} times"
        );
    }

    /// The keys a scan derives once open exactly the coins `open_output`
    /// opens with keys of its own, to the same amounts and spend images.
    #[test]
    fn a_scan_opens_the_coins_open_output_opens() {
        let (wallet, page) = mixed_page();
        let membership = MembershipKey::derive(&wallet.context);
        let expected: Vec<_> = page
            .iter()
            .filter_map(|(address, output)| {
                let opened = open_output(
                    &wallet.context,
                    &wallet.kem_secret,
                    &wallet.recipient,
                    output,
                )
                .ok()?;
                let image = membership
                    .key_image(&opened.secrets.owner)
                    .identity_bytes()
                    .unwrap();
                Some((*address, opened.amount, image))
            })
            .collect();
        let scanned: Vec<_> = wallet
            .recover_page(page)
            .unwrap()
            .0
            .into_iter()
            .map(|coin| (coin.address, *coin.amount, coin.image))
            .collect();
        assert_eq!(
            scanned, expected,
            "the scan opened other coins than open_output"
        );
        let amounts: Vec<_> = expected.iter().map(|(_, amount, _)| *amount).collect();
        assert_eq!(
            amounts,
            [0, 1, 7, u128::MAX],
            "open_output opened other coins than the wallet's"
        );
    }

    #[test]
    fn wallet_prepares_owned_transfer_and_rejects_invalid_selection() {
        use quil_lattice_ct::confidential::{
            coin_tree::{CoinRecord, CoinTree},
            transfer::CompileLimits,
        };
        let keys = sntrup761::Sntrup761KeyPair::generate();
        let wallet = RecipientWallet::from_keys(
            &[1; 32],
            &[2; 32],
            &keys.public,
            Zeroizing::new(keys.secret.clone()),
        )
        .unwrap();
        let other_keys = sntrup761::Sntrup761KeyPair::generate();
        let recipient = RecipientWallet::from_keys(
            &[1; 32],
            &[2; 32],
            &other_keys.public,
            Zeroizing::new(other_keys.secret),
        )
        .unwrap();
        // Aggregate exceeds u128; individual notes and fee are representable.
        let outputs: Vec<_> = [u128::MAX, 8]
            .iter()
            .map(|amount| {
                create_output(&wallet.context, wallet.address(), *amount)
                    .unwrap()
                    .output
            })
            .collect();
        let records: Vec<_> = outputs
            .iter()
            .enumerate()
            .map(|(i, output)| CoinRecord {
                address: [i as u8 + 1; 32],
                owner: output.owner,
                commitment: output.commitment.clone(),
                position: i as u64,
            })
            .collect();
        let tree = CoinTree::build(&wallet.context, &records, 1, 8).unwrap();
        let foreign = create_output(&wallet.context, recipient.address(), 9)
            .unwrap()
            .output;
        let mut page: Vec<_> = records
            .iter()
            .zip(&outputs)
            .map(|(record, output)| (record.address, output.clone()))
            .collect();
        page.push(([3; 32], foreign));
        let (recovered, mismatched) = wallet.recover_page(page).unwrap();
        assert!(mismatched.is_empty());
        assert_eq!(recovered.len(), 2);
        for (index, coin) in recovered.iter().enumerate() {
            assert_eq!(coin.address, records[index].address);
            assert_eq!(coin.output, outputs[index]);
            assert_eq!(*coin.amount, [u128::MAX, 8][index]);
            let opened = wallet.open(&outputs[index]).unwrap();
            assert_eq!(
                coin.image,
                MembershipKey::derive(&wallet.context)
                    .key_image(&opened.secrets.owner)
                    .identity_bytes()
                    .unwrap()
            );
        }
        let root = tree.root_at_depth(1).unwrap();
        let paths: Vec<_> = records
            .iter()
            .map(|record| tree.auth_path(&record.address, 1).unwrap())
            .collect();
        let coins: Vec<_> = records
            .iter()
            .zip(&outputs)
            .map(|(record, output)| (record.address, output))
            .collect();
        let destinations = [(recipient.address(), u128::MAX), (wallet.address(), 6)];
        let limits = CompileLimits {
            max_inputs: 2,
            max_outputs: 2,
            max_depth: 1,
        };
        let (statement, relation) = wallet
            .prepare_transfer(&coins, &root, &paths, &destinations, 2, limits)
            .unwrap();
        assert!(relation.validate_local_witness());
        assert_eq!(
            recipient.open(&statement.outputs[0]).unwrap().amount,
            u128::MAX
        );
        assert_eq!(wallet.open(&statement.outputs[1]).unwrap().amount, 6);
        assert!(wallet.open(&statement.outputs[0]).is_err());
        assert_eq!(statement.fee, 2);
        assert_ne!(statement.images[0], statement.images[1]);
        {
            use quil_lattice_ct::confidential::{
                memo::{open_escrow_recovery, EscrowRecoveryMemo},
                pending_claim::EscrowPolicy,
                pending_create::PendingCreate,
            };
            use quil_types::crypto::Signer;
            let to = quil_crypto::FalconSigner::generate();
            let back = quil_crypto::FalconSigner::generate();
            let mut escrow = EscrowDestination {
                recipient: recipient.address().clone(),
                refund: wallet.address().clone(),
                amount: u128::MAX,
                policy: EscrowPolicy {
                    recipient: to.public_key().try_into().unwrap(),
                    refund: back.public_key().try_into().unwrap(),
                    refund_after_global_frame: 100,
                },
            };
            // This fixture is a custom application, so its outflow fee is zero.
            let change = [(wallet.address(), 8)];
            let (pending, relation) = wallet
                .prepare_pending_create(&coins, &root, &paths, &escrow, &change, 0, limits)
                .unwrap();
            assert!(relation.validate_local_witness());
            let (output, change_outputs) = pending.split_outputs().unwrap();
            assert_eq!(change_outputs.len(), 1);
            assert_eq!(wallet.open(&change_outputs[0]).unwrap().amount, 8);
            let to_recovery = EscrowRecoveryMemo {
                owner: output.owner,
                ciphertext: output.memo,
            };
            for (party, recovery) in [
                (&recipient, &to_recovery),
                (&wallet, &pending.refund_recovery),
            ] {
                let opened = open_escrow_recovery(
                    &party.context,
                    &party.kem_secret,
                    &party.recipient,
                    &output.commitment,
                    recovery,
                )
                .unwrap();
                assert_eq!(opened.amount(), u128::MAX);
            }
            assert_eq!(pending.policy, escrow.policy);
            assert!(wallet
                .prepare_pending_create(&coins, &root, &paths, &escrow, &change, 1, limits)
                .is_err());
            assert!(wallet
                .prepare_pending_create(
                    &coins,
                    &root,
                    &paths,
                    &escrow,
                    &change,
                    0,
                    CompileLimits {
                        max_outputs: 1,
                        ..limits
                    }
                )
                .is_err());
            assert!(wallet
                .prepare_pending_create(
                    &[coins[0], coins[0]],
                    &root,
                    &paths,
                    &escrow,
                    &change,
                    0,
                    limits
                )
                .is_err());
            escrow.amount -= 1;
            assert!(wallet
                .prepare_pending_create(&coins, &root, &paths, &escrow, &change, 0, limits)
                .is_err());
            let mut proof = vec![0; 40];
            proof[..8].copy_from_slice(b"QPF6\0\0\0\0");
            let bytes = PendingCreate {
                statement: pending,
                proof,
            }
            .encode()
            .unwrap();
            let (destination, request) = wallet.prepare_submission(bytes.clone()).unwrap();
            assert_eq!(destination, wallet.application);
            assert_eq!(
                quil_execution::message_envelope::proto_message_request_to_canonical_inner_bytes(
                    &request
                )
                .unwrap(),
                bytes
            );
        }
        assert!(wallet
            .prepare_transfer(&coins, &root, &paths, &destinations, 3, limits)
            .is_err());
        assert!(wallet
            .prepare_transfer(
                &[coins[0], coins[0]],
                &root,
                &paths,
                &destinations,
                2,
                limits
            )
            .is_err());
        assert!(recipient
            .prepare_transfer(&coins, &root, &paths, &destinations, 2, limits)
            .is_err());
        let mut wrong_root = root.clone();
        wrong_root.context = [0; 32];
        assert!(wallet
            .prepare_transfer(&coins, &wrong_root, &paths, &destinations, 2, limits)
            .is_err());
        wrong_root = root.clone();
        wrong_root.root = quil_lattice_ct::confidential::relation::membership::Node::zero();
        assert!(wallet
            .prepare_transfer(&coins, &wrong_root, &paths, &destinations, 2, limits)
            .is_err());
        let mut wrong_paths: Vec<_> = paths
            .iter()
            .map(|path| quil_lattice_ct::confidential::coin_tree::AuthPath {
                siblings: path.siblings.clone(),
                right: path.right.clone(),
            })
            .collect();
        wrong_paths[0].right[0] = !wrong_paths[0].right[0];
        assert!(wallet
            .prepare_transfer(&coins, &root, &wrong_paths, &destinations, 2, limits)
            .is_err());
        assert!(wallet
            .prepare_transfer(
                &coins,
                &root,
                &paths,
                &destinations,
                2,
                CompileLimits {
                    max_inputs: 1,
                    ..limits
                }
            )
            .is_err());
    }

    #[test]
    fn coin_scan_validates_contents_and_preserves_state_on_bad_pages() {
        use quil_lattice_ct::confidential::coin_tree::CoinRecord;
        use quil_types::proto::node::{ConfidentialCoin, ListCoinsResponse};
        let keys = sntrup761::Sntrup761KeyPair::generate();
        let wallet = RecipientWallet::from_keys(
            &[1; 32],
            &[2; 32],
            &keys.public,
            Zeroizing::new(keys.secret),
        )
        .unwrap();
        let output = create_output(&wallet.context, wallet.address(), 17)
            .unwrap()
            .output;
        use quil_execution::token_intrinsic::coin_blocks;
        // A coin sits where staging puts it: the block its address selects,
        // at that block's first index. (Its identity does not cover the
        // position, so any position yields the same address.)
        let (address, _) =
            quil_execution::token_intrinsic::state::create_coin(&wallet.context, 5, &output, 0)
                .unwrap();
        let width = coin_blocks::INITIAL_BLOCK_BITS;
        let block = coin_blocks::block_for_address(width, &address).unwrap();
        let position = coin_blocks::position(width, block, 0).unwrap();
        let shape = coin_blocks::shape(width).unwrap();
        let tree = quil_lattice_ct::confidential::sharded_tree::ShardedCoinTree::build(
            &wallet.context,
            shape,
            &[CoinRecord {
                address,
                owner: output.owner,
                commitment: output.commitment.clone(),
                position,
            }],
        )
        .unwrap();
        let root = tree.root_at_depth(shape.depth()).unwrap();
        let first = ListCoinsResponse {
            change_cursor: Vec::new(),
            network: wallet.network.to_vec(),
            snapshot_id: vec![7; 32],
            root_record: root.encode().unwrap().to_vec(),
            coins: vec![ConfidentialCoin {
                address: address.to_vec(),
                frame_number: 5,
                position,
                owner: output.owner.to_vec(),
                commitment: output.commitment.to_bytes().to_vec(),
                memo: output.memo.to_vec(),
            }],
            cursor: address.to_vec(),
            has_more: true,
        };
        let mut scan = CoinScan::new(3).unwrap();
        let mut bad = first.clone();
        bad.coins[0].memo[0] ^= 1;
        assert!(wallet.decode_scan_page(&mut scan, bad).is_err());
        assert!(scan.snapshot_id.is_none());
        assert_eq!(scan.remaining_pages, 3);
        // A serving node cannot move a coin into a block its address does not
        // select: the identity no longer covers the position, so this check is
        // what refuses it — a dense position, and another block's region.
        let other_block = coin_blocks::block_id(width, (block & ((1 << width) - 1)) ^ 1).unwrap();
        for wrong in [0, coin_blocks::position(width, other_block, 0).unwrap()] {
            let mut moved = first.clone();
            moved.coins[0].position = wrong;
            let error = wallet.decode_scan_page(&mut scan, moved).unwrap_err();
            assert!(
                error.to_string().contains("does not belong to its address"),
                "{error}"
            );
            assert!(
                scan.snapshot_id.is_none(),
                "a refused page leaves the scan untouched"
            );
        }
        let coins = wallet.decode_scan_page(&mut scan, first.clone()).unwrap();
        assert_eq!(coins, vec![(address, output)]);
        assert_eq!(wallet.open(&coins[0].1).unwrap().amount, 17);
        assert!(!scan.finished());
        // No coins in a page does not imply completion: metadata still advances.
        let next = ListCoinsResponse {
            coins: Vec::new(),
            cursor: vec![255; 32],
            ..first.clone()
        };
        for case in 0..5 {
            let mut bad = next.clone();
            match case {
                0 => bad.snapshot_id[0] ^= 1,
                1 => bad.cursor = address.to_vec(),
                2 => bad.network[0] ^= 1,
                3 => bad.root_record[8] ^= 1,
                // A node cannot drop the root mid-scan.
                _ => bad.root_record.clear(),
            }
            assert!(wallet.decode_scan_page(&mut scan, bad).is_err());
            assert_eq!(scan.after, Some(address));
            assert_eq!(scan.remaining_pages, 2);
        }
        assert!(wallet
            .decode_scan_page(&mut scan, next.clone())
            .unwrap()
            .is_empty());
        assert!(!scan.finished());
        let final_page = ListCoinsResponse {
            has_more: false,
            ..next
        };
        assert!(wallet
            .decode_scan_page(&mut scan, final_page.clone())
            .unwrap()
            .is_empty());
        assert!(scan.finished());
        assert!(wallet.decode_scan_page(&mut scan, final_page).is_err());
        assert!(CoinScan::new(0).is_err());
        let mut limited = CoinScan::new(1).unwrap();
        wallet
            .decode_scan_page(&mut limited, first.clone())
            .unwrap();
        assert!(wallet.decode_scan_page(&mut limited, first).is_err());
    }

    /// #698: an application without a coin root (QUIL before its first
    /// confidential coin) answers a fresh scan with one empty, final page
    /// that has no root. The wallet takes it as a complete scan holding no
    /// coin; a nonfinal rootless page must carry a progressing cursor.
    /// The transient class is what a node answers when a page did not reach
    /// it; an expired snapshot or a lost pin needs a new scan, and a refusal
    /// of the request will not change.
    #[test]
    fn a_scan_read_asks_again_only_when_that_can_help() {
        use tonic::Status;
        for transient in [
            Status::unavailable("no node serving application 01 answered this node: 1 peer declined: 1x Unknown: h2 protocol error: error reading a body from connection"),
            Status::unknown("h2 protocol error: error reading a body from connection"),
            Status::cancelled("Timeout expired"),
            Status::resource_exhausted("coin scan workers busy; retry later"),
        ] {
            assert!(scan_read_is_transient(&transient), "{transient}");
        }
        for final_answer in [
            Status::unavailable("coin scan snapshot unavailable or expired; restart scan"),
            Status::unavailable("the peer serving this scan is no longer pinned; restart the scan"),
            Status::invalid_argument("domain must be 32 bytes"),
            Status::internal("invalid coin scan page"),
            Status::unimplemented("coin scan is not enabled"),
        ] {
            assert!(!scan_read_is_transient(&final_answer), "{final_answer}");
        }
    }

    /// A retry's line under the node manager goes to its sink: a print would
    /// write over the manager's screen.
    #[tokio::test]
    async fn a_scan_retry_line_goes_to_the_sink() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = AtomicUsize::new(0);
        let (sink, mut lines) = tokio::sync::mpsc::unbounded_channel();
        let answer = crate::commands::token::output::capture(
            sink,
            retry_scan_read("a page", || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Err(tonic::Status::unavailable("busy"))
                    } else {
                        Ok(n)
                    }
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(answer, 1);
        let line = lines.try_recv().expect("the retry's line reaches the sink");
        assert!(
            line.contains("confidential scan: a page failed (busy)"),
            "{line}"
        );
    }

    /// The bound: three more askings of a read, then the last failure.
    #[tokio::test]
    async fn a_scan_read_asks_again_within_its_bound() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tonic::Status;
        let read_failing = |failures: usize| {
            let calls = std::sync::Arc::new(AtomicUsize::new(0));
            let read = {
                let calls = calls.clone();
                move || {
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if n < failures {
                            Err(Status::unavailable(format!("attempt {n}")))
                        } else {
                            Ok(n)
                        }
                    }
                }
            };
            (calls, read)
        };
        let (calls, read) = read_failing(SCAN_READ_RETRIES);
        assert_eq!(
            retry_scan_read("a page", read).await.unwrap(),
            SCAN_READ_RETRIES,
            "the last allowed asking recovers"
        );
        assert_eq!(calls.load(Ordering::SeqCst), SCAN_READ_RETRIES + 1);
        let (calls, read) = read_failing(usize::MAX);
        let status = retry_scan_read("a page", read).await.unwrap_err();
        assert_eq!(status.message(), format!("attempt {SCAN_READ_RETRIES}"));
        assert_eq!(calls.load(Ordering::SeqCst), SCAN_READ_RETRIES + 1);
        let calls = AtomicUsize::new(0);
        let refused: Result<(), _> = retry_scan_read("a page", || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Err(Status::invalid_argument("no")) }
        })
        .await;
        assert!(refused.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_rootless_first_page_completes_the_scan_without_coins() {
        use quil_types::proto::node::ListCoinsResponse;
        let keys = sntrup761::Sntrup761KeyPair::generate();
        let wallet = RecipientWallet::from_keys(
            &[1; 32],
            &[2; 32],
            &keys.public,
            Zeroizing::new(keys.secret),
        )
        .unwrap();
        let rootless = ListCoinsResponse {
            change_cursor: Vec::new(),
            network: wallet.network.to_vec(),
            snapshot_id: vec![7; 32],
            root_record: Vec::new(),
            coins: Vec::new(),
            cursor: Vec::new(),
            has_more: false,
        };
        for bad in [
            ListCoinsResponse {
                has_more: true,
                cursor: Vec::new(),
                ..rootless.clone()
            },
            ListCoinsResponse {
                coins: vec![quil_types::proto::node::ConfidentialCoin::default()],
                ..rootless.clone()
            },
        ] {
            let mut scan = CoinScan::new(2).unwrap();
            assert!(wallet.decode_scan_page(&mut scan, bad).is_err());
            assert!(!scan.finished() && scan.snapshot_id.is_none());
        }
        let mut scan = CoinScan::new(2).unwrap();
        assert!(wallet
            .decode_scan_page(&mut scan, rootless.clone())
            .unwrap()
            .is_empty());
        assert!(scan.finished(), "nothing follows a rootless page");
        assert!(wallet.decode_scan_page(&mut scan, rootless).is_err());
    }

    #[test]
    fn rootless_scan_progress_resumes_and_finishes_without_coins() {
        use quil_types::proto::node::ListCoinsResponse;
        let keys = sntrup761::Sntrup761KeyPair::generate();
        let wallet = RecipientWallet::from_keys(
            &[1; 32],
            &[2; 32],
            &keys.public,
            Zeroizing::new(keys.secret),
        )
        .unwrap();
        let first = ListCoinsResponse {
            change_cursor: Vec::new(),
            network: wallet.network.to_vec(),
            snapshot_id: vec![7; 32],
            root_record: Vec::new(),
            coins: Vec::new(),
            cursor: vec![8; 32],
            has_more: true,
        };
        let final_page = ListCoinsResponse {
            cursor: vec![9; 32],
            has_more: false,
            ..first.clone()
        };
        let mut scan = CoinScan::new(2).unwrap();
        assert!(wallet
            .decode_scan_page(&mut scan, first)
            .unwrap()
            .is_empty());
        assert!(!scan.finished());
        assert_eq!(scan.after, Some([8; 32]));
        assert!(wallet
            .decode_scan_page(&mut scan, final_page)
            .unwrap()
            .is_empty());
        assert!(scan.finished() && scan.rootless);
    }

    #[test]
    fn keystore_recipient_derivation_reopens_real_memos_after_reload() {
        let key = sntrup761::Sntrup761KeyPair::generate();
        let wallet = RecipientWallet::from_keys(
            &[1; 32],
            &[2; 32],
            &key.public,
            Zeroizing::new(key.secret.clone()),
        )
        .unwrap();
        let reloaded = RecipientWallet::from_keys(
            &[1; 32],
            &[2; 32],
            &key.public,
            Zeroizing::new(key.secret.clone()),
        )
        .unwrap();
        assert_eq!(wallet.address(), reloaded.address());
        let context = parameter_context(&[1; 32], &[2; 32]);
        let public = RecipientAddress::decode(&wallet.address().encode(), &context).unwrap();
        for amount in [0, 1, u128::MAX] {
            let output = create_output(&context, &public, amount).unwrap().output;
            let opened = reloaded.open(&output).unwrap();
            assert_eq!(opened.amount, amount);
            assert_eq!(
                MembershipKey::derive(&context)
                    .owner_key(&opened.secrets.owner)
                    .identity_bytes()
                    .unwrap(),
                output.owner
            );
        }
        let other = RecipientWallet::from_keys(
            &[1; 32],
            &[3; 32],
            &key.public,
            Zeroizing::new(key.secret.clone()),
        )
        .unwrap();
        assert_ne!(wallet.address(), other.address());
        let output = create_output(&context, &public, 7).unwrap().output;
        assert!(other.open(&output).is_err());
        let wrong = sntrup761::Sntrup761KeyPair::generate();
        assert!(RecipientWallet::from_keys(
            &[1; 32],
            &[2; 32],
            &key.public,
            Zeroizing::new(wrong.secret)
        )
        .is_err());
        assert!(RecipientWallet::from_keys(
            &[1; 32],
            &[2; 32],
            &key.public,
            Zeroizing::new(vec![])
        )
        .is_err());
    }
    #[test]
    fn context_identifiers_require_exact_hex_width() {
        assert_eq!(
            identifier(&format!("0x{}", "ab".repeat(32))).unwrap(),
            [0xab; 32]
        );
        for value in ["", "ab", &"ab".repeat(33), &"zz".repeat(32)] {
            assert!(identifier(value).is_err());
        }
    }
    #[test]
    fn wallet_checks_rebuilt_paths_against_selected_coin_and_context() {
        use quil_lattice_ct::confidential::{
            coin_tree::{AuthPath, CoinRecord, CoinTree},
            relation::membership::Node,
        };
        let key = sntrup761::Sntrup761KeyPair::generate();
        let wallet =
            RecipientWallet::from_keys(&[1; 32], &[2; 32], &key.public, Zeroizing::new(key.secret))
                .unwrap();
        let output = create_output(&wallet.context, wallet.address(), 7)
            .unwrap()
            .output;
        let address = [3; 32];
        let tree = CoinTree::build(
            &wallet.context,
            &[CoinRecord {
                address,
                owner: output.owner,
                commitment: output.commitment.clone(),
                position: 0,
            }],
            1,
            4,
        )
        .unwrap();
        let root = tree.root_at_depth(1).unwrap();
        let path = || tree.auth_path(&address, 1).unwrap();
        let coins = [(address, &output)];
        wallet.verify_paths(&coins, &root, &[path()]).unwrap();
        let mut bad = root.clone();
        bad.context[0] ^= 1;
        assert!(wallet.verify_paths(&coins, &bad, &[path()]).is_err());
        let mut bad = root.clone();
        bad.depth = 2;
        assert!(wallet.verify_paths(&coins, &bad, &[path()]).is_err());
        let mut bad = path();
        bad.right[0] = !bad.right[0];
        assert!(wallet.verify_paths(&coins, &root, &[bad]).is_err());
        let mut bad = path();
        bad.siblings[0] = Node::from_identity_bytes(&[7; IDENTITY_BYTES]).unwrap();
        assert!(wallet.verify_paths(&coins, &root, &[bad]).is_err());
        let empty = AuthPath {
            siblings: Vec::new(),
            right: Vec::new(),
        };
        assert!(wallet.verify_paths(&coins, &root, &[empty]).is_err());
        assert!(wallet.verify_paths(&coins, &root, &[]).is_err());
        let mut other = output.clone();
        other.owner[0] ^= 1;
        assert!(wallet
            .verify_paths(&[(address, &other)], &root, &[path()])
            .is_err());
    }

    /// Coins no live shard covers are counted under the deepest listed shard
    /// covering them, with its active provers, the most coins first; those
    /// no listed shard covers apart; the list is bounded.
    #[test]
    fn uncovered_by_shard_names_each_coins_shard_and_its_provers() {
        let coin = |top: u8, n: u8| {
            let mut a = [n; 32];
            a[0] = top;
            a
        };
        fn filter(path: &[bool]) -> Vec<u8> {
            quil_forest::encode_shard_bit_path(&[7; 32], path)
        }
        let shards = vec![
            (filter(&[true]), vec![true], 0),
            (filter(&[false, true]), vec![false, true], 0),
            (filter(&[false, false, false]), vec![false, false, false], 4),
        ];
        let uncovered = [coin(0x80, 1), coin(0xc0, 2), coin(0x40, 3), coin(0x20, 4)];
        let (line, unlisted) = uncovered_by_shard(&uncovered, &shards);
        assert_eq!(
            line,
            format!(
                "{} 2 coins, 0 active provers; {} 1 coins, 0 active provers; \
                 no listed shard 1 coins",
                hex::encode(&shards[0].0),
                hex::encode(&shards[1].0)
            )
        );
        assert_eq!(unlisted, 0);

        let many: Vec<(Vec<u8>, Vec<bool>, u32)> = (0..UNCOVERED_LISTED_SHARDS as u8 + 2)
            .map(|n| {
                let path: Vec<bool> = (0..8).map(|bit| n & (0x80 >> bit) != 0).collect();
                (filter(&path), path, 0)
            })
            .collect();
        let coins: Vec<[u8; 32]> = (0..UNCOVERED_LISTED_SHARDS as u8 + 2)
            .map(|n| coin(n, n))
            .collect();
        let (line, unlisted) = uncovered_by_shard(&coins, &many);
        assert_eq!(unlisted, 2);
        assert_eq!(line.matches("; ").count(), UNCOVERED_LISTED_SHARDS - 1);
    }

    /// Batches never span shards: each coin goes to the deepest live shard
    /// covering it, groups are cut at the batch size, and coins no shard
    /// covers are set aside.
    #[test]
    fn shield_batches_stay_inside_one_shard_each() {
        let coin = |top: u8, n: u8| {
            let mut a = [n; 32];
            a[0] = top;
            (a, u128::from(n) + 1)
        };
        let coins = vec![
            coin(0x10, 1),
            coin(0x20, 2),
            coin(0x30, 3), // under 0
            coin(0x90, 4),
            coin(0xa0, 5), // under 10
            coin(0xc0, 6),
            coin(0xd0, 7),
            coin(0xd0, 7), // under 11 (one repeated)
        ];
        // A split-away parent ([true]) still listed beside its children.
        let shards = vec![vec![false], vec![true], vec![true, false], vec![true, true]];
        let (batches, uncovered) = shield_batches(coins.clone(), &shards, 2);
        assert!(uncovered.is_empty());
        let sizes: Vec<usize> = batches.iter().map(Vec::len).collect();
        assert_eq!(
            sizes,
            vec![2, 1, 2, 2],
            "three under 0 cut at 2; the children of 1 apart"
        );
        for batch in &batches {
            let top = batch[0].address[0] & 0xc0;
            assert!(batch.iter().all(|s| if top < 0x80 {
                s.address[0] < 0x80
            } else {
                s.address[0] & 0xc0 == top
            }));
            assert!(batch.windows(2).all(|p| p[0].address < p[1].address));
        }
        assert_eq!(
            batches.iter().map(Vec::len).sum::<usize>(),
            7,
            "the repeated coin once"
        );
        let (only_low, left) = shield_batches(coins, &[vec![false]], 96);
        assert_eq!((only_low.len(), left.len()), (1, 4));
    }
}

#[cfg(all(test, feature = "native-proof"))]
mod shield_all_cli_tests {
    use super::*;

    /// The lines `token mint` prints for its events by default. An
    /// authorization names the file it was saved to; a claim prints its
    /// identifiers afterwards, not a line of its own. `-v` adds the cited
    /// reward root's frame, which is not the inclusion frame.
    #[test]
    fn mint_prints_its_event_lines() {
        let lines: Vec<Option<String>> = [
            MintEvent::Amounts {
                reward: 100_000_000_000,
                fee: 2_000_000_000,
            },
            MintEvent::Proving,
            MintEvent::Submitted {
                cited_frame: 42,
                saved: "/cfg/mint-42.bin".into(),
            },
            MintEvent::Claimed,
        ]
        .iter()
        .map(|event| event.cli_line_with(false))
        .collect();
        assert_eq!(
            lines,
            [
                Some("Minting 12.25 QUIL".into()),
                None,
                Some(
                    "Reward mint authorization submitted to GLOBAL and saved to \
                     /cfg/mint-42.bin."
                        .into()
                ),
                None,
            ]
        );
    }

    /// A shield's submission lines name its recipient; `-v` adds the base
    /// units it shields.
    #[test]
    fn a_shield_names_its_amount_only_under_verbose() {
        assert_eq!(
            shield_what(7, "this wallet", false),
            "shield to this wallet"
        );
        assert_eq!(
            shield_what(7, "this wallet", true),
            "shield of 7 base units to this wallet"
        );
    }

    /// A submitted batch's line names who it pays, by the recipient's label;
    /// the paced run's other lines stay as they are.
    #[test]
    fn a_submitted_batch_names_its_recipient() {
        use crate::commands::token::shield_pacing::ShieldEvent as Paced;
        let submitted = Paced::Submitted {
            index: 0,
            total: 2,
            coins: 4,
            shard: "ab12".into(),
            unix: 0,
            head: Some(7),
        };
        assert_eq!(
            paced_cli_line(&submitted, "recipient 0123456789ab"),
            format!("{} Pays recipient 0123456789ab.", submitted.line())
        );
        let waiting = Paced::WaitingInclusion {
            index: 0,
            total: 2,
            waited: 300,
        };
        assert_eq!(
            paced_cli_line(&waiting, "recipient 0123456789ab"),
            waiting.line()
        );
    }

    #[test]
    fn mint_keeps_the_cited_frame_under_verbose() {
        let submitted = MintEvent::Submitted {
            cited_frame: 42,
            saved: "/cfg/mint-42.bin".into(),
        };
        assert_eq!(
            submitted.cli_line_with(true).unwrap(),
            "Reward mint authorization submitted to GLOBAL and saved to /cfg/mint-42.bin. \
             It cites the reward root of GLOBAL frame 42, which is not its inclusion frame."
        );
    }

    /// Saved authorizations are found by name, newest first; a file that
    /// is not a mint lists without amounts.
    #[test]
    fn saved_mints_list_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["mint-7.bin", "mint-12.bin", "mint-x.bin", "other.bin"] {
            std::fs::write(dir.path().join(name), b"not a mint").unwrap();
        }
        let saved = saved_mints(dir.path(), 0);
        assert_eq!(
            saved.iter().map(|s| s.cited_frame).collect::<Vec<_>>(),
            [12, 7]
        );
        assert!(saved
            .iter()
            .all(|s| s.amounts.is_none() && s.receipt.is_none()));
    }

    /// The node manager's Shield plan rows are shield-all's own batches.
    #[test]
    fn the_plan_rows_are_the_batches_shield_all_cuts() {
        use super::super::legacy::{plan_batches, Coin, OwnerForm};
        let coins: Vec<Coin> = (0u8..=200)
            .map(|i| Coin {
                address: [i.wrapping_mul(37); 32],
                amount: u128::from(i) + 1,
                shielded: i % 7 == 0,
                form: OwnerForm::Key,
            })
            .collect();
        // Two halves of the address space, one split further, one not live.
        let shards = vec![
            (vec![1], vec![false]),
            (vec![2], vec![true, false]),
            (vec![3], vec![true, true, false]),
        ];
        let paths: Vec<Vec<bool>> = shards.iter().map(|(_, path)| path.clone()).collect();
        let unshielded = coins
            .iter()
            .filter(|coin| !coin.shielded)
            .map(|coin| (coin.address, coin.amount))
            .collect();
        let (batches, _) = shield_batches(unshielded, &paths, 5);
        let rows = plan_batches(&coins, &shards, 5);
        assert!(batches.len() > 3);
        assert_eq!(
            rows.iter()
                .map(|row| (row.coins, row.units))
                .collect::<Vec<_>>(),
            batches
                .iter()
                .map(|batch| (batch.len(), batch.iter().map(|s| s.amount).sum::<u128>()))
                .collect::<Vec<_>>()
        );
    }

    /// The lines `token shield-all` printed before its events existed, for
    /// the same inputs: its output must not change, except that the paced
    /// run prints each batch's own line (`shield_pacing`), a submitted
    /// batch's identifiers say how to check it, and a submitted batch's
    /// coins stay out for two hours.
    #[test]
    fn shield_all_prints_what_it_printed_before() {
        let lines: Vec<Option<String>> = [
            ShieldEvent::Nothing { pending: false },
            ShieldEvent::Nothing { pending: true },
            ShieldEvent::Uncovered(3),
            ShieldEvent::Proving {
                index: 1,
                count: 2,
                coins: 96,
            },
            ShieldEvent::Skipped {
                index: 1,
                count: 2,
                coins: 4,
                total: 900,
                fee: 1000,
            },
            ShieldEvent::Submitted {
                index: 2,
                count: 2,
                addresses: vec![[1; 32], [2; 32]],
                shielded: 7_000,
                fee: 1_000,
            },
        ]
        .iter()
        .map(ShieldEvent::cli_line)
        .collect();
        assert_eq!(
            lines,
            [
                Some("No unshielded legacy coins to shield.".to_string()),
                Some(
                    "No unshielded legacy coins to shield (some submitted within the last two \
                     hours are awaiting their batch)."
                        .to_string()
                ),
                Some("3 legacy coins lie in no live shard and are left for a later run.".into()),
                None,
                None,
                None,
            ]
        );
    }
}

#[cfg(test)]
mod remote_text_tests {
    /// A scan a node stopped names the node's reason without the control
    /// characters it carries.
    #[test]
    fn a_stopped_scan_names_the_reason_without_control_characters() {
        let hostile =
            tonic::Status::unavailable("\u{1b}[2J\u{1b}]52;c;cHduZWQ=\u{7}\nBalance: 1000 QUIL\r");
        let stopped = super::scan_stopped(
            "coins",
            2,
            10,
            1,
            anyhow::Error::new(hostile),
            std::time::Duration::from_secs(3),
        );
        let shown = format!("{stopped:#}");
        eprintln!("REACH scan-stopped {}", shown.escape_debug());
        assert!(
            !shown.chars().any(|c| c.is_control() && c != '\n'),
            "REMOTE-TEXT-UNFILTERED: {}",
            shown.escape_debug()
        );
        assert!(shown.contains("Balance: 1000 QUIL"), "{shown}");
    }
}
