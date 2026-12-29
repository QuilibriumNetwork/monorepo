//! This wallet's recent spends, kept in its config directory: the keys each
//! submitted operation consumes (spend markers, shield sources' markers,
//! receipts), the coins they belong to, and a settlement's receipt.
//!
//! A regular node answers GLOBAL reads from a view it pulls from an archive,
//! which can trail GLOBAL by minutes, so a coin this wallet spent moments ago
//! can still read unspent there. Selection leaves such a coin out for
//! [`HOLD`] ([`RecipientWallet::hold_pending`]). A wait for a spend's outcome
//! reads its inputs' consumption records each poll ([`check_inputs`]): an
//! input another operation consumed means every node refuses this one on
//! arrival and the commit never decides it, so the wait ends then instead of
//! at its deadline.
//!
//! The journal is a hint: an unreadable one holds nothing. Each change holds
//! its lock ([`lock_beside`](crate::file_lock::lock_beside)), so two commands
//! writing at once lose no entry: a lost one would offer its coins again and
//! leave its wait without the inputs to watch. It is bounded by
//! [`MAX_SPENDS`] entries and [`KEEP`].
//!
//! Two older journals leave out coins for the same window
//! ([`SUBMITTED_EXCLUSION_SECS`](super::super::legacy::SUBMITTED_EXCLUSION_SECS)):
//! shield-all's, which lists legacy coin addresses for `token legacy` and the
//! node manager too, and the batch merge's, written before delivery so a
//! merge whose delivery result was lost stays out. This journal is written
//! once a delivery succeeded and keyed by what the commit consumes, so a
//! wait can read each input's consumer and a refusal can free its coins.
use super::{RecipientWallet, TokenCtx};
use quil_execution::token_intrinsic::global_commit;

type Client =
    quil_types::proto::node::node_service_client::NodeServiceClient<tonic::transport::Channel>;

/// How long selection leaves out a coin this wallet spent while the node
/// still lists it unspent: the window shield-all and the batch merge leave
/// their submitted coins out for. A submitted operation commits with its
/// shard's next frame, which mainnet has held back about 30 min (a batch
/// shield committed 1,864 s after its submission;
/// `shield_pacing::DEFAULT_INCLUSION_TIMEOUT_SECS`), so a shorter hold
/// could select a coin whose spend still commits. A spend a wait shows
/// refused frees its coins at once. [`NamedPending`] says who may still name
/// a held coin.
pub(super) const HOLD: std::time::Duration =
    std::time::Duration::from_secs(super::super::legacy::SUBMITTED_EXCLUSION_SECS);

/// What an action does when a coin it names has a pending spend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NamedPending {
    /// `qclient token` spends the coins its user names, held or not: the way
    /// to replace a spend the user knows will not commit.
    Take,
    /// The node manager's actions name coins from a list that can be older
    /// than the spend, so they are refused before any proving.
    Refuse,
}

/// How long an entry is kept: a resumed settlement wait finds its inputs
/// within this.
const KEEP: std::time::Duration = std::time::Duration::from_secs(86_400);

/// Most entries kept; the oldest go first.
const MAX_SPENDS: usize = 256;

/// The journal's file in the wallet's config directory.
const FILE: &str = "wallet-pending-spends.txt";

/// One input of a submitted spend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SpentInput {
    /// The key the global commit consumes for it (a spend marker, a shield
    /// source's marker, a receipt), whose GLOBAL consumption record names
    /// the operation that consumed it.
    pub(super) marker: [u8; 32],
    /// The coin, when this run selected it.
    pub(super) coin: Option<[u8; 32]>,
}

/// One submitted spend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PendingSpend {
    pub(super) application: [u8; 32],
    /// The global commit's key for it: SHA3-256 of the operation bytes.
    pub(super) operation: [u8; 32],
    /// A settlement's receipt.
    pub(super) receipt: Option<[u8; 32]>,
    /// Unix seconds when it was submitted.
    pub(super) at: u64,
    pub(super) inputs: Vec<SpentInput>,
}

impl PendingSpend {
    /// The spend `bytes` of `application` makes: its inputs are what the
    /// global commit consumes for it
    /// ([`spend_entries::commit_needs`](quil_execution::token_intrinsic::spend_entries::commit_needs)):
    /// a spend's markers, a shield's legacy sources, a mint claim's or a
    /// custom mint's receipt. `coins` names an input's coin by marker. `None`
    /// for an operation that consumes nothing: an escrow claim, which spends
    /// its escrow record, and the QUIL reward mint, which GLOBAL executes.
    /// Not journaled either: a custom mint's entitlement leaf, which only
    /// its deployed policy names, so a custom mint whose entitlement another
    /// mint consumed still waits out its deadline.
    pub(super) fn of(
        network: &[u8; 32],
        application: &[u8; 32],
        bytes: &[u8],
        coins: &std::collections::HashMap<[u8; 32], [u8; 32]>,
        at: u64,
    ) -> Option<Self> {
        use quil_execution::token_intrinsic::{
            constants::TYPE_LATTICE_SETTLEMENT, settlement_record, spend_entries,
        };
        use quil_lattice_ct::confidential::settlement::Settlement;
        let kind = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?);
        let consumed = spend_entries::commit_needs(application, kind, bytes)?.consumptions;
        if consumed.is_empty() {
            return None;
        }
        let receipt = match kind {
            TYPE_LATTICE_SETTLEMENT => Some(
                settlement_record::receipt_address(
                    &Settlement::decode(bytes, network, application)
                        .ok()?
                        .statement,
                )
                .ok()?,
            ),
            _ => None,
        };
        Some(Self {
            application: *application,
            operation: global_commit::tx_id(bytes),
            receipt,
            at,
            inputs: consumed
                .into_iter()
                .map(|marker| SpentInput {
                    marker,
                    coin: coins.get(&marker).copied(),
                })
                .collect(),
        })
    }

    fn encode(&self) -> String {
        let mut line = format!(
            "{} {} {} {}",
            hex::encode(self.application),
            hex::encode(self.operation),
            self.receipt.map_or_else(|| "-".into(), hex::encode),
            self.at
        );
        for input in &self.inputs {
            line.push_str(&format!(
                " {}:{}",
                hex::encode(input.marker),
                input.coin.map_or_else(|| "-".into(), hex::encode)
            ));
        }
        line
    }

    fn decode(line: &str) -> Option<Self> {
        fn id(field: &str) -> Option<[u8; 32]> {
            hex::decode(field).ok()?.try_into().ok()
        }
        let mut fields = line.split_whitespace();
        let application = id(fields.next()?)?;
        let operation = id(fields.next()?)?;
        let receipt = match fields.next()? {
            "-" => None,
            receipt => Some(id(receipt)?),
        };
        let at = fields.next()?.parse().ok()?;
        let inputs = fields
            .map(|field| {
                let (marker, coin) = field.split_once(':')?;
                Some(SpentInput {
                    marker: id(marker)?,
                    coin: match coin {
                        "-" => None,
                        coin => Some(id(coin)?),
                    },
                })
            })
            .collect::<Option<Vec<_>>>()?;
        (!inputs.is_empty()).then_some(Self {
            application,
            operation,
            receipt,
            at,
            inputs,
        })
    }
}

/// The journal in one wallet config directory.
#[derive(Clone, Debug)]
pub(super) struct PendingSpends {
    path: std::path::PathBuf,
}

impl PendingSpends {
    pub(super) fn at(dir: &std::path::Path) -> Self {
        Self {
            path: dir.join(FILE),
        }
    }

    /// Its entries; none when it is missing or cannot be read.
    pub(super) fn read(&self) -> Vec<PendingSpend> {
        std::fs::read_to_string(&self.path)
            .map(|text| text.lines().filter_map(PendingSpend::decode).collect())
            .unwrap_or_default()
    }

    /// Keep the entries `keep` takes that are under [`KEEP`] old at `now`,
    /// the newest [`MAX_SPENDS`] of them, `add` included.
    fn rewrite(
        &self,
        now: u64,
        keep: impl Fn(&PendingSpend) -> bool,
        add: Option<PendingSpend>,
    ) -> anyhow::Result<()> {
        let _lock = crate::file_lock::lock_beside(&self.path, crate::file_lock::LOCK_WAIT)?;
        let mut spends: Vec<PendingSpend> = self
            .read()
            .into_iter()
            .filter(|spend| now.saturating_sub(spend.at) < KEEP.as_secs() && keep(spend))
            .chain(add)
            .collect();
        let excess = spends.len().saturating_sub(MAX_SPENDS);
        spends.drain(..excess);
        let body: String = spends.iter().map(|spend| spend.encode() + "\n").collect();
        quil_config::atomic_write(&self.path, body.as_bytes(), 0o600)?;
        Ok(())
    }

    /// Add `spend`, replacing an entry of the same operation.
    /// A hint: a spend that cannot be recorded is said, not refused.
    pub(super) fn record(&self, spend: PendingSpend) {
        let operation = spend.operation;
        if let Err(error) = self.rewrite(spend.at, |old| old.operation != operation, Some(spend)) {
            super::super::output::err_line(format!(
                "warning: operation 0x{} was submitted, but the pending-spend journal {} could \
                 not record it ({error:#}): the coins it spends may be offered again until the \
                 node lists them spent. Wait for it to commit before the next spend.",
                hex::encode(operation),
                self.path.display()
            ));
        }
    }

    /// Drop the entries of `operation`, which will never commit.
    pub(super) fn release(&self, operation: &[u8; 32]) {
        let now = RecipientWallet::unix_now();
        if let Err(error) = self.rewrite(now, |old| &old.operation != operation, None) {
            super::super::output::detail(format!(
                "Could not update the pending-spend journal {}: {error:#}",
                self.path.display()
            ));
        }
    }

    /// The newest entry of the settlement paying `receipt`.
    pub(super) fn by_receipt(&self, receipt: &[u8; 32]) -> Option<PendingSpend> {
        self.read()
            .into_iter()
            .rev()
            .find(|spend| spend.receipt.as_ref() == Some(receipt))
    }

    /// The newest entry of `operation` of `application`.
    pub(super) fn by_operation(
        &self,
        application: &[u8; 32],
        operation: &[u8; 32],
    ) -> Option<PendingSpend> {
        self.read()
            .into_iter()
            .rev()
            .find(|spend| &spend.application == application && &spend.operation == operation)
    }

    /// The markers of `application`'s spends younger than [`HOLD`] at `now`,
    /// each with its spend.
    pub(super) fn held(
        &self,
        application: &[u8; 32],
        now: u64,
    ) -> std::collections::HashMap<[u8; 32], PendingSpend> {
        let mut held = std::collections::HashMap::new();
        for spend in self.read() {
            if &spend.application == application && now.saturating_sub(spend.at) < HOLD.as_secs() {
                for input in &spend.inputs {
                    held.insert(input.marker, spend.clone());
                }
            }
        }
        held
    }
}

/// An input of a submitted spend that another operation consumed: the spend
/// can never commit, and every node refuses it on arrival.
#[derive(Debug)]
pub(super) struct InputSpent {
    /// What the spend is, as the error names it ("settlement 0x…").
    pub(super) what: String,
    pub(super) input: SpentInput,
    /// The operation that consumed it.
    pub(super) by: [u8; 32],
    /// Whether that operation is one this wallet journaled.
    pub(super) own: bool,
}

impl std::fmt::Display for InputSpent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let input = match self.input.coin {
            Some(coin) => format!("input coin 0x{}", hex::encode(coin)),
            None => format!(
                "input with consumption key 0x{}",
                hex::encode(self.input.marker)
            ),
        };
        let (by, cause) = if self.own {
            ("this wallet's earlier operation", "")
        } else {
            (
                "operation",
                ", or another copy of this wallet or a concurrent command spent it first",
            )
        };
        let next = match self.input.coin {
            Some(_) => "rerun to select other coins",
            None => "check what that operation did before running this again",
        };
        write!(
            f,
            "the {} can never commit: its {input} was already consumed by {by} 0x{}, so every \
             node refuses it and none of its inputs was spent. The node still listed the input \
             unspent when this was built: its GLOBAL view may trail GLOBAL{cause}; {next}",
            self.what,
            hex::encode(self.by)
        )
    }
}

impl std::error::Error for InputSpent {}

/// What a spend's inputs' consumption records say.
#[derive(Debug)]
pub(super) enum Inputs {
    /// None is consumed yet, or none could be read.
    Unspent,
    /// The spend itself consumed them: it committed.
    Committed,
    /// Another operation consumed one.
    Spent(InputSpent),
}

/// The operation that consumed `key` (a spend marker or a receipt) of
/// `application`, from its GLOBAL consumption record; `None` while none did.
pub(super) async fn read_consumer(
    client: &Client,
    application: &[u8; 32],
    key: &[u8; 32],
) -> anyhow::Result<Option<[u8; 32]>> {
    let mut address = quil_execution::global_schema::GLOBAL_INTRINSIC_ADDRESS.to_vec();
    address.extend_from_slice(&global_commit::consumed_address(application, key)?);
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
    Ok(Some(global_commit::parse_consumed_record(&blob)?))
}

/// Read each input of `spend` (`what`, for the error) until one is consumed.
/// A read that fails or a record that does not parse says nothing: the wait
/// goes on as it did without this check.
pub(super) async fn check_inputs(client: &Client, spend: &PendingSpend, what: &str) -> Inputs {
    for input in &spend.inputs {
        match read_consumer(client, &spend.application, &input.marker).await {
            Ok(Some(by)) if by == spend.operation => return Inputs::Committed,
            Ok(Some(by)) => {
                return Inputs::Spent(InputSpent {
                    what: what.to_string(),
                    input: input.clone(),
                    by,
                    own: false,
                })
            }
            Ok(None) | Err(_) => {}
        }
    }
    Inputs::Unspent
}

/// One read of a spend's inputs, still in flight.
type Check = std::pin::Pin<Box<dyn std::future::Future<Output = Inputs> + Send>>;

/// Watches one wait's spend: its journal entry, read once, whether its
/// inputs still need reading, and the read of them still in flight.
pub(super) struct InputWatch {
    spends: PendingSpends,
    spend: Option<PendingSpend>,
    what: String,
    /// The reads a poll left unfinished, which the next poll drives on
    /// from the input they reached, so a slow node's later inputs are
    /// still read. Dropping the watch drops them.
    check: Option<Check>,
}

impl InputWatch {
    /// The settlement paying `receipt`, as this wallet recorded it.
    pub(super) fn settlement(tc: &TokenCtx, receipt: &[u8; 32]) -> Self {
        let spends = PendingSpends::at(&tc.config_dir);
        let spend = spends.by_receipt(receipt);
        Self {
            spends,
            spend,
            what: format!("settlement 0x{}", hex::encode(receipt)),
            check: None,
        }
    }

    /// Operation `operation` of `application` (`what`), as this wallet
    /// recorded it.
    pub(super) fn operation(
        tc: &TokenCtx,
        what: &str,
        application: &[u8; 32],
        operation: &[u8; 32],
    ) -> Self {
        let spends = PendingSpends::at(&tc.config_dir);
        let spend = spends.by_operation(application, operation);
        Self {
            spends,
            spend,
            what: format!("{what} 0x{}", hex::encode(operation)),
            check: None,
        }
    }

    /// The commit decided the spend: a rejection spent none of its coins,
    /// which selection takes again at once.
    pub(super) fn decided(&mut self, decision: &global_commit::Decision) {
        if let (Some(spend), global_commit::Decision::Rejected { .. }) = (&self.spend, decision) {
            self.spends.release(&spend.operation);
        }
        self.spend = None;
        self.check = None;
    }

    /// One poll: it drives the reads of the spend's inputs for at most
    /// `budget`, the caller's pause between its own progress reads, and
    /// never past the wait's `deadline`; reads still unfinished go on at
    /// the next poll. An error once another operation consumed an input,
    /// which also frees the spend's other coins for selection. Once the
    /// spend itself shows committed, later polls read nothing.
    pub(super) async fn poll(
        &mut self,
        client: &Client,
        deadline: std::time::Instant,
        budget: std::time::Duration,
    ) -> Result<(), InputSpent> {
        let Some(spend) = &self.spend else {
            return Ok(());
        };
        let check = self.check.get_or_insert_with(|| {
            let (client, spend, what) = (client.clone(), spend.clone(), self.what.clone());
            Box::pin(async move { check_inputs(&client, &spend, &what).await })
        });
        let until = deadline.min(std::time::Instant::now() + budget);
        // A read that hangs says nothing yet, as one that fails.
        let Ok(inputs) = tokio::time::timeout_at(until.into(), check).await else {
            return Ok(());
        };
        self.check = None;
        match inputs {
            Inputs::Unspent => Ok(()),
            Inputs::Committed => {
                self.spend = None;
                Ok(())
            }
            Inputs::Spent(mut spent) => {
                spent.own = self
                    .spends
                    .by_operation(&spend.application, &spent.by)
                    .is_some();
                self.spends.release(&spend.operation);
                self.spend = None;
                Err(spent)
            }
        }
    }
}

/// A coin with a pending spend, and when this wallet submitted that spend.
type HeldCoin = (super::OwnedCoin, u64);

impl RecipientWallet {
    /// Journal the spend `bytes` makes, once submitted.
    pub(super) fn note_submitted(&self, bytes: &[u8]) {
        let Some(spends) = &self.spends else {
            return;
        };
        let coins = self.input_coins.lock().expect("input coin lock").clone();
        if let Some(spend) = PendingSpend::of(
            &self.network,
            &self.application,
            bytes,
            &coins,
            RecipientWallet::unix_now(),
        ) {
            spends.record(spend);
        }
    }

    /// Note the coins a spend being built takes, by spend marker, so its
    /// journal entry names them.
    pub(super) fn note_inputs(&self, coins: impl IntoIterator<Item = ([u8; 32], [u8; 32])>) {
        let mut known = self.input_coins.lock().expect("input coin lock");
        // Bounded: a run builds a few spends; a long batch drops old ones.
        if known.len() > 4 * MAX_SPENDS {
            known.clear();
        }
        known.extend(coins);
    }

    /// When this wallet spent each of `coins`, in their order: `None` for
    /// a coin it did not spend within [`HOLD`].
    pub(super) fn held_since(
        &self,
        coins: &[super::OwnedCoin],
    ) -> anyhow::Result<Vec<Option<u64>>> {
        let held = match &self.spends {
            Some(spends) => spends.held(&self.application, RecipientWallet::unix_now()),
            None => Default::default(),
        };
        if held.is_empty() {
            return Ok(vec![None; coins.len()]);
        }
        coins
            .iter()
            .map(|coin| {
                let marker = quil_execution::token_intrinsic::spent::marker_address(
                    &self.network,
                    &self.application,
                    &coin.image,
                )?;
                Ok(held.get(&marker).map(|spend| spend.at))
            })
            .collect()
    }

    /// Refuse the `named` ones of the scanned `coins` that this wallet spent
    /// within [`HOLD`], saying when each is free again.
    pub(super) fn refuse_pending(
        &self,
        coins: &[super::OwnedCoin],
        named: &[[u8; 32]],
    ) -> anyhow::Result<()> {
        let held: Vec<String> = coins
            .iter()
            .zip(self.held_since(coins)?)
            .filter(|(coin, _)| named.contains(&coin.address))
            .filter_map(|(coin, since)| Some((coin, since?)))
            .map(|(coin, at)| {
                format!(
                    "coin 0x{} has a pending spend this wallet submitted at {}; it is free again \
                     if that spend is refused, else after {}",
                    hex::encode(coin.address),
                    super::super::shield_pacing::utc(at),
                    super::super::shield_pacing::utc(at + HOLD.as_secs())
                )
            })
            .collect();
        anyhow::ensure!(held.is_empty(), "{}", held.join("; "));
        Ok(())
    }

    /// `coins` without those this wallet spent within [`HOLD`] that the
    /// node still lists unspent; one line names what was left out.
    pub(super) fn hold_pending(
        &self,
        coins: Vec<super::OwnedCoin>,
    ) -> anyhow::Result<Vec<super::OwnedCoin>> {
        Ok(self.split_pending(coins)?.0)
    }

    /// [`Self::hold_pending`], with the coins it left out.
    pub(super) fn split_pending(
        &self,
        coins: Vec<super::OwnedCoin>,
    ) -> anyhow::Result<(Vec<super::OwnedCoin>, Vec<HeldCoin>)> {
        let held = self.held_since(&coins)?;
        let mut kept = Vec::with_capacity(coins.len());
        let mut left = Vec::new();
        for (coin, since) in coins.into_iter().zip(held) {
            match since {
                Some(at) => left.push((coin, at)),
                None => kept.push(coin),
            }
        }
        if let Some(until) = left.iter().map(|(_, at)| at + HOLD.as_secs()).max() {
            let total = left
                .iter()
                .fold(0u128, |sum, (coin, _)| sum.saturating_add(*coin.amount));
            let named: Vec<String> = left
                .iter()
                .take(4)
                .map(|(coin, _)| format!("0x{}", hex::encode(coin.address)))
                .collect();
            super::super::output::err_line(format!(
                "Left out {} coin(s) of {total} base units this wallet spent within the last {} \
                 min that the node still lists unspent ({}{}): its GLOBAL view may trail GLOBAL. \
                 They are selectable again once the node lists them spent or their spend is \
                 refused, else after {}; a qclient token command naming a coin still \
                 takes it.",
                left.len(),
                HOLD.as_secs() / 60,
                named.join(", "),
                if left.len() > named.len() {
                    ", ..."
                } else {
                    ""
                },
                super::super::shield_pacing::utc(until)
            ));
        }
        Ok((kept, left))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client of a node that accepts connections and never answers, and
    /// what tells each accepted connection; the task holding them.
    async fn silent_node() -> (
        Client,
        tokio::sync::mpsc::UnboundedReceiver<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (accepted, accepts) = tokio::sync::mpsc::unbounded_channel();
        let holding = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
                let _ = accepted.send(());
            }
        });
        let client = Client::new(
            tonic::transport::Endpoint::from_shared(endpoint)
                .unwrap()
                .connect_lazy(),
        );
        (client, accepts, holding)
    }

    /// One poll of a one-input spend on a silent node, its reads ending at
    /// `deadline` or after `budget`, whichever comes first, run for at most
    /// 2 s (`tag` names its overrun): how long it took.
    async fn poll_silent(
        deadline: std::time::Duration,
        budget: std::time::Duration,
        tag: &str,
    ) -> std::time::Duration {
        let (client, mut accepts, holding) = silent_node().await;
        let directory = tempfile::tempdir().unwrap();
        let mut watch = InputWatch {
            spends: PendingSpends::at(directory.path()),
            spend: Some(spend(2, RecipientWallet::unix_now(), &[3])),
            what: "transfer".to_string(),
            check: None,
        };
        let started = std::time::Instant::now();
        let Ok(polled) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            watch.poll(&client, started + deadline, budget),
        )
        .await
        else {
            panic!("{tag}: a hung read held the poll for 2 s");
        };
        let took = started.elapsed();
        assert!(polled.is_ok(), "a hung read says nothing");
        assert!(
            accepts.try_recv().is_ok(),
            "the read never reached the silent node"
        );
        assert!(watch.spend.is_some(), "a hung read keeps the watch");
        assert!(
            watch.check.is_some(),
            "a hung read is kept for the next poll"
        );
        holding.abort();
        took
    }

    /// A node that accepts a connection and never answers holds a read
    /// until the wait's deadline, not past it.
    #[tokio::test]
    async fn a_poll_whose_reads_hang_ends_at_the_wait_deadline() {
        let took = poll_silent(
            std::time::Duration::from_millis(300),
            std::time::Duration::from_secs(60),
            "read_unbounded",
        )
        .await;
        assert!(
            took >= std::time::Duration::from_millis(250),
            "the poll ended after {took:?}, before its read reached the node"
        );
    }

    /// A node that never answers holds a poll for its budget, the caller's
    /// pause between its own progress reads, not until the wait's deadline:
    /// the wait reads its progress meanwhile.
    #[tokio::test]
    async fn a_poll_whose_reads_hang_ends_after_its_budget() {
        let took = poll_silent(
            std::time::Duration::from_secs(60),
            std::time::Duration::from_millis(300),
            "budget_ignored",
        )
        .await;
        assert!(
            took >= std::time::Duration::from_millis(250),
            "the poll ended after {took:?}, before its budget"
        );
    }

    fn spend(operation: u8, at: u64, markers: &[u8]) -> PendingSpend {
        PendingSpend {
            application: [1; 32],
            operation: [operation; 32],
            receipt: operation.is_multiple_of(2).then_some([operation + 100; 32]),
            at,
            inputs: markers
                .iter()
                .map(|marker| SpentInput {
                    marker: [*marker; 32],
                    coin: marker.is_multiple_of(2).then_some([marker + 50; 32]),
                })
                .collect(),
        }
    }

    #[test]
    fn the_journal_round_trips_holds_and_stays_bounded() {
        let directory = tempfile::tempdir().unwrap();
        let spends = PendingSpends::at(directory.path());
        let now = RecipientWallet::unix_now();
        spends.record(spend(2, now, &[3, 4]));
        spends.record(spend(5, now - HOLD.as_secs(), &[6]));
        assert_eq!(
            spends.read(),
            vec![spend(2, now, &[3, 4]), spend(5, now - HOLD.as_secs(), &[6])]
        );
        assert_eq!(spends.by_receipt(&[102; 32]), Some(spend(2, now, &[3, 4])));
        assert_eq!(
            spends.by_operation(&[1; 32], &[5; 32]).map(|s| s.at),
            Some(now - HOLD.as_secs())
        );
        assert_eq!(spends.by_operation(&[9; 32], &[5; 32]), None);
        let held = spends.held(&[1; 32], now);
        let mut markers: Vec<_> = held.keys().copied().collect();
        markers.sort();
        assert_eq!(
            markers,
            vec![[3; 32], [4; 32]],
            "a spend past the hold holds nothing"
        );
        assert!(spends.held(&[9; 32], now).is_empty());
        spends.release(&[2; 32]);
        assert!(
            spends.held(&[1; 32], now).is_empty(),
            "journal_release: a released spend still holds its coins"
        );
        let numbered = |index: usize| {
            let mut operation = [0; 32];
            operation[24..].copy_from_slice(&(index as u64).to_be_bytes());
            operation
        };
        for index in 0..(MAX_SPENDS + 10) {
            spends.record(PendingSpend {
                operation: numbered(index),
                receipt: None,
                ..spend(1, now, &[(index % 7) as u8])
            });
        }
        let kept = spends.read();
        assert_eq!(
            kept.len(),
            MAX_SPENDS,
            "journal_bound: the journal outgrew its bound"
        );
        assert_eq!(
            kept[0].operation,
            numbered(10),
            "the oldest entries go first"
        );
        spends.record(spend(9, now - KEEP.as_secs(), &[1]));
        spends.record(spend(11, now, &[1]));
        assert!(
            spends.read().iter().all(|s| s.operation != [9; 32]),
            "an entry past KEEP is dropped"
        );
        std::fs::write(directory.path().join(FILE), "not a line\n").unwrap();
        assert!(spends.read().is_empty());
    }

    /// A/B reproducer: two commands recording at once lost each other's
    /// spends, so their coins were offered again.
    #[test]
    fn concurrent_records_lose_no_pending_spend() {
        const WRITERS: u8 = 6;
        const ROUNDS: u8 = 10;
        let dir = tempfile::tempdir().unwrap();
        let start = std::sync::Barrier::new(WRITERS.into());
        std::thread::scope(|scope| {
            for w in 0..WRITERS {
                let (dir, start) = (dir.path(), &start);
                scope.spawn(move || {
                    let pending = PendingSpends::at(dir);
                    start.wait();
                    for r in 0..ROUNDS {
                        pending.record(spend(w * ROUNDS + r, 1_000, &[w]));
                    }
                });
            }
        });
        let kept: std::collections::BTreeSet<u8> = PendingSpends::at(dir.path())
            .read()
            .iter()
            .map(|spend| spend.operation[0])
            .collect();
        let lost = usize::from(WRITERS * ROUNDS) - kept.len();
        assert_eq!(lost, 0, "concurrent records lost pending spends");
    }

    /// Where no lock can be had, a spend is still recorded, with one warning.
    #[test]
    fn a_spend_is_recorded_without_a_lock() {
        crate::file_lock::seam::writes_without_lock("wallet-pending-spends.txt", || {
            let directory = tempfile::tempdir().unwrap();
            let spends = PendingSpends::at(directory.path());
            let now = RecipientWallet::unix_now();
            spends.record(spend(1, now, &[1]));
            spends.record(spend(3, now, &[3]));
            let kept = std::fs::read_to_string(&spends.path).unwrap();
            for operation in [[1; 32], [3; 32]] {
                assert!(kept.contains(&hex::encode(operation)), "{kept}");
            }
        });
    }

    /// A spend that could not be recorded is said without `--verbose`, with
    /// what that means for its coins.
    #[test]
    fn an_unrecorded_spend_is_said() {
        let directory = tempfile::tempdir().unwrap();
        let spends = PendingSpends::at(directory.path());
        let ((), lines) =
            crate::file_lock::seam::refused(crate::file_lock::seam::Refusal::Failing, || {
                spends.record(spend(1, RecipientWallet::unix_now(), &[1]))
            });
        assert!(
            matches!(&lines[..], [line] if line.contains(&hex::encode([1; 32]))
                && line.contains("may be offered again")),
            "an unrecorded spend was not said: {lines:?}"
        );
    }
}
