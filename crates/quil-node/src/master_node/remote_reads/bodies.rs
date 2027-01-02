//! The bodies of a forwarded coin page: kept ones for what a list names, the
//! rest from the peer that gave the list. A page holds every coin its peer
//! listed, each with the body its address covers, or it fails.

use quil_execution::token_intrinsic::state::{coin_identity, network_identifier};
use quil_lattice_ct::confidential::transfer::{parameter_context, Output};
use quil_lattice_ct::confidential::AmountCommitment;
use quil_store::coin_bodies::{BodyScan, COIN_BODY_BYTES, COIN_COMMITMENT_BYTES, COIN_OWNER_BYTES};
use quil_types::store::{scan_page_entries, DEFAULT_SCAN_PAGE_ENTRIES};

use super::*;

/// A page a peer gave, until each of its coins has its body.
pub(super) struct HeldPage {
    pub(super) page: CoinPageData,
    pub(super) endpoint: ReadEndpoint,
    /// The peer left the bodies out.
    pub(super) listed: bool,
    /// The most coins it was asked for; a later attempt can ask for fewer.
    entries: usize,
    pub(super) from_cache: u64,
    /// Listed coins whose bodies the peer sent afterwards.
    fetched: HashSet<[u8; 32]>,
}

impl HeldPage {
    pub(super) fn new(
        page: CoinPageData,
        endpoint: ReadEndpoint,
        listed: bool,
        max_coins: u32,
    ) -> Self {
        Self {
            page,
            endpoint,
            listed,
            entries: scan_page_entries(max_coins),
            from_cache: 0,
            fetched: HashSet::new(),
        }
    }
}

/// Whether `coin` has the body its address covers. The address does not cover
/// the position, which the wallet checks against the address.
pub(super) fn has_its_body(context: &[u8; 32], coin: &CoinData) -> bool {
    let (Ok(owner), Ok(memo), Ok(commitment)) = (
        coin.owner.as_slice().try_into(),
        coin.memo.as_slice().try_into(),
        AmountCommitment::from_bytes(&coin.commitment),
    ) else {
        return false;
    };
    let output = Output {
        owner,
        commitment,
        memo,
    };
    coin_identity(context, coin.frame_number, &output)
        .is_ok_and(|(address, _)| address == coin.address)
}

/// Give `coin` a kept body, unless it is not the one its address covers.
fn take_kept(context: &[u8; 32], coin: &mut CoinData, body: &[u8]) -> bool {
    let (owner, rest) = body.split_at(COIN_OWNER_BYTES);
    let (commitment, memo) = rest.split_at(COIN_COMMITMENT_BYTES);
    coin.owner = owner.to_vec();
    coin.commitment = commitment.to_vec();
    coin.memo = memo.to_vec();
    let whole = has_its_body(context, coin);
    if !whole {
        clear_body(coin);
    }
    whole
}

pub(super) fn clear_body(coin: &mut CoinData) {
    coin.owner = Vec::new();
    coin.commitment = Vec::new();
    coin.memo = Vec::new();
}

fn body_of(coin: &CoinData) -> Vec<u8> {
    let mut body = Vec::with_capacity(COIN_BODY_BYTES);
    body.extend_from_slice(&coin.owner);
    body.extend_from_slice(&coin.commitment);
    body.extend_from_slice(&coin.memo);
    body
}

/// A page this peer will not do better on: asking it again changes nothing.
fn wrong_page(reason: &str) -> Decline {
    Decline {
        reason: reason.to_string(),
        transfer: false,
        last: true,
    }
}

async fn blocking<T: Send + 'static>(
    step: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Decline> {
    tokio::task::spawn_blocking(step)
        .await
        .map_err(|_| wrong_page("this node failed to check the page's coins"))
}

impl PeerCoinReader {
    fn coin_context(&self, domain: &[u8; 32]) -> [u8; 32] {
        parameter_context(&network_identifier(self.network), domain)
    }

    /// The kept bodies' part in a scan of `domain` that starts.
    pub(super) async fn begin_bodies(&self, domain: [u8; 32]) -> BodyScan {
        let Some(cache) = self.coin_bodies.clone() else {
            return BodyScan::OFF;
        };
        blocking(move || cache.begin_scan(&domain))
            .await
            .unwrap_or(BodyScan::OFF)
    }

    /// The scan `bodies` belongs to ended with its last page.
    pub(super) async fn finish_bodies(&self, domain: [u8; 32], bodies: BodyScan) {
        if let (Some(cache), true) = (self.coin_bodies.clone(), bodies.keeps) {
            let _ = blocking(move || cache.finish_scan(&domain, &bodies)).await;
        }
    }

    /// Give every coin of `held` its body: a kept one, else the peer's, of
    /// the same snapshot. What it got stays in `held` when the peer fails, so
    /// asking again goes on from there. Without a cache a whole page is
    /// passed on as it came, for the wallet to check.
    pub(super) async fn complete(
        &self,
        ask: &PageAsk,
        held: &mut HeldPage,
        bodies: &mut BodyScan,
        meter: &PageMeter,
        deadline: Instant,
    ) -> Result<(), Decline> {
        if !held.listed && !bodies.keeps {
            return Ok(());
        }
        let entries = scan_page_entries(ask.max_coins);
        if !held.listed {
            self.check(ask, &mut held.page.coins, entries).await?;
            self.keep_bodies(ask, held, bodies, false).await;
            return Ok(());
        }
        self.fill_from_kept(ask, held).await?;
        let missing = |coin: &CoinData| coin.owner.is_empty();
        let lacking = (held.page.coins.iter())
            .filter(|coin| missing(coin))
            .count();
        if lacking * DEFAULT_SCAN_PAGE_ENTRIES >= entries {
            // One whole page costs the peer less than a page for each coin,
            // and the rest of the scan likely lacks as many.
            bodies.lists = false;
            return self.fetch_whole(ask, held, bodies, meter, deadline).await;
        }
        for index in 0..held.page.coins.len() {
            if !missing(&held.page.coins[index]) {
                continue;
            }
            let after = match index {
                0 => ask.after,
                index => Some(held.page.coins[index - 1].address),
            };
            let (sent, _) = self
                .snapshot_page(ask, held, after, SMALLEST_PAGE, meter, deadline)
                .await
                // A page this small cannot get through smaller.
                .map_err(|decline| Decline {
                    transfer: false,
                    ..decline
                })?;
            let has_more = sent.has_more;
            self.fill_from_sent(ask, held, sent.coins).await?;
            if !missing(&held.page.coins[index]) {
                continue;
            }
            if has_more {
                // Records that are not coins, such as escrows, take up a page
                // too: the coin is past the end of this small one.
                return self.fetch_whole(ask, held, bodies, meter, deadline).await;
            }
            return Err(wrong_page("a listed coin came without its body"));
        }
        self.keep_bodies(ask, held, bodies, true).await;
        Ok(())
    }

    /// Put the whole page `ask` names, of the same snapshot, in `held`'s place.
    async fn fetch_whole(
        &self,
        ask: &PageAsk,
        held: &mut HeldPage,
        bodies: &mut BodyScan,
        meter: &PageMeter,
        deadline: Instant,
    ) -> Result<(), Decline> {
        let (page, listed) = self
            .snapshot_page(ask, held, ask.after, ask.max_coins, meter, deadline)
            .await?;
        *held = HeldPage::new(page, held.endpoint.clone(), listed, ask.max_coins);
        let entries = scan_page_entries(ask.max_coins);
        self.check(ask, &mut held.page.coins, entries).await?;
        self.keep_bodies(ask, held, bodies, true).await;
        Ok(())
    }

    /// A page of whole coins after `after`, of the snapshot `held` lists. Not
    /// a page of the scan: neither its count nor its page size follow it.
    async fn snapshot_page(
        &self,
        ask: &PageAsk,
        held: &HeldPage,
        after: Option<[u8; 32]>,
        max_coins: u32,
        meter: &PageMeter,
        deadline: Instant,
    ) -> Result<(CoinPageData, bool), Decline> {
        let ask = PageAsk {
            snapshot_id: Some(held.page.snapshot_id),
            after,
            max_coins,
            lists: false,
            ..*ask
        };
        let (page, listed) = self
            .page_from(&held.endpoint, &ask, meter, deadline)
            .await?;
        if listed || page.snapshot_id != held.page.snapshot_id {
            return Err(wrong_page("a page of coins without their bodies"));
        }
        Ok((page, listed))
    }

    /// Fail unless every coin of a page has its body.
    async fn check(
        &self,
        ask: &PageAsk,
        coins: &mut Vec<CoinData>,
        entries: usize,
    ) -> Result<(), Decline> {
        if coins.len() > entries {
            return Err(wrong_page("more coins than asked for"));
        }
        let context = self.coin_context(&ask.domain);
        let page = std::mem::take(coins);
        let (page, whole) = blocking(move || {
            let whole = page.iter().all(|coin| has_its_body(&context, coin));
            (page, whole)
        })
        .await?;
        *coins = page;
        if whole {
            Ok(())
        } else {
            Err(wrong_page("a coin's body does not match its address"))
        }
    }

    /// Give listed coins their kept bodies, each checked against its address.
    async fn fill_from_kept(&self, ask: &PageAsk, held: &mut HeldPage) -> Result<(), Decline> {
        if held.page.coins.len() > held.entries {
            return Err(wrong_page("more coins than asked for"));
        }
        let Some(cache) = self.coin_bodies.clone() else {
            return Ok(());
        };
        let (domain, context) = (ask.domain, self.coin_context(&ask.domain));
        let mut coins = std::mem::take(&mut held.page.coins);
        let (coins, kept) = blocking(move || {
            let mut lacking: Vec<&mut CoinData> = (coins.iter_mut())
                .filter(|coin| coin.owner.is_empty())
                .collect();
            let addresses: Vec<[u8; 32]> = lacking.iter().map(|coin| coin.address).collect();
            let bodies = cache.load(&domain, &addresses);
            let kept = (lacking.iter_mut().zip(bodies))
                .filter_map(|(coin, body)| take_kept(&context, coin, &body?).then_some(()))
                .count() as u64;
            (coins, kept)
        })
        .await?;
        held.page.coins = coins;
        held.from_cache += kept;
        Ok(())
    }

    /// Give listed coins the bodies the peer sent, each checked against its
    /// address; the listed position and frame stay.
    async fn fill_from_sent(
        &self,
        ask: &PageAsk,
        held: &mut HeldPage,
        sent: Vec<CoinData>,
    ) -> Result<(), Decline> {
        let wanted: HashSet<([u8; 32], u64)> = (held.page.coins.iter())
            .filter(|coin| coin.owner.is_empty())
            .map(|coin| (coin.address, coin.frame_number))
            .collect();
        let context = self.coin_context(&ask.domain);
        let sent = blocking(move || {
            let mut sent: Vec<CoinData> = (sent.into_iter())
                .filter(|coin| wanted.contains(&(coin.address, coin.frame_number)))
                .collect();
            (sent.iter())
                .all(|coin| has_its_body(&context, coin))
                .then(|| sent.drain(..).map(|coin| (coin.address, coin)).collect())
        })
        .await?;
        let Some(mut sent): Option<HashMap<[u8; 32], CoinData>> = sent else {
            return Err(wrong_page("a coin's body does not match its address"));
        };
        for coin in &mut held.page.coins {
            if let Some(whole) = sent.remove(&coin.address) {
                coin.owner = whole.owner;
                coin.commitment = whole.commitment;
                coin.memo = whole.memo;
                held.fetched.insert(coin.address);
            }
        }
        Ok(())
    }

    /// Keep the bodies fetched for `held`, all checked, though others are
    /// still to come: the page can be dropped for another peer's. It is no
    /// page of the scan yet, so what it lists is not recorded.
    pub(super) async fn keep_fetched(&self, ask: &PageAsk, held: &HeldPage, bodies: &BodyScan) {
        let (Some(cache), true) = (self.coin_bodies.clone(), bodies.keeps) else {
            return;
        };
        let coins: Vec<([u8; 32], Option<Vec<u8>>)> = (held.page.coins.iter())
            .filter(|coin| held.fetched.contains(&coin.address))
            .map(|coin| (coin.address, Some(body_of(coin))))
            .collect();
        let (domain, mut scan) = (ask.domain, *bodies);
        let _ = blocking(move || cache.keep(&domain, &mut scan, &coins, true)).await;
    }

    /// Keep what `held` got from the peer, all checked, and record what it
    /// lists. `replace` what is kept already: it was lost or damaged.
    async fn keep_bodies(
        &self,
        ask: &PageAsk,
        held: &HeldPage,
        bodies: &mut BodyScan,
        replace: bool,
    ) {
        let (Some(cache), true) = (self.coin_bodies.clone(), bodies.keeps) else {
            return;
        };
        let coins: Vec<([u8; 32], Option<Vec<u8>>)> = (held.page.coins.iter())
            .map(|coin| {
                let sent = !held.listed || held.fetched.contains(&coin.address);
                (coin.address, sent.then(|| body_of(coin)))
            })
            .collect();
        let (domain, mut scan) = (ask.domain, *bodies);
        let kept = blocking(move || {
            cache.keep(&domain, &mut scan, &coins, replace);
            scan
        });
        *bodies = kept.await.unwrap_or(BodyScan::OFF);
    }
}
