//! What each client source holds of a bound the explorer's clients share
//! (its connections, its response body budget), so that one source leaves
//! the rest to the others.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;

/// The part of the explorer's connections and response body budget one
/// client source may hold, in percent.
///
/// The default is half. The largest answer, a full-ring `/messages` body,
/// takes half of the body budget, so a smaller share would refuse a client
/// every other answer while it reads that one, and a larger one would not
/// leave room for another client's. An explorer behind a reverse proxy sees
/// all its clients as one source: its operator sets 100.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceShare(usize);

impl SourceShare {
    pub const DEFAULT: Self = Self(50);

    /// `percent`, taken as 1 below it and as 100 above it.
    pub fn from_percent(percent: u32) -> Self {
        Self(percent.clamp(1, 100) as usize)
    }

    pub fn percent(self) -> usize {
        self.0
    }

    /// This share of `total`, at least 1.
    pub(crate) const fn of(self, total: usize) -> usize {
        let share = total / 100 * self.0 + total % 100 * self.0 / 100;
        if share == 0 {
            1
        } else {
            share
        }
    }
}

/// Who a connection counts for: its address, or for IPv6 its /48, a usual
/// site's allocation, whose 65,536 /64s would else each have a share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientSource(IpAddr);

impl From<IpAddr> for ClientSource {
    fn from(addr: IpAddr) -> Self {
        Self(match addr.to_canonical() {
            IpAddr::V6(v6) => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0))
            }
            v4 => v4,
        })
    }
}

/// What each source holds, each at most `share`; a source that holds
/// nothing is always given what it asks for, so any share serves the
/// largest answer.
#[derive(Debug)]
pub(crate) struct SourceLedger {
    share: usize,
    next_item: AtomicU64,
    held: Mutex<HashMap<ClientSource, Holding>>,
}

#[derive(Debug, Default)]
struct Holding {
    amount: usize,
    items: HashMap<u64, Item>,
}

#[derive(Debug)]
struct Item {
    amount: usize,
    holds: usize,
}

/// How a bound is spread over its sources, for the log: no address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Usage {
    /// Sources holding something.
    pub(crate) sources: usize,
    /// What the source holding the most holds.
    pub(crate) top: usize,
}

impl SourceLedger {
    pub(crate) fn new(share: usize) -> Arc<Self> {
        Arc::new(Self {
            share,
            next_item: AtomicU64::new(0),
            held: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn share(&self) -> usize {
        self.share
    }

    /// A name for one thing sources hold: a source holding it more than
    /// once is charged for it once.
    pub(crate) fn new_item(&self) -> u64 {
        self.next_item.fetch_add(1, Ordering::Relaxed)
    }

    /// Charge `source` the `amount` of `item` until the hold drops; `None`
    /// when that would take it past its share.
    pub(crate) fn hold(
        self: &Arc<Self>,
        source: ClientSource,
        item: u64,
        amount: usize,
    ) -> Option<SourceHold> {
        let mut held = self.held.lock();
        let holding = held.entry(source).or_default();
        if let Some(item) = holding.items.get_mut(&item) {
            item.holds += 1;
        } else {
            let after = holding.amount.saturating_add(amount);
            if !holding.items.is_empty() && after > self.share {
                return None;
            }
            holding.amount = after;
            holding.items.insert(item, Item { amount, holds: 1 });
        }
        Some(SourceHold {
            ledger: self.clone(),
            source,
            item,
        })
    }

    pub(crate) fn usage(&self) -> Usage {
        let held = self.held.lock();
        Usage {
            sources: held.len(),
            top: held.values().map(|h| h.amount).max().unwrap_or(0),
        }
    }
}

/// What a source holds of one item, returned when this drops.
#[derive(Debug)]
pub(crate) struct SourceHold {
    ledger: Arc<SourceLedger>,
    source: ClientSource,
    item: u64,
}

impl Drop for SourceHold {
    fn drop(&mut self) {
        let mut held = self.ledger.held.lock();
        let Some(holding) = held.get_mut(&self.source) else {
            return;
        };
        let Some(item) = holding.items.get_mut(&self.item) else {
            return;
        };
        item.holds -= 1;
        if item.holds == 0 {
            holding.amount = holding.amount.saturating_sub(item.amount);
            holding.items.remove(&self.item);
        }
        if holding.items.is_empty() {
            held.remove(&self.source);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(text: &str) -> ClientSource {
        text.parse::<IpAddr>().unwrap().into()
    }

    #[test]
    fn an_ipv6_source_is_its_48_and_a_mapped_one_its_ipv4_address() {
        assert_eq!(
            source("2001:db8:1:2::1"),
            source("2001:db8:1:3:ffff::9"),
            "SITE: two /64s of one /48 are two sources"
        );
        assert_ne!(source("2001:db8:1:2::1"), source("2001:db8:2:2::1"));
        assert_eq!(source("::ffff:203.0.113.7"), source("203.0.113.7"));
        assert_ne!(source("203.0.113.7"), source("203.0.113.8"));
    }

    #[test]
    fn a_share_is_its_percentage_and_never_nothing() {
        assert_eq!(SourceShare::DEFAULT.of(256), 128);
        assert_eq!(SourceShare::DEFAULT.of(1), 1);
        assert_eq!(SourceShare::from_percent(100).of(257), 257);
        assert_eq!(SourceShare::from_percent(0).percent(), 1);
        assert_eq!(SourceShare::from_percent(500).percent(), 100);
        // A full-ring `/messages` body, the largest answer, fits the default.
        let budget = crate::message_ring::BODY_BUDGET;
        assert_eq!(SourceShare::DEFAULT.of(budget), budget / 2);
    }

    #[test]
    fn a_source_holds_its_share_and_gets_it_back() {
        let ledger = SourceLedger::new(10);
        let (a, b) = (source("203.0.113.7"), source("203.0.113.8"));
        let first = ledger.hold(a, ledger.new_item(), 6).unwrap();
        assert!(ledger.hold(a, ledger.new_item(), 5).is_none());
        let rest = ledger.hold(a, ledger.new_item(), 4).unwrap();
        let other = ledger.hold(b, ledger.new_item(), 5).unwrap();
        assert_eq!(
            ledger.usage(),
            Usage {
                sources: 2,
                top: 10
            }
        );
        drop(first);
        assert!(ledger.hold(a, ledger.new_item(), 5).is_some());
        drop((rest, other));
        assert_eq!(ledger.usage(), Usage { sources: 0, top: 0 });
        // Alone, it is given even what exceeds its share.
        let large = ledger.hold(a, ledger.new_item(), 11).unwrap();
        assert!(ledger.hold(a, ledger.new_item(), 1).is_none());
        drop(large);
    }

    /// Two responses to one source over one shared body charge it once,
    /// until both are gone; another source reading it is charged too.
    #[test]
    fn an_item_held_twice_is_charged_once_to_each_source() {
        let ledger = SourceLedger::new(10);
        let (a, b) = (source("203.0.113.7"), source("203.0.113.8"));
        let body = ledger.new_item();
        let twice = [(); 2].map(|()| ledger.hold(a, body, 8).unwrap());
        let other = ledger.hold(b, body, 8).unwrap();
        assert_eq!(ledger.usage(), Usage { sources: 2, top: 8 });
        let [first, second] = twice;
        drop(first);
        assert!(ledger.hold(a, ledger.new_item(), 8).is_none());
        drop(second);
        assert!(ledger.hold(a, ledger.new_item(), 8).is_some());
        drop(other);
        assert_eq!(ledger.usage(), Usage { sources: 0, top: 0 });
    }
}
