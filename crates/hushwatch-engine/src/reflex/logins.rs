//! Failed logins that a machine reported itself, by who tried.
//!
//! They have a table of their own. Nobody can forge them, so they must not give way to
//! what can be forged, and as one costs little, they must not push out a host either.

use super::{DAY, SECOND, Settings, network};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct Tries {
    /// Accounts, as hashes, and when.
    accounts: Vec<(u64, i64)>,
    /// When the latest was read, by this machine's clock.
    seen: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Logins(BTreeMap<IpAddr, Tries>);

impl Logins {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Forgets what is a day old.
    pub fn forget(&mut self, wall: i64) {
        self.0.retain(|_, t| wall.saturating_sub(t.seen) < DAY);
    }

    /// Takes in a failed login. Returns whether there were enough accounts in the time
    /// that ends with the latest one, but not if this one is older than that; and
    /// whether somebody else's were given up for it.
    pub fn failed(
        &mut self,
        who: IpAddr,
        account: u64,
        (at, wall): (i64, i64),
        same: impl Fn(IpAddr) -> bool,
        (room, share): (usize, usize),
        set: &Settings,
    ) -> (bool, bool) {
        let window = set.log_secs * SECOND;
        let mut lost = false;
        if !self.0.contains_key(&who) {
            let near = |a: &IpAddr| network(*a).is_some() && network(*a) == network(who);
            let crowd = self.0.keys().filter(|a| near(a)).count() >= share;
            let full = self.0.keys().filter(|a| same(**a)).count() >= room;
            if crowd || full {
                let all = (self.0.iter()).filter(|(a, _)| if crowd { near(a) } else { same(**a) });
                // First who has not tried for long, then who tried the fewest accounts.
                let least = all.min_by_key(|(a, t)| {
                    let on = wall.saturating_sub(t.seen) < window;
                    (on, t.accounts.len(), t.seen, **a)
                });
                if let Some((a, on)) =
                    least.map(|(a, t)| (*a, wall.saturating_sub(t.seen) < window))
                {
                    self.0.remove(&a);
                    lost = on;
                }
            }
        }
        let t = self.0.entry(who).or_default();
        t.seen = wall;
        match t.accounts.iter_mut().find(|f| f.0 == account) {
            Some(f) => f.1 = f.1.max(at),
            None => t.accounts.push((account, at)),
        }
        t.accounts.sort_by_key(|f| f.1);
        let last = t.accounts.last().map_or(at, |f| f.1);
        let near = |x: i64| last.saturating_sub(x) < window;
        t.accounts.retain(|f| near(f.1));
        // More says nothing more.
        let extra = t.accounts.len().saturating_sub(set.log_accounts * 4);
        t.accounts.drain(..extra);
        (near(at) && t.accounts.len() >= set.log_accounts, lost)
    }
}
