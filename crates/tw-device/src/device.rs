//! What is kept of one device.

use crate::{DAY, Settings};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use tw_event::{Mac, clean};

/// Most that is kept of each kind for a device. Destinations have a setting.
const NAMES: usize = 8;
/// For IPv4, and again for IPv6.
pub(crate) const ADDRESSES: usize = 16;
const VLANS: usize = 8;
const SERVICES: usize = 64;
/// Longest name of a device and of a destination, in bytes.
pub(crate) const NAME: usize = 64;
const DESTINATION: usize = 100;
/// An address that was away for longer begins a new period.
const PERIOD: i64 = 7 * DAY;
/// How long a device counts as passing on traffic after it last did.
const PASSING: i64 = 7 * DAY;
/// From this on a device is well known.
pub(crate) const LONG: i64 = 14 * DAY;

/// Who uses a name for the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NamedBy {
    /// The device calls itself so. It can choose any name.
    Itself,
    /// The gateway does. Often only a copy of the first.
    Gateway,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Name {
    pub text: String,
    pub by: NamedBy,
    pub first: i64,
    pub last: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum How {
    /// A DHCP server or the gateway says that the device has it.
    Given,
    /// It was in packets with the hardware address, no more.
    Seen,
}

/// An address and one period in which it was used.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Address {
    pub addr: IpAddr,
    pub how: How,
    pub from: i64,
    pub to: i64,
    /// End of the lease, if there is one.
    pub until: Option<i64>,
    /// When the device said that it gives it back. Only counts if it was not
    /// seen with it afterwards: anybody can say so in its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) released: Option<i64>,
}

/// Connections are written down when they end, which can be a little later.
const LEAVING: i64 = 60 * crate::SECOND;
/// Whoever used an address this shortly before somebody else gets it has not
/// given it up.
const RECENT: i64 = 3600 * crate::SECOND;

impl Address {
    /// Whether the device had it at `t`, as far as can be told.
    pub(crate) fn covers(&self, t: i64) -> bool {
        // Clocks of the tools differ a little.
        let end = self.to.saturating_add(DAY).max(self.until.unwrap_or(0));
        t >= self.from.saturating_sub(5 * crate::SECOND) && t <= end
    }

    fn given_up(&self, t: i64) -> bool {
        self.released
            .is_some_and(|r| r <= t && self.to <= r.saturating_add(LEAVING))
    }
}

/// Whose an address is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Held {
    /// It was given to nobody.
    Nobody,
    By(Mac),
    /// Given to one while another one uses it.
    Disputed,
}

/// Whose `a` is at `t`, among all that ever had it. `routers` tells who passes
/// on the traffic of others.
pub(crate) fn held<'a>(
    all: impl Iterator<Item = &'a Device> + Clone,
    a: IpAddr,
    t: i64,
    routers: impl Fn(&Device) -> bool,
) -> Held {
    let given = all.clone();
    let given = given.filter_map(|d| Some((d, d.holds(a, How::Given, t)?)));
    let given: Vec<_> = given.filter(|(_, x)| !x.given_up(t)).collect();
    let lately = |x: &Address| x.to >= t.saturating_sub(DAY);
    // Who was silent for a day makes way for one who was not.
    let any = given.iter().any(|(_, x)| lately(x));
    let live = given.iter().filter(|(_, x)| !any || lately(x));
    let Some((owner, got)) = live.max_by_key(|(d, x)| (x.from, d.mac)) else {
        return Held::Nobody;
    };
    let since = got.from;
    // Seen there after the other one got it, or just before and without a sign
    // that it left.
    let claims = |d: &Device, x: &Address| {
        let moved = |y: &Address| {
            y.how == How::Given && y.addr != a && y.addr.is_ipv4() == a.is_ipv4() && y.from > x.to
        };
        // A lease that is over, but used since, was renewed unseen.
        let holds = x.until.is_none_or(|u| u > since || x.to > u);
        let stays = x.to >= since.saturating_sub(RECENT) && holds;
        lately(x) && (x.to > since || stays && !d.addresses.iter().any(moved))
    };
    let leased = given
        .iter()
        .any(|(d, x)| d.mac != owner.mac && claims(d, x));
    // One with a fixed address was there first.
    let fixed = |d: &Device| {
        let seen = d.holds(a, How::Seen, t);
        let seen = seen.filter(|x| x.from < since && !x.given_up(t) && claims(d, x));
        seen.is_some() && d.holds(a, How::Given, t).is_none() && !routers(d)
    };
    if leased || all.clone().any(|d| d.mac != owner.mac && fixed(d)) {
        Held::Disputed
    } else {
        Held::By(owner.mac)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Dhcp {
    pub exchanges: u64,
    pub last: i64,
    pub lease_secs: Option<u64>,
    pub server: Option<IpAddr>,
    /// The address it asked for last.
    pub requested: Option<IpAddr>,
    /// The messages of the last exchange.
    pub messages: Vec<String>,
}

/// First and last day, counted from 1970, UTC. `given` says that it was learned
/// through an address the device was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Days {
    pub first: i32,
    pub last: i32,
    pub given: bool,
}

/// A service the device offers: somebody asked there and was answered.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Offer {
    pub proto: u8,
    pub port: u16,
    #[serde(flatten)]
    pub days: Days,
}

/// The other end of a contact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum To {
    Name(String),
    Address(IpAddr),
    Device(Mac),
}

impl To {
    /// A name of a destination, if it is one that says something. The end of a
    /// long one is kept, because that tells whose it is.
    pub(crate) fn name(s: &str) -> Option<To> {
        let s = s.trim_end_matches('.');
        let local = |end: &str| {
            let n = s.len().checked_sub(end.len());
            n.and_then(|n| s.get(n..))
                .is_some_and(|x| x.eq_ignore_ascii_case(end))
        };
        if !s.contains('.') || local(".arpa") || local(".local") || s.parse::<IpAddr>().is_ok() {
            return None;
        }
        let start = s.len().saturating_sub(DESTINATION);
        let start = (start..=s.len()).find(|i| s.is_char_boundary(*i))?;
        let dots = if start > 0 { "..." } else { "" };
        // A replaced character can be longer than what it stands for.
        let end = clean(&s[start..], 3 * DESTINATION);
        Some(To::Name(format!("{dots}{}", end.to_lowercase())))
    }

    fn kind(&self) -> u8 {
        match self {
            To::Name(_) => 0,
            To::Address(_) => 1,
            To::Device(_) => 2,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Talk {
    pub to: To,
    #[serde(flatten)]
    pub days: Days,
}

/// A device was seen with addresses that cannot be its own.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Passing {
    pub first: i64,
    pub last: i64,
    pub(crate) watched_last: i64,
}

/// The record of one device, as in its file. Fields named "watched" hold the
/// engine's own clock, the others the time of the events.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Device {
    pub mac: Mac,
    /// What the owner calls it.
    pub label: Option<String>,
    /// When the owner confirmed it.
    pub confirmed: Option<i64>,
    pub first: i64,
    pub last: i64,
    pub(crate) watched_first: i64,
    pub(crate) watched_last: i64,
    /// Lines that said something about it.
    pub events: u64,
    pub names: Vec<Name>,
    pub addresses: Vec<Address>,
    pub passing: Option<Passing>,
    pub dhcp: Option<Dhcp>,
    /// With the time of the last event there.
    pub vlans: Vec<(u16, i64)>,
    pub services: Vec<Offer>,
    pub talks: Vec<Talk>,
    /// Services and destinations that found no room.
    pub not_kept: u64,
    /// The engine's own clock when this was written.
    pub(crate) watched: i64,
    /// The last line counted of each input.
    pub(crate) lines: BTreeMap<String, u64>,
}

/// Makes room in a full list by removing the entry with the smallest key.
fn trim<T, K: Ord>(v: &mut Vec<T>, max: usize, key: impl Fn(&T) -> K) {
    while v.len() > max {
        let oldest = (0..v.len()).min_by_key(|i| key(&v[*i]));
        v.remove(oldest.unwrap_or(0));
    }
}

/// Which of the entries can make way for one of `today`: none that was used
/// today, or a burst could push out what it wants to hide. Those seen on one
/// day only go first.
fn weakest<'a>(all: impl Iterator<Item = (usize, &'a Days)>, today: i32) -> Option<usize> {
    all.filter(|(_, d)| d.last < today)
        .min_by_key(|(_, d)| (d.last != d.first, d.last))
        .map(|(i, _)| i)
}

impl Days {
    fn on(day: i32, given: bool) -> Days {
        Days {
            first: day,
            last: day,
            given,
        }
    }

    fn see(&mut self, day: i32, given: bool) {
        self.first = self.first.min(day);
        self.last = self.last.max(day);
        self.given |= given;
    }
}

pub(crate) fn day_of(t: i64) -> i32 {
    i32::try_from(t.div_euclid(DAY)).unwrap_or(0)
}

impl Device {
    pub(crate) fn new(mac: Mac, t: i64, watched: i64) -> Device {
        Device {
            mac,
            label: None,
            confirmed: None,
            first: t,
            last: t,
            watched_first: watched,
            watched_last: watched,
            events: 0,
            names: vec![],
            addresses: vec![],
            passing: None,
            dhcp: None,
            vlans: vec![],
            services: vec![],
            talks: vec![],
            not_kept: 0,
            watched,
            lines: BTreeMap::new(),
        }
    }

    /// Whether it seems to pass on the traffic of others, as a router does.
    pub fn passes_on(&self, set: &Settings, watched: i64) -> bool {
        if set.not_routers.contains(&self.mac) {
            return false;
        }
        let lately = |p: &Passing| watched - p.watched_last < PASSING;
        set.routers.contains(&self.mac) || self.passing.as_ref().is_some_and(lately)
    }

    /// How long it keeps its place when somebody needs it, by the engine's
    /// clock. `None` is for ever.
    pub(crate) fn keeps_place_until(&self, set: &Settings) -> Option<i64> {
        if self.confirmed.is_some() {
            return None;
        }
        let around = self.watched_last - self.watched_first;
        let patience = if around >= LONG {
            i64::from(set.forget_days) * DAY
        } else {
            around.max(DAY)
        };
        Some(self.watched_last.saturating_add(patience))
    }

    /// The address it was given or is seen with at `t`.
    pub(crate) fn holds(&self, a: IpAddr, how: How, t: i64) -> Option<&Address> {
        let hits = self.addresses.iter();
        hits.filter(|x| x.addr == a && x.how == how && x.covers(t))
            .max_by_key(|x| x.from)
    }

    /// Notes an address for the time from `t` to `end`. `since` is when somebody
    /// else was given it last: a period from before that is over. Returns
    /// addresses that had to make way.
    pub(crate) fn hold(&mut self, new: Address, since: Option<i64>) -> Vec<IpAddr> {
        let goes_on = |x: &&mut Address| {
            x.addr == new.addr
                && x.how == new.how
                && new.from <= x.to.max(x.until.unwrap_or(0)).saturating_add(PERIOD)
                && new.to >= x.from.saturating_sub(PERIOD)
                && since.is_none_or(|s| s < x.from || s > new.from)
        };
        if let Some(x) = self.addresses.iter_mut().rev().find(goes_on) {
            x.from = x.from.min(new.from);
            if new.to >= x.to {
                x.to = new.to;
                x.until = new.until.or(x.until);
            }
            // It has it again.
            if new.until.is_some() || !x.given_up(new.to) {
                x.released = None;
            }
            return vec![];
        }
        let v4 = new.addr.is_ipv4();
        let before: Vec<IpAddr> = self.addresses.iter().map(|x| x.addr).collect();
        self.addresses.push(new);
        let (mut same, other): (Vec<_>, Vec<_>) = std::mem::take(&mut self.addresses)
            .into_iter()
            .partition(|x| x.addr.is_ipv4() == v4);
        trim(&mut same, ADDRESSES, |x| (x.how == How::Given, x.to));
        self.addresses = other;
        self.addresses.append(&mut same);
        let gone = |a: &IpAddr| !self.addresses.iter().any(|x| x.addr == *a);
        before.into_iter().filter(gone).collect()
    }

    /// The device gives an address back.
    pub(crate) fn release(&mut self, a: IpAddr, t: i64) {
        for x in self.addresses.iter_mut().filter(|x| x.addr == a) {
            x.released = x.released.max(Some(t));
        }
    }

    /// Whether it was seen with this address in the last days.
    pub(crate) fn knows(&self, a: IpAddr, t: i64) -> bool {
        let same = |x: &&Address| x.addr == a && x.how == How::Seen;
        let mut all = self.addresses.iter().filter(same);
        all.any(|x| x.from <= t && x.to >= t.saturating_sub(PERIOD))
    }

    /// Whether it was seen with this address before it was taken for a router.
    pub(crate) fn knew(&self, a: IpAddr, t: i64) -> bool {
        let before = |x: &Address| self.passing.as_ref().is_some_and(|p| x.from < p.first);
        self.holds(a, How::Seen, t).is_some_and(before)
    }

    /// Whether it was merely seen with so many addresses within a day of `t`
    /// that they cannot all be its own.
    pub(crate) fn too_many(&self, set: &Settings, t: i64) -> bool {
        let lately = |x: &&Address| x.how == How::Seen && x.to >= t.saturating_sub(DAY);
        let mut v4 = Vec::new();
        let mut nets: Vec<u128> = Vec::new();
        for x in self.addresses.iter().filter(lately) {
            match x.addr {
                // Link-local ones are never passed on.
                IpAddr::V4(a) if !a.is_link_local() && !v4.contains(&a) => v4.push(a),
                IpAddr::V6(a) if !a.is_unicast_link_local() => {
                    let net = a.to_bits() >> 64;
                    if !nets.contains(&net) {
                        nets.push(net);
                    }
                }
                _ => {}
            }
        }
        v4.len() >= set.router_addresses || nets.len() >= set.router_prefixes
    }

    pub(crate) fn name(&mut self, text: Option<&str>, by: NamedBy, t: i64) {
        let Some(text) = text
            .map(|s| clean(s.trim(), NAME))
            .filter(|s| !s.is_empty())
        else {
            return;
        };
        let same = |n: &&mut Name| n.by == by && n.text == text;
        if let Some(n) = self.names.iter_mut().find(same) {
            (n.first, n.last) = (n.first.min(t), n.last.max(t));
            return;
        }
        self.names.push(Name {
            text,
            by,
            first: t,
            last: t,
        });
        trim(&mut self.names, NAMES, |n| n.last);
    }

    pub(crate) fn vlan(&mut self, id: u16, t: i64) {
        match self.vlans.iter_mut().find(|v| v.0 == id) {
            Some(v) => v.1 = v.1.max(t),
            None => self.vlans.push((id, t)),
        }
        trim(&mut self.vlans, VLANS, |v| v.1);
    }

    pub(crate) fn offers(&mut self, proto: u8, port: u16, day: i32, given: bool) {
        let same = |o: &&mut Offer| (o.proto, o.port) == (proto, port);
        if let Some(o) = self.services.iter_mut().find(same) {
            return o.days.see(day, given);
        }
        if self.services.len() >= SERVICES {
            let all = self.services.iter().map(|o| &o.days).enumerate();
            let Some(i) = weakest(all, day) else {
                self.not_kept += 1;
                return;
            };
            self.services.remove(i);
        }
        let days = Days::on(day, given);
        self.services.push(Offer { proto, port, days });
    }

    pub(crate) fn talks_to(&mut self, to: To, day: i32, given: bool, max: usize) {
        if let Some(x) = self.talks.iter_mut().find(|x| x.to == to) {
            return x.days.see(day, given);
        }
        let same = |x: &(usize, &Talk)| x.1.to.kind() == to.kind();
        if self.talks.iter().enumerate().filter(same).count() >= max {
            let all = self.talks.iter().enumerate().filter(same);
            let Some(i) = weakest(all.map(|(i, x)| (i, &x.days)), day) else {
                self.not_kept += 1;
                return;
            };
            self.talks.remove(i);
        }
        let days = Days::on(day, given);
        self.talks.push(Talk { to, days });
    }

    /// Drops destinations with no contact since `day`.
    pub(crate) fn drop_talks(&mut self, day: i32) -> bool {
        let n = self.talks.len();
        self.talks.retain(|x| x.days.last >= day);
        n != self.talks.len()
    }
}
