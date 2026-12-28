//! What is kept of one device.

use crate::news::{Basis, Fact, Known, News};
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
/// For how long an address is remembered to be that of a device.
pub(crate) const HELD: i64 = 30 * DAY;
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
}

impl Address {
    /// Whether the device may be using it at `t`: the lease runs, or it was
    /// there within the last day and not only while a lease ran that is over.
    pub(crate) fn live(&self, t: i64) -> bool {
        let used = self.to >= t.saturating_sub(DAY);
        // Clocks of the tools differ a little.
        self.from <= t.saturating_add(5 * crate::SECOND)
            && match self.until {
                Some(u) => u > t || used && self.to > u,
                None => used,
            }
    }

    /// Whether [`Address::live`] holds at any time from `from` to `to`.
    fn overlaps(&self, from: i64, to: i64) -> bool {
        // The latest time at which it can hold that is not after `to`.
        let t = self.end().min(to);
        t >= from && self.live(t)
    }

    /// The last time at which [`Address::live`] can hold.
    fn end(&self) -> i64 {
        match self.until {
            Some(u) if self.to <= u => u.saturating_sub(1),
            _ => self.to.saturating_add(DAY),
        }
    }
}

/// Whose an address is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Whose {
    /// Only this device has it, and was given it.
    Given(Mac),
    /// Only this device was seen with it, and nobody was given it.
    Seen(Mac),
    /// More than one may be using it. Then it is nobody's.
    Disputed,
    Unknown,
}

/// Whose `a` is at `t`. This is the only place that decides it, and it knows no
/// excuse: a device that seems to be a router, or to have given the address
/// back, still counts, because one forged packet is enough for either.
pub(crate) fn whose<'a>(all: impl Iterator<Item = &'a Device>, a: IpAddr, t: i64) -> Whose {
    let mut users = all.filter_map(|d| Some((d.mac, d.uses(a, t)?)));
    match (users.next(), users.next()) {
        (Some((m, How::Given)), None) => Whose::Given(m),
        (Some((m, How::Seen)), None) => Whose::Seen(m),
        (Some(_), Some(_)) => Whose::Disputed,
        (None, _) => Whose::Unknown,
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
    #[serde(default, skip_serializing_if = "Known::is_default")]
    pub(crate) known: Known,
}

/// The host name in a text, without a port and the dot at the end. Anything that
/// is none is refused, because an address kept as a name would get past the rules
/// for guests, and there are many ways to write one. A name does not end in a
/// number: programs read that as an address (URL standard, "ends in a number").
fn host_name(s: &str) -> Option<&str> {
    let s = s.trim();
    let s = match s.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|c| c.is_ascii_digit()) => host,
        _ => s,
    };
    let s = s.strip_suffix('.').unwrap_or(s);
    let fits = |c: u8| c.is_ascii_alphanumeric() || c == b'-' || c == b'_';
    let label = |l: &str| !l.is_empty() && l.bytes().all(fits);
    let (_, last) = s.rsplit_once('.')?;
    let hex = last.strip_prefix("0x").or(last.strip_prefix("0X"));
    let number = last.bytes().all(|c| c.is_ascii_digit())
        || hex.is_some_and(|h| h.bytes().all(|c| c.is_ascii_hexdigit()));
    (s.split('.').all(label) && !number).then_some(s)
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
        let s = host_name(s)?.to_ascii_lowercase();
        if s.ends_with(".arpa") || s.ends_with(".local") {
            return None;
        }
        let start = s.len().saturating_sub(DESTINATION);
        let dots = if start > 0 { "..." } else { "" };
        Some(To::Name(format!("{dots}{}", &s[start..])))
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
    #[serde(default, skip_serializing_if = "Known::is_default")]
    pub(crate) known: Known,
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
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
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
    /// Services, destinations and addresses that found no room.
    pub not_kept: u64,
    /// Until when it may have used an IPv4 address for which there is no room in
    /// `addresses`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) others_until: Option<i64>,
    /// The owner says that it does one thing only, as a camera does.
    #[serde(default)]
    pub single: bool,
    /// What kind of device it is, one of [`tw_profile::kinds`]. Only the owner says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// What has to be told about it.
    #[serde(default, skip_serializing_if = "News::is_default")]
    pub(crate) news: News,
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
/// If all were, one that rests on less than the new one does, if that is known.
fn weakest<'a>(
    all: impl Iterator<Item = (usize, &'a Days, Basis)> + Clone,
    today: i32,
    basis: Option<Basis>,
) -> Option<usize> {
    let old = all.clone().filter(|(_, d, _)| d.last < today);
    let old = old.min_by_key(|(_, d, _)| (d.last != d.first, d.last));
    let less = all.filter(|(_, d, b)| Some(*b) < basis && d.first == today);
    old.or_else(|| less.min_by_key(|x| x.2)).map(|(i, _, _)| i)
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
            others_until: None,
            single: false,
            kind: None,
            news: News::default(),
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

    /// Whether it may be using an address at `t`, and how that is known.
    pub(crate) fn uses(&self, a: IpAddr, t: i64) -> Option<How> {
        let live = self.addresses.iter().filter(|x| x.addr == a && x.live(t));
        live.map(|x| x.how).max_by_key(|h| *h == How::Given)
    }

    /// Whether it may have been using an address at any time from `from` to `to`.
    pub fn used(&self, a: IpAddr, from: i64, to: i64) -> bool {
        let mut all = self.addresses.iter();
        all.any(|x| x.addr == a && x.overlaps(from, to))
    }

    /// Whether it may have used IPv4 addresses that are not known, between `from` and `to`.
    pub(crate) fn used_others(&self, from: i64, to: i64) -> bool {
        self.first <= to && self.others_until.is_some_and(|t| t >= from)
    }

    /// Notes an address that is not in the list, or no longer.
    fn lose(&mut self, a: &Address) {
        if a.addr.is_ipv4() {
            self.others_until = self.others_until.max(Some(a.end()));
        }
    }

    /// Whether it had a lease for the address lately.
    pub(crate) fn leased(&self, a: IpAddr, t: i64) -> bool {
        let end = |x: &Address| x.to.max(x.until.unwrap_or(0));
        let mut all = self.addresses.iter();
        all.any(|x| x.addr == a && x.how == How::Given && end(x) >= t.saturating_sub(DAY))
    }

    /// Whether it was seen with the address in the last days, without a lease.
    pub(crate) fn seen(&self, a: IpAddr, t: i64) -> bool {
        let same = |x: &Address| x.addr == a && x.how == How::Seen;
        let mut all = self.addresses.iter();
        all.any(|x| same(x) && x.to >= t.saturating_sub(PERIOD))
    }

    /// Whether it had the address before it was taken for a router. Using it
    /// on is no sign that it is one.
    pub(crate) fn had(&self, a: IpAddr, t: i64) -> bool {
        let first = self.passing.as_ref().map_or(i64::MAX, |p| p.first);
        let mut all = self.addresses.iter();
        all.any(|x| x.addr == a && x.from < first && x.to >= t.saturating_sub(PERIOD))
    }

    /// Notes that it has an address. Returns addresses that had to make way.
    pub(crate) fn hold(&mut self, new: Address) -> Vec<IpAddr> {
        // A lease that has been over for longer was another period.
        let gap = if new.how == How::Given { DAY } else { PERIOD };
        let goes_on = |x: &&mut Address| {
            x.addr == new.addr
                && x.how == new.how
                && new.from <= x.to.max(x.until.unwrap_or(0)).saturating_add(gap)
                && new.to >= x.from.saturating_sub(gap)
        };
        if let Some(x) = self.addresses.iter_mut().rev().find(goes_on) {
            x.from = x.from.min(new.from);
            if new.to >= x.to {
                x.to = new.to;
            }
            // Never sooner: anybody can say so in the server's name.
            x.until = x.until.max(new.until);
            return vec![];
        }
        let v4 = new.addr.is_ipv4();
        let same = |x: &Address| x.addr.is_ipv4() == v4;
        let mut gone = Vec::new();
        if self.addresses.iter().filter(|x| same(x)).count() >= ADDRESSES {
            // A burst of others must not hide whose an address is. So of those
            // that may be in use only one makes way for one that is given: the
            // last of those that were merely seen, if they have over half.
            let old = || self.addresses.iter().enumerate().filter(|(_, x)| same(x));
            let over = old().filter(|(_, x)| !x.live(new.to));
            // One that it had for longer is kept, or somebody could make the
            // record forget it to use it himself. Unless there are many.
            let long = |x: &Address| {
                x.to - x.from >= DAY && x.to.max(x.until.unwrap_or(0)) >= new.to - HELD
            };
            let few = old().filter(|(_, x)| long(x)).count() <= ADDRESSES / 2;
            let over = over.filter(|(_, x)| !(few && long(x)));
            let over = over.min_by_key(|(_, x)| (x.how == How::Given, x.to));
            let seen = || old().filter(|(_, x)| x.how == How::Seen);
            let may = new.how == How::Given && seen().count() > ADDRESSES / 2;
            let seen = seen().filter(|_| may);
            let Some((i, _)) = over.or_else(|| seen.max_by_key(|(_, x)| x.from)) else {
                self.not_kept += 1;
                self.lose(&new);
                return gone;
            };
            let a = self.addresses.remove(i);
            self.lose(&a);
            let a = a.addr;
            if a != new.addr && !self.addresses.iter().any(|x| x.addr == a) {
                gone.push(a);
            }
        }
        self.addresses.push(new);
        gone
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

    /// Notes a service. `None` if there is no room for it.
    pub(crate) fn offers(
        &mut self,
        proto: u8,
        port: u16,
        day: i32,
        given: bool,
        basis: Option<Basis>,
    ) -> Option<Fact<'_>> {
        let same = |o: &Offer| (o.proto, o.port) == (proto, port);
        let old = self.services.iter().position(same);
        if old.is_none() && self.services.len() >= SERVICES {
            let all = self.services.iter().enumerate();
            let all = all.map(|(i, o)| (i, &o.days, o.known.basis));
            let Some(i) = weakest(all, day, basis) else {
                self.not_kept += 1;
                return None;
            };
            self.services.remove(i);
        }
        let i = old.unwrap_or_else(|| {
            self.services.push(Offer {
                proto,
                port,
                days: Days::on(day, given),
                known: Known::default(),
            });
            self.services.len() - 1
        });
        let o = &mut self.services[i];
        o.days.see(day, given);
        Some(Fact {
            known: &mut o.known,
            days: o.days,
            new: old.is_none(),
        })
    }

    /// Notes a destination. `None` if there is no room for it.
    pub(crate) fn talks_to(
        &mut self,
        to: To,
        day: i32,
        given: bool,
        max: usize,
        basis: Option<Basis>,
    ) -> Option<Fact<'_>> {
        let old = self.talks.iter().position(|x| x.to == to);
        let same = |x: &(usize, &Talk)| x.1.to.kind() == to.kind();
        if old.is_none() && self.talks.iter().enumerate().filter(same).count() >= max {
            let all = self.talks.iter().enumerate().filter(same);
            let all = all.map(|(i, x)| (i, &x.days, x.known.basis));
            let Some(i) = weakest(all, day, basis) else {
                self.not_kept += 1;
                return None;
            };
            self.talks.remove(i);
        }
        let i = old.unwrap_or_else(|| {
            self.talks.push(Talk {
                to,
                days: Days::on(day, given),
                known: Known::default(),
            });
            self.talks.len() - 1
        });
        let x = &mut self.talks[i];
        x.days.see(day, given);
        Some(Fact {
            known: &mut x.known,
            days: x.days,
            new: old.is_none(),
        })
    }

    /// Drops destinations with no contact since `day`.
    pub(crate) fn drop_talks(&mut self, day: i32) -> bool {
        let n = self.talks.len();
        self.talks.retain(|x| x.days.last >= day);
        n != self.talks.len()
    }
}
