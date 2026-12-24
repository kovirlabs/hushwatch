//! What of the record is told, and how. Log only.
//!
//! | Rule | About | One report covers |
//! | --- | --- | --- |
//! | `new_device` | a device never seen before | itself; those with a made-up address, those shown only by lone packets, and more than a few in a day: all of a day |
//! | `new_contact` | other devices it has not reached before | the device and a day |
//! | `new_service` | ports on which it has not answered before | the device and a day |
//! | `device_conflict` | it is in two places, or begins to pass on traffic | the device and a day |
//! | `device_conflict` | addresses used by another device than before | all of a day |
//! | `new_destination` | names it has not asked for before, if it has a single purpose | the device and a day |
//! | `devices_learned` | whose learning is over | all of a week |
//! | `devices_full` | there was no place for a device | a day |

use crate::device::{Days, Device, How, LONG, NamedBy, To, Whose, day_of};
use crate::guests::link_local;
use crate::news::{
    self, Basis, COVERS, Case, Fact, Gate, Group, Item, Known, Routes, Take, What, Where, between,
    covers,
};
use crate::register::{Contact, End, Pass, Register};
use crate::{DAY, SECOND};
use serde_json::{Value, json};
use std::cmp::Reverse;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tw_event::{Event, Mac, proto};
use tw_rules::{Confidence, Detection};

/// How long a new device, or one with the address of another, is watched before
/// it is told: its name and its lease may come after its first packet.
const SETTLE: i64 = 600 * SECOND;
/// The same if nothing but lone packets shows it.
const FAINT: i64 = 3600 * SECOND;
/// New devices told one by one in a day.
const FEW: usize = 5;
/// For how long an address is remembered to be that of another device.
const HELD: i64 = 30 * DAY;
/// If an input is silent for longer, what is usual there is learned anew.
const AWAY: i64 = 15 * DAY;
/// From here on ports are drawn at random.
const RANDOM: u16 = 32768;
/// A report that grows is stored again after this long.
const AGAIN: Duration = Duration::from_secs(300);
/// Things named in a report about many devices.
const VALUES: usize = 20;

/// What a line can tell of. Each is learned for itself, for each input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Lease = 0,
    Contact = 1,
    Name = 2,
}

/// Reports for the index, and what to note when they are stored.
#[derive(Default)]
pub struct Handed {
    pub reports: Vec<Detection>,
    marks: Vec<Mark>,
}

enum Mark {
    /// Of a device, or of the whole.
    Case(Option<Mac>, What, i64, u64),
    Part(Mac, Group, i64, u64),
}

/// What an event is told as: enough to find it again, and nothing about others.
fn seen(p: &Pass, from: Option<IpAddr>, to: Option<IpAddr>, port: Option<u16>) -> Value {
    json!({
        "source": p.event.source.name(),
        "kind": tw_event::clean(&p.event.kind, 32),
        "id": p.event.source_id.as_deref().map(|i| tw_event::clean(i, 64)),
        "at_micros": p.t,
        "from": from,
        "to": to,
        "port": port,
        "rests_on": p.basis.text(),
    })
}

/// What a line of names rests on.
pub(crate) fn basis_of_names(e: &Event) -> Basis {
    let tcp = e.flow.is_some_and(|f| f.proto == proto::TCP);
    if tcp && e.kind != "dns" {
        Basis::Connection
    } else {
        Basis::Packet
    }
}

fn plural(n: u64, one: &str, more: &str) -> String {
    if n == 1 {
        format!("one {one}")
    } else {
        format!("{n} {more}")
    }
}

impl Register {
    /// Takes note that an input speaks, and returns whether it has been heard
    /// for long enough to know what is new.
    pub(crate) fn hear(&mut self, input: &str, kind: Kind, t: i64, now: Instant) -> bool {
        if !self.set.reports {
            return false;
        }
        let ears = &mut self.general.it.ears;
        if !ears.contains_key(input) {
            ears.insert(input.into(), Default::default());
            self.general.touch(now);
        }
        let Some(ears) = self.general.it.ears.get_mut(input) else {
            return false;
        };
        let ear = &mut ears[kind as usize];
        // Leases are renewed about once a day, by few devices.
        let quiet = if kind == Kind::Lease { 4 * DAY } else { DAY };
        ear.hear(t, self.wall, LONG, quiet, AWAY);
        ear.open(LONG)
    }

    /// Whether leases are heard, so that a missing one says something.
    fn leases_heard(&self) -> bool {
        let mut all = self.general.it.ears.values();
        all.any(|e| e[Kind::Lease as usize].open(LONG))
    }

    fn gate(&self, d: &Device, open: bool, talks: bool) -> Gate {
        if d.news.learning(self.watched, talks) {
            Gate::Learning
        } else if open {
            Gate::Open
        } else {
            Gate::Deaf
        }
    }

    /// How a device is called in a report. Its own words are marked as such.
    fn called(&self, m: Mac) -> String {
        let Some(d) = self.get(m) else {
            return m.to_string();
        };
        if let Some(l) = &d.label {
            return format!("{m} ({l})");
        }
        let own = d.names.iter().filter(|n| n.by == NamedBy::Itself);
        match own.max_by_key(|n| n.last) {
            Some(n) => format!("{m} (calls itself {:?})", n.text),
            None => m.to_string(),
        }
    }

    /// Notes that the line shows this device.
    pub(crate) fn shown(d: &mut Device, p: &Pass, watched: i64) {
        let n = &mut d.news;
        if n.deaf && p.open {
            n.deaf = false;
            if p.t - d.first < DAY {
                n.waits = Some(watched);
            }
        }
        if p.basis > n.basis {
            (n.basis, n.at) = (p.basis, p.t);
            if n.faint && n.basis >= Basis::Answered {
                n.faint = false;
                n.waits = Some(watched);
            }
        }
    }

    /// Prepares a new record for its reports.
    pub(crate) fn begin(&self, d: &mut Device, p: &Pass) {
        let n = &mut d.news;
        n.since = Some(self.watched);
        (n.basis, n.at) = (p.basis, p.t);
        if self.set.routers.contains(&d.mac) {
            return;
        }
        n.deaf = !p.open;
        n.waits = p.open.then_some(self.watched);
    }

    /// Whether what is seen with this device can be of others behind it, and
    /// that is normal.
    fn stands_before(&self, d: &Device, given: bool) -> bool {
        !given && d.news.routes == Routes::Normal && d.passes_on(&self.set, self.watched)
    }

    /// Whether it is unclear that this address is that of the device.
    fn doubt(&self, m: Mac, given: bool, a: IpAddr, t: i64) -> bool {
        !given && self.passes_on(m) || self.whose(a, t) == Whose::Disputed
    }

    /// The other devices that may be using an address.
    fn users(&self, a: IpAddr, t: i64) -> Vec<Mac> {
        let all = self.by_addr.get(&a).map_or(&[][..], |v| v);
        let uses = |m: &&Mac| self.get(**m).is_some_and(|d| d.uses(a, t).is_some());
        all.iter().filter(uses).copied().collect()
    }

    /// How a destination is known that is now written down in another way: an
    /// address of which it has become known whose it is, or the other way round.
    fn same_place(&self, m: Mac, to: &To, a: IpAddr, t: i64) -> Option<Known> {
        let d = self.get(m)?;
        let known = |x: &To| d.talks.iter().find(|k| k.to == *x);
        if known(to).is_some() {
            return None;
        }
        match to {
            To::Device(s) => {
                let k = known(&To::Address(a))?;
                let s = self.get(*s)?;
                let then = |x: &&crate::Address| {
                    x.addr == a && day_of(x.from) <= k.days.last && day_of(x.to) >= k.days.first
                };
                s.addresses.iter().find(then).map(|_| k.known)
            }
            To::Address(_) => {
                // In dispute, the one that has had it for longest. Any other
                // may be there because of a forged packet, to hide this.
                let since = |m: &Mac| {
                    let own = self.get(*m).into_iter().flat_map(|d| &d.addresses);
                    let from = own.filter(|x| x.addr == a).map(|x| x.from);
                    from.min().unwrap_or(i64::MAX)
                };
                let first = self.users(a, t).into_iter().min_by_key(since)?;
                known(&To::Device(first)).map(|k| k.known)
            }
            To::Name(_) => None,
        }
    }

    /// Writes down that `m` has reached something, and tells it if it is new.
    pub(crate) fn reaches(
        &mut self,
        p: &mut Pass,
        new_line: bool,
        c: &Contact,
        (m, given): (Mac, bool),
        to: To,
    ) {
        let (from, at) = (c.ends[0].addr, c.ends[1].addr);
        let (day, max) = (day_of(p.end), self.set.destinations);
        let tell = self.set.reports && (matches!(to, To::Device(_)) || self.inside(at));
        let before = self.same_place(m, &to, at, p.t).filter(|_| tell);
        let doubt = self.doubt(m, given, from, p.t);
        let who = match &to {
            To::Device(s) => format!("{} at {at}", self.called(*s)),
            _ if self.whose(at, p.t) == Whose::Disputed => {
                format!("{at}, which more than one device uses")
            }
            _ => format!("{at}, which is of no known device"),
        };
        let key = match &to {
            To::Device(s) => s.to_string(),
            _ => at.to_string(),
        };
        let macs = match &to {
            To::Device(s) => vec![*s],
            _ => vec![],
        };
        let gate = self.get(m).map(|d| {
            let tell = tell && !self.stands_before(d, given);
            tell.then(|| self.gate(d, p.open, true))
        });
        let Some(d) = self.visit(p, new_line, m, false) else {
            return;
        };
        let fact = d.talks_to(to, day, given, max);
        let Some(gate) = gate.flatten() else { return };
        let item = || Item {
            key,
            text: format!("{who}, {}", port_text(c.proto, c.port.unwrap_or(0))),
            basis: p.basis,
            doubt,
            macs,
            addrs: vec![at],
            seen: seen(p, Some(from), Some(at), c.port),
        };
        let told = learn(fact, before, gate, p.basis, day);
        tell_it(d, What::Contact, p.t, told, item);
    }

    /// Writes down that `m` offers something, and tells it if it is new.
    pub(crate) fn serves(
        &mut self,
        p: &mut Pass,
        new_line: bool,
        c: &Contact,
        (m, given): (Mac, bool),
        port: u16,
    ) {
        let day = day_of(p.end);
        let at = c.ends[1].addr;
        let doubt = self.doubt(m, given, at, p.t);
        let gate = self.get(m).map(|d| {
            let tell = self.set.reports && !self.stands_before(d, given);
            tell.then(|| self.gate(d, p.open, false))
        });
        let Some(d) = self.visit(p, new_line, m, false) else {
            return;
        };
        // Some programs answer on another port each time. The first such port
        // is told, and stands for all.
        let random = |o: &&crate::Offer| o.port >= RANDOM && o.proto == c.proto;
        let before = d.services.iter().filter(random).map(|o| o.known);
        let before = before.max_by_key(|k| (k.sure, !k.deaf));
        let before = before.filter(|_| port >= RANDOM);
        let fact = d.offers(c.proto, port, day, given);
        let Some(gate) = gate.flatten() else { return };
        let text = port_text(c.proto, port);
        let item = || Item {
            key: text.clone(),
            text: format!("{text} at {at}"),
            basis: p.basis,
            doubt,
            macs: vec![],
            addrs: vec![at],
            // Who asked is not said: it is not what this is about.
            seen: seen(p, None, Some(at), Some(port)),
        };
        let told = learn(fact, before, gate, p.basis, day);
        tell_it(d, What::Service, p.t, told, item);
    }

    /// Writes down the names `m` asked for, and tells those that are new if it
    /// has a single purpose.
    pub(crate) fn asks(&mut self, p: &mut Pass, (m, given): (Mac, bool), from: IpAddr) {
        let (day, max) = (day_of(p.end), self.set.destinations);
        let doubt = self.doubt(m, given, from, p.t);
        let gate = self.get(m).map(|d| {
            let tell = self.set.reports && !self.stands_before(d, given);
            // What others ask for is learned and never told, so that it is
            // known when they are marked later.
            let g = if d.single {
                self.gate(d, p.open, true)
            } else {
                Gate::Learning
            };
            tell.then_some(g)
        });
        let e = p.event;
        let Some(d) = self.visit(p, false, m, false) else {
            return;
        };
        for to in e.domains.iter().filter_map(|n| To::name(n)) {
            let To::Name(name) = to.clone() else { continue };
            let fact = d.talks_to(to, day, given, max);
            let Some(gate) = gate.flatten() else { continue };
            let item = || Item {
                key: name.clone(),
                text: name,
                basis: p.basis,
                doubt,
                macs: vec![],
                addrs: vec![from],
                seen: seen(p, Some(from), None, None),
            };
            let told = learn(fact, None, gate, p.basis, day);
            tell_it(d, What::Name, p.t, told, item);
        }
    }

    /// Names were asked for from an address that more than one device uses. They
    /// may be those of somebody else, so only that is told.
    pub(crate) fn unclear(&mut self, p: &Pass, from: IpAddr) {
        if !self.set.reports || !p.open {
            return;
        }
        for m in self.users(from, p.t) {
            let watched = self.watched;
            let Some(k) = self.devices.get_mut(&m) else {
                continue;
            };
            let d = &mut k.it;
            let new = |to: To| !d.talks.iter().any(|x| x.to == to);
            let mut names = p.event.domains.iter().filter_map(|n| To::name(n));
            if !d.single || d.news.learning(watched, true) || !names.any(new) {
                continue;
            }
            if d.news.tell_unclear(from, p.t) {
                let item = Item {
                    key: from.to_string(),
                    text: format!(
                        "names it never asked for, from {from}, which another device uses too; they are not listed, as they may be of that one"
                    ),
                    basis: p.basis,
                    doubt: true,
                    macs: vec![],
                    addrs: vec![from],
                    seen: seen(p, Some(from), None, None),
                };
                news::add(&mut d.news.cases, What::Name, p.t, COVERS, Some(item));
                k.touch(p.now);
            }
        }
    }

    /// `m` begins to pass on traffic from outside.
    pub(crate) fn routes(&mut self, p: &Pass, m: Mac, a: IpAddr) {
        let listed = self.set.routers.contains(&m);
        let Some(k) = self.devices.get_mut(&m).filter(|_| self.set.reports) else {
            return;
        };
        let n = &mut k.it.news;
        if n.routes != Routes::No {
            return;
        }
        // One that is about to be told as new is told with that.
        if listed || !p.open || n.waits.is_some() {
            // A lone packet does not make it normal.
            if listed || p.basis >= Basis::Answered {
                n.routes = Routes::Normal;
            }
            return;
        }
        n.routes = Routes::Told;
        let item = Item {
            key: "routes".into(),
            text: "was seen with addresses that cannot be its own, as a router is, or somebody who gets between others and their router".into(),
            basis: p.basis,
            doubt: false,
            macs: vec![],
            addrs: vec![a],
            seen: seen(p, None, None, None),
        };
        news::add(&mut n.cases, What::Conflict, p.t, COVERS, Some(item));
    }

    /// Looks whether `m`, which was just seen with this address, is in two
    /// places, or uses the address of another. Call it before that is noted.
    pub(crate) fn placed(&mut self, p: &Pass, m: Mac, e: End, vlan: Option<u16>) {
        let fresh = p.fresh.contains(&(m, true));
        let listed = self.set.routers.contains(&m);
        if !self.set.reports || !fresh || listed || link_local(e.addr) {
            return;
        }
        if self.passes_on(m) && self.get(m).is_some_and(|d| d.news.routes != Routes::No) {
            return;
        }
        self.clash(p, m, e.addr);
        // Lone packets of somebody else would look the same, and whoever has
        // copied the address of a device wants more than to send some.
        if p.basis < Basis::Answered {
            return;
        }
        let tell = (self.get(m)).is_some_and(|d| self.gate(d, p.open, false) == Gate::Open);
        let Some(k) = self.devices.get_mut(&m) else {
            return;
        };
        let n = &mut k.it.news;
        let v4 = e.addr.is_ipv4().then_some(Where::Address(e.addr));
        for at in [vlan.map(Where::Vlan), v4].into_iter().flatten() {
            let Some(other) = n.spot(at, p.t, tell, p.basis.sure()) else {
                continue;
            };
            let item = Item {
                key: format!("{at} {other}"),
                text: format!("was at {at} and at {other} at the same time"),
                basis: p.basis,
                doubt: false,
                macs: vec![],
                addrs: [at, other]
                    .into_iter()
                    .filter_map(|w| match w {
                        Where::Address(a) => Some(a),
                        Where::Vlan(_) => None,
                    })
                    .collect(),
                seen: seen(p, Some(e.addr), None, None),
            };
            news::add(&mut n.cases, What::Conflict, p.t, COVERS, Some(item));
        }
    }

    fn clash(&mut self, p: &Pass, m: Mac, a: IpAddr) {
        // First and last use, and whether it was given the address.
        let use_of = |x: Mac| {
            let d = self.get(x)?;
            let own = d.addresses.iter().filter(|h| h.addr == a);
            let given = own.clone().any(|h| h.how == How::Given);
            // What is seen beside a router is of others.
            if !given && d.passes_on(&self.set, self.watched) {
                return None;
            }
            let first = own.clone().map(|h| h.from).min()?;
            Some((first, own.map(|h| h.to).max()?))
        };
        let mine = use_of(m);
        let others = self.by_addr.get(&a).cloned().unwrap_or_default();
        let others = others.into_iter().filter(|o| *o != m);
        let others = others.filter(|o| !self.set.routers.contains(o));
        let uses = others.filter_map(|o| use_of(o).map(|u| (u.0, o, u.1)));
        // Whoever has had it for longest is the one it belongs to, as far as
        // anybody can tell.
        let Some((first, o, last)) = uses.filter(|u| u.2 >= p.t - HELD).min() else {
            return;
        };
        let both = mine.is_some_and(|u| between(u.1, last, p.t));
        let (who, of) = match mine {
            Some(u) if u.0 < first => (o, m),
            _ => (m, o),
        };
        let Some(n) = self.get(who).map(|d| &d.news) else {
            return;
        };
        // A connection proves something only about who made it.
        let sure = if who == m {
            p.basis.sure()
        } else {
            n.connected(a)
        };
        let again = sure && n.taken.iter().any(|t| t.0 == a);
        if !(mine.is_none() || both || again) || !n.untold(a, sure) {
            return;
        }
        let watched = self.watched;
        let Some(k) = self.devices.get_mut(&who) else {
            return;
        };
        let n = &mut k.it.news;
        if !p.open {
            n.tell_taken(a, sure);
        } else if let Some(t) = n.takes.iter_mut().find(|t| t.addr == a) {
            (t.both, t.sure) = (t.both || both, t.sure || sure);
        } else if n.takes.len() < VALUES {
            n.takes.push(Take {
                addr: a,
                of,
                at: p.t,
                since: watched,
                both: both || again,
                sure,
            });
        }
        k.touch(p.now);
    }

    /// Where a report about several devices began that covers `t`.
    fn start_of(&self, g: Group, t: i64) -> i64 {
        let parts = self.devices().flat_map(|d| &d.news.parts);
        let same = parts.filter(|p| p.group == g && covers(p.start, g.covers(), t));
        same.map(|p| p.start).min().unwrap_or(t)
    }

    /// Decides what has waited for long enough.
    pub(crate) fn settle(&mut self, now: Instant) {
        if !self.set.reports {
            return;
        }
        let watched = self.watched;
        let ripe = |d: &Device| {
            let n = &d.news;
            let long = |s: i64| watched - s >= SETTLE;
            n.waits.is_some_and(long) || n.takes.iter().any(|t| long(t.since)) || learned(d)
        };
        let mut all: Vec<_> = self.devices().filter(|d| ripe(d)).collect();
        all.sort_by_key(|d| (d.news.at, d.mac));
        let all: Vec<Mac> = all.into_iter().map(|d| d.mac).collect();
        for m in all {
            self.settle_new(m, now);
            self.settle_takes(m, now);
            if self.get(m).is_some_and(learned) {
                let start = self.start_of(Group::Learned, self.wall);
                let wall = self.wall;
                self.change(m, now, |d| {
                    d.news.learned = true;
                    if d.news.routes == Routes::Told {
                        d.news.routes = Routes::Normal;
                    }
                    let sure = d.news.basis >= Basis::Answered;
                    d.news.part(Group::Learned, start, wall, sure, None);
                });
            }
        }
    }

    fn change(&mut self, m: Mac, now: Instant, f: impl FnOnce(&mut Device)) {
        if let Some(k) = self.devices.get_mut(&m) {
            f(&mut k.it);
            k.touch(now);
        }
    }

    fn settle_new(&mut self, m: Mac, now: Instant) {
        let Some(d) = self.get(m) else { return };
        let Some(waited) = d.news.waits.map(|w| self.watched - w) else {
            return;
        };
        let (at, basis) = (d.news.at, d.news.basis);
        let faint = basis < Basis::Answered;
        if d.confirmed.is_some() {
            return self.change(m, now, |d| d.news.waits = None);
        }
        if waited < if faint { FAINT } else { SETTLE } {
            return;
        }
        let lately = |c: &Case| c.what == What::Device && covers(c.start, DAY, at);
        let told = self
            .devices()
            .filter(|d| d.news.cases.iter().any(lately))
            .count();
        let group = if faint {
            Some(Group::Faint)
        } else if m.is_local() {
            Some(if self.changed_address(d) {
                Group::Changed
            } else {
                Group::MadeUp
            })
        } else {
            (told >= FEW).then_some(Group::Many)
        };
        if let Some(g) = group {
            let start = self.start_of(g, at);
            return self.change(m, now, |d| {
                (d.news.waits, d.news.faint) = (None, faint);
                d.news.part(g, start, at, !faint, None);
            });
        }
        let item = Item {
            key: "new".into(),
            text: self.portrait(d),
            basis,
            doubt: false,
            macs: vec![],
            addrs: vec![],
            seen: json!({"at_micros": at, "rests_on": basis.text()}),
        };
        self.change(m, now, |d| {
            d.news.waits = None;
            news::add(&mut d.news.cases, What::Device, at, COVERS, Some(item));
        });
    }

    /// Whether it calls itself like one that was gone when it came, and that had
    /// made up its address, too.
    fn changed_address(&self, d: &Device) -> bool {
        let own = |d: &Device| -> Vec<String> {
            let own = d.names.iter().filter(|n| n.by == NamedBy::Itself);
            own.map(|n| n.text.to_lowercase()).collect()
        };
        let names = own(d);
        self.devices().any(|o| {
            o.mac != d.mac
                && o.mac.is_local()
                && o.last <= d.first + SETTLE
                && own(o).iter().any(|n| names.contains(n))
        })
    }

    fn settle_takes(&mut self, m: Mac, now: Instant) {
        let heard = self.leases_heard();
        let Some(d) = self.get(m) else { return };
        let ripe = |t: &Take| self.watched - t.since >= SETTLE;
        let ripe: Vec<Take> = d.news.takes.iter().filter(|t| ripe(t)).cloned().collect();
        for t in ripe {
            // A server passes addresses on. That both go on using it is
            // another matter.
            let leased = self.get(m).is_some_and(|d| d.leased(t.addr, t.at));
            let tell = t.both || heard && !leased;
            let start = self.start_of(Group::Takes, t.at);
            self.change(m, now, |d| {
                d.news.takes.retain(|x| x.addr != t.addr);
                if tell {
                    let of = Some((t.addr, t.of));
                    d.news.tell_taken(t.addr, t.sure);
                    d.news.part(Group::Takes, start, t.at, t.sure, of);
                }
            });
        }
    }

    /// One line about a device for somebody who does not know it.
    fn portrait(&self, d: &Device) -> String {
        let mut s = self.called(d.mac);
        if d.confirmed.is_some() {
            s += ", confirmed";
        }
        let router = d.passes_on(&self.set, self.watched);
        let own = |a: &&crate::Address| a.how == How::Given || !router;
        if let Some(a) = d.addresses.iter().filter(own).max_by_key(|a| a.to) {
            s += &format!(", at {}", a.addr);
            if self.whose(a.addr, a.to) == Whose::Disputed {
                s += " (another device uses it too)";
            }
        }
        if let Some((v, _)) = d.vlans.iter().max_by_key(|v| v.1) {
            s += &format!(", VLAN {v}");
        }
        if router {
            s += ", passes on traffic of others";
        }
        s
    }

    fn habits(&self, d: &Device) -> String {
        let mut s = self.portrait(d);
        let devices = |t: &&crate::Talk| matches!(t.to, To::Device(_));
        let n = d.talks.iter().filter(devices).count() as u64;
        s += &format!(
            ", has reached {}",
            plural(n, "other device", "other devices")
        );
        let mut ports: Vec<_> = d.services.iter().map(|o| (o.proto, o.port)).collect();
        ports.sort();
        let all: Vec<String> = ports.iter().take(5).map(|o| port_text(o.0, o.1)).collect();
        if !all.is_empty() {
            let more = if ports.len() > 5 { ", ..." } else { "" };
            s += &format!(", offers {}{more}", all.join(", "));
        }
        s
    }

    /// Reports that are in the files and not in the index, or not as they are
    /// now. With `all`, also those that were stored a moment ago.
    pub(crate) fn hand_out(&mut self, now: Instant, all: bool) -> Handed {
        let again = if all { Duration::ZERO } else { AGAIN };
        let mut out = Handed::default();
        for c in &self.general.it.full {
            if c.state.due(now, again) {
                out.reports.push(self.full_report(c));
                let v = c.state.version();
                out.marks.push(Mark::Case(None, c.what, c.start, v));
            }
        }
        let mut groups = std::collections::BTreeSet::new();
        for d in self.devices().filter(|d| d.news.open()) {
            for c in d.news.cases.iter().filter(|c| c.state.due(now, again)) {
                out.reports.push(self.case_report(d, c));
                let v = c.state.version();
                out.marks.push(Mark::Case(Some(d.mac), c.what, c.start, v));
            }
            let due = d.news.parts.iter().filter(|p| p.state.due(now, again));
            groups.extend(due.map(|p| (p.group, p.start)));
        }
        for (g, start) in groups {
            let lately = self.handed.get(&(g, start));
            if lately.is_some_and(|t| now.saturating_duration_since(*t) < again) {
                continue;
            }
            let mut parts = Vec::new();
            for d in self.devices() {
                let own = d.news.parts.iter();
                let own = own.filter(|p| (p.group, p.start) == (g, start) && p.state.in_a_file());
                parts.extend(own.map(|p| (d, p)));
            }
            let mark =
                |(d, p): &(&Device, &news::Part)| Mark::Part(d.mac, g, start, p.state.version());
            out.marks.extend(parts.iter().map(mark));
            out.reports.push(self.group_report(g, start, parts));
        }
        out
    }

    /// Takes note that reports are stored.
    pub(crate) fn stored(&mut self, handed: &Handed, now: Instant) {
        for k in &handed.marks {
            match k {
                Mark::Case(None, what, start, v) => {
                    let all = &mut self.general.it.full;
                    let mut same = all.iter_mut();
                    if let Some(c) = same.find(|c| (c.what, c.start) == (*what, *start)) {
                        c.state.in_index(*v, now);
                    }
                    self.general.touch(now);
                }
                Mark::Case(Some(m), what, start, v) => self.change(*m, now, |d| {
                    let mut all = d.news.cases.iter_mut();
                    if let Some(c) = all.find(|c| (c.what, c.start) == (*what, *start)) {
                        c.state.in_index(*v, now);
                    }
                }),
                Mark::Part(m, g, start, v) => {
                    self.handed.insert((*g, *start), now);
                    self.change(*m, now, |d| {
                        let same = |p: &&mut news::Part| (p.group, p.start) == (*g, *start);
                        for p in d.news.parts.iter_mut().filter(same) {
                            p.state.in_index(*v, now);
                        }
                    });
                }
            }
        }
        let old = Duration::from_secs(8 * 86_400);
        self.handed
            .retain(|_, t| now.saturating_duration_since(*t) < old);
    }

    fn full_report(&self, c: &Case) -> Detection {
        Detection {
            rule: What::Full.rule(),
            confidence: Confidence::Low,
            entity: "devices:register".into(),
            ts_micros: c.start,
            summary: format!(
                "{} of devices for which the record has no place; what they are goes unnoticed. Somebody may be inventing devices, or [devices] needs more places",
                plural(c.count, "event", "events")
            ),
            counted: "events of devices without a place",
            observed: usize::try_from(c.count).unwrap_or(usize::MAX),
            threshold: 1,
            window_secs: COVERS / SECOND,
            weight: vec![],
            values: vec![],
            evidence: vec![],
        }
    }

    fn case_report(&self, d: &Device, c: &Case) -> Detection {
        let who = self.called(d.mac);
        let mut items: Vec<&Item> = c.items.iter().collect();
        items.sort_by_key(|i| Reverse((i.sure(), i.basis)));
        let sure = items.iter().filter(|i| i.sure()).count() as u64;
        let first = items.first().map_or("", |i| &i.text);
        let n = c.count;
        let mut summary = match c.what {
            What::Device => format!("a device never seen before: {first}"),
            What::Contact => format!(
                "{who} reached {} for the first time: {first}",
                plural(n, "device", "devices")
            ),
            What::Service => format!(
                "{who} offers {} for the first time: {first}",
                plural(n, "service", "services")
            ),
            What::Conflict => format!("{who} {first}"),
            What::Name => format!(
                "{who}, which has a single purpose, asked for {} for the first time: {first}",
                plural(n, "name", "names")
            ),
            What::Full => String::new(),
        };
        if c.what == What::Conflict && n > 1 {
            summary += &format!(", and {} more like it", n - 1);
        }
        if n > 0 {
            let best = items.first().map_or(Basis::Packet, |i| i.basis);
            summary += &format!(". Rests on {}", best.text());
            if items.first().is_some_and(|i| i.doubt) {
                summary += "; another device may be using the same address, so it may be that one";
            }
        }
        if c.more {
            summary += ". There was more for which the record has no room";
        }
        let (counted, threshold) = match c.what {
            What::Device => ("new devices", 1),
            What::Contact => ("new contacts", 1),
            What::Service => ("new services", 1),
            What::Conflict => ("places at once", 1),
            What::Name => ("new names", 1),
            What::Full => ("events", 1),
        };
        let certain = c.what == What::Conflict && sure > 0;
        Detection {
            rule: c.what.rule(),
            confidence: if certain {
                Confidence::Medium
            } else {
                Confidence::Low
            },
            entity: format!("mac:{}", d.mac),
            ts_micros: c.start,
            summary,
            counted,
            observed: usize::try_from(n).unwrap_or(usize::MAX),
            threshold,
            window_secs: COVERS / SECOND,
            weight: vec![sure, u64::from(c.more)],
            values: items.iter().map(|i| i.text.clone()).collect(),
            evidence: items.iter().map(|i| i.seen.clone()).collect(),
        }
    }

    fn group_report(
        &self,
        g: Group,
        start: i64,
        mut parts: Vec<(&Device, &news::Part)>,
    ) -> Detection {
        parts.sort_by_key(|(d, p)| (!p.sure, d.confirmed.is_none(), p.at, d.mac));
        let n = parts.len() as u64;
        let sure = parts.iter().filter(|p| p.1.sure).count() as u64;
        let line = |(d, p): &(&Device, &news::Part)| match p.of {
            Some((a, of)) => {
                let rests = if p.sure {
                    ""
                } else {
                    " (not seen in a completed connection there)"
                };
                let of = self.called(of);
                format!("{a}: {} and before it {of}{rests}", self.called(d.mac))
            }
            None if g == Group::Learned => self.habits(d),
            None => self.portrait(d),
        };
        let values: Vec<String> = parts.iter().take(VALUES).map(line).collect();
        let first = values.first().map_or("", String::as_str);
        let devices = plural(n, "device", "devices");
        let summary = match g {
            Group::MadeUp => format!(
                "{devices} never seen before, with an address made up as phones do: {first}"
            ),
            Group::Many => format!(
                "{devices} more never seen before, after {FEW} others within a day. Somebody may be inventing them. The first: {first}"
            ),
            Group::Faint => format!(
                "{devices} never seen before, of which only packets one way are known, which anybody can forge: {first}"
            ),
            Group::Changed => format!(
                "{devices} with a new made-up address, called like one that was gone. Probably the same ones, but anybody can choose a name: {first}"
            ),
            Group::Takes => format!(
                "{} used by another device than before, without a lease that explains it, or by both at once; {sure} of them in completed connections. Which of the two is the right one is not known, and lone packets can be forged: {first}",
                plural(n, "address was", "addresses were")
            ),
            Group::Learned => format!(
                "the learning is over for {devices}. What they did until now counts as normal, so go through it once: `hushwatch-engine devices CONFIG :` lists all of it. The first: {first}"
            ),
        };
        let evidence = parts.iter().take(VALUES).map(|(d, p)| {
            json!({"device": d.mac, "at_micros": p.at, "sure": p.sure,
                "address": p.of.map(|o| o.0), "before": p.of.map(|o| o.1)})
        });
        Detection {
            rule: g.rule(),
            confidence: if g == Group::Takes && sure > 0 {
                Confidence::Medium
            } else {
                Confidence::Low
            },
            entity: g.entity().into(),
            ts_micros: start,
            summary,
            counted: "devices",
            observed: parts.len(),
            threshold: 1,
            window_secs: g.covers() / SECOND,
            weight: vec![sure],
            values,
            evidence: evidence.collect(),
        }
    }

    /// Numbers for the status.
    pub(crate) fn telling(&self) -> Value {
        if !self.set.reports {
            return Value::Null;
        }
        let n = |f: &dyn Fn(&Device) -> bool| self.devices().filter(|d| f(d)).count();
        let ears = self.general.it.ears.values().flatten();
        let used = ears.filter(|e| !e.is_empty());
        json!({
            "learning": n(&|d| d.news.learning(self.watched, false)),
            "single_purpose": n(&|d| d.single),
            "waiting": n(&|d| d.news.open()),
            "inputs_being_learned": used.filter(|e| !e.open(LONG)).count(),
        })
    }
}

fn learned(d: &Device) -> bool {
    !d.news.learned && !d.news.learning(d.watched_last, true)
}

fn port_text(p: u8, port: u16) -> String {
    match p {
        proto::TCP => format!("tcp/{port}"),
        proto::UDP => format!("udp/{port}"),
        n => format!("{n}/{port}"),
    }
}

/// What to do about something that was seen.
enum Told {
    Nothing,
    New,
    /// It is not known, and there was no room for it.
    NoRoom,
}

fn learn(fact: Option<Fact>, before: Option<Known>, gate: Gate, basis: Basis, day: i32) -> Told {
    let Some(mut f) = fact else {
        return if gate == Gate::Open {
            Told::NoRoom
        } else {
            Told::Nothing
        };
    };
    if let Some(k) = before.filter(|_| f.new) {
        (*f.known, f.new) = (k, false);
    }
    let young = |d: Days| d.first >= day - 1;
    if f.known.see(f.new, young(f.days), basis.sure(), gate) {
        Told::New
    } else {
        Told::Nothing
    }
}

fn tell_it(d: &mut Device, what: What, t: i64, told: Told, item: impl FnOnce() -> Item) {
    let item = match told {
        Told::Nothing => return,
        Told::New => Some(item()),
        Told::NoRoom => None,
    };
    news::add(&mut d.news.cases, what, t, COVERS, item);
}
