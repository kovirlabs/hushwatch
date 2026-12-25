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
//! | `device_returned` | it was not seen for `back_days`, and is there again | the device and a day |
//! | `devices_learned` | whose learning is over | all of a week |
//! | `devices_full` | there was no place for a device | a day |

use crate::device::{Days, Device, HELD, How, LONG, NamedBy, To, Whose, day_of};
use crate::guests::link_local;
use crate::news::{
    self, Back, Basis, COVERS, Case, Fact, Gate, Group, Item, Known, Routes, Take, Unclear, What,
    Where, between, covers,
};
use crate::register::{Contact, End, Pass, Register};
use crate::{DAY, SECOND};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::cmp::Reverse;
use std::collections::BTreeSet;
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
/// Days of its learning on which a device has to pass on traffic to be taken for
/// a router.
const ROUTER_DAYS: u8 = 3;
/// If an input is silent for longer, what is usual there is learned anew.
const AWAY: i64 = 15 * DAY;
/// A return that only a silent source and strangers have seen waits so long for one
/// that listened and knew the device. Whoever does not see it within a week sees it
/// too seldom for its silence to say something.
const WAITS: i64 = 7 * DAY;
/// From here on ports are drawn at random.
const RANDOM: u16 = 32768;
/// A report that grows is stored again after this long.
const AGAIN: Duration = Duration::from_secs(300);
/// Things named in a report about many devices.
const VALUES: usize = 20;

/// What a line can tell of. Each is learned for itself, for each input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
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

/// When this input first showed the device in such a line, which may be this one.
fn shown(d: &mut Device, p: &Pass) -> i64 {
    if !d.news.first.contains_key(p.input) {
        d.news.first.insert(p.input.into(), [None; 3]);
    }
    let first = d.news.first.get_mut(p.input);
    first.map_or(p.t, |f| *f[p.kind as usize].get_or_insert(p.t))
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
            // Until now anybody can have made it up. If that was while nothing
            // was told, it must not count as known.
            if n.basis < Basis::Answered && p.basis >= Basis::Answered && p.open {
                n.faint = false;
                n.waits = n.waits.or(Some(watched));
            }
            (n.basis, n.at) = (p.basis, p.t);
        }
    }

    /// Tells that a device is there again after `away` or longer. Call it before
    /// the line is noted.
    ///
    /// Anybody can send lone packets in the name of a device that is away. So a
    /// completed connection is compared with the last one of these, too, and what
    /// was forged in between does not hide it. A line without its hardware address
    /// was laid to it because of an IP address, which somebody else may use by now:
    /// it neither proves nor tells anything here.
    pub(crate) fn returned(d: &mut Device, p: &Pass, away: i64) {
        if d.news.first.is_empty() {
            // A record from before this was noted: they all knew it.
            let all = d.lines.keys().map(|i| (i.clone(), [Some(0); 3]));
            d.news.first = all.collect();
        }
        let first = shown(d, p);
        let own = p.shows(d.mac);
        let sure = p.basis.sure() && own;
        let proven = d.news.proven;
        if sure {
            d.news.proven = proven.max(p.end);
        }
        if away == 0 {
            return;
        }
        // For a day something better may still come, up to a connection. What only a
        // silent source and strangers have seen is no news after a week.
        let over = |b: &mut Back| match b.told {
            Some(t) => p.t - t >= COVERS,
            None => !b.silent.is_empty() && p.t - b.came >= WAITS,
        };
        d.news.back.take_if(over);
        // A connection is told when it ends, and may have gone on for weeks.
        let began = p.event.ts_micros.map_or(p.t, |t| t.min(p.t));
        let gone = |last: i64| began - last >= away;
        let forged = !gone(d.last);
        if !forged || d.news.back.is_none() && sure && proven != 0 && gone(proven) {
            d.news.back = Some(Back {
                before: if forged { proven } else { d.last },
                came: p.t,
                told: None,
                forged,
                silent: BTreeSet::new(),
            });
        }
        let Some(b) = &mut d.news.back else { return };
        // Whether this input had shown the device before it was away.
        let knew = first <= b.before;
        let by = (p.input.to_string(), p.kind);
        if b.told.is_none() && knew && !p.open {
            b.silent.insert(by.clone());
        }
        if !p.open || !(own || p.basis == Basis::Told) {
            return;
        }
        // Then it may not have been the device that was silent, and only one who
        // listened and knew it can say it. It stays open for that one.
        let doubt = b.told.is_none() && !b.silent.is_empty();
        if doubt && (!knew || b.silent.contains(&by)) {
            return;
        }
        b.told.get_or_insert(p.t);
        let days = plural(((b.came - b.before) / DAY).max(0) as u64, "day", "days");
        let since = crate::list::day(day_of(b.before));
        let (how, between) = match b.forged {
            true => (
                " in a completed connection",
                "; in between there was only what can be forged",
            ),
            false => ("", ""),
        };
        let item = Item {
            key: "back".into(),
            text: format!("not seen{how} for {days}, since {since}{between}"),
            basis: p.basis,
            doubt: false,
            macs: vec![],
            addrs: vec![],
            seen: seen(p, None, None, None),
        };
        news::add(&mut d.news.cases, What::Returned, p.t, COVERS, Some(item));
    }

    /// Prepares a new record for its reports.
    pub(crate) fn begin(&self, d: &mut Device, p: &Pass) {
        shown(d, p);
        let n = &mut d.news;
        n.since = Some(self.watched);
        (n.basis, n.at) = (p.basis, p.t);
        n.proven = if p.basis.sure() && p.shows(d.mac) {
            p.end
        } else {
            0
        };
        if self.set.routers.contains(&d.mac) {
            return;
        }
        n.deaf = !p.open;
        n.waits = p.open.then_some(self.watched);
    }

    /// Whether a device is a router for certain enough to leave out what is seen
    /// with it. That it looks like one is not enough: a single forged packet
    /// does that. If the settings name the routers, nobody else is one.
    fn router(&self, d: &Device) -> bool {
        let normal = d.news.routes == Routes::Normal && self.set.routers.is_empty();
        self.set.routers.contains(&d.mac) || normal && d.passes_on(&self.set, self.watched)
    }

    /// Whether what is seen with this device at `a` is of others behind it.
    /// What it had before it was seen to pass on traffic is its own.
    fn stands_before(&self, d: &Device, given: bool, a: IpAddr, t: i64) -> bool {
        let own = given || !self.set.routers.contains(&d.mac) && d.had(a, t);
        !own && self.router(d)
    }

    /// The same for the record itself, which without reports knows only that a
    /// device looks like a router.
    pub(crate) fn behind(&self, m: Mac, given: bool, a: IpAddr, t: i64) -> bool {
        if self.set.reports {
            self.get(m)
                .is_some_and(|d| self.stands_before(d, given, a, t))
        } else {
            !given && self.passes_on(m)
        }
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

    /// The one that has had an address for longest, of those that had a
    /// connection from there: any other may be there because of a forged packet.
    fn holder(&self, a: IpAddr, t: i64) -> Option<Mac> {
        let since = |m: &Mac| {
            let own = self.get(*m).into_iter().flat_map(|d| &d.addresses);
            let from = own.filter(|x| x.addr == a).map(|x| x.from);
            (from.min().unwrap_or(i64::MAX), *m)
        };
        let connected = |m: &Mac| self.get(*m).is_some_and(|d| d.news.connected(a));
        let all = self.users(a, t).into_iter();
        all.filter(connected).min_by_key(since)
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
                // Not somebody who came to an address that was another's.
                let s = self.get(*s).filter(|_| self.holder(a, t) == Some(*s))?;
                let then = |x: &&crate::Address| {
                    x.addr == a && day_of(x.from) <= k.days.last && day_of(x.to) >= k.days.first
                };
                s.addresses.iter().find(then).map(|_| k.known)
            }
            To::Address(_) => known(&To::Device(self.holder(a, t)?)).map(|k| k.known),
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
        let reports = self.set.reports;
        let tell = reports && (matches!(to, To::Device(_)) || self.inside(at));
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
            let tell = tell && !self.stands_before(d, given, from, p.t);
            tell.then(|| self.gate(d, p.open, true))
        });
        let Some(d) = self.visit(p, new_line, m, false) else {
            return;
        };
        // What an address outside rests on is not noted.
        let rests = Some(p.basis).filter(|_| matches!(to, To::Device(_)) && reports);
        let fact = d.talks_to(to, day, given, max, rests);
        let Some(gate) = gate.flatten() else { return };
        let item = || Item {
            key,
            text: format!("{who}, {}", port_text(c.proto, c.port.unwrap_or(0))),
            basis: p.basis,
            doubt,
            macs,
            addrs: vec![from, at],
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
            let tell = self.set.reports && !self.stands_before(d, given, at, p.t);
            tell.then(|| self.gate(d, p.open, false))
        });
        let rests = self.set.reports.then_some(p.basis);
        let Some(d) = self.visit(p, new_line, m, false) else {
            return;
        };
        // Some programs answer on another port each time. The first such port
        // is told, and stands for all.
        let random = |o: &&crate::Offer| o.port >= RANDOM && o.proto == c.proto;
        let before = d.services.iter().filter(random).map(|o| o.known);
        let before = before.max_by_key(|k| (k.basis, !k.deaf));
        let before = before.filter(|_| port >= RANDOM);
        let fact = d.offers(c.proto, port, day, given, rests);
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
            let tell = self.set.reports && !self.stands_before(d, given, from, p.t);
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
        let rests = self.set.reports.then_some(p.basis);
        let Some(d) = self.visit(p, false, m, false) else {
            return;
        };
        for to in e.domains.iter().filter_map(|n| To::name(n)) {
            let To::Name(name) = to.clone() else { continue };
            let fact = d.talks_to(to, day, given, max, rests);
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
            let x = Unclear {
                what: What::Name,
                addr: from,
                to: None,
                at: p.t,
            };
            if d.news.tell_unclear(x) {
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

    /// The tool did not note who was at an end, and more than one device uses
    /// the address. The record writes nothing down then, but what is new is
    /// told, of the one that has had it for longest and with a doubt: otherwise
    /// one forged packet would hide it.
    pub(crate) fn disputed_ends(&mut self, p: &Pass, c: &Contact, known: [bool; 2]) {
        if !self.set.reports || !p.open {
            return;
        }
        let [from, to] = [&c.ends[0], &c.ends[1]].map(|e| e.addr);
        let port = c.port.unwrap_or(0);
        for (i, what) in [What::Contact, What::Service].into_iter().enumerate() {
            let e = &c.ends[i];
            let dark = !(known[i] || e.mac.is_some() && e.spoke);
            let new = i == 0 && self.inside(to) || i == 1 && c.service;
            if !dark || !new || self.whose(e.addr, p.t) != Whose::Disputed {
                continue;
            }
            let Some(m) = self.holder(e.addr, p.t) else {
                continue;
            };
            let other = match self.whose(to, p.t) {
                Whose::Given(s) | Whose::Seen(s) => Some(s),
                _ => self.holder(to, p.t),
            };
            let Some(d) = self.get(m) else { continue };
            let there =
                |x: &To| *x == To::Address(to) || other.is_some_and(|s| *x == To::Device(s));
            let has = match what {
                What::Contact => {
                    let mut same = d.talks.iter().filter(|x| there(&x.to));
                    other == Some(m) || same.any(|x| x.known.basis >= p.basis)
                }
                _ => d.services.iter().any(|o| {
                    let same = o.port == port || o.port >= RANDOM && port >= RANDOM;
                    o.proto == c.proto && same && o.known.basis >= p.basis
                }),
            };
            if has || self.gate(d, true, i == 0) != Gate::Open {
                continue;
            }
            let service = port_text(c.proto, port);
            let text = match (what, other) {
                (What::Contact, Some(s)) => format!("{} at {to}, {service}", self.called(s)),
                (What::Contact, None) => format!("{to}, {service}"),
                _ => format!("{service} at {to}"),
            };
            let macs = other.into_iter().filter(|_| i == 0).collect();
            let item = Item {
                key: match (what, other) {
                    (What::Contact, Some(s)) => s.to_string(),
                    (What::Contact, None) => to.to_string(),
                    _ => service,
                },
                text,
                basis: p.basis,
                doubt: true,
                macs,
                addrs: if i == 0 { vec![from, to] } else { vec![to] },
                seen: seen(p, Some(from).filter(|_| i == 0), Some(to), c.port),
            };
            let x = Unclear {
                what,
                addr: e.addr,
                // A contact is the same one on any port.
                to: Some((to, if i == 0 { 0 } else { port })),
                at: p.t,
            };
            let Some(k) = self.devices.get_mut(&m) else {
                continue;
            };
            if k.it.news.tell_unclear(x) {
                news::add(&mut k.it.news.cases, what, p.t, COVERS, Some(item));
                k.touch(p.now);
            }
        }
    }

    /// `m` begins to pass on traffic from outside.
    pub(crate) fn routes(&mut self, p: &Pass, m: Mac, a: IpAddr) {
        if !self.set.reports || self.set.routers.contains(&m) {
            return;
        }
        let (watched, alone) = (self.watched, self.set.routers.is_empty());
        let Some(k) = self.devices.get_mut(&m) else {
            return;
        };
        let n = &mut k.it.news;
        // It is normal only if it goes on for days while it is learned, and in
        // connections. Packets that prove less can be sent by anybody.
        let day = day_of(p.t);
        if p.basis.sure() && n.learning(watched, false) && day > n.routed.1 {
            n.routed = (n.routed.0.saturating_add(1), day);
            if n.routed.0 >= ROUTER_DAYS {
                n.routes = Routes::Normal;
            }
        }
        let told = n.routes == Routes::Told && n.routes_basis >= p.basis;
        if n.routes == Routes::Normal && alone || told || !p.open || n.waits.is_some() {
            return;
        }
        (n.routes, n.routes_basis) = (Routes::Told, p.basis);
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
        if self.behind(m, false, e.addr, p.t) {
            return;
        }
        self.clash(p, m, e.addr);
        // It is in all networks that it connects.
        if self.get(m).is_some_and(|d| self.router(d)) {
            return;
        }
        // That it looks like a router explains nothing, but it is said.
        let doubt = self.passes_on(m);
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
            let Some((other, basis)) = n.spot(at, p.t, tell, p.basis) else {
                continue;
            };
            let item = Item {
                key: format!("{at} {other}"),
                text: format!("was at {at} and at {other} at the same time"),
                basis,
                doubt,
                macs: vec![],
                addrs: match other {
                    Where::Address(a) => vec![e.addr, a],
                    Where::Vlan(_) => vec![e.addr],
                },
                seen: seen(p, Some(e.addr), None, None),
            };
            news::add(&mut n.cases, What::Conflict, p.t, COVERS, Some(item));
        }
    }

    fn clash(&mut self, p: &Pass, m: Mac, a: IpAddr) {
        // First and last use.
        let use_of = |x: Mac| {
            let d = self.get(x)?;
            let own = d.addresses.iter().filter(|h| h.addr == a);
            let given = own.clone().any(|h| h.how == How::Given);
            // What is seen beside a router is of others.
            if self.stands_before(d, given, a, p.t) {
                return None;
            }
            let first = own.clone().map(|h| h.from).min()?;
            Some((first, own.map(|h| h.to).max()?))
        };
        let mine = use_of(m);
        let others = self.by_addr.get(&a).cloned().unwrap_or_default();
        let others = others.into_iter().filter(|o| *o != m);
        let uses = others.filter_map(|o| use_of(o).map(|u| (u.0, o, u.1)));
        let uses: Vec<_> = uses.filter(|u| u.2 >= p.t - HELD).collect();
        let at_once = |u: &&(i64, Mac, i64)| mine.is_some_and(|x| between(x.1, u.2, p.t));
        let both = uses.iter().filter(at_once).min();
        // An address that it had once, or that only a lease speaks of, is not
        // its own when somebody else has used it since. Whoever forges one
        // packet beforehand would have it otherwise.
        let last = uses.iter().max_by_key(|u| (u.2, Reverse(u.0)));
        let used = self.get(m).and_then(|d| {
            let seen = |h: &&crate::Address| h.addr == a && h.how == How::Seen;
            let seen = d.addresses.iter().filter(seen).map(|h| h.to);
            let spots = d.news.spots.iter();
            let spots = spots.filter(|s| s.at == Where::Address(a));
            seen.chain(spots.map(|s| s.last)).max()
        });
        let since = last.filter(|u| used.is_none_or(|x| x + 5 * SECOND < u.2));
        // It belongs to the one that has had it for longest, of those that made
        // a connection from there, as far as anybody can tell. One that only
        // lone packets show draws nothing to itself.
        let connected = |x: Mac| self.get(x).is_some_and(|d| d.news.connected(a));
        let all = uses.iter().copied().chain(mine.map(|x| (x.0, m, x.1)));
        let Some((_, owner, _)) = all.min_by_key(|u| (!connected(u.1), u.0, u.1)) else {
            return;
        };
        let told = self.get(m).is_some_and(|d| {
            let taken = d.news.taken.iter().map(|t| t.addr);
            taken
                .chain(d.news.takes.iter().map(|t| t.addr))
                .any(|x| x == a)
        });
        let (who, of) = if owner != m {
            if !(mine.is_none() || both.is_some() || since.is_some() || told) {
                return;
            }
            (m, owner)
        } else {
            // The other one was judged when it came. That both go on is new.
            let Some(u) = both else { return };
            (u.1, m)
        };
        let Some(d) = self.get(who) else { return };
        // A connection proves something only about who made it.
        let basis = match who == m {
            true => p.basis,
            false if d.news.connected(a) => Basis::Connection,
            false => Basis::Packet,
        };
        if !d.news.untold(a, basis) {
            return;
        }
        let leased = d.leased(a, p.t);
        let (watched, both) = (self.watched, both.is_some());
        let Some(k) = self.devices.get_mut(&who) else {
            return;
        };
        let n = &mut k.it.news;
        let take = Take {
            addr: a,
            of,
            at: p.t,
            since: watched,
            both: both || n.taken.iter().any(|t| t.addr == a),
            basis,
        };
        if !p.open {
            if both || !leased {
                n.tell_taken(a, of, basis);
            }
        } else if let Some(t) = n.takes.iter_mut().find(|t| t.addr == a) {
            (t.both, t.basis) = (t.both || both, t.basis.max(basis));
        } else if n.takes.len() < VALUES {
            n.takes.push(take);
        } else if let Some(t) = n.takes.iter_mut().min_by_key(|t| t.basis)
            && t.basis < basis
        {
            *t = take;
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
            let tell = t.both || heard && !self.explained(m, &t);
            let start = self.start_of(Group::Takes, t.at);
            self.change(m, now, |d| {
                d.news.takes.retain(|x| x.addr != t.addr);
                if tell {
                    let of = Some((t.addr, t.of));
                    d.news.tell_taken(t.addr, t.of, t.basis);
                    d.news.part(Group::Takes, start, t.at, t.basis.sure(), of);
                }
            });
        }
    }

    /// Whether a lease explains that `m` has the address of another one. Anybody
    /// can send such an answer, and a server gives away nothing that is in use:
    /// the other one must have got something else, or its time must be over.
    fn explained(&self, m: Mac, t: &Take) -> bool {
        if !self.get(m).is_some_and(|d| d.leased(t.addr, t.at)) {
            return false;
        }
        let Some(o) = self.get(t.of) else { return true };
        let given = |a: &&crate::Address| a.how == How::Given;
        let of = |a: &&crate::Address| a.addr == t.addr;
        let lease = o.addresses.iter().filter(given);
        let last = lease.clone().filter(of).map(|a| a.to).max();
        let other = |a: &crate::Address| a.addr != t.addr && Some(a.to) >= last;
        let moved = last.is_some() && lease.clone().any(other);
        moved || o.uses(t.addr, t.at).is_none()
    }

    /// One line about a device for somebody who does not know it.
    fn portrait(&self, d: &Device) -> String {
        let mut s = self.called(d.mac);
        if d.confirmed.is_some() {
            s += ", confirmed";
        }
        let router = d.passes_on(&self.set, self.watched);
        let own = |a: &&crate::Address| !self.stands_before(d, a.how == How::Given, a.addr, a.to);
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
            What::Returned => format!("{} is back: {first}", self.portrait(d)),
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
                summary += if c.what == What::Conflict {
                    "; it also looks like a router, so this may be traffic of others"
                } else {
                    "; another device may be using the same address, so it may be that one"
                };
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
            What::Returned => ("returns", 1),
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
        // What others pretend does not push out what is real; and what counts
        // as a router from now on is what to look at first.
        parts.sort_by_key(|(d, p)| {
            let router = g == Group::Learned && self.router(d);
            let rests = Reverse((router, p.sure, d.news.basis));
            (rests, d.confirmed.is_none(), p.at, d.mac)
        });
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
    if f.known.see(f.new, young(f.days), basis, gate) {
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
