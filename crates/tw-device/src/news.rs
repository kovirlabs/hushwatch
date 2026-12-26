//! What is new about a device and has to be told, as it is kept in its file.
//!
//! A report is kept with the facts it tells, in one file written in one step.
//! It is handed over only after that was tried, and is taken for told only when
//! it is stored. So after a crash nothing is told under another name, and
//! nothing that was not stored is taken for told.

use crate::device::{Days, LONG};
use crate::tell::Kind;
use crate::{DAY, SECOND};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Instant;
use tw_event::Mac;

/// Things named in one report. More are only counted.
pub(crate) const ITEMS: usize = 20;
/// Reports of one kind about one device that wait to be stored.
const CASES: usize = 4;
const HOUR: i64 = 3600 * SECOND;
/// Addresses and VLANs of others that are remembered of a device.
const NOTED: usize = 32;

/// What a fact rests on, the weakest first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Basis {
    /// Packets one way. Anybody on the network can send one in any name.
    #[default]
    Packet,
    /// DHCP or the gateway says so, in a packet that can be forged as well.
    Told,
    /// Packets both ways, but no connection.
    Answered,
    /// A TCP connection that was accepted.
    Connection,
}

impl Basis {
    pub(crate) fn sure(self) -> bool {
        self == Basis::Connection
    }

    /// Said in every report, so that nobody is blamed for a forged packet.
    pub(crate) fn text(self) -> &'static str {
        match self {
            Basis::Packet => "lone packets, which anybody on the network can forge",
            Basis::Told => {
                "a DHCP answer or a word of the gateway, single packets that can be forged"
            }
            Basis::Answered => "packets both ways without a connection, which can be forged",
            Basis::Connection => {
                "a completed TCP connection, but a hardware address can be copied, and one machine can send both sides"
            }
        }
    }
}

/// Whether something new may be told now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gate {
    /// The device is still being learned: what it does is normal.
    Learning,
    /// What told of it has not been heard for long enough to know what is new.
    Deaf,
    Open,
}

/// How a fact is known: a service or a destination.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Known {
    /// The best that has shown it.
    pub(crate) basis: Basis,
    /// Only seen by a source that was still being learned. For a day it is
    /// still new to the others.
    pub(crate) deaf: bool,
}

impl Known {
    pub(crate) fn is_default(&self) -> bool {
        *self == Known::default()
    }

    /// Takes note of a sighting, and says whether it has to be told. What rests
    /// on little does not use up the chance of what rests on more.
    pub(crate) fn see(&mut self, new: bool, young: bool, basis: Basis, gate: Gate) -> bool {
        let first = new || self.deaf && young;
        let better = basis > self.basis;
        match gate {
            Gate::Learning => {
                self.basis = self.basis.max(basis);
                self.deaf = false;
                false
            }
            Gate::Deaf => {
                if new {
                    *self = Known { basis, deaf: true };
                }
                false
            }
            Gate::Open => {
                self.basis = self.basis.max(basis);
                self.deaf = false;
                first || better
            }
        }
    }
}

/// A place for a fact: how it is known, when it was seen, and whether that is
/// the first time.
pub(crate) struct Fact<'a> {
    pub(crate) known: &'a mut Known,
    pub(crate) days: Days,
    pub(crate) new: bool,
}

/// The rules about one device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum What {
    Device,
    Contact,
    Service,
    /// It is in two places, or suddenly passes on the traffic of others.
    Conflict,
    Name,
    /// It was not seen for long, and is there again.
    Returned,
    /// Devices found no place.
    Full,
}

impl What {
    pub(crate) fn rule(self) -> &'static str {
        match self {
            What::Device => "new_device",
            What::Contact => "new_contact",
            What::Service => "new_service",
            What::Conflict => "device_conflict",
            What::Name => "new_destination",
            What::Returned => "device_returned",
            What::Full => "devices_full",
        }
    }
}

/// How long one report about a device covers.
pub(crate) const COVERS: i64 = DAY;

/// One thing in a report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Item {
    /// The same in every version of the report.
    pub(crate) key: String,
    /// The same for a human.
    pub(crate) text: String,
    pub(crate) basis: Basis,
    /// It is not certain whose the address is.
    pub(crate) doubt: bool,
    /// Others that are named in it, so that they can be taken out.
    pub(crate) macs: Vec<Mac>,
    pub(crate) addrs: Vec<IpAddr>,
    pub(crate) seen: Value,
}

impl Item {
    /// A doubt can be caused by a forged packet, so it does not make a
    /// connection weaker than what is no connection.
    fn strength(&self) -> (bool, bool, Basis) {
        (self.basis.sure(), !self.doubt, self.basis)
    }

    pub(crate) fn sure(&self) -> bool {
        self.basis.sure() && !self.doubt
    }
}

/// A report about one device. It is stored again under the same id when it has
/// grown.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Case {
    pub(crate) what: What,
    /// Time of the event that began it.
    pub(crate) start: i64,
    pub(crate) count: u64,
    /// There was more for which the record had no room.
    pub(crate) more: bool,
    pub(crate) items: Vec<Item>,
    pub(crate) state: State,
}

/// Which version of a report is where.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct State {
    now: u64,
    stored: u64,
    /// The one that is in the file.
    #[serde(skip)]
    fixed: u64,
    /// The one that is being written there.
    #[serde(skip)]
    writing: u64,
    #[serde(skip)]
    handed: Option<Instant>,
}

impl State {
    pub(crate) fn changed(&mut self) {
        self.now += 1;
    }

    pub(crate) fn version(&self) -> u64 {
        self.now
    }

    /// Whether the index does not have it, or an older version.
    pub(crate) fn open(&self) -> bool {
        self.stored < self.now
    }

    pub(crate) fn due(&self, now: Instant, again: std::time::Duration) -> bool {
        let lately = |t: Instant| now.saturating_duration_since(t) < again;
        self.stored < self.fixed && !self.handed.is_some_and(lately)
    }

    pub(crate) fn writes(&mut self) {
        self.writing = self.now;
    }

    /// It was written, or not. If not, it waits: it is written again, and the
    /// lines it came from are read again after a restart.
    pub(crate) fn wrote(&mut self, done: bool) {
        let v = std::mem::take(&mut self.writing);
        if done {
            self.fixed = self.fixed.max(v);
        }
    }

    pub(crate) fn in_file(&mut self) {
        self.fixed = self.now;
    }

    pub(crate) fn in_a_file(&self) -> bool {
        self.fixed > 0
    }

    pub(crate) fn unwritten(&self) -> bool {
        self.fixed < self.now
    }

    pub(crate) fn in_index(&mut self, version: u64, now: Instant) {
        self.stored = self.stored.max(version);
        self.handed = Some(now);
    }
}

/// A device came back.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Back {
    /// When it was last seen before.
    pub(crate) before: i64,
    pub(crate) came: i64,
    /// When it was reported.
    pub(crate) told: Option<i64>,
    /// In between it was seen, but only in what can be forged.
    pub(crate) forged: bool,
    /// The inputs that knew the device from before and showed it now, but had been
    /// silent themselves. For all they know it was there all the time. For each kind of
    /// line, as an input may say nothing of names and go on about connections.
    #[serde(default)]
    pub(crate) silent: BTreeSet<(String, Kind)>,
}

/// Whether a report that began at `start` covers `t`.
pub(crate) fn covers(start: i64, length: i64, t: i64) -> bool {
    (t - start).abs() < length
}

/// Adds to the report that covers `t`, or begins one.
pub(crate) fn add(all: &mut Vec<Case>, what: What, t: i64, length: i64, item: Option<Item>) {
    let mut own = all.iter_mut().filter(|c| c.what == what);
    let at = match own.find(|c| covers(c.start, length, t)) {
        Some(c) => c,
        None => {
            // If the index is away for days, one goes on.
            let open = |c: &Case| c.what == what && c.state.open();
            if all.iter().filter(|c| open(c)).count() >= CASES {
                let i = all.iter().rposition(open).unwrap_or(0);
                &mut all[i]
            } else {
                all.push(Case {
                    what,
                    start: t,
                    count: 0,
                    more: false,
                    items: vec![],
                    state: State::default(),
                });
                let i = all.len() - 1;
                &mut all[i]
            }
        }
    };
    let Some(item) = item else {
        if !at.more {
            at.more = true;
            at.state.changed();
        }
        return;
    };
    if let Some(x) = at.items.iter_mut().find(|x| x.key == item.key) {
        if item.strength() > x.strength() {
            *x = item;
            at.state.changed();
        }
        return;
    }
    at.count += 1;
    at.state.changed();
    if at.items.len() < ITEMS {
        at.items.push(item);
        return;
    }
    // What rests on little does not hide what rests on more.
    let weakest = at.items.iter_mut().min_by_key(|x| x.strength());
    if let Some(x) = weakest.filter(|x| x.strength() < item.strength()) {
        *x = item;
    }
}

/// Counts one more that found no place. Said again only when it has doubled.
pub(crate) fn count_full(all: &mut Vec<Case>, t: i64) {
    let i = match (all.iter()).position(|c| covers(c.start, COVERS, t)) {
        Some(i) => i,
        None if all.len() >= CASES && all.iter().all(|c| c.state.open()) => all.len() - 1,
        None => {
            all.push(Case {
                what: What::Full,
                start: t,
                count: 0,
                more: false,
                items: vec![],
                state: State::default(),
            });
            all.len() - 1
        }
    };
    all[i].count += 1;
    if all[i].count.is_power_of_two() {
        all[i].state.changed();
    }
}

/// Reports about several devices. Each device has its part in its own file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Group {
    /// New, with an address that was made up.
    MadeUp,
    /// New and from a maker, but there were many that day.
    Many,
    /// New, and never seen in a connection.
    Faint,
    /// It calls itself like one that is gone, and both made up their address.
    Changed,
    /// It uses the address of another one.
    Takes,
    /// Its learning is over.
    Learned,
}

impl Group {
    pub(crate) fn covers(self) -> i64 {
        match self {
            Group::Changed | Group::Learned => 7 * DAY,
            _ => DAY,
        }
    }

    pub(crate) fn rule(self) -> &'static str {
        match self {
            Group::Takes => What::Conflict.rule(),
            Group::Learned => "devices_learned",
            _ => What::Device.rule(),
        }
    }

    pub(crate) fn entity(self) -> &'static str {
        match self {
            Group::MadeUp => "devices:made-up",
            Group::Many => "devices:many",
            Group::Faint => "devices:faint",
            Group::Changed => "devices:changed-address",
            Group::Takes => "devices:address-in-use",
            Group::Learned => "devices:learned",
        }
    }
}

/// The part of one device in such a report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Part {
    pub(crate) group: Group,
    /// When the report began, which is the same for all in it.
    pub(crate) start: i64,
    /// When this happened.
    pub(crate) at: i64,
    pub(crate) sure: bool,
    /// The address, and whose it was.
    pub(crate) of: Option<(IpAddr, Mac)>,
    pub(crate) state: State,
}

/// Whether it is known that a device passes on traffic of others. Never look at
/// this alone to leave something out: see `Register::router`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Routes {
    #[default]
    No,
    /// It was reported. What it does is still told, with a doubt: a forged
    /// packet must not hide it.
    Told,
    /// It did so on several days while it was learned, in completed
    /// connections. What is behind it is not told as its own.
    Normal,
}

/// Where a device was seen in a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Where {
    Vlan(u16),
    Address(IpAddr),
}

impl std::fmt::Display for Where {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Where::Vlan(v) => write!(f, "VLAN {v}"),
            Where::Address(a) => write!(f, "address {a}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Spot {
    pub(crate) at: Where,
    pub(crate) last: i64,
    /// When it last came back here after it had been somewhere else.
    pub(crate) back: Option<i64>,
    /// That it is here and elsewhere at once is normal, or was told, and what
    /// that rested on.
    pub(crate) known: Option<Basis>,
    /// The best that has shown it here.
    pub(crate) basis: Basis,
}

/// It uses an address that another device has. Waits for a lease that would
/// explain it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Take {
    pub(crate) addr: IpAddr,
    pub(crate) of: Mac,
    pub(crate) at: i64,
    /// By the engine's clock.
    pub(crate) since: i64,
    /// Both use it at once.
    pub(crate) both: bool,
    pub(crate) basis: Basis,
}

/// It was reported to use the address of another one, or that was normal.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Taken {
    pub(crate) addr: IpAddr,
    pub(crate) of: Mac,
    pub(crate) basis: Basis,
}

/// Something was told of an address without saying whose it is.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Unclear {
    pub(crate) what: What,
    pub(crate) addr: IpAddr,
    /// Where to, and the port.
    pub(crate) to: Option<(IpAddr, u16)>,
    pub(crate) at: i64,
}

/// All of it for one device. Empty while the reports are switched off.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct News {
    /// The best that shows that the device exists.
    pub(crate) basis: Basis,
    /// It is new, and somebody will be told: since when it waits for better
    /// evidence or for its name, by the engine's clock.
    pub(crate) waits: Option<i64>,
    /// Time of the event that shows it best.
    pub(crate) at: i64,
    /// See [`Known::deaf`].
    pub(crate) deaf: bool,
    /// It was told as one that only lone packets show.
    pub(crate) faint: bool,
    /// When its habits began to be learned (engine's clock).
    pub(crate) since: Option<i64>,
    /// The same for its destinations, once more: it was away for so long that
    /// they were forgotten.
    pub(crate) again: Option<i64>,
    /// When a completed connection last showed it, or 0. Whatever proves less
    /// can be sent by anybody, also in the name of a device that is away.
    pub(crate) proven: i64,
    /// It is back after a long absence, and this is not yet told, or only just.
    pub(crate) back: Option<Back>,
    /// When each input first showed the device, for each [`Kind`] of line.
    pub(crate) first: BTreeMap<String, [Option<i64>; 3]>,
    /// That its learning is over was noted.
    pub(crate) learned: bool,
    pub(crate) routes: Routes,
    /// The best that has shown that, when it was told.
    pub(crate) routes_basis: Basis,
    /// Days while it was learned on which completed connections showed it, and
    /// the last of them.
    pub(crate) routed: (u8, i32),
    pub(crate) spots: Vec<Spot>,
    pub(crate) takes: Vec<Take>,
    pub(crate) taken: Vec<Taken>,
    pub(crate) unclear: Vec<Unclear>,
    pub(crate) cases: Vec<Case>,
    pub(crate) parts: Vec<Part>,
}

/// Adds to a short list. The oldest makes way.
fn note<T>(all: &mut Vec<T>, x: T) {
    if all.len() >= NOTED {
        all.remove(0);
    }
    all.push(x);
}

impl News {
    pub(crate) fn is_default(&self) -> bool {
        *self == News::default()
    }

    /// Whether its habits, or its destinations, are still being learned.
    pub(crate) fn learning(&self, watched: i64, talks: bool) -> bool {
        let since = self.since.max(self.again.filter(|_| talks));
        since.is_none_or(|s| watched - s < LONG)
    }

    fn states(&mut self) -> impl Iterator<Item = &mut State> {
        let parts = self.parts.iter_mut().map(|p| &mut p.state);
        self.cases.iter_mut().map(|c| &mut c.state).chain(parts)
    }

    /// See [`State::writes`] and [`State::wrote`].
    pub(crate) fn writes(&mut self) {
        self.states().for_each(State::writes);
    }

    pub(crate) fn wrote(&mut self, done: bool) {
        self.states().for_each(|s| s.wrote(done));
    }

    /// Call when it was read from a file.
    pub(crate) fn in_file(&mut self) {
        self.states().for_each(State::in_file);
    }

    /// Whether a report waits for the file.
    pub(crate) fn presses(&self) -> bool {
        let cases = self.cases.iter().map(|c| &c.state);
        let mut all = cases.chain(self.parts.iter().map(|p| &p.state));
        all.any(|s| s.unwritten())
    }

    /// Whether something of it is not in the index.
    pub(crate) fn open(&self) -> bool {
        self.cases.iter().any(|c| c.state.open()) || self.parts.iter().any(|p| p.state.open())
    }

    /// Drops reports that are stored and cannot grow any more, and those that
    /// began before `oldest`, stored or not: habits are not kept for longer.
    pub(crate) fn prune(&mut self, wall: i64, oldest: i64) -> bool {
        let n = self.cases.len() + self.parts.len();
        let over = |start: i64, length: i64| wall - start > length + DAY;
        self.cases
            .retain(|c| c.start >= oldest && (c.state.open() || !over(c.start, COVERS)));
        self.parts
            .retain(|p| p.state.open() || !over(p.start, p.group.covers()));
        n != self.cases.len() + self.parts.len()
    }

    /// Takes out all that names one of these.
    pub(crate) fn forget(
        &mut self,
        mac: impl Fn(Mac) -> bool,
        addr: impl Fn(IpAddr) -> bool,
    ) -> bool {
        let before = self.clone();
        for c in &mut self.cases {
            let named =
                |i: &Item| i.macs.iter().any(|m| mac(*m)) || i.addrs.iter().any(|a| addr(*a));
            let n = c.items.len();
            c.items.retain(|i| !named(i));
            c.count = c.count.saturating_sub((n - c.items.len()) as u64);
        }
        self.cases.retain(|c| c.count > 0 || c.more);
        self.parts
            .retain(|p| !p.of.is_some_and(|(a, m)| addr(a) || mac(m)));
        self.takes.retain(|t| !addr(t.addr) && !mac(t.of));
        self.taken.retain(|t| !addr(t.addr) && !mac(t.of));
        self.unclear
            .retain(|u| !addr(u.addr) && !u.to.is_some_and(|t| addr(t.0)));
        self.spots
            .retain(|s| !matches!(s.at, Where::Address(a) if addr(a)));
        before != *self
    }

    pub(crate) fn part(
        &mut self,
        group: Group,
        start: i64,
        at: i64,
        sure: bool,
        of: Option<(IpAddr, Mac)>,
    ) {
        let same = |p: &&mut Part| (p.group, p.start) == (group, start) && p.of == of;
        if let Some(p) = self.parts.iter_mut().find(same) {
            if sure && !p.sure {
                p.sure = true;
                p.state.changed();
            }
            return;
        }
        let mut state = State::default();
        state.changed();
        self.parts.push(Part {
            group,
            start,
            at,
            sure,
            of,
            state,
        });
    }

    /// Whether it had a completed connection from this address.
    pub(crate) fn connected(&self, a: IpAddr) -> bool {
        (self.spots.iter()).any(|s| s.basis.sure() && s.at == Where::Address(a))
    }

    /// Whether it still has to be told that it uses this address.
    pub(crate) fn untold(&self, a: IpAddr, basis: Basis) -> bool {
        !self.taken.iter().any(|t| t.addr == a && t.basis >= basis)
    }

    pub(crate) fn tell_taken(&mut self, addr: IpAddr, of: Mac, basis: Basis) {
        let known = self.taken.iter().filter(|t| t.addr == addr);
        let basis = known.map(|t| t.basis).max().unwrap_or(basis).max(basis);
        self.taken.retain(|t| t.addr != addr);
        note(&mut self.taken, Taken { addr, of, basis });
    }

    /// Whether to tell something that cannot be told apart. Not each time
    /// again, as long as that lasts; but names are not listed, so another one
    /// is not noticed, and that they are new is told again the next day.
    pub(crate) fn tell_unclear(&mut self, x: Unclear) -> bool {
        let same = |u: &Unclear| (u.what, u.addr, u.to) == (x.what, x.addr, x.to);
        let quiet = if x.to.is_some() { 7 * DAY } else { DAY };
        let lately = |u: &Unclear| (x.at - u.at).abs() < quiet;
        if self.unclear.iter().any(|u| same(u) && lately(u)) {
            return false;
        }
        self.unclear.retain(|u| !same(u));
        note(&mut self.unclear, x);
        true
    }

    /// Notes a connection from somewhere. Returns another place where it is as
    /// well, if that is not known. To come back once can be a new lease or
    /// another radio network; to do it twice within the hour is not.
    ///
    /// What was normal or told with little to show for it is told again when
    /// more shows it.
    pub(crate) fn spot(
        &mut self,
        at: Where,
        t: i64,
        tell: bool,
        basis: Basis,
    ) -> Option<(Where, Basis)> {
        let Some(i) = self.spots.iter().position(|s| s.at == at) else {
            if self.spots.len() >= NOTED {
                // Many invented ones do not push out a real one.
                let key = |s: &Spot| (s.basis.sure(), s.known, s.last);
                let old = (0..self.spots.len()).min_by_key(|i| key(&self.spots[*i]));
                self.spots.remove(old.unwrap_or(0));
            }
            self.spots.push(Spot {
                at,
                last: t,
                back: None,
                known: None,
                basis,
            });
            return None;
        };
        self.spots[i].basis = self.spots[i].basis.max(basis);
        let before = self.spots[i].last;
        self.spots[i].last = before.max(t);
        let kind = std::mem::discriminant(&at);
        let same = |s: &Spot| s.at != at && std::mem::discriminant(&s.at) == kind;
        if t - before > HOUR {
            return None;
        }
        // It may be in more than two, and some of them known.
        // Both rest on the weaker of the two: a connection here does not prove
        // that it was there.
        let here = self.spots[i].known;
        let known = |s: &Spot| here.min(s.known) >= Some(basis.min(s.basis));
        let other = |s: &&(usize, &Spot)| same(s.1) && !known(s.1);
        let others = self.spots.iter().enumerate();
        let others = others.filter(|s| between(before, s.1.last, t));
        let j = others.filter(|s| other(&s)).max_by_key(|s| s.1.basis)?.0;
        let lately = |b: Option<i64>| b.is_some_and(|b| (t - b).abs() <= HOUR);
        let twice = lately(self.spots[i].back) || lately(self.spots[j].back);
        self.spots[i].back = Some(t);
        if tell && !twice {
            return None;
        }
        let basis = basis.min(self.spots[j].basis);
        for k in [i, j] {
            self.spots[k].known = self.spots[k].known.max(Some(basis));
        }
        tell.then(|| (self.spots[j].at, basis))
    }
}

/// Whether something else happened at `x` between two uses of the same thing,
/// and shortly before the second. Then both go on at once, and one has not
/// simply come after the other.
pub(crate) fn between(before: i64, x: i64, t: i64) -> bool {
    // Clocks of the tools differ a little.
    let slack = 5 * SECOND;
    before + slack < x && x + slack < t && t - x <= HOUR
}

/// How long an input has been heard, for one kind of fact.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Ear {
    last: i64,
    /// Time it was heard without a gap, at most what is needed.
    sum: i64,
}

impl Ear {
    /// A line of the time `t`. An input can say nothing for as long as `quiet`
    /// and be there. What is missed for longer is learned again, for as long as
    /// it was missed, and from the start if that was `away` or longer.
    pub(crate) fn hear(&mut self, t: i64, wall: i64, learning: i64, quiet: i64, away: i64) {
        if self.last == 0 || self.last > wall {
            // Or the clock was put back.
            self.last = t;
            return;
        }
        let gap = t - self.last;
        if gap <= 0 {
            return;
        }
        self.last = t;
        self.sum = if gap <= quiet {
            (self.sum + gap).min(learning)
        } else if gap <= away {
            (self.sum - gap).max(0)
        } else {
            0
        };
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.last == 0
    }

    pub(crate) fn open(&self, learning: i64) -> bool {
        self.sum >= learning
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEARN: i64 = 14 * DAY;
    const AWAY: i64 = 15 * DAY;

    #[test]
    fn a_source_is_learned_again_for_as_long_as_it_was_missed() {
        let mut e = Ear::default();
        let mut t = 100 * DAY;
        let hear = |e: &mut Ear, t: i64| e.hear(t, t, LEARN, DAY, AWAY);
        for _ in 0..14 * 4 {
            hear(&mut e, t);
            assert!(!e.open(LEARN));
            t += DAY / 4;
        }
        hear(&mut e, t);
        assert!(e.open(LEARN));
        t += 4 * DAY;
        hear(&mut e, t);
        let mut n = 0;
        while !e.open(LEARN) {
            t += DAY / 4;
            hear(&mut e, t);
            n += 1;
        }
        assert_eq!(n, 4 * 4);
        t += 16 * DAY;
        hear(&mut e, t);
        assert!(!e.open(LEARN));
        // A clock that jumps back does not stop it for ever.
        let back = t - 300 * DAY;
        for i in 0..=14 * 4 {
            hear(&mut e, back + i * DAY / 4);
        }
        assert!(e.open(LEARN));
    }

    #[test]
    fn weak_evidence_does_not_use_up_the_chance() {
        let mut k = Known::default();
        assert!(k.see(true, true, Basis::Answered, Gate::Open));
        assert!(!k.see(false, true, Basis::Answered, Gate::Open));
        assert!(k.see(false, true, Basis::Connection, Gate::Open));
        assert!(!k.see(false, true, Basis::Connection, Gate::Open));
        // Learned from packets that prove little: a connection is still told.
        let mut k = Known::default();
        assert!(!k.see(true, true, Basis::Answered, Gate::Learning));
        assert!(!k.see(false, false, Basis::Answered, Gate::Open));
        assert!(k.see(false, false, Basis::Connection, Gate::Open));
        // A source that is new itself does not take it from the others.
        let mut k = Known::default();
        assert!(!k.see(true, true, Basis::Connection, Gate::Deaf));
        assert!(k.see(false, true, Basis::Connection, Gate::Open));
        let mut k = Known::default();
        assert!(!k.see(true, true, Basis::Connection, Gate::Deaf));
        assert!(!k.see(false, false, Basis::Connection, Gate::Open));
    }

    fn item(n: usize, basis: Basis) -> Item {
        Item {
            key: n.to_string(),
            text: String::new(),
            basis,
            doubt: false,
            macs: vec![],
            addrs: vec![],
            seen: Value::Null,
        }
    }

    #[test]
    fn to_come_back_once_is_no_second_place() {
        let mut n = News::default();
        let (a, b) = (Where::Vlan(20), Where::Vlan(30));
        let min = 60 * SECOND;
        assert_eq!(n.spot(a, 0, true, Basis::Connection), None);
        assert_eq!(n.spot(b, 5 * min, true, Basis::Connection), None);
        assert_eq!(n.spot(a, 10 * min, true, Basis::Connection), None);
        assert_eq!(
            n.spot(b, 15 * min, true, Basis::Connection),
            Some((a, Basis::Connection))
        );
        // Once.
        assert_eq!(n.spot(a, 20 * min, true, Basis::Connection), None);
        assert_eq!(n.spot(b, 25 * min, true, Basis::Connection), None);
        // Nor is to do it once each day.
        let mut n = News::default();
        for d in 0..9 {
            n.spot(a, d * DAY, true, Basis::Connection);
            n.spot(b, d * DAY + 5 * min, true, Basis::Connection);
            assert_eq!(n.spot(a, d * DAY + 10 * min, true, Basis::Connection), None);
        }
        // What was so while it was learned is normal.
        let mut n = News::default();
        for i in 0..4 {
            n.spot([a, b][i % 2], i as i64 * min, false, Basis::Connection);
        }
        for i in 4..9 {
            assert_eq!(
                n.spot([a, b][i % 2], i as i64 * min, true, Basis::Connection),
                None
            );
        }
    }

    #[test]
    fn a_flood_of_weak_things_does_not_hide_a_strong_one() {
        let mut all = Vec::new();
        for n in 0..1000 {
            add(
                &mut all,
                What::Contact,
                n as i64,
                DAY,
                Some(item(n, Basis::Answered)),
            );
        }
        add(
            &mut all,
            What::Contact,
            5,
            DAY,
            Some(item(2000, Basis::Connection)),
        );
        assert_eq!(
            (all.len(), all[0].count, all[0].items.len()),
            (1, 1001, ITEMS)
        );
        assert!(all[0].items.iter().any(|i| i.key == "2000"));
        // The next day has a report of its own.
        add(
            &mut all,
            What::Contact,
            DAY,
            DAY,
            Some(item(1, Basis::Answered)),
        );
        assert_eq!((all.len(), all[1].count), (2, 1));
    }
}
