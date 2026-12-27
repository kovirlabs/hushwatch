//! All lists together, and which marks an event hits.

use crate::config::{Origin, Settings, Worth, worth};
use crate::local::{self, Entry};
use crate::mark::{self, Kind};
use crate::never::Never;
use crate::parse::{Format, Report};
use crate::seen::{End, Exchange, Seen, Way};
use crate::set::{Facts, NEVER, Set, Space, address};
use crate::store::{AHEAD, Fetch, Note};
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use tw_event::{Event, clean};

/// Longest mark that a hit shows, in bytes.
const SHOWN: usize = 300;
const SECOND: i64 = 1_000_000;

/// Which end of the event's flow the bad thing is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    Source,
    Destination,
}

/// An event has something in it that is on a list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Hit {
    pub list: String,
    /// All lists that have this mark, in the order of the settings. Their number says
    /// nothing about the worth.
    pub lists: Vec<String>,
    pub origin: Origin,
    pub kind: Kind,
    /// What was found, safe to show. It is the text of a stranger.
    pub mark: String,
    /// What the list says it is: malware, or why the owner put it there. Safe to show.
    pub what: String,
    /// For an address: which end it is. The device to look at is the other one.
    pub side: Option<Side>,
    pub exchange: Exchange,
    pub way: Way,
    /// The machine of the home that it is about: who called, or was called from
    /// outside. `None` if neither end is inside, or both are and nobody knows who began.
    pub host: Option<IpAddr>,
    /// [`Worth::Watch`] or [`Worth::Vote`].
    pub worth: Worth,
    /// Why it is no vote, by reason.
    pub weaker: Vec<&'static str>,
    /// Seconds since 1970: first seen by the list, and when it stops to count.
    pub since: Option<u32>,
    pub until: Option<u32>,
    /// Who put it on the local list.
    pub by: Option<String>,
}

/// A list ready to be asked.
pub struct Loaded {
    pub(crate) name: String,
    pub(crate) origin: Origin,
    pub(crate) format: Option<Format>,
    /// Tells one version of a list from the next.
    pub(crate) version: u64,
    pub(crate) as_of: i64,
    /// Its own date lies ahead of the clock; `as_of` is when it was read instead.
    pub(crate) clock_wrong: bool,
    pub(crate) read_at: Instant,
    /// Length of a list from outside, as it was fetched.
    pub(crate) bytes: usize,
    pub(crate) set: Set,
    pub(crate) names: Vec<Box<str>>,
    pub(crate) local: Vec<Entry>,
    pub(crate) report: Report,
}

impl Loaded {
    /// It was dated by a clock that has been set since. `now` is what that says, in
    /// microseconds.
    pub(crate) fn wrongly_dated(&self, now: i64) -> bool {
        let passed = i64::try_from(self.read_at.elapsed().as_micros()).unwrap_or(i64::MAX);
        let is = now.saturating_sub(self.as_of);
        self.clock_wrong && is.saturating_sub(passed).saturating_abs() > AHEAD
    }
}

/// Numbers about one list; none of its marks.
#[derive(Clone, Debug, Serialize)]
pub struct ListStatus {
    pub name: String,
    pub origin: Origin,
    pub format: Option<Format>,
    /// When it was fetched, or last confirmed to be unchanged. Microseconds.
    pub as_of: i64,
    pub age_secs: i64,
    /// Its date lies ahead of the clock, so its age is not known. The two above count from
    /// when it was read.
    pub clock_wrong: bool,
    /// Marks that count now, and those that are over.
    pub live: usize,
    pub expired: usize,
    pub memory: usize,
    /// Marks by what they are.
    pub kinds: BTreeMap<&'static str, u32>,
    pub report: Report,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Counts {
    pub events: u64,
    /// Events with at least one hit.
    pub hit: u64,
    pub votes: BTreeMap<&'static str, u64>,
    pub watch: BTreeMap<&'static str, u64>,
    /// Hits that a setting turns off.
    pub off: BTreeMap<&'static str, u64>,
    /// Why hits were no vote. One hit can have several reasons.
    pub weaker: BTreeMap<&'static str, u64>,
    /// Marks that were found but are over. An address with a port is two marks.
    pub expired: u64,
    /// Names in events that were not looked up: no names, or too many at once.
    pub odd_names: u64,
    pub names_over: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Status {
    pub lists: Vec<ListStatus>,
    /// Lists in the settings that are not there, by reason.
    pub missing: BTreeMap<String, String>,
    /// New lists that were refused since the last good one.
    pub refused: BTreeMap<String, Note>,
    /// What the program that fetches says of each list.
    pub fetched: BTreeMap<String, Fetch>,
    pub counts: Counts,
}

/// The lists in memory with what is known of them. A copy shares the lists, so it costs
/// next to nothing, however long they are.
#[derive(Clone, Default)]
pub struct Lists {
    pub(crate) all: Vec<Arc<Loaded>>,
    pub(crate) missing: BTreeMap<String, String>,
    pub(crate) refused: BTreeMap<String, Note>,
    pub(crate) fetched: BTreeMap<String, Fetch>,
}

pub struct Matcher {
    pub(crate) set: Arc<Settings>,
    pub(crate) never: Arc<Never>,
    pub(crate) lists: Lists,
    pub(crate) counts: Counts,
}

/// What is common to the hits of one event.
struct Look<'a> {
    set: &'a Settings,
    never: &'a Never,
    list: &'a Loaded,
    exchange: Exchange,
    way: Way,
    host: Option<IpAddr>,
    now: u32,
    counts: &'a mut Counts,
    out: &'a mut Vec<Hit>,
}

/// How something in the event was compared.
#[derive(Clone, Copy)]
struct How {
    space: Space,
    kind: Kind,
    /// The address it is about. One that many share is weaker.
    end: Option<(IpAddr, Side)>,
    /// It is a name above the one in the event.
    above: bool,
    /// Why it is no vote, beside the kind.
    more: Option<&'static str>,
}

impl How {
    fn new(space: Space, kind: Kind) -> How {
        How {
            space,
            kind,
            end: None,
            above: false,
            more: None,
        }
    }
}

impl Look<'_> {
    /// Says whether the mark is on the list and still counts.
    fn up(&mut self, how: How, key: &[u8], shown: impl FnOnce() -> String) -> bool {
        let Some(f) = self.list.set.find(how.space, key) else {
            return false;
        };
        if how.above && !f.under {
            return false;
        }
        if self.now >= f.until {
            self.counts.expired += 1;
            return false;
        }
        let f = *f;
        self.hit(&f, how, shown());
        true
    }

    fn hit(&mut self, f: &Facts, how: How, shown: String) {
        let kind = match how.end {
            Some((a, _)) if self.never.shared(a) => Kind::SharedAddress,
            _ => how.kind,
        };
        let origin = self.list.origin;
        let of = match origin {
            Origin::Feed => &self.set.feed,
            Origin::Local => &self.set.local,
        };
        let most = of.get(&kind).copied().unwrap_or(worth(origin, kind));
        if most == Worth::Off {
            *self.counts.off.entry(kind.name()).or_default() += 1;
            return;
        }
        let mut weaker: Vec<_> = how.more.into_iter().collect();
        if most < Worth::Vote {
            weaker.push(kind.name());
        }
        match self.exchange {
            Exchange::Completed => {}
            Exchange::Incomplete => weaker.push("not_completed"),
            Exchange::Datagram => weaker.push("datagram"),
            Exchange::Asked => weaker.push("only_asked"),
            Exchange::Unknown => weaker.push("exchange_unknown"),
        }
        match self.way {
            Way::Out => {}
            Way::In => weaker.push("called_from_outside"),
            Way::Within => weaker.push("both_inside"),
            Way::Beyond => weaker.push("both_outside"),
            Way::Unknown => weaker.push("direction_unknown"),
        }
        if f.compromised {
            weaker.push("compromised_site");
        }
        let worth = if weaker.is_empty() {
            Worth::Vote
        } else {
            Worth::Watch
        };
        let by = match worth {
            Worth::Vote => &mut self.counts.votes,
            _ => &mut self.counts.watch,
        };
        *by.entry(kind.name()).or_default() += 1;
        for w in &weaker {
            *self.counts.weaker.entry(w).or_default() += 1;
        }
        let entry = self.list.local.get(f.what as usize);
        let what = match entry {
            Some(e) => clean(&e.why, SHOWN),
            None => self
                .list
                .names
                .get(f.what as usize)
                .map_or("", |n| n)
                .into(),
        };
        self.out.push(Hit {
            list: self.list.name.clone(),
            lists: vec![],
            origin,
            kind,
            mark: clean(&shown, SHOWN),
            what,
            side: how.end.map(|e| e.1),
            exchange: self.exchange,
            way: self.way,
            host: self.host,
            worth,
            weaker,
            since: (f.since != 0).then_some(f.since),
            until: (f.until != NEVER).then_some(f.until),
            by: entry.map(|e| clean(&e.by, SHOWN)),
        });
    }

    fn end(&mut self, e: End, side: Side) {
        let a = e.address;
        let how = |space, kind| How {
            end: Some((a, side)),
            ..How::new(space, kind)
        };
        let port = e.port.filter(|_| e.server);
        if let Some(p) = port {
            let kind = if self.set.web_ports.contains(&p) {
                Kind::AddressWebPort
            } else {
                Kind::AddressPort
            };
            let (k, n) = address(a, port);
            let shown = || SocketAddr::new(a, p).to_string();
            if self.up(how(Space::AddressPort, kind), &k[..n], shown) {
                return;
            }
        }
        let (k, n) = address(a, None);
        let other = How {
            more: Some("other_port"),
            ..how(Space::PortOfAddress, Kind::Address)
        };
        if self.up(how(Space::Address, Kind::Address), &k[..n], || {
            a.to_string()
        }) || self.up(other, &k[..n], || a.to_string())
        {
            return;
        }
        if let Some(p) = port {
            let (k, n) = address(a, port);
            let shown = || SocketAddr::new(a, p).to_string();
            self.up(how(Space::UrlAddress, Kind::UrlHost), &k[..n], shown);
        }
    }

    fn name(&mut self, n: &str) {
        let shown = || n.to_string();
        let domain = How::new(Space::Domain, Kind::Domain);
        if self.up(domain, n.as_bytes(), shown) {
            return;
        }
        if self.list.set.under {
            let how = How {
                above: true,
                ..domain
            };
            let mut above = n.split_once('.');
            while let Some((_, x)) = above {
                if self.up(how, x.as_bytes(), shown) {
                    return;
                }
                above = x.split_once('.');
            }
        }
        let host = How::new(Space::UrlName, Kind::UrlHost);
        self.up(host, n.as_bytes(), shown);
    }

    fn hash(&mut self, space: Space, kind: Kind, s: &str) {
        if let Some(h) = mark::hex(s) {
            self.up(How::new(space, kind), &h, || mark::text(&h));
        }
    }
}

impl Matcher {
    /// Without any list.
    pub fn new(set: Settings) -> Result<Matcher, String> {
        set.check()?;
        let never = Arc::new(Never::new(&set)?);
        Ok(Matcher {
            set: Arc::new(set),
            never,
            lists: Lists::default(),
            counts: Counts::default(),
        })
    }

    pub fn never(&self) -> &Never {
        &self.never
    }

    /// Everything in an event that is on a list, one hit for each list, votes first.
    /// `now` is this machine's clock, in
    /// microseconds since 1970, and decides which entries still count.
    ///
    /// A connection makes several events (Zeek's `conn` and `ssl`, Suricata's
    /// `flow` and `tls`), and each of them can hit. They are one observation; whoever
    /// adds them up has to know a connection again by its Community ID.
    pub fn look(&mut self, e: &Event, now: i64) -> Vec<Hit> {
        self.counts.events += 1;
        let mut out = vec![];
        if self.lists.all.iter().all(|l| l.set.len() == 0) {
            return out;
        }
        let s = Seen::of(e, self.set.max_names);
        self.counts.odd_names += s.odd_names as u64;
        self.counts.names_over += s.names_over as u64;
        let outside = |a: IpAddr| !self.never.inside(a);
        let ends = s
            .ends
            .map(|e| e.map(|e| Some(e).filter(|e| outside(e.address))));
        let (way, host) = self.way(&s);
        let now = u32::try_from(now / SECOND).unwrap_or(0);
        for list in &self.lists.all {
            let mut l = Look {
                set: &self.set,
                never: &self.never,
                list,
                exchange: s.exchange,
                way,
                host,
                now,
                counts: &mut self.counts,
                out: &mut out,
            };
            for (e, side) in ends.iter().flatten().zip([Side::Source, Side::Destination]) {
                if let Some(e) = e {
                    l.end(*e, side);
                }
            }
            for n in &s.names {
                l.name(n);
            }
            if let Some(u) = &s.url {
                l.up(How::new(Space::Url, Kind::Url), u.as_bytes(), || {
                    format!("http://{u}")
                });
            }
            for c in &s.certificates {
                l.hash(Space::Certificate, Kind::Certificate, c);
            }
            for f in &s.files {
                l.hash(Space::File, Kind::File, f);
            }
            if let Some(j) = s.ja3 {
                l.hash(Space::Ja3, Kind::Ja3, j);
            }
            if let Some(j) = s.ja4 {
                let j = j.to_ascii_lowercase();
                l.up(How::new(Space::Ja4, Kind::Ja4), j.as_bytes(), || j.clone());
            }
        }
        for i in 0..out.len() {
            let same =
                |h: &&Hit| (h.kind, h.side, &h.mark) == (out[i].kind, out[i].side, &out[i].mark);
            out[i].lists = out.iter().filter(same).map(|h| h.list.clone()).collect();
        }
        // By level, and else in the order of the settings.
        out.sort_by_key(|h| Reverse(h.worth));
        self.counts.hit += u64::from(!out.is_empty());
        out
    }

    /// Who called whom, and which machine of the home it is about.
    fn way(&self, s: &Seen) -> (Way, Option<IpAddr>) {
        let Some(ends) = s.ends else {
            return (Way::Unknown, None);
        };
        let ends = ends.map(|e| e.address);
        let inside = ends.map(|a| self.never.inside(a));
        let only = match inside {
            [true, false] => Some(ends[0]),
            [false, true] => Some(ends[1]),
            _ => None,
        };
        let Some(i) = s.began else {
            return (Way::Unknown, only);
        };
        match (inside[i], inside[1 - i]) {
            (true, false) => (Way::Out, only),
            (false, true) => (Way::In, only),
            (true, true) => (Way::Within, Some(ends[i])),
            (false, false) => (Way::Beyond, None),
        }
    }

    /// The lists as they are, to hand them to another matcher with the same settings.
    pub fn lists(&self) -> Lists {
        self.lists.clone()
    }

    /// Goes on with other lists. The numbers stay. Returns those until now: to let go of
    /// the last copy of a long list takes time, which should not be where events wait.
    #[must_use = "let go of it where no event waits"]
    pub fn take(&mut self, new: Lists) -> Lists {
        std::mem::replace(&mut self.lists, new)
    }

    pub fn counts(&self) -> &Counts {
        &self.counts
    }

    pub fn status(&self, now: i64) -> Status {
        self.lists.status(now, self.counts.clone())
    }

    /// The local list in memory, from its entries.
    pub(crate) fn local(&self, all: Vec<Entry>, version: u64, as_of: i64) -> Loaded {
        local::load(all, version, as_of, &self.set, &self.never)
    }
}

impl Lists {
    /// Puts a list in, or in the place of the one with the same name.
    pub(crate) fn put(&mut self, l: Loaded) {
        self.missing.remove(&l.name);
        let l = Arc::new(l);
        match self.all.iter_mut().find(|x| x.name == l.name) {
            Some(x) => *x = l,
            None => self.all.push(l),
        }
    }

    /// What came of looking whether a list has changed. Its name if it has.
    pub(crate) fn now(&mut self, name: &str, x: Result<Option<Loaded>, String>) -> Option<String> {
        match x {
            Ok(Some(x)) => {
                self.put(x);
                return Some(name.into());
            }
            Ok(None) => self.missing.remove(name),
            Err(e) => self.missing.insert(name.into(), e),
        };
        None
    }

    /// Numbers only: no mark, no address and no name of a list's content. It goes through
    /// all marks, so for long lists it is better asked of a copy.
    pub fn status(&self, now: i64, counts: Counts) -> Status {
        let seconds = u32::try_from(now / SECOND).unwrap_or(0);
        let one = |l: &Arc<Loaded>| {
            let live = l.set.live(seconds);
            ListStatus {
                name: l.name.clone(),
                origin: l.origin,
                format: l.format,
                as_of: l.as_of,
                age_secs: now.saturating_sub(l.as_of).max(0) / SECOND,
                clock_wrong: l.clock_wrong,
                live,
                expired: l.set.len() - live,
                memory: l.set.memory(),
                kinds: l.set.kinds(),
                report: l.report.clone(),
            }
        };
        Status {
            lists: self.all.iter().map(one).collect(),
            missing: self.missing.clone(),
            refused: self.refused.clone(),
            fetched: self.fetched.clone(),
            counts,
        }
    }
}
