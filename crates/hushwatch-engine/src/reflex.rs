//! Reflex: a fast level for each host, Quiet, Watch or Act, from everything the engine
//! reads. **Log only:** it says what it would have called for, and nothing asks it
//! before acting.
//!
//! What leads to which level is decided in `tw-reflex`. This decides what each event
//! is, in [`evidence`], keeps what stands for each host, and tells when its level rises.
//! How much a host does is not looked at, and nobody is given a number.
//!
//! **Watch** is reported once for a host and day, **Act** always. A report lists what
//! stands: each sign and vote, since when, until when, and which sources told of it.
//!
//! **What stands is kept** in a file, signs and votes alike, with the number of the last
//! line that was taken in. After a crash the lines after it are read again, and nothing
//! is lost or counted for another line.
//!
//! **Time** is this machine's clock. What an event says of its own time makes it
//! end up to five minutes earlier at most. If that is more than a day ago, as after a long standstill, it has no
//! vote: two that were days apart must not meet because they are read together.
//!
//! **Room** is limited, for hosts inside and outside apart, and outside for each /64 of
//! IPv6. A new host only takes the place of one with as much or less behind it, see
//! [`Rank`]. Nobody at Act gives way. Where a vote is lost, that is reported once a day,
//! and a login with a planted name is reported even if there is no place.
//!
//! **Guests** are left out. The VLAN of an event only tells about the end that it
//! belongs to, see `Book::vlan`.

pub mod evidence;
mod logins;

use crate::config::Config;
use crate::index;
use crate::rhythms::contact;
use evidence::Found;
use ipnet::IpNet;
use logins::Logins;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::hash::{BuildHasher, DefaultHasher, Hash, Hasher, RandomState};
use std::io::{self, ErrorKind, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tw_device::{Guests, Who};
use tw_event::{Event, Mac};
use tw_key::EntityId;
use tw_marks::Hit;
use tw_reflex::{Channel, Evidence, HostReflex, Level, Now, Sign, Standing, Strength, Transition};
use tw_rules::{Confidence, Detection, Rules};

const SECOND: i64 = 1_000_000;
const DAY: i64 = 86_400 * SECOND;
const MINUTE: i64 = 60 * SECOND;
/// So often every host is told the time, in case the clock is put back.
const TICK: i64 = MINUTE;
/// A connection that ended longer ago says nothing about now.
const FRESH: i64 = 300 * SECOND;
/// A change is on the disk after this long.
const SAVE: Duration = Duration::from_secs(600);
/// The clock may seem to go back by this much, as two threads read it.
const CLOSE: i64 = 60 * SECOND;
/// Reports of others that are remembered, and for how long.
const HEARD: usize = 10_000;
const HEARD_FOR: i64 = 12 * DAY;
/// Reports that wait for the index.
const UNTOLD: usize = 10_000;
/// Places for one /64 outside, where one line has all addresses. Fewer if there is
/// little room.
const SHARE: usize = 16;
/// Hosts without a place whose login with a planted name was reported today.
const PLACELESS: usize = 10_000;
/// Days that the status tells of.
const DAYS: usize = 31;

/// The settings, `[reflex]` in the engine's configuration.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    pub enabled: bool,
    /// Signs that lead to Watch alone. Of all others it takes two different ones that
    /// stand at the same moment. The names are in [`tw_reflex::Sign`].
    pub strong: Vec<String>,
    /// How many minutes a sign stands after it was last seen: 10 to 1440.
    pub hold_minutes: i64,
    /// The same for single signs, by name. If it is not named here, `device_returned`
    /// stands for a day: such a report comes once, and maybe at night. Votes always do.
    pub holds: BTreeMap<String, i64>,
    /// Categories of signatures that are a vote if the connection was completed.
    pub vote_categories: Vec<String>,
    /// A machine that reports failed logins to so many accounts within so many seconds
    /// is a vote against who tried.
    pub log_accounts: usize,
    pub log_secs: i64,
    /// Places for hosts inside, and for those outside.
    pub inside: usize,
    pub outside: usize,
    /// Reports of Watch in a day. More are put into one.
    pub reports_per_day: usize,
    /// Hosts that the page "What needs attention" gets. More are counted there.
    pub page_hosts: usize,
}

impl Default for Settings {
    fn default() -> Self {
        let words = |w: &[&str]| w.iter().map(|s| s.to_string()).collect();
        let usual = tw_reflex::Settings::default();
        let strong = (Sign::ALL.into_iter()).filter(|s| usual.strength(*s) == Strength::Strong);
        Settings {
            enabled: false,
            strong: strong.map(|s| s.name().to_string()).collect(),
            hold_minutes: 60,
            holds: BTreeMap::new(),
            vote_categories: words(&[
                "A Network Trojan was detected",
                "Malware Command and Control Activity Detected",
                "Domain Observed Used for C2 Detected",
                "Exploit Kit Activity Detected",
                "Successful Credential Theft Detected",
                "Targeted Malicious Activity was Detected",
                "Executable code was detected",
                "Web Application Attack",
                "Attempted User Privilege Gain",
                "Unsuccessful User Privilege Gain",
                "Successful User Privilege Gain",
                "Attempted Administrator Privilege Gain",
                "Successful Administrator Privilege Gain",
            ]),
            log_accounts: 8,
            log_secs: 600,
            inside: 2000,
            outside: 2000,
            reports_per_day: 20,
            page_hosts: 200,
        }
    }
}

impl Settings {
    pub fn check(&self) -> Result<(), String> {
        for (name, n, lo, hi) in [
            ("log_accounts", self.log_accounts, 2, 1000),
            ("inside", self.inside, 10, 10_000),
            ("outside", self.outside, 10, 10_000),
            ("reports_per_day", self.reports_per_day, 1, 1000),
            ("page_hosts", self.page_hosts, 1, 1000),
        ] {
            if !(lo..=hi).contains(&n) {
                return Err(format!("{name} must be {lo} to {hi}"));
            }
        }
        if !(1..=86_400).contains(&self.log_secs) {
            return Err("log_secs must be 1 to 86400".into());
        }
        let known = |name: &String| match Sign::from_name(name) {
            Some(_) => Ok(()),
            None => Err(format!("there is no sign with the name \"{name}\"")),
        };
        self.strong
            .iter()
            .chain(self.holds.keys())
            .try_for_each(known)?;
        let mut holds = self.holds.values().chain([&self.hold_minutes]);
        if holds.any(|m| !(10..=1440).contains(m)) {
            return Err("hold_minutes and holds must be 10 to 1440".into());
        }
        self.table().map(|_| ())
    }

    fn strength(&self, s: Sign) -> Strength {
        match self.strong.iter().any(|x| x == s.name()) {
            true => Strength::Strong,
            false => Strength::Weak,
        }
    }

    /// The table for `tw-reflex`.
    fn table(&self) -> Result<Table, String> {
        let mut t = tw_reflex::Settings::default();
        t.vote_holds = DAY;
        for s in Sign::ALL {
            t.set_strength(s, self.strength(s));
            let usual = match s {
                Sign::DeviceReturned => DAY / MINUTE,
                _ => self.hold_minutes,
            };
            let minutes = self.holds.get(s.name()).copied().unwrap_or(usual);
            t.set_hold(s, minutes.saturating_mul(MINUTE));
        }
        tw_reflex::Config::new(t)
            .map(Arc::new)
            .map_err(|e| e.to_string())
    }
}

type Table = Arc<tw_reflex::Config>;

/// What the rest of the configuration says about whom to look at.
#[derive(Clone, Debug, Default)]
pub struct Site {
    pub internal: Vec<IpNet>,
    /// Sources no rule looks at.
    pub ignore: Vec<IpNet>,
    pub guests: Guests,
}

/// A sign or vote that stands, as it is kept and reported. No original event: it may
/// hold a password.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Reason {
    /// By its name in `tw-reflex`.
    pub sign: String,
    pub vote: bool,
    pub since: i64,
    pub last: i64,
    pub until: i64,
    /// The latest event of it, in words, and by its number at its source.
    pub what: String,
    id: Option<String>,
    /// All that told of it.
    pub sources: BTreeSet<String>,
    /// If a report about an address came late: the earliest time that such a one is about.
    /// It counts from when it was told, and somebody else may have the address by then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub about: Option<i64>,
}

/// How [`Reason::what`] begins if a rule found it. The name of the rule follows.
pub const REPORTED: &str = "reported as ";

/// A host above Quiet.
#[derive(Clone, Debug, PartialEq)]
pub struct Raised {
    pub who: IpAddr,
    pub inside: bool,
    pub level: Level,
    /// Since when, if that is known.
    pub since: Option<i64>,
    pub reasons: Vec<Reason>,
}

/// Who is above Quiet at a moment.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Attention {
    /// Act before Watch, and then the newest change first: of the level, or a new sign.
    pub hosts: Vec<Raised>,
    /// Hosts at Act and at Watch that are not among them.
    pub left_out: [usize; 2],
    /// Whether all places for hosts inside and outside are taken.
    pub full: [bool; 2],
    /// In the last 24 hours, for so long they would have counted: whether votes were lost for
    /// lack of room, and how many hosts without a place tried to log in with a planted name.
    /// Of those it knows [`PLACELESS`], so it can be more.
    pub votes_lost: bool,
    pub placeless: usize,
}

/// What is kept of a host over a restart.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Memory {
    standing: Vec<Reason>,
    /// The last day on which it was reported for Watch.
    watch_day: Option<i64>,
    /// Somebody answered it.
    answered: bool,
    /// The level it had, and since when. Not known if the file is from before this.
    level: Option<(String, i64)>,
}

impl Memory {
    /// Whether anything of it is needed after a restart.
    fn matters(&self, wall: i64) -> bool {
        let today = self.watch_day >= Some(wall.div_euclid(DAY));
        today || !self.standing.is_empty()
    }
}

/// What is told of a sign besides its times.
#[derive(Clone, Debug, Default)]
struct Note {
    what: String,
    id: Option<String>,
    sources: BTreeSet<String>,
    about: Option<i64>,
}

struct Host {
    reflex: HostReflex,
    /// When its level last changed.
    changed: Option<i64>,
    /// For whatever stands.
    notes: BTreeMap<Evidence, Note>,
    watch_day: Option<i64>,
    answered: bool,
    last: i64,
}

impl Host {
    fn new(table: &Table, now: i64) -> Host {
        Host {
            reflex: HostReflex::new(table.clone(), Now(now)),
            changed: None,
            notes: BTreeMap::new(),
            watch_day: None,
            answered: false,
            last: now,
        }
    }

    /// As it was before a restart. What was reached then was told then.
    fn again(table: &Table, m: Memory, now: i64) -> Host {
        let known = |r: Reason| {
            let what = Evidence::from_name(&r.sign)?;
            let times = Standing {
                what,
                since: r.since,
                last: r.last,
                until: r.until,
            };
            let note = Note {
                what: r.what,
                id: r.id,
                sources: r.sources,
                about: r.about,
            };
            Some((times, (what, note)))
        };
        let (times, notes): (Vec<_>, _) = m.standing.into_iter().filter_map(known).unzip();
        let at = |t| HostReflex::resume(table.clone(), Now(t), &times);
        let reflex = at(now);
        let level = reflex.level(Now(now));
        let changed = m.level.map(|(was, since)| {
            if was == name_of(level) {
                return since;
            }
            // It fell when one of these ended.
            let ends = times.iter().map(|s| s.until).filter(|t| *t <= now);
            let ends = ends.filter(|t| at(*t).level(Now(*t)) == level);
            ends.min().unwrap_or(now)
        });
        let mut h = Host {
            reflex,
            changed,
            notes,
            watch_day: m.watch_day,
            answered: m.answered,
            last: now,
        };
        h.forget(now);
        h
    }

    fn memory(&self, now: i64) -> Memory {
        Memory {
            standing: self.reasons(now),
            watch_day: self.watch_day,
            answered: self.answered,
            level: self.changed.map(|t| {
                let level = self.reflex.level(Now(now));
                (name_of(level).to_string(), t)
            }),
        }
    }

    /// Lets time pass, so that what is over ends.
    fn look(&mut self, now: i64) {
        if let Some(t) = self.reflex.look(Now(now)) {
            self.changed = Some(t.at.0);
        }
    }

    /// Why it has its level.
    fn reasons(&self, now: i64) -> Vec<Reason> {
        let all = self.reflex.standing(Now(now)).into_iter();
        all.map(|s| {
            let n = self.notes.get(&s.what).cloned().unwrap_or_default();
            Reason {
                sign: s.what.name().into(),
                vote: s.what.votes(),
                since: s.since,
                last: s.last,
                until: s.until,
                what: n.what,
                id: n.id,
                sources: n.sources,
                about: n.about,
            }
        })
        .collect()
    }

    /// Forgets what is over.
    fn forget(&mut self, now: i64) {
        let on: Vec<Evidence> = (self.reflex.standing(Now(now)).iter())
            .map(|s| s.what)
            .collect();
        self.notes.retain(|e, _| on.contains(e));
    }

    fn has_vote(&self, now: i64) -> bool {
        self.reflex.votes(Now(now)).any()
    }

    /// Notes what was found, and returns how its level changed.
    fn note(
        &mut self,
        is: Evidence,
        what: String,
        (source, id): (&str, Option<String>),
        (at, wall): (i64, i64),
    ) -> Option<Transition> {
        let change = self.reflex.event(Now(wall), at, is);
        self.changed = change.map(|t| t.at.0).or(self.changed);
        let n = self.notes.entry(is).or_default();
        (n.what, n.id) = (what, id);
        n.sources.insert(source.into());
        change
    }

    /// What is behind it, and when its votes end.
    fn rank(&self, inside: bool, now: i64) -> (Rank, i64) {
        if self.reflex.level(Now(now)) == Level::Act {
            return (Rank::Act, 0);
        }
        let all = self.reflex.standing(Now(now)).into_iter();
        let ends = all.filter(|s| s.what.votes()).map(|s| s.until).max();
        match ends {
            Some(t) => (Rank::Vote, t),
            // Of those outside nobody can tell. After a day nothing of it stands.
            None if inside && self.answered && now.saturating_sub(self.last) < DAY => {
                (Rank::Answered, 0)
            }
            None => (Rank::Invented, 0),
        }
    }
}

/// As the file and the page call it.
pub fn name_of(l: Level) -> &'static str {
    match l {
        Level::Quiet => "quiet",
        Level::Watch => "watch",
        Level::Act => "act",
    }
}

/// What is behind a host, so that it has its place. It gives way to one of the same
/// rank or a higher one, and at Act to nobody.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    /// Maybe only an address in a forged packet.
    Invented,
    /// Inside, and somebody answered it; heard of within a day.
    Answered,
    /// One kind of vote. Among these, the one whose vote ends first gives way.
    Vote,
    Act,
}

impl Rank {
    /// That of a new host about which this was found.
    fn of(e: Evidence) -> Rank {
        match e {
            Evidence::PlantedLogin => Rank::Act,
            Evidence::Vote(_) => Rank::Vote,
            Evidence::Sign(_) => Rank::Invented,
        }
    }
}

/// The /64 of an IPv6 address.
fn network(a: IpAddr) -> Option<[u16; 4]> {
    match a {
        IpAddr::V4(_) => None,
        IpAddr::V6(x) => x.segments().first_chunk().copied(),
    }
}

/// What happened on a day. For the status, so numbers only.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Day {
    /// Times a host came to Act, and by which votes.
    act: u64,
    act_by: BTreeMap<String, u64>,
    /// Times a host got a vote and had none: so often a rule that is content with one
    /// would have blocked.
    one_vote: u64,
    one_vote_by: BTreeMap<String, u64>,
    /// Times a host came to Watch.
    watch: u64,
    /// Reports of Watch, and hosts for which there was none any more.
    reported: usize,
    more: u64,
    more_told: u64,
    /// Votes for which there was no room, or not any more.
    votes_lost: u64,
    lost_told: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Report {
    act: bool,
    who: IpAddr,
    at: i64,
    by: String,
    reasons: Vec<Reason>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Counts {
    /// Signs and votes, by name.
    evidence: BTreeMap<String, u64>,
    not_used: BTreeMap<String, u64>,
    seen_before: u64,
    /// Votes that were too old to count when they were read.
    votes_too_old: u64,
    /// Hosts that were pushed out, and those for which there was no place.
    pushed_out: u64,
    without_room: u64,
    /// Those whose failed logins were given up while they still counted.
    logins_lost: u64,
    reports_lost: u64,
}

/// The file.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Stored {
    guests: Guests,
    /// Mixed into the hashes of account names.
    salt: u64,
    lines: BTreeMap<String, u64>,
    hosts: BTreeMap<IpAddr, Memory>,
    logins: Logins,
    /// Hosts without a place whose planted login was reported, and on which day.
    placeless: (i64, BTreeSet<IpAddr>),
    /// When a vote was lost last, and when each host without a place tried to log in with a
    /// planted name last. For the page: midnight ends neither. A file from before this lacks
    /// `lost_at`, and one that says that nothing was lost does not.
    #[serde(deserialize_with = "there")]
    lost_at: Option<Option<i64>>,
    without_place: BTreeMap<IpAddr, i64>,
    untold: Vec<Report>,
    /// Reports of others that were taken in, and when.
    heard: BTreeMap<String, i64>,
    days: BTreeMap<i64, Day>,
    counts: Counts,
}

fn there<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<i64>>, D::Error> {
    Option::deserialize(d).map(Some)
}

impl Stored {
    /// A file from before this says of what was lost only on which day it was. It counts as
    /// of the end of that day.
    fn when_lost(&mut self, wall: i64) {
        let end = |day: i64| (day + 1).saturating_mul(DAY).min(wall);
        if self.lost_at.is_none() {
            let lost = self.days.iter().rev().find(|(_, d)| d.votes_lost > 0);
            self.lost_at = Some(lost.map(|(day, _)| end(*day)));
            let (day, all) = &self.placeless;
            self.without_place = all.iter().map(|a| (*a, end(*day))).collect();
        }
        self.no_later(wall);
    }

    /// No time lies ahead of the clock, or it would count for longer than a day after the
    /// clock was put back.
    fn no_later(&mut self, wall: i64) {
        let lost = self.lost_at.iter_mut().flatten();
        let times = self.without_place.values_mut().chain(lost);
        times.for_each(|t| *t = (*t).min(wall));
    }

    fn tell(&mut self, r: Report) {
        match self.untold.len() < UNTOLD {
            true => self.untold.push(r),
            false => self.counts.reports_lost += 1,
        }
    }
}

#[derive(Default)]
struct Inner {
    /// Without the hosts, which are in `hosts`.
    kept: Stored,
    hosts: HashMap<IpAddr, Host>,
    /// The latest time by this machine's clock, and when all hosts were told it.
    wall: i64,
    ticked: i64,
    unsaved: Option<Instant>,
    writing: Option<Instant>,
    hurry: bool,
    save_errors: u64,
}

impl Inner {
    /// The time to use for `wall`. Detections and reports come from two threads, and
    /// one may have looked at the clock a little earlier.
    fn clock(&mut self, wall: i64) -> i64 {
        let back = self.wall.saturating_sub(wall);
        if back > CLOSE {
            // It was put back: all hosts are to be told now.
            self.ticked = i64::MIN;
        }
        if !(0..=CLOSE).contains(&back) {
            self.wall = wall;
        }
        self.wall
    }
}

pub struct Book {
    file: PathBuf,
    set: Settings,
    site: Site,
    table: Table,
    inner: Mutex<Inner>,
}

/// Reports that were handed out, to be called told once they are stored.
#[derive(Debug, Default)]
pub struct Handed {
    pub reports: Vec<Detection>,
    told: Vec<(bool, IpAddr, i64)>,
    more: Option<(i64, u64)>,
    lost: Option<i64>,
}

/// One event, for [`Book::see`].
pub struct Line<'a> {
    pub input: &'a str,
    pub number: u64,
    pub event: &'a Event,
    /// What the rules found when they looked at it.
    pub found: &'a [Detection],
    /// What in it is on a list of known bad marks, the best first.
    pub hits: &'a [Hit],
}

fn says(p: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", p.display())
}

fn within(nets: &[IpNet], a: IpAddr) -> bool {
    nets.iter().any(|n| n.contains(&a))
}

/// The address that a device had last, if `entity` is its hardware address. One that
/// only counts between neighbours says nothing.
pub fn address_of(devices: &tw_device::Book, entity: &str) -> Option<IpAddr> {
    let mac: Mac = entity.strip_prefix("mac:")?.parse().ok()?;
    let near = |a: &IpAddr| matches!(a, IpAddr::V6(x) if x.is_unicast_link_local());
    let r = devices.register();
    let all = r.get(mac)?.addresses.iter().filter(|x| !near(&x.addr));
    let last = all.max_by_key(|x| (x.to, x.addr.is_ipv4()));
    last.map(|x| x.addr)
}

/// The book, if it is switched on. If not, there can still be a file from before,
/// which is removed if guests were named since then.
pub fn open(cfg: &Config) -> Result<Option<Book>, String> {
    let file = cfg.state.join("reflex.json");
    if !cfg.reflex.enabled && !file.exists() {
        return Ok(None);
    }
    let site = Site {
        internal: cfg.rules.internal.clone(),
        ignore: cfg.rules.ignore_sources.clone(),
        guests: Guests::new(&cfg.devices, &cfg.rules.internal),
    };
    let (now, wall) = (Instant::now(), index::now_micros());
    let b = Book::open(&cfg.state, cfg.reflex.clone(), site, wall, now)?;
    if cfg.reflex.enabled {
        return Ok(Some(b));
    }
    b.work(now, true);
    Ok(None)
}

impl Book {
    /// Opens `reflex.json` in `state`.
    pub fn open(
        state: &Path,
        set: Settings,
        site: Site,
        wall: i64,
        now: Instant,
    ) -> Result<Book, String> {
        std::fs::create_dir_all(state).map_err(|e| says(state, e))?;
        let file = state.join("reflex.json");
        let mut unsaved = None;
        let mut kept = match std::fs::read(&file) {
            Err(e) if e.kind() == ErrorKind::NotFound => Stored::default(),
            // Not being allowed to read is no reason to forget everything.
            Err(e) => return Err(says(&file, e)),
            Ok(b) => serde_json::from_slice(&b).or_else(|_| {
                // It may name guests.
                let gone = match site.guests.any() {
                    true => std::fs::remove_file(&file),
                    false => std::fs::rename(&file, file.with_extension("bad")),
                };
                eprintln!(
                    "hushwatch-engine: cannot understand {}; what reflex knew is lost",
                    file.display()
                );
                gone.map(|()| Stored::default()).map_err(|e| says(&file, e))
            })?,
        };
        if !kept.guests.covers(&site.guests) {
            // Nobody can tell any more whether one of these was a guest.
            if !(kept.hosts.is_empty() && kept.logins.is_empty() && kept.untold.is_empty()) {
                eprintln!(
                    "hushwatch-engine: other guests are named than before; what reflex knew is forgotten"
                );
            }
            (kept.hosts, kept.logins) = Default::default();
            (kept.placeless, kept.untold) = Default::default();
            kept.without_place.clear();
            unsaved = Some(now);
        }
        kept.guests = site.guests.clone();
        kept.when_lost(wall);
        if kept.salt == 0 {
            kept.salt = RandomState::new().hash_one(wall) | 1;
        }
        let table = set.table()?;
        let hosts = std::mem::take(&mut kept.hosts);
        let again = |(a, m)| (a, Host::again(&table, m, wall));
        let mut hosts: HashMap<_, _> = hosts.into_iter().map(again).collect();
        hosts.retain(|_, h| h.memory(wall).matters(wall));
        Ok(Book {
            file,
            set,
            site,
            inner: Mutex::new(Inner {
                kept,
                hosts,
                wall,
                ticked: wall,
                hurry: unsaved.is_some(),
                unsaved,
                ..Inner::default()
            }),
            table,
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The number of the last line of this input that was taken in.
    pub fn last_line(&self, input: &str) -> u64 {
        self.lock().kept.lines.get(input).copied().unwrap_or(0)
    }

    /// Whether to look at a host.
    fn follow(&self, a: IpAddr, vlan: Option<u16>) -> Result<bool, &'static str> {
        let one = matches!(EntityId::address(a), EntityId::Address(_))
            && !(a.is_unspecified() || a.is_multicast() || a.is_loopback());
        if !one || matches!(a, IpAddr::V4(x) if x.is_broadcast()) {
            return Err("no_host");
        }
        if within(&self.site.ignore, a) {
            return Err("ignored");
        }
        let inside = within(&self.site.internal, a);
        let guest = match inside {
            true => self.site.guests.who(Some(a), vlan) != Who::Home,
            // Without the VLAN, too: one that is not of guests proves nothing here.
            false => self.site.guests.maybe(a, vlan) || self.site.guests.maybe(a, None),
        };
        if guest { Err("guests") } else { Ok(inside) }
    }

    /// The VLAN of an event if it tells where `a` is. It is that of the place where the
    /// packets were seen. If both ends are inside, that can be the network of either;
    /// and a rule can find something about a host that has no part in the event.
    fn vlan(&self, e: &Event, a: IpAddr) -> Option<u16> {
        let v = e.link?.vlan?;
        let f = e.flow?;
        let ends = [f.src_ip, f.dst_ip].map(|x| x.to_canonical());
        let both = ends.iter().all(|x| within(&self.site.internal, *x));
        (ends.contains(&a.to_canonical()) && !both).then_some(v)
    }

    /// Takes in an event. `wall` is the time by this machine's clock when it is read,
    /// also if the line is from a file of days ago: time must not go back and forth.
    pub fn see(&self, line: Line, rules: &Rules, wall: i64, now: Instant) {
        let e = line.event;
        let at = e.ts_micros.unwrap_or(wall);
        let found = evidence::of(e, rules, line.found, line.hits, &self.set);
        let failed = rules.failed_at_itself(e);
        let answered = self.answered(e, wall);
        let mut i = self.lock();
        let i = &mut *i;
        let wall = i.clock(wall);
        match i.kept.lines.get_mut(line.input) {
            Some(n) if *n >= line.number => {
                i.kept.counts.seen_before += 1;
                return;
            }
            Some(n) => *n = line.number,
            None => drop(i.kept.lines.insert(line.input.into(), line.number)),
        }
        // A line that says nothing can be read again after a crash, so its number
        // alone is no reason to write the file.
        if !found.is_empty() || failed.is_some() {
            i.unsaved.get_or_insert(now);
        }
        if let Some(a) = answered {
            let _ = self.host(i, a, true, Rank::Answered, wall);
        }
        for f in found {
            self.add(i, f, e, at, wall);
        }
        let salt = i.kept.salt;
        if let Some((who, account)) = failed
            && let Ok(inside) = self.follow(who, self.vlan(e, who))
        {
            let mut x = DefaultHasher::new();
            (salt, account).hash(&mut x);
            let same = |a| within(&self.site.internal, a) == inside;
            let times = (at.min(wall), wall);
            let room = self.room(inside);
            let logins = &mut i.kept.logins;
            let (many, lost) = logins.failed(who, x.finish(), times, same, room, &self.set);
            i.kept.counts.logins_lost += u64::from(lost);
            if many {
                let f = Found {
                    who,
                    is: Evidence::Vote(Channel::Log),
                    what: format!(
                        "a machine reported failed logins to {} accounts or more within {} s",
                        self.set.log_accounts, self.set.log_secs
                    ),
                };
                self.add(i, f, e, at, wall);
            }
        }
    }

    /// Who inside began a connection just now that was answered: a host that is there,
    /// and not only an address in a forged packet.
    fn answered(&self, e: &Event, wall: i64) -> Option<IpAddr> {
        let c = contact(e).ok()?;
        let print = matches!(c.what, crate::rhythms::What::Print(_));
        let ended = e.end_micros.unwrap_or(c.at);
        let now = (wall - FRESH..=wall + FRESH).contains(&ended);
        (c.answered && !print && now && self.follow(c.from, self.vlan(e, c.from)) == Ok(true))
            .then_some(c.from)
    }

    /// Places for this side, and for one /64 of it.
    fn room(&self, inside: bool) -> (usize, usize) {
        match inside {
            // There, one network is the whole house.
            true => (self.set.inside, usize::MAX),
            false => (self.set.outside, SHARE.min(self.set.outside / 3)),
        }
    }

    /// The host, for which a place is made if need be. `rank` is what is behind it now.
    fn host<'a>(
        &self,
        i: &'a mut Inner,
        a: IpAddr,
        inside: bool,
        rank: Rank,
        wall: i64,
    ) -> Option<&'a mut Host> {
        if !i.hosts.contains_key(&a) {
            let (room, share) = self.room(inside);
            let same = |x: &IpAddr| within(&self.site.internal, *x) == inside;
            let near = |x: &IpAddr| same(x) && network(a).is_some() && network(*x) == network(a);
            let crowd = i.hosts.keys().filter(|x| near(x)).count() >= share;
            if crowd || i.hosts.keys().filter(|x| same(x)).count() >= room {
                let all = (i.hosts.iter()).filter(|(x, _)| if crowd { near(x) } else { same(x) });
                let least = all.map(|(x, h)| (h.rank(inside, wall), h.last, *x)).min();
                let least = least.filter(|((r, _), ..)| *r <= rank && *r < Rank::Act);
                let lost = least.map_or(rank, |((r, _), ..)| r) >= Rank::Vote;
                if lost {
                    let day = i.kept.days.entry(wall.div_euclid(DAY)).or_default();
                    day.votes_lost += 1;
                    i.kept.lost_at = Some(Some(wall));
                }
                let Some((_, _, x)) = least else {
                    i.kept.counts.without_room += 1;
                    return None;
                };
                i.hosts.remove(&x);
                i.kept.counts.pushed_out += 1;
            }
            i.hosts.insert(a, Host::new(&self.table, wall));
        }
        let h = i.hosts.get_mut(&a)?;
        h.last = h.last.max(wall);
        h.answered |= rank >= Rank::Answered;
        Some(h)
    }

    fn add(&self, i: &mut Inner, f: Found, e: &Event, at: i64, wall: i64) {
        let id = e.source_id.as_deref().map(|x| tw_event::clean(x, 64));
        let vlan = self.vlan(e, f.who);
        self.take(i, f, (e.source.name(), id), vlan, at, wall);
    }

    /// Takes in what was found about a host, and notes what comes of it.
    fn take(
        &self,
        i: &mut Inner,
        f: Found,
        from: (&str, Option<String>),
        vlan: Option<u16>,
        at: i64,
        wall: i64,
    ) {
        let who = f.who.to_canonical();
        let inside = match self.follow(who, vlan) {
            Ok(inside) => inside,
            Err(why) => {
                *i.kept.counts.not_used.entry(why.into()).or_default() += 1;
                return;
            }
        };
        let mut is = f.is;
        if is.votes() && wall.saturating_sub(at) >= DAY {
            i.kept.counts.votes_too_old += 1;
            is = evidence::too_late(is);
        }
        if (self.host(i, who, inside, Rank::of(is), wall)).is_none() {
            if is == Evidence::PlantedLogin {
                let f = Found { who, is, ..f };
                self.placeless(i, f, from, at, wall);
            }
            return;
        }
        *i.kept.counts.evidence.entry(is.name().into()).or_default() += 1;
        let Some(h) = i.hosts.get_mut(&who) else {
            return;
        };
        // What has ended until now, so that it can begin anew.
        h.look(wall);
        h.forget(wall);
        let had = h.has_vote(wall);
        let change = h.note(is, f.what, from, (at, wall));
        let today = wall.div_euclid(DAY);
        let days = &mut i.kept.days;
        let day = days.entry(today).or_default();
        if is.votes() && !had {
            day.one_vote += 1;
            *day.one_vote_by.entry(is.name().into()).or_default() += 1;
        }
        let mut told = None;
        match change {
            Some(Transition { to: Level::Act, .. }) => {
                let votes = h.reflex.standing(Now(wall)).into_iter();
                let votes = votes.map(|s| s.what).filter(|e| e.votes());
                let by = votes.map(Evidence::name).collect::<Vec<_>>().join("+");
                day.act += 1;
                *day.act_by.entry(by.clone()).or_default() += 1;
                told = Some((true, by));
            }
            Some(Transition {
                from: Level::Quiet,
                to: Level::Watch,
                ..
            }) => {
                day.watch += 1;
                if h.watch_day == Some(today) {
                    // It was reported today.
                } else if day.reported < self.set.reports_per_day {
                    day.reported += 1;
                    h.watch_day = Some(today);
                    told = Some((false, String::new()));
                } else {
                    day.more += 1;
                }
            }
            _ => {}
        }
        while days.len() > DAYS {
            days.pop_first();
        }
        let Some((act, by)) = told else { return };
        let reasons = h.reasons(wall);
        i.kept.tell(Report {
            act,
            who,
            at: wall,
            by,
            reasons,
        });
    }

    /// A login with a planted name by a host for which there is no place. It is told
    /// once for a host and day.
    fn placeless(&self, i: &mut Inner, f: Found, from: (&str, Option<String>), at: i64, wall: i64) {
        let all = &mut i.kept.without_place;
        all.insert(f.who, wall);
        if all.len() > PLACELESS
            && let Some(a) = all.iter().min_by_key(|x| x.1).map(|x| *x.0)
        {
            all.remove(&a);
        }
        let today = wall.div_euclid(DAY);
        let p = &mut i.kept.placeless;
        if p.0 != today {
            *p = (today, BTreeSet::new());
        }
        if p.1.len() >= PLACELESS || !p.1.insert(f.who) {
            return;
        }
        let mut h = Host::new(&self.table, wall);
        let _ = h.note(f.is, f.what, from, (at, wall));
        let by = f.is.name().to_string();
        let day = i.kept.days.entry(today).or_default();
        day.act += 1;
        *day.act_by.entry(by.clone()).or_default() += 1;
        i.kept.tell(Report {
            act: true,
            who: f.who,
            at: wall,
            by,
            reasons: h.reasons(wall),
        });
    }

    /// Takes in a report of another part of the engine about `who`, once. These come
    /// late, about days, so they count as of now. Watch at most. Returns whether it was
    /// new: then the file has to be written before the report is noted as stored, or a
    /// crash could lose it here.
    pub fn told(&self, d: &Detection, who: Option<IpAddr>, wall: i64, now: Instant) -> bool {
        // Never what this has said itself.
        if d.rule.starts_with("reflex_") {
            return false;
        }
        let id = index::id(d);
        let mut i = self.lock();
        let wall = i.clock(wall);
        let heard = &mut i.kept.heard;
        if heard.contains_key(&id) {
            return false;
        }
        heard.retain(|_, t| wall - *t < HEARD_FOR);
        if heard.len() >= HEARD
            && let Some(k) = heard.iter().min_by_key(|x| *x.1).map(|x| x.0.clone())
        {
            heard.remove(&k);
        }
        heard.insert(id, wall);
        i.unsaved.get_or_insert(now);
        // Of a device it is known whose it is. An address may be somebody else's by now.
        let about = who.is_none().then_some(d.ts_micros.min(wall));
        let Some(who) = who.or_else(|| evidence::address(&d.entity)) else {
            *i.kept.counts.not_used.entry("no_host".into()).or_default() += 1;
            return true;
        };
        let Some(sign) = evidence::of_rule(d.rule) else {
            let n = &mut i.kept.counts.not_used;
            *n.entry("other_rule".into()).or_default() += 1;
            return true;
        };
        let f = Found {
            who,
            is: Evidence::Sign(sign),
            what: format!("{REPORTED}{}", d.rule),
        };
        let is = f.is;
        self.take(&mut i, f, ("hushwatch", None), None, wall, wall);
        let h = i.hosts.get_mut(&who.to_canonical());
        if let Some(n) = h.and_then(|h| h.notes.get_mut(&is)) {
            n.about = n.about.into_iter().chain(about).min();
        }
        true
    }

    /// Tells all hosts the time, if it is time for that. Levels fall without it; it is
    /// for a clock that is put back.
    pub fn tick(&self, wall: i64) {
        let mut i = self.lock();
        let wall = i.clock(wall);
        if wall.saturating_sub(i.ticked) < TICK {
            return;
        }
        i.ticked = wall;
        for h in i.hosts.values_mut() {
            h.look(wall);
        }
    }

    /// Who is above Quiet at `wall`, for the page about it.
    pub fn attention(&self, wall: i64) -> Attention {
        let mut i = self.lock();
        let i = &mut *i;
        let wall = i.clock(wall);
        let mut out = Attention::default();
        let mut taken = [0; 2];
        let mut all = vec![];
        for (a, h) in &mut i.hosts {
            let inside = within(&self.site.internal, *a);
            taken[usize::from(!inside)] += 1;
            h.look(wall);
            let level = h.reflex.level(Now(wall));
            if level > Level::Quiet {
                let new = h.reflex.standing(Now(wall)).iter().map(|s| s.since).max();
                all.push((level, new.max(h.changed), *a, inside));
            }
        }
        // By address where nothing else tells them apart, so that the order stays.
        all.sort_unstable_by(|a, b| (b.0, b.1).cmp(&(a.0, a.1)).then(a.2.cmp(&b.2)));
        let more = all.split_off(all.len().min(self.set.page_hosts));
        for (level, ..) in more {
            out.left_out[usize::from(level != Level::Act)] += 1;
        }
        let raised = |(level, _, who, inside)| {
            let h = i.hosts.get(&who)?;
            Some(Raised {
                who,
                inside,
                level,
                // The clock may have been put back since then.
                since: h.changed.map(|t| t.min(wall)),
                reasons: h.reasons(wall),
            })
        };
        out.hosts = all.into_iter().filter_map(raised).collect();
        out.full = [taken[0] >= self.set.inside, taken[1] >= self.set.outside];
        let counts = |t: &i64| wall.saturating_sub(*t) < DAY;
        i.kept.no_later(wall);
        out.votes_lost = i.kept.lost_at.flatten().is_some_and(|t| counts(&t));
        out.placeless = i.kept.without_place.values().filter(|t| counts(t)).count();
        out
    }

    /// The level of a host now.
    pub fn level(&self, a: IpAddr, wall: i64) -> Level {
        let i = self.lock();
        let h = i.hosts.get(&a);
        h.map_or(Level::Quiet, |h| h.reflex.level(Now(wall)))
    }

    /// What is to be told and was not yet. It is in the file before it is handed out,
    /// so that it is the same one after a crash.
    pub fn reports(&self) -> Handed {
        let mut i = self.lock();
        let h = self.untold(&i.kept);
        if h.reports.is_empty() || i.unsaved.is_none() {
            return h;
        }
        let b = self.pack(&mut i);
        drop(i);
        match self.save(b) {
            true => h,
            false => Handed::default(),
        }
    }

    fn untold(&self, s: &Stored) -> Handed {
        let mut h = Handed::default();
        for r in &s.untold {
            h.told.push((r.act, r.who, r.at));
            h.reports.push(report(r));
        }
        let more = s.days.iter().rev().find(|(_, d)| d.more > 0);
        if let Some((day, d)) = more.filter(|(_, d)| d.more >= (d.more_told * 2).max(1)) {
            h.more = Some((*day, d.more));
            h.reports.push(Detection {
                rule: "reflex_watches",
                confidence: Confidence::Low,
                entity: "network".into(),
                ts_micros: day * DAY,
                summary: format!(
                    "{} more times a host came to Watch on this day, beyond the {} that were reported one by one",
                    d.more, self.set.reports_per_day
                ),
                counted: "times without a report of their own",
                observed: usize::try_from(d.more).unwrap_or(usize::MAX),
                threshold: self.set.reports_per_day,
                window_secs: DAY / SECOND,
                weight: vec![],
                values: vec![],
                evidence: vec![],
            });
        }
        let lost = s
            .days
            .iter()
            .rev()
            .find(|(_, d)| d.votes_lost > 0 && !d.lost_told);
        if let Some((day, _)) = lost {
            h.lost = Some(*day);
            h.reports.push(Detection {
                rule: "reflex_lost",
                confidence: Confidence::Low,
                entity: "network".into(),
                ts_micros: day * DAY,
                summary: "More hosts had a vote than there is room for, so votes were lost on this day, and a host may have missed Act. The status counts them".into(),
                counted: "",
                observed: 1,
                threshold: 1,
                window_secs: DAY / SECOND,
                weight: vec![],
                values: vec![],
                evidence: vec![],
            });
        }
        h
    }

    /// The reports are in the index.
    pub fn stored(&self, h: Handed, now: Instant) {
        if h.reports.is_empty() {
            return;
        }
        let mut i = self.lock();
        (i.kept.untold).retain(|r| !h.told.contains(&(r.act, r.who, r.at)));
        if let Some((day, n)) = h.more
            && let Some(d) = i.kept.days.get_mut(&day)
        {
            d.more_told = n;
        }
        if let Some(d) = h.lost.and_then(|day| i.kept.days.get_mut(&day)) {
            d.lost_told = true;
        }
        i.unsaved.get_or_insert(now);
    }

    /// Saves if it is due; `all` is for the end.
    pub fn work(&self, now: Instant, all: bool) {
        let mut i = self.lock();
        let due = |t: Instant| all || i.hurry || now.saturating_duration_since(t) >= SAVE;
        if i.unsaved.is_some_and(due) {
            let b = self.pack(&mut i);
            drop(i);
            self.save(b);
        }
    }

    fn pack(&self, i: &mut Inner) -> serde_json::Result<Vec<u8>> {
        let wall = i.wall;
        for h in i.hosts.values_mut() {
            h.look(wall);
            h.forget(wall);
        }
        i.kept.logins.forget(wall);
        if i.kept.placeless.0 != wall.div_euclid(DAY) {
            i.kept.placeless = Default::default();
        }
        let old = |t: i64| wall.saturating_sub(t) >= DAY;
        i.kept.without_place.retain(|_, t| !old(*t));
        if let Some(t) = &mut i.kept.lost_at {
            t.take_if(|t| old(*t));
        }
        let all = i.hosts.iter().map(|(a, h)| (*a, h.memory(wall)));
        i.kept.hosts = all.filter(|(_, m)| m.matters(wall)).collect();
        let b = serde_json::to_vec(&i.kept);
        i.kept.hosts.clear();
        i.writing = i.unsaved.take();
        i.hurry = false;
        b
    }

    /// Without the lock: the disk may be slow.
    fn save(&self, bytes: serde_json::Result<Vec<u8>>) -> bool {
        let r = bytes.map_err(io::Error::from).and_then(|b| self.write(&b));
        let mut i = self.lock();
        let since = i.writing.take();
        if let Err(e) = &r {
            eprintln!("hushwatch-engine: cannot save what reflex knows: {e}");
            i.save_errors += 1;
            i.unsaved = since;
        }
        r.is_ok()
    }

    /// Writes the file in one step.
    fn write(&self, bytes: &[u8]) -> io::Result<()> {
        let new = self.file.with_extension("new");
        let mut f = File::create(&new)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(new, &self.file)?;
        // So that the name lasts too. Not every system can do it.
        if let Some(Ok(d)) = self.file.parent().map(File::open) {
            let _ = d.sync_all();
        }
        Ok(())
    }

    /// Whether everything that was taken in up to `t` is in the file. If not, it
    /// will be written next.
    pub fn saved_up_to(&self, t: Instant) -> bool {
        let mut i = self.lock();
        let open = [i.unsaved, i.writing].iter().flatten().any(|u| *u <= t);
        i.hurry |= open;
        !open
    }

    /// Numbers only.
    pub fn status(&self) -> Value {
        let i = self.lock();
        let now = Now(i.wall);
        let of = |l: Level| {
            i.hosts
                .values()
                .filter(|h| h.reflex.level(now) == l)
                .count()
        };
        let day = |d: i64| {
            let t = jiff::Timestamp::from_microsecond(d * DAY).unwrap_or_default();
            t.strftime("%Y-%m-%d").to_string()
        };
        let days: BTreeMap<String, &Day> = i.kept.days.iter().map(|(d, x)| (day(*d), x)).collect();
        let odd: u64 = (i.hosts.values())
            .map(|h| h.reflex.odd_times())
            .map(|o| o.ahead + o.old)
            .sum();
        json!({
            "mode": "log-only",
            "hosts": i.hosts.len(),
            "watch": of(Level::Watch),
            "act": of(Level::Act),
            "with_a_vote": i.hosts.values().filter(|h| h.has_vote(i.wall)).count(),
            "days": days,
            "events": i.kept.counts,
            "odd_times": odd,
            "reports_waiting": i.kept.untold.len(),
            "save_errors": i.save_errors,
        })
    }
}

fn report(r: &Report) -> Detection {
    let what: Vec<&str> = r.reasons.iter().map(|x| x.what.as_str()).collect();
    let why = what.join("; ");
    let (rule, confidence, summary) = match r.act {
        true => (
            "reflex_act",
            Confidence::High,
            format!(
                "{} is at Act by {}: {why}. Nothing was done, this is only a note",
                r.who, r.by
            ),
        ),
        false => (
            "reflex_watch",
            Confidence::Low,
            format!("{} is worth a look: {why}", r.who),
        ),
    };
    Detection {
        rule,
        confidence,
        entity: EntityId::address(r.who).to_string(),
        ts_micros: r.at,
        summary,
        counted: "",
        observed: 1,
        threshold: 1,
        window_secs: DAY / SECOND,
        weight: vec![],
        values: r.reasons.iter().map(|x| x.what.clone()).collect(),
        evidence: r.reasons.iter().map(|x| json!(x)).collect(),
    }
}
