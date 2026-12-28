//! Holds what a device does against what its kind is for: the profiles of `tw-profile`,
//! for devices whose kind the owner has set. **Only a note.** What it reports is no vote
//! and asks for no action, and nothing here is told to reflex, to `tw-respond` or to a
//! rule. It takes nothing away from what they report either.
//!
//! Each connection is looked at by itself. Nothing is learned, and no device is given a
//! number.
//!
//! **One report** for a device, a rule and a day, by the time of the event. More of the
//! same are counted in it; it is told again when there are twice as many, when there is
//! more behind it, and once the day is over. There is a limit for a device and for all
//! together, and what can be forged has its own; what is beyond it is counted, and that
//! number is reported.
//!
//! **Who is left out:** guests, also at the other end; an address that was only seen with
//! a device, or that more than one is using; and what passes on the traffic of others.
//! One forged packet is enough for the last two, and a device can send it itself. So for a
//! device that has a kind and is not checked, there is a report too: one for each reason
//! and day, which no number of notices can keep out.
//!
//! **Surely its own** is only what was recorded with the hardware address of the device.
//! Anything else gives a weak notice: a lease can be forged.
//!
//! **A mistake in the owner's file** stops all of this, also the shipped profiles:
//! without the file, everything that he allowed in it would come back as a report. The
//! log, the status, the page about devices and a report on each day say so. The rest of
//! the engine goes on.
//!
//! **What was found is kept** in a file, with the number of the last line that was taken
//! in, and is there before it is reported. After a crash nothing is lost or counted twice.

use crate::config::Config;
use crate::reflex::evidence::address;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, ErrorKind, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tw_device::{Device, Guests, Register, User, Who, time_of};
use tw_event::{Event, Mac, Source, clean};
use tw_ingest::Format;
use tw_profile::{
    Contact, Counts, Notice, Origin, Place, Plan, Profiles, Proof, Role, Side, Strength,
};
use tw_rules::{Confidence, Detection};

pub(crate) const SECOND: i64 = 1_000_000;
pub(crate) const DAY: i64 = 86_400 * SECOND;
/// A change is on the disk after this long.
pub(crate) const SAVE: Duration = Duration::from_secs(600);
/// So often it is looked up whether the owner's file names a device that is not there.
const LOOK: Duration = Duration::from_secs(60);
/// What was found on a day that is over is told once nothing more came for this long.
const QUIET: i64 = 3600 * SECOND;
/// Days for which it is known what was reported. Events are believed up to seven days back.
pub(crate) const KEPT: i64 = 9;
/// The clock has to go evenly for this long before anything is forgotten by it.
const EVEN: Duration = Duration::from_secs(3600);
/// Days that the status tells of.
const DAYS: usize = 31;
/// Other sides that are named in a report, and events shown in it.
const PEERS: usize = 10;
const SHOWN: usize = 3;
/// Other devices that are named when an address is disputed.
const OTHERS: usize = 5;
/// Problems that are named in the report about the owner's file.
const PROBLEMS: usize = 10;

/// Whose records of connections are used. Each tool writes one of the same connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tool {
    #[default]
    Zeek,
    Suricata,
}

impl Tool {
    fn source(self) -> Source {
        match self {
            Tool::Zeek => Source::Zeek,
            Tool::Suricata => Source::Suricata,
        }
    }

    /// What it writes its connections as.
    fn format(self) -> Format {
        match self {
            Tool::Zeek => Format::ZeekConn,
            Tool::Suricata => Format::SuricataEve,
        }
    }
}

/// The settings, `[profiles]` in the engine's configuration.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    pub enabled: bool,
    /// The owner's own rules, and those of the shipped ones that he turns off.
    pub file: Option<PathBuf>,
    /// Sources whose rules are all left out: `job`, `maker`, `owner`, `seen-here`.
    pub leave_out: Vec<Origin>,
    pub tool: Tool,
    /// Reports in a day, of all devices and of one. What is beyond is only counted. Those
    /// that somebody else can forge have as much room of their own, and so have those that
    /// a device is not checked, for all devices.
    pub reports_per_day: usize,
    pub reports_per_device: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            enabled: false,
            file: None,
            leave_out: vec![],
            tool: Tool::Zeek,
            reports_per_day: 50,
            reports_per_device: 10,
        }
    }
}

impl Settings {
    pub fn check(&self) -> Result<(), String> {
        for (name, n) in [
            ("reports_per_day", self.reports_per_day),
            ("reports_per_device", self.reports_per_device),
        ] {
            if !(1..=500).contains(&n) {
                return Err(format!("{name} must be 1 to 500"));
            }
        }
        Ok(())
    }

    /// Whether the rest of the configuration gives it what it needs. Without that it
    /// would find nothing and look as if all was well.
    pub fn fits(&self, devices: bool, formats: &[Format]) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if !devices {
            return Err("it needs the record of devices, which is switched off".into());
        }
        if !formats.contains(&self.tool.format()) {
            return Err(format!(
                "there is no input of the format \"{}\", from which it would read connections; see `tool`",
                self.tool.format().name()
            ));
        }
        Ok(())
    }

    /// The shipped profiles with the owner's file, or all that is wrong with it.
    pub fn load(&self) -> Result<Profiles, tw_profile::Problems> {
        let set = tw_profile::Settings {
            leave_out: self.leave_out.clone(),
            ..tw_profile::Settings::default()
        };
        let own = self.file.as_deref();
        let own = own.map(|p| tw_profile::owner_file(p, &set)).transpose()?;
        Profiles::shipped(own.as_deref(), &set)
    }
}

/// What the rest of the configuration says.
#[derive(Clone, Debug, Default)]
pub struct Site {
    pub internal: Vec<IpNet>,
    /// Sources no rule looks at.
    pub ignore: Vec<IpNet>,
    pub guests: Guests,
    /// Whether `host_sweep` counts hosts outside, too.
    pub sweeps_outside: bool,
}

/// What does not fit, of one device, rule and day.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Found {
    day: i64,
    mac: Mac,
    rule: String,
    /// When the first one was. No other one of this device has the same.
    at: i64,
    label: Option<String>,
    kind: String,
    reason: String,
    source: Origin,
    link: Option<String>,
    /// What was seen, in words: the first, or the first with more behind it.
    what: String,
    full: bool,
    /// How often, how much of it was reported, and when the last one came in.
    n: u64,
    told: u64,
    told_full: bool,
    changed: i64,
    /// The other sides: those with a complete connection, which make room for nobody, and
    /// the others.
    #[serde(default)]
    reached: BTreeSet<String>,
    peers: BTreeSet<String>,
    more_peers: bool,
    events: Vec<Value>,
}

type Key = (i64, Mac, String);

impl Found {
    fn key(&self) -> Key {
        (self.day, self.mac, self.rule.clone())
    }

    fn due(&self, wall: i64) -> bool {
        self.full && !self.told_full || again(self.n, self.told, self.day, self.changed, wall)
    }

    fn peer(&mut self, p: String, reached: bool) {
        if self.reached.contains(&p) || !reached && self.peers.contains(&p) {
            return;
        }
        let full = self.reached.len() + self.peers.len() >= PEERS;
        if reached && self.reached.len() < PEERS {
            if !self.peers.remove(&p) && full {
                self.peers.pop_last();
                self.more_peers = true;
            }
            self.reached.insert(p);
        } else if full {
            self.more_peers = true;
        } else {
            self.peers.insert(p);
        }
    }

    fn report(&self) -> Detection {
        let mac = self.mac;
        let (name, kind) = (called(self.label.as_deref(), mac), title(&self.kind));
        let source = match (self.source, &self.link) {
            (Origin::Job, _) => "what such a device is for".into(),
            (Origin::Maker, Some(l)) => format!("a document of the maker, {l}"),
            (Origin::Maker, None) => "a document of the maker".into(),
            (Origin::Owner, _) => "your own file".into(),
            (Origin::SeenHere, _) => "what was seen on this network".into(),
        };
        let often = match self.n {
            1 => String::new(),
            n => format!(" This rule was not kept {n} times on this day."),
        };
        let values = self.reached.iter().chain(&self.peers);
        let mut values: Vec<String> = values.cloned().collect();
        if self.more_peers {
            values.push("and others".into());
        }
        Detection {
            rule: "profile_notice",
            confidence: match self.full {
                true => Confidence::Medium,
                false => Confidence::Low,
            },
            entity: format!("mac:{mac}"),
            ts_micros: self.at,
            summary: format!(
                "{name} is set as \"{kind}\", and this does not fit: {}.{often} Rule {}: {} Source of the rule: {source}. Nothing was done, this is only a note",
                self.what, self.rule, self.reason
            ),
            counted: "records that do not fit",
            observed: usize::try_from(self.n).unwrap_or(usize::MAX),
            threshold: 1,
            window_secs: DAY / SECOND,
            weight: vec![],
            values,
            evidence: self.events.clone(),
        }
    }
}

fn called(label: Option<&str>, mac: Mac) -> String {
    label.map_or(mac.to_string(), |l| format!("\"{l}\" ({mac})"))
}

fn title(kind: &str) -> &str {
    tw_profile::kind(kind).map_or(kind, |k| &*k.title)
}

/// Why a device that has a kind is not held against it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Why {
    PassesOnTraffic,
    AddressDisputed,
    AddressOnlySeen,
    Ipv6AddressOnlySeen,
    Ipv6NotToldFromGuests,
    Routers,
    IgnoredSources,
    NoProfileForKind,
}

impl Why {
    /// As it is counted.
    fn name(self) -> &'static str {
        match self {
            Why::PassesOnTraffic => "passes_on_traffic",
            Why::AddressDisputed => "address_disputed",
            Why::AddressOnlySeen => "address_only_seen",
            Why::Ipv6AddressOnlySeen => "ipv6_address_only_seen",
            Why::Ipv6NotToldFromGuests => "ipv6_not_told_from_guests",
            Why::Routers => "routers",
            Why::IgnoredSources => "ignored_sources",
            Why::NoProfileForKind => "no_profile_for_kind",
        }
    }

    fn in_words(self, a: IpAddr) -> String {
        match self {
            Why::PassesOnTraffic => "it seems to pass on the traffic of others, because packets came from its hardware address with addresses from outside, or with a great many. One packet is enough for that, and anybody on the same network, and the device itself, can forge it. This ends 7 days after the last such packet, or if you name the device in `not_routers`".into(),
            Why::AddressDisputed => format!("another hardware address uses its address {a} too, or somebody pretends that it does. One forged packet is enough for that. This ends about a day after the last such packet"),
            Why::AddressOnlySeen => format!("its address {a} was only seen with it, and no DHCP server or gateway gave it to it. Reserve the address in the DHCP server and let the device ask for it"),
            Why::Ipv6AddressOnlySeen => "over IPv6 no lease shows whose an address is, so what it does over IPv6 is not checked, only what it does over IPv4".into(),
            Why::Ipv6NotToldFromGuests => "nothing tells its IPv6 address from that of a guest, so what it does over IPv6 is not checked, only what it does over IPv4".into(),
            Why::Routers => "it is named in `routers` in the settings".into(),
            Why::IgnoredSources => format!("its address {a} is in `ignore_sources` in the settings"),
            Why::NoProfileForKind => "there is no profile for this kind".into(),
        }
    }
}

/// That a device was not checked, for one reason on one day.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Unchecked {
    day: i64,
    mac: Mac,
    why: Why,
    /// When the first one was. No other one of this device has the same.
    at: i64,
    /// The same, or that of the day before if it was so then.
    since: i64,
    label: Option<String>,
    kind: String,
    address: IpAddr,
    /// Who else may be using the address.
    others: BTreeSet<Mac>,
    n: u64,
    told: u64,
    changed: i64,
}

impl Unchecked {
    fn key(&self) -> (i64, Mac, Why) {
        (self.day, self.mac, self.why)
    }

    fn report(&self) -> Detection {
        let since = jiff::Timestamp::from_microsecond(self.since).unwrap_or_default();
        let since = since.strftime("%Y-%m-%dT%H:%M:%SZ");
        Detection {
            rule: "profile_unchecked",
            confidence: Confidence::Low,
            entity: format!("mac:{}", self.mac),
            ts_micros: self.at,
            summary: format!(
                "{} is set as \"{}\", but it is not checked whether what it does fits, since {since}: {}. Nothing was done, this is only a note",
                called(self.label.as_deref(), self.mac),
                title(&self.kind),
                self.why.in_words(self.address)
            ),
            counted: "records that were not checked on this day",
            observed: usize::try_from(self.n).unwrap_or(usize::MAX),
            threshold: 1,
            window_secs: DAY / SECOND,
            weight: vec![],
            values: self.others.iter().map(Mac::to_string).collect(),
            evidence: vec![],
        }
    }
}

/// Whether to tell again of something that was seen `n` times.
pub(crate) fn again(n: u64, told: u64, day: i64, changed: i64, wall: i64) -> bool {
    n >= told.saturating_mul(2).max(1) || n > told && over(day, changed, wall)
}

/// Whether a day is over and nothing more comes for it.
fn over(day: i64, changed: i64, wall: i64) -> bool {
    wall.div_euclid(DAY) > day && !(0..QUIET).contains(&wall.saturating_sub(changed))
}

/// What happened on a day. For the status, so numbers only.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Day {
    /// Reports, and how many times something did not fit, in all.
    reports: usize,
    did_not_fit: u64,
    /// Of these, the ones for which there was no room in a report.
    more: u64,
    more_told: u64,
    /// Records of devices that were not checked, for which there was no room either.
    unchecked_more: u64,
    unchecked_more_told: u64,
    changed: i64,
}

/// The file.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Stored {
    guests: Guests,
    lines: BTreeMap<String, u64>,
    found: Vec<Found>,
    unchecked: Vec<Unchecked>,
    days: BTreeMap<i64, Day>,
    /// The last day on which a mistake in the owner's file was reported.
    trouble_told: Option<i64>,
}

#[derive(Default)]
struct Inner {
    /// Without `found` and `unchecked`, which are beside it.
    kept: Stored,
    found: BTreeMap<Key, Found>,
    /// How many of these there are for a day, sure ones and others apart, and for a device.
    all: BTreeMap<(i64, bool), usize>,
    its: BTreeMap<(i64, Mac, bool), usize>,
    unchecked: BTreeMap<(i64, Mac, Why), Unchecked>,
    clock: Clock,
    /// The rules for a device, as long as it has this name and kind.
    plans: HashMap<Mac, (Option<String>, String, Arc<Plan>)>,
    /// Since the start.
    counts: Counts,
    left_out: BTreeMap<&'static str, u64>,
    not_checked: u64,
    /// Notices that are weak only for this.
    no_mac: u64,
    seen_before: u64,
    /// Rules of the owner for devices that are not there, and when that was looked up.
    for_nobody: Vec<String>,
    looked: Option<Instant>,
    with_a_kind: usize,
    unsaved: Option<Instant>,
    writing: Option<Instant>,
    hurry: bool,
    save_errors: u64,
}

pub struct Book {
    file: PathBuf,
    set: Settings,
    site: Site,
    inside: tw_profile::Site,
    /// Or what is wrong with the owner's file.
    profiles: Result<Profiles, Vec<String>>,
    inner: Mutex<Inner>,
}

/// Reports that were handed out, to be called told once they are stored.
#[derive(Debug, Default)]
pub struct Handed {
    pub reports: Vec<Detection>,
    /// With when it began, how often it was, and whether there was more behind it.
    told: Vec<(Key, i64, u64, bool)>,
    unchecked: Vec<((i64, Mac, Why), i64, u64)>,
    more: Vec<(i64, u64)>,
    unchecked_more: Vec<(i64, u64)>,
    trouble: Option<i64>,
}

/// One event, for [`Book::see`].
pub struct Line<'a> {
    pub input: &'a str,
    pub number: u64,
    pub event: &'a Event,
    /// What the rules found when they looked at it.
    pub found: &'a [Detection],
}

fn says(p: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", p.display())
}

fn within(nets: &[IpNet], a: IpAddr) -> bool {
    nets.iter().any(|n| n.contains(&a))
}

/// Whether an address is a guest's, or nobody can tell. The VLAN of an event is that
/// of the place where the packets were seen. If both ends are inside, that can be the
/// network of either.
pub(crate) fn guest_at(internal: &[IpNet], guests: &Guests, e: &Event, a: IpAddr) -> bool {
    guests.maybe(a, vlan_of(internal, e)) || guests.maybe(a, None) && !within(internal, a)
}

fn vlan_of(internal: &[IpNet], e: &Event) -> Option<u16> {
    let (v, f) = (e.link?.vlan?, e.flow?);
    let inside = |a: IpAddr| within(internal, a.to_canonical());
    (!(inside(f.src_ip) && inside(f.dst_ip))).then_some(v)
}

/// The book, if it is switched on. If not, a file from before is removed: it tells what
/// devices did, and nobody would keep it in order.
pub fn open(cfg: &Config) -> Result<Option<Book>, String> {
    if !cfg.profiles.enabled {
        let file = file_in(&cfg.state);
        return match std::fs::remove_file(&file) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(says(&file, e)),
            _ => Ok(None),
        };
    }
    let site = Site {
        internal: cfg.rules.internal.clone(),
        ignore: cfg.rules.ignore_sources.clone(),
        guests: Guests::new(&cfg.devices, &cfg.rules.internal),
        sweeps_outside: cfg.rules.host_sweep_external,
    };
    Book::open(&cfg.state, cfg.profiles.clone(), site, Instant::now()).map(Some)
}

fn file_in(state: &Path) -> PathBuf {
    state.join("profiles.json")
}

impl Book {
    /// Opens `profiles.json` in `state`, and reads the owner's file.
    pub fn open(state: &Path, set: Settings, site: Site, now: Instant) -> Result<Book, String> {
        std::fs::create_dir_all(state).map_err(|e| says(state, e))?;
        let file = file_in(state);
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
                    "hushwatch-engine: cannot understand {}; which devices did not fit their kind until now is lost",
                    file.display()
                );
                gone.map(|()| Stored::default()).map_err(|e| says(&file, e))
            })?,
        };
        if !kept.guests.covers(&site.guests) {
            // Nobody can tell any more whether one of these was a guest.
            if !kept.found.is_empty() || !kept.unchecked.is_empty() {
                eprintln!(
                    "hushwatch-engine: other guests are named than before; which devices did not fit their kind until now is forgotten"
                );
            }
            kept.found.clear();
            kept.unchecked.clear();
            unsaved = Some(now);
        }
        kept.guests = site.guests.clone();
        let profiles = set.load().map_err(|p| p.0);
        match &profiles {
            Ok(p) => {
                for w in &p.warnings {
                    eprintln!("hushwatch-engine: [profiles] {w}");
                }
            }
            Err(all) => {
                for w in all {
                    eprintln!("hushwatch-engine: [profiles] {w}");
                }
                eprintln!(
                    "hushwatch-engine: [profiles] no device is held against its kind, not even by the shipped profiles, until the file with your own rules is right and the engine is started again"
                );
            }
        }
        let found = std::mem::take(&mut kept.found).into_iter();
        let found = found.map(|f| (f.key(), f)).collect();
        let unchecked = std::mem::take(&mut kept.unchecked).into_iter();
        let unchecked = unchecked.map(|u| (u.key(), u)).collect();
        let mut inner = Inner {
            kept,
            found,
            unchecked,
            hurry: unsaved.is_some(),
            unsaved,
            ..Inner::default()
        };
        inner.count();
        Ok(Book {
            file,
            inside: tw_profile::Site {
                internal: site.internal.clone(),
            },
            set,
            site,
            profiles,
            inner: Mutex::new(inner),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The number of the last line of this input that was taken in.
    pub fn last_line(&self, input: &str) -> u64 {
        self.lock().kept.lines.get(input).copied().unwrap_or(0)
    }

    /// See [`guest_at`].
    fn guest(&self, e: &Event, a: IpAddr) -> bool {
        guest_at(&self.site.internal, &self.site.guests, e, a)
    }

    fn vlan(&self, e: &Event) -> Option<u16> {
        vlan_of(&self.site.internal, e)
    }

    /// Takes in an event, which the register has taken in already. `wall` is when it was
    /// read, or for an old line when it was written, as for the register.
    pub fn see(&self, line: Line, devices: &tw_device::Book, wall: i64, now: Instant) {
        let e = line.event;
        let mut i = self.lock();
        let i = &mut *i;
        match i.kept.lines.get_mut(line.input) {
            Some(n) if *n >= line.number => {
                i.seen_before += 1;
                return;
            }
            // A line that says nothing can be read again after a crash, so its number
            // alone is no reason to write the file.
            Some(n) => *n = line.number,
            None => drop(i.kept.lines.insert(line.input.into(), line.number)),
        }
        let contact = match e.source == self.set.tool.source() {
            true => Contact::read(e, &self.inside, &mut i.counts),
            false => None,
        };
        let Ok(profiles) = &self.profiles else {
            i.not_checked += u64::from(contact.is_some());
            return;
        };
        let sweeps = line.found.iter();
        let mut sweeps = sweeps
            .filter(|d| matches!(d.rule, "host_sweep" | "port_sweep"))
            .peekable();
        if contact.is_none() && sweeps.peek().is_none() {
            return;
        }
        let at = time_of(e, wall);
        let r = devices.register();
        if let Some(c) = &contact {
            self.contact(i, profiles, &r, e, c, (at, wall, now));
        }
        for d in sweeps {
            self.sweep(i, profiles, &r, e, d, (at, wall, now));
        }
    }

    fn contact(
        &self,
        i: &mut Inner,
        profiles: &Profiles,
        r: &Register,
        e: &Event,
        c: &Contact,
        times: (i64, i64, Instant),
    ) {
        if self.unsure_ipv6(i, r, e, c, times) {
            return;
        }
        if c.ends.iter().any(|a| self.guest(e, *a)) {
            *i.left_out.entry("guests").or_default() += 1;
            return;
        }
        if within(&self.site.ignore, c.ends[0]) {
            *i.left_out.entry("ignored_sources").or_default() += 1;
            let users = r.users_of(c.ends[0], times.0);
            for d in users.filter(|_| did(c, Side::Began)) {
                self.unchecked(i, d, Why::IgnoredSources, c.ends[0], &[], times);
            }
            return;
        }
        for side in [Side::Began, Side::Asked] {
            let a = c.ends[side as usize];
            let tell = did(c, side).then_some(times);
            let Some((d, its_own)) = self.device(i, r, a, self.vlan(e), times.0, tell) else {
                continue;
            };
            let plan = i.plan(profiles, d);
            if !plan.unknown_kinds.is_empty() {
                let why = Why::NoProfileForKind;
                *i.left_out.entry(why.name()).or_default() += 1;
                if tell.is_some() {
                    self.unchecked(i, d, why, a, &[], times);
                }
            }
            for n in plan.look(c, side, its_own, &mut i.counts) {
                let complete = n.strength == Strength::Full;
                let own = mac_of(e, side) == Some(d.mac);
                i.no_mac += u64::from(complete && !own);
                let seen = Seen {
                    what: in_words(c, side, complete, own),
                    peer: format!("{} {}", c.peer(side), port(c)),
                    event: shown(e, c),
                    complete,
                    full: complete && own,
                };
                self.note(i, d, &n, seen, times);
            }
        }
    }

    /// Whether this is a connection over IPv6 of which nobody can tell whether guests have
    /// part in it. Who else is at its ends does not matter then, and nothing is said of them.
    fn unsure_ipv6(
        &self,
        i: &mut Inner,
        r: &Register,
        e: &Event,
        c: &Contact,
        times: (i64, i64, Instant),
    ) -> bool {
        let who = c.ends.map(|a| self.site.guests.who(Some(a), self.vlan(e)));
        if !c.ends[0].is_ipv6() || who.iter().any(|w| *w != Who::Unsure) {
            return false;
        }
        let why = Why::Ipv6NotToldFromGuests;
        *i.left_out.entry(why.name()).or_default() += 1;
        for side in [Side::Began, Side::Asked] {
            let m = mac_of(e, side).filter(|_| did(c, side));
            if let Some(d) = m.and_then(|m| r.get(m)) {
                self.unchecked(i, d, why, c.ends[side as usize], &[], times);
            }
        }
        true
    }

    /// Writes down that a device was not checked, if it has a kind.
    fn unchecked(
        &self,
        i: &mut Inner,
        d: &Device,
        why: Why,
        address: IpAddr,
        others: &[Mac],
        (at, wall, now): (i64, i64, Instant),
    ) {
        let Some(kind) = &d.kind else { return };
        let day = at.div_euclid(DAY);
        i.unsaved.get_or_insert(now);
        let key = (day, d.mac, why);
        if let Some(u) = i.unchecked.get_mut(&key) {
            u.n += 1;
            u.changed = wall;
            for m in others {
                if u.others.len() < OTHERS {
                    u.others.insert(*m);
                }
            }
            return;
        }
        let of_day = i
            .unchecked
            .range((day, Mac([0; 6]), Why::PassesOnTraffic)..);
        let of_day = of_day.take_while(|(k, _)| k.0 == day).count();
        if of_day >= self.set.reports_per_day {
            let today = i.kept.days.entry(day).or_default();
            today.unchecked_more += 1;
            today.changed = wall;
            i.few_days();
            return;
        }
        // The index tells reports of a device apart by their time.
        let mut first = at;
        while (i.unchecked.values()).any(|u| u.mac == d.mac && u.at == first) {
            first += 1;
        }
        let before = i.unchecked.get(&(day - 1, d.mac, why));
        let u = Unchecked {
            day,
            mac: d.mac,
            why,
            at: first,
            since: before.map_or(at, |u| u.since),
            label: d.label.as_deref().map(|l| clean(l, 64)),
            kind: clean(kind, 64),
            address,
            others: others.iter().take(OTHERS).copied().collect(),
            n: 1,
            told: 0,
            changed: wall,
        };
        i.unchecked.insert(key, u);
    }

    /// A finding of another detector. What that one reports stays as it is.
    fn sweep(
        &self,
        i: &mut Inner,
        profiles: &Profiles,
        r: &Register,
        e: &Event,
        found: &Detection,
        times: (i64, i64, Instant),
    ) {
        let Some(a) = address(&found.entity) else {
            return;
        };
        let not = if self.guest(e, a) {
            "guests"
        } else if !found.is_sweep_of_questions() {
            // It may only have answered questions that nobody saw.
            "sweeps_of_answers"
        } else {
            ""
        };
        if !not.is_empty() {
            *i.left_out.entry(not).or_default() += 1;
            return;
        }
        let Some((d, its_own)) = self.device(i, r, a, self.vlan(e), times.0, Some(times)) else {
            return;
        };
        let place = match found.rule == "host_sweep" && !self.site.sweeps_outside {
            true => Place::Inside,
            false => Place::Unsure,
        };
        let plan = i.plan(profiles, d);
        for n in plan.look_at_finding(found.rule, place, its_own, &mut i.counts) {
            let what = format!(
                "it was reported as {} with {} {}, by packets that somebody else can forge",
                found.rule, found.observed, found.counted
            );
            // Without the addresses, among which there can be guests.
            let event = json!({"finding": found.rule, "observed": found.observed, "counted": found.counted});
            let seen = Seen {
                what,
                peer: found.rule.into(),
                event,
                complete: false,
                full: false,
            };
            self.note(i, d, &n, seen, times);
        }
    }

    /// The device with this address if it has a kind, and whether what it does is surely
    /// its own. If not, that is written down where `tell` is given.
    fn device<'r>(
        &self,
        i: &mut Inner,
        r: &'r Register,
        a: IpAddr,
        vlan: Option<u16>,
        at: i64,
        tell: Option<(i64, i64, Instant)>,
    ) -> Option<(&'r Device, bool)> {
        let (d, why) = match r.user_of(a, vlan, at) {
            User::Sure(d) => (d, None),
            User::Seen(d) if a.is_ipv6() => (d, Some(Why::Ipv6AddressOnlySeen)),
            User::Seen(d) => (d, Some(Why::AddressOnlySeen)),
            User::PassesOn(d) => (d, Some(Why::PassesOnTraffic)),
            User::Disputed => {
                let why = Why::AddressDisputed;
                *i.left_out.entry(why.name()).or_default() += 1;
                if let Some(times) = tell {
                    // Nobody can tell which one of them it was.
                    let all: Vec<&Device> = r.users_of(a, at).collect();
                    for d in &all {
                        let others = all.iter().map(|o| o.mac).filter(|m| *m != d.mac);
                        let others: Vec<Mac> = others.take(OTHERS).collect();
                        self.unchecked(i, d, why, a, &others, times);
                    }
                }
                return None;
            }
            // Everybody outside is one of these.
            User::Guest | User::Unknown => {
                if within(&self.site.internal, a) {
                    // Of the routers in the settings, the register says nothing.
                    let mut routers = r.users_of(a, at).peekable();
                    let why = match routers.peek() {
                        Some(_) => Why::Routers.name(),
                        None => "no_device_known",
                    };
                    *i.left_out.entry(why).or_default() += 1;
                    if let Some(times) = tell {
                        routers.for_each(|d| self.unchecked(i, d, Why::Routers, a, &[], times));
                    }
                }
                return None;
            }
        };
        if d.kind.is_none() {
            *i.left_out.entry("no_kind_set").or_default() += 1;
            return None;
        }
        if let Some(why) = why {
            *i.left_out.entry(why.name()).or_default() += 1;
            if let Some(times) = tell {
                self.unchecked(i, d, why, a, &[], times);
            }
        }
        Some((d, why.is_none()))
    }

    fn note(
        &self,
        i: &mut Inner,
        d: &Device,
        n: &Notice,
        seen: Seen,
        (at, wall, now): (i64, i64, Instant),
    ) {
        let full = seen.full;
        let day = at.div_euclid(DAY);
        let key = (day, d.mac, n.rule.to_string());
        i.unsaved.get_or_insert(now);
        let today = i.kept.days.entry(day).or_default();
        today.did_not_fit += 1;
        today.changed = wall;
        if let Some(f) = i.found.get_mut(&key) {
            f.n += 1;
            f.changed = wall;
            f.peer(seen.peer, seen.complete);
            let more = full && !f.full;
            if more {
                (f.full, f.what) = (true, seen.what);
                f.events.truncate(SHOWN - 1);
            }
            if f.events.len() < SHOWN {
                f.events.push(seen.event);
            }
            if more {
                i.counted(day, d.mac, false, -1);
                i.counted(day, d.mac, true, 1);
            }
            return;
        }
        // Apart, so that nobody can use up the room for what is sure with forged packets.
        let all = i.all.get(&(day, full)).copied().unwrap_or(0);
        let its = i.its.get(&(day, d.mac, full)).copied().unwrap_or(0);
        if all >= self.set.reports_per_day || its >= self.set.reports_per_device {
            today.more += 1;
            i.few_days();
            return;
        }
        today.reports += 1;
        // The index tells reports of a device apart by their time.
        let mut first = at;
        let taken = |t| i.found.values().any(|f| f.mac == d.mac && f.at == t);
        while taken(first) {
            first += 1;
        }
        let mut f = Found {
            day,
            mac: d.mac,
            rule: n.rule.into(),
            at: first,
            label: d.label.as_deref().map(|l| clean(l, 64)),
            kind: d.kind.clone().unwrap_or_default(),
            reason: n.reason.into(),
            source: n.source,
            link: n.link.map(Into::into),
            what: seen.what,
            full,
            n: 1,
            told: 0,
            told_full: false,
            changed: wall,
            reached: BTreeSet::new(),
            peers: BTreeSet::new(),
            more_peers: false,
            events: vec![seen.event],
        };
        f.peer(seen.peer, seen.complete);
        i.found.insert(key, f);
        i.counted(day, d.mac, full, 1);
        i.few_days();
    }

    /// Saves if it is due; `all` is for the end. What is known about a device goes when
    /// the device goes.
    pub fn work(&self, devices: &tw_device::Book, wall: i64, now: Instant, all: bool) {
        // Not both locks at once: `see` takes them the other way round.
        let r = devices.register();
        let here: BTreeSet<Mac> = r.devices().map(|d| d.mac).collect();
        let with = |d: &&Device| d.kind.is_some();
        let labels: Vec<String> = (r.devices().filter(with))
            .map(|d| d.label.clone().unwrap_or_default())
            .collect();
        drop(r);
        let mut i = self.lock();
        i.with_a_kind = labels.len();
        let named = |i: &Inner| {
            let others = i.unchecked.values().map(|u| 1 + u.others.len());
            i.found.len() + others.sum::<usize>()
        };
        let before = named(&i);
        i.found.retain(|(_, mac, _), _| here.contains(mac));
        i.unchecked.retain(|(_, mac, _), _| here.contains(mac));
        for u in i.unchecked.values_mut() {
            u.others.retain(|m| here.contains(m));
        }
        i.plans.retain(|mac, _| here.contains(mac));
        if named(&i) < before {
            i.unsaved.get_or_insert(now);
            i.hurry = true;
        }
        // A clock that jumps ahead and comes back must not make it forget what was told.
        if even(&mut i.clock, wall, now) {
            let before = named(&i);
            let today = wall.div_euclid(DAY);
            i.found.retain(|_, f| today - f.day <= KEPT || f.n > f.told);
            i.unchecked
                .retain(|_, u| today - u.day <= KEPT || u.n > u.told);
            if named(&i) < before {
                i.unsaved.get_or_insert(now);
            }
        }
        i.count();
        let look = i
            .looked
            .is_none_or(|t| now.saturating_duration_since(t) >= LOOK);
        if let (Ok(p), true) = (&self.profiles, look) {
            i.looked = Some(now);
            let new: Vec<String> = p
                .for_nobody(labels.iter().map(String::as_str))
                .into_iter()
                .map(Into::into)
                .collect();
            if new != i.for_nobody && !new.is_empty() {
                eprintln!(
                    "hushwatch-engine: [profiles] in your own file, what is said about {} is for a device whose name no device with a kind has now, so it does nothing",
                    new.join(", ")
                );
            }
            i.for_nobody = new;
        }
        let due = |t: Instant| all || i.hurry || now.saturating_duration_since(t) >= SAVE;
        if i.unsaved.is_some_and(due) {
            let b = pack(&mut i);
            drop(i);
            self.save(b);
        }
    }

    /// What is to be told and was not yet. It is in the file before it is handed out,
    /// so that it is the same one after a crash.
    pub fn reports(&self, wall: i64) -> Handed {
        let mut i = self.lock();
        let h = self.untold(&i, wall);
        if h.reports.is_empty() || i.unsaved.is_none() {
            return h;
        }
        let b = pack(&mut i);
        drop(i);
        match self.save(b) {
            true => h,
            false => Handed::default(),
        }
    }

    fn untold(&self, i: &Inner, wall: i64) -> Handed {
        let mut h = Handed::default();
        for (k, f) in i.found.iter().filter(|(_, f)| f.due(wall)) {
            h.told.push((k.clone(), f.at, f.n, f.full));
            h.reports.push(f.report());
        }
        for (k, u) in &i.unchecked {
            if again(u.n, u.told, u.day, u.changed, wall) {
                h.unchecked.push((*k, u.at, u.n));
                h.reports.push(u.report());
            }
        }
        for (day, d) in &i.kept.days {
            let (n, told) = (d.unchecked_more, d.unchecked_more_told);
            if n > 0 && again(n, told, *day, d.changed, wall) {
                h.unchecked_more.push((*day, n));
                h.reports.push(Detection {
                    rule: "profile_unchecked_more",
                    confidence: Confidence::Low,
                    entity: "network".into(),
                    ts_micros: day * DAY,
                    summary: format!(
                        "{n} more records of devices with a kind were not checked on this day, beyond the {} reports about that for which there is room",
                        self.set.reports_per_day
                    ),
                    counted: "records without a report of their own",
                    observed: usize::try_from(n).unwrap_or(usize::MAX),
                    threshold: self.set.reports_per_day,
                    window_secs: DAY / SECOND,
                    weight: vec![],
                    values: vec![],
                    evidence: vec![],
                });
            }
            if d.more == 0 || !again(d.more, d.more_told, *day, d.changed, wall) {
                continue;
            }
            h.more.push((*day, d.more));
            h.reports.push(Detection {
                rule: "profile_notices",
                confidence: Confidence::Low,
                entity: "network".into(),
                ts_micros: day * DAY,
                summary: format!(
                    "{} more times a device did what does not fit its kind on this day, beyond the {} reports of all devices or the {} of one that there is room for",
                    d.more, self.set.reports_per_day, self.set.reports_per_device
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
        let today = wall.div_euclid(DAY);
        if let Err(all) = &self.profiles
            && i.kept.trouble_told != Some(today)
        {
            h.trouble = Some(today);
            h.reports.push(Detection {
                rule: "profile_file",
                confidence: Confidence::Medium,
                entity: "network".into(),
                ts_micros: today * DAY,
                summary: format!(
                    "There is a mistake in the file with your own rules for kinds of devices, so no device is held against its kind, not even by the shipped profiles. Put it right and start the engine again. The first problem: {}",
                    all.first().map_or("", |s| s)
                ),
                counted: "problems",
                observed: all.len(),
                threshold: 1,
                window_secs: DAY / SECOND,
                weight: vec![],
                values: all.iter().take(PROBLEMS).cloned().collect(),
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
        for (k, at, n, full) in h.told {
            if let Some(f) = i.found.get_mut(&k).filter(|f| f.at == at) {
                (f.told, f.told_full) = (n, full);
            }
        }
        for (k, at, n) in h.unchecked {
            if let Some(u) = i.unchecked.get_mut(&k).filter(|u| u.at == at) {
                u.told = n;
            }
        }
        for (day, n) in h.more {
            if let Some(d) = i.kept.days.get_mut(&day) {
                d.more_told = n;
            }
        }
        for (day, n) in h.unchecked_more {
            if let Some(d) = i.kept.days.get_mut(&day) {
                d.unchecked_more_told = n;
            }
        }
        if h.trouble.is_some() {
            i.kept.trouble_told = h.trouble;
        }
        i.unsaved.get_or_insert(now);
    }

    /// Without the lock: the disk may be slow.
    fn save(&self, bytes: serde_json::Result<Vec<u8>>) -> bool {
        let r = bytes.map_err(io::Error::from).and_then(|b| self.write(&b));
        let mut i = self.lock();
        let since = i.writing.take();
        if let Err(e) = &r {
            eprintln!("hushwatch-engine: cannot save which devices do not fit their kind: {e}");
            i.save_errors += 1;
            // What came in meanwhile is later.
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

    /// In one word, for the page about devices.
    pub fn state(&self) -> &'static str {
        match self.profiles {
            Ok(_) => "on",
            Err(_) => "failed",
        }
    }

    /// Numbers only.
    pub fn status(&self) -> Value {
        let i = self.lock();
        let day = |d: i64| {
            let t = jiff::Timestamp::from_microsecond(d.saturating_mul(DAY)).unwrap_or_default();
            t.strftime("%Y-%m-%d").to_string()
        };
        let days: BTreeMap<String, &Day> = i.kept.days.iter().map(|(d, x)| (day(*d), x)).collect();
        let unknown = i.plans.values().filter(|p| !p.2.unknown_kinds.is_empty());
        json!({
            "mode": "log-only",
            "state": self.state(),
            "problems_in_your_file": self.profiles.as_ref().map_or_else(Vec::len, |_| 0),
            "profiles": self.profiles.as_ref().ok().map(Profiles::status),
            "rules_for_nobody": i.for_nobody.len(),
            "tool": self.set.tool,
            "devices_with_a_kind": i.with_a_kind,
            "devices_of_unknown_kind": unknown.count(),
            "days": days,
            "events": i.counts,
            "left_out": i.left_out,
            "not_checked": i.not_checked,
            "without_its_hardware_address": i.no_mac,
            "seen_before": i.seen_before,
            "reports_waiting": i.found.values().filter(|f| f.told == 0).count()
                + i.unchecked.values().filter(|u| u.told == 0).count(),
            "save_errors": i.save_errors,
        })
    }
}

impl Inner {
    /// Counts anew how many reports there are.
    fn count(&mut self) {
        (self.all, self.its) = Default::default();
        for f in self.found.values() {
            *self.all.entry((f.day, f.full)).or_default() += 1;
            *self.its.entry((f.day, f.mac, f.full)).or_default() += 1;
        }
    }

    fn counted(&mut self, day: i64, mac: Mac, full: bool, by: isize) {
        let all = self.all.entry((day, full)).or_default();
        *all = all.saturating_add_signed(by);
        let its = self.its.entry((day, mac, full)).or_default();
        *its = its.saturating_add_signed(by);
    }

    fn few_days(&mut self) {
        while self.kept.days.len() > DAYS {
            self.kept.days.pop_first();
        }
    }

    /// The rules for a device, which has a kind.
    fn plan(&mut self, profiles: &Profiles, d: &Device) -> Arc<Plan> {
        let kind = d.kind.clone().unwrap_or_default();
        if let Some((l, k, p)) = self.plans.get(&d.mac)
            && *l == d.label
            && *k == kind
        {
            return p.clone();
        }
        let p = Arc::new(profiles.plan(&tw_profile::Device {
            label: d.label.clone().unwrap_or_default(),
            roles: vec![Role {
                kind: kind.clone(),
                ..Role::default()
            }],
        }));
        if !p.unknown_kinds.is_empty() {
            eprintln!(
                "hushwatch-engine: [profiles] there is no profile for the kind {} of a device, so nothing is held against it",
                clean(&kind, 64)
            );
        }
        self.plans.insert(d.mac, (d.label.clone(), kind, p.clone()));
        p
    }
}

/// How the clock on the wall went with the other one, and since when it goes evenly.
pub(crate) type Clock = Option<(i64, Instant, Instant)>;

/// Whether the clock on the wall went as evenly as the other one for long enough.
pub(crate) fn even(clock: &mut Clock, wall: i64, now: Instant) -> bool {
    let since = match *clock {
        Some((w, t, since)) => {
            let went = now.saturating_duration_since(t).as_micros();
            let went = i64::try_from(went).unwrap_or(i64::MAX);
            let off = wall.saturating_sub(w).saturating_sub(went);
            if off.unsigned_abs() < 60 * SECOND.unsigned_abs() {
                since
            } else {
                now
            }
        }
        None => now,
    };
    *clock = Some((wall, now, since));
    now.saturating_duration_since(since) >= EVEN
}

fn pack(i: &mut Inner) -> serde_json::Result<Vec<u8>> {
    i.kept.found = i.found.values().cloned().collect();
    i.kept.unchecked = i.unchecked.values().cloned().collect();
    let b = serde_json::to_vec(&i.kept);
    i.kept.found.clear();
    i.kept.unchecked.clear();
    i.writing = i.unsaved.take();
    i.hurry = false;
    b
}

/// What is told of one connection or finding.
struct Seen {
    what: String,
    peer: String,
    event: Value,
    /// Whether the connection was complete, and whether it is also sure whose it was.
    complete: bool,
    full: bool,
}

/// The hardware address that a record shows for this side.
fn mac_of(e: &Event, side: Side) -> Option<Mac> {
    let l = e.link?;
    match side {
        Side::Began => l.src_mac,
        Side::Asked => l.dst_mac,
    }
}

/// Whether the device on this side did anything that a rule could be about. Being asked
/// is not its doing, and what goes to everybody reaches no other machine.
fn did(c: &Contact, side: Side) -> bool {
    (side == Side::Began || c.proof != Proof::Unanswered) && c.place(side) != Place::Nobody
}

fn port(c: &Contact) -> String {
    let proto = match c.proto {
        tw_event::proto::TCP => "tcp",
        _ => "udp",
    };
    c.port.map_or(proto.into(), |p| format!("{proto} port {p}"))
}

fn names(c: &Contact) -> String {
    let some = c
        .names
        .iter()
        .take(3)
        .map(|n| format!("\"{}\"", clean(n, 100)));
    some.collect::<Vec<_>>().join(", ")
}

/// What the device on this side did.
fn in_words(c: &Contact, side: Side, complete: bool, own: bool) -> String {
    let place = match c.place(side) {
        Place::Inside => "inside",
        Place::Outside => "outside",
        Place::Unsure => "maybe inside",
        Place::Nobody => "no single machine",
    };
    let (peer, port) = (c.peer(side), port(c));
    let about = match c.names.is_empty() {
        true => String::new(),
        false => format!(" about {}", names(c)),
    };
    let came = match c.proof {
        Proof::Exchanged => "data came back",
        Proof::Answered => "there was an answer",
        Proof::Unanswered => "nobody answered",
    };
    match (side, complete) {
        (Side::Began, true) => {
            let sure = match own {
                true => "",
                false => {
                    "; the record does not show its hardware address, so it may have been another device"
                }
            };
            format!("it began a connection to {peer} ({place}), {port}{about}, and {came}{sure}")
        }
        (Side::Began, false) => format!(
            "it began a connection to {peer} ({place}), {port}{about}, and {came}; somebody else can forge this"
        ),
        (Side::Asked, _) => {
            format!("{peer} ({place}) began a connection to it, {port}{about}, and it answered")
        }
    }
}

/// The event as it is shown. Not the original: a record of HTTP may hold a password.
fn shown(e: &Event, c: &Contact) -> Value {
    json!({
        "source": e.source.name(),
        "kind": clean(&e.kind, 32),
        "id": e.source_id.as_deref().map(|x| clean(x, 64)),
        "ts": e.ts_micros.and_then(|t| jiff::Timestamp::from_microsecond(t).ok()).map(|t| t.to_string()),
        "from": c.ends[0],
        "to": c.ends[1],
        "over": port(c),
        "names": c.names.iter().take(3).map(|n| clean(n, 100)).collect::<Vec<_>>(),
        "bytes": c.bytes,
    })
}
