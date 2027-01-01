//! What was expected and did not come.
//!
//! **Who can be judged** comes from their own history alone. An agent, a kind of
//! events or a sensor that is hardly ever silent for long is always there, and its
//! silence means something. A laptop is not, and nothing is said when it goes. But
//! if its agent is silent *while* the machine makes connections, that is judged by
//! the time in which it did, and so are lookups of names.
//!
//! **Unknown is not quiet.** A slot counts only if the source was at work before
//! and after it, if the sensor saw as many packets as it does at such times, and,
//! for lookups and connections, if anybody's were seen in it. What is wrong with a
//! source is one report about the source.
//!
//! **Evidence.** That somebody was there is only taken from what needs
//! more than a lone packet: connections in which both sides sent data, alerts of an
//! agent, and lookups that a server answered. None of it is beyond forging. Anybody
//! can ask a server in the name of another, and whoever can send both sides of a
//! connection past the sensor can make a silent machine look active, or an address
//! look used.

use crate::fade::fade;
use crate::habit::{
    At, Habit, Run, SLOT, STILL_NEWS, Slot, Slots, UNKNOWN, day_of_slot, runs, slot_of,
};
use crate::job::{Job, first_of};
use crate::key::{DAY_SLOTS, Feature, Key, Kind, SLOT_WORDS, mark, sign};
use crate::quiet;
use crate::store::{Cover, Store};
use crate::{Baseline, DAY, HOUR, MINUTE, SLOTS, slot as hour_of_week};
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

/// Days looked at for silences. One that began earlier is an old story.
const LOOK_BACK: i64 = 14;
/// Something is regular if in its longest usual gap no more than this would have
/// been expected by the average.
const REGULAR: f64 = 2.0;
/// If a machine was gone for longer, its address may be that of another one.
const GONE: i64 = DAY_SLOTS;
const HOUR_SLOTS: i64 = HOUR / SLOT;
/// A log of connections without any for this long may have stopped.
const SHORTLY: i64 = 3;

/// The settings, `[absence]` in the engine's configuration. It works with the
/// series, and only if these are switched on.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    pub enabled: bool,
    /// Whoever is always busy is reported after this long without a sign, and
    /// nobody earlier. A restart should fit in.
    pub gap_minutes: u32,
    /// How long after its time an event may still come: tools write a connection
    /// down some minutes after its end. It is part of the gap.
    pub settle_minutes: u32,
    /// A silence has to be so many times as long as the longest usual one.
    pub factor: u32,
    /// And, at the usual rate, less probable than this, unless it comes at regular
    /// times.
    pub chance: f64,
    /// Whoever is usually silent for longer than this is not always there, and is
    /// not judged by its silence alone.
    pub always_hours: u32,
    /// How much later than usual a job may begin.
    pub job_late_minutes: u32,
    /// How far apart the usual times of a job may be.
    pub job_spread_minutes: u32,
    /// A sensor is as good as deaf below this part of the usual packets.
    pub low_share: f64,
    /// For how many days something has to be less than usual to have faded.
    pub fading_days: u32,
    /// The same thing about the same one is told again after this long at the
    /// earliest.
    pub again_hours: u32,
    /// A source goes on writing, but nothing of it could be used for this long.
    pub useless_minutes: u32,
    /// Single reports of one kind within that time. Then follows one for all.
    pub at_once: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            enabled: true,
            gap_minutes: 60,
            settle_minutes: 10,
            factor: 2,
            chance: 1e-6,
            always_hours: 6,
            job_late_minutes: 60,
            job_spread_minutes: 15,
            low_share: 0.1,
            fading_days: 14,
            again_hours: 24,
            useless_minutes: 60,
            at_once: 5,
        }
    }
}

fn slots_of(minutes: u32) -> i64 {
    i64::from(minutes) * MINUTE / SLOT
}

impl Settings {
    pub fn check(&self) -> Result<(), String> {
        let range = |name: &str, n: f64, lo: f64, hi: f64| {
            if (lo..=hi).contains(&n) {
                Ok(())
            } else {
                Err(format!("{name} must be {lo} to {hi}"))
            }
        };
        let gap = f64::from(self.gap_minutes);
        range("settle_minutes", self.settle_minutes.into(), 0.0, 120.0)?;
        range(
            "gap_minutes",
            gap,
            f64::from(self.settle_minutes) + 20.0,
            1440.0,
        )?;
        range("factor", self.factor.into(), 1.0, 100.0)?;
        range("chance", self.chance, 1e-30, 0.01)?;
        range("always_hours", self.always_hours.into(), 1.0, 24.0)?;
        range(
            "job_late_minutes",
            self.job_late_minutes.into(),
            10.0,
            1440.0,
        )?;
        range(
            "job_spread_minutes",
            self.job_spread_minutes.into(),
            5.0,
            240.0,
        )?;
        range("low_share", self.low_share, 0.0, 0.9)?;
        range("fading_days", self.fading_days.into(), 3.0, 60.0)?;
        range("again_hours", self.again_hours.into(), 1.0, 336.0)?;
        range("useless_minutes", self.useless_minutes.into(), 1.0, 1440.0)?;
        range("at_once", self.at_once as f64, 1.0, 1000.0)
    }

    /// Quiet slots that are the least for a report. The slot in which it was last
    /// seen can begin almost a slot earlier.
    fn least(&self) -> i64 {
        slots_of(self.gap_minutes - self.settle_minutes) - 1
    }
}

/// What can be missed. The names of the rules are in [`What::rule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum What {
    Agent,
    Lookups,
    Sensor,
    Stream,
    Job,
    Fading,
    /// Lines come and are of no use.
    Input,
    /// More is sent to the outside than before: see [`crate::slow`].
    Upload,
    /// The same over UDP, where a lone packet can fake the answer. By itself, so that
    /// this does not stand in the way of what takes more to fake.
    UploadLoosely,
    /// It connects to addresses that nobody looked up: see [`crate::quiet`].
    Unnamed,
    /// It no longer sends mDNS or SSDP.
    Announcing,
    /// No time server answers it any more, or a new one does.
    Time,
    TimeServer,
}

impl What {
    pub const ALL: [What; 13] = [
        What::Agent,
        What::Lookups,
        What::Sensor,
        What::Stream,
        What::Job,
        What::Fading,
        What::Input,
        What::Upload,
        What::UploadLoosely,
        What::Unnamed,
        What::Announcing,
        What::Time,
        What::TimeServer,
    ];

    pub fn rule(self) -> &'static str {
        match self {
            What::Agent => "agent_silent",
            What::Lookups => "lookups_silent",
            What::Sensor => "sensor_deaf",
            What::Stream => "events_missing",
            What::Job => "job_missed",
            What::Fading => "fading",
            What::Input => "input_unusable",
            What::Upload => "slow_upload",
            What::UploadLoosely => "slow_upload_udp",
            What::Unnamed => "connects_without_lookup",
            What::Announcing => "announcements_silent",
            What::Time => "time_sync_silent",
            What::TimeServer => "time_server_new",
        }
    }
}

/// Something that is watched for silence.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Watched {
    /// An agent, an input's kind of events or a sensor, at any time.
    Always(Key),
    /// An agent, while its machine makes connections.
    Beside(String),
    /// The lookups of a device, while it makes connections.
    Lookups(IpAddr),
    /// The same for its announcements, and for answers of time servers.
    Announcing(IpAddr),
    Time(IpAddr),
}

impl Learned {
    pub fn jobs(&self) -> usize {
        self.jobs.len()
    }

    /// The jobs, with the usual time from one run to the next.
    pub fn job_list(&self) -> impl Iterator<Item = (&Key, String)> {
        self.jobs.iter().map(|(k, j)| (k, j.text()))
    }
}

impl Watched {
    pub fn name(&self) -> String {
        match self {
            Watched::Beside(a) => format!("agent {a} while its machine is active"),
            w => w.key().to_string(),
        }
    }

    pub fn key(&self) -> Key {
        match self {
            Watched::Always(k) => k.clone(),
            Watched::Beside(a) => Key::Agent(a.clone()),
            Watched::Lookups(a) | Watched::Announcing(a) | Watched::Time(a) => Key::Host(*a),
        }
    }

    pub fn what(&self) -> What {
        match self {
            Watched::Always(Key::Sensor(_)) => What::Sensor,
            Watched::Always(Key::Stream(..)) => What::Stream,
            Watched::Always(_) | Watched::Beside(_) => What::Agent,
            Watched::Lookups(_) => What::Lookups,
            Watched::Announcing(_) => What::Announcing,
            Watched::Time(_) => What::Time,
        }
    }
}

/// Whether somebody can be judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Judged {
    Yes,
    Learning,
    /// It is silent for too long at times.
    No,
}

/// A silence that is long enough.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Silence {
    pub what: What,
    pub key: Key,
    /// The first moment without a sign, or when a job was due.
    pub since: i64,
    /// When it was over.
    pub until: Option<i64>,
    /// Minutes in which there should have been something, and how many are too
    /// many.
    pub quiet: i64,
    pub least: i64,
    /// Whether the machine itself was still seen, if that is known.
    pub active: Option<bool>,
    /// Nothing at all, and not only too little.
    pub nothing: bool,
    /// Others whose silence began about then, also if it is not long enough yet.
    pub with: Vec<Key>,
    /// What is left of something that faded, in percent.
    pub left: u32,
    /// Addresses it is about, and in how many slots.
    pub to: Vec<(IpAddr, u32)>,
}

/// What was worked out from the days before `day`.
#[derive(Default)]
pub(crate) struct Learned {
    day: i64,
    pub habits: BTreeMap<Watched, (Habit, Judged)>,
    jobs: Vec<(Key, Job)>,
    fading: Vec<(Key, f64, f64)>,
    /// Packets to be expected in a slot, by the hour of the week.
    packets: HashMap<String, Box<[f64; SLOTS]>>,
    pub quiet: quiet::Learned,
}

/// The store, with what everybody needs to read it.
pub(crate) struct View<'a> {
    pub(crate) s: &'a Store,
    set: &'a Settings,
    zone: &'a TimeZone,
    pub(crate) net: Cover,
    logs: Cover,
    of: HashMap<String, Cover>,
    /// Sources that see the network.
    eyes: Vec<String>,
    packets: &'a HashMap<String, Box<[f64; SLOTS]>>,
    /// The first slot that is not settled yet.
    pub(crate) end: Slot,
}

impl View<'_> {
    /// In which slots of a day all of it would have been seen.
    pub(crate) fn known(&self, c: &Cover, d: i64) -> Flags {
        let mut out = [false; DAY_SLOTS as usize];
        for (i, k) in out.iter_mut().enumerate() {
            let m = (first_of(d) + i as i64) * SLOT / MINUTE;
            *k = c.known(m, m + SLOT / MINUTE - 1);
        }
        out
    }

    fn day(&self, d: i64, f: impl Fn(Slot, usize) -> At) -> Slots {
        let mut out = UNKNOWN;
        for (i, at) in out.iter_mut().enumerate() {
            let s = first_of(d) + i as i64;
            if s < self.end {
                *at = f(s, i);
            }
        }
        out
    }

    /// Packets seen by a sensor in each slot of a day in which it spoke.
    fn packets(&self, name: &str, d: i64) -> [Option<f64>; DAY_SLOTS as usize] {
        let mut out = [None; DAY_SLOTS as usize];
        let k = Key::Sensor(name.into());
        let r = self.s.days.get(&d).and_then(|s| s.day.records.get(&k));
        let Some(r) = r else { return out };
        let there = |i: usize| r.seen_in(mark::THERE, i);
        if r.minutes.is_empty() {
            for (h, n) in r.hours(Kind::Sensor) {
                let first = h as usize * HOUR_SLOTS as usize;
                let all = first..first + HOUR_SLOTS as usize;
                let n = n[0] as f64 / all.clone().filter(|i| there(*i)).count().max(1) as f64;
                all.filter(|i| there(*i)).for_each(|i| out[i] = Some(n));
            }
        } else {
            for (i, x) in out.iter_mut().enumerate().filter(|x| there(x.0)) {
                let first = i as u16 * (SLOT / MINUTE) as u16;
                let a = r.minutes.partition_point(|m| m.0 < first);
                let b = (r.minutes).partition_point(|m| m.0 < first + (SLOT / MINUTE) as u16);
                *x = Some(r.minutes[a..b].iter().map(|m| f64::from(m.1)).sum());
            }
        }
        out
    }

    fn sensor(&self, name: &str, d: i64) -> Slots {
        let n = self.packets(name, d);
        let usual = self.packets.get(name);
        self.day(d, |s, i| match n[i] {
            None => At::Aside,
            Some(n) => {
                let usual = usual.map_or(0.0, |u| u[hour_of_week(s * SLOT, self.zone)]);
                if n > 0.0 && n >= usual * self.set.low_share {
                    At::Seen
                } else {
                    At::Quiet
                }
            }
        })
    }

    /// In which slots of a day the network was not seen as usual.
    pub(crate) fn blind(&self, d: i64) -> Flags {
        let mut out = [false; DAY_SLOTS as usize];
        for e in &self.eyes {
            for (o, at) in out.iter_mut().zip(self.sensor(e, d)) {
                *o |= at == At::Quiet;
            }
        }
        out
    }

    /// Slots of a day in which connections, or lookups, of anybody were seen.
    fn others(&self, d: i64, kinds: &[&str]) -> Flags {
        let mut out = [false; DAY_SLOTS as usize];
        let Some(day) = self.s.days.get(&d) else {
            return out;
        };
        for e in &self.eyes {
            for k in kinds {
                let k = Key::Stream(e.clone(), (*k).into());
                if let Some(r) = day.day.records.get(&k) {
                    for (i, o) in out.iter_mut().enumerate() {
                        *o |= r.seen_in(mark::THERE, i);
                    }
                }
            }
        }
        out
    }

    /// The slots of one entity by themselves: seen, quiet or unknown.
    fn own(&self, k: &Key, m: usize, known: &Flags, d: i64) -> Slots {
        let Some(day) = self.s.days.get(&d).filter(|s| s.day.has_slots()) else {
            return UNKNOWN;
        };
        let r = day.day.records.get(k);
        if r.is_none() && self.s.may_be_missing(k, d, day) {
            return UNKNOWN;
        }
        let partly = r.is_some_and(|r| r.partly);
        self.day(d, |_, i| {
            if r.is_some_and(|r| r.seen_in(m, i)) {
                At::Seen
            } else if partly || !known[i] {
                At::Unknown
            } else {
                At::Quiet
            }
        })
    }

    /// The same for what the network shows.
    fn on_network(&self, k: &Key, m: usize, d: i64, net: &Net) -> Slots {
        let mut out = self.own(k, m, &net.net, d);
        for (at, b) in out.iter_mut().zip(net.blind) {
            if b && *at == At::Quiet {
                *at = At::Unknown;
            }
        }
        out
    }

    fn slots(&self, w: &Watched, d: i64, net: &Net) -> Slots {
        match w {
            Watched::Always(Key::Sensor(name)) => self.sensor(name, d),
            Watched::Always(k @ Key::Stream(name, _)) => {
                let Some(c) = self.of.get(name) else {
                    return UNKNOWN;
                };
                let blind = self.eyes.contains(name).then_some(&net.blind[..]);
                let mut out = self.own(k, mark::THERE, &self.known(c, d), d);
                for (at, b) in out.iter_mut().zip(blind.into_iter().flatten()) {
                    if *b && *at == At::Quiet {
                        *at = At::Unknown;
                    }
                }
                out
            }
            Watched::Always(k) => self.own(k, mark::THERE, &net.logs, d),
            Watched::Beside(a) => {
                let mut out = self.own(&Key::Agent(a.clone()), mark::THERE, &net.logs, d);
                let host = self.address(a, d).map(Key::Host);
                let host = host.map(|h| self.on_network(&h, mark::TOOK_PART, d, net));
                for (i, at) in out.iter_mut().enumerate() {
                    if *at == At::Quiet && host.is_none_or(|h| h[i] != At::Seen) {
                        *at = At::Aside;
                    }
                }
                out
            }
            Watched::Announcing(a) => self.signs(*a, sign::ANNOUNCED, d, net),
            Watched::Time(a) => self.signs(*a, sign::TIME, d, net),
            Watched::Lookups(a) => {
                let k = Key::Host(*a);
                let mut out = self.on_network(&k, mark::LOOKUP, d, net);
                let began = self.on_network(&k, mark::BEGAN, d, net);
                for (i, at) in out.iter_mut().enumerate() {
                    if *at == At::Quiet && !(began[i] == At::Seen && net.lookups[i]) {
                        *at = At::Aside;
                    }
                }
                out
            }
        }
    }

    fn announced(&self, d: i64) -> [Flags; 2] {
        let mut out = [[false; DAY_SLOTS as usize]; 2];
        let day = self.s.days.get(&d).map(|s| &s.day);
        for r in day.iter().flat_map(|d| d.records.values()) {
            // Of a pair it is something else, but only of time servers.
            if r.signs.len() < Kind::Host.signs() * SLOT_WORDS {
                continue;
            }
            let [one, two] = &mut out;
            for (i, (one, two)) in one.iter_mut().zip(two).enumerate() {
                let here = r.signed(sign::ANNOUNCED, i);
                *two |= here && *one;
                *one |= here;
            }
        }
        out
    }

    /// Slots with a sign of a device. It is only expected while the device takes part in
    /// exchanges.
    fn signs(&self, a: IpAddr, what: usize, d: i64, net: &Net) -> Slots {
        let k = Key::Host(a);
        let Some(day) = self.s.days.get(&d).filter(|s| s.day.extra.is_some()) else {
            return UNKNOWN;
        };
        let r = day.day.records.get(&k);
        let signed = |i: usize| r.is_some_and(|r| r.signed(what, i));
        // Only once somebody else is heard after it, and within an hour. If all stop at
        // the same time, such packets may no longer reach the sensor.
        let others = |i: usize| {
            let mut next = i..(i + HOUR_SLOTS as usize + 1).min(DAY_SLOTS as usize);
            next.any(|j| net.announced[1][j] || net.announced[0][j] && !signed(j))
        };
        let mut out = self.on_network(&k, mark::TOOK_PART, d, net);
        for (i, at) in out.iter_mut().enumerate() {
            *at = match *at {
                _ if first_of(d) + i as i64 >= self.end => At::Unknown,
                _ if signed(i) => At::Seen,
                At::Unknown => At::Unknown,
                At::Seen if what != sign::ANNOUNCED || others(i) => At::Quiet,
                _ => At::Aside,
            };
        }
        out
    }

    /// The address of an agent's machine on a day: the last one it had.
    fn address(&self, agent: &str, d: i64) -> Option<IpAddr> {
        let k = Key::Agent(agent.into());
        let days = self.s.days.range(d - LOOK_BACK..=d).rev();
        let mut all = days.filter_map(|(_, s)| s.day.records.get(&k)?.addr);
        all.next().map(|a| a.1)
    }

    fn net(&self, d: i64) -> Net {
        Net {
            net: self.known(&self.net, d),
            logs: self.known(&self.logs, d),
            blind: self.blind(d),
            lookups: self.others(d, &["dns"]),
            connections: self.others(d, &["conn", "flow"]),
            announced: self.announced(d),
        }
    }

    /// The slots of the last days in one piece.
    fn last_days(&self, nets: &BTreeMap<i64, Net>, w: &Watched) -> (Slot, Vec<At>) {
        let from = nets.first_key_value().map_or(0, |n| first_of(*n.0));
        let all = nets.iter().flat_map(|(d, n)| self.slots(w, *d, n));
        let n = (self.end - from).max(0) as usize;
        (from, all.take(n).collect())
    }

    /// The slots in which a pair began something, or in which that was over.
    fn times(&self, k: &Key, m: usize, from: i64) -> Vec<Slot> {
        let mut out = vec![];
        for (d, s) in self.s.days.range(from..=day_of_slot(self.end)) {
            if let Some(r) = s.day.records.get(k) {
                let all = (0..DAY_SLOTS).filter(|i| r.seen_in(m, *i as usize));
                out.extend(all.map(|i| first_of(*d) + i).filter(|s| *s < self.end));
            }
        }
        out
    }

    /// Whether everything a pair did in a stretch of slots would have been seen.
    /// The log of connections has to be alive: no half hour without one of anybody,
    /// and some shortly before the end.
    fn sure(&self, k: &Key, nets: &BTreeMap<i64, Net>, a: Slot, b: Slot) -> bool {
        let net = k.kind() == Kind::Pair;
        let c = if net { &self.net } else { &self.logs };
        let m = SLOT / MINUTE;
        if b >= self.end || !c.known(a * m, (b + 1) * m - 1) {
            return false;
        }
        let alive = || {
            let mut none = 0;
            for s in a..=b {
                let d = day_of_slot(s);
                let n = nets.get(&d).map(|n| &n.connections);
                let any = n.is_some_and(|n| n[(s - first_of(d)) as usize]);
                none = if any { 0 } else { none + 1 };
                if none >= 2 * SHORTLY {
                    return false;
                }
            }
            none < SHORTLY
        };
        (day_of_slot(a)..=day_of_slot(b)).all(|d| {
            let Some(s) = self.s.days.get(&d).filter(|s| s.day.has_slots()) else {
                return false;
            };
            let there = match s.day.records.get(k) {
                Some(r) => !r.partly,
                None => !self.s.may_be_missing(k, d, s),
            };
            let blind = |n: &Net| {
                let i = |s: Slot| (s - first_of(d)).clamp(0, DAY_SLOTS) as usize;
                n.blind[i(a)..i(b + 1)].contains(&true)
            };
            there && !(net && nets.get(&d).is_none_or(blind))
        }) && (!net || alive())
    }
}

/// One for each slot of a day.
type Flags = [bool; DAY_SLOTS as usize];

/// What a day looked like to the sources.
struct Net {
    /// Whether everything on the network, and all logs, would have been seen.
    net: Flags,
    logs: Flags,
    /// Too few packets.
    blind: Flags,
    /// There were lookups, or connections, of somebody.
    lookups: Flags,
    connections: Flags,
    /// Slots in which one device at least, and two, announced themselves.
    announced: [Flags; 2],
}

/// What the store says up to now.
pub(crate) struct Findings {
    pub silences: Vec<Silence>,
    /// Those who were seen, with the last time.
    pub seen: HashMap<(What, Key), i64>,
    pub fading: Vec<(Key, f64)>,
}

/// Looks at everything. `wall` is the time by this machine's clock.
pub(crate) fn look(
    s: &Store,
    set: &Settings,
    zone: &TimeZone,
    learned: &mut Learned,
    wall: i64,
) -> Findings {
    let mut out = Findings {
        silences: vec![],
        seen: HashMap::new(),
        fading: vec![],
    };
    let Some(latest) = s.latest() else {
        return out;
    };
    let settled = latest.min(wall) - i64::from(set.settle_minutes) * MINUTE;
    let end = slot_of(settled);
    let today = day_of_slot(end);
    if s.days.keys().next().is_none_or(|d| *d > today) {
        return out;
    }
    let packets = if learned.day == today {
        std::mem::take(&mut learned.packets)
    } else {
        usual_packets(s, zone, today)
    };
    let tool = s.set.network_from.source();
    let names = s.witnesses().iter();
    let v = View {
        s,
        set,
        zone,
        net: s.cover(&Key::Host(IpAddr::from([0, 0, 0, 0]))),
        logs: s.cover(&Key::Agent(String::new())),
        of: (names.clone())
            .map(|w| {
                (
                    w.name.clone(),
                    s.cover(&Key::Stream(w.name.clone(), String::new())),
                )
            })
            .collect(),
        eyes: (names.filter(|w| w.tools.contains(&tool)))
            .map(|w| w.name.clone())
            .collect(),
        packets: &packets,
        end,
    };
    if learned.day != today {
        *learned = learn(&v, today);
    }
    let nets: BTreeMap<i64, Net> = (today - LOOK_BACK..=today).map(|d| (d, v.net(d))).collect();
    silences(&v, &nets, learned, &mut out);
    deaf(&v, &nets, learned, &mut out);
    jobs(&v, &nets, learned, &mut out);
    for (k, sum, left) in &learned.fading {
        out.fading.push((k.clone(), *sum));
        if *sum >= f64::from(set.fading_days) {
            out.silences.push(Silence {
                what: What::Fading,
                key: k.clone(),
                since: today * DAY,
                until: None,
                quiet: 0,
                least: 0,
                active: None,
                nothing: false,
                with: vec![],
                left: (left * 100.0).round() as u32,
                to: vec![],
            });
        }
    }
    quiet::look(&v, &learned.quiet, &learned.habits, &mut out);
    learned.packets = packets;
    out
}

fn usual_packets(s: &Store, zone: &TimeZone, today: i64) -> HashMap<String, Box<[f64; SLOTS]>> {
    let mut out = HashMap::new();
    for w in s.witnesses() {
        let hours = s.hours(&Key::Sensor(w.name.clone()), Feature::Packets);
        let b =
            hours.and_then(|h| Baseline::of(&h.between(0, today * DAY), zone, s.set.burn_in_days));
        if let Some(b) = b.filter(|b| b.settled) {
            let n = b.slots.map(|l| l.mean / HOUR_SLOTS as f64);
            out.insert(w.name.clone(), Box::new(n));
        }
    }
    out
}

fn learn(v: &View, today: i64) -> Learned {
    let mut out = Learned {
        day: today,
        ..Learned::default()
    };
    let first = v.s.days.keys().next().copied().unwrap_or(today);
    let nets: BTreeMap<i64, Net> = (first..today).map(|d| (d, v.net(d))).collect();
    let always = v.set.always_hours * 60;
    let mut add = |w: Watched| {
        let all = matches!(w, Watched::Always(_));
        let day = |d| nets.get(&d).map_or(UNKNOWN, |n| v.slots(&w, d, n));
        let burn = v.s.set.burn_in_days;
        let Some(h) = Habit::of(first..today, today, day, all, v.zone, burn) else {
            return Judged::Learning;
        };
        let j = match h.learned {
            _ if i64::from(h.usual) > slots_of(always) => Judged::No,
            true => Judged::Yes,
            false => Judged::Learning,
        };
        out.habits.insert(w, (h, j));
        j
    };
    let mut fading = vec![];
    let mut jobs = vec![];
    let keys = v.s.keys();
    // If a source has only one kind of events and that stops, it has stopped
    // itself, and that is told elsewhere.
    let goes_on = |name: &String, k: &Key| {
        keys.iter()
            .any(|o| o != k && matches!(o, Key::Stream(n, _) | Key::Sensor(n) if n == name))
    };
    for k in keys.iter().cloned() {
        match &k {
            Key::Agent(a) => {
                if add(Watched::Always(k.clone())) == Judged::Yes {
                    fading.push((k, Feature::Events));
                } else {
                    add(Watched::Beside(a.clone()));
                }
            }
            Key::Stream(name, _) if !goes_on(name, &k) => {}
            Key::Stream(..) | Key::Sensor(_) => {
                let f = match k {
                    Key::Sensor(_) => Feature::Packets,
                    _ => Feature::Events,
                };
                let judged = add(Watched::Always(k.clone()));
                if judged == Judged::Yes {
                    fading.push((k, f));
                }
            }
            Key::Host(a) => {
                add(Watched::Lookups(*a));
                let q = &v.s.set.quiet;
                if q.enabled && q.announcements {
                    add(Watched::Announcing(*a));
                }
                if q.enabled && q.time {
                    add(Watched::Time(*a));
                }
            }
            // Addresses outside change as their owners like.
            Key::Pair(_, b) if v.s.inside(*b) => jobs.push(k),
            Key::AccountAt(..) => jobs.push(k),
            _ => {}
        }
    }
    let burn = i64::from(v.s.set.burn_in_days);
    for k in jobs {
        let starts = v.times(&k, mark::START, first);
        if starts
            .first()
            .is_none_or(|s| today - day_of_slot(*s) < burn)
        {
            continue;
        }
        let ends = v.times(&k, mark::END, first);
        let sure = |a, b| v.sure(&k, &nets, a, b);
        let spread = slots_of(v.set.job_spread_minutes);
        if let Some(j) = Job::of(&starts, &ends, sure, spread, v.zone) {
            out.jobs.push((k, j));
        }
    }
    for (k, f) in fading {
        let hours = v.s.hours(&k, f);
        let hours = hours.map(|h| h.between(0, today * DAY));
        if let Some(f) = hours.and_then(|h| fade(&h, v.zone, v.s.set.burn_in_days)) {
            out.fading.push((k, f.sum, f.left));
        }
    }
    out.quiet = quiet::learn(v, today);
    out
}

/// After how many quiet slots a silence that began at `start` is too long.
fn too_long(v: &View, h: &Habit, slots: &[At], from: Slot, r: &Run) -> Option<u32> {
    let least = v
        .set
        .least()
        .max(i64::from(v.set.factor) * (i64::from(h.usual) + 1));
    let (mut n, mut expected) = (0, 0.0);
    // By chance the longest gap is many times the average one. If it is not, there
    // is a clock behind it, and the gap alone tells.
    let mut regular = false;
    for s in r.start.max(from)..r.end.unwrap_or(v.end) {
        if slots[(s - from) as usize] == At::Quiet {
            n += 1;
            expected += h.expected(s, v.zone);
            if n == h.usual + 1 {
                regular = expected <= REGULAR;
            }
            if i64::from(n) >= least && (regular || expected >= -v.set.chance.ln()) {
                return Some(n);
            }
        }
    }
    None
}

fn last_seen(slots: &[At], from: Slot) -> Option<i64> {
    let i = slots.iter().rposition(|a| *a == At::Seen)?;
    Some((from + i as i64 + 1) * SLOT)
}

fn silences(v: &View, nets: &BTreeMap<i64, Net>, learned: &Learned, out: &mut Findings) {
    // Everybody whose silence goes on and has lasted for a while.
    let mut open: Vec<(What, Key, Slot)> = vec![];
    let first = out.silences.len();
    for (w, (h, judged)) in &learned.habits {
        if *judged != Judged::Yes {
            continue;
        }
        let (from, mut slots) = v.last_days(nets, w);
        let (what, key) = (w.what(), w.key());
        let mut runs = runs(from, &slots);
        if matches!(
            w,
            Watched::Beside(_) | Watched::Announcing(_) | Watched::Time(_)
        ) {
            // Whoever has the address after a long time may be another machine.
            gone(&mut slots, &runs, from);
            runs = crate::habit::runs(from, &slots);
        }
        if let Some(t) = last_seen(&slots, from) {
            out.seen.insert((what, key.clone()), t);
        }
        for r in &runs {
            if r.start == from || r.end.is_some_and(|e| v.end - e > STILL_NEWS * DAY_SLOTS) {
                continue;
            }
            if r.end.is_none() && i64::from(r.quiet) >= v.set.least() / 2 {
                open.push((what, key.clone(), r.start));
            }
            let Some(least) = too_long(v, h, &slots, from, r) else {
                continue;
            };
            if replaced(v, &key, r.start) {
                continue;
            }
            let addr = match w {
                Watched::Always(Key::Agent(a)) => v.address(a, day_of_slot(v.end)),
                _ => None,
            };
            let active = match w {
                Watched::Always(_) => addr.and_then(|a| active(v, nets, a, r.start, r.end)),
                _ => Some(true),
            };
            out.silences.push(Silence {
                what,
                key: key.clone(),
                since: r.start * SLOT,
                until: r.end.filter(|_| r.seen).map(|e| e * SLOT),
                quiet: i64::from(r.quiet) * SLOT / MINUTE,
                least: i64::from(least) * SLOT / MINUTE,
                active,
                nothing: what != What::Sensor || nothing(v, &key, r.start, r.end),
                with: vec![],
                left: 0,
                to: vec![],
            });
        }
    }
    for s in &mut out.silences[first..] {
        let near = |(what, k, start): &&(What, Key, Slot)| {
            *what == s.what && *k != s.key && (start * SLOT - s.since).abs() <= HOUR
        };
        s.with = open.iter().filter(near).map(|o| o.1.clone()).collect();
    }
}

/// Makes a stretch in which a machine was gone for long the end of a silence.
fn gone(slots: &mut [At], runs: &[Run], from: Slot) {
    for r in runs {
        let (a, b) = (
            (r.start - from) as usize,
            r.end.map_or(slots.len(), |e| (e - from) as usize),
        );
        let (mut aside, mut over) = (0, false);
        for at in &mut slots[a..b] {
            aside = if *at == At::Aside { aside + 1 } else { 0 };
            over |= aside >= GONE;
            if over {
                *at = At::Aside;
            }
        }
    }
}

/// Whether another agent has come to the address of this one since. One that was
/// there before is a neighbour, as behind a router or in a container.
fn replaced(v: &View, k: &Key, start: Slot) -> bool {
    let Key::Agent(a) = k else { return false };
    let Some(addr) = v.address(a, day_of_slot(v.end)) else {
        return false;
    };
    let day = day_of_slot(start);
    let had = |o: &Key, d: i64| v.s.days.get(&d)?.day.records.get(o)?.addr;
    let before = |o: &Key| {
        let mut days = v.s.days.range(..day).filter_map(|(d, _)| had(o, *d));
        if days.any(|x| x.1 == addr) {
            return true;
        }
        // Of a day only the last address is known. If it was seen earlier on that
        // day, and never anywhere else, that was here.
        let new = v.s.days.range(..day).all(|(d, _)| had(o, *d).is_none());
        let r = v.s.days.get(&day).and_then(|s| s.day.records.get(o));
        let early = (0..(start - first_of(day)) as usize)
            .any(|i| r.is_some_and(|r| r.seen_in(mark::THERE, i)));
        new && early && had(o, day).is_some_and(|x| x.1 == addr)
    };
    v.s.days.range(day..).any(|(d, s)| {
        s.day.records.iter().any(|(o, r)| {
            let at = |(ms, _): (u32, IpAddr)| d * DAY + i64::from(ms) * 1000;
            matches!(o, Key::Agent(_))
                && o != k
                && r.addr.is_some_and(|x| x.1 == addr && at(x) >= start * SLOT)
                && !before(o)
        })
    })
}

/// Whether a device was seen on the network in that time. `None` if nobody
/// could have seen it.
fn active(
    v: &View,
    nets: &BTreeMap<i64, Net>,
    a: IpAddr,
    from: Slot,
    to: Option<Slot>,
) -> Option<bool> {
    let k = Key::Host(a);
    // It was never seen before either.
    v.s.days.values().find(|s| s.day.records.contains_key(&k))?;
    let (mut known, to) = (false, to.unwrap_or(v.end));
    for (d, n) in nets.range(day_of_slot(from)..=day_of_slot(to)) {
        let all = v.on_network(&k, mark::TOOK_PART, *d, n);
        for (i, at) in all.iter().enumerate() {
            if (from..to).contains(&(first_of(*d) + i as i64)) {
                known |= *at == At::Quiet;
                if *at == At::Seen {
                    return Some(true);
                }
            }
        }
    }
    known.then_some(false)
}

/// Whether a sensor saw no packet at all.
fn nothing(v: &View, k: &Key, from: Slot, to: Option<Slot>) -> bool {
    let Key::Sensor(name) = k else { return false };
    let to = to.unwrap_or(v.end);
    (day_of_slot(from)..=day_of_slot(to)).all(|d| {
        let all = v.packets(name, d);
        let mut all = all.iter().enumerate();
        all.all(|(i, n)| {
            !(from..to).contains(&(first_of(d) + i as i64)) || n.is_none_or(|n| n == 0.0)
        })
    })
}

/// A sensor that hears nothing any more needs no weeks to be noticed.
fn deaf(v: &View, nets: &BTreeMap<i64, Net>, learned: &Learned, out: &mut Findings) {
    for w in v.s.witnesses() {
        let k = Key::Sensor(w.name.clone());
        let watched = Watched::Always(k.clone());
        if learned
            .habits
            .get(&watched)
            .is_some_and(|h| h.1 == Judged::Yes)
        {
            continue;
        }
        let all = nets.keys().flat_map(|d| v.packets(&w.name, *d));
        let from = nets.first_key_value().map_or(0, |n| first_of(*n.0));
        let all = all.take((v.end - from).max(0) as usize).map(|n| match n {
            None => At::Aside,
            Some(n) if n > 0.0 => At::Seen,
            Some(_) => At::Quiet,
        });
        let slots: Vec<At> = all.collect();
        if let Some(t) = last_seen(&slots, from) {
            out.seen.insert((What::Sensor, k.clone()), t);
        }
        for r in runs(from, &slots) {
            let old = r.end.is_some_and(|e| v.end - e > STILL_NEWS * DAY_SLOTS);
            if r.start == from || old || i64::from(r.quiet) < v.set.least() {
                continue;
            }
            out.silences.push(Silence {
                what: What::Sensor,
                key: k.clone(),
                since: r.start * SLOT,
                until: r.end.filter(|_| r.seen).map(|e| e * SLOT),
                quiet: i64::from(r.quiet) * SLOT / MINUTE,
                least: v.set.least() * SLOT / MINUTE,
                active: None,
                nothing: true,
                with: vec![],
                left: 0,
                to: vec![],
            });
        }
    }
}

fn jobs(v: &View, nets: &BTreeMap<i64, Net>, learned: &Learned, out: &mut Findings) {
    let from = day_of_slot(v.end) - LOOK_BACK;
    let spread = slots_of(v.set.job_spread_minutes);
    let late = slots_of(v.set.job_late_minutes) + spread;
    for (k, j) in &learned.jobs {
        let runs = crate::job::runs(&v.times(k, mark::START, from));
        if let Some(l) = runs.last() {
            out.seen.insert((What::Job, k.clone()), l * SLOT);
        }
        let sure = |a, b| v.sure(k, nets, a, b);
        // The last wait, and the one before if it is not long ago.
        for i in runs.len().saturating_sub(2)..runs.len() {
            let next = runs.get(i + 1).copied();
            let end = next.unwrap_or(v.end);
            let Some(due) = j.due(runs[i], end, late, sure, v.zone) else {
                continue;
            };
            if v.end - due > (STILL_NEWS + 1) * DAY_SLOTS && next.is_some() {
                continue;
            }
            // A machine that is switched off does nothing at night either.
            let (from, to) = (due - HOUR_SLOTS, due + late);
            let there = match k {
                Key::Pair(a, _) => active(v, nets, *a, from, Some(to)) == Some(true),
                Key::AccountAt(_, a) => {
                    let k = Key::Agent(a.clone());
                    let all = v.times(&k, mark::THERE, day_of_slot(from));
                    let addr = v.address(a, day_of_slot(to));
                    all.iter().any(|s| (from..to).contains(s))
                        || addr.and_then(|a| active(v, nets, a, from, Some(to))) == Some(true)
                }
                _ => false,
            };
            if !there {
                continue;
            }
            out.silences.push(Silence {
                what: What::Job,
                key: k.clone(),
                since: due * SLOT,
                until: next.map(|n| n * SLOT),
                quiet: (end - due) * SLOT / MINUTE,
                least: (j.takes + late) * SLOT / MINUTE,
                active: Some(true),
                nothing: true,
                with: vec![],
                left: 0,
                to: vec![],
            });
        }
    }
}
