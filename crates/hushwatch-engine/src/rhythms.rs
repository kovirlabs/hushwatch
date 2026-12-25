//! Devices that ask somebody outside again and again after about the same time
//! (D6), as programs do that wait for orders. Also as programs do that look for
//! updates, so this says that something is regular and new, not that it is bad.
//!
//! **What is looked at together:** the connections of one device with the same TLS
//! fingerprint (JA4), whatever address they go to, and those of one device to one
//! address, protocol and port. So an address that changes hides nothing as long
//! as the program stays the same. The time is when a connection began, or for a
//! fingerprint when its handshake was seen; never when a line was written.
//!
//! **What is reported:** a rhythm to addresses that few devices use, that was not
//! there while the usual was learned, once. Everything else is in the list.
//!
//! **Forged packets.** What nobody answered is kept apart from what was, with room
//! of its own. So somebody who only sends in the name of a device, and gets no
//! answer, cannot make an answered rhythm usual, known or less regular. An address
//! only counts as used by many after whole TCP connections of several devices on
//! several days. **None of this holds against somebody who sends both sides of a
//! connection.** The sensor only listens and cannot tell; tests named `limit_...`
//! show what he can hide.
//!
//! Nothing here acts, and nothing asks it before acting.

mod contact;
mod table;

pub use contact::{Contact, What, contact};
pub use table::{Counts, Found, Key, State};

use crate::config::Config;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::File;
use std::io::{self, ErrorKind, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use table::{DAY, SECOND, Sent, Table, day_of};
use tw_device::{Guests, Who};
use tw_event::Event;
use tw_key::EntityId;
use tw_rules::{Confidence, Detection};

/// A change is on the disk after this long.
const SAVE: Duration = Duration::from_secs(600);
/// Things named in a report about several.
const NAMED: usize = 20;

/// The settings, `[rhythms]` in the engine's configuration.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    /// Off unless switched on: it keeps the times at which devices asked somebody
    /// outside.
    pub enabled: bool,
    /// On so many days with contacts nothing is reported, and what is regular
    /// counts as usual.
    pub learn_days: u32,
    /// Periods that are looked for.
    pub shortest_secs: i64,
    pub longest_secs: i64,
    /// Fewer contacts are never called a rhythm.
    pub least_beats: usize,
    /// How far from chance it must be: 6 is one in a million for each look.
    pub surprise: f64,
    /// An address is no longer rare when so many devices were connected to it,
    /// each on so many days.
    pub common_devices: usize,
    pub common_days: u16,
    /// Networks outside that are not looked at, such as a VPN of your own.
    pub ignore: Vec<IpNet>,
    /// Reports of single rhythms in a day. More are put into one.
    pub reports_per_day: usize,
    /// A rhythm that was not there for so long is new again.
    pub forget_days: u32,
    /// Room: groups of contacts, their times, and addresses outside.
    pub groups: usize,
    pub beats: usize,
    pub destinations: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            enabled: false,
            learn_days: 14,
            shortest_secs: 10,
            longest_secs: 43_200,
            least_beats: 6,
            surprise: 6.0,
            common_devices: 3,
            common_days: 3,
            ignore: vec![],
            reports_per_day: 20,
            forget_days: 90,
            groups: 50_000,
            beats: 400_000,
            destinations: 20_000,
        }
    }
}

impl Settings {
    pub fn check(&self) -> Result<(), String> {
        for (name, n, lo, hi) in [
            ("learn_days", i64::from(self.learn_days), 0, 366),
            ("shortest_secs", self.shortest_secs, 2, 86_400),
            (
                "longest_secs",
                self.longest_secs,
                self.shortest_secs,
                604_800,
            ),
            (
                "least_beats",
                self.least_beats as i64,
                4,
                table::KEPT as i64,
            ),
            ("common_devices", self.common_devices as i64, 2, 100),
            ("common_days", self.common_days.into(), 1, 30),
            ("reports_per_day", self.reports_per_day as i64, 1, 1000),
            ("forget_days", self.forget_days.into(), 1, 3660),
            ("groups", self.groups as i64, 100, 1_000_000),
            ("beats", self.beats as i64, 1000, 10_000_000),
            ("destinations", self.destinations as i64, 100, 1_000_000),
        ] {
            if !(lo..=hi).contains(&n) {
                return Err(format!("{name} must be {lo} to {hi}"));
            }
        }
        if !(3.0..=100.0).contains(&self.surprise) {
            return Err("surprise must be 3 to 100".into());
        }
        Ok(())
    }
}

/// What the rest of the configuration says about whom to look at.
#[derive(Clone, Debug, Default)]
pub struct Site {
    pub internal: Vec<IpNet>,
    /// Sources no rule looks at.
    pub ignore: Vec<IpNet>,
    pub guests: Guests,
}

/// The file. Whoever was named as a guest when it was written is not in it.
#[derive(Default, Serialize, Deserialize)]
struct Stored {
    guests: Guests,
    table: Table,
}

struct Inner {
    table: Table,
    unsaved: Option<Instant>,
    /// The same for what is being written now.
    writing: Option<Instant>,
    hurry: bool,
    save_errors: u64,
}

pub struct Book {
    file: PathBuf,
    set: Settings,
    site: Site,
    inner: Mutex<Inner>,
}

impl Handed {
    /// Rhythms in it, reported alone or together.
    pub fn single(&self) -> usize {
        self.single.len()
    }
}

/// Reports that were handed out, to be called told once they are stored.
#[derive(Debug, Default)]
pub struct Handed {
    pub reports: Vec<Detection>,
    single: Vec<(Key, i64)>,
    sent: Option<Sent>,
    learned: bool,
    full: Option<(i64, u64)>,
}

fn says(p: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", p.display())
}

fn within(nets: &[IpNet], a: IpAddr) -> bool {
    nets.iter().any(|n| n.contains(&a))
}

/// Whether it is the address of one machine.
fn single(a: IpAddr) -> bool {
    !(a.is_unspecified()
        || a.is_multicast()
        || a.is_loopback()
        || matches!(a, IpAddr::V4(x) if x.is_broadcast()))
}

/// A period as people say it.
fn long(secs: f64) -> String {
    match secs {
        s if s < 120.0 => format!("{s:.1} s"),
        s if s < 7200.0 => format!("{:.1} min", s / 60.0),
        s => format!("{:.1} h", s / 3600.0),
    }
}

impl Site {
    pub fn new(cfg: &Config) -> Site {
        Site {
            internal: cfg.rules.internal.clone(),
            ignore: cfg.rules.ignore_sources.clone(),
            guests: Guests::new(&cfg.devices, &cfg.rules.internal),
        }
    }
}

/// The book, if it is switched on. If not, there can still be a file from before,
/// and guests named since then go from it all the same.
pub fn open(cfg: &Config) -> Result<Option<Book>, String> {
    let set = &cfg.rhythms;
    if !set.enabled && !file(&cfg.state).exists() {
        return Ok(None);
    }
    let b = Book::open(&cfg.state, set.clone(), Site::new(cfg), Instant::now())?;
    if set.enabled {
        return Ok(Some(b));
    }
    b.work(Instant::now(), true);
    Ok(None)
}

fn file(state: &Path) -> PathBuf {
    state.join("rhythms.json")
}

/// Reads the file. The second part says whether it can be used.
fn read(p: &Path) -> Result<(Stored, bool), String> {
    let mut s = match std::fs::read(p) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((Stored::default(), true)),
        // Not being allowed to read is no reason to forget everything.
        Err(e) => return Err(says(p, e)),
        Ok(b) => match serde_json::from_slice::<Stored>(&b) {
            Ok(s) => s,
            Err(_) => return Ok((Stored::default(), false)),
        },
    };
    s.table.unpack();
    s.table.count();
    Ok((s, true))
}

impl Book {
    /// Opens `rhythms.json` in `state`.
    pub fn open(state: &Path, set: Settings, site: Site, now: Instant) -> Result<Book, String> {
        std::fs::create_dir_all(state).map_err(|e| says(state, e))?;
        let file = file(state);
        let (mut s, good) = read(&file)?;
        if !good {
            // It may name guests.
            let gone = if site.guests.any() {
                std::fs::remove_file(&file)
            } else {
                std::fs::rename(&file, file.with_extension("bad"))
            };
            gone.map_err(|e| says(&file, e))?;
            eprintln!(
                "hushwatch-engine: cannot understand {}; what is regular is learned anew",
                file.display()
            );
        }
        let mut unsaved = None;
        if !s.guests.covers(&site.guests) {
            // Nobody can tell any more whose contacts these were.
            eprintln!(
                "hushwatch-engine: other guests are named than before; what is regular is learned anew"
            );
            let lines = std::mem::take(&mut s.table.lines);
            s.table = Table::default();
            s.table.lines = lines;
            unsaved = Some(now);
        }
        Ok(Book {
            file,
            set,
            site,
            inner: Mutex::new(Inner {
                table: s.table,
                unsaved,
                writing: None,
                hurry: unsaved.is_some(),
                save_errors: 0,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The number of the last line of this input that was taken in.
    pub fn last_line(&self, input: &str) -> u64 {
        self.lock().table.lines.get(input).copied().unwrap_or(0)
    }

    /// Takes in an event: line number `line.1` of the input `line.0`. `wall` is the
    /// time by this machine's clock.
    pub fn see(&self, line: (&str, u64), e: &Event, wall: i64, now: Instant) {
        let c = contact(e).and_then(|c| self.follow(&c).map(|()| c));
        let mut i = self.lock();
        let t = &mut i.table;
        match t.lines.get_mut(line.0) {
            Some(n) if *n >= line.1 => {
                t.counts.seen_before += 1;
                return;
            }
            Some(n) => *n = line.1,
            None => {
                t.lines.insert(line.0.into(), line.1);
            }
        }
        match c {
            Ok(c) => {
                t.add(&c, &self.set, wall, |max| tw_rules::keep(&e.raw, max));
                i.unsaved.get_or_insert(now);
            }
            Err(why) => *t.counts.not_used.entry(why).or_default() += 1,
        }
    }

    /// Whether this is somebody at home who asks somebody outside.
    fn follow(&self, c: &Contact) -> Result<(), &'static str> {
        let s = &self.site;
        if !single(c.from) || !within(&s.internal, c.from) {
            return Err("from_outside");
        }
        if !single(c.to) || within(&s.internal, c.to) {
            return Err("to_inside");
        }
        if s.guests.who(Some(c.from), c.vlan) != Who::Home || s.guests.maybe(c.to, c.vlan) {
            return Err("guests");
        }
        if within(&s.ignore, c.from) || within(&self.set.ignore, c.to) {
            return Err("ignored");
        }
        Ok(())
    }

    /// What is to be told and was not yet. It is in the file before it is handed
    /// out: after a start the inputs may be read in another order, and the same
    /// would be found at another time. If the disk refuses it, nothing is handed
    /// out until it does not.
    pub fn reports(&self) -> Handed {
        let mut i = self.lock();
        let h = self.untold(&i.table);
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

    fn untold(&self, t: &Table) -> Handed {
        let set = &self.set;
        let mut h = Handed::default();
        let today = day_of(t.latest);
        let mut sent = t.sent.clone();
        if sent.day != today {
            sent = Sent {
                day: today,
                ..Sent::default()
            };
        }
        let mut more = false;
        let of = |g| {
            let g: &table::Group = g;
            g.found.iter().filter(|f| !f.told).map(|f| (&g.key, f))
        };
        let mut new: Vec<(&Key, &Found)> = t.groups.values().flat_map(of).collect();
        // The first ones get the reports of their own, also after a start.
        new.sort_by_key(|(_, f)| f.at);
        for (k, f) in new {
            h.single.push((k.clone(), f.at));
            if sent.alone < set.reports_per_day {
                sent.alone += 1;
                h.reports.push(report(k, f, set));
            } else {
                sent.joined += 1;
                more = true;
                if sent.values.len() < NAMED {
                    sent.values.push(format!("{}: {}", k.from, what(k, f)));
                }
            }
        }
        if more {
            let summary = format!(
                "{} more devices or programs began to ask somebody outside at regular times today; see `hushwatch-engine rhythms`",
                sent.joined
            );
            h.reports.push(about_all(
                "regular_contacts",
                sent.day * DAY,
                summary,
                |d| {
                    d.counted = "regular contacts not reported one by one";
                    d.observed = sent.joined;
                    d.threshold = set.reports_per_day;
                    d.values = sent.values.clone();
                },
            ));
        }
        if !h.single.is_empty() {
            h.sent = Some(sent);
        }
        if let Some(at) = t.learned_at.filter(|_| !t.learned_told) {
            h.learned = true;
            let usual = t.groups.values().flat_map(|g| {
                let all = g.found.iter().filter(|f| f.state == State::Usual);
                all.map(|f| format!("{}: {}", g.key.from, what(&g.key, f)))
            });
            let usual: Vec<String> = usual.collect();
            let summary = format!(
                "What asks somebody outside at regular times is learned: {} count as usual from now on. Go through them with `hushwatch-engine rhythms`, since whoever was there before is among them",
                usual.len()
            );
            h.reports
                .push(about_all("regular_contacts_learned", at, summary, |d| {
                    d.counted = "regular contacts that count as usual";
                    d.observed = usual.len();
                    d.window_secs = i64::from(set.learn_days) * DAY / SECOND;
                    d.values = usual.into_iter().take(NAMED).collect();
                }));
        }
        // Again when it has doubled.
        if let Some(f) = t.full.filter(|f| f.contacts >= (f.told * 2).max(1)) {
            h.full = Some((f.day, f.contacts));
            let summary = format!(
                "{} contacts found no room today, so something regular may go unnoticed. Somebody asks very many addresses, or `groups` and `beats` under [rhythms] are too small",
                f.contacts
            );
            h.reports.push(about_all(
                "regular_contacts_full",
                f.day * DAY,
                summary,
                |d| {
                    d.counted = "contacts without room";
                    d.observed = usize::try_from(f.contacts).unwrap_or(usize::MAX);
                    d.window_secs = DAY / SECOND;
                },
            ));
        }
        h
    }

    /// The reports are in the index.
    pub fn stored(&self, h: Handed, now: Instant) {
        if h.reports.is_empty() {
            return;
        }
        let mut i = self.lock();
        let t = &mut i.table;
        for (k, at) in &h.single {
            let g = t.groups.get_mut(k);
            for f in g.into_iter().flat_map(|g| &mut g.found) {
                if f.at == *at {
                    f.told = true;
                    f.values.clear();
                    f.events.clear();
                }
            }
        }
        if let Some(s) = h.sent {
            t.sent = s;
        }
        t.learned_told |= h.learned;
        if let (Some((day, n)), Some(f)) = (h.full, &mut t.full)
            && f.day == day
        {
            f.told = n;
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

    /// The file as it should be now. To be given to [`Book::save`].
    fn pack(&self, i: &mut Inner) -> serde_json::Result<Vec<u8>> {
        i.table.pack();
        let s = Stored {
            guests: self.site.guests.clone(),
            table: std::mem::take(&mut i.table),
        };
        let b = serde_json::to_vec(&s);
        i.table = s.table;
        i.table.unpack();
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
            eprintln!("hushwatch-engine: cannot save what is regular: {e}");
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
        let t = &i.table;
        let (groups, beats, destinations) = t.sizes();
        let of = |s: State| {
            let all = t.groups.values().flat_map(|g| &g.found);
            all.filter(|f| f.state == s).count()
        };
        json!({
            "learning": t.learning(&self.set),
            "days": t.days,
            "groups": groups,
            "beats": beats,
            "destinations": destinations,
            "usual": of(State::Usual),
            "new": of(State::New),
            "common": of(State::Common),
            "same": of(State::Same),
            "save_errors": i.save_errors,
            "events": t.counts,
        })
    }

    /// Everything that was found, by device.
    pub fn found(&self) -> Vec<(Key, Found)> {
        all(&self.lock().table)
    }
}

fn all(t: &Table) -> Vec<(Key, Found)> {
    let of = |g: &table::Group| -> Vec<_> {
        let k = g.key.clone();
        g.found.iter().map(|f| (k.clone(), f.clone())).collect()
    };
    t.groups.values().flat_map(of).collect()
}

/// A rhythm in a few words.
fn what(k: &Key, f: &Found) -> String {
    let to = match (&k.what, f.addresses) {
        (What::Address(..), _) => String::new(),
        (_, 1) => ", one address".into(),
        (_, n) => format!(", {n} addresses"),
    };
    let how = match f.by_gaps {
        true => format!("gaps within {:.0} %", f.spread * 100.0),
        false => format!("off a grid by {:.0} % as a rule", f.spread * 100.0),
    };
    let not = if k.answered { "" } else { ", not all answered" };
    format!("{}{to}, every {}, {how}{not}", k.what, long(f.period))
}

fn report(k: &Key, f: &Found, set: &Settings) -> Detection {
    let forged = match k.answered {
        true => "",
        false => " Some of it was not answered, so the sender may be forged.",
    };
    Detection {
        rule: "regular_contact",
        // Most of these are programs that look for updates.
        confidence: Confidence::Low,
        entity: EntityId::address(k.from).to_string(),
        ts_micros: f.at,
        summary: format!(
            "{} has begun to ask somebody outside at regular times: {}. {} contacts; that chance does this has a probability below 1 in 10^{:.0}. Updates, time servers and push services do the same.{forged}",
            k.from,
            what(k, f),
            f.beats,
            f.surprise.floor(),
        ),
        counted: "contacts looked at",
        observed: f.beats,
        threshold: set.least_beats,
        window_secs: (f.last - f.first) / SECOND,
        weight: vec![],
        values: f.values.clone(),
        evidence: f.events.iter().map(|e| tw_rules::shown(e)).collect(),
    }
}

fn about_all(
    rule: &'static str,
    ts_micros: i64,
    summary: String,
    more: impl FnOnce(&mut Detection),
) -> Detection {
    let mut d = Detection {
        rule,
        confidence: Confidence::Low,
        entity: "network".into(),
        ts_micros,
        summary,
        counted: "",
        observed: 0,
        threshold: 0,
        window_secs: DAY / SECOND,
        weight: vec![],
        values: vec![],
        evidence: vec![],
    };
    more(&mut d);
    d
}

/// The list for people, from the file, also while an engine runs. `only` is a
/// part of a line.
pub fn list(cfg: &Config, only: &str) -> Result<String, String> {
    let p = file(&cfg.state);
    if !p.exists() {
        return Err("nothing is recorded; [rhythms] enabled switches it on".into());
    }
    let (s, good) = read(&p)?;
    if !good {
        return Err(says(&p, "cannot be understood"));
    }
    let t = &s.table;
    let mut out = match t.learning(&cfg.rhythms) {
        true => format!(
            "learning: day {} of {}, nothing is reported\n",
            t.days, cfg.rhythms.learn_days
        ),
        false => String::new(),
    };
    for (k, f) in all(t) {
        let state = match f.state {
            State::Usual => "usual ",
            State::New => "new   ",
            State::Common => "common",
            State::Same => "same  ",
        };
        let day = |t| {
            let t = jiff::Timestamp::from_microsecond(t).unwrap_or_default();
            t.strftime("%Y-%m-%d %H:%M").to_string()
        };
        let (from, to) = (day(f.at), day(f.latest));
        let l = format!("{state} {}: {}; {from} to {to}\n", k.from, what(&k, &f));
        if l.contains(only) {
            out += &l;
        }
    }
    Ok(out)
}
