//! What was missed and has to be told, and what has been told.
//!
//! As with the record of devices: a report is written into the file in one step
//! with the note that it was found, only then handed out, and taken for told only
//! when the index has it. A silence has the same name whenever it is found, so
//! even without the file nothing would be stored twice.

use crate::absence::{Findings, Judged, Learned, Settings, Silence, What, look};
use crate::book::{Book, date, read as read_files};
use crate::follow::Follow;
use crate::key::Key;
use crate::slow::{self, Found, Look, Pairs, Sent, Upload, Uploads, uploads};
use crate::{DAY, HOUR, MINUTE, Site};
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, ErrorKind, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tw_rules::{Confidence, Detection};

const FILE: &str = "absence.json";
/// How often everything is looked at.
const EVERY: Duration = Duration::from_secs(60);
/// Notes of what was found that are kept, the latest. They are needed for as long
/// as a silence can be found again.
const NOTES: usize = 2000;
/// Reports that wait to be stored. More are only counted.
const WAITING: usize = 500;
/// Named in one report.
pub(crate) const ITEMS: usize = 20;
/// So many at once are one report.
pub(crate) const TOGETHER: usize = 3;
/// Addresses named with one device.
const SHOWN: usize = 5;
const VERSION: u8 = 1;
/// Days without a sign of it after which the same upload is news again.
const NEWS_AGAIN: i64 = 30;
const MAX_FILE: u64 = 64 << 20;

/// A silence that was found.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Note {
    what: What,
    key: Key,
    since: i64,
    /// It was told by itself, and not with others or not at all.
    alone: bool,
    /// Of an upload: what was told. Older notes do not have it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sent: Option<Sent>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Report {
    what: What,
    entity: String,
    ts: i64,
    confidence: u8,
    summary: String,
    observed: usize,
    threshold: usize,
    /// All that are named in it.
    about: Vec<Key>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct State {
    version: u8,
    notes: Vec<Note>,
    reports: Vec<Report>,
    /// Silences found but only counted, because there were too many.
    not_told: u64,
    /// Who was left out when this was written.
    follow: Follow,
}

/// Reports handed out, for [`Watcher::stored`].
pub struct Handed {
    pub reports: Vec<Detection>,
    which: Vec<(What, String, i64)>,
}

struct Inner {
    state: State,
    /// `state` is not in the file yet.
    changed: bool,
    looked: Option<Instant>,
    learned: Learned,
    /// What was found in the whole days before that day.
    uploads: Option<(i64, Uploads)>,
    /// Why nothing can be said now.
    waits: Option<&'static str>,
    /// Since when that is so, without a look in between.
    since: Option<Instant>,
    checked: Option<i64>,
    fading: usize,
    open: BTreeMap<&'static str, usize>,
    write_errors: u64,
    bad_files: u64,
}

pub struct Watcher {
    path: PathBuf,
    set: Settings,
    slow: slow::Settings,
    zone: TimeZone,
    /// The rules about devices that do not take part are switched on.
    quiet: bool,
    inner: Mutex<Inner>,
}

pub(crate) fn write_whole(p: &Path, bytes: &[u8]) -> io::Result<()> {
    let new = p.with_extension("new");
    let mut f = File::create(&new)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(new, p)?;
    // So that the name lasts too. Not every system can do it.
    if let Some(Ok(d)) = p.parent().map(File::open) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn read(p: &Path) -> Result<Option<State>, String> {
    let says = |e: io::Error| format!("{}: {e}", p.display());
    let b = match std::fs::metadata(p) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Some(State::default())),
        Err(e) => return Err(says(e)),
        Ok(m) if m.len() > MAX_FILE => return Ok(None),
        Ok(_) => std::fs::read(p).map_err(says)?,
    };
    let s = serde_json::from_slice::<State>(&b).ok();
    Ok(s.filter(|s| s.version == VERSION))
}

/// Whom a report is about, as `tw-key` writes entities.
pub(crate) fn entity(k: &Key) -> String {
    match k {
        Key::Agent(a) => format!("host:{a}"),
        Key::Host(a) => format!("addr:{a}"),
        Key::Sensor(s) | Key::Stream(s, _) => format!("source:{s}"),
        Key::Account(a) => format!("account:{a}"),
        k => format!("job:{}", plain(k)),
    }
}

/// A name without its kind.
pub(crate) fn plain(k: &Key) -> String {
    let s = k.to_string();
    s.split_once(' ').map_or(s.clone(), |x| x.1.into())
}

pub(crate) fn list(all: &[Key]) -> String {
    let names: Vec<String> = all.iter().take(ITEMS).map(plain).collect();
    let more = all.len().saturating_sub(ITEMS);
    let more = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    names.join(", ") + &more
}

fn span(minutes: i64) -> String {
    match minutes {
        m if m < 180 => format!("{m} minutes"),
        m => format!("{} hours", m / 60),
    }
}

/// The report about one silence.
fn one(s: &Silence) -> Report {
    let name = plain(&s.key);
    let since = date(s.since);
    let (quiet, least) = (span(s.quiet), span(s.least));
    let over = match s.until {
        Some(t) => format!(" It was back at {}.", date(t)),
        None => String::new(),
    };
    let (sure, text) = match (s.what, &s.key) {
        (What::Agent, _) => match s.active {
            Some(true) => (
                2,
                format!(
                    "Agent {name} has sent nothing since {since}, while its machine went on making connections; for it, {least} are too long. The agent may have been stopped.{over}"
                ),
            ),
            Some(false) => (
                1,
                format!(
                    "Agent {name}, which is always there, has sent nothing since {since}, and its machine was not seen on the network either. It may be switched off.{over}"
                ),
            ),
            None => (
                1,
                format!(
                    "Agent {name}, which is always there, has sent nothing since {since}; for it, {least} are too long. Whether its machine still runs is not known.{over}"
                ),
            ),
        },
        (What::Lookups, _) => (
            1,
            format!(
                "{name} has had no answer from a DNS server since {since}, although it made connections in {quiet} of that time; for it, {least} are too long. Its lookups may be blocked, or go another way that is not seen.{over}"
            ),
        ),
        (What::Sensor, _) if s.nothing => (
            2,
            format!(
                "The sensor {name} runs, but has not seen a single packet since {since}. The mirror port or its cable may be gone. Nothing can be said about the devices behind it.{over}"
            ),
        ),
        (What::Sensor, _) => (
            1,
            format!(
                "The sensor {name} runs, but has seen far fewer packets than usual since {since}. The mirror port may be gone or changed. Nothing is said about the devices behind it meanwhile.{over}"
            ),
        ),
        (What::Stream, _) => {
            let mut all = vec![s.key.clone()];
            all.extend(s.with.iter().cloned());
            let kinds: Vec<String> = all
                .iter()
                .filter_map(|k| match k {
                    Key::Stream(_, kind) => Some(kind.clone()),
                    _ => None,
                })
                .collect();
            let source = match &s.key {
                Key::Stream(n, _) => n.clone(),
                _ => name.clone(),
            };
            (
                1,
                format!(
                    "The source {source} goes on, but has written no events of the kind {} since {since}; {least} are too long. A log or a part of the tool may have stopped.{over}",
                    kinds.join(", ")
                ),
            )
        }
        (What::Job, _) => (
            1,
            format!(
                "A job that runs at set times did not: {name} was due at {since}, and its machine was there.{}",
                match s.until {
                    Some(t) => format!(" It ran at {}.", date(t)),
                    None => String::new(),
                }
            ),
        ),
        (What::Fading, _) => (
            0,
            format!(
                "{} has become less and less for weeks and is at {} percent of what it was.",
                s.key, s.left
            ),
        ),
        (What::Unnamed, _) if s.nothing => (
            0,
            format!(
                "{name} connects to addresses outside, and has done so since {since} at the latest, but next to none of them was in the answer to a lookup or asked for by name: {}. The sensor never saw a DNS server answer it. The addresses may be built into it, or its lookups are encrypted or go another way that the sensor does not see.",
                slots_to(&s.to)
            ),
        ),
        (What::Unnamed, _) => (
            1,
            format!(
                "{name} connected to addresses outside that no lookup of the days before explains, on {since} in {} stretches of five minutes; for it, {} are too many: {}. Programs with addresses built in do this. So do file sharing, a VPN over TCP, an address that was remembered for long, and lookups that the sensor does not see.",
                s.quiet,
                s.least,
                slots_to(&s.to)
            ),
        ),
        (What::Announcing, _) => (
            0,
            format!(
                "{name} used to announce itself on the network (mDNS, SSDP), but has not since {since}, although it made connections in {quiet} of that time and others go on; for it, {least} are too long. An update or a setting may have ended it, or another device has its address now.{over}"
            ),
        ),
        (What::Time, _) => (
            0,
            format!(
                "{name} has had no answer from a time server (NTP) since {since}, although it made connections in {quiet} of that time; for it, {least} are too long. Its requests may be blocked, or it sets its clock another way now.{over}"
            ),
        ),
        (What::TimeServer, _) => (
            0,
            format!(
                "{name} sets its clock by a time server that it was not seen to use before, and that no lookup explains, on {since}: {}. The router may hand out another one, or somebody changed the setting.",
                slots_to(&s.to)
            ),
        ),
        (What::Input | What::Upload | What::UploadLoosely, _) => (2, name.clone()),
    };
    Report {
        what: s.what,
        entity: entity(&s.key),
        ts: s.since,
        confidence: sure,
        summary: text,
        observed: s.quiet.max(0) as usize,
        threshold: s.least.max(0) as usize,
        about: match s.what {
            What::Stream => std::iter::once(&s.key).chain(&s.with).cloned().collect(),
            _ => {
                let mut all = vec![s.key.clone()];
                if let Key::Host(a) = s.key {
                    let to = s.to.iter().take(ITEMS - 1);
                    all.extend(to.map(|(b, _)| Key::Pair(a, *b)));
                }
                all
            }
        },
    }
}

/// Addresses, each with its slots.
fn slots_to(to: &[(IpAddr, u32)]) -> String {
    let some = to.iter().take(SHOWN);
    let some: Vec<String> = some.map(|(a, n)| format!("{a} ({n})")).collect();
    let more = to.len().saturating_sub(SHOWN);
    let more = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    some.join(", ") + &more
}

fn mb(n: f64) -> String {
    if n < 10.0 {
        format!("{n:.1} MB")
    } else {
        format!("{n:.0} MB")
    }
}

fn rule_of(u: &Upload) -> What {
    if u.loosely {
        What::UploadLoosely
    } else {
        What::Upload
    }
}

fn found(f: &Found) -> String {
    let since = date(f.since * DAY);
    let (usual, now) = (f.usual, mb(f.now));
    if let (Some(before), Some(sent)) = (f.before, f.sent) {
        let to = match f.look {
            Look::Address(to) => format!("to {to}"),
            _ => "in all".into(),
        };
        let (now, before) = (mb(sent.told), mb(before));
        return format!("by now about {now} a day {to}, where {before} were reported before");
    }
    match f.look {
        Look::Address(to) if usual < 0.05 => {
            format!("about {now} a day to {to}, which got next to nothing before {since}")
        }
        Look::Address(to) => format!(
            "about {now} a day to {to} since {since}, where {} were usual",
            mb(usual)
        ),
        Look::Hours => format!(
            "something in many hours that used to be empty, since about {since} ({:.0} percent of the hours have moved up, {usual:.0} are too many{})",
            f.now,
            f.sent.map_or(String::new(), |s| format!(
                "; in all up to {} on a day",
                mb(s.told)
            ))
        ),
        Look::Days => format!(
            "about {now} a day since {since}, where on three of four days there was no more than {}",
            mb(usual)
        ),
    }
}

/// Whom a finding is about: the device, or the pair.
fn whom(host: IpAddr, f: &Found) -> Key {
    match f.look {
        Look::Address(to) => Key::Pair(host, to),
        _ => Key::Host(host),
    }
}

/// The report about what a device sends. `day` is that on which it was found.
fn upload(u: &Upload, day: i64) -> Report {
    let all: Vec<String> = u.found.iter().take(ITEMS).map(found).collect();
    let more = u.found.len().saturating_sub(ITEMS);
    let more = if more > 0 {
        format!("; and {more} more")
    } else {
        String::new()
    };
    let since = u.found.iter().map(|f| f.since).min().unwrap_or(day);
    let mut about = vec![Key::Host(u.host)];
    about.extend(u.found.iter().map(|f| whom(u.host, f)));
    about.dedup();
    Report {
        what: rule_of(u),
        entity: entity(&about[0]),
        ts: day * DAY,
        // A new program for backups looks the same.
        confidence: u8::from(!u.loosely),
        summary: format!(
            "{} sends more to the outside{} than before, day after day: {}{more}. A new backup or camera does the same.",
            u.host,
            if u.loosely { " over UDP" } else { "" },
            all.join("; ")
        ),
        observed: (day - since).max(0) as usize,
        threshold: 0,
        about,
    }
}

/// One report for what was found of many devices on one day.
fn many_uploads(all: &[Upload], day: i64) -> Report {
    let text = |u: &Upload| format!("{}: {}", u.host, found(&u.found[0]));
    let some: Vec<String> = all.iter().take(ITEMS).map(text).collect();
    let more: Vec<String> = (all.iter().skip(ITEMS))
        .map(|u| u.host.to_string())
        .collect();
    let more = if more.is_empty() {
        String::new()
    } else {
        format!(" And {}.", more.join(", "))
    };
    let mut about: Vec<Key> = all.iter().map(|u| Key::Host(u.host)).collect();
    let pairs = all
        .iter()
        .flat_map(|u| u.found.iter().map(|f| whom(u.host, f)));
    about.extend(pairs.filter(|k| matches!(k, Key::Pair(..))));
    let what = rule_of(&all[0]);
    Report {
        what,
        entity: format!("many:{}", what.rule()),
        ts: day * DAY,
        confidence: u8::from(what == What::Upload),
        summary: format!(
            "{} devices send more to the outside than before, day after day, found on the same day. {}.{more}",
            all.len(),
            some.join(". ")
        ),
        observed: all.len(),
        threshold: TOGETHER,
        about,
    }
}

/// One report for many.
fn many(s: &Silence, all: Vec<Key>, minutes: (i64, i64)) -> Report {
    let n = all.len();
    let since = date(s.since);
    let what = match s.what {
        What::Agent => "agents have fallen silent",
        What::Lookups => "devices get no answer from a DNS server",
        What::Job => "jobs did not run",
        What::Fading => "sources have become less and less",
        What::Unnamed => "devices connect to addresses outside that no lookup explains",
        What::Announcing => "devices no longer announce themselves (mDNS, SSDP)",
        What::Time => "devices get no answer from a time server",
        What::TimeServer => "devices use a time server that is new to them",
        _ => "things have fallen silent",
    };
    Report {
        what: s.what,
        entity: format!("many:{}", s.what.rule()),
        ts: s.since,
        confidence: match s.what {
            What::Unnamed | What::Announcing | What::Time | What::TimeServer => 0,
            _ => 1,
        },
        summary: format!(
            "{n} {what} at about the same time, from {since} on: {}. What they have in common is more likely the cause than each of them.",
            list(&all)
        ),
        observed: minutes.0.max(0) as usize,
        threshold: minutes.1.max(0) as usize,
        about: all,
    }
}

impl Report {
    fn name(&self) -> (What, String, i64) {
        (self.what, self.entity.clone(), self.ts)
    }

    fn detection(&self) -> Detection {
        Detection {
            rule: self.what.rule(),
            confidence: match self.confidence {
                0 => Confidence::Low,
                1 => Confidence::Medium,
                _ => Confidence::High,
            },
            entity: self.entity.clone(),
            ts_micros: self.ts,
            summary: self.summary.clone(),
            counted: match self.what {
                What::Upload | What::UploadLoosely if self.entity.starts_with("many:") => "devices",
                What::Upload | What::UploadLoosely => "days since it began",
                What::Unnamed => "five-minute stretches with such connections",
                What::TimeServer => "five-minute stretches with an answer",
                _ => "minutes without a sign",
            },
            observed: self.observed,
            threshold: self.threshold,
            window_secs: 0,
            weight: vec![],
            values: self.about.iter().take(ITEMS).map(Key::to_string).collect(),
            evidence: vec![],
        }
    }
}

impl State {
    /// Whether this silence, or the one it goes on from, was found before.
    fn found(&self, s: &Silence, f: &Findings, set: &Settings) -> bool {
        let again = i64::from(set.again_hours) * HOUR;
        self.notes.iter().any(|n| {
            if n.what != s.what || !same(&n.key, &s.key) {
                return false;
            }
            let back = match s.what {
                What::Fading => {
                    let sum = f.fading.iter().find(|x| x.0 == s.key).map_or(0.0, |x| x.1);
                    sum < f64::from(set.fading_days) / 2.0
                }
                _ => f
                    .seen
                    .get(&(n.what, n.key.clone()))
                    .is_some_and(|t| *t > n.since),
            };
            s.since <= n.since || !back || s.since < n.since + again
        })
    }

    fn take(&mut self, f: &Findings, set: &Settings) -> bool {
        // Fading ones that have recovered can be found again.
        let before = self.notes.len();
        self.notes.retain(|n| {
            let sum = f.fading.iter().find(|x| x.0 == n.key).map(|x| x.1);
            n.what != What::Fading || sum.is_none_or(|s| s >= f64::from(set.fading_days) / 2.0)
        });
        let mut changed = self.notes.len() < before;
        let mut new: Vec<&Silence> = vec![];
        for s in &f.silences {
            if !self.found(s, f, set)
                && !new.iter().any(|n| n.what == s.what && same(&n.key, &s.key))
            {
                new.push(s);
            }
        }
        for what in What::ALL {
            let mut all: Vec<&Silence> = new.iter().filter(|s| s.what == what).copied().collect();
            all.sort_by(|a, b| (a.since, &a.key).cmp(&(b.since, &b.key)));
            let Some(first) = all.first() else { continue };
            changed = true;
            let own = matches!(what, What::Stream | What::Sensor | What::Input);
            let mut keys: Vec<Key> = all.iter().map(|s| s.key.clone()).collect();
            for k in all.iter().flat_map(|s| &s.with) {
                let known = || self.notes.iter().any(|n| n.what == what && n.key == *k);
                if !keys.contains(k) && !known() {
                    keys.push(k.clone());
                }
            }
            let day = first.since - i64::from(set.again_hours) * HOUR;
            let lately = |alone: bool| {
                let all = self
                    .notes
                    .iter()
                    .filter(|n| n.what == what && n.since >= day);
                all.filter(|n| n.alone == alone).count()
            };
            let (single, grouped) = (lately(true), lately(false));
            // Many fell silent within the last day and still are: it is taken for
            // the same cause, and only counted.
            let still = self.notes.iter().filter(|n| n.what == what && !n.alone);
            let still = still.filter(|n| n.since >= day);
            let still = still.filter(|n| {
                let seen = f.seen.get(&(what, n.key.clone()));
                seen.is_none_or(|t| *t <= n.since)
            });
            if !own && still.count() >= TOGETHER {
                self.not_told += all.len() as u64;
                for s in all {
                    let (key, since) = (s.key.clone(), s.since);
                    self.notes.push(Note {
                        what,
                        key,
                        since,
                        alone: false,
                        sent: None,
                    });
                }
                continue;
            }
            let together = !own && (keys.len() >= TOGETHER || single + all.len() > set.at_once);
            if together {
                let minutes = (first.quiet, first.least);
                if grouped == 0 || keys.len() >= TOGETHER {
                    self.push(many(first, keys.clone(), minutes));
                } else {
                    self.not_told += all.len() as u64;
                }
                for k in keys {
                    let s = all
                        .iter()
                        .find(|s| s.key == k)
                        .map_or(first.since, |s| s.since);
                    self.notes.push(Note {
                        what,
                        key: k,
                        since: s,
                        alone: false,
                        sent: None,
                    });
                }
            } else {
                for s in all {
                    self.push(one(s));
                    let (key, since) = (s.key.clone(), s.since);
                    self.notes.push(Note {
                        what,
                        key,
                        since,
                        alone: true,
                        sent: None,
                    });
                }
            }
        }
        if self.notes.len() > NOTES {
            self.notes.sort_by_key(|n| n.since);
            self.notes.drain(..self.notes.len() - NOTES);
        }
        changed
    }

    /// Pairs whose uploads have been reported, over TCP and over UDP.
    fn known(&self) -> [Pairs; 2] {
        [What::Upload, What::UploadLoosely].map(|what| {
            let all = self.notes.iter().filter(|n| n.what == what);
            all.filter_map(|n| match n.key {
                Key::Pair(a, b) => Some((a, b)),
                _ => None,
            })
            .collect()
        })
    }

    /// Takes in what is sent more. As long as it goes on it is no news, and the
    /// note of it stays young, unless it has grown well beyond what was told.
    fn take_uploads(&mut self, all: &[Upload], day: i64, least_mb: f64) -> bool {
        let is = |w: What| matches!(w, What::Upload | What::UploadLoosely);
        let old = (day - NEWS_AGAIN) * DAY;
        let before = self.notes.len();
        self.notes.retain(|n| !is(n.what) || n.since > old);
        let mut changed = self.notes.len() < before;
        for what in [What::Upload, What::UploadLoosely] {
            let mut new = vec![];
            for u in all.iter().filter(|u| rule_of(u) == what) {
                let mut u = u.clone();
                u.found.retain_mut(|f| {
                    let key = whom(u.host, f);
                    let mut notes = self.notes.iter_mut();
                    let Some(n) = notes.find(|n| n.what == what && n.key == key) else {
                        return true;
                    };
                    changed |= n.since < day * DAY;
                    n.since = n.since.max(day * DAY);
                    let (Some(told), Some(now)) = (n.sent, f.sent) else {
                        // A note of an older version: what is sent now counts as told.
                        changed |= n.sent != n.sent.or(f.sent);
                        n.sent = n.sent.or(f.sent);
                        return false;
                    };
                    // How much is no matter for the hours.
                    if f.look == Look::Hours || !told.outgrown(&now, least_mb) {
                        return false;
                    }
                    f.before = Some(told.told);
                    let usual = told.usual;
                    n.sent = Some(Sent { usual, ..now });
                    true
                });
                if !u.found.is_empty() {
                    new.push(u);
                }
            }
            for u in &new {
                let first = u.found.iter().rev().filter(|f| f.before.is_none());
                // For the device itself the days come before the hours.
                let keys: BTreeMap<Key, Option<Sent>> =
                    first.map(|f| (whom(u.host, f), f.sent)).collect();
                self.notes.extend(keys.into_iter().map(|(key, sent)| Note {
                    what,
                    key,
                    since: day * DAY,
                    alone: true,
                    sent,
                }));
                changed = true;
            }
            if new.len() < TOGETHER {
                new.iter().for_each(|u| self.push(upload(u, day)));
            } else {
                self.push(many_uploads(&new, day));
            }
        }
        changed
    }

    fn push(&mut self, r: Report) {
        if self.reports.len() >= WAITING {
            self.not_told += 1;
        } else {
            self.reports.push(r);
        }
    }
}

/// Whether two are one story. The kinds of events of a source are.
fn same(a: &Key, b: &Key) -> bool {
    match (a, b) {
        (Key::Stream(a, _), Key::Stream(b, _)) => a == b,
        _ => a == b,
    }
}

impl Watcher {
    /// Reads what was told. Whoever is a guest by now goes from it.
    pub fn open(
        state: &Path,
        set: Settings,
        slow: slow::Settings,
        book: &Book,
    ) -> Result<Watcher, String> {
        let path = state.join(FILE);
        let _ = std::fs::remove_file(path.with_extension("new"));
        let (mut s, mut bad) = (read(&path)?, 0);
        let store = book.store();
        if s.is_none() {
            bad = 1;
            // It may name guests.
            let r = if store.follow.any() {
                std::fs::remove_file(&path)
            } else {
                std::fs::rename(&path, path.with_extension("bad"))
            };
            r.map_err(|e| format!("{}: {e}", path.display()))?;
            eprintln!(
                "hushwatch-engine: cannot understand {}, beginning anew; a silence that was told can be told again",
                path.display()
            );
        }
        let mut s = s.take().unwrap_or_default();
        let covered = s.follow.covers(&store.follow);
        let stays = |k: &Key| match k {
            _ if covered => true,
            Key::Host(a) => store.follow.home(*a, None),
            // It does not tell from which addresses it came.
            Key::Account(_) | Key::AccountAt(..) => false,
            Key::Pair(a, b) => store.follow.home(*a, None) && store.follow.other(*b, None),
            _ => true,
        };
        let n = (s.notes.len(), s.reports.len());
        s.notes.retain(|n| stays(&n.key));
        s.reports.retain(|r| r.about.iter().all(stays));
        let changed = n != (s.notes.len(), s.reports.len());
        s.follow = store.follow.clone();
        s.version = VERSION;
        let zone = store.set.zone()?;
        let quiet = store.set.quiet.enabled;
        drop(store);
        Ok(Watcher {
            path,
            set,
            slow,
            zone,
            quiet,
            inner: Mutex::new(Inner {
                state: s,
                changed,
                looked: None,
                learned: Learned::default(),
                uploads: None,
                waits: None,
                since: None,
                checked: None,
                fading: 0,
                open: BTreeMap::new(),
                write_errors: 0,
                bad_files: bad,
            }),
        })
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Looks for silences, when it is time. `waits` says why this cannot be done
    /// now, such as that lines are still to be read: what they say is not known.
    pub fn look(&self, book: &Book, waits: Option<&'static str>, wall: i64, now: Instant) {
        let mut i = self.inner();
        let i = &mut *i;
        i.waits = waits;
        if waits.is_some() {
            let since = *i.since.get_or_insert(now);
            let long = Duration::from_secs(u64::from(self.set.gap_minutes) * 60);
            // Whoever cannot look for so long must say so.
            if now.saturating_duration_since(since) >= long {
                i.since = Some(now);
                let text = "Whether anything has fallen silent could not be looked at for too long: there are always more lines to read than are read.";
                self.note(i, "engine", text, wall);
            }
            return;
        }
        i.since = None;
        if i.looked
            .is_some_and(|t| now.saturating_duration_since(t) < EVERY)
        {
            return;
        }
        i.looked = Some(now);
        if self.slow.enabled {
            let s = book.store();
            if let Some(day) = day(&s, self.set.settle_minutes, wall)
                && i.uploads.as_ref().is_none_or(|u| u.0 != day)
            {
                let u = uploads(&s, &self.slow, day, &i.state.known());
                i.changed |= i.state.take_uploads(&u.found, day, self.slow.least_mb);
                i.uploads = Some((day, u));
            }
        }
        if !self.set.enabled {
            i.checked = Some(wall);
            return;
        }
        let f = look(&book.store(), &self.set, &self.zone, &mut i.learned, wall);
        i.checked = Some(wall);
        i.fading = f.fading.len();
        i.open.clear();
        for s in f.silences.iter().filter(|s| s.until.is_none()) {
            *i.open.entry(s.what.rule()).or_default() += 1;
        }
        i.changed |= i.state.take(&f, &self.set);
    }

    fn note(&self, i: &mut Inner, name: &str, text: &str, wall: i64) {
        if !self.set.enabled {
            return;
        }
        let key = Key::Sensor(name.into());
        let last = i
            .state
            .notes
            .iter()
            .rfind(|n| n.what == What::Input && n.key == key);
        let again = i64::from(self.set.again_hours) * HOUR;
        if last.is_some_and(|n| wall < n.since + again && wall >= n.since) {
            return;
        }
        let since = wall.div_euclid(MINUTE) * MINUTE;
        i.state.notes.push(Note {
            what: What::Input,
            key: key.clone(),
            since,
            alone: true,
            sent: None,
        });
        i.state.push(Report {
            what: What::Input,
            entity: if name == "engine" {
                "engine:absence".into()
            } else {
                entity(&key)
            },
            ts: since,
            confidence: 2,
            summary: text.into(),
            observed: 0,
            threshold: 0,
            about: vec![],
        });
        i.changed = true;
    }

    /// Tells that lines of a source come, but for `minutes` none was of any use.
    pub fn unusable(&self, source: &str, lines: u64, minutes: u64, why: &str, wall: i64) {
        let text = format!(
            "The source {source} goes on writing, but none of its last {lines} lines, in {minutes} minutes, could be used: {why}. Whatever it sees is missed."
        );
        self.note(&mut self.inner(), source, &text, wall);
    }

    /// Minutes after which a source without a useful line is reported.
    pub fn patience(&self) -> Duration {
        Duration::from_secs(u64::from(self.set.useless_minutes) * 60)
    }

    /// Writes what is new. Returns whether everything is in the file.
    pub fn save(&self) -> bool {
        self.write(&mut self.inner())
    }

    fn write(&self, i: &mut Inner) -> bool {
        if i.changed {
            // Nothing in it can fail to be written as JSON.
            let b = serde_json::to_vec(&i.state).unwrap_or_default();
            if let Err(e) = write_whole(&self.path, &b) {
                if i.write_errors == 0 {
                    eprintln!(
                        "hushwatch-engine: cannot write {}: {e}",
                        self.path.display()
                    );
                }
                i.write_errors += 1;
                return false;
            }
            i.changed = false;
        }
        true
    }

    /// Writes what is new, and hands out what is not stored yet. Nothing that is
    /// not in the file is handed out.
    pub fn reports(&self) -> Handed {
        let mut i = self.inner();
        let all = if self.write(&mut i) {
            &i.state.reports[..]
        } else {
            &[]
        };
        Handed {
            reports: all.iter().map(Report::detection).collect(),
            which: all.iter().map(Report::name).collect(),
        }
    }

    /// The index has these.
    pub fn stored(&self, h: &Handed) {
        if h.which.is_empty() {
            return;
        }
        let mut i = self.inner();
        i.state.reports.retain(|r| !h.which.contains(&r.name()));
        i.changed = true;
    }

    /// Numbers only: it is stored in the index.
    pub fn status(&self) -> Value {
        let i = self.inner();
        let mut kinds: BTreeMap<&str, [usize; 3]> = BTreeMap::new();
        for (w, (_, j)) in &i.learned.habits {
            let n = kinds.entry(w.what().rule()).or_default();
            n[match j {
                Judged::Yes => 0,
                Judged::Learning => 1,
                Judged::No => 2,
            }] += 1;
        }
        let kinds: BTreeMap<_, _> = kinds
            .into_iter()
            .map(|(k, n)| {
                (
                    k,
                    json!({"judged": n[0], "learning": n[1], "not_always_there": n[2]}),
                )
            })
            .collect();
        json!({
            "looked_at": i.checked.map(date),
            "waits_for": i.waits,
            "watched": kinds,
            "without_lookup": self.quiet.then(|| {
                let all = || i.learned.quiet.known.values();
                json!({
                    "judged": all().filter(|k| k.judged && !k.never).count(),
                    "learning": all().filter(|k| !k.judged).count(),
                    "never_look_up": all().filter(|k| k.never).count(),
                    "slots_judged_in_7_days": i.learned.quiet.open,
                })
            }),
            "jobs": i.learned.jobs(),
            "fading_watched": i.fading,
            "uploads": i.uploads.as_ref().map(|(_, u)| json!({
                "judged": u.judged.len(),
                "learning": u.learning.len(),
                "more_now": u.found.len(),
            })),
            "silent_now": i.open,
            "reports_waiting": i.state.reports.len(),
            "not_told": i.state.not_told,
            "write_errors": i.write_errors,
            "bad_files": i.bad_files,
        })
    }
}

/// The day before which all days are over, and what happened in them is written
/// down.
fn day(s: &crate::Store, settle_minutes: u32, wall: i64) -> Option<i64> {
    let t = s.latest()?.min(wall) - i64::from(settle_minutes) * MINUTE;
    Some(t.div_euclid(DAY))
}

/// Who can be judged and by what, and what is missing, for somebody to look at.
/// Reads the files, so it can be a few minutes behind.
pub fn absent(
    state: &Path,
    series: &crate::Settings,
    set: &Settings,
    slow: &slow::Settings,
    site: &Site,
) -> Result<String, String> {
    use std::fmt::Write;
    let mut store = read_files(state, series.clone(), site.clone())?;
    let wall = jiff::Timestamp::now().as_microsecond();
    store.clock(wall, Instant::now());
    let mut out = String::new();
    if let Some(day) = day(&store, set.settle_minutes, wall).filter(|_| slow.enabled) {
        let u = uploads(&store, slow, day, &<[Pairs; 2]>::default());
        for (all, text) in [(&u.judged, "judged"), (&u.learning, "still learning")] {
            for a in all {
                let _ = writeln!(out, "{} {a}: {text}", What::Upload.rule());
            }
        }
        for u in &u.found {
            let _ = writeln!(out, "more: {}", upload(u, day).summary);
        }
    }
    if !set.enabled {
        return Ok(out);
    }
    let mut learned = Learned::default();
    let f = look(&store, set, &series.zone()?, &mut learned, wall);
    for (w, (h, j)) in &learned.habits {
        let j = match j {
            Judged::Yes => "judged",
            Judged::Learning => "still learning",
            Judged::No => "not judged, silent for too long at times",
        };
        let usual = span(i64::from(h.usual) * crate::habit::SLOT / MINUTE);
        let (rule, name) = (w.what().rule(), w.name());
        let _ = writeln!(out, "{rule} {name}: {j}; longest usual silence {usual}");
    }
    let quiet = &series.quiet;
    if quiet.enabled && quiet.lookups {
        let _ = writeln!(
            out,
            "{}: {} of the 2016 slots of the last 7 days can be judged",
            What::Unnamed.rule(),
            learned.quiet.open
        );
    }
    for (a, k) in &learned.quiet.known {
        let j = match (k.never, k.judged) {
            (true, _) => "never seen to look up".into(),
            (_, true) => format!("judged; usual on a day {} unexplained slots", k.usual),
            _ => "still learning".into(),
        };
        let _ = writeln!(out, "{} {a}: {j}", What::Unnamed.rule());
    }
    for (k, every) in learned.job_list() {
        let _ = writeln!(out, "{} {}: runs {every}", What::Job.rule(), plain(k));
    }
    for s in f.silences {
        let _ = writeln!(out, "missing: {}", one(&s).summary);
    }
    Ok(out)
}
