//! Whether a device is still what it was (S8).
//!
//! What is usual is learned once from the first two weeks and then **locked**. Once
//! a day the last 14 days are compared with it. So a rise of a few percent a week,
//! which a baseline that is worked out anew each day follows, adds up here.
//!
//! **How it is judged.** Each hour of those days is compared with its own band, the 5th
//! to the 95th percentile of that hour of the day. The hours outside of it are counted,
//! and if there are more than the settings say, it is told, with the hours.
//!
//! **What moves a reference.** Only [`Memory::accept`], with who, when and why. It
//! becomes finer once at four weeks, with more days for each hour, and once at 90 days,
//! split into the hours of the week: if each fortnight since fits the *first* one. As it
//! is always the first one that counts, and there are only two such steps, slow
//! changes cannot add up in it.
//!
//! **Evidence.** What rests on TCP connections in which both sides sent data is
//! compared, noted and reported apart from what a lone packet can add to. Neither
//! changes anything about the other.
//!
//! **Unknown is not zero.** Only days known from end to end are learned from and
//! judged.
//!
//! **Any interruption.** Each day is judged by itself and in order, from the days
//! before it and what the file says, also when it is made up for later. The file is
//! written in one step, and only what is in it is handed out.

use crate::book::{Book, date};
use crate::follow::Follow;
use crate::key::{Feature, Key, Kind};
use crate::range::{Clock, Day, Edge, Outside, Reference, date_of};
use crate::store::{Series, Store};
use crate::told::{ITEMS, TOGETHER, entity, list, plain, write_whole};
use crate::{DAY, MINUTE};
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tw_rules::{Confidence, Detection};

const FILE: &str = "habits.json";
const VERSION: u8 = 1;
const MAX_FILE: u64 = 256 << 20;
/// Days that are compared together.
pub(crate) const WINDOW: i64 = 14;
/// Of the days that are learned from, so many have to be at the weekend, and so
/// many not. With fewer there is nothing to call usual.
const WEEKEND: usize = 4;
const WORKING: usize = 8;
/// When a reference can become finer, in days after the first one it was learned from;
/// from which day on it is learned then; and how many of the days have to be known. The
/// device was first seen on the day before that first one, so these are 28 and 90 days.
/// Series are kept for 90 days. Without the first fortnight there are two weeks in which
/// this can be made up for with the same result.
const FINER: [(i64, i64, usize); 2] = [(28, 0, 20), (89, WINDOW, 50)];
/// Days without a sign of it after which the same change is news again.
const NEWS_AGAIN: i64 = 30;
/// How often it is looked whether a day is over.
const EVERY: Duration = Duration::from_secs(60);
/// Reports that wait to be stored, and orders that are remembered. More are only
/// counted.
const WAITING: usize = 500;
const ACCEPTED: usize = 1000;
/// Longest name and reason of whoever accepts a change, in bytes.
const WORDS: usize = 300;

/// The settings, meant for `[habits]` in the engine's configuration. It works with
/// the series, and only if these are switched on.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    pub enabled: bool,
    /// Whole days to learn from, before the reference is locked.
    pub learn_days: u32,
    /// Whole days that have to be known of the last 14, or nothing is said.
    pub known_days: u32,
    /// An hour is outside of its band if it is so much beyond it, in percent. The
    /// 95th percentile of ten days is just the most there was, and the next days have
    /// a little more now and then.
    pub beyond_percent: f64,
    /// So many hours of the last 14 days outside of their band are told, for one
    /// number. There are 336.
    pub hours: u32,
    /// New days fit the reference, to make it finer, with up to this part of `hours`
    /// outside. 0 leaves every reference as it was first locked.
    pub fit: f64,
    /// Whether hours with less than usual are told, too. It mostly means a holiday.
    pub less: bool,
    /// Hours with fewer make no difference: connections, lookups or addresses ...
    pub least_events: u32,
    /// ... failed sign-ins ...
    pub least_failures: u32,
    /// ... and megabytes sent to the outside.
    pub least_mb: f64,
    /// Devices for which there is room, and as many accounts.
    pub places: usize,
    /// How long after midnight a day is judged: tools write a connection down some
    /// minutes after its end.
    pub settle_minutes: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            enabled: true,
            learn_days: 14,
            known_days: 8,
            beyond_percent: 75.0,
            hours: 60,
            fit: 0.5,
            less: false,
            least_events: 5,
            least_failures: 1,
            least_mb: 0.1,
            places: 1000,
            settle_minutes: 60,
        }
    }
}

impl Settings {
    pub fn check(&self) -> Result<(), String> {
        for (name, n, lo, hi) in [
            ("learn_days", self.learn_days.into(), 14.0, 28.0),
            ("known_days", self.known_days.into(), 4.0, WINDOW as f64),
            ("beyond_percent", self.beyond_percent, 0.0, 1000.0),
            ("hours", self.hours.into(), 10.0, 336.0),
            ("fit", self.fit, 0.0, 1.0),
            ("least_events", self.least_events.into(), 1.0, 1e6),
            ("least_failures", self.least_failures.into(), 1.0, 1e6),
            ("least_mb", self.least_mb, 0.001, 1e6),
            ("places", self.places as f64, 1.0, 20_000.0),
            ("settle_minutes", self.settle_minutes.into(), 0.0, 720.0),
        ] {
            if !(lo..=hi).contains(&n) {
                return Err(format!("{name} must be {lo} to {hi}"));
            }
        }
        Ok(())
    }

    fn least(&self, f: Feature) -> u64 {
        match f {
            Feature::Uploaded => (self.least_mb * 1e6) as u64,
            Feature::Failures => self.least_failures.into(),
            _ => self.least_events.into(),
        }
    }

    fn edge(&self, f: Feature) -> Edge {
        Edge {
            beyond: self.beyond_percent,
            least: self.least(f),
        }
    }
}

/// What the counts are taken from: the series, or numbers made up for a test.
#[doc(hidden)]
pub trait Counts {
    fn keys(&self) -> Vec<Key>;
    fn hours(&self, k: &Key, f: Feature) -> Option<Series>;
    /// From when to when there can be any.
    fn span(&self) -> Option<(i64, i64)>;
}

impl Counts for Store {
    fn keys(&self) -> Vec<Key> {
        Store::keys(self)
    }

    fn hours(&self, k: &Key, f: Feature) -> Option<Series> {
        Store::hours(self, k, f)
    }

    fn span(&self) -> Option<(i64, i64)> {
        Some((self.days.keys().next()? * DAY, self.latest()?))
    }
}

/// How well something is proved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Class {
    /// It rests on TCP connections in which both sides sent data.
    Proved,
    /// Anybody can add to it in the name of another, with lone packets or sign-ins.
    Loose,
}

impl Class {
    fn rule(self) -> &'static str {
        match self {
            Class::Proved => "habit_changed",
            Class::Loose => "habit_changed_unproved",
        }
    }
}

/// What is compared of whom.
fn features(k: Kind) -> &'static [(Feature, Class)] {
    match k {
        Kind::Host => &[
            (Feature::Exchanges, Class::Proved),
            (Feature::Uploaded, Class::Proved),
            (Feature::Connections, Class::Loose),
            (Feature::Destinations, Class::Loose),
            (Feature::Queries, Class::Loose),
        ],
        Kind::Account => &[(Feature::Failures, Class::Loose)],
        _ => &[],
    }
}

fn class_of(k: Kind, f: Feature) -> Class {
    let own = features(k).iter().find(|x| x.0 == f);
    own.map_or(Class::Loose, |x| x.1)
}

fn name_of(f: Feature) -> &'static str {
    match f {
        Feature::Exchanges => "completed TCP connections",
        Feature::Uploaded => "data sent to the outside",
        Feature::Connections => "connections begun, answered or not",
        Feature::Destinations => "different addresses asked",
        Feature::Queries => "DNS lookups",
        Feature::Failures => "failed sign-ins",
        _ => "events",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Look {
    Above,
    Below,
}

/// Who accepted a change, when and why.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Accepted {
    key: Key,
    at: i64,
    who: String,
    why: String,
}

/// The references for one feature.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Locked {
    feature: Feature,
    /// As it was locked. What makes it finer has to fit this one.
    first: Reference,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    finer: Option<Reference>,
}

impl Locked {
    fn now(&self) -> &Reference {
        self.finer.as_ref().unwrap_or(&self.first)
    }
}

/// One whose habits are known, or learned from a certain day on.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Habit {
    key: Key,
    /// The time zone it was learned in, and is compared in.
    zone: String,
    /// The latest day on which it was there.
    seen: i64,
    /// Empty while it is learned.
    locked: Vec<Locked>,
    /// How many of [`FINER`] are over.
    steps: u8,
    /// A new reference is learned from this day on. Until it is there, the old one
    /// stays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    anew: Option<i64>,
}

/// How many hours are above and below their band, for each feature.
type Hours = Vec<(Feature, u32, u32)>;

/// A change that was told.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Note {
    key: Key,
    class: Class,
    /// The day on which it was last told, and that on which it was last found.
    told: i64,
    seen: i64,
    /// As it was then. A change that came at once is found while most of the 14 days
    /// are still from before it. So this is taken once more when all of them are from
    /// after it was told, and from then on it stands.
    hours: Hours,
    settled: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Report {
    class: Class,
    entity: String,
    day: i64,
    summary: String,
    observed: usize,
    limit: usize,
    /// All that are named in it.
    about: Vec<Key>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct State {
    version: u8,
    /// The day before which all is judged.
    day: Option<i64>,
    /// In the order of their keys.
    habits: Vec<Habit>,
    notes: Vec<Note>,
    reports: Vec<Report>,
    accepted: Vec<Accepted>,
    /// Changes that were only counted, because too many reports waited.
    not_told: u64,
    /// Orders that are remembered no longer.
    accepted_before: u64,
    /// References that went with the last of the series they were about.
    gone: u64,
    /// Who was left out when this was written.
    follow: Follow,
}

/// Reports handed out, for [`Memory::stored`].
pub struct Changes {
    pub reports: Vec<Detection>,
    which: Vec<(Class, String, i64)>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Numbers {
    learning: usize,
    /// Too little is known of the last days.
    not_enough: usize,
    without_room: usize,
    changed: [usize; 2],
    less: usize,
}

struct Inner {
    state: State,
    /// `state` is not in the file yet.
    changed: bool,
    looked: Option<Instant>,
    waits: Option<&'static str>,
    /// As of the last day that was judged. `None` before that.
    numbers: Option<Numbers>,
    write_errors: u64,
    bad_files: u64,
}

/// Keeps the references and compares the days with them.
pub struct Memory {
    path: PathBuf,
    set: Settings,
    /// Of the settings, for new references.
    zone: String,
    /// Days for which series are kept.
    kept: i64,
    inner: Mutex<Inner>,
}

/// What was found of one feature.
struct Item {
    feature: Feature,
    look: Look,
    hours: u32,
    text: String,
}

struct Found {
    key: Key,
    class: Class,
    items: Vec<Item>,
    /// As in [`Note`].
    hours: Hours,
}

/// The days of somebody, for each feature in the order of [`features`].
struct Life {
    days: Vec<(Feature, Vec<Day>)>,
    /// The first and the last day with a sign of it.
    first: i64,
    last: i64,
}

impl Life {
    fn of(src: &dyn Counts, k: &Key, clock: &Clock, day: i64) -> Option<Life> {
        let mut days = vec![];
        for (f, _) in features(k.kind()) {
            let mut all = clock.days(&src.hours(k, *f)?)?;
            all.retain(|d| d.date < day);
            days.push((*f, all));
        }
        // Whoever forges lone packets must not decide since when it is known. Of an
        // account it is known as long as somebody would have seen it.
        let all = &days.first()?.1;
        let mut signs = all.iter().filter(|d| k.kind() != Kind::Host || d.any());
        let first = signs.next()?.date;
        let last = signs.next_back().map_or(first, |d| d.date);
        Some(Life { days, first, last })
    }

    /// Those from `from` up to `to`, which is not included.
    fn between(&self, f: Feature, from: i64, to: i64) -> Vec<&Day> {
        let all = self.days.iter().find(|x| x.0 == f);
        let all = all.map_or(&[][..], |x| &x.1);
        let mine = all.iter().filter(|d| (from..to).contains(&d.date));
        mine.collect()
    }

    /// The dates from `from` on that are known from end to end for every feature. Not
    /// the day on which it was first seen: when on that day it came is not known.
    fn whole(&self, from: i64) -> Vec<i64> {
        let known = |d: i64| {
            self.days.iter().all(|(_, v)| {
                let i = v.binary_search_by_key(&d, |x| x.date);
                i.is_ok_and(|i| v[i].whole)
            })
        };
        let all = self.days.first().map_or(&[][..], |x| &x.1);
        let all = all.iter().map(|d| d.date);
        all.filter(|d| *d >= from && *d > self.first && known(*d))
            .collect()
    }
}

fn weekend(date: i64) -> bool {
    (date + 3).rem_euclid(7) >= 5
}

/// The first days that are enough to learn from.
fn enough(whole: &[i64], days: u32) -> Option<&[i64]> {
    let (mut at_weekend, mut working) = (0, 0);
    for (i, d) in whole.iter().enumerate() {
        *(if weekend(*d) {
            &mut at_weekend
        } else {
            &mut working
        }) += 1;
        if i + 1 >= days as usize && at_weekend >= WEEKEND && working >= WORKING {
            return Some(&whole[..=i]);
        }
    }
    None
}

impl Habit {
    /// Locks what is usual, when there are enough days. Returns whether it did.
    fn lock(&mut self, life: &Life, set: &Settings) -> bool {
        if !self.locked.is_empty() && self.anew.is_none() {
            return false;
        }
        let whole = life.whole(self.anew.unwrap_or(i64::MIN));
        let Some(days) = enough(&whole, set.learn_days) else {
            return false;
        };
        let (Some(from), Some(to)) = (days.first(), days.last()) else {
            return false;
        };
        // Whoever had the address for a few days only is no more than a guess.
        if life.last < *to {
            return false;
        }
        let learn = |f: Feature| {
            let mut all = life.between(f, *from, to + 1);
            all.retain(|d| days.contains(&d.date));
            Some(Locked {
                feature: f,
                first: Reference::learn(&all)?,
                finer: None,
            })
        };
        let all: Option<Vec<Locked>> = life.days.iter().map(|x| learn(x.0)).collect();
        let Some(all) = all else { return false };
        self.locked = all;
        (self.steps, self.anew) = (0, None);
        true
    }

    /// Makes the references finer, when it is time and what came since fits them.
    /// `told` says of which class a change is known. Returns whether anything changed.
    fn refine(&mut self, life: &Life, day: i64, set: &Settings, told: [bool; 2]) -> bool {
        let Some((span, skip, least)) = FINER.get(usize::from(self.steps)) else {
            return false;
        };
        let Some(from) = self.locked.first().map(|l| l.first.from) else {
            return false;
        };
        if day < from + span || self.anew.is_some() {
            return false;
        }
        let fine = self.steps > 0;
        self.steps += 1;
        for l in &mut self.locked {
            if told[class_of(self.key.kind(), l.feature) as usize] {
                continue;
            }
            let mut all = life.between(l.feature, from + skip, from + span);
            all.retain(|d| d.whole);
            if all.len() < *least {
                continue;
            }
            // Each fortnight by itself, or a change at the end would be lost among the days
            // before it.
            let most = f64::from(set.hours) * set.fit;
            let fits = (1..span / WINDOW).all(|i| {
                let part = from + i * WINDOW..from + (i + 1) * WINDOW;
                let new = all.iter().filter(|d| part.contains(&d.date));
                let new: Vec<&Day> = new.filter(|d| d.date > l.first.to).copied().collect();
                let n = l.first.count(&new, WEEKEND, set.edge(l.feature));
                n.is_some_and(|n| f64::from(n.above.max(n.below)) < most)
            });
            if fits && let Some(r) = l.first.finer(&all, fine, set.edge(l.feature)) {
                l.finer = Some(r);
            }
        }
        true
    }

    /// What is different in the days before `day`. `None` if too little is known.
    fn compare(&self, life: &Life, day: i64, set: &Settings) -> Option<(Vec<Item>, Hours)> {
        let (mut out, mut hours) = (vec![], vec![]);
        for l in &self.locked {
            let days = life.between(l.feature, day - WINDOW, day);
            let r = l.now();
            let Some(n) = r.count(&days, set.known_days as usize, set.edge(l.feature)) else {
                continue;
            };
            hours.push((l.feature, n.above, n.below));
            out.extend(items(l.feature, r, n, &days, set));
        }
        (!hours.is_empty()).then_some((out, hours))
    }
}

fn items(f: Feature, r: &Reference, n: Outside, days: &[&Day], set: &Settings) -> Vec<Item> {
    let mut out = vec![];
    let whole: Vec<&&Day> = days.iter().filter(|d| d.whole).collect();
    for (look, hours, than) in [
        (Look::Above, n.above, "more than the 95th percentile"),
        (Look::Below, n.below, "less than the 5th percentile"),
    ] {
        if hours < set.hours {
            continue;
        }
        let mut by_hour = [0usize; 24];
        for h in whole
            .iter()
            .flat_map(|d| r.which(d, look == Look::Above, set.edge(f)))
        {
            by_hour[usize::from(h)] += 1;
        }
        let text = format!(
            "{}: {hours} hours of {} days had {than} for that hour, {}",
            name_of(f),
            whole.len(),
            clock_hours(&by_hour)
        );
        out.push(Item {
            feature: f,
            look,
            hours,
            text,
        });
    }
    out
}

/// The hours that are outside most often, or at least half as often, for people.
fn clock_hours(n: &[usize; 24]) -> String {
    let most = n.iter().copied().max().unwrap_or(0);
    let is = |h: usize| n[h % 24] > 0 && n[h % 24] * 2 >= most;
    if (0..24).all(is) {
        return "around the clock".into();
    }
    let mut out = vec![];
    for h in 0..24 {
        if is(h) && !is(h + 23) {
            let end = (h..h + 24).find(|x| !is(*x)).unwrap_or(h) % 24;
            out.push(format!("{h}:00 to {end}:00"));
        }
    }
    format!("mostly {}", out.join(" and "))
}

/// The report about one. `day` is that on which it was found.
fn one(f: &Found, items: &[&Item], r: &Reference, day: i64, limit: u32) -> Report {
    let all: Vec<&str> = items.iter().map(|i| i.text.as_str()).collect();
    let trust = match f.class {
        Class::Proved => "",
        Class::Loose => {
            " Anybody on the network can add to these numbers in its name, so they may be forged."
        }
    };
    Report {
        class: f.class,
        entity: entity(&f.key),
        day,
        summary: format!(
            "{} is no longer what it was. {}. {limit} such hours are the limit. It is compared with {} days from {} to {}, and this is not learned: if it is meant to be so, accept it.{trust}",
            plain(&f.key),
            all.join("; "),
            r.days,
            date(r.from * DAY),
            date(r.to * DAY),
        ),
        observed: items.iter().map(|i| i.hours).max().unwrap_or(0) as usize,
        limit: limit as usize,
        about: vec![f.key.clone()],
    }
}

/// One report for what was found of many on one day.
fn many(class: Class, all: Vec<Key>, day: i64) -> Report {
    Report {
        class,
        entity: format!("many:{}", class.rule()),
        day,
        summary: format!(
            "{} devices or accounts are no longer what they were, found on the same day: {}. What they have in common, such as an update or a new habit of the house, is more likely the cause than each of them.",
            all.len(),
            list(&all)
        ),
        observed: all.len(),
        limit: TOGETHER,
        about: all,
    }
}

impl Report {
    fn name(&self) -> (Class, String, i64) {
        (self.class, self.entity.clone(), self.day)
    }

    fn detection(&self) -> Detection {
        let together = self.entity.starts_with("many:");
        Detection {
            rule: self.class.rule(),
            // A new program does the same.
            confidence: Confidence::Low,
            entity: self.entity.clone(),
            ts_micros: self.day * DAY,
            summary: self.summary.clone(),
            counted: if together {
                "devices"
            } else {
                "hours outside of the usual"
            },
            observed: self.observed,
            threshold: self.limit,
            window_secs: WINDOW * DAY / crate::SECOND,
            weight: vec![],
            values: self.about.iter().take(ITEMS).map(Key::to_string).collect(),
            evidence: vec![],
        }
    }
}

impl State {
    fn habit(&self, k: &Key) -> Result<usize, usize> {
        self.habits.binary_search_by(|h| h.key.cmp(k))
    }

    /// Whether what was read from a file makes sense.
    fn sound(&self) -> bool {
        let locked = |h: &Habit| {
            let mut all = h
                .locked
                .iter()
                .flat_map(|l| [Some(&l.first), l.finer.as_ref()]);
            all.all(|r| r.is_none_or(Reference::sound))
        };
        self.version == VERSION
            && self.habits.is_sorted_by(|a, b| a.key < b.key)
            && self
                .habits
                .iter()
                .all(|h| locked(h) && TimeZone::get(&h.zone).is_ok())
    }

    /// Takes in what was found. As long as it goes on it is no news, unless it has
    /// grown well beyond what was told.
    fn take(&mut self, all: &[Found], day: i64, limit: u32) {
        self.notes.retain(|n| n.seen > day - NEWS_AGAIN);
        for class in [Class::Proved, Class::Loose] {
            let mut new = vec![];
            for f in all.iter().filter(|f| f.class == class) {
                // What is proved of it was told already. The other way round, nothing that
                // may be forged keeps back what is proved.
                let better = |n: &Note| n.class == Class::Proved && n.key == f.key;
                if class == Class::Loose && self.notes.iter().any(better) {
                    continue;
                }
                let is = |n: &&mut Note| n.class == class && n.key == f.key;
                let Some(n) = self.notes.iter_mut().find(is) else {
                    self.notes.push(Note {
                        key: f.key.clone(),
                        class,
                        told: day,
                        seen: day,
                        hours: f.hours.clone(),
                        settled: false,
                    });
                    new.push((f, f.items.iter().collect::<Vec<_>>()));
                    continue;
                };
                n.seen = n.seen.max(day);
                if day < n.told + WINDOW {
                    continue;
                }
                if !n.settled {
                    (n.hours, n.settled) = (f.hours.clone(), true);
                    continue;
                }
                let of = |a: &Hours, i: &Item| {
                    let one = a.iter().find(|x| x.0 == i.feature);
                    one.map_or(0, |x| if i.look == Look::Above { x.1 } else { x.2 })
                };
                // As many again as were worth a word in the first place.
                let news = (f.items.iter()).filter(|i| i.hours >= of(&n.hours, i) + limit);
                let news: Vec<&Item> = news.collect();
                if news.is_empty() {
                    continue;
                }
                n.told = day;
                (n.hours, n.settled) = (f.hours.clone(), false);
                new.push((f, news));
            }
            let mut reports = vec![];
            if new.len() >= TOGETHER {
                reports.push(many(
                    class,
                    new.iter().map(|x| x.0.key.clone()).collect(),
                    day,
                ));
            } else {
                for (f, items) in new {
                    let mine = self.habit(&f.key).ok().map(|i| &self.habits[i]);
                    let r = mine.and_then(|h| {
                        let is = |l: &&Locked| l.feature == items[0].feature;
                        h.locked.iter().find(is)
                    });
                    if let Some(r) = r {
                        reports.push(one(f, &items, r.now(), day, limit));
                    }
                }
            }
            for r in reports {
                if self.reports.len() >= WAITING {
                    self.not_told += 1;
                } else {
                    self.reports.push(r);
                }
            }
        }
    }
}

fn read(p: &Path) -> Result<Option<State>, String> {
    let says = |e: std::io::Error| format!("{}: {e}", p.display());
    let b = match std::fs::metadata(p) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(Some(State {
                version: VERSION,
                ..State::default()
            }));
        }
        Err(e) => return Err(says(e)),
        Ok(m) if m.len() > MAX_FILE => return Ok(None),
        Ok(_) => std::fs::read(p).map_err(says)?,
    };
    let s = serde_json::from_slice::<State>(&b).ok();
    Ok(s.filter(State::sound))
}

impl Memory {
    /// Reads what was locked and told. Whoever is a guest by now goes from it.
    pub fn open(state: &Path, set: Settings, book: &Book) -> Result<Memory, String> {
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
                "hushwatch-engine: cannot understand {}, beginning anew; what is usual is learned again from the days that are still there, and slow changes before them are not found",
                path.display()
            );
        }
        let mut s = s.take().unwrap_or_default();
        s.version = VERSION;
        let mut changed = false;
        if !s.follow.covers(&store.follow) {
            // Whoever is a guest has no series any more. Nobody can be told from an
            // address alone, so whoever has none goes.
            let known = store.keys();
            let stays = |k: &Key| {
                let home = match k {
                    Key::Host(a) => store.follow.home(*a, None),
                    // It does not tell from which addresses it came.
                    _ => false,
                };
                home && known.binary_search(k).is_ok()
            };
            s.habits.retain(|h| stays(&h.key));
            s.notes.retain(|n| stays(&n.key));
            s.accepted.retain(|a| stays(&a.key));
            s.reports.retain(|r| r.about.iter().all(stays));
            changed = true;
        }
        if s.follow != store.follow {
            s.follow = store.follow.clone();
            changed = true;
        }
        let (zone, kept) = (store.set.time_zone.clone(), store.set.days.into());
        store.set.zone()?;
        drop(store);
        Ok(Memory {
            path,
            set,
            zone,
            kept,
            inner: Mutex::new(Inner {
                state: s,
                changed,
                looked: None,
                waits: None,
                numbers: None,
                write_errors: 0,
                bad_files: bad,
            }),
        })
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Judges the next day that is over, if there is one. `waits` says why this cannot
    /// be done now, such as that lines are still to be read: what they say is not
    /// known. Returns whether there are more days to be judged; then it can be called
    /// again at once.
    pub fn look(&self, book: &Book, waits: Option<&'static str>, wall: i64, now: Instant) -> bool {
        let mut i = self.inner();
        i.waits = waits;
        if waits.is_some() || !self.set.enabled {
            return false;
        }
        let looked = |t| now.saturating_duration_since(t) < EVERY;
        if i.looked.is_some_and(looked) {
            return false;
        }
        let more = self.next(&mut i, &*book.store(), wall);
        i.looked = (!more).then_some(now);
        more
    }

    /// The same for counts from anywhere.
    #[doc(hidden)]
    pub fn look_at(&self, src: &dyn Counts, wall: i64) -> bool {
        self.next(&mut self.inner(), src, wall)
    }

    fn next(&self, i: &mut Inner, src: &dyn Counts, wall: i64) -> bool {
        let Some((from, to)) = src.span() else {
            return false;
        };
        let Ok(zone) = TimeZone::get(&self.zone) else {
            return false;
        };
        let over = to.min(wall) - i64::from(self.set.settle_minutes) * MINUTE;
        let today = date_of(over, &zone);
        // Nothing can be said before there is a day. A clock that was ahead and is right
        // again must not stop everything until then.
        let last = i.state.day.unwrap_or(i64::MIN).max(date_of(from, &zone));
        if last >= today {
            if i.state.day.is_some_and(|d| d > today) {
                i.state.day = Some(today);
                i.changed = true;
            }
            return false;
        }
        self.judge(i, src, (from, to), last + 1);
        last + 1 < today
    }

    fn judge(&self, i: &mut Inner, src: &dyn Counts, (from, to): (i64, i64), day: i64) {
        let s = &mut i.state;
        let mut clocks: BTreeMap<String, Clock> = BTreeMap::new();
        let mut n = Numbers::default();
        let mut found = vec![];
        let mut habits = std::mem::take(&mut s.habits);
        for k in src.keys() {
            if features(k.kind()).is_empty() {
                continue;
            }
            let at = habits.binary_search_by(|h| h.key.cmp(&k));
            let zone = at.map_or(self.zone.clone(), |i| habits[i].zone.clone());
            let clock = clocks.entry(zone.clone()).or_insert_with(|| {
                let z = TimeZone::get(&zone).unwrap_or(TimeZone::UTC);
                Clock::new(from, to, &z)
            });
            let Some(life) = Life::of(src, &k, clock, day) else {
                continue;
            };
            let at = match at {
                Ok(i) => i,
                Err(i) => {
                    let mut h = Habit {
                        key: k.clone(),
                        zone,
                        seen: life.last,
                        locked: vec![],
                        steps: 0,
                        anew: None,
                    };
                    if !h.lock(&life, &self.set) {
                        n.learning += 1;
                        continue;
                    }
                    // Names of accounts can be made up, and must not take the room of
                    // devices.
                    let same = habits.iter().filter(|x| x.key.kind() == k.kind());
                    if same.count() >= self.set.places {
                        n.without_room += 1;
                        continue;
                    }
                    habits.insert(i, h);
                    i
                }
            };
            let h = &mut habits[at];
            h.seen = h.seen.max(life.last);
            if h.lock(&life, &self.set) {
                // What was told is part of it now.
                s.notes.retain(|x| x.key != k);
            }
            if h.locked.is_empty() {
                n.learning += 1;
                continue;
            }
            let told = [Class::Proved, Class::Loose];
            let told = told.map(|c| s.notes.iter().any(|x| x.class == c && x.key == k));
            h.refine(&life, day, &self.set, told);
            let Some((items, hours)) = h.compare(&life, day, &self.set) else {
                n.not_enough += 1;
                continue;
            };
            let less = |i: &Item| i.look == Look::Below;
            n.less += usize::from(items.iter().any(less));
            let (proved, loose): (Vec<Item>, Vec<Item>) = (items.into_iter())
                .filter(|i| self.set.less || !less(i))
                .partition(|i| class_of(k.kind(), i.feature) == Class::Proved);
            for (class, items) in [(Class::Proved, proved), (Class::Loose, loose)] {
                if !items.is_empty() {
                    n.changed[class as usize] += 1;
                    found.push(Found {
                        key: k.clone(),
                        class,
                        items,
                        hours: hours.clone(),
                    });
                }
            }
        }
        // Without a sign for as long as series are kept: nothing is left to compare.
        habits.retain(|h| {
            let stays = h.seen >= day - self.kept;
            s.gone += u64::from(!stays && !h.locked.is_empty());
            stays
        });
        s.habits = habits;
        s.take(&found, day, self.set.hours);
        s.day = Some(day);
        i.numbers = Some(n);
        i.changed = true;
    }

    /// Takes the days from tomorrow on for what is usual, instead of what was locked.
    /// This is the only way to move it. Until there are enough of them, the old one stays
    /// and what goes beyond what was told is still found. Only when it returns `Ok` is it
    /// done, and in the file.
    pub fn accept(&self, k: &Key, who: &str, why: &str, wall: i64) -> Result<(), String> {
        let clean = |s: &str| tw_event::clean(s.trim(), WORDS);
        let (who, why) = (clean(who), clean(why));
        if who.is_empty() || why.is_empty() {
            return Err("who accepts it and why has to be said".into());
        }
        let mut i = self.inner();
        let before = i.state.clone();
        let s = &mut i.state;
        let at = s.habit(k).ok().filter(|i| !s.habits[*i].locked.is_empty());
        let Some(at) = at else {
            return Err(format!(
                "nothing is locked for {k}, so there is nothing to accept"
            ));
        };
        let h = &mut s.habits[at];
        let zone = TimeZone::get(&h.zone).map_err(|e| e.to_string())?;
        h.anew = Some(date_of(wall, &zone) + 1);
        s.accepted.push(Accepted {
            key: k.clone(),
            at: wall,
            who,
            why,
        });
        if s.accepted.len() > ACCEPTED {
            s.accepted.remove(0);
            s.accepted_before += 1;
        }
        let was = std::mem::replace(&mut i.changed, true);
        if !self.write(&mut i) {
            i.state = before;
            i.changed = was;
            return Err(format!("cannot write {}", self.path.display()));
        }
        Ok(())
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

    /// Writes what is new, and hands out what is not stored yet. Nothing that is not in
    /// the file is handed out.
    pub fn reports(&self) -> Changes {
        let mut i = self.inner();
        let all = if self.write(&mut i) {
            &i.state.reports[..]
        } else {
            &[]
        };
        Changes {
            reports: all.iter().map(Report::detection).collect(),
            which: all.iter().map(Report::name).collect(),
        }
    }

    /// The index has these.
    pub fn stored(&self, c: &Changes) {
        if c.which.is_empty() {
            return;
        }
        let mut i = self.inner();
        i.state.reports.retain(|r| !c.which.contains(&r.name()));
        i.changed = true;
    }

    /// Numbers only: it is stored in the index.
    pub fn status(&self) -> Value {
        let i = self.inner();
        let s = &i.state;
        let mut locked = [0; 3];
        for l in s.habits.iter().flat_map(|h| &h.locked) {
            let r = l.now();
            let n = match l.finer {
                None => 0,
                Some(_) if !r.fine() => 1,
                Some(_) => 2,
            };
            locked[n] += 1;
        }
        let known = s.habits.iter().filter(|h| !h.locked.is_empty()).count();
        json!({
            "judged_to": s.day.map(|d| date(d * DAY)),
            "waits_for": i.waits,
            "locked": known,
            "series_locked": {"first": locked[0], "four_weeks": locked[1], "by_hour_of_the_week": locked[2]},
            "learning_anew": s.habits.iter().filter(|h| h.anew.is_some()).count(),
            "last_day": i.numbers.map(|n| json!({
                "learning": n.learning,
                "too_little_known": n.not_enough,
                "without_room": n.without_room,
                "changed": n.changed[0],
                "changed_unproved": n.changed[1],
                "less": n.less,
            })),
            "accepted": s.accepted.len() as u64 + s.accepted_before,
            "gone": s.gone,
            "reports_waiting": s.reports.len(),
            "not_told": s.not_told,
            "write_errors": i.write_errors,
            "bad_files": i.bad_files,
        })
    }
}

/// Whether the days before `day` would be found different by a reference that is not
/// locked but learned anew each day, from the 28 days before them. For everything that
/// is counted, or only for what is proved. Only for measuring.
#[doc(hidden)]
pub fn moving(src: &dyn Counts, k: &Key, day: i64, set: &Settings, proved: bool) -> Option<bool> {
    let (from, to) = src.span()?;
    let life = Life::of(src, k, &Clock::new(from, to, &TimeZone::UTC), day)?;
    let mut known = false;
    for (f, class) in features(k.kind()) {
        if proved && *class != Class::Proved {
            continue;
        }
        let mut before = life.between(*f, day - 3 * WINDOW, day - WINDOW);
        before.retain(|d| d.whole);
        if before.len() < WINDOW as usize {
            continue;
        }
        let Some(r) = Reference::learn(&before) else {
            continue;
        };
        let days = life.between(*f, day - WINDOW, day);
        let Some(s) = r.count(&days, set.known_days as usize, set.edge(*f)) else {
            continue;
        };
        known = true;
        if s.above >= set.hours {
            return Some(true);
        }
    }
    known.then_some(false)
}
