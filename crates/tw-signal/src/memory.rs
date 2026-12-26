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
//! changes anything about the other. Only connections begun in the same hours as those
//! that were completed are left out, as they are the same ones, and counted.
//!
//! **Unknown is not zero.** Only days known from end to end are learned from and
//! judged.
//!
//! **Any interruption.** Each day is judged by itself and in order, from the days
//! before it and what the file says, also when it is made up for later. The file is
//! written in one step, and only what is in it is handed out.

use crate::book::{Book, date, read as read_series};
use crate::follow::Follow;
use crate::key::{Feature, Key, Kind};
use crate::range::{Clock, Day, Edge, Outside, Reference, date_of};
use crate::store::{Series, Store};
use crate::told::{ITEMS, TOGETHER, entity, list, plain, write_whole};
use crate::{DAY, MINUTE, Site};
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
    /// Days with a completed connection before a device takes one of them, or with an
    /// event for an account: whoever is there only once may be made up. An account with
    /// fewer loses its place, if all the days are known for which series are kept.
    pub established_days: u32,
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
            established_days: 3,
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
            ("established_days", self.established_days.into(), 1.0, 14.0),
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
    /// The same from the first day there is of anybody.
    fn all_hours(&self, k: &Key, f: Feature) -> Option<Series>;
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

    fn all_hours(&self, k: &Key, f: Feature) -> Option<Series> {
        self.hours_from(k, f, Some(self.days.keys().next()? * DAY))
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
    /// It is about the places, and nobody's habit.
    Full,
}

impl Class {
    fn rule(self) -> &'static str {
        match self {
            Class::Proved => "habit_changed",
            Class::Loose => "habit_changed_unproved",
            Class::Full => "habits_full",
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
    /// Which features, and how far off each was then.
    what: Vec<Hours>,
}

/// How far off somebody is at present, for one feature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hours {
    pub feature: Feature,
    /// Hours of the last 14 days above and below their band.
    pub above: u32,
    pub below: u32,
}

/// The references for one feature.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Locked {
    feature: Feature,
    /// As it was locked. What makes it finer has to fit this one.
    first: Reference,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    finer: Option<Reference>,
    /// How many of [`FINER`] are over.
    steps: u8,
    /// A new reference is learned from this day on. Until it is there, this one stays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    anew: Option<i64>,
}

impl Locked {
    fn now(&self) -> &Reference {
        self.finer.as_ref().unwrap_or(&self.first)
    }
}

/// One whose habits are known.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Habit {
    key: Key,
    /// The time zone it was learned in, and is compared in.
    zone: String,
    /// The latest day with a sign of it.
    seen: i64,
    /// Days since then on which there was a sign of another device, or another account.
    /// On the others the sensor or the store may have been away.
    silent: u32,
    locked: Vec<Locked>,
    /// How far off it was on the last day that was judged.
    now: Vec<Hours>,
}

/// A change that was told: of one feature in one direction. It says nothing about any
/// other.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Note {
    key: Key,
    feature: Feature,
    look: Look,
    /// The day on which it was last told, and that on which it was last found.
    told: i64,
    seen: i64,
    /// As it was then. A change that came at once is found while most of the 14 days
    /// are still from before it. So this is taken once more when all of them are from
    /// after it was told, and from then on it stands.
    hours: u32,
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
    /// Devices and accounts whose references went because somebody was to be left out since,
    /// and orders that went with them.
    #[serde(default)]
    left_out: [u64; 3],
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
    /// Too few days with a sign of it.
    seldom: usize,
    /// Devices and accounts.
    without_room: [usize; 2],
    /// Changes that are part of another one that was told.
    explained: usize,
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
    /// Those that nothing better proved explains.
    alone: u32,
    text: String,
}

struct Found {
    key: Key,
    class: Class,
    items: Vec<Item>,
}

/// The days of somebody, for each feature in the order of [`features`].
struct Life {
    days: Vec<(Feature, Vec<Day>)>,
    /// The first and the last day with a sign of it. Of an account it is known as long as
    /// somebody would have seen it.
    first: i64,
    last: i64,
    /// The last day on which it did something, and how many such days there are.
    seen: i64,
    signs: u32,
}

impl Life {
    fn of(src: &dyn Counts, k: &Key, clock: &Clock, day: i64) -> Option<Life> {
        let mut days = vec![];
        for (f, _) in features(k.kind()) {
            let mut all = clock.days(&src.hours(k, *f)?)?;
            all.retain(|d| d.date < day);
            days.push((*f, all));
        }
        // Whoever forges lone packets must not decide since when it is known.
        let all = &days.first()?.1;
        let mut signs = all.iter().filter(|d| k.kind() != Kind::Host || d.any());
        let first = signs.next()?.date;
        let last = signs.next_back().map_or(first, |d| d.date);
        // The series tell failed sign-ins from other events, but not which of these is a
        // success: rules that sum up failures are others, too. So only days count.
        let mut events = vec![];
        if k.kind() == Kind::Account {
            events = clock.days(&src.hours(k, Feature::Events)?)?;
            events.retain(|d| d.date < day);
        }
        let did = if events.is_empty() { all } else { &events };
        let did: Vec<i64> = did.iter().filter(|d| d.any()).map(|d| d.date).collect();
        let (seen, signs) = (*did.last()?, did.len() as u32);
        Some(Life {
            days,
            first,
            last,
            seen,
            signs,
        })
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
    /// Learns one feature from the first days that are enough, from `from` on.
    fn learn(f: Feature, life: &Life, from: i64, set: &Settings) -> Option<Locked> {
        let whole = life.whole(from);
        let days = enough(&whole, set.learn_days)?;
        let (from, to) = (*days.first()?, *days.last()?);
        // Whoever had the address for a few days only is no more than a guess.
        if life.last < to {
            return None;
        }
        let mut all = life.between(f, from, to + 1);
        all.retain(|d| days.contains(&d.date));
        Some(Locked {
            feature: f,
            first: Reference::learn(&all)?,
            finer: None,
            steps: 0,
            anew: None,
        })
    }

    /// Somebody new, when there are enough days.
    fn lock(key: &Key, zone: String, life: &Life, set: &Settings) -> Option<Habit> {
        let learn = |x: &(Feature, Vec<Day>)| Self::learn(x.0, life, i64::MIN, set);
        let locked: Option<Vec<Locked>> = life.days.iter().map(learn).collect();
        Some(Habit {
            key: key.clone(),
            zone,
            seen: life.seen,
            silent: 0,
            locked: locked?,
            now: vec![],
        })
    }

    /// Puts new references in the place of those that were accepted, as soon as there are
    /// enough days. Returns of which features.
    fn relearn(&mut self, life: &Life, set: &Settings) -> Vec<Feature> {
        let mut out = vec![];
        for l in &mut self.locked {
            let from = l.anew;
            if let Some(new) = from.and_then(|d| Self::learn(l.feature, life, d, set)) {
                *l = new;
                out.push(l.feature);
            }
        }
        out
    }

    /// Makes the references finer, when it is time and what came since fits them.
    /// `told` says of which class a change is known.
    fn refine(&mut self, life: &Life, day: i64, set: &Settings, told: [bool; 2]) {
        for l in &mut self.locked {
            let Some((span, skip, least)) = FINER.get(usize::from(l.steps)) else {
                continue;
            };
            let from = l.first.from;
            if day < from + span || l.anew.is_some() {
                continue;
            }
            let fine = l.steps > 0;
            l.steps += 1;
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
    }

    /// What is different in the days before `day`. `None` if too little is known.
    fn compare(&self, life: &Life, day: i64, set: &Settings) -> Option<(Vec<Item>, Vec<Hours>)> {
        let (mut out, mut hours) = (vec![], vec![]);
        for l in &self.locked {
            let days = life.between(l.feature, day - WINDOW, day);
            let r = l.now();
            let Some(n) = r.count(&days, set.known_days as usize, set.edge(l.feature)) else {
                continue;
            };
            hours.push(Hours {
                feature: l.feature,
                above: n.above,
                below: n.below,
            });
            out.extend(items(l.feature, r, n, &days, set));
        }
        for i in &mut out {
            if let Some(by) = explains(i.feature) {
                i.alone = self.alone(i, by, life, day, set);
            }
        }
        (!hours.is_empty()).then_some((out, hours))
    }

    /// The hours that are outside for this feature in which `by` is not, in the same
    /// direction. An hour later counts, too: a connection is counted there if it ended then.
    fn alone(&self, i: &Item, by: Feature, life: &Life, day: i64, set: &Settings) -> u32 {
        let hours = |f: Feature| -> Vec<i64> {
            let own = self.locked.iter().find(|l| l.feature == f);
            let days = life.between(f, day - WINDOW, day);
            let whole = days.into_iter().filter(|d| d.whole);
            let of = |d: &Day| -> Vec<i64> {
                let all = own.map(|l| l.now().which(d, i.look == Look::Above, set.edge(f)));
                let all = all.into_iter().flatten();
                all.map(|h| d.date * 24 + i64::from(h)).collect()
            };
            whole.flat_map(of).collect()
        };
        let better = hours(by);
        let mut mine = hours(i.feature);
        mine.retain(|h| ![*h, h + 1].iter().any(|h| better.binary_search(h).is_ok()));
        mine.len() as u32
    }
}

/// The feature that is proved and of which this one is a part when both change.
fn explains(f: Feature) -> Option<Feature> {
    (f == Feature::Connections).then_some(Feature::Exchanges)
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
            alone: hours,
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

const FORGED: &str =
    " Anybody on the network can add to these numbers in its name, so they may be forged.";

/// The report about one. `day` is that on which it was found.
fn one(f: &Found, items: &[&Item], r: &Reference, day: i64, limit: u32) -> Report {
    let all: Vec<&str> = items.iter().map(|i| i.text.as_str()).collect();
    let trust = match f.class {
        Class::Proved => "",
        Class::Loose | Class::Full => FORGED,
    };
    // The same words whatever was begun, or a forger could change this report.
    let part = if items.iter().any(|i| i.feature == Feature::Exchanges) {
        " Connections begun in the same hours are part of it and accepted with it."
    } else {
        ""
    };
    Report {
        class: f.class,
        entity: entity(&f.key),
        day,
        summary: format!(
            "{} is no longer what it was. {}. {limit} such hours are the limit. It is compared with {} days from {} to {}, and this is not learned: if it is meant to be so, accept it.{part}{trust}",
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

/// What is left of a report about many when the others are left out by now: it tells of each
/// by itself. `hours` are as many as were noted then.
fn left(class: Class, k: &Key, day: i64, hours: u32, limit: u32) -> Report {
    let trust = match class {
        Class::Proved => "",
        Class::Loose | Class::Full => FORGED,
    };
    Report {
        class,
        entity: entity(k),
        day,
        summary: format!(
            "{} is no longer what it was: {hours} hours of the 14 days before were outside of what is usual. {limit} such hours are the limit. Others changed on the same day, so what they have in common may be the cause. This is not learned: if it is meant to be so, accept it.{trust}",
            plain(k)
        ),
        observed: hours as usize,
        limit: limit as usize,
        about: vec![k.clone()],
    }
}

/// Somebody found no room on that day. It names nobody: most may be made up.
fn full([devices, accounts]: [usize; 2], places: usize, day: i64) -> Report {
    Report {
        class: Class::Full,
        entity: "habits:places".into(),
        day,
        summary: format!(
            "The habits of {devices} devices and {accounts} accounts are not learned, because all {places} places of their kind are taken. Those that have one are still watched. Somebody who tries many invented names, or connects under many addresses, does this. Places become free when nothing is seen of whoever has them any more."
        ),
        observed: devices + accounts,
        limit: places,
        about: vec![],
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
            counted: match self.class {
                Class::Full => "devices and accounts without a place",
                _ if together => "devices",
                _ => "hours outside of the usual",
            },
            observed: self.observed,
            threshold: self.limit,
            window_secs: if self.class == Class::Full { 1 } else { WINDOW } * DAY / crate::SECOND,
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

    fn told(&self, k: &Key) -> Vec<&'static str> {
        let all = [Class::Proved, Class::Loose].map(Class::rule).into_iter();
        all.filter(|r| self.habit(k).is_ok() && !self.told_as(k, r).is_empty())
            .collect()
    }

    /// Of which features something was told under this rule.
    fn told_as(&self, k: &Key, rule: &str) -> Vec<Feature> {
        let told = |f: Feature| self.notes.iter().any(|n| n.key == *k && n.feature == f);
        let of = features(k.kind()).iter();
        let mine = |f: &&(Feature, Class)| {
            let part = explains(f.0);
            match part {
                // As the report says, unless there was one about these alone.
                Some(by) if class_of(k.kind(), by).rule() == rule => told(by) && !told(f.0),
                _ => f.1.rule() == rule && told(f.0),
            }
        };
        of.filter(mine).map(|f| f.0).collect()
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
    /// grown well beyond what was told. Each feature and direction is remembered by
    /// itself. Returns how many are part of something else that was told.
    fn take(&mut self, all: &[Found], day: i64, limit: u32) -> usize {
        self.notes.retain(|n| n.seen > day - NEWS_AGAIN);
        // Nothing that may be forged keeps back what is proved. The other way round it is
        // only what is the same.
        let mut explained = 0;
        let news = [Class::Proved, Class::Loose].map(|class| {
            let mut new = vec![];
            for f in all.iter().filter(|f| f.class == class) {
                let mine = |i: &&Item| {
                    let is = self.explained(&f.key, i, limit);
                    explained += usize::from(is);
                    !is
                };
                let mine: Vec<&Item> = f.items.iter().filter(mine).collect();
                let items: Vec<&Item> = (mine.into_iter())
                    .filter(|i| self.news(&f.key, i, day, limit))
                    .collect();
                if !items.is_empty() {
                    new.push((f, items));
                }
            }
            new
        });
        for (class, new) in [Class::Proved, Class::Loose].into_iter().zip(news) {
            let mut reports = vec![];
            if new.len() >= TOGETHER {
                let all = new.iter().map(|x| x.0.key.clone()).collect();
                reports.push(many(class, all, day));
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
            reports.into_iter().for_each(|r| self.hand_on(r));
        }
        explained
    }

    /// Forgets everybody who does not stay. A report about several is told without them.
    /// Returns how many references of devices and of accounts went, and how many orders.
    fn leave_out(&mut self, stays: impl Fn(&Key) -> bool, limit: u32) -> [u64; 3] {
        let mut n = [0; 3];
        self.habits.retain(|h| {
            let stays = stays(&h.key);
            n[usize::from(h.key.kind() != Kind::Host)] += u64::from(!stays);
            stays
        });
        let before = self.accepted.len();
        self.accepted.retain(|a| stays(&a.key));
        n[2] = (before - self.accepted.len()) as u64;
        self.notes.retain(|n| stays(&n.key));
        for mut r in std::mem::take(&mut self.reports) {
            if r.about.iter().all(&stays) {
                self.reports.push(r);
                continue;
            }
            r.about.retain(&stays);
            if r.about.len() >= TOGETHER {
                self.reports.push(many(r.class, r.about, r.day));
                continue;
            }
            for k in r.about {
                let is = |n: &&Note| {
                    n.key == k && n.told == r.day && class_of(k.kind(), n.feature) == r.class
                };
                let hours = self.notes.iter().filter(is).map(|n| n.hours).max();
                let r = left(r.class, &k, r.day, hours.unwrap_or(limit), limit);
                self.reports.push(r);
            }
        }
        for (all, n) in self.left_out.iter_mut().zip(n) {
            *all += n;
        }
        n
    }

    fn hand_on(&mut self, r: Report) {
        if self.reports.len() >= WAITING {
            self.not_told += 1;
        } else {
            self.reports.push(r);
        }
    }

    /// Whether it is a part of something better proved that was told.
    fn explained(&self, k: &Key, i: &Item, limit: u32) -> bool {
        let is =
            |n: &Note| Some(n.feature) == explains(i.feature) && n.look == i.look && n.key == *k;
        i.alone < limit && self.notes.iter().any(is)
    }

    /// Notes what was found, and returns whether it is to be told.
    fn news(&mut self, k: &Key, i: &Item, day: i64, limit: u32) -> bool {
        let is = |n: &&mut Note| n.key == *k && n.feature == i.feature && n.look == i.look;
        let Some(n) = self.notes.iter_mut().find(is) else {
            self.notes.push(Note {
                key: k.clone(),
                feature: i.feature,
                look: i.look,
                told: day,
                seen: day,
                hours: i.hours,
                settled: false,
            });
            return true;
        };
        n.seen = n.seen.max(day);
        if day < n.told + WINDOW {
            return false;
        }
        if !n.settled {
            (n.hours, n.settled) = (i.hours, true);
            return false;
        }
        // As many again as were worth a word in the first place.
        if i.hours < n.hours + limit {
            return false;
        }
        (n.told, n.hours, n.settled) = (day, i.hours, false);
        true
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

/// Removes what a write that was cut short left, and a file that was put aside when there was
/// nobody to leave out: it may name a guest.
fn tidy(path: &Path, follow: &Follow) -> Result<(), String> {
    let _ = std::fs::remove_file(path.with_extension("new"));
    if !follow.any() {
        return Ok(());
    }
    let old = path.with_extension("bad");
    match std::fs::remove_file(&old) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(format!("{}: {e}", old.display())),
        _ => Ok(()),
    }
}

impl Memory {
    /// Reads what was locked and told. Whoever is a guest by now goes from it.
    pub fn open(state: &Path, set: Settings, book: &Book) -> Result<Memory, String> {
        Memory::with(state, set, &book.store())
    }

    /// The same without the series' [`Book`], from what is in its files. For whoever
    /// makes sure that no engine has them open.
    pub fn without_book(
        state: &Path,
        set: Settings,
        series: &crate::Settings,
        site: &Site,
    ) -> Result<Memory, String> {
        Memory::with(state, set, &files(state, series, site)?)
    }

    /// For an engine in which this is switched off: whoever is to be left out by now goes from
    /// the files all the same. The series are only read if there may be somebody. `Err` if
    /// somebody may still be in the file.
    pub fn leave_out(
        state: &Path,
        set: Settings,
        series: &crate::Settings,
        site: &Site,
    ) -> Result<(), String> {
        let (path, follow) = (state.join(FILE), Follow::new(series, site));
        tidy(&path, &follow)?;
        if read(&path)?.is_some_and(|s| s.follow.covers(&follow)) {
            return Ok(());
        }
        if Memory::without_book(state, set, series, site)?.save() {
            return Ok(());
        }
        Err(format!(
            "cannot write {}, and somebody who is to be left out by now may be in it",
            path.display()
        ))
    }

    fn with(state: &Path, set: Settings, store: &Store) -> Result<Memory, String> {
        let path = state.join(FILE);
        tidy(&path, &store.follow)?;
        let (s, mut bad) = (read(&path)?, 0);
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
        let (m, [devices, accounts, accepted]) =
            Memory::of(path, set, s.unwrap_or_default(), store, bad)?;
        if devices + accounts + accepted > 0 {
            eprintln!(
                "hushwatch-engine: guests or networks to leave out were named since the last start, so what was usual for {devices} devices and {accounts} accounts is forgotten, and {accepted} accepted changes with it. Nobody can tell whether a guest used an account. Those still in use are learned anew: what they do from now on is usual"
            );
        }
        Ok(m)
    }

    /// `s` is what was read. Also returns who had to go: see [`State::leave_out`].
    fn of(
        path: PathBuf,
        set: Settings,
        mut s: State,
        store: &Store,
        bad: u64,
    ) -> Result<(Memory, [u64; 3]), String> {
        s.version = VERSION;
        let (mut changed, mut gone) = (false, [0; 3]);
        if !s.follow.covers(&store.follow) {
            // Whoever is a guest has no series any more. If guests have VLANs of their own,
            // nobody can be told from an address alone, so whoever has no series goes.
            let known = store.keys();
            let stays = |k: &Key| {
                match k {
                    Key::Host(a) => {
                        let f = &store.follow;
                        f.surely_home(*a) || f.home(*a, None) && known.binary_search(k).is_ok()
                    }
                    // It does not tell from which addresses it came.
                    _ => false,
                }
            };
            gone = s.leave_out(stays, set.hours);
            changed = true;
        }
        if s.follow != store.follow {
            s.follow = store.follow.clone();
            changed = true;
        }
        let (zone, kept) = (store.set.time_zone.clone(), store.set.days.into());
        store.set.zone()?;
        let m = Memory {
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
        };
        Ok((m, gone))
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
        // Not in the lock of the book: judging takes long, and events wait for that lock.
        let span = book.store().span();
        let due = span.and_then(|s| self.due(&mut i, s, wall));
        let more = due.is_some_and(|(day, more)| {
            self.judge(&mut i, &book.copy(), day);
            more
        });
        i.looked = (!more).then_some(now);
        more
    }

    /// The same for counts from anywhere.
    #[doc(hidden)]
    pub fn look_at(&self, src: &dyn Counts, wall: i64) -> bool {
        let mut i = self.inner();
        let due = src.span().and_then(|s| self.due(&mut i, s, wall));
        due.is_some_and(|(day, more)| {
            self.judge(&mut i, src, day);
            more
        })
    }

    /// The next day that is to be judged, and whether there are more. The series go from
    /// `from` up to `to`.
    fn due(&self, i: &mut Inner, (from, to): (i64, i64), wall: i64) -> Option<(i64, bool)> {
        let zone = TimeZone::get(&self.zone).ok()?;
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
            return None;
        }
        Some((last + 1, last + 1 < today))
    }

    fn judge(&self, i: &mut Inner, src: &dyn Counts, day: i64) {
        let Some((from, to)) = src.span() else {
            return;
        };
        let s = &mut i.state;
        let mut clocks: BTreeMap<String, Clock> = BTreeMap::new();
        let mut n = Numbers::default();
        let mut found = vec![];
        // Whether there was any device, and any account, on the day that is judged.
        let mut heard = [false; 2];
        for k in src.keys() {
            if features(k.kind()).is_empty() {
                continue;
            }
            let at = s.habit(&k);
            let zone = at.map_or(self.zone.clone(), |i| s.habits[i].zone.clone());
            let clock = clocks.entry(zone.clone()).or_insert_with(|| {
                let z = TimeZone::get(&zone).unwrap_or(TimeZone::UTC);
                Clock::new(from, to, &z)
            });
            let Some(life) = Life::of(src, &k, clock, day) else {
                continue;
            };
            heard[usize::from(k.kind() != Kind::Host)] |= life.seen == day - 1;
            let at = match at {
                Ok(i) => i,
                Err(i) => {
                    let Some(h) = Habit::lock(&k, zone, &life, &self.set) else {
                        n.learning += 1;
                        continue;
                    };
                    // Whoever tries a name once, or an address, takes no room.
                    if life.signs < self.set.established_days {
                        n.seldom += 1;
                        continue;
                    }
                    // Nor do names of accounts take that of devices. Nobody who has a place
                    // gives way, however many others come: a stranger could push out what is
                    // locked.
                    let same = s.habits.iter().filter(|x| x.key.kind() == k.kind());
                    if same.count() >= self.set.places {
                        n.without_room[usize::from(k.kind() != Kind::Host)] += 1;
                        continue;
                    }
                    s.habits.insert(i, h);
                    i
                }
            };
            let h = &mut s.habits[at];
            if life.seen > h.seen {
                (h.seen, h.silent) = (life.seen, 0);
            }
            // What was told of these is part of them now, and of nothing else.
            let new = h.relearn(&life, &self.set);
            s.notes.retain(|x| x.key != k || !new.contains(&x.feature));
            let told = [Class::Proved, Class::Loose].map(|c| {
                let is = |x: &Note| x.key == k && class_of(k.kind(), x.feature) == c;
                s.notes.iter().any(is)
            });
            h.refine(&life, day, &self.set, told);
            h.now.clear();
            let Some((items, hours)) = h.compare(&life, day, &self.set) else {
                n.not_enough += 1;
                continue;
            };
            h.now = hours;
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
                    });
                }
            }
        }
        for h in &mut s.habits {
            let heard = heard[usize::from(h.key.kind() != Kind::Host)];
            h.silent += u32::from(heard && h.seen < day - 1);
        }
        // A device without a sign for as long as series are kept: nothing is left to
        // compare. An account that is seen too seldom, or a name that is tried now and then
        // would keep its place for ever; and one that was not seen for twice as long, or
        // whoever makes days unknown would keep it. Nobody goes for days on which the
        // sensor or the store was away.
        let mut gone = |h: &Habit| {
            let had_time = i64::from(h.silent) >= self.kept;
            if h.key.kind() != Kind::Account {
                return had_time && h.seen < day - self.kept;
            }
            let zone = TimeZone::get(&h.zone).unwrap_or(TimeZone::UTC);
            let clock = clocks
                .entry(h.zone.clone())
                .or_insert_with(|| Clock::new(from, to, &zone));
            had_time && h.seen < day - 2 * self.kept || self.too_seldom(src, &h.key, clock, day)
        };
        let gone: Vec<Key> = s
            .habits
            .extract_if(.., |h| gone(h))
            .map(|h| h.key)
            .collect();
        s.notes.retain(|x| !gone.contains(&x.key));
        s.gone += gone.len() as u64;
        n.explained = s.take(&found, day, self.set.hours);
        if n.without_room != [0; 2] {
            s.hand_on(full(n.without_room, self.set.places, day));
        }
        s.day = Some(day);
        i.numbers = Some(n);
        i.changed = true;
    }

    /// Whether an account was surely there on too few of the days for which series are kept.
    /// Not if anything is missing: the sensor was away, the series were lost, or somebody
    /// tried so many names that this one may not have been written down.
    fn too_seldom(&self, src: &dyn Counts, k: &Key, clock: &Clock, day: i64) -> bool {
        // Series are kept by days in UTC, and so not all of the first one here.
        let window = day - self.kept + 2..day;
        let all = src.all_hours(k, Feature::Events);
        let Some(mut days) = all.and_then(|s| clock.days(&s)) else {
            return false;
        };
        days.retain(|d| window.contains(&d.date));
        let signs = days.iter().filter(|d| d.any()).count();
        let known = days.iter().filter(|d| d.whole || d.any()).count();
        known as i64 == window.end - window.start && signs < self.set.established_days as usize
    }

    /// How far off somebody is at present, for each feature that is compared. Empty if
    /// nothing is locked, or too little is known of the last days.
    pub fn present(&self, k: &Key) -> Vec<Hours> {
        let i = self.inner();
        let at = i.state.habit(k).ok();
        at.map_or(vec![], |at| i.state.habits[at].now.clone())
    }

    /// Accepts what was reported of somebody under the rule `rule`, and nothing else: takes
    /// the days from tomorrow on for what is usual, instead of what was locked, for these
    /// features. This and [`Memory::accept_also`] are the only ways to move a reference.
    /// Until there are enough days, the old one stays and what goes beyond what was told is
    /// still found. Only when it returns `Ok` is it done, and in the file. Returns which
    /// features these are, and how far off they are at present.
    pub fn accept(
        &self,
        k: &Key,
        rule: &str,
        who: &str,
        why: &str,
        wall: i64,
    ) -> Result<Vec<Hours>, String> {
        self.move_to(k, (who, why), wall, |s| {
            let all = s.told_as(k, rule);
            if all.is_empty() {
                return Err(format!("nothing was reported of {k} as {rule}"));
            }
            Ok(all)
        })
    }

    /// The day from which something is learned anew of somebody. If this is not tomorrow when
    /// it was just accepted, the clock of this machine is wrong.
    pub fn learns_from(&self, k: &Key) -> Option<String> {
        let i = self.inner();
        let h = &i.state.habits[i.state.habit(k).ok()?];
        let from = h.locked.iter().filter_map(|l| l.anew).max();
        from.map(|d| date(d * DAY))
    }

    /// The rules under which something was reported of somebody that goes on, so that
    /// [`Memory::accept`] can take it.
    pub fn told(&self, k: &Key) -> Vec<&'static str> {
        self.inner().state.told(k)
    }

    /// The same for features that are named one by one, whether or not they were
    /// reported. [`Memory::present`] shows first how far off they are. If this is not
    /// known, nothing is accepted.
    pub fn accept_also(
        &self,
        k: &Key,
        named: &[Feature],
        who: &str,
        why: &str,
        wall: i64,
    ) -> Result<Vec<Hours>, String> {
        self.move_to(k, (who, why), wall, |s| {
            let now = s.habit(k).map_or(&[][..], |i| &s.habits[i].now);
            if let Some(f) = named.iter().find(|f| !now.iter().any(|h| h.feature == **f)) {
                return Err(format!(
                    "how far off {k} is with {} is not known",
                    name_of(*f)
                ));
            }
            if named.is_empty() {
                return Err("nothing is named that is to be accepted".into());
            }
            Ok(named.to_vec())
        })
    }

    fn move_to(
        &self,
        k: &Key,
        (who, why): (&str, &str),
        wall: i64,
        which: impl Fn(&State) -> Result<Vec<Feature>, String>,
    ) -> Result<Vec<Hours>, String> {
        let clean = |s: &str| tw_event::clean(s.trim(), WORDS);
        let (who, why) = (clean(who), clean(why));
        if who.is_empty() || why.is_empty() {
            return Err("who accepts it and why has to be said".into());
        }
        let mut i = self.inner();
        let before = i.state.clone();
        let s = &mut i.state;
        let Ok(at) = s.habit(k) else {
            return Err(format!(
                "nothing is locked for {k}, so there is nothing to accept"
            ));
        };
        let which = which(s)?;
        let h = &mut s.habits[at];
        let zone = TimeZone::get(&h.zone).map_err(|e| e.to_string())?;
        let today = date_of(wall, &zone);
        // The day after the last one that is judged is today, or before it if days are still to
        // be made up for. Somewhere it is another day already.
        let judged = s.day.unwrap_or(i64::MIN);
        if today < judged.saturating_sub(1) {
            return Err(format!(
                "nothing was accepted: the clock of this machine says {}, and the days before {} are judged already. Set it right first. If it is right and was ahead before, let the engine run for a minute",
                date(today * DAY),
                date(judged * DAY)
            ));
        }
        let from = today.max(judged) + 1;
        let mine = h.locked.iter_mut().filter(|l| which.contains(&l.feature));
        mine.for_each(|l| l.anew = Some(from));
        let mut what = h.now.clone();
        what.retain(|n| which.contains(&n.feature));
        s.accepted.push(Accepted {
            key: k.clone(),
            at: wall,
            who,
            why,
            what: what.clone(),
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
        Ok(what)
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
        json!({
            "judged_to": s.day.map(|d| date(d * DAY)),
            "waits_for": i.waits,
            "locked": s.habits.len(),
            "series_locked": {"first": locked[0], "four_weeks": locked[1], "by_hour_of_the_week": locked[2]},
            "learning_anew": s.habits.iter().filter(|h| h.locked.iter().any(|l| l.anew.is_some())).count(),
            "last_day": i.numbers.map(|n| json!({
                "learning": n.learning,
                "too_little_known": n.not_enough,
                "too_seldom": n.seldom,
                "without_room": n.without_room[0],
                "accounts_without_room": n.without_room[1],
                "changed": n.changed[0],
                "changed_unproved": n.changed[1],
                "less": n.less,
                "explained": n.explained,
            })),
            "accepted": s.accepted.len() as u64 + s.accepted_before,
            "gone": s.gone,
            "left_out": {"devices": s.left_out[0], "accounts": s.left_out[1], "accepted": s.left_out[2]},
            "reports_waiting": s.reports.len(),
            "not_told": s.not_told,
            "write_errors": i.write_errors,
            "bad_files": i.bad_files,
        })
    }
}

/// The series as they are in the files. None are needed to know who is left out.
fn files(state: &Path, series: &crate::Settings, site: &Site) -> Result<Store, String> {
    if state.join("series").is_dir() {
        return read_series(state, series.clone(), site.clone());
    }
    Ok(Store::new(series.clone(), site.clone()))
}

impl Hours {
    /// For people, with the name an order needs.
    pub fn text(&self) -> String {
        format!(
            "{} ({}): {} hours of the last 14 days above what is usual, {} below",
            name_of(self.feature),
            self.feature.name(),
            self.above,
            self.below
        )
    }
}

/// What is locked and how far off everybody is, for somebody to look at; and who accepted
/// a change, when and why. One line for each whose name contains `only`, and everything if it
/// is that name or its address. Reads the file and changes nothing, also while an engine
/// runs.
pub fn habits(
    state: &Path,
    set: &Settings,
    series: &crate::Settings,
    site: &Site,
    only: &str,
) -> Result<String, String> {
    use std::fmt::Write;
    let path = state.join(FILE);
    let s = read(&path)?.ok_or_else(|| format!("cannot understand {}", path.display()))?;
    // Whoever was named a guest since then is not shown.
    let (m, _) = Memory::of(path, set.clone(), s, &files(state, series, site)?, 0)?;
    let i = m.inner();
    let s = &i.state;
    let own = match only.split_once(' ') {
        Some(("host", a)) => Key::from_entity(a),
        Some(("account", a)) => Key::from_entity(&format!("account:{a}")),
        _ => Key::from_entity(only),
    };
    let whole = |k: &Key| own.as_ref() == Some(k);
    // Whoever names one address means no other one that begins like it.
    let is = |k: &Key| {
        own.as_ref()
            .map_or(k.to_string().contains(only), |o| o == k)
    };
    let mut out = String::new();
    match s.day {
        Some(d) => writeln!(out, "judged up to {}", date(d * DAY)),
        None => writeln!(out, "no day is judged yet"),
    }
    .ok();
    if let Some(k) = own.as_ref().filter(|k| s.habit(k).is_err()) {
        let _ = writeln!(out, "{k}: nothing is locked");
    }
    for h in s.habits.iter().filter(|h| is(&h.key)) {
        let Some(l) = h.locked.first() else { continue };
        let day = |d: i64| date(d * DAY);
        let _ = write!(
            out,
            "{}: locked with {} days from {} to {}",
            h.key,
            l.first.days,
            day(l.first.from),
            day(l.first.to)
        );
        let told = s.told(&h.key);
        if !told.is_empty() {
            let _ = write!(out, "; reported as {}", told.join(" and "));
        }
        if let Some(from) = h.locked.iter().filter_map(|l| l.anew).max() {
            let _ = write!(out, "; learning anew from {} on", day(from));
        }
        out.push('\n');
        if whole(&h.key) {
            if h.now.is_empty() {
                out += "  too little is known of the last days to say how far off it is\n";
            }
            for n in &h.now {
                let _ = writeln!(out, "  {}", n.text());
            }
        }
    }
    for a in s.accepted.iter().filter(|a| is(&a.key)) {
        let what: Vec<String> = a.what.iter().map(|h| h.feature.name()).collect();
        let _ = writeln!(
            out,
            "{}: accepted at {} by {}: {} ({})",
            a.key,
            date(a.at / MINUTE * MINUTE),
            a.who,
            a.why,
            what.join(", ")
        );
    }
    Ok(out)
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
