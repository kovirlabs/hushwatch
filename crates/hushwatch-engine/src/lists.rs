//! Holds what a machine of the home does against lists of known bad marks: addresses,
//! names, certificates and the like. The lists and what a hit is worth are in `tw-marks`;
//! this asks it about each event and tells what came of it. **Log only:** a hit is a
//! report and evidence for reflex. `tw-respond` hears nothing of it.
//!
//! **Lists stay apart.** A report is about one machine, one list and one day, and names the
//! list. That another list has the same mark makes nothing stronger. Whether a hit is a
//! vote is decided by its kind, by who called whom and by whether they really talked;
//! nobody is given a number, and no limit of another part moves.
//!
//! **One connection is one.** Several events tell of it, from several tools. They are known
//! by their Community ID and counted once. More of a day are counted in the same report; it
//! is told again when there are twice as many, when a weak one is followed by one that
//! counts, and once the day is over.
//!
//! **What is certain stays apart from what proves little**, for anybody can forge packets with
//! a listed sender. Each has its own limit of reports for a day, and inside a report its own
//! number, marks, events and connections that are known again. So forged ones cannot take the
//! room of a certain one, nor be counted as one.
//!
//! **Who is left out:** guests, also at the other end, the sources that no rule looks at,
//! and whatever has no machine of the home in it. They are only counted.
//!
//! **A new list** is read by a thread of its own, beside the one that is in use, and then
//! put in its place in one step. No event waits for the disk or for the reading.
//!
//! **Lists that are missing, damaged or old** stop nothing. The status says for each what is
//! the matter, and once a day a report does, if somebody has to look after it.
//!
//! **What was found is kept** in a file, with the number of the last line that was taken
//! in, and is there before it is reported. After a crash nothing is lost or counted twice.

use crate::config::Config;
use crate::index::now_micros;
use crate::platform::open_plain;
use crate::profiles::{Clock, DAY, KEPT, SAVE, SECOND, again, even, guest_at};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tw_device::{Guests, time_of};
use tw_event::{Event, clean};
use tw_key::EntityId;
use tw_marks::{
    Exchange, Format, Hit, List, ListStatus, Matcher, NEVER_FETCHED, Origin, Store, TOO_LARGE,
    Wanted, Way, Worth,
};
use tw_rules::{Confidence, Detection};

/// Days that the status tells of.
const DAYS: usize = 31;
/// Marks that are named in a report, and events shown in it.
const MARKS: usize = 10;
const SHOWN: usize = 3;
/// Connections of a report that are known again.
const CONNECTIONS: usize = 64;
/// Largest file of what was found.
const LARGEST: u64 = 64 << 20;
/// A list that nobody has fetched yet is a problem after this long.
const PATIENCE: Duration = Duration::from_secs(3600);

/// The settings, `[lists]` in the engine's configuration.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    pub enabled: bool,
    /// The folder with the fetched lists. It is only read, and need not be there.
    pub dir: PathBuf,
    /// The lists in it. By default those that `hushwatch-lists` fetches.
    pub feeds: Vec<List>,
    /// So often it is looked up whether a list has changed.
    pub refresh_secs: u64,
    /// A list that its source has not confirmed for longer is called too old. It is still
    /// used: each entry has an end of its own.
    pub old_after_hours: u32,
    /// Reports in a day, those that count as a vote and the others apart. What is beyond is
    /// only counted.
    pub reports_per_day: usize,
    /// How the lists are read and what a hit is worth, see [`tw_marks::Settings`].
    pub marks: tw_marks::Settings,
}

impl Default for Settings {
    fn default() -> Self {
        let one = |(name, format): (&str, Format)| List {
            name: name.into(),
            format,
        };
        Settings {
            enabled: false,
            dir: "/lists".into(),
            feeds: tw_marks::OPEN_LISTS.into_iter().map(one).collect(),
            refresh_secs: 60,
            old_after_hours: 48,
            reports_per_day: 50,
            marks: tw_marks::Settings::default(),
        }
    }
}

impl Settings {
    pub fn check(&self) -> Result<(), String> {
        if !(1..=500).contains(&self.reports_per_day) {
            return Err("reports_per_day must be 1 to 500".into());
        }
        if !(1..=3600).contains(&self.refresh_secs) {
            return Err("refresh_secs must be 1 to 3600".into());
        }
        if !(1..=24 * 365).contains(&self.old_after_hours) {
            return Err("old_after_hours must be 1 to 8760".into());
        }
        if !self.marks.lists.is_empty() {
            return Err("the lists are named in `feeds`, not under marks".into());
        }
        if !self.marks.internal.is_empty() {
            return Err("the networks of the home are named in [rules] internal".into());
        }
        self.all(&[]).check()
    }

    fn all(&self, internal: &[IpNet]) -> tw_marks::Settings {
        tw_marks::Settings {
            lists: self.feeds.clone(),
            internal: internal.to_vec(),
            ..self.marks.clone()
        }
    }

    fn store(&self, state: &Path, internal: &[IpNet]) -> Result<Store, String> {
        // Beside the engine's own files, so that who fetches cannot write in it.
        Store::reading(&self.dir, &state.join("lists"), self.all(internal))
            .map_err(|e| format!("[lists] {e}"))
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

/// What a machine had to do with a list on a day.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Found {
    day: i64,
    host: IpAddr,
    list: String,
    origin: Known,
    /// When the first one was. No other one of this host has the same.
    at: i64,
    /// Connections that are a vote, and those that prove little.
    sure: Part,
    weak: Part,
    /// How many of each were reported, and when the last one came in.
    told: (u64, u64),
    changed: i64,
}

/// Connections of one kind in a report. The two kinds know nothing of each other, because
/// anybody can forge the second.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct Part {
    n: u64,
    /// What was seen first, in words.
    what: String,
    /// By these a connection is known again, the latest last.
    connections: VecDeque<String>,
    marks: BTreeSet<String>,
    more_marks: bool,
    events: Vec<Value>,
}

impl Part {
    fn knows(&self, connection: &str) -> bool {
        self.connections.iter().any(|c| c == connection)
    }

    /// Takes in another connection.
    fn add(&mut self, connection: &str, what: String, event: Value) {
        if self.connections.len() >= CONNECTIONS {
            self.connections.pop_front();
        }
        self.connections.push_back(connection.into());
        self.n += 1;
        if self.what.is_empty() {
            self.what = what;
        }
        if self.events.len() < SHOWN {
            self.events.push(event);
        }
    }

    /// Takes out a connection that has turned out to be of the other kind.
    fn forget(&mut self, connection: &str) {
        if !self.knows(connection) {
            return;
        }
        self.connections.retain(|c| c != connection);
        self.n = self.n.saturating_sub(1);
        if self.n == 0 {
            *self = Part::default();
        }
    }

    fn mark(&mut self, m: &str) {
        if self.marks.len() < MARKS {
            self.marks.insert(m.into());
        } else if !self.marks.contains(m) {
            self.more_marks = true;
        }
    }
}

/// Whose list it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Known {
    Feed,
    Own,
}

/// How a list is, in the status. All but the first two are reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Good,
    Empty,
    NeverFetched,
    Gone,
    Damaged,
    TooLarge,
    ClockWrong,
    TooOld,
    NewerOnesRefused,
}

impl State {
    pub const ALL: [State; 9] = [
        State::Good,
        State::Empty,
        State::NeverFetched,
        State::Gone,
        State::Damaged,
        State::TooLarge,
        State::ClockWrong,
        State::TooOld,
        State::NewerOnesRefused,
    ];

    pub fn name(self) -> &'static str {
        match self {
            State::Good => "good",
            State::Empty => "empty",
            State::NeverFetched => "never_fetched",
            State::Gone => "gone",
            State::Damaged => "damaged",
            State::TooLarge => "too_large",
            State::ClockWrong => "clock_wrong",
            State::TooOld => "too_old",
            State::NewerOnesRefused => "newer_ones_refused",
        }
    }
}

type Key = (i64, IpAddr, String);

impl Found {
    fn key(&self) -> Key {
        (self.day, self.host, self.list.clone())
    }

    /// Whether it is a vote. Once it is, it stays one.
    fn vote(&self) -> bool {
        self.sure.n > 0
    }

    fn due(&self, wall: i64) -> bool {
        let more = |n, told| again(n, told, self.day, self.changed, wall);
        more(self.sure.n, self.told.0) || more(self.weak.n, self.told.1)
    }

    fn untold(&self) -> bool {
        self.sure.n > self.told.0 || self.weak.n > self.told.1
    }

    /// Takes in a hit. Several events and hits of one connection are one, and it is certain if
    /// one of them is.
    fn take(&mut self, h: &Hit, e: &Event, connection: &str) {
        let mark = match h.what.is_empty() {
            true => h.mark.clone(),
            false => format!("{} ({})", h.mark, h.what),
        };
        if h.worth == Worth::Vote {
            self.weak.forget(connection);
            self.sure.mark(&mark);
            if !self.sure.knows(connection) {
                self.sure.add(connection, in_words(h), shown(e, h));
            }
        } else {
            self.weak.mark(&mark);
            if !self.sure.knows(connection) && !self.weak.knows(connection) {
                self.weak.add(connection, in_words(h), shown(e, h));
            }
        }
    }

    fn report(&self) -> Detection {
        let list = match self.origin {
            Known::Feed => format!("the list \"{}\"", self.list),
            Known::Own => "your own list".into(),
        };
        // What leads is certain, if there is anything that is.
        let (first, besides) = match (self.vote(), self.weak.n) {
            (false, _) => (&self.weak, String::new()),
            (true, 0) => (&self.sure, String::new()),
            (true, n) => (
                &self.sure,
                format!(
                    " Beside that, {n} more had something on this list in them and prove little."
                ),
            ),
        };
        let often = match first.n {
            1 => String::new(),
            n => format!(" There were {n} connections like this on this day."),
        };
        // The certain ones first. As they are, without a word on what they prove: the index
        // tells by them whether a later report says all that an earlier one did.
        let weak = self.weak.marks.difference(&self.sure.marks);
        let mut values: Vec<String> = self.sure.marks.iter().chain(weak).cloned().collect();
        if self.sure.more_marks || self.weak.more_marks {
            values.push("and others".into());
        }
        let events = self.sure.events.iter().chain(&self.weak.events);
        // Both together: this number only grows, also when a weak one turns out to be certain,
        // and the index keeps the larger one. The certain ones are the weight.
        let all = self.sure.n.saturating_add(self.weak.n);
        Detection {
            rule: "list_hit",
            confidence: match self.vote() {
                true => Confidence::Medium,
                false => Confidence::Low,
            },
            entity: EntityId::address(self.host).to_string(),
            ts_micros: self.at,
            summary: format!(
                "{} had to do with something on {list}: {}.{often}{besides} Nothing was done, and nobody was asked to do anything",
                self.host, first.what
            ),
            counted: "connections with something on this list, certain or not",
            observed: usize::try_from(all).unwrap_or(usize::MAX),
            threshold: 1,
            window_secs: DAY / SECOND,
            weight: vec![self.sure.n],
            values,
            evidence: events.take(SHOWN).cloned().collect(),
        }
    }
}

/// What happened on a day. For the status, so numbers only.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Day {
    /// Reports, and of these the ones with a vote.
    reports: usize,
    votes: usize,
    /// Hits for which there was no room in a report. An event can have one for each list.
    more: u64,
    more_told: u64,
    changed: i64,
}

/// The file.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Stored {
    guests: Guests,
    lines: BTreeMap<String, u64>,
    found: Vec<Found>,
    days: BTreeMap<i64, Day>,
    /// The day on which problems of the lists were last reported, and which.
    trouble: (i64, BTreeSet<String>),
}

#[derive(Default)]
struct Inner {
    /// Without `found`, which is beside it.
    kept: Stored,
    found: BTreeMap<Key, Found>,
    clock: Clock,
    /// Since the start.
    left_out: BTreeMap<&'static str, u64>,
    seen_before: u64,
    /// What is the matter with the lists, as of the last look.
    problems: Vec<Problem>,
    looked: Option<i64>,
    unsaved: Option<Instant>,
    writing: Option<Instant>,
    hurry: bool,
    save_errors: u64,
}

#[derive(Clone, Debug, PartialEq)]
struct Problem {
    /// The list and its state.
    key: String,
    text: String,
}

pub struct Book {
    file: PathBuf,
    set: Settings,
    site: Site,
    store: Store,
    /// Asked about each event. Held for one event, or to exchange the lists.
    matcher: Mutex<Matcher>,
    /// Where lists are read. Only [`Book::refresh`] holds it.
    loader: Mutex<Matcher>,
    started: Instant,
    inner: Mutex<Inner>,
}

/// Reports that were handed out, to be called told once they are stored.
#[derive(Debug, Default)]
pub struct Handed {
    pub reports: Vec<Detection>,
    /// With when it began, and how many there were that are certain and that prove little.
    told: Vec<(Key, i64, (u64, u64))>,
    more: Vec<(i64, u64)>,
    trouble: Option<(i64, BTreeSet<String>)>,
}

/// One event, for [`Book::see`].
pub struct Line<'a> {
    pub input: &'a str,
    pub number: u64,
    pub event: &'a Event,
    /// What [`Book::look`] found in it.
    pub hits: &'a [Hit],
}

fn says(p: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", p.display())
}

fn within(nets: &[IpNet], a: IpAddr) -> bool {
    nets.iter().any(|n| n.contains(&a))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn file_in(state: &Path) -> PathBuf {
    state.join("lists.json")
}

/// The book, if it is switched on. If not, a file from before is removed: it tells what
/// machines did, and nobody would keep it in order. The owner's own list stays.
pub fn open(cfg: &Config) -> Result<Option<Book>, String> {
    if !cfg.lists.enabled {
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
    };
    let (wall, now) = (now_micros(), Instant::now());
    Book::open(&cfg.state, cfg.lists.clone(), site, wall, now).map(Some)
}

/// What is in the file. `None` if there is none.
fn read(file: &Path) -> Result<Option<Vec<u8>>, String> {
    let f = match open_plain(file) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        // Not being allowed to read is no reason to forget everything.
        r => r.map_err(|e| says(file, e))?,
    };
    let mut b = vec![];
    let n = f.take(LARGEST + 1).read_to_end(&mut b);
    if n.map_err(|e| says(file, e))? as u64 > LARGEST {
        return Err(says(file, "larger than it can be"));
    }
    Ok(Some(b))
}

impl Book {
    /// Opens `lists.json` in `state`, and reads the lists. That they are missing or
    /// damaged is no error.
    pub fn open(
        state: &Path,
        set: Settings,
        site: Site,
        wall: i64,
        now: Instant,
    ) -> Result<Book, String> {
        std::fs::create_dir_all(state).map_err(|e| says(state, e))?;
        let store = set.store(state, &site.internal)?;
        let file = file_in(state);
        let mut unsaved = None;
        let mut kept = match read(&file)? {
            None => Stored::default(),
            Some(b) => serde_json::from_slice(&b).or_else(|_| {
                // It may name guests.
                let gone = match site.guests.any() {
                    true => std::fs::remove_file(&file),
                    false => std::fs::rename(&file, file.with_extension("bad")),
                };
                eprintln!(
                    "hushwatch-engine: cannot understand {}; who had to do with something on a list until now is lost",
                    file.display()
                );
                gone.map(|()| Stored::default()).map_err(|e| says(&file, e))
            })?,
        };
        if !kept.guests.covers(&site.guests) {
            // Nobody can tell any more whether one of these was a guest.
            if !kept.found.is_empty() {
                eprintln!(
                    "hushwatch-engine: other guests are named than before; who had to do with something on a list until now is forgotten"
                );
            }
            kept.found.clear();
            unsaved = Some(now);
        }
        kept.guests = site.guests.clone();
        let found = std::mem::take(&mut kept.found).into_iter();
        let found = found.map(|f| (f.key(), f)).collect();
        let loader = store.load(wall);
        let mut matcher = Matcher::new(set.all(&site.internal))?;
        drop(matcher.take(loader.lists()));
        let b = Book {
            file,
            set,
            site,
            store,
            matcher: Mutex::new(matcher),
            loader: Mutex::new(loader),
            started: now,
            inner: Mutex::new(Inner {
                kept,
                found,
                hurry: unsaved.is_some(),
                unsaved,
                ..Inner::default()
            }),
        };
        b.judge(wall, now);
        Ok(b)
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        lock(&self.inner)
    }

    /// The number of the last line of this input that was taken in.
    pub fn last_line(&self, input: &str) -> u64 {
        self.lock().kept.lines.get(input).copied().unwrap_or(0)
    }

    /// How long to wait between two calls of [`Book::refresh`].
    pub fn pause(&self) -> Duration {
        Duration::from_secs(self.set.refresh_secs)
    }

    /// Reads the lists that have changed, beside those in use, and exchanges them. For a
    /// thread of its own: it can take seconds, and no event waits for it.
    pub fn refresh(&self, wall: i64, now: Instant) {
        let mut loader = lock(&self.loader);
        self.store.refresh(&mut loader, wall);
        let new = loader.lists();
        drop(loader);
        let old = lock(&self.matcher).take(new);
        // Not before the lock is free again: to let go of a long list takes time.
        drop(old);
        self.judge(wall, now);
    }

    /// The status of the lists, each with its state in a word. Without the lock: it looks at
    /// all marks. `ran` is how long this runs.
    fn lists(&self, wall: i64, ran: Duration) -> (Vec<Value>, Vec<Problem>, tw_marks::Counts) {
        let (lists, counts) = {
            let m = lock(&self.matcher);
            (m.lists(), m.counts().clone())
        };
        let s = lists.status(wall, tw_marks::Counts::default());
        let names = self.set.feeds.iter().map(|l| &*l.name);
        let (mut all, mut problems) = (vec![], vec![]);
        for name in names.chain([tw_marks::LOCAL]) {
            let there = s.lists.iter().find(|l| l.name == name);
            let missing = s.missing.get(name);
            let (refused, fetched) = (s.refused.get(name), s.fetched.get(name));
            let was_there = fetched.is_some_and(|f| f.good_at.is_some());
            let state = self.state(there, missing, refused.is_some(), was_there);
            let mut bad = |what: &str, text: String| {
                problems.push(Problem {
                    key: format!("{name} {what}"),
                    text: format!("{name}: {text}"),
                });
            };
            let use_ = match there {
                Some(_) => "the last good one is still used",
                None => "nothing is compared with it",
            };
            // Every state is named here, so that a new one cannot be forgotten.
            let matter = match state {
                State::Good | State::Empty => None,
                State::NeverFetched if ran < PATIENCE => None,
                State::NeverFetched => {
                    Some("it was never fetched; see whether hushwatch-lists runs".into())
                }
                State::Gone => Some(format!("its file is gone; {use_}")),
                State::Damaged => Some(format!(
                    "it cannot be used ({}); {use_}",
                    missing.map_or("", |m| m.as_str())
                )),
                State::TooLarge => Some(format!(
                    "the newest one is not used, {}; {use_}",
                    missing.map_or("", |m| m.as_str())
                )),
                // Told below, whatever else is the matter.
                State::ClockWrong | State::TooOld | State::NewerOnesRefused => None,
            };
            if let Some(text) = matter {
                bad(state.name(), text);
            }
            if there.is_some_and(|l| l.clock_wrong) {
                bad(
                    State::ClockWrong.name(),
                    "its date lies ahead of this machine's clock, so nobody knows how old it is: the clock is wrong, or was when it was fetched; it is still used".into(),
                );
            }
            if let Some(l) = there.filter(|l| self.too_old(l)) {
                let hours = l.age_secs / 3600;
                bad(
                    State::TooOld.name(),
                    format!("its source has not confirmed it for {hours} hours; {use_}"),
                );
            }
            if let Some(n) = refused {
                let why = n.why.and_then(|w| serde_json::to_value(w).ok());
                let why = why.as_ref().and_then(Value::as_str).unwrap_or("no reason");
                bad(
                    "refused",
                    format!("newer ones were not taken ({why}); {use_}"),
                );
            }
            if let Some(f) = fetched.filter(|f| f.refused) {
                let why = f.problem.as_deref().unwrap_or("no reason given");
                bad(
                    "not_given",
                    format!("its source does not give it out: {why}"),
                );
            }
            all.push(json!({
                "name": name,
                "state": state.name(),
                "why": missing.filter(|m| *m != NEVER_FETCHED),
                "list": there,
                "newer_ones_refused": refused,
                "fetching": fetched,
            }));
        }
        (all, problems, counts)
    }

    /// Nobody has confirmed it for long. The owner confirms his own.
    fn too_old(&self, l: &ListStatus) -> bool {
        l.origin == Origin::Feed && l.age_secs > i64::from(self.set.old_after_hours) * 3600
    }

    /// The worst that is the matter. `was_there`: who fetches says that there was one.
    fn state(
        &self,
        there: Option<&ListStatus>,
        missing: Option<&String>,
        refused: bool,
        was_there: bool,
    ) -> State {
        match (there, missing) {
            (_, Some(m)) if m.starts_with(TOO_LARGE) => State::TooLarge,
            (_, Some(m)) if m != NEVER_FETCHED => State::Damaged,
            (None, _) if !was_there => State::NeverFetched,
            // Somebody took it away.
            (None, _) | (Some(_), Some(_)) => State::Gone,
            (Some(l), _) if l.clock_wrong => State::ClockWrong,
            (Some(l), _) if self.too_old(l) => State::TooOld,
            _ if refused => State::NewerOnesRefused,
            (Some(l), _) if l.report.entries == 0 => State::Empty,
            _ => State::Good,
        }
    }

    /// Notes what is the matter with the lists, and says it once.
    fn judge(&self, wall: i64, now: Instant) {
        let ran = now.saturating_duration_since(self.started);
        let (_, problems, _) = self.lists(wall, ran);
        let mut i = self.lock();
        for p in &problems {
            // The number of hours changes, the matter does not.
            if !i.problems.iter().any(|o| o.key == p.key) {
                eprintln!("hushwatch-engine: [lists] {}", p.text);
            }
        }
        i.problems = problems;
        i.looked = Some(wall);
    }

    /// Everything in an event that is on a list and about a machine of the home. The best
    /// comes first. `wall` is this machine's clock.
    pub fn look(&self, e: &Event, wall: i64) -> Vec<Hit> {
        let hits = lock(&self.matcher).look(e, wall);
        let Some(first) = hits.first() else {
            return hits;
        };
        // All hits of an event are about the same machine.
        let ends = e.flow.map(|f| [f.src_ip, f.dst_ip]).into_iter().flatten();
        let mut all = ends.chain(first.host);
        let guest = |a: IpAddr| guest_at(&self.site.internal, &self.site.guests, e, a);
        let why = if all.any(guest) {
            "guests"
        } else if first.host.is_none() {
            "nobody_at_home"
        } else if first
            .host
            .is_some_and(|a| within(&self.site.ignore, a.to_canonical()))
        {
            "ignored_sources"
        } else {
            return hits;
        };
        *self.lock().left_out.entry(why).or_default() += 1;
        vec![]
    }

    /// Takes in what [`Book::look`] found in an event. `wall` is when it was read, or for an
    /// old line when it was written.
    pub fn see(&self, line: Line, wall: i64, now: Instant) {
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
        if line.hits.is_empty() {
            return;
        }
        i.unsaved.get_or_insert(now);
        let at = time_of(e, wall);
        let connection = connection(e).unwrap_or_else(|| format!("{} {}", line.input, line.number));
        for h in line.hits {
            if let Some(host) = h.host {
                self.note(i, h, host.to_canonical(), e, &connection, (at, wall));
            }
        }
    }

    fn note(
        &self,
        i: &mut Inner,
        h: &Hit,
        host: IpAddr,
        e: &Event,
        connection: &str,
        (at, wall): (i64, i64),
    ) {
        let vote = h.worth == Worth::Vote;
        let day = at.div_euclid(DAY);
        let key = (day, host, h.list.clone());
        if let Some(f) = i.found.get_mut(&key) {
            f.changed = wall;
            let before = f.vote();
            f.take(h, e, connection);
            if f.vote() && !before {
                i.kept.days.entry(day).or_default().votes += 1;
            }
            i.few_days();
            return;
        }
        // Apart, so that nobody can use up the room for what is sure with forged packets.
        let all = i.found.values();
        let same = all.filter(|f| (f.day, f.vote()) == (day, vote)).count();
        let today = i.kept.days.entry(day).or_default();
        today.changed = wall;
        if same >= self.set.reports_per_day {
            today.more += 1;
            i.few_days();
            return;
        }
        today.reports += 1;
        today.votes += usize::from(vote);
        // The index tells reports of a host apart by their time.
        let mut first = at;
        while (i.found.values()).any(|f| f.host == host && f.at == first) {
            first += 1;
        }
        let mut f = Found {
            day,
            host,
            list: h.list.clone(),
            origin: match h.origin {
                Origin::Feed => Known::Feed,
                Origin::Local => Known::Own,
            },
            at: first,
            sure: Part::default(),
            weak: Part::default(),
            told: (0, 0),
            changed: wall,
        };
        f.take(h, e, connection);
        i.found.insert(key, f);
        i.few_days();
    }

    /// Saves if it is due; `all` is for the end.
    pub fn work(&self, wall: i64, now: Instant, all: bool) {
        let mut i = self.lock();
        // A clock that jumps ahead and comes back must not make it forget what was told.
        if even(&mut i.clock, wall, now) {
            let before = i.found.len();
            let today = wall.div_euclid(DAY);
            i.found.retain(|_, f| today - f.day <= KEPT || f.untold());
            if i.found.len() < before {
                i.unsaved.get_or_insert(now);
            }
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
            h.told.push((k.clone(), f.at, (f.sure.n, f.weak.n)));
            h.reports.push(f.report());
        }
        let network = |rule, day: i64, summary, counted, n: u64, values| Detection {
            rule,
            confidence: Confidence::Low,
            entity: "network".into(),
            ts_micros: day * DAY,
            summary,
            counted,
            observed: usize::try_from(n).unwrap_or(usize::MAX),
            threshold: 1,
            window_secs: DAY / SECOND,
            weight: vec![],
            values,
            evidence: vec![],
        };
        for (day, d) in &i.kept.days {
            if d.more == 0 || !again(d.more, d.more_told, *day, d.changed, wall) {
                continue;
            }
            h.more.push((*day, d.more));
            let text = format!(
                "{} more hits on lists on this day, beyond the {} reports for which there is room",
                d.more, self.set.reports_per_day
            );
            let counted = "hits without a report of their own";
            h.reports
                .push(network("list_hits", *day, text, counted, d.more, vec![]));
        }
        let today = wall.div_euclid(DAY);
        let (day, told) = &i.kept.trouble;
        let new = |p: &Problem| *day != today || !told.contains(&p.key);
        if i.problems.iter().any(new) {
            let mut keys: BTreeSet<String> = i.problems.iter().map(|p| p.key.clone()).collect();
            if *day == today {
                // The index keeps the report with more in it.
                keys.extend(told.iter().cloned());
            }
            let text = format!(
                "Something is the matter with the lists of known bad marks, so what is on them may not be noticed. {}",
                i.problems.first().map_or("", |p| &p.text)
            );
            let values = i.problems.iter().map(|p| p.text.clone()).collect();
            let n = keys.len() as u64;
            h.reports.push(network(
                "list_trouble",
                today,
                text,
                "problems on this day",
                n,
                values,
            ));
            h.trouble = Some((today, keys));
        }
        h
    }

    /// The reports are in the index.
    pub fn stored(&self, h: Handed, now: Instant) {
        if h.reports.is_empty() {
            return;
        }
        let mut i = self.lock();
        for (k, at, n) in h.told {
            if let Some(f) = i.found.get_mut(&k).filter(|f| f.at == at) {
                f.told = n;
            }
        }
        for (day, n) in h.more {
            if let Some(d) = i.kept.days.get_mut(&day) {
                d.more_told = n;
            }
        }
        if let Some(t) = h.trouble {
            i.kept.trouble = t;
        }
        i.unsaved.get_or_insert(now);
    }

    /// Without the lock: the disk may be slow.
    fn save(&self, bytes: serde_json::Result<Vec<u8>>) -> bool {
        let r = bytes.map_err(io::Error::from).and_then(|b| self.write(&b));
        let mut i = self.lock();
        let since = i.writing.take();
        if let Err(e) = &r {
            eprintln!("hushwatch-engine: cannot save who had to do with something on a list: {e}");
            i.save_errors += 1;
            // What came in meanwhile is later.
            i.unsaved = since;
        }
        r.is_ok()
    }

    /// Writes the file in one step, and through no link that waits there.
    fn write(&self, bytes: &[u8]) -> io::Result<()> {
        let new = self.file.with_extension("new");
        match std::fs::remove_file(&new) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut f = File::create_new(&new)?;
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

    /// Numbers only, and what is the matter with a list: no mark and no address.
    pub fn status(&self, wall: i64) -> Value {
        let (lists, _, counts) = self.lists(wall, Duration::ZERO);
        let i = self.lock();
        let day = |d: i64| {
            let t = jiff::Timestamp::from_microsecond(d.saturating_mul(DAY)).unwrap_or_default();
            t.strftime("%Y-%m-%d").to_string()
        };
        let days: BTreeMap<String, &Day> = i.kept.days.iter().map(|(d, x)| (day(*d), x)).collect();
        json!({
            "mode": "log-only",
            "lists": lists,
            "looked_secs_ago": i.looked.map(|t| wall.saturating_sub(t) / SECOND),
            "events": counts,
            "days": days,
            "left_out": i.left_out,
            "seen_before": i.seen_before,
            "reports_waiting": i.found.values().filter(|f| f.told == (0, 0)).count(),
            "save_errors": i.save_errors,
        })
    }
}

impl Inner {
    fn few_days(&mut self) {
        while self.kept.days.len() > DAYS {
            self.kept.days.pop_first();
        }
    }
}

fn pack(i: &mut Inner) -> serde_json::Result<Vec<u8>> {
    i.kept.found = i.found.values().cloned().collect();
    let b = serde_json::to_vec(&i.kept);
    i.kept.found.clear();
    i.writing = i.unsaved.take();
    i.hurry = false;
    b
}

/// By this the events of one connection are known, whichever tool wrote them.
fn connection(e: &Event) -> Option<String> {
    let own = || tw_key::community_id(e.flow.as_ref()?).ok();
    let id = own().or_else(|| e.reported_community_id.clone());
    id.map(|c| clean(&c, 64))
}

/// Why a hit is no vote.
fn why(code: &str) -> &str {
    match code {
        "not_completed" => "nobody is seen to have answered",
        "datagram" => "somebody else can forge this",
        "only_asked" => "it only asked for the name",
        "exchange_unknown" => "the source does not say whether there was an answer",
        "called_from_outside" => "it was called from outside, and anybody can do that",
        "both_inside" => "both ends are inside",
        "both_outside" => "both ends are outside",
        "direction_unknown" => "it is not known who began",
        "compromised_site" => "it is an ordinary site that somebody broke into",
        "other_port" => "the list names another port of this address",
        "address" => "the list names no port",
        "address_web_port" | "shared_address" => "many sites can share this address",
        "url_host" => "the list names only one page there",
        "ja3" | "ja4" => "harmless programs can have the same fingerprint",
        "domain" | "address_port" | "url" | "certificate" | "file" => "the settings say so",
        _ => "of the way it was seen",
    }
}

fn in_words(h: &Hit) -> String {
    let kind = match h.kind.name() {
        "url" | "url_host" => "the link or its host",
        "domain" => "the name",
        "certificate" => "the certificate",
        "ja3" | "ja4" => "the fingerprint",
        "file" => "the file",
        _ => "the address",
    };
    let what = match (h.what.is_empty(), &h.by) {
        (true, _) => String::new(),
        (false, Some(by)) => format!(" (\"{}\", added by {by})", h.what),
        (false, None) => format!(" (\"{}\")", h.what),
    };
    let way = match (h.way, h.exchange) {
        (Way::Out, Exchange::Completed) => "it called there and there was an answer",
        (Way::Out, _) => "it called there",
        (Way::In, _) => "it was called from there",
        _ => "seen in its traffic",
    };
    let mut weak: Vec<&str> = vec![];
    for w in h.weaker.iter().map(|w| why(w)) {
        if !weak.contains(&w) {
            weak.push(w);
        }
    }
    let weak = match weak.is_empty() {
        true => String::new(),
        false => format!(". This proves little: {}", weak.join("; ")),
    };
    format!("{kind} {}{what}, {way}{weak}", h.mark)
}

/// The event as it is shown. Not the original: a record of HTTP may hold a password.
fn shown(e: &Event, h: &Hit) -> Value {
    let end = |a: IpAddr, p: Option<u16>| p.map_or(a.to_string(), |p| format!("{a} port {p}"));
    json!({
        "source": e.source.name(),
        "kind": clean(&e.kind, 32),
        "id": e.source_id.as_deref().map(|x| clean(x, 64)),
        "ts": e.ts_micros.and_then(|t| jiff::Timestamp::from_microsecond(t).ok()).map(|t| t.to_string()),
        "from": e.flow.map(|f| end(f.src_ip, f.src_port)),
        "to": e.flow.map(|f| end(f.dst_ip, f.dst_port)),
        "list": h.list,
        "on_the_list_as": h.kind.name(),
        "mark": h.mark,
        "exchange": h.exchange,
        "vote": h.worth == Worth::Vote,
    })
}

fn own(cfg: &Config) -> Result<Store, String> {
    cfg.lists.store(&cfg.state, &cfg.rules.internal)
}

fn pretty(v: &impl Serialize) -> Result<String, String> {
    serde_json::to_string_pretty(v).map_err(|e| e.to_string())
}

/// The owner's own list.
pub fn marks(cfg: &Config) -> Result<String, String> {
    let all = own(cfg)?.entries()?;
    match all.is_empty() {
        true => Ok("there is nothing on your own list".into()),
        false => pretty(&all),
    }
}

/// Puts a mark on it. An engine that runs notices within `refresh_secs`.
pub fn add(cfg: &Config, mark: &str, by: &str, why: &str, more: &[&str]) -> Result<String, String> {
    let now = now_micros();
    let mut w = Wanted {
        mark,
        by,
        why,
        ..Wanted::default()
    };
    for m in more {
        match m.strip_prefix("days=").map(str::parse::<u32>) {
            Some(Ok(d)) if d > 0 => w.until = Some(now / SECOND + i64::from(d) * 86_400),
            None if *m == "under" => w.under = true,
            _ => return Err(format!("not understood: {m}; nothing was done")),
        }
    }
    let (new, old) = own(cfg)?.add(w, now)?;
    let replaced = match old {
        Some(_) => "\nIt replaces the entry that was there.",
        None => "",
    };
    let off = match cfg.lists.enabled {
        true => "",
        false => "\nThe lists are switched off ([lists] enabled), so nothing looks at it.",
    };
    Ok(format!("{}{replaced}{off}", pretty(&new)?))
}

pub fn remove(cfg: &Config, mark: &str) -> Result<String, String> {
    match own(cfg)?.remove(mark)? {
        Some(e) => Ok(format!("taken off:\n{}", pretty(&e)?)),
        None => Err("it is not on your own list; nothing was done".into()),
    }
}
