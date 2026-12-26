//! What each source usually says, and a report when it says something new or
//! something it has hardly said lately.
//!
//! The messages are Wazuh's alerts, reduced to templates (`tw_template`). A
//! source is an agent and a `location`, as in the index. For each source the
//! catalogue holds its templates with counts and times. For the learning
//! period it only listens; after that a template that is not in the catalogue
//! is *new*, is reported, and is known from then on. A known one is *rare* when
//! its share of the source's messages, with old ones fading, is very small.
//!
//! **Time.** How long a source has been learned is counted by a clock that only
//! runs while the engine is reading ([`Catalogue::tick`]). No time in an alert,
//! and no clock that is put right after a start, can shorten or stretch it.
//!
//! **Once.** Every line of an input has a number that stays the same when it is
//! read again. Each source remembers the last one it has counted, and is saved
//! in one step with it, but only after its reports are stored. After a crash the
//! same lines therefore make the same reports again, with the same id, and
//! nothing that was saved is counted twice.
//!
//! **Room.** Every source has the same fixed room, in memory and in a file of
//! its own, and the number of sources is fixed. Nobody can use the room of
//! another. What finds no room is counted and reported as `catalogue_full`,
//! because a new message would go unnoticed there.
//!
//! Everything a report or a list shows of a message, an agent or a location has
//! gone through [`clean`].

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
pub use tw_event::clean;
use tw_rules::{Confidence, Detection};
use tw_template::alert::{Found, Source};

const SECOND: i64 = 1_000_000;
const HOUR: i64 = 3600 * SECOND;
const DAY: i64 = 24 * HOUR;

/// An alert dated further ahead than this, or further back than [`BACK`], is
/// taken to be from now.
const AHEAD: i64 = 300 * SECOND;
/// Each source can have one report for each hour of this in one go, so it
/// also bounds what wrong times can do.
const BACK: i64 = 7 * DAY;
/// Longest text of a template that is kept, in bytes.
const TEXT: usize = 512;
/// Longest agent or location in a report, in bytes.
const NAME: usize = 100;
/// Original alerts kept for a report, and the most of each.
const EVIDENCE: usize = 5;
const EVIDENCE_BYTES: usize = 4 << 10;
/// A report that grows is stored again after this long.
const AGAIN: Duration = Duration::from_secs(60);
/// A source that has changed is saved after this long.
const SAVE: Duration = Duration::from_secs(300);
/// Sources written in one go, to keep the pauses short.
const AT_ONCE: usize = 8;
/// If the reader has not come round for this long, nothing is being learned.
const STUCK: Duration = Duration::from_secs(30);
/// Larger files are not ours.
const MAX_FILE: u64 = 64 << 20;

/// The settings, `[templates]` in the configuration.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    pub enabled: bool,
    /// How long a source is learned before anything of it is reported.
    pub learning_days: u32,
    /// Sources with room of their own. One agent gets at most half of them.
    pub sources: usize,
    /// Templates kept for each source.
    pub per_source: usize,
    /// When room is needed, what was not seen for as long as it had been known
    /// makes way, at the earliest after a day and at the latest after this.
    pub forget_days: u32,
    /// Counts fade to half in this time.
    pub half_life_days: u32,
    /// A template is rare if its surprise is at least this many bits (10 is
    /// one message in about a thousand) ...
    pub rare_bits: f64,
    /// ... and its faded count is below this.
    pub rare_below: f64,
    /// The `a` of the score: what a template counts that was never seen.
    pub smoothing: f64,
    /// Templates named in one report.
    pub examples: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            enabled: true,
            learning_days: 14,
            sources: 64,
            per_source: 500,
            forget_days: 30,
            half_life_days: 14,
            rare_bits: 10.0,
            rare_below: 1.0,
            smoothing: 0.5,
            examples: 20,
        }
    }
}

impl Settings {
    pub fn check(&self) -> Result<(), String> {
        let within = |name: &str, n: usize, lo: usize, hi: usize| {
            if (lo..=hi).contains(&n) {
                Ok(())
            } else {
                Err(format!("{name} must be {lo} to {hi}"))
            }
        };
        within("learning_days", self.learning_days as usize, 0, 366)?;
        within("sources", self.sources, 2, 1000)?;
        within("per_source", self.per_source, 1, 10_000)?;
        within("forget_days", self.forget_days as usize, 1, 366)?;
        within("half_life_days", self.half_life_days as usize, 1, 366)?;
        within("examples", self.examples, 1, 100)?;
        for (name, x) in [
            ("rare_bits", self.rare_bits),
            ("rare_below", self.rare_below),
            ("smoothing", self.smoothing),
        ] {
            if !(x.is_finite() && x > 0.0) {
                return Err(format!("{name} must be more than 0"));
            }
        }
        Ok(())
    }

    fn learning(&self) -> i64 {
        i64::from(self.learning_days) * DAY
    }

    fn half_life(&self) -> i64 {
        i64::from(self.half_life_days) * DAY
    }

    /// How long something may be away before it makes way, given how long it
    /// had been around. What was made up in a moment goes after a day.
    fn patience(&self, around: i64) -> i64 {
        around.clamp(DAY, i64::from(self.forget_days) * DAY)
    }
}

/// How surprising a template is, in bits: `-log2((n + a) / (N + a * V))`. `n`
/// of the `total` messages had it, and there are `kinds` templates.
pub fn surprise(n: f64, total: f64, kinds: usize, a: f64) -> f64 {
    -((n + a) / (total + a * kinds as f64)).log2()
}

/// A count in which old things weigh less.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct Fading {
    n: f64,
    at: i64,
}

impl Fading {
    pub fn now(&self, now: i64, half_life: i64) -> f64 {
        let gone = now.saturating_sub(self.at).max(0) as f64;
        self.n * (-gone / half_life as f64).exp2()
    }

    pub fn add(&mut self, now: i64, half_life: i64) {
        self.n = self.now(now, half_life) + 1.0;
        self.at = self.at.max(now);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum How {
    /// While the source was being learned: nobody was told.
    Learned,
    /// It was reported.
    New,
}

/// A template. Fields named "watched" hold the engine's own clock, the others
/// the time of the alerts.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Entry {
    text: String,
    how: How,
    count: u64,
    first: i64,
    last: i64,
    watched_first: i64,
    watched_last: i64,
    lately: Fading,
    /// When it was last in a report (watched).
    told: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    New,
    Rare,
    Full,
    Unread,
}

impl Kind {
    /// The time one report covers.
    fn covers(self) -> i64 {
        match self {
            Kind::New | Kind::Rare => HOUR,
            // It can last for days and says the same all the time.
            Kind::Full | Kind::Unread => 12 * HOUR,
        }
    }
}

/// Why a message is in a report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Odd {
    New,
    Rare,
}

impl Odd {
    /// The rule that reports it.
    pub fn rule(self) -> &'static str {
        match self {
            Odd::New => "new_message",
            Odd::Rare => "rare_message",
        }
    }
}

/// Reports of a source whose time is over, kept until they are handed over.
const CLOSED: usize = 24;

/// Lines of a source remembered as new or rare.
const ODD: usize = 200;

/// The latest report of a kind. It is stored at once and again when it has
/// grown, always under the same id.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Report {
    /// Time of the alert that began it.
    start: i64,
    count: u64,
    /// The count when it was last handed over.
    sent: u64,
    #[serde(skip)]
    sent_at: Option<Instant>,
    examples: Vec<String>,
    evidence: Vec<String>,
}

impl Report {
    fn new(start: i64) -> Report {
        Report {
            start,
            count: 0,
            sent: 0,
            sent_at: None,
            examples: vec![],
            evidence: vec![],
        }
    }
}

/// What is kept of a source, as in its file.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Kept {
    agent: String,
    location: String,
    /// The engine's own clock when this was written.
    watched: i64,
    /// Version of the masks its numbers were made with.
    masks: u32,
    /// It is being learned again because the masks were of this version.
    masks_before: Option<u32>,
    /// When learning began (watched).
    started: i64,
    /// Days of the learning period with alerts, and the last one counted.
    days: u32,
    day: Option<i64>,
    first: i64,
    last: i64,
    watched_first: i64,
    watched_last: i64,
    total: Fading,
    /// Alerts whose template found no room, or lines that could not be read.
    no_room: u64,
    new: u64,
    rare: u64,
    /// The last line counted of each input.
    lines: BTreeMap<String, u64>,
    /// The latest lines that were new or rare, and which of the two. When they
    /// are read again after a restart, the rules have to hear of it again.
    #[serde(default)]
    odd: VecDeque<(String, u64, Odd)>,
    reports: BTreeMap<Kind, Report>,
    /// Those before them that were not handed over yet. Never in a file, since
    /// all are handed over before one is written.
    #[serde(skip)]
    closed: Vec<(Kind, Report)>,
    templates: HashMap<u64, Entry>,
}

#[derive(Default)]
struct Slot {
    kept: Kept,
    label: String,
    file: String,
    /// Since when there is something that is not in the file.
    unsaved: Option<Instant>,
    /// The same for what is being written now.
    writing: Option<Instant>,
    /// No template makes way before this (watched).
    full_until: i64,
}

/// What is to be done now: first store the reports, then [`Due::write`].
#[derive(Default)]
pub struct Due {
    pub reports: Vec<Detection>,
    files: Vec<(String, Vec<u8>)>,
    remove: Vec<String>,
}

pub struct Catalogue {
    set: Settings,
    dir: PathBuf,
    masks: u32,
    watched: i64,
    ticked: Instant,
    clock_saved: Instant,
    slots: HashMap<Source, Slot>,
    /// All sources without a place. It has no templates.
    others: Slot,
    /// For each input the lines that could not be read. No templates either.
    inputs: BTreeMap<String, Slot>,
    seen_before: u64,
    remove: Vec<String>,
    /// Save everything that is unsaved since this moment.
    hurry: Option<Instant>,
    canary: u64,
    firewall: u64,
    no_message: u64,
    odd_time: u64,
    forgotten_sources: u64,
    unreadable_files: u64,
    save_errors: u64,
}

const OTHERS: &str = "others";
const CLOCK: &str = "clock";
/// Begins the names of the files of inputs.
const INPUT: &str = "input-";

/// The name of a source's file: made from a hash, so that no text from outside
/// gets into a path.
fn file_of(s: &Source) -> String {
    let mut h = Sha1::new();
    h.update(json!([s.agent, s.location]).to_string());
    let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    hex[..16].into()
}

/// How a source is called in reports. Two sources never have the same name.
fn label_of(s: &Source) -> String {
    let (agent, location) = (clean(&s.agent, NAME), clean(&s.location, NAME));
    let same = agent == s.agent && location == s.location && !agent.contains([':', '#']);
    if same && !location.contains('#') {
        format!("log:{agent}:{location}")
    } else {
        format!("log:{agent}:{location}#{}", file_of(s))
    }
}

fn time(micros: i64) -> String {
    let t = jiff::Timestamp::from_microsecond(micros).unwrap_or_default();
    t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

impl Kept {
    fn source(&self) -> Source {
        Source {
            agent: self.agent.clone(),
            location: self.location.clone(),
        }
    }

    /// How much longer it is only learned, if it is.
    fn learning(&self, set: &Settings, watched: i64) -> Option<i64> {
        let left = set.learning() - (watched - self.started);
        (left > 0).then_some(left)
    }

    fn report(&mut self, kind: Kind, t: i64, most: usize, example: String, raw: &Value) {
        // Only the times in the alerts say which report a message is in, so that
        // it is the same one when they are read again, faster or slower. If
        // there are too many to keep, because the index is away, one goes on.
        let full = self.closed.len() >= CLOSED;
        let goes_on =
            |r: &Report| t < r.start.saturating_add(kind.covers()) || (full && r.sent < r.count);
        if !self.reports.get(&kind).is_some_and(goes_on) {
            let old = self.reports.insert(kind, Report::new(t));
            let old = old.filter(|r| r.sent < r.count);
            self.closed.extend(old.map(|r| (kind, r)));
        }
        let Some(r) = self.reports.get_mut(&kind) else {
            return;
        };
        r.count += 1;
        if r.examples.len() < most && !r.examples.contains(&example) {
            r.examples.push(example);
            if r.evidence.len() < EVIDENCE {
                r.evidence.push(tw_rules::keep(raw, EVIDENCE_BYTES));
            }
        }
    }

    fn remember(&mut self, input: &str, line: u64, odd: Odd) -> Option<Odd> {
        self.odd.push_back((input.into(), line, odd));
        if self.odd.len() > ODD {
            self.odd.pop_front();
        }
        Some(odd)
    }

    /// Removes the template that has been away for the longest beyond what is
    /// allowed. If there is none, says when there will be one.
    fn make_room(&mut self, set: &Settings, watched: i64) -> Result<(), i64> {
        let ends = |e: &Entry| e.watched_last + set.patience(e.watched_last - e.watched_first);
        let first = self.templates.iter().map(|(id, e)| (ends(e), *id)).min();
        match first {
            Some((end, id)) if end < watched => {
                self.templates.remove(&id);
                Ok(())
            }
            Some((end, _)) => Err(end),
            None => Err(watched),
        }
    }

    fn detection(&self, kind: Kind, r: &Report, label: &str, set: &Settings) -> Detection {
        let n = r.count;
        let first = r.examples.first().map_or("", String::as_str);
        let first = clean(first, 200);
        let (rule, counted, threshold, summary) = match kind {
            Kind::New => (
                "new_message",
                "new templates",
                1,
                format!(
                    "{label}: {n} kinds of message never seen there before, the first: {first} (learned for {} days, with messages on {} of them)",
                    set.learning_days, self.days
                ),
            ),
            Kind::Rare => (
                "rare_message",
                "rare templates",
                1,
                format!(
                    "{label}: {n} kinds of message hardly seen there lately, the first: {first}"
                ),
            ),
            Kind::Unread => (
                "unreadable_message",
                "lines",
                1,
                format!(
                    "{label}: {n} lines are no alerts that can be read; what they say was not looked at"
                ),
            ),
            Kind::Full if label == others_label() => (
                "catalogue_full",
                "messages of sources without a place",
                set.sources,
                format!(
                    "{n} messages came from sources for which there is no place; what is new there goes unnoticed"
                ),
            ),
            Kind::Full => (
                "catalogue_full",
                "messages without room",
                set.per_source,
                format!(
                    "{label}: {n} messages found no room among its {} templates; what is new there goes unnoticed",
                    set.per_source
                ),
            ),
        };
        Detection {
            rule,
            confidence: Confidence::Low,
            entity: label.into(),
            ts_micros: r.start,
            summary,
            counted,
            observed: usize::try_from(n).unwrap_or(usize::MAX),
            threshold,
            window_secs: kind.covers() / SECOND,
            weight: vec![],
            values: r.examples.clone(),
            evidence: r.evidence.iter().map(|e| tw_rules::shown(e)).collect(),
        }
    }
}

fn others_label() -> &'static str {
    // No source is called this: theirs have a second colon.
    "log:others"
}

impl Slot {
    /// What is kept of an input has its path as the location.
    fn input(kept: Kept) -> Slot {
        Slot {
            label: format!("input:{}", clean(&kept.location, 2 * NAME)),
            file: format!("{INPUT}{}", file_of(&kept.source())),
            kept,
            ..Slot::default()
        }
    }

    fn new(kept: Kept) -> Slot {
        let s = kept.source();
        Slot {
            label: label_of(&s),
            file: file_of(&s),
            kept,
            ..Slot::default()
        }
    }

    fn touch(&mut self, now: Instant) {
        self.unsaved.get_or_insert(now);
    }

    fn unsaved_since(&self, t: Instant) -> bool {
        [self.unsaved, self.writing]
            .iter()
            .flatten()
            .any(|u| *u <= t)
    }

    /// Whether this line has been counted. If not, it is now.
    fn seen(&mut self, input: &str, line: u64) -> bool {
        match self.kept.lines.get_mut(input) {
            Some(l) if line <= *l => return true,
            Some(l) => *l = line,
            None => {
                self.kept.lines.insert(input.into(), line);
            }
        }
        false
    }

    fn collect(&mut self, set: &Settings, now: Instant, all: bool, out: &mut Vec<Detection>) {
        let label = &self.label;
        let closed = std::mem::take(&mut self.kept.closed);
        let of = |(kind, r): &(Kind, Report)| self.kept.detection(*kind, r, label, set);
        out.extend(closed.iter().map(of));
        let mut due = Vec::new();
        for (kind, r) in &mut self.kept.reports {
            let wait = r
                .sent_at
                .is_some_and(|t| now.saturating_duration_since(t) < AGAIN);
            if r.sent < r.count && (all || !wait) {
                (r.sent, r.sent_at) = (r.count, Some(now));
                due.push(*kind);
            }
        }
        for kind in &due {
            let r = &self.kept.reports[kind];
            out.push(self.kept.detection(*kind, r, label, set));
        }
        if !due.is_empty() || !closed.is_empty() {
            self.touch(now);
        }
    }
}

/// What the files hold.
#[derive(Default)]
struct Files {
    sources: Vec<Kept>,
    others: Kept,
    inputs: Vec<Kept>,
    watched: i64,
    bad: u64,
}

/// Reads all files of the folder. What cannot be understood is put aside: that
/// source is then learned from the start.
fn read_all(dir: &Path) -> Result<Files, String> {
    let says = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
    let mut all = Files::default();
    for f in std::fs::read_dir(dir).map_err(|e| says(dir, e))? {
        let p = f.map_err(|e| says(dir, e))?.path();
        let Some(name) = p
            .file_name()
            .and_then(|n| n.to_str()?.strip_suffix(".json"))
        else {
            continue;
        };
        // Not being allowed to read is no reason to forget everything.
        let long = std::fs::metadata(&p).map_err(|e| says(&p, e))?.len() > MAX_FILE;
        let b = if long {
            vec![]
        } else {
            std::fs::read(&p).map_err(|e| says(&p, e))?
        };
        if name == CLOCK
            && let Ok(w) = serde_json::from_slice::<i64>(&b)
        {
            all.watched = all.watched.max(w);
            continue;
        }
        match serde_json::from_slice::<Kept>(&b) {
            Ok(k) => {
                let hash = file_of(&k.source());
                let watched = k.watched;
                if name == OTHERS {
                    all.others = k;
                } else if name == hash {
                    all.sources.push(k);
                } else if name.strip_prefix(INPUT) == Some(&hash) {
                    all.inputs.push(k);
                } else {
                    // A copy somebody made, say.
                    continue;
                }
                all.watched = all.watched.max(watched);
            }
            Err(_) => {
                all.bad += 1;
                eprintln!(
                    "hushwatch-engine: cannot understand {}, putting it aside; what it held is learned again",
                    p.display()
                );
                std::fs::rename(&p, p.with_extension("bad")).map_err(|e| says(&p, e))?;
            }
        }
    }
    Ok(all)
}

impl Catalogue {
    /// Reads what was learned from the folder `templates` in `state`. `masks`
    /// is the version of the masks the numbers are made with now.
    pub fn open(
        state: &Path,
        set: Settings,
        masks: u32,
        now: Instant,
    ) -> Result<Catalogue, String> {
        let dir = state.join("templates");
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let files = read_all(&dir)?;
        let (mut kept, watched) = (files.sources, files.watched);
        let mut others = Slot::new(files.others);
        (others.label, others.file) = (others_label().into(), OTHERS.into());
        let mut c = Catalogue {
            dir,
            masks,
            watched,
            ticked: now,
            clock_saved: now,
            slots: HashMap::new(),
            others,
            inputs: files
                .inputs
                .into_iter()
                .map(|k| (k.location.clone(), Slot::input(k)))
                .collect(),
            seen_before: 0,
            remove: vec![],
            hurry: None,
            canary: 0,
            firewall: 0,
            no_message: 0,
            odd_time: 0,
            forgotten_sources: 0,
            unreadable_files: files.bad,
            save_errors: 0,
            set,
        };
        // If the settings leave fewer places now, those heard last keep theirs.
        kept.sort_by_key(|k| (-k.watched_last, k.source()));
        for mut k in kept {
            let s = k.source();
            if !c.has_place_for(&s.agent) {
                c.forgotten_sources += 1;
                c.remove.push(file_of(&s));
                continue;
            }
            let changed = k.masks != masks;
            if changed {
                eprintln!(
                    "hushwatch-engine: {}: the masks have changed, learning again",
                    label_of(&s)
                );
                k.templates.clear();
                k.masks_before = Some(k.masks);
                (k.masks, k.started, k.total) = (masks, watched, Fading::default());
                (k.days, k.day) = (0, None);
            }
            let mut slot = Slot::new(k);
            if changed {
                slot.touch(now);
            }
            c.slots.insert(s, slot);
        }
        Ok(c)
    }

    /// Lets the engine's own clock run on. `round` is when the reader last
    /// began to go through all inputs: while it is stuck, nothing is learned.
    pub fn tick(&mut self, round: Instant, now: Instant) {
        if now.saturating_duration_since(round) <= STUCK {
            let gone = now.saturating_duration_since(self.ticked).as_micros();
            let gone = i64::try_from(gone).unwrap_or(0);
            self.watched = self.watched.saturating_add(gone);
        }
        self.ticked = now;
    }

    /// The highest number of a line of this input that any source has counted.
    pub fn last_line(&self, input: &str) -> u64 {
        self.all()
            .filter_map(|s| s.kept.lines.get(input))
            .max()
            .map_or(0, |l| *l)
    }

    fn all(&self) -> impl Iterator<Item = &Slot> {
        let rest = self.inputs.values().chain([&self.others]);
        self.slots.values().chain(rest)
    }

    fn has_place_for(&self, agent: &str) -> bool {
        self.slots.len() < self.set.sources && !self.has_half(agent)
    }

    fn has_half(&self, agent: &str) -> bool {
        let same = self.slots.keys().filter(|s| s.agent == agent).count();
        same >= self.set.sources.div_ceil(2)
    }

    /// Makes a place for a source, if need be that of one that has been silent
    /// for too long. An agent with its half of the places can only have one of
    /// its own.
    fn place(&mut self, s: &Source) -> bool {
        if self.has_place_for(&s.agent) {
            return true;
        }
        let own = self.has_half(&s.agent);
        let ends = |k: &Kept| {
            let around = k.watched_last - k.watched_first;
            k.watched_last + self.set.patience(around)
        };
        // One with a report that is not stored yet has to stay.
        let told = |k: &Kept| k.closed.is_empty() && k.reports.values().all(|r| r.sent == r.count);
        let gone = self
            .slots
            .iter()
            .filter(|(o, _)| !own || o.agent == s.agent);
        let gone = gone.filter(|(_, slot)| told(&slot.kept));
        let gone = gone
            .map(|(o, slot)| (ends(&slot.kept), o))
            .filter(|(end, _)| *end < self.watched)
            .min()
            .map(|(_, o)| o.clone());
        let Some(slot) = gone.and_then(|o| self.slots.remove(&o)) else {
            return false;
        };
        self.forgotten_sources += 1;
        self.remove.push(slot.file);
        true
    }

    /// An alert a canary raised. It has a rule of its own, and is not normal.
    pub fn canary(&mut self) {
        self.canary += 1;
    }

    /// A connection that a gateway's firewall has logged. There can be thousands,
    /// from the sender of all its other messages: beside them each of those would
    /// look rare, and each new policy like a new message.
    pub fn firewall(&mut self) {
        self.firewall += 1;
    }

    /// An alert without any message.
    pub fn no_message(&mut self) {
        self.no_message += 1;
    }

    /// A line that is no alert. `start` is what it begins with.
    pub fn unreadable(&mut self, (input, line): (&str, u64), start: &str, wall: i64, now: Instant) {
        let slot = self.inputs.entry(input.into()).or_insert_with(|| {
            Slot::input(Kept {
                location: input.into(),
                ..Kept::default()
            })
        });
        if slot.seen(input, line) {
            self.seen_before += 1;
            return;
        }
        slot.touch(now);
        slot.kept.no_room += 1;
        let example = clean(start, TEXT);
        let raw = start.into();
        (slot.kept).report(Kind::Unread, wall, self.set.examples, example, &raw);
    }

    /// Takes in one alert: line number `line` of `input`, dated `ts`. `wall` is
    /// the time by this machine's clock, and `now` must not be later than this
    /// call. Returns whether the message is new or rare and not only learned.
    #[allow(clippy::too_many_arguments)]
    pub fn add(
        &mut self,
        (input, line): (&str, u64),
        f: &Found,
        raw: &Value,
        ts: Option<i64>,
        wall: i64,
        now: Instant,
    ) -> Option<Odd> {
        let believed = ts.filter(|t| (wall - BACK..=wall + AHEAD).contains(t));
        let t = believed.unwrap_or(wall);
        if !self.slots.contains_key(&f.source) {
            if !self.place(&f.source) {
                let o = &mut self.others;
                if o.seen(input, line) {
                    self.seen_before += 1;
                } else {
                    self.odd_time += u64::from(believed.is_none());
                    o.touch(now);
                    o.kept.no_room += 1;
                    let who = label_of(&f.source);
                    o.kept.report(Kind::Full, t, self.set.examples, who, raw);
                }
                return None;
            }
            let k = Kept {
                agent: f.source.agent.clone(),
                location: f.source.location.clone(),
                masks: self.masks,
                started: self.watched,
                first: t,
                last: t,
                watched_first: self.watched,
                ..Kept::default()
            };
            self.slots.insert(f.source.clone(), Slot::new(k));
        }
        let (set, watched) = (&self.set, self.watched);
        let slot = self.slots.get_mut(&f.source)?;
        if slot.seen(input, line) {
            self.seen_before += 1;
            let mut odd = slot.kept.odd.iter();
            return odd.find(|o| o.1 == line && o.0 == input).map(|o| o.2);
        }
        self.odd_time += u64::from(believed.is_none());
        slot.touch(now);
        let k = &mut slot.kept;
        (k.last, k.watched_last) = (k.last.max(t), watched);
        let learning = k.learning(set, watched).is_some();
        if learning {
            let day = (watched - k.started) / DAY;
            if k.day != Some(day) {
                (k.day, k.days) = (Some(day), k.days + 1);
            }
        } else {
            k.masks_before = None;
        }
        let half = set.half_life();
        let shown = |text: &str| format!("{} {text}", f.id);
        let kinds = k.templates.len();
        if let Some(e) = k.templates.get_mut(&f.id.0) {
            let n = e.lately.now(watched, half);
            let bits = surprise(n, k.total.now(watched, half), kinds, set.smoothing);
            e.count += 1;
            (e.last, e.watched_last) = (e.last.max(t), watched);
            e.lately.add(watched, half);
            k.total.add(watched, half);
            let quiet = e.told.is_some_and(|at| watched - at < half);
            if !learning && !quiet && n < set.rare_below && bits >= set.rare_bits {
                e.told = Some(watched);
                k.rare += 1;
                let example = shown(&format!("({bits:.1} bits) {}", e.text));
                k.report(Kind::Rare, t, set.examples, example, raw);
                return k.remember(input, line, Odd::Rare);
            }
            return None;
        }
        let text = clean(&f.text, TEXT);
        if kinds >= set.per_source {
            let made = if watched < slot.full_until {
                Err(slot.full_until)
            } else {
                k.make_room(set, watched)
            };
            if let Err(until) = made {
                slot.full_until = until;
                k.no_room += 1;
                k.report(Kind::Full, t, set.examples, shown(&text), raw);
                return None;
            }
        }
        let mut e = Entry {
            text,
            how: if learning { How::Learned } else { How::New },
            count: 1,
            first: t,
            last: t,
            watched_first: watched,
            watched_last: watched,
            lately: Fading::default(),
            told: (!learning).then_some(watched),
        };
        e.lately.add(watched, half);
        k.total.add(watched, half);
        if !learning {
            k.new += 1;
            k.report(Kind::New, t, set.examples, shown(&e.text), raw);
        }
        k.templates.insert(f.id.0, e);
        if learning {
            return None;
        }
        k.remember(input, line, Odd::New)
    }

    /// What is to be stored now. Call it again only after [`Catalogue::write`]:
    /// the files of one call hold what its reports tell, and must not be written
    /// before these are stored. `all` is for the end.
    pub fn collect(&mut self, now: Instant, all: bool) -> Due {
        let mut due = Due {
            remove: std::mem::take(&mut self.remove),
            ..Due::default()
        };
        let hurry = self.hurry;
        let mut left = false;
        let rest = self.inputs.values_mut().chain([&mut self.others]);
        for s in self.slots.values_mut().chain(rest) {
            s.collect(&self.set, now, all, &mut due.reports);
            let pressed = hurry.is_some_and(|t| s.unsaved_since(t));
            let old = s
                .unsaved
                .is_some_and(|t| all || pressed || now.saturating_duration_since(t) >= SAVE);
            if !old {
                continue;
            }
            if due.files.len() >= AT_ONCE && !all {
                left |= pressed;
                continue;
            }
            s.kept.watched = self.watched;
            // Nothing in it can fail to be written as JSON.
            if let Ok(b) = serde_json::to_vec(&s.kept) {
                s.writing = s.unsaved.take();
                due.files.push((s.file.clone(), b));
            }
        }
        if !left {
            self.hurry = None;
        }
        if all || now.saturating_duration_since(self.clock_saved) >= SAVE {
            self.clock_saved = now;
            due.files
                .push((CLOCK.into(), json!(self.watched).to_string().into()));
        }
        due
    }

    /// Where the files are, for [`Due::write`].
    pub fn dir(&self) -> PathBuf {
        self.dir.clone()
    }

    /// Takes note of what became of the files.
    pub fn written(&mut self, failed: &[String]) {
        self.save_errors += failed.len() as u64;
        let rest = self.inputs.values_mut().chain([&mut self.others]);
        for s in self.slots.values_mut().chain(rest) {
            let since = s.writing.take();
            if failed.contains(&s.file) {
                // The older of the two is the one that was being written.
                s.unsaved = since.or(s.unsaved);
            }
        }
    }

    /// Whether everything that was taken in up to `t` is in the files. If not,
    /// it will be written next.
    pub fn saved_up_to(&mut self, t: Instant) -> bool {
        let open = self.all().any(|s| s.unsaved_since(t));
        if open {
            self.hurry = self.hurry.max(Some(t));
        }
        !open
    }

    pub fn status(&self) -> Value {
        let mut slots: Vec<&Slot> = self.slots.values().collect();
        slots.sort_by(|a, b| a.label.cmp(&b.label));
        // A list, not an object: names from outside must not become fields of
        // the index the status is stored in.
        let sources: Vec<Value> = slots
            .iter()
            .map(|s| {
                let (state, blind) = state(&s.kept, &self.set, self.watched);
                json!({
                    "source": s.label,
                    "state": state,
                    "blind_for_secs": blind.map(|b| b / SECOND),
                    "masks_before": s.kept.masks_before,
                    "learned_days_with_messages": s.kept.days,
                    "templates": s.kept.templates.len(),
                    "messages_without_room": s.kept.no_room,
                    "new": s.kept.new,
                    "rare": s.kept.rare,
                    "last": time(s.kept.last),
                })
            })
            .collect();
        json!({
            "mask_version": self.masks,
            "learning_days": self.set.learning_days,
            "watched_secs": self.watched / SECOND,
            "places": self.set.sources,
            "templates_per_source": self.set.per_source,
            "sources": sources,
            "messages_without_place": self.others.kept.no_room,
            "unreadable": self.inputs.values().map(|s| s.kept.no_room).sum::<u64>(),
            "lines_seen_before": self.seen_before,
            "canary_not_learned": self.canary,
            "firewall_not_learned": self.firewall,
            "without_message": self.no_message,
            "odd_time": self.odd_time,
            "sources_forgotten": self.forgotten_sources,
            "unreadable_files": self.unreadable_files,
            "save_errors": self.save_errors,
        })
    }
}

/// What can be said about a source, and for how long nothing new would be
/// noticed there.
fn state(k: &Kept, set: &Settings, watched: i64) -> (&'static str, Option<i64>) {
    if let Some(left) = k.learning(set, watched) {
        let why = if k.masks_before.is_some() {
            "learning_again_masks_changed"
        } else {
            "learning"
        };
        return (why, Some(left));
    }
    if k.templates.len() >= set.per_source {
        let ends = |e: &Entry| e.watched_last + set.patience(e.watched_last - e.watched_first);
        let end = k.templates.values().map(ends).min().unwrap_or(watched);
        if end >= watched {
            return ("full", Some(end - watched));
        }
    }
    ("watching", None)
}

impl Due {
    /// Writes nothing, and returns all files as failed: they are due again.
    pub fn put_off(self) -> Vec<String> {
        self.files.into_iter().map(|f| f.0).collect()
    }

    /// Writes the files, each in one step, and returns those that failed.
    pub fn write(self, dir: &Path) -> Vec<String> {
        // First, because a source that has come back has the same file again. One
        // that stays by mistake is only forgotten once more.
        for name in self.remove {
            let _ = std::fs::remove_file(dir.join(format!("{name}.json")));
        }
        let mut failed = Vec::new();
        for (name, bytes) in self.files {
            let write = || -> std::io::Result<()> {
                use std::io::Write;
                let new = dir.join(format!("{name}.new"));
                let mut f = std::fs::File::create(&new)?;
                f.write_all(&bytes)?;
                f.sync_all()?;
                std::fs::rename(new, dir.join(format!("{name}.json")))
            };
            if let Err(e) = write() {
                eprintln!("hushwatch-engine: cannot save what was learned ({name}): {e}");
                failed.push(name);
            }
        }
        failed
    }
}

/// What was learned, as text for somebody to go through. Reads the files, so it
/// can be a few minutes behind. `only` limits it to sources with this in their
/// name.
pub fn list(state_dir: &Path, set: &Settings, only: &str) -> Result<String, String> {
    use std::fmt::Write;
    let dir = state_dir.join("templates");
    let mut kept = Vec::new();
    let mut watched = 0;
    for f in std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let p = f.map_err(|e| e.to_string())?.path();
        if p.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let b = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let is = |n: &str| p.file_stem().is_some_and(|s| s == n);
        if is(CLOCK) {
            watched = watched.max(serde_json::from_slice(&b).unwrap_or(0));
        } else if !is(OTHERS)
            && !p
                .file_stem()
                .is_some_and(|s| s.to_string_lossy().starts_with(INPUT))
        {
            let k: Kept =
                serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", p.display()))?;
            watched = watched.max(k.watched);
            kept.push((label_of(&k.source()), k));
        }
    }
    kept.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::new();
    for (label, k) in kept.iter().filter(|(l, _)| l.contains(only)) {
        let (state, blind) = state(k, set, watched);
        let left = blind.map_or(String::new(), |b| {
            format!(", blind for {:.1} days more", b as f64 / DAY as f64)
        });
        let _ = writeln!(
            out,
            "{label}: {state}{left}; {} templates, first heard {}",
            k.templates.len(),
            time(k.first)
        );
        let mut all: Vec<(&u64, &Entry)> = k.templates.iter().collect();
        all.sort_by_key(|(id, e)| (e.first, **id));
        for (id, e) in all {
            let how = match e.how {
                How::Learned => "learned",
                How::New => "new",
            };
            let _ = writeln!(
                out,
                "  {id:016x} {how:7} {:>8}x {} to {}  {}",
                e.count,
                time(e.first),
                time(e.last),
                e.text
            );
        }
    }
    Ok(out)
}
