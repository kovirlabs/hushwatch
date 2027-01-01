//! Holds each step against the reports, and says what became of it.
//!
//! "Missed" is the last thing said, and only if nothing speaks against it: it is a
//! statement about hushwatch, and a wrong one would hide a feed that was dead.

use crate::journal::{Journal, Step, Target, Unusable};
use crate::kinds::{self, Kind, Needs, Part};
use crate::record::{Learning, Limits, Proof, Record, Status, is_source};
use crate::report::{Report, Seen};
use crate::time::{DAY, SECOND, Secs, Span, show};
use ipnet::IpNet;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

/// How long a device is learned before what it does can be news (`LONG` in
/// tw-device/src/tell.rs).
const LEARNED: i64 = 14 * DAY;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Caught,
    /// Every report that fits belongs to another step just as well.
    CaughtOrOther,
    /// All fits but the target, which the journal has only by name.
    TargetNotCompared,
    /// A report made shortly before stands for this one, too.
    CoveredByEarlier,
    StillLearning,
    Missed,
    NotKnown,
}

impl Verdict {
    pub const ALL: [Verdict; 7] = [
        Verdict::Caught,
        Verdict::CaughtOrOther,
        Verdict::TargetNotCompared,
        Verdict::CoveredByEarlier,
        Verdict::StillLearning,
        Verdict::Missed,
        Verdict::NotKnown,
    ];

    pub fn text(self) -> &'static str {
        match self {
            Verdict::Caught => "caught",
            Verdict::CaughtOrOther => "caught, or another step",
            Verdict::TargetNotCompared => "reported, target unclear",
            Verdict::CoveredByEarlier => "covered by earlier report",
            Verdict::StillLearning => "still learning",
            Verdict::Missed => "MISSED",
            Verdict::NotKnown => "not known",
        }
    }
}

/// How far the clock of hushwatch is ahead of the red node's.
#[derive(Clone, Copy, Debug)]
pub struct Clock {
    pub ahead: Span,
    /// Compared in the journal, or stated by the owner. Otherwise it is a guess that is
    /// only good for finding reports.
    pub known: bool,
    pub compared: usize,
}

impl Clock {
    pub const GUESS: i64 = 120 * SECOND;

    pub fn new(readings: &[Span], stated: Option<i64>) -> Clock {
        // A clock can drift between two readings: any of them may be right for a step.
        let from = readings.iter().map(|r| r.from).min();
        let to = readings.iter().map(|r| r.to).max();
        let compared = readings.len();
        match (from, to, stated) {
            (Some(a), Some(b), _) => Clock {
                ahead: Span::new(a, b),
                known: true,
                compared,
            },
            (_, _, s) => {
                let by = s.unwrap_or(Clock::GUESS);
                Clock {
                    ahead: Span::new(-by, by),
                    known: s.is_some(),
                    compared,
                }
            }
        }
    }

    /// A time of the red node, by the clock of hushwatch.
    fn here(&self, t: Span) -> Span {
        Span::new(t.from + self.ahead.from, t.to + self.ahead.to)
    }

    pub fn text(&self) -> String {
        let s = self.ahead.secs();
        if self.compared > 0 {
            format!(
                "compared {} time(s): the clock of hushwatch is {s} ahead of the red node's (a minus means behind)",
                self.compared
            )
        } else if self.known {
            format!(
                "not compared; you said that they differ by at most {} s",
                s.to
            )
        } else {
            format!(
                "NOT COMPARED: reports are looked for up to {} s around each step, and no step is called missed",
                s.to
            )
        }
    }
}

#[derive(Clone, Debug)]
pub struct Settings {
    /// `quiet_secs` of the engine's `[rules]`.
    pub quiet: i64,
    /// How far the clocks of the sensor and of hushwatch may differ.
    pub sensor: i64,
    /// Instead of the usual time for each kind.
    pub wait: Option<i64>,
    /// `ignore_sources` of the engine's `[rules]`, if it was told here.
    pub ignored: Option<Vec<IpNet>>,
    pub limits: Limits,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            quiet: 600 * SECOND,
            sensor: 10 * SECOND,
            wait: None,
            ignored: None,
            limits: Limits::default(),
        }
    }
}

/// Alerts of Wazuh in the index at the time of a step.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Trace {
    /// That name the red node.
    pub of_source: u64,
    /// That name only the target.
    pub of_target: u64,
    /// What the first ones say.
    pub examples: Vec<String>,
}

/// A device in hushwatch's record.
#[derive(Clone, Debug)]
pub struct Device {
    pub mac: String,
    pub first: i64,
    /// The addresses it had, and between which times.
    pub had: Vec<(IpAddr, Span)>,
}

/// All that is known when the card is made.
pub struct Known<'a> {
    pub journal: &'a Journal,
    pub clock: Clock,
    pub reports: &'a [Report],
    /// Why some may be missing, if so.
    pub blind: Option<&'a str>,
    pub record: &'a Record,
    /// The status now, which says little about earlier.
    pub status: Option<&'a Status>,
    pub devices: &'a [Device],
    /// Why that record may lack something, if so.
    pub devices_doubt: Option<&'a str>,
    /// For each step; `None` if it could not be asked.
    pub traces: &'a [Option<Trace>],
}

/// A report as it stands to a step.
#[derive(Clone, Debug, Serialize)]
pub struct Shown {
    pub id: String,
    pub rule: String,
    pub confidence: String,
    pub about: String,
    pub summary: String,
    /// The time of the event that made hushwatch report.
    pub event: String,
    pub stored_between: Option<[String; 2]>,
    /// Seconds from the start of the step to that event.
    pub event_after_start: Option<Secs>,
    pub stored_after_start: Option<Secs>,
    pub stored_after_event: Option<Secs>,
    /// Numbers of the other steps it fits just as well.
    pub fits_also: Vec<usize>,
    pub note: String,
}

#[derive(Debug, Serialize)]
pub struct Line {
    pub number: usize,
    pub journal_line: usize,
    pub label: String,
    pub kind: &'static str,
    pub source: Vec<String>,
    pub target: Vec<String>,
    /// By the clock of hushwatch.
    pub start_between: Option<[String; 2]>,
    pub end_between: Option<[String; 2]>,
    pub exit: Option<i64>,
    pub expected: Vec<String>,
    pub verdict: Verdict,
    pub why: Vec<String>,
    pub reports: Vec<Shown>,
    /// The one before, if that covers this step or kept a report back.
    pub earlier: Option<Shown>,
    /// Reports that came at that time, and of which it cannot be said whether they
    /// belong to the step.
    pub unclear: Vec<Shown>,
    pub something_else: Vec<Shown>,
    pub alerts: Option<Trace>,
    pub notes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Card {
    pub steps: Vec<Line>,
    /// Reports about the red node that belong to no step.
    pub without_step: Vec<Shown>,
    pub counts: BTreeMap<&'static str, BTreeMap<Verdict, usize>>,
}

#[derive(Clone, Debug, PartialEq)]
enum Fit {
    Yes,
    /// All but the target, and why that is not known.
    Unnamed(String),
    /// It may belong to the step or not.
    Unclear(&'static str),
    No(String),
}

/// Whether the red node did what is reported.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Who {
    Red,
    Other,
    Unclear,
}

/// How the target of a report stands to that of a step.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Same {
    Yes,
    No,
    /// The step has names, and one of them may be it.
    Name,
    /// The step has none, or such a report never says it, and the red node did it.
    Free,
    /// The report should say it, and does not.
    Unsaid,
    /// It came to the red node: from the target, or from anybody.
    Came,
}

impl Same {
    /// The one that speaks most for the step.
    fn best(all: &[Same]) -> Option<Same> {
        use Same::*;
        let order = [Yes, Free, Name, Unsaid, Came, No];
        order.into_iter().find(|s| all.contains(s))
    }
}

const WRONG_CLOCK: &str = "it came during the step or soon after, and is dated outside of it: it is about something before, or about a whole day and has the time of its beginning, or the clock of the sensor is wrong";
const CAME: &str = "it shows something that came to the red node, and nothing in it is a target of the step: it may be the answer to the step, or a connection that has nothing to do with it";
const OWN: &str = "an address of the red node itself";
const WHOM: &str = "it does not show with whom: what hushwatch keeps of a large event is only its start, and sometimes nothing";
const NO_TIME: &str = "a part of it that may belong to the step is without a time";
const MORE: &str = "it takes in more than it shows, so the step may be in it";

/// A step with its times by hushwatch's clock.
struct At<'a> {
    step: &'a Step,
    start: Span,
    end: Span,
    /// When an event of it can be dated.
    window: Span,
    /// From the beginning until the last time that a report of it can come.
    until: Span,
    /// The kinds whose reports it can have: its own, or those of what is expected.
    kinds: Vec<&'static Kind>,
    /// Hardware addresses of the red node.
    macs: Vec<String>,
    /// Addresses it had besides those in the journal.
    besides: Vec<IpAddr>,
    /// Hardware addresses of devices that had other addresses then, and none of its.
    elsewhere: Vec<String>,
}

/// Those that had an address of the red node during the step. If two had it, it is not
/// known which of them is meant.
fn macs(step: &Step, during: Span, devices: &[Device]) -> Vec<String> {
    let mut out = step.macs.clone();
    for a in &step.source {
        let had = |d: &&Device| {
            let then = |s: &Span| s.from <= during.to && s.to >= during.from;
            d.had.iter().any(|(x, s)| x == a && then(s))
        };
        let mut all = devices.iter().filter(had);
        if let (Some(d), None) = (all.next(), all.next()) {
            out.push(d.mac.clone());
        }
    }
    out
}

impl<'a> At<'a> {
    fn new(step: &'a Step, k: &Known, set: &Settings) -> At<'a> {
        let (start, end) = (k.clock.here(step.start), k.clock.here(step.end));
        let of = |r: &String| {
            let own = std::iter::once(step.kind);
            own.chain(kinds::all())
                .find(|k| k.rules.contains(&r.as_str()))
        };
        let mut kinds: Vec<&Kind> = step.expect.iter().filter_map(of).collect();
        kinds.dedup_by_key(|k| k.name);
        if kinds.is_empty() {
            kinds.push(step.kind);
        }
        let usual = kinds.iter().map(|k| k.wait_secs).max().unwrap_or(600);
        let wait = set.wait.unwrap_or(usual * SECOND);
        let window = Span::new(start.from, end.to).wider(set.sensor);
        let macs = macs(step, window, k.devices);
        let own = k.devices.iter().filter(|d| macs.contains(&d.mac));
        let then = |s: &Span| s.from <= window.to && s.to >= window.from;
        let besides = own.flat_map(|d| &d.had).filter(|(_, s)| then(s));
        let besides: Vec<IpAddr> = besides.map(|x| x.0).collect();
        let elsewhere = k.devices.iter().filter(|d| {
            let mut had = d.had.iter().filter(|(_, s)| then(s)).peekable();
            let red = |a: &IpAddr| step.source.contains(a) || besides.contains(a);
            had.peek().is_some() && !had.any(|(a, _)| red(a))
        });
        At {
            elsewhere: elsewhere.map(|d| d.mac.clone()).collect(),
            besides,
            step,
            start,
            end,
            window,
            until: Span::new(start.from, end.to + wait),
            kinds,
            macs,
        }
    }

    /// Whether a report about something on a list would fit.
    fn lists(&self) -> bool {
        let of = |r: &str| kinds::part_of(r) == Some(Part::Lists);
        if self.step.expect.is_empty() {
            self.step.kind.part == Part::Lists
        } else {
            self.step.expect.iter().any(|r| of(r))
        }
    }

    /// Nothing is expected, and the kind says nothing.
    fn open(&self) -> bool {
        self.step.kind.name == "other" && self.step.expect.is_empty()
    }

    fn kind_fits(&self, r: &Report) -> bool {
        if !self.step.expect.is_empty() {
            return self.step.expect.contains(&r.rule);
        }
        let k = self.step.kind;
        let late = r.rule == "late_events" && k.late.contains(&r.counted.as_str());
        k.rules.contains(&r.rule.as_str()) || late
    }

    /// Whether the engine can hold back a report of this step because of this rule.
    /// All that comes late has one rule, whatever was counted.
    fn holds_back(&self, rule: &str) -> bool {
        if !kinds::stays_quiet(rule) {
            return false;
        }
        if !self.step.expect.is_empty() {
            return self.step.expect.iter().any(|e| e == rule);
        }
        let k = self.step.kind;
        self.open() || k.rules.contains(&rule) || rule == "late_events" && !k.late.is_empty()
    }

    fn compare(&self, reached: &[IpAddr]) -> Same {
        // Its own addresses are never the target.
        let mut others = reached.iter().filter(|a| !self.is_red(a)).peekable();
        if self.step.target.is_empty() {
            Same::Free
        } else if reached.is_empty() {
            Same::Unsaid
        } else if others.peek().is_none() {
            Same::No
        } else if others.any(|a| self.step.nets().any(|n| n.contains(a))) {
            Same::Yes
        } else if self.step.nets().count() < self.step.target.len() {
            Same::Name
        } else {
            Same::No
        }
    }

    fn same_target(&self, r: &Report) -> Same {
        if !kinds::names_target(&r.rule) || loosely(r) {
            return Same::Free;
        }
        if !kinds::either_way(&r.rule) {
            let reached: Vec<IpAddr> = r.reached().collect();
            return match self.compare(&reached) {
                Same::No if r.more() => Same::Unsaid,
                s => s,
            };
        }
        let all: Vec<Same> = r.seen.iter().filter_map(|s| self.piece(r, s)).collect();
        Same::best(&all).unwrap_or(Same::Unsaid)
    }

    fn is_red(&self, a: &IpAddr) -> bool {
        self.step.source.contains(a) || self.besides.contains(a)
    }

    /// The other ends of what the red node did, or of what came to it. If `now`, only of
    /// what is dated in the step.
    fn reached(&self, r: &Report, now: bool) -> Vec<IpAddr> {
        let of_red = (r.seen.iter())
            .filter(|s| !now || self.has(s))
            .filter(|s| self.piece(r, s).is_some());
        let mut all: Vec<IpAddr> = if kinds::either_way(&r.rule) {
            let ends = of_red.flat_map(|s| s.from.iter().chain(&s.to));
            ends.copied().collect()
        } else if now {
            of_red.flat_map(|s| &s.to).copied().collect()
        } else {
            r.reached().collect()
        };
        all.retain(|a| !self.is_red(a));
        all.sort();
        all.dedup();
        all
    }

    fn another(&self, r: &Report, now: bool) -> Fit {
        // It can show the target, too, at another time.
        let mut all = self.reached(r, now);
        all.retain(|a| !self.step.nets().any(|n| n.contains(a)));
        let all = if all.is_empty() {
            OWN.into()
        } else {
            addresses(&all)
        };
        Fit::No(format!(
            "of the right kind, but about another target: {all}"
        ))
    }

    /// Whether it is dated in the step.
    fn has(&self, s: &Seen) -> bool {
        s.ts.is_some_and(|t| self.window.has(t))
    }

    /// What a report says about its target, if that is not simply the target.
    fn target_note(&self, r: &Report) -> String {
        let all = self.reached(r, false);
        if self.step.target.is_empty() || self.compare(&all) == Same::Yes {
            return String::new();
        }
        let all = addresses(&all);
        if all.is_empty() && r.reached().next().is_some() {
            return format!("it shows only {OWN}");
        }
        if all.is_empty() {
            return "it does not say for certain which target".into();
        }
        format!(
            "it shows {all}, which is not among the targets in the journal: another computer, or another address of the target (a decoy often knows only an inner one)"
        )
    }

    /// Whether each target is a decoy that spoke during the step, touched by somebody
    /// else. The lines of the decoys are counted together, so only a report shows it.
    fn decoys_spoke(&self, k: &Known) -> bool {
        let sure = Span::new(self.start.to, self.end.from);
        let came = |r: &Report| {
            let s = k.record.stored(&r.id);
            s.is_some_and(|s| s.to >= self.until.from && s.from <= self.until.to)
        };
        let of = |n: &IpNet| {
            // An alert of the sensor on the way there is not a word of the decoy.
            let seen =
                |s: &Seen| !s.hit && s.ts.is_some_and(|t| sure.has(t)) && s.to.contains(&n.addr());
            let told = |r: &Report| r.rule.ends_with("canary") && r.seen.iter().any(seen);
            n.prefix_len() == n.max_prefix_len() && k.reports.iter().any(|r| told(r) && came(r))
        };
        let nets = self.step.nets().count();
        nets > 0 && nets == self.step.target.len() && self.step.nets().all(of)
    }

    /// Whether this entry is about the red node as a device. A report about a group of
    /// them has each in an entry of its own.
    fn names_device(&self, s: &Seen) -> bool {
        s.device.as_ref().is_some_and(|m| self.macs.contains(m))
    }

    /// Whether this entry is about the red node, and which target it has. A hit of a
    /// signature or a list can be on the question or on the answer.
    fn piece(&self, r: &Report, s: &Seen) -> Option<Same> {
        let red = |a: &IpAddr| self.step.source.contains(a);
        let of_red = s.from.iter().any(red);
        let mac = || r.mac.as_ref().is_some_and(|m| self.macs.contains(m));
        let about = r.who.is_some_and(|w| red(&w)) || mac() || self.names_device(s);
        let unsaid = s.from.is_empty() && about;
        if !kinds::either_way(&r.rule) {
            return (of_red || unsaid).then(|| match self.compare(&s.to) {
                Same::Unsaid if !kinds::names_target(&r.rule) => Same::Free,
                same => same,
            });
        }
        let came = s.to.iter().any(red);
        if of_red {
            return Some(self.compare(&s.to));
        }
        if !came && !about {
            return None;
        }
        // Nothing shows that the red node began it, so without a target it proves nothing.
        if s.from.is_empty() && (s.to.is_empty() || self.step.target.is_empty()) {
            return Some(if came { Same::Came } else { Same::Unsaid });
        }
        let ends: Vec<IpAddr> = s.from.iter().chain(&s.to).copied().collect();
        Some(match self.compare(&ends) {
            Same::Free | Same::Unsaid => Same::Came,
            // About the red node, and both ends are others.
            Same::No | Same::Name if !came && !s.from.is_empty() && !s.to.is_empty() => Same::Came,
            same => same,
        })
    }

    fn who(&self, r: &Report) -> Who {
        let named = |m: &Option<String>| m.as_ref().is_some_and(|m| self.macs.contains(m));
        let red = self.step.source.iter().any(|a| r.by(*a));
        if red || named(&r.mac) || r.seen.iter().any(|s| self.names_device(s)) {
            return Who::Red;
        }
        let signature = kinds::either_way(&r.rule);
        let red = |a: &IpAddr| self.step.source.contains(a);
        if signature && (r.seen.iter()).any(|s| s.from.iter().chain(&s.to).any(red)) {
            return Who::Red;
        }
        if self.besides.iter().any(|a| r.by(*a)) {
            return Who::Unclear;
        }
        if let Some(w) = r.who {
            // Of a signature it is the computer inside, which may be the target.
            let nets = self.step.nets().count();
            let mine = self.step.nets().any(|n| n.contains(&w));
            let could = mine || nets < self.step.target.len() || nets == 0;
            let ends = |s: &Seen| !s.from.is_empty() && !s.to.is_empty();
            let shown = r.whole && !r.seen.is_empty() && r.seen.iter().all(ends);
            return if signature && could && !shown {
                Who::Unclear
            } else {
                Who::Other
            };
        }
        // The red node can have a new one, which nobody wrote down.
        if let Some(m) = &r.mac {
            return if self.elsewhere.contains(m) {
                Who::Other
            } else {
                Who::Unclear
            };
        }
        // About an account, and the entries can be those of the signature.
        if kinds::with_signature(&r.rule) {
            return Who::Unclear;
        }
        let sources = r.counted == "sources" && !r.values.is_empty();
        let all = !r.seen.is_empty() && r.seen.iter().all(|s| !s.from.is_empty());
        if r.whole && (sources || all) {
            Who::Other
        } else {
            Who::Unclear
        }
    }

    /// How the target of a report about a decoy or logins stands to that of the step, by
    /// what the red node did at that time.
    fn loose(&self, r: &Report) -> Fit {
        let both = kinds::with_signature(&r.rule);
        let own: Vec<&Seen> = (r.seen.iter())
            .filter(|s| !(both && s.hit) && (s.ts.is_none() || self.has(s)))
            .filter(|s| self.piece(r, s).is_some())
            .collect();
        let mut to: Vec<IpAddr> = own.iter().flat_map(|s| &s.to).copied().collect();
        if matches!(self.compare(&to), Same::Yes | Same::Free) {
            return Fit::Yes;
        }
        to.sort();
        to.dedup();
        let mut names: Vec<String> = own.iter().filter_map(|s| s.machine.clone()).collect();
        names.sort();
        names.dedup();
        let more = if names.len() > 5 { " and others" } else { "" };
        let names: Vec<String> = names.iter().take(5).map(|n| format!("\"{n}\"")).collect();
        let names = names.join(", ") + more;
        Fit::Unnamed(match (to.is_empty(), names.is_empty()) {
            (true, true) => "it does not say which target".into(),
            (true, false) => format!("of the target it shows only a name: {names}"),
            (false, true) => format!("the target it shows is {}", addresses(&to)),
            (false, false) => format!("the target it shows is {}, named {names}", addresses(&to)),
        })
    }

    /// A report of the right kind about the red node, by what it is dated and by its
    /// target. One piece of it has to fit in both: it can have grown for hours. What it
    /// leaves open is no fit.
    fn dated(&self, r: &Report) -> Option<Fit> {
        let of = |s: Same, now: bool| match s {
            Same::Yes | Same::Free => Fit::Yes,
            Same::Name => Fit::Unnamed(format!(
                "its target is {}; whether that is yours is not known, as the journal has a name",
                addresses(&self.reached(r, now))
            )),
            Same::Unsaid if !self.reached(r, now).is_empty() => Fit::Unclear(MORE),
            Same::Unsaid => Fit::Unclear(WHOM),
            Same::Came => Fit::Unclear(CAME),
            Same::No => self.another(r, now),
        };
        let now: Vec<Same> = (r.seen.iter().filter(|s| self.has(s)))
            .filter_map(|s| self.piece(r, s))
            .collect();
        if r.counted == "sources" {
            // Each source is shown once, whenever that was; it counts when the last came.
            return self.window.has(r.ts).then(|| match now.first() {
                Some(_) => self.loose(r),
                None => Fit::Unclear("it shows the red node only at another time, or not when"),
            });
        }
        if loosely(r) {
            return self.window.has(r.ts).then(|| self.loose(r));
        }
        let dated = r.seen.iter().any(|s| s.ts.is_some());
        let either = kinds::either_way(&r.rule);
        // What the other rule found has the time of the report.
        let grows = kinds::grows(&r.rule) && !kinds::with_signature(&r.rule);
        if !dated || !grows {
            return self.window.has(r.ts).then(|| match self.same_target(r) {
                // Its time is that of the first entry.
                Same::Yes | Same::Free | Same::Name if either && r.seen.len() > 1 => {
                    Fit::Unclear(NO_TIME)
                }
                s => of(s, false),
            });
        }
        let open = |s: &Seen| s.ts.is_none() && self.piece(r, s).is_some_and(|s| s != Same::No);
        let timeless = || r.seen.iter().any(open);
        match Same::best(&now) {
            Some(Same::No) | None if !r.whole => {
                let near = !now.is_empty() || self.window.has(r.ts);
                near.then_some(Fit::Unclear(MORE))
            }
            Some(Same::No) | None if (!now.is_empty() || self.window.has(r.ts)) && timeless() => {
                Some(Fit::Unclear(NO_TIME))
            }
            Some(s) => Some(of(s, true)),
            None if self.window.has(r.ts) => {
                Some(Fit::No("about something else at that time".into()))
            }
            None => None,
        }
    }

    /// Whether a report that hushwatch could not see is about what the step needs.
    fn blinded(&self, r: &Report) -> bool {
        let of = r.entity.split_once(':').map_or("", |x| x.1);
        if r.rule == "table_full" {
            let own = |k: &&Kind| k.rules.iter().any(|x| x.starts_with(of));
            return self.open() || self.kinds.iter().any(own);
        }
        if kinds::part_of(&r.rule) == Some(Part::Lists) {
            return self.open() || self.lists();
        }
        let needs = |k: &&Kind| k.needs.sources().iter().any(|n| is_source(of, n));
        r.entity.starts_with("many:") || self.kinds.iter().any(needs)
    }

    /// Whether the report, or a part of it about the red node, is dated in the step.
    fn is_dated(&self, r: &Report) -> bool {
        let named = |a: &IpAddr| self.step.source.contains(a);
        let ts = |s: &Seen| {
            s.ts.is_some_and(|t| self.window.has(t))
                && (s.from.iter().chain(&s.to).any(named) || self.names_device(s))
        };
        self.window.has(r.ts) || kinds::grows(&r.rule) && r.seen.iter().any(ts)
    }

    /// How a report stands to the step, if it has to do with it.
    fn fit(&self, r: &Report, k: &Known) -> Option<Fit> {
        let dated = self.is_dated(r);
        let touches = |s: Span| s.to >= self.until.from && s.from <= self.until.to;
        let came = k.record.stored(&r.id).is_some_and(touches);
        if !dated && !came {
            return None;
        }
        if kinds::part_of(&r.rule).is_none() && !self.step.expect.contains(&r.rule) {
            return Some(Fit::Unclear("this program does not know such a report"));
        }
        if kinds::blinds(&r.rule) && self.blinded(r) {
            return Some(Fit::Unclear("hushwatch did not see all of that time"));
        }
        let who = self.who(r);
        let fits = self.kind_fits(r);
        if fits && who == Who::Red {
            // Whatever its date, what is wholly about another target is not of this step.
            let other = r.whole || !kinds::grows(&r.rule);
            let late = if other && self.same_target(r) == Same::No {
                self.another(r, false)
            } else {
                Fit::Unclear(WRONG_CLOCK)
            };
            return self.dated(r).or(came.then_some(late));
        }
        if who == Who::Unclear && (fits || self.open()) {
            return Some(Fit::Unclear(
                "it does not say whether it is about the red node",
            ));
        }
        // Of another kind, or about others.
        if !dated && !self.open() {
            return None;
        }
        let mut hosts = (self.step.nets()).filter(|n| n.prefix_len() == n.max_prefix_len());
        let named = self.step.source.iter().any(|a| r.names(*a));
        if who == Who::Other && named {
            Some(Fit::No("names the red node, but another one did it".into()))
        } else if who == Who::Red || named {
            Some(Fit::No("about the red node, but of another kind".into()))
        } else if hosts.any(|n| r.names(n.addr())) {
            Some(Fit::No("names the target, and not the red node".into()))
        } else {
            None
        }
    }

    /// Whether this report can have kept back another of the same rule during the step.
    /// If a clock is wrong, it is when it came that counts.
    fn quiets(&self, r: &Report, k: &Known, set: &Settings) -> bool {
        let span = Span::new(self.window.from - set.quiet, self.until.to);
        let touches = |s: Span| s.to >= span.from && s.from <= span.to;
        span.has(r.ts) || k.record.stored(&r.id).is_some_and(touches)
    }

    fn shown(&self, r: &Report, k: &Known, set: &Settings, note: &str) -> Shown {
        let event = Span::new(r.ts, r.ts).wider(set.sensor);
        let stored = k.record.stored(&r.id);
        Shown {
            event_after_start: Some(event.since(self.start).secs()),
            stored_after_start: stored.map(|s| s.since(self.start).secs()),
            ..plain(r, k, set, note)
        }
    }
}

/// Whether the target may have another address in the report. Logins that came late have
/// the same logs as those in time.
fn loosely(r: &Report) -> bool {
    kinds::names_loosely(&r.rule) || ["accounts", "sources"].contains(&r.counted.as_str())
}

/// The first of them, as text.
fn addresses(all: &[IpAddr]) -> String {
    let more = if all.len() > 5 { " and others" } else { "" };
    let all: Vec<String> = all.iter().take(5).map(|a| a.to_string()).collect();
    all.join(", ") + more
}

fn plain(r: &Report, k: &Known, set: &Settings, note: &str) -> Shown {
    let event = Span::new(r.ts, r.ts).wider(set.sensor);
    let stored = k.record.stored(&r.id);
    Shown {
        id: r.id.clone(),
        rule: r.rule.clone(),
        confidence: r.confidence.clone(),
        about: r.entity.clone(),
        summary: r.summary.clone(),
        event: show(r.ts),
        stored_between: stored.map(both),
        event_after_start: None,
        stored_after_start: None,
        stored_after_event: stored.map(|s| s.since(event).secs()),
        fits_also: vec![],
        note: note.into(),
    }
}

fn both(s: Span) -> [String; 2] {
    [show(s.from), show(s.to)]
}

fn part(s: &Status, p: Part) -> Option<(Learning, &'static str)> {
    Some(match p {
        Part::Rules | Part::Sources => return None,
        Part::Devices => (s.devices, "reports about devices"),
        Part::Messages => (s.messages, "reports about new messages"),
        Part::Rhythms => (s.rhythms, "reports about regular contacts"),
        Part::Uploads => (s.uploads, "reports about slow uploads"),
        Part::Absence => (s.absence, "reports about what is missing"),
        Part::Habits => (s.habits, "reports about habits"),
        Part::Reflex => (s.reflex, "levels of each computer"),
        Part::Profiles => (s.profiles, "profiles of devices"),
        Part::Lists => (s.lists, "lists of known bad addresses"),
    })
}

/// What a verdict rests on.
struct Found {
    verdict: Verdict,
    why: Vec<String>,
    earlier: Option<Shown>,
}

impl Found {
    fn new(verdict: Verdict, why: impl Into<String>) -> Found {
        Found {
            verdict,
            why: vec![why.into()],
            earlier: None,
        }
    }
}

pub fn judge(k: &Known, set: &Settings) -> Card {
    let all: Vec<At> = k.journal.steps.iter().map(|s| At::new(s, k, set)).collect();
    // For each step, the reports of its time by their place in the list.
    let near: Vec<Vec<(usize, Fit)>> = all
        .iter()
        .map(|a| {
            let of = |(i, r): (usize, &Report)| a.fit(r, k).map(|f| (i, f));
            k.reports.iter().enumerate().filter_map(of).collect()
        })
        .collect();
    // One that only came at that time, and is dated elsewhere, still belongs to no step.
    let mut used: HashSet<usize> = HashSet::new();
    for (a, near) in all.iter().zip(&near) {
        let own =
            |(i, f): &&(usize, Fit)| matches!(f, Fit::Unclear(_)) || a.is_dated(&k.reports[*i]);
        used.extend(near.iter().filter(own).map(|x| x.0));
    }
    let mut steps = Vec::new();
    for (n, a) in all.iter().enumerate() {
        let shared = |i: usize| -> Vec<usize> {
            let yes = |f: &Fit| matches!(f, Fit::Yes | Fit::Unnamed(_));
            let fits = |v: &Vec<(usize, Fit)>| v.iter().any(|(x, f)| *x == i && yes(f));
            let others = near.iter().enumerate();
            others
                .filter(|(m, v)| *m != n && fits(v))
                .map(|(m, _)| m + 1)
                .collect()
        };
        let mut reports = Vec::new();
        let mut unnamed = Vec::new();
        let mut loose = false;
        let mut unclear = Vec::new();
        let mut something_else = Vec::new();
        // Came at that time and is dated before, and is that of another step.
        let mut before = None;
        for (i, fit) in &near[n] {
            let r = &k.reports[*i];
            let with = |note: &str| a.shown(r, k, set, note);
            match fit {
                Fit::Yes => reports.push(Shown {
                    fits_also: shared(*i),
                    ..with(&a.target_note(r))
                }),
                Fit::Unnamed(why) => {
                    loose |= loosely(r);
                    unnamed.push(Shown {
                        fits_also: shared(*i),
                        ..with(why)
                    });
                }
                Fit::Unclear(why) if *why == WRONG_CLOCK && !shared(*i).is_empty() => {
                    before = Some(with(why));
                }
                Fit::Unclear(why) => unclear.push(with(why)),
                Fit::No(why) => something_else.push(with(why)),
            }
        }
        let trace = k.traces.get(n).cloned().flatten();
        let to = a.until.to;
        let mut proof = Proof::default();
        for kind in &a.kinds {
            let needs = kind.needs.sources();
            let step = Span::new(a.start.from, a.end.to);
            let middle = step.from + (step.to - step.from) / 2;
            let sure = Span::new(a.start.to.min(middle), a.end.from.max(middle));
            let p = k.record.proof(step, sure, to, needs, &set.limits);
            proof.doubts.extend(p.doubts);
            proof.notes.extend(p.notes);
            proof.repeats = p.repeats.or(proof.repeats);
            proof.last = p.last.or(proof.last);
            proof.restarted |= p.restarted;
            proof.left_out |= p.left_out;
        }
        doubts(a, k, set, &mut proof);
        let found = if reports.iter().any(|r| r.fits_also.is_empty()) {
            Found {
                verdict: Verdict::Caught,
                why: vec![],
                earlier: None,
            }
        } else if !reports.is_empty() {
            Found::new(
                Verdict::CaughtOrOther,
                "the steps overlap, and each report fits another one just as well",
            )
        } else if !unnamed.is_empty() {
            reports.append(&mut unnamed);
            Found::new(
                Verdict::TargetNotCompared,
                if loose {
                    "all fits but the target: a decoy may know only an inner address of its own, and a log only the name of the machine. Compare what the report shows with your target"
                } else {
                    "all fits but the target: the journal has a name, and reports have addresses. Give the address with -t"
                },
            )
        } else {
            let other = !something_else.is_empty();
            silent(a, k, set, &proof, &unclear, before, other, &mut used)
        };
        // Shown once.
        if let Some(e) = &found.earlier {
            something_else.retain(|s| s.id != e.id);
        }
        let mut notes = Vec::new();
        if found.verdict != Verdict::Caught {
            notes.append(&mut proof.notes);
            let said = a.kinds.iter().map(|k| k.note).filter(|n| !n.is_empty());
            notes.extend(said.map(String::from));
            notes.extend(traces(trace.as_ref()));
        }
        for r in &a.step.expect {
            if kinds::part_of(r).is_none() {
                notes.push(format!(
                    "this program does not know a report named {r}; is it spelled right?"
                ));
            }
        }
        if a.step.exit.is_some_and(|e| e != 0) {
            notes.push("the command ended with an error: did the step do what it should?".into());
        }
        notes.dedup();
        let target = a.step.target.iter().map(|t| match t {
            Target::Net(n) if n.prefix_len() == n.max_prefix_len() => n.addr().to_string(),
            Target::Net(n) => n.to_string(),
            Target::Name(n) => n.clone(),
        });
        steps.push(Line {
            number: n + 1,
            journal_line: a.step.line,
            label: a.step.label.clone(),
            kind: a.step.kind.name,
            source: a.step.source.iter().map(|a| a.to_string()).collect(),
            target: target.collect(),
            start_between: Some(both(a.start)),
            end_between: Some(both(a.end)),
            exit: a.step.exit,
            expected: a.step.expect.clone(),
            verdict: found.verdict,
            why: found.why,
            reports,
            earlier: found.earlier,
            unclear,
            something_else,
            alerts: trace,
            notes,
        });
    }
    for u in &k.journal.unusable {
        steps.push(unusable(u, steps.len() + 1));
    }
    let red: HashSet<IpAddr> = all.iter().flat_map(|a| &a.step.source).copied().collect();
    let macs: HashSet<&String> = all.iter().flat_map(|a| &a.macs).collect();
    let about_red = |r: &Report| {
        let came = |s: &Seen| s.to.iter().any(|a| red.contains(a));
        kinds::either_way(&r.rule) && r.seen.iter().any(came)
            || red.iter().any(|a| r.by(*a))
            || r.mac.as_ref().is_some_and(|m| macs.contains(m))
    };
    let since = all.iter().map(|a| a.window.from - DAY).min().unwrap_or(0);
    let without_step = (k.reports.iter().enumerate())
        .filter(|(i, r)| r.ts >= since && !used.contains(i) && about_red(r))
        .map(|(_, r)| plain(r, k, set, ""))
        .collect();
    let mut counts: BTreeMap<_, BTreeMap<_, usize>> = BTreeMap::new();
    for l in &steps {
        *counts
            .entry(l.kind)
            .or_default()
            .entry(l.verdict)
            .or_default() += 1;
    }
    Card {
        steps,
        without_step,
        counts,
    }
}

/// What else keeps a missing report from meaning something.
fn doubts(a: &At, k: &Known, set: &Settings, p: &mut Proof) {
    if !k.clock.known {
        p.doubts.push("the clocks were not compared (`red-step.sh clock`), so a report could be dated outside of the step".into());
    }
    if let Some(why) = k.blind {
        p.doubts.push(why.into());
        return;
    }
    p.doubts.extend(k.devices_doubt.map(String::from));
    let there: HashSet<&String> = k.reports.iter().map(|r| &r.id).collect();
    let came = k.record.came(a.until);
    let gone = came.filter(|id| !there.contains(id)).count();
    if gone > 0 {
        p.doubts.push(format!(
            "{gone} report(s) that came at that time are no longer in the index"
        ));
    }

    // The status counts what was left out, and not of whom.
    let mine = |n: &IpNet| {
        let target = |t: &IpNet| n.contains(t) || t.contains(n);
        a.step.source.iter().any(|s| n.contains(s)) || a.step.nets().any(target)
    };
    match &set.ignored {
        Some(all) if all.iter().any(mine) => p.doubts.push("an address of this step is in ignore_sources, so hushwatch leaves out what it does".into()),
        Some(all) if p.left_out && !all.is_empty() => p.notes.push("the engine left out events of addresses in ignore_sources at that time, and as you gave them, none is of this step".into()),
        _ if p.left_out => p.doubts.push("the engine left out events of addresses in ignore_sources at that time, and it does not say of which: say with --ignore-sources what is there".into()),
        _ => (),
    }

    // A router writes flow records only of what goes through it.
    let read = |s: &str| {
        let l = p.last.as_ref().and_then(|l| l.lines.get(s));
        l.is_some_and(|n| *n > 0)
    };
    let seen = |k: &&Kind| match k.needs {
        Needs::Connections => true,
        Needs::Any => !read("wazuh"),
        _ => false,
    };
    let flows = read("flowlanes") && !read("zeek") && !read("suricata");
    if flows && a.kinds.iter().any(seen) && !elsewhere(a.step) {
        p.doubts.push("only flow records came, and a router makes none of what stays inside of one subnet: the target may be in that of the red node".into());
    }

    // What was held back has to be explained by reports about others.
    let Some(repeats) = &p.repeats else { return };
    let mut unclear = Vec::new();
    for (rule, _) in repeats.iter().filter(|(r, n)| **n > 0 && a.holds_back(r)) {
        let near = |r: &&Report| r.rule == *rule && a.quiets(r, k, set);
        let all: Vec<Who> = k.reports.iter().filter(near).map(|r| a.who(r)).collect();
        if all.is_empty() || all.contains(&Who::Unclear) {
            unclear.push(format!("a report ({rule}) was held back at that time, as the same had been reported shortly before, and it cannot be seen whether it was about the red node"));
        }
    }
    p.doubts.append(&mut unclear);
}

/// Whether the targets are surely in another subnet than the red node. How large those
/// are is not known, so what begins alike counts as the same.
fn elsewhere(s: &Step) -> bool {
    let near = |a: &IpAddr, n: &IpNet| {
        let most = if a.is_ipv4() { 16 } else { 48 };
        let wide = IpNet::new(*a, most).map(|w| w.trunc());
        wide.is_ok_and(|w| w.contains(n) || n.contains(&w))
    };
    let names = s.nets().count() < s.target.len();
    let alike = s.nets().any(|n| s.source.iter().any(|a| near(a, n)));
    !(s.target.is_empty() || names || alike)
}

/// No report of its time fits.
#[allow(clippy::too_many_arguments)]
fn silent(
    a: &At,
    k: &Known,
    set: &Settings,
    proof: &Proof,
    unclear: &[Shown],
    placed: Option<Shown>,
    others: bool,
    used: &mut HashSet<usize>,
) -> Found {
    use Verdict::*;
    let known = proof.doubts.is_empty();
    let mut why = "hushwatch was working and had data of that time, and reported nothing that fits";
    // Something came, and nobody can say what it means for the step.
    if !unclear.is_empty() {
        let mut why: Vec<String> = Vec::new();
        for r in unclear {
            let w = format!("a report ({}) cannot be placed: {}", r.rule, r.note);
            if !why.contains(&w) && why.len() < 5 {
                why.push(w);
            }
        }
        return Found {
            verdict: NotKnown,
            why,
            earlier: None,
        };
    }
    if a.open() && others {
        return Found::new(
            NotKnown,
            "something was reported; for this kind you have to see yourself whether it fits (or name the report with expect)",
        );
    }
    let fits = |r: &Report| a.kind_fits(r) && a.who(r) != Who::Other;
    let all = || k.reports.iter().enumerate().filter(|(_, r)| fits(r));
    let after = Span::new(a.window.to + 1, a.until.to);
    let other = |r: &Report| a.same_target(r) == Same::No;
    if let Some((i, r)) = all().find(|(_, r)| after.has(r.ts) && !other(r)) {
        used.insert(i);
        let mut f = Found::new(
            NotKnown,
            "a report that would fit is dated shortly after the step; it may belong to it",
        );
        f.earlier = Some(a.shown(r, k, set, "dated after the step"));
        return f;
    }
    // Then it has forgotten what it had reported, and holds nothing back.
    if proof.restarted {
        return Found {
            verdict: NotKnown,
            why: proof.doubts.clone(),
            earlier: None,
        };
    }

    // Held back, as the same source was reported a short time before.
    // One of its own time is about another target, or it would have fitted.
    let quiet = |r: &&Report| {
        a.holds_back(&r.rule) && r.ts <= a.window.to && a.quiets(r, k, set) && a.who(r) == Who::Red
    };
    let held = |r: &Report| {
        let all = proof.repeats.as_ref()?;
        Some(all.get(&r.rule).copied().unwrap_or(0))
    };
    // Of several, one that did hold something back.
    let last = k.reports.iter().filter(quiet);
    let last = last.max_by_key(|r| (held(r) > Some(0), r.ts));
    let mut earlier = None;
    if let Some(r) = last {
        let shown = a.shown(r, k, set, &a.target_note(r));
        if known && held(r) == Some(0) {
            // It would have been counted, so there was nothing to hold back.
            why = "a report made shortly before would have kept this one back, but the engine held nothing back at that time: it did not find it";
            earlier = Some(shown);
        } else {
            let whole = r.ts <= a.window.from && a.window.to <= r.ts + set.quiet;
            let quiet = set.quiet / SECOND;
            let (verdict, why) = match a.same_target(r) {
                _ if !whole => (
                    NotKnown,
                    format!(
                        "another report about the same source kept back anything in a part of this step: for {quiet} s after it the same source is not reported again"
                    ),
                ),
                _ if !a.kind_fits(r) => (
                    NotKnown,
                    format!(
                        "a report about something else of the same source kept this one back, if there was one: for {quiet} s after a report ({}) there is no other",
                        r.rule
                    ),
                ),
                Same::Yes => (
                    CoveredByEarlier,
                    format!(
                        "after a report the same source is not reported again for {quiet} s; the one before is about the same computers. Whether this step alone would have been reported is not known"
                    ),
                ),
                Same::Free | Same::Unsaid | Same::Came => (
                    CoveredByEarlier,
                    format!(
                        "after a report the same source is not reported again for {quiet} s. The one before does not say whether it was the same target. Whether this step alone would have been reported is not known"
                    ),
                ),
                Same::Name => (
                    NotKnown,
                    format!(
                        "a report kept this one back, if there was one: the same source is not reported again for {quiet} s. Whether that was about the same target is not known, as the journal has a name"
                    ),
                ),
                Same::No => (
                    NotKnown,
                    format!(
                        "a report about another target kept this one back, if there was one: the same source is not reported again for {quiet} s. Wait that long between such steps"
                    ),
                ),
            };
            let mut f = Found::new(verdict, why);
            f.earlier = Some(shown);
            return f;
        }
    }
    // One that goes on taking in what comes, and does not show all of it.
    let long = Span::new(a.window.from - DAY, a.window.to);
    let more = |r: &Report| kinds::grows(&r.rule) && !r.whole && long.has(r.ts);
    if let Some((_, r)) = all().find(|(_, r)| more(r)) {
        let mut f = Found::new(
            NotKnown,
            "an earlier report takes in what comes later, and does not show all of it",
        );
        f.earlier = Some(a.shown(r, k, set, MORE));
        return f;
    }
    let once = all().filter(|(_, r)| kinds::once(&r.rule) && r.ts < a.window.from);
    // About which target must be known, unless there is none.
    let same = |r: &Report| {
        a.step.target.is_empty()
            || kinds::part_of(&r.rule) == Some(Part::Devices) && !kinds::names_target(&r.rule)
            || a.same_target(r) == Same::Yes
    };
    if let Some((_, r)) = once
        .filter(|(_, r)| a.who(r) == Who::Red && same(r))
        .max_by_key(|(_, r)| r.ts)
    {
        let mut f = Found::new(
            CoveredByEarlier,
            "this is reported only the first time, and that was before the step",
        );
        f.earlier = Some(a.shown(r, k, set, "made before the step"));
        return f;
    }

    let then = proof.last.as_ref();
    // What is expected, and not always due.
    for e in a.step.expect.iter().filter(|e| !kinds::always_due(e)) {
        let Some(p) = kinds::part_of(e) else {
            return Found::new(
                NotKnown,
                format!(
                    "this program does not know a report named {e}, so it cannot say whether one was due"
                ),
            );
        };
        if a.kinds.iter().any(|k| k.rules.contains(&e.as_str())) {
            continue;
        }
        let l = then.or(k.status).and_then(|s| part(s, p));
        return Found::new(
            NotKnown,
            match l {
                Some((l, name)) if l.off => format!("{e} was not due: the {name} are switched off"),
                _ => format!(
                    "nothing in the index tells whether {e} was due: that depends on what hushwatch had learned before, or on other things than this step"
                ),
            },
        );
    }
    if a.lists() {
        let off = then
            .or(k.status)
            .and_then(|s| part(s, Part::Lists))
            .is_some_and(|(l, _)| l.off);
        let mut f = Found::new(
            NotKnown,
            if off {
                "this hushwatch has no lists of known bad addresses, or they are switched off, so no report (list_hit) was due"
            } else {
                "whether the address was on one of the lists at that time is not in the index. And after the first report of a day about a computer and a list, there is another only when there are twice as many"
            },
        );
        f.why.extend(proof.doubts.iter().cloned());
        return f;
    }
    if let Some(kind) = a.kinds.iter().find(|k| k.only_new) {
        if let Some((l, name)) = then.or(k.status).and_then(|s| part(s, kind.part)) {
            if l.off {
                let when = if then.is_some() { "were" } else { "are now" };
                return Found::new(NotKnown, format!("the {name} {when} switched off"));
            }
            if l.learning > 0 && l.ready == 0 && kind.part != Part::Devices {
                return Found::new(
                    StillLearning,
                    format!("the {name} need days of learning, and that was not over"),
                );
            }
            if l.inputs > 0 && kind.name != "new-device" {
                return Found::new(
                    StillLearning,
                    "what is usual in the sensor's data was still being learned",
                );
            }
        }
        if kind.part == Part::Devices {
            let first = k.devices.iter().filter(|d| a.macs.contains(&d.mac));
            let first = first.map(|d| d.first).min();
            if let Some(f) = first {
                if kind.name == "new-device" && f < a.window.from {
                    return Found::new(
                        NotKnown,
                        format!("the device was known already, since {}", show(f)),
                    );
                }
                if kind.name != "new-device" && a.start.from - f < LEARNED {
                    return Found::new(
                        StillLearning,
                        format!(
                            "hushwatch knows the red node only since {}, and learns for 14 days what a device usually does",
                            show(f)
                        ),
                    );
                }
            }
        }
        let mut f = Found::new(
            NotKnown,
            if kind.slow {
                "this takes days or weeks to be reported, so nothing can be said from one step"
            } else {
                "only what is new is reported, and nothing in the index tells whether this was new to hushwatch"
            },
        );
        f.why.extend(proof.doubts.iter().cloned());
        return f;
    }
    let mut doubts = proof.doubts.clone();
    doubts.extend(a.step.exit.and_then(not_done));
    if a.kinds.iter().any(|k| k.needs == Needs::Decoy) && !a.decoys_spoke(k) {
        doubts.push("a decoy speaks only when it is touched, and no report shows that this decoy did so during the step: it, or the way from it, may not work".into());
    }
    if !doubts.is_empty() {
        return Found {
            verdict: NotKnown,
            why: doubts,
            earlier,
        };
    }
    if let Some(r) = placed {
        let mut f = Found::new(
            NotKnown,
            "a report that would fit came during the step or soon after. It is dated as if it belonged to an earlier step, which is only right if the clock of the sensor is",
        );
        f.earlier = Some(r);
        return f;
    }
    Found {
        earlier,
        ..Found::new(Missed, why)
    }
}

/// Whether the exit code leaves open that the step took place, as shells give it. A
/// program can end with such a number by itself, and nobody can tell the two apart.
fn not_done(exit: i64) -> Option<String> {
    match exit {
        126 | 127 => Some(format!(
            "the command was not started (exit code {exit}), so there was perhaps nothing to report"
        )),
        // Some programs write down a signal as a number below zero.
        e if !(0..=128).contains(&e) => Some(format!(
            "the command was perhaps broken off (exit code {exit}), and it is not certain how much of the step took place"
        )),
        _ => None,
    }
}

fn traces(t: Option<&Trace>) -> Vec<String> {
    let Some(t) = t else {
        return vec!["it could not be looked up whether an alert of Wazuh shows the step".into()];
    };
    if t.of_source > 0 {
        return vec![format!(
            "{} stored alert(s) of Wazuh show the red node at that time",
            t.of_source
        )];
    }
    let mut v = vec!["no trace of the red node in the stored alerts of Wazuh. What the sensor saw is not stored, so it is not known whether the sensor saw the step".to_string()];
    if t.of_target > 0 {
        v.push(format!(
            "{} stored alert(s) name the target, but not the red node",
            t.of_target
        ));
    }
    v
}

fn unusable(u: &Unusable, number: usize) -> Line {
    Line {
        number,
        journal_line: u.line,
        label: u.label.clone(),
        kind: u.kind.map_or("unreadable", |k| k.name),
        source: vec![],
        target: vec![],
        start_between: None,
        end_between: None,
        exit: None,
        expected: vec![],
        verdict: Verdict::NotKnown,
        why: vec![format!(
            "this entry of the journal cannot be used: {}",
            u.why
        )],
        reports: vec![],
        earlier: None,
        unclear: vec![],
        something_else: vec![],
        alerts: None,
        notes: vec![],
    }
}
