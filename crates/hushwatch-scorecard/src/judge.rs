//! Holds each step against the reports, and says what became of it.
//!
//! "Missed" is the last thing said, and only if nothing speaks against it: it is a
//! statement about hushwatch, and a wrong one would hide a feed that was dead.

use crate::journal::{Journal, Step, Unusable};
use crate::kinds::{self, Kind, Part};
use crate::record::{Learning, Limits, Proof, Record, Status};
use crate::report::Report;
use crate::time::{DAY, SECOND, Secs, Span, show};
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
    /// A report made shortly before stands for this one, too.
    CoveredByEarlier,
    StillLearning,
    Missed,
    NotKnown,
}

impl Verdict {
    pub const ALL: [Verdict; 6] = [
        Verdict::Caught,
        Verdict::CaughtOrOther,
        Verdict::CoveredByEarlier,
        Verdict::StillLearning,
        Verdict::Missed,
        Verdict::NotKnown,
    ];

    pub fn text(self) -> &'static str {
        match self {
            Verdict::Caught => "caught",
            Verdict::CaughtOrOther => "caught, or another step",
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
    pub limits: Limits,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            quiet: 600 * SECOND,
            sensor: 10 * SECOND,
            wait: None,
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
    /// When a device with this address was first seen.
    pub devices: &'a [(IpAddr, i64)],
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

#[derive(Clone, Copy, PartialEq)]
enum Fit {
    Yes,
    No(&'static str),
}

/// A step with its times by hushwatch's clock.
struct At<'a> {
    step: &'a Step,
    start: Span,
    end: Span,
    /// When an event of it can be dated.
    window: Span,
    /// The kinds whose reports it can have: its own, or those of what is expected.
    kinds: Vec<&'static Kind>,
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
        At {
            step,
            start,
            end,
            window: Span::new(start.from, end.to).wider(set.sensor),
            kinds,
        }
    }

    fn wait(&self, set: &Settings) -> i64 {
        let usual = self.kinds.iter().map(|k| k.wait_secs).max();
        set.wait.unwrap_or(usual.unwrap_or(600) * SECOND)
    }

    fn kind_fits(&self, r: &Report) -> bool {
        if !self.step.expect.is_empty() {
            return self.step.expect.contains(&r.rule);
        }
        let k = self.step.kind;
        let late = r.rule == "late_events" && k.late.contains(&r.counted.as_str());
        k.rules.contains(&r.rule.as_str()) || late
    }

    fn by_source(&self, r: &Report) -> bool {
        self.step.source.iter().any(|a| r.by(*a))
    }

    fn same_target(&self, r: &Report) -> bool {
        let told = kinds::names_target(&r.rule) && r.reached().next().is_some();
        let reached = || {
            r.reached()
                .any(|a| self.step.nets().any(|n| n.contains(&a)))
        };
        !told || self.step.nets().next().is_none() || reached()
    }

    fn at_time(&self, r: &Report, span: Span) -> bool {
        let named = |a: &IpAddr| self.step.source.contains(a);
        let later = || {
            r.seen
                .iter()
                .any(|s| s.ts.is_some_and(|t| span.has(t)) && s.from.iter().chain(&s.to).any(named))
        };
        span.has(r.ts) || kinds::grows(&r.rule) && later()
    }

    /// How a report of that time stands to the step, if it has to do with it.
    fn fit(&self, r: &Report) -> Option<Fit> {
        let source = self.by_source(r);
        let hosts = || {
            self.step
                .nets()
                .filter(|n| n.prefix_len() == n.max_prefix_len())
        };
        Some(if source && self.kind_fits(r) && self.same_target(r) {
            Fit::Yes
        } else if source && self.kind_fits(r) {
            Fit::No("of the right kind, but about another target")
        } else if self.step.source.iter().any(|a| r.names(*a)) {
            Fit::No("about the red node, but of another kind")
        } else if hosts().any(|n| r.names(n.addr())) {
            Fit::No("names the target, and not the red node")
        } else {
            return None;
        })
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
        Part::Rules => return None,
        Part::Devices => (s.devices, "reports about devices"),
        Part::Messages => (s.messages, "reports about new messages"),
        Part::Rhythms => (s.rhythms, "reports about regular contacts"),
        Part::Uploads => (s.uploads, "reports about slow uploads"),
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
            let of = |(i, r): (usize, &Report)| {
                a.at_time(r, a.window)
                    .then(|| a.fit(r))
                    .flatten()
                    .map(|f| (i, f))
            };
            k.reports.iter().enumerate().filter_map(of).collect()
        })
        .collect();
    let mut used: HashSet<usize> = near.iter().flatten().map(|x| x.0).collect();
    let mut steps = Vec::new();
    for (n, a) in all.iter().enumerate() {
        let shared = |i: usize| -> Vec<usize> {
            let fits = |v: &Vec<(usize, Fit)>| v.contains(&(i, Fit::Yes));
            let others = near.iter().enumerate();
            others
                .filter(|(m, v)| *m != n && fits(v))
                .map(|(m, _)| m + 1)
                .collect()
        };
        let mut reports = Vec::new();
        let mut something_else = Vec::new();
        for (i, fit) in &near[n] {
            let r = &k.reports[*i];
            match fit {
                Fit::Yes => {
                    let silent = kinds::names_target(&r.rule) && r.reached().next().is_none();
                    let note = if silent {
                        "it does not say which target"
                    } else {
                        ""
                    };
                    reports.push(Shown {
                        fits_also: shared(*i),
                        ..a.shown(r, k, set, note)
                    });
                }
                Fit::No(why) => something_else.push(a.shown(r, k, set, why)),
            }
        }
        let trace = k.traces.get(n).cloned().flatten();
        let heard = trace.as_ref().is_some_and(|t| t.of_source > 0);
        let to = a.end.to + a.wait(set);
        let mut proof = Proof::default();
        for kind in &a.kinds {
            let wazuh = kind.needs == kinds::Needs::Wazuh;
            let needs = kind.needs.sources();
            let p = k
                .record
                .proof(a.start.from, to, needs, heard && wazuh, &set.limits);
            proof.doubts.extend(p.doubts);
            proof.notes.extend(p.notes);
            proof.repeats = p.repeats.or(proof.repeats);
            proof.last = p.last.or(proof.last);
        }
        doubts(a, k, to, &mut proof);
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
        } else {
            silent(a, k, set, &proof, !something_else.is_empty(), &mut used)
        };
        let mut notes = Vec::new();
        if found.verdict != Verdict::Caught {
            notes.append(&mut proof.notes);
            let said = a.kinds.iter().map(|k| k.note).filter(|n| !n.is_empty());
            notes.extend(said.map(String::from));
            notes.extend(traces(trace.as_ref()));
        }
        for r in &a.step.expect {
            if !kinds::all().iter().any(|k| k.rules.contains(&r.as_str())) {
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
            crate::journal::Target::Net(n) if n.prefix_len() == n.max_prefix_len() => {
                n.addr().to_string()
            }
            crate::journal::Target::Net(n) => n.to_string(),
            crate::journal::Target::Name(n) => n.clone(),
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
            something_else,
            alerts: trace,
            notes,
        });
    }
    for u in &k.journal.unusable {
        steps.push(unusable(u, steps.len() + 1));
    }
    let red: HashSet<IpAddr> = all.iter().flat_map(|a| &a.step.source).copied().collect();
    let since = all.iter().map(|a| a.window.from - DAY).min().unwrap_or(0);
    let without_step = (k.reports.iter().enumerate())
        .filter(|(i, r)| r.ts >= since && !used.contains(i) && red.iter().any(|a| r.by(*a)))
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
fn doubts(a: &At, k: &Known, to: i64, p: &mut Proof) {
    if !k.clock.known {
        p.doubts.push("the clocks were not compared (`red-step.sh clock`), so a report could be dated outside of the step".into());
    }
    if let Some(why) = k.blind {
        p.doubts.push(why.into());
        return;
    }
    let there: HashSet<&String> = k.reports.iter().map(|r| &r.id).collect();
    let span = Span::new(a.start.from, to);
    let gone = k.record.came(span).filter(|id| !there.contains(id)).count();
    if gone > 0 {
        p.doubts.push(format!(
            "{gone} report(s) that came at that time are no longer in the index"
        ));
    }
}

/// No report of its time fits.
fn silent(
    a: &At,
    k: &Known,
    set: &Settings,
    proof: &Proof,
    others: bool,
    used: &mut HashSet<usize>,
) -> Found {
    use Verdict::*;
    let known = proof.doubts.is_empty();
    let fits = |r: &Report| a.kind_fits(r) && a.by_source(r);
    let all = || k.reports.iter().enumerate().filter(|(_, r)| fits(r));
    let after = Span::new(a.window.to + 1, a.end.to + a.wait(set));
    if let Some((i, r)) = all().find(|(_, r)| after.has(r.ts) && a.same_target(r)) {
        used.insert(i);
        let mut f = Found::new(
            NotKnown,
            "a report that would fit is dated shortly after the step; it may belong to it",
        );
        f.earlier = Some(a.shown(r, k, set, "dated after the step"));
        return f;
    }

    // Held back, as the same source was reported a short time before.
    // One of its own time is about another target, or it would have fitted.
    let before = |r: &Report| r.ts <= a.window.to && r.ts + set.quiet > a.window.from;
    let quiet = all().filter(|(_, r)| kinds::stays_quiet(&r.rule) && before(r));
    if let Some((_, r)) = quiet.max_by_key(|(_, r)| r.ts) {
        let held = proof.repeats.as_ref().filter(|_| known);
        let held = held.map(|h| h.get(&r.rule).copied().unwrap_or(0));
        let whole = r.ts <= a.window.from && a.window.to <= r.ts + set.quiet;
        let quiet = set.quiet / SECOND;
        let (verdict, why) = match held {
            // It would have been counted, so there was nothing to hold back.
            Some(0) => (Missed, "a report made shortly before would have kept this one back, but the engine held nothing back at that time: it did not find it".to_string()),
            _ if whole && a.same_target(r) => (CoveredByEarlier, format!(
                "after a report the same source is not reported again for {quiet} s; the one before is about the same computers. Whether this step alone would have been reported is not known"
            )),
            _ if whole => (NotKnown, format!(
                "a report about another target kept this one back, if there was one: the same source is not reported again for {quiet} s. Wait that long between such steps"
            )),
            _ => (NotKnown, format!(
                "another report about the same source kept back anything in a part of this step: for {quiet} s after it the same source is not reported again"
            )),
        };
        let mut f = Found::new(verdict, why);
        f.earlier = Some(a.shown(r, k, set, ""));
        return f;
    }
    let once = all().filter(|(_, r)| kinds::once(&r.rule) && r.ts < a.window.from);
    if let Some((_, r)) = once
        .filter(|(_, r)| a.same_target(r))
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
            let first = k.devices.iter().filter(|(d, _)| a.step.source.contains(d));
            let first = first.map(|x| x.1).min();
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
    if a.step.kind.name == "other" && a.step.expect.is_empty() && others {
        return Found::new(
            NotKnown,
            "something was reported; for this kind you have to see yourself whether it fits (or name the report with expect)",
        );
    }
    if !known {
        return Found {
            verdict: NotKnown,
            why: proof.doubts.clone(),
            earlier: None,
        };
    }
    Found::new(
        Missed,
        "hushwatch was working and had data of that time, and reported nothing that fits",
    )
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
        something_else: vec![],
        alerts: None,
        notes: vec![],
    }
}
