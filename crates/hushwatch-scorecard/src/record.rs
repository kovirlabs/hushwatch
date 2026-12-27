//! What hushwatch was doing while the test ran.
//!
//! The engine keeps only one status document, and overwrites it twice a minute. So
//! afterwards nothing in the index says whether it was running an hour ago, and
//! nothing says when a report was stored. This looks again and again while the
//! test runs, and writes down both. Without it no step can be called missed.

use crate::index::Index;
use crate::time::{self, DAY, SECOND, Span};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::time::Duration;
use tw_event::{clean, parse_timestamp};

/// Most bytes read of one record: about nine days at the usual pace.
const MOST: u64 = 64 << 20;
/// Names kept of anything the status lists.
const NAMES: usize = 64;

/// Packets of a capture tool since it last spoke of itself.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Capture {
    pub at: i64,
    pub packets: Option<u64>,
    pub dropped: Option<u64>,
    pub missed_percent: Option<f64>,
}

/// Whether a part of the engine is on, and how much of it is still learning.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Learning {
    pub off: bool,
    pub learning: u64,
    pub ready: u64,
    /// Inputs of which it is not known yet what is new there.
    pub inputs: u64,
}

/// What matters here of the engine's status.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    pub at: i64,
    /// Events the rules have looked at, since the engine was started.
    pub events: u64,
    /// Lines read of each kind of source.
    pub lines: BTreeMap<String, u64>,
    /// Findings held back, because the same was reported a short time before.
    pub repeats: BTreeMap<String, u64>,
    pub not_read_yet: u64,
    pub waiting: u64,
    /// Lines or reports that are gone for good.
    pub lost: u64,
    pub ignored: u64,
    /// Reports stored since the start.
    pub stored: u64,
    /// Lines that were damaged, by kind of source.
    pub unreadable: BTreeMap<String, u64>,
    /// Computers that a rule had to stop following.
    pub forgotten: u64,
    /// Events dated in the future.
    pub ahead: u64,
    /// `heard`, `silent` or `never_heard`, by the names of the configuration.
    pub sources: BTreeMap<String, String>,
    pub capture: BTreeMap<String, Capture>,
    pub devices: Learning,
    pub messages: Learning,
    pub rhythms: Learning,
    pub uploads: Learning,
    pub absence: Learning,
    pub habits: Learning,
    pub reflex: Learning,
    pub profiles: Learning,
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}

fn map<T>(v: &Value, f: impl Fn(&Value) -> T) -> BTreeMap<String, T> {
    let all = v.as_object().into_iter().flatten().take(NAMES);
    all.map(|(k, v)| (clean(k, 100), f(v))).collect()
}

impl Status {
    /// What only grows while the engine runs.
    fn counters(&self) -> impl Iterator<Item = (&str, &str, u64)> {
        let one = [
            ("events", self.events),
            ("lost", self.lost),
            ("ignored", self.ignored),
            ("stored", self.stored),
            ("forgotten", self.forgotten),
            ("ahead", self.ahead),
        ];
        let many = [
            ("lines", &self.lines),
            ("repeats", &self.repeats),
            ("unreadable", &self.unreadable),
        ];
        let many = many.into_iter();
        many.flat_map(|(k, m)| m.iter().map(move |(n, v)| (k, n.as_str(), *v)))
            .chain(one.into_iter().map(|(k, v)| (k, "", v)))
    }

    /// Whether the engine was started again between these two.
    fn before_restart_of(&self, next: &Status) -> bool {
        let then: HashMap<_, _> = next.counters().map(|(k, n, v)| ((k, n), v)).collect();
        // One that is gone has fallen, too.
        let fell = |(k, n, v)| then.get(&(k, n)).copied().unwrap_or(0) < v;
        self.counters().any(fell)
    }

    /// `None` if this is no status as the engine writes it.
    pub fn pick(v: &Value) -> Option<Status> {
        let at = |v: &Value| v.as_str().and_then(parse_timestamp);
        let rules = v["rules"].as_object()?;
        let off = |v: &Value, on: Learning| match v {
            Value::Null => Learning {
                off: true,
                ..Learning::default()
            },
            _ => on,
        };
        let telling = &v["devices"]["reports"];
        let known = &v["messages"]["sources"];
        let known = known.as_array().map_or(&[][..], |a| a);
        let learns = known.iter().filter(|s| s["state"] == "learning").count() as u64;
        let up = &v["absence"]["uploads"];
        let r = &v["rhythms"];
        Some(Status {
            at: at(&v["@timestamp"])?,
            events: n(&v["rules"]["events"]),
            lines: map(&v["sources"], |c| n(&c["lines_in"])),
            repeats: rules.get("repeats").map(|r| map(r, n)).unwrap_or_default(),
            not_read_yet: map(&v["bytes_not_read_yet"], n).values().sum(),
            waiting: n(&v["detections_waiting"]),
            lost: [
                "detections_set_aside",
                "read_errors",
                "places_lost",
                "files_not_read",
            ]
            .iter()
            .map(|k| n(&v[k]))
            .sum(),
            ignored: n(&v["rules"]["not_used"]["ignored_source"]),
            stored: n(&v["detections_stored"]),
            unreadable: map(&v["sources"], |c| {
                let all = c["rejects"].as_object().into_iter().flatten();
                // Those that are left out on purpose are none.
                let bad = all.filter(|(why, _)| !why.starts_with("skipped"));
                bad.map(|(_, x)| n(x)).sum()
            }),
            forgotten: n(&v["rules"]["window_losses"]["entities"]),
            ahead: n(&v["rules"]["clock_ahead"]),
            absence: off(&v["absence"], Learning::default()),
            habits: off(&v["habits"], Learning::default()),
            reflex: off(&v["reflex"], Learning::default()),
            profiles: off(&v["profiles"], Learning::default()),
            sources: map(&v["heard"], |s| {
                clean(s["state"].as_str().unwrap_or("unknown"), 20)
            }),
            capture: map(&v["capture"], |c| Capture {
                at: at(&c["at"]).unwrap_or(0),
                packets: c["packets"].as_u64(),
                dropped: c["dropped"].as_u64(),
                missed_percent: c["missed_percent"].as_f64(),
            }),
            devices: off(
                telling,
                Learning {
                    learning: n(&telling["learning"]),
                    inputs: n(&telling["inputs_being_learned"]),
                    ..Learning::default()
                },
            ),
            messages: off(
                &v["messages"],
                Learning {
                    learning: learns,
                    ready: known.len() as u64 - learns,
                    ..Learning::default()
                },
            ),
            rhythms: off(
                r,
                Learning {
                    learning: (r["learning"] == true).into(),
                    ready: (r["learning"] == false).into(),
                    ..Learning::default()
                },
            ),
            uploads: off(
                up,
                Learning {
                    learning: n(&up["learning"]),
                    ready: n(&up["judged"]),
                    ..Learning::default()
                },
            ),
        })
    }
}

/// One look, as a line of the record.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Look {
    pub at: i64,
    /// Only if it is another one than at the look before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
    /// Reports that were not there at the look before.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub new: Vec<String>,
    /// The first look: these reports were there already.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub first: bool,
    /// Why nothing could be seen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Looks at the index.
#[derive(Default)]
pub struct Watcher {
    known: HashSet<String>,
    status: i64,
    begun: bool,
}

/// How old, by the time in it, a report may be that is still noticed as new.
pub const BACK: i64 = 2 * DAY;

pub fn status(index: &Index) -> Result<Status, String> {
    let v = index.get("/hushwatch-engine-status/_doc/engine")?;
    let v = v.ok_or("the engine has never stored its status here")?;
    Status::pick(&v["_source"]).ok_or("the status of the engine cannot be read".into())
}

impl Watcher {
    pub fn look(&mut self, index: &Index) -> Look {
        let at = time::now();
        let r = (|| {
            let s = status(index)?;
            let q = json!({"range": {"@timestamp": {"gte": time::iso(at - BACK)}}});
            let f = index.all("hushwatch-detections-*", &q, &json!(false))?;
            if !f.whole {
                return Err("there are too many reports to follow".into());
            }
            Ok::<_, String>((s, f))
        })();
        // Whatever was stored later than this may be missing in the answer.
        let mut look = Look {
            at,
            ..Look::default()
        };
        match r {
            Err(e) => look.error = Some(e),
            Ok((s, f)) => {
                let ids = f.hits.iter().filter_map(|h| h["_id"].as_str());
                for id in ids {
                    if self.known.insert(id.into()) {
                        look.new.push(clean(id, 128));
                    }
                }
                look.first = !std::mem::replace(&mut self.begun, true);
                if s.at != self.status {
                    self.status = s.at;
                    look.status = Some(s);
                }
            }
        }
        look
    }
}

/// Looks every so often and writes it down, until `stop`. Tells `say` when the state
/// changes.
pub fn watch(
    index: &Index,
    out: &mut impl Write,
    every: Duration,
    mut stop: impl FnMut() -> bool,
    mut say: impl FnMut(&str),
) -> std::io::Result<()> {
    let mut w = Watcher::default();
    let mut before = String::new();
    let mut last = 0;
    loop {
        let look = w.look(index);
        serde_json::to_writer(&mut *out, &look)?;
        out.write_all(b"\n")?;
        out.flush()?;
        last = look.status.as_ref().map_or(last, |s| s.at);
        let old = (look.at - last) / SECOND;
        let state = match &look.error {
            Some(e) => format!("cannot see what hushwatch does: {e}"),
            None if old > 90 => {
                "the engine does not write its status: it is stopped or stuck".into()
            }
            None if old < -5 => "the clock of this computer is behind that of the engine".into(),
            None => "hushwatch is running, and this is being written down".into(),
        };
        if state != before {
            say(&state);
            before = state;
        }
        let end = std::time::Instant::now() + every;
        while std::time::Instant::now() < end {
            if stop() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100).min(every));
        }
        if stop() {
            return Ok(());
        }
    }
}

/// All records of a test.
#[derive(Debug, Default)]
pub struct Record {
    /// By time.
    status: Vec<Status>,
    /// When a report was first there: after the first and not after the second.
    stored: HashMap<String, Span>,
    pub bad_lines: u64,
    /// Looks that saw nothing, and why the last one did not.
    failed: Option<String>,
}

/// What is known of the time of a step.
#[derive(Debug, Default)]
pub struct Proof {
    /// Why nothing can be concluded from there being no report. Empty if that can be.
    pub doubts: Vec<String>,
    pub notes: Vec<String>,
    /// Findings of each rule that were held back meanwhile, of all devices.
    pub repeats: Option<BTreeMap<String, u64>>,
    /// The last status of that time.
    pub last: Option<Status>,
    /// The engine was started again, and so has forgotten what it had reported.
    pub restarted: bool,
    /// It left out events of addresses in `ignore_sources`.
    pub left_out: bool,
}

/// What counts as working.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Longest time without a status. The engine writes one every 30 seconds.
    pub gap: i64,
    /// Most packets, in percent, that a sensor may have lost.
    pub lost_percent: f64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            gap: 120 * SECOND,
            lost_percent: 5.0,
        }
    }
}

/// Which kind of source a name in the configuration stands for, if it says so.
pub fn is_source(name: &str, kind: &str) -> bool {
    let name = name.to_lowercase();
    let all = ["zeek", "suricata", "flowlanes", "wazuh", "canary"];
    let known = all.iter().any(|k| name.contains(k));
    let kind = kind.trim_start_matches("open");
    // One that does not say may be the one that is needed.
    !known || name.contains(kind)
}

/// A time without anything new that takes in all that is surely of the step, or that touches it and
/// lasts longer than `most`.
fn quiet(
    during: &[Status],
    step: Span,
    sure: Span,
    most: i64,
    read: impl Fn(&Status) -> u64,
) -> Option<(i64, i64)> {
    let mut from = during.first()?;
    for s in during.iter().skip(1) {
        if read(s) > read(from) {
            from = s;
        } else if from.at <= sure.from && s.at >= sure.to
            || from.at <= step.to && s.at >= step.from && s.at - from.at > most
        {
            return Some((from.at, s.at));
        }
    }
    None
}

impl Record {
    /// Adds a file. What cannot be read is counted.
    pub fn read(&mut self, p: &Path) -> std::io::Result<()> {
        let f = std::fs::File::open(p)?;
        let mut before: Option<i64> = None;
        if f.metadata()?.len() > MOST {
            return Err(std::io::Error::other("it is too large"));
        }
        for l in BufReader::new(f.take(MOST)).split(b'\n') {
            let l = l?;
            let Ok(look) = serde_json::from_slice::<Look>(&l) else {
                self.bad_lines += 1;
                continue;
            };
            // A look that saw nothing says nothing about what was stored.
            if let Some(e) = look.error {
                self.failed = Some(clean(&e, 200));
                continue;
            }
            self.status.extend(look.status.filter(|s| {
                // Made by another clock, it says nothing about this time.
                (-5 * SECOND..=DAY).contains(&(look.at - s.at))
            }));
            for id in look.new {
                let span = match before {
                    Some(b) if !look.first => Span::new(b, look.at + SECOND),
                    _ => Span::new(i64::MIN, look.at + SECOND),
                };
                // Two records can overlap: each is right.
                let e = self.stored.entry(id).or_insert(span);
                *e = Span::new(e.from.max(span.from), e.to.min(span.to));
            }
            before = Some(look.at);
        }
        self.status.sort_by_key(|s| s.at);
        self.status.dedup_by_key(|s| s.at);
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.status.is_empty()
    }

    /// When a report was stored, if that was watched.
    pub fn stored(&self, id: &str) -> Option<Span> {
        let s = self.stored.get(id)?;
        (s.from > i64::MIN && s.from <= s.to).then_some(*s)
    }

    /// Reports that came in this time.
    pub fn came(&self, during: Span) -> impl Iterator<Item = &String> {
        let fits = move |s: &Span| s.to >= during.from && s.from <= during.to;
        let new = |s: &Span| s.from > i64::MIN;
        self.stored
            .iter()
            .filter(move |(_, s)| new(s) && fits(s))
            .map(|x| x.0)
    }

    /// Whether the engine worked during `step`, of which `sure` is the part that is
    /// certain however the clocks differ, and had read by the end everything
    /// up to `to` of the sources in `needs`. `to` has the time in it that a report may
    /// take.
    pub fn proof(&self, step: Span, sure: Span, to: i64, needs: &[&str], set: &Limits) -> Proof {
        let from = step.from;
        let mut p = Proof::default();
        let show = |t| time::show(t);
        let begin = self.status.iter().rposition(|s| s.at <= from);
        let end = self.status.iter().position(|s| s.at >= to);
        let (a, b) = match (begin, end) {
            _ if self.status.is_empty() => {
                p.doubts.push(match &self.failed {
                    Some(e) => format!("the watch could never see whether hushwatch was working: {e}"),
                    None => "nobody watched whether hushwatch was working (start `scorecard.sh watch` before the test)".into(),
                });
                return p;
            }
            (Some(a), Some(b)) => (a, b),
            (None, _) => {
                p.doubts.push(format!(
                    "the record of what hushwatch did begins only at {}",
                    show(self.status[0].at)
                ));
                return p;
            }
            (_, None) => {
                let last = self.status[self.status.len() - 1].at;
                p.doubts.push(format!(
                    "the record of what hushwatch did ends at {}, and a report could come until {}",
                    show(last),
                    show(to)
                ));
                // What there is of it can still show that something was wrong.
                (begin.unwrap_or(0), self.status.len() - 1)
            }
        };
        let during = &self.status[a..=b];
        for w in during.windows(2) {
            if w[1].at - w[0].at > set.gap {
                p.doubts.push(format!(
                    "the engine wrote no status between {} and {}: it was stopped or stuck, or the index was not there",
                    show(w[0].at), show(w[1].at)
                ));
            }
            if w[0].before_restart_of(&w[1]) {
                p.restarted = true;
                p.doubts.push(format!(
                    "the engine was started again before {}",
                    show(w[1].at)
                ));
            }
            if w[1].lost > w[0].lost {
                p.doubts.push(format!(
                    "lines or reports were lost before {}",
                    show(w[1].at)
                ));
            }
            p.left_out |= w[1].ignored > w[0].ignored;
            if w[1].forgotten > w[0].forgotten {
                p.doubts.push(format!("before {}, so many computers were active that the engine had to stop following some", show(w[1].at)));
            }
            if w[1].ahead > w[0].ahead {
                p.doubts.push(format!("before {}, events came that are dated in the future: the clock of a sensor is wrong", show(w[1].at)));
            }
            for k in needs {
                let n = |s: &Status| s.unreadable.get(*k).copied().unwrap_or(0);
                if n(&w[1]) > n(&w[0]) {
                    p.doubts.push(format!(
                        "before {}, lines from {k} were damaged and could not be read",
                        show(w[1].at)
                    ));
                }
            }
        }
        let (first, last) = (&self.status[a], &self.status[b]);
        p.last = Some(last.clone());
        if p.doubts.is_empty() {
            let more = |(k, n): (&String, &u64)| {
                (
                    k.clone(),
                    n - first.repeats.get(k).copied().unwrap_or(0).min(*n),
                )
            };
            p.repeats = Some(last.repeats.iter().map(more).collect());
        }
        // From here on also later ones: the sensors speak every few minutes.
        let after = &self.status[b..];
        if last.at >= to && !after.iter().any(|s| s.not_read_yet == 0 && s.waiting == 0) {
            p.doubts
                .push("the engine was behind, and it is not recorded that it caught up".into());
        }
        let silent: BTreeMap<&String, ()> = during
            .iter()
            .flat_map(|s| &s.sources)
            .filter(|(n, s)| *s == "silent" && needs.iter().any(|k| is_source(n, k)))
            .map(|(n, _)| (n, ()))
            .collect();
        for n in silent.keys() {
            p.doubts.push(format!("nothing was heard from {n}"));
        }
        let read = |s: &Status, k: &str| s.lines.get(k).copied().unwrap_or(0);
        let used: Vec<&&str> = needs.iter().filter(|k| read(last, k) > 0).collect();
        if used.is_empty() {
            p.doubts.push(format!(
                "the engine has read nothing from {}",
                needs.join(", ")
            ));
        }
        // A decoy speaks only when it is touched: that has to be in the step.
        let alone = needs == ["opencanary"];
        for k in used {
            if alone {
                if read(last, k) <= read(first, k) {
                    p.doubts.push("nothing came from a decoy: it does not show whether the decoy or the way from it works".into());
                }
                continue;
            }
            if *k == "opencanary" {
                continue;
            }
            // Another source that did speak may not be the one that saw the step.
            if let Some((x, y)) = quiet(during, step, sure, set.gap, |s| read(s, k)) {
                p.doubts.push(format!(
                    "nothing came from {k} between {} and {}, so it is not shown that it was working during the step",
                    show(x), show(y)
                ));
            } else if last.at >= to && !after.iter().any(|s| read(s, k) > read(last, k)) {
                p.doubts.push(format!("nothing came from {k} after {}, so it is not shown that it was working (go on watching for longer)", show(last.at)));
            }
        }
        self.captured(during, needs, set, &mut p);
        p.doubts.dedup();
        p.notes.dedup();
        p
    }

    /// Whether the sensors saw packets.
    fn captured(&self, during: &[Status], needs: &[&str], set: &Limits, p: &mut Proof) {
        let from = during[0].at;
        let mut of: BTreeMap<&String, BTreeMap<i64, &Capture>> = BTreeMap::new();
        for (name, c) in during.iter().flat_map(|s| &s.capture) {
            if c.at >= from && needs.iter().any(|k| is_source(name, k)) {
                of.entry(name).or_default().insert(c.at, c);
            }
        }
        for (name, all) in of {
            let sum =
                |f: fn(&Capture) -> Option<u64>| all.values().filter_map(|c| f(c)).sum::<u64>();
            let (packets, dropped) = (sum(|c| c.packets), sum(|c| c.dropped));
            if all.values().any(|c| c.packets.is_some()) && packets == 0 {
                p.doubts.push(format!("the sensor saw no packets ({name})"));
            }
            let missed = all.values().filter_map(|c| c.missed_percent);
            let worst = missed.fold(0.0, f64::max);
            let share = 100.0 * dropped as f64 / (packets + dropped).max(1) as f64;
            if worst.max(share) > set.lost_percent {
                p.doubts.push(format!(
                    "the sensor lost {:.0} percent of the packets ({name})",
                    worst.max(share)
                ));
            } else if dropped > 0 {
                p.notes
                    .push(format!("the sensor lost {dropped} packets ({name})"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_798_365_600_000_000;

    fn status(secs: i64, lines: u64) -> Status {
        Status {
            at: T + secs * SECOND,
            events: lines,
            lines: [("zeek".to_string(), lines)].into(),
            ..Status::default()
        }
    }

    fn record(all: Vec<Status>) -> Record {
        Record {
            status: all,
            ..Record::default()
        }
    }

    fn doubts(r: &Record, needs: &[&str]) -> String {
        let p = r.proof(
            Span::new(T + 60 * SECOND, T + 65 * SECOND),
            Span::new(T + 60 * SECOND, T + 65 * SECOND),
            T + 120 * SECOND,
            needs,
            &Limits::default(),
        );
        p.doubts.join("; ")
    }

    fn good() -> Vec<Status> {
        (0..10).map(|i| status(i * 30, i as u64 * 5 + 1)).collect()
    }

    #[test]
    fn only_an_engine_seen_working_proves_something() {
        assert_eq!(doubts(&record(good()), &["zeek"]), "");
        assert!(doubts(&record(vec![]), &["zeek"]).contains("nobody watched"));
        assert!(doubts(&record(good()), &["suricata"]).contains("read nothing from suricata"));
        for (says, change) in [
            (
                "no status between",
                (|v| drop(v.drain(1..6))) as fn(&mut Vec<Status>),
            ),
            ("begins only", |v| drop(v.drain(..3))),
            ("ends at", |v| v.truncate(4)),
            ("started again", |v| v[3].events = 0),
            ("started again", |v| {
                v[3].repeats = [("canary".into(), 1)].into()
            }),
            ("had to stop following", |v| {
                v[3..].iter_mut().for_each(|s| s.forgotten = 1)
            }),
            ("dated in the future", |v| {
                v[3..].iter_mut().for_each(|s| s.ahead = 1)
            }),
            ("from zeek were damaged", |v| {
                v[3..]
                    .iter_mut()
                    .for_each(|s| s.unreadable = [("zeek".into(), 1)].into())
            }),
            ("were lost", |v| v[3..].iter_mut().for_each(|s| s.lost = 1)),
            ("was behind", |v| {
                v.iter_mut().for_each(|s| s.not_read_yet = 9)
            }),
            ("was behind", |v| v.iter_mut().for_each(|s| s.waiting = 1)),
            ("nothing came from zeek after", |v| {
                v[4..].iter_mut().for_each(|s| {
                    *s = Status {
                        at: s.at,
                        ..status(0, 16)
                    }
                })
            }),
            ("nothing was heard from sensor-zeek", |v| {
                v[3].sources = [("sensor-zeek".into(), "silent".into())].into()
            }),
        ] {
            let mut v = good();
            change(&mut v);
            let d = doubts(&record(v), &["zeek"]);
            assert!(d.contains(says), "{says}: {d}");
        }
        // Another one that is silent is not needed.
        let mut v = good();
        v[3].sources = [("wazuh".into(), "silent".into())].into();
        assert_eq!(doubts(&record(v), &["zeek"]), "");
    }

    #[test]
    fn a_deaf_sensor_proves_nothing() {
        let with = |packets, dropped, missed_percent| {
            let mut v = good();
            let at = v[3].at;
            let c = Capture {
                at,
                packets,
                dropped,
                missed_percent,
            };
            v[4].capture = [("/x/zeek-stats.log".into(), c)].into();
            doubts(&record(v), &["zeek"])
        };
        assert_eq!(with(Some(100), Some(1), None), "");
        assert!(with(Some(0), Some(0), None).contains("no packets"));
        assert!(with(Some(80), Some(20), None).contains("lost 20 percent"));
        assert!(with(None, None, Some(50.0)).contains("lost 50 percent"));
    }

    #[test]
    fn a_silent_decoy_proves_nothing() {
        let mut v = good();
        for (i, s) in v.iter_mut().enumerate() {
            s.lines
                .insert("opencanary".into(), if i < 3 { 1 } else { 2 });
        }
        assert_eq!(doubts(&record(v.clone()), &["opencanary"]), "");
        v.iter_mut()
            .for_each(|s| *s.lines.get_mut("opencanary").unwrap() = 2);
        assert!(doubts(&record(v), &["opencanary"]).contains("nothing came from a decoy"));
    }

    #[test]
    fn when_a_report_was_stored() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("r");
        let look = |secs, new: &[&str], first, error: Option<&str>| {
            let new = new.iter().map(|s| s.to_string()).collect();
            let error = error.map(Into::into);
            let l = Look {
                at: T + secs * SECOND,
                new,
                first,
                error,
                status: None,
            };
            serde_json::to_string(&l).unwrap() + "\n"
        };
        let all = [
            look(0, &["old"], true, None),
            look(10, &["a"], false, None),
            look(20, &[], false, Some("away")),
            look(30, &["b"], false, None),
            "{\"at\":".to_string(),
        ];
        std::fs::write(&p, all.concat()).unwrap();
        let mut r = Record::default();
        r.read(&p).unwrap();
        assert_eq!(r.bad_lines, 1);
        let s = |a, b| Some(Span::new(T + a * SECOND, T + b * SECOND));
        let p = r.proof(
            Span::new(T, T),
            Span::new(T, T),
            T,
            &["zeek"],
            &Limits::default(),
        );
        assert!(p.doubts[0].contains("could never see") && p.doubts[0].contains("away"));
        assert_eq!(r.stored("old"), None);
        assert_eq!(r.stored("a"), s(0, 11));
        assert_eq!(r.stored("b"), s(10, 31));
        assert_eq!(
            r.came(Span::new(T + 25 * SECOND, T + 26 * SECOND)).count(),
            1
        );
    }
}
