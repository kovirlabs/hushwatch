//! The journal of a test, as `deploy/red/red-step.sh` writes it or a person does.
//!
//! Blocks of `name = value` lines. A line that makes no sense spoils its block, and
//! both are counted and shown: a step is never taken for something it does not say.
//! Values of bad lines are not shown, as they may be what somebody pasted by mistake.

use crate::kinds::{self, Kind};
use crate::time::{DAY, SECOND, Span};
use ipnet::IpNet;
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use tw_event::clean;

/// Larger files are refused: a journal has some hundred bytes for each step.
pub const MAX_BYTES: u64 = 4 << 20;
pub const MAX_STEPS: usize = 1000;
const MAX_LINE: usize = 2000;
const MAX_LABEL: usize = 120;
const MAX_TARGETS: usize = 256;
/// Bad lines shown; all are counted.
const MAX_SHOWN: usize = 50;
/// Longest step, and longest of a kind that takes days.
const LONG: i64 = DAY;
const LONG_SLOW: i64 = 60 * DAY;

#[derive(Clone, Debug, PartialEq)]
pub enum Target {
    Net(IpNet),
    Name(String),
}

#[derive(Clone, Debug)]
pub struct Step {
    pub line: usize,
    pub label: String,
    pub kind: &'static Kind,
    /// Between which times it began and ended, by the clock of the red node.
    pub start: Span,
    pub end: Span,
    pub exit: Option<i64>,
    pub source: Vec<IpAddr>,
    /// Hardware addresses of the red node, if they were written down.
    pub macs: Vec<String>,
    pub target: Vec<Target>,
    pub expect: Vec<String>,
}

impl Step {
    /// The addresses among the targets.
    pub fn nets(&self) -> impl Iterator<Item = &IpNet> {
        self.target.iter().filter_map(|t| match t {
            Target::Net(n) => Some(n),
            Target::Name(_) => None,
        })
    }
}

/// A block that cannot be used, and why.
#[derive(Clone, Debug)]
pub struct Unusable {
    pub line: usize,
    pub label: String,
    pub kind: Option<&'static Kind>,
    pub why: String,
}

/// The clocks compared: hushwatch's time less the red node's lies in here.
pub type Reading = Span;

#[derive(Debug, Default)]
pub struct Journal {
    pub steps: Vec<Step>,
    pub unusable: Vec<Unusable>,
    pub clocks: Vec<Reading>,
    pub bad_lines: usize,
    /// Of these the first ones: line and what is wrong.
    pub shown: Vec<(usize, String)>,
    /// Steps beyond the most that are looked at.
    pub too_many: usize,
}

#[derive(Default)]
struct Block {
    name: String,
    line: usize,
    values: BTreeMap<String, String>,
    bad: Option<String>,
}

const STEP: [&str; 10] = [
    "id", "label", "kind", "source", "mac", "target", "expect", "start", "end", "exit",
];
const CLOCK: [&str; 3] = ["here", "hushwatch", "within"];

pub fn folded(a: IpAddr) -> IpAddr {
    a.to_canonical()
}

/// The same for a network, as far as it is inside of `::ffff:0:0/96`.
fn folded_net(n: IpNet) -> IpNet {
    let bits = n
        .prefix_len()
        .checked_sub(96)
        .filter(|_| n.addr().is_ipv6());
    let v4 = |b| IpNet::new(Some(folded(n.addr())).filter(IpAddr::is_ipv4)?, b).ok();
    bits.and_then(v4).unwrap_or(n).trunc()
}

/// An address or a network.
pub fn net(s: &str) -> Option<IpNet> {
    let s = s.trim();
    let a = s.parse::<IpAddr>().map(IpNet::from);
    a.ok().or(s.parse().ok()).map(folded_net)
}

/// A time with its zone. Without a fraction it is any time in that second.
fn time(s: &str) -> Option<Span> {
    let t: jiff::Timestamp = s.parse().ok()?;
    let t = t.as_microsecond();
    let to = if s.contains('.') { t } else { t + SECOND };
    Some(Span::new(t, to))
}

fn list(s: &str) -> impl Iterator<Item = &str> {
    s.split([',', ' ', '\t']).filter(|x| !x.is_empty())
}

fn target(s: &str) -> Option<Target> {
    if let Ok(a) = s.parse::<IpAddr>() {
        return Some(Target::Net(folded(a).into()));
    }
    if let Ok(n) = s.parse::<IpNet>() {
        // As in an address, no zero stands before a number.
        let bits = s.rsplit_once('/').map_or("", |x| x.1);
        let plain = bits == "0" || !bits.starts_with('0');
        return plain.then(|| Target::Net(folded_net(n)));
    }
    let fits = |c: char| c.is_ascii_alphanumeric() || "-._".contains(c);
    // What is all digits and dots was meant to be an address.
    let name = s.len() <= 253 && s.chars().all(fits) && s.contains(|c: char| c.is_alphabetic());
    name.then(|| Target::Name(s.to_lowercase()))
}

impl Journal {
    /// `ends` is the latest time, by the clock of the red node, at which a step can
    /// have ended: it is not later than now.
    pub fn read(bytes: &[u8], ends: impl Fn(&[Reading]) -> i64) -> Journal {
        let text = String::from_utf8_lossy(bytes);
        let mut j = Journal::default();
        let mut blocks: Vec<Block> = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let n = i + 1;
            let l = raw.trim_start_matches('\u{feff}').trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let last = blocks.last_mut();
            let wrong = if raw.len() > MAX_LINE {
                Some("too long".to_string())
            } else if let Some(name) = l.strip_prefix('[') {
                let name = name.strip_suffix(']').unwrap_or("").trim();
                let known = ["step", "begun", "clock"].contains(&name);
                blocks.push(Block {
                    name: name.into(),
                    line: n,
                    bad: (!known).then(|| "not [step], [begun] or [clock]".into()),
                    ..Block::default()
                });
                blocks.last().and_then(|b| b.bad.clone())
            } else if let Some(b) = last {
                let r = b.take(l);
                if let Err(e) = &r {
                    b.bad.get_or_insert(format!("line {n}: {e}"));
                }
                r.err()
            } else {
                Some("before the first [step]".into())
            };
            if let Some(why) = wrong {
                // A line that is too long belongs to a block, too.
                if raw.len() > MAX_LINE
                    && let Some(b) = blocks.last_mut()
                {
                    b.bad.get_or_insert(format!("line {n}: too long"));
                }
                j.bad(n, why);
            }
        }
        for b in blocks.iter().filter(|b| b.name == "clock") {
            match b.clock() {
                Ok(c) => j.clocks.push(c),
                Err(why) => j.bad(b.line, format!("this [clock] is not used: {why}")),
            }
        }
        let done: HashSet<&String> = blocks
            .iter()
            .filter(|b| b.name == "step")
            .filter_map(|b| b.values.get("id"))
            .collect();
        let ends = ends(&j.clocks);
        for b in &blocks {
            let r = match b.name.as_str() {
                "clock" => continue,
                "begun" if b.values.get("id").is_some_and(|i| done.contains(i)) => continue,
                "begun" => Err("it began, and its end was never written down".into()),
                _ => b.step(ends),
            };
            if j.steps.len() + j.unusable.len() >= MAX_STEPS {
                j.too_many += 1;
                continue;
            }
            match r {
                Ok(s) => j.steps.push(s),
                Err(why) => j.unusable.push(Unusable {
                    line: b.line,
                    label: b.label(),
                    kind: b.values.get("kind").and_then(|k| kinds::find(k)),
                    why,
                }),
            }
        }
        j
    }

    fn bad(&mut self, line: usize, why: String) {
        self.bad_lines += 1;
        if self.shown.len() < MAX_SHOWN {
            self.shown.push((line, why));
        }
    }
}

impl Block {
    fn take(&mut self, l: &str) -> Result<(), String> {
        let (k, v) = l.split_once('=').ok_or("not of the form name = value")?;
        let (k, v) = (k.trim(), v.trim());
        let known: &[&str] = if self.name == "clock" { &CLOCK } else { &STEP };
        if !known.contains(&k) {
            return Err("a name that is not known here".into());
        }
        if self.values.insert(k.into(), v.into()).is_some() {
            return Err(format!("{k} is there twice"));
        }
        Ok(())
    }

    fn get(&self, k: &str) -> Option<&str> {
        self.values
            .get(k)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    fn label(&self) -> String {
        clean(self.get("label").unwrap_or("(no label)"), MAX_LABEL)
    }

    fn clock(&self) -> Result<Reading, String> {
        if let Some(b) = &self.bad {
            return Err(b.clone());
        }
        let t = |k: &str| {
            let v = self.get(k).ok_or(format!("{k} is missing"))?;
            time(v).ok_or(format!(
                "{k} is no time with a zone, such as 2026-12-27T10:00:00Z"
            ))
        };
        let within = self.get("within").map_or(Ok(3), str::parse::<i64>);
        let within = within.ok().filter(|w| (1..=3600).contains(w));
        let within = within.ok_or("within is not 1 to 3600 seconds")?;
        Ok(t("hushwatch")?.since(t("here")?).wider(within * SECOND))
    }

    fn step(&self, ends: i64) -> Result<Step, String> {
        if let Some(b) = &self.bad {
            return Err(b.clone());
        }
        let need = |k: &str| self.get(k).ok_or(format!("{k} is missing"));
        let when = |k: &str| {
            time(need(k)?).ok_or(format!(
                "{k} is no time with a zone, such as 2026-12-27T10:00:00Z"
            ))
        };
        let label = self.label();
        need("label")?;
        let kind = kinds::find(need("kind")?).ok_or("this kind is not known")?;
        let (start, end) = (when("start")?, when("end")?);
        if end.from < start.from {
            return Err("it ends before it starts".into());
        }
        if end.from > ends {
            return Err(
                "it lies in the future, or the clocks differ by more than the journal says".into(),
            );
        }
        let long = if kind.slow { LONG_SLOW } else { LONG };
        if end.to - start.from > long {
            return Err(format!("it is longer than {} hours", long / DAY * 24));
        }
        let source: Result<Vec<IpAddr>, _> = list(need("source")?).map(str::parse).collect();
        let source = source.map_err(|_| "source is no address")?;
        if source.is_empty() {
            return Err("source is missing".into());
        }
        let macs = list(self.get("mac").unwrap_or("")).map(|m| {
            let m = m.parse::<tw_event::Mac>().ok()?;
            Some(m.to_string())
        });
        let macs: Option<Vec<String>> = macs.collect();
        let macs = macs.ok_or("mac is no hardware address")?;
        let target: Option<Vec<Target>> =
            list(self.get("target").unwrap_or("")).map(target).collect();
        let target = target.ok_or("a target is no address, network or name")?;
        if source.len().max(macs.len()) > MAX_TARGETS || target.len() > MAX_TARGETS {
            return Err(format!("more than {MAX_TARGETS} addresses"));
        }
        let expect: Vec<String> = list(self.get("expect").unwrap_or(""))
            .map(str::to_string)
            .collect();
        let rule = |r: &String| {
            let fits = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
            r.len() <= 64 && r.chars().all(fits)
        };
        if expect.len() > 32 || !expect.iter().all(rule) {
            return Err("expect has names that no report can have".into());
        }
        let exit = self.get("exit").map(str::parse).transpose();
        let exit = exit.map_err(|_| "exit is no number")?;
        Ok(Step {
            line: self.line,
            label,
            kind,
            start,
            end,
            exit,
            source: source.into_iter().map(folded).collect(),
            macs,
            target,
            expect,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_in_ipv6_is_ipv4() {
        for (a, b) in [
            ("::ffff:192.0.2.7/120", "192.0.2.0/24"),
            ("::ffff:192.0.2.10/128", "192.0.2.10/32"),
            (" ::ffff:192.0.2.10", "192.0.2.10/32"),
            ("::ffff:0:0/96", "0.0.0.0/0"),
            ("192.0.2.7/24", "192.0.2.0/24"),
            // Not, or not only, IPv4.
            ("::ffff:0:0/95", "::fffe:0:0/95"),
            ("2001:db8::7/120", "2001:db8::/120"),
            ("::192.0.2.0/120", "::c000:200/120"),
        ] {
            assert_eq!(net(a), Some(b.parse().unwrap()), "{a}");
        }
        assert_eq!(net("nas"), None);
    }

    const NOW: i64 = 1_798_365_600_000_000; // 2026-12-27T10:00:00Z

    fn read(s: &str) -> Journal {
        Journal::read(s.as_bytes(), |_| NOW)
    }

    fn step(more: &str) -> String {
        format!("[step]\nlabel = x\nkind = port-scan\nsource = 192.0.2.66\n{more}\n")
    }

    const TIMES: &str = "start = 2026-12-27T09:00:00Z\nend = 2026-12-27T09:00:05Z";

    #[test]
    fn a_step_written_by_hand() {
        let j = read(&format!(
            "# Sunday\n{}target = 192.0.2.10 198.51.100.0/24, nas.example\nexpect=port_sweep\n",
            step("start = 2026-12-27T10:00:00+01:00\nend= 2026-12-27 09:00:05.5Z\nexit = 1")
        ));
        assert_eq!((j.steps.len(), j.bad_lines, j.unusable.len()), (1, 0, 0));
        let s = &j.steps[0];
        assert_eq!(s.start, Span::new(NOW - 3600 * SECOND, NOW - 3599 * SECOND));
        assert_eq!(s.end.from, s.end.to);
        assert_eq!((s.target.len(), s.exit), (3, Some(1)));
        assert_eq!(s.expect, ["port_sweep"]);
    }

    #[test]
    fn what_makes_no_sense_is_counted_and_never_used() {
        for (why, more) in [
            (
                "ends before",
                "start = 2026-12-27T09:00:05Z\nend = 2026-12-27T09:00:00Z",
            ),
            (
                "future",
                "start = 2026-12-27T09:00:00Z\nend = 2026-12-27T10:00:01Z",
            ),
            (
                "longer",
                "start = 2026-12-25T09:00:00Z\nend = 2026-12-27T09:00:00Z",
            ),
            ("no time", "start = 09:00\nend = 2026-12-27T09:00:00Z"),
            (
                "no time",
                "start = 2026-12-27T09:00:00\nend = 2026-12-27T09:00:01Z",
            ),
            ("end is missing", "start = 2026-12-27T09:00:00Z"),
            (
                "start is there twice",
                &format!("{TIMES}\nstart = 2026-12-27T09:00:01Z"),
            ),
            ("not known", &format!("{TIMES}\ncommand = secret")),
            ("name = value", &format!("{TIMES}\nsecret")),
            ("a target", &format!("{TIMES}\ntarget = 192.0.2.300")),
            ("hardware", &format!("{TIMES}\nmac = 00:00:5e:00:53")),
            ("expect", &format!("{TIMES}\nexpect = <b>")),
            ("exit", &format!("{TIMES}\nexit = no")),
            (
                "too long",
                &format!("{TIMES}\ntarget = {}", "a".repeat(3000)),
            ),
        ] {
            let j = read(&step(more));
            assert_eq!((j.steps.len(), j.unusable.len()), (0, 1), "{more}");
            assert!(
                j.unusable[0].why.contains(why),
                "{why}: {}",
                j.unusable[0].why
            );
            assert!(!format!("{j:?}").contains("secret"));
        }
        let j = read("hello\n[what]\nlabel = x\n[step]\n");
        assert_eq!((j.steps.len(), j.unusable.len(), j.bad_lines), (0, 2, 2));
    }

    #[test]
    fn hostile_labels_and_bytes() {
        let j = read(&step(TIMES).replace("= x", "= \u{1b}[2J\u{202e}evil\u{7}"));
        assert_eq!(j.steps[0].label, "\u{fffd}[2J\u{fffd}evil\u{fffd}");
        let mut b = step(TIMES).into_bytes();
        b.extend([0xff, 0xfe, b'\n']);
        let j = Journal::read(&b, |_| NOW);
        assert_eq!((j.steps.len(), j.bad_lines), (0, 1));
        let j = read(&step(TIMES).replace("= x", &format!("= {}", "é".repeat(500))));
        assert!(j.steps[0].label.len() < 130);
    }

    #[test]
    fn a_step_that_never_ended_is_not_lost() {
        let begun = "[begun]\nid = a\nlabel = x\nkind = port-scan\n";
        let j = read(&format!("{begun}{}id = a\n", step(TIMES)));
        assert_eq!((j.steps.len(), j.unusable.len()), (1, 0));
        let j = read(begun);
        assert_eq!((j.steps.len(), j.unusable.len()), (0, 1));
        assert!(j.unusable[0].why.contains("never written down"));
    }

    #[test]
    fn many_steps_are_counted() {
        let j = read(&step(TIMES).repeat(MAX_STEPS + 7));
        assert_eq!((j.steps.len(), j.too_many), (MAX_STEPS, 7));
    }

    #[test]
    fn clocks() {
        let at = |t: &str, w: &str| {
            read(&format!(
                "[clock]\nhere = 2026-12-27T09:00:00Z\nhushwatch = {t}\nwithin = {w}\n"
            ))
        };
        let j = at("2026-12-27T09:01:00Z", "3");
        // A second for each time without a fraction.
        assert_eq!(j.clocks, [Span::new(56 * SECOND, 64 * SECOND)]);
        for (t, w) in [
            ("9:01", "3"),
            ("2026-12-27T09:01:00Z", "0"),
            ("2026-12-27T09:01:00Z", "x"),
        ] {
            let j = at(t, w);
            assert_eq!((j.clocks.len(), j.bad_lines), (0, 1));
        }
    }
}
