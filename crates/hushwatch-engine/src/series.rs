//! What the series (`tw-signal`) need to know of the configuration.

use crate::config::Config;
use crate::index::now_micros;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tw_ingest::{Capture, Format, capture_time};
use tw_signal::{Book, Site, Watcher, Witness};

/// A source that is nowhere said to be silent at times is taken to have stopped
/// after this long. Too short only makes quiet times unknown.
const SILENT: u64 = 900;

/// What a capture tool says of itself.
pub struct Said {
    pub at: i64,
    /// Packets since it said so before. Suricata only counts from its start.
    pub packets: Option<u64>,
}

impl Said {
    /// `line` is the one from which `c` was read.
    pub fn new(c: Capture, line: &str) -> Option<Said> {
        let packets = match c {
            Capture::SinceLast { packets, .. } => Some(packets),
            // None since the start is none since the last time.
            Capture::SinceStart { packets, .. } => (packets == 0).then_some(0),
            // This says nothing of whether packets came.
            Capture::Missed { .. } => return None,
        };
        let at = capture_time(line)?;
        Some(Said { at, packets })
    }
}

pub fn site(cfg: &Config) -> Site {
    let mut witnesses: Vec<Witness> = vec![];
    for i in &cfg.inputs {
        let Some(tool) = Format::from_name(&i.format).map(Format::source) else {
            continue;
        };
        let name = i.source_name();
        let secs = i.silent_after().map(|d| d.as_secs());
        let w = match witnesses.iter_mut().find(|w| w.name == name) {
            Some(w) => w,
            None => {
                witnesses.push(Witness {
                    name,
                    tools: vec![],
                    silent_secs: u64::MAX,
                });
                let last = witnesses.len() - 1;
                &mut witnesses[last]
            }
        };
        if !w.tools.contains(&tool) {
            w.tools.push(tool);
        }
        w.silent_secs = w.silent_secs.min(secs.unwrap_or(u64::MAX));
    }
    for w in &mut witnesses {
        if w.silent_secs == u64::MAX {
            w.silent_secs = SILENT;
        }
    }
    Site {
        internal: cfg.rules.internal.clone(),
        // Named once, for the devices, whether these are recorded or not.
        guests: tw_device::Guests::new(&cfg.devices, &cfg.rules.internal),
        failed_sign_in_groups: cfg.rules.failed_sign_in_groups.clone(),
        witnesses,
    }
}

/// The series on disk, if they are switched on. If not, there can still be files
/// from before, and guests named since then go from these all the same.
pub fn open(cfg: &Config) -> Result<Option<Book>, String> {
    let set = &cfg.series;
    if !set.enabled && !kept(cfg) {
        return Ok(None);
    }
    let book = Book::open(&cfg.state, set.clone(), site(cfg), Instant::now())?;
    // The settings may leave less room now.
    book.clock(now_micros(), Instant::now());
    if set.enabled {
        return Ok(Some(book));
    }
    book.work(Instant::now(), true);
    Ok(None)
}

/// What has been missed, or is sent more than before, if that is to be told.
pub fn absence(cfg: &Config, series: Option<&Book>) -> Result<Option<Watcher>, String> {
    match series {
        Some(b) if cfg.absence.enabled || cfg.slow.enabled => {
            Watcher::open(&cfg.state, cfg.absence.clone(), cfg.slow.clone(), b).map(Some)
        }
        _ => Ok(None),
    }
}

/// Whether the inputs are read up to their ends. As long as one is behind, what
/// it does not say means nothing.
#[derive(Default)]
pub struct CaughtUp {
    /// When each input was last read to its end, or almost.
    at: BTreeMap<String, Instant>,
    since: Option<Instant>,
}

/// Bytes at the end of a file that can be on their way.
const ALMOST: u64 = 64 << 10;
/// An input is behind if it has not been at its end for so long.
const BEHIND: Duration = Duration::from_secs(120);
/// What was read has to go through the engine.
const ON_ITS_WAY: Duration = Duration::from_secs(5);

impl CaughtUp {
    /// `behind` are the bytes left of each input. Returns why to wait.
    pub fn check(&mut self, behind: &BTreeMap<String, u64>, now: Instant) -> Option<&'static str> {
        for (name, left) in behind {
            if *left <= ALMOST {
                self.at.insert(name.clone(), now);
            }
        }
        let recent = |n: &String| {
            let at = self.at.get(n);
            at.is_some_and(|t| now.saturating_duration_since(*t) < BEHIND)
        };
        if behind.is_empty() || !behind.keys().all(recent) {
            self.since = None;
            return Some("lines that are still to be read");
        }
        let since = *self.since.get_or_insert(now);
        (now.saturating_duration_since(since) < ON_ITS_WAY)
            .then_some("lines that are still to be read")
    }
}

/// Lines of a source since the last one that was of any use.
#[derive(Debug)]
struct Useless {
    since: Instant,
    lines: u64,
    ahead: u64,
}

/// Fewer than this say little.
const LINES: u64 = 20;

/// What a source writes, by its use.
#[derive(Default)]
pub struct Useful(BTreeMap<String, Useless>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    Yes,
    /// It could not be understood.
    Unread,
    /// It has a time that is far ahead of the clock.
    Ahead,
}

impl Useful {
    pub fn add(&mut self, source: &str, what: Use, now: Instant) {
        if what == Use::Yes {
            self.0.remove(source);
            return;
        }
        if !self.0.contains_key(source) {
            let new = Useless {
                since: now,
                lines: 0,
                ahead: 0,
            };
            self.0.insert(source.into(), new);
        }
        if let Some(u) = self.0.get_mut(source) {
            u.lines += 1;
            u.ahead += u64::from(what == Use::Ahead);
        }
    }

    /// Sources without a useful line for `long`: name, lines, minutes and why.
    /// Each once, until as much has come again.
    pub fn bad(&mut self, long: Duration, now: Instant) -> Vec<(String, u64, u64, &'static str)> {
        let mut out = vec![];
        self.0.retain(|name, u| {
            let age = now.saturating_duration_since(u.since);
            if age < long || u.lines < LINES {
                return true;
            }
            let why = if u.ahead * 2 > u.lines {
                "their times are ahead of this machine's clock, so one of the two clocks is wrong"
            } else {
                "they cannot be understood, so the format may have changed"
            };
            out.push((name.clone(), u.lines, age.as_secs() / 60, why));
            false
        });
        out
    }
}

/// Whether there are files, whether the series are switched on or not.
pub fn kept(cfg: &Config) -> bool {
    cfg.state.join("series").is_dir()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn an_input_that_is_behind_makes_all_wait() {
        let t = Instant::now();
        let at = |s| t + Duration::from_secs(s);
        let b = |a: u64, b: u64| BTreeMap::from([("a".to_string(), a), ("b".to_string(), b)]);
        let mut c = CaughtUp::default();
        assert!(c.check(&BTreeMap::new(), at(0)).is_some());
        assert!(c.check(&b(0, 9 << 20), at(1)).is_some());
        assert!(c.check(&b(0, 0), at(2)).is_some(), "on its way");
        assert!(c.check(&b(0, 0), at(8)).is_none());
        // A burst is no reason, but not getting to the end is.
        assert!(c.check(&b(0, 9 << 20), at(60)).is_none());
        assert!(c.check(&b(0, 9 << 20), at(200)).is_some());
        assert!(c.check(&b(0, 0), at(201)).is_some());
        assert!(c.check(&b(0, 0), at(210)).is_none());
    }

    #[test]
    fn a_source_is_bad_if_nothing_of_it_is_of_use() {
        let t = Instant::now();
        let mut u = Useful::default();
        let add = |u: &mut Useful, n, what| (0..n).for_each(|_| u.add("zeek", what, t));
        add(&mut u, 100, Use::Unread);
        assert!(u.bad(HOUR, t).is_empty(), "too early");
        add(&mut u, 1, Use::Yes);
        assert!(u.bad(HOUR, t + HOUR).is_empty(), "one was good");
        add(&mut u, 19, Use::Ahead);
        assert!(u.bad(HOUR, t + HOUR).is_empty(), "too few");
        add(&mut u, 1, Use::Unread);
        let bad = u.bad(HOUR, t + HOUR);
        assert_eq!((bad.len(), bad[0].1, bad[0].2), (1, 20, 60));
        assert!(bad[0].3.contains("clock"));
        assert!(u.bad(HOUR, t + 2 * HOUR).is_empty(), "told once");
    }
}
