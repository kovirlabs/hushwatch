//! When each source was last heard, and a report when one falls silent.
//!
//! A source is one or more inputs with the same name in the configuration.
//! The logs of one capture tool belong together: on a quiet network it writes
//! few of them, but goes on writing about itself, and that shows it is alive.
//!
//! "Heard" means that a new line was read, by the clock of this machine. The
//! times in the lines are the sender's, whose clock may be wrong. Lines that
//! are read once more after a restart are not new.

use crate::config::Input;
use crate::tail::Place;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};
use tw_ingest::Capture;
use tw_rules::{Confidence, Detection};

/// If the reader has not come round for this long, it is the engine that is
/// stuck (the index is down, say), and that says nothing about the sources.
const STUCK: Duration = Duration::from_secs(30);

/// Tells lines that are new from those read again after a restart.
pub struct News {
    /// The last line heard before the restart, until it has come by.
    until: Option<Place>,
    /// Times in a row that there was nothing to read.
    idle: u32,
}

impl News {
    pub fn new(until: Option<Place>) -> News {
        News { until, idle: 0 }
    }

    pub fn is_new(&mut self, p: Place) -> bool {
        match self.until {
            None => true,
            Some(u) if p.is_after(&u) => {
                self.until = None;
                true
            }
            // Before it, or in an older file.
            Some(_) => false,
        }
    }

    /// Call after each reading, with the number of lines. When there is no
    /// more to read, whatever comes next is new. Going from one file to the
    /// next also gives nothing once.
    pub fn round(&mut self, lines: usize) {
        self.idle = if lines == 0 {
            self.idle.saturating_add(1)
        } else {
            0
        };
        if self.idle >= 3 {
            self.until = None;
        }
    }
}

/// A new line of an input.
#[derive(Clone, Copy)]
pub struct Heard {
    pub at: Instant,
    pub wall_micros: i64,
    pub place: Place,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Kept {
    /// Microseconds since 1970, by this machine's clock.
    at: Option<i64>,
    /// The silence that began at `at` has been reported.
    told: bool,
}

/// What is kept over restarts.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct State {
    sources: BTreeMap<String, Kept>,
    places: BTreeMap<String, Place>,
}

impl State {
    pub fn read(dir: &Path) -> State {
        let p = dir.join("heard.json");
        match std::fs::read(&p).map(|b| serde_json::from_slice(&b)) {
            Ok(Ok(s)) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
            // Not worth refusing to start for: at worst a silence is reported
            // twice, or only after the source has been heard again.
            _ => {
                eprintln!(
                    "hushwatch-engine: cannot read {}, starting anew",
                    p.display()
                );
                State::default()
            }
        }
    }

    fn write(&self, dir: &Path) -> std::io::Result<()> {
        let new = dir.join("heard.new");
        std::fs::write(&new, serde_json::to_vec(self)?)?;
        std::fs::rename(new, dir.join("heard.json"))
    }

    pub fn place(&self, input: &str) -> Option<Place> {
        self.places.get(input).copied()
    }
}

struct Source {
    /// Positions in the configuration.
    inputs: Vec<usize>,
    limit: Option<Duration>,
    /// When it was last heard since the engine started.
    heard: Option<Instant>,
}

pub struct Watch {
    names: Vec<String>,
    sources: BTreeMap<String, Source>,
    state: State,
    grace: Duration,
    /// Since when the engine has been reading without a break.
    awake: Instant,
    changed: bool,
    written: Instant,
}

fn time(micros: i64) -> String {
    let t = jiff::Timestamp::from_microsecond(micros).unwrap_or_default();
    t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn micros(d: Duration) -> i64 {
    i64::try_from(d.as_micros()).unwrap_or(i64::MAX)
}

impl Watch {
    pub fn new(inputs: &[Input], grace: Duration, state: State, now: Instant) -> Watch {
        let mut sources: BTreeMap<String, Source> = BTreeMap::new();
        for (i, input) in inputs.iter().enumerate() {
            let s = sources.entry(input.source_name()).or_insert(Source {
                inputs: vec![],
                limit: None,
                heard: None,
            });
            s.inputs.push(i);
            // The one that must be heard the soonest says when it is too long.
            let limit = input.silent_after();
            s.limit = [s.limit, limit].into_iter().flatten().min();
        }
        Watch {
            names: inputs
                .iter()
                .map(|i| i.path.display().to_string())
                .collect(),
            sources,
            state,
            grace,
            awake: now,
            changed: false,
            written: now,
        }
    }

    /// Takes in what was heard since the last time, and returns what there is
    /// to report. `round` is when the reader last began to go through all
    /// inputs.
    pub fn check(
        &mut self,
        heard: BTreeMap<usize, Heard>,
        round: Instant,
        now: Instant,
        wall: i64,
    ) -> Vec<Detection> {
        let mut out = Vec::new();
        if now.saturating_duration_since(round) > STUCK {
            self.awake = now;
        }
        let awake = now.saturating_duration_since(self.awake) >= self.grace;
        for (name, s) in &mut self.sources {
            let last = s
                .inputs
                .iter()
                .filter_map(|i| heard.get(i))
                .max_by_key(|h| h.at);
            let kept = self.state.sources.entry(name.clone()).or_default();
            if let Some(h) = last {
                if std::mem::take(&mut kept.told) {
                    let was = kept.at.unwrap_or(h.wall_micros);
                    let secs = (h.wall_micros - was).max(0) / 1_000_000;
                    out.push(report(name, s, "source_heard_again", h.wall_micros, secs,
                        format!("{name} is heard again after {secs} s; what happened there in between may arrive late or be missing")));
                }
                s.heard = Some(h.at);
                kept.at = Some(h.wall_micros);
                self.changed = true;
            }
            // One that was never heard is not missed.
            let (Some(limit), Some(at)) = (s.limit, kept.at) else {
                continue;
            };
            // Between restarts only the clock on the wall can tell.
            let silent = match s.heard {
                Some(t) => now.saturating_duration_since(t),
                None => Duration::from_micros(wall.saturating_sub(at).max(0).unsigned_abs()),
            };
            if awake && !kept.told && silent > limit {
                kept.told = true;
                self.changed = true;
                let secs = limit.as_secs();
                // The time depends on the silence alone, so that the same one
                // has the same id if it is reported again after a crash.
                out.push(report(name, s, "source_silent", at.saturating_add(micros(limit)), secs as i64,
                    format!("nothing heard from {name} for more than {secs} s, last at {}: it, the connection to it or the copying of its logs has stopped", time(at))));
            }
        }
        for (i, h) in heard {
            self.state.places.insert(self.names[i].clone(), h.place);
        }
        out
    }

    /// Records the state, when it is time or `at_once`. Call it when the
    /// reports have been stored.
    pub fn save(&mut self, dir: &Path, at_once: bool) {
        if !self.changed || !(at_once || self.written.elapsed() >= Duration::from_secs(10)) {
            return;
        }
        match self.state.write(dir) {
            Ok(()) => (self.changed, self.written) = (false, Instant::now()),
            Err(e) => eprintln!("hushwatch-engine: cannot record what was heard: {e}"),
        }
    }

    pub fn status(&self, wall: i64) -> Value {
        let one = |(name, s): (&String, &Source)| {
            let kept = self.state.sources.get(name).cloned().unwrap_or_default();
            let v = json!({
                "last_heard": kept.at.map(time),
                "silent_secs": kept.at.map(|at| wall.saturating_sub(at).max(0) / 1_000_000),
                "limit_secs": s.limit.map(|l| l.as_secs()),
                "state": match (kept.at, kept.told) {
                    (None, _) => "never_heard",
                    (_, true) => "silent",
                    _ => "heard",
                },
            });
            (name.clone(), v)
        };
        self.sources
            .iter()
            .map(one)
            .collect::<serde_json::Map<_, _>>()
            .into()
    }
}

fn report(
    name: &str,
    s: &Source,
    rule: &'static str,
    ts_micros: i64,
    secs: i64,
    summary: String,
) -> Detection {
    Detection {
        rule,
        confidence: Confidence::High,
        entity: format!("source:{name}"),
        ts_micros,
        summary,
        counted: "seconds of silence",
        observed: usize::try_from(secs).unwrap_or(0),
        threshold: s.limit.map_or(0, |l| l.as_secs() as usize),
        window_secs: 0,
        weight: vec![],
        values: vec![],
        evidence: vec![],
    }
}

/// What a capture tool last said about its work.
struct Said {
    wall: i64,
    what: Capture,
    /// Packets seen and dropped since the time before.
    packets: Option<(u64, u64)>,
}

/// The same per input.
#[derive(Default)]
pub struct Captures(BTreeMap<usize, Said>);

impl Captures {
    pub fn add(&mut self, input: usize, wall: i64, what: Capture) {
        let before = self.0.get(&input).map(|s| s.what);
        let packets = match (what, before) {
            (Capture::SinceLast { packets, dropped }, _) => Some((packets, dropped)),
            (
                Capture::SinceStart { packets, dropped },
                Some(Capture::SinceStart {
                    packets: p,
                    dropped: d,
                }),
            ) if packets >= p && dropped >= d => Some((packets - p, dropped - d)),
            // The first one, or the tool was started anew.
            (Capture::SinceStart { packets, dropped }, _) => Some((packets, dropped)),
            (Capture::Missed { .. }, _) => None,
        };
        let said = Said {
            wall,
            what,
            packets,
        };
        self.0.insert(input, said);
    }

    /// `name` gives the name of an input.
    pub fn status(&self, name: impl Fn(usize) -> String) -> Value {
        let one = |(i, s): (&usize, &Said)| {
            let mut v = json!({"at": time(s.wall)});
            if let Some((packets, dropped)) = s.packets {
                v["packets"] = packets.into();
                v["dropped"] = dropped.into();
            }
            if let Capture::Missed { percent } = s.what {
                v["missed_percent"] = percent.into();
            }
            (name(*i), v)
        };
        let all: serde_json::Map<_, _> = self.0.iter().map(one).collect();
        all.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);
    const WALL: i64 = 1_796_083_200_000_000;

    fn inputs(s: &str) -> Vec<Input> {
        #[derive(Deserialize)]
        struct F {
            input: Vec<Input>,
        }
        toml::from_str::<F>(s).unwrap().input
    }

    fn sensor() -> Vec<Input> {
        inputs(
            "[[input]]\npath='c'\nformat='zeek-conn'\nsource='zeek'
             [[input]]\npath='s'\nformat='zeek-stats'\nsource='zeek'
             [[input]]\npath='o'\nformat='opencanary'
             [[input]]\npath='f'\nformat='flowlanes'\nsilent_secs=100",
        )
    }

    /// A watch and the time, in seconds since it was started.
    struct Sim {
        w: Watch,
        start: Instant,
        wall: i64,
    }

    impl Sim {
        fn new(state: State, wall: i64) -> Sim {
            let start = Instant::now();
            Sim {
                w: Watch::new(&sensor(), S * 60, state, start),
                start,
                wall,
            }
        }
        fn at(&mut self, secs: u32, heard: &[usize]) -> Vec<String> {
            self.stuck(secs, heard, secs)
        }
        fn stuck(&mut self, secs: u32, heard: &[usize], round: u32) -> Vec<String> {
            let now = self.start + S * secs;
            let wall = self.wall + i64::from(secs) * 1_000_000;
            let h = |i: &usize| {
                let place = Place {
                    file: 1,
                    offset: u64::from(secs),
                    ..Place::default()
                };
                (
                    *i,
                    Heard {
                        at: now,
                        wall_micros: wall,
                        place,
                    },
                )
            };
            let heard = heard.iter().map(h).collect();
            let r = self.w.check(heard, self.start + S * round, now, wall);
            r.iter()
                .map(|d| format!("{} {}", d.rule, d.entity))
                .collect()
        }
    }

    const NONE: [&str; 0] = [];

    #[test]
    fn a_silence_is_reported_once_and_so_is_its_end() {
        let mut s = Sim::new(State::default(), WALL);
        assert_eq!(s.at(1, &[3]), NONE);
        assert_eq!(s.at(101, &[]), NONE);
        assert_eq!(s.at(102, &[]), ["source_silent source:f"]);
        for t in 103..2000 {
            assert_eq!(s.at(t, &[]), NONE);
        }
        assert_eq!(s.w.status(WALL)["f"]["state"], "silent");
        assert_eq!(s.at(2000, &[3]), ["source_heard_again source:f"]);
        assert_eq!(s.at(2001, &[3]), NONE);
        assert_eq!(s.at(2200, &[]), ["source_silent source:f"]);
    }

    #[test]
    fn a_quiet_network_is_not_a_dead_sensor() {
        let mut s = Sim::new(State::default(), WALL);
        assert_eq!(s.at(1, &[0, 1]), NONE);
        // No connection for hours; Zeek writes about itself.
        for t in 1..40 {
            assert_eq!(s.at(t * 300, &[1]), NONE);
        }
        // Then not even that: one report for the tool, not one for each log.
        assert_eq!(s.at(39 * 300 + 901, &[]), ["source_silent source:zeek"]);
    }

    #[test]
    fn what_never_sent_or_may_be_quiet_is_not_missed() {
        let mut s = Sim::new(State::default(), WALL);
        assert_eq!(s.at(1, &[2]), NONE);
        assert_eq!(s.at(1_000_000, &[]), NONE);
        let v = s.w.status(WALL);
        assert_eq!(
            (&v["f"]["state"], &v["o"]["state"]),
            (&json!("never_heard"), &json!("heard"))
        );
    }

    fn restarted(s: &Sim, after: u32) -> Sim {
        // As it is written to disk.
        let state = serde_json::from_value(json!(s.w.state)).unwrap();
        Sim::new(state, s.wall + i64::from(after) * 1_000_000)
    }

    #[test]
    fn a_restart_neither_hides_nor_repeats_a_silence() {
        let mut s = Sim::new(State::default(), WALL);
        s.at(1, &[3]);
        // It stops while the engine is stopped. Time is given to catch up.
        let mut r = restarted(&s, 500);
        assert_eq!(r.at(1, &[]), NONE);
        assert_eq!(r.at(60, &[]), ["source_silent source:f"]);
        let mut r = restarted(&r, 1000);
        assert_eq!(r.at(3000, &[]), NONE);
        assert_eq!(r.at(3001, &[3]), ["source_heard_again source:f"]);
        // It went on while the engine was stopped.
        let mut r = restarted(&s, 5000);
        assert_eq!(r.at(2, &[3]), NONE);
        assert_eq!(r.at(90, &[]), NONE);
        // The clock was put back in between.
        let mut r = restarted(&s, 0);
        r.wall -= 86_400_000_000;
        assert_eq!(r.at(70, &[]), NONE);
    }

    #[test]
    fn the_same_silence_has_the_same_time() {
        let run = |checks: [u32; 2]| {
            let mut s = Sim::new(State::default(), WALL);
            s.at(1, &[3]);
            let now = s.start + S * checks[1];
            let d =
                s.w.check(BTreeMap::new(), now, now, WALL + i64::from(checks[0]));
            d[0].ts_micros
        };
        assert_eq!(run([5, 300]), run([9, 700]));
        assert_eq!(run([5, 300]), WALL + 101_000_000);
    }

    #[test]
    fn an_engine_that_is_stuck_blames_nobody() {
        let mut s = Sim::new(State::default(), WALL);
        s.at(1, &[3]);
        assert_eq!(s.stuck(500, &[], 10), NONE);
        // It reads again, and has time to catch up.
        assert_eq!(s.at(501, &[]), NONE);
        assert_eq!(s.at(530, &[3]), NONE);
        assert_eq!(s.at(600, &[]), NONE);
        assert_eq!(s.at(631, &[]), ["source_silent source:f"]);
    }

    #[test]
    fn lines_read_again_are_no_news() {
        let p = |file, offset| Place {
            file,
            offset,
            ..Place::default()
        };
        let mut n = News::new(Some(p(2, 50)));
        // From an older file, up to the last one heard, and on.
        let seen: Vec<bool> = [p(1, 10), p(1, 900), p(2, 10), p(2, 50), p(2, 60), p(3, 5)]
            .into_iter()
            .map(|p| n.is_new(p))
            .collect();
        assert_eq!(seen, [false, false, false, false, true, true]);
        // The file it was in is gone.
        let mut n = News::new(Some(p(2, 50)));
        assert!(!n.is_new(p(7, 1)));
        for lines in [0, 0, 1, 0, 0] {
            n.round(lines);
        }
        assert!(!n.is_new(p(7, 2)));
        n.round(0);
        assert!(n.is_new(p(7, 2)));
        assert!(News::new(None).is_new(p(1, 1)));
        // Of files for each day it is known which is the later one, also when it
        // has been compressed since and is another file.
        let q = |day, file, offset| Place {
            day,
            ..p(file, offset)
        };
        for (at, new) in [
            (q(4, 9, 99), false),
            (q(5, 8, 50), false),
            (q(5, 8, 51), true),
            (q(6, 1, 1), true),
        ] {
            assert_eq!(News::new(Some(q(5, 2, 50))).is_new(at), new);
        }
    }

    #[test]
    fn packets_since_the_last_report() {
        let mut c = Captures::default();
        let total = |packets, dropped| Capture::SinceStart { packets, dropped };
        let mut see = |x| {
            c.add(0, WALL, x);
            let v = c.status(|_| "s".into());
            (v["s"]["packets"].as_u64(), v["s"]["dropped"].as_u64())
        };
        assert_eq!(see(total(100, 1)), (Some(100), Some(1)));
        assert_eq!(see(total(150, 4)), (Some(50), Some(3)));
        assert_eq!(see(total(20, 0)), (Some(20), Some(0)), "started anew");
        c.add(1, WALL, Capture::Missed { percent: 2.5 });
        assert_eq!(c.status(|i| i.to_string())["1"]["missed_percent"], 2.5);
    }
}
