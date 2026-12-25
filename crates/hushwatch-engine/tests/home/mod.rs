//! A generated home with programs that ask somebody outside at regular times, and
//! people who do not; and a beacon. All addresses are for documentation.
#![allow(dead_code)]

use hushwatch_engine::rhythms::{Book, Settings, Site};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;
use tw_event::Event;
use tw_ingest::{Format, read_line};
use tw_rules::Detection;
use tw_testgen::message::Rng;

pub const SECOND: i64 = 1_000_000;
pub const HOUR: i64 = 3600 * SECOND;
pub const DAY: i64 = 24 * HOUR;
/// 2026-06-01T00:00:00Z
pub const START: i64 = 1_780_272_000 * SECOND;

/// The TLS client of the implant, and that of the browsers.
pub const IMPLANT: &str = "t13d1516h2_00000000000a_00000000000b";
pub const BROWSER: &str = "t13d1517h2_00000000000c_00000000000d";

/// Evenly in 0..1.
pub fn even(r: &mut Rng) -> f64 {
    r.range(0, 1 << 52) as f64 / (1u64 << 52) as f64
}

/// A wait without memory, in microseconds.
pub fn wait(r: &mut Rng, secs: f64) -> i64 {
    (-secs * (1.0 - even(r)).max(1e-15).ln() * 1e6) as i64
}

/// The n-th device of the home.
pub fn device(n: u64) -> String {
    format!("fd00::{n}")
}

/// The n-th address outside of a kind.
pub fn outside(kind: u16, n: u64) -> String {
    format!("2001:db8:{kind:x}::{n:x}")
}

fn event(f: Format, v: &Value) -> Event {
    read_line(f, &v.to_string()).unwrap()
}

/// A connection as Zeek tells it. `history` says what was seen.
pub fn conn(t: i64, src: &str, dst: &str, proto: &str, port: u16, history: &str) -> Event {
    let v = json!({"ts": t as f64 / 1e6, "uid": "C", "id.orig_h": src, "id.orig_p": 50_000,
        "id.resp_h": dst, "id.resp_p": port, "proto": proto, "duration": 1.5, "history": history});
    event(Format::ZeekConn, &v)
}

/// A TLS handshake as Suricata tells it.
pub fn tls(t: i64, src: &str, dst: &str, ja4: &str) -> Event {
    let at = jiff::Timestamp::from_microsecond(t).unwrap();
    let at = at.strftime("%Y-%m-%dT%H:%M:%S%.6f+0000").to_string();
    let v = json!({"timestamp": at, "event_type": "tls", "src_ip": src, "src_port": 50_000,
        "dest_ip": dst, "dest_port": 443, "proto": "TCP",
        "tls": {"version": "TLS 1.3", "ja4": ja4, "sni": "a.example"}});
    event(Format::SuricataEve, &v)
}

/// A whole TLS connection: both tools tell of it.
pub fn whole(t: i64, src: &str, dst: &str, ja4: &str) -> [(i64, Event); 2] {
    [
        (t + SECOND / 20, tls(t + SECOND / 20, src, dst, ja4)),
        // Written when it is over.
        (
            t + 3 * SECOND / 2,
            conn(t, src, dst, "tcp", 443, "ShADadFf"),
        ),
    ]
}

/// What a home does from day `from` to day `to`, in the order in which it is
/// written. The same for the same days, whatever the others are.
pub fn home(from: i64, to: i64) -> Vec<(i64, Event)> {
    let mut out = vec![];
    for day in from..to {
        let mut r = Rng::new(1000 + day as u64);
        let (begin, end) = (START + day * DAY, START + (day + 1) * DAY);
        let every = |r: &mut Rng, secs: f64, part: f64, one: &mut dyn FnMut(&mut Rng, i64)| {
            let mut t = begin + (even(r) * secs * 1e6) as i64;
            while t < end {
                one(r, t);
                t += (secs * 1e6 * (1.0 + part * (2.0 * even(r) - 1.0))) as i64;
            }
        };
        // Everybody asks for the time. One of the servers changes now and then.
        for d in 1..=12u64 {
            let src = device(d);
            let server = outside(0x123, d + 100 * ((day as u64 + d) / 10));
            every(&mut r, 1024.0, 0.01, &mut |_, t| {
                let e = conn(t, &src, &server, "udp", 123, "Dd");
                out.push((t + 60 * SECOND, e));
            });
        }
        // Computers look for updates, at one of a few addresses.
        for d in 1..=4 {
            let src = device(d);
            every(&mut r, 3600.0, 0.1, &mut |r, t| {
                let ja4 = "t13d0101h2_000000000001_000000000001";
                out.extend(whole(t, &src, &outside(1, r.range(1, 4)), ja4));
            });
        }
        // A television tells its maker how it is, at many addresses.
        every(&mut r, 300.0, 0.05, &mut |r, t| {
            let ja4 = "t12d0202h1_000000000002_000000000002";
            out.extend(whole(t, &device(5), &outside(2, r.range(1, 40)), ja4));
        });
        // A camera asks whether somebody wants to see something.
        every(&mut r, 60.0, 0.02, &mut |_, t| {
            let e = conn(t, &device(6), &outside(3, 1), "tcp", 8883, "ShADadFf");
            out.push((t + SECOND, e));
        });
        // Telephones keep a way open, and begin it anew when it breaks.
        for d in 7..=9 {
            let src = device(d);
            every(&mut r, 1500.0, 0.6, &mut |_, t| {
                let e = conn(t, &src, &outside(4, d), "tcp", 5223, "ShADad");
                out.push((t + 1000 * SECOND, e));
            });
        }
        // People read pages from seven to eleven in the evening.
        for d in 1..=4 {
            let src = device(d);
            let mut t = begin + 7 * HOUR + wait(&mut r, 900.0);
            while t < begin + 23 * HOUR {
                for _ in 0..r.range(1, 8) {
                    // Some pages are liked by many, most are not.
                    let n = (3000.0 * even(&mut r).powi(3)) as u64;
                    out.extend(whole(t, &src, &outside(5, n), BROWSER));
                    t += wait(&mut r, 3.0);
                }
                t += wait(&mut r, 600.0);
            }
        }
    }
    out.sort_by_key(|e| e.0);
    out
}

#[derive(Clone, Copy, Debug)]
pub struct Beacon {
    pub secs: f64,
    pub jitter: f64,
    /// Each beat has its place on a grid, or is counted from the last one.
    pub grid: bool,
}

impl Beacon {
    /// The first `n` beats after `from`.
    pub fn times(&self, r: &mut Rng, from: i64, n: usize) -> Vec<i64> {
        let mut last = from as f64;
        let mut out = vec![];
        for i in 1..=n {
            let off = self.secs * 1e6 * self.jitter * (2.0 * even(r) - 1.0);
            let step = self.secs * 1e6;
            last = match self.grid {
                true => from as f64 + i as f64 * step,
                false => last + step + off,
            };
            out.push(if self.grid { last + off } else { last } as i64);
        }
        out
    }
}

/// A new address for each beat.
pub fn rotating(n: usize) -> String {
    outside(6, n as u64 * 7 % 5000)
}

pub fn site() -> Site {
    Site {
        internal: ["10.0.0.0/8", "fd00::/8"]
            .map(|n| n.parse().unwrap())
            .into(),
        ..Site::default()
    }
}

/// A book with an index that takes everything.
pub struct Sim {
    pub book: Book,
    pub line: u64,
    /// By rule, entity and time, as the engine makes ids.
    pub index: BTreeMap<(String, String, i64), Detection>,
    /// In the order in which they came, with the time.
    pub log: Vec<(i64, Detection)>,
}

impl Sim {
    pub fn new(dir: &Path, set: Settings) -> Sim {
        let book = Book::open(dir, set, site(), Instant::now()).unwrap();
        Sim {
            line: book.last_line("x"),
            book,
            index: BTreeMap::new(),
            log: vec![],
        }
    }

    /// Reads one line at time `t`.
    pub fn see(&mut self, t: i64, e: &Event) {
        self.line += 1;
        self.book.see(("x", self.line), e, t, Instant::now());
    }

    pub fn store(&mut self, t: i64) -> usize {
        let h = self.book.reports();
        for d in &h.reports {
            let k = (d.rule.to_string(), d.entity.clone(), d.ts_micros);
            self.index.insert(k, d.clone());
            self.log.push((t, d.clone()));
        }
        let n = h.reports.len();
        self.book.stored(h, Instant::now());
        n
    }

    /// Reads all lines, and stores what is found every so many.
    pub fn run(&mut self, all: &[(i64, Event)]) {
        for (i, (t, e)) in all.iter().enumerate() {
            self.see(*t, e);
            if i % 50 == 0 {
                self.store(*t);
            }
        }
        self.store(all.last().map_or(START, |l| l.0));
    }

    pub fn reports(&self, rule: &str, entity: &str) -> Vec<&Detection> {
        let all = self.index.values();
        all.filter(|d| d.rule == rule && d.entity.contains(entity))
            .collect()
    }

    pub fn save(&self) {
        self.book.work(Instant::now(), true);
    }
}
