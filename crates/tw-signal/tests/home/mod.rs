//! A generated home, connection by connection: who sends how much to the outside.
//! For the tests and for the example `slow`. How much a device of a kind sends, and
//! how that differs from day to day, are assumptions and not measured.
#![allow(dead_code)]

use serde_json::json;
use std::collections::BTreeMap;
use std::time::Instant;
use tw_event::{Event, Source};
use tw_ingest::{Format, read_line};
use tw_signal::{Book, Settings, Site, Witness};
use tw_testgen::message::Rng;

pub const SECOND: i64 = 1_000_000;
pub const MINUTE: i64 = 60 * SECOND;
pub const HOUR: i64 = 60 * MINUTE;
pub const DAY: i64 = 24 * HOUR;
/// 2026-10-05T00:00:00Z, a Monday.
pub const START: i64 = 1_791_158_400 * SECOND;
const MB: f64 = 1e6;

pub const KINDS: [&str; 6] = ["laptop", "phone", "television", "camera", "server", "plug"];

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Conn {
    pub t: i64,
    pub src: u8,
    /// An address in 198.18.0.0/15, or if it is below 256, in 10.0.0.0/24.
    pub dst: u32,
    pub out: u64,
    pub back: u64,
    pub tcp: bool,
    /// Both sides sent data.
    pub whole: bool,
}

pub struct Dice(pub Rng);

impl Dice {
    pub fn new(seed: u64) -> Dice {
        Dice(Rng::new(seed.wrapping_mul(0x9e37_79b9) + 1))
    }

    pub fn part(&mut self) -> f64 {
        self.0.range(1, 1_000_000) as f64 / 1e6
    }

    pub fn often(&mut self, p: f64) -> bool {
        self.part() < p
    }

    /// About `mb` megabytes; the logarithm is spread by `s`.
    pub fn mb(&mut self, mb: f64, s: f64) -> f64 {
        let (a, b) = (self.part(), self.part());
        let n = (-2.0 * a.ln()).sqrt() * (std::f64::consts::TAU * b).cos();
        mb * MB * (n * s).exp()
    }
}

/// The days of one device.
pub fn device(kind: &str, src: u8, seed: u64, days: i64) -> Vec<Conn> {
    let mut r = Dice::new(seed);
    let mut out = vec![];
    let mut put = |r: &mut Dice, d: i64, h: i64, dst: u32, up: f64, back: f64| {
        out.push(Conn {
            t: START + d * DAY + h * HOUR + r.0.range(0, 3000) as i64 * SECOND,
            src,
            dst,
            out: up as u64 + 500,
            back: back as u64 + 500,
            tcp: true,
            whole: true,
        });
    };
    // Addresses of its own services, and all the others.
    let own = 1000 + 100 * u32::from(src);
    let any = |r: &mut Dice| r.0.range(50_000, 120_000) as u32;
    for d in 0..days {
        let weekend = d % 7 >= 5;
        match kind {
            "laptop" | "phone" => {
                let laptop = kind == "laptop";
                if laptop && r.often(if weekend { 0.4 } else { 0.1 }) {
                    continue;
                }
                let hours: Vec<i64> = (8..23).filter(|_| r.often(0.5)).collect();
                for h in &hours {
                    // Pages and films, with their acknowledgements.
                    let down = r.mb(if laptop { 150.0 } else { 40.0 }, 1.0);
                    let (to, up) = (any(&mut r), r.mb(0.3, 1.0));
                    put(&mut r, d, *h, to, down * 0.04, down);
                    let to = any(&mut r);
                    put(&mut r, d, *h, to, up, 0.0);
                    if r.often(0.15) {
                        let (to, up) = (own + r.0.range(0, 11) as u32, r.mb(8.0, 1.5));
                        put(&mut r, d, *h, to, up, 0.0);
                    }
                }
                if let Some(h) = hours.first().copied() {
                    if laptop && r.often(0.3) {
                        let (to, up) = (any(&mut r), r.mb(500.0, 0.5));
                        put(&mut r, d, h, to, up, up);
                    }
                    if !laptop && r.often(0.6) {
                        let (to, up) = (own + r.0.range(0, 11) as u32, r.mb(40.0, 1.5));
                        put(&mut r, d, h, to, up, 0.0);
                    }
                }
            }
            "television" => {
                for h in 0..24 {
                    let up = r.mb(0.05, 0.5);
                    put(&mut r, d, h, own, up, 0.0);
                    if (17..23).contains(&h) && r.often(0.6) {
                        let (to, down) = (any(&mut r), r.mb(1200.0, 0.4));
                        put(&mut r, d, h, to, down * 0.02, down);
                    }
                }
            }
            // The address of its service changes every nine days.
            "camera" => {
                for h in 0..24 {
                    let up = r.mb(80.0, 0.15);
                    put(&mut r, d, h, own + (d / 9 % 4) as u32, up, 0.0);
                }
            }
            "server" => {
                for h in 0..24 {
                    let (to, down, up) = (any(&mut r), r.mb(500.0, 0.5), r.mb(1.0, 0.7));
                    put(&mut r, d, h, to, down * 0.04, down);
                    let to = any(&mut r);
                    put(&mut r, d, h, to, up, 0.0);
                }
                let up = r.mb(3000.0, 0.15);
                put(&mut r, d, 2, own, up, 0.0);
            }
            _ => {
                for h in 0..24 {
                    let up = r.mb(0.05, 0.2);
                    put(&mut r, d, h, own, up, 0.0);
                }
            }
        }
    }
    out
}

/// What a device sends on average on a day on which it is there, in bytes.
pub fn usual(all: &[Conn], src: u8, until: i64) -> f64 {
    let mut days: BTreeMap<i64, u64> = BTreeMap::new();
    for c in all.iter().filter(|c| c.src == src && c.t < until) {
        *days.entry(c.t / DAY).or_default() += c.out;
    }
    days.values().sum::<u64>() as f64 / days.len().max(1) as f64
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum How {
    /// The same in each hour of the day.
    Even,
    /// Only in hours in which the device does something anyway.
    Hidden,
    /// Once a day, in such an hour.
    Once,
}

/// Something that sends `bytes` a day on `days` days from `from` on, to one address
/// or to a new one each time.
pub fn theft(
    all: &[Conn],
    src: u8,
    (from, days): (i64, i64),
    bytes: f64,
    how: How,
    one: bool,
    r: &mut Dice,
) -> Vec<Conn> {
    let mut out = vec![];
    for d in from..from + days {
        let day = START + d * DAY;
        let mut busy: Vec<i64> = (all.iter())
            .filter(|c| c.src == src && (day..day + DAY).contains(&c.t))
            .map(|c| (c.t - day) / HOUR)
            .collect();
        busy.sort_unstable();
        busy.dedup();
        // Switched off it sends nothing.
        if busy.is_empty() {
            continue;
        }
        let hours = match how {
            How::Even => (0..24).collect(),
            How::Hidden => busy,
            How::Once => vec![busy[r.0.range(0, busy.len() as u64 - 1) as usize]],
        };
        for h in &hours {
            let dst = if one {
                999
            } else {
                r.0.range(200_000, 250_000) as u32 - 130_000
            };
            out.push(Conn {
                t: day + h * HOUR + r.0.range(0, 3000) as i64 * SECOND,
                src,
                dst,
                out: (bytes / hours.len() as f64) as u64,
                back: 500,
                tcp: true,
                whole: true,
            });
        }
    }
    out
}

pub fn address(dst: u32) -> String {
    let base = if dst < 256 { 0x0a00_0000 } else { 0xc612_0000 };
    std::net::Ipv4Addr::from(base + dst).to_string()
}

pub fn event(c: &Conn) -> Event {
    let v = json!({"ts": 1.0, "uid": "C", "id.orig_h": format!("10.0.0.{}", c.src),
        "id.orig_p": 5000, "id.resp_h": address(c.dst), "id.resp_p": 443,
        "proto": if c.tcp { "tcp" } else { "udp" },
        "history": match (c.tcp, c.whole) {
            (true, true) => "ShADadFf",
            (true, false) => "S",
            (false, _) => "Dd",
        },
        "orig_ip_bytes": c.out, "resp_ip_bytes": c.back});
    let mut e = read_line(Format::ZeekConn, &v.to_string()).unwrap();
    (e.ts_micros, e.end_micros) = (Some(c.t), Some(c.t));
    e
}

pub fn site() -> Site {
    Site {
        internal: vec!["10.0.0.0/8".parse().unwrap()],
        witnesses: vec![Witness {
            name: "zeek".into(),
            tools: vec![Source::Zeek],
            silent_secs: 2 * 3600,
        }],
        ..Site::default()
    }
}

pub fn set() -> Settings {
    Settings {
        enabled: true,
        ..Settings::default()
    }
}

/// Lets the series see the connections of day `d`, and that the sensor was alive.
/// Each day is an input of its own, so that it can be told twice.
pub fn see(book: &Book, all: &[Conn], d: i64, now: Instant) {
    see_until(book, all, d, 48, now);
}

/// The same, with a sensor that stops after so many half hours.
pub fn see_until(book: &Book, all: &[Conn], d: i64, halves: i64, now: Instant) {
    let day = START + d * DAY;
    for i in 0..halves {
        let t = day + i * 30 * MINUTE;
        book.said(
            (&format!("stats{d}"), i as u64 + 1),
            "zeek",
            (t, Some(1000)),
            t,
            now,
        );
    }
    let mine = all.iter().filter(|c| (day..day + DAY).contains(&c.t));
    for (i, c) in mine.enumerate() {
        let input = format!("conn{d}");
        book.see((&input, i as u64 + 1), "zeek", &event(c), day + DAY, now);
    }
}
