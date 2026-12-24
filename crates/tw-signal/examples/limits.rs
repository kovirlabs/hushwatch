//! What the series cost: memory, files and time, with every place taken in every
//! hour, and for a home. Prints a run file. Linux only, as it reads /proc.

use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use tw_event::Event;
use tw_ingest::{Format, read_line};
use tw_signal::{Baseline, Book, Feature, Kind, Settings, Site, Witness};
use tw_testgen::message::Rng;

const SECOND: i64 = 1_000_000;
const HOUR: i64 = 3600 * SECOND;
const DAY: i64 = 24 * HOUR;
/// 2026-06-01T00:00:00Z
const START: i64 = 1_780_272_000 * SECOND;

fn conn(src: u32, dst: u32) -> Event {
    let ip = |base: u32, n: u32| std::net::Ipv4Addr::from(base + n).to_string();
    let v = json!({"ts": 1.0, "uid": "C", "id.orig_h": ip(0x0a00_0001, src), "id.orig_p": 5000,
        "id.resp_h": ip(0xc633_6401, dst), "id.resp_p": 443, "proto": "tcp", "duration": 0.1,
        "history": "ShADad", "orig_ip_bytes": 123_456, "resp_ip_bytes": 7_654_321});
    read_line(Format::ZeekConn, &v.to_string()).unwrap()
}

fn resident() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let l = s.lines().find(|l| l.starts_with("VmRSS"));
    let n = l.and_then(|l| l.split_whitespace().nth(1));
    n.and_then(|n| n.parse().ok()).unwrap_or(0)
}

fn files(dir: &Path) -> (u64, u64) {
    let all = std::fs::read_dir(dir.join("series")).unwrap();
    let all: Vec<u64> = all.map(|f| f.unwrap().metadata().unwrap().len()).collect();
    (all.iter().sum(), all.iter().max().copied().unwrap_or(0))
}

/// `hosts` devices, each asking `asks` addresses, `each_hour` times in each hour
/// of the day in `hours`.
fn run(what: &str, hosts: u32, asks: u32, each_hour: u32, hours: i64) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let site = Site {
        internal: vec!["10.0.0.0/8".parse().unwrap()],
        guests: Default::default(),
        failed_sign_in_groups: vec![],
        witnesses: vec![Witness {
            name: "zeek".into(),
            tools: vec![tw_event::Source::Zeek],
            silent_secs: 900,
        }],
    };
    let set = Settings::default();
    let before = resident();
    let began = Instant::now();
    let book = Book::open(dir.path(), set.clone(), site.clone(), began).unwrap();
    let mut r = Rng::new(1);
    let mut events: Vec<Event> = (0..hosts)
        .flat_map(|h| (0..asks).map(move |a| (h, a)))
        .map(|(h, a)| conn(h, a))
        .collect();
    let (mut line, mut said, mut busy) = (0, 0, Duration::ZERO);
    let days = i64::from(set.days);
    for d in 0..days {
        // The tool speaks every five minutes.
        for i in 0..288 {
            let t = START + d * DAY + i * 300 * SECOND;
            said += 1;
            book.said(("stats", said), "zeek", (t, Some(1)), t, Instant::now());
        }
        for h in 0..hours {
            for i in 0..u64::from(each_hour) {
                let t = START + d * DAY + h * HOUR + r.range(0, 3599) as i64 * SECOND;
                for e in &mut events {
                    e.ts_micros = Some(t + i as i64);
                    e.end_micros = e.ts_micros;
                }
                let now = Instant::now();
                for e in &events {
                    line += 1;
                    book.see(("conn", line), "zeek", e, t, now);
                }
                busy += now.elapsed();
            }
        }
        // As in use, old days are written again when something is dropped.
        book.work(Instant::now(), true);
    }
    let full = resident();
    let (all, largest) = files(dir.path());
    // One day is written again, as it is every five minutes.
    let last = START + (days - 1) * DAY;
    events[0].ts_micros = Some(last);
    events[0].end_micros = Some(last);
    line += 1;
    book.see(("conn", line), "zeek", &events[0], last, Instant::now());
    let t = Instant::now();
    book.work(Instant::now(), true);
    let write = t.elapsed();
    // Invented devices, when there is no place left.
    let mut flood = vec![];
    for n in 0..2000 {
        let mut e = conn(100_000 + n, 7);
        e.ts_micros = Some(last);
        e.end_micros = Some(last);
        flood.push(e);
    }
    let t = Instant::now();
    for e in &flood {
        line += 1;
        book.see(("conn", line), "zeek", e, last, t);
    }
    let flooded = t.elapsed();
    // One device that is known asks many more addresses than it has places.
    for (i, e) in flood.iter_mut().enumerate() {
        *e = conn(0, 100_000 + i as u32);
        e.ts_micros = Some(last);
        e.end_micros = Some(last);
    }
    let t = Instant::now();
    for e in &flood {
        line += 1;
        book.see(("conn", line), "zeek", e, last, t);
    }
    let sweep = t.elapsed();
    let s = book.store();
    let key = s
        .keys()
        .into_iter()
        .find(|k| k.kind() == Kind::Host)
        .unwrap();
    let t = Instant::now();
    let hours = s.hours(&key, Feature::Connections).unwrap();
    let b = Baseline::of(&hours, &set.zone().unwrap(), set.burn_in_days);
    let baseline = t.elapsed();
    assert!(b.is_some());
    let status = s.status();
    drop(s);
    drop(book);
    let t = Instant::now();
    let book = Book::open(dir.path(), set, site, t).unwrap();
    let open = t.elapsed();
    drop(book);
    let per = |d: Duration, n: usize| d.as_secs_f64() * 1e6 / n as f64;
    json!({
        "what": what,
        "devices": hosts,
        "addresses_each_asks": asks,
        "events": line,
        "resident_kib_before": before,
        "resident_kib": full,
        "files_bytes": all,
        "largest_file_bytes": largest,
        "microseconds_per_event": per(busy, line as usize - 4001),
        "microseconds_per_event_without_room": per(flooded, flood.len()),
        "microseconds_per_event_one_device_asks_all": per(sweep, flood.len()),
        "ms_to_write_the_day": write.as_secs_f64() * 1e3,
        "ms_to_open": open.as_secs_f64() * 1e3,
        "ms_for_one_baseline": baseline.as_secs_f64() * 1e3,
        "today": {"hosts": status["kinds"]["host"]["today"], "pairs": status["kinds"]["pair"]["today"]},
    })
}

fn says(program: &str, arg: &str) -> String {
    let out = Command::new(program).arg(arg).output();
    out.map_or(String::new(), |o| {
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    })
}

fn main() {
    let machine = std::env::args().nth(1).unwrap_or("unnamed".into());
    // Each in a process of its own would be cleaner for memory; the small one
    // goes first, and `resident_kib_before` shows what was there.
    let results = [
        run(
            "a home: 30 devices, 20 addresses each, 16 hours",
            30,
            20,
            3,
            16,
        ),
        run("every place taken in every hour", 500, 8, 3, 24),
    ];
    let run = json!({
        "what": "cost of the series over 90 days, generated connections",
        "machine": machine,
        "os": says("uname", "-srm"),
        "rust": says("rustc", "--version"),
        "command": "cargo run --release -p tw-signal --example limits -- MACHINE",
        "results": results,
    });
    println!("{run:#}");
}
