//! How long it takes until a beacon is reported, and what else is. Prints a run
//! file.
//!
//! ```text
//! cargo run --release -p hushwatch-engine --example rhythms -- MACHINE
//! ```

#[path = "../tests/home/mod.rs"]
mod home;

use home::*;
use hushwatch_engine::rhythms::Settings;
use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;
use std::time::Instant;
use tw_event::Event;
use tw_testgen::message::Rng;

const LEARN: i64 = 14;
/// The computer the implant is on. A person uses it, too.
const VICTIM: &str = "fd00::2";
const RUNS: u64 = 10;

/// How the implant calls.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Way {
    /// A new address for each beat, always the same TLS client.
    Rotating,
    /// The same with the TLS client of the browser on this computer.
    AsBrowser,
    /// The TLS client changes with each beat, too.
    AllNew,
    /// One address, no TLS.
    Fixed,
    /// One address that does not answer.
    Silent,
}

fn beat(way: Way, t: i64, n: usize) -> Vec<(i64, Event)> {
    let to = rotating(n);
    match way {
        Way::Rotating => whole(t, VICTIM, &to, IMPLANT).into(),
        Way::AsBrowser => whole(t, VICTIM, &to, BROWSER).into(),
        Way::AllNew => {
            let ja4 = format!("t13d1516h2_{n:012x}_00000000000b");
            whole(t, VICTIM, &to, &ja4).into()
        }
        Way::Fixed => vec![(t, conn(t, VICTIM, &outside(7, 7), "tcp", 8080, "ShADad"))],
        Way::Silent => vec![(t, conn(t, VICTIM, &outside(7, 7), "tcp", 443, "S"))],
    }
}

/// Beats until the report, or `None` after `most` of them.
fn until(learned: &Path, way: Way, b: Beacon, seed: u64, most: usize) -> Option<usize> {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(
        learned.join("rhythms.json"),
        dir.path().join("rhythms.json"),
    )
    .unwrap();
    let mut s = Sim::new(dir.path(), Settings::default());
    let from = START + LEARN * DAY + 9 * HOUR + seed as i64 * 7919 * SECOND;
    let at = b.times(&mut Rng::new(seed), from, most);
    let days = (at[most - 1] - START) / DAY + 1;
    // The home goes on, only on this computer to save time.
    let mut all: Vec<(i64, Event, usize)> = home::home(LEARN, days)
        .into_iter()
        .filter(|(_, e)| e.flow.unwrap().src_ip.to_string() == VICTIM)
        .map(|(t, e)| (t, e, 0))
        .collect();
    for (n, t) in at.iter().enumerate() {
        all.extend(beat(way, *t, n).into_iter().map(|(t, e)| (t, e, n + 1)));
    }
    all.sort_by_key(|e| e.0);
    let mut beats = 0;
    for (t, e, n) in &all {
        beats = beats.max(*n);
        s.see(*t, e);
        if *n == 0 {
            continue;
        }
        for d in s.book.reports().reports {
            let of = |v: &String| v.contains(" 2001:db8:6:") || v.contains(" 2001:db8:7:");
            if d.rule == "regular_contact" && d.values.iter().any(of) {
                return Some(beats);
            }
        }
    }
    None
}

fn row(learned: &Path, way: Way, b: Beacon) -> Value {
    // Long enough for the slow ones, and no more than two weeks.
    let most = ((14.0 * 86_400.0 / b.secs) as usize).clamp(8, 300);
    let mut all: Vec<Option<usize>> = std::thread::scope(|s| {
        let one = |seed| s.spawn(move || until(learned, way, b, seed, most));
        let runs: Vec<_> = (0..RUNS).map(one).collect();
        runs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    all.sort_by_key(|n| n.unwrap_or(usize::MAX));
    let half = all[all.len() / 2];
    let hours = |n: usize| (n as f64 * b.secs / 36.0).round() / 100.0;
    json!({"way": format!("{way:?}"), "period_secs": b.secs, "jitter": b.jitter,
        "kind": if b.grid { "grid" } else { "from the last" }, "runs": RUNS, "beats_at_most": most,
        "reported": all.iter().flatten().count(), "beats_half": half,
        "beats_most": all.last().copied().flatten(), "hours_half": half.map(hours)})
}

fn resident() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let l = s.lines().find(|l| l.starts_with("VmRSS"));
    let n = l.and_then(|l| l.split_whitespace().nth(1));
    n.and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// Every place taken: many devices ask many addresses, without any rhythm.
fn full() -> Value {
    let dir = tempfile::tempdir().unwrap();
    let before = resident();
    let mut s = Sim::new(dir.path(), Settings::default());
    let mut r = Rng::new(5);
    let n = 600_000;
    let mut e = conn(START, &device(1), &outside(9, 1), "tcp", 443, "ShADad");
    let began = Instant::now();
    for i in 0..n {
        let f = e.flow.as_mut().unwrap();
        f.src_ip = device(100 + r.range(1, 40)).parse().unwrap();
        f.dst_ip = outside(9, r.range(1, 1200)).parse().unwrap();
        let t = START + i * 200_000;
        e.ts_micros = Some(t);
        s.see(t, &e);
    }
    let each = began.elapsed().as_nanos() as f64 / n as f64 / 1000.0;
    let began = Instant::now();
    s.save();
    let save = began.elapsed().as_millis() as u64;
    let status = s.book.status();
    json!({"contacts": n, "microseconds_each": each, "memory_kb": resident() - before,
        "file_bytes": std::fs::metadata(dir.path().join("rhythms.json")).unwrap().len(),
        "save_ms": save, "status": status})
}

/// What it would cost to call addresses common later.
fn common(machine: &str) {
    let all = home::home(0, 2 * LEARN);
    let mut rows = vec![];
    for (devices, days) in [(3, 3), (3, 5), (3, 7), (3, 14), (3, 30), (100, 30)] {
        let dir = tempfile::tempdir().unwrap();
        let set = Settings {
            common_devices: devices,
            common_days: days,
            ..Settings::default()
        };
        let mut s = Sim::new(dir.path(), set);
        s.run(&all);
        let new = s.log.iter().filter(|(_, d)| d.rule == "regular_contact");
        let ntp = new.clone().filter(|(_, d)| d.summary.contains("udp 123"));
        rows.push(json!({"common_devices": devices, "common_days": days,
            "reports": new.clone().count(), "of_these_time_servers": ntp.count(),
            "others": new.filter(|(_, d)| !d.summary.contains("udp 123")).map(|(t, d)| format!("day {}: {}", (t - START) / DAY + 1, d.summary)).collect::<Vec<_>>()}));
    }
    let v = json!({"machine": machine, "os": of("uname", &["-sr"]), "arch": std::env::consts::ARCH,
        "rustc": of("rustc", &["--version"]), "commit": of("git", &["rev-parse", "--short", "HEAD"]),
        "command": "cargo run --release -p hushwatch-engine --example rhythms -- MACHINE common",
        "data": "generated", "days": 2 * LEARN, "of_these_learning": LEARN, "rows": rows});
    println!("{v:#}");
}

fn of(c: &str, a: &[&str]) -> String {
    let out = Command::new(c).args(a).output().expect(c).stdout;
    String::from_utf8_lossy(&out).trim().to_string()
}

fn main() {
    let machine = std::env::args().nth(1).expect("MACHINE");
    if std::env::args().nth(2).as_deref() == Some("common") {
        return common(&machine);
    }
    // Before anything else has taken memory.
    let room = full();
    let dir = tempfile::tempdir().unwrap();
    let mut s = Sim::new(dir.path(), Settings::default());
    let all = home::home(0, LEARN);
    let began = Instant::now();
    s.run(&all);
    let each = began.elapsed().as_micros() as f64 / all.len() as f64;
    let early = s.log.len();
    s.save();
    let learned = json!({"days": LEARN, "events": all.len(), "microseconds_each": each,
        "reports": early, "status": s.book.status(),
        "file_bytes": std::fs::metadata(dir.path().join("rhythms.json")).unwrap().len(),
        "found": s.book.found().iter().map(|(k, f)| format!("{} {} {:.0} s {:?}", k.from, k.what, f.period, f.state)).collect::<Vec<_>>()});

    // Two and a half more weeks without anything bad.
    let after = tempfile::tempdir().unwrap();
    std::fs::copy(
        dir.path().join("rhythms.json"),
        after.path().join("rhythms.json"),
    )
    .unwrap();
    let mut s = Sim::new(after.path(), Settings::default());
    s.run(&home::home(LEARN, 2 * LEARN));
    let said: Vec<Value> = (s.log.iter())
        .map(|(t, d)| json!({"day": (t - START) / DAY + 1, "rule": d.rule, "says": d.summary}))
        .collect();
    let quiet = json!({"days": LEARN, "reports": said, "status": s.book.status()});

    let mut rows = vec![];
    let from = dir.path();
    for secs in [10.0, 60.0, 300.0, 3600.0, 21_600.0] {
        for jitter in [0.0, 0.1, 0.2, 0.3] {
            for grid in [false, true] {
                rows.push(row(from, Way::Rotating, Beacon { secs, jitter, grid }));
            }
        }
    }
    for way in [Way::Fixed, Way::Silent, Way::AsBrowser, Way::AllNew] {
        for secs in [60.0, 300.0, 3600.0] {
            for jitter in [0.0, 0.3] {
                rows.push(row(
                    from,
                    way,
                    Beacon {
                        secs,
                        jitter,
                        grid: false,
                    },
                ));
            }
        }
    }
    let v = json!({
        "machine": machine, "os": of("uname", &["-sr"]), "arch": std::env::consts::ARCH,
        "rustc": of("rustc", &["--version"]), "commit": of("git", &["rev-parse", "--short", "HEAD"]),
        "command": "cargo run --release -p hushwatch-engine --example rhythms -- MACHINE",
        "data": "generated", "learned": learned, "after": quiet, "beacons": rows,
        "every_place_taken": room,
    });
    println!("{v:#}");
}
