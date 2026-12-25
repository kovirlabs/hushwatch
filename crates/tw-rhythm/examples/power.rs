//! How many beats it takes, and how often chance looks like a rhythm. Prints a
//! run file.
//!
//! ```text
//! cargo run --release -p tw-rhythm --example power -- MACHINE
//! ```

use serde_json::{Value, json};
use std::process::Command;
use std::time::Instant;
use tw_rhythm::{By, MOST, Search, find};
use tw_testgen::message::Rng;

const SECOND: f64 = 1e6;
const HOUR: f64 = 3600.0;
/// Times kept, as the engine does.
const KEPT: usize = 128;
/// Beats after which it is called missed.
const LONG: usize = 400;

/// Evenly in 0..1.
fn even(r: &mut Rng) -> f64 {
    r.range(0, 1 << 52) as f64 / (1u64 << 52) as f64
}

/// A wait without memory.
fn wait(r: &mut Rng, mean: f64) -> f64 {
    -mean * (1.0 - even(r)).max(1e-15).ln()
}

/// A bell curve.
fn bell(r: &mut Rng) -> f64 {
    (0..12).map(|_| even(r)).sum::<f64>() - 6.0
}

#[derive(Clone, Copy)]
struct Beacon {
    period: f64,
    jitter: f64,
    /// Each beat has its place on a grid, or is counted from the last one.
    grid: bool,
    /// Part of the beats that never come.
    lost: f64,
    /// Other events for each beat, without any rhythm.
    others: f64,
    /// Connections for each beat, some seconds apart.
    tries: usize,
}

/// Events in seconds, and to which beat they belong.
fn events(b: Beacon, r: &mut Rng) -> Vec<(f64, usize)> {
    let mut out = vec![];
    let start = even(r) * 1e6;
    let mut last = start;
    for n in 1..=LONG {
        let off = b.period * b.jitter * (2.0 * even(r) - 1.0);
        let t = match b.grid {
            true => start + n as f64 * b.period + off,
            false => last + b.period + off,
        };
        last = t;
        if even(r) >= b.lost {
            let mut at = t;
            for _ in 0..b.tries {
                out.push((at, n));
                at += 1.0 + 2.0 * even(r);
            }
        }
    }
    if b.others > 0.0 {
        let mut t = start;
        while t < last {
            t += wait(r, b.period / b.others);
            out.push((t, ((t - start) / b.period) as usize));
        }
    }
    out.sort_by(|a, b| a.0.total_cmp(&b.0));
    out
}

/// Looks as often as the engine does, and returns what `right` says of the first
/// finding.
fn first<T>(
    at: &[(f64, usize)],
    s: &Search,
    right: impl Fn(tw_rhythm::Rhythm, usize) -> T,
) -> Option<T> {
    let mut kept: Vec<i64> = vec![];
    let mut new = 0;
    for (t, n) in at {
        let t = (t * SECOND) as i64;
        if kept.last().is_some_and(|l| t - l < SECOND as i64) {
            continue;
        }
        if kept.len() == KEPT {
            kept.remove(0);
        }
        kept.push(t);
        new += 1;
        if kept.len() < s.least || new * 16 < kept.len() {
            continue;
        }
        new = 0;
        if let Some(f) = find(&kept, s) {
            return Some(right(f, *n));
        }
    }
    None
}

/// Does `one` for each seed, on some threads.
fn each<T: Send>(runs: u64, one: impl Fn(u64) -> T + Sync) -> Vec<T> {
    const THREADS: u64 = 6;
    std::thread::scope(|scope| {
        let one = &one;
        let of = |k| scope.spawn(move || (k..runs).step_by(THREADS as usize).map(one).collect());
        let all: Vec<_> = (0..THREADS).map(of).collect();
        let all = all.into_iter().map(|h| h.join().expect("a thread"));
        all.flat_map(|v: Vec<T>| v).collect()
    })
}

fn beacon(name: &str, b: Beacon, runs: usize, s: &Search) -> Value {
    let (mut beats, mut wrong, mut gaps) = (vec![], 0, 0);
    let all = each(runs as u64, |seed| {
        let at = events(b, &mut Rng::new(seed));
        first(&at, s, |f, n| {
            ((f.period / b.period - 1.0).abs() < 0.2, f.by, n)
        })
    });
    for x in all {
        match x {
            Some((true, by, n)) => {
                beats.push(n);
                gaps += usize::from(by == By::Gaps);
            }
            Some(_) => wrong += 1,
            None => {}
        }
    }
    beats.sort_unstable();
    let part = |p: f64| beats.get((p * runs as f64) as usize).copied();
    let found = beats.len() as f64 / runs as f64;
    json!({"what": name, "period_secs": b.period, "jitter": b.jitter,
        "kind": if b.grid { "grid" } else { "from the last" }, "lost": b.lost,
        "others_per_beat": b.others, "connections_per_beat": b.tries, "found": found,
        "found_with_a_wrong_period": wrong as f64 / runs as f64,
        "beats_half": part(0.5), "beats_90_of_100": part(0.9),
        "hours_half": part(0.5).map(|n| n as f64 * b.period / HOUR),
        "by_gaps": gaps as f64 / runs as f64})
}

/// Events without a rhythm, some hundred of them.
fn chance(kind: &str, r: &mut Rng) -> Vec<(f64, usize)> {
    let mean = 10f64.powf(1.0 + 3.0 * even(r));
    let mut t = even(r) * 86_400.0;
    let mut out = vec![];
    while out.len() < 300 {
        match kind {
            "even rate" => t += wait(r, mean),
            "rate that changes" => {
                let slow = if ((t / (mean * 40.0)) as u64).is_multiple_of(2) {
                    1.0
                } else {
                    6.0
                };
                t += wait(r, mean * slow);
            }
            // Pages: some connections close together, then a pause.
            "bursts" => {
                t += wait(r, mean * 10.0);
                for _ in 0..r.range(1, 12) {
                    out.push((t, 0));
                    t += wait(r, mean / 20.0);
                }
            }
            // Awake for 16 hours, more in the evening.
            "a person" => {
                t += wait(r, mean);
                let hour = (t / HOUR) % 24.0;
                if hour < 7.0 {
                    t += (7.0 - hour) * HOUR + 600.0 * bell(r).abs();
                } else if hour < 17.0 && even(r) < 0.6 {
                    continue;
                }
            }
            // Gaps over several powers of ten.
            "very uneven" => t += mean * (1.5 * bell(r)).exp(),
            _ => t += mean * (0.7 * bell(r)).exp(),
        }
        out.push((t, 0));
    }
    out
}

fn main() {
    let machine = std::env::args().nth(1).expect("MACHINE");
    let s = Search::default();
    let plain = Beacon {
        period: 60.0,
        jitter: 0.0,
        grid: false,
        lost: 0.0,
        others: 0.0,
        tries: 1,
    };
    let mut found = vec![];
    for period in [10.0, 60.0, 300.0, 3600.0, 21_600.0] {
        for jitter in [0.0, 0.05, 0.1, 0.2, 0.3] {
            for grid in [false, true] {
                let b = Beacon {
                    period,
                    jitter,
                    grid,
                    ..plain
                };
                found.push(beacon("alone", b, 200, &s));
            }
        }
    }
    let hard = Beacon {
        period: 300.0,
        ..plain
    };
    for jitter in [0.0, 0.1, 0.3] {
        for grid in [false, true] {
            let b = Beacon {
                jitter,
                grid,
                ..hard
            };
            found.push(beacon(
                "a fifth of the beats is missing",
                Beacon { lost: 0.2, ..b },
                200,
                &s,
            ));
            found.push(beacon(
                "three connections for each beat",
                Beacon { tries: 3, ..b },
                200,
                &s,
            ));
            for others in [0.25, 0.5, 1.0, 2.0, 4.0] {
                found.push(beacon("among others", Beacon { others, ..b }, 200, &s));
            }
        }
    }
    for jitter in [0.4, 0.5, 0.7, 1.0] {
        for grid in [false, true] {
            found.push(beacon(
                "more chance",
                Beacon {
                    jitter,
                    grid,
                    ..hard
                },
                200,
                &s,
            ));
        }
    }
    let mut by_chance = vec![];
    for kind in [
        "even rate",
        "rate that changes",
        "bursts",
        "a person",
        "very uneven",
        "uneven",
    ] {
        let runs = 2000;
        let all = each(runs, |seed| {
            first(&chance(kind, &mut Rng::new(seed)), &s, |f, _| f)
        });
        let hits: Vec<_> = all.into_iter().flatten().collect();
        let gaps = hits.iter().filter(|f| f.by == By::Gaps).count();
        let mut periods: Vec<f64> = hits.iter().map(|f| f.period.round()).collect();
        periods.truncate(10);
        by_chance.push(json!({"kind": kind, "series": runs, "events_each": 300,
            "called_a_rhythm": hits.len(), "of_these_by_gaps": gaps, "periods": periods}));
    }
    // The dearest look: as many times as there can be, without a rhythm.
    let mut cost = vec![];
    for n in [16, KEPT, MOST] {
        let mut r = Rng::new(3);
        let mut t = 0.0;
        let at: Vec<i64> = (0..n)
            .map(|_| {
                t += wait(&mut r, 100.0);
                (t * SECOND) as i64
            })
            .collect();
        let began = Instant::now();
        let some = (0..100).filter(|_| find(&at, &s).is_some()).count();
        let micros = began.elapsed().as_micros() as f64 / 100.0;
        cost.push(json!({"times": n, "microseconds_for_a_look": micros, "found": some}));
    }
    let of = |c: &str, a: &[&str]| {
        let out = Command::new(c).args(a).output().expect(c).stdout;
        String::from_utf8_lossy(&out).trim().to_string()
    };
    let v = json!({
        "machine": machine, "os": of("uname", &["-sr"]), "arch": std::env::consts::ARCH,
        "rustc": of("rustc", &["--version"]), "commit": of("git", &["rev-parse", "--short", "HEAD"]),
        "command": "cargo run --release -p tw-rhythm --example power -- MACHINE",
        "data": "generated", "times_kept": KEPT, "beats_at_most": LONG,
        "search": {"shortest": s.shortest, "longest": s.longest, "least": s.least, "surprise": s.surprise},
        "beacons": found, "chance": by_chance, "cost": cost,
    });
    println!("{v:#}");
}
