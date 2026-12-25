//! What the three looks at slow uploads find in generated traffic, each by itself
//! and together, and how often they are wrong. With `cost`, what looking costs.
//! Prints a run file. The cost is for Linux only, as it reads /proc.

#[path = "../tests/home/mod.rs"]
mod home;

use home::*;
use serde_json::{Value, json};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tw_signal::{Absence, Book, Slow, Watcher, scores};

const THREADS: usize = 6;
const SHARES: [f64; 6] = [0.02, 0.05, 0.1, 0.2, 0.5, 1.0];
const LOOKS: [&str; 3] = ["one address", "hours", "days"];

type Score = [f64; 3];

/// Works on `n` things with a few threads, and gives the results in order.
fn each<T: Send>(n: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let (next, out) = (AtomicUsize::new(0), Mutex::new(vec![]));
    std::thread::scope(|s| {
        for _ in 0..THREADS {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= n {
                        return;
                    }
                    let r = f(i);
                    out.lock().unwrap().push((i, r));
                }
            });
        }
    });
    let mut out = out.into_inner().unwrap();
    out.sort_by_key(|x| x.0);
    out.into_iter().map(|x| x.1).collect()
}

/// The scores of one device at the beginning of each day of `looked`.
fn play(all: &[Conn], looked: std::ops::Range<i64>) -> Vec<Score> {
    let dir = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let book = Book::open(dir.path(), set(), site(), now).unwrap();
    let mut out = vec![];
    for d in 0..looked.end {
        if d >= looked.start {
            let t = START + d * DAY + HOUR;
            book.said((&format!("next{d}"), 1), "zeek", (t, Some(1)), t, now);
            let today = (START + d * DAY) / DAY;
            let s = scores(&book.store(), &Slow::default(), today);
            out.push(s.into_values().next().unwrap_or_default());
        }
        see(&book, all, d, now);
    }
    out
}

/// How often a series of scores begins to be too high.
fn stories(v: &[Score], is: impl Fn(&Score) -> bool) -> usize {
    let mut before = false;
    let mut n = 0;
    for s in v {
        let now = is(s);
        n += usize::from(now && !before);
        before = now;
    }
    n
}

/// How high each look has to be; `days` for the first, the hours, and the days.
fn any(s: &Score, limit: &Score) -> bool {
    s.iter().zip(limit).any(|(s, l)| *s >= *l - 1e-4)
}

fn says(program: &str, arg: &str) -> String {
    let out = Command::new(program).arg(arg).output();
    out.map_or(String::new(), |o| {
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    })
}

/// From /proc/self/status, in KiB.
fn memory(what: &str) -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let l = s.lines().find(|l| l.starts_with(what));
    let n = l.and_then(|l| l.split_whitespace().nth(1));
    n.and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// `hosts` devices that send 2 MB a day to each of `to` addresses, for as long as the
/// series are kept; in the last 14 days to others. So there is something to be said
/// about every pair.
fn cost(what: &str, hosts: u32, to: u32) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let book = Book::open(dir.path(), set(), site(), now).unwrap();
    let days = i64::from(set().days);
    let mut line = 0;
    for d in 0..days {
        for h in 0..24 {
            let t = START + d * DAY + h * HOUR;
            line += 1;
            book.said(("stats", line), "zeek", (t, Some(1000)), t, now);
            for a in 0..hosts {
                // Each address in four hours of the day.
                for b in (0..to).filter(|b| i64::from(b % 6) == h % 6) {
                    let mut e = event(&Conn {
                        t,
                        src: 1,
                        dst: 1000 + b + if d >= days - 14 { to } else { 0 },
                        out: 500_500,
                        back: 5000,
                        tcp: true,
                        whole: true,
                    });
                    if let Some(f) = &mut e.flow {
                        f.src_ip = std::net::Ipv4Addr::from(0x0a00_0001 + a).into();
                    }
                    line += 1;
                    book.see(("conn", line), "zeek", &e, t, now);
                }
            }
        }
        book.work(now, true);
    }
    let before = memory("VmRSS");
    let off = Absence {
        enabled: false,
        ..Absence::default()
    };
    let w = Watcher::open(dir.path(), off, Slow::default(), &book).unwrap();
    let t = START + days * DAY + HOUR;
    book.said(("stats", line + 1), "zeek", (t, Some(1000)), t, now);
    let look = |m: u64| {
        let start = Instant::now();
        w.look(&book, None, t, now + Duration::from_secs(60 * m));
        start.elapsed().as_secs_f64() * 1e3
    };
    let (first, next) = (look(0), look(2));
    json!({
        "what": what,
        "devices": hosts,
        "addresses_each": to,
        "connections": line - days as u64 * 24,
        "ms_first_look_of_a_day": first,
        "ms_look_each_minute": next,
        "resident_kib_with_series": before,
        "resident_kib_most": memory("VmHWM"),
        "reports": w.reports().reports.len(),
        "uploads": w.status()["uploads"],
    })
}

fn main() {
    let arg = |i: usize| std::env::args().nth(i);
    let machine = arg(1).unwrap_or("unnamed".into());
    if arg(2).as_deref() == Some("cost") {
        let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
        let results = [
            cost("a home: 30 devices", 30, 10),
            cost("every place taken", 500, 8),
        ];
        let run = json!({
            "what": "cost of looking for slow uploads, over 90 days of generated events",
            "machine": machine,
            "os": says("uname", "-srm"),
            "rust": says("rustc", "--version"),
            "command": "cargo run --release -p tw-signal --example slow -- MACHINE cost",
            "load_average_at_start": load.trim(),
            "results": results,
        });
        println!("{run:#}");
        return;
    }
    let runs: usize = arg(2).and_then(|s| s.parse().ok()).unwrap_or(40);
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let kinds = KINDS.len();

    // Nothing bad: every day from 30 to 85.
    let quiet = each(runs * kinds, |i| {
        let src = 10;
        play(&device(KINDS[i % kinds], src, 9000 + i as u64, 85), 30..86)
    });
    let days: usize = quiet.iter().map(Vec::len).sum();
    let count = |look: usize, limit: f64| -> Value {
        let n = |k: usize| -> usize {
            let mine = quiet.iter().skip(k).step_by(kinds);
            mine.map(|v| stories(v, |s| s[look] >= limit - 1e-4)).sum()
        };
        (0..kinds)
            .map(|k| (KINDS[k].to_string(), n(k).into()))
            .collect::<serde_json::Map<_, _>>()
            .into()
    };
    let mut wrong = vec![];
    for d in 4..=10 {
        for look in [0, 2] {
            wrong.push(
                json!({"look": LOOKS[look], "days": d, "reports": count(look, f64::from(d))}),
            );
        }
    }
    for l in [0.5, 0.6, 0.75, 1.0, 1.25] {
        wrong.push(json!({"look": LOOKS[1], "part_of_the_limit": l, "reports": count(1, l)}));
    }

    // Fisher: how rare each score is on quiet days, all three together.
    let mut each_look: Vec<Vec<f64>> = (0..3)
        .map(|l| quiet.iter().flatten().map(|s| s[l]).collect())
        .collect();
    each_look
        .iter_mut()
        .for_each(|v| v.sort_unstable_by(f64::total_cmp));
    let fisher = |s: &Score| -> f64 {
        let one = |(v, s): (&Vec<f64>, &f64)| {
            let above = v.len() - v.partition_point(|x| *x < *s - 1e-4);
            -2.0 * ((above + 1) as f64 / (v.len() + 1) as f64).ln()
        };
        each_look.iter().zip(s).map(one).sum()
    };

    // A theft of ten days, from day 40 on, looked at until it is over.
    let hows = [How::Even, How::Hidden, How::Once];
    let mut cases = vec![];
    for k in 0..kinds {
        for how in hows {
            for one in [true, false] {
                for share in SHARES {
                    cases.push((k, how, one, share));
                }
            }
        }
    }
    let stolen = each(cases.len() * runs, |i| {
        let (k, how, one, share) = cases[i / runs];
        let seed = (i % runs) as u64;
        let mut all = device(KINDS[k], 10, 5000 + seed * 10 + k as u64, 51);
        let bytes = usual(&all, 10, START + 40 * DAY) * share;
        let mut r = Dice::new(seed);
        all.extend(theft(&all, 10, (40, 10), bytes, how, one, &mut r));
        (bytes, play(&all, 41..51))
    });
    // How many days for one address, and for all together.
    let settings: [(&str, Score); 3] = [
        ("8 and 8 days", [8.0, 1.0, 8.0]),
        ("7 and 8 days", [7.0, 1.0, 8.0]),
        ("6 and 8 days", [6.0, 1.0, 8.0]),
    ];
    let limit = settings[2].1;
    // As often wrong as the three looks side by side.
    let all_wrong = quiet
        .iter()
        .filter(|v| v.iter().any(|s| any(s, &limit)))
        .count();
    let mut most: Vec<f64> = (quiet.iter())
        .map(|v| v.iter().map(&fisher).fold(0.0, f64::max))
        .collect();
    most.sort_unstable_by(f64::total_cmp);
    let together = most[most.len() - 1 - all_wrong];
    let mut found = vec![];
    for (c, (k, how, one, share)) in cases.iter().enumerate() {
        let v = &stolen[c * runs..(c + 1) * runs];
        let part = |is: &dyn Fn(&Score) -> bool| {
            let n = v.iter().filter(|x| x.1.iter().any(is)).count();
            (n as f64 / runs as f64 * 1000.0).round() / 10.0
        };
        let sides: serde_json::Map<_, _> = (settings.iter())
            .map(|(name, l)| (name.to_string(), part(&|s| any(s, l)).into()))
            .collect();
        found.push(json!({
            "device": KINDS[*k],
            "how": format!("{how:?}").to_lowercase(),
            "to": if *one { "one address" } else { "a new one each time" },
            "share": share,
            "mb_a_day": (v.iter().map(|x| x.0).sum::<f64>() / runs as f64 / 1e4).round() / 100.0,
            "percent_found": {
                "one address": part(&|s| s[0] >= limit[0] - 1e-4),
                "hours": part(&|s| s[1] >= limit[1]),
                "days": part(&|s| s[2] >= limit[2] - 1e-4),
                "any": sides,
                "fisher": part(&|s| fisher(s) > together),
            },
        }));
    }
    let run = json!({
        "what": "slow uploads in generated traffic: what is found, and what is wrongly found",
        "machine": machine,
        "os": says("uname", "-srm"),
        "rust": says("rustc", "--version"),
        "command": format!("cargo run --release -p tw-signal --example slow -- MACHINE {runs}"),
        "load_average_at_start": load.trim(),
        "devices_of_each_kind": runs,
        "quiet_device_days": days,
        "stories_wrongly_found": wrong,
        "quiet_devices_wrongly_found_by_any": all_wrong,
        "found": found,
    });
    println!("{run:#}");
}
