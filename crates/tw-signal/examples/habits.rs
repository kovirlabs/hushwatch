//! How often ordinary life is reported, and what is found of slow changes, on
//! generated homes. Prints a run file. With `tune`, on the homes with which the
//! settings were chosen; with `cost`, what a day costs (Linux only, as it reads /proc);
//! with `wait`, how long an event waits while days are judged; with `off`, how long a
//! start takes for the files that are left when this is switched off.

#[path = "../tests/life/mod.rs"]
mod life;

use life::*;
use serde_json::{Value, json};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tw_event::{Event, Source};
use tw_rules::Detection;
use tw_signal::{Baseline, Book, Counts, Feature, Habits, Memory, Settings, Site, Witness, moving};

const THREADS: usize = 6;
/// The homes on which the settings were chosen begin at 0, these at another number, or
/// at the one in the third argument.
const OTHERS: u64 = 70_000;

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

fn told(home: &mut Home, set: &Habits, days: usize) -> Vec<(usize, Detection)> {
    let dir = tempfile::tempdir().unwrap();
    play(&memory(dir.path(), set, "UTC"), home, 1..days + 1)
}

const PROVED: &str = "habit_changed";

/// Homes in which nothing changes for good, for 90 days.
fn quiet(what: &str, first: u64, homes: usize, ways: Ways, set: &Habits) -> Value {
    let all = each(homes, |i| {
        told(&mut home(first + i as u64, 90, ways), set, 90)
    });
    let with = all.iter().filter(|v| !v.is_empty()).count();
    // Another feature of the same device, a few days later: most likely the same cause.
    let again = |v: &Vec<(usize, Detection)>| {
        let is = |i: usize| {
            let same = |x: &(usize, Detection)| x.1.entity == v[i].1.entity && x.0 + 14 > v[i].0;
            v[..i].iter().any(same)
        };
        (0..v.len()).filter(|i| is(*i)).count()
    };
    let again: usize = all.iter().map(again).sum();
    let all: Vec<Detection> = all.into_iter().flatten().map(|x| x.1).collect();
    let proved = all.iter().filter(|r| r.rule == PROVED).count();
    let months = homes as f64 * f64::from(90 - 14) / 30.0;
    let by = |i: usize| {
        let who = format!("addr:10.0.0.{}", 10 + i);
        all.iter().filter(|r| r.entity == who).count()
    };
    let by: serde_json::Map<_, _> = (0..KINDS.len())
        .map(|i| (KINDS[i].to_string(), by(i).into()))
        .collect();
    json!({
        "what": what,
        "homes": homes,
        "weeks_of_people_differ_by": ways.people,
        "weeks_of_machines_differ_by": ways.machines,
        "away_and_odd_days": ways.events,
        "home_months_judged": months.round(),
        "reports": all.len(),
        "of_them_proved": proved,
        "proved_in_40_homes_a_month": (proved as f64 * 4000.0 / months).round() / 100.0,
        "within_14_days_of_another_of_the_same_device": again,
        "homes_with_any": with,
        "reports_in_40_homes_a_month": (all.len() as f64 * 4000.0 / months).round() / 100.0,
        "by_device": by,
    })
}

/// How many times as much there was in the last 14 days as the baseline by hour of the
/// week says that is worked out from all days that are kept.
fn above_baseline(h: &Home, k: &tw_signal::Key) -> f64 {
    let s = h.hours(k, Feature::Exchanges).unwrap();
    let zone = jiff::tz::TimeZone::UTC;
    let b = Baseline::of(&s, &zone, 14).unwrap();
    let end = START + (h.end / 24) as i64 * DAY;
    let last = s.between(end - 14 * DAY, end);
    let is: f64 = last.iter().filter_map(|x| x.1).sum::<u64>() as f64;
    let usual: f64 = last.iter().map(|x| b.at(x.0, &zone).mean).sum();
    is / usual
}

/// Devices that do a little more each week, from day `from` on.
fn growth(k: usize, from: usize, a_week: f64, n: usize, set: &Habits) -> Value {
    let me = host(10 + k as u8);
    let all = each(n, |i| {
        let seed = first() + i as u64;
        let mut h = home(seed, 180, ORDINARY);
        h.hosts.retain(|x, _| *x == me);
        for v in h.hosts.values_mut() {
            grows(v, from, a_week, &mut Dice::new(seed));
        }
        let t = told(&mut h, set, 180);
        let day = |rule: Option<&str>| {
            let mut mine = t.iter().filter(|r| rule.is_none_or(|x| x == r.1.rule));
            mine.next().map_or(usize::MAX, |r| r.0)
        };
        let follows = (43..91).any(|d| {
            h.end = d * 24 + 2;
            moving(&h, &me, START / DAY + d as i64, set, false) == Some(true)
        });
        h.end = 90 * 24;
        (
            day(Some(PROVED)),
            day(None),
            t.len(),
            follows,
            above_baseline(&h, &me),
        )
    });
    let by = |d: usize, any: bool| {
        let day = |x: &&(usize, usize, usize, bool, f64)| if any { x.1 } else { x.0 };
        all.iter().filter(|x| day(x) <= d).count()
    };
    let mut times: Vec<f64> = all.iter().map(|x| x.4).collect();
    times.sort_by(f64::total_cmp);
    json!({
        "device": KINDS[k],
        "percent_a_week": ((a_week - 1.0) * 100.0).round(),
        "from_day": from,
        "devices": n,
        "found_by_proved_counts_until_day": {"90": by(90, false), "120": by(120, false), "180": by(180, false)},
        "found_by_any_until_day": {"90": by(90, true), "120": by(120, true), "180": by(180, true)},
        "reports_for_each_in_180_days": all.iter().map(|x| x.2).sum::<usize>() as f64 / n as f64,
        "found_by_a_reference_learned_anew_each_day_until_day_90": all.iter().filter(|x| x.3).count(),
        "last_14_days_against_baseline_of_all_90": (times[n / 2] * 100.0).round() / 100.0,
    })
}

/// Devices that do by night what they did by day, from day 40 on.
fn night(k: usize, n: usize, set: &Habits) -> Value {
    let me = host(10 + k as u8);
    let all = each(n, |i| {
        let mut h = home(first() + i as u64, 70, ORDINARY);
        h.hosts.retain(|x, _| *x == me);
        for v in h.hosts.values_mut() {
            moves_to_the_night(v, 40);
        }
        let t = told(&mut h, set, 70);
        let mut mine = t.iter().filter(|r| r.0 > 40 && r.1.rule == PROVED);
        mine.next().map(|r| r.0 - 40)
    });
    let mut days: Vec<usize> = all.into_iter().flatten().collect();
    days.sort_unstable();
    json!({
        "device": KINDS[k],
        "devices": n,
        "found_within_30_days": days.len(),
        "days_until_half_were_found": days.get(days.len() / 2),
        "most_days": days.last(),
    })
}

fn says(program: &str, arg: &str) -> String {
    let out = Command::new(program).arg(arg).output();
    out.map_or(String::new(), |o| {
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    })
}

/// From /proc/self/status, in KiB.
fn resident(what: &str) -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let l = s.lines().find(|l| l.starts_with(what));
    let n = l.and_then(|l| l.split_whitespace().nth(1));
    n.and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// A store with 90 days of so many devices. On the last two each asks `wide` addresses.
fn filled(dir: &std::path::Path, hosts: u32, wide: u32) -> Book {
    let now = Instant::now();
    let set = Settings {
        enabled: true,
        ..Settings::default()
    };
    let site = Site {
        internal: vec!["10.0.0.0/8".parse().unwrap()],
        witnesses: vec![Witness {
            name: "zeek".into(),
            tools: vec![Source::Zeek],
            silent_secs: 7200,
        }],
        ..Site::default()
    };
    let book = Book::open(dir, set, site, now).unwrap();
    let mut line = 0;
    for h in 0..90 * 24 + 2 {
        let t = START + h * HOUR + 1000;
        // Each minute of the day has a sign of the sensor.
        for m in 0..60 {
            book.said(
                (&format!("stats{m}"), h as u64 + 1),
                "zeek",
                (t + m * 60_000_000, Some(100)),
                t + HOUR,
                now,
            );
        }
        let to = if h >= 88 * 24 { wide } else { 1 };
        for (a, to) in (0..hosts).flat_map(|a| (0..to).map(move |to| (a, to))) {
            line += 1;
            book.see(("conn", line), "zeek", &conn(a, to, t), t + HOUR, now);
        }
    }
    book
}

fn conn(from: u32, to: u32, t: i64) -> Event {
    static ONE: OnceLock<Event> = OnceLock::new();
    let one = || {
        let v = json!({"ts": 1.0, "uid": "C", "id.orig_h": "10.0.0.1", "id.orig_p": 5000,
            "id.resp_h": "198.18.0.1", "id.resp_p": 443, "proto": "tcp",
            "history": "ShADadFf", "orig_ip_bytes": 50_000, "resp_ip_bytes": 5000});
        tw_ingest::read_line(tw_ingest::Format::ZeekConn, &v.to_string()).unwrap()
    };
    let mut e = ONE.get_or_init(one).clone();
    (e.ts_micros, e.end_micros) = (Some(t), Some(t));
    if let Some(f) = &mut e.flow {
        f.src_ip = std::net::Ipv4Addr::from(0x0a00_0001 + from).into();
        f.dst_ip = std::net::Ipv4Addr::from(0xc612_0001 + to).into();
    }
    e
}

/// How long events wait for the series, one every millisecond, while `f` runs. In
/// milliseconds: the longest wait, and how many of so many took over 10.
fn waits(book: &Book, input: &str, hosts: u32, f: impl FnOnce()) -> Value {
    let stop = AtomicBool::new(false);
    let wall = START + 90 * DAY + 2 * HOUR;
    let mut all = std::thread::scope(|s| {
        let h = s.spawn(|| {
            let mut all = vec![];
            while !stop.load(Ordering::Relaxed) {
                let n = all.len() as u32;
                let e = conn(n % hosts, n / hosts % 8, wall);
                let start = Instant::now();
                book.see((input, u64::from(n) + 1), "zeek", &e, wall, start);
                all.push(start.elapsed().as_secs_f64() * 1e3);
                std::thread::sleep(Duration::from_millis(1));
            }
            all
        });
        f();
        stop.store(true, Ordering::Relaxed);
        h.join().unwrap()
    });
    all.sort_by(f64::total_cmp);
    let round = |x: f64| (x * 1000.0).round() / 1000.0;
    json!({
        "events": all.len(),
        "ms_longest": round(all[all.len() - 1]),
        "ms_median": round(all[all.len() / 2]),
        "over_10_ms": all.iter().filter(|x| **x > 10.0).count(),
    })
}

/// How long an event waits while days are judged, and for comparison while nothing is.
fn wait(what: &str, hosts: u32) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let book = filled(dir.path(), hosts, 8);
    let wall = START + 90 * DAY + 2 * HOUR;
    let idle = waits(&book, "idle", hosts, || {
        std::thread::sleep(Duration::from_secs(5));
    });
    let m = Memory::open(dir.path(), Habits::default(), &book).unwrap();
    let mut each = vec![];
    let judging = waits(&book, "judging", hosts, || {
        // Each day costs the same, and after two weeks the references are there.
        for _ in 0..25 {
            let start = Instant::now();
            assert!(m.look(&book, None, wall, start));
            each.push(start.elapsed().as_secs_f64() * 1e3);
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    json!({
        "what": what,
        "devices": hosts,
        "locked": m.status()["locked"],
        "days_judged": each.len(),
        "ms_for_a_day_at_most": each.iter().copied().fold(0.0, f64::max).round(),
        "an_event_waits_while_days_are_judged": judging,
        "an_event_waits_while_nothing_is": idle,
    })
}

/// What is left is looked through at each start, while this is switched off.
fn off(what: &str, hosts: u32) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let book = filled(dir.path(), hosts, 1);
    let m = Memory::open(dir.path(), Habits::default(), &book).unwrap();
    while m.look(&book, None, START + 90 * DAY + 2 * HOUR, now) {}
    assert!(m.save());
    let locked = m.status()["locked"].clone();
    // The first one may write many files.
    (0..3).for_each(|_| book.work(now, true));
    drop((m, book));
    let series = Settings {
        enabled: true,
        ..Settings::default()
    };
    let inside: Vec<_> = vec!["10.0.0.0/8".parse().unwrap()];
    let site = |guests: &[&str]| {
        let d = tw_device::Settings {
            guest_networks: guests.iter().map(|g| g.parse().unwrap()).collect(),
            ..tw_device::Settings::default()
        };
        Site {
            guests: tw_device::Guests::new(&d, &inside),
            internal: inside.clone(),
            ..Site::default()
        }
    };
    let ms = |f: &dyn Fn()| {
        let one = || {
            let start = Instant::now();
            f();
            start.elapsed().as_secs_f64() * 1e3
        };
        let mut all: Vec<f64> = (0..5).map(|_| one()).collect();
        all.sort_by(f64::total_cmp);
        (all[2] * 10.0).round() / 10.0
    };
    let nobody = site(&[]);
    let always = ms(&|| {
        Memory::without_book(dir.path(), Habits::default(), &series, &nobody).unwrap();
    });
    let nothing = ms(&|| {
        Memory::leave_out(dir.path(), Habits::default(), &series, &nobody).unwrap();
    });
    let start = Instant::now();
    let guest = site(&["10.0.0.1/32"]);
    Memory::leave_out(dir.path(), Habits::default(), &series, &guest).unwrap();
    let once = (start.elapsed().as_secs_f64() * 1e4).round() / 10.0;
    json!({
        "what": what,
        "devices": hosts,
        "locked": locked,
        "ms_reading_the_series_median_of_5": always,
        "ms_with_nobody_new_to_leave_out_median_of_5": nothing,
        "ms_when_a_guest_was_named": once,
    })
}

/// What a day costs, with the series of a store and not with made-up ones.
fn cost(what: &str, hosts: u32) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let book = filled(dir.path(), hosts, 1);
    let series = resident("VmRSS");
    let m = Memory::open(dir.path(), Habits::default(), &book).unwrap();
    let wall = START + 90 * DAY + 2 * HOUR;
    let mut each = vec![];
    loop {
        let start = Instant::now();
        let more = m.look(&book, None, wall, now);
        each.push(start.elapsed().as_secs_f64() * 1e3);
        if !more {
            break;
        }
    }
    let start = Instant::now();
    assert!(m.save());
    let saving = start.elapsed().as_secs_f64() * 1e3;
    let size = std::fs::metadata(dir.path().join("habits.json"))
        .unwrap()
        .len();
    json!({
        "what": what,
        "devices": hosts,
        "locked": m.status()["locked"],
        "days_judged": each.len(),
        "ms_for_a_day_at_most": each.iter().copied().fold(0.0, f64::max).round(),
        "ms_for_all_days": each.iter().sum::<f64>().round(),
        "ms_saving": saving.round(),
        "file_kib": size / 1024,
        "resident_kib_with_series": series,
        "resident_kib_most": resident("VmHWM"),
    })
}

fn main() {
    let arg = |i: usize| std::env::args().nth(i);
    let machine = arg(1).unwrap_or("unnamed".into());
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let set = Habits::default();
    let n: usize = arg(2).and_then(|s| s.parse().ok()).unwrap_or(400);
    let results = if arg(2).as_deref() == Some("cost") {
        json!([cost("a home", 30), cost("every place taken", 500)])
    } else if arg(2).as_deref() == Some("off") {
        json!([off("a home", 30), off("every place taken", 500)])
    } else if arg(2).as_deref() == Some("wait") {
        json!([wait("a home", 30), wait("every place taken", 500)])
    } else if arg(2).as_deref() == Some("tune") {
        // The homes on which the settings were chosen.
        let mut out = vec![];
        for (beyond_percent, hours) in [
            (0.0, 100),
            (0.0, 140),
            (25.0, 80),
            (50.0, 60),
            (50.0, 70),
            (75.0, 50),
            (75.0, 60),
            (100.0, 45),
        ] {
            let set = Habits {
                beyond_percent,
                hours,
                ..set.clone()
            };
            let what = format!("beyond by {beyond_percent} percent, {hours} hours");
            let quiet = quiet(&what, 0, 160, ORDINARY, &set);
            let grown: Vec<Value> = (0..KINDS.len())
                .map(|k| growth(k, 14, 1.05, 40, &set))
                .collect();
            let nights: Vec<Value> = (0..3).map(|k| night(k, 40, &set)).collect();
            out.push(json!({"quiet": quiet, "growth": grown, "by_night": nights}));
        }
        json!(out)
    } else {
        let ways = |people, machines, events| Ways {
            people,
            machines,
            events,
        };
        let locked = Habits {
            fit: 0.0,
            ..set.clone()
        };
        let less = Habits {
            less: true,
            ..set.clone()
        };
        let q = |what, homes, w, s| quiet(what, first(), homes, w, s);
        let quiet = [
            q("ordinary life", n, ORDINARY, &set),
            q(
                "the same, no reference ever made finer",
                n,
                ORDINARY,
                &locked,
            ),
            q("the same, less is reported too", n, ORDINARY, &less),
            q(
                "weeks alike, nobody away",
                n / 2,
                ways(0.0, 0.0, false),
                &set,
            ),
            q(
                "weeks differ by a third less",
                n / 2,
                ways(0.1, 0.033, true),
                &set,
            ),
            q(
                "weeks differ by a third more",
                n / 2,
                ways(0.2, 0.067, true),
                &set,
            ),
            q(
                "weeks differ twice as much",
                n / 2,
                ways(0.3, 0.1, true),
                &set,
            ),
        ];
        let some = n / 4;
        let mut rises = vec![];
        for k in 0..KINDS.len() {
            rises.push(growth(k, 14, 1.05, some, &set));
            rises.push(growth(k, 0, 1.05, some, &set));
            rises.push(growth(k, 14, 1.10, some, &set));
        }
        let nights: Vec<Value> = (0..3).map(|k| night(k, some, &set)).collect();
        json!({"quiet": quiet, "growth": rises, "by_night": nights})
    };
    let run = json!({
        "what": "a locked reference of habits, on generated homes",
        "machine": machine,
        "os": says("uname", "-srm"),
        "rust": says("rustc", "--version"),
        "command": format!("cargo run --release -p tw-signal --example habits -- {}", std::env::args().skip(1).collect::<Vec<_>>().join(" ")),
        "load_average_at_start": load.trim(),
        "load_average_at_end": std::fs::read_to_string("/proc/loadavg").unwrap_or_default().trim(),
        "settings": format!("{set:?}"),
        "results": results,
    });
    println!("{run:#}");
}

/// With `tune`, never those that are measured.
fn first() -> u64 {
    if std::env::args().nth(2).as_deref() == Some("tune") {
        0
    } else {
        let n = std::env::args().nth(3);
        n.map_or(OTHERS, |n| n.parse().expect("the number of the first home"))
    }
}
