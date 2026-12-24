//! No event tells what time it is. Whoever can choose the times in events must
//! not be able to push what is kept out of the window with them.

use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, Instant};
use tw_event::{Event, Source};
use tw_signal::{Book, Feature, Key, Settings, Site, Store, Witness};
use tw_testgen::message::Rng;

const SECOND: i64 = 1_000_000;
const HOUR: i64 = 3600 * SECOND;
const DAY: i64 = 24 * HOUR;
/// 2026-06-01T00:00:00Z
const START: i64 = 1_780_272_000 * SECOND;

fn site() -> Site {
    Site {
        internal: vec!["10.0.0.0/8".parse().unwrap()],
        witnesses: vec![Witness {
            name: "zeek".into(),
            tools: vec![Source::Zeek],
            silent_secs: 900,
        }],
        ..Site::default()
    }
}

fn set(days: u32) -> Settings {
    Settings {
        days,
        pair_days: days.min(5),
        minute_days: days.min(3),
        ..Settings::default()
    }
}

/// A connection from `t` to `end`.
fn conn(t: i64, end: i64) -> Event {
    let v = json!({"ts": t as f64 / 1e6, "uid": "C", "id.orig_h": "10.0.0.1", "id.orig_p": 5000,
        "id.resp_h": "192.0.2.1", "id.resp_p": 443, "proto": "tcp", "history": "ShADad",
        "orig_ip_bytes": 100, "resp_ip_bytes": 200});
    let mut e = tw_ingest::read_line(tw_ingest::Format::ZeekConn, &v.to_string()).unwrap();
    e.ts_micros = Some(t);
    e.end_micros = Some(end);
    e
}

fn open(dir: &Path, days: u32, now: Instant) -> Book {
    Book::open(dir, set(days), site(), now).unwrap()
}

fn days(s: &Store) -> BTreeSet<i64> {
    let d = s.dump();
    let all = d.as_object().unwrap().keys();
    all.map(|d| d.parse().unwrap()).collect()
}

fn ahead(s: &Value) -> u64 {
    s["clock_ahead"].as_u64().unwrap()
}

/// One connection a day at noon, on `n` days from START on.
fn history(b: &Book, n: i64, now: Instant) -> u64 {
    for d in 0..n {
        let t = START + d * DAY + 12 * HOUR;
        b.see(("conn", d as u64 + 1), "zeek", &conn(t, t), t, now);
    }
    n as u64
}

#[test]
fn events_a_little_ahead_do_not_push_the_time_on() {
    for by_end in [false, true] {
        let d = tempfile::tempdir().unwrap();
        let now = Instant::now();
        let b = open(d.path(), 10, now);
        let mut n = history(&b, 10, now);
        let wall = START + 9 * DAY + 13 * HOUR;
        let before = days(&b.store());
        // Five minutes at a time, a month in all, by all three ways in.
        for i in 1..=10_000 {
            n += 1;
            let t = wall + i * 299 * SECOND;
            let e = conn(if by_end { wall } else { t }, t);
            b.see(("conn", n), "zeek", &e, wall, now);
            b.said(("stats", n), "zeek", (t, Some(1)), wall, now);
        }
        let s = b.store();
        assert_eq!(days(&s), before, "by end: {by_end}");
        assert!(s.latest().unwrap() <= wall + 300 * SECOND);
        // The first one is within what a clock may be off.
        let refused = if by_end { 9_999 } else { 2 * 9_999 };
        assert_eq!(ahead(&s.status()), refused, "by end: {by_end}");
    }
}

/// An event just before midnight can belong to the next day, but it is not
/// the next day yet.
#[test]
fn the_oldest_day_goes_by_the_clock_and_not_by_an_event() {
    let now = Instant::now();
    let d = tempfile::tempdir().unwrap();
    let b = open(d.path(), 10, now);
    history(&b, 10, now);
    let midnight = START + 10 * DAY;
    let see = |n, t, wall| b.see(("late", n), "zeek", &conn(t, t), wall, now);
    see(1, midnight + 100 * SECOND, midnight - 100 * SECOND);
    assert!(days(&b.store()).contains(&(START / DAY)));
    see(2, midnight + 100 * SECOND, midnight + SECOND);
    assert!(!days(&b.store()).contains(&(START / DAY)));
}

#[test]
fn whatever_the_times_in_events_nothing_in_the_window_goes() {
    const KEEP: i64 = 8;
    for seed in 1..=6 {
        let mut r = Rng::new(seed);
        let d = tempfile::tempdir().unwrap();
        let began = Instant::now();
        let from = START + 100 * DAY;
        let mut wall = from;
        let clock = |wall: i64| began + Duration::from_micros((wall - from) as u64);
        let mut b = open(d.path(), KEEP as u32, clock(wall));
        let mut had = BTreeSet::new();
        let (mut refused, mut n) = (0, 0);
        for _ in 0..400 {
            wall += r.range(0, 4 * 3600) as i64 * SECOND;
            let now = clock(wall);
            // Right after the latest, near the limit, anywhere.
            let any = |r: &mut Rng| {
                let latest = b.store().latest().unwrap_or(wall);
                match r.range(0, 4) {
                    0 => latest + r.range(1, 300) as i64 * SECOND,
                    1 => wall + r.range(290, 310) as i64 * SECOND,
                    2 => wall - r.range(0, 12 * 86400) as i64 * SECOND,
                    3 => wall + r.range(0, 1000 * 86400) as i64 * SECOND,
                    _ => wall,
                }
            };
            let (t, end) = (any(&mut r), any(&mut r));
            n += 1;
            if r.range(0, 3) == 0 {
                b.said(("stats", n), "zeek", (t, Some(1)), wall, now);
            } else {
                b.see(("conn", n), "zeek", &conn(t, end), wall, now);
            }
            refused += u64::from(t > wall + 300 * SECOND);
            let s = b.store();
            let has = days(&s);
            let oldest = wall.div_euclid(DAY) - KEEP;
            let lost = had.difference(&has).find(|d: &&i64| **d > oldest);
            assert_eq!(lost, None, "seed {seed}");
            assert!(has.iter().all(|d| d * DAY <= wall + 300 * SECOND));
            assert_eq!(ahead(&s.status()), refused, "seed {seed}");
            had = has;
            drop(s);
            // Now and then, so that nothing adds up over restarts either.
            if r.range(0, 39) == 0 {
                b.work(now, true);
                drop(b);
                b = open(d.path(), KEEP as u32, now);
                refused = 0;
            }
        }
    }
}

/// A small machine without a battery for its clock starts in the past.
#[test]
fn a_clock_that_is_behind_after_a_start_costs_nothing() {
    for behind in [HOUR, 40 * DAY, START + 9 * DAY] {
        let d = tempfile::tempdir().unwrap();
        let began = Instant::now();
        let b = open(d.path(), 10, began);
        let mut n = history(&b, 10, began);
        b.work(began, true);
        drop(b);
        let last = START + 9 * DAY + 12 * HOUR;
        let b = open(d.path(), 10, began);
        let before = days(&b.store());
        // Three minutes to start, then two days with an event each minute.
        for m in 3..2 * 1440 {
            n += 1;
            let t = last + m * 60 * SECOND;
            let now = began + Duration::from_secs(m as u64 * 60);
            b.see(("conn", n), "zeek", &conn(t, t), t - behind, now);
        }
        let s = b.store();
        assert_eq!(ahead(&s.status()), 0, "{behind}");
        let oldest = (last + 2 * DAY - behind).div_euclid(DAY) - 10;
        let lost = before.difference(&days(&s)).find(|d| **d > oldest).copied();
        assert_eq!(lost, None, "{behind}");
        drop(s);
        // Events add nothing to that either: only the time that has gone by.
        let now = began + Duration::from_secs(2 * 86400);
        let wall = last + 2 * DAY - behind;
        for i in 1..=1000 {
            n += 1;
            let t = last + 2 * DAY + i * 299 * SECOND;
            b.see(("conn", n), "zeek", &conn(t, t), wall, now);
        }
        assert_eq!(ahead(&b.status()), 999, "{behind}");
        // The clock is put right, and what is too old goes.
        let t = last + 2 * DAY;
        b.see(("conn", n + 1), "zeek", &conn(t, t), t, now);
        let first = days(&b.store()).into_iter().next().unwrap();
        assert_eq!(first, START / DAY + 2, "{behind}");
    }
}

/// The clock was wrong once, together with the sensor's, and there is a day from
/// the far future in the files.
#[test]
fn a_day_from_the_future_removes_nothing_and_keeps_nothing_out() {
    let d = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let far = START + 1500 * DAY;
    let other = tempfile::tempdir().unwrap();
    let b = open(other.path(), 10, now);
    b.see(("x", 1), "zeek", &conn(far, far), far, now);
    b.work(now, true);
    let b = open(d.path(), 10, now);
    let mut n = history(&b, 10, now);
    b.work(now, true);
    drop(b);
    let file = |dir: &Path| dir.join("series").join(format!("{}.json", far / DAY));
    std::fs::copy(file(other.path()), file(d.path())).unwrap();

    let b = open(d.path(), 10, now);
    let old = START / DAY;
    let t = START + 9 * DAY + 14 * HOUR;
    for m in 0..=60 {
        n += 1;
        let t = t + m * 60 * SECOND;
        b.see(("conn", n), "zeek", &conn(t, t), t, now);
    }
    let s = b.store();
    assert_eq!(s.status()["too_old"], 0);
    assert!((old..old + 10).all(|d| days(&s).contains(&d)));
    // What is read ends now and not in the future.
    assert_eq!(s.latest(), Some(t + HOUR));
    let k = Key::Host("10.0.0.1".parse().unwrap());
    let v = s.hours(&k, Feature::Connections).unwrap();
    assert_eq!(v.values.last(), Some(&Some(60)));
    let v = s.minutes(&k, Feature::Connections).unwrap();
    assert_eq!(v.values.last(), Some(&Some(1)));
    let pair = Key::Pair("10.0.0.1".parse().unwrap(), "192.0.2.1".parse().unwrap());
    assert!(s.times(&pair).iter().all(|t| *t < START + 10 * DAY));
    drop(s);
    // It does not open the days until then to others.
    let between = START + 700 * DAY;
    b.see(("far", 1), "zeek", &conn(between, between), t + HOUR, now);
    assert_eq!(ahead(&b.status()), 1);
    // Days that are too old by the clock still go.
    let t = START + 12 * DAY;
    b.see(("conn", n + 1), "zeek", &conn(t, t), t, now);
    assert_eq!(days(&b.store()).into_iter().next(), Some(old + 3));
}

#[test]
fn a_clock_that_is_put_back_is_believed() {
    let d = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let b = open(d.path(), 10, now);
    let n = history(&b, 10, now);
    let (right, wrong) = (START + 10 * DAY, START + 500 * DAY);
    b.see(("conn", n + 1), "zeek", &conn(wrong, wrong), wrong, now);
    b.clock(right, now);
    b.see(("conn", n + 2), "zeek", &conn(right, right), right, now);
    let s = b.store();
    assert_eq!(s.status()["too_old"], 0);
    assert_eq!(s.latest(), Some(right));
    assert!(days(&s).contains(&(START / DAY + 10)));
}

#[test]
fn with_fewer_days_to_keep_the_others_go_when_the_clock_is_told() {
    let d = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let b = open(d.path(), 10, now);
    history(&b, 10, now);
    b.work(now, true);
    let b = open(d.path(), 4, now);
    assert_eq!(days(&b.store()).len(), 10);
    b.clock(START + 9 * DAY + 13 * HOUR, now);
    b.work(now, true);
    assert_eq!(days(&b.store()).len(), 4);
    let files = std::fs::read_dir(d.path().join("series")).unwrap();
    assert_eq!(files.count(), 4);
}

/// The list knows the clock, too.
#[test]
fn the_list_leaves_out_the_future() {
    let d = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let b = open(d.path(), 10, now);
    let t = jiff::Timestamp::now().as_microsecond() - DAY;
    let far = t + 3000 * DAY;
    b.see(("conn", 1), "zeek", &conn(far, far), far, now);
    b.clock(t, now);
    b.see(("conn", 2), "zeek", &conn(t, t), t, now);
    b.see(
        ("conn", 3),
        "zeek",
        &conn(t + HOUR, t + HOUR),
        t + HOUR,
        now,
    );
    b.work(now, true);
    let text = tw_signal::list(d.path(), &set(10), &site(), "host 10.0.0.1").unwrap();
    assert!(text.lines().count() < 30, "{text}");
}
